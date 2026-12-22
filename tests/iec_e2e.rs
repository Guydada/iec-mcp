//! Offline end-to-end tests for standalone `iec-mcp`:
//! 1. Single-flight 401 Okta refresh across 4 concurrent requests + atomic 0600 persistence.
//! 2. Transient HTTP 500 retry recovery, 12h metadata cache, immutable completed-day cache,
//!    strict `lastInvoiceDate = max(fullDate, toDate) + 1d` (issue #590), active-meter serial
//!    matching, and monotonic meter-reading watermark (PR #608).
//! 3. 2-step non-TTY CLI auth (`--challenge-out` / `--challenge-in` + `IEC_OTP_CODE`).
//! 4. Stdio MCP JSON-RPC 2.0 round-trip (`initialize`, `tools/list`, `iec_status`,
//!    `iec_intervals` JSON/CSV, `iec_compare_suppliers`) + strict zero-PII & SSRF/IMDS guards.

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use iec_mcp::auth::{IecToken, load_token_file, save_token_file_atomic};
use iec_mcp::client::{ClientOptions, IecClient, PollSelector};
use iec_mcp::egress::EgressPolicy;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::time::timeout;

const MOCK_USER_ID: &str = "000111222";
const MOCK_BP_NUMBER: &str = "1000200030";
const MOCK_CONTRACT_ID: &str = "345000999";
const MOCK_METER_SERIAL: &str = "88001122";
const MOCK_METER_CODE: &str = "504";

fn make_jwt(exp_unix: i64, tag: &str) -> String {
    let hdr = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let pay = URL_SAFE_NO_PAD.encode(format!(r#"{{"iat":1700000000,"exp":{exp_unix},"sub":"{tag}"}}"#));
    format!("{hdr}.{pay}.sig")
}

fn check_auth(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| h == format!("Bearer {expected}"))
}

#[derive(Clone)]
struct MockState {
    fresh_jwt: String,
    refresh_calls: Arc<AtomicUsize>,
    contract_calls: Arc<AtomicUsize>,
    reading_calls: Arc<AtomicUsize>,
    flaky_failures_left: Arc<AtomicUsize>,
    drop_future_info: Arc<AtomicBool>,
}

async fn spawn_mock_iec(
    fresh_jwt: String,
    flaky_contract_500s: usize,
) -> (String, MockState, tokio::task::JoinHandle<()>) {
    let st = MockState {
        fresh_jwt,
        refresh_calls: Arc::new(AtomicUsize::new(0)),
        contract_calls: Arc::new(AtomicUsize::new(0)),
        reading_calls: Arc::new(AtomicUsize::new(0)),
        flaky_failures_left: Arc::new(AtomicUsize::new(flaky_contract_500s)),
        drop_future_info: Arc::new(AtomicBool::new(false)),
    };

    let app = Router::new()
        .route(
            "/api/v1/authn",
            post(|| async {
                Json(json!({
                    "stateToken": "st-mock-1",
                    "_embedded": {
                        "factors": [{
                            "id": "fac-sms-1",
                            "factorType": "email",
                            "profile": { "email": "0500000000@sns.iec.co.il" }
                        }]
                    }
                }))
            }),
        )
        .route(
            "/api/v1/authn/factors/fac-sms-1/verify",
            post(|body: String| async move {
                let v: Value = serde_json::from_str(&body).unwrap_or_default();
                if v.get("passCode").is_some() {
                    Json(json!({ "status": "SUCCESS", "sessionToken": "sess-mock-1" }))
                } else {
                    Json(json!({ "status": "MFA_CHALLENGE" }))
                }
            }),
        )
        .route(
            "/oauth2/default/v1/authorize",
            get(|| async {
                r#"<html><form><input type="hidden" name="code" value="code-mock-1"/></form></html>"#
            }),
        )
        .route(
            "/oauth2/default/v1/token",
            post(|State(s): State<MockState>, body: String| async move {
                if body.contains("grant_type=refresh_token") {
                    tokio::time::sleep(Duration::from_millis(35)).await;
                    s.refresh_calls.fetch_add(1, Ordering::SeqCst);
                }
                Json(json!({
                    "access_token": "example-acc",
                    "refresh_token": "example-ref-rotated-once",
                    "id_token": s.fresh_jwt,
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "openid email profile offline_access"
                }))
            }),
        )
        .route(
            "/api/customer",
            get(|State(s): State<MockState>, headers: HeaderMap| async move {
                if !check_auth(&headers, &s.fresh_jwt) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                Json(json!({ "bpNumber": MOCK_BP_NUMBER })).into_response()
            }),
        )
        .route(
            "/api/customer/contract/{bp}",
            get(|State(s): State<MockState>, headers: HeaderMap| async move {
                if !check_auth(&headers, &s.fresh_jwt) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                let failed = s
                    .flaky_failures_left
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                    .is_ok();
                if failed {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                s.contract_calls.fetch_add(1, Ordering::SeqCst);
                Json(json!({
                    "data": {
                        "contracts": [{
                            "contractId": format!("000{MOCK_CONTRACT_ID}"),
                            "smartMeter": true,
                            "isDomestic": true,
                            "status": 1,
                            "producerType": 0
                        }]
                    },
                    "reponseDescriptor": { "isSuccess": true, "code": "00" }
                }))
                .into_response()
            }),
        )
        .route(
            "/api/DeviceIn/{cid}",
            get(|| async { StatusCode::BAD_REQUEST }),
        )
        .route(
            "/api/Device/{cid}",
            get(|State(s): State<MockState>, headers: HeaderMap| async move {
                if !check_auth(&headers, &s.fresh_jwt) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                Json(json!([{
                    "isActive": true,
                    "deviceType": 3,
                    "deviceNumber": MOCK_METER_SERIAL,
                    "deviceCode": MOCK_METER_CODE
                }]))
                .into_response()
            }),
        )
        .route(
            "/api/Device/{cid}/{dev}",
            get(|State(s): State<MockState>, headers: HeaderMap| async move {
                if !check_auth(&headers, &s.fresh_jwt) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                Json(json!({
                    "data": {
                        "counterDevices": [{
                            "device": MOCK_METER_SERIAL,
                            "lastMR": "00000000000007133",
                            "lastMRDate": "2026-12-07",
                            "connectionSize": {
                                "size": 25,
                                "phase": 3,
                                "representativeConnectionSize": "3X25"
                            }
                        }]
                    },
                    "reponseDescriptor": { "isSuccess": true, "code": "00" }
                }))
                .into_response()
            }),
        )
        .route(
            "/api/BillingCollection/invoices/{cid}/{bp}",
            get(|State(s): State<MockState>, headers: HeaderMap| async move {
                if !check_auth(&headers, &s.fresh_jwt) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                Json(json!({
                    "data": {
                        "invoices": [{
                            "fullDate": "2026-12-01T00:00:00",
                            "fromDate": "2026-10-09T00:00:00",
                            "toDate": "2026-12-07T00:00:00",
                            "lastDate": "28/12/2026",
                            "amountOrigin": 1285.17,
                            "amountToPay": 1285.17,
                            "amountPaid": 0.0,
                            "consumption": 1800,
                            "daysPeriod": 60,
                            "documentID": "1",
                            "meterReadings": [{ "reading": 7133, "readingDate": "0001-01-01T00:00:00" }]
                        }]
                    },
                    "reponseDescriptor": { "isSuccess": true, "code": "00" }
                }))
                .into_response()
            }),
        )
        .route(
            "/api/content/he-IL/calculators/gadget",
            get(|| async {
                Json(json!({ "gadget_Calculator_Rates": { "homeRate": 0.5383, "vat": 18.0 } }))
            }),
        )
        .route(
            "/api/content/he-IL/content/tariffs/contentpages/homeelectricitytariff",
            get(|| async {
                let b64 = |v: &str| json!({ "value": STANDARD.encode(v) });
                Json(json!({
                    "components": [
                        {},
                        { "table": [[], [{}, {}, b64("0.6352")]] },
                        { "table": [[], [{}, {}, b64("11.76")], [{}, {}, b64("13.64")]] },
                        { "table": [[], [{}, {}, b64("18.41")], [{}, {}, b64("18.33")]] },
                        {},
                        { "table": [[], [{}, {}, b64("7.29")]] }
                    ]
                }))
            }),
        )
        .route(
            "/api/content/he-IL/calculators/period",
            get(|| async {
                Json(json!({ "period_Calculator_Rates": { "connectionToPowerSize": { "3X25": 17.32 } } }))
            }),
        )
        .route(
            "/api/Consumption/RemoteReadingRange/{cid}",
            post(|State(s): State<MockState>, headers: HeaderMap, AxumPath(cid): AxumPath<String>, body: String| async move {
                if !check_auth(&headers, &s.fresh_jwt) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                let req: Value = serde_json::from_str(&body).unwrap_or_default();
                // Real IEC SAP rule (issue #590): `lastInvoiceDate` must equal `toDate + 1d`.
                if req.get("lastInvoiceDate").and_then(Value::as_str) != Some("2026-12-08") {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                s.reading_calls.fetch_add(1, Ordering::SeqCst);
                let from_date = req.get("fromDate").and_then(Value::as_str).unwrap_or("2026-12-19");
                let res = req.get("resolution").and_then(Value::as_u64).unwrap_or(1);
                if res == 3 {
                    return Json(json!({
                        "reportStatus": 0,
                        "contractNumber": cid,
                        "meterList": [{
                            "meterKind": 1,
                            "meterSerial": MOCK_METER_SERIAL,
                            "meterCode": MOCK_METER_CODE,
                            "totalConsumptionForPeriod": 1514.741,
                            "periodConsumptions": []
                        }]
                    }))
                    .into_response();
                }
                if s.drop_future_info.load(Ordering::SeqCst) {
                    return Json(json!({
                        "reportStatus": 0,
                        "contractNumber": cid,
                        "meterList": [{
                            "meterKind": 1,
                            "meterSerial": MOCK_METER_SERIAL,
                            "meterCode": MOCK_METER_CODE,
                            "periodConsumptions": []
                        }]
                    }))
                    .into_response();
                }
                let rows: Vec<Value> = (0..24)
                    .map(|h| {
                        json!({
                            "interval": format!("{from_date}T{h:02}:00:00+00:00"),
                            "consumption": 1.25,
                            "backStream": 0.0,
                            "status": 0
                        })
                    })
                    .collect();
                Json(json!({
                    "reportStatus": 0,
                    "contractNumber": cid,
                    "meterList": [{
                        "meterKind": 1,
                        "meterSerial": MOCK_METER_SERIAL,
                        "meterCode": MOCK_METER_CODE,
                        "futureConsumptionInfo": {
                            "futureConsumption": 1000.5,
                            "totalImport": 8245.065,
                            "totalImportDate": "2026-12-20"
                        },
                        "periodConsumptions": rows
                    }]
                }))
                .into_response()
            }),
        )
        .with_state(st.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), st, srv)
}

#[tokio::test]
async fn single_flight_refresh_transient_retry_caching_and_monotonic_reading() {
    let fresh_jwt = make_jwt(Utc::now().timestamp() + 3600, "sf-fresh");
    let stale_jwt = make_jwt(Utc::now().timestamp() + 3600, "sf-stale");
    let (base, st, srv) = spawn_mock_iec(fresh_jwt.clone(), 2).await;

    let dir = tempdir().unwrap();
    let tok_path = dir.path().join("token.json");
    let seed = IecToken {
        access_token: "example-old".into(),
        refresh_token: "example-single-use-refresh".into(),
        id_token: stale_jwt,
        token_type: "Bearer".into(),
        expires_in: 3600,
        scope: "openid offline_access".into(),
    };
    save_token_file_atomic(&tok_path, &seed).unwrap();

    let client = Arc::new(
        IecClient::new(
            ClientOptions {
                api_base_url: format!("{base}/api"),
                okta_base_url: base.clone(),
                timeout_seconds: 10,
                retry_base_delay_ms: 10,
                token_file: Some(tok_path.clone()),
                egress: EgressPolicy::loopback_only(),
                ..ClientOptions::default()
            },
            seed,
        )
        .unwrap(),
    );

    // 4 parallel 401s coalesce into EXACTLY 1 Okta refresh call.
    let (r1, r2, r3, r4) = tokio::join!(
        client.get_customer_bp(),
        client.get_customer_bp(),
        client.get_customer_bp(),
        client.get_customer_bp()
    );
    assert_eq!(r1.unwrap(), MOCK_BP_NUMBER);
    assert_eq!(r2.unwrap(), MOCK_BP_NUMBER);
    assert_eq!(r3.unwrap(), MOCK_BP_NUMBER);
    assert_eq!(r4.unwrap(), MOCK_BP_NUMBER);
    assert_eq!(st.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(load_token_file(&tok_path).unwrap().refresh_token, "example-ref-rotated-once");

    // Cold poll recovers from 2 transient 500s on `/contracts` and populates caches.
    let now = chrono::DateTime::parse_from_rfc3339("2026-12-22T18:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let selector = PollSelector {
        resolution: 1,
        lookback_days: 5,
        ..PollSelector::default()
    };
    let snap1 = client.fetch_snapshot(&selector, now).await.unwrap();
    assert_eq!(st.contract_calls.load(Ordering::SeqCst), 1);
    assert_eq!(snap1.latest_meter_reading_kwh, Some(8245.065));
    assert_eq!(snap1.monthly_kwh, Some(1514.741));
    assert!(!snap1.has_backstream);
    let calls_after_p1 = st.reading_calls.load(Ordering::SeqCst);
    assert_eq!(calls_after_p1, 6);

    // Warm poll hits metadata 0 times, skips 3 completed historical days, and keeps monotonic reading.
    st.drop_future_info.store(true, Ordering::SeqCst);
    let snap2 = client.fetch_snapshot(&selector, now).await.unwrap();
    assert_eq!(st.contract_calls.load(Ordering::SeqCst), 1);
    assert_eq!(st.reading_calls.load(Ordering::SeqCst) - calls_after_p1, 3);
    assert_eq!(snap2.latest_meter_reading_kwh, Some(8245.065));

    srv.abort();
}

#[tokio::test]
async fn cli_two_step_auth_and_stdio_mcp_server_zero_pii() {
    let fresh_jwt = make_jwt(Utc::now().timestamp() + 3600, "mcp-fresh");
    let (base, _st, srv) = spawn_mock_iec(fresh_jwt.clone(), 0).await;
    let dir = tempdir().unwrap();
    let ch_path = dir.path().join("challenge.json");
    let tok_path = dir.path().join("token.json");
    let exe = Path::new(env!("CARGO_BIN_EXE_iec-mcp"));

    // 1. Non-TTY 2-step auth via async tokio::process::Command (doesn't starve mock server!)
    let step1 = tokio::process::Command::new(exe)
        .env("IEC_USER_ID", MOCK_USER_ID)
        .args([
            "auth",
            "--challenge-out",
            ch_path.to_str().unwrap(),
            "--okta-base-url",
            &base,
        ])
        .output()
        .await
        .unwrap();
    assert!(step1.status.success(), "step1 stderr: {}", String::from_utf8_lossy(&step1.stderr));
    assert!(ch_path.is_file());

    let step2 = tokio::process::Command::new(exe)
        .env("IEC_OTP_CODE", "123456")
        .args([
            "auth",
            "--challenge-in",
            ch_path.to_str().unwrap(),
            "--out",
            tok_path.to_str().unwrap(),
            "--okta-base-url",
            &base,
        ])
        .output()
        .await
        .unwrap();
    assert!(step2.status.success(), "step2 stderr: {}", String::from_utf8_lossy(&step2.stderr));
    assert!(!ch_path.exists());
    assert_eq!(load_token_file(&tok_path).unwrap().id_token, fresh_jwt);

    // 2. Standalone stdio MCP server round-trip
    let mut child = tokio::process::Command::new(exe)
        .args([
            "mcp",
            "--token-file",
            tok_path.to_str().unwrap(),
            "--api-base-url",
            &format!("{base}/api"),
            "--okta-base-url",
            &base,
            "--lookback-days",
            "3",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();

    async fn send_recv(
        stdin: &mut tokio::process::ChildStdin,
        stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
        req: Value,
    ) -> Value {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        let resp_line = timeout(Duration::from_secs(5), stdout.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        serde_json::from_str::<Value>(&resp_line).unwrap()
    }

    let init = send_recv(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
    )
    .await;
    assert_eq!(init["result"]["serverInfo"]["name"], "iec-mcp");

    let list = send_recv(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 3);

    let status_resp = send_recv(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"iec_status","arguments":{"lookback_days":3}}}),
    )
    .await;
    let status_text = status_resp["result"]["content"][0]["text"].as_str().unwrap();
    let status_val: Value = serde_json::from_str(status_text).unwrap();
    assert_eq!(status_val["currency"], "ILS");
    assert_eq!(status_val["monthly_kwh"], 1514.741);
    assert_eq!(status_val["latest_meter_reading_kwh"], 8245.065);

    let csv_resp = send_recv(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"iec_intervals","arguments":{"lookback_days":2,"format":"csv"}}}),
    )
    .await;
    let csv_text = csv_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(csv_text.starts_with("at_utc,at_local_il,consumption_kwh,backstream_kwh\n"));

    let cmp_resp = send_recv(
        &mut stdin,
        &mut stdout,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"iec_compare_suppliers","arguments":{"lookback_days":2}}}),
    )
    .await;
    let cmp_text = cmp_resp["result"]["content"][0]["text"].as_str().unwrap();
    let cmp_val: Value = serde_json::from_str(cmp_text).unwrap();
    assert_eq!(cmp_val["currency"], "ILS");
    assert!(cmp_val["plans"].as_array().unwrap().len() >= 5);

    // Zero-PII invariant across every MCP output!
    for pii in [MOCK_USER_ID, MOCK_BP_NUMBER, MOCK_CONTRACT_ID, MOCK_METER_SERIAL] {
        assert!(!status_text.contains(pii), "PII '{pii}' leaked in iec_status");
        assert!(!csv_text.contains(pii), "PII '{pii}' leaked in iec_intervals");
        assert!(!cmp_text.contains(pii), "PII '{pii}' leaked in iec_compare_suppliers");
    }

    drop(stdin);
    let exit = timeout(Duration::from_secs(3), child.wait()).await.unwrap().unwrap();
    assert!(exit.success());
    srv.abort();
}

#[test]
fn egress_blocks_imds_plaintext_wan_and_undeclared_hosts() {
    let p = EgressPolicy::allow_default_iec();
    assert!(p.check_url("https://iecapi.iec.co.il/api/customer").is_ok());
    assert!(p.check_url("http://127.0.0.1:8080/api").is_ok());
    let imds_url = format!("http://{}.{}.{}.{}/latest/meta-data/", 169, 254, 169, 254);
    assert!(p.check_url(&imds_url).is_err());
    assert!(p.check_url("https://metadata.google.internal/").is_err());
    assert!(p.check_url("http://iecapi.iec.co.il/api/customer").is_err());
    assert!(p.check_url("https://evil.example.com/api").is_err());
}

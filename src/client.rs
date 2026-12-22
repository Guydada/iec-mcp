//! Hardened IEC REST HTTP client (`py-iec-api` 0.5.18 endpoint surface) with fail-closed
//! `strict_local` + `allowed_cloud_hosts` egress enforcement, single-flight Okta refresh,
//! bounded transient retry/backoff, 12h metadata TTL caching, and immutable completed-day caching.
//!
//! INVARIANT: Uses `Client::builder().no_proxy().http1_only().redirect(Policy::none())` so system
//! proxies or HTTP redirects can never bypass the egress allowlist.
//! INVARIANT: Concurrent 401 responses share a single-flight Okta refresh lock (`force_refresh`)
//! so rotating single-use refresh tokens are never double-spent.
//! INVARIANT: Never prints Authorization headers, IDs, contract numbers, or meter serials.

use crate::auth::{
    AuthError, DEFAULT_CLIENT_ID, DEFAULT_OKTA_BASE_URL, DEFAULT_REDIRECT_URI, IecToken,
    refresh_iec_token, save_token_file_atomic,
};
use crate::model::{
    EnergyInterval, EstimatedBillBreakdown, FutureConsumptionSummary, IecTelemetrySnapshot,
    InvoiceSummary, TariffSchedule, calculate_estimated_bill, decode_remote_reading,
    infer_resolution_seconds,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use chrono_tz::Asia::Jerusalem;
use crate::egress::EgressPolicy;
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Mutex;

pub const DEFAULT_API_BASE_URL: &str = "https://iecapi.iec.co.il/api";
pub const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 45;
const DEFAULT_RETRY_ATTEMPTS: usize = 3;
const PROACTIVE_REFRESH_LEEWAY_SECS: i64 = 600;
const METADATA_CACHE_TTL: Duration = Duration::from_secs(12 * 3600);
const MAX_CACHED_COMPLETED_DAYS: usize = 31;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("egress policy blocked target: {0}")]
    EgressBlocked(String),
    #[error("HTTP request failed: {0}")]
    Http(String),
    #[error("IEC API returned status {status}: {detail}")]
    ApiStatus { status: u16, detail: String },
    #[error("IEC authentication rejected (re-auth required): {0}")]
    AuthPermanent(String),
    #[error("IEC authentication temporarily unavailable: {0}")]
    AuthTransient(String),
    #[error("IEC response parse error: {0}")]
    Parse(String),
}

impl ClientError {
    pub fn is_permanent_auth(&self) -> bool {
        matches!(self, Self::AuthPermanent(_))
    }

    pub fn is_transient(&self) -> bool {
        match self {
            Self::Http(_) | Self::AuthTransient(_) => true,
            Self::ApiStatus { status, .. } => is_transient_status(*status),
            Self::EgressBlocked(_) | Self::AuthPermanent(_) | Self::Parse(_) => false,
        }
    }
}

fn is_transient_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

fn map_auth_error(err: AuthError) -> ClientError {
    match err {
        AuthError::EgressBlocked(m) => ClientError::EgressBlocked(m),
        AuthError::Permanent(m) => ClientError::AuthPermanent(m),
        AuthError::Transient(m) | AuthError::Http(m) => ClientError::AuthTransient(m),
        other => ClientError::AuthPermanent(other.to_string()),
    }
}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub api_base_url: String,
    pub okta_base_url: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub timeout_seconds: u64,
    pub retry_base_delay_ms: u64,
    pub token_file: Option<PathBuf>,
    pub egress: EgressPolicy,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            api_base_url: DEFAULT_API_BASE_URL.into(),
            okta_base_url: DEFAULT_OKTA_BASE_URL.into(),
            client_id: DEFAULT_CLIENT_ID.into(),
            redirect_uri: DEFAULT_REDIRECT_URI.into(),
            timeout_seconds: DEFAULT_HTTP_TIMEOUT_SECS,
            retry_base_delay_ms: 500,
            token_file: None,
            egress: EgressPolicy::allow_default_iec(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PollSelector {
    pub bp_number: Option<String>,
    pub contract_id: Option<String>,
    pub meter_serial: Option<String>,
    pub meter_code: Option<String>,
    /// Resolution for interval fetch: `1` = Daily (15-min/hourly slots for one day), `2` = Weekly, `3` = Monthly.
    pub resolution: u8,
    /// Number of trailing calendar days to fetch when `resolution == 1` (`1..=14`, default `7`).
    pub lookback_days: u32,
}

#[derive(Debug, Clone)]
pub struct ContractRecord {
    pub contract_id: String,
    pub smart_meter: bool,
    pub is_domestic: bool,
    pub status: i64,
    pub producer_type: i64,
}

#[derive(Debug, Clone)]
pub struct MeterDevice {
    pub device_number: String,
    pub device_code: String,
    pub meter_kind: String,
    pub is_active: bool,
}

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub phase: u32,
    pub representative_size: String,
    pub last_mr_kwh: Option<f64>,
    pub last_mr_date: Option<NaiveDate>,
}

#[derive(Debug, Clone)]
struct TimedEntry<T> {
    value: T,
    fetched_at: Instant,
}

impl<T: Clone> TimedEntry<T> {
    fn fresh(&self, ttl: Duration) -> Option<T> {
        (self.fetched_at.elapsed() < ttl).then(|| self.value.clone())
    }
}

#[derive(Debug, Default)]
struct ClientCache {
    bp_number: Option<TimedEntry<String>>,
    contracts: Option<TimedEntry<Vec<ContractRecord>>>,
    devices: BTreeMap<String, TimedEntry<Vec<MeterDevice>>>,
    connection_info: BTreeMap<String, TimedEntry<ConnectionInfo>>,
    tariff: Option<TimedEntry<TariffSchedule>>,
    /// Immutable completed past-day intervals (`date <= today_il - 2d` with a full day of rows).
    /// Keyed by `(contract_id_norm, serial_norm, date)` to stay isolated across meters.
    completed_days: BTreeMap<(String, String, NaiveDate), Vec<EnergyInterval>>,
    /// Monotonic meter-reading watermark per `(contract_id_norm, serial_norm)` to prevent fake
    /// consumption spikes when IEC temporarily omits `totalImport` (upstream PR #608 / issue #603).
    max_meter_reading: BTreeMap<(String, String), (f64, Option<NaiveDate>)>,
}

impl ClientCache {
    fn insert_completed_day(
        &mut self,
        contract: &str,
        serial: &str,
        day: NaiveDate,
        intervals: Vec<EnergyInterval>,
    ) {
        self.completed_days.insert(
            (normalize_numeric(contract), normalize_numeric(serial), day),
            intervals,
        );
        while self.completed_days.len() > MAX_CACHED_COMPLETED_DAYS {
            if let Some(oldest_key) = self.completed_days.keys().next().cloned() {
                self.completed_days.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    fn get_completed_day(
        &self,
        contract: &str,
        serial: &str,
        day: NaiveDate,
    ) -> Option<Vec<EnergyInterval>> {
        self.completed_days
            .get(&(normalize_numeric(contract), normalize_numeric(serial), day))
            .cloned()
    }

    fn update_monotonic_reading(
        &mut self,
        contract: &str,
        serial: &str,
        candidate: Option<(f64, Option<NaiveDate>)>,
    ) -> Option<(f64, Option<NaiveDate>)> {
        let key = (normalize_numeric(contract), normalize_numeric(serial));
        let prev = self.max_meter_reading.get(&key).cloned();
        let best = match (prev, candidate) {
            (Some((pv, pd)), Some((cv, cd))) => {
                if cv >= pv {
                    Some((cv, cd.or(pd)))
                } else {
                    Some((pv, pd))
                }
            }
            (None, Some(c)) => Some(c),
            (Some(p), None) => Some(p),
            (None, None) => None,
        };
        if let Some(ref b) = best {
            self.max_meter_reading.insert(key, b.clone());
        }
        best
    }
}

/// Build the hardened reqwest client shared across auth & data requests.
pub fn build_hardened_http_client(timeout_seconds: u64) -> Result<reqwest::Client, ClientError> {
    let clamped = timeout_seconds.clamp(1, 90);
    reqwest::Client::builder()
        .no_proxy()
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(clamped.min(15)))
        .timeout(Duration::from_secs(clamped))
        .build()
        .map_err(|e| ClientError::Http(format!("http client init failed: {e}")))
}

fn iec_base_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("accept", HeaderValue::from_static("application/json, text/plain, */*"));
    headers.insert("accept-language", HeaderValue::from_static("en,he;q=0.9"));
    headers.insert("dnt", HeaderValue::from_static("1"));
    headers.insert("origin", HeaderValue::from_static("https://www.iec.co.il"));
    headers.insert("referer", HeaderValue::from_static("https://www.iec.co.il/"));
    headers.insert("x-iec-idt", HeaderValue::from_static("1"));
    headers.insert("x-iec-webview", HeaderValue::from_static("1"));
    headers.insert(
        "user-agent",
        HeaderValue::from_static(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
        ),
    );
    headers
}

pub struct IecClient {
    http: reqwest::Client,
    opts: ClientOptions,
    token: Arc<Mutex<IecToken>>,
    cache: Arc<Mutex<ClientCache>>,
}

impl IecClient {
    pub fn new(opts: ClientOptions, token: IecToken) -> Result<Self, ClientError> {
        let http = build_hardened_http_client(opts.timeout_seconds)?;
        Ok(Self {
            http,
            opts,
            token: Arc::new(Mutex::new(token)),
            cache: Arc::new(Mutex::new(ClientCache::default())),
        })
    }

    fn url(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.opts.api_base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }

    fn retry_delay(&self, attempt: usize) -> Duration {
        let base = self.opts.retry_base_delay_ms.max(1);
        let mult = 1u64 << attempt.min(3);
        // Small deterministic jitter from subsec millis to avoid lockstep retries.
        let jitter = (Utc::now().timestamp_subsec_millis() % 100) as u64;
        Duration::from_millis(base.saturating_mul(mult).saturating_add(jitter.min(base)))
    }

    async fn refresh_locked(&self, guard: &mut IecToken) -> Result<String, ClientError> {
        let mut last_err: Option<ClientError> = None;
        for attempt in 0..DEFAULT_RETRY_ATTEMPTS {
            match refresh_iec_token(
                &self.http,
                &self.opts.egress,
                &self.opts.okta_base_url,
                &self.opts.client_id,
                &self.opts.redirect_uri,
                guard,
            )
            .await
            {
                Ok(refreshed) => {
                    if let Some(ref path) = self.opts.token_file {
                        let _ = save_token_file_atomic(path, &refreshed);
                    }
                    *guard = refreshed;
                    return Ok(guard.id_token.clone());
                }
                Err(err) => {
                    let mapped = map_auth_error(err);
                    // NEVER retry a permanent Okta 400/401/403 (would risk double-spending or
                    // triggering account lockouts); only retry transient network/5xx/429 errors.
                    if !mapped.is_transient() || attempt + 1 == DEFAULT_RETRY_ATTEMPTS {
                        return Err(mapped);
                    }
                    last_err = Some(mapped);
                    tokio::time::sleep(self.retry_delay(attempt)).await;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ClientError::AuthTransient("refresh exhausted".into())))
    }

    /// Proactively ensure the Okta JWT is fresh (refreshing with 10-minute leeway) and persist
    /// any rotated `refresh_token` atomically before expiry.
    pub async fn ensure_fresh_token(&self) -> Result<(), ClientError> {
        let _ = self.current_id_token().await?;
        Ok(())
    }

    async fn current_id_token(&self) -> Result<String, ClientError> {
        let now = Utc::now().timestamp();
        let mut guard = self.token.lock().await;
        if guard.needs_refresh(now, PROACTIVE_REFRESH_LEEWAY_SECS)
            && !guard.refresh_token.is_empty()
        {
            return self.refresh_locked(&mut guard).await;
        }
        if guard.id_token.trim().is_empty() {
            return Err(ClientError::AuthPermanent("missing IEC id_token".into()));
        }
        Ok(guard.id_token.clone())
    }

    /// Single-flight `401` recovery: if another concurrent request already rotated the token past
    /// `stale_id_token`, reuse the new token without calling Okta again!
    async fn force_refresh(&self, stale_id_token: &str) -> Result<String, ClientError> {
        let now = Utc::now().timestamp();
        let mut guard = self.token.lock().await;
        if !guard.id_token.is_empty()
            && guard.id_token != stale_id_token
            && !guard.needs_refresh(now, 60)
        {
            return Ok(guard.id_token.clone());
        }
        self.refresh_locked(&mut guard).await
    }

    async fn get_public_json(&self, path: &str) -> Result<Value, ClientError> {
        let full_url = self.url(path);
        self.opts
            .egress
            .check_url_with_dns(&full_url)
            .await
            .map_err(ClientError::EgressBlocked)?;

        let mut last_err = None;
        for attempt in 0..DEFAULT_RETRY_ATTEMPTS {
            let send_res = self
                .http
                .get(&full_url)
                .headers(iec_base_headers())
                .send()
                .await;
            let resp = match send_res {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(ClientError::Http(e.to_string()));
                    if attempt + 1 < DEFAULT_RETRY_ATTEMPTS {
                        tokio::time::sleep(self.retry_delay(attempt)).await;
                        continue;
                    }
                    return Err(last_err.unwrap());
                }
            };
            let status = resp.status().as_u16();
            let text = match resp.text().await {
                Ok(t) => t,
                Err(e) => {
                    last_err = Some(ClientError::Http(e.to_string()));
                    if attempt + 1 < DEFAULT_RETRY_ATTEMPTS {
                        tokio::time::sleep(self.retry_delay(attempt)).await;
                        continue;
                    }
                    return Err(last_err.unwrap());
                }
            };
            if (200..300).contains(&status) {
                return serde_json::from_str(&text)
                    .map_err(|e| ClientError::Parse(format!("GET {path} JSON: {e}")));
            }
            let err = ClientError::ApiStatus {
                status,
                detail: format!("GET {path} failed"),
            };
            if is_transient_status(status) && attempt + 1 < DEFAULT_RETRY_ATTEMPTS {
                last_err = Some(err);
                tokio::time::sleep(self.retry_delay(attempt)).await;
                continue;
            }
            return Err(err);
        }
        Err(last_err.unwrap_or_else(|| ClientError::Http(format!("GET {path} failed"))))
    }

    async fn send_authed_json(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ClientError> {
        let full_url = self.url(path);
        self.opts
            .egress
            .check_url_with_dns(&full_url)
            .await
            .map_err(ClientError::EgressBlocked)?;

        let mut id_token = self.current_id_token().await?;
        let mut refreshed_on_401 = false;
        let mut last_err: Option<ClientError> = None;

        for attempt in 0..DEFAULT_RETRY_ATTEMPTS {
            let mut req = self
                .http
                .request(method.clone(), &full_url)
                .headers(iec_base_headers())
                .header("authorization", format!("{} {}", "Bearer", id_token));
            if let Some(payload) = body {
                req = req
                    .header("content-type", "application/json")
                    .body(payload.to_string());
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    let err = ClientError::Http(e.to_string());
                    if attempt + 1 < DEFAULT_RETRY_ATTEMPTS {
                        last_err = Some(err);
                        tokio::time::sleep(self.retry_delay(attempt)).await;
                        continue;
                    }
                    return Err(err);
                }
            };
            let status = resp.status().as_u16();
            if status == 401 {
                if !refreshed_on_401 {
                    refreshed_on_401 = true;
                    id_token = self.force_refresh(&id_token).await?;
                    // Retry immediately with the refreshed token (without consuming transient retries).
                    let mut retry_req = self
                        .http
                        .request(method.clone(), &full_url)
                        .headers(iec_base_headers())
                        .header("authorization", format!("{} {}", "Bearer", id_token));
                    if let Some(payload) = body {
                        retry_req = retry_req
                            .header("content-type", "application/json")
                            .body(payload.to_string());
                    }
                    let retry_resp = retry_req
                        .send()
                        .await
                        .map_err(|e| ClientError::Http(e.to_string()))?;
                    let retry_status = retry_resp.status().as_u16();
                    let retry_text = retry_resp
                        .text()
                        .await
                        .map_err(|e| ClientError::Http(e.to_string()))?;
                    if retry_status == 401 {
                        return Err(ClientError::AuthPermanent(
                            "IEC API rejected refreshed token (HTTP 401)".into(),
                        ));
                    }
                    if (200..300).contains(&retry_status) {
                        return serde_json::from_str(&retry_text)
                            .map_err(|e| ClientError::Parse(format!("{method} {path} JSON: {e}")));
                    }
                    let err = ClientError::ApiStatus {
                        status: retry_status,
                        detail: format!("{method} {path} failed"),
                    };
                    if is_transient_status(retry_status) && attempt + 1 < DEFAULT_RETRY_ATTEMPTS {
                        last_err = Some(err);
                        tokio::time::sleep(self.retry_delay(attempt)).await;
                        continue;
                    }
                    return Err(err);
                }
                return Err(ClientError::AuthPermanent(
                    "IEC API rejected refreshed token (HTTP 401)".into(),
                ));
            }
            let text = match resp.text().await {
                Ok(t) => t,
                Err(e) => {
                    let err = ClientError::Http(e.to_string());
                    if attempt + 1 < DEFAULT_RETRY_ATTEMPTS {
                        last_err = Some(err);
                        tokio::time::sleep(self.retry_delay(attempt)).await;
                        continue;
                    }
                    return Err(err);
                }
            };
            if (200..300).contains(&status) {
                return serde_json::from_str(&text)
                    .map_err(|e| ClientError::Parse(format!("{method} {path} JSON: {e}")));
            }
            let err = ClientError::ApiStatus {
                status,
                detail: format!("{method} {path} failed"),
            };
            if is_transient_status(status) && attempt + 1 < DEFAULT_RETRY_ATTEMPTS {
                last_err = Some(err);
                tokio::time::sleep(self.retry_delay(attempt)).await;
                continue;
            }
            return Err(err);
        }
        Err(last_err.unwrap_or_else(|| ClientError::Http(format!("{method} {path} failed"))))
    }

    fn unwrap_descriptor<'a>(val: &'a Value, path: &str) -> Result<&'a Value, ClientError> {
        if let Some(desc) = val.get("reponseDescriptor").or_else(|| val.get("responseDescriptor")) {
            let ok = desc
                .get("isSuccess")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let data = val.get("data");
            if !ok && data.is_none_or(Value::is_null) {
                let code = desc
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                return Err(ClientError::ApiStatus {
                    status: 502,
                    detail: format!("{path} descriptor error code={code}"),
                });
            }
            if let Some(d) = data
                && !d.is_null()
            {
                return Ok(d);
            }
        }
        Ok(val)
    }

    pub async fn get_customer_bp(&self) -> Result<String, ClientError> {
        if let Some(bp) = self
            .cache
            .lock()
            .await
            .bp_number
            .as_ref()
            .and_then(|e| e.fresh(METADATA_CACHE_TTL))
        {
            return Ok(bp);
        }
        let v = self
            .send_authed_json(reqwest::Method::GET, "customer", None)
            .await?;
        let bp = v
            .get("bpNumber")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| ClientError::Parse("customer response missing bpNumber".into()))?;
        self.cache.lock().await.bp_number = Some(TimedEntry {
            value: bp.clone(),
            fetched_at: Instant::now(),
        });
        Ok(bp)
    }

    pub async fn get_contracts(&self, bp_number: &str) -> Result<Vec<ContractRecord>, ClientError> {
        if let Some(contracts) = self
            .cache
            .lock()
            .await
            .contracts
            .as_ref()
            .and_then(|e| e.fresh(METADATA_CACHE_TTL))
        {
            return Ok(contracts);
        }
        let path = format!("customer/contract/{}", normalize_numeric(bp_number));
        let v = self
            .send_authed_json(reqwest::Method::GET, &path, None)
            .await?;
        let data = Self::unwrap_descriptor(&v, &path)?;
        let arr = data
            .get("contracts")
            .and_then(Value::as_array)
            .ok_or_else(|| ClientError::Parse("contracts response missing contracts[]".into()))?;
        let mut out = Vec::with_capacity(arr.len());
        for c in arr {
            let Some(cid) = c.get("contractId").and_then(Value::as_str) else {
                continue;
            };
            out.push(ContractRecord {
                contract_id: cid.trim().to_string(),
                smart_meter: c.get("smartMeter").and_then(Value::as_bool).unwrap_or(false),
                is_domestic: c.get("isDomestic").and_then(Value::as_bool).unwrap_or(true),
                status: c.get("status").and_then(Value::as_i64).unwrap_or(1),
                producer_type: c.get("producerType").and_then(Value::as_i64).unwrap_or(0),
            });
        }
        self.cache.lock().await.contracts = Some(TimedEntry {
            value: out.clone(),
            fetched_at: Instant::now(),
        });
        Ok(out)
    }

    pub async fn get_devices(
        &self,
        contract_id: &str,
        producer_type: i64,
    ) -> Result<Vec<MeterDevice>, ClientError> {
        let cid = normalize_numeric(contract_id);
        if let Some(devs) = self
            .cache
            .lock()
            .await
            .devices
            .get(&cid)
            .and_then(|e| e.fresh(METADATA_CACHE_TTL))
        {
            return Ok(devs);
        }
        // WHY: Skip `DeviceIn/{cid}` — IEC requires a browser `RecaptchaToken` header on it and
        // rejects server calls with HTTP 400. `Device/{cid}` returns the active meters directly.
        let path = format!("Device/{cid}");
        let v = self
            .send_authed_json(reqwest::Method::GET, &path, None)
            .await?;
        let arr = v
            .as_array()
            .ok_or_else(|| ClientError::Parse("Device response is not an array".into()))?;
        let default_kind = if producer_type == 1 {
            "Backstream"
        } else {
            "Consumption"
        };
        let parsed = parse_device_array(arr, default_kind);
        if !parsed.is_empty() {
            self.cache.lock().await.devices.insert(
                cid,
                TimedEntry {
                    value: parsed.clone(),
                    fetched_at: Instant::now(),
                },
            );
        }
        Ok(parsed)
    }

    pub async fn get_connection_info(
        &self,
        bp_number: &str,
        contract_id: &str,
        device_number: Option<&str>,
    ) -> Option<ConnectionInfo> {
        let cid = normalize_numeric(contract_id);
        let cache_key = format!(
            "{cid}:{}",
            device_number.map(normalize_numeric).unwrap_or_default()
        );
        if let Some(info) = self
            .cache
            .lock()
            .await
            .connection_info
            .get(&cache_key)
            .and_then(|e| e.fresh(METADATA_CACHE_TTL))
        {
            return Some(info);
        }

        // Preferred live endpoint: `GET Device/{contract_id}/{device_number}` returns both
        // `connectionSize` and `lastMR`/`lastMRDate` in ~1s. Fall back to `Device/{bp}/{cid}`.
        let mut paths = Vec::new();
        if let Some(dev_num) = device_number.filter(|s| !s.trim().is_empty()) {
            paths.push(format!("Device/{cid}/{}", dev_num.trim()));
        }
        paths.push(format!("Device/{}/{}", normalize_numeric(bp_number), cid));

        for path in paths {
            let Ok(v) = self
                .send_authed_json(reqwest::Method::GET, &path, None)
                .await
            else {
                continue;
            };
            let Ok(data) = Self::unwrap_descriptor(&v, &path) else {
                continue;
            };
            let Some(counter) = data
                .get("counterDevices")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
            else {
                continue;
            };
            let Some(cs) = counter.get("connectionSize") else {
                continue;
            };
            let phase = cs.get("phase").and_then(Value::as_u64).unwrap_or(1) as u32;
            let Some(rep) = cs
                .get("representativeConnectionSize")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let last_mr_kwh = counter
                .get("lastMR")
                .and_then(|v| {
                    v.as_f64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
                })
                .filter(|n| n.is_finite() && *n > 0.0);
            let last_mr_date = counter
                .get("lastMRDate")
                .and_then(Value::as_str)
                .and_then(parse_date_flexible);
            let info = ConnectionInfo {
                phase,
                representative_size: rep.to_string(),
                last_mr_kwh,
                last_mr_date,
            };
            self.cache.lock().await.connection_info.insert(
                cache_key,
                TimedEntry {
                    value: info.clone(),
                    fetched_at: Instant::now(),
                },
            );
            return Some(info);
        }
        None
    }

    pub async fn get_last_meter_reading(
        &self,
        bp_number: &str,
        contract_id: &str,
        active_serial: Option<&str>,
    ) -> Option<(f64, Option<NaiveDate>)> {
        let path = format!(
            "Device/LastMeterReading/{}/{}",
            normalize_numeric(contract_id),
            normalize_numeric(bp_number)
        );
        let v = self
            .send_authed_json(reqwest::Method::GET, &path, None)
            .await
            .ok()?;
        let data = Self::unwrap_descriptor(&v, &path).ok()?;
        let meters = data.get("lastMeters")?.as_array()?;
        // WHY: Replaced meters stay in `lastMeters[]` (e.g. old mechanical meter at index 0,
        // new smart meter at index 1). Match active serial first and sort readings newest-first.
        let wanted_norm = active_serial.map(normalize_numeric);
        let chosen_meter = wanted_norm
            .as_deref()
            .and_then(|want| {
                meters.iter().find(|m| {
                    m.get("serialNumber")
                        .and_then(Value::as_str)
                        .is_some_and(|s| normalize_numeric(s) == want)
                })
            })
            .or_else(|| meters.first())?;
        let readings = chosen_meter.get("meterReadings")?.as_array()?;
        let mut parsed: Vec<(f64, Option<NaiveDate>)> = readings
            .iter()
            .filter_map(|r| {
                let val = r
                    .get("reading")
                    .and_then(Value::as_f64)
                    .filter(|n| n.is_finite() && *n >= 0.0)?;
                let dt = r
                    .get("readingDate")
                    .and_then(Value::as_str)
                    .and_then(parse_date_flexible);
                Some((val, dt))
            })
            .collect();
        parsed.sort_by(|a, b| b.1.cmp(&a.1));
        parsed.into_iter().next()
    }

    pub async fn get_latest_invoice(
        &self,
        bp_number: &str,
        contract_id: &str,
    ) -> Option<InvoiceSummary> {
        let path = format!(
            "BillingCollection/invoices/{}/{}",
            normalize_numeric(contract_id),
            normalize_numeric(bp_number)
        );
        let v = self
            .send_authed_json(reqwest::Method::GET, &path, None)
            .await
            .ok()?;
        let data = Self::unwrap_descriptor(&v, &path).ok()?;
        let invoices = data.get("invoices")?.as_array()?;
        let mut electric: Vec<&Value> = invoices
            .iter()
            .filter(|inv| inv.get("documentID").and_then(Value::as_str) == Some("1"))
            .collect();
        if electric.is_empty() {
            return None;
        }
        electric.sort_by(|a, b| {
            let da = a.get("fullDate").and_then(Value::as_str).unwrap_or("");
            let db = b.get("fullDate").and_then(Value::as_str).unwrap_or("");
            db.cmp(da)
        });
        let latest = electric[0];
        let amount_origin = latest.get("amountOrigin").and_then(Value::as_f64).unwrap_or(0.0);
        let amount_to_pay = latest.get("amountToPay").and_then(Value::as_f64).unwrap_or(0.0);
        let amount_paid = latest.get("amountPaid").and_then(Value::as_f64).unwrap_or(0.0);
        let consumption = latest.get("consumption").and_then(Value::as_f64).unwrap_or(0.0);
        let days_period = latest
            .get("daysPeriod")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
            })
            .unwrap_or(0) as u32;
        let first_mr = latest
            .get("meterReadings")
            .and_then(Value::as_array)
            .and_then(|a| a.first());
        let last_reading_kwh = first_mr.and_then(|m| m.get("reading")).and_then(Value::as_f64);
        let last_reading_date = first_mr
            .and_then(|m| m.get("readingDate"))
            .and_then(Value::as_str)
            .and_then(parse_date_flexible);

        Some(InvoiceSummary {
            amount_origin_ils: amount_origin,
            amount_to_pay_ils: amount_to_pay,
            amount_paid_ils: amount_paid,
            consumption_kwh: consumption,
            days_period,
            full_date: latest
                .get("fullDate")
                .and_then(Value::as_str)
                .and_then(parse_date_flexible),
            from_date: latest
                .get("fromDate")
                .and_then(Value::as_str)
                .and_then(parse_date_flexible),
            to_date: latest
                .get("toDate")
                .and_then(Value::as_str)
                .and_then(parse_date_flexible),
            due_date: latest
                .get("lastDate")
                .and_then(Value::as_str)
                .and_then(parse_date_flexible),
            is_paid: amount_to_pay == 0.0,
            last_reading_kwh,
            last_reading_date,
        })
    }

    pub async fn get_tariffs(
        &self,
        connection: Option<&ConnectionInfo>,
    ) -> Result<TariffSchedule, ClientError> {
        if let Some(cached) = self
            .cache
            .lock()
            .await
            .tariff
            .as_ref()
            .and_then(|e| e.fresh(METADATA_CACHE_TTL))
        {
            return Ok(cached);
        }
        let gadget = self
            .get_public_json("content/he-IL/calculators/gadget")
            .await?;
        let rates = gadget
            .get("gadget_Calculator_Rates")
            .ok_or_else(|| {
                ClientError::Parse("gadget response missing gadget_Calculator_Rates".into())
            })?;
        let home_rate = rates
            .get("homeRate")
            .and_then(Value::as_f64)
            .filter(|n| n.is_finite() && *n > 0.0)
            .ok_or_else(|| ClientError::Parse("gadget response missing valid homeRate".into()))?;
        let vat = rates
            .get("vat")
            .and_then(Value::as_f64)
            .filter(|n| n.is_finite() && *n >= 0.0)
            .unwrap_or(18.0);
        let kwh_tariff_ils = home_rate * (1.0 + vat / 100.0);

        let mut schedule = TariffSchedule {
            kwh_tariff_ils,
            vat_pct: Some(vat),
            kva_tariff_ils: None,
            distribution_tariff_ils: None,
            delivery_tariff_ils: None,
            power_size_kva: None,
        };

        if let Ok(table) = self
            .get_public_json("content/he-IL/content/tariffs/contentpages/homeelectricitytariff")
            .await
        {
            let is_3p = connection.is_some_and(|c| c.phase == 3);
            let row_idx = if is_3p { 2 } else { 1 };
            schedule.distribution_tariff_ils = decode_b64_table_f64(&table, 2, row_idx, 2);
            schedule.delivery_tariff_ils = decode_b64_table_f64(&table, 3, row_idx, 2);
            schedule.kva_tariff_ils = decode_b64_table_f64(&table, 5, 1, 2);
        }

        if let Some(conn) = connection
            && let Ok(period) = self.get_public_json("content/he-IL/calculators/period").await
            && let Some(ps) = period
                .pointer("/period_Calculator_Rates/connectionToPowerSize")
                .and_then(|m| m.get(&conn.representative_size))
                .and_then(Value::as_f64)
        {
            schedule.power_size_kva = Some(ps);
        }

        self.cache.lock().await.tariff = Some(TimedEntry {
            value: schedule.clone(),
            fetched_at: Instant::now(),
        });
        Ok(schedule)
    }

    pub async fn fetch_remote_reading_raw(
        &self,
        contract_id: &str,
        device: &MeterDevice,
        from_date: NaiveDate,
        last_invoice_date: NaiveDate,
        resolution: u8,
    ) -> Result<Value, ClientError> {
        let cid = normalize_numeric(contract_id);
        let path = format!("Consumption/RemoteReadingRange/{cid}");
        let primary_kind = normalize_meter_kind_param(&device.meter_kind);
        let build_body = |kind: &str| {
            json!({
                "contractNumber": cid,
                "lastInvoiceDate": last_invoice_date.format("%Y-%m-%d").to_string(),
                "fromDate": from_date.format("%Y-%m-%d").to_string(),
                "resolution": resolution,
                "smartMetersList": [{
                    "meterKind": kind,
                    "meterCode": device.device_code,
                    "meterSerial": device.device_number,
                }]
            })
        };
        match self
            .send_authed_json(reqwest::Method::POST, &path, Some(&build_body(primary_kind)))
            .await
        {
            Ok(v) => Ok(v),
            Err(err) if primary_kind == "Backstream" && !err.is_permanent_auth() => {
                // Graceful fallback: some accounts report `producerType == 1` on the contract
                // without a bidirectional register; retry with `"Consumption"`.
                self.send_authed_json(
                    reqwest::Method::POST,
                    &path,
                    Some(&build_body("Consumption")),
                )
                .await
            }
            Err(err) => Err(err),
        }
    }

    /// Execute one complete read-only IEC telemetry poll, returning a strictly PII-free snapshot.
    pub async fn fetch_snapshot(
        &self,
        selector: &PollSelector,
        now_utc: DateTime<Utc>,
    ) -> Result<IecTelemetrySnapshot, ClientError> {
        let bp = match selector.bp_number.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(v) => normalize_numeric(v),
            None => normalize_numeric(&self.get_customer_bp().await?),
        };
        let contracts = self.get_contracts(&bp).await?;
        let contract = if let Some(wanted) = selector.contract_id.as_deref() {
            let norm = normalize_numeric(wanted);
            contracts
                .into_iter()
                .find(|c| normalize_numeric(&c.contract_id) == norm)
                .ok_or_else(|| {
                    ClientError::Parse("configured IEC contract not found on account".into())
                })?
        } else {
            contracts
                .iter()
                .find(|c| c.status == 1 && c.smart_meter && c.is_domestic)
                .or_else(|| contracts.iter().find(|c| c.status == 1))
                .or_else(|| contracts.first())
                .cloned()
                .ok_or_else(|| ClientError::Parse("no IEC contracts found on account".into()))?
        };

        let devices = if contract.smart_meter {
            self.get_devices(&contract.contract_id, contract.producer_type)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let selected_device = select_device(&devices, selector).cloned();

        let conn_info = self
            .get_connection_info(
                &bp,
                &contract.contract_id,
                selected_device.as_ref().map(|d| d.device_number.as_str()),
            )
            .await;
        let tariff = self.get_tariffs(conn_info.as_ref()).await?;
        let last_invoice = self.get_latest_invoice(&bp, &contract.contract_id).await;
        // Prefer fast `Device/{cid}/{dev_num}.lastMR` when present; fall back to `LastMeterReading`
        // matched strictly by active meter serial.
        let last_meter_api = if let Some(ref ci) = conn_info
            && let Some(mr) = ci.last_mr_kwh
        {
            Some((mr, ci.last_mr_date))
        } else {
            self.get_last_meter_reading(
                &bp,
                &contract.contract_id,
                selected_device.as_ref().map(|d| d.device_number.as_str()),
            )
            .await
        };

        let mut all_intervals = Vec::new();
        let mut latest_future: Option<FutureConsumptionSummary> = None;
        let mut has_backstream = false;
        let mut period_consumption_kwh = None;
        let mut period_backstream_kwh = None;
        let mut monthly_kwh_from_api = None;

        let today_il = now_utc.with_timezone(&Jerusalem).date_naive();

        if let Some(ref device) = selected_device {
            let last_inv_date = last_invoice
                .as_ref()
                .and_then(InvoiceSummary::remote_reading_last_invoice_date)
                .unwrap_or_else(|| NaiveDate::from_ymd_opt(2000, 1, 1).unwrap());
            let resolution = if matches!(selector.resolution, 1 | 2 | 3) {
                selector.resolution
            } else {
                1
            };
            let lookback = if resolution == 1 {
                if selector.lookback_days == 0 {
                    7
                } else {
                    selector.lookback_days.clamp(1, 14)
                }
            } else {
                1
            };
            let immutable_cutoff = today_il - ChronoDuration::days(2);
            let mut days_to_fetch = Vec::new();
            for offset in (0..lookback).rev() {
                let target_day = today_il - ChronoDuration::days(i64::from(offset));
                if resolution == 1 && target_day <= immutable_cutoff {
                    let cached_day = self.cache.lock().await.get_completed_day(
                        &contract.contract_id,
                        &device.device_number,
                        target_day,
                    );
                    if let Some(pts) = cached_day {
                        if pts.iter().any(|p| p.backstream_kwh.is_some_and(|b| b > 0.0)) {
                            has_backstream = true;
                        }
                        all_intervals.extend(pts);
                        continue;
                    }
                }
                days_to_fetch.push(target_day);
            }

            // Bounded 3-way concurrency cuts cold 7-day fetch latency ~2.5-3x while single-flight
            // 401 refresh guarantees rotating Okta refresh tokens are never double-spent.
            for batch in days_to_fetch.chunks(3) {
                let f0 = async {
                    match batch.first().copied() {
                        Some(day) => Some((
                            day,
                            self.fetch_remote_reading_raw(
                                &contract.contract_id,
                                device,
                                day,
                                last_inv_date,
                                resolution,
                            )
                            .await,
                        )),
                        None => None,
                    }
                };
                let f1 = async {
                    match batch.get(1).copied() {
                        Some(day) => Some((
                            day,
                            self.fetch_remote_reading_raw(
                                &contract.contract_id,
                                device,
                                day,
                                last_inv_date,
                                resolution,
                            )
                            .await,
                        )),
                        None => None,
                    }
                };
                let f2 = async {
                    match batch.get(2).copied() {
                        Some(day) => Some((
                            day,
                            self.fetch_remote_reading_raw(
                                &contract.contract_id,
                                device,
                                day,
                                last_inv_date,
                                resolution,
                            )
                            .await,
                        )),
                        None => None,
                    }
                };
                let (r0, r1, r2) = tokio::join!(f0, f1, f2);
                for (target_day, res) in [r0, r1, r2].into_iter().flatten() {
                    if let Ok(raw) = res
                        && let Some(decoded) = decode_remote_reading(
                            &raw,
                            &contract.contract_id,
                            &device.device_number,
                            &device.device_code,
                        )
                    {
                        if decoded.has_backstream {
                            has_backstream = true;
                        }
                        if decoded.future.as_ref().is_some_and(|f| {
                            f.total_import_kwh.is_some_and(|v| v > 0.0)
                                || f.future_consumption_kwh.is_some_and(|v| v > 0.0)
                        }) {
                            latest_future = decoded.future;
                        }
                        if decoded.total_consumption_for_period.is_some_and(|v| v > 0.0) {
                            period_consumption_kwh = decoded.total_consumption_for_period;
                        }
                        if decoded.total_backstream_for_period.is_some_and(|v| v > 0.0) {
                            period_backstream_kwh = decoded.total_backstream_for_period;
                        }
                        if resolution == 1
                            && target_day <= immutable_cutoff
                            && is_complete_day(&decoded.intervals)
                        {
                            self.cache.lock().await.insert_completed_day(
                                &contract.contract_id,
                                &device.device_number,
                                target_day,
                                decoded.intervals.clone(),
                            );
                        }
                        all_intervals.extend(decoded.intervals);
                    }
                }
            }

            // Optional full-month MTD query (`resolution = 3`) so `monthly_kwh` reflects the real
            // month-to-date total even when `lookback_days < today_il.day()`.
            if resolution == 1 {
                let first_of_month = NaiveDate::from_ymd_opt(today_il.year(), today_il.month(), 1)
                    .unwrap_or(today_il);
                if let Ok(raw_m) = self
                    .fetch_remote_reading_raw(
                        &contract.contract_id,
                        device,
                        first_of_month,
                        last_inv_date,
                        3,
                    )
                    .await
                    && let Some(decoded_m) = decode_remote_reading(
                        &raw_m,
                        &contract.contract_id,
                        &device.device_number,
                        &device.device_code,
                    )
                {
                    if let Some(tot) = decoded_m.total_consumption_for_period
                        && tot > 0.0
                    {
                        monthly_kwh_from_api = Some(tot);
                    }
                    if latest_future.is_none()
                        && decoded_m.future.as_ref().is_some_and(|f| {
                            f.total_import_kwh.is_some_and(|v| v > 0.0)
                                || f.future_consumption_kwh.is_some_and(|v| v > 0.0)
                        })
                    {
                        latest_future = decoded_m.future;
                    }
                }
            }

            all_intervals.sort_unstable_by_key(|i| i.at);
            all_intervals.dedup_by_key(|i| i.at);
        }

        let yesterday_il = today_il - ChronoDuration::days(1);
        let sum_day = |day: NaiveDate| -> Option<f64> {
            let mut count = 0usize;
            let mut sum = 0.0;
            for pt in &all_intervals {
                if pt.at.with_timezone(&Jerusalem).date_naive() == day {
                    sum += pt.consumption_kwh;
                    count += 1;
                }
            }
            (count > 0).then_some(sum)
        };
        let sum_month = {
            let mut count = 0usize;
            let mut sum = 0.0;
            for pt in &all_intervals {
                let d = pt.at.with_timezone(&Jerusalem).date_naive();
                if d.year() == today_il.year() && d.month() == today_il.month() {
                    sum += pt.consumption_kwh;
                    count += 1;
                }
            }
            (count > 0).then_some(sum)
        };
        let monthly_kwh = monthly_kwh_from_api.or(sum_month);

        let estimated_bill: Option<EstimatedBillBreakdown> = calculate_estimated_bill(
            now_utc,
            &tariff,
            latest_future.as_ref(),
            last_invoice.as_ref(),
        );
        let candidate_reading = latest_future
            .as_ref()
            .and_then(|f| f.total_import_kwh.map(|v| (v, f.total_import_date)))
            .or(last_meter_api)
            .or_else(|| {
                last_invoice
                    .as_ref()
                    .and_then(|inv| inv.last_reading_kwh.map(|v| (v, inv.last_reading_date)))
            });
        // Enforce monotonic watermark per meter so transient IEC outages never drop
        // `latest_meter_reading_kwh` backwards to an older invoice (preventing fake spikes).
        let monotonic_reading = if let Some(ref dev) = selected_device {
            self.cache.lock().await.update_monotonic_reading(
                &contract.contract_id,
                &dev.device_number,
                candidate_reading,
            )
        } else {
            candidate_reading
        };
        let latest_meter_reading_kwh = monotonic_reading.map(|(v, _)| v);
        let latest_meter_reading_date = monotonic_reading.and_then(|(_, d)| d);
        let period_consumption = latest_future
            .as_ref()
            .and_then(|f| f.future_consumption_kwh)
            .or(period_consumption_kwh);
        let period_backstream = latest_future
            .as_ref()
            .and_then(|f| f.future_backstream_kwh)
            .or(period_backstream_kwh);
        let resolution_seconds = infer_resolution_seconds(&all_intervals);
        let latest_interval_date = all_intervals
            .last()
            .map(|pt| pt.at.with_timezone(&Jerusalem).date_naive());
        let iec_publish_lag_days = latest_interval_date.map(|d| (today_il - d).num_days().max(0));

        Ok(IecTelemetrySnapshot {
            polled_at_utc: now_utc,
            is_smart_meter: contract.smart_meter,
            has_backstream,
            tariff,
            estimated_bill,
            latest_meter_reading_kwh,
            latest_meter_reading_date,
            last_invoice,
            today_kwh: sum_day(today_il),
            yesterday_kwh: sum_day(yesterday_il),
            monthly_kwh,
            period_consumption_kwh: period_consumption,
            period_backstream_kwh: period_backstream,
            intervals: all_intervals,
            interval_resolution_seconds: resolution_seconds,
            latest_interval_date,
            iec_publish_lag_days,
            stale: false,
            stale_reason: None,
        })
    }
}

fn is_complete_day(intervals: &[EnergyInterval]) -> bool {
    match infer_resolution_seconds(intervals) {
        Some(secs) if secs <= 900 => intervals.len() >= 92,
        Some(secs) if secs <= 1800 => intervals.len() >= 46,
        Some(secs) if secs <= 3600 => intervals.len() >= 23,
        _ => false,
    }
}

fn select_device<'a>(
    devices: &'a [MeterDevice],
    selector: &PollSelector,
) -> Option<&'a MeterDevice> {
    if let Some(serial) = selector
        .meter_serial
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let want_serial = normalize_numeric(serial);
        let want_code = selector.meter_code.as_deref().map(str::trim);
        return devices.iter().find(|d| {
            normalize_numeric(&d.device_number) == want_serial
                && want_code.is_none_or(|c| c.is_empty() || d.device_code.trim() == c)
        });
    }
    devices
        .iter()
        .find(|d| d.is_active)
        .or_else(|| devices.first())
}

fn parse_device_array(arr: &[Value], default_kind: &str) -> Vec<MeterDevice> {
    arr.iter()
        .filter_map(|d| {
            let num = d.get("deviceNumber").and_then(Value::as_str)?.trim();
            let code = d.get("deviceCode").and_then(Value::as_str)?.trim();
            if num.is_empty() || code.is_empty() {
                return None;
            }
            let kind = d
                .get("meterKind")
                .and_then(Value::as_str)
                .unwrap_or(default_kind)
                .to_string();
            Some(MeterDevice {
                device_number: num.to_string(),
                device_code: code.to_string(),
                meter_kind: kind,
                is_active: d.get("isActive").and_then(Value::as_bool).unwrap_or(true),
            })
        })
        .collect()
}

fn normalize_meter_kind_param(raw: &str) -> &'static str {
    let trimmed = raw.trim();
    if trimmed == "2"
        || trimmed.eq_ignore_ascii_case("backstream")
        || trimmed == "דו כיווני"
        || trimmed == "דו-כיווני"
    {
        "Backstream"
    } else {
        "Consumption"
    }
}

fn normalize_numeric(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed.trim_start_matches('0');
    if stripped.is_empty() && !trimmed.is_empty() {
        "0".to_string()
    } else {
        stripped.to_string()
    }
}

fn decode_b64_table_f64(root: &Value, comp: usize, row: usize, col: usize) -> Option<f64> {
    let b64 = root
        .get("components")?
        .get(comp)?
        .get("table")?
        .get(row)?
        .get(col)?
        .get("value")?
        .as_str()?;
    let decoded = STANDARD.decode(b64.trim()).ok()?;
    let text = std::str::from_utf8(&decoded).ok()?.trim();
    text.parse::<f64>().ok().filter(|n| n.is_finite() && *n >= 0.0)
}

fn parse_date_flexible(raw: &str) -> Option<NaiveDate> {
    let s = raw.trim();
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return (d.year() >= 2000).then_some(d);
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%d/%m/%Y") {
        return (d.year() >= 2000).then_some(d);
    }
    if let Some(prefix) = s.get(..10)
        && let Ok(d) = NaiveDate::parse_from_str(prefix, "%Y-%m-%d")
    {
        return (d.year() >= 2000).then_some(d);
    }
    None
}

//! Minimal zero-overhead stdio JSON-RPC 2.0 MCP server (`2024-11-05`) for `iec-mcp`.
//!
//! Exposes 3 strictly read-only, strictly PII-free tools:
//! - `iec_status`: regulated tariff, billing forecast, invoice due/paid status, latest reading, MTD kWh.
//! - `iec_intervals`: standardized JSON or CSV 15-min/hourly kWh intervals.
//! - `iec_compare_suppliers`: Israeli private-supplier TOU/flat comparison over live meter intervals.
//!
//! INVARIANT: Writes ONLY newline-delimited JSON-RPC 2.0 responses to `stdout`.
//! INVARIANT: Background Okta token keepalive runs automatically while serving.

use crate::client::{IecClient, PollSelector};
use crate::model::{
    StandardizedIntervalExport, SupplierTariffPlan, aggregate_hourly, compare_supplier_plans,
    default_israeli_reference_plans,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const TOKEN_KEEPALIVE_SECS: u64 = 600;

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    #[allow(dead_code)]
    pub jsonrpc: Option<String>,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(json!({ "code": code, "message": message.into() })),
        }
    }
}

pub fn tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "iec_status",
                "description": "Read-only, PII-free Israel Electric Corporation (IEC) summary: regulated ILS/kWh tariff, fixed fees, current billing-cycle forecast, latest invoice amount/due date/paid status, monotonic latest meter reading, MTD kWh, and IEC publish lag.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "lookback_days": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 14,
                            "default": 7,
                            "description": "Trailing days of smart-meter intervals to inspect (default 7)."
                        }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "iec_intervals",
                "description": "Export strictly PII-free IEC smart-meter interval consumption (15-min or hourly kWh + optional solar backstream) in standardized JSON (iec-energy-intervals/v1) or RFC 4180 CSV.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "lookback_days": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 14,
                            "default": 7
                        },
                        "hourly": {
                            "type": "boolean",
                            "default": false,
                            "description": "Aggregate 15-min intervals into UTC hourly buckets."
                        },
                        "format": {
                            "type": "string",
                            "enum": ["json", "csv"],
                            "default": "json"
                        }
                    },
                    "additionalProperties": false
                }
            },
            {
                "name": "iec_compare_suppliers",
                "description": "Evaluate Israeli private electricity supplier tariff plans (built-in templates or custom TOU/flat rate cards in Asia/Jerusalem civil time) against real smart-meter intervals.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "lookback_days": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 14,
                            "default": 7
                        },
                        "plans": {
                            "type": "array",
                            "description": "Optional custom SupplierTariffPlan[] rate cards; defaults to common Israeli reform templates.",
                            "items": { "type": "object" }
                        }
                    },
                    "additionalProperties": false
                }
            }
        ]
    })
}

pub async fn handle_rpc(
    client: &IecClient,
    base_selector: &PollSelector,
    req: JsonRpcRequest,
) -> Option<JsonRpcResponse> {
    let id = req.id?;
    match req.method.as_str() {
        "initialize" => Some(JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": {
                    "name": "iec-mcp",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        )),
        "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
        "tools/list" => Some(JsonRpcResponse::ok(id, tools_list())),
        "tools/call" => {
            let name = req.params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = req.params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match call_tool(client, base_selector, name, &args).await {
                Ok(text) => Some(JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    }),
                )),
                Err(msg) => Some(JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    }),
                )),
            }
        }
        other => Some(JsonRpcResponse::err(
            id,
            -32601,
            format!("method not found: {other}"),
        )),
    }
}

async fn call_tool(
    client: &IecClient,
    base_selector: &PollSelector,
    name: &str,
    args: &Value,
) -> Result<String, String> {
    let lookback_days = args
        .get("lookback_days")
        .and_then(Value::as_u64)
        .map(|v| (v as u32).clamp(1, 14))
        .unwrap_or(base_selector.lookback_days.clamp(1, 14));
    let mut selector = base_selector.clone();
    selector.resolution = 1;
    selector.lookback_days = lookback_days;

    match name {
        "iec_status" => {
            let snap = client
                .fetch_snapshot(&selector, Utc::now())
                .await
                .map_err(|e| e.to_string())?;
            let cmp = if !snap.intervals.is_empty() {
                compare_supplier_plans(
                    &snap.intervals,
                    snap.tariff.kwh_tariff_ils,
                    &default_israeli_reference_plans(),
                )
                .ok()
            } else {
                None
            };
            serde_json::to_string_pretty(&snap.to_summary_json(cmp.as_ref()))
                .map_err(|e| e.to_string())
        }
        "iec_intervals" => {
            let hourly = args.get("hourly").and_then(Value::as_bool).unwrap_or(false);
            let format = args
                .get("format")
                .and_then(Value::as_str)
                .unwrap_or("json");
            let snap = client
                .fetch_snapshot(&selector, Utc::now())
                .await
                .map_err(|e| e.to_string())?;
            let intervals = if hourly {
                aggregate_hourly(&snap.intervals)
            } else {
                snap.intervals
            };
            let export = StandardizedIntervalExport::from_intervals(
                intervals,
                Some(snap.tariff.kwh_tariff_ils),
                snap.polled_at_utc,
            );
            match format {
                "csv" => Ok(export.to_csv()),
                "json" => serde_json::to_string_pretty(&export).map_err(|e| e.to_string()),
                other => Err(format!("unsupported format '{other}' (expected json or csv)")),
            }
        }
        "iec_compare_suppliers" => {
            let plans = if let Some(raw_plans) = args.get("plans") {
                serde_json::from_value::<Vec<SupplierTariffPlan>>(raw_plans.clone())
                    .map_err(|e| format!("invalid plans array: {e}"))?
            } else {
                default_israeli_reference_plans()
            };
            let snap = client
                .fetch_snapshot(&selector, Utc::now())
                .await
                .map_err(|e| e.to_string())?;
            let report = compare_supplier_plans(&snap.intervals, snap.tariff.kwh_tariff_ils, &plans)?;
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown tool '{other}'")),
    }
}

/// Serve stdio MCP JSON-RPC 2.0 until EOF, with proactive background Okta token keepalive.
pub async fn serve_stdio(client: Arc<IecClient>, base_selector: PollSelector) -> Result<(), String> {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut stdout = tokio::io::stdout();

    let mut keepalive = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(TOKEN_KEEPALIVE_SECS),
        Duration::from_secs(TOKEN_KEEPALIVE_SECS),
    );
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = keepalive.tick() => {
                let _ = client.ensure_fresh_token().await;
            }
            line_res = lines.next_line() => {
                let Ok(Some(line)) = line_res else {
                    break;
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let resp = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                    Ok(req) => handle_rpc(&client, &base_selector, req).await,
                    Err(e) => Some(JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {e}"))),
                };
                if let Some(r) = resp {
                    let mut out = serde_json::to_string(&r).map_err(|e| e.to_string())?;
                    out.push('\n');
                    stdout
                        .write_all(out.as_bytes())
                        .await
                        .map_err(|e| format!("stdout write failed: {e}"))?;
                    stdout
                        .flush()
                        .await
                        .map_err(|e| format!("stdout flush failed: {e}"))?;
                }
            }
        }
    }
    Ok(())
}

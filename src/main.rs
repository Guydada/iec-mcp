//! `iec-mcp` CLI & stdio MCP server entrypoint.
//!
//! Subcommands:
//! - `auth`: Okta PKCE/OTP (interactive, 2-step non-TTY `--challenge-out`/`--challenge-in`, or TOTP)
//!   saving an atomic `0600` token file.
//! - `status`: PII-free JSON summary (regulated tariff, fixed fees, bill forecast, invoice status,
//!   monotonic meter reading, MTD kWh, publish lag).
//! - `export`: PII-free standardized `iec-energy-intervals/v1` JSON or RFC 4180 CSV.
//! - `compare`: evaluate Israeli private-supplier tariff plans (built-in templates or custom JSON)
//!   against exported intervals or live meter data (`--live`).
//! - `mcp`: stdio JSON-RPC 2.0 MCP server (`iec_status`, `iec_intervals`, `iec_compare_suppliers`).
//!
//! INVARIANT: Secrets arrive strictly via `0600` files, `IEC_*` env vars, or interactive prompts —
//! never as CLI flags.

use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use iec_mcp::auth::{
    DEFAULT_CLIENT_ID, DEFAULT_OKTA_BASE_URL, DEFAULT_REDIRECT_URI, complete_otp_login,
    generate_totp_sha1, load_challenge_file, load_token_file, save_challenge_file_atomic,
    save_token_file_atomic, start_otp_login,
};
use iec_mcp::client::{
    ClientOptions, DEFAULT_API_BASE_URL, DEFAULT_HTTP_TIMEOUT_SECS, IecClient, PollSelector,
    build_hardened_http_client,
};
use iec_mcp::egress::EgressPolicy;
use iec_mcp::mcp::serve_stdio;
use iec_mcp::model::{
    StandardizedIntervalExport, SupplierTariffPlan, aggregate_hourly, compare_supplier_plans,
    default_israeli_reference_plans,
};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(
    name = "iec-mcp",
    version,
    about = "Fast, standalone pure-Rust CLI and stdio MCP server for Israel Electric Corporation (IEC) smart meters"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExportFormat {
    Json,
    Csv,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Authenticate with IEC Okta (ID + SMS/Email OTP or TOTP) and save a 0600 token file.
    Auth {
        /// Output path for the 0600 token JSON file (default: ~/.config/iec-mcp/token.json).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Step 1 (non-TTY): trigger OTP send and save a 0600 challenge file, then exit.
        #[arg(long)]
        challenge_out: Option<PathBuf>,
        /// Step 2 (non-TTY): complete login from a saved 0600 challenge file + OTP env var.
        #[arg(long)]
        challenge_in: Option<PathBuf>,
        /// Env var holding Israeli ID number (prompts on TTY if omitted).
        #[arg(long, default_value = "IEC_USER_ID")]
        user_id_env: String,
        /// Env var holding a one-time OTP code for non-TTY step-2 completion.
        #[arg(long, default_value = "IEC_OTP_CODE")]
        otp_code_env: String,
        /// Optional env var holding Base32 TOTP secret (auto-generates 6-digit code if set).
        #[arg(long, default_value = "IEC_TOTP_SECRET")]
        totp_secret_env: String,
        /// Prefer Email OTP instead of SMS when multiple Okta factors exist.
        #[arg(long)]
        email: bool,
        /// Override Okta base URL.
        #[arg(long, default_value = DEFAULT_OKTA_BASE_URL)]
        okta_base_url: String,
    },
    /// Fetch PII-free tariff, billing forecast, invoice paid/due status, and meter reading JSON.
    Status {
        /// Path to 0600 token JSON file (or set IEC_TOKEN_FILE).
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Trailing calendar days to inspect (`1..=14`).
        #[arg(long, default_value_t = 7)]
        lookback_days: u32,
        /// Per-request HTTP timeout in seconds (`1..=90`).
        #[arg(long, default_value_t = DEFAULT_HTTP_TIMEOUT_SECS)]
        timeout_seconds: u64,
        /// Override IEC API base URL.
        #[arg(long, default_value = DEFAULT_API_BASE_URL)]
        api_base_url: String,
        /// Override Okta base URL.
        #[arg(long, default_value = DEFAULT_OKTA_BASE_URL)]
        okta_base_url: String,
    },
    /// Export PII-free standardized meter intervals as JSON or CSV.
    Export {
        /// Path to 0600 token JSON file (or set IEC_TOKEN_FILE).
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Output format (`json` or `csv`).
        #[arg(long, value_enum, default_value = "json")]
        format: ExportFormat,
        /// Aggregate sub-hourly readings into hourly UTC buckets before export.
        #[arg(long)]
        hourly: bool,
        /// Trailing calendar days to fetch (`1..=14`).
        #[arg(long, default_value_t = 7)]
        lookback_days: u32,
        /// Per-request HTTP timeout in seconds (`1..=90`).
        #[arg(long, default_value_t = DEFAULT_HTTP_TIMEOUT_SECS)]
        timeout_seconds: u64,
        /// Override IEC API base URL.
        #[arg(long, default_value = DEFAULT_API_BASE_URL)]
        api_base_url: String,
        /// Override Okta base URL.
        #[arg(long, default_value = DEFAULT_OKTA_BASE_URL)]
        okta_base_url: String,
    },
    /// Compare Israeli private electricity supplier tariff plans against intervals (file or --live).
    Compare {
        /// Path to exported intervals file (JSON or CSV); omit when using `--live`.
        #[arg(long)]
        intervals: Option<PathBuf>,
        /// Fetch live intervals directly from IEC before comparing.
        #[arg(long)]
        live: bool,
        /// Path to 0600 token JSON file when using `--live` (or set IEC_TOKEN_FILE).
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Trailing calendar days when using `--live` (`1..=14`).
        #[arg(long, default_value_t = 7)]
        lookback_days: u32,
        /// Regulated IEC kWh tariff in ILS/kWh incl. VAT (defaults to embedded JSON / live tariff).
        #[arg(long)]
        regulated_tariff: Option<f64>,
        /// Optional JSON file containing custom `SupplierTariffPlan[]` rate cards.
        #[arg(long)]
        plans: Option<PathBuf>,
        /// Override IEC API base URL (used with `--live`).
        #[arg(long, default_value = DEFAULT_API_BASE_URL)]
        api_base_url: String,
        /// Override Okta base URL (used with `--live`).
        #[arg(long, default_value = DEFAULT_OKTA_BASE_URL)]
        okta_base_url: String,
    },
    /// Run as a standalone stdio JSON-RPC 2.0 MCP server (`iec_status`, `iec_intervals`, `iec_compare_suppliers`).
    Mcp {
        /// Path to 0600 token JSON file (or set IEC_TOKEN_FILE).
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Default trailing lookback days (`1..=14`).
        #[arg(long, default_value_t = 7)]
        lookback_days: u32,
        /// Per-request HTTP timeout in seconds (`1..=90`).
        #[arg(long, default_value_t = DEFAULT_HTTP_TIMEOUT_SECS)]
        timeout_seconds: u64,
        /// Override IEC API base URL.
        #[arg(long, default_value = DEFAULT_API_BASE_URL)]
        api_base_url: String,
        /// Override Okta base URL.
        #[arg(long, default_value = DEFAULT_OKTA_BASE_URL)]
        okta_base_url: String,
    },
}

fn default_token_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("IEC_TOKEN_FILE")
        && !p.trim().is_empty()
    {
        return Some(PathBuf::from(p));
    }
    let home = std::env::var("HOME").ok()?;
    Some(PathBuf::from(home).join(".config/iec-mcp/token.json"))
}

fn selector_from_env(lookback_days: u32) -> PollSelector {
    let env_opt = |k: &str| {
        std::env::var(k)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    PollSelector {
        bp_number: env_opt("IEC_BP_NUMBER"),
        contract_id: env_opt("IEC_CONTRACT_ID"),
        meter_serial: env_opt("IEC_METER_SERIAL"),
        meter_code: env_opt("IEC_METER_CODE"),
        resolution: 1,
        lookback_days: lookback_days.clamp(1, 14),
    }
}

fn build_client(
    token_file: Option<PathBuf>,
    api_base_url: String,
    okta_base_url: String,
    timeout_seconds: u64,
) -> Result<IecClient, String> {
    let tok_path = token_file
        .or_else(default_token_path)
        .ok_or_else(|| "specify --token-file or IEC_TOKEN_FILE".to_string())?;
    let token = load_token_file(&tok_path).map_err(|e| e.to_string())?;
    let egress = EgressPolicy::from_urls(&[&api_base_url, &okta_base_url]);
    let opts = ClientOptions {
        api_base_url,
        okta_base_url,
        client_id: std::env::var("IEC_CLIENT_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_CLIENT_ID.into()),
        redirect_uri: std::env::var("IEC_REDIRECT_URI")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_REDIRECT_URI.into()),
        timeout_seconds: timeout_seconds.clamp(1, 90),
        retry_base_delay_ms: 500,
        token_file: Some(tok_path),
        egress,
    };
    IecClient::new(opts, token).map_err(|e| e.to_string())
}

fn prompt_stderr(prompt: &str) -> Result<String, String> {
    let mut err = io::stderr().lock();
    write!(err, "{prompt}").map_err(|e| e.to_string())?;
    err.flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim().to_string())
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Auth {
            out,
            challenge_out,
            challenge_in,
            user_id_env,
            otp_code_env,
            totp_secret_env,
            email,
            okta_base_url,
        } => {
            run_auth(
                out,
                challenge_out,
                challenge_in,
                user_id_env,
                otp_code_env,
                totp_secret_env,
                !email,
                okta_base_url,
            )
            .await
        }
        Commands::Status {
            token_file,
            lookback_days,
            timeout_seconds,
            api_base_url,
            okta_base_url,
        } => run_status(token_file, lookback_days, timeout_seconds, api_base_url, okta_base_url).await,
        Commands::Export {
            token_file,
            format,
            hourly,
            lookback_days,
            timeout_seconds,
            api_base_url,
            okta_base_url,
        } => {
            run_export(
                token_file,
                format,
                hourly,
                lookback_days,
                timeout_seconds,
                api_base_url,
                okta_base_url,
            )
            .await
        }
        Commands::Compare {
            intervals,
            live,
            token_file,
            lookback_days,
            regulated_tariff,
            plans,
            api_base_url,
            okta_base_url,
        } => {
            run_compare(
                intervals,
                live,
                token_file,
                lookback_days,
                regulated_tariff,
                plans,
                api_base_url,
                okta_base_url,
            )
            .await
        }
        Commands::Mcp {
            token_file,
            lookback_days,
            timeout_seconds,
            api_base_url,
            okta_base_url,
        } => {
            let client = match build_client(token_file, api_base_url, okta_base_url, timeout_seconds)
            {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    eprintln!("iec-mcp: error: {e}");
                    std::process::exit(1);
                }
            };
            serve_stdio(client, selector_from_env(lookback_days)).await
        }
    };

    if let Err(err) = res {
        eprintln!("iec-mcp: error: {err}");
        std::process::exit(1);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_auth(
    out: Option<PathBuf>,
    challenge_out: Option<PathBuf>,
    challenge_in: Option<PathBuf>,
    user_id_env: String,
    otp_code_env: String,
    totp_secret_env: String,
    prefer_sms: bool,
    okta_base_url: String,
) -> Result<(), String> {
    let egress = EgressPolicy::from_urls(&[&okta_base_url]);
    let http = build_hardened_http_client(30).map_err(|e| e.to_string())?;

    let challenge = if let Some(ref ch_in) = challenge_in {
        load_challenge_file(ch_in).map_err(|e| e.to_string())?
    } else {
        let id_number = std::env::var(&user_id_env)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(Ok)
            .unwrap_or_else(|| prompt_stderr("Israeli ID number: "))?;
        let ch = start_otp_login(&http, &egress, &okta_base_url, &id_number, prefer_sms)
            .await
            .map_err(|e| e.to_string())?;
        if let Some(ref ch_out) = challenge_out {
            save_challenge_file_atomic(ch_out, &ch).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::json!({
                    "ok": true,
                    "step": "otp_sent",
                    "factor_type": ch.factor_type,
                    "challenge_file": ch_out,
                })
            );
            return Ok(());
        }
        ch
    };

    let out_path = out
        .or_else(default_token_path)
        .ok_or_else(|| "missing --out <token.json> for token persistence".to_string())?;
    let otp_code = if let Ok(code) = std::env::var(&otp_code_env)
        && !code.trim().is_empty()
    {
        code
    } else if let Ok(secret) = std::env::var(&totp_secret_env)
        && !secret.trim().is_empty()
    {
        generate_totp_sha1(&secret, Utc::now().timestamp().max(0) as u64)
            .map_err(|e| e.to_string())?
    } else {
        prompt_stderr(&format!("Enter OTP code sent via {}: ", challenge.factor_type))?
    };

    let token = complete_otp_login(
        &http,
        &egress,
        &okta_base_url,
        DEFAULT_CLIENT_ID,
        DEFAULT_REDIRECT_URI,
        &challenge,
        &otp_code,
    )
    .await
    .map_err(|e| e.to_string())?;
    save_token_file_atomic(&out_path, &token).map_err(|e| e.to_string())?;
    if let Some(ref ch_in) = challenge_in {
        let _ = std::fs::remove_file(ch_in);
    }
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "token_file": out_path,
            "expires_in": token.expires_in,
        })
    );
    Ok(())
}

async fn run_status(
    token_file: Option<PathBuf>,
    lookback_days: u32,
    timeout_seconds: u64,
    api_base_url: String,
    okta_base_url: String,
) -> Result<(), String> {
    let client = build_client(token_file, api_base_url, okta_base_url, timeout_seconds)?;
    let snap = client
        .fetch_snapshot(&selector_from_env(lookback_days), Utc::now())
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
    println!(
        "{}",
        serde_json::to_string_pretty(&snap.to_summary_json(cmp.as_ref()))
            .map_err(|e| e.to_string())?
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_export(
    token_file: Option<PathBuf>,
    format: ExportFormat,
    hourly: bool,
    lookback_days: u32,
    timeout_seconds: u64,
    api_base_url: String,
    okta_base_url: String,
) -> Result<(), String> {
    let client = build_client(token_file, api_base_url, okta_base_url, timeout_seconds)?;
    let snap = client
        .fetch_snapshot(&selector_from_env(lookback_days), Utc::now())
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
        ExportFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&export).map_err(|e| e.to_string())?
            );
        }
        ExportFormat::Csv => print!("{}", export.to_csv()),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_compare(
    intervals_path: Option<PathBuf>,
    live: bool,
    token_file: Option<PathBuf>,
    lookback_days: u32,
    regulated_tariff: Option<f64>,
    plans_path: Option<PathBuf>,
    api_base_url: String,
    okta_base_url: String,
) -> Result<(), String> {
    let (intervals, embedded_tariff) = if live {
        let client = build_client(
            token_file,
            api_base_url,
            okta_base_url,
            DEFAULT_HTTP_TIMEOUT_SECS,
        )?;
        let snap = client
            .fetch_snapshot(&selector_from_env(lookback_days), Utc::now())
            .await
            .map_err(|e| e.to_string())?;
        (snap.intervals, Some(snap.tariff.kwh_tariff_ils))
    } else {
        let path = intervals_path
            .ok_or_else(|| "specify --intervals <file> or --live".to_string())?;
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("read '{}': {e}", path.display()))?;
        if raw.trim_start().starts_with('{') {
            let exp: StandardizedIntervalExport = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid JSON interval export: {e}"))?;
            (exp.intervals, exp.regulated_kwh_tariff_ils)
        } else {
            (StandardizedIntervalExport::parse_csv(&raw)?, None)
        }
    };
    let tariff = regulated_tariff
        .or(embedded_tariff)
        .ok_or_else(|| "specify --regulated-tariff (ILS/kWh incl. VAT) for CSV inputs".to_string())?;
    let plans = if let Some(p) = plans_path {
        let plans_raw = std::fs::read_to_string(&p)
            .map_err(|e| format!("read plans '{}': {e}", p.display()))?;
        serde_json::from_str::<Vec<SupplierTariffPlan>>(&plans_raw)
            .map_err(|e| format!("invalid plans JSON: {e}"))?
    } else {
        default_israeli_reference_plans()
    };
    let report = compare_supplier_plans(&intervals, tariff, &plans)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}

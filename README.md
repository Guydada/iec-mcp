# `iec-mcp`

Fast, standalone pure-Rust CLI and stdio MCP server for **Israel Electric Corporation (IEC)** smart meters — designed for personal finance, billing alerts, and Israeli private-supplier tariff comparisons without Home Assistant or Python bloat.

## Why this exists

The popular Python/Home Assistant IEC connector frequently breaks or disconnects in production. `iec-mcp` fixes the real-world IEC SAP & Okta failure modes at the protocol layer:

- **Single-flight Okta token refresh + atomic `0600` persistence:** Concurrent `401` responses coalesce onto a single refresh mutex so rotating single-use Okta `refresh_token`s are never double-spent; proactive 10-minute refresh leeway + background MCP keepalive prevent mid-poll expirations.
- **Fixes IEC `RemoteReadingRange` HTTP 500s (upstream issue #590):** Always sends `lastInvoiceDate = max(fullDate, toDate, lastReadingDate) + 1 day` across all interval queries.
- **Resilient to slow/flaky SAP endpoints:** 45s default HTTP timeout, bounded jittered retry on transient `408`/`429`/`5xx`/timeouts, 12-hour in-memory metadata cache, and immutable completed-day caching (skipping already-finalized days `<= today - 2d`).
- **Active-meter serial matching & monotonic reading watermark:** Skips old replaced meters in `LastMeterReading` and never regresses `latest_meter_reading_kwh` backwards during partial IEC outages.
- **Strictly read-only & PII-free outputs:** Never prints Israeli IDs, BP numbers, contract numbers, meter serials, street addresses, or JWTs in CLI JSON/CSV or MCP responses.

## Quick start

```sh
cargo build --release

# 1. Authenticate (interactive SMS/Email OTP, or 2-step non-TTY via --challenge-out/--challenge-in)
iec-mcp auth --out ~/.config/iec-mcp/token.json

# 2. Read-only billing, tariff & meter status (JSON)
iec-mcp status --token-file ~/.config/iec-mcp/token.json

# 3. Export 7 days of PII-free 15-min or hourly intervals (JSON or CSV)
iec-mcp export --token-file ~/.config/iec-mcp/token.json --lookback-days 7 --format json > intervals.json
iec-mcp export --token-file ~/.config/iec-mcp/token.json --lookback-days 7 --hourly --format csv > hourly.csv

# 4. Compare Israeli private electricity supplier tariff plans (Asia/Jerusalem TOU + flat)
iec-mcp compare --intervals intervals.json
# Or pass custom rate cards:
iec-mcp compare --intervals intervals.json --plans my-suppliers.json

# 5. Run as a stdio MCP server (tools: iec_status, iec_intervals, iec_compare_suppliers)
IEC_TOKEN_FILE=~/.config/iec-mcp/token.json iec-mcp mcp
```

## Security

- Secrets arrive strictly via `0600` files, environment variables (`IEC_TOKEN_FILE`, `IEC_USER_ID`, `IEC_OTP_CODE`, `IEC_TOTP_SECRET`), or interactive prompts — never CLI flags.
- Refuses symlinks (`O_NOFOLLOW`), uses atomic `fsync` + `rename` writes (`0600`), disables proxies & redirects (`no_proxy()`, `Policy::none()`), and enforces post-DNS SSRF/IMDS egress validation.

## License

MIT

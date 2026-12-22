<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/iec-mcp-banner-dark.svg" />
    <img src="assets/iec-mcp-banner.svg" width="820" alt="iec-mcp — Israel Electric smart-meter CLI &amp; MCP" />
  </picture>
</p>

<p align="center">
  <a href=".agents/contract.toml"><img src="https://img.shields.io/badge/Agent--OS-Tier_2-f5a524?style=flat-square&labelColor=14181e" alt="Agent-OS Tier 2" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Core-Rust_2024-d97706?style=flat-square&labelColor=14181e" alt="Rust 2024" /></a>
  <a href="scripts/check-invariants.py"><img src="https://img.shields.io/badge/Gates-Self--Tested-285e4d?style=flat-square&labelColor=14181e" alt="Self-tested invariants" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Posture-Read--Only_%26_Zero--PII-285e4d?style=flat-square&labelColor=14181e" alt="Read-only and Zero-PII" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-9aa6b5?style=flat-square&labelColor=14181e" alt="MIT License" /></a>
</p>

---

**`iec-mcp`** — Fast, standalone pure-Rust CLI and stdio MCP server for **Israel Electric Corporation (IEC)** smart meters. Built for personal finance workflows, unpaid-bill alerts, and live Israeli private-supplier tariff comparisons with zero Python runtime, zero Home Assistant dependency, and strict zero-PII outputs.

## Start here

| Path | Owns |
|---|---|
| [`src/auth.rs`](src/auth.rs) | Okta OIDC/PKCE + SMS/Email OTP + RFC 6238 TOTP login, atomic `0600` `O_NOFOLLOW` token persistence |
| [`src/client.rs`](src/client.rs) | IEC REST client: single-flight `401` refresh, bounded transient retry, 3-way concurrency, 12h metadata & immutable completed-day caches, active-meter matching, monotonic watermark |
| [`src/model.rs`](src/model.rs) | Strict meter-isolated interval decoding, `lastInvoiceDate + 1d` anchor, bill forecast math, `iec-energy-intervals/v1` JSON/CSV export, `Asia/Jerusalem` supplier comparison |
| [`src/mcp.rs`](src/mcp.rs) | Stdio JSON-RPC 2.0 MCP server (`iec_status`, `iec_intervals`, `iec_compare_suppliers`) with background Okta keepalive |
| [`src/egress.rs`](src/egress.rs) | HTTPS host allowlist + post-DNS SSRF / cloud-metadata egress guard |
| [`DECISIONS.md`](DECISIONS.md) | Architecture decisions, reliability tradeoffs, and rejected alternatives |
| [`SECURITY.md`](SECURITY.md) | Secret hygiene, zero-PII guarantees, and egress boundaries |

## Quick start

```sh
cargo build --release

# 1. Authenticate (interactive SMS/Email OTP, 2-step --challenge-out/--challenge-in, or TOTP)
iec-mcp auth --out ~/.config/iec-mcp/token.json

# 2. Read-only billing, tariff, invoice & meter summary (JSON, zero PII)
iec-mcp status --token-file ~/.config/iec-mcp/token.json

# 3. Export standardized 15-min or hourly kWh intervals (JSON or CSV)
iec-mcp export --token-file ~/.config/iec-mcp/token.json --lookback-days 7 --format json > intervals.json
iec-mcp export --token-file ~/.config/iec-mcp/token.json --lookback-days 7 --hourly --format csv > hourly.csv

# 4. Compare Israeli private electricity supplier rate cards against real intervals
iec-mcp compare --intervals intervals.json
iec-mcp compare --intervals intervals.json --plans my-suppliers.json

# 5. Run as a stdio MCP server (tools: iec_status, iec_intervals, iec_compare_suppliers)
IEC_TOKEN_FILE=~/.config/iec-mcp/token.json iec-mcp mcp
```

## Credits & Upstream Inspiration

This project is an independent pure-Rust reimplementation inspired by and built on the API reverse-engineering and community documentation pioneered by **Guy Khmelnitsky (`GuyKh`)** and contributors:

- [**`GuyKh/py-iec-api`**](https://github.com/GuyKh/py-iec-api) — Okta PKCE authentication flow, IEC REST endpoints, tariff table decoding, and response schemas.
- [**`GuyKh/iec-custom-component`**](https://github.com/GuyKh/iec-custom-component) — billing-cycle forecast math, `lastInvoiceDate` edge-case research ([#590](https://github.com/GuyKh/iec-custom-component/issues/590) / [#592](https://github.com/GuyKh/iec-custom-component/pull/592)), and meter-reading monotonicity findings ([#608](https://github.com/GuyKh/iec-custom-component/pull/608)).

Huge thanks to the upstream maintainers and community members who documented the IEC API quirks.

## License

[MIT](LICENSE)

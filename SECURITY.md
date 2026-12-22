# Security & Privacy Policy (`iec-mcp`)

`iec-mcp` is strictly read-only against the Israel Electric Corporation (IEC) API and never exposes household PII or credentials to stdout, MCP clients, or Git.

- **Zero secrets in CLI flags, logs, or Git:** Credentials arrive exclusively via `0600` owner-only files (`~/.config/iec-mcp/token.json`), `IEC_*` environment variables, or interactive stderr prompts. `IecToken` and `OtpChallenge` implement redacted `Debug` so tokens never print to logs.
- **Hardened token storage:** Token and temporary OTP challenge files reject symlinks (`O_NOFOLLOW`), enforce size caps, and write atomically via `0600` temp file + `fsync` + `rename` + parent-directory `fsync`.
- **Zero-PII outputs:** All CLI (`status`, `export`, `compare`) and MCP (`iec_status`, `iec_intervals`, `iec_compare_suppliers`) outputs strip Israeli IDs, BP numbers, contract numbers, meter serials, street addresses, emails, and phone numbers.
- **Strict egress & SSRF defense:** HTTP requests use `no_proxy()`, `http1_only()`, and `redirect(Policy::none())`, enforce an explicit HTTPS host allowlist (`iecapi.iec.co.il`, `iec-ext.okta.com`, or loopback for tests), block cloud metadata/IMDS targets unconditionally, and verify resolved WAN IPs are globally routable post-DNS.
- **Zero telemetry:** `iec-mcp` talks only to the configured IEC/Okta endpoints when explicitly invoked (plus periodic Okta refresh while `iec-mcp mcp` is running).

Report security issues privately via GitHub Security Advisories on `Guydada/iec-mcp`.

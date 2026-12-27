# `iec-mcp` (`AGENTS.md`)

Code, tests, module headers (`INVARIANT:`/`WHY:` tags), and `scripts/check-invariants.py` are the source of truth.

## Commands

```sh
cargo test --locked
./scripts/check-invariants.py && ./scripts/check-invariants.py --self-test
./scripts/check-docs.sh && ./scripts/check-private.sh && ./scripts/check-dead-code.sh
```

## Non-Automatable Rules

- Keep `iec-mcp` strictly read-only and strictly PII-free in all stdout JSON/CSV and MCP outputs (zero Israeli IDs, BP numbers, contract IDs, meter serials, street addresses, or JWTs).
- Open top-level Rust modules with 3–8 line ownership/invariant headers and preserve `INVARIANT:`/`WHY:` tags unless the constraint is removed.
- Record consequential protocol, auth, and rejected design choices in `DECISIONS.md` (1–3 lines per row).
- Track bugs and roadmap items in GitHub Issues, never Markdown checklists.

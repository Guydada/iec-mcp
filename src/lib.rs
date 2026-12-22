//! Standalone pure-Rust CLI and stdio MCP server for Israel Electric Corporation (IEC)
//! smart meters — hardened against Okta token disconnects, SAP 500/504 flakes, multi-meter
//! serial traps, and meter-reading fallback spikes.
//!
//! INVARIANT: Strictly read-only, strictly PII-free outputs (zero IDs, BP numbers, contract IDs,
//! meter serials, street addresses, or JWTs in stdout/JSON/CSV/MCP responses).

pub mod auth;
pub mod client;
pub mod egress;
pub mod mcp;
pub mod model;

//! Zero-dependency SSRF/IMDS/DNS-rebinding egress guard for `iec-mcp`.
//!
//! INVARIANT: Blocks link-local/cloud-metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.*`)
//! unconditionally, requires WAN targets to match `allowed_hosts`, and validates resolved IPs
//! post-DNS so an allowlisted cloud domain cannot DNS-rebind to loopback/RFC1918/IMDS.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::net::lookup_host;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostClass {
    Loopback,
    Wan,
}

#[derive(Debug, Clone)]
pub struct EgressPolicy {
    pub allowed_cloud_hosts: Vec<String>,
}

impl EgressPolicy {
    pub fn allow_default_iec() -> Self {
        Self {
            allowed_cloud_hosts: vec![
                "iecapi.iec.co.il".to_string(),
                "iec-ext.okta.com".to_string(),
            ],
        }
    }

    pub fn loopback_only() -> Self {
        Self {
            allowed_cloud_hosts: Vec::new(),
        }
    }

    pub fn from_urls(urls: &[&str]) -> Self {
        let mut hosts = Vec::new();
        for raw in urls {
            if let Some(h) = extract_target_host(raw)
                && !hosts.contains(&h)
            {
                hosts.push(h);
            }
        }
        Self {
            allowed_cloud_hosts: hosts,
        }
    }

    /// Classify URL and enforce allowlist BEFORE dialing.
    pub fn check_url(&self, raw_url: &str) -> Result<HostClass, String> {
        let parsed = Url::parse(raw_url).map_err(|e| format!("invalid URL '{raw_url}': {e}"))?;
        let scheme = parsed.scheme();
        if scheme != "https" && scheme != "http" {
            return Err(format!("unsupported URL scheme '{scheme}'"));
        }
        let host = extract_target_host(raw_url)
            .ok_or_else(|| format!("URL missing host: '{raw_url}'"))?;
        if is_blocked_metadata_host(&host) {
            return Err(format!("blocked cloud metadata host '{host}'"));
        }
        if is_loopback_host(&host) {
            return Ok(HostClass::Loopback);
        }
        if scheme != "https" {
            return Err(format!("refusing plaintext HTTP to non-loopback host '{host}'"));
        }
        if is_private_ip_literal(&host) {
            return Err(format!("refusing private/link-local IP literal '{host}'"));
        }
        if self
            .allowed_cloud_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host))
        {
            Ok(HostClass::Wan)
        } else {
            Err(format!("host '{host}' is not in allowed_cloud_hosts"))
        }
    }

    /// Defense-in-depth egress check: URL allowlist + post-DNS resolution guard blocking
    /// DNS rebinding from WAN hostnames onto loopback, RFC1918, link-local, or IMDS addresses.
    pub async fn check_url_with_dns(&self, raw_url: &str) -> Result<(), String> {
        let class = self.check_url(raw_url)?;
        if class == HostClass::Wan {
            let parsed = Url::parse(raw_url).map_err(|e| format!("invalid URL: {e}"))?;
            let host = extract_target_host(raw_url)
                .ok_or_else(|| "URL missing host".to_string())?;
            let port = parsed.port_or_known_default().unwrap_or(443);
            let addrs = tokio::time::timeout(
                Duration::from_secs(5),
                lookup_host((host.as_str(), port)),
            )
            .await
            .map_err(|_| format!("DNS lookup timed out for '{host}'"))?
            .map_err(|e| format!("DNS lookup failed for '{host}': {e}"))?;
            let mut saw_any = false;
            for sock in addrs {
                saw_any = true;
                if !is_globally_routable_ip(sock.ip()) {
                    return Err(format!(
                        "DNS rebinding blocked: '{host}' resolved to non-global IP {}",
                        sock.ip()
                    ));
                }
            }
            if !saw_any {
                return Err(format!("DNS lookup returned zero addresses for '{host}'"));
            }
        }
        Ok(())
    }
}

pub fn extract_target_host(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url).ok()?;
    let host = parsed.host_str()?.trim().trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    Some(host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase())
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_blocked_metadata_host(host: &str) -> bool {
    if matches!(
        host,
        "169.254.169.254" | "metadata.google.internal" | "metadata" | "fd00:ec2::254"
    ) {
        return true;
    }
    if let Ok(IpAddr::V4(v4)) = host.parse::<IpAddr>() {
        return v4 == Ipv4Addr::new(169, 254, 169, 254) || v4.is_link_local();
    }
    if let Ok(IpAddr::V6(v6)) = host.parse::<IpAddr>() {
        return is_ipv6_link_local_or_imds(v6);
    }
    false
}

fn is_private_ip_literal(host: &str) -> bool {
    host.parse::<IpAddr>()
        .is_ok_and(|ip| !is_globally_routable_ip(ip))
}

fn is_ipv6_link_local_or_imds(v6: Ipv6Addr) -> bool {
    let seg0 = v6.segments()[0];
    (seg0 & 0xffc0) == 0xfe80 || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
}

fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_globally_routable_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ipv6_link_local_or_imds(v6)
                || (seg0 & 0xfe00) == 0xfc00)
        }
    }
}

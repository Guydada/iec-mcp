//! IEC Okta OIDC/PKCE authentication, RFC 6238 TOTP generation, JWT expiry decoding, and atomic
//! `0600` token persistence outside Git.
//!
//! INVARIANT: `IecToken` implements redacted `Debug` so access/id/refresh tokens never leak to logs.
//! INVARIANT: Token files reject symlinks (`O_NOFOLLOW`) and are written atomically with mode `0600`.

use crate::egress::EgressPolicy;
use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::Write;
use std::path::Path;
use thiserror::Error;
use url::Url;

pub const DEFAULT_OKTA_BASE_URL: &str = "https://iec-ext.okta.com";
pub const DEFAULT_CLIENT_ID: &str = "0oaqf6zr7yEcQZqqt2p7";
pub const DEFAULT_REDIRECT_URI: &str = "com.iecrn:/";
pub const OAUTH_SCOPE: &str = "openid email profile offline_access";
const MAX_TOKEN_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("egress policy blocked Okta URL: {0}")]
    EgressBlocked(String),
    #[error("HTTP error during IEC authentication: {0}")]
    Http(String),
    #[error("Okta rejected IEC credentials (re-authentication required): {0}")]
    Permanent(String),
    #[error("Okta transient error (retry later): {0}")]
    Transient(String),
    #[error("Okta authentication failed: {0}")]
    Protocol(String),
    #[error("token storage I/O error: {0}")]
    Io(String),
    #[error("invalid TOTP secret: {0}")]
    InvalidTotp(String),
}

impl AuthError {
    pub fn is_permanent(&self) -> bool {
        matches!(self, Self::Permanent(_))
    }
}

/// Short-lived IEC Okta OAuth2/OIDC token bundle (matches `py-iec-api` `token.json` schema).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IecToken {
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    pub id_token: String,
    #[serde(default = "default_token_type")]
    pub token_type: String,
    #[serde(default)]
    pub expires_in: i64,
    #[serde(default)]
    pub scope: String,
}

fn default_token_type() -> String {
    "Bearer".to_string()
}

// INVARIANT: Never derive Debug on credential-bearing structs.
impl fmt::Debug for IecToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IecToken")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("has_access_token", &!self.access_token.is_empty())
            .field("has_refresh_token", &!self.refresh_token.is_empty())
            .field("has_id_token", &!self.id_token.is_empty())
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("id_token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct JwtClaims {
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default)]
    pub exp: Option<i64>,
}

impl IecToken {
    /// Decode the unverified JWT payload claims (`iat`/`exp`) for local refresh scheduling.
    pub fn id_token_claims(&self) -> Option<JwtClaims> {
        let payload_b64 = self.id_token.split('.').nth(1)?;
        let decoded = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .or_else(|_| URL_SAFE.decode(payload_b64))
            .ok()?;
        serde_json::from_slice::<JwtClaims>(&decoded).ok()
    }

    pub fn seconds_until_expiry(&self, now_unix: i64) -> Option<i64> {
        self.id_token_claims()?.exp.map(|exp| exp - now_unix)
    }

    pub fn needs_refresh(&self, now_unix: i64, leeway_secs: i64) -> bool {
        if self.id_token.trim().is_empty() {
            return true;
        }
        match self.seconds_until_expiry(now_unix) {
            Some(remaining) => remaining <= leeway_secs,
            None => false,
        }
    }
}

/// Active Okta MFA challenge awaiting a 6-digit SMS/Email/TOTP code.
#[derive(Clone, Serialize, Deserialize)]
pub struct OtpChallenge {
    pub state_token: String,
    pub factor_id: String,
    pub factor_type: String,
}

impl fmt::Debug for OtpChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpChallenge")
            .field("factor_type", &self.factor_type)
            .field("factor_id", &"[REDACTED]")
            .field("state_token", &"[REDACTED]")
            .finish()
    }
}

/// Generate a high-entropy RFC 7636 PKCE `(verifier, S256_challenge)` pair.
pub fn generate_pkce_pair() -> (String, String) {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    (verifier, challenge)
}

fn random_state_nonce() -> String {
    let mut raw = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut raw);
    URL_SAFE_NO_PAD.encode(raw)
}

/// Decode RFC 4648 Base32 (case-insensitive, ignoring spaces/hyphens and optional `=` padding).
fn decode_base32(input: &str) -> Result<Vec<u8>, AuthError> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(AuthError::InvalidTotp("empty base32 secret".into()));
    }
    let mut out = Vec::with_capacity((cleaned.len() * 5) / 8);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for ch in cleaned.chars() {
        let val: u32 = match ch {
            'A'..='Z' => (ch as u32) - ('A' as u32),
            '2'..='7' => 26 + ((ch as u32) - ('2' as u32)),
            other => {
                return Err(AuthError::InvalidTotp(format!(
                    "invalid base32 character '{other}'"
                )));
            }
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// Compute a 6-digit RFC 6238 TOTP code (SHA-1, 30s time step) for `unix_secs`.
pub fn generate_totp_sha1(base32_secret: &str, unix_secs: u64) -> Result<String, AuthError> {
    let key = decode_base32(base32_secret)?;
    let counter = unix_secs / 30;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key)
        .map_err(|_| AuthError::InvalidTotp("HMAC-SHA1 key init failed".into()))?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let bin_code = ((u32::from(digest[offset] & 0x7f)) << 24)
        | ((u32::from(digest[offset + 1])) << 16)
        | ((u32::from(digest[offset + 2])) << 8)
        | u32::from(digest[offset + 3]);
    let otp = bin_code % 1_000_000;
    Ok(format!("{otp:06}"))
}

/// Load a persisted `IecToken` from disk (refusing symlinks and oversized files).
pub fn load_token_file(path: &Path) -> Result<IecToken, AuthError> {
    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|e| AuthError::Io(format!("stat '{}': {e}", path.display())))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(AuthError::Io(format!(
            "token path '{}' must be a regular non-symlink file",
            path.display()
        )));
    }
    if lmeta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(AuthError::Io(format!(
            "token file '{}' exceeds {} bytes",
            path.display(),
            MAX_TOKEN_FILE_BYTES
        )));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| AuthError::Io(format!("open '{}': {e}", path.display())))?;
    let mut raw = String::new();
    std::io::Read::read_to_string(&mut file, &mut raw)
        .map_err(|e| AuthError::Io(format!("read '{}': {e}", path.display())))?;
    let token: IecToken = serde_json::from_str(&raw)
        .map_err(|e| AuthError::Protocol(format!("invalid token JSON: {e}")))?;
    if token.id_token.trim().is_empty() && token.refresh_token.trim().is_empty() {
        return Err(AuthError::Protocol(
            "token file missing both id_token and refresh_token".into(),
        ));
    }
    Ok(token)
}

/// Atomically persist `IecToken` to `path` with owner-only `0600` permissions (never follows symlinks).
pub fn save_token_file_atomic(path: &Path, token: &IecToken) -> Result<(), AuthError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(AuthError::Io(format!(
            "refusing to overwrite symlink token path '{}'",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| AuthError::Io(format!("create_dir_all '{}': {e}", parent.display())))?;
    let nonce = random_state_nonce();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("iec_token.json");
    let tmp = parent.join(format!(".{file_name}.{nonce}.tmp"));
    let body = serde_json::to_string_pretty(token)
        .map_err(|e| AuthError::Protocol(format!("serialize token: {e}")))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        if let Ok(dir_f) = std::fs::File::open(parent) {
            let _ = dir_f.sync_all();
        }
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(AuthError::Io(format!(
            "atomic write '{}': {e}",
            path.display()
        )));
    }
    Ok(())
}

/// Atomically persist an in-flight `OtpChallenge` with `0600` permissions for non-TTY 2-step auth.
pub fn save_challenge_file_atomic(path: &Path, challenge: &OtpChallenge) -> Result<(), AuthError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(AuthError::Io(format!(
            "refusing to overwrite symlink challenge path '{}'",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| AuthError::Io(format!("create_dir_all '{}': {e}", parent.display())))?;
    let nonce = random_state_nonce();
    let tmp = parent.join(format!(".iec-challenge.{nonce}.tmp"));
    let body = serde_json::to_string_pretty(challenge)
        .map_err(|e| AuthError::Protocol(format!("serialize challenge: {e}")))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(AuthError::Io(format!(
            "atomic write '{}': {e}",
            path.display()
        )));
    }
    Ok(())
}

/// Load a persisted `0600` `OtpChallenge` file (refusing symlinks and oversized files).
pub fn load_challenge_file(path: &Path) -> Result<OtpChallenge, AuthError> {
    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|e| AuthError::Io(format!("stat '{}': {e}", path.display())))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() || lmeta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(AuthError::Io(format!(
            "challenge path '{}' must be a small regular non-symlink file",
            path.display()
        )));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| AuthError::Io(format!("open '{}': {e}", path.display())))?;
    let mut raw = String::new();
    std::io::Read::read_to_string(&mut file, &mut raw)
        .map_err(|e| AuthError::Io(format!("read '{}': {e}", path.display())))?;
    serde_json::from_str::<OtpChallenge>(&raw)
        .map_err(|e| AuthError::Protocol(format!("invalid challenge JSON: {e}")))
}

fn classify_factor_type(factor: &serde_json::Value) -> String {
    let ftype = factor
        .get("factorType")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let email = factor
        .pointer("/profile/email")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if ftype == "email" && email.contains("@sns.iec.co.il") {
        "sms".to_string()
    } else {
        ftype.to_string()
    }
}

/// Extract Okta form_post authorization code from HTML response.
pub fn extract_okta_authorize_code(html: &str) -> Option<String> {
    let marker = "name=\"code\"";
    let alt_marker = "name='code'";
    let pos = html.find(marker).or_else(|| html.find(alt_marker))?;
    let tail = &html[pos..];
    let val_key = if let Some(v) = tail.find("value=\"") {
        (&tail[v + 7..], '"')
    } else if let Some(v) = tail.find("value='") {
        (&tail[v + 7..], '\'')
    } else {
        return None;
    };
    let end = val_key.0.find(val_key.1)?;
    let raw = &val_key.0[..end];
    let unescaped = raw
        .replace("\\x2d", "-")
        .replace("\\x5f", "_")
        .replace("&#x2d;", "-")
        .replace("&#x5f;", "_");
    (!unescaped.is_empty()).then_some(unescaped)
}

/// Step 1 of IEC Okta login: discover factors for `{id_number}@iec.co.il` and trigger OTP send.
pub async fn start_otp_login(
    http: &reqwest::Client,
    egress: &EgressPolicy,
    okta_base_url: &str,
    id_number: &str,
    prefer_sms: bool,
) -> Result<OtpChallenge, AuthError> {
    let id_trimmed = id_number.trim();
    if id_trimmed.is_empty() || !id_trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AuthError::Protocol(
            "Israeli ID number must contain ASCII digits only".into(),
        ));
    }
    let base = okta_base_url.trim_end_matches('/');
    let authn_url = format!("{base}/api/v1/authn");
    egress
        .check_url(&authn_url)
        .map_err(|e| AuthError::EgressBlocked(e.to_string()))?;

    let body = serde_json::json!({ "username": format!("{id_trimmed}@iec.co.il") });
    let resp = http
        .post(&authn_url)
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| AuthError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(AuthError::Protocol(format!(
            "Okta /api/v1/authn returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let json_val: serde_json::Value = serde_json::from_str(
        &resp
            .text()
            .await
            .map_err(|e| AuthError::Http(e.to_string()))?,
    )
    .map_err(|e| AuthError::Protocol(format!("invalid /api/v1/authn JSON: {e}")))?;

    let state_token = json_val
        .get("stateToken")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::Protocol("Okta /api/v1/authn missing stateToken".into()))?
        .to_string();
    let factors = json_val
        .pointer("/_embedded/factors")
        .and_then(serde_json::Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| AuthError::Protocol("Okta /api/v1/authn returned no MFA factors".into()))?;

    let selected = factors
        .iter()
        .find(|f| {
            let is_sms = classify_factor_type(f) == "sms";
            (prefer_sms && is_sms) || (!prefer_sms && !is_sms)
        })
        .unwrap_or(&factors[0]);
    let factor_id = selected
        .get("id")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::Protocol("Okta factor missing id".into()))?
        .to_string();
    let factor_type = classify_factor_type(selected);

    let verify_url = format!("{base}/api/v1/authn/factors/{factor_id}/verify");
    egress
        .check_url(&verify_url)
        .map_err(|e| AuthError::EgressBlocked(e.to_string()))?;
    let trigger_body = serde_json::json!({ "stateToken": &state_token });
    let trigger_resp = http
        .post(&verify_url)
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .body(trigger_body.to_string())
        .send()
        .await
        .map_err(|e| AuthError::Http(e.to_string()))?;
    if !trigger_resp.status().is_success() {
        return Err(AuthError::Protocol(format!(
            "Okta OTP trigger returned HTTP {}",
            trigger_resp.status().as_u16()
        )));
    }
    Ok(OtpChallenge {
        state_token,
        factor_id,
        factor_type,
    })
}

/// Step 2 of IEC Okta login: verify OTP code, run PKCE authorize, and exchange code for `IecToken`.
pub async fn complete_otp_login(
    http: &reqwest::Client,
    egress: &EgressPolicy,
    okta_base_url: &str,
    client_id: &str,
    redirect_uri: &str,
    challenge: &OtpChallenge,
    otp_code: &str,
) -> Result<IecToken, AuthError> {
    let code_clean: String = otp_code.chars().filter(|c| c.is_ascii_digit()).collect();
    if code_clean.is_empty() {
        return Err(AuthError::Protocol("OTP code must contain digits".into()));
    }
    let base = okta_base_url.trim_end_matches('/');
    let verify_url = format!("{base}/api/v1/authn/factors/{}/verify", challenge.factor_id);
    egress
        .check_url(&verify_url)
        .map_err(|e| AuthError::EgressBlocked(e.to_string()))?;

    let verify_body = serde_json::json!({
        "stateToken": challenge.state_token,
        "passCode": code_clean,
    });
    let verify_resp = http
        .post(&verify_url)
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .body(verify_body.to_string())
        .send()
        .await
        .map_err(|e| AuthError::Http(e.to_string()))?;
    if !verify_resp.status().is_success() {
        return Err(AuthError::Protocol(format!(
            "Okta OTP verify returned HTTP {}",
            verify_resp.status().as_u16()
        )));
    }
    let verify_json: serde_json::Value = serde_json::from_str(
        &verify_resp
            .text()
            .await
            .map_err(|e| AuthError::Http(e.to_string()))?,
    )
    .map_err(|e| AuthError::Protocol(format!("invalid OTP verify JSON: {e}")))?;

    let session_token = verify_json
        .get("sessionToken")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthError::Protocol("Okta OTP verify missing sessionToken".into()))?;

    let (code_verifier, code_challenge) = generate_pkce_pair();
    let mut auth_url = Url::parse(&format!("{base}/oauth2/default/v1/authorize"))
        .map_err(|e| AuthError::Protocol(format!("invalid Okta base URL: {e}")))?;
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("response_type", "id_token code")
        .append_pair("response_mode", "form_post")
        .append_pair("scope", OAUTH_SCOPE)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("state", &random_state_nonce())
        .append_pair("nonce", &random_state_nonce())
        .append_pair("code_challenge_method", "S256")
        .append_pair("sessionToken", session_token)
        .append_pair("code_challenge", &code_challenge);
    egress
        .check_url(auth_url.as_str())
        .map_err(|e| AuthError::EgressBlocked(e.to_string()))?;

    let auth_resp = http
        .get(auth_url)
        .send()
        .await
        .map_err(|e| AuthError::Http(e.to_string()))?;
    if !auth_resp.status().is_success() {
        return Err(AuthError::Protocol(format!(
            "Okta /authorize returned HTTP {}",
            auth_resp.status().as_u16()
        )));
    }
    let html = auth_resp
        .text()
        .await
        .map_err(|e| AuthError::Http(e.to_string()))?;
    let auth_code = extract_okta_authorize_code(&html).ok_or_else(|| {
        AuthError::Protocol("Okta /authorize HTML missing hidden authorization code".into())
    })?;

    let token_url = format!("{base}/oauth2/default/v1/token");
    egress
        .check_url(&token_url)
        .map_err(|e| AuthError::EgressBlocked(e.to_string()))?;
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", client_id)
        .append_pair("code_verifier", &code_verifier)
        .append_pair("grant_type", "authorization_code")
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code", &auth_code)
        .finish();
    let tok_resp = http
        .post(&token_url)
        .header("accept", "application/json")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .map_err(|e| AuthError::Http(e.to_string()))?;
    if !tok_resp.status().is_success() {
        return Err(AuthError::Protocol(format!(
            "Okta token exchange returned HTTP {}",
            tok_resp.status().as_u16()
        )));
    }
    let tok_text = tok_resp
        .text()
        .await
        .map_err(|e| AuthError::Http(e.to_string()))?;
    serde_json::from_str::<IecToken>(&tok_text)
        .map_err(|e| AuthError::Protocol(format!("invalid Okta token response: {e}")))
}

/// Refresh an IEC `IecToken` using its OAuth2 `refresh_token`.
pub async fn refresh_iec_token(
    http: &reqwest::Client,
    egress: &EgressPolicy,
    okta_base_url: &str,
    client_id: &str,
    redirect_uri: &str,
    current: &IecToken,
) -> Result<IecToken, AuthError> {
    if current.refresh_token.trim().is_empty() {
        return Err(AuthError::Protocol(
            "cannot refresh IEC token: refresh_token is empty".into(),
        ));
    }
    let base = okta_base_url.trim_end_matches('/');
    let token_url = format!("{base}/oauth2/default/v1/token");
    egress
        .check_url(&token_url)
        .map_err(|e| AuthError::EgressBlocked(e.to_string()))?;

    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("refresh_token", &current.refresh_token)
        .append_pair("grant_type", "refresh_token")
        .append_pair("scope", OAUTH_SCOPE)
        .finish();
    let resp = http
        .post(&token_url)
        .header("accept", "application/json")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .map_err(|e| AuthError::Transient(format!("Okta refresh network error: {e}")))?;
    let status = resp.status();
    let status_u16 = status.as_u16();
    let body = resp
        .text()
        .await
        .map_err(|e| AuthError::Transient(format!("Okta refresh read error: {e}")))?;
    if !status.is_success() {
        let err_code = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| format!("http_{status_u16}"));
        if matches!(status_u16, 400 | 401 | 403) {
            return Err(AuthError::Permanent(format!(
                "Okta refresh returned HTTP {status_u16} ({err_code})"
            )));
        }
        return Err(AuthError::Transient(format!(
            "Okta refresh returned HTTP {status_u16} ({err_code})"
        )));
    }
    let mut refreshed: IecToken = serde_json::from_str(&body)
        .map_err(|e| AuthError::Protocol(format!("invalid Okta refresh JSON: {e}")))?;
    if refreshed.refresh_token.is_empty() {
        refreshed.refresh_token = current.refresh_token.clone();
    }
    Ok(refreshed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn rfc6238_totp_sha1_matches_test_vector() {
        let rfc6238_b32_vec = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(generate_totp_sha1(rfc6238_b32_vec, 59).unwrap(), "287082");
        assert_eq!(generate_totp_sha1(rfc6238_b32_vec, 1_111_111_109).unwrap(), "081804");
        assert_eq!(generate_totp_sha1(rfc6238_b32_vec, 1_234_567_890).unwrap(), "005924");
    }

    #[test]
    fn token_debug_redacts_secrets_and_saves_0600_atomic() {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#);
        let payload = URL_SAFE_NO_PAD.encode(r#"{"iat":1700000000,"exp":1700003600}"#);
        let fake_jwt = format!("{header}.{payload}.sig");
        let tok = IecToken {
            access_token: "example-acc-val".into(),
            refresh_token: "example-ref-val".into(),
            id_token: fake_jwt,
            token_type: "Bearer".into(),
            expires_in: 3600,
            scope: OAUTH_SCOPE.into(),
        };
        let dbg = format!("{tok:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("example-acc-val"));
        assert!(!dbg.contains("example-ref-val"));
        assert_eq!(tok.seconds_until_expiry(1_700_000_000), Some(3600));
        assert!(!tok.needs_refresh(1_700_000_000, 300));
        assert!(tok.needs_refresh(1_700_003_400, 300));

        let dir = tempdir().unwrap();
        let path = dir.path().join("iec_token.json");
        save_token_file_atomic(&path, &tok).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = load_token_file(&path).unwrap();
        assert_eq!(loaded, tok);
    }

    #[test]
    fn extract_okta_authorize_code_parses_hidden_form_input() {
        let html = r#"<html><form><input type="hidden" name="code" value="abc\x2d123_XYZ"/></form></html>"#;
        assert_eq!(
            extract_okta_authorize_code(html).as_deref(),
            Some("abc-123_XYZ")
        );
    }
}

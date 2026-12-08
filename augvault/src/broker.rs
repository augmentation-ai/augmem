//! Zero-secret `vault_use` broker (`#24423`).
//!
//! Security guarantees:
//! - Only `https://` URLs allowed (non-HTTPS, userinfo, control chars, invalid hosts refused).
//! - Exact domain/host pin validation against `metadata.allowed_domains` (403 on mismatch +
//!   Dead-Man's Lock violation burst tracking).
//! - Refuses execution when ANY proxy env var (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
//!   lowercase variants) is set, eliminating proxy secret exfiltration.
//! - Refuses cross-origin `3xx` redirects (`follow_redirects = false`; any `3xx` `Location`
//!   pointing off the pinned origin is blocked).
//! - Supports `0600` `$file:` ephemeral credential drop inside a verified `0700` non-symlink dir,
//!   returning only the `$file:<path>` handle (zero secret bytes in JSON output).
//! - Scrubs any accidental secret echo (raw, URL-encoded, or Base64-encoded) from returned
//!   status text, response headers, and body preview so ZERO secret bytes ever reach LLM or
//!   workspace.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::biometric::BiometricGate;
use crate::db::{
    hex_encode, refuse_if_symlink, verify_dir_0700, CredentialKind, SecretPayload, VaultDb,
};
use crate::deadman::DeadManLock;
use crate::VaultError;

const PROXY_ENV_VARS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

const MAX_RESPONSE_BODY_BYTES: usize = 65_536;

/// Requested HTTP execution using a vault-held credential without revealing secret bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpBrokerRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    15_000
}

/// Requested `0600` `$file:` ephemeral drop for local CLI/SDK consumers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralDropRequest {
    pub target_dir: String,
    #[serde(default = "default_drop_ttl_secs")]
    pub ttl_secs: u64,
}

fn default_drop_ttl_secs() -> u64 {
    60
}

/// Action requested through `vault_use`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum VaultUseAction {
    HttpRequest(HttpBrokerRequest),
    EphemeralFileDrop(EphemeralDropRequest),
}

/// Top-level `vault_use` request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultUseRequest {
    pub cred_id: String,
    #[serde(flatten)]
    pub action: VaultUseAction,
}

/// Sanitized HTTP response returned to caller (ZERO secret bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpBrokerResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body_preview: String,
    pub redacted_echo_count: usize,
}

/// Sanitized `$file:` ephemeral drop response (ZERO secret bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralDropResponse {
    pub file_ref: String,
    pub path: String,
    pub mode_octal: String,
    pub expires_at_unix_ms: u64,
}

/// Broker result body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrokerResponse {
    Http(HttpBrokerResponse),
    EphemeralFile(EphemeralDropResponse),
}

/// Top-level `vault_use` response returned over IPC / MCP JSON-RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultUseResponse {
    pub ok: bool,
    pub cred_id: String,
    pub auth_verifier: String,
    pub result: BrokerResponse,
}

/// Internal outbound HTTP request passed to `HttpTransport` (only inside `augvaultd`).
#[derive(Clone)]
pub struct OutboundHttpCall {
    pub method: String,
    pub url: String,
    pub pinned_host: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub timeout_ms: u64,
}

/// Raw HTTP response returned by `HttpTransport` before secret scrubbing & redirect validation.
#[derive(Debug, Clone)]
pub struct RawHttpReply {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

/// Pluggable single-hop HTTPS transport (`follow_redirects = false`).
pub trait HttpTransport: Send + Sync {
    fn execute(&self, call: &OutboundHttpCall) -> Result<RawHttpReply, VaultError>;
}

/// Fail-closed default transport when daemon runs in offline/local mode without an HTTPS client.
#[derive(Debug, Default)]
pub struct OfflineRefusingTransport;

impl HttpTransport for OfflineRefusingTransport {
    fn execute(&self, call: &OutboundHttpCall) -> Result<RawHttpReply, VaultError> {
        Err(VaultError::UnsupportedPlatform(format!(
            "no live HTTPS transport configured for {}",
            call.pinned_host
        )))
    }
}

/// Parsed HTTPS URL components validated strictly without external URL crates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedHttpsUrl {
    pub host: String,
    pub port: u16,
    pub authority: String,
}

/// Strictly validate `https://` scheme, reject userinfo/control chars, extract normalized host,
/// and verify exact domain/host pin against `allowed_domains`.
pub fn validate_https_pinned_url(
    url: &str,
    cred_id: &str,
    allowed_domains: &[String],
) -> Result<ValidatedHttpsUrl, VaultError> {
    if url.is_empty() || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(VaultError::InvalidInput(
            "url contains whitespace or control characters".to_string(),
        ));
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(VaultError::InsecureScheme(
            "vault_use strictly requires https:// scheme".to_string(),
        ));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(VaultError::InvalidInput("url missing host".to_string()));
    }
    if authority.contains('@') {
        return Err(VaultError::InvalidInput(
            "url userinfo (@) is forbidden".to_string(),
        ));
    }

    let (raw_host, port) = if let Some(bracket_end) = authority.find(']') {
        if !authority.starts_with('[') {
            return Err(VaultError::InvalidInput("malformed host".to_string()));
        }
        let host = &authority[..=bracket_end];
        let after = &authority[bracket_end + 1..];
        let port = if after.is_empty() {
            443
        } else if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| VaultError::InvalidInput("invalid port".to_string()))?
        } else {
            return Err(VaultError::InvalidInput("malformed authority".to_string()));
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| VaultError::InvalidInput("invalid port".to_string()))?;
        (h, port)
    } else {
        (authority, 443)
    };

    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains('/') || host.contains('\\') || host.contains("..") {
        return Err(VaultError::InvalidInput("invalid url host".to_string()));
    }

    let pinned = allowed_domains
        .iter()
        .any(|allowed| host_matches_pin(&host, allowed));
    if !pinned {
        return Err(VaultError::DomainPinMismatch {
            host,
            cred_id: cred_id.to_string(),
        });
    }

    Ok(ValidatedHttpsUrl {
        host,
        port,
        authority: authority.to_ascii_lowercase(),
    })
}

fn host_matches_pin(host: &str, allowed: &str) -> bool {
    let pin = allowed.trim().trim_end_matches('.').to_ascii_lowercase();
    if pin.is_empty() {
        return false;
    }
    if let Some(suffix) = pin.strip_prefix("*.") {
        // Explicit wildcard pin matches only strict single/multi-label subdomain, never apex.
        if suffix.is_empty() {
            return false;
        }
        host.ends_with(&format!(".{suffix}")) && host.len() > suffix.len() + 1
    } else {
        host == pin
    }
}

/// Fail closed if any HTTP/HTTPS/ALL proxy environment variable is configured.
pub fn check_no_proxy_env(
    env_overrides: Option<&BTreeMap<String, String>>,
) -> Result<(), VaultError> {
    if let Some(map) = env_overrides {
        for &var in PROXY_ENV_VARS {
            if let Some(val) = map.get(var) {
                if !val.trim().is_empty() {
                    return Err(VaultError::ProxyForbidden(var.to_string()));
                }
            }
        }
        return Ok(());
    }
    for &var in PROXY_ENV_VARS {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() {
                return Err(VaultError::ProxyForbidden(var.to_string()));
            }
        }
    }
    Ok(())
}

/// Scrub raw, URL-encoded, and Base64-encoded secret forms from any outbound string.
/// Returns `(scrubbed_string, total_replacements)`.
pub fn scrub_secrets(input: &str, secrets: &[&str]) -> (String, usize) {
    let mut out = input.to_string();
    let mut count = 0usize;
    for &secret in secrets {
        if secret.is_empty() {
            continue;
        }
        let mut variants = vec![secret.to_string()];
        let url_enc = percent_encode_strict(secret);
        if url_enc != secret {
            variants.push(url_enc);
        }
        let b64 = base64_encode(secret.as_bytes());
        if b64.len() >= 6 && b64 != secret {
            variants.push(b64);
        }
        for variant in variants {
            if variant.is_empty() {
                continue;
            }
            let hits = out.matches(&variant).count();
            if hits > 0 {
                count = count.saturating_add(hits);
                out = out.replace(&variant, "[REDACTED_SECRET]");
            }
        }
    }
    (out, count)
}

fn percent_encode_strict(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Zero-secret broker running inside `augvaultd`.
pub struct VaultBroker {
    transport: Box<dyn HttpTransport>,
    env_overrides: Option<BTreeMap<String, String>>,
    ephemeral_files: Vec<(PathBuf, u64)>,
}

impl VaultBroker {
    pub fn new(transport: Box<dyn HttpTransport>) -> Self {
        Self {
            transport,
            env_overrides: None,
            ephemeral_files: Vec::new(),
        }
    }

    pub fn with_env_overrides(mut self, env: BTreeMap<String, String>) -> Self {
        self.env_overrides = Some(env);
        self
    }

    /// Securely overwrite and unlink all expired ephemeral `$file:` drops.
    pub fn sweep_expired_drops(&mut self, now_ms: u64) {
        let mut keep = Vec::new();
        for (path, expires_at) in self.ephemeral_files.drain(..) {
            if now_ms >= expires_at {
                shred_ephemeral_file(&path);
            } else {
                keep.push((path, expires_at));
            }
        }
        self.ephemeral_files = keep;
    }

    /// Securely overwrite and unlink ALL ephemeral `$file:` drops (e.g. on vault seal/shutdown).
    pub fn shred_all_drops(&mut self) {
        for (path, _) in self.ephemeral_files.drain(..) {
            shred_ephemeral_file(&path);
        }
    }

    /// Execute a `vault_use` call with full Dead-Man, domain-pin, proxy, biometric, and
    /// secret-scrubbing enforcement.
    pub fn execute(
        &mut self,
        db: &VaultDb,
        deadman: &mut DeadManLock,
        biometric: &mut BiometricGate,
        req: &VaultUseRequest,
        caller_uid: u32,
        now_ms: u64,
    ) -> Result<VaultUseResponse, VaultError> {
        self.sweep_expired_drops(now_ms);
        deadman.check_health(now_ms)?;

        let meta = db
            .get_metadata(&req.cred_id)
            .ok_or_else(|| VaultError::CredentialNotFound(req.cred_id.clone()))?
            .clone();

        match &req.action {
            VaultUseAction::HttpRequest(http_req) => {
                check_no_proxy_env(self.env_overrides.as_ref())?;
                let validated = match validate_https_pinned_url(
                    &http_req.url,
                    &req.cred_id,
                    &meta.allowed_domains,
                ) {
                    Ok(v) => v,
                    Err(err @ VaultError::DomainPinMismatch { .. }) => {
                        if deadman.record_domain_violation(now_ms) {
                            biometric.invalidate_all();
                            self.shred_all_drops();
                        }
                        return Err(err);
                    }
                    Err(other) => return Err(other),
                };

                let method = validate_http_method(&http_req.method)?;
                let verifier = biometric.authorize(
                    &meta.policy,
                    &meta.cred_id,
                    &meta.label,
                    &validated.host,
                    &format!("{} {}", method, http_req.url),
                    caller_uid,
                    now_ms,
                )?;

                let (_m, secret) =
                    deadman.with_key(now_ms, |key| db.decrypt_secret(key, &req.cred_id))?;

                let mut headers = http_req.headers.clone();
                inject_credential_header(&meta.kind, &secret, &mut headers)?;

                let call = OutboundHttpCall {
                    method,
                    url: http_req.url.clone(),
                    pinned_host: validated.host.clone(),
                    headers,
                    body: http_req.body.clone(),
                    timeout_ms: http_req.timeout_ms.clamp(500, 120_000),
                };

                let raw_reply = self.transport.execute(&call)?;

                // Refuse cross-origin 3xx redirects so secrets never leak across hosts.
                if (300..=399).contains(&raw_reply.status) {
                    if let Some(loc) = find_header_case_insensitive(&raw_reply.headers, "location")
                    {
                        if is_cross_origin_redirect(&validated.host, loc) {
                            return Err(VaultError::CrossOriginRedirect {
                                from_host: validated.host,
                                location: scrub_secrets(loc, &[secret.expose()]).0,
                            });
                        }
                    }
                }

                let mut secret_candidates: Vec<String> = vec![secret.expose().to_string()];
                if let CredentialKind::HttpBasic { ref username } = meta.kind {
                    secret_candidates.push(format!("{username}:{}", secret.expose()));
                }
                let secret_refs: Vec<&str> = secret_candidates.iter().map(String::as_str).collect();

                let mut total_redactions = 0usize;
                let mut clean_headers = BTreeMap::new();
                for (k, v) in &raw_reply.headers {
                    let lower = k.to_ascii_lowercase();
                    if lower == "authorization"
                        || lower == "set-cookie"
                        || lower == "proxy-authenticate"
                    {
                        clean_headers.insert(k.clone(), "[REDACTED_SENSITIVE_HEADER]".to_string());
                        total_redactions = total_redactions.saturating_add(1);
                        continue;
                    }
                    let (sv, n) = scrub_secrets(v, &secret_refs);
                    total_redactions = total_redactions.saturating_add(n);
                    clean_headers.insert(k.clone(), sv);
                }

                let truncated = if raw_reply.body.len() > MAX_RESPONSE_BODY_BYTES {
                    &raw_reply.body[..MAX_RESPONSE_BODY_BYTES]
                } else {
                    &raw_reply.body
                };
                let (clean_body, body_hits) = scrub_secrets(truncated, &secret_refs);
                total_redactions = total_redactions.saturating_add(body_hits);

                Ok(VaultUseResponse {
                    ok: true,
                    cred_id: req.cred_id.clone(),
                    auth_verifier: verifier,
                    result: BrokerResponse::Http(HttpBrokerResponse {
                        status: raw_reply.status,
                        headers: clean_headers,
                        body_preview: clean_body,
                        redacted_echo_count: total_redactions,
                    }),
                })
            }
            VaultUseAction::EphemeralFileDrop(drop_req) => {
                let target_dir = PathBuf::from(&drop_req.target_dir);
                verify_dir_0700(&target_dir)?;

                let verifier = biometric.authorize(
                    &meta.policy,
                    &meta.cred_id,
                    &meta.label,
                    "local-ephemeral-file",
                    &format!("$file drop into {}", target_dir.display()),
                    caller_uid,
                    now_ms,
                )?;

                let (_m, secret) =
                    deadman.with_key(now_ms, |key| db.decrypt_secret(key, &req.cred_id))?;

                let mut rand_id = [0u8; 12];
                getrandom::fill(&mut rand_id)
                    .map_err(|e| VaultError::CryptoFailure(format!("getrandom drop name: {e}")))?;
                let drop_path =
                    target_dir.join(format!("augvault-ephem-{}.sec", hex_encode(&rand_id)));
                refuse_if_symlink(&drop_path)?;

                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&drop_path)
                    .map_err(|e| VaultError::Io(format!("create ephemeral drop: {e}")))?;
                f.write_all(secret.expose().as_bytes())
                    .and_then(|()| f.sync_all())
                    .map_err(|e| VaultError::Io(format!("write ephemeral drop: {e}")))?;
                drop(f);
                fs::set_permissions(&drop_path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| VaultError::Io(format!("chmod 0600 drop: {e}")))?;

                let ttl_ms = drop_req.ttl_secs.clamp(5, 3_600).saturating_mul(1_000);
                let expires_at = now_ms.saturating_add(ttl_ms);
                self.ephemeral_files.push((drop_path.clone(), expires_at));

                let path_str = drop_path.display().to_string();
                Ok(VaultUseResponse {
                    ok: true,
                    cred_id: req.cred_id.clone(),
                    auth_verifier: verifier,
                    result: BrokerResponse::EphemeralFile(EphemeralDropResponse {
                        file_ref: format!("$file:{path_str}"),
                        path: path_str,
                        mode_octal: "0600".to_string(),
                        expires_at_unix_ms: expires_at,
                    }),
                })
            }
        }
    }
}

fn validate_http_method(method: &str) -> Result<String, VaultError> {
    let upper = method.trim().to_ascii_uppercase();
    match upper.as_str() {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" => Ok(upper),
        _ => Err(VaultError::InvalidInput(format!(
            "unsupported HTTP method: {method}"
        ))),
    }
}

fn inject_credential_header(
    kind: &CredentialKind,
    secret: &SecretPayload,
    headers: &mut BTreeMap<String, String>,
) -> Result<(), VaultError> {
    match kind {
        CredentialKind::HttpBearer => {
            headers.insert(
                "Authorization".to_string(),
                format!("Bearer {}", secret.expose()),
            );
            Ok(())
        }
        CredentialKind::HttpHeader { header_name } => {
            if header_name.trim().is_empty()
                || header_name.contains('\r')
                || header_name.contains('\n')
            {
                return Err(VaultError::InvalidInput(
                    "invalid credential header_name".to_string(),
                ));
            }
            headers.insert(header_name.clone(), secret.expose().to_string());
            Ok(())
        }
        CredentialKind::HttpBasic { username } => {
            let raw = format!("{username}:{}", secret.expose());
            let encoded = base64_encode(raw.as_bytes());
            headers.insert("Authorization".to_string(), format!("Basic {encoded}"));
            Ok(())
        }
        CredentialKind::EphemeralFile { .. } => Err(VaultError::InvalidInput(
            "credential kind is ephemeral_file; use ephemeral_file_drop action".to_string(),
        )),
    }
}

fn find_header_case_insensitive<'a>(
    headers: &'a BTreeMap<String, String>,
    name: &str,
) -> Option<&'a str> {
    let target = name.to_ascii_lowercase();
    headers
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase() == target)
        .map(|(_, v)| v.as_str())
}

fn is_cross_origin_redirect(origin_host: &str, location: &str) -> bool {
    let trimmed = location.trim();
    if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        // Same-origin relative path redirect.
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        // Protocol-relative (`//evil.com`), `http://`, or unknown scheme -> cross-origin!
        return true;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.contains('@') {
        return true;
    }
    let target_host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    target_host != origin_host.to_ascii_lowercase()
}

fn shred_ephemeral_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return;
        }
        let len = meta.size() as usize;
        if let Ok(mut f) = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            let zeros = vec![0u8; len.max(64)];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
        let _ = fs::remove_file(path);
    }
}

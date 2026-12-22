//! Zero-secret `vault_use` broker (`#24423`).
//!
//! Security guarantees:
//! - Only `https://` URLs allowed (non-HTTPS, userinfo, control chars, invalid hosts refused).
//! - Exact domain/host pin validation against `metadata.allowed_domains` (403 on mismatch +
//!   Dead-Man's Lock violation burst tracking).
//! - Refuses execution when ANY proxy env var (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
//!   lowercase variants) is set, eliminating proxy secret exfiltration.
//! - Refuses ALL `3xx` redirects (`follow_redirects = false` explicitly passed to
//!   `HttpTransport`; any `3xx` status on a credential-bearing call is rejected outright).
//! - Supports `0600` `$file:` ephemeral credential drop inside a verified `0700` non-symlink dir,
//!   returning only the `$file:<path>` handle (zero secret bytes in JSON output).
//! - Scrubs accidental secret echoes (raw, URL-encoded, Base64, lowercase/uppercase hex, and
//!   JSON \u00XX unicode escapes) from returned status text, response headers, and body preview.
//!   Defaults credential-bearing body_preview to 512 bytes unless return_body=true is explicitly
//!   requested. Residual risk (accepted): exact-match scrubbing cannot catch arbitrary custom
//!   upstream encodings or cross-chunk splits, so callers must keep return_body=false by default.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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

pub const DEFAULT_BODY_PREVIEW_BYTES: usize = 512;
const MAX_RESPONSE_BODY_BYTES: usize = 65_536;
const DROP_DIR_ENV_VAR: &str = "AUGVAULT_DROP_DIR";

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
    /// Gate larger response body previews (>512 bytes) behind explicit opt-in (DeepSeek 4 V3).
    #[serde(default)]
    pub return_body: bool,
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
    pub content_length: usize,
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
    pub follow_redirects: bool,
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
        if call.follow_redirects {
            return Err(VaultError::InvalidInput(
                "follow_redirects must be false on credential-bearing calls".to_string(),
            ));
        }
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

fn parse_strict_port(port_str: &str) -> Result<u16, VaultError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VaultError::InvalidInput("invalid port".to_string()));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| VaultError::InvalidInput("invalid port".to_string()))?;
    if port == 0 {
        return Err(VaultError::InvalidInput("invalid port".to_string()));
    }
    Ok(port)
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
            parse_strict_port(port_str)?
        } else {
            return Err(VaultError::InvalidInput("malformed authority".to_string()));
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = parse_strict_port(p)?;
        (h, port)
    } else {
        (authority, 443)
    };

    if raw_host.starts_with('[') && !raw_host.ends_with(']') {
        return Err(VaultError::InvalidInput("malformed host".to_string()));
    }
    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('.')
        || host.contains('/')
        || host.contains('\\')
        || host.contains("..")
    {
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
        let hex_lower = hex_encode(secret.as_bytes());
        if hex_lower.len() >= 8 && hex_lower != secret {
            let hex_upper = hex_lower.to_ascii_uppercase();
            variants.push(hex_lower);
            if hex_upper != secret {
                variants.push(hex_upper);
            }
        }
        let json_u_lower = json_unicode_escape(secret, false);
        if json_u_lower.len() >= 12 && json_u_lower != secret {
            variants.push(json_u_lower);
        }
        let json_u_upper = json_unicode_escape(secret, true);
        if json_u_upper.len() >= 12 && json_u_upper != secret {
            variants.push(json_u_upper);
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
    drop_root: Option<PathBuf>,
    ephemeral_files: Vec<(PathBuf, u64)>,
}

impl VaultBroker {
    pub fn new(transport: Box<dyn HttpTransport>) -> Self {
        Self {
            transport,
            env_overrides: None,
            drop_root: None,
            ephemeral_files: Vec::new(),
        }
    }

    pub fn with_env_overrides(mut self, env: BTreeMap<String, String>) -> Self {
        self.env_overrides = Some(env);
        self
    }

    pub fn with_drop_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.drop_root = Some(root.into());
        self
    }

    fn resolve_drop_root(&self) -> Result<Option<PathBuf>, VaultError> {
        let configured = if let Some(ref p) = self.drop_root {
            Some(p.clone())
        } else {
            let raw = match self.env_overrides.as_ref() {
                Some(map) => map.get(DROP_DIR_ENV_VAR).cloned(),
                None => std::env::var(DROP_DIR_ENV_VAR).ok(),
            };
            match raw {
                Some(val) => {
                    let trimmed = val.trim();
                    if trimmed.is_empty() {
                        return Err(VaultError::PermissionDenied(
                            "AUGVAULT_DROP_DIR is configured but empty".to_string(),
                        ));
                    }
                    Some(PathBuf::from(trimmed))
                }
                None => None,
            }
        };
        match configured {
            Some(root_path) => {
                verify_dir_0700(&root_path)?;
                let canon = fs::canonicalize(&root_path).map_err(|e| {
                    VaultError::PermissionDenied(format!(
                        "canonicalize AUGVAULT_DROP_DIR {}: {e}",
                        root_path.display()
                    ))
                })?;
                Ok(Some(canon))
            }
            None => Ok(None),
        }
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
                    follow_redirects: false,
                };

                let raw_reply = self.transport.execute(&call)?;

                // Refuse ALL 3xx redirects on credential-bearing calls (prevents cross-origin
                // secret exfiltration as well as same-origin POST->GET method/downgrade vectors).
                if (300..=399).contains(&raw_reply.status) {
                    let loc = find_header_case_insensitive(&raw_reply.headers, "location")
                        .map(|raw_loc| scrub_secrets(raw_loc, &[secret.expose()]).0)
                        .unwrap_or_else(|| {
                            format!("HTTP {} redirect without Location", raw_reply.status)
                        });
                    return Err(VaultError::CrossOriginRedirect {
                        from_host: validated.host,
                        location: loc,
                    });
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

                let body_cap = if http_req.return_body {
                    MAX_RESPONSE_BODY_BYTES
                } else {
                    DEFAULT_BODY_PREVIEW_BYTES
                };
                let (scrubbed_full, body_hits) = scrub_secrets(&raw_reply.body, &secret_refs);
                total_redactions = total_redactions.saturating_add(body_hits);
                let clean_body = truncate_utf8_prefix(&scrubbed_full, body_cap).to_string();

                Ok(VaultUseResponse {
                    ok: true,
                    cred_id: req.cred_id.clone(),
                    auth_verifier: verifier,
                    result: BrokerResponse::Http(HttpBrokerResponse {
                        status: raw_reply.status,
                        headers: clean_headers,
                        content_length: raw_reply.body.len(),
                        body_preview: clean_body,
                        redacted_echo_count: total_redactions,
                    }),
                })
            }
            VaultUseAction::EphemeralFileDrop(drop_req) => {
                let target_dir = PathBuf::from(&drop_req.target_dir);
                verify_dir_0700(&target_dir)?;
                let canon_target = fs::canonicalize(&target_dir).map_err(|e| {
                    VaultError::PermissionDenied(format!(
                        "canonicalize $file drop target_dir {}: {e}",
                        target_dir.display()
                    ))
                })?;
                if let Some(canon_root) = self.resolve_drop_root()? {
                    if !canon_target.starts_with(&canon_root) {
                        return Err(VaultError::PermissionDenied(format!(
                            "$file drop target_dir {} escapes configured AUGVAULT_DROP_DIR {}",
                            canon_target.display(),
                            canon_root.display()
                        )));
                    }
                }

                let verifier = biometric.authorize(
                    &meta.policy,
                    &meta.cred_id,
                    &meta.label,
                    "local-ephemeral-file",
                    &format!("$file drop into {}", canon_target.display()),
                    caller_uid,
                    now_ms,
                )?;

                let (_m, secret) =
                    deadman.with_key(now_ms, |key| db.decrypt_secret(key, &req.cred_id))?;

                let mut rand_id = [0u8; 12];
                getrandom::fill(&mut rand_id)
                    .map_err(|e| VaultError::CryptoFailure(format!("getrandom drop name: {e}")))?;
                let drop_path =
                    canon_target.join(format!("augvault-ephem-{}.sec", hex_encode(&rand_id)));
                refuse_if_symlink(&drop_path)?;

                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                }
                let mut f = opts
                    .open(&drop_path)
                    .map_err(|e| VaultError::Io(format!("create ephemeral drop: {e}")))?;
                f.write_all(secret.expose().as_bytes())
                    .and_then(|()| f.sync_all())
                    .map_err(|e| VaultError::Io(format!("write ephemeral drop: {e}")))?;
                drop(f);
                #[cfg(unix)]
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

fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn shred_ephemeral_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return;
        }
        let mut opts = OpenOptions::new();
        opts.write(true);
        #[cfg(unix)]
        {
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        if let Ok(mut f) = opts.open(path) {
            // Re-validate opened FD to close symlink/FIFO/device TOCTOU swaps.
            let Ok(fd_meta) = f.metadata() else {
                return;
            };
            if !fd_meta.file_type().is_file() {
                return;
            }
            let mut remaining = fd_meta.len().max(64);
            let zeros = [0u8; 65536];
            while remaining > 0 {
                let chunk = remaining.min(zeros.len() as u64) as usize;
                if f.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk as u64;
            }
            let _ = f.sync_all();
            drop(f);
            let _ = fs::remove_file(path);
        }
    }
}

fn json_unicode_escape(input: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(input.len() * 6);
    for ch in input.chars() {
        let code = ch as u32;
        if code <= 0xFFFF {
            if uppercase {
                out.push_str(&format!("\\u{:04X}", code));
            } else {
                out.push_str(&format!("\\u{:04x}", code));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod w23_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn hw23_02_shred_ephemeral_file_fd_checked_and_symlink_safe() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "augvault-hw23-shred-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let big = dir.join("eph.bin");
        fs::write(&big, vec![0xCCu8; 192 * 1024]).unwrap();
        shred_ephemeral_file(&big);
        assert!(!big.exists());

        let target = dir.join("keep.bin");
        fs::write(&target, b"keep-me").unwrap();
        #[cfg(unix)]
        {
            let link = dir.join("eph.link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            shred_ephemeral_file(&link);
            assert_eq!(fs::read(&target).unwrap(), b"keep-me");
            assert!(link.symlink_metadata().is_ok());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

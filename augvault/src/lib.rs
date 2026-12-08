//! Sibling encrypted secret vault (`augvault.dbf`) and daemon (`augvaultd`) for `augmem` v0.3.0.
//!
//! Security invariants:
//! - `K_vault` exists ONLY in `augvaultd` RAM (never in `augmem`, agent memory, logs, or stdout).
//! - Non-secret metadata pointers (`cred_id`, `label`, `kind`, `allowed_domains`, `policy`) are
//!   listable without exposing secret material.
//! - Every `augvault.dbf` open/write refuses symlinks (`O_NOFOLLOW`) and enforces `0600` file
//!   permissions inside a `0700` non-symlink parent directory.
//! - Non-Destructive Dead-Man's Lock locks `K_vault` with `mlock` and deterministically zeroizes
//!   RAM key material on heartbeat timeout, peer UID mismatch, domain-pin violation burst,
//!   anomaly threshold, or owner `remote_seal` / `shred_device_key` -- NEVER deleting or
//!   corrupting `augvault.dbf` on disk.
//! - Zero-secret `vault_use` broker enforces exact `https://` domain pins, forbids `HTTP_PROXY`
//!   exfiltration, refuses all `3xx` redirects (`follow_redirects = false`), enforces per-credential biometric policy,
//!   and scrubs any accidental secret echo before returning responses.

pub mod biometric;
pub mod broker;
pub mod db;
pub mod deadman;
pub mod ipc;
pub mod ipc_client;

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

pub use biometric::{
    AndroidS25PhoneLinkAdapter, BiometricChallenge, BiometricDecision, BiometricGate,
    BiometricVerifier, CredentialPolicy, LinuxPolkitFido2Adapter, MacOsTouchIdAdapter,
    SignedMockBiometricVerifier, WindowsHelloAdapter,
};
pub use broker::{
    scrub_secrets, validate_https_pinned_url, BrokerResponse, EphemeralDropRequest,
    EphemeralDropResponse, HttpBrokerRequest, HttpBrokerResponse, HttpTransport, VaultBroker,
    VaultUseAction, VaultUseRequest, VaultUseResponse,
};
pub use db::{
    Argon2Cost, CredentialKind, CredentialMetadata, PutCredentialInput, SecretPayload, VaultDb,
};
pub use deadman::{DeadManConfig, DeadManLock, LockReason, LockState};
#[cfg(unix)]
pub use ipc::verify_peer_uid;
pub use ipc::{VaultDaemonState, VaultIpcServer};
pub use ipc_client::{handle_vault_use_jsonrpc, vault_use_schema, VaultIpcClient};

/// Current wall-clock timestamp in Unix milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Constant-time equality for equal-length byte slices.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Deterministic error taxonomy for `augvault`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    Io(String),
    SymlinkRefused(String),
    InsecurePermissions { path: String, mode: u32 },
    InvalidFormat(String),
    InvalidPassphrase,
    CryptoFailure(String),
    VaultSealed(LockReason),
    CredentialNotFound(String),
    PermissionDenied(String),
    DomainPinMismatch { host: String, cred_id: String },
    InsecureScheme(String),
    ProxyForbidden(String),
    CrossOriginRedirect { from_host: String, location: String },
    BiometricDenied(String),
    BiometricTimedOut,
    InvalidInput(String),
    IpcProtocol(String),
    UnsupportedPlatform(String),
}

impl VaultError {
    /// Deterministic HTTP-like status code for broker / JSON-RPC callers.
    pub fn status_code(&self) -> u16 {
        match self {
            VaultError::InvalidInput(_) | VaultError::InsecureScheme(_) => 400,
            VaultError::InvalidPassphrase | VaultError::BiometricDenied(_) => 401,
            VaultError::PermissionDenied(_)
            | VaultError::DomainPinMismatch { .. }
            | VaultError::ProxyForbidden(_)
            | VaultError::CrossOriginRedirect { .. }
            | VaultError::SymlinkRefused(_)
            | VaultError::InsecurePermissions { .. } => 403,
            VaultError::CredentialNotFound(_) => 404,
            VaultError::BiometricTimedOut => 408,
            VaultError::VaultSealed(_) => 423,
            VaultError::Io(_)
            | VaultError::InvalidFormat(_)
            | VaultError::CryptoFailure(_)
            | VaultError::IpcProtocol(_)
            | VaultError::UnsupportedPlatform(_) => 500,
        }
    }

    pub fn code_str(&self) -> &'static str {
        match self {
            VaultError::Io(_) => "IO_ERROR",
            VaultError::SymlinkRefused(_) => "SYMLINK_REFUSED",
            VaultError::InsecurePermissions { .. } => "INSECURE_PERMISSIONS",
            VaultError::InvalidFormat(_) => "INVALID_FORMAT",
            VaultError::InvalidPassphrase => "INVALID_PASSPHRASE",
            VaultError::CryptoFailure(_) => "CRYPTO_FAILURE",
            VaultError::VaultSealed(_) => "VAULT_SEALED",
            VaultError::CredentialNotFound(_) => "CREDENTIAL_NOT_FOUND",
            VaultError::PermissionDenied(_) => "PERMISSION_DENIED",
            VaultError::DomainPinMismatch { .. } => "DOMAIN_PIN_MISMATCH",
            VaultError::InsecureScheme(_) => "INSECURE_SCHEME",
            VaultError::ProxyForbidden(_) => "PROXY_FORBIDDEN",
            VaultError::CrossOriginRedirect { .. } => "CROSS_ORIGIN_REDIRECT",
            VaultError::BiometricDenied(_) => "BIOMETRIC_DENIED",
            VaultError::BiometricTimedOut => "BIOMETRIC_TIMED_OUT",
            VaultError::InvalidInput(_) => "INVALID_INPUT",
            VaultError::IpcProtocol(_) => "IPC_PROTOCOL",
            VaultError::UnsupportedPlatform(_) => "UNSUPPORTED_PLATFORM",
        }
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Io(msg) => write!(f, "vault I/O error: {msg}"),
            VaultError::SymlinkRefused(p) => write!(f, "symlink refused: {p}"),
            VaultError::InsecurePermissions { path, mode } => {
                write!(f, "insecure permissions on {path}: mode {mode:#o}")
            }
            VaultError::InvalidFormat(msg) => write!(f, "invalid vault format: {msg}"),
            VaultError::InvalidPassphrase => write!(f, "invalid vault passphrase"),
            VaultError::CryptoFailure(msg) => write!(f, "vault cryptographic error: {msg}"),
            VaultError::VaultSealed(reason) => write!(f, "vault is sealed: {reason:?}"),
            VaultError::CredentialNotFound(id) => write!(f, "credential not found: {id}"),
            VaultError::PermissionDenied(msg) => write!(f, "permission denied: {msg}"),
            VaultError::DomainPinMismatch { host, cred_id } => {
                write!(
                    f,
                    "domain pin mismatch for credential {cred_id}: host {host}"
                )
            }
            VaultError::InsecureScheme(msg) => write!(f, "insecure scheme refused: {msg}"),
            VaultError::ProxyForbidden(var) => {
                write!(
                    f,
                    "proxy environment variable forbidden for vault_use: {var}"
                )
            }
            VaultError::CrossOriginRedirect {
                from_host,
                location,
            } => write!(
                f,
                "cross-origin 3xx redirect refused from {from_host} to {location}"
            ),
            VaultError::BiometricDenied(msg) => write!(f, "biometric approval denied: {msg}"),
            VaultError::BiometricTimedOut => write!(f, "biometric approval timed out"),
            VaultError::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            VaultError::IpcProtocol(msg) => write!(f, "IPC protocol error: {msg}"),
            VaultError::UnsupportedPlatform(msg) => write!(f, "unsupported platform: {msg}"),
        }
    }
}

impl std::error::Error for VaultError {}

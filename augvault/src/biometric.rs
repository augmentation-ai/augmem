//! Per-credential biometric gate (`#24423`) with deterministic platform adapters.
//!
//! Policies:
//! - `AutoDomainPinned`: allowed without biometric prompt once exact HTTPS domain pin passes.
//! - `SessionUnlock { ttl_secs }`: requires one biometric approval per `(cred_id, caller_uid)`
//!   and caches the approval until `ttl_secs` elapses or the vault seals.
//! - `BiometricEveryTime`: requires a fresh biometric verification on EVERY `vault_use` call.
//!
//! Platform adapters:
//! - `PhoneLinkAdapter`: verifies signed push-challenge callbacks from Augmentation AI
//!   Phone Link on the paired device (BLAKE3 keyed MAC + challenge/nonce/expiry check).
//! - `MacOsTouchIdAdapter`: LocalAuthentication / `security` helper hook (fails closed when
//!   unavailable).
//! - `WindowsHelloAdapter`: Windows Hello verifier hook (fails closed when unavailable).
//! - `LinuxPolkitFido2Adapter`: Linux `polkit` / `fprintd` / FIDO2 challenge verifier hook
//!   (fails closed when unavailable).
//! - `SignedMockBiometricVerifier`: deterministic BLAKE3-signed mock verifier for tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::db::hex_encode;
use crate::{ct_eq, VaultError};

/// Per-credential authorization policy stored in non-secret metadata and bound into AEAD AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CredentialPolicy {
    AutoDomainPinned,
    SessionUnlock { ttl_secs: u64 },
    BiometricEveryTime,
}

/// Deterministic biometric challenge issued by `augvaultd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BiometricChallenge {
    pub challenge_id: String,
    pub cred_id: String,
    pub label: String,
    pub target_host: String,
    pub action_summary: String,
    pub caller_uid: u32,
    pub issued_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub nonce_hex: String,
}

impl BiometricChallenge {
    pub fn new(
        cred_id: impl Into<String>,
        label: impl Into<String>,
        target_host: impl Into<String>,
        action_summary: impl Into<String>,
        caller_uid: u32,
        now_ms: u64,
        timeout_ms: u64,
    ) -> Result<Self, VaultError> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|e| VaultError::CryptoFailure(format!("getrandom challenge nonce: {e}")))?;
        let nonce_hex = hex_encode(&nonce);
        let cred_id = cred_id.into();
        let challenge_id = format!("bio-{}-{}", cred_id, &nonce_hex[..12]);
        Ok(Self {
            challenge_id,
            cred_id,
            label: label.into(),
            target_host: target_host.into(),
            action_summary: action_summary.into(),
            caller_uid,
            issued_at_unix_ms: now_ms,
            expires_at_unix_ms: now_ms.saturating_add(timeout_ms.max(1_000)),
            nonce_hex,
        })
    }

    /// Canonical BLAKE3 digest of challenge fields bound into push/hardware signatures.
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"augvault:biometric-challenge:v1:");
        h.update(self.challenge_id.as_bytes());
        h.update(b"|");
        h.update(self.cred_id.as_bytes());
        h.update(b"|");
        h.update(self.target_host.as_bytes());
        h.update(b"|");
        h.update(self.action_summary.as_bytes());
        h.update(b"|");
        h.update(&self.caller_uid.to_le_bytes());
        h.update(b"|");
        h.update(&self.issued_at_unix_ms.to_le_bytes());
        h.update(b"|");
        h.update(&self.expires_at_unix_ms.to_le_bytes());
        h.update(b"|");
        h.update(self.nonce_hex.as_bytes());
        *h.finalize().as_bytes()
    }
}

/// Result of a biometric verification prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum BiometricDecision {
    Approved {
        verifier: String,
        verified_at_unix_ms: u64,
    },
    Denied {
        reason: String,
    },
    TimedOut,
}

/// Platform-agnostic biometric verifier trait implemented by all adapters.
pub trait BiometricVerifier: Send + Sync {
    fn adapter_name(&self) -> &'static str;
    fn verify(&self, challenge: &BiometricChallenge) -> Result<BiometricDecision, VaultError>;
}

/// Signed response payload returned by phone link push challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneLinkPushResponse {
    pub challenge_id: String,
    pub device_id: String,
    pub approved: bool,
    pub verified_at_unix_ms: u64,
    pub mac_hex: String,
}

/// Callback function signature for delivering a phone link push challenge.
pub type PhoneLinkCallback = Box<
    dyn Fn(&BiometricChallenge) -> Result<Option<PhoneLinkPushResponse>, VaultError> + Send + Sync,
>;

/// phone link biometric push-challenge verifier adapter.
pub struct PhoneLinkAdapter {
    device_id: String,
    shared_mac_key: [u8; 32],
    callback: PhoneLinkCallback,
}

impl PhoneLinkAdapter {
    pub fn new(
        device_id: impl Into<String>,
        shared_mac_key: [u8; 32],
        callback: PhoneLinkCallback,
    ) -> Self {
        Self {
            device_id: device_id.into(),
            shared_mac_key,
            callback,
        }
    }

    /// Compute the deterministic BLAKE3 keyed MAC for a Phone Link push response.
    pub fn sign_response(
        shared_mac_key: &[u8; 32],
        challenge: &BiometricChallenge,
        device_id: &str,
        approved: bool,
        verified_at_unix_ms: u64,
    ) -> String {
        let mut h = blake3::Hasher::new_keyed(shared_mac_key);
        // Preserve the v1 MAC domain for paired devices.
        h.update(b"augvault:s25-phonelink:v1:");
        h.update(&challenge.canonical_digest());
        h.update(device_id.as_bytes());
        h.update(&[u8::from(approved)]);
        h.update(&verified_at_unix_ms.to_le_bytes());
        hex_encode(h.finalize().as_bytes())
    }
}

impl BiometricVerifier for PhoneLinkAdapter {
    fn adapter_name(&self) -> &'static str {
        "phone_link"
    }

    fn verify(&self, challenge: &BiometricChallenge) -> Result<BiometricDecision, VaultError> {
        let Some(resp) = (self.callback)(challenge)? else {
            return Ok(BiometricDecision::TimedOut);
        };
        if resp.challenge_id != challenge.challenge_id || resp.device_id != self.device_id {
            return Ok(BiometricDecision::Denied {
                reason: "phone_link challenge or device mismatch".to_string(),
            });
        }
        if resp.verified_at_unix_ms > challenge.expires_at_unix_ms {
            return Ok(BiometricDecision::TimedOut);
        }
        let expected_mac = Self::sign_response(
            &self.shared_mac_key,
            challenge,
            &resp.device_id,
            resp.approved,
            resp.verified_at_unix_ms,
        );
        if !ct_eq(resp.mac_hex.as_bytes(), expected_mac.as_bytes()) {
            return Ok(BiometricDecision::Denied {
                reason: "phone_link MAC verification failed".to_string(),
            });
        }
        if resp.approved {
            Ok(BiometricDecision::Approved {
                verifier: format!("phone_link:{}", self.device_id),
                verified_at_unix_ms: resp.verified_at_unix_ms,
            })
        } else {
            Ok(BiometricDecision::Denied {
                reason: "owner denied on phone link".to_string(),
            })
        }
    }
}

/// macOS Touch ID / `security` LocalAuthentication adapter hook (fails closed off macOS).
#[derive(Debug, Clone)]
pub struct MacOsTouchIdAdapter {
    helper_path: PathBuf,
}

impl MacOsTouchIdAdapter {
    pub fn new(helper_path: impl Into<PathBuf>) -> Self {
        Self {
            helper_path: helper_path.into(),
        }
    }

    pub fn helper_path(&self) -> &Path {
        &self.helper_path
    }
}

impl BiometricVerifier for MacOsTouchIdAdapter {
    fn adapter_name(&self) -> &'static str {
        "macos_touch_id"
    }

    fn verify(&self, _challenge: &BiometricChallenge) -> Result<BiometricDecision, VaultError> {
        #[cfg(not(target_os = "macos"))]
        {
            Err(VaultError::UnsupportedPlatform(
                "macos_touch_id requires macOS LocalAuthentication".to_string(),
            ))
        }
        #[cfg(target_os = "macos")]
        {
            if !self.helper_path.is_file() {
                return Ok(BiometricDecision::Denied {
                    reason: "Touch ID helper binary not installed".to_string(),
                });
            }
            Ok(BiometricDecision::Denied {
                reason: "Touch ID interactive prompt requires active GUI session".to_string(),
            })
        }
    }
}

/// Windows Hello adapter hook (fails closed off Windows).
#[derive(Debug, Clone, Default)]
pub struct WindowsHelloAdapter;

impl BiometricVerifier for WindowsHelloAdapter {
    fn adapter_name(&self) -> &'static str {
        "windows_hello"
    }

    fn verify(&self, _challenge: &BiometricChallenge) -> Result<BiometricDecision, VaultError> {
        #[cfg(not(target_os = "windows"))]
        {
            Err(VaultError::UnsupportedPlatform(
                "windows_hello requires Windows UserConsentVerifier".to_string(),
            ))
        }
        #[cfg(target_os = "windows")]
        {
            Ok(BiometricDecision::Denied {
                reason: "Windows Hello interactive prompt requires active desktop session"
                    .to_string(),
            })
        }
    }
}

/// Linux `polkit` / `fprintd` / FIDO2 challenge verifier hook.
#[derive(Debug, Clone)]
pub struct LinuxPolkitFido2Adapter {
    helper_path: PathBuf,
}

impl LinuxPolkitFido2Adapter {
    pub fn new(helper_path: impl Into<PathBuf>) -> Self {
        Self {
            helper_path: helper_path.into(),
        }
    }

    pub fn helper_path(&self) -> &Path {
        &self.helper_path
    }
}

impl BiometricVerifier for LinuxPolkitFido2Adapter {
    fn adapter_name(&self) -> &'static str {
        "linux_polkit_fido2"
    }

    fn verify(&self, _challenge: &BiometricChallenge) -> Result<BiometricDecision, VaultError> {
        #[cfg(not(target_os = "linux"))]
        {
            Err(VaultError::UnsupportedPlatform(
                "linux_polkit_fido2 requires Linux".to_string(),
            ))
        }
        #[cfg(target_os = "linux")]
        {
            let mut cursor = PathBuf::new();
            for comp in self.helper_path.components() {
                cursor.push(comp.as_os_str());
                match std::fs::symlink_metadata(&cursor) {
                    Ok(m) if m.file_type().is_symlink() => {
                        return Err(VaultError::SymlinkRefused(cursor.display().to_string()));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => return Err(VaultError::Io(format!("stat helper path: {e}"))),
                }
            }
            if let Ok(meta) = std::fs::symlink_metadata(&self.helper_path) {
                if meta.file_type().is_symlink() {
                    return Err(VaultError::SymlinkRefused(
                        self.helper_path.display().to_string(),
                    ));
                }
            }
            if !self.helper_path.is_file() {
                return Ok(BiometricDecision::Denied {
                    reason: format!(
                        "polkit/fprintd/fido2 helper missing: {}",
                        self.helper_path.display()
                    ),
                });
            }
            Ok(BiometricDecision::Denied {
                reason:
                    "interactive polkit/fprintd/fido2 approval requires live TTY or session bus"
                        .to_string(),
            })
        }
    }
}

/// Deterministic behavior for `SignedMockBiometricVerifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockBiometricMode {
    Approve,
    Deny(String),
    Timeout,
    TamperedSignature,
}

/// Signed deterministic mock verifier for automated security tests.
pub struct SignedMockBiometricVerifier {
    signing_key: [u8; 32],
    mode: Mutex<MockBiometricMode>,
    invocations: Mutex<u64>,
}

impl SignedMockBiometricVerifier {
    pub fn new(signing_key: [u8; 32], mode: MockBiometricMode) -> Self {
        Self {
            signing_key,
            mode: Mutex::new(mode),
            invocations: Mutex::new(0),
        }
    }

    pub fn set_mode(&self, mode: MockBiometricMode) {
        if let Ok(mut guard) = self.mode.lock() {
            *guard = mode;
        }
    }

    pub fn invocation_count(&self) -> u64 {
        self.invocations.lock().map(|g| *g).unwrap_or(0)
    }

    fn sign_challenge(&self, challenge: &BiometricChallenge) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(&self.signing_key);
        h.update(&challenge.canonical_digest());
        *h.finalize().as_bytes()
    }
}

impl BiometricVerifier for SignedMockBiometricVerifier {
    fn adapter_name(&self) -> &'static str {
        "signed_mock_biometric"
    }

    fn verify(&self, challenge: &BiometricChallenge) -> Result<BiometricDecision, VaultError> {
        if let Ok(mut count) = self.invocations.lock() {
            *count = count.saturating_add(1);
        }
        let mode = self
            .mode
            .lock()
            .map(|g| g.clone())
            .unwrap_or(MockBiometricMode::Deny("lock poisoned".to_string()));
        match mode {
            MockBiometricMode::Approve => {
                let sig = self.sign_challenge(challenge);
                let expected = self.sign_challenge(challenge);
                if !ct_eq(&sig, &expected) {
                    return Ok(BiometricDecision::Denied {
                        reason: "mock signature verify failed".to_string(),
                    });
                }
                Ok(BiometricDecision::Approved {
                    verifier: "signed_mock_biometric".to_string(),
                    verified_at_unix_ms: challenge.issued_at_unix_ms,
                })
            }
            MockBiometricMode::Deny(reason) => Ok(BiometricDecision::Denied { reason }),
            MockBiometricMode::Timeout => Ok(BiometricDecision::TimedOut),
            MockBiometricMode::TamperedSignature => {
                let mut tampered = self.sign_challenge(challenge);
                tampered[0] ^= 0xff;
                let expected = self.sign_challenge(challenge);
                if !ct_eq(&tampered, &expected) {
                    return Ok(BiometricDecision::Denied {
                        reason: "tampered biometric signature rejected".to_string(),
                    });
                }
                Ok(BiometricDecision::Denied {
                    reason: "unexpected".to_string(),
                })
            }
        }
    }
}

/// Evaluates `CredentialPolicy` with per-`(cred_id, caller_uid)` session TTL cache.
pub struct BiometricGate {
    verifier: Box<dyn BiometricVerifier>,
    session_cache: BTreeMap<(String, u32), u64>,
    challenge_timeout_ms: u64,
}

impl BiometricGate {
    pub fn new(verifier: Box<dyn BiometricVerifier>, challenge_timeout_ms: u64) -> Self {
        Self {
            verifier,
            session_cache: BTreeMap::new(),
            challenge_timeout_ms: challenge_timeout_ms.max(1_000),
        }
    }

    pub fn adapter_name(&self) -> &'static str {
        self.verifier.adapter_name()
    }

    /// Clear all cached session approvals (MUST be called whenever `DeadManLock` seals).
    pub fn invalidate_all(&mut self) {
        self.session_cache.clear();
    }

    /// Authorize a `vault_use` request according to `policy`.
    /// Returns `Ok(verifier_label)` when approved, or `BiometricDenied` / `BiometricTimedOut`.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize(
        &mut self,
        policy: &CredentialPolicy,
        cred_id: &str,
        label: &str,
        target_host: &str,
        action_summary: &str,
        caller_uid: u32,
        now_ms: u64,
    ) -> Result<String, VaultError> {
        match policy {
            CredentialPolicy::AutoDomainPinned => Ok("auto_domain_pinned".to_string()),
            CredentialPolicy::SessionUnlock { ttl_secs } => {
                let cache_key = (cred_id.to_string(), caller_uid);
                if let Some(&expires_at_ms) = self.session_cache.get(&cache_key) {
                    if now_ms < expires_at_ms {
                        return Ok("session_unlock_cached".to_string());
                    }
                    self.session_cache.remove(&cache_key);
                }
                let verifier = self.prompt_and_check(
                    cred_id,
                    label,
                    target_host,
                    action_summary,
                    caller_uid,
                    now_ms,
                )?;
                let ttl_ms = ttl_secs.saturating_mul(1_000);
                if ttl_ms > 0 {
                    self.session_cache
                        .insert(cache_key, now_ms.saturating_add(ttl_ms));
                }
                Ok(verifier)
            }
            CredentialPolicy::BiometricEveryTime => self.prompt_and_check(
                cred_id,
                label,
                target_host,
                action_summary,
                caller_uid,
                now_ms,
            ),
        }
    }

    fn prompt_and_check(
        &self,
        cred_id: &str,
        label: &str,
        target_host: &str,
        action_summary: &str,
        caller_uid: u32,
        now_ms: u64,
    ) -> Result<String, VaultError> {
        let challenge = BiometricChallenge::new(
            cred_id,
            label,
            target_host,
            action_summary,
            caller_uid,
            now_ms,
            self.challenge_timeout_ms,
        )?;
        match self.verifier.verify(&challenge)? {
            BiometricDecision::Approved { verifier, .. } => Ok(verifier),
            BiometricDecision::Denied { reason } => Err(VaultError::BiometricDenied(reason)),
            BiometricDecision::TimedOut => Err(VaultError::BiometricTimedOut),
        }
    }
}

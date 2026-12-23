//! Non-Destructive Dead-Man's Lock (`#24428`).
//!
//! Security contract:
//! - Locks `K_vault` in RAM via `libc::mlock` (best-effort when unprivileged `RLIMIT_MEMLOCK`
//!   is restricted, tracked via `is_mlocked()`).
//! - Deterministically wipes `K_vault` via `zeroize::Zeroize` + `compiler_fence(SeqCst)` and
//!   transitions immediately to `LockState::Sealed` on:
//!     * Heartbeat timeout
//!     * Unexpected restart / cold start
//!     * Peer UID mismatch
//!     * Domain-pin violation burst
//!     * Anomaly threshold exceeded
//!     * Authenticated owner mobile `remote_seal` or `shred_device_key`
//! - NEVER deletes, truncates, or corrupts `augvault.dbf` on disk! After owner re-unlock,
//!   `augvault.dbf` re-opens cleanly with zero data loss.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{compiler_fence, Ordering};

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::db::Argon2Cost;
use crate::{ct_eq, VaultError};

/// Reason the vault transitioned to `Sealed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LockReason {
    InitialColdStart,
    HeartbeatTimeout { elapsed_ms: u64, timeout_ms: u64 },
    UnexpectedRestart,
    PeerUidMismatch { expected_uid: u32, actual_uid: u32 },
    DomainPinViolationBurst { count: u32, threshold: u32 },
    AnomalyThresholdExceeded { reason: String },
    RemoteOwnerSeal { actor: String },
    DeviceKeyShredded { actor: String },
    ManualSeal,
}

/// Live state of the Dead-Man's Lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LockState {
    Sealed {
        reason: LockReason,
        sealed_at_unix_ms: u64,
    },
    Unlocked {
        unlocked_at_unix_ms: u64,
        last_heartbeat_ms: u64,
    },
}

/// Configuration for the Non-Destructive Dead-Man's Lock.
/// Derive a 32-byte Argon2id verifier for an owner emergency remote-seal token (DeepSeek 4 V6).
pub fn hash_owner_token(
    owner_token: &[u8],
    salt: &[u8; 16],
    cost: Argon2Cost,
) -> Result<[u8; 32], VaultError> {
    let params = Params::new(cost.m_cost_kib, cost.t_cost, cost.p_cost, Some(32)).map_err(|e| {
        VaultError::CryptoFailure(format!("invalid owner token argon2 params: {e}"))
    })?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(owner_token, salt, out.as_mut())
        .map_err(|e| VaultError::CryptoFailure(format!("owner token argon2 hash: {e}")))?;
    Ok(*out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadManConfig {
    /// Maximum allowed gap between peer heartbeats before automatic RAM zeroize + seal.
    pub heartbeat_timeout_ms: u64,
    /// Consecutive/cumulative domain-pin violations that trigger immediate auto-seal.
    pub domain_violation_burst_limit: u32,
    /// Anomaly threshold before automatic seal.
    pub anomaly_limit: u32,
    /// Optional Argon2id verifier hash of the owner mobile emergency token (V6).
    pub remote_seal_token_hash: Option<[u8; 32]>,
    /// 16-byte CSPRNG salt paired with `remote_seal_token_hash` (V6).
    #[serde(default)]
    pub remote_seal_token_salt: Option<[u8; 16]>,
    /// Argon2id cost paired with `remote_seal_token_hash` (default 64 MiB / t=3 / p=1, V6).
    #[serde(default)]
    pub remote_seal_token_cost: Argon2Cost,
    /// Consecutive failed unlock attempts allowed before exponential backoff engages (V7).
    #[serde(default = "default_unlock_backoff_free_attempts")]
    pub unlock_backoff_free_attempts: u32,
    /// Base delay (ms) for exponential unlock failure backoff (default: 1_000 ms, V7).
    #[serde(default = "default_unlock_backoff_base_ms")]
    pub unlock_backoff_base_ms: u64,
    /// Maximum delay (ms) for exponential unlock failure backoff (default: 60_000 ms, V7).
    #[serde(default = "default_unlock_backoff_max_ms")]
    pub unlock_backoff_max_ms: u64,
    /// Persisted count of consecutive failed unlock attempts (reset on successful unlock, V7).
    #[serde(default)]
    pub failed_unlock_attempts: u32,
    /// Earliest unix ms timestamp at which the next unlock attempt is permitted (V7).
    #[serde(default)]
    pub unlock_backoff_until_ms: u64,
}

fn default_unlock_backoff_free_attempts() -> u32 {
    2
}

fn default_unlock_backoff_base_ms() -> u64 {
    1_000
}

fn default_unlock_backoff_max_ms() -> u64 {
    60_000
}

impl Default for DeadManConfig {
    fn default() -> Self {
        Self {
            heartbeat_timeout_ms: 30_000,
            domain_violation_burst_limit: 3,
            anomaly_limit: 5,
            remote_seal_token_hash: None,
            remote_seal_token_salt: None,
            remote_seal_token_cost: Argon2Cost::default(),
            unlock_backoff_free_attempts: default_unlock_backoff_free_attempts(),
            unlock_backoff_base_ms: default_unlock_backoff_base_ms(),
            unlock_backoff_max_ms: default_unlock_backoff_max_ms(),
            failed_unlock_attempts: 0,
            unlock_backoff_until_ms: 0,
        }
    }
}

impl DeadManConfig {
    /// Configure the owner emergency remote-seal token using Argon2id + CSPRNG 16-byte salt (V6).
    pub fn with_remote_seal_token(
        mut self,
        owner_token: &str,
        cost: Argon2Cost,
    ) -> Result<Self, VaultError> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt)
            .map_err(|e| VaultError::CryptoFailure(format!("owner token salt rng: {e}")))?;
        let digest = hash_owner_token(owner_token.as_bytes(), &salt, cost)?;
        self.remote_seal_token_hash = Some(digest);
        self.remote_seal_token_salt = Some(salt);
        self.remote_seal_token_cost = cost;
        Ok(self)
    }
}

/// Heap-pinned 32-byte master key (`K_vault`) locked with `mlock` and deterministically wiped.
pub struct LockedMasterKey {
    buf: Box<[u8; 32]>,
    mlocked: bool,
    wiped: bool,
}

impl LockedMasterKey {
    pub fn new(mut raw: [u8; 32]) -> Self {
        let buf = Box::new(raw);
        raw.zeroize();
        compiler_fence(Ordering::SeqCst);

        #[cfg(unix)]
        let mlocked = {
            let ptr = buf.as_ptr().cast::<libc::c_void>();
            // SAFETY: `ptr` points to a valid, aligned, heap-allocated 32-byte array owned by `buf`.
            unsafe { libc::mlock(ptr, 32) == 0 }
        };
        #[cfg(not(unix))]
        let mlocked = false;
        Self {
            buf,
            mlocked,
            wiped: false,
        }
    }

    pub fn is_mlocked(&self) -> bool {
        self.mlocked
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.buf
    }

    /// Deterministically zeroize the key buffer in RAM, emit a compiler fence, and `munlock`.
    pub fn wipe_now(&mut self) {
        if self.wiped {
            return;
        }
        self.buf.zeroize();
        compiler_fence(Ordering::SeqCst);
        #[cfg(unix)]
        if self.mlocked {
            let ptr = self.buf.as_ptr().cast::<libc::c_void>();
            // SAFETY: `ptr` was previously passed to `mlock` with length 32 and is still live.
            let _ = unsafe { libc::munlock(ptr, 32) };
            self.mlocked = false;
        }
        #[cfg(not(unix))]
        {
            self.mlocked = false;
        }
        self.wiped = true;
    }

    /// Inspect raw bytes strictly for deterministic zeroization verification in tests.
    pub fn is_all_zero(&self) -> bool {
        self.buf.iter().all(|&b| b == 0)
    }
}

impl Drop for LockedMasterKey {
    fn drop(&mut self) {
        self.wipe_now();
    }
}

impl fmt::Debug for LockedMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedMasterKey")
            .field("buf", &"[REDACTED]")
            .field("mlocked", &self.mlocked)
            .field("wiped", &self.wiped)
            .finish()
    }
}

/// Non-Destructive Dead-Man's Lock controlling `K_vault` lifetime inside `augvaultd`.
#[derive(Debug)]
pub struct DeadManLock {
    config: DeadManConfig,
    state: LockState,
    key: Option<LockedMasterKey>,
    domain_violation_count: u32,
    anomaly_count: u32,
    seal_count: u64,
}

impl DeadManLock {
    pub fn new(config: DeadManConfig, now_ms: u64) -> Self {
        Self {
            config,
            state: LockState::Sealed {
                reason: LockReason::InitialColdStart,
                sealed_at_unix_ms: now_ms,
            },
            key: None,
            domain_violation_count: 0,
            anomaly_count: 0,
            seal_count: 0,
        }
    }

    pub fn state(&self) -> &LockState {
        &self.state
    }

    pub fn is_unlocked(&self) -> bool {
        matches!(self.state, LockState::Unlocked { .. }) && self.key.is_some()
    }

    pub fn is_mlocked(&self) -> bool {
        self.key.as_ref().is_some_and(LockedMasterKey::is_mlocked)
    }

    pub fn seal_count(&self) -> u64 {
        self.seal_count
    }

    pub fn domain_violation_count(&self) -> u32 {
        self.domain_violation_count
    }

    pub fn anomaly_count(&self) -> u32 {
        self.anomaly_count
    }

    /// Unlock the Dead-Man's Lock by installing `K_vault` into locked RAM.
    pub fn unlock(&mut self, key: [u8; 32], now_ms: u64) {
        if let Some(mut old) = self.key.take() {
            old.wipe_now();
        }
        self.key = Some(LockedMasterKey::new(key));
        self.domain_violation_count = 0;
        self.anomaly_count = 0;
        self.config.failed_unlock_attempts = 0;
        self.config.unlock_backoff_until_ms = 0;
        self.state = LockState::Unlocked {
            unlocked_at_unix_ms: now_ms,
            last_heartbeat_ms: now_ms,
        };
    }

    pub fn config(&self) -> &DeadManConfig {
        &self.config
    }

    pub fn failed_unlock_attempts(&self) -> u32 {
        self.config.failed_unlock_attempts
    }

    pub fn unlock_backoff_until_ms(&self) -> u64 {
        self.config.unlock_backoff_until_ms
    }

    /// Rejects unlock attempts arriving during active exponential backoff (DeepSeek 4 V7).
    pub fn check_unlock_backoff(&self, now_ms: u64) -> Result<(), VaultError> {
        if now_ms < self.config.unlock_backoff_until_ms {
            let wait_ms = self.config.unlock_backoff_until_ms.saturating_sub(now_ms);
            return Err(VaultError::PermissionDenied(format!(
                "unlock rate limited; retry after {wait_ms} ms"
            )));
        }
        Ok(())
    }

    /// Records a failed unlock attempt and advances exponential backoff (DeepSeek 4 V7).
    /// Returns the applied delay in milliseconds (`0` while within free attempts).
    pub fn record_unlock_failure(&mut self, now_ms: u64) -> u64 {
        self.config.failed_unlock_attempts = self.config.failed_unlock_attempts.saturating_add(1);
        if self.config.failed_unlock_attempts <= self.config.unlock_backoff_free_attempts {
            return 0;
        }
        let exp = self
            .config
            .failed_unlock_attempts
            .saturating_sub(self.config.unlock_backoff_free_attempts)
            .saturating_sub(1)
            .min(16);
        let mult = 1u64 << exp;
        let delay = self
            .config
            .unlock_backoff_base_ms
            .saturating_mul(mult)
            .min(self.config.unlock_backoff_max_ms);
        self.config.unlock_backoff_until_ms = now_ms.saturating_add(delay);
        delay
    }

    /// Deterministically zeroize `K_vault` in RAM and transition to `Sealed`.
    /// Never touches `augvault.dbf` on disk.
    pub fn seal(&mut self, reason: LockReason, now_ms: u64) {
        if let Some(mut k) = self.key.take() {
            k.wipe_now();
            debug_assert!(k.is_all_zero());
        }
        self.state = LockState::Sealed {
            reason,
            sealed_at_unix_ms: now_ms,
        };
        self.seal_count = self.seal_count.saturating_add(1);
    }

    /// Verify heartbeat liveness. Automatically zeroizes RAM key and seals if timed out.
    pub fn check_health(&mut self, now_ms: u64) -> Result<(), VaultError> {
        match self.state.clone() {
            LockState::Sealed { reason, .. } => Err(VaultError::VaultSealed(reason)),
            LockState::Unlocked {
                last_heartbeat_ms, ..
            } => {
                let elapsed_ms = now_ms.saturating_sub(last_heartbeat_ms);
                if elapsed_ms > self.config.heartbeat_timeout_ms {
                    let reason = LockReason::HeartbeatTimeout {
                        elapsed_ms,
                        timeout_ms: self.config.heartbeat_timeout_ms,
                    };
                    self.seal(reason.clone(), now_ms);
                    return Err(VaultError::VaultSealed(reason));
                }
                if self.key.is_none() {
                    let reason = LockReason::UnexpectedRestart;
                    self.seal(reason.clone(), now_ms);
                    return Err(VaultError::VaultSealed(reason));
                }
                Ok(())
            }
        }
    }

    /// Record a peer heartbeat. Fails closed if sealed or already past timeout.
    pub fn heartbeat(&mut self, now_ms: u64) -> Result<(), VaultError> {
        self.check_health(now_ms)?;
        if let LockState::Unlocked {
            ref mut last_heartbeat_ms,
            ..
        } = self.state
        {
            *last_heartbeat_ms = now_ms;
        }
        Ok(())
    }

    /// Run an operation with temporary read-only access to `K_vault` after verifying health.
    pub fn with_key<T, F>(&mut self, now_ms: u64, f: F) -> Result<T, VaultError>
    where
        F: FnOnce(&[u8; 32]) -> Result<T, VaultError>,
    {
        self.check_health(now_ms)?;
        let key_ref = self
            .key
            .as_ref()
            .ok_or(VaultError::VaultSealed(LockReason::UnexpectedRestart))?;
        f(key_ref.as_bytes())
    }

    /// Immediately seal on peer UID mismatch.
    pub fn record_uid_mismatch(&mut self, expected_uid: u32, actual_uid: u32, now_ms: u64) {
        self.seal(
            LockReason::PeerUidMismatch {
                expected_uid,
                actual_uid,
            },
            now_ms,
        );
    }

    /// Record a domain-pin violation; seals immediately once burst threshold is reached.
    /// Returns `true` if this violation triggered auto-seal.
    pub fn record_domain_violation(&mut self, now_ms: u64) -> bool {
        self.domain_violation_count = self.domain_violation_count.saturating_add(1);
        let threshold = self.config.domain_violation_burst_limit.max(1);
        if self.domain_violation_count >= threshold {
            self.seal(
                LockReason::DomainPinViolationBurst {
                    count: self.domain_violation_count,
                    threshold,
                },
                now_ms,
            );
            return true;
        }
        false
    }

    /// Record an anomaly; seals immediately once anomaly limit is reached.
    /// Returns `true` if this anomaly triggered auto-seal.
    pub fn record_anomaly(&mut self, reason: impl Into<String>, now_ms: u64) -> bool {
        self.anomaly_count = self.anomaly_count.saturating_add(1);
        let threshold = self.config.anomaly_limit.max(1);
        if self.anomaly_count >= threshold {
            self.seal(
                LockReason::AnomalyThresholdExceeded {
                    reason: reason.into(),
                },
                now_ms,
            );
            return true;
        }
        false
    }

    fn verify_owner_token(&self, owner_token: &str) -> Result<(), VaultError> {
        let (Some(expected_hash), Some(salt)) = (
            self.config.remote_seal_token_hash,
            self.config.remote_seal_token_salt,
        ) else {
            return Err(VaultError::PermissionDenied(
                "remote seal token not configured".to_string(),
            ));
        };
        let actual_hash = Zeroizing::new(hash_owner_token(
            owner_token.as_bytes(),
            &salt,
            self.config.remote_seal_token_cost,
        )?);
        if !ct_eq(actual_hash.as_slice(), &expected_hash) {
            return Err(VaultError::PermissionDenied(
                "invalid owner remote seal token".to_string(),
            ));
        }
        Ok(())
    }

    /// Authenticated owner mobile emergency lock: immediately wipes `K_vault` from RAM and seals.
    /// Leaves `augvault.dbf` 100% intact on disk.
    pub fn remote_seal(
        &mut self,
        owner_token: &str,
        actor: &str,
        now_ms: u64,
    ) -> Result<(), VaultError> {
        self.verify_owner_token(owner_token)?;
        self.seal(
            LockReason::RemoteOwnerSeal {
                actor: actor.to_string(),
            },
            now_ms,
        );
        Ok(())
    }

    /// Authenticated owner mobile emergency device-key shred: overwrites and removes ONLY the
    /// optional local device wrap key file (`O_NOFOLLOW`, refusing symlinks), wipes `K_vault`
    /// from RAM, and transitions to `Sealed`. NEVER deletes or modifies `augvault.dbf`!
    pub fn shred_device_key(
        &mut self,
        owner_token: &str,
        device_key_path: &Path,
        actor: &str,
        now_ms: u64,
    ) -> Result<(), VaultError> {
        self.verify_owner_token(owner_token)?;

        let mut cursor = std::path::PathBuf::new();
        for comp in device_key_path.components() {
            cursor.push(comp.as_os_str());
            match fs::symlink_metadata(&cursor) {
                Ok(m)
                    if m.file_type().is_symlink()
                        && !crate::db::is_macos_system_root_symlink(&cursor) =>
                {
                    return Err(VaultError::SymlinkRefused(cursor.display().to_string()));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(VaultError::Io(format!("stat device key: {e}"))),
            }
        }
        if device_key_path.exists() || device_key_path.symlink_metadata().is_ok() {
            let meta = fs::symlink_metadata(device_key_path)
                .map_err(|e| VaultError::Io(format!("stat device key: {e}")))?;
            if meta.file_type().is_symlink() {
                return Err(VaultError::SymlinkRefused(
                    device_key_path.display().to_string(),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(VaultError::InvalidInput(
                    "device key path is not a regular file".to_string(),
                ));
            }
            let mut opts = OpenOptions::new();
            opts.write(true);
            #[cfg(unix)]
            {
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let mut file = opts
                .open(device_key_path)
                .map_err(|e| VaultError::Io(format!("open device key for shred: {e}")))?;
            // Re-validate opened FD to close symlink/FIFO/device TOCTOU races.
            let fd_meta = file
                .metadata()
                .map_err(|e| VaultError::Io(format!("fstat device key: {e}")))?;
            if !fd_meta.file_type().is_file() {
                return Err(VaultError::InvalidInput(
                    "device key path is not a regular file".to_string(),
                ));
            }
            // Fixed 64 KiB chunked zeroing avoids OOM and 32-bit truncation on large files.
            const SHRED_CHUNK_BYTES: usize = 65_536;
            let zeros = [0u8; SHRED_CHUNK_BYTES];
            let mut remaining = fd_meta.len().max(64);
            while remaining > 0 {
                let chunk = remaining.min(SHRED_CHUNK_BYTES as u64) as usize;
                file.write_all(&zeros[..chunk])
                    .map_err(|e| VaultError::Io(format!("overwrite device key: {e}")))?;
                remaining -= chunk as u64;
            }
            file.sync_all()
                .map_err(|e| VaultError::Io(format!("fsync device key: {e}")))?;
            drop(file);
            fs::remove_file(device_key_path)
                .map_err(|e| VaultError::Io(format!("unlink device key: {e}")))?;
        }

        self.seal(
            LockReason::DeviceKeyShredded {
                actor: actor.to_string(),
            },
            now_ms,
        );
        Ok(())
    }
}

#[cfg(test)]
mod w22_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "augvault-hw22-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_lock(token: &str) -> DeadManLock {
        let salt = [0x42u8; 16];
        let cost = Argon2Cost {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        };
        let hash = hash_owner_token(token.as_bytes(), &salt, cost).unwrap();
        let cfg = DeadManConfig {
            heartbeat_timeout_ms: 60_000,
            domain_violation_burst_limit: 5,
            anomaly_limit: 5,
            remote_seal_token_hash: Some(hash),
            remote_seal_token_salt: Some(salt),
            remote_seal_token_cost: cost,
            unlock_backoff_free_attempts: 2,
            unlock_backoff_base_ms: 1_000,
            unlock_backoff_max_ms: 60_000,
            failed_unlock_attempts: 0,
            unlock_backoff_until_ms: 0,
        };
        let mut lock = DeadManLock::new(cfg, 1000);
        lock.unlock([0x77u8; 32], 1000);
        lock
    }

    #[test]
    fn hw22_01_shred_device_key_chunked_multichunk_and_symlink_refused() {
        let dir = test_dir("shred");
        let tok = "owner-secret-token-w22";
        // 1. Multi-chunk (192 KiB > 64 KiB) regular file shreds & unlinks cleanly.
        let big = dir.join("device.key");
        fs::write(&big, vec![0xAAu8; 192 * 1024]).unwrap();
        let mut lock = test_lock(tok);
        lock.shred_device_key(tok, &big, "owner", 2000).unwrap();
        assert!(!big.exists());
        assert!(matches!(lock.state(), LockState::Sealed { .. }));

        // 2. Symlink is refused without deleting target.
        let target = dir.join("real.txt");
        fs::write(&target, b"keep-me").unwrap();
        let link = dir.join("link.key");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let mut lock2 = test_lock(tok);
            let err = lock2.shred_device_key(tok, &link, "owner", 3000);
            assert!(matches!(err, Err(VaultError::SymlinkRefused(_))));
            assert_eq!(fs::read(&target).unwrap(), b"keep-me");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

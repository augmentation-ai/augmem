//! Opt-in OS Keychain & Android Keystore local key custody backend for `augmem`
//! (see `docs/ADR-0002-os-keychain-and-android-keystore.md`).
//!
//! Design guarantees:
//! - **Zero extra Cargo dependencies:** uses strictly local OS tooling/IPC over
//!   stdin/stdout pipes (never passing key material in argv/cmdline) plus a
//!   pluggable `KeychainBackend` trait for deterministic unit & CLI testing.
//! - **Deterministic local-only slot naming:**
//!   - service: `com.augmentationai.augmem`
//!   - account: `store:<hex(blake3(canonical_store_path)[0..16])>`
//!   - pending: `store:<hex(...)>:pending` (two-phase crash-safe rotation)
//! - **Fail closed:** never downgrades to plaintext when no OS keychain is
//!   available or a slot is locked/missing.
//! - **Two-phase crash-safe commit:** never overwrites an existing primary
//!   keychain slot before the atomic `store.mdbx` rename succeeds. On restart
//!   after a crash between rename and promotion, `load_key_with_recovery`
//!   checks `:pending` once, verifies it unwraps page 0, and completes
//!   promotion automatically.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use zeroize::{Zeroize, Zeroizing};

use crate::augmemdb::{AugmemDb, EncryptReport, RekeyReport};
use crate::crypto::{self, KeyBytes, KeyProvider, KeySource, MAGIC_AEAD};

/// Service name registered in the OS keychain (ADR-0002 §2).
pub const KEYCHAIN_SERVICE: &str = "com.augmentationai.augmem";

/// Environment variable selecting the isolated file-backed keychain sandbox
/// (used in headless CI / automated E2E tests without a desktop keyring daemon).
pub const ENV_KEYCHAIN_DIR: &str = "AUGMEM_KEYCHAIN_DIR";

/// Result metadata returned by keychain-backed `encrypt-store` / `rekey`.
/// Never contains raw key bytes or hex.
#[derive(Debug, Clone)]
pub struct KeychainCommitInfo {
    pub backend: &'static str,
    pub service: &'static str,
    pub account: String,
    pub recovered_pending: bool,
}

/// Computes the deterministic ADR-0002 account identifier for `store_path`:
/// `store:<hex(blake3(canonical_store_path)[0..16])>`.
pub fn store_slot_account(store_path: &Path) -> io::Result<String> {
    let canonical = canonicalize_store_path(store_path)?;
    let hash = blake3::hash(canonical.to_string_lossy().as_bytes());
    let hex = encode_hex(&hash.as_bytes()[..16]);
    Ok(format!("store:{hex}"))
}

/// Computes the two-phase staging account slot (`<account>:pending`).
pub fn pending_slot_account(account: &str) -> String {
    format!("{account}:pending")
}

fn canonicalize_store_path(store_path: &Path) -> io::Result<PathBuf> {
    if let Ok(p) = fs::canonicalize(store_path) {
        return Ok(p);
    }
    let abs = if store_path.is_absolute() {
        store_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(store_path)
    };
    if let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) {
        if let Ok(cp) = fs::canonicalize(parent) {
            return Ok(cp.join(name));
        }
    }
    Ok(abs)
}

/// Imports unwrapped 32-byte key material from an Android Keystore JNI/FFI
/// bridge directly into an `mlock` + `ZeroizeOnDrop` `KeyBytes` buffer and
/// scrubs the caller's slice immediately before returning.
pub fn import_unwrapped_keystore_bytes(raw: &mut [u8]) -> io::Result<KeyBytes> {
    if raw.len() != 32 {
        raw.zeroize();
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "android keystore unwrapped key must be exactly 32 bytes",
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(raw);
    raw.zeroize();
    Ok(KeyBytes::from_array(arr))
}

/// Low-level key/value custody backend for 256-bit `augmem` store keys.
pub trait KeychainBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn get_key(&self, service: &str, account: &str) -> io::Result<Option<KeyBytes>>;
    fn set_key(&self, service: &str, account: &str, key: &KeyBytes) -> io::Result<()>;
    fn delete_key(&self, service: &str, account: &str) -> io::Result<()>;
}

/// Unified OS Keychain `KeyProvider` with two-phase crash recovery.
pub struct OsKeychainProvider {
    backend: Arc<dyn KeychainBackend>,
}

impl OsKeychainProvider {
    pub fn with_backend(backend: Arc<dyn KeychainBackend>) -> Self {
        Self { backend }
    }

    /// Resolves the active local OS Keychain backend:
    /// 1. If `AUGMEM_KEYCHAIN_DIR` is set (non-empty), uses `FileSandboxKeychainBackend`
    ///    (`0700` dir, `0600` slot files, refuses symlinks).
    /// 2. On Linux: prefers Secret Service (`secret-tool`) when a D-Bus session is
    ///    active, falling back to Linux kernel user keyring (`keyctl` `@u`).
    /// 3. On macOS: Security Framework CLI (`/usr/bin/security -i`, stdin-only,
    ///    local non-iCloud-synced login keychain).
    /// 4. On Windows: current-user DPAPI (`DataProtectionScope::CurrentUser`,
    ///    never `LocalMachine`).
    /// 5. Otherwise fails closed (`Unsupported`), instructing `--key-file PATH`.
    pub fn detect() -> io::Result<Self> {
        if let Ok(dir) = std::env::var(ENV_KEYCHAIN_DIR) {
            let trimmed = dir.trim();
            if !trimmed.is_empty() {
                let sb = FileSandboxKeychainBackend::new(PathBuf::from(trimmed))?;
                return Ok(Self::with_backend(Arc::new(sb)));
            }
        }
        detect_native_backend().map(Self::with_backend)
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend.backend_name()
    }

    /// Loads the primary keychain slot for `store_path`, automatically recovering
    /// an uncommitted `:pending` rotation slot if a prior crash happened right
    /// after the atomic `store.mdbx` rename and before slot promotion.
    pub fn load_key_with_recovery(&self, store_path: &Path) -> io::Result<(KeySource, bool)> {
        match open_regular_store_nofollow(store_path) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let account = store_slot_account(store_path)?;
        let pending_account = pending_slot_account(&account);

        let primary = self.backend.get_key(KEYCHAIN_SERVICE, &account)?;
        let store_is_encrypted = file_has_aead_magic(store_path);

        if let Some(primary_kb) = primary {
            let primary_src = KeySource::RawKey(primary_kb);
            if !store_is_encrypted {
                return Ok((primary_src, false));
            }
            match AugmemDb::verify_rekey_source(store_path, &primary_src) {
                Ok(()) => return Ok((primary_src, false)),
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    // Check `:pending` once for post-rename crash recovery (ADR-0002).
                    if let Some(pending_kb) =
                        self.backend.get_key(KEYCHAIN_SERVICE, &pending_account)?
                    {
                        let pending_src = KeySource::RawKey(pending_kb.clone());
                        if AugmemDb::verify_rekey_source(store_path, &pending_src).is_ok() {
                            self.backend
                                .set_key(KEYCHAIN_SERVICE, &account, &pending_kb)?;
                            let _ = self.backend.delete_key(KEYCHAIN_SERVICE, &pending_account);
                            return Ok((pending_src, true));
                        }
                    }
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }

        // Primary slot absent: check `:pending` once (e.g. crash during initial encrypt-store).
        if store_is_encrypted {
            if let Some(pending_kb) = self.backend.get_key(KEYCHAIN_SERVICE, &pending_account)? {
                let pending_src = KeySource::RawKey(pending_kb.clone());
                if AugmemDb::verify_rekey_source(store_path, &pending_src).is_ok() {
                    self.backend
                        .set_key(KEYCHAIN_SERVICE, &account, &pending_kb)?;
                    let _ = self.backend.delete_key(KEYCHAIN_SERVICE, &pending_account);
                    return Ok((pending_src, true));
                }
            }
        }

        Err(io::Error::new(
            ErrorKind::NotFound,
            format!(
                "augmem keychain ({}): no key stored for service={KEYCHAIN_SERVICE} account={account}",
                self.backend.backend_name()
            ),
        ))
    }

    /// Generates a fresh 256-bit CSPRNG key directly into the OS keychain via
    /// two-phase `:pending` staging and encrypts `store_path` atomically.
    pub fn encrypt_store_with_keychain(
        &self,
        store_path: &Path,
    ) -> io::Result<(EncryptReport, KeychainCommitInfo)> {
        let _ = open_regular_store_nofollow(store_path)?;
        if file_has_aead_magic(store_path) {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                "augmemdb: store is already encrypted (augmem.dbf v2)",
            ));
        }
        let account = store_slot_account(store_path)?;
        let pending_account = pending_slot_account(&account);

        if self.backend.get_key(KEYCHAIN_SERVICE, &account)?.is_some() {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "augmem keychain ({}): key slot {account} already exists; refusing to overwrite (use `augmem rekey` to rotate)",
                    self.backend.backend_name()
                ),
            ));
        }

        let new_kb = generate_random_key_bytes()?;
        let new_src = KeySource::RawKey(new_kb.clone());
        self.backend
            .set_key(KEYCHAIN_SERVICE, &pending_account, &new_kb)?;

        let rep = match AugmemDb::encrypt_store(store_path, &new_src) {
            Ok(r) => r,
            Err(e) => {
                let _ = self.backend.delete_key(KEYCHAIN_SERVICE, &pending_account);
                return Err(e);
            }
        };

        self.backend.set_key(KEYCHAIN_SERVICE, &account, &new_kb)?;
        let _ = self.backend.delete_key(KEYCHAIN_SERVICE, &pending_account);

        Ok((
            rep,
            KeychainCommitInfo {
                backend: self.backend.backend_name(),
                service: KEYCHAIN_SERVICE,
                account,
                recovered_pending: false,
            },
        ))
    }

    /// Rotates `store_path` to a fresh CSPRNG 256-bit OS keychain key using
    /// ADR-0002's two-phase `:pending` commit protocol so a crash at any point
    /// never strands the store.
    pub fn rekey_store_to_keychain(
        &self,
        store_path: &Path,
        old_key: &KeySource,
    ) -> io::Result<(RekeyReport, KeychainCommitInfo)> {
        let _ = open_regular_store_nofollow(store_path)?;
        AugmemDb::verify_rekey_source(store_path, old_key)?;
        let account = store_slot_account(store_path)?;
        let pending_account = pending_slot_account(&account);

        let new_kb = generate_random_key_bytes()?;
        let new_src = KeySource::RawKey(new_kb.clone());
        // Phase 1: stage new key in `:pending` without touching primary slot.
        self.backend
            .set_key(KEYCHAIN_SERVICE, &pending_account, &new_kb)?;

        // Phase 2: atomic store rekey (verifies temp file before rename).
        let rep = match AugmemDb::rekey_store(store_path, old_key, &new_src) {
            Ok(r) => r,
            Err(e) => {
                let _ = self.backend.delete_key(KEYCHAIN_SERVICE, &pending_account);
                return Err(e);
            }
        };

        // Phase 3: promote `:pending` -> primary, then delete `:pending`.
        self.backend.set_key(KEYCHAIN_SERVICE, &account, &new_kb)?;
        let _ = self.backend.delete_key(KEYCHAIN_SERVICE, &pending_account);

        Ok((
            rep,
            KeychainCommitInfo {
                backend: self.backend.backend_name(),
                service: KEYCHAIN_SERVICE,
                account,
                recovered_pending: false,
            },
        ))
    }

    /// Deletes both primary and any leftover `:pending` slot for `store_path`
    /// (used after migrating an encrypted store out of the keychain to a file).
    pub fn delete_slot_for_store(&self, store_path: &Path) -> io::Result<()> {
        let account = store_slot_account(store_path)?;
        let pending_account = pending_slot_account(&account);
        let r1 = self.backend.delete_key(KEYCHAIN_SERVICE, &account);
        let _ = self.backend.delete_key(KEYCHAIN_SERVICE, &pending_account);
        r1
    }
}

impl KeyProvider for OsKeychainProvider {
    fn provider_name(&self) -> &'static str {
        self.backend.backend_name()
    }

    fn load_key(&self, store_path: &Path) -> io::Result<KeySource> {
        self.load_key_with_recovery(store_path).map(|(k, _)| k)
    }
}

fn generate_random_key_bytes() -> io::Result<KeyBytes> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| {
        raw.zeroize();
        io::Error::other(format!("OS CSPRNG failure: {e}"))
    })?;
    Ok(KeyBytes::from_array(raw))
}

fn open_regular_store_nofollow(path: &Path) -> io::Result<File> {
    crate::augmemdb::refuse_symlink_ancestors(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "keychain store path must not be a symlink: {}",
                    path.display()
                ),
            );
        }
        e
    })?;
    if !f.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "keychain store path must be a regular file: {}",
                path.display()
            ),
        ));
    }
    Ok(f)
}

fn file_has_aead_magic(path: &Path) -> bool {
    let Ok(mut f) = open_regular_store_nofollow(path) else {
        return false;
    };
    let mut hdr = [0u8; 4];
    f.read_exact(&mut hdr).is_ok() && hdr == MAGIC_AEAD
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn encode_key_hex(key: &KeyBytes) -> Zeroizing<String> {
    Zeroizing::new(encode_hex(key.as_bytes()))
}

fn decode_key_hex(raw: &str) -> io::Result<KeyBytes> {
    let s = raw.trim();
    if s.len() != 64 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "keychain entry has invalid key length (expected 64 hex chars / 256 bits)",
        ));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(KeyBytes::from_array(out))
}

fn hex_nibble(b: u8) -> io::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(io::Error::new(
            ErrorKind::InvalidData,
            "keychain entry contains non-hex characters",
        )),
    }
}

fn validate_slot_token(label: &str, val: &str) -> io::Result<()> {
    if val.is_empty()
        || val.len() > 128
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'_'))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid keychain {label} identifier"),
        ));
    }
    Ok(())
}

// ---------- In-memory backend (unit tests) ----------

/// Deterministic in-memory `KeychainBackend` for unit testing crash recovery,
/// two-phase rotation, and fail-closed semantics.
#[derive(Default)]
pub struct MemoryKeychainBackend {
    slots: Mutex<HashMap<(String, String), KeyBytes>>,
}

impl MemoryKeychainBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn has_slot(&self, service: &str, account: &str) -> bool {
        self.slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&(service.to_string(), account.to_string()))
    }

    pub fn slot_count(&self) -> usize {
        self.slots.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

impl KeychainBackend for MemoryKeychainBackend {
    fn backend_name(&self) -> &'static str {
        "memory-test-keychain"
    }

    fn get_key(&self, service: &str, account: &str) -> io::Result<Option<KeyBytes>> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard
            .get(&(service.to_string(), account.to_string()))
            .cloned())
    }

    fn set_key(&self, service: &str, account: &str, key: &KeyBytes) -> io::Result<()> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert((service.to_string(), account.to_string()), key.clone());
        Ok(())
    }

    fn delete_key(&self, service: &str, account: &str) -> io::Result<()> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let mut guard = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&(service.to_string(), account.to_string()));
        Ok(())
    }
}

// ---------- Isolated File Sandbox backend (AUGMEM_KEYCHAIN_DIR) ----------

/// Owner-only (`0700` dir / `0600` slot files, no symlinks) keychain sandbox
/// selected ONLY when `AUGMEM_KEYCHAIN_DIR` is explicitly set. Used for
/// deterministic headless CLI & CI tests without requiring a live desktop
/// keyring daemon.
pub struct FileSandboxKeychainBackend {
    dir: PathBuf,
}

impl FileSandboxKeychainBackend {
    pub fn new(dir: PathBuf) -> io::Result<Self> {
        crate::http_auth::ensure_dir_no_symlink_ancestors(&dir, true)?;
        Ok(Self { dir })
    }

    fn slot_path(&self, service: &str, account: &str) -> io::Result<PathBuf> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let safe = format!("{service}__{account}.key").replace(':', "_");
        Ok(self.dir.join(safe))
    }
}

impl KeychainBackend for FileSandboxKeychainBackend {
    fn backend_name(&self) -> &'static str {
        "sandbox-keychain"
    }

    fn get_key(&self, service: &str, account: &str) -> io::Result<Option<KeyBytes>> {
        const MAX_KEY_SLOT_BYTES: u64 = 1024;
        let p = self.slot_path(service, account)?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = match opts.open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            #[cfg(unix)]
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "keychain slot file must not be a symlink",
                ));
            }
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "keychain slot path must be a regular file",
            ));
        }
        if meta.len() > MAX_KEY_SLOT_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("keychain slot file is too large (max {MAX_KEY_SLOT_BYTES} bytes)"),
            ));
        }
        let mut raw = Zeroizing::new(String::new());
        file.take(MAX_KEY_SLOT_BYTES.saturating_add(1))
            .read_to_string(&mut raw)?;
        if raw.len() as u64 > MAX_KEY_SLOT_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("keychain slot file is too large (max {MAX_KEY_SLOT_BYTES} bytes)"),
            ));
        }
        decode_key_hex(&raw).map(Some)
    }

    fn set_key(&self, service: &str, account: &str, key: &KeyBytes) -> io::Result<()> {
        let p = self.slot_path(service, account)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let safe_acct = account.replace(':', "_");
        let tmp = self.dir.join(format!(
            ".tmp-{}-{}-{}.key",
            std::process::id(),
            nanos,
            safe_acct
        ));
        let hex = encode_key_hex(key);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp)?;
        let write_res = (|| -> io::Result<()> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            f.write_all(hex.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        drop(f);
        if let Err(e) = fs::rename(&tmp, &p) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(dir_fd) = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(&self.dir)
            {
                let _ = dir_fd.sync_all();
            }
        }
        Ok(())
    }

    fn delete_key(&self, service: &str, account: &str) -> io::Result<()> {
        let p = self.slot_path(service, account)?;
        match fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

// ---------- Native OS Adapters (Zero Extra Crates; Stdin-Only Secret Transfer) ----------

fn detect_native_backend() -> io::Result<Arc<dyn KeychainBackend>> {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
            && command_exists("secret-tool")
        {
            return Ok(Arc::new(LinuxSecretServiceBackend));
        }
        if command_exists("keyctl") {
            return Ok(Arc::new(LinuxKeyctlBackend));
        }
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "augmem keychain: no Linux Secret Service (`secret-tool` + D-Bus) or kernel keyring (`keyctl`) available; use `--key-file PATH` (never downgrading to plaintext)",
        ))
    }
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/security").is_file() {
            return Ok(Arc::new(MacOsKeychainBackend));
        }
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "augmem keychain: /usr/bin/security not found; use `--key-file PATH`",
        ))
    }
    #[cfg(target_os = "windows")]
    {
        Ok(Arc::new(WindowsDpapiBackend))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "augmem keychain: unsupported platform; use `--key-file PATH`",
        ))
    }
}

#[cfg(target_os = "linux")]
fn command_exists(bin: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        let cand = dir.join(bin);
        cand.is_file()
    })
}

fn run_with_stdin(
    cmd: &mut Command,
    stdin_data: Option<&[u8]>,
) -> io::Result<std::process::Output> {
    cmd.stdin(if stdin_data.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(data) = stdin_data {
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(data)?;
            sin.flush()?;
        }
    }
    child.wait_with_output()
}

#[cfg(target_os = "linux")]
struct LinuxSecretServiceBackend;

#[cfg(target_os = "linux")]
impl KeychainBackend for LinuxSecretServiceBackend {
    fn backend_name(&self) -> &'static str {
        "linux-secret-service"
    }

    fn get_key(&self, service: &str, account: &str) -> io::Result<Option<KeyBytes>> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let out = run_with_stdin(
            Command::new("secret-tool")
                .arg("lookup")
                .arg("xdg:schema")
                .arg("com.augmentationai.augmem.store-key")
                .arg("service")
                .arg(service)
                .arg("account")
                .arg(account),
            None,
        )?;
        if !out.status.success() {
            if out.stdout.is_empty() && out.stderr.is_empty() {
                return Ok(None);
            }
            let err_s = String::from_utf8_lossy(&out.stderr);
            if err_s.to_ascii_lowercase().contains("no matching") {
                return Ok(None);
            }
            return Err(io::Error::other(format!(
                "secret-tool lookup failed for {account}: {}",
                err_s.trim()
            )));
        }
        let s = Zeroizing::new(String::from_utf8(out.stdout).map_err(|_| {
            io::Error::new(ErrorKind::InvalidData, "secret-tool output is not UTF-8")
        })?);
        if s.trim().is_empty() {
            return Ok(None);
        }
        decode_key_hex(&s).map(Some)
    }

    fn set_key(&self, service: &str, account: &str, key: &KeyBytes) -> io::Result<()> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let hex = encode_key_hex(key);
        let label = format!("augmem store key ({account})");
        let out = run_with_stdin(
            Command::new("secret-tool")
                .arg("store")
                .arg("--label")
                .arg(&label)
                .arg("xdg:schema")
                .arg("com.augmentationai.augmem.store-key")
                .arg("service")
                .arg(service)
                .arg("account")
                .arg(account),
            Some(hex.as_bytes()),
        )?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "secret-tool store failed for {account}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    fn delete_key(&self, service: &str, account: &str) -> io::Result<()> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let out = run_with_stdin(
            Command::new("secret-tool")
                .arg("clear")
                .arg("xdg:schema")
                .arg("com.augmentationai.augmem.store-key")
                .arg("service")
                .arg(service)
                .arg("account")
                .arg(account),
            None,
        )?;
        if !out.status.success() {
            let err_s = String::from_utf8_lossy(&out.stderr);
            if !err_s.trim().is_empty() {
                return Err(io::Error::other(format!(
                    "secret-tool clear failed for {account}: {}",
                    err_s.trim()
                )));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
struct LinuxKeyctlBackend;

#[cfg(target_os = "linux")]
impl LinuxKeyctlBackend {
    fn desc(service: &str, account: &str) -> String {
        format!("{service}:{account}")
    }

    fn find_id(service: &str, account: &str) -> io::Result<Option<String>> {
        let desc = Self::desc(service, account);
        let out = run_with_stdin(
            Command::new("keyctl")
                .arg("search")
                .arg("@u")
                .arg("user")
                .arg(&desc),
            None,
        )?;
        if !out.status.success() {
            return Ok(None);
        }
        let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(None);
        }
        Ok(Some(id))
    }
}

#[cfg(target_os = "linux")]
impl KeychainBackend for LinuxKeyctlBackend {
    fn backend_name(&self) -> &'static str {
        "linux-keyctl"
    }

    fn get_key(&self, service: &str, account: &str) -> io::Result<Option<KeyBytes>> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let Some(id) = Self::find_id(service, account)? else {
            return Ok(None);
        };
        let out = run_with_stdin(Command::new("keyctl").arg("pipe").arg(&id), None)?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "keyctl pipe failed for {account}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let s =
            Zeroizing::new(String::from_utf8(out.stdout).map_err(|_| {
                io::Error::new(ErrorKind::InvalidData, "keyctl payload is not UTF-8")
            })?);
        decode_key_hex(&s).map(Some)
    }

    fn set_key(&self, service: &str, account: &str, key: &KeyBytes) -> io::Result<()> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let desc = Self::desc(service, account);
        let hex = encode_key_hex(key);
        let out = run_with_stdin(
            Command::new("keyctl")
                .arg("padd")
                .arg("user")
                .arg(&desc)
                .arg("@u"),
            Some(hex.as_bytes()),
        )?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "keyctl padd failed for {account}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    fn delete_key(&self, service: &str, account: &str) -> io::Result<()> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let Some(id) = Self::find_id(service, account)? else {
            return Ok(());
        };
        let out = run_with_stdin(
            Command::new("keyctl").arg("unlink").arg(&id).arg("@u"),
            None,
        )?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "keyctl unlink failed for {account}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
struct MacOsKeychainBackend;

#[cfg(target_os = "macos")]
impl KeychainBackend for MacOsKeychainBackend {
    fn backend_name(&self) -> &'static str {
        "macos-keychain"
    }

    fn get_key(&self, service: &str, account: &str) -> io::Result<Option<KeyBytes>> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let out = run_with_stdin(
            Command::new("/usr/bin/security")
                .arg("find-generic-password")
                .arg("-s")
                .arg(service)
                .arg("-a")
                .arg(account)
                .arg("-w"),
            None,
        )?;
        if !out.status.success() {
            let err_s = String::from_utf8_lossy(&out.stderr);
            if err_s.contains("could not be found") || out.status.code() == Some(44) {
                return Ok(None);
            }
            return Err(io::Error::other(format!(
                "macOS Keychain lookup failed for {account}: {}",
                err_s.trim()
            )));
        }
        let s = Zeroizing::new(String::from_utf8(out.stdout).map_err(|_| {
            io::Error::new(ErrorKind::InvalidData, "macOS Keychain entry is not UTF-8")
        })?);
        decode_key_hex(&s).map(Some)
    }

    fn set_key(&self, service: &str, account: &str, key: &KeyBytes) -> io::Result<()> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let hex = encode_key_hex(key);
        // Feed command via `security -i` stdin so the hex key never appears in process argv.
        let batch = Zeroizing::new(format!(
            "add-generic-password -s {service} -a {account} -w {} -U\n",
            hex.as_str()
        ));
        let out = run_with_stdin(
            Command::new("/usr/bin/security").arg("-i"),
            Some(batch.as_bytes()),
        )?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "macOS Keychain store failed for {account}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    fn delete_key(&self, service: &str, account: &str) -> io::Result<()> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let out = run_with_stdin(
            Command::new("/usr/bin/security")
                .arg("delete-generic-password")
                .arg("-s")
                .arg(service)
                .arg("-a")
                .arg(account),
            None,
        )?;
        if !out.status.success() {
            let err_s = String::from_utf8_lossy(&out.stderr);
            if err_s.contains("could not be found") || out.status.code() == Some(44) {
                return Ok(());
            }
            return Err(io::Error::other(format!(
                "macOS Keychain delete failed for {account}: {}",
                err_s.trim()
            )));
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
struct WindowsDpapiBackend;

#[cfg(target_os = "windows")]
impl WindowsDpapiBackend {
    fn blob_path(service: &str, account: &str) -> io::Result<PathBuf> {
        validate_slot_token("service", service)?;
        validate_slot_token("account", account)?;
        let base = std::env::var_os("LOCALAPPDATA")
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "LOCALAPPDATA is not set"))?;
        let dir = PathBuf::from(base).join("augmem").join("keys");
        fs::create_dir_all(&dir)?;
        Ok(dir.join(format!("{}.dpapi", account.replace(':', "_"))))
    }
}

#[cfg(target_os = "windows")]
impl KeychainBackend for WindowsDpapiBackend {
    fn backend_name(&self) -> &'static str {
        "windows-dpapi-current-user"
    }

    fn get_key(&self, service: &str, account: &str) -> io::Result<Option<KeyBytes>> {
        let p = Self::blob_path(service, account)?;
        if !p.exists() {
            return Ok(None);
        }
        let script = r#"
Add-Type -AssemblyName System.Security
$blob = [IO.File]::ReadAllBytes($env:AUGMEM_DPAPI_PATH)
$plain = [System.Security.Cryptography.ProtectedData]::Unprotect($blob, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Text.Encoding]::UTF8.GetString($plain))
"#;
        let out = run_with_stdin(
            Command::new("powershell.exe")
                .arg("-NoProfile")
                .arg("-NonInteractive")
                .arg("-Command")
                .arg(script)
                .env("AUGMEM_DPAPI_PATH", &p),
            None,
        )?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "Windows DPAPI unprotect failed for {account}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let s =
            Zeroizing::new(String::from_utf8(out.stdout).map_err(|_| {
                io::Error::new(ErrorKind::InvalidData, "DPAPI output is not UTF-8")
            })?);
        decode_key_hex(&s).map(Some)
    }

    fn set_key(&self, service: &str, account: &str, key: &KeyBytes) -> io::Result<()> {
        let p = Self::blob_path(service, account)?;
        let hex = encode_key_hex(key);
        let script = r#"
Add-Type -AssemblyName System.Security
$hex = [Console]::In.ReadToEnd().Trim()
$bytes = [Text.Encoding]::UTF8.GetBytes($hex)
$blob = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
$tmp = $env:AUGMEM_DPAPI_PATH + '.tmp'
[IO.File]::WriteAllBytes($tmp, $blob)
Move-Item -Force -Path $tmp -Destination $env:AUGMEM_DPAPI_PATH
"#;
        let out = run_with_stdin(
            Command::new("powershell.exe")
                .arg("-NoProfile")
                .arg("-NonInteractive")
                .arg("-Command")
                .arg(script)
                .env("AUGMEM_DPAPI_PATH", &p),
            Some(hex.as_bytes()),
        )?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "Windows DPAPI protect failed for {account}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    fn delete_key(&self, service: &str, account: &str) -> io::Result<()> {
        let p = Self::blob_path(service, account)?;
        match fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_store_path(label: &str) -> PathBuf {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "augmem-keychain-{label}-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join("store.mdbx")
    }

    #[test]
    fn deterministic_slot_naming_and_pending_format() {
        let p = tmp_store_path("slot");
        let a1 = store_slot_account(&p).unwrap();
        let a2 = store_slot_account(&p).unwrap();
        assert_eq!(a1, a2);
        assert!(a1.starts_with("store:"));
        assert_eq!(a1.len(), "store:".len() + 32);
        assert_eq!(pending_slot_account(&a1), format!("{a1}:pending"));
        let _ = fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn android_keystore_import_zeroizes_caller_buffer() {
        let mut raw = [0xA5u8; 32];
        let kb = import_unwrapped_keystore_bytes(&mut raw).unwrap();
        assert_eq!(raw, [0u8; 32], "caller buffer must be scrubbed immediately");
        assert_eq!(kb.as_bytes(), &[0xA5u8; 32]);
        let mut bad = [0x11u8; 16];
        let err = import_unwrapped_keystore_bytes(&mut bad).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(bad, [0u8; 16], "rejected buffer must still be scrubbed");
    }

    #[test]
    fn encrypt_rekey_and_two_phase_crash_recovery_in_memory_keychain() {
        let store = tmp_store_path("two-phase");
        {
            let mut db = AugmemDb::open(&store).unwrap();
            db.put("nodes", b"k1", b"secret-memory-alpha").unwrap();
            db.put("nodes", b"k2", b"secret-memory-beta").unwrap();
            db.commit().unwrap();
        }

        let mem = Arc::new(MemoryKeychainBackend::new());
        let provider = OsKeychainProvider::with_backend(mem.clone());
        let account = store_slot_account(&store).unwrap();
        let pending = pending_slot_account(&account);

        // 1. Encrypt plaintext store directly into keychain.
        let (erep, einfo) = provider.encrypt_store_with_keychain(&store).unwrap();
        assert_eq!(erep.live_records, 2);
        assert_eq!(einfo.account, account);
        assert!(mem.has_slot(KEYCHAIN_SERVICE, &account));
        assert!(
            !mem.has_slot(KEYCHAIN_SERVICE, &pending),
            "pending slot must be deleted after promotion"
        );

        // Refuses encrypting an already-encrypted store or overwriting an existing slot.
        let err = provider.encrypt_store_with_keychain(&store).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);

        // 2. Open store via KeyProvider trait.
        let k1 = provider.load_key(&store).unwrap();
        {
            let ro = AugmemDb::open_readonly_with_key(&store, Some(&k1)).unwrap();
            assert_eq!(ro.get("nodes", b"k1").unwrap(), b"secret-memory-alpha");
        }

        // 3. Rekey keychain -> keychain (two-phase rotation).
        let (rrep, rinfo) = provider.rekey_store_to_keychain(&store, &k1).unwrap();
        assert_eq!(rrep.live_records, 2);
        assert_ne!(rrep.old_store_uuid_hex, rrep.new_store_uuid_hex);
        assert_eq!(rinfo.account, account);
        assert!(!mem.has_slot(KEYCHAIN_SERVICE, &pending));

        let k2 = provider.load_key(&store).unwrap();
        assert!(
            AugmemDb::open_readonly_with_key(&store, Some(&k1)).is_err(),
            "old keychain key must no longer open store"
        );
        {
            let ro = AugmemDb::open_readonly_with_key(&store, Some(&k2)).unwrap();
            assert_eq!(ro.get("nodes", b"k2").unwrap(), b"secret-memory-beta");
        }

        // 4. Simulate crash RIGHT AFTER atomic store rename and BEFORE slot promotion:
        //    primary slot still holds stale k2, while `:pending` holds new k3 that matches store!
        let k3_bytes = generate_random_key_bytes().unwrap();
        let k3_src = KeySource::RawKey(k3_bytes.clone());
        mem.set_key(KEYCHAIN_SERVICE, &pending, &k3_bytes).unwrap();
        AugmemDb::rekey_store(&store, &k2, &k3_src).unwrap();
        // Deliberately DO NOT promote primary — primary still has k2!

        let (recovered, did_recover) = provider.load_key_with_recovery(&store).unwrap();
        assert!(
            did_recover,
            "must detect and promote :pending slot on restart"
        );
        assert!(
            !mem.has_slot(KEYCHAIN_SERVICE, &pending),
            ":pending must be cleaned up after recovery promotion"
        );
        let ro = AugmemDb::open_readonly_with_key(&store, Some(&recovered)).unwrap();
        assert_eq!(ro.get("nodes", b"k1").unwrap(), b"secret-memory-alpha");

        // Second open is clean (no recovery needed).
        let (_, did_recover_again) = provider.load_key_with_recovery(&store).unwrap();
        assert!(!did_recover_again);

        let _ = fs::remove_dir_all(store.parent().unwrap());
    }

    #[test]
    fn sandbox_keychain_enforces_0700_0600_and_rejects_symlinks() {
        let store = tmp_store_path("sandbox");
        let kc_dir = store.parent().unwrap().join("kc");
        let sb = Arc::new(FileSandboxKeychainBackend::new(kc_dir.clone()).unwrap());
        let provider = OsKeychainProvider::with_backend(sb.clone());

        {
            let mut db = AugmemDb::open(&store).unwrap();
            db.put("nodes", b"a", b"v1").unwrap();
            db.commit().unwrap();
        }
        provider.encrypt_store_with_keychain(&store).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&kc_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let acct = store_slot_account(&store).unwrap();
            let slot_file = sb.slot_path(KEYCHAIN_SERVICE, &acct).unwrap();
            let f_mode = fs::metadata(&slot_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(f_mode, 0o600);

            // Symlink as keychain dir must be refused.
            let link_dir = store.parent().unwrap().join("kc-link");
            std::os::unix::fs::symlink(&kc_dir, &link_dir).unwrap();
            assert!(FileSandboxKeychainBackend::new(link_dir).is_err());
        }

        let _ = fs::remove_dir_all(store.parent().unwrap());
    }
}

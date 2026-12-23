//! Sibling `0600` encrypted `augvault.dbf` database.
//!
//! File layout:
//! - Pure JSON envelope serialized with atomic `0600` temp-file + `fsync` + `rename` writes
//!   inside a verified `0700` non-symlink parent directory.
//! - Every open uses `O_NOFOLLOW` + `fstat` checking `S_ISREG` and `(mode & 0o077) == 0`.
//! - Master key `K_vault` is derived via Argon2id (`argon2` crate) from owner passphrase +
//!   16-byte OS CSPRNG salt (`getrandom`), verified against an XChaCha20-Poly1305 canary blob.
//! - Every credential secret is encrypted individually with XChaCha20-Poly1305 using a fresh
//!   24-byte OS CSPRNG nonce and AAD bound to `(cred_id, kind, allowed_domains, policy)`.
//! - Non-secret metadata pointers (`cred_id`, `label`, `kind`, `allowed_domains`, `policy`)
//!   are stored in the header index so `list_metadata()` never touches or exposes secret bytes.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::biometric::CredentialPolicy;
use crate::now_unix_ms;
use crate::VaultError;

pub const VAULT_MAGIC: &str = "AUGVAULT_DBF_V1";
pub const VAULT_VERSION: u32 = 1;
const KEY_CANARY_PLAINTEXT: &[u8] = b"augvault.dbf:canary:v1";

/// Argon2id KDF cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Cost {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Cost {
    fn default() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl Argon2Cost {
    /// Fast Argon2id parameters strictly for deterministic unit/integration tests.
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 256,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// How the `vault_use` broker applies a credential without revealing secret bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CredentialKind {
    HttpBearer,
    HttpHeader { header_name: String },
    HttpBasic { username: String },
    EphemeralFile { format: String },
}

/// Non-secret metadata pointer listable without touching secret bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialMetadata {
    pub cred_id: String,
    pub label: String,
    pub kind: CredentialKind,
    pub allowed_domains: Vec<String>,
    pub policy: CredentialPolicy,
    pub created_at_unix_ms: u64,
    pub updated_at_unix_ms: u64,
}

/// Zero-on-drop secret material wrapper; `Debug` always prints `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretPayload {
    inner: Zeroizing<String>,
}

impl SecretPayload {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            inner: Zeroizing::new(value.into()),
        }
    }

    pub fn expose(&self) -> &str {
        self.inner.as_str()
    }
}

impl fmt::Debug for SecretPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretPayload([REDACTED])")
    }
}

/// Input to create or update a credential record inside `augvault.dbf`.
#[derive(Clone)]
pub struct PutCredentialInput {
    pub cred_id: String,
    pub label: String,
    pub kind: CredentialKind,
    pub allowed_domains: Vec<String>,
    pub policy: CredentialPolicy,
    pub secret: SecretPayload,
}

impl fmt::Debug for PutCredentialInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PutCredentialInput")
            .field("cred_id", &self.cred_id)
            .field("label", &self.label)
            .field("kind", &self.kind)
            .field("allowed_domains", &self.allowed_domains)
            .field("policy", &self.policy)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedRecord {
    metadata: CredentialMetadata,
    nonce_hex: String,
    ciphertext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultFileEnvelope {
    magic: String,
    version: u32,
    kdf: Argon2Cost,
    salt_hex: String,
    key_check_nonce_hex: String,
    key_check_ct_hex: String,
    records: BTreeMap<String, EncryptedRecord>,
}

/// Handle to a verified `0600` `augvault.dbf` file.
#[derive(Debug, Clone)]
pub struct VaultDb {
    path: PathBuf,
    envelope: VaultFileEnvelope,
}

impl VaultDb {
    /// Create a brand-new `0600` `augvault.dbf` at `path` inside a `0700` non-symlink directory,
    /// returning `(VaultDb, derived K_vault)`.
    pub fn create(
        path: impl AsRef<Path>,
        passphrase: &[u8],
        cost: Argon2Cost,
    ) -> Result<(Self, Zeroizing<[u8; 32]>), VaultError> {
        let path = path.as_ref().to_path_buf();
        if passphrase.is_empty() {
            return Err(VaultError::InvalidInput(
                "vault passphrase must not be empty".to_string(),
            ));
        }
        ensure_parent_dir_0700(&path)?;
        refuse_if_symlink(&path)?;

        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt)
            .map_err(|e| VaultError::CryptoFailure(format!("getrandom salt: {e}")))?;

        let key = derive_master_key(passphrase, &salt, cost)?;
        let (canary_nonce, canary_ct) = aead_encrypt(&key, KEY_CANARY_PLAINTEXT, b"canary:v1")?;

        let envelope = VaultFileEnvelope {
            magic: VAULT_MAGIC.to_string(),
            version: VAULT_VERSION,
            kdf: cost,
            salt_hex: hex_encode(&salt),
            key_check_nonce_hex: hex_encode(&canary_nonce),
            key_check_ct_hex: hex_encode(&canary_ct),
            records: BTreeMap::new(),
        };

        let db = Self { path, envelope };
        db.persist()?;
        Ok((db, key))
    }

    /// Open an existing `augvault.dbf` enforcing `O_NOFOLLOW`, `S_ISREG`, `0600` file DAC, and
    /// `0700` parent directory DAC. Does NOT require `K_vault` (metadata-only open).
    pub fn open_readonly_envelope(path: impl AsRef<Path>) -> Result<Self, VaultError> {
        let path = path.as_ref().to_path_buf();
        verify_parent_dir_0700(&path)?;
        let raw = read_regular_0600_nofollow(&path)?;
        let envelope: VaultFileEnvelope = serde_json::from_slice(&raw)
            .map_err(|e| VaultError::InvalidFormat(format!("parse augvault.dbf: {e}")))?;
        if envelope.magic != VAULT_MAGIC || envelope.version != VAULT_VERSION {
            return Err(VaultError::InvalidFormat(format!(
                "unsupported vault header magic={} version={}",
                envelope.magic, envelope.version
            )));
        }
        Ok(Self { path, envelope })
    }

    /// Derive `K_vault` from `passphrase` and verify it against the encrypted key-check canary.
    pub fn verify_passphrase(&self, passphrase: &[u8]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let salt_bytes = hex_decode(&self.envelope.salt_hex)?;
        if salt_bytes.len() != 16 {
            return Err(VaultError::InvalidFormat("invalid salt length".to_string()));
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_bytes);

        let key = derive_master_key(passphrase, &salt, self.envelope.kdf)?;
        self.verify_key(&key)?;
        Ok(key)
    }

    /// Verify an already-derived `K_vault` against the encrypted canary blob.
    pub fn verify_key(&self, key: &[u8; 32]) -> Result<(), VaultError> {
        let nonce_bytes = hex_decode(&self.envelope.key_check_nonce_hex)?;
        let ct_bytes = hex_decode(&self.envelope.key_check_ct_hex)?;
        let pt = aead_decrypt(key, &nonce_bytes, &ct_bytes, b"canary:v1")
            .map_err(|_| VaultError::InvalidPassphrase)?;
        if pt.as_slice() != KEY_CANARY_PLAINTEXT {
            return Err(VaultError::InvalidPassphrase);
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn record_count(&self) -> usize {
        self.envelope.records.len()
    }

    /// List non-secret metadata pointers without touching or decrypting any secret bytes.
    pub fn list_metadata(&self) -> Vec<CredentialMetadata> {
        self.envelope
            .records
            .values()
            .map(|r| r.metadata.clone())
            .collect()
    }

    /// Fetch non-secret metadata pointer for one `cred_id`.
    pub fn get_metadata(&self, cred_id: &str) -> Option<&CredentialMetadata> {
        self.envelope.records.get(cred_id).map(|r| &r.metadata)
    }

    /// Encrypt and atomically persist a credential record into `augvault.dbf`.
    pub fn put_credential(
        &mut self,
        key: &[u8; 32],
        input: PutCredentialInput,
    ) -> Result<CredentialMetadata, VaultError> {
        validate_cred_id(&input.cred_id)?;
        let normalized_domains = normalize_allowed_domains(&input.allowed_domains)?;
        if input.secret.expose().is_empty() {
            return Err(VaultError::InvalidInput(
                "credential secret must not be empty".to_string(),
            ));
        }

        self.verify_key(key)?;
        let now = now_unix_ms();
        let created_at = self
            .envelope
            .records
            .get(&input.cred_id)
            .map(|r| r.metadata.created_at_unix_ms)
            .unwrap_or(now);

        let metadata = CredentialMetadata {
            cred_id: input.cred_id.clone(),
            label: input.label,
            kind: input.kind,
            allowed_domains: normalized_domains,
            policy: input.policy,
            created_at_unix_ms: created_at,
            updated_at_unix_ms: now,
        };

        let aad = compute_record_aad(&metadata)?;
        let (nonce, ct) = aead_encrypt(key, input.secret.expose().as_bytes(), &aad)?;

        self.envelope.records.insert(
            input.cred_id,
            EncryptedRecord {
                metadata: metadata.clone(),
                nonce_hex: hex_encode(&nonce),
                ciphertext_hex: hex_encode(&ct),
            },
        );
        self.persist()?;
        Ok(metadata)
    }

    /// Decrypt one credential secret strictly inside `augvaultd` using live `K_vault`.
    pub fn decrypt_secret(
        &self,
        key: &[u8; 32],
        cred_id: &str,
    ) -> Result<(CredentialMetadata, SecretPayload), VaultError> {
        let rec = self
            .envelope
            .records
            .get(cred_id)
            .ok_or_else(|| VaultError::CredentialNotFound(cred_id.to_string()))?;
        let aad = compute_record_aad(&rec.metadata)?;
        let nonce = hex_decode(&rec.nonce_hex)?;
        let ct = hex_decode(&rec.ciphertext_hex)?;
        let pt = aead_decrypt(key, &nonce, &ct, &aad)?;
        let secret_str = String::from_utf8(pt.to_vec())
            .map_err(|e| VaultError::CryptoFailure(format!("utf8 decode secret: {e}")))?;
        Ok((rec.metadata.clone(), SecretPayload::new(secret_str)))
    }

    fn persist(&self) -> Result<(), VaultError> {
        verify_parent_dir_0700(&self.path)?;
        let bytes = serde_json::to_vec_pretty(&self.envelope)
            .map_err(|e| VaultError::InvalidFormat(format!("serialize augvault.dbf: {e}")))?;
        atomic_write_0600(&self.path, &bytes)
    }
}

fn validate_cred_id(id: &str) -> Result<(), VaultError> {
    if id.is_empty() || id.len() > 128 {
        return Err(VaultError::InvalidInput(
            "cred_id must be 1..=128 characters".to_string(),
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(VaultError::InvalidInput(
            "cred_id contains disallowed characters".to_string(),
        ));
    }
    Ok(())
}

fn normalize_allowed_domains(domains: &[String]) -> Result<Vec<String>, VaultError> {
    let mut out = Vec::with_capacity(domains.len());
    for raw in domains {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty()
            || trimmed.contains("://")
            || trimmed.contains('/')
            || trimmed.contains('@')
            || trimmed.chars().any(char::is_whitespace)
        {
            return Err(VaultError::InvalidInput(format!(
                "invalid allowed_domain entry: {raw}"
            )));
        }
        if !out.contains(&trimmed) {
            out.push(trimmed);
        }
    }
    Ok(out)
}

fn compute_record_aad(metadata: &CredentialMetadata) -> Result<[u8; 32], VaultError> {
    let serialized = serde_json::to_vec(metadata)
        .map_err(|e| VaultError::CryptoFailure(format!("serialize AAD metadata: {e}")))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"augvault.dbf:record-aad:v1:");
    hasher.update(&serialized);
    Ok(*hasher.finalize().as_bytes())
}

fn derive_master_key(
    passphrase: &[u8],
    salt: &[u8; 16],
    cost: Argon2Cost,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = Params::new(cost.m_cost_kib, cost.t_cost, cost.p_cost, Some(32))
        .map_err(|e| VaultError::CryptoFailure(format!("argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|e| VaultError::CryptoFailure(format!("argon2id derive: {e}")))?;
    Ok(out)
}

fn aead_encrypt(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<([u8; 24], Vec<u8>), VaultError> {
    let mut nonce_bytes = [0u8; 24];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| VaultError::CryptoFailure(format!("getrandom nonce: {e}")))?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::CryptoFailure("XChaCha20-Poly1305 encrypt failed".to_string()))?;
    Ok((nonce_bytes, ct))
}

fn aead_decrypt(
    key: &[u8; 32],
    nonce_bytes: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if nonce_bytes.len() != 24 {
        return Err(VaultError::InvalidFormat(
            "expected 24-byte XChaCha20 nonce".to_string(),
        ));
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(nonce_bytes);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::CryptoFailure("XChaCha20-Poly1305 decrypt failed".to_string()))?;
    Ok(Zeroizing::new(pt))
}

/// Ensure parent directory exists, has no symlinked ancestor/self components, and has strict `0700` permissions.
pub fn ensure_parent_dir_0700(file_path: &Path) -> Result<(), VaultError> {
    let parent = file_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| VaultError::InvalidInput("path has no parent directory".to_string()))?;
    reject_symlink_ancestors(parent)?;
    // Inspect the nearest existing ancestor first so creating missing leaves never traverses a symlink.
    let mut probe = parent.to_path_buf();
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    while probe.symlink_metadata().is_err() {
        let Some(name) = probe.file_name() else {
            break;
        };
        missing.push(name.to_os_string());
        let Some(up) = probe.parent() else {
            break;
        };
        if up.as_os_str().is_empty() {
            break;
        }
        probe = up.to_path_buf();
    }
    if !probe.as_os_str().is_empty() {
        let allow_sys_root = is_macos_system_root_symlink(&probe);
        let ameta = fs::symlink_metadata(&probe)
            .map_err(|e| VaultError::Io(format!("stat dir {}: {e}", probe.display())))?;
        if ameta.file_type().is_symlink() && !allow_sys_root {
            return Err(VaultError::SymlinkRefused(probe.display().to_string()));
        }
        let dir_meta = if allow_sys_root {
            fs::metadata(&probe)
                .map_err(|e| VaultError::Io(format!("stat dir {}: {e}", probe.display())))?
        } else {
            ameta
        };
        if !dir_meta.file_type().is_dir() {
            return Err(VaultError::InvalidInput(format!(
                "expected directory: {}",
                probe.display()
            )));
        }
        #[cfg(unix)]
        {
            let flags = if allow_sys_root {
                libc::O_DIRECTORY
            } else {
                libc::O_DIRECTORY | libc::O_NOFOLLOW
            };
            OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open(&probe)
                .map_err(|e| VaultError::Io(format!("open dir {}: {e}", probe.display())))?;
        }
    }
    for name in missing.into_iter().rev() {
        probe.push(name);
        let mut db = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            db.mode(0o700);
        }
        db.create(&probe)
            .map_err(|e| VaultError::Io(format!("create vault dir {}: {e}", probe.display())))?;
        #[cfg(unix)]
        fs::set_permissions(&probe, fs::Permissions::from_mode(0o700))
            .map_err(|e| VaultError::Io(format!("chmod 0700 vault dir: {e}")))?;
        verify_dir_0700(&probe)?;
    }
    verify_dir_0700(parent)
}

/// Verify parent directory of `file_path` is an existing non-symlink `0700` directory.
pub fn verify_parent_dir_0700(file_path: &Path) -> Result<(), VaultError> {
    let parent = file_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| VaultError::InvalidInput("path has no parent directory".to_string()))?;
    verify_dir_0700(parent)
}

/// On macOS, Apple's APFS root volume defines read-only system symlinks at
/// `/var` -> `private/var`, `/tmp` -> `private/tmp`, and `/etc` -> `private/etc`
/// (and `$TMPDIR` lives under `/var/folders/...`). Allow only those exact
/// top-level OS symlinks when `read_link` matches Apple's exact target; every
/// other symlink component (including anything beneath `/var`, `/tmp`, or `/etc`)
/// remains strictly refused.
#[cfg(target_os = "macos")]
pub(crate) fn is_macos_system_root_symlink(path: &Path) -> bool {
    const SYSTEM_LINKS: [(&str, &str, &str); 3] = [
        ("/var", "private/var", "/private/var"),
        ("/tmp", "private/tmp", "/private/tmp"),
        ("/etc", "private/etc", "/private/etc"),
    ];
    for (link, rel_target, abs_target) in SYSTEM_LINKS {
        if path == Path::new(link) {
            return matches!(
                std::fs::read_link(path).ok().as_deref(),
                Some(target)
                    if target == Path::new(rel_target) || target == Path::new(abs_target)
            );
        }
    }
    false
}

#[cfg(not(target_os = "macos"))]
#[inline]
pub(crate) fn is_macos_system_root_symlink(_path: &Path) -> bool {
    false
}

fn reject_symlink_ancestors(dir: &Path) -> Result<(), VaultError> {
    let mut cursor = PathBuf::new();
    for comp in dir.components() {
        cursor.push(comp.as_os_str());
        match fs::symlink_metadata(&cursor) {
            Ok(m) if m.file_type().is_symlink() && !is_macos_system_root_symlink(&cursor) => {
                return Err(VaultError::SymlinkRefused(cursor.display().to_string()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(VaultError::Io(format!(
                    "stat dir {}: {e}",
                    cursor.display()
                )));
            }
        }
    }
    Ok(())
}

/// Verify directory is NOT a symlink (`O_DIRECTORY | O_NOFOLLOW`) and has zero group/other permission bits (`mode & 0o077 == 0`).
pub fn verify_dir_0700(dir: &Path) -> Result<(), VaultError> {
    reject_symlink_ancestors(dir)?;
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| VaultError::Io(format!("stat dir {}: {e}", dir.display())))?;
    if meta.file_type().is_symlink() {
        return Err(VaultError::SymlinkRefused(dir.display().to_string()));
    }
    if !meta.file_type().is_dir() {
        return Err(VaultError::InvalidInput(format!(
            "expected directory: {}",
            dir.display()
        )));
    }
    #[cfg(unix)]
    let fd_meta = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|e| VaultError::Io(format!("open dir {}: {e}", dir.display())))?
        .metadata()
        .map_err(|e| VaultError::Io(format!("fstat dir {}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        let mode = fd_meta.mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(VaultError::InsecurePermissions {
                path: dir.display().to_string(),
                mode,
            });
        }
    }
    Ok(())
}

/// Refuse if `path` currently exists as a symlink.
pub fn refuse_if_symlink(path: &Path) -> Result<(), VaultError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(VaultError::SymlinkRefused(path.display().to_string()));
        }
    }
    Ok(())
}

/// Open a regular file with `O_NOFOLLOW | O_NONBLOCK`, verify `S_ISREG`, `(mode & 0o077) == 0`,
/// and bounded size (<=16 MiB), and read bytes.
pub fn read_regular_0600_nofollow(path: &Path) -> Result<Vec<u8>, VaultError> {
    const MAX_REGULAR_READ_BYTES: u64 = 16 * 1024 * 1024;
    reject_symlink_ancestors(path)?;
    refuse_if_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return VaultError::SymlinkRefused(path.display().to_string());
        }
        VaultError::Io(format!("open {}: {e}", path.display()))
    })?;
    let meta = file
        .metadata()
        .map_err(|e| VaultError::Io(format!("fstat {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(VaultError::InvalidInput(format!(
            "not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        let mode = meta.mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(VaultError::InsecurePermissions {
                path: path.display().to_string(),
                mode,
            });
        }
    }
    if meta.len() > MAX_REGULAR_READ_BYTES {
        return Err(VaultError::InvalidInput(format!(
            "file exceeds {MAX_REGULAR_READ_BYTES} byte limit: {}",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(MAX_REGULAR_READ_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| VaultError::Io(format!("read {}: {e}", path.display())))?;
    if buf.len() as u64 > MAX_REGULAR_READ_BYTES {
        return Err(VaultError::InvalidInput(format!(
            "file exceeds {MAX_REGULAR_READ_BYTES} byte limit: {}",
            path.display()
        )));
    }
    Ok(buf)
}

/// Atomically write a `0600` regular file (`O_CREAT | O_EXCL | O_NOFOLLOW` temp + `fsync` + `rename`).
pub fn atomic_write_0600(path: &Path, data: &[u8]) -> Result<(), VaultError> {
    verify_parent_dir_0700(path)?;
    refuse_if_symlink(path)?;

    let parent = path
        .parent()
        .ok_or_else(|| VaultError::InvalidInput("missing parent dir".to_string()))?;
    let mut rand_suffix = [0u8; 8];
    getrandom::fill(&mut rand_suffix)
        .map_err(|e| VaultError::CryptoFailure(format!("getrandom tmp suffix: {e}")))?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("augvault.dbf");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", hex_encode(&rand_suffix)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut tmp = opts
        .open(&tmp_path)
        .map_err(|e| VaultError::Io(format!("create temp {}: {e}", tmp_path.display())))?;
    if let Err(e) = tmp.write_all(data).and_then(|()| tmp.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io(format!("write temp: {e}")));
    }
    drop(tmp);

    // Explicit chmod 0600 so even unusual umask never leaves group/other bits.
    #[cfg(unix)]
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| VaultError::Io(format!("chmod 0600 temp: {e}")))?;

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        VaultError::Io(format!("atomic rename to {}: {e}", path.display()))
    })?;

    let mut dir_opts = OpenOptions::new();
    dir_opts.read(true);
    #[cfg(unix)]
    dir_opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
    if let Ok(dir_fd) = dir_opts.open(parent) {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(hex: &str) -> Result<Vec<u8>, VaultError> {
    if !hex.len().is_multiple_of(2) {
        return Err(VaultError::InvalidFormat("odd hex length".to_string()));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let (pairs, _rem) = bytes.as_chunks::<2>();
    for &[hi_b, lo_b] in pairs {
        let hi = decode_nibble(hi_b)?;
        let lo = decode_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_nibble(b: u8) -> Result<u8, VaultError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(VaultError::InvalidFormat("invalid hex digit".to_string())),
    }
}

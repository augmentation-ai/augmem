//! Native per-page AEAD encryption at rest for `augmem.dbf v2`.
//!
//! Cryptographic policy:
//! - Audited RustCrypto primitives only (`chacha20poly1305::XChaCha20Poly1305`,
//!   `argon2::Argon2` (Argon2id v0x13), `blake3::derive_key`, `getrandom`, `zeroize`).
//!   Never hand-roll ciphers, MACs, or KDFs.
//! - Every 4096-byte page is encrypted and authenticated independently with a
//!   fresh 192-bit OS-CSPRNG nonce and per-page AAD binding:
//!     `b"augmem.dbf v2\0" || store_uuid (16 B) || page_id (u64 LE) || generation (u64 LE) || ptype (u8) || reserved (3 B)`
//!   Preventing ciphertext bitflips, page swaps/reordering, type confusion,
//!   cross-store page transplants, and generation replay.
//! - Every encrypted store wraps a random 256-bit Data Encryption Key (DEK) in
//!   page 0 using a KEK derived from either a 256-bit key file or Argon2id
//!   passphrase. All key material lives exclusively in the engine process,
//!   implements `ZeroizeOnDrop`, and is never logged or exposed over HTTP/MCP.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::augmemdb::{PAGE_LEN, T_SUPER};

/// 4-byte page magic for encrypted `augmem.dbf v2` pages (distinct from v0/v1 `MST1`).
pub const MAGIC_AEAD: [u8; 4] = *b"MST2";
pub const AEAD_FORMAT_VERSION: u8 = 2;
pub const CIPHER_XCHACHA20_POLY1305: u8 = 1;
pub const KDF_RAW_KEY: u8 = 1;
pub const KDF_ARGON2ID: u8 = 2;

/// Non-superblock encrypted page header size:
/// [0..4] magic, [4] ptype, [5..8] reserved, [8..16] generation u64 LE, [16..40] nonce [u8; 24].
pub const ENC_PAGE_HEADER_LEN: usize = 40;
/// Poly1305 authentication tag length.
pub const AEAD_TAG_LEN: usize = 16;
/// Encrypted inner header inside plaintext: [0..8] seq u64 LE, [8..10] frag u16 LE, [10..12] payload_len u16 LE.
pub const ENC_INNER_HEADER_LEN: usize = 12;
/// Fixed plaintext length inside every non-superblock encrypted page (4040 bytes).
pub const ENC_PAGE_PLAINTEXT_LEN: usize = PAGE_LEN - ENC_PAGE_HEADER_LEN - AEAD_TAG_LEN;
/// Maximum record/directory payload bytes carried by one encrypted page (4028 bytes).
pub const USABLE_ENC: usize = ENC_PAGE_PLAINTEXT_LEN - ENC_INNER_HEADER_LEN;

/// Superblock (page 0) envelope offsets.
/// [0..52]    authenticated preamble (magic, version, cipher_id, kdf_mode, reserved, store_uuid, kdf params, kdf_salt)
/// [52..76]   wrap_nonce (24 B)
/// [76..124]  wrapped_dek (32 B DEK + 16 B tag = 48 B)
/// [124..132] generation (u64 LE)
/// [132..156] sb_nonce (24 B)
/// [156..4096] sb_ciphertext (3924 B fixed plaintext + 16 B Poly1305 tag = 3940 B)
pub const SB_PREAMBLE_LEN: usize = 52;
pub const SB_ENVELOPE_LEN: usize = 124;
pub const SB_HEADER_LEN: usize = 156;
pub const SB_PLAINTEXT_LEN: usize = PAGE_LEN - SB_HEADER_LEN - AEAD_TAG_LEN; // 3924
pub const SB_MAX_PAYLOAD_LEN: usize = SB_PLAINTEXT_LEN - 2; // 2-byte length prefix

/// OWASP-recommended Argon2id v0x13 defaults for passphrase KDF (64 MiB, 3 iterations, 1 lane).
pub const DEFAULT_ARGON2_M_COST: u32 = 65_536;
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

const MIN_ARGON2_M_COST: u32 = 1_024;
/// Upper bound on Argon2id memory cost (256 MiB = 4x OWASP default) so a crafted
/// unauthenticated superblock cannot trigger OOM-kill DoS before Poly1305 unwrap.
const MAX_ARGON2_M_COST: u32 = 262_144;
const MIN_ARGON2_T_COST: u32 = 1;
const MAX_ARGON2_T_COST: u32 = 10;
const MIN_ARGON2_P_COST: u32 = 1;
const MAX_ARGON2_P_COST: u32 = 8;

const DOMAIN_DEK_WRAP: &str = "augmem.dbf v2 dek-wrap";
const DOMAIN_PAGE_KEY: &str = "augmem.dbf v2 page-key";
const WRAP_AAD_PREFIX: &[u8] = b"augmem.dbf v2 wrap\0";
const PAGE_AAD_PREFIX: &[u8] = b"augmem.dbf v2\0";

/// 256-bit key buffer backed by a dedicated page-aligned allocation so
/// best-effort `mlock`/`munlock` (and Linux `MADV_DONTDUMP`) never affect
/// adjacent heap allocations, and key bytes are volatile-zeroized on drop
/// while still locked. Redacted in `Debug`.
pub struct KeyBytes {
    #[cfg(unix)]
    ptr: *mut u8,
    #[cfg(unix)]
    layout: std::alloc::Layout,
    #[cfg(unix)]
    locked: bool,
    #[cfg(target_os = "linux")]
    dontdump: bool,
    #[cfg(not(unix))]
    buf: Box<[u8; 32]>,
}

// SAFETY: `KeyBytes` uniquely owns its heap allocation and never exposes
// interior mutability; transferring or sharing `&KeyBytes` across threads is
// identical to `Box<[u8; 32]>`.
#[cfg(unix)]
unsafe impl Send for KeyBytes {}
#[cfg(unix)]
unsafe impl Sync for KeyBytes {}

#[cfg(unix)]
fn os_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is thread-safe and has no preconditions.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps >= 4096 && (ps as usize).is_power_of_two() {
        ps as usize
    } else {
        4096
    }
}

impl KeyBytes {
    pub fn from_array(mut bytes: [u8; 32]) -> Self {
        let out = Self::from_slice_exact(&bytes);
        bytes.zeroize();
        out
    }

    pub fn from_slice_exact(bytes: &[u8; 32]) -> Self {
        #[cfg(unix)]
        {
            let page_size = os_page_size();
            let layout = std::alloc::Layout::from_size_align(page_size, page_size)
                .expect("valid page-aligned layout");
            // SAFETY: `layout` has non-zero page-aligned size.
            let ptr = unsafe { std::alloc::alloc_zeroed(layout) };
            if ptr.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            // Best-effort mlock: never fail closed in containers or low-ulimit hosts.
            // SAFETY: `ptr` points to `page_size` owned bytes on a dedicated page.
            let locked = unsafe { libc::mlock(ptr as *const libc::c_void, page_size) } == 0;
            #[cfg(target_os = "linux")]
            let dontdump = unsafe {
                libc::madvise(ptr as *mut libc::c_void, page_size, libc::MADV_DONTDUMP) == 0
            };
            // SAFETY: `ptr` is valid for at least 32 writable bytes (page_size >= 4096).
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, 32);
            }
            Self {
                ptr,
                layout,
                locked,
                #[cfg(target_os = "linux")]
                dontdump,
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                buf: Box::new(*bytes),
            }
        }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        #[cfg(unix)]
        {
            // SAFETY: `self.ptr` is valid for at least 32 initialized bytes for `&self`'s lifetime.
            unsafe { &*(self.ptr as *const [u8; 32]) }
        }
        #[cfg(not(unix))]
        {
            &self.buf
        }
    }

    /// Returns `true` if this key buffer's dedicated RAM page is currently
    /// pinned against swap via `mlock(2)`.
    pub fn is_mlocked(&self) -> bool {
        #[cfg(unix)]
        {
            self.locked
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Returns `true` if this key buffer's dedicated RAM page is excluded from
    /// OS core dumps (Linux `MADV_DONTDUMP`).
    pub fn is_dontdump_protected(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.dontdump
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

impl Clone for KeyBytes {
    fn clone(&self) -> Self {
        Self::from_slice_exact(self.as_bytes())
    }
}

impl Zeroize for KeyBytes {
    fn zeroize(&mut self) {
        #[cfg(unix)]
        {
            // SAFETY: `self.ptr` is uniquely owned and valid for 32 writable bytes.
            let slice = unsafe { std::slice::from_raw_parts_mut(self.ptr, 32) };
            slice.zeroize();
        }
        #[cfg(not(unix))]
        {
            self.buf.zeroize();
        }
    }
}

impl Drop for KeyBytes {
    fn drop(&mut self) {
        // Scrub key material via volatile writes while the page is still locked.
        self.zeroize();
        #[cfg(unix)]
        {
            let size = self.layout.size();
            #[cfg(target_os = "linux")]
            if self.dontdump {
                // SAFETY: restore dumpability before returning page to allocator.
                unsafe {
                    let _ = libc::madvise(self.ptr as *mut libc::c_void, size, libc::MADV_DODUMP);
                }
            }
            if self.locked {
                // SAFETY: `self.ptr` owns this entire dedicated page; unlocking
                // cannot affect any sibling allocation.
                unsafe {
                    let _ = libc::munlock(self.ptr as *const libc::c_void, size);
                }
            }
            // SAFETY: `self.ptr` was allocated with `self.layout` in `from_slice_exact`.
            unsafe {
                std::alloc::dealloc(self.ptr, self.layout);
            }
        }
    }
}

impl ZeroizeOnDrop for KeyBytes {}

impl fmt::Debug for KeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyBytes([REDACTED])")
    }
}

/// Pluggable local key custody seam (see `docs/ADR-0002-os-keychain-and-android-keystore.md`).
/// Keeps default builds dependency-free while allowing opt-in OS Keychain /
/// Android Keystore backends to supply `KeySource` into the engine process.
#[allow(dead_code)]
pub trait KeyProvider {
    fn provider_name(&self) -> &'static str;
    fn load_key(&self, store_path: &Path) -> io::Result<KeySource>;
}

/// Default local key provider backed by an explicit `0600` key file.
#[allow(dead_code)]
pub struct FileKeyProvider {
    path: std::path::PathBuf,
}

#[allow(dead_code)]
impl FileKeyProvider {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl KeyProvider for FileKeyProvider {
    fn provider_name(&self) -> &'static str {
        "file"
    }

    fn load_key(&self, _store_path: &Path) -> io::Result<KeySource> {
        KeySource::from_key_file(&self.path)
    }
}

/// Caller-supplied encryption credential (held in engine process memory only).
#[derive(Clone)]
pub enum KeySource {
    /// 256-bit master key loaded from `--key-file` / `AUGMEM_KEY_FILE`.
    RawKey(KeyBytes),
    /// Passphrase loaded from `--passphrase-file` / `AUGMEM_PASSPHRASE_FILE` / `AUGMEM_PASSPHRASE`,
    /// stretched with Argon2id using the configured cost parameters when creating a new store.
    Passphrase {
        secret: Zeroizing<Vec<u8>>,
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
    },
}

impl ZeroizeOnDrop for KeySource {}

impl fmt::Debug for KeySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeySource::RawKey(_) => f.write_str("KeySource::RawKey([REDACTED])"),
            KeySource::Passphrase {
                m_cost,
                t_cost,
                p_cost,
                ..
            } => write!(
                f,
                "KeySource::Passphrase([REDACTED], m={m_cost}, t={t_cost}, p={p_cost})"
            ),
        }
    }
}

impl KeySource {
    pub fn raw_key(bytes: [u8; 32]) -> Self {
        KeySource::RawKey(KeyBytes::from_array(bytes))
    }

    pub fn passphrase(secret: &[u8]) -> io::Result<Self> {
        Self::passphrase_with_params(
            secret,
            DEFAULT_ARGON2_M_COST,
            DEFAULT_ARGON2_T_COST,
            DEFAULT_ARGON2_P_COST,
        )
    }

    pub fn passphrase_with_params(
        secret: &[u8],
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> io::Result<Self> {
        if secret.is_empty() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "augmem crypto: passphrase must not be empty",
            ));
        }
        validate_argon2_params(m_cost, t_cost, p_cost)?;
        Ok(KeySource::Passphrase {
            secret: Zeroizing::new(secret.to_vec()),
            m_cost,
            t_cost,
            p_cost,
        })
    }

    pub fn kdf_name(&self) -> &'static str {
        match self {
            KeySource::RawKey(_) => "raw-key-256",
            KeySource::Passphrase { .. } => "argon2id",
        }
    }

    /// Load a 256-bit key from a regular non-symlink file.
    /// Accepts either 32 raw bytes or 64 ASCII hex characters (optional surrounding whitespace).
    pub fn from_key_file(path: &Path) -> io::Result<Self> {
        const MAX_KEY_FILE_BYTES: u64 = 4096;
        let raw = read_regular_file_bounded(path, MAX_KEY_FILE_BYTES, "key file")?;
        if raw.len() == 32 {
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(&raw);
            return Ok(KeySource::RawKey(KeyBytes::from_slice_exact(&arr)));
        }
        let s = std::str::from_utf8(&raw).map_err(|_| {
            io::Error::new(
                ErrorKind::InvalidInput,
                "augmem crypto: key file must contain 32 raw bytes or 64 hex characters",
            )
        })?;
        let trimmed = s.trim();
        if trimmed.len() != 64 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "augmem crypto: key file must contain 32 raw bytes or 64 hex characters",
            ));
        }
        let arr = decode_hex_32(trimmed)?;
        Ok(KeySource::RawKey(KeyBytes::from_slice_exact(&arr)))
    }

    /// Load a passphrase from a regular non-symlink file (trims a single trailing CR/LF).
    pub fn from_passphrase_file(path: &Path) -> io::Result<Self> {
        const MAX_PASSPHRASE_FILE_BYTES: u64 = 65_536;
        let mut raw =
            read_regular_file_bounded(path, MAX_PASSPHRASE_FILE_BYTES, "passphrase file")?;
        if raw.last() == Some(&b'\n') {
            raw.pop();
            if raw.last() == Some(&b'\r') {
                raw.pop();
            }
        }
        Self::passphrase(&raw)
    }

    /// Resolve an explicit credential pair from CLI flags or scoped environment variables
    /// (`key_env`, `pass_file_env`, `pass_env`). Refuses ambiguous dual configuration.
    pub fn from_scoped_cli_or_env(
        cli_key_file: Option<&str>,
        cli_passphrase_file: Option<&str>,
        key_env: &str,
        pass_file_env: &str,
        pass_env: &str,
        role_label: &str,
    ) -> io::Result<Option<Self>> {
        let key_file = cli_key_file
            .map(str::to_string)
            .or_else(|| env_nonempty(key_env));
        let pass_file = cli_passphrase_file
            .map(str::to_string)
            .or_else(|| env_nonempty(pass_file_env));
        let pass_val = env_nonempty(pass_env).map(|s| Zeroizing::new(s.into_bytes()));

        let pass_count = usize::from(pass_file.is_some()) + usize::from(pass_val.is_some());
        if key_file.is_some() && pass_count > 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("augmem crypto: specify either a {role_label} key file or a {role_label} passphrase, not both"),
            ));
        }
        if pass_file.is_some() && pass_val.is_some() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("augmem crypto: specify either {pass_file_env} or {pass_env}, not both"),
            ));
        }
        if let Some(p) = key_file {
            return Self::from_key_file(Path::new(&p)).map(Some);
        }
        if let Some(p) = pass_file {
            return Self::from_passphrase_file(Path::new(&p)).map(Some);
        }
        if let Some(secret) = pass_val {
            return Self::passphrase(&secret).map(Some);
        }
        Ok(None)
    }

    /// Resolve optional encryption key from CLI flags (`--key-file`, `--passphrase-file`)
    /// or process environment (`AUGMEM_KEY_FILE`, `AUGMEM_PASSPHRASE_FILE`, `AUGMEM_PASSPHRASE`).
    /// Refuses ambiguous dual configuration (both key file and passphrase set).
    pub fn from_cli_or_env(
        cli_key_file: Option<&str>,
        cli_passphrase_file: Option<&str>,
    ) -> io::Result<Option<Self>> {
        Self::from_scoped_cli_or_env(
            cli_key_file,
            cli_passphrase_file,
            "AUGMEM_KEY_FILE",
            "AUGMEM_PASSPHRASE_FILE",
            "AUGMEM_PASSPHRASE",
            "store",
        )
    }
}

fn ensure_non_symlink_dir(dir: &Path) -> io::Result<()> {
    crate::http_auth::ensure_dir_no_symlink_ancestors(dir, false)
}

/// Generate a fresh 256-bit CSPRNG key file (64 hex chars + newline) at `path` with mode `0600`.
/// Refuses to overwrite an existing file or follow symlinks. Never prints or returns the key material.
pub fn generate_key_file(path: &Path) -> io::Result<()> {
    if path.file_name().is_none() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "augmem crypto: key file path must name a file",
        ));
    }
    let mut raw = Zeroizing::new([0u8; 32]);
    fill_random(&mut raw[..])?;
    let mut hex = Zeroizing::new(String::with_capacity(65));
    for b in raw.iter() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex.push('\n');

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_non_symlink_dir(parent)?;
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = opts.open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "augmem crypto: key path is not a regular file: {}",
                path.display()
            ),
        ));
    }
    f.write_all(hex.as_bytes())?;
    f.sync_all()?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut dir_opts = OpenOptions::new();
        dir_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            dir_opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
        }
        if let Ok(d) = dir_opts.open(parent) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Active per-store AEAD cipher bound to a unique `store_uuid` and wrapped DEK envelope.
/// Lives exclusively inside the engine process; `page_key` and `wrap_key` are zeroized on drop.
#[derive(Clone)]
pub struct PageCipher {
    store_uuid: [u8; 16],
    kdf_mode: u8,
    kdf_m_cost: u32,
    kdf_t_cost: u32,
    kdf_p_cost: u32,
    kdf_salt: [u8; 16],
    wrap_nonce: [u8; 24],
    wrapped_dek: [u8; 48],
    wrap_key: KeyBytes,
    page_key: KeyBytes,
}

impl Drop for PageCipher {
    fn drop(&mut self) {
        self.store_uuid.zeroize();
        self.kdf_salt.zeroize();
        self.wrap_nonce.zeroize();
        self.wrapped_dek.zeroize();
        // `wrap_key` and `page_key` are `KeyBytes` and zeroize + munlock on drop.
    }
}

impl ZeroizeOnDrop for PageCipher {}

impl fmt::Debug for PageCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageCipher")
            .field("store_uuid", &self.store_uuid_hex())
            .field("kdf_mode", &self.kdf_mode)
            .field("page_key", &"[REDACTED]")
            .finish()
    }
}

impl PageCipher {
    /// Create a fresh encrypted store envelope (random `store_uuid`, `kdf_salt`, DEK, and wrap nonce).
    pub fn create_new(key: &KeySource) -> io::Result<Self> {
        let mut store_uuid = [0u8; 16];
        let mut kdf_salt = [0u8; 16];
        let mut dek_arr = Zeroizing::new([0u8; 32]);
        fill_random(&mut store_uuid)?;
        fill_random(&mut kdf_salt)?;
        fill_random(&mut dek_arr[..])?;
        let dek = KeyBytes::from_slice_exact(&dek_arr);

        let (kdf_mode, m_cost, t_cost, p_cost) = match key {
            KeySource::RawKey(_) => (KDF_RAW_KEY, 0, 0, 0),
            KeySource::Passphrase {
                m_cost,
                t_cost,
                p_cost,
                ..
            } => (KDF_ARGON2ID, *m_cost, *t_cost, *p_cost),
        };
        let wrap_key = derive_wrap_key(key, kdf_mode, m_cost, t_cost, p_cost, &kdf_salt)?;
        Self::from_parts(
            store_uuid, kdf_mode, m_cost, t_cost, p_cost, kdf_salt, wrap_key, &dek,
        )
    }

    /// Mint a fresh `store_uuid`, DEK, and wrap nonce for `compact()` using the already-derived
    /// `wrap_key` so pre-compaction pages cannot be transplanted into the compacted file.
    pub fn rotate_for_compact(&self) -> io::Result<Self> {
        let mut store_uuid = [0u8; 16];
        let mut dek_arr = Zeroizing::new([0u8; 32]);
        fill_random(&mut store_uuid)?;
        fill_random(&mut dek_arr[..])?;
        let dek = KeyBytes::from_slice_exact(&dek_arr);

        Self::from_parts(
            store_uuid,
            self.kdf_mode,
            self.kdf_m_cost,
            self.kdf_t_cost,
            self.kdf_p_cost,
            self.kdf_salt,
            self.wrap_key.clone(),
            &dek,
        )
    }

    fn from_parts(
        store_uuid: [u8; 16],
        kdf_mode: u8,
        kdf_m_cost: u32,
        kdf_t_cost: u32,
        kdf_p_cost: u32,
        kdf_salt: [u8; 16],
        wrap_key: KeyBytes,
        dek: &KeyBytes,
    ) -> io::Result<Self> {
        let preamble = build_sb_preamble(
            kdf_mode,
            kdf_m_cost,
            kdf_t_cost,
            kdf_p_cost,
            &store_uuid,
            &kdf_salt,
        );
        let mut wrap_nonce = [0u8; 24];
        fill_random(&mut wrap_nonce)?;
        let wrap_aad = build_wrap_aad(&preamble);
        let wrap_cipher = XChaCha20Poly1305::new(wrap_key.as_bytes().into());
        let wrapped = Zeroizing::new(
            wrap_cipher
                .encrypt(
                    XNonce::from_slice(&wrap_nonce),
                    Payload {
                        msg: dek.as_bytes().as_slice(),
                        aad: &wrap_aad,
                    },
                )
                .map_err(|_| io::Error::other("augmem crypto: DEK wrap failed"))?,
        );
        let mut wrapped_dek = [0u8; 48];
        if wrapped.len() != 48 {
            return Err(io::Error::other(
                "augmem crypto: unexpected wrapped DEK len",
            ));
        }
        wrapped_dek.copy_from_slice(&wrapped);

        let page_key_raw = Zeroizing::new(blake3::derive_key(DOMAIN_PAGE_KEY, dek.as_bytes()));
        let page_key = KeyBytes::from_slice_exact(&page_key_raw);
        Ok(Self {
            store_uuid,
            kdf_mode,
            kdf_m_cost,
            kdf_t_cost,
            kdf_p_cost,
            kdf_salt,
            wrap_nonce,
            wrapped_dek,
            wrap_key,
            page_key,
        })
    }

    /// Returns `true` if both `wrap_key` and `page_key` RAM pages are locked via `mlock(2)`.
    pub fn key_memory_locked(&self) -> bool {
        self.wrap_key.is_mlocked() && self.page_key.is_mlocked()
    }

    pub fn kdf_name(&self) -> &'static str {
        match self.kdf_mode {
            KDF_RAW_KEY => "raw-key-256",
            KDF_ARGON2ID => "argon2id",
            _ => "unknown",
        }
    }

    pub fn store_uuid(&self) -> &[u8; 16] {
        &self.store_uuid
    }

    pub fn store_uuid_hex(&self) -> String {
        let mut out = String::with_capacity(32);
        for b in self.store_uuid {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    /// Inspect page 0 header bytes without decrypting (used by operational preflight).
    pub fn check_superblock_header(page0: &[u8]) -> io::Result<()> {
        if page0.len() != PAGE_LEN || page0[0..4] != MAGIC_AEAD {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "malformed encrypted native superblock magic",
            ));
        }
        if page0[4] != AEAD_FORMAT_VERSION {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("unsupported encrypted store format version {}", page0[4]),
            ));
        }
        if page0[5] != CIPHER_XCHACHA20_POLY1305 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("unsupported encrypted store cipher id {}", page0[5]),
            ));
        }
        let kdf_mode = page0[6];
        if kdf_mode != KDF_RAW_KEY && kdf_mode != KDF_ARGON2ID {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("unsupported encrypted store KDF mode {kdf_mode}"),
            ));
        }
        if page0[7] != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "non-zero reserved byte in encrypted superblock",
            ));
        }
        if kdf_mode == KDF_ARGON2ID {
            let m = u32::from_le_bytes(page0[24..28].try_into().unwrap());
            let t = u32::from_le_bytes(page0[28..32].try_into().unwrap());
            let p = u32::from_le_bytes(page0[32..36].try_into().unwrap());
            validate_argon2_params(m, t, p)?;
        }
        Ok(())
    }

    /// Authenticate and decrypt page 0 using `key`, returning `(PageCipher, generation, sb_payload)`.
    pub fn open_superblock(page0: &[u8], key: &KeySource) -> io::Result<(Self, u64, Vec<u8>)> {
        Self::check_superblock_header(page0)?;
        let kdf_mode = page0[6];
        let mut store_uuid = [0u8; 16];
        store_uuid.copy_from_slice(&page0[8..24]);
        let kdf_m_cost = u32::from_le_bytes(page0[24..28].try_into().unwrap());
        let kdf_t_cost = u32::from_le_bytes(page0[28..32].try_into().unwrap());
        let kdf_p_cost = u32::from_le_bytes(page0[32..36].try_into().unwrap());
        let mut kdf_salt = [0u8; 16];
        kdf_salt.copy_from_slice(&page0[36..52]);
        let mut wrap_nonce = [0u8; 24];
        wrap_nonce.copy_from_slice(&page0[52..76]);
        let mut wrapped_dek = [0u8; 48];
        wrapped_dek.copy_from_slice(&page0[76..124]);

        let wrap_key =
            derive_wrap_key(key, kdf_mode, kdf_m_cost, kdf_t_cost, kdf_p_cost, &kdf_salt)?;
        let wrap_aad = build_wrap_aad(&page0[0..SB_PREAMBLE_LEN]);
        let wrap_cipher = XChaCha20Poly1305::new(wrap_key.as_bytes().into());
        let dek_plain = Zeroizing::new(
            wrap_cipher
                .decrypt(
                    XNonce::from_slice(&wrap_nonce),
                    Payload {
                        msg: &wrapped_dek,
                        aad: &wrap_aad,
                    },
                )
                .map_err(|_| {
                    io::Error::new(
                        ErrorKind::PermissionDenied,
                        "augmem crypto: authentication failed (wrong key/passphrase or tampered superblock)",
                    )
                })?,
        );
        if dek_plain.len() != 32 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "augmem crypto: invalid unwrapped DEK length",
            ));
        }
        let mut dek_arr = Zeroizing::new([0u8; 32]);
        dek_arr.copy_from_slice(&dek_plain);
        let dek = KeyBytes::from_slice_exact(&dek_arr);

        let page_key_raw = Zeroizing::new(blake3::derive_key(DOMAIN_PAGE_KEY, dek.as_bytes()));
        let page_key = KeyBytes::from_slice_exact(&page_key_raw);
        let cipher = Self {
            store_uuid,
            kdf_mode,
            kdf_m_cost,
            kdf_t_cost,
            kdf_p_cost,
            kdf_salt,
            wrap_nonce,
            wrapped_dek,
            wrap_key,
            page_key,
        };
        let (generation, payload) = cipher.decrypt_superblock_with_self(page0)?;
        Ok((cipher, generation, payload))
    }

    /// Authenticate and decrypt page 0 using this already-unlocked `PageCipher`
    /// (used by readonly snapshots and `refresh()`).
    pub fn decrypt_superblock_with_self(&self, page0: &[u8]) -> io::Result<(u64, Vec<u8>)> {
        Self::check_superblock_header(page0)?;
        if page0[8..24] != self.store_uuid {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "augmem crypto: superblock store_uuid mismatch",
            ));
        }
        // Verify envelope header [0..124] matches the authenticated envelope.
        let expected_preamble = build_sb_preamble(
            self.kdf_mode,
            self.kdf_m_cost,
            self.kdf_t_cost,
            self.kdf_p_cost,
            &self.store_uuid,
            &self.kdf_salt,
        );
        if page0[0..SB_PREAMBLE_LEN] != expected_preamble
            || page0[52..76] != self.wrap_nonce
            || page0[76..124] != self.wrapped_dek
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "augmem crypto: superblock key envelope tampered or rotated",
            ));
        }

        let generation = u64::from_le_bytes(page0[124..132].try_into().unwrap());
        let sb_nonce = &page0[132..156];
        let sb_ct = &page0[SB_HEADER_LEN..PAGE_LEN];
        let aad = build_page_aad(&self.store_uuid, 0, generation, T_SUPER, [0, 0, 0]);
        let aead = XChaCha20Poly1305::new(self.page_key.as_bytes().into());
        let plain = Zeroizing::new(
            aead.decrypt(
                XNonce::from_slice(sb_nonce),
                Payload {
                    msg: sb_ct,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                io::Error::new(
                    ErrorKind::InvalidData,
                    "augmem crypto: superblock AEAD authentication failed",
                )
            })?,
        );
        if plain.len() != SB_PLAINTEXT_LEN {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "augmem crypto: superblock plaintext length mismatch",
            ));
        }
        let n = u16::from_le_bytes([plain[0], plain[1]]) as usize;
        if n > SB_MAX_PAYLOAD_LEN {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "augmem crypto: superblock payload length out of range",
            ));
        }
        Ok((generation, plain[2..2 + n].to_vec()))
    }

    /// Seal page 0 (encrypted superblock) for `generation` with a fresh 192-bit nonce.
    pub fn seal_superblock(
        &self,
        generation: u64,
        sb_payload: &[u8],
    ) -> io::Result<[u8; PAGE_LEN]> {
        if sb_payload.len() > SB_MAX_PAYLOAD_LEN {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "augmem crypto: superblock payload exceeds capacity",
            ));
        }
        let mut page = [0u8; PAGE_LEN];
        let preamble = build_sb_preamble(
            self.kdf_mode,
            self.kdf_m_cost,
            self.kdf_t_cost,
            self.kdf_p_cost,
            &self.store_uuid,
            &self.kdf_salt,
        );
        page[0..SB_PREAMBLE_LEN].copy_from_slice(&preamble);
        page[52..76].copy_from_slice(&self.wrap_nonce);
        page[76..124].copy_from_slice(&self.wrapped_dek);
        page[124..132].copy_from_slice(&generation.to_le_bytes());

        let mut sb_nonce = [0u8; 24];
        fill_random(&mut sb_nonce)?;
        page[132..156].copy_from_slice(&sb_nonce);

        let mut plain = Zeroizing::new(vec![0u8; SB_PLAINTEXT_LEN]);
        plain[0..2].copy_from_slice(&(sb_payload.len() as u16).to_le_bytes());
        plain[2..2 + sb_payload.len()].copy_from_slice(sb_payload);

        let aad = build_page_aad(&self.store_uuid, 0, generation, T_SUPER, [0, 0, 0]);
        let aead = XChaCha20Poly1305::new(self.page_key.as_bytes().into());
        let ct = aead
            .encrypt(
                XNonce::from_slice(&sb_nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .map_err(|_| io::Error::other("augmem crypto: superblock seal failed"))?;
        debug_assert_eq!(ct.len(), PAGE_LEN - SB_HEADER_LEN);
        page[SB_HEADER_LEN..PAGE_LEN].copy_from_slice(&ct);
        Ok(page)
    }

    /// Seal a non-superblock 4096-byte page (`T_DATA`, `T_COMMIT`, `T_DIR`, `T_DEL`)
    /// bound to `(store_uuid, page_id, generation, ptype)`.
    pub fn seal_page(
        &self,
        page_id: u64,
        generation: u64,
        ptype: u8,
        seq: u64,
        frag: u16,
        payload: &[u8],
    ) -> io::Result<[u8; PAGE_LEN]> {
        if page_id == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "augmem crypto: non-superblock page cannot occupy page_id 0",
            ));
        }
        if payload.len() > USABLE_ENC {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "augmem crypto: payload exceeds encrypted page capacity",
            ));
        }
        let mut page = [0u8; PAGE_LEN];
        page[0..4].copy_from_slice(&MAGIC_AEAD);
        page[4] = ptype;
        page[5..8].copy_from_slice(&[0, 0, 0]);
        page[8..16].copy_from_slice(&generation.to_le_bytes());

        let mut nonce = [0u8; 24];
        fill_random(&mut nonce)?;
        page[16..40].copy_from_slice(&nonce);

        let mut plain = Zeroizing::new(vec![0u8; ENC_PAGE_PLAINTEXT_LEN]);
        plain[0..8].copy_from_slice(&seq.to_le_bytes());
        plain[8..10].copy_from_slice(&frag.to_le_bytes());
        plain[10..12].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        plain[12..12 + payload.len()].copy_from_slice(payload);

        let aad = build_page_aad(&self.store_uuid, page_id, generation, ptype, [0, 0, 0]);
        let aead = XChaCha20Poly1305::new(self.page_key.as_bytes().into());
        let ct = aead
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .map_err(|_| io::Error::other("augmem crypto: page seal failed"))?;
        debug_assert_eq!(ct.len(), PAGE_LEN - ENC_PAGE_HEADER_LEN);
        page[ENC_PAGE_HEADER_LEN..PAGE_LEN].copy_from_slice(&ct);
        Ok(page)
    }

    /// Authenticate and decrypt a non-superblock 4096-byte page at `page_id`.
    /// When `expected_gen` is `Some(g)`, the page's header generation MUST equal `g`
    /// and `g` is verified inside the AEAD AAD.
    /// Returns `(ptype, seq, frag, page_gen, payload)`.
    pub fn open_page(
        &self,
        page_id: u64,
        expected_gen: Option<u64>,
        raw: &[u8],
    ) -> io::Result<(u8, u64, u16, u64, Vec<u8>)> {
        if raw.len() != PAGE_LEN || raw[0..4] != MAGIC_AEAD {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "augmem crypto: bad encrypted page magic or length",
            ));
        }
        let ptype = raw[4];
        let reserved = [raw[5], raw[6], raw[7]];
        if reserved != [0, 0, 0] {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "augmem crypto: non-zero reserved page header bytes",
            ));
        }
        let page_gen = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        if let Some(want) = expected_gen {
            if page_gen != want {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "augmem crypto: page generation mismatch (replay or corruption)",
                ));
            }
        }
        let nonce = &raw[16..40];
        let ct = &raw[ENC_PAGE_HEADER_LEN..PAGE_LEN];
        let aad = build_page_aad(&self.store_uuid, page_id, page_gen, ptype, reserved);
        let aead = XChaCha20Poly1305::new(self.page_key.as_bytes().into());
        let plain = Zeroizing::new(
            aead.decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
                .map_err(|_| {
                    io::Error::new(
                    ErrorKind::InvalidData,
                    "augmem crypto: page AEAD authentication failed (tamper, swap, or wrong store)",
                )
                })?,
        );
        if plain.len() != ENC_PAGE_PLAINTEXT_LEN {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "augmem crypto: decrypted page length mismatch",
            ));
        }
        let seq = u64::from_le_bytes(plain[0..8].try_into().unwrap());
        let frag = u16::from_le_bytes([plain[8], plain[9]]);
        let n = u16::from_le_bytes([plain[10], plain[11]]) as usize;
        if n > USABLE_ENC {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "augmem crypto: decrypted payload length out of range",
            ));
        }
        Ok((ptype, seq, frag, page_gen, plain[12..12 + n].to_vec()))
    }
}

fn build_sb_preamble(
    kdf_mode: u8,
    kdf_m_cost: u32,
    kdf_t_cost: u32,
    kdf_p_cost: u32,
    store_uuid: &[u8; 16],
    kdf_salt: &[u8; 16],
) -> [u8; SB_PREAMBLE_LEN] {
    let mut out = [0u8; SB_PREAMBLE_LEN];
    out[0..4].copy_from_slice(&MAGIC_AEAD);
    out[4] = AEAD_FORMAT_VERSION;
    out[5] = CIPHER_XCHACHA20_POLY1305;
    out[6] = kdf_mode;
    out[7] = 0;
    out[8..24].copy_from_slice(store_uuid);
    out[24..28].copy_from_slice(&kdf_m_cost.to_le_bytes());
    out[28..32].copy_from_slice(&kdf_t_cost.to_le_bytes());
    out[32..36].copy_from_slice(&kdf_p_cost.to_le_bytes());
    out[36..52].copy_from_slice(kdf_salt);
    out
}

fn build_wrap_aad(preamble: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WRAP_AAD_PREFIX.len() + preamble.len());
    aad.extend_from_slice(WRAP_AAD_PREFIX);
    aad.extend_from_slice(preamble);
    aad
}

fn build_page_aad(
    store_uuid: &[u8; 16],
    page_id: u64,
    generation: u64,
    ptype: u8,
    reserved: [u8; 3],
) -> [u8; 50] {
    let mut aad = [0u8; 50];
    aad[0..14].copy_from_slice(PAGE_AAD_PREFIX);
    aad[14..30].copy_from_slice(store_uuid);
    aad[30..38].copy_from_slice(&page_id.to_le_bytes());
    aad[38..46].copy_from_slice(&generation.to_le_bytes());
    aad[46] = ptype;
    aad[47..50].copy_from_slice(&reserved);
    aad
}

fn derive_wrap_key(
    key: &KeySource,
    kdf_mode: u8,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt: &[u8; 16],
) -> io::Result<KeyBytes> {
    let mut kek = Zeroizing::new([0u8; 32]);
    match (key, kdf_mode) {
        (KeySource::RawKey(raw), KDF_RAW_KEY) => {
            // Bind the raw key to the per-store salt via BLAKE3 KDF before wrapping.
            let mut material = Zeroizing::new([0u8; 48]);
            material[..32].copy_from_slice(raw.as_bytes());
            material[32..48].copy_from_slice(salt);
            *kek = blake3::derive_key(DOMAIN_DEK_WRAP, &material[..]);
            return Ok(KeyBytes::from_slice_exact(&kek));
        }
        (KeySource::Passphrase { secret, .. }, KDF_ARGON2ID) => {
            validate_argon2_params(m_cost, t_cost, p_cost)?;
            let params = Params::new(m_cost, t_cost, p_cost, Some(32)).map_err(|_| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "augmem crypto: invalid Argon2id parameters",
                )
            })?;
            let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon
                .hash_password_into(secret, salt, &mut kek[..])
                .map_err(|_| io::Error::other("augmem crypto: Argon2id derivation failed"))?;
        }
        (KeySource::RawKey(_), KDF_ARGON2ID) => {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "augmem crypto: store is passphrase-encrypted (Argon2id), not raw-key encrypted",
            ));
        }
        (KeySource::Passphrase { .. }, KDF_RAW_KEY) => {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "augmem crypto: store is raw-key encrypted, not passphrase-encrypted",
            ));
        }
        (_, other) => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("augmem crypto: unsupported KDF mode {other}"),
            ));
        }
    }
    let wrap = Zeroizing::new(blake3::derive_key(DOMAIN_DEK_WRAP, &kek[..]));
    Ok(KeyBytes::from_slice_exact(&wrap))
}

fn validate_argon2_params(m_cost: u32, t_cost: u32, p_cost: u32) -> io::Result<()> {
    if !(MIN_ARGON2_M_COST..=MAX_ARGON2_M_COST).contains(&m_cost)
        || !(MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&t_cost)
        || !(MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&p_cost)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "augmem crypto: Argon2id parameters out of safe bounds",
        ));
    }
    Ok(())
}

fn fill_random(dest: &mut [u8]) -> io::Result<()> {
    getrandom::fill(dest)
        .map_err(|_| io::Error::other("augmem crypto: OS CSPRNG (getrandom) failed"))
}

#[allow(dead_code)]
fn ensure_regular_non_symlink(path: &Path, label: &str) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("augmem crypto: {label} must be a regular file, not a symlink"),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("augmem crypto: {label} must be a regular file"),
        ));
    }
    Ok(())
}

/// Open `path` without following symlinks or blocking on FIFOs, validate the opened
/// FD is a regular file, and read at most `max_bytes` into a zeroizing buffer.
fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> io::Result<Zeroizing<Vec<u8>>> {
    crate::augmemdb::refuse_symlink_ancestors(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return io::Error::new(
                ErrorKind::InvalidInput,
                format!("augmem crypto: {label} must be a regular file, not a symlink"),
            );
        }
        e
    })?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("augmem crypto: {label} must be a regular file"),
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("augmem crypto: {label} is too large (max {max_bytes} bytes)"),
        ));
    }
    let mut raw = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("augmem crypto: {label} is too large (max {max_bytes} bytes)"),
        ));
    }
    Ok(raw)
}

fn decode_hex_32(s: &str) -> io::Result<Zeroizing<[u8; 32]>> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "augmem crypto: expected 64 hex characters",
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> io::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(io::Error::new(
            ErrorKind::InvalidInput,
            "augmem crypto: invalid hex character in key file",
        )),
    }
}

fn env_nonempty(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_seal_open_roundtrip_and_tamper_rejection() {
        let key = KeySource::raw_key([0x42u8; 32]);
        let cipher = PageCipher::create_new(&key).unwrap();
        let page = cipher
            .seal_page(7, 3, crate::augmemdb::T_DATA, 99, 1, b"secret-memory-row")
            .unwrap();
        assert_eq!(page.len(), PAGE_LEN);
        assert!(!page.windows(17).any(|w| w == b"secret-memory-row"));

        let (pt, seq, frag, gen, payload) = cipher.open_page(7, Some(3), &page).unwrap();
        assert_eq!(pt, crate::augmemdb::T_DATA);
        assert_eq!(seq, 99);
        assert_eq!(frag, 1);
        assert_eq!(gen, 3);
        assert_eq!(payload, b"secret-memory-row");

        // Page swap (wrong page_id in AAD) -> rejected
        assert!(cipher.open_page(8, Some(3), &page).is_err());
        // Generation mismatch -> rejected
        assert!(cipher.open_page(7, Some(4), &page).is_err());
        // Bitflip in ciphertext -> rejected
        let mut flipped = page;
        flipped[100] ^= 0x01;
        assert!(cipher.open_page(7, Some(3), &flipped).is_err());
        // Bitflip in ptype -> rejected
        let mut bad_type = page;
        bad_type[4] = crate::augmemdb::T_DIR;
        assert!(cipher.open_page(7, Some(3), &bad_type).is_err());
        // Cross-store transplant (same master key, different store_uuid) -> rejected
        let other = PageCipher::create_new(&key).unwrap();
        assert!(other.open_page(7, Some(3), &page).is_err());
    }

    #[test]
    fn superblock_argon2id_owasp_defaults_and_wrong_passphrase_rejected() {
        let pass = KeySource::passphrase(b"correct-horse-battery-staple").unwrap();
        let cipher = PageCipher::create_new(&pass).unwrap();
        let sb = cipher.seal_superblock(1, b"super-payload").unwrap();

        let (opened, gen, payload) = PageCipher::open_superblock(&sb, &pass).unwrap();
        assert_eq!(gen, 1);
        assert_eq!(payload, b"super-payload");
        assert_eq!(opened.store_uuid(), cipher.store_uuid());

        let wrong = KeySource::passphrase(b"wrong-passphrase").unwrap();
        let err = PageCipher::open_superblock(&sb, &wrong).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        // Debug redaction: neither KeySource nor PageCipher reveals secret material.
        let dbg_pass = format!("{pass:?}");
        assert!(!dbg_pass.contains("correct-horse"));
        assert!(dbg_pass.contains("REDACTED"));
        let dbg_cipher = format!("{cipher:?}");
        assert!(dbg_cipher.contains("REDACTED"));
    }

    #[test]
    fn generate_key_file_and_symlink_refusal() {
        let root = std::env::temp_dir().join(format!("augmem-crypto-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let kp = root.join("store.key");
        generate_key_file(&kp).unwrap();
        // Refuses overwrite
        assert!(generate_key_file(&kp).is_err());
        // Loads cleanly
        let loaded = KeySource::from_key_file(&kp).unwrap();
        assert_eq!(loaded.kdf_name(), "raw-key-256");
        let prov = FileKeyProvider::new(&kp);
        assert_eq!(prov.provider_name(), "file");
        assert_eq!(prov.load_key(&kp).unwrap().kdf_name(), "raw-key-256");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&kp).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let sym = root.join("link.key");
            std::os::unix::fs::symlink(&kp, &sym).unwrap();
            assert!(KeySource::from_key_file(&sym).is_err());
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn key_bytes_zeroize_scrub_and_best_effort_mlock() {
        let mut raw = [0xA5u8; 32];
        let mut kb = KeyBytes::from_slice_exact(&raw);
        assert_eq!(kb.as_bytes(), &[0xA5u8; 32]);
        assert!(format!("{kb:?}").contains("REDACTED"));

        // Clone owns an independent page-isolated buffer: zeroizing the clone
        // must never alter or unlock the original.
        let mut cloned = kb.clone();
        assert_eq!(cloned.as_bytes(), &[0xA5u8; 32]);
        cloned.zeroize();
        assert_eq!(cloned.as_bytes(), &[0u8; 32]);
        assert_eq!(kb.as_bytes(), &[0xA5u8; 32]);
        drop(cloned);
        assert_eq!(kb.as_bytes(), &[0xA5u8; 32]);

        // Volatile scrub clears buffer to all zeros deterministically.
        kb.zeroize();
        assert_eq!(kb.as_bytes(), &[0u8; 32]);

        // On Linux with positive RLIMIT_MEMLOCK, verify OS-level VmLck tracks lock/unlock.
        #[cfg(target_os = "linux")]
        {
            fn vm_lck_kb() -> Option<u64> {
                let s = std::fs::read_to_string("/proc/self/status").ok()?;
                for line in s.lines() {
                    if let Some(rest) = line.strip_prefix("VmLck:") {
                        return rest.split_whitespace().next()?.parse().ok();
                    }
                }
                None
            }
            let key = KeySource::raw_key(raw);
            let cipher = PageCipher::create_new(&key).unwrap();
            if cipher.key_memory_locked() {
                if let Some(vmlck) = vm_lck_kb() {
                    assert!(vmlck > 0, "expected positive VmLck when mlock succeeded");
                }
            }
            drop(cipher);
        }
        raw.zeroize();
    }

    #[test]
    fn key_types_satisfy_zeroize_on_drop_and_mlock_drop_safety() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<KeyBytes>();
        assert_zeroize_on_drop::<KeySource>();
        assert_zeroize_on_drop::<PageCipher>();

        // Verify raw key and passphrase KeySource drop cleanly without leaking into Debug.
        let ks_raw = KeySource::raw_key([0x5Au8; 32]);
        let ks_pass = KeySource::passphrase_with_params(b"s3cr3t-pass", 1024, 1, 1).unwrap();
        assert!(format!("{ks_raw:?}").contains("REDACTED"));
        assert!(!format!("{ks_pass:?}").contains("s3cr3t-pass"));

        let c_raw = PageCipher::create_new(&ks_raw).unwrap();
        let c_pass = PageCipher::create_new(&ks_pass).unwrap();
        // Calling key_memory_locked() and is_dontdump_protected() never panics across platforms.
        let _ = c_raw.key_memory_locked();
        let _ = c_pass.key_memory_locked();
        let kb = KeyBytes::from_array([0x3Cu8; 32]);
        let _ = kb.is_mlocked();
        let _ = kb.is_dontdump_protected();
        drop(kb);
        drop(c_raw);
        drop(c_pass);
        drop(ks_raw);
        drop(ks_pass);
    }
}

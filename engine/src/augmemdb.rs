//! augmem.db — the ground-up native page format (I-20).
//!
//!
//! * append-only page file, fixed PAGE_LEN pages
//! * every page CRC32-guarded (own table-driven CRC, zero deps)
//! * writes are staged as DATA pages, then sealed by a COMMIT page; a torn
//!   or corrupt tail after the last valid COMMIT is TRUNCATED on open —
//!   crash safety by construction, not by fsync promises
//! * v0 materialized the whole key->value map at open by decoding every
//!   data page — the documented v0 bottleneck
//!
//! v1 adds, without breaking a single v0 byte:
//!
//! * PAGE DIRECTORY — every commit appends a DIRECTORY page chain whose
//!   entries are (seq, table, key, page-offset, nfrags). The superblock is
//!   rewritten in place to point at the current chain.
//! * LAZY OPEN — open() reads the superblock + directory chain only; it
//!   never decodes a data page. Point reads (get) seek straight to the
//!   target record's pages and decode exactly those.
//! * COMPACT — `compact(new_path)` rewrites only live (latest-version)
//!   records to a fresh v1 file, fsyncs it, and atomically renames it over
//!   the live path. Dead pages (overwritten records) are gone.
//!
//! On-disk layout, v1 (a v0 file is the same minus directory pages and with
//! a v0 superblock payload; open migrates it in place on first touch):
//!
//! ```text
//! [ SUPER ][ data/commit pages ][ DIR chain ]   <- repeated per commit;
//!                                                 older chains are dead
//! ```
//!
//! The superblock payload is `b"augmem.dbf v1" + dir_end u64 + next_seq u64
//! + commits u64`. `dir_end` = byte offset one past the current directory
//! chain (0 = no directory yet). Because the chain extent is known, a CRC
//! failure INSIDE it is refused (metadata corruption) while garbage AFTER
//! it is an unacked tail and is truncated — the same torn-tail contract v0
//! had, now applied to the directory region.
//!
//! Recovery matrix (single fsync at end of commit() is the ack point):
//! * crash before ack, superblock old -> old dir used, everything after
//!   the old chain truncated (the unacked commit vanishes)
//! * superblock itself corrupt -> open falls back to a v0-style full
//!   replay (which skips DIR pages), then re-upgrades the file
//! * data page bitflip (committed) -> open succeeds, that record's get()
//!   refuses (CRC) rather than returning garbage
//! * dir page bitflip -> open refuses (InvalidData)
//!
//! v1 caps: table+key must fit one directory entry (~4 KB together); seq
//! is u32 (compact resets it); single writer (an open truncates any tail
//! another handle may still be staging). The canon's keys are tiny.
//!
//! DELETES: `del()` appends a TOMBSTONE page (T_DEL) naming the (table,key), removes the directory
//! entry, and the next commit seals it. Tombstones exist because the v0-replay recovery path
//! (superblock lost/corrupt -> full replay) rebuilds the map from DATA pages alone — without a
//! durable deletion record a replay would RESURRECT every deleted key whose data pages still sit in
//! the file. In-order replay of DATA/DEL pages is last-op-wins, same as puts. compact() rewrites
//! only live records, so it also physically erases tombstones and dead pages together.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::crypto::{KeySource, PageCipher, MAGIC_AEAD, USABLE_ENC};

pub const PAGE_LEN: usize = 4096;
pub const MAGIC: [u8; 4] = *b"MST1";

/// Owner-only database file mode on Unix (`rw-------`).
#[cfg(unix)]
const OWNER_ONLY_FILE_MODE: u32 = 0o600;
/// Owner-only store/temp directory mode on Unix (`rwx------`).
#[cfg(unix)]
const OWNER_ONLY_DIR_MODE: u32 = 0o700;

/// Create a directory (and any missing parents) with owner-only `0o700`
/// permissions on Unix. Existing directories are left untouched.
pub(crate) fn create_dir_owner_only(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    let _ = OWNER_ONLY_DIR_MODE;
    crate::http_auth::ensure_dir_created_0700_no_symlink_ancestors(path)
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

pub(crate) fn refuse_symlink_ancestors(path: &Path) -> std::io::Result<()> {
    let mut cursor = PathBuf::new();
    for comp in path.components() {
        cursor.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cursor) {
            Ok(m) if m.file_type().is_symlink() && !is_macos_system_root_symlink(&cursor) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "augmemdb refuses symlink path component: {}",
                        cursor.display()
                    ),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Open a regular non-symlink file read-only without blocking on FIFOs/devices.
fn open_regular_nofollow_ro(path: &Path) -> std::io::Result<File> {
    refuse_symlink_ancestors(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("augmemdb refuses symlink file: {}", path.display()),
            );
        }
        e
    })?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("augmemdb refuses non-regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

/// Fsync a directory without following symlinks on Unix.
fn fsync_dir_nofollow(dir: &Path) -> std::io::Result<()> {
    refuse_symlink_ancestors(dir)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts.open(dir)?.sync_all()
}

/// Open (creating if absent) a database file read-write with owner-only
/// `0o600` mode at creation time on Unix so there is no window where a newly
/// created store or compaction temp file is group- or world-readable.
fn open_db_file_owner_only(path: &Path) -> std::io::Result<File> {
    refuse_symlink_ancestors(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        opts.mode(OWNER_ONLY_FILE_MODE);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("augmemdb refuses symlink file: {}", path.display()),
            );
        }
        e
    })?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("augmemdb refuses non-regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

/// Enforce `mode` directly on an already-open file descriptor (`fchmod`).
#[cfg(unix)]
fn set_fd_mode(file: &File, mode: u32) -> std::io::Result<()> {
    file.set_permissions(std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_fd_mode(_file: &File, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// Tighten an open file descriptor to strictly owner-only `0o600` on Unix.
pub(crate) fn enforce_owner_only_fd(file: &File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        set_fd_mode(file, OWNER_ONLY_FILE_MODE)
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Ok(())
    }
}

/// Compute the permission mode to preserve on a replacement database file
/// (compaction). Preserves restrictive owner bits from the source file while
/// never widening beyond owner-only `0o600` (strips all group, other, execute,
/// and special mode bits).
#[cfg(unix)]
fn preserved_owner_mode_of(file: &File) -> std::io::Result<u32> {
    let src_mode = file.metadata()?.permissions().mode();
    let clamped = src_mode & OWNER_ONLY_FILE_MODE;
    Ok(if clamped == 0 {
        OWNER_ONLY_FILE_MODE
    } else {
        clamped
    })
}

#[cfg(not(unix))]
fn preserved_owner_mode_of(_file: &File) -> std::io::Result<u32> {
    Ok(0)
}

pub(crate) const T_DATA: u8 = 1;
pub(crate) const T_COMMIT: u8 = 2;
pub(crate) const T_SUPER: u8 = 0;
/// v1 page type: a page-directory page. The v0-style full replay skips it.
pub(crate) const T_DIR: u8 = 3;
/// v1.1 page type: a TOMBSTONE naming a deleted (table,key). The v0-style
/// full replay (superblock self-heal path) replays it as a delete so
/// deleted keys cannot resurrect; last-op-wins, same as overwrites.
pub(crate) const T_DEL: u8 = 4;

/// Fixed bytes per v1 directory entry beyond table+key:
/// [table_len u16][key_len u16] + [page u32][nfrags u16][seq u32] = 14.
const DIR_ENTRY_OVERHEAD: usize = 14;
/// Fixed bytes per v2 encrypted directory entry beyond table+key:
/// v1 header/trailer (14) + [page_gen u64] = 22.
const DIR_ENTRY_OVERHEAD_V2: usize = 22;

fn crc32_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

/// Table-driven CRC32 (IEEE), no external crates.
pub fn crc32(buf: &[u8]) -> u32 {
    let t = crc32_table();
    let mut c: u32 = 0xFFFF_FFFF;
    for &b in buf {
        c = t[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

/// One logical record: (table, key) -> value, chunked across pages.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub table: String,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

impl Record {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.table.len() + self.key.len() + self.value.len() + 12);
        v.extend_from_slice(&(self.table.len() as u32).to_le_bytes());
        v.extend_from_slice(self.table.as_bytes());
        v.extend_from_slice(&(self.key.len() as u32).to_le_bytes());
        v.extend_from_slice(&self.key);
        v.extend_from_slice(&self.value);
        v
    }
    pub(crate) fn decode(buf: &[u8]) -> Option<Record> {
        if buf.len() < 8 {
            return None;
        }
        let tl = u32::from_le_bytes(buf[0..4].try_into().ok()?) as usize;
        let kl_off = 4usize.checked_add(tl)?;
        let kl_end = kl_off.checked_add(4)?;
        if buf.len() < kl_end {
            return None;
        }
        let table = String::from_utf8(buf[4..kl_off].to_vec()).ok()?;
        let kl = u32::from_le_bytes(buf[kl_off..kl_end].try_into().ok()?) as usize;
        let val_off = kl_end.checked_add(kl)?;
        if buf.len() < val_off {
            return None;
        }
        let key = buf[kl_end..val_off].to_vec();
        let value = buf[val_off..].to_vec();
        Some(Record { table, key, value })
    }
}

fn page_encode(ptype: u8, seq: u64, frag: u16, _frags: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; PAGE_LEN];
    p[0..4].copy_from_slice(&MAGIC);
    p[4] = ptype;
    p[5..7].copy_from_slice(&frag.to_le_bytes());
    p[7] = 0; // reserved
    p[8..16].copy_from_slice(&seq.to_le_bytes());
    let usable = PAGE_LEN - 32; // header 16 + crc 4 + len 2 + slack
    let n = payload.len().min(usable);
    p[16..18].copy_from_slice(&(n as u16).to_le_bytes());
    p[18..18 + n].copy_from_slice(&payload[..n]);
    let crc = crc32(&p[..PAGE_LEN - 4]);
    p[PAGE_LEN - 4..].copy_from_slice(&crc.to_le_bytes());
    p
}

pub(crate) fn page_decode(p: &[u8]) -> Option<(u8, u64, u16, u16, Vec<u8>)> {
    if p.len() != PAGE_LEN || p[0..4] != MAGIC {
        return None;
    }
    let crc_stored = u32::from_le_bytes(p[PAGE_LEN - 4..].try_into().ok()?);
    if crc32(&p[..PAGE_LEN - 4]) != crc_stored {
        return None; // CORRUPT — caller treats as end of valid log
    }
    let ptype = p[4];
    let frag = u16::from_le_bytes([p[5], p[6]]);
    let seq = u64::from_le_bytes(p[8..16].try_into().ok()?);
    let n = u16::from_le_bytes(p[16..18].try_into().ok()?) as usize;
    if 18 + n > PAGE_LEN - 4 {
        return None;
    }
    Some((ptype, seq, frag, 0, p[18..18 + n].to_vec()))
}

/// One page-directory entry: where a LIVE record's data pages start.
/// On disk (little-endian, variable length):
///   [table_len u16][key_len u16][table][key][page u32][nfrags u16][seq u32]
/// The key is stored IN the entry (not just a hash) so open() can build the
/// exact (table,key) map without decoding a single data page. The hash-only
/// variant is the documented v2 step for gigabyte-scale directories.
#[derive(Debug, Clone, Copy, PartialEq)]
struct DirEnt {
    /// page index (not byte offset) of the record's first data page
    page: u32,
    nfrags: u16,
    /// staging seq of the write that produced this version; entries are
    /// appended in seq order so replaying the chain is last-write-wins
    seq: u32,
    /// v0.2.0: exact commit generation bound into the data page's AEAD AAD
    /// (0 for unencrypted v0/v1 stores).
    page_gen: u64,
}

impl DirEnt {
    #[allow(dead_code)]
    fn entry_bytes(table: &[u8], key: &[u8], e: &DirEnt) -> Vec<u8> {
        Self::entry_bytes_with_mode(table, key, e, false)
    }

    fn entry_bytes_with_mode(table: &[u8], key: &[u8], e: &DirEnt, encrypted: bool) -> Vec<u8> {
        let overhead = if encrypted {
            DIR_ENTRY_OVERHEAD_V2
        } else {
            DIR_ENTRY_OVERHEAD
        };
        let mut b = Vec::with_capacity(overhead + table.len() + key.len());
        b.extend_from_slice(&(table.len() as u16).to_le_bytes());
        b.extend_from_slice(&(key.len() as u16).to_le_bytes());
        b.extend_from_slice(table);
        b.extend_from_slice(key);
        b.extend_from_slice(&e.page.to_le_bytes());
        b.extend_from_slice(&e.nfrags.to_le_bytes());
        b.extend_from_slice(&e.seq.to_le_bytes());
        if encrypted {
            b.extend_from_slice(&e.page_gen.to_le_bytes());
        }
        b
    }
}

/// Decode one entry at `cur` inside a DIR payload; returns (table, key, entry, bytes_consumed).
fn entry_at_with_mode(
    payload: &[u8],
    cur: usize,
    encrypted: bool,
) -> Option<(String, Vec<u8>, DirEnt, usize)> {
    let head_end = cur.checked_add(4)?;
    if head_end > payload.len() {
        return None;
    }
    let tl = u16::from_le_bytes(payload[cur..cur + 2].try_into().ok()?) as usize;
    let kl = u16::from_le_bytes(payload[cur + 2..head_end].try_into().ok()?) as usize;
    let t_end = head_end.checked_add(tl)?;
    let body = t_end.checked_add(kl)?;
    let trailer = if encrypted { 18 } else { 10 };
    let entry_end = body.checked_add(trailer)?;
    if entry_end > payload.len() {
        return None; // torn entry (cannot happen in a CRC/AEAD-valid page we wrote)
    }
    let table = String::from_utf8(payload[head_end..t_end].to_vec()).ok()?;
    let key = payload[t_end..body].to_vec();
    let page = u32::from_le_bytes(payload[body..body + 4].try_into().ok()?);
    let nfrags = u16::from_le_bytes(payload[body + 4..body + 6].try_into().ok()?);
    let seq = u32::from_le_bytes(payload[body + 6..body + 10].try_into().ok()?);
    let page_gen = if encrypted {
        u64::from_le_bytes(payload[body + 10..body + 18].try_into().ok()?)
    } else {
        0
    };
    let consumed = entry_end - cur;
    Some((
        table,
        key,
        DirEnt {
            page,
            nfrags,
            seq,
            page_gen,
        },
        consumed,
    ))
}

/// The v1 database: one append-only page file + a lazy page directory.
///
/// INVARIANT: `dir` holds one entry per LIVE (table,key) — the entry from
/// the record's LATEST write (staged or committed; compact snapshots it).
/// Overwrites replace the map entry in memory; the old record's pages stay
/// on disk as dead weight until compact().
struct FlockGuard(File);

impl Drop for FlockGuard {
    fn drop(&mut self) {
        // Explicitly release the open-file-description flock before closing
        // the fd so any sibling thread's forked child waiting to execve()
        // cannot hold the exclusive lock past drop().
        let _ = self.0.unlock();
    }
}

pub struct AugmemDb {
    path: PathBuf,
    file: File,
    lock_guard: Option<FlockGuard>,
    /// live (table,key) -> where its pages are
    dir: HashMap<(String, Vec<u8>), DirEnt>,
    next_seq: u64,
    /// byte offset one past the end of the valid region (the current
    /// directory chain); anything after it is an unacked tail
    commit_end: u64,
    /// byte offset where the current directory chain starts (0 = none)
    dir_start: u64,
    commits: u64,
    /// cached file length (avoids an fstat per put)
    tail: u64,
    /// DELTA DIRECTORY: byte offset one past the BASE (full) chain.
    /// Equal to `commit_end` on a v1 file.
    base_end: u64,
    /// delta-write: every (table,key) whose directory entry changed since the
    /// base chain was written. `None` = deleted since base. A full `commit()`
    /// clears it; `commit_delta()` persists it as a cumulative delta chain.
    delta: HashMap<(String, Vec<u8>), Option<DirEnt>>,
    /// L15: write-path health (poison flag; test-only fault plan). Never persisted.
    health: Health,
    /// S13 v1.2: cached superblock archive flag Some((archive_present, archived_rows)); None = "no
    /// archive stated".
    archive_state: Option<(u64, u64)>,
    /// v0.2.0: active per-page AEAD cipher for encrypted `augmem.dbf v2` stores.
    /// `None` = unencrypted v0/v1/delta-v2 format (byte-identical to v0.1.0).
    cipher: Option<Arc<PageCipher>>,
    /// v0.2.0: monotonic superblock/commit generation (0 when unencrypted, >= 1 when encrypted).
    generation: u64,
    /// v0.2.0: exact generation of the committed base directory chain (bound in T_DIR AAD).
    base_gen: u64,
    /// v0.2.0: exact generation of the committed delta directory chain (0 when no delta).
    delta_gen: u64,
}

/// L15: handle health, see `AugmemDb::health`. `poisoned` is set when an fsync or
/// the in-place superblock write fails: the kernel may have dropped the dirty pages,
/// so a retried fsync can "succeed" without the data being durable. A poisoned
/// handle refuses all further staging and commits until the process reopens.
#[derive(Debug, Default)]
struct Health {
    poisoned: bool,
    /// DB2 (cfg(test) only): scripted I/O faults, see `FaultPlan`.
    #[cfg(test)]
    plan: FaultPlan,
}

/// DB2: the I/O steps of the write path that tests can fail or observe. The enum is
/// always compiled (a tiny Copy type); only `cfg(test)` builds act on it.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FaultOp {
    PutWrite,
    Tombstone,
    CommitPageWrite,
    ChainWrite,
    SetLen,
    BarrierSync,
    SbWrite,
    SbSync,
}

/// DB2 (cfg(test) only): a scripted fault plan for one handle.
#[cfg(test)]
#[derive(Debug, Default)]
struct FaultPlan {
    /// Fail the n-th (1-based, counted from the moment this is set) occurrence of the
    /// op; the fault fires once and clears itself.
    fail: Option<(FaultOp, u32)>,
    /// For writes: persist the first half of the buffer, then fail (a torn page).
    partial: bool,
    /// Every op in issue order.
    log: Vec<FaultOp>,
}

#[derive(Debug)]
pub struct DbStats {
    pub records: usize,
    pub pages: usize,
    pub commits: usize,
    pub bytes: u64,
}

impl AugmemDb {
    /// Read-only operational preflight. Damaged/foreign superblocks must go
    /// through deliberate offline recovery, not silent replay into an empty DB.
    /// The low-level open/recovery algorithm and valid v0/v1 bytes are unchanged.
    /// v0.2.0: also accepts valid encrypted `augmem.dbf v2` (`MST2`) superblocks.
    pub fn check_operational_header(path: &Path) -> std::io::Result<()> {
        let mut file = open_regular_nofollow_ro(path)?;
        let mut page = vec![0; PAGE_LEN];
        if let Err(e) = file.read_exact(&mut page) {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                // A sibling writer creating a brand-new store holds an exclusive
                // flock while writing the initial superblock page. Surface
                // WouldBlock so concurrent openers retry instead of mistaking
                // an in-progress creation for a corrupt file.
                if let Err(std::fs::TryLockError::WouldBlock) = file.try_lock_shared() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "operation would block",
                    ));
                }
            }
            return Err(e);
        }
        if page[0..4] == MAGIC_AEAD {
            return PageCipher::check_superblock_header(&page);
        }
        match page_decode(&page) {
            Some((T_SUPER, _, _, _, payload))
                if payload.starts_with(b"augmem.dbf v0")
                    || payload.starts_with(b"augmem.dbf v1")
                    || payload.starts_with(SUPER_V2_MAGIC) =>
            {
                Ok(())
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "malformed native superblock; offline recovery required",
            )),
        }
    }

    /// Open (creating if absent) WITHOUT decoding data pages.
    ///
    /// * v1 file with a directory: read superblock + directory chain. That
    ///   is the whole open cost — no data page is ever touched.
    /// * v0 file (or a corrupt/foreign superblock): one-time v0-style full
    ///   replay (the migration), then the file is rewritten as v1 with a
    ///   directory, so the NEXT open is lazy.
    /// * torn/corrupt tail after the directory is truncated, as v0.
    pub fn open(path: &Path) -> std::io::Result<AugmemDb> {
        Self::open_with_key(path, None)
    }

    /// v0.2.0: Open (creating if absent) with optional per-page AEAD key material.
    /// - `key == None`: backwards-compatible v0/v1/delta-v2 unencrypted open; refuses encrypted stores.
    /// - `key == Some(k)`: creates a new encrypted `augmem.dbf v2` store if empty, or opens an
    ///   existing encrypted store; refuses silent downgrade on unencrypted v1 stores.
    pub fn open_with_key(path: &Path, key: Option<&KeySource>) -> std::io::Result<AugmemDb> {
        let file = open_db_file_owner_only(path)?;
        // Recovery may truncate an uncommitted tail. Exclude every other
        // cooperating writer before inspecting or changing the file.
        file.try_lock().map_err(std::io::Error::from)?;
        let lock_guard = FlockGuard(file.try_clone()?);
        if file.metadata()?.len() == 0 {
            // Also tighten an empty placeholder file if it pre-existed with wider perms.
            enforce_owner_only_fd(&file)?;
        }
        let mut db = Self::open_locked_with_key(path, file, key)?;
        db.lock_guard = Some(lock_guard);
        Ok(db)
    }

    fn open_locked(path: &Path, file: File) -> std::io::Result<AugmemDb> {
        Self::open_locked_with_key(path, file, None)
    }

    fn open_locked_with_key(
        path: &Path,
        mut file: File,
        key: Option<&KeySource>,
    ) -> std::io::Result<AugmemDb> {
        if file.metadata()?.len() == 0 {
            if let Some(k) = key {
                let cipher = Arc::new(PageCipher::create_new(k)?);
                let sb_payload = encode_aead_super(&SuperBlock::EMPTY, 0, 0);
                let sb = cipher.seal_superblock(1, &sb_payload)?;
                file.write_all(&sb)?;
                file.sync_all()?;
                Self::sync_parent_dir(path)?;
                return Ok(AugmemDb {
                    path: path.to_path_buf(),
                    file,
                    lock_guard: None,
                    dir: HashMap::new(),
                    next_seq: 1,
                    commit_end: PAGE_LEN as u64,
                    dir_start: 0,
                    commits: 0,
                    tail: PAGE_LEN as u64,
                    base_end: PAGE_LEN as u64,
                    delta: HashMap::new(),
                    health: Health::default(),
                    archive_state: None,
                    cipher: Some(cipher),
                    generation: 1,
                    base_gen: 0,
                    delta_gen: 0,
                });
            }
            // fresh file: self-identifying superblock from byte zero
            let sb = super_page(0, 0, 1, 0);
            file.write_all(&sb)?;
            file.sync_all()?;
            // L15: creating the file added a directory entry that the file's own
            // fsync does not cover. Make it durable before the store reports open,
            // or a power loss can drop the file (and every later commit with it).
            Self::sync_parent_dir(path)?;
            return Ok(AugmemDb {
                path: path.to_path_buf(),
                file,
                lock_guard: None,
                dir: HashMap::new(),
                next_seq: 1,
                commit_end: PAGE_LEN as u64,
                dir_start: 0,
                commits: 0,
                tail: PAGE_LEN as u64,
                base_end: PAGE_LEN as u64,
                delta: HashMap::new(),
                health: Health::default(),
                archive_state: None,
                cipher: None,
                generation: 0,
                base_gen: 0,
                delta_gen: 0,
            });
        }

        // FADVISE-WARM: default-off, best-effort page-cache warm at open. Pure advice — no pinning,
        // no semantics change; errs are ignored by design. Pulls data pages for the read paths boot
        // will pay (scan_max_id / iterate / point gets) after a cold start.
        #[cfg(target_os = "linux")]
        if std::env::var("SUBSTRATE_FADVISE_WARM").ok().as_deref() == Some("1") {
            use std::os::unix::io::AsRawFd;
            // SAFETY: posix_fadvise is async-signal-safe, takes only the raw fd
            // by value, and touches no Rust memory. Whole-file advice: off=0,
            // len=0 means "to EOF".
            unsafe {
                libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_WILLNEED);
            }
        }

        // v1 fast path: superblock says where the directory lives.
        // delta-write: a v2 superblock adds a delta-chain extent on top of the
        // base chain; both are validated by open_v1.
        let mut buf = vec![0u8; PAGE_LEN];
        file.seek(SeekFrom::Start(0))?;
        let read_sb = file.read_exact(&mut buf).is_ok();
        if read_sb && buf[0..4] == MAGIC_AEAD {
            let Some(k) = key else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "augmemdb: encrypted store requires a key (--key-file / AUGMEM_KEY_FILE or --passphrase-file / AUGMEM_PASSPHRASE_FILE)",
                ));
            };
            let (cipher, generation, payload) = PageCipher::open_superblock(&buf, k)?;
            return Self::open_encrypted_after_sb(
                file,
                path,
                Arc::new(cipher),
                generation,
                &payload,
                true,
            );
        }
        if key.is_some() {
            // Fail closed when a key is supplied: never silently downgrade to plaintext or v0 replay.
            if read_sb && page_decode(&buf).is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "augmemdb: store is unencrypted (v1); omit key flags to open as plaintext or run 'augmem encrypt-store' to encrypt it",
                ));
            }
            return Err(corrupt(
                "encrypted superblock missing, truncated, or tampered (refusing plaintext fallback)",
            ));
        }

        if read_sb {
            if let Some((T_SUPER, _, _, _, payload)) = page_decode(&buf) {
                if let Some(sb) = parse_super(&payload) {
                    if sb.base_end > 0 {
                        let mut db = Self::open_v1_with_cipher(file, path, &sb, None, 0, 0, 0)?;
                        db.truncate_unacked_tail()?;
                        return Ok(db);
                    }
                }
            }
        }

        // v0 file / stale or corrupt superblock / no commits yet: full
        // replay, then upgrade in place.
        Self::open_replay_and_upgrade(file, path)
    }

    fn open_locked_with_cipher(
        path: &Path,
        mut file: File,
        cipher: Option<Arc<PageCipher>>,
    ) -> std::io::Result<AugmemDb> {
        let Some(c) = cipher else {
            return Self::open_locked(path, file);
        };
        let mut buf = vec![0u8; PAGE_LEN];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut buf)
            .map_err(|_| corrupt("encrypted store shorter than superblock"))?;
        let (generation, payload) = c.decrypt_superblock_with_self(&buf)?;
        Self::open_encrypted_after_sb(file, path, c, generation, &payload, true)
    }

    fn open_encrypted_after_sb(
        mut file: File,
        path: &Path,
        cipher: Arc<PageCipher>,
        generation: u64,
        payload: &[u8],
        truncate_tail: bool,
    ) -> std::io::Result<AugmemDb> {
        let Some((sb, base_gen, delta_gen)) = parse_aead_super(payload) else {
            return Err(corrupt("malformed encrypted superblock payload"));
        };
        let len = file.metadata()?.len();
        if sb.base_end == 0 {
            if truncate_tail && len > PAGE_LEN as u64 {
                file.set_len(PAGE_LEN as u64)?;
                file.sync_all()?;
            }
            return Ok(AugmemDb {
                path: path.to_path_buf(),
                file,
                lock_guard: None,
                dir: HashMap::new(),
                next_seq: sb.next_seq.max(1),
                commit_end: PAGE_LEN as u64,
                dir_start: 0,
                commits: sb.commits,
                tail: PAGE_LEN as u64,
                base_end: PAGE_LEN as u64,
                delta: HashMap::new(),
                health: Health::default(),
                archive_state: sb.archive,
                cipher: Some(cipher),
                generation,
                base_gen: 0,
                delta_gen: 0,
            });
        }
        if sb.end() > len {
            return Err(corrupt("encrypted directory extent runs past end of file"));
        }
        let mut db = Self::open_v1_with_cipher(
            file,
            path,
            &sb,
            Some(cipher),
            generation,
            base_gen,
            delta_gen,
        )?;
        if truncate_tail {
            db.truncate_unacked_tail()?;
        }
        Ok(db)
    }

    /// TWINCENSUS: STRICTLY READ-ONLY open. The file is opened without write
    /// or create; nothing is truncated, upgraded, repaired or synced. Anything
    /// `open` would have to WRITE to make usable (v0 file needing the replay +
    /// in-place v1 upgrade, corrupt/foreign superblock, no directory yet but
    /// data pages present) is refused instead, so a census can never alter the
    /// store copy it is measuring. An unacked tail past the directory is
    /// ignored in memory (never truncated on disk).
    pub fn open_readonly(path: &Path) -> std::io::Result<AugmemDb> {
        Self::open_readonly_inner(path, None, None)
    }

    /// v0.2.0: strictly read-only open with optional key material.
    pub fn open_readonly_with_key(
        path: &Path,
        key: Option<&KeySource>,
    ) -> std::io::Result<AugmemDb> {
        Self::open_readonly_inner(path, key, None)
    }

    /// v0.2.0: strictly read-only open reusing an already-unlocked in-process `PageCipher`.
    pub fn open_readonly_with_cipher(
        path: &Path,
        cipher: Option<Arc<PageCipher>>,
    ) -> std::io::Result<AugmemDb> {
        Self::open_readonly_inner(path, None, cipher)
    }

    fn open_readonly_inner(
        path: &Path,
        key: Option<&KeySource>,
        cipher: Option<Arc<PageCipher>>,
    ) -> std::io::Result<AugmemDb> {
        let mut file = open_regular_nofollow_ro(path)?;
        let len = file.metadata()?.len();
        let mut buf = vec![0u8; PAGE_LEN];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut buf)
            .map_err(|_| corrupt("readonly: file shorter than a superblock"))?;
        if buf[0..4] == MAGIC_AEAD {
            if let Some(c) = cipher {
                let (generation, payload) = c.decrypt_superblock_with_self(&buf)?;
                return Self::open_encrypted_after_sb(file, path, c, generation, &payload, false);
            }
            if let Some(k) = key {
                let (c, generation, payload) = PageCipher::open_superblock(&buf, k)?;
                return Self::open_encrypted_after_sb(
                    file,
                    path,
                    Arc::new(c),
                    generation,
                    &payload,
                    false,
                );
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "augmemdb: readonly open of encrypted store requires a key",
            ));
        }
        if key.is_some() || cipher.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "augmemdb: readonly store is unencrypted (v1) or has tampered magic; key mismatch",
            ));
        }
        let Some((T_SUPER, _, _, _, payload)) = page_decode(&buf) else {
            return Err(corrupt(
                "readonly: malformed superblock; offline recovery required",
            ));
        };
        let sb = parse_super(&payload).unwrap_or(SuperBlock::EMPTY);
        if sb.base_end == 0 {
            if len > PAGE_LEN as u64 {
                return Err(corrupt(
                    "readonly: store has data pages but no committed directory (v0 or torn); \
                     opening it would require a writing upgrade/replay; refusing",
                ));
            }
            return Ok(AugmemDb {
                path: path.to_path_buf(),
                file,
                lock_guard: None,
                dir: HashMap::new(),
                next_seq: 1,
                commit_end: PAGE_LEN as u64,
                dir_start: 0,
                commits: 0,
                tail: PAGE_LEN as u64,
                base_end: PAGE_LEN as u64,
                delta: HashMap::new(),
                health: Health::default(),
                archive_state: None,
                cipher: None,
                generation: 0,
                base_gen: 0,
                delta_gen: 0,
            });
        }
        if sb.end() > len {
            return Err(corrupt("readonly: directory extent runs past end of file"));
        }
        Self::open_v1_with_cipher(file, path, &sb, None, 0, 0, 0)
    }

    /// v1 lazy path: superblock (already read) + directory chain only.
    /// delta-write: plus the delta chain when the superblock is v2 — base
    /// entries first, then delta entries applied on top (a delta entry with
    /// page 0 is a DELETE: page 0 is the superblock, never a record page).
    fn open_v1_with_cipher(
        mut file: File,
        path: &Path,
        sb: &SuperBlock,
        cipher: Option<Arc<PageCipher>>,
        generation: u64,
        base_gen: u64,
        delta_gen: u64,
    ) -> std::io::Result<AugmemDb> {
        let (dir_start, dir_end, next_seq, commits) =
            (sb.base_start, sb.base_end, sb.next_seq, sb.commits);
        if dir_end <= dir_start
            || dir_end % PAGE_LEN as u64 != 0
            || dir_start % PAGE_LEN as u64 != 0
        {
            return Err(corrupt("superblock directory extent is not page aligned"));
        }
        let mut dir: HashMap<(String, Vec<u8>), DirEnt> = HashMap::new();
        read_dir_chain_with_cipher(
            &mut file,
            dir_start,
            dir_end,
            cipher.as_deref(),
            if cipher.is_some() {
                Some(base_gen)
            } else {
                None
            },
            &mut |t, k, e| {
                dir.insert((t, k), e);
            },
        )?;
        let mut delta: HashMap<(String, Vec<u8>), Option<DirEnt>> = HashMap::new();
        if let Some((ds, de)) = sb.delta {
            if de <= ds || ds < dir_end || de % PAGE_LEN as u64 != 0 || ds % PAGE_LEN as u64 != 0 {
                return Err(corrupt(
                    "superblock delta extent is not page aligned or precedes the base",
                ));
            }
            read_dir_chain_with_cipher(
                &mut file,
                ds,
                de,
                cipher.as_deref(),
                if cipher.is_some() {
                    Some(delta_gen)
                } else {
                    None
                },
                &mut |t, k, e| {
                    if e.page == 0 {
                        dir.remove(&(t.clone(), k.clone()));
                        delta.insert((t, k), None);
                    } else {
                        dir.insert((t.clone(), k.clone()), e);
                        delta.insert((t, k), Some(e));
                    }
                },
            )?;
        }
        let end = sb.end();
        Ok(AugmemDb {
            path: path.to_path_buf(),
            file,
            lock_guard: None,
            dir,
            next_seq,
            commit_end: end,
            dir_start,
            commits,
            tail: end,
            base_end: dir_end,
            delta,
            health: Health::default(),
            archive_state: sb.archive,
            cipher,
            generation,
            base_gen,
            delta_gen,
        })
    }

    /// v0 path: full decode replay (what v0's open did), then rewrite the
    /// file as v1 by appending a directory chain and updating the
    /// superblock. Also the self-healing path when the superblock is lost.
    fn open_replay_and_upgrade(mut file: File, path: &Path) -> std::io::Result<AugmemDb> {
        let mut dir: HashMap<(String, Vec<u8>), DirEnt> = HashMap::new();
        let mut next_seq: u64 = 1;
        let mut commit_end: u64 = PAGE_LEN as u64; // page 0 is the superblock
        let mut commits: u64 = 0;

        let mut buf = vec![0u8; PAGE_LEN];
        // seq -> (frag payloads, first page index, max frag idx)
        let mut frag_acc: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
        let mut frag_total: HashMap<u64, u16> = HashMap::new();
        let mut staged: HashMap<u64, u32> = HashMap::new();
        // v1.1 tombstones: seq -> (table, key) staged for deletion
        let mut staged_dels: HashMap<u64, (String, Vec<u8>)> = HashMap::new();
        let mut offset: u64 = PAGE_LEN as u64; // page 0 is the superblock — skip it
        file.seek(SeekFrom::Start(offset))?;
        loop {
            match file.read_exact(&mut buf) {
                Ok(()) => {}
                Err(_) => break, // short tail: torn page, stop
            }
            let Some((ptype, seq, frag, _, payload)) = page_decode(&buf) else {
                break; // corrupt or foreign page: stop replay here
            };
            let page_idx = (offset / PAGE_LEN as u64) as u32;
            offset += PAGE_LEN as u64;
            match ptype {
                T_DATA => {
                    frag_acc.entry(seq).or_default().push(payload);
                    let e = frag_total.entry(seq).or_insert(frag.max(1));
                    *e = (*e).max(frag.max(1));
                    staged.entry(seq).or_insert(page_idx);
                    next_seq = next_seq.max(seq + 1);
                }
                T_DEL => {
                    // tombstone payload IS a record header; decode the names
                    if let Some(rec) = Record::decode(&payload) {
                        staged_dels.insert(seq, (rec.table, rec.key));
                        next_seq = next_seq.max(seq + 1);
                    }
                }
                T_COMMIT => {
                    let cutoff = seq;
                    // L15: HashMap key order is random. Apply staged puts and
                    // deletes strictly in seq order, interleaved, so the last
                    // op on a key wins exactly as it did when it was staged.
                    let mut seqs: Vec<u64> = frag_acc.keys().copied().collect();
                    seqs.sort_unstable();
                    let mut del_seqs: Vec<u64> = staged_dels
                        .keys()
                        .copied()
                        .filter(|d| *d < cutoff)
                        .collect();
                    del_seqs.sort_unstable();
                    let mut next_del = 0usize;
                    for s in seqs {
                        if s < cutoff {
                            while next_del < del_seqs.len() && del_seqs[next_del] < s {
                                if let Some((t, k)) = staged_dels.remove(&del_seqs[next_del]) {
                                    dir.remove(&(t, k));
                                }
                                next_del += 1;
                            }
                            let mut blob = Vec::new();
                            if let Some(frags) = frag_acc.get(&s) {
                                for f in frags {
                                    blob.extend_from_slice(f);
                                }
                            }
                            if let Some(rec) = Record::decode(&blob) {
                                // DB2/D3: v1 writers store frag = 0 in every data page, so
                                // frag_total is always 1 for them. The number of data pages
                                // collected for this seq IS the fragment count (v0: 1..n, same).
                                let page_count = frag_acc.get(&s).map_or(1, |f| f.len()).max(1);
                                let nfrags = u16::try_from(page_count).unwrap_or(u16::MAX);
                                dir.insert(
                                    (rec.table, rec.key),
                                    DirEnt {
                                        page: staged[&s],
                                        nfrags,
                                        seq: u32::try_from(s).unwrap_or(u32::MAX),
                                        page_gen: 0,
                                    },
                                );
                            }
                            frag_acc.remove(&s);
                            frag_total.remove(&s);
                            staged.remove(&s);
                        }
                    }
                    while next_del < del_seqs.len() {
                        if let Some((t, k)) = staged_dels.remove(&del_seqs[next_del]) {
                            dir.remove(&(t, k));
                        }
                        next_del += 1;
                    }
                    commit_end = offset;
                    commits += 1;
                }
                _ => {} // superblock / v1 DIR pages: skip
            }
        }
        // TRUNCATE the unacked tail (torn pages or uncommitted records).
        // Note: v1 DIR chains sit after the last COMMIT page, so this also
        // strips any stale chains before we append a fresh one below.
        let len = file.metadata()?.len();
        if len > commit_end {
            file.set_len(commit_end)?;
            file.sync_all()?;
        }

        // v0 -> v1 upgrade: append a directory chain, repoint the superblock.
        let dir_start = Self::append_dir_chain(&mut file, &dir, commit_end)?;
        let tail = file.metadata()?.len();
        // L15: barrier, the chain must be durable before the superblock names it.
        file.sync_data()?;
        let sb = super_page(dir_start, tail, next_seq, commits);
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&sb)?;
        file.sync_all()?;

        Ok(AugmemDb {
            path: path.to_path_buf(),
            file,
            lock_guard: None,
            dir,
            next_seq,
            commit_end,
            dir_start,
            commits,
            tail,
            base_end: tail,
            delta: HashMap::new(),
            health: Health::default(),
            archive_state: None,
            cipher: None,
            generation: 0,
            base_gen: 0,
            delta_gen: 0,
        })
    }

    /// v0.2.0: true when this handle uses per-page AEAD (`augmem.dbf v2`).
    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    /// v0.2.0: clone the in-process AEAD cipher handle for readonly snapshots
    /// without re-reading key files or re-running Argon2id.
    pub fn cipher_handle(&self) -> Option<Arc<PageCipher>> {
        self.cipher.clone()
    }

    /// v0.2.0: usable payload bytes per page (4028 encrypted, 4064 unencrypted).
    fn usable_payload(&self) -> usize {
        if self.cipher.is_some() {
            USABLE_ENC
        } else {
            PAGE_LEN - 32
        }
    }

    fn encode_page_at(
        cipher: Option<&PageCipher>,
        page_id: u64,
        page_gen: u64,
        ptype: u8,
        seq: u64,
        frag: u16,
        frags: u16,
        payload: &[u8],
    ) -> std::io::Result<Vec<u8>> {
        if let Some(c) = cipher {
            Ok(c.seal_page(page_id, page_gen, ptype, seq, frag, payload)?
                .to_vec())
        } else {
            Ok(page_encode(ptype, seq, frag, frags, payload))
        }
    }

    /// Anything after the current directory chain was never acked: truncate.
    fn truncate_unacked_tail(&mut self) -> std::io::Result<()> {
        let len = self.file.metadata()?.len();
        if len > self.commit_end {
            self.file.set_len(self.commit_end)?;
            self.file.sync_all()?;
        }
        self.tail = self.commit_end;
        Ok(())
    }

    /// Decode exactly one record from its pages: seek to the first page,
    /// read `nfrags` pages, reassemble, decode. This is the exact-record
    /// decode that makes point reads cheap.
    fn decode_ent(&self, e: &DirEnt) -> std::io::Result<Record> {
        let mut f = &self.file;
        let mut buf = vec![0u8; PAGE_LEN];
        let mut blob: Vec<u8> = Vec::new();
        let usable = self.usable_payload();
        for i in 0..e.nfrags.max(1) as u64 {
            let page_id = (e.page as u64)
                .checked_add(i)
                .ok_or_else(|| corrupt("record page id overflow"))?;
            let off = page_id
                .checked_mul(PAGE_LEN as u64)
                .ok_or_else(|| corrupt("record page offset overflow"))?;
            f.seek(SeekFrom::Start(off))?;
            f.read_exact(&mut buf)
                .map_err(|_| corrupt("record page is short"))?;
            let (ptype, seq, payload) = if let Some(ref c) = self.cipher {
                if e.page_gen == 0 || e.page_gen > self.generation.saturating_add(1) {
                    return Err(corrupt("record page generation out of bounds"));
                }
                let (pt, s, _frag, _page_gen, pl) = c.open_page(page_id, Some(e.page_gen), &buf)?;
                (pt, s, pl)
            } else {
                let (pt, s, _, _, pl) =
                    page_decode(&buf).ok_or_else(|| corrupt("record page failed CRC"))?;
                (pt, s, pl)
            };
            if ptype != T_DATA || seq as u32 != e.seq {
                return Err(corrupt("directory entry does not match its page"));
            }
            blob.extend_from_slice(&payload);
            if payload.len() < usable {
                break; // short page = final fragment
            }
        }
        Record::decode(&blob).ok_or_else(|| corrupt("record reassembly failed"))
    }

    /// Append `dir` as a chain of T_DIR pages starting at byte `at`.
    /// Entries are written in seq order so chain replay is last-write-wins.
    /// Returns the byte offset where the chain starts (0 = empty dir; when
    /// `dir` is empty nothing is written).
    fn append_dir_chain(
        file: &mut File,
        dir: &HashMap<(String, Vec<u8>), DirEnt>,
        at: u64,
    ) -> std::io::Result<u64> {
        Self::append_dir_chain_with_cipher(file, dir, at, None, 0)
    }

    fn append_dir_chain_with_cipher(
        file: &mut File,
        dir: &HashMap<(String, Vec<u8>), DirEnt>,
        at: u64,
        cipher: Option<&PageCipher>,
        page_gen: u64,
    ) -> std::io::Result<u64> {
        if dir.is_empty() {
            return Ok(0);
        }
        let mut ents: Vec<(&(String, Vec<u8>), &DirEnt)> = dir.iter().collect();
        ents.sort_by_key(|(_, e)| e.seq);
        let usable = if cipher.is_some() {
            USABLE_ENC
        } else {
            PAGE_LEN - 32
        };
        let dir_start = at;
        let mut cur_page_id = at / PAGE_LEN as u64;
        file.seek(SeekFrom::Start(at))?;
        let mut payload: Vec<u8> = Vec::with_capacity(usable);
        for ((t, k), e) in ents {
            let eb = DirEnt::entry_bytes_with_mode(t.as_bytes(), k, e, cipher.is_some());
            if payload.len() + eb.len() > usable {
                let p =
                    Self::encode_page_at(cipher, cur_page_id, page_gen, T_DIR, 0, 0, 0, &payload)?;
                file.write_all(&p)?;
                cur_page_id += 1;
                payload.clear();
            }
            payload.extend_from_slice(&eb);
        }
        if !payload.is_empty() {
            let p = Self::encode_page_at(cipher, cur_page_id, page_gen, T_DIR, 0, 0, 0, &payload)?;
            file.write_all(&p)?;
        }
        Ok(dir_start)
    }

    /// Point read: seek to exactly this record's pages. Never touches the
    /// rest of the file. (v0 decoded every page in the file at open.)
    pub fn get(&self, table: &str, key: &[u8]) -> Option<Vec<u8>> {
        let e = *self.dir.get(&(table.to_string(), key.to_vec()))?;
        self.decode_matching(table, key, &e).ok().map(|r| r.value)
    }

    /// L15 STRICT point read. `get()` folds every decode failure (CRC, torn
    /// page, directory/page mismatch) into `None`; a caller doing a receipt or
    /// dedupe lookup reads that as "absent" and writes a duplicate. Here
    /// `Ok(None)` means genuinely absent and `Err` means present but unreadable.
    pub fn try_get(&self, table: &str, key: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
        let Some(e) = self.dir.get(&(table.to_string(), key.to_vec())).copied() else {
            return Ok(None);
        };
        self.decode_matching(table, key, &e).map(|r| Some(r.value))
    }

    fn decode_matching(&self, table: &str, key: &[u8], e: &DirEnt) -> std::io::Result<Record> {
        let r = self.decode_ent(e)?;
        if r.table != table || r.key != key {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "augmemdb: directory entry does not match its page",
            ));
        }
        Ok(r)
    }

    /// Live-record count without decoding anything.
    pub fn len(&self) -> usize {
        self.dir.len()
    }

    pub fn is_empty(&self) -> bool {
        self.dir.is_empty()
    }

    pub fn put(&mut self, table: &str, key: &[u8], value: &[u8]) -> std::io::Result<()> {
        self.ensure_healthy()?;
        let usable = self.usable_payload();
        let dir_overhead = if self.cipher.is_some() {
            DIR_ENTRY_OVERHEAD_V2
        } else {
            DIR_ENTRY_OVERHEAD
        };
        if table
            .len()
            .saturating_add(key.len())
            .saturating_add(dir_overhead)
            > usable
        {
            return Err(corrupt("v1: table+key too large for a directory entry"));
        }
        if self.next_seq > u32::MAX as u64 {
            return Err(corrupt("v1: seq space exhausted (compact to reset)"));
        }
        let rec = Record {
            table: table.to_string(),
            key: key.to_vec(),
            value: value.to_vec(),
        };
        let blob = rec.encode();
        let seq = self.next_seq;
        // stage at the current end of the valid region (append-only)
        let page_idx = u32::try_from(self.tail / PAGE_LEN as u64)
            .map_err(|_| corrupt("v1: page index space exhausted (compact or shard)"))?;
        let nfrags = u16::try_from(blob.len().div_ceil(usable).max(1))
            .map_err(|_| corrupt("v1: record too large for a u16 fragment count"))?;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| corrupt("v1: seq space exhausted (compact to reset)"))?;
        // L15: a failed write must not leave a torn record at the staging tail:
        // rewind so the next put overwrites it (a partial record followed by a
        // later COMMIT replays as a truncated value).
        let stage_start = self.tail;
        let write_gen = if self.cipher.is_some() {
            self.generation + 1
        } else {
            0
        };
        self.file.seek(SeekFrom::Start(self.tail))?;
        for chunk in blob.chunks(usable) {
            let page_id = self.tail / PAGE_LEN as u64;
            let p = Self::encode_page_at(
                self.cipher.as_deref(),
                page_id,
                write_gen,
                T_DATA,
                seq,
                0,
                nfrags,
                chunk,
            )?;
            if let Err(e) = self.fault_write(FaultOp::PutWrite, &p) {
                self.tail = stage_start;
                let _ = self.file.set_len(stage_start);
                return Err(e);
            }
            self.tail += PAGE_LEN as u64;
        }
        self.dir.insert(
            (table.to_string(), key.to_vec()),
            DirEnt {
                page: page_idx,
                nfrags,
                seq: seq as u32,
                page_gen: write_gen,
            },
        );
        // delta-write: remember the change for the next delta commit.
        self.delta.insert(
            (table.to_string(), key.to_vec()),
            Some(DirEnt {
                page: page_idx,
                nfrags,
                seq: seq as u32,
                page_gen: write_gen,
            }),
        );
        Ok(())
    }

    /// Tables are implicit on the native floor (the table name is a record
    /// field, not a pre-created structure) — this is a deliberate no-op that
    /// keeps the Backend seam uniform across floors.
    pub fn ensure_table(&mut self, _name: &str) -> std::io::Result<()> {
        Ok(())
    }

    /// DELETE (v1.1): append a TOMBSTONE page naming (table,key), drop the
    /// directory entry now, and let the next commit() seal it. Like put(),
    /// uncommitted deletes vanish on crash (torn tail truncation) — the
    /// tombstone page follows the same stage-then-seal discipline.
    /// Returns true if the key was live, false if it was already absent
    /// (still writes nothing in that case: a tombstone for an absent key
    /// would be pure dead weight).
    pub fn del(&mut self, table: &str, key: &[u8]) -> std::io::Result<bool> {
        self.ensure_healthy()?;
        let usable = self.usable_payload();
        let dir_overhead = if self.cipher.is_some() {
            DIR_ENTRY_OVERHEAD_V2
        } else {
            DIR_ENTRY_OVERHEAD
        };
        if table.len() + key.len() + dir_overhead > usable {
            return Err(corrupt("v1: table+key too large for a directory entry"));
        }
        if self.next_seq > u32::MAX as u64 {
            return Err(corrupt("v1: seq space exhausted (compact to reset)"));
        }
        // DB2/D2: only look here; the directory entry is removed after the
        // tombstone is on the file, so a failed write leaves the key live.
        if !self.dir.contains_key(&(table.to_string(), key.to_vec())) {
            return Ok(false); // nothing live under this key: no-op
        }
        // tombstone payload: just the record header (table+key lengths +
        // names), which Record::decode can still parse for replay.
        let mut payload = Vec::with_capacity(8 + table.len() + key.len());
        payload.extend_from_slice(&(table.len() as u32).to_le_bytes());
        payload.extend_from_slice(table.as_bytes());
        payload.extend_from_slice(&(key.len() as u32).to_le_bytes());
        payload.extend_from_slice(key);
        let seq = self.next_seq;
        self.next_seq += 1;
        let write_gen = if self.cipher.is_some() {
            self.generation + 1
        } else {
            0
        };
        let page_id = self.tail / PAGE_LEN as u64;
        let p = Self::encode_page_at(
            self.cipher.as_deref(),
            page_id,
            write_gen,
            T_DEL,
            seq,
            0,
            1,
            &payload,
        )?;
        let stage_start = self.tail;
        self.file.seek(SeekFrom::Start(self.tail))?;
        if let Err(e) = self.fault_write(FaultOp::Tombstone, &p) {
            // DB2/D2: same rule as put(): never leave a torn page at the staging tail.
            self.tail = stage_start;
            let _ = self.file.set_len(stage_start);
            return Err(e);
        }
        self.tail += PAGE_LEN as u64;
        self.dir.remove(&(table.to_string(), key.to_vec()));
        // delta-write: a delete is a delta entry with page 0 (never a record page).
        self.delta.insert((table.to_string(), key.to_vec()), None);
        Ok(true)
    }

    /// Seal everything staged so far, then append the full live directory
    /// and repoint the superblock at it. One fsync at the end IS the ack:
    /// before it returns, nothing is durable; after it, the commit page,
    /// the directory chain and the superblock all are (see recovery matrix
    /// in the module header).
    ///
    /// L15 ORDERING: the data pages, COMMIT page and directory chain are
    /// fdatasync'd BEFORE the in-place superblock is rewritten; the fsync after
    /// the superblock write is the ack. A single trailing fsync leaves the
    /// kernel free to persist page 0 first, and a power loss then leaves a
    /// superblock naming a directory extent that never reached the disk.
    /// Any failure before the seal rewinds the file to its pre-commit tail.
    pub fn commit(&mut self) -> std::io::Result<()> {
        self.ensure_healthy()?;
        let pre_tail = self.tail;
        let r = self.commit_inner();
        if r.is_err() {
            self.abort_commit(pre_tail);
        }
        r
    }

    fn commit_inner(&mut self) -> std::io::Result<()> {
        if self.next_seq > u32::MAX as u64 {
            return Err(corrupt("v1: seq space exhausted (compact to reset)"));
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let next_gen = if self.cipher.is_some() {
            self.generation + 1
        } else {
            0
        };
        let commit_page_id = self.tail / PAGE_LEN as u64;
        let p = Self::encode_page_at(
            self.cipher.as_deref(),
            commit_page_id,
            next_gen,
            T_COMMIT,
            seq,
            0,
            0,
            &seq.to_le_bytes(),
        )?;
        self.file.seek(SeekFrom::Start(self.tail))?;
        self.fault_write(FaultOp::CommitPageWrite, &p)?;
        self.tail += PAGE_LEN as u64;

        // v1: directory chain after the commit page, superblock last.
        self.fault(FaultOp::ChainWrite)?;
        let dir_start = Self::append_dir_chain_with_cipher(
            &mut self.file,
            &self.dir,
            self.tail,
            self.cipher.as_deref(),
            next_gen,
        )?;
        // L15: the end is where the chain write stopped, not the file length:
        // stale bytes past it must never become part of the sealed extent.
        let new_end = self.file.stream_position()?;
        self.seal_barrier(new_end)?;
        let new_base_gen = if self.cipher.is_some() && dir_start > 0 {
            next_gen
        } else {
            0
        };
        let sb = if let Some(ref c) = self.cipher {
            let meta = SuperBlock {
                base_start: dir_start,
                base_end: new_end,
                next_seq: self.next_seq,
                commits: self.commits + 1,
                delta: None,
                archive: self.archive_state,
            };
            c.seal_superblock(next_gen, &encode_aead_super(&meta, new_base_gen, 0))?
                .to_vec()
        } else {
            super_page(dir_start, new_end, self.next_seq, self.commits + 1)
        };
        self.file.seek(SeekFrom::Start(0))?;
        self.seal_write(&sb)?;

        self.commits += 1;
        self.commit_end = new_end;
        // L15: unconditional; 0 = empty directory. A stale non-zero value made a
        // later commit_delta name a base extent that is not a directory chain.
        self.dir_start = dir_start;
        self.tail = self.commit_end;
        // delta-write: a full chain folds every delta into the base.
        self.base_end = self.commit_end;
        self.delta.clear();
        if self.cipher.is_some() {
            self.generation = next_gen;
            self.base_gen = new_base_gen;
            self.delta_gen = 0;
        }
        Ok(())
    }

    /// DELTA COMMIT. Same ack point as `commit()` (one fsync, then the superblock is the
    /// durable seal), but instead of re-appending the WHOLE live directory it appends only the
    /// CUMULATIVE set of entries changed since the base chain, and writes a v2 superblock naming
    /// both extents.
    ///
    /// Layout after a delta commit:
    ///   [... base DIR chain][data pages][COMMIT][delta DIR chain]  <- valid end
    /// Open = base chain, then delta chain on top (page 0 entry = delete).
    /// Crash before the fsync: the old superblock still names the old extents,
    /// everything after them is an unacked tail and is truncated on open, so
    /// a half-written batch never becomes visible (same contract as v1).
    ///
    /// The delta is CUMULATIVE (each delta chain carries every change since
    /// the base), so only the newest delta chain is ever read. When it grows
    /// past `max_delta` entries this falls back to a full `commit()`, which
    /// re-bases and clears it — bounding per-commit bytes at max_delta x ~27 B.
    /// An empty delta is also a full commit (no puts = nothing to delta).
    pub fn commit_delta(&mut self, max_delta: usize) -> std::io::Result<()> {
        self.ensure_healthy()?;
        let pre_tail = self.tail;
        let r = self.commit_delta_inner(max_delta);
        if r.is_err() {
            self.abort_commit(pre_tail);
        }
        r
    }

    /// L15: body of `commit_delta`, see `commit` for the ordering contract.
    fn commit_delta_inner(&mut self, max_delta: usize) -> std::io::Result<()> {
        // No base chain yet (fresh store: dir_start 0): there is nothing to
        // delta against, so the first commit must be a full one.
        if self.delta.is_empty()
            || self.delta.len() > max_delta
            || self.base_end == 0
            || self.dir_start == 0
        {
            return self.commit();
        }
        if self.next_seq > u32::MAX as u64 {
            return Err(corrupt("v1: seq space exhausted (compact to reset)"));
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        let next_gen = if self.cipher.is_some() {
            self.generation + 1
        } else {
            0
        };
        let commit_page_id = self.tail / PAGE_LEN as u64;
        let p = Self::encode_page_at(
            self.cipher.as_deref(),
            commit_page_id,
            next_gen,
            T_COMMIT,
            seq,
            0,
            0,
            &seq.to_le_bytes(),
        )?;
        self.file.seek(SeekFrom::Start(self.tail))?;
        self.fault_write(FaultOp::CommitPageWrite, &p)?;
        self.tail += PAGE_LEN as u64;

        let delta_start = self.tail;
        self.fault(FaultOp::ChainWrite)?;
        Self::append_delta_chain_with_cipher(
            &mut self.file,
            &self.delta,
            delta_start,
            self.cipher.as_deref(),
            next_gen,
        )?;
        let delta_end = self.file.stream_position()?;
        self.seal_barrier(delta_end)?;
        let meta = SuperBlock {
            base_start: self.dir_start,
            base_end: self.base_end,
            next_seq: self.next_seq,
            commits: self.commits + 1,
            delta: Some((delta_start, delta_end)),
            // S13 v1.2 archive flag: once the archive is stated, every delta
            // superblock carries it forward (set_archive_state stamps it
            // durably here). A full commit (super_page, v1 form) intentionally
            // writes no marker — the next delta commit re-states it.
            archive: self.archive_state,
        };
        let sb = if let Some(ref c) = self.cipher {
            c.seal_superblock(next_gen, &encode_aead_super(&meta, self.base_gen, next_gen))?
                .to_vec()
        } else {
            super_page_v2(&meta)
        };
        self.file.seek(SeekFrom::Start(0))?;
        self.seal_write(&sb)?;

        self.commits += 1;
        self.commit_end = delta_end;
        self.tail = delta_end;
        if self.cipher.is_some() {
            self.generation = next_gen;
            self.delta_gen = next_gen;
        }
        Ok(())
    }

    /// Live entries changed since the base chain (delta-write telemetry).
    pub fn delta_len(&self) -> usize {
        self.delta.len()
    }

    /// Append the delta map as T_DIR pages. Deletes are entries with page 0.
    /// Keys are unique within the map, so in-chain order cannot matter; they
    /// are written sorted by (table,key) so the bytes are deterministic.
    fn append_delta_chain_with_cipher(
        file: &mut File,
        delta: &HashMap<(String, Vec<u8>), Option<DirEnt>>,
        at: u64,
        cipher: Option<&PageCipher>,
        page_gen: u64,
    ) -> std::io::Result<()> {
        let mut ents: Vec<(&(String, Vec<u8>), &Option<DirEnt>)> = delta.iter().collect();
        ents.sort_by(|a, b| a.0.cmp(b.0));
        let usable = if cipher.is_some() {
            USABLE_ENC
        } else {
            PAGE_LEN - 32
        };
        let mut cur_page_id = at / PAGE_LEN as u64;
        file.seek(SeekFrom::Start(at))?;
        let mut payload: Vec<u8> = Vec::with_capacity(usable);
        for ((t, k), e) in ents {
            let ent = e.unwrap_or(DirEnt {
                page: 0,
                nfrags: 0,
                seq: 0,
                page_gen: 0,
            });
            let eb = DirEnt::entry_bytes_with_mode(t.as_bytes(), k, &ent, cipher.is_some());
            if payload.len() + eb.len() > usable {
                let p =
                    Self::encode_page_at(cipher, cur_page_id, page_gen, T_DIR, 0, 0, 0, &payload)?;
                file.write_all(&p)?;
                cur_page_id += 1;
                payload.clear();
            }
            payload.extend_from_slice(&eb);
        }
        if !payload.is_empty() {
            let p = Self::encode_page_at(cipher, cur_page_id, page_gen, T_DIR, 0, 0, 0, &payload)?;
            file.write_all(&p)?;
        }
        Ok(())
    }

    /// TAIL REFRESH: adopt commits another process appended since our last view. Topology: ONE
    /// writer (CLI/MCP), many readers (serving) — this is reader-side view maintenance, NOT a
    /// multi-writer locking protocol; concurrent writers to one file corrupt each other regardless
    /// of what a reader does.
    ///
    /// DURABILITY POINT = the writer's sealed superblock. Layout-agnostic
    /// scan of our unseen tail for the newest T_SUPER whose declared
    /// directory extent fits inside the file, then rebuild the dir map from
    /// that extent (open_v1's validated decode). A writer mid-append (no
    /// sealed superblock yet, or extent past EOF) is NOT adopted — we never
    /// guess past the seal; a CRC failure inside the extent leaves our state
    /// untouched. Handles the open-upgrade layout (dir chain + superblock
    /// may precede the writer's first COMMIT page on a fresh store).
    /// CAVEAT: rebuilding replaces staged-uncommitted local writes; wire
    /// paths call this only between requests (no staged writes pending).
    /// Returns 1 if a sealed snapshot was adopted, 0 otherwise.
    pub fn refresh(&mut self) -> std::io::Result<u64> {
        let file_len = self.file.metadata()?.len();
        if file_len <= self.commit_end {
            return Ok(0); // nothing appended since our last view
        }
        if let Some(ref cipher) = self.cipher {
            let mut buf = vec![0u8; PAGE_LEN];
            self.file.seek(SeekFrom::Start(0))?;
            if self.file.read_exact(&mut buf).is_err() {
                return Ok(0);
            }
            let Ok((new_gen, payload)) = cipher.decrypt_superblock_with_self(&buf) else {
                return Ok(0);
            };
            // Anti-rollback: strictly require a newer authenticated superblock generation.
            if new_gen <= self.generation {
                return Ok(0);
            }
            let Some((sb, new_base_gen, new_delta_gen)) = parse_aead_super(&payload) else {
                return Ok(0);
            };
            let (ds, de) = (sb.base_start, sb.end());
            if de <= self.commit_end || de <= ds || de % PAGE_LEN as u64 != 0 || de > file_len {
                return Ok(0);
            }
            let mut dir: HashMap<(String, Vec<u8>), DirEnt> = HashMap::new();
            if read_dir_chain_with_cipher(
                &mut self.file,
                sb.base_start,
                sb.base_end,
                Some(cipher),
                Some(new_base_gen),
                &mut |t, k, e| {
                    dir.insert((t, k), e);
                },
            )
            .is_err()
            {
                return Ok(0);
            }
            let mut delta: HashMap<(String, Vec<u8>), Option<DirEnt>> = HashMap::new();
            if let Some((xs, xe)) = sb.delta {
                if read_dir_chain_with_cipher(
                    &mut self.file,
                    xs,
                    xe,
                    Some(cipher),
                    Some(new_delta_gen),
                    &mut |t, k, e| {
                        if e.page == 0 {
                            dir.remove(&(t.clone(), k.clone()));
                            delta.insert((t, k), None);
                        } else {
                            dir.insert((t.clone(), k.clone()), e);
                            delta.insert((t, k), Some(e));
                        }
                    },
                )
                .is_err()
                {
                    return Ok(0);
                }
            }
            self.dir = dir;
            self.delta = delta;
            self.base_end = sb.base_end;
            self.next_seq = self.next_seq.max(sb.next_seq);
            self.commits = sb.commits;
            self.dir_start = sb.base_start;
            self.commit_end = de;
            self.tail = de;
            self.archive_state = sb.archive;
            self.generation = new_gen;
            self.base_gen = new_base_gen;
            self.delta_gen = new_delta_gen;
            return Ok(1);
        }
        // Pass 1: newest sealed superblock in the unseen region. PAGE 0 IS
        // ALWAYS IN the scan: the writer seals by REWRITING page 0 in place
        // (commit() seeks to 0 and overwrites the superblock), so the newest
        // seal is not in the appended tail — it replaces byte 0. Commit-end
        // only bounds which dir pages are new; it must not hide the seal.
        let mut newest: Option<(u64, SuperBlock)> = None; // (page_off, superblock)
        let mut buf = vec![0u8; PAGE_LEN];
        let scan = |off: u64,
                    file: &mut std::fs::File,
                    buf: &mut Vec<u8>,
                    newest: &mut Option<(u64, SuperBlock)>|
         -> std::io::Result<()> {
            if off + PAGE_LEN as u64 > file.metadata()?.len() {
                return Ok(());
            }
            file.seek(SeekFrom::Start(off))?;
            if file.read_exact(buf).is_err() {
                return Ok(());
            }
            if let Some((T_SUPER, _, _, _, payload)) = page_decode(buf) {
                // delta-write: a v2 superblock's valid end is its delta end.
                let Some(sb) = parse_super(&payload) else {
                    return Ok(());
                };
                let (ds, de) = (sb.base_start, sb.end());
                if de > self.commit_end
                    && de > ds
                    && de % PAGE_LEN as u64 == 0
                    && de <= file.metadata()?.len()
                {
                    *newest = Some((off, sb));
                }
            }
            Ok(())
        };
        scan(0, &mut self.file, &mut buf, &mut newest)?;
        let mut off = self.commit_end;
        while off + PAGE_LEN as u64 <= file_len {
            scan(off, &mut self.file, &mut buf, &mut newest)?;
            off += PAGE_LEN as u64;
        }
        let Some((sb_off, sb)) = newest else {
            return Ok(0); // writer mid-append; nothing durable to adopt
        };
        // Pass 2: rebuild the dir from the sealed extent(s) (refuse on any CRC
        // failure — partial adoption is how corruption masquerades as state).
        let mut dir: HashMap<(String, Vec<u8>), DirEnt> = HashMap::new();
        if read_dir_chain(
            &mut self.file,
            sb.base_start,
            sb.base_end,
            &mut |t, k, e| {
                dir.insert((t, k), e); // last write wins within the chain
            },
        )
        .is_err()
        {
            return Ok(0); // corrupt extent: adopt nothing
        }
        let mut delta: HashMap<(String, Vec<u8>), Option<DirEnt>> = HashMap::new();
        if let Some((xs, xe)) = sb.delta {
            if read_dir_chain(&mut self.file, xs, xe, &mut |t, k, e| {
                if e.page == 0 {
                    dir.remove(&(t.clone(), k.clone()));
                    delta.insert((t, k), None);
                } else {
                    dir.insert((t.clone(), k.clone()), e);
                    delta.insert((t, k), Some(e));
                }
            })
            .is_err()
            {
                return Ok(0);
            }
        }
        let (ns, c) = (sb.next_seq, sb.commits);
        self.dir = dir;
        self.delta = delta;
        self.base_end = sb.base_end;
        self.next_seq = self.next_seq.max(ns);
        self.commits = c;
        self.dir_start = sb.base_start;
        // The valid end is the sealed extent's end. (A v1 seal written by the
        // open-upgrade layout sits at page 0 with the chain before EOF; the
        // historic `sb_off + PAGE_LEN` view end is kept for that case.)
        self.commit_end = if sb_off == 0 {
            sb.end()
        } else {
            sb_off + PAGE_LEN as u64
        };
        self.tail = self.commit_end;
        Ok(1)
    }

    /// COMPACT: rewrite only live (latest-version) records into a fresh v1
    /// file at `new_path`, fsync it, then ATOMICALLY rename it over the
    /// live path. Dead pages (overwritten records, stale directory chains)
    /// vanish; every live (table,key)->value survives byte-identical.
    ///
    /// The snapshot is the in-memory live set (staged puts included). The
    /// rename is atomic, so a reader sees either the old or the new file.
    /// `new_path` must be on the same filesystem as the live path.
    pub fn compact(&mut self, new_path: &Path) -> std::io::Result<CompactReport> {
        self.ensure_healthy()?; // DB2/D4: a poisoned handle must not persist a failed batch
                                // gather + deterministic order: (table, key)
        let mut items: Vec<(String, Vec<u8>, DirEnt)> = self
            .dir
            .iter()
            .map(|((t, k), e)| (t.clone(), k.clone(), *e))
            .collect();
        items.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

        let target_mode = preserved_owner_mode_of(&self.file)?;
        let mut nf = open_db_file_owner_only(new_path)?;
        // Lock before truncation: aliases of the live inode must fail safely.
        nf.try_lock().map_err(std::io::Error::from)?;
        // Tighten immediately on the locked fd before writing any data (covers a
        // pre-existing temp path created with wider mode).
        enforce_owner_only_fd(&nf)?;
        nf.set_len(0)?;
        let new_cipher = match &self.cipher {
            Some(c) => Some(Arc::new(c.rotate_for_compact()?)),
            None => None,
        };
        let usable = if new_cipher.is_some() {
            USABLE_ENC
        } else {
            PAGE_LEN - 32
        };
        let init_sb = if let Some(ref c) = new_cipher {
            c.seal_superblock(1, &encode_aead_super(&SuperBlock::EMPTY, 0, 0))?
                .to_vec()
        } else {
            super_page(0, 0, 1, 0)
        };
        nf.write_all(&init_sb)?;

        let compact_gen: u64 = if new_cipher.is_some() { 2 } else { 0 };
        let mut next_page: u64 = 1; // page 0 is the superblock
        let mut new_dir: HashMap<(String, Vec<u8>), DirEnt> = HashMap::new();
        let mut seq: u64 = 1;
        for (table, key, e) in &items {
            let rec = self.decode_matching(table, key, e)?;
            let blob = rec.encode();
            let nfrags = u16::try_from(blob.len().div_ceil(usable).max(1))
                .map_err(|_| corrupt("v1: record too large for a u16 fragment count"))?;
            let page_idx = u32::try_from(next_page)
                .map_err(|_| corrupt("v1: compact page index space exhausted"))?;
            let seq_u32 =
                u32::try_from(seq).map_err(|_| corrupt("v1: compact seq space exhausted"))?;
            for chunk in blob.chunks(usable) {
                let p = Self::encode_page_at(
                    new_cipher.as_deref(),
                    next_page,
                    compact_gen,
                    T_DATA,
                    seq,
                    0,
                    nfrags,
                    chunk,
                )?;
                nf.write_all(&p)?;
                next_page += 1;
            }
            new_dir.insert(
                (rec.table, rec.key),
                DirEnt {
                    page: page_idx,
                    nfrags,
                    seq: seq_u32,
                    page_gen: compact_gen,
                },
            );
            seq += 1;
        }
        // seal: COMMIT page, directory chain, superblock, fsync
        let cp = Self::encode_page_at(
            new_cipher.as_deref(),
            next_page,
            compact_gen,
            T_COMMIT,
            seq,
            0,
            0,
            &seq.to_le_bytes(),
        )?;
        nf.write_all(&cp)?;
        let commit_at = nf.metadata()?.len();
        let dir_start = Self::append_dir_chain_with_cipher(
            &mut nf,
            &new_dir,
            commit_at,
            new_cipher.as_deref(),
            compact_gen,
        )?;
        let new_end = nf.metadata()?.len();
        let new_base_gen = if new_cipher.is_some() && dir_start > 0 {
            compact_gen
        } else {
            0
        };
        let sb = if let Some(ref c) = new_cipher {
            let meta = SuperBlock {
                base_start: dir_start,
                base_end: new_end,
                next_seq: seq + 1,
                commits: 1,
                delta: None,
                archive: self.archive_state,
            };
            c.seal_superblock(compact_gen, &encode_aead_super(&meta, new_base_gen, 0))?
                .to_vec()
        } else {
            super_page(dir_start, new_end, seq + 1, 1)
        };
        nf.seek(SeekFrom::Start(0))?;
        nf.write_all(&sb)?;
        // Preserve any tighter owner-only mode from the source store (e.g. 0o400)
        // before fsync + atomic rename, while never widening beyond 0o600.
        set_fd_mode(&nf, target_mode)?;
        nf.sync_all()?;
        // Keep the replacement inode locked across rename and adoption.
        // best-effort: make the rename itself durable
        if let Some(parent) = new_path.parent() {
            let _ = fsync_dir_nofollow(parent);
        }

        let old_bytes = self.tail.max(self.file.metadata()?.len());
        let new_bytes = std::fs::metadata(new_path)?.len();
        let live_count = new_dir.len();
        // Pre-rename read-back verification: ensure the replacement store file is
        // structurally valid and matches exact record count before replacing `self.path`.
        let verify = Self::open_readonly_with_cipher(new_path, new_cipher.clone())?;
        if verify.len() != live_count {
            return Err(corrupt(
                "compact pre-rename verification record count mismatch",
            ));
        }
        drop(verify);
        std::fs::rename(new_path, &self.path)?;

        // Adopt the already locked replacement without an unlocked reopen gap.
        let new_guard = FlockGuard(nf.try_clone()?);
        self.file = nf;
        self.lock_guard = Some(new_guard);
        self.dir = new_dir;
        self.next_seq = seq + 1;
        self.commit_end = new_end;
        self.dir_start = dir_start;
        self.commits = 1;
        self.tail = new_end;
        self.base_end = new_end;
        self.delta.clear();
        self.cipher = new_cipher;
        if self.cipher.is_some() {
            self.generation = compact_gen;
            self.base_gen = new_base_gen;
            self.delta_gen = 0;
        }
        if let Some(parent) = self.path.parent() {
            fsync_dir_nofollow(parent)?;
        }

        Ok(CompactReport {
            live_records: live_count,
            old_bytes,
            new_bytes,
            old_pages: (old_bytes / PAGE_LEN as u64) as usize,
            new_pages: (new_bytes / PAGE_LEN as u64) as usize,
        })
    }

    pub fn stats(&self) -> std::io::Result<DbStats> {
        let len = self.tail.max(self.file.metadata()?.len());
        Ok(DbStats {
            records: self.dir.len(),
            pages: (len / PAGE_LEN as u64) as usize,
            commits: self.commits as usize,
            bytes: len,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// S13 v1.2: on-disk archive flag (None = not stated by the superblock).
    pub fn archive_state(&self) -> Option<(u64, u64)> {
        self.archive_state
    }

    /// S13 v1.2: state the archive (present=1, rows=N). The flag becomes
    /// durable on the NEXT commit_delta/commit's superblock write. The caller
    /// must have written the archive DB first (capture → tombstone → compact
    /// → archive order); this only stamps the flag.
    pub fn set_archive_state(&mut self, present: u64, archived_rows: u64) {
        self.archive_state = Some((present, archived_rows));
    }

    /// S13 v1.2 archive-aware guard: refuses a plain compact when the
    /// superblock states an archive. The caller must pass archive_aware=true
    /// after ensuring the archive holds every retired row (prevents silent
    /// data loss by tooling that doesn't know the archive exists).
    pub fn compact_archive_guarded(
        &mut self,
        new_path: &Path,
        archive_aware: bool,
    ) -> std::io::Result<CompactReport> {
        if !archive_aware && self.archive_state.map(|(p, _)| p == 1).unwrap_or(false) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "store states an archive (superblock v1.2); compact requires --archive-aware",
            ));
        }
        self.compact(new_path)
    }

    /// max 8-byte key of `table` straight from the in-memory directory
    /// (zero record reads, zero value materialisation).
    pub fn max_key8_of(&self, table: &str) -> u64 {
        let mut max = 0u64;
        for (t, k) in self.dir.keys() {
            if t == table && k.len() == 8 {
                let id = u64::from_be_bytes(k.as_slice().try_into().unwrap());
                if id > max {
                    max = id;
                }
            }
        }
        max
    }

    /// Stream: sorted sweep of one table with the SAME rows, SAME key
    /// order and SAME skip-undecodable semantics as `rows_of` + sort, but only
    /// the (key,DirEnt) index is held (~40 B/row). Each record is read, handed
    /// to `f`, and dropped, so no whole-table value materialisation happens.
    pub fn for_each_row_sorted(&self, table: &str, f: &mut dyn FnMut(&[u8], &[u8]) -> bool) {
        let mut ents: Vec<(&Vec<u8>, &DirEnt)> = self
            .dir
            .iter()
            .filter(|((t, _), _)| t == table)
            .map(|((_, k), e)| (k, e))
            .collect();
        ents.sort_by(|a, b| a.0.cmp(b.0));
        for (key, e) in ents {
            if let Ok(r) = self.decode_matching(table, key, e) {
                if !f(&r.key, &r.value) {
                    break;
                }
            }
        }
    }

    /// Backend seam support: rows of one table. One linear sweep that
    /// decodes each live record of that table once (v0 paid this at OPEN
    /// for the whole file; v1 pays it only when a table is actually read).
    pub fn rows_of(&self, table: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.dir
            .iter()
            .filter(|((t, _), _)| t == table)
            .filter_map(|((_, key), e)| {
                self.decode_matching(table, key, e)
                    .ok()
                    .map(|r| (r.key, r.value))
            })
            .collect()
    }

    /// Undecodable-row probe: same row set and key order as `for_each_row_sorted`, but instead of
    /// silently skipping entries whose `decode_ent` fails, this surfaces them with the decode error
    /// string, so `count_of - visited` is no longer a mystery number. Read-only. Lab tooling only;
    /// serving paths never call this.
    pub fn undecodable_entries(&self, table: &str) -> Vec<(Vec<u8>, String)> {
        let mut ents: Vec<(&Vec<u8>, &DirEnt)> = self
            .dir
            .iter()
            .filter(|((t, _), _)| t == table)
            .map(|((_, k), e)| (k, e))
            .collect();
        ents.sort_by(|a, b| a.0.cmp(b.0));
        let mut out = Vec::new();
        for (k, e) in ents {
            if let Err(err) = self.decode_matching(table, k, e) {
                out.push((k.clone(), err.to_string()));
            }
        }
        out
    }

    /// census: the keys of one table straight from the in-memory directory -- zero record reads,
    /// no value materialisation. Sorted so a sliced scan visits ids in the same order
    /// `for_each_row_sorted` does.
    pub fn keys_of(&self, table: &str) -> Vec<Vec<u8>> {
        let mut ks: Vec<Vec<u8>> = self
            .dir
            .keys()
            .filter(|(t, _)| t == table)
            .map(|(_, k)| k.clone())
            .collect();
        ks.sort();
        ks
    }

    /// Backend seam support: live row count of one table, no decoding.
    pub fn count_of(&self, table: &str) -> u64 {
        self.dir.keys().filter(|(t, _)| t == table).count() as u64
    }

    /// MB: every table with at least one live row, sorted. Read-only; lets backup and
    /// verify digest ALL tables instead of a hard-coded list.
    pub fn table_names(&self) -> Vec<String> {
        let names: std::collections::BTreeSet<&String> = self.dir.keys().map(|(t, _)| t).collect();
        names.into_iter().cloned().collect()
    }
}

fn corrupt(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("augmemdb: {msg}"))
}

/// v1 superblock payload (little-endian):
/// `b"augmem.dbf v1" + dir_start u64 + dir_end u64 + next_seq u64 + commits u64`
/// (`dir_end` 0 = no directory yet — fresh file or pre-first-commit).
fn super_page(dir_start: u64, dir_end: u64, next_seq: u64, commits: u64) -> Vec<u8> {
    let mut payload = b"augmem.dbf v1".to_vec();
    payload.extend_from_slice(&dir_start.to_le_bytes());
    payload.extend_from_slice(&dir_end.to_le_bytes());
    payload.extend_from_slice(&next_seq.to_le_bytes());
    payload.extend_from_slice(&commits.to_le_bytes());
    page_encode(T_SUPER, 0, 0, 1, &payload)
}

/// (dir_start, dir_end, next_seq, commits) from a superblock payload.
fn super_fields(payload: &[u8]) -> (u64, u64, u64, u64) {
    if payload.len() < 13 + 32 || &payload[..13] != b"augmem.dbf v1" {
        return (0, 0, 1, 0); // v0 or foreign: caller falls back to replay
    }
    let dir_start = u64::from_le_bytes(payload[13..21].try_into().unwrap());
    let dir_end = u64::from_le_bytes(payload[21..29].try_into().unwrap());
    let next_seq = u64::from_le_bytes(payload[29..37].try_into().unwrap());
    let commits = u64::from_le_bytes(payload[37..45].try_into().unwrap());
    (dir_start, dir_end, next_seq, commits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".testtmp/augmemdb")
            .join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("store.mdbx")
    }

    #[test]
    fn hw2_superblock_bounds_and_checked_decode() {
        let mut v1 = b"augmem.dbf v1".to_vec();
        for v in [8192u64, 4096, 1, 1] {
            v1.extend_from_slice(&v.to_le_bytes());
        }
        assert!(parse_super(&v1).is_none());

        let mut v2 = SUPER_V2_MAGIC.to_vec();
        for v in [4096u64, 8192, 1, 1, 12288, 8192] {
            v2.extend_from_slice(&v.to_le_bytes());
        }
        assert!(parse_super(&v2).is_none());

        let sb = SuperBlock {
            base_start: 4096,
            base_end: 65536,
            next_seq: 2,
            commits: 1,
            delta: Some((4096, 8192)),
            archive: None,
        };
        assert_eq!(sb.end(), 65536);

        let mut bad_rec = u32::MAX.to_le_bytes().to_vec();
        bad_rec.extend_from_slice(&[0u8; 8]);
        assert!(Record::decode(&bad_rec).is_none());
        assert!(entry_at_with_mode(&[0u8; 32], usize::MAX - 1, false).is_none());
    }

    #[test]
    fn fresh_file_has_superblock_and_roundtrips() {
        let p = scratch("roundtrip");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("nodes", b"k1", b"hello augmem").unwrap();
            db.put("nodes", b"k2", &[0u8; 9000]).unwrap(); // multi-fragment
            db.commit().unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("nodes", b"k1"), Some(b"hello augmem".to_vec()));
        let big = db.get("nodes", b"k2").unwrap();
        assert_eq!(big.len(), 9000);
        assert!(big.iter().all(|&b| b == 0));
    }

    #[test]
    fn empty_store_survives_repeated_reopen() {
        // Regression: create, then N clean restarts.
        let p = scratch("empty-reopen");
        for i in 0..8 {
            let db = AugmemDb::open(&p).unwrap_or_else(|e| panic!("open #{} failed: {e}", i + 1));
            assert_eq!(db.len(), 0);
        }
        let ro = AugmemDb::open_readonly(&p).unwrap();
        assert_eq!(ro.len(), 0);
        drop(ro);
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("nodes", b"k", b"v").unwrap();
            db.commit().unwrap();
        }
        for _ in 0..4 {
            let db = AugmemDb::open(&p).unwrap();
            assert_eq!(db.get("nodes", b"k"), Some(b"v".to_vec()));
        }
    }

    #[test]
    fn emptied_store_survives_repeated_reopen() {
        // A non-empty store whose last key is deleted: commit writes an empty dir.
        let p = scratch("emptied-reopen");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("nodes", b"k", b"v").unwrap();
            db.commit().unwrap();
            assert!(db.del("nodes", b"k").unwrap());
            db.commit().unwrap();
        }
        for i in 0..6 {
            let db = AugmemDb::open(&p).unwrap_or_else(|e| panic!("open #{} failed: {e}", i + 1));
            assert_eq!(db.get("nodes", b"k"), None);
        }
    }

    #[test]
    fn torn_tail_is_truncated_unacked_data_gone() {
        let p = scratch("torn");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("t", b"acked", b"survives").unwrap();
            db.commit().unwrap();
            db.put("t", b"unacked", b"must-vanish").unwrap();
            // NO commit; drop without sealing
        }
        // simulate torn write: flip bytes in the trailing page
        {
            let mut f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
            let len = f.metadata().unwrap().len();
            f.seek(SeekFrom::Start(len - 100)).unwrap();
            f.write_all(&[0xFF, 0xFF, 0xFF, 0xFF]).unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("t", b"acked"), Some(b"survives".to_vec()));
        assert_eq!(
            db.get("t", b"unacked"),
            None,
            "uncommitted tail must vanish"
        );
        // file was truncated back to the commit boundary
        let len = std::fs::metadata(&p).unwrap().len();
        assert_eq!(len % PAGE_LEN as u64, 0, "truncated to page boundary");
    }

    #[test]
    fn overwrite_last_write_wins_after_reopen() {
        let p = scratch("overwrite");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("meta", b"head", b"v1").unwrap();
            db.commit().unwrap();
            db.put("meta", b"head", b"v2").unwrap();
            db.commit().unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("meta", b"head"), Some(b"v2".to_vec()));
    }

    #[test]
    fn crc_detects_bitflip_midfile() {
        let p = scratch("bitflip");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("n", b"a", b"record-a").unwrap();
            db.commit().unwrap();
            db.put("n", b"b", b"record-b").unwrap();
            db.commit().unwrap();
        }
        // corrupt the FIRST data page (mid-file, committed): replay must
        // stop at the corruption and keep only the superblock
        {
            let mut f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
            f.seek(SeekFrom::Start(PAGE_LEN as u64 + 20)).unwrap();
            f.write_all(&[0x00, 0x01]).unwrap();
        }
        // v1: the directory is intact, but the pointed-at data page is
        // corrupt — the read must REFUSE it rather than return garbage.
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("n", b"a"), None, "corrupted page must fail the read");
        // the untouched record still reads fine (its pages are intact)
        assert_eq!(db.get("n", b"b"), Some(b"record-b".to_vec()));
    }

    #[test]
    fn crc32_known_vector() {
        // IEEE CRC32 of b"123456789" is 0xCBF43926
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    // ------------------------------------------------------------------
    // v1.1 delete tests (TFP-03): tombstones must be durable through the
    // lazy path AND the v0-replay self-heal path, and uncommitted deletes
    // must vanish exactly like uncommitted puts.
    // ------------------------------------------------------------------

    #[test]
    fn delete_removes_key_and_survives_reopen() {
        let p = scratch("del-reopen");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("tags", b"keep", b"v-keep").unwrap();
            db.put("tags", b"drop", b"v-drop").unwrap();
            db.commit().unwrap();
            assert!(db.del("tags", b"drop").unwrap());
            assert!(!db.del("tags", b"drop").unwrap(), "second del is a no-op");
            assert!(!db.del("tags", b"never").unwrap(), "absent key is a no-op");
            db.commit().unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("tags", b"keep"), Some(b"v-keep".to_vec()));
        assert_eq!(db.get("tags", b"drop"), None, "delete must be durable");
        assert_eq!(db.len(), 1);
    }

    #[test]
    fn delete_survives_superblock_loss_via_full_replay() {
        let p = scratch("del-selfheal");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("t", b"lives", b"v1").unwrap();
            db.put("t", b"dies", b"v2").unwrap();
            db.commit().unwrap();
            assert!(db.del("t", b"dies").unwrap());
            db.commit().unwrap();
            // re-put AFTER delete of a different key: ordering matters
            db.put("t", b"after", b"v3").unwrap();
            db.commit().unwrap();
        }
        // trash the superblock: forces the v0-style full replay self-heal,
        // which must NOT resurrect the deleted key from its data pages
        {
            let mut f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
            f.seek(SeekFrom::Start(30)).unwrap();
            f.write_all(&[0xA5, 0x5A]).unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("t", b"lives"), Some(b"v1".to_vec()));
        assert_eq!(db.get("t", b"after"), Some(b"v3".to_vec()));
        assert_eq!(
            db.get("t", b"dies"),
            None,
            "full replay resurrected a deleted key -- tombstone not replayed"
        );
        assert_eq!(db.len(), 2);
    }

    #[test]
    fn put_after_delete_reinstates_the_key() {
        let p = scratch("del-reinstate");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("t", b"k", b"old").unwrap();
            db.commit().unwrap();
            assert!(db.del("t", b"k").unwrap());
            db.commit().unwrap();
            db.put("t", b"k", b"new").unwrap();
            db.commit().unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(
            db.get("t", b"k"),
            Some(b"new".to_vec()),
            "re-put after delete must win in both replay paths"
        );
        assert_eq!(db.len(), 1);
    }

    #[test]
    fn uncommitted_delete_vanishes_on_crash() {
        let p = scratch("del-torn");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("t", b"acked", b"survives").unwrap();
            db.commit().unwrap();
            assert!(db.del("t", b"acked").unwrap());
            // NO commit: crash simulation is the torn-tail truncation
        }
        // simulate torn write in the unacked tombstone page
        {
            let mut f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
            let len = f.metadata().unwrap().len();
            f.seek(SeekFrom::Start(len - 100)).unwrap();
            f.write_all(&[0xFF, 0xFF, 0xFF, 0xFF]).unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(
            db.get("t", b"acked"),
            Some(b"survives".to_vec()),
            "an unacked delete must vanish with the torn tail"
        );
    }

    #[test]
    fn compact_erases_tombstoned_records() {
        let p = scratch("del-compact");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            for i in 0..100u32 {
                db.put("n", format!("k{i:03}").as_bytes(), b"live-value")
                    .unwrap();
            }
            db.commit().unwrap();
            for i in 0..50u32 {
                assert!(db.del("n", format!("k{i:03}").as_bytes()).unwrap());
            }
            db.commit().unwrap();
        }
        let mut db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.len(), 50);
        let tmp = p.with_extension("compact.tmp");
        db.compact(&tmp).unwrap();
        assert_eq!(db.len(), 50);
        assert_eq!(db.get("n", b"k000"), None);
        assert_eq!(db.get("n", b"k099"), Some(b"live-value".to_vec()));
        let raw = std::fs::read(&p).unwrap();
        // the deleted KEYS' data pages are gone; only the live keys' bytes remain
        assert!(!raw.windows(4).any(|w| w == b"k049"), "dead key erased");
        assert!(raw.windows(4).any(|w| w == b"k099"), "live key present");
    }

    // ------------------------------------------------------------------
    // v1 tests: lazy open, migration, corruption refusal, compaction, bench
    // ------------------------------------------------------------------

    #[test]
    fn v1_open_is_lazy_and_directory_backed() {
        let p = scratch("lazy");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            for i in 0..500u32 {
                db.put(
                    "n",
                    format!("key-{i:05}").as_bytes(),
                    format!("value-{i:05}").as_bytes(),
                )
                .unwrap();
            }
            db.commit().unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.len(), 500, "directory carries all 500 live entries");
        assert_eq!(db.get("n", b"key-00042"), Some(b"value-00042".to_vec()));
        assert_eq!(db.get("n", b"key-00499"), Some(b"value-00499".to_vec()));
        assert_eq!(db.get("n", b"key-99999"), None);
        drop(db);
        // multi-commit accumulation: directory grows across commits
        let mut db = AugmemDb::open(&p).unwrap();
        db.put("n", b"key-00000", b"second-life").unwrap();
        db.commit().unwrap();
        drop(db);
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("n", b"key-00000"), Some(b"second-life".to_vec()));
        assert_eq!(db.len(), 500);
    }

    #[test]
    fn v0_file_is_migrated_on_first_v1_open() {
        let p = scratch("migrate");
        // build a v0 file by hand (no directory, v0 superblock payload)
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&p)
                .unwrap();
            let sb = page_encode(T_SUPER, 0, 0, 1, b"augmem.dbf v0");
            f.write_all(&sb).unwrap();
            let r = Record {
                table: "t".into(),
                key: b"old".to_vec(),
                value: b"v0-data".to_vec(),
            };
            let blob = r.encode();
            let usable = PAGE_LEN - 32;
            let nfrags = blob.len().div_ceil(usable).max(1) as u16;
            for (i, c) in blob.chunks(usable).enumerate() {
                f.write_all(&page_encode(T_DATA, 1, (i + 1) as u16, nfrags, c))
                    .unwrap();
            }
            f.write_all(&page_encode(T_COMMIT, 2, 0, 0, &2u64.to_le_bytes()))
                .unwrap();
            f.sync_all().unwrap();
        }
        // Operational preflight accepts both valid on-disk native versions.
        AugmemDb::check_operational_header(&p).unwrap();
        // v1 open: full replay + upgrade write-back
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("t", b"old"), Some(b"v0-data".to_vec()));
        // the file is now v1 (superblock carries a directory extent)
        let raw = std::fs::read(&p).unwrap();
        let (pt, _, _, _, payload) = page_decode(&raw[..PAGE_LEN]).unwrap();
        assert_eq!(pt, T_SUPER);
        let (_, dir_end, _, _) = super_fields(&payload);
        assert!(dir_end > 0, "v0 file upgraded to v1 on open");
        AugmemDb::check_operational_header(&p).unwrap();
        drop(db);
        // and the SECOND open is lazy (directory path) and still correct
        let mut db2 = AugmemDb::open(&p).unwrap();
        assert_eq!(db2.get("t", b"old"), Some(b"v0-data".to_vec()));
        // writing continues to work post-migration
        db2.put("t", b"new", b"v1-data").unwrap();
        db2.commit().unwrap();
        drop(db2);
        let db3 = AugmemDb::open(&p).unwrap();
        assert_eq!(db3.get("t", b"new"), Some(b"v1-data".to_vec()));
        assert_eq!(db3.get("t", b"old"), Some(b"v0-data".to_vec()));
    }

    #[test]
    fn superblock_corruption_falls_back_to_full_replay() {
        let p = scratch("selfheal");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("n", b"a", b"rec-a").unwrap();
            db.commit().unwrap();
            db.put("n", b"b", b"rec-b").unwrap();
            db.commit().unwrap();
        }
        // trash the superblock's CRC: the lazy path is unusable, open must
        // self-heal via v0-style replay (DIR pages skipped)
        {
            let mut f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
            f.seek(SeekFrom::Start(30)).unwrap();
            f.write_all(&[0xA5, 0x5A]).unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("n", b"a"), Some(b"rec-a".to_vec()));
        assert_eq!(db.get("n", b"b"), Some(b"rec-b".to_vec()));
        assert_eq!(db.len(), 2);
    }

    #[test]
    fn dir_page_corruption_refuses_open() {
        let p = scratch("dircorrupt");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            for i in 0..300u32 {
                db.put("n", format!("k{i:04}").as_bytes(), b"v").unwrap();
            }
            db.commit().unwrap();
        }
        // flip bytes inside the LAST page (a directory page: the chain is
        // the final region of the file)
        {
            let mut f = OpenOptions::new().read(true).write(true).open(&p).unwrap();
            let len = f.metadata().unwrap().len();
            f.seek(SeekFrom::Start(len - PAGE_LEN as u64 + 40)).unwrap();
            f.write_all(&[0xFF, 0x00, 0xFF, 0x00]).unwrap();
        }
        let err = AugmemDb::open(&p)
            .err()
            .expect("open must refuse corrupt directory");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn compact_shrinks_file_and_keeps_live_kills_dead() {
        let p = scratch("compact");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            for i in 0..10_000u32 {
                db.put(
                    "n",
                    format!("key-{i:05}").as_bytes(),
                    format!("value-{i:05}").as_bytes(),
                )
                .unwrap();
            }
            db.commit().unwrap();
            for i in 0..2_000u32 {
                db.put(
                    "n",
                    format!("key-{i:05}").as_bytes(),
                    format!("OVERWRITTEN-{i:05}").as_bytes(),
                )
                .unwrap();
            }
            db.commit().unwrap();
        }
        let size_before = std::fs::metadata(&p).unwrap().len();
        let mut db = AugmemDb::open(&p).unwrap();
        assert_eq!(
            db.len(),
            10_000,
            "10k live keys after overwriting 2k of them"
        );
        let tmp = p.with_extension("compact.tmp");
        let report = db.compact(&tmp).unwrap();
        let size_after = std::fs::metadata(&p).unwrap().len();

        assert_eq!(report.live_records, 10_000);
        assert!(
            size_after < size_before,
            "compact must shrink: before={size_before} after={size_after}"
        );
        // spot-check ALL classes of value
        assert_eq!(
            db.get("n", b"key-00000"),
            Some(b"OVERWRITTEN-00000".to_vec()),
            "overwritten key has NEW value"
        );
        assert_eq!(
            db.get("n", b"key-01999"),
            Some(b"OVERWRITTEN-01999".to_vec())
        );
        assert_eq!(
            db.get("n", b"key-02000"),
            Some(b"value-02000".to_vec()),
            "untouched key survives"
        );
        assert_eq!(db.get("n", b"key-09999"), Some(b"value-09999".to_vec()));
        assert_eq!(db.len(), 10_000);
        // dead values are GONE from the file: search raw bytes for a
        // pattern that only exists in dead records
        let raw = std::fs::read(&p).unwrap();
        assert!(
            !raw.windows(11).any(|w| w == b"value-00000"),
            "dead value bytes must not survive compaction"
        );
        let needle = b"OVERWRITTEN-00000";
        assert!(raw.windows(needle.len()).any(|w| w == needle));
        assert!(raw.windows(11).any(|w| w == b"value-09999"));
        drop(db);
        // and a fresh lazy open sees the same world
        let mut db2 = AugmemDb::open(&p).unwrap();
        assert_eq!(db2.len(), 10_000);
        assert_eq!(
            db2.get("n", b"key-00000"),
            Some(b"OVERWRITTEN-00000".to_vec())
        );
        // writing after compact works (seq/pages continue cleanly)
        db2.put("n", b"post-compact", b"still-writable").unwrap();
        db2.commit().unwrap();
        drop(db2);
        let db3 = AugmemDb::open(&p).unwrap();
        assert_eq!(
            db3.get("n", b"post-compact"),
            Some(b"still-writable".to_vec())
        );
        assert_eq!(db3.get("n", b"key-02000"), Some(b"value-02000".to_vec()));
    }

    #[test]
    fn multi_fragment_records_survive_v1_paths() {
        let p = scratch("multifrag");
        let big: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("blobs", b"big", &big).unwrap();
            db.put("blobs", b"small", b"s").unwrap();
            db.commit().unwrap();
            // overwrite with a different-length value
            db.put("blobs", b"big", &big[..12345]).unwrap();
            db.commit().unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        let got = db.get("blobs", b"big").unwrap();
        assert_eq!(got.len(), 12345);
        assert!(got
            .iter()
            .enumerate()
            .all(|(i, &b)| b == (i as u32 % 251) as u8));
        assert_eq!(db.get("blobs", b"small"), Some(b"s".to_vec()));
        // compact preserves the multi-fragment record exactly
        let tmp = p.with_extension("compact.tmp");
        let mut db = db;
        db.compact(&tmp).unwrap();
        drop(db);
        let db2 = AugmemDb::open(&p).unwrap();
        let got = db2.get("blobs", b"big").unwrap();
        assert_eq!(got.len(), 12345);
        assert!(got
            .iter()
            .enumerate()
            .all(|(i, &b)| b == (i as u32 % 251) as u8));
    }

    /// BENCH: v0-style full-decode open vs v1 lazy open on a synthetic
    /// 100k-record store. Prints ms; asserts the v1 contract (<50ms) in
    /// release builds. `#[ignore]`d so normal runs stay fast:
    ///   cargo test --release --lib -- --ignored --nocapture bench
    #[test]
    #[ignore]
    fn bench_v0_full_decode_vs_v1_lazy_open_100k() {
        let p = scratch("bench100k");
        let n: u64 = 100_000;
        {
            let mut db = AugmemDb::open(&p).unwrap();
            for i in 0..n {
                db.put(
                    "bench",
                    format!("key-{i:06}").as_bytes(),
                    format!("value-{i:06}").as_bytes(),
                )
                .unwrap();
                if i % 10_000 == 9_999 {
                    db.commit().unwrap();
                }
            }
            db.commit().unwrap();
        }

        // v1 lazy open
        let t0 = std::time::Instant::now();
        let db = AugmemDb::open(&p).unwrap();
        let lazy_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t0 = std::time::Instant::now();
        let db2 = AugmemDb::open(&p).unwrap();
        let lazy_ms2 = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(db.len(), n as usize);
        assert_eq!(db2.len(), n as usize);
        // correctness spot check (also proves point reads decode the
        // target pages exactly)
        assert_eq!(
            db.get("bench", b"key-000000"),
            Some(b"value-000000".to_vec())
        );
        assert_eq!(
            db.get("bench", b"key-099999"),
            Some(b"value-099999".to_vec())
        );
        drop(db);
        drop(db2);

        // v0-style full decode of the SAME file (the open v1 replaced)
        let t0 = std::time::Instant::now();
        let map = v0_full_decode(&p);
        let v0_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(map.len(), n as usize);
        assert_eq!(
            map.get(&(String::from("bench"), b"key-050000".to_vec())),
            Some(&b"value-050000".to_vec())
        );

        let file_mb = std::fs::metadata(&p).unwrap().len() as f64 / 1024.0 / 1024.0;
        println!("\n=== augmemdb v1 bench (100k records) ===");
        println!("v0 full-decode open : {v0_ms:.1} ms");
        println!("v1 lazy open (cold) : {lazy_ms:.1} ms");
        println!("v1 lazy open (warm) : {lazy_ms2:.1} ms");
        println!("records             : {n}");
        println!("store size          : {file_mb:.1} MiB");
        println!("speedup             : {:.1}x", v0_ms / lazy_ms.max(0.001));
        if cfg!(debug_assertions) {
            println!("(debug build: the <50ms contract is asserted in release only)");
        } else {
            assert!(
                lazy_ms < 50.0,
                "v1 lazy open must be <50ms for 100k records, was {lazy_ms}ms"
            );
        }
        // reclaim the ~400MB scratch
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }
}

/// v0-style open: decode EVERY page, materialize the map. Used by the bench
/// test as the baseline (this is what AugmemDb::open did before v1; it is
/// still the recovery fallback when the superblock is unusable).
#[cfg(test)]
fn v0_full_decode(path: &Path) -> HashMap<(String, Vec<u8>), Vec<u8>> {
    let mut file = File::open(path).unwrap();
    let mut map = HashMap::new();
    let mut frag_acc: HashMap<u64, Vec<Vec<u8>>> = HashMap::new();
    let mut buf = vec![0u8; PAGE_LEN];
    loop {
        match file.read_exact(&mut buf) {
            Ok(()) => {}
            Err(_) => break,
        }
        let Some((ptype, seq, _, _, payload)) = page_decode(&buf) else {
            break;
        };
        match ptype {
            T_DATA => {
                frag_acc.entry(seq).or_default().push(payload);
            }
            T_COMMIT => {
                let cutoff = seq;
                let seqs: Vec<u64> = frag_acc.keys().copied().collect();
                for s in seqs {
                    if s < cutoff {
                        let mut blob = Vec::new();
                        if let Some(frags) = frag_acc.get(&s) {
                            for f in frags {
                                blob.extend_from_slice(f);
                            }
                        }
                        if let Some(rec) = Record::decode(&blob) {
                            map.insert((rec.table, rec.key), rec.value);
                        }
                        frag_acc.remove(&s);
                    }
                }
            }
            _ => {}
        }
    }
    map
}

/// Report from `encrypt_store()`: atomic offline migration from unencrypted v0/v1 to
/// encrypted `augmem.dbf v2` per-page AEAD.
#[derive(Debug, Clone)]
pub struct EncryptReport {
    pub live_records: usize,
    pub old_bytes: u64,
    pub new_bytes: u64,
    pub store_uuid_hex: String,
    pub kdf: &'static str,
}

/// Report from `rekey_store()`: atomic offline key rotation for an encrypted
/// `augmem.dbf v2` store (rotates KEK/KDF, `store_uuid`, DEK, and all per-page
/// nonces while preserving owner-only `0600` permissions).
#[derive(Debug, Clone)]
pub struct RekeyReport {
    pub live_records: usize,
    pub old_bytes: u64,
    pub new_bytes: u64,
    pub old_store_uuid_hex: String,
    pub new_store_uuid_hex: String,
    pub old_kdf: &'static str,
    pub new_kdf: &'static str,
    pub key_memory_locked: bool,
}

/// Report from `decrypt_store()`: atomic offline migration from an encrypted
/// `augmem.dbf v2` store back to an unencrypted `augmem.dbf v1` store while
/// preserving owner-only `0600` permissions.
#[derive(Debug, Clone)]
pub struct DecryptReport {
    pub live_records: usize,
    pub old_bytes: u64,
    pub new_bytes: u64,
    pub old_store_uuid_hex: String,
    pub old_kdf: &'static str,
    pub key_memory_locked: bool,
}

/// Open or create an exclusively locked, owner-only (`0o600`), non-symlink
/// sibling temporary file for atomic offline store rewrites (`encrypt_store`,
/// `rekey_store`, `decrypt_store`). Refuses symlinks (`O_NOFOLLOW`), tightens
/// any pre-existing stale temp file to `0o600` before truncation, and leaves
/// no leftover temp file after atomic rename.
fn create_rekey_temp_file(path: &Path, tag: &str) -> std::io::Result<(PathBuf, File)> {
    let base_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("store.mdbx");
    let tmp_name = format!("{base_name}.{tag}-{}.tmp", std::process::id());
    let tmp_path = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    if let Ok(meta) = std::fs::symlink_metadata(&tmp_path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "augmemdb: refusing symlink at temporary rekey path",
            ));
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        opts.mode(OWNER_ONLY_FILE_MODE);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let nf = opts.open(&tmp_path)?;
    nf.try_lock().map_err(std::io::Error::from)?;
    enforce_owner_only_fd(&nf)?;
    nf.set_len(0)?;
    Ok((tmp_path, nf))
}

/// Verify that `verify` contains the exact same record count and byte-for-byte
/// payload for every live `(table, key)` entry in `src` before atomic rename.
fn verify_rekey_parity(
    src: &AugmemDb,
    items: &[(String, Vec<u8>, DirEnt)],
    verify: &AugmemDb,
    op_label: &str,
) -> std::io::Result<()> {
    if verify.len() != items.len() {
        return Err(corrupt(&format!(
            "{op_label} pre-rename verification record count mismatch (expected {}, got {})",
            items.len(),
            verify.len()
        )));
    }
    for (table, key_bytes, e) in items {
        let src_rec = src.decode_matching(table, key_bytes, e)?;
        let got_val = verify.get(table, key_bytes).ok_or_else(|| {
            corrupt(&format!(
                "{op_label} pre-rename verification missing record in table '{table}'"
            ))
        })?;
        if got_val.as_slice() != src_rec.value.as_slice() {
            return Err(corrupt(&format!(
                "{op_label} pre-rename verification payload mismatch in table '{table}'"
            )));
        }
    }
    Ok(())
}

const SUPER_AEAD_PAYLOAD_MAGIC: &[u8; 16] = b"augmem.dbf v2e\0\0";
const SUPER_AEAD_PAYLOAD_LEN: usize = 104;

pub(crate) fn encode_aead_super(
    sb: &SuperBlock,
    base_gen: u64,
    delta_gen: u64,
) -> [u8; SUPER_AEAD_PAYLOAD_LEN] {
    let mut out = [0u8; SUPER_AEAD_PAYLOAD_LEN];
    out[0..16].copy_from_slice(SUPER_AEAD_PAYLOAD_MAGIC);
    out[16..24].copy_from_slice(&sb.base_start.to_le_bytes());
    out[24..32].copy_from_slice(&sb.base_end.to_le_bytes());
    out[32..40].copy_from_slice(&sb.next_seq.to_le_bytes());
    out[40..48].copy_from_slice(&sb.commits.to_le_bytes());
    let (ds, de) = sb.delta.unwrap_or((0, 0));
    out[48..56].copy_from_slice(&ds.to_le_bytes());
    out[56..64].copy_from_slice(&de.to_le_bytes());
    let (af, ap, ar) = match sb.archive {
        Some((present, rows)) => (1u64, present, rows),
        None => (0u64, 0u64, 0u64),
    };
    out[64..72].copy_from_slice(&af.to_le_bytes());
    out[72..80].copy_from_slice(&ap.to_le_bytes());
    out[80..88].copy_from_slice(&ar.to_le_bytes());
    out[88..96].copy_from_slice(&base_gen.to_le_bytes());
    out[96..104].copy_from_slice(&delta_gen.to_le_bytes());
    out
}

pub(crate) fn parse_aead_super(payload: &[u8]) -> Option<(SuperBlock, u64, u64)> {
    if payload.len() != SUPER_AEAD_PAYLOAD_LEN || &payload[0..16] != SUPER_AEAD_PAYLOAD_MAGIC {
        return None;
    }
    let u = |o: usize| u64::from_le_bytes(payload[o..o + 8].try_into().unwrap());
    let base_start = u(16);
    let base_end = u(24);
    let next_seq = u(32);
    let commits = u(40);
    let ds = u(48);
    let de = u(56);
    let delta = if ds == 0 && de == 0 {
        None
    } else {
        Some((ds, de))
    };
    let archive = match u(64) {
        0 => None,
        1 => Some((u(72), u(80))),
        _ => return None,
    };
    let base_gen = u(88);
    let delta_gen = u(96);
    Some((
        SuperBlock {
            base_start,
            base_end,
            next_seq,
            commits,
            delta,
            archive,
        },
        base_gen,
        delta_gen,
    ))
}

/// Report from compact(): what the rewrite achieved.
#[derive(Debug, Clone)]
pub struct CompactReport {
    pub live_records: usize,
    pub old_bytes: u64,
    pub new_bytes: u64,
    pub old_pages: usize,
    pub new_pages: usize,
}

// ---------------------------------------------------------------------------
// delta-write: delta-directory superblock.
//
// v1 superblock payload: b"augmem.dbf v1" + dir_start + dir_end + next_seq + commits.
// v2 superblock payload: b"augmem.dbf v2" + base_start + base_end + next_seq
//                        + commits + delta_start + delta_end.
// A DIFFERENT magic on purpose: a pre-delta-write binary must REFUSE a store whose
// newest commit lives in a delta chain (its check_operational_header rejects an
// unknown magic) instead of opening the base chain alone and truncating the
// delta-committed tail as "unacked". Rollback to an old binary therefore needs
// one `augmem fold --store P` first, which writes a full chain + v1
// superblock.
// ---------------------------------------------------------------------------
pub(crate) const SUPER_V2_MAGIC: &[u8] = b"augmem.dbf v2";

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct SuperBlock {
    pub base_start: u64,
    pub base_end: u64,
    pub next_seq: u64,
    pub commits: u64,
    pub delta: Option<(u64, u64)>,
    /// S13 v1.2: archive flag. Some((archive_present, archived_rows)) when the superblock payload
    /// carries the v1.2 extension; None for v1/v2 supers written before it (an absent flag reads as
    /// "no archive stated").
    pub archive: Option<(u64, u64)>,
}

impl SuperBlock {
    pub(crate) const EMPTY: SuperBlock = SuperBlock {
        base_start: 0,
        base_end: 0,
        next_seq: 1,
        commits: 0,
        delta: None,
        archive: None,
    };
    /// One past the last committed byte (the valid region's end).
    pub(crate) fn end(&self) -> u64 {
        match self.delta {
            Some((_, de)) => self.base_end.max(de),
            None => self.base_end,
        }
    }
}

const V1_SUPER_LEN: usize = 45;
const V2_SUPER_LEN: usize = 61;
/// S13 v1.2: v2 payload + archive_present u64 + archived_rows u64.
const V12_SUPER_LEN: usize = 77;

/// Parse a v1 or v2 superblock payload. None = v0 / foreign (caller replays).
pub(crate) fn parse_super(payload: &[u8]) -> Option<SuperBlock> {
    let u = |o: usize| u64::from_le_bytes(payload[o..o + 8].try_into().unwrap());
    if payload.len() >= V1_SUPER_LEN && &payload[..13] == b"augmem.dbf v1" {
        let (ds, de, ns, c) = super_fields(payload);
        if de < ds {
            return None;
        }
        return Some(SuperBlock {
            base_start: ds,
            base_end: de,
            next_seq: ns,
            commits: c,
            delta: None,
            archive: None,
        });
    }
    if payload.len() >= V2_SUPER_LEN && &payload[..13] == SUPER_V2_MAGIC {
        let bs = u(13);
        let be = u(21);
        let xs = u(45);
        let xe = u(53);
        if be < bs || xe < xs {
            return None;
        }
        // S13 v1.2: payloads of >= 77 bytes carry the archive extension.
        let archive = if payload.len() >= V12_SUPER_LEN {
            Some((u(61), u(69)))
        } else {
            None
        };
        return Some(SuperBlock {
            base_start: bs,
            base_end: be,
            next_seq: u(29),
            commits: u(37),
            delta: Some((xs, xe)),
            archive,
        });
    }
    None
}

pub(crate) fn super_page_v2(sb: &SuperBlock) -> Vec<u8> {
    let (xs, xe) = sb.delta.expect("v2 superblock carries a delta extent");
    let mut payload = SUPER_V2_MAGIC.to_vec();
    for v in [sb.base_start, sb.base_end, sb.next_seq, sb.commits, xs, xe] {
        payload.extend_from_slice(&v.to_le_bytes());
    }
    // S13 v1.2: archive flag rides only when stated, so a plain v2 store stays
    // byte-compatible with pre-v1.2 binaries (61-byte payload).
    if let Some((present, rows)) = sb.archive {
        payload.extend_from_slice(&present.to_le_bytes());
        payload.extend_from_slice(&rows.to_le_bytes());
    }
    page_encode(T_SUPER, 0, 0, 1, &payload)
}

/// S13 v1.2 superblock accessors: does the ON-DISK superblock state an archive?
pub(crate) fn super_archive_state(payload: &[u8]) -> Option<(u64, u64)> {
    parse_super(payload).and_then(|sb| sb.archive)
}

/// Read one T_DIR chain [start, end) and hand every entry to `f` in order.
/// A CRC/AEAD failure or a non-DIR page inside the extent is refused (committed
/// metadata is corrupt) -- the same rule open_v1 always applied.
pub(crate) fn read_dir_chain(
    file: &mut File,
    start: u64,
    end: u64,
    f: &mut dyn FnMut(String, Vec<u8>, DirEnt),
) -> std::io::Result<()> {
    read_dir_chain_with_cipher(file, start, end, None, None, f)
}

pub(crate) fn read_dir_chain_with_cipher(
    file: &mut File,
    start: u64,
    end: u64,
    cipher: Option<&PageCipher>,
    expected_gen: Option<u64>,
    f: &mut dyn FnMut(String, Vec<u8>, DirEnt),
) -> std::io::Result<()> {
    // page 0 is always the superblock, never a T_DIR page.
    // base_start == 0 is the sentinel append_dir_chain returns for an EMPTY
    // directory, but open_replay_and_upgrade/commit still record the extent
    // end, so an empty store's 2nd open wrote (0, 4096) and its 3rd open read
    // the superblock as a "directory" and refused. An extent starting at 0 is
    // an empty chain (this also reopens files already written that way).
    if start == 0 {
        return Ok(());
    }
    if start < PAGE_LEN as u64 || !start.is_multiple_of(PAGE_LEN as u64) {
        return Err(corrupt("directory extent is not page-aligned"));
    }
    if end < start {
        return Err(corrupt("directory extent end precedes start"));
    }
    let mut buf = vec![0u8; PAGE_LEN];
    let mut off = start;
    while off < end {
        file.seek(SeekFrom::Start(off))?;
        file.read_exact(&mut buf)
            .map_err(|_| corrupt("directory chain is short"))?;
        let (ptype, payload) = if let Some(c) = cipher {
            let page_id = off / PAGE_LEN as u64;
            let (pt, _, _, _, pl) = c.open_page(page_id, expected_gen, &buf)?;
            (pt, pl)
        } else {
            let Some((pt, _, _, _, pl)) = page_decode(&buf) else {
                return Err(corrupt("directory page failed CRC"));
            };
            (pt, pl)
        };
        if ptype != T_DIR {
            return Err(corrupt("directory extent holds a non-directory page"));
        }
        let mut cur = 0usize;
        let encrypted = cipher.is_some();
        while let Some((table, key, e, consumed)) = entry_at_with_mode(&payload, cur, encrypted) {
            cur += consumed;
            f(table, key, e);
        }
        off = off
            .checked_add(PAGE_LEN as u64)
            .ok_or_else(|| corrupt("directory extent offset overflow"))?;
    }
    Ok(())
}

impl AugmemDb {
    /// v0.2.0: Offline atomic migration from an existing unencrypted v0/v1/delta-v2
    /// `store.mdbx` to an encrypted `augmem.dbf v2` per-page AEAD `store.mdbx`.
    /// - Acquires the exclusive writer lock (fails with `WouldBlock` if the engine is running).
    /// - Refuses if the store is already encrypted (`AlreadyExists`).
    /// - Writes every live record encrypted to a sibling temp file, fsyncs, atomically renames
    ///   over `path`, and fsyncs the parent directory. On any failure before rename, removes the
    ///   temp file and leaves the original store untouched.
    pub fn encrypt_store(path: &Path, key: &KeySource) -> std::io::Result<EncryptReport> {
        // Quick header check before open() so already-encrypted stores report a clear error.
        {
            let mut probe = open_regular_nofollow_ro(path)?;
            let mut hdr = [0u8; 4];
            if probe.read_exact(&mut hdr).is_ok() && hdr == MAGIC_AEAD {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "augmemdb: store is already encrypted (augmem.dbf v2)",
                ));
            }
        }
        let src = Self::open(path)?;
        let old_bytes = src.tail.max(src.file.metadata()?.len());
        let mut items: Vec<(String, Vec<u8>, DirEnt)> = src
            .dir
            .iter()
            .map(|((t, k), e)| (t.clone(), k.clone(), *e))
            .collect();
        items.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

        let target_mode = preserved_owner_mode_of(&src.file)?;
        let (tmp_path, mut nf) = create_rekey_temp_file(path, "encrypt")?;
        let res = (|| -> std::io::Result<EncryptReport> {
            let cipher = PageCipher::create_new(key)?;
            let init_sb =
                cipher.seal_superblock(1, &encode_aead_super(&SuperBlock::EMPTY, 0, 0))?;
            nf.write_all(&init_sb)?;

            let gen: u64 = 2;
            let mut next_page: u64 = 1;
            let mut new_dir: HashMap<(String, Vec<u8>), DirEnt> = HashMap::new();
            let mut seq: u64 = 1;
            for (table, key_bytes, e) in &items {
                let rec = src.decode_matching(table, key_bytes, e)?;
                let blob = Zeroizing::new(rec.encode());
                let nfrags = u16::try_from(blob.len().div_ceil(USABLE_ENC).max(1))
                    .map_err(|_| corrupt("v2: record too large for a u16 fragment count"))?;
                let page_idx = u32::try_from(next_page)
                    .map_err(|_| corrupt("v2: encrypt page index space exhausted"))?;
                let seq_u32 =
                    u32::try_from(seq).map_err(|_| corrupt("v2: encrypt seq space exhausted"))?;
                for chunk in blob.chunks(USABLE_ENC) {
                    let p = cipher.seal_page(next_page, gen, T_DATA, seq, 0, chunk)?;
                    nf.write_all(&p)?;
                    next_page += 1;
                }
                new_dir.insert(
                    (rec.table, rec.key),
                    DirEnt {
                        page: page_idx,
                        nfrags,
                        seq: seq_u32,
                        page_gen: gen,
                    },
                );
                seq += 1;
            }
            let cp = cipher.seal_page(next_page, gen, T_COMMIT, seq, 0, &seq.to_le_bytes())?;
            nf.write_all(&cp)?;
            let commit_at = nf.metadata()?.len();
            let dir_start = Self::append_dir_chain_with_cipher(
                &mut nf,
                &new_dir,
                commit_at,
                Some(&cipher),
                gen,
            )?;
            let new_end = nf.metadata()?.len();
            let base_gen = if dir_start > 0 { gen } else { 0 };
            let meta = SuperBlock {
                base_start: dir_start,
                base_end: new_end,
                next_seq: seq + 1,
                commits: 1,
                delta: None,
                archive: src.archive_state,
            };
            let sb = cipher.seal_superblock(gen, &encode_aead_super(&meta, base_gen, 0))?;
            nf.seek(SeekFrom::Start(0))?;
            nf.write_all(&sb)?;
            set_fd_mode(&nf, target_mode)?;
            nf.sync_all()?;

            let new_bytes = nf.metadata()?.len();
            let live_records = new_dir.len();
            // Pre-rename read-back verification: full byte-for-byte record parity
            // AND fail-closed verification that unencrypted open is rejected.
            if Self::open_readonly_with_key(&tmp_path, None).is_ok() {
                return Err(corrupt(
                    "encrypt-store pre-rename verification unexpectedly opened without key",
                ));
            }
            let verify = Self::open_readonly_with_key(&tmp_path, Some(key))?;
            verify_rekey_parity(&src, &items, &verify, "encrypt-store")?;
            drop(verify);

            std::fs::rename(&tmp_path, path)?;
            Self::sync_parent_dir(path)?;
            drop(nf);
            drop(src);

            Ok(EncryptReport {
                live_records,
                old_bytes,
                new_bytes,
                store_uuid_hex: cipher.store_uuid_hex(),
                kdf: key.kdf_name(),
            })
        })();

        if res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        res
    }

    /// Read-only preflight check that `path` is an unencrypted v0/v1 store and
    /// not exclusively locked (used before generating a new key file in
    /// `augmem rekey --from-plaintext --generate-new-key` so bad targets leave
    /// no stray key file).
    pub fn verify_plaintext_source(path: &Path) -> std::io::Result<()> {
        let mut probe = open_regular_nofollow_ro(path)?;
        probe.try_lock_shared().map_err(std::io::Error::from)?;
        let mut hdr = [0u8; 4];
        if probe.read_exact(&mut hdr).is_ok() && hdr == MAGIC_AEAD {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "augmemdb: store is already encrypted (augmem.dbf v2)",
            ));
        }
        Ok(())
    }

    /// Read-only preflight check that `path` is an encrypted `augmem.dbf v2` store
    /// and `old_key` authenticates page 0 (used before generating a new key file
    /// in `augmem rekey --generate-new-key` so bad credentials leave no stray key).
    pub fn verify_rekey_source(path: &Path, old_key: &KeySource) -> std::io::Result<()> {
        let mut probe = open_regular_nofollow_ro(path)?;
        probe.try_lock_shared().map_err(std::io::Error::from)?;
        let mut page0 = [0u8; PAGE_LEN];
        probe.read_exact(&mut page0).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "augmemdb: store is too short or not encrypted (augmem.dbf v2); use augmem encrypt-store for unencrypted stores",
            )
        })?;
        if page0[0..4] != MAGIC_AEAD {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "augmemdb: store is not encrypted (augmem.dbf v2); use augmem encrypt-store for unencrypted stores",
            ));
        }
        let _ = PageCipher::open_superblock(&page0, old_key)?;
        Ok(())
    }

    /// Offline atomic key rotation for an existing encrypted `augmem.dbf v2` store:
    /// - Refuses unencrypted v0/v1 stores (`InvalidData`), wrong `old_key` (`PermissionDenied`),
    ///   and live running engines (`WouldBlock` via exclusive writer lock).
    /// - Rotates KEK/KDF, `store_uuid`, 256-bit DEK, wrap nonce, and every page's 192-bit nonce
    ///   into a locked `0600` sibling temp file (`preserved_owner_mode_of`, never widening > 0600).
    /// - Fsyncs the replacement file, atomically renames over `path`, fsyncs the parent dir, and
    ///   re-opens read-only with `new_key` to verify record-count parity.
    /// - On any failure prior to rename, removes the temp file and leaves `path` byte-identical.
    pub fn rekey_store(
        path: &Path,
        old_key: &KeySource,
        new_key: &KeySource,
    ) -> std::io::Result<RekeyReport> {
        {
            let mut probe = open_regular_nofollow_ro(path)?;
            let mut hdr = [0u8; 4];
            if probe.read_exact(&mut hdr).is_err() || hdr != MAGIC_AEAD {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "augmemdb: store is not encrypted (augmem.dbf v2); use augmem encrypt-store for unencrypted stores",
                ));
            }
        }
        let src = Self::open_with_key(path, Some(old_key))?;
        let old_cipher = src.cipher.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "augmemdb: store did not open with an active AEAD cipher",
            )
        })?;
        let old_store_uuid_hex = old_cipher.store_uuid_hex();
        let old_kdf = old_cipher.kdf_name();
        let old_bytes = src.tail.max(src.file.metadata()?.len());
        let mut items: Vec<(String, Vec<u8>, DirEnt)> = src
            .dir
            .iter()
            .map(|((t, k), e)| (t.clone(), k.clone(), *e))
            .collect();
        items.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

        let target_mode = preserved_owner_mode_of(&src.file)?;
        let (tmp_path, mut nf) = create_rekey_temp_file(path, "rekey")?;
        let res = (|| -> std::io::Result<RekeyReport> {
            let cipher = PageCipher::create_new(new_key)?;
            let key_memory_locked = cipher.key_memory_locked();
            let init_sb =
                cipher.seal_superblock(1, &encode_aead_super(&SuperBlock::EMPTY, 0, 0))?;
            nf.write_all(&init_sb)?;

            let gen: u64 = 2;
            let mut next_page: u64 = 1;
            let mut new_dir: HashMap<(String, Vec<u8>), DirEnt> = HashMap::new();
            let mut seq: u64 = 1;
            for (table, key_bytes, e) in &items {
                let rec = src.decode_matching(table, key_bytes, e)?;
                let blob = Zeroizing::new(rec.encode());
                let nfrags = u16::try_from(blob.len().div_ceil(USABLE_ENC).max(1))
                    .map_err(|_| corrupt("v2: record too large for a u16 fragment count"))?;
                let page_idx = u32::try_from(next_page)
                    .map_err(|_| corrupt("v2: encrypt page index space exhausted"))?;
                let seq_u32 =
                    u32::try_from(seq).map_err(|_| corrupt("v2: encrypt seq space exhausted"))?;
                for chunk in blob.chunks(USABLE_ENC) {
                    let p = cipher.seal_page(next_page, gen, T_DATA, seq, 0, chunk)?;
                    nf.write_all(&p)?;
                    next_page += 1;
                }
                new_dir.insert(
                    (rec.table, rec.key),
                    DirEnt {
                        page: page_idx,
                        nfrags,
                        seq: seq_u32,
                        page_gen: gen,
                    },
                );
                seq += 1;
            }
            let cp = cipher.seal_page(next_page, gen, T_COMMIT, seq, 0, &seq.to_le_bytes())?;
            nf.write_all(&cp)?;
            let commit_at = nf.metadata()?.len();
            let dir_start = Self::append_dir_chain_with_cipher(
                &mut nf,
                &new_dir,
                commit_at,
                Some(&cipher),
                gen,
            )?;
            let new_end = nf.metadata()?.len();
            let base_gen = if dir_start > 0 { gen } else { 0 };
            let meta = SuperBlock {
                base_start: dir_start,
                base_end: new_end,
                next_seq: seq + 1,
                commits: 1,
                delta: None,
                archive: src.archive_state,
            };
            let sb = cipher.seal_superblock(gen, &encode_aead_super(&meta, base_gen, 0))?;
            nf.seek(SeekFrom::Start(0))?;
            nf.write_all(&sb)?;
            set_fd_mode(&nf, target_mode)?;
            nf.sync_all()?;

            let new_bytes = nf.metadata()?.len();
            let live_records = new_dir.len();
            let new_store_uuid_hex = cipher.store_uuid_hex();
            if new_store_uuid_hex == old_store_uuid_hex {
                return Err(corrupt("rekey failed to rotate store_uuid"));
            }
            // Pre-rename read-back verification: full byte-for-byte record parity
            // with `new_key` so a corrupt temp file can never overwrite `path`.
            let verify = Self::open_readonly_with_key(&tmp_path, Some(new_key))?;
            verify_rekey_parity(&src, &items, &verify, "rekey")?;
            drop(verify);

            std::fs::rename(&tmp_path, path)?;
            Self::sync_parent_dir(path)?;
            drop(nf);
            drop(src);

            Ok(RekeyReport {
                live_records,
                old_bytes,
                new_bytes,
                old_store_uuid_hex,
                new_store_uuid_hex,
                old_kdf,
                new_kdf: new_key.kdf_name(),
                key_memory_locked,
            })
        })();

        if res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        res
    }

    /// Offline atomic migration from an encrypted `augmem.dbf v2` store back to
    /// an unencrypted `augmem.dbf v1` store (`augmem rekey --to-plaintext`):
    /// - Refuses unencrypted stores (`InvalidData`), wrong `old_key` (`PermissionDenied`),
    ///   and live running engines (`WouldBlock` via exclusive writer lock).
    /// - Rewrites every live record into a locked `0600` non-symlink sibling temp file
    ///   (`preserved_owner_mode_of`, never widening > 0600), fsyncs, runs full byte-for-byte
    ///   pre-rename verification, atomically renames over `path`, and fsyncs the parent dir.
    /// - On any failure prior to rename, removes the temp file and leaves `path` byte-identical.
    pub fn decrypt_store(path: &Path, old_key: &KeySource) -> std::io::Result<DecryptReport> {
        {
            let mut probe = open_regular_nofollow_ro(path)?;
            let mut hdr = [0u8; 4];
            if probe.read_exact(&mut hdr).is_err() || hdr != MAGIC_AEAD {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "augmemdb: store is not encrypted (augmem.dbf v2)",
                ));
            }
        }
        let src = Self::open_with_key(path, Some(old_key))?;
        let old_cipher = src.cipher.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "augmemdb: store did not open with an active AEAD cipher",
            )
        })?;
        let old_store_uuid_hex = old_cipher.store_uuid_hex();
        let old_kdf = old_cipher.kdf_name();
        let key_memory_locked = old_cipher.key_memory_locked();
        let old_bytes = src.tail.max(src.file.metadata()?.len());
        let mut items: Vec<(String, Vec<u8>, DirEnt)> = src
            .dir
            .iter()
            .map(|((t, k), e)| (t.clone(), k.clone(), *e))
            .collect();
        items.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));

        let target_mode = preserved_owner_mode_of(&src.file)?;
        let (tmp_path, mut nf) = create_rekey_temp_file(path, "decrypt")?;
        let res = (|| -> std::io::Result<DecryptReport> {
            let usable = PAGE_LEN - 32;
            let init_sb = super_page(0, 0, 1, 0);
            nf.write_all(&init_sb)?;

            let mut next_page: u64 = 1;
            let mut new_dir: HashMap<(String, Vec<u8>), DirEnt> = HashMap::new();
            let mut seq: u64 = 1;
            for (table, key_bytes, e) in &items {
                let rec = src.decode_matching(table, key_bytes, e)?;
                let blob = Zeroizing::new(rec.encode());
                let nfrags = u16::try_from(blob.len().div_ceil(usable).max(1))
                    .map_err(|_| corrupt("v1: record too large for a u16 fragment count"))?;
                let page_idx = u32::try_from(next_page)
                    .map_err(|_| corrupt("v1: decrypt page index space exhausted"))?;
                let seq_u32 =
                    u32::try_from(seq).map_err(|_| corrupt("v1: decrypt seq space exhausted"))?;
                for chunk in blob.chunks(usable) {
                    let p =
                        Self::encode_page_at(None, next_page, 0, T_DATA, seq, 0, nfrags, chunk)?;
                    nf.write_all(&p)?;
                    next_page += 1;
                }
                new_dir.insert(
                    (rec.table, rec.key),
                    DirEnt {
                        page: page_idx,
                        nfrags,
                        seq: seq_u32,
                        page_gen: 0,
                    },
                );
                seq += 1;
            }
            let cp =
                Self::encode_page_at(None, next_page, 0, T_COMMIT, seq, 0, 0, &seq.to_le_bytes())?;
            nf.write_all(&cp)?;
            let commit_at = nf.metadata()?.len();
            let dir_start =
                Self::append_dir_chain_with_cipher(&mut nf, &new_dir, commit_at, None, 0)?;
            let new_end = nf.metadata()?.len();
            let sb = super_page(dir_start, new_end, seq + 1, 1);
            nf.seek(SeekFrom::Start(0))?;
            nf.write_all(&sb)?;
            set_fd_mode(&nf, target_mode)?;
            nf.sync_all()?;

            let new_bytes = nf.metadata()?.len();
            let live_records = new_dir.len();
            // Pre-rename read-back verification: full byte-for-byte record parity
            // AND fail-closed verification that `old_key` no longer opens the plaintext file.
            if Self::open_readonly_with_key(&tmp_path, Some(old_key)).is_ok() {
                return Err(corrupt(
                    "decrypt-store pre-rename verification unexpectedly opened with old key",
                ));
            }
            let verify = Self::open_readonly_with_key(&tmp_path, None)?;
            verify_rekey_parity(&src, &items, &verify, "decrypt-store")?;
            drop(verify);

            std::fs::rename(&tmp_path, path)?;
            Self::sync_parent_dir(path)?;
            drop(nf);
            drop(src);

            Ok(DecryptReport {
                live_records,
                old_bytes,
                new_bytes,
                old_store_uuid_hex,
                old_kdf,
                key_memory_locked,
            })
        })();

        if res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        res
    }

    /// delta-write: drop everything staged since the last seal. `put`/`del`
    /// update the in-memory directory immediately, so a live batch that fails
    /// between its first put and its commit would otherwise leave readers in
    /// THIS process seeing rows that are not durable. Reopening from the
    /// sealed superblock truncates the unacked tail on disk and rebuilds the
    /// directory from committed metadata only.
    pub fn discard_staged(&mut self) -> std::io::Result<()> {
        // DB2/D1: open_locked may truncate, replay-upgrade and rewrite page 0. A poisoned
        // handle's durable state is unknown (a failed fsync may have dropped dirty pages),
        // so it must not write anything: its staged rows stay in memory until the restart
        // that poison demands. Poison is never cleared here.
        if self.health.poisoned {
            return Ok(());
        }
        let fresh =
            Self::open_locked_with_cipher(&self.path, self.file.try_clone()?, self.cipher.clone())?;
        self.file = fresh.file;
        self.dir = fresh.dir;
        self.next_seq = fresh.next_seq;
        self.commit_end = fresh.commit_end;
        self.dir_start = fresh.dir_start;
        self.commits = fresh.commits;
        self.tail = fresh.tail;
        self.base_end = fresh.base_end;
        self.delta = fresh.delta;
        self.generation = fresh.generation;
        self.base_gen = fresh.base_gen;
        self.delta_gen = fresh.delta_gen;
        Ok(())
    }

    /// FOLD: write a full directory chain + v1 superblock, so a
    /// pre-delta-write binary can open the store (rollback path). No-op cost
    /// beyond one full commit when there is no delta.
    pub fn fold(&mut self) -> std::io::Result<()> {
        self.commit()
    }

    /// L15: WouldBlock-aware open. `open()` takes a NON-BLOCKING exclusive flock
    /// and fails at once with `WouldBlock` while another writer holds it; that is
    /// this format's only "database is busy" condition. A restarting service
    /// routinely races its predecessor's shutdown, so retry ONLY that kind, with
    /// capped exponential backoff, until `wait` elapses. Every other error
    /// (NotFound, InvalidData, PermissionDenied) is permanent and returned at
    /// once. `wait == 0` behaves exactly like `open()`.
    pub fn open_wait(path: &Path, wait: std::time::Duration) -> std::io::Result<AugmemDb> {
        Self::open_wait_with_key(path, wait, None)
    }

    /// v0.2.0: `open_wait` with optional per-page AEAD key material.
    pub fn open_wait_with_key(
        path: &Path,
        wait: std::time::Duration,
        key: Option<&KeySource>,
    ) -> std::io::Result<AugmemDb> {
        let deadline = std::time::Instant::now() + wait;
        let mut backoff = std::time::Duration::from_millis(10);
        loop {
            match Self::open_with_key(path, key) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        return Err(e);
                    }
                    std::thread::sleep(backoff.min(deadline - now));
                    backoff = (backoff * 2).min(std::time::Duration::from_millis(250));
                }
                other => return other,
            }
        }
    }

    /// L15: true once a failed fsync / superblock write made this handle's
    /// durable state unknown. Writes are refused until the process restarts.
    pub fn is_poisoned(&self) -> bool {
        self.health.poisoned
    }

    fn ensure_healthy(&self) -> std::io::Result<()> {
        if self.health.poisoned {
            return Err(std::io::Error::other(
                "augmemdb: write path poisoned by a failed fsync or superblock write; restart to re-read durable state",
            ));
        }
        Ok(())
    }

    /// L15: rewind a failed commit. Drops the COMMIT page and any partial
    /// directory chain so the next attempt appends at the staged tail and no
    /// stale (possibly torn) page can fall inside a later sealed extent. Staged
    /// data pages before `pre_tail` are kept, so the caller may retry the commit.
    /// A poisoned handle is left untouched: its on-disk state is unknown.
    fn abort_commit(&mut self, pre_tail: u64) {
        if self.health.poisoned {
            return;
        }
        let _ = self.file.set_len(pre_tail);
        self.tail = pre_tail;
    }

    /// L15: the durability barrier. Everything the superblock is about to name
    /// (data, COMMIT page, directory chain) must be on disk BEFORE page 0 is
    /// rewritten. `end` is where the chain write stopped; trailing stale bytes
    /// are cut. A failed sync poisons the handle.
    fn seal_barrier(&mut self, end: u64) -> std::io::Result<()> {
        self.fault(FaultOp::SetLen)?;
        if self.file.metadata()?.len() > end {
            self.file.set_len(end)?;
        }
        if let Err(e) = self
            .fault(FaultOp::BarrierSync)
            .and_then(|_| self.file.sync_data())
        {
            self.health.poisoned = true;
            return Err(e);
        }
        Ok(())
    }

    /// L15: write the in-place superblock and fsync it (the ack point). A failure
    /// here can leave page 0 torn or the kernel having dropped dirty pages after a
    /// failed fsync, so a retry cannot be trusted: poison instead of retrying.
    fn seal_write(&mut self, sb: &[u8]) -> std::io::Result<()> {
        if let Err(e) = self.fault_write(FaultOp::SbWrite, sb) {
            self.health.poisoned = true;
            return Err(e);
        }
        if let Err(e) = self
            .fault(FaultOp::SbSync)
            .and_then(|_| self.file.sync_all())
        {
            self.health.poisoned = true;
            return Err(e);
        }
        Ok(())
    }

    /// DB2 (test builds): record the op and fail it when the plan says so.
    #[cfg(test)]
    fn fault(&mut self, op: FaultOp) -> std::io::Result<()> {
        self.health.plan.log.push(op);
        if let Some((f, n)) = self.health.plan.fail {
            if f == op {
                if n <= 1 {
                    self.health.plan.fail = None;
                    return Err(std::io::Error::other(format!("injected {op:?}")));
                }
                self.health.plan.fail = Some((f, n - 1));
            }
        }
        Ok(())
    }

    /// DB2 (test builds): like `fault`, and with `partial` set persists the first
    /// half of the buffer before failing (a torn page).
    #[cfg(test)]
    fn fault_write(&mut self, op: FaultOp, buf: &[u8]) -> std::io::Result<()> {
        let partial = self.health.plan.partial;
        if let Err(e) = self.fault(op) {
            if partial {
                let _ = self.file.write_all(&buf[..buf.len() / 2]);
            }
            return Err(e);
        }
        self.file.write_all(buf)
    }

    #[cfg(not(test))]
    #[inline(always)]
    fn fault(&mut self, _op: FaultOp) -> std::io::Result<()> {
        Ok(())
    }

    #[cfg(not(test))]
    #[inline(always)]
    fn fault_write(&mut self, _op: FaultOp, buf: &[u8]) -> std::io::Result<()> {
        self.file.write_all(buf)
    }

    /// Persist a newly created directory entry before acknowledging durability.
    /// Unsupported or denied directory fsync is an error, never a durable ACK.
    ///
    /// Unix keeps `File::open` + `sync_all`. On Windows that open fails with
    /// ERROR_ACCESS_DENIED (os error 5): `CreateFile` on a directory requires
    /// `FILE_FLAG_BACKUP_SEMANTICS` (`0x02000000`). `FlushFileBuffers`
    /// (`sync_all`) then requires write access on the handle; a read-only
    /// directory handle opens and the flush fails with the same access-denied
    /// error. Both failures stay errors.
    pub(crate) fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt;
            /// `FILE_FLAG_BACKUP_SEMANTICS`. Required to obtain a directory handle.
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            OpenOptions::new()
                .write(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(parent)?
                .sync_all()
        }
        #[cfg(not(target_os = "windows"))]
        {
            fsync_dir_nofollow(parent)
        }
    }

    /// delta-write telemetry: (base_end, valid end, delta entries, commits).
    pub fn extent_info(&self) -> (u64, u64, usize, u64) {
        (
            self.base_end,
            self.commit_end,
            self.delta.len(),
            self.commits,
        )
    }
}

// ---------------------------------------------------------------------------
// delta-write tests: the delta directory (durability, crash, cross-process view).
// ---------------------------------------------------------------------------
#[cfg(test)]
mod v2write1_delta_tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".testtmp/v2write1-augmemdb")
            .join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("store.mdbx")
    }

    fn seed(p: &Path, n: u64) {
        let mut db = AugmemDb::open(p).unwrap();
        for i in 0..n {
            db.put(
                "nodes",
                &i.to_be_bytes(),
                format!("base row {i}").as_bytes(),
            )
            .unwrap();
        }
        db.commit().unwrap();
    }

    #[test]
    fn delta_commit_survives_reopen_and_writes_only_the_delta() {
        let p = scratch("reopen");
        seed(&p, 2000);
        let base_len = std::fs::metadata(&p).unwrap().len();
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("nodes", &5000u64.to_be_bytes(), b"new one").unwrap();
            db.commit_delta(1000).unwrap();
            db.put("nodes", &5001u64.to_be_bytes(), b"new two").unwrap();
            db.put("nodes", &7u64.to_be_bytes(), b"overwritten seven")
                .unwrap();
            db.commit_delta(1000).unwrap();
        }
        let grew = std::fs::metadata(&p).unwrap().len() - base_len;
        // 2 commits x (1 data page per row + COMMIT page + a 1-page delta
        // chain) -- nowhere near two full 2000-entry chains (~14 pages each).
        assert!(
            grew <= 9 * PAGE_LEN as u64,
            "delta commits wrote {grew} bytes"
        );
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(
            db.get("nodes", &5000u64.to_be_bytes()),
            Some(b"new one".to_vec())
        );
        assert_eq!(
            db.get("nodes", &5001u64.to_be_bytes()),
            Some(b"new two".to_vec())
        );
        assert_eq!(
            db.get("nodes", &7u64.to_be_bytes()),
            Some(b"overwritten seven".to_vec())
        );
        assert_eq!(
            db.get("nodes", &8u64.to_be_bytes()),
            Some(b"base row 8".to_vec())
        );
        assert_eq!(db.count_of("nodes"), 2002);
        let (_, _, delta, _) = db.extent_info();
        assert_eq!(delta, 3, "cumulative delta carries every change since base");
    }

    #[test]
    fn delete_in_a_delta_commit_stays_deleted_after_reopen() {
        let p = scratch("delete");
        seed(&p, 10);
        {
            let mut db = AugmemDb::open(&p).unwrap();
            assert!(db.del("nodes", &3u64.to_be_bytes()).unwrap());
            db.commit_delta(1000).unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("nodes", &3u64.to_be_bytes()), None);
        assert_eq!(db.count_of("nodes"), 9);
    }

    #[test]
    fn crash_before_the_seal_leaves_no_half_batch() {
        let p = scratch("crash");
        seed(&p, 50);
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("nodes", &100u64.to_be_bytes(), b"committed")
                .unwrap();
            db.commit_delta(1000).unwrap();
            // A second batch is staged (data pages on disk) but never sealed:
            // this is exactly the state a kill -9 mid-batch leaves behind.
            db.put("nodes", &101u64.to_be_bytes(), b"torn A").unwrap();
            db.put("nodes", &102u64.to_be_bytes(), &[7u8; 9000])
                .unwrap();
            // drop without commit = process death
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(
            db.get("nodes", &100u64.to_be_bytes()),
            Some(b"committed".to_vec())
        );
        assert_eq!(
            db.get("nodes", &101u64.to_be_bytes()),
            None,
            "unsealed row visible"
        );
        assert_eq!(
            db.get("nodes", &102u64.to_be_bytes()),
            None,
            "unsealed row visible"
        );
        assert_eq!(db.count_of("nodes"), 51);
        // and the torn tail was physically truncated back to the seal
        let (_, end, _, _) = db.extent_info();
        assert_eq!(std::fs::metadata(&p).unwrap().len(), end);
    }

    #[test]
    fn a_torn_superblock_write_keeps_the_previous_seal() {
        // Crash AFTER the delta chain is appended but BEFORE the new superblock
        // is written: the old superblock still points at the old extent, so
        // the new chain is an unacked tail.
        let p = scratch("torn-sb");
        seed(&p, 20);
        let before = std::fs::read(&p).unwrap();
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("nodes", &500u64.to_be_bytes(), b"x").unwrap();
            db.commit_delta(1000).unwrap();
        }
        // restore the OLD superblock page only (simulates the torn final write)
        let mut after = std::fs::read(&p).unwrap();
        after[..PAGE_LEN].copy_from_slice(&before[..PAGE_LEN]);
        std::fs::write(&p, &after).unwrap();
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("nodes", &500u64.to_be_bytes()), None);
        assert_eq!(db.count_of("nodes"), 20);
    }

    #[test]
    fn full_commit_rebases_and_clears_the_delta() {
        let p = scratch("rebase");
        seed(&p, 10);
        let mut db = AugmemDb::open(&p).unwrap();
        db.put("nodes", &11u64.to_be_bytes(), b"a").unwrap();
        db.commit_delta(1000).unwrap();
        assert_eq!(db.extent_info().2, 1);
        db.fold().unwrap();
        assert_eq!(db.extent_info().2, 0);
        drop(db);
        // after a fold the superblock is v1 again: an old binary can open it
        let mut f = File::open(&p).unwrap();
        let mut page = vec![0u8; PAGE_LEN];
        f.read_exact(&mut page).unwrap();
        let (_, _, _, _, payload) = page_decode(&page).unwrap();
        assert!(payload.starts_with(b"augmem.dbf v1"));
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("nodes", &11u64.to_be_bytes()), Some(b"a".to_vec()));
    }

    #[test]
    fn delta_over_the_cap_falls_back_to_a_full_commit() {
        let p = scratch("cap");
        seed(&p, 10);
        let mut db = AugmemDb::open(&p).unwrap();
        for i in 100..110u64 {
            db.put("nodes", &i.to_be_bytes(), b"z").unwrap();
        }
        db.commit_delta(5).unwrap(); // 10 > 5 -> full commit
        assert_eq!(db.extent_info().2, 0);
        drop(db);
        assert_eq!(AugmemDb::open(&p).unwrap().count_of("nodes"), 20);
    }

    #[test]
    fn a_reader_process_view_adopts_delta_commits_via_refresh() {
        let p = scratch("refresh");
        seed(&p, 30);
        let mut reader = AugmemDb::open_readonly(&p).unwrap();
        {
            let mut w = AugmemDb::open(&p).unwrap();
            w.put("nodes", &900u64.to_be_bytes(), b"from writer")
                .unwrap();
            w.commit_delta(1000).unwrap();
        }
        assert_eq!(reader.get("nodes", &900u64.to_be_bytes()), None);
        assert_eq!(reader.refresh().unwrap(), 1);
        assert_eq!(
            reader.get("nodes", &900u64.to_be_bytes()),
            Some(b"from writer".to_vec())
        );
        assert_eq!(reader.count_of("nodes"), 31);
    }

    #[test]
    fn discard_staged_reverts_to_the_last_seal() {
        let p = scratch("discard");
        seed(&p, 5);
        let mut db = AugmemDb::open(&p).unwrap();
        db.put("nodes", &50u64.to_be_bytes(), b"keep").unwrap();
        db.commit_delta(1000).unwrap();
        db.put("nodes", &51u64.to_be_bytes(), b"drop me").unwrap();
        assert!(db.get("nodes", &51u64.to_be_bytes()).is_some());
        db.discard_staged().unwrap();
        assert_eq!(db.get("nodes", &51u64.to_be_bytes()), None);
        assert_eq!(
            db.get("nodes", &50u64.to_be_bytes()),
            Some(b"keep".to_vec())
        );
        // and the delta survived the discard (it is part of the sealed state)
        assert_eq!(db.extent_info().2, 1);
    }

    #[test]
    fn a_v2_superblock_is_refused_by_a_v1_only_reader() {
        // The old binary's header check accepts only "augmem.dbf v0"/"v1"; the
        // v2 magic must differ in those 13 bytes so it REFUSES instead of
        // opening the base chain and truncating delta commits as a tail.
        assert_ne!(SUPER_V2_MAGIC, b"augmem.dbf v1");
        assert_ne!(SUPER_V2_MAGIC, b"augmem.dbf v0");
        assert_eq!(SUPER_V2_MAGIC.len(), 13);
    }
}

#[cfg(test)]
mod v2write1_fresh_store_test {
    use super::*;
    #[test]
    fn first_commit_on_a_fresh_store_is_full_even_via_commit_delta() {
        let d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".testtmp/v2write1-augmemdb/fresh");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("store.mdbx");
        {
            let mut db = AugmemDb::open(&p).unwrap();
            db.put("nodes", b"a", b"1").unwrap();
            db.commit_delta(1000).unwrap();
            db.put("nodes", b"b", b"2").unwrap();
            db.commit_delta(1000).unwrap();
        }
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("nodes", b"a"), Some(b"1".to_vec()));
        assert_eq!(db.get("nodes", b"b"), Some(b"2".to_vec()));
    }
}

#[cfg(test)]
mod writer_exclusion_tests {
    use super::*;
    #[test]
    fn wrong_identity_is_refused_by_all_read_paths_and_compaction() {
        let root = std::env::temp_dir().join(format!("augmem-identity-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join("store.mdbx");
        let mut db = AugmemDb::open(&p).unwrap();
        db.put("nodes", b"a", b"A").unwrap();
        db.put("nodes", b"b", b"B").unwrap();
        db.commit().unwrap();
        let wrong = db.dir[&("nodes".to_owned(), b"b".to_vec())];
        db.dir.insert(("nodes".to_owned(), b"a".to_vec()), wrong);
        assert_eq!(db.get("nodes", b"a"), None);
        assert_eq!(db.rows_of("nodes"), vec![(b"b".to_vec(), b"B".to_vec())]);
        let mut n = 0;
        db.for_each_row_sorted("nodes", &mut |_, _| {
            n += 1;
            true
        });
        assert_eq!(n, 1);
        assert_eq!(db.undecodable_entries("nodes").len(), 1);
        assert!(db.compact(&root.join("bad.tmp")).is_err());
        assert_eq!(db.get("nodes", b"b"), Some(b"B".to_vec()));
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn second_writer_cannot_truncate_staged_batch_and_drop_releases_lock() {
        let root = std::env::temp_dir().join(format!("augmem-writer-lock-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join("store.mdbx");
        let mut db = AugmemDb::open(&p).unwrap();
        db.put("nodes", b"base", b"committed").unwrap();
        db.commit().unwrap();
        for i in 0u64..5249 {
            db.put("nodes", &i.to_be_bytes(), b"staged").unwrap();
        }
        let before = std::fs::metadata(&p).unwrap().len();
        let error = AugmemDb::open(&p).err().expect("second writer must refuse");
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(std::fs::metadata(&p).unwrap().len(), before);
        let alias = root.join("alias");
        std::fs::hard_link(&p, &alias).unwrap();
        assert!(AugmemDb::open(&alias).is_err());
        let ro = AugmemDb::open_readonly(&p).unwrap();
        assert_eq!(ro.get("nodes", b"base"), Some(b"committed".to_vec()));
        drop(ro);
        assert_eq!(std::fs::metadata(&p).unwrap().len(), before);
        db.commit().unwrap();
        drop(db);
        let mut db = AugmemDb::open(&p).unwrap();
        for i in 0u64..5249 {
            assert_eq!(db.get("nodes", &i.to_be_bytes()), Some(b"staged".to_vec()));
        }
        assert!(db.compact(&alias).is_err());
        db.compact(&root.join("compact.tmp")).unwrap();
        assert!(AugmemDb::open(&p).is_err());
        db.put("nodes", b"after", b"compact").unwrap();
        db.commit_delta(16).unwrap();
        drop(db);
        let db = AugmemDb::open(&p).unwrap();
        assert_eq!(db.get("nodes", b"after"), Some(b"compact".to_vec()));
        for i in 0u64..5249 {
            assert_eq!(db.get("nodes", &i.to_be_bytes()), Some(b"staged".to_vec()));
        }
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn open_creates_owner_only_and_compact_preserves_restrictive_permissions() {
        let root = std::env::temp_dir().join(format!("augmem-perm-compact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join("private.dbf");

        // Fresh creation must be owner-only (0600) by default.
        let mut db = AugmemDb::open(&p).unwrap();
        let mode_before = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_before, 0o600,
            "newly created store must be 0600, got {:o}",
            mode_before
        );

        db.put("nodes", b"k1", b"secret-v1").unwrap();
        db.commit().unwrap();
        db.put("nodes", b"k1", b"secret-v2").unwrap();
        db.commit().unwrap();

        // Even if a pre-existing world-readable staging file sits at new_path,
        // compact() must tighten it before writing and preserve 0600 after rename.
        let tmp = root.join("compact.tmp");
        std::fs::write(&tmp, b"stale").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();

        db.compact(&tmp).unwrap();
        let mode_after = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_after, 0o600,
            "compaction must preserve 0600 owner-only mode, got {:o}",
            mode_after
        );
        assert_eq!(db.get("nodes", b"k1"), Some(b"secret-v2".to_vec()));

        // Legacy wider modes (e.g. 0640/0644) are tightened to owner-only 0600 on compaction.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        let tmp2 = root.join("compact2.tmp");
        db.compact(&tmp2).unwrap();
        let mode_tightened = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_tightened, 0o600,
            "compaction must tighten group-readable mode 0640 to owner-only 0600, got {:o}",
            mode_tightened
        );

        // Stricter owner-only permissions (e.g. 0400) are preserved without widening.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        let tmp3 = root.join("compact3.tmp");
        db.compact(&tmp3).unwrap();
        let mode_custom = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_custom, 0o400,
            "compaction must preserve stricter owner-only mode 0400, got {:o}",
            mode_custom
        );
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();

        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(all(test, unix))]
mod owner_only_perm_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode_of(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn tmp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "augmem-perm-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        create_dir_owner_only(&dir).unwrap();
        dir
    }

    #[test]
    fn db_creation_and_compact_stay_owner_only_0600_v1() {
        let root = tmp_dir("v1");
        assert_eq!(mode_of(&root), 0o700, "store dir must be owner-only 0700");
        let p = root.join("store.mdbx");

        let mut db = AugmemDb::open(&p).unwrap();
        assert_eq!(mode_of(&p), 0o600, "new DB must be created 0600");
        db.put("nodes", b"k1", b"private-alpha").unwrap();
        db.put("nodes", b"k2", b"private-beta").unwrap();
        db.commit().unwrap();
        assert!(db.del("nodes", b"k1").unwrap());
        db.commit_delta(16).unwrap();
        assert_eq!(mode_of(&p), 0o600);

        let tmp1 = root.join("compact1.tmp");
        db.compact(&tmp1).unwrap();
        assert_eq!(mode_of(&p), 0o600, "compacted DB must stay 0600");
        assert_eq!(db.get("nodes", b"k2"), Some(b"private-beta".to_vec()));
        assert_eq!(db.get("nodes", b"k1"), None);

        let tmp2 = root.join("compact2.tmp");
        std::fs::write(&tmp2, b"stale").unwrap();
        std::fs::set_permissions(&tmp2, std::fs::Permissions::from_mode(0o644)).unwrap();
        db.compact(&tmp2).unwrap();
        assert_eq!(mode_of(&p), 0o600);

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        db.compact(&root.join("compact3.tmp")).unwrap();
        assert_eq!(mode_of(&p), 0o600);

        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn db_compact_preserves_custom_restrictive_mode_0400_and_never_widens() {
        let root = tmp_dir("custom-0400");
        let p = root.join("store.mdbx");

        let mut db = AugmemDb::open(&p).unwrap();
        db.put("nodes", b"k1", b"strict-secret").unwrap();
        db.commit().unwrap();

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        db.compact(&root.join("compact.tmp")).unwrap();
        assert_eq!(mode_of(&p), 0o400);
        assert_eq!(db.get("nodes", b"k1"), Some(b"strict-secret".to_vec()));

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn store_open_native_creates_owner_only_dir_0700_and_db_0600() {
        let parent = tmp_dir("store-parent");
        let store_dir = parent.join("private-store");
        assert!(!store_dir.exists());

        let _st = crate::store::Store::open_native(&store_dir).unwrap();
        assert_eq!(mode_of(&store_dir), 0o700);
        assert_eq!(mode_of(&store_dir.join("store.mdbx")), 0o600);

        drop(_st);
        let _ = std::fs::remove_dir_all(&parent);
    }

    #[test]
    fn db_creation_compact_and_encrypt_store_stay_owner_only_0600_v2_aead() {
        let root = tmp_dir("v2-aead");
        let p_enc = root.join("enc.mdbx");
        let key = KeySource::raw_key([0x42; 32]);

        let mut db = AugmemDb::open_with_key(&p_enc, Some(&key)).unwrap();
        assert_eq!(mode_of(&p_enc), 0o600, "new v2 AEAD DB must be 0600");
        db.put("nodes", b"k1", b"aead-secret").unwrap();
        db.commit().unwrap();
        let old_uuid = *db.cipher_handle().unwrap().store_uuid();

        db.compact(&root.join("enc-compact.tmp")).unwrap();
        assert_eq!(mode_of(&p_enc), 0o600);
        assert_ne!(*db.cipher_handle().unwrap().store_uuid(), old_uuid);
        assert_eq!(db.get("nodes", b"k1"), Some(b"aead-secret".to_vec()));
        drop(db);

        let p_v1 = root.join("migrate.mdbx");
        {
            let mut v1 = AugmemDb::open(&p_v1).unwrap();
            v1.put("nodes", b"m1", b"migrate-payload").unwrap();
            v1.commit().unwrap();
        }
        std::fs::set_permissions(&p_v1, std::fs::Permissions::from_mode(0o644)).unwrap();
        AugmemDb::encrypt_store(&p_v1, &key).unwrap();
        assert_eq!(mode_of(&p_v1), 0o600);
        let reopened = AugmemDb::open_readonly_with_key(&p_v1, Some(&key)).unwrap();
        assert_eq!(
            reopened.get("nodes", b"m1"),
            Some(b"migrate-payload".to_vec())
        );

        drop(reopened);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hw11_drop_unlocks_ofd_even_with_cloned_fd() {
        let root = std::env::temp_dir().join(format!(
            "augmem-hw11-ofd-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join("store.mdbx");
        let mut db = AugmemDb::open(&p).unwrap();
        db.put("nodes", b"k1", b"v1").unwrap();
        db.commit().unwrap();
        // Simulate a sibling thread's forked child holding a duplicate FD to the
        // same open file description across drop(db) before execve() runs.
        let leaked = db.file.try_clone().unwrap();
        drop(db);
        let reopened = AugmemDb::open(&p);
        drop(leaked);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            reopened.is_ok(),
            "AUGMEM-W11-01: Drop must explicitly unlock OFD flock even with live dup FD, got: {:?}",
            reopened.err()
        );
    }

    #[test]
    fn hw11_read_dir_chain_rejects_misaligned_and_overflow() {
        let root = std::env::temp_dir().join(format!(
            "augmem-hw11-dirchain-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let p = root.join("empty.mdbx");
        let mut f = File::create(&p).unwrap();
        f.write_all(&vec![0u8; PAGE_LEN * 2]).unwrap();
        drop(f);
        let mut f = File::open(&p).unwrap();
        let r1 = read_dir_chain(&mut f, 1, PAGE_LEN as u64, &mut |_, _, _| {});
        let r2 = read_dir_chain(&mut f, PAGE_LEN as u64, 0, &mut |_, _, _| {});
        let r3 = read_dir_chain(&mut f, u64::MAX - 4095, u64::MAX, &mut |_, _, _| {});
        let _ = std::fs::remove_dir_all(&root);
        assert!(r1.is_err() && r1.unwrap_err().to_string().contains("aligned"));
        assert!(r2.is_err() && r2.unwrap_err().to_string().contains("extent"));
        assert!(
            r3.is_err(),
            "overflow/past-i64-max extent must fail cleanly"
        );
    }

    #[test]
    fn macos_system_root_symlink_helper_rejects_non_system_paths() {
        assert!(!is_macos_system_root_symlink(Path::new("/var/folders/tmp")));
        assert!(!is_macos_system_root_symlink(Path::new("/tmp/evil")));
        assert!(!is_macos_system_root_symlink(Path::new("/etc/hosts")));
        assert!(!is_macos_system_root_symlink(Path::new("var")));
        assert!(!is_macos_system_root_symlink(Path::new("/Users/test")));
        #[cfg(not(target_os = "macos"))]
        {
            assert!(!is_macos_system_root_symlink(Path::new("/var")));
            assert!(!is_macos_system_root_symlink(Path::new("/tmp")));
            assert!(!is_macos_system_root_symlink(Path::new("/etc")));
        }
    }
}

#[cfg(test)]
include!("augmemdb_durability_tests.rs");

#[cfg(test)]
include!("augmemdb_powerloss_tests.rs");

#[cfg(test)]
include!("augmemdb_aead_tests.rs");

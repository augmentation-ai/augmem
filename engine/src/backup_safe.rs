//! backup_safe: native store snapshots.
//! Locked, read-only-source, reopen-verified native snapshot, plus a read-only `verify-store`.
//!
//! DECISION (precise): this is an OFFLINE-ONLY tool. It uses NO engine quiesce mechanism, because the engine has
//! none that releases the store lock: wire.rs, store.rs, augmemdb.rs and main.rs contain no quiesce, drain, pause,
//! freeze or graceful-stop path, and `augmem start` keeps the exclusive writer flock for the whole life of the
//! process (`AugmemDb::open`, augmemdb.rs:347-356, reached through `Store::open`).
//! The only write-refusal switch, `SUBSTRATE_FAILOVER_RO=1` / the file named by `SUBSTRATE_FAILOVER_FLAG`
//! (ship.rs:99-107, consulted only at the HTTP gate wire.rs:1606), answers 503 to non-GET requests per request; it does
//! not release the flock and is not consulted by in-process writers (recall-feedback fold, tuner, harness-capture
//! cursor commits), so it is a pre-stop drain aid for the operator, never a backup precondition.
//!  * `--quiescent` on the CLI stays REQUIRED (tests/native_policy.rs pins exit 2): it is only the operator's
//!    acknowledgement. The tool proves quiescence itself instead of trusting it (next points).
//!  * It takes the same flock as `AugmemDb::open` with a NON-BLOCKING try_lock. A running engine (or any CLI subcommand
//!    holding the store) makes it refuse at once. It never waits, polls, retries, steals or bypasses the lock, so it
//!    cannot deadlock against the engine, its freshness pump, an index rebuild or `augmem compact`.
//!  * It holds the lock only from before the first byte is read until after verification: bounded IO, no waiting
//!    loops, released by drop on every return path and by the kernel if the process dies or is killed (release builds
//!    use panic=abort; a partial copy keeps its `.backup-incomplete` marker). While it holds the lock an engine START
//!    fails fast with Busy after SUBSTRATE_STORE_LOCK_WAIT_MS (default 0, capped at 60 s, store.rs:474-481), so the
//!    engine must stay stopped for the whole window and that variable must NOT be raised for the window.
//!    `lock_held_ms` in the receipt records the measured window. The operator wraps the run in `timeout`.
//!  * Lock-free readers (`open_readonly`, `Store::open_native_readonly_file`) are unaffected. `augmem inventory`
//!    (inventory.rs:270-280) takes a SHARED try_lock and refuses while this tool holds the exclusive one: do not run both.
//!
//! What the previous `backup_lab` did NOT do, and this module does:
//!  * The TOOL excludes writers: an exclusive advisory flock on `store.mdbx` (the same lock
//!    `AugmemDb::open` takes) is held from before the first byte is copied until after the
//!    copy is verified. A live engine or any CLI subcommand holding the store => refuse (never wait).
//!  * flock only binds cooperating processes (an older engine build took none, see the
//!    twincensus.rs header), so a Linux /proc scan also refuses when another process has the
//!    file open for writing or mapped shared-writable. Readers are recorded, not refused.
//!  * The source is opened READ-ONLY with O_NOFOLLOW. `open_or_die`, `Store::open` and
//!    `AugmemDb::open` are never used on it: nothing is created, truncated, upgraded, replayed.
//!    A torn/unacked tail is copied verbatim and reported, never truncated.
//!  * The copy is verified by reopening it READ-ONLY (`AugmemDb::open_readonly`) and comparing
//!    counts, change stamp, per-table counts and a content digest with the source.
//!  * STRICT READS (`Store::get_node` uses `get_strict` and reports Codec errors, `Store::change_stamp`
//!    returns Result, store.rs:905-922 and 1147-1154): the change stamp, the format header and every row are read
//!    strictly here too. A stamp record that is unreadable or not 8 bytes, or a header that is unreadable, FAILS
//!    verification. An absent stamp is reported as `change_stamp_present=false` (stamp 0) and compared as such; no
//!    default is ever compared silently as if it were a value. Errors of the typed `StoreError` (`check_native_path`)
//!    are carried through their Display text.
//!  * copy, marker, receipt, destination dir and parent dir are fsynced.
//!  * Paths are arguments/env. No hard-coded lab root. Refused targets: inside or ancestor of
//!    the source, inside any store directory, inside/ancestor of a protected root, outside an
//!    optional allow root, symlinked, relative, existing. Nothing is ever deleted.
#![allow(dead_code)]
use super::INCOMPLETE;
use crate::augmemdb::AugmemDb;
use crate::node::Node;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
#[cfg(windows)]
use std::os::windows::fs::FileExt as WinFileExt;
use std::path::{Component, Path, PathBuf};

type Result<T> = std::result::Result<T, String>;

const STORE_FILE: &str = "store.mdbx";
const RECEIPT_FILE: &str = "backup-receipt.json";
const CHUNK: usize = 1 << 20;
const GIB: u64 = 1 << 30;

fn es<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

#[derive(Serialize, Clone, Debug)]
pub struct StoreSummary {
    pub file_bytes: u64,
    pub committed_end: u64,
    pub unacked_tail_bytes: u64,
    pub commits: u64,
    pub nodes: u64,
    pub relations: u64,
    pub meta_entries: u64,
    pub change_stamp: u64,
    /// false = the stamp record is absent (a store older than the field): stamp 0 is then a floor,
    /// not a value. Compared between source and copy so absent never equals a stored 0.
    pub change_stamp_present: bool,
    pub tables: BTreeMap<String, u64>,
    /// BLAKE3 over every `nodes` row: len(key) u64le, key, len(val) u64le, val, in key order
    /// (same construction as `augmem nodes-digest` digest_all; cross-check UNVERIFIED).
    pub nodes_digest_blake3: String,
    /// BLAKE3 over ALL tables (name, row count, every row), tables in name order.
    pub content_blake3: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct Holder {
    pub pid: u32,
    pub comm: String,
    pub via: String,
    pub access: String,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct HolderScan {
    pub performed: bool,
    pub scanned_pids: u32,
    /// pids whose /proc/<pid>/fd could not be read (other uid): NOT proof of absence.
    pub unreadable_pids: u32,
    pub writers: Vec<Holder>,
    pub readers: Vec<Holder>,
}

#[derive(Serialize)]
pub struct BackupReceipt {
    pub status: &'static str,
    pub backend: &'static str,
    pub format_version: u32,
    pub source: String,
    pub destination: String,
    pub nodes: u64,
    pub relations: u64,
    pub meta_entries: u64,
    pub data_bytes: u64,
    pub data_blake3: String,
    pub snapshot_semantics: &'static str,
    pub tool: &'static str,
    pub change_stamp: u64,
    pub unacked_tail_bytes: u64,
    pub lock: &'static str,
    /// MB: milliseconds the exclusive lock had been held when the receipt was built (the engine-down window).
    pub lock_held_ms: u64,
    pub holder_scan: HolderScan,
    pub source_summary: Option<StoreSummary>,
    pub copy_summary: StoreSummary,
    pub source_unchanged: bool,
    pub copy_reopened_read_only: bool,
    pub fsynced: Vec<&'static str>,
    pub finished_unix: u64,
}

pub struct BackupOptions {
    pub source: PathBuf,
    pub destination: PathBuf,
    /// If set, the destination must be strictly inside this directory.
    pub allow_root: Option<PathBuf>,
    /// Destination may not be inside, equal to, or an ancestor of any of these.
    pub protected_roots: Vec<PathBuf>,
    pub holder_scan: bool,
    pub refuse_torn_tail: bool,
    pub skip_source_logical: bool,
    pub min_free_headroom: u64,
    #[doc(hidden)]
    pub holder_scan_includes_self: bool,
    /// Test hook: called with (source store.mdbx, copy store.mdbx) after the copy is fsynced.
    #[doc(hidden)]
    pub after_copy: Option<Box<dyn Fn(&Path, &Path) + Send + Sync>>,
}

impl BackupOptions {
    pub fn new(source: &Path, destination: &Path) -> Self {
        BackupOptions {
            source: source.to_path_buf(),
            destination: destination.to_path_buf(),
            allow_root: None,
            protected_roots: Vec::new(),
            holder_scan: true,
            refuse_torn_tail: false,
            skip_source_logical: false,
            min_free_headroom: GIB,
            holder_scan_includes_self: false,
            after_copy: None,
        }
    }
    /// Env: AUGMEM_BACKUP_ALLOW_ROOT (one dir), AUGMEM_PROTECTED_ROOTS (colon separated),
    /// AUGMEM_BACKUP_MIN_FREE_BYTES (MB: free-space headroom beyond the store size, default 1 GiB;
    /// lets a small scratch filesystem, e.g. the verify battery in a microVM, set 0).
    pub fn from_lookup(
        source: &Path,
        destination: &Path,
        get: &dyn Fn(&str) -> Option<String>,
    ) -> Self {
        let lookup = |suffix: &str| {
            get(&format!("AUGMEM_{suffix}"))
                .or_else(|| get(&format!("{}{}_{suffix}", "SUB", "STRATE")))
        };
        let mut o = Self::new(source, destination);
        if let Some(v) = lookup("BACKUP_ALLOW_ROOT") {
            o.allow_root = Some(PathBuf::from(v));
        }
        if let Some(v) = lookup("PROTECTED_ROOTS") {
            o.protected_roots
                .extend(v.split(':').filter(|s| !s.is_empty()).map(PathBuf::from));
        }
        if let Some(n) = lookup("BACKUP_MIN_FREE_BYTES").and_then(|s| s.trim().parse::<u64>().ok())
        {
            o.min_free_headroom = n;
        }
        o
    }
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
struct Ident {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
}

fn ident_of(m: &fs::Metadata) -> Ident {
    #[cfg(unix)]
    {
        Ident {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime: m.mtime(),
            mtime_ns: m.mtime_nsec(),
            ctime: m.ctime(),
            ctime_ns: m.ctime_nsec(),
        }
    }
    #[cfg(not(unix))]
    {
        let mt = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos() as i64))
            .unwrap_or((0, 0));
        let ct = m
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos() as i64))
            .unwrap_or((0, 0));
        Ident {
            dev: 0,
            ino: 0,
            size: m.len(),
            mtime: mt.0,
            mtime_ns: mt.1,
            ctime: ct.0,
            ctime_ns: ct.1,
        }
    }
}

fn open_regular_nofollow(p: &Path) -> Result<File> {
    let mut oo = OpenOptions::new();
    oo.read(true);
    #[cfg(unix)]
    oo.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = oo.open(p).map_err(es)?;
    if !f.metadata().map_err(es)?.file_type().is_file() {
        return Err(format!(
            "{} must be a regular non-symlink file",
            p.display()
        ));
    }
    Ok(f)
}

fn fsync_dir(p: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(p)
            .and_then(|f| f.sync_all())
            .map_err(|e| format!("fsync {}: {e}", p.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        Ok(())
    }
}

fn drop_cache(f: &File) {
    // Best effort: after fsync, ask the kernel to drop the copy's clean pages so the
    // verification re-read comes from the device, not from the page cache we just wrote.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = f;
    }
}

fn free_bytes(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
            return None;
        }
        Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

fn plain_absolute(p: &Path, what: &str) -> Result<()> {
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(format!(
            "{what}: an absolute path without '.' or '..' is required: {}",
            p.display()
        ));
    }
    Ok(())
}

fn refuse_symlinks(p: &Path, what: &str) -> Result<()> {
    let mut prefix = PathBuf::new();
    for part in p.components() {
        prefix.push(part.as_os_str());
        match fs::symlink_metadata(&prefix) {
            Ok(m)
                if m.file_type().is_symlink()
                    && !crate::augmemdb::is_macos_system_root_symlink(&prefix) =>
            {
                return Err(format!(
                    "{what}: symlink component {} is refused; pass the resolved path",
                    prefix.display()
                ))
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{what}: {}: {e}", prefix.display())),
        }
    }
    Ok(())
}

/// Pure path policy; touches nothing but metadata reads. Called before any lock or write.
fn validate(o: &BackupOptions) -> Result<()> {
    let (s, d) = (o.source.as_path(), o.destination.as_path());
    plain_absolute(s, "source")?;
    plain_absolute(d, "target")?;
    for r in o.allow_root.iter().chain(o.protected_roots.iter()) {
        plain_absolute(r, "root")?;
    }
    refuse_symlinks(s, "source")?;
    refuse_symlinks(d, "target")?;
    let parent = d.parent().ok_or("target must not be the filesystem root")?;
    if d == s || d.starts_with(s) || s.starts_with(d) {
        return Err("source and target must not overlap (target is the source, inside it, or an ancestor of it)".into());
    }
    match fs::symlink_metadata(parent) {
        Ok(m) if m.is_dir() => {}
        _ => return Err("target parent must be an existing directory".into()),
    }
    match fs::symlink_metadata(d) {
        Ok(_) => {
            return Err(
                "target already exists; backup never reuses or overwrites a directory".into(),
            )
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("target: {e}")),
    }
    for p in &o.protected_roots {
        if d.starts_with(p) || p.starts_with(d) {
            return Err(format!(
                "target is inside, equal to, or an ancestor of protected root {}",
                p.display()
            ));
        }
    }
    if let Some(root) = &o.allow_root {
        if d == root.as_path() || !d.starts_with(root) {
            return Err(format!(
                "target must be strictly inside the allowed backup root {}",
                root.display()
            ));
        }
    }
    for anc in d.ancestors().skip(1) {
        if anc.join(STORE_FILE).exists() || anc.join(INCOMPLETE).exists() {
            return Err(format!(
                "target is inside a store directory ({}); refusing",
                anc.display()
            ));
        }
    }
    Ok(())
}

struct Locked {
    file: File,
    path: PathBuf,
    dev: u64,
    ino: u64,
    ident: Ident,
}

impl Locked {
    fn check_path(&self) -> Result<()> {
        let m = fs::symlink_metadata(&self.path)
            .map_err(|e| format!("source pathname changed during backup: {e}"))?;
        #[cfg(unix)]
        let same = m.is_file() && m.dev() == self.dev && m.ino() == self.ino;
        #[cfg(not(unix))]
        let same = m.is_file() && ident_of(&m) == self.ident;
        if !same {
            return Err("source pathname changed during backup; the writer lock no longer protects that path".into());
        }
        Ok(())
    }
}

/// Open store.mdbx READ-ONLY (never creates), take the flock NON-BLOCKING (exclusive for backup,
/// shared for verify --require-quiescent), then prove the locked inode is still what the path names
/// (a compaction renames a new inode over the path; a lock on the old inode would be worthless).
/// flock is per open file description: it conflicts with the engine's `AugmemDb::open` (and with
/// any other open of the same inode, hard links included) but not with lock-free `open_readonly`.
fn lock_source(dir: &Path, exclusive: bool) -> Result<Locked> {
    let path = dir.join(STORE_FILE);
    let lm = fs::symlink_metadata(&path).map_err(|e| format!("source {}: {e}", path.display()))?;
    if !lm.is_file() {
        return Err("store.mdbx must be a regular non-symlink file".into());
    }
    let mut oo = OpenOptions::new();
    oo.read(true);
    #[cfg(unix)]
    oo.custom_flags(libc::O_NOFOLLOW);
    let file = oo
        .open(&path)
        .map_err(|e| format!("open {} read-only: {e}", path.display()))?;
    let got = if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    };
    if let Err(e) = got {
        let e = std::io::Error::from(e);
        if e.kind() == ErrorKind::WouldBlock {
            return Err(format!(
                "store writer lock is held by another process (a live engine or a CLI command has {} open). This is an OFFLINE tool: stop the engine and retry. It never waits for, steals or bypasses the lock",
                path.display()
            ));
        }
        return Err(format!("cannot lock {}: {e}", path.display()));
    }
    let fm = file.metadata().map_err(es)?;
    let pm = fs::symlink_metadata(&path).map_err(es)?;
    let ident = ident_of(&fm);
    #[cfg(unix)]
    let same = fm.dev() == pm.dev() && fm.ino() == pm.ino();
    #[cfg(not(unix))]
    let same = pm.is_file() && ident_of(&pm) == ident;
    if !same {
        return Err("store.mdbx was replaced (compaction or restore?) while locking; retry".into());
    }
    Ok(Locked {
        file,
        path,
        dev: ident.dev,
        ino: ident.ino,
        ident,
    })
}

fn dev_parts(dev: u64) -> (u64, u64) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major, minor)
}

/// Linux /proc scan for other processes that hold the inode open or mapped.
#[cfg(target_os = "linux")]
fn scan_holders(dev: u64, ino: u64, include_self: bool) -> HolderScan {
    let mut out = HolderScan {
        performed: true,
        ..Default::default()
    };
    let me = std::process::id();
    let (maj, min) = dev_parts(dev);
    let want_dev = format!("{:02x}:{:02x}", maj, min);
    let Ok(rd) = fs::read_dir("/proc") else {
        out.performed = false;
        return out;
    };
    for ent in rd.flatten() {
        let Some(pid) = ent.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == me && !include_self {
            continue;
        }
        out.scanned_pids += 1;
        let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        match fs::read_dir(format!("/proc/{pid}/fd")) {
            Err(_) => out.unreadable_pids += 1,
            Ok(fds) => {
                for fd in fds.flatten() {
                    let Some(n) = fd.file_name().to_str().and_then(|s| s.parse::<u32>().ok())
                    else {
                        continue;
                    };
                    let Ok(m) = fs::metadata(fd.path()) else {
                        continue;
                    };
                    if m.dev() != dev || m.ino() != ino {
                        continue;
                    }
                    let flags = fs::read_to_string(format!("/proc/{pid}/fdinfo/{n}"))
                        .ok()
                        .and_then(|t| {
                            t.lines().find_map(|l| {
                                l.strip_prefix("flags:").map(|v| v.trim().to_string())
                            })
                        })
                        .and_then(|v| u32::from_str_radix(&v, 8).ok());
                    let (access, writer) = match flags.map(|f| f & 0o3) {
                        Some(0) => ("read", false),
                        Some(1) => ("write", true),
                        Some(2) => ("read-write", true),
                        _ => ("unknown (assumed write)", true),
                    };
                    let h = Holder {
                        pid,
                        comm: comm.clone(),
                        via: format!("fd {n}"),
                        access: access.into(),
                    };
                    if writer {
                        out.writers.push(h)
                    } else {
                        out.readers.push(h)
                    }
                }
            }
        }
        if let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) {
            for l in maps.lines() {
                let mut it = l.split_whitespace();
                let (_addr, perms, _off, d, i) =
                    (it.next(), it.next(), it.next(), it.next(), it.next());
                if let (Some(perms), Some(d), Some(i)) = (perms, d, i) {
                    if d == want_dev && i.parse::<u64>().ok() == Some(ino) {
                        let b = perms.as_bytes();
                        let writer = b.get(1) == Some(&b'w') && b.get(3) == Some(&b's');
                        let h = Holder {
                            pid,
                            comm: comm.clone(),
                            via: "mmap".into(),
                            access: perms.to_string(),
                        };
                        if writer {
                            out.writers.push(h)
                        } else {
                            out.readers.push(h)
                        }
                    }
                }
            }
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn scan_holders(_dev: u64, _ino: u64, _include_self: bool) -> HolderScan {
    HolderScan {
        performed: false,
        ..Default::default()
    }
}

fn read_at_retry(f: &File, buf: &mut [u8], off: u64) -> Result<usize> {
    loop {
        #[cfg(unix)]
        let res = f.read_at(buf, off);
        #[cfg(windows)]
        let res = f.seek_read(buf, off);
        match res {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(es(e)),
        }
    }
}

/// Read `src` to EOF with pread (no seek state), hashing; optionally mirror into `dst`.
fn hash_stream(src: &File, mut dst: Option<&mut File>) -> Result<(u64, String)> {
    let mut buf = vec![0u8; CHUNK];
    let mut hasher = blake3::Hasher::new();
    let mut off = 0u64;
    loop {
        let n = read_at_retry(src, &mut buf, off)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        if let Some(d) = dst.as_mut() {
            d.write_all(&buf[..n]).map_err(es)?;
        }
        off += n as u64;
    }
    Ok((off, hasher.finalize().to_hex().to_string()))
}

/// STRICT change-stamp read on a read-only handle; same contract as `Store::change_stamp`
/// (see `store.rs`) but an unreadable record is reported with context.
///  * Ok((v, true))  : an 8-byte record was read.
///  * Ok((0, false)) : the record is absent (a store older than the field): a floor, not a value.
///  * Err            : the record exists but is unreadable (CRC, torn page, directory/page mismatch
///                     via `try_get`) or is not 8 bytes. The caller FAILS; a default is never compared.
fn stamp_of(db: &AugmemDb) -> Result<(u64, bool)> {
    match db.try_get(crate::store::META_CHANGE_STAMP_TABLE, crate::store::META_CHANGE_STAMP_KEY) {
        Ok(Some(v)) if v.len() == 8 => Ok((u64::from_le_bytes(v[..8].try_into().unwrap()), true)),
        Ok(Some(v)) => Err(format!(
            "change_stamp record has an invalid length ({} bytes, expected 8); the store is corrupt or foreign; verification FAILED",
            v.len()
        )),
        Ok(None) => Ok((0, false)),
        Err(e) => Err(format!("change_stamp record is unreadable ({e}); verification FAILED")),
    }
}

/// Read-only open. With `retry` (lock-free reads of a store a live writer may be sealing) an
/// InvalidData is retried a few times first: the writer rewrites page 0 in place, so a plain read can
/// observe it half-written (same handling as store.rs `Native::readonly_file`, L15). Under our own
/// exclusive lock no cooperating writer exists, so backup passes `retry = false` and treats
/// InvalidData as real corruption.
fn open_ro(path: &Path, retry: bool) -> std::io::Result<AugmemDb> {
    let mut attempt = 0u32;
    loop {
        match AugmemDb::open_readonly(path) {
            Ok(db) => return Ok(db),
            Err(e) if retry && e.kind() == ErrorKind::InvalidData && attempt < 4 => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(20 << attempt));
            }
            Err(e) => return Err(e),
        }
    }
}

fn feed(h: &mut blake3::Hasher, k: &[u8], v: &[u8]) {
    h.update(&(k.len() as u64).to_le_bytes());
    h.update(k);
    h.update(&(v.len() as u64).to_le_bytes());
    h.update(v);
}

/// Logical summary through the STRICTLY read-only opener. Refuses stores that would need a
/// writing upgrade/replay, undecodable rows, node key/id mismatches, foreign headers and an
/// unreadable or malformed change stamp.
fn summarize(path: &Path, retry: bool) -> Result<StoreSummary> {
    let file_bytes = fs::metadata(path).map_err(es)?.len();
    let db = open_ro(path, retry).map_err(|e| {
        format!(
            "read-only open of {} refused (nothing was changed): {e}",
            path.display()
        )
    })?;
    let (_, committed_end, _, commits) = db.extent_info();
    match db.try_get("meta", b"header") {
        Ok(Some(header)) => {
            if header.len() != 20
                || &header[..16] != crate::store::MAGIC
                || header[16..] != crate::store::FORMAT_VERSION.to_le_bytes()
            {
                return Err("unrecognized store format".into());
            }
        }
        Ok(None) => {}
        Err(e) => {
            return Err(format!(
                "meta header record is unreadable ({e}); verification FAILED"
            ))
        }
    }
    let (change_stamp, change_stamp_present) = stamp_of(&db)?;
    let mut tables = BTreeMap::new();
    let mut all = blake3::Hasher::new();
    let mut nodes_h = blake3::Hasher::new();
    for t in db.table_names() {
        let expect = db.count_of(&t);
        tables.insert(t.clone(), expect);
        all.update(b"T");
        all.update(&(t.len() as u64).to_le_bytes());
        all.update(t.as_bytes());
        all.update(&expect.to_le_bytes());
        let is_nodes = t == "nodes";
        let (mut seen, mut bad) = (0u64, None::<String>);
        db.for_each_row_sorted(&t, &mut |k, v| {
            seen += 1;
            feed(&mut all, k, v);
            if is_nodes {
                feed(&mut nodes_h, k, v);
                match serde_json::from_slice::<Node>(v) {
                    Ok(n) if k == &n.id.to_be_bytes()[..] => {}
                    Ok(_) => {
                        bad = Some("node key/record id mismatch".into());
                        return false;
                    }
                    Err(e) => {
                        bad = Some(format!("node row does not decode: {e}"));
                        return false;
                    }
                }
            }
            true
        });
        if let Some(b) = bad {
            return Err(b);
        }
        if seen != expect {
            let undec = db.undecodable_entries(&t);
            let first = undec.first().map(|(_, e)| e.as_str()).unwrap_or("unknown");
            return Err(format!(
                "table {t}: {} of {expect} rows are undecodable (first error: {first})",
                expect.saturating_sub(seen)
            ));
        }
    }
    let count = |t: &str| tables.get(t).copied().unwrap_or(0);
    Ok(StoreSummary {
        file_bytes,
        committed_end,
        unacked_tail_bytes: file_bytes.saturating_sub(committed_end),
        commits,
        nodes: count("nodes"),
        relations: count("relations"),
        meta_entries: count("meta"),
        change_stamp,
        change_stamp_present,
        nodes_digest_blake3: nodes_h.finalize().to_hex().to_string(),
        content_blake3: all.finalize().to_hex().to_string(),
        tables,
    })
}

fn logical_diff(a: &StoreSummary, b: &StoreSummary) -> Vec<String> {
    let mut d = Vec::new();
    macro_rules! cmp {
        ($f:ident) => {
            if a.$f != b.$f {
                d.push(format!("{}: {:?} != {:?}", stringify!($f), a.$f, b.$f));
            }
        };
    }
    cmp!(nodes);
    cmp!(relations);
    cmp!(meta_entries);
    cmp!(change_stamp);
    cmp!(change_stamp_present);
    cmp!(tables);
    cmp!(nodes_digest_blake3);
    cmp!(content_blake3);
    d
}

fn writers_error(path: &Path, s: &HolderScan) -> String {
    let who: Vec<String> = s
        .writers
        .iter()
        .map(|h| format!("pid {} ({}) via {} [{}]", h.pid, h.comm, h.via, h.access))
        .collect();
    format!("{} is open for writing by another process without holding the writer lock (older engine build?): {}", path.display(), who.join(", "))
}

pub fn backup_store(opts: &BackupOptions) -> Result<BackupReceipt> {
    validate(opts)?;
    let src_dir = opts.source.as_path();
    let sm =
        fs::symlink_metadata(src_dir).map_err(|e| format!("source {}: {e}", src_dir.display()))?;
    if !sm.is_dir() {
        return Err("source must be a store directory containing store.mdbx".into());
    }
    crate::store::Store::check_native_path(src_dir).map_err(es)?;
    // 1. exclude writers (before anything is created at the destination); non-blocking, never waits
    let guard = lock_source(src_dir, true)?;
    let lock_t0 = std::time::Instant::now();
    let holders = if opts.holder_scan {
        scan_holders(guard.dev, guard.ino, opts.holder_scan_includes_self)
    } else {
        HolderScan::default()
    };
    if !holders.writers.is_empty() {
        return Err(writers_error(&guard.path, &holders));
    }
    // 2. cheap read-only preflight (directory chain + one strict point read): refuses v0/torn/foreign
    //    stores and an unreadable change stamp BEFORE anything is created or copied
    let tail_before = {
        let db = open_ro(&guard.path, false)
            .map_err(|e| format!("source needs a writing open (v0/torn/foreign superblock); refusing, nothing was changed: {e}"))?;
        stamp_of(&db).map_err(|e| format!("source preflight: {e}"))?;
        guard.ident.size.saturating_sub(db.extent_info().1)
    };
    if opts.refuse_torn_tail && tail_before > 0 {
        return Err(format!("source has {tail_before} unacked tail bytes (unclean stop); refused by --refuse-torn-tail"));
    }
    let dest = opts.destination.as_path();
    let parent = dest.parent().ok_or("missing parent")?;
    if let Some(free) = free_bytes(parent) {
        let need = guard.ident.size.saturating_add(opts.min_free_headroom);
        if free < need {
            return Err(format!(
                "not enough free space under {}: need {need} bytes, have {free}",
                parent.display()
            ));
        }
    }
    // 3. destination (0700 dir, 0600 files); from here on a failure RETAINS the partial output
    let mut db = fs::DirBuilder::new();
    #[cfg(unix)]
    db.mode(0o700);
    db.create(dest)
        .map_err(|e| format!("create {}: {e}", dest.display()))?;
    let marker = dest.join(INCOMPLETE);
    let run = || -> Result<BackupReceipt> {
        let mut init_mf = OpenOptions::new();
        init_mf.write(true).create_new(true);
        #[cfg(unix)]
        {
            init_mf.mode(0o600);
            init_mf.custom_flags(libc::O_NOFOLLOW);
        }
        let mut mf = init_mf.open(&marker).map_err(es)?;
        mf.write_all(b"UNVERIFIED NATIVE BACKUP (MB)\n")
            .map_err(es)?;
        mf.sync_all().map_err(es)?;
        drop(mf);
        // Persist the incomplete marker and new destination before creating any copy data.
        fsync_dir(dest)?;
        fsync_dir(parent)?;
        let output = dest.join(STORE_FILE);
        let mut dst_oo = OpenOptions::new();
        dst_oo.write(true).create_new(true);
        #[cfg(unix)]
        {
            dst_oo.mode(0o600);
            dst_oo.custom_flags(libc::O_NOFOLLOW);
        }
        let mut dst = dst_oo.open(&output).map_err(es)?;
        let (bytes, src_hash) = hash_stream(&guard.file, Some(&mut dst))?;
        dst.sync_all().map_err(es)?;
        drop_cache(&dst);
        drop(dst);
        if let Some(h) = &opts.after_copy {
            h(&guard.path, &output);
        }
        guard.check_path()?;
        // 4. the source must be byte- and stat-identical after the copy
        let now = ident_of(&guard.file.metadata().map_err(es)?);
        if now != guard.ident || bytes != guard.ident.size {
            return Err("source changed during the copy (size/mtime/ctime moved): a writer ignores the lock; snapshot rejected".into());
        }
        let (b2, h2) = hash_stream(&guard.file, None)?;
        if b2 != bytes || h2 != src_hash {
            return Err("source bytes changed while being copied; snapshot rejected".into());
        }
        // 5. the copy on disk equals what was read
        let copy_file = open_regular_nofollow(&output)?;
        let copy_before = ident_of(&copy_file.metadata().map_err(es)?);
        let (cb, ch) = hash_stream(&copy_file, None)?;
        if cb != bytes || ch != src_hash {
            return Err("copy digest differs from the source digest; snapshot rejected".into());
        }
        drop(copy_file);
        // 6. reopen the copy READ-ONLY; compare logical state with the source (no retry: nothing writes either file)
        let copy_summary = summarize(&output, false)?;
        let source_summary = if opts.skip_source_logical {
            None
        } else {
            Some(summarize(&guard.path, false)?)
        };
        if let Some(ss) = &source_summary {
            let diff = logical_diff(ss, &copy_summary);
            if !diff.is_empty() {
                return Err(format!(
                    "logical mismatch between source and copy: {}",
                    diff.join("; ")
                ));
            }
        }
        let copy_after = ident_of(&open_regular_nofollow(&output)?.metadata().map_err(es)?);
        if copy_after != copy_before {
            return Err("copy changed while it was being verified".into());
        }
        if ident_of(&guard.file.metadata().map_err(es)?) != guard.ident {
            return Err("source changed while it was being verified; snapshot rejected".into());
        }
        guard.check_path()?;
        let receipt = BackupReceipt {
            status: "verified",
            backend: "native",
            format_version: crate::store::FORMAT_VERSION,
            source: src_dir.display().to_string(),
            destination: dest.display().to_string(),
            nodes: copy_summary.nodes,
            relations: copy_summary.relations,
            meta_entries: copy_summary.meta_entries,
            data_bytes: bytes,
            data_blake3: src_hash,
            snapshot_semantics: "byte snapshot taken under the exclusive store writer lock, copy reopened read-only and compared; unacked tail copied verbatim; NOT power-loss acceptance",
            tool: "augmem-memory/backup-safe-v1",
            change_stamp: copy_summary.change_stamp,
            unacked_tail_bytes: copy_summary.unacked_tail_bytes,
            lock: "flock-exclusive (non-blocking acquire, never waits) held from before the first read until after verification; OFFLINE tool: the engine must be stopped",
            lock_held_ms: lock_t0.elapsed().as_millis() as u64,
            holder_scan: holders.clone(),
            source_summary,
            copy_summary,
            source_unchanged: true,
            copy_reopened_read_only: true,
            fsynced: vec!["copy", "marker", "receipt", "destination-dir", "parent-dir"],
            finished_unix: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        };
        let mut rf_oo = OpenOptions::new();
        rf_oo.write(true).create_new(true);
        #[cfg(unix)]
        rf_oo.mode(0o600);
        let mut rf = rf_oo.open(dest.join(RECEIPT_FILE)).map_err(es)?;
        serde_json::to_writer_pretty(&mut rf, &receipt).map_err(es)?;
        rf.write_all(b"\n").map_err(es)?;
        rf.sync_all().map_err(es)?;
        fsync_dir(dest)?;
        fs::remove_file(&marker).map_err(es)?;
        fsync_dir(dest)?;
        fsync_dir(parent)?;
        Ok(receipt)
    };
    let result = run();
    if result.is_err() {
        // Even a failure after marker removal (e.g. a directory fsync) leaves
        // an unmistakably incomplete artifact. Preserve the copy and receipt.
        let mut mf_oo = OpenOptions::new();
        mf_oo.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            mf_oo.mode(0o600);
            mf_oo.custom_flags(libc::O_NOFOLLOW);
        }
        if let Ok(mut f) = mf_oo.open(&marker) {
            if f.metadata()
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
            {
                let _ =
                    f.write_all(b"BACKUP FAILED: verification or durability did not complete\n");
                let _ = f.sync_all();
                let _ = fsync_dir(dest);
            }
        }
    }
    drop(guard); // releases the flock only after verification and fsync
    result.map_err(|e| {
        format!(
            "{e}; partial output (if any) retained at {} with {INCOMPLETE}; nothing was deleted",
            dest.display()
        )
    })
}

pub struct VerifyOptions {
    pub store: PathBuf,
    pub against: Option<PathBuf>,
    pub file_digest: bool,
    pub expect_nodes: Option<u64>,
    pub expect_stamp: Option<u64>,
    pub expect_content_blake3: Option<String>,
    pub expect_file_blake3: Option<String>,
    /// Take a SHARED flock + scan for writers. Default false: no lock at all, so verify can
    /// never delay an engine start; the result on a live store is a point-in-time read.
    pub require_quiescent: bool,
    #[doc(hidden)]
    pub holder_scan_includes_self: bool,
}

impl VerifyOptions {
    pub fn new(store: &Path) -> Self {
        VerifyOptions {
            store: store.to_path_buf(),
            against: None,
            file_digest: false,
            expect_nodes: None,
            expect_stamp: None,
            expect_content_blake3: None,
            expect_file_blake3: None,
            require_quiescent: false,
            holder_scan_includes_self: false,
        }
    }
}

#[derive(Serialize)]
pub struct VerifyReport {
    pub status: &'static str,
    pub store: String,
    pub read_only: bool,
    pub lock: &'static str,
    pub summary: StoreSummary,
    pub file_blake3: Option<String>,
    pub holder_scan: Option<HolderScan>,
    pub against: Option<String>,
    pub against_summary: Option<StoreSummary>,
    pub against_file_blake3: Option<String>,
    pub stable_during_read: bool,
}

type One = (StoreSummary, Option<String>, Option<HolderScan>, bool);

fn verify_one(dir: &Path, want_digest: bool, quiescent: bool, include_self: bool) -> Result<One> {
    plain_absolute(dir, "store")?;
    refuse_symlinks(dir, "store")?;
    if !fs::symlink_metadata(dir).map_err(es)?.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    if dir.join(INCOMPLETE).exists() {
        return Err(format!(
            "{} carries {INCOMPLETE}: an unverified/incomplete copy",
            dir.display()
        ));
    }
    let path = dir.join(STORE_FILE);
    if !fs::symlink_metadata(&path).map_err(es)?.is_file() {
        return Err("store.mdbx must be a regular non-symlink file".into());
    }
    let (guard, scan) = if quiescent {
        let g = lock_source(dir, false)?;
        let s = scan_holders(g.dev, g.ino, include_self);
        if !s.writers.is_empty() {
            return Err(writers_error(&g.path, &s));
        }
        (Some(g), Some(s))
    } else {
        (None, None)
    };
    let fh = open_regular_nofollow(&path)?;
    let before = ident_of(&fh.metadata().map_err(es)?);
    // retry InvalidData only when no lock excludes a live writer (page 0 can be mid-rewrite)
    let summary = summarize(&path, !quiescent)?;
    let digest = if want_digest {
        Some(hash_stream(&fh, None)?.1)
    } else {
        None
    };
    let after = ident_of(&open_regular_nofollow(&path)?.metadata().map_err(es)?);
    drop(guard);
    Ok((summary, digest, scan, before == after))
}

/// Read-only verification. Never creates, truncates, upgrades or repairs anything.
pub fn verify_store(o: &VerifyOptions) -> Result<VerifyReport> {
    let want = o.file_digest || o.against.is_some() || o.expect_file_blake3.is_some();
    let (summary, digest, scan, stable) = verify_one(
        &o.store,
        want,
        o.require_quiescent,
        o.holder_scan_includes_self,
    )?;
    let mut fail: Vec<String> = Vec::new();
    if !stable {
        fail.push("store changed while it was being read; not a consistent snapshot (stop the writers or use --require-quiescent)".into());
    }
    if let Some(n) = o.expect_nodes {
        if summary.nodes != n {
            fail.push(format!("nodes {} != expected {n}", summary.nodes));
        }
    }
    if let Some(s) = o.expect_stamp {
        if summary.change_stamp != s {
            fail.push(format!(
                "change_stamp {} != expected {s}",
                summary.change_stamp
            ));
        }
    }
    if let Some(d) = &o.expect_content_blake3 {
        if !summary.content_blake3.eq_ignore_ascii_case(d) {
            fail.push(format!(
                "content_blake3 {} != expected {d}",
                summary.content_blake3
            ));
        }
    }
    if let Some(d) = &o.expect_file_blake3 {
        if digest.as_deref().map(|x| x.eq_ignore_ascii_case(d)) != Some(true) {
            fail.push(format!("file_blake3 {:?} != expected {d}", digest));
        }
    }
    let (mut a_sum, mut a_dig) = (None, None);
    if let Some(other) = &o.against {
        let (s2, d2, _, stable2) = verify_one(
            other,
            true,
            o.require_quiescent,
            o.holder_scan_includes_self,
        )?;
        if !stable2 {
            fail.push("the --against store changed while it was being read".into());
        }
        fail.extend(logical_diff(&summary, &s2));
        if digest != d2 {
            fail.push(format!("file digests differ: {:?} vs {:?}", digest, d2));
        }
        a_sum = Some(s2);
        a_dig = d2;
    }
    if !fail.is_empty() {
        return Err(fail.join("; "));
    }
    Ok(VerifyReport {
        status: "consistent",
        store: o.store.display().to_string(),
        read_only: true,
        lock: if o.require_quiescent {
            "shared flock held during the read"
        } else {
            "none (point-in-time read; may race a live writer)"
        },
        summary,
        file_blake3: digest,
        holder_scan: scan,
        against: o.against.as_ref().map(|p| p.display().to_string()),
        against_summary: a_sum,
        against_file_blake3: a_dig,
        stable_during_read: stable,
    })
}
// MB-END

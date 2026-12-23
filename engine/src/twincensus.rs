//! TWINCENSUS -- offline, read-only census of twin units in a store COPY.
//!
//! Counts groups of units that share
//!   (a) the same content_hash,
//!   (b) the same normalized source path,
//!   (c) both.
//! Key definitions live in `twinkey.rs` and ONLY there (shared with TWINDEDUP):
//! the path key is `source_path_key` (handles the `master:<id> (<path>)` form).
//!
//! SAFETY CONTRACT (each is a test):
//!   * READ-ONLY: the store file is opened without write/create
//!     (`AugmemDb::open_readonly`); no truncate, no v0->v1 upgrade, no fsync.
//!     A store that `open` would have to WRITE to make usable is refused.
//!   * NEVER A HELD STORE: refused if (1) an advisory flock on store.mdbx
//!     cannot be taken shared+nonblocking, or (2) ANY other process has
//!     store.mdbx open (/proc/*/fd scan). The live server holds a plain fd and
//!     no flock, so (2) is the check that actually sees it. Unreadable
//!     /proc/<pid>/fd entries (other users) are counted and reported, never
//!     silently treated as "free". There is no override flag.
//!   * NO NETWORK: this module opens no socket; it cannot touch :7510.
//!   * BOUNDED MEMORY: node bodies are decoded one at a time and dropped; the
//!     only thing kept is one 48-byte record per unit (two 128-bit key
//!     digests + id), i.e. O(units x 48 B), never O(content). Peak RSS
//!     (VmHWM) is reported in the output.
//!
//! WHAT A UNIT IS (defaults; flags widen): a LIVE node (state live, no
//! valid_to) that is not a chunk row (parent is none). Chunks and non-live rows
//! are counted as skipped, not silently dropped.

use crate::augmemdb::AugmemDb;
use crate::twinkey::{content_hash, source_path_key};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "twincensus/1";

#[derive(Debug, Clone)]
pub struct Opts {
    pub top: usize,
    pub include_chunks: bool,
    pub all_states: bool,
    pub hash_store: bool,
    /// --list-undecodable: also emit every nodes-table dir entry whose
    /// decode_ent fails, with the per-row error kind, so the walk's count_of - visited gap is
    /// attributable.
    pub list_undecodable: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            top: 20,
            include_chunks: false,
            all_states: false,
            hash_store: true,
            list_undecodable: false,
        }
    }
}

#[derive(Debug)]
pub enum CensusError {
    /// The store must not be scanned (held / unsafe / not a store). Exit 3.
    Refused(String),
    /// I/O or decode failure. Exit 1.
    Failed(String),
}

impl std::fmt::Display for CensusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CensusError::Refused(s) => write!(f, "refused: {s}"),
            CensusError::Failed(s) => write!(f, "failed: {s}"),
        }
    }
}

// --------------------------------------------------------------- row decode

#[derive(Deserialize)]
struct StateRow {
    state: String,
}

/// Just the fields the census needs. Unknown fields are ignored, so schema
/// growth in `Node` can never break the scan.
#[derive(Deserialize)]
struct Row {
    id: u64,
    #[serde(default)]
    content: String,
    #[serde(default)]
    content_hash: Option<Vec<u8>>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    parent: Option<u64>,
    #[serde(default)]
    state: Option<StateRow>,
    #[serde(default)]
    valid_to: Option<i64>,
}

// ------------------------------------------------------------------- guard

/// Held for the whole scan: a shared flock on the store file.
pub struct StoreGuard {
    _file: std::fs::File,
    pub proc_unreadable: u64,
}

/// Refuse unless nobody else holds `store.mdbx`. Returns the guard (shared
/// flock kept for the scan's duration).
pub fn preflight(store_dir: &Path) -> Result<(StoreGuard, PathBuf), CensusError> {
    let mut cursor = PathBuf::new();
    for comp in store_dir.components() {
        cursor.push(comp.as_os_str());
        let cm = std::fs::symlink_metadata(&cursor).map_err(|e| {
            CensusError::Refused(format!("{} cannot inspect ancestor: {e}", cursor.display()))
        })?;
        if cm.file_type().is_symlink() && !crate::augmemdb::is_macos_system_root_symlink(&cursor) {
            return Err(CensusError::Refused(format!(
                "{} traverses symlink component {}",
                store_dir.display(),
                cursor.display()
            )));
        }
    }
    let dir_meta = std::fs::symlink_metadata(store_dir).map_err(|e| {
        CensusError::Refused(format!(
            "{} is not a real store directory: {e}",
            store_dir.display()
        ))
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(CensusError::Refused(format!(
            "{} is a symlink or not a directory",
            store_dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(store_dir)
            .map_err(|e| {
                CensusError::Refused(format!(
                    "{} could not be opened as non-symlink directory: {e}",
                    store_dir.display()
                ))
            })?;
    }
    let file_path = store_dir.join("store.mdbx");
    let meta = std::fs::symlink_metadata(&file_path).map_err(|e| {
        CensusError::Refused(format!(
            "{} is not a native store (no store.mdbx): {e}",
            store_dir.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(CensusError::Refused(format!(
            "{} is not a regular non-symlink file",
            file_path.display()
        )));
    }
    let canon = std::fs::canonicalize(&file_path)
        .map_err(|e| CensusError::Failed(format!("canonicalize {}: {e}", file_path.display())))?;

    // (1) any other process with the file open? Checked BEFORE we open it at
    // all. The live server holds a plain fd and NO flock, so this is the check
    // that actually sees it.
    let (holders, unreadable) = proc_holders(&canon);
    if let Some((pid, comm)) = holders.first() {
        return Err(CensusError::Refused(format!(
            "store.mdbx is held open by pid {pid} ({comm}){}; refusing to scan a store a running process holds",
            if holders.len() > 1 {
                format!(" and {} more", holders.len() - 1)
            } else {
                String::new()
            }
        )));
    }
    // (2) advisory lock: second defence for a cooperating holder /proc cannot
    // show us (another uid). Shared, non-blocking, on a read-only fd.
    let f = try_shared_flock(&canon)?;
    Ok((
        StoreGuard {
            _file: f,
            proc_unreadable: unreadable,
        },
        canon,
    ))
}

/// Shared non-blocking flock on a read-only fd; refused if anyone holds it.
fn try_shared_flock(canon: &Path) -> Result<std::fs::File, CensusError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts
        .open(canon)
        .map_err(|e| CensusError::Failed(format!("open {}: {e}", canon.display())))?;
    let meta = f
        .metadata()
        .map_err(|e| CensusError::Failed(format!("stat {}: {e}", canon.display())))?;
    if !meta.file_type().is_file() {
        return Err(CensusError::Refused(format!(
            "refusing non-regular store path {}",
            canon.display()
        )));
    }
    #[cfg(unix)]
    {
        // SAFETY: flock on a valid owned fd; no memory touched.
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            return Err(CensusError::Refused(format!(
                "advisory lock on {} is held ({e})",
                canon.display()
            )));
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(e) = f.try_lock_shared() {
            return Err(CensusError::Refused(format!(
                "advisory lock on {} is held ({e})",
                canon.display()
            )));
        }
    }
    Ok(f)
}

/// (pid, comm) of every other process with `target` open. Also returns how many
/// /proc/<pid>/fd directories could not be read (visibility gap, reported).
fn proc_holders(target: &Path) -> (Vec<(u32, String)>, u64) {
    let mut out = Vec::new();
    let mut unreadable = 0u64;
    let me = std::process::id();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return (out, 1);
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == me {
            // Our own fds are not "another holder". (In-process test holders
            // are checked through the flock path instead; see tests.)
            continue;
        }
        let fd_dir = ent.path().join("fd");
        match std::fs::read_dir(&fd_dir) {
            Ok(fds) => {
                for fd in fds.flatten() {
                    if let Ok(link) = std::fs::read_link(fd.path()) {
                        if link == target {
                            let comm = std::fs::read_to_string(ent.path().join("comm"))
                                .unwrap_or_default()
                                .trim()
                                .to_string();
                            out.push((pid, comm));
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                // process exited mid-scan (NotFound) is normal; EACCES is a gap
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    unreadable += 1;
                }
            }
        }
    }
    (out, unreadable)
}

// ------------------------------------------------------------------- scan

#[derive(Clone, Copy)]
struct Rec {
    h: u128, // first 16 bytes of blake3(content)
    p: u128, // first 16 bytes of blake3(normalized path); 0 = no source
    id: u64,
}

fn d128(bytes: &[u8]) -> u128 {
    let h = blake3::hash(bytes);
    u128::from_be_bytes(h.as_bytes()[..16].try_into().unwrap())
}

fn hex12(h: u128) -> String {
    let b = h.to_be_bytes();
    b[..6].iter().map(|x| format!("{x:02x}")).collect()
}

struct Group {
    size: u32,
    start: usize,
    key: u128,
}

/// Runs of equal `key` over an already-sorted slice. `include` filters recs.
fn runs<K: Fn(&Rec) -> Option<u128>>(recs: &[Rec], key: K) -> (Vec<Group>, u64) {
    let mut gs: Vec<Group> = Vec::new();
    let mut singles = 0u64;
    let mut i = 0usize;
    while i < recs.len() {
        let Some(k) = key(&recs[i]) else {
            i += 1;
            continue;
        };
        let mut j = i + 1;
        while j < recs.len() && key(&recs[j]) == Some(k) {
            j += 1;
        }
        let size = (j - i) as u32;
        if size >= 2 {
            gs.push(Group {
                size,
                start: i,
                key: k,
            });
        } else {
            singles += 1;
        }
        i = j;
    }
    (gs, singles)
}

fn kind_summary(
    gs: &[Group],
    singles: u64,
    recs: &[Rec],
    db: &AugmemDb,
    top: usize,
    describe_path: bool,
) -> Value {
    let mut hist: BTreeMap<u32, u64> = BTreeMap::new();
    hist.insert(1, singles);
    let mut units_in_twins = 0u64;
    let mut excess = 0u64;
    let mut largest = 0u32;
    for g in gs {
        *hist.entry(g.size).or_insert(0) += 1;
        units_in_twins += g.size as u64;
        excess += g.size as u64 - 1;
        largest = largest.max(g.size);
    }
    if singles == 0 {
        hist.remove(&1);
    }
    let mut order: Vec<&Group> = gs.iter().collect();
    order.sort_by(|a, b| b.size.cmp(&a.size).then(a.key.cmp(&b.key)));
    let topv: Vec<Value> = order
        .iter()
        .take(top)
        .map(|g| {
            let members = &recs[g.start..g.start + g.size as usize];
            let shown: Vec<Value> = members
                .iter()
                .take(20)
                .map(|r| json!({"id": r.id, "hash12": hex12(r.h)}))
                .collect();
            let mut distinct_hashes: Vec<u128> = members.iter().map(|r| r.h).collect();
            distinct_hashes.sort_unstable();
            distinct_hashes.dedup();
            let mut distinct_paths: Vec<u128> =
                members.iter().filter(|r| r.p != 0).map(|r| r.p).collect();
            distinct_paths.sort_unstable();
            distinct_paths.dedup();
            // point-read the path of the first member only (top groups only)
            let path = members
                .first()
                .and_then(|r| db.get("nodes", &r.id.to_be_bytes()))
                .and_then(|v| serde_json::from_slice::<Row>(&v).ok())
                .and_then(|row| row.source)
                .and_then(|s| source_path_key(&s));
            let mut o = json!({
                "size": g.size,
                "ids": shown,
                "ids_truncated": members.len() > 20,
                "distinct_hashes": distinct_hashes.len(),
                "distinct_paths": distinct_paths.len(),
                "hash12": hex12(members[0].h),
            });
            if describe_path || path.is_some() {
                o["path"] = path.map(Value::String).unwrap_or(Value::Null);
            }
            o
        })
        .collect();
    json!({
        "groups_total": gs.len() as u64 + singles,
        "twin_groups": gs.len(),
        "units_in_twin_groups": units_in_twins,
        "excess_units": excess,
        "largest_group": largest,
        "size_histogram": hist.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<serde_json::Map<_,_>>(),
        "top": topv,
    })
}

fn peak_rss_kb() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    for l in s.lines() {
        if let Some(r) = l.strip_prefix("VmHWM:") {
            return r.trim().trim_end_matches("kB").trim().parse().ok();
        }
    }
    None
}

fn iso_utc(unix: u64) -> String {
    let days = (unix / 86400) as i64;
    let rem = unix % 86400;
    // civil-from-days (Howard Hinnant)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

// ---- SHA-256 (FIPS 180-4), self-contained: the engine has no sha2 dependency and
// receipts in this deployment quote `sha256sum`, so the census reports the same digest.
struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    n: usize,
    len: u64,
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    fn new() -> Self {
        Sha256 {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            n: 0,
            len: 0,
        }
    }
    fn block(&mut self, b: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut bb, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & bb) ^ (a & c) ^ (bb & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = bb;
            bb = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in self.h.iter_mut().zip([a, bb, c, d, e, f, g, h]) {
            *x = x.wrapping_add(y);
        }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.len += data.len() as u64;
        while !data.is_empty() {
            let take = (64 - self.n).min(data.len());
            self.buf[self.n..self.n + take].copy_from_slice(&data[..take]);
            self.n += take;
            data = &data[take..];
            if self.n == 64 {
                let b = self.buf;
                self.block(&b);
                self.n = 0;
            }
        }
    }
    fn finish(mut self) -> String {
        let bits = self.len * 8;
        self.update(&[0x80]);
        while self.n != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_be_bytes());
        self.h.iter().map(|x| format!("{x:08x}")).collect()
    }
}

fn file_sha256(path: &Path) -> std::io::Result<String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = opts.open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finish())
}

/// Run the census on `store_dir` (a directory containing store.mdbx).
pub fn run(store_dir: &Path, opts: &Opts) -> Result<Value, CensusError> {
    let t0 = std::time::Instant::now();
    let (guard, canon) = preflight(store_dir)?;
    let meta0 = guard
        ._file
        .metadata()
        .map_err(|e| CensusError::Failed(e.to_string()))?;
    if !meta0.file_type().is_file() {
        return Err(CensusError::Refused(format!(
            "refusing non-regular store path {}",
            canon.display()
        )));
    }
    let file_len = meta0.len();
    let db = AugmemDb::open_readonly(&canon)
        .map_err(|e| CensusError::Refused(format!("read-only open of {}: {e}", canon.display())))?;
    let node_rows = db.count_of("nodes");

    let mut recs: Vec<Rec> = Vec::new();
    recs.reserve_exact(node_rows.min(1 << 16) as usize);
    let mut visited = 0u64;
    let mut skipped_chunks = 0u64;
    let mut skipped_not_live = 0u64;
    let mut undecodable_json = 0u64;
    let mut no_source = 0u64;
    let mut stored_hash_mismatch = 0u64;
    let mut stored_hash_missing = 0u64;

    db.for_each_row_sorted("nodes", &mut |_k, v| {
        visited += 1;
        let row: Row = match serde_json::from_slice(v) {
            Ok(r) => r,
            Err(_) => {
                undecodable_json += 1;
                return true;
            }
        };
        if !opts.include_chunks && row.parent.is_some() {
            skipped_chunks += 1;
            return true;
        }
        if !opts.all_states {
            let live = row
                .state
                .as_ref()
                .map(|s| s.state == "live")
                .unwrap_or(true)
                && row.valid_to.is_none();
            if !live {
                skipped_not_live += 1;
                return true;
            }
        }
        let h = content_hash(&row.content);
        match &row.content_hash {
            Some(sh) if sh.as_slice() == h.as_slice() => {}
            Some(_) => stored_hash_mismatch += 1,
            None => stored_hash_missing += 1,
        }
        let p = row
            .source
            .as_deref()
            .and_then(source_path_key)
            .map(|s| d128(s.as_bytes()))
            .unwrap_or(0);
        if p == 0 {
            no_source += 1;
        }
        recs.push(Rec {
            h: u128::from_be_bytes(h[..16].try_into().unwrap()),
            p,
            id: row.id,
        });
        true
    });
    let undecodable_records = node_rows.saturating_sub(visited);
    let units = recs.len() as u64;

    // (a) content_hash groups + (c) both: one sort by (h,p,id)
    recs.sort_unstable_by_key(|r| (r.h, r.p, r.id));
    let (ga, sa) = runs(&recs, |r| Some(r.h));
    // (c) both: runs of equal (h,p) among recs that have a path. Key = digest of the pair.
    let both_key = |r: &Rec| -> Option<u128> {
        if r.p == 0 {
            None
        } else {
            let mut b = [0u8; 32];
            b[..16].copy_from_slice(&r.h.to_be_bytes());
            b[16..].copy_from_slice(&r.p.to_be_bytes());
            Some(d128(&b))
        }
    };
    // runs() needs equal-key adjacency; sort order (h,p) keeps (h,p) runs adjacent,
    // and the digest is injective enough to compare neighbours.
    let (gc, sc) = runs(&recs, both_key);
    let a = kind_summary(&ga, sa, &recs, &db, opts.top, false);
    let c = kind_summary(&gc, sc, &recs, &db, opts.top, true);
    // (b) path groups: resort by (p,id)
    recs.sort_unstable_by_key(|r| (r.p, r.id));
    let (gb, sb) = runs(&recs, |r| if r.p == 0 { None } else { Some(r.p) });
    let b = kind_summary(&gb, sb, &recs, &db, opts.top, true);

    let store_hash = if opts.hash_store {
        match file_sha256(&canon) {
            Ok(h) => Value::String(h),
            Err(e) => Value::String(format!("error: {e}")),
        }
    } else {
        Value::Null
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // The file must not have grown while we scanned.
    let file_len_after = std::fs::symlink_metadata(&canon)
        .ok()
        .filter(|m| m.file_type().is_file())
        .map(|m| m.len())
        .unwrap_or(0);

    // --list-undecodable: attribute every skipped dir entry.
    // Runs AFTER the scan+hash so the probe never slows the census; decode
    // failures do not mutate anything (read-only open).
    let undecodable_list: Value = if opts.list_undecodable {
        let rows = db.undecodable_entries("nodes");
        let mut kinds: std::collections::BTreeMap<String, u64> = Default::default();
        let items: Vec<Value> = rows
            .iter()
            .map(|(k, err)| {
                let e = err.to_string();
                let kind = if e.contains("short") {
                    "truncated"
                } else if e.contains("CRC") {
                    "crc"
                } else if e.contains("does not match its page") {
                    "dir_page_mismatch"
                } else {
                    "reassembly"
                };
                *kinds.entry(kind.to_string()).or_default() += 1;
                json!({
                    "key_hex": k.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    "error": e,
                    "kind": kind,
                })
            })
            .collect();
        json!({
            "count": items.len(),
            "by_kind": kinds,
            "rows": items,
            "note": "tombstoned/superseded rows decode fine and appear here only if page-level decode fails; use --all-states for state-visible accounting",
        })
    } else {
        Value::Null
    };
    drop(db);

    Ok(json!({
        "schema": SCHEMA,
        "run": {
            "store_path": store_dir.display().to_string(),
            "store_file": canon.display().to_string(),
            "store_bytes": file_len,
            "store_bytes_unchanged_during_scan": file_len == file_len_after,
            "store_sha256": store_hash,
            "store_hash_algo": "sha256 of the whole store.mdbx file (same as sha256sum); null with --no-hash-store",
            "run_at_unix": now,
            "run_at_utc": iso_utc(now),
            "elapsed_ms": t0.elapsed().as_millis() as u64,
            "peak_rss_kb": peak_rss_kb(),
            "engine_version": env!("CARGO_PKG_VERSION"),
            "read_only": true,
            "proc_fd_dirs_unreadable": guard.proc_unreadable,
            "opts": {
                "top": opts.top,
                "include_chunks": opts.include_chunks,
                "all_states": opts.all_states,
            },
        },
        "totals": {
            "node_rows": node_rows,
            "rows_visited": visited,
            "undecodable_records": undecodable_records,
            "undecodable_json": undecodable_json,
            "skipped_chunks": skipped_chunks,
            "skipped_not_live": skipped_not_live,
            "units_counted": units,
            "units_without_source": no_source,
            "units_with_source": units - no_source,
            "stored_hash_mismatch": stored_hash_mismatch,
            "stored_hash_missing": stored_hash_missing,
        },
        "by_content_hash": a,
        "by_source_path": b,
        "by_hash_and_path": c,
        "undecodable": undecodable_list,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn flock_probe_refuses_when_exclusively_held_and_allows_when_free() {
        let d = std::env::temp_dir().join(format!("twc-flock-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("store.mdbx");
        std::fs::write(&p, b"x").unwrap();
        let w = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        // SAFETY: valid fd.
        assert_eq!(
            unsafe { libc::flock(w.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        assert!(matches!(try_shared_flock(&p), Err(CensusError::Refused(_))));
        drop(w);
        assert!(try_shared_flock(&p).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sha256_known_vectors() {
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            h.finish(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            Sha256::new().finish(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // 1,000,000 x 'a' crosses many block boundaries
        let mut h = Sha256::new();
        for _ in 0..1000 {
            h.update(&[b'a'; 1000]);
        }
        assert_eq!(
            h.finish(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn iso_known_values() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1_000_000_000), "2001-09-09T01:46:40Z");
        assert_eq!(iso_utc(1_791_400_000), "2026-10-07T19:06:40Z");
    }
}

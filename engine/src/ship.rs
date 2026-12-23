//! W3-P6 REPLICATION, PRIMARY -> desktop-a: log shipping of SEALED COMMITS.
//!
//! MASTER-ARCHITECTURE D.5 / W3-P6. The native store is physically append-only
//! below its sealed valid end (augmemdb.rs: data pages are staged, a T_COMMIT
//! page seals them, a directory chain follows, and the superblock on page 0 is
//! the durable ack). So parity is LOG SHIPPING, not snapshot copying:
//!
//! * PRODUCER (primary host, `augmem ship produce`): opens the primary's
//!   `store.mdbx` READ-ONLY as a plain file (never the writer lock, never a
//!   write), reads the superblock, and walks the page range
//!   `[cursor.anchor_off, valid_end)`. Every run of T_DATA / T_DEL pages that a
//!   T_COMMIT page seals becomes one GROUP (that commit's ops, in seq order).
//!   Directory pages are skipped -- they are the primary's private index and
//!   are rebuilt by the replica's own commits. Nothing past the sealed valid
//!   end is ever read, so a commit in flight on the primary is not shipped
//!   until its superblock lands.
//! * APPLY (replica host, under ITS single writer -- the engine's store mutex
//!   via `POST /ship/apply`, or `augmem ship apply` when no engine holds
//!   the store): replays each group's ops through the ordinary Backend seam
//!   (`put_raw` / `del_raw`, byte-identical values) and writes the advanced
//!   CURSOR row in the SAME commit as the data. kill -9 at any point leaves
//!   the replica at its last sealed commit (the open truncates the unacked
//!   tail), and the cursor names exactly the primary commit that state
//!   corresponds to -- so the next run resumes from there. Re-sent groups at or
//!   below the cursor are skipped, so a retry is idempotent.
//!
//! THE CURSOR ("store_stamp" of the spec) is `(lineage, anchor_off,
//! anchor_seq)`: the byte offset just past the last applied primary T_COMMIT
//! page, that page's seq, and a fingerprint of the primary file's first data
//! page. The producer refuses a cursor whose anchor page is not a T_COMMIT with
//! that seq (primary compacted or a different store): that is a RESEED, never a
//! best-effort guess. The primary's own change stamp at the anchor rides along
//! as `primary_stamp` for the parity board.
//!
//! LOCAL WRITES ON THE REPLICA go to the `origin=<host>` family: namespace
//! prefix `origin/<host>/` and ids from a reserved range at or above
//! `LOCAL_ID_BASE` (2^50; the primary is at ~3.4M). Apply REFUSES any primary
//! op that touches a local id, and never touches the host-local tables
//! (`ship`, `ship_local`) or the host-local change stamp. Local rows are
//! shipped BACK as proposals (`POST /propose` on the primary, plan pending a
//! human) and acked in `ship_local`; they are never merged silently.
//!
//! PARITY (census parity fields): `parity()` computes the census over
//! primary-origin rows only, a BLAKE3 hash of the primary-origin `nodes` table
//! (sorted by id; id || len || exact value bytes), the same over local rows,
//! and the cursor. Primary and replica are in parity when `primary_stamp`,
//! `nodes_hash` and the parity census are equal.
//!
//! READ-ONLY FAILOVER is a flag (`SUBSTRATE_FAILOVER_RO=1`, or the file named
//! by `SUBSTRATE_FAILOVER_FLAG` exists -- checked per request, so a drill needs
//! no restart): every write route answers 503, reads are served. Writable
//! failover is a signed decision and is NOT implemented here.

use crate::augmemdb::{self, PAGE_LEN};
use crate::node::{Class, Node};
use crate::store::{Census, CensusAcc, Store, StoreError};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// First id of the replica-local family. 2^50 is far above any primary id and
/// still exactly representable as an f64 (JSON clients).
pub const LOCAL_ID_BASE: u64 = 1 << 50;
/// Host-local tables: never shipped from the primary, never overwritten.
pub const SHIP_TABLE: &str = "ship";
pub const CURSOR_KEY: &[u8] = b"cursor";
pub const LOCAL_ACK_TABLE: &str = "ship_local";
pub const ROLE_ENV: &str = "SUBSTRATE_SHIP_ROLE";
pub const ORIGIN_ENV: &str = "SUBSTRATE_SHIP_ORIGIN";
pub const FAILOVER_RO_ENV: &str = "SUBSTRATE_FAILOVER_RO";
pub const FAILOVER_FLAG_ENV: &str = "SUBSTRATE_FAILOVER_FLAG";
/// Upper bound on one shipped batch (wire body cap).
pub const MAX_BATCH_BYTES: usize = 256 << 20;
/// Same bound the wire's own writes use for a delta commit.
pub const SHIP_MAX_DELTA: usize = 50_000;
const FRAME_MAGIC: &[u8; 8] = b"SHIPv1\0\0";

// ------------------------------------------------------------------ roles

pub fn origin() -> String {
    std::env::var(ORIGIN_ENV)
        .ok()
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or_else(|| "desktop-a".into())
}

pub fn local_prefix() -> String {
    format!("origin/{}/", origin())
}

/// `SUBSTRATE_SHIP_ROLE=replica`: this engine applies shipped commits and
/// keeps its own writes in the local family. Anything else = primary.
pub fn is_replica() -> bool {
    std::env::var(ROLE_ENV).as_deref() == Ok("replica")
}

/// Read-only failover flag. Env for a whole run, flag FILE for a drill.
pub fn failover_readonly() -> bool {
    if std::env::var(FAILOVER_RO_ENV).as_deref() == Ok("1") {
        return true;
    }
    match std::env::var(FAILOVER_FLAG_ENV) {
        Ok(p) if !p.is_empty() => {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            opts.open(Path::new(&p))
                .and_then(|f| f.metadata())
                .is_ok_and(|m| m.file_type().is_file())
        }
        _ => false,
    }
}

pub fn role() -> &'static str {
    match (failover_readonly(), is_replica()) {
        (true, _) => "readonly-failover",
        (false, true) => "replica",
        (false, false) => "primary",
    }
}

pub fn is_local_id(id: u64) -> bool {
    id >= LOCAL_ID_BASE
}

/// Namespace in the local family (idempotent).
pub fn local_namespace(ns: &str) -> String {
    let p = local_prefix();
    if ns.starts_with(&p) {
        ns.to_string()
    } else {
        format!("{p}{}", ns.trim_start_matches('/'))
    }
}

/// The namespace a local row is PROPOSED under on the primary.
pub fn strip_local(ns: &str) -> &str {
    let p = local_prefix();
    ns.strip_prefix(p.as_str()).unwrap_or(ns)
}

/// Mint one local id (reserved range, never collides with a primary id).
pub fn alloc_local(store: &mut Store) -> u64 {
    store.raise_next_id(LOCAL_ID_BASE);
    store.alloc_ids(1)
}

// ------------------------------------------------------------------ errors

#[derive(Debug)]
pub enum ShipError {
    NotSeeded,
    Lineage { expected: String, found: String },
    Anchor(String),
    Gap { cursor_off: u64, batch_from: u64 },
    LocalConflict { table: String, id: u64 },
    Corrupt(String),
    Frame(String),
    Io(String),
    Store(String),
    Role(String),
    Busy,
}

impl std::fmt::Display for ShipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShipError::NotSeeded => write!(f, "replica has no ship cursor: run `augmem ship seed` on a byte copy of the primary first"),
            ShipError::Lineage { expected, found } => write!(f, "lineage mismatch: replica follows {expected}, primary file is {found} (primary compacted/replaced): RESEED"),
            ShipError::Anchor(m) => write!(f, "anchor refused: {m}: RESEED"),
            ShipError::Gap { cursor_off, batch_from } => write!(f, "gap: replica cursor at {cursor_off}, batch starts at {batch_from}; produce from the replica's cursor"),
            ShipError::LocalConflict { table, id } => write!(f, "primary op touches local-family id {id} in {table}: REFUSED (local rows are never overwritten)"),
            ShipError::Corrupt(m) => write!(f, "corrupt page range: {m}"),
            ShipError::Frame(m) => write!(f, "bad ship frame: {m}"),
            ShipError::Io(m) => write!(f, "io: {m}"),
            ShipError::Store(m) => write!(f, "store: {m}"),
            ShipError::Role(m) => write!(f, "role: {m}"),
            ShipError::Busy => write!(f, "parity busy or deadline exceeded; retry later"),
        }
    }
}
impl std::error::Error for ShipError {}
impl From<std::io::Error> for ShipError {
    fn from(e: std::io::Error) -> Self {
        ShipError::Io(e.to_string())
    }
}
impl From<StoreError> for ShipError {
    fn from(e: StoreError) -> Self {
        ShipError::Store(e.to_string())
    }
}
pub type R<T> = std::result::Result<T, ShipError>;

// ------------------------------------------------------------------ cursor

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Cursor {
    pub lineage: String,
    /// primary byte offset one past the last applied T_COMMIT page
    pub anchor_off: u64,
    /// that T_COMMIT page's seq
    pub anchor_seq: u64,
    /// the primary's change stamp as of the anchor commit
    pub primary_stamp: u64,
    pub groups_applied: u64,
    pub ops_applied: u64,
    pub updated_at: i64,
}

impl Cursor {
    /// The `--since` token: `LINEAGE.OFF.SEQ`.
    pub fn token(&self) -> String {
        format!("{}.{}.{}", self.lineage, self.anchor_off, self.anchor_seq)
    }
}

pub fn parse_token(t: &str) -> R<(String, u64, u64)> {
    let mut it = t.trim().split('.');
    let (Some(l), Some(o), Some(s), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err(ShipError::Anchor(format!(
            "bad --since token {t:?} (want LINEAGE.OFF.SEQ)"
        )));
    };
    let o = o
        .parse()
        .map_err(|_| ShipError::Anchor("bad offset in token".into()))?;
    let s = s
        .parse()
        .map_err(|_| ShipError::Anchor("bad seq in token".into()))?;
    Ok((l.to_string(), o, s))
}

pub fn load_cursor(store: &Store) -> R<Option<Cursor>> {
    match store.get_raw(SHIP_TABLE, CURSOR_KEY)? {
        None => Ok(None),
        Some(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| ShipError::Store(format!("cursor row undecodable: {e}"))),
    }
}

fn stage_cursor(store: &mut Store, c: &Cursor) -> R<()> {
    store.ensure_table(SHIP_TABLE)?;
    let b = serde_json::to_vec(c).map_err(|e| ShipError::Store(e.to_string()))?;
    store.put_raw(SHIP_TABLE, CURSOR_KEY, &b)?;
    Ok(())
}

// ------------------------------------------------------------------ page range reading

fn read_page_at(f: &mut File, off: u64, buf: &mut [u8]) -> R<()> {
    f.seek(SeekFrom::Start(off))?;
    f.read_exact(buf)
        .map_err(|e| ShipError::Corrupt(format!("short read at {off}: {e}")))
}

/// Superblock of a store file. The writer rewrites page 0 in place at every
/// commit; a torn read fails the CRC, so retry a few times.
fn read_super(f: &mut File) -> R<augmemdb::SuperBlock> {
    let mut buf = vec![0u8; PAGE_LEN];
    for attempt in 0..20 {
        read_page_at(f, 0, &mut buf)?;
        if let Some((augmemdb::T_SUPER, _, _, _, payload)) = augmemdb::page_decode(&buf) {
            if let Some(sb) = augmemdb::parse_super(&payload) {
                if sb.base_end > 0 {
                    return Ok(sb);
                }
                return Err(ShipError::Corrupt(
                    "store has no committed directory (v0 or empty)".into(),
                ));
            }
            return Err(ShipError::Corrupt("unknown superblock layout".into()));
        }
        std::thread::sleep(std::time::Duration::from_millis(5 * (attempt + 1)));
    }
    Err(ShipError::Corrupt("superblock failed CRC 20 times".into()))
}

/// Fingerprint of a store file's lineage: BLAKE3 of page 1 (the first page
/// ever appended; append-only means it never changes until a compaction).
fn lineage_of(f: &mut File) -> R<String> {
    let mut buf = vec![0u8; PAGE_LEN];
    read_page_at(f, PAGE_LEN as u64, &mut buf)?;
    Ok(blake3::hash(&buf).to_hex()[..32].to_string())
}

/// The newest sealed commit of a store file: (offset just past its T_COMMIT
/// page, its seq, valid end). The commit page sits immediately before the
/// directory chain the superblock names (delta chain if v2, else base).
fn last_commit(f: &mut File) -> R<(u64, u64, u64)> {
    let sb = read_super(f)?;
    let chain_start = match sb.delta {
        Some((ds, _)) => ds,
        None => sb.base_start,
    };
    if chain_start < 2 * PAGE_LEN as u64 {
        return Err(ShipError::Anchor(
            "no commit page before the directory chain".into(),
        ));
    }
    let commit_off = chain_start - PAGE_LEN as u64;
    let mut buf = vec![0u8; PAGE_LEN];
    read_page_at(f, commit_off, &mut buf)?;
    match augmemdb::page_decode(&buf) {
        Some((augmemdb::T_COMMIT, seq, _, _, _)) => Ok((chain_start, seq, sb.end())),
        _ => Err(ShipError::Anchor(format!(
            "page at {commit_off} is not a T_COMMIT"
        ))),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Op {
    Put {
        table: String,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Del {
        table: String,
        key: Vec<u8>,
    },
}

impl Op {
    fn table(&self) -> &str {
        match self {
            Op::Put { table, .. } | Op::Del { table, .. } => table,
        }
    }
    fn key(&self) -> &[u8] {
        match self {
            Op::Put { key, .. } | Op::Del { key, .. } => key,
        }
    }
    fn size(&self) -> usize {
        match self {
            Op::Put { table, key, value } => 11 + table.len() + key.len() + value.len(),
            Op::Del { table, key } => 7 + table.len() + key.len(),
        }
    }
}

/// One primary commit: the ops its T_COMMIT page sealed, in seq order.
#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub commit_seq: u64,
    /// primary byte offset one past this group's T_COMMIT page
    pub end_off: u64,
    /// primary change stamp written in this commit, if any
    pub stamp: Option<u64>,
    pub ops: Vec<Op>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct BatchHeader {
    pub lineage: String,
    pub from_off: u64,
    pub from_seq: u64,
    /// primary valid end when the batch was produced
    pub valid_end: u64,
    pub groups: u64,
    pub ops: u64,
    /// true = the batch reaches the primary's valid end (caught up)
    pub complete: bool,
    /// primary change stamp at the batch's last group (or 0 = none seen)
    pub last_stamp: u64,
    pub produced_at: i64,
    pub pages_read: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Batch {
    pub header: BatchHeader,
    pub groups: Vec<Group>,
}

/// PRODUCER. Read-only; never takes the writer lock; never reads past the
/// sealed valid end. `max_bytes` bounds the batch at a group boundary (one
/// group is always shipped whole, however large).
fn open_ship_readonly(path: &Path) -> std::io::Result<File> {
    let mut cursor = std::path::PathBuf::new();
    for comp in path.components() {
        cursor.push(comp.as_os_str());
        match std::fs::symlink_metadata(&cursor) {
            Ok(m)
                if m.file_type().is_symlink()
                    && !crate::augmemdb::is_macos_system_root_symlink(&cursor) =>
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("ship refuses symlink path component: {}", cursor.display()),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("ship store path is not a regular file: {}", path.display()),
        ));
    }
    Ok(f)
}

pub fn produce(
    path: &Path,
    lineage: &str,
    from_off: u64,
    from_seq: u64,
    max_bytes: usize,
    now: i64,
) -> R<Batch> {
    let mut f = open_ship_readonly(path)?;
    let sb = read_super(&mut f)?;
    let found = lineage_of(&mut f)?;
    if found != lineage {
        return Err(ShipError::Lineage {
            expected: lineage.into(),
            found,
        });
    }
    let valid_end = sb.end();
    if !from_off.is_multiple_of(PAGE_LEN as u64)
        || from_off < 2 * PAGE_LEN as u64
        || from_off > valid_end
    {
        return Err(ShipError::Anchor(format!(
            "offset {from_off} outside the sealed range (valid end {valid_end})"
        )));
    }
    let mut buf = vec![0u8; PAGE_LEN];
    read_page_at(&mut f, from_off - PAGE_LEN as u64, &mut buf)?;
    match augmemdb::page_decode(&buf) {
        Some((augmemdb::T_COMMIT, seq, _, _, _)) if seq == from_seq => {}
        Some((t, seq, _, _, _)) => {
            return Err(ShipError::Anchor(format!(
                "page before {from_off} is type {t} seq {seq}, expected T_COMMIT seq {from_seq}"
            )))
        }
        None => {
            return Err(ShipError::Anchor(format!(
                "page before {from_off} fails CRC"
            )))
        }
    }

    f.seek(SeekFrom::Start(from_off))?;
    let mut r = BufReader::with_capacity(4 << 20, f);
    // seq -> (is_delete, reassembled record blob); BTreeMap = seq order
    let mut staged: std::collections::BTreeMap<u64, (bool, Vec<u8>)> = Default::default();
    let mut groups = Vec::new();
    let (mut off, mut bytes, mut nops, mut pages) = (from_off, 0usize, 0u64, 0u64);
    let mut last_stamp = 0u64;
    let mut stopped_early = false;
    while off + PAGE_LEN as u64 <= valid_end {
        r.read_exact(&mut buf)
            .map_err(|e| ShipError::Corrupt(format!("short read at {off}: {e}")))?;
        pages += 1;
        let Some((ptype, seq, _, _, payload)) = augmemdb::page_decode(&buf) else {
            return Err(ShipError::Corrupt(format!(
                "page at {off} fails CRC inside the sealed range"
            )));
        };
        off += PAGE_LEN as u64;
        match ptype {
            augmemdb::T_DATA => staged
                .entry(seq)
                .or_insert((false, Vec::new()))
                .1
                .extend_from_slice(&payload),
            augmemdb::T_DEL => {
                staged.insert(seq, (true, payload));
            }
            augmemdb::T_COMMIT => {
                let mut ops = Vec::with_capacity(staged.len());
                let mut stamp = None;
                for (s, (del, blob)) in std::mem::take(&mut staged) {
                    if s >= seq {
                        return Err(ShipError::Corrupt(format!(
                            "record seq {s} not sealed by commit {seq}"
                        )));
                    }
                    let rec = augmemdb::Record::decode(&blob).ok_or_else(|| {
                        ShipError::Corrupt(format!("record seq {s} does not reassemble"))
                    })?;
                    let op = if del {
                        Op::Del {
                            table: rec.table,
                            key: rec.key,
                        }
                    } else {
                        if rec.table == crate::store::META_CHANGE_STAMP_TABLE
                            && rec.key == crate::store::META_CHANGE_STAMP_KEY
                            && rec.value.len() == 8
                        {
                            stamp = Some(u64::from_le_bytes(rec.value[..8].try_into().unwrap()));
                        }
                        Op::Put {
                            table: rec.table,
                            key: rec.key,
                            value: rec.value,
                        }
                    };
                    bytes += op.size();
                    ops.push(op);
                }
                if let Some(s) = stamp {
                    last_stamp = s;
                }
                nops += ops.len() as u64;
                groups.push(Group {
                    commit_seq: seq,
                    end_off: off,
                    stamp,
                    ops,
                });
                if bytes >= max_bytes && off < valid_end {
                    stopped_early = true;
                    break;
                }
            }
            _ => {} // T_DIR chains (primary's private index), T_SUPER
        }
    }
    Ok(Batch {
        header: BatchHeader {
            lineage: lineage.into(),
            from_off,
            from_seq,
            valid_end,
            groups: groups.len() as u64,
            ops: nops,
            complete: !stopped_early,
            last_stamp,
            produced_at: now,
            pages_read: pages,
        },
        groups,
    })
}

// ------------------------------------------------------------------ frame

fn put_bytes(out: &mut Vec<u8>, b: &[u8], wide: bool) {
    if wide {
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    } else {
        out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    }
    out.extend_from_slice(b);
}

/// Wire format: MAGIC | hlen u32 | header JSON | groups | 'E' | blake3(all
/// previous bytes). Group: 'G' seq u64 end u64 stamp u64(+1, 0=none) n u32,
/// then ops 'P' t16 k32 v32 / 'D' t16 k32.
pub fn encode(b: &Batch) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(FRAME_MAGIC);
    let h = serde_json::to_vec(&b.header).unwrap();
    out.extend_from_slice(&(h.len() as u32).to_le_bytes());
    out.extend_from_slice(&h);
    for g in &b.groups {
        out.push(b'G');
        out.extend_from_slice(&g.commit_seq.to_le_bytes());
        out.extend_from_slice(&g.end_off.to_le_bytes());
        out.extend_from_slice(
            &g.stamp
                .map(|s| s.saturating_add(1))
                .unwrap_or(0)
                .to_le_bytes(),
        );
        out.extend_from_slice(&(g.ops.len() as u32).to_le_bytes());
        for op in &g.ops {
            match op {
                Op::Put { table, key, value } => {
                    out.push(b'P');
                    put_bytes(&mut out, table.as_bytes(), false);
                    put_bytes(&mut out, key, true);
                    put_bytes(&mut out, value, true);
                }
                Op::Del { table, key } => {
                    out.push(b'D');
                    put_bytes(&mut out, table.as_bytes(), false);
                    put_bytes(&mut out, key, true);
                }
            }
        }
    }
    out.push(b'E');
    let h = blake3::hash(&out);
    out.extend_from_slice(h.as_bytes());
    out
}

struct Cur<'a> {
    b: &'a [u8],
    i: usize,
}
impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        let end = self
            .i
            .checked_add(n)
            .filter(|&e| e <= self.b.len())
            .ok_or_else(|| ShipError::Frame("truncated".into()))?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }
    fn u8(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> R<usize> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as usize)
    }
    fn u32(&mut self) -> R<usize> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
    fn u64(&mut self) -> R<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
}

/// Decode and VERIFY a frame (trailer hash over every byte) before a single
/// op is handed to apply: a truncated or altered transfer applies nothing.
pub fn decode(bytes: &[u8]) -> R<Batch> {
    if bytes.len() < FRAME_MAGIC.len() + 4 + 33 || &bytes[..8] != FRAME_MAGIC {
        return Err(ShipError::Frame("missing SHIPv1 magic".into()));
    }
    let body = &bytes[..bytes.len() - 32];
    if blake3::hash(body).as_bytes() != &bytes[bytes.len() - 32..] {
        return Err(ShipError::Frame(
            "trailer hash mismatch (truncated or altered)".into(),
        ));
    }
    let mut c = Cur { b: body, i: 8 };
    let hl = c.u32()?;
    let header: BatchHeader = serde_json::from_slice(c.take(hl)?)
        .map_err(|e| ShipError::Frame(format!("header: {e}")))?;
    let mut groups = Vec::new();
    loop {
        match c.u8()? {
            b'E' => break,
            b'G' => {
                let commit_seq = c.u64()?;
                let end_off = c.u64()?;
                let st = c.u64()?;
                let n = c.u32()?;
                // Minimum encoded size per Op is 7 bytes: kind(1) + tl(2) + kl(4).
                let rem = c.b.len().saturating_sub(c.i);
                if n > rem / 7 {
                    return Err(ShipError::Frame("op count exceeds frame size".into()));
                }
                let mut ops = Vec::with_capacity(n.min(1 << 16));
                for _ in 0..n {
                    let kind = c.u8()?;
                    let tl = c.u16()?;
                    let table = String::from_utf8(c.take(tl)?.to_vec())
                        .map_err(|_| ShipError::Frame("table not utf8".into()))?;
                    let kl = c.u32()?;
                    let key = c.take(kl)?.to_vec();
                    ops.push(match kind {
                        b'P' => {
                            let vl = c.u32()?;
                            Op::Put {
                                table,
                                key,
                                value: c.take(vl)?.to_vec(),
                            }
                        }
                        b'D' => Op::Del { table, key },
                        k => return Err(ShipError::Frame(format!("op kind {k}"))),
                    });
                }
                groups.push(Group {
                    commit_seq,
                    end_off,
                    stamp: if st == 0 { None } else { Some(st - 1) },
                    ops,
                });
            }
            k => return Err(ShipError::Frame(format!("record kind {k}"))),
        }
    }
    if c.i != body.len() || groups.len() as u64 != header.groups {
        return Err(ShipError::Frame("group count / length mismatch".into()));
    }
    Ok(Batch { header, groups })
}

// ------------------------------------------------------------------ seed + apply

#[derive(Serialize, Clone, Debug)]
pub struct SeedReport {
    pub cursor: Cursor,
    pub replaced: Option<Cursor>,
}

/// SEED a replica that is a BYTE COPY of the primary (weekly snapshot, or a
/// copy taken with the primary quiescent): the cursor is the copy's own last
/// sealed commit. The producer re-verifies that anchor against the primary on
/// every run, so a copy that is NOT a prefix of the primary is refused at the
/// first ship, never silently merged.
pub fn seed(store: &mut Store, now: i64, force: bool) -> R<SeedReport> {
    let existing = load_cursor(store)?;
    if existing.is_some() && !force {
        return Err(ShipError::Role(
            "already seeded (pass --force to re-anchor)".into(),
        ));
    }
    let path = store
        .snapshot_path()
        .ok_or_else(|| ShipError::Store("seed needs the native backend".into()))?;
    let mut f = open_ship_readonly(&path)?;
    let lineage = lineage_of(&mut f)?;
    let (anchor_off, anchor_seq, _) = last_commit(&mut f)?;
    let cursor = Cursor {
        lineage,
        anchor_off,
        anchor_seq,
        primary_stamp: store.change_stamp()?,
        groups_applied: 0,
        ops_applied: 0,
        updated_at: now,
    };
    stage_cursor(store, &cursor)?;
    if let Err(e) = store.commit_delta(SHIP_MAX_DELTA) {
        let _ = store.discard_staged();
        return Err(e.into());
    }
    Ok(SeedReport {
        cursor,
        replaced: existing,
    })
}

/// The cursor a fresh producer run on THIS file would start from (used by the
/// primary side to self-check a token, and by tests).
pub fn file_head(path: &Path) -> R<(String, u64, u64, u64)> {
    let mut f = open_ship_readonly(path)?;
    let lineage = lineage_of(&mut f)?;
    let (o, s, end) = last_commit(&mut f)?;
    Ok((lineage, o, s, end))
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct ApplyReport {
    pub groups_applied: u64,
    pub groups_skipped: u64,
    pub ops_put: u64,
    pub ops_del: u64,
    pub ops_host_local_skipped: u64,
    pub commits: u64,
    pub caught_up: bool,
    pub cursor: Option<Cursor>,
    /// ids of `nodes` rows written by this apply (for an index append)
    #[serde(skip)]
    pub node_ids: Vec<u64>,
    pub node_rows_written: u64,
    pub elapsed_ms: u128,
}

#[derive(Clone, Copy, Debug)]
pub struct ApplyOpts {
    /// seal (commit + cursor) after at least this many ops
    pub ops_per_commit: usize,
    /// TEST ONLY: abort the process after this many seals (kill -9 drill)
    pub abort_after_commits: Option<u64>,
}
impl Default for ApplyOpts {
    fn default() -> Self {
        ApplyOpts {
            ops_per_commit: 20_000,
            abort_after_commits: None,
        }
    }
}

fn host_local(table: &str, key: &[u8]) -> bool {
    table == SHIP_TABLE
        || table == LOCAL_ACK_TABLE
        || (table == crate::store::META_CHANGE_STAMP_TABLE
            && key == crate::store::META_CHANGE_STAMP_KEY)
}

fn seal(store: &mut Store, cur: &Cursor) -> R<()> {
    let r = stage_cursor(store, cur)
        .and_then(|_| store.commit_delta(SHIP_MAX_DELTA).map_err(Into::into));
    if r.is_err() {
        let _ = store.discard_staged();
    }
    r
}

/// APPLY under the caller's single writer. On any error nothing staged by the
/// failing chunk survives (discard_staged) and the cursor still names the last
/// sealed chunk.
pub fn apply(store: &mut Store, batch: &Batch, opts: ApplyOpts, now: i64) -> R<ApplyReport> {
    let t0 = std::time::Instant::now();
    let mut cur = load_cursor(store)?.ok_or(ShipError::NotSeeded)?;
    let h = &batch.header;
    if h.lineage != cur.lineage {
        return Err(ShipError::Lineage {
            expected: cur.lineage.clone(),
            found: h.lineage.clone(),
        });
    }
    if h.from_off > cur.anchor_off {
        return Err(ShipError::Gap {
            cursor_off: cur.anchor_off,
            batch_from: h.from_off,
        });
    }
    if h.from_off == cur.anchor_off && h.from_seq != cur.anchor_seq {
        return Err(ShipError::Anchor(format!(
            "batch from seq {} != cursor seq {}",
            h.from_seq, cur.anchor_seq
        )));
    }
    if h.from_off < cur.anchor_off
        && !batch
            .groups
            .iter()
            .any(|g| g.end_off == cur.anchor_off && g.commit_seq == cur.anchor_seq)
    {
        return Err(ShipError::Anchor(
            "batch overlaps the cursor but does not contain its anchor commit".into(),
        ));
    }
    let mut rep = ApplyReport::default();
    let mut pending = 0usize;
    let mut unsealed_groups = 0u64;
    for g in &batch.groups {
        if g.end_off <= cur.anchor_off {
            rep.groups_skipped += 1;
            continue;
        }
        for op in &g.ops {
            let (t, k) = (op.table(), op.key());
            if host_local(t, k) {
                rep.ops_host_local_skipped += 1;
                continue;
            }
            if t == "nodes" && k.len() == 8 {
                let id = u64::from_be_bytes(k.try_into().unwrap());
                if is_local_id(id) {
                    let _ = store.discard_staged();
                    return Err(ShipError::LocalConflict {
                        table: t.into(),
                        id,
                    });
                }
                rep.node_rows_written += 1;
                if rep.node_ids.len() < 100_000 {
                    rep.node_ids.push(id);
                }
            }
            let r = match op {
                Op::Put { table, key, value } => {
                    rep.ops_put += 1;
                    store
                        .ensure_table(table)
                        .and_then(|_| store.apply_replicated_raw(table, key, Some(value)))
                }
                Op::Del { table, key } => {
                    rep.ops_del += 1;
                    store.apply_replicated_raw(table, key, None)
                }
            };
            if let Err(e) = r {
                let _ = store.discard_staged();
                return Err(e.into());
            }
        }
        pending += g.ops.len();
        unsealed_groups += 1;
        cur.anchor_off = g.end_off;
        cur.anchor_seq = g.commit_seq;
        if let Some(s) = g.stamp {
            cur.primary_stamp = s;
        }
        cur.groups_applied += 1;
        cur.ops_applied += g.ops.len() as u64;
        cur.updated_at = now;
        rep.groups_applied += 1;
        if pending >= opts.ops_per_commit {
            seal(store, &cur)?;
            rep.commits += 1;
            pending = 0;
            unsealed_groups = 0;
            if let Some(n) = opts.abort_after_commits {
                if rep.commits >= n {
                    eprintln!(
                        "ship: TEST ABORT after {} sealed commits (cursor {})",
                        rep.commits,
                        cur.token()
                    );
                    std::process::abort();
                }
            }
        }
    }
    if unsealed_groups > 0 {
        seal(store, &cur)?;
        rep.commits += 1;
    }
    rep.caught_up = h.complete;
    rep.cursor = Some(cur);
    rep.elapsed_ms = t0.elapsed().as_millis();
    Ok(rep)
}

// ------------------------------------------------------------------ parity

#[derive(Serialize, Debug)]
pub struct Parity {
    pub role: &'static str,
    /// this store's own change stamp (host-local, monotonic)
    pub change_stamp: u64,
    /// primary stamp this state corresponds to: the cursor's on a replica,
    /// the store's own on a primary
    pub primary_stamp: u64,
    pub since: Option<String>,
    pub cursor: Option<Cursor>,
    pub rows_total: u64,
    pub rows_primary_origin: u64,
    pub rows_local: u64,
    pub rows_local_unproposed: u64,
    /// BLAKE3 over primary-origin `nodes` rows, id-sorted: id_be || len || value
    pub nodes_hash: String,
    /// same over the local family (preservation check)
    pub local_hash: String,
    pub undecodable: u64,
    /// census over primary-origin rows only (comparable across hosts)
    pub census: Census,
    pub consistent: bool,
    pub elapsed_ms: u128,
}

struct ParityAcc {
    acc: CensusAcc,
    h: blake3::Hasher,
    lh: blake3::Hasher,
    prim: u64,
    local: u64,
    local_unproposed: u64,
    undecodable: u64,
}

impl ParityAcc {
    fn new() -> Self {
        ParityAcc {
            acc: CensusAcc::new(),
            h: blake3::Hasher::new(),
            lh: blake3::Hasher::new(),
            prim: 0,
            local: 0,
            local_unproposed: 0,
            undecodable: 0,
        }
    }
    fn add(&mut self, store: &Store, id: u64, v: &[u8]) {
        let hh = if is_local_id(id) {
            &mut self.lh
        } else {
            &mut self.h
        };
        hh.update(&id.to_be_bytes());
        hh.update(&(v.len() as u64).to_le_bytes());
        hh.update(v);
        if is_local_id(id) {
            self.local += 1;
            if matches!(store.get_raw(LOCAL_ACK_TABLE, &id.to_be_bytes()), Ok(None)) {
                self.local_unproposed += 1;
            }
            return;
        }
        self.prim += 1;
        match serde_json::from_slice::<Node>(v) {
            Ok(n) => self.acc.add(&n),
            Err(_) => self.undecodable += 1,
        }
    }
}

fn finish_parity(
    p: ParityAcc,
    store_stamp: u64,
    cursor: Option<Cursor>,
    consistent: bool,
    t0: std::time::Instant,
) -> Parity {
    let primary_stamp = cursor
        .as_ref()
        .map(|c| c.primary_stamp)
        .unwrap_or(store_stamp);
    Parity {
        role: role(),
        change_stamp: store_stamp,
        primary_stamp,
        since: cursor.as_ref().map(Cursor::token),
        cursor,
        rows_total: p.prim + p.local,
        rows_primary_origin: p.prim,
        rows_local: p.local,
        rows_local_unproposed: p.local_unproposed,
        nodes_hash: p.h.finalize().to_hex().to_string(),
        local_hash: p.lh.finalize().to_hex().to_string(),
        undecodable: p.undecodable,
        census: p.acc.finish(),
        consistent,
        elapsed_ms: t0.elapsed().as_millis(),
    }
}

/// Parity of a store the caller holds exclusively (CLI, read-only snapshot).
pub fn parity(store: &Store) -> R<Parity> {
    let t0 = std::time::Instant::now();
    let stamp = store.change_stamp()?;
    let cursor = load_cursor(store)?;
    let mut p = ParityAcc::new();
    for id in store.node_ids()? {
        if let Some(v) = store.get_raw("nodes", &id.to_be_bytes())? {
            p.add(store, id, &v);
        }
    }
    Ok(finish_parity(p, stamp, cursor, true, t0))
}

const PARITY_IDS_PER_SLICE: usize = 512;
const PARITY_LOCK_HOLD: std::time::Duration = std::time::Duration::from_millis(2);
const PARITY_FAIRNESS_REST_EVERY: usize = 16;
const PARITY_FAIRNESS_REST: std::time::Duration = std::time::Duration::from_millis(1);
const PARITY_CONTENTION_RETRY: std::time::Duration = std::time::Duration::from_millis(1);

fn parity_should_rest_after_slice(slices_since_rest: &mut usize) -> bool {
    *slices_since_rest += 1;
    if *slices_since_rest >= PARITY_FAIRNESS_REST_EVERY {
        *slices_since_rest = 0;
        true
    } else {
        false
    }
}

/// Parity of a SERVED store: ids once, then rows in short lock-holding
/// slices (the census discipline). Each lock is held for at most 2 ms; a
/// larger id cap avoids needless reacquisitions for fast rows. A bounded rest
/// every 16 slices leaves a fairness window without imposing a 1 ms floor on
/// every slice. Transient lock contention is retried only within this scan's
/// deadline, rather than immediately failing the whole parity request.
/// `consistent` = the change stamp did not move during the scan.
pub fn parity_sliced(store: &Arc<Mutex<Store>>) -> R<Parity> {
    parity_sliced_budget(store, std::time::Duration::from_secs(30))
}

fn parity_sliced_budget(store: &Arc<Mutex<Store>>, budget: std::time::Duration) -> R<Parity> {
    parity_sliced_budget_with_hooks(store, budget, || {}, |_| {})
}

fn parity_sliced_budget_with_hooks<AfterSnapshot, AfterSlice>(
    store: &Arc<Mutex<Store>>,
    budget: std::time::Duration,
    after_snapshot: AfterSnapshot,
    mut after_slice: AfterSlice,
) -> R<Parity>
where
    AfterSnapshot: FnOnce(),
    AfterSlice: FnMut(usize),
{
    let t0 = std::time::Instant::now();
    let deadline = t0 + budget;
    let lock = || loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(ShipError::Busy);
        }
        match store.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(std::sync::TryLockError::Poisoned(_)) => return Err(ShipError::Busy),
            Err(std::sync::TryLockError::WouldBlock) => {
                let remaining = deadline.saturating_duration_since(now);
                if remaining.is_zero() {
                    return Err(ShipError::Busy);
                }
                std::thread::sleep(PARITY_CONTENTION_RETRY.min(remaining));
            }
        }
    };
    let (ids, stamp0) = {
        let s = lock()?;
        let _ = s.refresh();
        (s.node_ids()?, s.change_stamp()?)
    };
    let mut p = ParityAcc::new();
    let mut pos = 0;
    after_snapshot();
    let mut slices_since_rest = 0;
    let mut slice_count = 0usize;
    while pos < ids.len() {
        let slice = std::time::Instant::now();
        let s = lock()?;
        let end = (pos + PARITY_IDS_PER_SLICE).min(ids.len());
        while pos < end {
            let id = ids[pos];
            if let Some(v) = s.get_raw("nodes", &id.to_be_bytes())? {
                p.add(&s, id, &v);
            }
            pos += 1;
            if std::time::Instant::now() >= deadline {
                return Err(ShipError::Busy);
            }
            if slice.elapsed() >= PARITY_LOCK_HOLD {
                break;
            }
        }
        drop(s);
        slice_count += 1;
        after_slice(slice_count);
        if pos < ids.len() {
            if parity_should_rest_after_slice(&mut slices_since_rest) {
                std::thread::sleep(PARITY_FAIRNESS_REST);
            } else {
                std::thread::yield_now();
            }
        }
    }
    let s = lock()?;
    let _ = s.refresh();
    let stamp1 = s.change_stamp()?;
    let cursor = load_cursor(&s)?;
    Ok(finish_parity(p, stamp1, cursor, stamp0 == stamp1, t0))
}

// ------------------------------------------------------------------ local family

/// One local row, as proposed back to the primary.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LocalItem {
    pub local_id: u64,
    /// namespace on the primary (local prefix stripped)
    pub namespace: String,
    pub title: String,
    pub content: String,
    pub actor: String,
    pub created_at: i64,
    pub origin: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Ack {
    pub local_id: u64,
    pub plan_id: Option<String>,
    /// pending | noop | duplicate | error:<msg>
    pub state: String,
    pub at: i64,
}

/// Write one local-family node (offline / CLI path; the wire path is /save in
/// replica role, which routes into the same family).
pub fn save_local(
    store: &mut Store,
    namespace: &str,
    title: &str,
    content: &str,
    actor: &str,
    now: i64,
) -> R<u64> {
    let id = alloc_local(store);
    let n = Node::new(
        id,
        title,
        content,
        local_namespace(namespace),
        Class::Memory,
        actor,
        now,
    );
    let r = store
        .put_node(&n)
        .and_then(|_| store.commit_delta(SHIP_MAX_DELTA));
    if let Err(e) = r {
        let _ = store.discard_staged();
        return Err(e.into());
    }
    Ok(id)
}

/// Local rows not yet acked as proposed.
pub fn local_pending(store: &Store) -> R<Vec<LocalItem>> {
    let mut out = Vec::new();
    for id in store.node_ids()?.into_iter().filter(|i| is_local_id(*i)) {
        if store.get_raw(LOCAL_ACK_TABLE, &id.to_be_bytes())?.is_some() {
            continue;
        }
        if let Some(n) = store.get_node(id)? {
            if !n.is_live() {
                continue;
            }
            out.push(LocalItem {
                local_id: id,
                namespace: strip_local(&n.namespace).to_string(),
                title: n.title,
                content: n.content,
                actor: n.actor,
                created_at: n.created_at,
                origin: origin(),
            });
        }
    }
    Ok(out)
}

/// Record acks for local rows (replica side). Rows are kept; only the ack is
/// added. Unknown or non-local ids are refused.
pub fn local_ack(store: &mut Store, acks: &[Ack]) -> R<usize> {
    store.ensure_table(LOCAL_ACK_TABLE)?;
    let mut n = 0;
    for a in acks {
        if !is_local_id(a.local_id) || store.get_node(a.local_id)?.is_none() {
            let _ = store.discard_staged();
            return Err(ShipError::Role(format!(
                "ack for non-local or unknown id {}",
                a.local_id
            )));
        }
        if a.state.starts_with("error") {
            continue; // not proposed: stays pending, re-exported next tick
        }
        let b = serde_json::to_vec(a).map_err(|e| ShipError::Store(e.to_string()))?;
        store.put_raw(LOCAL_ACK_TABLE, &a.local_id.to_be_bytes(), &b)?;
        n += 1;
    }
    if n > 0 {
        if let Err(e) = store.commit_delta(SHIP_MAX_DELTA) {
            let _ = store.discard_staged();
            return Err(e.into());
        }
    }
    Ok(n)
}

/// The body `POST /propose` takes for one local item. Shared by the offline
/// path below and the timer's wire path (the script posts exactly this).
pub fn propose_body(it: &LocalItem) -> serde_json::Value {
    serde_json::json!({
        "namespace": it.namespace,
        "title": it.title,
        "content": it.content,
        "proposer": format!("replica:{}", it.origin),
        "candidate_ids": [],
    })
}

/// PRIMARY side, offline (a store copy no engine holds): turn local items
/// into pending proposal plans. Live primaries take the same body on
/// `POST /propose` (SUBSTRATE_PROPOSE_ROUTE=1).
pub fn propose_items(store: &Arc<Mutex<Store>>, items: &[LocalItem], now: i64) -> Vec<Ack> {
    items
        .iter()
        .map(|it| {
            let body = serde_json::to_vec(&propose_body(it)).unwrap();
            let (code, v) = crate::propose::propose_at(store, &body, &[], now);
            let state = if code != 200 {
                format!(
                    "error:{code}:{}",
                    v.get("error").and_then(|e| e.as_str()).unwrap_or("?")
                )
            } else if v["duplicate"].as_bool() == Some(true) {
                "duplicate".into()
            } else {
                v["plan"]["state"].as_str().unwrap_or("pending").to_string()
            };
            Ack {
                local_id: it.local_id,
                plan_id: v["plan"]["id"].as_str().map(str::to_owned),
                state,
                at: now,
            }
        })
        .collect()
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("w3p6-ship-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn node(id: u64, t: &str) -> Node {
        Node::new(
            id,
            t,
            format!("body of {t} with words {id}"),
            "project/ship/test",
            Class::Memory,
            "agent:test",
            1_800_000_000,
        )
    }

    /// Byte copy of a store dir (the seed precondition).
    fn copy_store(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        std::fs::copy(from.join("store.mdbx"), to.join("store.mdbx")).unwrap();
    }

    fn ship_once(prim: &Path, rep: &mut Store) -> ApplyReport {
        let c = load_cursor(rep).unwrap().unwrap();
        let b = produce(
            &prim.join("store.mdbx"),
            &c.lineage,
            c.anchor_off,
            c.anchor_seq,
            64 << 20,
            1,
        )
        .unwrap();
        let b = decode(&encode(&b)).unwrap();
        apply(rep, &b, ApplyOpts::default(), 2).unwrap()
    }

    #[derive(Default)]
    struct Observe {
        puts: std::sync::atomic::AtomicUsize,
        deletes: std::sync::atomic::AtomicUsize,
    }
    impl crate::store::WriteHook for Observe {
        fn node_put(&self, _: &mut Store, _: &Node) {
            self.puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn node_deleted(&self, _: &mut Store, _: u64) {
            self.deletes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn committed(&self) {}
        fn discarded(&self, _: &mut Store) {}
        fn foreign_commits(&self) {}
    }

    #[test]
    fn replicated_edits_deletes_and_appends_update_serving_observers_once() {
        use std::sync::atomic::Ordering::SeqCst;
        let d = scratch("serving-observers");
        let pd = d.join("p");
        let rd = d.join("r");
        let mut p = Store::open_native(&pd).unwrap();
        p.put_node(&node(1, "before")).unwrap();
        p.put_node(&node(2, "delete")).unwrap();
        p.commit().unwrap();
        copy_store(&pd, &rd);
        let mut r = Store::open_native(&rd).unwrap();
        seed(&mut r, 1, false).unwrap();
        let hook = Arc::new(Observe::default());
        r.set_write_hook(Some(hook.clone()));
        let initial = r.retrieval_dirty();
        p.put_node(&node(1, "after")).unwrap();
        p.delete_node(2).unwrap();
        p.put_node(&node(20, "new")).unwrap();
        p.commit().unwrap();
        let c = load_cursor(&r).unwrap().unwrap();
        let b = produce(
            &pd.join("store.mdbx"),
            &c.lineage,
            c.anchor_off,
            c.anchor_seq,
            64 << 20,
            1,
        )
        .unwrap();
        apply(&mut r, &b, ApplyOpts::default(), 2).unwrap();
        assert!(
            r.retrieval_dirty() > initial,
            "shipped edits/deletes cannot retain equivalence proof"
        );
        assert_eq!(r.next_id(), 21);
        assert_eq!(hook.puts.load(SeqCst), 2);
        assert_eq!(hook.deletes.load(SeqCst), 1);
        assert_eq!(
            p.get_raw("nodes", &1u64.to_be_bytes()).unwrap(),
            r.get_raw("nodes", &1u64.to_be_bytes()).unwrap()
        );
        assert!(r.get_node(2).unwrap().is_none());
        let dirty = r.retrieval_dirty();
        let stamp = r.change_stamp().unwrap();
        apply(&mut r, &b, ApplyOpts::default(), 3).unwrap();
        assert_eq!(r.retrieval_dirty(), dirty);
        assert_eq!(r.change_stamp().unwrap(), stamp);
        assert_eq!(hook.puts.load(SeqCst), 2);
        assert_eq!(hook.deletes.load(SeqCst), 1);
        // Caught-up empty production neither writes a cursor nor repeats observers.
        ship_once(&pd, &mut r);
        assert_eq!(r.retrieval_dirty(), dirty);
        assert_eq!(r.change_stamp().unwrap(), stamp);
        // Repeated exact bytes in a new sealed group do not replay node hooks.
        let raw = p.get_raw("nodes", &1u64.to_be_bytes()).unwrap().unwrap();
        p.put_raw("nodes", &1u64.to_be_bytes(), &raw).unwrap();
        p.commit().unwrap();
        ship_once(&pd, &mut r);
        assert_eq!(hook.puts.load(SeqCst), 2);
        drop(r);
        drop(p);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn primary_replay_preserves_local_id_allocator_and_exact_bytes() {
        let d = scratch("local-allocator-replay");
        let pd = d.join("p");
        let rd = d.join("r");
        let mut p = Store::open_native(&pd).unwrap();
        p.put_node(&node(1, "primary")).unwrap();
        p.commit().unwrap();
        copy_store(&pd, &rd);
        let mut r = Store::open_native(&rd).unwrap();
        seed(&mut r, 1, false).unwrap();
        let first = alloc_local(&mut r);
        r.put_node(&node(first, "private first")).unwrap();
        r.commit().unwrap();
        let local_before = r.get_raw("nodes", &first.to_be_bytes()).unwrap();
        p.put_node(&node(2, "primary append")).unwrap();
        p.commit().unwrap();
        ship_once(&pd, &mut r);
        ship_once(&pd, &mut r);
        assert!(r.next_id() > first);
        let second = alloc_local(&mut r);
        assert!(second > first);
        r.put_node(&node(second, "private second")).unwrap();
        r.commit().unwrap();
        assert_eq!(
            local_before,
            r.get_raw("nodes", &first.to_be_bytes()).unwrap()
        );
        assert_eq!(
            p.get_raw("nodes", &2u64.to_be_bytes()).unwrap(),
            r.get_raw("nodes", &2u64.to_be_bytes()).unwrap()
        );
        assert_eq!(
            parity(&p).unwrap().nodes_hash,
            parity(&r).unwrap().nodes_hash
        );
        drop(r);
        drop(p);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn only_audited_feedback_tables_skip_retrieval_invalidation() {
        let d = scratch("replication-input-classification");
        let mut s = Store::open_native(&d).unwrap();
        for table in [
            crate::recall_feedback::LEDGER,
            crate::recall_feedback::MEMORY,
        ] {
            s.ensure_table(table).unwrap();
            let before = s.retrieval_dirty();
            s.apply_replicated_raw(table, b"key", Some(b"exact evidence bytes"))
                .unwrap();
            assert_eq!(s.retrieval_dirty(), before, "{table}");
            s.apply_replicated_raw(table, b"key", None).unwrap();
            assert_eq!(s.retrieval_dirty(), before);
        }
        for table in [
            "unknown_future_table",
            "nodes",
            "relations",
            "edges",
            "paths_leaf",
            "recall_delivered_typo",
        ] {
            s.ensure_table(table).unwrap();
            let before = s.retrieval_dirty();
            s.apply_replicated_raw(table, b"key", Some(b"changed"))
                .unwrap();
            assert!(
                s.retrieval_dirty() > before,
                "{table} must remain conservative"
            );
            let dirty = s.retrieval_dirty();
            s.apply_replicated_raw(table, b"key", Some(b"changed"))
                .unwrap();
            assert_eq!(s.retrieval_dirty(), dirty, "identical bytes are no-op");
            s.apply_replicated_raw(table, b"key", None).unwrap();
            assert!(s.retrieval_dirty() > dirty);
        }
        drop(s);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn served_parity_retries_transient_contention_and_honors_deadline() {
        let d = scratch("parity-budget");
        let s = Arc::new(Mutex::new(Store::open_native(&d).unwrap()));
        let held = Arc::clone(&s);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            ready_tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
        });
        ready_rx.recv().unwrap();
        let actual = parity_sliced_budget(&s, std::time::Duration::from_millis(250)).unwrap();
        holder.join().unwrap();
        assert!(actual.consistent);
        assert!(matches!(
            parity_sliced_budget(&s, std::time::Duration::ZERO),
            Err(ShipError::Busy)
        ));
        let expected = parity(&s.lock().unwrap()).unwrap();
        assert_eq!(expected.nodes_hash, actual.nodes_hash);
        drop(s);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn served_parity_marks_changed_store_inconsistent() {
        let d = scratch("parity-changed-store");
        let s = Arc::new(Mutex::new(Store::open_native(&d).unwrap()));
        let changed = Arc::clone(&s);
        let actual = parity_sliced_budget_with_hooks(
            &s,
            std::time::Duration::from_secs(1),
            move || {
                let mut guard = changed.lock().unwrap();
                guard.put_node(&node(1, "changed during scan")).unwrap();
                guard.commit().unwrap();
            },
            |_| {},
        )
        .unwrap();
        assert!(
            !actual.consistent,
            "a mutation after the initial stamp must invalidate parity consistency"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn served_parity_yields_lock_to_foreground_between_slices() {
        let d = scratch("parity-foreground-fairness");
        let mut opened = Store::open_native(&d).unwrap();
        for id in 1..=4096 {
            opened.put_node(&node(id, "foreground fairness")).unwrap();
        }
        opened.commit().unwrap();
        let s = Arc::new(Mutex::new(opened));
        let (request_tx, request_rx) = std::sync::mpsc::channel();
        let (acquired_tx, acquired_rx) = std::sync::mpsc::channel();
        let foreground_store = Arc::clone(&s);
        let foreground = std::thread::spawn(move || {
            request_rx.recv().unwrap();
            let guard = foreground_store.lock().unwrap();
            acquired_tx.send(()).unwrap();
            drop(guard);
        });
        let requested = std::sync::atomic::AtomicBool::new(false);
        let actual = parity_sliced_budget_with_hooks(
            &s,
            std::time::Duration::from_secs(2),
            || {},
            |slice| {
                if slice == 1 && !requested.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    request_tx.send(()).unwrap();
                    acquired_rx
                        .recv_timeout(std::time::Duration::from_millis(250))
                        .expect("foreground lock waiter should acquire between scan slices");
                }
            },
        )
        .unwrap();
        foreground.join().unwrap();
        assert!(actual.consistent);
        assert!(requested.load(std::sync::atomic::Ordering::SeqCst));
        drop(s);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn served_parity_contention_stops_at_its_deadline() {
        let d = scratch("parity-deadline");
        let s = Arc::new(Mutex::new(Store::open_native(&d).unwrap()));
        let held = Arc::clone(&s);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            ready_tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
        });
        ready_rx.recv().unwrap();
        let t = std::time::Instant::now();
        assert!(matches!(
            parity_sliced_budget(&s, std::time::Duration::from_millis(25)),
            Err(ShipError::Busy)
        ));
        let elapsed = t.elapsed();
        holder.join().unwrap();
        assert!(
            elapsed >= std::time::Duration::from_millis(20),
            "returned before the contention deadline: {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "exceeded the bounded contention deadline: {elapsed:?}"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn parity_fairness_rest_is_amortized_not_per_slice() {
        assert_eq!(PARITY_IDS_PER_SLICE, 512);
        let mut slices = 0;
        for _ in 0..PARITY_FAIRNESS_REST_EVERY - 1 {
            assert!(!parity_should_rest_after_slice(&mut slices));
        }
        assert!(parity_should_rest_after_slice(&mut slices));
        assert_eq!(slices, 0);
    }

    fn assert_parity(p: &Store, r: &Store) {
        let (a, b) = (parity(p).unwrap(), parity(r).unwrap());
        assert_eq!(a.nodes_hash, b.nodes_hash, "nodes hash");
        assert_eq!(a.primary_stamp, b.primary_stamp, "stamp");
        assert_eq!(
            serde_json::to_value(&a.census).unwrap(),
            serde_json::to_value(&b.census).unwrap(),
            "census"
        );
    }

    #[test]
    fn ship_round_trip_puts_overwrites_deletes_and_local_rows_survive() {
        let d = scratch("rt");
        let (pd, rd) = (d.join("p"), d.join("r"));
        let mut p = Store::open_native(&pd).unwrap();
        for i in 1..=20 {
            p.put_node(&node(i, &format!("n{i}"))).unwrap();
        }
        p.commit().unwrap();
        drop(p);
        copy_store(&pd, &rd);
        let mut r = Store::open_native(&rd).unwrap();
        seed(&mut r, 1, false).unwrap();
        let lid = save_local(
            &mut r,
            "notes/desktop-a",
            "local one",
            "written on the replica",
            "agent:desktop-a",
            5,
        )
        .unwrap();
        assert!(is_local_id(lid));
        let local_before = parity(&r).unwrap().local_hash;

        let mut p = Store::open_native(&pd).unwrap();
        assert_parity(&p, &r);
        // overwrite, delete, append, a delta commit and a full commit
        let mut n3 = node(3, "n3 edited");
        n3.content = "changed body".into();
        p.put_node(&n3).unwrap();
        p.delete_node(7).unwrap();
        for i in 21..=40 {
            p.put_node(&node(i, &format!("n{i}"))).unwrap();
        }
        p.put_raw("relations", b"k1", b"v1").unwrap();
        p.commit_delta(1000).unwrap();
        // multi-page record
        let mut big = node(41, "big");
        big.content = "x".repeat(20_000);
        p.put_node(&big).unwrap();
        p.commit().unwrap();

        let rep = ship_once(&pd, &mut r);
        assert_eq!(rep.groups_applied, 2);
        assert!(rep.caught_up);
        assert_parity(&p, &r);
        assert!(r.get_node(7).unwrap().is_none());
        assert_eq!(r.get_node(3).unwrap().unwrap().content, "changed body");
        assert_eq!(
            r.get_raw("relations", b"k1").unwrap().as_deref(),
            Some(&b"v1"[..])
        );
        let pr = parity(&r).unwrap();
        assert_eq!(pr.local_hash, local_before, "local rows untouched");
        assert_eq!(pr.rows_local, 1);
        assert_eq!(
            pr.census.origin_local, 0,
            "parity census excludes local rows"
        );
        assert_eq!(
            r.census().unwrap().origin_local,
            1,
            "plain census reports them"
        );

        // idempotent: shipping again applies nothing
        let again = ship_once(&pd, &mut r);
        assert_eq!(again.groups_applied, 0);

        // replica reopen keeps everything
        drop(r);
        let r = Store::open_native(&rd).unwrap();
        assert_parity(&p, &r);
        assert_eq!(parity(&r).unwrap().local_hash, local_before);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn refusals_lineage_gap_anchor_and_local_conflict() {
        let d = scratch("ref");
        let (pd, rd) = (d.join("p"), d.join("r"));
        let mut p = Store::open_native(&pd).unwrap();
        p.put_node(&node(1, "a")).unwrap();
        p.commit().unwrap();
        drop(p);
        copy_store(&pd, &rd);
        let mut r = Store::open_native(&rd).unwrap();
        let c = seed(&mut r, 1, false).unwrap().cursor;
        assert!(seed(&mut r, 1, false).is_err(), "double seed refused");
        let file = pd.join("store.mdbx");
        // lineage
        assert!(matches!(
            produce(&file, "nope", c.anchor_off, c.anchor_seq, 1 << 20, 0),
            Err(ShipError::Lineage { .. })
        ));
        // anchor seq mismatch
        assert!(matches!(
            produce(
                &file,
                &c.lineage,
                c.anchor_off,
                c.anchor_seq + 1,
                1 << 20,
                0
            ),
            Err(ShipError::Anchor(_))
        ));
        // gap: a batch that starts past the cursor
        let mut p = Store::open_native(&pd).unwrap();
        p.put_node(&node(2, "b")).unwrap();
        p.commit().unwrap();
        let (_, o2, s2, _) = file_head(&file).unwrap();
        p.put_node(&node(3, "c")).unwrap();
        p.commit().unwrap();
        let b = produce(&file, &c.lineage, o2, s2, 1 << 20, 0).unwrap();
        assert!(matches!(
            apply(&mut r, &b, ApplyOpts::default(), 0),
            Err(ShipError::Gap { .. })
        ));
        // local conflict: a primary row in the local id range is refused whole
        p.put_node(&node(LOCAL_ID_BASE + 5, "intruder")).unwrap();
        p.commit().unwrap();
        let b = produce(&file, &c.lineage, c.anchor_off, c.anchor_seq, 1 << 20, 0).unwrap();
        assert!(matches!(
            apply(
                &mut r,
                &b,
                ApplyOpts {
                    ops_per_commit: 1 << 30,
                    abort_after_commits: None
                },
                0
            ),
            Err(ShipError::LocalConflict { .. })
        ));
        assert_eq!(
            load_cursor(&r).unwrap().unwrap(),
            c,
            "cursor unchanged after refusal"
        );
        assert!(
            r.get_node(2).unwrap().is_none(),
            "nothing from the refused batch landed"
        );
        // altered frame
        let mut bytes = encode(&b);
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        assert!(decode(&bytes).is_err());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn unsealed_primary_tail_is_not_shipped_and_torn_replica_tail_resumes() {
        let d = scratch("torn");
        let (pd, rd) = (d.join("p"), d.join("r"));
        let mut p = Store::open_native(&pd).unwrap();
        p.put_node(&node(1, "a")).unwrap();
        p.commit().unwrap();
        drop(p);
        copy_store(&pd, &rd);
        let mut r = Store::open_native(&rd).unwrap();
        seed(&mut r, 1, false).unwrap();
        let mut p = Store::open_native(&pd).unwrap();
        for i in 2..=30 {
            p.put_node(&node(i, "x")).unwrap();
            p.commit_delta(1000).unwrap();
        }
        // staged but NOT committed on the primary: must not ship
        p.put_node(&node(99, "staged")).unwrap();
        let c = load_cursor(&r).unwrap().unwrap();
        let b = produce(
            &pd.join("store.mdbx"),
            &c.lineage,
            c.anchor_off,
            c.anchor_seq,
            1 << 30,
            0,
        )
        .unwrap();
        assert_eq!(b.groups.len(), 29);
        assert!(!b
            .groups
            .iter()
            .flat_map(|g| &g.ops)
            .any(|o| o.key() == 99u64.to_be_bytes()));
        // apply a prefix with a seal every group, then simulate a crash: stage
        // more ops without sealing and drop the handle (the tail is unacked)
        let half = Batch {
            header: BatchHeader {
                complete: false,
                ..b.header.clone()
            },
            groups: b.groups[..10].to_vec(),
        };
        apply(
            &mut r,
            &half,
            ApplyOpts {
                ops_per_commit: 1,
                abort_after_commits: None,
            },
            0,
        )
        .unwrap();
        r.put_raw("nodes", &20u64.to_be_bytes(), b"garbage-unsealed")
            .unwrap();
        drop(r);
        let mut r = Store::open_native(&rd).unwrap();
        let c2 = load_cursor(&r).unwrap().unwrap();
        assert_eq!(
            c2.anchor_seq, b.groups[9].commit_seq,
            "cursor at last sealed group"
        );
        assert!(r.get_node(20).unwrap().is_none(), "unsealed tail truncated");
        // resume from the cursor with the SAME full batch (overlap is skipped)
        let rep = apply(&mut r, &b, ApplyOpts::default(), 0).unwrap();
        assert_eq!(rep.groups_skipped, 10);
        assert_eq!(rep.groups_applied, 19);
        p.discard_staged().unwrap();
        assert_parity(&p, &r);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn local_export_ack_and_namespaces() {
        let d = scratch("local");
        let mut r = Store::open_native(&d).unwrap();
        r.put_node(&node(1, "primary row")).unwrap();
        r.commit().unwrap();
        let a = save_local(&mut r, "notes/x", "t1", "c1", "agent:o", 1).unwrap();
        let b = save_local(&mut r, "origin/desktop-a/notes/y", "t2", "c2", "agent:o", 1).unwrap();
        assert_eq!(a, LOCAL_ID_BASE);
        assert_eq!(b, LOCAL_ID_BASE + 1);
        assert_eq!(
            r.get_node(b).unwrap().unwrap().namespace,
            "origin/desktop-a/notes/y"
        );
        let items = local_pending(&r).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].namespace, "notes/x");
        local_ack(
            &mut r,
            &[Ack {
                local_id: a,
                plan_id: Some("pl-1".into()),
                state: "pending".into(),
                at: 2,
            }],
        )
        .unwrap();
        assert_eq!(local_pending(&r).unwrap().len(), 1);
        assert!(local_ack(
            &mut r,
            &[Ack {
                local_id: 1,
                plan_id: None,
                state: "pending".into(),
                at: 2
            }]
        )
        .is_err());
        assert!(r.get_node(a).unwrap().is_some(), "acked rows are kept");
        let _ = std::fs::remove_dir_all(d);
    }
}

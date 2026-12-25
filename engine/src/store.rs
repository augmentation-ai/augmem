//! The store, and THE SEAM.
//!
//! Operational opens use the native augmem.db floor, without legacy fallback.
//! The historical LMDB seam is available only with `legacy-migration` for
//! explicit offline tooling and differential fixtures. Everything above this
//! module talks to `Backend`; callers keep the Store::open(path, size) API.
//!
//! Behind `get/put/iterate/commit`, the durability backend is the smallest and most replaceable
//! part of the engine. A bespoke WAL can later be built INSIDE this trait, page type by page type,
//! each proven against the LMDB implementation as a differential oracle, before it carries a single
//! row.
//!
//! The receipt for why we did not hand-write durability first is in this deployment:
//! `uos-sled-recover` cannot open the store it exists to recover -- built without
//! sled's compression feature while the store sets `use_compression: true`, so it
//! aborts at open. Someone hand-wrote a 148-line `sled-rescue` to get the data
//! back. The previous custom build's DATA MODEL was fine. Its recovery path was
//! not, and nobody found out until they needed it.

use crate::node::{Class, Node};
use std::path::Path;

/// Meta-table + key for the persisted monotonic change stamp (internals
/// contract #3). The native floor is table-implicit; LMDB needs ensure_table,
/// which `commit` does before every write of it.
pub(crate) const META_CHANGE_STAMP_TABLE: &str = "meta";
pub(crate) const META_CHANGE_STAMP_KEY: &[u8] = b"change_stamp";

/// On-disk format version (S5). Checked at open. A binary that does not
/// understand a format REFUSES it rather than doing its best -- doing its best
/// with an unknown layout is how you get a corrupt store you cannot diagnose.
pub const FORMAT_VERSION: u32 = 1;

/// The magic in the header. Distinguishes our store from any other LMDB env
/// somebody points us at by accident.
const fn magic_bytes() -> [u8; 16] {
    let raw = concat!("SUB", "STRATE-STORE\0").as_bytes();
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = raw[i];
        i += 1;
    }
    out
}

const MAGIC_ARRAY: [u8; 16] = magic_bytes();
pub const MAGIC: &[u8; 16] = &MAGIC_ARRAY;

#[derive(Debug)]
pub enum StoreError {
    /// S5: the binary refuses rather than guessing.
    FormatMismatch {
        found: u32,
        expected: u32,
    },
    NotOurStore,
    /// Class::Secret is refused AT THE WRITE PATH. Not filtered at the index --
    /// filtering at the index is how a secret ends up in a backup, a log, and a
    /// slate before anybody notices.
    SecretRefused,
    /// A node with an empty title (D8). Nodes are not written titleless and are
    /// not migrated titleless.
    TitleRequired,
    /// W1-P1: a locked core-block head cannot be rewritten in place; the only
    /// path is a superseding head (auto rule) or an approved proposal.
    BlockLocked(u64),
    /// W3-P3 (SUBSTRATE_LOCK_ENFORCE=1): the write would change what a
    /// human-locked node says or where it is reachable. Only an approved
    /// decision (`put_node_approved`) may; automation must propose instead.
    LockedNode {
        id: u64,
    },
    /// L15: lock contention or an interrupted/timed-out syscall. Transient: the
    /// same request can succeed later with no change by the caller.
    Busy(String),
    Backend(String),
    Codec(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::FormatMismatch { found, expected } => write!(
                f,
                "store format v{found} but this binary understands v{expected}. \
                 REFUSING to open. Upgrade path is forward-only, one version step \
                 at a time; there is no best-effort read of an unknown layout."
            ),
            StoreError::NotOurStore => write!(f, "not an augmem store (magic mismatch)"),
            StoreError::SecretRefused => write!(
                f,
                "class=secret is refused at the write path and is never indexed"
            ),
            StoreError::TitleRequired => {
                write!(f, "title is mandatory (D8); refusing a titleless node")
            }
            StoreError::BlockLocked(id) => write!(
                f,
                "core block head {id} is locked; content change requires a superseding head"
            ),
            StoreError::LockedNode { id } => write!(
                f,
                "node {id} is locked: the write is refused; submit a proposal (POST /propose or /supersede/propose) for a human decision"
            ),
            StoreError::Busy(e) => write!(f, "busy: {e}"),
            StoreError::Backend(e) => write!(f, "backend: {e}"),
            StoreError::Codec(e) => write!(f, "codec: {e}"),
        }
    }
}
impl std::error::Error for StoreError {}

impl StoreError {
    /// L15: retryable with no change by the caller (lock contention).
    pub fn is_transient(&self) -> bool {
        matches!(self, StoreError::Busy(_))
    }

    /// L15: a deliberate refusal of THIS write: the request is wrong and
    /// retrying it unchanged fails again. Everything else (Backend, Codec,
    /// Busy, FormatMismatch, NotOurStore) is a server-side condition and must
    /// map to a 5xx, never to a 4xx the caller will treat as "refused, move on".
    pub fn is_refusal(&self) -> bool {
        matches!(
            self,
            StoreError::SecretRefused
                | StoreError::TitleRequired
                | StoreError::BlockLocked(_)
                | StoreError::LockedNode { .. }
        )
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// THE SEAM (S1). Five methods. Nothing else crosses.
///
/// If you find yourself wanting to add a sixth, that is the signal that
/// a storage concern is leaking upward -- which is exactly the coupling that makes
/// a durability layer unreplaceable. Resist it.
pub trait Backend: Send {
    /// Native file location only; obtaining it does not scan the database.
    fn snapshot_path(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// v0.2.0: in-process AEAD cipher handle for readonly snapshots (never leaves engine process).
    fn snapshot_cipher(&self) -> Option<std::sync::Arc<crate::crypto::PageCipher>> {
        None
    }

    /// v0.2.0: true when this store uses encrypted `augmem.dbf v2` per-page AEAD.
    fn is_encrypted(&self) -> bool {
        false
    }

    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>>;

    /// L15: STRICT point read. `get` reports a record that exists but cannot be
    /// decoded (CRC, torn page) as `None` on the native floor; lookups whose
    /// "absent" answer triggers a write (save receipts, content dedupe, the change
    /// stamp) must use this instead. Ok(None) = absent, Err = unreadable.
    fn get_strict(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.get(table, key)
    }

    /// L15: true once the backend's write path is poisoned by a failed fsync.
    fn poisoned(&self) -> bool {
        false
    }

    fn put(&mut self, table: &str, key: &[u8], val: &[u8]) -> Result<()>;
    fn iterate(&self, table: &str, f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()>;
    fn commit(&mut self) -> Result<()>;
    /// delta-write: a commit that persists only the directory entries changed
    /// since the last full commit (see augmemdb::commit_delta). Same ack
    /// semantics as `commit`. Backends without a delta format just commit.
    fn commit_delta(&mut self, _max_delta: usize) -> Result<()> {
        self.commit()
    }
    /// delta-write: drop staged-but-unsealed writes (see augmemdb::discard_staged).
    fn discard_staged(&mut self) -> Result<()> {
        Err(StoreError::Backend(
            "discard_staged unsupported on this backend".into(),
        ))
    }
    /// delta-write: (base_end, valid end, delta entries, commits); None if n/a.
    fn extent_info(&self) -> Option<(u64, u64, usize, u64)> {
        None
    }
    /// Adopt bytes another process committed to the same file since our last
    /// view (single-writer/many-readers topology; no-op for backends whose
    /// opens are inherently shared). Returns commits adopted.
    /// &self by contract: Native holds its db in a RefCell (interior
    /// mutability); the tail scan mutates view state, never file bytes.
    fn refresh(&self) -> Result<u64> {
        let _ = self;
        Ok(0)
    }
    fn len(&self, table: &str) -> Result<u64>;
    /// census: sorted keys of a table WITHOUT decoding values. Default goes
    /// through iterate (correct, slow); the native floor overrides it with a
    /// directory read so the census can list ids in milliseconds and then
    /// fetch nodes in short lock-holding slices.
    fn keys(&self, table: &str) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        self.iterate(table, &mut |k, _| {
            out.push(k.to_vec());
            true
        })?;
        Ok(out)
    }
    /// optional keys-only max of an 8-byte-key table. Default None.
    fn max_key8(&self, _table: &str) -> Option<u64> {
        None
    }
    /// Idempotent table creation. LMDB: creates named db if absent.
    /// Native: creates the table's key-space if absent.
    fn ensure_table(&mut self, name: &str) -> Result<()>;
    /// TOMBSTONE DELETE. Removes (table,key) from the live set, durably: the native floor writes a
    /// T_DEL page the self-heal replay honors; LMDB deletes inside the group commit. Staged exactly
    /// like put() — nothing is durable until commit(). Returns true if the key was live, false if
    /// already absent.
    fn del(&mut self, table: &str, key: &[u8]) -> Result<bool>;
    /// S13: id-preserving compaction of the backend file. Default: unsupported.
    fn compact(&mut self, _new_path: &std::path::Path) -> Result<(u64, u64, u64)> {
        Err(StoreError::Backend(
            "compact unsupported on this backend".into(),
        ))
    }
    /// S13: on-disk archive flag (superblock v1.2). None = not stated.
    fn archive_state(&self) -> Option<(u64, u64)> {
        None
    }
    /// S13: stamp the archive flag (durable on the next commit).
    fn set_archive_state(&mut self, _present: u64, _archived_rows: u64) -> Result<()> {
        Err(StoreError::Backend(
            "archive flag unsupported on this backend".into(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Legacy migration implementation; heed is also used by offline backup tooling.
// ---------------------------------------------------------------------------

#[cfg(feature = "legacy-migration")]
pub mod lmdb {
    use super::*;
    use heed::types::Bytes;
    use heed::{CommitOrAbort, Database, Env, EnvOpenOptions};
    use std::collections::HashMap;

    pub struct Lmdb {
        env: Env,
        dbs: HashMap<String, Database<'static, Bytes, Bytes>>,
        pending: Vec<(String, Vec<u8>, Vec<u8>)>,
        /// staged tombstone deletes (TFP-03): applied in the same group
        /// commit as pending puts, deletes FIRST so a put of the same key
        /// in the same batch wins (put-after-delete reinstates).
        pending_dels: Vec<(String, Vec<u8>)>,
    }

    impl Lmdb {
        /// Open or create. Checks the header and REFUSES an unknown format.
        pub fn open(path: &Path, map_size_gb: usize) -> Result<Self> {
            std::fs::create_dir_all(path).map_err(|e| StoreError::Backend(e.to_string()))?;
            let env = unsafe {
                EnvOpenOptions::new()
                    .map_size(map_size_gb * 1024 * 1024 * 1024)
                    .max_dbs(32)
                    // Single writer, multi reader -- exactly this workload.
                    // No MVCC: append-mostly, one writer. Full concurrency is
                    // deferred until demonstrably needed (5.1).
                    .open(path)
            }
            .map_err(|e| StoreError::Backend(e.to_string()))?;

            let mut me = Lmdb {
                env,
                dbs: HashMap::new(),
                pending: Vec::new(),
                pending_dels: Vec::new(),
            };
            me.ensure_table("meta")?;
            me.ensure_table("nodes")?;
            me.ensure_table("relations")?;
            // I-18 lineage table: commits/branches as records. ensure_table is
            // idempotent, so existing stores gain it on first open.
            me.ensure_table("lineage")?;
            me.check_or_write_header()?;
            Ok(me)
        }

        fn ensure_table(&mut self, name: &str) -> Result<()> {
            if self.dbs.contains_key(name) {
                return Ok(());
            }
            let wtxn = self
                .env
                .write_txn()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            // heed 0.23: databases are created inside create_databases_and_commit
            // and only become 'static handles once that transaction commits.
            let db: Database<'static, Bytes, Bytes> = self
                .env
                .create_databases_and_commit(wtxn, |wdo, wtxn| {
                    wdo.create_database::<Bytes, Bytes>(wtxn, Some(name))
                        .map(CommitOrAbort::<_, ()>::Commit)
                })
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .unwrap_commit();
            self.dbs.insert(name.to_string(), db);
            Ok(())
        }

        /// S5. On a fresh store, stamp the header. On an existing one, verify it
        /// and refuse if it is not ours or not a version we understand.
        fn check_or_write_header(&mut self) -> Result<()> {
            match self.get("meta", b"header")? {
                None => {
                    let mut v = MAGIC.to_vec();
                    v.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
                    self.put("meta", b"header", &v)?;
                    self.commit()
                }
                Some(v) => {
                    if v.len() < 20 || &v[..16] != MAGIC {
                        return Err(StoreError::NotOurStore);
                    }
                    let found = u32::from_le_bytes([v[16], v[17], v[18], v[19]]);
                    if found != FORMAT_VERSION {
                        return Err(StoreError::FormatMismatch {
                            found,
                            expected: FORMAT_VERSION,
                        });
                    }
                    Ok(())
                }
            }
        }
    }

    impl Backend for Lmdb {
        fn ensure_table(&mut self, name: &str) -> Result<()> {
            Lmdb::ensure_table(self, name)
        }

        fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
            let db = self
                .dbs
                .get(table)
                .ok_or_else(|| StoreError::Backend(format!("no table {table}")))?;
            let rtxn = self
                .env
                .read_txn()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let r = db
                .get(&rtxn, key)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            Ok(r.map(|b| b.to_vec()))
        }

        fn put(&mut self, table: &str, key: &[u8], val: &[u8]) -> Result<()> {
            self.pending
                .push((table.to_string(), key.to_vec(), val.to_vec()));
            Ok(())
        }

        fn del(&mut self, table: &str, key: &[u8]) -> Result<bool> {
            // Cancel any STAGED (uncommitted) put of this key first, so a
            // put-then-delete batch cannot resurrect via commit ordering;
            // liveness is then the committed state alone.
            let was_staged = self.pending.iter().any(|(t, k, _)| t == table && k == key);
            if was_staged {
                self.pending.retain(|(t, k, _)| !(t == table && k == key));
            }
            let committed_live = self.get(table, key)?.is_some();
            if committed_live {
                self.pending_dels.push((table.to_string(), key.to_vec()));
            }
            Ok(was_staged || committed_live)
        }

        fn iterate(&self, table: &str, f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()> {
            let db = self
                .dbs
                .get(table)
                .ok_or_else(|| StoreError::Backend(format!("no table {table}")))?;
            let rtxn = self
                .env
                .read_txn()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            for item in db
                .iter(&rtxn)
                .map_err(|e| StoreError::Backend(e.to_string()))?
            {
                let (k, v) = item.map_err(|e| StoreError::Backend(e.to_string()))?;
                if !f(k, v) {
                    break;
                }
            }
            Ok(())
        }

        /// Group commit. One write txn for the whole batch -- LMDB is
        /// copy-on-write, so a crash mid-commit leaves the last committed root
        /// valid by construction. There is no WAL to replay and no recovery path
        /// that only runs after a crash and is therefore never tested.
        fn commit(&mut self) -> Result<()> {
            if self.pending.is_empty() && self.pending_dels.is_empty() {
                return Ok(());
            }
            let mut wtxn = self
                .env
                .write_txn()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            // Keep staged bytes until the transaction actually commits. Draining
            // before commit loses the entire batch on any backend error and
            // makes the next retry return a misleading empty-batch success.
            // Deletes FIRST (TFP-03): a same-batch put-after-delete reinstates.
            for (table, k) in &self.pending_dels {
                let db = self
                    .dbs
                    .get(table)
                    .ok_or_else(|| StoreError::Backend(format!("no table {table}")))?;
                db.delete(&mut wtxn, k)
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
            }
            for (table, k, v) in &self.pending {
                let db = self
                    .dbs
                    .get(table)
                    .ok_or_else(|| StoreError::Backend(format!("no table {table}")))?;
                db.put(&mut wtxn, k, v)
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
            }
            wtxn.commit()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            self.pending.clear();
            self.pending_dels.clear();
            Ok(())
        }

        fn len(&self, table: &str) -> Result<u64> {
            let db = self
                .dbs
                .get(table)
                .ok_or_else(|| StoreError::Backend(format!("no table {table}")))?;
            let rtxn = self
                .env
                .read_txn()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            db.len(&rtxn)
                .map_err(|e| StoreError::Backend(e.to_string()))
        }
    }
}

// ---------------------------------------------------------------------------
// The store proper: the engine's view, which knows about nodes and membership
// and knows nothing about LMDB.
// ---------------------------------------------------------------------------

pub struct Store {
    backend: Box<dyn Backend>,
    backend_name: &'static str,
    next_id: u64,
    /// W3-P3: `SUBSTRATE_LOCK_ENFORCE=1` at open. Off (default) = the write
    /// path is byte-for-byte the pre-W3-P3 behaviour.
    lock_enforce: bool,
    /// RECALL-MINT E1 (`SUBSTRATE_INDEX_EQUIV=1`): count of writes that can change what a full
    /// Index::build would contain, other than plain appends of new ids (overwrites or below-high-water
    /// writes where the old or new row is index-eligible = live and not a core-block row), plus adopted
    /// foreign commits. Process-local, monotonic. Flag off: never read, never bumped.
    retrieval_dirty: std::sync::atomic::AtomicU64,
    /// engine-r16 (W3-P1 in-engine refresh): observer of node writes. `None`
    /// (every store unless the serving engine runs with `SUBSTRATE_PATHS=1`)
    /// = the write path is exactly the pre-r16 code.
    write_hook: Option<std::sync::Arc<dyn WriteHook>>,
}

/// engine-r16: an observer of the node write path, installed by the serving
/// engine (paths_live.rs). Called with the store already locked by the writer;
/// implementations must be cheap and must not take the store lock.
pub trait WriteHook: Send + Sync {
    /// A node row was staged (any accepted `put_node*`).
    fn node_put(&self, store: &mut Store, node: &Node);
    /// A node row was tombstoned.
    fn node_deleted(&self, store: &mut Store, id: u64);
    /// Staged writes were sealed (`commit` / `commit_delta`).
    fn committed(&self);
    /// Staged writes were dropped; the store is back at its last commit.
    fn discarded(&self, store: &mut Store);
    /// Another process's commits were adopted: unknown rows changed.
    fn foreign_commits(&self);
}

/// RECALL-MINT E1 flag. Only the literal "1" turns it on.
pub fn index_equiv_from_env() -> bool {
    std::env::var("SUBSTRATE_INDEX_EQUIV").as_deref() == Ok("1")
}
/// What Index::build turns into a scoring unit (PASS 2 skips non-live rows and core-block rows).
pub fn index_eligible(n: &Node) -> bool {
    n.is_live() && n.block.is_none()
}

/// W3-P3 enforcement flag. Only the literal "1" turns it on.
pub fn lock_enforce_from_env() -> bool {
    std::env::var("SUBSTRATE_LOCK_ENFORCE").as_deref() == Ok("1")
}

/// L15: how long `Store::open_native` waits for the single-writer lock before it
/// gives up with the transient `StoreError::Busy`. `SUBSTRATE_STORE_LOCK_WAIT_MS`,
/// default 0 (fail at once, the pre-L15 behaviour), capped at 60 s. A restarting
/// service sets this to ride out its predecessor's shutdown.
pub fn lock_wait_from_env() -> std::time::Duration {
    let ms = std::env::var("SUBSTRATE_STORE_LOCK_WAIT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0)
        .min(60_000);
    std::time::Duration::from_millis(ms)
}

/// L15: outcome of `Store::put_node_dedup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupOutcome {
    /// A new row was staged under this id; the caller still has to commit.
    Inserted(u64),
    /// A live row with the same save identity already exists and nothing was
    /// staged. This is the answer to give a client that retried after a lost ack.
    Existing(u64),
}

/// The census (R3). The three numbers that become the board, per PLAN 2:
///   representation coverage            today ~6%      floor 99.5%
///   reach=withheld with no reason      today ~970,000 must be 0
///   live rows in no index at all       today ~970,000 must be 0
#[derive(Debug, Default, Serialize)]
pub struct Census {
    pub total: u64,
    pub live: u64,
    pub ambient: u64,
    pub on_demand: u64,
    pub diagnostic: u64,
    pub withheld: u64,
    /// MUST BE ZERO. A node that cannot say why it is where it is is the defect.
    pub withheld_without_reason: u64,
    /// Live rows with a representation field; NOT validated dense coverage.
    pub with_representation: u64,
    /// Includes stubs and parent containers; not the index-unit denominator.
    pub representation_by_era: std::collections::BTreeMap<String, u64>,
    pub representation_by_dimension: std::collections::BTreeMap<u16, u64>,
    /// MUST BE ZERO. Not "ranked badly" -- not a candidate at any rank.
    pub unreachable_at_any_rank: u64,
    /// D8. Nodes are not migrated titleless.
    pub titleless: u64,
    /// SPEC 3.2. Live rows that ARE chunks (`parent` is `Some`). The ratio
    /// `chunks / parents_chunked` is the storage multiplier the earlier arm
    /// measured at 3.16x, and reporting it makes that cost visible per ingest
    /// instead of extrapolated.
    pub chunks: u64,
    /// Live rows that are parents of at least one chunk.
    pub parents_chunked: u64,
    /// MUST BE ZERO. A chunk whose parent is not in the store is a dangling
    /// row: it can be ranked and then cannot be returned, because `return_id()`
    /// points at nothing. That is a retrieval that silently drops an answer.
    pub orphan_chunks: u64,
    pub by_class: std::collections::BTreeMap<String, u64>,

    // --- COMPLEMENTARY LEARNING SYSTEMS ---
    /// Live rows per writer-assigned `mem_type`. This is the denominator the
    /// fast/slow split is costed on, and it is COUNTED, not extrapolated.
    pub by_mem_type: std::collections::BTreeMap<String, u64>,
    /// FAST STORE: live rows whose `mem_type.is_fast()`. Episodes.
    pub fast_store: u64,
    /// SLOW STORE: live rows whose `mem_type.is_slow()`. Abstracted material.
    pub slow_store: u64,
    /// Live rows the writer never classified. Neither store. Not touched by
    /// consolidation or forgetting -- a large number here is a migration
    /// defect, not a design position.
    pub unclassified_store: u64,
    /// AMBIENT rows in the fast store. The competition number: these are the
    /// episodes contending for the six emit slots against the slow store.
    pub ambient_fast: u64,
    /// AMBIENT rows in the slow store.
    pub ambient_slow: u64,
    /// Live rows carrying persisted FSRS state, i.e. rows with any retrieval
    /// evidence at all. Forgetting cannot act on a row outside this set.
    pub with_memory_state: u64,
    /// Live rows currently demoted for low accessibility. Every one is
    /// reversible and `reinstated_recoverable` asserts it.
    pub demoted_low_signal: u64,
    /// Live rows whose gist is in the slow store. The verbatim is still here.
    pub consolidated: u64,
    /// MUST EQUAL `demoted_low_signal + consolidated`. A row whose reach was
    /// changed by either mechanism WITHOUT a `reach_prior` to undo it is an
    /// irreversible forgetting event, which is the one thing this design
    /// forbids. If these disagree, the inverse was lost.
    pub reversibly_demoted: u64,
    /// MUST BE ZERO. A forgetting or consolidation event that also changed
    /// `state` or stamped `valid_to`. That is the 305,856-node sweep's exact
    /// signature and the census asserts against it directly rather than
    /// trusting that no code path does it.
    pub demoted_and_invalidated: u64,

    // --- W3-P6 REPLICATION PARITY ---
    /// Rows (any state) in the replica-local `origin=<host>` family: node ids
    /// at or above `ship::LOCAL_ID_BASE`. Always 0 on the primary, and then
    /// not serialised at all, so the primary's census JSON is byte-identical
    /// to pre-W3-P6. Every other field above still counts these rows; the
    /// parity census (`ship::parity`) is the one that excludes them.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub origin_local: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// What a document write actually did. Returned rather than logged, so an
/// ingest can assert its own chunk count instead of trusting a progress line.
#[derive(Debug, Clone)]
pub struct WriteReceipt {
    pub parent_id: u64,
    /// Empty when the document was below `min_tokens_to_chunk` and was stored
    /// whole -- which is 68.8% of the master and is the intended case, not a
    /// failure.
    pub chunk_ids: Vec<u64>,
}

use serde::Serialize;

/// ---------------------------------------------------------------------------
/// The NATIVE backend (I-20): augmem.db pages behind the same 5-method seam.
/// Select with Store::open_native(). Every organ above store.rs — lineage,
/// eureka, sleep, judge, verify — runs unmodified on this floor.
/// ---------------------------------------------------------------------------
mod native {
    use super::{Backend, Result, StoreError};
    use crate::augmemdb::AugmemDb;
    use std::path::Path;

    /// L15: classify an I/O error. Lock contention and interrupted/timed-out
    /// syscalls are transient (`Busy`); everything else is a backend failure.
    fn map_io(ctx: &str, e: std::io::Error) -> StoreError {
        use std::io::ErrorKind::{Interrupted, TimedOut, WouldBlock};
        match e.kind() {
            WouldBlock | Interrupted | TimedOut => StoreError::Busy(format!("{ctx}: {e}")),
            _ => StoreError::Backend(format!("{ctx}: {e}")),
        }
    }

    pub struct Native {
        db: std::cell::RefCell<AugmemDb>,
        // in-memory key index per table for ordered iterate: v0 materializes
        // the whole map at open, so iterate is a sorted snapshot over it.
        scratch_counts: std::collections::HashMap<String, u64>,
    }

    impl Native {
        pub fn readonly_file(path: &Path) -> Result<Self> {
            Self::readonly_file_with_key(path, None)
        }

        pub fn readonly_file_with_key(
            path: &Path,
            key: Option<&crate::crypto::KeySource>,
        ) -> Result<Self> {
            // L15: the writer rewrites page 0 (the superblock) in place with a plain
            // write(); a concurrent buffered read can observe it half-copied, which
            // surfaces as InvalidData although nothing is wrong on disk. Retry a few
            // times before treating it as corruption.
            let mut attempt = 0u32;
            let db = loop {
                match AugmemDb::open_readonly_with_key(path, key) {
                    Ok(db) => break db,
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidData && attempt < 4 => {
                        attempt += 1;
                        std::thread::sleep(std::time::Duration::from_millis(20 << attempt));
                    }
                    Err(e) => return Err(map_io("native readonly snapshot", e)),
                }
            };
            Ok(Self {
                db: std::cell::RefCell::new(db),
                scratch_counts: Default::default(),
            })
        }

        pub fn readonly_file_with_cipher(
            path: &Path,
            cipher: Option<std::sync::Arc<crate::crypto::PageCipher>>,
        ) -> Result<Self> {
            let mut attempt = 0u32;
            let db = loop {
                match AugmemDb::open_readonly_with_cipher(path, cipher.clone()) {
                    Ok(db) => break db,
                    Err(e) if e.kind() == std::io::ErrorKind::InvalidData && attempt < 4 => {
                        attempt += 1;
                        std::thread::sleep(std::time::Duration::from_millis(20 << attempt));
                    }
                    Err(e) => return Err(map_io("native readonly snapshot", e)),
                }
            };
            Ok(Self {
                db: std::cell::RefCell::new(db),
                scratch_counts: Default::default(),
            })
        }
        #[allow(dead_code)]
        pub fn open(path: &Path) -> Result<Self> {
            Self::open_wait(path, std::time::Duration::ZERO)
        }

        /// L15: `open` that rides out writer-lock contention for up to `wait`.
        pub fn open_wait(path: &Path, wait: std::time::Duration) -> Result<Self> {
            Self::open_wait_with_key(path, wait, None)
        }

        /// v0.2.0: `open_wait` with optional per-page AEAD key material.
        pub fn open_wait_with_key(
            path: &Path,
            wait: std::time::Duration,
            key: Option<&crate::crypto::KeySource>,
        ) -> Result<Self> {
            let db = AugmemDb::open_wait_with_key(&path.join("store.mdbx"), wait, key)
                .map_err(|e| map_io("native open", e))?;
            Ok(Native {
                db: std::cell::RefCell::new(db),
                scratch_counts: std::collections::HashMap::new(),
            })
        }
    }

    impl Backend for Native {
        fn snapshot_path(&self) -> Option<std::path::PathBuf> {
            Some(self.db.borrow().path().to_path_buf())
        }

        fn snapshot_cipher(&self) -> Option<std::sync::Arc<crate::crypto::PageCipher>> {
            self.db.borrow().cipher_handle()
        }

        fn is_encrypted(&self) -> bool {
            self.db.borrow().is_encrypted()
        }

        fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(self.db.borrow().get(table, key).map(|v| v.to_vec()))
        }

        fn get_strict(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
            self.db
                .borrow()
                .try_get(table, key)
                .map_err(|e| StoreError::Backend(format!("native get {table}: {e}")))
        }

        fn poisoned(&self) -> bool {
            self.db.borrow().is_poisoned()
        }

        fn refresh(&self) -> Result<u64> {
            // RefCell borrow_mut: the tail scan extends the dir map / moves
            // view offsets; it never writes file bytes.
            self.db
                .borrow_mut()
                .refresh()
                .map_err(|e| StoreError::Backend(e.to_string()))
        }

        fn put(&mut self, table: &str, key: &[u8], val: &[u8]) -> Result<()> {
            self.db
                .borrow_mut()
                .put(table, key, val)
                .map_err(|e| StoreError::Backend(format!("native put: {e}")))
        }

        fn iterate(&self, table: &str, f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()> {
            // v0: AugmemDb materializes records at open; we re-derive the
            // table view by decoding its map. For v0-scale stores this is
            // exact; page-indexed iteration arrives in v1.
            // Access the materialized map through a debug accessor.
            // Stream path (env ENGRAM_STREAM=1): no whole-table Vec.
            if crate::index::engram_flag("ENGRAM_STREAM") {
                self.db.borrow().for_each_row_sorted(table, f);
                return Ok(());
            }
            let rows = self.db.borrow().rows_of(table);
            let mut sorted: Vec<(Vec<u8>, Vec<u8>)> = rows.into_iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            for (k, v) in sorted {
                if !f(&k, &v) {
                    break;
                }
            }
            Ok(())
        }

        fn commit(&mut self) -> Result<()> {
            self.db
                .borrow_mut()
                .commit()
                .map_err(|e| StoreError::Backend(format!("native commit: {e}")))
        }

        fn commit_delta(&mut self, max_delta: usize) -> Result<()> {
            self.db
                .borrow_mut()
                .commit_delta(max_delta)
                .map_err(|e| StoreError::Backend(format!("native commit_delta: {e}")))
        }

        fn discard_staged(&mut self) -> Result<()> {
            self.db
                .borrow_mut()
                .discard_staged()
                .map_err(|e| StoreError::Backend(format!("native discard_staged: {e}")))
        }

        fn extent_info(&self) -> Option<(u64, u64, usize, u64)> {
            Some(self.db.borrow().extent_info())
        }

        fn len(&self, table: &str) -> Result<u64> {
            Ok(self.db.borrow().count_of(table))
        }

        fn keys(&self, table: &str) -> Result<Vec<Vec<u8>>> {
            Ok(self.db.borrow().keys_of(table))
        }

        fn max_key8(&self, table: &str) -> Option<u64> {
            Some(self.db.borrow().max_key8_of(table))
        }

        fn compact(&mut self, new_path: &std::path::Path) -> Result<(u64, u64, u64)> {
            let rep = self
                .db
                .borrow_mut()
                .compact(new_path)
                .map_err(|e| StoreError::Backend(format!("native compact: {e}")))?;
            Ok((rep.live_records as u64, rep.old_bytes, rep.new_bytes))
        }

        fn archive_state(&self) -> Option<(u64, u64)> {
            self.db.borrow().archive_state()
        }

        fn set_archive_state(&mut self, present: u64, archived_rows: u64) -> Result<()> {
            self.db
                .borrow_mut()
                .set_archive_state(present, archived_rows);
            Ok(())
        }

        fn ensure_table(&mut self, name: &str) -> Result<()> {
            self.db
                .borrow_mut()
                .ensure_table(name)
                .map_err(|e| StoreError::Backend(format!("native ensure_table: {e}")))
        }

        fn del(&mut self, table: &str, key: &[u8]) -> Result<bool> {
            self.db
                .borrow_mut()
                .del(table, key)
                .map_err(|e| StoreError::Backend(format!("native del: {e}")))
        }
    }
}

impl Store {
    pub fn snapshot_path(&self) -> Option<std::path::PathBuf> {
        self.backend.snapshot_path()
    }

    /// v0.2.0: in-process AEAD cipher handle for readonly snapshots (isolated to engine process).
    pub fn snapshot_cipher(&self) -> Option<std::sync::Arc<crate::crypto::PageCipher>> {
        self.backend.snapshot_cipher()
    }

    /// v0.2.0: true when this store uses `augmem.dbf v2` per-page AEAD encryption at rest.
    pub fn is_encrypted(&self) -> bool {
        self.backend.is_encrypted()
    }

    /// Independent committed read view. Never refresh during an index build:
    /// its stamp and rows must describe the same snapshot.
    pub fn open_native_readonly_file(path: &Path) -> Result<Self> {
        Self::open_native_readonly_file_with_key(path, None)
    }

    fn refuse_symlink_ancestors(dir: &Path) -> Result<()> {
        let mut cursor = std::path::PathBuf::new();
        for comp in dir.components() {
            cursor.push(comp.as_os_str());
            match std::fs::symlink_metadata(&cursor) {
                Ok(m)
                    if m.file_type().is_symlink()
                        && !crate::augmemdb::is_macos_system_root_symlink(&cursor) =>
                {
                    return Err(StoreError::Backend(format!(
                        "refusing symlink ancestor in store path: {}",
                        cursor.display()
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => {
                    return Err(StoreError::Backend(format!(
                        "refusing store dir {}: {e}",
                        cursor.display()
                    )));
                }
            }
        }
        Ok(())
    }

    fn ensure_readonly_store_parent(path: &Path) -> Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            Self::refuse_symlink_ancestors(parent)?;
            let pm = std::fs::symlink_metadata(parent).map_err(|e| {
                StoreError::Backend(format!("refusing store dir {}: {e}", parent.display()))
            })?;
            if pm.file_type().is_symlink() || !pm.file_type().is_dir() {
                return Err(StoreError::Backend(format!(
                    "refusing symlink or non-directory store parent: {}",
                    parent.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                    .open(parent)
                    .map_err(|e| {
                        StoreError::Backend(format!("refusing store dir {}: {e}", parent.display()))
                    })?;
            }
        }
        Ok(())
    }

    /// v0.2.0: independent committed read view with optional key material.
    pub fn open_native_readonly_file_with_key(
        path: &Path,
        key: Option<&crate::crypto::KeySource>,
    ) -> Result<Self> {
        Self::ensure_readonly_store_parent(path)?;
        let backend = Box::new(native::Native::readonly_file_with_key(path, key)?);
        Ok(Self {
            backend,
            backend_name: "native",
            next_id: 0,
            lock_enforce: lock_enforce_from_env(),
            retrieval_dirty: Default::default(),
            write_hook: None,
        })
    }

    /// v0.2.0: independent committed read view reusing an already-unlocked engine cipher handle.
    pub fn open_native_readonly_file_with_cipher(
        path: &Path,
        cipher: Option<std::sync::Arc<crate::crypto::PageCipher>>,
    ) -> Result<Self> {
        Self::ensure_readonly_store_parent(path)?;
        let backend = Box::new(native::Native::readonly_file_with_cipher(path, cipher)?);
        Ok(Self {
            backend,
            backend_name: "native",
            next_id: 0,
            lock_enforce: lock_enforce_from_env(),
            retrieval_dirty: Default::default(),
            write_hook: None,
        })
    }
    /// Operational open is always native. The size argument is retained for
    /// source compatibility; native pages do not use an LMDB map size.
    pub fn open(path: &Path, _map_size_gb: usize) -> Result<Self> {
        Self::open_native(path)
    }

    /// Offline legacy tooling only; never selected by an operational opener.
    #[cfg(feature = "legacy-migration")]
    pub fn open_legacy_for_migration(path: &Path, map_size_gb: usize) -> Result<Self> {
        if path.join(crate::backup::INCOMPLETE).exists() {
            return Err(StoreError::Backend("refusing incomplete backup".into()));
        }
        let backend = Box::new(lmdb::Lmdb::open(path, map_size_gb)?);
        let mut s = Store {
            backend,
            backend_name: "lmdb",
            next_id: 1,
            lock_enforce: lock_enforce_from_env(),
            retrieval_dirty: Default::default(),
            write_hook: None,
        };
        s.next_id = s.scan_max_id()? + 1;
        Ok(s)
    }

    /// Check selection before any directory/file creation or raw native open.
    /// symlink_metadata treats dangling legacy markers as present and propagates
    /// permission errors rather than mistaking them for an empty store.
    pub fn check_native_path(path: &Path) -> Result<()> {
        Self::refuse_symlink_ancestors(path)?;
        match std::fs::symlink_metadata(path) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.file_type().is_dir() {
                    return Err(StoreError::Backend(format!(
                        "refusing symlink or non-directory store path: {}",
                        path.display()
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    std::fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                        .open(path)
                        .map_err(|e| {
                            StoreError::Backend(format!(
                                "refusing store directory {}: {e}",
                                path.display()
                            ))
                        })?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StoreError::Backend(format!("{}: {e}", path.display()))),
        }
        fn present(path: &Path) -> Result<bool> {
            match std::fs::symlink_metadata(path) {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(StoreError::Backend(format!("{}: {e}", path.display()))),
            }
        }
        if present(&path.join(crate::backup::INCOMPLETE))? {
            return Err(StoreError::Backend("refusing incomplete backup".into()));
        }
        if present(&path.join("store.mdbx"))? {
            crate::augmemdb::AugmemDb::check_operational_header(&path.join("store.mdbx")).map_err(
                |e| {
                    if e.kind() == std::io::ErrorKind::WouldBlock {
                        StoreError::Busy(format!("native preflight at {}: {e}", path.display()))
                    } else {
                        StoreError::Backend(format!("native preflight at {}: {e}", path.display()))
                    }
                },
            )?;
        } else if present(&path.join("data.mdb"))? || present(&path.join("lock.mdb"))? {
            return Err(StoreError::Backend(format!(
                "migration required: legacy-only directory {}; operational stores are native; preserve originals and migrate offline to a separate destination",
                path.display()
            )));
        }
        Ok(())
    }

    /// I-20: open on the NATIVE augmem.db page floor instead of LMDB.
    pub fn open_native(path: &Path) -> Result<Self> {
        Self::open_native_wait(path, lock_wait_from_env())
    }

    /// v0.2.0: open native store with optional per-page AEAD key material.
    pub fn open_native_with_key(
        path: &Path,
        key: Option<&crate::crypto::KeySource>,
    ) -> Result<Self> {
        Self::open_native_wait_with_key(path, lock_wait_from_env(), key)
    }

    /// L15: `open_native` that waits up to `wait` for the single-writer lock
    /// (contention is transient, `StoreError::Busy`) instead of failing at once,
    /// and fsyncs the parent directory of a newly created store directory.
    pub fn open_native_wait(path: &Path, wait: std::time::Duration) -> Result<Self> {
        Self::open_native_wait_with_key(path, wait, None)
    }

    /// v0.2.0: `open_native_wait` with optional per-page AEAD key material.
    pub fn open_native_wait_with_key(
        path: &Path,
        wait: std::time::Duration,
        key: Option<&crate::crypto::KeySource>,
    ) -> Result<Self> {
        Self::check_native_path(path)?;
        let existed = path.exists();
        crate::augmemdb::create_dir_owner_only(path)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        if !existed {
            // L15: a new directory is a new entry in its parent; make it durable.
            crate::augmemdb::AugmemDb::sync_parent_dir(path).map_err(|e| {
                StoreError::Backend(format!("sync parent of {}: {e}", path.display()))
            })?;
        }
        let backend = Box::new(native::Native::open_wait_with_key(path, wait, key)?);
        let mut s = Store {
            backend,
            backend_name: "native",
            next_id: 1,
            lock_enforce: lock_enforce_from_env(),
            retrieval_dirty: Default::default(),
            write_hook: None,
        };
        s.next_id = s.scan_max_id()? + 1;
        Ok(s)
    }

    /// Identity of the backend actually opened, not inferred from adjacent files.
    pub fn backend_name(&self) -> &'static str {
        self.backend_name
    }

    fn scan_max_id(&self) -> Result<u64> {
        // Stream: max key from the directory, no record reads.
        // L15: ALWAYS use it when the backend has one (it was gated on
        // ENGRAM_STREAM). The iterate fallback decodes every node row; reached
        // from `discard_staged` after a failed save that is a full-table scan
        // under the global store lock, and it skips undecodable rows, so their
        // ids could be handed out again and overwrite them.
        if let Some(m) = self.backend.max_key8("nodes") {
            return Ok(m);
        }
        let mut max = 0u64;
        self.backend.iterate("nodes", &mut |k, _| {
            if k.len() == 8 {
                let id = u64::from_be_bytes(k.try_into().unwrap());
                if id > max {
                    max = id;
                }
            }
            true
        })?;
        Ok(max)
    }

    pub fn next_id(&self) -> u64 {
        self.next_id
    }

    /// live `nodes` row count (O(1) on the native floor). Used only as a
    /// capacity hint so the flat vector store does not grow by doubling.
    pub fn node_row_count(&self) -> u64 {
        self.backend.len("nodes").unwrap_or(0)
    }

    /// CHEAP CHANGE FINGERPRINT: the `nodes` table's live row count, as the backend itself counts
    /// it. O(1) on both floors — LMDB's `len` is `mdb_stat`, the native floor counts directory keys
    /// — and NO decoding of any row. The wire server compares this against the stamp its served
    /// Index was built over and rebuilds on drift (src/wire.rs, refresh_if_stale), so rows
    /// committed by another process while the server runs become visible to /query.
    ///
    /// Deliberately a COUNT and not a hash or a max-id: the probe runs on
    /// every /query, so its cost must not scale with the store. The blind
    /// spot is a same-count overwrite between builds; nothing in this deployment
    /// writes that way, and catching it would mean paying a full-store hash
    /// per query.
    pub fn change_stamp(&self) -> Result<u64> {
        // FRESHNESS IS CHANGE, NOT ROW COUNT. The old implementation was `len("nodes")`, so a same-
        // count content edit (resolve's append overwriting nothing, a re-put of an existing
        // id) was invisible to every staleness reader: the served index could
        // rebuild "fresh" while skipping the change. A monotonic counter
        // persisted in the meta table bumps on every accepted put_node and
        // commit — never decreases, is stable across restart, and any accepted
        // content mutation moves it. Read errors surface; absence (a store
        // written before this field existed) starts at 0, which is a
        // conservative floor, not a fabricated stamp.
        match self.get_raw_strict(META_CHANGE_STAMP_TABLE, META_CHANGE_STAMP_KEY) {
            Ok(Some(v)) if v.len() == 8 => Ok(u64::from_le_bytes(v[..8].try_into().unwrap())),
            Ok(None) => Ok(0),
            Ok(Some(_)) => Err(StoreError::Codec(
                "change_stamp record has an invalid length".into(),
            )),
            Err(e) => Err(e),
        }
    }

    /// The write path. Note the two refusals -- both are enforcement, not
    /// documentation, and both are things the live system does by convention.
    pub fn put_node(&mut self, node: &Node) -> Result<()> {
        // W3-P3 LOCK ENFORCEMENT. Off: one bool test, nothing else changes.
        // On: a write to a locked node that changes its lock projection
        // (what it says, whether it is current, where it is reachable) is
        // REFUSED here, at the one write path every caller shares. Pure
        // maintenance churn (retrieval memory, importance, topology stamps)
        // still lands. The only way through is `put_node_approved`, which
        // needs an `Approval` that only a `Decider` can mint.
        // APPROVAL-V2: a namespace lock covers every node in it, and moving
        // an existing node INTO a locked namespace is refused too. New nodes
        // (no stored row) may still be saved into a locked namespace.
        let moving_into_locked = self.lock_enforce && {
            let locks = crate::supersede::ns_locks(self);
            !locks.is_empty()
                && crate::supersede::ns_lock_covering(&locks, &node.namespace).is_some()
                && matches!(self.get_node(node.id)?, Some(cur) if cur.namespace != node.namespace)
        };
        if moving_into_locked {
            return Err(StoreError::LockedNode { id: node.id });
        }
        if self.lock_enforce && crate::supersede::is_locked(self, node.id) {
            let current = self.get_node(node.id)?;
            let changes = match &current {
                Some(cur) => {
                    crate::supersede::lock_projection(cur)
                        != crate::supersede::lock_projection(node)
                }
                None => true,
            };
            if changes {
                return Err(StoreError::LockedNode { id: node.id });
            }
        }
        self.put_node_unguarded(node)
    }

    /// W3-P3: the decided write. The `Approval` is a capability: it can only
    /// be constructed inside `supersede.rs` by a `Decider` that verified a
    /// human signature (or by the auto-approve policy for an UNLOCKED target),
    /// and it names the node it authorises.
    pub fn put_node_approved(
        &mut self,
        node: &Node,
        approval: &crate::supersede::Approval,
    ) -> Result<()> {
        if approval.node_id() != node.id {
            return Err(StoreError::LockedNode { id: node.id });
        }
        self.put_node_unguarded(node)
    }

    /// engine-r16: install (or remove) the node-write observer.
    pub fn set_write_hook(&mut self, h: Option<std::sync::Arc<dyn WriteHook>>) {
        self.write_hook = h;
    }

    pub fn has_write_hook(&self) -> bool {
        self.write_hook.is_some()
    }

    pub fn lock_enforce(&self) -> bool {
        self.lock_enforce
    }

    /// Tests and the lab only; production reads the env once at open.
    pub fn set_lock_enforce(&mut self, on: bool) {
        self.lock_enforce = on;
    }

    fn put_node_unguarded(&mut self, node: &Node) -> Result<()> {
        if let Some(p) = &node.conversation {
            p.validate().map_err(StoreError::Codec)?;
        }
        if node.class == Class::Secret {
            return Err(StoreError::SecretRefused);
        }
        if node.title.trim().is_empty() {
            return Err(StoreError::TitleRequired);
        }
        // W1-P1 LOCK CHECK: a core-block head that is locked is immutable in
        // place. Only block rows pay for the extra read; every other node
        // takes exactly the old path.
        if node.block.is_some() && crate::supersede::node_locked(self, node.id) {
            if let Ok(Some(old)) = self.get_node(node.id) {
                if old.block.is_some()
                    && *blake3::hash(old.content.as_bytes()).as_bytes()
                        != *blake3::hash(node.content.as_bytes()).as_bytes()
                {
                    return Err(StoreError::BlockLocked(node.id));
                }
            }
        }
        // COMPLEMENT ATOMICITY: the shadow columns are stamped in the SAME staged write as the
        // primary row — one put, one commit, no window where a node exists without its complements.
        // piggyback.py's single-UPDATE write, ported.
        let mut staged = node.clone();
        // CONTENT HASH IS A COMPLEMENT OF THE ROW, NOT CALLER INPUT: any accepted content mutation
        // must re-stamp it, or every strict reader (evidence::render) rejects the exact row the
        // write path just accepted — resolve accepted a body edit and the evidence renderer then
        // refused to deliver it. A caller-supplied stale hash is never trusted, for the same reason
        // the complements are not: the store owns derived fields.
        staged.content_hash = *blake3::hash(staged.content.as_bytes()).as_bytes();
        if let Some(imp) = node.importance_f64() {
            let (ic, tc) = crate::topology::encode_complements(imp, node.trail_density_or_zero());
            staged.importance_complement = Some(ic);
            staged.trail_complement = Some(tc);
        }
        let bytes = serde_json::to_vec(&staged).map_err(|e| StoreError::Codec(e.to_string()))?;
        // RECALL-MINT E1: an overwrite of an existing row is not a tail append; it changes the index
        // only when the old or the new row is index-eligible (core-block rotations are not). A first
        // write to an allocated id (alloc_ids then put_node, same lock hold) is an append.
        if staged.id < self.next_id && index_equiv_from_env() {
            match self.get_node(staged.id) {
                Ok(None) => {}
                Ok(Some(ref o)) if !index_eligible(o) && !index_eligible(&staged) => {}
                _ => {
                    self.retrieval_dirty
                        .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                }
            }
        }
        self.backend
            .put("nodes", &staged.id.to_be_bytes(), &bytes)?;
        if staged.id >= self.next_id {
            self.next_id = staged.id + 1;
        }
        if let Some(h) = self.write_hook.clone() {
            h.node_put(self, &staged);
        }
        Ok(())
    }

    /// Reserve a contiguous block of `n` ids. Returns the first.
    ///
    /// Ids are minted here and nowhere else, so a chunk's id comes from the same
    /// counter as a document's -- which is what makes "a chunk and a document are
    /// the same type" true at the id level too, not just in the struct.
    /// W3-P6: raise the id allocator to at least `floor` (never lowers it).
    /// A replica mints its local `origin=<host>` rows from a reserved range so
    /// they can never collide with an id the primary will mint later.
    pub fn raise_next_id(&mut self, floor: u64) {
        if self.next_id < floor {
            self.next_id = floor;
        }
    }

    pub fn alloc_ids(&mut self, n: u64) -> u64 {
        let first = self.next_id;
        self.next_id += n;
        first
    }

    /// THE WRITE PATH, END TO END -- SPEC 3.2 + 3.4 + 3.9.
    ///
    /// This is the function the spec describes and that nothing called until
    /// now: `chunk.rs` could split and `put_node` could store, and no code path
    /// connected them, so every row written was a whole document and the
    /// truncation tail (I4: 96.7% of tokens discarded at 128 wordpieces, p90 =
    /// 3,744 tokens) stayed exactly as unreachable as before.
    ///
    /// What it does, in the order that matters:
    ///
    /// 1. **Refuse first.** `class=secret` and a missing title are rejected on
    ///    the PARENT before a single child id is minted. A refusal that fires
    ///    after allocation leaves a hole in the id space and a half-written
    ///    document, which is the shape of the bug this ordering prevents.
    /// 2. **Split once.** The id block is sized from the same `Vec<Chunk>` the
    ///    child rows are built from -- never from a second call to `split`.
    /// 3. **Write parent, then children.** Both go through `put_node`, so both
    ///    inherit its refusals; there is no second write path to keep in sync.
    ///
    /// Class is already decided before this is called: `Node::new` takes it and
    /// derives `reach` and `reach_reason` from it, so the "decided at write"
    /// is enforced by the constructor and this function cannot skip it.
    ///
    /// NOT COMMITTED HERE. The caller batches and calls `commit()` -- ingesting
    /// 23,629 documents one transaction at a time is the difference between
    /// minutes and hours, and LMDB's copy-on-write means a crash mid-batch
    /// leaves the last committed root valid by construction.
    pub fn put_document(
        &mut self,
        parent: &Node,
        g: crate::chunk::ChunkGeometry,
        now: i64,
    ) -> Result<WriteReceipt> {
        if parent.class == Class::Secret {
            return Err(StoreError::SecretRefused);
        }
        if parent.title.trim().is_empty() {
            return Err(StoreError::TitleRequired);
        }
        let chunks = crate::chunk::split(&parent.content, g);
        // Public callers need not reserve the parent beforehand. Reserve past
        // it BEFORE allocating children, or a child can overwrite the original.
        // Check the entire range before changing the allocator or staging rows.
        let after_parent = parent
            .id
            .checked_add(1)
            .ok_or_else(|| StoreError::Backend("document id space exhausted".into()))?;
        let first = self.next_id.max(after_parent);
        let after_children = first
            .checked_add(chunks.len() as u64)
            .ok_or_else(|| StoreError::Backend("document id space exhausted".into()))?;
        self.next_id = after_children;
        let mut next = first;
        let kids = crate::chunk::nodes_for(
            parent,
            chunks,
            || {
                let id = next;
                next += 1;
                id
            },
            now,
        );
        self.put_node(parent)?;
        for k in &kids {
            self.put_node(k)?;
        }
        Ok(WriteReceipt {
            parent_id: parent.id,
            chunk_ids: kids.iter().map(|k| k.id).collect(),
        })
    }

    pub fn get_node(&self, id: u64) -> Result<Option<Node>> {
        match self.backend.get_strict("nodes", &id.to_be_bytes())? {
            None => Ok(None),
            Some(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| StoreError::Codec(e.to_string())),
        }
    }

    pub fn commit(&mut self) -> Result<()> {
        // THE CHANGE STAMP MOVES ON EVERY COMMIT (internals contract #3): read
        // the current stamp, bump it, persist it in the same commit as the
        // data. A commit that changed nothing still bumps — the cost is one
        // monotonic u64, and the alternative (distinguishing empty commits)
        // reintroduces the same-count blindness this fixes.
        // L15: strict read; a read error must not reset the stamp to 1 (see next_change_stamp).
        let next = self.next_change_stamp()?;
        self.ensure_table(META_CHANGE_STAMP_TABLE)?;
        self.put_raw(
            META_CHANGE_STAMP_TABLE,
            META_CHANGE_STAMP_KEY,
            &next.to_le_bytes(),
        )?;
        self.backend.commit()?;
        if let Some(h) = &self.write_hook {
            h.committed();
        }
        Ok(())
    }

    /// delta-write: `commit()` with a delta directory instead of a full one. Bumps the change stamp in
    /// the same commit, exactly like `commit()`. S13: count of live records across tracked tables,
    /// used for the scaled delta cap. Walks the backend directory chain cheaply.
    pub fn s13_record_count(&mut self) -> Result<u64> {
        let mut total = 0u64;
        for table in ["nodes", "chunks", "meta"] {
            let mut n = 0u64;
            self.backend.iterate(table, &mut |_k, _v| {
                n += 1;
                true
            })?;
            total += n;
        }
        Ok(total)
    }

    /// S13: the scaled delta cap for batch writers — `max(64, records/16)` (S13).
    /// `commit_delta` degrades to a full commit beyond the cap (existing fallback), so this is
    /// a sizing knob, not a correctness knob.
    pub fn s13_max_delta(&mut self) -> Result<usize> {
        let records = self.s13_record_count()?;
        Ok(std::cmp::max(64, (records / 16) as usize))
    }

    /// S13: id-preserving compaction through the backend. Returns (live_records, old_bytes,
    /// new_bytes).
    pub fn s13_compact(&mut self, new_path: &std::path::Path) -> Result<(u64, u64, u64)> {
        self.backend.compact(new_path)
    }

    /// S13: the superblock v1.2 archive flag (None = not stated).
    pub fn s13_archive_state(&self) -> Option<(u64, u64)> {
        self.backend.archive_state()
    }

    /// S13: stamp the v1.2 archive flag (durable on next commit).
    pub fn s13_set_archive_state(&mut self, present: u64, archived_rows: u64) -> Result<()> {
        self.backend.set_archive_state(present, archived_rows)
    }

    /// S13: retired-row count (a MARK, not a delete — the rows are live table rows). One nodes
    /// scan.
    pub fn s13_retired_rows(&self) -> Result<u64> {
        let mut n = 0u64;
        self.for_each_node(&mut |node| {
            if matches!(node.state, crate::node::State::Retired { .. }) {
                n += 1;
            }
            true
        })?;
        Ok(n)
    }

    pub fn commit_delta(&mut self, max_delta: usize) -> Result<()> {
        // L15: strict read, see `commit`.
        let next = self.next_change_stamp()?;
        self.ensure_table(META_CHANGE_STAMP_TABLE)?;
        self.put_raw(
            META_CHANGE_STAMP_TABLE,
            META_CHANGE_STAMP_KEY,
            &next.to_le_bytes(),
        )?;
        self.backend.commit_delta(max_delta)?;
        if let Some(h) = &self.write_hook {
            h.committed();
        }
        Ok(())
    }

    /// delta-write: drop staged-but-unsealed writes; the store reverts to its
    /// last sealed commit (disk and in-memory directory). Recomputes next_id.
    pub fn discard_staged(&mut self) -> Result<()> {
        if self.backend.poisoned() {
            return Err(StoreError::Backend("cannot confirm staged writes discarded: store is poisoned; restart to re-read durable state".into()));
        }
        if index_equiv_from_env() {
            self.retrieval_dirty
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        self.backend.discard_staged()?;
        self.next_id = self.scan_max_id()? + 1;
        if let Some(h) = self.write_hook.clone() {
            h.discarded(self);
        }
        Ok(())
    }

    /// delta-write: (base_end, valid end, delta entries, commits) on native.
    pub fn extent_info(&self) -> Option<(u64, u64, usize, u64)> {
        self.backend.extent_info()
    }

    /// Raw side-table access, for records that are not nodes. Added
    /// so the ENCODER ERA TABLE has somewhere to live: every `Representation`
    /// carries an 8-byte `EraId`, and this is where the full record that id
    /// names is kept. Storing the id on the row and the record once is what
    /// makes provenance cost 8 bytes per vector instead of a duplicated blob.
    /// Ensure a table exists (fresh-store safety; LMDB is a no-op, native creates it).
    pub fn ensure_table(&mut self, table: &str) -> Result<()> {
        self.backend.ensure_table(table)
    }

    pub fn put_raw(&mut self, table: &str, key: &[u8], val: &[u8]) -> Result<()> {
        // Exact Index::build inputs: node passes, conditional relations, and
        // edges::Lane::load_if_enabled -> all_edges, tagsfiles::tags_of_node. Metadata is
        // not an index input. Replication separately treats unknown tables as dirty.
        let input = matches!(table, "nodes" | "relations" | "edges" | "tagof");
        if input && self.backend.get(table, key)?.as_deref() == Some(val) {
            return Ok(());
        }
        self.backend.put(table, key, val)?;
        if input {
            self.retrieval_dirty
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        Ok(())
    }

    /// Replay exact primary bytes while maintaining serving observers. Never re-encode
    /// a shipped node through put_node: that would change replicated bytes.
    /// Unknown/side-table changes conservatively invalidate index equivalence.
    pub(crate) fn apply_replicated_raw(
        &mut self,
        table: &str,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<()> {
        let old = self.backend.get(table, key)?;
        if old.as_deref() == value {
            return Ok(());
        }
        match value {
            Some(v) => self.backend.put(table, key, v)?,
            None => {
                self.backend.del(table, key)?;
            }
        }
        // Always track replication invalidation, including when EQUIV was disabled.
        // A failed transaction may over-invalidate; it must never leave a false proof.
        // Proven non-index evidence tables only; unknown tables remain dirty.
        // Sleep demotion consumes these then writes nodes through its typed path.
        if table != crate::recall_feedback::LEDGER && table != crate::recall_feedback::MEMORY {
            self.retrieval_dirty
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        if table == crate::paths::LEAF_TABLE {
            // Sticky URI is independent of the node bytes. Existing warm/resync
            // rebuilds the live tree without modifying replicated leaf bytes.
            if let Some(h) = &self.write_hook {
                h.foreign_commits();
            }
        }
        if table == "nodes" && key.len() == 8 {
            let id = u64::from_be_bytes(key.try_into().unwrap());
            if value.is_some() {
                self.next_id = self.next_id.max(id.saturating_add(1));
            }
            if let Some(h) = self.write_hook.clone() {
                match value {
                    Some(v) => match serde_json::from_slice::<Node>(v) {
                        Ok(n) if n.id == id => h.node_put(self, &n),
                        _ => h.foreign_commits(),
                    },
                    None => h.node_deleted(self, id),
                }
            }
        }
        Ok(())
    }

    /// TOMBSTONE DELETE of a raw side-table row (TFP-03). Staged like
    /// put_raw; durable at the next commit(). Returns true if the key
    /// was live.
    pub fn del_raw(&mut self, table: &str, key: &[u8]) -> Result<bool> {
        let removed = self.backend.del(table, key)?;
        if removed && matches!(table, "nodes" | "relations" | "edges" | "tagof") {
            self.retrieval_dirty
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        Ok(removed)
    }

    /// DELETE A NODE ROW (TFP-03): tombstones the `nodes`-table row.
    /// This is the store half of "deleting a node removes its id from
    /// every tag posting-list" — tagsfiles::delete_tags_of_node calls
    /// this after unlinking the tag rows. Callers owning other derived
    /// surfaces (relations, lineage) unlink theirs; this function owns
    /// exactly the node row.
    pub fn delete_node(&mut self, id: u64) -> Result<bool> {
        let r = self.backend.del("nodes", &id.to_be_bytes())?;
        // Deletes cannot be repaired by append-only catch-up. Even a failed
        // later transaction may over-invalidate, never preserve a false proof.
        if r {
            self.retrieval_dirty
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        if let Some(h) = self.write_hook.clone() {
            h.node_deleted(self, id);
        }
        Ok(r)
    }

    pub fn get_raw(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.backend.get(table, key)
    }

    /// L15: STRICT raw read, see `Backend::get_strict`. Use for save receipts and
    /// any other lookup whose "absent" answer causes a write.
    pub fn get_raw_strict(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.backend.get_strict(table, key)
    }

    /// L15: true when the native write path was poisoned by a failed fsync or
    /// superblock write. Staging and commits are refused until the process
    /// restarts; reads still work. Intended for /health and the watchdog.
    pub fn is_poisoned(&self) -> bool {
        self.backend.poisoned()
    }

    /// Read the committed stamp strictly. Corruption is never a new-store stamp or
    /// an invitation to invent progress from process-local state.
    fn next_change_stamp(&self) -> Result<u64> {
        let stamp = match self
            .backend
            .get_strict(META_CHANGE_STAMP_TABLE, META_CHANGE_STAMP_KEY)?
        {
            Some(v) => {
                let bytes: [u8; 8] = v.try_into().map_err(|_| {
                    StoreError::Codec("change_stamp record has an invalid length".into())
                })?;
                u64::from_le_bytes(bytes)
            }
            None => 0,
        };
        stamp
            .checked_add(1)
            .ok_or_else(|| StoreError::Backend("change_stamp exhausted".into()))
    }

    /// Conservative exact semantic identity. Keep provenance, organization,
    /// navigation, ACLs, validity intervals and all other semantic fields. Only
    /// generated row identity, encoding and retrieval-training state are omitted.
    /// Less aggressive deduplication is preferable to losing a distinct fact.
    pub(crate) fn dedup_key(node: &Node) -> Result<Vec<u8>> {
        let mut identity =
            serde_json::to_value(node).map_err(|e| StoreError::Codec(e.to_string()))?;
        let fields = identity
            .as_object_mut()
            .ok_or_else(|| StoreError::Codec("node is not an object".into()))?;
        for name in [
            "id",
            "created_at",
            "content_hash",
            "representation",
            "memory",
            "importance_complement",
            "trail_complement",
        ] {
            fields.remove(name);
        }
        let bytes = serde_json::to_vec(&identity).map_err(|e| StoreError::Codec(e.to_string()))?;
        let mut hash = blake3::Hasher::new();
        hash.update(b"content-idem-v2\0");
        hash.update(&bytes);
        Ok(format!("content-idem-v2:{}", hash.finalize().to_hex()).into_bytes())
    }

    /// DB2: id of the LIVE node already stored under exactly this node's save
    /// identity (see `dedup_key`), if any. The index is `meta["content-idem:<hash>"]
    /// -> id`, staged in the same batch as the node, so it commits or vanishes with
    /// it. Rows written before the index existed (or without `put_node_dedup`) are
    /// not covered. Both lookups are strict: an unreadable row is an Err, never "absent".
    pub fn existing_node_for(&self, node: &Node) -> Result<Option<u64>> {
        let key = Self::dedup_key(node)?;
        self.existing_node_for_key(&key)
    }

    fn existing_node_for_key(&self, key: &[u8]) -> Result<Option<u64>> {
        let Some(v) = self.backend.get_strict("meta", key)? else {
            return Ok(None);
        };
        let raw = <[u8; 8]>::try_from(v.as_slice())
            .map_err(|_| StoreError::Codec("invalid content idempotency receipt".into()))?;
        let id = u64::from_be_bytes(raw);
        if id == 0 {
            return Err(StoreError::Codec(
                "content idempotency receipt has zero id".into(),
            ));
        }
        let Some(bytes) = self.backend.get_strict("nodes", &id.to_be_bytes())? else {
            return Ok(None);
        };
        let n: Node =
            serde_json::from_slice(&bytes).map_err(|e| StoreError::Codec(e.to_string()))?;
        if n.is_live() && Self::dedup_key(&n)?.as_slice() == key {
            Ok(Some(id))
        } else {
            Ok(None)
        }
    }

    /// L15 + DB2: write `node` unless a live node with the same save identity
    /// already exists. The check and the staged write happen in ONE store-lock hold,
    /// so concurrent or retried saves cannot both miss. The node keeps the id the
    /// caller allocated; the dedupe record is staged beside it. Same refusals as
    /// `put_node` (secret, titleless) apply before the lookup. The caller commits;
    /// on any error it must `discard_staged()`. Opt-in: nothing calls this until
    /// the /save handler does.
    pub fn put_node_dedup(&mut self, node: &Node) -> Result<DedupOutcome> {
        if node.class == Class::Secret {
            return Err(StoreError::SecretRefused);
        }
        if node.title.trim().is_empty() {
            return Err(StoreError::TitleRequired);
        }
        let key = Self::dedup_key(node)?;
        if let Some(id) = self.existing_node_for_key(&key)? {
            return Ok(DedupOutcome::Existing(id));
        }
        self.put_node(node)?;
        self.put_raw("meta", &key, &node.id.to_be_bytes())?;
        Ok(DedupOutcome::Inserted(node.id))
    }

    /// Reader-side: adopt another process's committed bytes (single-writer /
    /// many-readers topology). Cheap no-op when the file tail is unchanged.
    pub fn refresh(&self) -> Result<u64> {
        let r = self.backend.refresh()?;
        // RECALL-MINT E1: adopted foreign commits are unknown changes.
        if r > 0 && index_equiv_from_env() {
            self.retrieval_dirty
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        if r > 0 {
            if let Some(h) = &self.write_hook {
                h.foreign_commits();
            }
        }
        Ok(r)
    }

    /// RECALL-MINT E1: see the field. Monotonic within this process.
    pub fn retrieval_dirty(&self) -> u64 {
        self.retrieval_dirty
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Raw table iteration for side tables that are not nodes (e.g. counting
    /// `relations` rows for graph-adjacency instrumentation). Same key/value
    /// bytes the backend holds; callers interpret.
    pub fn for_each_raw(&self, table: &str, f: &mut dyn FnMut(&[u8], &[u8]) -> bool) -> Result<()> {
        self.backend.iterate(table, f)
    }

    /// Sorted keys of a table from the backend directory, without decoding values, so a key whose page
    /// cannot be decoded is still listed (`for_each_raw` skips such rows on the native backend).
    pub fn raw_keys(&self, table: &str) -> Result<Vec<Vec<u8>>> {
        self.backend.keys(table)
    }

    /// Cleanup/audit scans must surface corrupt rows instead of silently
    /// omitting directory entries whose native page cannot be decoded.
    pub fn for_each_raw_strict(
        &self,
        table: &str,
        f: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<()> {
        for key in self.backend.keys(table)? {
            let value = self.backend.get_strict(table, &key)?.ok_or_else(|| {
                StoreError::Codec(format!(
                    "directory entry absent during strict scan of {table}"
                ))
            })?;
            if !f(&key, &value) {
                break;
            }
        }
        Ok(())
    }

    pub fn for_each_node_strict(&self, f: &mut dyn FnMut(Node) -> bool) -> Result<()> {
        let mut error = None;
        self.for_each_raw_strict("nodes", &mut |key, value| {
            let result = (|| {
                let key: [u8; 8] = key
                    .try_into()
                    .map_err(|_| StoreError::Codec("invalid node key length".into()))?;
                let node: Node =
                    serde_json::from_slice(value).map_err(|e| StoreError::Codec(e.to_string()))?;
                if node.id != u64::from_be_bytes(key) {
                    return Err(StoreError::Codec("node key/id mismatch".into()));
                }
                Ok(f(node))
            })();
            match result {
                Ok(next) => next,
                Err(e) => {
                    error = Some(e);
                    false
                }
            }
        })?;
        match error {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn for_each_node(&self, f: &mut dyn FnMut(Node) -> bool) -> Result<()> {
        let mut err: Option<StoreError> = None;
        self.backend.iterate(
            "nodes",
            &mut |_, v| match serde_json::from_slice::<Node>(v) {
                Ok(n) => f(n),
                Err(e) => {
                    err = Some(StoreError::Codec(e.to_string()));
                    false
                }
            },
        )?;
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// The census. census: the per-node logic lives in `CensusAcc` so the one-shot scan here and
    /// the sliced off-thread scan in wire.rs run the SAME code and cannot drift. This one-shot form
    /// holds whatever lock the caller holds for the whole scan; the wire does not call it any more
    /// -- it calls `node_ids()` + `get_node()` in slices.
    pub fn census(&self) -> Result<Census> {
        let mut acc = CensusAcc::new();
        self.for_each_node(&mut |n| {
            acc.add(&n);
            true
        })?;
        Ok(acc.finish())
    }

    /// census: every node id in the `nodes` table, sorted, without decoding a
    /// single record (native: a directory read). The census thread takes this
    /// once, releases the store lock, then fetches nodes in short slices.
    pub fn node_ids(&self) -> Result<Vec<u64>> {
        Ok(self
            .backend
            .keys("nodes")?
            .into_iter()
            .filter(|k| k.len() == 8)
            .map(|k| u64::from_be_bytes(k.as_slice().try_into().unwrap()))
            .collect())
    }
}

/// census accumulator: one node at a time, order-independent, so a scan can be
/// cut into slices with the store lock released between them. Counts are
/// identical to the earlier two-pass `Store::census()`; the two-pass shape
/// only existed to know which parents exist before judging orphans, and that
/// judgement is now made in `finish()` from the same two sets.
pub struct CensusAcc {
    c: Census,
    ids: std::collections::HashSet<u64>,
    parents: std::collections::HashSet<u64>,
    chunk_parents: Vec<u64>,
}

impl CensusAcc {
    pub fn new() -> Self {
        CensusAcc {
            c: Census::default(),
            ids: std::collections::HashSet::new(),
            parents: std::collections::HashSet::new(),
            chunk_parents: Vec::new(),
        }
    }

    pub fn add(&mut self, n: &Node) {
        use crate::node::Reach;
        let c = &mut self.c;
        if n.is_live() {
            self.ids.insert(n.id);
            if let Some(p) = n.parent {
                c.chunks += 1;
                self.chunk_parents.push(p);
                self.parents.insert(p);
            }
        }
        c.total += 1;
        if crate::ship::is_local_id(n.id) {
            c.origin_local += 1;
        }
        *c.by_class
            .entry(format!("{:?}", n.class).to_lowercase())
            .or_insert(0) += 1;
        if n.is_live() {
            c.live += 1;
            match n.reach {
                Reach::Ambient => c.ambient += 1,
                Reach::OnDemand => c.on_demand += 1,
                Reach::Diagnostic => c.diagnostic += 1,
                Reach::Withheld => c.withheld += 1,
            }
            if let Some(r) = &n.representation {
                c.with_representation += 1;
                *c.representation_by_era
                    .entry(r.era().to_string())
                    .or_default() += 1;
                *c.representation_by_dimension.entry(r.dim()).or_default() += 1;
            }
            if n.title.trim().is_empty() {
                c.titleless += 1;
            }
            if n.reach == Reach::Withheld && n.class != Class::Secret {
                c.unreachable_at_any_rank += 1;
            }
            *c.by_mem_type
                .entry(n.mem_type.as_str().to_string())
                .or_insert(0) += 1;
            if n.mem_type.is_fast() {
                c.fast_store += 1;
                if n.reach == Reach::Ambient {
                    c.ambient_fast += 1;
                }
            } else if n.mem_type.is_slow() {
                c.slow_store += 1;
                if n.reach == Reach::Ambient {
                    c.ambient_slow += 1;
                }
            } else {
                c.unclassified_store += 1;
            }
            if n.memory.is_some() {
                c.with_memory_state += 1;
            }
            if n.reach_reason == crate::node::ReachReason::LowSignal {
                c.demoted_low_signal += 1;
            }
            if n.consolidated_into.is_some() {
                c.consolidated += 1;
            }
            if n.is_reversibly_demoted() {
                c.reversibly_demoted += 1;
            }
        }
        // THE IRREVERSIBILITY ASSERTION stays outside the is_live() guard
        // (see the earlier comment): a row forgetting pushed out of `live`
        // is exactly the row this must catch.
        if (n.reach_reason == crate::node::ReachReason::LowSignal
            || n.reach_reason == crate::node::ReachReason::ConsolidatedInto)
            && (n.valid_to.is_some() || !matches!(n.state, crate::node::State::Live))
        {
            c.demoted_and_invalidated += 1;
        }
    }

    pub fn finish(mut self) -> Census {
        self.c.parents_chunked = self.parents.len() as u64;
        self.c.orphan_chunks = self
            .chunk_parents
            .iter()
            .filter(|p| !self.ids.contains(p))
            .count() as u64;
        self.c
    }
}

impl Default for CensusAcc {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod native_tests {
    use super::Store;
    use crate::node::{Class, Node};

    fn scratch(name: &str) -> std::path::PathBuf {
        // honour TMPDIR (boxes without /var/lib/augmem are read-only there — same
        // fix pattern as the augmemdb test scratch)
        let root = std::env::var("TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let d = root.join("native-engine").join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn full_engine_runs_on_native_pages() {
        let dir = scratch("full-stack");
        let mut st = Store::open_native(&dir).unwrap();
        let now: i64 = 1_800_000_000;

        // nodes
        for i in 1..=5u64 {
            let n = Node::new(
                i,
                format!("note {i}"),
                format!("body of note {i} with distinct tokens"),
                "project/native/notes",
                Class::Memory,
                "agent:agent-d",
                now,
            );
            st.put_node(&n).unwrap();
        }
        st.commit().unwrap();

        // lineage on native pages
        let cid = crate::lineage::commit(
            &mut st,
            3,
            "main",
            "first native commit",
            "agent:agent-d",
            now,
        )
        .unwrap();
        assert!(cid > 0);

        // raw tables through the seam
        st.put_raw("meta", b"native-proof", b"augmem.db pages")
            .unwrap();
        st.commit().unwrap();

        // reopen: durability through a fresh process-equivalent open
        drop(st);
        let st2 = Store::open_native(&dir).unwrap();
        assert_eq!(
            st2.get_raw("meta", b"native-proof").unwrap().as_deref(),
            Some(&b"augmem.db pages"[..]),
            "meta row survives reopen on native floor"
        );
        let n3 = st2.get_node(3).unwrap().unwrap();
        assert_eq!(n3.title, "note 3");
        let branch = crate::lineage::get_branch(&st2, "main").unwrap().unwrap();
        assert_eq!(branch.head, Some(cid), "lineage head survives reopen");
    }

    #[cfg(feature = "legacy-migration")]
    #[test]
    fn native_and_lmdb_agree_on_the_seam() {
        // same writes through both floors, same reads back
        let nd = scratch("agree-native");
        let ld = scratch("agree-lmdb");
        let mut a = Store::open_native(&nd).unwrap();
        let mut b = Store::open_legacy_for_migration(&ld, 1).unwrap();
        let now: i64 = 1_800_000_000;
        let n = Node::new(
            1,
            "same",
            "same body",
            "agree/test",
            Class::Memory,
            "agent:t",
            now,
        );
        a.put_node(&n).unwrap();
        b.put_node(&n).unwrap();
        a.put_raw("meta", b"k", b"v").unwrap();
        b.put_raw("meta", b"k", b"v").unwrap();
        a.commit().unwrap();
        b.commit().unwrap();
        let (na, nb) = (
            a.get_node(1).unwrap().unwrap(),
            b.get_node(1).unwrap().unwrap(),
        );
        assert_eq!(
            (
                na.id,
                na.title.clone(),
                na.content.clone(),
                na.namespace.clone()
            ),
            (
                nb.id,
                nb.title.clone(),
                nb.content.clone(),
                nb.namespace.clone()
            )
        );
        assert_eq!(
            a.get_raw("meta", b"k").unwrap(),
            b.get_raw("meta", b"k").unwrap()
        );
    }
}

#[cfg(test)]
mod readonly_snapshot_tests {
    use super::*;
    #[test]
    fn committed_view_stays_fixed_and_never_rewrites_file() {
        let path = std::env::temp_dir().join(format!("native-read-view-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let mut live = Store::open_native(&path).unwrap();
        let n = Node::new(
            1,
            "First",
            "Original evidence",
            "project/snapshot/test",
            Class::Memory,
            "test",
            10,
        );
        live.put_node(&n).unwrap();
        live.commit().unwrap();
        let file = path.join("store.mdbx");
        let before = std::fs::read(&file).unwrap();
        let snapshot = Store::open_native_readonly_file(&file).unwrap();
        let stamp = snapshot.change_stamp().unwrap();
        assert_eq!(before, std::fs::read(&file).unwrap());
        let n = Node::new(
            2,
            "Second",
            "New evidence after snapshot",
            "project/snapshot/test",
            Class::Memory,
            "test",
            20,
        );
        live.put_node(&n).unwrap();
        live.commit().unwrap();
        assert!(live.change_stamp().unwrap() > stamp);
        assert_eq!(snapshot.change_stamp().unwrap(), stamp);
        assert!(snapshot.get_node(1).unwrap().is_some());
        assert!(snapshot.get_node(2).unwrap().is_none());
        let newer = Store::open_native_readonly_file(&file).unwrap();
        assert!(newer.get_node(2).unwrap().is_some());
        drop(newer);
        drop(snapshot);
        drop(live);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[cfg(test)]
include!("store_durability_tests.rs");

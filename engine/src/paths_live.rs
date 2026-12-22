//! engine-r16 W3-P1 IN-ENGINE REFRESH: the paths tree kept current while the
//! engine runs.
//!
//! Before r16 the tree was a CLI pass (`augmem paths-backfill`, engine
//! stopped) and the wire served the persisted rows: seconds after start the
//! engine's own writes moved the change stamp and every directory was served
//! `stale`, and the first paths request loaded ~650k leaf rows UNDER THE STORE
//! LOCK (12.7 s measured on the w1-p1 scratch store, engine-flags).
//!
//! Now, with `SUBSTRATE_PATHS=1`, the serving engine installs a `WriteHook` on
//! its store (`install`):
//!
//! * WRITE PATH. Every staged node write (`put_node*`, delete, discard,
//!   commit) is observed while the writer holds the store. The hook keeps the
//!   leaf's persisted `paths_leaf` row exact (sticky uri, current src_rev; one
//!   point read + at most one put in the same staged commit) and queues a
//!   small op. Ops are applied to the in-memory tree by a background applier
//!   (every 200 ms) and by every paths read before it answers, so a read never
//!   sees a write it does not include: staleness after a write is 0 by
//!   construction. An applied op touches the leaf, its directory and that
//!   directory's ancestors only.
//! * WARM. At start a background thread lists node ids once, then reads raw
//!   rows in time-budgeted slices (`SUBSTRATE_PATHS_WARM_BUDGET_MS`, default 2)
//!   with the store lock released between slices and every decode done outside
//!   the lock, builds the tree off-lock and swaps it in. Writes during the warm
//!   are queued by the hook and applied on top. Until the swap, `/paths/status`
//!   answers at once (warming + progress) and the other paths routes answer
//!   503 at once; nothing waits on a 650k-row load.
//! * TEXT. Directory L0/L1 are rendered at read time from the current tree and
//!   the few nodes they print (tiers::dir_l0_text / dir_l1_text, the same text
//!   functions the rebuild uses), so served text is always built from exactly
//!   the current sources and a directory is never stale.
//! * DETERMINISM. `materialize` produces the rows a full `paths::rebuild`
//!   (Refresh) would persist; the tests prove incremental == rebuild after
//!   random writes (byte-identical tree hash and dir rows).
//!
//! Flag off: no hook, no thread, no table write; every path is the r15 code.

use crate::node::{Node, Reach};
use crate::paths::{self, DirRow, LeafRow, Status, LEAF_TABLE, LOCAL_SCOPE, SCHEME};
use crate::store::{Store, WriteHook};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};

/// What the write hook knows about a leaf after a write.
#[derive(Debug, Clone)]
pub struct LeafCore {
    pub id: u64,
    pub uri: String,
    pub rev: [u8; 32],
    pub live: bool,
    pub importance: f32,
}

#[derive(Debug, Clone)]
enum Op {
    Upsert(LeafCore),
    Remove(u64),
}

struct Leaf {
    uri: Box<str>,
    rev: [u8; 32],
    live: bool,
    importance: f32,
}

#[derive(Default)]
struct Dir {
    parent: Option<String>,
    /// child dir uris, sorted (the rebuild's order)
    subdirs: Vec<String>,
    /// direct leaf ids, sorted by (uri, id) (the rebuild's order)
    direct: Vec<u64>,
    subtree_leaves: u64,
    subtree_live: u64,
    src_rev: String,
    /// highest id among the direct live leaves (the L0 "newest")
    newest_live: Option<u64>,
}

#[derive(Default)]
struct Tree {
    leaves: HashMap<u64, Leaf>,
    dirs: BTreeMap<String, Dir>,
}

fn leaf_dir(uri: &str) -> String {
    paths::parent_dir(uri).unwrap_or_else(|| format!("{SCHEME}{LOCAL_SCOPE}/"))
}

impl Tree {
    fn ensure_chain(&mut self, d: &str) {
        let mut created = Vec::new();
        let mut cur = Some(d.to_string());
        while let Some(c) = cur {
            if self.dirs.contains_key(&c) {
                break;
            }
            let p = paths::parent_dir(&c);
            self.dirs.insert(
                c.clone(),
                Dir {
                    parent: p.clone(),
                    ..Default::default()
                },
            );
            created.push(c);
            cur = p;
        }
        for c in created {
            if let Some(p) = self.dirs[&c].parent.clone() {
                if let Some(pd) = self.dirs.get_mut(&p) {
                    if let Err(pos) = pd.subdirs.binary_search(&c) {
                        pd.subdirs.insert(pos, c);
                    }
                }
            }
        }
    }

    fn direct_pos(&self, d: &Dir, uri: &str, id: u64) -> Result<usize, usize> {
        d.direct.binary_search_by(|x| {
            let xu: &str = self.leaves.get(x).map(|l| &*l.uri).unwrap_or("");
            xu.cmp(uri).then(x.cmp(&id))
        })
    }

    fn insert_direct(&mut self, dir: &str, id: u64) {
        let uri = self.leaves[&id].uri.to_string();
        let pos = match self.dirs.get(dir) {
            Some(d) => self.direct_pos(d, &uri, id),
            None => return,
        };
        if let Err(p) = pos {
            self.dirs.get_mut(dir).unwrap().direct.insert(p, id);
        }
    }

    /// Call while the leaf (with its old uri) is still in `leaves`.
    fn remove_direct(&mut self, dir: &str, id: u64) {
        let uri = match self.leaves.get(&id) {
            Some(l) => l.uri.to_string(),
            None => return,
        };
        let pos = match self.dirs.get(dir) {
            Some(d) => self.direct_pos(d, &uri, id),
            None => return,
        };
        match pos {
            Ok(p) => {
                self.dirs.get_mut(dir).unwrap().direct.remove(p);
            }
            Err(_) => {
                // defensive: linear removal if the order was ever violated
                if let Some(d) = self.dirs.get_mut(dir) {
                    d.direct.retain(|x| *x != id);
                }
            }
        }
    }

    fn apply(&mut self, ops: Vec<Op>) {
        let mut dirty: BTreeSet<String> = BTreeSet::new();
        for op in ops {
            match op {
                Op::Upsert(c) => {
                    let new_dir = leaf_dir(&c.uri);
                    if let Some(old) = self.leaves.get(&c.id) {
                        if *old.uri != *c.uri {
                            let od = leaf_dir(&old.uri);
                            self.remove_direct(&od, c.id);
                            self.leaves.remove(&c.id);
                            dirty.insert(od);
                        }
                    }
                    if let Some(l) = self.leaves.get_mut(&c.id) {
                        l.rev = c.rev;
                        l.live = c.live;
                        l.importance = c.importance;
                    } else {
                        self.ensure_chain(&new_dir);
                        self.leaves.insert(
                            c.id,
                            Leaf {
                                uri: c.uri.into_boxed_str(),
                                rev: c.rev,
                                live: c.live,
                                importance: c.importance,
                            },
                        );
                        self.insert_direct(&new_dir, c.id);
                    }
                    dirty.insert(new_dir);
                }
                Op::Remove(id) => {
                    if let Some(old) = self.leaves.get(&id) {
                        let od = leaf_dir(&old.uri);
                        self.remove_direct(&od, id);
                        self.leaves.remove(&id);
                        dirty.insert(od);
                    }
                }
            }
        }
        self.recompute(dirty);
    }

    /// Recompute the given dirs and all their ancestors, bottom-up. The merkle
    /// is byte-for-byte paths::rebuild's pass 2.
    fn recompute(&mut self, dirty: BTreeSet<String>) {
        let mut all: BTreeSet<String> = BTreeSet::new();
        for d in dirty {
            let mut cur = Some(d);
            while let Some(c) = cur {
                if !all.insert(c.clone()) {
                    break;
                }
                cur = paths::parent_dir(&c);
            }
        }
        let mut order: Vec<String> = all.into_iter().collect();
        order.sort_by(|a, b| paths::depth(b).cmp(&paths::depth(a)).then(a.cmp(b)));
        for d in order {
            let Some(dir) = self.dirs.get(&d) else {
                continue;
            };
            if dir.direct.is_empty() && dir.subdirs.is_empty() {
                // no leaf below: the rebuild would not emit it
                let parent = dir.parent.clone();
                self.dirs.remove(&d);
                if let Some(p) = parent {
                    if let Some(pd) = self.dirs.get_mut(&p) {
                        if let Ok(pos) = pd.subdirs.binary_search(&d) {
                            pd.subdirs.remove(pos);
                        }
                    }
                }
                continue;
            }
            let mut h = blake3::Hasher::new();
            h.update(b"mx-dir-v1\0");
            h.update(d.as_bytes());
            let mut live = 0u64;
            let mut newest: Option<u64> = None;
            for id in &dir.direct {
                let l = &self.leaves[id];
                h.update(b"\0L");
                h.update(l.uri.as_bytes());
                h.update(&l.rev);
                if l.live {
                    live += 1;
                    newest = Some(newest.map_or(*id, |n| n.max(*id)));
                }
            }
            let mut st_leaves = dir.direct.len() as u64;
            let mut st_live = live;
            for s in &dir.subdirs {
                let sr = &self.dirs[s];
                h.update(b"\0D");
                h.update(s.as_bytes());
                h.update(sr.src_rev.as_bytes());
                st_leaves += sr.subtree_leaves;
                st_live += sr.subtree_live;
            }
            let src_rev = h.finalize().to_hex().to_string();
            let dm = self.dirs.get_mut(&d).unwrap();
            dm.src_rev = src_rev;
            dm.subtree_leaves = st_leaves;
            dm.subtree_live = st_live;
            dm.newest_live = newest;
        }
    }

    fn bulk(cores: Vec<LeafCore>) -> Tree {
        let mut t = Tree::default();
        let mut by_dir: HashMap<String, Vec<u64>> = HashMap::new();
        for c in cores {
            let d = leaf_dir(&c.uri);
            if t.leaves.contains_key(&c.id) {
                continue;
            }
            by_dir.entry(d).or_default().push(c.id);
            t.leaves.insert(
                c.id,
                Leaf {
                    uri: c.uri.into_boxed_str(),
                    rev: c.rev,
                    live: c.live,
                    importance: c.importance,
                },
            );
        }
        let mut keys: Vec<String> = by_dir.keys().cloned().collect();
        keys.sort();
        for d in &keys {
            t.ensure_chain(d);
        }
        for (d, mut ids) in by_dir {
            ids.sort_by(|a, b| t.leaves[a].uri.cmp(&t.leaves[b].uri).then(a.cmp(b)));
            t.dirs.get_mut(&d).unwrap().direct = ids;
        }
        let all: BTreeSet<String> = t.dirs.keys().cloned().collect();
        t.recompute(all);
        t
    }

    fn tree_rev(&self) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"mx-roots-v1\0");
        for (u, d) in &self.dirs {
            if d.parent.is_none() {
                h.update(u.as_bytes());
                h.update(b"\0");
                h.update(d.src_rev.as_bytes());
                h.update(b"\0");
            }
        }
        h.finalize().to_hex().to_string()
    }

    fn sorted_subs<'a>(&'a self, d: &'a Dir) -> Vec<(&'a str, &'a Dir)> {
        let mut v: Vec<(&str, &Dir)> = d
            .subdirs
            .iter()
            .filter_map(|s| self.dirs.get(s).map(|x| (s.as_str(), x)))
            .collect();
        v.sort_by(|a, b| b.1.subtree_live.cmp(&a.1.subtree_live).then(a.0.cmp(b.0)));
        v
    }

    /// Directory L0, rendered from the current tree (+1 node read).
    fn dir_l0(&self, store: &Store, uri: &str) -> String {
        let Some(d) = self.dirs.get(uri) else {
            return String::new();
        };
        let subs = self.sorted_subs(d);
        let top3: Vec<String> = subs
            .iter()
            .take(3)
            .map(|(u, _)| paths::dir_name(u))
            .collect();
        let newest = d
            .newest_live
            .and_then(|id| store.get_node(id).ok().flatten())
            .map(|n| leaf_title(&n));
        crate::tiers::dir_l0_text(
            uri,
            d.subtree_live,
            d.subtree_leaves,
            d.subdirs.len(),
            &top3,
            newest.as_deref(),
        )
    }

    /// Directory L1, rendered from the current tree (+ at most
    /// L1_ITEMS + L1_SUBDIRS node reads).
    fn dir_l1(&self, store: &Store, uri: &str) -> String {
        let Some(d) = self.dirs.get(uri) else {
            return String::new();
        };
        let subs = self.sorted_subs(d);
        let sub_l0: Vec<(String, u64, String)> = subs
            .iter()
            .take(crate::tiers::L1_SUBDIRS)
            .map(|(u, x)| (u.to_string(), x.subtree_live, self.dir_l0(store, u)))
            .collect();
        let mut live: Vec<(f32, u64)> = d
            .direct
            .iter()
            .filter_map(|id| {
                self.leaves
                    .get(id)
                    .filter(|l| l.live)
                    .map(|l| (l.importance, *id))
            })
            .collect();
        crate::tiers::sort_items(&mut live, |x| *x);
        let items: Vec<(String, String, String)> = live
            .iter()
            .take(crate::tiers::L1_ITEMS)
            .map(|(_, id)| {
                let uri = self.leaves[id].uri.to_string();
                match store.get_node(*id).ok().flatten() {
                    Some(n) => (leaf_title(&n), uri, crate::tiers::leaf_l0(&n)),
                    None => (String::new(), uri, String::new()),
                }
            })
            .collect();
        let subs_top: Vec<(&str, u64, &str)> = sub_l0
            .iter()
            .map(|(u, l, t)| (u.as_str(), *l, t.as_str()))
            .collect();
        let items_top: Vec<(&str, &str, &str)> = items
            .iter()
            .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
            .collect();
        crate::tiers::dir_l1_text(
            uri,
            d.subtree_live,
            d.subtree_leaves,
            d.direct.len(),
            d.subdirs.len(),
            &subs_top,
            &items_top,
            live.len(),
        )
    }

    fn dir_row(&self, store: &Store, uri: &str) -> Option<DirRow> {
        let d = self.dirs.get(uri)?;
        Some(DirRow {
            uri: uri.to_string(),
            parent: d.parent.clone(),
            subdirs: d.subdirs.clone(),
            leaves: d.direct.len() as u64,
            subtree_leaves: d.subtree_leaves,
            subtree_live: d.subtree_live,
            src_rev: d.src_rev.clone(),
            built_rev: Some(d.src_rev.clone()),
            status: Status::Fresh,
            l0: self.dir_l0(store, uri),
            l1: self.dir_l1(store, uri),
        })
    }
}

/// The rebuild's LeafInfo.title for a live leaf.
fn leaf_title(n: &Node) -> String {
    crate::tiers::clip(&crate::tiers::one_line(&n.title), 120)
}

/// The leaf a node is, given its persisted `paths_leaf` row (sticky uri) --
/// exactly the rebuild's pass-1 rule. `None` for a chunk.
pub fn leaf_core(n: &Node, persisted: Option<&[u8]>) -> Option<LeafCore> {
    if n.parent.is_some() {
        return None;
    }
    let sticky = persisted
        .and_then(|v| serde_json::from_slice::<LeafRow>(v).ok())
        .filter(|r| paths::leaf_id(&r.uri) == Some(n.id))
        .map(|r| r.uri);
    Some(LeafCore {
        id: n.id,
        uri: sticky.unwrap_or_else(|| paths::mint_uri(n)),
        rev: n.leaf_src_rev(),
        live: paths::summarisable(n),
        importance: n.importance,
    })
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WarmStats {
    pub runs: u64,
    pub done: bool,
    pub ids_total: u64,
    pub scanned: u64,
    pub leaves: u64,
    pub chunks: u64,
    pub damaged: u64,
    pub batches: u64,
    /// "range" (ids 0..next_id probed directly: no id listing under the
    /// lock) or "list" (sparse id space: one `node_ids()` under the lock).
    pub id_mode: String,
    pub rows_at_start: u64,
    /// the one O(1)/O(n) planning hold before the slices
    pub list_ids_lock_ms: f64,
    pub max_lock_hold_ms: f64,
    pub slices_over_5ms: u64,
    pub total_lock_ms: f64,
    pub build_ms: f64,
    pub elapsed_ms: f64,
    pub applied_after_swap: u64,
    pub error: Option<String>,
}

#[derive(Default)]
struct PendingQ {
    ops: Vec<Op>,
    /// node ids staged since the last commit (re-read on discard)
    staged: BTreeSet<u64>,
    resync: bool,
}

pub struct Live {
    tree: RwLock<Tree>,
    ready: AtomicBool,
    warming: AtomicBool,
    pending: Mutex<PendingQ>,
    noted: AtomicU64,
    applied: AtomicU64,
    warm: Mutex<WarmStats>,
    table_ok: AtomicBool,
    backfill: Mutex<Option<paths::Meta>>,
}

impl Default for Live {
    fn default() -> Self {
        Live {
            tree: RwLock::new(Tree::default()),
            ready: AtomicBool::new(false),
            warming: AtomicBool::new(false),
            pending: Mutex::new(PendingQ::default()),
            noted: AtomicU64::new(0),
            applied: AtomicU64::new(0),
            warm: Mutex::new(WarmStats::default()),
            table_ok: AtomicBool::new(false),
            backfill: Mutex::new(None),
        }
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

impl Live {
    fn push(&self, op: Op) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ops
            .push(op);
        self.noted.fetch_add(1, Ordering::AcqRel);
    }

    /// The hook body for one node row: keep `paths_leaf` exact, queue the op.
    fn note(&self, store: &mut Store, n: &Node) {
        let key = n.id.to_be_bytes();
        let persisted = store.get_raw(LEAF_TABLE, &key).ok().flatten();
        match leaf_core(n, persisted.as_deref()) {
            None => self.push(Op::Remove(n.id)),
            Some(c) => {
                let row = LeafRow {
                    uri: c.uri.clone(),
                    src_rev: paths::hex(&c.rev),
                };
                if let Ok(bytes) = serde_json::to_vec(&row) {
                    if persisted.as_deref() != Some(bytes.as_slice()) {
                        if !self.table_ok.load(Ordering::Acquire)
                            && store.ensure_table(LEAF_TABLE).is_ok()
                        {
                            self.table_ok.store(true, Ordering::Release);
                        }
                        let _ = store.put_raw(LEAF_TABLE, &key, &bytes);
                    }
                }
                self.push(Op::Upsert(c));
            }
        }
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Drain the queue into the tree. Lock order: tree -> pending (the hook
    /// takes pending only), so ops are applied in write order.
    pub fn apply_pending(&self) -> usize {
        if !self.is_ready() {
            return 0;
        }
        let mut t = self.tree.write().unwrap_or_else(|e| e.into_inner());
        let ops = std::mem::take(&mut self.pending.lock().unwrap_or_else(|e| e.into_inner()).ops);
        let n = ops.len();
        if n > 0 {
            t.apply(ops);
            self.applied.fetch_add(n as u64, Ordering::AcqRel);
        }
        n
    }

    pub fn pending_len(&self) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ops
            .len()
    }

    fn resync_wanted(&self) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resync
    }

    pub fn warm_stats(&self) -> WarmStats {
        self.warm.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The warm. Lists ids once, reads raw rows in time-budgeted slices with
    /// the store lock released between them, decodes and builds OFF the lock,
    /// swaps the tree in, then applies whatever the hook queued meanwhile.
    pub fn warm(&self, store: &Mutex<Store>) -> Result<(), String> {
        let t0 = std::time::Instant::now();
        let budget = std::time::Duration::from_micros(
            env_u64("SUBSTRATE_PATHS_WARM_BUDGET_US", 2000).max(100),
        );
        let max_batch = env_u64("SUBSTRATE_PATHS_WARM_MAX_BATCH", 512).max(1) as usize;
        let yield_ms = env_u64("SUBSTRATE_PATHS_WARM_YIELD_MS", 1);
        self.warming.store(true, Ordering::Release);
        {
            let mut w = self.warm.lock().unwrap_or_else(|e| e.into_inner());
            let runs = w.runs + 1;
            *w = WarmStats {
                runs,
                ..Default::default()
            };
        }
        // Anything foreign before this point is covered by the scan below.
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resync = false;
        // PLAN: O(1) under the lock. A dense id space (every store this engine
        // serves) is probed id by id in 0..next_id, so no 650k-key listing is
        // ever materialised under the lock; a sparse one falls back to one
        // directory listing (measured and reported).
        let (hi, rows_at_start, list, meta) = {
            let s = store
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            let h0 = std::time::Instant::now();
            let hi = s.next_id();
            let rows = s.node_row_count();
            let sparse = hi > rows.saturating_mul(4).saturating_add(1_000_000);
            let list = if sparse {
                Some(s.node_ids().map_err(|e| e.to_string())?)
            } else {
                None
            };
            let meta = paths::load_meta(&s);
            let ms = h0.elapsed().as_secs_f64() * 1000.0;
            drop(s);
            let mut w = self.warm.lock().unwrap_or_else(|e| e.into_inner());
            w.list_ids_lock_ms = ms;
            w.id_mode = if list.is_some() { "list" } else { "range" }.to_string();
            w.rows_at_start = rows;
            w.ids_total = list.as_ref().map_or(hi, |v| v.len() as u64);
            (hi, rows, list, meta)
        };
        *self.backfill.lock().unwrap_or_else(|e| e.into_inner()) = meta;
        let total = list.as_ref().map_or(hi as usize, |v| v.len());
        let mut cores: Vec<LeafCore> = Vec::with_capacity(rows_at_start as usize);
        let (mut max_hold, mut total_hold, mut batches, mut slow) = (0f64, 0f64, 0u64, 0u64);
        let (mut chunks, mut damaged, mut found) = (0u64, 0u64, 0u64);
        let mut i = 0usize;
        while i < total {
            let mut raws: Vec<(Option<Vec<u8>>, Option<Vec<u8>>)> = Vec::with_capacity(max_batch);
            {
                let s = store
                    .lock()
                    .map_err(|_| "store lock poisoned".to_string())?;
                let h0 = std::time::Instant::now();
                let mut probed = 0usize;
                while i < total && raws.len() < max_batch && probed < max_batch * 8 {
                    let id = match &list {
                        Some(v) => v[i],
                        None => i as u64,
                    };
                    let k = id.to_be_bytes();
                    let node = s.get_raw("nodes", &k).ok().flatten();
                    i += 1;
                    probed += 1;
                    if node.is_none() && list.is_none() {
                        // range mode: an absent id (or an unreadable record,
                        // which the native floor also returns as absent)
                    } else {
                        let row = if node.is_some() {
                            s.get_raw(LEAF_TABLE, &k).ok().flatten()
                        } else {
                            None
                        };
                        raws.push((node, row));
                    }
                    if probed.is_multiple_of(8) && h0.elapsed() >= budget {
                        break;
                    }
                }
                let h = h0.elapsed().as_secs_f64() * 1000.0;
                max_hold = max_hold.max(h);
                total_hold += h;
                batches += 1;
                if h > 5.0 {
                    slow += 1;
                }
            }
            for (node, row) in raws {
                let Some(v) = node else {
                    damaged += 1;
                    continue;
                };
                found += 1;
                match serde_json::from_slice::<Node>(&v) {
                    Ok(n) => match leaf_core(&n, row.as_deref()) {
                        Some(c) => cores.push(c),
                        None => chunks += 1,
                    },
                    Err(_) => damaged += 1,
                }
            }
            {
                let mut w = self.warm.lock().unwrap_or_else(|e| e.into_inner());
                w.scanned = i as u64;
                w.batches = batches;
                w.max_lock_hold_ms = max_hold;
                w.slices_over_5ms = slow;
            }
            if yield_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(yield_ms));
            }
        }
        if list.is_none() {
            // range mode: rows the directory counts but no read returned
            damaged += rows_at_start.saturating_sub(found);
        }
        let b0 = std::time::Instant::now();
        let leaves = cores.len() as u64;
        let fresh = Tree::bulk(cores);
        let build_ms = b0.elapsed().as_secs_f64() * 1000.0;
        let applied_after = {
            let mut t = self.tree.write().unwrap_or_else(|e| e.into_inner());
            *t = fresh;
            let ops =
                std::mem::take(&mut self.pending.lock().unwrap_or_else(|e| e.into_inner()).ops);
            let n = ops.len();
            t.apply(ops);
            self.applied.fetch_add(n as u64, Ordering::AcqRel);
            self.ready.store(true, Ordering::Release);
            n as u64
        };
        self.warming.store(false, Ordering::Release);
        let mut w = self.warm.lock().unwrap_or_else(|e| e.into_inner());
        w.done = true;
        w.leaves = leaves;
        w.chunks = chunks;
        w.damaged = damaged;
        w.total_lock_ms = total_hold;
        w.build_ms = build_ms;
        w.elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        w.applied_after_swap = applied_after;
        eprintln!(
            "augmem: paths warm OK in {:.1}s ({} {} ids, {} leaves, {} dirs-build {:.0} ms, {} slices, max lock hold {:.2} ms, {} slices > 5 ms, plan hold {:.1} ms)",
            w.elapsed_ms / 1000.0,
            w.ids_total,
            w.id_mode,
            leaves,
            self.tree.read().unwrap_or_else(|e| e.into_inner()).dirs.len(),
            build_ms,
            batches,
            max_hold,
            slow,
            w.list_ids_lock_ms
        );
        Ok(())
    }

    /// The rows a full `paths::rebuild` (Refresh) would persist right now:
    /// (leaf rows, dir rows, tree hash). Applies pending first. The leaf table
    /// is the persisted table overlaid with the tree (a vanished node keeps its
    /// row, as in the rebuild). For tests and audits; renders every dir.
    pub fn materialize(
        &self,
        store: &Store,
    ) -> (BTreeMap<u64, Vec<u8>>, BTreeMap<String, Vec<u8>>, String) {
        self.apply_pending();
        let t = self.tree.read().unwrap_or_else(|e| e.into_inner());
        let mut leaf_bytes: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let _ = store.for_each_raw(LEAF_TABLE, &mut |k, v| {
            if k.len() == 8 {
                if let Ok(r) = serde_json::from_slice::<LeafRow>(v) {
                    leaf_bytes.insert(
                        u64::from_be_bytes(k.try_into().unwrap()),
                        serde_json::to_vec(&r).unwrap(),
                    );
                }
            }
            true
        });
        for (id, l) in &t.leaves {
            let row = LeafRow {
                uri: l.uri.to_string(),
                src_rev: paths::hex(&l.rev),
            };
            leaf_bytes.insert(*id, serde_json::to_vec(&row).unwrap());
        }
        let mut dir_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for u in t.dirs.keys() {
            let row = t.dir_row(store, u).unwrap();
            dir_bytes.insert(u.clone(), serde_json::to_vec(&row).unwrap());
        }
        let h = paths::tree_hash(&leaf_bytes, &dir_bytes);
        (leaf_bytes, dir_bytes, h)
    }

    pub fn tree_rev(&self) -> String {
        self.tree
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .tree_rev()
    }

    pub fn counts(&self) -> (usize, usize) {
        let t = self.tree.read().unwrap_or_else(|e| e.into_inner());
        (t.leaves.len(), t.dirs.len())
    }
}

impl WriteHook for Live {
    fn node_put(&self, store: &mut Store, node: &Node) {
        self.note(store, node);
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .staged
            .insert(node.id);
    }
    fn node_deleted(&self, _store: &mut Store, id: u64) {
        self.push(Op::Remove(id));
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .staged
            .insert(id);
    }
    fn committed(&self) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .staged
            .clear();
    }
    fn discarded(&self, store: &mut Store) {
        let ids = std::mem::take(
            &mut self
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .staged,
        );
        for id in ids {
            match store.get_node(id) {
                Ok(Some(n)) => self.note(store, &n),
                Ok(None) => self.push(Op::Remove(id)),
                Err(_) => {
                    self.pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .resync = true;
                }
            }
        }
    }
    fn foreign_commits(&self) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resync = true;
    }
}

// ---------------------------------------------------------------------------
// Registry: which store (by the address of its Mutex) has a live tree.
// ---------------------------------------------------------------------------

type Reg = Mutex<Vec<(usize, Weak<Live>)>>;
static REG: OnceLock<Reg> = OnceLock::new();

fn key(store: &Mutex<Store>) -> usize {
    store as *const Mutex<Store> as usize
}

pub fn lookup(store: &Mutex<Store>) -> Option<Arc<Live>> {
    let k = key(store);
    let reg = REG.get_or_init(|| Mutex::new(Vec::new()));
    let mut g = reg.lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|(_, w)| w.strong_count() > 0);
    g.iter()
        .find(|(kk, _)| *kk == k)
        .and_then(|(_, w)| w.upgrade())
}

/// Attach a live tree to `store` (hook + registry) WITHOUT starting threads.
/// Tests call `warm` themselves; the engine calls `install`.
pub fn attach(store: &Mutex<Store>) -> Arc<Live> {
    let live = Arc::new(Live::default());
    store
        .lock()
        .unwrap()
        .set_write_hook(Some(live.clone() as Arc<dyn WriteHook>));
    let reg = REG.get_or_init(|| Mutex::new(Vec::new()));
    let mut g = reg.lock().unwrap_or_else(|e| e.into_inner());
    let k = key(store);
    g.retain(|(kk, w)| *kk != k && w.strong_count() > 0);
    g.push((k, Arc::downgrade(&live)));
    live
}

/// The serving engine's entry point (`SUBSTRATE_PATHS=1`): attach, then a
/// background warm and a background applier (200 ms; also re-warms after
/// foreign commits were adopted).
pub fn install(store: &Arc<Mutex<Store>>) -> Arc<Live> {
    let live = attach(store);
    let (l2, s2) = (live.clone(), Arc::clone(store));
    std::thread::spawn(move || {
        if let Err(e) = l2.warm(&s2) {
            eprintln!("augmem: paths warm FAILED: {e}");
            l2.warm.lock().unwrap_or_else(|e| e.into_inner()).error = Some(e);
            l2.warming.store(false, Ordering::Release);
        }
        let tick =
            std::time::Duration::from_millis(env_u64("SUBSTRATE_PATHS_APPLY_MS", 200).max(10));
        loop {
            std::thread::sleep(tick);
            if l2.resync_wanted() {
                if let Err(e) = l2.warm(&s2) {
                    eprintln!("augmem: paths re-warm FAILED: {e}");
                    l2.warm.lock().unwrap_or_else(|e| e.into_inner()).error = Some(e);
                    l2.warming.store(false, Ordering::Release);
                }
            } else {
                l2.apply_pending();
            }
        }
    });
    live
}

// ---------------------------------------------------------------------------
// Wire (same routes and response shapes as paths::route; status is live)
// ---------------------------------------------------------------------------

fn qparam(path: &str, k: &str) -> Option<String> {
    paths::qparam_pub(path, k)
}

fn state_str(n: &Node) -> &'static str {
    paths::state_str_pub(n)
}

pub fn status_json(store: &Mutex<Store>, live: &Live) -> serde_json::Value {
    use serde_json::json;
    live.apply_pending();
    let ready = live.is_ready();
    let pending = live.pending_len();
    let resync = live.resync_wanted();
    let (leaves, dirs) = live.counts();
    let stamp = store.try_lock().ok().and_then(|s| s.change_stamp().ok());
    let bf = live
        .backfill
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    json!({
        "mode": "live",
        "ready": ready,
        "warming": live.warming.load(Ordering::Acquire),
        "current": ready && pending == 0 && !resync,
        "pending": pending,
        "resync": resync,
        "stale_dirs": if ready { json!(0) } else { serde_json::Value::Null },
        "noted_ops": live.noted.load(Ordering::Acquire),
        "applied_ops": live.applied.load(Ordering::Acquire),
        "leaves": leaves,
        "dirs": dirs,
        "tree_rev": if ready { json!(live.tree_rev()) } else { serde_json::Value::Null },
        "store_stamp": stamp,
        "damaged_skipped": live.warm_stats().damaged,
        "warm": live.warm_stats(),
        "backfill": bf.map(|m| json!({"built_stamp": m.built_stamp, "tree_hash": m.tree_hash, "leaves": m.leaves, "dirs": m.dirs})),
    })
}

pub fn route(store: &Mutex<Store>, live: &Live, path: &str) -> (u16, serde_json::Value) {
    use crate::node::{TIER_ABSTRACT, TIER_DETAIL, TIER_OVERVIEW};
    use serde_json::json;
    let bare = path.split('?').next().unwrap_or(path);
    let who = crate::acl::active();
    if bare == "/paths/status" {
        if !who.as_ref().is_none_or(|r| r.is_operator()) {
            return crate::acl::denied("paths status summarises the whole store; operator only");
        }
        return (200, status_json(store, live));
    }
    if !live.is_ready() {
        let w = live.warm_stats();
        return (
            503,
            json!({"error": "paths warming", "warming": true, "scanned": w.scanned, "ids_total": w.ids_total, "hint": "retry shortly; GET /paths/status shows progress"}),
        );
    }
    let uri_q: Option<String> = match qparam(path, "uri") {
        Some(u) => match crate::acl::resolve_home(&u) {
            Ok(x) => Some(x),
            Err(reply) => return reply,
        },
        None => None,
    };
    let scope_ok = |u: &str| {
        who.as_ref().is_none_or(|r| {
            crate::acl::uri_scope(u).is_some_and(|sc| crate::acl::owns_scope(r, sc))
        })
    };
    let aggregates_ok = who.as_ref().is_none_or(|r| r.owner);
    let s = store.lock().unwrap_or_else(|e| e.into_inner());
    // The store is held, so no write can land between this drain and the
    // answer: what is served includes every write so far.
    live.apply_pending();
    let t = live.tree.read().unwrap_or_else(|e| e.into_inner());
    let leaf_ok = |id: u64| {
        who.as_ref()
            .is_none_or(|r| crate::acl::readable_id(&s, r, id))
    };
    let fresh = Status::Fresh.as_str();
    let tier_word = |t: u8| match t {
        TIER_ABSTRACT => "L0 abstract",
        TIER_OVERVIEW => "L1 overview",
        _ => "L2 detail",
    };
    let resolve = |uri: &str| -> Option<(u64, String, bool)> {
        let id = paths::leaf_id(uri)?;
        if let Some(l) = t.leaves.get(&id) {
            return Some((id, l.uri.to_string(), &*l.uri != uri));
        }
        let n = s.get_node(id).ok().flatten()?;
        if n.parent.is_some() {
            return None;
        }
        let u = paths::mint_uri(&n);
        Some((id, u.clone(), u != uri))
    };
    match bare {
        "/ls" | "/tree" => {
            let uri = uri_q.clone().unwrap_or_default();
            if uri.is_empty() {
                let roots: Vec<_> = t
                    .dirs
                    .iter()
                    .filter(|(u, d)| d.parent.is_none() && scope_ok(u))
                    .map(|(u, d)| json!({"uri": u, "items": if aggregates_ok { json!(d.subtree_leaves) } else { serde_json::Value::Null }, "status": fresh}))
                    .collect();
                return (200, json!({"uri": SCHEME, "scopes": roots}));
            }
            let Some(d) = t.dirs.get(&uri).filter(|_| scope_ok(&uri)) else {
                return (404, json!({"error": "no such directory", "uri": uri}));
            };
            if bare == "/tree" && !aggregates_ok {
                return crate::acl::denied("directory aggregates are space-owner only");
            }
            if bare == "/tree" {
                let maxd: usize = qparam(path, "depth")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(2)
                    .min(8);
                fn walk(t: &Tree, u: &str, left: usize) -> serde_json::Value {
                    let d = &t.dirs[u];
                    let kids: Vec<_> = if left == 0 {
                        Vec::new()
                    } else {
                        d.subdirs
                            .iter()
                            .filter(|s| t.dirs.contains_key(*s))
                            .map(|s| walk(t, s, left - 1))
                            .collect()
                    };
                    let live = d.subtree_live;
                    json!({"uri": u, "name": paths::dir_name(u), "items": d.subtree_leaves, "live": live,
                           "direct": d.direct.len(), "status": "fresh", "src_rev": d.src_rev, "subdirs": kids,
                           "truncated": left == 0 && !d.subdirs.is_empty()})
                }
                return (
                    200,
                    json!({"tree": walk(&t, &uri, maxd), "tree_rev": t.tree_rev(), "mode": "live"}),
                );
            }
            let limit: usize = qparam(path, "limit")
                .and_then(|v| v.parse().ok())
                .unwrap_or(100)
                .min(1000);
            let offset: usize = qparam(path, "offset")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let subs: Vec<_> = d
                .subdirs
                .iter()
                .filter_map(|u| t.dirs.get(u).map(|c| (u, c)))
                .map(|(u, c)| json!({"uri": u, "name": paths::dir_name(u), "items": if aggregates_ok { json!(c.subtree_leaves) } else { serde_json::Value::Null }, "status": fresh}))
                .collect();
            let filtered: Vec<u64>;
            let ids: &Vec<u64> = if who.is_some() {
                filtered = d.direct.iter().copied().filter(|id| leaf_ok(*id)).collect();
                &filtered
            } else {
                &d.direct
            };
            let page: Vec<_> = ids
                .iter()
                .skip(offset)
                .take(limit)
                .map(|id| {
                    let lu = t.leaves.get(id).map(|l| l.uri.to_string()).unwrap_or_default();
                    match s.get_node(*id) {
                        Ok(Some(n)) => {
                            let shown = n.reach != Reach::Withheld;
                            json!({"uri": lu, "id": id, "title": if shown { n.title.clone() } else { String::new() },
                                   "state": state_str(&n), "reach": n.reach})
                        }
                        _ => json!({"uri": lu, "id": id, "state": "unreadable"}),
                    }
                })
                .collect();
            (
                200,
                json!({"uri": uri, "status": fresh, "status_reason": serde_json::Value::Null, "subdirs": subs, "leaves": page,
                       "leaves_total": ids.len(), "offset": offset, "limit": limit}),
            )
        }
        "/find" => {
            if let Some(id) = qparam(path, "id").and_then(|v| {
                (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| v.parse::<u64>().ok())
                    .flatten()
            }) {
                if !leaf_ok(id) {
                    return (404, json!({"error": "no such node", "id": id}));
                }
                return match t.leaves.get(&id) {
                    Some(l) => (
                        200,
                        json!({"kind": "leaf", "id": id, "uri": &*l.uri, "src_rev": paths::hex(&l.rev)}),
                    ),
                    None => match s.get_node(id) {
                        Ok(Some(n)) if n.parent.is_none() => {
                            let dv = n.derived();
                            (
                                200,
                                json!({"kind": "leaf", "id": id, "uri": dv.uri, "tier": dv.tier, "src_rev": dv.src_rev, "indexed": false}),
                            )
                        }
                        Ok(Some(n)) => {
                            (200, json!({"kind": "chunk", "id": id, "parent": n.parent}))
                        }
                        _ => (404, json!({"error": "no such node", "id": id})),
                    },
                };
            }
            let Some(uri) = uri_q.clone() else {
                return (400, json!({"error": "uri= or id= required"}));
            };
            if paths::is_dir_uri(&uri) {
                return match t.dirs.get(&uri).filter(|_| scope_ok(&uri)) {
                    Some(d) => (
                        200,
                        json!({"kind": "dir", "uri": uri, "items": d.subtree_leaves}),
                    ),
                    None => (404, json!({"error": "no such directory", "uri": uri})),
                };
            }
            match resolve(&uri).filter(|(id, _, _)| leaf_ok(*id)) {
                Some((id, canon, moved)) => (
                    200,
                    json!({"kind": "leaf", "id": id, "uri": canon, "requested": uri, "alias": moved}),
                ),
                None => (404, json!({"error": "no such leaf", "uri": uri})),
            }
        }
        "/read" | "/abstract" | "/overview" => {
            let tier: u8 = match bare {
                "/abstract" => TIER_ABSTRACT,
                "/overview" => TIER_OVERVIEW,
                _ => match qparam(path, "tier").as_deref() {
                    Some("0") | Some("l0") | Some("L0") | Some("abstract") => TIER_ABSTRACT,
                    Some("1") | Some("l1") | Some("L1") | Some("overview") => TIER_OVERVIEW,
                    Some("2") | Some("l2") | Some("L2") | Some("detail") | None => TIER_DETAIL,
                    Some(_) => return (400, json!({"error": "tier must be 0|1|2"})),
                },
            };
            let Some(uri) = uri_q.clone() else {
                return (400, json!({"error": "uri= required"}));
            };
            if paths::is_dir_uri(&uri) {
                let Some(d) = t.dirs.get(&uri).filter(|_| scope_ok(&uri)) else {
                    return (404, json!({"error": "no such directory", "uri": uri}));
                };
                if !aggregates_ok {
                    return crate::acl::denied("directory aggregates are space-owner only");
                }
                if tier == 2 {
                    return (
                        400,
                        json!({"error": "a directory has no L2 detail; use /ls", "uri": uri}),
                    );
                }
                let text = if tier == 0 {
                    t.dir_l0(&s, &uri)
                } else {
                    t.dir_l1(&s, &uri)
                };
                return (
                    200,
                    json!({"kind": "dir", "uri": uri, "tier": tier, "tier_name": tier_word(tier), "text": text,
                           "status": fresh, "status_reason": serde_json::Value::Null, "src_rev": d.src_rev, "built_rev": d.src_rev}),
                );
            }
            let Some((id, canon, _)) = resolve(&uri).filter(|(id, _, _)| leaf_ok(*id)) else {
                return (404, json!({"error": "no such leaf", "uri": uri}));
            };
            match s.get_node(id) {
                Ok(Some(n)) => {
                    if n.reach == Reach::Withheld {
                        return (
                            403,
                            json!({"error": "withheld", "uri": canon, "reason": n.reach_reason}),
                        );
                    }
                    let text = match tier {
                        0 => crate::tiers::leaf_l0(&n),
                        1 => crate::tiers::leaf_l1(&n),
                        _ => n.content.clone(),
                    };
                    (
                        200,
                        json!({"kind": "leaf", "uri": canon, "id": id, "tier": tier, "tier_name": tier_word(tier), "title": n.title,
                               "text": text, "status": "fresh", "src_rev": paths::hex(&n.leaf_src_rev()), "state": state_str(&n)}),
                    )
                }
                Ok(None) => (404, json!({"error": "no such node", "id": id})),
                Err(e) => (500, json!({"error": e.to_string()})),
            }
        }
        _ => (404, json!({"error": "no such route"})),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{Class, State};
    use crate::paths::tests::{rand_node, scratch, Rng};
    use crate::paths::{rebuild, Mode, Options};

    fn opts(mode: Mode, dry: bool) -> Options {
        Options {
            mode,
            dry_run: dry,
            verify_nodes_after: false,
        }
    }

    fn open(d: &std::path::Path, nodes: &[Node]) -> Arc<Mutex<Store>> {
        let mut st = Store::open_native(d).unwrap();
        for n in nodes {
            st.put_node(n).unwrap();
        }
        st.commit().unwrap();
        Arc::new(Mutex::new(st))
    }

    /// One random write of the kinds the engine does: new leaf, body/title
    /// edit, importance, supersede, retire, invalidate, withhold, namespace
    /// move, a new chunked document, a delete.
    fn random_write(r: &mut Rng, s: &mut Store, next: &mut u64) {
        let ids = s.node_ids().unwrap();
        let pick = |r: &mut Rng| ids[(r.next() % ids.len() as u64) as usize];
        match r.next() % 11 {
            0 | 1 => {
                let n = rand_node(r, *next);
                *next += 1;
                s.put_node(&n).unwrap();
            }
            2 => {
                let id = pick(r);
                if let Some(mut n) = s.get_node(id).unwrap() {
                    n.content = format!("edited {} {}", id, r.next());
                    s.put_node(&n).unwrap();
                }
            }
            3 => {
                let id = pick(r);
                if let Some(mut n) = s.get_node(id).unwrap() {
                    n.title = format!("retitled {}", r.next() % 1000);
                    s.put_node(&n).unwrap();
                }
            }
            4 => {
                let id = pick(r);
                if let Some(mut n) = s.get_node(id).unwrap() {
                    n.importance = (r.next() % 100) as f32 / 100.0;
                    s.put_node(&n).unwrap();
                }
            }
            5 => {
                let id = pick(r);
                if let Some(mut n) = s.get_node(id).unwrap() {
                    n.state = State::Superseded { by_id: pick(r) };
                    s.put_node(&n).unwrap();
                }
            }
            6 => {
                let id = pick(r);
                if let Some(mut n) = s.get_node(id).unwrap() {
                    n.state = State::Retired {
                        reason: "test".into(),
                    };
                    s.put_node(&n).unwrap();
                }
            }
            7 => {
                let id = pick(r);
                if let Some(mut n) = s.get_node(id).unwrap() {
                    if r.next() % 2 == 0 {
                        n.valid_to = Some(1_900_000_000);
                    } else {
                        n.reach = Reach::Withheld;
                    }
                    s.put_node(&n).unwrap();
                }
            }
            8 => {
                let id = pick(r);
                if let Some(mut n) = s.get_node(id).unwrap() {
                    n.namespace = format!("moved/ns{}", r.next() % 3);
                    s.put_node(&n).unwrap();
                }
            }
            9 => {
                let parent = rand_node(r, *next);
                *next += 1;
                let mut p = parent.clone();
                p.content = "word ".repeat(3000);
                let rc = s
                    .put_document(&p, crate::chunk::ChunkGeometry::default(), 1_800_000_000)
                    .unwrap();
                *next = (*next)
                    .max(rc.chunk_ids.iter().copied().max().unwrap_or(0) + 1)
                    .max(s.next_id());
            }
            _ => {
                let id = pick(r);
                if r.next() % 4 == 0 {
                    s.delete_node(id).unwrap();
                }
            }
        }
    }

    fn assert_equal_to_rebuild(live: &Live, store: &Mutex<Store>, what: &str) {
        let mut s = store.lock().unwrap();
        let (lb, db, h) = live.materialize(&s);
        let rep = rebuild(&mut s, &opts(Mode::Refresh, true)).unwrap();
        // dir rows byte-identical (diagnosable), then the whole-tree hash
        let mut rb_dirs = BTreeMap::new();
        // recompute the rebuild's dir bytes by a real (non-dry) rebuild on a
        // clone is not possible in place; compare hashes, and on mismatch
        // report which dirs differ via the persisted rows after a real rebuild.
        if rep.tree_hash != h {
            let real = rebuild(&mut s, &opts(Mode::Refresh, false)).unwrap();
            let _ = real;
            let _ = s.for_each_raw(paths::DIR_TABLE, &mut |k, v| {
                rb_dirs.insert(String::from_utf8_lossy(k).to_string(), v.to_vec());
                true
            });
            let reach = paths::reachable_dirs(
                rb_dirs
                    .iter()
                    .map(|(k, v)| (k.clone(), serde_json::from_slice::<DirRow>(v).unwrap()))
                    .collect(),
            );
            let mut diffs = Vec::new();
            for (u, r) in &reach {
                let b = serde_json::to_vec(r).unwrap();
                if db.get(u) != Some(&b) {
                    diffs.push(format!(
                        "{u}: rebuild={} live={}",
                        String::from_utf8_lossy(&b),
                        db.get(u)
                            .map(|x| String::from_utf8_lossy(x).to_string())
                            .unwrap_or("MISSING".into())
                    ));
                }
            }
            for u in db.keys() {
                if !reach.contains_key(u) {
                    diffs.push(format!("{u}: only in live"));
                }
            }
            panic!(
                "{what}: live tree != rebuild ({} leaves live); dir diffs: {:#?}",
                lb.len(),
                &diffs[..diffs.len().min(5)]
            );
        }
        assert_eq!(rep.dirs as usize, db.len(), "{what}: dir count");
    }

    #[test]
    fn replicated_sticky_leaf_put_delete_and_replay_resync_live_tree() {
        let d = scratch("replicated-sticky");
        let n = Node::new(
            1,
            "original",
            "body",
            "project/original",
            Class::Memory,
            "test",
            1,
        );
        let store = open(&d, &[n]);
        rebuild(&mut store.lock().unwrap(), &opts(Mode::Refresh, false)).unwrap();
        let live = attach(&store);
        live.warm(&store).unwrap();
        let original = live.tree.read().unwrap().leaves[&1].uri.to_string();
        let changed = "mx://local/project/moved/relocated-1";
        let bytes;
        {
            let mut s = store.lock().unwrap();
            let raw = s.get_raw(LEAF_TABLE, &1u64.to_be_bytes()).unwrap().unwrap();
            let mut row: LeafRow = serde_json::from_slice(&raw).unwrap();
            row.uri = changed.into();
            bytes = serde_json::to_vec(&row).unwrap();
            s.apply_replicated_raw(LEAF_TABLE, &1u64.to_be_bytes(), Some(&bytes))
                .unwrap();
            s.commit().unwrap();
        }
        assert!(live.resync_wanted());
        assert_eq!(route(&store, &live, "/paths/status").1["current"], false);
        live.warm(&store).unwrap();
        assert_eq!(live.tree.read().unwrap().leaves[&1].uri.as_ref(), changed);
        {
            let mut s = store.lock().unwrap();
            assert_eq!(
                s.get_raw(LEAF_TABLE, &1u64.to_be_bytes()).unwrap().unwrap(),
                bytes
            );
            s.apply_replicated_raw(LEAF_TABLE, &1u64.to_be_bytes(), Some(&bytes))
                .unwrap();
        }
        assert!(!live.resync_wanted(), "exact replay needs no warm scan");
        {
            let mut s = store.lock().unwrap();
            s.apply_replicated_raw(LEAF_TABLE, &1u64.to_be_bytes(), None)
                .unwrap();
            s.commit().unwrap();
        }
        assert!(live.resync_wanted());
        live.warm(&store).unwrap();
        assert_eq!(
            live.tree.read().unwrap().leaves[&1].uri.as_ref(),
            original.as_str()
        );
        assert!(
            store
                .lock()
                .unwrap()
                .get_raw(LEAF_TABLE, &1u64.to_be_bytes())
                .unwrap()
                .is_none(),
            "warm must not rewrite replicated deletion"
        );
        assert_eq!(route(&store, &live, "/paths/status").1["current"], true);
        drop(live);
        drop(store);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn incremental_equals_full_rebuild_after_random_writes() {
        for seed in [3u64, 17, 101] {
            let mut r = Rng::new(seed);
            let nodes: Vec<Node> = (1..=300u64).map(|i| rand_node(&mut r, i)).collect();
            let d = scratch(&format!("live-det-{seed}"));
            let store = open(&d, &nodes);
            // backfilled store (sticky rows exist) for two seeds, never-built for one
            if seed != 101 {
                rebuild(&mut store.lock().unwrap(), &opts(Mode::Refresh, false)).unwrap();
            }
            let live = attach(&store);
            live.warm(&store).unwrap();
            assert_equal_to_rebuild(&live, &store, &format!("seed {seed} after warm"));
            let mut next = 10_000u64;
            for round in 0..4 {
                {
                    let mut s = store.lock().unwrap();
                    for _ in 0..60 {
                        random_write(&mut r, &mut s, &mut next);
                    }
                    if round == 2 {
                        // writes then a discard: the tree follows the store back
                        for _ in 0..10 {
                            random_write(&mut r, &mut s, &mut next);
                        }
                        s.discard_staged().unwrap();
                    } else {
                        s.commit().unwrap();
                    }
                }
                assert_equal_to_rebuild(&live, &store, &format!("seed {seed} round {round}"));
            }
            // a real rebuild after all of it persists exactly the live rows
            let mut s = store.lock().unwrap();
            let (_, _, h) = live.materialize(&s);
            rebuild(&mut s, &opts(Mode::Refresh, false)).unwrap();
            assert_eq!(
                paths::persisted_tree_hash(&s),
                h,
                "seed {seed}: persisted rebuild == live"
            );
        }
    }

    #[test]
    fn writes_during_warm_are_not_lost() {
        let mut r = Rng::new(41);
        let nodes: Vec<Node> = (1..=3000u64).map(|i| rand_node(&mut r, i)).collect();
        let d = scratch("live-concurrent");
        let store = open(&d, &nodes);
        rebuild(&mut store.lock().unwrap(), &opts(Mode::Refresh, false)).unwrap();
        let live = attach(&store);
        std::env::set_var("SUBSTRATE_PATHS_WARM_MAX_BATCH", "16");
        let (l2, s2) = (live.clone(), store.clone());
        let h = std::thread::spawn(move || l2.warm(&s2).unwrap());
        let mut next = 50_000u64;
        for _ in 0..40 {
            let mut s = store.lock().unwrap();
            for _ in 0..5 {
                random_write(&mut r, &mut s, &mut next);
            }
            s.commit().unwrap();
            drop(s);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        h.join().unwrap();
        std::env::remove_var("SUBSTRATE_PATHS_WARM_MAX_BATCH");
        assert_equal_to_rebuild(&live, &store, "writes during warm");
    }

    #[test]
    fn staleness_is_zero_after_writes_and_text_follows() {
        let nodes = vec![
            Node::new(
                1,
                "Resident port",
                "Resident listens on 7162. It is isolated.",
                "project/augmem/infra",
                Class::Memory,
                "a",
                0,
            ),
            Node::new(
                2,
                "gold v2 path",
                "Gold v2 lives under recall-gold-v2.",
                "project/augmem/recall",
                Class::Memory,
                "a",
                0,
            ),
        ];
        let d = scratch("live-stale0");
        let store = open(&d, &nodes);
        rebuild(&mut store.lock().unwrap(), &opts(Mode::Refresh, false)).unwrap();
        let live = attach(&store);
        // before the warm: status answers at once, other routes 503 at once
        let (c, v) = route(&store, &live, "/paths/status");
        assert_eq!(c, 200);
        assert_eq!(v["ready"], false);
        assert_eq!(v["current"], false);
        assert_eq!(route(&store, &live, "/ls?uri=mx://local/").0, 503);
        live.warm(&store).unwrap();
        let rev0 = route(&store, &live, "/paths/status").1["tree_rev"].clone();
        // 100 writes, committed in batches, no rebuild
        {
            let mut s = store.lock().unwrap();
            for i in 0..100u64 {
                let id = 100 + i;
                let mut n = Node::new(
                    id,
                    format!("late item {i}"),
                    format!("Late body {i}. More."),
                    "project/augmem/infra",
                    Class::Memory,
                    "a",
                    0,
                );
                n.importance = if i == 99 { 0.99 } else { 0.1 };
                s.put_node(&n).unwrap();
                if i % 10 == 9 {
                    s.commit().unwrap();
                }
            }
            let mut m = s.get_node(2).unwrap().unwrap();
            m.content = "Gold v2 moved to recall-gold-v3.".into();
            s.put_node(&m).unwrap();
            s.commit().unwrap();
        }
        let (_, v) = route(&store, &live, "/paths/status");
        assert_eq!(v["current"], true, "{v}");
        assert_eq!(v["pending"], 0);
        assert_eq!(v["stale_dirs"], 0);
        assert_ne!(v["tree_rev"], rev0, "tree moved with the writes");
        assert_eq!(v["leaves"], 102);
        let (c, v) = route(
            &store,
            &live,
            "/ls?uri=mx://local/project/augmem/infra/&limit=1000",
        );
        assert_eq!(c, 200);
        assert_eq!(v["status"], "fresh");
        assert_eq!(v["leaves_total"], 101);
        let (_, v) = route(
            &store,
            &live,
            "/overview?uri=mx://local/project/augmem/infra/",
        );
        assert_eq!(v["status"], "fresh");
        assert!(v["text"].as_str().unwrap().contains("late item 99"), "{v}");
        let (_, v) = route(&store, &live, "/abstract?uri=mx://local/project/augmem/");
        assert!(
            v["text"]
                .as_str()
                .unwrap()
                .starts_with("augmem: 102 live of 102 items"),
            "{v}"
        );
        let (_, v) = route(
            &store,
            &live,
            "/read?uri=mx://local/project/augmem/recall/gold-v2-path-2&tier=0",
        );
        assert_eq!(v["text"], "Gold v2 moved to recall-gold-v3.");
        let (_, v) = route(&store, &live, "/find?id=150");
        assert_eq!(v["uri"], "mx://local/project/augmem/infra/late-item-50-46");
        // the persisted leaf rows were kept exact by the write path
        let s = store.lock().unwrap();
        let row: LeafRow = serde_json::from_slice(
            &s.get_raw(LEAF_TABLE, &150u64.to_be_bytes())
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(row.uri, "mx://local/project/augmem/infra/late-item-50-46");
        drop(s);
        assert_equal_to_rebuild(&live, &store, "after 100 writes");
    }

    #[test]
    fn warm_holds_the_store_lock_only_in_short_slices() {
        let mut r = Rng::new(77);
        let nodes: Vec<Node> = (1..=20_000u64).map(|i| rand_node(&mut r, i)).collect();
        let d = scratch("live-lock");
        let store = open(&d, &nodes);
        let live = attach(&store);
        // a reader that measures how long it waits for the store lock while
        // the warm runs
        let stop = Arc::new(AtomicBool::new(false));
        let (s2, st2) = (store.clone(), stop.clone());
        let probe = std::thread::spawn(move || {
            let mut worst = 0f64;
            while !st2.load(Ordering::Acquire) {
                let t = std::time::Instant::now();
                let g = s2.lock().unwrap();
                worst = worst.max(t.elapsed().as_secs_f64() * 1000.0);
                drop(g);
                std::thread::sleep(std::time::Duration::from_micros(300));
            }
            worst
        });
        live.warm(&store).unwrap();
        stop.store(true, Ordering::Release);
        let worst_wait = probe.join().unwrap();
        let w = live.warm_stats();
        assert_eq!(w.leaves, 20_000);
        assert_eq!(w.id_mode, "range");
        assert!(w.list_ids_lock_ms < 25.0, "plan hold {w:?}");
        assert!(w.batches > 10, "{w:?}");
        // budget is 2 ms per slice; allow generous slack for a loaded test box
        assert!(w.max_lock_hold_ms < 25.0, "slice hold {w:?}");
        assert!(worst_wait < 50.0, "a reader waited {worst_wait:.1} ms");
        eprintln!("warm stats {w:?}; worst reader wait {worst_wait:.2} ms");
    }

    #[test]
    fn sparse_id_space_falls_back_to_listing_and_still_equals_rebuild() {
        let mut r = Rng::new(5);
        let mut nodes: Vec<Node> = (1..=200u64).map(|i| rand_node(&mut r, i)).collect();
        nodes.push(rand_node(&mut r, 1 << 40));
        let d = scratch("live-sparse");
        let store = open(&d, &nodes);
        // three unreadable records: counted as damaged, skipped
        {
            let mut s = store.lock().unwrap();
            for id in [300u64, 301, 302] {
                s.put_raw("nodes", &id.to_be_bytes(), b"\x00not json")
                    .unwrap();
            }
            s.commit().unwrap();
        }
        let live = attach(&store);
        live.warm(&store).unwrap();
        let w = live.warm_stats();
        assert_eq!(w.id_mode, "list");
        assert_eq!(w.leaves, 201);
        assert_eq!(w.damaged, 3);
        assert_equal_to_rebuild(&live, &store, "sparse ids");
        // and the dense (range) mode counts the same damage
        let d2 = scratch("live-dense-damage");
        let store2 = open(&d2, &nodes[..200]);
        {
            let mut s = store2.lock().unwrap();
            for id in [300u64, 301, 302] {
                s.put_raw("nodes", &id.to_be_bytes(), b"\x00not json")
                    .unwrap();
            }
            s.commit().unwrap();
        }
        let live2 = attach(&store2);
        live2.warm(&store2).unwrap();
        let w2 = live2.warm_stats();
        assert_eq!(w2.id_mode, "range");
        assert_eq!((w2.leaves, w2.damaged), (200, 3));
        assert_equal_to_rebuild(&live2, &store2, "dense ids with damage");
    }

    #[test]
    fn flag_off_store_has_no_hook_and_writes_no_paths_rows() {
        let d = scratch("live-off");
        let mut st = Store::open_native(&d).unwrap();
        assert!(!st.has_write_hook());
        st.put_node(&Node::new(1, "t", "b", "p", Class::Memory, "a", 0))
            .unwrap();
        st.commit().unwrap();
        assert!(st
            .get_raw(LEAF_TABLE, &1u64.to_be_bytes())
            .ok()
            .flatten()
            .is_none());
    }
}

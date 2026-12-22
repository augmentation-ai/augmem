//! W3-P1 PATHS: a virtual directory tree over the node store.
//!
//! MASTER-ARCHITECTURE D.4 / W3-P1. Clean-room: the IDEA (hierarchical
//! addresses, L0 abstract / L1 overview / L2 detail per directory, parent
//! refresh, "pending is never shown as fresh", summaries carry the revision of
//! their sources) is credited to OpenViking; no OpenViking code, file layout or
//! identifiers are reproduced here.
//!
//! THE CONTRACT
//!
//! * `uri = mx://{scope}/{namespace segments}/{slug(title)}-{base36(id)}`.
//!   Directories are the namespace prefixes and end in `/`. A leaf is a
//!   non-chunk node; chunks are parts of their parent, never leaves.
//! * DERIVED ONLY. Nothing here writes the `nodes` table. Rows live in three
//!   side tables (`paths_leaf`, `paths_dir`, `paths_meta`); rollback is "drop
//!   (move aside) those tables" and every pre-W3-P1 reader is unaffected.
//! * STICKY. A leaf's uri is minted once and then reused by every rebuild, so a
//!   title edit (or a namespace move) never changes an address that has been
//!   handed out. Resolution is by the base36 id suffix, so the old slug, the new
//!   slug and the minted uri all resolve to the same node.
//! * DETERMINISTIC. No clocks, no randomness, no model in any persisted row.
//!   The tree hash is a pure function of the persisted rows, so two copies of a
//!   store (or two runs on one) produce a byte-identical hash.
//! * DAMAGE IS SKIPPED AND COUNTED, never repaired and never fatal: a `nodes`
//!   key whose record fails its page CRC or does not decode is reported.
//!
//! engine-r16: while the engine runs, the tree is kept current in memory by
//! paths_live.rs (write-path hook + off-lock warm); this module stays the
//! rebuild/backfill and the persisted-rows reader.
//!
//! Wire routes (`/ls /read?tier /abstract /overview /find?uri /tree`) are
//! served only when `SUBSTRATE_PATHS=1`; unset, the routes do not exist and
//! every other route is byte-for-byte the pre-W3-P1 code path.

use crate::node::{Class, Node, Reach, State};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const FLAG: &str = "SUBSTRATE_PATHS";
pub const LEAF_TABLE: &str = "paths_leaf";
pub const DIR_TABLE: &str = "paths_dir";
pub const META_TABLE: &str = "paths_meta";
pub const META_KEY: &[u8] = b"state";
pub const SCHEME: &str = "mx://";
/// Scope used for rows with no explicit `organization` (legacy rows are
/// unscoped, NOT public; this is an address segment, not an ACL).
pub const LOCAL_SCOPE: &str = "local";
const SLUG_MAX: usize = 48;

thread_local! {
    static TEST_OVERRIDE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Flag check. Read per call (cheap) so a test can scope it; a thread-local
/// override exists for in-process route tests only.
pub fn enabled() -> bool {
    if let Some(v) = TEST_OVERRIDE.with(|c| c.get()) {
        return v;
    }
    std::env::var(FLAG).map(|v| v == "1").unwrap_or(false)
}

#[cfg(test)]
pub fn set_test_override(v: Option<bool>) {
    TEST_OVERRIDE.with(|c| c.set(v));
}

// ---------------------------------------------------------------------------
// Addressing
// ---------------------------------------------------------------------------

pub fn base36(mut n: u64) -> String {
    const D: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if n == 0 {
        return "0".into();
    }
    let mut out = Vec::new();
    while n > 0 {
        out.push(D[(n % 36) as usize]);
        n /= 36;
    }
    out.reverse();
    String::from_utf8(out).unwrap()
}

pub fn parse_base36(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 13 {
        return None;
    }
    let mut n: u64 = 0;
    for b in s.bytes() {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'z' => b - b'a' + 10,
            _ => return None,
        } as u64;
        n = n.checked_mul(36)?.checked_add(d)?;
    }
    Some(n)
}

fn clean(s: &str, keep: &[u8], max: usize, empty: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for ch in s.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || (c.is_ascii() && keep.contains(&(c as u8))) {
            out.push(c);
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
        if out.len() >= max {
            break;
        }
    }
    let t = out.trim_matches(|c| c == '-' || c == '.').to_string();
    if t.is_empty() {
        empty.to_string()
    } else {
        t
    }
}

/// Title slug: lowercase ASCII alnum and `-`, bounded, never empty.
pub fn slug(title: &str) -> String {
    clean(title, b"", SLUG_MAX, "node")
}

/// One namespace segment as a path segment. `.` and `..` cannot survive
/// (leading/trailing dots are trimmed), so no segment can climb the tree.
pub fn segment(s: &str) -> String {
    clean(s, b"_.", 64, "_")
}

pub fn scope_of(n: &Node) -> String {
    // W6-P1: a tenant space files under `@<space>` (a character no organization tenant id can
    // contain), so address scopes never mix spaces.
    if let Some(sp) = &n.owner_space {
        return format!("@{}", clean(sp, b"_.", 63, "x"));
    }
    match &n.organization {
        Some(sc) => clean(sc.tenant_id(), b"_.", 64, LOCAL_SCOPE),
        None => LOCAL_SCOPE.to_string(),
    }
}

/// The directory a node is filed under: `mx://scope/seg/seg/`.
pub fn dir_uri(scope: &str, namespace: &str) -> String {
    let mut u = format!("{SCHEME}{scope}/");
    for seg in namespace.split('/').filter(|s| !s.trim().is_empty()) {
        u.push_str(&segment(seg));
        u.push('/');
    }
    u
}

/// The pure mint function. Deterministic in (organization, namespace, title,
/// id); unique because the id suffix is unique. Stability under edit is the
/// STICKY rule in `rebuild`, not a property of this function.
pub fn mint_uri(n: &Node) -> String {
    format!(
        "{}{}-{}",
        dir_uri(&scope_of(n), &n.namespace),
        slug(&n.title),
        base36(n.id)
    )
}

/// Parent directory of a uri (`None` for a scope root).
pub fn parent_dir(uri: &str) -> Option<String> {
    let body = uri.strip_prefix(SCHEME)?;
    let trimmed = body.strip_suffix('/').unwrap_or(body);
    let cut = trimmed.rfind('/')?;
    Some(format!("{SCHEME}{}/", &trimmed[..cut]))
}

pub fn is_dir_uri(uri: &str) -> bool {
    uri.starts_with(SCHEME) && uri.ends_with('/')
}

/// A leaf uri's id: the base36 suffix after the last `-` of the last segment.
pub fn leaf_id(uri: &str) -> Option<u64> {
    if !uri.starts_with(SCHEME) || uri.ends_with('/') {
        return None;
    }
    let last = uri.rsplit('/').next()?;
    let suf = last.rsplit('-').next()?;
    parse_base36(suf)
}

pub fn dir_name(uri: &str) -> String {
    let t = uri.strip_suffix('/').unwrap_or(uri);
    t.rsplit('/').next().unwrap_or("").to_string()
}

pub fn depth(uri: &str) -> usize {
    uri.strip_prefix(SCHEME)
        .unwrap_or(uri)
        .trim_end_matches('/')
        .matches('/')
        .count()
}

// ---------------------------------------------------------------------------
// Persisted rows
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafRow {
    pub uri: String,
    /// hex blake3 of the leaf's source fields (`Node::leaf_src_rev`).
    pub src_rev: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Summary text was built from exactly the current sources.
    Fresh,
    /// Sources changed since the summary was built; text is the OLD one and
    /// says so. Never served as current.
    Stale,
    /// No summary has been built yet. Never served as fresh.
    Pending,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Fresh => "fresh",
            Status::Stale => "stale",
            Status::Pending => "pending",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirRow {
    pub uri: String,
    pub parent: Option<String>,
    /// Child directory uris, sorted.
    pub subdirs: Vec<String>,
    /// Direct leaves / all leaves in the subtree / live+summarisable leaves in
    /// the subtree.
    pub leaves: u64,
    pub subtree_leaves: u64,
    pub subtree_live: u64,
    /// Merkle of the children's revisions RIGHT NOW (as of the last rebuild).
    pub src_rev: String,
    /// The `src_rev` the summary text below was built from (None = never).
    pub built_rev: Option<String>,
    pub status: Status,
    /// L0 abstract and L1 overview (deterministic, extractive).
    pub l0: String,
    pub l1: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub version: u32,
    /// The store change stamp the rows describe. A read whose store stamp
    /// differs can no longer prove freshness and reports `stale`.
    pub built_stamp: u64,
    pub tree_hash: String,
    pub leaves: u64,
    pub dirs: u64,
    pub damaged: u64,
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Rebuild (the backfill and the refresh are the same function)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Recompute revisions, mark drifted dirs stale / new dirs pending, write
    /// no summary text. "Within one rebuild" is this pass.
    MarkOnly,
    /// Mark, then regenerate every non-fresh summary bottom-up.
    Refresh,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub mode: Mode,
    /// Compute everything, write nothing (works on a read-only snapshot).
    pub dry_run: bool,
    /// Also hash the `nodes` table again after the commit.
    pub verify_nodes_after: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            mode: Mode::Refresh,
            dry_run: false,
            verify_nodes_after: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub node_keys: u64,
    pub readable: u64,
    /// The known-damage count: keys present in the directory whose record
    /// failed its page CRC or did not decode. Skipped, never repaired.
    pub damaged: u64,
    pub damaged_sample: Vec<u64>,
    pub chunks_skipped: u64,
    pub leaves: u64,
    pub leaves_minted: u64,
    pub leaves_sticky: u64,
    pub dirs: u64,
    pub status: BTreeMap<String, u64>,
    pub newly_stale: u64,
    pub regenerated: u64,
    pub rows_written: u64,
    pub rows_unchanged: u64,
    pub tree_hash: String,
    pub nodes_hash_before: String,
    pub nodes_hash_after: Option<String>,
    pub built_stamp: u64,
    pub dry_run: bool,
    pub mode: String,
}

pub struct LeafInfo {
    pub id: u64,
    pub uri: String,
    pub dir: String,
    pub rev: [u8; 32],
    pub live: bool,
    pub title: String,
    pub l0: String,
    pub importance: f32,
}

/// Whether a leaf is allowed into a directory summary's TEXT. Withheld rows
/// and non-live rows count toward revisions (so a supersede refreshes the
/// parent) but never have their titles printed.
pub fn summarisable(n: &Node) -> bool {
    n.is_live() && n.reach != Reach::Withheld && n.class != Class::Secret
}

/// Hash of the `nodes` table exactly as stored: every key, every value byte,
/// in key order; undecodable keys hash as a marker. Used to prove a rebuild
/// leaves node bytes unchanged.
pub fn nodes_hash(store: &Store) -> Result<(String, u64, u64), String> {
    let ids = store.node_ids().map_err(|e| e.to_string())?;
    let mut h = blake3::Hasher::new();
    let mut bad = 0u64;
    for id in &ids {
        h.update(&id.to_be_bytes());
        match store.get_raw("nodes", &id.to_be_bytes()) {
            Ok(Some(v)) => {
                h.update(&(v.len() as u64).to_le_bytes());
                h.update(&v);
            }
            _ => {
                bad += 1;
                h.update(b"\xffUNREADABLE");
            }
        }
    }
    Ok((h.finalize().to_hex().to_string(), ids.len() as u64, bad))
}

fn load_leaf_rows(store: &Store) -> HashMap<u64, LeafRow> {
    let mut m = HashMap::new();
    let _ = store.for_each_raw(LEAF_TABLE, &mut |k, v| {
        if k.len() == 8 {
            if let Ok(r) = serde_json::from_slice::<LeafRow>(v) {
                m.insert(u64::from_be_bytes(k.try_into().unwrap()), r);
            }
        }
        true
    });
    m
}

fn load_dir_rows(store: &Store) -> BTreeMap<String, DirRow> {
    let mut m = BTreeMap::new();
    let _ = store.for_each_raw(DIR_TABLE, &mut |k, v| {
        if let (Ok(key), Ok(r)) = (std::str::from_utf8(k), serde_json::from_slice::<DirRow>(v)) {
            m.insert(key.to_string(), r);
        }
        true
    });
    m
}

pub fn load_meta(store: &Store) -> Option<Meta> {
    store
        .get_raw(META_TABLE, META_KEY)
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_slice(&v).ok())
}

/// Tree hash over the persisted rows only (no meta, no stamps), in a fixed
/// order: all leaf rows by id, then all dir rows by uri.
pub fn tree_hash(leaves: &BTreeMap<u64, Vec<u8>>, dirs: &BTreeMap<String, Vec<u8>>) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"mx-tree-v1\0");
    for (id, v) in leaves {
        h.update(b"L");
        h.update(&id.to_be_bytes());
        h.update(&(v.len() as u64).to_le_bytes());
        h.update(v);
    }
    for (u, v) in dirs {
        h.update(b"D");
        h.update(&(u.len() as u64).to_le_bytes());
        h.update(u.as_bytes());
        h.update(&(v.len() as u64).to_le_bytes());
        h.update(v);
    }
    h.finalize().to_hex().to_string()
}

/// THE REBUILD. One pass over the store; derived tables only.
pub fn rebuild(store: &mut Store, opts: &Options) -> Result<Report, String> {
    let mut rep = Report {
        dry_run: opts.dry_run,
        mode: format!("{:?}", opts.mode),
        ..Default::default()
    };
    let old_leaves = load_leaf_rows(store);
    let old_dirs = load_dir_rows(store);

    // ---- pass 1: read every node once; hash the table while we are there.
    let ids = store.node_ids().map_err(|e| e.to_string())?;
    rep.node_keys = ids.len() as u64;
    let mut nh = blake3::Hasher::new();
    let mut leaves: Vec<LeafInfo> = Vec::new();
    for id in &ids {
        nh.update(&id.to_be_bytes());
        let raw = match store.get_raw("nodes", &id.to_be_bytes()) {
            Ok(Some(v)) => v,
            _ => {
                nh.update(b"\xffUNREADABLE");
                rep.damaged += 1;
                if rep.damaged_sample.len() < 20 {
                    rep.damaged_sample.push(*id);
                }
                continue;
            }
        };
        nh.update(&(raw.len() as u64).to_le_bytes());
        nh.update(&raw);
        let n: Node = match serde_json::from_slice(&raw) {
            Ok(n) => n,
            Err(_) => {
                rep.damaged += 1;
                if rep.damaged_sample.len() < 20 {
                    rep.damaged_sample.push(*id);
                }
                continue;
            }
        };
        rep.readable += 1;
        if n.parent.is_some() {
            rep.chunks_skipped += 1;
            continue;
        }
        let uri = match old_leaves.get(&n.id) {
            Some(r) if leaf_id(&r.uri) == Some(n.id) => {
                rep.leaves_sticky += 1;
                r.uri.clone()
            }
            _ => {
                rep.leaves_minted += 1;
                mint_uri(&n)
            }
        };
        let dir = parent_dir(&uri).unwrap_or_else(|| format!("{SCHEME}{LOCAL_SCOPE}/"));
        let live = summarisable(&n);
        leaves.push(LeafInfo {
            id: n.id,
            dir,
            rev: n.leaf_src_rev(),
            live,
            title: if live {
                crate::tiers::clip(&crate::tiers::one_line(&n.title), 120)
            } else {
                String::new()
            },
            l0: if live {
                crate::tiers::leaf_l0(&n)
            } else {
                String::new()
            },
            importance: n.importance,
            uri,
        });
    }
    rep.nodes_hash_before = nh.finalize().to_hex().to_string();
    rep.leaves = leaves.len() as u64;

    // ---- pass 2: directories (every ancestor exists), bottom-up merkle.
    let mut by_dir: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, l) in leaves.iter().enumerate() {
        by_dir.entry(l.dir.clone()).or_default().push(i);
    }
    let mut all_dirs: BTreeSet<String> = BTreeSet::new();
    for d in by_dir.keys() {
        let mut cur = Some(d.clone());
        while let Some(c) = cur {
            if !all_dirs.insert(c.clone()) {
                break;
            }
            cur = parent_dir(&c);
        }
    }
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for d in &all_dirs {
        if let Some(p) = parent_dir(d) {
            children.entry(p).or_default().push(d.clone());
        }
    }
    for v in children.values_mut() {
        v.sort();
    }
    for v in by_dir.values_mut() {
        v.sort_by(|a, b| {
            leaves[*a]
                .uri
                .cmp(&leaves[*b].uri)
                .then(leaves[*a].id.cmp(&leaves[*b].id))
        });
    }
    let mut order: Vec<String> = all_dirs.iter().cloned().collect();
    order.sort_by(|a, b| depth(b).cmp(&depth(a)).then(a.cmp(b)));

    let mut new_dirs: BTreeMap<String, DirRow> = BTreeMap::new();
    let empty: Vec<usize> = Vec::new();
    let empty_s: Vec<String> = Vec::new();
    for d in &order {
        let direct = by_dir.get(d).unwrap_or(&empty);
        let subs = children.get(d).unwrap_or(&empty_s);
        let mut h = blake3::Hasher::new();
        h.update(b"mx-dir-v1\0");
        h.update(d.as_bytes());
        for &i in direct {
            h.update(b"\0L");
            h.update(leaves[i].uri.as_bytes());
            h.update(&leaves[i].rev);
        }
        let mut subtree_leaves = direct.len() as u64;
        let mut subtree_live = direct.iter().filter(|&&i| leaves[i].live).count() as u64;
        for s in subs {
            let sr = &new_dirs[s];
            h.update(b"\0D");
            h.update(s.as_bytes());
            h.update(sr.src_rev.as_bytes());
            subtree_leaves += sr.subtree_leaves;
            subtree_live += sr.subtree_live;
        }
        let src_rev = h.finalize().to_hex().to_string();
        let prev = old_dirs.get(d);
        let (mut built_rev, mut l0, mut l1) = match prev {
            Some(p) => (p.built_rev.clone(), p.l0.clone(), p.l1.clone()),
            None => (None, String::new(), String::new()),
        };
        // FRESHNESS IS A COMPARISON, NEVER A CARRIED FLAG.
        let mut status = match &built_rev {
            None => Status::Pending,
            Some(b) if *b == src_rev => Status::Fresh,
            Some(_) => {
                if prev.map(|p| p.status) == Some(Status::Fresh) {
                    rep.newly_stale += 1;
                }
                Status::Stale
            }
        };
        if opts.mode == Mode::Refresh && status != Status::Fresh {
            let (a, o) = crate::tiers::dir_tiers(
                d,
                direct,
                subs,
                &leaves,
                &new_dirs,
                subtree_leaves,
                subtree_live,
            );
            l0 = a;
            l1 = o;
            built_rev = Some(src_rev.clone());
            status = Status::Fresh;
            rep.regenerated += 1;
        }
        new_dirs.insert(
            d.clone(),
            DirRow {
                uri: d.clone(),
                parent: parent_dir(d),
                subdirs: subs.clone(),
                leaves: direct.len() as u64,
                subtree_leaves,
                subtree_live,
                src_rev,
                built_rev,
                status,
                l0,
                l1,
            },
        );
    }
    // A dir that existed before and has no leaves now is not re-emitted; its
    // old row stays (delete nothing) and is unreachable (see reachable_dirs).
    rep.dirs = new_dirs.len() as u64;
    for r in new_dirs.values() {
        *rep.status.entry(r.status.as_str().to_string()).or_default() += 1;
    }

    // ---- pass 3: serialize, hash, write only what changed.
    // The persisted leaf table after this rebuild = old rows not re-emitted
    // (a vanished node keeps its sticky row; delete nothing) + this pass.
    let mut leaf_bytes: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for (id, row) in &old_leaves {
        leaf_bytes.insert(*id, serde_json::to_vec(row).map_err(|e| e.to_string())?);
    }
    for l in &leaves {
        let row = LeafRow {
            uri: l.uri.clone(),
            src_rev: hex(&l.rev),
        };
        leaf_bytes.insert(l.id, serde_json::to_vec(&row).map_err(|e| e.to_string())?);
    }
    let mut dir_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (u, r) in &new_dirs {
        dir_bytes.insert(u.clone(), serde_json::to_vec(r).map_err(|e| e.to_string())?);
    }
    rep.tree_hash = tree_hash(&leaf_bytes, &dir_bytes);
    let stamp_now = store.change_stamp().unwrap_or(0);
    rep.built_stamp = stamp_now;
    if opts.dry_run {
        return Ok(rep);
    }
    store.ensure_table(LEAF_TABLE).map_err(|e| e.to_string())?;
    store.ensure_table(DIR_TABLE).map_err(|e| e.to_string())?;
    store.ensure_table(META_TABLE).map_err(|e| e.to_string())?;
    for (id, v) in &leaf_bytes {
        let k = id.to_be_bytes();
        if store.get_raw(LEAF_TABLE, &k).ok().flatten().as_deref() == Some(v.as_slice()) {
            rep.rows_unchanged += 1;
        } else {
            store
                .put_raw(LEAF_TABLE, &k, v)
                .map_err(|e| e.to_string())?;
            rep.rows_written += 1;
        }
    }
    for (u, v) in &dir_bytes {
        if store
            .get_raw(DIR_TABLE, u.as_bytes())
            .ok()
            .flatten()
            .as_deref()
            == Some(v.as_slice())
        {
            rep.rows_unchanged += 1;
        } else {
            store
                .put_raw(DIR_TABLE, u.as_bytes(), v)
                .map_err(|e| e.to_string())?;
            rep.rows_written += 1;
        }
    }
    // commit() bumps the change stamp by exactly one, in the same commit, so
    // the stamp these rows describe is stamp_now + 1.
    let built_stamp = stamp_now.saturating_add(1);
    rep.built_stamp = built_stamp;
    let meta = Meta {
        version: 1,
        built_stamp,
        tree_hash: rep.tree_hash.clone(),
        leaves: rep.leaves,
        dirs: rep.dirs,
        damaged: rep.damaged,
    };
    store
        .put_raw(META_TABLE, META_KEY, &serde_json::to_vec(&meta).unwrap())
        .map_err(|e| e.to_string())?;
    store.commit().map_err(|e| e.to_string())?;
    if opts.verify_nodes_after {
        rep.nodes_hash_after = Some(nodes_hash(store)?.0);
    }
    Ok(rep)
}

/// Only dirs reachable from a scope root are part of the tree. A dir that lost
/// all its leaves keeps its old row (delete nothing) but no parent lists it, so
/// it is invisible to the tree, to the hash and to the wire.
pub fn reachable_dirs(all: BTreeMap<String, DirRow>) -> BTreeMap<String, DirRow> {
    let mut out = BTreeMap::new();
    let mut stack: Vec<String> = all
        .values()
        .filter(|r| r.parent.is_none())
        .map(|r| r.uri.clone())
        .collect();
    while let Some(u) = stack.pop() {
        if out.contains_key(&u) {
            continue;
        }
        if let Some(r) = all.get(&u) {
            stack.extend(r.subdirs.iter().cloned());
            out.insert(u, r.clone());
        }
    }
    out
}

/// Tree hash recomputed from the PERSISTED tables (what a second host would
/// compare), independent of any rebuild report.
pub fn persisted_tree_hash(store: &Store) -> String {
    let mut leaves = BTreeMap::new();
    let _ = store.for_each_raw(LEAF_TABLE, &mut |k, v| {
        if k.len() == 8 {
            leaves.insert(u64::from_be_bytes(k.try_into().unwrap()), v.to_vec());
        }
        true
    });
    let dirs = reachable_dirs(load_dir_rows(store))
        .into_iter()
        .map(|(u, r)| (u, serde_json::to_vec(&r).unwrap()))
        .collect();
    tree_hash(&leaves, &dirs)
}

// ---------------------------------------------------------------------------
// Served view (wire)
// ---------------------------------------------------------------------------

pub struct Loaded {
    pub meta: Option<Meta>,
    pub dirs: BTreeMap<String, DirRow>,
    pub leaf_uri: HashMap<u64, LeafRow>,
    pub leaves_by_dir: HashMap<String, Vec<u64>>,
}

pub fn load(store: &Store) -> Loaded {
    let leaf_uri = load_leaf_rows(store);
    let mut leaves_by_dir: HashMap<String, Vec<u64>> = HashMap::new();
    for (id, r) in &leaf_uri {
        if let Some(d) = parent_dir(&r.uri) {
            leaves_by_dir.entry(d).or_default().push(*id);
        }
    }
    for v in leaves_by_dir.values_mut() {
        v.sort_by(|a, b| leaf_uri[a].uri.cmp(&leaf_uri[b].uri).then(a.cmp(b)));
    }
    Loaded {
        meta: load_meta(store),
        dirs: reachable_dirs(load_dir_rows(store)),
        leaf_uri,
        leaves_by_dir,
    }
}

/// Cache key: WHICH store (its file) + which build (stamp + tree hash). A key
/// without the store identity would serve one store's tree for another.
type CacheKey = (Option<std::path::PathBuf>, Option<(u64, String)>);
type Cache = std::sync::Mutex<Option<(CacheKey, std::sync::Arc<Loaded>)>>;
static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();

fn loaded(store: &Store) -> std::sync::Arc<Loaded> {
    let key: CacheKey = (
        store.snapshot_path(),
        load_meta(store).map(|m| (m.built_stamp, m.tree_hash)),
    );
    let c = CACHE.get_or_init(|| std::sync::Mutex::new(None));
    let mut g = c.lock().unwrap();
    if let Some((k, l)) = g.as_ref() {
        if *k == key && key.1.is_some() {
            return l.clone();
        }
    }
    let l = std::sync::Arc::new(load(store));
    *g = Some((key, l.clone()));
    l
}

/// Status as served. A dir is FRESH only if the rebuild said so AND the store
/// has not moved since that rebuild; otherwise freshness cannot be proven and
/// it is reported stale. Pending stays pending. Nothing is ever upgraded.
pub fn served_status(
    row: &DirRow,
    meta: Option<&Meta>,
    store_stamp: u64,
) -> (Status, Option<&'static str>) {
    match row.status {
        Status::Pending => (Status::Pending, Some("summary not built yet")),
        Status::Stale => (
            Status::Stale,
            Some("sources changed since summary was built"),
        ),
        Status::Fresh => match meta {
            Some(m)
                if m.built_stamp == store_stamp
                    && row.built_rev.as_deref() == Some(row.src_rev.as_str()) =>
            {
                (Status::Fresh, None)
            }
            _ => (
                Status::Stale,
                Some("store changed after the last rebuild; run paths-backfill"),
            ),
        },
    }
}

fn qparam(path: &str, key: &str) -> Option<String> {
    let q = path.split_once('?')?.1;
    for kv in q.split('&') {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        if k == key {
            return Some(pct(v));
        }
    }
    None
}

fn pct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
                {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub const ROUTES: [&str; 7] = [
    "/ls",
    "/read",
    "/abstract",
    "/overview",
    "/find",
    "/tree",
    "/paths/status",
];

pub fn is_route(bare: &str) -> bool {
    ROUTES.contains(&bare)
}

/// engine-r16: shared with paths_live.rs (same parsing, same words).
pub(crate) fn qparam_pub(path: &str, key: &str) -> Option<String> {
    qparam(path, key)
}

pub(crate) fn state_str_pub(n: &Node) -> &'static str {
    state_str(n)
}

fn state_str(n: &Node) -> &'static str {
    match n.state {
        State::Live if n.valid_to.is_none() => "live",
        State::Live => "invalidated",
        State::Superseded { .. } => "superseded",
        State::Retired { .. } => "retired",
    }
}

fn not_built() -> (u16, serde_json::Value) {
    (
        409,
        serde_json::json!({"error": "paths not built", "hint": "run `augmem paths-backfill --store DIR` with the serving engine stopped"}),
    )
}

/// Resolve a uri (or `id=`) to a leaf id, honouring stickiness: any slug with
/// the right id suffix resolves, and the canonical (sticky) uri is returned.
fn resolve_leaf(l: &Loaded, store: &Store, uri: &str) -> Option<(u64, String, bool)> {
    let id = leaf_id(uri)?;
    if let Some(r) = l.leaf_uri.get(&id) {
        return Some((id, r.uri.clone(), r.uri != uri));
    }
    // Not in the derived table (written after the last rebuild): mint live.
    let n = store.get_node(id).ok().flatten()?;
    if n.parent.is_some() {
        return None;
    }
    let u = mint_uri(&n);
    Some((id, u.clone(), u != uri))
}

/// The paths wire. Called by wire.rs only when `enabled()`.
pub fn route(store: &std::sync::Mutex<Store>, path: &str) -> (u16, serde_json::Value) {
    use serde_json::json;
    // engine-r16: the serving engine keeps a LIVE tree (paths_live.rs) for its
    // store; every route is answered from it. A store with no live tree (the
    // CLI, tests, an engine built before r16) takes the persisted-rows path
    // below, unchanged.
    if let Some(live) = crate::paths_live::lookup(store) {
        return crate::paths_live::route(store, &live, path);
    }
    let bare = path.split('?').next().unwrap_or(path);
    // W6-P1: requester (None = SUBSTRATE_ACL off: every check below is skipped)
    // and `~` home resolution (authenticated principals only).
    let who = crate::acl::active();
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
    // Directory aggregates (counts, L0/L1 text, tree) summarise every record
    // in the scope; only the space owner may see them.
    let aggregates_ok = who.as_ref().is_none_or(|r| r.owner);
    let s = store.lock().unwrap();
    let leaf_ok = |id: u64| {
        who.as_ref()
            .is_none_or(|r| crate::acl::readable_id(&s, r, id))
    };
    let stamp = s.change_stamp().unwrap_or(0);
    let l = loaded(&s);
    let Some(meta) = l.meta.as_ref() else {
        return not_built();
    };
    use crate::node::{TIER_ABSTRACT, TIER_DETAIL, TIER_OVERVIEW};
    let tier_word = |t: u8| match t {
        TIER_ABSTRACT => "L0 abstract",
        TIER_OVERVIEW => "L1 overview",
        _ => "L2 detail",
    };
    match bare {
        "/paths/status" if !who.as_ref().is_none_or(|r| r.is_operator()) => {
            crate::acl::denied("paths status summarises the whole store; operator only")
        }
        "/paths/status" => (
            200,
            json!({"built_stamp": meta.built_stamp, "store_stamp": stamp, "current": meta.built_stamp == stamp,
                   "tree_hash": meta.tree_hash, "leaves": meta.leaves, "dirs": meta.dirs, "damaged_skipped": meta.damaged}),
        ),
        "/ls" | "/tree" => {
            let uri = uri_q.clone().unwrap_or_default();
            if uri.is_empty() {
                let roots: Vec<_> = l
                    .dirs
                    .values()
                    .filter(|d| d.parent.is_none() && scope_ok(&d.uri))
                    .map(|d| json!({"uri": d.uri, "items": if aggregates_ok { json!(d.subtree_leaves) } else { serde_json::Value::Null }, "status": served_status(d, Some(meta), stamp).0.as_str()}))
                    .collect();
                return (200, json!({"uri": SCHEME, "scopes": roots}));
            }
            let Some(d) = l.dirs.get(&uri).filter(|_| scope_ok(&uri)) else {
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
                fn walk(
                    l: &Loaded,
                    u: &str,
                    left: usize,
                    meta: &Meta,
                    stamp: u64,
                ) -> serde_json::Value {
                    let d = &l.dirs[u];
                    let (st, _) = served_status(d, Some(meta), stamp);
                    let kids: Vec<_> = if left == 0 {
                        Vec::new()
                    } else {
                        d.subdirs
                            .iter()
                            .filter(|s| l.dirs.contains_key(*s))
                            .map(|s| walk(l, s, left - 1, meta, stamp))
                            .collect()
                    };
                    json!({"uri": d.uri, "name": dir_name(&d.uri), "items": d.subtree_leaves, "live": d.subtree_live,
                           "direct": d.leaves, "status": st.as_str(), "src_rev": d.src_rev, "subdirs": kids,
                           "truncated": left == 0 && !d.subdirs.is_empty()})
                }
                return (
                    200,
                    json!({"tree": walk(&l, &uri, maxd, meta, stamp), "tree_hash": meta.tree_hash}),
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
                .filter_map(|u| l.dirs.get(u))
                .map(|c| json!({"uri": c.uri, "name": dir_name(&c.uri), "items": if aggregates_ok { json!(c.subtree_leaves) } else { serde_json::Value::Null }, "status": served_status(c, Some(meta), stamp).0.as_str()}))
                .collect();
            let empty = Vec::new();
            let ids = l.leaves_by_dir.get(&uri).unwrap_or(&empty);
            let filtered: Vec<u64>;
            let ids = if who.is_some() {
                filtered = ids.iter().copied().filter(|id| leaf_ok(*id)).collect();
                &filtered
            } else {
                ids
            };
            let page: Vec<_> = ids
                .iter()
                .skip(offset)
                .take(limit)
                .map(|id| match s.get_node(*id) {
                    Ok(Some(n)) => {
                        let shown = n.reach != Reach::Withheld;
                        json!({"uri": l.leaf_uri[id].uri, "id": id, "title": if shown { n.title.clone() } else { String::new() },
                               "state": state_str(&n), "reach": n.reach})
                    }
                    _ => json!({"uri": l.leaf_uri[id].uri, "id": id, "state": "unreadable"}),
                })
                .collect();
            let (st, why) = served_status(d, Some(meta), stamp);
            (
                200,
                json!({"uri": uri, "status": st.as_str(), "status_reason": why, "subdirs": subs, "leaves": page,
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
                return match l.leaf_uri.get(&id) {
                    Some(r) => (
                        200,
                        json!({"kind": "leaf", "id": id, "uri": r.uri, "src_rev": r.src_rev}),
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
            if is_dir_uri(&uri) {
                return match l.dirs.get(&uri).filter(|_| scope_ok(&uri)) {
                    Some(d) => (
                        200,
                        json!({"kind": "dir", "uri": d.uri, "items": d.subtree_leaves}),
                    ),
                    None => (404, json!({"error": "no such directory", "uri": uri})),
                };
            }
            match resolve_leaf(&l, &s, &uri).filter(|(id, _, _)| leaf_ok(*id)) {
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
            if is_dir_uri(&uri) {
                let Some(d) = l.dirs.get(&uri).filter(|_| scope_ok(&uri)) else {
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
                let (st, why) = served_status(d, Some(meta), stamp);
                // PENDING IS NEVER SHOWN AS FRESH: no text at all.
                let text = match st {
                    Status::Pending => String::new(),
                    _ => {
                        if tier == 0 {
                            d.l0.clone()
                        } else {
                            d.l1.clone()
                        }
                    }
                };
                return (
                    200,
                    json!({"kind": "dir", "uri": uri, "tier": tier, "tier_name": tier_word(tier), "text": text,
                           "status": st.as_str(), "status_reason": why, "src_rev": d.src_rev, "built_rev": d.built_rev}),
                );
            }
            let Some((id, canon, _)) = resolve_leaf(&l, &s, &uri).filter(|(id, _, _)| leaf_ok(*id))
            else {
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
                    // Leaf tiers are computed from the node at read time, so
                    // they are fresh by construction; src_rev proves which bytes.
                    (
                        200,
                        json!({"kind": "leaf", "uri": canon, "id": id, "tier": tier, "tier_name": tier_word(tier), "title": n.title,
                               "text": text, "status": "fresh", "src_rev": hex(&n.leaf_src_rev()), "state": state_str(&n)}),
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
// Tests: property tests are hand-rolled (no proptest dependency; policy).
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::node::{Class, Node};

    pub struct Rng(u64);
    impl Rng {
        pub fn new(s: u64) -> Self {
            Rng(s.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
        }
        pub fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
            &v[(self.next() % v.len() as u64) as usize]
        }
    }

    const WORDS: &[&str] = &[
        "desktop-a",
        "RAM",
        "Resident port",
        "gold v2",
        "",
        "  ",
        "!!!",
        "Ünïcödé façade",
        "日本語のタイトル",
        "a/b/c",
        "..",
        ".",
        "-",
        "augmem — memory",
        "W3-P1 paths+tiers",
        "CON",
        "emoji 🚀 rocket",
        "tab\tand\nnewline",
        "%2F%2E%2E",
    ];
    const NSS: &[&str] = &[
        "project/augmem",
        "project/augmem/handoff",
        "system/conventions",
        "",
        "/",
        "a//b",
        "../etc",
        "Project/augmem",
        "conversation/2026-10",
        "x/y/z/w/v",
    ];

    pub fn rand_node(r: &mut Rng, id: u64) -> Node {
        let t = format!("{} {}", r.pick(WORDS), r.pick(WORDS));
        let ns = r.pick(NSS).to_string();
        let mut n = Node::new(
            id,
            if t.trim().is_empty() { "t".into() } else { t },
            format!("body {id} {}", r.next()),
            ns,
            Class::Memory,
            "agent:test",
            1_800_000_000,
        );
        if r.next() % 7 == 0 {
            n.organization = Some(crate::organization::Scope::new("owner", "augmem").unwrap());
        }
        n
    }

    pub fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "w3p1-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn prop_uri_deterministic_unique_and_parseable() {
        let mut r = Rng::new(7);
        for i in 0..20_000u64 {
            let id = if i % 3 == 0 { r.next() >> 1 } else { i + 1 };
            let n = rand_node(&mut r, id);
            let a = mint_uri(&n);
            let b = mint_uri(&n.clone());
            assert_eq!(a, b, "deterministic");
            assert!(a.starts_with(SCHEME) && !a.ends_with('/'));
            assert!(a.is_ascii(), "{a}");
            assert!(!a[SCHEME.len()..].contains("//"), "no empty segment: {a}");
            assert!(
                !a.split('/').any(|s| s == ".." || s == "."),
                "no dot segment: {a}"
            );
            assert_eq!(leaf_id(&a), Some(id), "id round-trip: {a}");
            assert_eq!(
                parent_dir(&a).unwrap(),
                dir_uri(&scope_of(&n), &n.namespace)
            );
        }
        // UNIQUE: same title + namespace, distinct ids -> distinct uris.
        let mut uris = std::collections::HashSet::new();
        for id in 1..=5000u64 {
            let n = Node::new(id, "same title", "c", "project/same", Class::Memory, "a", 0);
            assert!(uris.insert(mint_uri(&n)));
        }
        for n in [0u64, 1, 35, 36, u64::MAX, 1 << 40] {
            assert_eq!(parse_base36(&base36(n)), Some(n));
        }
    }

    fn build(dir: &std::path::Path, nodes: &[Node]) -> Store {
        let mut st = Store::open_native(dir).unwrap();
        for n in nodes {
            st.put_node(n).unwrap();
        }
        st.commit().unwrap();
        st
    }

    fn opts(mode: Mode) -> Options {
        Options {
            mode,
            dry_run: false,
            verify_nodes_after: true,
        }
    }

    #[test]
    fn prop_uri_stable_under_title_edit_and_resolves_every_alias() {
        let mut r = Rng::new(11);
        let nodes: Vec<Node> = (1..=400u64).map(|i| rand_node(&mut r, i)).collect();
        let d = scratch("title-edit");
        let mut st = build(&d, &nodes);
        rebuild(&mut st, &opts(Mode::Refresh)).unwrap();
        let before = load_leaf_rows(&st);
        // Edit titles of a random half; one edit also moves namespace.
        let mut edited = Vec::new();
        for n in &nodes {
            if r.next() % 2 == 0 {
                let mut m = st.get_node(n.id).unwrap().unwrap();
                m.title = format!("renamed {} {}", r.pick(WORDS), n.id);
                if n.id % 50 == 0 {
                    m.namespace = "project/moved".into();
                }
                st.put_node(&m).unwrap();
                edited.push(m);
            }
        }
        st.commit().unwrap();
        let rep = rebuild(&mut st, &opts(Mode::MarkOnly)).unwrap();
        assert_eq!(rep.leaves_minted, 0, "no uri re-minted after edit");
        let after = load_leaf_rows(&st);
        for n in &nodes {
            assert_eq!(
                before[&n.id].uri, after[&n.id].uri,
                "uri stable for {}",
                n.id
            );
        }
        // Every alias (old minted, new-title minted) resolves to the same id
        // and canonical uri.
        let l = load(&st);
        for m in &edited {
            let fresh_mint = mint_uri(m);
            let (id, canon, alias) = resolve_leaf(&l, &st, &fresh_mint).unwrap();
            assert_eq!(id, m.id);
            assert_eq!(canon, before[&m.id].uri);
            assert_eq!(alias, fresh_mint != canon);
            assert_ne!(
                before[&m.id].src_rev, after[&m.id].src_rev,
                "title is a source: rev moves"
            );
        }
    }

    #[test]
    fn tree_hash_byte_identical_twice_and_across_two_copies() {
        let mut r = Rng::new(23);
        let mut nodes: Vec<Node> = (1..=600u64).map(|i| rand_node(&mut r, i)).collect();
        // a chunk, a superseded row, a withheld row
        nodes[3].parent = Some(1);
        nodes[4].state = State::Superseded { by_id: 6 };
        nodes[5].reach = Reach::Withheld;
        let a = scratch("copy-a");
        let b = scratch("copy-b");
        let mut sa = build(&a, &nodes);
        let mut rev = nodes.clone();
        rev.reverse();
        let mut sb = build(&b, &rev);
        let ra1 = rebuild(&mut sa, &opts(Mode::Refresh)).unwrap();
        let rb1 = rebuild(&mut sb, &opts(Mode::Refresh)).unwrap();
        assert_eq!(ra1.tree_hash, rb1.tree_hash, "two copies");
        assert_eq!(ra1.chunks_skipped, 1);
        let ra2 = rebuild(&mut sa, &opts(Mode::Refresh)).unwrap();
        assert_eq!(ra1.tree_hash, ra2.tree_hash, "twice");
        assert_eq!(ra2.rows_written, 0, "second run writes nothing");
        assert_eq!(persisted_tree_hash(&sa), ra1.tree_hash);
        assert_eq!(persisted_tree_hash(&sb), ra1.tree_hash);
        // dry run on a read-only snapshot agrees too
        let snap = sa.snapshot_path().unwrap();
        let mut ro = Store::open_native_readonly_file(&snap).unwrap();
        let rd = rebuild(
            &mut ro,
            &Options {
                mode: Mode::Refresh,
                dry_run: true,
                verify_nodes_after: false,
            },
        )
        .unwrap();
        assert_eq!(rd.tree_hash, ra1.tree_hash);
    }

    #[test]
    fn leaf_change_marks_parent_and_ancestors_stale_within_one_rebuild() {
        let nodes = vec![
            Node::new(1, "a", "alpha", "p/x/y", Class::Memory, "a", 0),
            Node::new(2, "b", "beta", "p/x/y", Class::Memory, "a", 0),
            Node::new(3, "c", "gamma", "p/z", Class::Memory, "a", 0),
        ];
        let d = scratch("stale");
        let mut st = build(&d, &nodes);
        let r0 = rebuild(&mut st, &opts(Mode::Refresh)).unwrap();
        assert_eq!(r0.status.get("fresh").copied(), Some(r0.dirs));
        let mut m = st.get_node(2).unwrap().unwrap();
        m.content = "beta edited".into();
        st.put_node(&m).unwrap();
        st.commit().unwrap();
        let r1 = rebuild(&mut st, &opts(Mode::MarkOnly)).unwrap();
        let dirs = load_dir_rows(&st);
        assert_eq!(dirs["mx://local/p/x/y/"].status, Status::Stale);
        assert_eq!(dirs["mx://local/p/x/"].status, Status::Stale);
        assert_eq!(dirs["mx://local/p/"].status, Status::Stale);
        assert_eq!(dirs["mx://local/"].status, Status::Stale);
        assert_eq!(
            dirs["mx://local/p/z/"].status,
            Status::Fresh,
            "sibling untouched"
        );
        assert_eq!(r1.newly_stale, 4);
        // and a stale dir is never served as fresh
        let meta = load_meta(&st);
        let stamp = st.change_stamp().unwrap();
        assert_eq!(
            served_status(&dirs["mx://local/p/x/y/"], meta.as_ref(), stamp).0,
            Status::Stale
        );
        // one refresh rebuild makes it fresh again with the new revision
        rebuild(&mut st, &opts(Mode::Refresh)).unwrap();
        let dirs2 = load_dir_rows(&st);
        let y = &dirs2["mx://local/p/x/y/"];
        assert_eq!(y.status, Status::Fresh);
        assert_eq!(y.built_rev.as_deref(), Some(y.src_rev.as_str()));
        assert_ne!(
            y.src_rev,
            dirs["mx://local/p/x/y/"].built_rev.clone().unwrap()
        );
    }

    #[test]
    fn pending_is_never_fresh() {
        let mut r = Rng::new(5);
        let nodes: Vec<Node> = (1..=50u64).map(|i| rand_node(&mut r, i)).collect();
        let d = scratch("pending");
        let mut st = build(&d, &nodes);
        let rep = rebuild(&mut st, &opts(Mode::MarkOnly)).unwrap();
        assert_eq!(rep.status.get("fresh"), None);
        assert_eq!(rep.status.get("pending").copied(), Some(rep.dirs));
        let meta = load_meta(&st);
        let stamp = st.change_stamp().unwrap();
        for row in load_dir_rows(&st).values() {
            assert_eq!(row.status, Status::Pending);
            assert!(row.l0.is_empty() && row.l1.is_empty() && row.built_rev.is_none());
            assert_ne!(served_status(row, meta.as_ref(), stamp).0, Status::Fresh);
        }
        // fresh rows are downgraded (never upgraded) once the store moves
        rebuild(&mut st, &opts(Mode::Refresh)).unwrap();
        let meta = load_meta(&st);
        let rows = load_dir_rows(&st);
        let stamp = st.change_stamp().unwrap();
        assert!(rows
            .values()
            .all(|r| served_status(r, meta.as_ref(), stamp).0 == Status::Fresh));
        st.put_node(&Node::new(
            999,
            "new",
            "new",
            "project/augmem",
            Class::Memory,
            "a",
            0,
        ))
        .unwrap();
        st.commit().unwrap();
        let stamp2 = st.change_stamp().unwrap();
        assert!(rows
            .values()
            .all(|r| served_status(r, meta.as_ref(), stamp2).0 == Status::Stale));
    }

    #[test]
    fn backfill_leaves_nodes_bytes_unchanged_and_counts_damage() {
        let mut r = Rng::new(9);
        let nodes: Vec<Node> = (1..=300u64).map(|i| rand_node(&mut r, i)).collect();
        let d = scratch("nodes-bytes");
        let mut st = build(&d, &nodes);
        // Known damage: three undecodable node records.
        for id in [1000u64, 1001, 1002] {
            st.put_raw("nodes", &id.to_be_bytes(), b"\x00not json")
                .unwrap();
        }
        st.commit().unwrap();
        let (before, keys, _) = nodes_hash(&st).unwrap();
        let rep = rebuild(&mut st, &opts(Mode::Refresh)).unwrap();
        assert_eq!(rep.node_keys, keys);
        assert_eq!(rep.damaged, 3);
        assert_eq!(rep.damaged_sample, vec![1000, 1001, 1002]);
        assert_eq!(rep.nodes_hash_before, before);
        assert_eq!(rep.nodes_hash_after.as_deref(), Some(before.as_str()));
        drop(st);
        // reopened from disk: still identical
        let st2 = Store::open_native(&d).unwrap();
        assert_eq!(nodes_hash(&st2).unwrap().0, before);
        assert_eq!(load_meta(&st2).unwrap().damaged, 3);
    }

    #[test]
    fn wire_routes_serve_tiers_and_honour_status() {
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
                "Gold v2 lives under recall-gold-v2.\nSecond line.",
                "project/augmem/recall",
                Class::Memory,
                "a",
                0,
            ),
        ];
        let d = scratch("wire");
        drop(build(&d, &nodes));
        let m = std::sync::Mutex::new(Store::open_native(&d).unwrap());
        assert_eq!(route(&m, "/ls?uri=mx://local/").0, 409, "not built yet");
        drop(m);
        let mut st = Store::open_native(&d).unwrap();
        rebuild(&mut st, &opts(Mode::Refresh)).unwrap();
        drop(st);
        let m = std::sync::Mutex::new(Store::open_native(&d).unwrap());
        let (c, v) = route(&m, "/ls?uri=mx%3A%2F%2Flocal%2Fproject%2Faugmem%2F");
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["subdirs"].as_array().unwrap().len(), 2);
        assert_eq!(v["status"], "fresh");
        let (c, v) = route(&m, "/ls?uri=mx://local/project/augmem/infra/");
        assert_eq!(c, 200);
        let u = v["leaves"][0]["uri"].as_str().unwrap().to_string();
        assert_eq!(u, "mx://local/project/augmem/infra/resident-port-1");
        let (c, v) = route(&m, &format!("/abstract?uri={u}"));
        assert_eq!(c, 200);
        assert_eq!(v["text"], "Resident listens on 7162.");
        let (_, v) = route(&m, &format!("/read?uri={u}&tier=2"));
        assert_eq!(v["text"], "Resident listens on 7162. It is isolated.");
        let (c, v) = route(&m, "/overview?uri=mx://local/project/augmem/");
        assert_eq!(c, 200);
        assert!(v["text"].as_str().unwrap().contains("infra/"), "{v}");
        assert_eq!(v["status"], "fresh");
        let (_, v) = route(&m, "/find?uri=mx://local/anything/else/whatever-title-1");
        assert_eq!(v["id"], 1);
        assert_eq!(v["uri"], u);
        assert_eq!(v["alias"], true);
        let (_, v) = route(&m, "/find?id=2");
        assert_eq!(v["uri"], "mx://local/project/augmem/recall/gold-v2-path-2");
        let (c, v) = route(&m, "/tree?uri=mx://local/&depth=3");
        assert_eq!(c, 200);
        assert_eq!(v["tree"]["items"], 2);
        // a save after the build: everything served stale, never fresh
        {
            let mut s = m.lock().unwrap();
            s.put_node(&Node::new(
                3,
                "late",
                "late",
                "project/augmem/infra",
                Class::Memory,
                "a",
                0,
            ))
            .unwrap();
            s.commit().unwrap();
        }
        let (_, v) = route(&m, "/overview?uri=mx://local/project/augmem/");
        assert_eq!(v["status"], "stale");
        let (_, v) = route(
            &m,
            "/read?uri=mx://local/project/augmem/infra/late-3&tier=0",
        );
        assert_eq!(
            v["id"], 3,
            "leaf written after the build still resolves: {v}"
        );
    }
}

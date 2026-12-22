//! W3-P2 TYPED BI-TEMPORAL EDGES.
//!
//! MASTER-ARCHITECTURE W3-P2 (+ memory rows "fact-level bi-temporal edges" and
//! "dedup cascade"). Clean-room: the IDEAS -- an edge carries two time axes
//! (`valid_at`/`invalid_at` = when the fact held in the world, `created_at`/
//! `expired_at` = when this system believed it), contradictions invalidate
//! old edges instead of deleting them, episodes are evidence, and name
//! resolution runs exact-when-unique -> entropy gate -> MinHash 0.9 -> model
//! last -- are credited to Graphiti. No Graphiti code or identifiers are
//! reproduced.
//!
//! THE CONTRACT
//!
//! * DERIVED ONLY. Nothing here writes the `nodes` table. Rows live in side
//!   tables (`edges`, `edges_adj`, `edges_meta`, `edge_proposals`); rollback is
//!   "unset the flags, ignore (move aside) these tables". Every pre-W3-P2 reader
//!   is unaffected.
//! * STRUCTURAL edges mirror the five node fields `superseded_by`,
//!   `derived_from` (one edge per element), `consolidated_into`, `parent`,
//!   `twin_of` EXACTLY: structural edge count == sum of those fields over every
//!   decodable node (gate). They are never proposed, only mirrored.
//! * NON-STRUCTURAL edges (`supersedes` from the owner audit log / applied
//!   proposals, `links_to` from `[[wikilinks]]` in content, `mentions` from
//!   explicit `node 123` / `mx:123` references) always carry >= 1 evidence id.
//! * NOTHING IS DELETED. A rebuild that no longer derives an edge stamps its
//!   `expired_at`; a reverted supersede gets `invalid_at` + `expired_at`.
//! * PROPOSE, NEVER APPLY. `POST /link` and the recall correction pass only
//!   stage rows in `edge_proposals`. A proposal that would close a cycle in an
//!   acyclic relation family is refused (409 `cycle`).
//! * FLAGS. Routes (`GET /edges/{id}`, `GET /edges/status`,
//!   `GET /edges/proposals`, `POST /link`) exist only with `SUBSTRATE_EDGES=1`.
//!   The edge-seeded prior lane exists only with `SUBSTRATE_EDGES_LANE=1`
//!   (unset/0 = the index never loads it: bit-identical ranking). Correction
//!   proposals are persisted only with `SUBSTRATE_EDGE_PROPOSALS=1`.

use crate::node::{Class, Node, State};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

pub const TABLE: &str = "edges";
pub const ADJ: &str = "edges_adj";
pub const META: &str = "edges_meta";
pub const META_KEY: &[u8] = b"state";
pub const PROPOSALS: &str = "edge_proposals";
pub const ROUTE_FLAG: &str = "SUBSTRATE_EDGES";
pub const LANE_FLAG: &str = "SUBSTRATE_EDGES_LANE";
pub const LANE_W_ENV: &str = "SUBSTRATE_EDGES_LANE_W";
pub const LANE_SEEDS_ENV: &str = "SUBSTRATE_EDGES_LANE_SEEDS";
pub const PROPOSE_FLAG: &str = "SUBSTRATE_EDGE_PROPOSALS";

pub const STRUCTURAL: &[&str] = &[
    "superseded_by",
    "derived_from",
    "consolidated_into",
    "parent",
    "twin_of",
];
pub const SUPERSEDES: &str = "supersedes";
pub const LINKS_TO: &str = "links_to";
pub const MENTIONS: &str = "mentions";
/// Relations `POST /link` may propose. Structural relations are refused there:
/// they mirror node fields and change only through their own routes.
pub const PROPOSABLE: &[&str] = &[
    "supersedes",
    "links_to",
    "mentions",
    "relates_to",
    "supports",
    "contradicts",
    "refines",
    "depends_on",
    "part_of",
];
const MAX_EVIDENCE: usize = 64;
const DEFAULT_LANE_W: f64 = 0.5;
const DEFAULT_LANE_SEEDS: usize = 3;
const LANE_MAX_NEIGHBOURS: usize = 16;

thread_local! {
    static ROUTE_OVERRIDE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

fn env_on(k: &str) -> bool {
    std::env::var(k).map(|v| v.trim() == "1").unwrap_or(false)
}

pub fn routes_enabled() -> bool {
    if let Some(v) = ROUTE_OVERRIDE.with(|c| c.get()) {
        return v;
    }
    env_on(ROUTE_FLAG)
}

#[cfg(test)]
pub fn set_route_override(v: Option<bool>) {
    ROUTE_OVERRIDE.with(|c| c.set(v));
}

pub fn lane_enabled() -> bool {
    env_on(LANE_FLAG)
}

pub fn propose_enabled() -> bool {
    env_on(PROPOSE_FLAG)
}

pub fn is_structural(rel: &str) -> bool {
    STRUCTURAL.contains(&rel)
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Edge {
    pub id: u64,
    pub src: u64,
    pub rel: String,
    pub dst: u64,
    pub structural: bool,
    /// Valid time: when the relation started / stopped holding.
    pub valid_at: i64,
    #[serde(default)]
    pub invalid_at: Option<i64>,
    /// Transaction time: when the system recorded / stopped believing it.
    pub created_at: i64,
    #[serde(default)]
    pub expired_at: Option<i64>,
    /// Node ids that evidence the relation (episodes). Empty only for
    /// structural mirrors, whose evidence is the field itself.
    #[serde(default)]
    pub evidence_ids: Vec<u64>,
    /// field:<name>[#i] | wikilink | mention | audit:<id> | proposal:<id>
    pub origin: String,
    /// wikilink resolution step (id | exact | exact_same_ns | minhash)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
}

impl Edge {
    pub fn current(&self) -> bool {
        self.expired_at.is_none() && self.invalid_at.is_none()
    }
    /// Valid-time filter: held at `t`.
    pub fn valid_at_time(&self, t: i64) -> bool {
        self.valid_at <= t && self.invalid_at.is_none_or(|i| i > t)
    }
    /// Transaction-time filter: believed at `t`.
    pub fn known_at_time(&self, t: i64) -> bool {
        self.created_at <= t && self.expired_at.is_none_or(|e| e > t)
    }
}

/// Deterministic edge id: same (src, rel, dst, origin) -> same id on every
/// rebuild and every host.
pub fn edge_id(src: u64, rel: &str, dst: u64, origin: &str) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(b"w3p2-edge-v1\0");
    h.update(&src.to_be_bytes());
    h.update(rel.as_bytes());
    h.update(b"\0");
    h.update(&dst.to_be_bytes());
    h.update(origin.as_bytes());
    u64::from_be_bytes(h.finalize().as_bytes()[..8].try_into().unwrap())
}

pub fn proposal_id(src: u64, rel: &str, dst: u64) -> u64 {
    edge_id(src, rel, dst, "proposal")
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct EdgeProposal {
    pub id: u64,
    pub src: u64,
    pub rel: String,
    pub dst: u64,
    pub evidence_ids: Vec<u64>,
    pub actor: String,
    #[serde(default)]
    pub reason: String,
    /// link | recall_adjust:correction
    pub source: String,
    /// pending (proposals are never applied by this module)
    pub state: String,
    pub created_at: i64,
    #[serde(default)]
    pub valid_at: Option<i64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Meta {
    pub version: u32,
    pub built_stamp: u64,
    pub built_at: i64,
    pub edges_total: u64,
    pub edges_current: u64,
    pub structural_edges: u64,
    pub structural_field_sum: u64,
    pub by_rel: BTreeMap<String, u64>,
    pub non_structural_without_evidence: u64,
    pub damaged: u64,
}

// ---------------------------------------------------------------------------
// Relation families (cycle rule)
// ---------------------------------------------------------------------------

/// Acyclic families. Returns (family, from, to) as an arc in the family's
/// canonical direction, or None for relations that may legitimately cycle
/// (links_to, mentions, relates_to, supports, contradicts, twin_of).
pub fn family_arc(src: u64, rel: &str, dst: u64) -> Option<(&'static str, u64, u64)> {
    match rel {
        // older -> newer
        "superseded_by" => Some(("supersession", src, dst)),
        "supersedes" => Some(("supersession", dst, src)),
        // episode -> gist
        "derived_from" => Some(("derivation", dst, src)),
        "consolidated_into" => Some(("derivation", src, dst)),
        "parent" => Some(("parent", src, dst)),
        "refines" => Some(("refines", src, dst)),
        "part_of" => Some(("part_of", src, dst)),
        "depends_on" => Some(("depends_on", src, dst)),
        _ => None,
    }
}

/// In-memory family graph for cycle checks.
#[derive(Default)]
pub struct FamilyGraph {
    out: HashMap<&'static str, HashMap<u64, Vec<u64>>>,
}

impl FamilyGraph {
    pub fn add(&mut self, fam: &'static str, a: u64, b: u64) {
        self.out
            .entry(fam)
            .or_default()
            .entry(a)
            .or_default()
            .push(b);
    }
    /// Does `from` reach `to` in family `fam`? (bounded BFS)
    pub fn reaches(&self, fam: &str, from: u64, to: u64) -> bool {
        if from == to {
            return true;
        }
        let Some(g) = self.out.get(fam) else {
            return false;
        };
        let mut seen = HashSet::new();
        let mut q = VecDeque::from([from]);
        while let Some(x) = q.pop_front() {
            if x == to {
                return true;
            }
            if !seen.insert(x) || seen.len() > 200_000 {
                continue;
            }
            if let Some(ns) = g.get(&x) {
                q.extend(ns.iter().copied());
            }
        }
        false
    }
    /// Adding arc a->b closes a cycle iff b already reaches a (or a == b).
    pub fn would_cycle(&self, fam: &str, a: u64, b: u64) -> bool {
        a == b || self.reaches(fam, b, a)
    }
}

// ---------------------------------------------------------------------------
// Content extraction
// ---------------------------------------------------------------------------

/// `[[target]]`, `[[target|alias]]`, `[[target#heading]]` -> target, per line.
pub fn wikilinks(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in content.lines() {
        let mut rest = line;
        while let Some(a) = rest.find("[[") {
            let after = &rest[a + 2..];
            let Some(b) = after.find("]]") else { break };
            let inner = &after[..b];
            rest = &after[b + 2..];
            if inner.is_empty() || inner.len() > 200 || inner.contains('[') {
                continue;
            }
            let t = inner.split('|').next().unwrap_or("");
            let t = t.split('#').next().unwrap_or("").trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
        }
    }
    out
}

/// Explicit id references: `node 123`, `nodes #1234`, `node:1234`, `node_id=1234`,
/// `mx:1234`. At least 4 digits, word-bounded on both sides.
pub fn mentioned_ids(content: &str) -> Vec<u64> {
    let b = content.as_bytes();
    let lower: Vec<u8> = b.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut out = Vec::new();
    let mut i = 0;
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    while i < lower.len() {
        let (pat_len, ok) = if lower[i..].starts_with(b"node") {
            (4, i == 0 || !word(lower[i - 1]))
        } else if lower[i..].starts_with(b"mx:") {
            (3, i == 0 || !word(lower[i - 1]))
        } else {
            (0, false)
        };
        if !ok {
            i += 1;
            continue;
        }
        let mut j = i + pat_len;
        if pat_len == 4 {
            if lower[j..].starts_with(b"s") {
                j += 1;
            } else if lower[j..].starts_with(b"_id") {
                j += 3;
            }
            let mut sep = 0;
            while j < lower.len() && sep < 3 && matches!(lower[j], b' ' | b'#' | b':' | b'=') {
                j += 1;
                sep += 1;
            }
            if sep == 0 {
                i += pat_len;
                continue;
            }
        }
        let d0 = j;
        while j < lower.len() && lower[j].is_ascii_digit() {
            j += 1;
        }
        let nd = j - d0;
        let bounded = j >= lower.len() || !word(lower[j]);
        if (4..=12).contains(&nd) && bounded {
            if let Ok(v) = std::str::from_utf8(&b[d0..j]).unwrap_or("").parse::<u64>() {
                out.push(v);
            }
        }
        i = j.max(i + 1);
    }
    out
}

pub fn norm_name(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Shannon entropy (bits/char) of a normalized name.
pub fn name_entropy(s: &str) -> f64 {
    let chars: Vec<char> = s.chars().filter(|c| !c.is_whitespace()).collect();
    if chars.is_empty() {
        return 0.0;
    }
    let mut m: HashMap<char, usize> = HashMap::new();
    for c in &chars {
        *m.entry(*c).or_default() += 1;
    }
    let n = chars.len() as f64;
    m.values()
        .map(|&k| {
            let p = k as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Entropy gate: short or low-entropy names never go to fuzzy resolution.
pub fn passes_entropy_gate(name: &str) -> bool {
    let n = norm_name(name);
    let len = n.chars().filter(|c| !c.is_whitespace()).count();
    let toks = n.split_whitespace().count();
    !(len < 6 && toks < 2) && name_entropy(&n) >= 1.5
}

fn shingles(s: &str) -> BTreeSet<u64> {
    let n: Vec<char> = norm_name(s)
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ')
        .collect();
    let mut out = BTreeSet::new();
    if n.len() < 3 {
        return out;
    }
    for w in n.windows(3) {
        let t: String = w.iter().collect();
        out.insert(u64::from_be_bytes(
            blake3::hash(t.as_bytes()).as_bytes()[..8]
                .try_into()
                .unwrap(),
        ));
    }
    out
}

const MH_PERMS: usize = 32;
const MH_BAND: usize = 4;

fn minhash(sh: &BTreeSet<u64>) -> [u64; MH_PERMS] {
    let mut sig = [u64::MAX; MH_PERMS];
    for &x in sh {
        for (k, s) in sig.iter_mut().enumerate() {
            // splitmix-style per-permutation mix
            let mut z = x ^ (0x9E37_79B9_7F4A_7C15u64.wrapping_mul(k as u64 + 1));
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            if z < *s {
                *s = z;
            }
        }
    }
    sig
}

fn jaccard_exact(a: &BTreeSet<u64>, b: &BTreeSet<u64>) -> f64 {
    let i = a.intersection(b).count();
    let u = a.len() + b.len() - i;
    if u == 0 {
        0.0
    } else {
        i as f64 / u as f64
    }
}

/// Slug key used for path-style names: lowercase, every run of
/// non-alphanumerics -> one `-` (so `feedback_no_shortcuts`,
/// `feedback-no-shortcuts` and `Feedback no shortcuts` meet).
pub fn slug_key(s: &str) -> String {
    let mut o = String::new();
    let mut dash = false;
    for c in s.chars() {
        if c.is_alphanumeric() {
            o.extend(c.to_lowercase());
            dash = false;
        } else if !dash && !o.is_empty() {
            o.push('-');
            dash = true;
        }
    }
    while o.ends_with('-') {
        o.pop();
    }
    o
}

fn path_key(s: &str) -> String {
    s.split('/')
        .map(slug_key)
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// A namespace directory: how many (non-chunk, non-secret) nodes live at or
/// under it, and its deterministic representative (lowest live id, else lowest id).
#[derive(Default, Clone)]
struct DirInfo {
    count: u64,
    first_live: Option<u64>,
    first: Option<u64>,
}

/// A wikilink may name a document that was split into parts (`doc/p1..p4`);
/// such a directory resolves to its first part. Larger directories are too
/// broad to stand for one note and stay unresolved.
const DIR_FIRST_MAX: u64 = 16;

/// The resolution cascade over node titles and namespace paths.
pub struct Resolver {
    by_name: HashMap<String, Vec<u64>>,
    ns_of: HashMap<u64, String>,
    exists: HashSet<u64>,
    names: Vec<(u64, String)>,
    dirs: HashMap<String, DirInfo>,
    leaf_dirs: HashMap<String, BTreeSet<String>>,
    lsh: Option<(HashMap<(usize, Vec<u64>), Vec<usize>>, Vec<BTreeSet<u64>>)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Resolved {
    Id(u64, &'static str),
    Ambiguous(usize),
    LowEntropy,
    Unresolved,
}

impl Resolver {
    pub fn new() -> Self {
        Resolver {
            by_name: HashMap::new(),
            ns_of: HashMap::new(),
            exists: HashSet::new(),
            names: Vec::new(),
            dirs: HashMap::new(),
            leaf_dirs: HashMap::new(),
            lsh: None,
        }
    }
    pub fn add(&mut self, n: &Node) {
        self.exists.insert(n.id);
        if n.parent.is_some() || n.class == Class::Secret {
            return;
        }
        let t = norm_name(&n.title);
        if !t.is_empty() {
            self.by_name.entry(t.clone()).or_default().push(n.id);
            let sk = slug_key(&t);
            if !sk.is_empty() && sk != t {
                self.by_name.entry(sk).or_default().push(n.id);
            }
            self.names.push((n.id, t));
        }
        self.ns_of.insert(n.id, n.namespace.clone());
        let live = n.state == State::Live;
        let segs: Vec<String> = n
            .namespace
            .split('/')
            .map(slug_key)
            .filter(|x| !x.is_empty())
            .collect();
        let mut dir = String::new();
        for seg in &segs {
            if !dir.is_empty() {
                dir.push('/');
            }
            dir.push_str(seg);
            let d = self.dirs.entry(dir.clone()).or_default();
            d.count += 1;
            if d.first.is_none_or(|f| n.id < f) {
                d.first = Some(n.id);
            }
            if live && d.first_live.is_none_or(|f| n.id < f) {
                d.first_live = Some(n.id);
            }
            self.leaf_dirs
                .entry(seg.clone())
                .or_default()
                .insert(dir.clone());
        }
    }
    pub fn exists(&self, id: u64) -> bool {
        self.exists.contains(&id)
    }
    fn pick_dir(&self, dir: &str) -> Option<Resolved> {
        let d = self.dirs.get(dir)?;
        let id = d.first_live.or(d.first)?;
        Some(match d.count {
            1 => Resolved::Id(id, "ns"),
            c if c <= DIR_FIRST_MAX => Resolved::Id(id, "ns_dir_first"),
            c => Resolved::Ambiguous(c as usize),
        })
    }
    fn build_lsh(&mut self) {
        if self.lsh.is_some() {
            return;
        }
        let mut buckets: HashMap<(usize, Vec<u64>), Vec<usize>> = HashMap::new();
        let mut shs = Vec::with_capacity(self.names.len());
        for (i, (_, t)) in self.names.iter().enumerate() {
            let sh = shingles(t);
            if passes_entropy_gate(t) && !sh.is_empty() {
                let sig = minhash(&sh);
                for b in 0..MH_PERMS / MH_BAND {
                    buckets
                        .entry((b, sig[b * MH_BAND..(b + 1) * MH_BAND].to_vec()))
                        .or_default()
                        .push(i);
                }
            }
            shs.push(sh);
        }
        self.lsh = Some((buckets, shs));
    }
    /// id form -> exact title (unique, else same-namespace tie-break) ->
    /// exact namespace path -> [entropy gate] -> unique namespace leaf ->
    /// MinHash >= 0.9 unique best over titles -> (model: not run here).
    pub fn resolve(&mut self, target: &str, src_ns: &str) -> Resolved {
        // a W3-P5 note name / explicit id form: `slug-123`, `mx:123`, `node:123`
        let t = target.trim();
        let id_part = t
            .strip_prefix("mx:")
            .or_else(|| t.strip_prefix("node:"))
            .unwrap_or_else(|| t.rsplit('-').next().unwrap_or(""));
        if let Ok(id) = id_part.parse::<u64>() {
            if self.exists(id) && (t.contains('-') || t.contains(':')) {
                return Resolved::Id(id, "id");
            }
        }
        let n = norm_name(t);
        let leaf = n.rsplit('/').next().unwrap_or(&n).to_string();
        let mut ambiguous: Option<usize> = None;
        for key in [n.clone(), leaf.clone(), slug_key(&n)] {
            if let Some(ids) = self.by_name.get(&key) {
                if ids.len() == 1 {
                    return Resolved::Id(ids[0], "exact");
                }
                let same: Vec<u64> = ids
                    .iter()
                    .copied()
                    .filter(|i| self.ns_of.get(i).map(|s| s.as_str()) == Some(src_ns))
                    .collect();
                if same.len() == 1 {
                    return Resolved::Id(same[0], "exact_same_ns");
                }
                ambiguous = Some(ambiguous.unwrap_or(0).max(ids.len()));
            }
        }
        // the name is a namespace path (`personal/owner/attribution/byline`)
        let pk = path_key(&n);
        if pk.contains('/') {
            match self.pick_dir(&pk) {
                Some(Resolved::Id(id, how)) => {
                    return Resolved::Id(id, if how == "ns" { "ns_path" } else { how })
                }
                Some(Resolved::Ambiguous(c)) => ambiguous = Some(c),
                _ => {}
            }
        }
        if !passes_entropy_gate(&n) {
            return match ambiguous {
                Some(c) => Resolved::Ambiguous(c),
                None => Resolved::LowEntropy,
            };
        }
        // the name is a namespace leaf (`feedback-no-shortcuts` -> meta/feedback/feedback_no_shortcuts)
        let lk = slug_key(&leaf);
        if let Some(ds) = self.leaf_dirs.get(&lk) {
            // nested dirs of one document collapse to the shallowest
            let top: Vec<&String> = ds
                .iter()
                .filter(|d| {
                    !ds.iter()
                        .any(|o| o != *d && d.starts_with(&format!("{o}/")))
                })
                .collect();
            if top.len() == 1 {
                match self.pick_dir(top[0]) {
                    Some(Resolved::Id(id, how)) => {
                        return Resolved::Id(id, if how == "ns" { "ns_leaf" } else { how })
                    }
                    Some(Resolved::Ambiguous(c)) => ambiguous = Some(c),
                    _ => {}
                }
            } else {
                ambiguous = Some(top.len());
            }
        }
        if let Some(c) = ambiguous {
            return Resolved::Ambiguous(c);
        }
        self.build_lsh();
        let (buckets, shs) = self.lsh.as_ref().unwrap();
        let sh = shingles(&n);
        if sh.is_empty() {
            return Resolved::Unresolved;
        }
        let sig = minhash(&sh);
        let mut cands: BTreeSet<usize> = BTreeSet::new();
        for b in 0..MH_PERMS / MH_BAND {
            if let Some(v) = buckets.get(&(b, sig[b * MH_BAND..(b + 1) * MH_BAND].to_vec())) {
                cands.extend(v.iter().copied());
            }
        }
        let mut best: Vec<(f64, u64)> = cands
            .into_iter()
            .map(|i| (jaccard_exact(&sh, &shs[i]), self.names[i].0))
            .filter(|(j, _)| *j >= 0.9)
            .collect();
        best.sort_by(|a, b| match (a.0.is_finite(), b.0.is_finite()) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => a.1.cmp(&b.1),
            (true, true) => b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)),
        });
        match best.as_slice() {
            [] => Resolved::Unresolved,
            [(_, id)] => Resolved::Id(*id, "minhash"),
            [(j0, id), (j1, _), ..] if j0 > j1 => Resolved::Id(*id, "minhash"),
            _ => Resolved::Ambiguous(best.len()),
        }
    }
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Backfill / compute
// ---------------------------------------------------------------------------

#[derive(Serialize, Debug, Default, Clone)]
pub struct Report {
    pub dry_run: bool,
    pub node_keys: u64,
    pub readable: u64,
    pub damaged: u64,
    pub damaged_sample: Vec<u64>,
    /// sum over decodable nodes of the five structural fields (derived_from by length)
    pub structural_field_sum: u64,
    pub structural_field_counts: BTreeMap<String, u64>,
    pub structural_edges: u64,
    pub structural_self_loops: u64,
    pub structural_dangling: u64,
    pub edges_total: u64,
    pub edges_current: u64,
    pub by_rel: BTreeMap<String, u64>,
    pub non_structural_without_evidence: u64,
    pub wikilinks_found: u64,
    pub wikilinks_resolved: BTreeMap<String, u64>,
    pub wikilinks_ambiguous: u64,
    pub wikilinks_low_entropy: u64,
    /// would go to a model in the cascade's last step; none is run here
    pub wikilinks_unresolved_llm_needed: u64,
    pub wikilinks_self: u64,
    pub mentions_found: u64,
    pub mentions_resolved: u64,
    pub audit_rows: u64,
    pub audit_supersedes: u64,
    pub audit_reverted: u64,
    pub proposals_applied_supersedes: u64,
    pub cycles_rejected: u64,
    pub rows_written: u64,
    pub rows_unchanged: u64,
    pub rows_expired: u64,
    pub adj_rows_written: u64,
    pub gate_structural_count_equal: bool,
    pub gate_evidence_every_non_structural: bool,
    pub nodes_hash_before: Option<String>,
    pub nodes_hash_after: Option<String>,
    pub built_stamp: u64,
    pub elapsed_s: f64,
}

pub struct Computed {
    pub edges: BTreeMap<u64, Edge>,
    pub report: Report,
}

fn push_edge(m: &mut BTreeMap<u64, Edge>, e: Edge) -> bool {
    if m.contains_key(&e.id) {
        return false;
    }
    m.insert(e.id, e);
    true
}

/// Derive every edge from a store, read-only. Deterministic: no clocks, no
/// randomness; times come from node and audit rows.
pub fn compute(store: &Store) -> Result<Computed, String> {
    let mut rep = Report::default();
    let ids = store.node_ids().map_err(|e| e.to_string())?;
    rep.node_keys = ids.len() as u64;
    let mut created: HashMap<u64, i64> = HashMap::with_capacity(ids.len());
    let mut resolver = Resolver::new();
    // pass 1: decode, structural mirror, resolver
    let mut nodes_meta: Vec<(u64, i64, Option<i64>, String, bool)> = Vec::new();
    let mut edges: BTreeMap<u64, Edge> = BTreeMap::new();
    let mut fam = FamilyGraph::default();
    let mut scan_ids: Vec<u64> = Vec::new();
    for id in &ids {
        let raw = match store.get_raw("nodes", &id.to_be_bytes()) {
            Ok(Some(v)) => v,
            _ => {
                rep.damaged += 1;
                if rep.damaged_sample.len() < 20 {
                    rep.damaged_sample.push(*id);
                }
                continue;
            }
        };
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
        created.insert(n.id, n.created_at);
        resolver.add(&n);
        let mut fields: Vec<(&'static str, u64, usize)> = Vec::new();
        if let Some(t) = n.superseded_by {
            fields.push(("superseded_by", t, 0));
        }
        for (i, d) in n.derived_from.iter().enumerate() {
            fields.push(("derived_from", *d, i));
        }
        if let Some(t) = n.consolidated_into {
            fields.push(("consolidated_into", t, 0));
        }
        if let Some(t) = n.parent {
            fields.push(("parent", t, 0));
        }
        if let Some(t) = n.twin_of {
            fields.push(("twin_of", t, 0));
        }
        for (rel, dst, i) in fields {
            rep.structural_field_sum += 1;
            *rep.structural_field_counts
                .entry(rel.to_string())
                .or_default() += 1;
            if dst == n.id {
                rep.structural_self_loops += 1;
            }
            let origin = if rel == "derived_from" {
                format!("field:{rel}#{i}")
            } else {
                format!("field:{rel}")
            };
            let valid_at = if rel == "superseded_by" {
                n.valid_to.unwrap_or(n.created_at)
            } else {
                n.created_at
            };
            let e = Edge {
                id: edge_id(n.id, rel, dst, &origin),
                src: n.id,
                rel: rel.to_string(),
                dst,
                structural: true,
                valid_at,
                invalid_at: None,
                created_at: valid_at,
                expired_at: None,
                evidence_ids: vec![],
                origin,
                resolution: None,
            };
            push_edge(&mut edges, e);
            if let Some((f, a, b)) = family_arc(n.id, rel, dst) {
                fam.add(f, a, b);
            }
        }
        let scan = n.class != Class::Secret
            && n.parent.is_none()
            && (n.content.contains("[[") || mentioned_any(&n.content));
        if scan {
            scan_ids.push(n.id);
        }
        let invalid = match n.state {
            State::Live => None,
            _ => n.valid_to,
        };
        nodes_meta.push((n.id, n.created_at, invalid, n.namespace.clone(), scan));
    }
    // structural dangling = target not decodable (kept: the mirror is exact)
    for e in edges.values() {
        if !created.contains_key(&e.dst) {
            rep.structural_dangling += 1;
        }
    }
    rep.structural_edges = edges.len() as u64;

    // pass 2: content edges (wikilinks, mentions) for nodes flagged in pass 1
    let meta_of: HashMap<u64, (i64, Option<i64>, String)> = nodes_meta
        .into_iter()
        .filter(|m| m.4)
        .map(|(id, c, inv, ns, _)| (id, (c, inv, ns)))
        .collect();
    for id in &scan_ids {
        let Some(n) = store.get_node(*id).ok().flatten() else {
            continue;
        };
        let (c_at, inv, ns) =
            meta_of
                .get(id)
                .cloned()
                .unwrap_or((n.created_at, None, n.namespace.clone()));
        let mut seen_dst: HashSet<(u64, &'static str)> = HashSet::new();
        for t in wikilinks(&n.content) {
            rep.wikilinks_found += 1;
            match resolver.resolve(&t, &ns) {
                Resolved::Id(dst, how) => {
                    if dst == n.id {
                        rep.wikilinks_self += 1;
                        continue;
                    }
                    *rep.wikilinks_resolved.entry(how.to_string()).or_default() += 1;
                    if seen_dst.insert((dst, LINKS_TO)) {
                        push_edge(
                            &mut edges,
                            Edge {
                                id: edge_id(n.id, LINKS_TO, dst, "wikilink"),
                                src: n.id,
                                rel: LINKS_TO.into(),
                                dst,
                                structural: false,
                                valid_at: c_at,
                                invalid_at: inv,
                                created_at: c_at,
                                expired_at: None,
                                evidence_ids: vec![n.id],
                                origin: "wikilink".into(),
                                resolution: Some(how.to_string()),
                            },
                        );
                    }
                }
                Resolved::Ambiguous(_) => rep.wikilinks_ambiguous += 1,
                Resolved::LowEntropy => rep.wikilinks_low_entropy += 1,
                Resolved::Unresolved => rep.wikilinks_unresolved_llm_needed += 1,
            }
        }
        for dst in mentioned_ids(&n.content) {
            rep.mentions_found += 1;
            if dst == n.id || !resolver.exists(dst) {
                continue;
            }
            rep.mentions_resolved += 1;
            if seen_dst.insert((dst, MENTIONS)) {
                push_edge(
                    &mut edges,
                    Edge {
                        id: edge_id(n.id, MENTIONS, dst, "mention"),
                        src: n.id,
                        rel: MENTIONS.into(),
                        dst,
                        structural: false,
                        valid_at: c_at,
                        invalid_at: inv,
                        created_at: c_at,
                        expired_at: None,
                        evidence_ids: vec![n.id],
                        origin: "mention".into(),
                        resolution: None,
                    },
                );
            }
        }
    }

    // pass 3: supersedes from the approval-v2 audit log (+ applied proposals)
    let audit = crate::owner::all_audit(store).unwrap_or_default();
    rep.audit_rows = audit.len() as u64;
    let revert_ts: HashMap<u64, i64> = audit
        .iter()
        .filter(|r| r.kind == "revert")
        .filter_map(|r| r.reverts.map(|a| (a, r.ts)))
        .collect();
    let mut audited_pairs: HashSet<(u64, u64)> = HashSet::new();
    for r in &audit {
        if r.kind != "supersede" {
            continue;
        }
        let (Some(old), Some(new)) = (r.node_id, r.new_id) else {
            continue;
        };
        audited_pairs.insert((new, old));
        let reverted = revert_ts.get(&r.id).copied();
        let current = reverted.is_none();
        if current {
            if let Some((f, a, b)) = family_arc(new, SUPERSEDES, old) {
                // the structural superseded_by already carries this exact arc
                let mirrored =
                    edges.contains_key(&edge_id(old, "superseded_by", new, "field:superseded_by"));
                if !mirrored && fam.would_cycle(f, a, b) {
                    rep.cycles_rejected += 1;
                    continue;
                }
                if !mirrored {
                    fam.add(f, a, b);
                }
            }
        }
        let mut ev: Vec<u64> = r.evidence_ids.clone();
        if ev.is_empty() {
            ev.push(new);
        }
        ev.truncate(MAX_EVIDENCE);
        rep.audit_supersedes += 1;
        if reverted.is_some() {
            rep.audit_reverted += 1;
        }
        let origin = format!("audit:{}", r.id);
        push_edge(
            &mut edges,
            Edge {
                id: edge_id(new, SUPERSEDES, old, &origin),
                src: new,
                rel: SUPERSEDES.into(),
                dst: old,
                structural: false,
                valid_at: r.ts,
                invalid_at: reverted,
                created_at: r.ts,
                expired_at: reverted,
                evidence_ids: ev,
                origin,
                resolution: None,
            },
        );
    }
    if let Ok(props) = crate::supersede::all_proposals(store) {
        let mut props = props;
        props.sort_by(|a, b| a.id.cmp(&b.id));
        for p in props {
            if p.state != "applied" || audited_pairs.contains(&(p.new_id, p.old_id)) {
                continue;
            }
            let ts = p.decided_at.unwrap_or(p.created_at);
            if let Some((f, a, b)) = family_arc(p.new_id, SUPERSEDES, p.old_id) {
                let mirrored = edges.contains_key(&edge_id(
                    p.old_id,
                    "superseded_by",
                    p.new_id,
                    "field:superseded_by",
                ));
                if !mirrored && fam.would_cycle(f, a, b) {
                    rep.cycles_rejected += 1;
                    continue;
                }
                if !mirrored {
                    fam.add(f, a, b);
                }
            }
            rep.proposals_applied_supersedes += 1;
            let origin = format!("proposal:{}", p.id);
            push_edge(
                &mut edges,
                Edge {
                    id: edge_id(p.new_id, SUPERSEDES, p.old_id, &origin),
                    src: p.new_id,
                    rel: SUPERSEDES.into(),
                    dst: p.old_id,
                    structural: false,
                    valid_at: ts,
                    invalid_at: None,
                    created_at: ts,
                    expired_at: None,
                    evidence_ids: vec![p.new_id],
                    origin,
                    resolution: None,
                },
            );
        }
    }

    finish_counts(&mut rep, &edges);
    Ok(Computed { edges, report: rep })
}

fn mentioned_any(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    (l.contains("node") || l.contains("mx:")) && !mentioned_ids(s).is_empty()
}

fn finish_counts(rep: &mut Report, edges: &BTreeMap<u64, Edge>) {
    rep.edges_total = edges.len() as u64;
    rep.edges_current = edges.values().filter(|e| e.current()).count() as u64;
    rep.by_rel.clear();
    rep.non_structural_without_evidence = 0;
    for e in edges.values() {
        *rep.by_rel.entry(e.rel.clone()).or_default() += 1;
        if !e.structural && e.evidence_ids.is_empty() {
            rep.non_structural_without_evidence += 1;
        }
    }
    rep.structural_edges = edges.values().filter(|e| e.structural).count() as u64;
    rep.gate_structural_count_equal = rep.structural_edges == rep.structural_field_sum;
    rep.gate_evidence_every_non_structural = rep.non_structural_without_evidence == 0;
}

fn load_rows(store: &Store) -> BTreeMap<u64, Vec<u8>> {
    let mut m = BTreeMap::new();
    let _ = store.for_each_raw(TABLE, &mut |k, v| {
        if k.len() == 8 {
            m.insert(u64::from_be_bytes(k.try_into().unwrap()), v.to_vec());
        }
        true
    });
    m
}

fn enc_ids(v: &[u64]) -> Vec<u8> {
    let mut o = Vec::with_capacity(v.len() * 8);
    for x in v {
        o.extend_from_slice(&x.to_be_bytes());
    }
    o
}

fn dec_ids(b: &[u8]) -> Vec<u64> {
    b.chunks_exact(8)
        .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
        .collect()
}

pub struct Options {
    pub dry_run: bool,
    pub verify_nodes_after: bool,
    /// transaction time stamped on rows a rebuild no longer derives
    pub now: i64,
}

/// Backfill / rebuild. Writes only the derived edge tables, in one commit.
pub fn backfill(store: &mut Store, opts: &Options) -> Result<Report, String> {
    let t0 = std::time::Instant::now();
    let before = if opts.verify_nodes_after {
        Some(crate::paths::nodes_hash(store)?.0)
    } else {
        None
    };
    let Computed {
        mut edges,
        mut report,
    } = compute(store)?;
    report.dry_run = opts.dry_run;
    report.nodes_hash_before = before;
    let old = load_rows(store);
    // rows a previous build derived that this one does not: expire, never delete
    for (id, raw) in &old {
        if edges.contains_key(id) {
            continue;
        }
        if let Ok(mut e) = serde_json::from_slice::<Edge>(raw) {
            if e.expired_at.is_none() {
                e.expired_at = Some(opts.now);
                report.rows_expired += 1;
            }
            // keep it in the adjacency (history stays reachable)
            edges.insert(e.id, e);
        }
    }
    let derived: BTreeMap<u64, Edge> = edges;
    let mut adj: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for e in derived.values() {
        adj.entry(e.src).or_default().push(e.id);
        if e.dst != e.src {
            adj.entry(e.dst).or_default().push(e.id);
        }
    }
    for v in adj.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    report.built_stamp = store.change_stamp().unwrap_or(0);
    if opts.dry_run {
        report.elapsed_s = t0.elapsed().as_secs_f64();
        return Ok(report);
    }
    store.ensure_table(TABLE).map_err(|e| e.to_string())?;
    store.ensure_table(ADJ).map_err(|e| e.to_string())?;
    store.ensure_table(META).map_err(|e| e.to_string())?;
    store.ensure_table(PROPOSALS).map_err(|e| e.to_string())?;
    for (id, e) in &derived {
        let v = serde_json::to_vec(e).map_err(|e| e.to_string())?;
        if old.get(id).map(|o| o.as_slice()) == Some(v.as_slice()) {
            report.rows_unchanged += 1;
        } else {
            store
                .put_raw(TABLE, &id.to_be_bytes(), &v)
                .map_err(|e| e.to_string())?;
            report.rows_written += 1;
        }
    }
    // adjacency: rewrite rows that differ; a node that lost every edge gets an
    // empty row (no delete path)
    let mut old_adj: HashMap<u64, Vec<u8>> = HashMap::new();
    let _ = store.for_each_raw(ADJ, &mut |k, v| {
        if k.len() == 8 {
            old_adj.insert(u64::from_be_bytes(k.try_into().unwrap()), v.to_vec());
        }
        true
    });
    for (nid, ids) in &adj {
        let v = enc_ids(ids);
        if old_adj.get(nid) != Some(&v) {
            store
                .put_raw(ADJ, &nid.to_be_bytes(), &v)
                .map_err(|e| e.to_string())?;
            report.adj_rows_written += 1;
        }
    }
    for (nid, v) in &old_adj {
        if !adj.contains_key(nid) && !v.is_empty() {
            store
                .put_raw(ADJ, &nid.to_be_bytes(), &[])
                .map_err(|e| e.to_string())?;
            report.adj_rows_written += 1;
        }
    }
    let built_stamp = report.built_stamp.saturating_add(1);
    report.built_stamp = built_stamp;
    let mut by_rel = BTreeMap::new();
    for e in derived.values() {
        *by_rel.entry(e.rel.clone()).or_default() += 1;
    }
    let meta = Meta {
        version: 1,
        built_stamp,
        built_at: opts.now,
        edges_total: derived.len() as u64,
        edges_current: derived.values().filter(|e| e.current()).count() as u64,
        structural_edges: derived.values().filter(|e| e.structural).count() as u64,
        structural_field_sum: report.structural_field_sum,
        by_rel,
        non_structural_without_evidence: derived
            .values()
            .filter(|e| !e.structural && e.evidence_ids.is_empty())
            .count() as u64,
        damaged: report.damaged,
    };
    store
        .put_raw(META, META_KEY, &serde_json::to_vec(&meta).unwrap())
        .map_err(|e| e.to_string())?;
    store.commit().map_err(|e| e.to_string())?;
    if opts.verify_nodes_after {
        report.nodes_hash_after = Some(crate::paths::nodes_hash(store)?.0);
    }
    report.elapsed_s = t0.elapsed().as_secs_f64();
    Ok(report)
}

pub fn load_meta(store: &Store) -> Option<Meta> {
    store
        .get_raw(META, META_KEY)
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_slice(&v).ok())
}

pub fn get_edge(store: &Store, id: u64) -> Option<Edge> {
    store
        .get_raw(TABLE, &id.to_be_bytes())
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_slice(&v).ok())
}

/// Every persisted edge touching `node` (both directions, history included).
pub fn edges_of(store: &Store, node: u64) -> Vec<Edge> {
    let ids = match store.get_raw(ADJ, &node.to_be_bytes()) {
        Ok(Some(v)) => dec_ids(&v),
        _ => return vec![],
    };
    ids.into_iter().filter_map(|i| get_edge(store, i)).collect()
}

/// Every persisted edge (for the lane and the vault export).
pub fn all_edges(store: &Store) -> Vec<Edge> {
    let mut v = Vec::new();
    let _ = store.for_each_raw(TABLE, &mut |_, raw| {
        if let Ok(e) = serde_json::from_slice::<Edge>(raw) {
            v.push(e);
        }
        true
    });
    v
}

/// Current non-structural out-links per node for the vault export: the
/// persisted table when a backfill exists, else derived in memory
/// (read-only). Returns (links, "table"|"computed").
pub fn export_links(
    store: &Store,
) -> Result<(HashMap<u64, Vec<(String, u64)>>, &'static str), String> {
    let (edges, how): (Vec<Edge>, &'static str) = if load_meta(store).is_some() {
        (all_edges(store), "table")
    } else {
        (compute(store)?.edges.into_values().collect(), "computed")
    };
    let mut m: HashMap<u64, Vec<(String, u64)>> = HashMap::new();
    let mut es: Vec<&Edge> = edges
        .iter()
        .filter(|e| !e.structural && e.current() && e.src != e.dst)
        .collect();
    es.sort_by(|a, b| (a.src, &a.rel, a.dst).cmp(&(b.src, &b.rel, b.dst)));
    for e in es {
        let v = m.entry(e.src).or_default();
        if !v.iter().any(|(r, d)| r == &e.rel && *d == e.dst) {
            v.push((e.rel.clone(), e.dst));
        }
    }
    Ok((m, how))
}

// ---------------------------------------------------------------------------
// Proposals
// ---------------------------------------------------------------------------

pub fn load_proposal(store: &Store, id: u64) -> Option<EdgeProposal> {
    store
        .get_raw(PROPOSALS, &id.to_be_bytes())
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_slice(&v).ok())
}

pub fn all_proposals(store: &Store) -> Vec<EdgeProposal> {
    let mut v = Vec::new();
    let _ = store.for_each_raw(PROPOSALS, &mut |_, raw| {
        if let Ok(p) = serde_json::from_slice::<EdgeProposal>(raw) {
            v.push(p);
        }
        true
    });
    v.sort_by_key(|a| (a.created_at, a.id));
    v
}

/// Family graph of CURRENT persisted edges, for the cycle rule. Walks only the
/// family's arcs reachable from the nodes involved (adjacency rows), bounded.
fn reaches_persisted(store: &Store, fam: &str, from: u64, to: u64) -> bool {
    if from == to {
        return true;
    }
    let mut seen = HashSet::new();
    let mut q = VecDeque::from([from]);
    while let Some(x) = q.pop_front() {
        if x == to {
            return true;
        }
        if !seen.insert(x) || seen.len() > 50_000 {
            continue;
        }
        for e in edges_of(store, x) {
            if !e.current() {
                continue;
            }
            if let Some((f, a, b)) = family_arc(e.src, &e.rel, e.dst) {
                if f == fam && a == x {
                    q.push_back(b);
                }
            }
        }
        // node-field arcs, so a store without a backfill is still checked
        if fam == "supersession" {
            if let Ok(Some(n)) = store.get_node(x) {
                if let Some(nx) = n.superseded_by.or(match n.state {
                    State::Superseded { by_id } => Some(by_id),
                    _ => None,
                }) {
                    q.push_back(nx);
                }
            }
        }
    }
    false
}

pub fn closes_cycle(store: &Store, src: u64, rel: &str, dst: u64) -> bool {
    match family_arc(src, rel, dst) {
        Some((fam, a, b)) => a == b || reaches_persisted(store, fam, b, a),
        None => false,
    }
}

type Reply = (u16, Value);

fn reply_err(code: u16, e: &str, detail: Value) -> Reply {
    (code, json!({"error": e, "detail": detail}))
}

/// `POST /link {src, dst, rel, evidence_ids, actor, reason?, valid_at?}` ->
/// a pending proposal. Never writes an edge.
pub fn link_at(store: &Arc<Mutex<Store>>, body: &[u8], now: i64) -> Reply {
    let v: Value = match serde_json::from_slice::<Value>(body) {
        Ok(v) if v.is_object() => v,
        _ => return reply_err(400, "body must be a JSON object", json!({})),
    };
    let (Some(src), Some(dst)) = (
        v.get("src").and_then(|x| x.as_u64()),
        v.get("dst").and_then(|x| x.as_u64()),
    ) else {
        return reply_err(400, "src_dst_required", json!({}));
    };
    let rel = v
        .get("rel")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if is_structural(&rel) {
        return reply_err(
            400,
            "structural_rel",
            json!({"rel": rel, "why": "structural relations mirror node fields; change the field through its own route"}),
        );
    }
    if !PROPOSABLE.contains(&rel.as_str()) {
        return reply_err(
            400,
            "unknown_rel",
            json!({"rel": rel, "allowed": PROPOSABLE}),
        );
    }
    let actor = match v
        .get("actor")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 200)
    {
        Some(a) => a.to_string(),
        None => return reply_err(400, "actor_required", json!({})),
    };
    let reason = v
        .get("reason")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .chars()
        .take(2000)
        .collect::<String>();
    let mut evidence: Vec<u64> = v
        .get("evidence_ids")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
        .unwrap_or_default();
    evidence.sort_unstable();
    evidence.dedup();
    if evidence.is_empty() || evidence.len() > MAX_EVIDENCE {
        return reply_err(
            400,
            "evidence_required",
            json!({"why": "a non-structural edge needs 1..64 evidence node ids"}),
        );
    }
    let valid_at = v.get("valid_at").and_then(|x| x.as_i64());
    let mut s = store.lock().unwrap();
    for id in [src, dst].iter().chain(evidence.iter()) {
        match s.get_node(*id) {
            Ok(Some(_)) => {}
            _ => return reply_err(404, "no_such_node", json!({"id": id})),
        }
    }
    if src == dst || closes_cycle(&s, src, &rel, dst) {
        return reply_err(
            409,
            "cycle",
            json!({"src": src, "rel": rel, "dst": dst,
            "family": family_arc(src, &rel, dst).map(|f| f.0)}),
        );
    }
    if let Some(e) = edges_of(&s, src)
        .into_iter()
        .find(|e| e.current() && e.src == src && e.rel == rel && e.dst == dst)
    {
        return (
            200,
            json!({"already": "edge", "edge_id": e.id, "applied": false}),
        );
    }
    let pid = proposal_id(src, &rel, dst);
    if let Some(p) = load_proposal(&s, pid) {
        return (
            200,
            json!({"proposal_id": pid, "state": p.state, "replayed": true, "applied": false}),
        );
    }
    let p = EdgeProposal {
        id: pid,
        src,
        rel,
        dst,
        evidence_ids: evidence,
        actor,
        reason,
        source: "link".into(),
        state: "pending".into(),
        created_at: now,
        valid_at,
    };
    if let Err(e) = stage(&mut s, &p) {
        return reply_err(500, "stage_failed", json!({"why": e}));
    }
    (
        202,
        json!({"proposal_id": pid, "state": "pending", "applied": false, "proposal": p}),
    )
}

fn stage(s: &mut Store, p: &EdgeProposal) -> Result<(), String> {
    s.ensure_table(PROPOSALS).map_err(|e| e.to_string())?;
    s.put_raw(
        PROPOSALS,
        &p.id.to_be_bytes(),
        &serde_json::to_vec(p).unwrap(),
    )
    .map_err(|e| e.to_string())?;
    crate::supersede::commit_or_discard(s)
}

/// Recall correction pass -> `supersedes` proposals (declarer supersedes the
/// node it corrects). Idempotent per pair; writes (one commit) only when at
/// least one pair is new. Returns the number staged.
pub fn stage_correction_proposals(
    s: &mut Store,
    pairs: &[(u64, u64)],
    now: i64,
) -> Result<usize, String> {
    let mut staged = 0;
    let mut dirty = false;
    let mut seen: HashSet<u64> = HashSet::new();
    for &(newer, older) in pairs {
        if newer == older {
            continue;
        }
        if !seen.insert(proposal_id(newer, SUPERSEDES, older)) {
            continue;
        }
        // already recorded on the node itself (structural superseded_by)
        if let Ok(Some(o)) = s.get_node(older) {
            if o.superseded_by == Some(newer) || o.state == (State::Superseded { by_id: newer }) {
                continue;
            }
        }
        let pid = proposal_id(newer, SUPERSEDES, older);
        if load_proposal(s, pid).is_some() {
            continue;
        }
        if closes_cycle(s, newer, SUPERSEDES, older) {
            continue;
        }
        if edges_of(s, newer)
            .iter()
            .any(|e| e.current() && e.src == newer && e.rel == SUPERSEDES && e.dst == older)
        {
            continue;
        }
        let p = EdgeProposal {
            id: pid,
            src: newer,
            rel: SUPERSEDES.into(),
            dst: older,
            evidence_ids: vec![newer],
            actor: "engine:recall_adjust".into(),
            reason:
                "correction marker in the newer node's head outranked the older same-topic node"
                    .into(),
            source: "recall_adjust:correction".into(),
            state: "pending".into(),
            created_at: now,
            valid_at: None,
        };
        s.ensure_table(PROPOSALS).map_err(|e| e.to_string())?;
        s.put_raw(
            PROPOSALS,
            &pid.to_be_bytes(),
            &serde_json::to_vec(&p).unwrap(),
        )
        .map_err(|e| e.to_string())?;
        dirty = true;
        staged += 1;
    }
    if dirty {
        crate::supersede::commit_or_discard(s)?;
    }
    Ok(staged)
}

// ---------------------------------------------------------------------------
// Wire
// ---------------------------------------------------------------------------

pub fn is_route(bare: &str) -> bool {
    bare == "/link"
        || bare == "/edges/status"
        || bare == "/edges/proposals"
        || bare
            .strip_prefix("/edges/")
            .is_some_and(|r| r.parse::<u64>().is_ok())
}

fn qparam<'a>(path: &'a str, k: &str) -> Option<&'a str> {
    path.split_once('?')?.1.split('&').find_map(|kv| {
        let (a, b) = kv.split_once('=').unwrap_or((kv, ""));
        (a == k).then_some(b)
    })
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(x) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
            {
                o.push(x);
                i += 3;
                continue;
            }
        }
        o.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

/// GET routes. `/edges/{id}?rel=a,b&as_of=T&tx_at=T&dir=out|in|both&include_expired=1&limit=N`
pub fn get_route(store: &Arc<Mutex<Store>>, path: &str) -> Reply {
    let bare = path.split('?').next().unwrap_or(path);
    let s = store.lock().unwrap();
    if bare == "/edges/status" {
        return match load_meta(&s) {
            Some(m) => (
                200,
                json!({"built": true, "meta": m, "store_stamp": s.change_stamp().ok()}),
            ),
            None => (
                200,
                json!({"built": false, "why": "no edges backfill on this store (augmem edges-backfill)"}),
            ),
        };
    }
    if bare == "/edges/proposals" {
        let state = qparam(path, "state").map(pct_decode);
        let limit = qparam(path, "limit")
            .and_then(|x| x.parse::<usize>().ok())
            .unwrap_or(100)
            .clamp(1, 1000);
        let mut ps = all_proposals(&s);
        if let Some(st) = state {
            ps.retain(|p| p.state == st);
        }
        ps.reverse();
        let total = ps.len();
        ps.truncate(limit);
        return (200, json!({"total": total, "proposals": ps}));
    }
    let Some(id) = bare
        .strip_prefix("/edges/")
        .and_then(|r| r.parse::<u64>().ok())
    else {
        return reply_err(400, "bad node id", json!({}));
    };
    let rels: Option<HashSet<String>> = qparam(path, "rel").map(|r| {
        pct_decode(r)
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    });
    let as_of = match qparam(path, "as_of") {
        None => None,
        Some(x) => match x.parse::<i64>() {
            Ok(t) => Some(t),
            Err(_) => return reply_err(400, "as_of must be unix seconds", json!({})),
        },
    };
    let tx_at = match qparam(path, "tx_at") {
        None => None,
        Some(x) => match x.parse::<i64>() {
            Ok(t) => Some(t),
            Err(_) => return reply_err(400, "tx_at must be unix seconds", json!({})),
        },
    };
    let dir = qparam(path, "dir").unwrap_or("both");
    if !matches!(dir, "out" | "in" | "both") {
        return reply_err(400, "dir must be out|in|both", json!({}));
    }
    let include_expired = qparam(path, "include_expired") == Some("1");
    let limit = qparam(path, "limit")
        .and_then(|x| x.parse::<usize>().ok())
        .unwrap_or(500)
        .clamp(1, 5000);
    let built = load_meta(&s).is_some();
    let mut out: Vec<Value> = Vec::new();
    let mut es = edges_of(&s, id);
    es.sort_by_key(|a| (a.valid_at, a.id));
    for e in es {
        let d = if e.src == id { "out" } else { "in" };
        if dir != "both" && dir != d {
            continue;
        }
        if let Some(r) = &rels {
            if !r.contains(&e.rel) {
                continue;
            }
        }
        match tx_at {
            Some(t) => {
                if !e.known_at_time(t) {
                    continue;
                }
            }
            None => {
                if !include_expired && e.expired_at.is_some() {
                    continue;
                }
            }
        }
        if let Some(t) = as_of {
            if !e.valid_at_time(t) {
                continue;
            }
        }
        let mut v = serde_json::to_value(&e).unwrap();
        v["dir"] = json!(d);
        v["other"] = json!(if d == "out" { e.dst } else { e.src });
        out.push(v);
        if out.len() >= limit {
            break;
        }
    }
    (
        200,
        json!({"id": id, "as_of": as_of, "tx_at": tx_at, "dir": dir, "built": built, "count": out.len(), "edges": out}),
    )
}

// ---------------------------------------------------------------------------
// The edge-seeded prior lane
// ---------------------------------------------------------------------------

/// Neighbour lists for the lane. Supersession is followed only toward the
/// NEWER node; associative relations both ways; parent/twin_of never.
pub struct Lane {
    adj: HashMap<u64, Vec<u64>>,
    pub w: f64,
    pub seeds: usize,
    pub edges_loaded: usize,
}

impl Lane {
    pub fn from_edges(edges: &[Edge], members: &HashSet<u64>, w: f64, seeds: usize) -> Lane {
        let mut adj: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut n = 0;
        let add = |a: u64, b: u64, adj: &mut HashMap<u64, Vec<u64>>| {
            if a != b && members.contains(&b) {
                adj.entry(a).or_default().push(b);
            }
        };
        for e in edges {
            if !e.current() {
                continue;
            }
            match e.rel.as_str() {
                "parent" | "twin_of" => continue,
                "superseded_by" => add(e.src, e.dst, &mut adj),
                "supersedes" => add(e.dst, e.src, &mut adj),
                _ => {
                    add(e.src, e.dst, &mut adj);
                    add(e.dst, e.src, &mut adj);
                }
            }
            n += 1;
        }
        for v in adj.values_mut() {
            v.sort_unstable();
            v.dedup();
            v.truncate(LANE_MAX_NEIGHBOURS);
        }
        Lane {
            adj,
            w,
            seeds,
            edges_loaded: n,
        }
    }

    /// Loaded only with `SUBSTRATE_EDGES_LANE=1`; None = the lane does not exist.
    pub fn load_if_enabled(store: &Store, members: &HashSet<u64>) -> Option<Lane> {
        if !lane_enabled() {
            return None;
        }
        let w = std::env::var(LANE_W_ENV)
            .ok()
            .and_then(|x| x.trim().parse::<f64>().ok())
            .filter(|x| x.is_finite() && *x >= 0.0)
            .unwrap_or(DEFAULT_LANE_W);
        let seeds = std::env::var(LANE_SEEDS_ENV)
            .ok()
            .and_then(|x| x.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_LANE_SEEDS)
            .clamp(1, 32);
        let edges = all_edges(store);
        let lane = Lane::from_edges(&edges, members, w, seeds);
        eprintln!(
            "index: edges lane: rows={} used={} nodes_with_neighbours={} w={} seeds={}",
            edges.len(),
            lane.edges_loaded,
            lane.adj.len(),
            w,
            seeds
        );
        Some(lane)
    }

    pub fn neighbours(&self, id: u64) -> &[u64] {
        self.adj.get(&id).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// Additive prior on the fused pool: neighbours of the top `seeds` get
    /// `w * seed_score` (max over seeds); an absent neighbour enters the pool
    /// with that score. Deterministic: seeds by (score desc, id asc).
    pub fn apply(&self, score: &mut HashMap<u64, f64>) -> usize {
        if self.w <= 0.0 || self.adj.is_empty() {
            return 0;
        }
        let mut top: Vec<(u64, f64)> = score.iter().map(|(k, v)| (*k, *v)).collect();
        top.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.0.cmp(&b.0))
        });
        top.truncate(self.seeds);
        let mut bonus: BTreeMap<u64, f64> = BTreeMap::new();
        for (sid, ss) in &top {
            for nb in self.neighbours(*sid) {
                let b = self.w * ss;
                let e = bonus.entry(*nb).or_insert(0.0);
                if b > *e {
                    *e = b;
                }
            }
        }
        let n = bonus.len();
        for (nb, b) in bonus {
            *score.entry(nb).or_insert(0.0) += b;
        }
        n
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Class;

    const NOW: i64 = 1_800_000_000;

    fn mk(id: u64, title: &str, content: &str, ns: &str) -> Node {
        Node::new(
            id,
            title,
            content,
            ns,
            Class::Memory,
            "test",
            1_700_000_000 + id as i64,
        )
    }
    fn tmp(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "edges-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }
    /// Structural fields of every kind (incl. a duplicate derived_from element,
    /// a dangling target and a self-loop), wikilinks, mentions.
    fn fixture(tag: &str) -> (Arc<Mutex<Store>>, std::path::PathBuf) {
        let dir = tmp(tag);
        let mut st = Store::open(&dir, 1).unwrap();
        let mut a = mk(1, "Gateway incident runbook", "old runbook", "project/gw");
        a.superseded_by = Some(2);
        a.valid_to = Some(1_700_000_500);
        a.state = State::Superseded { by_id: 2 };
        st.put_node(&a).unwrap();
        st.put_node(&mk(
            2,
            "Gateway incident runbook v2",
            "CORRECTION: see [[Gateway incident runbook]] and node 0003",
            "project/gw",
        ))
        .unwrap();
        let mut g = mk(
            3,
            "Gist of episodes",
            "gist; mx:0004 and node #4",
            "project/gw",
        );
        g.derived_from = vec![4, 5, 4, 999_999];
        st.put_node(&g).unwrap();
        let mut e4 = mk(4, "Episode four about telemetry", "episode", "project/gw");
        e4.consolidated_into = Some(3);
        st.put_node(&e4).unwrap();
        st.put_node(&mk(5, "Episode five", "links [[Episode four about telemetrx]] [[notes]] [[Dup]] [[Nothing like this at all here]]", "project/other")).unwrap();
        let mut c6 = mk(6, "chunk", "chunk text", "project/gw");
        c6.parent = Some(2);
        st.put_node(&c6).unwrap();
        let mut t7 = mk(7, "twin", "twin", "project/gw");
        t7.twin_of = Some(5);
        st.put_node(&t7).unwrap();
        let mut s8 = mk(8, "self", "self", "project/gw");
        s8.derived_from = vec![8];
        st.put_node(&s8).unwrap();
        st.put_node(&mk(9, "Dup", "a", "project/x")).unwrap();
        st.put_node(&mk(10, "Dup", "b", "project/y")).unwrap();
        st.put_node(&mk(
            11,
            "Rule backup",
            "no shortcuts",
            "meta/feedback/feedback_no_shortcuts",
        ))
        .unwrap();
        st.put_node(&mk(12, "part one", "facts 1", "self/bio/owner_facts/p1"))
            .unwrap();
        st.put_node(&mk(13, "part two", "facts 2", "self/bio/owner_facts/p2"))
            .unwrap();
        st.put_node(&mk(
            14,
            "Index",
            "see [[feedback-no-shortcuts]], [[owner_facts]], [[self/bio/owner_facts/p2]]",
            "project/idx",
        ))
        .unwrap();
        st.commit().unwrap();
        (Arc::new(Mutex::new(st)), dir)
    }

    #[test]
    fn w3p2_structural_edge_count_equals_field_sum_and_rebuild_is_idempotent() {
        let (st, dir) = fixture("count");
        let mut s = st.lock().unwrap();
        let r = backfill(
            &mut s,
            &Options {
                dry_run: false,
                verify_nodes_after: true,
                now: NOW,
            },
        )
        .unwrap();
        // superseded_by 1 + derived_from 4+1 + consolidated_into 1 + parent 1 + twin_of 1
        assert_eq!(r.structural_field_sum, 9, "{r:?}");
        assert_eq!(r.structural_edges, 9);
        assert!(r.gate_structural_count_equal);
        assert_eq!(r.structural_self_loops, 1);
        assert_eq!(r.structural_dangling, 1);
        assert_eq!(
            r.nodes_hash_before, r.nodes_hash_after,
            "nodes table untouched"
        );
        let persisted = all_edges(&s);
        assert_eq!(persisted.iter().filter(|e| e.structural).count(), 9);
        let r2 = backfill(
            &mut s,
            &Options {
                dry_run: false,
                verify_nodes_after: false,
                now: NOW + 10,
            },
        )
        .unwrap();
        assert_eq!(r2.rows_written, 0, "{r2:?}");
        assert_eq!(r2.rows_expired, 0);
        assert_eq!(r2.edges_total, r.edges_total);
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn w3p2_every_non_structural_edge_has_evidence() {
        let (st, dir) = fixture("evidence");
        let s = st.lock().unwrap();
        let c = compute(&s).unwrap();
        let ns: Vec<&Edge> = c.edges.values().filter(|e| !e.structural).collect();
        assert!(!ns.is_empty());
        assert!(ns.iter().all(|e| !e.evidence_ids.is_empty()), "{ns:?}");
        assert!(c.report.gate_evidence_every_non_structural);
        // wikilink: exact unique (2 -> 1); minhash (5 -> 4, one-letter typo);
        // low entropy `notes` gated; `Dup` ambiguous across namespaces;
        // the unmatched long name would need the model step.
        let has = |s: u64, r: &str, d: u64| {
            c.edges
                .values()
                .any(|e| e.src == s && e.rel == r && e.dst == d)
        };
        assert!(has(2, LINKS_TO, 1));
        assert!(has(5, LINKS_TO, 4), "{:?}", c.report);
        assert_eq!(c.report.wikilinks_low_entropy, 1);
        assert_eq!(c.report.wikilinks_ambiguous, 1);
        assert_eq!(c.report.wikilinks_unresolved_llm_needed, 1);
        // mentions: node 3, mx:0004 / node #4 (deduped per pair)
        assert!(has(2, MENTIONS, 3));
        assert!(has(3, MENTIONS, 4));
        assert_eq!(
            c.edges
                .values()
                .filter(|e| e.src == 3 && e.rel == MENTIONS)
                .count(),
            1
        );
        // namespace keys: leaf (slug-folded), split document -> first part, full path
        let how = |s: u64, d: u64| {
            c.edges
                .values()
                .find(|e| e.src == s && e.rel == LINKS_TO && e.dst == d)
                .and_then(|e| e.resolution.clone())
        };
        assert_eq!(how(14, 11).as_deref(), Some("ns_leaf"));
        assert_eq!(how(14, 12).as_deref(), Some("ns_dir_first"));
        assert_eq!(how(14, 13).as_deref(), Some("ns_path"));
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn w3p2_mentions_and_wikilink_parsing() {
        assert_eq!(
            mentioned_ids("see node 3371810, nodes #12345 and node_id=4444; mx:98765"),
            vec![3371810, 12345, 4444, 98765]
        );
        assert!(mentioned_ids("anode 12345 node 12 node12345 node 1234x").is_empty());
        assert_eq!(
            wikilinks("a [[X|alias]] b [[Y#h]] [[]] [[ [z]] ]]"),
            vec!["X".to_string(), "Y".to_string()]
        );
        assert!(!passes_entropy_gate("notes"));
        assert!(!passes_entropy_gate("aaaaaaaa"));
        assert!(passes_entropy_gate("gateway incident"));
    }

    #[test]
    fn w3p2_audit_supersede_becomes_edge_and_revert_invalidates_it() {
        let (st, dir) = fixture("audit");
        {
            let mut s = st.lock().unwrap();
            let mut row = crate::owner::AuditRow {
                ts: NOW,
                kind: "supersede".into(),
                actor: "user:owner".into(),
                reason: "r".into(),
                evidence_ids: vec![2],
                target: "node:4".into(),
                node_id: Some(4),
                new_id: Some(5),
                mode: "owner".into(),
                ..Default::default()
            };
            crate::owner::stage_audit(&mut s, &mut row).unwrap();
            let mut row2 = crate::owner::AuditRow {
                ts: NOW + 100,
                kind: "supersede".into(),
                actor: "user:owner".into(),
                reason: "r".into(),
                target: "node:9".into(),
                node_id: Some(9),
                new_id: Some(10),
                mode: "owner".into(),
                ..Default::default()
            };
            let id2 = crate::owner::stage_audit(&mut s, &mut row2).unwrap();
            let mut rv = crate::owner::AuditRow {
                ts: NOW + 200,
                kind: "revert".into(),
                actor: "user:owner".into(),
                reason: "undo".into(),
                target: "node:9".into(),
                reverts: Some(id2),
                mode: "owner".into(),
                ..Default::default()
            };
            crate::owner::stage_audit(&mut s, &mut rv).unwrap();
            // a supersede that would close a supersession cycle (1 -> 2 already)
            let mut cyc = crate::owner::AuditRow {
                ts: NOW + 300,
                kind: "supersede".into(),
                actor: "user:owner".into(),
                reason: "r".into(),
                target: "node:2".into(),
                node_id: Some(2),
                new_id: Some(1),
                mode: "owner".into(),
                ..Default::default()
            };
            crate::owner::stage_audit(&mut s, &mut cyc).unwrap();
            s.commit().unwrap();
            let r = backfill(
                &mut s,
                &Options {
                    dry_run: false,
                    verify_nodes_after: false,
                    now: NOW + 400,
                },
            )
            .unwrap();
            assert_eq!(r.audit_supersedes, 2, "{r:?}");
            assert_eq!(r.audit_reverted, 1);
            assert_eq!(r.cycles_rejected, 1);
        }
        crate::edges::set_route_override(Some(true));
        let (c, v) = get_route(&st, "/edges/4?rel=supersedes");
        assert_eq!(c, 200);
        assert_eq!(v["count"], 1, "{v}");
        assert_eq!(v["edges"][0]["src"], 5);
        assert_eq!(v["edges"][0]["evidence_ids"], json!([2]));
        // reverted edge: hidden by default, visible as history, valid only inside its window
        let (_, v) = get_route(&st, "/edges/9?rel=supersedes");
        assert_eq!(v["count"], 0, "{v}");
        let (_, v) = get_route(&st, "/edges/9?rel=supersedes&include_expired=1");
        assert_eq!(v["count"], 1);
        assert_eq!(
            v["edges"][0]["evidence_ids"],
            json!([10]),
            "evidence falls back to the new node"
        );
        let (_, v) = get_route(
            &st,
            &format!(
                "/edges/9?rel=supersedes&tx_at={}&as_of={}",
                NOW + 150,
                NOW + 150
            ),
        );
        assert_eq!(v["count"], 1, "believed and valid at t+150: {v}");
        let (_, v) = get_route(&st, &format!("/edges/9?rel=supersedes&tx_at={}", NOW + 250));
        assert_eq!(v["count"], 0, "expired at t+200");
        let (_, v) = get_route(&st, &format!("/edges/9?rel=supersedes&tx_at={}", NOW + 50));
        assert_eq!(v["count"], 0, "not yet recorded at t+50");
        crate::edges::set_route_override(None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn w3p2_as_of_and_dir_and_rel_filters() {
        let (st, dir) = fixture("asof");
        {
            let mut s = st.lock().unwrap();
            backfill(
                &mut s,
                &Options {
                    dry_run: false,
                    verify_nodes_after: false,
                    now: NOW,
                },
            )
            .unwrap();
        }
        let (_, v) = get_route(&st, "/edges/1?rel=superseded_by");
        assert_eq!(v["count"], 1);
        assert_eq!(v["edges"][0]["dir"], "out");
        let (_, v) = get_route(&st, "/edges/1?as_of=1700000400&rel=superseded_by");
        assert_eq!(
            v["count"], 0,
            "superseded_by valid from the old node's valid_to"
        );
        let (_, v) = get_route(&st, "/edges/4?dir=in");
        assert!(v["edges"].as_array().unwrap().iter().all(|e| e["dst"] == 4));
        let (_, v) = get_route(&st, "/edges/4?dir=out&rel=consolidated_into");
        assert_eq!(v["count"], 1);
        let (c, _) = get_route(&st, "/edges/4?as_of=yesterday");
        assert_eq!(c, 400);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn link(st: &Arc<Mutex<Store>>, v: Value) -> Reply {
        link_at(st, v.to_string().as_bytes(), NOW)
    }

    #[test]
    fn w3p2_link_only_proposes_and_rejects_cycles() {
        let (st, dir) = fixture("link");
        {
            let mut s = st.lock().unwrap();
            backfill(
                &mut s,
                &Options {
                    dry_run: false,
                    verify_nodes_after: false,
                    now: NOW,
                },
            )
            .unwrap();
        }
        let before = all_edges(&st.lock().unwrap()).len();
        let (c, v) = link(
            &st,
            json!({"src": 9, "dst": 10, "rel": "relates_to", "evidence_ids": [9], "actor": "agent-a-agent-e-5-5"}),
        );
        assert_eq!(c, 202, "{v}");
        assert_eq!(v["applied"], false);
        assert_eq!(
            all_edges(&st.lock().unwrap()).len(),
            before,
            "no edge written"
        );
        let pid = v["proposal_id"].as_u64().unwrap();
        assert_eq!(
            load_proposal(&st.lock().unwrap(), pid).unwrap().state,
            "pending"
        );
        let (c, v) = link(
            &st,
            json!({"src": 9, "dst": 10, "rel": "relates_to", "evidence_ids": [9], "actor": "x"}),
        );
        assert_eq!((c, v["replayed"].clone()), (200, json!(true)));
        // supersession: 1 -> 2 exists (1 superseded_by 2). "1 supersedes 2" closes the cycle.
        let (c, v) = link(
            &st,
            json!({"src": 1, "dst": 2, "rel": "supersedes", "evidence_ids": [1], "actor": "x"}),
        );
        assert_eq!(c, 409, "{v}");
        assert_eq!(v["error"], "cycle");
        // the right direction is fine (and is not a duplicate of the structural mirror)
        let (c, _) = link(
            &st,
            json!({"src": 2, "dst": 1, "rel": "supersedes", "evidence_ids": [2], "actor": "x"}),
        );
        assert_eq!(c, 202);
        // derivation: 4 -> 3 (4 consolidated_into 3; 3 derived_from 4). 3 consolidated... via refines-free path:
        let (c, v) = link(
            &st,
            json!({"src": 3, "dst": 3, "rel": "refines", "evidence_ids": [3], "actor": "x"}),
        );
        assert_eq!((c, v["error"].clone()), (409, json!("cycle")));
        // refines chain a->b, then b->a refused (pending proposals are not edges; persist one edge to test)
        {
            let mut s = st.lock().unwrap();
            let e = Edge {
                id: edge_id(9, "refines", 10, "test"),
                src: 9,
                rel: "refines".into(),
                dst: 10,
                structural: false,
                valid_at: NOW,
                invalid_at: None,
                created_at: NOW,
                expired_at: None,
                evidence_ids: vec![9],
                origin: "test".into(),
                resolution: None,
            };
            s.put_raw(TABLE, &e.id.to_be_bytes(), &serde_json::to_vec(&e).unwrap())
                .unwrap();
            s.put_raw(ADJ, &9u64.to_be_bytes(), &enc_ids(&[e.id]))
                .unwrap();
            s.put_raw(ADJ, &10u64.to_be_bytes(), &enc_ids(&[e.id]))
                .unwrap();
            s.commit().unwrap();
        }
        let (c, _) = link(
            &st,
            json!({"src": 10, "dst": 9, "rel": "refines", "evidence_ids": [10], "actor": "x"}),
        );
        assert_eq!(c, 409);
        let (c, v) = link(
            &st,
            json!({"src": 9, "dst": 10, "rel": "refines", "evidence_ids": [9], "actor": "x"}),
        );
        assert_eq!((c, v["already"].clone()), (200, json!("edge")));
        // refusals
        assert_eq!(
            link(
                &st,
                json!({"src": 9, "dst": 10, "rel": "relates_to", "evidence_ids": [], "actor": "x"})
            )
            .0,
            400
        );
        assert_eq!(
            link(
                &st,
                json!({"src": 9, "dst": 10, "rel": "parent", "evidence_ids": [9], "actor": "x"})
            )
            .1["error"],
            "structural_rel"
        );
        assert_eq!(
            link(
                &st,
                json!({"src": 9, "dst": 10, "rel": "likes", "evidence_ids": [9], "actor": "x"})
            )
            .1["error"],
            "unknown_rel"
        );
        assert_eq!(
            link(
                &st,
                json!({"src": 9, "dst": 77, "rel": "relates_to", "evidence_ids": [9], "actor": "x"})
            )
            .0,
            404
        );
        assert_eq!(
            link(
                &st,
                json!({"src": 9, "dst": 10, "rel": "relates_to", "evidence_ids": [9]})
            )
            .1["error"],
            "actor_required"
        );
        let (_, v) = get_route(&st, "/edges/proposals?state=pending");
        assert_eq!(v["total"], 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn w3p2_backfill_cycle_rejected_on_store_without_table() {
        // closes_cycle also reads node fields, so a /link before any backfill is checked too
        let (st, dir) = fixture("nocycle");
        let (c, _) = link(
            &st,
            json!({"src": 1, "dst": 2, "rel": "supersedes", "evidence_ids": [1], "actor": "x"}),
        );
        assert_eq!(c, 409);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn w3p2_correction_pairs_become_pending_proposals_once() {
        let (st, dir) = fixture("corr");
        let mut s = st.lock().unwrap();
        let stamp0 = s.change_stamp().unwrap();
        assert_eq!(
            stage_correction_proposals(&mut s, &[(10, 9), (10, 9), (2, 1)], NOW).unwrap(),
            1,
            "2 already supersedes 1 by field, (10,9) once"
        );
        let stamp1 = s.change_stamp().unwrap();
        assert_eq!(stamp1, stamp0 + 1);
        assert_eq!(
            stage_correction_proposals(&mut s, &[(10, 9)], NOW).unwrap(),
            0
        );
        assert_eq!(
            s.change_stamp().unwrap(),
            stamp1,
            "no write when nothing is new"
        );
        let p = load_proposal(&s, proposal_id(10, SUPERSEDES, 9)).unwrap();
        assert_eq!(
            (p.state.as_str(), p.source.as_str(), p.evidence_ids.clone()),
            ("pending", "recall_adjust:correction", vec![10])
        );
        assert!(all_edges(&s).is_empty(), "proposals only");
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn w3p2_lane_seeds_neighbours_toward_newer_only() {
        let e = |s: u64, r: &str, d: u64| Edge {
            id: edge_id(s, r, d, "t"),
            src: s,
            rel: r.into(),
            dst: d,
            structural: false,
            valid_at: 0,
            invalid_at: None,
            created_at: 0,
            expired_at: None,
            evidence_ids: vec![s],
            origin: "t".into(),
            resolution: None,
        };
        let mut expired = e(1, "mentions", 7);
        expired.expired_at = Some(5);
        let edges = vec![
            e(1, "superseded_by", 2),
            e(4, "supersedes", 3),
            e(1, "mentions", 5),
            e(9, "parent", 1),
            expired,
            e(1, "links_to", 99),
        ];
        let members: HashSet<u64> = [1, 2, 3, 4, 5, 7, 9].into_iter().collect();
        let lane = Lane::from_edges(&edges, &members, 0.5, 2);
        assert_eq!(lane.neighbours(1), &[2, 5]);
        assert_eq!(
            lane.neighbours(2),
            &[] as &[u64],
            "never from newer to older"
        );
        assert_eq!(lane.neighbours(3), &[4]);
        assert_eq!(lane.neighbours(4), &[] as &[u64]);
        let mut sc: HashMap<u64, f64> = [(1, 1.0), (3, 0.8), (5, 0.1), (8, 0.9)]
            .into_iter()
            .collect();
        let n = lane.apply(&mut sc);
        assert_eq!(n, 2, "seeds 1 and 8 (top 2); 8 has no neighbours");
        assert_eq!(sc[&2], 0.5, "injected");
        assert!((sc[&5] - 0.6).abs() < 1e-12, "boosted");
        assert!(!sc.contains_key(&4), "3 was not a seed");
        let mut sc2 = sc.clone();
        Lane::from_edges(&edges, &members, 0.0, 2).apply(&mut sc2);
        assert_eq!(sc, sc2, "w=0 is a no-op");
    }

    #[test]
    fn w3p2_lane_off_by_default() {
        std::env::remove_var(LANE_FLAG);
        let (st, dir) = fixture("laneoff");
        assert!(Lane::load_if_enabled(&st.lock().unwrap(), &HashSet::new()).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn w3p2_rebuild_expires_rows_it_no_longer_derives() {
        let (st, dir) = fixture("expire");
        let mut s = st.lock().unwrap();
        backfill(
            &mut s,
            &Options {
                dry_run: false,
                verify_nodes_after: false,
                now: NOW,
            },
        )
        .unwrap();
        let mut n5 = s.get_node(5).unwrap().unwrap();
        n5.content = "no links any more".into();
        s.put_node(&n5).unwrap();
        s.commit().unwrap();
        let r = backfill(
            &mut s,
            &Options {
                dry_run: false,
                verify_nodes_after: false,
                now: NOW + 9,
            },
        )
        .unwrap();
        assert_eq!(r.rows_expired, 1, "{r:?}");
        let old = get_edge(&s, edge_id(5, LINKS_TO, 4, "wikilink")).unwrap();
        assert_eq!(old.expired_at, Some(NOW + 9));
        assert!(
            edges_of(&s, 5).iter().any(|e| e.id == old.id),
            "history stays reachable"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn w3p2_vault_export_gets_real_links_from_edges() {
        use crate::vault_export::{check_links, export, ExportOpts};
        let (st, dir) = fixture("vault");
        let s = st.lock().unwrap();
        let out0 = tmp("vault-out0");
        let out1 = tmp("vault-out1");
        let r0 = export(&s, &out0, &ExportOpts::default()).unwrap();
        let r1 = export(
            &s,
            &out1,
            &ExportOpts {
                edges: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(r0.edge_links_total, 0);
        assert_eq!(r1.edges_source, Some("computed"));
        assert!(r1.edge_links_wikilinked >= 4, "{r1:?}");
        let (c0, c1) = (check_links(&out0), check_links(&out1));
        assert_eq!(c1.unresolved, 0, "{:?}", c1.unresolved_sample);
        assert_eq!(
            c1.links,
            c0.links + r1.edge_links_wikilinked,
            "every edge link is a resolved [[link]]"
        );
        let n2 = std::fs::read_to_string(
            crate::vault_export::walk_md(&out1, &[])
                .into_iter()
                .find(|p| p.file_stem().unwrap().to_string_lossy().ends_with("-2"))
                .unwrap(),
        )
        .unwrap();
        assert!(
            n2.contains("- links_to:: [[gateway-incident-runbook-1]]"),
            "{n2}"
        );
        drop(s);
        // with a backfill the table is the source
        {
            let mut s = st.lock().unwrap();
            backfill(
                &mut s,
                &Options {
                    dry_run: false,
                    verify_nodes_after: false,
                    now: NOW,
                },
            )
            .unwrap();
            let out2 = tmp("vault-out2");
            let r2 = export(
                &s,
                &out2,
                &ExportOpts {
                    edges: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(r2.edges_source, Some("table"));
            assert_eq!(r2.edge_links_wikilinked, r1.edge_links_wikilinked);
            let _ = std::fs::remove_dir_all(out2);
        }
        for d in [out0, out1, dir] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn w3p2_routes_flag_gated() {
        assert!(
            is_route("/edges/12")
                && is_route("/link")
                && is_route("/edges/status")
                && !is_route("/edges/x")
        );
        set_route_override(Some(false));
        assert!(!routes_enabled());
        set_route_override(None);
    }
}

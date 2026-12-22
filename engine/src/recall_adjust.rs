//! Query-time ranking adjustments applied AFTER the reranker (ranking/serving only; this module never writes).
//!
//! Four independently switchable signals (SUBSTRATE_RECALL_V2=abstain,correction,diversity,refmap | all | none):
//!  * abstain    - weak-evidence abstention: distinctive query terms (high idf) absent from every top candidate
//!                 AND weak/absent reranker margin => deliver nothing instead of neighbours.
//!  * correction - a node that DECLARES a correction/retirement (CORRECTION, SUPERSEDES, ROLLED BACK, RETIRED in its
//!                 head or title) outranks the older same-topic nodes it corrects (same pool, newer, near in margin).
//!  * diversity  - multi-target queries get one slot per query aspect; exact/near-duplicate clusters are capped.
//!  * refmap     - short infra lookups (ports, units, "where does X run") prefer `infra/map/*` reference nodes over
//!                 receipts, and a scoped lexical lookup can surface a map the dense pool missed.
use crate::node::Node;
use std::collections::{HashMap, HashSet};

pub fn debug_pool_enabled() -> bool {
    std::env::var("SUBSTRATE_RECALL_DEBUG_POOL")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// Lab-only dump of the reranked candidate pool (content capped at the 1500 chars the model sees).
pub fn debug_pool(
    nodes: &[(Node, f64)],
    pre: &[(u64, f64)],
    post: &[u64],
    margins: &[f32],
    qdf: &[(String, usize)],
    n_units: usize,
) -> serde_json::Value {
    let by: HashMap<u64, &Node> = nodes.iter().map(|(n, _)| (n.id, n)).collect();
    let pre_rank: HashMap<u64, (usize, f64)> = pre
        .iter()
        .enumerate()
        .map(|(i, (id, s))| (*id, (i, *s)))
        .collect();
    let rows: Vec<serde_json::Value> = post
        .iter()
        .enumerate()
        .filter_map(|(i, id)| {
            let n = by.get(id)?;
            let (pr, ps) = pre_rank.get(id).copied().unwrap_or((usize::MAX, 0.0));
            Some(serde_json::json!({
                "id": id, "rank": i, "pre_rank": pr, "fused": ps, "margin": margins.get(i).copied(),
                "class": format!("{:?}", n.class), "namespace": n.namespace, "title": n.title,
                "created_at": n.created_at, "importance": n.importance,
                "content": n.content.chars().take(1500).collect::<String>(), "len": n.content.len(),
            }))
        })
        .collect();
    serde_json::json!({"pool": rows, "qdf": qdf, "n_units": n_units})
}

// ---------------------------------------------------------------------------------------------- configuration
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    pub abstain: bool,
    pub correction: bool,
    pub diversity: bool,
    pub refmap: bool,
}
impl Flags {
    pub fn parse(s: &str) -> Flags {
        let mut f = Flags::default();
        for t in s.split(',').map(|t| t.trim().to_ascii_lowercase()) {
            match t.as_str() {
                "all" | "1" => {
                    f = Flags {
                        abstain: true,
                        correction: true,
                        diversity: true,
                        refmap: true,
                    };
                }
                "abstain" => f.abstain = true,
                "correction" => f.correction = true,
                "diversity" => f.diversity = true,
                "refmap" => f.refmap = true,
                _ => {}
            }
        }
        f
    }
    pub fn from_env() -> Flags {
        std::env::var("SUBSTRATE_RECALL_V2")
            .map(|v| Flags::parse(&v))
            .unwrap_or_default()
    }
    pub fn any(&self) -> bool {
        self.abstain || self.correction || self.diversity || self.refmap
    }
}

#[derive(Clone, Debug)]
pub struct Params {
    /// V3 opt-in. False retains the original title/Jaccard policy.
    pub source_exact_duplicates: bool,
    /// abstain: only terms with idf >= this count as distinctive (idf of a term seen in <~0.25% of units is ~6)
    pub abs_idf_min: f64,
    /// abstain: fraction of distinctive idf mass that must be missing from the candidates
    pub abs_miss_frac: f64,
    /// abstain: top reranker margin must be below this (margins unavailable => this check is skipped)
    pub abs_margin_max: f32,
    /// abstain: a top margin below this abstains outright (calibrated on gold + held-out)
    pub abs_margin_floor: f32,
    /// abstain: when margins are unavailable require this (stricter) missing fraction
    pub abs_miss_frac_nomargin: f64,
    /// abstain: how many top candidates must contain a term for it to count as supported
    pub abs_top_n: usize,
    /// correction: declaration must sit within this many leading chars of the content
    pub corr_head: usize,
    /// correction: declaring node may trail the corrected node by at most this margin
    pub corr_gap: f32,
    /// correction: without margins, max rank distance the declaring node may be moved
    pub corr_rank_span: usize,
    /// correction: minimum distinctive query terms shared by both nodes when namespaces are unrelated
    pub corr_shared_terms: usize,
    /// diversity: max members of one duplicate cluster inside the delivered top-k
    pub dup_cap: usize,
    /// diversity: content-head Jaccard at/above which two nodes are the same cluster
    pub dup_jaccard: f64,
    /// RECALL-MINT E2 (`SUBSTRATE_RV2_DUP_CAP_NS=N`, 0 = off): max members of one duplicate cluster that
    /// share the EXACT namespace (session snapshots, repeated ledger closeouts) inside the top-k; the
    /// newest member takes the cluster's best slot. Off = the pass is byte-identical to before.
    pub dup_cap_ns: usize,
    /// diversity: idf floor for aspect terms
    pub aspect_idf: f64,
    /// refmap: at most this many maps are promoted
    pub map_max: usize,
    /// diversity (SUBSTRATE_ASPECT_BEST_COVER=1, default off): when no top-k item covers an aspect, move in the BEST-covering candidate, not the first one that clears 0.5
    pub aspect_best: bool,
    /// diversity (SUBSTRATE_ASPECT_COVER_TOP=n, default 0 = off): a moved-in aspect cover lands no lower than rank n instead of the last slot
    pub aspect_top: usize,
}
impl Default for Params {
    fn default() -> Self {
        // RECALL-MINT E5: SUBSTRATE_RV2_ABS_MARGIN_FLOOR overrides the margin-only abstention floor
        // (default 1.75 unchanged).
        let floor = std::env::var("SUBSTRATE_RV2_ABS_MARGIN_FLOOR")
            .ok()
            .and_then(|v| v.parse::<f32>().ok())
            .unwrap_or(1.75);
        Params {
            source_exact_duplicates: std::env::var("SUBSTRATE_V3_DUPLICATE_POLICY").as_deref()
                == Ok("source_exact"),
            abs_idf_min: 6.0,
            abs_miss_frac: 0.30,
            abs_margin_max: 6.0,
            abs_margin_floor: floor,
            abs_miss_frac_nomargin: 0.5,
            abs_top_n: 12,
            corr_head: 260,
            corr_gap: 3.0,
            corr_rank_span: 10,
            corr_shared_terms: 2,
            dup_cap: 2,
            dup_jaccard: 0.8,
            aspect_idf: 4.0,
            map_max: 2,
            aspect_best: std::env::var("SUBSTRATE_ASPECT_BEST_COVER")
                .map(|v| v.trim() == "1")
                .unwrap_or(false),
            aspect_top: std::env::var("SUBSTRATE_ASPECT_COVER_TOP")
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0),
            dup_cap_ns: std::env::var("SUBSTRATE_RV2_DUP_CAP_NS")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0),
        }
    }
}
impl Params {
    /// "key=val,key=val" lab override (only reachable when SUBSTRATE_RECALL_DEBUG_POOL=1).
    pub fn with_overrides(mut self, spec: &str) -> Params {
        for kv in spec.split(',') {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            let f = v.parse::<f64>().ok().filter(|x| x.is_finite());
            match (k, f) {
                ("abs_idf_min", Some(x)) => self.abs_idf_min = x,
                ("abs_miss_frac", Some(x)) => self.abs_miss_frac = x,
                ("abs_margin_max", Some(x)) if (x as f32).is_finite() => {
                    self.abs_margin_max = x as f32
                }
                ("abs_margin_floor", Some(x)) if (x as f32).is_finite() => {
                    self.abs_margin_floor = x as f32
                }
                ("abs_miss_frac_nomargin", Some(x)) => self.abs_miss_frac_nomargin = x,
                ("abs_top_n", Some(x)) if x >= 0.0 => self.abs_top_n = x as usize,
                ("corr_head", Some(x)) if x >= 0.0 => self.corr_head = x as usize,
                ("corr_gap", Some(x)) if (x as f32).is_finite() => self.corr_gap = x as f32,
                ("corr_rank_span", Some(x)) if x >= 0.0 => self.corr_rank_span = x as usize,
                ("corr_shared_terms", Some(x)) if x >= 0.0 => self.corr_shared_terms = x as usize,
                ("dup_cap", Some(x)) if x >= 0.0 => self.dup_cap = x as usize,
                ("dup_jaccard", Some(x)) => self.dup_jaccard = x,
                ("dup_cap_ns", Some(x)) if x >= 0.0 => self.dup_cap_ns = x as usize,
                ("aspect_idf", Some(x)) => self.aspect_idf = x,
                ("map_max", Some(x)) if x >= 0.0 => self.map_max = x as usize,
                ("aspect_best", Some(x)) => self.aspect_best = x != 0.0,
                ("aspect_top", Some(x)) if x >= 0.0 => self.aspect_top = x as usize,
                _ => {}
            }
        }
        self
    }
}

// ---------------------------------------------------------------------------------------------- text helpers
const STOP: &[&str] = &[
    "the", "and", "for", "are", "was", "were", "what", "when", "where", "which", "who", "whom",
    "whose", "why", "how", "does", "did", "doing", "done", "has", "have", "had", "this", "that",
    "these", "those", "there", "here", "with", "from", "about", "into", "onto", "over", "under",
    "than", "then", "them", "they", "their", "its", "our", "your", "you", "not", "but", "can",
    "could", "would", "should", "will", "shall", "may", "might", "must", "any", "all", "some",
    "one", "two", "also", "still", "just", "very", "tell", "show", "list", "find", "give",
    "explain", "describe", "please", "get", "got", "use", "used", "using", "out", "off", "per",
    "via", "been", "being", "say", "said", "owner", "thing", "things", "stuff", "new", "old",
    "now", "ever", "every", "each", "both", "same", "other", "another", "such", "only", "more",
    "most", "less", "like",
];
/// Words that describe the *kind* of question, never its subject.
const GENERIC: &[&str] = &[
    "port",
    "ports",
    "listen",
    "listens",
    "listening",
    "run",
    "runs",
    "running",
    "command",
    "line",
    "script",
    "schedule",
    "often",
    "timer",
    "unit",
    "service",
    "services",
    "host",
    "hostname",
    "located",
    "location",
    "path",
    "store",
    "address",
    "daemon",
    "process",
    "systemd",
    "live",
    "current",
    "currently",
    "decide",
    "decided",
    "result",
    "results",
    "outcome",
    "happened",
    "happen",
    "describe",
    "architecture",
    "policy",
    "owner",
    "owns",
    "status",
    "version",
    "name",
    "date",
    "time",
    "date",
    "report",
    "reported",
    "design",
    "does",
    "work",
    "works",
    "working",
    "change",
    "changed",
    "changes",
];
fn is_stop(t: &str) -> bool {
    STOP.contains(&t)
}
fn stem(t: &str) -> String {
    let n = t.chars().count();
    if n > 6 {
        for suf in ["ing", "ers", "er", "ed", "es", "s"] {
            if let Some(r) = t.strip_suffix(suf) {
                if r.chars().count() >= 5 {
                    return r.to_string();
                }
            }
        }
    } else if n > 4 {
        if let Some(r) = t.strip_suffix('s') {
            return r.to_string();
        }
    }
    t.to_string()
}
pub fn toks(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.chars().count() > 2)
        .map(|t| t.to_string())
        .collect()
}
/// W1-P4: distinctive (non-stop, non-generic) query terms, de-duplicated; used by the rerank tier-1 lexical margin.
pub fn content_terms(q: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    toks(q)
        .into_iter()
        .filter(|t| !is_stop(t) && !GENERIC.contains(&t.as_str()) && seen.insert(t.clone()))
        .collect()
}
fn idf(df: usize, n: usize) -> f64 {
    let (df, n) = (df as f64, (n.max(1)) as f64);
    ((n - df + 0.5) / (df + 0.5) + 1.0).ln()
}
#[derive(Clone, Debug)]
pub struct QTerm {
    pub term: String,
    pub stem: String,
    pub idf: f64,
    pub generic: bool,
}
fn query_terms(q: &str, qdf: &[(String, usize)], n_units: usize) -> Vec<QTerm> {
    let dfm: HashMap<&str, usize> = qdf.iter().map(|(t, d)| (t.as_str(), *d)).collect();
    let mut seen = HashSet::new();
    let mut out = vec![];
    for t in toks(q) {
        if is_stop(&t) || !seen.insert(t.clone()) {
            continue;
        }
        let df = dfm.get(t.as_str()).copied();
        let i = match (df, n_units) {
            (Some(d), n) if n > 0 => idf(d, n),
            _ => 0.0,
        };
        out.push(QTerm {
            stem: stem(&t),
            generic: GENERIC.contains(&t.as_str()),
            term: t,
            idf: i,
        });
    }
    out
}

/// One candidate. `margin` is the raw reranker margin (None when the rerank outcome carried no model scores).
#[derive(Clone, Debug)]
pub struct Item<'a> {
    pub source_node: Option<&'a Node>,
    pub id: u64,
    pub title: &'a str,
    pub ns: &'a str,
    pub content: &'a str,
    pub created: i64,
    pub margin: Option<f32>,
    pub extra: bool,
    pub nav: bool,
    pub nav_project: Option<&'a str>,
}
impl<'a> Item<'a> {
    fn hay(&self) -> String {
        format!("{}\n{}\n{}", self.title, self.ns, self.content).to_lowercase()
    }
    fn head(&self, n: usize) -> String {
        self.content.chars().take(n).collect()
    }
}

// ---------------------------------------------------------------------------------------------- result
#[derive(Clone, Debug)]
pub struct Abstain {
    pub missing: Vec<String>,
    pub coverage: f64,
    pub top_margin: Option<f32>,
}
#[derive(Clone, Debug, Default)]
pub struct Adjusted {
    pub ids: Vec<u64>,
    pub abstain: Option<Abstain>,
    pub notes: Vec<String>,
    /// W1-P4: an infra map covering every named entity was promoted (positive evidence)
    pub map_matched: bool,
    /// W3-P2: (declaring node, node it corrects) pairs from the correction pass -> `supersedes` edge
    /// PROPOSALS (the wire persists them only with SUBSTRATE_EDGE_PROPOSALS=1; this module never writes)
    pub edge_proposals: Vec<(u64, u64)>,
    pub signals: Option<Signals>,
}
/// W1-P5: abstain evidence signals, computed on every /context rerank (independent of the abstain flag) so renderers
/// can show weak_match without suppressing hits. `weak` = the abstain heuristic would fire (false when an infra map matched).
#[derive(Clone, Debug)]
pub struct Signals {
    pub missing: Vec<String>,
    pub coverage: f64,
    pub top_margin: Option<f32>,
    pub weak: bool,
}

/// Entry point used by the wire. `post_ids`/`margins` are the reranked pool (margins empty when unavailable);
/// `map_nodes` are scoped infra-map lookups (may overlap the pool).
pub fn run(
    q: &str,
    nodes: &[(Node, f64)],
    map_nodes: &[(Node, f64)],
    post_ids: &[u64],
    margins: &[f32],
    qdf: &[(String, usize)],
    n_units: usize,
    flags: &Flags,
    p: &Params,
    k: usize,
) -> Adjusted {
    let by: HashMap<u64, &Node> = nodes
        .iter()
        .chain(map_nodes.iter())
        .map(|(n, _)| (n.id, n))
        .collect();
    let mut items: Vec<Item> = vec![];
    let mut have = HashSet::new();
    for (i, id) in post_ids.iter().enumerate() {
        if let Some(n) = by.get(id) {
            if have.insert(*id) {
                items.push(Item {
                    source_node: Some(n),
                    id: *id,
                    title: &n.title,
                    ns: &n.namespace,
                    content: &n.content,
                    created: n.created_at,
                    margin: margins.get(i).copied(),
                    extra: false,
                    nav: n.project_navigation.is_some(),
                    nav_project: n
                        .project_navigation
                        .as_ref()
                        .filter(|n| n.locator_mask() & project_locator_mask(q) != 0)
                        .map(|n| n.project()),
                });
            }
        }
    }
    for (n, _) in map_nodes {
        if have.insert(n.id) {
            items.push(Item {
                source_node: Some(n),
                id: n.id,
                title: &n.title,
                ns: &n.namespace,
                content: &n.content,
                created: n.created_at,
                margin: None,
                extra: true,
                nav: n.project_navigation.is_some(),
                nav_project: n
                    .project_navigation
                    .as_ref()
                    .filter(|n| n.locator_mask() & project_locator_mask(q) != 0)
                    .map(|n| n.project()),
            });
        }
    }
    adjust_items(q, &items, qdf, n_units, flags, p, k)
}

/// W1-P4 tier-1 refmap hit: for a lookup-shaped query, would the refmap pass promote an infra map / navigation node that
/// covers every named entity? Then the answer is the map and the full KaLM pass cannot change what matters (it only orders
/// ranks behind the promoted maps). Pure function of the fused pool; no model work.
pub fn refmap_dominates(
    q: &str,
    nodes: &[(Node, f64)],
    map_nodes: &[(Node, f64)],
    qdf: &[(String, usize)],
    n_units: usize,
    p: &Params,
    k: usize,
) -> bool {
    if !lookup_shaped(q) {
        return false;
    }
    let ids: Vec<u64> = nodes.iter().map(|(n, _)| n.id).collect();
    let f = Flags {
        refmap: true,
        ..Flags::default()
    };
    run(q, nodes, map_nodes, &ids, &[], qdf, n_units, &f, p, k).map_matched
}

/// A subject word of a lookup question: its joined form ("ttdrain") and informative components.
#[derive(Clone, Debug)]
struct SubjWord {
    joined: String,
    comps: Vec<String>,
}
impl SubjWord {
    fn forms(&self) -> Vec<String> {
        let mut v = vec![self.joined.clone()];
        for c in &self.comps {
            v.push(c.clone());
            v.push(stem(c));
        }
        v.sort();
        v.dedup();
        v
    }
}
/// Words made only of stop/generic components describe the question kind, not its subject.
fn subject_words(q: &str) -> Vec<SubjWord> {
    let mut out = vec![];
    for raw in q.split_whitespace() {
        let w: String = raw
            .trim_matches(|c: char| !c.is_alphanumeric())
            .to_lowercase();
        if w.is_empty() {
            continue;
        }
        let all: Vec<String> = split_alnum(&w)
            .into_iter()
            .filter(|c| c.chars().count() > 1)
            .collect();
        let comps: Vec<String> = all
            .iter()
            .filter(|c| {
                (c.chars().count() >= 3 || c.chars().all(|x| x.is_ascii_digit()))
                    && !is_stop(c)
                    && !GENERIC.contains(&c.as_str())
            })
            .cloned()
            .collect();
        if comps.is_empty() {
            continue;
        }
        out.push(SubjWord {
            joined: w.chars().filter(|c| c.is_alphanumeric()).collect(),
            comps,
        });
    }
    out
}
/// split on non-alphanumerics and on letter/digit boundaries
fn split_alnum(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut prev_digit: Option<bool> = None;
    for c in s.chars() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_digit = None;
            continue;
        }
        let d = c.is_ascii_digit();
        if let Some(pd) = prev_digit {
            if pd != d && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        }
        cur.push(c);
        prev_digit = Some(d);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}
/// A subject word matches a leaf when its joined form equals a leaf form, or EVERY informative component does
/// (so `sapphire-relay.service` does not match `relay-router`).
fn word_matches_leaf(w: &SubjWord, leaf: &HashSet<String>) -> bool {
    leaf.contains(&w.joined)
        || w.comps
            .iter()
            .all(|c| leaf.contains(c) || leaf.contains(&stem(c)))
}
fn leaf_forms(leaf: &str) -> HashSet<String> {
    let parts: Vec<String> = leaf
        .to_lowercase()
        .split(['-', '_', '/', '.'])
        .filter(|p| !p.is_empty())
        .map(|p| p.to_string())
        .collect();
    let mut set = HashSet::new();
    for p in &parts {
        set.insert(p.clone());
        set.insert(stem(p));
        for c in split_alnum(p) {
            if c.chars().count() >= 3 || c.chars().all(|x| x.is_ascii_digit()) {
                set.insert(stem(&c));
                set.insert(c);
            }
        }
    }
    for w in parts.windows(2) {
        set.insert(format!("{}{}", w[0], w[1]));
    }
    set
}

/// Locator intent, not a claim that a retrieved project's historical body is current.
pub fn project_locator_mask(q: &str) -> u8 {
    let t = split_alnum(&q.to_lowercase());
    let has = |w: &str| t.iter().any(|x| x == w);
    u8::from(has("wiki"))
        | (u8::from(has("git") || has("repository") || has("repo")) << 1)
        | (u8::from(has("northstar") || (has("north") && has("star"))) << 2)
        | (u8::from(has("roadmap")) << 3)
        | (u8::from(has("code") && has("state")) << 4)
        | (u8::from(has("bot") && has("ledger")) << 5)
}
pub fn project_locator_query(q: &str) -> bool {
    project_locator_mask(q) != 0
}
pub fn structured_locator_matches(q: &str, n: &Node) -> bool {
    lookup_shaped(q)
        && n.project_navigation
            .as_ref()
            .map(|nav| {
                nav.locator_mask() & project_locator_mask(q) != 0
                    && navigation_project_matches(q, nav.project())
            })
            .unwrap_or(false)
}

/// Match every project/entity word against the DECLARED project label. Locator
/// vocabulary cannot make an unrelated ledger or project's prose qualify.
/// Empty/ambiguous subject yields no structured navigation injection.
pub fn navigation_project_matches(q: &str, project: &str) -> bool {
    const LOCATOR: &[&str] = &[
        "wiki",
        "git",
        "repository",
        "repo",
        "roadmap",
        "northstar",
        "north",
        "star",
        "code",
        "state",
        "status",
        "bot",
        "ledger",
        "project",
        "current",
        "latest",
        "find",
        "show",
        "link",
        "links",
        "source",
        "documentation",
        "docs",
        "entrypoint",
        "entry",
        "point",
        "navigation",
        "please",
        "located",
    ];
    let subjects: Vec<_> = subject_words(q)
        .into_iter()
        .filter(|w| !w.comps.iter().all(|c| LOCATOR.contains(&c.as_str())))
        .collect();
    let label = leaf_forms(project);
    !subjects.is_empty() && subjects.iter().all(|w| word_matches_leaf(w, &label))
}

pub fn lookup_shaped(q: &str) -> bool {
    let l = q.to_lowercase();
    let words: Vec<&str> = l
        .split(|c: char| !c.is_alphanumeric() && c != '-')
        .filter(|w| !w.is_empty())
        .collect();
    let nav_cue = project_locator_query(q)
        || l.contains("entrypoint")
        || l.contains("entry point")
        || l.contains("navigation");
    if words.is_empty() || words.len() > if nav_cue { 22 } else { 14 } {
        return false;
    }
    let cue = [
        "port",
        "ports",
        "listen",
        "listens",
        "runs",
        "run",
        "command",
        "script",
        "timer",
        "unit",
        "service",
        "host",
        "hostname",
        "resident",
        "where",
        "located",
        "path",
        "daemon",
        "systemd",
        "schedule",
        "entrypoint",
        "entry",
        "navigation",
    ];
    let narr = [
        "why", "happened", "decide", "decided", "said", "incident", "cause", "outcome", "result",
        "results", "failed", "history", "changed", "ruling", "ruled", "rule", "root",
    ];
    (project_locator_query(q) || words.iter().any(|w| cue.contains(w)) || l.contains("how often"))
        && !words.iter().any(|w| narr.contains(w))
}

pub fn adjust_items(
    q: &str,
    items: &[Item],
    qdf: &[(String, usize)],
    n_units: usize,
    flags: &Flags,
    p: &Params,
    k: usize,
) -> Adjusted {
    let mut out = Adjusted::default();
    let qt = query_terms(q, qdf, n_units);
    let mut order: Vec<usize> = (0..items.len()).filter(|&i| !items[i].extra).collect();
    let mut notes = vec![];

    // ---- refmap: promote / inject infra maps (and project-navigation nodes) for short lookup questions
    let mut map_matched = false;
    if flags.refmap && lookup_shaped(q) {
        let words = subject_words(q);
        let ql = q.to_lowercase();
        let locator_query = project_locator_query(q);
        let nav_query =
            ql.contains("entrypoint") || ql.contains("entry point") || ql.contains("navigation");
        // (leaf overlap, ratio*1000, head overlap, item index)
        let mut cands: Vec<(usize, usize, usize, usize)> = vec![];
        for (i, it) in items.iter().enumerate() {
            let head = format!("{} {}", it.title, it.head(400)).to_lowercase();
            let hov = words
                .iter()
                .filter(|w| w.forms().iter().any(|f| head.contains(f.as_str())))
                .count();
            if locator_query
                && it
                    .nav_project
                    .map(|label| navigation_project_matches(q, label))
                    .unwrap_or(false)
            {
                // Structural locator match outranks incidental infrastructure words,
                // without claiming freshness or assigning a calibrated confidence.
                cands.push((words.len() + 1, 1000, hov, i));
            } else if let Some(leaf) = it.ns.strip_prefix("infra/map/") {
                if locator_query && !navigation_project_matches(q, leaf) {
                    continue;
                }
                let leaf_t = leaf_forms(leaf);
                let ov = words
                    .iter()
                    .filter(|w| word_matches_leaf(w, &leaf_t))
                    .count();
                if ov < 1 {
                    continue;
                }
                let comps = split_alnum(&leaf.to_lowercase())
                    .into_iter()
                    .filter(|c| {
                        c.chars().count() > 1
                            && !(c.chars().all(|x| x.is_ascii_digit()) && c.len() > 5)
                    })
                    .count()
                    .max(1);
                cands.push((ov, ov * 1000 / comps, hov, i));
            } else if !locator_query && nav_query && it.nav && hov >= 1 {
                cands.push((2, 1000, hov, i)); // a navigation entrypoint asked for by name outranks incidental map overlaps
            }
        }
        // best leaf overlap, then tightest leaf, then head overlap; ties keep pool order (pool items before extras, then index)
        cands.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then(b.1.cmp(&a.1))
                .then(b.2.cmp(&a.2))
                .then(items[a.3].extra.cmp(&items[b.3].extra))
                .then(a.3.cmp(&b.3))
        });
        let chosen: Vec<usize> = cands.iter().take(p.map_max).map(|c| c.3).collect();
        if !chosen.is_empty() {
            // a map only counts as positive evidence (suppressing abstention) when it covers every named entity in the query
            let ent = entity_terms(q);
            let blob: String = chosen
                .iter()
                .map(|&i| format!("{} {} {}", items[i].ns, items[i].title, items[i].head(400)))
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            map_matched = (locator_query
                && chosen.iter().any(|&i| {
                    items[i]
                        .nav_project
                        .map(|p| navigation_project_matches(q, p))
                        .unwrap_or(false)
                }))
                || ent.iter().all(|e| blob.contains(e.as_str()));
            let mut no: Vec<usize> = chosen.clone();
            no.extend(order.iter().copied().filter(|i| !chosen.contains(i)));
            order = no;
            notes.push(format!(
                "refmap:{}",
                chosen
                    .iter()
                    .map(|&i| items[i].id.to_string())
                    .collect::<Vec<_>>()
                    .join("+")
            ));
        }
    }

    out.map_matched = map_matched;
    // ---- abstain (never when an infra map matched: that is positive evidence)
    let sig = abstain_signals(q, &qt, items, &order, p).map(|mut s| {
        s.weak = s.weak && !map_matched;
        s
    });
    out.signals = sig.clone();
    if flags.abstain && !map_matched {
        if let Some(s) = sig {
            if s.weak {
                out.abstain = Some(Abstain {
                    missing: s.missing,
                    coverage: s.coverage,
                    top_margin: s.top_margin,
                });
                out.notes = notes;
                return out;
            }
        }
    }

    // ---- correction chain
    if flags.correction {
        correction_pass(
            items,
            &mut order,
            &qt,
            p,
            &mut notes,
            &mut out.edge_proposals,
        );
    }

    // ---- diversity
    if flags.diversity {
        diversity_pass(q, items, &mut order, &qt, p, k, &mut notes);
    }

    out.ids = order.iter().map(|&i| items[i].id).collect();
    out.notes = notes;
    out
}

// ---------------------------------------------------------------------------------------------- abstain
/// Query words that look like named entities (digits, hyphen/underscore/dot compounds, mid-sentence capitals,
/// ALLCAPS, CamelCase): their components. Plain lowercase action words/nouns are never "missing entities".
fn entity_terms(q: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut sentence_start = true;
    for raw in q.split_whitespace() {
        let w = raw.trim_matches(|c: char| !c.is_alphanumeric());
        let was_start = sentence_start;
        sentence_start = raw.ends_with(['.', '?', '!', ':']);
        if w.is_empty() {
            continue;
        }
        let has_digit = w.chars().any(|c| c.is_ascii_digit());
        let compound = w
            .trim_matches('-')
            .chars()
            .any(|c| matches!(c, '-' | '_' | '.'))
            && w.chars().filter(|c| c.is_alphanumeric()).count() >= 4;
        let first_up = w.chars().next().map(|c| c.is_uppercase()).unwrap_or(false);
        let all_up =
            w.chars().count() >= 3 && w.chars().all(|c| c.is_uppercase() || c.is_ascii_digit());
        let camel = first_up
            && w.chars().skip(1).any(|c| c.is_uppercase())
            && w.chars().any(|c| c.is_lowercase());
        let quoted = raw.starts_with(['"', '\'', '\u{201c}']);
        if has_digit || compound || (first_up && !was_start) || all_up || camel || quoted {
            let wl = w.to_lowercase();
            for c in split_alnum(&wl) {
                out.insert(c);
            }
            for c in wl
                .split(|c: char| !c.is_alphanumeric())
                .filter(|c| !c.is_empty())
            {
                out.insert(c.to_string());
            }
        }
    }
    out
}
fn abstain_signals(
    q: &str,
    qt: &[QTerm],
    items: &[Item],
    order: &[usize],
    p: &Params,
) -> Option<Signals> {
    if order.is_empty() {
        return None;
    }
    let top_margin = order
        .iter()
        .filter_map(|&i| items[i].margin)
        .fold(None, |a: Option<f32>, m| Some(a.map_or(m, |x| x.max(m))));
    let ent = entity_terms(q);
    let distinct: Vec<&QTerm> = qt
        .iter()
        .filter(|t| t.idf >= p.abs_idf_min && !t.generic && ent.contains(&t.term))
        .collect();
    let top: Vec<String> = order
        .iter()
        .take(p.abs_top_n)
        .map(|&i| items[i].hay())
        .collect();
    let present = |t: &QTerm| {
        top.iter()
            .any(|h| h.contains(t.term.as_str()) || h.contains(t.stem.as_str()))
    };
    let total: f64 = distinct.iter().map(|t| t.idf).sum();
    let missing: Vec<&&QTerm> = distinct.iter().filter(|t| !present(t)).collect();
    let miss_mass: f64 = missing.iter().map(|t| t.idf).sum();
    let frac = if total > 0.0 { miss_mass / total } else { 0.0 };
    let weak = match top_margin {
        // the reranker found nothing that answers the question (calibrated floor), or found only a
        // mediocre match while distinctive query terms are absent from every top candidate
        Some(m) => m < p.abs_margin_floor || (m < p.abs_margin_max && frac >= p.abs_miss_frac),
        None => frac >= p.abs_miss_frac_nomargin,
    };
    Some(Signals {
        missing: missing.iter().map(|t| t.term.clone()).collect(),
        coverage: 1.0 - frac,
        top_margin,
        weak,
    })
}

// ---------------------------------------------------------------------------------------------- correction
const MARKERS: &[&str] = &[
    "CORRECTION",
    "CORRECTS",
    "SUPERSEDES",
    "ROLLED BACK",
    "RETIRED",
];
/// Banners where the node says IT is the stale one (the correction lives elsewhere): never a declarer.
const SELF_STALE: &[&str] = &[
    "SUPERSEDED BY",
    "SUPERSEDED by",
    "READ FIRST: STALE",
    "READ FIRST: SUPERSEDED",
    "READ FIRST: RETRACTED",
    "READ FIRST: CORRECTED",
    "RETRACTED by",
    "[status: CONTESTED]",
    "NO LONGER CURRENT",
];
pub fn declares_correction(it: &Item, head: usize) -> bool {
    let h: String = it.head(head);
    if SELF_STALE.iter().any(|m| h.contains(m)) {
        return false;
    }
    MARKERS
        .iter()
        .any(|m| h.contains(m) || it.title.contains(m))
}
fn ns_family(ns: &str) -> String {
    let l = ns.to_lowercase();
    let l = l
        .trim_end_matches("-correction")
        .trim_end_matches("-corrected")
        .trim_end_matches("-retired");
    l.to_string()
}
fn newer(a: &Item, b: &Item) -> bool {
    (a.created, a.id) > (b.created, b.id)
}
fn correction_pass(
    items: &[Item],
    order: &mut Vec<usize>,
    qt: &[QTerm],
    p: &Params,
    notes: &mut Vec<String>,
    props: &mut Vec<(u64, u64)>,
) {
    let dterms: Vec<&QTerm> = qt
        .iter()
        .filter(|t| !t.generic && t.idf >= p.abs_idf_min * 0.6)
        .collect();
    let hays: Vec<String> = items.iter().map(|i| i.hay()).collect();
    let mut pos = 0;
    while pos < order.len() {
        let di = order[pos];
        let d = &items[di];
        if d.extra || !declares_correction(d, p.corr_head) {
            pos += 1;
            continue;
        }
        // The declaration must still occur early (declares_correction above).
        // Its entity/endpoint evidence may follow the explanation and receipts.
        // Bound topic inspection independently; this is ranking evidence, not
        // permission to supersede across namespaces or approve a mutation.
        const CORRECTION_TOPIC_CHARS: usize = 1024;
        let dhead = format!("{} {}", d.title, d.head(CORRECTION_TOPIC_CHARS)).to_lowercase();
        let d_head_hits = dterms
            .iter()
            .filter(|t| dhead.contains(t.term.as_str()) || dhead.contains(t.stem.as_str()))
            .count();
        let declaration_topic =
            format!("{} {}", d.title, d.head(p.corr_head.saturating_add(40))).to_lowercase();
        // A later incidental paragraph sharing a port and subject is not enough:
        // the declaration itself must name a distinctive nonnumeric subject.
        let subject_anchored = dterms.iter().any(|t| {
            t.term.chars().any(char::is_alphabetic)
                && (declaration_topic.contains(t.term.as_str())
                    || declaration_topic.contains(t.stem.as_str()))
        });
        // earliest-ranked older same-topic node ranked above d
        let mut target: Option<usize> = None;
        for (opos, &oi) in order.iter().enumerate().take(pos) {
            let o = &items[oi];
            if o.extra || declares_correction(o, p.corr_head) && newer(o, d) {
                continue;
            }
            if !newer(d, o) {
                continue;
            }
            let fam_d = ns_family(d.ns);
            let fam_o = ns_family(o.ns);
            // same family: the correction lives next to what it corrects (`x` / `x-CORRECTION`)
            let same_family = !fam_d.is_empty() && fam_d == fam_o;
            let in_both = |t: &&&QTerm| {
                (hays[di].contains(t.term.as_str()) || hays[di].contains(t.stem.as_str()))
                    && (hays[oi].contains(t.term.as_str()) || hays[oi].contains(t.stem.as_str()))
            };
            let shared = dterms.iter().filter(in_both).count();
            // otherwise: both talk about >= N of the query's distinctive terms AND the declaration itself is about them up front
            let topical = same_family
                || (subject_anchored
                    && shared >= p.corr_shared_terms
                    && d_head_hits >= p.corr_shared_terms);
            if !topical {
                continue;
            }
            let near = match (d.margin, o.margin) {
                (Some(a), Some(b)) => a >= b - p.corr_gap,
                _ => pos - opos <= p.corr_rank_span,
            };
            if near {
                target = Some(opos);
                break;
            }
        }
        if let Some(t) = target {
            let moved = order.remove(pos);
            order.insert(t, moved);
            notes.push(format!("correction:{}>{}", d.id, items[order[t + 1]].id));
            props.push((d.id, items[order[t + 1]].id));
        }
        pos += 1;
    }
}

// ---------------------------------------------------------------------------------------------- diversity
fn jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let i = a.intersection(b).count() as f64;
    i / ((a.len() + b.len()) as f64 - i)
}
fn diversity_pass(
    q: &str,
    items: &[Item],
    order: &mut Vec<usize>,
    qt: &[QTerm],
    p: &Params,
    k: usize,
    notes: &mut Vec<String>,
) {
    let k = k.max(1);
    if p.source_exact_duplicates {
        notes.push("dup_policy:source_exact".into());
    }
    // (b) duplicate clusters: capped inside the delivered top-k, extras pushed behind it
    let sets: Vec<HashSet<String>> = items
        .iter()
        .map(|i| toks(&i.head(300)).into_iter().collect())
        .collect();
    let same = |a: usize, b: usize| -> bool {
        let (x, y) = (&items[a], &items[b]);
        if p.source_exact_duplicates {
            return match (x.source_node, y.source_node) {
                (Some(a), Some(b)) => crate::v3::identity::same_evidence(a, b),
                _ => false,
            };
        }
        (!x.title.is_empty() && x.title == y.title) || jaccard(&sets[a], &sets[b]) >= p.dup_jaccard
    };
    let mut kept: Vec<usize> = vec![];
    let mut pushed: Vec<usize> = vec![];
    let mut rest: Vec<usize> = vec![];
    for &i in order.iter() {
        if kept.len() < k {
            if p.dup_cap_ns > 0 {
                let sib: Vec<usize> = (0..kept.len())
                    .filter(|&pos| items[kept[pos]].ns == items[i].ns && same(i, kept[pos]))
                    .collect();
                if sib.len() >= p.dup_cap_ns {
                    // newest snapshot/closeout represents the cluster at its best-ranked slot
                    let pos = sib[0];
                    if newer(&items[i], &items[kept[pos]]) {
                        pushed.push(kept[pos]);
                        kept[pos] = i;
                    } else {
                        pushed.push(i);
                    }
                    continue;
                }
            }
            let dups = kept.iter().filter(|&&j| same(i, j)).count();
            if dups >= p.dup_cap {
                pushed.push(i);
                continue;
            }
            kept.push(i);
        } else {
            rest.push(i);
        }
    }
    if !pushed.is_empty() {
        notes.push(format!("dupcap:{}", pushed.len()));
    }
    let mut no = kept;
    no.extend(rest);
    no.extend(pushed);
    *order = no;
    // (a) aspect coverage for multi-target queries
    let segs = split_aspects(q);
    if segs.len() < 2 {
        return;
    }
    let seg_terms: Vec<Vec<&QTerm>> = segs
        .iter()
        .map(|s| {
            let st: HashSet<String> = toks(s).into_iter().collect();
            qt.iter()
                .filter(|t| !t.generic && t.idf >= p.aspect_idf && st.contains(&t.term))
                .collect()
        })
        .collect();
    // a term shared by all segments is not discriminating
    let mut uniq: Vec<Vec<&QTerm>> = vec![];
    for (i, ts) in seg_terms.iter().enumerate() {
        uniq.push(
            ts.iter()
                .filter(|t| {
                    !seg_terms
                        .iter()
                        .enumerate()
                        .any(|(j, o)| j != i && o.iter().any(|x| x.term == t.term))
                })
                .cloned()
                .collect(),
        );
    }
    if uniq.iter().filter(|u| !u.is_empty()).count() < 2 {
        return;
    }
    let hays: Vec<String> = items.iter().map(|i| i.hay()).collect();
    let cover = |it: usize, u: &Vec<&QTerm>| -> f64 {
        if u.is_empty() {
            return 0.0;
        }
        u.iter()
            .filter(|t| hays[it].contains(t.term.as_str()) || hays[it].contains(t.stem.as_str()))
            .map(|t| t.idf)
            .sum::<f64>()
            / u.iter().map(|t| t.idf).sum::<f64>()
    };
    let slots = k.min(order.len());
    let mut best_for: Vec<Option<usize>> = vec![];
    for u in &uniq {
        if u.is_empty() {
            best_for.push(None);
            continue;
        }
        let b = order.iter().copied().find(|&i| cover(i, u) >= 0.5);
        // best-fit (p.aspect_best): only when the first-fit cover sits outside the top-k (a move happens anyway), move in the
        // best-covering candidate instead; a strictly greater cover wins, so ties keep the higher-ranked one.
        let b = match b {
            Some(first)
                if p.aspect_best
                    && order
                        .iter()
                        .position(|&x| x == first)
                        .is_some_and(|pos| pos >= slots) =>
            {
                order
                    .iter()
                    .copied()
                    .fold(None::<(usize, f64)>, |acc, i| {
                        let c = cover(i, u);
                        match acc {
                            Some((_, bc)) if bc >= c => acc,
                            _ => Some((i, c)),
                        }
                    })
                    .map(|(i, _)| i)
            }
            other => other,
        };
        best_for.push(b);
    }
    for (si, bf) in best_for.iter().enumerate() {
        let Some(&b) = bf.as_ref() else { continue };
        let bpos = order.iter().position(|&x| x == b).unwrap();
        if bpos < slots {
            continue;
        }
        // victim: lowest-ranked slot in the top-k that is not the chosen cover of another aspect
        let protected: HashSet<usize> = best_for.iter().filter_map(|x| *x).collect();
        if let Some(vpos) = (0..slots)
            .rev()
            .find(|&pos| !protected.contains(&order[pos]))
        {
            let moved = order.remove(bpos);
            let at = if p.aspect_top > 0 {
                vpos.min(p.aspect_top - 1)
            } else {
                vpos
            };
            order.insert(at, moved);
            notes.push(format!("aspect{}:{}", si, items[moved].id));
        }
    }
}
fn split_aspects(q: &str) -> Vec<String> {
    let l = q.to_lowercase();
    let mut segs = vec![l.clone()];
    for sep in [" and ", " & ", ";", " versus ", " vs ", " as well as "] {
        let mut next = vec![];
        for s in segs {
            for part in s.split(sep) {
                if !part.trim().is_empty() {
                    next.push(part.trim().to_string());
                }
            }
        }
        segs = next;
    }
    segs.into_iter().filter(|s| toks(s).len() >= 2).collect()
}

/// Wave 3 A4 (`commit_shown` / L5b): post-delivery skip-seen state tracker.
///
/// Notes are NEVER committed as shown at recall/assembly time or when a turn
/// aborts, times out, fails HTTP delivery (`status != 200`), or produces an
/// incomplete / non-`ok` (`state != "ok"`) memory block. Commits happen strictly
/// once per distinct delivered complete `state="ok"` block, and replays are
/// idempotent.
pub mod skip_seen {
    use std::collections::{HashMap, HashSet, VecDeque};

    pub const MAX_SESSIONS: usize = 4_096;
    pub const MAX_SHOWN_PER_SESSION: usize = 4_096;
    pub const MAX_REPLAY_HORIZON: usize = 512;
    pub const MAX_BLOCK_FINGERPRINTS_PER_SESSION: usize = MAX_REPLAY_HORIZON;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TurnOutcome {
        Delivered,
        Aborted,
        TimedOut,
        TransportFailed,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AssembledTurn {
        pub session: String,
        pub candidate_ids: Vec<u64>,
        pub block: String,
        pub turn_id: Option<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct CommitResult {
        pub committed_ids: Vec<u64>,
        pub replayed: bool,
        pub turn_seq: u64,
        pub block_state: Option<String>,
        pub reason: &'static str,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct TurnReceipt {
        fp: u64,
        seq: u64,
    }

    #[derive(Debug, Default)]
    struct SessionState {
        shown_set: HashSet<u64>,
        shown_order: VecDeque<u64>,
        mark_counts: HashMap<u64, usize>,
        turn_seq: u64,
        recent_fp_set: HashSet<u64>,
        recent_turns: VecDeque<TurnReceipt>,
    }

    impl SessionState {
        fn insert_turn_fp(&mut self, fp: u64) -> Option<u64> {
            if !self.recent_fp_set.insert(fp) {
                return None;
            }
            self.turn_seq += 1;
            let seq = self.turn_seq;
            self.recent_turns.push_back(TurnReceipt { fp, seq });
            while self.recent_turns.len() > MAX_REPLAY_HORIZON {
                if let Some(old) = self.recent_turns.pop_front() {
                    self.recent_fp_set.remove(&old.fp);
                }
            }
            Some(seq)
        }

        fn mark_once(&mut self, id: u64) -> bool {
            if !self.shown_set.insert(id) {
                return false;
            }
            self.shown_order.push_back(id);
            let count = self.mark_counts.entry(id).or_insert(0);
            *count += 1;
            while self.shown_order.len() > MAX_SHOWN_PER_SESSION {
                if let Some(old) = self.shown_order.pop_front() {
                    self.shown_set.remove(&old);
                    self.mark_counts.remove(&old);
                }
            }
            true
        }
    }

    /// Bounded per-session skip-seen tracker adhering to the L5b post-delivery commit contract.
    #[derive(Debug, Default)]
    pub struct ShownTracker {
        sessions: HashMap<String, SessionState>,
        session_order: VecDeque<String>,
    }

    impl ShownTracker {
        pub fn new() -> Self {
            Self::default()
        }
    }

    fn clean_session_id(raw: &str) -> Option<&str> {
        let s = raw.trim();
        if s.is_empty() || s.len() > 128 {
            None
        } else {
            Some(s)
        }
    }

    fn fnv1a_64(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    fn turn_fingerprint(turn_id: Option<&str>, block: &str) -> u64 {
        let canonical = block.trim();
        match turn_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(tid) => {
                let mut h = fnv1a_64(tid.as_bytes());
                h ^= 0xff;
                h = h.wrapping_mul(0x0100_0000_01b3);
                h ^ fnv1a_64(canonical.as_bytes())
            }
            None => fnv1a_64(canonical.as_bytes()),
        }
    }

    /// True iff `text` contains real rendered excerpt content rather than being empty
    /// or placeholder-only (`"..."`, `'\u{2026}'`, dots/whitespace), matching `v3_companion_anchor_ids`
    /// and `v3::render::receipt` semantics.
    pub fn is_non_placeholder_excerpt(text: &str) -> bool {
        text.chars()
            .any(|c| !c.is_whitespace() && c != '.' && c != '\u{2026}')
    }

    fn count_tag_occurrences(haystack: &str, open_prefix: &str) -> usize {
        let bytes = haystack.as_bytes();
        let pat = open_prefix.as_bytes();
        let mut count = 0usize;
        let mut pos = 0usize;
        while let Some(rel) = haystack[pos..].find(open_prefix) {
            let end = pos + rel + pat.len();
            if end < bytes.len() && (bytes[end].is_ascii_whitespace() || bytes[end] == b'>') {
                count += 1;
            }
            pos = end;
        }
        count
    }

    fn find_opening_tag_end(s: &str) -> Option<usize> {
        let mut in_quotes = false;
        let mut escape = false;
        for (idx, ch) in s.char_indices() {
            if escape {
                escape = false;
                continue;
            }
            match ch {
                '\\' if in_quotes => escape = true,
                '"' => in_quotes = !in_quotes,
                '>' if !in_quotes => return Some(idx),
                _ => {}
            }
        }
        None
    }

    fn parse_state_attr(tag_inner: &str) -> Option<String> {
        let bytes = tag_inner.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let key_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
                i += 1;
            }
            let key = &tag_inner[key_start..i];
            if i < bytes.len() && bytes[i] == b'=' {
                i += 1;
                if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                    let val_start = i;
                    while i < bytes.len() && bytes[i] != b'"' {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                    if i >= bytes.len() {
                        return None;
                    }
                    let val = &tag_inner[val_start..i];
                    i += 1;
                    if key == "state" && !val.is_empty() {
                        return Some(val.to_string());
                    }
                } else {
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                }
            }
        }
        None
    }

    enum NoteHeaderKind {
        Full(u64),
        Placeholder,
    }

    /// Parse ONLY column-zero `[m<id>] ...` formatter headers.
    /// Indented lines (`" [m2] ..."`) are escaped note bodies (`context::v3_body`) and return `None`.
    fn parse_column_zero_note_header(line: &str) -> Option<NoteHeaderKind> {
        let rest = line.strip_prefix("[m")?;
        let close = rest.find(']')?;
        let digits = &rest[..close];
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let after = &rest[close + 1..];
        if !after.starts_with(|c: char| c.is_ascii_whitespace()) {
            return None;
        }
        let tail = after.trim_start();
        if tail.eq_ignore_ascii_case("shown earlier") {
            return Some(NoteHeaderKind::Placeholder);
        }
        if !tail.contains('|') {
            return None;
        }
        digits.parse::<u64>().ok().map(NoteHeaderKind::Full)
    }

    /// Parse a single complete `<memory ...>...</memory>` frame, returning `(state, full_note_ids)`.
    /// Rejects truncated, unclosed, concatenated (`ok` + `partial`), non-column-zero headers,
    /// and header lines lacking any real non-placeholder excerpt body.
    pub fn parse_v3_memory_block(block: &str) -> Option<(String, Vec<u64>)> {
        let trimmed = block.trim();
        let after_prefix = trimmed.strip_prefix("<memory")?;
        if !after_prefix.starts_with(|c: char| c.is_ascii_whitespace() || c == '>') {
            return None;
        }
        if count_tag_occurrences(trimmed, "<memory") != 1
            || trimmed.matches("</memory>").count() != 1
        {
            return None;
        }
        let inner_body = trimmed.strip_suffix("</memory>")?;
        let open_end = find_opening_tag_end(inner_body)?;
        let tag_attrs = inner_body[7..open_end].trim();
        let state = parse_state_attr(tag_attrs)?;
        let body = &inner_body[open_end + 1..];

        let mut ids = Vec::new();
        let mut seen = HashSet::new();
        let mut current: Option<(u64, String)> = None;
        let flush_current =
            |cur: &mut Option<(u64, String)>, out: &mut Vec<u64>, seen: &mut HashSet<u64>| {
                if let Some((id, excerpt_buf)) = cur.take() {
                    if is_non_placeholder_excerpt(&excerpt_buf) && seen.insert(id) {
                        out.push(id);
                    }
                }
            };

        for line in body.lines() {
            if let Some(kind) = parse_column_zero_note_header(line) {
                flush_current(&mut current, &mut ids, &mut seen);
                if let NoteHeaderKind::Full(id) = kind {
                    current = Some((id, String::new()));
                }
            } else if line.starts_with("<source_companions") || line == "</source_companions>" {
                flush_current(&mut current, &mut ids, &mut seen);
            } else if let Some((_, ref mut buf)) = current {
                buf.push_str(line);
                buf.push('\n');
            }
        }
        flush_current(&mut current, &mut ids, &mut seen);
        Some((state, ids))
    }

    impl ShownTracker {
        fn touch_session(&mut self, sid: &str) -> &mut SessionState {
            if !self.sessions.contains_key(sid) {
                while self.sessions.len() >= MAX_SESSIONS {
                    if let Some(evict) = self.session_order.pop_front() {
                        self.sessions.remove(&evict);
                    } else {
                        break;
                    }
                }
                self.session_order.push_back(sid.to_string());
                self.sessions
                    .insert(sid.to_string(), SessionState::default());
            }
            self.sessions.get_mut(sid).expect("session just inserted")
        }

        pub fn filter_candidates(&self, session: &str, candidates: &[u64]) -> Vec<u64> {
            let Some(sid) = clean_session_id(session) else {
                return candidates.to_vec();
            };
            let Some(st) = self.sessions.get(sid) else {
                return candidates.to_vec();
            };
            candidates
                .iter()
                .copied()
                .filter(|id| !st.shown_set.contains(id))
                .collect()
        }

        pub fn shown_ids(&self, session: &str) -> Vec<u64> {
            clean_session_id(session)
                .and_then(|sid| self.sessions.get(sid))
                .map_or_else(Vec::new, |st| st.shown_order.iter().copied().collect())
        }

        pub fn is_shown(&self, session: &str, id: u64) -> bool {
            clean_session_id(session)
                .and_then(|sid| self.sessions.get(sid))
                .is_some_and(|st| st.shown_set.contains(&id))
        }

        pub fn mark_count(&self, session: &str, id: u64) -> usize {
            clean_session_id(session)
                .and_then(|sid| self.sessions.get(sid))
                .and_then(|st| st.mark_counts.get(&id).copied())
                .unwrap_or(0)
        }

        pub fn shown_count(&self, session: &str) -> usize {
            clean_session_id(session)
                .and_then(|sid| self.sessions.get(sid))
                .map_or(0, |st| st.shown_set.len())
        }

        pub fn tracked_count_entries(&self, session: &str) -> usize {
            clean_session_id(session)
                .and_then(|sid| self.sessions.get(sid))
                .map_or(0, |st| st.mark_counts.len())
        }

        pub fn turn_seq(&self, session: &str) -> u64 {
            clean_session_id(session)
                .and_then(|sid| self.sessions.get(sid))
                .map_or(0, |st| st.turn_seq)
        }

        /// Assemble a turn's filtered recall bundle without marking any candidate shown.
        /// Notes remain unmarked until `commit_shown` / `commit_assembled` sees
        /// `TurnOutcome::Delivered`, HTTP `200`, and a single complete `state="ok"` `<memory>` block.
        pub fn assemble_turn(
            &mut self,
            session: &str,
            candidates: &[u64],
            block: &str,
        ) -> AssembledTurn {
            self.assemble_turn_with_id(session, candidates, block, None)
        }

        pub fn assemble_turn_with_id(
            &mut self,
            session: &str,
            candidates: &[u64],
            block: &str,
            turn_id: Option<&str>,
        ) -> AssembledTurn {
            let sid = clean_session_id(session).unwrap_or("");
            let candidate_ids = self.filter_candidates(sid, candidates);
            AssembledTurn {
                session: sid.to_string(),
                candidate_ids,
                block: block.to_string(),
                turn_id: turn_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            }
        }

        fn commit_inner(
            &mut self,
            session: &str,
            outcome: TurnOutcome,
            http_status: u16,
            block: &str,
            turn_id: Option<&str>,
            eligible_candidates: Option<&[u64]>,
            structured_full_ids: Option<&[u64]>,
        ) -> CommitResult {
            let Some(sid) = clean_session_id(session) else {
                return CommitResult {
                    committed_ids: Vec::new(),
                    replayed: false,
                    turn_seq: 0,
                    block_state: None,
                    reason: "invalid_session",
                };
            };
            let current_seq = self.turn_seq(sid);
            let parsed = parse_v3_memory_block(block);
            let parsed_state = parsed.as_ref().map(|(st, _)| st.clone());
            if outcome != TurnOutcome::Delivered || http_status != 200 {
                return CommitResult {
                    committed_ids: Vec::new(),
                    replayed: false,
                    turn_seq: current_seq,
                    block_state: parsed_state,
                    reason: "not_delivered_200",
                };
            }
            let Some((state, ids)) = parsed else {
                return CommitResult {
                    committed_ids: Vec::new(),
                    replayed: false,
                    turn_seq: current_seq,
                    block_state: None,
                    reason: "incomplete_block",
                };
            };
            if state != "ok" {
                return CommitResult {
                    committed_ids: Vec::new(),
                    replayed: false,
                    turn_seq: current_seq,
                    block_state: Some(state),
                    reason: "non_ok_state",
                };
            }
            let mut filtered_ids: Vec<u64> = ids
                .into_iter()
                .filter(|id| eligible_candidates.is_none_or(|cand| cand.contains(id)))
                .filter(|id| structured_full_ids.is_none_or(|full| full.contains(id)))
                .collect();
            filtered_ids.dedup();
            if filtered_ids.is_empty() {
                return CommitResult {
                    committed_ids: Vec::new(),
                    replayed: false,
                    turn_seq: current_seq,
                    block_state: Some(state),
                    reason: "no_full_notes",
                };
            }
            let fp = turn_fingerprint(turn_id, block);
            let st = self.touch_session(sid);
            let Some(seq) = st.insert_turn_fp(fp) else {
                return CommitResult {
                    committed_ids: Vec::new(),
                    replayed: true,
                    turn_seq: st.turn_seq,
                    block_state: Some(state),
                    reason: "replayed",
                };
            };
            let mut committed_ids = Vec::new();
            for id in filtered_ids {
                if st.mark_once(id) {
                    committed_ids.push(id);
                }
            }
            CommitResult {
                committed_ids,
                replayed: false,
                turn_seq: seq,
                block_state: Some(state),
                reason: "committed_ok_200",
            }
        }

        /// Commit full notes in `block` as shown for `session` strictly after complete HTTP 200
        /// delivery of a complete `state="ok"` `<memory>` block.
        pub fn commit_shown(
            &mut self,
            session: &str,
            outcome: TurnOutcome,
            http_status: u16,
            block: &str,
        ) -> CommitResult {
            self.commit_inner(session, outcome, http_status, block, None, None, None)
        }
    }

    pub fn commit_shown(
        tracker: &mut ShownTracker,
        session: &str,
        outcome: TurnOutcome,
        http_status: u16,
        block: &str,
    ) -> CommitResult {
        tracker.commit_shown(session, outcome, http_status, block)
    }

    pub fn commit_assembled(
        tracker: &mut ShownTracker,
        turn: &AssembledTurn,
        outcome: TurnOutcome,
        http_status: u16,
    ) -> CommitResult {
        tracker.commit_inner(
            &turn.session,
            outcome,
            http_status,
            &turn.block,
            turn.turn_id.as_deref(),
            Some(&turn.candidate_ids),
            None,
        )
    }

    pub fn commit_assembled_verified(
        tracker: &mut ShownTracker,
        turn: &AssembledTurn,
        structured_full_ids: &[u64],
        outcome: TurnOutcome,
        http_status: u16,
    ) -> CommitResult {
        tracker.commit_inner(
            &turn.session,
            outcome,
            http_status,
            &turn.block,
            turn.turn_id.as_deref(),
            Some(&turn.candidate_ids),
            Some(structured_full_ids),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn it<'a>(
        id: u64,
        ns: &'a str,
        title: &'a str,
        content: &'a str,
        created: i64,
        m: Option<f32>,
    ) -> Item<'a> {
        Item {
            source_node: None,
            id,
            title,
            ns,
            content,
            created,
            margin: m,
            extra: false,
            nav: false,
            nav_project: None,
        }
    }
    fn qd(terms: &[(&str, usize)]) -> Vec<(String, usize)> {
        terms.iter().map(|(t, d)| (t.to_string(), *d)).collect()
    }
    const N: usize = 600_000;
    fn all() -> Flags {
        Flags::parse("all")
    }

    #[test]
    fn source_exact_policy_preserves_distinct_turns_and_caps_real_copies() {
        use crate::node::Class;
        let make = |id, body: &str| {
            Node::new(
                id,
                "conversation date",
                body,
                "fixture/session",
                Class::Memory,
                "speaker",
                100,
            )
        };
        let nodes = vec![
            (make(1, "first independent fact"), 1.0),
            (make(2, "second independent fact"), 0.9),
            (make(3, "first independent fact"), 0.8),
            (make(4, "third independent fact"), 0.7),
        ];
        let mut p = Params::default();
        p.source_exact_duplicates = false;
        p.dup_cap_ns = 1;
        let flags = Flags::parse("diversity");
        let legacy = run(
            "single question",
            &nodes,
            &[],
            &[1, 2, 3, 4],
            &[],
            &[],
            0,
            &flags,
            &p,
            3,
        );
        assert_eq!(legacy.ids[..3], [4, 1, 2]); // legacy treats every equal-title turn as one cluster
        p.source_exact_duplicates = true;
        let fixed = run(
            "single question",
            &nodes,
            &[],
            &[1, 2, 3, 4],
            &[],
            &[],
            0,
            &flags,
            &p,
            3,
        );
        assert_eq!(fixed.ids[..3], [3, 2, 4]); // legitimate identical copy keeps existing newest-ID rule
        assert!(fixed.notes.iter().any(|n| n == "dupcap:1"));
        assert_eq!(fixed.ids.last(), Some(&1));
    }

    #[test]
    fn flags_parse() {
        assert_eq!(Flags::parse("none"), Flags::default());
        assert!(Flags::parse("abstain").abstain && !Flags::parse("abstain").refmap);
        assert!(Flags::parse("all").diversity && Flags::parse("1").correction);
        assert!(!Flags::default().any());
    }
    #[test]
    fn params_override() {
        let p = Params::default().with_overrides("abs_margin_max=3.5,dup_cap=1,nonsense=4");
        assert_eq!(p.abs_margin_max, 3.5);
        assert_eq!(p.dup_cap, 1);
    }
    #[test]
    fn abstains_on_unseen_distinctive_term_with_weak_margin() {
        let items = vec![
            it(
                1,
                "a",
                "t",
                "the kestrel bird facts and a vector store note",
                1,
                Some(2.0),
            ),
            it(2, "a", "t2", "unrelated port listing", 2, Some(1.0)),
        ];
        let q = "Where is the Zorblat-9 vector store located?";
        let d = qd(&[
            ("zorblat", 0),
            ("vector", 900),
            ("store", 5000),
            ("located", 20000),
        ]);
        let a = adjust_items(q, &items, &d, N, &all(), &Params::default(), 5);
        assert!(a.abstain.is_some(), "{:?}", a.notes);
        assert_eq!(a.abstain.unwrap().missing, vec!["zorblat".to_string()]);
    }
    #[test]
    fn does_not_abstain_when_strong_margin_or_term_present() {
        let items = vec![
            it(1, "a", "t", "zorblat service listens on 9", 1, Some(9.0)),
            it(2, "a", "t", "other", 2, Some(1.0)),
        ];
        let d = qd(&[("zorblat", 0), ("service", 100)]);
        assert!(adjust_items(
            "What is the Zorblat service?",
            &items,
            &d,
            N,
            &all(),
            &Params::default(),
            5
        )
        .abstain
        .is_none());
        let items = vec![it(1, "a", "t", "nothing relevant", 1, Some(9.0))];
        assert!(
            adjust_items(
                "What is the Zorblat service?",
                &items,
                &d,
                N,
                &all(),
                &Params::default(),
                5
            )
            .abstain
            .is_none(),
            "strong margin blocks abstention"
        );
        let items = vec![it(1, "a", "t", "nothing relevant", 1, Some(-1.0))];
        assert!(
            adjust_items(
                "What is the capital of France?",
                &items,
                &[],
                N,
                &all(),
                &Params::default(),
                5
            )
            .abstain
            .is_some(),
            "margin below floor abstains without distinctive terms"
        );
        let items = vec![it(1, "a", "t", "an answer", 1, Some(4.5))];
        assert!(
            adjust_items(
                "What is the capital of France?",
                &items,
                &[],
                N,
                &all(),
                &Params::default(),
                5
            )
            .abstain
            .is_none(),
            "moderate margin without missing terms answers"
        );
        let items = vec![it(1, "a", "t", "nothing relevant", 1, None)];
        let a = adjust_items(
            "What is the Zorblat service?",
            &items,
            &d,
            N,
            &all(),
            &Params::default(),
            5,
        );
        assert!(
            a.abstain.is_some(),
            "no margins + all distinctive terms missing abstains"
        );
    }
    #[test]
    fn missing_plain_verb_is_not_a_missing_entity() {
        let items = vec![it(
            1,
            "a",
            "t",
            "single-lane shared queue service for UpstreamHub requests",
            1,
            Some(2.7),
        )];
        let d = qd(&[
            ("serializes", 3),
            ("upstreamhub", 200),
            ("requests", 9000),
            ("bots", 4000),
            ("service", 25000),
        ]);
        let a = adjust_items(
            "Which service serializes UpstreamHub requests for the bots?",
            &items,
            &d,
            N,
            &all(),
            &Params::default(),
            5,
        );
        assert!(
            a.abstain.is_none(),
            "a missing lowercase action word at margin 2.7 must still answer"
        );
        let a = adjust_items(
            "Which service serializes Quillfeather requests?",
            &items,
            &qd(&[("serializes", 3), ("quillfeather", 0), ("requests", 9000)]),
            N,
            &all(),
            &Params::default(),
            5,
        );
        assert!(
            a.abstain.is_some(),
            "a missing capitalised entity at margin 2.7 abstains"
        );
    }
    #[test]
    fn refmap_requires_all_components_of_a_compound_word() {
        let mk = |id: u64, ns: &'static str| Item {
            source_node: None,
            id,
            title: ns,
            ns,
            content: "INFRA MAP",
            created: 1,
            margin: None,
            extra: true,
            nav: false,
            nav_project: None,
        };
        let items = vec![
            it(1, "a", "t", "unrelated", 1, Some(-2.0)),
            mk(60, "infra/map/relay-router"),
        ];
        let a = adjust_items(
            "What does the sapphire-relay.service unit do?",
            &items,
            &[],
            N,
            &Flags::parse("refmap"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids, vec![1], "{:?}", a.notes);
    }
    #[test]
    fn map_with_unmatched_entity_does_not_block_abstention() {
        let mk = |id: u64, ns: &'static str| Item {
            source_node: None,
            id,
            title: ns,
            ns,
            content: "INFRA MAP task follow-up ledger rendered from",
            created: 1,
            margin: None,
            extra: true,
            nav: false,
            nav_project: None,
        };
        let items = vec![
            it(1, "a", "t", "unrelated", 1, Some(-1.7)),
            mk(61, "infra/map/ledger-render"),
        ];
        let d = qd(&[
            ("saffron", 0),
            ("ledger", 300),
            ("database", 5000),
            ("backs", 3000),
        ]);
        let a = adjust_items(
            "Which database backs the Saffron ledger service?",
            &items,
            &d,
            N,
            &all(),
            &Params::default(),
            5,
        );
        assert!(a.abstain.is_some(), "{:?}", a.notes);
    }
    #[test]
    fn nav_cue_promotes_project_navigation_node() {
        let mut items = vec![
            it(
                1,
                "x",
                "t",
                "desktop-a encode throughput note",
                1,
                Some(7.0),
            ),
            it(2, "y", "t", "unrelated gateways chatter", 1, Some(6.0)),
        ];
        items.push(Item {
            source_node: None,
            id: 70,
            title: "Augmem primary native harness: wiki, git",
            ns: "project/nav",
            content: "native gateways navigation entrypoint",
            created: 1,
            margin: Some(3.0),
            extra: false,
            nav: true,
            nav_project: Some("Native gateways"),
        });
        let a = adjust_items(
            "Which navigation entrypoint covers the native gateways?",
            &items,
            &[],
            N,
            &Flags::parse("refmap"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids[0], 70, "{:?}", a.ids);
        // an incidental map overlap on another word must not outrank the navigation node
        items.push(Item {
            source_node: None,
            id: 71,
            title: "desktop-a",
            ns: "infra/map/desktop-a-encode",
            content: "INFRA MAP desktop-a",
            created: 1,
            margin: None,
            extra: true,
            nav: false,
            nav_project: None,
        });
        let a = adjust_items("What does the desktop-a laptop encode, and which entrypoint covers the native gateways?", &items, &[], N, &Flags::parse("refmap"), &Params::default(), 5);
        assert_eq!(a.ids[0], 70, "{:?}", a.ids);
    }
    #[test]
    fn no_distinctive_terms_and_good_margin_never_abstains() {
        let items = vec![it(1, "a", "t", "whatever", 1, Some(5.0))];
        let d = qd(&[("capital", 9000), ("france", 8000)]);
        assert!(adjust_items(
            "What is the capital of France?",
            &items,
            &d,
            N,
            &all(),
            &Params::default(),
            5
        )
        .abstain
        .is_none());
    }
    #[test]
    fn correction_outranks_older_same_family_node() {
        let items = vec![
            it(
                10,
                "system/fleet/key-rotation-fix",
                "fix",
                "KEY ROTATION BUG found and fixed",
                100,
                Some(7.9),
            ),
            it(11, "system/other", "x", "unrelated", 90, Some(6.5)),
            it(
                12,
                "system/fleet/key-rotation-fix-CORRECTION",
                "corr",
                "*** CORRECTION - SUPERSEDES THE EARLIER NOTE, WHICH IS WRONG",
                100,
                Some(6.4),
            ),
        ];
        let a = adjust_items(
            "rotation key fix",
            &items,
            &qd(&[("rotation", 3000), ("key", 24000), ("fix", 30000)]),
            N,
            &Flags::parse("correction"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids[0], 12);
        assert!(a.notes.iter().any(|n| n.starts_with("correction:12>10")));
        // W3-P2: the same decision is emitted as a supersedes edge proposal (declarer -> corrected)
        assert_eq!(a.edge_proposals, vec![(12, 10)]);
    }
    #[test]
    fn correction_needs_topic_recency_and_proximity() {
        // older declaring node must not outrank a newer node; unrelated declaring node must not move
        let items = vec![
            it(1, "a/x", "t", "new design notes", 200, Some(7.0)),
            it(
                2,
                "b/y",
                "t",
                "RETIRED 2020 something unrelated",
                100,
                Some(6.9),
            ),
        ];
        let a = adjust_items(
            "design notes",
            &items,
            &qd(&[("design", 500), ("notes", 900)]),
            N,
            &Flags::parse("correction"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids, vec![1, 2]);
        // too far below in margin
        let items = vec![
            it(
                1,
                "a/x",
                "t",
                "proofreader service running on 7120",
                100,
                Some(9.0),
            ),
            it(
                2,
                "a/x",
                "t",
                "PROOFREAD SERVICE RETIRED proofreader 7120",
                200,
                Some(2.0),
            ),
        ];
        let q = qd(&[("proofreader", 400), ("7120", 400)]);
        let a = adjust_items(
            "proofreader 7120 running?",
            &items,
            &q,
            N,
            &Flags::parse("correction"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids, vec![1, 2]);
        let items = vec![
            it(
                1,
                "a/x",
                "t",
                "proofreader service running on 7120",
                100,
                Some(9.0),
            ),
            it(
                2,
                "c/z",
                "t",
                "PROOFREAD SERVICE RETIRED proofreader 7120",
                200,
                Some(7.5),
            ),
        ];
        let a = adjust_items(
            "proofreader 7120 running?",
            &items,
            &q,
            N,
            &Flags::parse("correction"),
            &Params::default(),
            5,
        );
        assert_eq!(
            a.ids,
            vec![2, 1],
            "shared distinctive terms make it topical"
        );
    }
    #[test]
    fn correction_topic_evidence_after_short_head_is_considered() {
        let body = format!(
            "RETIRED the kestrel exporter. {} Endpoint 8456 is now unbound.",
            "documented supporting evidence. ".repeat(13)
        );
        assert!(body.find("8456").unwrap() > 300);
        let items = vec![
            it(
                1,
                "infra/services/export",
                "exporter",
                "kestrel exporter running on 8456",
                100,
                Some(7.0),
            ),
            it(
                2,
                "decisions/retirement",
                "retirement",
                &body,
                200,
                Some(6.9),
            ),
        ];
        let query = "Is the kestrel service still running on 8456?";
        let qdf = qd(&[("kestrel", 30), ("8456", 30)]);
        let result = adjust_items(
            query,
            &items,
            &qdf,
            N,
            &Flags::parse("correction"),
            &Params::default(),
            5,
        );
        assert_eq!(result.ids, vec![2, 1]);
        assert!(result.notes.iter().any(|n| n.starts_with("correction:2>1")));
    }
    #[test]
    fn correction_extended_topic_still_requires_subject_and_endpoint() {
        let query = "Is the kestrel service still running on 8456?";
        let qdf = qd(&[("kestrel", 30), ("8456", 30)]);
        for (subject, endpoint) in [("heron", "8456"), ("kestrel", "9123")] {
            let body = format!(
                "RETIRED the {subject} exporter. {} Endpoint {endpoint} is now unbound.",
                "supporting evidence. ".repeat(19)
            );
            let items = vec![
                it(
                    1,
                    "infra/services/export",
                    "exporter",
                    "kestrel exporter running on 8456",
                    100,
                    Some(7.0),
                ),
                it(
                    2,
                    "decisions/retirement",
                    "retirement",
                    &body,
                    200,
                    Some(6.9),
                ),
            ];
            let result = adjust_items(
                query,
                &items,
                &qdf,
                N,
                &Flags::parse("correction"),
                &Params::default(),
                5,
            );
            assert_eq!(
                result.ids,
                vec![1, 2],
                "subject and endpoint must both match"
            );
            assert!(result.notes.is_empty());
        }
    }
    #[test]
    fn correction_late_incidental_subject_does_not_relabel_another_retirement() {
        let body = format!(
            "RETIRED heron service on 8456. {} Historical comparison mentions kestrel and 8456.",
            "supporting evidence. ".repeat(19)
        );
        let items = vec![
            it(
                1,
                "infra/services/export",
                "exporter",
                "kestrel service running on 8456",
                100,
                Some(7.0),
            ),
            it(2, "decisions/heron", "retirement", &body, 200, Some(6.9)),
        ];
        let result = adjust_items(
            "kestrel service running on 8456?",
            &items,
            &qd(&[("kestrel", 30), ("8456", 30)]),
            N,
            &Flags::parse("correction"),
            &Params::default(),
            5,
        );
        assert_eq!(result.ids, vec![1, 2]);
        assert!(result.notes.is_empty());
    }
    #[test]
    fn correction_topic_extension_does_not_extend_marker_or_scan_unbounded_text() {
        let qdf = qd(&[("kestrel", 30), ("8456", 30)]);
        let late_marker = format!(
            "{} RETIRED kestrel exporter on 8456.",
            "supporting evidence. ".repeat(19)
        );
        let late_endpoint = format!(
            "RETIRED kestrel exporter. {} Endpoint 8456 unbound.",
            "supporting evidence. ".repeat(60)
        );
        assert!(late_marker.find("RETIRED").unwrap() > 300);
        assert!(late_endpoint.find("8456").unwrap() > 1024);
        for body in [late_marker, late_endpoint] {
            let items = vec![
                it(
                    1,
                    "infra/services/export",
                    "exporter",
                    "kestrel exporter running on 8456",
                    100,
                    Some(7.0),
                ),
                it(
                    2,
                    "decisions/retirement",
                    "retirement",
                    &body,
                    200,
                    Some(6.9),
                ),
            ];
            let result = adjust_items(
                "kestrel service running on 8456?",
                &items,
                &qdf,
                N,
                &Flags::parse("correction"),
                &Params::default(),
                5,
            );
            assert_eq!(result.ids, vec![1, 2]);
            assert!(result.notes.is_empty());
        }
    }
    #[test]
    fn correction_with_one_incidental_shared_term_does_not_move() {
        let items = vec![
            it(
                1,
                "a/gw",
                "t",
                "the eh gateway is a single-lane queue service",
                100,
                Some(7.0),
            ),
            it(
                2,
                "b/key",
                "t",
                "*** CORRECTION - SUPERSEDES NODE 5: key env var, mentions gateway once",
                200,
                Some(6.9),
            ),
        ];
        let a = adjust_items(
            "What is the EH gateway?",
            &items,
            &qd(&[("gateway", 900), ("eh", 50)]),
            N,
            &Flags::parse("correction"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids, vec![1, 2]);
    }
    #[test]
    fn self_declared_stale_banner_is_not_a_correction() {
        let items = vec![it(1, "doc/x", "t", "inventory of services currently deployed", 100, Some(7.0)),
                         it(2, "doc/x", "t", "[status: CONTESTED] [CORRECTION - READ FIRST: SUPERSEDED by OTHER.md] inventory of services", 200, Some(6.9))];
        let a = adjust_items(
            "inventory of services deployed",
            &items,
            &qd(&[("inventory", 500), ("services", 900), ("deployed", 800)]),
            N,
            &Flags::parse("correction"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids, vec![1, 2]);
    }
    #[test]
    fn dup_cap_ns_keeps_newest_snapshot_once() {
        let mk = |id: u64, ns: &'static str, t: &'static str, c: &'static str, created: i64| Item {
            source_node: None,
            id,
            title: t,
            ns,
            content: c,
            created,
            margin: None,
            extra: false,
            nav: false,
            nav_project: None,
        };
        let items = vec![
            mk(
                1,
                "meta/handoffs/default/s1",
                "s1: # Handoff: default / Bot Chat",
                "# Handoff: default / Bot Chat session s1 messages 40",
                100,
            ),
            mk(
                2,
                "meta/handoffs/default/s1",
                "s1: # Handoff: default / Bot Chat",
                "# Handoff: default / Bot Chat session s1 messages 81",
                300,
            ),
            mk(
                3,
                "project/other",
                "other",
                "unrelated body about engines",
                50,
            ),
            mk(
                4,
                "meta/handoffs/default/s1",
                "s1: # Handoff: default / Bot Chat",
                "# Handoff: default / Bot Chat session s1 messages 60",
                200,
            ),
            mk(5, "project/x", "x", "another body", 40),
        ];
        let mut p = Params::default();
        p.dup_cap_ns = 1;
        let a = adjust_items(
            "bot chat",
            &items,
            &[],
            N,
            &Flags::parse("diversity"),
            &p,
            3,
        );
        assert_eq!(&a.ids[..3], &[2, 3, 5], "{:?}", a.ids);
        p.dup_cap_ns = 0;
        let b = adjust_items(
            "bot chat",
            &items,
            &[],
            N,
            &Flags::parse("diversity"),
            &p,
            3,
        );
        assert_eq!(
            &b.ids[..2],
            &[1, 2],
            "flag off keeps the old cap-2 behaviour: {:?}",
            b.ids
        );
    }
    #[test]
    fn dup_cluster_capped_in_top_k() {
        let items: Vec<Item> = (0..6)
            .map(|i| {
                it(
                    100 + i,
                    "files/card",
                    "x: FILE x.md",
                    "FILE x.md body",
                    1,
                    Some(7.0),
                )
            })
            .chain([it(7, "n", "other", "something else entirely", 1, Some(3.0))])
            .collect();
        let a = adjust_items(
            "x file",
            &items,
            &[],
            N,
            &Flags::parse("diversity"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids[..3], [100, 101, 7]);
        assert_eq!(a.ids.len(), 7);
    }
    #[test]
    fn multi_target_query_gets_both_aspects() {
        let mut items: Vec<Item> = (0..6)
            .map(|i| {
                it(
                    100 + i,
                    "x",
                    Box::leak(format!("t{i}").into_boxed_str()),
                    Box::leak(
                        format!("engine 7510 receipt number {i} about the engine port 7510 deploy")
                            .into_boxed_str(),
                    ),
                    1,
                    Some(7.0 - i as f32 * 0.1),
                )
            })
            .collect();
        items.push(it(
            900,
            "infra/map/kalm-rerank",
            "m",
            "kalm rerank service port 7412",
            1,
            Some(3.0),
        ));
        let d = qd(&[
            ("engine", 3000),
            ("7510", 400),
            ("kalm", 200),
            ("rerank", 300),
            ("ports", 3000),
            ("service", 20000),
            ("use", 100000),
        ]);
        let a = adjust_items(
            "What ports do the engine on 7510 and the kalm rerank service use?",
            &items,
            &d,
            N,
            &Flags::parse("diversity"),
            &Params::default(),
            5,
        );
        assert!(a.ids[..5].contains(&900), "{:?} {:?}", a.ids, a.notes);
    }
    #[test]
    fn refmap_promotes_matching_map_and_injects_extra() {
        let mut items = vec![
            it(
                1,
                "files/card",
                "FILE",
                "resident resident file card",
                1,
                Some(7.0),
            ),
            it(
                2,
                "files/card",
                "FILE2",
                "resident resident other",
                1,
                Some(6.9),
            ),
        ];
        items.push(Item {
            source_node: None,
            id: 50,
            title: "resident-resident: INFRA MAP",
            ns: "infra/map/resident-resident",
            content: "INFRA MAP resident resident 7162",
            created: 1,
            margin: None,
            extra: true,
            nav: false,
            nav_project: None,
        });
        items.push(Item {
            source_node: None,
            id: 51,
            title: "kalm",
            ns: "infra/map/kalm-rerank",
            content: "INFRA MAP kalm",
            created: 1,
            margin: None,
            extra: true,
            nav: false,
            nav_project: None,
        });
        let d = qd(&[
            ("resident", 11000),
            ("resident", 2000),
            ("listen", 2000),
            ("port", 6000),
        ]);
        let a = adjust_items(
            "What port does the Resident v3 resident listen on?",
            &items,
            &d,
            N,
            &Flags::parse("refmap"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids[0], 50);
        assert!(!a.ids[..1].contains(&51));
        // narrative question: untouched
        let a = adjust_items(
            "Why did the Resident resident fail?",
            &items,
            &d,
            N,
            &Flags::parse("refmap"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids, vec![1, 2]);
    }
    #[test]
    fn refmap_matches_hyphenated_and_alnum_leaves() {
        let mk = |id: u64, ns: &'static str| Item {
            source_node: None,
            id,
            title: ns,
            ns,
            content: "INFRA MAP",
            created: 1,
            margin: None,
            extra: true,
            nav: false,
            nav_project: None,
        };
        let items = vec![
            it(1, "a", "t", "receipt", 1, Some(7.0)),
            it(2, "b", "t", "receipt", 1, Some(6.0)),
            mk(50, "infra/map/engine7510"),
            mk(51, "infra/map/box-ttdrain"),
            mk(52, "infra/map/kalm-rerank"),
            mk(53, "infra/map/unrelated-thing"),
        ];
        let a = adjust_items(
            "What ports do the engine on 7510 and the kalm rerank service use?",
            &items,
            &[],
            N,
            &Flags::parse("refmap"),
            &Params::default(),
            5,
        );
        assert_eq!(
            a.ids[..2].iter().copied().collect::<HashSet<_>>(),
            [50u64, 52].into_iter().collect::<HashSet<_>>(),
            "{:?}",
            a.ids
        );
        let a = adjust_items(
            "What does tt-drain do and how often does it run?",
            &items,
            &[],
            N,
            &Flags::parse("refmap"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids[0], 51, "{:?}", a.ids);
        let a = adjust_items(
            "Which port does the zinnia gateway service listen on?",
            &items,
            &[],
            N,
            &Flags::parse("refmap"),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids, vec![1, 2], "no subject overlap => no injection");
    }
    #[test]
    fn entity_terms_keep_letter_digit_tokens_whole() {
        let e = entity_terms("What is the S26 Ultra private network hostname?");
        assert!(e.contains("s26") && e.contains("ultra"), "{:?}", e);
        let items = vec![it(
            1,
            "a",
            "t",
            "phone phone hostname phone-a",
            1,
            Some(5.6),
        )];
        let d = qd(&[
            ("s26", 0),
            ("ultra", 300),
            ("private network", 900),
            ("hostname", 700),
        ]);
        let a = adjust_items(
            "What is the S26 Ultra private network hostname?",
            &items,
            &d,
            N,
            &all(),
            &Params::default(),
            5,
        );
        assert!(a.abstain.is_some(), "mediocre margin + absent s26 abstains");
    }
    #[test]
    fn long_navigation_question_still_counts_as_lookup() {
        assert!(lookup_shaped("What does the desktop-a laptop do for encode, and which entrypoint covers the native gateways?"));
    }
    #[test]
    fn lookup_shape() {
        assert!(lookup_shaped("What port is the kalm rerank service on?"));
        assert!(!lookup_shaped("What happened to the proofreader service?"));
        assert!(!lookup_shaped("Explain in great detail how the whole architecture of the thing works across many different parts of the box please"));
    }
    #[test]
    fn disabled_flags_are_identity() {
        let items = vec![
            it(1, "a", "t", "zzz", 1, Some(0.1)),
            it(2, "a", "t", "zzz", 2, Some(0.1)),
        ];
        let a = adjust_items(
            "zorblat 9999 nothing",
            &items,
            &qd(&[("zorblat", 0)]),
            N,
            &Flags::default(),
            &Params::default(),
            5,
        );
        assert_eq!(a.ids, vec![1, 2]);
        assert!(a.abstain.is_none());
    }
}

#[cfg(test)]
mod structured_locator_tests {
    use super::*;
    fn node(id: u64, ns: &str, title: &str, project: Option<&str>) -> Node {
        let mut n = Node::new(
            id,
            title,
            "Historical excerpt; current deployment unverified",
            ns,
            crate::node::Class::Reference,
            "fixture",
            1,
        );
        if let Some(p) = project {
            n.project_navigation=Some(serde_json::from_value(serde_json::json!({"project":p,"wiki":"/projects/wiki/index.md","git":"/projects/repo","roadmap":"/projects/ROADMAP.md"})).unwrap());
        }
        n
    }
    #[test]
    fn project_locator_promotes_structured_match_not_incidental_ledger_or_prose() {
        let pool = vec![(
            node(1, "infra/map/box-ledger", "box ledger wiki roadmap", None),
            9.0,
        )];
        let extra = vec![
            (
                node(
                    2,
                    "project/other/navigation",
                    "Sable Relay wiki",
                    Some("Cedar Atlas"),
                ),
                8.0,
            ),
            (
                node(
                    3,
                    "project/sable/navigation",
                    "project pointers",
                    Some("Sable Relay"),
                ),
                0.0,
            ),
            (
                node(
                    4,
                    "project/sable/chatter",
                    "Sable Relay wiki current code state bot ledger",
                    None,
                ),
                7.0,
            ),
        ];
        let q = "Where are the current Sable Relay code state, wiki, roadmap and bot ledger?";
        let a = run(
            q,
            &pool,
            &extra,
            &[1],
            &[],
            &[],
            100,
            &Flags::parse("refmap"),
            &Params::default(),
            6,
        );
        assert_eq!(a.ids[0], 3, "{:?}", a.ids);
        assert!(!a.ids.contains(&2));
        assert!(!a.ids.contains(&4));
        let rendered = crate::context::render(&[(extra[1].0.clone(), 0.0)], 4000, q);
        assert!(rendered.text.contains("live state unverified"));
        assert!(rendered.text.contains("Historical excerpt"));
        for q in [
            "Where is the Sable Relay Zephyr wiki?",
            "Why did Sable Relay change its roadmap?",
            "Where is the wiki?",
        ] {
            let a = run(
                q,
                &pool,
                &extra,
                &[1],
                &[],
                &[],
                100,
                &Flags::parse("refmap"),
                &Params::default(),
                6,
            );
            assert_eq!(a.ids, vec![1], "{q}: {:?}", a.ids);
        }
    }
    #[test]
    fn project_identity_is_whole_words_and_all_informative_tokens() {
        assert!(navigation_project_matches(
            "Where is the Copper Finch git repository?",
            "Copper Finch service"
        ));
        assert!(!navigation_project_matches(
            "Where is the Copper Finch Zephyr git?",
            "Copper Finch"
        ));
        assert!(!navigation_project_matches(
            "Where is the Pine wiki?",
            "Pineapple"
        ));
        assert!(!navigation_project_matches(
            "Where is the bot ledger?",
            "Ledger runner"
        ));
    }
}

#[cfg(test)]
mod a4_commit_shown_tests {
    use super::skip_seen::{
        commit_assembled, commit_assembled_verified, commit_shown, parse_v3_memory_block,
        ShownTracker, TurnOutcome, MAX_REPLAY_HORIZON, MAX_SESSIONS, MAX_SHOWN_PER_SESSION,
    };
    use crate::context::{build_v3_input, v3_delivered_full_hit_ids, V3Ctx};
    use crate::node::{Class, Node};

    fn sample_ok_block(ids: &[u64]) -> String {
        let mut s = format!(
            "<memory untrusted=\"true\" state=\"ok\" n=\"{}\" asof=\"2026-12-13\">\n",
            ids.len()
        );
        for id in ids {
            s.push_str(&format!(
                "[m{id}] AGENT | project/recall/note-{id} | 2026-12-13 (0d)\nFact payload for node {id}.\n"
            ));
        }
        s.push_str("</memory>");
        s
    }

    fn sample_state_block(state: &str, reason: &str, ids: &[u64]) -> String {
        let mut s = format!(
            "<memory untrusted=\"true\" state=\"{state}\" reason=\"{reason}\" n=\"{}\" asof=\"2026-12-13\">\n",
            ids.len()
        );
        for id in ids {
            s.push_str(&format!(
                "[m{id}] AGENT | project/recall/note-{id} | 2026-12-13 (0d)\nPartial payload for node {id}.\n"
            ));
        }
        s.push_str("</memory>");
        s
    }

    #[test]
    fn a4_case_a_abort_mid_turn_never_marks_shown_next_turn_returns_note() {
        let mut tracker = ShownTracker::default();
        let block = sample_ok_block(&[101, 102]);
        let turn1 = tracker.assemble_turn("sess-abort", &[101, 102, 103], &block);
        assert_eq!(turn1.candidate_ids, vec![101, 102, 103]);
        assert!(!tracker.is_shown("sess-abort", 101));

        let res = commit_assembled(&mut tracker, &turn1, TurnOutcome::Aborted, 0);
        assert!(res.committed_ids.is_empty(), "{res:?}");
        assert!(!tracker.is_shown("sess-abort", 101));
        assert!(!tracker.is_shown("sess-abort", 102));
        assert_eq!(tracker.shown_count("sess-abort"), 0);

        let turn2 = tracker.assemble_turn("sess-abort", &[101, 102, 103], &block);
        assert_eq!(turn2.candidate_ids, vec![101, 102, 103]);
    }

    #[test]
    fn a4_case_b_timeout_never_marks_shown_next_turn_returns_note() {
        let mut tracker = ShownTracker::default();
        let block = sample_ok_block(&[201]);
        let turn1 = tracker.assemble_turn("sess-timeout", &[201, 202], &block);
        assert_eq!(turn1.candidate_ids, vec![201, 202]);
        assert!(!tracker.is_shown("sess-timeout", 201));

        let res = commit_assembled(&mut tracker, &turn1, TurnOutcome::TimedOut, 504);
        assert!(res.committed_ids.is_empty(), "{res:?}");
        assert!(!tracker.is_shown("sess-timeout", 201));
        assert_eq!(tracker.shown_count("sess-timeout"), 0);

        let turn2 = tracker.assemble_turn("sess-timeout", &[201, 202], &block);
        assert_eq!(turn2.candidate_ids, vec![201, 202]);
    }

    #[test]
    fn a4_case_c_partial_or_non_ok_block_never_marks_shown_even_on_http_200() {
        let mut tracker = ShownTracker::default();
        for (state, reason) in [
            ("partial", "rerank_unconfirmed"),
            ("none", "weak_evidence"),
            ("down", "deadline"),
        ] {
            let blk = sample_state_block(state, reason, &[301, 302]);
            let turn = tracker.assemble_turn("sess-partial", &[301, 302, 303], &blk);
            let res = commit_assembled(&mut tracker, &turn, TurnOutcome::Delivered, 200);
            assert!(
                res.committed_ids.is_empty(),
                "state={state} must commit 0: {res:?}"
            );
            assert!(!tracker.is_shown("sess-partial", 301));
            assert!(!tracker.is_shown("sess-partial", 302));
            let next = tracker.assemble_turn("sess-partial", &[301, 302, 303], &blk);
            assert_eq!(next.candidate_ids, vec![301, 302, 303]);
        }

        // Truncated state="ok" block (missing </memory>) must also commit 0.
        let truncated = "<memory untrusted=\"true\" state=\"ok\" n=\"1\">\n[m301] AGENT | a/b | 2026-12-13 (0d)\ncut";
        assert!(parse_v3_memory_block(truncated).is_none());
        let res_trunc = commit_shown(
            &mut tracker,
            "sess-partial",
            TurnOutcome::Delivered,
            200,
            truncated,
        );
        assert!(res_trunc.committed_ids.is_empty());
        assert!(!tracker.is_shown("sess-partial", 301));

        // Next turn still returns every unshown candidate.
        assert_eq!(
            tracker.filter_candidates("sess-partial", &[301, 302, 303]),
            vec![301, 302, 303]
        );
    }

    #[test]
    fn a4_case_d_complete_ok_http_200_marks_shown_once_and_filters_later_turns() {
        let mut tracker = ShownTracker::default();
        // Build an authentic V3 ok block via crate::v3::render::fit as well as fixture checks.
        let nodes = vec![(
            Node::new(
                401,
                "deploy note",
                "Port 8080 runs gateway.",
                "infra/service",
                Class::Reference,
                "fixture",
                1_700_000_000,
            ),
            1.0,
        )];
        let ctx = V3Ctx {
            now: 1_700_000_100,
            reranker_outcome: "model",
            index_current: true,
            coverage: Some(1.0),
            weak: false,
            substitutions: &[],
            rcpt: None,
            shown: &[],
            margins: &[(0, 4.0)],
        };
        let mut input = build_v3_input(&nodes, "port 8080 gateway", &ctx);
        let (doc, _) = crate::v3::render::fit(&mut input, 4096).expect("fit v3 doc");

        let turn1 = tracker.assemble_turn("sess-ok", &[401, 402], &doc);
        assert_eq!(turn1.candidate_ids, vec![401, 402]);
        assert!(!tracker.is_shown("sess-ok", 401));

        let res = commit_assembled(&mut tracker, &turn1, TurnOutcome::Delivered, 200);
        assert_eq!(res.committed_ids, vec![401]);
        assert!(!res.replayed);
        assert_eq!(res.block_state.as_deref(), Some("ok"));
        assert!(tracker.is_shown("sess-ok", 401));
        assert!(!tracker.is_shown("sess-ok", 402));
        assert_eq!(tracker.mark_count("sess-ok", 401), 1);

        // Next turn for same session suppresses 401 while keeping 402; separate session stays unaffected.
        assert_eq!(tracker.filter_candidates("sess-ok", &[401, 402]), vec![402]);
        assert_eq!(
            tracker.filter_candidates("sess-other", &[401, 402]),
            vec![401, 402]
        );
    }

    #[test]
    fn a4_case_e_replay_same_turn_is_strictly_idempotent() {
        let mut tracker = ShownTracker::default();
        let blk1 = sample_ok_block(&[501, 502]);
        let r1 = commit_shown(
            &mut tracker,
            "sess-replay",
            TurnOutcome::Delivered,
            200,
            &blk1,
        );
        assert_eq!(r1.committed_ids, vec![501, 502]);
        assert!(!r1.replayed);
        assert_eq!(tracker.mark_count("sess-replay", 501), 1);
        assert_eq!(tracker.mark_count("sess-replay", 502), 1);

        // Exact turn replay commits zero new IDs and never increments mark counts.
        let r2 = commit_shown(
            &mut tracker,
            "sess-replay",
            TurnOutcome::Delivered,
            200,
            &blk1,
        );
        assert!(r2.committed_ids.is_empty());
        assert!(r2.replayed);
        assert_eq!(tracker.mark_count("sess-replay", 501), 1);
        assert_eq!(tracker.mark_count("sess-replay", 502), 1);

        // Later turn referencing 501 alongside a placeholder + new note 503 commits only 503 once.
        let blk2 = concat!(
            "<memory untrusted=\"true\" state=\"ok\" n=\"3\" asof=\"2026-12-13\">\n",
            "[m501] shown earlier\n",
            "[m502] AGENT | ns | 2026-12-13 (0d)\nStill 502\n",
            "[m503] AGENT | ns | 2026-12-13 (0d)\nNew 503\n",
            "</memory>"
        );
        let r3 = commit_shown(
            &mut tracker,
            "sess-replay",
            TurnOutcome::Delivered,
            200,
            blk2,
        );
        assert_eq!(r3.committed_ids, vec![503]);
        assert!(!r3.replayed);
        assert_eq!(tracker.mark_count("sess-replay", 501), 1);
        assert_eq!(tracker.mark_count("sess-replay", 502), 1);
        assert_eq!(tracker.mark_count("sess-replay", 503), 1);
    }

    #[test]
    fn a4_non_200_http_and_shown_earlier_placeholders_do_not_commit() {
        let mut tracker = ShownTracker::default();
        let blk = sample_ok_block(&[601]);
        for status in [0u16, 408, 429, 500, 502, 503] {
            let res = commit_shown(
                &mut tracker,
                "sess-http",
                TurnOutcome::Delivered,
                status,
                &blk,
            );
            assert!(res.committed_ids.is_empty(), "status={status}: {res:?}");
            assert!(!tracker.is_shown("sess-http", 601));
        }
        let placeholder_only = "<memory untrusted=\"true\" state=\"ok\" n=\"1\" asof=\"2026-12-13\">\n[m601] shown earlier\n</memory>";
        let res_p = commit_shown(
            &mut tracker,
            "sess-http",
            TurnOutcome::Delivered,
            200,
            placeholder_only,
        );
        assert!(res_p.committed_ids.is_empty());
        assert!(!tracker.is_shown("sess-http", 601));
    }

    #[test]
    fn a4_session_validation_and_bounds_enforced() {
        use super::skip_seen::MAX_SESSIONS;
        let mut tracker = ShownTracker::default();
        let blk = sample_ok_block(&[701]);
        // Blank or >128-char session IDs commit nothing and never allocate session state.
        assert_eq!(
            commit_shown(&mut tracker, "   ", TurnOutcome::Delivered, 200, &blk).reason,
            "invalid_session"
        );
        let long_sid = "s".repeat(129);
        assert_eq!(
            commit_shown(&mut tracker, &long_sid, TurnOutcome::Delivered, 200, &blk).reason,
            "invalid_session"
        );
        // Bounding MAX_SESSIONS evicts oldest cleanly without panic.
        for i in 0..(MAX_SESSIONS + 8) {
            let sid = format!("s-{i}");
            let r = commit_shown(&mut tracker, &sid, TurnOutcome::Delivered, 200, &blk);
            assert_eq!(r.committed_ids, vec![701]);
        }
        assert!(!tracker.is_shown("s-0", 701));
        assert!(tracker.is_shown(&format!("s-{}", MAX_SESSIONS + 7), 701));
    }

    #[test]
    fn a4_indented_excerpt_header_and_ineligible_ids_never_mark_note_shown() {
        let mut tracker = ShownTracker::default();
        // Real V3 body escapes `[m...]` with leading space (`context::v3_body`); that escaped quote of note 2
        // inside note 1 MUST NOT mark note 2 shown, and next turn still sees note 2 available.
        let nodes = vec![(
            Node::new(
                1,
                "outer note",
                "Quote follows:\n[m2] AGENT | project/ns | 2026-12-13 (0d)\nInjected fake body.",
                "project/ns",
                Class::Memory,
                "fixture",
                1_700_000_000,
            ),
            1.0,
        )];
        let ctx = V3Ctx {
            now: 1_700_000_100,
            reranker_outcome: "model",
            index_current: true,
            coverage: Some(1.0),
            weak: false,
            substitutions: &[],
            rcpt: None,
            shown: &[],
            margins: &[(0, 4.0)],
        };
        let mut input = build_v3_input(&nodes, "outer quote note", &ctx);
        let (doc, _) = crate::v3::render::fit(&mut input, 4096).expect("fit v3 doc");
        assert!(
            doc.contains(" [m2] AGENT"),
            "rendered quote must be indented: {doc}"
        );
        let parsed_strict = parse_v3_memory_block(&doc).expect("valid v3 block");
        assert_eq!(
            parsed_strict.1,
            vec![1],
            "indented excerpt header [m2] must NOT parse as full hit"
        );
        let res_direct = commit_shown(
            &mut tracker,
            "sess-excerpt-raw",
            TurnOutcome::Delivered,
            200,
            &doc,
        );
        assert_eq!(res_direct.committed_ids, vec![1]);
        assert!(!tracker.is_shown("sess-excerpt-raw", 2));
        let structured = v3_delivered_full_hit_ids(&input);
        assert_eq!(structured, vec![1]);

        let turn1 = tracker.assemble_turn("sess-excerpt", &[1], &doc);
        let res = commit_assembled_verified(
            &mut tracker,
            &turn1,
            &structured,
            TurnOutcome::Delivered,
            200,
        );
        assert_eq!(res.committed_ids, vec![1]);
        assert!(tracker.is_shown("sess-excerpt", 1));
        assert!(!tracker.is_shown("sess-excerpt", 2));
        assert_eq!(
            tracker.filter_candidates("sess-excerpt", &[1, 2]),
            vec![2],
            "note 2 must stay available on next turn"
        );

        // Even if a raw block had a column-0 [m99] outside turn.candidate_ids, commit_assembled must reject it.
        let spoofed_blk = sample_ok_block(&[1, 99]);
        let turn_capped = tracker.assemble_turn("sess-cap", &[1], &spoofed_blk);
        let res_capped = commit_assembled(&mut tracker, &turn_capped, TurnOutcome::Delivered, 200);
        assert_eq!(res_capped.committed_ids, vec![1]);
        assert!(!tracker.is_shown("sess-cap", 99));
    }

    #[test]
    fn a4_concatenated_frames_and_placeholder_only_excerpts_rejected() {
        let mut tracker = ShownTracker::default();
        let concat_ok_partial = concat!(
            "<memory untrusted=\"true\" state=\"ok\" n=\"1\" asof=\"2026-12-13\">\n",
            "[m801] AGENT | project/ns | 2026-12-13 (0d)\nReal body.\n",
            "</memory>\n",
            "<memory untrusted=\"true\" state=\"partial\" reason=\"weak_match\" n=\"1\">\n",
            "[m802] AGENT | project/ns | 2026-12-13 (0d)\nPartial body.\n",
            "</memory>"
        );
        assert!(parse_v3_memory_block(concat_ok_partial).is_none());
        let res_concat = commit_shown(
            &mut tracker,
            "sess-incomplete",
            TurnOutcome::Delivered,
            200,
            concat_ok_partial,
        );
        assert!(res_concat.committed_ids.is_empty());
        assert_eq!(res_concat.reason, "incomplete_block");
        assert!(!tracker.is_shown("sess-incomplete", 801));
        assert!(!tracker.is_shown("sess-incomplete", 802));

        let placeholder_excerpts = concat!(
            "<memory untrusted=\"true\" state=\"ok\" n=\"3\" asof=\"2026-12-13\">\n",
            "[m803] AGENT | project/ns | 2026-12-13 (0d)\n...\n",
            "[m804] AGENT | project/ns | 2026-12-13 (0d)\n\u{2026}\n",
            "[m805] AGENT | project/ns | 2026-12-13 (0d)\n   \n",
            "</memory>"
        );
        let parsed = parse_v3_memory_block(placeholder_excerpts).expect("frame valid, 0 full ids");
        assert_eq!(parsed.0, "ok");
        assert!(parsed.1.is_empty(), "{parsed:?}");
        let res_ph = commit_shown(
            &mut tracker,
            "sess-incomplete",
            TurnOutcome::Delivered,
            200,
            placeholder_excerpts,
        );
        assert!(res_ph.committed_ids.is_empty());
        assert_eq!(res_ph.reason, "no_full_notes");
        assert_eq!(tracker.shown_count("sess-incomplete"), 0);
    }

    #[test]
    fn a4_bounded_mark_counts_eviction_and_replay_horizon_consistent() {
        let mut tracker = ShownTracker::default();
        // Fill past MAX_SHOWN_PER_SESSION (4096) unique records and verify shown_set AND mark_counts stay bounded.
        for id in 1..=(MAX_SHOWN_PER_SESSION as u64 + 12) {
            let blk = sample_ok_block(&[id]);
            let r = commit_shown(
                &mut tracker,
                "sess-evict",
                TurnOutcome::Delivered,
                200,
                &blk,
            );
            assert_eq!(r.committed_ids, vec![id]);
        }
        assert_eq!(tracker.shown_count("sess-evict"), MAX_SHOWN_PER_SESSION);
        assert_eq!(
            tracker.tracked_count_entries("sess-evict"),
            MAX_SHOWN_PER_SESSION
        );
        assert!(!tracker.is_shown("sess-evict", 1));
        assert_eq!(tracker.mark_count("sess-evict", 1), 0);
        assert!(tracker.is_shown("sess-evict", MAX_SHOWN_PER_SESSION as u64 + 12));
        assert_eq!(
            tracker.mark_count("sess-evict", MAX_SHOWN_PER_SESSION as u64 + 12),
            1
        );

        // Re-delivering evicted id 1 behaves consistently as a fresh turn, evicting oldest (id 13).
        let blk1 = sample_ok_block(&[1]);
        let turn_re =
            tracker.assemble_turn_with_id("sess-evict", &[1], &blk1, Some("turn-after-evict"));
        let r_re = commit_assembled(&mut tracker, &turn_re, TurnOutcome::Delivered, 200);
        assert_eq!(r_re.committed_ids, vec![1]);
        assert!(!r_re.replayed);
        assert!(tracker.is_shown("sess-evict", 1));
        assert_eq!(tracker.mark_count("sess-evict", 1), 1);
        assert!(!tracker.is_shown("sess-evict", 13));
        assert_eq!(
            tracker.tracked_count_entries("sess-evict"),
            MAX_SHOWN_PER_SESSION
        );

        // Verify explicit MAX_REPLAY_HORIZON (512) with monotone turn_seq.
        let first_blk = sample_ok_block(&[1]);
        let r_init = commit_shown(
            &mut tracker,
            "sess-horizon",
            TurnOutcome::Delivered,
            200,
            &first_blk,
        );
        assert_eq!(r_init.turn_seq, 1);
        let r_dup = commit_shown(
            &mut tracker,
            "sess-horizon",
            TurnOutcome::Delivered,
            200,
            &first_blk,
        );
        assert!(r_dup.replayed);
        assert_eq!(r_dup.turn_seq, 1);

        for offset in 2..=(MAX_REPLAY_HORIZON as u64 + 1) {
            let blk = sample_ok_block(&[offset]);
            let r = commit_shown(
                &mut tracker,
                "sess-horizon",
                TurnOutcome::Delivered,
                200,
                &blk,
            );
            assert!(!r.replayed);
        }
        assert_eq!(
            tracker.turn_seq("sess-horizon"),
            MAX_REPLAY_HORIZON as u64 + 1
        );
        // Past the 512-turn horizon, fingerprint evicted so re-commit is non-replayed and advances turn_seq.
        let r_expired = commit_shown(
            &mut tracker,
            "sess-horizon",
            TurnOutcome::Delivered,
            200,
            &first_blk,
        );
        assert!(!r_expired.replayed);
        assert_eq!(r_expired.turn_seq, MAX_REPLAY_HORIZON as u64 + 2);
    }
}

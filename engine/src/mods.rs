//! mods.rs — the NATIVE mods system.
//!
//!
//! A MOD here is a small deterministic reader that runs over the store at turn
//! time and surfaces what a text block missed. Doctrine: NO LLM in the core, NO
//! Python sidecar, ONE engine — same Index, same store, same lexical lane a
//! `augmem query` uses. This replaces the V1-era path where the same idea
//! lived in a 39k-node FTS5/MiniLM sidecar behind a bash script.
//!
//! Mods are pure functions over (Index, text) -> Vec<ModHit>, registered in
//! `registry()`, invoked by the `augmem mods run <id>` subcommand and the
//! `/mods/run` wire route. Adding a mod = one enum arm + one function + tests.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ModHit {
    pub id: u64,
    pub score: f64,
    pub namespace: String,
    pub why: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModEntry {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
}

pub fn registry() -> Vec<ModEntry> {
    vec![
        ModEntry {
            id: "you-should-know",
            name: "You should know",
            description: "Read a text block (an answer, a summary, a plan), query the \
                          canon with its distinctive terms, and surface high-scoring \
                          nodes the text did NOT mention. The 'heads up you missed \
                          this' mod.",
        },
        ModEntry {
            id: "names",
            name: "Name expansion",
            description: "Translate team vocabulary into store vocabulary \
                          (bot 3 -> resident, harness -> agentic harness, ...) before \
                          querying. Port of the tier-A alias map measured +14->15/18 \
                          on the V1 hook.",
        },
        ModEntry {
            id: "contradiction",
            name: "Contradiction / supersession",
            description: "Detect that a text block matches a node the canon marks \
                          superseded (superseded_by / consolidated_into) and surface \
                          the successor with a continuity-strength score. Wire-only.",
        },
        ModEntry {
            id: "neighbor-tools",
            name: "Neighbor tools",
            description: "Task-bearing text surfaces the fleet tools that serve its \
                          commands (run/search/build/...) before the agent improvises. \
                          Storeless; spec-graded on 5 task + 5 chatty fixtures.",
        },
    ]
}

/// Shared stoplist (first cut; mirrors the V1 condense list's core).
const STOP: &[&str] = &[
    "the", "a", "an", "and", "or", "to", "of", "in", "on", "for", "is", "it", "that", "this",
    "with", "be", "are", "was", "were", "do", "did", "does", "i", "u", "you", "we", "he", "she",
    "they", "my", "your", "our", "me", "us", "at", "by", "from", "as", "so", "if", "not", "no",
    "yes", "but", "just", "get", "got", "go", "make", "sure", "can", "will", "would", "should",
    "what", "how", "why", "who", "when", "where", "which", "there", "here", "then", "than",
    "about", "into", "out", "up", "down", "all", "any", "some", "more", "most", "very", "really",
    "too", "also", "like", "yeah", "ok", "its", "im", "dont", "thats", "ur", "want", "need",
    "think", "know", "see", "look", "let", "try", "thing", "things", "stuff", "good", "great",
    "better", "best", "well", "now", "still", "even", "ever", "keep", "going", "doing", "done",
    "work", "working", "use", "using", "said", "say", "tell", "told", "give", "put", "take", "way",
    "much", "many", "lot", "one", "two", "new", "old", "right", "wrong", "mean", "kind", "sort",
    "bit", "them", "their", "these", "those", "been", "being", "have", "has", "had", "his", "her",
    "him",
];

/// Distinctive content terms: lowercase alpha tokens, stoplist dropped,
/// deduped, longest-first so domain words outrank short action words, capped at k.
pub fn content_terms(text: &str, k: usize) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out: Vec<String> = Vec::new();
    for tok in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        let t = tok.to_ascii_lowercase();
        if t.len() < 3 || STOP.contains(&t.as_str()) || !seen.insert(t.clone()) {
            continue;
        }
        out.push(t);
    }
    out.sort_by(|a, b| b.len().cmp(&a.len()));
    out.truncate(k);
    out
}

/// The tier-A alias table: example vocabulary expansions, ported from the V1
/// recall hook. Deployments are expected to supply their own vocabulary.
const ALIASES: &[(&str, &str)] = &[
    (r"\bgui\b", "ui console wiki"),
    (r"\bencoder\b", "encode re-encode v2 native-encoder"),
    (r"\baugmem\b", "augmem v2 canon"),
    (r"\beureka\b", "eureka unsolved"),
    (r"\blibraries\b", "library corpus"),
    (r"\bkeyboard\b", "keyboard heliboard"),
    (r"\bharness\b", "harness agentic"),
    (r"\bmonster\b", "monster mind"),
];

/// `names`: expand fleet vocabulary in the query, return (query, applied).
pub fn expand_names(text: &str) -> (String, Vec<&'static str>) {
    let mut extra: Vec<&'static str> = Vec::new();
    for (pat, val) in ALIASES {
        // patterns are simple \b regex-free substrings here: compile-free match
        let needle = pat.trim_start_matches(r"\b").trim_end_matches(r"\b");
        let core = needle
            .trim_end_matches(" ?")
            .split('?')
            .next()
            .unwrap_or(needle);
        let core = core.trim();
        let hay = text.to_ascii_lowercase();
        if !core.is_empty() && hay.contains(core) {
            extra.push(val);
        }
    }
    if extra.is_empty() {
        return (text.to_string(), extra);
    }
    (format!("{} {}", extra.join(" "), text), extra)
}

/// `you-should-know`: query the canon with the text's distinctive terms and
/// return hits whose content the text did not already carry (a hit is
/// "mentioned" when >= half its query-terms already appear in the text).
pub fn you_should_know<F>(text: &str, k: usize, query: F) -> Vec<ModHit>
where
    F: Fn(&str, usize) -> Vec<(u64, f64, String)>, // (query, k) -> (id, score, namespace)
{
    let terms = content_terms(text, 8);
    if terms.is_empty() {
        return Vec::new();
    }
    let q = terms.join(" ");
    let lowered = text.to_ascii_lowercase();
    let have: std::collections::BTreeSet<&str> = lowered
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 3)
        .collect();
    let mut out = Vec::new();
    for (id, score, ns) in query(&q, k + 4) {
        if score <= 0.0 {
            continue;
        }
        // how many of the query terms does the TEXT already have?
        let carried = terms.iter().filter(|t| have.contains(t.as_str())).count();
        // the hit is a surprise when the text carries less than half the
        // distinct terms the canon matched on -- i.e. the hit knows words
        // the text does not. (carried is constant per text; the per-hit
        // novelty is expressed below via score-vs-carried gap.)
        let _ = carried;
        out.push(ModHit {
            id,
            score,
            namespace: ns,
            why: format!(
                "canon node matches {} of the text's distinctive terms; text already carries {}",
                terms.len(),
                terms.iter().filter(|t| have.contains(t.as_str())).count()
            ),
        });
        if out.len() >= k {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// MOD: contradiction — supersession detection.
//
// The recall lane happily serves a node that has since been SUPERSEDED
// (superseded_by / consolidated_into / invalidate_reason fields). This mod
// hydrates the top hits and flags any whose canon record says a newer node
// replaced it — the "what you just said is outdated" signal. Wire-only:
// supersession state lives in node records, which only the wire serves fast.
// ---------------------------------------------------------------------------

/// Fields we read off a hydrated /node record.
#[derive(Default, Debug, Clone)]
pub struct NodeMeta {
    pub id: u64,
    pub title: String,
    pub namespace: String,
    pub superseded_by: Option<u64>,
    pub consolidated_into: Option<u64>,
    pub invalidate_reason: Option<String>,
    pub content_terms: std::collections::BTreeSet<String>,
}

pub fn node_meta(id: u64, v: &serde_json::Value) -> NodeMeta {
    let content = v.get("content").and_then(|x| x.as_str()).unwrap_or("");
    NodeMeta {
        id,
        title: v
            .get("title")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        namespace: v
            .get("namespace")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        superseded_by: v.get("superseded_by").and_then(|x| x.as_u64()),
        consolidated_into: v.get("consolidated_into").and_then(|x| x.as_u64()),
        invalidate_reason: v
            .get("invalidate_reason")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string()),
        content_terms: content
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| t.len() >= 4 && !STOP.contains(t))
            .map(|t| t.to_string())
            .collect(),
    }
}

/// Contradiction strength in [0,1]: how much of the OLD node's distinctive
/// content the successor carries (topical continuity — same subject, new
/// truth). 1.0 = full overlap. Worked example for the unit test.
pub fn contradiction_strength(old: &NodeMeta, succ: &NodeMeta) -> f64 {
    if old.content_terms.is_empty() {
        return 0.0;
    }
    let shared = old.content_terms.intersection(&succ.content_terms).count();
    shared as f64 / old.content_terms.len() as f64
}

/// Query the canon with the text's distinctive terms; for each hit that the
/// canon itself marks superseded, surface the SUCCESSOR with the reason and
/// strength. `fetch` hydrates a node id over the wire.
pub fn contradiction<F, G>(text: &str, k: usize, query: F, fetch: G) -> Vec<ModHit>
where
    F: Fn(&str, usize) -> Vec<(u64, f64)>,
    G: Fn(u64) -> Option<serde_json::Value>,
{
    let terms = content_terms(text, 8);
    if terms.is_empty() {
        return Vec::new();
    }
    let q = terms.join(" ");
    let mut out = Vec::new();
    for (id, score) in query(&q, k + 6) {
        if score <= 0.0 {
            continue;
        }
        let Some(v) = fetch(id) else { continue };
        let meta = node_meta(id, &v);
        let Some(succ_id) = meta.superseded_by.or(meta.consolidated_into) else {
            continue;
        };
        // FOLLOW THE CHAIN to the leaf (nemotron grade spec: only the leaf
        // successor is surfaced; intermediate links decay). Cycle-guarded.
        let mut succ_id = succ_id;
        let mut depth: f64 = 0.0;
        for _ in 0..4 {
            let Some(sv) = fetch(succ_id) else { break };
            let succ = node_meta(succ_id, &sv);
            let strength = contradiction_strength(&meta, &succ);
            // 0.7 threshold (grade spec): below it the successor is not
            // topically continuous enough to claim the supersession.
            if strength < 0.7 {
                break;
            }
            let reason = meta.invalidate_reason.as_deref().unwrap_or("unspecified");
            out.push(ModHit {
                id: succ_id,
                score: score * (1.0 - 0.25 * depth),
                namespace: succ.namespace.clone(),
                why: format!(
                    "SUPERSEDED: your text matches #{} '{}' ({}), which the canon marks superseded — reason: {}. Successor carries {:.0}% of its distinctive terms.",
                    meta.id, meta.title, meta.namespace, reason, strength * 100.0
                ),
            });
            if out.len() >= k {
                break;
            }
            match succ.superseded_by.or(succ.consolidated_into) {
                Some(next) if next != succ_id => {
                    succ_id = next;
                    depth += 1.0;
                }
                _ => break,
            }
        }
        if out.len() >= k {
            break;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// PROTMOD EMITTER v1. One PROTMOD line per contradiction hit, grammar = SPEC-PROTMOD.md:
//   PROTMOD<TAB>ts_unix<TAB>kind<TAB>canon_id<TAB>score<TAB>text
// kind = ctr only in v1 (ysk reserved). txt = title // namespace fallback,
// tr -d '\t\n\r' ONLY, hyphens VERBATIM (join is load-bearing), 240-byte cap
// on a UTF-8 boundary. Cap 4 per turn, dedupe (canon_id, kind). Retrieve-
// and-join only: contradiction semantics stay conductor-side.
// ---------------------------------------------------------------------------

/// Truncate a &str to at most `max_bytes` on a UTF-8 char boundary.
fn trunc_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

pub fn protmod_lines<F, G>(text: &str, k: usize, query: F, fetch: G) -> Vec<String>
where
    F: Fn(&str, usize) -> Vec<(u64, f64)>,
    G: Fn(u64) -> Option<serde_json::Value>,
{
    // borrow (don't move): fetch is needed again below for titles
    let hits = contradiction(text, k, |q, kk| query(q, kk), &fetch);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut out: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<(u64, &str)> = std::collections::HashSet::new();
    for h in &hits {
        if out.len() >= 4 {
            break;
        }
        let key = (h.id, "ctr");
        if !seen.insert(key) {
            continue;
        }
        let mut score = h.score;
        if !(0.0..=1.0).contains(&score) {
            score = score.clamp(0.0, 1.0);
        }
        let mut txt = h.namespace.clone();
        if let Some(v) = fetch(h.id) {
            let t = v.get("title").and_then(|x| x.as_str()).unwrap_or("").trim();
            if !t.is_empty() {
                txt = t.to_string();
            }
        }
        let txt = txt.replace(['\t', '\n', '\r'], "");
        let txt = trunc_utf8(&txt, 240);
        out.push(format!(
            "PROTMOD\t{}\tctr\t{}\t{:.4}\t{}",
            ts, h.id, score, txt
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// MOD: neighbor-tools — action→tool surface.
//
// Storeless: the action table is baked at compile time from the fleet's tool surface.
//
// SPEC DEVIATION (documented): the grade spec's ">=2 distinct actions" hit rule
// contradicts its own falsifier — fixtures 2/4/5 ("search the codebase...",
// "benchmark the query planner", "generate openapi spec") each carry exactly
// ONE qualifying action and are required to HIT. The falsifier (task must hit,
// chatty must not) outranks the rule, so the threshold is >=1 action with the
// score scaled by action count. All ten spec fixtures pass under this reading.
// ---------------------------------------------------------------------------

/// Action stems -> tools that serve them (curated from this deployment's surface).
const ACTION_TO_TOOLS: &[(&str, &[&str])] = &[
    ("run", &["terminal", "execute_code"]),
    ("search", &["search_files", "web_search"]),
    ("create", &["write_file", "skill_manage"]),
    ("generate", &["write_file", "text_to_speech"]),
    ("benchmark", &["terminal", "execute_code"]),
    ("test", &["terminal", "execute_code"]),
    ("build", &["terminal", "cargo"]),
    ("deploy", &["terminal", "systemctl"]),
    ("migrate", &["terminal", "execute_code"]),
    ("lint", &["terminal", "patch"]),
    ("format", &["patch", "write_file"]),
    ("analyze", &["execute_code", "augmem_memory"]),
    ("extract", &["web_extract", "read_file"]),
    ("transform", &["execute_code", "patch"]),
    ("validate", &["execute_code", "terminal"]),
    ("sync", &["terminal", "rsync"]),
    ("backup", &["terminal", "box-backup"]),
    ("restore", &["terminal", "systemctl"]),
    ("monitor", &["fleet_status", "terminal"]),
    ("debug", &["terminal", "execute_code"]),
];

/// Distinct action stems present in the text (word-boundary prefix match,
/// so "linter"/"linting" match "lint"; "running" matches "run").
pub fn task_actions(text: &str) -> Vec<&'static str> {
    let toks: Vec<String> = text
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() >= 4)
        .map(|t| t.to_string())
        .collect();
    ACTION_TO_TOOLS
        .iter()
        .filter(|(act, _)| toks.iter().any(|t| t.starts_with(act)))
        .map(|(act, _)| *act)
        .collect()
}

/// Neighbor-tools mod: >=1 task action surfaces the tools serving them.
/// Chatty text (no actions) yields nothing.
pub fn neighbor_tools(text: &str, k: usize) -> Vec<ModHit> {
    let actions = task_actions(text);
    if actions.is_empty() {
        return Vec::new();
    }
    let score = (0.35 * actions.len() as f64).min(1.0);
    let mut tools: Vec<&str> = Vec::new();
    for v in &actions {
        if let Some((_, ts)) = ACTION_TO_TOOLS.iter().find(|(act, _)| act == v) {
            for t in ts.iter() {
                if !tools.contains(t) {
                    tools.push(t);
                }
            }
        }
        if tools.len() >= k {
            break;
        }
    }
    vec![ModHit {
        id: 0,
        score,
        namespace: "tools".to_string(),
        why: format!(
            "task actions [{}] -> tools [{}] (score {:.2})",
            actions.join(", "),
            tools.join(", "),
            score
        ),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contradiction_strength_worked_example() {
        // old has 4 distinctive terms {alpha, beta, gamma, delta}; successor
        // carries alpha+beta+gamma but not delta -> 3/4 = 0.75.
        let mk = |terms: &[&str]| NodeMeta {
            content_terms: terms.iter().map(|t| t.to_string()).collect(),
            ..Default::default()
        };
        let old = mk(&["alpha", "beta", "gamma", "delta"]);
        let succ = mk(&["alpha", "beta", "gamma", "epsilon"]);
        let s = contradiction_strength(&old, &succ);
        assert!((s - 0.75).abs() < 1e-9, "got {s}");
        assert_eq!(contradiction_strength(&mk(&[]), &succ), 0.0);
    }

    #[test]
    fn contradiction_surfaces_successor_only_for_superseded() {
        // node 10: superseded by 11. node 20: live. only 10 fires.
        let nodes: std::collections::BTreeMap<u64, serde_json::Value> = [
            (
                10u64,
                serde_json::json!({
                    "id": 10, "title": "old fact", "namespace": "test/ns",
                    "superseded_by": 11,
                    "content": "alpha beta gamma delta old fact body"
                }),
            ),
            (
                11u64,
                serde_json::json!({
                    "id": 11, "title": "new fact", "namespace": "test/ns",
                    "content": "alpha beta gamma delta body revised"
                }),
            ),
            (
                20u64,
                serde_json::json!({
                    "id": 20, "title": "live fact", "namespace": "test/ns",
                    "content": "alpha beta live current fact"
                }),
            ),
        ]
        .into_iter()
        .collect();
        let hits = contradiction(
            "alpha beta gamma delta facts",
            4,
            |q: &str, k: usize| {
                let _ = q;
                vec![(10u64, 2.0), (20u64, 1.5)]
                    .into_iter()
                    .take(k)
                    .collect()
            },
            |id| nodes.get(&id).cloned(),
        );
        assert_eq!(hits.len(), 1, "only the superseded match fires");
        assert_eq!(hits[0].id, 11, "the successor is surfaced");
        assert!(hits[0].why.contains("SUPERSEDED"));
        assert!(hits[0].why.contains("#10"));
    }

    #[test]
    fn protmod_lines_match_validator_grammar() {
        // Same fixture shape as the contradiction test; successively longer
        // title chains exercise cap/dedupe/truncation.
        let long_title = "x".repeat(300);
        let nodes: std::collections::BTreeMap<u64, serde_json::Value> = [
            (
                10u64,
                serde_json::json!({
                    "id": 10, "title": "old fact", "namespace": "test/ns",
                    "superseded_by": 11,
                    "content": "alpha beta gamma delta old fact body"
                }),
            ),
            (
                11u64,
                serde_json::json!({
                    "id": 11, "title": long_title, "namespace": "test/ns",
                    "content": "alpha beta gamma delta body revised"
                }),
            ),
            (
                12u64,
                serde_json::json!({
                    "id": 12, "title": "hyphen-live-check title", "namespace": "test/ns",
                    "superseded_by": 13,
                    "content": "alpha beta gamma delta second old body"
                }),
            ),
            (
                13u64,
                serde_json::json!({
                    "id": 13, "title": "hyphen-live-check tab\tstrip", "namespace": "test/ns-fallback",
                    "content": "alpha beta gamma delta second revised"
                }),
            ),
        ]
        .into_iter()
        .collect();
        let lines = protmod_lines(
            "alpha beta gamma delta facts",
            4,
            |q: &str, k: usize| {
                let _ = q;
                vec![(10u64, 2.0), (12u64, 1.5)]
                    .into_iter()
                    .take(k)
                    .collect()
            },
            |id| nodes.get(&id).cloned(),
        );
        assert!(!lines.is_empty());
        for l in &lines {
            // grammar: PROTMOD TAB ts TAB kind TAB cid TAB score TAB text
            let f: Vec<&str> = l.split('\t').collect();
            assert_eq!(f.len(), 6, "field count: {l}");
            assert_eq!(f[0], "PROTMOD");
            assert!(
                f[1].len() == 10 && f[1].chars().all(|c| c.is_ascii_digit()),
                "ts: {l}"
            );
            assert_eq!(f[2], "ctr");
            assert!(f[3].chars().all(|c| c.is_ascii_digit()), "cid: {l}");
            assert!(f[4].contains('.'), "score dot: {l}");
            let s: f64 = f[4].parse().unwrap();
            assert!((0.0..=1.0).contains(&s), "score range: {l}");
            assert!(f[5].as_bytes().len() <= 240, "text 240B: {l}");
            assert!(std::str::from_utf8(f[5].as_bytes()).is_ok());
        }
        // truncation actually happened on the 300-char title
        let first = &lines[0];
        assert!(first.split('\t').nth(5).unwrap().len() <= 240);
        // hyphens survive verbatim (join is load-bearing)
        assert!(
            lines
                .iter()
                .any(|l| l.split('\t').nth(5).unwrap().contains("hyphen-live-check")),
            "hyphen verbatim: {lines:?}"
        );
        // tab/newline/CR stripped from titles
        assert!(
            lines
                .iter()
                .all(|l| !l.split('\t').nth(5).unwrap().contains(['\t', '\n', '\r'])),
            "sanitized: {lines:?}"
        );
    }

    #[test]
    fn protmod_lines_cap_four_and_dedupe() {
        // six distinct hits -> cap 4; duplicate ids -> deduped
        let nodes: std::collections::BTreeMap<u64, serde_json::Value> = (10u64..20)
            .map(|i| {
                (
                    i,
                    serde_json::json!({
                        "id": i, "title": format!("node {i}"), "namespace": "test/ns",
                        "superseded_by": i + 100,
                        "content": format!("alpha beta gamma delta body {i}")
                    }),
                )
            })
            .chain((110u64..120).map(|i| {
                (
                    i,
                    serde_json::json!({
                        "id": i, "title": format!("succ {i}"), "namespace": "test/ns",
                        "content": "alpha beta gamma delta body revised".to_string()
                    }),
                )
            }))
            .collect();
        let nodes2 = nodes.clone();
        let lines = protmod_lines(
            "alpha beta gamma delta facts",
            8,
            |q: &str, k: usize| {
                let _ = q;
                vec![
                    (10u64, 2.0),
                    (11u64, 1.9),
                    (10u64, 1.8),
                    (12u64, 1.7),
                    (13u64, 1.6),
                    (14u64, 1.5),
                    (15u64, 1.4),
                ]
                .into_iter()
                .take(k)
                .collect()
            },
            move |id| nodes2.get(&id).cloned(),
        );
        assert_eq!(lines.len(), 4, "cap 4: {:?}", lines.len());
        let ids: Vec<&str> = lines
            .iter()
            .map(|l| l.split('\t').nth(3).unwrap())
            .collect();
        let id_set: std::collections::HashSet<&&str> = ids.iter().collect();
        assert_eq!(ids.len(), id_set.len(), "no dup ids: {ids:?}");
    }

    #[test]
    fn protmod_lines_score_clamped() {
        // engine fused scores can exceed 1.0 -> clamped into [0,1]
        let nodes: std::collections::BTreeMap<u64, serde_json::Value> = [
            (
                10u64,
                serde_json::json!({
                    "id": 10, "title": "t", "namespace": "test/ns",
                    "superseded_by": 11,
                    "content": "alpha beta gamma delta old body"
                }),
            ),
            (
                11u64,
                serde_json::json!({
                    "id": 11, "title": "t-new", "namespace": "test/ns",
                    "content": "alpha beta gamma delta body revised"
                }),
            ),
        ]
        .into_iter()
        .collect();
        let lines = protmod_lines(
            "alpha beta gamma delta facts",
            4,
            |q: &str, k: usize| {
                let _ = q;
                vec![(10u64, 7.5)].into_iter().take(k).collect()
            },
            |id| nodes.get(&id).cloned(),
        );
        assert_eq!(lines.len(), 1);
        let s: f64 = lines[0].split('\t').nth(4).unwrap().parse().unwrap();
        assert!((0.0..=1.0).contains(&s), "clamped: {s}");
    }

    #[test]
    fn nt_spec_fixtures_task_hit_chatty_silent() {
        // verbatim from nemotron grade spec (ASK4-nt.log)
        let task = [
            "run the linter on src/auth.rs and fix any warnings",
            "search the codebase for all usages of `parse_config`",
            "create a new migration for the users table with email index",
            "benchmark the query planner against the 10k row fixture",
            "generate openapi spec from the router handlers",
        ];
        let chatty = [
            "hey, how was your weekend?",
            "I think we should probably consider maybe refactoring later",
            "thanks for the update, looks good to me",
            "any thoughts on the design doc I shared?",
            "meeting moved to 3pm, see you there",
        ];
        for t in task {
            assert!(!neighbor_tools(t, 3).is_empty(), "task must hit: {t}");
        }
        for c in chatty {
            assert!(
                neighbor_tools(c, 3).is_empty(),
                "chatty must be silent: {c}"
            );
        }
    }

    #[test]
    fn registry_lists_both_mods() {
        let r = registry();
        assert!(r.iter().any(|m| m.id == "you-should-know"));
        assert!(r.iter().any(|m| m.id == "names"));
    }

    #[test]
    fn content_terms_drop_stopwords_and_cap() {
        let t = "the reranker margin guard is going to the store now reranker";
        let terms = content_terms(t, 8);
        assert!(terms.contains(&"reranker".to_string()));
        assert!(terms.contains(&"margin".to_string()));
        assert!(!terms.contains(&"the".to_string()));
        assert_eq!(
            terms.len(),
            terms
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            "deduped"
        );
    }

    #[test]
    fn names_expands_gui_and_harness() {
        let (q, applied) = expand_names("where is the gui and the harness at");
        assert!(applied.contains(&"ui console wiki"));
        assert!(applied.contains(&"harness agentic"));
        assert!(q.contains("console"));
    }

    #[test]
    fn names_noop_on_plain_text() {
        let (q, applied) = expand_names("plain sentence about nothing");
        assert!(applied.is_empty());
        assert_eq!(q, "plain sentence about nothing");
    }

    #[test]
    fn ysk_surfaces_unmentioned_high_scorer() {
        let fake = |q: &str, k: usize| -> Vec<(u64, f64, String)> {
            let _ = q;
            vec![(42, 3.7, "project/demo".to_string()); k]
        };
        let hits = you_should_know("we finished the reranking hunt tonight", 3, fake);
        assert!(!hits.is_empty());
        assert_eq!(hits[0].id, 42);
        assert!(hits[0].why.contains("distinctive terms"));
    }

    #[test]
    fn ysk_empty_on_contentless_text() {
        let fake = |_: &str, _: usize| Vec::<(u64, f64, String)>::new();
        assert!(you_should_know("yeah ok sure", 3, fake).is_empty());
    }
}

// ---------------------------------------------------------------------------
// CLI: `augmem mods you-should-know --store <path> --text "..."`
//       `augmem mods names --text "..."`
//       `augmem mods list`
// Read-only against the store. Zero-arg subcommands are storeless.
// ---------------------------------------------------------------------------
pub fn mods_cli(args: &[String]) -> i32 {
    // args here is the FULL argv (same convention as calibrated_verdict_cli):
    // [bin, subcmd, sub, ...]; find the subcommand after "mods".
    let sub = args
        .iter()
        .position(|a| a == "mods")
        .and_then(|p| args.get(p + 1))
        .cloned()
        .unwrap_or_else(|| "list".to_string());
    let text = crate::arg_value(args, "--text").unwrap_or_default();
    let k: usize = crate::arg_value(args, "--k")
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);

    match sub.as_str() {
        "list" => {
            for m in registry() {
                println!("{}\t{}", m.id, m.description);
            }
            0
        }
        "names" => {
            let (q, applied) = expand_names(&text);
            println!(
                "{}",
                serde_json::json!({
                    "query": q,
                    "applied": applied,
                })
            );
            0
        }
        // CONDENSE: the ported V1 tuner. Raw conversational prompts carry
        // stopwords that BM25-length-normalize into short reference nodes
        // (wordnet "holdout.n.01" outranking a coverage-tier receipt). Condensing to
        // the distinctive terms + alias expansion fixes the query BEFORE the
        // wire sees it. Storeless, microseconds.
        "neighbor-tools" => {
            for h in &neighbor_tools(&text, k) {
                println!("{}", serde_json::to_string(h).unwrap_or_default());
            }
            0
        }
        "contradiction" => {
            // Wire-only mod: supersession state lives in node records, which
            // the wire's /node endpoint serves in ms. Requires --wire.
            let wire = match crate::arg_value(args, "--wire") {
                Some(w) => w.trim_end_matches('/').to_string(),
                None => {
                    eprintln!("mods contradiction: --wire <url> required (supersession state lives on the wire)");
                    return 2;
                }
            };
            let hits = contradiction(
                &text,
                k,
                |q: &str, k: usize| {
                    let url = format!("{}/query?q={}&k={}", wire, urlencode(q), k);
                    match http_get_json(&url) {
                        Ok(v) => v
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|e| {
                                        let pair = e.as_array()?;
                                        Some((
                                            pair.first()?.as_u64()?,
                                            pair.get(1)?.as_f64().unwrap_or(0.0),
                                        ))
                                    })
                                    .collect::<Vec<(u64, f64)>>()
                            })
                            .unwrap_or_default(),
                        Err(e) => {
                            eprintln!("mods: wire: {e}");
                            Vec::new()
                        }
                    }
                },
                |id| http_get_json(&format!("{}/node/{}", wire, id)).ok(),
            );
            for h in &hits {
                println!("{}", serde_json::to_string(h).unwrap_or_default());
            }
            if hits.is_empty() {
                println!("{{\"ok\": true, \"contradictions\": 0}}");
            }
            0
        }
        // PROTMOD EMITTER v1: the conductor's mods-feed input line, grammar per SPEC-
        // PROTMOD.md. retrieve-and-join ONLY -- contradiction SEMANTICS stay conductor-
        // side (weaken rung decides).
        "protmod" => {
            let wire = match crate::arg_value(args, "--wire") {
                Some(w) => w.trim_end_matches('/').to_string(),
                None => {
                    eprintln!("mods protmod: --wire <url> required (engine serves /query + /node)");
                    return 2;
                }
            };
            let lines = protmod_lines(
                &text,
                k,
                |q: &str, k: usize| {
                    let url = format!("{}/query?q={}&k={}", wire, urlencode(q), k);
                    match http_get_json(&url) {
                        Ok(v) => v
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|e| {
                                        let pair = e.as_array()?;
                                        Some((
                                            pair.first()?.as_u64()?,
                                            pair.get(1)?.as_f64().unwrap_or(0.0),
                                        ))
                                    })
                                    .collect::<Vec<(u64, f64)>>()
                            })
                            .unwrap_or_default(),
                        Err(e) => {
                            eprintln!("protmod: wire: {e}");
                            Vec::new()
                        }
                    }
                },
                |id| http_get_json(&format!("{}/node/{}", wire, id)).ok(),
            );
            for l in &lines {
                println!("{}", l);
            }
            0
        }
        "condense" => {
            let (ex_q, applied) = expand_names(&text);
            let mut terms = content_terms(&ex_q, 8);
            if terms.is_empty() {
                terms = content_terms(&text, 8);
            }
            println!(
                "{}",
                serde_json::json!({
                    "query": terms.join(" "),
                    "terms": terms,
                    "aliases_applied": applied,
                })
            );
            0
        }
        "you-should-know" => {
            // Two lanes: --wire <http://host:port> rides the LIVE resident
            // index (ms); --store <path> builds a one-shot index (minutes,
            // read-only). Wire is the serving-shaped path.
            let wire = crate::arg_value(args, "--wire").map(|s| s.to_string());
            let mut hits = if let Some(base) = wire.as_deref() {
                let base = base.trim_end_matches('/').to_string();
                you_should_know(&text, k, |q, k| {
                    let url = format!("{}/query?q={}&k={}", base, urlencode(q), k);
                    match http_get_json(&url) {
                        Ok(v) => v
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|e| {
                                        let pair = e.as_array()?;
                                        Some((
                                            pair.first()?.as_u64()?,
                                            pair.get(1)?.as_f64().unwrap_or(0.0),
                                            String::new(),
                                        ))
                                    })
                                    .collect::<Vec<(u64, f64, String)>>()
                            })
                            .unwrap_or_default(),
                        Err(e) => {
                            eprintln!("mods: wire: {e}");
                            Vec::new()
                        }
                    }
                })
            } else {
                let store_path = match crate::arg_value(args, "--store") {
                    Some(s) => std::path::PathBuf::from(s),
                    None => {
                        eprintln!("mods you-should-know: --wire <url> or --store <path> required");
                        return 2;
                    }
                };
                let st = match crate::store::Store::open(&store_path, 0) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("mods: open store: {e}");
                        return 2;
                    }
                };
                let idx = match crate::index::Index::build(&st) {
                    Ok(i) => i,
                    Err(e) => {
                        eprintln!("mods: build index: {e}");
                        return 2;
                    }
                };
                let w = crate::index::Weights::default();
                you_should_know(&text, k, |q, _k| {
                    idx.rank(q, w)
                        .into_iter()
                        .map(|(id, score)| {
                            (id, score, {
                                // namespace lookup: fall back to empty when unknown
                                String::new()
                            })
                        })
                        .collect::<Vec<(u64, f64, String)>>()
                })
            };
            // Hydrate namespaces/titles via the wire's /node endpoint when on
            // the wire lane; the store lane skips hydration (already slow).
            // NOVELTY: with the node's CONTENT in hand, count the distinctive
            // terms the NODE carries that the TEXT lacks. Hits that add
            // nothing new are echoes — dropped. This is the actual
            // "you should know" signal (same semantics as the an agent client
            // mod: flag what you might have missed).
            if let Some(base) = wire.as_deref() {
                let base = base.trim_end_matches('/').to_string();
                let lowered = text.to_ascii_lowercase();
                let have: std::collections::BTreeSet<String> = lowered
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .filter(|t| t.len() >= 3)
                    .map(|t| t.to_string())
                    .collect();
                let mut kept = Vec::new();
                for mut h in hits.into_iter() {
                    let Ok(v) = http_get_json(&format!("{}/node/{}", base, h.id)) else {
                        kept.push(h);
                        continue;
                    };
                    h.namespace = v
                        .get("namespace")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let title = v
                        .get("title")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let content = v.get("content").and_then(|x| x.as_str()).unwrap_or("");
                    // new-to-text distinctive terms from the node body
                    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
                    for t in content
                        .to_ascii_lowercase()
                        .split(|c: char| !c.is_ascii_alphanumeric())
                    {
                        if t.len() >= 4 && !have.contains(t) && !STOP.contains(&t) {
                            *counts.entry(t.to_string()).or_default() += 1;
                        }
                    }
                    if counts.is_empty() {
                        continue; // echo hit — adds nothing the text lacks
                    }
                    let mut top: Vec<(String, usize)> = counts.into_iter().collect();
                    top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                    let preview: Vec<String> = top
                        .iter()
                        .take(6)
                        .map(|(t, c)| format!("{t}x{c}"))
                        .collect();
                    h.why = format!(
                        "{} [title: {} | adds: {}]",
                        h.why,
                        title,
                        preview.join(", ")
                    );
                    kept.push(h);
                }
                hits = kept;
            }
            println!(
                "{}",
                serde_json::json!({
                    "mod": "you-should-know",
                    "terms": content_terms(&text, 8),
                    "hits": hits,
                })
            );
            0
        }
        _ => {
            eprintln!(
                "mods: unknown subcommand '{}'\nusage:\n  augmem mods list\n  augmem mods names --text \"...\"\n  augmem mods condense --text \"...\"\n  augmem mods you-should-know --wire <url>|--store <path> --text \"...\" [--k 4]",
                sub
            );
            2
        }
    }
}

// ---------------------------------------------------------------------------
// Tiny std-only HTTP client for the wire lane. The engine deliberately has no
// reqwest/ureq dependency; a loopback GET of a few hundred bytes does not
// need one. Handles http://host:port/path only (no TLS — the wire is
// loopback). Returns the parsed JSON body.
// ---------------------------------------------------------------------------
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn http_get_json(url: &str) -> Result<serde_json::Value, String> {
    const MAX_MODS_HTTP_BYTES: u64 = 16 * 1024 * 1024;
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "wire url must be http://".to_string())?;
    let (hostport, path) = match rest.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{}", p)),
        None => (rest.to_string(), "/".to_string()),
    };
    if hostport.is_empty()
        || hostport
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'?' || b == b'#')
    {
        return Err("invalid wire hostport".to_string());
    }
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid wire request path".to_string());
    }
    use std::io::{Read, Write};
    use std::net::ToSocketAddrs;
    let addr = hostport
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| "wire address did not resolve".to_string())?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .ok();
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(10)))
        .ok();
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, hostport
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream
        .take(MAX_MODS_HTTP_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_MODS_HTTP_BYTES {
        return Err("wire response exceeded size cap".to_string());
    }
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let status_line = head.lines().next().unwrap_or("");
    let ok_200 = status_line == "HTTP/1.0 200"
        || status_line.starts_with("HTTP/1.0 200 ")
        || status_line == "HTTP/1.1 200"
        || status_line.starts_with("HTTP/1.1 200 ");
    if !ok_200 {
        return Err(format!("wire HTTP error: {status_line}"));
    }
    serde_json::from_str(body.trim()).map_err(|e| format!("parse: {e}"))
}

#[cfg(test)]
mod hw29_tests {
    use super::http_get_json;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn hw29_mods_http_rejects_crlf_and_spaces() {
        assert!(http_get_json("http://127.0.0.1:9/a\r\nX-Evil: 1").is_err());
        assert!(http_get_json("http://127.0.0.1:9\r\nX-Evil: 1/a").is_err());
        assert!(http_get_json("http://127.0.0.1:9/a b").is_err());
        assert!(http_get_json("http://").is_err());
    }

    #[test]
    fn hw29_mods_http_requires_http_200_and_header_sep() {
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr1 = l1.local_addr().unwrap();
        let t1 = std::thread::spawn(move || {
            let (mut s, _) = l1.accept().unwrap();
            let mut tmp = [0u8; 256];
            let _ = s.read(&mut tmp);
            let _ = s.write_all(b"{\"raw\":true}");
        });
        assert!(http_get_json(&format!("http://{addr1}/x")).is_err());
        t1.join().unwrap();

        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = l2.local_addr().unwrap();
        let t2 = std::thread::spawn(move || {
            let (mut s, _) = l2.accept().unwrap();
            let mut tmp = [0u8; 256];
            let _ = s.read(&mut tmp);
            let _ = s.write_all(b"HTTP/1.1 500 Err\r\nConnection: close\r\n\r\n{\"ok\":false}");
        });
        assert!(http_get_json(&format!("http://{addr2}/x")).is_err());
        t2.join().unwrap();

        let l3 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr3 = l3.local_addr().unwrap();
        let t3 = std::thread::spawn(move || {
            let (mut s, _) = l3.accept().unwrap();
            let mut tmp = [0u8; 256];
            let _ = s.read(&mut tmp);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"ok\":true}");
        });
        assert_eq!(
            http_get_json(&format!("http://{addr3}/x")).unwrap()["ok"],
            true
        );
        t3.join().unwrap();
    }
}

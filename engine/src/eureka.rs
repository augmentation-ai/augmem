//! EUREKA-NATIVE: discovery as a deterministic algorithm, not a model call.
//!
//! Eureka's design intent is to scan the theory corpus for correlations ACROSS nodes that crack
//! problems filed under `unsolved/<area>/<problem>`. Nine well-formed problems now exist under
//! `project/augmem-db/unsolved/*` — real targets.
//!
//! WHY AN ALGORITHM AND NOT A MODEL
//! --------------------------------
//!   * DETERMINISTIC. Same store + same `now`-independent inputs => same
//!     findings, byte for byte. A finding can be re-derived and audited; a
//!     model's "insight" cannot. Every ranking tie-break is on id, never on
//!     HashMap iteration order (the lesson `index.rs` learned from the A/A
//!     control's 300/300 discordance).
//!   * GRADABLE. Lift is a number with a hand-checkable formula. The unit test
//!     asserts 4*20/(5*6) = 2.667 against a fixture you can verify on paper.
//!   * NO INFERENCE COST. One corpus scan + combinatorics over small df lists.
//!     Runs offline on the phone with zero model weight loaded.
//!   * NO SELF-CONSUMPTION. Premises are lived material only (`Memory` /
//!     `Reference`); `Class::Derived` nodes — including eureka's own prior
//!     candidates — are never premises. A discovery loop that mines its own
//!     output is the "sweeps outranking the dossiers they measure" failure
//!     rebuilt as a feature.
//!
//! THE ALGORITHM (spec: wiki/eureka-native-design.md)
//! ---------------------------------------------------
//!   1. LOAD PROBLEMS. A node is an unsolved problem iff its namespace
//!      contains `/unsolved/` and its content carries both `PROBLEM` and
//!      `ACCEPTANCE` markers — the two markers that make a target checkable.
//!   2. CORRELATE. For each problem: take the discriminative terms T of its
//!      ACCEPTANCE text (top by term frequency, kept only if they appear in
//!      >= `MIN_DF` and <= `MAX_DF_FRAC` of premise documents — idf logic,
//!      corpus-computed). For every premise PAIR sharing >= 2 of T, compute
//!      the corpus co-occurrence lift of the shared vocabulary:
//!
//!      ```text
//!      lift(x, y) = P(x AND y) / (P(x) * P(y)) = n_xy * N / (n_x * n_y)
//!      ```
//!
//!      over premise DOCUMENTS (not passages). A pair is a FINDING iff its
//!      strongest shared term-pair clears `MIN_LIFT` — i.e. the two terms
//!      travel together across the corpus far beyond what independence
//!      predicts, AND both premises carry that vocabulary.
//!   3. PROPOSE. One `Class::Derived` node per finding, under the problem's
//!      namespace + `/candidate-<n>`, `derived_from` = the premise pair,
//!      body = the full correlation evidence, importance from lift magnitude.
//!   4. IDEMPOTENT. The evidence tuple is hashed (blake3) into the body; a
//!      re-run over unchanged data finds the hash already deposited and
//!      writes nothing. Unlike the live discovery_mind daemon's
//!      "8 proposed 8 deposited" with zero realize/ nodes ever written, the
//!      claim and the artifact here are the same object.
//!
//! NOT IN THE SLEEP CYCLE YET, DELIBERATELY. This pass must first be graded
//! against the hand-seeded planted-correlation fixture (see tests) and the
//! real `unsolved/` seed. Wiring it is one line in `sleep.rs` — add a
//! `Stage::Eureka` variant, `implemented()` arm, and a call to
//! [`pass`] in `run_cycle` next to the consolidation stage — once findings
//! have been graded, not before. Today it is reachable as
//! `substrate eureka --store <path>`.
//!
//! RELATION TO LIVE EUREKA (uos-substrate container): V2 eureka is a
//! CORRELATION MINER; live eureka (`eureka_decision_worker`) is a
//! CONTRADICTION CHECKER. Different jobs. Both stay. See the wiki page.

use crate::index::tokenize;
use crate::node::{Class, MemType, Node};
use crate::store::{Result, Store};
use std::collections::{HashMap, HashSet};

/// The actor that signs every eureka candidate. Provenance: a candidate is
/// generated material and says so on its own row.
pub const ACTOR: &str = "agent:eureka";

/// THE NAMED THRESHOLD. A term pair whose corpus co-occurrence lift is below
/// this is chance, not correlation: the terms appear together less than twice
/// as often as independence predicts. Lift 1.0 == textbook independence.
pub const MIN_LIFT: f64 = 2.0;

/// How many discriminative ACCEPTANCE terms a problem is mined with.
pub const MAX_TERMS: usize = 8;

/// A term carried by fewer than this many premises has no co-occurrence
/// statistics worth trusting (df < 2 cannot even witness a pair).
pub const MIN_DF: usize = 2;

/// A term carried by more than this FRACTION of premises is not
/// discriminative — idf's logic, as a coverage cap. 0.5 = "in half the
/// corpus" is the crossing point where a term stops selecting anything.
pub const MAX_DF_FRAC: f64 = 0.5;

/// Findings kept per problem, best first.
pub const TOP_K: usize = 3;

/// Pair enumeration is skipped for terms whose df exceeds this (named, so the
/// scale limit is a documented constant rather than a silent blowup). On the
/// path to 1M nodes this is the knob that keeps the pass O(corpus) instead of
/// O(df^2); a term in more than 4096 documents is not a discovery signal
/// anyway — it is infrastructure vocabulary.
pub const MAX_DF_ENUM: usize = 4096;

/// Simple lift, the whole statistic. `lift = P(a AND b) / (P(a) * P(b))` in
/// document-count form. PUB so the wiki, the tests and any future grader all
/// quote ONE implementation. Hand-checkable by design:
/// `lift(4, 5, 6, 20) == 4*20/(5*6) == 2.667`.
pub fn lift(n_xy: usize, n_x: usize, n_y: usize, n_docs: usize) -> f64 {
    if n_x == 0 || n_y == 0 || n_docs == 0 {
        return 0.0;
    }
    (n_xy as f64 * n_docs as f64) / (n_x as f64 * n_y as f64)
}

/// Importance from lift magnitude, monotone and bounded: lift == `MIN_LIFT`
/// maps to 0.2 (a finding at threshold is barely a finding), lift -> inf
/// approaches 1.0. `importance` is a signal, not a gate (node.rs), so a curve
/// — not a cliff — is the right shape.
fn importance_from_lift(l: f64) -> f32 {
    (((1.0 - MIN_LIFT / l.max(MIN_LIFT)) * 0.8) + 0.2) as f32
}

// ---------------------------------------------------------------------------
// 1. LOAD PROBLEMS
// ---------------------------------------------------------------------------

/// The unsolved-problem SHAPE. Namespace carries the filing (`/unsolved/`),
/// content carries the checkability (both `PROBLEM` and `ACCEPTANCE` markers,
/// the two sections that make a target verifiable rather than aspirational).
/// Uppercase literals, case-sensitive: the seeded problem nodes carry them as
/// section headers, and lowering the bar to `problem`/`acceptance` would make
/// every incidental mention of the word a "problem".
pub fn is_problem(n: &Node) -> bool {
    n.is_live()
        && n.namespace.contains("/unsolved/")
        && n.content.contains("PROBLEM")
        && n.content.contains("ACCEPTANCE")
}

/// One section of a problem node's body: from the line carrying `header` to
/// the next known section header (`PROBLEM` / `WHY IT MATTERS` / `ACCEPTANCE`
/// / `CONSTRAINTS`) or end of content. The four fixed anchors are the seed
/// format's own contract (wiki/eureka-triage.md #2).
const HEADERS: [&str; 4] = ["PROBLEM", "WHY IT MATTERS", "ACCEPTANCE", "CONSTRAINTS"];

fn section(content: &str, header: &str) -> Option<String> {
    let mut lines = content.lines();
    // advance to the header line (skip the header itself)
    let mut started = false;
    let mut out: Vec<&str> = Vec::new();
    for line in lines.by_ref() {
        if !started {
            if line.trim().starts_with(header) {
                started = true;
            }
            continue;
        }
        // stop at the NEXT header
        if HEADERS.iter().any(|h| line.trim().starts_with(h)) {
            break;
        }
        out.push(line);
    }
    if started {
        Some(out.join("\n"))
    } else {
        None
    }
}

/// A loaded problem: identity + its discriminative vocabulary.
#[derive(Debug, Clone)]
pub struct Problem {
    pub id: u64,
    pub title: String,
    pub namespace: String,
    /// The ACCEPTANCE text verbatim — findings must cite it, not paraphrase it.
    pub acceptance: String,
}

/// A premise: one lived, retrievable document the miner may juxtapose.
/// Tokens cover title + body + namespace — the same three fields the lexical
/// index fields (index.rs `Weights`), so "vocabulary a node carries" means the
/// same thing here as it does at query time.
#[derive(Debug, Clone)]
struct Premise {
    id: u64,
    title: String,
    tokens: HashSet<String>,
}

fn premise_tokens(n: &Node) -> HashSet<String> {
    let text = format!("{} {} {}", n.title, n.content, n.namespace);
    tokenize(&text).into_iter().collect()
}

/// Is this node eligible as a premise? Live, not a chunk, not a problem, and
/// NOT `Class::Derived` — lived material only, so the miner never grades its
/// own output and never mines the consolidator's gists as "discoveries".
fn is_premise(n: &Node) -> bool {
    n.is_live()
        && !n.is_chunk()
        && matches!(n.class, Class::Memory | Class::Reference)
        && !n.namespace.contains("/unsolved/")
        && n.actor != ACTOR
}

/// Prior eureka candidates, for idempotency and numbering. Keyed by the
/// problem namespace each candidate was filed under.
#[derive(Debug, Default)]
struct PriorCandidates {
    /// problem namespace -> highest candidate-<n> suffix seen
    max_n: HashMap<String, u64>,
    /// every evidence hash ever deposited, problem namespace -> set
    hashes: HashMap<String, HashSet<String>>,
}

const HASH_LINE: &str = "evidence-hash: ";

fn scan_prior(n: &Node, prior: &mut PriorCandidates) {
    if n.actor != ACTOR {
        return;
    }
    // candidate namespace = <problem ns>/candidate-<n>
    if let Some(i) = n.namespace.rfind("/candidate-") {
        let problem_ns = &n.namespace[..i];
        if let Ok(k) = n.namespace[i + "/candidate-".len()..].parse::<u64>() {
            let e = prior.max_n.entry(problem_ns.to_string()).or_insert(0);
            if k > *e {
                *e = k;
            }
        }
        if let Some(line) = n.content.lines().find(|l| l.starts_with(HASH_LINE)) {
            prior
                .hashes
                .entry(problem_ns.to_string())
                .or_default()
                .insert(line[HASH_LINE.len()..].trim().to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// 2. CORRELATE
// ---------------------------------------------------------------------------

/// Discriminative terms of a problem: vocabulary of its ACCEPTANCE section,
/// kept only if the corpus can discriminate with it (MIN_DF <= df <=
/// MAX_DF_FRAC*N), ranked by acceptance term frequency then term (id order —
/// deterministic), capped at `MAX_TERMS`.
fn discriminative_terms(problem: &Problem, premises: &[Premise]) -> Vec<String> {
    let n = premises.len();
    if n < 2 {
        return Vec::new();
    }
    let max_df = (MAX_DF_FRAC * n as f64).floor() as usize;
    // df over premise documents
    let mut df: HashMap<&str, usize> = HashMap::new();
    for p in premises {
        for t in &p.tokens {
            *df.entry(t.as_str()).or_insert(0) += 1;
        }
    }
    // tf over the ACCEPTANCE text only (the checkable core — the task's rule)
    let mut tf: HashMap<String, u32> = HashMap::new();
    for t in tokenize(&problem.acceptance) {
        *tf.entry(t).or_insert(0) += 1;
    }
    let mut kept: Vec<(u32, String)> = tf
        .into_iter()
        .map(|(t, f)| (f, t))
        .filter(|(_, t)| {
            let d = df.get(t.as_str()).copied().unwrap_or(0);
            d >= MIN_DF && d <= max_df
        })
        .collect();
    kept.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    kept.truncate(MAX_TERMS);
    kept.into_iter().map(|(_, t)| t).collect()
}

/// One correlation finding. `lift` is the pair's strongest shared term-pair
/// lift (the headline evidence); `terms` is everything both premises carry.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Finding {
    pub a_id: u64,
    pub b_id: u64,
    /// Shared discriminative terms, sorted — part of the evidence hash.
    pub terms: Vec<String>,
    /// The term pair whose corpus lift is the finding's headline.
    pub best_pair: (String, String),
    pub lift: f64,
}

/// The named-threshold scan. Deterministic: same premises + terms => same
/// findings, same order (lift desc, then ids asc).
fn correlate(problem: &Problem, premises: &[Premise]) -> Vec<Finding> {
    let terms = discriminative_terms(problem, premises);
    if terms.len() < 2 {
        return Vec::new();
    }
    let tset: HashSet<&str> = terms.iter().map(|s| s.as_str()).collect();
    let n = premises.len();

    // Per-premise discriminative vocabulary, and df/co-occurrence counts.
    let mut docs: Vec<(u64, Vec<&str>)> = Vec::new(); // (id, sorted T-terms in doc)
    let mut df: HashMap<&str, usize> = HashMap::new();
    let mut co: HashMap<(&str, &str), usize> = HashMap::new(); // (x<y) -> n_xy
    for p in premises {
        let mut in_doc: Vec<&str> = tset
            .intersection(&p.tokens.iter().map(|s| s.as_str()).collect::<HashSet<_>>())
            .copied()
            .collect();
        if in_doc.len() < 2 {
            continue; // a premise carrying <2 problem terms cannot pair-share 2
        }
        in_doc.sort_unstable();
        for t in &in_doc {
            *df.entry(t).or_insert(0) += 1;
        }
        for i in 0..in_doc.len() {
            for j in i + 1..in_doc.len() {
                *co.entry((in_doc[i], in_doc[j])).or_insert(0) += 1;
            }
        }
        docs.push((p.id, in_doc));
    }

    // Candidate pairs: premises sharing >= 2 discriminative terms, enumerated
    // through each term's (df-capped) doc list. Bounded by MAX_DF_ENUM.
    let mut shared: HashMap<(u64, u64), Vec<&str>> = HashMap::new();
    let mut by_term: HashMap<&str, Vec<u64>> = HashMap::new();
    for (id, in_doc) in &docs {
        for t in in_doc {
            by_term.entry(t).or_default().push(*id);
        }
    }
    for (t, mut ids) in by_term {
        if ids.len() > MAX_DF_ENUM || ids.len() < 2 {
            continue;
        }
        ids.sort_unstable();
        for i in 0..ids.len() {
            for j in i + 1..ids.len() {
                shared.entry((ids[i], ids[j])).or_default().push(t);
            }
        }
    }

    let mut findings: Vec<Finding> = Vec::new();
    for ((a, b), mut ts) in shared {
        if ts.len() < 2 {
            continue;
        }
        ts.sort_unstable();
        ts.dedup();
        // strongest shared term pair by corpus lift
        let mut best: Option<((&str, &str), f64)> = None;
        for i in 0..ts.len() {
            for j in i + 1..ts.len() {
                let key = (ts[i], ts[j]); // both sorted => x < y
                let n_xy = co.get(&key).copied().unwrap_or(0);
                let l = lift(
                    n_xy,
                    df.get(key.0).copied().unwrap_or(0),
                    df.get(key.1).copied().unwrap_or(0),
                    n,
                );
                if best.map(|(_, bl)| l > bl).unwrap_or(true) {
                    best = Some((key, l));
                }
            }
        }
        let Some(((x, y), l)) = best else { continue };
        if l >= MIN_LIFT {
            findings.push(Finding {
                a_id: a,
                b_id: b,
                terms: ts.iter().map(|s| s.to_string()).collect(),
                best_pair: (x.to_string(), y.to_string()),
                lift: l,
            });
        }
    }
    // DETERMINISTIC ORDER: lift desc, then id asc. Never HashMap order.
    findings.sort_by(|p, q| {
        q.lift
            .partial_cmp(&p.lift)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| p.a_id.cmp(&q.a_id))
            .then_with(|| p.b_id.cmp(&q.b_id))
    });
    findings.truncate(TOP_K);
    findings
}

// ---------------------------------------------------------------------------
// 3. PROPOSE  (and 4. IDEMPOTENT)
// ---------------------------------------------------------------------------

/// What one pass did. Returned, not logged — the sleep cycle (or CLI) puts it
/// in its own report and tests assert it.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct PassReport {
    /// Unsolved-problem-shaped nodes found.
    pub problems: u64,
    /// Lived premise documents mined.
    pub premises: u64,
    /// Candidate nodes written this pass.
    pub candidates: u64,
    /// Findings suppressed because an identical evidence hash was already
    /// deposited (idempotency doing its job).
    pub skipped: u64,
    /// Findings that cleared MIN_LIFT (before dedupe/top-K cuts).
    pub findings: u64,
    /// The findings this pass acted on, with full evidence.
    pub detail: Vec<Detail>,
}

/// One acted-on finding, as reported. Carries the premise titles so the CLI
/// receipt is the evidence, not a summary of it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Detail {
    pub problem: String,
    pub candidate_id: u64,
    pub a_id: u64,
    pub b_id: u64,
    pub a_title: String,
    pub b_title: String,
    pub best_pair: (String, String),
    pub lift: f64,
    pub terms: Vec<String>,
    pub skipped: bool,
}

/// The evidence tuple, hashed for idempotency: problem id + premise ids +
/// shared terms + quantized lift. Quantized to 3 decimals so identical
/// inputs hash identically regardless of float formatting.
fn evidence_hash(problem_id: u64, a: u64, b: u64, terms: &[String], l: f64) -> String {
    let mut ts = terms.to_vec();
    ts.sort();
    let tuple = format!(
        "{}|{}|{}|{}|{:.3}",
        problem_id,
        a.min(b),
        a.max(b),
        ts.join(","),
        l
    );
    blake3::hash(tuple.as_bytes()).to_hex().to_string()[..16].to_string()
}

/// ONE eureka pass over the store: load problems, correlate each against the
/// lived corpus, deposit candidates. Commits once. Idempotent on unchanged
/// data — a re-run re-derives the same evidence hashes, finds them already
/// deposited, and writes nothing.
pub fn pass(store: &mut Store, now: i64) -> Result<PassReport> {
    let mut problems: Vec<Problem> = Vec::new();
    let mut premises: Vec<Premise> = Vec::new();
    let mut prior = PriorCandidates::default();
    store.for_each_node(&mut |n| {
        if is_problem(&n) {
            // terms are extracted later, against the premise corpus
            problems.push(Problem {
                id: n.id,
                title: n.title.clone(),
                namespace: n.namespace.clone(),
                acceptance: section(&n.content, "ACCEPTANCE")
                    .unwrap_or_default()
                    .to_string(),
            });
        } else if is_premise(&n) {
            premises.push(Premise {
                id: n.id,
                title: n.title.clone(),
                tokens: premise_tokens(&n),
            });
        }
        scan_prior(&n, &mut prior);
        true
    })?;

    let mut report = PassReport {
        problems: problems.len() as u64,
        premises: premises.len() as u64,
        ..Default::default()
    };
    let title_of: HashMap<u64, String> = premises.iter().map(|p| (p.id, p.title.clone())).collect();

    // Deterministic problem order: by id.
    problems.sort_by(|a, b| a.id.cmp(&b.id));

    for problem in &problems {
        let findings = correlate(problem, &premises);
        report.findings += findings.len() as u64;
        let mut next_n = prior.max_n.get(&problem.namespace).copied().unwrap_or(0);
        for f in findings {
            let hash = evidence_hash(problem.id, f.a_id, f.b_id, &f.terms, f.lift);
            if prior
                .hashes
                .get(&problem.namespace)
                .map(|s| s.contains(&hash))
                .unwrap_or(false)
            {
                report.skipped += 1;
                report.detail.push(Detail {
                    problem: problem.namespace.clone(),
                    candidate_id: 0,
                    a_id: f.a_id,
                    b_id: f.b_id,
                    a_title: title_of.get(&f.a_id).cloned().unwrap_or_default(),
                    b_title: title_of.get(&f.b_id).cloned().unwrap_or_default(),
                    best_pair: f.best_pair.clone(),
                    lift: f.lift,
                    terms: f.terms.clone(),
                    skipped: true,
                });
                continue;
            }
            next_n += 1;
            let cid = store.alloc_ids(1);
            let (ta, tb) = (
                title_of.get(&f.a_id).cloned().unwrap_or_default(),
                title_of.get(&f.b_id).cloned().unwrap_or_default(),
            );
            let n_premises = premises.len();
            let df_line = |t: &str| -> String { t.to_string() }; // df shown below
            let _ = df_line;
            let mut terms_df: Vec<String> = Vec::new();
            {
                // df for the shared terms, recomputed cheaply from premise tokens
                for t in &f.terms {
                    let d = premises.iter().filter(|p| p.tokens.contains(t)).count();
                    terms_df.push(format!("  - {} (df={}/{})", t, d, n_premises));
                }
            }
            let body = format!(
                "EUREKA CANDIDATE for {}\n\
                 problem: {} (#{})\n\
                 premises (derived_from):\n  - [#{}] {}\n  - [#{}] {}\n\
                 shared ACCEPTANCE vocabulary carried by BOTH premises:\n{}\n\
                 strongest corpus co-occurrence: lift({},{}) = {:.3} over {} premises \
                 (threshold {})\n\
                 importance from lift magnitude\n\
                 {}{}",
                problem.title,
                problem.namespace,
                problem.id,
                f.a_id,
                ta,
                f.b_id,
                tb,
                terms_df.join("\n"),
                f.best_pair.0,
                f.best_pair.1,
                f.lift,
                n_premises,
                MIN_LIFT,
                HASH_LINE,
                hash
            );
            let mut cand = Node::new(
                cid,
                format!("candidate-{}: {} + {}", next_n, ta, tb),
                body,
                format!("{}/candidate-{}", problem.namespace, next_n),
                Class::Derived,
                ACTOR,
                now,
            );
            cand.derived_from = vec![f.a_id, f.b_id];
            cand.importance = importance_from_lift(f.lift);
            // A proposal is slow-store material: an abstraction across
            // premises that must not be age-demoted before it is graded.
            cand.mem_type = MemType::Semantic;
            store.put_node(&cand)?;
            report.candidates += 1;
            report.detail.push(Detail {
                problem: problem.namespace.clone(),
                candidate_id: cid,
                a_id: f.a_id,
                b_id: f.b_id,
                a_title: ta,
                b_title: tb,
                best_pair: f.best_pair.clone(),
                lift: f.lift,
                terms: f.terms.clone(),
                skipped: false,
            });
            // this hash is now on disk for any later problem in the same pass
            prior
                .hashes
                .entry(problem.namespace.clone())
                .or_default()
                .insert(hash);
        }
    }

    store.commit()?;
    Ok(report)
}

// ---------------------------------------------------------------------------
// TESTS
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("eureka-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    const NOW: i64 = 1_800_000_000;

    fn node(id: u64, title: &str, content: &str, ns: &str) -> Node {
        Node::new(
            id,
            title,
            content,
            ns,
            Class::Memory,
            "agent:test",
            NOW - 86_400,
        )
    }

    fn problem_node(id: u64, ns: &str) -> Node {
        node(
            id,
            "the planted correlation problem",
            "PROBLEM\nThe dwell scheduler loses phase under load and nobody knows why.\n\n\
             WHY IT MATTERS\nDropped phases mean lost consolidation windows.\n\n\
             ACCEPTANCE\nAccepted when the mechanism coupling dwm telemetry to hamming drift\n\
             under load is named, with corpus evidence that dwm and hamming\n\
             co-occur beyond chance.\n\n\
             CONSTRAINTS\nLab-only. Deterministic. No model calls.",
            ns,
        )
    }

    // The planted-correlation fixture: premise pair (10, 11) share the
    // distinctive dwm/hamming vocabulary, corroborated by 4 further docs so
    // the CORPUS (not just the pair) carries the co-occurrence.
    fn seed_planted(mut extra_fillers: usize) -> Vec<Node> {
        let mut v = Vec::new();
        // premise 10, 11: the planted pair
        v.push(node(
            10,
            "dwm telemetry under load",
            "dwm telemetry shows phase spikes under load; the dwell counter jumps exactly when hamming drift begins.",
            "theory/scheduler/dwm-notes",
        ));
        v.push(node(
            11,
            "hamming drift window",
            "hamming drift opens a window; dwm telemetry aligns with hamming drift spikes under load in every trace.",
            "theory/signals/hamming-window",
        ));
        // 12..15: corroborators — dwm AND hamming travel together corpus-wide
        for i in 0..4 {
            v.push(node(
                12 + i,
                &format!("trace observation {i}"),
                &format!("trace {i}: dwm counter and hamming drift move together; correlation {i} logged."),
                "theory/mixed/obs",
            ));
        }
        // fillers: unrelated vocabulary, some reuse the word `load` (present
        // in ACCEPTANCE) so a shared ubiquitous term alone cannot fire
        let mut id = 20u64;
        while extra_fillers > 0 {
            v.push(node(
                id,
                &format!("filler note {id}"),
                &format!(
                    "filler {id}: load balancing notes, unrelated machinery, routine check {id}."
                ),
                "ops/notes",
            ));
            id += 1;
            extra_fillers -= 1;
        }
        v
    }

    #[test]
    fn premise_classes_are_explicitly_memory_or_reference() {
        for (class, allowed) in [
            (Class::Memory, true),
            (Class::Reference, true),
            (Class::Derived, false),
            (Class::Telemetry, false),
            (Class::Secret, false),
        ] {
            let mut n = node(1, "matching evidence", "dwm hamming", "theory/test");
            n.class = class;
            assert_eq!(is_premise(&n), allowed, "class {:?}", n.class);
        }
    }

    #[test]
    fn telemetry_cannot_change_native_discovery_premises_or_candidates() {
        let dir = scratch("native-class-boundary");
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = Store::open_native(&dir).unwrap();
        st.put_node(&problem_node(1, "project/test/unsolved/planted"))
            .unwrap();
        let premises = seed_planted(20);
        for original in &premises {
            let mut n = original.clone();
            n.class = Class::Reference;
            st.put_node(&n).unwrap();
        }
        st.commit().unwrap();
        let first = pass(&mut st, NOW).unwrap();
        assert!(
            first.candidates > 0,
            "positive control must discover evidence"
        );
        for (i, original) in premises.iter().take(6).enumerate() {
            let mut n = node(
                10_000 + i as u64,
                &original.title,
                &original.content,
                "telemetry/test",
            );
            n.class = Class::Telemetry;
            st.put_node(&n).unwrap();
        }
        st.commit().unwrap();
        let second = pass(&mut st, NOW + 1).unwrap();
        assert_eq!(
            second.premises, first.premises,
            "telemetry is not premise evidence"
        );
        assert_eq!(
            second.candidates, 0,
            "telemetry must not manufacture new findings"
        );
        assert_eq!(second.skipped, first.candidates);
        drop(st);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn lift_math_hand_checkable() {
        // HAND CHECK: x in 5/20 docs, y in 6/20, both in 4
        //   lift = P(x AND y)/(P(x)P(y)) = (4/20)/((5/20)(6/20)) = 4*20/(5*6)
        //        = 80/30 = 2.6667
        let correlated = lift(4, 5, 6, 20);
        assert!((correlated - 80.0 / 30.0).abs() < 1e-12, "{correlated}");
        // Independent control: 10/20 and 10/20, both in 5 == the expected 5
        //   lift = 5*20/(10*10) = 1.0 EXACTLY
        let independent = lift(5, 10, 10, 20);
        assert!((independent - 1.0).abs() < 1e-12, "{independent}");
        assert!(correlated > MIN_LIFT && independent < MIN_LIFT);
        // degenerate guards
        assert_eq!(lift(0, 0, 5, 20), 0.0);
        assert_eq!(lift(3, 4, 5, 0), 0.0);
    }

    #[test]
    fn problems_load_shape_gated() {
        let dir = scratch("load");
        let mut st = Store::open(&dir, 1).expect("open");
        // well-formed problem
        st.put_node(&problem_node(
            1,
            "project/augmem-db/unsolved/demo/planted-correlation",
        ))
        .unwrap();
        // ns has /unsolved/ but NO markers -> not a problem
        st.put_node(&node(
            2,
            "musing",
            "just thinking out loud",
            "project/augmem-db/unsolved/demo/musing",
        ))
        .unwrap();
        // markers but ns lacks /unsolved/ -> not a problem
        st.put_node(&node(
            3,
            "not filed",
            "PROBLEM\nx\n\nACCEPTANCE\ny",
            "project/augmem-db/design/some-spec",
        ))
        .unwrap();
        st.commit().unwrap();

        let mut problems = Vec::new();
        let mut premises = Vec::new();
        st.for_each_node(&mut |n| {
            if is_problem(&n) {
                problems.push(n.id);
            } else if is_premise(&n) {
                premises.push(n.id);
            }
            true
        })
        .unwrap();
        assert_eq!(problems, vec![1], "only the well-formed problem loads");
        // Node 2 lives in an /unsolved/ namespace: is_premise REFUSES to mine
        // problem-space material as evidence, so only node 3 (markers but no
        // /unsolved/ ns) is a plain premise.
        assert_eq!(
            premises,
            vec![3],
            "near-misses: only the non-unsolved one is a premise"
        );

        // ACCEPTANCE section extraction stops at CONSTRAINTS
        let p = problem_node(9, "project/augmem-db/unsolved/demo/x");
        let acc = section(&p.content, "ACCEPTANCE").unwrap();
        assert!(acc.contains("dwm") && acc.contains("hamming"));
        assert!(!acc.contains("Lab-only"), "must stop at CONSTRAINTS");
        assert!(section(&p.content, "WHY IT MATTERS")
            .unwrap()
            .contains("consolidation"));
    }

    #[test]
    fn planted_pair_found_with_provenance() {
        let dir = scratch("planted");
        let mut st = Store::open(&dir, 1).expect("open");
        st.put_node(&problem_node(
            1,
            "project/augmem-db/unsolved/demo/planted-correlation",
        ))
        .unwrap();
        for n in seed_planted(20) {
            st.put_node(&n).unwrap();
        }
        st.commit().unwrap();

        let r = pass(&mut st, NOW).unwrap();
        assert_eq!(r.problems, 1);
        assert_eq!(r.premises, 26);
        assert!(
            r.findings >= 1,
            "the planted correlation must clear MIN_LIFT"
        );
        // 6 docs (pair 10,11 + 4 corroborators) share the vocabulary: 15 pairs
        // clear MIN_LIFT, findings are capped at TOP_K (3) candidates, ranked
        // lift-desc then id-asc — the planted pair (10,11) is FIRST.
        assert_eq!(r.candidates, TOP_K as u64, "candidates capped at TOP_K");
        assert!(r.findings >= TOP_K as u64);

        // the finding is the planted pair
        let d = &r.detail[0];
        assert_eq!((d.a_id, d.b_id), (10, 11), "planted pair is the finding");
        assert!(d.terms.contains(&"dwm".to_string()) && d.terms.contains(&"hamming".to_string()));
        // hand-check the reported lift: pair (10,11) shares {dwm, hamming,
        // drift, telemetry, under}; the STRONGEST corpus signal is the rare
        // exclusive pair (telemetry,under): df=2 each, n_xy=2, N=26 premises
        //   lift = 2*26/(2*2) = 13.0  (beats dwm/hamming at 6*26/36 = 4.33 —
        // rare exclusive co-occurrence is the anomaly, as designed)
        assert!((d.lift - 13.0).abs() < 1e-9, "lift {:#?}", d.lift);

        // the candidate node: Derived, provenance, evidence body, importance
        let cand = st
            .get_node(d.candidate_id)
            .unwrap()
            .expect("candidate persisted");
        assert_eq!(cand.class, Class::Derived);
        assert_eq!(cand.derived_from, vec![10, 11]);
        assert_eq!(
            cand.namespace,
            "project/augmem-db/unsolved/demo/planted-correlation/candidate-1"
        );
        assert_eq!(cand.actor, ACTOR);
        assert!(cand.content.contains("dwm telemetry under load"));
        assert!(cand.content.contains("hamming drift window"));
        assert!(cand.content.contains(HASH_LINE));
        assert!(cand.importance > 0.0 && cand.importance <= 1.0);
        assert_eq!(
            cand.mem_type,
            MemType::Semantic,
            "protected from age demotion"
        );
    }

    #[test]
    fn idempotent_second_run_writes_nothing() {
        let dir = scratch("idem");
        let mut st = Store::open(&dir, 1).expect("open");
        st.put_node(&problem_node(
            1,
            "project/augmem-db/unsolved/demo/planted-correlation",
        ))
        .unwrap();
        for n in seed_planted(20) {
            st.put_node(&n).unwrap();
        }
        st.commit().unwrap();

        let r1 = pass(&mut st, NOW).unwrap();
        assert_eq!(r1.candidates, TOP_K as u64);
        let count_after_first = {
            let mut c = 0;
            st.for_each_node(&mut |_| {
                c += 1;
                true
            })
            .unwrap();
            c
        };

        let r2 = pass(&mut st, NOW + 999_999).unwrap();
        assert_eq!(r2.candidates, 0, "second run writes nothing new");
        assert_eq!(
            r2.skipped, TOP_K as u64,
            "the same findings are recognized as deposited"
        );
        assert_eq!(
            r2.findings, r1.findings,
            "the finding is still FOUND, just not rewritten"
        );
        let count_after_second = {
            let mut c = 0;
            st.for_each_node(&mut |_| {
                c += 1;
                true
            })
            .unwrap();
            c
        };
        assert_eq!(count_after_first, count_after_second);
    }

    #[test]
    fn empty_store_is_quiet() {
        let dir = scratch("empty");
        let mut st = Store::open(&dir, 1).expect("open");
        let r = pass(&mut st, NOW).unwrap();
        assert_eq!(r.problems, 0);
        assert_eq!(r.premises, 0);
        assert_eq!(r.candidates, 0);
        assert_eq!(r.skipped, 0);
        assert_eq!(r.findings, 0);
    }

    #[test]
    fn shared_ubiquitous_term_alone_does_not_fire() {
        // Two premises sharing only `load` (ubiquitous, in many fillers) and
        // one filler term: no term PAIR reaches MIN_LIFT, so no candidate.
        // This is the precision guard: correlation needs co-occurring rare
        // vocabulary, not one common word.
        let dir = scratch("ubiq");
        let mut st = Store::open(&dir, 1).expect("open");
        st.put_node(&problem_node(1, "project/augmem-db/unsolved/demo/ubiq"))
            .unwrap();
        for n in seed_planted(20) {
            if (10..=15).contains(&n.id) {
                // strip the distinctive vocabulary from the pair AND all four
                // corroborators — no dwm/hamming co-occurrence may remain
                let stripped = node(
                    n.id,
                    &n.title,
                    "routine load balancing note; ordinary machinery.",
                    &n.namespace,
                );
                st.put_node(&stripped).unwrap();
            } else {
                st.put_node(&n).unwrap();
            }
        }
        st.commit().unwrap();
        let r = pass(&mut st, NOW).unwrap();
        assert_eq!(r.findings, 0, "no dwm/hamming vocabulary left to correlate");
        assert_eq!(r.candidates, 0);
    }
}

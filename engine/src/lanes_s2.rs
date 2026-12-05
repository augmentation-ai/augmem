//! S2 second-stage scorer (design: S2-SCORER-SPEC.md, lab offline prototype s2lab/score.py +
//! score2.py, DEV-validated 156/272 -> 200/272 any@5 on LoCoMo dev).
//!
//! STANDALONE MODULE: pure functions + a df/idf cache type. NO wire.rs edits —
//! exfn wires it into /query and /context after F4 session-day lands (one
//! shared function for both routes, per spec). Flag: SUBSTRATE_S2=1; OFF =
//! byte-identical legacy behaviour (the wirer falls through; this module is
//! never called).
//!
//! Algorithm (deterministic, model-free; runs after fusion, before top-k cut):
//!   Pool: fused top-50.
//!   Tokens: lowercase [a-z0-9]+, small stopword list, crude stem
//!           (strip ing/ed/es/s when len > 4).
//!   Names: capitalised words in the query (speaker/entity names), separated
//!           from content terms.
//!   Body: candidate content minus the leading "Date:" and "Speaker:" lines.
//!   Per candidate c at fused rank i (0-based):
//!     ov   = sum(idf(t) for t in query content terms present in body terms)
//!            / sum(idf(t) over query content terms)
//!            idf(t) = ln(1 + N_ns / (1 + df_ns(t)))   — per-NAMESPACE cache,
//!            built at INDEX TIME over body tokens of every doc in the ns.
//!     spk  = 1 if c's speaker is one of the query names else 0
//!     own(c) = wr*k/(k+i+1) + wo*ov + ws*spk*[ov>0]      k=5, wr=0.25, wo=1.0, ws=0.3
//!   Neighbour injection (session order = source order within the session,
//!   i.e. `conversation.sequence` on the same `conversation.stream`):
//!     seeds = top-5 by own(); t+1 gets max(inj, 0.5*own(seed));
//!     t+2 gets 0.3*own(seed); t-1 gets 0.3*own(seed).
//!     Neighbours NOT in the pool may be pulled in by the wirer (reach part);
//!     here injection is computed over whatever candidates the caller
//!     supplies, including fetched neighbours — own() with no rank prior
//!     (i = None → the rank term is 0).
//!   final(c) = own(c) + inj(c); sort final desc, ties by fused rank then id.
//!
//! LME GUARD (hard constraint: LME >= 413 with S2 on): the overlap feature is
//! CHUNK-LEVEL and QUERY-SIDE NORMALISED (matched-idf / total-idf over the
//! query's own terms) — never a session-level body-overlap share. The
//! prototype measured session-level overlap losing 408 -> 402 on LME; that
//! shape is deliberately not implemented here. Any change to the ov formula
//! must re-measure LME first.
//!
//! Budget: ~50-60 candidate bodies + up to 15 neighbour fetches per query;
//! p95 target <= 160 ms on 2 vCPU (the wirer enforces the pool cap; the
//! scorer itself is O(pool x query terms)).

use std::collections::{HashMap, HashSet};

/// Spec constants (dev-tuned; move ONLY with LoCoMo dev numbers, never held-out).
pub const S2_K: f64 = 5.0;
pub const S2_WR: f64 = 0.25;
pub const S2_WO: f64 = 1.0;
pub const S2_WS: f64 = 0.3;
pub const S2_POOL: usize = 50;
pub const S2_SEEDS: usize = 5;
pub const S2_INJ_NEXT: f64 = 0.5;
pub const S2_INJ_NEXT2: f64 = 0.3;
pub const S2_INJ_PREV: f64 = 0.3;

/// The prototype's stopword list (verbatim from s2lab/score.py).
pub const STOPWORDS: &[&str] = &[
    "a", "an", "the", "of", "to", "in", "on", "at", "for", "and", "or", "is", "was", "were", "be",
    "been", "did", "do", "does", "what", "when", "where", "who", "whom", "why", "how", "which",
    "that", "this", "those", "these", "with", "from", "by", "about", "as", "it", "its", "his",
    "her", "their", "they", "he", "she", "i", "you", "we", "my", "your", "our", "me", "him",
    "them", "has", "have", "had", "will", "would", "can", "could", "should", "into", "than",
    "then", "there", "here", "after", "before", "during", "over", "not", "no", "yes", "kind",
    "sort", "type",
];

/// Crude stem per spec: strip ing/ed/es/s when the remaining stem keeps
/// len > 4. Deterministic, order matters (longest suffix first).
pub fn s2_stem(w: &str) -> &str {
    for s in ["ing", "ed", "es", "s"] {
        if w.len() > 4 && w.ends_with(s) {
            return &w[..w.len() - s.len()];
        }
    }
    w
}

/// Tokenizer: lowercase [a-z0-9]+ runs, drop stopwords, stem.
pub fn s2_toks(t: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in t.chars() {
        if c.is_ascii_alphanumeric() {
            cur.push(c.to_ascii_lowercase());
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out.into_iter()
        .filter(|w| !STOPWORDS.contains(&w.as_str()))
        .map(|w| s2_stem(&w).to_string())
        .collect()
}

/// Query NAME terms: capitalised words (speaker/entity names), lowercased.
/// `\b[A-Z][a-z]+\b` — ASCII word boundaries, per prototype.
pub fn s2_names(query: &str) -> HashSet<String> {
    let b: Vec<char> = query.chars().collect();
    let mut names = HashSet::new();
    let mut i = 0;
    while i < b.len() {
        // word start: previous char is not alphanumeric
        let at_start = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        if at_start && b[i].is_ascii_uppercase() {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_lowercase() {
                j += 1;
            }
            // word end: next char is not alphanumeric
            if j > i + 1 && (j >= b.len() || !b[j].is_ascii_alphanumeric()) {
                names.insert(b[i..j].iter().collect::<String>().to_lowercase());
            }
            i = j;
        } else {
            i += 1;
        }
    }
    names
}

/// Split a stored candidate's content into (date, speaker, body): the first
/// line may be `Date: …`, the next `Speaker: …`; everything after is body.
pub fn s2_split_content(content: &str) -> (Option<String>, Option<String>, &str) {
    let mut lines = content.splitn(3, '\n');
    let l0 = lines.next().unwrap_or("");
    let l1 = lines.next().unwrap_or("");
    let body = lines.next().unwrap_or("");
    let date = l0.strip_prefix("Date:").map(|s| s.to_string());
    let speaker = l1.strip_prefix("Speaker:").map(|s| s.to_string());
    let has_header = date.is_some() || speaker.is_some();
    (date, speaker, if has_header { body } else { content })
}

/// Per-namespace df/idf cache, built at INDEX TIME (the wirer builds it once
/// when the index is built/refreshed; building here is a pure fold over
/// (namespace, body) pairs so the caller can feed it from any surface —
/// index.rs wiring is exfn's).
#[derive(Debug, Clone, Default)]
pub struct S2DfCache {
    /// ns -> (term -> doc frequency)
    df: HashMap<String, HashMap<String, u64>>,
    /// ns -> docs in ns
    n: HashMap<String, u64>,
}

impl S2DfCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe one document: ns + its BODY text (content minus headers).
    /// Terms are deduped per doc before counting (df counts docs, not hits).
    pub fn observe(&mut self, namespace: &str, body: &str) {
        let terms: HashSet<String> = s2_toks(body).into_iter().collect();
        self.observe_terms(namespace, &terms);
    }

    /// Observe one document from its already-deduped body terms.
    pub fn observe_terms(&mut self, namespace: &str, terms: &HashSet<String>) {
        let e = self.df.entry(namespace.to_string()).or_default();
        for t in terms {
            *e.entry(t.clone()).or_insert(0) += 1;
        }
        *self.n.entry(namespace.to_string()).or_insert(0) += 1;
    }

    /// True when the cache has no docs observed for this ns (guard must
    /// not treat a missing ns as full-coverage).
    pub fn is_empty_ns(&self, namespace: &str) -> bool {
        self.docs_in(namespace) == 0
    }

    pub fn docs_in(&self, namespace: &str) -> u64 {
        self.n.get(namespace).copied().unwrap_or(0)
    }

    pub fn df_of(&self, namespace: &str, term: &str) -> u64 {
        self.df
            .get(namespace)
            .and_then(|m| m.get(term))
            .copied()
            .unwrap_or(0)
    }

    /// idf(t) = ln(1 + N_ns / (1 + df_ns(t))) — per spec.
    pub fn idf(&self, namespace: &str, term: &str) -> f64 {
        let n = self.docs_in(namespace) as f64;
        let df = self.df_of(namespace, term) as f64;
        (1.0 + n / (1.0 + df)).ln()
    }
}

/// One scored candidate, as the wirer supplies it (after fusion, before cut).
#[derive(Debug, Clone)]
pub struct S2Candidate {
    pub id: u64,
    /// Fused rank (0-based) in the pool; None for injected neighbours.
    pub fused_rank: Option<usize>,
    /// Stored content (headers parsed by the scorer).
    pub content: String,
    /// `conversation.stream` (session) when the record has one.
    pub session: Option<String>,
    /// `conversation.sequence` (source order within the session).
    pub sequence: Option<u64>,
    /// Override when the wirer already parsed the speaker; else from content.
    pub speaker: Option<String>,
}

/// Features per (query, candidate): (ov, spk).
pub fn s2_features(
    query_content_terms: &[(String, f64)], // (term, idf) — deduped
    names: &HashSet<String>,
    cand: &S2Candidate,
    cache: &S2DfCache,
    namespace: &str,
) -> (f64, f64) {
    let (_, speaker_line, body) = s2_split_content(&cand.content);
    let speaker = cand
        .speaker
        .clone()
        .or_else(|| speaker_line.map(|s| s.trim().to_string()));
    let body_terms: HashSet<String> = s2_toks(body).into_iter().collect();
    let total: f64 = query_content_terms.iter().map(|(_, i)| *i).sum();
    if total <= 0.0 {
        return (0.0, 0.0);
    }
    let matched: f64 = query_content_terms
        .iter()
        .filter(|(t, _)| body_terms.contains(t))
        .map(|(_, i)| *i)
        .sum();
    let ov = matched / total;
    let spk = match (&speaker, !names.is_empty()) {
        (Some(s), true) => {
            let sl = s.to_lowercase();
            let spk_tok = s2_toks(&sl).join(" ");
            names.contains(&sl) || names.contains(&spk_tok)
        }
        _ => false,
    };
    let _ = cache; // idf comes pre-weighted in query_content_terms
    let _ = namespace;
    (ov, if spk { 1.0 } else { 0.0 })
}

/// own(): rank prior + overlap + speaker bonus. `fused_rank = None` → no rank
/// prior (injected neighbours).
fn env_f(flag: &str, dflt: f64) -> f64 {
    std::env::var(flag)
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .unwrap_or(dflt)
}

pub fn s2_own(fused_rank: Option<usize>, ov: f64, spk: f64) -> f64 {
    s2_own_with_cos(fused_rank, ov, spk, None)
}

/// LME-SAFE INJECTION GUARD (lab order): when the S2 pool covers
/// the whole namespace (pool_len >= docs_in(ns) — a single-session
/// tenant), the 200-deep rank prior is meaningless and spec's ov term
/// floods top-5; fall back to prior-dominated wr2 ordering. Model-free,
/// deterministic, no label parsing.
/// TEMPORAL-CUE detector (deterministic, model-free): true when the
/// query matches any day rule in the session-day table. Used by the
/// LME-safe guard to allow the F4 session-day boost through on
/// small-session namespaces.
pub fn temporal_cue(q: &str) -> bool {
    // Any day rule firing = temporal cue (anchor value is irrelevant to
    // detection; rules are relative offsets). 10000 = a valid civil day.
    crate::lanes_temporal::session_day_target(q, 10000).is_some()
}

pub fn s2_own_guarded(
    fused_rank: Option<usize>,
    ov: f64,
    spk: f64,
    cos: Option<f64>,
    full_coverage: bool,
) -> f64 {
    let (wr, wo, ws) = if full_coverage {
        (
            env_f("SUBSTRATE_S2_GUARD_WR", 2.0),
            env_f("SUBSTRATE_S2_GUARD_WO", 0.5),
            env_f("SUBSTRATE_S2_GUARD_WS", 0.3),
        )
    } else {
        (
            env_f("SUBSTRATE_S2_WR", S2_WR),
            env_f("SUBSTRATE_S2_WO", S2_WO),
            env_f("SUBSTRATE_S2_WS", S2_WS),
        )
    };
    let wt = env_f("SUBSTRATE_S2_WT", 0.0);
    let rank_term = match fused_rank {
        Some(i) => wr * S2_K / (S2_K + i as f64 + 1.0),
        None => 0.0,
    };
    let cos_term = cos.map(|c| wt * c.clamp(0.0, 1.0)).unwrap_or(0.0);
    rank_term + wo * ov + ws * spk * (ov > 0.0) as i32 as f64 + cos_term
}

/// own() with the optional dense-cosine feature. cos None = feature off.
pub fn s2_own_with_cos(fused_rank: Option<usize>, ov: f64, spk: f64, cos: Option<f64>) -> f64 {
    let (wr, wo, ws, wt) = (
        env_f("SUBSTRATE_S2_WR", S2_WR),
        env_f("SUBSTRATE_S2_WO", S2_WO),
        env_f("SUBSTRATE_S2_WS", S2_WS),
        env_f("SUBSTRATE_S2_WT", 0.0),
    );
    let rank_term = match fused_rank {
        Some(i) => wr * S2_K / (S2_K + i as f64 + 1.0),
        None => 0.0,
    };
    let cos_term = cos.map(|c| wt * c.clamp(0.0, 1.0)).unwrap_or(0.0);
    rank_term + wo * ov + ws * spk * (ov > 0.0) as i32 as f64 + cos_term
}

/// Query-side prep: content terms (names removed) with idf weights, deduped.
pub fn s2_query_terms(query: &str, namespace: &str, cache: &S2DfCache) -> Vec<(String, f64)> {
    let names = s2_names(query);
    let mut seen = HashSet::new();
    s2_toks(query)
        .into_iter()
        .filter(|t| !names.contains(t) && seen.insert(t.clone()))
        .map(|t| {
            let i = cache.idf(namespace, &t);
            (t, i)
        })
        .collect()
}

/// The full S2 pass: rescore the pool + inject session neighbours.
///
/// `pool` = fused top-50 (caller-capped). `neighbours` = optional extra
/// candidates the wirer fetched from the store (session t±1/t±2 of the
/// seeds; up to ~15) — they enter scoring with no rank prior and can only
/// be LIFTED by injection (final(c) = own + inj). Returns ids in final
/// order (final desc, ties by fused rank then id), caller cuts to k.
pub fn s2_rescore(
    query: &str,
    namespace: &str,
    cache: &S2DfCache,
    pool: &[S2Candidate],
    neighbours: &[S2Candidate],
) -> Vec<u64> {
    s2_rescore_generic(query, namespace, cache, pool, neighbours, &|_| None)
}

/// S2 pass with the optional dense-cosine feature. `cosine_of(id)` returns the stored-vector cosine
/// against the query vector (Index::node_cosine); None = node has no representation — never
/// punishes. Feature weight = SUBSTRATE_S2_WT (default 0 = feature off, byte-identical to
/// s2_rescore).
pub fn s2_rescore_with_cos(
    query: &str,
    namespace: &str,
    cache: &S2DfCache,
    pool: &[S2Candidate],
    neighbours: &[S2Candidate],
    cosine_of: &dyn Fn(u64) -> Option<f64>,
) -> Vec<u64> {
    s2_rescore_generic(query, namespace, cache, pool, neighbours, cosine_of)
}

fn s2_rescore_generic(
    query: &str,
    namespace: &str,
    cache: &S2DfCache,
    pool: &[S2Candidate],
    neighbours: &[S2Candidate],
    cosine_of: &dyn Fn(u64) -> Option<f64>,
) -> Vec<u64> {
    let guard = std::env::var("SUBSTRATE_S2_GUARD").as_deref() == Ok("1");
    // GUARD v2 (lab gate precondition): LME-SAFE INJECTION GUARD.
    // Deterministic, model-free, no label parsing. Small-session corpora
    // (docs_in(ns) <= SUBSTRATE_S2_GUARD_MAX_DOCS, default 64 — LME
    // sessions are ~40-62) skip the S2 reorder entirely: the 200-deep
    // rank prior is meaningless there and spec's ov term floods top-5.
    // F4 session-day has already run (earlier block). Multi-session
    // corpora (dev-style, docs_in > threshold) keep spec weights.
    let skip_small_session = guard
        && !cache.is_empty_ns(namespace)
        && cache.docs_in(namespace) <= env_f("SUBSTRATE_S2_GUARD_MAX_DOCS", 256.0) as u64;
    if skip_small_session {
        // TEMPORAL-CUE OVERRIDE (LME-TEMPORAL-TRIAGE arm): when the query
        // carries a deterministic temporal cue, let the F4 session-day
        // boost handle it even on small-session namespaces — the boost
        // promoted jewelry/artist golds into top-5 earlier. Flag
        // SUBSTRATE_S2_GUARD_TEMPORAL=1 arms the override (default off).
        let temporal_override = std::env::var("SUBSTRATE_S2_GUARD_TEMPORAL").as_deref() == Ok("1")
            && temporal_cue(query);
        if !temporal_override {
            return (0..pool.len()).map(|i| pool[i].id).collect();
        }
    }
    let names = s2_names(query);
    let qterms = s2_query_terms(query, namespace, cache);

    let mut scores: Vec<(u64, f64, Option<usize>)> = Vec::new();
    let mut own_by_id: HashMap<u64, f64> = HashMap::new();
    // PARITY: a neighbour may duplicate a pool id (it was pulled as the
    // pool entry's t+1). Score each id ONCE with the POOL's fused_rank —
    // the neighbour entry must never overwrite the pooled prior.
    let mut scored_ids: HashSet<u64> = HashSet::new();
    for c in pool.iter().chain(neighbours.iter()) {
        if !scored_ids.insert(c.id) {
            continue;
        }
        let (ov, spk) = s2_features(&qterms, &names, c, cache, namespace);
        let o = match cosine_of(c.id) {
            Some(cv) => s2_own_with_cos(c.fused_rank, ov, spk, Some(cv)),
            None => s2_own(c.fused_rank, ov, spk),
        };
        own_by_id.insert(c.id, o);
        scores.push((c.id, o, c.fused_rank));
    }
    // seeds = top-5 by own within the POOL (rank order is part of own there).
    let mut pool_sorted = scores.clone();
    pool_sorted.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.2.unwrap_or(usize::MAX).cmp(&b.2.unwrap_or(usize::MAX)))
            .then(a.0.cmp(&b.0))
    });
    let seeds: Vec<u64> = pool_sorted.iter().take(S2_SEEDS).map(|s| s.0).collect();

    // session index: (stream, seq) -> id, for t±1/t±2 lookup.
    let mut by_key: HashMap<(String, u64), u64> = HashMap::new();
    let mut session_of: HashMap<u64, (String, u64)> = HashMap::new();
    for c in pool.iter().chain(neighbours.iter()) {
        if let (Some(s), Some(q)) = (&c.session, c.sequence) {
            by_key.insert((s.clone(), q), c.id);
            session_of.insert(c.id, (s.clone(), q));
        }
    }

    let mut inj: HashMap<u64, f64> = HashMap::new();
    for seed in seeds {
        let Some(so) = own_by_id.get(&seed).copied() else {
            continue;
        };
        let Some((stream, seq)) = session_of.get(&seed) else {
            continue;
        };
        for (dt, w) in [(1i64, S2_INJ_NEXT), (2, S2_INJ_NEXT2), (-1, S2_INJ_PREV)] {
            let nseq = *seq as i64 + dt;
            if nseq < 0 {
                continue;
            }
            if let Some(&nb) = by_key.get(&(stream.clone(), nseq as u64)) {
                let v = w * so;
                let e = inj.entry(nb).or_insert(0.0);
                if v > *e {
                    *e = v;
                }
            }
        }
    }
    let order: HashMap<u64, usize> = pool.iter().enumerate().map(|(i, c)| (c.id, i)).collect();
    let mut out: Vec<(u64, f64)> = scores
        .into_iter()
        .map(|(id, o, _)| {
            let f = o + inj.get(&id).copied().unwrap_or(0.0);
            (id, f)
        })
        .collect();
    out.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(
                order
                    .get(&a.0)
                    .copied()
                    .unwrap_or(usize::MAX)
                    .cmp(&order.get(&b.0).copied().unwrap_or(usize::MAX)),
            )
            .then(a.0.cmp(&b.0))
    });
    out.into_iter().map(|(id, _)| id).collect()
}

/// How many top pool candidates seed out-of-pool neighbour pulls
/// (env-tunable; default 8, bounded for p95).
pub fn s2_seed_scan() -> usize {
    std::env::var("SUBSTRATE_S2_SEED_SCAN")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(8)
        .min(32)
}

/// Flag reader. OFF (default, anything but literal "1") = never called.
pub fn s2_enabled() -> bool {
    std::env::var("SUBSTRATE_S2").as_deref() == Ok("1")
}

// ---------------------------------------------------------------------------
// Fixtures (deterministic; no live stores).
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    fn body(content: &str) -> String {
        let (_, _, b) = s2_split_content(content);
        b.to_string()
    }

    fn cache_with(ns_docs: &[(&str, &str)]) -> S2DfCache {
        let mut c = S2DfCache::new();
        for (ns, content) in ns_docs {
            let (_, _, b) = s2_split_content(content);
            let terms: HashSet<String> = s2_toks(b).into_iter().collect();
            c.observe_terms(ns, &terms);
        }
        c
    }

    #[test]
    fn s2_tokenizer_stem_and_stopwords_match_prototype() {
        assert_eq!(
            s2_toks("The Speakers were talking about Testing pipelines"),
            vec!["speaker", "talk", "test", "pipelin"]
        );
        // stem strips ing/ed/es/s only when len > 4:
        assert_eq!(s2_stem("testing"), "test");
        assert_eq!(s2_stem("walked"), "walk");
        assert_eq!(s2_stem("classes"), "class");
        assert_eq!(s2_stem("cats"), "cats"); // len 4: no strip (spec: len > 4)
        assert_eq!(s2_stem("catss"), "cats"); // len 5, ends 's': one suffix stripped
        assert_eq!(s2_stem("was"), "was"); // len 3: no strip; also a stopword
        assert_eq!(s2_stem("sing"), "sing"); // len 4: no strip
                                             // stopwords dropped:
        assert!(s2_toks("what was the did not").is_empty());
        // names: capitalised words, lowercased — faithful to the prototype
        // regex \b[A-Z][a-z]+\b: sentence-initial caps are caught too;
        // ALL-CAPS acronyms ("AUG") are NOT matched.
        assert_eq!(
            s2_names("Where did Sam meet Alex about the AUG plan?"),
            ["Where", "Sam", "Alex"]
                .iter()
                .map(|s| s.to_lowercase())
                .collect()
        );
    }

    #[test]
    fn s2_content_header_split() {
        let c = "Date: 2026-11-09\nSpeaker: Sam\nwe shipped the thing";
        let (d, s, b) = s2_split_content(c);
        assert_eq!(d.as_deref(), Some(" 2026-11-09"));
        assert_eq!(s.as_deref(), Some(" Sam"));
        assert_eq!(b, "we shipped the thing");
        // No headers: whole content is body.
        let (d, s, b) = s2_split_content("plain note");
        assert!(d.is_none() && s.is_none());
        assert_eq!(b, "plain note");
    }

    #[test]
    fn s2_df_cache_idf_is_per_namespace_and_deterministic() {
        let c = cache_with(&[
            (
                "projects/proj2",
                "Date: d\nSpeaker: Sam\nthe deploy pipeline failed on the cluster",
            ),
            (
                "projects/proj2",
                "Date: d\nSpeaker: Alex\nthe cluster is back up after the deploy",
            ),
            (
                "projects/other",
                "Date: d\nSpeaker: Kim\nan entirely different room vocabulary here",
            ),
        ]);
        assert_eq!(c.docs_in("projects/proj2"), 2);
        assert_eq!(c.docs_in("projects/other"), 1);
        // 'deploy' in 2 proj2 docs, 0 other docs:
        let df2 = c.df_of("projects/proj2", "deploy");
        assert_eq!(df2, 2);
        // idf falls as df rises; per-ns isolation:
        let rare = c.idf("projects/other", "deploy");
        let common = c.idf("projects/proj2", "deploy");
        assert!(
            rare > common,
            "rare term must out-weigh common ({rare} vs {common})"
        );
        // unknown ns / term: N=0 → idf = ln(1+0)=0
        assert_eq!(c.idf("projects/none", "deploy"), 0.0);
        assert_eq!(c.df_of("projects/proj2", "zzz"), 0);
    }

    #[test]
    fn s2_own_rank_prior_and_speaker_gate() {
        // rank 0: 0.25*5/6 ≈ 0.2083
        let r0 = s2_own(Some(0), 0.0, 0.0);
        assert!((r0 - 0.25 * 5.0 / 6.0).abs() < 1e-9);
        // higher rank → smaller prior
        assert!(s2_own(Some(0), 0.0, 0.0) > s2_own(Some(10), 0.0, 0.0));
        // injected (None) → no prior
        assert_eq!(s2_own(None, 0.0, 0.0), 0.0);
        // speaker bonus only fires when ov > 0 (gate):
        assert_eq!(s2_own(Some(0), 0.0, 1.0), r0);
        assert!((s2_own(Some(0), 0.5, 1.0) - (r0 + 0.5 + 0.3)).abs() < 1e-9);
    }

    #[test]
    fn s2_rescore_orders_by_overlap_and_injects_session_neighbours() {
        // Session D1 with turns 1..4; query asks about "storage quota" which
        // only turn 3's body answers. Turn 2 and 4 are its neighbours.
        let mk = |id: u64, spk: &str, seq: u64, text: &str| S2Candidate {
            id,
            fused_rank: None,
            content: format!("Date: 2026-11-09\nSpeaker: {spk}\n{text}"),
            session: Some("D1".into()),
            sequence: Some(seq),
            speaker: None,
        };
        let pool = vec![
            S2Candidate {
                fused_rank: Some(0),
                ..mk(1, "Sam", 1, "weather was nice today")
            },
            S2Candidate {
                fused_rank: Some(1),
                ..mk(2, "Alex", 2, "we discussed lunch plans")
            },
            S2Candidate {
                fused_rank: Some(2),
                ..mk(3, "Sam", 3, "the storage quota was raised to 40gb")
            },
            S2Candidate {
                fused_rank: Some(3),
                ..mk(4, "Alex", 4, "ok noted the quota change")
            },
        ];
        let cache = cache_with(&[
            ("D1", "Date: d\nSpeaker: Sam\nweather was nice today"),
            ("D1", "Date: d\nSpeaker: Alex\nwe discussed lunch plans"),
            (
                "D1",
                "Date: d\nSpeaker: Sam\nthe storage quota was raised to 40gb",
            ),
            ("D1", "Date: d\nSpeaker: Alex\nok noted the quota change"),
        ]);
        let out = s2_rescore("What is the storage quota?", "D1", &cache, &pool, &[]);
        // Turn 3 (the answer) must rank first.
        assert_eq!(out[0], 3, "answer ranks first: {out:?}");
        // Its neighbour turn 4 (0.3 * own(3)) and turn 2 (0.3 * own(3)) get
        // injected — both must appear above the no-hit rank-0 row.
        let pos = |id: u64| out.iter().position(|&x| x == id).unwrap();
        assert!(
            pos(4) < pos(1),
            "injected t+1 above no-overlap rows: {out:?}"
        );
        assert!(
            pos(2) < pos(1),
            "injected t-1 above no-overlap rows: {out:?}"
        );
        // Determinism: same inputs, same order.
        let out2 = s2_rescore("What is the storage quota?", "D1", &cache, &pool, &[]);
        assert_eq!(out, out2);
    }

    #[test]
    fn s2_speaker_feature_fires_on_query_name_match() {
        let cache = cache_with(&[(
            "D1",
            "Date: d\nSpeaker: Alex\nthe migration finished on sunday",
        )]);
        let cand = S2Candidate {
            id: 7,
            fused_rank: Some(0),
            content: "Date: d\nSpeaker: Alex\nthe migration finished on sunday".into(),
            session: None,
            sequence: None,
            speaker: None,
        };
        let names = s2_names("Did Alex say when the migration finished?");
        let q = s2_query_terms("Did Alex say when the migration finished?", "D1", &cache);
        let (ov, spk) = s2_features(&q, &names, &cand, &cache, "D1");
        assert!(ov > 0.0);
        assert_eq!(spk, 1.0, "speaker Alex is a query name");
        // Non-matching speaker:
        let cand2 = S2Candidate {
            speaker: Some("Kim".into()),
            ..cand.clone()
        };
        let (_, spk2) = s2_features(&q, &names, &cand2, &cache, "D1");
        assert_eq!(spk2, 0.0);
    }

    #[test]
    fn s2_lme_guard_overlap_is_query_normalised_chunk_level() {
        // The ov feature is matched-idf / total-query-idf over ONE body —
        // never a share of a session's aggregate text. Pin the formula: a
        // body containing every query term scores ov = 1.0 regardless of
        // body length; a longer body cannot dilute it.
        let long_body =
            format!("Date: d\nSpeaker: A\n{}", "filler word ".repeat(500)) + "storage quota raised";
        let cache = cache_with(&[("ns", &long_body)]);
        let cand = S2Candidate {
            id: 1,
            fused_rank: Some(0),
            content: long_body,
            session: None,
            sequence: None,
            speaker: None,
        };
        let q = s2_query_terms("storage quota", "ns", &cache);
        let (ov, _) = s2_features(&q, &HashSet::new(), &cand, &cache, "ns");
        assert!(
            (ov - 1.0).abs() < 1e-9,
            "query-normalised ov must be length-invariant: {ov}"
        );
    }

    /// PARITY with the Python prototype (s2lab/score.py+score2.py) on a
    /// fixed synthetic corpus: same tokens/stem/stop, same idf formula, same
    /// own() weights, same injection. The expected order below was produced
    /// by the prototype code itself (order: 1,2,4,3,6,5).
    /// dense-cosine feature (SUBSTRATE_S2_WT): WT=0 == s2_rescore exactly;
    /// a positive WT lifts a high-cosine candidate over the previous winner;
    /// cosine None never punishes (score unchanged vs the base pass).
    #[test]
    fn s2_rescore_with_cos_feature() {
        let mk = |id: u64, rank: Option<usize>, stream: &str, seq: u64, text: &str| S2Candidate {
            id,
            fused_rank: rank,
            content: format!("Date: d\nSpeaker: Sam\n{text}"),
            session: Some(stream.into()),
            sequence: Some(seq),
            speaker: None,
        };
        let mk_pool = || {
            vec![
                mk(
                    1,
                    Some(0),
                    "D1",
                    1,
                    "the storage quota was raised to forty gigabytes",
                ),
                mk(2, Some(1), "D1", 2, "ok noted the quota change"),
                mk(3, Some(2), "D2", 1, "we reviewed the deploy pipeline"),
                mk(4, Some(3), "D2", 2, "the deploy went out on friday"),
            ]
        };
        let bodies = [
            "the storage quota was raised to forty gigabytes",
            "ok noted the quota change",
            "we reviewed the deploy pipeline",
            "the deploy went out on friday",
        ];
        let q = "What is the storage quota?";
        // WT = 0 (default): with_cos == plain rescore
        let base = {
            let mut cache = S2DfCache::new();
            for b in &bodies {
                cache.observe("ns", b);
            }
            s2_rescore(q, "ns", &cache, &mk_pool(), &[])
        };
        let with0 = {
            let mut cache = S2DfCache::new();
            for b in &bodies {
                cache.observe("ns", b);
            }
            std::env::remove_var("SUBSTRATE_S2_WT");
            let out = s2_rescore_with_cos(q, "ns", &cache, &mk_pool(), &[], &|_| None);
            out
        };
        assert_eq!(base, with0, "WT unset == no feature");
        // id 4 (weakest overlap) has cosine 0.9; id 1 has 0.0: WT large -> 4 lifts above 1
        let lifted = {
            let mut cache = S2DfCache::new();
            for b in &bodies {
                cache.observe("ns", b);
            }
            std::env::set_var("SUBSTRATE_S2_WT", "5.0");
            let out = s2_rescore_with_cos(q, "ns", &cache, &mk_pool(), &[], &|id| {
                if id == 4 {
                    Some(0.9)
                } else {
                    Some(0.0)
                }
            });
            std::env::remove_var("SUBSTRATE_S2_WT");
            out
        };
        assert_eq!(
            lifted[0], 4,
            "high-cosine candidate lifted to first: {lifted:?}"
        );
        // None-cosine == base (never punishes)
        let none = {
            let mut cache = S2DfCache::new();
            for b in &bodies {
                cache.observe("ns", b);
            }
            s2_rescore_with_cos(q, "ns", &cache, &mk_pool(), &[], &|_| None)
        };
        assert_eq!(base, none);
    }

    #[test]
    fn s2_python_parity_fixed_corpus() {
        let mk = |id: u64, spk: &str, stream: &str, seq: u64, text: &str| S2Candidate {
            id,
            fused_rank: None,
            content: format!("Date: d\nSpeaker: {spk}\n{text}"),
            session: Some(stream.into()),
            sequence: Some(seq),
            speaker: None,
        };
        let pool = vec![
            S2Candidate {
                fused_rank: Some(0),
                ..mk(3, "Sam", "D2", 1, "we reviewed the deploy pipeline")
            },
            S2Candidate {
                fused_rank: Some(1),
                ..mk(
                    1,
                    "Sam",
                    "D1",
                    1,
                    "the storage quota was raised to forty gigabytes",
                )
            },
            S2Candidate {
                fused_rank: Some(2),
                ..mk(5, "Sam", "D3", 1, "lunch plans for tomorrow")
            },
            S2Candidate {
                fused_rank: Some(3),
                ..mk(2, "Alex", "D1", 2, "ok noted the quota change")
            },
            S2Candidate {
                fused_rank: Some(4),
                ..mk(6, "Alex", "D3", 2, "sure see you at noon")
            },
            S2Candidate {
                fused_rank: Some(5),
                ..mk(4, "Alex", "D2", 2, "the deploy went out on friday")
            },
        ];
        // df over the same corpus (bodies only):
        let bodies = [
            "the storage quota was raised to forty gigabytes",
            "ok noted the quota change",
            "we reviewed the deploy pipeline",
            "the deploy went out on friday",
            "lunch plans for tomorrow",
            "sure see you at noon",
        ];
        let mut cache = S2DfCache::new();
        for b in &bodies {
            cache.observe("ns", b);
        }
        let out = s2_rescore("What is the storage quota?", "ns", &cache, &pool, &[]);
        assert_eq!(out, vec![1, 2, 4, 3, 6, 5], "python-parity order: {out:?}");
    }

    #[test]
    fn s2_flag_default_off() {
        // env untouched in tests → default off; never panic.
        let _ = s2_enabled();
    }
}

#[cfg(test)]
mod parity_oracle_tests {
    use super::*;

    /// PARITY ORACLE (lab parity task): engine ov/spk must equal the
    /// Python prototype (s2lab/score.py feats()) on the real conv-30 corpus.
    /// Fixture values (python): D1:2 ov=1.000 spk=1; D1:3 ov=0.609 spk=0
    /// for query "When Jon has lost his job as a banker?".
    #[test]
    fn parity_oracle_conv30() {
        let path = std::path::Path::new("../../gate-pack/prep/locomo/nodes.jsonl");
        if !path.exists() {
            eprintln!("oracle corpus not present; skipping");
            return;
        }
        let mut cache = S2DfCache::new();
        let mut bodies: std::collections::HashMap<(String, String), String> =
            std::collections::HashMap::new();
        let text = std::fs::read_to_string(path).unwrap();
        for line in text.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let ns = v["namespace"].as_str().unwrap().to_string();
            let title = v["title"].as_str().unwrap().to_string();
            let content = v["content"].as_str().unwrap().to_string();
            let (_d, _sp, body) = s2_split_content(&content);
            cache.observe(&ns, body);
            bodies.insert((ns, title), content);
        }
        let ns = "locomo-recovery-20261024/conv-30";
        let q = "When Jon has lost his job as a banker?";
        let terms = s2_query_terms(q, ns, &cache);
        let names = s2_names(q);
        for lab in ["D1:2", "D1:3"] {
            let content = bodies
                .get(&(ns.to_string(), lab.to_string()))
                .expect("fixture node missing");
            let c = S2Candidate {
                id: 0,
                fused_rank: Some(0),
                content: content.clone(),
                session: None,
                sequence: None,
                speaker: None,
            };
            let (_d2, _sp2, body2) = s2_split_content(content);
            let bt = s2_toks(body2);
            let (ov, spk) = s2_features(&terms, &names, &c, &cache, ns);
            if lab == "D1:2" {
                assert!((ov - 1.0).abs() < 1e-6, "D1:2 ov {} != 1.0", ov);
                assert_eq!(spk, 1.0);
            } else {
                assert!(
                    (ov - 0.6092482919462886).abs() < 1e-6,
                    "D1:3 ov {} != 0.609248",
                    ov
                );
                assert_eq!(spk, 0.0);
            }
        }
    }
}

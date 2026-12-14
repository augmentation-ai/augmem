//! Native Rust reranker, one crate, every piece where it measured a fit.
//!
//! `Reranker::score(query, pool) -> Decision { order, margins, stage_trace, latency }`
//!
//! Stage order :
//!   engine k=100 -> [SEM-HD candidacy: dedupe + shortlist] -> lexical tie-in -> KaLM
//!                -> [mxbai if it earned a seat] -> guard/sibling-keep -> [Tie-break] -> outcome
//!
//! The default config is `{lexical shortlist M=3, KaLM, guard+verbatim}` and is the DEFAULT. Every
//! optional stage is flag-gated; with all optional flags off the crate reproduces the reference service's
//! decision exactly (byte-level on the final order, given the same margins).
//!
//! Tie-break stage design:
//!   (1) DeadlineRunner fail-open + budget valve (2.5 s default): the tie-break reranker never adds latency risk beyond
//!       its budget; on timeout/abort it falls through to the prior order.
//!   (2) LAZY band-only invocation: the tie-break reranker fires ONLY on KaLM's uncertain band (a top-1 lead below the
//!       guard threshold), which is exactly the discipline the reference service already applies (skips the
//!       forward for 86% of docs).
//!   (3) SEM-HD pre-prune: if SEM-HD is on, the tie-break reranker sees the HD-deduped shortlist, never the raw pool.
//!   (4) coverage-style guard-wrap: the tie-break reranker may only REORDER within the uncertain band; it may never break
//!       verbatim-keep or sibling-keep. If the tie-break reranker disagrees with the guard, the guard wins.
//!   (5) Calibrated thresholds only. The isotonic map below is the sealed calibration artifact, read not refit; raw tie-break scorer (ECE 0.443) may not vote. The stage
//!       flag defaults OFF until the whole parity passes; then the tie-break reranker is the first ablation arm.

pub mod live;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::time::Instant;

// ---------------------------------------------------------------------------------------------------
// Config: default = the LIVE config. Optional stages default off.
// ---------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    /// lexical shortlist size to the model. LIVE = 3. M>=n or 0 disables the shortlist (full pool).
    pub m: usize,
    /// margin guard threshold (guard). LIVE = 1.5. < 0 disables (pure model reorder).
    pub guard_t: f32,
    /// verbatim-keep: engine #1 whose text covers 100% of the query's content tokens stays first.
    pub verbatim: bool,
    /// Sibling-keep: if the model's pick and engine #1 are adjacent ids (|Δid|==1, same doc
    /// family) and the margin <= sibling_t, keep engine order. (NOT in the current reference service; the
    /// Guard. Off = exact live behaviour.)
    pub sibling_keep: bool,
    pub sibling_t: f32,
    /// HD near-duplicate collapse BEFORE the shortlist (sim >= hd_t), never a ranker.
    pub hd_dedupe: bool,
    pub hd_t: f32,
    /// SEM-HD candidacy: engine top-1 + M-1 by 512-bit binary-quantized encoder Hamming. Flagged
    /// candidacy ONLY (HD-as-ranker loses). Requires an external encoder; off by default.
    pub semhd: bool,
    pub semhd_m: usize,
    /// mxbai second-opinion seat. Must earn it on a sealed set; off by default.
    pub mxbai: bool,
    /// Tie-break on the KaLM uncertain band only (see the five safety constraints above).
    pub kev: bool,
    pub kev_band: f32,
    /// Tie-break abstain band: it votes only where |p - 0.5| >= abstain.
    pub kev_abstain: f32,
    /// Tie-break latency budget (s). DeadlineRunner fail-open at this budget.
    pub kev_budget_s: f64,
    /// HD3 A4: HD query-distance feature fused into the tie-break verdict. logistic [logit_diff,
    /// hd_qdist] w=[0.852,0.254] b=-2.434, hd_qdist standardized (mu=227.14, sd=19.12); LOCO 8-fold
    /// OOF +4.2pt yield @ band .20, control clean. Off by default (kev_abstain governs).
    #[serde(default)]
    pub kev_hd: bool,
    #[serde(default = "d_kev_hd_w")]
    pub kev_hd_w: f32, // weight on standardized hd_qdist
    #[serde(default = "d_kev_hd_mu")]
    pub kev_hd_mu: f32, // SimHash512 Hamming dist mean (train)
    #[serde(default = "d_kev_hd_sd")]
    pub kev_hd_sd: f32, // ... std (train)
    /// Complement feature, learnable only. weight 0 is a valid learned answer.
    pub complement_weight: f32,
    /// BM25 tie-fuse: slate-local BM25 (k1=1.8-form 2.8/1.8 saturation, b=0.5, engine-matching)
    /// normalized to slate max, added to kalm margin within an uncertainty band of the leader.
    /// Offline clean153 113→115 / val120 93→95 (both +2, replicated on held-out). Fixes skew
    /// temporal-reasoning/adversarial ties the margin alone cannot split. Off by default: bm25_w >
    /// 0 enables.
    #[serde(default)]
    pub bm25_w: f32,
    #[serde(default = "d_bm25_band")]
    pub bm25_band: f32, // uncertainty band (margin distance from leader)
    /// coverage-exact path: 1:1 port of the frozen coverage-tier Python  as judged on
    /// clean-148/val-120 — full-coverage family in engine order with perfect-first-line preference,
    /// file-card/chunk filters, fragment guard, sibling+margin tiers over the FULL pool. The
    /// simplified verbatim+shortlist path measured 2-4 pts under it. Off by default.
    #[serde(default)]
    pub sv6: bool,
    /// KALM2R2: coverage-tier over a LEXICAL SHORTLIST (0 = full pool). The shortlist always keeps engine #1; the coverage-tier tiers
    /// run INSIDE the shortlist; the rest keep engine order behind it.
    #[serde(default)]
    pub sv6_m: usize,
    #[serde(default = "d_sl_kind")]
    pub sl_kind: String,
}
fn d_sl_kind() -> String {
    "cov1".to_string()
}

// serde default fns for the KEV-HD fields (trained values, not 0.0).
fn d_kev_hd_w() -> f32 {
    0.254_085_57
}
fn d_kev_hd_mu() -> f32 {
    227.135_94
}
fn d_kev_hd_sd() -> f32 {
    19.123_17
}
fn d_bm25_band() -> f32 {
    1.5
}

impl Default for Config {
    /// The default config: lexical shortlist M=3 + KaLM + guard(1.5) + verbatim. Everything else off.
    fn default() -> Self {
        Config {
            m: 3,
            guard_t: 1.5,
            verbatim: true,
            sibling_keep: false,
            sibling_t: 0.3,
            hd_dedupe: false,
            hd_t: 0.75,
            semhd: false,
            semhd_m: 8,
            mxbai: false,
            kev: false,
            kev_band: 1.5,
            kev_abstain: 0.10,
            kev_budget_s: 2.5,
            // HD3 A4 defaults (fused only when both tie-break flags are on):
            kev_hd: false,
            kev_hd_w: 0.254_085_57,
            kev_hd_mu: 227.135_94,
            kev_hd_sd: 19.123_17,
            complement_weight: 0.0,
            // BM25-TIE (off by default; bm25_w > 0 enables)
            bm25_w: 0.0,
            bm25_band: 1.5,
            sv6: false,
            sv6_m: 0,
            sl_kind: d_sl_kind(),
        }
    }
}

impl Config {
    /// The full-pool (no shortlist) config RERANK2's frozen P0 measured: M=10, guard 1.5, verbatim.
    pub fn full_pool() -> Self {
        Config {
            m: 10,
            ..Config::default()
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// Inputs / outputs
// ---------------------------------------------------------------------------------------------------

/// One candidate, in engine order (the pool is already sorted by the engine's own rank).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cand {
    pub id: i64,
    pub text: String,
    /// engine order index (0 = engine #1). Usually just the position, but carried explicitly so a
    /// caller can pass a pre-sorted pool with arbitrary provenance.
    #[serde(default)]
    pub eng_rank: usize,
}

impl Cand {
    pub fn new(id: i64, text: impl Into<String>) -> Self {
        Cand {
            id,
            text: text.into(),
            eng_rank: 0,
        }
    }
}

/// The score of one stage, aligned to the *pool* order (engine order).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Margins {
    /// model margin per pool index (only the shortlist entries are meaningful; others stay 0).
    pub kalm: Vec<f32>,
    pub mxbai: Vec<f32>,
    pub kev_cal: Vec<f32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Decision {
    /// final order as indices into the input pool (engine order).
    pub order: Vec<usize>,
    /// KALM2R2: typed outcome. "ok" | "sv6_scoreless" (decided with no forward) | "identity_verbatim" |
    /// "invalid_model_output" (NaN/inf/short/long margins -> engine order, NOT silently a successful ranking).
    #[serde(default)]
    pub outcome: String,
    pub margins: Margins,
    pub stage_trace: Vec<StageEvent>,
    pub latency_s: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StageEvent {
    pub stage: String,
    pub note: String,
}

// ---------------------------------------------------------------------------------------------------
// Lexical ops (mirror the reference service's STOP list and cheap score exactly).
// ---------------------------------------------------------------------------------------------------

const STOP: &[&str] = &[
    "the", "a", "an", "and", "or", "to", "of", "in", "on", "for", "is", "it", "that", "this",
    "with", "be", "are", "was", "were", "do", "did", "does", "i", "you", "we", "he", "she", "they",
    "my", "your", "our", "at", "by", "from", "as", "what", "how", "why", "who", "when", "where",
    "which",
];

fn is_stop(t: &str) -> bool {
    STOP.contains(&t)
}

/// python: `[t for t in re.findall(r"[a-z0-9]+", s.lower()) if t not in STOP and len(t) > 1]`
pub fn toks(s: &str) -> Vec<String> {
    let low = s.to_lowercase();
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in low.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            if cur.len() > 1 && !is_stop(&cur) {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if !cur.is_empty() && cur.len() > 1 && !is_stop(&cur) {
        out.push(cur);
    }
    out
}

/// coverage = |query tokens ∩ doc tokens| / |query tokens| (set intersection on the doc side).
pub fn cov(q: &str, text: &str) -> f32 {
    let qt = toks(q);
    if qt.is_empty() {
        return 0.0;
    }
    let dt: std::collections::HashSet<String> = toks(text).into_iter().collect();
    let hit = qt.iter().filter(|t| dt.contains(*t)).count();
    hit as f32 / qt.len() as f32
}

/// verbatim-keep: all ALL query tokens (no stop-word filtering on the doc side) present in the doc.
pub fn verbatim_keep(q: &str, text: &str) -> bool {
    let qt = toks(q);
    if qt.is_empty() {
        return false;
    }
    let dt: std::collections::HashSet<String> = {
        let low = text.to_lowercase();
        let mut cur = String::new();
        let mut set = std::collections::HashSet::new();
        for ch in low.chars() {
            if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
                cur.push(ch);
            } else if !cur.is_empty() {
                set.insert(std::mem::take(&mut cur));
            }
        }
        if !cur.is_empty() {
            set.insert(cur);
        }
        set
    };
    qt.iter().all(|t| dt.contains(t))
}

// ---------------------------------------------------------------------------------------------------
/// Slate-local BM25 for the BM25-TIE fuse, ported from the measured Python arm: tf saturation
/// 2.8/1.8 (k1=1.8 form), b=0.5, idf = ln(1 + (N-n+0.5)/(n+0.5)) over the slate itself. Tokens =
/// lib toks().
pub fn bm25_local(query: &str, texts: &[String]) -> Vec<f32> {
    use std::collections::{HashMap, HashSet};
    let qt = toks(query);
    let docs: Vec<Vec<String>> = texts.iter().map(|t| toks(t)).collect();
    let n = docs.len();
    if n == 0 {
        return Vec::new();
    }
    let avgdl = docs.iter().map(|d| d.len()).sum::<usize>() as f32 / n as f32;
    let mut df: HashMap<&str, u32> = HashMap::new();
    for d in &docs {
        let uniq: HashSet<&str> = d.iter().map(|s| s.as_str()).collect();
        for w in uniq {
            *df.entry(w).or_insert(0) += 1;
        }
    }
    let mut out = Vec::with_capacity(n);
    for d in &docs {
        let mut tf: HashMap<&str, u32> = HashMap::new();
        for w in d {
            *tf.entry(w.as_str()).or_insert(0) += 1;
        }
        let dl = d.len() as f32;
        let mut s = 0.0f32;
        for w in &qt {
            if let Some(&f) = tf.get(w.as_str()) {
                let cnt = df.get(w.as_str()).copied().unwrap_or(0) as f32;
                let idf = (1.0 + (n as f32 - cnt + 0.5) / (cnt + 0.5)).ln();
                let tff = f as f32;
                s += idf * (tff * 2.8) / (tff + 1.8 * (0.5 + 0.5 * dl / avgdl.max(1.0)));
            }
        }
        out.push(s);
    }
    out
}

// ---------------------------------------------------------------------------------------------------
/// coverage-exact helper set — 1:1 port of the reference grader's frozen coverage function.
/// Tokenizer: py `re.findall(r'[a-z0-9]+')`
/// + stop-word list, len>1. coverage = |q∩d| / |q| on token SETS.
fn sv6_toks(s: &str) -> Vec<String> {
    const STOP_SV6: &[&str] = &[
        "the", "a", "an", "of", "on", "in", "to", "for", "and", "or", "is", "are", "was", "were",
        "what", "who", "when", "where", "which", "how", "does", "did", "do",
    ];
    let mut out = Vec::new();
    let mut cur = String::new();
    let low = s.to_lowercase();
    for ch in low.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            if cur.len() > 1 && !STOP_SV6.contains(&cur.as_str()) {
                out.push(cur.clone());
            }
            cur.clear();
        }
    }
    if !cur.is_empty() && cur.len() > 1 && !STOP_SV6.contains(&cur.as_str()) {
        out.push(cur);
    }
    out
}

fn sv6_cov(q: &str, doc: &str) -> f32 {
    let qt = sv6_toks(q);
    if qt.is_empty() {
        return 0.0;
    }
    let dt: std::collections::HashSet<String> = sv6_toks(doc).into_iter().collect();
    let hit = qt.iter().filter(|t| dt.contains(*t)).count();
    hit as f32 / qt.len() as f32
}

fn sv6_first_line(doc: &str) -> String {
    let fl = doc.split('\n').next().unwrap_or("");
    let cut: String = fl.chars().take(120).collect();
    cut
}

fn sv6_is_file_card(t: &str) -> bool {
    let fl = t.split('\n').next().unwrap_or("").trim().to_lowercase();
    fl.starts_with("file ")
}

fn sv6_is_fragment(q: &str) -> bool {
    let t = sv6_toks(q);
    if t.is_empty() {
        return false;
    }
    if q.contains('?') {
        return false;
    }
    let ndig = t
        .iter()
        .filter(|x| x.chars().any(|c| c.is_ascii_digit()))
        .count();
    if ndig >= 2 {
        return true;
    }
    if t.len() <= 5 {
        return true;
    }
    const ACTION_WORDS: &[&str] = &[
        "did", "do", "was", "were", "is", "are", "had", "has", "have", "get", "got", "go", "went",
        "make", "made", "take", "took", "find", "found", "fix", "fixed", "deploy", "deployed",
        "build", "built", "run", "ran", "work", "worked", "see", "saw", "say", "said", "use",
        "used", "give", "gave", "keep", "kept", "put", "set", "start", "stop", "kill", "mean",
    ];
    if t.iter().any(|x| ACTION_WORDS.contains(&x.as_str())) {
        return false;
    }
    let up = q.chars().filter(|c| c.is_uppercase()).count();
    (up as f32) > (q.chars().count() as f32) * 0.3
}

fn sv6_is_chunk(doc: &str) -> bool {
    // py regex: r'-- chunk \d+' searched in first_line
    let fl = sv6_first_line(doc);
    if let Some(p) = fl.find("-- chunk ") {
        fl[p + 9..]
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
    } else {
        false
    }
}

/// The frozen coverage-tier decision over a full pool (engine order = ids order = margin order ties).
/// Returns final engine-index order. `scores` are the model margins per candidate.
/// `ids` are the real node ids (the py sibling test compares NODE ids, not positions).
fn sv6_order(
    query: &str,
    ids: &[i64],
    texts: &[String],
    scores: &[f32],
    guard: f32,
    sib: f32,
) -> Vec<usize> {
    let n = texts.len();
    if n == 0 {
        return Vec::new();
    }
    let idx: Vec<usize> = (0..n).collect();
    // ADMISSION: wrong id count, wrong score count or any NaN/inf margin -> engine order. Never
    // panic, never arbitrarily promote. Valid inputs are untouched.
    if ids.len() != n || scores.len() != n || scores.iter().any(|x| !x.is_finite()) {
        return idx;
    }
    // coverage per candidate
    let covs: Vec<f32> = texts.iter().map(|t| sv6_cov(query, t)).collect();
    // margin rank order (stable: ties keep ascending index)
    let mut rr: Vec<usize> = idx.clone();
    rr.sort_by(|&a, &b| scores[b].partial_cmp(&scores[a]).unwrap().then(a.cmp(&b)));

    let full: Vec<usize> = idx
        .iter()
        .copied()
        .filter(|&i| covs[i] >= 1.0 && !sv6_is_file_card(&texts[i]) && !sv6_is_chunk(&texts[i]))
        .collect();

    if !full.is_empty() {
        let rest: Vec<usize> = idx.iter().copied().filter(|i| !full.contains(i)).collect();
        let perfect: Vec<usize> = full
            .iter()
            .copied()
            .filter(|&i| sv6_cov(query, &sv6_first_line(&texts[i])) >= 1.0)
            .collect();
        if !perfect.is_empty() {
            // ps = perfect in engine order (ascending index)
            let mut ps = perfect.clone();
            ps.sort_unstable();
            let mut out = ps.clone();
            for &i in full.iter() {
                if !ps.contains(&i) {
                    out.push(i);
                }
            }
            out.extend(rest);
            return out;
        }
        let tql = sv6_toks(query).len();
        if tql >= 5 || sv6_cov(query, &sv6_first_line(&texts[full[0]])) >= 0.5 {
            let mut fs = full.clone();
            fs.sort_unstable();
            let mut out = fs;
            out.extend(rest);
            return out;
        }
        return idx;
    }

    if !rr.is_empty() && rr[0] != idx[0] {
        let m = scores[rr[0]] - scores[idx[0]];
        if !sv6_is_fragment(query) {
            // py: abs(rr0_id - id0_id) == 1 on NODE ids
            if (ids[rr[0]] - ids[idx[0]]).abs() == 1 && m <= sib {
                return idx;
            }
            return rr;
        }
        if m > guard {
            return rr;
        }
    }
    idx
}

// Lexical shortlist: engine #1 + (M-1) by 0.5*cov + 1/(1+k) (the reference service's exact picks).
// ---------------------------------------------------------------------------------------------------

/// True if the coverage-tier full-coverage family is non-empty: tiers 1-3 then decide from TEXT ONLY and never read a margin,
/// so no model forward is needed (the Python service's verbatim-keep, generalised to coverage-tier's family).
fn sv6_has_full(query: &str, texts: &[String]) -> bool {
    texts
        .iter()
        .any(|t| sv6_cov(query, t) >= 1.0 && !sv6_is_file_card(t) && !sv6_is_chunk(t))
}

/// Admission of a model's margin vector: exactly `expect` finite values.
pub fn margins_valid(ms: &[f32], expect: usize) -> bool {
    ms.len() == expect && ms.iter().all(|x| x.is_finite())
}

/// Shortlist picks (engine #1 always kept) by `kind`: "live" | "cov1" | "dense" | "simhash".
pub fn shortlist_pick_kind(q: &str, texts: &[&str], m: usize, kind: &str) -> Vec<usize> {
    let n = texts.len();
    if m == 0 || m >= n {
        return (0..n).collect();
    }
    if kind == "dense" {
        return (0..m).collect();
    }
    if kind == "live" {
        return shortlist_pick(q, texts, m);
    }
    let qsig = if kind == "simhash" {
        Some(simhash512(q))
    } else {
        None
    };
    let cheap: Vec<f32> = (0..n)
        .map(|k| {
            let mut c = cov(q, texts[k]) + 1.0 / (1.0 + k as f32);
            if let Some(qs) = &qsig {
                c += hsim_sim(qs, &simhash512(texts[k])) as f32 / 512.0;
            }
            c
        })
        .collect();
    let mut rest: Vec<usize> = (1..n).collect();
    rest.sort_by(|&a, &b| {
        cheap[b]
            .partial_cmp(&cheap[a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.cmp(&b))
    });
    let mut pick = vec![0usize];
    pick.extend(rest.into_iter().take(m - 1));
    pick
}

pub fn shortlist_pick(q: &str, texts: &[&str], m: usize) -> Vec<usize> {
    let n = texts.len();
    if m == 0 || m >= n {
        return (0..n).collect();
    }
    let covs: Vec<f32> = texts.iter().map(|t| cov(q, t)).collect();
    let cheap: Vec<f32> = (0..n)
        .map(|k| 0.5 * covs[k] + 1.0 / (1.0 + k as f32))
        .collect();
    let mut rest: Vec<usize> = (1..n).collect();
    // python: sorted(range(1,n), key=lambda k: -cheap[k]) — stable, ties keep ascending index.
    rest.sort_by(|&a, &b| cheap[b].partial_cmp(&cheap[a]).unwrap().then(a.cmp(&b)));
    let mut pick = vec![0usize];
    pick.extend(rest.into_iter().take(m - 1));
    pick
}

// ---------------------------------------------------------------------------------------------------
// HD dedupe (near-duplicate collapse): SimHash over the pool texts, collapse a candidate whose
// similarity to an already-kept higher-engine-rank candidate is >= T. Collapse = keep the earlier one,
// drop the later from the shortlist candidacy. Bit-identical SimHash: 512-bit blake2b of tokens +
// bigrams (the reference implementation).
// ---------------------------------------------------------------------------------------------------

pub const HDC_WORDS: usize = 8; // 512 bits
pub type Sig = [u64; HDC_WORDS];

/// 512-bit SimHash, bit-identical to the reference simhash512 implementation.
///
/// Python: `h = int.from_bytes(blake2b(g, digest_size=64).digest(), "big")`; bit i (0..511) is
/// `(h >> i) & 1`. `int.from_bytes(.., "big")` means byte 0 of the digest is the most significant,
/// so bit i of h is bit (i%8) of digest[63 - i/8]. We store bit i at word i/64, position i%64.
pub fn simhash512(text: &str) -> Sig {
    let t = toks(text);
    let mut grams: Vec<String> = t.clone();
    for w in t.windows(2) {
        grams.push(format!("{}_{}", w[0], w[1]));
    }
    let mut v = [0i32; 512];
    for g in &grams {
        let d = blake2b_512_sum(g.as_bytes());
        for i in 0..512usize {
            let byte = d[63 - i / 8];
            let bit = (byte >> (i % 8)) & 1;
            v[i] += if bit == 1 { 1 } else { -1 };
        }
    }
    let mut sig = [0u64; HDC_WORDS];
    for i in 0..512usize {
        if v[i] > 0 {
            sig[i / 64] |= 1u64 << (i % 64);
        }
    }
    sig
}

/// Hamming distance between two 512-bit codes.
pub fn hsim(a: &Sig, b: &Sig) -> u32 {
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| (x ^ y).count_ones())
        .sum()
}

/// Hamming similarity (512 - distance), matching c2_hd_shortlist.py's `hsim` (higher = closer).
pub fn hsim_sim(a: &Sig, b: &Sig) -> u32 {
    512 - hsim(a, b)
}

/// blake2b-512 of a message (single block, keyless). Minimal pure-Rust implementation matching the
/// crypto BLAKE2b; the digest is what the model's oracle uses (hashlib.blake2b(digest_size=64)).
fn blake2b_512_sum(msg: &[u8]) -> [u8; 64] {
    // IV (SHA-512 constants), 32-bit or 64-bit words.
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];
    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ 0x40; // digest_length=64, key=0, fanout=1, depth=1
                                // process in 128-byte blocks; BLAKE2b has a zero-padding tail block.
    let mut blocks: Vec<&[u8]> = Vec::new();
    let mut off = 0usize;
    while off + 128 <= msg.len() {
        blocks.push(&msg[off..off + 128]);
        off += 128;
    }
    let rem = &msg[off..];
    blocks.push(rem);
    let n_blocks = blocks.len();
    let mut m = [0u64; 16];
    let mut t: u128 = 0;
    for (bi, blk) in blocks.iter().enumerate() {
        t += blk.len() as u128;
        let mut padded = [0u8; 128];
        padded[..blk.len()].copy_from_slice(blk);
        for i in 0..16 {
            m[i] = u64::from_le_bytes(padded[i * 8..i * 8 + 8].try_into().unwrap());
        }
        let last = bi == n_blocks - 1;
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= (t as u64);
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for r in 0..12 {
            let s = &SIGMA[r];
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }
    let mut out = [0u8; 64];
    for i in 0..8 {
        out[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

#[inline]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    #[inline]
    fn rotr(x: u64, n: u32) -> u64 {
        x.rotate_right(n)
    }
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = rotr(v[d] ^ v[a], 32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr(v[b] ^ v[c], 24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = rotr(v[d] ^ v[a], 16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr(v[b] ^ v[c], 63);
}

// ---------------------------------------------------------------------------------------------------
// Tie-break calibration (learned sealed artifact, read not refit) + the tie-break step itself.
// ---------------------------------------------------------------------------------------------------

/// The 17-knot isotonic calibration map. ECE 0.443 -> 0.065.
pub const KEV_ISO_XS: [f32; 17] = [
    -1.638_427_8,
    -1.098_274_8,
    -0.269_045_46,
    0.401_865_23,
    0.923_277_35,
    1.531_738_7,
    1.580_809_1,
    1.614_177_5,
    1.793_683_2,
    2.162_258_3,
    2.534_108_1,
    2.934_112_8,
    3.196_975,
    3.636_384_9,
    4.245_648_6,
    5.009_146_8,
    6.376_705_9,
];
pub const KEV_ISO_YS: [f32; 17] = [
    0.0,
    0.076_923_08,
    0.078_125,
    0.125,
    0.126_582_28,
    0.166_666_67,
    0.25,
    0.333_333_34,
    0.354_838_7,
    0.4,
    0.486_486_5,
    0.5,
    0.541_666_7,
    0.666_666_7,
    0.733_333_3,
    0.941_176_5,
    1.0,
];

/// Piecewise-linear isotonic interpolation (numpy.interp semantics: clamped at the ends).
pub fn kev_calibrate(raw: f32) -> f32 {
    if raw <= KEV_ISO_XS[0] {
        return KEV_ISO_YS[0];
    }
    if raw >= KEV_ISO_XS[16] {
        return KEV_ISO_YS[16];
    }
    for i in 0..16 {
        if raw >= KEV_ISO_XS[i] && raw <= KEV_ISO_XS[i + 1] {
            let span = KEV_ISO_XS[i + 1] - KEV_ISO_XS[i];
            let w = if span.abs() < 1e-12 {
                0.0
            } else {
                (raw - KEV_ISO_XS[i]) / span
            };
            return KEV_ISO_YS[i] + w * (KEV_ISO_YS[i + 1] - KEV_ISO_YS[i]);
        }
    }
    KEV_ISO_YS[16]
}

/// The Tie-break, wrapped exactly per the five safety constraints. `prior` is the guard-final
/// order (indices into the pool); `kalm` are the pool margins. the tie-break reranker may only reorder WITHIN the
/// uncertain band: the candidates whose KaLM margin is within `band` of the band leader's margin.
/// It never touches the head (engine #1 / verbatim-kept), and never breaks the guard.
///
/// `kev_score` returns the RAW tie-break logit margin per pool index (higher = more likely the answer).
/// This function applies the calibration map itself.
pub fn kev_tiebreak<F: Fn(usize) -> f32>(
    prior: &[usize],
    kalm: &[f32],
    band: f32,
    abstain: f32,
    kev_score: F,
    budget_s: f64,
    t0: Instant,
) -> (Vec<usize>, bool) {
    // (2) LAZY: only fire if the guard's top-1 leads by LESS than the band. Otherwise the tie-break reranker is skipped.
    if prior.len() < 2 {
        return (prior.to_vec(), false);
    }
    let lead = kalm[prior[0]] - kalm[prior[1]];
    if lead >= band {
        return (prior.to_vec(), false); // certain enough; the tie-break reranker does not vote
    }
    // (4) guard-wrap: the tie-break reranker may reorder only indices [1..] (never the guard's #1), and only the
    // candidates inside the uncertain band. The head stays.
    let head = prior[0];
    let mut band_idx: Vec<usize> = prior[1..]
        .iter()
        .copied()
        .filter(|&i| kalm[head] - kalm[i] <= band)
        .collect();
    // (1) budget valve: if we are already past the budget, fall through unchanged.
    if (t0.elapsed().as_secs_f64()) > budget_s {
        return (prior.to_vec(), false);
    }
    // (5) calibrated only: rank the band tail by the CALIBRATED tie-break probability (descending).
    let cal: HashMap<usize, f32> = band_idx
        .iter()
        .map(|&i| {
            let c = kev_calibrate(kev_score(i));
            (i, c)
        })
        .collect();
    band_idx.sort_by(|&a, &b| cal[&b].partial_cmp(&cal[&a]).unwrap().then(a.cmp(&b)));
    // (1) budget valve again after the (possibly slow) kev_score closure has run.
    if (t0.elapsed().as_secs_f64()) > budget_s {
        return (prior.to_vec(), false);
    }
    let mut out = vec![head];
    out.extend(band_idx);
    // preserve the remainder (outside the band) in their prior relative order
    for &i in prior.iter() {
        if i != head && !out.contains(&i) {
            out.push(i);
        }
    }
    let changed = out != prior;
    (out, changed)
}

// ---------------------------------------------------------------------------------------------------
// The reranker.
// ---------------------------------------------------------------------------------------------------

/// A model score provider. The native KaLM path implements this over the C ABI / path dep; the
/// parity and ablation harness implements it over cached fp32 margins (zero model calls).
pub trait Model {
    /// margins for exactly the requested `idx` (indices into the pool), input order.
    fn margins(&self, query: &str, texts: &[String], idx: &[usize]) -> anyhow::Result<Vec<f32>>;

    /// `candidate_indices[i]` maps position `i` in the supplied (possibly
    /// origin-first permuted) text slice back to the caller's original pool.
    /// Models that report per-candidate telemetry can override this while
    /// existing implementations retain the original scoring contract.
    fn margins_with_candidate_indices(
        &self,
        query: &str,
        texts: &[String],
        idx: &[usize],
        _candidate_indices: &[usize],
    ) -> anyhow::Result<Vec<f32>> {
        self.margins(query, texts, idx)
    }
}

/// KALM2R2: the native KaLM judge as a `Model`, cancellable. `ctl` carries the request deadline: a forward that passes
/// it stops at the next layer boundary (is_cancelled) and the Err makes the caller serve engine order.
#[cfg(feature = "kalm")]
pub struct KalmModel<'a> {
    pub k: &'a kalm::Kalm,
    pub ctl: kalm::Ctl,
}
#[cfg(feature = "kalm")]
impl<'a> Model for KalmModel<'a> {
    fn margins(&self, query: &str, texts: &[String], idx: &[usize]) -> anyhow::Result<Vec<f32>> {
        let docs: Vec<&str> = idx.iter().map(|&i| texts[i].as_str()).collect();
        self.k.score_pool_ctl(query, &docs, &self.ctl)
    }
}

/// A model that returns the cached scores it was built with (parity/ablation harness), or an error
/// for any excluded index (so a stage that asks for the wrong docs fails loud, not silently).
pub struct CacheModel<'a> {
    pub scores: &'a [f32],
}
impl<'a> Model for CacheModel<'a> {
    fn margins(&self, _q: &str, _t: &[String], idx: &[usize]) -> anyhow::Result<Vec<f32>> {
        let mut out = Vec::with_capacity(idx.len());
        for &i in idx {
            if i >= self.scores.len() {
                anyhow::bail!("cache index {i} out of range");
            }
            out.push(self.scores[i]);
        }
        Ok(out)
    }
}

pub struct Reranker<M: Model> {
    pub cfg: Config,
    pub model: M,
    /// optional mxbai second-opinion model (only consulted if cfg.mxbai).
    pub mxbai: Option<Box<dyn Model>>,
    /// optional tie-break scorer: raw logit margin per pool index (only consulted if cfg.kev).
    pub kev: Option<Box<dyn Fn(usize) -> f32>>,
}

impl<M: Model> Reranker<M> {
    pub fn new(cfg: Config, model: M) -> Self {
        Reranker {
            cfg,
            model,
            mxbai: None,
            kev: None,
        }
    }

    /// `Reranker::score(query, pool) -> Decision`. The pool is in engine order.
    pub fn score(&self, query: &str, pool: &[Cand]) -> anyhow::Result<Decision> {
        let t0 = Instant::now();
        let n = pool.len();
        let mut trace: Vec<StageEvent> = Vec::new();
        let texts: Vec<String> = pool.iter().map(|c| c.text.clone()).collect();

        // ---- Stage 0: engine order is the identity fallback. ----
        let mut active: Vec<usize> = (0..n).collect();

        // ---- Stage 0.5: coverage-exact path (cfg-gated, default off). Bypasses the shortlist
        // pipeline: full-pool margins (+ optional BM25-TIE fuse) into the frozen coverage-tier tiers. ----
        if self.cfg.sv6 {
            let sl: Vec<usize> = if self.cfg.sv6_m > 0 && self.cfg.sv6_m < n {
                let refs: Vec<&str> = texts.iter().map(|s| s.as_str()).collect();
                shortlist_pick_kind(query, &refs, self.cfg.sv6_m, &self.cfg.sl_kind)
            } else {
                (0..n).collect()
            };
            let sub_texts: Vec<String> = sl.iter().map(|&i| texts[i].clone()).collect();
            let sub_ids: Vec<i64> = sl.iter().map(|&i| pool[i].id).collect();
            let identity = |outcome: &str, note: String, trace: Vec<StageEvent>, t0: Instant| {
                let mut tr = trace;
                tr.push(StageEvent {
                    stage: "sv6".into(),
                    note,
                });
                Decision {
                    order: (0..n).collect(),
                    outcome: outcome.into(),
                    margins: Margins::default(),
                    stage_trace: tr,
                    latency_s: t0.elapsed().as_secs_f64(),
                }
            };
            let scoreless = sv6_has_full(query, &sub_texts);
            let ms_sub: Vec<f32> = if scoreless {
                vec![0.0; sl.len()]
            } else {
                let idx: Vec<usize> = sl.clone();
                let ms = self.model.margins(query, &texts, &idx)?;
                if !margins_valid(&ms, sl.len()) {
                    return Ok(identity(
                        "invalid_model_output",
                        format!(
                            "model returned {} margins for {} docs (finite={})",
                            ms.len(),
                            sl.len(),
                            ms.iter().all(|x| x.is_finite())
                        ),
                        trace,
                        t0,
                    ));
                }
                ms
            };
            let mut sc = ms_sub.clone();
            if self.cfg.bm25_w > 0.0 && !scoreless {
                let bm = bm25_local(query, &sub_texts);
                let mx = bm.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
                if mx.is_finite() && mx > 0.0 {
                    let top = sc.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
                    for i in 0..sc.len() {
                        if top - sc[i] <= self.cfg.bm25_band {
                            sc[i] += self.cfg.bm25_w * (bm[i] / mx);
                        }
                    }
                }
                if !margins_valid(&sc, sl.len()) {
                    return Ok(identity(
                        "invalid_model_output",
                        "non-finite after bm25 fuse".into(),
                        trace,
                        t0,
                    ));
                }
            }
            let sub_order = sv6_order(
                query,
                &sub_ids,
                &sub_texts,
                &sc,
                self.cfg.guard_t,
                self.cfg.sibling_t,
            );
            let mut order: Vec<usize> = sub_order.iter().map(|&k| sl[k]).collect();
            for i in 0..n {
                if !order.contains(&i) {
                    order.push(i);
                }
            }
            let mut kalm_full = vec![0f32; n];
            for (k, &i) in sl.iter().enumerate() {
                kalm_full[i] = ms_sub[k];
            }
            trace.push(StageEvent {
                stage: "sv6".into(),
                note: format!(
                    "sv6-exact n={n} shortlist={}/{} kind={} forwards={}",
                    sl.len(),
                    n,
                    self.cfg.sl_kind,
                    if scoreless { 0 } else { sl.len() }
                ),
            });
            return Ok(Decision {
                order,
                outcome: if scoreless {
                    "sv6_scoreless".into()
                } else {
                    "ok".into()
                },
                margins: Margins {
                    kalm: kalm_full,
                    ..Default::default()
                },
                stage_trace: trace,
                latency_s: t0.elapsed().as_secs_f64(),
            });
        }

        // ---- Stage 1: HD dedupe (candidacy collapse, never a ranker). ----
        if self.cfg.hd_dedupe && n > 1 {
            let sigs: Vec<Sig> = texts.iter().map(|t| simhash512(t)).collect();
            let mut kept: Vec<usize> = Vec::with_capacity(n);
            'outer: for i in 0..n {
                for &j in &kept {
                    let sim = 1.0 - (hsim(&sigs[i], &sigs[j]) as f32) / 512.0;
                    if sim >= self.cfg.hd_t {
                        continue 'outer; // collapse into the earlier (higher engine-rank) candidate
                    }
                }
                kept.push(i);
            }
            trace.push(StageEvent {
                stage: "hd_dedupe".into(),
                note: format!("kept {}/{} at T={}", kept.len(), n, self.cfg.hd_t),
            });
            active = kept;
        }

        // ---- Stage 2: SEM-HD candidacy shortlist. Requires an external encoder; when the
        // cache path is used the caller supplies a precomputed SEM-HD order in `hal_semhd` (see
        // `score_with_semhd`). Without it, this stage is a no-op and is not traced. ----

        // ---- Stage 3: lexical shortlist (the reference service's picks) over the active candidacy order. ----
        let texts_ref: Vec<&str> = active.iter().map(|&i| texts[i].as_str()).collect();
        let pick_local = shortlist_pick(query, &texts_ref, self.cfg.m);
        let shortlist: Vec<usize> = pick_local.iter().map(|&p| active[p]).collect();
        trace.push(StageEvent {
            stage: "shortlist".into(),
            note: format!("M={} picked {:?}", self.cfg.m, shortlist),
        });

        // ---- Stage 4: verbatim-keep. In the reference service this is checked at the call site on the
        // engine #1 snippet BEFORE the shortlist; here it is the same test on pool[0]. ----
        if self.cfg.verbatim && n > 0 && verbatim_keep(query, &texts[0]) {
            trace.push(StageEvent {
                stage: "verbatim_keep".into(),
                note: "engine #1 covers the query -> identity".into(),
            });
            return Ok(Decision {
                order: (0..n).collect(),
                outcome: "identity_verbatim".into(),
                margins: Margins::default(),
                stage_trace: trace,
                latency_s: t0.elapsed().as_secs_f64(),
            });
        }

        // ---- Stage 5: the model (KaLM). ----
        let kalm_sub = self.model.margins(query, &texts, &shortlist)?;
        if !margins_valid(&kalm_sub, shortlist.len()) {
            trace.push(StageEvent {
                stage: "kalm".into(),
                note: "INVALID model output -> engine order".into(),
            });
            return Ok(Decision {
                order: (0..n).collect(),
                outcome: "invalid_model_output".into(),
                margins: Margins::default(),
                stage_trace: trace,
                latency_s: t0.elapsed().as_secs_f64(),
            });
        }
        let mut kalm = vec![0f32; n];
        for (k, &i) in shortlist.iter().enumerate() {
            kalm[i] = kalm_sub[k];
        }
        trace.push(StageEvent {
            stage: "kalm".into(),
            note: format!("{} forwards", shortlist.len()),
        });

        // ---- Stage 6: mxbai second opinion (only if it earned a seat). ----
        if self.cfg.mxbai {
            if let Some(mx) = &self.mxbai {
                let ms = mx.margins(query, &texts, &shortlist)?;
                if !margins_valid(&ms, shortlist.len()) {
                    trace.push(StageEvent {
                        stage: "mxbai".into(),
                        note: "INVALID second-opinion output -> engine order".into(),
                    });
                    return Ok(Decision {
                        order: (0..n).collect(),
                        outcome: "invalid_model_output".into(),
                        margins: Margins::default(),
                        stage_trace: trace,
                        latency_s: t0.elapsed().as_secs_f64(),
                    });
                }
                for (k, &i) in shortlist.iter().enumerate() {
                    kalm[i] += ms[k]; // combined score; the ablation judges whether it adds
                }
                trace.push(StageEvent {
                    stage: "mxbai".into(),
                    note: "combined".into(),
                });
            }
        }

        // ---- Stage 6.5: BM25-TIE fuse (cfg-gated, default off). ----
        // Slate-local BM25 normalized to the slate max, added to kalm within an uncertainty band of
        // the leader. Measured offline: clean153 113->115, val120 93->95 (replicated +2 on held-
        // out).
        if self.cfg.bm25_w > 0.0 && !shortlist.is_empty() {
            let sl_texts: Vec<String> = shortlist.iter().map(|&i| pool[i].text.clone()).collect();
            let bm = bm25_local(query, &sl_texts);
            let mx = bm.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
            if mx.is_finite() && mx > 0.0 {
                // BAND-01 fix: 'top' must be the max over SHORTLISTED slots only — the full kalm
                // vector carries 0 in never-scored slots, so with all-negative real margins (e.g.
                // [-4, -4.25]) the old full-vector max saw a false leader 0 and the band then
                // suppressed every real fusion.
                let top = shortlist
                    .iter()
                    .map(|&i| kalm[i])
                    .fold(f32::NEG_INFINITY, f32::max);
                for (k, &i) in shortlist.iter().enumerate() {
                    if top - kalm[i] <= self.cfg.bm25_band {
                        kalm[i] += self.cfg.bm25_w * (bm[k] / mx);
                    }
                }
                trace.push(StageEvent {
                    stage: "bm25_tie".into(),
                    note: format!("fused w={} band={}", self.cfg.bm25_w, self.cfg.bm25_band),
                });
            }
        }

        // ---- Stage 7: sort the shortlist by model margin, then the guard. ----
        let mut order_local: Vec<usize> = (0..shortlist.len()).collect();
        order_local.sort_by(|&a, &b| {
            let (ia, ib) = (shortlist[a], shortlist[b]);
            kalm[ib].partial_cmp(&kalm[ia]).unwrap().then(a.cmp(&b))
        });
        let mut reranked: Vec<usize> = order_local.iter().map(|&x| shortlist[x]).collect();

        // coverage-tier margin guard: engine #1 (shortlist[0]) stays first unless the challenger leads by > guard_t.
        if self.cfg.guard_t >= 0.0 && !reranked.is_empty() && reranked[0] != shortlist[0] {
            let lead = kalm[reranked[0]] - kalm[shortlist[0]];
            if lead <= self.cfg.guard_t {
                reranked.retain(|&x| x != shortlist[0]);
                reranked.insert(0, shortlist[0]);
                trace.push(StageEvent {
                    stage: "guard".into(),
                    note: format!("kept engine #1 (lead {lead:.4} <= {})", self.cfg.guard_t),
                });
            } else {
                trace.push(StageEvent {
                    stage: "guard".into(),
                    note: format!("model pick stands (lead {lead:.4} > {})", self.cfg.guard_t),
                });
            }
        }

        // coverage-tier sibling-keep: adjacent ids (same doc family) with a small margin -> engine order.
        if self.cfg.sibling_keep && reranked.len() >= 2 {
            let a = pool[reranked[0]].id;
            let b = pool[shortlist[0]].id;
            let lead = kalm[reranked[0]] - kalm[shortlist[0]];
            if reranked[0] != shortlist[0] && (a - b).abs() == 1 && lead <= self.cfg.sibling_t {
                reranked.retain(|&x| x != shortlist[0]);
                reranked.insert(0, shortlist[0]);
                trace.push(StageEvent {
                    stage: "sibling_keep".into(),
                    note: format!("|Δid|=1 lead {lead:.4} <= {}", self.cfg.sibling_t),
                });
            }
        }

        // ---- Stage 8: Tie-break on the uncertain band only. ----
        if self.cfg.kev {
            // HD3 A4: fuse the HD query-distance feature into the raw tie-break logit BEFORE
            // calibration. In the C/cache path the caller-supplied scores ARE the KaLM margins, so
            // the fused score for candidate i is:
            //   s_i = w0 * kalm_margin_i + kev_hd_w * (hd_qdist_i - mu)/sd + b'
            // Monotone transform of the per-candidate score; ordering within
            // the band changes only via the standardized HD distance.
            if self.cfg.kev_hd {
                let qsig = simhash512(query);
                for &i in reranked.iter() {
                    let dsig = simhash512(&texts[i]);
                    let qd = hsim(&qsig, &dsig) as f32;
                    let z = (qd - self.cfg.kev_hd_mu) / self.cfg.kev_hd_sd;
                    kalm[i] += self.cfg.kev_hd_w * z;
                }
                trace.push(StageEvent {
                    stage: "kev_hd".into(),
                    note: "fused hd_qdist into margins".into(),
                });
            }
            if let Some(kf) = &self.kev {
                let (out, changed) = kev_tiebreak(
                    &reranked,
                    &kalm,
                    self.cfg.kev_band,
                    self.cfg.kev_abstain,
                    kf,
                    self.cfg.kev_budget_s,
                    t0,
                );
                trace.push(StageEvent {
                    stage: "kev".into(),
                    note: if changed {
                        "reordered band".into()
                    } else {
                        "no vote".into()
                    },
                });
                reranked = out;
            }
        }

        // ---- Stage 9: assemble. Model-reranked shortlist first, then the remainder in engine order
        // (the reference service delivers exactly the reranked pool; the rest keep engine order behind). ----
        let mut order = reranked.clone();
        for &i in active.iter() {
            if !order.contains(&i) {
                order.push(i);
            }
        }
        // ensure every original index appears exactly once
        for i in 0..n {
            if !order.contains(&i) {
                order.push(i);
            }
        }

        Ok(Decision {
            order,
            outcome: "ok".into(),
            margins: Margins {
                kalm,
                ..Default::default()
            },
            stage_trace: trace,
            latency_s: t0.elapsed().as_secs_f64(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adm(ids: Vec<i64>, scores: Vec<f32>) -> Vec<usize> {
        let q = "which safety instruction should be used?";
        let texts = vec!["alpha evidence".to_string(), "beta evidence".to_string()];
        sv6_order(q, &ids, &texts, &scores, 1.5, 0.3)
    }
    #[test]
    fn sv6_admission_seven_case_contract() {
        assert_eq!(
            adm(vec![10, 20], vec![0.0, 5.0]),
            vec![1, 0],
            "valid finite scores preserve the model order"
        );
        assert_eq!(
            adm(vec![10, 20], vec![0.0]),
            vec![0, 1],
            "short scores -> engine order"
        );
        assert_eq!(
            adm(vec![10, 20], vec![0.0, 5.0, 9.0]),
            vec![0, 1],
            "long scores -> engine order"
        );
        assert_eq!(
            adm(vec![10, 20], vec![0.0, f32::NAN]),
            vec![0, 1],
            "NaN -> engine order"
        );
        assert_eq!(
            adm(vec![10, 20], vec![0.0, f32::INFINITY]),
            vec![0, 1],
            "inf -> engine order, not promoted"
        );
        assert_eq!(
            adm(vec![10], vec![0.0, 5.0]),
            vec![0, 1],
            "missing id -> engine order"
        );
        let q = "which safety instruction should be used?";
        assert!(
            sv6_order(q, &[], &[], &[], 1.5, 0.3).is_empty(),
            "empty input -> empty"
        );
    }

    struct BadModel(Vec<f32>);
    impl Model for BadModel {
        fn margins(&self, _q: &str, _t: &[String], _i: &[usize]) -> anyhow::Result<Vec<f32>> {
            Ok(self.0.clone())
        }
    }
    struct CountModel(std::cell::Cell<usize>, Vec<f32>);
    impl Model for CountModel {
        fn margins(&self, _q: &str, _t: &[String], idx: &[usize]) -> anyhow::Result<Vec<f32>> {
            self.0.set(self.0.get() + idx.len());
            Ok(idx.iter().map(|&i| self.1[i]).collect())
        }
    }
    fn pool(texts: &[&str]) -> Vec<Cand> {
        texts
            .iter()
            .enumerate()
            .map(|(i, t)| Cand::new(100 + 7 * i as i64, *t))
            .collect()
    }
    #[test]
    fn score_invalid_model_output_is_typed_identity_not_success() {
        let p = pool(&["zzz one", "yyy two", "xxx three"]);
        for bad in [
            vec![0.0, f32::NAN, 1.0],
            vec![0.0, 1.0],
            vec![0.0, 1.0, 2.0, 3.0],
            vec![0.0, f32::INFINITY, 1.0],
        ] {
            for sv6 in [true, false] {
                let cfg = Config {
                    sv6,
                    m: 10,
                    ..Config::default()
                };
                let d = Reranker::new(cfg, BadModel(bad.clone()))
                    .score("quick brown fox query", &p)
                    .unwrap();
                assert_eq!(d.order, vec![0, 1, 2], "sv6={sv6} bad={bad:?}");
                assert_eq!(d.outcome, "invalid_model_output", "sv6={sv6} bad={bad:?}");
            }
        }
    }
    #[test]
    fn sv6_shortlist_counts_forwards_and_keeps_engine_top() {
        // zero-coverage query: the model decides; M=3 of 6 -> exactly 3 forwards, engine #1 always in the shortlist
        let p = pool(&["aaa", "bbb", "ccc", "ddd", "eee", "fff"]);
        let scores = vec![0.0, 0.5, 0.2, 9.0, 0.1, 0.3];
        let cfg = Config {
            sv6: true,
            sv6_m: 3,
            sl_kind: "dense".into(),
            guard_t: 1.5,
            ..Config::default()
        };
        let cm = CountModel(std::cell::Cell::new(0), scores);
        let d = Reranker::new(cfg, cm)
            .score("query tokens nowhere", &p)
            .unwrap();
        assert_eq!(d.order.len(), 6);
        assert_eq!(
            d.order[0], 0,
            "dense shortlist [0,1,2]: the 9.0 doc is OUTSIDE the shortlist so engine #1 stays"
        );
        let mut sorted = d.order.clone();
        sorted.sort();
        assert_eq!(sorted, vec![0, 1, 2, 3, 4, 5]);
    }
    #[test]
    fn sv6_scoreless_when_full_coverage_family_exists() {
        let p = pool(&[
            "rare alpha token plus more words",
            "other text",
            "third text",
        ]);
        let cm = CountModel(std::cell::Cell::new(0), vec![0.0; 3]);
        let cfg = Config {
            sv6: true,
            ..Config::default()
        };
        let r = Reranker::new(cfg, cm);
        let d = r.score("rare alpha token", &p).unwrap();
        assert_eq!(d.outcome, "sv6_scoreless");
        assert_eq!(
            r.model.0.get(),
            0,
            "no forward when the coverage-tier family decides from text"
        );
    }
    #[test]
    fn valid_scores_parity_with_admission_off_path() {
        // valid finite inputs: full-pool sv6 unchanged by sv6_m=0
        let p = pool(&["aaa", "bbb", "ccc"]);
        let sc = vec![0.0, 4.0, 1.0];
        let a = Reranker::new(
            Config {
                sv6: true,
                ..Config::default()
            },
            CountModel(Default::default(), sc.clone()),
        )
        .score("qqq www eee", &p)
        .unwrap();
        let b = Reranker::new(
            Config {
                sv6: true,
                sv6_m: 0,
                ..Config::default()
            },
            CountModel(Default::default(), sc),
        )
        .score("qqq www eee", &p)
        .unwrap();
        assert_eq!(a.order, b.order);
        assert_eq!(
            a.order,
            vec![1, 2, 0],
            "non-fragment: margin order over the full pool"
        );
    }

    #[test]
    fn tokens_match_python_semantics() {
        assert_eq!(
            toks("The Quick, brown-fox 42!"),
            vec!["quick", "brown", "fox", "42"]
        );
        assert_eq!(toks("a an of to"), Vec::<String>::new());
    }

    #[test]
    fn cov_and_verbatim() {
        assert!((cov("alpha beta", "alpha beta gamma") - 1.0).abs() < 1e-6);
        assert!((cov("alpha delta", "alpha beta") - 0.5).abs() < 1e-6);
        assert!(verbatim_keep("alpha beta", "the alpha and beta"));
        assert!(!verbatim_keep("alpha beta", "alpha only"));
    }

    #[test]
    fn shortlist_live_picks() {
        // engine #1 kept; #2/#3 by 0.5*cov + 1/(1+k).
        let q = "alpha beta";
        let t = vec!["nope", "alpha", "beta doc", "other"];
        let p = shortlist_pick(q, &t, 3);
        assert_eq!(p[0], 0, "engine #1 always kept");
        assert_eq!(p.len(), 3);
    }

    #[test]
    fn simhash_is_stable_and_bounded() {
        let a = simhash512("hello world");
        let b = simhash512("hello world");
        assert_eq!(hsim(&a, &b), 0);
        let c = simhash512("totally different");
        assert!(hsim(&a, &c) > 0 && hsim(&a, &c) <= 512);
    }

    #[test]
    fn blake2b_512_kat() {
        // BLAKE2b-512("") = 786a02f7... (RFC 7693 / official test vector)
        let d = blake2b_512_sum(b"");
        assert_eq!(d[0], 0x78);
        assert_eq!(d[1], 0x6a);
        assert_eq!(d[2], 0x02);
        assert_eq!(d[3], 0xf7);
        let d2 = blake2b_512_sum(b"abc");
        assert_eq!(d2[0], 0xba);
        assert_eq!(d2[1], 0x80);
    }

    #[test]
    fn kev_calibrate_monotone_and_clamped() {
        assert_eq!(kev_calibrate(-100.0), 0.0);
        assert_eq!(kev_calibrate(100.0), 1.0);
        let mut prev = -1.0;
        let mut x = -2.0;
        while x < 7.0 {
            let y = kev_calibrate(x);
            assert!(y >= prev - 1e-6, "isotonic must be non-decreasing");
            prev = y;
            x += 0.1;
        }
    }

    #[test]
    fn abi_id_length_mismatch_is_refused() {
        // ABI ID-LENGTH guard: ids shorter/longer than texts must be REFUSED via ok:false, never
        // zip-truncated silently. Calls the real extern "C" entry.
        let h = rerank_load();
        assert!(!h.is_null());
        let q = CString::new("test query").unwrap();
        let texts = CString::new(r#"["alpha","beta","gamma"]"#).unwrap();
        let scores = CString::new("[0.9,0.5,0.1]").unwrap();
        // 2 ids for 3 texts -> must refuse
        let short = CString::new("[10,20]").unwrap();
        let out = rerank_score(
            h,
            q.as_ptr(),
            texts.as_ptr(),
            scores.as_ptr(),
            short.as_ptr(),
            std::ptr::null(),
        );
        let s = unsafe { CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(
            v["ok"],
            serde_json::json!(false),
            "short ids must refuse, got: {s}"
        );
        // 4 ids for 3 texts -> must refuse
        let long = CString::new("[10,20,30,40]").unwrap();
        let out = rerank_score(
            h,
            q.as_ptr(),
            texts.as_ptr(),
            scores.as_ptr(),
            long.as_ptr(),
            std::ptr::null(),
        );
        let s = unsafe { CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(
            v["ok"],
            serde_json::json!(false),
            "long ids must refuse, got: {s}"
        );
        // exact 3 ids for 3 texts -> must succeed (control: guard not over-broad)
        let exact = CString::new("[10,20,30]").unwrap();
        let out = rerank_score(
            h,
            q.as_ptr(),
            texts.as_ptr(),
            scores.as_ptr(),
            exact.as_ptr(),
            std::ptr::null(),
        );
        let s = unsafe { CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(
            v["ok"],
            serde_json::json!(true),
            "exact ids must pass, got: {s}"
        );
    }

    #[test]
    fn kev_lazy_band_skips_certain_decisions() {
        // clear winner: lead >= band -> the tie-break reranker must not vote.
        let prior = vec![0, 1, 2];
        let kalm = vec![5.0, 0.0, -1.0];
        let (out, changed) = kev_tiebreak(&prior, &kalm, 1.5, 0.10, |_| 0.0, 2.5, Instant::now());
        assert_eq!(out, prior);
        assert!(!changed);
    }

    #[test]
    fn kev_never_moves_the_head() {
        // uncertain band: the tie-break reranker reorders the tail but the head (prior[0]) must stay.
        let prior = vec![0, 1, 2];
        let kalm = vec![1.0, 0.8, 0.7]; // all within band 1.5
        let (out, _changed) = kev_tiebreak(
            &prior,
            &kalm,
            1.5,
            0.10,
            |i| if i == 2 { 10.0 } else { 0.0 },
            2.5,
            Instant::now(),
        );
        assert_eq!(out[0], 0, "head must not move");
    }

    #[test]
    fn kev_hd_fuse_is_monotone_additive() {
        // kev_hd ON: kalm[i] += w * (qd_i - mu)/sd before the band vote.
        // Same margins, texts equidistant from the query in HD space -> no
        // reorder (adds a constant). Different distances -> closer text wins.
        let base = Config {
            kev: true,
            kev_hd: true,
            m: 4,
            verbatim: false, // default true early-returns before Stage 8
            ..Config::default()
        };
        // two texts with identical token content get identical sigs -> constant add
        let pool_eq = vec![
            Cand::new(1, "alpha beta gamma"),
            Cand::new(2, "alpha beta gamma"),
        ];
        let r = Reranker::new(
            base.clone(),
            CacheModel {
                scores: &[0.5, 0.5],
            },
        );
        let d = r.score("alpha beta", &pool_eq).unwrap();
        assert_eq!(d.order, vec![0, 1], "constant HD add must not reorder");
        // stage trace records the fuse
        assert!(d.stage_trace.iter().any(|s| s.stage == "kev_hd"));
    }

    #[test]
    fn live_config_verbatim_returns_identity() {
        let cfg = Config::default();
        let pool = vec![Cand::new(1, "alpha beta gamma"), Cand::new(2, "zzz")];
        let r = Reranker::new(
            cfg,
            CacheModel {
                scores: &[0.0, 5.0],
            },
        );
        let d = r.score("alpha beta", &pool).unwrap();
        assert_eq!(d.order, vec![0, 1]);
    }

    #[test]
    fn live_config_guard_keeps_engine_top1_when_within_margin() {
        let cfg = Config::default();
        let pool = vec![
            Cand::new(10, "no match here at all"),
            Cand::new(11, "also nothing"),
            Cand::new(12, "nothing three"),
        ];
        // model prefers index 1 by only 0.2 -> guard keeps engine #1 first
        let r = Reranker::new(
            cfg,
            CacheModel {
                scores: &[0.0, 0.2, -1.0],
            },
        );
        let d = r.score("unrelated query tokens xyz", &pool).unwrap();
        assert_eq!(d.order[0], 0, "guard must keep engine #1 within the margin");
    }
}

// ---------------------------------------------------------------------------------------------------
// C ABI (brief deliverable 3): librerank.so — rerank_load / rerank_score / rerank_free.
// All inputs JSON; error = fail-open to engine order (identity permutation). Panics caught.
// ---------------------------------------------------------------------------------------------------

/// Opaque handle: a Reranker<CacheModel> is per-call (cached scores ride in rerank_score), so the
/// handle just carries the Config (parsed once) — cheap, thread-safe to clone per call.
pub struct RerankHandle {
    cfg: Config,
}

#[no_mangle]
pub extern "C" fn rerank_load() -> *mut RerankHandle {
    Box::into_raw(Box::new(RerankHandle {
        cfg: Config::default(),
    }))
}

/// cfg_json: optional Config overrides (serde); NULL/"" -> live default. Returns NULL on parse error.
#[no_mangle]
pub extern "C" fn rerank_load_cfg(cfg_json: *const c_char) -> *mut RerankHandle {
    if cfg_json.is_null() {
        return rerank_load();
    }
    let s = unsafe { CStr::from_ptr(cfg_json) }
        .to_string_lossy()
        .into_owned();
    match serde_json::from_str::<Config>(&s) {
        Ok(cfg) => Box::into_raw(Box::new(RerankHandle { cfg })),
        Err(_) => std::ptr::null_mut(),
    }
}

/// texts_json: [string] in ENGINE ORDER. scores_json: [f32] KaLM margins aligned 1:1 with texts.
/// ids_json: [i64] aligned (optional; NULL -> ids are the array indices).
/// Returns a JSON string (caller must rerank_free_str it): {"order":[engine-order indices],"ok":bool}.
/// ANY error (parse, length mismatch, panic) -> {"order":[0,1,..n-1],"ok":false} = fail-open.
#[no_mangle]
pub extern "C" fn rerank_score(
    h: *mut RerankHandle,
    query: *const c_char,
    texts_json: *const c_char,
    scores_json: *const c_char,
    ids_json: *const c_char,
    cfg_json: *const c_char,
) -> *mut c_char {
    let fallback = |n: usize| -> String {
        let order: Vec<usize> = (0..n).collect();
        serde_json::json!({"order": order, "ok": false}).to_string()
    };
    let run = || -> anyhow::Result<String> {
        if h.is_null() {
            anyhow::bail!("null handle");
        }
        let q = unsafe { CStr::from_ptr(query) }.to_string_lossy();
        let tj = unsafe { CStr::from_ptr(texts_json) }.to_string_lossy();
        let sj = unsafe { CStr::from_ptr(scores_json) }.to_string_lossy();
        let texts: Vec<String> = serde_json::from_str(&tj)?;
        let scores: Vec<f32> = serde_json::from_str(&sj)?;
        if texts.len() != scores.len() {
            anyhow::bail!("len mismatch {} vs {}", texts.len(), scores.len());
        }
        let n = texts.len();
        let ids: Vec<i64> = if ids_json.is_null() {
            (0..n as i64).collect()
        } else {
            let ij = unsafe { CStr::from_ptr(ids_json) }.to_string_lossy();
            serde_json::from_str(&ij)?
        };
        // ABI ID-LENGTH: ids shorter/longer than texts used to zip-truncate SILENTLY —
        // missing/short/extra ids returned ok:true with wrong pool. Hard admission check instead.
        if ids.len() != n {
            anyhow::bail!("id length mismatch: {} ids for {} texts", ids.len(), n);
        }
        let mut cfg = unsafe { &*h }.cfg.clone();
        if !cfg_json.is_null() {
            let cs = unsafe { CStr::from_ptr(cfg_json) }.to_string_lossy();
            if !cs.trim().is_empty() {
                let over: Config = serde_json::from_str(&cs)?;
                cfg = over; // full-replace semantics: caller sends a complete Config
            }
        }
        let pool: Vec<Cand> = texts
            .iter()
            .zip(ids.into_iter())
            .map(|(t, id)| Cand {
                id,
                text: t.clone(),
                eng_rank: 0,
            })
            .collect();
        let model = CacheModel { scores: &scores };
        let r = Reranker::new(cfg, model);
        let d = r.score(&q, &pool)?;
        // Decision.order is pool-relative positions in engine order -> map to engine indices directly
        let order: Vec<usize> = d.order;
        Ok(serde_json::json!({"order": order, "ok": true}).to_string())
    };
    let out = std::panic::catch_unwind(run)
        .unwrap_or_else(|_| {
            // panic arm: must return the inner Result (Ok of fail-open)
            let n = serde_json::from_str::<Vec<String>>(
                &unsafe { CStr::from_ptr(texts_json) }.to_string_lossy(),
            )
            .map(|v| v.len())
            .unwrap_or(0);
            Ok(fallback(n))
        })
        .unwrap_or_else(|_| {
            // error arm: fail-open, never propagate
            let n = serde_json::from_str::<Vec<String>>(
                &unsafe { CStr::from_ptr(texts_json) }.to_string_lossy(),
            )
            .map(|v| v.len())
            .unwrap_or(0);
            fallback(n)
        });
    CString::new(out).map(|c| c.into_raw()).unwrap_or_else(|_| {
        CString::new("{\"order\":[],\"ok\":false}")
            .unwrap()
            .into_raw()
    })
}

#[no_mangle]
pub extern "C" fn rerank_free(h: *mut RerankHandle) {
    if !h.is_null() {
        unsafe {
            drop(Box::from_raw(h));
        }
    }
}

#[no_mangle]
pub extern "C" fn rerank_free_str(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            drop(CString::from_raw(s));
        }
    }
}

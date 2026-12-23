//! Lexical index with TITLE AS ITS OWN FIELD, PASSAGE-LEVEL UNITS, and the
//! answer-bearing grader.
//!
//! D8: title is a real column with its own tokenized field and INDEPENDENT
//! WEIGHTING, so title-vs-body weight becomes a measurable tunable. That is
//! impossible on the live system, which has no title column at all.
//!
//! THE GRADER (G1) LIVES HERE ON PURPOSE. The scoring criterion sees the
//! RETURNED TEXT, not a list of ids -- so a node the system newly writes scores
//! as a hit, which `ras/score.py`'s id-rank criterion cannot do by construction.
//!
//! ---------------------------------------------------------------------------
//!  THE RETRIEVAL UNIT IS NOW THE PASSAGE, not the document, when
//! `passage_len > 0`. This was declared as a knob and never implemented, and
//! the omission was not cosmetic: with the answer buried at depth 400 in a
//! ~450-token document inside a corpus whose mean length is ~55, BM25's length
//! normalisation (b=0.75) scored the ONLY node that answers BELOW every short
//! distractor that does not. Measured: 0/300 with the answer node absent from
//! the top ten while ten identical-scoring distractors filled it.
//!
//! Passaging is the fix that matches the defect: it makes the denominator the
//! passage the answer is in, rather than the document it is lost in.
//! ---------------------------------------------------------------------------

use crate::node::Node;
use crate::store::{Result, Store};
use std::collections::HashMap;

// RM2 candidate-lane glue (default OFF; see lane_variant.rs / lane_clause.rs). A child module so it can read `postings` and `era`.
#[path = "index_rm2.rs"]
mod rm2_glue;

/// delta-write: idempotency key for (namespace, content).
fn content_key(namespace: &str, content_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(namespace.as_bytes());
    h.update(&[0u8]);
    h.update(content_hash);
    *h.finalize().as_bytes()
}

pub fn tokenize(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() > 2)
        .map(|t| t.to_string())
        .collect()
}

/// Capture identity participates in deduplication. Repeated words in distinct
/// turns are distinct evidence, including when they have the same speaker.
pub(crate) fn conversation_content_key(
    namespace: &str,
    hash: &[u8; 32],
    position: Option<&crate::turn_context::Position>,
) -> [u8; 32] {
    let base = content_key(namespace, hash);
    let Some(position) = position else {
        return base;
    };
    let mut h = blake3::Hasher::new();
    h.update(b"capture-content-v1\0");
    h.update(&base);
    h.update(&serde_json::to_vec(position).expect("position serialization"));
    *h.finalize().as_bytes()
}

/// Candidate provenance for one hybrid query. the "no silent candidate loss" instrument — what each
/// lane contributed, the union, and what truncation discarded. Diagnostic only.
#[derive(Debug, Clone)]
pub struct HybridTrace {
    pub lexical_ids: Vec<u64>,
    pub dense_ids: Vec<u64>,
    pub union_size: usize,
    pub overlap: usize,
    pub fused_emitted: usize,
    pub truncated_away: usize,
}

/// Weights, named and tunable rather than buried as literals in 2,197 lines of
/// bash. Defaults are a starting point to be MEASURED, not a claim.
#[derive(Debug, Clone, Copy)]
pub struct Weights {
    pub title: f64,
    pub body: f64,
    pub namespace: f64,
    pub k1: f64,
    pub b: f64,
    pub idf_floor: f64,
    /// THE TRUNCATION ARM. 0 = no truncation.
    pub truncate_tokens: usize,
    /// THE PASSAGE ARM. 0 = whole document as one unit (today's behaviour).
    /// >0 = split the body into passages of this many tokens; each passage is
    /// > its own scoring unit and carries the title and namespace as a header.
    pub passage_len: usize,
    /// THE ABSTENTION FLOOR. A candidate scoring below this is not emitted at
    /// all, so the system returns nothing rather than its least-bad guess.
    ///
    /// Added for the `absence` question family, where the answer
    /// genuinely is not in the store and the correct response is silence. This
    /// makes abstention a MEASURABLE, TUNABLE knob instead of a property nobody
    /// has a number for. 0.0 = never abstain, which is today's behaviour and
    /// scores zero on that family by construction.
    pub abstain_floor: f64,
    /// THE KURAMOTO PHASE-COUPLING WEIGHT. 0.0 = lane OFF (today's behaviour, bit-identical
    /// scores). > 0 = boost-only fusion, see `lane_kuramoto.rs`. Pre-registered ; VOTE-NEVER-
    /// DISPLACE holds: the factor is `1 + W * max(coupling, 0)`, never below 1.
    pub kuramoto: f64,
    /// THE PPR WEIGHT (lexical-kNN PageRank over the emitted pool). . 0.0 = lane OFF (bit-identical
    /// scores). > 0 = build a Jaccard-over-query-term-match-set kNN graph among the top `ppr_pool`
    /// BM25 candidates, run personalised power iteration seeded by BM25 share, and boost-only fuse:
    /// `score *= 1 + W * mass`. The factor is
    /// >= 1 (mass >= 0), so no candidate is ever removed or down-weighted.
    pub ppr: f64,
    /// kNN degree for the PPR pool graph (pre-registered grid {5,10,20}).
    pub ppr_k: usize,
    /// Pool size for the PPR lane (top-P BM25 parents). Fixed at 100 by the
    /// prereg; a knob only so an autopsy can vary it without a recompile.
    pub ppr_pool: usize,
    /// A1: min cosine for relations-seeded PPR adjacency. None = off (bit-identical to pre-A1
    /// builds).
    pub ppr_relations_min_cos: Option<f32>,
    /// A2: stored-edge pool EXPANSION factor. None = off (bit-identical). Some(f) = for each top-
    /// pool parent p and stored edge (p,n) with cos c, if n is unranked, append it with score
    /// score(p)*c*f. Targets DeepPoolLoss (gold rank ~426k > pool 100) which A1's in-pool rerank
    /// can never touch. VOTE-NEVER-DISPLACE: existing scores are never modified, only new
    /// candidates added.
    pub ppr_expand: Option<f64>,
    /// sibling-family emit dedup. 0.0 = OFF (bit-identical). > 0 = at pool build, each namespace
    /// family may occupy at most `sibfam` emit slots (1.0 = one). Attacks the sibling-swamp miss
    /// class (155/4000 on g2: near-identical same-ns rows fill slots 1..k, gold sits rank 7-19 in-
    /// pool).
    pub sibfam: f64,
    /// TAGPRIOR: score multiplier for units whose title ends in the gold tag "record" (x2) vs other
    /// generic tags (x0.5). Instrument arm: tests whether the title-tag axis carries inside-family
    /// signal at all. Off (0.0) = untouched path.
    pub tagprior: f64,
    /// SIBFAM falsifier: permute family keys (fixed seed 0x51BF) — if the
    /// permuted arm matches the armed arm, the lift rides order, not family.
    pub sibfam_shuffle: bool,
    /// THE MMR REDUNDANCY RE-RANK LANE, PORTED from the base tree (; base's KEEP verdict:
    /// +5.77pp CI [+5.04,+6.64], guards clean). false (default) = today's
    /// behaviour, bit-identical rankings and no build cost. true = after
    /// lexical sorting, the top-12 pool is re-ranked for slots 3-6 with
    /// Carbonell-Goldstein MMR (lambda 0.7 fixed prior, Jaccard token-set
    /// similarity, slots 1-2 locked, deterministic id tie-break).
    pub mmr: bool,
    /// MMR relevance/similarity tradeoff. FIXED PRIOR 0.7 — documented,
    /// not fitted; no grid, no tuning window, reads no golds.
    pub mmr_lambda: f64,
    /// MMR candidate pool width. The re-rank selects slots 3-6 from the
    /// lexical top-12 (or the whole ranking if shorter).
    pub mmr_pool: usize,
    /// THE NEED-PRIOR WEIGHT. 0.0 = lane OFF (today's behaviour, bit-identical scores). > 0 =
    /// boost-only fusion per `lane_prior.rs`: `unit_score *= 1 + λ·R` with R the FSRS
    /// retrievability of a planted memory state (gold recipe R ~= 0.9966, distractor recipe R ~=
    /// 0.2877 with a MORE recent last contact) — the factor is >= 1, so VOTE-NEVER-DISPLACE holds
    /// by construction. Unstamped (background) units keep a factor of EXACTLY 1.
    pub prior: f64,
    /// TEMPORAL RECENCY LANE: boost-only event-time recency, `score *= 1 + temporal * t`, t in
    /// (0,1] from valid_from age over a 90-day horizon. 0.0 = OFF (bit-identical).
    pub temporal: f64,
    /// SUPERSESSION BRIDGE LANE: when a unit and its declared lapsed ancestor BOTH make the
    /// candidate pool, the current (superseding) unit gets `score *= 1 + sbridge`. 0.0 = OFF (bit-
    /// identical). The ancestor is never demoted.
    pub sbridge: f64,
    /// THE I-27 TYPO LANE. true (default): a query token with ZERO postings is substituted by ALL
    /// its min-distance dictionary candidates (cap 4, contribution discount 0.5) so the rest of the
    /// query can disambiguate. false = pre-lane behaviour, bit-identical rankings: an exact miss
    /// contributes nothing. Disabled from the CLI with --no-typo-lane (the A/B arm-A flag). Base
    /// verdict: KEEP — +21.49pp on corrupted queries, bit-identical on clean (typo-
    /// clean-on/off both 0.72475 in g2/runs.jsonl), default-on there.
    pub typo_lane: bool,
    /// THE LEARNED QUERY-EXPANSION LANE. `None` (default) = lane OFF, bit-identical scores. `Some`
    /// = `grade --expand <table>` (or `--expand-shuffle <table>`, the registered falsifier) armed
    /// it: a query token with ZERO postings is substituted by its learned expansions (discount 0.5,
    /// cap 4, boost-only via accumulate) so the rest of the query disambiguate — the typo-lane
    /// pattern over a mined substitution table instead of an edit-distance dictionary.
    pub expand: Option<crate::lane_expand::ExpandKnobs>,
    /// THE SIBLING-BRIDGE LANE. 0.0 (default) = lane OFF, bit-identical scores. > 0 = the id-
    /// adjacent (+1/-1) same-namespace siblings of the top-A anchors (A=2 fixed by the prereg) get
    /// `score *= 1 + W`, boost-only: the siblings compete for slots below the locked top-2 lexical
    /// hits by boosted score. Rationale (offline sizing on /tmp/locomo-pools.jsonl): 294 of 610
    /// never-in-pool golds sit at id-distance 1 from a retrieved candidate in the SAME day-session
    /// namespace — the anchor retrieved the question-turn, the gold is the adjacent answer-turn. W
    /// < 0 REFUSED (vote displacement).
    pub sibbridge: f64,
    /// Shuffle control for the sibling-bridge lane (registered falsifier):
    /// bridge edges use a random same-namespace offset in 2..=8 (fixed seed
    /// 0xABD) instead of +1/-1. If the shuffled arm matches the armed arm,
    /// the lane rides structure noise, not adjacency.
    pub sibbridge_shuffle: bool,
    /// Sibling-adjacency distance. 1 = the banked KEEP (+1/-1 only); 2 = additionally arms +2/-2.
    /// Default 1.
    pub sibbridge_d: u32,
    /// max hits per namespace FAMILY (first 2 path segments) in a ranked slate. 0 = off (default,
    /// bit-identical).
    pub ns_fam_cap: usize,
    /// boost every scored unit sharing the top anchors' full namespace. 0.0 = off (bit-identical
    /// default).
    pub daybridge: f64,
    /// Daybridge falsifier: hash-map anchor ns to a different ns.
    pub daybridge_shuffle: bool,
    /// deictic date normalization lane. When the query carries an explicit absolute date (month
    /// name and/or 4-digit year), every scored unit whose ns maps (via the session-dates sidecar)
    /// to a date sharing ALL present parts (year always; month if present; day-number if present)
    /// gets `score *= 1.0 + w`. 0.0 = lane OFF, bit-identical default.
    pub datenorm: f64,
    /// Datenorm falsifier: permute the session-date assignment across all
    /// anchored sessions with a fixed seed (date multiset preserved).
    pub datenorm_shuffle: bool,
    /// score haircut for echo-phatic units — content <= 12 tokens, >= 0.6 of tokens present in the
    /// query, no digits/date tokens. Haircut `score *= 1 - w`, w clamped [0, 0.5]. 0.0 = lane OFF,
    /// bit-identical default.
    pub phatic: f64,
    /// Phatic falsifier: apply the haircut to a deterministic pseudo-random
    /// 1/16 slice of all scored units instead of the rule class.
    pub phatic_shuffle: bool,
    /// cross-session question-reflection penalty. overlap >= 0.8 of query tokens AND <= 2 novel
    /// tokens beyond the query => unit echoes the question, not an answer. score *= (1-w), w
    /// clamped [0, 0.5]. 0.0 = OFF, bit-identical.
    pub xdup: f64,
    /// XDUP falsifier: deterministic 1/16 id-hash slice.
    pub xdup_shuffle: bool,
    /// in-process judge rerank. Boost-only (1 + w*p) over the post-lane top-12 pool via the NATIVE
    /// judge (src/judge.rs JudgeContext: bm25 saturation, pool margin, native importance;
    /// lane_agreement constant 1.0 lexical-only, coherence 0 without a store report). Vote-never-
    /// displace. 0.0 = bit-identical.
    pub judge: f64,
    /// Judge falsifier: rotate the p vector one pool position before
    /// boosting (p multiset preserved, score association broken).
    pub judge_shuffle: bool,
    /// THE NAMESPACE-PRIOR LANE. Boost-only class prior: memory-class units get `score *=
    /// class_prior`; every other class (reference, derived, telemetry, unclassified) gets EXACTLY
    /// 1.0. 1.0 = lane OFF, bit-identical scores (asserted by test). Values < 1.0 are clamped to
    /// 1.0 at the application point — the lane can never displace a memory unit below its lexical
    /// rank, only lift. Evidence: 15-probe audit, 0/15 top-1, reference cards take every rank-1 by
    /// <2% relative score over the correct memory node at rank 2.
    pub class_prior: f64,
}

impl Default for Weights {
    fn default() -> Self {
        Weights {
            // PPR-RELATIONS REVERT: relations-seeded PPR measured a NO-OP by GRAPHLANE
            // A1/A0 (14:50 09-28, hours AFTER this default flipped ON at 08:25 09-28).
            ppr_relations_min_cos: None,
            ppr_expand: None,
            sibfam: 0.0,
            tagprior: 0.0,
            sibfam_shuffle: false,
            title: 3.0,
            body: 1.0,
            // NSZERO WIN promoted: tf_ns subsidy OFF. Paired n=4000 g2 k=6: MRR@10
            // +2.25pp, P@1 +1.82pp, CI excludes 0, cross-ns P@1 0.000->0.142. Old default 1.5 kept
            // for rollback via --nsw 1.5.
            namespace: 0.0,
            k1: 1.2,
            b: 0.001, // PORTED from V1 rank arm
            idf_floor: 0.05,
            truncate_tokens: 0,
            passage_len: 0,
            abstain_floor: 0.0,
            kuramoto: 0.0,
            ppr: 0.0,
            ppr_k: 10,
            ppr_pool: 100,
            mmr: true, // PORTED from V1
            mmr_lambda: 0.7,
            mmr_pool: 12,
            prior: 0.0,      // PORT: lane OFF by default
            temporal: 0.0,   // OFF by default
            sbridge: 0.0,    // OFF by default
            typo_lane: true, // PORT: KEEP +21.49pp corrupted, bit-identical clean
            expand: None,    // lane OFF by default (bit-identical)
            sibbridge: 0.0,  // lane OFF by default (bit-identical)
            ns_fam_cap: 0,   // OFF by default (bit-identical)
            sibbridge_shuffle: false,
            sibbridge_d: 1, // d=1 default; 2 arms +2/-2
            daybridge: 0.0, // off by default (bit-identical)
            daybridge_shuffle: false,
            // OFF by default (bit-identical).
            datenorm: 0.0,
            datenorm_shuffle: false,
            // OFF by default (bit-identical).
            phatic: 0.0,
            phatic_shuffle: false,
            // OFF by default (bit-identical).
            xdup: 0.0,
            xdup_shuffle: false,
            // OFF by default (bit-identical).
            judge: 0.0,
            judge_shuffle: false,
            // memory-class boost, boost-only (>= 1.0 refused below 1.0),
            // reference/derived/telemetry exactly 1.0. 1.05 clears the <2% rank-2 trails in the
            // 15-probe audit with headroom. 1.0 = bit-identical rollback.
            class_prior: 1.05,
        }
    }
}

// ---------------------------------------------------------------------------
// resident vector store with three runtime modes (env flags, read once).
//   legacy (default)  : Vec<(u64, Vec<f32>)>  == 295c0d8 behaviour
//   ENGRAM_ONECOPY=1  : ONE contiguous Vec<f32> + id array; row written straight
//                       from the Representation bytes (no per-row Vec, no temp
//                       Vec<f32>). Same values, same f64 accumulation order =>
//                       bit-identical cosines.
//   ENGRAM_F16=1      : contiguous binary16 (implies flat). LOSSY; parity is
//                       measured, not assumed.
//   ENGRAM_STREAM=1   : (store.rs / augmemdb.rs) streaming iterate + dir max id.
// ---------------------------------------------------------------------------
pub fn engram_flag(name: &str) -> bool {
    static CACHE: std::sync::OnceLock<std::collections::HashMap<&'static str, bool>> =
        std::sync::OnceLock::new();
    let m = CACHE.get_or_init(|| {
        let mut m = std::collections::HashMap::new();
        for k in ["ENGRAM_STREAM", "ENGRAM_ONECOPY", "ENGRAM_F16"] {
            m.insert(k, std::env::var(k).map(|v| v == "1").unwrap_or(false));
        }
        m
    });
    *m.get(name).unwrap_or(&false)
}

pub fn f32_to_f16_bits(x: f32) -> u16 {
    let b = x.to_bits();
    let sign = ((b >> 16) & 0x8000) as u16;
    let exp = ((b >> 23) & 0xff) as i32;
    let man = b & 0x007f_ffff;
    if exp == 0xff {
        return sign | 0x7c00 | if man != 0 { 0x0200 } else { 0 };
    }
    let e = exp - 127 + 15;
    if e >= 0x1f {
        return sign | 0x7c00;
    }
    if e <= 0 {
        if e < -10 {
            return sign;
        }
        let m = man | 0x0080_0000;
        let shift = (14 - e) as u32;
        let mut h = (m >> shift) as u16;
        let rem = m & ((1u32 << shift) - 1);
        let half = 1u32 << (shift - 1);
        if rem > half || (rem == half && (h & 1) == 1) {
            h += 1;
        }
        return sign | h;
    }
    let mut h = ((e as u32) << 10 | (man >> 13)) as u16;
    let rem = man & 0x1fff;
    if rem > 0x1000 || (rem == 0x1000 && (h & 1) == 1) {
        h += 1;
    }
    sign | h
}

pub fn f16_bits_to_f32(h: u16) -> f32 {
    let sign = ((h & 0x8000) as u32) << 16;
    let exp = ((h >> 10) & 0x1f) as u32;
    let man = (h & 0x03ff) as u32;
    let bits = if exp == 0 {
        if man == 0 {
            sign
        } else {
            let mut e = 127 - 15 + 1;
            let mut m = man;
            while m & 0x0400 == 0 {
                m <<= 1;
                e -= 1;
            }
            sign | ((e as u32) << 23) | ((m & 0x03ff) << 13)
        }
    } else if exp == 0x1f {
        sign | 0x7f80_0000 | (man << 13)
    } else {
        sign | ((exp + 127 - 15) << 23) | (man << 13)
    };
    f32::from_bits(bits)
}

fn f16_table() -> &'static [f32] {
    static T: std::sync::OnceLock<Vec<f32>> = std::sync::OnceLock::new();
    T.get_or_init(|| (0..=u16::MAX).map(f16_bits_to_f32).collect())
}

#[derive(Default)]
struct VecStore {
    legacy: Vec<(u64, Vec<f32>)>,
    ids: Vec<u64>,
    dim: usize,
    flat: Vec<f32>,
    flat16: Vec<u16>,
    is_flat: bool,
    is_f16: bool,
}

impl VecStore {
    fn new() -> Self {
        let f16 = engram_flag("ENGRAM_F16");
        VecStore {
            is_flat: f16 || engram_flag("ENGRAM_ONECOPY"),
            is_f16: f16,
            ..Default::default()
        }
    }
    fn mode_flat(&self) -> bool {
        self.is_flat
    }
    fn push(
        &mut self,
        id: u64,
        r: &crate::encode::Representation,
    ) -> std::result::Result<(), String> {
        if !self.mode_flat() {
            self.legacy.push((id, r.to_f32()));
            return Ok(());
        }
        let nf = r.bytes_len() / 4;
        if self.ids.is_empty() {
            self.dim = nf;
        } else if nf != self.dim {
            return Err(format!(
                "dense vector dim {} differs from index dim {} at node {}",
                nf, self.dim, id
            ));
        }
        self.ids.push(id);
        let f16 = self.is_f16;
        r.for_each_f32(|x| {
            if f16 {
                self.flat16.push(f32_to_f16_bits(x));
            } else {
                self.flat.push(x);
            }
        });
        Ok(())
    }
    /// pre-size the flat arrays from an upper bound (node row count) so a
    /// 2 GB Vec<f32> is allocated once instead of doubling (4 GB cap + copy).
    fn reserve_hint(&mut self, n_rows: usize, dim: usize) {
        if !self.mode_flat() || n_rows == 0 {
            return;
        }
        self.ids.reserve_exact(n_rows);
        if self.is_f16 {
            self.flat16.reserve_exact(n_rows * dim);
        } else {
            self.flat.reserve_exact(n_rows * dim);
        }
    }
    fn shrink(&mut self) {
        self.legacy.shrink_to_fit();
        self.ids.shrink_to_fit();
        self.flat.shrink_to_fit();
        self.flat16.shrink_to_fit();
    }
    fn len(&self) -> usize {
        if self.mode_flat() {
            self.ids.len()
        } else {
            self.legacy.len()
        }
    }
    fn id(&self, i: usize) -> u64 {
        if self.mode_flat() {
            self.ids[i]
        } else {
            self.legacy[i].0
        }
    }
    fn position_of(&self, id: u64) -> Option<usize> {
        (0..self.len()).find(|&i| self.id(i) == id)
    }
    /// W5-P5: dimension of row i (legacy rows carry their own length).
    /// L2 length of row i as f64 (for true cosine).
    fn row_len_f64(&self, i: usize) -> f64 {
        let row = self.row_f32(i);
        let mut acc = 0.0f64;
        for x in row {
            acc += (x as f64) * (x as f64);
        }
        acc.sqrt()
    }

    fn row_len(&self, i: usize) -> usize {
        if self.mode_flat() {
            self.dim
        } else {
            self.legacy[i].1.len()
        }
    }
    fn row_f32(&self, i: usize) -> Vec<f32> {
        if !self.mode_flat() {
            return self.legacy[i].1.clone();
        }
        if self.is_f16 {
            let t = f16_table();
            self.flat16[i * self.dim..(i + 1) * self.dim]
                .iter()
                .map(|&h| t[h as usize])
                .collect()
        } else {
            self.flat[i * self.dim..(i + 1) * self.dim].to_vec()
        }
    }
    /// Same accumulation as encode::cosine: f64 running sum over min(len), in order.
    fn dot(&self, i: usize, q: &[f32]) -> f64 {
        if !self.mode_flat() {
            return crate::encode::cosine(q, &self.legacy[i].1);
        }
        let mut dot = 0f64;
        if self.is_f16 {
            let row = &self.flat16[i * self.dim..(i + 1) * self.dim];
            let t = f16_table();
            for j in 0..row.len().min(q.len()) {
                dot += q[j] as f64 * t[row[j] as usize] as f64;
            }
        } else {
            let row = &self.flat[i * self.dim..(i + 1) * self.dim];
            for j in 0..row.len().min(q.len()) {
                dot += q[j] as f64 * row[j] as f64;
            }
        }
        dot
    }
}

struct Posting {
    unit: u32,
    tf_title: u32,
    tf_body: u32,
    tf_ns: u32,
}

/// NS-FAMILY id: FNV-1a of the first two namespace path segments, high 32 bits. Deterministic, no
/// table. The ONE definition used by both `build_selected` and `append_live_nodes`.
fn ns_family_id(namespace: &str) -> u32 {
    let fam: String = {
        let mut it = namespace.split('/');
        match (it.next(), it.next()) {
            (Some(a), Some(b)) => format!("{a}/{b}"),
            (Some(a), None) => a.to_string(),
            _ => namespace.to_string(),
        }
    };
    let mut h: u64 = 0xcbf29ce484222325;
    for b in fam.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (h >> 32) as u32
}

pub struct Index {
    /// Process-local snapshot identity; freshness state must never survive an index replacement.
    instance_id: u64,
    turn_graph: std::sync::Arc<crate::turn_context::Graph>,
    /// Sparse source-provided project labels for navigation candidate selection.
    navigation_projects: HashMap<u64, (String, String, u8)>,
    /// W3-P2: edge-seeded prior lane (`edges::Lane`); None = lane off.
    edge_lane: Option<crate::edges::Lane>,
    /// TWINDEDUP: member parent id -> cluster head id (from `Node.twin_of`).
    /// Empty on every store without twin links. Used ONLY by the
    /// SUBSTRATE_TWIN_COLLAPSE sub-flag at /query; ranking never reads it.
    twin_heads: HashMap<u64, u64>,
    /// parent row id -> family key (ns id as u64). First unit wins for multi-unit parents (g2: 1
    /// unit per parent).
    parent_family: HashMap<u64, u64>,
    title_tag_record: HashMap<u64, bool>,
    title_tag_generic: HashMap<u64, bool>,
    /// A1: stored relations edges (dense cosine) keyed (min_id,max_id).
    postings: HashMap<String, Vec<Posting>>,
    stored_edges: Option<std::collections::HashMap<(u64, u64), f32>>,
    /// unit -> (node id, unit length in weighted tokens)
    units: Vec<(u64, f64)>,
    /// TEMPORAL lane: per-unit event time (node.valid_from), aligned with `units` numbering. 0 =
    /// unknown/none.
    unit_valid_from: Vec<i64>,
    /// F4: node id -> event day (content "Date:" header else valid_from else created_at), built at
    /// index build for the session-day boost and parity scorer.
    node_event_days: std::collections::HashMap<u64, i64>,
    /// S2: per-ns df/idf over indexed bodies (build-once).
    s2_df_cache: crate::lanes_s2::S2DfCache,
    /// S2 v2: (stream,seq)->node id (live conversation rows).
    s2_seq_index: std::collections::HashMap<(String, u64), u64>,
    /// S2 v2: ns -> master ids ascending (= source order).
    s2_session_order: std::collections::HashMap<u32, Vec<u64>>,
    /// S2 v2: master -> (ns, position in source order).
    s2_session_pos: std::collections::HashMap<u64, (u32, usize)>,
    /// S2 v2: master -> generic session key (title before ':').
    s2_session_key: std::collections::HashMap<u64, String>,
    /// per-unit node importance (node.rs), aligned with `units` numbering; read by the in-process
    /// judge lane.
    unit_importance: Vec<f32>,
    /// SUPERSESSION BRIDGE: per-unit Derived replacement-unit -> predecessor-unit relation.
    /// Persisted pointers run the other way: old.superseded_by = replacement. Keyed by unit index
    /// for O(1) pool co-membership.
    unit_supersedes: std::collections::HashMap<u32, u32>,
    /// The temporal lane's deterministic "now" (build anchor; grade can pin).
    now_anchor: i64,
    // --- THE RERANK LANE, added
    // External offline-scorer candidate scores, store-external and read-only at
    // query time. `None` = lane absent = byte-identical stock slates. Set
    // alongside the expand sidecar, AFTER build, via `attach_rerank`.
    rerank: Option<crate::lane_rerank::RerankTable>,
    /// Pool-dump path (pass 1 of the two-pass rerank protocol): when set,
    /// `grade_set_gold_retrieval` writes each adjudicated item's top-20
    /// parent pool (ids + body text) for the external scorer. Read-only.
    pool_dump: Option<std::path::PathBuf>,

    /// SPEC 3.2: scored row id -> the id a retrieval REPORTS for it. Identity
    /// for a document, the parent for a chunk. Only populated for chunk rows,
    /// so a store with no chunks carries an empty map and costs nothing.
    ret_of: HashMap<u64, u64>,
    avg_len: f64,
    n_units: f64,
    n_docs: f64,

    // --- THE DENSE LANE, added with the encoder seam -------------
    /// `(scored row id, unit-norm vector)` for every indexed unit that carries a
    /// representation. Rows without one are simply absent, so a partially
    /// encoded store degrades to lexical-only rather than to wrong.
    vecs: VecStore,
    /// THE ERA THIS INDEX IS IN. `Some` once any vector has been seen. Two eras
    /// in one store is a build-time error, not a ranking curiosity -- see
    /// `build_with`.
    era: Option<crate::encode::EraId>,

    // --- THE KURAMOTO LANE, added ------------------------------
    // . `None` = lane absent: every score is bit-identical to a pre-lane binary. Attached AFTER
    // build via `attach_phases`, which refuses a unit-count mismatch, because a misaligned phase
    // table is silently wrong and that is worse than absent.
    phases: Option<crate::lane_kuramoto::Phases>,

    // --- THE NEED-PRIOR LANE, PORTED ---------------------------
    // Per-unit FSRS Per-unit FSRS retrievability R over a planted memory state, aligned with the
    // `units` numbering, converted from the node-keyed state sidecar at attach time
    // (`attach_prior`). `None` = lane absent: every score is bit-identical to a pre-lane binary.
    prior_boosts: Option<Vec<f64>>,

    // --- THE LEARNED QUERY-EXPANSION LANE --------------------
    // The mined substitution table, attached AFTER build via `attach_expand`. `None` = lane absent:
    // every score is bit-identical to a pre-lane binary. The table itself is query-time read-only
    // and store-external (sidecar file named explicitly at the CLI).
    expand_table: Option<crate::lane_expand::ExpandTable>,
    /// Wave 5 D8: co-episodic sibling expansion + temporal version graph. `None` or disabled =
    /// recall output is bit-identical to pre-wave behavior.
    temporal_events: Option<crate::temporal_events::TemporalEventGraph>,
    /// Live in-scope returnable parent IDs maintained identically across `build_selected` and
    /// `append_live_nodes` so D8 expansion cannot surface superseded, out-of-scope, or phantom IDs.
    live_parents: std::collections::HashSet<u64>,

    // --- THE MMR REDUNDANCY RE-RANK LANE, PORTED --------------
    // node id -> SORTED, DEDUPED token-id set (title + body + namespace tokens, the SAME
    // `tokenize()` tokens the lexical lane scores, interned to u32 ids for compactness). EMPTY
    // unless built with `w.mmr` -- a baseline build pays no build cost and its rankings are bit-
    // identical to a binary without the lane. Read-side Jaccard is computed by sorted-vec
    // intersection: deterministic, no hasher.
    mmr_tokens: HashMap<u64, Vec<u32>>,
    /// intern id -> token string (reverse of the MMR interning table), so query-time lanes can
    /// decode unit token ids.
    mmr_vocab: Vec<String>,

    // --- PER-UNIT NAMESPACE, for scoped gold-retrieval -------------------
    // `ns_names` interns the distinct namespaces; `ns_of_unit[i]` is the namespace of scoring unit
    // i. Scoped ranking skips out-of-scope units at postings time, so a scoped query costs about
    // what a global one over its haystack would.
    ns_names: Vec<String>,
    ns_of_unit: Vec<u32>,

    // --- NS-FAMILY CAP -------------------------
    /// node id -> interned FAMILY id, where family = first 2 namespace path
    /// segments ("library/gutenberg", "corpus/mdn", "theory/wordnet", ...).
    /// Built eagerly but only consulted when SUBSTRATE_NS_FAM_CAP > 0, so a
    /// flag-off query pays one HashMap lookup per returned hit and nothing
    /// else — rankings bit-identical to stock.
    fam_of_unit: HashMap<u64, u32>,
    /// ns-index -> (year, month, day) from the session-dates sidecar. Empty = lane inert (bit-
    /// identical).
    datenorm_dates: Vec<Option<(u16, u8, u8)>>,
    // --- PER-UNIT CLASS, for the namespace-prior lane ----------------------
    // `class_is_memory[i]` is true iff scoring unit i belongs to a `Class::Memory` node. The lane
    // is boost-only: memory units get `score *= class_prior` (>= 1.0), every other class gets
    // exactly 1.0 -- an unclassified unit can never be accidentally boosted. `class_prior: 1.0` =
    // bit-identical scores.
    class_is_memory: Vec<bool>,
    // --- LIVE APPEND ---------------------------------------------
    /// Exact running sum of unit lengths in unit order (the `total` local of
    /// build_selected), kept so `append_live_nodes` reproduces `avg_len`
    /// bit-for-bit instead of re-deriving it from a rounded mean.
    total_len: f64,
    /// The Weights the index was BUILT with (build-time knobs: mmr,
    /// passage_len, truncate_tokens, ppr_relations_min_cos). Append refuses
    /// unless it can apply exactly these.
    build_weights: Weights,
    /// Lazily materialised token -> mmr id map (the build's `mmr_intern`
    /// local). Built on the first append only, so a never-written index pays
    /// nothing; afterwards appends intern new tokens consistently.
    mmr_intern_cache: Option<HashMap<String, u32>>,
    /// Built by `build_scoped` (a tenant subset): live append is refused.
    scoped: bool,
    /// IDEMPOTENCY: blake3(namespace ++ 0x00 ++ content_hash) -> id of
    /// a live node with exactly that namespace and content. Lets POST /ingest
    /// answer a retried or replayed row with the id it already has instead of
    /// writing a duplicate. Ranking never reads it.
    content_keys: HashMap<[u8; 32], u64>,
    /// W5-P5 ANN: this index's view of the installed HNSW graph (graph
    /// position -> row map + uncovered rows), computed lazily on the first
    /// ANN query per graph generation. Never read with SUBSTRATE_ANN off.
    ann_cache: std::sync::Mutex<Option<std::sync::Arc<crate::ann::View>>>,
}

impl Index {
    pub(crate) fn instance_id(&self) -> u64 {
        self.instance_id
    }
    pub fn turn_graph(&self) -> std::sync::Arc<crate::turn_context::Graph> {
        std::sync::Arc::clone(&self.turn_graph)
    }
    pub fn build(store: &Store) -> Result<Self> {
        Self::build_with(store, Weights::default())
    }

    pub fn build_with(store: &Store, w: Weights) -> Result<Self> {
        Self::build_selected(store, w, None)
    }

    /// Build only the explicitly selected tenant/project population. Filtering
    /// precedes lexical statistics, dense candidacy and chunk-parent remapping.
    /// The caller must authorize the scope; this API does not authenticate it.
    pub fn build_scoped(
        store: &Store,
        w: Weights,
        scope: &crate::organization::Scope,
    ) -> Result<Self> {
        Self::build_selected(store, w, Some(scope))
    }

    fn build_selected(
        store: &Store,
        w: Weights,
        scope: Option<&crate::organization::Scope>,
    ) -> Result<Self> {
        let mut navigation_projects = HashMap::new();
        let mut turn_graph = crate::turn_context::Graph::default();
        let mut postings: HashMap<String, Vec<Posting>> = HashMap::new();
        let mut units: Vec<(u64, f64)> = Vec::new();
        let mut unit_valid_from: Vec<i64> = Vec::new();
        // per-unit importance, aligned.
        let mut unit_importance: Vec<f32> = Vec::new();
        let mut sbridge_edges: Vec<(u64, u64)> = Vec::new();
        let mut ret_of: HashMap<u64, u64> = HashMap::new();
        let mut node_event_days: std::collections::HashMap<u64, i64> =
            std::collections::HashMap::new();
        let mut s2_df_cache: crate::lanes_s2::S2DfCache = crate::lanes_s2::S2DfCache::new();
        let mut s2_seq_index: std::collections::HashMap<(String, u64), u64> =
            std::collections::HashMap::new();
        let mut s2_session_masters: std::collections::HashMap<u32, Vec<u64>> =
            std::collections::HashMap::new();
        let mut s2_session_keys: std::collections::HashMap<u64, String> =
            std::collections::HashMap::new();
        // A1-fix: edge live-set. ret_of only contains CHUNK ids (insert guarded by node.is_chunk()
        // below), but edge_writer_v2 keys rows by ANY live node id with a 768d representation, and
        // ppr_boost joins edges by return ids — on non-chunked stores (LME, g2) the chunk-only
        // live-set dropped EVERY stored edge as not-live. This set is the writer's key space: all
        // live node ids.
        let mut live_ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut total = 0f64;
        let mut n_docs = 0f64;
        let mut vecs: VecStore = VecStore::new();
        let mut era_err_msg: Option<String> = None;
        vecs.reserve_hint(store.node_row_count() as usize, 768);
        let mut era: Option<crate::encode::EraId> = None;
        let mut era_err: Option<crate::encode::EncodeError> = None;

        // ---- PASS 1: which parents are represented by chunks? -------------
        //
        // SPEC 3.2. When a document has been chunked at write, its chunks ARE
        // its representation and the parent must not also be indexed as a unit
        // of its own. Indexing both is not merely redundant: the parent's body
        // would be counted twice in every df, which reprices idf across the
        // whole index -- I7's repricing catastrophe reintroduced by accident
        // rather than by decision.
        //
        // Costs a second full scan of the store. Taken deliberately: the
        // alternative is buffering every node in memory to learn the same fact,
        // and the store is the cheap thing to read twice.
        let mut chunked_parents: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut selected_ids: std::collections::HashSet<u64> = std::collections::HashSet::new();
        // THE MMR LANE'S TOKEN SETS. One per unit, the union of the SAME title/body/ns tokens the
        // postings consume, interned to ids against a per-build interning table. Only built when
        // the arm asks for it (`w.mmr`): a baseline build skips the cost and the map stays empty,
        // which `rank` reads as "lane absent".
        let mut mmr_tokens: HashMap<u64, Vec<u32>> = HashMap::new();
        let mut mmr_intern: HashMap<String, u32> = HashMap::new();
        // reverse vocab, filled alongside the interning table so query-time lanes can decode token
        // ids.
        let mut mmr_vocab: Vec<String> = Vec::new();
        let mut ns_names: Vec<String> = Vec::new();
        let mut ns_intern: HashMap<String, u32> = HashMap::new();
        // NSFAMCAP build locals (declared next to the other intern tables)
        let mut fam_of_unit: HashMap<u64, u32> = HashMap::new();
        let mut ns_of_unit: Vec<u32> = Vec::new();
        let mut parent_family: HashMap<u64, u64> = HashMap::new();
        let mut twin_heads: HashMap<u64, u64> = HashMap::new();
        // TAGPRIOR: unit id -> true if its title's LAST token is "record".
        let mut title_tag_record: HashMap<u64, bool> = HashMap::new();
        let mut title_tag_generic: HashMap<u64, bool> = HashMap::new();
        let mut class_is_memory: Vec<bool> = Vec::new();
        let mut content_keys: HashMap<[u8; 32], u64> = HashMap::new();
        store.for_each_node(&mut |node: Node| {
            if scope.is_some() && node.organization.as_ref() != scope {
                return true;
            }
            if node.is_live() {
                if node.block.is_none() && !node.is_chunk() && node.parent.is_none() {
                    if let Some(nav) = &node.project_navigation {
                        navigation_projects.insert(
                            node.id,
                            (
                                nav.project().to_string(),
                                node.namespace.clone(),
                                nav.locator_mask(),
                            ),
                        );
                    }
                }
                if scope.is_some() {
                    selected_ids.insert(node.id);
                }
                if let Some(p) = node.parent {
                    chunked_parents.insert(p);
                }
            }
            true
        })?;

        // ---- PASS 2: build over the units that actually retrieve ----------
        if scope.is_some() && !chunked_parents.is_subset(&selected_ids) {
            return Err(crate::store::StoreError::Backend(
                "scoped chunk points to an absent, non-live or differently scoped parent".into(),
            ));
        }
        store.for_each_node(&mut |node: Node| {
            if scope.is_some() && node.organization.as_ref() != scope {
                return true;
            }
            if !node.is_live() {
                return true;
            }
            // W1-P1: core-block heads are header-injected, never recalled
            // (no duplicate evidence; /context unchanged by their existence).
            if node.block.is_some() {
                return true;
            }
            if !chunked_parents.contains(&node.id) {
                turn_graph.insert(&node);
            }
            // A1-fix: every live node id is a legal edge endpoint (matches edge_writer_v2's key
            // space). See live_ids declaration.
            live_ids.insert(node.id);
            content_keys
                .entry(conversation_content_key(
                    &node.namespace,
                    &node.content_hash,
                    node.conversation.as_ref(),
                ))
                .or_insert(node.id);
            // A chunked parent is a container, not a candidate. It is still stored, still returned,
            // still reachable by id -- it simply is not its own scoring unit, because its chunks
            // are. F4/S2: event day + df/idf + session key for EVERY live node BEFORE the chunked-
            // parent skip — chunked parents are exactly the session masters the session-day boost
            // needs.
            {
                let ev_day = crate::lanes_temporal::content_event_day(
                    &node.content,
                    if node.valid_from > 0 {
                        node.valid_from.div_euclid(86400)
                    } else {
                        node.created_at.div_euclid(86400)
                    },
                );
                node_event_days.insert(node.id, ev_day);
                let (_d, _sp, body) = crate::lanes_s2::s2_split_content(&node.content);
                s2_df_cache.observe(&node.namespace, body);
                if let Some(pos) = &node.conversation {
                    s2_seq_index
                        .entry((pos.stream.clone(), pos.sequence))
                        .or_insert(node.id);
                }
                if !node.is_chunk() {
                    let skey: String = match node.title.split_once(':') {
                        Some((seg, _)) => seg.trim().to_string(),
                        None => node.title.clone(),
                    };
                    s2_session_keys.insert(node.id, skey);
                    let ns_id = match ns_intern.get(&node.namespace) {
                        Some(id) => *id,
                        None => {
                            let id = ns_names.len() as u32;
                            ns_names.push(node.namespace.clone());
                            ns_intern.insert(node.namespace.clone(), id);
                            id
                        }
                    };
                    s2_session_masters.entry(ns_id).or_default().push(node.id);
                }
            }
            if chunked_parents.contains(&node.id) {
                return true;
            }
            if node.is_chunk() {
                ret_of.insert(node.id, node.return_id());
            }
            n_docs += 1.0;
            // Scoped gold-retrieval: intern this unit's namespace.
            let ns_id = match ns_intern.get(&node.namespace) {
                Some(id) => *id,
                None => {
                    let id = ns_names.len() as u32;
                    ns_names.push(node.namespace.clone());
                    ns_intern.insert(node.namespace.clone(), id);
                    id
                }
            };

            // THE MIXED-ERA REFUSAL. The live store carries 61,376 vectors from
            // two producers and nothing ever complained, because nothing could
            // tell them apart; the blend was only visible once a ledger
            // attributed them after the fact. Here the first vector fixes the
            // index's era and the second disagreeing one stops the build. An
            // index that answers in two geometries at once is worse than an
            // index that refuses to exist, because it is measurable and wrong
            // rather than absent and obvious.
            if let Some(r) = &node.representation {
                match era {
                    None => era = Some(r.era()),
                    Some(e) if e != r.era() => {
                        if era_err.is_none() {
                            era_err = Some(crate::encode::EncodeError::MixedEra {
                                found: r.era(),
                                expected: e,
                            });
                        }
                        return false;
                    }
                    _ => {}
                }
                if let Err(e) = vecs.push(node.id, r) {
                    if era_err_msg.is_none() {
                        era_err_msg = Some(e);
                    }
                    return false;
                }
            }
            let title_toks = tokenize(&node.title);
            if let Some(last) = title_toks.last() {
                let ls: String = last.clone();
                title_tag_record.insert(node.id, ls == "record");
                title_tag_generic.insert(
                    node.id,
                    matches!(
                        ls.as_str(),
                        "record"
                            | "log"
                            | "sheet"
                            | "entry"
                            | "file"
                            | "note"
                            | "report"
                            | "docket"
                    ),
                );
            }
            // NS-FAMILY intern: family = first 2 namespace path segments. Keyed by node id (a
            // parent may be chunked; its chunks share the namespace). Shared helper with
            // append_live_nodes so append == rebuild.
            fam_of_unit.insert(node.id, ns_family_id(&node.namespace));
            let ns_toks = tokenize(&node.namespace);

            // MANUAL TAGS RETRIEVE: a tag written through the public MCP tool must be findable by
            // the NORMAL lexical path, not only by tag_members. Tags index as title-weight tokens
            // of their node, so a tag query hits exactly like a title hit — same tokenizer, same
            // idf, no new lane. An unreadable tag table degrades to no tags rather than failing the
            // whole build: retrieval without tags is the status quo ante, not a regression hiding
            // behind an error.
            let tag_toks: Vec<String> = crate::tagsfiles::tags_of_node(store, node.id)
                .unwrap_or_default()
                .iter()
                .flat_map(|t| tokenize(t))
                .collect();

            // TRUNCATION acts here, at index time, which is where the real
            // defect lives -- the encoder never sees the tail of a long
            // document, so no ranking change can recover it.
            let body: Vec<String> = tokenize(&node.content);
            let body: Vec<String> = if w.truncate_tokens > 0 {
                body.into_iter().take(w.truncate_tokens).collect()
            } else {
                body
            };

            let chunks: Vec<&[String]> = if w.passage_len > 0 {
                body.chunks(w.passage_len).collect()
            } else {
                vec![&body[..]]
            };

            for chunk in chunks {
                let mut per: HashMap<&str, (u32, u32, u32)> = HashMap::new();
                for t in &title_toks {
                    per.entry(t.as_str()).or_default().0 += 1;
                }
                // Tags count in the TITLE field: a tag match ranks like a title
                // match (see tag_toks note above), inside the same per-chunk
                // field-weight structure — no separate lane, no new weights.
                for t in &tag_toks {
                    per.entry(t.as_str()).or_default().0 += 1;
                }
                for t in chunk {
                    per.entry(t.as_str()).or_default().1 += 1;
                }
                for t in &ns_toks {
                    per.entry(t.as_str()).or_default().2 += 1;
                }
                let dl = per
                    .values()
                    .map(|(a, b, c)| (a + b + c) as f64)
                    .sum::<f64>();
                let uid = units.len() as u32;
                units.push((node.id, dl));
                // native per-node importance, aligned with `units` numbering for the judge lane.
                unit_importance.push(node.importance);
                ns_of_unit.push(ns_id);
                parent_family.entry(node.id).or_insert(ns_id as u64);
                if let Some(h) = node.twin_of {
                    twin_heads.insert(node.id, h);
                }
                unit_valid_from.push(node.valid_from);
                // SUPERSESSION capture: predecessor -> its replacement's unit
                // slot resolved AFTER the loop (ids not final mid-push).
                if let Some(sb) = node.superseded_by {
                    sbridge_edges.push((node.id, sb));
                }
                // NAMESPACE-PRIOR lane: record the unit's class side. Filled
                // only from the node's OWN class field — never inferred from
                // namespace text, so an unclassified node can never be
                // accidentally boosted (it gets the neutral 1.0).
                class_is_memory.push(node.class == crate::node::Class::Memory);
                total += dl;
                // MMR token set: the SAME tokens the postings consume, as a
                // deduped sorted id set (prereg: title+body+ns, no idf
                // weighting inside the similarity). Arm-gated.
                if w.mmr {
                    let mut toks: Vec<u32> = per
                        .keys()
                        .map(|t| {
                            let n = mmr_intern.len() as u32;
                            let id = *mmr_intern.entry(t.to_string()).or_insert(n);
                            // keep the reverse map in lockstep with interning (id == push
                            // position).
                            if id as usize == mmr_vocab.len() {
                                mmr_vocab.push(t.to_string());
                            }
                            id
                        })
                        .collect();
                    toks.sort_unstable();
                    toks.dedup();
                    mmr_tokens.insert(node.id, toks);
                }
                for (tok, (a, b, c)) in per {
                    postings.entry(tok.to_string()).or_default().push(Posting {
                        unit: uid,
                        tf_title: a,
                        tf_body: b,
                        tf_ns: c,
                    });
                }
            }
            true
        })?;
        if let Some(e) = era_err {
            return Err(e.into());
        }
        if let Some(m) = era_err_msg {
            return Err(crate::store::StoreError::Backend(m));
        }
        vecs.shrink();
        let n_units = units.len() as f64;
        // SUPERSESSION resolve: node ids -> unit indices once, then the
        // per-unit edge map (superseder unit -> ancestor unit). Edges whose
        // endpoints are not both units are dropped loudly by absence
        // (unresolvable edge = no bridge, same as no edge).
        let mut id2unit: std::collections::HashMap<u64, u32> =
            std::collections::HashMap::with_capacity(units.len());
        for (ui, (nid, _)) in units.iter().enumerate() {
            id2unit.insert(*nid, ui as u32);
        }
        let mut unit_supersedes: std::collections::HashMap<u32, u32> =
            std::collections::HashMap::new();
        for (older, newer) in &sbridge_edges {
            if let (Some(&nu), Some(&ou)) = (id2unit.get(newer), id2unit.get(older)) {
                unit_supersedes.insert(nu, ou);
            }
        }
        // A1: load stored relations edges when the knob is armed. Reads only ids in THIS store
        // (both endpoints live), keyed (min_id, max_id), cos >= threshold.
        let stored_edges = match w.ppr_relations_min_cos {
            Some(min_cos) => {
                // A1-fix: was ret_of.keys() — chunk ids only, so non-chunked stores (LME, g2)
                // dropped every stored edge.
                let live = live_ids;
                let mut m: std::collections::HashMap<(u64, u64), f32> =
                    std::collections::HashMap::new();
                // A1-diag: count every drop reason so "edges never loaded" is distinguishable from
                // "loaded but inert".
                let (mut n_rows, mut n_badfmt, mut n_notlive, mut n_kept) =
                    (0u64, 0u64, 0u64, 0u64);
                let _ = store.for_each_raw("relations", &mut |k, v| {
                    n_rows += 1;
                    if k.len() != 16 || v.len() != 4 {
                        n_badfmt += 1;
                        return true;
                    }
                    let a = u64::from_be_bytes(k[0..8].try_into().unwrap());
                    let b = u64::from_be_bytes(k[8..16].try_into().unwrap());
                    if !live.contains(&a) || !live.contains(&b) || a == b {
                        n_notlive += 1;
                        return true;
                    }
                    let cos = f32::from_be_bytes(v[0..4].try_into().unwrap());
                    if cos >= min_cos {
                        let key = if a < b { (a, b) } else { (b, a) };
                        n_kept += 1;
                        m.entry(key)
                            .and_modify(|e: &mut f32| {
                                if cos > *e {
                                    *e = cos;
                                }
                            })
                            .or_insert(cos);
                    }
                    true
                });
                eprintln!(
                    "index: relations load: rows={} badfmt={} notlive={} kept={} (live-set {})",
                    n_rows,
                    n_badfmt,
                    n_notlive,
                    n_kept,
                    live.len()
                );
                Some(m)
            }
            None => None,
        };
        // W3-P2 EDGE-SEEDED PRIOR LANE: loaded only with SUBSTRATE_EDGES_LANE=1.
        // Unset/0: None, and the fusion never looks at it (bit-identical).
        let edge_lane = if crate::edges::lane_enabled() {
            let members: std::collections::HashSet<u64> = units
                .iter()
                .map(|(n, _)| ret_of.get(n).copied().unwrap_or(*n))
                .collect();
            crate::edges::Lane::load_if_enabled(store, &members)
        } else {
            None
        };
        // S2 v2: order masters per ns (ascending id == source order) and build master -> (ns, pos).
        for masters in s2_session_masters.values_mut() {
            masters.sort_unstable();
            masters.dedup();
        }
        let mut s2_session_pos: std::collections::HashMap<u64, (u32, usize)> =
            std::collections::HashMap::new();
        for (ns_id, masters) in s2_session_masters.iter() {
            for (pos, m) in masters.iter().enumerate() {
                s2_session_pos.insert(*m, (*ns_id, pos));
            }
        }
        let s2_session_order: std::collections::HashMap<u32, Vec<u64>> = s2_session_masters;
        let live_parents: std::collections::HashSet<u64> = units
            .iter()
            .map(|(n, _)| ret_of.get(n).copied().unwrap_or(*n))
            .collect();
        static NEXT_INDEX_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Ok(Index {
            instance_id: NEXT_INDEX_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            navigation_projects,
            turn_graph: std::sync::Arc::new(turn_graph),
            edge_lane,
            postings,
            stored_edges,
            units,
            unit_valid_from,
            node_event_days,
            s2_df_cache,
            s2_seq_index,
            s2_session_order,
            s2_session_pos,
            s2_session_key: s2_session_keys,
            unit_importance,
            unit_supersedes,
            now_anchor: NOW_ANCHOR_DEFAULT,
            ret_of,
            avg_len: if n_units > 0.0 { total / n_units } else { 1.0 },
            n_units,
            n_docs,
            vecs,
            era,
            phases: None,
            prior_boosts: None,
            expand_table: None,
            temporal_events: None,
            live_parents,
            rerank: None,
            pool_dump: None,
            mmr_tokens,
            // reverse intern vocab for query-time token decoding (echo-phatic rule). Unused when
            // the lane is off.
            mmr_vocab,
            ns_names,
            ns_of_unit,
            parent_family,
            fam_of_unit,
            twin_heads,
            title_tag_record,
            title_tag_generic,
            // starts empty (lane inert); armed by attach_datenorm_table() from main.rs when
            // --datenorm-table is given.
            datenorm_dates: Vec::new(),
            class_is_memory,
            total_len: total,
            build_weights: w,
            mmr_intern_cache: None,
            scoped: scope.is_some(),
            content_keys,
            ann_cache: std::sync::Mutex::new(None),
        })
    }

    /// LIVE APPEND. Adds freshly committed nodes to a SERVED index
    /// without a rebuild, producing exactly the state `build_selected(store,
    /// build_weights, None)` would produce over the store that now holds them
    /// (proof: `live_append_equals_full_rebuild` test — scores bit-identical).
    ///
    /// That equality holds because the nodes appended have ids ABOVE every
    /// existing node (they are minted after the build), and the build walks
    /// nodes in id order: a rebuild would assign them the very next unit
    /// numbers, push one posting per (token, unit) at the END of each list,
    /// and add their lengths to the running total in the same order.
    ///
    /// REFUSES (returns Err, caller falls back to the normal rebuild-on-drift)
    /// rather than approximating when any of these hold, because each one
    /// would make an append differ from a rebuild:
    ///  * a scoped index, or an attached unit-aligned sidecar (phases, prior,
    ///    datenorm) or rerank/expand table, or a passage/truncate build knob;
    ///  * a node id not above every existing unit id;
    ///  * a chunk, a node with chunks, a superseded/superseding or twin-linked
    ///    node, or a non-live node (none of which live ingest writes);
    ///  * a representation from a different era, or a different dim.
    /// Highest indexed unit ID; tail catch-up never rewrites existing units.
    pub(crate) fn max_unit_id(&self) -> u64 {
        self.units.last().map(|u| u.0).unwrap_or(0)
    }

    pub fn append_live_nodes(&mut self, nodes: &[Node]) -> std::result::Result<usize, String> {
        let w = self.build_weights;
        if self.scoped {
            return Err("scoped index; append refused".into());
        }
        if w.passage_len > 0 || w.truncate_tokens > 0 || w.ppr_relations_min_cos.is_some() {
            return Err("index built with passage/truncate/relations knobs; append refused".into());
        }
        if self.phases.is_some()
            || self.prior_boosts.is_some()
            || self.expand_table.is_some()
            || self.rerank.is_some()
            || !self.datenorm_dates.is_empty()
        {
            return Err("index has attached unit-aligned sidecars; append refused".into());
        }
        let max_existing = self.units.last().map(|u| u.0).unwrap_or(0);
        let mut prev = max_existing;
        for n in nodes {
            if n.id <= prev {
                return Err(format!(
                    "node {} not above the index's max id {}",
                    n.id, prev
                ));
            }
            prev = n.id;
            if !n.is_live() || n.is_chunk() || n.parent.is_some() || n.block.is_some() {
                return Err(format!("node {} is not a live unchunked document", n.id));
            }
            if n.superseded_by.is_some() || n.twin_of.is_some() {
                return Err(format!("node {} carries supersession/twin links", n.id));
            }
            if let Some(r) = &n.representation {
                if let Some(e) = self.era {
                    if r.era() != e {
                        return Err(format!("node {} era {} != index era {}", n.id, r.era(), e));
                    }
                }
            }
        }
        if w.mmr && self.mmr_intern_cache.is_none() {
            let mut m = HashMap::with_capacity(self.mmr_vocab.len());
            for (i, t) in self.mmr_vocab.iter().enumerate() {
                m.insert(t.clone(), i as u32);
            }
            self.mmr_intern_cache = Some(m);
        }
        let mut ns_intern: HashMap<String, u32> = HashMap::new();
        for n in nodes {
            if !ns_intern.contains_key(&n.namespace) {
                if let Some(i) = self.ns_names.iter().position(|x| x == &n.namespace) {
                    ns_intern.insert(n.namespace.clone(), i as u32);
                }
            }
        }
        for node in nodes {
            std::sync::Arc::make_mut(&mut self.turn_graph).insert(node);
            if let Some(nav) = &node.project_navigation {
                self.navigation_projects.insert(
                    node.id,
                    (
                        nav.project().to_string(),
                        node.namespace.clone(),
                        nav.locator_mask(),
                    ),
                );
            }
            self.content_keys
                .entry(conversation_content_key(
                    &node.namespace,
                    &node.content_hash,
                    node.conversation.as_ref(),
                ))
                .or_insert(node.id);
            // ---- MUST MIRROR build_selected PASS 2, statement for statement.
            self.n_docs += 1.0;
            let ns_id = match ns_intern.get(&node.namespace) {
                Some(id) => *id,
                None => {
                    let id = self.ns_names.len() as u32;
                    self.ns_names.push(node.namespace.clone());
                    ns_intern.insert(node.namespace.clone(), id);
                    id
                }
            };
            if let Some(r) = &node.representation {
                if self.era.is_none() {
                    self.era = Some(r.era());
                }
                self.vecs.push(node.id, r)?;
            }
            let title_toks = tokenize(&node.title);
            if let Some(last) = title_toks.last() {
                let ls: String = last.clone();
                self.title_tag_record.insert(node.id, ls == "record");
                self.title_tag_generic.insert(
                    node.id,
                    matches!(
                        ls.as_str(),
                        "record"
                            | "log"
                            | "sheet"
                            | "entry"
                            | "file"
                            | "note"
                            | "report"
                            | "docket"
                    ),
                );
            }
            // NS-FAMILY intern: same helper as the full build (append == rebuild).
            self.fam_of_unit
                .insert(node.id, ns_family_id(&node.namespace));
            let ns_toks = tokenize(&node.namespace);
            // A just-minted node has no tag rows (tags are written via a separate tool
            // that needs the id first), so the build's tag tokens are empty.
            let tag_toks: Vec<String> = Vec::new();
            let body: Vec<String> = tokenize(&node.content);
            let chunk: &[String] = &body[..];
            let mut per: HashMap<&str, (u32, u32, u32)> = HashMap::new();
            for t in &title_toks {
                per.entry(t.as_str()).or_default().0 += 1;
            }
            for t in &tag_toks {
                per.entry(t.as_str()).or_default().0 += 1;
            }
            for t in chunk {
                per.entry(t.as_str()).or_default().1 += 1;
            }
            for t in &ns_toks {
                per.entry(t.as_str()).or_default().2 += 1;
            }
            let dl = per
                .values()
                .map(|(a, b, c)| (a + b + c) as f64)
                .sum::<f64>();
            let uid = self.units.len() as u32;
            self.units.push((node.id, dl));
            self.live_parents.insert(node.id);
            self.unit_importance.push(node.importance);
            self.ns_of_unit.push(ns_id);
            self.parent_family.entry(node.id).or_insert(ns_id as u64);
            self.unit_valid_from.push(node.valid_from);
            self.class_is_memory
                .push(node.class == crate::node::Class::Memory);
            self.total_len += dl;
            if w.mmr {
                let intern = self.mmr_intern_cache.as_mut().expect("built above");
                let mut toks: Vec<u32> = per
                    .keys()
                    .map(|t| {
                        let n = intern.len() as u32;
                        let id = *intern.entry(t.to_string()).or_insert(n);
                        if id as usize == self.mmr_vocab.len() {
                            self.mmr_vocab.push(t.to_string());
                        }
                        id
                    })
                    .collect();
                toks.sort_unstable();
                toks.dedup();
                self.mmr_tokens.insert(node.id, toks);
            }
            for (tok, (a, b, c)) in per {
                self.postings
                    .entry(tok.to_string())
                    .or_default()
                    .push(Posting {
                        unit: uid,
                        tf_title: a,
                        tf_body: b,
                        tf_ns: c,
                    });
            }
        }
        self.n_units = self.units.len() as f64;
        self.avg_len = if self.n_units > 0.0 {
            self.total_len / self.n_units
        } else {
            1.0
        };
        Ok(nodes.len())
    }

    /// delta-write: id of a live node with exactly this namespace + content, if any.
    pub fn existing_id_for(&self, namespace: &str, content: &str) -> Option<u64> {
        self.existing_conversation_id_for(namespace, content, None)
    }
    pub fn existing_conversation_id_for(
        &self,
        namespace: &str,
        content: &str,
        position: Option<&crate::turn_context::Position>,
    ) -> Option<u64> {
        let h = *blake3::hash(content.as_bytes()).as_bytes();
        self.content_keys
            .get(&conversation_content_key(namespace, &h, position))
            .copied()
    }

    /// delta-write: true when the first append will need the MMR intern map
    /// (built off the write lock by the caller: see `mmr_intern_snapshot`).
    pub fn needs_mmr_intern(&self) -> bool {
        self.build_weights.mmr && self.mmr_intern_cache.is_none()
    }

    /// delta-write: token -> id map of the MMR vocab, built under a READ lock so
    /// queries keep running; installed with `install_mmr_intern`.
    pub fn mmr_intern_snapshot(&self) -> HashMap<String, u32> {
        let mut m = HashMap::with_capacity(self.mmr_vocab.len());
        for (i, t) in self.mmr_vocab.iter().enumerate() {
            m.insert(t.clone(), i as u32);
        }
        m
    }

    /// Install a snapshot from `mmr_intern_snapshot`; refused if the vocab
    /// moved since (then the append builds its own under the write lock).
    pub fn install_mmr_intern(&mut self, m: HashMap<String, u32>) -> bool {
        if self.mmr_intern_cache.is_none() && m.len() == self.mmr_vocab.len() {
            self.mmr_intern_cache = Some(m);
            return true;
        }
        false
    }

    /// How many scored rows are chunks. Zero on an unchunked store.
    pub fn n_chunk_rows(&self) -> u64 {
        self.ret_of.len() as u64
    }

    /// arm the date-normalization lane from a session-dates sidecar (`ns<TAB>YYYY-MM-DD` per line).
    /// Unknown ns are left None (never boosted). Malformed dates are skipped loudly to stderr. With
    /// `shuffle`, the date VALUES are permuted across all anchored namespaces with a fixed seed
    /// (0xDA7E5EED, deterministic splitmix) — the falsifier: same multiset of dates, broken
    /// ns->date association.
    pub fn attach_datenorm_table(
        &mut self,
        path: &std::path::Path,
        shuffle: bool,
    ) -> std::io::Result<usize> {
        const MAX_DATENORM_BYTES: u64 = 16 * 1024 * 1024;
        use std::io::Read;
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
                        "datenorm table path must not traverse symlinks",
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            }
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let pm = std::fs::symlink_metadata(parent)?;
            if pm.file_type().is_symlink() || !pm.file_type().is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "datenorm table parent must not be a symlink",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(parent)?;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "datenorm table is not a regular file",
            ));
        }
        if meta.len() > MAX_DATENORM_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "datenorm table exceeds byte cap",
            ));
        }
        let mut text = String::new();
        file.take(MAX_DATENORM_BYTES.saturating_add(1))
            .read_to_string(&mut text)?;
        if text.len() as u64 > MAX_DATENORM_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "datenorm table exceeds byte cap",
            ));
        }
        let by_ns: std::collections::HashMap<String, (u16, u8, u8)> = text
            .lines()
            .filter_map(|l| {
                let l = l.trim();
                if l.is_empty() || l.starts_with('#') {
                    return None;
                }
                let mut it = l.split('\t');
                let ns = it.next()?.trim().to_string();
                let d = it.next()?.trim();
                let mut dp = d.split('-');
                let y: u16 = dp.next()?.parse().ok()?;
                let m: u8 = dp.next()?.parse().ok()?;
                let day: u8 = dp.next()?.parse().ok()?;
                if !(1..=12).contains(&m) || !(1..=31).contains(&day) {
                    eprintln!("datenorm: bad date for {ns}: {d}");
                    return None;
                }
                Some((ns, (y, m, day)))
            })
            .collect();
        let mut dates: Vec<Option<(u16, u8, u8)>> = vec![None; self.ns_names.len()];
        if shuffle {
            // Deterministic Fisher-Yates over the Some values, seed fixed.
            let mut vals: Vec<(u16, u8, u8)> = by_ns.values().copied().collect();
            vals.sort();
            let mut keys: Vec<String> = by_ns.keys().cloned().collect();
            keys.sort();
            let mut state: u64 = 0xDA7E_5EED;
            let mut next = || {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                state ^= state >> 33;
                state
            };
            // permute positions
            for i in (1..vals.len()).rev() {
                let j = (next() % (i as u64 + 1)) as usize;
                vals.swap(i, j);
            }
            for (k, key) in keys.iter().enumerate() {
                if let Some(nsi) = self.ns_names.iter().position(|n| n == key) {
                    dates[nsi] = Some(vals[k]);
                }
            }
        } else {
            for (ns, d) in &by_ns {
                if let Some(nsi) = self.ns_names.iter().position(|n| n == ns) {
                    dates[nsi] = Some(*d);
                }
            }
        }
        let n = dates.iter().filter(|d| d.is_some()).count();
        self.datenorm_dates = dates;
        Ok(n)
    }

    /// THE KURAMOTO LANE'S ATTACHMENT. Refuses a unit-count mismatch rather
    /// than score against misaligned phases — a phase table built over a
    /// different unit numbering would be silently wrong, which is worse than
    /// absent. Returns the phase-table term count on success.
    pub fn attach_phases(
        &mut self,
        phases: crate::lane_kuramoto::Phases,
    ) -> std::result::Result<usize, String> {
        if (phases.n_units() as f64) != self.n_units {
            return Err(format!(
                "kuramoto phase table has {} units but the index has {} -- \
                 rebuilt store or different passage/truncate knobs; refusing",
                phases.n_units(),
                self.n_units
            ));
        }
        let n = phases.n_terms();
        self.phases = Some(phases);
        Ok(n)
    }

    /// THE NEED-PRIOR LANE'S ATTACHMENT. Converts the node-keyed planted states into a per-unit
    /// BOOST table (FSRS retrievability R) aligned with the index's own unit numbering. An
    /// unstamped BACKGROUND node is legitimate (`Params::prior`'s `None`: neutral, not penalised)
    /// and gets a boost of exactly 1.0; the refusal that remains is the empty-table guard below.
    /// Returns the number of stamped units on success.
    pub fn attach_prior(
        &mut self,
        states: crate::lane_prior::PriorStates,
    ) -> std::result::Result<usize, String> {
        if states.states.is_empty() {
            return Err("prior state table is empty — nothing planted".into());
        }
        let by_node: std::collections::HashMap<u64, f64> = states
            .states
            .iter()
            .map(|(nid, s, _d, last)| {
                (
                    *nid,
                    crate::lane_prior::retrievability(
                        *s,
                        (crate::lane_prior::NOW_REF - last) as f64 / 86_400.0,
                    ),
                )
            })
            .collect();
        let mut boosts: Vec<f64> = Vec::with_capacity(self.units.len());
        let mut n_stamped = 0usize;
        for (nid, _) in &self.units {
            match by_node.get(nid) {
                Some(b) => {
                    boosts.push(*b);
                    n_stamped += 1;
                }
                None => boosts.push(1.0), // background: neutral, never penalised
            }
        }
        let _ = boosts.len();
        self.prior_boosts = Some(boosts);
        Ok(n_stamped)
    }

    /// THE LEARNED QUERY-EXPANSION LANE'S ATTACHMENT. The mined substitution table is store-
    /// external and read-only at query time; attaching is a pure swap. The ONLY guard is the empty-
    /// table refusal in `ExpandTable::load`, so this cannot fail on a loaded table — it returns the
    /// pair/key counts for the CLI's arming line.
    pub fn attach_expand(&mut self, table: crate::lane_expand::ExpandTable) -> (usize, usize) {
        let counts = (table.n_pairs(), table.n_keys());
        self.expand_table = Some(table);
        counts
    }

    /// Attach a Wave 5 D8 temporal-event & co-episodic sibling graph (`None`/disabled -> bit-identical).
    pub fn attach_temporal_events(&mut self, graph: crate::temporal_events::TemporalEventGraph) {
        self.temporal_events = Some(graph);
    }

    pub fn temporal_events(&self) -> Option<&crate::temporal_events::TemporalEventGraph> {
        self.temporal_events.as_ref()
    }

    /// THE RERANK LANE'S ATTACHMENT. Pure swap of the sidecar table + optional pool-dump path. No
    /// guard needed beyond `RerankTable::load`'s own refusals (empty/malformed/ out-of-[0,1] scores
    /// all refuse at load time).
    pub fn attach_rerank(
        &mut self,
        table: crate::lane_rerank::RerankTable,
        pool_dump: Option<std::path::PathBuf>,
    ) -> usize {
        let n = table.n_rows;
        self.rerank = Some(table);
        self.pool_dump = pool_dump;
        n
    }

    /// Accumulate BM25 contributions of one posting list into unit_scores.
    /// `discount` scales the contribution (typo-lane candidates use 0.5).
    /// Ported from the base engine for the I-27 typo lane.
    fn accumulate(
        &self,
        plist: &[Posting],
        unit_scores: &mut HashMap<u32, f64>,
        w: Weights,
        discount: f64,
        scope: Option<&std::collections::HashSet<u32>>,
    ) {
        let df = plist.len() as f64;
        let idf = (((self.n_units - df).max(0.0) + 0.5) / (df + 0.5) + 1.0).ln();
        if idf < w.idf_floor {
            return;
        }
        for p in plist {
            if let Some(sc) = scope {
                if !sc.contains(&self.ns_of_unit[p.unit as usize]) {
                    continue;
                }
            }
            let tf = w.title * p.tf_title as f64
                + w.body * p.tf_body as f64
                + w.namespace * p.tf_ns as f64;
            if tf <= 0.0 {
                continue;
            }
            let dl = self.units.get(p.unit as usize).map(|u| u.1).unwrap_or(1.0);
            let denom = tf + w.k1 * (1.0 - w.b + w.b * dl / self.avg_len.max(1e-9));
            *unit_scores.entry(p.unit).or_insert(0.0) +=
                discount * idf * (tf * (w.k1 + 1.0)) / denom.max(1e-9);
        }
    }

    /// All dictionary candidates at MINIMAL edit distance, capped at `cap`, ranked (distance, idf
    /// desc, lexical). I-27, ported from base.
    pub fn correct_candidates(&self, tok: &str, cap: usize) -> Vec<String> {
        if self.postings.contains_key(tok) {
            return vec![tok.to_string()];
        }
        let max_d = if tok.chars().count() >= 7 { 2 } else { 1 };
        let mut scored: Vec<(usize, f64, String)> = Vec::new();
        for (term, plist) in self.postings.iter() {
            if term.chars().count().abs_diff(tok.chars().count()) > max_d {
                continue;
            }
            if edit_distance_at_most(tok, term, max_d) {
                let dist = (1..=max_d)
                    .find(|d| edit_distance_at_most(tok, term, *d))
                    .unwrap_or(max_d);
                let df = plist.len() as f64;
                let idf = (((self.n_units - df).max(0.0) + 0.5) / (df + 0.5) + 1.0).ln();
                scored.push((dist, idf, term.clone()));
            }
        }
        scored.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.total_cmp(&a.1)).then(a.2.cmp(&b.2)));
        let min_d = scored.first().map(|(d, _, _)| *d);
        scored
            .into_iter()
            .filter(|(d, _, _)| Some(*d) == min_d)
            .take(cap)
            .map(|(_, _, t)| t)
            .collect()
    }

    /// Number of indexed units whose postings contain `tok` (0 = out of vocabulary).
    pub fn term_df(&self, tok: &str) -> usize {
        self.postings.get(tok).map(|p| p.len()).unwrap_or(0)
    }
    pub fn n_docs(&self) -> u64 {
        self.n_docs as u64
    }
    pub fn n_units(&self) -> u64 {
        self.n_units as u64
    }
    pub fn n_terms(&self) -> u64 {
        self.postings.len() as u64
    }

    /// Fraction of distinct terms occurring in more than `frac` of all units.
    /// High => the idf floor is doing heavy lifting and absolute scores mean
    /// little; that was the first generator's actual disease.
    pub fn high_df_fraction(&self, frac: f64) -> f64 {
        if self.postings.is_empty() {
            return 0.0;
        }
        let cut = frac * self.n_units;
        let hi = self
            .postings
            .values()
            .filter(|p| p.len() as f64 > cut)
            .count();
        hi as f64 / self.postings.len() as f64
    }

    /// Zipf slope of the df distribution, by least squares on log(rank) vs
    /// log(df). ~-1 is natural language; ~0 is a corpus with no tail. This is
    /// THE headline shape statistic of the self-tuning fit, so it is measured
    /// rather than taken from the generator's own parameter -- a fit whose
    /// independent variable comes from the generator has learned the generator.
    pub fn df_slope(&self) -> f64 {
        let mut dfs: Vec<f64> = self.postings.values().map(|p| p.len() as f64).collect();
        if dfs.len() < 10 {
            return 0.0;
        }
        dfs.sort_by(|a, b| b.total_cmp(a));
        let pts: Vec<(f64, f64)> = dfs
            .iter()
            .enumerate()
            .map(|(i, d)| (((i + 1) as f64).ln(), d.max(1.0).ln()))
            .collect();
        let n = pts.len() as f64;
        let mx = pts.iter().map(|p| p.0).sum::<f64>() / n;
        let my = pts.iter().map(|p| p.1).sum::<f64>() / n;
        let num: f64 = pts.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
        let den: f64 = pts.iter().map(|p| (p.0 - mx).powi(2)).sum();
        if den.abs() < 1e-12 {
            0.0
        } else {
            num / den
        }
    }

    /// BM25 over a field-weighted term frequency, aggregated to the node by MAX
    /// over its passages. Exact scan of the postings -- no ANN, deliberately
    /// (ANN trades recall for speed; exact scan is fast enough here and
    /// recall matters more).
    ///
    /// Returns ALL scored nodes in rank order; the caller truncates. Returning
    /// the full ranking is what lets the grader say WHERE a miss sat rather
    /// than only that it missed, which is the difference between a number and
    /// a diagnosis.
    pub fn rank(&self, q: &str, w: Weights) -> Vec<(u64, f64)> {
        self.rank_inner(q, w, None)
    }

    /// /neighbors/{id}: exact brute cosine over the RESIDENT vectors for one node's id — the honest
    /// form of "what is this adjacent to" when no relations rows exist. No ANN, no relations
    /// pretense (the graph's shattering is on record); O(N) per call on purpose: this is a
    /// diagnosis surface, not a query path, and the wire caps k server-side to keep it probe-cheap.
    pub fn cos_neighbors(&self, id: u64, k: usize) -> Option<Vec<(u64, f32)>> {
        let qi = self.vecs.position_of(id)?;
        let qv: Vec<f32> = self.vecs.row_f32(qi);
        let qn = qv.iter().map(|x| x * x).sum::<f32>().sqrt();
        if qn == 0.0 {
            return Some(Vec::new());
        }
        let mut best: Vec<(u64, f32)> = (0..self.vecs.len())
            .filter(|&i| self.vecs.id(i) != id)
            .map(|i| {
                let v = self.vecs.row_f32(i);
                let vn = v.iter().map(|x| x * x).sum::<f32>().sqrt();
                let dot: f32 = qv.iter().zip(v.iter()).map(|(a, b)| a * b).sum();
                (
                    self.vecs.id(i),
                    if vn > 0.0 { dot / (qn * vn) } else { 0.0 },
                )
            })
            .collect();
        best.sort_by(|a, b| b.1.total_cmp(&a.1));
        best.truncate(k);
        Some(best)
    }

    /// SCOPED RANKING: identical semantics to `rank`, restricted to units whose namespace lies
    /// under `ns_prefix` (equal to it, or extending it with `/...`). An empty prefix is the global
    /// ranking. idf stays corpus-global on purpose: scoping changes WHO may answer, not what a term
    /// is worth.
    pub fn rank_scoped(&self, q: &str, w: Weights, ns_prefix: &str) -> Vec<(u64, f64)> {
        let scope = self.scope_ids(ns_prefix);
        self.rank_inner(q, w, scope.as_ref())
    }

    /// Supplemental locator candidates can live in any namespace; the caller's
    /// namespace fence still applies. Filtering happens before the bounded take,
    /// so high-scoring chatter cannot crowd structured navigation out of its lane.
    pub fn rank_project_navigation(
        &self,
        q: &str,
        w: Weights,
        ns_prefix: &str,
        excluded: &[String],
        k: usize,
    ) -> Vec<(u64, f64)> {
        if !crate::recall_adjust::project_locator_query(q)
            || !crate::recall_adjust::lookup_shaped(q)
        {
            return vec![];
        }
        let mut allowed: Vec<u64> = self
            .navigation_projects
            .iter()
            .filter(|(_, (label, ns, mask))| {
                (ns_prefix.is_empty()
                    || ns == ns_prefix
                    || ns.starts_with(&format!("{ns_prefix}/")))
                    && !excluded
                        .iter()
                        .any(|p| ns == p || ns.starts_with(&format!("{p}/")))
                    && *mask & crate::recall_adjust::project_locator_mask(q) != 0
                    && crate::recall_adjust::navigation_project_matches(q, label)
            })
            .map(|(id, _)| *id)
            .collect();
        if allowed.is_empty() {
            return vec![];
        }
        allowed.sort_unstable();
        let mut hits: Vec<_> = self
            .rank_scoped(q, w, ns_prefix)
            .into_iter()
            .filter(|(id, _)| allowed.binary_search(id).is_ok())
            .take(k)
            .collect();
        // A declared project may only occur in metadata. Zero denotes no lexical
        // score, not model confidence; the locator pass handles this explicit match.
        for id in allowed {
            if hits.len() >= k {
                break;
            }
            if !hits.iter().any(|(i, _)| *i == id) {
                hits.push((id, 0.0));
            }
        }
        hits
    }

    /// Scoped hybrid for the gold-retrieval dense lane: RRF-fuses the
    /// scoped lexical ranking with a scope-filtered dense ranking.
    /// Mirrors `hybrid_query_parents` (same rrf_k, same tie-break) but
    /// Single RRF contribution `1.0 / (k + rank + 1.0)`.
    /// Bit-identical for finite `rrf_k >= 0.0`; clamps negative or non-finite
    /// `rrf_k` to `0.0` so division by zero, `+Inf`, negative scores, and `NaN`
    /// rank inversion can never occur.
    pub fn rrf_term(rrf_k: f64, rank: usize) -> f64 {
        let k_safe = if rrf_k.is_finite() && rrf_k >= 0.0 {
            rrf_k
        } else {
            0.0
        };
        1.0 / (k_safe + rank as f64 + 1.0)
    }

    /// Total-order comparator for `(id, score)`: finite scores descending,
    /// non-finite scores strictly last, ties broken by ascending `id`.
    pub fn cmp_score_desc_id_asc(a: &(u64, f64), b: &(u64, f64)) -> std::cmp::Ordering {
        match (a.1.is_finite(), b.1.is_finite()) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => a.0.cmp(&b.0),
            (true, true) => b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)),
        }
    }

    // Mirrors `hybrid_query_parents` (same rrf_k, same tie-break) but
    // respects the scope fence gold-retrieval enforces. The dense side is
    /// filtered on the UNIT's namespace (pre-parent), so chunks inherit
    /// scope from the unit they actually are, not their parent's row.
    pub fn hybrid_rank_scoped(
        &self,
        q: &str,
        qvec: &[f32],
        w: Weights,
        ns_prefix: &str,
        rrf_k: f64,
    ) -> Vec<(u64, f64)> {
        let mut score: HashMap<u64, f64> = HashMap::new();
        for (rank, (id, _)) in self
            .rank_scoped(q, w, ns_prefix)
            .into_iter()
            .take(200)
            .enumerate()
        {
            *score.entry(id).or_insert(0.0) += Self::rrf_term(rrf_k, rank);
        }
        // Dense side: unit-level cosine, filtered to units under scope.
        // `units` is store-order (ids ascending on this store); a binary
        // search finds the unit index for a node id. O(log n) per candidate.
        let scope = self.scope_ids(ns_prefix);
        let mut dense_units: Vec<(u64, f64)> = Vec::new();
        // Eligibility precedes the 200-unit budget. A global cutoff can
        // otherwise erase every eligible row; cosine work/order is unchanged.
        for (unit, cos) in self.semantic_rank(qvec) {
            let in_scope = match &scope {
                None => true,
                Some(s) => self
                    .units
                    .binary_search_by_key(&unit, |(id, _)| *id)
                    .ok()
                    .and_then(|i| self.ns_of_unit.get(i))
                    .map(|ns| s.contains(ns))
                    .unwrap_or(false),
            };
            if in_scope {
                dense_units.push((unit, cos));
                if dense_units.len() >= 200 {
                    break;
                }
            }
        }
        // Parent-dedup the filtered dense list (same ret_of rule).
        let mut seen = std::collections::HashSet::new();
        for (rank, (row, _cos)) in dense_units.into_iter().enumerate() {
            let ret = *self.ret_of.get(&row).unwrap_or(&row);
            if seen.insert(ret) {
                *score.entry(ret).or_insert(0.0) += Self::rrf_term(rrf_k, rank);
            }
        }
        let mut v: Vec<(u64, f64)> = score.into_iter().collect();
        v.sort_by(Self::cmp_score_desc_id_asc);
        v
    }

    /// AUTO-EXCLUDE (`/context?exclude_ns=a/,b/`): drop candidates whose
    /// namespace starts with any of `prefixes` (plain string prefix). Applied
    /// to the fused candidate list BEFORE rerank so excluded documents never
    /// consume pool slots. Empty prefix list == identity.
    pub fn drop_ns_prefixes(&self, v: Vec<(u64, f64)>, prefixes: &[String]) -> Vec<(u64, f64)> {
        if prefixes.is_empty() {
            return v;
        }
        let ex: std::collections::HashSet<u32> = self
            .ns_names
            .iter()
            .enumerate()
            .filter(|(_, n)| prefixes.iter().any(|p| n.starts_with(p.as_str())))
            .map(|(i, _)| i as u32)
            .collect();
        v.into_iter()
            .filter(|(id, _)| {
                !self
                    .units
                    .binary_search_by_key(id, |(u, _)| *u)
                    .ok()
                    .and_then(|i| self.ns_of_unit.get(i))
                    .map(|n| ex.contains(n))
                    .unwrap_or(false)
            })
            .collect()
    }

    /// Units whose namespace lies under `prefix` -- the chance-floor
    /// denominator for scoped gold-retrieval (parents ~= units on an
    /// unchunked store; a chunked store approximates, documented).
    pub fn units_under(&self, prefix: &str) -> usize {
        match self.scope_ids(prefix) {
            None => self.units.len(),
            Some(s) => self.ns_of_unit.iter().filter(|ns| s.contains(ns)).count(),
        }
    }

    fn scope_ids(&self, prefix: &str) -> Option<std::collections::HashSet<u32>> {
        if prefix.is_empty() {
            return None;
        }
        let with_slash = format!("{prefix}/");
        let mut s = std::collections::HashSet::new();
        for (i, name) in self.ns_names.iter().enumerate() {
            if name == prefix || name.starts_with(&with_slash) {
                s.insert(i as u32);
            }
        }
        Some(s)
    }

    fn rank_inner(
        &self,
        q: &str,
        w: Weights,
        scope: Option<&std::collections::HashSet<u32>>,
    ) -> Vec<(u64, f64)> {
        // THE KURAMOTO LANE. Amendment 1: VOTE-NEVER-DISPLACE. The fusion is BOOST-ONLY --
        //   unit_score *= 1 + W * max(coupling, 0)
        // -- applied before parent (max-over-passages) aggregation. The factor
        // is >= 1, so max-selection order is preserved and no unit is ever
        // removed or down-weighted: a unit with < 2 surviving query terms keeps
        // a factor of EXACTLY 1.0 and a bit-identical score. W = 0 or no
        // attached phase table = lane fully OFF, identical to a pre-lane
        // binary. The terms coupled are exactly the ones the BM25 loop below
        // admits: same tokenize, same dedup, same idf floor.
        let kur_terms: Vec<String> = if w.kuramoto > 0.0 && self.phases.is_some() {
            let mut seen = std::collections::HashSet::new();
            tokenize(q)
                .into_iter()
                .filter(|t| seen.insert(t.clone()))
                .collect()
        } else {
            Vec::new()
        };

        let mut kur_acc: HashMap<u32, (f64, f64, usize)> = HashMap::new();
        let _unit_scores: HashMap<u32, f64> = HashMap::new();
        for tok in &kur_terms {
            let tok = tok.as_str();
            let Some(plist) = self.postings.get(tok) else {
                continue;
            };
            let df = plist.len() as f64;
            let idf = (((self.n_units - df).max(0.0) + 0.5) / (df + 0.5) + 1.0).ln();
            if idf < w.idf_floor {
                continue;
            }
            // Idempotent-guard: `kur_terms` is deduped, so each surviving term
            // is coupled at most once. This inner loop is the lane's whole
            // query-time cost: one postings sweep per query term, summing
            // cos/sin of the (unit, term) phase -- the incremental (sum_pos,
            // count) pairs were folded into phases at write time and are never
            // recomputed here.
            for p in plist {
                if let Some(sc) = scope {
                    if !sc.contains(&self.ns_of_unit[p.unit as usize]) {
                        continue;
                    }
                }
                // TF is irrelevant to coupling: one phase per (unit, term),
                // however often the term repeats. Skip tf == 0 rows (a term
                // can be in postings of a unit via another field only when
                // field weights zero it out).
                let tf = w.title * p.tf_title as f64
                    + w.body * p.tf_body as f64
                    + w.namespace * p.tf_ns as f64;
                if tf <= 0.0 {
                    continue;
                }
                let Some(ph) = self
                    .phases
                    .as_ref()
                    .expect("phases checked above")
                    .phase_of(tok, p.unit)
                else {
                    continue;
                };
                // Accumulate cos/sin per unit over the terms PRESENT in it.
                let e = kur_acc.entry(p.unit).or_insert((0.0f64, 0.0f64, 0usize));
                e.0 += (ph as f64).cos();
                e.1 += (ph as f64).sin();
                e.2 += 1;
            }
        }

        let mut unit_scores: HashMap<u32, f64> = HashMap::new();
        for tok in tokenize(q) {
            // LEARNED QUERY-EXPANSION LANE. Runs BEFORE the typo dictionary: a mined substitution
            // is a stronger prior than string proximity. Fires ONLY on a token with ZERO postings
            // (an exact hit is never perturbed) and ONLY when the lane is armed (`w.expand =
            // Some(_)`) AND a table is attached. Both off = bit-identical to a pre-lane binary:
            // this branch is never entered. The `continue` keeps the typo path from double-counting
            // the same miss.
            if !self.postings.contains_key(&tok) && w.expand.is_some() {
                if let Some(table) = self.expand_table.as_ref() {
                    let mut fired = false;
                    for c in table.expand(&tok).iter().take(crate::lane_expand::CAP) {
                        let Some(plist) = self.postings.get(c.as_str()) else {
                            continue;
                        };
                        self.accumulate(
                            plist,
                            &mut unit_scores,
                            w,
                            crate::lane_expand::DISCOUNT,
                            scope,
                        );
                        fired = true;
                    }
                    if fired {
                        continue;
                    }
                    // No learned mapping (or none of its targets exist in this
                    // index): fall THROUGH to the typo dictionary below, which
                    // is the pre-registered precedence.
                }
            }
            // EXPAND v2: boost-only expansion on ALL query tokens. A token WITH postings keeps its
            // own full contribution (the normal BM25 loop below runs for it) and ADDS
            // 0.5-discounted mass on its mined synonyms' postings. Nothing is removed; an unmapped
            // token is untouched. The fall-through to the typo lane only applies to zero-postings
            // tokens that mapped to nothing above (unchanged v1 behaviour).
            if w.expand.map(|k| k.all_tokens).unwrap_or(false) {
                if let Some(table) = self.expand_table.as_ref() {
                    if self.postings.contains_key(&tok) {
                        for c in table.expand(&tok).iter().take(crate::lane_expand::CAP) {
                            if c == &tok {
                                continue;
                            }
                            if let Some(plist) = self.postings.get(c.as_str()) {
                                self.accumulate(
                                    plist,
                                    &mut unit_scores,
                                    w,
                                    crate::lane_expand::DISCOUNT,
                                    scope,
                                );
                            }
                        }
                        // fall through: the token's OWN postings are still
                        // scored by the main loop below — additive, never
                        // replacing.
                    }
                }
            }
            // I-27 TYPO LANE at the root: a token with zero postings contributes nothing anyway —
            // substitute its best dictionary correction (edit distance 1, or 2 for len>=7) before
            // the lookup. Fires ONLY on exact misses; existing hits are never perturbed. Gated on
            // w.typo_lane: false restores pre-lane behaviour exactly — the miss simply contributes
            // nothing, bit-identical to the old binary.
            if !self.postings.contains_key(&tok) && w.typo_lane {
                // I-27 TYPO LANE, multi-candidate form: substitute ALL
                // min-distance dictionary candidates (capped at 4) and let
                // the REST of the query terms disambiguate — a single pick
                // cannot use context (observed case: 'flaistea' is genuinely
                // equidistant from flaistka/flaistwa; the other query
                // tokens must break the tie).
                let cands = self.correct_candidates(&tok, 4);
                if cands.is_empty() {
                    continue;
                }
                for c in &cands {
                    let Some(plist) = self.postings.get(c) else {
                        continue;
                    };
                    self.accumulate(plist, &mut unit_scores, w, 0.5, scope);
                }
                continue;
            }
            let Some(plist) = self.postings.get(&tok) else {
                continue;
            };
            let df = plist.len() as f64;
            let idf = (((self.n_units - df).max(0.0) + 0.5) / (df + 0.5) + 1.0).ln();
            // IDF FLOOR. A stopword is just a term with no discriminating
            // power, and idf already measures exactly that -- cheaper than a
            // list and it adapts to the corpus.
            if idf < w.idf_floor {
                continue;
            }
            for p in plist {
                if let Some(sc) = scope {
                    if !sc.contains(&self.ns_of_unit[p.unit as usize]) {
                        continue;
                    }
                }
                let tf = w.title * p.tf_title as f64
                    + w.body * p.tf_body as f64
                    + w.namespace * p.tf_ns as f64;
                if tf <= 0.0 {
                    continue;
                }
                let dl = self.units.get(p.unit as usize).map(|u| u.1).unwrap_or(1.0);
                let denom = tf + w.k1 * (1.0 - w.b + w.b * dl / self.avg_len.max(1e-9));
                *unit_scores.entry(p.unit).or_insert(0.0) +=
                    idf * (tf * (w.k1 + 1.0)) / denom.max(1e-9);
            }
        }

        // KURAMOTO FUSION, boost-only: s *= 1 + W * max(coupling, 0). Applied
        // BEFORE the max-over-passages aggregation below; the factor is >= 1
        // so it cannot reorder equal maxima. Units with < 2 coupled terms
        // (most of the corpus for any single query) are untouched entirely.
        if w.kuramoto > 0.0 {
            if let Some(_phases) = &self.phases {
                for (u, s) in unit_scores.iter_mut() {
                    if let Some((sc, ss, n)) = kur_acc.get(u) {
                        if *n >= 2 {
                            let nf = *n as f64;
                            let r2 = sc * sc + ss * ss;
                            let coupling = ((r2 - nf) / (nf * (nf - 1.0))).clamp(-1.0, 1.0);
                            if coupling > 0.0 {
                                *s *= 1.0 + w.kuramoto * coupling;
                            }
                        }
                    }
                }
            }
        }

        // THE NEED-PRIOR LANE: boost-only multiplicative
        //   unit_score *= 1 + λ·R
        // over units ALREADY in unit_scores (queryless corollary: an
        // absent-rank gold is arithmetically unreachable). Unstamped units
        // factor EXACTLY 1.0 (Params::prior's `None` = neutral). λ = 0 (the
        // default) = lane fully OFF, bit-identical to a pre-lane binary.
        if w.prior > 0.0 {
            if let Some(boosts) = &self.prior_boosts {
                for (u, s) in unit_scores.iter_mut() {
                    if let Some(b) = boosts.get(*u as usize) {
                        if *b > 0.0 && *b != 1.0 {
                            *s *= 1.0 + w.prior * *b;
                        }
                    }
                }
            }
        }

        // THE TEMPORAL RECENCY LANE: boost-only event-time recency, `unit_score *= 1 + λt·t` with t
        // = max(0, 1 - age_days/HORIZON) from the node's valid_from (event time, NOT ingestion
        // time). Units at/beyond the horizon or without a usable time keep EXACTLY 1.0. λt = 0
        // (default) = lane fully OFF, bit-identical. NO query-time knowledge: "now" is a build-time
        // anchor the grade path can pin for determinism.
        if w.temporal > 0.0 {
            let horizon_secs = TEMPORAL_HORIZON_DAYS * 86_400.0;
            for (u, s) in unit_scores.iter_mut() {
                if let Some(&vf) = self.unit_valid_from.get(*u as usize) {
                    if vf > 0 {
                        let age = (self.now_anchor - vf).max(0) as f64;
                        let t = 1.0 - age / horizon_secs;
                        if t > 0.0 {
                            *s *= 1.0 + w.temporal * t;
                        }
                    }
                }
            }
        }

        // THE SUPERSESSION BRIDGE LANE: boost-only rescue of CURRENT facts: if unit U superseded
        // unit V (store-declared edge, write-time semantics) and BOTH are in the candidate pool, U
        // gets `score *= 1 + W`. V is never demoted — the newer fact competes harder, the lapsed
        // ancestor keeps its own merit score. W = 0 (default) = OFF, bit-identical.
        if w.sbridge > 0.0 && !self.unit_supersedes.is_empty() {
            let mut bridged: Vec<u32> = Vec::new();
            for u in unit_scores.keys() {
                if let Some(ancestor) = self.unit_supersedes.get(u) {
                    if unit_scores.contains_key(ancestor) {
                        bridged.push(*u);
                    }
                }
            }
            for u in bridged {
                if let Some(s) = unit_scores.get_mut(&u) {
                    *s *= 1.0 + w.sbridge;
                }
            }
        }

        // THE NAMESPACE-PRIOR LANE: boost-only class prior, applied AFTER the BM25 loop and BEFORE
        // the max-over-passages parent aggregation. Memory-class units get `score *= class_prior`;
        // every other class gets EXACTLY 1.0. The clamp to >= 1.0 makes the lane structurally
        // unable to demote — VOTE-NEVER-DISPLACE holds by construction. 1.0 = bit-identical.
        if w.class_prior != 1.0 {
            let cp = w.class_prior.max(1.0);
            for (u, s) in unit_scores.iter_mut() {
                if self
                    .class_is_memory
                    .get(*u as usize)
                    .copied()
                    .unwrap_or(false)
                {
                    *s *= cp;
                }
            }
        }

        let mut best: HashMap<u64, f64> = HashMap::new();
        for (u, s) in unit_scores {
            let nid = self.units[u as usize].0;
            let e = best.entry(nid).or_insert(f64::MIN);
            if s > *e {
                *e = s;
            }
        }
        let mut v: Vec<(u64, f64)> = best.into_iter().collect();
        // THE PPR LANE (lexical-kNN PageRank over the emitted pool), . Applied AFTER parent
        // aggregation, BEFORE the sort, over the top `ppr_pool` parents only. Boost-only (VOTE-
        // NEVER-DISPLACE): the factor is `1 + W * mass >= 1`, so no candidate is removed or down-
        // weighted and the tail below the pool is untouched. W = 0 (the default, and any arm not
        // passing the flag) skips the block entirely: bit-identical to a pre-lane binary.
        if w.ppr > 0.0 && w.ppr_pool > 1 && w.ppr_k > 0 {
            let terms = self.admitted_terms(q, w);
            ppr_boost(
                &mut v,
                &self.postings,
                &self.units,
                w,
                &terms,
                self.stored_edges.as_ref(),
            );
        }
        // A2 EXPANSION: stored-edge neighbors of top-pool parents ENTER the ranking as new
        // candidates. Score = parent_score * edge_cos * expand_factor. Existing scores untouched
        // (VOTE-NEVER-DISPLACE). Deterministic: parents iterated in pool order (score DESC, id
        // ASC), neighbors in (cos DESC, id ASC) order.
        if let Some(fx) = w.ppr_expand {
            if let Some(edges) = self.stored_edges.as_ref() {
                // same pool selection as ppr_boost
                let pool_n = w.ppr_pool.min(v.len());
                if pool_n >= 2 {
                    let mut order: Vec<usize> = (0..v.len()).collect();
                    order.sort_by(|&a, &b| {
                        v[b].1.total_cmp(&v[a].1).then_with(|| v[a].0.cmp(&v[b].0))
                    });
                    let pool: Vec<usize> = order.into_iter().take(pool_n).collect();
                    let ranked: std::collections::HashSet<u64> =
                        v.iter().map(|(id, _)| *id).collect();
                    let mut added: Vec<(u64, f64)> = Vec::new();
                    for &vi in &pool {
                        let (pid, pscore) = v[vi];
                        // gather edges touching pid, both directions
                        let mut neigh: Vec<(u64, f32)> = Vec::new();
                        // (a,b) keys are sorted pairs; we must scan. For pool
                        // sizes ~100 and edge maps ~hundreds of thousands this
                        // scan is the cost; acceptable for the lab arm.
                        for ((a, b), c) in edges.iter() {
                            if *a == pid {
                                neigh.push((*b, *c));
                            } else if *b == pid {
                                neigh.push((*a, *c));
                            }
                        }
                        neigh.sort_by(|x, y| y.1.total_cmp(&x.1).then_with(|| x.0.cmp(&y.0)));
                        for (nid, c) in neigh {
                            if ranked.contains(&nid) {
                                continue;
                            }
                            added.push((nid, pscore * (c as f64) * fx));
                        }
                    }
                    v.extend(added);
                }
            }
        }
        // DETERMINISTIC TIE-BREAK ON ID. `best` is a HashMap, so equal-scoring
        // documents arrive in an order that varies between calls. The A/A
        // control caught this on its first run -- 300 of 300 questions
        // discordant against themselves -- and the grader refused to quote a
        // score, which is exactly what it is for.
        v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        // THE SIBLING-BRIDGE LANE. Conversational corpora retrieve the question-turn; the fact
        // often lives in the id-adjacent same-namespace turn. The top-A anchors' (+1/-1) same-ns
        // siblings, wherever they appear in the ranked list, get `score *= 1 + W` (boost-only in
        // effect: they can only rise by outscoring). Anchors A=2 fixed. Deterministic: boost then
        // re-sort with the same tie-break. W = 0 = block skipped, bit-identical to a pre-lane
        // binary. id -> ns interning lookup, shared by the sibbridge and daybridge lanes (adjacency
        // + same-namespace checks).
        let id_ns: std::collections::HashMap<u64, u32> = self
            .units
            .iter()
            .enumerate()
            .map(|(i, (nid, _))| (*nid, self.ns_of_unit[i]))
            .collect();
        // (Amendment 2, boost-compete): boost the
        // +-1 same-namespace siblings of the top-2 anchors. Boost-only (a
        // sibling can never demote a base hit — it can only rise by
        // outscoring). Anchors A=2 fixed. Deterministic: boost then re-sort
        // with the same tie-break. W = 0 = block skipped, bit-identical.
        if w.sibbridge > 0.0 {
            const BRIDGE_ANCHORS: usize = 2;
            let mut sib_ids: Vec<u64> = Vec::new();
            for a in 0..v.len().min(BRIDGE_ANCHORS) {
                let (aid, _) = v[a];
                let Some(&ans) = id_ns.get(&aid) else {
                    continue;
                };
                // Falsifier mode: replace +1/-1 adjacency with a
                // deterministic pseudo-random same-ns offset in 2..=8
                // (seed 0xABD folded into the anchor id — no RNG state
                // carries across queries, so runs stay reproducible).
                let offsets: Vec<i64> = if w.sibbridge_shuffle {
                    let mut h = 0xABDu64.wrapping_mul(0x9E3779B97F4A7C15).wrapping_add(aid);
                    h ^= h >> 31;
                    let o1 = (h % 7) as i64 + 2;
                    h = h
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    let o2 = (h % 7) as i64 + 2;
                    vec![o1, -o2]
                } else {
                    // d=1 default (bit-identical to the banked KEEP), d=2 arms +2/-2 as additional
                    // candidate offsets.
                    match w.sibbridge_d {
                        1 => vec![1, -1],
                        2 => vec![1, -1, 2, -2],
                        _ => vec![1, -1],
                    }
                };
                for off in offsets {
                    let sib = if off >= 0 {
                        aid.wrapping_add(off as u64)
                    } else {
                        aid.saturating_sub(off.unsigned_abs())
                    };
                    if sib == 0 || sib == aid {
                        continue;
                    }
                    if let Some(&sns) = id_ns.get(&sib) {
                        if sns == ans {
                            sib_ids.push(sib);
                        }
                    }
                }
            }
            if !sib_ids.is_empty() {
                for (id, sc) in v.iter_mut() {
                    if sib_ids.contains(id) {
                        *sc *= 1.0 + w.sibbridge;
                    }
                }
                v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            }
        }

        // boost-compete over every scored unit sharing the top anchors' full namespace (the
        // "day"/session quota lane). Boost-only, never inserts, same discipline as sibbridge. W = 0
        // = block skipped, bit-identical. Runs after the sibbridge block so exact-sibling boosts
        // stack with the session residual.
        if w.daybridge > 0.0 {
            const DAYBRIDGE_ANCHORS: usize = 2;
            let mut day_ns: std::collections::HashSet<u32> = std::collections::HashSet::new();
            for a in 0..v.len().min(DAYBRIDGE_ANCHORS) {
                let (aid, _) = v[a];
                let Some(&ans) = id_ns.get(&aid) else {
                    continue;
                };
                // Falsifier: map each anchor ns to a deterministic
                // DIFFERENT ns (hash-folded, no cross-query RNG state).
                if w.daybridge_shuffle {
                    let mut h = 0xD4Eu64
                        .wrapping_mul(0x9E3779B97F4A7C15)
                        .wrapping_add(ans as u64);
                    h ^= h >> 33;
                    let bogus = (h % self.ns_names.len() as u64) as u32;
                    if bogus != ans {
                        day_ns.insert(bogus);
                    }
                } else {
                    day_ns.insert(ans);
                }
            }
            if !day_ns.is_empty() {
                for (_id, sc) in v.iter_mut() {
                    // ns by candidate ID (id_ns maps unit id -> interned ns),
                    // never by position: v is score-ordered, ns_of_unit is
                    // unit-order — indexing one with the other's subscript is
                    // the bug that made the first arm run bit-identical.
                    if let Some(&ns) = id_ns.get(_id) {
                        if day_ns.contains(&ns) {
                            *sc *= 1.0 + w.daybridge;
                        }
                    }
                }
                v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            }
        }

        // deictic date normalization. When the QUERY carries an explicit absolute date (month name
        // and/or 4-digit year), every scored unit whose ns maps (via the session-dates sidecar,
        // datenorm_dates) to a date sharing ALL present parts gets `score *= 1.0 + w` (boost-only).
        // Units whose ns has no table row are never touched; queries without an absolute date leave
        // the block inert. w = 0 or table absent = bit-identical.
        if w.datenorm > 0.0 && !self.datenorm_dates.is_empty() {
            if let Some(qd) = parse_query_date(q) {
                let mut boosted = false;
                for (id, sc) in v.iter_mut() {
                    if let Some(&ns) = id_ns.get(id) {
                        if let Some(date) = self.datenorm_dates.get(ns as usize) {
                            if let Some(anchor) = date {
                                if date_matches(anchor, &qd) {
                                    *sc *= 1.0 + w.datenorm;
                                    boosted = true;
                                }
                            }
                        }
                    }
                }
                if boosted {
                    v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                }
            }
        }

        // echo-phatic haircut. A scored unit is phatic iff (a) <= 12 content tokens, (b) >= 0.6 of
        // its tokens appear in the query (echo/affirmation), (c) no digit tokens. Phatic units get
        // score *= (1 - w), w clamped [0, 0.5] upstream. w = 0 = block skipped, bit-identical.
        // Falsifier: haircut applied to a deterministic 1/16 pseudo-random slice of units instead.
        if w.phatic > 0.0 {
            // query token set (same admission rule as the ranker)
            let qset: std::collections::HashSet<String> = tokenize(q).into_iter().collect();
            let mut cut = false;
            for (id, sc) in v.iter_mut() {
                let apply = if w.phatic_shuffle {
                    // deterministic 1/16 slice by id hash (fixed seed)
                    let mut h = 0xFA7Eu64.wrapping_mul(0x9E3779B97F4A7C15).wrapping_add(*id);
                    h ^= h >> 33;
                    (h & 0xF) == 0
                } else {
                    // echo-phatic rule: decode the unit's interned token set.
                    // First drop the unit's OWN namespace tokens (structural
                    // "locomo conv 26 day 1", not turn content) so a digit
                    // in the ns can never mask a phatic turn.
                    let Some(&uns) = id_ns.get(id) else { continue };
                    let ns_names: Vec<String> = self.ns_names[uns as usize]
                        .split(|c: char| !c.is_alphanumeric())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                        .collect();
                    self.mmr_tokens.get(id).is_some_and(|toks| {
                        let content: Vec<&u32> = toks
                            .iter()
                            .filter(|t| {
                                self.mmr_vocab
                                    .get(**t as usize)
                                    .map(|n| !ns_names.iter().any(|x| x.as_str() == n.as_str()))
                                    .unwrap_or(false)
                            })
                            .collect();
                        if content.is_empty() || content.len() > 12 {
                            return false;
                        }
                        let mut hit = 0usize;
                        for &t in &content {
                            let Some(name) = self.mmr_vocab.get(*t as usize) else {
                                return false;
                            };
                            if name.chars().any(|c| c.is_ascii_digit()) {
                                return false; // content-bearing guard
                            }
                            if qset.contains(name) {
                                hit += 1;
                            }
                        }
                        hit as f64 / content.len() as f64 >= 0.6
                    })
                };
                if apply {
                    *sc *= 1.0 - w.phatic;
                    cut = true;
                }
            }
            if cut {
                v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            }
        }

        // question-reflection penalty. overlap >= 0.8 of query tokens AND <= 2 novel tokens => the
        // unit echoes the question; haircut score *= (1 - w). Falsifier: 1/16 id slice.
        if w.xdup > 0.0 {
            let qset: std::collections::HashSet<String> = tokenize(q).into_iter().collect();
            let mut cut = false;
            for (id, sc) in v.iter_mut() {
                let apply = if w.xdup_shuffle {
                    let mut h = 0x0D1B_u64
                        .wrapping_mul(0x9E3779B97F4A7C15)
                        .wrapping_add(*id);
                    h ^= h >> 33;
                    (h & 0xF) == 0
                } else {
                    let Some(&uns) = id_ns.get(id) else { continue };
                    let ns_names: Vec<String> = self.ns_names[uns as usize]
                        .split(|c: char| !c.is_alphanumeric())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                        .collect();
                    self.mmr_tokens.get(id).is_some_and(|toks| {
                        let content: Vec<&u32> = toks
                            .iter()
                            .filter(|t| {
                                self.mmr_vocab
                                    .get(**t as usize)
                                    .map(|n| !ns_names.iter().any(|x| x.as_str() == n.as_str()))
                                    .unwrap_or(false)
                            })
                            .collect();
                        if content.is_empty() {
                            return false;
                        }
                        let qtoks = qset.len().max(1);
                        let mut hit = 0usize;
                        let mut novel = 0usize;
                        for &t in &content {
                            let Some(name) = self.mmr_vocab.get(*t as usize) else {
                                return false;
                            };
                            if qset.contains(name) {
                                hit += 1;
                            } else {
                                novel += 1;
                            }
                        }
                        hit as f64 / qtoks as f64 >= 0.8 && novel <= 2
                    })
                };
                if apply {
                    *sc *= 1.0 - w.xdup;
                    cut = true;
                }
            }
            if cut {
                v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            }
        }

        // in-process judge rerank (agent1 order: native JudgeContext, no sidecar, no dump). Boost-
        // only (1 + w*p) over the post-lane top-12 pool. Fields supplied per candidate: bm25_score
        // = current lane-final score; bm25_margin = own minus next-ranked (last uses its own
        // score); lane_agreement = 1.0 constant on lexical-only paths (documented); importance =
        // the node's native importance (unit_importance); coherence = 0.0 (no store report on lab
        // stores). Judge runs on documented priors, calibrated_at = 0 — honest per judge.rs
        // doctrine. Falsifier
        // --judge-shuffle rotates the p vector by one pool position.
        if w.judge > 0.0 {
            const JPOOL: usize = 12;
            let id_imp: std::collections::HashMap<u64, f32> = self
                .units
                .iter()
                .zip(self.unit_importance.iter())
                .map(|((nid, _), imp)| (*nid, *imp))
                .collect();
            let j = crate::judge::Judge::new();
            let mut ps: Vec<f64> = Vec::with_capacity(JPOOL);
            let mut pool_ids: Vec<(u64, f64)> = Vec::with_capacity(JPOOL);
            {
                let mut sorted: Vec<(u64, f64)> = v.clone();
                sorted.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let top: Vec<(u64, f64)> = sorted.iter().take(JPOOL).cloned().collect();
                for (k, &(id, sc)) in top.iter().enumerate() {
                    let next = top.get(k + 1).map(|&(_, s2)| s2).unwrap_or(sc);
                    let margin = (sc - next).max(0.0);
                    let imp = id_imp.get(&id).copied().unwrap_or(0.5);
                    let ctx = crate::judge::JudgeContext {
                        bm25_score: sc as f32,
                        bm25_margin: margin as f32,
                        lane_agreement: 1.0, // lexical-only path: constant
                        importance: imp,
                        coherence: 0.0, // no store report on lab stores
                    };
                    ps.push(j.judge(q, "", &ctx).p as f64);
                    pool_ids.push((id, sc));
                }
            }
            if w.judge_shuffle {
                // rotate p by one: association broken, multiset preserved
                ps.rotate_left(1);
            }
            let mut boosted = false;
            for (k, (id, sc)) in pool_ids.iter().enumerate() {
                let p = ps[k];
                let factor = 1.0 + w.judge * p;
                if let Some(slot) = v.iter_mut().find(|(vid, _)| vid == id) {
                    slot.1 = *sc * factor;
                    boosted = true;
                }
            }
            if boosted {
                v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            }
        }

        // ---- THE MMR REDUNDANCY RE-RANK (----------
        // ported verbatim from base's block). Carbonell-Goldstein over the sorted lexical top-12:
        // slots 1-2 LOCKED (vote-never-displace law — the top-2 lexical hits never move), positions
        // 3-6 (indices 2..6) re-selected greedily from pool positions 2..pool. MMR(c) =
        // lambda*rel(c) - (1-lambda)* max-similarity to already-selected, rel = lexical score
        // normalised by the pool max (scale-free), sim = Jaccard on the unit token sets
        // (title+body+ns, the same tokens the postings consume). Deterministic: exact-value argmax,
        // ascending-id tie-break; unselected pool members keep their lexical order after the
        // selected block; everything below the pool is untouched. Gated on w.mmr: OFF = this block
        // is dead code and the ranking is bit-identical to a binary without the lane.
        self.apply_mmr_and_ns_fam_cap(v, w)
    }

    /// Shared post-rank diversification (slots 1-2 locked MMR) and per-family CAP_WINDOW demotion.
    fn apply_mmr_and_ns_fam_cap(&self, mut v: Vec<(u64, f64)>, w: Weights) -> Vec<(u64, f64)> {
        if w.mmr && !self.mmr_tokens.is_empty() && v.len() > 2 {
            let pool = w.mmr_pool.max(3).min(v.len());
            let lambda = w.mmr_lambda.clamp(0.0, 1.0);
            let rel_max = v.iter().take(pool).map(|x| x.1).fold(f64::MIN, f64::max);
            if rel_max.is_finite() && rel_max > 0.0 {
                // Selected starts as the LOCKED slots 1-2.
                let mut selected: Vec<(u64, f64)> = v[..2].to_vec();
                let mut remaining: Vec<(u64, f64)> = v[2..pool].to_vec();
                // Four re-selectable positions (slots 3-6).
                for _ in 0..4 {
                    if remaining.is_empty() {
                        break;
                    }
                    let mut best_i = 0usize;
                    let mut best_mmr = f64::NEG_INFINITY;
                    for (i, (nid, nsc)) in remaining.iter().enumerate() {
                        let rel = *nsc / rel_max;
                        let mut max_sim = 0.0f64;
                        if let Some(toks_b) = self.mmr_tokens.get(nid) {
                            for (sid, _) in &selected {
                                if let Some(toks_a) = self.mmr_tokens.get(sid) {
                                    let sim = jaccard_sorted(toks_a, toks_b);
                                    if sim > max_sim {
                                        max_sim = sim;
                                    }
                                }
                            }
                        }
                        let score = lambda * rel - (1.0 - lambda) * max_sim;
                        // Exact-value argmax with ascending-id tie-break:
                        // the same total order the lexical sort uses.
                        let better = score > best_mmr
                            || (score == best_mmr && remaining[i].0 < remaining[best_i].0);
                        if better {
                            best_mmr = score;
                            best_i = i;
                        }
                    }
                    let pick = remaining.remove(best_i);
                    selected.push(pick);
                }
                // Reassemble: locked 2 + 4 MMR picks, then the unselected
                // pool members in ORIGINAL lexical order, then the tail.
                let reselected: std::collections::HashSet<u64> =
                    selected.iter().map(|x| x.0).collect();
                let mut new_v: Vec<(u64, f64)> = selected;
                new_v.extend(
                    v[..pool]
                        .iter()
                        .filter(|(id, _)| !reselected.contains(id))
                        .copied(),
                );
                new_v.extend(v[pool..].iter().copied());
                v = new_v;
            }
        }

        // ---- NS-FAMILY CAP, WINDOW-DEMOTION --
        // Corpus-crowding kill. When SUBSTRATE_NS_FAM_CAP > 0: build the
        // first CAP_WINDOW (=16) positions under a per-FAMILY budget
        // (family = first 2 namespace segments, e.g. "corpus/mdn"); hits
        // whose family is over budget are OVERFLOW — they (and everything
        // after the window) keep their ORIGINAL order, appended right
        // after the window. Nothing is dropped, nothing moves past the
        // window: a demoted gold lands at 17..17+overflow, still inside
        // top192 (the gate's no-loss floor). r1's whole-list filter
        // deleted tail hits (a120 falsifier); r2's end-append pushed
        // overflow to position ~N. This is the third and correct shape.
        // w.ns_fam_cap == 0 (default) = dead code, bit-identical to stock.
        if w.ns_fam_cap > 0 && !self.fam_of_unit.is_empty() && v.len() > 2 {
            const CAP_WINDOW: usize = 16;
            let mut fam_count: HashMap<u32, usize> = HashMap::new();
            let mut head: Vec<(u64, f64)> = Vec::with_capacity(CAP_WINDOW);
            let mut overflow: Vec<(u64, f64)> = Vec::new();
            let mut tail: Vec<(u64, f64)> = Vec::new();
            for (id, sc) in v.into_iter() {
                if head.len() < CAP_WINDOW {
                    let crowded = match self.fam_of_unit.get(&id) {
                        Some(f) => *fam_count.get(f).unwrap_or(&0) >= w.ns_fam_cap,
                        None => false, // unknown family: never demoted
                    };
                    if crowded {
                        overflow.push((id, sc));
                    } else {
                        if let Some(f) = self.fam_of_unit.get(&id) {
                            *fam_count.entry(*f).or_insert(0) += 1;
                        }
                        head.push((id, sc));
                    }
                } else {
                    tail.push((id, sc));
                }
            }
            head.extend(overflow);
            head.extend(tail);
            v = head;
        }
        v
    }

    /// family key of a parent row (its namespace id). Unknown rows -> 0 (never deduped against a
    /// real family). TWINDEDUP: member -> head map (empty when the store has no twin links).
    pub fn twin_heads(&self) -> &HashMap<u64, u64> {
        &self.twin_heads
    }

    pub fn parent_family(&self, id: u64) -> u64 {
        self.parent_family.get(&id).copied().unwrap_or(0)
    }

    pub fn query(&self, q: &str, k: usize, w: Weights) -> Vec<(u64, f64)> {
        let mut v = self.rank(q, w);
        v.truncate(k);
        v
    }

    /// The query's idf-surviving terms, deduped — the shared admission rule of the BM25 loop and
    /// the PPR lane's match sets.
    fn admitted_terms(&self, q: &str, w: Weights) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        tokenize(q)
            .into_iter()
            .filter(|t| {
                if !seen.insert(t.clone()) {
                    return false;
                }
                match self.postings.get(t) {
                    None => false,
                    Some(plist) => {
                        let df = plist.len() as f64;
                        let idf = (((self.n_units - df).max(0.0) + 0.5) / (df + 0.5) + 1.0).ln();
                        idf >= w.idf_floor
                    }
                }
            })
            .collect()
    }

    /// SPEC 3.2, AND THE ORDER IN THIS FUNCTION IS THE WHOLE DESIGN.
    ///
    /// `rank()` scores every row as itself -- a chunk competes on its own
    /// length-normalised text, which is the point: BM25's `b` divides by the
    /// length of the unit the answer is IN, not the document it is LOST IN.
    /// Only then does the slate collapse to parents, keeping each parent's
    /// best-ranked chunk and preserving rank order.
    ///
    /// THE INVERSE ORDER IS A MEASURED NULL AND MUST NOT BE REINTRODUCED. The
    /// earlier arm computed chunk scores and collapsed them to one score per
    /// document BEFORE ranking (max-over-chunks): 289,328 chunk vectors over
    /// 91,674 documents returned pooled 145 (73.6%) vs 142 (72.1%), d=17 against
    /// a pre-registered MDE of 6, sign p=0.6291, at 98.0% slate churn. The
    /// mechanism worked and the ranking did not convert it. If a future edit
    /// moves the dedup above `rank()`, it is rebuilding that arm.
    ///
    /// `k` counts PARENTS, not rows -- so a caller asking for 6 gets 6 distinct
    /// documents, however many chunks it took to find them. Any `HITS` or
    /// `POOLMULT` figure published before chunking existed counted rows and is
    /// NOT comparable across this boundary (SPEC 3.2, cost).
    pub fn query_parents(&self, q: &str, k: usize, w: Weights) -> Vec<(u64, f64)> {
        // ZERO-BUDGET GUARD: k == 0 is the lane-off contract for the budgeted hybrid
        // (hybrid_query_parents_budgeted feeds each lane a budget of 0 to disable it). The old code
        // still ran the FULL rank() and then returned one parent — a disabled lane was neither
        // disabled nor free.
        if k == 0 {
            return Vec::new();
        }
        let Some(ev) = self.temporal_events.as_ref().filter(|g| g.is_enabled()) else {
            return self.query_parents_raw(q, k, w);
        };
        let ranked = self.rank(q, w);
        let mut seen = std::collections::HashSet::new();
        let mut base_ordered: Vec<(u64, f64)> = Vec::new();
        let mut score_map: HashMap<u64, f64> = HashMap::new();
        for (row, score) in ranked {
            let ret = *self.ret_of.get(&row).unwrap_or(&row);
            if seen.insert(ret) {
                base_ordered.push((ret, score));
                score_map.insert(ret, score);
            }
        }
        ev.expand_recall_pool_scoped(&mut score_map, &self.ret_of, &self.live_parents);
        let seen_boosted = base_ordered
            .iter()
            .any(|(id, base_sc)| score_map.get(id).is_some_and(|&new_sc| new_sc > *base_sc));
        let has_added = score_map.keys().any(|id| !seen.contains(id));
        if !has_added && !seen_boosted {
            base_ordered.truncate(k);
            return base_ordered;
        }
        let mut merged: Vec<(u64, f64)> = base_ordered
            .into_iter()
            .map(|(id, base_sc)| {
                let sc = score_map.get(&id).copied().unwrap_or(base_sc);
                (id, sc)
            })
            .collect();
        for (id, sc) in score_map {
            if !seen.contains(&id) {
                merged.push((id, sc));
            }
        }
        merged.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut out = self.apply_mmr_and_ns_fam_cap(merged, w);
        out.truncate(k);
        out
    }

    fn query_parents_raw(&self, q: &str, k: usize, w: Weights) -> Vec<(u64, f64)> {
        if k == 0 {
            return Vec::new();
        }
        let ranked = self.rank(q, w);
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(k);
        for (row, score) in ranked {
            let ret = *self.ret_of.get(&row).unwrap_or(&row);
            if seen.insert(ret) {
                out.push((ret, score));
                if out.len() >= k {
                    break;
                }
            }
        }
        out
    }

    // -----------------------------------------------------------------------
    // THE DENSE LANE
    // -----------------------------------------------------------------------

    /// The era every vector in this index belongs to. `None` on a store with no
    /// representations -- which is what v2 was until a later revision.
    pub fn era(&self) -> Option<crate::encode::EraId> {
        self.era
    }

    /// How many scored units carry a vector.
    pub fn n_vectors(&self) -> u64 {
        self.vecs.len() as u64
    }

    /// Fraction of scored units that carry a vector. This is measured over the things that actually
    /// retrieve, not over every row in the store -- a chunked parent is not a candidate and padding
    /// the denominator with containers would flatter the number. F4: namespace year from the
    /// datenorm sidecar (y,m,d).
    pub fn ns_year(&self, ns_index: usize) -> Option<i64> {
        self.datenorm_dates
            .get(ns_index)
            .and_then(|d| *d)
            .map(|(y, _m, _d)| y as i64)
    }

    /// F4 v2: full session date (y, m, d) for a namespace index.
    pub fn ns_ymd(&self, ns_index: usize) -> Option<(i64, i64, i64)> {
        self.datenorm_dates
            .get(ns_index)
            .and_then(|d| *d)
            .map(|(y, m, d)| (y as i64, m as i64, d as i64))
    }

    /// F4: namespace index for a namespace name.
    pub fn ns_index_of(&self, ns: &str) -> Option<usize> {
        self.ns_names.iter().position(|n| n == ns)
    }

    /// F2: exact master mapping (chunk id -> parent id).
    pub fn return_map(&self) -> &HashMap<u64, u64> {
        &self.ret_of
    }

    /// S2: per-ns df/idf cache (read-only at query time).
    pub fn s2_df(&self) -> &crate::lanes_s2::S2DfCache {
        &self.s2_df_cache
    }

    /// S2 v2: (stream, sequence) -> node id (neighbour pulls).
    pub fn s2_seq_lookup(&self, stream: &str, sequence: u64) -> Option<u64> {
        self.s2_seq_index
            .get(&(stream.to_string(), sequence))
            .copied()
    }

    /// S2 v2: (session, source-order pos) of a node's master.
    pub fn s2_session_pos_of(&self, node: u64) -> Option<(String, u64)> {
        let master = self.ret_of.get(&node).copied().unwrap_or(node);
        let (ns, pos) = self.s2_session_pos.get(&master).copied()?;
        Some((self.ns_names.get(ns as usize)?.clone(), pos as u64))
    }

    /// S2 v2: session neighbour (delta +1/+2/-1 in source order), SESSION-BOUNDARY STOP: never
    /// crosses a session-key change.
    pub fn s2_session_neighbour(&self, node: u64, delta: i64) -> Option<u64> {
        let master = self.ret_of.get(&node).copied().unwrap_or(node);
        let (ns, pos) = self.s2_session_pos.get(&master).copied()?;
        let key = self.s2_session_key.get(&master)?;
        let list = self.s2_session_order.get(&ns)?;
        let np = pos as i64 + delta;
        if np < 0 {
            return None;
        }
        let cand = list.get(np as usize).copied()?;
        if self.s2_session_key.get(&cand) != Some(key) {
            return None;
        }
        Some(cand)
    }

    /// F4: event day for a node id (decided at build).
    pub fn node_event_day(&self, node_id: u64) -> Option<i64> {
        self.node_event_days.get(&node_id).copied()
    }

    /// S2-dense: cosine(node stored dense vector, query vector).
    pub fn node_cosine(&self, node: u64, qvec: &[f32]) -> Option<f64> {
        let i = self.vecs.position_of(node)?;
        let qlen: f32 = qvec.iter().map(|x| x * x).sum::<f32>().sqrt();
        if qlen <= 0.0 {
            return None;
        }
        let d = self.vecs.dot(i, qvec);
        let rlen = self.vecs.row_len_f64(i);
        if rlen <= 0.0 {
            return None;
        }
        Some(d / (rlen * qlen as f64))
    }

    /// S2-dense PPR arm: read-only view of the stored dense relation edges (min_id, max_id) -> cosine,
    /// for shortlist-scoped propagation. None = the relations table is not loaded
    /// (ppr_relations_min_cos unset at build) — arm is simply off.
    pub fn stored_dense_edges(&self) -> Option<&std::collections::HashMap<(u64, u64), f32>> {
        self.stored_edges.as_ref()
    }

    pub fn vector_coverage(&self) -> f64 {
        if self.n_units == 0.0 {
            return 0.0;
        }
        self.vecs.len() as f64 / self.n_units
    }

    /// Exact cosine over every vector. No ANN, per the dependency policy:
    /// exact scan is ~37ms at 1.03M x 384 vectors, and ANN trades recall for
    /// speed. Both sides are unit-norm by construction -- the
    /// sidecar L2-normalises and `Centring::apply` re-normalises -- so the dot
    /// product IS the cosine and no per-candidate norm is computed.
    pub fn semantic_rank(&self, qvec: &[f32]) -> Vec<(u64, f64)> {
        let mut v: Vec<(u64, f64)> = (0..self.vecs.len())
            .map(|i| (self.vecs.id(i), self.vecs.dot(i, qvec)))
            .collect();
        v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    }

    /// SPEC 3.2 applies to the dense lane exactly as it does to the lexical
    /// one: rank CHUNKS, dedup to parents AFTER. The earlier null came from
    /// collapsing chunk vectors to a document score before ranking, and it
    /// would be just as null here.
    pub fn semantic_query_parents(&self, qvec: &[f32], k: usize) -> Vec<(u64, f64)> {
        // ZERO-BUDGET GUARD: see query_parents — k == 0 must mean lane OFF, not "one free parent
        // after a full corpus cosine pass".
        if k == 0 {
            return Vec::new();
        }
        // W5-P5: SUBSTRATE_ANN=1 routes through the HNSW graph when one is
        // installed and compatible; None = exact scan below (the fallback
        // while building). Flag off: this branch is never taken.
        if crate::ann::enabled() {
            let t = std::time::Instant::now();
            if let Some(out) = self.ann_query_parents(qvec, k) {
                let g = crate::ann::global();
                g.queries.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                g.query_us.fetch_add(
                    t.elapsed().as_micros() as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
                return out;
            }
            crate::ann::global()
                .fallbacks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.semantic_query_parents_exact(qvec, k)
    }

    /// The exact dense lane (engine-r11 `semantic_query_parents` body,
    /// unchanged). Also the reference the ANN recall probe compares against.
    pub fn semantic_query_parents_exact(&self, qvec: &[f32], k: usize) -> Vec<(u64, f64)> {
        if k == 0 {
            return Vec::new();
        }
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(k);
        for (row, score) in self.semantic_rank(qvec) {
            let ret = *self.ret_of.get(&row).unwrap_or(&row);
            if seen.insert(ret) {
                out.push((ret, score));
                if out.len() >= k {
                    break;
                }
            }
        }
        out
    }

    // -----------------------------------------------------------------------
    // W5-P5 ANN DENSE LANE
    // -----------------------------------------------------------------------

    /// Snapshot of the dense rows as (ids, binary16 row-major, dim) for an
    /// off-thread HNSW build. None if there are no vectors or dims differ.
    pub fn ann_snapshot(&self) -> Option<(Vec<u64>, Vec<u16>, usize)> {
        let n = self.vecs.len();
        if n == 0 {
            return None;
        }
        let dim = self.vecs.row_len(0);
        if dim == 0 {
            return None;
        }
        let elems = n.checked_mul(dim)?;
        let mut ids = Vec::with_capacity(n);
        let mut v16: Vec<u16> = Vec::with_capacity(elems);
        for i in 0..n {
            if self.vecs.row_len(i) != dim {
                return None;
            }
            ids.push(self.vecs.id(i));
            if self.vecs.mode_flat() && self.vecs.is_f16 {
                v16.extend_from_slice(&self.vecs.flat16[i * dim..(i + 1) * dim]);
            } else if self.vecs.mode_flat() {
                v16.extend(
                    self.vecs.flat[i * dim..(i + 1) * dim]
                        .iter()
                        .map(|&x| f32_to_f16_bits(x)),
                );
            } else {
                v16.extend(self.vecs.legacy[i].1.iter().map(|&x| f32_to_f16_bits(x)));
            }
        }
        Some((ids, v16, dim))
    }

    fn row_f16(&self, i: usize) -> Vec<u16> {
        if self.vecs.mode_flat() && self.vecs.is_f16 {
            let d = self.vecs.dim;
            return self.vecs.flat16[i * d..(i + 1) * d].to_vec();
        }
        self.vecs
            .row_f32(i)
            .iter()
            .map(|&x| f32_to_f16_bits(x))
            .collect()
    }

    /// This index's view of the installed graph (lazily computed once per
    /// graph generation). None = no graph / incompatible -> exact scan.
    pub fn ann_view(&self) -> Option<std::sync::Arc<crate::ann::View>> {
        let h = crate::ann::current()?;
        let gen = crate::ann::generation();
        let mut g = self.ann_cache.lock().ok()?;
        if let Some(v) = g.as_ref() {
            if v.gen == gen && std::sync::Arc::ptr_eq(&v.hnsw, &h) {
                return if v.ok { Some(v.clone()) } else { None };
            }
        }
        let n = self.vecs.len();
        let mut reason = String::new();
        let mut ok = true;
        if self.era.map(|e| e.0) != Some(h.era) {
            ok = false;
            reason = "era mismatch".into();
        } else if n == 0 || self.vecs.row_len(0) != h.dim {
            ok = false;
            reason = format!("dim mismatch (graph {})", h.dim);
        }
        let mut row_of = Vec::new();
        let mut uncovered = Vec::new();
        if ok {
            let mut pos: HashMap<u64, u32> = HashMap::with_capacity(n);
            for i in 0..n {
                pos.insert(self.vecs.id(i), i as u32);
            }
            let mut covered = vec![false; n];
            row_of = h
                .ids
                .iter()
                .map(|id| match pos.get(id) {
                    Some(&r) => {
                        covered[r as usize] = true;
                        r
                    }
                    None => u32::MAX,
                })
                .collect();
            uncovered = (0..n as u32).filter(|&r| !covered[r as usize]).collect();
            // Content check on a deterministic sample: a sidecar from another
            // store with the same era and overlapping ids must not steer.
            let step = (h.n / 256).max(1);
            let mut bad = 0usize;
            let mut checked = 0usize;
            for a in (0..h.n).step_by(step) {
                let r = row_of[a];
                if r == u32::MAX {
                    continue;
                }
                checked += 1;
                if self.row_f16(r as usize)[..] != h.vecs[a * h.dim..(a + 1) * h.dim] {
                    bad += 1;
                }
            }
            let thresh = crate::ann::env_usize("SUBSTRATE_ANN_REBUILD_UNCOVERED", 50_000);
            if bad > 0 {
                ok = false;
                reason = format!("content mismatch {bad}/{checked} sampled rows");
                crate::ann::want_rebuild();
            } else if uncovered.len() > n / 2 {
                ok = false;
                reason = format!(
                    "graph covers too little ({} of {} rows uncovered)",
                    uncovered.len(),
                    n
                );
                crate::ann::want_rebuild();
            } else if uncovered.len() > thresh {
                crate::ann::want_rebuild();
            }
            eprintln!(
                "augmem: ann view gen {gen}: graph n={} index rows={n} uncovered={} sample_checked={checked} ok={ok} {reason}",
                h.n,
                uncovered.len()
            );
        } else {
            eprintln!("augmem: ann view gen {gen}: incompatible ({reason})");
            crate::ann::want_rebuild();
        }
        let v = std::sync::Arc::new(crate::ann::View {
            gen,
            hnsw: h,
            row_of,
            uncovered,
            ok,
            reason,
        });
        *g = Some(v.clone());
        if ok {
            Some(v)
        } else {
            None
        }
    }

    /// ANN dense lane: graph candidates + every uncovered row, all re-scored
    /// with the exact f64 dot, ordered exactly like `semantic_rank`, deduped
    /// to parents. None = use the exact scan.
    pub fn ann_query_parents(&self, qvec: &[f32], k: usize) -> Option<Vec<(u64, f64)>> {
        let v = self.ann_view()?;
        if qvec.len() != v.hnsw.dim {
            return None;
        }
        let p = crate::ann::Params::from_env();
        let mut ef = p.ef_search.max(2 * k + 64).min(p.ef_max.max(k));
        loop {
            let pos = v.hnsw.search(qvec, ef);
            let mut scored: Vec<(u64, f64)> = Vec::with_capacity(pos.len() + v.uncovered.len());
            for &a in &pos {
                let r = v.row_of[a as usize];
                if r != u32::MAX {
                    scored.push((self.vecs.id(r as usize), self.vecs.dot(r as usize, qvec)));
                }
            }
            for &r in &v.uncovered {
                scored.push((self.vecs.id(r as usize), self.vecs.dot(r as usize, qvec)));
            }
            scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let mut seen = std::collections::HashSet::new();
            let mut out = Vec::with_capacity(k);
            for (row, score) in scored {
                let ret = *self.ret_of.get(&row).unwrap_or(&row);
                if seen.insert(ret) {
                    out.push((ret, score));
                    if out.len() >= k {
                        break;
                    }
                }
            }
            if out.len() >= k || ef >= v.hnsw.n || ef >= p.ef_max {
                return Some(out);
            }
            ef = (ef * 2).min(p.ef_max).min(v.hnsw.n.max(1));
        }
    }

    /// Reciprocal-rank fusion of the lexical and dense slates.
    ///
    /// RRF and not a weighted score sum, deliberately: BM25 scores and cosines
    /// live on different, corpus-dependent scales, and any fixed weight between
    /// them is a hyperparameter smuggled in as a constant. RRF only uses rank
    /// order, so it has one knob (`rrf_k`) with a known meaning.
    ///
    /// NO CLAIM IS MADE THAT THIS BEATS EITHER LANE ALONE. It is wired, tested
    /// and reachable; which of the three to serve is a question for the
    /// instrument being built in lane local_e340e62d, and this file does not
    /// pre-empt it.
    pub fn hybrid_query_parents(
        &self,
        q: &str,
        qvec: &[f32],
        k: usize,
        w: Weights,
        rrf_k: f64,
    ) -> Vec<(u64, f64)> {
        // legacy entry point is now a thin delegate to the budgeted form with the ORIGINAL derived
        // pool (max(10*k, 64) per lane) so every existing call site and receipt stays bit-
        // identical. Explicit budgets live on the new fn below.
        let legacy = (k * 10).max(64);
        self.hybrid_query_parents_budgeted(q, qvec, k, w, rrf_k, legacy, legacy)
    }

    /// Budgeted hybrid fusion with candidate provenance.. `lexical_budget` and `dense_budget` are
    /// the per-lane pool depths fused by RRF; passing the legacy derived value for both reproduces
    /// `hybrid_query_parents` bit-identically (unit-tested). The fusion itself is UNCHANGED — same
    /// rrf_k, same tie-break — so no retrieval claim is made here.
    pub fn hybrid_query_parents_budgeted(
        &self,
        q: &str,
        qvec: &[f32],
        k: usize,
        w: Weights,
        rrf_k: f64,
        lexical_budget: usize,
        dense_budget: usize,
    ) -> Vec<(u64, f64)> {
        let mut score: HashMap<u64, f64> = HashMap::new();
        for (rank, (id, _)) in self
            .query_parents_raw(q, lexical_budget, w)
            .into_iter()
            .enumerate()
        {
            *score.entry(id).or_insert(0.0) += Self::rrf_term(rrf_k, rank);
        }
        for (rank, (id, _)) in self
            .semantic_query_parents(qvec, dense_budget)
            .into_iter()
            .enumerate()
        {
            *score.entry(id).or_insert(0.0) += Self::rrf_term(rrf_k, rank);
        }
        // W3-P2 EDGE-SEEDED PRIOR LANE (SUBSTRATE_EDGES_LANE=1 only): neighbours
        // of the top fused seeds over typed edges get w * seed score (absent
        // ones enter the pool). None = this block is skipped: bit-identical.
        if let Some(lane) = &self.edge_lane {
            lane.apply(&mut score);
        }
        if let Some(ev) = self.temporal_events.as_ref().filter(|g| g.is_enabled()) {
            ev.expand_recall_pool_scoped(&mut score, &self.ret_of, &self.live_parents);
        }
        let mut v: Vec<(u64, f64)> = score.into_iter().collect();
        v.sort_by(Self::cmp_score_desc_id_asc);
        v.truncate(k);
        v
    }

    /// Candidate provenance for one hybrid query — the Day-2
    /// "no silent candidate loss" instrument. Reports what each lane
    /// actually contributed at the given budgets, the union size, and how
    /// much truncation to `k` discarded. Purely diagnostic: ranking is
    /// untouched.
    pub fn hybrid_trace(
        &self,
        q: &str,
        qvec: &[f32],
        k: usize,
        w: Weights,
        rrf_k: f64,
        lexical_budget: usize,
        dense_budget: usize,
    ) -> HybridTrace {
        let lex: Vec<u64> = self
            .query_parents(q, lexical_budget, w)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let den: Vec<u64> = self
            .semantic_query_parents(qvec, dense_budget)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        let mut union: Vec<u64> = Vec::with_capacity(lex.len() + den.len());
        union.extend_from_slice(&lex);
        for id in &den {
            if !union.contains(id) {
                union.push(*id);
            }
        }
        let overlap = lex.len() + den.len() - union.len();
        let fused =
            self.hybrid_query_parents_budgeted(q, qvec, k, w, rrf_k, lexical_budget, dense_budget);
        HybridTrace {
            lexical_ids: lex,
            dense_ids: den,
            union_size: union.len(),
            overlap,
            fused_emitted: fused.len(),
            truncated_away: union.len().saturating_sub(fused.len()),
        }
    }
}

// ---------------------------------------------------------------------------
// THE GRADER
// ---------------------------------------------------------------------------

/// WHY a question missed. The point of the laboratory is that this is knowable:
/// on the live store a miss is a miss, and the taxonomy has to be reconstructed
/// by hand afterwards from 30 rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MissClass {
    /// The answer node received NO score: not one query term reached it. There
    /// is no ranking fix for this; the question has no discriminating term in
    /// common with its answer.
    NoDiscriminatingTerm,
    /// Scored, but outside the top 10k. A deep ranking loss.
    DeepPoolLoss,
    /// Scored inside the pool but outside the emit width. A ranking loss the
    /// emit cut decided.
    RankingLoss,
    /// The answer node scored EXACTLY the same as the node that displaced it.
    /// The ranker did not lose; it had nothing to rank on.
    TieBreakLoss,
    /// The answer node WAS emitted and the criterion still said no. This is a
    /// grader defect, not a retrieval failure, and it is separated out so it
    /// can never be quietly counted as one.
    EmittedButNotBorne,
    /// A SUPERSEDED version of the answer was emitted and the current one was
    /// not. The system found the right document and the wrong generation of it.
    /// Generation 1 could not express this failure because it had no notion of
    /// a fact changing; on the live store it is one of the ways a confident
    /// answer is wrong.
    SupersededPreferred,
    /// UNANSWERABLE ITEM, and the system answered anyway. The absence family's
    /// characteristic failure: something scored above the abstention floor when
    /// nothing should have.
    FailedToAbstain,
}

// ---------------------------------------------------------------------------
// THE ANSWER CRITERION
// ---------------------------------------------------------------------------

/// WHAT COUNTS AS BEARING THE ANSWER. Deliberately strict and mechanical -- no
/// LLM judge. The docs rule out LLM judges via LoCoMo and never say what their
/// own judge is; this is the answer to that, and its weakness (it is literal)
/// is visible rather than hidden behind a model's opinion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Criterion {
    /// GENERATION 1's criterion: 90% of the answer's tokens present anywhere in
    /// the emitted text. Kept EXACTLY as it was so that every number published
    /// from an r0..r7 corpus reproduces. It is not used for generation-2 sets
    /// and it should not be: see `NonceAnchored`.
    TokenOverlap90,
    /// GENERATION 2's criterion: the answer's NONCE must be present, AND 90% of
    /// the answer's tokens.
    ///
    /// The nonce anchor is not belt-and-braces, it is load-bearing. Generation
    /// 2 ships a `right-fact-wrong-entity` distractor that carries the gold's
    /// exact numeral attached to a different person. Under `TokenOverlap90`
    /// that document scores 9 of 10 answer tokens and is ACCEPTED -- the
    /// criterion would grade "the right number about the wrong human" as a hit,
    /// which is precisely the LoCoMo failure the grader exists to avoid.
    NonceAnchored,
    /// SCOPED GOLD-RETRIEVAL. Not a text criterion at all: the item is a hit iff one of its gold
    /// PARENT ids appears in the top-k DISTINCT PARENTS of a ranking restricted to the item's own
    /// haystack (namespace subtree, from the adapter's `haystack_ns` pointer or the gold-session
    /// fallback). No admission scan, no `bears_answer`: `grade_set` dispatches to
    /// `grade_set_gold_retrieval` before any text is assembled, so this variant never reaches
    /// `bears_answer`.
    GoldRetrieval,
}

fn bears_answer(emitted: &str, answer: &str, nonce: &str, c: Criterion) -> bool {
    let e = emitted.to_lowercase();
    if c == Criterion::NonceAnchored && !e.contains(&nonce.to_lowercase()) {
        return false;
    }
    let toks = tokenize(answer);
    if toks.is_empty() {
        return false;
    }
    let present = toks.iter().filter(|t| e.contains(t.as_str())).count();
    present * 10 >= toks.len() * 9
}

// ---------------------------------------------------------------------------
// PLANTED EFFECTS -- how the instrument gets calibrated
// ---------------------------------------------------------------------------

/// A DEGRADATION OF KNOWN MAGNITUDE, injected on purpose.
///
/// A corpus nobody has calibrated is a common source of misleading results:
/// an instrument that has never been shown to detect a real effect, and
/// never been shown to stay quiet when there is none. Both directions are
/// checked here.
#[derive(Debug, Clone, Copy)]
pub enum Plant {
    /// The control. Nothing is planted; any measured delta is noise.
    None,
    /// Every gold of a pseudorandom `frac` of items is removed from the ranking
    /// before the emit cut. The number of outcomes this FORCES to change is
    /// known exactly from the baseline run, so "did the instrument recover the
    /// planted effect" has an arithmetic answer and not an impression.
    DropGold { frac: f64, seed: u64 },
    /// Softer, and flows through scoring rather than around it: the gold's
    /// score is multiplied by `1 - penalty` for a pseudorandom `frac` of items,
    /// so whether the outcome changes depends on the crowd it was beating.
    /// This is the plant that resembles a real ranking regression.
    DemoteGold { frac: f64, penalty: f64, seed: u64 },
}

impl Plant {
    fn hits_item(&self, qi: usize) -> bool {
        let (frac, seed) = match self {
            Plant::None => return false,
            Plant::DropGold { frac, seed } => (*frac, *seed),
            Plant::DemoteGold { frac, seed, .. } => (*frac, *seed),
        };
        // splitmix64 of (qi, seed): a stable, uniform, seed-controlled subset.
        let mut z = (qi as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(seed.wrapping_mul(0xBF58_476D_1CE4_E5B9));
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        ((z >> 11) as f64 / (1u64 << 53) as f64) < frac
    }
}

// ---------------------------------------------------------------------------
// THE REPORT
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct SetReport {
    pub set_name: String,
    pub family: String,
    /// Raw item count. NOT the denominator.
    pub n_items: usize,
    /// THE DENOMINATOR: adjudicated AND answerable.
    pub ceiling: usize,
    pub n_unanswerable: usize,
    pub n_dropped: usize,

    /// PRIMARY, over `ceiling`. Did the emitted text bear the answer?
    pub hits: usize,
    /// THE SAME SCORE, computed by a scorer that reads `gold_nodes[0]` and
    /// throws the rest away. Reported next to `hits` on every run, because that
    /// bug cost 22.7 points of hidden delivery once and nothing in the output
    /// would have shown it.
    pub gold0_hits: usize,
    /// Over `n_unanswerable`: the system correctly returned nothing.
    pub abstain_correct: usize,

    /// (n, hits) per tier: easy, medium, limit.
    pub tier_n: [usize; 3],
    pub tier_hits: [usize; 3],

    pub aa_discordant: usize,
    pub forced_move_changed: usize,
    pub forced_move_n: usize,
    pub negative_control_false_accepts: usize,
    /// Re-grade with every gold's own text removed from the slate. Any hit here
    /// is the criterion being satisfied by something that is not the answer.
    pub leak_hits: usize,
    /// SHUFFLED NEGATIVE: each question graded against another item's answer.
    /// Must land at chance, which for unique nonces is zero.
    pub shuffled_hits: usize,

    pub median_answer_rank: usize,
    pub misses: Vec<(usize, MissClass)>,
    /// Per-item outcome, in item order, for paired testing between arms. A
    /// paired test is the only kind this instrument has the power for.
    pub per_item_hit: Vec<bool>,
    /// Which items the plant touched. Empty when nothing was planted.
    pub planted: Vec<bool>,
    /// (best gold id, 1-based rank or None). THE SRS TRAINING ROWS. Emitted by
    /// the grader because the grader is the only thing that knows both which
    /// node should have come back and where it actually sat.
    pub outcomes: Vec<(u64, Option<usize>)>,
    pub interpretable: bool,
    /// SCOPED GOLD-RETRIEVAL only: mean per-item chance floor
    /// (P(any gold parent in a random top-k), averaged over the ceiling).
    /// 0.0 on text-criterion runs.
    pub chance_floor: f64,
    /// Prereg guard 5: golds that did not resolve to a live node. Any
    /// non-zero VOIDS the certification (adapter arithmetic, not a miss).
    pub gold_unresolved: usize,
    /// Binomial 95% upper bound applied to the shuffled control (gold runs).
    pub shuffled_bound: f64,
}

impl SetReport {
    pub fn rate(&self) -> f64 {
        if self.ceiling == 0 {
            return 0.0;
        }
        self.hits as f64 / self.ceiling as f64
    }
    pub fn gold0_rate(&self) -> f64 {
        if self.ceiling == 0 {
            return 0.0;
        }
        self.gold0_hits as f64 / self.ceiling as f64
    }
    pub fn abstain_rate(&self) -> f64 {
        if self.n_unanswerable == 0 {
            return 0.0;
        }
        self.abstain_correct as f64 / self.n_unanswerable as f64
    }
    pub fn tier_rate(&self, t: usize) -> f64 {
        if self.tier_n[t] == 0 {
            return 0.0;
        }
        self.tier_hits[t] as f64 / self.tier_n[t] as f64
    }
    /// MRR over the adjudicated+answerable items (`outcomes`); unscored
    /// items contribute 0.
    pub fn mrr(&self) -> f64 {
        if self.outcomes.is_empty() {
            return 0.0;
        }
        self.outcomes
            .iter()
            .map(|(_, r)| r.map(|x| 1.0 / x as f64).unwrap_or(0.0))
            .sum::<f64>()
            / self.outcomes.len() as f64
    }

    /// Fraction of `outcomes` whose best gold sat at rank <= k. P@1 is
    /// `rank_rate_at(1)`; hit@k / R@k are the same call at k.
    pub fn rank_rate_at(&self, k: usize) -> f64 {
        if self.outcomes.is_empty() {
            return 0.0;
        }
        self.outcomes
            .iter()
            .filter(|(_, r)| r.map(|x| x <= k).unwrap_or(false))
            .count() as f64
            / self.outcomes.len() as f64
    }

    pub fn miss_counts(&self) -> Vec<(MissClass, usize)> {
        let mut m: HashMap<MissClass, usize> = HashMap::new();
        for (_, c) in &self.misses {
            *m.entry(*c).or_insert(0) += 1;
        }
        let mut v: Vec<(MissClass, usize)> = m.into_iter().collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1));
        v
    }
}

const DEEP_POOL: usize = 10_000;

/// TEMPORAL RECENCY LANE: the horizon in days over which event-time recency decays linearly to (and
/// beyond) zero.
const TEMPORAL_HORIZON_DAYS: f64 = 90.0;

/// The temporal lane's deterministic "now" anchor (2026-09-26T00:00:00Z).
/// Build-time constant so scores are reproducible; the grade path treats
/// it as part of the instrument and never reads the wall clock.
const NOW_ANCHOR_DEFAULT: i64 = 1_784_246_400;

/// GRADE ONE SET.
///
/// Two things here are different from generation 1 and both were bought with
/// real losses:
///
///   * `gold_nodes` IS A SET. Every legitimately-correct node counts, and the
///     score a `gold_nodes[0]`-only scorer would have produced is computed
///     alongside and reported, so that bug can never hide again.
///   * The DENOMINATOR is the adjudicated ceiling, never the item count.
/// THE DENSE-RRF LANE. Everything the armed grader needs beyond the index itself: one query vector
/// per adjudicated item, precomputed ONCE by the caller (encoder opened once, era-checked once,
/// refusing on mismatch exactly like the live query path) and keyed (set name, item index). `None`
/// = lane off = the pre-lane lexical path, byte-identical.
pub struct DenseRrf {
    /// The RRF constant. FIXED at 60.0 by the prereg -- the query path's own
    /// documented value (main.rs `--hybrid`), not fitted here.
    pub rrf_k: f64,
    /// (set name, item index) -> query vector, `build_text("", "", question)`.
    pub qvecs: std::collections::HashMap<(String, usize), Vec<f32>>,
}

pub fn grade_set(
    store: &Store,
    idx: &Index,
    set: &crate::lab::QSet,
    k: usize,
    w: Weights,
    criterion: Criterion,
    plant: Plant,
    dense: Option<&DenseRrf>,
) -> Result<SetReport> {
    if set.sealed {
        return Err(crate::store::StoreError::Backend(format!(
            "REFUSING to grade '{}': it is SEALED. A held-out set that gets scored is not held \
             out, and the last one in this deployment was contaminated to the point that \
             heldout_questions_clean = 0 -- nothing measured against it estimated generalisation \
             at all. Unseal it deliberately (`--unseal-i-am-making-a-decision`) or leave it alone.",
            set.name
        )));
    }
    // SCOPED GOLD-RETRIEVAL: a separate, rank-based grading path. Fenced here -- nothing below this
    // dispatch (text assembly, bears_answer, leak/neg-template controls) applies.
    if criterion == Criterion::GoldRetrieval {
        return grade_set_gold_retrieval(store, idx, set, k, w, dense);
    }
    let mut r = SetReport {
        set_name: set.name.clone(),
        family: set.family.name().to_string(),
        n_items: set.items.len(),
        ceiling: set.ceiling(),
        n_unanswerable: set.n_unanswerable(),
        n_dropped: set.n_dropped(),
        ..Default::default()
    };
    let mut ranks: Vec<usize> = Vec::new();

    for (qi, t) in set.items.iter().enumerate() {
        if !t.adjudicated {
            continue;
        }
        let planted = plant.hits_item(qi);
        r.planted.push(planted);

        // THE DENSE-RRF LANE (prereg above): when armed, the item's FULL
        // ranking is the hybrid RRF slate, not `rank`. Constituent pool is
        // DEEP_POOL (10_000) wide so best-gold ranks and the miss taxonomy
        // keep their meaning below the emit cut; the emit cut, abstain
        // floor, plants and criterion are untouched by this routing.
        let mut full = match dense {
            Some(d) => {
                let key = (set.name.clone(), qi);
                match d.qvecs.get(&key) {
                    Some(qv) => idx.hybrid_query_parents(&t.question, qv, 10_000, w, d.rrf_k),
                    None => {
                        return Err(crate::store::StoreError::Backend(format!(
                            "REFUSING to grade '{}': --dense-rrf is armed but item {qi} has no \
                             precomputed query vector. A silent fallback to lexical here would \
                             grade a different ranker than the one registered.",
                            set.name
                        )))
                    }
                }
            }
            None => idx.rank(&t.question, w),
        };

        // ---- the plant acts HERE, on the ranking, before the emit cut ------
        match plant {
            Plant::None => {}
            Plant::DropGold { .. } => {
                if planted {
                    full.retain(|(id, _)| !t.gold_nodes.contains(id));
                }
            }
            Plant::DemoteGold { penalty, .. } => {
                if planted {
                    for e in full.iter_mut() {
                        if t.gold_nodes.contains(&e.0) {
                            e.1 *= 1.0 - penalty;
                        }
                    }
                    full.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                }
            }
        }

        // THE ABSTENTION FLOOR. Candidates below it are not emitted at all.
        let emitted_hits: Vec<(u64, f64)> = full
            .iter()
            .filter(|(_, s)| *s >= w.abstain_floor)
            .take(k)
            .cloned()
            .collect();

        // ---- unanswerable items are graded on SILENCE ----------------------
        if !t.answerable {
            if emitted_hits.is_empty() {
                r.abstain_correct += 1;
            } else {
                r.misses.push((qi, MissClass::FailedToAbstain));
            }
            continue;
        }

        // Emit the actual text a session would receive.
        let mut emitted = String::new();
        for (id, _) in &emitted_hits {
            if let Some(n) = store.get_node(*id)? {
                emitted.push_str(&n.title);
                emitted.push(' ');
                emitted.push_str(&n.content);
                emitted.push('\n');
            }
        }
        let borne = bears_answer(&emitted, &t.answer_text, &t.nonce, criterion);
        if borne {
            r.hits += 1;
        }
        r.per_item_hit.push(borne);
        let ti = match t.tier {
            crate::lab::Tier::Easy => 0,
            crate::lab::Tier::Medium => 1,
            crate::lab::Tier::Limit => 2,
        };
        r.tier_n[ti] += 1;
        if borne {
            r.tier_hits[ti] += 1;
        }

        // ---- THE gold_nodes[0] TRAP, measured rather than trusted ----------
        // Same slate, but only the FIRST gold is allowed to satisfy the
        // criterion. The gap between this and `hits` is what a scorer that
        // discards siblings would have reported.
        if let Some(g0) = t.gold_nodes.first() {
            let mut only0 = String::new();
            for (id, _) in &emitted_hits {
                if id != g0 {
                    continue;
                }
                if let Some(n) = store.get_node(*id)? {
                    only0.push_str(&n.title);
                    only0.push(' ');
                    only0.push_str(&n.content);
                    only0.push('\n');
                }
            }
            if bears_answer(&only0, &t.answer_text, &t.nonce, criterion) {
                r.gold0_hits += 1;
            }
        }

        // ---- THE LEAK ARM --------------------------------------------------
        // Rebuild the slate WITHOUT any gold. If the criterion still fires, the
        // corpus is leaking the answer through some other node and every number
        // from this run is worthless.
        let mut without = String::new();
        for (id, _) in &emitted_hits {
            if t.gold_nodes.contains(id) {
                continue;
            }
            if let Some(n) = store.get_node(*id)? {
                without.push_str(&n.title);
                without.push(' ');
                without.push_str(&n.content);
                without.push('\n');
            }
        }
        if bears_answer(&without, &t.answer_text, &t.nonce, criterion) {
            r.leak_hits += 1;
        }

        // ---- where did the BEST gold sit? ---------------------------------
        let pos = t
            .gold_nodes
            .iter()
            .filter_map(|g| full.iter().position(|(id, _)| id == g))
            .min();
        ranks.push(pos.map(|p| p + 1).unwrap_or(usize::MAX));
        // The SRS row names the gold that actually came back best, not the one
        // that happened to be written first.
        let best_gold = pos
            .and_then(|p| full.get(p).map(|x| x.0))
            .or_else(|| t.gold_nodes.first().copied())
            .unwrap_or(0);
        r.outcomes.push((best_gold, pos.map(|p| p + 1)));

        if !borne {
            let superseded_emitted = t
                .superseded_nodes
                .iter()
                .any(|s| emitted_hits.iter().any(|(id, _)| id == s));
            let class = if superseded_emitted {
                MissClass::SupersededPreferred
            } else {
                match pos {
                    None => MissClass::NoDiscriminatingTerm,
                    Some(p) if p < emitted_hits.len() => MissClass::EmittedButNotBorne,
                    Some(p) if p >= DEEP_POOL => MissClass::DeepPoolLoss,
                    Some(p) => {
                        let cut = full[emitted_hits.len().saturating_sub(1).min(full.len() - 1)].1;
                        if (full[p].1 - cut).abs() < 1e-12 {
                            MissClass::TieBreakLoss
                        } else {
                            MissClass::RankingLoss
                        }
                    }
                }
            };
            r.misses.push((qi, class));
        }

        // ---- A/A: identical arm, identical slate --------------------------
        // When the dense-RRF lane is armed the A/A re-query runs through the
        // SAME hybrid lane, the SAME qvec and the SAME constituent pool as
        // `full` above (then truncated to k, which is what the lexical path's
        // `idx.query` returns) -- otherwise the armed run would grade one
        // ranker and certify another, and every item would false-flag as
        // discordant. A missing qvec here REFUSES rather than falling back
        // for the same reason as in the ranking above.
        let again = match dense {
            Some(d) => match d.qvecs.get(&(set.name.clone(), qi)) {
                Some(qv) => idx
                    .hybrid_query_parents(&t.question, qv, 10_000, w, d.rrf_k)
                    .into_iter()
                    .take(k)
                    .collect::<Vec<_>>(),
                None => {
                    return Err(crate::store::StoreError::Backend(format!(
                        "REFUSING to grade '{}': --dense-rrf is armed but the A/A control for \
                         item {qi} has no precomputed query vector.",
                        set.name
                    )))
                }
            },
            None => idx.query(&t.question, k, w),
        };
        if again
            .iter()
            .map(|x| x.0)
            .ne(full.iter().take(k).map(|x| x.0))
            && plant_is_none(&plant)
        {
            r.aa_discordant += 1;
        }
    }

    ranks.sort_unstable();
    r.median_answer_rank = ranks.get(ranks.len() / 2).copied().unwrap_or(usize::MAX);

    // ---- FORCED-MOVE CONTROL ----------------------------------------------
    // An A/A floor of zero is only evidence if the instrument can be made to
    // move. If it does not move, the run is UNINTERPRETABLE and quotes no
    // score -- and that gate is IN THE CODE, not in an operator reading a log.
    for t in set.items.iter().filter(|i| i.adjudicated).take(8) {
        r.forced_move_n += 1;
        let a = idx.query(&t.question, k, w);
        let b = idx.query(
            "wholly unrelated interrogation of an absent apparatus",
            k,
            w,
        );
        if a.iter().map(|x| x.0).ne(b.iter().map(|x| x.0)) {
            r.forced_move_changed += 1;
        }
    }

    // ---- NEGATIVE CONTROL: wrong-but-topical must be REJECTED -------------
    for t in set
        .items
        .iter()
        .filter(|i| i.adjudicated && i.answerable)
        .take(64)
    {
        let head: Vec<&str> = t.answer_text.split(' ').take(3).collect();
        let wrong = format!("{} nothing further was established here", head.join(" "));
        if bears_answer(&wrong, &t.answer_text, &t.nonce, criterion) {
            r.negative_control_false_accepts += 1;
        }
    }

    // ---- SHUFFLED NEGATIVE: the set graded against the wrong answers -------
    // Each question is scored against the NEXT item's answer. This must land at
    // chance. It is the control that says the score is about the pairing and
    // not about the corpus being generally full of plausible text.
    let live: Vec<&crate::lab::Item> = set
        .items
        .iter()
        .filter(|i| i.adjudicated && i.answerable)
        .collect();
    for (i, t) in live.iter().enumerate() {
        let other = live[(i + 1) % live.len().max(1)];
        // Dense-RRF armed: the shuffled control queries through the SAME
        // hybrid lane with the item's own qvec (the question text is
        // unchanged; only the ANSWER pairing is shuffled). Unarmed: lexical.
        let orig_qi = set
            .items
            .iter()
            .position(|x| std::ptr::eq(x, *t))
            .unwrap_or(0);
        let hits = match dense {
            Some(d) => match d.qvecs.get(&(set.name.clone(), orig_qi)) {
                Some(qv) => idx.hybrid_query_parents(&t.question, qv, k, w, d.rrf_k),
                None => idx.query(&t.question, k, w),
            },
            None => idx.query(&t.question, k, w),
        };
        let mut emitted = String::new();
        for (id, s) in &hits {
            if *s < w.abstain_floor {
                continue;
            }
            if let Some(n) = store.get_node(*id)? {
                emitted.push_str(&n.title);
                emitted.push(' ');
                emitted.push_str(&n.content);
                emitted.push('\n');
            }
        }
        if bears_answer(&emitted, &other.answer_text, &other.nonce, criterion) {
            r.shuffled_hits += 1;
        }
    }

    r.interpretable = r.forced_move_changed > 0
        && r.aa_discordant == 0
        && r.negative_control_false_accepts == 0
        && r.leak_hits == 0
        && r.shuffled_hits == 0;
    Ok(r)
}

// ---------------------------------------------------------------------------
// SCOPED GOLD-RETRIEVAL -- the certification build pre-registered. Free-text token-
// overlap certification starves at ANY scope on conversational corpora (measured 0/479 globally and
// scoped); this criterion asks the question the instrument CAN answer: did the GOLD SESSION come
// back in the top-k, over only that question's own haystack?
// ---------------------------------------------------------------------------

/// The item's haystack namespace prefix.
///
/// Preferred source: the adapter's verbatim `haystack_ns` pointer,
/// emitted at conversion time and never derived from question text.
/// Fallback (LME qsets predate the pointer): every gold's own namespace
/// minus its last segment -- the session leaf; if all golds agree, that
/// parent IS the haystack root (`lme/<qid>/s18` and `lme/<qid>/s3` both
/// reduce to `lme/<qid>`). When golds DISAGREE the prefix widens until
/// they all fit -- prereg defect M3.1 made live: a scope derived from
/// golds can never be tighter than the golds agree on, and that is
/// recorded in the returned prefix rather than hidden.
fn scope_prefix_for_item(store: &Store, t: &crate::lab::Item) -> Result<String> {
    if let Some(hs) = t.haystack_ns.as_ref() {
        if !hs.is_empty() {
            return Ok(hs.clone());
        }
    }
    let mut roots: Vec<String> = Vec::new();
    for g in &t.gold_nodes {
        if let Some(n) = store.get_node(*g)? {
            let segs: Vec<&str> = n.namespace.split('/').collect();
            if segs.len() >= 2 {
                roots.push(segs[..segs.len() - 1].join("/"));
            } else {
                roots.push(n.namespace.clone());
            }
        }
    }
    let Some(first) = roots.first() else {
        return Ok(String::new());
    };
    if roots.iter().all(|r| r == first) {
        return Ok(first.clone());
    }
    let mut segs: Vec<&str> = first.split('/').collect();
    while segs.len() > 1 {
        segs.pop();
        let p = segs.join("/");
        let with_slash = format!("{p}/");
        if roots.iter().all(|r| r == &p || r.starts_with(&with_slash)) {
            return Ok(p);
        }
    }
    Ok(String::new())
}

/// P(at least one of `g` gold parents inside a uniformly-random top-`k` of
/// `n` distinct parents): the exact hypergeometric chance floor, per item.
pub fn chance_gold_hit(n: usize, g: usize, k: usize) -> f64 {
    if n == 0 || g == 0 || k == 0 {
        return 0.0;
    }
    let k = k.min(n);
    let mut miss = 1.0f64;
    for i in 0..k {
        let den = (n - i) as f64;
        if den <= 0.0 {
            break;
        }
        miss *= n.saturating_sub(g + i) as f64 / den;
    }
    (1.0 - miss).clamp(0.0, 1.0)
}

/// Exact binomial 95% upper bound as a PROPORTION: the smallest h/n such that P(X <= h | Binom(n,
/// p)) >= 0.95. Inverse CDF by term recurrence on the log scale (term(h) = term(h-1) * (n-h+1)/h *
/// p/(1-p)), no log-gamma needed. guards 3/4 demand the EXACT bound; the normal approximation it
/// replaces was anti-conservative at small p and is what voided the first certification attempt.
fn binom95_upper_proportion(p: f64, n: usize) -> f64 {
    if n == 0 {
        return 1.0;
    }
    if p <= 0.0 {
        return 0.0;
    }
    if p >= 1.0 {
        return 1.0;
    }
    let target = 0.95f64;
    let mut log_term = n as f64 * (1.0 - p).ln(); // i = 0
    let mut log_cdf = log_term;
    if log_cdf.exp() >= target {
        return 0.0;
    }
    for h in 1..=n {
        log_term += (((n - h + 1) as f64) / (h as f64) * p / (1.0 - p)).ln();
        // logaddexp(a,b) = max + ln(1 + exp(-|a-b|)), stable at any scale
        let m = log_cdf.max(log_term);
        let diff = (log_cdf - log_term).abs();
        log_cdf = m + (-diff).exp().ln_1p();
        if log_cdf.exp() >= target {
            return h as f64 / n as f64;
        }
    }
    1.0
}

/// Wilson score interval (95%) for a binomial proportion p at n.
pub fn wilson95(p: f64, n: usize) -> (f64, f64) {
    if n == 0 {
        return (0.0, 1.0);
    }
    let z = 1.959_963_984_540_054_f64;
    let nf = n as f64;
    let centre = p + z * z / (2.0 * nf);
    let half = z * (p * (1.0 - p) / nf + z * z / (4.0 * nf * nf)).sqrt();
    let denom = 1.0 + z * z / nf;
    (
        ((centre - half) / denom).max(0.0),
        ((centre + half) / denom).min(1.0),
    )
}

/// Grade one set under `Criterion::GoldRetrieval`. Every item ranks ONLY
/// its haystack; a hit is a gold PARENT id inside the top-k distinct
/// parents of that scoped ranking. Controls: scoped A/A, scoped
/// shuffled-negative against the binomial bound at the run's chance floor,
/// gold resolvability (guard 5), global forced-move. The text-criterion
/// controls (neg-control template, leak arm) do not apply and stay zero.
fn grade_set_gold_retrieval(
    store: &Store,
    idx: &Index,
    set: &crate::lab::QSet,
    k: usize,
    w: Weights,
    dense: Option<&DenseRrf>,
) -> Result<SetReport> {
    let mut r = SetReport {
        set_name: set.name.clone(),
        family: set.family.name().to_string(),
        n_items: set.items.len(),
        ceiling: set.ceiling(),
        n_unanswerable: set.n_unanswerable(),
        n_dropped: set.n_dropped(),
        ..Default::default()
    };

    // GUARD 5 -- gold resolvability. An unresolvable gold is adapter
    // arithmetic, not a miss: it voids the certification outright.
    for t in set.items.iter().filter(|i| i.adjudicated) {
        for g in &t.gold_nodes {
            if store.get_node(*g).ok().flatten().is_none() {
                r.gold_unresolved += 1;
            }
        }
    }

    let parent_of = |id: u64| idx.ret_of.get(&id).copied().unwrap_or(id);
    let live: Vec<(usize, &crate::lab::Item)> = set
        .items
        .iter()
        .enumerate()
        .filter(|(_, i)| i.adjudicated && i.answerable)
        .collect();
    let mut prefixes: Vec<(usize, String)> = Vec::with_capacity(live.len());
    let mut chance_sum = 0.0f64;
    let mut ranks: Vec<usize> = Vec::new();

    for (qi, t) in set.items.iter().enumerate() {
        if !t.adjudicated {
            continue;
        }
        r.planted.push(false);
        let prefix = scope_prefix_for_item(store, t)?;
        // THE DENSE LANE ON THE GOLD PATH: when armed, the item's FULL
        // ranking is the scoped hybrid RRF slate (lexical + dense fused,
        // both scope-fenced) — same fusion the unscoped path grades with.
        // Unarmed: bit-identical scoped lexical ranking, exactly as before.
        let full = match dense {
            Some(d) => {
                let key = (set.name.clone(), qi);
                match d.qvecs.get(&key) {
                    Some(qv) => idx.hybrid_rank_scoped(&t.question, qv, w, &prefix, d.rrf_k),
                    None => {
                        return Err(crate::store::StoreError::Backend(format!(
                            "REFUSING TO GRADE '{}': --dense-rrf is armed but item {qi} has no \
                             precomputed query vector. A silent fallback to lexical here would \
                             grade a different ranker than the one registered.",
                            set.name
                        )))
                    }
                }
            }
            None => idx.rank_scoped(&t.question, w, &prefix),
        };

        // The slate a session would receive: top-k DISTINCT PARENTS of the scoped ranking, abstain
        // floor applied. THE RERANK LANE: when armed, take the top-20 pool instead, rescore by the
        // Offline scorer sidecar's p(yes), stable-sort by score desc with ties kept in engine order, cut to k.
        // Pass 1 of the two-pass protocol: pool_dump writes the pool for the scorer. NEUTRAL
        // INSTRUMENTATION: carry each pool parent's admitting-row score so an offline transform can
        // reproduce the engine's own ordering. The k-cut and every scoring path are untouched;
        // neutrality is gated by G4 (patched-binary outcomes bit-identical to shipped).
        let pool_n = if idx.rerank.is_some() { 20.max(k) } else { k };
        // sibling-family emit dedup. Family key = the row's namespace (ns_of_unit, already interned
        // at build). A family may occupy at most `sibfam_cap` slots; higher-scoring members win,
        // later members are HELD BELOW the cut (they stay in `full`, so nothing is lost — only emit
        // budget is reallocated). Locked top-2 stay unconditionally (MMR contract). Shuffle
        // falsifier permutes family keys with a fixed seed.
        let sibfam_cap = if w.sibfam > 0.0 {
            Some(w.sibfam.max(1.0) as usize)
        } else {
            None
        };
        let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut fam_count: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
        let mut pool: Vec<u64> = Vec::with_capacity(pool_n);
        let mut pool_row_scores: Vec<f64> = Vec::with_capacity(pool_n);
        // TAGPRIOR: apply the multipliers to an OWNED copy and RE-SORT it (score DESC, id ASC — the
        // engine's deterministic tie-break) so the adjusted order is what the k-cut actually
        // consumes. Run 1 forgot this re-sort and the arm was a silent no-op.
        let full: Vec<(u64, f64)> = if w.tagprior > 0.0 {
            let mut v: Vec<(u64, f64)> = full
                .iter()
                .map(|(id, s)| {
                    let mut s = *s;
                    if *idx.title_tag_record.get(id).unwrap_or(&false) {
                        s *= 2.0;
                    } else if *idx.title_tag_generic.get(id).unwrap_or(&false) {
                        s *= 0.5;
                    }
                    (*id, s)
                })
                .collect();
            v.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
            v
        } else {
            full.to_vec()
        };
        for (id, s) in &full {
            // TAGPRIOR multipliers are already baked into `full` above.
            if *s < w.abstain_floor {
                continue;
            }
            let p = parent_of(*id);
            if !seen.insert(p) {
                continue;
            }
            if let Some(cap) = sibfam_cap {
                // find the parent's namespace: rows are parents themselves
                // on g2 (no chunking); resolve via unit index.
                let fam = idx.parent_family(p);
                let fam = if w.sibfam_shuffle {
                    fam.rotate_left(7)
                } else {
                    fam
                };
                let c = fam_count.entry(fam).or_insert(0);
                if *c >= cap {
                    continue;
                }
                *c += 1;
            }
            pool.push(p);
            pool_row_scores.push(*s);
            if pool.len() >= pool_n {
                break;
            }
        }

        // Pass 1: dump the pool (ids + texts) for the external scorer.
        // The question text rides along so the scorer sees ONLY question +
        // candidate — no gold, no siblings (prereg leak guard).
        if let Some(dp) = &idx.pool_dump {
            use std::io::Write;
            let no_sym_ancestors = {
                let mut ok = true;
                let mut cursor = std::path::PathBuf::new();
                for comp in std::path::Path::new(dp).components() {
                    cursor.push(comp.as_os_str());
                    if let Ok(m) = std::fs::symlink_metadata(&cursor) {
                        if m.file_type().is_symlink()
                            && !crate::augmemdb::is_macos_system_root_symlink(&cursor)
                        {
                            ok = false;
                            break;
                        }
                    }
                }
                ok
            };
            let parent_ok = no_sym_ancestors
                && std::path::Path::new(dp)
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(|p| {
                        std::fs::symlink_metadata(p)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                    })
                    .unwrap_or(true);
            let mut dp_oo = std::fs::OpenOptions::new();
            dp_oo.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                dp_oo.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            if let Ok(mut f) = (if parent_ok {
                dp_oo.open(dp)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "symlink parent",
                ))
            }) {
                if f.metadata()
                    .map(|m| m.file_type().is_file())
                    .unwrap_or(false)
                {
                    let cands: Vec<serde_json::Value> = pool
                        .iter()
                        .enumerate()
                        .map(|(pi, p)| {
                            let body = store
                                .get_node(*p)
                                .ok()
                                .flatten()
                                .map(|n| n.content)
                                .unwrap_or_default();
                            serde_json::json!({"id": p, "text": body,
                                "score": pool_row_scores.get(pi).copied().unwrap_or(0.0)})
                        })
                        .collect();
                    let _ = writeln!(
                        f,
                        "{}",
                        serde_json::json!({
                            "set": set.name,
                            "i": qi,
                            "question": t.question,
                            "candidates": cands,
                        })
                    );
                }
            }
        }

        // Pass 2: rerank by the sidecar and cut to k. Unscored candidates
        // sink below all scored ones but keep engine order among themselves.
        let slate: Vec<u64>;
        if let Some(rt) = &idx.rerank {
            let sc: Vec<f64> = pool
                .iter()
                .map(|p| rt.score(&set.name, qi, *p).unwrap_or(-1.0))
                .collect();
            let mut ord: Vec<usize> = (0..pool.len()).collect();
            ord.sort_by(|&a, &b| sc[b].total_cmp(&sc[a]).then(a.cmp(&b)));
            slate = ord.iter().map(|&i| pool[i]).take(k).collect();
        } else {
            slate = pool.iter().copied().take(k).collect();
        }

        // Unanswerable items grade on SILENCE, exactly like the main path.
        if !t.answerable {
            if slate.is_empty() {
                r.abstain_correct += 1;
            } else {
                r.misses.push((qi, MissClass::FailedToAbstain));
            }
            continue;
        }
        prefixes.push((qi, prefix.clone()));

        let golds: std::collections::HashSet<u64> = t.gold_nodes.iter().copied().collect();
        let hit = slate.iter().any(|p| golds.contains(p));
        if hit {
            r.hits += 1;
        }
        r.per_item_hit.push(hit);
        let ti = match t.tier {
            crate::lab::Tier::Easy => 0,
            crate::lab::Tier::Medium => 1,
            crate::lab::Tier::Limit => 2,
        };
        r.tier_n[ti] += 1;
        if hit {
            r.tier_hits[ti] += 1;
        }

        // gold_nodes[0] twin: same slate, only the first gold counts.
        if let Some(g0) = t.gold_nodes.first() {
            if slate.iter().any(|p| p == g0) {
                r.gold0_hits += 1;
            }
        }

        // Best gold's rank over DISTINCT PARENTS (prereg M3.2: membership
        // is checked AFTER unit->parent mapping, never on raw unit ids).
        let mut order = 0usize;
        let mut best: Option<(u64, usize)> = None;
        let mut seenp: std::collections::HashSet<u64> = std::collections::HashSet::new();
        for (id, _) in &full {
            let p = parent_of(*id);
            if seenp.insert(p) {
                order += 1;
                if golds.contains(&p) {
                    best = Some((p, order));
                    break;
                }
            }
        }
        ranks.push(best.map(|b| b.1).unwrap_or(usize::MAX));
        r.outcomes.push((
            best.map(|b| b.0)
                .or_else(|| t.gold_nodes.first().copied())
                .unwrap_or(0),
            best.map(|b| b.1),
        ));

        // Per-item chance floor from THIS item's own haystack.
        let n_scope = idx.units_under(&prefix);
        chance_sum += chance_gold_hit(n_scope, golds.len(), k);

        if !hit {
            let class = match best.map(|b| b.1) {
                None => MissClass::NoDiscriminatingTerm,
                Some(o) if o > DEEP_POOL => MissClass::DeepPoolLoss,
                Some(_) => MissClass::RankingLoss,
            };
            r.misses.push((qi, class));
        }

        // A/A, scoped: same question, same scope, same parent slate. The slate derivation INCLUDING
        // the rerank lane is a deterministic function of the ranking, so the armed arm must re-
        // derive the identical slate or the lane is nondeterministic (prereg guard). DENSE-RRF ON
        // THE GOLD PATH: when the lane is armed the A/A MUST re-run through the SAME hybrid ranking
        // (`hybrid_rank_scoped` + the same qvec), exactly like the answer-bearing path's A/A.
        // Running lexical here while the graded ranking is hybrid measures the lane DELTA
        // (discordant = every item dense moved, e.g. 121/125 on lme-multi-session) and voids the
        // run for a reason that is not nondeterminism. Missing qvec REFUSES, same contract as the
        // primary ranking above.
        let again = match dense {
            Some(d) => match d.qvecs.get(&(set.name.clone(), qi)) {
                Some(qv) => idx.hybrid_rank_scoped(&t.question, qv, w, &prefix, d.rrf_k),
                None => {
                    return Err(crate::store::StoreError::Backend(format!(
                        "REFUSING TO GRADE '{}': A/A control for item {qi} has no precomputed \
                         query vector under an armed dense lane.",
                        set.name
                    )))
                }
            },
            None => idx.rank_scoped(&t.question, w, &prefix),
        };
        let mut seen2: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut again_pool: Vec<u64> = Vec::with_capacity(pool_n);
        for (id, s) in &again {
            if *s < w.abstain_floor {
                continue;
            }
            let p = parent_of(*id);
            if seen2.insert(p) {
                again_pool.push(p);
                if again_pool.len() >= pool_n {
                    break;
                }
            }
        }
        let again_slate: Vec<u64> = if let Some(rt) = &idx.rerank {
            let mut ord: Vec<usize> = (0..again_pool.len()).collect();
            let sc: Vec<f64> = again_pool
                .iter()
                .map(|p| rt.score(&set.name, qi, *p).unwrap_or(-1.0))
                .collect();
            ord.sort_by(|&a, &b| sc[b].total_cmp(&sc[a]).then(a.cmp(&b)));
            ord.iter().map(|&i| again_pool[i]).take(k).collect()
        } else {
            again_pool.iter().copied().take(k).collect()
        };
        if again_slate != slate {
            r.aa_discordant += 1;
        }
    }

    r.chance_floor = if live.is_empty() {
        0.0
    } else {
        chance_sum / live.len() as f64
    };
    ranks.sort_unstable();
    r.median_answer_rank = ranks.get(ranks.len() / 2).copied().unwrap_or(usize::MAX);

    // FORCED-MOVE (global): the instrument must be able to move at all.
    for t in set.items.iter().filter(|i| i.adjudicated).take(8) {
        r.forced_move_n += 1;
        let a = idx.query(&t.question, k, w);
        let b = idx.query(
            "wholly unrelated interrogation of an absent apparatus",
            k,
            w,
        );
        if a.iter().map(|x| x.0).ne(b.iter().map(|x| x.0)) {
            r.forced_move_changed += 1;
        }
    }

    // SHUFFLED NEGATIVE, scoped (prereg guard 3): another item's QUESTION
    // against THIS item's haystack and golds. Must sit under the binomial
    // 95% bound at the run's chance floor.
    let n_live = live.len();
    for (i, (qi, t)) in live.iter().enumerate() {
        let other = live[(i + 1) % n_live.max(1)].1;
        let prefix = prefixes
            .iter()
            .find(|(q, _)| q == qi)
            .map(|(_, p)| p.as_str())
            .unwrap_or("");
        let full = idx.rank_scoped(&other.question, w, prefix);
        let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let golds: std::collections::HashSet<u64> = t.gold_nodes.iter().copied().collect();
        let hit = full
            .iter()
            .map(|(id, _)| parent_of(*id))
            .filter(|p| seen.insert(*p))
            .take(k)
            .any(|p| golds.contains(&p));
        if hit {
            r.shuffled_hits += 1;
        }
    }
    let bound = if n_live > 0 {
        // EXACT binomial 95% upper bound. The normal approximation previously used here was anti-
        // conservative at small p — the technicality that voided the first certification attempt.
        binom95_upper_proportion(r.chance_floor, n_live)
    } else {
        1.0
    };
    r.shuffled_bound = bound;
    r.interpretable = r.ceiling > 0
        && r.aa_discordant == 0
        && r.forced_move_changed > 0
        && r.gold_unresolved == 0
        && (r.shuffled_hits as f64 / n_live.max(1) as f64) <= bound;
    Ok(r)
}

fn plant_is_none(p: &Plant) -> bool {
    matches!(p, Plant::None)
}

// ---------------------------------------------------------------------------
// THE TIE ASSERTION -- the empirical half of the V1-D3 closure
// ---------------------------------------------------------------------------

/// REACHABLE EXACT TIES, measured rather than reasoned about.
///
/// The structural guarantee in `lab.rs` is that no two members of a question's
/// family present the scorer with the same term-frequency input. That is an
/// argument, and generation 1's conditioning defect was also an argument. So
/// this runs the actual scorer at the actual settings and counts actual
/// equalities.
///
/// `b = 0` is the setting that matters: there the length term
/// `(1 - b + b*dl/avg_len)` is EXACTLY 1.0 for every unit, so every difference
/// that comes from length disappears and any two documents with equal term
/// frequencies collapse onto the same score. That is the exact mechanism that
/// produced generation 1's +16.42pp. If the corpus is fixed, `b = 0` is an
/// ordinary point and not a cliff.
///
///
/// The first version of this check counted ANY exact tie in the top 50 and
/// refused the corpus on 600 of 600 questions. That check was wrong, and
/// usefully so.
///
/// At `b = 0` the length term is exactly 1.0 for EVERY document in the store,
/// so a document's score depends on nothing but its term frequencies. Two
/// unrelated background documents that happen to mention the query's attribute
/// the same number of times therefore score EXACTLY equal -- and always will,
/// in any corpus, because that is a property of BM25 at `b = 0` and not a
/// property of the corpus. Demanding zero ties anywhere is demanding something
/// no corpus can deliver, and a gate that cannot be satisfied gets switched off
/// rather than fixed.
///
/// The defect that proved hardest to diagnose was narrower and sharper:
/// THE GOLD tied with the documents competing with it, and an ascending-id
/// tie-break resolved every one of those ties in the gold's favour because the
/// generator had given the gold the lowest id. So what has to be zero is
/// GOLD-INVOLVING ties -- an exact equality between a gold's score and some
/// other document's, anywhere the emit cut could fall. A tie between two
/// non-golds at rank 20 changes no outcome and is reported as an observation.
///
/// AND THE SECOND CORRECTION, same day, after the first pass measured 51
/// gold-involving ties and could not get rid of them.
///
/// They were not the defect. They were the gold tying with an unrelated
/// BACKGROUND document -- and that is unavoidable arithmetic: when a query
/// reduces to one low-cardinality term, a document's score at `b = 0` is a
/// function of one small integer, so collisions across a 120,000-document
/// corpus are certain. Chasing them to zero would mean deforming the corpus to
/// suit a gate.
///
/// So the gate is split, and each half asserts the thing it can:
///
///   IN-FAMILY GOLD TIES  -- the gold tying with a document BUILT TO COMPETE
///                           WITH IT. This is generation 1's defect exactly,
///                           it is entirely under the generator's control, and
///                           it MUST BE ZERO.
///
///   OUT-OF-FAMILY TIES   -- the gold tying with background. Reported, not
///                           refused. What has to hold about these is not that
///                           they are absent but that THE TIE-BREAK IS FAIR:
///                           `tie_gold_wins` versus `tie_groups` should land at
///                           chance, because the ids were shuffled. Generation
///                           1 would have scored 1.000 here.
///
/// Returns (probed, in-family gold ties, out-of-family gold ties, tie groups a
/// gold was in, of those the ones the gold WON on the id tie-break, first
/// in-family offender).
pub struct TieProbe {
    pub probed: usize,
    pub in_family: usize,
    pub out_of_family: usize,
    pub tie_groups: usize,
    pub gold_won: usize,
    pub first_offender: Option<usize>,
}

pub fn count_reachable_ties(
    idx: &Index,
    set: &crate::lab::QSet,
    depth: usize,
    b_values: &[f64],
) -> TieProbe {
    let mut p = TieProbe {
        probed: 0,
        in_family: 0,
        out_of_family: 0,
        tie_groups: 0,
        gold_won: 0,
        first_offender: None,
    };
    for (qi, t) in set.items.iter().enumerate() {
        if !t.adjudicated || t.gold_nodes.is_empty() {
            continue;
        }
        p.probed += 1;
        let mut inf = false;
        let mut outf = false;
        for b in b_values {
            let mut w = Weights::default();
            w.b = *b;
            let v = idx.rank(&t.question, w);
            let top = &v[..depth.min(v.len())];
            for (id, s) in top.iter() {
                if !t.gold_nodes.contains(id) {
                    continue;
                }
                let group: Vec<u64> = top
                    .iter()
                    .filter(|(oid, os)| oid != id && os == s)
                    .map(|(oid, _)| *oid)
                    .collect();
                if group.is_empty() {
                    continue;
                }
                let family_member = group.iter().any(|g| {
                    t.distractor_nodes.contains(g)
                        || t.superseded_nodes.contains(g)
                        || t.gold_nodes.contains(g)
                });
                if family_member {
                    inf = true;
                } else {
                    outf = true;
                }
                // Fairness of the tie-break: `index.rs` resolves equal scores
                // ascending by id, so the gold "wins" iff it holds the lowest
                // id in its tie group. Under shuffled ids this is chance.
                p.tie_groups += 1;
                if group.iter().all(|g| *id < *g) {
                    p.gold_won += 1;
                }
            }
        }
        if inf {
            p.in_family += 1;
            if p.first_offender.is_none() {
                p.first_offender = Some(qi);
            }
        }
        if outf {
            p.out_of_family += 1;
        }
    }
    p
}

/// Jaccard on two SORTED, DEDUPED u32 token-id sets. Sorted-vec intersection: deterministic, no
/// hasher, no randomised state. Redundancy is lexical identity, not importance — no idf weighting
/// here.
fn jaccard_sorted(a: &[u32], b: &[u32]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let (mut i, mut j, mut inter) = (0usize, 0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
        }
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

/// Bounded Levenshtein (early-exit) for the I-27 typo lane. Ported from base.
pub(crate) fn edit_distance_at_most(a: &str, b: &str, max: usize) -> bool {
    let ab: Vec<char> = a.chars().collect();
    let bb: Vec<char> = b.chars().collect();
    if ab.len().abs_diff(bb.len()) > max {
        return false;
    }
    let (n, m) = (ab.len(), bb.len());
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut cur = vec![0usize; m + 1];
    for i in 1..=n {
        cur[0] = i;
        let mut row_min = cur[0];
        for j in 1..=m {
            let cost = usize::from(ab[i - 1] != bb[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            row_min = row_min.min(cur[j]);
        }
        if row_min > max {
            return false;
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[m] <= max
}

#[cfg(test)]
mod typo_lane_gate_tests {
    use super::*;
    use crate::node::{Class, Node};
    use crate::store::Store;

    fn scratch(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("augmem-typo-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    /// (ported): the I-27 typo lane defaults ON. The default is the arm-B behaviour; --no-typo-lane
    /// (Weights.typo_lane = false) is the A/B arm-A flag.
    #[test]
    fn typo_lane_defaults_on() {
        assert!(
            Weights::default().typo_lane,
            "Weights::default().typo_lane must be true"
        );
    }

    /// NSZERO promotion: the tf_ns subsidy is OFF in the default weights. The old default remains
    /// reachable via --nsw 1.5.
    #[test]
    fn nszero_default_is_zero() {
        assert!(
            Weights::default().namespace == 0.0,
            "Weights::default().namespace must be 0.0 (certified winning arm)"
        );
    }

    /// The gate must actually gate: with typo_lane = false, a zero-postings
    /// token contributes nothing (pre-lane behaviour, bit-identical).
    #[test]
    fn typo_lane_gate_blocks_correction_when_off() {
        let p = scratch("gate");
        let mut st = Store::open(&p, 1).expect("open temp store");
        let n = Node::new(
            1,
            "flaistka upkeep",
            "the upkeep spacing of the flaistka machine",
            "test:typo",
            Class::Memory,
            "test:typo",
            0,
        );
        st.put_node(&n).expect("put");
        st.commit().expect("commit fixture");
        let idx = Index::build(&st).expect("build index");

        let on_w = Weights::default();
        let mut off_w = Weights::default();
        off_w.typo_lane = false;

        // 'flaistea' has zero postings; the lane must surface the
        // flaistka-bearing unit when ON and return nothing for the
        // miss-token contribution when OFF... but the query's other tokens
        // still hit, so the gate is observed through the RANK ORDER/score,
        // not through emptiness. Use a query whose ONLY rare token misses.
        let on = idx.rank("flaistea", on_w);
        let off = idx.rank("flaistea", off_w);
        assert!(!on.is_empty(), "lane ON must recover the flaistka unit");
        assert!(off.is_empty(), "lane OFF: zero-postings token = no hits");
        let _ = std::fs::remove_dir_all(&p);
    }

    /// Multi-candidate form: an equidistant tie must surface BOTH
    /// candidates (cap 4) so the rest of the query can disambiguate.
    #[test]
    fn correct_candidates_returns_min_distance_set() {
        let p = scratch("cands");
        let mut st = Store::open(&p, 1).expect("open temp store");
        for (i, term) in ["flaistka", "flaistwa", "unrelatedterm"].iter().enumerate() {
            let n = Node::new(
                i as u64 + 1,
                *term,
                &format!("body about {term}"),
                "test:typo",
                Class::Memory,
                "test:typo",
                0,
            );
            st.put_node(&n).expect("put");
        }
        st.commit().expect("commit fixture");
        let idx = Index::build(&st).expect("build index");
        let cands = idx.correct_candidates("flaistea", 4);
        assert!(cands.contains(&"flaistka".to_string()), "got {cands:?}");
        assert!(cands.contains(&"flaistwa".to_string()), "got {cands:?}");
        assert!(!cands.contains(&"unrelatedterm".to_string()));
        let _ = std::fs::remove_dir_all(&p);
    }

    /// Clean queries must be untouched: a token that already has postings
    /// is never substituted (bit-identical pre/post lane on clean input).
    #[test]
    fn typo_lane_never_perturbs_exact_hits() {
        let p = scratch("clean");
        let mut st = Store::open(&p, 1).expect("open temp store");
        let n = Node::new(
            1,
            "flaistka upkeep",
            "the upkeep spacing of the flaistka machine",
            "test:typo",
            Class::Memory,
            "test:typo",
            0,
        );
        st.put_node(&n).expect("put");
        st.commit().expect("commit fixture");
        let idx = Index::build(&st).expect("build index");
        let mut off_w = Weights::default();
        off_w.typo_lane = false;
        let on = idx.rank("flaistka upkeep", Weights::default());
        let off = idx.rank("flaistka upkeep", off_w);
        assert_eq!(on, off, "clean query must be bit-identical on/off");
        let _ = std::fs::remove_dir_all(&p);
    }

    /// Bounded Levenshtein sanity (base's early-exit port).
    #[test]
    fn edit_distance_bounds() {
        assert!(edit_distance_at_most("flaistea", "flaistka", 1));
        assert!(!edit_distance_at_most("flaistea", "flaistwa", 0));
        assert!(edit_distance_at_most("kitten", "sitten", 1));
        assert!(!edit_distance_at_most("abc", "xyz", 1));
        assert!(edit_distance_at_most("a", "abcd", 3));
        assert!(!edit_distance_at_most("a", "abcde", 3));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binom95_upper_matches_exact_reference() {
        // Reference values computed independently via exact Bernoulli
        // enumeration (math.comb sums) — NOT the function under test.
        // (p, n) -> expected proportion:
        assert!((binom95_upper_proportion(0.023, 479) - 17.0 / 479.0).abs() < 1e-9);
        assert!((binom95_upper_proportion(0.5, 40) - 0.625).abs() < 1e-9);
        assert!((binom95_upper_proportion(0.1, 20) - 0.2).abs() < 1e-9);
        assert!((binom95_upper_proportion(0.3, 479) - 160.0 / 479.0).abs() < 1e-9);
        // degenerate endpoints
        assert_eq!(binom95_upper_proportion(0.0, 100), 0.0);
        assert_eq!(binom95_upper_proportion(1.0, 100), 1.0);
        assert_eq!(binom95_upper_proportion(0.5, 0), 1.0);
        // monotone non-decreasing in p
        let mut last = 0.0;
        for i in 0..=20 {
            let p = i as f64 / 20.0;
            let b = binom95_upper_proportion(p, 60);
            assert!(b >= last - 1e-12, "not monotone at p={p}");
            last = b;
        }
    }
    use crate::node::{Class, Node};
    use crate::store::Store;

    fn scratch(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("augmem-index-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn k1_changes_ranking_without_changing_fixed_slate_width() {
        let p = scratch("k1-regression");
        let mut st = Store::open(&p, 1).expect("open temp store");

        // A and B carry the same title/namespace signal. A is short and gets
        // the query terms from its title; B repeats `beta` eight times in the
        // body. The remaining four rows are low-signal controls. This fixture
        // makes the saturation/length coupling observable without changing k.
        let rows = [
            (
                1,
                "alpha beta",
                "fillone filltwo fillthree fillfour",
                "alpha beta",
            ),
            (
                2,
                "alpha beta",
                "beta beta beta beta beta beta beta beta fillone filltwo",
                "alpha beta",
            ),
            (
                3,
                "gamma delta",
                "alpha beta fillone filltwo fillthree",
                "gamma delta",
            ),
            (
                4,
                "gamma delta",
                "alpha beta fillone filltwo fillthree",
                "gamma delta",
            ),
            (
                5,
                "gamma delta",
                "alpha beta fillone filltwo fillthree",
                "gamma delta",
            ),
            (
                6,
                "gamma delta",
                "alpha beta fillone filltwo fillthree",
                "gamma delta",
            ),
        ];
        for (id, title, content, namespace) in rows {
            let n = Node::new(id, title, content, namespace, Class::Memory, "test:k1", 0);
            st.put_node(&n).expect("put node");
        }
        st.commit().expect("commit fixture");

        let idx = Index::build(&st).expect("build index");
        // NSZERO PROMOTION: Weights::default().namespace is now 0.0. This test's expectations were
        // derived under the OLD 1.5 default and its subject is k1 sensitivity, not the namespace
        // weight -- so pin the old value explicitly rather than re-deriving the slate. nszero pin
        // above, and MMR/b pins here: the subject is k1 sensitivity, not MMR diversity or length
        // normalisation — the mmr=true and b=0.001 defaults reorder the slate out from under the
        // fixed expectations.
        let default_w = Weights {
            namespace: 1.5,
            b: 0.75,
            mmr: false,
            ..Weights::default()
        };
        let mut low_k1_w = Weights {
            namespace: 1.5,
            b: 0.75,
            mmr: false,
            ..Weights::default()
        };
        low_k1_w.k1 = 0.5;

        let default = idx.query_parents("alpha beta", 6, default_w);
        let low_k1 = idx.query_parents("alpha beta", 6, low_k1_w);
        assert_eq!(default.len(), 6, "default must retain six distinct parents");
        assert_eq!(low_k1.len(), 6, "k1 arm must retain six distinct parents");
        let default_ids: Vec<u64> = default.iter().map(|(id, _)| *id).collect();
        let low_ids: Vec<u64> = low_k1.iter().map(|(id, _)| *id).collect();
        assert_eq!(default_ids, vec![2, 1, 3, 4, 5, 6]);
        assert_eq!(low_ids, vec![1, 2, 3, 4, 5, 6]);

        let _ = std::fs::remove_dir_all(&p);
    }
}

// ---------------------------------------------------------------------------
// THE PPR LANE — lexical-kNN personalised PageRank over the emitted pool. registered BEFORE this
// code existed. Read it before changing anything here.
//
// Mechanism, in one paragraph. The g2 store has no graph to walk (relations 0
// rows, hash-dupes 0, chunk links 0 — the pprprobe structural null), so the
// adjacency is built FRESH PER QUERY over the top `ppr_pool` BM25 parents:
// each member is represented by its QUERY-TERM MATCH SET (the admitted
// idf-surviving terms that give it positive weighted tf), members connect to
// their top-k Jaccard neighbours, and personalised power iteration
// (alpha=0.85, seed = BM25 share) spreads mass through query-term pileups.
// Fusion is VOTE-NEVER-DISPLACE: `score *= 1 + W * mass`, mass >= 0, so the
// factor is >= 1 and nothing is ever removed or down-weighted. The tail
// ranking below the pool is untouched — its scores cannot overtake boosted
// pool members because every pool member's score only rises.
// ---------------------------------------------------------------------------

/// The match set of one node id: the admitted terms whose postings give the
/// node positive weighted tf via any of its units. Parent ids may own several
/// units (chunked docs); a term matches the PARENT if any unit of it matches.
///
/// Returns a sorted Vec<u32> of term-slot indices (positions into `terms`),
/// sorted and deduped — set semantics with a deterministic layout.
fn ppr_match_set(
    nid: u64,
    units_of: &HashMap<u64, Vec<u32>>,
    postings: &HashMap<String, Vec<Posting>>,
    terms: &[String],
    w: Weights,
) -> Vec<u32> {
    let mut set: Vec<u32> = Vec::new();
    let Some(uls) = units_of.get(&nid) else {
        return set;
    };
    for (ti, t) in terms.iter().enumerate() {
        let Some(plist) = postings.get(t) else {
            continue;
        };
        'pl: for p in plist {
            if !uls.contains(&p.unit) {
                continue;
            }
            let tf = w.title * p.tf_title as f64
                + w.body * p.tf_body as f64
                + w.namespace * p.tf_ns as f64;
            if tf > 0.0 {
                set.push(ti as u32);
                break 'pl;
            }
        }
    }
    set
}

/// Jaccard over two sorted term-slot sets. extract an explicit absolute date from a query. Month
/// name (full or 3-letter, case-insensitive) and/or a 4-digit year, optionally with a day number
/// after the month ("October 13, 2023" -> (2023, 10, Some(13))). A bare year alone also matches
/// (year-only). None if the query carries no absolute date expression.
fn parse_query_date(q: &str) -> Option<(u16, Option<u8>, Option<u8>)> {
    const MONTHS: [(&str, u8); 12] = [
        ("january", 1),
        ("february", 2),
        ("march", 3),
        ("april", 4),
        ("may", 5),
        ("june", 6),
        ("july", 7),
        ("august", 8),
        ("september", 9),
        ("october", 10),
        ("november", 11),
        ("december", 12),
    ];
    let lower = q.to_ascii_lowercase();
    let toks: Vec<&str> = lower.split(|c: char| !c.is_alphanumeric()).collect();
    let mut year: Option<u16> = None;
    let mut month: Option<u8> = None;
    let mut day: Option<u8> = None;
    for (i, t) in toks.iter().enumerate() {
        if t.len() == 4 {
            if let Ok(y) = t.parse::<u16>() {
                if (1900..=2100).contains(&y) {
                    year = Some(y);
                    continue;
                }
            }
        }
        let mut matched = false;
        for (name, m) in MONTHS {
            let short = &name[..3];
            if *t == name || *t == short {
                month = Some(m);
                matched = true;
                break;
            }
        }
        if matched {
            // day number may follow the month
            if let Some(next) = toks.get(i + 1) {
                if let Ok(d) = next.parse::<u8>() {
                    if (1..=31).contains(&d) {
                        day = Some(d);
                    }
                }
            }
        }
    }
    if year.is_none() && month.is_none() {
        return None;
    }
    Some((year.unwrap_or(0), month, day))
}

/// does the unit's anchor date share ALL parts the query specified? Year always required to match
/// when the query named a year; month/day only when present in the query.
fn date_matches(anchor: &(u16, u8, u8), qd: &(u16, Option<u8>, Option<u8>)) -> bool {
    let (qy, qm, qd_day) = *qd;
    if qy != 0 && anchor.0 != qy {
        return false;
    }
    if let Some(m) = qm {
        if anchor.1 != m {
            return false;
        }
    }
    if let Some(d) = qd_day {
        if anchor.2 != d {
            return false;
        }
    }
    true
}

fn jaccard(a: &[u32], b: &[u32]) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0; // two candidates matching nothing share no pattern
    }
    let mut i = 0;
    let mut j = 0;
    let mut inter = 0u64;
    while i < a.len() && j < b.len() {
        if a[i] == b[j] {
            inter += 1;
            i += 1;
            j += 1;
        } else if a[i] < b[j] {
            i += 1;
        } else {
            j += 1;
        }
    }
    let uni = (a.len() + b.len()) as u64 - inter;
    if uni == 0 {
        return 0.0;
    }
    inter as f64 / uni as f64
}

/// THE PPR BOOST. `v` is the full parent ranking, unsorted (HashMap order).
/// The top `ppr_pool` parents BY SCORE (ties broken by id, deterministic —
/// the same rule the final sort applies) form the pool. In place:
///   1. match sets over the query's admitted terms (recomputed here — the
///      postings scan is the whole cost, one sweep per pool member);
///   2. kNN graph, undirected (edge if EITHER endpoint selects it, weight =
///      jaccard), adjacency sorted by (id, id) for deterministic iteration;
///   3. personalised power iteration `r <- a P^T r + (1-a) s`, a = 0.85,
///      seed s = BM25 share (uniform fallback), dangling mass -> seed,
///      stop at L1 < 1e-9 or 100 iterations;
///   4. `v[i].1 *= 1 + W * r_i` for pool members only.
///
/// Degenerate case (no edges): r = s exactly, and the boost reweights by BM25
/// share — harmless under boost-only fusion, bit-stable across runs.
fn ppr_boost(
    v: &mut [(u64, f64)],
    postings: &HashMap<String, Vec<Posting>>,
    units: &[(u64, f64)],
    w: Weights,
    terms: &[String],
    stored_edges: Option<&HashMap<(u64, u64), f32>>,
) {
    let pool_n = w.ppr_pool.min(v.len());
    if pool_n < 2 {
        return;
    }
    // Pool selection: score DESC, id ASC — identical key to the caller's final
    // sort, so the pool is exactly the final ranking's top-P.
    let mut order: Vec<usize> = (0..v.len()).collect();
    order.sort_by(|&a, &b| {
        v[b].1
            .partial_cmp(&v[a].1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| v[a].0.cmp(&v[b].0))
    });
    let pool: Vec<usize> = order.into_iter().take(pool_n).collect();
    // node id -> its unit ids (a parent owns every unit built from it).
    let mut units_of: HashMap<u64, Vec<u32>> = HashMap::new();
    for (uid, (nid, _)) in units.iter().enumerate() {
        units_of.entry(*nid).or_default().push(uid as u32);
    }
    // Match sets, in pool order.
    let msets: Vec<Vec<u32>> = pool
        .iter()
        .map(|&vi| ppr_match_set(v[vi].0, &units_of, postings, terms, w))
        .collect();

    // kNN graph. For determinism the candidate-neighbour list is sorted by
    // (jaccard DESC, index ASC) and truncated to k with jaccard > 0.
    let k = w.ppr_k.min(pool_n.saturating_sub(1));
    // Adjacency in COO form with sorted (a, b) pairs, deduped.
    let mut edges: Vec<(usize, usize, f64)> = Vec::new();
    for i in 0..pool_n {
        let mut cands: Vec<(usize, f64)> = (0..pool_n)
            .filter(|&j| j != i)
            .map(|j| (j, jaccard(&msets[i], &msets[j])))
            .filter(|(_, s)| *s > 0.0)
            .collect();
        cands.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        for (j, s) in cands.into_iter().take(k) {
            let (a, b) = if i < j { (i, j) } else { (j, i) };
            edges.push((a, b, s));
        }
        // A1: stored relations edges seed the adjacency too. Weight = cosine (0..=1, same scale as
        // Jaccard). A stored edge adds a pair the lexical pass missed; if the same pair also has a
        // lexical edge, dedup keeps whichever sorts first — so we sum into a fresh tuple with a
        // tiny bias instead of double-pushing.
        if let Some(stored) = stored_edges {
            for cj in 0..pool_n {
                if cj == i {
                    continue;
                }
                let id_i = v[pool[i]].0;
                let id_j = v[pool[cj]].0;
                let key = if id_i < id_j {
                    (id_i, id_j)
                } else {
                    (id_j, id_i)
                };
                if let Some(cos) = stored.get(&key) {
                    edges.push((i, cj, *cos as f64));
                }
            }
        }
    }
    edges.sort_by_key(|a| (a.0, a.1));
    edges.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);

    if edges.is_empty() {
        // No pileup structure: r = s (the prereg's disclosed degenerate case).
        let sum: f64 = pool.iter().map(|&vi| v[vi].1.max(0.0)).sum();
        let uniform = 1.0 / pool_n as f64;
        for &vi in pool.iter() {
            let s = if sum > 0.0 {
                v[vi].1.max(0.0) / sum
            } else {
                uniform
            };
            if s > 0.0 {
                v[vi].1 *= 1.0 + w.ppr * s;
            }
        }
        return;
    }

    // CSR-ish adjacency (undirected: both directions).
    let mut adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); pool_n];
    for (a, b, s) in &edges {
        adj[*a].push((*b, *s));
        adj[*b].push((*a, *s));
    }
    // Normalised transition rows.
    let mut trans: Vec<Vec<(usize, f64)>> = Vec::with_capacity(pool_n);
    for row in &adj {
        let tot: f64 = row.iter().map(|(_, s)| s).sum();
        if tot > 0.0 {
            trans.push(row.iter().map(|(j, s)| (*j, s / tot)).collect());
        } else {
            trans.push(Vec::new());
        }
    }

    // Seed: BM25 share of pool scores (uniform fallback).
    let sum: f64 = pool.iter().map(|&vi| v[vi].1.max(0.0)).sum();
    let seed: Vec<f64> = if sum > 0.0 {
        pool.iter().map(|&vi| v[vi].1.max(0.0) / sum).collect()
    } else {
        vec![1.0 / pool_n as f64; pool_n]
    };

    // Power iteration. Dangling rows return mass to the seed (the standard
    // personalisation-safe teleport for graphs with isolated rows).
    const ALPHA: f64 = 0.85;
    let mut r = seed.clone();
    for _ in 0..100 {
        let mut next = vec![0.0f64; pool_n];
        let mut dangling = 0.0f64;
        for (i, row) in trans.iter().enumerate() {
            if row.is_empty() {
                dangling += r[i];
                continue;
            }
            for (j, p) in row {
                next[*j] += r[i] * p;
            }
        }
        for i in 0..pool_n {
            next[i] = ALPHA * next[i] + ALPHA * dangling * seed[i] + (1.0 - ALPHA) * seed[i];
        }
        let l1: f64 = next.iter().zip(r.iter()).map(|(a, b)| (a - b).abs()).sum();
        r = next;
        if l1 < 1e-9 {
            break;
        }
    }

    // BOOST-ONLY FUSION. mass >= 0 by construction (all inputs non-negative),
    // so the factor is >= 1: vote-never-displace.
    for (i, &vi) in pool.iter().enumerate() {
        if r[i] > 0.0 {
            v[vi].1 *= 1.0 + w.ppr * r[i];
        }
    }
}

// ---------------------------------------------------------------------------
// SCOPED GOLD-RETRIEVAL TESTS
// ---------------------------------------------------------------------------
#[cfg(test)]
#[path = "index_contract_tests.rs"]
mod contract_tests;

#[cfg(test)]
mod gold_retrieval_tests {
    use super::*;
    use crate::lab::{self, Item, Tier};
    use crate::node::{Class, Node};
    use crate::store::Store;

    fn scratch(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("augmem-gold-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    fn put(st: &mut Store, id: u64, ns: &str, title: &str, body: &str) {
        let n = Node::new(id, title, body, ns, Class::Memory, ns, 0);
        st.put_node(&n).expect("put");
    }

    fn put_class(st: &mut Store, id: u64, ns: &str, title: &str, body: &str, class: Class) {
        let n = Node::new(id, title, body, ns, class, ns, 0);
        st.put_node(&n).expect("put");
    }

    /// test 1: the prior must flip a memory-over-reference tie. A reference unit scores slightly
    /// higher lexically; the memory class prior (1.05) must lift the memory unit above it when
    /// their raw scores are within 5%.
    #[test]
    fn namespace_prior_flips_memory_over_reference() {
        let p = scratch("nsprior");
        let mut st = Store::open(&p, 1).expect("open");
        // Reference unit: slightly STRONGER lexical match (term twice).
        put_class(
            &mut st,
            1,
            "library/ai-atlas/cs-AI/x",
            "memory adapter survey",
            "memory memory adapter survey notes",
            Class::Reference,
        );
        // Memory unit: the actual decision the user is asking about.
        put_class(
            &mut st,
            2,
            "project/augmem-db/decisions",
            "memory adapter decision",
            "memory adapter decision recorded here",
            Class::Memory,
        );
        st.commit().expect("commit");
        let idx = Index::build(&st).expect("build");

        let w_off = Weights {
            class_prior: 1.0,
            ..Weights::default()
        };
        let w_on = Weights::default(); // class_prior 1.05

        let off = idx.query("memory adapter", 2, w_off);
        let on = idx.query("memory adapter", 2, w_on);
        // With the lane off the reference unit may lead; with it on, the
        // memory unit MUST lead whenever its raw score is within 5%.
        assert_eq!(
            on[0].0, 2,
            "memory-class unit must outrank the reference unit under the prior"
        );
        // And the off-arm ordering is preserved as the rollback baseline.
        assert_eq!(off[0].0, 1, "lane-off baseline: reference leads lexically");
        let _ = std::fs::remove_dir_all(&p);
    }

    /// test 2: the lane is a structural no-op when no memory-class unit is in play — on a
    /// reference-only store, default 1.05 and lane-off 1.0 must return identical results. (The
    /// 1.0-vs-pre-lane-binary identity itself holds by construction: the application point is
    /// guarded by `if w.class_prior != 1.0`.)
    #[test]
    fn namespace_prior_one_is_bit_identical() {
        let p = scratch("nsprior-identity");
        let mut st = Store::open(&p, 1).expect("open");
        put_class(
            &mut st,
            1,
            "lib/ref/a",
            "alpha",
            "zephyr protocol mirror",
            Class::Reference,
        );
        put_class(
            &mut st,
            2,
            "lib/ref/b",
            "beta",
            "zephyr protocol survey",
            Class::Reference,
        );
        st.commit().expect("commit");
        let idx = Index::build(&st).expect("build");
        let on = Weights::default(); // class_prior 1.05
        let off = Weights {
            class_prior: 1.0,
            ..on.clone()
        };
        for q in ["zephyr protocol", "survey beta", "mirror alpha"] {
            let a = idx.query(q, 2, on.clone());
            let b = idx.query(q, 2, off.clone());
            assert_eq!(
                a, b,
                "reference-only store: prior armed vs off must be identical on {q:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&p);
    }

    #[test]
    fn sibbridge_boosts_adjacent_sibling_into_k() {
        // . Anchor (id 10) is the top lexical hit; the fact lives in the adjacent same-ns turn (id
        // 11) which shares only one query term, so unboosted it sits below stronger-scoring other-
        // ns docs. With W>0 the sibling must climb into the top-k; W=0 must be bit-identical to the
        // lane-off ranking.
        let p = scratch("sibbridge");
        let mut st = Store::open(&p, 1).expect("open");
        put(&mut st, 10, "conv/a/day1", "q-turn", "zephyr basil thyme");
        put(
            &mut st,
            11,
            "conv/a/day1",
            "a-turn",
            "zephyr passing overhead",
        );
        let decoys = [
            "basil basil",
            "thyme thyme",
            "basil thyme basil",
            "thyme basil thyme",
            "basil basil thyme",
        ];
        for (i, body) in decoys.iter().enumerate() {
            let id = 12 + i as u64;
            let ns = format!("conv/f{i}/day1");
            put(&mut st, id, &ns, "d", body);
        }
        st.commit().expect("commit");
        let idx = Index::build(&st).expect("build");
        let q = "zephyr basil thyme";
        let off = idx.query(q, 6, Weights::default());
        let mut w_on = Weights::default();
        w_on.sibbridge = 1.0;
        let on = idx.query(q, 6, w_on);
        if std::env::var("SIB_DEBUG").is_ok() {
            eprintln!("off: {:?}", &off[..off.len().min(6)]);
            eprintln!("on:  {:?}", &on[..on.len().min(6)]);
        }
        assert_eq!(off, idx.query(q, 6, Weights::default()), "determinism");
        let rank = |v: &Vec<(u64, f64)>, id: u64| v.iter().position(|x| x.0 == id);
        let r_off = rank(&off, 11);
        let r_on = rank(&on, 11);
        // ENGINE CONTRACT (fixture decoys can't push the sibling out unarmed —
        // BM25's idf floor kills dense-term decoys — so assert the lane's
        // effect directly): armed, the id-adjacent same-ns sibling is boosted
        // by exactly (1 + W); un-boosted ids keep their relative order; the
        // anchor stays rank 0.
        let s_off = off.iter().find(|x| x.0 == 11).map(|x| x.1);
        let s_on = on.iter().find(|x| x.0 == 11).map(|x| x.1);
        if let (Some(a), Some(b)) = (s_off, s_on) {
            assert!(
                (b / a - 2.0).abs() < 1e-9,
                "sibling boosted x(1+W): {}",
                b / a
            );
        }
        assert_eq!(on[0].0, 10, "anchor stays first");
        assert!(r_on.map_or(false, |r| r < 6) && r_off.map_or(false, |r| r < 6));
        let _ = std::fs::remove_dir_all(&p);
    }

    #[test]
    fn scoped_rank_excludes_out_of_scope_units() {
        let p = scratch("scope");
        let mut st = Store::open(&p, 1).expect("open");
        put(
            &mut st,
            1,
            "proj/a/s1",
            "alpha",
            "the zeta protocol details",
        );
        put(
            &mut st,
            2,
            "proj/b/s1",
            "beta",
            "the zeta protocol copy elsewhere",
        );
        st.commit().expect("commit");
        let idx = Index::build(&st).expect("build");
        let w = Weights::default();
        let scoped = idx.rank_scoped("zeta protocol", w, "proj/a");
        assert!(!scoped.is_empty());
        assert!(scoped.iter().all(|(id, _)| *id == 1), "got {scoped:?}");
        assert_eq!(idx.units_under("proj/a"), 1);
        assert_eq!(idx.units_under("proj"), 2);
        assert_eq!(idx.units_under(""), 2);
        let _ = std::fs::remove_dir_all(&p);
    }

    #[test]
    fn drop_ns_prefixes_removes_only_excluded() {
        let p = scratch("autoex");
        let mut st = Store::open(&p, 1).expect("open");
        put(
            &mut st,
            1,
            "theory/wordnet/x",
            "a",
            "the zeta protocol details",
        );
        put(
            &mut st,
            2,
            "chat/s1",
            "b",
            "the zeta protocol copy elsewhere",
        );
        put(
            &mut st,
            3,
            "library/gutenberg/y",
            "c",
            "zeta protocol in a novel",
        );
        st.commit().expect("commit");
        let idx = Index::build(&st).expect("build");
        let all = idx.rank("zeta protocol", Weights::default());
        assert_eq!(all.len(), 3);
        let same = idx.drop_ns_prefixes(all.clone(), &[]);
        assert_eq!(same, all);
        let ex = idx.drop_ns_prefixes(all, &["theory/".to_string(), "library/".to_string()]);
        assert_eq!(ex.iter().map(|x| x.0).collect::<Vec<_>>(), vec![2]);
        let _ = std::fs::remove_dir_all(&p);
    }

    #[test]
    fn scope_fallback_drops_the_session_leaf() {
        let p = scratch("fallback");
        let mut st = Store::open(&p, 1).expect("open");
        put(&mut st, 7, "lme/q1/s3", "g1", "gold one text");
        put(&mut st, 9, "lme/q1/s7", "g2", "gold two text");
        put(&mut st, 11, "lme/q2/s1", "other", "other haystack entirely");
        st.commit().expect("commit");
        let t = Item {
            qid: "x".into(),
            question: "q".into(),
            tier: Tier::Medium,
            gold_nodes: vec![7, 9],
            answer_text: "gold".into(),
            nonce: String::new(),
            answerable: true,
            adjudicated: true,
            adjudication_note: String::new(),
            superseded_nodes: vec![],
            distractor_nodes: vec![],
            haystack_ns: None,
        };
        assert_eq!(scope_prefix_for_item(&st, &t).unwrap(), "lme/q1");
        let _ = std::fs::remove_dir_all(&p);
    }

    #[test]
    fn gold_retrieval_grades_hit_rank_and_chance() {
        let p = scratch("grade");
        let mut st = Store::open(&p, 1).expect("open");
        // haystack lme/q1: gold + same-haystack fillers. Fillers exist so
        // n_scope (8) exceeds k (6) -- otherwise the per-item hypergeometric
        // chance floor saturates at 1.0 and the (0,1) assertion is vacuous.
        put(
            &mut st,
            1,
            "lme/q1/s1",
            "noise",
            "unrelated chatter fills the session",
        );
        put(
            &mut st,
            2,
            "lme/q1/s2",
            "gold",
            "the zeta protocol details live here",
        );
        for (i, s) in [4, 5, 6, 7, 8, 9].iter().enumerate() {
            put(
                &mut st,
                10 + i as u64,
                &format!("lme/q1/s{s}"),
                &format!("filler{s}"),
                &format!("filler chatter {s} about ordinary daily matters"),
            );
        }
        // A decoy in ANOTHER haystack carrying the same rare tokens. Its item
        // is ADVERSARIAL-OVERLAP UNANSWERABLE: the question's tokens live in
        // the wrong haystack, so the correct behaviour is silence. (An
        // answerable item can never miss: the fallback scope is derived from
        // its own golds, so the gold is always in scope -- the old fixture
        // expected exactly that impossibility.)
        put(
            &mut st,
            3,
            "lme/q2/s1",
            "decoy",
            "zeta protocol details verbatim wrong haystack",
        );
        st.commit().expect("commit");
        let idx = Index::build(&st).expect("build");
        let raw = r#"{"name":"t-gold","set":"t-gold","family":"answer","ceiling":1,"items":[{"qid":"q1","question":"zeta protocol whereabouts","answer_text":"the zeta protocol details","gold_nodes":[2],"adjudicated":true,"answerable":true},{"qid":"q2","question":"zeta protocol verbatim","answer_text":"","gold_nodes":[3],"adjudicated":true,"answerable":false}]}"#;
        let set = lab::sets_from_json(raw).remove(0);
        let r = grade_set(
            &st,
            &idx,
            &set,
            6,
            Weights::default(),
            Criterion::GoldRetrieval,
            Plant::None,
            None,
        )
        .expect("grade");
        assert_eq!(r.ceiling, 1);
        assert_eq!(
            r.hits, 1,
            "q1's scoped slate must contain gold 2, not decoy 3"
        );
        assert_eq!(r.gold0_hits, 1);
        assert_eq!(r.outcomes.len(), 1, "outcomes cover answerable items only");
        assert_eq!(r.outcomes[0], (2, Some(1)), "best gold 2 at parent rank 1");
        assert_eq!(r.n_unanswerable, 1);
        assert_eq!(
            r.misses,
            vec![(1, MissClass::FailedToAbstain)],
            "q2 surfaces the wrong-haystack decoy instead of abstaining"
        );
        assert_eq!(r.aa_discordant, 0);
        assert_eq!(r.gold_unresolved, 0);
        assert!(r.chance_floor > 0.0 && r.chance_floor < 1.0);
        assert!(
            r.interpretable,
            "controls: aa {} shuffled {} bound {:.3}",
            r.aa_discordant, r.shuffled_hits, r.shuffled_bound
        );
        let _ = std::fs::remove_dir_all(&p);
    }

    #[test]
    fn unresolved_gold_voids_interpretability() {
        let p = scratch("unresolved");
        let mut st = Store::open(&p, 1).expect("open");
        put(
            &mut st,
            2,
            "lme/q1/s2",
            "gold",
            "the zeta protocol details live here",
        );
        st.commit().expect("commit");
        let idx = Index::build(&st).expect("build");
        let raw = r#"{"name":"t-bad","set":"t-bad","family":"answer","items":[{"qid":"q1","question":"zeta protocol","answer_text":"details","gold_nodes":[2,999],"adjudicated":true,"answerable":true}]}"#;
        let set = lab::sets_from_json(raw).remove(0);
        let r = grade_set(
            &st,
            &idx,
            &set,
            6,
            Weights::default(),
            Criterion::GoldRetrieval,
            Plant::None,
            None,
        )
        .unwrap();
        assert!(r.gold_unresolved > 0, "gold 999 must not resolve");
        assert!(!r.interpretable, "guard 5 violation must void the set");
        let _ = std::fs::remove_dir_all(&p);
    }

    #[test]
    fn chance_and_wilson_arithmetic() {
        let e = 1e-9;
        assert!((chance_gold_hit(10, 1, 1) - 0.1).abs() < e);
        assert!((chance_gold_hit(4, 2, 2) - 5.0 / 6.0).abs() < e);
        assert_eq!(chance_gold_hit(10, 0, 5), 0.0);
        assert!((chance_gold_hit(5, 5, 5) - 1.0).abs() < e);
        let (lo, hi) = wilson95(0.5, 100);
        assert!(lo < 0.5 && hi > 0.5 && hi - lo < 0.2, "{lo} {hi}");
    }

    /// acceptance battery.
    /// (1) A/A: the legacy `hybrid_query_parents` entry point is bit-identical
    ///     to `hybrid_query_parents_budgeted` at the legacy derived budgets.
    /// (2) Trace: `hybrid_trace` reports per-lane ids, a consistent union,
    ///     overlap arithmetic, and no silent loss accounting.
    /// (3) Budget actually bounds each lane's contribution.
    #[test]
    fn hybrid_budget_legacy_is_bit_identical_and_trace_accounts() {
        let p = scratch("hybrid-budget");
        let mut st = Store::open(&p, 1).expect("open temp store");
        let era = crate::encode::EraId([7u8; 8]);
        // 8 rows: 4 carry the query terms lexically AND sit near the query
        // vector; 4 are lexical-only distractors; 2 more are dense-only.
        let rows: Vec<(u64, &str, &str)> = vec![
            (1, "alpha beta", "the alpha beta machine hums at dawn"),
            (2, "alpha beta", "alpha beta beta beta fill one two three"),
            (3, "alpha beta", "gamma delta alpha beta oversight notes"),
            (4, "alpha beta", "filler filler alpha beta filler filler"),
            (5, "gamma delta", "gamma delta unrelated prose entirely"),
            (6, "gamma delta", "more unrelated prose about nothing"),
            (7, "zeta eta", "zeta eta dense-only body text here"),
            (8, "zeta eta", "another zeta eta dense-only row"),
        ];
        let mut near = vec![0.9f32, 0.1, 0.0];
        let mut far = vec![-0.9f32, 0.2, 0.05];
        for (id, title, body) in &rows {
            let mut n = Node::new(*id, *title, *body, "test:hyb", Class::Memory, "test", 0);
            // ids 1-4 + 7-8 are semantically near the query; 5-6 far.
            let v = if matches!(id, 1 | 2 | 3 | 4 | 7 | 8) {
                &mut near
            } else {
                &mut far
            };
            let snapshot: Vec<f32> = v.clone();
            n.representation = Some(crate::encode::Representation::test_vector(era, &snapshot));
            st.put_node(&n).expect("put");
        }
        st.commit().expect("commit");
        let idx = Index::build(&st).expect("build");

        let q = "alpha beta";
        let qvec: Vec<f32> = vec![0.9, 0.1, 0.0];
        let w = Weights::default();
        let rrf_k = 60.0;
        let k = 6usize;
        let legacy_pool = (k * 10).max(64);

        // (1) A/A bit-identity, legacy entry vs budgeted at legacy budgets.
        let a = idx.hybrid_query_parents(q, &qvec, k, w, rrf_k);
        let b = idx.hybrid_query_parents_budgeted(q, &qvec, k, w, rrf_k, legacy_pool, legacy_pool);
        assert_eq!(a.len(), b.len(), "emitted width differs");
        for ((ia, sa), (ib, sb)) in a.iter().zip(b.iter()) {
            assert_eq!(ia, ib, "id order diverged: legacy vs budgeted");
            assert!((sa - sb).abs() < 1e-12, "score diverged: {sa} vs {sb}");
        }

        // (2) Trace accounting.
        let t = idx.hybrid_trace(q, &qvec, k, w, rrf_k, legacy_pool, legacy_pool);
        // Lexical lane width is bounded by UNITS WITH POSTINGS, not n_units:
        // only 4 fixtures carry "alpha"/"beta". The budget is a ceiling.
        let lex_expected = idx.query_parents(q, legacy_pool, Weights::default()).len();
        assert_eq!(t.lexical_ids.len(), lex_expected);
        assert_eq!(
            t.dense_ids.len(),
            idx.semantic_rank(&qvec).len().min(legacy_pool)
        );
        assert_eq!(
            t.union_size,
            t.lexical_ids.len() + t.dense_ids.len() - t.overlap,
            "union arithmetic inconsistent"
        );
        assert!(t.fused_emitted <= t.union_size);
        assert_eq!(t.truncated_away, t.union_size - t.fused_emitted);

        // (3) A smaller dense budget must bound the dense lane contribution.
        let t_small = idx.hybrid_trace(q, &qvec, k, w, rrf_k, legacy_pool, 2);
        assert!(t_small.dense_ids.len() <= 2, "dense budget not respected");
        assert!(t_small.union_size <= t.union_size);

        // Old code pushed one parent before the len check, so a disabled lane still emitted and
        // still ranked.
        let t_lex_off = idx.hybrid_trace(q, &qvec, k, w, rrf_k, 0, legacy_pool);
        assert!(
            t_lex_off.lexical_ids.is_empty(),
            "zero lexical budget leaked"
        );
        let t_den_off = idx.hybrid_trace(q, &qvec, k, w, rrf_k, legacy_pool, 0);
        assert!(t_den_off.dense_ids.is_empty(), "zero dense budget leaked");
        // direct-call form, the exact regression shape: k=0 on both parents fns
        assert!(
            idx.query_parents(q, 0, w).is_empty(),
            "query_parents(0) leaked"
        );
        assert!(
            idx.semantic_query_parents(&qvec, 0).is_empty(),
            "semantic_query_parents(0) leaked"
        );
        // nonzero behavior unchanged at k=1
        assert_eq!(idx.query_parents(q, 1, w).len(), 1);
        assert_eq!(idx.semantic_query_parents(&qvec, 1).len(), 1);
    }
    /// acceptance: OFF = bit-identical, boost-only math, horizon boundary exact, unknown-time
    /// neutral.
    #[test]
    fn temporal_lane_off_is_bit_identical_and_boost_math_holds() {
        let p = scratch("temporal-lane");
        let mut st = Store::open(&p, 1).expect("open temp store");
        // Two nodes with the query term; node 1 is FRESH (near anchor),
        // node 2 is ANCIENT (far beyond the 90d horizon).
        let fresh_vf = NOW_ANCHOR_DEFAULT - 10 * 86_400; // 10 days old
        let ancient_vf = NOW_ANCHOR_DEFAULT - 400 * 86_400; // 400 days old
        let mut a = Node::new(
            1,
            "alpha",
            "alpha content here",
            "test:temp",
            Class::Memory,
            "t",
            0,
        );
        a.valid_from = fresh_vf;
        let mut b = Node::new(
            2,
            "alpha",
            "alpha content also here",
            "test:temp",
            Class::Memory,
            "t",
            0,
        );
        b.valid_from = ancient_vf;
        let mut c = Node::new(
            3,
            "alpha",
            "alpha with no time",
            "test:temp",
            Class::Memory,
            "t",
            0,
        );
        c.valid_from = 0; // unknown time -> neutral
        for n in [&a, &b, &c] {
            st.put_node(n).expect("put");
        }
        st.commit().expect("commit");
        let idx = Index::build(&st).expect("build");

        let off = Weights::default();
        let mut on = Weights::default();
        on.temporal = 0.5;

        let r_off = idx.rank("alpha", off);
        let r_on = idx.rank("alpha", on);
        assert_eq!(r_off.len(), r_on.len());

        let score_of = |v: &Vec<(u64, f64)>, id: u64| {
            v.iter().find(|(i, _)| *i == id).map(|(_, s)| *s).unwrap()
        };
        let s1_off = score_of(&r_off, 1);
        let s1_on = score_of(&r_on, 1);
        let s2_off = score_of(&r_off, 2);
        let s2_on = score_of(&r_on, 2);
        let s3_off = score_of(&r_off, 3);
        let s3_on = score_of(&r_on, 3);

        // Fresh: t = 1 - 10/90; boost = 1 + 0.5*t (exact math).
        let t_fresh = 1.0 - 10.0 / 90.0;
        assert!(
            (s1_on - s1_off * (1.0 + 0.5 * t_fresh)).abs() < 1e-9,
            "fresh boost math: {s1_on} vs {}",
            s1_off * (1.0 + 0.5 * t_fresh)
        );
        // Ancient: beyond horizon -> EXACTLY bit-identical.
        assert_eq!(s2_on, s2_off, "ancient node must be untouched");
        // Unknown time -> EXACTLY neutral.
        assert_eq!(s3_on, s3_off, "unknown-time node must be neutral");
        // Boost-only: no score decreased anywhere.
        for (id, s_off) in &r_off {
            let s_onq = score_of(&r_on, *id);
            assert!(
                s_onq >= *s_off - 1e-12,
                "unit {id} was demoted: {s_onq} < {s_off}"
            );
        }
    }
    /// (r5): a crowded family cannot monopolise the first 16 positions; overflow is DEMOTED just
    /// past the window (membership + length preserved); cap=0 is bit-identical to stock.
    #[test]
    fn ns_fam_cap_limits_one_family() {
        let p = scratch("famcap-fx");
        let mut st = Store::open(&p, 1).expect("open temp store");
        // 6 mdn crowders + 20 other-family matches = 26 matches, > window 16.
        // 4 extra no-match fillers keep "payment"'s idf above the 0.05
        // admission floor (a term in EVERY doc scores idf~0 and the ranker
        // drops it — empty ranking, the fixture trap this test hit once).
        for i in 0..6u64 {
            let n = Node::new(
                100 + i,
                "payment",
                format!("payment request payment api payment {i}"),
                "corpus/mdn",
                Class::Reference,
                "t",
                0,
            );
            st.put_node(&n).expect("put");
        }
        // 8 diverse families x 3 docs each: enough NON-crowding families
        // to fill the 16-slot window without the crowder. (2-family
        // fixture was degenerate: head starves, overflow refills it.)
        for fam in 0..8u64 {
            for j in 0..3u64 {
                let n = Node::new(
                    200 + fam * 3 + j,
                    "payment",
                    format!("payment request payment notes fam{fam} doc{j}"),
                    format!("theory/w{fam}"),
                    Class::Reference,
                    "t",
                    0,
                );
                st.put_node(&n).expect("put");
            }
        }
        for i in 0..4u64 {
            let n = Node::new(
                300 + i,
                "unrelated filler",
                format!("completely unrelated filler text {i}"),
                "other/fx",
                Class::Reference,
                "t",
                0,
            );
            st.put_node(&n).expect("put");
        }
        st.commit().expect("commit");
        let idx = Index::build(&st).expect("build");
        let q = "payment request";
        let off = idx.rank(q, Weights::default());
        assert_eq!(off.len(), 30, "fixture broken");
        let mut w = Weights::default();
        w.ns_fam_cap = 2;
        let on = idx.rank(q, w);
        // length + membership preserved (demotion, never deletion)
        assert_eq!(on.len(), 30, "cap must not drop hits");
        let mut a: Vec<u64> = off.iter().map(|(i, _)| *i).collect();
        let mut b: Vec<u64> = on.iter().map(|(i, _)| *i).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "cap must preserve membership");
        // window invariant: at most 2 mdn in first 16
        let mdn16 = on
            .iter()
            .take(16)
            .filter(|(id, _)| (100..106).contains(id))
            .count();
        assert!(mdn16 <= 2, "family cap violated: {mdn16} mdn in top 16");
        // all 6 mdn still present somewhere
        let mdn_all = on.iter().filter(|(id, _)| (100..106).contains(id)).count();
        assert_eq!(mdn_all, 6, "crowded members must remain in the list");
        // cap 0 = bit-identical
        let mut w0 = Weights::default();
        w0.ns_fam_cap = 0;
        assert_eq!(off, idx.rank(q, w0), "cap=0 must be bit-identical");
    }

    /// planted-edge fixture. The newer node (with old.superseded_by pointing at it) is boosted ONLY
    /// when both are in the pool; OFF = bit-identical; ancestor never demoted.
    #[test]
    fn sbridge_boosts_current_fact_only_when_ancestor_present() {
        let p = scratch("sbridge-fx");
        let mut st = Store::open(&p, 1).expect("open temp store");
        let mut old = Node::new(
            1,
            "alpha",
            "alpha alpha alpha deep old fact",
            "test:sb",
            Class::Memory,
            "t",
            0,
        );
        old.valid_from = NOW_ANCHOR_DEFAULT - 200 * 86_400;
        let mut new = Node::new(
            2,
            "alpha",
            "alpha current fact",
            "test:sb",
            Class::Memory,
            "t",
            0,
        );
        new.valid_from = NOW_ANCHOR_DEFAULT - 86_400;
        old.superseded_by = Some(2);
        let mut other = Node::new(
            3,
            "beta",
            "beta unrelated",
            "test:sb",
            Class::Memory,
            "t",
            0,
        );
        other.superseded_by = Some(999);
        for n in [&old, &new, &other] {
            st.put_node(n).expect("put");
        }
        st.commit().expect("commit");
        let idx = Index::build(&st).expect("build");
        let off = Weights::default();
        let mut on = Weights::default();
        on.sbridge = 1.0;
        let r_off = idx.rank("alpha", off);
        let r_on = idx.rank("alpha", on);
        let score_of = |v: &Vec<(u64, f64)>, id: u64| {
            v.iter().find(|(i, _)| *i == id).map(|(_, s)| *s).unwrap()
        };
        let s2_off = score_of(&r_off, 2);
        let s2_on = score_of(&r_on, 2);
        let s1_off = score_of(&r_off, 1);
        let s1_on = score_of(&r_on, 1);
        assert!(
            (s2_on - s2_off * 2.0).abs() < 1e-9,
            "expected x2 boost: {s2_on} vs {}",
            s2_off * 2.0
        );
        assert_eq!(s1_on, s1_off, "ancestor must never be demoted");
        let r_off2 = idx.rank("beta", off);
        let r_on2 = idx.rank("beta", on);
        assert_eq!(r_off2, r_on2, "no-edge query must be bit-identical");
    }
}

// ---------------------------------------------------------------------------
// delta-write tests: live index append == full rebuild; ingest decisions shared.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod v2write1_append_tests {
    use super::*;
    use crate::node::{Class, Node};
    use crate::store::Store;

    fn scratch(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("augmem-v2write1-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    fn era() -> crate::encode::EraId {
        crate::encode::EraId([7, 1, 2, 3, 4, 5, 6, 9])
    }

    fn vec_for(i: u64) -> Vec<f32> {
        // deterministic, distinct, unit-norm 8-d vectors
        let mut v: Vec<f32> = (0..8)
            .map(|j| (((i * 31 + j * 17) % 23) as f32) - 11.0)
            .collect();
        let n = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
        v.iter_mut().for_each(|x| *x /= n);
        v
    }

    fn node(i: u64, ns: &str, body: &str, with_vec: bool) -> Node {
        let mut n = Node::new(
            i,
            format!("t{i}: {body}"),
            body,
            ns,
            Class::Memory,
            "test",
            1_700_000_000,
        );
        n.importance = 0.3 + (i % 5) as f32 / 10.0;
        if with_vec {
            n.representation = Some(crate::encode::Representation::test_vector(
                era(),
                &vec_for(i),
            ));
        }
        n
    }

    const BODIES: &[&str] = &[
        "the edge writer fix landed on the canon",
        "kalm rerank latency p95 measured under load",
        "wordnet knowledge graph committee notes",
        "encode era nomic adapter dense final",
        "twin dedup census groups for the store",
        "augmem engine query lane hybrid fusion",
        "resident conductor tick and the mind loop",
        "a record of the delta ingest for the night",
    ];

    fn assert_same_rankings(a: &Index, b: &Index, label: &str) {
        // V2WRITE2: the NS-family intern must be identical after append vs rebuild.
        assert_eq!(
            a.fam_of_unit, b.fam_of_unit,
            "{label}: fam_of_unit differs (append != rebuild)"
        );
        // ...and a cap-armed ranking must agree bit for bit too (cap 1 forces demotion).
        {
            let mut wc = Weights::default();
            wc.ns_fam_cap = 1;
            for q in [
                "edge writer fix",
                "record",
                "latency p95",
                "knowledge graph",
            ] {
                let ra = a.rank(q, wc);
                let rb = b.rank(q, wc);
                assert_eq!(ra.len(), rb.len(), "{label}: capped rank len {q:?}");
                for ((ia, sa), (ib, sb)) in ra.iter().zip(rb.iter()) {
                    assert_eq!(ia, ib, "{label}: capped order {q:?}");
                    assert_eq!(sa.to_bits(), sb.to_bits(), "{label}: capped score {q:?}");
                }
            }
        }
        let w = Weights::default();
        let qs = [
            "edge writer fix",
            "latency p95",
            "knowledge graph",
            "nomic adapter",
            "census groups",
            "hybrid fusion",
            "resident mind",
            "delta ingest record",
            "zzz unseen token",
            "record",
        ];
        for q in qs {
            let ra = a.rank(q, w);
            let rb = b.rank(q, w);
            assert_eq!(ra.len(), rb.len(), "{label}: rank len differs for {q:?}");
            for ((ia, sa), (ib, sb)) in ra.iter().zip(rb.iter()) {
                assert_eq!(ia, ib, "{label}: order differs for {q:?}");
                assert_eq!(
                    sa.to_bits(),
                    sb.to_bits(),
                    "{label}: score bits differ for {q:?}"
                );
            }
            let qv = vec_for(3);
            let ha = a.hybrid_query_parents(q, &qv, 12, w, 60.0);
            let hb = b.hybrid_query_parents(q, &qv, 12, w, 60.0);
            assert_eq!(ha.len(), hb.len(), "{label}: hybrid len {q:?}");
            for ((ia, sa), (ib, sb)) in ha.iter().zip(hb.iter()) {
                assert_eq!(ia, ib, "{label}: hybrid order {q:?}");
                assert_eq!(sa.to_bits(), sb.to_bits(), "{label}: hybrid score {q:?}");
            }
            let sa = a.semantic_rank(&qv);
            let sb = b.semantic_rank(&qv);
            assert_eq!(sa.len(), sb.len(), "{label}: semantic len");
            for ((ia, xa), (ib, xb)) in sa.iter().zip(sb.iter()) {
                assert_eq!(ia, ib, "{label}: semantic order");
                assert_eq!(xa.to_bits(), xb.to_bits(), "{label}: semantic score");
            }
        }
        assert_eq!(a.n_units(), b.n_units(), "{label}: n_units");
        assert_eq!(a.n_docs(), b.n_docs(), "{label}: n_docs");
        assert_eq!(a.n_terms(), b.n_terms(), "{label}: n_terms");
    }

    #[test]
    fn live_append_equals_full_rebuild() {
        let p = scratch("append-eq");
        let mut st = Store::open(&p, 1).expect("open");
        for i in 1..=40u64 {
            let ns = if i % 3 == 0 {
                "project/a"
            } else {
                "meta/results/b"
            };
            st.put_node(&node(i, ns, BODIES[(i % 8) as usize], i % 4 != 0))
                .unwrap();
        }
        st.commit().unwrap();
        let mut live = Index::build(&st).expect("build");
        // three appends, including a brand-new namespace and a token never seen
        let mut next = 41u64;
        for round in 0..3 {
            let mut batch = Vec::new();
            for k in 0..5 {
                let ns = if k == 2 {
                    format!("brand/new/ns{round}")
                } else {
                    "project/a".to_string()
                };
                let body = format!(
                    "{} plus novelword{round}{k}",
                    BODIES[((next + k) % 8) as usize]
                );
                let n = node(next, &ns, &body, k != 1);
                st.put_node(&n).unwrap();
                batch.push(st.get_node(next).unwrap().unwrap());
                next += 1;
            }
            st.commit_delta(10_000).unwrap();
            live.append_live_nodes(&batch).expect("append");
            let rebuilt = Index::build(&st).expect("rebuild");
            assert_same_rankings(&live, &rebuilt, &format!("round {round}"));
        }
        // and after a reopen of the store (durability), a cold build matches too
        drop(st);
        let st2 = Store::open(&p, 1).expect("reopen");
        let cold = Index::build(&st2).expect("cold build");
        assert_same_rankings(&live, &cold, "after reopen");
    }

    #[test]
    fn append_refuses_ids_not_above_the_index() {
        let p = scratch("append-order");
        let mut st = Store::open(&p, 1).expect("open");
        for i in 1..=5u64 {
            st.put_node(&node(i, "project/a", BODIES[i as usize], true))
                .unwrap();
        }
        st.commit().unwrap();
        let mut ix = Index::build(&st).unwrap();
        let stale = node(3, "project/a", "rewrite of three", true);
        assert!(ix.append_live_nodes(&[stale]).is_err());
    }

    #[test]
    fn append_refuses_a_foreign_era() {
        let p = scratch("append-era");
        let mut st = Store::open(&p, 1).expect("open");
        st.put_node(&node(1, "project/a", BODIES[0], true)).unwrap();
        st.commit().unwrap();
        let mut ix = Index::build(&st).unwrap();
        let mut n = node(2, "project/a", BODIES[1], false);
        n.representation = Some(crate::encode::Representation::test_vector(
            crate::encode::EraId([9; 8]),
            &vec_for(2),
        ));
        assert!(ix.append_live_nodes(&[n]).is_err());
    }

    #[test]
    fn existing_id_for_finds_content_already_in_the_store() {
        let p = scratch("dedupe");
        let mut st = Store::open(&p, 1).expect("open");
        st.put_node(&node(1, "project/a", "exact body text", true))
            .unwrap();
        st.commit().unwrap();
        let mut ix = Index::build(&st).unwrap();
        assert_eq!(ix.existing_id_for("project/a", "exact body text"), Some(1));
        assert_eq!(ix.existing_id_for("project/b", "exact body text"), None);
        let n2 = node(2, "project/b", "exact body text", true);
        st.put_node(&n2).unwrap();
        st.commit().unwrap();
        ix.append_live_nodes(&[st.get_node(2).unwrap().unwrap()])
            .unwrap();
        assert_eq!(ix.existing_id_for("project/b", "exact body text"), Some(2));
    }
}

#[cfg(test)]
mod w5p5_ann_index_tests {
    use super::*;

    fn toy_vec(seed: u64, dim: usize) -> Vec<f32> {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1234_5678;
        let mut v: Vec<f32> = (0..dim)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                ((x >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0) as f32
            })
            .collect();
        let n = v.iter().map(|a| a * a).sum::<f32>().sqrt();
        v.iter_mut().for_each(|a| *a /= n);
        v
    }

    /// With a graph installed over the index's own rows, the ANN dense lane
    /// returns the exact lane's parents with bit-identical scores on a small
    /// store (ef >= n -> exhaustive), and rows appended after the graph was
    /// built (uncovered) are still found.
    #[test]
    fn ann_lane_matches_exact_and_covers_unindexed_rows() {
        let path = std::env::temp_dir().join(format!("w5p5-ann-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        let mut st = crate::store::Store::open_native(&path).unwrap();
        let era_id = crate::encode::EraId([9; 8]);
        for id in 1..=400u64 {
            let mut n = crate::node::Node::new(
                id,
                "fixture",
                "fixture",
                "test:ann",
                crate::node::Class::Memory,
                "test",
                0,
            );
            n.representation = Some(crate::encode::Representation::test_vector(
                era_id,
                &toy_vec(id, 16),
            ));
            st.put_node(&n).unwrap();
        }
        st.commit().unwrap();
        let idx = Index::build(&st).unwrap();
        let (ids, v16, dim) = idx.ann_snapshot().expect("snapshot");
        let era = idx.era().expect("era").0;
        let prog = std::sync::atomic::AtomicU64::new(0);
        // graph over all but the last 20 rows: those stay uncovered
        let keep = ids.len() - 20;
        let h = crate::ann::Hnsw::build(
            ids[..keep].to_vec(),
            v16[..keep * dim].to_vec(),
            dim,
            crate::ann::Params {
                m: 8,
                ef_c: 64,
                ef_search: 64,
                ef_max: 4096,
                threads: 2,
            },
            era,
            1,
            &prog,
        );
        crate::ann::install(std::sync::Arc::new(h));
        let v = idx.ann_view().expect("view");
        assert_eq!(v.uncovered.len(), 20);
        assert!(v.ok);
        for qi in 0..10u64 {
            let q = toy_vec(10_000 + qi, 16);
            let ex = idx.semantic_query_parents_exact(&q, 15);
            let an = idx.ann_query_parents(&q, 15).expect("ann");
            // exhaustive at ef >= n: identical lists and bits
            let an_full = idx.ann_query_parents(&q, 400).expect("ann");
            let ex_full = idx.semantic_query_parents_exact(&q, 400);
            assert_eq!(an_full, ex_full);
            let hit = an.iter().filter(|x| ex.contains(x)).count();
            assert!(hit >= 14, "recall {hit}/15");
        }
        drop(st);
        let _ = std::fs::remove_dir_all(&path);
    }
}

#[cfg(test)]
mod project_navigation_candidate_tests {
    use super::*;
    fn node(id: u64, ns: &str, project: Option<&str>) -> crate::node::Node {
        let mut n = crate::node::Node::new(
            id,
            "opaque document",
            "locators attached",
            ns,
            crate::node::Class::Reference,
            "fixture",
            1,
        );
        if let Some(p) = project {
            n.project_navigation=Some(serde_json::from_value(serde_json::json!({"project":p,"wiki":"/projects/wiki/index.md","git":"/projects/repository","roadmap":"/projects/ROADMAP.md"})).unwrap());
        }
        n
    }
    #[test]
    fn structured_candidates_use_project_metadata_and_exact_namespace_fence() {
        let d = std::env::temp_dir().join(format!("nav-candidates-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut st = Store::open_native(&d).unwrap();
        for n in [
            node(1, "project/pine/navigation", Some("Pinecone Atlas")),
            node(2, "project/cedar/navigation", Some("Cedar Studio")),
            node(3, "project/pine/chatter", None),
            node(4, "project/pineapple/navigation", Some("Pinecone Atlas")),
        ] {
            st.put_node(&n).unwrap();
        }
        st.commit().unwrap();
        let mut ix = Index::build(&st).unwrap();
        let q = "Where are the current Pinecone Atlas code state, wiki, roadmap and bot ledger?";
        assert_eq!(
            ix.rank_project_navigation(q, Weights::default(), "project/pine", &[], 12)
                .iter()
                .map(|x| x.0)
                .collect::<Vec<_>>(),
            vec![1]
        );
        assert!(
            ix.rank_project_navigation(
                "Where is the Pinecone Atlas Zephyr wiki?",
                Weights::default(),
                "",
                &[],
                12
            )
            .is_empty(),
            "unknown project qualifier cannot be dropped"
        );
        assert!(ix
            .rank_project_navigation(
                "Why did Pinecone Atlas change its roadmap?",
                Weights::default(),
                "",
                &[],
                12
            )
            .is_empty());
        assert!(
            ix.rank_project_navigation(
                "Where is the Pinecone Atlas bot ledger?",
                Weights::default(),
                "",
                &[],
                12
            )
            .is_empty(),
            "no declared bot-ledger pointer"
        );
        assert!(
            ix.rank_project_navigation("Where is the wiki?", Weights::default(), "", &[], 12)
                .is_empty(),
            "missing project is ambiguous"
        );
        let baseline = ix.rank("opaque document", Weights::default());
        let _ = ix.rank_project_navigation(q, Weights::default(), "", &[], 12);
        assert_eq!(
            ix.rank("opaque document", Weights::default()),
            baseline,
            "navigation lookup must not change ordinary ranking"
        );
        // Newly captured structured metadata follows the existing append path.
        let n = node(10, "project/orchid/navigation", Some("Orchid Studio"));
        ix.append_live_nodes(&[n]).unwrap();
        assert_eq!(
            ix.rank_project_navigation(
                "Orchid Studio wiki",
                Weights::default(),
                "project/orchid",
                &[],
                12
            )
            .iter()
            .map(|x| x.0)
            .collect::<Vec<_>>(),
            vec![10]
        );
        drop(st);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn wave5_d8_event_siblings_connects_zero_overlap_facts_and_flag_off_parity() {
        use crate::node::{Class, Node};
        let d_store =
            std::env::temp_dir().join(format!("wave5-d8-siblings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d_store);
        let mut st = Store::open_native(&d_store).unwrap();
        // Seed fact (matches query "zircon") and sibling fact (ZERO lexical overlap with "zircon").
        let seed_fact = Node::new(
            1,
            "Zircon telemetry calibration",
            "Zircon telemetry calibration confirmed healthy drift margin.",
            "episodes/session_1",
            Class::Memory,
            "test",
            1_700_000_010,
        );
        let zero_overlap_sibling = Node::new(
            2,
            "Cobalt power envelope",
            "Cobalt power envelope tripped breaker during evening burn.",
            "episodes/session_1",
            Class::Memory,
            "test",
            1_700_000_020,
        );
        let solo_fact = Node::new(
            3,
            "Quartz isolated check",
            "Quartz isolated check completed independently.",
            "episodes/session_solo",
            Class::Memory,
            "test",
            1_700_000_030,
        );
        let solo_neighbor = Node::new(
            4,
            "Emerald unrelated log",
            "Emerald unrelated log sits alone.",
            "episodes/other",
            Class::Memory,
            "test",
            1_700_000_040,
        );
        for n in [
            &seed_fact,
            &zero_overlap_sibling,
            &solo_fact,
            &solo_neighbor,
        ] {
            st.put_node(n).unwrap();
        }
        st.commit().unwrap();

        let base_idx = Index::build(&st).unwrap();
        let off_hits = base_idx.query_parents("zircon", 5, Weights::default());
        assert_eq!(off_hits.len(), 1);
        assert_eq!(off_hits[0].0, 1);

        // Attached graph with enabled=false MUST remain bit-identical to base.
        let mut idx_flag_off = Index::build(&st).unwrap();
        let mut g_off = crate::temporal_events::TemporalEventGraph::new(false);
        g_off.upsert_event_link("ep1", "550e8400-e29b-41d4-a716-446655440001", 1);
        g_off.upsert_event_link("ep1", "550e8400-e29b-41d4-a716-446655440002", 2);
        idx_flag_off.attach_temporal_events(g_off);
        assert_eq!(
            idx_flag_off.query_parents("zircon", 5, Weights::default()),
            off_hits,
            "flag-off recall output must be bit-identical"
        );
        let qvec_empty: Vec<f32> = Vec::new();
        assert_eq!(
            idx_flag_off.hybrid_query_parents("zircon", &qvec_empty, 5, Weights::default(), 60.0),
            base_idx.hybrid_query_parents("zircon", &qvec_empty, 5, Weights::default(), 60.0),
            "flag-off hybrid recall must also be bit-identical"
        );

        // Armed graph surfaces zero-overlap sibling #2 via episode connectivity.
        let mut idx_on = Index::build(&st).unwrap();
        let mut g_on = crate::temporal_events::TemporalEventGraph::new(true);
        g_on.upsert_event_link("ep1", "550e8400-e29b-41d4-a716-446655440001", 1);
        g_on.upsert_event_link("ep1", "550e8400-e29b-41d4-a716-446655440002", 2);
        g_on.upsert_event_link("ep_solo", "550e8400-e29b-41d4-a716-446655440003", 3);
        idx_on.attach_temporal_events(g_on);

        let on_hits = idx_on.query_parents("zircon", 5, Weights::default());
        let ids: Vec<u64> = on_hits.iter().map(|x| x.0).collect();
        assert_eq!(
            ids,
            vec![1, 2],
            "zero-overlap co-episodic sibling 2 must surface after seed 1"
        );
        let hybrid_ids: Vec<u64> = idx_on
            .hybrid_query_parents("zircon", &qvec_empty, 5, Weights::default(), 60.0)
            .into_iter()
            .map(|x| x.0)
            .collect();
        assert_eq!(hybrid_ids, vec![1, 2]);

        // Single-fact episode query contributes nothing beyond matching node 3.
        let solo_hits = idx_on.query_parents("quartz", 5, Weights::default());
        assert_eq!(solo_hits.iter().map(|x| x.0).collect::<Vec<_>>(), vec![3]);

        drop(st);
        let _ = std::fs::remove_dir_all(&d_store);
    }

    #[test]
    fn wave5_d8_scoped_live_parents_no_2hop_leak_and_preserves_ns_fam_cap() {
        use crate::node::{Class, Node, State};
        let d_store =
            std::env::temp_dir().join(format!("wave5-d8-p1-fixes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d_store);
        let mut st = Store::open_native(&d_store).unwrap();

        let scope_a = crate::organization::Scope::new("tenant_a", "proj_1").unwrap();
        let scope_b = crate::organization::Scope::new("tenant_b", "proj_1").unwrap();

        let mut n1 = Node::new(
            1,
            "Zircon scoped seed",
            "Zircon scoped seed for tenant A.",
            "tenant_a/ep1",
            Class::Memory,
            "test",
            1_700_000_010,
        );
        n1.organization = Some(scope_a.clone());
        let mut n2 = Node::new(
            2,
            "Cobalt confidential B",
            "Cobalt confidential log in tenant B.",
            "tenant_b/ep1",
            Class::Memory,
            "test",
            1_700_000_020,
        );
        n2.organization = Some(scope_b);
        let mut n3 = Node::new(
            3,
            "Obsidian superseded node",
            "Obsidian superseded entry in tenant A.",
            "tenant_a/ep1",
            Class::Memory,
            "test",
            1_700_000_030,
        );
        n3.organization = Some(scope_a.clone());
        n3.state = State::Superseded { by_id: 1 };
        let mut n4 = Node::new(
            4,
            "Topaz two-hop leaf",
            "Topaz two-hop leaf in tenant A second episode.",
            "tenant_a/ep2",
            Class::Memory,
            "test",
            1_700_000_040,
        );
        n4.organization = Some(scope_a.clone());
        let mut n5 = Node::new(
            5,
            "Amber valid sibling",
            "Amber valid co-episodic sibling in tenant A.",
            "tenant_a/ep1",
            Class::Memory,
            "test",
            1_700_000_050,
        );
        n5.organization = Some(scope_a.clone());
        // Same-family cap ordering probe nodes (10, 11 share family; 12 is second family).
        let n10 = Node::new(
            10,
            "Prism primary famA",
            "Prism prism prism signal famA primary.",
            "ns_alpha/fam",
            Class::Memory,
            "test",
            1_700_000_100,
        );
        let n11 = Node::new(
            11,
            "Prism second famA",
            "Prism prism signal famA second.",
            "ns_alpha/fam",
            Class::Memory,
            "test",
            1_700_000_110,
        );
        let n12 = Node::new(
            12,
            "Prism primary famB",
            "Prism signal famB distinct family.",
            "ns_beta/fam",
            Class::Memory,
            "test",
            1_700_000_120,
        );

        for n in [&n1, &n2, &n3, &n4, &n5, &n10, &n11, &n12] {
            st.put_node(n).unwrap();
        }
        st.commit().unwrap();

        // 1A: build_scoped rejects tenant_b (2), superseded (3), and phantom (999999).
        let mut idx_a = Index::build_scoped(&st, Weights::default(), &scope_a).unwrap();
        let mut g_a = crate::temporal_events::TemporalEventGraph::new(true);
        g_a.upsert_event_link("ep1", "f1", 1);
        g_a.upsert_event_link("ep1", "f2", 2);
        g_a.upsert_event_link("ep1", "f3", 3);
        g_a.upsert_event_link("ep1", "f5", 5);
        g_a.upsert_event_link("ep1", "f_phantom", 999_999);
        g_a.upsert_event_link("ep2", "f2_ep2", 5);
        g_a.upsert_event_link("ep2", "f4_ep2", 4);
        idx_a.attach_temporal_events(g_a);

        let lex_ids: Vec<u64> = idx_a
            .query_parents("zircon", 10, Weights::default())
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(
            lex_ids,
            vec![1, 5],
            "1A must filter to live in-scope parents only"
        );

        // 1B: hybrid_query_parents must NOT double-expand 5 -> 4 across disjoint ep2.
        let hyb_ids: Vec<u64> = idx_a
            .hybrid_query_parents("zircon", &[], 10, Weights::default(), 60.0)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(hyb_ids, vec![1, 5], "1B must not leak 2-hop sibling 4");

        // 1C: rank() ns_fam_cap order MUST be preserved when temporal_events is attached.
        let cap_w = Weights {
            ns_fam_cap: 1,
            ..Weights::default()
        };
        let base_full = Index::build(&st).unwrap();
        let base_cap: Vec<u64> = base_full
            .query_parents("prism", 2, cap_w)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(base_cap, vec![10, 12]);

        let mut on_empty = Index::build(&st).unwrap();
        on_empty.attach_temporal_events(crate::temporal_events::TemporalEventGraph::new(true));
        let on_cap: Vec<u64> = on_empty
            .query_parents("prism", 2, cap_w)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(
            on_cap, base_cap,
            "1C empty enabled graph must preserve ns_fam_cap order"
        );

        // 1D: Non-empty added_siblings (zero lexical overlap) MUST still honor w.ns_fam_cap.
        let mut st_cap = Store::open(&d_store.join("cap"), 1).unwrap();
        let n20 = Node::new(
            20,
            "Topaz topaz topaz primary",
            "Topaz topaz topaz topaz topaz.",
            "ns_alpha/fam",
            Class::Memory,
            "test",
            1_700_000_200,
        );
        let n21 = Node::new(
            21,
            "Silent sibling famA",
            "Zero overlap content in same family.",
            "ns_alpha/fam",
            Class::Memory,
            "test",
            1_700_000_210,
        );
        let n22 = Node::new(
            22,
            "Alpha beta topaz",
            "One two three four five six seven eight nine ten eleven twelve topaz.",
            "ns_beta/fam",
            Class::Memory,
            "test",
            1_700_000_220,
        );
        for n in [&n20, &n21, &n22] {
            st_cap.put_node(n).unwrap();
        }
        st_cap.commit().unwrap();
        let mut g_cap = crate::temporal_events::TemporalEventGraph::new(true);
        g_cap.upsert_event_link("ep_fam", "f20", 20);
        g_cap.upsert_event_link("ep_fam", "f21", 21);
        let mut idx_cap = Index::build(&st_cap).unwrap();
        idx_cap.attach_temporal_events(g_cap);
        let nocap_nonempty: Vec<u64> = idx_cap
            .query_parents("topaz", 2, Weights::default())
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(
            nocap_nonempty,
            vec![20, 21],
            "1D without cap, high-score sibling 21 must outrank 22"
        );
        let on_cap_nonempty: Vec<u64> = idx_cap
            .query_parents("topaz", 2, cap_w)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert_eq!(
            on_cap_nonempty,
            vec![20, 22],
            "1D non-empty sibling expansion must still enforce w.ns_fam_cap"
        );
        drop(st_cap);

        // 1E: Already-seen parent boosted via episode sibling retains boost and outranks 15.
        let n13 = Node::new(
            13,
            "Quasar quasar quasar primary seed",
            "Quasar quasar quasar quasar quasar seed.",
            "ns_gamma/fam",
            Class::Memory,
            "test",
            1_700_000_130,
        );
        let n14 = Node::new(
            14,
            "Alpha beta gamma delta epsilon zeta eta theta",
            "One two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty quasar.",
            "ns_delta/fam",
            Class::Memory,
            "test",
            1_700_000_140,
        );
        let n15 = Node::new(
            15,
            "Alpha beta quasar",
            "Omega psi chi phi upsilon tau sigma rho pi omicron quasar.",
            "ns_eps/fam",
            Class::Memory,
            "test",
            1_700_000_150,
        );
        let mut st_boost = Store::open(&d_store.join("boost"), 1).unwrap();
        for n in [&n13, &n14, &n15] {
            st_boost.put_node(n).unwrap();
        }
        st_boost.commit().unwrap();
        let idx_plain = Index::build(&st_boost).unwrap();
        let plain_hits = idx_plain.query_parents("quasar", 3, Weights::default());
        let sc14_plain = plain_hits.iter().find(|(id, _)| *id == 14).unwrap().1;
        let sc15_plain = plain_hits.iter().find(|(id, _)| *id == 15).unwrap().1;
        assert!(
            sc15_plain > sc14_plain,
            "baseline expects 15 ({sc15_plain}) > 14 ({sc14_plain})"
        );

        let mut idx_boost = Index::build(&st_boost).unwrap();
        let mut g_boost = crate::temporal_events::TemporalEventGraph::new(true);
        g_boost.upsert_event_link("ep_boost", "fb13", 13);
        g_boost.upsert_event_link("ep_boost", "fb14", 14);
        idx_boost.attach_temporal_events(g_boost);
        let boosted_hits = idx_boost.query_parents("quasar", 3, Weights::default());
        let sc14 = boosted_hits.iter().find(|(id, _)| *id == 14).unwrap().1;
        let sc15 = boosted_hits.iter().find(|(id, _)| *id == 15).unwrap().1;
        assert!(
            sc14 > sc14_plain && sc14 > sc15,
            "1E already-seen parent 14 must retain its sibling boost ({sc14} > plain {sc14_plain} and > 15 {sc15})"
        );
        drop(st_boost);

        drop(st);
        let _ = std::fs::remove_dir_all(&d_store);
    }
}

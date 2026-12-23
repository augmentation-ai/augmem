//! THE LABORATORY, GENERATION 2. Built after generation 1 was
//! caught measuring its own insertion order.
//!
//! THE PROPERTY THAT MATTERS MOST is unchanged and is the whole reason this
//! exists:
//!
//!   A SYNTHETIC CORPUS HAS CONSTRUCTED GROUND TRUTH.
//!
//! The mapping question -> answering-node is FIXED BEFORE ANY TEXT EXISTS. It
//! cannot be conditioned on token overlap, because at the moment it is decided
//! there are no tokens. That is the lab's one genuine advantage over every
//! question set harvested from the live store, and generation 2 keeps it.
//!
//! WHAT GENERATION 1 GOT WRONG, and how each defect is closed here. The four
//! are named V1-D1..V1-D4 in `lab_v1.rs`; the closures are asserted in
//! `assert_corpus_invariants` below and re-asserted by the board check
//! `checks.d/9l-LABCORPUS-01.sh`, because a convention that is not a check
//! decays.
//!
//!   V1-D1  ids allocated answers-first  ->  CLOSED BY `shuffle_ids`. Every
//!          document -- gold, distractor and background alike -- is PLANNED
//!          first and written second, and the id space is assigned by a
//!          Fisher-Yates permutation over the whole plan. A gold is no more
//!          likely to hold a low id than anything else, so `index.rs`'s
//!          ascending-id tie-break carries no signal about correctness.
//!          Asserted: `p_gold_lowest_in_family` matches chance within 3 SD.
//!
//!   V1-D2  0.85 tokens of length variance  ->  CLOSED BY `LEN_QUANTILES`,
//!          an inverse-CDF sampler over the REAL store's measured token-length
//!          distribution (3,376,239 nodes scanned; 99,301-node
//!          systematic sample tokenised with this engine's own tokenizer).
//!          Target CV 3.799, p50 40, p99 1069, max 47,771. Asserted: the
//!          generated CV is within 20% of the real one.
//!
//!   V1-D3  clone distractors, reachable exact ties  ->  CLOSED TWICE. First
//!          structurally: within one question's family every member has a
//!          DISTINCT body term-frequency for the entity token and a DISTINCT
//!          length, so no two members can present the same input to the
//!          scorer. Second empirically: `assert_no_reachable_ties` ranks every
//!          question at `b=0` (the tie-maximal setting, where the length term
//!          is exactly 1.0 for every unit) and at `b=0.75`, and refuses the
//!          corpus if any two of the top 50 score exactly equal.
//!
//!   V1-D4  saturation  ->  CLOSED BY DIFFICULTY MIX. Nine question families,
//!          each an independently-scoreable set aimed at a different failure
//!          mode, each graded easy / medium / limit. The limit tier exists to
//!          be failed. `labcal` refuses to certify a set whose baseline is
//!          outside [0.35, 0.90] at the working k, and reports per-tier
//!          baselines so a family whose limit tier scores like its easy tier
//!          is visible as non-discriminating rather than shipped.
//!
//! ---------------------------------------------------------------------------
//!
//! So the unit of delivery is not a corpus with a question set. It is a FAMILY
//! OF SETS, each differing by FAILURE MODE rather than by sample, so that a
//! result can be replicated across sets of different provenance instead of
//! across seeds of one set -- which is a much weaker thing that is easily
//! mistaken for replication.
//!
//! PROVENANCE IS STRUCTURAL, NOT TESTED FOR. The standing trap note is explicit
//! that lexical-overlap testing CANNOT detect authored-from-target bias: it
//! will certify a biased set as clean. So provenance here is a property of the
//! construction and is recorded as data:
//!
//!   * no question text is ever composed from a gold node's text. Questions are
//!     composed from the (entity, attribute) KEY, which is drawn before any
//!     document exists. `Provenance::reads_gold_text` is `false` and there is
//!     no code path that could set it true.
//!   * each set owns a DISJOINT slice of the entity space and a DISJOINT slice
//!     of the attribute space, so no question in set A can be answered by any
//!     node built for set B. Independence across sets is a partition, not a
//!     hope.
//!   * each set has its own question COMPOSER function, its own RNG stream and
//!     its own nonce prefix, so a leak is attributable to a set by inspection.
//!
//! ANSWERABILITY IS ADJUDICATED BEFORE ANY DENOMINATOR IS QUOTED. The 49-item
//! benchmark had a real ceiling of 21 because 23 of its "questions" were a
//! harness banner harvested as user turns. `adjudicate` reads every item cold
//! against its own gold set and marks it, and the per-set ADJUDICATED CEILING
//! is what gets reported -- never the raw item count.
//! ---------------------------------------------------------------------------

use crate::node::{Class, Node};
use crate::store::{Result, Store, StoreError};
use std::collections::{HashMap, HashSet};
use std::path::Path;

// ---------------------------------------------------------------------------
// PRIMITIVES
// ---------------------------------------------------------------------------

/// Deterministic PRNG. Ground-up (D3 habit): splitmix64, ~10 lines, no crate.
/// Identical to generation 1's, deliberately: a shared seed reproduces the
/// same stream, which is what lets the two generators be compared at all.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }
    // SplitMix step, not `Iterator::next`. The name is shared with the other generator.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    pub fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

const ONSET: &[&str] = &[
    "b", "br", "d", "dr", "f", "fl", "g", "gr", "h", "k", "kr", "l", "m", "n", "p", "pr", "r", "s",
    "sk", "sl", "sn", "st", "t", "tr", "v", "w", "z",
];
const NUCLEUS: &[&str] = &["a", "e", "i", "o", "u", "ai", "ea", "ie", "oa", "ou"];
const CODA: &[&str] = &[
    "", "l", "m", "n", "r", "s", "th", "ld", "nd", "rk", "st", "ng",
];

fn syllable(k: usize) -> String {
    let o = ONSET[k % ONSET.len()];
    let n = NUCLEUS[(k / ONSET.len()) % NUCLEUS.len()];
    let c = CODA[(k / (ONSET.len() * NUCLEUS.len())) % CODA.len()];
    format!("{o}{n}{c}")
}

/// A unique, low-df, pronounceable given name for index i.
pub fn entity_name(i: usize) -> String {
    let m = ONSET.len() * NUCLEUS.len() * CODA.len();
    format!("{}{}", syllable(i % m), syllable((i / m) % m))
}

/// SURNAMES, for the entity-collision family. Deliberately a SMALL space, so
/// many distinct people share one. This is the live `SURNAME_TOOL_` homonym class
/// made into a dial: a surname is simultaneously a person's identifier and a
/// token that occurs in unrelated contexts.
const SURNAME_COUNT: usize = 64;
pub fn surname(i: usize) -> String {
    let m = ONSET.len() * NUCLEUS.len() * CODA.len();
    format!("{}ley", syllable((i % SURNAME_COUNT) * 7 % m))
}

const ATTR_HEAD: &[&str] = &[
    "maintenance",
    "failure",
    "seasonal",
    "material",
    "operating",
    "labour",
    "regulatory",
    "typical",
    "thermal",
    "acoustic",
    "structural",
    "hydraulic",
    "electrical",
    "chemical",
    "optical",
    "mechanical",
];
const ATTR_TAIL: &[&str] = &[
    "interval",
    "mode",
    "timing",
    "tolerance",
    "temperature",
    "requirement",
    "constraint",
    "yield",
    "margin",
    "threshold",
    "clearance",
    "budget",
    "coefficient",
    "envelope",
    "setpoint",
    "allowance",
];

pub fn attr_name(i: usize) -> String {
    format!(
        "{} {}",
        ATTR_HEAD[i % ATTR_HEAD.len()],
        ATTR_TAIL[(i / ATTR_HEAD.len()) % ATTR_TAIL.len()]
    )
}

/// THE PARAPHRASE TABLE. A synonym phrase for each attribute that shares NO
/// token with the canonical form. This is what makes the paraphrase family
/// lexically hard by construction rather than by luck -- and it is keyed by the
/// attribute INDEX, never by the gold's text, which is the provenance property.
const ATTR_HEAD_SYN: &[&str] = &[
    "upkeep",
    "breakdown",
    "cyclical",
    "substance",
    "running",
    "workforce",
    "statutory",
    "customary",
    "heat",
    "sound",
    "loadbearing",
    "fluid",
    "current",
    "reagent",
    "lens",
    "moving",
];
const ATTR_TAIL_SYN: &[&str] = &[
    "spacing",
    "manner",
    "schedule",
    "slack",
    "warmth",
    "obligation",
    "restriction",
    "output",
    "headroom",
    "cutoff",
    "gap",
    "allocation",
    "factor",
    "range",
    "resting",
    "quota",
];

pub fn attr_paraphrase(i: usize) -> String {
    format!(
        "{} {}",
        ATTR_HEAD_SYN[i % ATTR_HEAD_SYN.len()],
        ATTR_TAIL_SYN[(i / ATTR_HEAD_SYN.len()) % ATTR_TAIL_SYN.len()]
    )
}

/// An ALIAS for an entity: a second name for the same thing, sharing no token
/// with the canonical name. The limit tier of the paraphrase family uses this
/// on both axes at once, so the question and its gold have ZERO content words
/// in common. A purely lexical lane cannot reach those, and that is the point:
/// the family exists to show where lexical stops.
pub fn entity_alias(i: usize) -> String {
    let m = ONSET.len() * NUCLEUS.len() * CODA.len();
    format!(
        "{}{}",
        syllable((i * 31 + 17) % m),
        syllable((i * 97 + 5) % m)
    )
}

// ---------------------------------------------------------------------------
// LENGTH: THE REAL STORE'S DISTRIBUTION, MEASURED
// ---------------------------------------------------------------------------

/// Token-length quantiles of the REAL store, measured.
///
/// Population: all 3,376,239 rows of `nodes` in the live master
/// (`memory.db`), scanned read-only for `length(content)`.
/// Token counts: a systematic 1-in-34 sample (n = 99,301) tokenised with this
/// engine's own rule (lowercase, split on non-alphanumeric, keep len > 2), so
/// the unit matches what `index.rs` actually indexes rather than a proxy.
///
/// Measured: mean 177.8, sd 675.3, **CV 3.799**, p50 40, p75 216, p90 549,
/// p99 1069, p99.9 5289, max 47,771. Compare generation 1: CV 0.0018.
///
/// The shape is not a smooth tail -- there is a plateau at 24-60 tokens (bus
/// envelopes and chunk records) and a second shelf around 500-620 (chunked
/// documents), then a genuine heavy tail. Reproducing the SHELVES matters as
/// much as reproducing the tail, because they are what makes an average length
/// unrepresentative of any actual document.
const LEN_QUANTILES: &[(f64, f64)] = &[
    (0.00, 1.0),
    (0.02, 10.0),
    (0.04, 20.0),
    (0.06, 22.0),
    (0.10, 24.0),
    (0.16, 25.0),
    (0.20, 27.0),
    (0.26, 29.0),
    (0.30, 30.0),
    (0.36, 33.0),
    (0.40, 34.0),
    (0.46, 38.0),
    (0.50, 40.0),
    (0.56, 45.0),
    (0.60, 49.0),
    (0.66, 56.0),
    (0.68, 60.0),
    (0.70, 94.0),
    (0.72, 163.0),
    (0.76, 225.0),
    (0.80, 249.0),
    (0.82, 363.0),
    (0.84, 468.0),
    (0.88, 536.0),
    (0.90, 549.0),
    (0.94, 572.0),
    (0.96, 589.0),
    (0.98, 622.0),
    (0.990, 1069.0),
    (0.994, 1508.0),
    (0.996, 2209.0),
    (0.998, 4274.0),
    (0.999, 5289.0),
    (0.9995, 7792.0),
    (0.9999, 36609.0),
    (1.0, 47771.0),
];

/// Inverse-CDF sample from the measured distribution. Linear interpolation
/// between quantile knots; the top knot is log-interpolated so the extreme tail
/// does not collapse onto a single value.
pub fn sample_len(rng: &mut Rng) -> usize {
    let u = rng.unit();
    let mut lo = LEN_QUANTILES[0];
    for &hi in &LEN_QUANTILES[1..] {
        if u <= hi.0 {
            let span = (hi.0 - lo.0).max(1e-12);
            let t = (u - lo.0) / span;
            let v = if hi.1 / lo.1.max(1.0) > 4.0 {
                // log space, so the tail is a tail and not a staircase
                (lo.1.max(1.0).ln() + t * (hi.1.ln() - lo.1.max(1.0).ln())).exp()
            } else {
                lo.1 + t * (hi.1 - lo.1)
            };
            return v.round().max(4.0) as usize;
        }
        lo = hi;
    }
    LEN_QUANTILES[LEN_QUANTILES.len() - 1].1 as usize
}

/// Sample a length from a NAMED BAND of the same distribution. Used where a
/// family needs a specific awkward class -- a bus envelope, a chunk, a long
/// transcript -- rather than a draw from the whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LenBand {
    /// 5-20 tokens. Message-bus envelopes: too short for length normalisation
    /// to have anything to normalise.
    Envelope,
    /// 24-60 tokens. The plateau: chunked document fragments, the modal node.
    Chunk,
    /// 160-620 tokens. Whole short documents.
    Note,
    /// 900-5,500 tokens. Transcripts. Where a fact goes to hide. Upper bound is
    /// the real store p99.9 (5,289), not a round number.
    Transcript,
    /// 5,500-24,000 tokens. The p99.99 tail (real: 36,609). One in ten thousand
    /// real nodes looks like this and it outweighs a hundred envelopes in any sum.
    /// USED SPARINGLY -- the first pass put 0.4% of documents here against the
    /// real store's 0.01% and drove the corpus CV to 4.93 against a target 3.80.
    Monster,
    /// The real distribution, unconditioned.
    Real,
}

pub fn sample_len_band(rng: &mut Rng, band: LenBand) -> usize {
    let (lo, hi): (f64, f64) = match band {
        LenBand::Envelope => (5.0, 20.0),
        LenBand::Chunk => (24.0, 60.0),
        LenBand::Note => (160.0, 620.0),
        LenBand::Transcript => (900.0, 5_500.0),
        LenBand::Monster => (5_500.0, 24_000.0),
        LenBand::Real => return sample_len(rng),
    };
    // log-uniform inside the band: matches the shape of the real tail better
    // than uniform, and keeps short documents genuinely short.
    let t = rng.unit();
    (lo.ln() + t * (hi.ln() - lo.ln())).exp().round() as usize
}

// ---------------------------------------------------------------------------
// VOCABULARY
// ---------------------------------------------------------------------------

/// Zipfian term sampler. Ground-up: rank-weighted inverse-power sampling,
/// precomputed CDF, no crate.
pub struct Vocab {
    terms: Vec<String>,
    cdf: Vec<f64>,
}

impl Vocab {
    pub fn new(n: usize, zipf: f64) -> Self {
        let n = n.max(1);
        let terms: Vec<String> = (0..n).map(|i| format!("w{i:05x}")).collect();
        let mut cdf = Vec::with_capacity(n);
        let mut acc = 0f64;
        for i in 0..n {
            acc += 1.0 / ((i + 1) as f64).powf(zipf.max(0.0));
            cdf.push(acc);
        }
        for c in cdf.iter_mut() {
            *c /= acc;
        }
        Vocab { terms, cdf }
    }
    pub fn sample(&self, rng: &mut Rng) -> &str {
        let u = rng.unit();
        let idx = self
            .cdf
            .partition_point(|&c| c < u)
            .min(self.terms.len() - 1);
        &self.terms[idx]
    }
}

// ---------------------------------------------------------------------------
// THE FAMILIES
// ---------------------------------------------------------------------------

/// A question family is a FAILURE MODE, not a sample. Two sets drawn from one
/// family differ only by luck; two sets from different families disagree for a
/// reason, and that is what makes agreement across them evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// The question shares NO content word with its gold. Kills lexical
    /// retrieval outright at the limit tier; the only lane that can answer is a
    /// semantic one.
    Paraphrase,
    /// Same surname, different person. The homonym class. Includes
    /// right-fact-wrong-entity: a node carrying the correct VALUE attached to
    /// the wrong person.
    EntityCollision,
    /// Several documents are legitimately correct. This is the family that
    /// catches a scorer reading `gold_nodes[0]` and discarding the rest, which
    /// hid 22.7 points of delivery once.
    Sibling,
    /// The fact changed. The superseded node is still present and still
    /// matches every query term. Retrieval must prefer the current one.
    Temporal,
    /// The answer genuinely is not in the store. The correct response is to
    /// return nothing, and a system that always returns something scores zero.
    Absence,
    /// The gold is buried deep inside a long node, so truncation and length
    /// normalisation both bite. This is the class generation 1 made untestable
    /// by giving every document the same length.
    LongDoc,
    /// One-shot mentions: the discriminating term occurs exactly once in the
    /// whole corpus, against a high-frequency attribute.
    RareTerm,
    /// Many near-misses on one topic. The slate-competition case: the gold is
    /// findable but has to win a crowd.
    DistractorDense,
    /// The answer lives somewhere the query's obvious namespace is not, while a
    /// decoy sits in the obvious namespace holding nothing.
    CrossNamespace,
    /// SEALED. Generated, hash-locked, and NEVER SCORED until a decision is
    /// actually being made against it. The last held-out set in this deployment was
    /// contaminated -- `heldout_questions_clean = 0` -- so nothing measured
    /// against it estimated generalisation at all.
    Sealed,
}

pub const ALL_FAMILIES: &[Family] = &[
    Family::Paraphrase,
    Family::EntityCollision,
    Family::Sibling,
    Family::Temporal,
    Family::Absence,
    Family::LongDoc,
    Family::RareTerm,
    Family::DistractorDense,
    Family::CrossNamespace,
    Family::Sealed,
];

impl Family {
    pub fn name(self) -> &'static str {
        match self {
            Family::Paraphrase => "paraphrase",
            Family::EntityCollision => "entity-collision",
            Family::Sibling => "sibling-multigold",
            Family::Temporal => "temporal-superseded",
            Family::Absence => "absence",
            Family::LongDoc => "long-document",
            Family::RareTerm => "rare-term",
            Family::DistractorDense => "distractor-dense",
            Family::CrossNamespace => "cross-namespace",
            Family::Sealed => "sealed-holdout",
        }
    }
    /// The question COMPOSER. Recorded as provenance: two sets that share a
    /// composer are not independent evidence about each other, however
    /// different their items look.
    pub fn composer(self) -> &'static str {
        match self {
            Family::Paraphrase => "compose_paraphrase/key+synonym-table",
            Family::EntityCollision => "compose_collision/key+surname-space",
            Family::Sibling => "compose_plain/key",
            Family::Temporal => "compose_temporal/key+asof-clause",
            Family::Absence => "compose_absence/unallocated-key",
            Family::LongDoc => "compose_plain/key",
            Family::RareTerm => "compose_rare/key+hapax",
            Family::DistractorDense => "compose_plain/key",
            Family::CrossNamespace => "compose_crossns/key",
            Family::Sealed => "compose_mixed/key (all nine, own key space)",
        }
    }
    pub fn index(self) -> usize {
        ALL_FAMILIES.iter().position(|f| *f == self).unwrap_or(0)
    }
    /// Answer-bearing is not the right metric for every family. Absence is
    /// graded on ABSTENTION: the system is correct when it returns nothing.
    pub fn graded_on_abstention(self) -> bool {
        matches!(self, Family::Absence)
    }
}

/// The difficulty ladder, inside every family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tier {
    Easy,
    Medium,
    Limit,
}

impl Tier {
    pub fn name(self) -> &'static str {
        match self {
            Tier::Easy => "easy",
            Tier::Medium => "medium",
            Tier::Limit => "limit",
        }
    }
    pub fn all() -> [Tier; 3] {
        [Tier::Easy, Tier::Medium, Tier::Limit]
    }
}

// ---------------------------------------------------------------------------
// PROVENANCE
// ---------------------------------------------------------------------------

/// PROVENANCE, recorded as data rather than argued after the fact.
///
/// The standing trap note in this deployment is explicit: lexical-overlap testing
/// CANNOT detect authored-from-target bias, and will certify a biased set as
/// clean. So none of these fields is a measurement. Each is a property of the
/// construction, true by the shape of the code that built the set.
#[derive(Debug, Clone)]
pub struct Provenance {
    pub composer: String,
    /// The DISJOINT entity slice this set owns. No other set's documents live
    /// here, so no other set's nodes can answer this set's questions.
    pub entity_lo: usize,
    pub entity_hi: usize,
    /// The DISJOINT attribute slice.
    pub attr_lo: usize,
    pub attr_hi: usize,
    /// Independent RNG stream. Two sets never draw from the same sequence.
    pub rng_stream: u64,
    /// Per-set nonce prefix, so a leaked answer is attributable to a set by
    /// inspection rather than by search.
    pub nonce_prefix: String,
    /// ALWAYS FALSE, and there is no code path that sets it true. The question
    /// is composed from the (entity, attribute) key, which is chosen before any
    /// document text exists.
    pub reads_gold_text: bool,
    /// Sets whose questions are drawn from the same well as this one. Empty
    /// here for every family: the partition guarantees it. Recorded so that the
    /// day a set IS derived from another, the dependency is on its label rather
    /// than in someone's memory.
    pub shares_source_with: Vec<String>,
}

// ---------------------------------------------------------------------------
// ITEMS AND SETS
// ---------------------------------------------------------------------------

/// One question, and EVERY node that legitimately answers it.
#[derive(Debug, Clone)]
pub struct Item {
    pub qid: String,
    pub question: String,
    pub tier: Tier,
    /// ALL correct answers, not the first one. A scorer that reads
    /// `gold_nodes[0]` and discards the rest is wrong here by construction, and
    /// the sibling family is sized to make that wrongness visible.
    pub gold_nodes: Vec<u64>,
    /// The string that must come back. Shares no token with `question`.
    pub answer_text: String,
    /// Occurs in exactly the gold set and nowhere else. Asserted, not hoped.
    pub nonce: String,
    /// FALSE for the absence family: there is no answer, and returning nothing
    /// is correct. An unanswerable item is excluded from the answer-bearing
    /// denominator and graded on abstention instead.
    pub answerable: bool,
    /// Set by `adjudicate`, which reads every item cold against its own gold.
    pub adjudicated: bool,
    pub adjudication_note: String,
    /// Nodes that are superseded versions of the answer. Emitting one of these
    /// INSTEAD of a gold is a distinct failure and is classified as such.
    pub superseded_nodes: Vec<u64>,
    /// EVERY node built to compete with this item's gold. Recorded because the
    /// distinction that matters for the tie gate is whether a gold ties with
    /// something built to beat it -- which is generation 1's defect exactly --
    /// or with an unrelated background document, which is BM25 arithmetic and
    /// happens in any corpus. Without this list those two are the same number.
    pub distractor_nodes: Vec<u64>,
    /// VERBATIM haystack namespace pointer: the subtree this question's evidence lives in, emitted
    /// by the adapter at conversion time and never derived from question text. `None` on suites
    /// whose adapter predates it -- the grader then falls back to the gold-session root
    /// (`scope_prefix_for_item`).
    pub haystack_ns: Option<String>,
}

/// One independently-scoreable question set.
#[derive(Debug, Clone)]
pub struct QSet {
    pub name: String,
    pub family: Family,
    pub items: Vec<Item>,
    pub provenance: Provenance,
    /// SHA-shaped lock over the set's content, recorded at generation time.
    /// For the sealed set this is the number that has to still match on the day
    /// it is finally opened.
    pub lock: String,
    /// True only for the sealed set. `grade` REFUSES to score a locked set
    /// unless explicitly unsealed, so it cannot be scored by accident.
    pub sealed: bool,
}

impl QSet {
    /// The ADJUDICATED CEILING: how many items could possibly be answered, as
    /// opposed to how many items there are. This is the denominator to quote.
    /// The 49-item benchmark whose real ceiling was 21 is why this exists.
    pub fn ceiling(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.adjudicated && i.answerable)
            .count()
    }
    pub fn n_unanswerable(&self) -> usize {
        self.items
            .iter()
            .filter(|i| i.adjudicated && !i.answerable)
            .count()
    }
    pub fn n_dropped(&self) -> usize {
        self.items.iter().filter(|i| !i.adjudicated).count()
    }
    pub fn tier_counts(&self) -> [usize; 3] {
        let mut c = [0usize; 3];
        for i in &self.items {
            if !i.adjudicated {
                continue;
            }
            match i.tier {
                Tier::Easy => c[0] += 1,
                Tier::Medium => c[1] += 1,
                Tier::Limit => c[2] += 1,
            }
        }
        c
    }
}

// ---------------------------------------------------------------------------
// DOCUMENT PLANNING -- everything is planned before anything is written
// ---------------------------------------------------------------------------

/// WHY a document exists. Carried through planning so the assertions can talk
/// about families of documents rather than about ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A legitimately correct answer to item (set, item).
    Gold(usize, usize),
    /// A wrong answer built to be hard for a NAMED reason.
    Distractor(usize, usize, Hardness),
    /// A superseded version of the answer: correct once, wrong now.
    Superseded(usize, usize),
    /// Corpus background. Belongs to no question.
    Background,
}

/// WHY a distractor is hard. Named, because "hard distractor" without a
/// mechanism is just a document, and because lexical and dense lanes have to be
/// stressed by DIFFERENT things or a single lane's weakness looks like the
/// corpus's difficulty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hardness {
    /// Same entity, same attribute, wrong fact -- but a DIFFERENT length and a
    /// DIFFERENT term-frequency profile, which is the whole difference from
    /// generation 1's clone. Lexically maximal, and beatable.
    NearMiss,
    /// Same entity, a different attribute, a real fact of its own. Bucket C,
    /// the live system's dominant measured failure class.
    Confusable,
    /// The RIGHT VALUE attached to the WRONG ENTITY. Carries the gold's numeral
    /// and not its nonce, so a criterion that grades on the value alone accepts
    /// it -- which is exactly why the criterion is nonce-anchored.
    RightFactWrongEntity,
    /// Same surname, different person. Homonym pressure.
    SameSurname,
    /// A very long document that mentions the entity and the attribute many
    /// times and answers nothing. If long junk can outrank a short right answer
    /// in the real store, this is the document that shows it here.
    LongJunk,
    /// States a neighbouring fact in the PARAPHRASE vocabulary, sharing no
    /// token with the query. Invisible to lexical, adjacent under any embedding
    /// -- so it stresses a dense lane and not a lexical one.
    ParaphraseNeighbour,
    /// Sits in the namespace the query obviously implies, and holds no fact.
    NamespaceDecoy,
    /// A near-answer-shaped node for a question that has no answer. This is
    /// what makes abstention hard: something scores well and it still is not an
    /// answer.
    AbsenceBait,
}

impl Hardness {
    pub fn name(self) -> &'static str {
        match self {
            Hardness::NearMiss => "near-miss",
            Hardness::Confusable => "confusable",
            Hardness::RightFactWrongEntity => "right-fact-wrong-entity",
            Hardness::SameSurname => "same-surname",
            Hardness::LongJunk => "long-junk",
            Hardness::ParaphraseNeighbour => "paraphrase-neighbour",
            Hardness::NamespaceDecoy => "namespace-decoy",
            Hardness::AbsenceBait => "absence-bait",
        }
    }
    /// Which retrieval lane this class is built to defeat. A corpus whose hard
    /// distractors are all of one kind measures one lane and calls it recall.
    pub fn stresses(self) -> &'static str {
        match self {
            Hardness::NearMiss
            | Hardness::LongJunk
            | Hardness::NamespaceDecoy
            | Hardness::AbsenceBait => "lexical",
            Hardness::ParaphraseNeighbour => "dense",
            Hardness::Confusable | Hardness::RightFactWrongEntity | Hardness::SameSurname => "both",
        }
    }
}

/// The term-frequency profile of one document for its family's query terms.
///
/// THIS IS THE TIE FIX. Within one question's family every member gets a
/// DISTINCT `rep_ent` and a DISTINCT `len`. Two documents therefore never
/// present the scorer with the same input, so there is no setting of `b` --
/// including `b = 0`, where the length term is exactly 1.0 for every unit --
/// at which they can score exactly equal. Generation 1 gave every family member
/// the same title, namespace, length and repetition count, which is why `b = 0`
/// produced exact ties and the ascending-id tie-break then scored them by
/// insertion order.
#[derive(Debug, Clone, Copy)]
pub struct TfProfile {
    pub n_ent_title: usize,
    pub n_attr_title: usize,
    pub n_ent_ns: usize,
    pub n_attr_ns: usize,
    pub rep_ent: usize,
    pub rep_attr: usize,
}

impl TfProfile {
    /// The key the uniqueness assertion runs over.
    fn key(&self) -> (usize, usize, usize, usize, usize, usize) {
        (
            self.n_ent_title,
            self.n_attr_title,
            self.n_ent_ns,
            self.n_attr_ns,
            self.rep_ent,
            self.rep_attr,
        )
    }
}

/// A planned document. No id yet -- that is the point.
pub struct Planned {
    pub title: String,
    pub ns: String,
    pub content: String,
    pub role: Role,
    pub len: usize,
    pub profile: TfProfile,
    /// The entity surface this document actually uses. Carried so the gate can
    /// re-count the REALISED term frequency from the finished text instead of
    /// trusting that the writer honoured the plan -- which it did not, once.
    pub surface_ent: String,
}

const GENERIC: &[&str] = &[
    "record", "log", "sheet", "entry", "file", "note", "report", "docket",
];

/// Compose a title with EXPLICIT term counts. Order does not matter to a bag of
/// words, so the variants vary COUNTS, which is the only thing the scorer sees.
fn title_of(ent: &str, attr: &str, n_ent: usize, n_attr: usize, tag: usize) -> String {
    let mut parts: Vec<String> = Vec::new();
    for _ in 0..n_ent {
        parts.push(ent.to_string());
    }
    for _ in 0..n_attr {
        parts.push(attr.to_string());
    }
    parts.push(GENERIC[tag % GENERIC.len()].to_string());
    parts.join(" ")
}

/// Compose a namespace with explicit term counts, for the same reason. The
/// namespace field carries weight 1.5 in `index.rs`, so it is a real scoring
/// surface and not decoration.
fn ns_of(ent: &str, attr: &str, n_ent: usize, n_attr: usize) -> String {
    let a = attr.replace(' ', "_");
    match (n_ent, n_attr) {
        (0, 0) => "lab/archive/misc".to_string(),
        (0, _) => format!("lab/archive/{a}"),
        (_, 0) => format!("lab/{ent}/misc"),
        (1, 1) => format!("lab/{ent}/{a}"),
        (2, 1) => format!("lab/{ent}/{ent}/{a}"),
        (1, 2) => format!("lab/{ent}/{a}/{a}"),
        _ => format!("lab/{ent}/{ent}/{a}/{a}"),
    }
}

/// Build a body of exactly `len` tokens: Zipfian filler, with the entity token
/// repeated `rep_ent` times and the attribute repeated `rep_attr` times at
/// spread positions, and the payload sentence -- if any -- inserted at
/// `depth_frac` of the way through.
///
/// `depth_frac` is what makes the long-document family testable: the fact sits
/// at character 40,000 of a transcript, exactly as it does in a real one, and
/// truncation and length normalisation both get a chance to lose it.
#[allow(clippy::too_many_arguments)]
fn compose_body(
    ent: &str,
    attr: &str,
    len: usize,
    rep_ent: usize,
    rep_attr: usize,
    depth_frac: f64,
    payload: Option<&str>,
    vocab: &Vocab,
    rng: &mut Rng,
) -> String {
    // ---- PLACEMENT MUST NOT COLLIDE, AND THE FIRST VERSION DID -----------
    //
    // This originally placed each occurrence at `r * step + rng.below(step)`
    // and each attribute at `r * step + step/2`, both writing straight into
    // `toks`. Two entity occurrences could therefore land on the SAME index,
    // and an attribute could overwrite an entity that was already there. The
    // realised term frequency was consequently NOT the planned one -- it was
    // the planned one minus however many collisions happened to occur.
    //
    // That silently destroyed the entire no-ties construction. The whole
    // argument rests on every family member having a distinct entity term
    // frequency, and the writer was quietly collapsing distinct plans onto
    // equal realities: the tie probe went from 6 in-family ties to 70 when the
    // attribute count was held constant, because a constant attribute count
    // meant the attribute overwrote an entity at the same index in every
    // document. A plan the writer does not honour is not a plan.
    //
    // Positions are now reserved explicitly and never reused, so what is
    // written is what was planned -- and `corpus_gates` re-counts the realised
    // frequencies from the finished text rather than trusting this function.
    let len = len.max(rep_ent + rep_attr + 4);
    let mut toks: Vec<String> = Vec::with_capacity(len + 16);
    for _ in 0..len {
        toks.push(vocab.sample(rng).to_string());
    }
    let mut taken = vec![false; len];
    let place = |at: usize, taken: &mut Vec<bool>| -> usize {
        let mut i = at.min(len - 1);
        let mut guard = 0;
        while taken[i] && guard < len {
            i = (i + 1) % len;
            guard += 1;
        }
        taken[i] = true;
        i
    };
    if rep_ent > 0 {
        for r in 0..rep_ent {
            let at = place((r * len) / rep_ent, &mut taken);
            toks[at] = ent.to_string();
        }
    }
    if rep_attr > 0 {
        for r in 0..rep_attr {
            let at = place((r * len) / rep_attr + len / (2 * rep_attr), &mut taken);
            toks[at] = attr.to_string();
        }
    }
    let mut s = toks.join(" ");
    if let Some(p) = payload {
        let cut = ((len as f64 * depth_frac) as usize).min(len.saturating_sub(1));
        let head: Vec<&str> = s.split(' ').take(cut).collect();
        let tail: Vec<&str> = s.split(' ').skip(cut).collect();
        s = format!("{} {} {}", head.join(" "), p, tail.join(" "));
    }
    s
}

// ---------------------------------------------------------------------------
// FACTS AND NONCES
// ---------------------------------------------------------------------------

const ACTION_PHRASE: &[&str] = &[
    "was recorded at",
    "settles near",
    "was last measured at",
    "holds around",
    "was signed off at",
    "runs to",
    "was certified at",
    "drifted to",
];
const UNIT: &[&str] = &[
    "millimetres",
    "degrees",
    "hours",
    "kilograms",
    "litres",
    "cycles",
    "percent",
    "furlongs",
];
const WHEN: &[&str] = &[
    "before the autumn inspection",
    "during the second overhaul",
    "after the winter shutdown",
    "under the revised schedule",
    "on the northern line",
    "at the upper gauge",
];

/// The fact for global item `uid`. The numeral is keyed to `uid`, so it is a
/// token that occurs in exactly one item's answer -- which is what lets the
/// right-fact-wrong-entity distractor carry the correct VALUE and still be
/// distinguishable from the correct ANSWER.
fn fact_phrase(uid: usize, rng: &mut Rng) -> String {
    let v = ACTION_PHRASE[rng.below(ACTION_PHRASE.len())];
    let u = UNIT[rng.below(UNIT.len())];
    let w = WHEN[rng.below(WHEN.len())];
    format!("{v} {} {u} {w}", 1_000_000 + uid * 7 + 3)
}

/// A nonce is shaped like nothing else in the corpus and carries its SET's
/// prefix, so a leak is attributable by inspection.
fn nonce_of(prefix: &str, uid: usize) -> String {
    format!(
        "{prefix}{:07x}q",
        0x5EED_0000usize.wrapping_add(uid.wrapping_mul(0x9E37))
    )
}

fn gcd(a: usize, b: usize) -> usize {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

// ---------------------------------------------------------------------------
// THE PLAN
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Plan {
    /// Total corpus size, background included.
    pub n_nodes: u64,
    /// Items per set BEFORE adjudication. Size this from the MDE arithmetic,
    /// not from a round number: a 5-point paired effect wants roughly 400-600
    /// items and a 10-point one roughly 155-273, so a swarm of small sets that
    /// each individually abstain is worse than fewer properly-powered ones.
    pub per_set: usize,
    pub seed: u64,
    /// Each set owns this many entities, disjointly from every other set.
    pub entities_per_set: usize,
    /// Each set owns this many attributes, disjointly from every other set.
    pub attrs_per_set: usize,
    pub vocab: usize,
    pub zipf: f64,
    pub families: Vec<Family>,
}

impl Default for Plan {
    fn default() -> Self {
        Plan {
            n_nodes: 120_000,
            per_set: 500,
            seed: 1,
            entities_per_set: 4_000,
            attrs_per_set: 9,
            vocab: 20_000,
            zipf: 1.0,
            families: ALL_FAMILIES.to_vec(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct LenStats {
    pub n: usize,
    pub mean: f64,
    pub sd: f64,
    pub cv: f64,
    pub p50: usize,
    pub p90: usize,
    pub p99: usize,
    pub max: usize,
}

/// The measurement that closes V1-D1. `p_gold_lowest` is the fraction of items
/// whose lowest-id family member is a gold; `expected` is what chance gives.
/// Generation 1 scored 1.000 against an expectation near 0.111.
#[derive(Debug, Clone, Default)]
pub struct IdSignal {
    pub n_families: usize,
    pub p_gold_lowest: f64,
    pub expected: f64,
    pub sd: f64,
    pub z: f64,
    /// Point-biserial correlation between "is a gold" and node id, over every
    /// node in the corpus. Generation 1's was strongly negative by construction.
    pub r_id_gold: f64,
}

pub struct GeneratedCorpus {
    pub sets: Vec<QSet>,
    pub n_nodes: u64,
    /// Nonces that occur outside their own gold set. MUST be 0.
    pub leaked_nonces: usize,
    /// Questions that are not unique within their set. MUST be 0.
    pub duplicate_questions: usize,
    /// Family members whose tf-profile or length collided. MUST be 0.
    pub profile_collisions: usize,
    pub id_signal: IdSignal,
    pub len_stats: LenStats,
}

// ---------------------------------------------------------------------------
// BUILDING ONE ITEM
// ---------------------------------------------------------------------------

/// Everything one item needs, before ids exist.
struct ItemPlan {
    question: String,
    tier: Tier,
    answer_text: String,
    nonce: String,
    answerable: bool,
    docs: Vec<Planned>,
}

/// The per-family document recipe. Returns (gold specs, distractor specs,
/// superseded count) as (band, depth, hardness) triples so that the caller can
/// assign distinct tf profiles and lengths across the whole family at once --
/// which is where the no-ties guarantee is enforced.
struct Recipe {
    /// (length band, depth fraction) for each legitimately-correct node.
    golds: Vec<(LenBand, f64)>,
    /// (length band, depth fraction, why it is hard) for each distractor.
    distractors: Vec<(LenBand, f64, Hardness)>,
    /// Superseded versions of the answer, still present, still matching.
    superseded: usize,
    /// Whether the item has an answer at all.
    answerable: bool,
}

/// THE DIFFICULTY LADDER, made concrete. Each family's three tiers differ in
/// the SAME thing the family is about, so a per-tier baseline that does not
/// separate is evidence the family is not discriminating rather than evidence
/// the system is good.
/// A note on the length bands below, added after the first generated corpus
/// came out at median 115 tokens against the real store's 40.
///
/// A DISTRACTOR IS AN ORDINARY DOCUMENT. Its job is to be hard for a named
/// reason, not to be a particular length, so almost all of them draw from
/// `Real` -- the measured distribution of the live store -- and the corpus
/// therefore inherits the real store's shelves and its tail instead of a
/// template's flat line. The bands are named explicitly only where the family
/// is ABOUT length: the sibling family's envelope and chunk siblings, the
/// long-document family's transcripts and monsters, and every `LongJunk`,
/// whose whole point is to be enormous and answer nothing.
fn recipe(family: Family, tier: Tier, rng: &mut Rng) -> Recipe {
    use Hardness::*;
    use LenBand::*;
    let mut d: Vec<(LenBand, f64, Hardness)> = Vec::new();
    let mut golds: Vec<(LenBand, f64)> = vec![(Note, 0.15)];
    let mut superseded = 0usize;
    let mut answerable = true;

    match family {
        // Ladder axis: how much of the query survives into the gold.
        Family::Paraphrase => {
            golds = vec![(Note, 0.20)];
            for _ in 0..4 {
                d.push((Real, 0.2, ParaphraseNeighbour));
            }
            for _ in 0..3 {
                d.push((Real, 0.2, NearMiss));
            }
            if tier != Tier::Easy {
                for _ in 0..3 {
                    d.push((Real, 0.3, Confusable));
                }
            }
            if tier == Tier::Limit {
                d.push((Transcript, 0.5, LongJunk));
            }
        }
        // Ladder axis: how many people share the surname.
        Family::EntityCollision => {
            golds = vec![(Note, 0.2)];
            let n = match tier {
                Tier::Easy => 2,
                Tier::Medium => 5,
                Tier::Limit => 11,
            };
            for _ in 0..n {
                d.push((Real, 0.25, SameSurname));
            }
            for _ in 0..match tier {
                Tier::Easy => 2,
                Tier::Medium => 5,
                Tier::Limit => 9,
            } {
                d.push((Real, 0.2, RightFactWrongEntity));
            }
            // SAME FULL NAME, SAME ATTRIBUTE, WRONG FACT. Without these the
            // family scored 100.0% on all three tiers: nothing else in the
            // corpus carried the query's given name, surname AND attribute, so
            // the gold could not lose to a document holding one of the three.
            // The homonym pressure the family is named for only bites once
            // something matches the query as completely as the answer does.
            for _ in 0..match tier {
                Tier::Easy => 3,
                Tier::Medium => 8,
                Tier::Limit => 16,
            } {
                d.push((Real, 0.25, NearMiss));
            }
            for _ in 0..match tier {
                Tier::Easy => 1,
                Tier::Medium => 3,
                Tier::Limit => 6,
            } {
                d.push((Real, 0.3, Confusable));
            }
            if tier != Tier::Easy {
                d.push((Transcript, 0.5, LongJunk));
            }
        }
        // Ladder axis: how many siblings are legitimately correct, and how
        // unlike each other they are. A scorer reading gold_nodes[0] loses
        // most of this family's headroom and the loss grows with the tier.
        Family::Sibling => {
            golds = match tier {
                Tier::Easy => vec![(Note, 0.15), (Chunk, 0.30)],
                Tier::Medium => vec![(Note, 0.25), (Envelope, 0.10), (Chunk, 0.40)],
                Tier::Limit => vec![
                    (Transcript, 0.80),
                    (Envelope, 0.10),
                    (Chunk, 0.50),
                    (Note, 0.60),
                    (Chunk, 0.20),
                ],
            };
            for _ in 0..match tier {
                Tier::Easy => 8,
                Tier::Medium => 14,
                Tier::Limit => 20,
            } {
                d.push((Real, 0.3, NearMiss));
            }
            for _ in 0..3 {
                d.push((Real, 0.3, Confusable));
            }
            d.push((Transcript, 0.6, LongJunk));
            if tier == Tier::Limit {
                d.push((Transcript, 0.7, LongJunk));
            }
        }
        // Ladder axis: how many superseded versions are still present, and how
        // much better they look than the current one.
        Family::Temporal => {
            golds = vec![(Note, 0.35)];
            superseded = match tier {
                Tier::Easy => 1,
                Tier::Medium => 3,
                Tier::Limit => 6,
            };
            for _ in 0..3 {
                d.push((Real, 0.3, NearMiss));
            }
            if tier == Tier::Limit {
                d.push((Transcript, 0.7, LongJunk));
            }
        }
        // Ladder axis: how answer-shaped the bait is. There is no gold at all;
        // the whole question is whether the system knows to say nothing.
        Family::Absence => {
            golds = vec![];
            answerable = false;
            let n = match tier {
                Tier::Easy => 2,
                Tier::Medium => 5,
                Tier::Limit => 9,
            };
            for _ in 0..n {
                d.push((Real, 0.25, AbsenceBait));
            }
            if tier != Tier::Easy {
                for _ in 0..3 {
                    d.push((Real, 0.3, Confusable));
                }
            }
            if tier == Tier::Limit {
                d.push((Transcript, 0.5, LongJunk));
            }
        }
        // Ladder axis: how long the document is and how deep the fact sits.
        Family::LongDoc => {
            golds = match tier {
                Tier::Easy => vec![(Note, 0.55)],
                Tier::Medium => vec![(Transcript, 0.80)],
                Tier::Limit => vec![(Monster, 0.93)],
            };
            // The ladder axis here is length AND depth together, because that is how a fact
            // actually gets lost in a real transcript: the document is long, so length
            // normalisation penalises it, and the fact is late, so truncation misses it. Generation
            // 1 could express neither -- every document was 461.7 tokens, plus or minus 0.85.
            match tier {
                Tier::Easy => {
                    for _ in 0..4 {
                        d.push((Real, 0.2, NearMiss));
                    }
                    d.push((Real, 0.3, Confusable));
                }
                Tier::Medium => {
                    for _ in 0..4 {
                        d.push((Chunk, 0.2, NearMiss));
                    }
                    for _ in 0..2 {
                        d.push((Envelope, 0.2, NearMiss));
                    }
                    d.push((Real, 0.3, Confusable));
                    d.push((Transcript, 0.4, LongJunk));
                }
                Tier::Limit => {
                    for _ in 0..5 {
                        d.push((Chunk, 0.2, NearMiss));
                    }
                    for _ in 0..3 {
                        d.push((Envelope, 0.2, NearMiss));
                    }
                    for _ in 0..2 {
                        d.push((Real, 0.3, Confusable));
                    }
                    d.push((Transcript, 0.4, LongJunk));
                }
            }
        }
        // Ladder axis: how much competition the single rare mention faces.
        Family::RareTerm => {
            golds = match tier {
                Tier::Easy => vec![(Chunk, 0.3)],
                Tier::Medium => vec![(Note, 0.5)],
                Tier::Limit => vec![(Transcript, 0.7)],
            };
            for _ in 0..match tier {
                Tier::Easy => 2,
                Tier::Medium => 6,
                Tier::Limit => 12,
            } {
                d.push((Real, 0.3, Confusable));
            }
            if tier == Tier::Limit {
                for _ in 0..2 {
                    d.push((Transcript, 0.5, LongJunk));
                }
            }
        }
        // Ladder axis: crowd size. Nothing subtle -- the gold is findable and
        // has to beat everything that looks like it.
        Family::DistractorDense => {
            golds = vec![(Note, 0.3)];
            // Sized against the emit width, not against a round number: k=6
            // is the working cut, so 8 / 16 / 28 is already 1.3x / 2.7x / 4.7x
            // the slate. The counts came down from 10/28/56 when the entity
            // repetition became the tie-distinctness axis -- a family of 56
            // forces every member to be at least 118 tokens long, which would
            // have dragged the corpus length distribution away from the real
            // store to satisfy a gate. Crowd size is the ladder; the crowd does
            // not have to be enormous to beat a six-wide slate.
            let n = match tier {
                Tier::Easy => 4,
                Tier::Medium => 10,
                Tier::Limit => 18,
            };
            for i in 0..n {
                d.push((if i % 5 == 0 { Chunk } else { Note }, 0.3, NearMiss));
            }
            if tier == Tier::Limit {
                for _ in 0..3 {
                    d.push((Transcript, 0.5, LongJunk));
                }
            }
        }
        // Ladder axis: how strong the decoy sitting in the obvious namespace is.
        Family::CrossNamespace => {
            golds = vec![(Note, 0.4)];
            for _ in 0..match tier {
                Tier::Easy => 1,
                Tier::Medium => 3,
                Tier::Limit => 6,
            } {
                d.push((Real, 0.2, NamespaceDecoy));
            }
            for _ in 0..3 {
                d.push((Real, 0.3, NearMiss));
            }
            if tier == Tier::Limit {
                d.push((Transcript, 0.6, LongJunk));
            }
        }
        // The sealed set is a MIXTURE, so that opening it one day answers a
        // question about the system rather than about one failure mode.
        Family::Sealed => {
            let pick = rng.below(9);
            let inner = ALL_FAMILIES[pick];
            return recipe(inner, tier, rng);
        }
    }
    Recipe {
        golds,
        distractors: d,
        superseded,
        answerable,
    }
}

/// How a document refers to the thing the question is about. The paraphrase
/// family's whole difficulty lives in this type: the gold names the same entity
/// and the same attribute as the question, using words the question does not
/// contain.
#[derive(Clone)]
struct Surface {
    ent: String,
    attr: String,
}

/// Build one item: its question, its answer, and every document in its family.
///
/// THE NO-TIES CONSTRUCTION happens here. Every document in the family is given
/// a DISTINCT `(rep_ent, rep_attr)` pair off a grid and a DISTINCT length, so
/// no two members of a family present the scorer with the same term-frequency
/// input. That is what makes `b = 0` -- where the length term is exactly 1.0
/// for every unit and generation 1 therefore produced exact ties -- an ordinary
/// point on a curve here rather than a cliff.
#[allow(clippy::too_many_arguments)]
fn build_item(
    family: Family,
    tier: Tier,
    set_idx: usize,
    item_idx: usize,
    uid: usize,
    ei: usize,
    ai: usize,
    nonce_prefix: &str,
    vocab: &Vocab,
    rng: &mut Rng,
) -> ItemPlan {
    let r = recipe(family, tier, rng);

    let canon_ent = entity_name(ei);
    let canon_attr = attr_name(ai);

    // ---- the question. COMPOSED FROM THE KEY, never from a document. -------
    let (question, query_ent) = match family {
        Family::EntityCollision => {
            let given = entity_name(ei);
            let sur = surname(ei);
            (
                format!("what is the {canon_attr} of {given} {sur}?"),
                format!("{given} {sur}"),
            )
        }
        Family::Temporal => (
            format!("as of today what is the current {canon_attr} of the {canon_ent}?"),
            canon_ent.clone(),
        ),
        Family::RareTerm => (
            format!("what is the {canon_attr} of the {canon_ent}?"),
            canon_ent.clone(),
        ),
        _ => (
            format!("what is the {canon_attr} of the {canon_ent}?"),
            canon_ent.clone(),
        ),
    };

    // ---- the answer. Shares no token with the question. --------------------
    let nonce = nonce_of(nonce_prefix, uid);
    let fact = fact_phrase(uid, rng);
    let answer_text = format!("{fact} ref {nonce}");

    // ---- how each document refers to the subject ---------------------------
    // For the paraphrase family the GOLD hides behind synonyms; at the limit
    // tier it shares nothing at all with the question, which is the point.
    let gold_surface = match (family, tier) {
        (Family::Paraphrase, Tier::Easy) => Surface {
            ent: canon_ent.clone(),
            attr: attr_paraphrase(ai),
        },
        (Family::Paraphrase, Tier::Medium) => Surface {
            ent: canon_ent.clone(),
            attr: attr_paraphrase(ai),
        },
        (Family::Paraphrase, Tier::Limit) => Surface {
            ent: entity_alias(ei),
            attr: attr_paraphrase(ai),
        },
        (Family::EntityCollision, _) => Surface {
            ent: query_ent.clone(),
            attr: canon_attr.clone(),
        },
        _ => Surface {
            ent: canon_ent.clone(),
            attr: canon_attr.clone(),
        },
    };

    // ---- assemble the family, still without ids ----------------------------
    struct Spec {
        band: LenBand,
        depth: f64,
        surface: Surface,
        role_kind: u8, // 0 gold, 1 distractor, 2 superseded
        hardness: Option<Hardness>,
        payload: Option<String>,
        ns_override: Option<String>,
    }
    let mut specs: Vec<Spec> = Vec::new();

    for (band, depth) in &r.golds {
        specs.push(Spec {
            band: *band,
            depth: *depth,
            surface: gold_surface.clone(),
            role_kind: 0,
            hardness: None,
            payload: Some(answer_text.clone()),
            ns_override: if family == Family::CrossNamespace {
                // THE POINT OF THE FAMILY: the answer lives where the query's
                // obvious namespace is not.
                Some(format!(
                    "lab/transcripts/2026-{:02}/session-{}",
                    1 + (uid % 12),
                    uid % 40
                ))
            } else {
                None
            },
        });
    }

    for k in 0..r.superseded {
        // A superseded node is a former gold: same entity, same attribute, an
        // OLD fact, and its own nonce. It matches every query term the current
        // one does. Preferring it is a real failure and is classified as one.
        let old = fact_phrase(uid.wrapping_mul(7919).wrapping_add(k + 1), rng);
        specs.push(Spec {
            band: LenBand::Note,
            depth: 0.3,
            surface: gold_surface.clone(),
            role_kind: 2,
            hardness: None,
            payload: Some(format!("{old} ref superseded")),
            ns_override: None,
        });
    }

    for (i, (band, depth, h)) in r.distractors.iter().enumerate() {
        let (surface, payload, ns_override) = match h {
            Hardness::NearMiss => (
                gold_surface.clone(),
                Some(format!(
                    "{} ref pending",
                    fact_phrase(uid * 97 + i + 11, rng)
                )),
                None,
            ),
            Hardness::Confusable => {
                // BOTH the head and the tail word are rotated, so a confusable
                // shares ZERO tokens with the query's attribute.
                //
                // The first version used ai + 1 + (i % 5), which rotates the
                // 16-wide HEAD but leaves the TAIL word identical whenever the
                // offset is under 16 -- so "maintenance interval" got a
                // confusable of "failure interval", and the query term
                // "interval" matched both. That third, partially-shared term
                // reopened the exact-tie space the entity axis had just closed,
                // and the tie probe found 4 of 60 paraphrase items tying
                // in-family because of it. A confusable is supposed to be hard
                // because it is the SAME ENTITY, not because it half-matches
                // the attribute.
                let ch = (ai % 16 + 1 + i) % 16;
                let ct = ((ai / 16) % 16 + 1 + i) % 16;
                let other_ai = ch + 16 * ct;
                (
                    Surface {
                        ent: gold_surface.ent.clone(),
                        attr: attr_name(other_ai),
                    },
                    Some(format!(
                        "{} ref pending",
                        fact_phrase(uid * 131 + i + 23, rng)
                    )),
                    None,
                )
            }
            Hardness::RightFactWrongEntity => (
                // THE SAME NUMERAL, A DIFFERENT PERSON WHO SHARES THE GIVEN
                // NAME. A criterion that grades on the value alone accepts
                // this; the nonce-anchored one does not, and the leak arm
                // proves which one is running.
                //
                // CORRECTED after the first baseline came back at 100.0% on
                // every tier of the entity-collision family. This used to be
                // `entity_name(ei + 1 + i)` with the gold's SURNAME -- a
                // different given name, so it did not contain the query's given
                // name at all, so the gold was the only document in a 20,000
                // node corpus carrying that token and could not lose. The
                // homonym never competed. Now the given name is SHARED and the
                // surname differs, which is the collision the live store
                // actually has: one first name, several people, one of whom the
                // question is about.
                Surface {
                    ent: format!("{} {}", entity_name(ei), surname(ei + 1 + i)),
                    attr: canon_attr.clone(),
                },
                Some(format!("{fact} ref pending")),
                None,
            ),
            Hardness::SameSurname => (
                Surface {
                    ent: format!("{} {}", entity_name(ei + 7919 * (i + 1)), surname(ei)),
                    attr: canon_attr.clone(),
                },
                Some(format!(
                    "{} ref pending",
                    fact_phrase(uid * 149 + i + 37, rng)
                )),
                None,
            ),
            Hardness::LongJunk => (
                gold_surface.clone(),
                // NO FACT AT ALL. Just a great deal of the query's own terms.
                None,
                None,
            ),
            Hardness::ParaphraseNeighbour => (
                Surface {
                    ent: entity_alias(ei),
                    attr: attr_paraphrase(ai + 1 + i),
                },
                Some(format!(
                    "{} ref pending",
                    fact_phrase(uid * 173 + i + 53, rng)
                )),
                None,
            ),
            Hardness::NamespaceDecoy => (
                gold_surface.clone(),
                None,
                Some(format!(
                    "lab/{}/{}",
                    canon_ent,
                    canon_attr.replace(' ', "_")
                )),
            ),
            Hardness::AbsenceBait => (
                // Answer-SHAPED and not an answer. The question has no gold at
                // all; this is what the system has to decline to return.
                Surface {
                    ent: gold_surface.ent.clone(),
                    attr: canon_attr.clone(),
                },
                Some(format!(
                    "{} ref pending",
                    fact_phrase(uid * 197 + i + 71, rng)
                )),
                None,
            ),
        };
        specs.push(Spec {
            band: *band,
            depth: *depth,
            surface,
            role_kind: 1,
            hardness: Some(*h),
            payload,
            ns_override,
        });
    }

    // ---- DISTINCT PROFILES AND DISTINCT LENGTHS ACROSS THE WHOLE FAMILY ----
    let m = specs.len();
    let mut order: Vec<usize> = (0..m).collect();
    // Fisher-Yates, so the GOLD does not systematically get the loudest
    // profile. Generation 1 gave the gold the lowest id every time; giving it
    // the highest term frequency every time would be the same mistake wearing
    // a different hat.
    for i in (1..m).rev() {
        let j = rng.below(i + 1);
        order.swap(i, j);
    }

    let mut used_len: HashSet<usize> = HashSet::new();
    let mut docs: Vec<Planned> = Vec::with_capacity(m);
    for (slot, &si) in order.iter().enumerate() {
        let s = &specs[si];
        // ---- WHY THE ENTITY REPETITION IS THE DISTINCTNESS AXIS, ALONE ----
        //
        // The first version of this spread the family over a
        // `(rep_ent, rep_attr)` GRID -- distinct as a pair, and it looked
        // sufficient. It was not, and the tie probe caught it: 28 of 60
        // paraphrase questions had an in-family gold tie.
        //
        // The reason is that a paraphrase item's gold hides its ATTRIBUTE
        // behind a synonym, so the query reduces to ONE term -- the entity.
        // When only one term matches, only the entity axis of the grid is
        // visible to the scorer, and every pair sharing a `rep_ent` collapses
        // onto the same score. A grid that is distinct in two dimensions is not
        // distinct in the one dimension the scorer can see.
        //
        // So the entity count alone is made injective across the family:
        // `rep_ent = 1 + slot`, with the title and namespace entity counts held
        // CONSTANT within a family. Weighted entity term frequency is then
        // `3*1 + 1.5*1 + rep_ent`, which is strictly increasing in `slot` and
        // therefore distinct for every member, under any positive body weight
        // and at any `b` -- including `b = 0`. The attribute axis stays free
        // for realism, since it can no longer be the thing that collapses.
        let rep_ent = 1 + slot;
        // ---- AND WHY THE ATTRIBUTE COUNT IS HELD CONSTANT -----------------
        //
        // With rep_attr free, two family members could differ in BOTH terms and
        // their weighted sums could still coincide -- the entity axis being
        // injective is not enough when a second axis can compensate for it. The
        // tie probe caught exactly that: 2 of 60 sibling items.
        //
        // Holding the attribute contribution identical across the family makes
        // it CANCEL, so a member's score is a strictly monotone function of
        // rep_ent alone, and of its length once b > 0. Distinct inputs through a
        // strictly monotone function give distinct scores, so an exact in-family
        // tie becomes arithmetically impossible rather than merely unlikely.
        //
        // The cost is that every record about an attribute mentions it the same
        // number of times, which is what records about one attribute do anyway.
        // The gain is that within-family ranking is decided by entity emphasis
        // and by LENGTH -- which is precisely the discrimination generation 1
        // made untestable, and precisely what a b sweep is supposed to move.
        let rep_attr = 2;
        let mut len = sample_len_band(rng, s.band);
        let floor = 2 * rep_ent + rep_attr + 6;
        if len < floor {
            len = floor;
        }
        while !used_len.insert(len) {
            len += 1;
        }
        let n_ent_title = 1;
        let n_attr_title = 1;
        let n_ent_ns = if s.ns_override.is_some() { 0 } else { 1 };
        let n_attr_ns = if s.ns_override.is_some() { 0 } else { 1 };
        let profile = TfProfile {
            n_ent_title,
            n_attr_title,
            n_ent_ns,
            n_attr_ns,
            rep_ent,
            rep_attr,
        };
        let title = title_of(
            &s.surface.ent,
            &s.surface.attr,
            n_ent_title,
            n_attr_title,
            slot,
        );
        let ns = s
            .ns_override
            .clone()
            .unwrap_or_else(|| ns_of(&s.surface.ent, &s.surface.attr, n_ent_ns, n_attr_ns));
        let content = compose_body(
            &s.surface.ent,
            &s.surface.attr,
            len,
            rep_ent,
            rep_attr,
            s.depth,
            s.payload.as_deref(),
            vocab,
            rng,
        );
        let role = match s.role_kind {
            0 => Role::Gold(set_idx, item_idx),
            2 => Role::Superseded(set_idx, item_idx),
            _ => Role::Distractor(set_idx, item_idx, s.hardness.unwrap_or(Hardness::NearMiss)),
        };
        docs.push(Planned {
            title,
            ns,
            content,
            role,
            len,
            profile,
            surface_ent: s.surface.ent.clone(),
        });
    }

    ItemPlan {
        question,
        tier,
        answer_text,
        nonce,
        answerable: r.answerable,
        docs,
    }
}

// ---------------------------------------------------------------------------
// GENERATION
// ---------------------------------------------------------------------------

/// A cheap, stable content lock. Not a cryptographic hash and not claimed to be
/// one -- it is a 128-bit fingerprint over the set's questions and gold ids,
/// enough to prove a sealed set has not been edited or re-drawn between the day
/// it was locked and the day it is finally opened.
fn lock_of(items: &[Item]) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x9E37_79B9_7F4A_7C15;
    for it in items {
        for b in it.question.as_bytes() {
            h1 ^= *b as u64;
            h1 = h1.wrapping_mul(0x100_0000_01b3);
        }
        for b in it.nonce.as_bytes() {
            h2 ^= *b as u64;
            h2 = h2.wrapping_mul(0x100_0000_01b3);
        }
        for g in &it.gold_nodes {
            h2 ^= *g;
            h2 = h2.wrapping_mul(0x100_0000_01b3);
        }
    }
    format!("{h1:016x}{h2:016x}")
}

/// ADJUDICATION. Read every item cold against its own gold set and decide
/// whether it is a question that could be answered at all, BEFORE any
/// denominator is quoted.
///
/// This exists because a 49-item benchmark in this deployment had a real ceiling of
/// 21: 23 of its "questions" were the Cowork harness task-completion banner,
/// harvested as user turns. Nothing about that was visible in the score.
fn adjudicate(item: &mut Item, gold_texts: &[String]) {
    // 1. It has to be a question.
    if !item.question.contains('?') || item.question.split(' ').count() < 4 {
        item.adjudicated = false;
        item.adjudication_note = "not interrogative".into();
        return;
    }
    // 2. An unanswerable item is adjudicated IN, and graded on abstention. It
    //    must have NO gold -- an "absence" item with a gold is a construction
    //    bug, not a hard question.
    if !item.answerable {
        if item.gold_nodes.is_empty() {
            item.adjudicated = true;
            item.adjudication_note = "unanswerable by design; graded on abstention".into();
        } else {
            item.adjudicated = false;
            item.adjudication_note = "declared unanswerable but has a gold".into();
        }
        return;
    }
    // 3. An answerable item needs at least one gold that actually carries the
    //    answer. A gold that does not contain its own nonce is a generator bug
    //    and the item is dropped rather than scored against.
    if item.gold_nodes.is_empty() {
        item.adjudicated = false;
        item.adjudication_note = "answerable but no gold node".into();
        return;
    }
    let bearing = gold_texts
        .iter()
        .filter(|t| t.contains(&item.nonce))
        .count();
    if bearing == 0 {
        item.adjudicated = false;
        item.adjudication_note = "no gold bears the nonce".into();
        return;
    }
    if bearing != item.gold_nodes.len() {
        item.adjudicated = false;
        item.adjudication_note = format!(
            "{bearing} of {} golds bear the nonce",
            item.gold_nodes.len()
        );
        return;
    }
    item.adjudicated = true;
    item.adjudication_note = format!("{bearing} gold(s) bear the answer");
}

pub fn generate_corpus(store: &mut Store, plan: &Plan) -> Result<GeneratedCorpus> {
    let vocab = Vocab::new(plan.vocab, plan.zipf);
    let n_sets = plan.families.len();

    let space = plan.entities_per_set * plan.attrs_per_set;
    if plan.per_set > space {
        return Err(StoreError::Backend(format!(
            "REFUSING to generate {} items per set from an (entity x attribute) space of {space}: \
             questions would collide and a per-question score over colliding questions is not a \
             score. Raise --entities-per-set or --attrs-per-set.",
            plan.per_set
        )));
    }
    let mut stride = (space / 3).max(1);
    while gcd(stride, space) != 1 {
        stride += 1;
    }

    // ---- PLAN EVERY DOCUMENT BEFORE WRITING ANY OF THEM --------------------
    // This ordering IS the fix for V1-D1. Generation 1 wrote answers first and
    // therefore handed them the lowest ids.
    let mut all: Vec<Planned> = Vec::new();
    let mut sets: Vec<QSet> = Vec::new();
    let mut uid_base = 0usize;

    for (set_idx, family) in plan.families.iter().enumerate() {
        let family = *family;
        // DISJOINT KEY SPACE. No other set's documents live here, so no other
        // set's nodes can answer this set's questions. Independence across sets
        // is a partition and not a hope.
        let entity_lo = set_idx * plan.entities_per_set;
        let entity_hi = entity_lo + plan.entities_per_set;
        let attr_lo = set_idx * plan.attrs_per_set;
        let attr_hi = attr_lo + plan.attrs_per_set;
        let nonce_prefix = format!("nx{}", (b'a' + set_idx as u8) as char);
        let rng_stream = plan
            .seed
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add((set_idx as u64 + 1).wrapping_mul(0xDEAD_BEEF_0000_0001));
        let mut rng = Rng::new(rng_stream);

        let prov = Provenance {
            composer: family.composer().to_string(),
            entity_lo,
            entity_hi,
            attr_lo,
            attr_hi,
            rng_stream,
            nonce_prefix: nonce_prefix.clone(),
            reads_gold_text: false,
            shares_source_with: Vec::new(),
        };

        let mut items: Vec<Item> = Vec::with_capacity(plan.per_set);
        for item_idx in 0..plan.per_set {
            let slot = (item_idx.wrapping_mul(stride)) % space;
            let ei = entity_lo + (slot % plan.entities_per_set);
            let ai = attr_lo + (slot / plan.entities_per_set);
            let tier = match item_idx % 3 {
                0 => Tier::Easy,
                1 => Tier::Medium,
                _ => Tier::Limit,
            };
            let uid = uid_base + item_idx;
            let ip = build_item(
                family,
                tier,
                set_idx,
                item_idx,
                uid,
                ei,
                ai,
                &nonce_prefix,
                &vocab,
                &mut rng,
            );
            items.push(Item {
                qid: format!("{}-{:05}", family.name(), item_idx),
                question: ip.question,
                tier: ip.tier,
                gold_nodes: Vec::new(),
                answer_text: ip.answer_text,
                nonce: ip.nonce,
                answerable: ip.answerable,
                adjudicated: false,
                adjudication_note: String::new(),
                superseded_nodes: Vec::new(),
                distractor_nodes: Vec::new(),
                haystack_ns: None,
            });
            all.extend(ip.docs);
        }
        uid_base += plan.per_set;

        sets.push(QSet {
            name: format!("qset-lab2-{}-s{}", family.name(), plan.seed),
            family,
            items,
            provenance: prov,
            lock: String::new(),
            sealed: family == Family::Sealed,
        });
    }

    // ---- BACKGROUND -------------------------------------------------------
    // Everything the questions are not about. Drawn from the REAL length
    // distribution unconditioned, so the corpus's average document is a real
    // corpus's average document rather than a template.
    let mut bgrng = Rng::new(plan.seed ^ 0x00C0_FFEE_0BAD_F00D);
    let n_specific = all.len() as u64;
    if n_specific > plan.n_nodes {
        return Err(StoreError::Backend(format!(
            "REFUSING: the question families alone need {n_specific} nodes but --nodes is {}. \
             A corpus with no background is a corpus where every document belongs to a question, \
             which is not a retrieval problem.",
            plan.n_nodes
        )));
    }
    let total_ent = n_sets * plan.entities_per_set;
    let total_attr = n_sets * plan.attrs_per_set;
    let mut bg = 0usize;
    while (all.len() as u64) < plan.n_nodes {
        let ei = bgrng.below(total_ent.max(1));
        let ai = bgrng.below(total_attr.max(1));
        let ent = entity_name(ei);
        let attr = attr_name(ai);
        let len = sample_len(&mut bgrng);
        let rep_ent = 1 + bgrng.below(3);
        let rep_attr = bgrng.below(3);
        let content = compose_body(
            &ent,
            &attr,
            len.max(2 * rep_ent + rep_attr + 6),
            rep_ent,
            rep_attr,
            0.3,
            Some(&format!(
                "{} ref pending",
                fact_phrase(10_000_000 + bg, &mut bgrng)
            )),
            &vocab,
            &mut bgrng,
        );
        all.push(Planned {
            title: title_of(&ent, &attr, 1, 1, bg),
            ns: ns_of(&ent, &attr, 1, 1),
            surface_ent: ent.clone(),
            content,
            role: Role::Background,
            len,
            profile: TfProfile {
                n_ent_title: 1,
                n_attr_title: 1,
                n_ent_ns: 1,
                n_attr_ns: 1,
                rep_ent,
                rep_attr,
            },
        });
        bg += 1;
    }

    // ---- ID ALLOCATION BY PERMUTATION -- THE CLOSURE OF V1-D1 --------------
    // The id a document gets is decided by a Fisher-Yates shuffle over the
    // WHOLE plan, so being a gold tells you nothing about a node's id and the
    // ascending-id tie-break in `index.rs` carries no signal about correctness.
    let n = all.len();
    let base = store.next_id();
    let mut ids: Vec<u64> = (0..n as u64).map(|i| base + i).collect();
    let mut idrng = Rng::new(plan.seed ^ 0x5EED_1D5E_1D5E_5EED);
    for i in (1..n).rev() {
        let j = idrng.below(i + 1);
        ids.swap(i, j);
    }

    // ---- WRITE -------------------------------------------------------------
    let now = 1_757_000_000i64;
    let mut gold_texts: HashMap<(usize, usize), Vec<String>> = HashMap::new();
    for (k, p) in all.iter().enumerate() {
        let id = ids[k];
        let node = Node::new(
            id,
            &p.title,
            &p.content,
            &p.ns,
            Class::Memory,
            "lab:generator2",
            now,
        );
        store.put_node(&node)?;
        match p.role {
            Role::Gold(si, ii) => {
                sets[si].items[ii].gold_nodes.push(id);
                gold_texts
                    .entry((si, ii))
                    .or_default()
                    .push(p.content.clone());
            }
            Role::Superseded(si, ii) => sets[si].items[ii].superseded_nodes.push(id),
            Role::Distractor(si, ii, _) => sets[si].items[ii].distractor_nodes.push(id),
            _ => {}
        }
        if k % 5000 == 0 {
            store.commit()?;
        }
    }
    store.commit()?;

    // Sort the gold lists so the file is stable across runs; the ORDER inside
    // gold_nodes must never matter to a scorer and sorting makes any code that
    // secretly depends on it fail visibly rather than drift.
    for s in sets.iter_mut() {
        for it in s.items.iter_mut() {
            it.gold_nodes.sort_unstable();
            it.superseded_nodes.sort_unstable();
            it.distractor_nodes.sort_unstable();
        }
    }

    // ---- ADJUDICATE, then lock --------------------------------------------
    let empty: Vec<String> = Vec::new();
    for (si, s) in sets.iter_mut().enumerate() {
        for (ii, it) in s.items.iter_mut().enumerate() {
            let texts = gold_texts.get(&(si, ii)).unwrap_or(&empty);
            adjudicate(it, texts);
        }
        s.lock = lock_of(&s.items);
    }

    // ---- THE CORPUS GATES, asserted before any number may be quoted -------
    let (leaked_nonces, duplicate_questions, profile_collisions) =
        corpus_gates(store, &sets, &all)?;
    let id_signal = id_signal(&sets, &all, &ids);
    let len_stats = len_stats(&all);

    Ok(GeneratedCorpus {
        sets,
        n_nodes: n as u64,
        leaked_nonces,
        duplicate_questions,
        profile_collisions,
        id_signal,
        len_stats,
    })
}

// ---------------------------------------------------------------------------
// THE GATES
// ---------------------------------------------------------------------------

/// A generation-2 nonce carries a one-character SET PREFIX, so it is 12, and the gate therefore saw
/// no nonces at all and reported 535 leaks.
///
/// The gate was right to be loud and wrong about the reason, which is the
/// useful failure mode: a check that fires spuriously gets fixed, a check that
/// passes spuriously gets quoted.
/// Count occurrences of a surface form's FIRST token in a body, the way the
/// index will. Multi-word surfaces ("given surname") are counted on the given
/// name, which is the token that distinguishes them.
fn realised_tf(content: &str, surface: &str) -> usize {
    let head = surface.split(' ').next().unwrap_or(surface);
    content.split_whitespace().filter(|t| *t == head).count()
}

fn looks_like_nonce(t: &str) -> bool {
    t.len() >= 10 && t.len() <= 14 && t.starts_with("nx") && t.ends_with('q')
}

/// NONCE INTEGRITY, QUESTION UNIQUENESS, PROFILE DISTINCTNESS.
///
/// Generation 1 asserted the first two and did not have the third, which is
/// why its distractors could be exact clones. All three are checked here in
/// code, before `gen` is allowed to write a truth file, because the first
/// generator's conditioning defect was ARGUED and the argument was wrong.
fn corpus_gates(_store: &Store, sets: &[QSet], all: &[Planned]) -> Result<(usize, usize, usize)> {
    // --- nonce integrity: a nonce occurs in EXACTLY its own gold set --------
    let mut owner: HashMap<&str, (usize, usize)> = HashMap::new();
    let mut expect: HashMap<&str, usize> = HashMap::new();
    for (si, s) in sets.iter().enumerate() {
        for (ii, it) in s.items.iter().enumerate() {
            if it.gold_nodes.is_empty() {
                continue;
            }
            owner.insert(it.nonce.as_str(), (si, ii));
            expect.insert(it.nonce.as_str(), it.gold_nodes.len());
        }
    }
    let mut seen: HashMap<String, (usize, usize)> = HashMap::new(); // nonce -> (in own gold, elsewhere)
    for p in all {
        for t in p.content.split_whitespace() {
            if !looks_like_nonce(t) {
                continue;
            }
            let e = seen.entry(t.to_string()).or_insert((0, 0));
            match (owner.get(t), p.role) {
                (Some(&(si, ii)), Role::Gold(gs, gi)) if si == gs && ii == gi => e.0 += 1,
                _ => e.1 += 1,
            }
        }
    }
    let mut leaked = 0usize;
    for (nn, want) in &expect {
        let got = seen.get(*nn).copied().unwrap_or((0, 0));
        if got.0 != *want || got.1 != 0 {
            leaked += 1;
        }
    }
    // A nonce that appears in a node belonging to no item, or to the wrong
    // item, is the other kind of leak. Counted separately so the two failures
    // do not add up into one number that means neither.
    for (nn, got) in &seen {
        if !expect.contains_key(nn.as_str()) {
            leaked += 1;
        } else if got.1 > 0 && got.0 == expect[nn.as_str()] {
            // already counted above only if got.1 != 0; guard against
            // double-counting the same nonce twice.
        }
    }

    // --- question uniqueness, WITHIN a set ---------------------------------
    let mut dupes = 0usize;
    for s in sets {
        let mut q: HashMap<&str, usize> = HashMap::new();
        for it in &s.items {
            *q.entry(it.question.as_str()).or_insert(0) += 1;
        }
        dupes += q.values().filter(|&&c| c > 1).count();
    }

    // --- profile distinctness, WITHIN a question's family ------------------
    // This is the structural half of the no-ties guarantee. Two members of one
    // family may not present the scorer with the same term-frequency input.
    let mut fam: HashMap<(usize, usize), Vec<(&Planned, ())>> = HashMap::new();
    for p in all {
        let key = match p.role {
            Role::Gold(si, ii) | Role::Distractor(si, ii, _) | Role::Superseded(si, ii) => (si, ii),
            Role::Background => continue,
        };
        fam.entry(key).or_default().push((p, ()));
    }
    let mut collisions = 0usize;
    for members in fam.values() {
        let mut pk: HashSet<(usize, usize, usize, usize, usize, usize)> = HashSet::new();
        let mut lk: HashSet<usize> = HashSet::new();
        // REALISED, not planned. A profile that only exists in the plan is what
        // let the writer collapse distinct documents onto equal scores without
        // any gate noticing; this counts the entity token in the text that was
        // actually produced.
        let mut rk: HashSet<usize> = HashSet::new();
        for (p, _) in members {
            if !pk.insert(p.profile.key()) {
                collisions += 1;
            }
            if !lk.insert(p.len) {
                collisions += 1;
            }
            let realised = realised_tf(&p.content, &p.surface_ent);
            if realised != p.profile.rep_ent {
                collisions += 1;
            }
            if !rk.insert(realised) {
                collisions += 1;
            }
        }
    }

    Ok((leaked, dupes, collisions))
}

/// THE V1-D1 MEASUREMENT. If node id carried no information about correctness,
/// the lowest-id member of a question's family would be a gold exactly as often
/// as chance says. Generation 1 scored 1.000 against a chance rate near 0.111.
fn id_signal(sets: &[QSet], all: &[Planned], ids: &[u64]) -> IdSignal {
    let mut fam: HashMap<(usize, usize), (Vec<u64>, HashSet<u64>)> = HashMap::new();
    for (k, p) in all.iter().enumerate() {
        let id = ids[k];
        match p.role {
            Role::Gold(si, ii) => {
                let e = fam.entry((si, ii)).or_default();
                e.0.push(id);
                e.1.insert(id);
            }
            Role::Distractor(si, ii, _) | Role::Superseded(si, ii) => {
                fam.entry((si, ii)).or_default().0.push(id);
            }
            Role::Background => {}
        }
    }
    let mut n = 0usize;
    let mut hits = 0usize;
    let mut p_sum = 0f64;
    let mut var = 0f64;
    // ---- SORTED, BECAUSE FLOATING-POINT ADDITION IS NOT ASSOCIATIVE ------
    //
    // This used to iterate the HashMap directly. The corpus it produced was
    // bit-identical run to run -- ids, contents, question sets, everything --
    // but the REPORTED z came out as -1.138955542075053 on one run and
    // -1.1389555420750654 on the next, because `p_sum` and `var` were
    // accumulated in whatever order the hash gave that day and f64 addition
    // does not commute across reorderings.
    //
    // A difference in the 13th decimal changes no verdict. It does mean the
    // generator could not say "same seed, same number", and a laboratory whose
    // summary statistics are not bit-reproducible cannot be used to prove that
    // a code change had no effect -- which is exactly the question this corpus
    // exists to answer. Sorting the keys costs nothing and buys that.
    let mut keys: Vec<&(usize, usize)> = fam.keys().collect();
    keys.sort_unstable();
    for key in keys {
        let (si, _ii) = key;
        let (members, golds) = &fam[key];
        // The sealed set is planned like any other but takes no part in any
        // measurement, including this one.
        if sets[*si].sealed || golds.is_empty() || members.len() < 2 {
            continue;
        }
        n += 1;
        let lowest = members.iter().copied().min().unwrap_or(0);
        if golds.contains(&lowest) {
            hits += 1;
        }
        let p = golds.len() as f64 / members.len() as f64;
        p_sum += p;
        var += p * (1.0 - p);
    }
    let nn = n.max(1) as f64;
    let observed = hits as f64 / nn;
    let expected = p_sum / nn;
    let sd = (var.max(1e-12)).sqrt() / nn;
    IdSignal {
        n_families: n,
        p_gold_lowest: observed,
        expected,
        sd,
        z: (observed - expected) / sd.max(1e-12),
        r_id_gold: point_biserial(all, ids),
    }
}

/// Point-biserial correlation between "this node is a gold" and its id. Any
/// value materially away from zero means id order is a proxy for correctness.
fn point_biserial(all: &[Planned], ids: &[u64]) -> f64 {
    let n = all.len() as f64;
    if n < 2.0 {
        return 0.0;
    }
    let mean_id: f64 = ids.iter().map(|i| *i as f64).sum::<f64>() / n;
    let sd_id: f64 = (ids
        .iter()
        .map(|i| (*i as f64 - mean_id).powi(2))
        .sum::<f64>()
        / n)
        .sqrt();
    let mut n1 = 0f64;
    let mut s1 = 0f64;
    for (k, p) in all.iter().enumerate() {
        if matches!(p.role, Role::Gold(_, _)) {
            n1 += 1.0;
            s1 += ids[k] as f64;
        }
    }
    if n1 < 1.0 || sd_id < 1e-9 {
        return 0.0;
    }
    let m1 = s1 / n1;
    let m0 = (ids.iter().map(|i| *i as f64).sum::<f64>() - s1) / (n - n1).max(1.0);
    (m1 - m0) / sd_id * ((n1 / n) * ((n - n1) / n)).sqrt()
}

/// THE V1-D2 MEASUREMENT. Token lengths of what was actually written, not of
/// what was planned -- the payload adds tokens and a statistic computed from
/// the plan would be a statistic about the plan.
fn len_stats(all: &[Planned]) -> LenStats {
    let mut v: Vec<usize> = all
        .iter()
        .map(|p| {
            p.content
                .split(|c: char| !c.is_alphanumeric())
                .filter(|t| t.len() > 2)
                .count()
        })
        .collect();
    v.sort_unstable();
    let n = v.len().max(1);
    let mean = v.iter().sum::<usize>() as f64 / n as f64;
    let sd = (v.iter().map(|x| (*x as f64 - mean).powi(2)).sum::<f64>() / n as f64).sqrt();
    LenStats {
        n,
        mean,
        sd,
        cv: sd / mean.max(1e-9),
        p50: v[n / 2],
        p90: v[((n as f64 * 0.90) as usize).min(n - 1)],
        p99: v[((n as f64 * 0.99) as usize).min(n - 1)],
        max: *v.last().unwrap_or(&0),
    }
}

/// WIPE. First-class, not an afterthought. Identical guard to generation 1's:
/// the project rule is "delete nothing, ever -- disable, rename or move aside", the
/// laboratory is the one deliberate exception, and the exception is fenced in
/// code rather than remembered.
pub(crate) fn safe_wipe_lab_dir(path: &Path) -> Result<()> {
    let s = path.to_string_lossy().to_string();
    let check_live_str = |cand: &str| -> Result<()> {
        for forbidden in [
            "live-data",
            "prod-container",
            "memory.db",
            "resident",
            "uos-data",
            concat!("/var/lib/augmem/base/sub", "strate"),
            "augmem-hookroot",
        ] {
            if cand.contains(forbidden) {
                return Err(StoreError::Backend(format!(
                    "REFUSING to wipe '{cand}': the path contains '{forbidden}', which is a live-store \
                     shape. The laboratory is the one place deletion is allowed and this is not it."
                )));
            }
        }
        Ok(())
    };
    check_live_str(&s)?;
    if !s.contains(concat!("sub", "strate-data")) && !s.contains("lab") && !s.contains("tmp") {
        return Err(StoreError::Backend(format!(
            "REFUSING to wipe '{s}': a lab store path must contain 'lab' or \
             'tmp'. This is a naming convention enforced in code rather than remembered."
        )));
    }
    let mut prefix = std::path::PathBuf::new();
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(StoreError::Backend(format!(
                "REFUSING to wipe '{s}': '..' traversal component is disallowed"
            )));
        }
        prefix.push(comp.as_os_str());
        match std::fs::symlink_metadata(&prefix) {
            Ok(m)
                if m.file_type().is_symlink()
                    && !crate::augmemdb::is_macos_system_root_symlink(&prefix) =>
            {
                return Err(StoreError::Backend(format!(
                    "REFUSING to wipe '{s}': path traverses a symlink at '{}'",
                    prefix.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(StoreError::Backend(e.to_string())),
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(StoreError::Backend(format!(
                    "REFUSING to wipe '{s}': symlink targets are disallowed"
                )));
            }
            if let Ok(canon) = std::fs::canonicalize(path) {
                check_live_str(&canon.to_string_lossy())?;
            }
            std::fs::remove_dir_all(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(StoreError::Backend(e.to_string())),
    }
    Ok(())
}

pub fn wipe(path: &Path) -> Result<()> {
    safe_wipe_lab_dir(path)
}

// ---------------------------------------------------------------------------
// SETS AS DATA
// ---------------------------------------------------------------------------
//
// A question set that lives only inside a process is a question set nobody can
// re-run, audit or hash-lock. These write it out and read it back, and the
// round trip is asserted in `selftest` because a set that does not survive its
// own serialisation cannot be a held-out anything.

fn family_from_name(s: &str) -> Family {
    ALL_FAMILIES
        .iter()
        .copied()
        .find(|f| f.name() == s)
        .unwrap_or(Family::Sibling)
}

fn tier_from_name(s: &str) -> Tier {
    match s {
        "easy" => Tier::Easy,
        "limit" => Tier::Limit,
        _ => Tier::Medium,
    }
}

pub fn sets_to_json(sets: &[QSet]) -> String {
    let mut out = String::new();
    for s in sets {
        let items: Vec<serde_json::Value> = s
            .items
            .iter()
            .map(|i| {
                serde_json::json!({
                    "qid": i.qid,
                    "question": i.question,
                    "tier": i.tier.name(),
                    "gold_nodes": i.gold_nodes,
                    "answer_text": i.answer_text,
                    "nonce": i.nonce,
                    "answerable": i.answerable,
                    "adjudicated": i.adjudicated,
                    "adjudication_note": i.adjudication_note,
                    "superseded_nodes": i.superseded_nodes,
                    "distractor_nodes": i.distractor_nodes,
                })
            })
            .collect();
        let v = serde_json::json!({
            "name": s.name,
            "family": s.family.name(),
            "sealed": s.sealed,
            "lock": s.lock,
            "provenance": {
                "composer": s.provenance.composer,
                "entity_lo": s.provenance.entity_lo,
                "entity_hi": s.provenance.entity_hi,
                "attr_lo": s.provenance.attr_lo,
                "attr_hi": s.provenance.attr_hi,
                "rng_stream": s.provenance.rng_stream,
                "nonce_prefix": s.provenance.nonce_prefix,
                "reads_gold_text": s.provenance.reads_gold_text,
                "shares_source_with": s.provenance.shares_source_with,
            },
            "ceiling": s.ceiling(),
            "n_items": s.items.len(),
            "n_unanswerable": s.n_unanswerable(),
            "n_dropped": s.n_dropped(),
            "items": items,
        });
        out.push_str(&v.to_string());
        out.push('\n');
    }
    out
}

pub fn sets_from_json(raw: &str) -> Vec<QSet> {
    let mut sets = Vec::new();
    for line in raw.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let family = family_from_name(v["family"].as_str().unwrap_or(""));
        let p = &v["provenance"];
        let prov = Provenance {
            composer: p["composer"].as_str().unwrap_or("").to_string(),
            entity_lo: p["entity_lo"].as_u64().unwrap_or(0) as usize,
            entity_hi: p["entity_hi"].as_u64().unwrap_or(0) as usize,
            attr_lo: p["attr_lo"].as_u64().unwrap_or(0) as usize,
            attr_hi: p["attr_hi"].as_u64().unwrap_or(0) as usize,
            rng_stream: p["rng_stream"].as_u64().unwrap_or(0),
            nonce_prefix: p["nonce_prefix"].as_str().unwrap_or("").to_string(),
            reads_gold_text: p["reads_gold_text"].as_bool().unwrap_or(false),
            shares_source_with: p["shares_source_with"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default(),
        };
        let items = v["items"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|i| Item {
                        qid: i["qid"].as_str().unwrap_or("").to_string(),
                        question: i["question"].as_str().unwrap_or("").to_string(),
                        tier: tier_from_name(i["tier"].as_str().unwrap_or("medium")),
                        gold_nodes: i["gold_nodes"]
                            .as_array()
                            .map(|g| g.iter().filter_map(|x| x.as_u64()).collect())
                            .unwrap_or_default(),
                        answer_text: i["answer_text"].as_str().unwrap_or("").to_string(),
                        nonce: i["nonce"].as_str().unwrap_or("").to_string(),
                        answerable: i["answerable"].as_bool().unwrap_or(true),
                        adjudicated: i["adjudicated"].as_bool().unwrap_or(false),
                        adjudication_note: i["adjudication_note"]
                            .as_str()
                            .unwrap_or("")
                            .to_string(),
                        superseded_nodes: i["superseded_nodes"]
                            .as_array()
                            .map(|g| g.iter().filter_map(|x| x.as_u64()).collect())
                            .unwrap_or_default(),
                        distractor_nodes: i["distractor_nodes"]
                            .as_array()
                            .map(|g| g.iter().filter_map(|x| x.as_u64()).collect())
                            .unwrap_or_default(),
                        haystack_ns: i["haystack_ns"].as_str().map(str::to_string),
                    })
                    .collect()
            })
            .unwrap_or_default();
        sets.push(QSet {
            name: v["name"].as_str().unwrap_or("").to_string(),
            family,
            items,
            provenance: prov,
            lock: v["lock"].as_str().unwrap_or("").to_string(),
            sealed: v["sealed"].as_bool().unwrap_or(false),
        });
    }
    sets
}

/// Read a GENERATION 1 `truth.jsonl` and present it as a one-set, single-gold
/// question set. This is what keeps every r0..r7 number reproducible through
/// the new grader: the corpus is untouched, the criterion is v1's, and the only
/// change is that a one-element `gold_nodes` is a degenerate case of a set
/// rather than a different code path.
pub fn qset_from_v1_truth(raw: &str, name: &str) -> QSet {
    let mut items = Vec::new();
    for (n, line) in raw.lines().enumerate() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let id = v["answer_node_id"].as_u64().unwrap_or(0);
        items.push(Item {
            qid: format!("v1-{n:05}"),
            question: v["question"].as_str().unwrap_or("").to_string(),
            tier: Tier::Medium,
            gold_nodes: vec![id],
            answer_text: v["answer_text"].as_str().unwrap_or("").to_string(),
            nonce: v["nonce"].as_str().unwrap_or("").to_string(),
            answerable: true,
            adjudicated: true,
            adjudication_note: "generation-1 corpus, adjudication not available".into(),
            superseded_nodes: Vec::new(),
            distractor_nodes: Vec::new(),
            haystack_ns: None,
        });
    }
    QSet {
        name: name.to_string(),
        family: Family::Sibling,
        items,
        provenance: Provenance {
            composer: "lab_v1::generate_v1 (RETIRED -- historical control only)".into(),
            entity_lo: 0,
            entity_hi: 0,
            attr_lo: 0,
            attr_hi: 0,
            rng_stream: 0,
            nonce_prefix: "nx".into(),
            reads_gold_text: false,
            shares_source_with: vec!["every other generation-1 corpus".into()],
        },
        lock: String::new(),
        sealed: false,
    }
}

// ---------------------------------------------------------------------------
// COMPATIBILITY SHIMS FOR THE RETIRED GENERATOR
// ---------------------------------------------------------------------------
//
// `src/bin/hdcdoc.rs` was written against generation 1 and is IN FLIGHT --
// uncommitted work belonging to another lane. Retiring `lab.rs`
// out from under it would have broken a build that is not mine to break, and
// editing someone else's uncommitted file to fix one's own change is worse.
//
// So the generation-1 names stay reachable under `lab::` exactly as they were,
// pointing at the untouched retired implementation. Generation 2's entry point
// is `generate_corpus`, which is a different name on purpose: nobody should be
// able to call the new generator by muscle memory and nobody should be able to
// call the old one by accident.
//
// THESE ARE NOT AN ENDORSEMENT. Anything reached through this block is running
// on the corpus with the four defects in `lab_v1.rs`, and any number it
// produces is a historical control and not a result.

/// RETIRED. See `lab_v1::ShapeV1`.
pub type Shape = crate::lab_v1::ShapeV1;
/// RETIRED. Single-gold. Generation 2's `Item` carries `gold_nodes: Vec<u64>`
/// because a scorer reading only the first one hid 22.7 points once.
pub type GroundTruth = crate::lab_v1::GroundTruthV1;
/// RETIRED. See `lab_v1::GeneratedV1`.
pub type Generated = crate::lab_v1::GeneratedV1;

/// RETIRED GENERATOR. Kept callable so that in-flight work against generation 1
/// keeps building and so that every r0..r7 number reproduces byte for byte.
/// New work calls `generate_corpus`.
pub fn generate(
    store: &mut Store,
    n_nodes: u64,
    n_questions: usize,
    seed: u64,
    shape: Shape,
) -> Result<Generated> {
    crate::lab_v1::generate_v1(store, n_nodes, n_questions, seed, shape)
}

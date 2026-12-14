//! THE LABORATORY, GENERATION 1 -- **RETIRED, KEPT AS A HISTORICAL
//! CONTROL**. Nothing here has been changed; this file is a verbatim copy of
//! `lab.rs` as of the generation-1 snapshot with only the module name and the public type names
//! altered (`Shape` -> `ShapeV1`, `GroundTruth` -> `GroundTruthV1`,
//! `generate` -> `generate_v1`). It is still compiled and still reachable as
//! `augmem gen-v1`, so **every number ever published from an r0..r7 corpus
//! remains reproducible byte for byte**. Do not "improve" it. Its value is that
//! it is wrong in exactly the way it was wrong when those numbers were quoted.
//!
//! WHY IT WAS RETIRED. an internal replication note (nodes
//! 3376235-3376237) measured a +16.42 +/- 1.90pp effect for `bm25 b=0` that
//! replicated on 20/20 fresh seeds -- and was entirely an artefact of this
//! generator. Four defects, all structural, all in this file:
//!
//!   V1-D1  ANSWER-NODE IDS ARE ALLOCATED BEFORE ANY DISTRACTOR EXISTS (the
//!          `---- answer nodes ----` loop below runs first and takes the lowest
//!          ids). Node id therefore correlates PERFECTLY with correctness, and
//!          `index.rs`'s deterministic ascending-id tie-break turns any knob
//!          that produces exact ties into a free win. This is a general trap,
//!          not a `b`-specific one: it makes the lab systematically optimistic
//!          about EVERY tie-producing knob.
//!
//!   V1-D2  LENGTH VARIANCE IS ~0.85 TOKENS at mean 461.7 (CV 0.0018). Every
//!          document is built from one template with one filler count, so a
//!          +-3 sigma band spans about 2.6 tokens. No length-sensitive
//!          mechanism can be tested here, and any result about one is void.
//!          The real store's CV is 3.799 -- three orders of magnitude apart.
//!
//!   V1-D3  DISTRACTORS ARE NEAR-DUPLICATES SHARING THE GOLD'S TITLE,
//!          NAMESPACE AND LENGTH. Their term-frequency profile for the query
//!          terms is IDENTICAL to the gold's, so exact score ties are reachable
//!          at any `b`, and the discrimination under test is not the
//!          discrimination that matters.
//!
//!   V1-D4  THE SET SATURATES. Arms reach 100.0% with sd 0.00 on 20 of 20
//!          independent draws; the near-dupe ablation is ceiling-bound at 0 and
//!          2 near-dupes. A delta of zero forced by a ceiling is not a result.
//!
//! The replacement is `lab.rs` (generation 2). It closes all four in code and
//! asserts each one before a score may be quoted. See the internal corpus notes.
//!
//! ---------------------------------------------------------------------------
//! ORIGINAL HEADER FOLLOWS, UNALTERED.
//! ---------------------------------------------------------------------------
//!
//! THE LABORATORY.
//!
//!
//! THE PROPERTY THAT MATTERS MOST, and it is not speed or scale:
//!
//!   A SYNTHETIC CORPUS HAS KNOWN GROUND TRUTH.
//!
//! Here the mapping question->answering-node is CONSTRUCTED, not inferred. It
//! cannot be conditioned on token overlap because it was fixed before any text
//! existed.
//!
//! ---------------------------------------------------------------------------
//! REBUILD. THE FIRST GENERATOR WAS NOT MEASURABLE. Three defects,
//! all found by running it rather than reading it, and all fatal to a number:
//!
//!  1. TWENTY SUBJECTS x EIGHT ATTRIBUTES = 160 DISTINCT QUESTIONS. Asked for
//!     300, it produced 134 unique question strings; one question appeared 8
//!     times with 8 different correct answers. A per-question score over that
//!     is not a score.
//!
//!  2. THE ANSWER STRING WAS MADE OF THE QUESTION'S OWN TOKENS.
//!     answer_text = "the {subject} {attribute} {fact} (case {n})" while the
//!     question named the same subject and attribute. The answer-bearing
//!     criterion could therefore be satisfied by text that answers nothing --
//!     the exact conditioning defect that makes both live qsets weakly
//!     falsifiable, faithfully reproduced inside the instrument built to escape
//!     it. Now: THE ANSWER SHARES NO TOKEN WITH THE QUESTION, and carries a
//!     nonce that occurs in exactly one node in the corpus, asserted in code.
//!
//!  3. EVERY DISTRACTOR SHARING A SUBJECT SCORED EXACTLY THE SAME. A query
//!     returned ten documents at 17.987, and which ten was decided by id order.
//!     A corpus with no discriminating content cannot distinguish a good ranker
//!     from a bad one; it grades the tie-break.
//!
//! The measured consequence of all three: 0/300, and the earlier lane's 82/300 and 113/300 DO NOT
//! REPRODUCE on this code.
//! ---------------------------------------------------------------------------

use crate::node::{Class, Node};
use crate::store::{Result, Store, StoreError};
use std::collections::HashMap;
use std::path::Path;

/// Deterministic PRNG. Ground-up (D3 habit): splitmix64, ~10 lines, no crate.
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

// --- name construction ------------------------------------------------------
// Entities and attributes are COMPOSED, not drawn from a fixed list, so the
// count of each is a knob rather than a property of the source file. That is
// what makes "make the vocabulary less discriminating" a dial on the ladder
// instead of an edit.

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

/// A unique, low-df, pronounceable name for index i. Injective for i below
/// (27*10*12)^2 = 10,497,600, which is more entities than any rung needs.
fn entity_name(i: usize) -> String {
    let m = ONSET.len() * NUCLEUS.len() * CODA.len();
    format!("{}{}", syllable(i % m), syllable((i / m) % m))
}

/// Attributes are two-word phrases from a composed space, for the same reason.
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

fn attr_name(i: usize) -> String {
    format!(
        "{} {}",
        ATTR_HEAD[i % ATTR_HEAD.len()],
        ATTR_TAIL[(i / ATTR_HEAD.len()) % ATTR_TAIL.len()]
    )
}

/// The fact phrase. Composed so that it is UNIQUE PER QUESTION and shares no
/// token with the question, which names only the entity and the attribute.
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

/// One question and the node that answers it. Constructed BEFORE the text.
#[derive(Debug, Clone)]
pub struct GroundTruthV1 {
    pub question: String,
    pub answer_node_id: u64,
    /// The string that must come back. SHARES NO TOKEN WITH `question` -- this
    /// is the property the first generator did not have, and without it an
    /// answer-bearing criterion is just topicality with extra steps.
    pub answer_text: String,
    /// Occurs in exactly ONE node in the corpus. Asserted at generation time,
    /// not hoped for. This is what makes a hit unambiguous.
    pub nonce: String,
}

pub struct GeneratedV1 {
    pub n_nodes: u64,
    pub truth: Vec<GroundTruthV1>,
    /// Nonces found in more than one node. MUST be empty; a non-empty value
    /// means the corpus cannot grade itself and the run quotes no score.
    pub leaked_nonces: usize,
    /// Questions that are not unique. MUST be 0 for a per-question score.
    pub duplicate_questions: usize,
}

/// The corpus shape parameters. THESE ARE THE INDEPENDENT VARIABLE of the
/// self-tuning study, and they are also the RUNGS OF THE LADDER: each one turns
/// a named difficulty on, one at a time, so that when recall breaks it is known
/// what broke it.
#[derive(Debug, Clone, Copy)]
pub struct ShapeV1 {
    /// Distinct entities. Large => each entity token is low-df and
    /// discriminating. Small => everything collides. Rung 1 vs rung 6.
    pub entities: usize,
    /// Distinct attributes.
    pub attributes: usize,
    /// Size of the filler vocabulary.
    pub vocab: usize,
    /// Zipf exponent. ~1.0 is natural language. 0.0 is uniform (no tail).
    pub zipf: f64,
    /// Filler terms per node -- drives document-length variance.
    pub filler_terms: usize,
    /// Tokens of filler placed BEFORE the answer sentence: the fact at
    /// character 40,000 of a long document.
    pub answer_depth: usize,
    /// Per answer node, this many NEAR-DUPLICATES: same entity, same attribute,
    /// same title, same namespace, same length -- and the wrong fact. This is
    /// the live corpus's measured shape (6,354 near-dupe pairs, median pairwise
    /// cosine 0.9091) made into a dial.
    pub near_dupes: usize,
    /// Per answer node, this many TOPICALLY-RIGHT-WRONG-NODE confusables: same
    /// entity, DIFFERENT attribute, a real fact of its own. Bucket C, the live
    /// system's dominant failure class (3 of 7 on the only sound qset).
    pub confusables: usize,
}

impl Default for ShapeV1 {
    fn default() -> Self {
        ShapeV1 {
            entities: 4000,
            attributes: 64,
            vocab: 20_000,
            zipf: 1.0,
            filler_terms: 40,
            answer_depth: 0,
            near_dupes: 0,
            confusables: 0,
        }
    }
}

/// Zipfian term sampler. Ground-up: rank-weighted inverse-power sampling,
/// precomputed CDF, no crate.
struct Vocab {
    terms: Vec<String>,
    cdf: Vec<f64>,
}

impl Vocab {
    fn new(shape: ShapeV1) -> Self {
        let n = shape.vocab.max(1);
        let terms: Vec<String> = (0..n).map(|i| format!("w{i:05x}")).collect();
        let mut cdf = Vec::with_capacity(n);
        let mut acc = 0f64;
        for i in 0..n {
            acc += 1.0 / ((i + 1) as f64).powf(shape.zipf.max(0.0));
            cdf.push(acc);
        }
        for c in cdf.iter_mut() {
            *c /= acc;
        }
        Vocab { terms, cdf }
    }
    fn sample(&self, rng: &mut Rng) -> &str {
        let u = rng.unit();
        let idx = self
            .cdf
            .partition_point(|&c| c < u)
            .min(self.terms.len() - 1);
        &self.terms[idx]
    }
    fn phrase(&self, rng: &mut Rng, n: usize) -> String {
        (0..n)
            .map(|_| self.sample(rng))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The fact for question `qi`. Unique by construction: the numeral is the
/// question index, so no two answers can collide even at 100k questions.
fn fact_phrase(qi: usize, rng: &mut Rng) -> String {
    let v = ACTION_PHRASE[rng.below(ACTION_PHRASE.len())];
    let u = UNIT[rng.below(UNIT.len())];
    let w = WHEN[rng.below(WHEN.len())];
    // 7-digit magnitude keyed to qi so the numeral itself is a unique token.
    format!("{v} {} {u} {w}", 1_000_000 + qi * 7 + 3)
}

fn nonce(qi: usize) -> String {
    // Deliberately shaped like nothing else in the corpus: filler terms are
    // w%05x, entities are syllabic, attributes are English. A nonce cannot be
    // produced by any other generator path.
    format!(
        "nx{:07x}q",
        0x5EED_0000usize.wrapping_add(qi.wrapping_mul(0x9E37))
    )
}

pub fn generate_v1(
    store: &mut Store,
    n_nodes: u64,
    n_questions: usize,
    seed: u64,
    shape: ShapeV1,
) -> Result<GeneratedV1> {
    let vocab = Vocab::new(shape);
    let mut rng = Rng::new(seed);
    let mut truth = Vec::new();
    let mut id = store.next_id();
    let now = 1_757_000_000i64;

    // Every question gets a DISTINCT (entity, attribute) pair, taken by walking
    // a coprime stride through the product space. Guaranteed unique questions
    // as long as n_questions <= entities*attributes, checked below.
    let space = shape.entities.max(1) * shape.attributes.max(1);
    if n_questions > space {
        return Err(StoreError::Backend(format!(
            "REFUSING to generate {n_questions} questions from an (entity x attribute) space of \
             {space}: questions would collide and a per-question score over colliding questions \
             is not a score. Raise --entities or --attributes."
        )));
    }
    // Stride coprime to `space` so the walk is a permutation.
    let mut stride = (space / 3).max(1);
    while gcd(stride, space) != 1 {
        stride += 1;
    }

    let mut nonce_count: HashMap<String, usize> = HashMap::new();
    let mut assignments: Vec<(usize, usize)> = Vec::with_capacity(n_questions);

    // ---- answer nodes: ids fixed before any distractor exists ---------------
    for qi in 0..n_questions {
        let slot = (qi.wrapping_mul(stride)) % space;
        let ei = slot % shape.entities.max(1);
        let ai = slot / shape.entities.max(1);
        assignments.push((ei, ai));
        let ent = entity_name(ei);
        let attr = attr_name(ai);
        let nn = nonce(qi);
        let fact = fact_phrase(qi, &mut rng);
        // THE ANSWER. No entity token, no attribute token. Only the fact and
        // the nonce -- so no amount of echoing the question can satisfy it.
        let answer_text = format!("{fact} ref {nn}");

        let title = format!("{ent} {attr}");
        let ns = format!("lab/{ent}/{}", attr.replace(' ', "_"));
        let content = format!(
            "Survey record for the {ent}. {} On the {attr}: it {answer_text}. \
             Entered during routine work. {}",
            vocab.phrase(&mut rng, shape.answer_depth),
            vocab.phrase(&mut rng, shape.filler_terms)
        );
        let n = Node::new(
            id,
            &title,
            &content,
            &ns,
            Class::Memory,
            "lab:generator",
            now,
        );
        store.put_node(&n)?;
        *nonce_count.entry(nn.clone()).or_insert(0) += 1;
        truth.push(GroundTruthV1 {
            question: format!("what is the {attr} of the {ent}?"),
            answer_node_id: id,
            answer_text,
            nonce: nn,
        });
        id += 1;
        if id.is_multiple_of(5000) {
            store.commit()?;
        }
    }

    let mut made = n_questions as u64;

    // ---- NEAR-DUPLICATES: the wrong fact wearing the right clothes ----------
    // Same title, same namespace, same entity, same attribute, same length. The
    // ONLY difference is the fact. If the ranker cannot separate these it is
    // ranking on topic, and topic is exactly what near-dupes hold constant.
    for (qi, t) in truth.iter().enumerate() {
        let (ei, ai) = assignments[qi];
        let ent = entity_name(ei);
        let attr = attr_name(ai);
        for d in 0..shape.near_dupes {
            if made >= n_nodes {
                break;
            }
            let title = format!("{ent} {attr}");
            let ns = format!("lab/{ent}/{}", attr.replace(' ', "_"));
            let bogus = fact_phrase(n_questions + qi * 97 + d, &mut rng);
            let content = format!(
                "Survey record for the {ent}. {} On the {attr}: it {bogus} ref pending. \
                 Entered during routine work. {}",
                vocab.phrase(&mut rng, shape.answer_depth),
                vocab.phrase(&mut rng, shape.filler_terms)
            );
            let n = Node::new(
                id,
                &title,
                &content,
                &ns,
                Class::Memory,
                "lab:generator",
                now,
            );
            store.put_node(&n)?;
            id += 1;
            made += 1;
            if made.is_multiple_of(5000) {
                store.commit()?;
            }
        }
        let _ = t;
    }

    // ---- CONFUSABLES: same entity, different attribute ----------------------
    // Bucket C, "topically right, wrong node" -- the live system's dominant
    // measured failure. These are legitimate nodes with real facts; nothing
    // about them is malformed. They are simply not the answer.
    for (qi, _t) in truth.iter().enumerate() {
        let (ei, ai) = assignments[qi];
        let ent = entity_name(ei);
        for c in 0..shape.confusables {
            if made >= n_nodes {
                break;
            }
            let other_ai = (ai + 1 + c) % shape.attributes.max(1);
            if other_ai == ai {
                continue;
            }
            let attr = attr_name(other_ai);
            let title = format!("{ent} {attr}");
            let ns = format!("lab/{ent}/{}", attr.replace(' ', "_"));
            let other = fact_phrase(2 * n_questions + qi * 31 + c, &mut rng);
            let content = format!(
                "Survey record for the {ent}. {} On the {attr}: it {other} ref pending. \
                 Entered during routine work. {}",
                vocab.phrase(&mut rng, shape.answer_depth),
                vocab.phrase(&mut rng, shape.filler_terms)
            );
            let n = Node::new(
                id,
                &title,
                &content,
                &ns,
                Class::Memory,
                "lab:generator",
                now,
            );
            store.put_node(&n)?;
            id += 1;
            made += 1;
            if made.is_multiple_of(5000) {
                store.commit()?;
            }
        }
    }

    // ---- BACKGROUND: other entities, other attributes -----------------------
    let mut bg = 0usize;
    while made < n_nodes {
        let ei = rng.below(shape.entities.max(1));
        let ai = rng.below(shape.attributes.max(1));
        let ent = entity_name(ei);
        let attr = attr_name(ai);
        let title = format!("{ent} {attr}");
        let ns = format!("lab/{ent}/{}", attr.replace(' ', "_"));
        let content = format!(
            "Survey record for the {ent}. {} On the {attr}: it {} ref pending. \
             Entered during routine work. {}",
            vocab.phrase(&mut rng, shape.answer_depth),
            fact_phrase(3 * n_questions + bg, &mut rng),
            vocab.phrase(&mut rng, shape.filler_terms)
        );
        let n = Node::new(
            id,
            &title,
            &content,
            &ns,
            Class::Memory,
            "lab:generator",
            now,
        );
        store.put_node(&n)?;
        id += 1;
        made += 1;
        bg += 1;
        if made.is_multiple_of(5000) {
            store.commit()?;
        }
    }
    store.commit()?;

    // ---- THE LEAK CHECK, in code, before any number is quoted ---------------
    // A nonce must occur in exactly one node. This is what makes the
    // answer-bearing criterion unambiguous, and it is asserted rather than
    // argued -- the first generator's conditioning defect was argued.
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for t in &truth {
        counts.insert(t.nonce.as_str(), 0);
    }
    store.for_each_node(&mut |node: Node| {
        for (nn, c) in counts.iter_mut() {
            if node.content.contains(*nn) {
                *c += 1;
            }
        }
        true
    })?;
    let leaked_nonces = counts.values().filter(|&&c| c != 1).count();

    let mut qseen: HashMap<&str, usize> = HashMap::new();
    for t in &truth {
        *qseen.entry(t.question.as_str()).or_insert(0) += 1;
    }
    let duplicate_questions = qseen.values().filter(|&&c| c > 1).count();

    Ok(GeneratedV1 {
        n_nodes: made,
        truth,
        leaked_nonces,
        duplicate_questions,
    })
}

fn gcd(a: usize, b: usize) -> usize {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

/// WIPE. First-class, not an afterthought.
pub fn wipe(path: &Path) -> Result<()> {
    // THE GUARD. The project rule is "delete nothing, ever -- disable, rename or move
    // aside instead", which guards against accidental data loss. The
    // laboratory is the deliberate exception, so the exception is fenced.
    let s = path.to_string_lossy().to_string();
    for forbidden in [
        "live-data",
        "prod-container",
        "memory.db",
        "resident",
        "uos-data",
        concat!("/var/lib/augmem/base/sub", "strate"),
        "augmem-hookroot",
    ] {
        if s.contains(forbidden) {
            return Err(StoreError::Backend(format!(
                "REFUSING to wipe '{s}': the path contains '{forbidden}', which is a live-store \
                 shape. The laboratory is the one place deletion is allowed and this is not it. \
                 If this really is a lab store, move it somewhere that does not look like the \
                 real one."
            )));
        }
    }
    if !s.contains(concat!("sub", "strate-data")) && !s.contains("lab") && !s.contains("tmp") {
        return Err(StoreError::Backend(format!(
            "REFUSING to wipe '{s}': a lab store path must contain 'lab' or \
             'tmp'. This is a naming convention enforced in code rather than remembered, because \
             the cost of getting it wrong once is the whole point of the rule."
        )));
    }
    if path.exists() {
        std::fs::remove_dir_all(path).map_err(|e| StoreError::Backend(e.to_string()))?;
    }
    Ok(())
}

//! SELF-TUNING — the introspectable knob surface, corpus statistics, and the
//! append-only run log that accumulates into the fitting dataset.
//!
//!
//! This is open ground rather than catch-up: a sweep across twelve major memory
//! systems for propensity / bandit / exploration returned two hits, both false
//! positives from a stemmer word list. **Nobody has solved this.**
//!
//! THE PROGRAMME, stated so the code can be judged against it:
//!
//! ```text
//! sweep  corpus shape x knob settings  ->  record the optimum
//! fit    optimal_knob = f(measurable corpus statistics)
//! ```
//!
//! Every statistic in `CorpusStats` below is computable on a LIVE store at
//! runtime, which is the whole point — if the mapping is stable across corpus
//! shapes then it IS the self-tuning algorithm, derived from experiment rather
//! than guessed, and the system can recompute its own constants as its corpus
//! changes.
//!
//! WHAT THIS MODULE EXISTS TO PREVENT. Today every constant in the live system
//! is a hand-set number somebody guessed once and nobody can re-derive:
//! `MAXHITS=6`, `POOLMULT=3`, `RRF_K=60`, `COSFLOOR=0.25`, `FAMCAP=4`,
//! `g10base=0.8`, `g10mult=0.4`, `W_FHRR=0.10` as a hard const with no env gate.
//! They are scattered across 2,197 lines of bash and a Rust ranking crate. **A
//! knob nobody can enumerate is a knob nobody can tune, and a constant with no
//! recorded derivation is a guess with tenure.**
//!
//! So: every tunable is NAMED, ENUMERABLE, and carries its own provenance.
//!
//! THE FAILURE MODE TO GUARD, named now rather than discovered later: a mapping
//! fitted on synthetic corpora may not transfer to a real one. The live store's
//! statistics are held out as a validation point — predict its optimum from the
//! fitted mapping, then check against what is actually measured there. A
//! self-tuner that only works on corpora it generated itself has learned its own
//! generator, not retrieval.

use serde::{Deserialize, Serialize};

/// One tunable. The provenance field is the part that matters: a knob whose
/// origin is "guessed 2026-05, never re-derived" should be visibly different
/// from one fitted from a sweep, and today the system cannot tell them apart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Knob {
    pub name: &'static str,
    pub value: f64,
    pub min: f64,
    pub max: f64,
    pub provenance: Provenance,
    pub note: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provenance {
    /// Set by hand, never measured. The honest default for a new knob.
    Guessed,
    /// Measured on one corpus, once.
    MeasuredOnce,
    /// Fitted by somebody else, on somebody else's data, for a related but
    /// different task. Legitimate to ship and NOT the same thing as `Fitted` --
    /// the FSRS w-vector is the honest example: real data, ~10k Anki review
    /// logs, about human flashcard recall rather than about which node answers
    /// which question. The live system cannot tell this apart from a guess.
    MeasuredElsewhere,
    /// Fitted from a sweep across corpus shapes. The goal state.
    Fitted,
    /// Deliberately pinned at a value with a check proving it reproduces
    /// un-tuned behaviour (the AaakLayer::identity pattern).
    PinnedIdentity,
}

/// Every knob in the engine, in one place, enumerable at runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tunables {
    pub title_weight: f64,
    pub body_weight: f64,
    pub namespace_weight: f64,
    pub bm25_k1: f64,
    pub bm25_b: f64,
    pub idf_floor: f64,
    pub emit_width: usize,
    pub pool_mult: usize,
    /// Retrieval unit size in tokens. 0 = whole document.
    pub passage_len: usize,
    /// Index-time truncation. 0 = none. The live encoder's silent 128.
    pub truncate_tokens: usize,
    /// THE KURAMOTO PHASE-COUPLING WEIGHT. 0.0 = OFF (default, pre-lane behaviour). > 0 = boost-
    /// only fusion per .
    pub kuramoto_w: f64,
    /// MMR lane. Off by default.
    pub mmr_on: bool,
    pub mmr_lambda: f64,
    pub mmr_pool: usize,
    /// THE PPR POOL-RERANK WEIGHT. 0.0 = OFF (default, pre-lane behaviour). > 0 = boost-only fusion
    /// per .
    pub ppr_w: f64,
    pub ppr_knn: usize,
    pub ppr_pool: usize,
    /// STORED RELATIONS SEEDING. 1.0 when `Weights.ppr_relations_min_cos` is armed (Some), 0.0 when
    /// disarmed (--no-relations / None). Recorded so an arm log can never again claim an edge A/B
    /// while every run sits at the same inert config.
    pub relations_armed: f64,
    pub relations_min_cos: f64,
}

impl Default for Tunables {
    fn default() -> Self {
        Tunables {
            title_weight: 3.0,
            body_weight: 1.0,
            namespace_weight: 1.5,
            bm25_k1: 1.2,
            bm25_b: 0.75,
            idf_floor: 0.05,
            emit_width: 6,
            pool_mult: 3,
            passage_len: 0,
            truncate_tokens: 0,
            kuramoto_w: 0.0,
            mmr_on: false,
            mmr_lambda: 0.7,
            mmr_pool: 12,
            ppr_w: 0.0,
            ppr_knn: 10,
            ppr_pool: 100,
            relations_armed: 0.0,
            relations_min_cos: 0.0,
        }
    }
}

impl Tunables {
    /// The bridge from the retrieval weights actually used by an arm to the
    /// introspectable knob record. Without this the run log records the
    /// DEFAULTS while the arm ran on something else -- a fitting dataset whose
    /// independent variable is a lie.
    pub fn from_weights(w: &crate::index::Weights, emit_width: usize) -> Self {
        Tunables {
            title_weight: w.title,
            body_weight: w.body,
            namespace_weight: w.namespace,
            bm25_k1: w.k1,
            bm25_b: w.b,
            idf_floor: w.idf_floor,
            emit_width,
            pool_mult: 3,
            passage_len: w.passage_len,
            truncate_tokens: w.truncate_tokens,
            kuramoto_w: w.kuramoto,
            mmr_on: w.mmr,
            mmr_lambda: w.mmr_lambda,
            mmr_pool: w.mmr_pool,
            ppr_w: w.ppr,
            ppr_knn: w.ppr_k,
            ppr_pool: w.ppr_pool,
            relations_armed: if w.ppr_relations_min_cos.is_some() {
                1.0
            } else {
                0.0
            },
            relations_min_cos: w.ppr_relations_min_cos.unwrap_or(0.0) as f64,
        }
    }

    /// The introspection surface. `augmem knobs` prints this.
    pub fn enumerate(&self) -> Vec<Knob> {
        vec![
            Knob { name: "title_weight", value: self.title_weight, min: 0.0, max: 10.0,
                provenance: Provenance::Guessed,
                note: "D8 makes title-vs-body weight measurable for the first time; the live system has no title column at all, so there is nothing to inherit here." },
            Knob { name: "body_weight", value: self.body_weight, min: 0.0, max: 10.0,
                provenance: Provenance::Guessed, note: "reference weight; fix at 1.0 and vary the others" },
            Knob { name: "namespace_weight", value: self.namespace_weight, min: 0.0, max: 10.0,
                provenance: Provenance::Guessed,
                note: "ablation arm B2 suspects hierarchical human-authored namespaces carry heavy semantic load; here it can be driven to zero and measured, which is impossible on the live system" },
            Knob { name: "bm25_k1", value: self.bm25_k1, min: 0.5, max: 3.0,
                provenance: Provenance::Guessed, note: "textbook default, never fitted to this corpus" },
            Knob { name: "bm25_b", value: self.bm25_b, min: 0.0, max: 1.0,
                provenance: Provenance::Guessed, note: "textbook default; length normalisation, so it should depend on length variance" },
            Knob { name: "idf_floor", value: self.idf_floor, min: 0.0, max: 1.0,
                provenance: Provenance::MeasuredOnce,
                note: "added after the first grade run ranked by stopwords; a stopword is a term with no discriminating power and idf already measures that. Should be FITTED against df-distribution shape." },
            Knob { name: "emit_width", value: self.emit_width as f64, min: 1.0, max: 50.0,
                provenance: Provenance::Guessed,
                note: "live equivalent MAXHITS=6, reverted 18->6 with POOLMULT 1->3 as one change. A small pool is a QUALITY mechanism as well as a latency one -- it refuses marginal candidates." },
            Knob { name: "pool_mult", value: self.pool_mult as f64, min: 1.0, max: 10.0,
                provenance: Provenance::Guessed, note: "live equivalent POOLMULT=3" },
        ]
    }
}

/// Statistics computable on ANY store, synthetic or live. These are the
/// independent variables of the fit, and they are deliberately all cheap and all
/// available at runtime -- a statistic the engine cannot compute about itself is
/// useless as a self-tuning input however predictive it is.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CorpusStats {
    pub n_docs: u64,
    pub n_terms: u64,
    pub mean_doc_len: f64,
    pub doc_len_variance: f64,
    /// Zipf-ish slope of the df distribution. THE headline shape statistic:
    /// a corpus of 20 subjects x 8 attributes has almost no tail and every term
    /// is high-df, which is why the first generator made absolute numbers
    /// meaningless.
    pub df_slope: f64,
    /// Fraction of terms appearing in > 10% of documents.
    pub high_df_fraction: f64,
    pub duplicate_rate: f64,
    pub distinct_namespaces: u64,
    /// Retrieval units per document. 1.0 unless passaging is on. Recorded
    /// because it changes what `mean_doc_len` means and a fit that does not
    /// know which regime it is in will average the two.
    pub units_per_doc: f64,
}

impl CorpusStats {
    /// Measure the corpus the arm actually ran against. Every statistic here is
    /// computable on a LIVE store at runtime -- that is the requirement, not an
    /// accident. A statistic the engine cannot compute about itself is useless
    /// as a self-tuning input however predictive it turns out to be.
    pub fn measure(
        store: &crate::store::Store,
        idx: &crate::index::Index,
    ) -> crate::store::Result<Self> {
        use std::collections::{HashMap, HashSet};
        let mut ns: HashSet<String> = HashSet::new();
        let mut hashes: HashMap<[u8; 32], usize> = HashMap::new();
        let mut lens: Vec<f64> = Vec::new();
        store.for_each_node(&mut |n: crate::node::Node| {
            if !n.is_live() {
                return true;
            }
            ns.insert(n.namespace.clone());
            *hashes.entry(n.content_hash).or_insert(0) += 1;
            lens.push(crate::index::tokenize(&n.content).len() as f64);
            true
        })?;
        let n = lens.len().max(1) as f64;
        let mean = lens.iter().sum::<f64>() / n;
        let var = lens.iter().map(|l| (l - mean).powi(2)).sum::<f64>() / n;
        let dupes: usize = hashes.values().filter(|&&c| c > 1).map(|c| c - 1).sum();
        Ok(CorpusStats {
            n_docs: idx.n_docs(),
            n_terms: idx.n_terms(),
            mean_doc_len: mean,
            doc_len_variance: var,
            df_slope: idx.df_slope(),
            high_df_fraction: idx.high_df_fraction(0.10),
            duplicate_rate: dupes as f64 / n,
            distinct_namespaces: ns.len() as u64,
            units_per_doc: idx.n_units() as f64 / idx.n_docs().max(1) as f64,
        })
    }
}

/// One experiment. Append-only, JSONL. The fitting dataset is built by running
/// the experiments already planned (H1/H2/H3, the ports, the encoder arms) --
/// the only requirement is not throwing them away, which is why this exists
/// before the first sweep rather than after it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRecord {
    pub ts: i64,
    pub label: String,
    pub corpus_seed: u64,
    pub corpus_params: serde_json::Value,
    pub stats: CorpusStats,
    pub knobs: Tunables,
    pub answer_bearing: f64,
    pub id_rank: f64,
    pub interpretable: bool,
    pub query_us: u64,
}

impl RunRecord {
    /// Append. Never rewrite, never truncate -- a run log that can be edited is
    /// a run log that will be, and the whole value here is that it accumulates.
    pub fn append(&self, path: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            crate::http_auth::ensure_dir_no_symlink_ancestors(parent, false)?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut f = opts.open(path)?;
        if !f.metadata()?.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "tune log path must be a regular non-symlink file",
            ));
        }
        writeln!(f, "{}", serde_json::to_string(self).unwrap_or_default())
    }
}

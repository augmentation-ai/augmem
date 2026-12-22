//! THE SRS — a trainable memory model over MEASURED RETRIEVAL OUTCOMES.
//!
//! And his sequencing, which is the part that is ahead of the field:
//! *an SRS trained against a broken retriever learns the retriever's mistakes*,
//! so the loop stays OPEN until the instrument is trustworthy. That refusal is
//! honoured here in code, not in a comment — see `Params::prior_strength` and
//! the identity check in `selftest`.
//!
//! ---------------------------------------------------------------------------
//! PRIOR ART, read before designing (the brief's instruction, and it changed
//! the design):
//!
//! * **FSRS** (Free Spaced Repetition Scheduler) is the real prior art and this
//!   is a port of its DSR core, not a reinvention. Three state variables per
//!   item: Stability S (days for recall probability to fall to 0.9),
//!   Difficulty D in [1,10], Retrievability R computed from the two.
//!   R(t,S) = (1 + (19/81)·t/S)^(-1/2), nineteen learned parameters.
//!   Lineage: SuperMemo SM-2/SM-17, MaiMemo's SSP-MMC (KDD 2022, TKDE 2023),
//!   Duolingo's half-life regression, DASH, ACT-R.
//! * **Self-tuning is open ground, and the field has NOT solved it.** The survey
//!   lane swept twelve major memory systems for propensity / bandit /
//!   exploration and got two hits, both false positives from a stemmer word
//!   list. What FSRS solved is the *memory model*; nobody has published the
//!   mapping from corpus statistics to retrieval knobs. So: port the model,
//!   build the mapping.
//!
//! WHAT IS DIFFERENT HERE, and it is the whole design:
//!
//!   FSRS grades come from a human pressing one of four buttons.
//!   OURS COME FROM A MEASURED RETRIEVAL OUTCOME AGAINST CONSTRUCTED GROUND
//!   TRUTH. `Grade::from_outcome` is the entire difference, and it is only
//!   possible because the laboratory knows which node answers which question
//!   before any text exists. The live system could never label a review.
//!
//! ---------------------------------------------------------------------------
//! THE LIVE DEFECT THAT IS NOT CARRIED ACROSS.
//!
//! `importance-decay.sh:57` decays by counting CRON FIRINGS, not elapsed time.
//! A timer that misfires under load decays nothing; a timer that double-fires
//! decays twice; a machine off for a week comes back as though no time passed.
//! The quantity being modelled is time, and the thing being counted is a
//! scheduler.
//!
//! THE FIX IS STRUCTURAL, NOT A BETTER TIMER: **decay is evaluated at READ
//! TIME** from `now - last_review_at`, and nothing is ever written on a
//! schedule. There is no decay job to misfire because there is no decay job.
//! A node that is never read never decays and never needs to; its
//! retrievability is a function, not a stored field that drifts.
//! ---------------------------------------------------------------------------

use serde::{Deserialize, Serialize};

pub const SECS_PER_DAY: f64 = 86_400.0;

/// FSRS forgetting-curve shape. FACTOR is fixed by the definition of stability
/// (R = 0.9 at t = S); DECAY is a constant in FSRS-4.5/5 and a learned
/// parameter in FSRS-6. Kept constant here and named as the next thing to fit.
const FACTOR: f64 = 19.0 / 81.0;
const DECAY: f64 = -0.5;

/// The grade. In FSRS a human presses one of these four buttons. Here it is
/// DERIVED FROM A MEASUREMENT, which is the point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Grade {
    /// The node was the answer and the retriever did not emit it. A LAPSE.
    Forgot = 1,
    /// Emitted, but in the bottom half of the slate -- one notch from a miss.
    /// A quarter of delivered golds on the live system sit at rank 5-6 of 6,
    /// and counting those as clean successes is how an instrument flatters
    /// itself.
    Hard = 2,
    /// Emitted in the top half of the slate.
    Good = 3,
    /// Emitted at rank 1.
    Easy = 4,
}

impl Grade {
    /// THE BRIDGE FROM RETRIEVAL TO MEMORY. `rank` is 1-based; `None` means the
    /// node was needed and never reached the slate.
    ///
    /// This function is the whole reason the SRS is trainable at all, and it is
    /// the one piece with no counterpart in FSRS -- there, the label comes free
    /// from a human. Here it is manufactured from ground truth, so its
    /// correctness is bounded by the instrument's, which is why the ladder came
    /// first.
    pub fn from_outcome(rank: Option<usize>, emit_width: usize) -> Grade {
        match rank {
            None => Grade::Forgot,
            Some(r) if r > emit_width => Grade::Forgot,
            Some(1) => Grade::Easy,
            Some(r) if r * 2 > emit_width => Grade::Hard,
            Some(_) => Grade::Good,
        }
    }
    fn f(self) -> f64 {
        self as i32 as f64
    }
}

/// Per-node memory state. Two numbers and a timestamp; everything else is
/// computed. Compare the live system, where `importance` is a stored float
/// mutated by a shell script on a timer and nobody can say what it means.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Memory {
    pub stability: f64,
    pub difficulty: f64,
    /// Unix seconds of the last retrieval event. NOT a counter of anything.
    pub last_review_at: i64,
    pub reps: u32,
    pub lapses: u32,
    /// BJORK'S STORAGE STRENGTH, AND IT IS NOT FSRS'S `stability`.
    ///
    /// Bjork & Bjork's new theory of disuse separates two quantities that every
    /// system in this deployment has collapsed into one `importance` float:
    ///
    ///   * RETRIEVAL STRENGTH -- how reachable a trace is right now. Falls with
    ///     elapsed time. That is `retrievability()`, computed at read time, and
    ///     it is the only quantity forgetting is allowed to act on.
    ///   * STORAGE STRENGTH -- how well learned the trace is. In the theory it
    ///     NEVER DECREASES. It is why a strong enough cue reaches a trace that
    ///     has been inaccessible for years.
    ///
    /// FSRS's `stability` is the first, not the second: it DOES fall on a lapse
    /// (`s_fail` ends `.min(s)`). So porting FSRS alone yields a system with no
    /// storage strength at all -- and a system with no storage strength has no
    /// principled floor under forgetting, which is the shape of the policy that
    /// invalidated 305,856 nodes.
    ///
    /// `peak_stability` is the running maximum of `stability` over the node's
    /// entire history. Monotone non-decreasing BY CONSTRUCTION: it is a `max`
    /// in `review()` and nowhere else, and `selftest` asserts it cannot fall
    /// across an arbitrary grade sequence including lapses.
    ///
    /// IT IS WHAT MAKES FORGETTING REVERSIBLE RATHER THAN LOSSY. Accessibility
    /// gates DEMOTION; storage strength gates RECOVERY. `#[serde(default)]` so
    /// rows written before this field deserialize unchanged, at 0.0, which
    /// `review()` repairs on the next retrieval.
    #[serde(default)]
    pub peak_stability: f64,
}

impl Memory {
    /// A node that has never been retrieved has NO memory state. FSRS is
    /// explicit about this and it matters: giving an unreviewed node a default
    /// stability invents evidence. `None` is a legitimate answer and the
    /// ranking prior treats it as neutral, not as weak.
    pub fn first(grade: Grade, now: i64, p: &Params) -> Memory {
        let s = p.s0(grade).max(0.01);
        Memory {
            stability: s,
            difficulty: p.d0(grade),
            last_review_at: now,
            reps: 1,
            lapses: u32::from(grade == Grade::Forgot),
            peak_stability: s,
        }
    }

    /// RETRIEVABILITY AT READ TIME. `now` is passed in; nothing is stored.
    /// This is the whole fix for the cron-counting defect -- there is no
    /// quantity here that a scheduler could fail to update.
    pub fn retrievability(&self, now: i64) -> f64 {
        let t = (now.saturating_sub(self.last_review_at).max(0) as f64) / SECS_PER_DAY;
        (1.0 + FACTOR * (t / self.stability.max(1e-6))).powf(DECAY)
    }

    /// The interval at which retrievability falls to `target`.
    pub fn interval_days(&self, target: f64, _p: &Params) -> f64 {
        (self.stability / FACTOR) * (target.clamp(1e-6, 0.999_999).powf(1.0 / DECAY) - 1.0)
    }

    pub fn review(&self, grade: Grade, now: i64, p: &Params) -> Memory {
        let r = self.retrievability(now);
        let s = if grade == Grade::Forgot {
            p.s_fail(self.difficulty, self.stability, r)
        } else {
            p.s_success(self.difficulty, self.stability, r, grade)
        };
        let s = s.max(0.01);
        Memory {
            stability: s,
            difficulty: p.difficulty_next(self.difficulty, grade),
            last_review_at: now,
            reps: self.reps.saturating_add(1),
            lapses: self
                .lapses
                .saturating_add(u32::from(grade == Grade::Forgot)),
            // THE ONLY WRITER OF peak_stability, AND IT IS A MAX. Monotonicity
            // is a property of this line, not of a convention somebody has to
            // remember. A lapse lowers `stability` and cannot lower this.
            peak_stability: self.peak_stability.max(s),
        }
    }

    /// RETRIEVAL STRENGTH == ACCESSIBILITY. Alias with the name the theory uses,
    /// so the two strengths read differently at call sites. Forgetting acts on
    /// this one.
    pub fn retrieval_strength(&self, now: i64) -> f64 {
        self.retrievability(now)
    }

    /// STORAGE STRENGTH. Never falls. Recovery is gated on this.
    ///
    /// Reported as the peak stability in days. A node that was once well
    /// learned keeps a high value here however long it has been inaccessible,
    /// which is the whole content of the distinction.
    pub fn storage_strength(&self) -> f64 {
        self.peak_stability.max(self.stability)
    }

    /// What retrievability WOULD be if this trace were cued right now at full
    /// storage strength -- i.e. the ceiling a strong enough cue can reach.
    ///
    /// This is the number that says a demotion is recoverable rather than
    /// lossy, and it is why `Node::reinstate` needs no saved copy of anything.
    pub fn recoverable_to(&self, now: i64) -> f64 {
        let t = (now.saturating_sub(self.last_review_at).max(0) as f64) / SECS_PER_DAY;
        (1.0 + FACTOR * (t / self.storage_strength().max(1e-6))).powf(DECAY)
    }
}

/// The nineteen FSRS parameters plus the two that are OURS.
///
/// PROVENANCE IS THE POINT. `w` ships at the FSRS-5 published defaults, which
/// were fitted on ~10k Anki review logs -- real data, but SOMEBODY ELSE'S,
/// about human flashcard recall, not about which node answers which question.
/// That is `MeasuredElsewhere`, and it is a different thing from `Fitted`, and
/// the live system cannot tell those apart for any of its constants.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Params {
    pub w: [f64; 19],
    /// HOW HARD THE MEMORY PRIOR PUSHES ON THE RANKING SCORE.
    ///
    /// **PINNED AT 0.0 = IDENTITY, DELIBERATELY.** At 0.0 the prior multiplies
    /// every score by exactly 1.0 and ranking is bit-identical to un-tuned
    /// ranking. `augmem selftest` asserts that identity.
    ///
    /// So this ships OFF, the model trains from the ladder runs as they accumulate, and the pin
    /// comes out when the instrument is trustworthy and not before. This is a decision recorded in
    /// a field, not an intention recorded in a document.
    pub prior_strength: f64,
    /// Desired retention -- the R at which a node is considered due for
    /// refresh. FSRS's user-facing knob; here it drives consolidation
    /// scheduling rather than a review queue.
    pub target_retention: f64,
}

impl Default for Params {
    fn default() -> Self {
        Params {
            // FSRS-5 published defaults.
            w: [
                0.40255, 1.18385, 3.173, 15.69105, 7.1949, 0.5345, 1.4604, 0.0046, 1.54575, 0.1192,
                1.01925, 1.9395, 0.11, 0.29605, 2.2698, 0.2315, 2.9898, 0.51655, 0.6621,
            ],
            prior_strength: 0.0,
            target_retention: 0.9,
        }
    }
}

impl Params {
    fn s0(&self, g: Grade) -> f64 {
        self.w[(g as usize) - 1]
    }
    fn d0(&self, g: Grade) -> f64 {
        (self.w[4] - (self.w[5] * (g.f() - 1.0)).exp() + 1.0).clamp(1.0, 10.0)
    }
    fn s_success(&self, d: f64, s: f64, r: f64, g: Grade) -> f64 {
        let t_d = 11.0 - d;
        let t_s = s.max(1e-6).powf(-self.w[9]);
        let t_r = (self.w[10] * (1.0 - r)).exp() - 1.0;
        let h = if g == Grade::Hard { self.w[15] } else { 1.0 };
        let b = if g == Grade::Easy { self.w[16] } else { 1.0 };
        s * (1.0 + t_d * t_s * t_r * h * b * self.w[8].exp())
    }
    fn s_fail(&self, d: f64, s: f64, r: f64) -> f64 {
        let d_f = d.max(1e-6).powf(-self.w[12]);
        let s_f = (s + 1.0).powf(self.w[13]) - 1.0;
        let r_f = (self.w[14] * (1.0 - r)).exp();
        (self.w[11] * d_f * s_f * r_f).min(s)
    }
    fn difficulty_next(&self, d: f64, g: Grade) -> f64 {
        let delta = -self.w[6] * (g.f() - 3.0);
        let dp = d + delta * ((10.0 - d) / 9.0);
        // Mean reversion toward the difficulty of an "easy" first review.
        (self.w[7] * self.d0(Grade::Easy) + (1.0 - self.w[7]) * dp).clamp(1.0, 10.0)
    }

    /// THE RANKING PRIOR. Multiplies a node's retrieval score.
    ///
    /// `None` (never retrieved) returns exactly 1.0 -- neutral, NOT penalised.
    /// Penalising the unretrieved would make the system a rich-get-richer loop
    /// that can never surface anything new, which is the standard failure of
    /// engagement-weighted ranking and would be a catastrophe in a memory
    /// engine store. A node's history can only ever RAISE it.
    ///
    /// At `prior_strength == 0.0` this is the identity function.
    pub fn prior(&self, m: Option<&Memory>, now: i64) -> f64 {
        if self.prior_strength == 0.0 {
            return 1.0;
        }
        match m {
            None => 1.0,
            Some(m) => 1.0 + self.prior_strength * m.retrievability(now),
        }
    }

    /// Enumerate with provenance, same contract as `tune::Tunables`.
    pub fn enumerate(&self) -> Vec<(&'static str, f64, crate::tune::Provenance, &'static str)> {
        use crate::tune::Provenance::*;
        let mut v: Vec<(&'static str, f64, crate::tune::Provenance, &'static str)> = vec![
            ("prior_strength", self.prior_strength, PinnedIdentity,
             "0.0 = the memory prior multiplies every score by 1.0 and ranking is bit-identical to un-tuned. Stays pinned until the retrieval instrument is trustworthy -- an SRS trained against a broken retriever learns its mistakes."),
            ("target_retention", self.target_retention, Guessed,
             "FSRS's user-facing knob at its conventional 0.9; never fitted to a memory engine, where the cost asymmetry of forgetting is not a flashcard's."),
        ];
        for (i, val) in self.w.iter().enumerate() {
            v.push((W_NAMES[i], *val, MeasuredElsewhere, W_NOTES[i]));
        }
        v
    }
}

const W_NAMES: [&str; 19] = [
    "w00_s0_forgot",
    "w01_s0_hard",
    "w02_s0_good",
    "w03_s0_easy",
    "w04_d0_base",
    "w05_d0_decay",
    "w06_d_delta",
    "w07_d_mean_reversion",
    "w08_s_gain",
    "w09_s_saturation",
    "w10_r_saturation",
    "w11_lapse_scale",
    "w12_lapse_difficulty",
    "w13_lapse_stability",
    "w14_lapse_retrievability",
    "w15_hard_penalty",
    "w16_easy_bonus",
    "w17_short_term_a",
    "w18_short_term_b",
];

const W_NOTES: [&str; 19] = [
    "initial stability after a lapse on first retrieval",
    "initial stability, emitted low in the slate",
    "initial stability, emitted in the top half",
    "initial stability, emitted at rank 1",
    "initial difficulty base",
    "initial difficulty grade decay",
    "difficulty step per grade away from Good",
    "mean reversion weight -- what stops difficulty ratcheting",
    "stability gain scale; the single most load-bearing w",
    "stability saturation: stable memories are harder to stabilise further",
    "retrievability saturation: reviewing what is already certain gains nothing",
    "post-lapse stability scale",
    "post-lapse difficulty exponent",
    "post-lapse stability exponent",
    "post-lapse retrievability exponent",
    "penalty when recall was shaky",
    "bonus when recall was immediate",
    "same-session term, unused on this path (no intraday reviews here)",
    "same-session term, unused on this path (no intraday reviews here)",
];

// ---------------------------------------------------------------------------
// TRAINING
// ---------------------------------------------------------------------------

/// One observed retrieval of one node. THE TRAINING ROW. Produced by the
/// grader, from ground truth, which is what the live system could never do.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub node_id: u64,
    pub at: i64,
    pub grade: Grade,
    /// Was the node recalled at all (grade > Forgot)? The binary the
    /// likelihood is taken over.
    pub recalled: bool,
}

/// Negative log-likelihood of the observed recalls under these parameters.
///
/// Log-loss, not accuracy, and deliberately: a scheduler is a probability
/// model, and grading a probability model by accuracy throws away the
/// calibration that is the entire product. This is the same objective the FSRS
/// optimiser and the srs-benchmark use, so a number here is comparable to a
/// published one.
pub fn log_loss(events: &[Event], p: &Params) -> f64 {
    use std::collections::HashMap;
    let mut state: HashMap<u64, Memory> = HashMap::new();
    let mut sum = 0.0;
    let mut n = 0.0;
    // Events must be in time order per node; the caller guarantees it and the
    // fit sorts. Out-of-order events would give negative elapsed time, which
    // `retrievability` clamps at 0 rather than silently producing R > 1.
    for e in events {
        match state.get(&e.node_id) {
            None => {
                // First retrieval of this node: no prediction is possible
                // because there is no prior state. It is a training row for
                // the NEXT event, not a scorable one. Scoring it would credit
                // the model for a number it did not produce.
                state.insert(e.node_id, Memory::first(e.grade, e.at, p));
            }
            Some(m) => {
                let pred = m.retrievability(e.at).clamp(1e-6, 1.0 - 1e-6);
                let y = if e.recalled { 1.0 } else { 0.0 };
                sum += -(y * pred.ln() + (1.0 - y) * (1.0 - pred).ln());
                n += 1.0;
                let next = m.review(e.grade, e.at, p);
                state.insert(e.node_id, next);
            }
        }
    }
    if n == 0.0 {
        f64::INFINITY
    } else {
        sum / n
    }
}

#[derive(Debug, Clone)]
pub struct FitReport {
    pub params: Params,
    pub loss_before: f64,
    pub loss_after: f64,
    pub scorable_events: usize,
    /// THE CONTROL. Loss of a constant predictor at the observed base rate. A
    /// model that cannot beat this has learned nothing, and reporting its
    /// "improvement over its own initialisation" would hide that completely.
    pub baseline_loss: f64,
}

/// Fit by coordinate descent. Ground-up, no autodiff crate, no optimiser
/// dependency: nineteen parameters and a cheap objective do not need one, and
/// D2's rule is that every dependency taken must come with a reason building it
/// was worse.
///
/// It is deliberately NOT gradient descent. The objective is non-convex and
/// cheap; coordinate descent with a shrinking step is robust, has no learning
/// rate to guess, and cannot diverge. It will find a local optimum, which is
/// stated rather than hidden.
pub fn fit(events: &[Event], start: &Params, rounds: usize) -> FitReport {
    let mut ev = events.to_vec();
    ev.sort_by_key(|e| (e.node_id, e.at));

    let scorable = {
        use std::collections::HashSet;
        let mut seen: HashSet<u64> = HashSet::new();
        ev.iter().filter(|e| !seen.insert(e.node_id)).count()
    };

    // The base rate control.
    let recalled = ev.iter().filter(|e| e.recalled).count() as f64;
    let rate = (recalled / ev.len().max(1) as f64).clamp(1e-6, 1.0 - 1e-6);
    let baseline_loss = -(rate * rate.ln() + (1.0 - rate) * (1.0 - rate).ln());

    let mut p = start.clone();
    let before = log_loss(&ev, &p);
    let mut best = before;
    let mut step = 0.25;

    for _ in 0..rounds {
        let mut improved = false;
        for i in 0..19 {
            for dir in [1.0f64, -1.0] {
                let mut q = p.clone();
                let delta = (q.w[i].abs().max(0.05)) * step * dir;
                q.w[i] += delta;
                // Keep the parameters in a sane region. An optimiser that can
                // wander into a negative stability produces a lower loss and a
                // meaningless model.
                if !q.w[i].is_finite() || q.w[i].abs() > 100.0 {
                    continue;
                }
                if i < 4 && q.w[i] <= 0.0 {
                    continue;
                }
                let l = log_loss(&ev, &q);
                if l < best - 1e-9 {
                    best = l;
                    p = q;
                    improved = true;
                }
            }
        }
        if !improved {
            step *= 0.5;
            if step < 1e-4 {
                break;
            }
        }
    }

    FitReport {
        params: p,
        loss_before: before,
        loss_after: best,
        scorable_events: scorable,
        baseline_loss,
    }
}

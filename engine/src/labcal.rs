//! CALIBRATION. The part that makes the laboratory an instrument rather than a
//! number generator.
//!
//!
//! A corpus nobody has calibrated is a common source of misleading results.
//! The `b=0` result was real, replicated on 20/20 seeds, and measured the
//! generator's insertion order. Replication is not calibration. What follows is
//! calibration:
//!
//!   A/A NOISE FLOOR   -- the same arm twice. Anything this instrument reports
//!                        smaller than its own floor is not a finding.
//!   PLANTED RECOVERY  -- a degradation of KNOWN magnitude, injected, and the
//!                        measured delta compared against the arithmetic. Done
//!                        at three sizes, because an instrument that recovers
//!                        one magnitude may be saturating at another.
//!   NEGATIVE CONTROL  -- shuffled answers must score at chance, and an A/A
//!                        pair must report zero. An instrument that finds an
//!                        effect in a null is worse than one with no power.
//!   MDE               -- the smallest effect the set can actually detect at
//!                        its own size, stated on the set's own label. A set
//!                        that cannot see a 5-point change says so.
//!
//! EVERY NUMBER HERE IS PAIRED. Both arms run over the same items on the same
//! corpus, so the test is McNemar's over discordant pairs and not a comparison
//! of two independent proportions -- which is a test commonly used
//! and which has far less power at these sizes.

use crate::index::{self, Criterion, Index, Plant, SetReport, Weights};
use crate::lab::QSet;
use crate::store::{Result, Store};

/// The paired comparison of two arms over one set.
#[derive(Debug, Clone, Default)]
pub struct Paired {
    pub n: usize,
    pub a_hits: usize,
    pub b_hits: usize,
    /// b better than a
    pub better: usize,
    /// a better than b
    pub worse: usize,
    /// discordant total. THE POWER OF THE TEST LIVES HERE, not in `n`.
    pub d: usize,
    /// two-sided exact sign test p
    pub p: f64,
    pub delta_pp: f64,
}

/// Two-sided exact binomial sign test at p = 0.5. Ground-up: results have
/// been quoted as "p = 1.0000" from a `d` of 2 often enough that the arithmetic belongs
/// in the tool rather than in a script somebody has to remember to run.
pub fn sign_test(better: usize, worse: usize) -> f64 {
    let d = better + worse;
    if d == 0 {
        return 1.0;
    }
    let k = better.min(worse);
    // P(X <= k) * 2, X ~ Bin(d, 0.5)
    let mut acc = 0f64;
    for i in 0..=k {
        acc += binom(d, i);
    }
    (acc * 2.0 / 2f64.powi(d as i32)).min(1.0)
}

fn binom(n: usize, k: usize) -> f64 {
    let mut r = 1f64;
    for i in 0..k {
        r = r * (n - i) as f64 / (i + 1) as f64;
    }
    r
}

/// The SMALLEST discordant count that could ever reach p <= 0.05 on a two-sided
/// sign test. Below this, a set cannot produce a significant result no matter
/// which way every pair falls -- and that is a property of the set's SIZE, so
/// it can be stated before any arm runs.
pub fn min_discordant_for_significance() -> usize {
    let mut d = 1usize;
    loop {
        if sign_test(d, 0) <= 0.05 {
            return d;
        }
        d += 1;
        if d > 64 {
            return d;
        }
    }
}

/// THE MDE, in percentage points, for a set of `ceiling` items.
///
/// A paired effect shows up as discordant pairs. In the best case for the arm
/// -- every changed outcome moving the same way -- a delta of `x` items gives
/// `d = x` all in one direction, so the smallest DETECTABLE delta is
/// `min_discordant_for_significance()` items, which is
/// `d_min / ceiling * 100` percentage points.
///
/// This is a FLOOR on the MDE and is stated as such: it assumes every changed
/// outcome moves the same way, which no real ranking change does. A realistic
/// change also moves some pairs the other way, so the honest reading is "this
/// set cannot detect anything smaller than X, and in practice needs more".
fn powered(mde: f64) -> bool {
    mde <= 5.0
}

pub fn mde_pp(ceiling: usize) -> f64 {
    if ceiling == 0 {
        return 100.0;
    }
    min_discordant_for_significance() as f64 / ceiling as f64 * 100.0
}

/// The `n` a set would need to detect `target_pp` in the same best case.
pub fn n_for_mde(target_pp: f64) -> usize {
    if !target_pp.is_finite() || target_pp <= 0.0 {
        return usize::MAX;
    }
    let est = (min_discordant_for_significance() as f64 / (target_pp / 100.0)).ceil();
    if !est.is_finite() || est < 0.0 || est > usize::MAX as f64 {
        return usize::MAX;
    }
    est as usize
}

pub fn pair(a: &SetReport, b: &SetReport) -> Paired {
    let n = a.per_item_hit.len().min(b.per_item_hit.len());
    let mut better = 0usize;
    let mut worse = 0usize;
    for i in 0..n {
        match (a.per_item_hit[i], b.per_item_hit[i]) {
            (false, true) => better += 1,
            (true, false) => worse += 1,
            _ => {}
        }
    }
    Paired {
        n,
        a_hits: a.hits,
        b_hits: b.hits,
        better,
        worse,
        d: better + worse,
        p: sign_test(better, worse),
        delta_pp: (b.rate() - a.rate()) * 100.0,
    }
}

/// One planted-effect trial: inject a degradation whose forced size is known
/// from the baseline, then check the instrument recovers it.
#[derive(Debug, Clone)]
pub struct PlantTrial {
    pub label: String,
    /// Items the plant touched.
    pub n_planted: usize,
    /// Of those, how many were hits in the baseline. THIS IS THE PREDICTION:
    /// dropping every gold of a planted item forces exactly these outcomes to
    /// change, so the expected delta is arithmetic and was computed BEFORE the
    /// arm ran.
    pub predicted_lost: usize,
    pub predicted_pp: f64,
    pub measured_lost: usize,
    pub measured_pp: f64,
    pub paired: Paired,
    /// Did the instrument recover the planted effect, and was the recovery
    /// significant at the set's own size?
    pub recovered: bool,
    pub significant: bool,
}

/// THE FULL CALIBRATION OF ONE SET.
#[derive(Debug, Clone)]
pub struct SetCalibration {
    pub set_name: String,
    pub family: String,
    pub n_items: usize,
    pub ceiling: usize,
    pub n_unanswerable: usize,
    pub n_dropped: usize,
    pub baseline: SetReport,
    /// A/A: the same arm twice. MUST be zero discordant.
    pub aa: Paired,
    pub trials: Vec<PlantTrial>,
    pub mde_pp: f64,
    pub min_d: usize,
    /// Can this set carry a claim about a 5-point change on its own?
    pub powered_for_5pp: bool,
    /// A family whose limit tier scores like its easy tier is not
    /// discriminating and gets said so rather than shipped.
    pub tier_spread_pp: f64,
    pub discriminating: bool,
    /// REFUSALS: the INSTRUMENT is broken. A/A that is not zero, a leak, a
    /// shuffled negative that scores, a planted effect it failed to recover.
    /// Non-empty means the set does not ship, because nothing it reports can
    /// be trusted.
    pub refusals: Vec<String>,
    /// LIMITATIONS: the instrument is sound and the SYSTEM UNDER TEST is
    /// pinned. A set floored at 0% is measuring something the system cannot do
    /// at all; a set at the ceiling is measuring something it finds trivial.
    /// Either way the set can still report a change in one direction, and
    /// saying so is more useful than refusing to ship it.
    ///
    /// This split was not in the first version, which treated saturation as a
    /// refusal. That was wrong: it would have thrown away the `absence` set,
    /// whose 0% IS the result -- the system has no abstention mechanism, and a
    /// set that measures a capability at zero is the only thing that can show
    /// the capability arriving.
    pub limitations: Vec<String>,
    /// For abstention-graded sets: (floor, unanswerable correctly declined,
    /// answerable still delivered). The trade-off curve, because a floor high
    /// enough to decline the unanswerable also declines real answers, and the
    /// only useful statement about abstention is where those two cross.
    pub abstain_curve: Vec<(f64, f64, f64)>,
}

const SATURATION_LO: f64 = 0.35;
const SATURATION_HI: f64 = 0.90;

/// Calibrate one set. Read-only with respect to everything except its own
/// arithmetic; it builds no index and mutates no store.
pub fn calibrate(
    store: &Store,
    idx: &Index,
    set: &QSet,
    k: usize,
    w: Weights,
) -> Result<SetCalibration> {
    let base = index::grade_set(
        store,
        idx,
        set,
        k,
        w,
        Criterion::NonceAnchored,
        Plant::None,
        None,
    )?;
    // A/A -- the same arm, twice, independently graded.
    let aa_second = index::grade_set(
        store,
        idx,
        set,
        k,
        w,
        Criterion::NonceAnchored,
        Plant::None,
        None,
    )?;
    let aa = pair(&base, &aa_second);

    let mut trials = Vec::new();
    // THREE MAGNITUDES. An instrument that recovers one may be saturating at
    // another, and the smallest is deliberately near the set's own MDE so the
    // trial is informative about the limit rather than about the easy case.
    for (label, frac) in [
        ("plant-2pct", 0.02f64),
        ("plant-07pct", 0.07f64),
        ("plant-20pct", 0.20f64),
    ] {
        let plant = Plant::DropGold {
            frac,
            seed: 0xA11CE,
        };
        let armed = index::grade_set(store, idx, set, k, w, Criterion::NonceAnchored, plant, None)?;
        // THE PREDICTION, from the baseline alone.
        let mut n_planted = 0usize;
        let mut predicted_lost = 0usize;
        for (i, hit) in base.per_item_hit.iter().enumerate() {
            if armed.planted.get(i).copied().unwrap_or(false) {
                n_planted += 1;
                if *hit {
                    predicted_lost += 1;
                }
            }
        }
        let measured_lost = base.hits.saturating_sub(armed.hits);
        let p = pair(&base, &armed);
        let ceil = base.ceiling.max(1) as f64;
        let predicted_pp = predicted_lost as f64 / ceil * 100.0;
        let measured_pp = measured_lost as f64 / ceil * 100.0;
        // Tolerance is ZERO on the count, because `DropGold` forces the change
        // rather than nudging it. A mismatch is not noise; it is a defect in
        // the grader or in the multi-gold handling, and it should be loud.
        let recovered = measured_lost == predicted_lost;
        trials.push(PlantTrial {
            label: label.to_string(),
            n_planted,
            predicted_lost,
            predicted_pp,
            measured_lost,
            measured_pp,
            paired: p.clone(),
            recovered,
            significant: p.p <= 0.05,
        });
    }

    let min_d = min_discordant_for_significance();
    let mde = mde_pp(base.ceiling);
    let tier_spread = (base.tier_rate(0) - base.tier_rate(2)) * 100.0;

    let mut refusals = Vec::new();
    if !base.interpretable {
        refusals.push(format!(
            "UNINTERPRETABLE: forced_move {}/{}, aa_discordant {}, neg_control {}, leak {}, \
             shuffled {}",
            base.forced_move_changed,
            base.forced_move_n,
            base.aa_discordant,
            base.negative_control_false_accepts,
            base.leak_hits,
            base.shuffled_hits
        ));
    }
    if aa.d != 0 {
        refusals.push(format!(
            "A/A FLOOR IS NOT ZERO: {} discordant pairs between two runs of the same arm. \
             Nothing this set reports smaller than that is a finding.",
            aa.d
        ));
    }
    if base.shuffled_hits > 0 {
        refusals.push(format!(
            "SHUFFLED NEGATIVE SCORED {}: the criterion is being satisfied by the wrong answer, \
             so the score is about the corpus and not about the pairing.",
            base.shuffled_hits
        ));
    }
    let mut limitations = Vec::new();
    if base.ceiling > 0 && (base.rate() < SATURATION_LO || base.rate() > SATURATION_HI) {
        limitations.push(format!(
            "{}: baseline {:.1}% is outside [{:.0}%, {:.0}%]. A delta in one direction is forced \
             towards zero, so this set can report movement {} and nothing else.",
            if base.rate() < SATURATION_LO {
                "FLOORED"
            } else {
                "SATURATED"
            },
            base.rate() * 100.0,
            SATURATION_LO * 100.0,
            SATURATION_HI * 100.0,
            if base.rate() < SATURATION_LO {
                "UP"
            } else {
                "DOWN"
            }
        ));
    }
    if !powered(mde_pp(base.ceiling)) {
        limitations.push(format!(
            "DIRECTIONAL ONLY: MDE {:.2}pp at a ceiling of {}. This set cannot carry a 5-point \
             claim by itself; it needs {} items, or agreement with another set.",
            mde_pp(base.ceiling),
            base.ceiling,
            n_for_mde(5.0)
        ));
    }
    for t in &trials {
        if t.predicted_lost > 0 && !t.recovered {
            refusals.push(format!(
                "PLANTED EFFECT NOT RECOVERED at {}: predicted {} lost outcomes, measured {}. \
                 The instrument did not catch an effect it was told about.",
                t.label, t.predicted_lost, t.measured_lost
            ));
        }
    }

    // THE ABSTENTION TRADE-OFF, for sets that have unanswerable items.
    //
    // Measured rather than assumed, because the first look at this corpus found
    // an absence item whose top-scoring document scored 28.07 while a genuinely
    // answerable item's gold scored 26.14 -- the bait outscored the answer. If
    // that holds across the set then NO score threshold separates them, and
    // abstention is not a threshold problem at all. That is a finding about the
    // system, and it is the reason this curve is reported instead of a single
    // tuned floor.
    let mut abstain_curve = Vec::new();
    if base.n_unanswerable > 0 {
        for floor in [0.0f64, 5.0, 10.0, 15.0, 20.0, 25.0, 30.0, 40.0] {
            let mut ww = w;
            ww.abstain_floor = floor;
            let r = index::grade_set(
                store,
                idx,
                set,
                k,
                ww,
                Criterion::NonceAnchored,
                Plant::None,
                None,
            )?;
            abstain_curve.push((floor, r.abstain_rate() * 100.0, r.rate() * 100.0));
        }
    }

    Ok(SetCalibration {
        limitations,
        abstain_curve,
        set_name: set.name.clone(),
        family: set.family.name().to_string(),
        n_items: set.items.len(),
        ceiling: base.ceiling,
        n_unanswerable: base.n_unanswerable,
        n_dropped: base.n_dropped,
        tier_spread_pp: tier_spread,
        discriminating: tier_spread >= 10.0,
        powered_for_5pp: mde <= 5.0,
        mde_pp: mde,
        min_d,
        baseline: base,
        aa,
        trials,
        refusals,
    })
}

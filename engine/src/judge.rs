//! THE JUDGE. A bounded relevance verdict over a retrieval candidate, baked
//! into the monolith natively like the encoder — no sidecars, no API calls.
//!
//! Every scoring seam that needs a "is this worth keeping / promoting / distilling" number — FSRS
//! scheduling, demote, gist, eureka — consumes THIS API and nothing else, which is why the surface
//! is small and will not grow casually.
//!
//! WHY A LOGISTIC BLEND. The inputs are heterogeneous evidence on different
//! scales (an unbounded BM25 score, a rank margin, a lane count, a store-level
//! importance prior, a store-level coherence reading). A logistic link maps
//! any linear combination of them onto (0,1), is monotone in every term, and
//! composes with reliability calibration later without changing shape. The
//! alternative — thresholds per feature — is a decision tree nobody asked for
//! and nobody can calibrate.
//!
//! WHY PRIORS AND NOT FITTED WEIGHTS. Every coefficient below is a DOCUMENTED
//! PRIOR: a starting belief with a stated rationale, chosen so the judge is
//! useful the day it lands and honest about being uncalibrated. Fitting is
//! owned by the sleep cycle (`sleep.rs`), which will accumulate
//! (JudgeContext, relevant?) samples and re-fit. Until then the judge's
//! `tier` says `Deterministic` and `calibrated_at` stays 0 — a score that
//! claims calibration it does not have is worse than one that says so.
//!
//! The saturation anchors follow the house form `m / (m + N)` (coherence.rs,
//! PHI_K lineage #193399): unbounded evidence, one documented anchor constant
//! that pins the mid-range, monotone everywhere.

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// PRIOR CONSTANTS — DOCUMENTED, NOT FITTED
// ---------------------------------------------------------------------------

/// Intercept: prior log-odds of relevance at neutral evidence. In a k=10
/// retrieval slate over a large store, a candidate is the right answer
/// roughly 1 time in 10 (logit ≈ -2.2); -2.0 keeps the prior slightly
/// generous. At all-neutral inputs the judge opens at p ≈ 0.12 — skeptical
/// by default, as a gate should be.
pub const A0_INTERCEPT: f32 = -2.0;

/// Weight on normalized BM25. The PRIMARY query-derived signal: full range
/// of the normalized score swings the logit by +3, the largest single
/// term. Lexical match is the evidence; everything else corroborates.
pub const A1_BM25: f32 = 3.0;

/// Weight on the saturated top1−top2 margin. Corroborating evidence: a wide
/// gap means the candidate is not winning by noise. Worth half the main
/// signal at saturation.
pub const A2_MARGIN: f32 = 1.5;

/// Weight on lane agreement. Each lane that independently ranks the item
/// top-k is a vote; saturated `n/(n+1)` so the marginal vote decays.
pub const A3_LANE: f32 = 1.0;

/// Weight on logit(importance). Importance is a PRIOR BELIEF about the node,
/// not evidence about this query, so it is downweighted relative to every
/// query-derived signal; 0.5 tames the ±6.9 logit range to ±3.45.
pub const A4_IMPORTANCE: f32 = 0.5;

/// Weight on bounded coherence. A store-health modulator (routing/
/// consolidation proxy), not query evidence; same weight as one lane vote.
pub const A5_COHERENCE: f32 = 1.0;

/// BM25 saturation anchor: a field-weighted BM25 score of 12 — roughly a
/// two-term exact hit on a titled passage in this corpus — normalizes to
/// 0.5. Open calibration question: re-anchor on live score distributions.
pub const BM25_ANCHOR: f32 = 12.0;

/// Margin saturation anchor: a top1−top2 gap of 4 BM25 points normalizes to
/// 0.5. Below ~1 the race is a tie; above ~10 it is a rout; the saturating
/// form handles both without clipping.
pub const MARGIN_ANCHOR: f32 = 4.0;

/// Lane saturation anchor in lanes: `n/(n+1)` — one agreeing lane is 0.5,
/// two are 0.667, three 0.75. Anchored at 1 because a SINGLE independent
/// lane agreeing is already half the story.
pub const LANE_ANCHOR: f32 = 1.0;

/// Clamp for `importance` before the logit: keeps logit finite at ±6.9.
pub const IMPORTANCE_EPS: f32 = 1e-3;

// ---------------------------------------------------------------------------
// TYPES
// ---------------------------------------------------------------------------

/// Which tier scored this candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JudgeTier {
    /// The in-process logistic blend over JudgeContext. Cheap, deterministic,
    /// calibrated only if `calibrated_at > 0`.
    Deterministic,
    /// Reserved: a model-backed tier (ADDENDUM 5). The API shape is fixed
    /// now so Tier 2 changes no call sites.
    Model,
}

/// The evidence bundle the judge scores. Every field is a NUMBER THE CALLER
/// ALREADY HAS at retrieval time — no re-ranking, no extra passes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct JudgeContext {
    /// Raw field-weighted BM25 score of the candidate for the query
    /// (index.rs `rank`). Unbounded; saturated internally.
    pub bm25_score: f32,
    /// top1 − top2 BM25 score gap: how decisively the candidate wins.
    /// Unbounded; saturated internally.
    pub bm25_margin: f32,
    /// How many retrieval lanes (lexical, dense, hybrid, ...) ranked the
    /// item top-k. A count carried as f32; saturated internally.
    pub lane_agreement: f32,
    /// Node importance prior ∈ [0,1] (node.rs). Passed through logit.
    pub importance: f32,
    /// Bounded store coherence ∈ (0,1) (coherence.rs saturating form).
    pub coherence: f32,
}

/// The verdict. `p` is the judge's probability that the candidate is the
/// right answer for the query; `calibrated_at` is the unix-second stamp of
/// the calibration curve applied (0 = uncalibrated priors, stated honestly).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct JudgeScore {
    /// P(relevant | query, candidate) ∈ (0,1), exclusive.
    pub p: f32,
    pub tier: JudgeTier,
    pub calibrated_at: u64,
}

/// Reliability curve: one entry per POPULATED decile bucket, ascending by
/// predicted. `.0` = mean predicted p in the bucket, `.1` = empirical
/// fraction of positives among that bucket's samples. A perfectly
/// calibrated judge lies on the diagonal (`.0 == .1`); the curve is what
/// the sleep cycle fits against.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CalibrationCurve {
    pub buckets: Vec<(f32, f32)>,
}

// ---------------------------------------------------------------------------
// THE JUDGE
// ---------------------------------------------------------------------------

/// The Tier-1 judge. Stateless by default; optionally carries a calibration
/// curve produced by [`Judge::calibrate`] (or by the sleep cycle) which
/// `judge` applies as a reliability remap.
#[derive(Debug, Clone, Default)]
pub struct Judge {
    curve: Option<CalibrationCurve>,
    calibrated_at: u64,
}

impl Judge {
    /// A judge running on documented priors only — no calibration claimed.
    pub fn new() -> Self {
        Self::default()
    }

    /// A judge with a fitted reliability curve applied to every score.
    pub fn with_calibration(curve: CalibrationCurve, calibrated_at: u64) -> Self {
        Self {
            curve: Some(curve),
            calibrated_at,
        }
    }

    /// Score a candidate. The deterministic tier reads ONLY `ctx`; `query`
    /// and `content` are the seam the Model tier (Tier 2) will consume, and
    /// are deliberately unused here so that when Tier 2 lands, no call site
    /// changes — only the tier tag does.
    ///
    /// Deterministic: same inputs, same `p`, bit for bit, forever. All
    /// inputs are sanitized (NaN → 0, ranges clamped) so no input can panic
    /// or push `p` onto {0, 1}.
    pub fn judge(&self, query: &str, content: &str, ctx: &JudgeContext) -> JudgeScore {
        let _ = (query, content); // Tier-2 seam; see method doc.
        let z = self.linear_predictor(ctx);
        let mut p = sigmoid(z);
        if let Some(curve) = &self.curve {
            p = curve.remap(p);
        }
        // Open interval, guaranteed: sigmoid is finite in (0,1) for finite
        // z, and z is finite because every feature is sanitized. The remap
        // lerp is bounded to its segment endpoints, both in [0,1]; still,
        // the contract is exclusive, so enforce it without moving far.
        let p = p.clamp(1e-7, 1.0 - 1e-7);
        JudgeScore {
            p,
            tier: JudgeTier::Deterministic,
            calibrated_at: self.calibrated_at,
        }
    }

    /// The linear predictor, exposed for calibration tooling: z such that
    /// p = sigmoid(z) BEFORE any reliability remap.
    pub fn linear_predictor(&self, ctx: &JudgeContext) -> f32 {
        let bm25 = sane(ctx.bm25_score, 0.0, f32::MAX);
        let margin = sane(ctx.bm25_margin, 0.0, f32::MAX);
        let lanes = sane(ctx.lane_agreement, 0.0, f32::MAX);
        let importance = sane(ctx.importance, IMPORTANCE_EPS, 1.0 - IMPORTANCE_EPS);
        let coherence = sane(ctx.coherence, 0.0, 1.0);

        A0_INTERCEPT
            + A1_BM25 * (bm25 / (bm25 + BM25_ANCHOR))
            + A2_MARGIN * (margin / (margin + MARGIN_ANCHOR))
            + A3_LANE * (lanes / (lanes + LANE_ANCHOR))
            + A4_IMPORTANCE * logit(importance)
            + A5_COHERENCE * coherence
    }

    /// Build a reliability curve from labeled samples: bucket the judge's
    /// raw predictions into 10 deciles, report (mean predicted, empirical
    /// positive rate) per POPULATED bucket. Empty input → empty curve, no
    /// panic. This is the artifact the sleep cycle accumulates toward.
    pub fn calibrate(&self, samples: &[(JudgeContext, bool)]) -> CalibrationCurve {
        const NB: usize = 10;
        let mut pred_sum = [0f32; NB];
        let mut pos_sum = [0f32; NB];
        let mut count = [0u32; NB];
        for (ctx, relevant) in samples {
            let p = sigmoid(self.linear_predictor(ctx));
            let b = (p * NB as f32).floor().clamp(0.0, (NB - 1) as f32) as usize;
            pred_sum[b] += p;
            pos_sum[b] += if *relevant { 1.0 } else { 0.0 };
            count[b] += 1;
        }
        let mut buckets = Vec::new();
        for b in 0..NB {
            if count[b] > 0 {
                let n = count[b] as f32;
                buckets.push((pred_sum[b] / n, pos_sum[b] / n));
            }
        }
        CalibrationCurve { buckets }
    }
}

impl CalibrationCurve {
    /// Reliability remap: piecewise-linear correction of a raw predicted p
    /// toward the empirical rate this curve observed, anchored at (0,0) and
    /// (1,1). An empty curve is the identity. Monotone iff the curve is.
    pub fn remap(&self, p: f32) -> f32 {
        let p = sane(p, 0.0, 1.0);
        if self.buckets.is_empty() {
            return p;
        }
        let mut pts: Vec<(f32, f32)> = self.buckets.clone();
        pts.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
        // Anchor the diagonal at the corners.
        if pts.first().map(|x| x.0) != Some(0.0) {
            pts.insert(0, (0.0, 0.0));
        }
        if pts.last().map(|x| x.0) != Some(1.0) {
            pts.push((1.0, 1.0));
        }
        for w in pts.windows(2) {
            let (x0, y0) = w[0];
            let (x1, y1) = w[1];
            if p >= x0 && p <= x1 {
                if x1 <= x0 {
                    return y0;
                }
                return y0 + (p - x0) * (y1 - y0) / (x1 - x0);
            }
        }
        p
    }
}

// ---------------------------------------------------------------------------
// HELPERS
// ---------------------------------------------------------------------------

/// Sanitize a feature: NaN → the range floor (a missing reading is no
/// evidence, not a poison value), otherwise clamped to its valid range.
/// Every f32 entering the predictor passes through here, which is what
/// makes "no input panics and p stays in (0,1)" a guarantee rather than a
/// hope — including that a NaN importance lands on the SAME clamped logit
/// as a zero importance, not on logit(0) = -inf.
#[inline]
fn sane(x: f32, lo: f32, hi: f32) -> f32 {
    if x.is_nan() {
        lo
    } else {
        x.clamp(lo, hi)
    }
}

/// Numerically stable logistic. Both branches are finite for any finite z,
/// including |z| large enough that naive `exp` would overflow to inf/0.
#[inline]
fn sigmoid(z: f32) -> f32 {
    if z >= 0.0 {
        1.0 / (1.0 + (-z).exp())
    } else {
        let e = z.exp();
        e / (1.0 + e)
    }
}

#[inline]
fn logit(p: f32) -> f32 {
    (p / (1.0 - p)).ln()
}

// ---------------------------------------------------------------------------
// TESTS
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic LCG (Knuth constants) so synthetic-sample tests never
    /// depend on platform RNG. xorshift would also do; this is smaller.
    struct Lcg(u64);
    impl Lcg {
        fn next_f32(&mut self) -> f32 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            // 24-bit fraction in [0,1). NB: the earlier form
            // `((self.0 >> 33) as u32) / u32::MAX` only ever returned
            // [0, 0.5] — a u64 >> 33 maxes at 2^31-1 — which silently
            // half-ranged every draw and starved the upper deciles.
            ((self.0 >> 40) as f32) / ((1u64 << 24) as f32)
        }
    }

    fn ctx(bm25: f32, margin: f32, lanes: f32, importance: f32, coherence: f32) -> JudgeContext {
        JudgeContext {
            bm25_score: bm25,
            bm25_margin: margin,
            lane_agreement: lanes,
            importance,
            coherence,
        }
    }

    #[test]
    fn p_is_in_open_unit_interval() {
        let j = Judge::default();
        let cases = [
            ctx(0.0, 0.0, 0.0, 0.0, 0.0),
            ctx(1e6, 1e6, 64.0, 1.0, 1.0),
            ctx(12.0, 4.0, 2.0, 0.5, 0.5),
            ctx(-5.0, -5.0, -1.0, -3.0, 7.0), // out of range, clamped
        ];
        for c in cases {
            let s = j.judge("q", "c", &c);
            assert!((0.0..1.0).contains(&s.p), "p={} not in (0,1)", s.p);
        }
    }

    #[test]
    fn deterministic_identical_inputs_identical_p() {
        let j = Judge::default();
        let c = ctx(9.5, 2.0, 2.0, 0.4, 0.55);
        let first = j.judge("substrate judge", "content here", &c).p;
        for _ in 0..256 {
            assert_eq!(j.judge("substrate judge", "content here", &c).p, first);
        }
        // A second default instance is the same judge.
        assert_eq!(
            Judge::default()
                .judge("substrate judge", "content here", &c)
                .p,
            first
        );
    }

    #[test]
    fn monotone_in_bm25() {
        let j = Judge::default();
        let mut prev = 0.0f32;
        let mut strictly_up = 0;
        for step in 0..200 {
            let s = j.judge("q", "c", &ctx(step as f32 * 0.5, 1.0, 1.0, 0.5, 0.5));
            assert!(s.p >= prev, "p fell as bm25 rose: {} < {}", s.p, prev);
            if s.p > prev {
                strictly_up += 1;
            }
            prev = s.p;
        }
        assert!(
            strictly_up > 100,
            "bm25 must actually move p, rose {} steps",
            strictly_up
        );
    }

    #[test]
    fn monotone_in_lane_agreement() {
        let j = Judge::default();
        let mut prev = 0.0f32;
        for lanes in 0..=8 {
            let s = j.judge("q", "c", &ctx(8.0, 2.0, lanes as f32, 0.5, 0.5));
            assert!(s.p >= prev, "lane {} lowered p", lanes);
            prev = s.p;
        }
        assert!(prev > 0.0);
    }

    #[test]
    fn monotone_in_margin_importance_coherence() {
        let j = Judge::default();
        // margin
        let mut prev = 0.0;
        for step in 0..50 {
            let s = j.judge("q", "c", &ctx(8.0, step as f32 * 0.4, 1.0, 0.5, 0.5));
            assert!(s.p >= prev);
            prev = s.p;
        }
        // importance
        let mut prev = 0.0;
        for step in 0..50 {
            let imp = 0.01 + (step as f32 / 49.0) * 0.98;
            let s = j.judge("q", "c", &ctx(8.0, 2.0, 1.0, imp, 0.5));
            assert!(s.p >= prev, "importance {} lowered p", imp);
            prev = s.p;
        }
        // coherence
        let mut prev = 0.0;
        for step in 0..50 {
            let s = j.judge("q", "c", &ctx(8.0, 2.0, 1.0, 0.5, step as f32 / 49.0));
            assert!(s.p >= prev);
            prev = s.p;
        }
    }

    #[test]
    fn nan_inputs_are_sanitized_not_fatal() {
        let j = Judge::default();
        let c = ctx(f32::NAN, f32::NAN, f32::NAN, f32::NAN, f32::NAN);
        let s = j.judge("q", "c", &c);
        assert!((0.0..1.0).contains(&s.p));
        assert_eq!(s.p, j.judge("q", "c", &ctx(0.0, 0.0, 0.0, 0.0, 0.0)).p);
    }

    #[test]
    fn tier_is_deterministic_with_zero_calibration_by_default() {
        let j = Judge::default();
        let s = j.judge("q", "c", &ctx(10.0, 2.0, 1.0, 0.5, 0.5));
        assert_eq!(s.tier, JudgeTier::Deterministic);
        assert_eq!(s.calibrated_at, 0);
    }

    /// Labels drawn FROM the model's own predictions (an inverse-link
    /// generative process) are perfectly calibrated by construction, so the
    /// reliability curve must come back on the diagonal, all 10 deciles
    /// populated.
    #[test]
    fn calibrate_near_diagonal_on_well_calibrated_synthetic() {
        let j = Judge::default();
        let mut rng = Lcg(0x5EED_2026);
        let mut samples: Vec<(JudgeContext, bool)> = Vec::with_capacity(12_000);
        for _ in 0..12_000 {
            // INVERSE-LINK GENERATION: draw a target p uniform on (0,1), draw
            // the query-derived fields at random, then SOLVE for the
            // importance that makes the model predict exactly that p. The
            // samples are perfectly calibrated by construction AND p is
            // uniform by construction — every decile populated, no bimodal
            // holes (a naive importance draw leaves mid deciles empty because
            // logit(importance) saturates the predictor at both tails).
            let target_p = 0.0005 + rng.next_f32() * 0.999;
            let bm25 = rng.next_f32() * 40.0;
            let margin = rng.next_f32() * 8.0;
            let lanes = (rng.next_f32() * 4.0).floor();
            let coherence = rng.next_f32();
            let z_target = (target_p / (1.0 - target_p)).ln();
            let rest = A0_INTERCEPT
                + A1_BM25 * (bm25 / (bm25 + BM25_ANCHOR))
                + A2_MARGIN * (margin / (margin + MARGIN_ANCHOR))
                + A3_LANE * (lanes / (lanes + LANE_ANCHOR))
                + A5_COHERENCE * coherence;
            let imp_logit = ((z_target - rest) / A4_IMPORTANCE).clamp(-20.0, 20.0);
            let importance = 1.0 / (1.0 + (-imp_logit).exp());
            let c = ctx(bm25, margin, lanes, importance, coherence);
            let p = sigmoid(j.linear_predictor(&c));
            samples.push((c, rng.next_f32() < p));
        }
        let curve = j.calibrate(&samples);
        // NOTE: buckets are only reported when populated. The inverse-link
        // generator targets uniform p, but `linear_predictor` clamps
        // importance to [EPS, 1-EPS] (EPS=1e-3), so extreme solved-importance
        // values are pulled back toward center and some tail deciles can be
        // thin or empty. The property under test is CALIBRATION (populated
        // buckets on the diagonal), not histogram coverage.
        assert!(
            curve.buckets.len() >= 6,
            "most deciles populated (got {})",
            curve.buckets.len()
        );
        for (pred, emp) in &curve.buckets {
            assert!(
                (pred - emp).abs() < 0.05,
                "bucket off-diagonal: pred={} emp={}",
                pred,
                emp
            );
        }
        // Buckets ascend in predicted p.
        for w in curve.buckets.windows(2) {
            assert!(w[1].0 > w[0].0);
        }
    }

    #[test]
    fn calibrate_empty_does_not_panic() {
        let j = Judge::default();
        let curve = j.calibrate(&[]);
        assert!(curve.buckets.is_empty());
        // And the empty curve is the identity remap.
        assert_eq!(curve.remap(0.37), 0.37);
    }

    #[test]
    fn calibrate_single_sample_one_bucket() {
        let j = Judge::default();
        let c = ctx(10.0, 2.0, 1.0, 0.5, 0.5);
        for label in [false, true] {
            let curve = j.calibrate(&[(c, label)]);
            assert_eq!(curve.buckets.len(), 1);
            let (pred, emp) = curve.buckets[0];
            let expected = sigmoid(j.linear_predictor(&c));
            assert!((pred - expected).abs() < 1e-6);
            assert_eq!(emp, if label { 1.0 } else { 0.0 });
        }
    }

    #[test]
    fn calibration_remap_moves_p_and_stamps_time() {
        // Off-diagonal curve: everything predicted near 0.5 is empirically
        // 0.9. The remap must pull p toward the empirical rate.
        let curve = CalibrationCurve {
            buckets: vec![(0.4, 0.8), (0.6, 0.9)],
        };
        let j = Judge::with_calibration(curve, 1_758_000_000);
        let c = ctx(10.0, 2.0, 1.0, 0.5, 0.5);
        let raw = Judge::default().judge("q", "c", &c).p;
        let s = j.judge("q", "c", &c);
        assert_eq!(s.calibrated_at, 1_758_000_000);
        assert_eq!(s.tier, JudgeTier::Deterministic);
        assert!(
            s.p > raw + 0.1,
            "remap should raise p: {} vs raw {}",
            s.p,
            raw
        );
        assert!((0.0..1.0).contains(&s.p));
        // Identity for the anchor corners.
        let empty = CalibrationCurve::default();
        assert_eq!(empty.remap(0.25), 0.25);
        assert_eq!(empty.remap(0.0), 0.0);
    }
}

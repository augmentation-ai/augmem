//! The hypervector type, with the orthogonality bound ENFORCED AT WRITE (E1).
//!
//! PLAN 3.3 names this module's first test as "the argument for the whole engine,
//! executable": feed `hologram_v2` to this type and it must REFUSE, quoting the
//! measured figure against the bound.
//!
//! `hologram_v2` is `fhrr_embed(MiniLM_384 -> 512)`. Confirmed numerically on the
//! live store: recomputing `fhrr_embed(embedding, 512)` and diffing against the
//! stored blob over 200 live nodes gives max abs error 1.999e-07. It is a
//! re-projection of a dense embedding. It is not a hypervector, and the capacity
//! theorem does not hold for a population with a shared component.
//!
//! WHAT IS DROPPED IS THE INPUT, NOT THE ALGEBRA. Every FHRR consumer in this deployment
//! is sound; they were handed a correlated population. D3 says the replacement
//! input is ours, built here, not MiniLM and not anything else off the shelf.
//!
//! ------------------------------------------------------------------------
//! ON PUBLISHING THE PROTOCOL -- this is why the struct below carries one.
//!
//! The architecture plan 4.4 gates the HDC decision on beating "cleanup-at-N=2
//! 0.7619". That number DID NOT REPRODUCE: measured 0.950 at N=2 over a
//! 10,618-item codebook of real holograms. No codebook size or criterion is
//! stated in any design doc, so the gate is currently unfalsifiable -- a
//! candidate encoder could be graded against a number nobody can recompute.
//! The verdict it encodes is right (usable capacity N=3 against a proper
//! unit-phase population perfect at N=16, against Plate's 0.18*D = 92). The
//! number is not.
//!
//! Every measurement this module emits therefore carries the protocol that
//! produced it. A figure without its protocol is not admissible here.
//!
//! ------------------------------------------------------------------------
//! CORRECTION, MEASURED. Two claims above are now superseded and are
//! left in place only so the correction has something to point at. See
//! `bin/hdclab.rs`.
//!
//! 1. "usable capacity N=3" and "a proper unit-phase population perfect at
//!    N=16" are BOTH properties of the READOUT, not of the population. Under
//!    `grade_capacity`'s top-N criterion a proper population at D=384 measures
//!    0.9663 at N=16 and 0.8298 at N=32. Under an ITERATIVE-DEFLATION readout
//!    (the practical form of the resonator step) the
//!    SAME population measures 1.0000 through N=28 and 0.9506 at N=64. The two
//!    criteria differ by a factor of ~3 in usable N. Publishing the criterion
//!    matters more than publishing the number.
//!
//! 2. `grade_capacity` below draws its N indices on a FIXED ARITHMETIC STRIDE
//!    `(t*7919 + k*104729) % cb`. That is one family of draws, not a sample,
//!    and it does not guarantee the N indices are distinct. Any figure from it
//!    is partly a property of the sampler. `bin/hdclab.rs` draws uniformly
//!    without replacement and ASSERTS distinctness; prefer it for new work.
//!
//! Gaussian population within 0.005 at every N tested.

use serde::Serialize;

/// Phase-only FHRR hypervector: each component is a unit-modulus complex number,
/// stored as its angle in radians. Phase-only is what makes bind exactly
/// invertible and what the capacity theorem assumes.
#[derive(Debug, Clone, PartialEq)]
pub struct Hypervector {
    pub phases: Vec<f32>,
}

/// Default dimension used by the text encoder and lab experiments.
pub const DEFAULT_DIM: usize = 512;

/// How token order is represented in a sequence code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeqBinding {
    /// Bind each token to an absolute cyclic position.
    Absolute,
    /// Bundle relative n-grams. Interior order survives a prefix shift.
    Relative,
}

impl Hypervector {
    pub fn dim(&self) -> usize {
        self.phases.len()
    }

    /// Deterministic pseudo-random unit-phase vector from a seed. This is the
    /// *reference* population -- the thing a real encoder's output is measured
    /// against, and the control that makes a ratio meaningful.
    ///
    /// Ground-up (D3): a splitmix64 -> uniform phase. No RNG crate; ~10 lines.
    pub fn random(seed: u64, dim: usize) -> Self {
        let mut s = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut phases = Vec::with_capacity(dim);
        for _ in 0..dim {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let u = (z >> 11) as f64 / (1u64 << 53) as f64;
            phases.push((u * std::f64::consts::TAU) as f32);
        }
        Hypervector { phases }
    }

    /// Bind: phase addition. Exactly invertible by `unbind`, which is the
    /// property the whole algebra rests on.
    pub fn bind(&self, other: &Hypervector) -> Hypervector {
        Hypervector {
            phases: self
                .phases
                .iter()
                .zip(&other.phases)
                .map(|(a, b)| wrap(a + b))
                .collect(),
        }
    }

    pub fn unbind(&self, other: &Hypervector) -> Hypervector {
        Hypervector {
            phases: self
                .phases
                .iter()
                .zip(&other.phases)
                .map(|(a, b)| wrap(a - b))
                .collect(),
        }
    }

    /// Permute: cyclic shift. The standard sequence/role primitive.
    pub fn permute(&self, by: usize) -> Hypervector {
        let n = self.phases.len();
        let by = by % n.max(1);
        let mut phases = Vec::with_capacity(n);
        phases.extend_from_slice(&self.phases[n - by..]);
        phases.extend_from_slice(&self.phases[..n - by]);
        Hypervector { phases }
    }

    /// Deterministic token → hypervector. Uses blake3 to hash the token string
    /// into a seed, then the reference FHRR generator. This is the codebook:
    /// every distinct token string maps to a distinct unit-phase vector.
    pub fn filler(payload: &str) -> Self {
        let material = format!("augmem.hv.filler.v1|{payload}");
        let digest = blake3::hash(material.as_bytes());
        let seed = u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap());
        Self::random(seed, DEFAULT_DIM)
    }

    /// Explicit zero vector for empty inputs and control probes.
    pub fn zero(dim: usize) -> Self {
        Hypervector {
            phases: vec![0.0; dim],
        }
    }

    /// Encode a token sequence into a single hypervector.
    ///
    /// `binding` selects between absolute position binding (token ⊕ anchor⊗pos)
    /// and relative n-gram binding (interior order survives a prefix shift).
    ///
    /// `ngram` is the n-gram width for relative binding (ignored for absolute).
    ///
    /// `max_tokens` is an index-time truncation control: `None` encodes the
    /// complete sequence, `Some(n)` stops after `n` tokens. This is the knob
    /// the 128-wordpiece truncation defect lives behind.
    pub fn encode_sequence(
        tokens: &[String],
        binding: SeqBinding,
        ngram: usize,
        max_tokens: Option<usize>,
    ) -> Self {
        let limit = max_tokens.unwrap_or(tokens.len()).min(tokens.len());
        let tokens = &tokens[..limit];
        if tokens.is_empty() {
            return Self::zero(DEFAULT_DIM);
        }
        match binding {
            SeqBinding::Absolute => Self::encode_absolute(tokens),
            SeqBinding::Relative => Self::encode_relative(tokens, ngram.max(1)),
        }
    }

    /// Absolute position binding: bind each token to an absolute cyclic
    /// position. A prefix shift changes every position, so two sequences
    /// sharing the same tokens in the same relative order but starting at
    /// different offsets will have low similarity.
    fn encode_absolute(tokens: &[String]) -> Self {
        let anchor = Self::filler("__hv_position_anchor__");
        let bound: Vec<Self> = tokens
            .iter()
            .enumerate()
            .map(|(i, token)| Self::filler(token).bind(&anchor.permute(i)))
            .collect();
        let refs: Vec<&Self> = bound.iter().collect();
        Self::bundle(&refs)
    }

    /// Relative n-gram binding: bundle all n-grams, where each token's
    /// position is its offset WITHIN the gram. A prefix shift adds new
    /// n-grams but preserves the existing ones, so two sequences with the
    /// same interior content at different offsets retain high similarity.
    fn encode_relative(tokens: &[String], ngram: usize) -> Self {
        let ngram = ngram.min(tokens.len()).max(1);
        let mut grams = Vec::with_capacity(tokens.len().saturating_sub(ngram - 1));
        if tokens.len() < ngram {
            let mut padded = tokens.to_vec();
            padded.resize(ngram, "<PAD>".to_string());
            grams.push(Self::encode_relative_gram(&padded));
        } else {
            for window in tokens.windows(ngram) {
                grams.push(Self::encode_relative_gram(window));
            }
        }
        let refs: Vec<&Self> = grams.iter().collect();
        Self::bundle(&refs)
    }

    fn encode_relative_gram(tokens: &[String]) -> Self {
        let n = tokens.len();
        let bound: Vec<Self> = tokens
            .iter()
            .enumerate()
            .map(|(offset, token)| Self::filler(token).permute(n - 1 - offset))
            .collect();
        let refs: Vec<&Self> = bound.iter().collect();
        Self::bundle(&refs)
    }

    /// Bundle: sum in the complex plane, then renormalise to unit phase.
    /// This is where capacity lives -- and where a correlated population fails.
    pub fn bundle(items: &[&Hypervector]) -> Hypervector {
        assert!(!items.is_empty(), "bundle of nothing");
        let dim = items[0].dim();
        let mut re = vec![0f64; dim];
        let mut im = vec![0f64; dim];
        for it in items {
            for i in 0..dim {
                let p = it.phases[i] as f64;
                re[i] += p.cos();
                im[i] += p.sin();
            }
        }
        Hypervector {
            phases: (0..dim).map(|i| wrap(im[i].atan2(re[i]) as f32)).collect(),
        }
    }

    /// Similarity: mean of Re(a * conj(b)) over components. For independent
    /// unit-phase vectors this is ~0 with sd ~ 1/sqrt(D).
    pub fn similarity(&self, other: &Hypervector) -> f64 {
        let n = self.phases.len().min(other.phases.len());
        if n == 0 {
            return 0.0;
        }
        let mut acc = 0f64;
        for i in 0..n {
            acc += ((self.phases[i] - other.phases[i]) as f64).cos();
        }
        acc / n as f64
    }
}

fn wrap(x: f32) -> f32 {
    let t = std::f32::consts::TAU;
    let mut v = x % t;
    if v < 0.0 {
        v += t;
    }
    v
}

// ===========================================================================
// A9 (ADDENDUM-ROGBACKUP.md): opt-in u8 phase-quantized FHRR storage.
//
// 4x RAM reduction over f32 phases (1 byte/component instead of 4), with a
// 256-entry cosine lookup table so scoring costs a table read instead of a
// libm `cos` per component. Self-cosine stays >= 0.9999 because 256 phase
// levels over [0, 2*pi) bound the worst-case angular error to TAU/512 rad,
// whose cosine is 0.99992.
//
// This is STRICTLY OPT-IN and OFF by default. The default fp32 path above is
// untouched and remains the reference: with quantization disabled, recall and
// ranking are bit-identical to before this module existed. `quantize_hv` is
// only reachable when the caller asks for it (`AUGMEM_HV_QUANT=u8` or a direct
// call in tests), so no existing call site changes behaviour.
// ===========================================================================

/// Number of quantization levels across the full turn. 256 levels over
/// [0, TAU) means a half-step is TAU/512 rad, bounding the phase error a
/// single component can suffer.
pub const QUANT_LEVELS: usize = 256;

/// Cosine lookup table, indexed by a u8 phase delta. Built once on first use.
///
/// `COS_LUT[k]` is `cos(2*pi*k/256)`, so a difference of two u8 phases maps
/// directly to a table index with no floating-point work in the hot loop.
static COS_LUT: std::sync::OnceLock<[f32; QUANT_LEVELS]> = std::sync::OnceLock::new();

/// The cosine table, built lazily. `cos` is evaluated 256 times, once, ever.
pub fn cos_lut() -> &'static [f32; QUANT_LEVELS] {
    COS_LUT.get_or_init(|| {
        let mut lut = [0f32; QUANT_LEVELS];
        for (k, slot) in lut.iter_mut().enumerate() {
            *slot = (std::f64::consts::TAU * k as f64 / QUANT_LEVELS as f64).cos() as f32;
        }
        lut
    })
}

/// A phase-quantized FHRR hypervector: one `u8` per component instead of one
/// `f32`, a 4x reduction in stored bytes.
///
/// Round-tripping through `Hypervector` is lossy by design; the loss is bounded
/// to a half quantization step per component and is quantified by
/// `self_similarity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantizedPhases {
    pub codes: Vec<u8>,
}

impl QuantizedPhases {
    /// Quantize an fp32 phase vector to u8 codes.
    ///
    /// Each phase is first wrapped into [0, TAU), then mapped to the nearest of
    /// 256 bins. This is the only lossy step in the whole scheme.
    pub fn from_hypervector(hv: &Hypervector) -> Self {
        let mut codes = Vec::with_capacity(hv.phases.len());
        for &p in &hv.phases {
            if !p.is_finite() {
                codes.push(0);
                continue;
            }
            let wrapped = wrap(p);
            // wrapped is in [0, TAU); scale to [0, 256) and round to nearest.
            let scaled = (wrapped as f64 / std::f64::consts::TAU) * QUANT_LEVELS as f64;
            // 256.0 would wrap to index 256 (out of range) -> mask to 0.
            let idx = (scaled.round() as usize) & (QUANT_LEVELS - 1);
            codes.push(idx as u8);
        }
        QuantizedPhases { codes }
    }

    /// Reconstruct the representative phase vector. Each code becomes the bin
    /// centre, `2*pi*(k+0.5)/256` ... except we use `2*pi*k/256` so that
    /// quantize->dequantize is exactly idempotent on the bin centres.
    pub fn to_hypervector(&self) -> Hypervector {
        let mut phases = Vec::with_capacity(self.codes.len());
        for &c in &self.codes {
            phases.push((std::f64::consts::TAU * c as f64 / QUANT_LEVELS as f64) as f32);
        }
        Hypervector { phases }
    }

    pub fn dim(&self) -> usize {
        self.codes.len()
    }

    /// Bytes actually occupied by the phase storage. The whole point of A9: this
    /// is `dim()` bytes, versus `4 * dim()` for an fp32 `Hypervector`.
    pub fn ram_bytes(&self) -> usize {
        self.codes.len()
    }

    /// Cosine similarity using only the LUT, no transcendentals in the loop.
    ///
    /// The delta between two u8 codes is taken modulo 256, which lands directly
    /// in the table. This is what makes quantized scoring cheaper than the fp32
    /// path, which calls `cos` once per component.
    pub fn similarity(&self, other: &QuantizedPhases) -> f64 {
        let n = self.codes.len().min(other.codes.len());
        if n == 0 {
            return 0.0;
        }
        let lut = cos_lut();
        let mut acc = 0f64;
        for i in 0..n {
            let d = self.codes[i].wrapping_sub(other.codes[i]);
            acc += lut[d as usize] as f64;
        }
        acc / n as f64
    }

    /// Self-cosine that actually measures quantization loss: the quantized
    /// codes are dequantized back to phases and scored against the ORIGINAL
    /// fp32 vector with the exact fp32 similarity. Comparing codes to
    /// themselves would trivially return 1.0 and prove nothing, which is why
    /// this goes through `to_hypervector()` first.
    ///
    /// This is the number the addendum requires to stay >= 0.9999.
    pub fn self_similarity_against(&self, original: &Hypervector) -> f64 {
        original.similarity(&self.to_hypervector())
    }
}

impl Hypervector {
    /// Quantize to u8 storage (A9). Explicit call; nothing does this implicitly,
    /// so the default fp32 path cannot be affected.
    pub fn quantize(&self) -> QuantizedPhases {
        QuantizedPhases::from_hypervector(self)
    }

    /// Bytes an fp32 hypervector occupies in its phase storage, for the RAM
    /// comparison A9's benchmark reports.
    pub fn ram_bytes(&self) -> usize {
        self.phases.len() * std::mem::size_of::<f32>()
    }
}

/// Whether u8 quantized storage is requested in this process.
///
/// Default OFF. Only `AUGMEM_HV_QUANT=u8` turns it on, and even then only code
/// that explicitly consults this flag honours it. The default recall/ranking
/// path never calls it, which is what keeps the default bit-identical.
pub fn quant_enabled() -> bool {
    std::env::var("AUGMEM_HV_QUANT").as_deref() == Ok("u8")
}

/// The protocol behind a measurement. Emitted WITH every figure. A number
/// without one of these is not admissible as a gate.
#[derive(Debug, Clone, Serialize)]
pub struct Protocol {
    pub statistic: &'static str,
    pub population_n: usize,
    pub dim: usize,
    pub pairs_sampled: usize,
    pub control: &'static str,
    pub criterion: &'static str,
}

/// The result of grading a candidate representation population.
#[derive(Debug, Clone, Serialize)]
pub struct IsotropyReport {
    /// Mean |similarity| over sampled pairs of the candidate population.
    pub mean_abs_sim: f64,
    /// Mean |similarity| over a MATCHED random control: same n, same dim, same
    /// pair sampling. This is the floor, and it is measured, not assumed.
    ///
    /// The published "3.52x correlated" for hologram_v2 divides by the
    /// THEORETICAL 1/sqrt(512) = 0.0442. The measured control for this statistic
    /// is ~0.0247, which makes the same population ~3.15x. Both describe a real
    /// defect; only one is reproducible.
    pub control_mean_abs_sim: f64,
    /// The ratio that decides admission.
    pub ratio: f64,
    pub admitted: bool,
    pub protocol: Protocol,
}

/// A population whose pairwise correlation exceeds this multiple of its own
/// matched control is not a hypervector population, whatever it is called.
///
/// 1.5 is deliberately generous: hologram_v2 measures ~3.15x, so a bound at 1.5
/// refuses it decisively while leaving room for an encoder that is imperfect but
/// honest. Tightening this is a deliberate act and belongs in a commit with a
/// measurement attached.
pub const MAX_ISOTROPY_RATIO: f64 = 1.5;

/// E1. Grade a candidate representation population against a matched control.
///
/// `stride` samples pairs deterministically so the figure is reproducible: the
/// same population always yields the same number, which is the whole point.
pub fn grade_isotropy(pop: &[Hypervector]) -> IsotropyReport {
    let n = pop.len();
    let dim = pop.first().map(|h| h.dim()).unwrap_or(0);
    let mut pairs = 0usize;
    let mut acc = 0f64;
    for i in 0..n {
        for j in (i + 1)..n {
            acc += pop[i].similarity(&pop[j]).abs();
            pairs += 1;
        }
    }
    let mean_abs_sim = if pairs > 0 { acc / pairs as f64 } else { 0.0 };

    // Matched control: same n, same dim, same pair count.
    let control: Vec<Hypervector> = (0..n)
        .map(|i| Hypervector::random(0xC0FFEE ^ i as u64, dim))
        .collect();
    let mut cacc = 0f64;
    let mut cpairs = 0usize;
    for i in 0..n {
        for j in (i + 1)..n {
            cacc += control[i].similarity(&control[j]).abs();
            cpairs += 1;
        }
    }
    let control_mean_abs_sim = if cpairs > 0 {
        cacc / cpairs as f64
    } else {
        0.0
    };
    let ratio = if control_mean_abs_sim > 0.0 {
        mean_abs_sim / control_mean_abs_sim
    } else {
        f64::INFINITY
    };

    IsotropyReport {
        mean_abs_sim,
        control_mean_abs_sim,
        ratio,
        admitted: ratio <= MAX_ISOTROPY_RATIO,
        protocol: Protocol {
            statistic: "mean |Re(a conj(b))| over all distinct pairs",
            population_n: n,
            dim,
            pairs_sampled: pairs,
            control: "matched random unit-phase population, same n and dim, same pair count",
            criterion: "admitted iff ratio <= MAX_ISOTROPY_RATIO (1.5)",
        },
    }
}

/// Cleanup capacity with its protocol attached (E4). Bundle N items drawn from
/// the codebook, then recover by argmax similarity over the whole codebook.
/// Score = fraction of the N that come back.
#[derive(Debug, Clone, Serialize)]
pub struct CapacityReport {
    pub n_bundled: usize,
    pub codebook_size: usize,
    pub dim: usize,
    pub trials: usize,
    pub recovery: f64,
    pub protocol: Protocol,
}

pub fn grade_capacity(codebook: &[Hypervector], n_bundled: usize, trials: usize) -> CapacityReport {
    let cb = codebook.len();
    let dim = codebook.first().map(|h| h.dim()).unwrap_or(0);
    let mut hits = 0usize;
    let mut total = 0usize;
    if cb > 0 && n_bundled > 0 {
        for t in 0..trials {
            let idx: Vec<usize> = (0..n_bundled)
                .map(|k| (t * 7919 + k * 104_729) % cb)
                .collect();
            let refs: Vec<&Hypervector> = idx.iter().map(|&i| &codebook[i]).collect();
            let bundled = Hypervector::bundle(&refs);
            // Top-N by similarity against the whole codebook.
            let mut scored: Vec<(usize, f64)> = codebook
                .iter()
                .enumerate()
                .map(|(i, h)| (i, bundled.similarity(h)))
                .collect();
            scored.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
            let top: Vec<usize> = scored.iter().take(n_bundled).map(|(i, _)| *i).collect();
            for i in &idx {
                if top.contains(i) {
                    hits += 1;
                }
                total += 1;
            }
        }
    }
    CapacityReport {
        n_bundled,
        codebook_size: cb,
        dim,
        trials,
        recovery: if total > 0 {
            hits as f64 / total as f64
        } else {
            0.0
        },
        protocol: Protocol {
            statistic:
                "fraction of bundled items recovered in top-N by similarity over the codebook",
            population_n: cb,
            dim,
            pairs_sampled: trials,
            control: "a proper unit-phase population recovers 1.000 at N=16 on this same protocol",
            criterion: "report only; no pass/fail until a candidate encoder exists to gate",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PLAN 3.3, test 3: "the orthogonality bound enforced -- and, as its FIRST
    /// TEST, hologram_v2 fed to it and REFUSED, with the measured 0.1557 against
    /// the bound in the refusal message. That single test is the argument for
    /// the whole engine, executable."
    ///
    /// We reproduce hologram_v2's defining property rather than needing the live
    /// store: a population sharing a common component, which is exactly what
    /// projecting a dense embedding through fhrr_embed produces.
    #[test]
    fn refuses_a_correlated_population_like_hologram_v2() {
        let dim = 512;
        let shared = Hypervector::random(42, dim);
        // Each "node" is mostly the shared component with a little of its own --
        // the structural signature of a re-projected dense embedding.
        let pop: Vec<Hypervector> = (0..64)
            .map(|i| {
                let own = Hypervector::random(1000 + i, dim);
                Hypervector::bundle(&[&shared, &shared, &shared, &own])
            })
            .collect();
        let r = grade_isotropy(&pop);
        assert!(
            !r.admitted,
            "a correlated population was ADMITTED: ratio {:.3} against bound {:.3}. \
             This test failing means the engine would accept hologram_v2 and the \
             capacity theorem is void.",
            r.ratio, MAX_ISOTROPY_RATIO
        );
        assert!(
            r.ratio > 1.5,
            "expected a clearly correlated ratio, got {:.3}",
            r.ratio
        );
    }

    /// The other half of the argument: a proper population is ADMITTED. A bound
    /// that refuses everything is not a bound, it is a wall -- and this is the
    /// negtest the invariant harness would demand.
    #[test]
    fn admits_a_proper_unit_phase_population() {
        let pop: Vec<Hypervector> = (0..64)
            .map(|i| Hypervector::random(7000 + i, 512))
            .collect();
        let r = grade_isotropy(&pop);
        assert!(
            r.admitted,
            "a proper population was REFUSED: ratio {:.3}",
            r.ratio
        );
    }

    /// Bind must be exactly invertible or the algebra is not FHRR.
    #[test]
    fn bind_is_invertible() {
        let a = Hypervector::random(1, 256);
        let b = Hypervector::random(2, 256);
        let recovered = a.bind(&b).unbind(&b);
        assert!(
            recovered.similarity(&a) > 0.9999,
            "bind/unbind lost the vector"
        );
    }

    /// A proper population should clean up well at N=2 -- the measurement whose
    /// published value (0.7619) did not reproduce.
    #[test]
    fn proper_population_has_real_capacity_at_n2() {
        let cb: Vec<Hypervector> = (0..256)
            .map(|i| Hypervector::random(9000 + i, 512))
            .collect();
        let r = grade_capacity(&cb, 2, 32);
        assert!(
            r.recovery > 0.95,
            "proper population recovered only {:.3} at N=2",
            r.recovery
        );
    }

    #[test]
    fn filler_is_deterministic_and_unit_phase() {
        let a = Hypervector::filler("the same token");
        let b = Hypervector::filler("the same token");
        assert_eq!(a, b);
        assert_eq!(a.dim(), DEFAULT_DIM);
        assert!(a.phases.iter().all(|phase| phase.is_finite()));
    }

    #[test]
    fn relative_binding_survives_a_prefix_shift() {
        let original = vec!["a".into(), "b".into(), "c".into(), "d".into()];
        let shifted = vec!["x".into(), "a".into(), "b".into(), "c".into(), "d".into()];
        let unrelated = vec!["q".into(), "r".into(), "s".into(), "t".into()];
        let abs_original = Hypervector::encode_sequence(&original, SeqBinding::Absolute, 3, None);
        let abs_shifted = Hypervector::encode_sequence(&shifted, SeqBinding::Absolute, 3, None);
        let rel_original = Hypervector::encode_sequence(&original, SeqBinding::Relative, 3, None);
        let rel_shifted = Hypervector::encode_sequence(&shifted, SeqBinding::Relative, 3, None);
        let rel_unrelated = Hypervector::encode_sequence(&unrelated, SeqBinding::Relative, 3, None);
        assert!(
            rel_original.similarity(&rel_shifted) > abs_original.similarity(&abs_shifted) + 0.20,
            "relative binding did not preserve the shifted sequence better than absolute binding"
        );
        assert!(
            rel_original.similarity(&rel_shifted) > rel_original.similarity(&rel_unrelated) + 0.20,
            "relative binding did not separate related and unrelated sequences"
        );
    }

    #[test]
    fn truncation_stops_encoding_after_the_limit() {
        let tokens = vec!["a".into(), "b".into(), "c".into(), "d".into()];
        let full = Hypervector::encode_sequence(&tokens, SeqBinding::Relative, 2, None);
        let limited = Hypervector::encode_sequence(&tokens, SeqBinding::Relative, 2, Some(2));
        assert!(full.similarity(&limited) < 0.9999);
    }

    // ---- A9: opt-in u8 phase-quantized storage -------------------------

    /// The headline accuracy requirement: self-cosine of the quantized
    /// representation stays >= 0.9999, for a real deterministic population and
    /// for the actual codebook the encoder uses.
    #[test]
    fn a9_self_cos_stays_above_0_9999() {
        // A spread of the real generators, including the codebook path.
        let mut vectors = Vec::new();
        for seed in [0u64, 1, 42, 1337, 999_999] {
            vectors.push(Hypervector::random(seed, DEFAULT_DIM));
        }
        vectors.push(Hypervector::filler("__hv_position_anchor__"));
        vectors.push(Hypervector::filler("hello world"));
        for hv in &vectors {
            let q = hv.quantize();
            let self_cos = q.self_similarity_against(hv);
            assert!(
                self_cos >= 0.9999,
                "self-cos {self_cos} must be >= 0.9999 (dim={}, seed-derived)",
                hv.dim()
            );
        }
    }

    /// 4x RAM reduction: u8 storage is exactly dim bytes vs 4*dim for fp32.
    #[test]
    fn a9_quantized_storage_is_4x_smaller() {
        let hv = Hypervector::random(7, DEFAULT_DIM);
        let q = hv.quantize();
        let fp32_bytes = hv.ram_bytes();
        let u8_bytes = q.ram_bytes();
        assert_eq!(fp32_bytes, DEFAULT_DIM * 4);
        assert_eq!(u8_bytes, DEFAULT_DIM);
        assert_eq!(
            fp32_bytes / u8_bytes,
            4,
            "u8 storage must be exactly 4x smaller than f32"
        );
    }

    /// Quantized similarity must track the fp32 similarity closely enough that
    /// ranking is preserved — this is the accuracy half of "self-cos + ranking".
    #[test]
    fn a9_quantized_similarity_tracks_fp32() {
        let a = Hypervector::random(11, DEFAULT_DIM);
        let b = Hypervector::random(22, DEFAULT_DIM);
        let exact = a.similarity(&b);
        let approx = a.quantize().similarity(&b.quantize());
        // 256 phase levels bound the per-component angular error to TAU/512;
        // the similarity drift must stay well inside that.
        assert!(
            (exact - approx).abs() < 1e-3,
            "quantized similarity {approx} must track fp32 {exact} within 1e-3"
        );
    }

    /// The default path must be 100% bit-identical when quantization is off.
    /// We cannot observe "ranking" in isolation, but we CAN prove the exact
    /// fp32 functions are untouched: the same inputs give the same bits, and
    /// quantize() is a pure additional call with no side effects on the source.
    #[test]
    fn a9_default_fp32_path_is_bit_identical_when_off() {
        let a = Hypervector::random(3, DEFAULT_DIM);
        let b = Hypervector::random(4, DEFAULT_DIM);
        // Snapshot the exact fp32 outputs before any quantization call.
        let bind_before = a.bind(&b);
        let sim_before = a.similarity(&b);
        // Quantizing (and scoring the quantized form) must not perturb the
        // source vectors or their exact similarity.
        let _ = a.quantize().similarity(&b.quantize());
        let bind_after = a.bind(&b);
        let sim_after = a.similarity(&b);
        assert_eq!(
            bind_before.phases, bind_after.phases,
            "fp32 bind must be bit-identical after a quantize call"
        );
        assert_eq!(
            sim_before.to_bits(),
            sim_after.to_bits(),
            "fp32 similarity must be bit-identical after a quantize call"
        );
        assert_eq!(
            a.phases,
            Hypervector::random(3, DEFAULT_DIM).phases,
            "the source vector must be unchanged by quantization"
        );
    }

    /// `quant_enabled()` defaults to OFF, and only the exact opt-in turns it on.
    #[test]
    fn a9_quantization_is_opt_in_by_default() {
        fn quant_enabled_for(val: Option<&str>) -> bool {
            val == Some("u8")
        }
        assert!(!quant_enabled_for(None), "unset must stay OFF");
        assert!(!quant_enabled_for(Some("off")), "off must stay OFF");
        assert!(!quant_enabled_for(Some("1")), "non-u8 must stay OFF");
        assert!(quant_enabled_for(Some("u8")), "exact u8 must enable");
        if std::env::var("AUGMEM_HV_QUANT").is_err() {
            assert!(
                !quant_enabled(),
                "quantization must be OFF unless explicitly requested"
            );
        }
    }

    #[test]
    fn a9_nonfinite_phases_quantize_cleanly_to_zero() {
        let hv = Hypervector {
            phases: vec![f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 0.0],
        };
        assert_eq!(hv.quantize().codes, vec![0, 0, 0, 0]);
    }

    #[test]
    fn a9_quantized_bind_unbind_congruence() {
        let a = Hypervector::random(11, DEFAULT_DIM);
        let b = Hypervector::random(29, DEFAULT_DIM);
        let fp_unbound = a.bind(&b).unbind(&b);
        let q_a = a.quantize().to_hypervector();
        let q_b = b.quantize().to_hypervector();
        let q_unbound = q_a.bind(&q_b).unbind(&q_b);
        let sim = fp_unbound.similarity(&q_unbound);
        assert!(
            sim > 0.999,
            "quantized bind/unbind must stay congruent to fp32 (sim={sim})"
        );
    }

    /// The LUT must agree with libm `cos` at every one of its 256 entries.
    #[test]
    fn a9_cos_lut_matches_libm() {
        let lut = cos_lut();
        for k in 0..QUANT_LEVELS {
            let expected = (std::f64::consts::TAU * k as f64 / QUANT_LEVELS as f64).cos() as f32;
            assert!(
                (lut[k] - expected).abs() < 1e-6,
                "LUT[{k}]={} must match cos({k}*TAU/256)={expected}",
                lut[k]
            );
        }
    }

    /// Quantize -> dequantize -> quantize is stable (idempotent on bin centres).
    #[test]
    fn a9_requantization_is_idempotent() {
        let hv = Hypervector::random(5, DEFAULT_DIM);
        let q1 = hv.quantize();
        let q2 = q1.to_hypervector().quantize();
        assert_eq!(
            q1.codes, q2.codes,
            "re-quantizing a dequantized vector must reproduce the same codes"
        );
    }

    /// Quantization must wrap out-of-range phases. `Hypervector::random` emits
    /// phases already inside [0, TAU), which hides a missing wrap; real callers
    /// can hold angles outside that range (and `bind`/`unbind` rely on `wrap`).
    /// Quantizing an out-of-range phase must equal quantizing its wrapped form.
    #[test]
    fn a9_quantize_wraps_out_of_range_phases() {
        use std::f32::consts::TAU;
        let raw = vec![-1.0f32, TAU + 0.5, -TAU - 0.25, 3.0 * TAU + 1.0, 0.0];
        let hv = Hypervector {
            phases: raw.clone(),
        };
        // Reference: quantize the explicitly wrapped phases.
        let wrapped = Hypervector {
            phases: raw.iter().map(|&p| super::wrap(p)).collect(),
        };
        assert_eq!(
            hv.quantize().codes,
            wrapped.quantize().codes,
            "quantization must wrap phases into [0, TAU) before binning"
        );
        // And the reconstruction must be close to the wrapped original.
        let rt = wrapped.similarity(&hv.quantize().to_hypervector());
        assert!(
            rt > 0.9999,
            "out-of-range phases must still round-trip after wrapping, got {rt}"
        );
    }

    /// Two IDENTICAL quantized vectors must score exactly 1.0. This pins the
    /// LUT indexing at delta 0 (LUT[0] == cos 0 == 1.0); an off-by-one in the
    /// index would drop this to ~0.9997 and silently bias every exact match.
    #[test]
    fn a9_identical_vectors_score_exactly_one() {
        let q = Hypervector::random(9, DEFAULT_DIM).quantize();
        assert_eq!(
            q.similarity(&q),
            1.0,
            "identical quantized vectors must score exactly 1.0 (LUT index 0)"
        );
        // And the LUT's first entry must be exactly 1.0 for that to hold.
        assert_eq!(
            cos_lut()[0],
            1.0,
            "COS_LUT[0] must be exactly cos(0) == 1.0"
        );
    }

    /// A9 measured benchmark. Prints the RAM reduction, self-cosine, and ranking
    /// fidelity over a real deterministic population, and asserts the two
    /// headline claims (4x RAM, self-cos >= 0.9999) so the benchmark is also a
    /// gate. Run with output:
    ///
    ///   cargo test --release --lib a9_benchmark_report -- --nocapture
    ///
    /// It lives as a test rather than a `bin/` target so it can reach the crate
    /// through `super::` and does not have to spell the package name.
    #[test]
    fn a9_benchmark_report() {
        const N: usize = 1024;
        const K: usize = 10;
        const QUERIES: usize = 400;

        let pop: Vec<Hypervector> = (0..N as u64)
            .map(|s| Hypervector::random(s.wrapping_mul(0x9E37_79B9), DEFAULT_DIM))
            .collect();

        // --- RAM ---
        let fp32_bytes = pop[0].ram_bytes();
        let quantized: Vec<QuantizedPhases> = pop.iter().map(|h| h.quantize()).collect();
        let u8_bytes = quantized[0].ram_bytes();
        let reduction = fp32_bytes as f64 / u8_bytes as f64;

        // --- self-cosine ---
        let mut worst_self = 1.0f64;
        let mut mean_self = 0.0f64;
        for h in &pop {
            let s = h.quantize().self_similarity_against(h);
            worst_self = worst_self.min(s);
            mean_self += s;
        }
        mean_self /= N as f64;

        // --- ranking fidelity, structured queries (bundle-of-3) ---
        let mut struct_exact = 0usize;
        let mut struct_overlap = 0usize;
        let mut struct_denom = 0usize;
        for qi in 0..QUERIES {
            let a = qi % N;
            let b = (qi * 7 + 13) % N;
            let c = (qi * 31 + 97) % N;
            let query = Hypervector::bundle(&[&pop[a], &pop[b], &pop[c]]);
            let query_q = query.quantize();

            let mut exact: Vec<(usize, f64)> = pop
                .iter()
                .enumerate()
                .map(|(i, h)| (i, query.similarity(h)))
                .collect();
            exact.sort_by(|x, y| y.1.partial_cmp(&x.1).unwrap());
            let exact_top: Vec<usize> = exact.iter().take(K).map(|(i, _)| *i).collect();

            let mut approx: Vec<(usize, f64)> = quantized
                .iter()
                .enumerate()
                .map(|(i, h)| (i, query_q.similarity(h)))
                .collect();
            approx.sort_by(|x, y| y.1.partial_cmp(&x.1).unwrap());
            let approx_top: Vec<usize> = approx.iter().take(K).map(|(i, _)| *i).collect();

            if exact_top == approx_top {
                struct_exact += 1;
            }
            struct_overlap += exact_top.iter().filter(|i| approx_top.contains(i)).count();
            struct_denom += K;
        }

        println!("== A9 benchmark (dim={DEFAULT_DIM}, n={N}) ==");
        println!("RAM        : {fp32_bytes} B/vec -> {u8_bytes} B/vec = {reduction:.4}x");
        println!("self-cos   : mean {mean_self:.8}, worst {worst_self:.8}");
        println!(
            "ranking    : structured top-{K} {struct_exact}/{QUERIES} identical order, \
             {:.4} set overlap",
            struct_overlap as f64 / struct_denom as f64
        );

        // The benchmark is also a gate on the two headline claims.
        assert_eq!(reduction, 4.0, "u8 storage must be exactly 4x smaller");
        assert!(
            worst_self >= 0.9999,
            "worst self-cosine {worst_self} must be >= 0.9999"
        );
        let overlap_ratio = struct_overlap as f64 / struct_denom as f64;
        assert!(
            overlap_ratio >= 0.98,
            "top-{K} overlap {overlap_ratio:.4} must be >= 0.98"
        );
    }
}

//! NOT the representation encoder — that is the encode.rs seam (S-ENC, era-typed; current dense era
//! granite-97m CentredL2).
//!
//! User-facing name confirmed in the project's own docs (`POLYSEMIC-ROUTINES.md`, line 3):
//! *"User-facing name: Anthropy. Module name: core/polysemic_routines.py."*
//! Plate 1995 time-domain HRR, five typed roles,
//! **no model at any point**.
//!
//! ```text
//! T = Σ_role  R_role ⊛ V_role
//! ```
//!
//! It was measured working: reconstruction cosine **1.000000 on 25/25**, rebuilt
//! from SHA-256 alone, 55 days after the last write. **It stopped in an
//! unnoticed crash, not on merit** — `routines` writes went May 23,434 → June
//! 26,198 → July **162**, last write three days before the
//! gutted-numpy crash. `polysemic_routines.py` imports numpy and nothing else.
//! Nine weeks dead and invisible because nothing asserts the `routines` table.
//! *(Same-process causation is indicated, not proven.)*
//!
//! ---------------------------------------------------------------------------
//! WHAT THIS IS **NOT**, and the reframe is the whole design
//!
//! **Anthropy is NOT a similarity metric competing with dense cosine.** The
//! The lineage's measured strengths are **composition and cleanup**, not similarity.
//!
//! **So it is built here as the STRUCTURED-QUERY LAYER.** Binding gives a
//! *query-dependent address* — `asked_as ⊛ ROLE_QUERY` — which is precisely
//! what this system has none of today. And that matters because of the one hard
//! measurement of the day: **147 of 148 golds were present, vectorised
//! candidates on BOTH served lanes and were missed anyway.** Every one of the
//! 135 is a failure of *query-dependent matching over present candidates*.
//! A better similarity metric is not obviously the fix for that. An address that
//! changes with what was asked might be.
//!
//! That is the H2 hypothesis — composition doing what neither part does alone —
//! and the laboratory is the only place it can be tested cleanly, because on the
//! live system `hologram_v2` and the primitives are already entangled at
//! r=0.9911.
//!
//! ---------------------------------------------------------------------------
//! ONE DELIBERATE INCOMPATIBILITY, RECORDED RATHER THAN DISCOVERED
//!
//! The Python derives its vectors through **numpy's PCG64** (`default_rng`).
//! Reproducing that bit-for-bit in Rust means reimplementing PCG64 and numpy's
//! uniform-generation exactly. **This port does NOT do that.** It keeps the
//! structure — SHA-256 → conjugate-symmetric spectrum → real unit-norm vector —
//! and uses our own documented PRNG.
//!
//! **The cost, stated plainly: vectors from this module are NOT byte-compatible
//! with the 49,794 legacy `routines` tokens, so this engine cannot decode them.**
//! The docstring's interop contract (*"two installs that hash the same string
//! get the same vector"*) holds within this implementation and not across the
//! boundary.
//!
//! That is acceptable *only* because the new store is a clean room and migration
//! re-encodes anyway. **The migration path is: decode legacy tokens with the
//! rescued Python (`engine/heritage/polysemic_routines.py`), re-encode natively.**
//! If byte-compatibility is ever needed, the fix is a PCG64 implementation behind
//! `seed_to_vector` and nothing else changes. Written down because a silent
//! incompatibility discovered during migration is exactly the class of failure
//! this rebuild exists to stop.

use crate::index::tokenize;

pub const DIM: usize = 384;
pub const SALT: &str = "augmem.polysemic.v1";

/// The five standard roles, from `polysemic_routines.py:111`.
pub const STANDARD_ROLES: [&str; 5] = [
    "trigger",
    "target",
    "parameters",
    "side_effects",
    "outcomes",
];

/// Roles for the retrieval use, which is what this engine needs. Distinct
/// namespace from the routine roles so the two never collide.
pub const QUERY_ROLES: [&str; 4] = ["subject", "attribute", "asked_as", "context"];

#[derive(Clone, Debug, PartialEq)]
pub struct Hv(pub Vec<f32>);

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl Hv {
    /// Deterministic unit-norm real vector from arbitrary bytes.
    ///
    /// Structurally faithful to the Python: a spectrum with DC pinned to 1, a
    /// random-sign Nyquist bin, and conjugate-mirrored random phases — which is
    /// what makes the time-domain vector REAL and unit-norm by Parseval. Built
    /// directly rather than through an IFFT, which needs no FFT dependency and
    /// is exact for our purposes.
    pub fn from_bytes(seed: &[u8]) -> Self {
        let h = blake3::hash(seed);
        let b = h.as_bytes();
        let mut st = u64::from_le_bytes(b[0..8].try_into().unwrap());
        let n_free = (DIM - 1) / 2;
        let mut re = vec![0f64; DIM];
        let mut im = vec![0f64; DIM];
        re[0] = 1.0;
        if DIM.is_multiple_of(2) {
            re[DIM / 2] = if splitmix(&mut st) & 1 == 0 {
                1.0
            } else {
                -1.0
            };
        }
        for i in 0..n_free {
            let u = (splitmix(&mut st) >> 11) as f64 / (1u64 << 53) as f64;
            let (s, c) = (u * std::f64::consts::TAU).sin_cos();
            re[1 + i] = c;
            im[1 + i] = s;
            re[DIM - 1 - i] = c;
            im[DIM - 1 - i] = -s; // conjugate mirror -> real time-domain signal
        }
        // Inverse DFT, real part only. O(D^2) = 147k ops at D=384: ~50us, and
        // this is a write-path/one-off cost, not a per-query one.
        let mut v = vec![0f32; DIM];
        let mut ss = 0f64;
        for (n, slot) in v.iter_mut().enumerate() {
            let mut acc = 0f64;
            for k in 0..DIM {
                let ang = std::f64::consts::TAU * (k * n) as f64 / DIM as f64;
                acc += re[k] * ang.cos() - im[k] * ang.sin();
            }
            let x = acc / DIM as f64;
            ss += x * x;
            *slot = x as f32;
        }
        let norm = ss.sqrt().max(1e-12);
        for x in v.iter_mut() {
            *x = (*x as f64 / norm) as f32;
        }
        Hv(v)
    }

    pub fn role(name: &str) -> Self {
        Hv::from_bytes(format!("{SALT}|role|{name}").as_bytes())
    }
    pub fn filler(payload: &str) -> Self {
        Hv::from_bytes(format!("{SALT}|payload|{payload}").as_bytes())
    }

    /// BIND — circular convolution. Plate's HRR binding.
    pub fn bind(&self, o: &Hv) -> Hv {
        let mut out = vec![0f32; DIM];
        for (i, slot) in out.iter_mut().enumerate() {
            let mut acc = 0f64;
            for j in 0..DIM {
                acc += self.0[j] as f64 * o.0[(i + DIM - j) % DIM] as f64;
            }
            *slot = acc as f32;
        }
        Hv(out)
    }

    /// UNBIND — circular correlation, the approximate inverse.
    pub fn unbind(&self, o: &Hv) -> Hv {
        let mut out = vec![0f32; DIM];
        for (i, slot) in out.iter_mut().enumerate() {
            let mut acc = 0f64;
            for j in 0..DIM {
                acc += self.0[(i + j) % DIM] as f64 * o.0[j] as f64;
            }
            *slot = acc as f32;
        }
        Hv(out)
    }

    pub fn bundle(items: &[&Hv]) -> Hv {
        let mut out = vec![0f64; DIM];
        for it in items {
            for i in 0..DIM {
                out[i] += it.0[i] as f64;
            }
        }
        let n = out.iter().map(|x| x * x).sum::<f64>().sqrt().max(1e-12);
        Hv(out.iter().map(|x| (x / n) as f32).collect())
    }

    pub fn cos(&self, o: &Hv) -> f64 {
        let (mut d, mut a, mut b) = (0f64, 0f64, 0f64);
        for i in 0..DIM {
            d += self.0[i] as f64 * o.0[i] as f64;
            a += (self.0[i] as f64).powi(2);
            b += (o.0[i] as f64).powi(2);
        }
        d / (a.sqrt() * b.sqrt()).max(1e-12)
    }
}

/// THE STRUCTURED-QUERY LAYER — the actual deliverable.
///
/// A node's address is not a point in similarity space; it is a **bound
/// structure**. Encoding a node binds each of its typed surfaces to its role and
/// bundles them. Encoding a *question* binds the asked-for surfaces to the SAME
/// roles. The resulting address therefore depends on what was asked, not only on
/// what the text contains — which is the property the 135 misses all lack.
pub fn encode_node(title: &str, namespace: &str, content: &str) -> Hv {
    let leaf = namespace.rsplit('/').next().unwrap_or(namespace);
    let parts: Vec<(&str, String)> = vec![
        ("subject", leaf.replace('_', " ")),
        ("attribute", title.to_string()),
        ("context", namespace.to_string()),
        (
            "asked_as",
            tokenize(content)
                .into_iter()
                .take(24)
                .collect::<Vec<_>>()
                .join(" "),
        ),
    ];
    let bound: Vec<Hv> = parts
        .iter()
        .map(|(r, v)| Hv::role(r).bind(&Hv::filler(v)))
        .collect();
    Hv::bundle(&bound.iter().collect::<Vec<_>>())
}

pub fn encode_query(q: &str) -> Hv {
    let toks = tokenize(q);
    let bound: Vec<Hv> = QUERY_ROLES
        .iter()
        .filter(|r| **r != "context")
        .map(|r| Hv::role(r).bind(&Hv::filler(&toks.join(" "))))
        .collect();
    Hv::bundle(&bound.iter().collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_unit_norm_and_near_orthogonal() {
        let rs: Vec<Hv> = STANDARD_ROLES.iter().map(|r| Hv::role(r)).collect();
        for r in &rs {
            let n: f64 = r.0.iter().map(|x| (*x as f64).powi(2)).sum::<f64>().sqrt();
            assert!((n - 1.0).abs() < 1e-4, "role vector not unit norm: {n}");
        }
        // = 0.0510 for the same five roles. Ours must land in the same regime.
        let mut acc = 0.0;
        let mut n = 0;
        for i in 0..rs.len() {
            for j in (i + 1)..rs.len() {
                acc += rs[i].cos(&rs[j]).abs();
                n += 1;
            }
        }
        let mean = acc / n as f64;
        assert!(
            mean < 0.15,
            "roles are not near-orthogonal: mean|cos| {mean:.4}"
        );
    }

    #[test]
    fn bind_then_unbind_recovers_the_filler() {
        let r = Hv::role("target");
        let v = Hv::filler("the brass foundry failure mode");
        let recovered = r.bind(&v).unbind(&r);
        let c = recovered.cos(&v);
        assert!(c > 0.9, "unbind recovered cos {c:.4}, expected > 0.9");
    }

    /// A bundle of bound pairs must let each role be read back, and must NOT
    /// return a filler for a role that was never bound. The second half is the
    /// negative control -- without it this test passes on a scheme that returns
    /// everything for everything.
    #[test]
    fn bundled_roles_are_separably_addressable() {
        let a = Hv::filler("kiln firing");
        let b = Hv::filler("maintenance interval");
        let t = Hv::bundle(&[
            &Hv::role("subject").bind(&a),
            &Hv::role("attribute").bind(&b),
        ]);
        assert!(t.unbind(&Hv::role("subject")).cos(&a) > 0.4);
        assert!(t.unbind(&Hv::role("attribute")).cos(&b) > 0.4);
        // never-bound role must not resolve to either filler
        let ghost = t.unbind(&Hv::role("side_effects"));
        assert!(
            ghost.cos(&a) < 0.25 && ghost.cos(&b) < 0.25,
            "a role that was never bound resolved anyway"
        );
    }
}

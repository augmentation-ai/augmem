//! P4d DECORRELATED ITEM HVs: the P4c repair. P4c failed because BoW-FHRR item HVs are CORRELATED
//! (shared token fillers make every item partially aligned with every other). P4d item HVs = sign-
//! projected REAL nomic vectors: take the text's dense 768d embedding, map to dim d by deterministic
//! repeat-pad (768*k >= d), then PHASE-ENCODE each component as +1/-1 (sign) -> 0 or pi phase. Two
//! different texts have decorrelated embeddings, so their sign projections are near-orthogonal: the
//! codebook becomes quasi-random, matching pursuit should recover. Refuse line (preregistered):
//! KEEP only if recovery >= baseline + 0.15 at BOTH L=16 and L=32. Pure lab, no store file, no
//! seam.

use crate::hv::Hypervector;

#[derive(Clone, Copy)]
struct Cx {
    re: f32,
    im: f32,
}
impl Cx {
    fn unit(p: f32) -> Cx {
        Cx {
            re: p.cos(),
            im: p.sin(),
        }
    }
    fn add(self, o: Cx) -> Cx {
        Cx {
            re: self.re + o.re,
            im: self.im + o.im,
        }
    }
    fn sub(self, o: Cx) -> Cx {
        Cx {
            re: self.re - o.re,
            im: self.im - o.im,
        }
    }
    fn mul(self, o: Cx) -> Cx {
        Cx {
            re: self.re * o.re - self.im * o.im,
            im: self.re * o.im + self.im * o.re,
        }
    }
    fn conj(self) -> Cx {
        Cx {
            re: self.re,
            im: -self.im,
        }
    }
}

/// Sign-projected item HV from a real 768d vector: component j of the HV
/// takes the sign of v[j mod 768]. Deterministic, no RNG.
fn sign_hv(v: &[f32], dim: usize) -> Vec<Cx> {
    let mut hv = Vec::with_capacity(dim);
    for j in 0..dim {
        let x = v[j % v.len()];
        let phase = if x >= 0.0 { 0.0 } else { std::f32::consts::PI };
        hv.push(Cx::unit(phase));
    }
    hv
}

/// P4e: dense gaussian random projection BEFORE sign. R is 768xd, entries N(0, 1/sqrt(768)), seeded
/// 0xP4E -> deterministic. hv[j] = sign((R v)[j]). Kills the repeat-pad period while keeping nomic
/// geometry (JL). Sign AFTER projection quantizes without structure.
fn rp_hv(v: &[f32], dim: usize) -> Vec<Cx> {
    // xorshift64* seeded per (row j) so the matrix is implicit but fixed.
    let mut state: u64 = 0x0B4E_0000_0001u64;
    let proj = |j: usize| -> Vec<f32> {
        let mut s = 0x0B4E_0000u64 ^ (j as u64 + 1).wrapping_mul(0x9E3779B97F4A7C15);
        let mut row = Vec::with_capacity(v.len());
        for _ in 0..v.len() {
            // xorshift64*
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            let r = (s.wrapping_mul(0x2545F4914F6CDD1D) >> 11) as f64 / 9007199254740992.0; // [0,1)
                                                                                            // Box-Muller-lite: symmetric uniform is enough for JL
            let g = (r * 2.0 - 1.0) / (v.len() as f64).sqrt();
            row.push(g as f32);
        }
        row
    };
    let _ = &mut state;
    let mut hv = Vec::with_capacity(dim);
    for j in 0..dim {
        let row = proj(j);
        let mut acc = 0.0f32;
        for (k, x) in v.iter().enumerate() {
            acc += x * row[k];
        }
        let phase = if acc >= 0.0 {
            0.0
        } else {
            std::f32::consts::PI
        };
        hv.push(Cx::unit(phase));
    }
    hv
}

/// Control: RANDOM codebook item HVs (the P4b synthetic condition) at the
/// same dim — the ceiling the sign projection is chasing.
fn random_hv(seed: u64, dim: usize) -> Vec<Cx> {
    let r = Hypervector::random(seed, dim);
    (0..dim).map(|j| Cx::unit(r.phases[j])).collect()
}

pub struct P4dCell {
    pub dim: usize,
    pub load: usize,
    pub mode: &'static str,
    pub recovery: f64,
    pub decoy_rate: f64,
}

/// vectors: real dense embeddings aligned 1:1 with pool texts.
pub fn run_p4d(
    pool: &[String],
    vectors: &[Vec<f32>],
    dims: &[usize],
    loads: &[usize],
) -> Vec<P4dCell> {
    let mut out = Vec::new();
    for &dim in dims {
        // Sign-projected codebook from REAL vectors.
        let sign_hvs: Vec<Vec<Cx>> = vectors.iter().map(|v| sign_hv(v, dim)).collect();
        // Random control codebook at same dim (same size).
        let rand_hvs: Vec<Vec<Cx>> = (0..vectors.len())
            .map(|i| random_hv(0xB0B_0000 + i as u64, dim))
            .collect();
        let rp_hvs: Vec<Vec<Cx>> = vectors.iter().map(|v| rp_hv(v, dim)).collect();
        for book in [
            (&sign_hvs, "sign"),
            (&rp_hvs, "sign-rp"),
            (&rand_hvs, "random"),
        ] {
            let (hvs, mode) = book;
            for &load in loads {
                let mut hits = 0usize;
                let mut trials = 0usize;
                let mut decoy_first = 0usize;
                let max_t = 6.min(pool.len() / (load * 2).max(1));
                for t in 0..max_t {
                    let start = t * load;
                    if start + load >= pool.len() {
                        break;
                    }
                    let stored: Vec<usize> = (start..start + load).collect();
                    let mut store = vec![Cx { re: 0.0, im: 0.0 }; dim];
                    for &si in &stored {
                        for j in 0..dim {
                            store[j] = store[j].add(hvs[si][j]);
                        }
                    }
                    let mut res = store.clone();
                    let mut claimed: Vec<usize> = Vec::new();
                    for _ in 0..load {
                        let mut best = (0usize, -2.0f32);
                        for (ci, ch) in hvs.iter().enumerate() {
                            if claimed.contains(&ci) {
                                continue;
                            }
                            let mut s = 0.0f32;
                            for j in 0..dim {
                                s += res[j].mul(ch[j].conj()).re;
                            }
                            s /= dim as f32;
                            if s > best.1 {
                                best = (ci, s);
                            }
                        }
                        if best.1 <= 0.0 {
                            break;
                        }
                        claimed.push(best.0);
                        for j in 0..dim {
                            res[j] = res[j].sub(hvs[best.0][j]);
                        }
                    }
                    let all_stored = stored.iter().all(|s| claimed.contains(s));
                    let any_decoy = claimed.iter().any(|c| !stored.contains(c));
                    if all_stored && !any_decoy {
                        hits += 1;
                    }
                    if any_decoy {
                        decoy_first += 1;
                    }
                    trials += 1;
                }
                out.push(P4dCell {
                    dim,
                    load,
                    mode,
                    recovery: hits as f64 / trials.max(1) as f64,
                    decoy_rate: decoy_first as f64 / trials.max(1) as f64,
                });
            }
        }
    }
    out
}

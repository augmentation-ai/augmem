//! P4 COMPLETION: the HDC amplification curve. Two decoder arms:
//!  - P4  single-shot: unbind role, top-1 match. Collapsed at L>=4 (dilution,
//!    weight 1/K vs noise 1/sqrt(d), crossover K~sqrt(d)) — dim-independent,
//!    exactly as measured. Kept as the honest baseline.
//!  - P4b iterative matching pursuit:
//!    complex-sum store; per role, greedily claim top-scoring filler, subtract
//!    its binding through the conjugate (the half-twist), re-read the residual.
//!    Sparse attention over role-filler bindings with a residual stream —
//!    RoPE's algebra, hard assignment. Falsifiable: if recovery still <0.5 at
//!    L=4 the binding op itself is the wall, not the decoder.
//! Pure lab: no store, no seam, no live writes.

use crate::hv::Hypervector;

const ROLES: usize = 4; // what / where / when / why — the "4D" axes
const CODEBOOK: usize = 512;

pub struct Cell {
    pub dim: usize,
    pub load: usize,
    pub recovery: f64,
    pub chance: f64,
}

/// One item = bundle of role⊛filler for ROLES roles. Deterministic per seed.
fn make_item(roles: &[Hypervector], cb: &[Hypervector], ids: &[usize; ROLES]) -> Hypervector {
    let binds: Vec<Hypervector> = (0..ROLES).map(|r| roles[r].bind(&cb[ids[r]])).collect();
    let refs: Vec<&Hypervector> = binds.iter().collect();
    Hypervector::bundle(&refs)
}

/// Single-shot decode: unbind each role, top-1 match against codebook.
fn recover(
    store: &Hypervector,
    roles: &[Hypervector],
    cb: &[Hypervector],
    ids: &[usize; ROLES],
) -> bool {
    for r in 0..ROLES {
        let un = store.unbind(&roles[r]);
        let mut best = (0usize, -2.0f64);
        for (i, h) in cb.iter().enumerate() {
            let s = un.similarity(h);
            if s > best.1 {
                best = (i, s);
            }
        }
        if best.0 != ids[r] {
            return false;
        }
    }
    true
}

// ===== complex helpers (Möbius: conj = half-twist, two twists = identity) =====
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

pub fn run(dims: &[usize], loads: &[usize], trials: usize) -> Vec<Cell> {
    let mut out = Vec::new();
    for &dim in dims {
        for &load in loads {
            let mut hits = 0usize;
            let mut total = 0usize;
            let mut chance_hits = 0usize;
            let mut chance_total = 0usize;
            for t in 0..trials {
                let base = (t as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((dim as u64) << 20);
                let cb: Vec<Hypervector> = (0..CODEBOOK)
                    .map(|i| Hypervector::random(base.wrapping_add(i as u64), dim))
                    .collect();
                let roles: Vec<Hypervector> = (0..ROLES)
                    .map(|r| Hypervector::random(base ^ 0xABCDEF01u64 ^ (r as u64), dim))
                    .collect();
                let mut items: Vec<[usize; ROLES]> = Vec::with_capacity(load);
                for k in 0..load {
                    let mut ids = [0usize; ROLES];
                    for r in 0..ROLES {
                        ids[r] = (base
                            .wrapping_mul((k + 1) as u64)
                            .wrapping_add((r * 131 + 7) as u64)
                            % CODEBOOK as u64) as usize;
                    }
                    items.push(ids);
                }
                let hvs: Vec<Hypervector> = items
                    .iter()
                    .map(|ids| make_item(&roles, &cb, ids))
                    .collect();
                let refs: Vec<&Hypervector> = hvs.iter().collect();
                let store = Hypervector::bundle(&refs);
                for ids in &items {
                    if recover(&store, &roles, &cb, ids) {
                        hits += 1;
                    }
                    total += 1;
                }
                let mut ghost = [0usize; ROLES];
                for r in 0..ROLES {
                    ghost[r] = (base.wrapping_mul(0xDEADBEEF).wrapping_add(r as u64)
                        % CODEBOOK as u64) as usize;
                }
                if recover(&store, &roles, &cb, &ghost) {
                    chance_hits += 1;
                }
                chance_total += 1;
            }
            out.push(Cell {
                dim,
                load,
                recovery: hits as f64 / total.max(1) as f64,
                chance: chance_hits as f64 / chance_total.max(1) as f64,
            });
        }
    }
    out
}

/// P4b: iterative matching-pursuit decode. Score filler f for role r against residual W: s = Re(
/// (1/d) Σ_j W_j · conj(e^{i(role_r+filler_f)}) ). Claim argmax, subtract its unit vector from the
/// residual, repeat — forward loop (claim) inside reverse loop (conjugate subtraction).
pub fn run_iter(dims: &[usize], loads: &[usize], trials: usize) -> Vec<Cell> {
    let mut out = Vec::new();
    for &dim in dims {
        for &load in loads {
            let mut hits = 0usize;
            let mut total = 0usize;
            let mut chance_hits = 0usize;
            let mut chance_total = 0usize;
            for t in 0..trials {
                let base = (t as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((dim as u64) << 20);
                let cbp: Vec<Vec<f32>> = (0..CODEBOOK)
                    .map(|i| Hypervector::random(base.wrapping_add(i as u64), dim).phases)
                    .collect();
                let rp: Vec<Vec<f32>> = (0..ROLES)
                    .map(|r| Hypervector::random(base ^ 0xABCDEF01u64 ^ (r as u64), dim).phases)
                    .collect();
                let mut items: Vec<[usize; ROLES]> = Vec::with_capacity(load);
                for k in 0..load {
                    let mut ids = [0usize; ROLES];
                    for r in 0..ROLES {
                        ids[r] = (base
                            .wrapping_mul((k + 1) as u64)
                            .wrapping_add((r * 131 + 7) as u64)
                            % CODEBOOK as u64) as usize;
                    }
                    items.push(ids);
                }
                // Complex-sum store: unit vectors of (role+filler) phases.
                let mut acc: Vec<Cx> = vec![Cx { re: 0.0, im: 0.0 }; dim];
                for ids in &items {
                    for r in 0..ROLES {
                        for j in 0..dim {
                            let ph = rp[r][j] + cbp[ids[r]][j];
                            acc[j] = acc[j].add(Cx::unit(ph));
                            let _ = ph;
                        }
                    }
                }
                // Iterative decode: per role, claim up to `load` fillers.
                let mut claimed: Vec<Vec<usize>> = vec![Vec::new(); ROLES];
                let mut res = acc.clone();
                for r in 0..ROLES {
                    for _ in 0..load {
                        let mut best = (0usize, -2.0f32);
                        for (fi, fp) in cbp.iter().enumerate() {
                            if claimed[r].contains(&fi) {
                                continue;
                            }
                            let mut s = 0.0f32;
                            for j in 0..dim {
                                let w = res[j];
                                let c = Cx::unit(rp[r][j] + fp[j]).conj();
                                s += w.mul(c).re;
                            }
                            s /= dim as f32;
                            if s > best.1 {
                                best = (fi, s);
                            }
                        }
                        if best.1 <= 0.0 {
                            break;
                        }
                        claimed[r].push(best.0);
                        for j in 0..dim {
                            let u = Cx::unit(rp[r][j] + cbp[best.0][j]);
                            res[j] = res[j].sub(u);
                        }
                    }
                }
                let rec = |ids: &[usize; ROLES]| (0..ROLES).all(|r| claimed[r].contains(&ids[r]));
                for ids in &items {
                    if rec(ids) {
                        hits += 1;
                    }
                    total += 1;
                }
                let mut ghost = [0usize; ROLES];
                for r in 0..ROLES {
                    ghost[r] = (base.wrapping_mul(0xDEADBEEF).wrapping_add(r as u64)
                        % CODEBOOK as u64) as usize;
                }
                if rec(&ghost) {
                    chance_hits += 1;
                }
                chance_total += 1;
            }
            out.push(Cell {
                dim,
                load,
                recovery: hits as f64 / total.max(1) as f64,
                chance: chance_hits as f64 / chance_total.max(1) as f64,
            });
        }
    }
    out
}

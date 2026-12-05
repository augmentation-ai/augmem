//! P4f ROLE-BINDING item HVs. item content HV = sign(nomic embedding) phases (correlation
//! irrelevant); role_i = random unitary phase vector seeded by candidate INDEX. stored = sum_k
//! bind(item_k, role_k) (elementwise complex mult). decode = matching pursuit: score store against
//! conj(bind(item_c,role_c)), claim max, subtract exactly, repeat. Two half-twists = identity.
//! Controls: random codebook (instrument), shuffled roles (structure).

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

/// Content phase vector from the real embedding: 0 or pi per component.
fn content_hv(v: &[f32], dim: usize) -> Vec<Cx> {
    (0..dim)
        .map(|j| {
            let x = v[j % v.len()];
            Cx::unit(if x >= 0.0 { 0.0 } else { std::f32::consts::PI })
        })
        .collect()
}

/// Random unitary role for candidate index i: uniform phases from a
/// deterministic xorshift stream seeded by (0x446F1285, i).
fn role_hv(i: u64, dim: usize) -> Vec<Cx> {
    let mut s = 0x446F_1285u64 ^ i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (0..dim)
        .map(|_| {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            let u = (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64 / 9_007_199_254_740_992.0;
            Cx::unit((u * 2.0 * std::f64::consts::PI) as f32)
        })
        .collect()
}

/// bind = elementwise complex multiplication.
fn bind(a: &[Cx], b: &[Cx]) -> Vec<Cx> {
    a.iter().zip(b).map(|(x, y)| x.mul(*y)).collect()
}

pub struct RoleCell {
    pub dim: usize,
    pub load: usize,
    pub mode: &'static str, // roles | roles-shuffle | random
    pub recovery: f64,
    pub decoy_rate: f64,
}

pub fn run_roles(vectors: &[Vec<f32>], dims: &[usize], loads: &[usize]) -> Vec<RoleCell> {
    let n = vectors.len();
    let mut out = Vec::new();
    // shuffled role assignment: candidate c uses role pi(c) with a fixed
    // permutation (seeded Fisher-Yates over 0..n).
    let mut perm: Vec<u64> = (0..n as u64).collect();
    {
        let mut s = 0x5A17_6666u64;
        for k in (1..perm.len()).rev() {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            let j = (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as usize % (k + 1);
            perm.swap(k, j);
        }
    }
    for &dim in dims {
        let contents: Vec<Vec<Cx>> = vectors.iter().map(|v| content_hv(v, dim)).collect();
        // random-codebook control at same dim (instrument check)
        let randbook: Vec<Vec<Cx>> = (0..n)
            .map(|i| role_hv(0xDEAD_0000u64 + i as u64, dim))
            .collect();
        for (book, mode) in [
            (&contents, "roles"),
            (&contents, "roles-shuffle"),
            (&randbook, "random"),
        ] {
            for &load in loads {
                let mut hits = 0usize;
                let mut trials = 0usize;
                let mut decoy_first = 0usize;
                let max_t = 6.min(n / (load * 2).max(1));
                for t in 0..max_t {
                    let start = t * load;
                    if start + load >= n {
                        break;
                    }
                    let stored: Vec<usize> = (start..start + load).collect();
                    // build bound codebook entries ONCE per (dim, mode)
                    let bound: Vec<Vec<Cx>> = (0..n)
                        .map(|c| {
                            let role = match mode {
                                "roles-shuffle" => perm[c],
                                _ => c as u64,
                            };
                            bind(&book[c], &role_hv(role, dim))
                        })
                        .collect();
                    let mut store = vec![Cx { re: 0.0, im: 0.0 }; dim];
                    for &si in &stored {
                        for j in 0..dim {
                            store[j] = store[j].add(bound[si][j]);
                        }
                    }
                    let mut res = store.clone();
                    let mut claimed: Vec<usize> = Vec::new();
                    for _ in 0..load {
                        let mut best = (0usize, -2.0f32);
                        for (ci, ch) in bound.iter().enumerate() {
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
                            res[j] = res[j].sub(bound[best.0][j]);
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
                out.push(RoleCell {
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

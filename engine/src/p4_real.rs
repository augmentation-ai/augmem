//! P4c REAL-CONTENT DECODE: does the matching-pursuit amplification hold on REAL text, not a
//! synthetic codebook? Items = real LoCoMo conversation turns encoded as bag-of-words FHRR (blake3
//! token fillers bundled). Store = complex-sum of L item HVs. Decode = iterative membership
//! recovery: score every candidate item in a pool of ~5000 real turns, claim the max, subtract
//! through the conjugate, repeat. Recovery = all L stored items claimed before any decoy. Pure lab,
//! no store file, no seam.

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

fn tokens(t: &str) -> Vec<String> {
    t.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty() && s.len() > 1)
        .map(|s| s.to_string())
        .collect()
}

/// Bag-of-words FHRR item: bundle (complex sum) of token fillers.
fn item_hv(text: &str, dim: usize) -> Vec<Cx> {
    let mut acc = vec![Cx { re: 0.0, im: 0.0 }; dim];
    for tk in tokens(text) {
        let _f = Hypervector::filler(&tk);
        // Hypervector::filler is dim-generic? No: it hashes to phases of the
        // DEFAULT length — build phases at our dim by re-seeding per token.
        let seed = blake3_seed(&tk);
        let hv = Hypervector::random(seed, dim);
        for j in 0..dim {
            acc[j] = acc[j].add(Cx::unit(hv.phases[j]));
        }
    }
    acc
}

fn blake3_seed(tk: &str) -> u64 {
    let h = blake3::hash(tk.as_bytes());
    let b = h.as_bytes();
    u64::from_be_bytes(b[0..8].try_into().unwrap())
}

pub struct RealCell {
    pub dim: usize,
    pub load: usize,
    pub recovery: f64,
    pub decoy_rate: f64,
}

/// items: candidate pool of real texts (already trimmed). trial t uses items
/// [t*load .. t*load+load) as stored, the REST of the pool as decoys.
pub fn run_real(pool: &[String], dims: &[usize], loads: &[usize]) -> Vec<RealCell> {
    let mut out = Vec::new();
    for &dim in dims {
        // Precompute item HVs once per dim (expensive part).
        let hvs: Vec<Vec<Cx>> = pool.iter().map(|t| item_hv(t, dim)).collect();
        for &load in loads {
            let mut hits = 0usize;
            let mut trials = 0usize;
            let mut decoy_first = 0usize;
            // up to 6 non-overlapping trials
            let max_t = 6.min(pool.len() / (load * 2).max(1));
            for t in 0..max_t {
                let start = t * load;
                if start + load >= pool.len() {
                    break;
                }
                let stored: Vec<usize> = (start..start + load).collect();
                // complex-sum store
                let mut store = vec![Cx { re: 0.0, im: 0.0 }; dim];
                for &si in &stored {
                    for j in 0..dim {
                        store[j] = store[j].add(hvs[si][j]);
                    }
                }
                // iterative membership decode: claim `load` items from the pool
                let mut res = store.clone();
                let mut claimed: Vec<usize> = Vec::new();
                let _clean = true;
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
                // all stored claimed AND no decoy claimed?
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
            out.push(RealCell {
                dim,
                load,
                recovery: hits as f64 / trials.max(1) as f64,
                decoy_rate: decoy_first as f64 / trials.max(1) as f64,
            });
        }
    }
    out
}

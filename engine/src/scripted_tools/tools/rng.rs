//! Seeded generators. No clock, no OS entropy.
//! - `XorShift64`: the exact generator inside the oracle's `falsify` (seed 0x9E3779B97F4A7C15, shifts 13/7/17).
//! - `Mt19937`: CPython `random.Random(int)` compatible (`random()`), used by `ab_ci` and the shuffle control.

pub const FALSIFY_SEED: u64 = 0x9E37_79B9_7F4A_7C15;

#[derive(Clone, Debug)]
pub struct XorShift64(u64);
impl XorShift64 {
    pub fn new(seed: u64) -> XorShift64 {
        XorShift64(seed)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

const N: usize = 624;
const M: usize = 397;

#[derive(Clone, Debug)]
pub struct Mt19937 {
    mt: [u32; N],
    idx: usize,
}

impl Mt19937 {
    fn init_genrand(s: u32) -> Mt19937 {
        let mut mt = [0u32; N];
        mt[0] = s;
        for i in 1..N {
            mt[i] = 1812433253u32
                .wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30))
                .wrapping_add(i as u32);
        }
        Mt19937 { mt, idx: N }
    }

    fn init_by_array(key: &[u32]) -> Mt19937 {
        let mut g = Mt19937::init_genrand(19650218);
        let (mut i, mut j) = (1usize, 0usize);
        let klen = key.len();
        let mut k = if N > klen { N } else { klen };
        while k > 0 {
            let prev = g.mt[i - 1] ^ (g.mt[i - 1] >> 30);
            g.mt[i] = (g.mt[i] ^ prev.wrapping_mul(1664525u32))
                .wrapping_add(key[j])
                .wrapping_add(j as u32);
            i += 1;
            j += 1;
            if i >= N {
                g.mt[0] = g.mt[N - 1];
                i = 1;
            }
            if j >= klen {
                j = 0;
            }
            k -= 1;
        }
        k = N - 1;
        while k > 0 {
            let prev = g.mt[i - 1] ^ (g.mt[i - 1] >> 30);
            g.mt[i] = (g.mt[i] ^ prev.wrapping_mul(1566083941u32)).wrapping_sub(i as u32);
            i += 1;
            if i >= N {
                g.mt[0] = g.mt[N - 1];
                i = 1;
            }
            k -= 1;
        }
        g.mt[0] = 0x8000_0000;
        g
    }

    /// Same as CPython `random.Random(seed)` for a non-negative integer seed.
    pub fn from_python_seed(seed: u64) -> Mt19937 {
        let lo = (seed & 0xFFFF_FFFF) as u32;
        let hi = (seed >> 32) as u32;
        if hi == 0 {
            Mt19937::init_by_array(&[lo])
        } else {
            Mt19937::init_by_array(&[lo, hi])
        }
    }

    fn twist(&mut self) {
        const UPPER: u32 = 0x8000_0000;
        const LOWER: u32 = 0x7fff_ffff;
        const MAG: [u32; 2] = [0, 0x9908_b0df];
        for kk in 0..N {
            let y = (self.mt[kk] & UPPER) | (self.mt[(kk + 1) % N] & LOWER);
            self.mt[kk] = self.mt[(kk + M) % N] ^ (y >> 1) ^ MAG[(y & 1) as usize];
        }
        self.idx = 0;
    }

    pub fn next_u32(&mut self) -> u32 {
        if self.idx >= N {
            self.twist();
        }
        let mut y = self.mt[self.idx];
        self.idx += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^= y >> 18;
        y
    }

    /// `random()`: 53-bit float in [0,1).
    pub fn random(&mut self) -> f64 {
        let a = (self.next_u32() >> 5) as f64;
        let b = (self.next_u32() >> 6) as f64;
        (a * 67108864.0 + b) / 9007199254740992.0
    }

    /// Index used by `random.choices(population, k)` for one draw.
    pub fn choice_index(&mut self, n: usize) -> usize {
        (self.random() * n as f64).floor() as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_cpython_random_floats() {
        // random.Random(20261001): verified against CPython in build/mind-rs/src/rng.rs tests.
        let mut r = Mt19937::from_python_seed(20261001);
        assert_eq!(r.random(), 0.23749117047047563);
        assert_eq!(r.random(), 0.35985819132087815);
        assert_eq!(r.random(), 0.5290670810526342);
    }
    #[test]
    fn xorshift_is_deterministic() {
        let mut a = XorShift64::new(FALSIFY_SEED);
        let mut b = XorShift64::new(FALSIFY_SEED);
        assert_eq!(
            (0..5).map(|_| a.next()).collect::<Vec<_>>(),
            (0..5).map(|_| b.next()).collect::<Vec<_>>()
        );
    }
}

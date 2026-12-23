//! W5-P5 ANN DENSE LANE (MASTER-ARCHITECTURE "W5-P5 ANN dense lane + cold
//! start + config consolidation").
//!
//! An HNSW graph over binary16 copies of the index's dense vectors, built
//! OFF-THREAD after the startup index lands, persisted to a sidecar keyed by
//! (era, store_stamp) so a restart loads it instead of rebuilding.
//!
//! CONTRACT
//!   * `SUBSTRATE_ANN` unset/0 (DEFAULT): nothing here runs. `Index::
//!     semantic_query_parents` takes the exact scan, bit-identical to engine-r11.
//!   * `SUBSTRATE_ANN=1`: while the graph is building (or absent, or not
//!     compatible with the served index) the exact scan answers -- the
//!     fallback IS the old path. Once installed, the graph proposes a
//!     candidate set; every candidate is RE-SCORED EXACTLY against the index's
//!     own vectors (same f64 dot as the exact scan), plus every index row the
//!     graph does not cover (live appends after the build) is scanned exactly.
//!     So the returned scores are exact; only membership is approximate.
//!   * No dependency added (DEPENDENCY POLICY): ~600 lines, std only + blake3
//!     (already a dependency) for the sidecar checksum.
//!
//! Knobs (all optional): SUBSTRATE_ANN_M (32), SUBSTRATE_ANN_EF_CONSTRUCTION
//! (256), SUBSTRATE_ANN_EF (128, floor; the query uses max(EF, 2k+64)),
//! SUBSTRATE_ANN_EF_MAX (8192), SUBSTRATE_ANN_THREADS (4),
//! SUBSTRATE_ANN_DIR (sidecar dir), SUBSTRATE_ANN_REBUILD_UNCOVERED (50000).

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AO};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

pub const SIDECAR_MAGIC: &[u8; 8] = b"SUBANN01";
pub const SIDECAR_VERSION: u32 = 1;
const NONE: u32 = u32::MAX;

pub fn enabled() -> bool {
    static E: OnceLock<bool> = OnceLock::new();
    *E.get_or_init(|| {
        std::env::var("SUBSTRATE_ANN")
            .map(|v| v.trim() == "1")
            .unwrap_or(false)
    })
}

pub fn env_usize(k: &str, d: usize) -> usize {
    std::env::var(k)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(d)
}

#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub m: usize,
    pub ef_c: usize,
    pub ef_search: usize,
    pub ef_max: usize,
    pub threads: usize,
}

impl Params {
    pub fn from_env() -> Self {
        Params {
            m: env_usize("SUBSTRATE_ANN_M", 32).clamp(4, 64),
            ef_c: env_usize("SUBSTRATE_ANN_EF_CONSTRUCTION", 256).max(16),
            ef_search: env_usize("SUBSTRATE_ANN_EF", 128).max(16),
            ef_max: env_usize("SUBSTRATE_ANN_EF_MAX", 8192).max(64),
            threads: env_usize("SUBSTRATE_ANN_THREADS", 4).clamp(1, 32),
        }
    }
}

// ---------------------------------------------------------------------------
// binary16 arithmetic
// ---------------------------------------------------------------------------

/// Exact binary16 -> f32 for every finite input (normal AND subnormal): the
/// magnitude bits shifted into an f32 and rescaled by 2^112 is an exact power
/// of two scaling. Branch-free so the dot loop vectorises. (Inf/NaN never
/// occur in unit vectors; they decode to finite garbage, not a trap.)
#[inline(always)]
pub fn f16_decode(h: u16) -> f32 {
    let h = h as u32;
    let mag = f32::from_bits((h & 0x7fff) << 13) * f32::from_bits(0x7780_0000);
    f32::from_bits(mag.to_bits() | ((h & 0x8000) << 16))
}

#[inline]
pub fn dot_f32_f16(q: &[f32], row: &[u16]) -> f32 {
    const L: usize = 16;
    let n = q.len().min(row.len());
    let cut = n - n % L;
    let mut acc = [0f32; L];
    for (qa, ra) in q[..cut].chunks_exact(L).zip(row[..cut].chunks_exact(L)) {
        for l in 0..L {
            acc[l] += qa[l] * f16_decode(ra[l]);
        }
    }
    let mut s: f32 = acc.iter().sum();
    for j in cut..n {
        s += q[j] * f16_decode(row[j]);
    }
    s
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Cand {
    d: f32,
    i: u32,
}
impl Eq for Cand {}
impl Ord for Cand {
    fn cmp(&self, o: &Self) -> Ordering {
        self.d.total_cmp(&o.d).then(self.i.cmp(&o.i))
    }
}
impl PartialOrd for Cand {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

struct Visited {
    mark: Vec<u32>,
    gen: u32,
}
impl Visited {
    fn new(n: usize) -> Self {
        Visited {
            mark: vec![0; n],
            gen: 0,
        }
    }
    fn reset(&mut self) {
        self.gen = self.gen.wrapping_add(1);
        if self.gen == 0 {
            self.mark.iter_mut().for_each(|x| *x = 0);
            self.gen = 1;
        }
    }
    #[inline]
    fn insert(&mut self, i: u32) -> bool {
        let m = &mut self.mark[i as usize];
        if *m == self.gen {
            false
        } else {
            *m = self.gen;
            true
        }
    }
}

#[inline]
fn row(vecs: &[u16], dim: usize, i: u32) -> &[u16] {
    let s = i as usize * dim;
    &vecs[s..s + dim]
}

fn decode_row(vecs: &[u16], dim: usize, i: u32, out: &mut Vec<f32>) {
    out.clear();
    out.extend(row(vecs, dim, i).iter().map(|&h| f16_decode(h)));
}

/// Best-first search on one layer (HNSW Alg. 2). Returns up to `ef`
/// candidates sorted by ascending distance (1 - dot).
fn search_layer<F: Fn(u32, usize, &mut Vec<u32>)>(
    vecs: &[u16],
    dim: usize,
    q: &[f32],
    eps: &[Cand],
    ef: usize,
    layer: usize,
    nb: &F,
    vis: &mut Visited,
) -> Vec<Cand> {
    vis.reset();
    let mut cand: BinaryHeap<Reverse<Cand>> = BinaryHeap::new();
    let mut w: BinaryHeap<Cand> = BinaryHeap::new();
    for &e in eps {
        if vis.insert(e.i) {
            cand.push(Reverse(e));
            w.push(e);
        }
    }
    while w.len() > ef {
        w.pop();
    }
    let mut buf: Vec<u32> = Vec::with_capacity(64);
    while let Some(Reverse(c)) = cand.pop() {
        if let Some(worst) = w.peek() {
            if c.d > worst.d && w.len() >= ef {
                break;
            }
        }
        buf.clear();
        nb(c.i, layer, &mut buf);
        for &e in &buf {
            if e == NONE || !vis.insert(e) {
                continue;
            }
            let d = 1.0 - dot_f32_f16(q, row(vecs, dim, e));
            if w.len() < ef || d < w.peek().map(|x| x.d).unwrap_or(f32::INFINITY) {
                cand.push(Reverse(Cand { d, i: e }));
                w.push(Cand { d, i: e });
                if w.len() > ef {
                    w.pop();
                }
            }
        }
    }
    let mut v = w.into_vec();
    v.sort();
    v
}

/// Neighbour-selection heuristic (HNSW Alg. 4, hnswlib form): keep a candidate
/// only if it is closer to the base than to every neighbour already kept.
/// `keep_pruned` (hnswlib keepPrunedConnections) refills the remaining slots
/// with the nearest rejected candidates -- used when SHRINKING an existing
/// list, where dropping edges is what strands nodes.
fn select_heuristic(
    vecs: &[u16],
    dim: usize,
    sorted: &[Cand],
    m: usize,
    scratch: &mut Vec<f32>,
    keep_pruned: bool,
) -> Vec<u32> {
    if sorted.len() <= m {
        return sorted.iter().map(|c| c.i).collect();
    }
    let mut kept: Vec<u32> = Vec::with_capacity(m);
    let mut pruned: Vec<u32> = Vec::new();
    for c in sorted {
        if kept.len() >= m {
            break;
        }
        decode_row(vecs, dim, c.i, scratch);
        let good = kept
            .iter()
            .all(|&r| 1.0 - dot_f32_f16(scratch, row(vecs, dim, r)) >= c.d);
        if good {
            kept.push(c.i);
        } else {
            pruned.push(c.i);
        }
    }
    if keep_pruned {
        for x in pruned {
            if kept.len() >= m {
                break;
            }
            kept.push(x);
        }
    }
    kept
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Deterministic level from the node id (not from insertion order), so the
/// level structure is reproducible across builds.
fn level_for(id: u64, m: usize) -> u8 {
    if m <= 1 {
        return 0;
    }
    let u = ((splitmix64(id ^ 0x5eed_a11a_0000_0005) >> 11) as f64 + 1.0) / (1u64 << 53) as f64;
    let ml = 1.0 / (m as f64).ln();
    ((-u.ln() * ml).floor() as i64).clamp(0, 15) as u8
}

// ---------------------------------------------------------------------------
// The frozen graph
// ---------------------------------------------------------------------------

pub struct Hnsw {
    pub dim: usize,
    pub n: usize,
    pub m: usize,
    pub m0: usize,
    pub ef_c: usize,
    pub era: [u8; 8],
    pub stamp: u64,
    pub build_ms: u64,
    pub threads: usize,
    /// Index row id per graph position.
    pub ids: Vec<u64>,
    /// n * dim binary16.
    pub vecs: Vec<u16>,
    levels: Vec<u8>,
    /// n * m0, NONE-padded.
    layer0: Vec<u32>,
    /// upper[i][l-1] = neighbours of i on layer l (1..=levels[i]).
    upper: Vec<Vec<Vec<u32>>>,
    entry: u32,
    max_level: u8,
    pool: Mutex<Vec<Visited>>,
    /// Layer-0 nodes unreachable from the entry before / after repair.
    pub unreachable_before: usize,
    pub unreachable_after: usize,
}

impl Hnsw {
    fn reachable0(&self) -> Vec<bool> {
        let mut seen = vec![false; self.n];
        if self.n == 0 {
            return seen;
        }
        let mut stack = vec![self.entry];
        seen[self.entry as usize] = true;
        while let Some(i) = stack.pop() {
            let s = i as usize * self.m0;
            for &x in &self.layer0[s..s + self.m0] {
                if x != NONE && !seen[x as usize] {
                    seen[x as usize] = true;
                    stack.push(x);
                }
            }
        }
        seen
    }

    /// Connectivity repair: every layer-0 node unreachable from the entry is
    /// linked FROM its nearest reachable node (free slot, else replacing that
    /// node's farthest neighbour). Repeated until all reachable or 6 rounds.
    fn repair(&mut self) {
        let mut q: Vec<f32> = Vec::with_capacity(self.dim);
        let mut scratch: Vec<f32> = Vec::with_capacity(self.dim);
        for round in 0..6 {
            let reach = self.reachable0();
            let un: Vec<u32> = (0..self.n as u32).filter(|&i| !reach[i as usize]).collect();
            if round == 0 {
                self.unreachable_before = un.len();
            }
            self.unreachable_after = un.len();
            if un.is_empty() {
                return;
            }
            for &u in &un {
                decode_row(&self.vecs, self.dim, u, &mut q);
                let cands = self.search(&q, 48);
                let Some(&c) = cands.iter().find(|&&c| c != u && reach[c as usize]) else {
                    continue;
                };
                let s = c as usize * self.m0;
                if self.layer0[s..s + self.m0].contains(&u) {
                    continue;
                }
                if let Some(j) = self.layer0[s..s + self.m0].iter().position(|&x| x == NONE) {
                    self.layer0[s + j] = u;
                } else {
                    decode_row(&self.vecs, self.dim, c, &mut scratch);
                    let mut worst = (0usize, f32::NEG_INFINITY);
                    for (j, &x) in self.layer0[s..s + self.m0].iter().enumerate() {
                        let d = 1.0 - dot_f32_f16(&scratch, row(&self.vecs, self.dim, x));
                        if d > worst.1 {
                            worst = (j, d);
                        }
                    }
                    self.layer0[s + worst.0] = u;
                }
            }
        }
        self.unreachable_after = self.reachable0().iter().filter(|&&r| !r).count();
    }

    pub fn bytes(&self) -> u64 {
        let up: usize = self
            .upper
            .iter()
            .map(|l| l.iter().map(|x| x.len() * 4 + 24).sum::<usize>() + 24)
            .sum();
        (self.vecs.len() * 2 + self.ids.len() * 8 + self.levels.len() + self.layer0.len() * 4 + up)
            as u64
    }

    fn take_visited(&self) -> Visited {
        self.pool
            .lock()
            .ok()
            .and_then(|mut p| p.pop())
            .unwrap_or_else(|| Visited::new(self.n))
    }
    fn give_visited(&self, v: Visited) {
        if let Ok(mut p) = self.pool.lock() {
            if p.len() < 16 {
                p.push(v);
            }
        }
    }

    fn neighbours(&self, i: u32, l: usize, out: &mut Vec<u32>) {
        if l == 0 {
            let s = i as usize * self.m0;
            out.extend(
                self.layer0[s..s + self.m0]
                    .iter()
                    .copied()
                    .filter(|&x| x != NONE),
            );
        } else if let Some(v) = self.upper[i as usize].get(l - 1) {
            out.extend_from_slice(v);
        }
    }

    /// Up to `ef` graph positions, nearest first (approximate distance).
    pub fn search(&self, q: &[f32], ef: usize) -> Vec<u32> {
        if self.n == 0 {
            return Vec::new();
        }
        if q.len() != self.dim {
            return Vec::new();
        }
        let ef = ef.max(1);
        let mut vis = self.take_visited();
        let nb = |i: u32, l: usize, out: &mut Vec<u32>| self.neighbours(i, l, out);
        let e = self.entry;
        let mut cur = Cand {
            d: 1.0 - dot_f32_f16(q, row(&self.vecs, self.dim, e)),
            i: e,
        };
        for l in (1..=self.max_level as usize).rev() {
            let w = search_layer(&self.vecs, self.dim, q, &[cur], 1, l, &nb, &mut vis);
            if let Some(b) = w.first() {
                cur = *b;
            }
        }
        let w = search_layer(&self.vecs, self.dim, q, &[cur], ef, 0, &nb, &mut vis);
        self.give_visited(vis);
        w.into_iter().map(|c| c.i).collect()
    }

    /// Build over `ids`/`vecs` (n * dim binary16). Parallel insertion with
    /// per-node locks; `progress` counts inserted nodes.
    pub fn build(
        ids: Vec<u64>,
        vecs: Vec<u16>,
        dim: usize,
        p: Params,
        era: [u8; 8],
        stamp: u64,
        progress: &AtomicU64,
    ) -> Hnsw {
        let t0 = std::time::Instant::now();
        let n = ids.len();
        assert!(
            dim > 0 && vecs.len() == n * dim,
            "ann build: vecs {} != n {} * dim {}",
            vecs.len(),
            n,
            dim
        );
        let m = p.m;
        let m0 = 2 * m;
        let levels: Vec<u8> = ids.iter().map(|&id| level_for(id, m)).collect();
        let links: Vec<Mutex<Vec<Vec<u32>>>> = levels
            .iter()
            .map(|&l| Mutex::new(vec![Vec::new(); l as usize + 1]))
            .collect();
        let entry: RwLock<(u32, u8)> = RwLock::new((0, if n > 0 { levels[0] } else { 0 }));
        let next = AtomicU64::new(1);
        let threads = p.threads.min(n.max(1));
        let ef_c = p.ef_c;
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    let mut vis = Visited::new(n);
                    let mut q: Vec<f32> = Vec::with_capacity(dim);
                    let mut scratch: Vec<f32> = Vec::with_capacity(dim);
                    let nb = |i: u32, l: usize, out: &mut Vec<u32>| {
                        let g = links[i as usize].lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(v) = g.get(l) {
                            out.extend_from_slice(v);
                        }
                    };
                    loop {
                        let i = next.fetch_add(1, AO::Relaxed) as usize;
                        if i >= n {
                            break;
                        }
                        let iu = i as u32;
                        let lvl = levels[i];
                        decode_row(&vecs, dim, iu, &mut q);
                        let (ep, maxl) = *entry.read().unwrap_or_else(|e| e.into_inner());
                        let mut cur = Cand {
                            d: 1.0 - dot_f32_f16(&q, row(&vecs, dim, ep)),
                            i: ep,
                        };
                        let mut l = maxl as usize;
                        while l > lvl as usize {
                            let w = search_layer(&vecs, dim, &q, &[cur], 1, l, &nb, &mut vis);
                            if let Some(b) = w.first() {
                                cur = *b;
                            }
                            l -= 1;
                        }
                        let mut eps = vec![cur];
                        for l in (0..=(lvl.min(maxl) as usize)).rev() {
                            let w = search_layer(&vecs, dim, &q, &eps, ef_c, l, &nb, &mut vis);
                            let w: Vec<Cand> = w.into_iter().filter(|c| c.i != iu).collect();
                            let sel = select_heuristic(&vecs, dim, &w, m, &mut scratch, false);
                            let mmax = if l == 0 { m0 } else { m };
                            {
                                // MERGE, never overwrite: while this node was
                                // linking its upper layers, other threads may
                                // already have back-linked into this layer's
                                // list; overwriting dropped those edges and
                                // stranded nodes (2.2% unreachable measured).
                                let mut g = links[i].lock().unwrap_or_else(|e| e.into_inner());
                                let cur = &mut g[l];
                                for &x in &sel {
                                    if !cur.contains(&x) {
                                        cur.push(x);
                                    }
                                }
                                if cur.len() > mmax {
                                    let mut cs: Vec<Cand> = cur
                                        .iter()
                                        .map(|&x| Cand {
                                            d: 1.0 - dot_f32_f16(&q, row(&vecs, dim, x)),
                                            i: x,
                                        })
                                        .collect();
                                    cs.sort();
                                    let mut s2 = Vec::with_capacity(dim);
                                    *cur = select_heuristic(&vecs, dim, &cs, mmax, &mut s2, true);
                                }
                            }
                            for &nbr in &sel {
                                let mut g = links[nbr as usize]
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                let lst = &mut g[l];
                                if lst.contains(&iu) {
                                    continue;
                                }
                                if lst.len() < mmax {
                                    lst.push(iu);
                                } else {
                                    decode_row(&vecs, dim, nbr, &mut scratch);
                                    let mut cs: Vec<Cand> = lst
                                        .iter()
                                        .chain(std::iter::once(&iu))
                                        .map(|&x| Cand {
                                            d: 1.0 - dot_f32_f16(&scratch, row(&vecs, dim, x)),
                                            i: x,
                                        })
                                        .collect();
                                    cs.sort();
                                    let mut s2 = Vec::with_capacity(dim);
                                    *lst = select_heuristic(&vecs, dim, &cs, mmax, &mut s2, true);
                                }
                            }
                            if !w.is_empty() {
                                eps = w;
                            }
                        }
                        if lvl > maxl {
                            let mut e = entry.write().unwrap_or_else(|e| e.into_inner());
                            if lvl > e.1 {
                                *e = (iu, lvl);
                            }
                        }
                        progress.fetch_add(1, AO::Relaxed);
                    }
                });
            }
        });
        let (entry, max_level) = *entry.read().unwrap_or_else(|e| e.into_inner());
        let mut layer0 = vec![NONE; n * m0];
        let mut upper: Vec<Vec<Vec<u32>>> = Vec::with_capacity(n);
        for (i, lk) in links.into_iter().enumerate() {
            let mut lk = lk.into_inner().unwrap();
            let l0 = std::mem::take(&mut lk[0]);
            for (j, x) in l0.iter().take(m0).enumerate() {
                layer0[i * m0 + j] = *x;
            }
            if lk.len() > 1 {
                upper.push(
                    lk.into_iter()
                        .skip(1)
                        .map(|mut v| {
                            v.shrink_to_fit();
                            v
                        })
                        .collect(),
                );
            } else {
                upper.push(Vec::new());
            }
        }
        let mut h = Hnsw {
            dim,
            n,
            m,
            m0,
            ef_c,
            era,
            stamp,
            build_ms: 0,
            threads,
            ids,
            vecs,
            levels,
            layer0,
            upper,
            entry,
            max_level,
            pool: Mutex::new(Vec::new()),
            unreachable_before: 0,
            unreachable_after: 0,
        };
        h.repair();
        h.build_ms = t0.elapsed().as_millis() as u64;
        h
    }

    // -----------------------------------------------------------------------
    // Sidecar
    // -----------------------------------------------------------------------

    pub fn sidecar_name(era: &[u8; 8], stamp: u64) -> String {
        let e: String = era.iter().map(|b| format!("{b:02x}")).collect();
        format!("hnsw-{e}-{stamp:012}.bin")
    }

    /// Write `<dir>/hnsw-<era>-<stamp>.bin` atomically (tmp + rename). Layout:
    /// magic, version, era, stamp, dim, n, m, m0, ef_c, build_ms, entry,
    /// max_level, ids, levels, layer0, upper lists, vecs, blake3(all before).
    pub fn save(&self, dir: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        std::fs::create_dir_all(dir)?;
        let fin = dir.join(Self::sidecar_name(&self.era, self.stamp));
        let tmp = dir.join(format!(
            "{}.tmp-{}",
            Self::sidecar_name(&self.era, self.stamp),
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let f = opts.open(&tmp)?;
        if !f.metadata()?.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "hnsw tmp path is not a regular file",
            ));
        }
        let mut w = HashW {
            w: std::io::BufWriter::with_capacity(1 << 22, f),
            h: blake3::Hasher::new(),
        };
        w.put(SIDECAR_MAGIC)?;
        w.put(&SIDECAR_VERSION.to_le_bytes())?;
        w.put(&self.era)?;
        for v in [
            self.stamp,
            self.dim as u64,
            self.n as u64,
            self.m as u64,
            self.m0 as u64,
            self.ef_c as u64,
            self.build_ms,
        ] {
            w.put(&v.to_le_bytes())?;
        }
        w.put(&self.entry.to_le_bytes())?;
        w.put(&[self.max_level])?;
        let mut buf: Vec<u8> = Vec::with_capacity(1 << 22);
        for ch in self.ids.chunks(1 << 18) {
            buf.clear();
            ch.iter()
                .for_each(|x| buf.extend_from_slice(&x.to_le_bytes()));
            w.put(&buf)?;
        }
        w.put(&self.levels)?;
        for ch in self.layer0.chunks(1 << 20) {
            buf.clear();
            ch.iter()
                .for_each(|x| buf.extend_from_slice(&x.to_le_bytes()));
            w.put(&buf)?;
        }
        buf.clear();
        for (i, ls) in self.upper.iter().enumerate() {
            debug_assert_eq!(ls.len(), self.levels[i] as usize);
            for l in ls {
                buf.extend_from_slice(&(l.len() as u16).to_le_bytes());
                l.iter()
                    .for_each(|x| buf.extend_from_slice(&x.to_le_bytes()));
            }
            if buf.len() > (1 << 22) {
                w.put(&buf)?;
                buf.clear();
            }
        }
        w.put(&buf)?;
        for ch in self.vecs.chunks(1 << 21) {
            buf.clear();
            ch.iter()
                .for_each(|x| buf.extend_from_slice(&x.to_le_bytes()));
            w.put(&buf)?;
        }
        let digest = *w.h.finalize().as_bytes();
        w.w.write_all(&digest)?;
        let f = w.w.into_inner().map_err(|e| e.into_error())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &fin)?;
        Ok(fin)
    }

    pub fn load(path: &std::path::Path) -> Result<Hnsw, String> {
        let t0 = std::time::Instant::now();
        let f = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        let file_len = f
            .metadata()
            .map_err(|e| format!("stat {}: {e}", path.display()))?
            .len();
        let mut r = HashR {
            r: std::io::BufReader::with_capacity(1 << 22, f),
            h: blake3::Hasher::new(),
        };
        let mut magic = [0u8; 8];
        r.get(&mut magic)?;
        if &magic != SIDECAR_MAGIC {
            return Err("bad magic".into());
        }
        if r.u32()? != SIDECAR_VERSION {
            return Err("bad version".into());
        }
        let mut era = [0u8; 8];
        r.get(&mut era)?;
        let stamp = r.u64()?;
        let dim_u64 = r.u64()?;
        let n_u64 = r.u64()?;
        let m_u64 = r.u64()?;
        let m0_u64 = r.u64()?;
        let ef_c_u64 = r.u64()?;
        let build_ms = r.u64()?;
        let entry = r.u32()?;
        let mut ml = [0u8; 1];
        r.get(&mut ml)?;
        let max_level = ml[0];
        let dim = usize::try_from(dim_u64).map_err(|_| "implausible header".to_string())?;
        let n = usize::try_from(n_u64).map_err(|_| "implausible header".to_string())?;
        let m = usize::try_from(m_u64).map_err(|_| "implausible header".to_string())?;
        let m0 = usize::try_from(m0_u64).map_err(|_| "implausible header".to_string())?;
        let ef_c = usize::try_from(ef_c_u64).map_err(|_| "implausible header".to_string())?;
        if dim == 0
            || dim > 1 << 16
            || n > 1 << 31
            || m == 0
            || m > 256
            || m0 == 0
            || m0 > 256
            || max_level > 32
            || (n == 0 && (entry != 0 || max_level != 0))
            || (n > 0 && entry as usize >= n)
        {
            return Err("implausible header".into());
        }
        let ids_bytes = n_u64
            .checked_mul(8)
            .ok_or_else(|| "sidecar size overflow".to_string())?;
        let lv_bytes = n_u64;
        let l0_bytes = n_u64
            .checked_mul(m0_u64)
            .and_then(|v| v.checked_mul(4))
            .ok_or_else(|| "sidecar size overflow".to_string())?;
        let vec_bytes = n_u64
            .checked_mul(dim_u64)
            .and_then(|v| v.checked_mul(2))
            .ok_or_else(|| "sidecar size overflow".to_string())?;
        let min_total = 81u64
            .checked_add(ids_bytes)
            .and_then(|v| v.checked_add(lv_bytes))
            .and_then(|v| v.checked_add(l0_bytes))
            .and_then(|v| v.checked_add(vec_bytes))
            .and_then(|v| v.checked_add(32))
            .ok_or_else(|| "sidecar size overflow".to_string())?;
        if file_len < min_total {
            return Err(format!(
                "sidecar truncated: len={file_len} < min={min_total}"
            ));
        }
        let mut upper_budget = file_len - min_total;
        let mut ids = Vec::with_capacity(n);
        r.read_u64s(n, &mut ids)?;
        let mut levels = vec![0u8; n];
        r.get(&mut levels)?;
        if levels.iter().any(|&lv| lv > max_level) {
            return Err("node level exceeds max_level".into());
        }
        let l0_elems = n
            .checked_mul(m0)
            .ok_or_else(|| "sidecar size overflow".to_string())?;
        let mut layer0 = Vec::with_capacity(l0_elems);
        r.read_u32s(l0_elems, &mut layer0)?;
        let mut upper: Vec<Vec<Vec<u32>>> = Vec::with_capacity(n);
        for &lv in &levels {
            let lv_hdr_bytes = (lv as u64) * 2;
            if lv_hdr_bytes > upper_budget {
                return Err(format!(
                    "sidecar upper budget exceeded: need={lv_hdr_bytes} > rem={upper_budget}"
                ));
            }
            upper_budget -= lv_hdr_bytes;
            let mut ls = Vec::with_capacity(lv as usize);
            for _ in 0..lv {
                let c = r.u16()? as usize;
                let c_bytes = (c as u64) * 4;
                if c_bytes > upper_budget {
                    return Err(format!(
                        "sidecar upper list budget exceeded: need={c_bytes} > rem={upper_budget}"
                    ));
                }
                upper_budget -= c_bytes;
                let mut v = Vec::with_capacity(c);
                r.read_u32s(c, &mut v)?;
                if v.iter().any(|&x| x as usize >= n) {
                    return Err("neighbour out of range".into());
                }
                ls.push(v);
            }
            upper.push(ls);
        }
        if layer0.iter().any(|&x| x != NONE && x as usize >= n) {
            return Err("layer0 neighbour out of range".into());
        }
        let vec_elems = n
            .checked_mul(dim)
            .ok_or_else(|| "sidecar size overflow".to_string())?;
        let mut vecs = Vec::with_capacity(vec_elems);
        r.read_u16s(vec_elems, &mut vecs)?;
        let want = *r.h.finalize().as_bytes();
        let mut got = [0u8; 32];
        r.r.read_exact(&mut got)
            .map_err(|e| format!("read checksum: {e}"))?;
        if want != got {
            return Err("checksum mismatch".into());
        }
        let _ = t0;
        Ok(Hnsw {
            dim,
            n,
            m,
            m0,
            ef_c,
            era,
            stamp,
            build_ms,
            threads: 0,
            ids,
            vecs,
            levels,
            layer0,
            upper,
            entry,
            max_level,
            pool: Mutex::new(Vec::new()),
            unreachable_before: 0,
            unreachable_after: usize::MAX,
        }
        .with_reach())
    }

    fn with_reach(mut self) -> Self {
        self.unreachable_after = self.reachable0().iter().filter(|&&r| !r).count();
        self
    }
}

struct HashW<W: Write> {
    w: W,
    h: blake3::Hasher,
}
impl<W: Write> HashW<W> {
    fn put(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.h.update(b);
        self.w.write_all(b)
    }
}

struct HashR<R: Read> {
    r: R,
    h: blake3::Hasher,
}
impl<R: Read> HashR<R> {
    fn get(&mut self, b: &mut [u8]) -> Result<(), String> {
        self.r
            .read_exact(b)
            .map_err(|e| format!("sidecar truncated: {e}"))?;
        self.h.update(b);
        Ok(())
    }
    fn u16(&mut self) -> Result<u16, String> {
        let mut b = [0u8; 2];
        self.get(&mut b)?;
        Ok(u16::from_le_bytes(b))
    }
    fn u32(&mut self) -> Result<u32, String> {
        let mut b = [0u8; 4];
        self.get(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn u64(&mut self) -> Result<u64, String> {
        let mut b = [0u8; 8];
        self.get(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn chunked(&mut self, bytes: usize, mut f: impl FnMut(&[u8])) -> Result<(), String> {
        let mut left = bytes;
        let mut buf = vec![0u8; (1usize << 22).min(bytes.max(1))];
        while left > 0 {
            let c = left.min(buf.len());
            self.get(&mut buf[..c])?;
            f(&buf[..c]);
            left -= c;
        }
        Ok(())
    }
    fn read_u64s(&mut self, n: usize, out: &mut Vec<u64>) -> Result<(), String> {
        let bytes = n
            .checked_mul(8)
            .ok_or_else(|| "sidecar size overflow".to_string())?;
        self.chunked(bytes, |b| {
            out.extend(
                b.chunks_exact(8)
                    .map(|x| u64::from_le_bytes(x.try_into().unwrap())),
            )
        })
    }
    fn read_u32s(&mut self, n: usize, out: &mut Vec<u32>) -> Result<(), String> {
        let bytes = n
            .checked_mul(4)
            .ok_or_else(|| "sidecar size overflow".to_string())?;
        self.chunked(bytes, |b| {
            out.extend(
                b.chunks_exact(4)
                    .map(|x| u32::from_le_bytes(x.try_into().unwrap())),
            )
        })
    }
    fn read_u16s(&mut self, n: usize, out: &mut Vec<u16>) -> Result<(), String> {
        let bytes = n
            .checked_mul(2)
            .ok_or_else(|| "sidecar size overflow".to_string())?;
        self.chunked(bytes, |b| {
            out.extend(
                b.chunks_exact(2)
                    .map(|x| u16::from_le_bytes(x.try_into().unwrap())),
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Process-wide state: the installed graph, build flag, counters.
// ---------------------------------------------------------------------------

pub struct Global {
    cur: RwLock<Option<Arc<Hnsw>>>,
    gen: AtomicU64,
    building: AtomicBool,
    rebuild_wanted: AtomicBool,
    pub progress: AtomicU64,
    pub queries: AtomicU64,
    pub fallbacks: AtomicU64,
    pub query_us: AtomicU64,
    status: Mutex<serde_json::Value>,
}

pub fn global() -> &'static Global {
    static G: OnceLock<Global> = OnceLock::new();
    G.get_or_init(|| Global {
        cur: RwLock::new(None),
        gen: AtomicU64::new(0),
        building: AtomicBool::new(false),
        rebuild_wanted: AtomicBool::new(false),
        progress: AtomicU64::new(0),
        queries: AtomicU64::new(0),
        fallbacks: AtomicU64::new(0),
        query_us: AtomicU64::new(0),
        status: Mutex::new(serde_json::json!({"state": "idle"})),
    })
}

pub fn process_started() -> std::time::Instant {
    static T: OnceLock<std::time::Instant> = OnceLock::new();
    *T.get_or_init(std::time::Instant::now)
}

pub fn current() -> Option<Arc<Hnsw>> {
    global().cur.read().ok().and_then(|g| g.clone())
}
pub fn generation() -> u64 {
    global().gen.load(AO::Acquire)
}
pub fn install(h: Arc<Hnsw>) {
    let g = global();
    *g.cur.write().unwrap_or_else(|e| e.into_inner()) = Some(h);
    g.gen.fetch_add(1, AO::AcqRel);
    g.rebuild_wanted.store(false, AO::Release);
}
/// Claim the single build slot. False if a build is already running.
pub fn begin_build() -> bool {
    global()
        .building
        .compare_exchange(false, true, AO::AcqRel, AO::Acquire)
        .is_ok()
}
pub fn end_build() {
    global().building.store(false, AO::Release);
}
pub fn building() -> bool {
    global().building.load(AO::Acquire)
}
pub fn want_rebuild() {
    global().rebuild_wanted.store(true, AO::Release);
}
pub fn take_rebuild_wanted() -> bool {
    global().rebuild_wanted.swap(false, AO::AcqRel)
}
pub fn set_status(v: serde_json::Value) {
    if let Ok(mut s) = global().status.lock() {
        *s = v;
    }
}

pub fn status_json() -> serde_json::Value {
    let g = global();
    let cur = current();
    let st = g
        .status
        .lock()
        .map(|s| s.clone())
        .unwrap_or(serde_json::Value::Null);
    let q = g.queries.load(AO::Relaxed);
    let p = Params::from_env();
    serde_json::json!({
        "enabled": enabled(),
        "building": building(),
        "build_progress": g.progress.load(AO::Relaxed),
        "installed": cur.as_ref().map(|h| serde_json::json!({
            "n": h.n, "dim": h.dim, "m": h.m, "m0": h.m0, "ef_construction": h.ef_c,
            "era": h.era.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "stamp": h.stamp, "build_ms": h.build_ms, "bytes": h.bytes(),
            "unreachable_before_repair": h.unreachable_before, "unreachable": h.unreachable_after,
        })),
        "generation": generation(),
        "queries": q,
        "fallbacks_exact": g.fallbacks.load(AO::Relaxed),
        "mean_ann_ms": if q > 0 { g.query_us.load(AO::Relaxed) as f64 / q as f64 / 1000.0 } else { 0.0 },
        "params": {"m": p.m, "ef_construction": p.ef_c, "ef": p.ef_search, "ef_max": p.ef_max, "threads": p.threads},
        "sidecar_dir": sidecar_dir_env(),
        "last": st,
    })
}

pub fn sidecar_dir_env() -> Option<String> {
    std::env::var("SUBSTRATE_ANN_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

/// Sidecar directory: SUBSTRATE_ANN_DIR, else
/// legacy local sidecar cache directory keyed by <blake3(store path)[..12]>.
pub fn sidecar_dir(store_path: Option<&std::path::Path>) -> std::path::PathBuf {
    if let Some(d) = sidecar_dir_env() {
        return std::path::PathBuf::from(d);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    let tag = store_path
        .map(|p| blake3::hash(p.to_string_lossy().as_bytes()).to_hex()[..12].to_string())
        .unwrap_or_else(|| "default".into());
    std::path::PathBuf::from(home)
        .join(concat!(".cache/sub", "strate-ann"))
        .join(tag)
}

/// Newest sidecar for `era` with stamp <= `max_stamp` (a sidecar from a LATER
/// stamp belongs to a different store history and is ignored).
pub fn find_sidecar(
    dir: &std::path::Path,
    era: &[u8; 8],
    max_stamp: u64,
) -> Option<std::path::PathBuf> {
    let e: String = era.iter().map(|b| format!("{b:02x}")).collect();
    let pre = format!("hnsw-{e}-");
    let mut best: Option<(u64, std::path::PathBuf)> = None;
    for ent in std::fs::read_dir(dir).ok()?.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.len() < pre.len() + 4 || !name.starts_with(&pre) || !name.ends_with(".bin") {
            continue;
        }
        let st: u64 = match name[pre.len()..name.len() - 4].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if st > max_stamp {
            continue;
        }
        if best.as_ref().map(|(b, _)| st > *b).unwrap_or(true) {
            best = Some((st, ent.path()));
        }
    }
    best.map(|(_, p)| p)
}

#[cfg(unix)]
pub fn free_disk_bytes(dir: &std::path::Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let mut p = dir.to_path_buf();
    while !p.exists() {
        if !p.pop() {
            return None;
        }
    }
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    Some((s.f_bavail as u64).saturating_mul(s.f_frsize as u64))
}

#[cfg(not(unix))]
pub fn free_disk_bytes(_dir: &std::path::Path) -> Option<u64> {
    None
}

/// The served index's view of an installed graph: graph position -> index
/// row (NONE if the row is gone), plus the index rows the graph does not
/// cover (scanned exactly on every ANN query).
pub struct View {
    pub gen: u64,
    pub hnsw: Arc<Hnsw>,
    pub row_of: Vec<u32>,
    pub uncovered: Vec<u32>,
    pub ok: bool,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_unit(seed: u64, n: usize, dim: usize) -> Vec<Vec<f32>> {
        let mut s = seed;
        (0..n)
            .map(|_| {
                let mut v: Vec<f32> = (0..dim)
                    .map(|_| {
                        s = splitmix64(s);
                        ((s >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0) as f32
                    })
                    .collect();
                let nn = v.iter().map(|x| x * x).sum::<f32>().sqrt();
                v.iter_mut().for_each(|x| *x /= nn);
                v
            })
            .collect()
    }

    #[test]
    fn f16_decode_matches_reference_for_every_finite_bit_pattern() {
        for h in 0..=u16::MAX {
            if (h >> 10) & 0x1f == 0x1f {
                continue;
            }
            let a = f16_decode(h);
            let b = crate::index::f16_bits_to_f32(h);
            assert_eq!(a.to_bits(), b.to_bits(), "h={h:#06x}");
        }
    }

    fn build_small(n: usize, dim: usize, threads: usize) -> (Hnsw, Vec<Vec<f32>>) {
        let vs = rand_unit(7, n, dim);
        let ids: Vec<u64> = (0..n as u64).map(|i| 1000 + i * 3).collect();
        let v16: Vec<u16> = vs
            .iter()
            .flat_map(|v| v.iter().map(|&x| crate::index::f32_to_f16_bits(x)))
            .collect();
        let p = Params {
            m: 12,
            ef_c: 100,
            ef_search: 64,
            ef_max: 4096,
            threads,
        };
        let prog = AtomicU64::new(0);
        let h = Hnsw::build(ids, v16, dim, p, [1, 2, 3, 4, 5, 6, 7, 8], 42, &prog);
        assert_eq!(prog.load(AO::Relaxed) as usize, n - 1);
        assert_eq!(
            h.unreachable_after, 0,
            "repair left {} of {} unreachable",
            h.unreachable_after, n
        );
        (h, vs)
    }

    fn exact_top(vs: &[Vec<f32>], q: &[f32], k: usize) -> Vec<u32> {
        let mut s: Vec<(f32, u32)> = vs
            .iter()
            .enumerate()
            .map(|(i, v)| (v.iter().zip(q).map(|(a, b)| a * b).sum::<f32>(), i as u32))
            .collect();
        s.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap().then(a.1.cmp(&b.1)));
        s.into_iter().take(k).map(|x| x.1).collect()
    }

    #[test]
    fn hnsw_recall_at_10_vs_exact_is_high() {
        let (h, vs) = build_small(3000, 48, 4);
        let qs = rand_unit(99, 50, 48);
        let mut hit = 0;
        for q in &qs {
            let ex = exact_top(&vs, q, 10);
            let an: Vec<u32> = h.search(q, 128).into_iter().take(10).collect();
            hit += ex.iter().filter(|x| an.contains(x)).count();
        }
        let r = hit as f64 / (10 * qs.len()) as f64;
        assert!(r >= 0.95, "recall@10 {r}");
    }

    #[test]
    fn sidecar_round_trip_is_identical_and_detects_corruption() {
        let (h, _vs) = build_small(800, 24, 2);
        let dir = std::env::temp_dir().join(format!("ann-test-{}", std::process::id()));
        let p = h.save(&dir).unwrap();
        let g = Hnsw::load(&p).unwrap();
        assert_eq!(g.ids, h.ids);
        assert_eq!(g.vecs, h.vecs);
        assert_eq!(g.layer0, h.layer0);
        assert_eq!(g.upper, h.upper);
        assert_eq!(
            (g.entry, g.max_level, g.stamp, g.era),
            (h.entry, h.max_level, h.stamp, h.era)
        );
        let q = rand_unit(5, 1, 24).pop().unwrap();
        assert_eq!(g.search(&q, 50), h.search(&q, 50));
        assert_eq!(find_sidecar(&dir, &h.era, 42).as_deref(), Some(p.as_path()));
        assert!(
            find_sidecar(&dir, &h.era, 41).is_none(),
            "later-stamp sidecar must be ignored"
        );
        assert!(
            find_sidecar(&dir, &[0; 8], 99).is_none(),
            "other era ignored"
        );
        // flip one byte in the vector block: checksum refuses
        let mut b = std::fs::read(&p).unwrap();
        let at = b.len() - 100;
        b[at] ^= 0x55;
        let bad = dir.join("corrupt.bin");
        std::fs::write(&bad, &b).unwrap();
        assert!(Hnsw::load(&bad).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Graph-only recall probe on a real sidecar (ignored; run with
    /// ANN_PROBE_SIDECAR=<file> cargo test --release ann_probe -- --ignored).
    /// Queries = normalised midpoints of two random rows; ground truth =
    /// brute force over the same binary16 vectors. Then REBUILDS the graph
    /// from the sidecar's vectors with the current code and repeats.
    #[test]
    #[ignore]
    fn ann_probe_real_sidecar() {
        let Ok(p) = std::env::var("ANN_PROBE_SIDECAR") else {
            return;
        };
        let h = Hnsw::load(std::path::Path::new(&p)).unwrap();
        let (n, dim) = (h.n, h.dim);
        let mut s = 12345u64;
        let mut qs: Vec<Vec<f32>> = Vec::new();
        for _ in 0..200 {
            s = splitmix64(s);
            let a = (s % n as u64) as u32;
            s = splitmix64(s);
            let b = (s % n as u64) as u32;
            let mut v: Vec<f32> = (0..dim)
                .map(|j| {
                    f16_decode(h.vecs[a as usize * dim + j])
                        + f16_decode(h.vecs[b as usize * dim + j])
                })
                .collect();
            let nn = v.iter().map(|x| x * x).sum::<f32>().sqrt();
            v.iter_mut().for_each(|x| *x /= nn);
            qs.push(v);
        }
        let truth: Vec<Vec<u32>> = qs
            .iter()
            .map(|q| {
                let mut sc: Vec<(f32, u32)> = (0..n as u32)
                    .map(|i| (dot_f32_f16(q, row(&h.vecs, dim, i)), i))
                    .collect();
                sc.select_nth_unstable_by(100, |x, y| y.0.partial_cmp(&x.0).unwrap());
                let mut t: Vec<(f32, u32)> = sc[..100].to_vec();
                t.sort_by(|x, y| y.0.partial_cmp(&x.0).unwrap());
                t.into_iter().map(|x| x.1).collect()
            })
            .collect();
        let eval = |g: &Hnsw, tag: &str| {
            for ef in [128usize, 512, 2064, 4096, 8192] {
                let t = std::time::Instant::now();
                let (mut h1, mut h10, mut h40) = (0usize, 0usize, 0usize);
                for (q, tr) in qs.iter().zip(&truth) {
                    let r = g.search(q, ef);
                    h1 += r.iter().take(1).filter(|x| tr[..1].contains(x)).count();
                    h10 += r.iter().take(10).filter(|x| tr[..10].contains(x)).count();
                    h40 += r.iter().take(40).filter(|x| tr[..40].contains(x)).count();
                }
                let nq = qs.len() as f64;
                eprintln!(
                    "PROBE {tag} ef={ef} recall@1={:.4} @10={:.4} @40={:.4} ms/q={:.2} unreachable={}",
                    h1 as f64 / nq, h10 as f64 / (10.0 * nq), h40 as f64 / (40.0 * nq),
                    t.elapsed().as_secs_f64() * 1000.0 / nq, g.unreachable_after
                );
            }
        };
        if env_usize("PROBE_SKIP_SIDECAR", 0) == 0 {
            eval(&h, "sidecar");
        }
        let prog = AtomicU64::new(0);
        let p2 = Params {
            m: env_usize("PROBE_M", 16),
            ef_c: env_usize("PROBE_EFC", 128),
            ef_search: 128,
            ef_max: 8192,
            threads: env_usize("PROBE_THREADS", 4),
        };
        let center = env_usize("PROBE_CENTER", 0) == 1;
        let mu: Vec<f32> = if center {
            let mut m = vec![0f64; dim];
            for i in 0..n {
                for j in 0..dim {
                    m[j] += f16_decode(h.vecs[i * dim + j]) as f64;
                }
            }
            m.iter().map(|x| (x / n as f64) as f32).collect()
        } else {
            vec![0f32; dim]
        };
        let tf = |v: &[f32]| -> Vec<f32> {
            let mut c: Vec<f32> = v.iter().zip(&mu).map(|(a, b)| a - b).collect();
            let nn = c.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-12);
            c.iter_mut().for_each(|x| *x /= nn);
            c
        };
        let v2: Vec<u16> = (0..n)
            .flat_map(|i| {
                let r: Vec<f32> = h.vecs[i * dim..(i + 1) * dim]
                    .iter()
                    .map(|&x| f16_decode(x))
                    .collect();
                tf(&r)
                    .into_iter()
                    .map(crate::index::f32_to_f16_bits)
                    .collect::<Vec<u16>>()
            })
            .collect();
        let g = Hnsw::build(h.ids.clone(), v2, dim, p2, h.era, h.stamp, &prog);
        eprintln!("PROBE rebuilt m={} ef_c={} center={center} in {} ms, unreachable before repair {} after {}", p2.m, p2.ef_c, g.build_ms, g.unreachable_before, g.unreachable_after);
        // search in transformed space, rescore candidates exactly in ORIGINAL space
        for ef in [128usize, 512, 2064, 4096] {
            let t = std::time::Instant::now();
            let (mut h1, mut h10, mut h40) = (0usize, 0usize, 0usize);
            for (q, tr) in qs.iter().zip(&truth) {
                let cands = g.search(&tf(q), ef);
                let mut sc: Vec<(f32, u32)> = cands
                    .iter()
                    .map(|&i| (dot_f32_f16(q, row(&h.vecs, dim, i)), i))
                    .collect();
                sc.sort_by(|x, y| y.0.partial_cmp(&x.0).unwrap());
                let r: Vec<u32> = sc.into_iter().map(|x| x.1).collect();
                h1 += r.iter().take(1).filter(|x| tr[..1].contains(x)).count();
                h10 += r.iter().take(10).filter(|x| tr[..10].contains(x)).count();
                h40 += r.iter().take(40).filter(|x| tr[..40].contains(x)).count();
            }
            let nq = qs.len() as f64;
            eprintln!("PROBE rescored center={center} ef={ef} recall@1={:.4} @10={:.4} @40={:.4} ms/q={:.2}",
                h1 as f64 / nq, h10 as f64 / (10.0 * nq), h40 as f64 / (40.0 * nq), t.elapsed().as_secs_f64() * 1000.0 / nq);
        }
    }

    #[test]
    fn single_thread_build_is_deterministic() {
        let (a, _) = build_small(600, 16, 1);
        let (b, _) = build_small(600, 16, 1);
        assert_eq!(a.layer0, b.layer0);
        assert_eq!(a.upper, b.upper);
    }
}

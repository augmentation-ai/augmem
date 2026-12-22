//! THE KURAMOTO PHASE-COUPLING LANE — pre-registered before the code was written
//! (Amendment 1 included) BEFORE this file existed. Read it before changing anything here.
//!
//! Mechanism, in one paragraph. In a Kuramoto system the order parameter
//! r = |n^-1 sum_j e^{i phi_j}| measures how coherently a set of oscillators
//! pull together. Reading each term's average position within a scored unit as
//! a phase phi_t = TAU * (mean position of t) / (unit stream length), the
//! query's terms form a small oscillator set per candidate unit, and their
//! phase coherence is a co-occurrence/proximity signal BM25 term matching does
//! not have: a unit where the query's terms sit TOGETHER scores higher than one
//! where they are scattered to opposite ends, at equal BM25 score.
//!
//! THREE RULES THIS LANE LIVES UNDER (each bought by a dead sibling lane):
//!
//!   1. VOTE-NEVER-DISPLACE. The fusion is boost-only:
//!      `unit_score *= 1 + W * max(coupling, 0)`. No unit is ever removed,
//!      down-weighted, or reordered against its BM25 order by a negative
//!      factor. The DWM-Hamming lane (0.218 vs 0.725) died of vote
//!      displacement destroying the BM25 anchor; this lane cannot.
//!   2. OFF BY DEFAULT. `Weights::kuramoto = 0.0` and `Index::phases = None`
//!      reproduce today's bit-identical scores. The lane exists only when the
//!      caller passes `--kuramoto W` with W > 0 AND attaches a phase table.
//!   3. NO QUERY-TIME REBUILD. Position accumulation happens once, at
//!      index-build time, persisted to a sidecar OUTSIDE the store
//!      (`<store>-sidecar/kuramoto-phases-v1.bin`). Later arms LOAD the
//!      sidecar instead of rescanning; the store's data.mdb is never written.
//!
//! UNIT-ALIGNMENT CONTRACT. The unit ids here are the same ids `index.rs`
//! assigns: sequential over live, non-container nodes in store scan order,
//! one unit per chunk with `passage_len = 0` meaning the whole document. The
//! builder below mirrors `Index::build_selected` field-for-field (same
//! `tokenize`, same title/body/namespace order, same truncation and passage
//! knobs). If `index.rs` ever changes its unit numbering, `attach` time asserts
//! n_units equality and refuses — misaligned phases would be silently wrong,
//! which is worse than loudly absent. This builder is UNSCOPED on purpose;
//! the grade path never scopes.

use crate::node::Node;
use crate::store::{Result, Store};
use std::collections::{HashMap, HashSet};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

/// One full turn. Phases live on the unit circle in [0, TAU).
pub const TAU: f64 = std::f64::consts::TAU;

const MAGIC: &[u8; 8] = b"KUROPHA1";
const VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// THE PHASE TABLE
// ---------------------------------------------------------------------------

/// Term -> (unit -> phase). Sparse by construction: a term only appears for
/// units that contain it, a unit only contributes the terms it contains.
#[derive(Debug, Default, Clone)]
pub struct Phases {
    map: HashMap<String, HashMap<u32, f32>>,
    n_units: u32,
}

impl Phases {
    pub fn n_units(&self) -> u32 {
        self.n_units
    }
    pub fn n_terms(&self) -> usize {
        self.map.len()
    }
    /// Total (unit, term) phase entries retained (after any load-time filter).
    pub fn n_entries(&self) -> usize {
        self.map.values().map(|m| m.len()).sum()
    }

    /// The phase of `term` in `unit`, if the table holds it. This is the ONLY
    /// read path outside the module — the internal layout stays private.
    pub fn phase_of(&self, term: &str, unit: u32) -> Option<f32> {
        self.map.get(term).and_then(|m| m.get(&unit)).copied()
    }

    /// Mean cos of phase differences over all unordered pairs of the terms
    /// PRESENT in `unit`, algebraically
    /// `(|sum e^{i phi}|^2 - n) / (n*(n-1))`, in [-1, 1].
    /// Fewer than two present terms -> EXACTLY 0.0: the lane is neutral where
    /// there is nothing to couple, which is most of the corpus.
    pub fn coupling(&self, unit: u32, terms: &[&str]) -> f64 {
        let mut n: usize = 0;
        let mut sc: f64 = 0.0;
        let mut ss: f64 = 0.0;
        for t in terms {
            if let Some(&ph) = self.map.get(*t).and_then(|m| m.get(&unit)) {
                let ph = ph as f64;
                n += 1;
                sc += ph.cos();
                ss += ph.sin();
            }
        }
        if n < 2 {
            return 0.0;
        }
        let nf = n as f64;
        let r2 = sc * sc + ss * ss;
        ((r2 - nf) / (nf * (nf - 1.0))).clamp(-1.0, 1.0)
    }
}

/// Phase of one (unit, term): the term's mean stream position as a fraction of
/// the unit's stream length, mapped onto the circle and wrapped into [0, TAU).
#[inline]
fn phase_of(sum_pos: u64, count: u32, stream_len: usize) -> f32 {
    debug_assert!(count > 0);
    if stream_len == 0 {
        return 0.0;
    }
    let mean = sum_pos as f64 / count as f64;
    let ph = mean / stream_len as f64 * TAU;
    let wrapped = ph.rem_euclid(TAU);
    wrapped as f32
}

// ---------------------------------------------------------------------------
// SIDE CAR PATH
// ---------------------------------------------------------------------------

/// `<parent>/<store-name>-sidecar/kuramoto-phases-v1.bin` — deliberately
/// OUTSIDE the store directory; the lane never writes into the store.
pub fn sidecar_path(store_path: &Path) -> PathBuf {
    let name = store_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "store".into());
    let side = format!("{name}-sidecar");
    match store_path.parent() {
        Some(p) => p.join(side).join("kuramoto-phases-v1.bin"),
        None => PathBuf::from(side).join("kuramoto-phases-v1.bin"),
    }
}

// ---------------------------------------------------------------------------
// BUILD (incremental at write time; persisted; never rebuilt at query time)
// ---------------------------------------------------------------------------

/// Build the phase table over the same units `Index::build_with` scores, and
/// optionally persist the FULL table (all terms) to `persist_to`.
///
/// `keep` limits what stays IN MEMORY (the sidecar always carries everything):
/// grading knows its question terms up front, so the working set is a few
/// thousand terms, not the whole 200k-term dictionary.
pub fn build_phases(
    store: &Store,
    w: crate::index::Weights,
    persist_to: Option<&Path>,
    keep: Option<&HashSet<String>>,
) -> Result<Phases> {
    // PASS 1 mirrors index.rs: which parents are represented by chunks? Those
    // parents are containers, not scoring units, and must be skipped here
    // exactly as they are skipped there — otherwise every later unit id would
    // be off by one per container.
    let mut chunked_parents: HashSet<u64> = HashSet::new();
    store.for_each_node(&mut |node: Node| {
        if node.is_live() {
            if let Some(p) = node.parent {
                chunked_parents.insert(p);
            }
        }
        true
    })?;

    // term -> [(unit, phase)] appended in unit order.
    let mut dict: HashMap<String, Vec<(u32, f32)>> = HashMap::new();
    let mut n_units: u32 = 0;

    store.for_each_node(&mut |node: Node| {
        if !node.is_live() || chunked_parents.contains(&node.id) {
            return true;
        }
        let title_toks = crate::index::tokenize(&node.title);
        let ns_toks = crate::index::tokenize(&node.namespace);
        let body: Vec<String> = crate::index::tokenize(&node.content);
        let body: Vec<String> = if w.truncate_tokens > 0 {
            body.into_iter().take(w.truncate_tokens).collect()
        } else {
            body
        };
        // Same chunk split index.rs performs. NOTE: with passage_len > 0 an
        // empty body yields ZERO units here exactly as it does there (empty
        // slice -> no chunks); with passage_len = 0 it yields one.
        let chunks: Vec<&[String]> = if w.passage_len > 0 {
            body.chunks(w.passage_len).collect()
        } else {
            vec![&body[..]]
        };

        let t_len = title_toks.len();
        let n_len = ns_toks.len();
        for chunk in chunks {
            // THE STREAM: title tokens, then this chunk's body tokens, then
            // namespace tokens. Positions are indices into that stream.
            let stream_len = t_len + chunk.len() + n_len;
            // Incremental position accumulation: one running (sum, count)
            // pair per (unit, term). This is the write-time cost — the
            // query path never recomputes any of it.
            let mut acc: HashMap<&str, (u64, u32)> = HashMap::new();
            for (i, t) in title_toks.iter().enumerate() {
                let e = acc.entry(t.as_str()).or_insert((0, 0));
                e.0 += i as u64;
                e.1 += 1;
            }
            for (i, t) in chunk.iter().enumerate() {
                let e = acc.entry(t.as_str()).or_insert((0, 0));
                e.0 += (t_len + i) as u64;
                e.1 += 1;
            }
            for (i, t) in ns_toks.iter().enumerate() {
                let e = acc.entry(t.as_str()).or_insert((0, 0));
                e.0 += (t_len + chunk.len() + i) as u64;
                e.1 += 1;
            }
            let uid = n_units;
            n_units += 1;
            for (tok, (sum_pos, count)) in acc {
                if count == 0 {
                    continue;
                }
                dict.entry(tok.to_string())
                    .or_default()
                    .push((uid, phase_of(sum_pos, count, stream_len)));
            }
        }
        true
    })?;

    if let Some(path) = persist_to {
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            crate::http_auth::ensure_dir_no_symlink_ancestors(dir, false)
                .map_err(|e| crate::store::StoreError::Backend(e.to_string()))?;
        }
        write_sidecar(path, &dict, n_units)?;
    }

    let map = filtered(dict, keep);
    Ok(Phases { map, n_units })
}

/// Load the sidecar. `keep` filters what enters memory (the file is read
/// whole-block either way; skipped blocks are streamed into a scratch buffer
/// and dropped, so a filtered load costs one pass of I/O and nothing else).
pub fn load_phases(path: &Path, keep: Option<&HashSet<String>>) -> Result<Phases> {
    crate::augmemdb::refuse_symlink_ancestors(path)
        .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}")))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts
        .open(path)
        .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}")))?;
    let meta = f
        .metadata()
        .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(crate::store::StoreError::Backend(
            "kuramoto sidecar: not a regular file".into(),
        ));
    }
    let file_len = meta.len();
    let mut r = BufReader::new(f);
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)
        .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}")))?;
    if &magic != MAGIC {
        return Err(crate::store::StoreError::Backend(
            "kuramoto sidecar: bad magic — not a kuramoto-phases-v1 file".into(),
        ));
    }
    let mut u32b = [0u8; 4];
    read_exact_u32(&mut r, &mut u32b, "version")?;
    let version = u32::from_le_bytes(u32b);
    if version != VERSION {
        return Err(crate::store::StoreError::Backend(format!(
            "kuramoto sidecar: version {version} != {VERSION}"
        )));
    }
    read_exact_u32(&mut r, &mut u32b, "n_units")?;
    let n_units = u32::from_le_bytes(u32b);
    read_exact_u32(&mut r, &mut u32b, "n_terms")?;
    let n_terms = u32::from_le_bytes(u32b);

    let min_dict_total = (n_terms as u64)
        .checked_mul(12)
        .and_then(|v| v.checked_add(20))
        .ok_or_else(|| {
            crate::store::StoreError::Backend("kuramoto sidecar: term count overflow".into())
        })?;
    if file_len < min_dict_total {
        return Err(crate::store::StoreError::Backend(format!(
            "kuramoto sidecar truncated: len={file_len} < min={min_dict_total}"
        )));
    }
    let mut rem_bytes = file_len - 20;

    // Dictionary first: term, its postings-block byte length.
    let mut blocks: Vec<(String, usize)> = Vec::with_capacity(n_terms as usize);
    let mut tb = Vec::new();
    for _ in 0..n_terms {
        read_exact_u32(&mut r, &mut u32b, "term len")?;
        let tl_u64 = u32::from_le_bytes(u32b) as u64;
        let entry_bytes = tl_u64.checked_add(12).ok_or_else(|| {
            crate::store::StoreError::Backend("kuramoto sidecar: term len overflow".into())
        })?;
        if entry_bytes > rem_bytes {
            return Err(crate::store::StoreError::Backend(format!(
                "kuramoto sidecar truncated: term len={tl_u64} exceeds rem={rem_bytes}"
            )));
        }
        rem_bytes -= entry_bytes;
        let tl = usize::try_from(tl_u64).map_err(|_| {
            crate::store::StoreError::Backend("kuramoto sidecar: term len overflow".into())
        })?;
        tb.clear();
        tb.resize(tl, 0);
        r.read_exact(&mut tb)
            .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}")))?;
        let mut lenb = [0u8; 8];
        r.read_exact(&mut lenb)
            .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}")))?;
        let term = String::from_utf8(tb.clone())
            .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}")))?;
        let blen_u64 = u64::from_le_bytes(lenb);
        let blen = usize::try_from(blen_u64).map_err(|_| {
            crate::store::StoreError::Backend("kuramoto sidecar: block len overflow".into())
        })?;
        blocks.push((term, blen));
    }

    let mut scratch: Vec<u8> = Vec::new();
    let mut dict: HashMap<String, Vec<(u32, f32)>> = HashMap::new();
    for (term, blen) in blocks {
        let blen_u64 = blen as u64;
        if blen_u64 < 4 {
            return Err(crate::store::StoreError::Backend(format!(
                "kuramoto sidecar: short block len={blen_u64}"
            )));
        }
        if blen_u64 > rem_bytes {
            return Err(crate::store::StoreError::Backend(format!(
                "kuramoto sidecar: block len={blen_u64} exceeds rem={rem_bytes}"
            )));
        }
        rem_bytes -= blen_u64;
        scratch.clear();
        scratch.resize(blen, 0);
        r.read_exact(&mut scratch)
            .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}")))?;
        if let Some(keep) = keep {
            if !keep.contains(&term) {
                continue;
            }
        }
        // Block layout: u32 count, then count * (u32 unit, f32 phase).
        let count_u64 = u32::from_le_bytes([scratch[0], scratch[1], scratch[2], scratch[3]]) as u64;
        let need_bytes = count_u64
            .checked_mul(8)
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| {
                crate::store::StoreError::Backend("kuramoto sidecar: posting count overflow".into())
            })?;
        if need_bytes > scratch.len() as u64 {
            return Err(crate::store::StoreError::Backend(format!(
                "kuramoto sidecar: posting block truncated need={need_bytes} > len={}",
                scratch.len()
            )));
        }
        let count = count_u64 as usize;
        let mut posts = Vec::with_capacity(count);
        let mut off = 4usize;
        for _ in 0..count {
            let unit = u32::from_le_bytes([
                scratch[off],
                scratch[off + 1],
                scratch[off + 2],
                scratch[off + 3],
            ]);
            let bits = u32::from_le_bytes([
                scratch[off + 4],
                scratch[off + 5],
                scratch[off + 6],
                scratch[off + 7],
            ]);
            let ph = f32::from_bits(bits);
            if !ph.is_finite() {
                return Err(crate::store::StoreError::Backend(
                    "kuramoto sidecar: non-finite phase value".into(),
                ));
            }
            posts.push((unit, ph));
            off += 8;
        }
        dict.insert(term, posts);
    }

    let map = filtered(dict, None);
    Ok(Phases { map, n_units })
}

fn filtered(
    dict: HashMap<String, Vec<(u32, f32)>>,
    keep: Option<&HashSet<String>>,
) -> HashMap<String, HashMap<u32, f32>> {
    let mut out = HashMap::new();
    for (t, posts) in dict {
        if let Some(keep) = keep {
            if !keep.contains(&t) {
                continue;
            }
        }
        out.insert(t, posts.into_iter().collect());
    }
    out
}

fn read_exact_u32<R: Read>(r: &mut R, buf: &mut [u8; 4], what: &str) -> Result<()> {
    r.read_exact(buf)
        .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar ({what}): {e}")))
}

/// The file is the durable artifact: dictionary (term, block length) then the
/// postings blocks, little-endian, no dependencies. Sorted term order so two
/// builds of the same store produce byte-identical files.
fn write_sidecar(path: &Path, dict: &HashMap<String, Vec<(u32, f32)>>, n_units: u32) -> Result<()> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        crate::http_auth::ensure_dir_no_symlink_ancestors(dir, false)
            .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}")))?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts
        .open(path)
        .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}")))?;
    let meta = f
        .metadata()
        .map_err(|e| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(crate::store::StoreError::Backend(
            "kuramoto sidecar: not a regular file".into(),
        ));
    }
    let mut w = BufWriter::new(f);
    let be =
        |e: std::io::Error| crate::store::StoreError::Backend(format!("kuramoto sidecar: {e}"));

    w.write_all(MAGIC).map_err(be)?;
    w.write_all(&VERSION.to_le_bytes()).map_err(be)?;
    w.write_all(&n_units.to_le_bytes()).map_err(be)?;
    w.write_all(&(dict.len() as u32).to_le_bytes())
        .map_err(be)?;

    let mut terms: Vec<&String> = dict.keys().collect();
    terms.sort();
    // Pass 1: dictionary with block byte lengths.
    for t in &terms {
        let posts = &dict[*t];
        let blen = 4 + posts.len() * 8;
        w.write_all(&(t.len() as u32).to_le_bytes()).map_err(be)?;
        w.write_all(t.as_bytes()).map_err(be)?;
        w.write_all(&(blen as u64).to_le_bytes()).map_err(be)?;
    }
    // Pass 2: the blocks themselves, units ascending for determinism.
    for t in &terms {
        let mut posts = dict[*t].clone();
        posts.sort_by_key(|p| p.0);
        w.write_all(&(posts.len() as u32).to_le_bytes())
            .map_err(be)?;
        for (unit, ph) in posts {
            w.write_all(&unit.to_le_bytes()).map_err(be)?;
            w.write_all(&ph.to_bits().to_le_bytes()).map_err(be)?;
        }
    }
    w.flush().map_err(be)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// TESTS — the phase maths and the sidecar round-trip, checked without a store.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Small deterministic LCG so the brute-force comparison is reproducible.
    struct Lcg(u64);
    impl Lcg {
        fn next_f64(&mut self) -> f64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((self.0 >> 33) as f64) / (2f64.powi(31))
        }
    }

    #[test]
    fn coupling_matches_bruteforce_pairs() {
        let mut rng = Lcg(42);
        for n in 2..=8usize {
            let phases: Vec<f32> = (0..n).map(|_| (rng.next_f64() * TAU) as f32).collect();
            // Each term carries ITS OWN phase in unit 0.
            let mut outer: HashMap<String, HashMap<u32, f32>> = HashMap::new();
            let mut terms = Vec::new();
            for (i, p) in phases.iter().enumerate() {
                let name = format!("t{i}");
                outer.insert(name.clone(), HashMap::from([(0u32, *p)]));
                terms.push(name);
            }
            let ph = Phases {
                map: outer,
                n_units: 1,
            };
            let refs: Vec<&str> = terms.iter().map(|s| s.as_str()).collect();
            let got = ph.coupling(0, &refs);
            // Brute force: mean cos over all unordered pairs of DISTINCT slots.
            let mut sum = 0.0f64;
            let mut cnt = 0;
            for i in 0..n {
                for j in (i + 1)..n {
                    sum += (phases[i] as f64 - phases[j] as f64).cos();
                    cnt += 1;
                }
            }
            let want = sum / cnt as f64;
            let want_f32 = want as f32;
            assert!(
                (got - want_f32 as f64).abs() < 1e-5,
                "n={n} got {got} want {want}"
            );
        }
    }

    #[test]
    fn coherent_is_plus_one_opposed_is_minus_one() {
        let mut outer: HashMap<String, HashMap<u32, f32>> = HashMap::new();
        for (name, ph) in [("a", 0.0f32), ("b", 0.0f32), ("c", 0.0f32)] {
            outer.insert(name.into(), HashMap::from([(0u32, ph)]));
        }
        let p = Phases {
            map: outer,
            n_units: 1,
        };
        assert!((p.coupling(0, &["a", "b", "c"]) - 1.0).abs() < 1e-6);

        let mut outer2: HashMap<String, HashMap<u32, f32>> = HashMap::new();
        outer2.insert("a".into(), HashMap::from([(0u32, 0.0f32)]));
        outer2.insert("b".into(), HashMap::from([(0u32, std::f32::consts::PI)]));
        let p2 = Phases {
            map: outer2,
            n_units: 1,
        };
        assert!((p2.coupling(0, &["a", "b"]) + 1.0).abs() < 1e-6);
    }

    #[test]
    fn fewer_than_two_present_terms_is_exactly_zero() {
        let mut outer: HashMap<String, HashMap<u32, f32>> = HashMap::new();
        outer.insert("a".into(), HashMap::from([(0u32, 0.0f32)]));
        let p = Phases {
            map: outer,
            n_units: 1,
        };
        assert_eq!(p.coupling(0, &["a"]), 0.0);
        assert_eq!(p.coupling(0, &["a", "absent"]), 0.0);
        assert_eq!(p.coupling(7, &["a", "absent"]), 0.0);
    }

    #[test]
    fn phase_wraps_into_unit_circle() {
        // Mean at end of stream == mean at start after wrapping.
        assert!((phase_of(10, 1, 10) - 0.0).abs() < 1e-6);
        assert!((phase_of(0, 1, 10) - 0.0).abs() < 1e-6);
        assert!((phase_of(5, 1, 10) - std::f32::consts::PI).abs() < 1e-6);
        // Zero-length stream degenerates to 0, never NaN.
        assert_eq!(phase_of(3, 1, 0), 0.0);
    }

    #[test]
    fn sidecar_round_trips_and_filters() {
        let mut dict: HashMap<String, Vec<(u32, f32)>> = HashMap::new();
        dict.insert("alpha".into(), vec![(0, 0.25), (3, 1.5), (7, 6.0)]);
        dict.insert("beta".into(), vec![(1, 2.25), (2, 5.5)]);
        let dir = std::env::temp_dir().join("kuramoto-lane-test");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("phases.bin");
        write_sidecar(&path, &dict, 9).unwrap();

        let full = load_phases(&path, None).unwrap();
        assert_eq!(full.n_units(), 9);
        assert_eq!(full.n_terms(), 2);
        assert_eq!(full.n_entries(), 5);
        assert_eq!(full.map["alpha"][&3], 1.5f32);

        let keep: HashSet<String> = ["beta".to_string()].into_iter().collect();
        let part = load_phases(&path, Some(&keep)).unwrap();
        assert_eq!(part.n_terms(), 1);
        assert_eq!(part.n_entries(), 2);
        assert!(part.map.contains_key("beta"));
        assert_eq!(part.n_units(), 9); // alignment survives filtering
    }

    #[test]
    fn bad_magic_is_refused() {
        let dir = std::env::temp_dir().join("kuramoto-lane-test-bad");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("junk.bin");
        std::fs::write(&path, b"notmagic-and-short").unwrap();
        assert!(load_phases(&path, None).is_err());
    }
}

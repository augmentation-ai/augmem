//! THE NEED-PRIOR LANE — pre-registered before this
//! file existed. Read it before changing anything here.
//!
//! Mechanism, in one paragraph. `srs.rs` ships `Params::prior()` — a
//! retrieval-strength (FSRS retrievability) prior over a spaced-repetition
//! memory state — pinned OFF at prior_strength = 0.0 because "an SRS trained
//! against a broken retriever learns the retriever's mistakes." The g2
//! params are now FITTED, and this lane wires the prior's semantics into
//! `rank()` for the first time: `unit_score *= 1 + λ·R`, where
//! R = retrievability(S, age) is the FSRS forgetting curve evaluated on a
//! planted per-node memory state. The sim (`needprior-sim.py`,
//! exact FSRS port, fitted params) verified the mechanism's claim: R
//! separates a gold (S=171.99d, R=0.9966) from a distractor (S=0.021d,
//! R=0.2877) EVEN WHEN the distractor's last contact is MORE recent —
//! stability, not recency, is the signal.
//!
//! PLANTED GROUND TRUTH (disclosed in the prereg's RECON CORRECTION): the
//! store carries NO retrieval history, so the memory states the prior needs
//! are PLANTED, deterministically, per the sim's recipes with per-node
//! interval jitter in [0.75, 1.25] (inside the sim's verified ±20%
//! robustness band):
//!   - gold node:      the GOLD recipe (Easy,Good,Good,Easy,Good at
//!                     29/22/14/9/5 days before NOW_REF) -> R ~= 0.9966
//!   - distractor node: the DIST recipe (Forgot,Forgot at 3/1 days before
//!                     NOW_REF) -> R ~= 0.2877, last contact MORE recent
//!   - superseded node: the DIST recipe (a lapsed former gold)
//!   - every other live node: NO history — unstamped — `Params::prior`'s
//!     legitimate `None` (neutral, NOT penalised; factor exactly 1).
//! Roles are WRITE-TIME corpus semantics read once at sidecar build; the
//! query path never sees them. This is a planted-structure arm; the
//! `--prior-shuffle` falsifier arm (fixed-seed Fisher-Yates over the state
//! TRIPLES, node ids keep position) destroys role structure while
//! preserving the state multiset.
//!
//! THE QUERYLESS COROLLARY (registered falsifier): the fusion is
//! boost-only multiplicative on units ALREADY in `unit_scores`, so it is
//! arithmetically unreachable for an absent-rank gold (MissClass::
//! NoDiscriminatingTerm — no query term reached it). Any rank "-" <-> rank
//! change between the noop and an armed arm is contamination and VOIDS the
//! run.
//!
//! RULES THIS LANE LIVES UNDER (the Kuramoto/E5 Amendment pattern EXACTLY):
//!   1. VOTE-NEVER-DISPLACE. `unit_score *= 1 + λ·R` with R in (0,1] and
//!      unstamped -> 1: the factor is >= 1 always. No unit is ever removed,
//!      down-weighted, or zeroed. Order between units CAN change (that is
//!      the mechanism); no unit's score is ever lowered.
//!   2. OFF BY DEFAULT. `Weights::prior = 0.0` and `Index::prior_boosts =
//!      None` reproduce today's bit-identical scores. The lane exists only
//!      when `grade` passes `--prior λ` with λ > 0 AND a history sidecar is
//!      attached. λ < 0 is refused at the CLI (vote displacement).
//!   3. NO STORE WRITES. States persist to a sidecar OUTSIDE the store
//!      (`<store>-sidecar/prior-histories-v1.bin`), built once on the first
//!      armed run and loaded thereafter.
//!   4. PARAMS FROZEN. The FSRS w-vector below is the FITTED g2 vector
//!      (the offline g2 calibration table), frozen INTO this file so the
//!      arm cannot drift with a later refit. It is not read at runtime.
//!
//! UNIT-ALIGNMENT CONTRACT. States are keyed by NODE id; converted to a
//! per-unit boost array aligned with the index's own unit numbering at
//! attach time (`attach_prior`), which refuses a unit-count mismatch (a
//! misaligned table is silently wrong, which is worse than loudly absent).

use crate::node::Node;
use crate::store::{Result, Store};
use std::collections::HashSet;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"NEEDPRI1";
const VERSION: u32 = 1;

/// The sim's NOW anchor (EPOCH + 30d), fixed in the prereg.
pub const NOW_REF: i64 = 1_759_592_000;

/// The prereg's per-node jitter rng constant.
const RNG_CONST: u64 = 0x4EED_0000_0000_0001;
/// The shuffle control's fixed seed.
const SHUFFLE_SEED: u64 = 0x4EED_C1D5_5EED;

/// THE FROZEN FITTED g2 FSRS w-vector, frozen here per prereg rule 4 so the arm cannot drift with a
/// refit.
pub const FITTED_W: [f64; 19] = [
    0.10494909882545475,
    82.14609548140572,
    3.173,
    93.5259461402893,
    0.9003780155181884,
    1.63116455078125,
    5.222797393798827,
    -0.1325225830078125,
    0.3778064902871847,
    0.4995614290237427,
    1.01925,
    3.3293724060058594,
    -0.6077233161150275,
    0.166528125,
    -1.6927066780811417,
    0.36171875,
    84.97522685502189,
    0.51655,
    0.6621,
];

const FACTOR: f64 = 19.0 / 81.0;
const DECAY: f64 = -0.5;
const SECS_PER_DAY: f64 = 86_400.0;

// ---------------------------------------------------------------------------
// THE FSRS CORE (exact port of srs.rs / the sim; params frozen above)
// ---------------------------------------------------------------------------

#[inline]
fn s0(g: usize) -> f64 {
    FITTED_W[g - 1]
}
#[inline]
fn d0(g: usize) -> f64 {
    (FITTED_W[4] - (FITTED_W[5] * (g as f64 - 1.0)).exp() + 1.0).clamp(1.0, 10.0)
}
#[inline]
fn difficulty_next(d: f64, g: usize) -> f64 {
    let delta = -FITTED_W[6] * (g as f64 - 3.0);
    let dp = d + delta * ((10.0 - d) / 9.0);
    (FITTED_W[7] * d0(4) + (1.0 - FITTED_W[7]) * dp).clamp(1.0, 10.0)
}

/// One review: grade g in {1=Forgot,2=Hard,3=Good,4=Easy} at elapsed `days`
/// since the previous review, returning (S', D').
fn review(s: f64, d: f64, g: usize, days: f64) -> (f64, f64) {
    let r = retrievability(s, days);
    let s2 = if g == 1 {
        // Forgot: post-lapse stability, capped at the pre-lapse S (srs.rs).
        (FITTED_W[11]
            * d.max(1e-6).powf(-FITTED_W[12])
            * ((s + 1.0).powf(FITTED_W[13]) - 1.0)
            * (FITTED_W[14] * (1.0 - r)).exp())
        .min(s)
    } else {
        let h = if g == 2 { FITTED_W[15] } else { 1.0 };
        let b = if g == 4 { FITTED_W[16] } else { 1.0 };
        s * (1.0
            + (11.0 - d)
                * s.max(1e-6).powf(-FITTED_W[9])
                * ((FITTED_W[10] * (1.0 - r)).exp() - 1.0)
                * h
                * b
                * FITTED_W[8].exp())
    };
    (s2.max(0.01), difficulty_next(d, g))
}

/// FSRS retrievability: R = (1 + (19/81)·t/S)^(-1/2), t in days. Identical
/// to `srs.rs::Memory::retrievability`.
#[inline]
pub fn retrievability(s: f64, days: f64) -> f64 {
    let t = days.max(0.0);
    (1.0 + FACTOR * (t / s.max(1e-6))).powf(DECAY)
}

// ---------------------------------------------------------------------------
// THE RECIPES (the sim's, with preregistered per-node interval jitter)
// ---------------------------------------------------------------------------

/// The sim's GOLD recipe: (grade, days-before-NOW_REF), chronological.
const GOLD_RECIPE: &[(usize, f64)] = &[(4, 29.0), (3, 22.0), (3, 14.0), (4, 9.0), (3, 5.0)];
/// The sim's DISTRACTOR recipe — ends MORE recently (1d) than the gold (5d).
const DIST_RECIPE: &[(usize, f64)] = &[(1, 3.0), (1, 1.0)];

/// Replay a recipe at a given interval scale, returning (S, D, last_review_at).
fn replay(recipe: &[(usize, f64)], scale: f64) -> (f64, f64, i64) {
    let mut s = 0.0;
    let mut d = 0.0;
    let mut prev: i64 = 0;
    for (i, (g, off)) in recipe.iter().enumerate() {
        let at = NOW_REF - (off * scale * SECS_PER_DAY) as i64;
        if i == 0 {
            s = s0(*g);
            d = d0(*g);
        } else {
            let days = (at - prev) as f64 / SECS_PER_DAY;
            let (s2, d2) = review(s, d, *g, days);
            s = s2;
            d = d2;
        }
        prev = at;
    }
    (s, d, prev)
}

// ---------------------------------------------------------------------------
// THE STATE TABLE
// ---------------------------------------------------------------------------

/// The planted memory states: (node id -> (S, D, last_review_at)), plus the
/// number of nodes that were stamped. NOW_REF is the fixed constant above.
#[derive(Debug, Default, Clone)]
pub struct PriorStates {
    /// Node-id-sorted (node id, S, D, last_review_at). Sorted so two builds
    /// of the same store produce byte-identical sidecars (prereg determinism).
    pub states: Vec<(u64, f64, f64, i64)>,
}

impl PriorStates {
    /// THE PRIOR: R = retrievability(S, (NOW_REF - last)/86400), in (0, 1].
    /// The gold recipe yields ~= 0.9966; the dist recipe ~= 0.2877 with a
    /// MORE recent last contact — stability, not recency, is the signal.
    #[inline]
    pub fn boost(&self, i: usize) -> f64 {
        let (nid, s, _d, last) = self.states[i];
        let _ = nid;
        retrievability(s, (NOW_REF - last) as f64 / SECS_PER_DAY)
    }
}

// ---------------------------------------------------------------------------
// SIDE CAR PATH
// ---------------------------------------------------------------------------

/// `<parent>/<store-name>-sidecar/prior-histories-v1.bin` — deliberately
/// OUTSIDE the store directory; the lane never writes into the store.
pub fn sidecar_path(store_path: &Path) -> PathBuf {
    let name = store_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "store".into());
    let side = format!("{name}-sidecar");
    match store_path.parent() {
        Some(p) => p.join(side).join("prior-histories-v1.bin"),
        None => PathBuf::from(side).join("prior-histories-v1.bin"),
    }
}

// ---------------------------------------------------------------------------
// THE LAB RNG (splitmix64, lab.rs:95-98 — same stream as lane_recency)
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_add(0x9E37_79B9_7F4A_7C15))
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

// ---------------------------------------------------------------------------
// BUILD (planted states; persisted; never rebuilt at query time)
// ---------------------------------------------------------------------------

/// Role of a node for planting purposes, computed by the caller from the
/// unsealed qsets (write-time corpus semantics; the query path never sees
/// roles). Priority when a node somehow carries several: gold wins (it is
/// the ground truth), then distractor, then superseded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Gold,
    Distractor,
    Superseded,
}

/// Build the planted state table over the store's LIVE nodes. Pure function
/// of (node id, role): same inputs -> byte-identical sidecar.
pub fn build_states(
    store: &Store,
    golds: &HashSet<u64>,
    distractors: &HashSet<u64>,
    superseded: &HashSet<u64>,
    persist_to: Option<&Path>,
) -> Result<PriorStates> {
    let mut states: Vec<(u64, f64, f64, i64)> = Vec::new();
    store.for_each_node(&mut |node: Node| {
        if !node.is_live() {
            return true;
        }
        let role = if golds.contains(&node.id) {
            Some(Role::Gold)
        } else if distractors.contains(&node.id) {
            Some(Role::Distractor)
        } else if superseded.contains(&node.id) {
            Some(Role::Superseded)
        } else {
            None
        };
        let Some(role) = role else {
            return true; // background: unstamped, factor exactly 1
        };
        // Prereg, fixed: `Rng::new(0x4EED_0000_0000_0001 ^ node.id); u = rng.unit();`
        // interval scale = 0.75 + 0.5·u ∈ [0.75, 1.25] — inside the sim's
        // verified ±20% robustness band.
        let mut rng = Rng::new(RNG_CONST ^ node.id);
        let u = rng.unit();
        let scale = 0.75 + 0.5 * u;
        let recipe = match role {
            Role::Gold => GOLD_RECIPE,
            Role::Distractor | Role::Superseded => DIST_RECIPE,
        };
        let (s, d, last) = replay(recipe, scale);
        states.push((node.id, s, d, last));
        true
    })?;
    // Node-id-sorted: deterministic sidecar bytes regardless of scan order.
    states.sort_by_key(|s| s.0);
    if let Some(path) = persist_to {
        write_sidecar(path, &states)?;
    }
    Ok(PriorStates { states })
}

/// The shuffled-history control (prereg, registered falsifier arm):
/// fixed-seed Fisher-Yates over the state TRIPLES — node ids keep their
/// sorted positions, the (S, D, last) triples are permuted. Role structure
/// destroyed, state multiset preserved.
pub fn shuffled(states: &PriorStates) -> PriorStates {
    let n = states.states.len();
    let mut idx: Vec<usize> = (0..n).collect();
    let mut rng = Rng::new(SHUFFLE_SEED);
    for i in (1..n).rev() {
        let j = (rng.next() % (i as u64 + 1)) as usize;
        idx.swap(i, j);
    }
    let states: Vec<(u64, f64, f64, i64)> = states
        .states
        .iter()
        .enumerate()
        .map(|(i, (nid, _, _, _))| {
            let (_, s, d, last) = states.states[idx[i]];
            (*nid, s, d, last)
        })
        .collect();
    PriorStates { states }
}

// ---------------------------------------------------------------------------
// PERSIST / LOAD
// ---------------------------------------------------------------------------

/// File layout, little-endian: MAGIC, u32 version, u64 n, then n × (u64 node
/// id, f64 S, f64 D, i64 last_review_at) in node-id order.
fn write_sidecar(path: &Path, states: &[(u64, f64, f64, i64)]) -> Result<()> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        crate::http_auth::ensure_dir_no_symlink_ancestors(dir, false)
            .map_err(|e| crate::store::StoreError::Backend(format!("prior sidecar: {e}")))?;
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
        .map_err(|e| crate::store::StoreError::Backend(format!("prior sidecar: {e}")))?;
    let meta = f
        .metadata()
        .map_err(|e| crate::store::StoreError::Backend(format!("prior sidecar: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(crate::store::StoreError::Backend(
            "prior sidecar: not a regular file".into(),
        ));
    }
    let mut w = BufWriter::new(f);
    let be = |e: std::io::Error| crate::store::StoreError::Backend(format!("prior sidecar: {e}"));
    w.write_all(MAGIC).map_err(be)?;
    w.write_all(&VERSION.to_le_bytes()).map_err(be)?;
    w.write_all(&(states.len() as u64).to_le_bytes())
        .map_err(be)?;
    for (nid, s, d, last) in states {
        w.write_all(&nid.to_le_bytes()).map_err(be)?;
        w.write_all(&s.to_le_bytes()).map_err(be)?;
        w.write_all(&d.to_le_bytes()).map_err(be)?;
        w.write_all(&last.to_le_bytes()).map_err(be)?;
    }
    w.flush().map_err(be)?;
    Ok(())
}

/// Load the sidecar. Refuses a bad magic or version loudly.
pub fn load_states(path: &Path) -> Result<PriorStates> {
    crate::augmemdb::refuse_symlink_ancestors(path)
        .map_err(|e| crate::store::StoreError::Backend(format!("prior sidecar: {e}")))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts
        .open(path)
        .map_err(|e| crate::store::StoreError::Backend(format!("prior sidecar: {e}")))?;
    let be = |e: std::io::Error| crate::store::StoreError::Backend(format!("prior sidecar: {e}"));
    let meta = f.metadata().map_err(be)?;
    if !meta.file_type().is_file() {
        return Err(crate::store::StoreError::Backend(
            "prior sidecar: not a regular file".into(),
        ));
    }
    let file_len = meta.len();
    let mut r = BufReader::new(f);
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic).map_err(be)?;
    if &magic != MAGIC {
        return Err(crate::store::StoreError::Backend(
            "prior sidecar: bad magic — not a prior-histories-v1 file".into(),
        ));
    }
    let mut u32b = [0u8; 4];
    r.read_exact(&mut u32b).map_err(be)?;
    let version = u32::from_le_bytes(u32b);
    if version != VERSION {
        return Err(crate::store::StoreError::Backend(format!(
            "prior sidecar: version {version} != {VERSION}"
        )));
    }
    let mut u64b = [0u8; 8];
    r.read_exact(&mut u64b).map_err(be)?;
    let n_u64 = u64::from_le_bytes(u64b);
    let min_total = n_u64
        .checked_mul(32)
        .and_then(|v| v.checked_add(20))
        .ok_or_else(|| crate::store::StoreError::Backend("prior sidecar: count overflow".into()))?;
    if file_len < min_total {
        return Err(crate::store::StoreError::Backend(format!(
            "prior sidecar truncated: len={file_len} < min={min_total}"
        )));
    }
    let n = usize::try_from(n_u64)
        .map_err(|_| crate::store::StoreError::Backend("prior sidecar: count overflow".into()))?;
    let mut f64b = [0u8; 8];
    let mut states = Vec::with_capacity(n);
    for _ in 0..n {
        r.read_exact(&mut u64b).map_err(be)?;
        let nid = u64::from_le_bytes(u64b);
        r.read_exact(&mut f64b).map_err(be)?;
        let s = f64::from_le_bytes(f64b);
        r.read_exact(&mut f64b).map_err(be)?;
        let d = f64::from_le_bytes(f64b);
        if !s.is_finite() || !d.is_finite() {
            return Err(crate::store::StoreError::Backend(
                "prior sidecar: non-finite float value".into(),
            ));
        }
        r.read_exact(&mut u64b).map_err(be)?;
        let last = i64::from_le_bytes(u64b);
        states.push((nid, s, d, last));
    }
    Ok(PriorStates { states })
}

// ---------------------------------------------------------------------------
// TESTS — the recipes against the sim's published numbers, the shuffle
// control, the sidecar round-trip, all without a store.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// The sim's exact numbers (needprior-sim.py, FITTED params):
    /// GOLD S=171.988d R=0.9966; DIST S=0.021d R=0.2877, and the distractor
    /// ends MORE recently. Scale 1.0 = no jitter.
    #[test]
    fn recipes_reproduce_the_sim() {
        let (sg, dg, lg) = replay(GOLD_RECIPE, 1.0);
        let (sd, dd, ld) = replay(DIST_RECIPE, 1.0);
        assert!((sg - 171.988).abs() < 0.01, "gold S {sg}");
        assert!((sd - 0.021).abs() < 0.001, "dist S {sd}");
        let rg = retrievability(sg, (NOW_REF - lg) as f64 / SECS_PER_DAY);
        let rd = retrievability(sd, (NOW_REF - ld) as f64 / SECS_PER_DAY);
        assert!((rg - 0.9966).abs() < 0.0005, "gold R {rg}");
        assert!((rd - 0.2877).abs() < 0.0005, "dist R {rd}");
        // The whole point: the distractor was contacted MORE recently.
        assert!(ld > lg, "dist last {ld} must be > gold last {lg}");
        assert!(rg > 0.9 && rd < 0.6, "the sim's RECIPE OK gate");
        let _ = (dg, dd);
    }

    /// Jitter band [0.75, 1.25] keeps the separation (sim: 1.50–1.59x at
    /// λ=1 across ±20%).
    #[test]
    fn jitter_band_preserves_separation() {
        for scale in [0.75, 0.9, 1.0, 1.1, 1.25] {
            let (sg, _, lg) = replay(GOLD_RECIPE, scale);
            let (sd, _, ld) = replay(DIST_RECIPE, scale);
            let rg = retrievability(sg, (NOW_REF - lg) as f64 / SECS_PER_DAY);
            let rd = retrievability(sd, (NOW_REF - ld) as f64 / SECS_PER_DAY);
            assert!(rg > 0.99, "scale {scale}: gold R {rg}");
            assert!(rd < 0.35, "scale {scale}: dist R {rd}");
            // The distractor STILL ends more recently at every scale.
            assert!(ld > lg);
        }
    }

    #[test]
    fn shuffle_preserves_multiset_and_ids() {
        let states: Vec<(u64, f64, f64, i64)> = (0..500u64)
            .map(|i| (i, i as f64 * 1.5, 5.0, NOW_REF - (i as i64 % 30) * 86_400))
            .collect();
        let s = PriorStates { states };
        let sh = shuffled(&s);
        assert_eq!(sh.states.len(), s.states.len());
        for (a, b) in s.states.iter().zip(sh.states.iter()) {
            assert_eq!(a.0, b.0);
        }
        let key = |v: &Vec<(u64, f64, f64, i64)>| {
            let mut t: Vec<(u64, f64, i64)> = v.iter().map(|(n, _, d, l)| (*n, *d, *l)).collect();
            t.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            t
        };
        // (D, last) multiset preserved (S is a function of the recipe; with
        // these synthetic values it varies too — check via full triples).
        let mut t1: Vec<(f64, f64, i64)> =
            s.states.iter().map(|(_, a, b, c)| (*a, *b, *c)).collect();
        let mut t2: Vec<(f64, f64, i64)> =
            sh.states.iter().map(|(_, a, b, c)| (*a, *b, *c)).collect();
        t1.sort_by(|x, y| x.partial_cmp(y).unwrap());
        t2.sort_by(|x, y| x.partial_cmp(y).unwrap());
        assert_eq!(t1, t2);
        assert_ne!(s.states, sh.states);
        let _ = key;
    }

    #[test]
    fn sidecar_round_trips() {
        let states = vec![
            (7u64, 171.9f64, 5.2f64, NOW_REF - 5 * 86_400),
            (2, 0.021, 9.9, NOW_REF - 86_400),
        ];
        let dir = std::env::temp_dir().join("needprior-lane-test");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("states.bin");
        write_sidecar(&path, &states).unwrap();
        let l = load_states(&path).unwrap();
        assert_eq!(l.states.len(), states.len());
        for (a, b) in states.iter().zip(l.states.iter()) {
            assert_eq!(a.0, b.0);
            assert!((a.1 - b.1).abs() < 1e-12);
            assert_eq!(a.3, b.3);
        }
    }

    #[test]
    fn bad_magic_is_refused() {
        let dir = std::env::temp_dir().join("needprior-lane-test-bad");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("junk.bin");
        std::fs::write(&path, b"notmagic-and-short").unwrap();
        assert!(load_states(&path).is_err());
    }
}

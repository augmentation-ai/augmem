//! S2-dense second stage: re-score the S2 top-N shortlist with nomic-embed-text-v1.5 plus the optional
//! encoder adapter, through the existing encoder seam — no new weights, no other models.
//!
//! Arms (each flag-gated; all off = byte-identical pass-through):
//!   SUBSTRATE_DENSE_RERANK=1     exact re-score: encode each shortlist doc in
//!                              the document shape (search_document: prefix,
//!                              same era recipe) through the resident encoder
//!                              and cosine against the query vector (which
//!                              was encoded with 'search_query: '). Fuse:
//!                              final = z(dense_cos) + alpha * rank_prior,
//!                              alpha = SUBSTRATE_DENSE_ALPHA (default 2),
//!                              rank prior = (n - rank)/n over the incoming
//!                              shortlist order (0-based rank).
//!   SUBSTRATE_DENSE_MAXSIM=1     sentence/turn-level max-sim: per doc, split
//!                              the content into sentences/turns, encode each
//!                              in the document shape, take the MAX cosine vs
//!                              the query vector; final = z(maxsim) + alpha*rank.
//!                              (When both flags set, score = z(cos) + z(maxsim)
//!                              + alpha*rank.)
//!   SUBSTRATE_DENSE_ALPHA        rank-prior weight (default 2; sweep 1/2/4).
//!   SUBSTRATE_DENSE_TOPN         keep top N after fusion (default = shortlist len).
//!   SUBSTRATE_S2_WT            the s2_rescore_with_cos stored-vector cosine
//!                             feature (wired in the S2 block; sweep 0.5/1/2).
//!   SUBSTRATE_DENSE_PPR=1        shortlist-scoped PPR over the STORED dense
//!                              relations edges (Index::stored_dense_edges):
//!                              seed mass on the S2-ordered shortlist, 2 hops,
//!                              damping 0.85, edge weight = stored cosine;
//!                              added as a z-normalised term.
//!
//! Splitting: sentences = content split on sentence enders / newlines;
//! turn-level = 'Speaker:' turns and 'Date:'/'Title:' header lines are kept
//! as their own units. Encoding budget: at most SUBSTRATE_DENSE_MAX_UNITS
//! (default 12) units per doc — bounded p95.
//!
//! NO SQL, NO sidecars, NO other models: everything rides the store's own
//! era encoder (nomic + optional dense adapter = NOMIC_ADAPTER env) and the
//! index's stored vectors.

use std::collections::HashMap;

/// Sentence/turn split: header lines (Date:/Title:/Speaker:), then sentences.
pub fn split_units(content: &str, max_units: usize) -> Vec<String> {
    let mut units: Vec<String> = Vec::new();
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let is_header = ["Date:", "Title:", "Speaker:", "Participants:"]
            .iter()
            .any(|p| t.starts_with(p));
        if is_header {
            units.push(t.to_string());
            continue;
        }
        // sentence split on .!? followed by space/end, keeping it crude+deterministic
        let mut cur = String::new();
        for tok in t.split_inclusive(&['.', '!', '?'][..]) {
            cur.push_str(tok);
            if tok.ends_with('.') || tok.ends_with('!') || tok.ends_with('?') {
                let s = cur.trim().to_string();
                if !s.is_empty() {
                    units.push(s);
                }
                cur.clear();
            }
        }
        let rest = cur.trim();
        if !rest.is_empty() {
            units.push(rest.to_string());
        }
        if units.len() >= max_units {
            break;
        }
    }
    units.truncate(max_units.max(1));
    units
}

/// z-normalise (population); empty -> empty; constant -> zeros.
pub fn z_norm(xs: &[f64]) -> Vec<f64> {
    if xs.is_empty() {
        return vec![];
    }
    let n = xs.len() as f64;
    let mean = xs.iter().sum::<f64>() / n;
    let var = xs.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / n;
    let std = var.sqrt().max(1e-9);
    xs.iter().map(|x| (x - mean) / std).collect()
}

/// z-normalised signal gated by its own spread (see fuse_dense note).
fn scaled_z(vals: &[Option<f64>], zgate: bool) -> Vec<f64> {
    let raw: Vec<f64> = vals.iter().map(|c| c.unwrap_or(0.0)).collect();
    let z = z_norm(&raw);
    if !zgate || raw.is_empty() {
        return z;
    }
    let spread = (raw.iter().cloned().fold(f64::MIN, f64::max)
        - raw.iter().cloned().fold(f64::MAX, f64::min))
    .clamp(0.0, 1.0);
    z.into_iter().map(|v| v * spread).collect()
}

/// Cosine between two f32 vectors (both L2-normalised by the encoder, but
/// compute defensively).
pub fn cosine(a: &[f32], b: &[f32]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt();
    let nb: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt();
    if na <= 0.0 || nb <= 0.0 {
        return 0.0;
    }
    (dot / (na * nb)) as f64
}

/// Shortlist-scoped PPR over the stored dense relations edges.
/// `shortlist` in S2 order (rank prior seeds: weight (n-rank)/n normalised).
/// 2 hops, damping 0.85, edge weight = stored cosine (already in [0,1]-ish).
pub fn shortlist_ppr(
    shortlist: &[u64],
    edges: &HashMap<(u64, u64), f32>,
    hops: usize,
    damping: f64,
) -> HashMap<u64, f64> {
    let n = shortlist.len();
    let mut mass: HashMap<u64, f64> = HashMap::new();
    if n == 0 {
        return mass;
    }
    // seed: rank prior mass
    let total: f64 = (1..=n).map(|i| i as f64).sum();
    for (i, &id) in shortlist.iter().enumerate() {
        mass.insert(id, (n - i) as f64 / total);
    }
    // adjacency among shortlist members only (bounds work + keeps it local)
    let set: std::collections::HashSet<u64> = shortlist.iter().copied().collect();
    let mut adj: HashMap<u64, Vec<(u64, f64)>> = HashMap::new();
    for (&(a, b), &w) in edges {
        let w = w as f64;
        if !w.is_finite() || w <= 0.0 {
            continue;
        }
        let (u, v) = if set.contains(&a) && set.contains(&b) {
            (a, b)
        } else {
            continue;
        };
        adj.entry(u).or_default().push((v, w));
        adj.entry(v).or_default().push((u, w));
    }
    for _ in 0..hops {
        let mut next: HashMap<u64, f64> = HashMap::new();
        for (&u, &m) in &mass {
            // (1 - damping) stays at u; damping share spreads over outgoing
            // stored-cosine weights; dangling (no in-shortlist edges) keeps all.
            let out = adj.get(&u).cloned().unwrap_or_default();
            let wsum: f64 = out.iter().map(|(_, w)| *w).sum();
            *next.entry(u).or_insert(0.0) += (1.0 - damping) * m;
            if wsum <= 0.0 {
                *next.get_mut(&u).unwrap() += damping * m;
            } else {
                for (v, w) in &out {
                    *next.entry(*v).or_insert(0.0) += damping * m * (w / wsum);
                }
            }
        }
        mass = next;
    }
    mass
}

/// The fused second-stage order.
/// `docs` = (shortlist id in S2 rank order, its content already in the
/// DOCUMENT shape ready to encode). `doc_vecs`/`unit_vecs` come from the
/// resident encoder (caller does the encoding — this fn stays model-free
/// and testable). `edges` = stored dense relations (PPR arm).
pub fn fuse_dense(
    shortlist: &[u64],
    doc_cos: &[Option<f64>],
    unit_max_cos: &[Option<f64>],
    edges: Option<&HashMap<(u64, u64), f32>>,
    alpha: f64,
    topn: usize,
    use_maxsim: bool,
    use_ppr: bool,
) -> Vec<u64> {
    let n = shortlist.len();
    if n == 0 {
        return vec![];
    }
    let rank_prior: Vec<f64> = (0..n).map(|i| (n - i) as f64 / n as f64).collect();

    let mut terms: Vec<Vec<f64>> = vec![Vec::new(); n];
    // Spread gate: the dense document cosine over a real pool is FLAT (z-noise ±1.7) and a raw z-term
    // swamps alpha*rank prior — dev recall collapsed 203 -> 121. Scale each z-term by its own
    // signal spread (max-min clamped to [0,1]): flat -> tiny tie-breaker, discriminative -> full z.
    // SUBSTRATE_DENSE_ZGATE=0 restores the raw shape.
    let zgate = std::env::var("SUBSTRATE_DENSE_ZGATE").as_deref() != Ok("0");
    // arm 1: exact dense cosine
    if doc_cos.iter().any(|c| c.is_some()) {
        let z = scaled_z(doc_cos, zgate);
        for i in 0..n {
            terms[i].push(z[i]);
        }
    }
    // arm 2: sentence/turn max-sim
    if use_maxsim && unit_max_cos.iter().any(|c| c.is_some()) {
        let z = scaled_z(unit_max_cos, zgate);
        for i in 0..n {
            terms[i].push(z[i]);
        }
    }
    // arm 3: PPR over stored dense edges
    if use_ppr {
        if let Some(e) = edges {
            let ppr = shortlist_ppr(shortlist, e, 2, 0.85);
            let vals: Vec<f64> = shortlist
                .iter()
                .map(|id| ppr.get(id).copied().unwrap_or(0.0))
                .collect();
            let z = z_norm(&vals);
            for i in 0..n {
                terms[i].push(z[i]);
            }
        }
    }
    // combine: sum of z-terms + alpha * rank prior
    let mut fused: Vec<(u64, f64, usize)> = Vec::with_capacity(n);
    for i in 0..n {
        let t = terms[i].iter().sum::<f64>();
        fused.push((shortlist[i], t + alpha * rank_prior[i], i));
    }
    fused.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.2.cmp(&b.2)));
    fused.truncate(topn.min(n));
    fused.into_iter().map(|(id, _, _)| id).collect()
}

// ---------------------------------------------------------------- fixtures

#[cfg(test)]
mod tests {
    use super::*;

    // The fuse tests read or set SUBSTRATE_DENSE_ZGATE, a process-wide variable; serialize them.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn env_guard() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn split_units_sentences_and_turns() {
        let c = "Date: 2026/01/02\nSpeaker: Sam\nWe reviewed the budget. It passed!\n\nSpeaker: Alex\nNoted the quota change.";
        let u = split_units(c, 12);
        assert_eq!(u[0], "Date: 2026/01/02");
        assert!(u.contains(&"We reviewed the budget.".to_string()));
        assert!(u.contains(&"It passed!".to_string()));
        assert!(u.iter().any(|s| s.contains("Noted the quota change")));
    }

    #[test]
    fn split_units_honours_cap() {
        let c = (0..30)
            .map(|i| format!("Sentence {i}. "))
            .collect::<String>();
        assert_eq!(split_units(&c, 5).len(), 5);
    }

    #[test]
    fn z_norm_moments_and_constant() {
        let z = z_norm(&[1.0, 2.0, 3.0]);
        let m = z.iter().sum::<f64>() / 3.0;
        assert!(m.abs() < 1e-9);
        assert_eq!(z_norm(&[4.2, 4.2]), [0.0, 0.0]);
        assert!(z_norm(&[]).is_empty());
    }

    #[test]
    fn cosine_shapes() {
        let a = [1.0f32, 0.0];
        let b = [0.0f32, 1.0];
        assert!((cosine(&a, &a) - 1.0).abs() < 1e-6);
        assert!(cosine(&a, &b).abs() < 1e-6);
        assert_eq!(cosine(&a, &[1.0]), 0.0); // length mismatch -> 0
    }

    #[test]
    fn ppr_mass_stays_on_shortlist_and_follows_edges() {
        let sl = [10u64, 20, 30];
        let mut e = HashMap::new();
        e.insert((10u64, 20u64), 0.9f32); // strong edge 10<->20
        let m = shortlist_ppr(&sl, &e, 2, 0.85);
        let total: f64 = sl.iter().map(|id| m.get(id).copied().unwrap_or(0.0)).sum();
        assert!((total - 1.0).abs() < 1e-6, "mass conserved: {total}");
        assert!(m[&20] > m[&30], "edge-connected node beats isolated: {m:?}");
    }

    /// Fusion: a doc whose exact dense cosine is the only signal rises to the
    /// front over rank prior when the z-gap dominates alpha; and with alpha
    /// high, rank order wins for near-equal cosines.
    #[test]
    fn fuse_dense_alpha_sweep() {
        let _env = env_guard();
        let sl = [1u64, 2, 3];
        // id 3 (rank last) has a much higher cosine
        let cos = [Some(0.1), Some(0.12), Some(0.9)];
        let none_max = [None, None, None];
        let a1 = fuse_dense(&sl, &cos, &none_max, None, 1.0, 10, false, false);
        assert_eq!(a1[0], 3, "z-gap dominates alpha=1: {a1:?}");
        // near-identical cosines + alpha=4 -> rank order preserved
        let flat = [Some(0.5), Some(0.5), Some(0.5)];
        let a4 = fuse_dense(&sl, &flat, &none_max, None, 4.0, 10, false, false);
        assert_eq!(
            a4,
            vec![1, 2, 3],
            "constant cosines -> pure rank prior: {a4:?}"
        );
        // max-sim arm flips a middle doc when it holds the best sentence
        let ms = [Some(0.9), Some(0.1), Some(0.1)];
        let both = fuse_dense(&sl, &flat, &ms, None, 1.0, 10, true, false);
        assert_eq!(both[0], 1, "max-sim lifts the sentence-match doc: {both:?}");
        // PPR arm with a strong edge 2<->3 lifts 2 above its rank
        let mut e = HashMap::new();
        e.insert((2u64, 3u64), 0.95f32);
        let p = fuse_dense(&sl, &flat, &none_max, Some(&e), 4.0, 10, false, true);
        assert_eq!(p[0], 1, "rank prior still first under flat signal");
        assert!(p[1] == 2, "ppr lifts edge-connected 2 above 3: {p:?}");
    }

    /// TOPN truncation.
    #[test]
    fn fuse_dense_topn() {
        let _env = env_guard();
        std::env::set_var("SUBSTRATE_DENSE_ZGATE", "0"); // raw prototype shape
        let sl = [1u64, 2, 3, 4];
        let cos = [Some(0.1), Some(0.2), Some(0.3), Some(0.4)];
        let out = fuse_dense(&sl, &cos, &[None; 4], None, 2.0, 2, false, false);
        std::env::remove_var("SUBSTRATE_DENSE_ZGATE");
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], 4);
    }

    /// Spread gate: a FLAT cosine distribution degrades to a tie-breaker —
    /// the best-ranked id keeps the lead (dev-measured failure mode).
    #[test]
    fn fuse_dense_spread_gates_flat_signals() {
        let _env = env_guard();
        let sl = [1u64, 2, 3, 4];
        // near-flat: tiny spread 0.3 -> z term (±0.3) < alpha2 prior span (2.0)
        let flat = [Some(0.48), Some(0.49), Some(0.5), Some(0.51)];
        std::env::set_var("SUBSTRATE_DENSE_ZGATE", "1");
        let out = fuse_dense(&sl, &flat, &[None; 4], None, 2.0, 10, false, false);
        std::env::remove_var("SUBSTRATE_DENSE_ZGATE");
        assert_eq!(
            out,
            vec![1, 2, 3, 4],
            "rank prior preserved under flat signal: {out:?}"
        );
        // wide spread (0.1..0.9): a big cosine gap CAN override rank prior
        let wide = [Some(0.1), Some(0.15), Some(0.2), Some(0.9)];
        std::env::set_var("SUBSTRATE_DENSE_ZGATE", "1");
        let out2 = fuse_dense(&sl, &wide, &[None; 4], None, 2.0, 10, false, false);
        std::env::remove_var("SUBSTRATE_DENSE_ZGATE");
        assert_eq!(out2[0], 4, "discriminative signal still lifts: {out2:?}");
    }
}

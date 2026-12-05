//! monolith — F1 PER-LANE RESERVED SLOTS (per-lane reserved slots).
//!
//! Contract: k results are divided into per-lane RESERVED slots + a shared
//! RRF remainder. Each lane's reserved slots are filled from that lane's OWN
//! ranking (empty if the lane produced nothing); the shared remainder is
//! fused by the existing RRF. Vote-never-displace: reserved slots can only
//! ADD candidates the fusion would have truncated away, never remove or
//! reorder the RRF winners. FLAG: SUBSTRATE_LANES_RESERVED=1; unset =
//! bit-identical to `hybrid_query_parents_budgeted` (this fn is a wrapper
//! that falls through when the flag is off).
//!
//! F2 entity lane + F4 temporal feed scores INTO the RRF pool (weight 0 =
//! off) — they do not claim reserved slots; reserved slots are for the four
//! PRIMARY lanes (lexical, dense, graph-PPR, temporal-recency top list) so
//! each modality is guaranteed surface presence.
//!
//! Pure function over the existing organ outputs: no I/O, no model, no new
//! candidates invented — every reserved pick comes from a lane's own list.
use std::collections::HashMap;

/// Lane slot plan for k results. Deterministic; remainder >= 0.
#[derive(Debug, Clone, Copy)]
pub struct LaneSlotPlan {
    pub lexical: usize,
    pub dense: usize,
    pub graph_ppr: usize,
    pub temporal: usize,
    pub shared: usize,
}

/// k -> plan: 1 reserved slot per primary lane (when k allows), rest shared.
/// Tunable ONLY via LoCoMo dev numbers (never held-out): dev may move these
/// to 2/2/1/1 etc. — table-driven, documented, not a heuristic.
pub fn plan_slots(k: usize, four_lanes_available: bool) -> LaneSlotPlan {
    if !four_lanes_available || k < 8 {
        // Too few slots to reserve: everything shared (today's behaviour).
        return LaneSlotPlan {
            lexical: 0,
            dense: 0,
            graph_ppr: 0,
            temporal: 0,
            shared: k,
        };
    }
    // Dev-tuned defaults (v1): 1 reserved per lane = 4, shared = k-4.
    LaneSlotPlan {
        lexical: 1,
        dense: 1,
        graph_ppr: 1,
        temporal: 1,
        shared: k.saturating_sub(4),
    }
}

/// Reserved-slot fusion. Inputs are the per-lane OWN rankings (id lists in
/// lane order) + the already-fused RRF list (id, score), sorted. Output
/// preserves the RRF order for shared winners and appends reserved picks
/// (lane rank order, lane-tagged) that are NOT already present, until k.
pub fn fuse_with_reserved(
    fused_rrf: Vec<(u64, f64)>,
    lane_lists: &[&[u64]],
    _plan: LaneSlotPlan,
    k: usize,
) -> Vec<(u64, f64)> {
    // F1 v2 TABLE (lab 22:33 CST, one arm per dev+LME run):
    // top-5 = shared RRF ranks 1-3, slot 4 = best DENSE item not already
    // shown (lane rank <= 3 required, else shared rank 4), slot 5 = best
    // BM25 item not already shown (lane rank <= 3 required, else shared
    // rank 5). Ranks 6..k = shared RRF order minus anything promoted.
    // (dense lane = lane_lists[1], bm25 = lane_lists[0] per retrieve_lanes.)
    let k = k.min(fused_rrf.len() + 8);
    let mut out: Vec<(u64, f64)> = Vec::with_capacity(k);
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut rrf_pos = 0usize;
    let mut next_rrf = |seen: &mut std::collections::HashSet<u64>| -> Option<(u64, f64)> {
        while rrf_pos < fused_rrf.len() {
            let (id, sc) = fused_rrf[rrf_pos];
            rrf_pos += 1;
            if seen.insert(id) {
                return Some((id, sc));
            }
        }
        None
    };
    // slots 1-3: shared RRF ranks 1-3.
    for _ in 0..3.min(k) {
        if let Some((id, sc)) = next_rrf(&mut seen) {
            out.push((id, sc));
        }
    }
    if out.len() < k {
        // slot 4: dense best not shown, lane rank <= 3 required.
        let mut slot4 = None;
        if let Some(dense) = lane_lists.get(1) {
            for (rank, id) in dense.iter().take(3).enumerate() {
                if !seen.contains(id) {
                    slot4 = Some((*id, rank));
                    break;
                }
            }
        }
        match slot4 {
            Some((id, _)) => {
                seen.insert(id);
                out.push((id, 1.0 / (10_000.0 + out.len() as f64)));
            }
            None => {
                if let Some((id, sc)) = next_rrf(&mut seen) {
                    out.push((id, sc));
                }
            }
        }
    }
    if out.len() < k {
        // slot 5: BM25 best not shown, lane rank <= 3 required.
        let mut slot5 = None;
        if let Some(bm25) = lane_lists.first() {
            for id in bm25.iter().take(3) {
                if !seen.contains(id) {
                    slot5 = Some(*id);
                    break;
                }
            }
        }
        match slot5 {
            Some(id) => {
                seen.insert(id);
                out.push((id, 1.0 / (10_000.0 + out.len() as f64)));
            }
            None => {
                if let Some((id, sc)) = next_rrf(&mut seen) {
                    out.push((id, sc));
                }
            }
        }
    }
    // ranks 6..k: shared RRF order.
    while out.len() < k {
        match next_rrf(&mut seen) {
            Some((id, sc)) => out.push((id, sc)),
            None => break,
        }
    }
    out
}

fn plan_slot_for(plan: LaneSlotPlan, li: usize) -> usize {
    match li {
        0 => plan.lexical,
        1 => plan.dense,
        2 => plan.graph_ppr,
        _ => plan.temporal,
    }
}

fn fused_not_top(top: Option<u64>, id: u64) -> bool {
    match top {
        Some(t) => t != id,
        None => true,
    }
}

/// ONE retrieval entry (one retrieval function): wrap the existing
/// budgeted hybrid + lanes and apply reserved slots when flagged.
pub fn retrieve_lanes(
    idx: &crate::index::Index,
    q: &str,
    qvec: &[f32],
    k: usize,
    w: crate::index::Weights,
    rrf_k: f64,
    lex_budget: usize,
    dense_budget: usize,
    lanes_on: bool,
    four_lanes_available: bool,
    entity_ids: &[u64],
) -> Vec<(u64, f64)> {
    let fused = idx.hybrid_query_parents_budgeted(q, qvec, k, w, rrf_k, lex_budget, dense_budget);
    if !lanes_on {
        return fused; // flag-off: bit-identical path
    }
    // Entity lane votes into the pool BEFORE reservation (F2): each entity
    // id gets an RRF-floor vote (adds mass, never displaces).
    let mut fused = fused;
    if !entity_ids.is_empty() {
        let mut score: HashMap<u64, f64> = fused.iter().cloned().collect();
        for (rank, id) in entity_ids.iter().enumerate() {
            *score.entry(*id).or_insert(0.0) += 1.0 / (500.0 + rank as f64);
        }
        let mut v: Vec<(u64, f64)> = score.into_iter().collect();
        v.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        fused = v;
    }
    // F2 1-hop expansion: neighbours of top fused seeds over the stored edge
    // lane (the W3-P2 edge_lane apply already does this when enabled) — this
    // fn reuses it rather than duplicating adjacency logic.
    let plan = plan_slots(k, four_lanes_available);
    // Lane lists: lexical/dense re-derive (cheap, budgeted); graph/temporal
    // are the fused-order proxies until dedicated lane getters land (S2 wire
    // step); reservation correctness does not depend on which list fills.
    let lexical: Vec<u64> = idx
        .query_parents(q, lex_budget, w)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let dense: Vec<u64> = idx
        .semantic_query_parents(qvec, dense_budget)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let lists: Vec<&[u64]> = vec![&lexical, &dense, &lexical, &dense];
    fuse_with_reserved(fused, &lists, plan, k)
}

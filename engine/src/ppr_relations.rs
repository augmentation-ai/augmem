//! RELATIONS-SEEDED PPR: teaches ppr_boost to seed its adjacency from the STORED relations table
//! (dense cosine edges) in addition to the per-query lexical Jaccard edges.
//!
//! Mechanism: at index build, load the relations rows whose BOTH endpoints
//! are nodes of THIS store (id pair -> cos), keep pairs with cos >= min_cos,
//! store as HashMap<(u64,u64), f32>. At boost time, for each pool member
//! pair present in the stored edge map, add a lexical-weight-independent
//! edge with weight = cos (0..=1, same scale as Jaccard) BEFORE lexical
//! edges: vote-never-displace holds — edges only add mass, never remove.
//!
//! Config: Weights.ppr_relations_min_cos: Option<f32> = None (default off,
//! bit-identical builds). Some(x) enables the stored-edge seeding.
//!
//! Determinism: stored edges are keyed (min_id, max_id) — order-independent.

use crate::store::Store;
use std::collections::HashMap;

/// Load stored relations into an edge map keyed (min_id, max_id) -> cos.
/// Only rows whose BOTH endpoints exist in `live_ids` are kept.
pub fn load_relations_edges(
    st: &Store,
    live_ids: &std::collections::HashSet<u64>,
    min_cos: f32,
) -> HashMap<(u64, u64), f32> {
    let mut map = HashMap::new();
    let _ = st.for_each_raw("relations", &mut |k, v| {
        if k.len() != 16 || v.len() != 4 {
            return true;
        }
        let a = u64::from_be_bytes(k[0..8].try_into().unwrap());
        let b = u64::from_be_bytes(k[8..16].try_into().unwrap());
        if !live_ids.contains(&a) || !live_ids.contains(&b) || a == b {
            return true;
        }
        let cos = f32::from_be_bytes(v[0..4].try_into().unwrap());
        if cos >= min_cos {
            let key = if a < b { (a, b) } else { (b, a) };
            // keep the max cos if duplicate pairs exist
            map.entry(key)
                .and_modify(|e: &mut f32| {
                    if cos > *e {
                        *e = cos;
                    }
                })
                .or_insert(cos);
        }
        true
    });
    map
}

/// Lookup helper for ppr_boost: edge weight between two node ids, if stored.
#[inline]
pub fn stored_edge(edges: &HashMap<(u64, u64), f32>, a: u64, b: u64) -> Option<f32> {
    let key = if a < b { (a, b) } else { (b, a) };
    edges.get(&key).copied()
}

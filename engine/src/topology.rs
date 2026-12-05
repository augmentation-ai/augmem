//! Cycle topology primitives for the V2 engine: iterative Tarjan SCC
//! classification (`topo_class`/`stroke_closed`/`dual_class`), the Phi-motif
//! (cycle-bridge encoding) detector, complement encoding, and the prune-guard
//! predicate.
//!
//! Lineage, verbatim from the V1 `core/topology.py` (the authoritative
//! source; the v1 prototype `core/piggyback.py`'s bit order makes '00' unreachable
//! and is a confirmed dead guard):
//!
//!   * `topo_class`    — 0 = cyclic (Tarjan SCC of size >= 2), 1 = linear.
//!   * `stroke_closed` — topological: cyclic OR out-degree 0 (a linear node
//!                       with no outgoing edge closes its stroke).
//!   * `dual_class`    — f"{topo_class}{1 - stroke_closed}", so
//!                       '00' = cyclic + closed = the IMMUNE CORE,
//!                       '01' = cyclic + open,
//!                       '10' = linear + closed = 'pinned fact',
//!                       '11' = linear + open = 'fresh'.
//!
//! The Tarjan implementation is ITERATIVE — an explicit work stack of (node,
//! child-iterator) frames, no recursion — following piggyback.py:173-231,
//! which was proven safe at 3.4M nodes. A recursive version would overflow
//! on long chains long before that.

use std::collections::hash_map::Entry;

/// Trail-density normalization cap. `trail_complement` -> 1.0 when
/// trail_density == 0 (frontier), 0.0 when trail_density >= NORM_MAX
/// (covered). piggyback.py: `_TRAIL_NORM_MAX = 9.0`.
pub const TRAIL_NORM_MAX: f64 = 9.0;

/// Complement prune threshold: `importance_complement * trail_complement`
/// above this is a complement prune. consolidator.py:53:
/// `COMPLEMENT_PRUNE_THRESHOLD = 0.85`.
pub const COMPLEMENT_PRUNE_THRESHOLD: f64 = 0.85;

/// A directed edge (src, dst). Self-loops are ignored for cycle detection:
/// an SCC of size 1 does not make a node cyclic, per topology.py's
/// docstring ("single-node SCCs even with self-loops are still treated as
/// linear").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edge {
    pub src: u64,
    pub dst: u64,
}

impl Edge {
    pub fn new(src: u64, dst: u64) -> Edge {
        Edge { src, dst }
    }
}

/// The per-node topology classification, one row per node id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopoLabel {
    pub topo_class: u8,
    pub stroke_closed: u8,
}

impl TopoLabel {
    /// dual_class = f"{topo_class}{1 - stroke_closed}". Both bits zero
    /// ('00') is the most-stable corner: in-cycle AND stroke-closed.
    pub fn dual_class(&self) -> &'static str {
        match (self.topo_class, self.stroke_closed) {
            (0, 1) => "00",
            (0, 0) => "01",
            (1, 1) => "10",
            (1, 0) => "11",
            _ => unreachable!(),
        }
    }
}

/// Per-graph topology result: labels for every node, plus the ids of the
/// nodes detected as Phi-motifs (cycle-bridge encoding) in the same pass.
#[derive(Debug, Clone, Default)]
pub struct Topology {
    pub labels: std::collections::HashMap<u64, TopoLabel>,
    pub phi_motifs: std::collections::HashSet<u64>,
}

/// ITERATIVE Tarjan SCC (piggyback.py:173-231 pattern; topology.py
/// `tarjan_scc`). Returns the set of node ids in any SCC of size >= 2 —
/// those are the cyclic nodes, `topo_class = 0`.
///
/// Iterative by necessity: the live graph at 3.4M nodes would overflow a
/// recursive DFS on any long chain. The work stack holds `(node, next
/// child index)` frames; `index`/`lowlink` live in side maps.
pub fn cyclic_nodes(node_ids: &[u64], edges: &[Edge]) -> std::collections::HashSet<u64> {
    let mut adj: std::collections::HashMap<u64, Vec<u64>> =
        node_ids.iter().map(|&n| (n, Vec::new())).collect();
    for e in edges {
        // Both endpoints must exist; a self-loop is not a cycle here.
        if e.src != e.dst {
            let dst_known = adj.contains_key(&e.dst);
            if dst_known {
                if let Some(v) = adj.get_mut(&e.src) {
                    v.push(e.dst);
                }
            }
        }
    }

    let mut cyclic = std::collections::HashSet::new();
    let mut index: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    let mut lowlink: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
    let mut on_stack: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut stack: Vec<u64> = Vec::new();
    let mut next_index: u32 = 0;

    for &start in node_ids {
        if index.contains_key(&start) {
            continue;
        }
        // (node, next-child-position). Positions instead of iterators so the
        // whole frame is Copy and no lifetime crosses the loop.
        let mut call_stk: Vec<(u64, usize)> = vec![(start, 0)];
        index.insert(start, next_index);
        lowlink.insert(start, next_index);
        next_index += 1;
        stack.push(start);
        on_stack.insert(start);

        while let Some(&mut (node, ref mut pos)) = call_stk.last_mut() {
            let child = {
                let neighbors = &adj[&node];
                if *pos < neighbors.len() {
                    let c = neighbors[*pos];
                    *pos += 1;
                    Some(c)
                } else {
                    None
                }
            };
            match child {
                Some(child) => match index.entry(child) {
                    Entry::Occupied(_) => {
                        if on_stack.contains(&child) {
                            let il = *lowlink.get(&node).unwrap();
                            let ic = *index.get(&child).unwrap();
                            lowlink.insert(node, il.min(ic));
                        }
                    }
                    Entry::Vacant(vac) => {
                        vac.insert(next_index);
                        lowlink.insert(child, next_index);
                        next_index += 1;
                        stack.push(child);
                        on_stack.insert(child);
                        call_stk.push((child, 0));
                    }
                },
                None => {
                    call_stk.pop();
                    if let Some(&(parent, _)) = call_stk.last() {
                        let lp = *lowlink.get(&parent).unwrap();
                        let ln = *lowlink.get(&node).unwrap();
                        lowlink.insert(parent, lp.min(ln));
                    }
                    if lowlink.get(&node) == index.get(&node) {
                        // Root of an SCC: pop members off `stack` up to and
                        // including `node`. Size >= 2 => every member is cyclic.
                        let mut members = Vec::new();
                        loop {
                            let w = stack.pop().expect("scc pop with empty stack");
                            on_stack.remove(&w);
                            members.push(w);
                            if w == node {
                                break;
                            }
                        }
                        if members.len() >= 2 {
                            cyclic.extend(members);
                        }
                    }
                }
            }
        }
    }
    cyclic
}

// --- part 2: classification, complements, prune guard ---

/// Classify every node: Tarjan cycle membership -> `topo_class`; stroke
/// closure (cyclic OR out-degree 0) -> `stroke_closed`; then the Phi-motif
/// (cycle-bridge encoding) pass over the finished labels. consolidator.py:553-577
/// EXISTS form: a topo_class=1 node with >=1 in-neighbor AND >=1 out-neighbor
/// of topo_class=0. (The the reference implementation ALL-neighbors variant is
/// the stricter outlier and is deliberately NOT used.)
pub fn classify(node_ids: &[u64], edges: &[Edge]) -> Topology {
    let cyclic = cyclic_nodes(node_ids, edges);

    let mut out_deg: std::collections::HashMap<u64, u32> =
        node_ids.iter().map(|&n| (n, 0u32)).collect();
    for e in edges {
        if e.src != e.dst {
            if let Some(d) = out_deg.get_mut(&e.src) {
                *d += 1;
            }
        }
    }

    let mut topo = Topology::default();
    for &id in node_ids {
        let tc = if cyclic.contains(&id) { 0u8 } else { 1u8 };
        let closed: u8 = if tc == 0 || out_deg[&id] == 0 { 1 } else { 0 };
        topo.labels.insert(
            id,
            TopoLabel {
                topo_class: tc,
                stroke_closed: closed,
            },
        );
    }

    // Phi-motif: linear node touched by cyclic nodes on BOTH directions.
    let mut cyclic_in: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut cyclic_out: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for e in edges {
        if let Some(l) = topo.labels.get(&e.src) {
            if l.topo_class == 0 {
                cyclic_in.insert(e.dst);
            }
        }
        if let Some(l) = topo.labels.get(&e.dst) {
            if l.topo_class == 0 {
                cyclic_out.insert(e.src);
            }
        }
    }
    for &id in node_ids {
        if let Some(l) = topo.labels.get(&id) {
            if l.topo_class == 1 && cyclic_in.contains(&id) && cyclic_out.contains(&id) {
                topo.phi_motifs.insert(id);
            }
        }
    }
    topo
}

/// Complement encoding, the atomic shadow signal. Written in the SAME
/// transaction as the primaries; both are involutions of their axis:
/// `importance_complement = 1 - importance` (piggyback.py:66, rounded to 4
/// places there; we keep full precision) and `trail_complement =
/// max(0, 1 - min(trail_density, NORM_MAX)/NORM_MAX)` (piggyback.py:93-96).
pub fn encode_complements(importance: f64, trail_density: f64) -> (f64, f64) {
    let imp = importance.clamp(0.0, 1.0);
    let ic = 1.0 - imp;
    let tc = (1.0 - trail_density.clamp(0.0, TRAIL_NORM_MAX) / TRAIL_NORM_MAX).max(0.0);
    (ic, tc)
}

/// The prune-guard predicate. consolidator.py:774-805:
/// `should_prune = (classic OR complement_prune) AND NOT cycle_bridge
/// AND NOT core_protect`, where `complement_prune = ic * tc > 0.85`
/// (strictly greater) and `core_protect = dual_class == '00'`.
/// The immune core and the Phi-motif conduits survive every pass.
pub fn should_prune(
    classic: bool,
    importance_complement: f64,
    trail_complement: f64,
    dual_class: &str,
    is_phi_motif: bool,
) -> bool {
    let complement_prune = importance_complement * trail_complement > COMPLEMENT_PRUNE_THRESHOLD;
    (classic || complement_prune) && !is_phi_motif && dual_class != "00"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(n: u64) -> Vec<u64> {
        (1..=n).collect()
    }

    #[test]
    fn cyclic_pair_is_immune_core_00() {
        // 1 <-> 2 forms an SCC of size 2: both cyclic, both closed.
        let edges = vec![Edge::new(1, 2), Edge::new(2, 1)];
        let t = classify(&ids(2), &edges);
        assert_eq!(t.labels[&1].dual_class(), "00");
        assert_eq!(t.labels[&2].dual_class(), "00");
    }

    #[test]
    fn linear_chain_middle_fresh_tail_pinned() {
        // 1 -> 2 -> 3: middle has out-degree > 0 => linear open '11';
        // tail has out-degree 0 => linear closed '10' (pinned fact).
        let edges = vec![Edge::new(1, 2), Edge::new(2, 3)];
        let t = classify(&ids(3), &edges);
        assert_eq!(t.labels[&1].dual_class(), "11");
        assert_eq!(t.labels[&2].dual_class(), "11");
        assert_eq!(t.labels[&3].dual_class(), "10");
    }

    #[test]
    fn complement_round_trip_is_identity() {
        // involution ∘ involution = identity on both axes.
        for imp in [0.0f64, 0.25, 0.5, 0.9, 1.0] {
            let (ic, _) = encode_complements(imp, 0.0);
            let (ic2, _) = encode_complements(ic, 0.0);
            assert!(
                (ic2 - imp).abs() < 1e-12,
                "importance involution failed at {imp}"
            );
        }
        for td in [0.0f64, 3.0, 9.0, 20.0] {
            let (_, tc) = encode_complements(0.5, td);
            // trail axis: complement of the normalized density
            let norm = td.clamp(0.0, TRAIL_NORM_MAX) / TRAIL_NORM_MAX;
            let norm2 = (1.0 - tc).clamp(0.0, 1.0);
            assert!(
                (norm - norm2).abs() < 1e-12,
                "trail involution failed at {td}"
            );
        }
    }

    #[test]
    fn phi_motif_true_case() {
        // Two DISJOINT cycles bridged by a linear node: 1<->2 and 5<->6,
        // with 1 -> 3 -> 5. Node 3 has a cyclic in-neighbor (1) and a cyclic
        // out-neighbor (5) but lies on no cycle (5's SCC never reaches 1's)
        // => the cycle-bridge encoding conduit. (A single cycle 1<->2 with 1->3->2
        // would make 3 cyclic: 1->3->2->1 IS a cycle.)
        let edges = vec![
            Edge::new(1, 2),
            Edge::new(2, 1),
            Edge::new(5, 6),
            Edge::new(6, 5),
            Edge::new(1, 3),
            Edge::new(3, 5),
        ];
        let t = classify(&ids(6), &edges);
        assert!(t.phi_motifs.contains(&3), "node 3 should be a phi motif");
        assert!(!t.phi_motifs.contains(&1));
        assert!(!t.phi_motifs.contains(&5));
        // The bridge itself stays linear-open.
        assert_eq!(t.labels[&3].dual_class(), "11");
        // Both cycle members are the immune core.
        assert_eq!(t.labels[&1].dual_class(), "00");
        assert_eq!(t.labels[&5].dual_class(), "00");
    }

    #[test]
    fn phi_motif_false_case_one_direction_only() {
        // 1 <-> 2 cyclic; 3 -> 2 only (out-neighbor cyclic, NO cyclic in).
        let edges = vec![Edge::new(1, 2), Edge::new(2, 1), Edge::new(3, 2)];
        let t = classify(&ids(3), &edges);
        assert!(!t.phi_motifs.contains(&3));
    }

    #[test]
    fn prune_guard_exempts_immune_core_and_phi() {
        // Classic prune signal on, but dual_class '00' => immune.
        assert!(!should_prune(true, 0.9, 0.9, "00", false));
        // Classic prune + phi motif => immune conduit.
        assert!(!should_prune(true, 0.9, 0.9, "11", true));
        // Fresh linear node, complement prune fires => pruned.
        assert!(should_prune(false, 0.95, 0.95, "11", false));
        // Below threshold => classic only decides.
        assert!(should_prune(true, 0.1, 0.1, "11", false));
        assert!(!should_prune(false, 0.1, 0.1, "11", false));
        // Exactly at 0.85 is NOT a prune (strictly greater).
        assert!(!should_prune(false, 0.85, 1.0, "11", false));
    }

    #[test]
    fn self_loop_is_not_cyclic() {
        // topology.py: a single-node SCC, even with a self-loop, is linear.
        let edges = vec![Edge::new(1, 1)];
        let t = classify(&ids(1), &edges);
        assert_eq!(t.labels[&1].topo_class, 1);
    }
}

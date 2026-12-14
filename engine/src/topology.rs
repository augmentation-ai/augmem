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

    // ---- A7: proof that the dual_class == "00" / is_phi_motif prune actually
    // protects the immune core. The historical defect this exists to catch
    // forever: Live-Mind piggyback.py's inverted bit order yielded 0 "00" rows
    // across 3.2M+ live nodes, so the immune core silently had no members.

    /// Number of nodes whose dual_class is exactly "00" (cyclic AND closed).
    /// This is the metric that was 0 on the live store when the bit order was
    /// inverted.
    fn immune_core_count(t: &Topology) -> usize {
        t.labels.values().filter(|l| l.dual_class() == "00").count()
    }

    /// (a) a 3-node cycle plus one pendant node: exactly the 3 cyclic nodes are
    /// marked, and the pendant is not one of them.
    #[test]
    fn a7_three_cycle_plus_pendant_excludes_pendant_from_core() {
        // 1 -> 2 -> 3 -> 1 (a 3-cycle) and 3 -> 4 (pendant, no way back).
        let edges = vec![
            Edge::new(1, 2),
            Edge::new(2, 3),
            Edge::new(3, 1),
            Edge::new(3, 4),
        ];
        let t = classify(&ids(4), &edges);
        for n in [1u64, 2, 3] {
            assert_eq!(t.labels[&n].topo_class, 0, "node {n} must be cyclic");
            assert_eq!(
                t.labels[&n].dual_class(),
                "00",
                "node {n} is a cycle member and closed => immune core"
            );
        }
        assert_eq!(t.labels[&4].topo_class, 1, "pendant is not cyclic");
        assert_ne!(
            t.labels[&4].dual_class(),
            "00",
            "the pendant must NOT be in the immune core"
        );
        // The core has exactly the three cycle members.
        assert_eq!(immune_core_count(&t), 3);
    }

    /// (b) a 2-node cycle bridged by a linear node: is_phi_motif is true on the
    /// bridge and false on the cycle members.
    #[test]
    fn a7_phi_motif_marks_bridge_not_cycle_members() {
        // 1 <-> 2 is the cycle. The bridge 3 must NOT be able to reach the
        // cycle from itself, or it would join it.
        //   1 -> 3   (3 has a cyclic predecessor, 1)
        //   2 -> 3   ... no: that would still be fine, but the key is the
        //            OUT edge. 3 has no edge to 1 or 2, so 3 is a pure sink
        //            reachable from the cycle — linear, with a cyclic
        //            predecessor. For a cyclic SUCCESSOR we instead add a
        //            second cycle 4 <-> 5 that 3 points into.
        let edges = vec![
            Edge::new(1, 2),
            Edge::new(2, 1), // cycle A: 1 <-> 2
            Edge::new(4, 5),
            Edge::new(5, 4), // cycle B: 4 <-> 5
            Edge::new(1, 3), // cyclic predecessor of the bridge
            Edge::new(3, 4), // cyclic successor of the bridge
            Edge::new(2, 6), // 6 has a cyclic predecessor but NO cyclic successor
        ];
        let t = classify(&ids(6), &edges);
        assert_eq!(t.labels[&1].topo_class, 0, "1 is in cycle A");
        assert_eq!(t.labels[&2].topo_class, 0, "2 is in cycle A");
        assert_eq!(t.labels[&4].topo_class, 0, "4 is in cycle B");
        assert_eq!(t.labels[&5].topo_class, 0, "5 is in cycle B");
        assert_eq!(t.labels[&3].topo_class, 1, "the bridge is linear");
        assert_eq!(t.labels[&6].topo_class, 1, "6 is linear too");
        assert!(
            t.phi_motifs.contains(&3),
            "the bridge has a cyclic predecessor (1) and successor (4)"
        );
        assert!(
            !t.phi_motifs.contains(&6),
            "a linear node with a cyclic predecessor but no cyclic successor is \
             NOT a phi motif — the rule requires BOTH directions"
        );
        for n in [1u64, 2, 4, 5] {
            assert!(
                !t.phi_motifs.contains(&n),
                "cycle member {n} is not a phi motif"
            );
        }
    }

    /// (c) a self-loop does NOT make a node cyclic (the archive's own rule) —
    /// covered above for a lone node; this is the mixed case so the rule cannot
    /// be satisfied by accident of graph size.
    #[test]
    fn a7_self_loop_alone_never_produces_immune_core() {
        let edges = vec![Edge::new(1, 1), Edge::new(2, 2), Edge::new(1, 2)];
        let t = classify(&ids(2), &edges);
        for n in [1u64, 2] {
            assert_eq!(t.labels[&n].topo_class, 1, "self-loops are not SCCs of >=2");
        }
        assert_eq!(
            immune_core_count(&t),
            0,
            "no cycle => no immune core, even with self-loops on every node"
        );
    }

    /// (d) iterative Tarjan survives a 100k-node graph without stack overflow,
    /// and agrees with the same graph's SCC partition.
    #[test]
    fn a7_iterative_tarjan_completes_100k_without_overflow() {
        // A long cycle: 1 -> 2 -> ... -> 100000 -> 1. One SCC of size 100k.
        const N: u64 = 100_000;
        let mut ids_v = Vec::with_capacity(N as usize);
        let mut edges = Vec::with_capacity(N as usize);
        for i in 1..=N {
            ids_v.push(i);
            let next = if i == N { 1 } else { i + 1 };
            edges.push(Edge::new(i, next));
        }
        let t = classify(&ids_v, &edges);
        // Every node is in the single 100k cycle => all cyclic.
        assert_eq!(t.labels.len(), N as usize);
        assert_eq!(
            t.labels.values().filter(|l| l.topo_class == 0).count(),
            N as usize,
            "the whole ring is one SCC"
        );
        // It is a cycle with no pendants, so every node is closed => all "00".
        assert_eq!(immune_core_count(&t), N as usize);
    }

    /// (e) the immune-core count on a store-shaped graph is asserted > 0. This
    /// is the exact number that was 0 on the live store when the bit order was
    /// inverted — the regression this item exists to catch forever.
    #[test]
    fn a7_immune_core_count_positive_on_valid_graph() {
        // A realistic shape: several mutual-recursion clusters plus linear
        // scaffolding between them.
        let mut edges = Vec::new();
        for base in [10u64, 100, 1000] {
            // each cluster is a mutual pair (cyclic, closed once linked back)
            edges.push(Edge::new(base, base + 1));
            edges.push(Edge::new(base + 1, base));
        }
        // linear scaffolding: 10 -> 100 -> 1000
        edges.push(Edge::new(10, 100));
        edges.push(Edge::new(100, 1000));
        let nodes: Vec<u64> = edges.iter().flat_map(|e| [e.src, e.dst]).collect();
        let mut uniq = nodes.clone();
        uniq.sort_unstable();
        uniq.dedup();
        let t = classify(&uniq, &edges);
        assert!(
            immune_core_count(&t) > 0,
            "a graph with mutual pairs must have a non-empty immune core"
        );
        assert_eq!(immune_core_count(&t), 6, "three mutual pairs = six nodes");
    }

    /// The historical bug, reproduced as a test. The Live-Mind defect inverted
    /// the stroke_closed bit so `1 - stroke_closed` flipped every class, which
    /// turned every genuine "00" into "01" and drove the immune-core count to 0
    /// across 3.2M+ live nodes. This asserts the two orderings genuinely differ
    /// on a real graph, so a future inversion cannot pass silently by producing
    /// an empty-but-plausible result.
    #[test]
    fn a7_inverted_bit_order_is_detectably_different() {
        let edges = vec![Edge::new(1, 2), Edge::new(2, 1)];
        let t = classify(&ids(2), &edges);
        let correct = immune_core_count(&t);
        // The inverted labelling: swap stroke_closed on every node.
        let inverted = t
            .labels
            .values()
            .filter(|l| {
                let flipped = TopoLabel {
                    topo_class: l.topo_class,
                    stroke_closed: 1 - l.stroke_closed,
                };
                flipped.dual_class() == "00"
            })
            .count();
        assert_eq!(correct, 2, "correct bit order finds both cycle members");
        assert_eq!(inverted, 0, "the inverted bit order yields zero — the bug");
        assert_ne!(
            correct, inverted,
            "the two bit orders must be distinguishable, or the test proves nothing"
        );
    }

    #[test]
    fn a7_iterative_matches_recursive_reference_scc() {
        fn ref_tarjan(n: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
            struct State<'a> {
                adj: &'a [Vec<usize>],
                idx: usize,
                indices: Vec<Option<usize>>,
                low: Vec<usize>,
                on_stack: Vec<bool>,
                stack: Vec<usize>,
                sccs: Vec<Vec<usize>>,
            }
            fn strong(v: usize, st: &mut State<'_>) {
                st.indices[v] = Some(st.idx);
                st.low[v] = st.idx;
                st.idx += 1;
                st.stack.push(v);
                st.on_stack[v] = true;
                for &w in &st.adj[v] {
                    if st.indices[w].is_none() {
                        strong(w, st);
                        st.low[v] = st.low[v].min(st.low[w]);
                    } else if st.on_stack[w] {
                        st.low[v] = st.low[v].min(st.indices[w].unwrap());
                    }
                }
                if st.low[v] == st.indices[v].unwrap() {
                    let mut comp = Vec::new();
                    while let Some(w) = st.stack.pop() {
                        st.on_stack[w] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    comp.sort_unstable();
                    st.sccs.push(comp);
                }
            }
            let mut st = State {
                adj,
                idx: 0,
                indices: vec![None; n],
                low: vec![0; n],
                on_stack: vec![false; n],
                stack: Vec::new(),
                sccs: Vec::new(),
            };
            for v in 0..n {
                if st.indices[v].is_none() {
                    strong(v, &mut st);
                }
            }
            st.sccs.sort();
            st.sccs
        }

        let edges = vec![
            Edge::new(1, 2),
            Edge::new(2, 3),
            Edge::new(3, 1),
            Edge::new(3, 4),
            Edge::new(4, 5),
            Edge::new(5, 6),
            Edge::new(6, 5),
            Edge::new(7, 7),
        ];
        let mut adj = vec![Vec::new(); 7];
        for e in &edges {
            adj[(e.src - 1) as usize].push((e.dst - 1) as usize);
        }
        let expected_cyclic: std::collections::BTreeSet<u64> = ref_tarjan(7, &adj)
            .into_iter()
            .filter(|c| c.len() >= 2)
            .flatten()
            .map(|x| (x + 1) as u64)
            .collect();
        let topo = classify(&ids(7), &edges);
        for id in 1..=7 {
            let is_cyc = topo.labels[&id].topo_class == 0;
            assert_eq!(
                is_cyc,
                expected_cyclic.contains(&id),
                "mismatch at node {id}"
            );
        }
    }

    #[test]
    fn a7_classify_protects_immune_core_and_phi_from_prune() {
        let edges = vec![
            Edge::new(1, 2),
            Edge::new(2, 1),
            Edge::new(5, 6),
            Edge::new(6, 5),
            Edge::new(1, 3),
            Edge::new(3, 5),
            Edge::new(5, 7),
            Edge::new(7, 8),
        ];
        let topo = classify(&ids(8), &edges);
        assert!(!should_prune(
            true,
            0.95,
            0.95,
            topo.labels[&1].dual_class(),
            topo.phi_motifs.contains(&1)
        ));
        assert!(!should_prune(
            true,
            0.95,
            0.95,
            topo.labels[&3].dual_class(),
            topo.phi_motifs.contains(&3)
        ));
        assert!(should_prune(
            false,
            0.95,
            0.95,
            topo.labels[&7].dual_class(),
            topo.phi_motifs.contains(&7)
        ));
    }
}

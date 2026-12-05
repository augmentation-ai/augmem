//! RELATIONS-POPULATE (Lead slice, model-free): deterministically populate the store's `relations`
//! table from STORED PROVENANCE so the A1/PPR stored-edge arm (index.rs `ppr_relations_min_cos` →
//! `stored_edges`) has signal on benchmark copies. No models, no dense forward, no network: edges
//! derive from node conversation/session metadata that is already in the store.
//!
//! WHY: PPR measured inert on dev  because the
//! copied stores carry an EMPTY relations table — `stored_dense_edges()` was
//! None/empty on every shortlist. This pass fills the table offline, once,
//! deterministically; the existing A1 reader consumes it unchanged.
//!
//! Edge classes (deterministic; weights fixed so gate runs reproduce):
//!   E1 SESSION-ADJACENCY — same conversation.stream, sequence n and n+1
//!      both live nodes: weight 1.0. (The strongest provenance signal.)
//!   E2 SAME-DAY-SAME-SPEAKER — same namespace, same content event day,
//!      same speaker, NOT already adjacent in the same stream: 0.6.
//!   E3 SAME-DAY-NS (bounded) — same namespace + same day, any speaker,
//!      capped at SUBSTRATE_RELATIONS_MAX_DEGREE (default 8) neighbours per
//!      node (deterministic pick: ascending id): 0.3. Skipped when the
//!      same-day-same-speaker set already covers the pair.
//!
//! Determinism: pairs keyed (min_id, max_id); conflicting weights keep the
//! MAX; degree caps walk ids in ascending order. Idempotent: pairs already
//! present in the table are left untouched (a re-run tops up only missing
//! rows), so repeated starts converge to the same table.
//!
//! Flag: SUBSTRATE_RELATIONS_POPULATE=1 arms the pass (default off —
//! byte-identical starts). It runs at `substrate start` BEFORE the index
//! builds, on store copies only; never on live stores (deployment writes
//! are out of scope per policy).

use crate::node::Node;
use crate::store::Store;
use std::collections::BTreeMap;

#[derive(Debug, Clone, serde::Serialize)]
pub struct PopulateReport {
    pub nodes_scanned: u64,
    pub e1_session_adjacent: u64,
    pub e2_same_day_speaker: u64,
    pub e3_same_day_ns: u64,
    pub already_present: u64,
    pub written: u64,
}

fn key(a: u64, b: u64) -> [u8; 16] {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let mut k = [0u8; 16];
    k[0..8].copy_from_slice(&lo.to_be_bytes());
    k[8..16].copy_from_slice(&hi.to_be_bytes());
    k
}

fn weight_bytes(w: f32) -> [u8; 4] {
    w.to_be_bytes()
}

#[inline]
fn max_w(cur: Option<f32>, w: f32) -> f32 {
    match cur {
        Some(c) if c >= w => c,
        _ => w,
    }
}

/// Deterministic provenance-edge derivation over live nodes.
/// Returns (min_id, max_id) -> weight for every derived pair.
pub fn derive_edges(nodes: &[Node]) -> BTreeMap<[u8; 16], f32> {
    // session: stream -> (sequence -> node id), ascending
    let mut sessions: BTreeMap<String, BTreeMap<u64, u64>> = BTreeMap::new();
    // speaker-day: (ns, day, speaker) -> ids ascending
    let mut speaker_day: BTreeMap<(String, i64, String), Vec<u64>> = BTreeMap::new();
    // ns-day: (ns, day) -> ids ascending
    let mut ns_day: BTreeMap<(String, i64), Vec<u64>> = BTreeMap::new();

    for n in nodes {
        if !n.is_live() || n.block.is_some() {
            continue;
        }
        let day = crate::lanes_temporal::content_event_day(
            &n.content,
            if n.valid_from > 0 {
                n.valid_from.div_euclid(86400)
            } else {
                n.created_at.div_euclid(86400)
            },
        );
        if let Some(pos) = &n.conversation {
            sessions
                .entry(pos.stream.clone())
                .or_default()
                .insert(pos.sequence, n.id);
        }
        let speaker = n
            .conversation
            .as_ref()
            .map(|p| p.speaker.clone())
            .unwrap_or_default();
        speaker_day
            .entry((n.namespace.clone(), day, speaker))
            .or_default()
            .push(n.id);
        ns_day
            .entry((n.namespace.clone(), day))
            .or_default()
            .push(n.id);
    }

    let mut edges: BTreeMap<[u8; 16], f32> = BTreeMap::new();
    let mut e1 = 0u64;
    let mut e2 = 0u64;
    let mut e3 = 0u64;

    // E1: consecutive turns within a stream
    for seqs in sessions.values() {
        let mut prev: Option<(u64, u64)> = None;
        for (&seq, &id) in seqs.iter() {
            if let Some((pseq, pid)) = prev {
                if seq == pseq + 1 {
                    let w = max_w(edges.get(&key(pid, id)).copied(), 1.0);
                    edges.insert(key(pid, id), w);
                    e1 += 1;
                }
            }
            prev = Some((seq, id));
        }
    }

    // E2: same day + same speaker within a namespace (skip E1 pairs)
    for ((ns, day, _spk), mut ids) in speaker_day {
        ids.sort_unstable();
        ids.dedup();
        for i in 0..ids.len() {
            for j in i + 1..ids.len() {
                let (a, b) = (ids[i], ids[j]);
                // adjacency in ANY stream already covered by E1 — detect via
                // the session maps is expensive; instead skip pairs already
                // present at weight >= E2 (E1 wrote 1.0).
                let k = key(a, b);
                if edges.get(&k).copied().unwrap_or(0.0) >= 0.6 {
                    continue;
                }
                let _ = ns;
                let _ = day;
                let w = max_w(edges.get(&k).copied(), 0.6);
                edges.insert(k, w);
                e2 += 1;
            }
        }
        let _ = (ns.clone(), day);
    }

    // E3: same day within a namespace (any speaker), bounded degree.
    // Degree cap walks ids ascending; a node keeps at most MAX_DEGREE E3
    // neighbours (its nearest-higher ids), which keeps dense days linear.
    let max_degree: usize = std::env::var("SUBSTRATE_RELATIONS_MAX_DEGREE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8);
    for ((ns, day), mut ids) in ns_day {
        let _ = (ns, day);
        ids.sort_unstable();
        ids.dedup();
        for i in 0..ids.len() {
            let mut taken = 0usize;
            for j in (i + 1)..ids.len() {
                if taken >= max_degree {
                    break;
                }
                let (a, b) = (ids[i], ids[j]);
                let k = key(a, b);
                if edges.get(&k).copied().unwrap_or(0.0) >= 0.3 {
                    continue;
                }
                let w = max_w(edges.get(&k).copied(), 0.3);
                edges.insert(k, w);
                e3 += 1;
                taken += 1;
            }
        }
    }

    let _ = (e1, e2, e3);
    edges
}

/// Populate the store's relations table if SUBSTRATE_RELATIONS_POPULATE=1.
/// Idempotent: rows already in the table are counted, not rewritten.
pub fn populate_if_armed(store: &mut Store) -> Option<PopulateReport> {
    if std::env::var("SUBSTRATE_RELATIONS_POPULATE").as_deref() != Ok("1") {
        return None;
    }
    Some(populate(store))
}

/// The unconditional pass (tests call this directly).
pub fn populate(store: &mut Store) -> PopulateReport {
    let mut nodes: Vec<Node> = Vec::new();
    let _ = store.for_each_node(&mut |n: Node| {
        nodes.push(n);
        true
    });
    let nodes_scanned = nodes.len() as u64;
    let edges = derive_edges(&nodes);

    let mut already = 0u64;
    let mut written = 0u64;
    // Fast path: when the table already holds >= as many rows as this pass
    // would derive, it was populated by a previous run — verify by spot-check
    // (100 sampled pairs) instead of 1.79M individual get_raw reads, which
    // blocked server startup for ~30 min on the dev copy.
    let mut table_rows = 0u64;
    let _ = store.for_each_raw("relations", &mut |_k, _v| {
        table_rows += 1;
        true
    });
    if table_rows >= edges.len() as u64 && table_rows > 0 {
        let mut spot_ok = 0u64;
        for k in edges.keys().step_by((edges.len() / 100).max(1)) {
            if store.get_raw("relations", k).ok().flatten().is_some() {
                spot_ok += 1;
            }
        }
        let sampled = ((edges.len() / 100).max(1).min(edges.len())) as u64;
        if spot_ok * 2 >= sampled as u64 {
            return PopulateReport {
                nodes_scanned,
                e1_session_adjacent: 0,
                e2_same_day_speaker: 0,
                e3_same_day_ns: 0,
                already_present: table_rows,
                written: 0,
            };
        }
    }
    for (k, w) in &edges {
        if store.get_raw("relations", k).ok().flatten().is_some() {
            already += 1;
            continue;
        }
        if store.put_raw("relations", k, &weight_bytes(*w)).is_ok() {
            written += 1;
        }
    }
    PopulateReport {
        nodes_scanned,
        e1_session_adjacent: edges.values().filter(|&&w| w >= 1.0).count() as u64,
        e2_same_day_speaker: edges.values().filter(|&&w| w >= 0.6 && w < 1.0).count() as u64,
        e3_same_day_ns: edges.values().filter(|&&w| w < 0.6).count() as u64,
        already_present: already,
        written,
    }
}

// ---------------------------------------------------------------- fixtures

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: u64, ns: &str, stream: &str, seq: u64, speaker: &str, day: i64) -> Node {
        let mut n = Node::new(
            id,
            format!("D1:{seq}: {speaker} note"),
            format!("Date: day {day}\nSpeaker: {speaker}\nbody {id}"),
            ns,
            crate::node::Class::Memory,
            speaker,
            1_700_000_000 + day * 86400,
        );
        n.conversation = Some(crate::turn_context::Position {
            stream: stream.to_string(),
            sequence: seq,
            speaker: speaker.to_string(),
            previous_sequence: None,
        });
        n
    }

    #[test]
    fn session_adjacency_pairs_are_weight_one() {
        let nodes = vec![
            node(1, "ns", "s1", 1, "Sam", 100),
            node(2, "ns", "s1", 2, "Alex", 100),
            node(3, "ns", "s1", 3, "Sam", 101),
        ];
        let e = derive_edges(&nodes);
        // (1,2) and (2,3) adjacent; (1,3) has a stream gap AND different
        // days/speakers → no provenance edge at all
        assert_eq!(e[&key(1, 2)], 1.0);
        assert_eq!(e[&key(2, 3)], 1.0);
        assert!(e.get(&key(1, 3)).is_none());
    }

    #[test]
    fn weights_keep_max_across_classes() {
        // 1-2 adjacent (E1 1.0); same-day-same-speaker would say 0.6 — max wins
        let nodes = vec![
            node(1, "ns", "s1", 1, "Sam", 100),
            node(2, "ns", "s1", 2, "Sam", 100),
        ];
        let e = derive_edges(&nodes);
        assert_eq!(e[&key(1, 2)], 1.0);
    }

    #[test]
    fn same_day_speaker_non_adjacent_is_six_tenths() {
        // gap of 2 in the stream → no E1; same day + speaker → E2 0.6
        let nodes = vec![
            node(1, "ns", "s1", 1, "Sam", 100),
            node(2, "ns", "s1", 3, "Sam", 100),
        ];
        let e = derive_edges(&nodes);
        assert_eq!(e[&key(1, 2)], 0.6);
    }

    #[test]
    fn different_days_only_e3() {
        // different streams (no E1), different speakers (no E2), same day +
        // same ns → E3 0.3
        let nodes = vec![
            node(1, "ns", "s1", 1, "Sam", 100),
            node(2, "ns", "s2", 1, "Alex", 100),
        ];
        let e = derive_edges(&nodes);
        assert_eq!(e[&key(1, 2)], 0.3);
    }

    /// different days entirely → no provenance edge of any class
    #[test]
    fn different_days_no_edge() {
        let nodes = vec![
            node(1, "ns", "s1", 1, "Sam", 100),
            node(2, "ns", "s2", 1, "Alex", 200),
        ];
        let e = derive_edges(&nodes);
        assert!(e.get(&key(1, 2)).is_none());
    }

    /// END-TO-END on a real temp Store: populate writes rows the A1 reader
    /// (ppr_relations::load_relations_edges) then sees; re-run is idempotent
    /// (nothing new written); stored-cosine reader (Index::stored_dense_edges)
    /// consumes the same table — mass flows to PPR unchanged.
    #[test]
    fn populate_store_end_to_end_idempotent() {
        let dir = std::env::temp_dir().join(format!(
            "relpop-e2e-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut st = crate::store::Store::open(&dir, 1).expect("temp store");
        let nodes = vec![
            node(1, "ns", "s1", 1, "Sam", 100),
            node(2, "ns", "s1", 2, "Alex", 100),
            node(3, "ns", "s1", 3, "Sam", 100),
        ];
        for n in &nodes {
            st.put_node(n).expect("put node");
        }
        let rep1 = populate(&mut st);
        assert!(rep1.written > 0, "first run writes edges");
        let rep2 = populate(&mut st);
        assert_eq!(rep2.written, 0, "second run writes nothing new");
        assert!(rep2.already_present >= rep1.written, "rows accounted");

        // A1 reader view: live ids {1,2,3}; every written edge is visible
        let live: std::collections::HashSet<u64> = nodes.iter().map(|n| n.id).collect();
        let edges = crate::ppr_relations::load_relations_edges(&st, &live, 0.0);
        assert!(edges.len() >= rep1.written as usize, "A1 sees the rows");
        // adjacency weight check
        assert_eq!(edges[&(1, 2)], 1.0);
        assert_eq!(edges[&(2, 3)], 1.0);
        // mass conservation at PPR level: shortlist-scoped propagation keeps total mass 1
        let ids: Vec<u64> = vec![1, 2, 3];
        let mass = crate::lanes_dense::shortlist_ppr(&ids, &edges, 2, 0.85);
        let total: f64 = ids
            .iter()
            .map(|i| mass.get(i).copied().unwrap_or(0.0))
            .sum();
        assert!((total - 1.0).abs() < 1e-6, "PPR mass conserved: {total}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn determinism_same_input_same_edges() {
        let nodes = vec![
            node(3, "ns", "s1", 3, "Alex", 100),
            node(1, "ns", "s1", 1, "Sam", 100),
            node(2, "ns", "s1", 2, "Alex", 100),
        ];
        let a = derive_edges(&nodes);
        let reversed: Vec<Node> = nodes.iter().rev().cloned().collect();
        let b = derive_edges(&reversed);
        assert_eq!(a.len(), b.len());
        for (k, v) in &a {
            assert_eq!(b.get(k), Some(v), "pair {k:?}");
        }
    }

    #[test]
    fn dead_and_blocked_nodes_excluded() {
        // valid_to in the past → not live → no edges from it
        let mut n = node(1, "ns", "s1", 1, "Sam", 100);
        n.valid_to = Some(50); // day 0 < node's day → superseded/closed
        let nodes = vec![n, node(2, "ns", "s1", 2, "Alex", 100)];
        let e = derive_edges(&nodes);
        assert!(e.is_empty(), "dead node must not produce edges: {e:?}");
    }
}

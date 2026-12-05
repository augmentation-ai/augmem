//! F2 — master-mapping dedup (Lead-approved arm after F4 v4).
//!
//! IDENTITY IS EXACT, DETERMINISTIC: an engine node's "master row" is
//! `node.return_id()` = `parent.unwrap_or(id)`. Two ranked entries whose
//! return-ids collide are two retrievable views of ONE master row (a
//! parent plus its chunks, or sibling chunks). The dedup decision uses
//! ONLY that integer mapping — no similarity heuristics.
//!
//! Semantics (Lead constraints):
//! - Fold duplicate entries onto the FIRST (best-ranked) representative;
//!   folded entries are never hard-deleted — every duplicate remains
//!   retrievable in-store and the parent link is unchanged.
//! - Fold count reported via `F2Stat` so the gate can count freed slots.
//! - Flag SUBSTRATE_DEDUP_MASTER, default OFF (byte-identical stock path).
//!
//! Placement: AFTER fusion/temporal reorder, BEFORE final truncation, so
//! freed slots are refilled by the rest of the fused list rather than
//! vanishing.

use std::collections::HashMap;

/// One dedup application's stats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F2Stat {
    /// Entries folded away (duplicates removed from the list).
    pub folded: usize,
    /// Distinct master rows in the deduped list.
    pub distinct: usize,
}

/// Fold a ranked list by exact master mapping. `ret` maps chunk id ->
/// return (parent/master) id; ids absent from the map are their own
/// master (parents and non-chunk nodes). First occurrence of each master
/// wins; later duplicates fold into it. Order of survivors preserved.
/// Truncates to `k` AFTER folding so freed slots refill from the tail.
pub fn dedup_by_master(
    list: Vec<(u64, f64)>,
    ret: &HashMap<u64, u64>,
    k: usize,
) -> (Vec<(u64, f64)>, F2Stat) {
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut out: Vec<(u64, f64)> = Vec::with_capacity(list.len());
    let mut folded = 0usize;
    for (id, s) in list {
        // EXACT identity: parent.unwrap_or(id) — no text, no similarity.
        let master = ret.get(&id).copied().unwrap_or(id);
        if seen.insert(master) {
            out.push((id, s));
        } else {
            folded += 1;
        }
    }
    let distinct = out.len();
    out.truncate(k);
    (out, F2Stat { folded, distinct })
}

#[cfg(test)]
mod f2_tests {
    use super::*;

    /// Duplicates fold onto the best-ranked representative; freed slots
    /// refill from the tail (truncate AFTER fold).
    #[test]
    fn f2_folds_and_refills() {
        let mut ret: HashMap<u64, u64> = HashMap::new();
        // 2 and 7 are chunks of master 100; 9 is a chunk of master 100 too
        for c in [2u64, 7, 9] {
            ret.insert(c, 100);
        }
        // list: 100's parent at rank1, chunks 2,7 duplicates, others distinct
        let list = vec![
            (100u64, 5.0),
            (2, 4.0),
            (7, 3.0),
            (50, 2.0),
            (9, 1.5),
            (60, 1.0),
        ];
        let (out, stat) = dedup_by_master(list, &ret, 4);
        assert_eq!(stat.folded, 3, "2,7,9 fold into master 100");
        assert_eq!(stat.distinct, 3);
        // survivors: 100, 50, 60 then truncate to k=4 keeps all 3
        assert_eq!(out, vec![(100, 5.0), (50, 2.0), (60, 1.0)]);
    }

    /// Empty map = identity (every node its own master) — passthrough.
    #[test]
    fn f2_empty_map_passthrough() {
        let list = vec![(1u64, 3.0), (1, 2.0), (2, 1.0)];
        let (out, stat) = dedup_by_master(list, &HashMap::new(), 5);
        // exact-id dedup still applies (same id twice = same master)
        assert_eq!(stat.folded, 1);
        assert_eq!(out, vec![(1, 3.0), (2, 1.0)]);
    }

    /// Truncation AFTER fold: folded slots let deeper entries surface.
    #[test]
    fn f2_freed_slots_refill() {
        let mut ret: HashMap<u64, u64> = HashMap::new();
        ret.insert(3u64, 1); // 3 duplicates 1
        let list = vec![(1u64, 4.0), (3, 3.0), (5, 2.0), (6, 1.0)];
        let (out, stat) = dedup_by_master(list, &ret, 3);
        assert_eq!(stat.folded, 1);
        assert_eq!(
            out,
            vec![(1, 4.0), (5, 2.0), (6, 1.0)],
            "6 refills the freed slot"
        );
    }
}

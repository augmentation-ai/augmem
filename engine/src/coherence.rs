//! Bounded operational coherence.
//!
//! The coherence engine derives CHEAP topology metrics from node rows,
//! combines them into an UNBOUNDED integration measure, then applies the
//! monotonic saturating normalization `m / (m + N)` to produce a value in
//! (0,1) used as an operational control input (routing, retrieval depth,
//! consolidation priority).
//!
//! The form is x/(x + K) with a fixed saturation constant K, anchored so a
//! reference ~1k-node healthy store lands ≈ 0.5. The choice of the
//! saturation constant N remains an open calibration question.

use crate::node::{Class, Node};
use crate::store::Store;
use serde::{Deserialize, Serialize};

/// Saturation constant: the unbounded integration measure of the REFERENCE
/// store — 1,000 active nodes, importance density 0.30, 8 top-level
/// namespaces, 4 classes, no measurable cycles:
/// m = 1000 · ln(9) · ln(5) · 1.30 = 10,845.85 → bounded = 0.500 exactly.
/// Anchored so the reference store lands at the mid-range.
pub const COHERENCE_SATURATION_N: f64 = 10_846.0;

pub const META_KEY: &[u8] = b"coherence-latest";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CoherenceReport {
    /// m / (m + N) ∈ (0,1). The operational control input.
    pub bounded: f64,
    /// The unbounded integration measure BEFORE saturation.
    pub unbounded: f64,
    pub components: Components,
    /// Unix seconds of the evaluation.
    pub evaluated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Components {
    /// Live, ambient, non-chunk node count.
    pub active_nodes: u64,
    /// Mean importance over active nodes ∈ [0,1].
    pub importance_density: f64,
    /// Distinct top-level (first path segment) namespaces.
    pub namespace_breadth: u64,
    /// Distinct classes among active nodes.
    pub classification_variety: u64,
    /// Fraction of active nodes inside an SCC of size ≥ 2. The relations
    /// table has no engine-level writer yet, so this degrades to 0.0 with a
    /// note rather than a lie.
    pub cycle_density: f64,
    #[serde(default)]
    pub cycle_density_note: Option<String>,
}

impl Components {
    /// The unbounded integration measure. Monotone nondecreasing in every
    /// component: count-anchored, with ln(1+breath) and per-axis multipliers
    /// ≥ 1 so no component can subtract. The rule is "combine, then saturate":
    /// ALL saturation lives in `m/(m+N)`, none here.
    pub fn integration_measure(&self) -> f64 {
        let breadth_term = 1.0 + (self.namespace_breadth as f64).ln_1p();
        let variety_term = 1.0 + (self.classification_variety as f64).ln_1p();
        let importance_term = 1.0 + self.importance_density.clamp(0.0, 1.0);
        let cycle_term = 1.0 + self.cycle_density.clamp(0.0, 1.0);
        self.active_nodes as f64 * breadth_term * variety_term * importance_term * cycle_term
    }

    pub fn bounded(&self) -> f64 {
        let m = self.integration_measure();
        m / (m + COHERENCE_SATURATION_N)
    }
}

/// Derive today's cheap metrics from the store's live rows and produce the
/// bounded coherence report. O(active nodes) single pass, no rebuilds.
pub fn evaluate(store: &Store, now: i64) -> CoherenceReport {
    let mut active_nodes: u64 = 0;
    let mut importance_sum: f64 = 0.0;
    let mut namespaces: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut classes: std::collections::HashSet<u8> = std::collections::HashSet::new();

    let _ = store.for_each_node(&mut |n: Node| {
        if !n.is_live() || n.parent.is_some() {
            return true;
        }
        active_nodes += 1;
        importance_sum += n.importance as f64;
        namespaces.insert(
            n.namespace
                .split('/')
                .next()
                .unwrap_or_default()
                .to_string(),
        );
        classes.insert(class_tag(&n.class));
        true
    });

    let components = Components {
        active_nodes,
        importance_density: if active_nodes == 0 {
            0.0
        } else {
            (importance_sum / active_nodes as f64).clamp(0.0, 1.0)
        },
        namespace_breadth: namespaces.len() as u64,
        classification_variety: classes.len() as u64,
        cycle_density: 0.0,
        cycle_density_note: Some(
            "relations table has no engine-level writer yet; cycle density \
             lands when the edge writer ships (topology.rs is ready)"
                .into(),
        ),
    };

    CoherenceReport {
        unbounded: components.integration_measure(),
        bounded: components.bounded(),
        components,
        evaluated_at: now,
    }
}

/// Persist the latest report as a meta row. Called at the end of every
/// consolidation pass (sleep cycle) — and callable standalone.
pub fn persist_report(
    store: &mut Store,
    report: &CoherenceReport,
) -> Result<(), crate::store::StoreError> {
    let bytes =
        serde_json::to_vec(report).map_err(|e| crate::store::StoreError::Codec(e.to_string()))?;
    store.put_raw("meta", META_KEY, &bytes)
}

/// Read back the most recent persisted report, if any.
pub fn latest_report(store: &Store) -> Option<CoherenceReport> {
    let raw = store.get_raw("meta", META_KEY).ok()??;
    serde_json::from_slice(&raw).ok()
}

fn class_tag(c: &Class) -> u8 {
    match c {
        Class::Memory => 0,
        Class::Reference => 1,
        Class::Telemetry => 2,
        Class::Secret => 3,
        Class::Derived => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comps(active: u64, imp: f64, breadth: u64, variety: u64) -> Components {
        Components {
            active_nodes: active,
            importance_density: imp,
            namespace_breadth: breadth,
            classification_variety: variety,
            cycle_density: 0.0,
            cycle_density_note: None,
        }
    }

    #[test]
    fn bounded_is_in_unit_interval_and_saturates() {
        let tiny = comps(1, 0.0, 1, 1).bounded();
        let huge = comps(10_000_000, 1.0, 500, 8).bounded();
        assert!(tiny > 0.0 && tiny < 1.0);
        assert!(huge > 0.0 && huge < 1.0);
        assert!(huge > tiny);
    }

    #[test]
    fn empty_store_is_small_not_nan() {
        let c = comps(0, 0.0, 0, 0);
        let b = c.bounded();
        assert!(!b.is_nan(), "empty store must not produce NaN");
        assert_eq!(b, 0.0);
    }

    #[test]
    fn monotone_nondecreasing_in_every_component() {
        let base = comps(100, 0.3, 8, 4);
        let m0 = base.integration_measure();
        assert!(
            comps(200, 0.3, 8, 4).integration_measure() > m0,
            "active_nodes"
        );
        assert!(
            comps(100, 0.6, 8, 4).integration_measure() > m0,
            "importance"
        );
        assert!(comps(100, 0.3, 9, 4).integration_measure() > m0, "breadth");
        assert!(comps(100, 0.3, 8, 5).integration_measure() > m0, "variety");
        assert!(
            Components {
                cycle_density: 0.5,
                ..base.clone()
            }
            .integration_measure()
                > m0,
            "cycles"
        );
    }

    #[test]
    fn reference_store_lands_near_half() {
        // The calibration anchor: 1k active nodes, density 0.3, breadth 8,
        // variety 4 → bounded ≈ 0.5 (± 0.05).
        let b = comps(1_000, 0.30, 8, 4).bounded();
        assert!(
            (b - 0.5).abs() < 0.05,
            "reference store bounded {b:.4} not ≈ 0.5"
        );
    }

    #[test]
    fn doubling_at_large_scale_barely_moves() {
        let b1 = comps(100_000, 0.3, 8, 4).bounded();
        let b2 = comps(200_000, 0.3, 8, 4).bounded();
        assert!(
            b2 - b1 < 0.05,
            "delta {:.4} too large for saturation",
            b2 - b1
        );
    }

    #[test]
    fn persist_and_read_back_round_trips() {
        let root =
            std::env::temp_dir().join(format!("substrate-coh-{}-{}", std::process::id(), line!()));
        let _ = std::fs::create_dir(&root);
        let mut store = Store::open(&root, 1).expect("open");
        let report = evaluate(&store, 12345);
        persist_report(&mut store, &report).expect("persist");
        store.commit().expect("commit");
        let back = latest_report(&store).expect("read back");
        assert_eq!(back, report);
        let _ = std::fs::remove_dir_all(&root);
    }
}

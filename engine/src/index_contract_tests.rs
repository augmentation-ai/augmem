//! Native-store contract regressions; vectors are synthetic, never inferred.

#[test]
fn bridge_native_pointer_direction_not_numeric_order() {
    for (old_id, current_id) in [(1, 2), (20, 10)] {
        let mut f = Fixture::new(&format!("bridge-{old_id}"));
        let mut old = Node::new(
            old_id,
            "alpha",
            "alpha",
            "project/a",
            Class::Memory,
            "test",
            0,
        );
        let current = Node::new(
            current_id,
            "alpha",
            "alpha",
            "project/a",
            Class::Memory,
            "test",
            0,
        );
        old.superseded_by = Some(current_id);
        f.store.put_node(&old).unwrap();
        f.store.put_node(&current).unwrap();
        let idx = f.index();
        let off = Weights::default();
        assert_eq!(off.sbridge, 0.);
        let on = Weights { sbridge: 1., ..off };
        let baseline = idx.rank("alpha", off);
        let armed = idx.rank("alpha", on);
        for (id, score) in baseline {
            let actual = armed.iter().find(|(i, _)| *i == id).unwrap().1;
            assert_eq!(actual, score * if id == current_id { 2. } else { 1. });
        }
    }
}

#[test]
fn scope_collision_empty_lexical_only_and_chunk_parent_contract() {
    let mut f = Fixture::new("scope-shapes");
    f.put(1, "project/a", None, None); // lexical-only rescue
    f.put(2, "project/ab", Some(&[1., 0.]), None); // prefix collision
    f.put(3, "outside", None, None); // container, not a scoring unit
    f.put(4, "project/a/chunks", Some(&[0.8, 0.6]), Some(3));
    f.put(5, "project/a/chunks", Some(&[0.6, 0.8]), Some(3));
    f.put(6, "project/a", Some(&[0., 1.]), None);
    let idx = f.index();
    let w = Weights::default();
    assert!(idx
        .hybrid_rank_scoped("fixture", &[1., 0.], w, "missing", 60.)
        .is_empty());
    assert_eq!(
        idx.hybrid_rank_scoped("absentword", &[1., 0.], w, "project/a", 60.),
        vec![(3, 1. / 61.), (6, 1. / 63.)]
    ); // dedup AFTER unit ranks
    let both = idx.hybrid_rank_scoped("fixture", &[1., 0.], w, "project/a", 60.);
    assert!(both.iter().any(|(id, _)| *id == 1));
    assert!(!both.iter().any(|(id, _)| *id == 2));
    assert_eq!(both.iter().filter(|(id, _)| *id == 3).count(), 1);
}

#[test]
fn scoped_budgets_and_global_dense_order_unchanged() {
    let mut f = Fixture::new("budgets");
    for id in 1..=1201 {
        f.put(id, "project/a", Some(&[1., 0.]), None);
    }
    let idx = f.index();
    let w = Weights::default();
    // Repeated fixture token is intentionally ubiquitous: disable only its
    // IDF admission floor so this tests budgets, not stopword admission.
    let w = Weights { idf_floor: 0., ..w };
    let expected: Vec<_> = (1..=200).map(|id| (id, 1. / (60. + id as f64))).collect();
    for scope in ["", "project/a"] {
        let dense = idx.hybrid_rank_scoped("absentword", &[1., 0.], w, scope, 60.);
        assert_eq!(dense, expected);
        assert_eq!(
            dense,
            idx.hybrid_rank_scoped("absentword", &[1., 0.], w, scope, 60.)
        );
        let both = idx.hybrid_rank_scoped("fixture", &[1., 0.], w, scope, 60.);
        assert_eq!(
            both,
            expected
                .iter()
                .map(|(id, s)| (*id, s * 2.))
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn chunk_budget_is_units_not_parents() {
    let mut f = Fixture::new("chunk-budget");
    f.put(1, "project/a", None, None);
    for id in 2..=201 {
        f.put(id, "project/a", Some(&[1., 0.]), Some(1));
    }
    f.put(202, "project/a", Some(&[0., 1.]), None);
    let idx = f.index();
    assert_eq!(
        idx.hybrid_rank_scoped(
            "absentword",
            &[1., 0.],
            Weights::default(),
            "project/a",
            60.
        ),
        vec![(1, 1. / 61.)]
    );
}

#[test]
fn bridge_missing_dead_and_out_of_pool_endpoints_are_neutral() {
    for mode in [
        "missing",
        "old-dead",
        "current-dead",
        "outside-pool",
        "no-edge",
    ] {
        let mut f = Fixture::new(mode);
        let mut old = Node::new(20, "alpha", "alpha", "project/a", Class::Memory, "test", 0);
        let mut current = Node::new(10, "alpha", "alpha", "project/b", Class::Memory, "test", 0);
        old.superseded_by = Some(10);
        match mode {
            "missing" => old.superseded_by = Some(999),
            "old-dead" => old.valid_to = Some(1),
            "current-dead" => current.valid_to = Some(1),
            "outside-pool" => {
                old.title = "beta".into();
                old.content = "beta".into();
            }
            "no-edge" => old.superseded_by = None,
            _ => unreachable!(),
        }
        f.store.put_node(&old).unwrap();
        f.store.put_node(&current).unwrap();
        let idx = f.index();
        let off = Weights::default();
        let on = Weights { sbridge: 1., ..off };
        assert_eq!(idx.rank("alpha", off), idx.rank("alpha", on), "{mode}");
        assert_eq!(
            idx.rank_scoped("alpha", off, "project/b"),
            idx.rank_scoped("alpha", on, "project/b")
        );
    }
}

#[test]
fn bridge_project_selected_endpoint_cannot_cross_scope() {
    let mut f = Fixture::new("bridge-project");
    let a = crate::organization::Scope::new("tenant", "a").unwrap();
    let b = crate::organization::Scope::new("tenant", "b").unwrap();
    let mut old = Node::new(20, "alpha", "alpha", "same", Class::Memory, "test", 0);
    let mut current = Node::new(10, "alpha", "alpha", "same", Class::Memory, "test", 0);
    old.organization = Some(a.clone());
    current.organization = Some(b.clone());
    old.superseded_by = Some(10);
    f.store.put_node(&old).unwrap();
    f.store.put_node(&current).unwrap();
    f.store.commit().unwrap();
    for scope in [a, b] {
        let off = Weights::default();
        let idx = Index::build_scoped(&f.store, off, &scope).unwrap();
        assert_eq!(
            idx.rank("alpha", off),
            idx.rank("alpha", Weights { sbridge: 1., ..off })
        );
    }
}

#[test]
fn bridge_off_matches_no_edges_and_reversed_pointer_votes_other_way() {
    let mut f = Fixture::new("bridge-controls");
    let mut old = Node::new(20, "alpha", "alpha", "project/a", Class::Memory, "test", 0);
    let mut current = Node::new(10, "alpha", "alpha", "project/a", Class::Memory, "test", 0);
    let off = Weights::default();
    let on = Weights { sbridge: 1., ..off };
    f.store.put_node(&old).unwrap();
    f.store.put_node(&current).unwrap();
    let no_edges = f.index().rank("alpha", off);
    old.superseded_by = Some(10);
    f.store.put_node(&old).unwrap();
    let correct = f.index();
    assert_eq!(correct.rank("alpha", off), no_edges);
    assert_eq!(correct.rank("alpha", on)[0].0, 10);
    // Negative control: the bridge follows persisted direction, not names,
    // numeric ID order, or an invented newest-wins timestamp heuristic.
    old.superseded_by = None;
    current.superseded_by = Some(20);
    f.store.put_node(&old).unwrap();
    f.store.put_node(&current).unwrap();
    let reversed = f.index();
    assert_eq!(reversed.rank("alpha", off), no_edges);
    assert_eq!(reversed.rank("alpha", on)[0].0, 20);
}

use super::*;
use crate::node::{Class, Node};
use crate::store::Store;

struct Fixture {
    path: std::path::PathBuf,
    store: Store,
}
impl Fixture {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("agent-c-contract-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        let store = Store::open_native(&path).unwrap();
        Self { path, store }
    }
    fn put(&mut self, id: u64, ns: &str, vector: Option<&[f32]>, parent: Option<u64>) {
        let mut n = Node::new(id, "fixture", "fixture", ns, Class::Memory, "test", 0);
        n.parent = parent;
        n.representation = vector
            .map(|v| crate::encode::Representation::test_vector(crate::encode::EraId([7; 8]), v));
        self.store.put_node(&n).unwrap();
    }
    fn index(&mut self) -> Index {
        self.store.commit().unwrap();
        Index::build(&self.store).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn scoped_dense_cutoff_boundaries() {
    for distractors in [998, 999, 1000, 1200] {
        let mut f = Fixture::new(&format!("boundary-{distractors}"));
        for id in 1..=distractors {
            f.put(id, "outside", Some(&[1., 0.]), None);
        }
        let target = distractors + 1;
        f.put(target, "project/a", Some(&[0.8, 0.6]), None);
        let idx = f.index();
        assert_eq!(idx.semantic_rank(&[1., 0.])[distractors as usize].0, target);
        let got = idx.hybrid_rank_scoped(
            "absentword",
            &[1., 0.],
            Weights::default(),
            "project/a",
            60.,
        );
        assert_eq!(
            got,
            vec![(target, 1. / 61.)],
            "global rank {} must survive scoped eligibility",
            distractors + 1
        );
    }
}

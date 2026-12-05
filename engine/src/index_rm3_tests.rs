use super::*;
use crate::lane_clause::Live;
use crate::rm3_ctx::{Deps, DiagCtx, Gate, Scope};

// Real Store and Index, with deliberately stronger cross-project distractors.
// Unique disposable test data is retained for inspection.
fn fixture() -> (crate::store::Store, Index) {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("rm3-scope-{}-{nonce}", std::process::id()));
    let mut store = crate::store::Store::open(&path, 1).unwrap();
    for (id, ns, body) in [
        (101, "project/alpha", "beacon deployed report with a longer supporting description of the rollout and several implementation details"),
        (102, "project/alpha/child", "beacon deployed report with supporting implementation details"),
        (201, "project/beta", "beacon deployed report"),
        (301, "project/alphabeta", "beacon deployed report"),
    ] {
        store.put_node(&crate::node::Node::new(id, "record", body, ns, crate::node::Class::Memory, "root-rm3-test", 1)).unwrap();
    }
    store.commit().unwrap();
    let ix = Index::build(&store).unwrap();
    (store, ix)
}

fn deps<'a>(ix: &'a Index, scope: &'a Scope) -> IndexDeps<'a> {
    IndexDeps {
        ix,
        w: Weights::default(),
        scope,
        era_hex: None,
        store_id: None,
        sidecar: None,
    }
}

#[test]
fn rm3_real_index_scope_precedes_probe_depth() {
    let (_store, ix) = fixture();
    assert_eq!(
        ix.query_parents("beacon deployed report", 1, Weights::default())[0].0,
        201
    );
    let scope = Scope::Prefix("project/alpha".into());
    let d = deps(&ix, &scope);
    assert_eq!(d.rank("beacon deployed report", 1), vec![102]);
    assert_eq!(d.scope_keep(vec![101, 102, 201, 301, 999]), vec![101, 102]);
}

#[test]
fn rm3_real_index_multi_scope_keeps_union_without_prefix_collision() {
    let (_store, ix) = fixture();
    let scope = Scope::Multi(vec!["project/alpha".into(), "project/beta".into()]);
    let d = deps(&ix, &scope);
    assert_eq!(
        d.scope_keep(vec![101, 102, 201, 301, 999]),
        vec![101, 102, 201]
    );
    assert_eq!(d.rank("beacon deployed report", 10).len(), 3);
}

#[test]
fn rm3_real_index_exclusions_precede_probe_depth_and_unknown_ids_fail_closed() {
    let (_store, ix) = fixture();
    let scope = Scope::Excluding(vec!["project/beta".into(), "project/alphabeta".into()]);
    let d = deps(&ix, &scope);
    assert_eq!(d.rank("beacon deployed report", 1), vec![102]);
    assert_eq!(d.scope_keep(vec![101, 201, 999]), vec![101]);
}

#[test]
fn rm3_real_index_prefix_lane_runs_and_preserves_original_pool() {
    let (_store, ix) = fixture();
    let scope = Scope::Prefix("project/alpha".into());
    let d = deps(&ix, &scope);
    let ctx = DiagCtx::new();
    let base = vec![(101, 0.75)];
    let out = crate::rm3_ctx::expand(
        "what did the beacon deploy report",
        &[],
        base.clone(),
        1000,
        &scope,
        crate::lane_variant::Knobs::parse(Some("1"), Some("4"), None, None),
        crate::lane_clause::Knobs::OFF,
        &d,
        &ctx,
        &Gate::new(std::time::Duration::from_secs(2), None, &|| false),
    );
    assert_eq!(&out[..base.len()], &base);
    assert!(
        out.iter().any(|h| h.0 == 102),
        "scoped route silently declined: {:?}",
        ctx.take()
    );
    assert!(out.iter().all(|h| matches!(h.0, 101 | 102)));
}

#[test]
fn rm3_real_index_stale_body_and_wrong_namespace_are_refused() {
    let (store, ix) = fixture();
    let scope = Scope::Global;
    let d = deps(&ix, &scope);
    let node = store.get_node(101).unwrap().unwrap();
    let hash = blake3::hash(node.content.as_bytes()).to_hex().to_string();
    assert!(d.node_fresh(101, "project/alpha", &hash));
    assert!(!d.node_fresh(101, "project/beta", &hash));
    assert!(!d.node_fresh(101, "project/alpha", &"0".repeat(64)));
    assert!(!d.node_fresh(999, "project/alpha", &hash));
}

#[test]
fn rm3_real_index_combined_namespace_and_exclusion_fence() {
    let (_store, ix) = fixture();
    let scope = Scope::from_request("project/alpha", &[], &["project/alpha/child".into()]);
    let d = deps(&ix, &scope);
    assert_eq!(d.rank("beacon deployed report", 10), vec![101]);
    assert_eq!(d.scope_keep(vec![101, 102, 201, 301]), vec![101]);
    assert_eq!(d.rank("beacon", 0), Vec::<u64>::new());
}

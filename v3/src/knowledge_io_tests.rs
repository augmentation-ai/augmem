use super::knowledge::{
    Assertion, KnowledgeRequest, Limits, Literal, Outcome, Polarity, Proposition, Term,
};
use super::*;
use crate::node::{Class, Node, Reach};
use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

fn directory() -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../v3/evaluation/knowledge-native-20261027/fixtures")
        .join(format!(
            "{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::create_dir_all(&path).unwrap();
    path.canonicalize().unwrap()
}

fn node(id: u64) -> Node {
    Node::new(
        id,
        "reviewed premise",
        "Pepper is a cat.",
        "project/knowledge-test",
        Class::Memory,
        "user:owner",
        1,
    )
}

fn reference(node: &Node) -> EvidenceRef {
    let key = scoped::scope_key(node);
    EvidenceRef {
        id: node.id,
        namespace: node.namespace.clone(),
        scope: KnowledgeScope {
            namespace: key.namespace,
            organization: key.organization,
            owner_space: key.owner_space,
            acl_read: key.acl_read,
            acl_write: key.acl_write,
        },
        content_blake3: blake3::hash(node.content.as_bytes()).to_hex().to_string(),
    }
}

fn request(reference: EvidenceRef) -> KnowledgeRequest {
    let query = Literal {
        proposition: Proposition {
            subject: Term {
                kind: "entity".into(),
                value: "pepper".into(),
            },
            predicate: "is_a".into(),
            object: Term {
                kind: "class".into(),
                value: "cat".into(),
            },
        },
        polarity: Polarity::Positive,
    };
    KnowledgeRequest {
        schema: "augmem.knowledge-request/1".into(),
        at_unix: 10,
        scope: reference.scope.clone(),
        facts: vec![Assertion {
            literal: query.clone(),
            evidence: vec![reference],
        }],
        rules: vec![],
        query,
        limits: Limits::default(),
    }
}

fn with_nodes(nodes: &[Node], test: impl FnOnce(&Store)) {
    let path = directory();
    let mut writer = Store::open_native(&path).unwrap();
    for node in nodes {
        writer.put_node(node).unwrap();
    }
    writer.commit().unwrap();
    drop(writer);
    let file = path.join("store.mdbx");
    let before = file_digest(&file).unwrap();
    let reader = Store::open_native_readonly_file(&file).unwrap();
    test(&reader);
    assert_eq!(
        file_digest(&file).unwrap(),
        before,
        "reasoning may not mutate the native snapshot"
    );
}

#[test]
fn actual_native_snapshot_rejects_wrong_revision_scope_and_private_sources() {
    let public = node(1);
    let mut private = node(2);
    private.acl_read = vec![acl::Principal::parse("user:alice").unwrap()];
    let requester = acl::Requester::parse_header("space=owner;sub=user:bob").unwrap();
    with_nodes(&[public.clone(), private.clone()], |store| {
        let adapter = NativeSourceValidator {
            store,
            requester: &requester,
        };
        assert_eq!(
            knowledge::evaluate(&request(reference(&public)), &adapter)
                .unwrap()
                .outcome,
            Outcome::Supported
        );
        let mut wrong = reference(&public);
        wrong.content_blake3 = "0".repeat(64);
        assert!(adapter.validate(&wrong, 10).is_err());
        wrong = reference(&public);
        wrong.scope.owner_space = "foreign".into();
        assert!(adapter.validate(&wrong, 10).is_err());
        assert!(adapter.validate(&reference(&private), 10).is_err());
    });
}

#[test]
fn actual_native_snapshot_rejects_stale_withheld_and_out_of_time_evidence() {
    let mut superseded = node(1);
    superseded.superseded_by = Some(2);
    let mut withheld = node(2);
    withheld.reach = Reach::Withheld;
    let mut future = node(3);
    future.valid_from = 20;
    let mut past = node(4);
    past.valid_to = Some(10);
    let requester = acl::Requester::default_owner();
    with_nodes(
        &[
            superseded.clone(),
            withheld.clone(),
            future.clone(),
            past.clone(),
        ],
        |store| {
            let adapter = NativeSourceValidator {
                store,
                requester: &requester,
            };
            assert!(knowledge::evaluate(&request(reference(&superseded)), &adapter).is_err());
            assert!(adapter.validate(&reference(&withheld), 10).is_err());
            assert_eq!(
                knowledge::evaluate(&request(reference(&future)), &adapter)
                    .unwrap()
                    .outcome,
                Outcome::Unknown
            );
            assert_eq!(
                knowledge::evaluate(&request(reference(&past)), &adapter)
                    .unwrap()
                    .outcome,
                Outcome::Unknown
            );
            let mut historical = request(reference(&past));
            historical.at_unix = 9;
            assert_eq!(
                knowledge::evaluate(&historical, &adapter).unwrap().outcome,
                Outcome::Supported
            );
        },
    );
}

#[test]
fn actual_native_snapshot_requires_accessible_acyclic_parent_chain() {
    let mut missing = node(1);
    missing.parent = Some(100);
    let mut self_cycle = node(2);
    self_cycle.parent = Some(2);
    let mut leaf = node(3);
    leaf.parent = Some(4);
    let mut parent = node(4);
    parent.parent = Some(5);
    let mut grandparent = node(5);
    grandparent.acl_read = vec![acl::Principal::parse("user:alice").unwrap()];
    let requester = acl::Requester::parse_header("space=owner;sub=user:bob").unwrap();
    with_nodes(
        &[
            missing.clone(),
            self_cycle.clone(),
            leaf.clone(),
            parent,
            grandparent,
        ],
        |store| {
            let adapter = NativeSourceValidator {
                store,
                requester: &requester,
            };
            for n in [&missing, &self_cycle, &leaf] {
                assert!(adapter.validate(&reference(n), 10).is_err());
            }
        },
    );
}

#[test]
fn readable_cross_namespace_parent_does_not_authorize_scoped_evidence() {
    let mut leaf = node(1);
    leaf.parent = Some(2);
    let mut parent = node(2);
    parent.namespace = "project/another-project".into();
    let requester = acl::Requester::default_owner();
    with_nodes(&[leaf.clone(), parent], |store| {
        assert!(NativeSourceValidator {
            store,
            requester: &requester
        }
        .validate(&reference(&leaf), 10)
        .is_err());
    });
}

#[test]
fn knowledge_cli_requires_explicit_trusted_principal() {
    assert!(trusted_principal(Err(std::env::VarError::NotPresent)).is_err());
    assert!(trusted_principal(Ok("role=owner".into())).is_err());
    let member = trusted_principal(Ok("space=owner;sub=user:bob".into())).unwrap();
    assert!(!member.owner);
}

#[test]
fn pinned_bundle_cli_adapter_reads_native_snapshot_and_refuses_tampered_inputs() {
    let path = directory();
    let source = node(1);
    let mut writer = Store::open_native(&path).unwrap();
    writer.put_node(&source).unwrap();
    writer.commit().unwrap();
    drop(writer);
    let snapshot = path.join("store.mdbx");
    let snapshot_hash = file_digest(&snapshot).unwrap();
    let bundle = path.join("reviewed-bundle.json");
    let bytes = serde_json::to_vec(&request(reference(&source))).unwrap();
    fs::write(&bundle, &bytes).unwrap();
    let mut args = vec![
        "reason".into(),
        "--bundle".into(),
        bundle.display().to_string(),
        "--bundle-blake3".into(),
        blake3::hash(&bytes).to_hex().to_string(),
        "--snapshot".into(),
        snapshot.display().to_string(),
        "--snapshot-blake3".into(),
        snapshot_hash.clone(),
    ];
    let requester = acl::Requester::default_owner();
    let result = run_as(&args, &requester).unwrap();
    assert_eq!(result["result"]["outcome"], "supported");
    assert_eq!(result["source_entailment_verified"], false);
    assert_eq!(result["writes_performed"], false);
    args[8] = "0".repeat(64);
    assert!(run_as(&args, &requester)
        .unwrap_err()
        .contains("external BLAKE3 pin"));
    args[8] = snapshot_hash.clone();
    fs::write(&bundle, b"{\"reviewed\":true}").unwrap();
    assert!(run_as(&args, &requester)
        .unwrap_err()
        .contains("external BLAKE3 pin"));
    assert_eq!(file_digest(&snapshot).unwrap(), snapshot_hash);
}

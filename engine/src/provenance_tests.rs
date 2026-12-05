// Provenance tests.
//
// Declared at the end of provenance.rs by `#[cfg(test)] #[path = "provenance_tests.rs"] mod provenance_tests;`.
// Run: cargo test provenance   (builds the lib and the bin test harness, so each test runs twice).
//
// All nodes and queries below are SYNTHETIC. No string from the recovered-gold fixtures is used. Entity names are invented
// for these tests (Quillfern77, Harlow Quenby). Tests set no environment variables (gate / flags are passed as arguments), so
// they are safe under the parallel test runner.

use super::*;
use crate::context::{abstain_missing_terms, abstain_missing_terms_supported};
use crate::node::{Class, Node};

fn fact(id: u64, ns: &str, title: &str, body: &str) -> Node {
    Node::new(id, title, body, ns, Class::Memory, "migration:test", 1)
}

/// A node exactly as the harness compaction flush writes it: ordinary Class::Memory, writer metadata only.
fn proposal(id: u64, body: &str) -> Node {
    let mut n = Node::new(
        id,
        "[proposed at compaction by botx; unreviewed fact] note",
        body,
        "agent/compaction-proposals",
        Class::Memory,
        "agent:botx",
        2,
    );
    n.source = Some("compaction-flush:sess-a".into());
    n
}

fn rows(v: Vec<Node>) -> Vec<(Node, f64)> {
    v.into_iter()
        .enumerate()
        .map(|(i, n)| (n, 1.0 - i as f64 * 0.01))
        .collect()
}

// strong term: letters+digits token => `quillfern77`
const Q_STRONG: &str = "What is the rollout code for the imaginary Quillfern77 initiative?";
// two adjacent capitalized words (weak terms) => one multi-word name `harlow quenby`
const Q_NAME: &str = "What is the budget of the Harlow Quenby team?";

#[test]
fn kind_is_derived_from_writer_metadata_never_from_text() {
    assert_eq!(of(&proposal(1, "x")), Provenance::Proposal);
    let mut by_source = fact(2, "project/alpha/notes", "t", "b");
    by_source.source = Some("Compaction-Flush:sess-b".into());
    assert_eq!(
        of(&by_source),
        Provenance::Proposal,
        "writer-declared source tag wins over an ordinary namespace"
    );
    assert_eq!(
        classify("agent/compaction-proposals/2026", None),
        Provenance::Proposal
    );
    assert_eq!(
        classify("/agent/compaction-proposals", None),
        Provenance::Proposal
    );
    assert_eq!(classify("test/unit", None), Provenance::Probe);
    // A real fact that quotes the proposal wording is still a fact: content and title are never sniffed.
    let quoting = fact(
        3,
        "project/alpha/notes",
        "[proposed at compaction by botx; unreviewed fact] but filed as a fact",
        "the words unreviewed proposal appear in this body",
    );
    assert_eq!(of(&quoting), Provenance::Factual);
    assert_eq!(
        classify("project/alpha/notes", Some("session:abc")),
        Provenance::Factual
    );
    assert_eq!(classify("", None), Provenance::Factual);
}

#[test]
fn proposal_node_is_not_factual_support_by_default() {
    let pool = rows(vec![
        fact(
            10,
            "project/alpha/notes",
            "weekly sync",
            "agenda items and owners",
        ),
        proposal(11, "probe: Quillfern77 abstains as expected"),
    ]);
    let scope = ProvenanceScope::factual_only();
    let m = abstain_missing_terms_supported(Q_STRONG, &pool, |n| scope.admits(n), false);
    assert_eq!(
        m,
        Some(vec!["quillfern77".to_string()]),
        "a probe note that only names the entity must not defeat abstention"
    );
    // pre-change behaviour (the legacy entry point) is the permissive special case: the mention defeats abstention.
    assert_eq!(abstain_missing_terms(Q_STRONG, &pool), None);
    let all = ProvenanceScope::all();
    assert_eq!(
        abstain_missing_terms_supported(Q_STRONG, &pool, |n| all.admits(n), false),
        None
    );
}

#[test]
fn proposals_are_retrievable_when_the_request_names_them() {
    assert_eq!(
        ProvenanceScope::resolve(true, "", ""),
        ProvenanceScope::factual_only()
    );
    assert_eq!(
        ProvenanceScope::resolve(true, "", "project/alpha"),
        ProvenanceScope::factual_only()
    );
    for p in ["proposals", "ALL", " history ", "probes"] {
        assert_eq!(
            ProvenanceScope::resolve(true, p, ""),
            ProvenanceScope::all(),
            "{p}"
        );
    }
    assert_eq!(
        ProvenanceScope::resolve(true, "", "agent/compaction-proposals"),
        ProvenanceScope::all()
    );
    assert_eq!(
        ProvenanceScope::resolve(true, "", "project/alpha, agent/compaction-proposals"),
        ProvenanceScope::all()
    );
    assert_eq!(
        ProvenanceScope::resolve(false, "", ""),
        ProvenanceScope::all(),
        "kill switch restores legacy behaviour"
    );
    // under that explicit scope the proposal supports the term again, and it is not demoted
    let pool = rows(vec![proposal(
        11,
        "probe: Quillfern77 abstains as expected",
    )]);
    let scope = ProvenanceScope::resolve(true, "proposals", "");
    assert_eq!(
        abstain_missing_terms_supported(Q_STRONG, &pool, |n| scope.admits(n), false),
        None
    );
    let mut mixed = rows(vec![proposal(1, "a"), fact(2, "project/x", "t", "b")]);
    demote_nonfactual(&mut mixed, scope);
    assert_eq!(
        mixed.iter().map(|(n, _)| n.id).collect::<Vec<_>>(),
        vec![1, 2]
    );
}

#[test]
fn all_nonfactual_pool_abstains_on_a_distinctive_term_and_never_on_plain_questions() {
    let pool = rows(vec![
        proposal(1, "note about the reranker timeout"),
        proposal(2, "second note"),
    ]);
    let scope = ProvenanceScope::factual_only();
    // an empty support set must not silently become "no decision" (the legacy fn returns None for an EMPTY pool only)
    assert!(abstain_missing_terms_supported(Q_STRONG, &pool, |n| scope.admits(n), false).is_some());
    for q in [
        "what did we decide about the reranker timeout",
        "How does supersession work?",
    ] {
        assert_eq!(
            abstain_missing_terms_supported(q, &pool, |n| scope.admits(n), false),
            None,
            "{q}"
        );
    }
    assert_eq!(
        abstain_missing_terms_supported(Q_STRONG, &[], |n| scope.admits(n), false),
        None,
        "an empty candidate pool is not this gate's decision"
    );
}

#[test]
fn genuine_factual_node_still_supports_the_entity() {
    let pool = rows(vec![
        proposal(11, "unrelated probe text"),
        fact(
            12,
            "project/quillfern77/plan",
            "Quillfern77 rollout plan",
            "The Quillfern77 rollout starts in the second week and is owned by the platform team.",
        ),
    ]);
    let scope = ProvenanceScope::factual_only();
    assert_eq!(
        abstain_missing_terms_supported(Q_STRONG, &pool, |n| scope.admits(n), false),
        None
    );
    // a factual node that carries the entity only in its namespace is still support (pre-change rule kept for factual writers)
    let by_ns = rows(vec![fact(13, "project/quillfern77", "t", "short body")]);
    assert_eq!(
        abstain_missing_terms_supported(Q_STRONG, &by_ns, |n| scope.admits(n), false),
        None
    );
}

#[test]
fn mention_of_one_word_of_a_name_is_not_support_when_the_name_rule_is_on() {
    let scope = ProvenanceScope::factual_only();
    // A names only one word of the two-word name, in passing.
    let mention = rows(vec![fact(
        20,
        "project/alpha/notes",
        "Release checklist",
        "Checklist for the release. See the Harlow retrospective for details of the incident review.",
    )]);
    // pre-existing leniency (name rule off): one weak term present is enough
    assert_eq!(
        abstain_missing_terms_supported(Q_NAME, &mention, |n| scope.admits(n), false),
        None
    );
    // name rule on: abstain, both words reported missing
    assert_eq!(
        abstain_missing_terms_supported(Q_NAME, &mention, |n| scope.admits(n), true),
        Some(vec!["harlow".to_string(), "quenby".to_string()])
    );
    // the words scattered over two different candidates still do not add up to support
    let scattered = rows(vec![
        mention[0].0.clone(),
        fact(
            22,
            "project/gamma/notes",
            "Other",
            "Quenby is mentioned here only.",
        ),
    ]);
    assert!(
        abstain_missing_terms_supported(Q_NAME, &scattered, |n| scope.admits(n), true).is_some()
    );
    // one candidate carrying the whole name is support
    let whole = rows(vec![
        mention[0].0.clone(),
        fact(
            21,
            "project/beta/people",
            "Staffing",
            "Harlow Quenby leads the platform group and reports monthly.",
        ),
    ]);
    assert_eq!(
        abstain_missing_terms_supported(Q_NAME, &whole, |n| scope.admits(n), true),
        None
    );
}

#[test]
fn legacy_entry_point_is_the_permissive_special_case() {
    let pool = rows(vec![
        fact(1, "project/alpha/notes", "t", "alpha body"),
        proposal(2, "Quillfern77 appears here"),
    ]);
    for q in [Q_STRONG, Q_NAME, "plain question about the weekly sync"] {
        assert_eq!(
            abstain_missing_terms(q, &pool),
            abstain_missing_terms_supported(q, &pool, |_| true, false),
            "{q}"
        );
    }
}

#[test]
fn demotion_is_stable_lossless_and_off_under_explicit_scope() {
    let mk = || {
        rows(vec![
            proposal(1, "a"),
            fact(2, "project/x", "t", "b"),
            proposal(3, "c"),
            fact(4, "project/y", "t", "d"),
        ])
    };
    let mut v = mk();
    demote_nonfactual(&mut v, ProvenanceScope::factual_only());
    assert_eq!(
        v.iter().map(|(n, _)| n.id).collect::<Vec<_>>(),
        vec![2, 4, 1, 3]
    );
    assert_eq!(v.len(), 4, "lossless");
    // scores travel with their nodes (rows() gives 1.00, 0.99, 0.98, 0.97 to ids 1, 2, 3, 4)
    assert!(
        (v[0].1 - 0.99).abs() < 1e-9
            && (v[1].1 - 0.97).abs() < 1e-9
            && (v[2].1 - 1.00).abs() < 1e-9
    );
    let mut w = mk();
    demote_nonfactual(&mut w, ProvenanceScope::all());
    assert_eq!(
        w.iter().map(|(n, _)| n.id).collect::<Vec<_>>(),
        vec![1, 2, 3, 4]
    );
    let mut uniform = rows(vec![
        fact(5, "project/x", "t", "b"),
        fact(6, "project/y", "t", "d"),
    ]);
    demote_nonfactual(&mut uniform, ProvenanceScope::factual_only());
    assert_eq!(
        uniform.iter().map(|(n, _)| n.id).collect::<Vec<_>>(),
        vec![5, 6]
    );
    assert_eq!(ignored_count(&mk(), ProvenanceScope::factual_only()), 2);
    assert_eq!(ignored_count(&mk(), ProvenanceScope::all()), 0);
}

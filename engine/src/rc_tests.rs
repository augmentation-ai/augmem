// Recall-adjust and query-term tests.
//
// Declared in fresh.rs by `#[cfg(test)] #[path = "rc_tests.rs"] mod rc_tests;` (module path crate::fresh::rc_tests).
// Run: cargo test rc_tests   (lib + bin harness, so each test runs twice).
//
// All nodes and queries below are SYNTHETIC. No string from the recovered-gold fixtures is used (invented names: Vexor-Q7,
// Quillbar7x, Alder Quokka, Harlowe, Marlowe/Tessel/escrow, ticket 481516). No test sets an environment variable: every switch is
// passed as an argument or through `Params::with_overrides`, so the tests are safe under the parallel test runner.

use super::*;
use crate::context::{abstain_missing_terms_opts, extract_query_terms_with};
use crate::node::{Class, Node};
use crate::recall_adjust::{adjust_items, Flags, Item, Params};

fn n(id: u64, ns: &str, title: &str, body: &str) -> Node {
    Node::new(id, title, body, ns, Class::Memory, "test:rc", 1)
}
fn rows(v: Vec<Node>) -> Vec<(Node, f64)> {
    v.into_iter()
        .enumerate()
        .map(|(i, n)| (n, 1.0 - i as f64 * 0.01))
        .collect()
}
fn all(_: &Node) -> bool {
    true
}
fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

const IDQ: &str = "What were the results of the Vexor-Q7 trials?";

// ------------------------------------------------------------------------------------------------ P1: extraction

#[test]
fn short_mixed_hyphen_identifier_becomes_one_strong_term() {
    let (st, wk) = extract_query_terms_with(IDQ, true);
    assert_eq!(st, s(&["vexor-q7"]));
    assert!(
        wk.is_empty(),
        "the name part must not also be a separate weak term: {wk:?}"
    );
    // kill switch: previous extraction (the "q7" part is dropped, the name part is a weak word)
    let (st0, wk0) = extract_query_terms_with(IDQ, false);
    assert!(st0.is_empty(), "{st0:?}");
    assert_eq!(wk0, s(&["vexor"]));
}

#[test]
fn underscore_joined_identifier_normalizes_to_hyphen_form() {
    let (st, _) = extract_query_terms_with("Where does the s3_audit job write?", true);
    assert_eq!(st, s(&["s3-audit"]));
}

#[test]
fn dates_versions_and_long_mixed_tokens_are_left_to_the_existing_rule() {
    // dates (pure digits), "name-NNNN" (digits only), "word-9" (no letter in the number part), hyphenated words, and a mixed part
    // that is already >= 4 chars (a strong term on its own) all keep the previous extraction exactly.
    for q in [
        "Tell me about 2026-10-14 and engine-7901",
        "Where is the Hub-Alpha note and Kestrel-9?",
        "What did the agent1-recall ledger say?",
        "Is the conv-capture timer on?",
    ] {
        assert_eq!(
            extract_query_terms_with(q, true),
            extract_query_terms_with(q, false),
            "{q}"
        );
    }
}

#[test]
fn existing_short_token_rule_is_untouched_without_separators() {
    let (st, wk) = extract_query_terms_with("Tell me about 2026 and v2 p4d x1", true);
    assert!(st.is_empty(), "{st:?}");
    assert!(wk.is_empty(), "{wk:?}");
}

// ------------------------------------------------------------------------------------------------ P1: support matching

#[test]
fn a_word_of_the_identifier_in_other_words_is_a_mention_not_support() {
    let pool = rows(vec![
        n(
            1,
            "ops/notes",
            "Gateway review",
            "production gate review of the vexor gateway; q7 appears in an unrelated table",
        ),
        n(
            2,
            "ops/notes",
            "Aggregate stats",
            "navigate the aggregate vexor numbers",
        ),
    ]);
    // legacy: the weak word "vexor" is present as a substring, so nothing abstains (the mention counted as support)
    assert_eq!(
        abstain_missing_terms_opts(IDQ, &pool, all, false, false),
        None
    );
    // whole-token identifier test: no row carries vexor-q7 as consecutive tokens -> abstain
    assert_eq!(
        abstain_missing_terms_opts(IDQ, &pool, all, false, true),
        Some(s(&["vexor-q7"]))
    );
}

#[test]
fn identifier_written_hyphenated_spaced_fused_underscored_or_in_namespace_is_supported() {
    for (ns, title, body) in [
        ("ops", "Vexor-Q7 trial results", "numbers"),
        ("ops", "trial log", "the vexor q7 trial finished"),
        ("ops", "log", "vexorq7 finished"),
        ("ops", "log", "VEXOR_Q7 build ok"),
        ("project/vexor-q7", "log", "body"),
    ] {
        let pool = rows(vec![n(1, ns, title, body)]);
        assert_eq!(
            abstain_missing_terms_opts(IDQ, &pool, all, false, true),
            None,
            "{ns}/{title}/{body}"
        );
    }
}

#[test]
fn a_longer_token_does_not_support_the_identifier() {
    let pool = rows(vec![n(
        1,
        "ops",
        "Vexor-Q70 results",
        "vexor q70 benchmarks",
    )]);
    assert_eq!(
        abstain_missing_terms_opts(IDQ, &pool, all, false, true),
        Some(s(&["vexor-q7"]))
    );
}

#[test]
fn digit_bearing_terms_need_whole_token_bounds_including_the_node_id() {
    let q = "Who owns ticket 481516?";
    let near = rows(vec![n(4815162, "ops", "t", "b")]); // the id string merely CONTAINS the number
    assert_eq!(
        abstain_missing_terms_opts(q, &near, all, false, false),
        None,
        "legacy substring test"
    );
    assert_eq!(
        abstain_missing_terms_opts(q, &near, all, false, true),
        Some(s(&["481516"]))
    );
    let exact = rows(vec![n(7, "ops", "t", "see ref 481516.")]);
    assert_eq!(
        abstain_missing_terms_opts(q, &exact, all, false, true),
        None
    );
    let by_id = rows(vec![n(481516, "ops", "t", "b")]);
    assert_eq!(
        abstain_missing_terms_opts(q, &by_id, all, false, true),
        None,
        "a node whose id IS the number still supports it"
    );
}

#[test]
fn letter_digit_names_need_whole_token_bounds() {
    let q = "Status of Quillbar7x?";
    let longer = rows(vec![n(1, "ops", "t", "quillbar7x2 build")]);
    assert_eq!(
        abstain_missing_terms_opts(q, &longer, all, false, true),
        Some(s(&["quillbar7x"]))
    );
    let possessive = rows(vec![n(1, "ops", "t", "the quillbar7x's build")]);
    assert_eq!(
        abstain_missing_terms_opts(q, &possessive, all, false, true),
        None
    );
}

#[test]
fn weak_words_keep_the_substring_leniency_for_inflections() {
    let q = "Who maintains the Harlowe tooling?";
    let pool = rows(vec![n(1, "ops", "t", "harlowes tooling notes")]);
    assert_eq!(abstain_missing_terms_opts(q, &pool, all, false, true), None);
}

#[test]
fn flag_is_a_noop_for_queries_without_identifiers() {
    let pool = rows(vec![n(
        1,
        "ops",
        "Cobalt notes",
        "cobalt service uses a port for the launch checklist",
    )]);
    for q in [
        "Who is Zorblax?",
        "What does Cobalt do?",
        "the decision to migrate the fleet",
        "Tell me about the Cobalt launch checklist",
    ] {
        assert_eq!(
            abstain_missing_terms_opts(q, &pool, all, false, true),
            abstain_missing_terms_opts(q, &pool, all, false, false),
            "{q}"
        );
    }
}

#[test]
fn empty_pool_never_abstains() {
    assert_eq!(abstain_missing_terms_opts(IDQ, &[], all, false, true), None);
}

// ------------------------------------------------------------------------------------------------ multi-word name (EV flag) interplay

#[test]
fn two_word_name_needs_one_row_with_both_words_only_when_the_name_rule_is_on() {
    let q = "What is the status of Alder Quokka?";
    let half = rows(vec![n(
        1,
        "ops",
        "Alder is a tree",
        "oak and alder woodland",
    )]);
    // pre-existing leniency (default): one word present is enough
    assert_eq!(abstain_missing_terms_opts(q, &half, all, false, true), None);
    // name rule on: the whole name must sit in one row
    assert_eq!(
        abstain_missing_terms_opts(q, &half, all, true, true),
        Some(s(&["alder", "quokka"]))
    );
    let split = rows(vec![
        n(1, "ops", "Alder", "alder wood"),
        n(2, "ops", "Quokka", "quokka facts"),
    ]);
    assert_eq!(
        abstain_missing_terms_opts(q, &split, all, true, true),
        Some(s(&["alder", "quokka"]))
    );
    let whole = rows(vec![n(1, "ops", "Alder Quokka", "the alder quokka plan")]);
    assert_eq!(abstain_missing_terms_opts(q, &whole, all, true, true), None);
}

// ------------------------------------------------------------------------------------------------ provenance (EV) interplay

#[test]
fn a_probe_note_that_names_the_identifier_does_not_support_it_under_the_gate() {
    let mut probe = n(
        1,
        "agent/compaction-proposals",
        "[proposed at compaction by botx; unreviewed fact] check",
        "vexor-q7 abstains (probe note)",
    );
    probe.source = Some("compaction-flush:sess-rc".into());
    let pool = rows(vec![probe, n(2, "ops", "other", "unrelated body")]);
    // without the gate the probe's literal mention is support
    assert_eq!(
        abstain_missing_terms_opts(IDQ, &pool, all, false, true),
        None
    );
    // with the writer-provenance gate (EV) it is not
    let gated = |x: &Node| crate::provenance::of(x).is_factual();
    assert_eq!(
        abstain_missing_terms_opts(IDQ, &pool, gated, false, true),
        Some(s(&["vexor-q7"]))
    );
}

// ------------------------------------------------------------------------------------------------ P2: aspect cover (recall_adjust)

fn item(id: u64, title: &'static str, content: &'static str) -> Item<'static> {
    Item {
        source_node: None,
        id,
        title,
        ns: "ops/notes",
        content,
        created: 1,
        margin: None,
        extra: false,
        nav: false,
        nav_project: None,
    }
}
fn qdf() -> Vec<(String, usize)> {
    [
        ("marlowe", 5usize),
        ("covenant", 50),
        ("tessel", 5),
        ("escrow", 50),
    ]
    .iter()
    .map(|(t, d)| (t.to_string(), *d))
    .collect()
}
const AQ: &str = "the Marlowe covenant rule and his Tessel escrow requirement";
const N_UNITS: usize = 600_000;

/// Six ranked rows that only cover the second aspect, then a one-word cover of the first aspect, then the full cover.
fn aspect_pool() -> Vec<Item<'static>> {
    vec![
        item(1, "Escrow terms", "tessel escrow requirement for vendors"),
        item(2, "Escrow audit", "tessel escrow audit trail and retention"),
        item(
            3,
            "Escrow fees",
            "tessel escrow fee schedule paid quarterly",
        ),
        item(4, "Escrow release", "tessel escrow release conditions"),
        item(5, "Escrow disputes", "tessel escrow dispute handling steps"),
        item(
            6,
            "Escrow contacts",
            "tessel escrow contacts and support hours",
        ),
        item(
            7,
            "Marlowe mention",
            "meeting notes where marlowe was mentioned once",
        ),
        item(8, "Covenant text", "the marlowe covenant rule as ratified"),
    ]
}
fn run_aspect(items: &[Item], spec: &str) -> (Vec<u64>, Vec<String>) {
    let p = Params::default().with_overrides(spec);
    let a = adjust_items(
        AQ,
        items,
        &qdf(),
        N_UNITS,
        &Flags::parse("diversity"),
        &p,
        6,
    );
    (a.ids, a.notes)
}

#[test]
fn legacy_aspect_pass_moves_in_the_first_one_that_clears_the_threshold() {
    let (ids, notes) = run_aspect(&aspect_pool(), "aspect_best=0,aspect_top=0");
    assert_eq!(ids[5], 7, "{ids:?}");
    assert!(!ids[..6].contains(&8), "{ids:?}");
    assert!(notes.iter().any(|x| x == "aspect0:7"), "{notes:?}");
}

#[test]
fn best_fit_moves_in_the_best_covering_candidate_into_the_same_slot() {
    let (ids, notes) = run_aspect(&aspect_pool(), "aspect_best=1,aspect_top=0");
    assert_eq!(ids[5], 8, "{ids:?}");
    assert!(!ids[..6].contains(&7), "{ids:?}");
    assert!(notes.iter().any(|x| x == "aspect0:8"), "{notes:?}");
    assert_eq!(
        ids[..5],
        [1, 2, 3, 4, 5],
        "the other ranked rows keep their order"
    );
}

#[test]
fn cover_top_lands_the_cover_no_lower_than_the_requested_rank() {
    let (ids, _) = run_aspect(&aspect_pool(), "aspect_best=1,aspect_top=5");
    assert_eq!(ids.iter().position(|&i| i == 8), Some(4), "{ids:?}");
    assert_eq!(ids.len(), 8, "nothing is dropped, only reordered");
    // the victim is still the former last slot, now just outside the top 6
    assert_eq!(ids.iter().position(|&i| i == 6), Some(6), "{ids:?}");
}

#[test]
fn no_move_and_no_change_when_a_top_k_row_already_covers_the_aspect() {
    let items = vec![
        item(1, "Escrow terms", "tessel escrow requirement for vendors"),
        item(2, "Escrow audit", "tessel escrow audit trail and retention"),
        item(
            3,
            "Escrow fees",
            "tessel escrow fee schedule paid quarterly",
        ),
        item(4, "Escrow release", "tessel escrow release conditions"),
        item(5, "Escrow disputes", "tessel escrow dispute handling steps"),
        item(
            6,
            "Marlowe mention",
            "meeting notes where marlowe was mentioned once",
        ),
        item(7, "Covenant text", "the marlowe covenant rule as ratified"),
    ];
    for spec in ["aspect_best=0,aspect_top=0", "aspect_best=1,aspect_top=5"] {
        let (ids, notes) = run_aspect(&items, spec);
        assert_eq!(ids, vec![1, 2, 3, 4, 5, 6, 7], "{spec}");
        assert!(
            !notes.iter().any(|x| x.starts_with("aspect")),
            "{spec}: {notes:?}"
        );
    }
}

#[test]
fn aspect_switches_default_to_the_legacy_behaviour_when_not_overridden() {
    // With neither key given the result must equal the explicit legacy spec (the env defaults are off/0 unless the caller exports them).
    let explicit = run_aspect(&aspect_pool(), "aspect_best=0,aspect_top=0");
    let p = Params::default().with_overrides("");
    if !p.aspect_best && p.aspect_top == 0 {
        let a = adjust_items(
            AQ,
            &aspect_pool(),
            &qdf(),
            N_UNITS,
            &Flags::parse("diversity"),
            &p,
            6,
        );
        assert_eq!((a.ids, a.notes), explicit);
    }
}

// ------------------------------------------------------------------------------------------------ P3: derived soft rerank budget

#[test]
fn derived_soft_budget_is_a_fraction_of_the_time_after_the_reserve() {
    assert_eq!(soft_ms_from(0.5, 18_000, 1_000), Some(8_500));
    assert_eq!(soft_ms_from(0.25, 20_000, 0), Some(5_000));
}

#[test]
fn derived_soft_budget_is_off_outside_the_open_unit_interval() {
    assert_eq!(soft_ms_from(0.0, 18_000, 1_000), None);
    assert_eq!(soft_ms_from(1.0, 18_000, 1_000), None);
    assert_eq!(soft_ms_from(-0.5, 18_000, 1_000), None);
    assert_eq!(soft_ms_from(f64::NAN, 18_000, 1_000), None);
}

#[test]
fn derived_soft_budget_is_clamped_like_the_request_parameter() {
    assert_eq!(soft_ms_from(0.5, 500, 1_000), Some(200));
    assert_eq!(soft_ms_from(0.9, 3_600_000, 0), Some(60_000));
}

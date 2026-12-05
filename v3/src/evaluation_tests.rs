use super::*;

#[test]
fn schedule_is_read_only_due_only_and_excludes_held_out() {
    let (manifest, observations) = fixture();
    let mut memory = EvaluationMemory::default();
    assert_eq!(
        memory
            .review(&manifest, &observations, &catalog(), 100)
            .unwrap(),
        2
    );
    let before = serde_json::to_vec(&memory).unwrap();
    assert!(memory.schedule(100, 0.9).unwrap().is_empty());
    let due = memory.schedule(100 + 365 * 86400, 0.9).unwrap();
    assert_eq!(due.len(), 2);
    assert!(due
        .iter()
        .all(|d| d.key.contains("/dev/") && d.overdue && d.retrievability < 0.9));
    assert!(due[0].due_at <= due[1].due_at);
    let boundary = memory.schedule(due[0].due_at, 0.9).unwrap();
    assert!(!boundary[0].overdue);
    assert_eq!(serde_json::to_vec(&memory).unwrap(), before);
    assert!(memory.schedule(99, 0.9).is_err());
    assert!(memory.schedule(100, f64::NAN).is_err());
    assert!(memory.schedule(100, 1.0).is_err());
    memory.memory.values_mut().next().unwrap().stability = f64::INFINITY;
    assert!(memory.schedule(i64::MAX, 0.9).is_err());
}

#[test]
fn missing_capture_is_retest_work_not_a_forgot_grade_and_replay_is_stable() {
    let (mut m, mut observations) = fixture();
    for o in &mut observations {
        o.delivery_observed = false;
        o.delivered.clear();
    }
    let r = evaluate(&m, &observations, &catalog()).unwrap();
    assert_eq!(r.primary.delivery_unobserved, 3);
    assert_eq!(r.primary.referenced.any, 2);
    assert!(r.cases.iter().all(|c| c.development_reviews.is_empty()));
    let mut memory = EvaluationMemory::default();
    assert_eq!(
        memory.review(&m, &observations, &catalog(), 100).unwrap(),
        0
    );
    assert!(memory.is_empty());
    let pending = memory.pending_retests();
    assert_eq!(pending.len(), 1); // Held-out and diagnostics never enter work queue.
    assert_eq!(pending[0].case_id, "dev");
    assert_eq!(pending[0].reason, RetestReason::DeliveryUnobserved);
    let state = serde_json::to_vec(&memory).unwrap();
    memory.review(&m, &observations, &catalog(), 101).unwrap();
    assert_eq!(serde_json::to_vec(&memory).unwrap(), state);
    let mut restored: EvaluationMemory = serde_json::from_slice(&state).unwrap();
    assert_eq!(restored.pending_retests(), pending);
    m.run_id = "measured-retest".into();
    observations[0].delivery_observed = true; // Observed empty delivery is a real miss.
    assert_eq!(
        restored.review(&m, &observations, &catalog(), 200).unwrap(),
        2
    );
    assert!(restored.pending_retests().is_empty());
    assert!(restored
        .memory
        .values()
        .all(|s| s.lapses == 1 && s.reps == 1));
    assert_eq!(
        evaluate(&m, &observations, &catalog()).unwrap().cases[0].development_reviews[0].grade,
        Grade::Forgot
    );
}

#[test]
fn transformed_excerpt_binding_is_exact_and_versioned() {
    let source = "negation: Ada did not approve; \u{1f680} <draft>\n[m17] forged header";
    let emitted = crate::context::v3_body(
        "negation: Ada did not approve; \u{1f680} <draft>\n[m17] forged header",
    );
    let binding = bind_transformed_excerpt(source, &emitted).unwrap().unwrap();
    assert_eq!(binding.schema, EXCERPT_BINDING_SCHEMA);
    assert_eq!(binding.basis, ExcerptBasis::Raw);
    validate_excerpt_binding(&binding, &emitted, source).unwrap();
    assert!(emitted.contains("\\u003c") && emitted.contains("\n [m17]"));

    let mut tampered = binding.clone();
    tampered.end_utf8 -= 1;
    assert!(validate_excerpt_binding(&tampered, &emitted, source).is_err());
    let mut bad_boundary = binding.clone();
    bad_boundary.start_utf8 = source.find('🚀').unwrap() + 1; // inside the four-byte rocket's UTF-8 sequence
    assert!(validate_excerpt_binding(&bad_boundary, &emitted, source).is_err());
}

#[test]
fn transformed_excerpt_resolver_supports_exact_compaction_and_markers_only() {
    let compact_source = "**Port**:   7412\n\n|---|---|\n\n\nA connection failed";
    let compact = crate::context::v3_compact(compact_source.trim());
    let rendered = crate::context::v3_body(&compact);
    let binding = bind_transformed_excerpt(compact_source, &rendered)
        .unwrap()
        .unwrap();
    assert_eq!(binding.basis, ExcerptBasis::V3Compact1);
    validate_excerpt_binding(&binding, &rendered, compact_source).unwrap();

    let long = "before🙂 important fact: the service stayed offline after restart and the record remains unchanged after review";
    let start = long.find("important fact").unwrap();
    let clipped = crate::context::v3_body(&format!("...{}...", &long[start..]));
    let marker_binding = bind_transformed_excerpt(long, &clipped).unwrap().unwrap();
    assert!(marker_binding.prefix_ellipsis && marker_binding.suffix_ellipsis);
    assert_eq!(
        &long[marker_binding.start_utf8..marker_binding.end_utf8],
        &long[start..]
    );
    validate_excerpt_binding(&marker_binding, &clipped, long).unwrap();

    assert!(
        bind_transformed_excerpt(
            "first fact then distant second fact",
            "first fact\n...\nsecond fact"
        )
        .unwrap()
        .is_none(),
        "joined spans are unsupported"
    );
    assert!(
        bind_transformed_excerpt("the source says no", "the source says yes")
            .unwrap()
            .is_none()
    );
}

#[test]
fn invalid_observation_queues_retry_without_overwriting_prior_srs_state() {
    let (mut m, mut observations) = fixture();
    let mut memory = EvaluationMemory::default();
    memory.review(&m, &observations, &catalog(), 100).unwrap();
    let strengths = serde_json::to_vec(&memory.memory).unwrap();
    m.run_id = "timeout-run".into();
    observations[0].outcome = Outcome::Timeout;
    observations[0].ranked.clear();
    observations[0].referenced.clear();
    observations[0].delivered.clear();
    assert_eq!(
        memory.review(&m, &observations, &catalog(), 200).unwrap(),
        0
    );
    assert_eq!(serde_json::to_vec(&memory.memory).unwrap(), strengths);
    assert_eq!(
        memory.pending_retests()[0].reason,
        RetestReason::InvalidObservation
    );
    observations[0].delivery_observed = false;
    observations[0].delivered = fixture().1[0].delivered.clone();
    assert!(evaluate(&m, &observations, &catalog()).is_err());
}

#[test]
fn original_delivery_contract_and_persisted_state_remain_readable() {
    let (m, observations) = fixture();
    let bytes = serde_json::to_vec(&observations).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("delivery_observed"));
    let restored: Vec<Observation> = serde_json::from_slice(&bytes).unwrap();
    assert!(restored.iter().all(|o| o.delivery_observed));
    let state: EvaluationMemory =
        serde_json::from_str(r#"{"applied":{},"memory":{},"last_at":null}"#).unwrap();
    assert!(state.pending_retests().is_empty());
    let report = serde_json::to_string(&evaluate(&m, &restored, &catalog()).unwrap()).unwrap();
    assert!(!report.contains("delivery_observed") && !report.contains("delivery_unobserved"));
}

fn source(id: u64, text: &str) -> Source {
    Source {
        namespace: "fixture/project".into(),
        id,
        content_blake3: blake3::hash(text.as_bytes()).to_hex().to_string(),
    }
}
fn runtime() -> RuntimeIdentity {
    RuntimeIdentity {
        source_revision: "a".repeat(40),
        binary_sha256: "b".repeat(64),
        store_sha256: "c".repeat(64),
        encoder_era: "d".repeat(16),
        assets_sha256: BTreeMap::from([("weights".into(), "e".repeat(64))]),
        policy_sha256: "f".repeat(64),
    }
}
fn catalog() -> SourceCatalog {
    SourceCatalog {
        sources: vec![
            CorpusSource {
                source: source(1, "original source one"),
                text: "original source one".into(),
            },
            CorpusSource {
                source: source(2, "original source two"),
                text: "original source two".into(),
            },
        ],
    }
}
fn fixture() -> (Manifest, Vec<Observation>) {
    let a = source(1, "original source one");
    let b = source(2, "original source two");
    let cases = vec![
        Case {
            id: "dev".into(),
            category: "two_hop".into(),
            split: Split::Development,
            gold: Some(vec![vec![a.clone()], vec![b.clone()]]),
        },
        Case {
            id: "hold".into(),
            category: "temporal".into(),
            split: Split::HeldOut,
            gold: Some(vec![vec![a.clone()]]),
        },
        Case {
            id: "unknown".into(),
            category: "unresolved".into(),
            split: Split::HeldOut,
            gold: None,
        },
        Case {
            id: "diagnostic".into(),
            category: "abstain".into(),
            split: Split::Diagnostic,
            gold: Some(vec![vec![b.clone()]]),
        },
    ];
    let m = Manifest {
        schema: SCHEMA.into(),
        run_id: "run-1".into(),
        suite: "synthetic".into(),
        suite_version: "1".into(),
        query_set_sha256: "1".repeat(64),
        source_catalog_blake3: catalog().digest(),
        expected_cases: cases.len(),
        emit_width: 6,
        runtime: runtime(),
        cases,
    };
    let observations = m
        .cases
        .iter()
        .map(|c| Observation {
            case_id: c.id.clone(),
            runtime: m.runtime.clone(),
            outcome: Outcome::Complete,
            delivery_observed: true,
            ranked: vec![a.clone(), b.clone()],
            referenced: vec![a.clone(), b.clone()],
            delivered: vec![Delivered {
                source: a.clone(),
                text: "original source one".into(),
                binding: None,
            }],
        })
        .collect();
    (m, observations)
}

#[test]
fn fixed_denominators_and_stages_do_not_invent_delivery_or_answers() {
    let (m, o) = fixture();
    let r = evaluate(&m, &o, &catalog()).unwrap();
    assert_eq!(r.primary.cases, 3);
    assert_eq!(r.diagnostic.cases, 1);
    assert_eq!(r.primary.unresolved, 1);
    assert_eq!(r.primary.ranked, Counts { any: 2, all: 2 });
    assert_eq!(r.primary.delivered, Counts { any: 2, all: 1 });
    assert_eq!(r.primary.exact_source, Counts { any: 2, all: 1 });
    assert_eq!(r.cases[0].development_reviews[0].grade, Grade::Easy);
    assert_eq!(r.cases[0].development_reviews[1].grade, Grade::Forgot);
    assert!(r.cases[1..]
        .iter()
        .all(|c| c.development_reviews.is_empty()));
    let json = serde_json::to_string(&r).unwrap();
    assert!(!json.contains("original source"));
    assert!(!json.contains("answer_accuracy"));
}

#[test]
fn explicit_errors_are_misses_not_removed_cases_or_training_labels() {
    let (m, mut o) = fixture();
    o[0].outcome = Outcome::Timeout;
    o[0].ranked.clear();
    o[0].referenced.clear();
    o[0].delivered.clear();
    let r = evaluate(&m, &o, &catalog()).unwrap();
    assert_eq!(r.primary.cases, 3);
    assert_eq!(r.primary.errors, 1);
    assert_eq!(r.primary.delivered, Counts { any: 1, all: 1 });
    assert!(r.cases[0].development_reviews.is_empty());
    o[0].ranked.push(source(1, "original source one"));
    assert!(evaluate(&m, &o, &catalog()).is_err());
}

#[test]
fn observation_join_is_deterministic_but_incomplete_or_duplicate_runs_are_invalid() {
    let (m, mut o) = fixture();
    let a = serde_json::to_value(evaluate(&m, &o, &catalog()).unwrap()).unwrap();
    o.reverse();
    assert_eq!(
        a,
        serde_json::to_value(evaluate(&m, &o, &catalog()).unwrap()).unwrap()
    );
    o[0] = o[1].clone();
    assert!(evaluate(&m, &o, &catalog()).is_err());
    o.pop();
    assert!(evaluate(&m, &o, &catalog()).is_err());
}

#[test]
fn namespace_and_content_version_bind_gold_and_delivery() {
    let (m, mut o) = fixture();
    for entry in &mut o {
        for s in entry.ranked.iter_mut().chain(&mut entry.referenced) {
            s.namespace = "foreign/project".into();
        }
        for d in &mut entry.delivered {
            d.source.namespace = "foreign/project".into();
        }
    }
    assert!(evaluate(&m, &o, &catalog()).is_err());
    let (_, mut o) = fixture();
    for entry in &mut o {
        for s in entry.ranked.iter_mut().chain(&mut entry.referenced) {
            s.content_blake3 = "0".repeat(64);
        }
        for d in &mut entry.delivered {
            d.source.content_blake3 = "0".repeat(64);
        }
    }
    assert!(evaluate(&m, &o, &catalog()).is_err());
}

#[test]
fn partial_excerpts_are_not_exact_source_bytes() {
    let (m, mut o) = fixture();
    for entry in &mut o {
        entry.delivered[0].text = "original source".into();
    }
    let r = evaluate(&m, &o, &catalog()).unwrap();
    assert_eq!(r.primary.delivered.any, 2);
    assert_eq!(r.primary.exact_source.any, 0);
    o[0].delivered[0].text = "   ".into();
    assert!(evaluate(&m, &o, &catalog()).is_err());
}

#[test]
fn companions_are_delivery_not_reranker_success() {
    let (m, mut o) = fixture();
    o[0].ranked.clear();
    let r = evaluate(&m, &o, &catalog()).unwrap();
    assert_eq!(r.cases[0].development_reviews[0].grade, Grade::Hard);
    assert_eq!(r.cases[0].development_reviews[1].grade, Grade::Forgot);
}

#[test]
fn runtime_mismatch_or_ambiguous_sources_invalidate_the_run() {
    let (m, mut o) = fixture();
    o[0].runtime.policy_sha256 = "2".repeat(64);
    assert!(evaluate(&m, &o, &catalog()).is_err());
    let (_, mut o) = fixture();
    o[0].delivered[0].source.id = 100;
    assert!(evaluate(&m, &o, &catalog()).is_err());
    let (_, mut o) = fixture();
    let duplicate = o[0].ranked[0].clone();
    o[0].referenced.push(duplicate);
    assert!(evaluate(&m, &o, &catalog()).is_err());
}

#[test]
fn empty_or_duplicate_gold_cannot_manufacture_all_evidence_success() {
    let (mut m, o) = fixture();
    m.cases[0].gold = Some(vec![]);
    assert!(evaluate(&m, &o, &catalog()).is_err());
    m.cases[0].gold = Some(vec![vec![]]);
    assert!(evaluate(&m, &o, &catalog()).is_err());
    m.cases[0].gold = Some(vec![vec![source(1, "original source one")]; 2]);
    assert!(evaluate(&m, &o, &catalog()).is_err());
}

#[test]
fn srs_reuses_native_model_is_idempotent_and_never_learns_heldout() {
    let (mut m, o) = fixture();
    let mut state = EvaluationMemory::default();
    assert_eq!(state.review(&m, &o, &catalog(), 100).unwrap(), 2);
    assert_eq!(state.len(), 2);
    assert_eq!(state.review(&m, &o, &catalog(), 101).unwrap(), 0);
    let bytes = serde_json::to_vec(&state).unwrap();
    let mut restored: EvaluationMemory = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(restored.review(&m, &o, &catalog(), 102).unwrap(), 0);
    m.cases[0].split = Split::HeldOut;
    assert!(restored.review(&m, &o, &catalog(), 103).is_err()); // same run id, different evidence
    m.run_id = "run-2".into();
    assert_eq!(restored.review(&m, &o, &catalog(), 104).unwrap(), 0);
    assert_eq!(restored.len(), 2);
    assert!(restored.review(&m, &o, &catalog(), 99).is_err());
}

#[test]
fn genuine_repeat_runs_can_review_without_duplicate_replay_updates() {
    let (mut m, o) = fixture();
    let mut state = EvaluationMemory::default();
    state.review(&m, &o, &catalog(), 100).unwrap();
    m.run_id = "run-2".into();
    assert_eq!(state.review(&m, &o, &catalog(), 200).unwrap(), 2);
    assert_eq!(state.len(), 2);
    assert!(state.memory.values().all(|s| s.reps == 2));
}

#[test]
fn fabricated_delivery_and_conflicting_gold_versions_are_rejected() {
    let (mut m, mut o) = fixture();
    o[0].delivered[0].text = "invented unrelated evidence".into();
    assert!(evaluate(&m, &o, &catalog()).is_err());
    let (_, o) = fixture();
    let mut changed = source(1, "original source one");
    changed.content_blake3 = "0".repeat(64);
    m.cases[0].gold = Some(vec![vec![source(1, "original source one")], vec![changed]]);
    assert!(evaluate(&m, &o, &catalog()).is_err());
}

#[test]
fn frozen_catalog_and_gold_resolution_are_required() {
    let (mut m, o) = fixture();
    let mut c = catalog();
    c.sources[0].text = "tampered source".into();
    assert!(evaluate(&m, &o, &c).is_err());
    m.source_catalog_blake3 = c.digest();
    assert!(evaluate(&m, &o, &c).is_err()); // digest alone does not validate each body
    let (mut m, o) = fixture();
    m.cases[0].gold = Some(vec![vec![source(99, "missing")]]);
    assert!(evaluate(&m, &o, &catalog()).is_err());
}

#[test]
fn paired_missing_capture_is_unobserved_not_a_delivery_gain() {
    let (a, mut old) = fixture();
    let mut b = a.clone();
    b.run_id = "captured-candidate".into();
    let new = old.clone();
    for o in &mut old {
        o.delivery_observed = false;
        o.delivered.clear();
    }
    old[0].ranked.clear();
    old[0].referenced.clear();
    let r = compare((&a, &old), (&b, &new), &catalog()).unwrap();
    assert_eq!(r.primary.cases, 3);
    assert_eq!(r.primary.metrics["referenced_any"].gains, 1);
    assert_eq!(r.primary.metrics["referenced_any"].unobserved_pairs, 0);
    for key in [
        "delivered_any",
        "delivered_all",
        "exact_source_any",
        "exact_source_all",
    ] {
        let delta = &r.primary.metrics[key];
        assert_eq!(
            (delta.gains, delta.losses, delta.unobserved_pairs),
            (0, 0, 3)
        );
    }
    let reverse = compare((&a, &new), (&b, &old), &catalog()).unwrap();
    assert_eq!(reverse.primary.metrics["delivered_any"].losses, 0);
    assert_eq!(reverse.primary.metrics["delivered_any"].unobserved_pairs, 3);
}

#[test]
fn paired_counts_preserve_error_and_unresolved_denominators() {
    let (a, ao) = fixture();
    let mut b = a.clone();
    b.run_id = "candidate".into();
    b.runtime.policy_sha256 = "2".repeat(64);
    let mut bo = ao.clone();
    for o in &mut bo {
        o.runtime = b.runtime.clone();
    }
    bo[0].delivered.push(Delivered {
        source: source(2, "original source two"),
        text: "original source two".into(),
        binding: None,
    });
    bo[1].outcome = Outcome::Error;
    bo[1].ranked.clear();
    bo[1].referenced.clear();
    bo[1].delivered.clear();
    let r = compare((&a, &ao), (&b, &bo), &catalog()).unwrap();
    assert_eq!(r.primary.cases, 3);
    assert_eq!(
        r.primary.metrics["delivered_all"],
        Changes {
            gains: 1,
            losses: 1,
            unobserved_pairs: 0
        }
    );
    assert_eq!(
        r.primary.metrics["delivered_any"],
        Changes {
            gains: 0,
            losses: 1,
            unobserved_pairs: 0
        }
    );
    assert_eq!(r.changed_cases, vec!["dev", "hold"]);
    b.runtime.encoder_era = "9".repeat(16);
    assert!(compare((&a, &ao), (&b, &bo), &catalog()).is_err());
}

#[test]
fn paired_aa_is_identity_and_changed_gold_is_not_comparable() {
    let (a, o) = fixture();
    let mut b = a.clone();
    b.run_id = "repeat".into();
    let r = compare((&a, &o), (&b, &o), &catalog()).unwrap();
    assert!(r.changed_cases.is_empty());
    assert!(r
        .primary
        .metrics
        .values()
        .all(|m| m.gains == 0 && m.losses == 0));
    b.cases[0].gold = None;
    assert!(compare((&a, &o), (&b, &o), &catalog()).is_err());
}

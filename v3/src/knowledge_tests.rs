use super::*;
use std::collections::BTreeMap;

#[derive(Default)]
struct MemoryValidator {
    sources: BTreeMap<u64, ValidatedSource>,
}
impl SourceValidator for MemoryValidator {
    fn validate(&self, source: &EvidenceRef, _at: i64) -> Result<ValidatedSource, String> {
        self.sources
            .get(&source.id)
            .cloned()
            .ok_or_else(|| "source not in fixture".into())
    }
}

fn scope() -> KnowledgeScope {
    KnowledgeScope {
        namespace: "project/test".into(),
        organization: "tenant/project".into(),
        owner_space: "alpha".into(),
        acl_read: vec!["user:alice".into()],
        acl_write: vec![],
    }
}
fn source_ref(id: u64) -> EvidenceRef {
    EvidenceRef {
        id,
        namespace: "project/test".into(),
        scope: scope(),
        content_blake3: blake3::hash(format!("source-{id}").as_bytes())
            .to_hex()
            .to_string(),
    }
}
fn add_source(
    v: &mut MemoryValidator,
    id: u64,
    from: i64,
    to: Option<i64>,
    state: SourceState,
) -> EvidenceRef {
    let source = source_ref(id);
    v.sources.insert(
        id,
        ValidatedSource {
            source: source.clone(),
            valid_from: from,
            valid_to: to,
            state,
        },
    );
    source
}
fn term(kind: &str, value: &str) -> Term {
    Term {
        kind: kind.into(),
        value: value.into(),
    }
}
fn prop(subject: Term, predicate: &str, object: Term) -> Proposition {
    Proposition {
        subject,
        predicate: predicate.into(),
        object,
    }
}
fn lit(proposition: Proposition, polarity: Polarity) -> Literal {
    Literal {
        proposition,
        polarity,
    }
}
fn assertion(literal: Literal, evidence: EvidenceRef) -> Assertion {
    Assertion {
        literal,
        evidence: vec![evidence],
    }
}
fn pattern_term(name: &str) -> TermPattern {
    TermPattern::Variable { name: name.into() }
}
fn exact_term(term: Term) -> TermPattern {
    TermPattern::Exact { term }
}
fn pattern(
    subject: TermPattern,
    predicate: &str,
    object: TermPattern,
    polarity: Polarity,
) -> LiteralPattern {
    LiteralPattern {
        proposition: PropositionPattern {
            subject,
            predicate: predicate.into(),
            object,
        },
        polarity,
    }
}
fn rule(
    id: &str,
    when: Vec<LiteralPattern>,
    then: LiteralPattern,
    evidence: EvidenceRef,
) -> ImplicationRule {
    ImplicationRule {
        id: id.into(),
        when,
        then,
        evidence: vec![evidence],
    }
}
fn request(query: Literal) -> KnowledgeRequest {
    KnowledgeRequest {
        schema: "augmem.knowledge-request/1".into(),
        at_unix: 10,
        scope: scope(),
        facts: vec![],
        rules: vec![],
        query,
        limits: Limits::default(),
    }
}

#[test]
fn explicit_type_rule_derives_scoped_proof_and_carries_rule_and_source_provenance() {
    let mut validator = MemoryValidator::default();
    let fact_src = add_source(&mut validator, 1, 1, None, SourceState::Live);
    let rule_src = add_source(&mut validator, 2, 1, None, SourceState::Live);
    let pepper = term("entity", "pepper");
    let cat = term("class", "cat");
    let animal = term("class", "animal");
    let cat_fact = lit(
        prop(pepper.clone(), "is_a", cat.clone()),
        Polarity::Positive,
    );
    let conclusion = lit(prop(pepper, "is_a", animal.clone()), Polarity::Positive);
    let mut req = request(conclusion.clone());
    req.facts.push(assertion(cat_fact, fact_src));
    req.rules.push(rule(
        "reviewed-cat-is-animal",
        vec![pattern(
            pattern_term("x"),
            "is_a",
            exact_term(cat),
            Polarity::Positive,
        )],
        pattern(
            pattern_term("x"),
            "is_a",
            exact_term(animal),
            Polarity::Positive,
        ),
        rule_src,
    ));
    let got = evaluate(&req, &validator).unwrap();
    assert_eq!(got.outcome, Outcome::Supported);
    assert_eq!(got.positive_proofs.len(), 1);
    let proof = &got.positive_proofs[0];
    assert_eq!(proof.conclusion, conclusion);
    assert_eq!(
        proof.evidence.iter().map(|s| s.id).collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(proof.rule_ids, vec!["reviewed-cat-is-animal"]);
    assert_eq!(proof.depth, 1);
    assert!(got.semantics.contains("not prose entailment"));
    // A syntactically present but inactive direct assertion must not suppress
    // the count of a conclusion derived from active premises and a valid rule.
    let future = add_source(&mut validator, 3, 11, None, SourceState::Live);
    req.facts.push(assertion(conclusion, future));
    let derived = evaluate(&req, &validator).unwrap();
    assert_eq!(derived.outcome, Outcome::Supported);
    assert_eq!(derived.derived_literals, 1);
}

#[test]
fn changing_fact_over_half_open_validity_intervals_selects_the_current_claim() {
    let mut validator = MemoryValidator::default();
    let old_src = add_source(&mut validator, 10, 1, Some(10), SourceState::Live);
    let new_src = add_source(&mut validator, 11, 10, None, SourceState::Live);
    let claim = prop(term("device", "pump-1"), "state", term("enum", "running"));
    let positive = lit(claim.clone(), Polarity::Positive);
    let negative = lit(claim, Polarity::Negative);
    let mut req = request(positive.clone());
    req.facts = vec![
        assertion(positive.clone(), old_src),
        assertion(negative, new_src),
    ];
    req.at_unix = 9;
    assert_eq!(
        evaluate(&req, &validator).unwrap().outcome,
        Outcome::Supported
    );
    req.at_unix = 10;
    assert_eq!(
        evaluate(&req, &validator).unwrap().outcome,
        Outcome::Refuted
    );
}

#[test]
fn conditional_physical_claim_requires_an_explicit_supported_condition() {
    let mut validator = MemoryValidator::default();
    let condition_src = add_source(&mut validator, 20, 1, None, SourceState::Live);
    let rule_src = add_source(&mut validator, 21, 1, None, SourceState::Live);
    let pump = term("device", "pump-1");
    let powered = lit(
        prop(pump.clone(), "powered", term("bool", "true")),
        Polarity::Positive,
    );
    let running = lit(
        prop(pump.clone(), "state", term("enum", "running")),
        Polarity::Positive,
    );
    let implication = rule(
        "powered-pump-runs",
        vec![pattern(
            exact_term(pump.clone()),
            "powered",
            exact_term(term("bool", "true")),
            Polarity::Positive,
        )],
        pattern(
            exact_term(pump.clone()),
            "state",
            exact_term(term("enum", "running")),
            Polarity::Positive,
        ),
        rule_src,
    );
    let mut req = request(running.clone());
    req.rules.push(implication.clone());
    assert_eq!(
        evaluate(&req, &validator).unwrap().outcome,
        Outcome::Unknown
    );
    req.facts.push(assertion(powered, condition_src));
    assert_eq!(
        evaluate(&req, &validator).unwrap().outcome,
        Outcome::Supported
    );
}

#[test]
fn explicit_negation_is_refutation_and_opposite_evidence_is_conflict() {
    let mut validator = MemoryValidator::default();
    let positive_src = add_source(&mut validator, 30, 1, None, SourceState::Live);
    let negative_src = add_source(&mut validator, 31, 1, None, SourceState::Live);
    let claim = prop(term("person", "alice"), "lives_in", term("city", "Oslo"));
    let positive = lit(claim.clone(), Polarity::Positive);
    let negative = lit(claim, Polarity::Negative);
    let mut req = request(positive.clone());
    req.facts
        .push(assertion(negative.clone(), negative_src.clone()));
    assert_eq!(
        evaluate(&req, &validator).unwrap().outcome,
        Outcome::Refuted
    );
    req.facts.push(assertion(positive, positive_src));
    let got = evaluate(&req, &validator).unwrap();
    assert_eq!(got.outcome, Outcome::Conflicting);
    assert_eq!(got.positive_proofs[0].evidence[0].id, 30);
    assert_eq!(got.negative_proofs[0].evidence[0].id, 31);
    assert_eq!(
        got.negative_proofs[0].conclusion.polarity,
        Polarity::Negative
    );
}

#[test]
fn stale_retracted_cross_scope_and_hash_mismatched_evidence_fail_closed() {
    let claim = lit(
        prop(term("item", "x"), "has", term("property", "y")),
        Polarity::Positive,
    );
    let mut stale = MemoryValidator::default();
    let stale_src = add_source(&mut stale, 40, 1, None, SourceState::Superseded);
    let mut req = request(claim.clone());
    req.facts.push(assertion(claim.clone(), stale_src));
    assert!(evaluate(&req, &stale).unwrap_err().contains("stale"));

    let mut retracted = MemoryValidator::default();
    let retracted_src = add_source(&mut retracted, 41, 1, None, SourceState::Retracted);
    req.facts = vec![assertion(claim.clone(), retracted_src)];
    assert!(evaluate(&req, &retracted).unwrap_err().contains("stale"));

    let mut cross_scope = MemoryValidator::default();
    let mut foreign = source_ref(42);
    foreign.namespace = "private/other".into();
    cross_scope.sources.insert(
        42,
        ValidatedSource {
            source: foreign.clone(),
            valid_from: 1,
            valid_to: None,
            state: SourceState::Live,
        },
    );
    req.facts = vec![assertion(claim.clone(), foreign)];
    assert!(evaluate(&req, &cross_scope)
        .unwrap_err()
        .contains("outside requested scope"));

    let mut mismatch = MemoryValidator::default();
    let actual = add_source(&mut mismatch, 43, 1, None, SourceState::Live);
    let mut forged = actual.clone();
    forged.content_blake3 = "0".repeat(64);
    req.facts = vec![assertion(claim, forged)];
    assert!(evaluate(&req, &mismatch)
        .unwrap_err()
        .contains("different source identity"));
}

#[test]
fn joint_evidence_bundle_is_skipped_when_any_source_is_outside_its_validity_window() {
    let mut validator = MemoryValidator::default();
    let active = add_source(&mut validator, 44, 1, None, SourceState::Live);
    let future = add_source(&mut validator, 45, 11, None, SourceState::Live);
    let condition = lit(
        prop(term("device", "relay"), "powered", term("bool", "true")),
        Polarity::Positive,
    );
    let claim = lit(
        prop(term("device", "relay"), "state", term("enum", "on")),
        Polarity::Positive,
    );
    let mut req = request(claim.clone());
    req.facts.push(Assertion {
        literal: condition.clone(),
        evidence: vec![active.clone(), future.clone()],
    });
    let rule_src_active = add_source(&mut validator, 46, 1, None, SourceState::Live);
    let rule_src_future = add_source(&mut validator, 47, 11, None, SourceState::Live);
    req.rules.push(rule(
        "joint-rule",
        vec![pattern(
            exact_term(term("device", "relay")),
            "powered",
            exact_term(term("bool", "true")),
            Polarity::Positive,
        )],
        pattern(
            exact_term(term("device", "relay")),
            "state",
            exact_term(term("enum", "on")),
            Polarity::Positive,
        ),
        rule_src_active,
    ));
    // Valid rule + inactive joint assertion: the active source alone cannot
    // stand in for the whole evidence bundle.
    let got = evaluate(&req, &validator).unwrap();
    assert_eq!(got.outcome, Outcome::Unknown);
    assert!(got.positive_proofs.is_empty());

    // Active assertion + inactive joint rule evidence must also skip the rule.
    req.facts = vec![assertion(condition, active)];
    req.rules[0].evidence.push(rule_src_future);
    assert_eq!(
        evaluate(&req, &validator).unwrap().outcome,
        Outcome::Unknown
    );
}

#[test]
fn duplicate_rule_ids_and_unbound_consequents_are_rejected() {
    let mut validator = MemoryValidator::default();
    let src = add_source(&mut validator, 48, 1, None, SourceState::Live);
    let p = pattern(
        exact_term(term("entity", "a")),
        "p",
        exact_term(term("bool", "true")),
        Polarity::Positive,
    );
    let q = pattern(
        exact_term(term("entity", "a")),
        "q",
        exact_term(term("bool", "true")),
        Polarity::Positive,
    );
    let r = rule("same", vec![p.clone()], q.clone(), src.clone());
    let mut req = request(lit(
        prop(term("entity", "a"), "q", term("bool", "true")),
        Polarity::Positive,
    ));
    req.rules = vec![r.clone(), r];
    assert!(evaluate(&req, &validator)
        .unwrap_err()
        .contains("duplicate implication rule id"));

    let unbound = rule(
        "unbound",
        vec![p],
        pattern(
            pattern_term("unknown"),
            "q",
            exact_term(term("bool", "true")),
            Polarity::Positive,
        ),
        src,
    );
    req.rules = vec![unbound];
    assert!(evaluate(&req, &validator)
        .unwrap_err()
        .contains("variable absent"));
}

#[test]
fn no_absence_arithmetic_or_unit_conversion_is_inferred() {
    let mut validator = MemoryValidator::default();
    let query = lit(
        prop(term("quantity", "2"), "equals", term("quantity", "4")),
        Polarity::Positive,
    );
    let req = request(query);
    assert_eq!(
        evaluate(&req, &validator).unwrap().outcome,
        Outcome::Unknown
    );
    // The absence of any premises is not a proof of the opposite either.
    assert!(evaluate(&req, &validator)
        .unwrap()
        .negative_proofs
        .is_empty());
    // Keep the empty validator mutable only to make accidental hidden facts visible.
    validator.sources.clear();
}

#[test]
fn step_and_fact_bounds_are_deterministic_and_report_truncation() {
    let mut validator = MemoryValidator::default();
    let a_src = add_source(&mut validator, 50, 1, None, SourceState::Live);
    let b_src = add_source(&mut validator, 51, 1, None, SourceState::Live);
    let a = lit(
        prop(term("entity", "a"), "knows", term("entity", "b")),
        Polarity::Positive,
    );
    let b = lit(
        prop(term("entity", "c"), "knows", term("entity", "d")),
        Polarity::Positive,
    );
    let mut req = request(a.clone());
    req.facts = vec![
        assertion(a.clone(), a_src.clone()),
        assertion(b.clone(), b_src.clone()),
    ];
    req.limits = Limits {
        max_facts: 1,
        max_steps: 1,
        max_depth: 2,
        max_proofs_per_literal: 1,
    };
    let first = evaluate(&req, &validator).unwrap();
    req.facts.reverse();
    let second = evaluate(&req, &validator).unwrap();
    assert_eq!(
        serde_json::to_value(&first).unwrap(),
        serde_json::to_value(&second).unwrap()
    );
    assert!(second.truncated);
    assert_eq!(second.outcome, Outcome::Supported);
}

#[test]
fn rule_cycles_terminate_at_depth_limit_without_closed_world_inference() {
    let mut validator = MemoryValidator::default();
    let fact_src = add_source(&mut validator, 60, 1, None, SourceState::Live);
    let r1_src = add_source(&mut validator, 61, 1, None, SourceState::Live);
    let r2_src = add_source(&mut validator, 62, 1, None, SourceState::Live);
    let p = lit(
        prop(term("entity", "x"), "p", term("bool", "true")),
        Polarity::Positive,
    );
    let q = lit(
        prop(term("entity", "x"), "q", term("bool", "true")),
        Polarity::Positive,
    );
    let p_pat = pattern(
        exact_term(term("entity", "x")),
        "p",
        exact_term(term("bool", "true")),
        Polarity::Positive,
    );
    let q_pat = pattern(
        exact_term(term("entity", "x")),
        "q",
        exact_term(term("bool", "true")),
        Polarity::Positive,
    );
    let mut req = request(q.clone());
    req.facts.push(assertion(p, fact_src));
    req.rules = vec![
        rule("p-to-q", vec![p_pat.clone()], q_pat.clone(), r1_src),
        rule("q-to-p", vec![q_pat], p_pat, r2_src),
    ];
    req.limits.max_depth = 2;
    let got = evaluate(&req, &validator).unwrap();
    assert_eq!(got.outcome, Outcome::Supported);
    assert!(got.positive_proofs.iter().all(|proof| proof.depth <= 2));
    assert!(got.positive_proofs[0].rule_ids.contains(&"p-to-q".into()));

    req.limits.max_depth = 1;
    let depth_limited = evaluate(&req, &validator).unwrap();
    assert!(
        depth_limited.truncated,
        "discarded deeper derivation must be reported"
    );
}

#[test]
fn proof_join_budget_caps_multi_proof_conjunctions() {
    let mut validator = MemoryValidator::default();
    let a1 = add_source(&mut validator, 70, 1, None, SourceState::Live);
    let a2 = add_source(&mut validator, 71, 1, None, SourceState::Live);
    let b1 = add_source(&mut validator, 72, 1, None, SourceState::Live);
    let b2 = add_source(&mut validator, 73, 1, None, SourceState::Live);
    let rule_src = add_source(&mut validator, 74, 1, None, SourceState::Live);
    let a = lit(
        prop(term("entity", "a"), "p", term("bool", "true")),
        Polarity::Positive,
    );
    let b = lit(
        prop(term("entity", "b"), "q", term("bool", "true")),
        Polarity::Positive,
    );
    let c = lit(
        prop(term("entity", "c"), "r", term("bool", "true")),
        Polarity::Positive,
    );
    let p = pattern(
        exact_term(term("entity", "a")),
        "p",
        exact_term(term("bool", "true")),
        Polarity::Positive,
    );
    let q = pattern(
        exact_term(term("entity", "b")),
        "q",
        exact_term(term("bool", "true")),
        Polarity::Positive,
    );
    let r = pattern(
        exact_term(term("entity", "c")),
        "r",
        exact_term(term("bool", "true")),
        Polarity::Positive,
    );
    let mut req = request(c);
    req.facts = vec![
        assertion(a.clone(), a1),
        assertion(a, a2),
        assertion(b.clone(), b1),
        assertion(b, b2),
    ];
    req.rules
        .push(rule("p-and-q-implies-r", vec![p, q], r, rule_src));
    req.limits = Limits {
        max_facts: 8,
        max_steps: 10,
        max_depth: 4,
        max_proofs_per_literal: 4,
    };
    let got = evaluate(&req, &validator).unwrap();
    assert!(got.truncated, "exhausted proof joins must be explicit");
    assert_eq!(
        got.outcome,
        Outcome::Unknown,
        "partial conjunctions are not proofs"
    );
    assert_eq!(got.examined_steps, 10);
}

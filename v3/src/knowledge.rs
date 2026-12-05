//! Bounded, provenance-carrying reasoning over reviewed structured assertions.
//!
//! This module does not interpret source prose. It returns logical consequences
//! of the structured assertions and implication rules supplied by a trusted
//! caller. A `SourceValidator` proves only current source identity, scope,
//! validity and access; it does not prove that prose entails an assertion.
//! The native CLI owns the reviewed-bundle pin and source-store/ACL adapter.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const SCHEMA: &str = "augmem.knowledge-request/1";
const RESULT_SCHEMA: &str = "augmem.knowledge-result/1";
const MAX_TEXT: usize = 256;
const MAX_FACTS_HARD: usize = 2_000;
const MAX_RULES_HARD: usize = 256;
const MAX_STEPS_HARD: usize = 50_000;
// Conservative object/string accounting, not an operating-system RSS limit.
const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;
const MAX_WORKING_PROOF_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeScope {
    pub namespace: String,
    pub organization: String,
    pub owner_space: String,
    #[serde(default)]
    pub acl_read: Vec<String>,
    #[serde(default)]
    pub acl_write: Vec<String>,
}

impl KnowledgeScope {
    fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("namespace", self.namespace.as_str()),
            ("owner_space", self.owner_space.as_str()),
        ] {
            if value.trim().is_empty() || value.len() > MAX_TEXT || value.trim() != value {
                return Err(format!("invalid knowledge scope {name}"));
            }
        }
        if self.organization.len() > MAX_TEXT || self.organization.trim() != self.organization {
            return Err("invalid knowledge scope organization".into());
        }
        for values in [&self.acl_read, &self.acl_write] {
            if values.len() > 64 || values.iter().any(|x| x.is_empty() || x.len() > MAX_TEXT) {
                return Err("invalid knowledge ACL scope".into());
            }
        }
        if scope_size(self) > 8 * 1024 {
            return Err("knowledge ACL scope exceeds byte bound".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    pub id: u64,
    pub namespace: String,
    pub scope: KnowledgeScope,
    pub content_blake3: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    Live,
    Superseded,
    Retracted,
}

/// A source-store adapter returns this only after verifying the exact current
/// node, ACL and content integrity. User JSON cannot assert this structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSource {
    pub source: EvidenceRef,
    pub valid_from: i64,
    pub valid_to: Option<i64>,
    pub state: SourceState,
}

pub trait SourceValidator {
    /// Validate identity, namespace/scope, ACL and current source integrity.
    /// The evaluator independently checks the returned identity and time range.
    fn validate(&self, source: &EvidenceRef, at_unix: i64) -> Result<ValidatedSource, String>;
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Term {
    /// Caller-defined type label (for example `person`, `animal`, `text`).
    pub kind: String,
    /// Exact opaque value; this engine does no coercion or unit conversion.
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposition {
    pub subject: Term,
    pub predicate: String,
    pub object: Term,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Polarity {
    Positive,
    Negative,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Literal {
    pub proposition: Proposition,
    pub polarity: Polarity,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "match")]
pub enum TermPattern {
    Exact { term: Term },
    Variable { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropositionPattern {
    pub subject: TermPattern,
    pub predicate: String,
    pub object: TermPattern,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiteralPattern {
    pub proposition: PropositionPattern,
    pub polarity: Polarity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    /// An exact structured assertion, not a natural-language source excerpt.
    pub literal: Literal,
    pub evidence: Vec<EvidenceRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImplicationRule {
    pub id: String,
    /// Every antecedent must be explicitly supported. There is no negation-as-failure.
    pub when: Vec<LiteralPattern>,
    pub then: LiteralPattern,
    /// Provenance for the reviewed rule definition itself.
    pub evidence: Vec<EvidenceRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub max_facts: usize,
    pub max_steps: usize,
    pub max_depth: usize,
    pub max_proofs_per_literal: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_facts: 512,
            max_steps: 5_000,
            max_depth: 8,
            max_proofs_per_literal: 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeRequest {
    pub schema: String,
    pub at_unix: i64,
    pub scope: KnowledgeScope,
    pub facts: Vec<Assertion>,
    #[serde(default)]
    pub rules: Vec<ImplicationRule>,
    pub query: Literal,
    #[serde(default)]
    pub limits: Limits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Supported,
    Refuted,
    Conflicting,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub conclusion: Literal,
    pub evidence: Vec<EvidenceRef>,
    pub rule_ids: Vec<String>,
    pub depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnowledgeResult {
    pub schema: String,
    pub outcome: Outcome,
    pub query: Literal,
    pub positive_proofs: Vec<Proof>,
    pub negative_proofs: Vec<Proof>,
    pub examined_steps: usize,
    pub derived_literals: usize,
    pub truncated: bool,
    /// Results are scoped consequences of supplied structured premises, not
    /// universal truth or an entailment check against the source prose.
    pub semantics: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct InternalProof {
    evidence: BTreeSet<EvidenceRef>,
    rule_ids: Vec<String>,
    depth: usize,
}

type FactBase = BTreeMap<Literal, BTreeSet<InternalProof>>;
type Bindings = BTreeMap<String, Term>;

fn valid_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TEXT
        && s.trim() == s
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/'))
}

fn validate_term(term: &Term) -> Result<(), String> {
    if !valid_label(&term.kind)
        || term.value.is_empty()
        || term.value.len() > MAX_TEXT
        || term.value.trim() != term.value
    {
        return Err("invalid exact typed term".into());
    }
    Ok(())
}

fn validate_proposition(p: &Proposition) -> Result<(), String> {
    validate_term(&p.subject)?;
    validate_term(&p.object)?;
    if !valid_label(&p.predicate) {
        return Err("invalid proposition predicate".into());
    }
    Ok(())
}

fn validate_evidence_ref(source: &EvidenceRef, scope: &KnowledgeScope) -> Result<(), String> {
    if source.id == 0
        || source.namespace != scope.namespace
        || source.scope != *scope
        || !valid_hash(&source.content_blake3)
    {
        return Err("evidence reference is invalid or outside requested scope".into());
    }
    Ok(())
}

fn validate_pattern(pattern: &PropositionPattern) -> Result<(), String> {
    if !valid_label(&pattern.predicate) {
        return Err("invalid rule predicate".into());
    }
    for term in [&pattern.subject, &pattern.object] {
        match term {
            TermPattern::Exact { term } => validate_term(term)?,
            TermPattern::Variable { name } if valid_label(name) => {}
            TermPattern::Variable { .. } => return Err("invalid rule variable".into()),
        }
    }
    Ok(())
}

fn validate_rule(rule: &ImplicationRule) -> Result<(), String> {
    if !valid_label(&rule.id)
        || rule.when.is_empty()
        || rule.when.len() > 8
        || rule.evidence.is_empty()
    {
        return Err("invalid or unprovenanced implication rule".into());
    }
    for literal in rule.when.iter().chain(std::iter::once(&rule.then)) {
        validate_pattern(&literal.proposition)?;
    }
    let mut bound = BTreeSet::new();
    for literal in &rule.when {
        collect_variables(&literal.proposition, &mut bound);
    }
    let mut used = BTreeSet::new();
    collect_variables(&rule.then.proposition, &mut used);
    if !used.is_subset(&bound) {
        return Err("implication consequent contains a variable absent from antecedents".into());
    }
    Ok(())
}

fn collect_variables(pattern: &PropositionPattern, out: &mut BTreeSet<String>) {
    for term in [&pattern.subject, &pattern.object] {
        if let TermPattern::Variable { name } = term {
            out.insert(name.clone());
        }
    }
}

fn validate_limits(l: Limits) -> Result<(), String> {
    if l.max_facts == 0
        || l.max_facts > MAX_FACTS_HARD
        || l.max_steps == 0
        || l.max_steps > MAX_STEPS_HARD
        || l.max_depth == 0
        || l.max_depth > 32
        || l.max_proofs_per_literal == 0
        || l.max_proofs_per_literal > 16
    {
        return Err("knowledge limits outside supported bounds".into());
    }
    Ok(())
}

fn scope_size(scope: &KnowledgeScope) -> usize {
    scope
        .namespace
        .len()
        .saturating_add(scope.organization.len())
        .saturating_add(scope.owner_space.len())
        .saturating_add(
            scope
                .acl_read
                .iter()
                .map(|s| s.len() + std::mem::size_of::<String>())
                .sum::<usize>(),
        )
        .saturating_add(
            scope
                .acl_write
                .iter()
                .map(|s| s.len() + std::mem::size_of::<String>())
                .sum::<usize>(),
        )
        .saturating_add(std::mem::size_of::<KnowledgeScope>())
}

fn source_size(source: &EvidenceRef) -> usize {
    (128 + std::mem::size_of::<EvidenceRef>())
        .saturating_add(source.namespace.len())
        .saturating_add(source.content_blake3.len())
        .saturating_add(scope_size(&source.scope))
}

fn term_size(term: &Term) -> usize {
    (32 + std::mem::size_of::<Term>())
        .saturating_add(term.kind.len())
        .saturating_add(term.value.len())
}
fn literal_size(literal: &Literal) -> usize {
    (128 + std::mem::size_of::<Literal>())
        .saturating_add(term_size(&literal.proposition.subject))
        .saturating_add(literal.proposition.predicate.len())
        .saturating_add(term_size(&literal.proposition.object))
}
fn pattern_term_size(term: &TermPattern) -> usize {
    match term {
        TermPattern::Exact { term } => term_size(term),
        TermPattern::Variable { name } => 32usize.saturating_add(name.len()),
    }
}
fn literal_pattern_size(literal: &LiteralPattern) -> usize {
    64usize
        .saturating_add(pattern_term_size(&literal.proposition.subject))
        .saturating_add(literal.proposition.predicate.len())
        .saturating_add(pattern_term_size(&literal.proposition.object))
}
fn binding_size(bindings: &Bindings) -> usize {
    bindings.iter().fold(0usize, |n, (k, v)| {
        n.saturating_add(128)
            .saturating_add(k.len())
            .saturating_add(term_size(v))
    })
}
fn proof_size(proof: &InternalProof) -> usize {
    proof
        .evidence
        .iter()
        .fold(128 + std::mem::size_of::<InternalProof>(), |n, source| {
            n.saturating_add(source_size(source))
        })
        .saturating_add(
            proof
                .rule_ids
                .iter()
                .map(|x| 32usize.saturating_add(x.len()))
                .sum::<usize>(),
        )
}
fn fact_base_size(base: &FactBase) -> usize {
    base.iter().fold(0usize, |n, (literal, proofs)| {
        n.saturating_add(literal_size(literal))
            .saturating_add(proofs.iter().map(proof_size).sum::<usize>())
    })
}
fn request_size(request: &KnowledgeRequest) -> usize {
    let mut n = scope_size(&request.scope)
        .saturating_add(literal_size(&request.query))
        .saturating_add(256);
    for fact in &request.facts {
        n = n
            .saturating_add(literal_size(&fact.literal))
            .saturating_add(64);
        for source in &fact.evidence {
            n = n.saturating_add(source_size(source));
        }
    }
    for rule in &request.rules {
        n = n.saturating_add(rule.id.len()).saturating_add(128);
        for literal in rule.when.iter().chain(std::iter::once(&rule.then)) {
            n = n.saturating_add(literal_pattern_size(literal));
        }
        for source in &rule.evidence {
            n = n.saturating_add(source_size(source));
        }
    }
    n
}

fn validate_refs<V: SourceValidator>(
    refs: &[EvidenceRef],
    request: &KnowledgeRequest,
    validator: &V,
) -> Result<Vec<ValidatedSource>, String> {
    if refs.is_empty() || refs.len() > 32 {
        return Err("assertions and rules require 1..=32 evidence references".into());
    }
    let mut seen = BTreeSet::new();
    let mut validated = Vec::with_capacity(refs.len());
    for source in refs {
        validate_evidence_ref(source, &request.scope)?;
        if !seen.insert(source.clone()) {
            return Err("duplicate evidence reference".into());
        }
        let current = validator.validate(source, request.at_unix)?;
        if current.source != *source {
            return Err("source validator returned a different source identity".into());
        }
        if current.state != SourceState::Live {
            return Err("stale, superseded or retracted evidence is refused".into());
        }
        if current.valid_from < 0
            || current
                .valid_to
                .is_some_and(|end| end <= current.valid_from)
        {
            return Err("source validity interval is malformed".into());
        }
        validated.push(current);
    }
    Ok(validated)
}

fn applicable(sources: &[ValidatedSource], at: i64) -> bool {
    !sources.is_empty()
        && sources
            .iter()
            .all(|s| s.valid_from <= at && s.valid_to.map_or(true, |end| at < end))
}

fn tick(steps: &mut usize, max_steps: usize) -> bool {
    if *steps >= max_steps {
        return false;
    }
    *steps += 1;
    true
}

fn bindings_match(pattern: &TermPattern, actual: &Term, bindings: &mut Bindings) -> bool {
    match pattern {
        TermPattern::Exact { term } => term == actual,
        TermPattern::Variable { name } => match bindings.get(name) {
            Some(existing) => existing == actual,
            None => {
                bindings.insert(name.clone(), actual.clone());
                true
            }
        },
    }
}

fn unify(pattern: &LiteralPattern, actual: &Literal, bindings: &mut Bindings) -> bool {
    pattern.polarity == actual.polarity
        && pattern.proposition.predicate == actual.proposition.predicate
        && bindings_match(
            &pattern.proposition.subject,
            &actual.proposition.subject,
            bindings,
        )
        && bindings_match(
            &pattern.proposition.object,
            &actual.proposition.object,
            bindings,
        )
}

fn instantiate(pattern: &LiteralPattern, bindings: &Bindings) -> Option<Literal> {
    let get = |p: &TermPattern| match p {
        TermPattern::Exact { term } => Some(term.clone()),
        TermPattern::Variable { name } => bindings.get(name).cloned(),
    };
    Some(Literal {
        proposition: Proposition {
            subject: get(&pattern.proposition.subject)?,
            predicate: pattern.proposition.predicate.clone(),
            object: get(&pattern.proposition.object)?,
        },
        polarity: pattern.polarity,
    })
}

fn insert_proof(
    base: &mut FactBase,
    literal: Literal,
    proof: InternalProof,
    limits: Limits,
) -> (bool, bool) {
    let inserted = base
        .entry(literal.clone())
        .or_default()
        .insert(proof.clone());
    if !inserted {
        return (false, false);
    }
    let mut changed = true;
    let mut truncated = false;
    if base
        .get(&literal)
        .is_some_and(|proofs| proofs.len() > limits.max_proofs_per_literal)
    {
        if let Some(proofs) = base.get_mut(&literal) {
            proofs.pop_last();
        }
        truncated = true;
        // A full proof set retains its lexicographically smallest proofs, so an
        // input permutation cannot change the selected bounded subset.
        changed = base.get(&literal).is_some_and(|xs| xs.contains(&proof));
    }
    if base.len() > limits.max_facts {
        let removed = base.pop_last().map(|(removed, _)| removed);
        truncated = true;
        if removed.as_ref() == Some(&literal) {
            changed = false;
        }
    }
    (changed, truncated)
}

/// Evaluate exact structured premises with deterministic, bounded forward chaining.
/// `validate` checks source identity/access/current-state, not semantic entailment.
pub fn evaluate<V: SourceValidator>(
    request: &KnowledgeRequest,
    validator: &V,
) -> Result<KnowledgeResult, String> {
    if request.schema != SCHEMA {
        return Err("unsupported knowledge request schema".into());
    }
    if request.at_unix < 0 {
        return Err("knowledge evaluation time must be nonnegative Unix seconds".into());
    }
    request.scope.validate()?;
    validate_proposition(&request.query.proposition)?;
    validate_limits(request.limits)?;
    if request.facts.len() > MAX_FACTS_HARD || request.rules.len() > MAX_RULES_HARD {
        return Err("knowledge request exceeds fact or rule count bound".into());
    }
    if request_size(request) > MAX_REQUEST_BYTES {
        return Err("knowledge request exceeds aggregate byte bound".into());
    }

    let mut base = FactBase::new();
    let mut active_input_literals = BTreeSet::new();
    let mut truncated = false;
    let mut assertions: Vec<&Assertion> = request.facts.iter().collect();
    assertions.sort_by(|a, b| {
        a.literal
            .cmp(&b.literal)
            .then_with(|| a.evidence.cmp(&b.evidence))
    });
    for assertion in assertions {
        validate_proposition(&assertion.literal.proposition)?;
        let sources = validate_refs(&assertion.evidence, request, validator)?;
        if !applicable(&sources, request.at_unix) {
            continue;
        }
        active_input_literals.insert(assertion.literal.clone());
        let proof = InternalProof {
            evidence: sources.into_iter().map(|s| s.source).collect(),
            rule_ids: Vec::new(),
            depth: 0,
        };
        let (_, capped) = insert_proof(&mut base, assertion.literal.clone(), proof, request.limits);
        truncated |= capped;
        if fact_base_size(&base) > MAX_WORKING_PROOF_BYTES {
            return Err("validated fact proofs exceed aggregate memory bound".into());
        }
    }

    let mut rules: Vec<&ImplicationRule> = request.rules.iter().collect();
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    if rules.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err("duplicate implication rule id".into());
    }
    let mut active_rules: Vec<(&ImplicationRule, BTreeSet<EvidenceRef>)> =
        Vec::with_capacity(rules.len());
    for rule in &rules {
        validate_rule(rule)?;
        let sources = validate_refs(&rule.evidence, request, validator)?;
        if applicable(&sources, request.at_unix) {
            active_rules.push((
                *rule,
                sources
                    .into_iter()
                    .map(|s| s.source)
                    .collect::<BTreeSet<_>>(),
            ));
        }
    }

    let mut examined_steps = 0usize;
    let mut exhausted = false;
    let mut depth_capped = false;
    loop {
        let snapshot = &base;
        let base_bytes = fact_base_size(&base);
        let mut additions: Vec<(Literal, InternalProof)> = Vec::new();
        let mut additions_bytes = 0usize;
        for (rule, rule_sources) in &active_rules {
            let mut partials = vec![(
                Bindings::new(),
                InternalProof {
                    evidence: rule_sources.clone(),
                    rule_ids: vec![rule.id.clone()],
                    depth: 0,
                },
            )];
            let mut partials_bytes = partials
                .iter()
                .map(|(bindings, proof)| binding_size(bindings).saturating_add(proof_size(proof)))
                .sum::<usize>();
            for antecedent in &rule.when {
                let mut next = Vec::new();
                let mut next_bytes = 0usize;
                'partial: for (bindings, proof) in std::mem::take(&mut partials) {
                    for (literal, proofs) in snapshot {
                        if !tick(&mut examined_steps, request.limits.max_steps) {
                            exhausted = true;
                            break 'partial;
                        }
                        let mut joined = bindings.clone();
                        if !unify(antecedent, literal, &mut joined) {
                            continue;
                        }
                        for premise_proof in proofs {
                            if !tick(&mut examined_steps, request.limits.max_steps) {
                                exhausted = true;
                                break 'partial;
                            }
                            let mut combined = proof.clone();
                            combined
                                .evidence
                                .extend(premise_proof.evidence.iter().cloned());
                            combined
                                .rule_ids
                                .extend(premise_proof.rule_ids.iter().cloned());
                            combined.rule_ids.sort();
                            combined.rule_ids.dedup();
                            combined.depth =
                                combined.depth.max(premise_proof.depth.saturating_add(1));
                            if combined.depth <= request.limits.max_depth {
                                let bytes =
                                    binding_size(&joined).saturating_add(proof_size(&combined));
                                let total = base_bytes
                                    .saturating_add(additions_bytes)
                                    .saturating_add(partials_bytes)
                                    .saturating_add(next_bytes)
                                    .saturating_add(bytes);
                                if total > MAX_WORKING_PROOF_BYTES {
                                    exhausted = true;
                                    break 'partial;
                                }
                                next_bytes = next_bytes.saturating_add(bytes);
                                next.push((joined.clone(), combined));
                            } else {
                                depth_capped = true;
                            }
                        }
                    }
                    if exhausted {
                        break;
                    }
                }
                if exhausted {
                    break;
                }
                next.sort();
                next.dedup();
                partials = next;
                partials_bytes = next_bytes;
                if partials.is_empty() {
                    break;
                }
            }
            if exhausted {
                break;
            }
            for (bindings, mut proof) in partials {
                let Some(conclusion) = instantiate(&rule.then, &bindings) else {
                    continue;
                };
                proof.depth = proof.depth.max(1);
                if proof.depth > request.limits.max_depth {
                    depth_capped = true;
                    continue;
                }
                let signature = (conclusion.clone(), proof.clone());
                if !snapshot
                    .get(&conclusion)
                    .is_some_and(|xs| xs.contains(&proof))
                {
                    let bytes = literal_size(&conclusion).saturating_add(proof_size(&proof));
                    if base_bytes
                        .saturating_add(additions_bytes)
                        .saturating_add(partials_bytes)
                        .saturating_add(bytes)
                        > MAX_WORKING_PROOF_BYTES
                    {
                        exhausted = true;
                        break;
                    }
                    additions_bytes = additions_bytes.saturating_add(bytes);
                    additions.push(signature);
                }
            }
            if exhausted {
                break;
            }
        }
        if exhausted {
            truncated = true;
            break;
        }
        additions.sort();
        additions.dedup();
        if additions.is_empty() {
            break;
        }
        let mut changed = false;
        for (literal, proof) in additions {
            let (did_change, capped) = insert_proof(&mut base, literal, proof, request.limits);
            changed |= did_change;
            truncated |= capped;
        }
        if !changed {
            break;
        }
    }

    let opposite = Literal {
        proposition: request.query.proposition.clone(),
        polarity: match request.query.polarity {
            Polarity::Positive => Polarity::Negative,
            Polarity::Negative => Polarity::Positive,
        },
    };
    let proofs_for = |literal: &Literal| -> Vec<Proof> {
        base.get(literal)
            .into_iter()
            .flat_map(|proofs| proofs.iter())
            .take(request.limits.max_proofs_per_literal)
            .map(|p| Proof {
                conclusion: literal.clone(),
                evidence: p.evidence.iter().cloned().collect(),
                rule_ids: p.rule_ids.clone(),
                depth: p.depth,
            })
            .collect()
    };
    // Positive/negative are relative to the requested literal, so callers can
    // ask about an explicit negation without changing the four-state contract.
    let positive_proofs = proofs_for(&request.query);
    let negative_proofs = proofs_for(&opposite);
    let outcome = match (positive_proofs.is_empty(), negative_proofs.is_empty()) {
        (false, false) => Outcome::Conflicting,
        (false, true) => Outcome::Supported,
        (true, false) => Outcome::Refuted,
        (true, true) => Outcome::Unknown,
    };
    truncated |= depth_capped;
    Ok(KnowledgeResult { schema: RESULT_SCHEMA.into(), outcome, query: request.query.clone(),
        positive_proofs, negative_proofs, examined_steps,
        derived_literals: base.keys().filter(|l| !active_input_literals.contains(*l)).count(),
        truncated,
        semantics: "bounded consequence of supplied structured assertions and rules; source validation proves identity, access and validity only, not prose entailment or universal truth".into(),
    })
}

#[cfg(test)]
#[path = "knowledge_tests.rs"]
mod tests;

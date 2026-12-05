//!
//! The correction record is an untrusted user assertion. Source validation
//! binds the referenced current records and ACLs; it does not establish that
//! their prose entails the correction. Opaque authority values are minted by
//! the authenticated adapter and are deliberately not deserializable. A
//! trusted owner review can stage an ordinary pending `propose_at` plan, but
//! this module never applies a plan or writes canonical nodes/evaluation data.

use super::knowledge::{EvidenceRef, SourceState, SourceValidator};
use crate::{acl, propose, store::Store};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const TABLE: &str = "v3_correction_review";
const EVENT_SCHEMA: &str = "augmem.correction-submission/1";
const MAX_CONTENT: usize = 60_000;
const MAX_REFERENCES: usize = 32;
const MAX_TRANSITIONS: usize = 16;
const MAX_DELTA: usize = 50_000;
static PROPOSAL_FLOW_LOCK: Mutex<()> = Mutex::new(());

fn valid_token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.trim() == value
        && value.chars().all(|c| !c.is_control())
}

fn hash_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn owner_digest(owner_space: &str, subject: &str) -> String {
    // Length-prefix both identity components so delimiter-containing values
    // cannot alias another (space, subject) pair.
    hash_hex(
        format!(
            "{}:{}:{}:{}",
            owner_space.len(),
            owner_space,
            subject.len(),
            subject
        )
        .as_bytes(),
    )
}

/// Trusted identity produced from an authenticated owner principal plus the
/// device/session binding checked by the calling adapter. No serde support and
/// no public fields: request JSON cannot manufacture this authority.
#[derive(Debug, Clone)]
pub struct AuthenticatedOwner {
    owner_space: String,
    subject: String,
    device_id: String,
    auth_context_id: String,
    requester: acl::Requester,
}

impl AuthenticatedOwner {
    /// Adapter-only constructor. The caller must already have authenticated
    /// both the owner principal and its binding to this device/session.
    pub(crate) fn from_authenticated_owner(
        requester: &acl::Requester,
        device_id: &str,
        auth_context_id: &str,
    ) -> Result<Self, String> {
        if !requester.authenticated
            || !requester.owner
            || !valid_token(&requester.space, 64)
            || !valid_token(&requester.subject, 128)
            || !valid_token(device_id, 128)
            || !valid_token(auth_context_id, 192)
        {
            return Err("authenticated owner/device context required".into());
        }
        Ok(Self {
            owner_space: requester.space.clone(),
            subject: requester.subject.clone(),
            device_id: device_id.to_owned(),
            auth_context_id: auth_context_id.to_owned(),
            requester: requester.clone(),
        })
    }
}

/// Proof that a separate confirmation flow completed. It is intentionally
/// passed separately from `CorrectionSubmission`, whose strict schema has no
/// confirmation or role fields.
#[derive(Debug, Clone)]
pub struct ExplicitConfirmation {
    owner_space: String,
    subject: String,
    device_id: String,
    payload_blake3: String,
    confirmation_id: String,
    confirmed_at: i64,
}

impl ExplicitConfirmation {
    /// Adapter-only constructor, called only after an explicit owner action.
    pub(crate) fn after_authenticated_confirmation(
        owner: &AuthenticatedOwner,
        confirmation_id: &str,
        submission: &CorrectionSubmission,
        confirmed_at: i64,
    ) -> Result<Self, String> {
        if !valid_token(confirmation_id, 192) || confirmed_at < 0 {
            return Err("invalid authenticated confirmation context".into());
        }
        let (payload_blake3, _) = payload_digest(submission)?;
        Ok(Self {
            owner_space: owner.owner_space.clone(),
            subject: owner.subject.clone(),
            device_id: owner.device_id.clone(),
            payload_blake3,
            confirmation_id: confirmation_id.to_owned(),
            confirmed_at,
        })
    }
}

/// Trusted owner review context. A reviewer role is never read from the event
/// body. This initial bridge supports authenticated owners only.
#[derive(Debug, Clone)]
pub struct AuthenticatedReviewer {
    owner_space: String,
    subject: String,
    device_id: String,
    auth_context_id: String,
    decision_id: String,
}

impl AuthenticatedReviewer {
    /// Adapter-only constructor after checking the reviewer's authenticated
    /// owner role and binding it to the current device/session.
    pub(crate) fn from_authenticated_owner(
        requester: &acl::Requester,
        device_id: &str,
        auth_context_id: &str,
        decision_id: &str,
    ) -> Result<Self, String> {
        if !requester.authenticated
            || !requester.owner
            || !valid_token(&requester.space, 64)
            || !valid_token(&requester.subject, 128)
            || !valid_token(device_id, 128)
            || !valid_token(auth_context_id, 192)
            || !valid_token(decision_id, 192)
        {
            return Err("authenticated owner reviewer context required".into());
        }
        Ok(Self {
            owner_space: requester.space.clone(),
            subject: requester.subject.clone(),
            device_id: device_id.to_owned(),
            auth_context_id: auth_context_id.to_owned(),
            decision_id: decision_id.to_owned(),
        })
    }
}

/// Untrusted correction payload. Every field is part of the idempotency digest;
/// unknown fields (including `explicit_confirmation`, `reviewer`, or `category`)
/// are rejected rather than interpreted as authority or labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrectionSubmission {
    pub schema: String,
    pub idempotency_key: String,
    pub target: EvidenceRef,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    pub corrected_content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrectionRecord {
    pub schema: String,
    pub event_id: String,
    pub payload_blake3: String,
    pub idempotency_key_blake3: String,
    pub owner_space: String,
    pub owner_subject: String,
    pub owner_device_id: String,
    pub owner_auth_context_id: String,
    pub confirmation_id: String,
    pub confirmed_at: i64,
    pub target: EvidenceRef,
    pub evidence: Vec<EvidenceRef>,
    pub corrected_content: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    Pending,
    ProposalRequested,
    ProposalStaged,
    ProposalNoop,
    Retracted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    pub schema: String,
    pub event_id: String,
    pub sequence: u8,
    pub from: ReviewState,
    pub to: ReviewState,
    pub action_digest: String,
    pub actor: String,
    pub actor_device_id: String,
    pub auth_context_id: String,
    pub at: i64,
    #[serde(default)]
    pub proposal_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmissionResult {
    pub record: CorrectionRecord,
    pub duplicate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalHandoff {
    pub event_id: String,
    pub proposal_id: String,
    pub proposal_state: String,
    pub duplicate: bool,
}

fn event_key(owner: &str, event_id: &str) -> Vec<u8> {
    format!("event/{owner}/{event_id}").into_bytes()
}

fn transition_prefix(owner: &str, event_id: &str) -> Vec<u8> {
    format!("transition/{owner}/{event_id}/").into_bytes()
}

fn transition_key(owner: &str, event_id: &str, sequence: u8) -> Vec<u8> {
    format!("transition/{owner}/{event_id}/{sequence:03}").into_bytes()
}

fn transition_allowed(from: ReviewState, to: ReviewState) -> bool {
    matches!(
        (from, to),
        (ReviewState::Pending, ReviewState::ProposalRequested)
            | (ReviewState::Pending, ReviewState::Retracted)
            | (ReviewState::ProposalRequested, ReviewState::ProposalStaged)
            | (ReviewState::ProposalRequested, ReviewState::ProposalNoop)
    )
}

fn payload_digest(submission: &CorrectionSubmission) -> Result<(String, String), String> {
    let idempotency_key_blake3 = hash_hex(submission.idempotency_key.as_bytes());
    let canonical = serde_json::to_vec(&json!({
        "schema": submission.schema,
        "idempotency_key_blake3": idempotency_key_blake3,
        "target": submission.target,
        "evidence": submission.evidence,
        "corrected_content": submission.corrected_content,
    }))
    .map_err(|e| e.to_string())?;
    Ok((hash_hex(&canonical), idempotency_key_blake3))
}

fn record_integrity(record: &CorrectionRecord) -> bool {
    if record.schema != "augmem.correction-record/1"
        || record.event_id.len() != 35
        || record.payload_blake3.len() != 64
        || record.idempotency_key_blake3.len() != 64
    {
        return false;
    }
    let Ok(canonical) = serde_json::to_vec(&json!({
        "schema": EVENT_SCHEMA,
        "idempotency_key_blake3": record.idempotency_key_blake3,
        "target": record.target,
        "evidence": record.evidence,
        "corrected_content": record.corrected_content,
    })) else {
        return false;
    };
    hash_hex(&canonical) == record.payload_blake3
        && record.event_id
            == format!(
                "cr-{}",
                &hash_hex(
                    format!(
                        "{}|{}",
                        owner_digest(&record.owner_space, &record.owner_subject),
                        record.idempotency_key_blake3
                    )
                    .as_bytes()
                )[..32]
            )
}

fn validate_submission(value: &CorrectionSubmission) -> Result<(), String> {
    if value.schema != EVENT_SCHEMA {
        return Err("unsupported correction schema".into());
    }
    if !valid_token(&value.idempotency_key, 192) {
        return Err("invalid correction idempotency key".into());
    }
    if value.corrected_content.trim().is_empty() || value.corrected_content.len() > MAX_CONTENT {
        return Err("corrected content must be 1..60000 bytes".into());
    }
    if value.target.namespace != value.target.scope.namespace {
        return Err("target namespace and source scope disagree".into());
    }
    if value.evidence.len() > MAX_REFERENCES {
        return Err("too many correction evidence references".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    for reference in std::iter::once(&value.target).chain(value.evidence.iter()) {
        if reference.id == 0 || !ids.insert(reference.id) {
            return Err("correction references must have unique positive IDs".into());
        }
        if reference.namespace != value.target.namespace
            || reference.scope != value.target.scope
            || reference.scope.namespace != value.target.scope.namespace
        {
            return Err("correction references must share the target's exact scope".into());
        }
        if reference.content_blake3.len() != 64
            || !reference
                .content_blake3
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("invalid evidence content hash".into());
        }
    }
    Ok(())
}

fn validate_sources(
    validator: &super::knowledge_io::NativeSourceValidator<'_>,
    submission: &CorrectionSubmission,
    owner_space: &str,
    at: i64,
) -> Result<(), String> {
    if at < 0 || submission.target.scope.owner_space != owner_space {
        return Err("correction target is outside the authenticated owner's scope".into());
    }
    for source in std::iter::once(&submission.target).chain(submission.evidence.iter()) {
        let node = validator
            .store
            .get_node(source.id)
            .map_err(|_| "correction source is unavailable or changed".to_owned())?
            .ok_or_else(|| "correction source is unavailable or changed".to_owned())?;
        if node.id != source.id || node.is_chunk() {
            return Err("correction sources must be exact non-chunk records".into());
        }
        let checked = validator
            .validate(source, at)
            .map_err(|_| "correction source is unavailable or changed".to_owned())?;
        if checked.source != *source
            || checked.state != SourceState::Live
            || checked.valid_from > at
            || checked
                .valid_to
                .is_some_and(|end| at >= end || end <= checked.valid_from)
        {
            return Err("correction source is stale, retracted, or mismatched".into());
        }
    }
    Ok(())
}

fn latest_transitions(
    store: &Store,
    owner: &str,
    event_id: &str,
) -> Result<Vec<Transition>, String> {
    let prefix = transition_prefix(owner, event_id);
    let mut out = Vec::new();
    let mut corrupt = false;
    store
        .for_each_raw_strict(TABLE, &mut |key, value| {
            if key.starts_with(&prefix) {
                match serde_json::from_slice::<Transition>(value) {
                    Ok(transition)
                        if key == transition_key(owner, event_id, transition.sequence) =>
                    {
                        out.push(transition)
                    }
                    _ => corrupt = true,
                }
            }
            true
        })
        .map_err(|e| e.to_string())?;
    if corrupt {
        return Err("corrupt correction review transition".into());
    }
    out.sort_by_key(|t| t.sequence);
    if out.len() > MAX_TRANSITIONS {
        return Err("correction event transition limit exceeded".into());
    }
    for (index, transition) in out.iter().enumerate() {
        if transition.schema != "augmem.correction-transition/1"
            || transition.event_id != event_id
            || transition.sequence as usize != index + 1
            || transition.action_digest.len() != 64
            || (index > 0 && out[index - 1].to != transition.from)
            || !transition_allowed(transition.from, transition.to)
        {
            return Err("correction review transition chain is invalid".into());
        }
    }
    Ok(out)
}

fn state_of(transitions: &[Transition]) -> ReviewState {
    transitions
        .last()
        .map(|t| t.to)
        .unwrap_or(ReviewState::Pending)
}

fn find_action<'a>(
    transitions: &'a [Transition],
    action_digest: &str,
    to: ReviewState,
) -> Option<&'a Transition> {
    transitions
        .iter()
        .find(|t| t.to == to && t.action_digest == action_digest)
}

fn append_transition(
    store: &mut Store,
    owner_hash: &str,
    event_id: &str,
    transitions: &[Transition],
    from: ReviewState,
    to: ReviewState,
    action_digest: String,
    actor: &str,
    device: &str,
    auth_context: &str,
    at: i64,
    proposal_id: Option<String>,
) -> Result<Transition, String> {
    if at < 0
        || state_of(transitions) != from
        || transitions.len() >= MAX_TRANSITIONS
        || !transition_allowed(from, to)
        || action_digest.len() != 64
    {
        return Err("correction event is not in the expected review state".into());
    }
    let transition = Transition {
        schema: "augmem.correction-transition/1".into(),
        event_id: event_id.into(),
        sequence: (transitions.len() + 1) as u8,
        from,
        to,
        action_digest,
        actor: actor.into(),
        actor_device_id: device.into(),
        auth_context_id: auth_context.into(),
        at,
        proposal_id,
    };
    let key = transition_key(owner_hash, event_id, transition.sequence);
    if store
        .get_raw_strict(TABLE, &key)
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Err("correction transition sequence already exists".into());
    }
    let bytes = serde_json::to_vec(&transition).map_err(|e| e.to_string())?;
    store.ensure_table(TABLE).map_err(|e| e.to_string())?;
    let result = store
        .put_raw(TABLE, &key, &bytes)
        .map_err(|e| e.to_string())
        .and_then(|_| store.commit_delta(MAX_DELTA).map_err(|e| e.to_string()));
    if let Err(error) = result {
        let _ = store.discard_staged();
        return Err(error);
    }
    Ok(transition)
}

fn load_owner_record(
    store: &Store,
    owner: &AuthenticatedOwner,
    event_id: &str,
) -> Result<CorrectionRecord, String> {
    let owner_hash = owner_digest(&owner.owner_space, &owner.subject);
    if !valid_token(event_id, 80) || !event_id.starts_with("cr-") {
        return Err("invalid correction event ID".into());
    }
    let key = event_key(&owner_hash, event_id);
    let raw = store
        .get_raw_strict(TABLE, &key)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "correction event not found".to_owned())?;
    let record: CorrectionRecord =
        serde_json::from_slice(&raw).map_err(|_| "correction event is corrupt".to_owned())?;
    if record.owner_space != owner.owner_space
        || record.owner_subject != owner.subject
        || record.event_id != event_id
        || !record_integrity(&record)
    {
        return Err("correction event is unavailable to this owner".into());
    }
    Ok(record)
}

/// Validate and durably append one owner-private correction. Replaying the same
/// idempotency key and exact payload returns the original receipt; changing any
/// payload field under that key is a conflict.
pub fn submit(
    store: &Arc<Mutex<Store>>,
    owner: &AuthenticatedOwner,
    confirmation: &ExplicitConfirmation,
    submission: CorrectionSubmission,
    now: i64,
) -> Result<SubmissionResult, String> {
    validate_submission(&submission)?;
    let (payload_blake3, idempotency_key_blake3) = payload_digest(&submission)?;
    if confirmation.owner_space != owner.owner_space
        || confirmation.subject != owner.subject
        || confirmation.device_id != owner.device_id
        || confirmation.payload_blake3 != payload_blake3
        || confirmation.confirmed_at > now
        || now < 0
    {
        return Err(
            "confirmation is not bound to this authenticated owner/device/submission".into(),
        );
    }
    let owner_hash = owner_digest(&owner.owner_space, &owner.subject);
    let event_id = format!(
        "cr-{}",
        &hash_hex(format!("{}|{}", owner_hash, idempotency_key_blake3).as_bytes())[..32]
    );
    let key = event_key(&owner_hash, &event_id);
    let mut guard = store
        .lock()
        .map_err(|_| "correction store lock poisoned".to_owned())?;
    guard.refresh().map_err(|e| e.to_string())?;
    let source_validator = super::knowledge_io::NativeSourceValidator {
        store: &guard,
        requester: &owner.requester,
    };
    validate_sources(&source_validator, &submission, &owner.owner_space, now)?;
    if let Some(raw) = guard
        .get_raw_strict(TABLE, &key)
        .map_err(|e| e.to_string())?
    {
        let existing: CorrectionRecord =
            serde_json::from_slice(&raw).map_err(|_| "correction record is corrupt".to_owned())?;
        if !record_integrity(&existing)
            || existing.payload_blake3 != payload_blake3
            || existing.owner_subject != owner.subject
        {
            return Err("idempotency key conflicts with a different correction payload".into());
        }
        return Ok(SubmissionResult {
            record: existing,
            duplicate: true,
        });
    }
    let record = CorrectionRecord {
        schema: "augmem.correction-record/1".into(),
        event_id: event_id.clone(),
        payload_blake3,
        idempotency_key_blake3,
        owner_space: owner.owner_space.clone(),
        owner_subject: owner.subject.clone(),
        owner_device_id: owner.device_id.clone(),
        owner_auth_context_id: owner.auth_context_id.clone(),
        confirmation_id: confirmation.confirmation_id.clone(),
        confirmed_at: confirmation.confirmed_at,
        target: submission.target.clone(),
        evidence: submission.evidence.clone(),
        corrected_content: submission.corrected_content.clone(),
        created_at: now,
    };
    let bytes = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
    let result = (|| {
        guard.ensure_table(TABLE).map_err(|e| e.to_string())?;
        guard
            .put_raw(TABLE, &key, &bytes)
            .map_err(|e| e.to_string())?;
        guard.commit_delta(MAX_DELTA).map_err(|e| e.to_string())
    })();
    if let Err(error) = result {
        let _ = guard.discard_staged();
        return Err(error);
    }
    Ok(SubmissionResult {
        record,
        duplicate: false,
    })
}

/// Other owners do not receive an existence oracle for the event because the storage key includes a
/// digest of the trusted owner space.
pub fn get_private(
    store: &Arc<Mutex<Store>>,
    owner: &AuthenticatedOwner,
    event_id: &str,
) -> Result<(CorrectionRecord, ReviewState), String> {
    let guard = store
        .lock()
        .map_err(|_| "correction store lock poisoned".to_owned())?;
    guard.refresh().map_err(|e| e.to_string())?;
    let record = load_owner_record(&guard, owner, event_id)?;
    let transitions = latest_transitions(
        &guard,
        &owner_digest(&owner.owner_space, &owner.subject),
        event_id,
    )?;
    Ok((record, state_of(&transitions)))
}

/// Append a durable owner retraction. The original payload remains intact.
pub fn retract(
    store: &Arc<Mutex<Store>>,
    owner: &AuthenticatedOwner,
    event_id: &str,
    retraction_id: &str,
    at: i64,
) -> Result<Transition, String> {
    let _flow = PROPOSAL_FLOW_LOCK
        .lock()
        .map_err(|_| "correction proposal flow lock poisoned".to_owned())?;
    if !valid_token(retraction_id, 192) || at < 0 {
        return Err("invalid retraction context".into());
    }
    let owner_hash = owner_digest(&owner.owner_space, &owner.subject);
    let mut guard = store
        .lock()
        .map_err(|_| "correction store lock poisoned".to_owned())?;
    guard.refresh().map_err(|e| e.to_string())?;
    let record = load_owner_record(&guard, owner, event_id)?;
    let transitions = latest_transitions(&guard, &owner_hash, event_id)?;
    let current = state_of(&transitions);
    if current != ReviewState::Pending {
        return Err(
            "a correction with a proposal request cannot be retracted; resume or review its plan"
                .into(),
        );
    }
    let digest = hash_hex(
        format!(
            "retract|{}|{}|{}",
            record.payload_blake3, owner.auth_context_id, retraction_id
        )
        .as_bytes(),
    );
    if let Some(existing) = find_action(&transitions, &digest, ReviewState::Retracted) {
        return Ok(existing.clone());
    }
    append_transition(
        &mut guard,
        &owner_hash,
        event_id,
        &transitions,
        ReviewState::Pending,
        ReviewState::Retracted,
        digest,
        &owner.subject,
        &owner.device_id,
        &owner.auth_context_id,
        at,
        None,
    )
}

/// Revalidate source provenance and stage a normal pending engine proposal.
/// The review identity/action ID comes only from authenticated trusted context.
/// A `proposal_requested` transition is committed first so a crash can safely
/// resume the deterministic `propose_at` call. A process-wide flow lock
/// serializes proposal staging and owner retraction; the planning callback
/// revalidates sources under the same store lock used to construct the plan.
pub fn stage_reviewed_proposal(
    store: &Arc<Mutex<Store>>,
    reviewer: &AuthenticatedReviewer,
    event_id: &str,
    now: i64,
) -> Result<ProposalHandoff, String> {
    let _flow = PROPOSAL_FLOW_LOCK
        .lock()
        .map_err(|_| "correction proposal flow lock poisoned".to_owned())?;
    if now < 0 {
        return Err("invalid proposal timestamp".into());
    }
    let owner_hash = owner_digest(&reviewer.owner_space, &reviewer.subject);
    let mut guard = store
        .lock()
        .map_err(|_| "correction store lock poisoned".to_owned())?;
    guard.refresh().map_err(|e| e.to_string())?;
    let record = load_owner_record_for_reviewer(&guard, reviewer, event_id)?;
    let transitions = latest_transitions(&guard, &owner_hash, event_id)?;
    let action_digest = hash_hex(
        format!(
            "stage-proposal|{}|{}|{}|{}",
            record.payload_blake3, reviewer.subject, reviewer.auth_context_id, reviewer.decision_id
        )
        .as_bytes(),
    );
    if let Some(existing) = find_action(&transitions, &action_digest, ReviewState::ProposalStaged) {
        return Ok(ProposalHandoff {
            event_id: event_id.into(),
            proposal_id: existing.proposal_id.clone().unwrap_or_default(),
            proposal_state: "pending".into(),
            duplicate: true,
        });
    }
    if let Some(existing) = find_action(&transitions, &action_digest, ReviewState::ProposalNoop) {
        return Ok(ProposalHandoff {
            event_id: event_id.into(),
            proposal_id: existing.proposal_id.clone().unwrap_or_default(),
            proposal_state: "noop".into(),
            duplicate: true,
        });
    }
    let current = state_of(&transitions);
    let request = CorrectionSubmission {
        schema: EVENT_SCHEMA.into(),
        idempotency_key: "revalidation".into(),
        target: record.target.clone(),
        evidence: record.evidence.clone(),
        corrected_content: record.corrected_content.clone(),
    };
    let preflight_requester = acl::Requester {
        space: reviewer.owner_space.clone(),
        subject: reviewer.subject.clone(),
        owner: true,
        org: None,
        authenticated: true,
    };
    if current == ReviewState::Pending || current == ReviewState::ProposalRequested {
        // Revalidate every source at the moment the owner asks for a proposal
        // and whenever a prior request is resumed after interruption.
        let validator = super::knowledge_io::NativeSourceValidator {
            store: &guard,
            requester: &preflight_requester,
        };
        validate_sources(&validator, &request, &reviewer.owner_space, now)?;
    }
    if current == ReviewState::Pending {
        let _requested = append_transition(
            &mut guard,
            &owner_hash,
            event_id,
            &transitions,
            ReviewState::Pending,
            ReviewState::ProposalRequested,
            action_digest.clone(),
            &reviewer.subject,
            &reviewer.device_id,
            &reviewer.auth_context_id,
            now,
            None,
        )?;
    } else if current == ReviewState::ProposalRequested {
        let original = transitions
            .last()
            .ok_or_else(|| "correction proposal request has no audit transition".to_owned())?;
        if original.action_digest != action_digest {
            return Err("a different reviewer action already requested this proposal".into());
        }
    } else {
        return Err("correction proposal request has an invalid state".into());
    }
    drop(guard);

    let mut candidate_ids = vec![record.target.id];
    candidate_ids.extend(record.evidence.iter().map(|r| r.id));
    candidate_ids.sort_unstable();
    candidate_ids.dedup();
    // Preserve the original owner identity for the existing signed-plan
    // self-approval guard. The event<->plan linkage remains in this ledger.
    let proposer = record.owner_subject.clone();
    if proposer.len() > 128 {
        return Err("reviewer identity is too long for proposal attribution".into());
    }
    let proposal_body = json!({
        "namespace": record.target.namespace,
        "content": record.corrected_content,
        "title": "Owner-reviewed correction pending normal proposal approval",
        "proposer": proposer,
        "supersedes": record.target.id,
        "candidate_ids": candidate_ids,
        "auto_apply": false
    });
    let expected_action = action_digest.clone();
    let (status, response) = propose::propose_at_checked(
        store,
        proposal_body.to_string().as_bytes(),
        &[],
        now,
        |planning_store| {
            let validator = super::knowledge_io::NativeSourceValidator {
                store: planning_store,
                requester: &preflight_requester,
            };
            validate_sources(&validator, &request, &reviewer.owner_space, now)?;
            let latest = latest_transitions(planning_store, &owner_hash, event_id)?;
            let requested = latest
                .last()
                .filter(|t| t.to == ReviewState::ProposalRequested)
                .ok_or_else(|| "correction proposal request was withdrawn".to_owned())?;
            if requested.action_digest != expected_action {
                return Err("correction proposal request belongs to another review action".into());
            }
            Ok(())
        },
    );
    if status != 200 {
        return Err(format!(
            "existing proposal path refused correction: status {status}"
        ));
    }
    let proposal_id = response
        .get("plan")
        .and_then(|p| p.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| "existing proposal path returned no plan ID".to_owned())?
        .to_owned();
    let proposal_state = response
        .get("plan")
        .and_then(|p| p.get("state"))
        .and_then(Value::as_str)
        .ok_or_else(|| "existing proposal path returned no plan state".to_owned())?
        .to_owned();
    if proposal_state != "pending" && proposal_state != "noop" {
        return Err("existing proposal path returned an unexpected plan state".into());
    }
    // propose_at does not persist no-op plans. The review transition records
    // the result but must not present that transient ID as a durable plan.
    let durable_proposal_id = (proposal_state == "pending").then_some(proposal_id.clone());

    let mut guard = store
        .lock()
        .map_err(|_| "correction store lock poisoned".to_owned())?;
    guard.refresh().map_err(|e| e.to_string())?;
    let _ = load_owner_record_for_reviewer(&guard, reviewer, event_id)?;
    let transitions = latest_transitions(&guard, &owner_hash, event_id)?;
    let final_state = if proposal_state == "pending" {
        ReviewState::ProposalStaged
    } else {
        ReviewState::ProposalNoop
    };
    if let Some(existing) = find_action(&transitions, &action_digest, final_state) {
        return Ok(ProposalHandoff {
            event_id: event_id.into(),
            proposal_id: existing.proposal_id.clone().unwrap_or_default(),
            proposal_state,
            duplicate: true,
        });
    }
    let transition = append_transition(
        &mut guard,
        &owner_hash,
        event_id,
        &transitions,
        ReviewState::ProposalRequested,
        final_state,
        action_digest,
        &reviewer.subject,
        &reviewer.device_id,
        &reviewer.auth_context_id,
        now,
        durable_proposal_id.clone(),
    )?;
    Ok(ProposalHandoff {
        event_id: event_id.into(),
        proposal_id: durable_proposal_id.unwrap_or_default(),
        proposal_state,
        duplicate: transition.sequence > 2,
    })
}

fn load_owner_record_for_reviewer(
    store: &Store,
    reviewer: &AuthenticatedReviewer,
    event_id: &str,
) -> Result<CorrectionRecord, String> {
    let owner_hash = owner_digest(&reviewer.owner_space, &reviewer.subject);
    let key = event_key(&owner_hash, event_id);
    let raw = store
        .get_raw_strict(TABLE, &key)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "correction event not found".to_owned())?;
    let record: CorrectionRecord =
        serde_json::from_slice(&raw).map_err(|_| "correction event is corrupt".to_owned())?;
    if record.owner_space != reviewer.owner_space
        || record.owner_subject != reviewer.subject
        || record.event_id != event_id
        || !record_integrity(&record)
    {
        return Err("correction event unavailable to this reviewer".into());
    }
    Ok(record)
}

/// Durable owner event inventory, bounded to avoid turning the private side
/// table into an unbounded response. Caller only receives its own rows.
pub fn list_private(
    store: &Arc<Mutex<Store>>,
    owner: &AuthenticatedOwner,
    limit: usize,
) -> Result<Vec<(CorrectionRecord, ReviewState)>, String> {
    if limit == 0 || limit > 100 {
        return Err("correction list limit must be 1..100".into());
    }
    let owner_hash = owner_digest(&owner.owner_space, &owner.subject);
    let prefix = format!("event/{owner_hash}/").into_bytes();
    let guard = store
        .lock()
        .map_err(|_| "correction store lock poisoned".to_owned())?;
    guard.refresh().map_err(|e| e.to_string())?;
    let mut records = Vec::new();
    let mut corrupt = false;
    guard
        .for_each_raw_strict(TABLE, &mut |key, value| {
            if key.starts_with(&prefix) && records.len() <= limit {
                match serde_json::from_slice::<CorrectionRecord>(value) {
                    Ok(record)
                        if record_integrity(&record)
                            && record.owner_space == owner.owner_space
                            && record.owner_subject == owner.subject =>
                    {
                        records.push(record)
                    }
                    Err(_) => corrupt = true,
                    _ => corrupt = true,
                }
            }
            true
        })
        .map_err(|e| e.to_string())?;
    if corrupt {
        return Err("corrupt correction event row".into());
    }
    if records.len() > limit {
        return Err(
            "correction list exceeds requested page; use a smaller retention policy".into(),
        );
    }
    records.sort_by(|a, b| (b.created_at, &b.event_id).cmp(&(a.created_at, &a.event_id)));
    let mut out = Vec::with_capacity(records.len());
    for record in records {
        let transitions = latest_transitions(&guard, &owner_hash, &record.event_id)?;
        out.push((record, state_of(&transitions)));
    }
    Ok(out)
}

#[cfg(test)]
#[path = "correction_review_tests.rs"]
mod tests;

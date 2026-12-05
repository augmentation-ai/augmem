use super::*;
use crate::{
    node::{Class, Node, State},
    scoped,
    store::Store,
};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

fn fixture(tag: &str) -> (Arc<Mutex<Store>>, PathBuf, EvidenceRef) {
    let dir = std::env::temp_dir().join(format!(
        "v3-correction-review-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut store = Store::open_native(&dir).unwrap();
    let node = Node::new(
        71,
        "fixture source",
        "The sample object is red.",
        "project/fixture",
        Class::Memory,
        "agent:fixture",
        100,
    );
    let scope = scoped::scope_key(&node);
    let evidence = EvidenceRef {
        id: node.id,
        namespace: node.namespace.clone(),
        scope: super::super::knowledge::KnowledgeScope {
            namespace: scope.namespace,
            organization: scope.organization,
            owner_space: scope.owner_space,
            acl_read: scope.acl_read,
            acl_write: scope.acl_write,
        },
        content_blake3: blake3::hash(node.content.as_bytes()).to_hex().to_string(),
    };
    store.put_node(&node).unwrap();
    store.commit().unwrap();
    (Arc::new(Mutex::new(store)), dir, evidence)
}

fn requester(space: &str, subject: &str) -> acl::Requester {
    acl::Requester::parse_header(&format!("space={space};sub={subject};role=owner")).unwrap()
}

fn make_owner(space: &str, subject: &str, auth: &str, device: &str) -> AuthenticatedOwner {
    AuthenticatedOwner::from_authenticated_owner(&requester(space, subject), device, auth).unwrap()
}

fn confirmation(
    owner: &AuthenticatedOwner,
    id: &str,
    submission: &CorrectionSubmission,
) -> ExplicitConfirmation {
    ExplicitConfirmation::after_authenticated_confirmation(owner, id, submission, 200).unwrap()
}

fn reviewer(
    space: &str,
    subject: &str,
    auth: &str,
    device: &str,
    decision: &str,
) -> AuthenticatedReviewer {
    AuthenticatedReviewer::from_authenticated_owner(
        &requester(space, subject),
        device,
        auth,
        decision,
    )
    .unwrap()
}

fn submission(target: EvidenceRef) -> CorrectionSubmission {
    CorrectionSubmission {
        schema: EVENT_SCHEMA.into(),
        idempotency_key: "idem-001".into(),
        target,
        evidence: Vec::new(),
        corrected_content: "The sample object is blue.".into(),
    }
}

fn submit_fixture(
    store: &Arc<Mutex<Store>>,
    evidence: EvidenceRef,
) -> (AuthenticatedOwner, CorrectionRecord) {
    let owner = make_owner("owner", "user:alice", "auth-submit-1", "device-a");
    let payload = submission(evidence);
    let result = submit(
        store,
        &owner,
        &confirmation(&owner, "confirm-001", &payload),
        payload,
        220,
    )
    .unwrap();
    assert!(!result.duplicate);
    (owner, result.record)
}

#[test]
fn private_submission_is_idempotent_payload_bound_and_owner_scoped() {
    let (store, _dir, evidence) = fixture("idempotency");
    let (owner, first) = submit_fixture(&store, evidence.clone());
    let replay_payload = submission(evidence.clone());
    let replay = submit(
        &store,
        &owner,
        &confirmation(&owner, "confirm-002", &replay_payload),
        replay_payload,
        230,
    )
    .unwrap();
    assert!(replay.duplicate);
    assert_eq!(replay.record.event_id, first.event_id);
    let mut altered = submission(evidence.clone());
    altered.corrected_content = "The sample object is green.".into();
    let stale_confirmation = confirmation(&owner, "confirm-003", &submission(first.target.clone()));
    assert!(
        submit(&store, &owner, &stale_confirmation, altered.clone(), 240)
            .unwrap_err()
            .contains("not bound to this authenticated owner/device/submission")
    );
    let changed_confirmation = confirmation(&owner, "confirm-004", &altered);
    assert!(submit(&store, &owner, &changed_confirmation, altered, 240)
        .unwrap_err()
        .contains("idempotency key conflicts"));

    let (record, state) = get_private(&store, &owner, &first.event_id).unwrap();
    assert_eq!(record.corrected_content, "The sample object is blue.");
    assert_eq!(state, ReviewState::Pending);
    let stranger = make_owner("owner", "user:bob", "auth-other", "device-b");
    assert!(get_private(&store, &stranger, &first.event_id).is_err());
    assert!(list_private(&store, &stranger, 10).unwrap().is_empty());
    let bob_payload = submission(evidence);
    let bob_same_key = submit(
        &store,
        &stranger,
        &confirmation(&stranger, "confirm-bob", &bob_payload),
        bob_payload,
        240,
    )
    .unwrap();
    assert_ne!(bob_same_key.record.event_id, first.event_id);
    assert_eq!(list_private(&store, &owner, 10).unwrap().len(), 1);
    assert_eq!(list_private(&store, &stranger, 10).unwrap().len(), 1);
    let bob_reviewer = reviewer(
        "owner",
        "user:bob",
        "auth-bob-review",
        "device-b",
        "decision-bob",
    );
    assert!(stage_reviewed_proposal(&store, &bob_reviewer, &first.event_id, 250).is_err());
    assert_eq!(
        get_private(&store, &owner, &first.event_id).unwrap().1,
        ReviewState::Pending
    );
}

#[test]
fn serialized_confirmation_and_reviewer_claims_are_rejected_as_unknown_fields() {
    let (_, _dir, evidence) = fixture("untrusted-claims");
    let mut value = serde_json::to_value(submission(evidence)).unwrap();
    value["explicit_confirmation"] = serde_json::json!(true);
    value["reviewer"] = serde_json::json!("user:alice");
    value["agent_reported_category"] = serde_json::json!("verified");
    assert!(serde_json::from_value::<CorrectionSubmission>(value).is_err());
    let member = acl::Requester::parse_header("space=owner;sub=user:alice;role=member").unwrap();
    assert!(AuthenticatedOwner::from_authenticated_owner(&member, "device-a", "auth").is_err());
    assert!(AuthenticatedReviewer::from_authenticated_owner(
        &member, "device-a", "auth", "decision"
    )
    .is_err());
}

#[test]
fn cross_scope_and_stale_source_evidence_are_refused() {
    let (store, _dir, evidence) = fixture("scope");
    let (owner, _) = submit_fixture(&store, evidence.clone());

    let mut cross_scope = submission(evidence.clone());
    cross_scope.evidence.push(EvidenceRef {
        id: 72,
        namespace: evidence.namespace.clone(),
        scope: super::super::knowledge::KnowledgeScope {
            owner_space: "other".into(),
            ..evidence.scope.clone()
        },
        content_blake3: evidence.content_blake3.clone(),
    });
    cross_scope.idempotency_key = "cross-scope".into();
    let cross_scope_confirmation = confirmation(&owner, "confirm-cross", &cross_scope);
    assert!(
        submit(&store, &owner, &cross_scope_confirmation, cross_scope, 240)
            .unwrap_err()
            .contains("exact scope")
    );

    let mut wrong_hash = submission(evidence.clone());
    wrong_hash.idempotency_key = "wrong-source-hash".into();
    wrong_hash.target.content_blake3 = "0".repeat(64);
    let wrong_hash_confirmation = confirmation(&owner, "confirm-wrong-hash", &wrong_hash);
    assert!(
        submit(&store, &owner, &wrong_hash_confirmation, wrong_hash, 240)
            .unwrap_err()
            .contains("source is unavailable or changed")
    );

    let mut guard = store.lock().unwrap();
    let mut node = guard.get_node(evidence.id).unwrap().unwrap();
    node.valid_to = Some(230);
    guard.put_node(&node).unwrap();
    guard.commit().unwrap();
    drop(guard);
    let mut stale = submission(evidence);
    stale.idempotency_key = "stale-source".into();
    let stale_confirmation = confirmation(&owner, "confirm-stale", &stale);
    assert!(submit(&store, &owner, &stale_confirmation, stale, 240)
        .unwrap_err()
        .contains("stale, retracted, or mismatched"));
}

#[test]
fn chunk_sources_are_not_silently_promoted_to_parent_proposals() {
    let (store, _dir, parent_ref) = fixture("chunk-target");
    let mut chunk = Node::new(
        72,
        "fixture chunk",
        "A chunk of the sample object source.",
        "project/fixture",
        Class::Memory,
        "agent:fixture",
        110,
    );
    chunk.parent = Some(parent_ref.id);
    let scope = scoped::scope_key(&chunk);
    let chunk_ref = EvidenceRef {
        id: chunk.id,
        namespace: chunk.namespace.clone(),
        scope: super::super::knowledge::KnowledgeScope {
            namespace: scope.namespace,
            organization: scope.organization,
            owner_space: scope.owner_space,
            acl_read: scope.acl_read,
            acl_write: scope.acl_write,
        },
        content_blake3: blake3::hash(chunk.content.as_bytes()).to_hex().to_string(),
    };
    {
        let mut guard = store.lock().unwrap();
        guard.put_node(&chunk).unwrap();
        guard.commit().unwrap();
    }
    let owner = make_owner("owner", "user:alice", "auth-chunk", "device-a");
    let payload = submission(chunk_ref);
    let confirm = confirmation(&owner, "confirm-chunk", &payload);
    assert!(submit(&store, &owner, &confirm, payload, 220)
        .unwrap_err()
        .contains("exact non-chunk records"));
    assert!(list_private(&store, &owner, 10).unwrap().is_empty());
}

#[test]
fn checked_native_source_precondition_refuses_changed_evidence_without_plan() {
    let (store, _dir, evidence) = fixture("checked-source-precondition");
    let owner = make_owner("owner", "user:alice", "auth-preflight", "device-a");
    let request = submission(evidence);
    let before = store.lock().unwrap().node_row_count();
    {
        let mut guard = store.lock().unwrap();
        let mut changed = guard.get_node(71).unwrap().unwrap();
        changed.content = "The sample object is green.".into();
        guard.put_node(&changed).unwrap();
        guard.commit().unwrap();
    }
    let body = serde_json::json!({
        "namespace": "project/fixture",
        "content": request.corrected_content.clone(),
        "proposer": owner.subject.clone(),
        "supersedes": request.target.id,
        "candidate_ids": [request.target.id],
        "auto_apply": false
    });
    let (status, response) = crate::propose::propose_at_checked(
        &store,
        body.to_string().as_bytes(),
        &[],
        230,
        |planning_store| {
            let validator = super::super::knowledge_io::NativeSourceValidator {
                store: planning_store,
                requester: &owner.requester,
            };
            validate_sources(&validator, &request, &owner.owner_space, 230)
        },
    );
    assert_eq!(status, 409, "{response}");
    assert_eq!(crate::propose::list(&store, "/propose/plans").1["count"], 0);
    assert_eq!(store.lock().unwrap().node_row_count(), before);
}

#[test]
fn source_retracted_after_intake_cannot_be_staged_for_proposal() {
    let (store, _dir, evidence) = fixture("retracted-source");
    let (owner, record) = submit_fixture(&store, evidence);
    {
        let mut guard = store.lock().unwrap();
        let mut node = guard.get_node(71).unwrap().unwrap();
        node.state = State::Retired {
            reason: "fixture retraction".into(),
        };
        guard.put_node(&node).unwrap();
        guard.commit().unwrap();
    }
    let review = reviewer(
        "owner",
        "user:alice",
        "auth-review",
        "device-a",
        "decision-retracted",
    );
    assert!(
        stage_reviewed_proposal(&store, &review, &record.event_id, 260)
            .unwrap_err()
            .contains("source is stale, retracted, or mismatched")
    );
    assert_eq!(
        get_private(&store, &owner, &record.event_id).unwrap().1,
        ReviewState::Pending
    );
    assert_eq!(crate::propose::list(&store, "/propose/plans").1["count"], 0);
}

#[test]
fn uncertain_or_slang_correction_stays_private_until_reviewer_action() {
    let (store, _dir, evidence) = fixture("uncertain-private");
    let owner = make_owner("owner", "user:alice", "auth-uncertain", "device-a");
    let mut payload = submission(evidence);
    payload.idempotency_key = "uncertain-001".into();
    payload.corrected_content =
        "Maybe this object is glorp, or perhaps it is blue; I am not certain.".into();
    let payload_confirmation = confirmation(&owner, "confirm-uncertain", &payload);
    let submitted = submit(&store, &owner, &payload_confirmation, payload, 220).unwrap();
    assert_eq!(
        get_private(&store, &owner, &submitted.record.event_id)
            .unwrap()
            .1,
        ReviewState::Pending
    );
    assert_eq!(list_private(&store, &owner, 10).unwrap().len(), 1);
    assert_eq!(
        crate::propose::list(&store, "/propose/plans").1["count"],
        0,
        "no automatic promotion or proposal is created from uncertain/slang text"
    );
}

#[test]
fn retraction_is_append_only_and_survives_native_reopen() {
    let (store, dir, evidence) = fixture("retraction");
    let (owner, record) = submit_fixture(&store, evidence);
    let transition = retract(&store, &owner, &record.event_id, "retract-001", 250).unwrap();
    assert_eq!(transition.to, ReviewState::Retracted);
    let key = event_key(
        &owner_digest(&owner.owner_space, &owner.subject),
        &record.event_id,
    );
    let bytes = store
        .lock()
        .unwrap()
        .get_raw_strict(TABLE, &key)
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<CorrectionRecord>(&bytes).unwrap(),
        record
    );
    drop(store);

    let reopened = Arc::new(Mutex::new(Store::open_native(&dir).unwrap()));
    let (persisted, state) = get_private(&reopened, &owner, &record.event_id).unwrap();
    assert_eq!(persisted, record);
    assert_eq!(state, ReviewState::Retracted);
    let review = reviewer(
        "owner",
        "user:alice",
        "auth-review",
        "device-a",
        "decision-after-retract",
    );
    assert!(stage_reviewed_proposal(&reopened, &review, &record.event_id, 260).is_err());
}

#[test]
fn trusted_review_stages_existing_pending_plan_without_mutating_nodes() {
    let (store, _dir, evidence) = fixture("proposal");
    let (owner, record) = submit_fixture(&store, evidence);
    let before = store.lock().unwrap().node_row_count();
    let review = reviewer(
        "owner",
        "user:alice",
        "auth-review",
        "device-a",
        "decision-001",
    );
    let handoff = stage_reviewed_proposal(&store, &review, &record.event_id, 260).unwrap();
    assert_eq!(handoff.proposal_state, "pending");
    assert!(!handoff.duplicate);
    let repeat = stage_reviewed_proposal(&store, &review, &record.event_id, 270).unwrap();
    assert!(repeat.duplicate);
    assert_eq!(repeat.proposal_id, handoff.proposal_id);
    let guard = store.lock().unwrap();
    assert_eq!(
        guard.node_row_count(),
        before,
        "proposal bridge must not write canonical nodes"
    );
    assert_eq!(
        guard.get_node(71).unwrap().unwrap().content,
        "The sample object is red."
    );
    drop(guard);
    let plan = crate::propose::list(&store, "/propose/plans").1;
    assert_eq!(plan["count"], 1);
    assert_eq!(plan["plans"][0]["id"], handoff.proposal_id);
    assert_eq!(plan["plans"][0]["state"], "pending");
    assert_eq!(
        get_private(&store, &owner, &record.event_id).unwrap().1,
        ReviewState::ProposalStaged
    );
}

#[test]
fn noop_review_records_a_result_without_claiming_a_persisted_plan() {
    let (store, _dir, evidence) = fixture("proposal-noop");
    let owner = make_owner("owner", "user:alice", "auth-noop", "device-a");
    let mut payload = submission(evidence);
    payload.idempotency_key = "noop-001".into();
    payload.corrected_content = "The sample object is red.".into();
    let confirm = confirmation(&owner, "confirm-noop", &payload);
    let record = submit(&store, &owner, &confirm, payload, 220)
        .unwrap()
        .record;
    let review = reviewer(
        "owner",
        "user:alice",
        "auth-review-noop",
        "device-a",
        "decision-noop",
    );
    let handoff = stage_reviewed_proposal(&store, &review, &record.event_id, 260).unwrap();
    assert_eq!(handoff.proposal_state, "noop");
    assert!(handoff.proposal_id.is_empty());
    assert_eq!(crate::propose::list(&store, "/propose/plans").1["count"], 0);
    assert_eq!(
        get_private(&store, &owner, &record.event_id).unwrap().1,
        ReviewState::ProposalNoop
    );
}

#[test]
fn pending_proposal_resume_is_bound_to_the_original_review_action() {
    let (store, _dir, evidence) = fixture("proposal-resume-binding");
    let (owner, record) = submit_fixture(&store, evidence);
    let original = reviewer(
        "owner",
        "user:alice",
        "auth-review-original",
        "device-a",
        "decision-original",
    );
    let alternate = reviewer(
        "owner",
        "user:alice",
        "auth-review-alternate",
        "device-a",
        "decision-alternate",
    );
    let action_digest = hash_hex(
        format!(
            "stage-proposal|{}|{}|{}|{}",
            record.payload_blake3, original.subject, original.auth_context_id, original.decision_id
        )
        .as_bytes(),
    );
    {
        let mut guard = store.lock().unwrap();
        guard.refresh().unwrap();
        let owner_hash = owner_digest(&owner.owner_space, &owner.subject);
        let transitions = latest_transitions(&guard, &owner_hash, &record.event_id).unwrap();
        append_transition(
            &mut guard,
            &owner_hash,
            &record.event_id,
            &transitions,
            ReviewState::Pending,
            ReviewState::ProposalRequested,
            action_digest,
            &original.subject,
            &original.device_id,
            &original.auth_context_id,
            250,
            None,
        )
        .unwrap();
    }
    assert!(
        stage_reviewed_proposal(&store, &alternate, &record.event_id, 260)
            .unwrap_err()
            .contains("different reviewer action")
    );
    assert_eq!(crate::propose::list(&store, "/propose/plans").1["count"], 0);
}

#[test]
fn persisted_plan_cannot_become_orphaned_by_retracting_pending_link() {
    let (store, _dir, evidence) = fixture("proposal-persisted-before-link");
    let (owner, record) = submit_fixture(&store, evidence);
    let review = reviewer(
        "owner",
        "user:alice",
        "auth-review-crash-window",
        "device-a",
        "decision-crash-window",
    );
    let action_digest = hash_hex(
        format!(
            "stage-proposal|{}|{}|{}|{}",
            record.payload_blake3, review.subject, review.auth_context_id, review.decision_id
        )
        .as_bytes(),
    );
    let owner_hash = owner_digest(&owner.owner_space, &owner.subject);
    {
        let mut guard = store.lock().unwrap();
        guard.refresh().unwrap();
        let transitions = latest_transitions(&guard, &owner_hash, &record.event_id).unwrap();
        append_transition(
            &mut guard,
            &owner_hash,
            &record.event_id,
            &transitions,
            ReviewState::Pending,
            ReviewState::ProposalRequested,
            action_digest,
            &review.subject,
            &review.device_id,
            &review.auth_context_id,
            250,
            None,
        )
        .unwrap();
    }

    // Simulate a process interruption after propose_at persisted its plan but
    // before this bridge appended the plan-link transition.
    let (status, response) = crate::propose::propose_at(
        &store,
        serde_json::json!({
            "namespace": record.target.namespace.clone(),
            "content": record.corrected_content.clone(),
            "title": "Owner-reviewed correction pending normal proposal approval",
            "proposer": record.owner_subject.clone(),
            "supersedes": record.target.id,
            "candidate_ids": [record.target.id],
            "auto_apply": false
        })
        .to_string()
        .as_bytes(),
        &[],
        255,
    );
    assert_eq!(status, 200, "{response}");
    let persisted_plan_id = response["plan"]["id"].as_str().unwrap().to_owned();
    assert_eq!(crate::propose::list(&store, "/propose/plans").1["count"], 1);

    // The pending-request state is deliberately non-retractable: otherwise a
    // plan could remain live while its source event claims to be withdrawn.
    assert!(
        retract(&store, &owner, &record.event_id, "cancel-racing-plan", 260)
            .unwrap_err()
            .contains("cannot be retracted")
    );
    assert_eq!(
        get_private(&store, &owner, &record.event_id).unwrap().1,
        ReviewState::ProposalRequested
    );

    // Retrying with the same trusted action finds the deterministic plan and
    // durably links it instead of creating another proposal.
    let handoff = stage_reviewed_proposal(&store, &review, &record.event_id, 270).unwrap();
    assert_eq!(handoff.proposal_id, persisted_plan_id);
    assert_eq!(handoff.proposal_state, "pending");
    assert_eq!(crate::propose::list(&store, "/propose/plans").1["count"], 1);
    assert_eq!(
        get_private(&store, &owner, &record.event_id).unwrap().1,
        ReviewState::ProposalStaged
    );
}

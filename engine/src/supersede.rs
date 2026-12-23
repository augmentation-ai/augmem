//! SUPERSEDE-APPROVAL.
//!
//! Corrections ("this node is stale, THAT node is the current truth") used to
//! have exactly one writer: the internal exact-duplicate pass in sleep.rs. There
//! was no way for a person to lock the correct statement in. This module adds
//! one, as a three-step path:
//!
//!   1. `POST /supersede/propose`  durable proposal, NO node mutation.
//!   2. `POST /supersede/decide`   needs an ed25519 signature by the APPROVER
//!      key (public half in env `SUBSTRATE_APPROVER_PUBKEY`). The private half
//!      never enters this process, this profile or any bearer file: the engine
//!      can VERIFY a human decision but cannot FORGE one. Env unset = refuse.
//!   3. On approve, ONE store lock + ONE `commit_delta` carries both the old
//!      node's new state and the proposal's `applied` state, after re-checking
//!      the revisions the human signed. Crash before the commit: nothing
//!      changed, proposal still pending, replay applies. Crash after: replay
//!      answers `already_applied`.
//!
//! `POST /lock` (action lock|unlock, signed the same way) marks a node as
//! locked. A locked node is skipped by the internal duplicate pass, so it
//! cannot be superseded by automation; the only supersession path left is an
//! approved proposal. See REVIEW.md for the mutation-entry audit and limits.
//!
//! What the signature binds (so a captured token cannot be replayed onto
//! different content): proposal id, both node ids, both node REVISIONS, and
//! the decision, behind a domain-separation prefix.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

use crate::node::{Node, Reach, ReachReason, State};
use crate::store::Store;

pub const PROPOSALS: &str = "supersede_proposals";
pub const LOCKS: &str = "locked_nodes";
pub const APPROVER_ENV: &str = "SUBSTRATE_APPROVER_PUBKEY";
pub const MSG_DOMAIN: &str = "substrate-supersede-v1";
pub const LOCK_DOMAIN: &str = "substrate-lock-v1";
const MAX_BODY: usize = 65_536;
const MAX_PENDING: usize = 500;
const MAX_DELTA: usize = 50_000;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Proposal {
    pub id: String,
    pub old_id: u64,
    pub new_id: u64,
    pub old_rev: String,
    pub new_rev: String,
    pub reason: String,
    pub proposer: String,
    pub created_at: i64,
    /// pending | applied | rejected | stale
    pub state: String,
    #[serde(default)]
    pub old_locked: bool,
    #[serde(default)]
    pub decided_at: Option<i64>,
    #[serde(default)]
    pub approver: Option<String>,
    #[serde(default)]
    pub decision_token: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

pub(crate) type Reply = (u16, Value);

pub(crate) fn err(code: u16, e: &str) -> Reply {
    (code, json!({ "error": e }))
}
pub(crate) fn err_detail(code: u16, e: &str, detail: Value) -> Reply {
    (code, json!({ "error": e, "detail": detail }))
}

/// Semantic revision of a node: everything that decides what the node SAYS and
/// whether it is current. Deliberately excludes maintenance-churned fields
/// (retrieval memory, importance, topology stamps), or an unrelated sleep pass
/// would make every proposal 409.
pub fn revision(n: &Node) -> String {
    let mut v = json!([
        n.id,
        blake3::hash(n.content.as_bytes()).to_hex().to_string(),
        n.title,
        n.namespace,
        n.organization,
        n.class,
        n.state,
        n.superseded_by,
        n.valid_from,
        n.valid_to
    ]);
    // SD: owner_space + ACL lists join the revision, so an ACL edit between propose
    // and apply is caught by the optimistic-concurrency check. The default scope
    // (owner space, empty ACLs) appends nothing: its revision is byte-identical to
    // every pre-SD revision, so pending proposals on such nodes stay valid.
    if let (Some(tail), Some(a)) = (crate::scoped::scope_revision_tail(n), v.as_array_mut()) {
        a.push(tail);
    }
    if let (Some(p), Some(a)) = (&n.conversation, v.as_array_mut()) {
        a.push(json!({"conversation":p}));
    }
    blake3::hash(v.to_string().as_bytes()).to_hex().to_string()
}

pub fn decision_message(
    pid: &str,
    old_id: u64,
    new_id: u64,
    old_rev: &str,
    new_rev: &str,
    decision: &str,
) -> String {
    format!("{MSG_DOMAIN}|{pid}|{old_id}|{new_id}|{old_rev}|{new_rev}|{decision}")
}

pub fn lock_message(node_id: u64, rev: &str, action: &str) -> String {
    format!("{LOCK_DOMAIN}|{node_id}|{rev}|{action}")
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Verify `token_hex` (128 hex chars = 64-byte ed25519 signature) over `msg`
/// against `pubkey_hex` (64 hex chars). Strict verification (rejects
/// malleable / small-order encodings).
pub fn verify_token(pubkey_hex: &str, msg: &str, token_hex: &str) -> Result<(), &'static str> {
    let pk: [u8; 32] = unhex(pubkey_hex.trim())
        .and_then(|b| b.try_into().ok())
        .ok_or("approver_key_invalid")?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|_| "approver_key_invalid")?;
    let sig: [u8; 64] = unhex(token_hex.trim())
        .and_then(|b| b.try_into().ok())
        .ok_or("approval_token_malformed")?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig);
    vk.verify_strict(msg.as_bytes(), &sig)
        .map_err(|_| "approval_token_invalid")
}

/// The configured approver key, or None (=> every signed route refuses).
pub fn approver_key_from_env() -> Option<String> {
    std::env::var(APPROVER_ENV)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// APPROVAL-V2 (engine-r11): per-namespace lock flags. Key = namespace
/// (utf-8, no trailing `/`); a lock on `a/b` covers `a/b` and `a/b/...`.
pub const NS_LOCKS: &str = "locked_namespaces";

/// Node-level lock row only (the pre-r11 meaning of `is_locked`).
pub fn node_locked(store: &Store, id: u64) -> bool {
    matches!(store.get_raw(LOCKS, &id.to_be_bytes()), Ok(Some(_)))
}

/// Every locked namespace (empty when the table does not exist).
pub fn ns_locks(store: &Store) -> Vec<String> {
    let mut out = vec![];
    let _ = store.for_each_raw(NS_LOCKS, &mut |k, _| {
        if let Ok(ns) = std::str::from_utf8(k) {
            out.push(ns.to_owned());
        }
        true
    });
    out
}

/// The locked namespace (prefix) that covers `ns`, if any.
pub fn ns_lock_covering<'a>(locks: &'a [String], ns: &str) -> Option<&'a String> {
    locks.iter().find(|p| {
        let p = p.as_str();
        !p.is_empty()
            && (ns == p
                || (ns.len() > p.len() && ns.starts_with(p) && ns.as_bytes()[p.len()] == b'/'))
    })
}

/// Locked = a node lock row OR the node sits in a locked namespace. With no
/// namespace locks this costs exactly what it always did plus one empty
/// table probe.
pub fn is_locked(store: &Store, id: u64) -> bool {
    if node_locked(store, id) {
        return true;
    }
    let locks = ns_locks(store);
    if locks.is_empty() {
        return false;
    }
    matches!(store.get_node(id), Ok(Some(n)) if ns_lock_covering(&locks, &n.namespace).is_some())
}

// ===================================================================
// W3-P3: PROPOSER vs DECIDER (flag SUBSTRATE_LOCK_ENFORCE=1).
//
// Every automated or agent writer that wants to change what an existing node
// says, whether it is current, or where it is reachable is a `Proposer`. A
// Proposer can stage a proposal; it has no method that writes a node. The
// only thing that can is a `Decider`, which comes in exactly two forms:
//
//   * `Decider::human` -- an ed25519 signature by the approver key over the
//     exact message, verified here; refuses self-approval (approver ==
//     proposer) and replay (a token already consumed) when enforcement is on.
//   * `Decider::policy` -- the AUTO-APPROVE POLICY TABLE below. It never
//     approves anything on a locked node or in a locked namespace.
//
// A Decider mints an `Approval` for one node id; `Store::put_node_approved`
// is the only write path that bypasses the lock guard and it takes one.
// ===================================================================

/// Table of single-use decision/lock tokens (blake3 of the token -> record).
pub const CONSUMED_TOKENS: &str = "consumed_tokens";

/// What a lock protects: the semantic revision plus reach placement and
/// consolidation. Maintenance churn (importance, retrieval memory, topology
/// stamps, complements) is outside it on purpose, so sleep stages that only
/// touch those fields keep working on a locked node.
pub fn lock_projection(n: &Node) -> String {
    let v = json!([
        revision(n),
        n.reach,
        n.reach_reason,
        n.consolidated_into,
        n.reach_prior.map(|p| p.0),
        n.conversation,
    ]);
    v.to_string()
}

/// A capability to write ONE node past the lock guard. Private field: only
/// this module can construct it.
#[derive(Debug)]
pub struct Approval {
    node_id: u64,
    by: String,
}

impl Approval {
    pub fn node_id(&self) -> u64 {
        self.node_id
    }
    pub fn by(&self) -> &str {
        &self.by
    }
}

/// Who is proposing. The kind decides the auto-approve row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProposerKind {
    /// A person or agent over the wire (`/supersede/propose`, `/propose`).
    Agent,
    /// sleep.rs exact-hash duplicate detection.
    SleepDedup,
    /// consolidation.rs episode -> gist.
    SleepConsolidation,
    /// sleep.rs reach-tier moves: demote, downscale, ebbinghaus.
    SleepTier,
    /// propose.rs write-time planner.
    Planner,
}

/// What the proposer wants done to an existing node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Supersede,
    Demote,
    Consolidate,
    Add,
    Link,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyVerdict {
    /// The policy Decider may approve without a human.
    Auto,
    /// Pending proposal; a human Decider must sign.
    RequireHuman,
    /// Not even proposable (e.g. a reach-tier move on a locked node).
    Refuse,
}

/// THE AUTO-APPROVE POLICY TABLE. Rows apply to UNLOCKED targets only;
/// `policy()` short-circuits every locked target / locked namespace first.
/// The automated rows reproduce the pre-W3-P3 behaviour of the sleep stages
/// exactly, so with nothing locked the cycle is unchanged.
pub const AUTO_APPROVE: &[(ProposerKind, Action, PolicyVerdict)] = &[
    (
        ProposerKind::SleepDedup,
        Action::Supersede,
        PolicyVerdict::Auto,
    ),
    (
        ProposerKind::SleepConsolidation,
        Action::Consolidate,
        PolicyVerdict::Auto,
    ),
    (ProposerKind::SleepTier, Action::Demote, PolicyVerdict::Auto),
    (
        ProposerKind::Agent,
        Action::Supersede,
        PolicyVerdict::RequireHuman,
    ),
    (
        ProposerKind::Planner,
        Action::Supersede,
        PolicyVerdict::RequireHuman,
    ),
    (
        ProposerKind::Planner,
        Action::Add,
        PolicyVerdict::RequireHuman,
    ),
    (
        ProposerKind::Planner,
        Action::Link,
        PolicyVerdict::RequireHuman,
    ),
];

/// The policy decision for (who, what, target state). Locked target or
/// locked namespace: supersession becomes a human proposal; every other
/// automated move is refused outright. Unknown pairs require a human.
pub fn policy(kind: ProposerKind, action: Action, target_locked: bool) -> PolicyVerdict {
    if target_locked {
        return match action {
            Action::Supersede | Action::Add | Action::Link => PolicyVerdict::RequireHuman,
            Action::Demote | Action::Consolidate => PolicyVerdict::Refuse,
        };
    }
    AUTO_APPROVE
        .iter()
        .find(|(k, a, _)| *k == kind && *a == action)
        .map(|r| r.2)
        .unwrap_or(PolicyVerdict::RequireHuman)
}

/// Outcome of an automated proposer asking to change a node.
#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    /// Write it (with this approval).
    Write,
    /// A pending proposal was staged (id); nothing written to the node.
    Proposed(String),
    /// Refused; nothing written, nothing staged.
    Refused,
}

/// A typed proposer. Has no method that writes a node.
#[derive(Debug, Clone)]
pub struct Proposer {
    pub kind: ProposerKind,
    pub name: String,
}

impl Proposer {
    pub fn new(kind: ProposerKind, name: impl Into<String>) -> Self {
        Proposer {
            kind,
            name: name.into(),
        }
    }
    pub fn sleep_dedup() -> Self {
        Self::new(ProposerKind::SleepDedup, "sleep:duplicate-detection")
    }
    pub fn sleep_consolidation() -> Self {
        Self::new(ProposerKind::SleepConsolidation, "sleep:consolidation")
    }
    pub fn sleep_tier(stage: &str) -> Self {
        Self::new(ProposerKind::SleepTier, format!("sleep:{stage}"))
    }

    /// Ask to apply `action` to `target`. With enforcement OFF this returns
    /// exactly what the pre-W3-P3 code did: `Write` for everything except a
    /// dedup supersession of a locked node, which was already skipped
    /// (`Refused`). With enforcement ON the policy table decides, and a
    /// supersession of a locked node is STAGED as a pending proposal
    /// (`supersede_by` names the keeper) -- staged, not committed: the caller
    /// commits with its own batch.
    pub fn gate(
        &self,
        store: &mut Store,
        target: u64,
        action: Action,
        supersede_by: Option<u64>,
        reason: &str,
        now: i64,
    ) -> crate::store::Result<Gate> {
        if !store.lock_enforce() {
            // Legacy behaviour, preserved bit for bit (and no extra lookup
            // for the stages that never consulted locks).
            if self.kind == ProposerKind::SleepDedup && is_locked(store, target) {
                return Ok(Gate::Refused);
            }
            return Ok(Gate::Write);
        }
        let locked = is_locked(store, target);
        match policy(self.kind, action, locked) {
            PolicyVerdict::Auto => Ok(Gate::Write),
            PolicyVerdict::Refuse => Ok(Gate::Refused),
            PolicyVerdict::RequireHuman => {
                let Some(new_id) = supersede_by else {
                    return Ok(Gate::Refused);
                };
                match stage_system_proposal(store, target, new_id, reason, &self.name, now) {
                    Ok(pid) => Ok(Gate::Proposed(pid)),
                    // A proposal that cannot be formed (e.g. namespace
                    // mismatch) is a refusal, never a write.
                    Err(_) => Ok(Gate::Refused),
                }
            }
        }
    }
}

/// Stage (do not commit) a pending supersede proposal on behalf of an
/// internal proposer. Same id scheme and same duplicate rule as the wire
/// route, so a nightly cycle re-proposing the same pair is a no-op.
pub fn stage_system_proposal(
    s: &mut Store,
    old_id: u64,
    new_id: u64,
    reason: &str,
    proposer: &str,
    now: i64,
) -> Result<String, String> {
    if old_id == new_id {
        return Err("same_node".into());
    }
    let old = s
        .get_node(old_id)
        .map_err(|e| e.to_string())?
        .ok_or("no_such_node")?;
    let new = s
        .get_node(new_id)
        .map_err(|e| e.to_string())?
        .ok_or("no_such_node")?;
    if !old.is_live() || !new.is_live() || new.superseded_by.is_some() {
        return Err("not_live".into());
    }
    if old.namespace != new.namespace || crate::scoped::scope_mismatch(&old, &new).is_some() {
        return Err("scope_mismatch".into());
    }
    let (old_rev, new_rev) = (revision(&old), revision(&new));
    let existing = all_proposals(s)?;
    if let Some(p) = existing.iter().find(|p| {
        p.state == "pending"
            && p.old_id == old_id
            && p.new_id == new_id
            && p.old_rev == old_rev
            && p.new_rev == new_rev
    }) {
        return Ok(p.id.clone());
    }
    if existing.iter().filter(|p| p.state == "pending").count() >= MAX_PENDING {
        return Err("too_many_pending_proposals".into());
    }
    let pid = format!(
        "sp-{}",
        &blake3::hash(format!("{old_id}|{new_id}|{old_rev}|{new_rev}|{proposer}").as_bytes())
            .to_hex()[..24]
    );
    let p = Proposal {
        id: pid.clone(),
        old_id,
        new_id,
        old_rev,
        new_rev,
        reason: reason.to_owned(),
        proposer: proposer.to_owned(),
        created_at: now,
        state: "pending".into(),
        old_locked: is_locked(s, old_id),
        decided_at: None,
        approver: None,
        decision_token: None,
        note: None,
    };
    stage_proposal(s, &p)?;
    Ok(pid)
}

fn token_key(token: &str) -> Vec<u8> {
    blake3::hash(token.trim().as_bytes()).as_bytes().to_vec()
}

pub fn token_consumed(s: &Store, token: &str) -> bool {
    matches!(s.get_raw(CONSUMED_TOKENS, &token_key(token)), Ok(Some(_)))
}

/// Stage the single-use record for `token` (committed with the decision).
pub fn consume_token(s: &mut Store, token: &str, what: &str, now: i64) -> Result<(), String> {
    s.ensure_table(CONSUMED_TOKENS).map_err(|e| e.to_string())?;
    let rec = json!({"what": what, "at": now});
    s.put_raw(
        CONSUMED_TOKENS,
        &token_key(token),
        rec.to_string().as_bytes(),
    )
    .map_err(|e| e.to_string())
}

fn same_principal(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// The only constructor of `Approval`s.
pub struct Decider {
    approver: String,
    /// APPROVAL-V2: minted by an owner decision (no signature).
    owner: bool,
}

impl Decider {
    /// Human decision: signature verified over `msg`. With enforcement on,
    /// the approver may not be the proposer, and the token is single-use.
    pub fn human(
        s: &Store,
        pubkey: &str,
        msg: &str,
        token: &str,
        approver: &str,
        proposer: Option<&str>,
    ) -> Result<Decider, (u16, &'static str)> {
        verify_token(pubkey, msg, token).map_err(|c| (403u16, c))?;
        if s.lock_enforce() {
            if let Some(p) = proposer {
                if same_principal(p, approver) {
                    return Err((403, "self_approval_refused"));
                }
            }
            if token_consumed(s, token) {
                return Err((409, "token_replayed"));
            }
        }
        Ok(Decider {
            approver: approver.to_owned(),
            owner: false,
        })
    }

    /// Policy decision for an UNLOCKED target. Returns None for anything the
    /// table does not mark Auto (including every locked target).
    pub fn policy(s: &Store, kind: ProposerKind, action: Action, target: u64) -> Option<Decider> {
        match policy(kind, action, is_locked(s, target)) {
            PolicyVerdict::Auto => Some(Decider {
                approver: format!("policy:{kind:?}"),
                owner: false,
            }),
            _ => None,
        }
    }

    /// engine-r10 (W1-P1 x W3-P3): the core-block AUTO RULE. block.rs
    /// supersedes a locked core-block head by sealing a new locked head in
    /// the same commit; that succession is the W1-P1 design's sanctioned
    /// path for auto sections (allow-listed proposer + source revision).
    /// Under SUBSTRATE_LOCK_ENFORCE=1 the old head's projection changes, so
    /// it needs an Approval. Minted ONLY when the stored node is a core-block
    /// head, the candidate is also a block row, its content is byte-identical
    /// to what is stored, and it is being marked superseded by `new_id`
    /// (a different id). Anything else gets None and the guard refuses.
    pub(crate) fn block_succession(s: &Store, old: &Node, new_id: u64) -> Option<Decider> {
        let cur = s.get_node(old.id).ok().flatten()?;
        let ok = cur.block.is_some()
            && old.block.is_some()
            && new_id != old.id
            && cur.content == old.content
            && old.superseded_by == Some(new_id)
            && matches!(old.state, crate::node::State::Superseded { by_id } if by_id == new_id);
        ok.then(|| Decider {
            approver: "policy:core-block-auto-rule".to_owned(),
            owner: false,
        })
    }

    /// propose.rs only: the plan route verified the signature over the plan
    /// message itself (and refused self-approval and replay) before calling.
    /// propose.rs owner mode: decide_plan_owner checked every target's lock;
    /// finish_plan re-checks (is_owner) before each write.
    pub(crate) fn from_owner_plan(actor: &str) -> Decider {
        Decider {
            approver: actor.to_owned(),
            owner: true,
        }
    }

    pub(crate) fn from_plan_signature(approver: &str) -> Decider {
        Decider {
            approver: approver.to_owned(),
            owner: false,
        }
    }

    /// APPROVAL-V2 owner decision over the loopback wire. Refuses (None) when
    /// the target is locked (node lock or namespace lock): a locked target
    /// cannot be changed by anyone until it is unlocked.
    pub(crate) fn owner(s: &Store, actor: &str, target: u64) -> Option<Decider> {
        (!is_locked(s, target)).then(|| Decider {
            approver: actor.to_owned(),
            owner: true,
        })
    }

    pub(crate) fn owner_checked(actor: &str) -> Decider {
        Decider {
            approver: actor.to_owned(),
            owner: true,
        }
    }

    pub fn is_owner(&self) -> bool {
        self.owner
    }

    pub fn approve(&self, node_id: u64) -> Approval {
        Approval {
            node_id,
            by: self.approver.clone(),
        }
    }

    pub fn approver(&self) -> &str {
        &self.approver
    }
}

pub(crate) fn load_proposal(s: &Store, id: &str) -> Result<Option<Proposal>, String> {
    match s.get_raw(PROPOSALS, id.as_bytes()) {
        Ok(Some(b)) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| e.to_string()),
        Ok(None) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

pub(crate) fn all_proposals(s: &Store) -> Result<Vec<Proposal>, String> {
    let mut out = vec![];
    let mut bad = None;
    s.for_each_raw(PROPOSALS, &mut |_, v| {
        match serde_json::from_slice::<Proposal>(v) {
            Ok(p) => out.push(p),
            Err(e) => {
                bad = Some(e.to_string());
                return false;
            }
        }
        true
    })
    .map_err(|e| e.to_string())?;
    match bad {
        Some(e) => Err(format!("corrupt proposal row: {e}")),
        None => {
            out.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
            Ok(out)
        }
    }
}

/// W1-P1: pending proposals whose OLD node is `old_id` (duplicate guard for
/// core-block candidates).
pub fn pending_for(s: &Store, old_id: u64) -> Result<Vec<Proposal>, String> {
    Ok(all_proposals(s)?
        .into_iter()
        .filter(|p| p.state == "pending" && p.old_id == old_id)
        .collect())
}

pub(crate) fn stage_proposal(s: &mut Store, p: &Proposal) -> Result<(), String> {
    s.ensure_table(PROPOSALS).map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec(p).map_err(|e| e.to_string())?;
    s.put_raw(PROPOSALS, p.id.as_bytes(), &bytes)
        .map_err(|e| e.to_string())
}

/// Commit what is staged; on failure drop it so nothing half-written survives.
pub(crate) fn commit_or_discard(s: &mut Store) -> Result<(), String> {
    match s.commit_delta(MAX_DELTA) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = s.discard_staged();
            Err(e.to_string())
        }
    }
}

pub fn read_body(
    content_length: &Option<usize>,
    reader: &mut dyn std::io::BufRead,
) -> Result<Vec<u8>, Reply> {
    let Some(len) = content_length.filter(|n| *n > 0 && *n <= MAX_BODY) else {
        return Err(err(400, "body must be 1..65536 bytes"));
    };
    let mut bytes = vec![0u8; len];
    if reader.read_exact(&mut bytes).is_err() {
        return Err(err(400, "incomplete body"));
    }
    Ok(bytes)
}

pub(crate) fn parse(body: &[u8]) -> Result<Value, Reply> {
    serde_json::from_slice::<Value>(body)
        .ok()
        .filter(|v| v.is_object())
        .ok_or_else(|| err(400, "body must be a JSON object"))
}

pub(crate) fn str_field<'a>(v: &'a Value, k: &str, max: usize) -> Option<&'a str> {
    v.get(k)
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= max)
}

pub(crate) fn id_field(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(|x| x.as_u64())
}

/// True iff walking `from`'s supersession chain reaches `target`.
pub(crate) fn chain_reaches(s: &Store, from: u64, target: u64) -> Result<bool, String> {
    let mut id = from;
    for _ in 0..32 {
        if id == target {
            return Ok(true);
        }
        let n = s.get_node(id).map_err(|e| e.to_string())?;
        match n.and_then(|n| {
            n.superseded_by.or(match n.state {
                State::Superseded { by_id } => Some(by_id),
                _ => None,
            })
        }) {
            Some(next) => id = next,
            None => return Ok(false),
        }
    }
    Ok(true) // too deep: treat as a cycle, fail closed
}

// ---------------------------------------------------------------- propose

pub fn propose(store: &Arc<Mutex<Store>>, body: &[u8]) -> Reply {
    propose_at(store, body, now_secs())
}

pub fn propose_at(store: &Arc<Mutex<Store>>, body: &[u8], now: i64) -> Reply {
    let req = match parse(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (Some(old_id), Some(new_id)) = (id_field(&req, "old_id"), id_field(&req, "new_id")) else {
        return err(400, "old_id and new_id must be node ids");
    };
    let Some(reason) = str_field(&req, "reason", 2000) else {
        return err(400, "reason required (1..2000 bytes)");
    };
    let Some(proposer) = str_field(&req, "proposer", 128) else {
        return err(400, "proposer required (1..128 bytes)");
    };
    if old_id == new_id {
        return err(422, "same_node");
    }
    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    let old = match s.get_node(old_id) {
        Ok(Some(n)) => n,
        Ok(None) => return err_detail(404, "no_such_node", json!({"id": old_id})),
        Err(e) => return err(500, &e.to_string()),
    };
    let new = match s.get_node(new_id) {
        Ok(Some(n)) => n,
        Ok(None) => return err_detail(404, "no_such_node", json!({"id": new_id})),
        Err(e) => return err(500, &e.to_string()),
    };
    if !old.is_live() {
        return err(422, "old_not_live");
    }
    if !new.is_live() {
        return err(422, "new_not_live");
    }
    if old.superseded_by.is_some() {
        return err(422, "old_already_superseded");
    }
    if new.superseded_by.is_some() {
        return err(422, "new_already_superseded");
    }
    if old.namespace != new.namespace {
        return err(422, "namespace_mismatch");
    }
    if old.organization != new.organization {
        return err(422, "organization_mismatch");
    }
    // SD: owner_space and both ACL lists must match too (organization is checked above).
    if let Some(why) = crate::scoped::scope_mismatch(&old, &new) {
        return err(422, why);
    }
    match chain_reaches(&s, new_id, old_id) {
        Ok(false) => {}
        Ok(true) => return err(422, "supersession_cycle"),
        Err(e) => return err(500, &e),
    }
    let (old_rev, new_rev) = (revision(&old), revision(&new));
    let existing = match all_proposals(&s) {
        Ok(v) => v,
        Err(e) => return err(500, &e),
    };
    if let Some(p) = existing.iter().find(|p| {
        p.state == "pending"
            && p.old_id == old_id
            && p.new_id == new_id
            && p.old_rev == old_rev
            && p.new_rev == new_rev
    }) {
        return (
            200,
            json!({"proposed": true, "duplicate": true, "proposal": p}),
        );
    }
    if existing.iter().filter(|p| p.state == "pending").count() >= MAX_PENDING {
        return err(429, "too_many_pending_proposals");
    }
    // Never reuse an id: a rejected/applied/stale record must not be
    // overwritten by a later identical proposal (same second, same reason).
    let mut nonce = 0u32;
    let pid = loop {
        let cand = format!(
            "sp-{}",
            &blake3::hash(
                format!("{old_id}|{new_id}|{old_rev}|{new_rev}|{now}|{reason}|{nonce}").as_bytes()
            )
            .to_hex()[..24]
        );
        match load_proposal(&s, &cand) {
            Ok(None) => break cand,
            Ok(Some(_)) => nonce += 1,
            Err(e) => return err(500, &e),
        }
    };
    let p = Proposal {
        id: pid,
        old_id,
        new_id,
        old_rev,
        new_rev,
        reason: reason.to_owned(),
        proposer: proposer.to_owned(),
        created_at: now,
        state: "pending".into(),
        old_locked: is_locked(&s, old_id),
        decided_at: None,
        approver: None,
        decision_token: None,
        note: None,
    };
    if let Err(e) = stage_proposal(&mut s, &p).and_then(|_| commit_or_discard(&mut s)) {
        return err(500, &format!("proposal not persisted: {e}"));
    }
    (
        200,
        json!({"proposed": true, "duplicate": false, "proposal": p}),
    )
}

// ----------------------------------------------------------------- decide

pub fn decide(store: &Arc<Mutex<Store>>, body: &[u8]) -> Reply {
    if crate::owner::mode() == crate::owner::Mode::Owner {
        return crate::owner::decide_at(store, body, now_secs());
    }
    decide_at(store, body, approver_key_from_env().as_deref(), now_secs())
}

pub fn decide_at(
    store: &Arc<Mutex<Store>>,
    body: &[u8],
    approver_pubkey: Option<&str>,
    now: i64,
) -> Reply {
    let req = match parse(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(pid) = str_field(&req, "proposal_id", 128) else {
        return err(400, "proposal_id required");
    };
    let decision = match str_field(&req, "decision", 16) {
        Some(d @ ("approve" | "reject")) => d,
        _ => return err(400, "decision must be approve or reject"),
    };
    let Some(approver) = str_field(&req, "approver", 128) else {
        return err(400, "approver required (1..128 bytes)");
    };
    // FAIL CLOSED: no configured human key, no decisions. Checked before any
    // lookup so an unconfigured engine reveals nothing about proposals.
    let Some(pubkey) = approver_pubkey else {
        return err(503, "approver_key_not_configured");
    };
    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    let mut p = match load_proposal(&s, pid) {
        Ok(Some(p)) => p,
        Ok(None) => return err(404, "no_such_proposal"),
        Err(e) => return err(500, &e),
    };
    let token = req
        .get("approval_token")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let msg = decision_message(&p.id, p.old_id, p.new_id, &p.old_rev, &p.new_rev, decision);
    // W3-P3: the Decider verifies the signature and, with enforcement on,
    // refuses self-approval and a replayed (already consumed) token.
    let decider = match Decider::human(&s, pubkey, &msg, token, approver, Some(&p.proposer)) {
        Ok(d) => d,
        // approver_key_invalid is a server misconfiguration, still fail closed.
        Err((code, e)) => return err(code, e),
    };
    let enforce = s.lock_enforce();
    let consume = |s: &mut Store, what: &str| -> Result<(), String> {
        if enforce {
            consume_token(s, token, what, now)
        } else {
            Ok(())
        }
    };
    // Authenticated from here on.
    match (p.state.as_str(), decision) {
        ("applied", "approve") => {
            return (
                200,
                json!({"applied": true, "already_applied": true, "proposal": p}),
            )
        }
        ("rejected", "reject") => {
            return (
                200,
                json!({"rejected": true, "already_rejected": true, "proposal": p}),
            )
        }
        ("pending", _) => {}
        (st, _) => return err_detail(409, "proposal_not_pending", json!({"state": st})),
    }
    if decision == "reject" {
        p.state = "rejected".into();
        p.decided_at = Some(now);
        p.approver = Some(approver.to_owned());
        p.decision_token = Some(token.to_owned());
        if let Err(e) = stage_proposal(&mut s, &p)
            .and_then(|_| consume(&mut s, &p.id))
            .and_then(|_| commit_or_discard(&mut s))
        {
            return err(500, &format!("decision not persisted: {e}"));
        }
        return (
            200,
            json!({"rejected": true, "already_rejected": false, "proposal": p}),
        );
    }

    // APPROVE: re-read both nodes under the lock and compare the revisions
    // the human signed.
    let old = s.get_node(p.old_id);
    let new = s.get_node(p.new_id);
    let (old, new) = match (old, new) {
        (Ok(o), Ok(n)) => (o, n),
        (Err(e), _) | (_, Err(e)) => return err(500, &e.to_string()),
    };
    // Half-applied repair: the node already carries this supersession (cannot
    // happen with one commit, but replay must converge, never double-apply).
    if let Some(o) = &old {
        if o.superseded_by == Some(p.new_id)
            && matches!(o.state, State::Superseded { by_id } if by_id == p.new_id)
        {
            p.state = "applied".into();
            p.decided_at = Some(now);
            p.approver = Some(approver.to_owned());
            p.decision_token = Some(token.to_owned());
            p.note = Some("node already carried this supersession; proposal finalised".into());
            if let Err(e) = stage_proposal(&mut s, &p)
                .and_then(|_| consume(&mut s, &p.id))
                .and_then(|_| commit_or_discard(&mut s))
            {
                return err(500, &format!("decision not persisted: {e}"));
            }
            return (
                200,
                json!({"applied": true, "already_applied": true, "proposal": p}),
            );
        }
    }
    let stale = |s: &mut Store, mut p: Proposal, why: &str| -> Reply {
        p.state = "stale".into();
        p.note = Some(why.to_owned());
        p.decided_at = Some(now);
        let persisted = stage_proposal(s, &p).and_then(|_| commit_or_discard(s));
        (
            409,
            json!({"error": "revision_changed", "detail": why, "proposal": p,
                   "stale_persisted": persisted.is_ok()}),
        )
    };
    let (Some(mut old), Some(mut new)) = (old, new) else {
        return stale(&mut s, p, "a node no longer exists");
    };
    if revision(&old) != p.old_rev {
        return stale(&mut s, p, "old node revision changed since proposal");
    }
    if revision(&new) != p.new_rev {
        return stale(&mut s, p, "new node revision changed since proposal");
    }
    // Defence in depth: the revisions cover these, so they cannot fire unless
    // revision() is weakened; kept because they are the safety invariants.
    if !old.is_live()
        || !new.is_live()
        || old.superseded_by.is_some()
        || new.superseded_by.is_some()
    {
        return stale(&mut s, p, "node no longer live/unsuperseded");
    }
    match chain_reaches(&s, p.new_id, p.old_id) {
        Ok(false) => {}
        Ok(true) => return stale(&mut s, p, "supersession would create a cycle"),
        Err(e) => return err(500, &e),
    }

    // MG-2 (PROPOSAL for the coordinator: supersede.rs is SD core). The human signature covers a
    // lock on the OLD node only: `decider.approve(old.id)` below is the single override, and the
    // NEW node is not written here (the core-block promotion below creates its own lock). A lock
    // on the NEW node was therefore never authorised by anyone, and it refuses, as the owner
    // route already does for both sides (`owner::supersede_lock_refusal`): a node lock on `new`,
    // or a covering namespace lock on `new` that does not also cover `old` (a lock that does
    // cover `old` is the one the signer is overriding). Nothing is staged and the token is not
    // consumed, so the proposal stays pending and can be decided once the lock is lifted. The
    // lock tables are validated first so a failed scan is never read as "unlocked".
    if let Err(e) = crate::scoped::validate_lock_tables(&s) {
        return err(503, &e.to_string());
    }
    let new_node_lock = node_locked(&s, new.id);
    let foreign_ns_lock = ns_locks(&s).into_iter().find(|p| {
        let one = std::slice::from_ref(p);
        ns_lock_covering(one, &new.namespace).is_some()
            && ns_lock_covering(one, &old.namespace).is_none()
    });
    if new_node_lock || foreign_ns_lock.is_some() {
        let via = if new_node_lock {
            format!("node:{}", new.id)
        } else {
            format!("ns:{}", foreign_ns_lock.unwrap_or_default())
        };
        return err_detail(
            423,
            "target_locked",
            json!({"node_id": new.id, "side": "new", "locked_via": via}),
        );
    }

    if old.reach_prior.is_none() {
        old.reach_prior = Some((old.reach, old.reach_reason));
    }
    old.reach = Reach::OnDemand;
    old.reach_reason = ReachReason::SupersededBy;
    old.reach_changed_at = Some(now);
    old.superseded_by = Some(p.new_id);
    old.state = State::Superseded { by_id: p.new_id };
    if old.valid_to.is_none() {
        old.valid_to = Some(now.max(old.valid_from));
    }
    if old.invalidate_reason.is_none() {
        old.invalidate_reason = Some(format!(
            "superseded by node {} via approved proposal {}",
            p.new_id, p.id
        ));
    }
    p.state = "applied".into();
    p.decided_at = Some(now);
    p.approver = Some(approver.to_owned());
    p.decision_token = Some(token.to_owned());
    // ONE staged batch (node + proposal [+ consumed token]), ONE commit.
    // W1-P1: an approved pending core-block candidate becomes the live,
    // locked head in the SAME commit (promote is a no-op for every other node).
    // W3-P3: the write goes through the Decider's Approval so a locked old node can be
    // superseded by exactly this path and no other.
    let approval = decider.approve(old.id);
    let staged = s
        .put_node_approved(&old, &approval)
        .map_err(|e| e.to_string())
        .and_then(|_| crate::block::promote_candidate(&mut s, &mut new, now))
        .and_then(|_| stage_proposal(&mut s, &p))
        .and_then(|_| consume(&mut s, &p.id));
    if let Err(e) = staged {
        let _ = s.discard_staged();
        return err(500, &format!("apply failed, nothing changed: {e}"));
    }
    if let Err(e) = commit_or_discard(&mut s) {
        return err(500, &format!("apply commit failed, nothing changed: {e}"));
    }
    (
        200,
        json!({"applied": true, "already_applied": false, "old_id": p.old_id,
               "new_id": p.new_id, "proposal": p}),
    )
}

// ------------------------------------------------------------------- list

pub fn list(store: &Arc<Mutex<Store>>, path: &str) -> Reply {
    let query = path.split_once('?').map(|x| x.1).unwrap_or("");
    let mut state = "pending".to_owned();
    let mut limit = 100usize;
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k {
            "state" if matches!(v, "pending" | "applied" | "rejected" | "stale" | "all") => {
                state = v.to_owned()
            }
            "state" => return err(400, "state must be pending|applied|rejected|stale|all"),
            "limit" => match v.parse::<usize>() {
                Ok(n) if (1..=200).contains(&n) => limit = n,
                _ => return err(400, "limit must be 1..200"),
            },
            _ => {}
        }
    }
    let s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    let rows = match all_proposals(&s) {
        Ok(v) => v,
        Err(e) => return err(500, &e),
    };
    // W6-P1: proposals whose old or new node the requester cannot read are
    // invisible (flag off: who = None).
    let who = crate::acl::active();
    let out: Vec<Value> = rows
        .into_iter()
        .filter(|p| {
            who.as_ref().is_none_or(|r| {
                crate::acl::readable_id(&s, r, p.old_id) && crate::acl::readable_id(&s, r, p.new_id)
            })
        })
        .filter(|p| state == "all" || p.state == state)
        .take(limit)
        .map(|p| {
            let mut v = serde_json::to_value(&p).unwrap_or(Value::Null);
            if p.state == "pending" {
                for d in ["approve", "reject"] {
                    v[format!("{d}_message")] = Value::String(decision_message(
                        &p.id, p.old_id, p.new_id, &p.old_rev, &p.new_rev, d,
                    ));
                }
            }
            v
        })
        .collect();
    (
        200,
        json!({"state": state, "count": out.len(),
               "approver_configured": approver_key_from_env().is_some(),
               "approval_mode": crate::owner::mode().as_str(), "proposals": out}),
    )
}

// ------------------------------------------------------------------- lock

/// `GET /lock/preview?node_id=N`: the revision and the exact messages a human
/// must sign to lock/unlock N. Read-only; the signer shows the node text
/// first. Revision is computed here so no client re-implements it.
pub fn lock_preview(store: &Arc<Mutex<Store>>, path: &str) -> Reply {
    let query = path.split_once('?').map(|x| x.1).unwrap_or("");
    let id = query
        .split('&')
        .filter_map(|kv| kv.strip_prefix("node_id="))
        .find_map(|v| v.parse::<u64>().ok());
    let Some(id) = id else {
        return err(400, "node_id required");
    };
    let s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    match s.get_node(id) {
        Ok(Some(n))
            if crate::acl::active().is_some_and(|r| !crate::acl::can_read_in(&s, &r, &n)) =>
        {
            err(404, "no_such_node")
        }
        Ok(Some(n)) => {
            let rev = revision(&n);
            (
                200,
                json!({"node_id": id, "revision": rev, "locked": is_locked(&s, id),
                       "lock_message": lock_message(id, &rev, "lock"),
                       "unlock_message": lock_message(id, &rev, "unlock")}),
            )
        }
        Ok(None) => err(404, "no_such_node"),
        Err(e) => err(500, &e.to_string()),
    }
}

pub fn lock(store: &Arc<Mutex<Store>>, body: &[u8]) -> Reply {
    if crate::owner::mode() == crate::owner::Mode::Owner {
        return crate::owner::lock_at(store, body, now_secs());
    }
    lock_at(store, body, approver_key_from_env().as_deref(), now_secs())
}

pub fn lock_at(
    store: &Arc<Mutex<Store>>,
    body: &[u8],
    approver_pubkey: Option<&str>,
    now: i64,
) -> Reply {
    let req = match parse(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(node_id) = id_field(&req, "node_id") else {
        return err(400, "node_id required");
    };
    let action = match str_field(&req, "action", 8) {
        Some(a @ ("lock" | "unlock")) => a,
        _ => return err(400, "action must be lock or unlock"),
    };
    let Some(approver) = str_field(&req, "approver", 128) else {
        return err(400, "approver required (1..128 bytes)");
    };
    let Some(pubkey) = approver_pubkey else {
        return err(503, "approver_key_not_configured");
    };
    let reason = req.get("reason").and_then(|v| v.as_str()).unwrap_or("");
    if reason.len() > 2000 {
        return err(400, "reason too long");
    }
    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    let node = match s.get_node(node_id) {
        Ok(Some(n)) => n,
        Ok(None) => return err(404, "no_such_node"),
        Err(e) => return err(500, &e.to_string()),
    };
    let rev = revision(&node);
    let token = req
        .get("approval_token")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    // W3-P3: ed25519 is deterministic, so with single-use tokens a second
    // lock at the same revision needs a fresh message. An optional `nonce`
    // (1..64 bytes) is appended; without one the message is unchanged.
    let msg = match str_field(&req, "nonce", 64) {
        Some(n) => format!("{}|{n}", lock_message(node_id, &rev, action)),
        None => lock_message(node_id, &rev, action),
    };
    if let Err((code, e)) = Decider::human(&s, pubkey, &msg, token, approver, None) {
        return err(code, e);
    }
    let locked = is_locked(&s, node_id);
    if action == "lock" {
        if locked {
            return (
                200,
                json!({"locked": true, "already": true, "node_id": node_id}),
            );
        }
        if !node.is_live() {
            return err(422, "node_not_live");
        }
        let rec = json!({"node_id": node_id, "locked_at": now, "approver": approver,
                         "reason": reason, "rev_at_lock": rev, "token": token});
        let staged = s
            .ensure_table(LOCKS)
            .map_err(|e| e.to_string())
            .and_then(|_| {
                s.put_raw(LOCKS, &node_id.to_be_bytes(), rec.to_string().as_bytes())
                    .map_err(|e| e.to_string())
            });
        if let Err(e) = staged {
            let _ = s.discard_staged();
            return err(500, &format!("lock not persisted: {e}"));
        }
    } else {
        if !locked {
            return (
                200,
                json!({"locked": false, "already": true, "node_id": node_id}),
            );
        }
        if let Err(e) = s.del_raw(LOCKS, &node_id.to_be_bytes()) {
            let _ = s.discard_staged();
            return err(500, &format!("unlock not persisted: {e}"));
        }
    }
    // W3-P3: a lock/unlock token is single-use under enforcement, so a
    // captured unlock token cannot be replayed after a re-lock.
    if s.lock_enforce() {
        if let Err(e) = consume_token(&mut s, token, &format!("{action}:{node_id}"), now) {
            let _ = s.discard_staged();
            return err(500, &format!("lock not persisted: {e}"));
        }
    }
    if let Err(e) = commit_or_discard(&mut s) {
        return err(500, &format!("lock commit failed: {e}"));
    }
    (
        200,
        json!({"locked": action == "lock", "already": false, "node_id": node_id}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Class;
    use ed25519_dalek::{Signer, SigningKey};

    const NS: &str = "project/roadmap";
    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn pubhex() -> String {
        hex(&key().verifying_key().to_bytes())
    }
    fn sig(msg: &str) -> String {
        hex(&key().sign(msg.as_bytes()).to_bytes())
    }
    fn mk(id: u64, text: &str) -> Node {
        Node::new(
            id,
            format!("fact {id}"),
            text,
            NS,
            Class::Memory,
            "test",
            100,
        )
    }
    fn fixture(tag: &str) -> (Arc<Mutex<Store>>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "supersede-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut st = Store::open(&dir, 1).unwrap();
        st.put_node(&mk(1, "Stale roadmap: ship feature X in Q1."))
            .unwrap();
        st.put_node(&mk(2, "Current roadmap: feature X is cut; ship Y in Q2."))
            .unwrap();
        st.put_node(&mk(3, "Unrelated fact.")).unwrap();
        st.commit().unwrap();
        (Arc::new(Mutex::new(st)), dir)
    }
    fn reopen(dir: &std::path::Path) -> Arc<Mutex<Store>> {
        Arc::new(Mutex::new(Store::open(dir, 1).unwrap()))
    }
    fn propose_ok(st: &Arc<Mutex<Store>>, old: u64, new: u64) -> Proposal {
        let body =
            json!({"old_id": old, "new_id": new, "reason": "correction", "proposer": "agent1"});
        let (c, v) = propose_at(st, body.to_string().as_bytes(), 1000);
        assert_eq!(c, 200, "{v}");
        serde_json::from_value(v["proposal"].clone()).unwrap()
    }
    fn decide_body(p: &Proposal, decision: &str) -> Vec<u8> {
        let m = decision_message(&p.id, p.old_id, p.new_id, &p.old_rev, &p.new_rev, decision);
        json!({"proposal_id": p.id, "decision": decision, "approver": "owner",
               "approval_token": sig(&m)})
        .to_string()
        .into_bytes()
    }
    fn approve(st: &Arc<Mutex<Store>>, p: &Proposal) -> Reply {
        decide_at(st, &decide_body(p, "approve"), Some(&pubhex()), 2000)
    }
    fn node_json(st: &Arc<Mutex<Store>>, id: u64) -> String {
        serde_json::to_string(&st.lock().unwrap().get_node(id).unwrap().unwrap()).unwrap()
    }
    fn cleanup(dir: std::path::PathBuf) {
        let _ = std::fs::remove_dir_all(dir);
    }

    // --- W3-P3 ---------------------------------------------------------

    fn enforce(st: &Arc<Mutex<Store>>) {
        st.lock().unwrap().set_lock_enforce(true);
    }
    fn lock_node(st: &Arc<Mutex<Store>>, id: u64, action: &str, nonce: Option<&str>) -> Reply {
        let rev = revision(&st.lock().unwrap().get_node(id).unwrap().unwrap());
        let mut m = lock_message(id, &rev, action);
        if let Some(n) = nonce {
            m = format!("{m}|{n}");
        }
        let mut b = json!({"node_id": id, "action": action, "approver": "owner", "approval_token": sig(&m)});
        if let Some(n) = nonce {
            b["nonce"] = json!(n);
        }
        lock_at(st, b.to_string().as_bytes(), Some(&pubhex()), 50)
    }

    #[test]
    fn w3p3_policy_table_never_auto_on_locked_and_planner_never_auto() {
        use ProposerKind::*;
        for k in [Agent, SleepDedup, SleepConsolidation, SleepTier, Planner] {
            for a in [
                Action::Supersede,
                Action::Demote,
                Action::Consolidate,
                Action::Add,
                Action::Link,
            ] {
                assert_ne!(
                    policy(k, a, true),
                    PolicyVerdict::Auto,
                    "{k:?} {a:?} locked"
                );
                if k == Planner || k == Agent {
                    assert_ne!(policy(k, a, false), PolicyVerdict::Auto, "{k:?} {a:?}");
                }
            }
        }
        assert_eq!(
            policy(SleepDedup, Action::Supersede, true),
            PolicyVerdict::RequireHuman
        );
        assert_eq!(
            policy(SleepTier, Action::Demote, true),
            PolicyVerdict::Refuse
        );
        assert_eq!(
            policy(SleepDedup, Action::Supersede, false),
            PolicyVerdict::Auto
        );
    }

    #[test]
    fn w3p3_self_approval_refused_under_enforcement_only() {
        for on in [false, true] {
            let (st, dir) = fixture(if on { "sa1" } else { "sa0" });
            if on {
                enforce(&st);
            }
            let body = json!({"old_id": 1, "new_id": 2, "reason": "r", "proposer": "owner"});
            let (_, v) = propose_at(&st, body.to_string().as_bytes(), 1000);
            let p: Proposal = serde_json::from_value(v["proposal"].clone()).unwrap();
            let (c, v) = approve(&st, &p); // approver "owner"
            if on {
                assert_eq!(
                    (c, v["error"].clone()),
                    (403, json!("self_approval_refused"))
                );
                assert!(st.lock().unwrap().get_node(1).unwrap().unwrap().is_live());
            } else {
                assert_eq!(c, 200, "legacy behaviour with the flag off: {v}");
            }
            cleanup(dir);
        }
    }

    #[test]
    fn w3p3_replay_refused_for_decisions_and_lock_tokens() {
        let (st, dir) = fixture("rpl");
        enforce(&st);
        let p = propose_ok(&st, 1, 2);
        assert_eq!(approve(&st, &p).0, 200);
        let stamp = st.lock().unwrap().change_stamp().unwrap();
        let (c, v) = approve(&st, &p);
        assert_eq!((c, v["error"].clone()), (409, json!("token_replayed")));
        assert_eq!(
            st.lock().unwrap().change_stamp().unwrap(),
            stamp,
            "replay wrote nothing"
        );
        // lock tokens: lock, unlock, re-lock (fresh nonce), then replay the
        // captured unlock token -> refused, node stays locked
        assert_eq!(lock_node(&st, 3, "lock", None).0, 200);
        let rev = revision(&st.lock().unwrap().get_node(3).unwrap().unwrap());
        let unlock_tok = sig(&lock_message(3, &rev, "unlock"));
        let ub = json!({"node_id": 3, "action": "unlock", "approver": "owner", "approval_token": unlock_tok}).to_string();
        assert_eq!(lock_at(&st, ub.as_bytes(), Some(&pubhex()), 60).0, 200);
        assert_eq!(
            lock_node(&st, 3, "lock", None).1["error"],
            "token_replayed",
            "same deterministic token"
        );
        assert_eq!(lock_node(&st, 3, "lock", Some("n2")).0, 200);
        assert!(is_locked(&st.lock().unwrap(), 3));
        let (c, v) = lock_at(&st, ub.as_bytes(), Some(&pubhex()), 70);
        assert_eq!((c, v["error"].clone()), (409, json!("token_replayed")));
        assert!(
            is_locked(&st.lock().unwrap(), 3),
            "captured unlock token cannot be replayed"
        );
        cleanup(dir);
    }

    #[test]
    fn w3p3_locked_node_superseded_only_through_the_decider() {
        let (st, dir) = fixture("dk");
        enforce(&st);
        assert_eq!(lock_node(&st, 1, "lock", None).0, 200);
        // direct write: refused by the store
        {
            let mut g = st.lock().unwrap();
            let mut n = g.get_node(1).unwrap().unwrap();
            n.superseded_by = Some(2);
            n.state = State::Superseded { by_id: 2 };
            assert!(matches!(
                g.put_node(&n),
                Err(crate::store::StoreError::LockedNode { id: 1 })
            ));
            g.discard_staged().unwrap();
        }
        // an automated proposer gets a pending proposal, not a write
        {
            let mut g = st.lock().unwrap();
            let gate = Proposer::sleep_dedup()
                .gate(&mut g, 1, Action::Supersede, Some(2), "dup", 10)
                .unwrap();
            assert!(matches!(gate, Gate::Proposed(_)));
            assert!(Decider::policy(&g, ProposerKind::SleepDedup, Action::Supersede, 1).is_none());
            g.commit().unwrap();
            assert!(g.get_node(1).unwrap().unwrap().is_live());
        }
        // the human decision applies through put_node_approved
        let p = propose_ok(&st, 1, 2);
        assert!(p.old_locked);
        let (c, v) = approve(&st, &p);
        assert_eq!(c, 200, "{v}");
        assert_eq!(
            st.lock()
                .unwrap()
                .get_node(1)
                .unwrap()
                .unwrap()
                .superseded_by,
            Some(2)
        );
        cleanup(dir);
    }

    #[test]
    fn python_signature_vector_verifies_and_tampering_fails() {
        // Produced by `cryptography` (Ed25519, seed = [7;32]) -- the same
        // library approve_sign.py uses. Pins cross-language compatibility.
        let pk = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
        let sg = "bd1c3d3e929d679716bc4d670ee0b6fd2dd2201441be150f36f4f1d0cf1a22692cb87cb02ae53c4c849ea4ce0edf127d309d7f64091850b201887cf382b8f104";
        let m = "substrate-supersede-v1|sp-test|1|2|rev-a|rev-b|approve";
        assert_eq!(pubhex(), pk);
        assert_eq!(verify_token(pk, m, sg), Ok(()));
        assert!(verify_token(pk, &m.replace("approve", "reject"), sg).is_err());
        assert_eq!(verify_token(pk, m, "zz"), Err("approval_token_malformed"));
        assert_eq!(verify_token("00", m, sg), Err("approver_key_invalid"));
    }

    #[test]
    fn propose_validation_errors_and_no_mutation() {
        let (st, dir) = fixture("pv");
        let before = (node_json(&st, 1), node_json(&st, 2));
        let p = |v: Value| propose_at(&st, v.to_string().as_bytes(), 1000);
        let base = json!({"old_id":1,"new_id":2,"reason":"r","proposer":"bot"});
        assert_eq!(propose_at(&st, b"not json", 1).0, 400);
        for drop in ["old_id", "new_id", "reason", "proposer"] {
            let mut b = base.clone();
            b.as_object_mut().unwrap().remove(drop);
            assert_eq!(p(b).0, 400, "missing {drop}");
        }
        assert_eq!(
            p(json!({"old_id":1,"new_id":1,"reason":"r","proposer":"b"})).1["error"],
            "same_node"
        );
        assert_eq!(
            p(json!({"old_id":1,"new_id":99,"reason":"r","proposer":"b"})).0,
            404
        );
        assert_eq!(
            p(json!({"old_id":99,"new_id":1,"reason":"r","proposer":"b"})).0,
            404
        );
        {
            let mut g = st.lock().unwrap();
            let mut other_ns = mk(10, "other namespace");
            other_ns.namespace = "project/other".into();
            let mut other_org = mk(11, "other org");
            other_org.organization = Some(crate::organization::Scope::new("t", "p").unwrap());
            let mut retired = mk(12, "retired");
            retired.state = State::Retired { reason: "x".into() };
            let mut dup = mk(13, "dedupe-demoted");
            dup.superseded_by = Some(2);
            let mut cyc = mk(14, "points back at 1");
            cyc.superseded_by = Some(1);
            for n in [&other_ns, &other_org, &retired, &dup, &cyc] {
                g.put_node(n).unwrap();
            }
            g.commit().unwrap();
        }
        let e = |old, new| {
            p(json!({"old_id":old,"new_id":new,"reason":"r","proposer":"b"})).1["error"].clone()
        };
        assert_eq!(e(1, 10), "namespace_mismatch");
        assert_eq!(e(1, 11), "organization_mismatch");
        assert_eq!(e(12, 2), "old_not_live");
        assert_eq!(e(1, 12), "new_not_live");
        assert_eq!(e(13, 2), "old_already_superseded");
        assert_eq!(e(1, 13), "new_already_superseded");
        assert_eq!(e(1, 14), "new_already_superseded");
        let long = "x".repeat(2001);
        assert_eq!(
            p(json!({"old_id":1,"new_id":2,"reason":long,"proposer":"b"})).0,
            400
        );
        let first = p(base.clone());
        assert_eq!(first.0, 200, "{}", first.1);
        assert_eq!(first.1["proposal"]["state"], "pending");
        let again = p(base.clone());
        assert_eq!(again.1["duplicate"], true);
        assert_eq!(again.1["proposal"]["id"], first.1["proposal"]["id"]);
        assert_eq!(
            (node_json(&st, 1), node_json(&st, 2)),
            before,
            "propose never mutates nodes"
        );
        let (c, listed) = list(&st, "/supersede/proposals?state=pending");
        assert_eq!(c, 200);
        assert_eq!(listed["count"], 1);
        assert!(listed["proposals"][0]["approve_message"]
            .as_str()
            .unwrap()
            .starts_with(MSG_DOMAIN));
        assert_eq!(
            list(&st, "/supersede/proposals?state=applied").1["count"],
            0
        );
        assert_eq!(list(&st, "/supersede/proposals?state=bogus").0, 400);
        cleanup(dir);
    }

    #[test]
    fn decide_fails_closed_and_rejects_bad_signatures() {
        let (st, dir) = fixture("dc");
        let p = propose_ok(&st, 1, 2);
        let before = (node_json(&st, 1), node_json(&st, 2));
        let good = decide_body(&p, "approve");
        // env unset -> refuse, even with a perfectly good token
        assert_eq!(decide_at(&st, &good, None, 2000).0, 503);
        // misconfigured key -> still refuses
        assert_eq!(decide_at(&st, &good, Some("nothex"), 2000).0, 403);
        let with = |tok: Value| {
            let b = json!({"proposal_id": p.id, "decision": "approve", "approver": "owner", "approval_token": tok});
            decide_at(&st, b.to_string().as_bytes(), Some(&pubhex()), 2000)
        };
        assert_eq!(with(Value::Null).0, 403, "missing token");
        assert_eq!(with(json!("")).0, 403);
        assert_eq!(with(json!("ab".repeat(64))).0, 403, "garbage signature");
        // reject-signature replayed as approve
        let rej = decision_message(&p.id, p.old_id, p.new_id, &p.old_rev, &p.new_rev, "reject");
        assert_eq!(with(json!(sig(&rej))).0, 403);
        // signature by another key
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let m = decision_message(&p.id, p.old_id, p.new_id, &p.old_rev, &p.new_rev, "approve");
        let forged = hex(&other.sign(m.as_bytes()).to_bytes());
        assert_eq!(with(json!(forged)).0, 403);
        // signature over different ids
        let m2 = decision_message(&p.id, p.old_id, 3, &p.old_rev, &p.new_rev, "approve");
        assert_eq!(with(json!(sig(&m2))).0, 403);
        assert_eq!(
            decide_at(
                &st,
                br#"{"proposal_id":"sp-none","decision":"approve","approver":"a"}"#,
                Some(&pubhex()),
                1
            )
            .0,
            404
        );
        assert_eq!(
            decide_at(
                &st,
                br#"{"proposal_id":"x","decision":"maybe","approver":"a"}"#,
                Some(&pubhex()),
                1
            )
            .0,
            400
        );
        assert_eq!((node_json(&st, 1), node_json(&st, 2)), before);
        assert_eq!(
            list(&st, "/supersede/proposals").1["count"],
            1,
            "still pending"
        );
        cleanup(dir);
    }

    #[test]
    fn approve_applies_and_context_hydration_returns_new_node() {
        let (st, dir) = fixture("ap");
        let p = propose_ok(&st, 1, 2);
        let (c, v) = approve(&st, &p);
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["already_applied"], false);
        {
            let g = st.lock().unwrap();
            let old = g.get_node(1).unwrap().unwrap();
            assert_eq!(old.superseded_by, Some(2));
            assert_eq!(old.state, State::Superseded { by_id: 2 });
            assert_eq!(old.reach, Reach::OnDemand);
            assert_eq!(old.reach_reason, ReachReason::SupersededBy);
            assert!(old.reach_prior.is_some(), "inverse retained");
            assert!(old.valid_to.is_some() && !old.is_live());
            assert!(old.content.contains("Stale"), "content never touched");
            let new = g.get_node(2).unwrap().unwrap();
            assert!(new.is_live() && new.superseded_by.is_none());
            // a stale retrieval hit on node 1 is delivered as node 2
            let got = crate::context::hydrate(&g, &[(1, 1.0), (3, 0.5)], NS, 5000);
            assert_eq!(
                got.nodes.iter().map(|(n, _)| n.id).collect::<Vec<_>>(),
                vec![2, 3]
            );
            assert_eq!(got.substitutions[0]["indexed_id"], 1);
            assert_eq!(got.substitutions[0]["delivered_id"], 2);
            let text = crate::context::render(&got.nodes, 4096, "roadmap").text;
            assert!(text.contains("feature X is cut") && !text.contains("ship feature X in Q1"));
        }
        let (_, listed) = list(&st, "/supersede/proposals?state=applied");
        assert_eq!(listed["count"], 1);
        assert_eq!(listed["proposals"][0]["approver"], "owner");
        cleanup(dir);
    }

    #[test]
    fn revision_change_after_proposal_is_409_and_applies_nothing() {
        for which in [1u64, 2] {
            let (st, dir) = fixture("rc");
            let p = propose_ok(&st, 1, 2);
            {
                let mut g = st.lock().unwrap();
                let mut n = g.get_node(which).unwrap().unwrap();
                n.content.push_str(" (edited after proposal)");
                g.put_node(&n).unwrap();
                g.commit().unwrap();
            }
            let before = (node_json(&st, 1), node_json(&st, 2));
            let (c, v) = approve(&st, &p);
            assert_eq!(c, 409, "{v}");
            assert_eq!(v["error"], "revision_changed");
            assert_eq!((node_json(&st, 1), node_json(&st, 2)), before);
            assert_eq!(list(&st, "/supersede/proposals?state=stale").1["count"], 1);
            // a stale proposal can never be applied afterwards
            assert_eq!(approve(&st, &p).0, 409);
            // a fresh proposal on the new revisions works
            let p2 = propose_ok(&st, 1, 2);
            assert_ne!(p2.id, p.id);
            assert_eq!(approve(&st, &p2).0, 200);
            cleanup(dir);
        }
    }

    #[test]
    fn replay_is_idempotent_and_conflicting_replays_refuse() {
        let (st, dir) = fixture("rp");
        let p = propose_ok(&st, 1, 2);
        assert_eq!(approve(&st, &p).0, 200);
        let after = (node_json(&st, 1), node_json(&st, 2));
        let stamp = st.lock().unwrap().change_stamp().unwrap();
        let (c, v) = approve(&st, &p);
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["already_applied"], true);
        assert_eq!((node_json(&st, 1), node_json(&st, 2)), after);
        assert_eq!(
            st.lock().unwrap().change_stamp().unwrap(),
            stamp,
            "replay writes nothing"
        );
        // reject of an applied proposal is a conflict, not a silent undo
        assert_eq!(
            decide_at(&st, &decide_body(&p, "reject"), Some(&pubhex()), 3000).0,
            409
        );
        assert_eq!((node_json(&st, 1), node_json(&st, 2)), after);
        cleanup(dir);
    }

    #[test]
    fn reject_leaves_nodes_unchanged_and_blocks_later_approve() {
        let (st, dir) = fixture("rj");
        let p = propose_ok(&st, 1, 2);
        let before = (node_json(&st, 1), node_json(&st, 2));
        let (c, v) = decide_at(&st, &decide_body(&p, "reject"), Some(&pubhex()), 2000);
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["proposal"]["state"], "rejected");
        assert_eq!((node_json(&st, 1), node_json(&st, 2)), before);
        assert_eq!(
            decide_at(&st, &decide_body(&p, "reject"), Some(&pubhex()), 2001).1["already_rejected"],
            true
        );
        assert_eq!(approve(&st, &p).0, 409);
        assert_eq!((node_json(&st, 1), node_json(&st, 2)), before);
        // re-proposing after a rejection creates a NEW pending proposal
        let p2 = propose_ok(&st, 1, 2);
        assert_ne!(p2.id, p.id);
        cleanup(dir);
    }

    #[test]
    fn crash_safety_proposal_persisted_before_apply_and_apply_is_atomic() {
        let (st, dir) = fixture("cr");
        let p = propose_ok(&st, 1, 2);
        drop(st); // process dies after propose
        let st = reopen(&dir);
        assert_eq!(
            list(&st, "/supersede/proposals").1["count"],
            1,
            "proposal survived"
        );
        // crash in the middle of apply: staged but never committed
        {
            let mut g = st.lock().unwrap();
            let mut old = g.get_node(1).unwrap().unwrap();
            old.superseded_by = Some(2);
            old.state = State::Superseded { by_id: 2 };
            g.put_node(&old).unwrap();
            let mut done = p.clone();
            done.state = "applied".into();
            stage_proposal(&mut g, &done).unwrap();
        }
        drop(st);
        let st = reopen(&dir);
        assert!(
            st.lock().unwrap().get_node(1).unwrap().unwrap().is_live(),
            "uncommitted apply vanished"
        );
        assert_eq!(
            list(&st, "/supersede/proposals").1["count"],
            1,
            "proposal still pending"
        );
        assert_eq!(approve(&st, &p).0, 200, "replay after crash applies");
        drop(st);
        // crash after commit: replay converges
        let st = reopen(&dir);
        assert_eq!(
            st.lock()
                .unwrap()
                .get_node(1)
                .unwrap()
                .unwrap()
                .superseded_by,
            Some(2)
        );
        assert_eq!(approve(&st, &p).1["already_applied"], true);
        cleanup(dir);
    }

    #[test]
    fn lock_needs_signature_is_idempotent_and_survives_reopen() {
        let (st, dir) = fixture("lk");
        let rev = revision(&st.lock().unwrap().get_node(2).unwrap().unwrap());
        let body = |action: &str, tok: &str| {
            json!({"node_id": 2, "action": action, "approver": "owner", "reason": "locked truth",
                   "approval_token": tok})
            .to_string()
            .into_bytes()
        };
        assert_eq!(
            lock_at(
                &st,
                &body("lock", &sig(&lock_message(2, &rev, "lock"))),
                None,
                5
            )
            .0,
            503
        );
        assert_eq!(lock_at(&st, &body("lock", "ab"), Some(&pubhex()), 5).0, 403);
        assert_eq!(
            lock_at(
                &st,
                &body("lock", &sig(&lock_message(2, &rev, "unlock"))),
                Some(&pubhex()),
                5
            )
            .0,
            403
        );
        assert!(!is_locked(&st.lock().unwrap(), 2));
        let tok = sig(&lock_message(2, &rev, "lock"));
        let (c, v) = lock_at(&st, &body("lock", &tok), Some(&pubhex()), 5);
        assert_eq!((c, v["already"].clone()), (200, json!(false)), "{v}");
        assert_eq!(
            lock_at(&st, &body("lock", &tok), Some(&pubhex()), 6).1["already"],
            true
        );
        assert!(is_locked(&st.lock().unwrap(), 2));
        drop(st);
        let st = reopen(&dir);
        assert!(is_locked(&st.lock().unwrap(), 2), "lock is durable");
        let utok = sig(&lock_message(2, &rev, "unlock"));
        assert_eq!(
            lock_at(&st, &body("unlock", &utok), Some(&pubhex()), 7).1["locked"],
            false
        );
        assert!(!is_locked(&st.lock().unwrap(), 2));
        cleanup(dir);
    }

    // ===================================================================================
    // Signed /supersede/decide vs a lock on the NEW node.
    // ===================================================================================

    fn mg_ns_lock(st: &Arc<Mutex<Store>>, ns: &str) {
        let mut g = st.lock().unwrap();
        g.ensure_table(NS_LOCKS).unwrap();
        g.put_raw(NS_LOCKS, ns.as_bytes(), b"{}").unwrap();
        g.commit().unwrap();
    }
    fn mg_pending(st: &Arc<Mutex<Store>>, id: &str) -> bool {
        load_proposal(&st.lock().unwrap(), id)
            .unwrap()
            .map_or(false, |p| p.state == "pending")
    }

    /// GAP-2: a node lock on the NEW node refuses (423, side "new"), nothing is written, the proposal stays pending
    /// and the SAME signed decision applies once the lock is lifted (the refusal did not consume the token).
    #[test]
    fn mg_signed_decide_refuses_a_locked_new_node_then_applies_after_unlock() {
        for on in [false, true] {
            let (st, dir) = fixture(if on { "mg-newlock1" } else { "mg-newlock0" });
            if on {
                enforce(&st);
            }
            let p = propose_ok(&st, 1, 2);
            assert_eq!(lock_node(&st, 2, "lock", None).0, 200);
            let before = (node_json(&st, 1), node_json(&st, 2));
            let (c, v) = approve(&st, &p);
            assert_eq!(
                (c, v["error"].as_str()),
                (423, Some("target_locked")),
                "enforce={on}: {v}"
            );
            assert_eq!(v["detail"]["node_id"], 2, "{v}");
            assert_eq!(v["detail"]["side"], "new", "{v}");
            assert_eq!(v["detail"]["locked_via"], "node:2", "{v}");
            assert_eq!(
                (node_json(&st, 1), node_json(&st, 2)),
                before,
                "a refused decision wrote"
            );
            assert!(mg_pending(&st, &p.id), "the proposal must stay pending");
            assert_eq!(lock_node(&st, 2, "unlock", None).0, 200);
            let (c, v) = approve(&st, &p);
            assert_eq!(
                (c, v["applied"].as_bool()),
                (200, Some(true)),
                "enforce={on}: {v}"
            );
            assert_eq!(
                st.lock()
                    .unwrap()
                    .get_node(1)
                    .unwrap()
                    .unwrap()
                    .superseded_by,
                Some(2)
            );
            cleanup(dir);
        }
    }

    /// The documented override is untouched: a lock on the OLD node, and a namespace lock covering BOTH nodes
    /// (the lock being overridden), still supersede through the signed route.
    #[test]
    fn mg_signed_decide_still_overrides_locks_on_the_old_node() {
        for on in [false, true] {
            let (st, dir) = fixture(if on { "mg-oldlock1" } else { "mg-oldlock0" });
            if on {
                enforce(&st);
            }
            let p = propose_ok(&st, 1, 2);
            assert_eq!(lock_node(&st, 1, "lock", None).0, 200);
            let (c, v) = approve(&st, &p);
            assert_eq!(
                (c, v["applied"].as_bool()),
                (200, Some(true)),
                "node-locked OLD, enforce={on}: {v}"
            );
            cleanup(dir);

            let (st, dir) = fixture(if on { "mg-nslock1" } else { "mg-nslock0" });
            if on {
                enforce(&st);
            }
            let p = propose_ok(&st, 1, 2);
            mg_ns_lock(&st, NS); // covers old AND new: the lock the signer is overriding
            let (c, v) = approve(&st, &p);
            assert_eq!(
                (c, v["applied"].as_bool()),
                (200, Some(true)),
                "ns-locked pair, enforce={on}: {v}"
            );
            cleanup(dir);
        }
    }

    /// A covering namespace lock on the NEW node that does NOT cover the old node is a different lock: refused.
    /// (propose_at requires equal namespaces, so the crafted proposal below is the only way to reach this clause.)
    #[test]
    fn mg_signed_decide_refuses_a_namespace_lock_that_covers_only_the_new_node() {
        let (st, dir) = fixture("mg-foreign-ns");
        {
            let mut g = st.lock().unwrap();
            g.put_node(&Node::new(
                4,
                "fact 4",
                "Replacement in another namespace.",
                "project/other",
                Class::Memory,
                "test",
                100,
            ))
            .unwrap();
            g.commit().unwrap();
        }
        let n4 = st.lock().unwrap().get_node(4).unwrap().unwrap();
        let mut p = propose_ok(&st, 1, 2);
        p.id = "sp-mg-cross".into();
        p.new_id = 4;
        p.new_rev = revision(&n4);
        {
            let mut g = st.lock().unwrap();
            stage_proposal(&mut g, &p).unwrap();
            commit_or_discard(&mut g).unwrap();
        }
        mg_ns_lock(&st, "project/other");
        let before = (node_json(&st, 1), node_json(&st, 4));
        let (c, v) = approve(&st, &p);
        assert_eq!(
            (c, v["error"].as_str()),
            (423, Some("target_locked")),
            "{v}"
        );
        assert_eq!(
            (
                v["detail"]["node_id"].clone(),
                v["detail"]["locked_via"].clone()
            ),
            (json!(4), json!("ns:project/other")),
            "{v}"
        );
        assert_eq!((node_json(&st, 1), node_json(&st, 4)), before);
        assert!(mg_pending(&st, "sp-mg-cross"));
        cleanup(dir);

        // Control: the lock covers the OLD node only (NS), the new node is unlocked: applies.
        let (st, dir) = fixture("mg-foreign-ns-ctl");
        {
            let mut g = st.lock().unwrap();
            g.put_node(&Node::new(
                4,
                "fact 4",
                "Replacement in another namespace.",
                "project/other",
                Class::Memory,
                "test",
                100,
            ))
            .unwrap();
            g.commit().unwrap();
        }
        let n4 = st.lock().unwrap().get_node(4).unwrap().unwrap();
        let mut p = propose_ok(&st, 1, 2);
        p.id = "sp-mg-cross".into();
        p.new_id = 4;
        p.new_rev = revision(&n4);
        {
            let mut g = st.lock().unwrap();
            stage_proposal(&mut g, &p).unwrap();
            commit_or_discard(&mut g).unwrap();
        }
        mg_ns_lock(&st, NS);
        let (c, v) = approve(&st, &p);
        assert_eq!((c, v["applied"].as_bool()), (200, Some(true)), "{v}");
        cleanup(dir);
    }

    /// An unreadable lock marker is not "unlocked": 503, nothing written, proposal pending.
    #[test]
    fn mg_signed_decide_fails_closed_on_an_unreadable_lock_marker() {
        let (st, dir) = fixture("mg-badlock");
        let p = propose_ok(&st, 1, 2);
        {
            let mut g = st.lock().unwrap();
            g.ensure_table(NS_LOCKS).unwrap();
            g.put_raw(NS_LOCKS, b"project/zzz", b"not json").unwrap();
            g.commit().unwrap();
        }
        let before = (node_json(&st, 1), node_json(&st, 2));
        let (c, v) = approve(&st, &p);
        assert_eq!(c, 503, "{v}");
        assert_eq!((node_json(&st, 1), node_json(&st, 2)), before);
        assert!(mg_pending(&st, &p.id));
        cleanup(dir);
    }
}

//! APPROVAL-V2 (engine-r11): owner decisions, plain lock flags, drift audit.
//!
//! Design intent: approval is a plain owner decision made in the UI (lock check
//! boxes per wiki page, e.g. roadmap or north star) rather than a signing key;
//! drift is reconciled by a reviewer and surfaced on a drift page that shows
//! what has been pruned.
//!
//! MODE. `SUBSTRATE_APPROVAL_MODE=owner|signed`; anything but the literal
//! `signed` is `owner` (the r11 default). `signed` is the pre-r11 ed25519 path
//! (`supersede::decide_at` / `lock_at`), kept byte-for-byte as the fallback.
//!
//! OWNER MODE. The engine binds 127.0.0.1 and refuses non-loopback peers
//! (wire.rs), so a decision is an owner decision made over the local wire: no
//! signature, but EVERY decision names `actor` + `reason` and lands as one row
//! in the append-only `owner_audit` table in the SAME commit as the change it
//! records (who, when, old -> new, why, which model, what evidence).
//!
//! FRONTIER-MODEL GATE. supersede / retire / prune / revert decided by a non-human actor must carry
//! `model`, and the model must match a prefix in `SUBSTRATE_DRIFT_MODELS`. An actor starting
//! `user:` is the owner and needs no model.
//!
//! LOCKS. `POST /lock {target, locked, actor}`: node, namespace (prefix) or
//! page (mx:// uri or vault note path, resolved to a node or a namespace).
//! A locked target cannot be superseded, retired, pruned or reverted through
//! these routes by ANYONE until it is unlocked (423 target_locked); with
//! `SUBSTRATE_LOCK_ENFORCE=1` the store's put_node guard additionally refuses
//! every other writer (bots, sleep, coordinator). Unlocking needs a `user:`
//! actor, so automation cannot unlock its way past a lock. The core-block
//! auto-succession exemption (supersede::Decider::block_succession) is
//! untouched.
//!
//! REPLAY / IDEMPOTENCY. Decisions are idempotent by state (already applied /
//! already locked / already reverted answer 200 with no write) and by an
//! optional `idempotency_key` (the first reply is stored and returned again).
//! "Proposer cannot approve its own proposal" does NOT apply in owner mode:
//! there is one owner and the audit row names who decided.
//!
//! NOTHING IS DELETED. Retire sets state Retired; prune moves reach to
//! Withheld (operator-withheld) keeping `reach_prior`; supersede keeps both
//! nodes. `POST /drift/revert` restores the exact pre-decision fields recorded
//! in the audit row. The audit table has no delete path; `reverted` is
//! computed at read time from later `revert` rows, never written back.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use crate::node::{Node, Reach, ReachReason, State};
use crate::store::Store;
use crate::supersede::{
    self, chain_reaches, commit_or_discard, err, err_detail, id_field, is_locked, load_proposal,
    node_locked, ns_lock_covering, ns_locks, parse, revision, stage_proposal, str_field, Decider,
    Proposal, Reply, LOCKS, NS_LOCKS,
};

pub const MODE_ENV: &str = "SUBSTRATE_APPROVAL_MODE";
pub const MODELS_ENV: &str = "SUBSTRATE_DRIFT_MODELS";
pub const DEFAULT_MODELS: &str = "model-large,model-xl,model-standard-5";
pub const AUDIT: &str = "owner_audit";
pub const AUDIT_META: &str = "owner_audit_meta";
pub const IDEM: &str = "owner_idempotency";
const SEQ_KEY: &[u8] = b"seq";
const MAX_EVIDENCE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Owner,
    Signed,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Owner => "owner",
            Mode::Signed => "signed",
        }
    }
}

thread_local! {
    static MODE_OVERRIDE: std::cell::Cell<Option<Mode>> = const { std::cell::Cell::new(None) };
}

/// Read per call (cheap) so the router follows the env; tests may override.
pub fn mode() -> Mode {
    if let Some(m) = MODE_OVERRIDE.with(|c| c.get()) {
        return m;
    }
    match std::env::var(MODE_ENV).as_deref().map(str::trim) {
        Ok("signed") => Mode::Signed,
        _ => Mode::Owner,
    }
}

#[cfg(test)]
pub fn set_mode_override(m: Option<Mode>) {
    MODE_OVERRIDE.with(|c| c.set(m));
}

pub fn is_owner_actor(actor: &str) -> bool {
    actor.trim().to_ascii_lowercase().starts_with("user:")
}

pub fn model_allowed(model: &str, allow: &str) -> bool {
    let m = model.trim().to_ascii_lowercase();
    !m.is_empty()
        && allow
            .split(',')
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .any(|p| m.starts_with(&p))
}

fn allowlist() -> String {
    std::env::var(MODELS_ENV)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_MODELS.to_owned())
}

/// The frontier-model gate for drift decisions.
pub fn model_gate(actor: &str, model: Option<&str>) -> Result<(), Reply> {
    if is_owner_actor(actor) {
        return Ok(());
    }
    let allow = allowlist();
    match model {
        None => Err(err_detail(
            403,
            "model_required",
            json!({"why": "non-owner drift decisions must name the deciding model", "allow": allow}),
        )),
        Some(m) if model_allowed(m, &allow) => Ok(()),
        Some(m) => Err(err_detail(
            403,
            "model_not_allowed",
            json!({"model": m, "allow": allow}),
        )),
    }
}

// ------------------------------------------------------------------ audit

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct AuditRow {
    pub id: u64,
    pub ts: i64,
    /// supersede | retire | prune | lock | unlock | reject | revert | plan-approve | plan-reject
    pub kind: String,
    pub actor: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub ns: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub evidence_ids: Vec<u64>,
    /// node:<id> | ns:<namespace> | proposal:<id> | plan:<id>
    pub target: String,
    #[serde(default)]
    pub node_id: Option<u64>,
    #[serde(default)]
    pub new_id: Option<u64>,
    #[serde(default)]
    pub proposal_id: Option<String>,
    #[serde(default)]
    pub page: Option<String>,
    /// Fields before / after the decision (the revert source of truth).
    #[serde(default)]
    pub before: Option<Value>,
    #[serde(default)]
    pub after: Option<Value>,
    /// For kind=revert: the audit id it undid.
    #[serde(default)]
    pub reverts: Option<u64>,
    pub mode: String,
    /// Stored false; computed at read time from later revert rows.
    #[serde(default)]
    pub reverted: bool,
    /// SD: hash of the node's decision state (lock projection + organization +
    /// owner_space + ACLs) before / after this decision. Absent on older rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_hash: Option<String>,
}

fn next_seq(s: &Store) -> Result<u64, String> {
    let prior = match s
        .get_raw_strict(AUDIT_META, SEQ_KEY)
        .map_err(|e| e.to_string())?
    {
        Some(v) => u64::from_be_bytes(v.try_into().map_err(|_| "corrupt audit sequence length")?),
        None => {
            let mut existing = false;
            s.for_each_raw_strict(AUDIT, &mut |_, _| {
                existing = true;
                false
            })
            .map_err(|e| e.to_string())?;
            if existing {
                return Err("missing audit sequence for existing audit rows".into());
            }
            0
        }
    };
    let next = prior.checked_add(1).ok_or("audit sequence exhausted")?;
    if s.get_raw_strict(AUDIT, &next.to_be_bytes())
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Err("audit sequence would overwrite an existing row".into());
    }
    Ok(next)
}

/// Stage one audit row (assigns its id). Committed with the decision.
pub fn stage_audit(s: &mut Store, row: &mut AuditRow) -> Result<u64, String> {
    s.ensure_table(AUDIT).map_err(|e| e.to_string())?;
    s.ensure_table(AUDIT_META).map_err(|e| e.to_string())?;
    let id = next_seq(s)?;
    row.id = id;
    row.reverted = false;
    if row.mode.is_empty() {
        row.mode = "owner".into();
    }
    let bytes = serde_json::to_vec(row).map_err(|e| e.to_string())?;
    s.put_raw(AUDIT, &id.to_be_bytes(), &bytes)
        .map_err(|e| e.to_string())?;
    s.put_raw(AUDIT_META, SEQ_KEY, &id.to_be_bytes())
        .map_err(|e| e.to_string())
        .map(|_| id)
}

/// Every audit row, oldest first, with `reverted` computed.
pub fn all_audit(s: &Store) -> Result<Vec<AuditRow>, String> {
    let mut out: Vec<AuditRow> = vec![];
    let mut bad = None;
    s.for_each_raw_strict(
        AUDIT,
        &mut |k, v| match serde_json::from_slice::<AuditRow>(v) {
            Ok(r) => {
                if k != r.id.to_be_bytes() {
                    bad = Some("audit key/id mismatch".into());
                    return false;
                }
                out.push(r);
                true
            }
            Err(e) => {
                bad = Some(e.to_string());
                false
            }
        },
    )
    .map_err(|e| e.to_string())?;
    if let Some(e) = bad {
        return Err(format!("corrupt audit row: {e}"));
    }
    out.sort_by_key(|r| r.id);
    let undone: BTreeSet<u64> = out
        .iter()
        .filter(|r| r.kind == "revert")
        .filter_map(|r| r.reverts)
        .collect();
    for r in out.iter_mut() {
        r.reverted = undone.contains(&r.id);
    }
    Ok(out)
}

// ------------------------------------------------------- snapshot / restore

/// The fields a drift decision changes (and a revert restores). Content,
/// title and namespace are never touched by any owner route.
pub fn snap(n: &Node) -> Value {
    json!({
        "state": n.state,
        "superseded_by": n.superseded_by,
        "valid_to": n.valid_to,
        "invalidate_reason": n.invalidate_reason,
        "reach": n.reach,
        "reach_reason": n.reach_reason,
        "reach_prior": n.reach_prior,
        "reach_changed_at": n.reach_changed_at,
    })
}

/// SD: `snap` plus `consolidated_into` when the recorded snapshot carries it
/// (scoped sleep-dedup audit rows). Rows without the key compare exactly as before.
fn snap_like(n: &Node, recorded: &Value) -> Value {
    let mut v = snap(n);
    if recorded.get("consolidated_into").is_some() {
        v["consolidated_into"] = json!(n.consolidated_into);
    }
    v
}

fn restore(n: &mut Node, v: &Value) -> Result<(), String> {
    fn f<T: serde::de::DeserializeOwned>(v: &Value, k: &str) -> Result<T, String> {
        serde_json::from_value(v.get(k).cloned().unwrap_or(Value::Null))
            .map_err(|e| format!("{k}: {e}"))
    }
    n.state = f(v, "state")?;
    n.superseded_by = f(v, "superseded_by")?;
    n.valid_to = f(v, "valid_to")?;
    n.invalidate_reason = f(v, "invalidate_reason")?;
    n.reach = f(v, "reach")?;
    n.reach_reason = f(v, "reach_reason")?;
    n.reach_prior = f(v, "reach_prior")?;
    n.reach_changed_at = f(v, "reach_changed_at")?;
    if v.get("consolidated_into").is_some() {
        n.consolidated_into = f(v, "consolidated_into")?;
    }
    Ok(())
}

// ------------------------------------------------------------ request common

#[derive(Debug, Clone, Default)]
pub struct Common {
    pub actor: String,
    pub model: Option<String>,
    pub reason: String,
    pub evidence_ids: Vec<u64>,
    pub project: Option<String>,
    pub idempotency_key: Option<String>,
}

pub(crate) fn common(req: &Value, need_reason: bool) -> Result<Common, Reply> {
    let actor = str_field(req, "actor", 128)
        .or_else(|| str_field(req, "approver", 128))
        .ok_or_else(|| err(400, "actor required (1..128 bytes)"))?;
    let reason = match str_field(req, "reason", 2000) {
        Some(r) => r.to_owned(),
        None if req
            .get("reason")
            .and_then(|v| v.as_str())
            .map_or(false, |r| r.len() > 2000) =>
        {
            return Err(err(400, "reason too long (max 2000 bytes)"))
        }
        None if need_reason => return Err(err(400, "reason required (1..2000 bytes)")),
        None => String::new(),
    };
    let evidence_ids = match req.get("evidence_ids") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) if a.len() <= MAX_EVIDENCE => {
            let ids: Option<Vec<u64>> = a.iter().map(|x| x.as_u64()).collect();
            ids.ok_or_else(|| err(400, "evidence_ids must be node ids"))?
        }
        _ => {
            return Err(err(
                400,
                "evidence_ids must be an array of at most 64 node ids",
            ))
        }
    };
    Ok(Common {
        actor: actor.to_owned(),
        model: str_field(req, "model", 128).map(str::to_owned),
        reason,
        evidence_ids,
        project: str_field(req, "project", 256).map(str::to_owned),
        idempotency_key: str_field(req, "idempotency_key", 256).map(str::to_owned),
    })
}

fn idem_key(k: &str) -> Vec<u8> {
    blake3::hash(k.as_bytes()).as_bytes().to_vec()
}

fn idem_get(s: &Store, c: &Common) -> Option<Reply> {
    let k = c.idempotency_key.as_deref()?;
    match s.get_raw(IDEM, &idem_key(k)) {
        Ok(Some(b)) => {
            let mut v: Value = serde_json::from_slice(&b).ok()?;
            v["replayed"] = json!(true);
            Some((200, v))
        }
        _ => None,
    }
}

fn idem_stage(s: &mut Store, c: &Common, reply: &Value) -> Result<(), String> {
    let Some(k) = c.idempotency_key.as_deref() else {
        return Ok(());
    };
    s.ensure_table(IDEM).map_err(|e| e.to_string())?;
    s.put_raw(IDEM, &idem_key(k), reply.to_string().as_bytes())
        .map_err(|e| e.to_string())
}

fn project_of(c: &Common, n: &Node) -> Option<String> {
    c.project
        .clone()
        .or_else(|| n.organization.as_ref().map(|o| o.project_id().to_owned()))
}

fn row(kind: &str, c: &Common, n: Option<&Node>, target: String, now: i64) -> AuditRow {
    AuditRow {
        ts: now,
        kind: kind.into(),
        actor: c.actor.clone(),
        model: c.model.clone(),
        project: n
            .and_then(|n| project_of(c, n))
            .or_else(|| c.project.clone()),
        ns: n.map(|n| n.namespace.clone()),
        reason: c.reason.clone(),
        evidence_ids: c.evidence_ids.clone(),
        target,
        node_id: n.map(|n| n.id),
        mode: "owner".into(),
        ..Default::default()
    }
}

fn locked_reply(s: &Store, id: u64) -> Reply {
    let via = if node_locked(s, id) {
        format!("node:{id}")
    } else {
        let locks = ns_locks(s);
        match s.get_node(id) {
            Ok(Some(n)) => ns_lock_covering(&locks, &n.namespace)
                .map(|ns| format!("ns:{ns}"))
                .unwrap_or_default(),
            _ => String::new(),
        }
    };
    err_detail(
        423,
        "target_locked",
        json!({"node_id": id, "locked_via": via,
        "why": "a locked target cannot be changed by anyone until it is unlocked (POST /lock locked:false)"}),
    )
}

fn engine_block_lock(s: &Store, id: u64) -> bool {
    match s.get_raw(LOCKS, &id.to_be_bytes()) {
        Ok(Some(b)) => serde_json::from_slice::<Value>(&b)
            .ok()
            .and_then(|v| {
                v.get("approver")
                    .and_then(|a| a.as_str())
                    .map(|a| a == "engine:block-builder")
            })
            .unwrap_or(false),
        _ => false,
    }
}

/// Is `old` locked against an owner supersede by `new`? Core-block
/// exemption: the head lock the block builder places on every head is a
/// succession marker, not an owner lock, so a curated core-block candidate
/// can replace that head. A namespace lock or an owner node lock refuses.
pub fn refused_lock(s: &Store, old: &Node, new: Option<&Node>) -> bool {
    if !is_locked(s, old.id) {
        return false;
    }
    if ns_lock_covering(&ns_locks(s), &old.namespace).is_some() {
        return true;
    }
    let block_pair = old.block.is_some() && new.map_or(false, |n| n.block.is_some());
    !(block_pair && engine_block_lock(s, old.id))
}

/// SD: owner SUPERSEDE lock boundary, independent of SUBSTRATE_LOCK_ENFORCE (the
/// global default is not changed; only the owner supersede paths call this).
/// Returns the id of the first locked side: a node lock, or a covering namespace
/// lock (page locks resolve to node / namespace locks), on `old` OR `new`. The
/// core-block succession marker keeps its existing exemption on either side.
pub fn supersede_lock_refusal(s: &Store, old: &Node, new: &Node) -> Option<u64> {
    let nsl = ns_locks(s);
    let block_pair = old.block.is_some() && new.block.is_some();
    for n in [old, new] {
        if ns_lock_covering(&nsl, &n.namespace).is_some() {
            return Some(n.id);
        }
        if node_locked(s, n.id) && !(block_pair && engine_block_lock(s, n.id)) {
            return Some(n.id);
        }
    }
    None
}

fn guard<T>(r: Result<T, String>, s: &mut Store, what: &str) -> Result<T, Reply> {
    r.map_err(|e| {
        let _ = s.discard_staged();
        err(500, &format!("{what}, nothing changed: {e}"))
    })
}

// ------------------------------------------------------------- supersede

/// Apply a pending (or freshly built) proposal as an owner decision. Caller
/// holds the store lock, has run the model gate and the lock check.
fn apply_proposal(s: &mut Store, mut p: Proposal, c: &Common, now: i64) -> Reply {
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
    let (old, new) = match (s.get_node(p.old_id), s.get_node(p.new_id)) {
        (Ok(o), Ok(n)) => (o, n),
        (Err(e), _) | (_, Err(e)) => return err(500, &e.to_string()),
    };
    let (Some(mut old), Some(mut new)) = (old, new) else {
        return stale(s, p, "a node no longer exists");
    };
    if revision(&old) != p.old_rev {
        return stale(s, p, "old node revision changed since proposal");
    }
    if revision(&new) != p.new_rev {
        return stale(s, p, "new node revision changed since proposal");
    }
    if !old.is_live()
        || !new.is_live()
        || old.superseded_by.is_some()
        || new.superseded_by.is_some()
    {
        return stale(s, p, "node no longer live/unsuperseded");
    }
    match chain_reaches(s, p.new_id, p.old_id) {
        Ok(false) => {}
        Ok(true) => return stale(s, p, "supersession would create a cycle"),
        Err(e) => return err(500, &e),
    }
    if refused_lock(s, &old, Some(&new)) {
        return locked_reply(s, old.id);
    }
    // SD: owner supersede lock boundary (see `supersede_lock_refusal`): a node lock or
    // covering namespace lock on EITHER side refuses, regardless of the SUBSTRATE_LOCK_ENFORCE setting.
    if let Err(e) = crate::scoped::validate_lock_tables(s) {
        return err(503, &e.to_string());
    }
    if let Some(locked_id) = supersede_lock_refusal(s, &old, &new) {
        return locked_reply(s, locked_id);
    }
    // SD: organization / owner_space / ACL equality. The namespace is not compared here
    // (only `/supersede/apply` may cross it, and only with the explicit flag).
    if let Some(why) = crate::scoped::scope_mismatch(&old, &new) {
        return err(422, why);
    }
    let decider = Decider::owner_checked(&c.actor);
    let before = snap(&old);
    let before_hash = crate::scoped::decision_hash(&old);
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
            "superseded by node {} via owner decision {} ({})",
            p.new_id, p.id, c.actor
        ));
    }
    p.state = "applied".into();
    p.decided_at = Some(now);
    p.approver = Some(c.actor.clone());
    p.decision_token = None;
    let mut a = row("supersede", c, Some(&old), format!("node:{}", old.id), now);
    a.new_id = Some(p.new_id);
    a.proposal_id = Some(p.id.clone());
    a.before = Some(before);
    a.after = Some(snap(&old));
    a.before_hash = Some(before_hash);
    a.after_hash = Some(crate::scoped::decision_hash(&old));
    let staged = s
        .put_node_approved(&old, &decider.approve(old.id))
        .map_err(|e| e.to_string())
        .and_then(|_| crate::block::promote_candidate(s, &mut new, now))
        .and_then(|_| stage_proposal(s, &p))
        .and_then(|_| stage_audit(s, &mut a));
    if let Err(r) = guard(staged, s, "apply failed") {
        return r;
    }
    let reply = json!({"applied": true, "already_applied": false, "old_id": p.old_id,
                       "new_id": p.new_id, "audit_id": a.id, "proposal": p});
    if let Err(r) = guard(idem_stage(s, c, &reply), s, "apply failed") {
        return r;
    }
    if let Err(e) = commit_or_discard(s) {
        return err(500, &format!("apply commit failed, nothing changed: {e}"));
    }
    (200, reply)
}

pub fn decide_at(store: &Arc<Mutex<Store>>, body: &[u8], now: i64) -> Reply {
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
    let c = match common(&req, true) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if decision == "approve" {
        if let Err(r) = model_gate(&c.actor, c.model.as_deref()) {
            return r;
        }
    }
    let mut s = store.lock().unwrap();
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    if let Some(r) = idem_get(&s, &c) {
        return r;
    }
    let mut p = match load_proposal(&s, pid) {
        Ok(Some(p)) => p,
        Ok(None) => return err(404, "no_such_proposal"),
        Err(e) => return err(500, &e),
    };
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
        p.approver = Some(c.actor.clone());
        let old = s.get_node(p.old_id).ok().flatten();
        let mut a = row(
            "reject",
            &c,
            old.as_ref(),
            format!("proposal:{}", p.id),
            now,
        );
        a.node_id = Some(p.old_id);
        a.new_id = Some(p.new_id);
        a.proposal_id = Some(p.id.clone());
        let staged = stage_proposal(&mut s, &p).and_then(|_| stage_audit(&mut s, &mut a));
        let reply =
            json!({"rejected": true, "already_rejected": false, "audit_id": a.id, "proposal": p});
        if let Err(r) = guard(
            staged.and_then(|_| idem_stage(&mut s, &c, &reply)),
            &mut s,
            "decision not persisted",
        ) {
            return r;
        }
        if let Err(e) = commit_or_discard(&mut s) {
            return err(500, &format!("decision not persisted: {e}"));
        }
        return (200, reply);
    }
    // Converge: already carries this supersession.
    if let Ok(Some(o)) = s.get_node(p.old_id) {
        if o.superseded_by == Some(p.new_id) {
            return (
                200,
                json!({"applied": true, "already_applied": true, "proposal": p}),
            );
        }
    }
    apply_proposal(&mut s, p, &c, now)
}

/// `POST /supersede/apply {old_id, new_id, actor, reason, model?, evidence_ids?, project?,
/// idempotency_key?}`: the coordinator's one-call supersede for its reviewed backlog.
pub fn apply_at(store: &Arc<Mutex<Store>>, body: &[u8], now: i64) -> Reply {
    let req = match parse(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (Some(old_id), Some(new_id)) = (id_field(&req, "old_id"), id_field(&req, "new_id")) else {
        return err(400, "old_id and new_id must be node ids");
    };
    let c = match common(&req, true) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = model_gate(&c.actor, c.model.as_deref()) {
        return r;
    }
    if old_id == new_id {
        return err(422, "same_node");
    }
    let mut s = store.lock().unwrap();
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    if let Some(r) = idem_get(&s, &c) {
        return r;
    }
    let get = |s: &Store, id: u64| match s.get_node(id) {
        Ok(Some(n)) => Ok(n),
        Ok(None) => Err(err_detail(404, "no_such_node", json!({"id": id}))),
        Err(e) => Err(err(500, &e.to_string())),
    };
    let old = match get(&s, old_id) {
        Ok(n) => n,
        Err(r) => return r,
    };
    let new = match get(&s, new_id) {
        Ok(n) => n,
        Err(r) => return r,
    };
    if old.superseded_by == Some(new_id) {
        return (
            200,
            json!({"applied": true, "already_applied": true, "old_id": old_id, "new_id": new_id}),
        );
    }
    if refused_lock(&s, &old, Some(&new)) {
        return locked_reply(&s, old_id);
    }
    // Corrections are often saved in a sibling namespace (e.g. "..." vs
    // "...-CORRECTION").
    let cross_ns = req
        .get("allow_cross_namespace")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let checks = [
        (!old.is_live(), "old_not_live"),
        (!new.is_live(), "new_not_live"),
        (old.superseded_by.is_some(), "old_already_superseded"),
        (new.superseded_by.is_some(), "new_already_superseded"),
        (
            old.namespace != new.namespace && !cross_ns,
            "namespace_mismatch",
        ),
        (
            old.organization != new.organization,
            "organization_mismatch",
        ),
    ];
    if let Some((_, e)) = checks.iter().find(|(bad, _)| *bad) {
        return err(422, e);
    }
    // SD: owner supersede lock boundary on BOTH nodes, regardless of
    // SUBSTRATE_LOCK_ENFORCE (global default untouched; owner supersede paths only).
    if let Err(e) = crate::scoped::validate_lock_tables(&s) {
        return err(503, &e.to_string());
    }
    if let Some(locked_id) = supersede_lock_refusal(&s, &old, &new) {
        return locked_reply(&s, locked_id);
    }
    // SD: organization / owner_space / ACLs must match. `allow_cross_namespace`
    // still governs the namespace check above and nothing else.
    if let Some(why) = crate::scoped::scope_mismatch(&old, &new) {
        return err(422, why);
    }
    match chain_reaches(&s, new_id, old_id) {
        Ok(false) => {}
        Ok(true) => return err(422, "supersession_cycle"),
        Err(e) => return err(500, &e),
    }
    let (old_rev, new_rev) = (revision(&old), revision(&new));
    let existing = match supersede::all_proposals(&s) {
        Ok(v) => v,
        Err(e) => return err(500, &e),
    };
    // Reuse a matching pending proposal (the reviewed backlog item) so it is
    // finalised rather than left dangling.
    let p = match existing.into_iter().find(|p| {
        p.state == "pending"
            && p.old_id == old_id
            && p.new_id == new_id
            && p.old_rev == old_rev
            && p.new_rev == new_rev
    }) {
        Some(p) => p,
        None => {
            let mut nonce = 0u32;
            let pid = loop {
                let cand = format!(
                    "sp-{}",
                    &blake3::hash(
                        format!(
                            "apply|{old_id}|{new_id}|{old_rev}|{new_rev}|{now}|{}|{nonce}",
                            c.actor
                        )
                        .as_bytes(),
                    )
                    .to_hex()[..24]
                );
                match load_proposal(&s, &cand) {
                    Ok(None) => break cand,
                    Ok(Some(_)) => nonce += 1,
                    Err(e) => return err(500, &e),
                }
            };
            Proposal {
                id: pid,
                old_id,
                new_id,
                old_rev,
                new_rev,
                reason: c.reason.clone(),
                proposer: c.actor.clone(),
                created_at: now,
                state: "pending".into(),
                old_locked: false,
                decided_at: None,
                approver: None,
                decision_token: None,
                note: Some("owner /supersede/apply".into()),
            }
        }
    };
    apply_proposal(&mut s, p, &c, now)
}

// ------------------------------------------------------- retire / prune

fn node_decision(store: &Arc<Mutex<Store>>, body: &[u8], now: i64, kind: &str) -> Reply {
    let req = match parse(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(id) = id_field(&req, "node_id") else {
        return err(400, "node_id required");
    };
    let c = match common(&req, true) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = model_gate(&c.actor, c.model.as_deref()) {
        return r;
    }
    let mut s = store.lock().unwrap();
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    if let Err(error) = crate::scoped::validate_lock_tables(&s) {
        return err(503, &error.to_string());
    }
    if let Some(r) = idem_get(&s, &c) {
        return r;
    }
    let mut n = match s.get_node(id) {
        Ok(Some(n)) => n,
        Ok(None) => return err_detail(404, "no_such_node", json!({"id": id})),
        Err(e) => return err(500, &e.to_string()),
    };
    let already = match kind {
        "retire" => matches!(n.state, State::Retired { .. }),
        _ => n.reach == Reach::Withheld && n.reach_reason == ReachReason::OperatorWithheld,
    };
    if already {
        return (200, json!({"node_id": id, "kind": kind, "already": true}));
    }
    if is_locked(&s, id) {
        return locked_reply(&s, id);
    }
    if kind == "retire" && !n.is_live() {
        return err(422, "node_not_live");
    }
    let Some(decider) = Decider::owner(&s, &c.actor, id) else {
        return locked_reply(&s, id);
    };
    let before = snap(&n);
    if kind == "retire" {
        n.state = State::Retired {
            reason: format!("owner retire ({}): {}", c.actor, c.reason),
        };
        if n.valid_to.is_none() {
            n.valid_to = Some(now.max(n.valid_from));
        }
        if n.invalidate_reason.is_none() {
            n.invalidate_reason = Some(format!("retired by owner decision ({})", c.actor));
        }
    } else {
        if n.reach_prior.is_none() {
            n.reach_prior = Some((n.reach, n.reach_reason));
        }
        n.reach = Reach::Withheld;
        n.reach_reason = ReachReason::OperatorWithheld;
        n.reach_changed_at = Some(now);
    }
    let mut a = row(kind, &c, Some(&n), format!("node:{id}"), now);
    a.before = Some(before);
    a.after = Some(snap(&n));
    let staged = s
        .put_node_approved(&n, &decider.approve(id))
        .map_err(|e| e.to_string())
        .and_then(|_| stage_audit(&mut s, &mut a));
    let reply = json!({"node_id": id, "kind": kind, "already": false, "audit_id": a.id});
    if let Err(r) = guard(
        staged.and_then(|_| idem_stage(&mut s, &c, &reply)),
        &mut s,
        &format!("{kind} failed"),
    ) {
        return r;
    }
    if let Err(e) = commit_or_discard(&mut s) {
        return err(500, &format!("{kind} commit failed, nothing changed: {e}"));
    }
    (200, reply)
}

/// `POST /retire {node_id, actor, reason, model?, evidence_ids?}`.
pub fn retire_at(store: &Arc<Mutex<Store>>, body: &[u8], now: i64) -> Reply {
    node_decision(store, body, now, "retire")
}

/// `POST /prune {node_id, actor, reason, model?, evidence_ids?}`: reach ->
/// withheld (operator decision); reversible, never deleted.
pub fn prune_at(store: &Arc<Mutex<Store>>, body: &[u8], now: i64) -> Reply {
    node_decision(store, body, now, "prune")
}

// ---------------------------------------------------------------- revert

/// `POST /drift/revert {audit_id, actor, reason?, model?}`: restore the
/// node fields recorded before a supersede / retire / prune decision.
pub fn revert_at(store: &Arc<Mutex<Store>>, body: &[u8], now: i64) -> Reply {
    let req = match parse(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(aid) = id_field(&req, "audit_id") else {
        return err(400, "audit_id required");
    };
    let mut c = match common(&req, false) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if c.reason.is_empty() {
        c.reason = format!("revert of audit {aid}");
    }
    if let Err(r) = model_gate(&c.actor, c.model.as_deref()) {
        return r;
    }
    let mut s = store.lock().unwrap();
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    if let Err(error) = crate::scoped::validate_lock_tables(&s) {
        return err(503, &error.to_string());
    }
    if let Some(r) = idem_get(&s, &c) {
        return r;
    }
    let rows = match all_audit(&s) {
        Ok(r) => r,
        Err(e) => return err(500, &e),
    };
    let Some(orig) = rows.iter().find(|r| r.id == aid).cloned() else {
        return err(404, "no_such_audit_row");
    };
    if !matches!(
        orig.kind.as_str(),
        "supersede" | "retire" | "prune" | "dedup"
    ) {
        return err_detail(
            422,
            "not_revertible",
            json!({"kind": orig.kind,
            "why": "only supersede, retire, prune and dedup are reverted; locks are toggled with POST /lock"}),
        );
    }
    if orig.reverted {
        return (
            200,
            json!({"reverted": true, "already_reverted": true, "audit_id": aid}),
        );
    }
    let (Some(id), Some(before), Some(after)) =
        (orig.node_id, orig.before.clone(), orig.after.clone())
    else {
        return err(500, "audit row lacks node/before/after");
    };
    let mut n = match s.get_node(id) {
        Ok(Some(n)) => n,
        Ok(None) => return err(409, "node_missing"),
        Err(e) => return err(500, &e.to_string()),
    };
    if is_locked(&s, id) {
        return locked_reply(&s, id);
    }
    if snap_like(&n, &after) != after {
        return err_detail(
            409,
            "changed_since_decision",
            json!({"node_id": id, "now": snap_like(&n, &after), "recorded_after": after}),
        );
    }
    // SD: ACL / owner_space / lock-projection drift that `snap` cannot see.
    if let Some(h) = orig.after_hash.as_deref() {
        let now_hash = crate::scoped::decision_hash(&n);
        if now_hash != h {
            return err_detail(
                409,
                "changed_since_decision",
                json!({"node_id": id, "now_hash": now_hash, "recorded_after_hash": h}),
            );
        }
    }
    let Some(decider) = Decider::owner(&s, &c.actor, id) else {
        return locked_reply(&s, id);
    };
    if let Err(e) = restore(&mut n, &before) {
        return err(500, &format!("restore failed: {e}"));
    }
    let mut a = row("revert", &c, Some(&n), orig.target.clone(), now);
    a.reverts = Some(aid);
    a.new_id = orig.new_id;
    a.proposal_id = orig.proposal_id.clone();
    a.project = orig.project.clone().or(a.project);
    a.before = Some(after);
    a.after = Some(snap(&n));
    a.before_hash = orig.after_hash.clone();
    a.after_hash = Some(crate::scoped::decision_hash(&n));
    let staged = s
        .put_node_approved(&n, &decider.approve(id))
        .map_err(|e| e.to_string())
        .and_then(|_| stage_audit(&mut s, &mut a));
    let reply = json!({"reverted": true, "already_reverted": false, "audit_id": aid,
                       "revert_audit_id": a.id, "node_id": id});
    if let Err(r) = guard(
        staged.and_then(|_| idem_stage(&mut s, &c, &reply)),
        &mut s,
        "revert failed",
    ) {
        return r;
    }
    if let Err(e) = commit_or_discard(&mut s) {
        return err(500, &format!("revert commit failed, nothing changed: {e}"));
    }
    (200, reply)
}

// ----------------------------------------------------------------- locks

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Node(u64),
    Ns(String),
}

impl Target {
    pub fn canonical(&self) -> String {
        match self {
            Target::Node(id) => format!("node:{id}"),
            Target::Ns(ns) => format!("ns:{ns}"),
        }
    }
}

fn clean_ns(ns: &str) -> Option<String> {
    let t = ns.trim().trim_matches('/').to_owned();
    (!t.is_empty() && t.len() <= 512).then_some(t)
}

/// Resolve a lock target. Accepted forms:
///   123 | "123" | "node:123"            -> node
///   "ns:a/b" | "namespace:a/b"          -> namespace prefix a/b
///   "page:mx://scope/a/b/slug-<b36>"    -> node (W3-P1 leaf uri)
///   "page:mx://scope/a/b/"              -> namespace a/b (dir uri)
///   "page:Notes/a/b/slug-<id>.md"       -> node (W3-P5 vault note)
///   "page:Notes/a/b/"                   -> namespace a/b (vault folder)
/// (`page:` is optional before `mx://` and before a `.md` path.)
pub fn resolve_target(t: &Value) -> Result<(Target, Option<String>), String> {
    if let Some(id) = t.as_u64() {
        return Ok((Target::Node(id), None));
    }
    let raw = t
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 1024)
        .ok_or("target must be a node id or a string (1..1024 bytes)")?;
    if let Ok(id) = raw.parse::<u64>() {
        return Ok((Target::Node(id), None));
    }
    if let Some(v) = raw.strip_prefix("node:") {
        return v
            .trim()
            .parse::<u64>()
            .map(|id| (Target::Node(id), None))
            .map_err(|_| "bad node id".into());
    }
    for p in ["ns:", "namespace:"] {
        if let Some(v) = raw.strip_prefix(p) {
            return clean_ns(v)
                .map(|ns| (Target::Ns(ns), None))
                .ok_or_else(|| "bad namespace".into());
        }
    }
    let page = raw.strip_prefix("page:").map(str::trim).unwrap_or(raw);
    let is_page =
        raw.starts_with("page:") || page.starts_with(crate::paths::SCHEME) || page.ends_with(".md");
    if !is_page {
        return Err(
            "target must be N | node:N | ns:<namespace> | page:<mx:// uri or vault path>".into(),
        );
    }
    if page.starts_with(crate::paths::SCHEME) {
        if crate::paths::is_dir_uri(page) {
            let body = &page[crate::paths::SCHEME.len()..];
            let ns: Vec<&str> = body.split('/').filter(|x| !x.is_empty()).skip(1).collect();
            return clean_ns(&ns.join("/"))
                .map(|ns| (Target::Ns(ns), Some(raw.to_owned())))
                .ok_or_else(|| "a scope root cannot be locked".into());
        }
        return crate::paths::leaf_id(page)
            .map(|id| (Target::Node(id), Some(raw.to_owned())))
            .ok_or_else(|| "mx:// leaf uri has no id suffix".into());
    }
    let rel = page.strip_prefix("Notes/").unwrap_or(page);
    if let Some(stem) = rel.strip_suffix(".md") {
        let base = stem.rsplit('/').next().unwrap_or(stem);
        return base
            .rsplit('-')
            .next()
            .and_then(|x| x.parse::<u64>().ok())
            .map(|id| (Target::Node(id), Some(raw.to_owned())))
            .ok_or_else(|| "vault note name has no -<id> suffix".into());
    }
    if rel.ends_with('/') {
        return clean_ns(rel)
            .map(|ns| (Target::Ns(ns), Some(raw.to_owned())))
            .ok_or_else(|| "bad vault folder".into());
    }
    Err("unrecognised page target".into())
}

/// Also accepts the legacy `{node_id, action}` shape.
pub fn lock_at(store: &Arc<Mutex<Store>>, body: &[u8], now: i64) -> Reply {
    let req = match parse(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (target, page) = match req.get("target") {
        Some(t) => match resolve_target(t) {
            Ok(x) => x,
            Err(e) => return err(400, &e),
        },
        None => match id_field(&req, "node_id") {
            Some(id) => (Target::Node(id), None),
            None => return err(400, "target required"),
        },
    };
    let want = match (
        req.get("locked").and_then(|v| v.as_bool()),
        str_field(&req, "action", 8),
    ) {
        (Some(b), _) => b,
        (None, Some("lock")) => true,
        (None, Some("unlock")) => false,
        _ => return err(400, "locked must be true or false"),
    };
    let c = match common(&req, false) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !want && !is_owner_actor(&c.actor) {
        return err_detail(
            403,
            "unlock_requires_owner",
            json!({"why": "only a user:* actor can unlock; automation cannot unlock its way past a lock"}),
        );
    }
    let mut s = store.lock().unwrap();
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    if let Some(r) = idem_get(&s, &c) {
        return r;
    }
    let canon = target.canonical();
    let (was, node) = match &target {
        Target::Node(id) => {
            let n = match s.get_node(*id) {
                Ok(Some(n)) => n,
                Ok(None) => return err(404, "no_such_node"),
                Err(e) => return err(500, &e.to_string()),
            };
            (node_locked(&s, *id), Some(n))
        }
        Target::Ns(ns) => (
            matches!(s.get_raw(NS_LOCKS, ns.as_bytes()), Ok(Some(_))),
            None,
        ),
    };
    // An engine core-block head lock is upgraded to an owner lock (so the
    // core-block curated-change exemption stops applying to that head).
    let upgrade = want && was && matches!(&target, Target::Node(id) if engine_block_lock(&s, *id));
    if was == want && !upgrade {
        return (
            200,
            json!({"target": canon, "locked": want, "already": true, "page": page}),
        );
    }
    if want {
        if let Some(n) = &node {
            if !n.is_live() {
                return err(422, "node_not_live");
            }
        }
    }
    let rec = json!({"target": canon, "node_id": node.as_ref().map(|n| n.id),
        "locked_at": now, "approver": c.actor, "actor": c.actor, "reason": c.reason,
        "rev_at_lock": node.as_ref().map(revision), "token": "", "mode": "owner", "page": page});
    let staged: Result<(), String> = match (&target, want) {
        (Target::Node(id), true) => {
            s.ensure_table(LOCKS)
                .map_err(|e| e.to_string())
                .and_then(|_| {
                    s.put_raw(LOCKS, &id.to_be_bytes(), rec.to_string().as_bytes())
                        .map_err(|e| e.to_string())
                })
        }
        (Target::Node(id), false) => s
            .del_raw(LOCKS, &id.to_be_bytes())
            .map(|_| ())
            .map_err(|e| e.to_string()),
        (Target::Ns(ns), true) => s
            .ensure_table(NS_LOCKS)
            .map_err(|e| e.to_string())
            .and_then(|_| {
                s.put_raw(NS_LOCKS, ns.as_bytes(), rec.to_string().as_bytes())
                    .map_err(|e| e.to_string())
            }),
        (Target::Ns(ns), false) => s
            .del_raw(NS_LOCKS, ns.as_bytes())
            .map(|_| ())
            .map_err(|e| e.to_string()),
    };
    let kind = if want { "lock" } else { "unlock" };
    let mut a = row(kind, &c, node.as_ref(), canon.clone(), now);
    if let Target::Ns(ns) = &target {
        a.ns = Some(ns.clone());
    }
    a.page = page.clone();
    a.before = Some(json!({"locked": was}));
    a.after = Some(json!({"locked": want}));
    let staged = staged.and_then(|_| stage_audit(&mut s, &mut a));
    let reply =
        json!({"target": canon, "locked": want, "already": false, "page": page, "audit_id": a.id});
    if let Err(r) = guard(
        staged.and_then(|_| idem_stage(&mut s, &c, &reply)),
        &mut s,
        "lock not persisted",
    ) {
        return r;
    }
    if let Err(e) = commit_or_discard(&mut s) {
        return err(500, &format!("lock commit failed: {e}"));
    }
    (200, reply)
}

fn query_pairs(path: &str) -> Vec<(String, String)> {
    let q = path.split_once('?').map(|x| x.1).unwrap_or("");
    q.split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k.to_owned(), pct_decode(v))
        })
        .collect()
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
        } else if b[i] == b'%' && i + 2 < b.len() {
            let h = std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|x| u8::from_str_radix(x, 16).ok());
            match h {
                Some(x) => {
                    out.push(x);
                    i += 2;
                }
                None => out.push(b'%'),
            }
        } else {
            out.push(b[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `GET /locks[?target=T]`: every node lock and namespace lock, or the
/// effective state of one target (what a GUI checkbox shows).
pub fn locks(store: &Arc<Mutex<Store>>, path: &str) -> Reply {
    let q = query_pairs(path);
    let s = store.lock().unwrap();
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    let nsl = ns_locks(&s);
    // W6-P1: None when SUBSTRATE_ACL is off (listing unchanged).
    let who = crate::acl::active();
    if let Some((_, t)) = q.iter().find(|(k, _)| k == "target") {
        let (target, page) = match resolve_target(&Value::String(t.clone())) {
            Ok(x) => x,
            Err(e) => return err(400, &e),
        };
        if let Some(r) = &who {
            match &target {
                Target::Node(id) if !crate::acl::readable_id(&s, r, *id) => {
                    return crate::acl::hidden(*id)
                }
                Target::Ns(_) if !r.is_operator() => {
                    return crate::acl::denied("namespace lock state is operator-only")
                }
                _ => {}
            }
        }
        let (direct, via) = match &target {
            Target::Node(id) => {
                let d = node_locked(&s, *id);
                let via = if d {
                    Some(format!("node:{id}"))
                } else {
                    match s.get_node(*id) {
                        Ok(Some(n)) => {
                            ns_lock_covering(&nsl, &n.namespace).map(|ns| format!("ns:{ns}"))
                        }
                        _ => None,
                    }
                };
                (d, via)
            }
            Target::Ns(ns) => {
                let d = nsl.iter().any(|x| x == ns);
                (d, ns_lock_covering(&nsl, ns).map(|x| format!("ns:{x}")))
            }
        };
        return (
            200,
            json!({"target": target.canonical(), "page": page, "locked": via.is_some(),
                            "locked_directly": direct, "locked_via": via, "mode": mode().as_str(),
                            "enforce": s.lock_enforce()}),
        );
    }
    let mut nodes = vec![];
    let _ = s.for_each_raw(LOCKS, &mut |k, v| {
        if k.len() == 8 {
            let id = u64::from_be_bytes(k.try_into().unwrap());
            let rec: Value = serde_json::from_slice(v).unwrap_or(Value::Null);
            let kind = match rec.get("approver").and_then(|x| x.as_str()) {
                Some("engine:block-builder") => "core-block",
                _ => match rec.get("mode").and_then(|x| x.as_str()) {
                    Some("owner") => "owner",
                    _ => "signed",
                },
            };
            nodes.push((id, kind, rec));
        }
        true
    });
    let nodes: Vec<Value> = nodes
        .into_iter()
        .filter(|(id, _, _)| {
            who.as_ref()
                .map_or(true, |r| crate::acl::readable_id(&s, r, *id))
        })
        .map(|(id, kind, rec)| {
            let n = s.get_node(id).ok().flatten();
            json!({"node_id": id, "kind": kind, "ns": n.as_ref().map(|n| n.namespace.clone()),
                   "title": n.as_ref().map(|n| n.title.clone()), "record": rec})
        })
        .collect();
    let mut namespaces = vec![];
    let ns_visible = who.as_ref().map_or(true, |r| r.is_operator());
    if ns_visible {
        let _ = s.for_each_raw(NS_LOCKS, &mut |k, v| {
            let rec: Value = serde_json::from_slice(v).unwrap_or(Value::Null);
            namespaces.push(json!({"ns": String::from_utf8_lossy(k), "record": rec}));
            true
        });
    }
    (
        200,
        json!({"mode": mode().as_str(), "enforce": s.lock_enforce(),
                 "node_count": nodes.len(), "namespace_count": namespaces.len(),
                 "nodes": nodes, "namespaces": namespaces}),
    )
}

/// `GET /drift?project=&ns=&since=&kind=&limit=`: audit rows newest first.
/// `project` matches the row's project or a namespace prefix; `kind` may be
/// a comma list; `since` is a unix second (inclusive); limit 1..1000 (100).
/// GET /drift. engine-r16 PAGING: `before=<audit id>` returns only rows with
/// a smaller id (older), and `page=1` (or any `before=`) adds `next`: the
/// `before=` value for the following page, `null` on the last page. Walking
/// `?page=1`, then `?before=<next>` until `next` is null visits every matching
/// row exactly once, newest first. A request with neither parameter gets the
/// pre-r16 response byte for byte (no `next` key).
pub fn drift(store: &Arc<Mutex<Store>>, path: &str) -> Reply {
    let mut limit = 100usize;
    let (mut project, mut ns, mut since, mut kinds) = (None, None, None, None::<Vec<String>>);
    let (mut before, mut paged) = (None::<u64>, false);
    for (k, v) in query_pairs(path) {
        match k.as_str() {
            "before" => match v.parse::<u64>() {
                Ok(b) => {
                    before = Some(b);
                    paged = true;
                }
                Err(_) => {
                    return err(
                        400,
                        "before must be an audit id (the `next` of the previous page)",
                    )
                }
            },
            "page" => paged = true,
            "limit" => match v.parse::<usize>() {
                Ok(n) if (1..=1000).contains(&n) => limit = n,
                _ => return err(400, "limit must be 1..1000"),
            },
            "since" => match v.parse::<i64>() {
                Ok(t) => since = Some(t),
                Err(_) => return err(400, "since must be a unix timestamp (seconds)"),
            },
            "project" if !v.is_empty() => project = Some(v),
            "ns" if !v.is_empty() => ns = Some(v),
            "kind" if !v.is_empty() => {
                kinds = Some(v.split(',').map(|x| x.trim().to_owned()).collect())
            }
            _ => {}
        }
    }
    let s = store.lock().unwrap();
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    let rows = match all_audit(&s) {
        Ok(r) => r,
        Err(e) => return err(500, &e),
    };
    let under = |n: &Option<String>, p: &str| {
        n.as_deref().map_or(false, |n| {
            n == p || (n.starts_with(p) && n.as_bytes().get(p.len()) == Some(&b'/'))
        })
    };
    // W6-P1: rows the requester cannot see are dropped before the limit and
    // from the total (flag off: who = None, nothing filtered).
    let who = crate::acl::active();
    let visible: Vec<&AuditRow> = rows
        .iter()
        .filter(|r| {
            who.as_ref()
                .map_or(true, |w| crate::acl::row_visible(&s, w, r))
        })
        .collect();
    let total = visible.len();
    let mut matching = visible
        .into_iter()
        .rev()
        .filter(|r| before.map_or(true, |b| r.id < b))
        .filter(|r| since.map_or(true, |t| r.ts >= t))
        .filter(|r| {
            kinds
                .as_ref()
                .map_or(true, |k| k.iter().any(|k| *k == r.kind))
        })
        .filter(|r| {
            project
                .as_deref()
                .map_or(true, |p| r.project.as_deref() == Some(p) || under(&r.ns, p))
        })
        .filter(|r| ns.as_deref().map_or(true, |p| under(&r.ns, p)));
    let out: Vec<&AuditRow> = matching.by_ref().take(limit).collect();
    if !paged {
        return (
            200,
            json!({"count": out.len(), "total": total, "mode": mode().as_str(), "rows": out}),
        );
    }
    let next = if matching.next().is_some() {
        out.last().map(|r| r.id)
    } else {
        None
    };
    (
        200,
        json!({"count": out.len(), "total": total, "mode": mode().as_str(), "rows": out, "next": next}),
    )
}

pub fn owner_only() -> Reply {
    err_detail(
        403,
        "owner_mode_required",
        json!({"mode": mode().as_str(), "why": "SUBSTRATE_APPROVAL_MODE=signed: use the signed /supersede/decide path"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Class;

    const NS: &str = "project/roadmap";
    const NOW: i64 = 1_800_000_000;

    fn mk(id: u64, ns: &str, text: &str) -> Node {
        Node::new(
            id,
            format!("fact {id}"),
            text,
            ns,
            Class::Memory,
            "test",
            100,
        )
    }
    fn fixture(tag: &str) -> (Arc<Mutex<Store>>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "owner-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut st = Store::open(&dir, 1).unwrap();
        st.put_node(&mk(1, NS, "Stale roadmap: ship X in Q1."))
            .unwrap();
        st.put_node(&mk(2, NS, "Current roadmap: X cut; ship Y in Q2."))
            .unwrap();
        st.put_node(&mk(3, "project/north-star", "North star: one memory."))
            .unwrap();
        st.put_node(&mk(
            4,
            "project/north-star",
            "North star v2: one memory, owner locks.",
        ))
        .unwrap();
        st.put_node(&mk(5, "project/scratch", "scratch a")).unwrap();
        st.put_node(&mk(6, "project/scratch", "scratch b")).unwrap();
        st.commit().unwrap();
        (Arc::new(Mutex::new(st)), dir)
    }
    fn cleanup(dir: std::path::PathBuf) {
        let _ = std::fs::remove_dir_all(dir);
    }
    fn b(v: Value) -> Vec<u8> {
        v.to_string().into_bytes()
    }
    fn node(st: &Arc<Mutex<Store>>, id: u64) -> Node {
        st.lock().unwrap().get_node(id).unwrap().unwrap()
    }
    fn apply(
        st: &Arc<Mutex<Store>>,
        old: u64,
        new: u64,
        actor: &str,
        model: Option<&str>,
    ) -> Reply {
        let mut v = json!({"old_id": old, "new_id": new, "actor": actor, "reason": "reviewed backlog",
                           "evidence_ids": [new]});
        if let Some(m) = model {
            v["model"] = json!(m);
        }
        apply_at(st, &b(v), NOW)
    }
    fn lock(st: &Arc<Mutex<Store>>, target: Value, locked: bool, actor: &str) -> Reply {
        lock_at(
            st,
            &b(json!({"target": target, "locked": locked, "actor": actor})),
            NOW,
        )
    }
    fn audit(st: &Arc<Mutex<Store>>) -> Vec<AuditRow> {
        all_audit(&st.lock().unwrap()).unwrap()
    }

    #[test]
    fn r11_owner_supersede_applies_with_audit_row() {
        let (st, dir) = fixture("apply");
        let (c, v) = apply(&st, 1, 2, "user:owner", None);
        assert_eq!(c, 200, "{v}");
        let old = node(&st, 1);
        assert_eq!(old.superseded_by, Some(2));
        assert_eq!(old.state, State::Superseded { by_id: 2 });
        assert!(old.content.contains("Stale"), "content untouched");
        let rows = audit(&st);
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(
            (r.kind.as_str(), r.actor.as_str(), r.node_id, r.new_id),
            ("supersede", "user:owner", Some(1), Some(2))
        );
        assert_eq!(r.reason, "reviewed backlog");
        assert_eq!(r.evidence_ids, vec![2]);
        assert_eq!(r.ns.as_deref(), Some(NS));
        assert_eq!(r.before.as_ref().unwrap()["state"]["state"], "live");
        assert_eq!(r.after.as_ref().unwrap()["superseded_by"], 2);
        assert_eq!(v["audit_id"], r.id);
        // idempotent: a second apply converges, no second row
        let (c, v) = apply(&st, 1, 2, "user:owner", None);
        assert_eq!((c, v["already_applied"].clone()), (200, json!(true)));
        assert_eq!(audit(&st).len(), 1);
        // the proposal record is finalised as applied by the owner
        let ps = supersede::all_proposals(&st.lock().unwrap()).unwrap();
        assert_eq!(
            (ps[0].state.as_str(), ps[0].approver.as_deref()),
            ("applied", Some("user:owner"))
        );
        cleanup(dir);
    }

    #[test]
    fn owner_apply_cross_namespace_only_when_explicit() {
        let (st, dir) = fixture("crossns");
        // 5 (project/scratch) -> 2 (NS): sibling-namespace correction
        let body = |x: bool| {
            b(
                json!({"old_id":5,"new_id":2,"actor":"user:owner","reason":"correction saved in sibling ns","allow_cross_namespace":x}),
            )
        };
        let (c, v) = apply_at(&st, &body(false), NOW);
        assert_eq!((c, v["error"].clone()), (422, json!("namespace_mismatch")));
        assert_eq!(node(&st, 5).superseded_by, None);
        let (c, v) = apply_at(&st, &body(true), NOW);
        assert_eq!(c, 200, "{v}");
        assert_eq!(node(&st, 5).superseded_by, Some(2));
        let rows = audit(&st);
        let r = rows.last().unwrap();
        assert_eq!(
            (r.kind.as_str(), r.node_id, r.new_id),
            ("supersede", Some(5), Some(2))
        );
        cleanup(dir);
    }

    #[test]
    fn r11_owner_decide_on_pending_proposal_no_signature_no_self_approval_rule() {
        let (st, dir) = fixture("decide");
        let (c, v) = supersede::propose_at(
            &st,
            &b(json!({"old_id":1,"new_id":2,"reason":"r","proposer":"user:owner"})),
            NOW,
        );
        assert_eq!(c, 200, "{v}");
        let pid = v["proposal"]["id"].as_str().unwrap().to_owned();
        // missing reason / actor refused
        assert_eq!(
            decide_at(
                &st,
                &b(json!({"proposal_id": pid, "decision": "approve", "actor": "user:owner"})),
                NOW
            )
            .0,
            400
        );
        assert_eq!(
            decide_at(
                &st,
                &b(json!({"proposal_id": pid, "decision": "approve", "reason": "x"})),
                NOW
            )
            .0,
            400
        );
        // proposer == approver is fine in owner mode (documented)
        let body = b(
            json!({"proposal_id": pid, "decision": "approve", "actor": "user:owner", "reason": "correct"}),
        );
        let (c, v) = decide_at(&st, &body, NOW);
        assert_eq!(c, 200, "{v}");
        assert_eq!(node(&st, 1).superseded_by, Some(2));
        // replay converges with no extra write
        let stamp = st.lock().unwrap().change_stamp().unwrap();
        let (c, v) = decide_at(&st, &body, NOW + 1);
        assert_eq!((c, v["already_applied"].clone()), (200, json!(true)));
        assert_eq!(st.lock().unwrap().change_stamp().unwrap(), stamp);
        assert_eq!(
            audit(&st).iter().filter(|r| r.kind == "supersede").count(),
            1
        );
        // reject of an applied proposal is a conflict
        let rj = b(
            json!({"proposal_id": pid, "decision": "reject", "actor": "user:owner", "reason": "no"}),
        );
        assert_eq!(decide_at(&st, &rj, NOW).0, 409);
        cleanup(dir);
    }

    #[test]
    fn r11_locked_target_refused_then_succeeds_after_unlock() {
        let (st, dir) = fixture("lockcycle");
        let (c, v) = lock(&st, json!("node:1"), true, "user:owner");
        assert_eq!((c, v["locked"].clone()), (200, json!(true)), "{v}");
        assert!(is_locked(&st.lock().unwrap(), 1));
        // anyone, the owner included, is refused while locked
        for (actor, model) in [
            ("user:owner", None),
            ("coordinator", Some("model-large-5-5")),
        ] {
            let (c, v) = apply(&st, 1, 2, actor, model);
            assert_eq!(
                (c, v["error"].clone()),
                (423, json!("target_locked")),
                "{actor}"
            );
        }
        assert!(node(&st, 1).is_live());
        for kind in ["retire", "prune"] {
            let f = if kind == "retire" {
                retire_at
            } else {
                prune_at
            };
            let (c, _) = f(
                &st,
                &b(json!({"node_id": 1, "actor": "user:owner", "reason": "x"})),
                NOW,
            );
            assert_eq!(c, 423, "{kind}");
        }
        // automation cannot unlock
        let (c, v) = lock(&st, json!(1), false, "coordinator");
        assert_eq!(
            (c, v["error"].clone()),
            (403, json!("unlock_requires_owner"))
        );
        assert!(is_locked(&st.lock().unwrap(), 1));
        // the owner unlocks; now the supersede applies
        assert_eq!(lock(&st, json!(1), false, "user:owner").0, 200);
        let (c, v) = apply(&st, 1, 2, "user:owner", None);
        assert_eq!(c, 200, "{v}");
        let kinds: Vec<String> = audit(&st).into_iter().map(|r| r.kind).collect();
        assert_eq!(kinds, vec!["lock", "unlock", "supersede"]);
        cleanup(dir);
    }

    #[test]
    fn r11_namespace_lock_protects_its_nodes() {
        let (st, dir) = fixture("nslock");
        let (c, v) = lock(&st, json!("ns:project/north-star"), true, "user:owner");
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["target"], "ns:project/north-star");
        {
            let g = st.lock().unwrap();
            assert!(
                is_locked(&g, 3) && is_locked(&g, 4),
                "every node in the namespace"
            );
            assert!(
                !is_locked(&g, 1) && !is_locked(&g, 5),
                "other namespaces untouched"
            );
        }
        assert_eq!(apply(&st, 3, 4, "user:owner", None).0, 423);
        // W3-P3 enforcement: the store guard refuses every other writer too
        {
            let mut g = st.lock().unwrap();
            g.set_lock_enforce(true);
            let mut n = g.get_node(3).unwrap().unwrap();
            n.content.push_str(" edited by a bot");
            assert!(matches!(
                g.put_node(&n),
                Err(crate::store::StoreError::LockedNode { id: 3 })
            ));
            // moving a node INTO the locked namespace is refused
            let mut m = g.get_node(5).unwrap().unwrap();
            m.namespace = "project/north-star/sub".into();
            assert!(matches!(
                g.put_node(&m),
                Err(crate::store::StoreError::LockedNode { id: 5 })
            ));
            // automated proposers: no write (dedup -> pending proposal, tier -> refused)
            let gate = supersede::Proposer::sleep_tier("demote")
                .gate(&mut g, 3, supersede::Action::Demote, None, "x", NOW)
                .unwrap();
            assert_eq!(gate, supersede::Gate::Refused);
            // maintenance churn still lands, new nodes may still be saved there
            let mut churn = g.get_node(4).unwrap().unwrap();
            churn.importance = 0.42;
            g.put_node(&churn).unwrap();
            g.put_node(&mk(7, "project/north-star", "a new note"))
                .unwrap();
            g.discard_staged().unwrap();
            assert!(crate::propose::namespace_locked(
                &g,
                "project/north-star/sub"
            ));
        }
        // page targets: a vault folder / mx:// dir resolve to the same namespace lock
        let (c, v) = lock(
            &st,
            json!("page:mx://local/project/north-star/"),
            true,
            "user:owner",
        );
        assert_eq!((c, v["already"].clone()), (200, json!(true)), "{v}");
        let (_, v) = locks(
            &st,
            "/locks?target=page%3ANotes%2Fproject%2Fnorth-star%2Fnorth-star-4.md",
        );
        assert_eq!(v["locked"], true, "{v}");
        assert_eq!(v["locked_via"], "ns:project/north-star");
        let (_, all) = locks(&st, "/locks");
        assert_eq!(all["namespace_count"], 1);
        assert_eq!(
            lock(&st, json!("ns:project/north-star"), false, "user:owner").0,
            200
        );
        assert_eq!(apply(&st, 3, 4, "user:owner", None).0, 200);
        cleanup(dir);
    }

    #[test]
    fn r11_frontier_model_gate() {
        let allow = DEFAULT_MODELS;
        assert!(model_allowed("model-large-5-5", allow));
        assert!(model_allowed("Model-XL-1", allow));
        assert!(model_allowed("model-standard-5-1", allow));
        assert!(!model_allowed("model-standard-4-5", allow));
        assert!(!model_allowed("model-mini-4-5", allow));
        assert!(!model_allowed("gpt-5", allow));
        assert!(!model_allowed("", allow));
        let (st, dir) = fixture("gate");
        let (c, v) = apply(&st, 1, 2, "coordinator", None);
        assert_eq!((c, v["error"].clone()), (403, json!("model_required")));
        let (c, v) = apply(&st, 1, 2, "coordinator", Some("model-mini-4-5"));
        assert_eq!((c, v["error"].clone()), (403, json!("model_not_allowed")));
        for f in [retire_at, prune_at] {
            assert_eq!(
                f(
                    &st,
                    &b(json!({"node_id": 5, "actor": "bot", "reason": "x"})),
                    NOW
                )
                .1["error"],
                "model_required"
            );
        }
        assert!(
            node(&st, 1).is_live() && audit(&st).is_empty(),
            "refusals write nothing"
        );
        let (c, v) = apply(&st, 1, 2, "coordinator", Some("model-large-5-5"));
        assert_eq!(c, 200, "{v}");
        assert_eq!(audit(&st)[0].model.as_deref(), Some("model-large-5-5"));
        // owner actor needs no model
        assert_eq!(
            retire_at(
                &st,
                &b(json!({"node_id": 5, "actor": "user:owner", "reason": "obsolete"})),
                NOW
            )
            .0,
            200
        );
        cleanup(dir);
    }

    #[test]
    fn r11_retire_prune_revert_round_trip_and_drift_listing() {
        let (st, dir) = fixture("drift");
        let before5 = snap(&node(&st, 5));
        let before6 = snap(&node(&st, 6));
        let before1 = snap(&node(&st, 1));
        let m = "model-large-5-5";
        let (c, v) = retire_at(
            &st,
            &b(
                json!({"node_id": 5, "actor": "drift-bot", "model": m, "reason": "obsolete",
                                              "evidence_ids": [6], "project": "augmem"}),
            ),
            NOW,
        );
        assert_eq!(c, 200, "{v}");
        let retire_id = v["audit_id"].as_u64().unwrap();
        assert!(!node(&st, 5).is_live());
        let (c, v) = prune_at(
            &st,
            &b(json!({"node_id": 6, "actor": "drift-bot", "model": m, "reason": "noise"})),
            NOW + 10,
        );
        assert_eq!(c, 200, "{v}");
        let prune_id = v["audit_id"].as_u64().unwrap();
        assert_eq!(node(&st, 6).reach, Reach::Withheld);
        assert_eq!(node(&st, 6).reach_reason, ReachReason::OperatorWithheld);
        assert_eq!(
            prune_at(
                &st,
                &b(json!({"node_id": 6, "actor": "user:owner", "reason": "again"})),
                NOW
            )
            .1["already"],
            true
        );
        let (_, v) = apply(&st, 1, 2, "drift-bot", Some(m));
        let sup_id = v["audit_id"].as_u64().unwrap();

        // GET /drift: newest first, filters
        let (c, d) = drift(&st, "/drift");
        assert_eq!(c, 200);
        let ids: Vec<u64> = d["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, vec![sup_id, prune_id, retire_id]);
        assert_eq!(drift(&st, "/drift?kind=prune").1["count"], 1);
        assert_eq!(drift(&st, "/drift?kind=retire,prune").1["count"], 2);
        assert_eq!(drift(&st, "/drift?project=augmem").1["count"], 1);
        assert_eq!(
            drift(&st, "/drift?project=project%2Froadmap").1["count"],
            1,
            "project matches a namespace prefix"
        );
        assert_eq!(
            drift(&st, &format!("/drift?since={}", NOW + 5)).1["count"],
            1,
            "only the prune is at NOW+10"
        );
        assert_eq!(drift(&st, "/drift?limit=1").1["rows"][0]["id"], sup_id);
        assert_eq!(drift(&st, "/drift?limit=0").0, 400);
        let r = &d["rows"][2];
        for k in [
            "kind",
            "actor",
            "model",
            "project",
            "ns",
            "reason",
            "evidence_ids",
            "ts",
            "reverted",
        ] {
            assert!(r.get(k).is_some(), "row carries {k}");
        }
        assert_eq!(r["evidence_ids"], json!([6]));

        // revert: gate applies to non-owner actors
        assert_eq!(
            revert_at(&st, &b(json!({"audit_id": retire_id, "actor": "bot"})), NOW).0,
            403
        );
        for (aid, id, before) in [
            (retire_id, 5u64, &before5),
            (prune_id, 6, &before6),
            (sup_id, 1, &before1),
        ] {
            let (c, v) = revert_at(
                &st,
                &b(json!({"audit_id": aid, "actor": "user:owner"})),
                NOW + 20,
            );
            assert_eq!(c, 200, "{v}");
            assert_eq!(&snap(&node(&st, id)), before, "node {id} restored exactly");
            let (c, v) = revert_at(
                &st,
                &b(json!({"audit_id": aid, "actor": "user:owner"})),
                NOW + 21,
            );
            assert_eq!((c, v["already_reverted"].clone()), (200, json!(true)));
        }
        assert!(node(&st, 1).is_live() && node(&st, 5).is_live());
        let (_, d) = drift(&st, "/drift");
        assert_eq!(d["count"], 6);
        for r in d["rows"].as_array().unwrap() {
            let reverted = r["reverted"].as_bool().unwrap();
            assert_eq!(reverted, r["kind"] != "revert", "{r}");
        }
        // a lock row is not revertible
        let (_, v) = lock(&st, json!(2), true, "user:owner");
        let (c, v) = revert_at(
            &st,
            &b(json!({"audit_id": v["audit_id"], "actor": "user:owner"})),
            NOW,
        );
        assert_eq!((c, v["error"].clone()), (422, json!("not_revertible")));
        cleanup(dir);
    }

    /// engine-r16: /drift paging. The default response is byte-identical to
    /// the pre-paging one; walking page=1 then before=<next> visits every row
    /// once, newest first, and the counts add up to `total`.
    #[test]
    fn r16_drift_paging_walks_every_row_once_and_default_is_unchanged() {
        let (st, dir) = fixture("drift-page");
        {
            let mut g = st.lock().unwrap();
            for i in 0..2345u64 {
                let mut row: AuditRow = serde_json::from_value(json!({
                    "id": 0, "ts": NOW + i as i64, "kind": if i % 3 == 0 { "prune" } else { "retire" },
                    "actor": "drift-bot", "reason": format!("r{i}"), "target": format!("node:{}", 1 + i % 6),
                    "ns": "project/roadmap", "mode": "owner"})).unwrap();
                stage_audit(&mut g, &mut row).unwrap();
            }
            g.commit().unwrap();
        }
        // default: no `next` key, newest 100, same shape as before
        let (c, d) = drift(&st, "/drift");
        assert_eq!(c, 200);
        assert!(d.get("next").is_none(), "default response unchanged");
        assert_eq!(d["count"], 100);
        assert_eq!(d["total"], 2345);
        assert_eq!(d["rows"][0]["id"], 2345);
        let mut keys: Vec<&String> = d.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, vec!["count", "mode", "rows", "total"]);
        let (_, d1000) = drift(&st, "/drift?limit=1000");
        assert_eq!(d1000["count"], 1000);
        assert!(d1000.get("next").is_none());
        // walk all pages
        for (lim, filt, want) in [
            (1000usize, "", 2345usize),
            (7, "", 2345),
            (1000, "&kind=prune", 782),
            (333, "&since=1800002000", 345),
        ] {
            let mut seen: Vec<u64> = Vec::new();
            let mut url = format!("/drift?page=1&limit={lim}{filt}");
            let mut pages = 0;
            loop {
                let (c, d) = drift(&st, &url);
                assert_eq!(c, 200, "{d}");
                assert_eq!(d["total"], 2345);
                let rows = d["rows"].as_array().unwrap();
                assert_eq!(d["count"].as_u64().unwrap() as usize, rows.len());
                seen.extend(rows.iter().map(|r| r["id"].as_u64().unwrap()));
                pages += 1;
                match d["next"].as_u64() {
                    Some(n) => {
                        assert_eq!(n, *seen.last().unwrap());
                        url = format!("/drift?before={n}&limit={lim}{filt}");
                    }
                    None => break,
                }
                assert!(pages < 10_000);
            }
            assert_eq!(seen.len(), want, "limit {lim} filter {filt:?}");
            let mut sorted = seen.clone();
            sorted.sort_unstable_by(|a, b| b.cmp(a));
            sorted.dedup();
            assert_eq!(sorted, seen, "strictly newest first, no repeats");
        }
        // exact multiple of the page size: the last full page says next=null
        let (_, d) = drift(&st, "/drift?before=2001&limit=1000");
        assert_eq!(d["count"], 1000);
        assert!(d["next"].is_u64());
        let (_, d) = drift(&st, "/drift?before=1001&limit=1000");
        assert_eq!(d["count"], 1000);
        assert!(d["next"].is_null(), "{}", d["next"]);
        assert_eq!(drift(&st, "/drift?before=abc").0, 400);
        assert_eq!(drift(&st, "/drift?before=1").1["count"], 0);
        cleanup(dir);
    }

    #[test]
    fn r11_revert_refuses_when_node_changed_or_locked() {
        let (st, dir) = fixture("revchg");
        let (_, v) = prune_at(
            &st,
            &b(json!({"node_id": 6, "actor": "user:owner", "reason": "noise"})),
            NOW,
        );
        let aid = v["audit_id"].as_u64().unwrap();
        {
            let mut g = st.lock().unwrap();
            let mut n = g.get_node(6).unwrap().unwrap();
            n.reach = Reach::Diagnostic;
            g.put_node(&n).unwrap();
            g.commit().unwrap();
        }
        assert_eq!(
            revert_at(
                &st,
                &b(json!({"audit_id": aid, "actor": "user:owner"})),
                NOW
            )
            .1["error"],
            "changed_since_decision"
        );
        let (_, v) = prune_at(
            &st,
            &b(json!({"node_id": 5, "actor": "user:owner", "reason": "noise"})),
            NOW,
        );
        let aid5 = v["audit_id"].as_u64().unwrap();
        lock(&st, json!("ns:project/scratch"), true, "user:owner");
        assert_eq!(
            revert_at(
                &st,
                &b(json!({"audit_id": aid5, "actor": "user:owner"})),
                NOW
            )
            .0,
            423
        );
        cleanup(dir);
    }

    #[test]
    fn r11_idempotency_key_replays_stored_reply() {
        let (st, dir) = fixture("idem");
        let body = b(
            json!({"node_id": 5, "actor": "user:owner", "reason": "x", "idempotency_key": "k-1"}),
        );
        let (c, v1) = retire_at(&st, &body, NOW);
        assert_eq!(c, 200);
        let stamp = st.lock().unwrap().change_stamp().unwrap();
        let (c, v2) = retire_at(&st, &body, NOW + 1);
        assert_eq!(
            (c, v2["replayed"].clone(), v2["audit_id"].clone()),
            (200, json!(true), v1["audit_id"].clone())
        );
        assert_eq!(
            st.lock().unwrap().change_stamp().unwrap(),
            stamp,
            "replay writes nothing"
        );
        cleanup(dir);
    }

    #[test]
    fn r11_target_resolution() {
        let n = |v: Value| resolve_target(&v).map(|x| x.0);
        assert_eq!(n(json!(7)), Ok(Target::Node(7)));
        assert_eq!(n(json!("node:7")), Ok(Target::Node(7)));
        assert_eq!(
            n(json!("ns:project/roadmap/")),
            Ok(Target::Ns("project/roadmap".into()))
        );
        assert_eq!(n(json!("namespace:a")), Ok(Target::Ns("a".into())));
        let leaf = format!(
            "mx://local/project/roadmap/fact-7-{}",
            crate::paths::base36(123456)
        );
        assert_eq!(n(json!(format!("page:{leaf}"))), Ok(Target::Node(123456)));
        assert_eq!(
            n(json!("page:mx://local/project/roadmap/")),
            Ok(Target::Ns("project/roadmap".into()))
        );
        assert_eq!(
            n(json!("page:Notes/project/roadmap/roadmap-661213.md")),
            Ok(Target::Node(661213))
        );
        assert_eq!(
            n(json!("Notes/project/roadmap/roadmap-661213.md")),
            Ok(Target::Node(661213))
        );
        assert_eq!(
            n(json!("page:Notes/project/north-star/")),
            Ok(Target::Ns("project/north-star".into()))
        );
        assert!(n(json!("page:mx://local/")).is_err());
        assert!(n(json!("bogus")).is_err());
        assert!(n(json!("ns:")).is_err());
    }

    #[test]
    fn r11_lock_flags_need_no_signature_and_are_listed() {
        let (st, dir) = fixture("list");
        // legacy body shape without a token works in owner mode
        let (c, v) = lock_at(
            &st,
            &b(json!({"node_id": 2, "action": "lock", "approver": "user:owner"})),
            NOW,
        );
        assert_eq!(c, 200, "{v}");
        assert_eq!(
            lock(&st, json!("ns:project/roadmap"), true, "coordinator").0,
            200,
            "anyone may lock"
        );
        let (_, all) = locks(&st, "/locks");
        assert_eq!(
            (all["node_count"].clone(), all["namespace_count"].clone()),
            (json!(1), json!(1))
        );
        assert_eq!(all["nodes"][0]["kind"], "owner");
        assert_eq!(all["nodes"][0]["record"]["actor"], "user:owner");
        let (_, one) = locks(&st, "/locks?target=node%3A1");
        assert_eq!(
            (one["locked"].clone(), one["locked_directly"].clone()),
            (json!(true), json!(false))
        );
        assert_eq!(lock(&st, json!(2), true, "user:owner").1["already"], true);
        assert_eq!(lock(&st, json!(99), true, "user:owner").0, 404);
        assert_eq!(
            lock_at(&st, &b(json!({"target": 2, "actor": "user:owner"})), NOW).0,
            400
        );
        cleanup(dir);
    }

    #[test]
    fn r11_mode_switch_signed_keeps_the_old_path() {
        let (st, dir) = fixture("mode");
        set_mode_override(Some(Mode::Signed));
        std::env::remove_var(supersede::APPROVER_ENV);
        // signed dispatch: no key configured -> the old fail-closed refusal
        let (_, v) = supersede::propose_at(
            &st,
            &b(json!({"old_id":1,"new_id":2,"reason":"r","proposer":"bot"})),
            NOW,
        );
        let pid = v["proposal"]["id"].clone();
        let (c, v) = supersede::decide(
            &st,
            &b(
                json!({"proposal_id": pid, "decision": "approve", "actor": "user:owner",
                                                       "approver": "user:owner", "reason": "x"}),
            ),
        );
        assert_eq!(
            (c, v["error"].clone()),
            (503, json!("approver_key_not_configured"))
        );
        let (c, _) = supersede::lock(
            &st,
            &b(json!({"node_id": 2, "action": "lock", "approver": "user:owner"})),
        );
        assert_eq!(c, 503);
        assert!(node(&st, 1).is_live());
        set_mode_override(Some(Mode::Owner));
        let (c, v) = supersede::decide(
            &st,
            &b(
                json!({"proposal_id": pid, "decision": "approve", "actor": "user:owner", "reason": "x"}),
            ),
        );
        assert_eq!(c, 200, "{v}");
        set_mode_override(None);
        cleanup(dir);
    }
    #[test]
    fn corrupt_lock_markers_refuse_retire_prune_and_revert_without_mutation() {
        for table in [crate::supersede::LOCKS, crate::supersede::NS_LOCKS] {
            let (store, dir) = fixture("corrupt-owner-locks");
            let (code, retired) = retire_at(
                &store,
                &b(json!({"node_id":5,"actor":"user:owner","reason":"fixture"})),
                NOW,
            );
            assert_eq!(code, 200);
            {
                let mut st = store.lock().unwrap();
                st.ensure_table(table).unwrap();
                let key = if table == crate::supersede::LOCKS {
                    6u64.to_be_bytes().to_vec()
                } else {
                    b"project".to_vec()
                };
                st.put_raw(table, &key, b"invalid marker").unwrap();
                st.commit().unwrap();
            }
            let before = store.lock().unwrap().change_stamp().unwrap();
            for route in [retire_at, prune_at] {
                let (code, body) = route(
                    &store,
                    &b(json!({"node_id":6,"actor":"user:owner","reason":"must refuse"})),
                    NOW,
                );
                assert_eq!(code, 503, "{body}");
            }
            let (code, body) = revert_at(
                &store,
                &b(json!({"audit_id":retired["audit_id"],"actor":"user:owner"})),
                NOW,
            );
            assert_eq!(code, 503, "{body}");
            assert!(node(&store, 6).is_live());
            assert!(!node(&store, 5).is_live());
            assert_eq!(store.lock().unwrap().change_stamp().unwrap(), before);
            drop(store);
            cleanup(dir);
        }
    }
}

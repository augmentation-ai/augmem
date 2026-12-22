//! W3-P3 WRITE-TIME PROPOSAL PLANNER (`POST /propose`, flag
//! `SUBSTRATE_PROPOSE_ROUTE=1`; unset = the route does not exist).
//!
//! Given a statement someone wants to remember, the planner answers WHAT IT
//! WOULD DO and why, without doing it: a plan of items
//! `ADD | SUPERSEDE | LINK | NOOP | CONFLICT`, each naming its evidence ids.
//! Absorbed from mem0's ADD/UPDATE/DELETE/NONE planner (as a planner only,
//! never auto-applied) and OpenViking's merge policy.
//!
//! THE INVARIANT (OpenViking `merge_policy.py`): SIMILARITY NEVER PROVES
//! IDENTITY; ACCOUNT FOR EVERY ATOMIC FACT BEFORE REPLACING; SPLIT RATHER
//! THAN DROP. Concretely, in this file:
//!
//!   * NOOP only when every atomic fact of the new statement is present,
//!     exactly (normalised), in existing live nodes -- or the content hash is
//!     identical. A 0.95-similar candidate with one changed number is NOT a
//!     NOOP.
//!   * SUPERSEDE only when every atomic fact of the old node is accounted for
//!     in the new statement (exactly present). Otherwise the replacement would
//!     drop a fact, and the item becomes a CONFLICT for a human.
//!   * A partially-known statement is SPLIT: the known facts are NOOP
//!     evidence, the novel facts become the ADD. Nothing is dropped.
//!
//! Nothing here writes a node. A plan is a durable row in `propose_plans`
//! (pending until a human Decider signs it), so a proposed node is absent
//! from ambient recall by construction: it is not in `nodes` until approved.
//! The planner NEVER auto-applies in a locked namespace (and, with the
//! policy table as shipped, never auto-applies at all: every Planner row is
//! RequireHuman).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use crate::node::Node;
use crate::store::Store;
use crate::supersede::{
    self, consume_token, err, err_detail, is_locked, revision, Action, Decider, PolicyVerdict,
    ProposerKind, Reply,
};

pub const PLANS: &str = "propose_plans";
pub const PLAN_DOMAIN: &str = "substrate-plan-v1";
pub const ROUTE_ENV: &str = "SUBSTRATE_PROPOSE_ROUTE";
pub const LOCKED_NS_ENV: &str = "SUBSTRATE_LOCKED_NS";
/// Token-set Jaccard at or above which a candidate is "related" (LINK).
/// Relatedness only -- it never decides NOOP or SUPERSEDE.
pub const LINK_SIM: f64 = 0.35;
const MAX_CANDIDATES: usize = 8;
const MAX_PENDING_PLANS: usize = 500;

pub fn route_enabled() -> bool {
    std::env::var(ROUTE_ENV).as_deref() == Ok("1")
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Op {
    Add,
    Supersede,
    Link,
    Noop,
    Conflict,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PlanItem {
    pub op: Op,
    /// Existing node this item acts on (SUPERSEDE/LINK/CONFLICT/NOOP).
    #[serde(default)]
    pub target: Option<u64>,
    /// Revision of `target` when planned; re-checked at apply.
    #[serde(default)]
    pub target_rev: Option<String>,
    pub evidence: Vec<u64>,
    /// The atomic facts this item is about.
    pub facts: Vec<String>,
    /// ADD only: the content that would be written.
    #[serde(default)]
    pub content: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub target_locked: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Plan {
    pub id: String,
    pub proposer: String,
    pub namespace: String,
    pub title: String,
    pub content: String,
    pub created_at: i64,
    /// pending | noop | approved | applied | rejected | stale
    pub state: String,
    pub locked_namespace: bool,
    pub items: Vec<PlanItem>,
    pub plan_hash: String,
    #[serde(default)]
    pub decided_at: Option<i64>,
    #[serde(default)]
    pub approver: Option<String>,
    #[serde(default)]
    pub applied_ids: Vec<u64>,
    #[serde(default)]
    pub note: Option<String>,
}

// ------------------------------------------------------------ atomic facts

/// Split a statement into atomic facts: lines, then sentences. Normalised
/// (lowercase, collapsed whitespace, bullets and trailing punctuation
/// stripped) so "exactly present" is a string equality, not a similarity.
pub fn atomic_facts(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    for line in text.lines() {
        let mut cur = String::new();
        let chars: Vec<char> = line.chars().collect();
        for (i, &c) in chars.iter().enumerate() {
            cur.push(c);
            let boundary = matches!(c, '.' | ';' | '!' | '?')
                && chars.get(i + 1).is_none_or(|n| n.is_whitespace());
            if boundary {
                push_fact(&mut out, &mut seen, &cur);
                cur.clear();
            }
        }
        push_fact(&mut out, &mut seen, &cur);
    }
    out
}

fn push_fact(out: &mut Vec<String>, seen: &mut BTreeSet<String>, raw: &str) {
    let mut s = raw.trim();
    for b in ["- ", "* ", "+ ", "• "] {
        if let Some(r) = s.strip_prefix(b) {
            s = r.trim();
        }
    }
    let norm: String = s
        .trim_end_matches(['.', ';', '!', '?', ',', ':'])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    if norm.chars().filter(|c| c.is_alphanumeric()).count() < 3 {
        return;
    }
    if seen.insert(norm.clone()) {
        out.push(norm);
    }
}

fn tokens(text: &str) -> BTreeSet<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() >= 2)
        .map(str::to_owned)
        .collect()
}

/// Token-set Jaccard. Used ONLY to decide relatedness (LINK); never identity.
pub fn similarity(a: &str, b: &str) -> f64 {
    let (x, y) = (tokens(a), tokens(b));
    if x.is_empty() && y.is_empty() {
        return 1.0;
    }
    let inter = x.intersection(&y).count() as f64;
    let uni = x.union(&y).count() as f64;
    if uni == 0.0 {
        0.0
    } else {
        inter / uni
    }
}

const CORRECTION_MARKERS: &[&str] = &[
    "correction:",
    "corrected:",
    "no longer",
    "instead of",
    "supersedes",
    "replaces",
    "was wrong",
    "is now",
    "are now",
    "changed to",
    "update:",
    "not anymore",
];

pub fn declares_correction(text: &str) -> bool {
    let t = text.to_lowercase();
    CORRECTION_MARKERS.iter().any(|m| t.contains(m))
}

// ------------------------------------------------------------- the planner

pub struct PlanInput<'a> {
    pub namespace: &'a str,
    pub content: &'a str,
    /// Optional explicit "this replaces node N".
    pub supersedes: Option<u64>,
}

/// THE PLANNER, a pure function of the statement and the candidate nodes
/// (live, same namespace; the caller filters). `locked(id)` says whether a
/// candidate is human-locked.
pub fn plan_items(
    input: &PlanInput,
    candidates: &[Node],
    locked: &dyn Fn(u64) -> bool,
) -> Vec<PlanItem> {
    let new_facts = atomic_facts(input.content);
    let new_set: BTreeSet<&String> = new_facts.iter().collect();
    let new_hash = *blake3::hash(input.content.as_bytes()).as_bytes();
    let correction = declares_correction(input.content);

    let mut cands: Vec<&Node> = candidates
        .iter()
        .filter(|c| c.is_live() && c.namespace == input.namespace)
        .collect();
    cands.sort_by_key(|c| c.id);
    cands.dedup_by_key(|c| c.id);

    // 1. Identity by hash, the only identity there is.
    if let Some(c) = cands.iter().find(|c| c.content_hash == new_hash) {
        return vec![PlanItem {
            op: Op::Noop,
            target: Some(c.id),
            target_rev: Some(revision(c)),
            evidence: vec![c.id],
            facts: new_facts.clone(),
            content: None,
            reason: "identical content hash".into(),
            target_locked: locked(c.id),
        }];
    }

    // 2. Account for every new fact against exact facts of the candidates.
    let cand_facts: Vec<(&Node, Vec<String>)> = cands
        .iter()
        .map(|c| (*c, atomic_facts(&c.content)))
        .collect();
    let mut known_by: Vec<(String, u64)> = Vec::new();
    for f in &new_facts {
        if let Some((c, _)) = cand_facts.iter().find(|(_, fs)| fs.contains(f)) {
            known_by.push((f.clone(), c.id));
        }
    }
    let novel: Vec<String> = new_facts
        .iter()
        .filter(|f| !known_by.iter().any(|(k, _)| k == *f))
        .cloned()
        .collect();

    let mut items: Vec<PlanItem> = Vec::new();
    let mut superseding = false;
    for (c, cf) in &cand_facts {
        let shares = cf.iter().any(|f| new_set.contains(f));
        let sim = similarity(input.content, &c.content);
        let hinted = input.supersedes == Some(c.id);
        if !(shares || sim >= LINK_SIM || hinted) {
            continue;
        }
        let unaccounted: Vec<String> = cf
            .iter()
            .filter(|f| !new_set.contains(f))
            .cloned()
            .collect();
        let adds_something = !novel.is_empty();
        let is_locked = locked(c.id);
        if unaccounted.is_empty() && adds_something {
            // Every old fact is carried by the new statement: replacing it
            // drops nothing. Still a human decision (policy table).
            superseding = true;
            items.push(PlanItem {
                op: Op::Supersede,
                target: Some(c.id),
                target_rev: Some(revision(c)),
                evidence: vec![c.id],
                facts: cf.clone(),
                content: None,
                reason: format!(
                    "all {} atomic facts of node {} are restated in the new statement, which adds {} more",
                    cf.len(),
                    c.id,
                    novel.len()
                ),
                target_locked: is_locked,
            });
        } else if (correction || hinted) && !unaccounted.is_empty() {
            // Replacement asserted, but it would drop facts: SPLIT, do not
            // drop. Old node stays; a human resolves the conflict.
            items.push(PlanItem {
                op: Op::Conflict,
                target: Some(c.id),
                target_rev: Some(revision(c)),
                evidence: vec![c.id],
                facts: unaccounted.clone(),
                content: None,
                reason: format!(
                    "replacement declared but {} atomic fact(s) of node {} are not accounted for (similarity {:.2} is not identity); keep both and decide",
                    unaccounted.len(),
                    c.id,
                    sim
                ),
                target_locked: is_locked,
            });
        } else if !novel.is_empty() || !unaccounted.is_empty() {
            items.push(PlanItem {
                op: Op::Link,
                target: Some(c.id),
                target_rev: Some(revision(c)),
                evidence: vec![c.id],
                facts: cf.iter().filter(|f| new_set.contains(f)).cloned().collect(),
                content: None,
                reason: format!("related (similarity {:.2}); not the same statement", sim),
                target_locked: is_locked,
            });
        }
    }

    if novel.is_empty() {
        // Every fact is already stored, exactly, somewhere.
        let mut ev: Vec<u64> = known_by.iter().map(|(_, id)| *id).collect();
        ev.sort();
        ev.dedup();
        return vec![PlanItem {
            op: Op::Noop,
            target: if ev.len() == 1 { Some(ev[0]) } else { None },
            target_rev: None,
            evidence: ev,
            facts: new_facts,
            content: None,
            reason: "every atomic fact is already stored exactly".into(),
            target_locked: false,
        }];
    }

    // 3. The ADD. Split rather than drop: when some facts are already known
    // and nothing is being replaced, only the novel facts are written; the
    // known ones are evidence. When the new node replaces an old one it must
    // carry everything, so it is written whole.
    let mut ev: Vec<u64> = known_by.iter().map(|(_, id)| *id).collect();
    ev.sort();
    ev.dedup();
    let split = !known_by.is_empty() && !superseding;
    let content = if split {
        novel.join("\n")
    } else {
        input.content.to_owned()
    };
    items.insert(
        0,
        PlanItem {
            op: Op::Add,
            target: None,
            target_rev: None,
            evidence: ev,
            facts: novel.clone(),
            content: Some(content),
            reason: if split {
                format!(
                    "split: {} novel fact(s) added, {} already stored (evidence)",
                    novel.len(),
                    known_by.len()
                )
            } else {
                format!("{} novel fact(s)", novel.len())
            },
            target_locked: false,
        },
    );
    items
}

// ----------------------------------------------------------- persistence

fn load_plan(s: &Store, id: &str) -> Result<Option<Plan>, String> {
    match s.get_raw(PLANS, id.as_bytes()) {
        Ok(Some(b)) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| e.to_string()),
        Ok(None) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn all_plans(s: &Store) -> Result<Vec<Plan>, String> {
    let mut out = vec![];
    let mut bad = None;
    s.for_each_raw(PLANS, &mut |_, v| {
        match serde_json::from_slice::<Plan>(v) {
            Ok(p) => out.push(p),
            Err(e) => {
                bad = Some(e.to_string());
                return false;
            }
        }
        true
    })
    .map_err(|e| e.to_string())?;
    if let Some(e) = bad {
        return Err(format!("corrupt plan row: {e}"));
    }
    out.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
    Ok(out)
}

fn stage_plan(s: &mut Store, p: &Plan) -> Result<(), String> {
    s.ensure_table(PLANS).map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec(p).map_err(|e| e.to_string())?;
    s.put_raw(PLANS, p.id.as_bytes(), &bytes)
        .map_err(|e| e.to_string())
}

fn plan_hash(namespace: &str, content: &str, items: &[PlanItem]) -> String {
    let v = json!([namespace, content, items]);
    blake3::hash(v.to_string().as_bytes()).to_hex().to_string()
}

pub fn plan_message(plan_id: &str, plan_hash: &str, decision: &str) -> String {
    format!("{PLAN_DOMAIN}|{plan_id}|{plan_hash}|{decision}")
}

/// A namespace is locked when it is listed (prefix) in SUBSTRATE_LOCKED_NS
/// or holds at least one human-locked node.
pub fn namespace_locked(s: &Store, namespace: &str) -> bool {
    if let Ok(list) = std::env::var(LOCKED_NS_ENV) {
        for p in list.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            if namespace == p || namespace.starts_with(&format!("{p}/")) {
                return true;
            }
        }
    }
    if supersede::ns_lock_covering(&supersede::ns_locks(s), namespace).is_some() {
        return true;
    }
    let mut ids = Vec::new();
    let _ = s.for_each_raw(supersede::LOCKS, &mut |k, _| {
        if k.len() == 8 {
            ids.push(u64::from_be_bytes(k.try_into().unwrap()));
        }
        true
    });
    ids.into_iter()
        .any(|id| matches!(s.get_node(id), Ok(Some(n)) if n.namespace == namespace))
}

// ---------------------------------------------------------------- propose

/// `POST /propose`. `candidate_ids` come from the served index (wire.rs) and
/// may also be given explicitly in the body as `candidate_ids`.
pub fn propose_at(
    store: &Arc<Mutex<Store>>,
    body: &[u8],
    index_candidates: &[u64],
    now: i64,
) -> Reply {
    propose_at_checked(store, body, index_candidates, now, |_| Ok(()))
}

/// As `propose_at`, but runs a caller-supplied read-only precondition after the
/// store is refreshed and while the same write mutex remains held through plan
/// construction. This supports source-bound proposal adapters without a
/// validate/unlock/relock race. Existing callers retain their exact behavior.
pub fn propose_at_checked<F>(
    store: &Arc<Mutex<Store>>,
    body: &[u8],
    index_candidates: &[u64],
    now: i64,
    check: F,
) -> Reply
where
    F: FnOnce(&Store) -> Result<(), String>,
{
    let req = match supersede::parse(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(namespace) = supersede::str_field(&req, "namespace", 512) else {
        return err(400, "namespace required");
    };
    let Some(content) = req
        .get("content")
        .and_then(|v| v.as_str())
        .filter(|c| !c.trim().is_empty() && c.len() <= 60_000)
    else {
        return err(400, "content required (1..60000 bytes)");
    };
    let Some(proposer) = supersede::str_field(&req, "proposer", 128) else {
        return err(400, "proposer required (1..128 bytes)");
    };
    let title = supersede::str_field(&req, "title", 200)
        .map(str::to_owned)
        .unwrap_or_else(|| {
            content
                .lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(60)
                .collect()
        });
    let supersedes = req.get("supersedes").and_then(|v| v.as_u64());
    let mut ids: Vec<u64> = index_candidates.to_vec();
    if let Some(extra) = req.get("candidate_ids").and_then(|v| v.as_array()) {
        ids.extend(extra.iter().filter_map(|x| x.as_u64()).take(MAX_CANDIDATES));
    }
    ids.extend(supersedes);
    let auto_requested = req
        .get("auto_apply")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    if let Err(e) = check(&s) {
        return err(409, &format!("proposal precondition refused: {e}"));
    }
    let mut cands: Vec<Node> = Vec::new();
    for id in ids {
        match s.get_node(id) {
            Ok(Some(n)) => {
                // A chunk hit stands for its parent document.
                let n = match n.parent {
                    Some(p) => match s.get_node(p) {
                        Ok(Some(pn)) => pn,
                        _ => continue,
                    },
                    None => n,
                };
                if n.is_live() && n.namespace == namespace && !cands.iter().any(|c| c.id == n.id) {
                    cands.push(n);
                }
            }
            Ok(None) => {}
            Err(e) => return err(500, &e.to_string()),
        }
    }
    let locked_ids: Vec<u64> = cands
        .iter()
        .map(|c| c.id)
        .filter(|id| is_locked(&s, *id))
        .collect();
    let items = plan_items(
        &PlanInput {
            namespace,
            content,
            supersedes,
        },
        &cands,
        &|id| locked_ids.contains(&id),
    );
    let locked_namespace = namespace_locked(&s, namespace);
    let all_noop = items.iter().all(|i| i.op == Op::Noop);
    let hash = plan_hash(namespace, content, &items);
    let pid = format!(
        "pl-{}",
        &blake3::hash(format!("{namespace}|{hash}|{proposer}").as_bytes()).to_hex()[..24]
    );
    // AUTO-APPLY: never in a locked namespace; otherwise only what the
    // policy table marks Auto for the Planner (as shipped: nothing).
    let auto_ok = !locked_namespace
        && items.iter().all(|i| {
            let a = match i.op {
                Op::Add => Action::Add,
                Op::Supersede => Action::Supersede,
                Op::Link => Action::Link,
                Op::Noop => return true,
                Op::Conflict => return false,
            };
            supersede::policy(ProposerKind::Planner, a, i.target_locked) == PolicyVerdict::Auto
        });
    let auto_note = if !auto_requested {
        "not requested"
    } else if locked_namespace {
        "refused: locked namespace"
    } else if !auto_ok {
        "refused: policy table requires a human for this plan"
    } else {
        "eligible (caller applies via the normal write path)"
    };
    let plan = Plan {
        id: pid.clone(),
        proposer: proposer.to_owned(),
        namespace: namespace.to_owned(),
        title,
        content: content.to_owned(),
        created_at: now,
        state: if all_noop {
            "noop".into()
        } else {
            "pending".into()
        },
        locked_namespace,
        items,
        plan_hash: hash,
        decided_at: None,
        approver: None,
        applied_ids: vec![],
        note: None,
    };
    match load_plan(&s, &pid) {
        Ok(Some(existing)) => {
            return (
                200,
                json!({"planned": true, "duplicate": true, "plan": existing,
                                "auto_applied": false, "auto_apply": auto_note}),
            )
        }
        Ok(None) => {}
        Err(e) => return err(500, &e),
    }
    if !all_noop {
        match all_plans(&s) {
            Ok(v) if v.iter().filter(|p| p.state == "pending").count() >= MAX_PENDING_PLANS => {
                return err(429, "too_many_pending_plans")
            }
            Ok(_) => {}
            Err(e) => return err(500, &e),
        }
        if let Err(e) = stage_plan(&mut s, &plan).and_then(|_| supersede::commit_or_discard(&mut s))
        {
            return err(500, &format!("plan not persisted: {e}"));
        }
    }
    let mut v = serde_json::to_value(&plan).unwrap_or(Value::Null);
    if plan.state == "pending" {
        v["approve_message"] = Value::String(plan_message(&plan.id, &plan.plan_hash, "approve"));
        v["reject_message"] = Value::String(plan_message(&plan.id, &plan.plan_hash, "reject"));
    }
    (
        200,
        json!({"planned": true, "duplicate": false, "plan": v,
                 "auto_applied": false, "auto_apply": auto_note}),
    )
}

pub fn list(store: &Arc<Mutex<Store>>, path: &str) -> Reply {
    let query = path.split_once('?').map(|x| x.1).unwrap_or("");
    let mut state = "pending".to_owned();
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        if let Some(v) = kv.strip_prefix("state=") {
            if !matches!(
                v,
                "pending" | "approved" | "applied" | "rejected" | "stale" | "all"
            ) {
                return err(
                    400,
                    "state must be pending|approved|applied|rejected|stale|all",
                );
            }
            state = v.to_owned();
        }
    }
    let s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    let rows = match all_plans(&s) {
        Ok(v) => v,
        Err(e) => return err(500, &e),
    };
    let out: Vec<Value> = rows
        .into_iter()
        .filter(|p| state == "all" || p.state == state)
        .take(200)
        .map(|p| {
            let mut v = serde_json::to_value(&p).unwrap_or(Value::Null);
            if p.state == "pending" {
                for d in ["approve", "reject"] {
                    v[format!("{d}_message")] = Value::String(plan_message(&p.id, &p.plan_hash, d));
                }
            }
            v
        })
        .collect();
    (
        200,
        json!({"state": state, "count": out.len(), "plans": out}),
    )
}

// ----------------------------------------------------------------- decide

/// What the wire layer must materialise after an approval: the ADD items
/// (through the normal /save path, with an idempotency key), then
/// `finish_plan` applies the SUPERSEDE items with the Decider's approvals.
pub struct Approved {
    pub plan: Plan,
    pub decider: Decider,
    /// APPROVAL-V2: set when decided in owner mode (audit rows are written
    /// per superseded target in `finish_plan`).
    pub owner: Option<crate::owner::Common>,
}

/// `POST /propose/decide` {plan_id, decision, approver, approval_token}.
/// Self-approval and token replay are ALWAYS refused here (new route, no
/// legacy behaviour to preserve). A plan with a CONFLICT item cannot be
/// approved. Every SUPERSEDE/LINK/CONFLICT target's revision is re-checked.
pub fn decide_plan_at(
    store: &Arc<Mutex<Store>>,
    body: &[u8],
    approver_pubkey: Option<&str>,
    now: i64,
) -> Result<Approved, Reply> {
    let req = supersede::parse(body)?;
    let Some(pid) = supersede::str_field(&req, "plan_id", 128) else {
        return Err(err(400, "plan_id required"));
    };
    let decision = match supersede::str_field(&req, "decision", 16) {
        Some(d @ ("approve" | "reject")) => d,
        _ => return Err(err(400, "decision must be approve or reject")),
    };
    let Some(approver) = supersede::str_field(&req, "approver", 128) else {
        return Err(err(400, "approver required (1..128 bytes)"));
    };
    let Some(pubkey) = approver_pubkey else {
        return Err(err(503, "approver_key_not_configured"));
    };
    let token = req
        .get("approval_token")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return Err(err(503, &format!("refresh failed: {e}")));
    }
    let mut plan = match load_plan(&s, pid) {
        Ok(Some(p)) => p,
        Ok(None) => return Err(err(404, "no_such_plan")),
        Err(e) => return Err(err(500, &e)),
    };
    let msg = plan_message(&plan.id, &plan.plan_hash, decision);
    supersede::verify_token(pubkey, &msg, token).map_err(|c| err(403, c))?;
    if approver.trim().eq_ignore_ascii_case(plan.proposer.trim()) {
        return Err(err(403, "self_approval_refused"));
    }
    if supersede::token_consumed(&s, token) {
        return Err(err(409, "token_replayed"));
    }
    if plan.state != "pending" {
        return Err(err_detail(
            409,
            "plan_not_pending",
            json!({"state": plan.state}),
        ));
    }
    let finalize = |s: &mut Store, plan: &Plan| -> Result<(), String> {
        stage_plan(s, plan)
            .and_then(|_| consume_token(s, token, &plan.id, now))
            .and_then(|_| supersede::commit_or_discard(s))
    };
    if decision == "reject" {
        plan.state = "rejected".into();
        plan.decided_at = Some(now);
        plan.approver = Some(approver.to_owned());
        finalize(&mut s, &plan).map_err(|e| err(500, &e))?;
        return Err((200, json!({"rejected": true, "plan": plan})));
    }
    if plan.items.iter().any(|i| i.op == Op::Conflict) {
        return Err(err(409, "conflict_requires_resolution"));
    }
    for it in &plan.items {
        if let (Some(t), Some(rev)) = (it.target, &it.target_rev) {
            let cur = s.get_node(t).map_err(|e| err(500, &e.to_string()))?;
            if cur.as_ref().map(revision).as_deref() != Some(rev.as_str()) {
                plan.state = "stale".into();
                plan.decided_at = Some(now);
                plan.note = Some(format!("node {t} changed since the plan"));
                let persisted = finalize(&mut s, &plan).is_ok();
                return Err((
                    409,
                    json!({"error": "revision_changed", "plan": plan,
                                         "stale_persisted": persisted}),
                ));
            }
        }
    }
    let decider = Decider::from_plan_signature(approver);
    plan.state = "approved".into();
    plan.decided_at = Some(now);
    plan.approver = Some(approver.to_owned());
    finalize(&mut s, &plan).map_err(|e| err(500, &e))?;
    Ok(Approved {
        plan,
        decider,
        owner: None,
    })
}

/// APPROVAL-V2 owner-mode plan decision: no signature; `actor` + `reason`
/// required; frontier-model gate on approve; any locked SUPERSEDE/LINK target
/// or a locked namespace refuses (423); no self-approval rule (one owner).
pub fn decide_plan_owner_at(
    store: &Arc<Mutex<Store>>,
    body: &[u8],
    now: i64,
) -> Result<Approved, Reply> {
    let req = supersede::parse(body)?;
    let Some(pid) = supersede::str_field(&req, "plan_id", 128) else {
        return Err(err(400, "plan_id required"));
    };
    let decision = match supersede::str_field(&req, "decision", 16) {
        Some(d @ ("approve" | "reject")) => d,
        _ => return Err(err(400, "decision must be approve or reject")),
    };
    let c = crate::owner::common(&req, true)?;
    if decision == "approve" {
        crate::owner::model_gate(&c.actor, c.model.as_deref())?;
    }
    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return Err(err(503, &format!("refresh failed: {e}")));
    }
    let mut plan = match load_plan(&s, pid) {
        Ok(Some(p)) => p,
        Ok(None) => return Err(err(404, "no_such_plan")),
        Err(e) => return Err(err(500, &e)),
    };
    if plan.state != "pending" {
        return Err(err_detail(
            409,
            "plan_not_pending",
            json!({"state": plan.state}),
        ));
    }
    let finalize = |s: &mut Store, plan: &Plan, kind: &str| -> Result<u64, String> {
        let mut a = crate::owner::AuditRow {
            ts: now,
            kind: kind.into(),
            actor: c.actor.clone(),
            model: c.model.clone(),
            project: c.project.clone(),
            ns: Some(plan.namespace.clone()),
            reason: c.reason.clone(),
            evidence_ids: c.evidence_ids.clone(),
            target: format!("plan:{}", plan.id),
            mode: "owner".into(),
            ..Default::default()
        };
        stage_plan(s, plan)
            .and_then(|_| crate::owner::stage_audit(s, &mut a))
            .and_then(|_| supersede::commit_or_discard(s))
            .map(|_| a.id)
    };
    if decision == "reject" {
        plan.state = "rejected".into();
        plan.decided_at = Some(now);
        plan.approver = Some(c.actor.clone());
        let aid = finalize(&mut s, &plan, "plan-reject").map_err(|e| err(500, &e))?;
        return Err((
            200,
            json!({"rejected": true, "audit_id": aid, "plan": plan}),
        ));
    }
    if plan.items.iter().any(|i| i.op == Op::Conflict) {
        return Err(err(409, "conflict_requires_resolution"));
    }
    let locks = supersede::ns_locks(&s);
    if supersede::ns_lock_covering(&locks, &plan.namespace).is_some() {
        return Err(err_detail(
            423,
            "target_locked",
            json!({"namespace": plan.namespace}),
        ));
    }
    for it in &plan.items {
        if let Some(t) = it.target {
            if matches!(it.op, Op::Supersede | Op::Link) && is_locked(&s, t) {
                return Err(err_detail(423, "target_locked", json!({"node_id": t})));
            }
        }
        if let (Some(t), Some(rev)) = (it.target, &it.target_rev) {
            let cur = s.get_node(t).map_err(|e| err(500, &e.to_string()))?;
            if cur.as_ref().map(revision).as_deref() != Some(rev.as_str()) {
                plan.state = "stale".into();
                plan.decided_at = Some(now);
                plan.note = Some(format!("node {t} changed since the plan"));
                let persisted = stage_plan(&mut s, &plan)
                    .and_then(|_| supersede::commit_or_discard(&mut s))
                    .is_ok();
                return Err((
                    409,
                    json!({"error": "revision_changed", "plan": plan,
                                         "stale_persisted": persisted}),
                ));
            }
        }
    }
    plan.state = "approved".into();
    plan.decided_at = Some(now);
    plan.approver = Some(c.actor.clone());
    finalize(&mut s, &plan, "plan-approve").map_err(|e| err(500, &e))?;
    let decider = Decider::from_owner_plan(&c.actor);
    Ok(Approved {
        plan,
        decider,
        owner: Some(c),
    })
}

// ------------------------------------------------------------- plan apply

/// Typed refusal of a plan apply. `check` is the stable machine name of the FIRST check that
/// failed. `phase` is "preflight" (refused before any write) or "apply" (a write failed while
/// the staged batch was being built). In both cases nothing was committed.
#[derive(Debug, Clone, PartialEq)]
pub struct ApplyRefusal {
    pub code: u16,
    pub check: &'static str,
    pub phase: &'static str,
    pub detail: Value,
}

impl ApplyRefusal {
    fn pre(code: u16, check: &'static str, detail: Value) -> Self {
        ApplyRefusal {
            code,
            check,
            phase: "preflight",
            detail,
        }
    }
    fn apply(check: &'static str, error: String) -> Self {
        ApplyRefusal {
            code: 500,
            check,
            phase: "apply",
            detail: json!({"error": error}),
        }
    }
    pub fn reply(&self) -> Reply {
        let mut d = self.detail.clone();
        if let Value::Object(m) = &mut d {
            m.insert("phase".into(), json!(self.phase));
            m.insert("nothing_changed".into(), json!(true));
        }
        err_detail(self.code, self.check, d)
    }
}

/// What a passing preflight hands to the apply step. Everything in it was read and checked
/// before the first write.
#[derive(Default)]
struct Prepared {
    new_id: Option<u64>,
    /// SUPERSEDE targets to write (live, revision-pinned, scope-equal, lock-checked).
    olds: Vec<Node>,
    /// Targets that already carry this supersession (replay converges; nothing written).
    converged: Vec<u64>,
    /// Signed route only: old targets whose node or namespace lock the human signature covers.
    lock_overridden: Vec<u64>,
}

#[cfg(test)]
thread_local! {
    static FAIL_POINT: std::cell::RefCell<Option<(String, usize)>> =
        const { std::cell::RefCell::new(None) };
}

/// Test-only fault injection into the staged batch: ("put_old", i), ("audit", i),
/// ("plan_row", 0), ("commit", 0). Compiles to `Ok(())` outside tests.
#[cfg(test)]
fn fail_point(stage: &str, i: usize) -> Result<(), String> {
    FAIL_POINT.with(|f| match &*f.borrow() {
        Some((name, n)) if name == stage && *n == i => {
            Err(format!("injected failure at {stage}:{i}"))
        }
        _ => Ok(()),
    })
}

#[cfg(test)]
fn set_fail_point(p: Option<(&str, usize)>) {
    FAIL_POINT.with(|f| *f.borrow_mut() = p.map(|(s, i)| (s.to_owned(), i)));
}

#[cfg(not(test))]
#[inline(always)]
fn fail_point(_stage: &str, _i: usize) -> Result<(), String> {
    Ok(())
}

/// Read-only. Every check that decides whether a plan may be applied runs here, BEFORE the
/// first write; the first failing check is the one returned. In order:
///   1. the persisted plan row is the plan being applied (hash, items, state approved|applied);
///   2. internal consistency: no node targeted twice, one ADD id per ADD item, ids distinct;
///   3. every new (ADD) node exists and is live and unsuperseded;
///   4. the lock tables are readable (a failed scan is never "no locks");
///   5. per SUPERSEDE target: exists; revision equals the one planned against (which also
///      pins its organization, owner_space and ACLs); no supersession cycle; same namespace
///      as the new node (a plan carries no cross-namespace flag, so this is unconditional);
///      same organization / owner_space / ACLs as the new node; locks (below);
///   6. per LINK target (never written): exists, revision, namespace, scope, owner-mode locks.
/// LOCKS. Signed mode: the human signature covers the lock on the OLD target, exactly as this route
/// always has (W3-P3: "a locked old node is reachable by this path only"; pinned by
/// `decide_refuses_self_approval_replay_and_conflicts_then_applies`). A node lock on the NEW node
/// is still refused. A covering namespace lock on the new node is the same lock as the old node's
/// (namespaces are equal), so the same signature covers it.
fn preflight_plan(s: &Store, approved: &Approved, added: &[u64]) -> Result<Prepared, ApplyRefusal> {
    let pre =
        |code: u16, check: &'static str, detail: Value| ApplyRefusal::pre(code, check, detail);
    let store_err = |e: String| ApplyRefusal::pre(500, "store_error", json!({"error": e}));
    let plan = &approved.plan;
    match load_plan(s, &plan.id) {
        Ok(Some(st))
            if st.plan_hash == plan.plan_hash
                && st.items == plan.items
                && matches!(st.state.as_str(), "approved" | "applied") => {}
        Ok(_) => return Err(pre(409, "plan_changed", json!({"plan_id": plan.id}))),
        Err(e) => return Err(store_err(e)),
    }
    let mut targets = BTreeSet::new();
    for t in plan.items.iter().filter_map(|i| i.target) {
        if !targets.insert(t) {
            return Err(pre(422, "duplicate_target", json!({"node_id": t})));
        }
    }
    let add_items = plan.items.iter().filter(|i| i.op == Op::Add).count();
    let distinct: BTreeSet<u64> = added.iter().copied().collect();
    if added.len() != add_items || distinct.len() != added.len() {
        return Err(pre(
            422,
            "added_mismatch",
            json!({"add_items": add_items, "added": added}),
        ));
    }
    let mut new_nodes: Vec<Node> = Vec::with_capacity(added.len());
    for &id in added {
        match s.get_node(id) {
            Ok(Some(n)) if n.is_live() && n.superseded_by.is_none() => new_nodes.push(n),
            Ok(Some(_)) => {
                return Err(pre(
                    422,
                    "new_not_live",
                    json!({"node_id": id, "side": "new"}),
                ))
            }
            Ok(None) => {
                return Err(pre(
                    409,
                    "missing_new",
                    json!({"node_id": id, "side": "new"}),
                ))
            }
            Err(e) => return Err(store_err(e.to_string())),
        }
    }
    preflight_targets(s, approved, &new_nodes)
}

/// Second half of `preflight_plan`, split out so the same
/// code also runs BEFORE the ADD is written (`preflight_before_add`): every comparison of the plan's
/// SUPERSEDE / LINK targets with the replacement node `new_nodes[0]`. `new_nodes` is the real ADD
/// node(s) read back from the store (post-ADD) or ONE projected node (pre-ADD). Body unchanged from
/// MP; only the four opening `let`s (two closures, `plan`, `owner_mode`) are repeated here.
fn preflight_targets(
    s: &Store,
    approved: &Approved,
    new_nodes: &[Node],
) -> Result<Prepared, ApplyRefusal> {
    let pre =
        |code: u16, check: &'static str, detail: Value| ApplyRefusal::pre(code, check, detail);
    let store_err = |e: String| ApplyRefusal::pre(500, "store_error", json!({"error": e}));
    let plan = &approved.plan;
    let owner_mode = approved.decider.is_owner();
    let touches = plan
        .items
        .iter()
        .any(|i| matches!(i.op, Op::Supersede | Op::Link));
    let Some(new) = new_nodes.first() else {
        return if touches {
            Err(pre(422, "no_replacement", json!({})))
        } else {
            Ok(Prepared::default())
        };
    };
    let mut prep = Prepared {
        new_id: Some(new.id),
        ..Default::default()
    };
    if !touches {
        return Ok(prep);
    }
    if let Err(e) = crate::scoped::validate_lock_tables(s) {
        return Err(pre(
            503,
            "lock_table_unreadable",
            json!({"error": e.to_string()}),
        ));
    }
    for it in plan.items.iter().filter(|i| i.op == Op::Supersede) {
        let Some(t) = it.target else {
            return Err(pre(422, "item_without_target", json!({"op": it.op})));
        };
        let old = match s.get_node(t) {
            Ok(Some(n)) => n,
            Ok(None) => {
                return Err(pre(
                    409,
                    "missing_old",
                    json!({"node_id": t, "side": "old"}),
                ))
            }
            Err(e) => return Err(store_err(e.to_string())),
        };
        if old.superseded_by == Some(new.id) {
            prep.converged.push(t); // replay converges
            continue;
        }
        if !old.is_live() || it.target_rev.as_deref() != Some(revision(&old).as_str()) {
            return Err(pre(409, "revision_changed", json!({"node": t})));
        }
        match supersede::chain_reaches(s, new.id, t) {
            Ok(false) => {}
            Ok(true) => {
                return Err(pre(
                    422,
                    "supersession_cycle",
                    json!({"old_id": t, "new_id": new.id}),
                ))
            }
            Err(e) => return Err(store_err(e)),
        }
        if old.namespace != new.namespace {
            return Err(pre(
                422,
                "namespace_mismatch",
                json!({"old_id": t, "new_id": new.id}),
            ));
        }
        if let Some(why) = crate::scoped::scope_mismatch(&old, new) {
            return Err(pre(422, why, json!({"old_id": t, "new_id": new.id})));
        }
        if owner_mode {
            if let Some(locked) = crate::owner::supersede_lock_refusal(s, &old, new) {
                let side = if locked == new.id { "new" } else { "old" };
                return Err(pre(
                    423,
                    "target_locked",
                    json!({"node_id": locked, "side": side}),
                ));
            }
        } else {
            if supersede::node_locked(s, new.id) {
                return Err(pre(
                    423,
                    "target_locked",
                    json!({"node_id": new.id, "side": "new"}),
                ));
            }
            if is_locked(s, t) {
                prep.lock_overridden.push(t);
            }
        }
        prep.olds.push(old);
    }
    for it in plan.items.iter().filter(|i| i.op == Op::Link) {
        let Some(t) = it.target else {
            return Err(pre(422, "item_without_target", json!({"op": it.op})));
        };
        let tn = match s.get_node(t) {
            Ok(Some(n)) => n,
            Ok(None) => {
                return Err(pre(
                    409,
                    "missing_old",
                    json!({"node_id": t, "side": "link"}),
                ))
            }
            Err(e) => return Err(store_err(e.to_string())),
        };
        if it
            .target_rev
            .as_deref()
            .is_some_and(|rev| rev != revision(&tn))
        {
            return Err(pre(409, "revision_changed", json!({"node": t})));
        }
        if tn.namespace != new.namespace {
            return Err(pre(
                422,
                "namespace_mismatch",
                json!({"old_id": t, "new_id": new.id}),
            ));
        }
        if let Some(why) = crate::scoped::scope_mismatch(&tn, new) {
            return Err(pre(422, why, json!({"old_id": t, "new_id": new.id})));
        }
        if owner_mode {
            if let Some(locked) = crate::owner::supersede_lock_refusal(s, &tn, new) {
                let side = if locked == new.id { "new" } else { "link" };
                return Err(pre(
                    423,
                    "target_locked",
                    json!({"node_id": locked, "side": side}),
                ));
            }
        }
    }
    Ok(prep)
}

/// Builds the whole batch in ONE staged transaction: every superseded old node, one audit row
/// per node (owner mode only, as before), the plan row `applied`, then a single commit. Any
/// error returns before the commit; the caller drops the staged batch (`refuse_plan`).
fn stage_apply(
    s: &mut Store,
    approved: &Approved,
    plan: &mut Plan,
    prep: &Prepared,
    added: &[u64],
    now: i64,
) -> Result<Vec<u64>, ApplyRefusal> {
    let mut superseded = vec![];
    if let Some(new_id) = prep.new_id {
        for (i, o) in prep.olds.iter().enumerate() {
            let mut old = o.clone();
            let t = old.id;
            let before_snap = crate::owner::snap(&old);
            let before_hash = crate::scoped::decision_hash(&old);
            if old.reach_prior.is_none() {
                old.reach_prior = Some((old.reach, old.reach_reason));
            }
            old.reach = crate::node::Reach::OnDemand;
            old.reach_reason = crate::node::ReachReason::SupersededBy;
            old.reach_changed_at = Some(now);
            old.superseded_by = Some(new_id);
            old.state = crate::node::State::Superseded { by_id: new_id };
            if old.valid_to.is_none() {
                old.valid_to = Some(now.max(old.valid_from));
            }
            old.invalidate_reason = Some(format!(
                "superseded by node {new_id} via approved plan {}",
                plan.id
            ));
            let approval = approved.decider.approve(old.id);
            fail_point("put_old", i)
                .and_then(|_| {
                    s.put_node_approved(&old, &approval)
                        .map_err(|e| e.to_string())
                })
                .map_err(|e| ApplyRefusal::apply("apply_put_node", e))?;
            if let Some(c) = &approved.owner {
                let mut a = crate::owner::AuditRow {
                    ts: now,
                    kind: "supersede".into(),
                    actor: c.actor.clone(),
                    model: c.model.clone(),
                    project: c.project.clone(),
                    ns: Some(old.namespace.clone()),
                    reason: c.reason.clone(),
                    evidence_ids: c.evidence_ids.clone(),
                    target: format!("node:{t}"),
                    node_id: Some(t),
                    new_id: Some(new_id),
                    proposal_id: Some(format!("plan:{}", plan.id)),
                    before: Some(before_snap),
                    after: Some(crate::owner::snap(&old)),
                    before_hash: Some(before_hash),
                    after_hash: Some(crate::scoped::decision_hash(&old)),
                    mode: "owner".into(),
                    ..Default::default()
                };
                fail_point("audit", i)
                    .and_then(|_| crate::owner::stage_audit(s, &mut a))
                    .map_err(|e| ApplyRefusal::apply("apply_audit", e))?;
            }
            superseded.push(t);
        }
    }
    plan.state = "applied".into();
    plan.applied_ids = added.to_vec();
    fail_point("plan_row", 0)
        .and_then(|_| stage_plan(s, plan))
        .map_err(|e| ApplyRefusal::apply("apply_plan_row", e))?;
    fail_point("commit", 0)
        .and_then(|_| supersede::commit_or_discard(s))
        .map_err(|e| ApplyRefusal::apply("apply_commit", e))?;
    Ok(superseded)
}

/// A refusal leaves the store as it was. Preflight stages nothing, so nothing needs undoing; an
/// apply-phase failure drops the whole staged batch with `discard_staged` before anything else is
/// written. Signed mode writes no audit rows for plan apply, success or refusal (unchanged).
fn refuse_plan(s: &mut Store, approved: &Approved, r: &ApplyRefusal, now: i64) -> Reply {
    let mut reply = r.reply();
    let mut clean = true;
    if r.phase == "apply" {
        if let Err(e) = s.discard_staged() {
            clean = false;
            reply.1["detail"]["nothing_changed"] = json!(false);
            reply.1["detail"]["discard_error"] = json!(e.to_string());
        }
    }
    if let (true, Some(c)) = (clean, &approved.owner) {
        let mut a = crate::owner::AuditRow {
            ts: now,
            kind: "plan-apply-refused".into(),
            actor: c.actor.clone(),
            model: c.model.clone(),
            project: c.project.clone(),
            ns: Some(approved.plan.namespace.clone()),
            reason: format!("plan apply refused ({}): {}", r.check, c.reason),
            evidence_ids: c.evidence_ids.clone(),
            target: format!("plan:{}", approved.plan.id),
            node_id: r
                .detail
                .get("node_id")
                .or_else(|| r.detail.get("node"))
                .and_then(|v| v.as_u64()),
            proposal_id: Some(format!("plan:{}", approved.plan.id)),
            mode: "owner".into(),
            ..Default::default()
        };
        let persisted = crate::owner::stage_audit(s, &mut a)
            .and_then(|_| supersede::commit_or_discard(s))
            .is_ok();
        if !persisted {
            let _ = s.discard_staged();
        }
        reply.1["detail"]["refusal_audit_persisted"] = json!(persisted);
    }
    reply
}

/// PRE-ADD preflight for the wire layer: call it after
/// `decide_plan_*` returned `Approved` and BEFORE the first ADD item is written through /save.
///
/// Why: /save commits (and indexes) each ADD node on its own, so every refusal found only inside
/// `finish_plan` left a live orphan node and the plan stuck at `approved` (a second decision is
/// refused). This runs the SAME checks as `preflight_plan` (one implementation,
/// `preflight_targets`) against a PROJECTED replacement node: the plan's namespace, and exactly
/// the scope /save will stamp on a node built from the wire layer's body (default scope, or the
/// active principal's space / organization claim via `acl::stamp_new_node`; the plan route sends
/// no organization or ACL field). A refusal is the typed `ApplyRefusal` reply of `refuse_plan`
/// (owner mode: one `plan-apply-refused` audit row); no node was created, nothing was written.
/// A plan already `applied` (replay) is not pre-checked: `finish_plan` converges it as before.
/// Not visible here, still refused by `preflight_plan` after the ADD and compensated by
/// `retract_orphans`: a locked / not-live fresh node, /save's content dedup returning an existing
/// node, a concurrent writer between this call and `finish_plan`.
pub fn preflight_before_add(
    store: &Arc<Mutex<Store>>,
    approved: &Approved,
    now: i64,
) -> Result<(), Reply> {
    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return Err(err(503, &format!("refresh failed: {e}")));
    }
    match preflight_projected(&s, approved) {
        Ok(()) => Ok(()),
        Err(r) => Err(refuse_plan(&mut s, approved, &r, now)),
    }
}

/// Id of the projected (not yet existing) replacement node. It cannot collide with a real node and
/// `chain_reaches` ends the walk at a missing node, so no cycle can be reported through it.
const PROJECTED_NEW_ID: u64 = u64::MAX;

/// Read-only core of `preflight_before_add`. In order: the persisted plan row is the plan being
/// applied and still `approved` (an `applied` row is a replay: `Ok`); no node targeted twice; the
/// /save stamp of the projected node is allowed; then `preflight_targets` (lock tables readable,
/// per SUPERSEDE / LINK target: exists, revision, no cycle, same namespace, same organization /
/// owner_space / ACLs, locks) exactly as after the ADD.
fn preflight_projected(s: &Store, approved: &Approved) -> Result<(), ApplyRefusal> {
    let pre =
        |code: u16, check: &'static str, detail: Value| ApplyRefusal::pre(code, check, detail);
    let plan = &approved.plan;
    match load_plan(s, &plan.id) {
        Ok(Some(st)) if st.plan_hash == plan.plan_hash && st.items == plan.items => {
            match st.state.as_str() {
                "approved" => {}
                "applied" => return Ok(()),
                _ => return Err(pre(409, "plan_changed", json!({"plan_id": plan.id}))),
            }
        }
        Ok(_) => return Err(pre(409, "plan_changed", json!({"plan_id": plan.id}))),
        Err(e) => return Err(pre(500, "store_error", json!({"error": e}))),
    }
    let mut targets = BTreeSet::new();
    for t in plan.items.iter().filter_map(|i| i.target) {
        if !targets.insert(t) {
            return Err(pre(422, "duplicate_target", json!({"node_id": t})));
        }
    }
    let mut projected: Vec<Node> = Vec::new();
    if plan.items.iter().any(|i| i.op == Op::Add) {
        let mut n = Node::new(
            PROJECTED_NEW_ID,
            "projected",
            "projected",
            &plan.namespace,
            crate::node::Class::Memory,
            "plan-projection",
            0,
        );
        if let Err((code, detail)) = crate::acl::stamp_new_node(&mut n, &json!({})) {
            return Err(pre(code, "projected_scope_denied", detail));
        }
        projected.push(n);
    }
    preflight_targets(s, approved, &projected).map(|_| ())
}

/// MG-3 (delta). Compensation for a refusal found AFTER /save wrote the ADD node(s). RETIRES
/// (state Retired + valid_to, the owner `retire` shape; NEVER deletes) each id in `added` that is
/// provably this plan's own unreferenced orphan, in ONE staged batch with ONE commit:
///   * the persisted plan row is still `approved` (an `applied` plan owns its ADD nodes);
///   * `actor == "plan:<plan id>"`, the actor the wire layer gives /save, so a node that /save's
///     content dedup returned, or any other pre-existing node, is never touched;
///   * live, not superseded, and not pointed at by any plan target's `superseded_by`;
///   * not locked (a lock is respected and reported, never overridden).
/// Returns one report row per id: `{"node_id", "retired", "why"?}`.
fn retract_orphans_in(s: &mut Store, approved: &Approved, added: &[u64], now: i64) -> Vec<Value> {
    let plan = &approved.plan;
    let skip = |id: u64, why: &str| json!({"node_id": id, "retired": false, "why": why});
    if !matches!(load_plan(s, &plan.id), Ok(Some(st)) if st.state == "approved") {
        return added
            .iter()
            .map(|&id| skip(id, "plan_not_approved"))
            .collect();
    }
    let author = format!("plan:{}", plan.id);
    let mut report: Vec<Value> = Vec::new();
    let mut retired = 0usize;
    for &id in added {
        let mut n = match s.get_node(id) {
            Ok(Some(n)) => n,
            Ok(None) => {
                report.push(skip(id, "missing"));
                continue;
            }
            Err(e) => {
                report.push(skip(id, &format!("store_error: {e}")));
                continue;
            }
        };
        if n.actor != author {
            report.push(skip(id, "not_created_by_this_plan"));
            continue;
        }
        if !n.is_live() || n.superseded_by.is_some() {
            report.push(skip(id, "not_live"));
            continue;
        }
        if is_locked(s, id) {
            report.push(skip(id, "locked"));
            continue;
        }
        let referenced = plan
            .items
            .iter()
            .filter_map(|i| i.target)
            .any(|t| matches!(s.get_node(t), Ok(Some(o)) if o.superseded_by == Some(id)));
        if referenced {
            report.push(skip(id, "referenced_by_a_superseded_target"));
            continue;
        }
        n.state = crate::node::State::Retired {
            reason: format!(
                "plan {} refused after its ADD was written; orphan retired",
                plan.id
            ),
        };
        if n.valid_to.is_none() {
            n.valid_to = Some(now.max(n.valid_from));
        }
        if n.invalidate_reason.is_none() {
            n.invalidate_reason = Some(format!("orphan ADD of refused plan {}", plan.id));
        }
        match s.put_node_approved(&n, &approved.decider.approve(id)) {
            Ok(_) => {
                retired += 1;
                report.push(json!({"node_id": id, "retired": true}));
            }
            Err(e) => report.push(skip(id, &format!("put_failed: {e}"))),
        }
    }
    if retired > 0 {
        if let Err(e) = supersede::commit_or_discard(s) {
            for row in report.iter_mut() {
                if row["retired"] == json!(true) {
                    row["retired"] = json!(false);
                    row["why"] = json!(format!("commit_failed: {e}"));
                }
            }
        }
    }
    report
}

/// MG-3 (delta). Entry point for the wire layer (it holds no store lock there): retire the plan's
/// own orphan ADD nodes after an ADD item failed to be written. See `retract_orphans_in`.
pub fn retract_orphans(
    store: &Arc<Mutex<Store>>,
    approved: &Approved,
    added: &[u64],
    now: i64,
) -> Vec<Value> {
    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    if s.refresh().is_err() {
        return added
            .iter()
            .map(|&id| json!({"node_id": id, "retired": false, "why": "refresh_failed"}))
            .collect();
    }
    retract_orphans_in(&mut s, approved, added, now)
}

/// MG-3 (delta). `refuse_plan`, then, for a PERMANENT post-ADD preflight refusal only,
/// `retract_orphans_in`. Apply-phase failures (a store write / commit error) and the two transient
/// preflight checks (`store_error`, `lock_table_unreadable`) are NOT retracted: MP keeps their
/// staged batch dropped and `finish_plan` retryable with the same ADD ids. `nothing_changed` turns
/// false only when a node was actually retired; the report is in `detail.orphans`.
fn refuse_plan_retracting(
    s: &mut Store,
    approved: &Approved,
    added: &[u64],
    r: &ApplyRefusal,
    now: i64,
) -> Reply {
    let mut reply = refuse_plan(s, approved, r, now);
    let permanent =
        r.phase == "preflight" && !matches!(r.check, "store_error" | "lock_table_unreadable");
    if permanent && !added.is_empty() {
        let report = retract_orphans_in(s, approved, added, now);
        if report.iter().any(|row| row["retired"] == json!(true)) {
            reply.1["detail"]["nothing_changed"] = json!(false);
        }
        reply.1["detail"]["orphans"] = json!(report);
    }
    reply
}

/// After the ADD items were written (their new ids, in ADD order), apply the SUPERSEDE items:
/// old -> superseded by the first ADD id, through the Decider's approval. ALL OR NOTHING:
/// `preflight_plan` (read-only) decides first; the writes are then staged as one batch and
/// committed once; any refusal or failure leaves the store as it was and returns the typed
/// `ApplyRefusal` reply naming the first failing check. The ADD nodes were written by the
/// caller (wire.rs, via /save) before this call and are outside this transaction.
pub fn finish_plan(
    store: &Arc<Mutex<Store>>,
    approved: &Approved,
    added: &[u64],
    now: i64,
) -> Reply {
    let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = s.refresh() {
        return err(503, &format!("refresh failed: {e}"));
    }
    let prep = match preflight_plan(&s, approved, added) {
        Ok(p) => p,
        Err(r) => return refuse_plan_retracting(&mut s, approved, added, &r, now),
    };
    let mut plan = approved.plan.clone();
    match stage_apply(&mut s, approved, &mut plan, &prep, added, now) {
        Ok(superseded) => (
            200,
            json!({"applied": true, "added": added, "superseded": superseded,
                   "already_applied_targets": prep.converged,
                   "lock_overridden": prep.lock_overridden,
                   "links_recorded_in_plan_only": plan.items.iter().filter(|i| i.op == Op::Link).count(),
                   "plan": plan}),
        ),
        Err(r) => refuse_plan_retracting(&mut s, approved, added, &r, now),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Class;
    use ed25519_dalek::{Signer, SigningKey};

    const NS: &str = "project/plan";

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
    fn none(_: u64) -> bool {
        false
    }
    fn ops(items: &[PlanItem]) -> Vec<Op> {
        items.iter().map(|i| i.op).collect()
    }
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
    fn fixture(tag: &str, nodes: &[Node]) -> (Arc<Mutex<Store>>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "propose-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut st = Store::open(&dir, 1).unwrap();
        for n in nodes {
            st.put_node(n).unwrap();
        }
        st.commit().unwrap();
        (Arc::new(Mutex::new(st)), dir)
    }

    /// Measurement harness (ignored; run explicitly). Reads W3P3_PAIRS
    /// (pairs.json: old_id/new_id/label) and W3P3_NODES (id -> node fields
    /// fetched read-only from a lab engine), plans "save new_id's content
    /// with old_id as the candidate", writes W3P3_OUT. No store involved.
    #[test]
    #[ignore]
    fn w3p3_measure_pairs() {
        let pairs: Vec<Value> = serde_json::from_str(
            &std::fs::read_to_string(std::env::var("W3P3_PAIRS").unwrap()).unwrap(),
        )
        .unwrap();
        let nodes: serde_json::Map<String, Value> = serde_json::from_str(
            &std::fs::read_to_string(std::env::var("W3P3_NODES").unwrap()).unwrap(),
        )
        .unwrap();
        let mut out = vec![];
        for p in &pairs {
            let (o, n) = (p["old_id"].as_u64().unwrap(), p["new_id"].as_u64().unwrap());
            let (Some(on), Some(nn)) = (nodes.get(&o.to_string()), nodes.get(&n.to_string()))
            else {
                continue;
            };
            let (Some(oc), Some(nc)) = (on["content"].as_str(), nn["content"].as_str()) else {
                out.push(json!({"old_id": o, "new_id": n, "plan": "unfetchable"}));
                continue;
            };
            let ns = nn["namespace"].as_str().unwrap_or("");
            let mut old = Node::new(
                o,
                "old",
                oc,
                on["namespace"].as_str().unwrap_or(""),
                Class::Memory,
                "m",
                0,
            );
            old.namespace = on["namespace"].as_str().unwrap_or("").to_owned();
            let items = plan_items(
                &PlanInput {
                    namespace: ns,
                    content: nc,
                    supersedes: None,
                },
                &[old],
                &none,
            );
            let on_old: Vec<Op> = items
                .iter()
                .filter(|i| i.target == Some(o))
                .map(|i| i.op)
                .collect();
            let verdict = if on_old.contains(&Op::Supersede) {
                "SUPERSEDE"
            } else if on_old.contains(&Op::Conflict) {
                "CONFLICT"
            } else if items.iter().all(|i| i.op == Op::Noop) {
                "NOOP"
            } else if on_old.contains(&Op::Link) {
                "LINK"
            } else {
                "ADD"
            };
            out.push(
                json!({"old_id": o, "new_id": n, "same_ns": on["namespace"] == nn["namespace"],
                            "verdict": verdict, "label": p["label"], "ops": ops(&items),
                            "sim": similarity(oc, nc), "correction": declares_correction(nc)}),
            );
        }
        std::fs::write(
            std::env::var("W3P3_OUT").unwrap(),
            serde_json::to_string_pretty(&out).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn atomic_facts_split_and_normalise() {
        let f = atomic_facts(
            "- The port is 7510.  Engine runs on node-a!\n* Owner: Sam; backups nightly",
        );
        assert_eq!(
            f,
            vec![
                "the port is 7510",
                "engine runs on node-a",
                "owner: sam",
                "backups nightly"
            ]
        );
        assert!(
            atomic_facts("ok.").is_empty(),
            "fragments under 3 alnum chars dropped"
        );
        assert_eq!(
            atomic_facts("version 1.5 shipped"),
            vec!["version 1.5 shipped"],
            "decimal is not a boundary"
        );
    }

    #[test]
    fn no_candidates_is_add() {
        let items = plan_items(
            &PlanInput {
                namespace: NS,
                content: "A brand new fact.",
                supersedes: None,
            },
            &[],
            &none,
        );
        assert_eq!(ops(&items), vec![Op::Add]);
        assert_eq!(items[0].content.as_deref(), Some("A brand new fact."));
    }

    #[test]
    fn identical_hash_and_fully_known_facts_are_noop() {
        let c = [mk(1, "The engine listens on 7510. Backups run nightly.")];
        let same = plan_items(
            &PlanInput {
                namespace: NS,
                content: "The engine listens on 7510. Backups run nightly.",
                supersedes: None,
            },
            &c,
            &none,
        );
        assert_eq!(ops(&same), vec![Op::Noop]);
        assert_eq!(same[0].evidence, vec![1]);
        // Same facts, different formatting: every fact accounted -> NOOP.
        let reformatted = plan_items(
            &PlanInput {
                namespace: NS,
                content: "- backups run nightly\n- the engine listens on 7510",
                supersedes: None,
            },
            &c,
            &none,
        );
        assert_eq!(ops(&reformatted), vec![Op::Noop]);
        assert_eq!(reformatted[0].evidence, vec![1]);
    }

    /// THE INVARIANT TEST. "Similarity never proves identity; account for
    /// every atomic fact before replacing; split rather than drop."
    #[test]
    fn invariant_similarity_never_proves_identity_split_rather_than_drop() {
        let old = mk(1, "The memory engine listens on port 7510. Backups run nightly at 03:00. The owner is Sam.");
        // (a) Near-identical text, one changed number: very similar, NOT the
        // same statement. Must not be NOOP, must not be SUPERSEDE.
        let near = "The memory engine listens on port 7520. Backups run nightly at 03:00. The owner is Sam.";
        assert!(
            similarity(near, &old.content) > 0.8,
            "fixture really is highly similar"
        );
        let a = plan_items(
            &PlanInput {
                namespace: NS,
                content: near,
                supersedes: None,
            },
            &[old.clone()],
            &none,
        );
        assert!(
            !a.iter().any(|i| matches!(i.op, Op::Noop | Op::Supersede)),
            "{a:?}"
        );
        assert_eq!(a[0].op, Op::Add);
        // SPLIT: only the novel fact is added, the two known ones are evidence.
        assert_eq!(a[0].facts, vec!["the memory engine listens on port 7520"]);
        assert_eq!(
            a[0].content.as_deref(),
            Some("the memory engine listens on port 7520")
        );
        assert_eq!(a[0].evidence, vec![1]);
        assert!(a.iter().any(|i| i.op == Op::Link && i.target == Some(1)));
        // (b) Same, but declared a correction: replacing node 1 would DROP
        // nothing only if every old fact is restated. Here the port fact is
        // not, so it is a CONFLICT, and the old node is kept (no SUPERSEDE).
        let corr =
            "Correction: the memory engine listens on port 7520. Backups run nightly at 03:00.";
        let b = plan_items(
            &PlanInput {
                namespace: NS,
                content: corr,
                supersedes: None,
            },
            &[old.clone()],
            &none,
        );
        assert!(!b.iter().any(|i| i.op == Op::Supersede), "{b:?}");
        let c = b
            .iter()
            .find(|i| i.op == Op::Conflict)
            .expect("conflict item");
        assert_eq!(c.target, Some(1));
        assert!(c
            .facts
            .contains(&"the memory engine listens on port 7510".to_string()));
        assert!(
            c.facts.contains(&"the owner is sam".to_string()),
            "every unaccounted fact is named"
        );
        assert!(
            b.iter().any(|i| i.op == Op::Add),
            "the new facts are still proposed, not dropped"
        );
        // (c) Every old fact restated plus more: SUPERSEDE is lossless.
        let full = "The memory engine listens on port 7510. Backups run nightly at 03:00. The owner is Sam. Restores are drilled weekly.";
        let c3 = plan_items(
            &PlanInput {
                namespace: NS,
                content: full,
                supersedes: None,
            },
            &[old.clone()],
            &none,
        );
        assert_eq!(ops(&c3), vec![Op::Add, Op::Supersede]);
        assert_eq!(
            c3[0].content.as_deref(),
            Some(full),
            "a replacing node carries everything"
        );
        // (d) Unrelated candidate in the result set: ignored.
        let other = mk(2, "Telegram bots poll every five seconds.");
        let d = plan_items(
            &PlanInput {
                namespace: NS,
                content: "Grafana dashboards live on philemon.",
                supersedes: None,
            },
            &[other],
            &none,
        );
        assert_eq!(ops(&d), vec![Op::Add]);
        // (e) Locked target is flagged on the item.
        let e = plan_items(
            &PlanInput {
                namespace: NS,
                content: full,
                supersedes: None,
            },
            &[old],
            &|id| id == 1,
        );
        assert!(e.iter().any(|i| i.op == Op::Supersede && i.target_locked));
    }

    #[test]
    fn propose_persists_plan_writes_no_node_and_is_absent_from_recall() {
        let old = mk(
            1,
            "The memory engine listens on port 7510. The owner is Sam.",
        );
        let (st, dir) = fixture("abs", &[old]);
        let before =
            serde_json::to_string(&st.lock().unwrap().get_node(1).unwrap().unwrap()).unwrap();
        let body = json!({"namespace": NS, "content": "Zanzibar quokka telemetry rides lane nine.", "proposer": "agent1"});
        let (c, v) = propose_at(&st, body.to_string().as_bytes(), &[1], 500);
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["plan"]["state"], "pending");
        assert_eq!(v["plan"]["items"][0]["op"], "ADD");
        {
            let g = st.lock().unwrap();
            assert_eq!(g.node_row_count(), 1, "no node written by a proposal");
            assert_eq!(
                serde_json::to_string(&g.get_node(1).unwrap().unwrap()).unwrap(),
                before,
                "nodes untouched"
            );
            // Ambient recall over the store: the proposed text is not there.
            let ix = crate::index::Index::build(&g).unwrap();
            assert!(ix
                .query(
                    "zanzibar quokka telemetry",
                    5,
                    crate::index::Weights::default()
                )
                .is_empty());
        }
        assert_eq!(list(&st, "/propose/plans").1["count"], 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn checked_proposal_precondition_runs_under_planning_lock_and_refuses_without_writes() {
        let old = mk(1, "The memory engine listens on port 7510.");
        let (st, _dir) = fixture("checked-precondition", &[old]);
        let body = json!({
            "namespace": NS,
            "content": "The memory engine listens on port 7520.",
            "proposer": "owner:fixture",
            "supersedes": 1,
            "candidate_ids": [1],
            "auto_apply": false
        });
        let before = st.lock().unwrap().node_row_count();
        let (status, response) =
            propose_at_checked(&st, body.to_string().as_bytes(), &[], 500, |locked_store| {
                assert!(matches!(
                    st.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                assert_eq!(
                    locked_store.get_node(1).unwrap().unwrap().content,
                    "The memory engine listens on port 7510."
                );
                Err("source revision changed".into())
            });
        assert_eq!(status, 409, "{response}");
        assert_eq!(
            response["error"],
            "proposal precondition refused: source revision changed"
        );
        assert_eq!(st.lock().unwrap().node_row_count(), before);
        assert_eq!(list(&st, "/propose/plans").1["count"], 0);
    }

    #[test]
    fn decide_refuses_self_approval_replay_and_conflicts_then_applies() {
        let old = mk(
            1,
            "The memory engine listens on port 7510. The owner is Sam.",
        );
        let (st, dir) = fixture("dec", &[old]);
        {
            // human-lock the old node: a plan is the only way to supersede it
            let mut g = st.lock().unwrap();
            g.set_lock_enforce(true);
            g.ensure_table(supersede::LOCKS).unwrap();
            g.put_raw(supersede::LOCKS, &1u64.to_be_bytes(), b"{}")
                .unwrap();
            g.commit().unwrap();
        }
        let full = "The memory engine listens on port 7510. The owner is Sam. Restores are drilled weekly.";
        let (_, v) = propose_at(
            &st,
            json!({"namespace": NS, "content": full, "proposer": "agent1", "auto_apply": true})
                .to_string()
                .as_bytes(),
            &[1],
            500,
        );
        assert_eq!(v["auto_applied"], false);
        assert_eq!(v["auto_apply"], "refused: locked namespace");
        assert_eq!(v["plan"]["locked_namespace"], true);
        let plan: Plan = serde_json::from_value(v["plan"].clone()).unwrap();
        assert_eq!(ops(&plan.items), vec![Op::Add, Op::Supersede]);
        let body = |who: &str, tok: &str| {
            json!({"plan_id": plan.id, "decision": "approve", "approver": who, "approval_token": tok}).to_string().into_bytes()
        };
        let good = sig(&plan_message(&plan.id, &plan.plan_hash, "approve"));
        // unconfigured key / bad signature / self-approval
        assert_eq!(
            decide_plan_at(&st, &body("owner", &good), None, 600)
                .err()
                .unwrap()
                .0,
            503
        );
        assert_eq!(
            decide_plan_at(&st, &body("owner", &"ab".repeat(64)), Some(&pubhex()), 600)
                .err()
                .unwrap()
                .0,
            403
        );
        let selfie = decide_plan_at(&st, &body("AGENT1", &good), Some(&pubhex()), 600)
            .err()
            .unwrap();
        assert_eq!(
            (selfie.0, selfie.1["error"].clone()),
            (403, json!("self_approval_refused"))
        );
        // approve
        let ok = decide_plan_at(&st, &body("owner", &good), Some(&pubhex()), 600)
            .ok()
            .expect("approved");
        // the wire layer writes the ADD via /save; simulate the row it makes
        let new_id = {
            let mut g = st.lock().unwrap();
            let id = g.alloc_ids(1);
            g.put_node(&Node::new(id, "fact", full, NS, Class::Memory, "plan", 600))
                .unwrap();
            g.commit().unwrap();
            id
        };
        let (c, done) = finish_plan(&st, &ok, &[new_id], 601);
        assert_eq!(c, 200, "{done}");
        {
            let g = st.lock().unwrap();
            let o = g.get_node(1).unwrap().unwrap();
            assert_eq!(
                o.superseded_by,
                Some(new_id),
                "locked node superseded only via the approved plan"
            );
        }
        // replay of the same token: refused, nothing written
        let stamp = st.lock().unwrap().change_stamp().unwrap();
        let r = decide_plan_at(&st, &body("owner", &good), Some(&pubhex()), 700)
            .err()
            .unwrap();
        assert_eq!((r.0, r.1["error"].clone()), (409, json!("token_replayed")));
        assert_eq!(st.lock().unwrap().change_stamp().unwrap(), stamp);
        // a CONFLICT plan cannot be approved
        let (_, v2) = propose_at(&st, json!({"namespace": NS, "content": "Correction: the memory engine listens on port 7520. Restores are drilled weekly.", "proposer": "agent1", "supersedes": new_id}).to_string().as_bytes(), &[], 800);
        let p2: Plan = serde_json::from_value(v2["plan"].clone()).unwrap();
        assert!(p2.items.iter().any(|i| i.op == Op::Conflict), "{v2}");
        let t2 = sig(&plan_message(&p2.id, &p2.plan_hash, "approve"));
        let b2 = json!({"plan_id": p2.id, "decision": "approve", "approver": "owner", "approval_token": t2}).to_string().into_bytes();
        assert_eq!(
            decide_plan_at(&st, &b2, Some(&pubhex()), 900)
                .err()
                .unwrap()
                .1["error"],
            "conflict_requires_resolution"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    // ===================================================================================
    // Plan-apply preflight / atomicity / bypass tests.
    // ===================================================================================

    struct MpRig {
        st: Arc<Mutex<Store>>,
        dir: std::path::PathBuf,
        plan: Plan,
        new_id: u64,
    }
    impl Drop for MpRig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Clears the thread-local failure injection even when an assertion panics.
    struct MpFailGuard;
    impl Drop for MpFailGuard {
        fn drop(&mut self) {
            set_fail_point(None);
        }
    }

    fn mp_item(op: Op, target: Option<u64>, rev: Option<String>) -> PlanItem {
        PlanItem {
            op,
            target,
            target_rev: rev,
            evidence: vec![],
            facts: vec![],
            content: if op == Op::Add {
                Some("replacement text".into())
            } else {
                None
            },
            reason: "mp".into(),
            target_locked: false,
        }
    }

    fn mp_plan(items: Vec<PlanItem>) -> Plan {
        let hash = plan_hash(NS, "mp content", &items);
        Plan {
            id: "pl-mp".into(),
            proposer: "agent1".into(),
            namespace: NS.into(),
            title: "mp".into(),
            content: "mp content".into(),
            created_at: 100,
            state: "approved".into(),
            locked_namespace: false,
            items,
            plan_hash: hash,
            decided_at: Some(200),
            approver: Some("owner".into()),
            applied_ids: vec![],
            note: None,
        }
    }

    /// The signed route: a human signature covers the lock on the OLD target.
    fn mp_signed(plan: &Plan) -> Approved {
        Approved {
            plan: plan.clone(),
            decider: Decider::from_plan_signature("owner"),
            owner: None,
        }
    }

    /// The owner route: locks on either side refuse; audit rows are written.
    fn mp_owner(plan: &Plan) -> Approved {
        Approved {
            plan: plan.clone(),
            decider: Decider::from_owner_plan("user:owner"),
            owner: Some(crate::owner::Common {
                actor: "user:owner".into(),
                reason: "mp".into(),
                ..Default::default()
            }),
        }
    }

    /// `nodes` are stored as given; `items` become the persisted, approved plan row.
    fn mp_rig_items(tag: &str, nodes: Vec<Node>, items: Vec<PlanItem>, new_id: u64) -> MpRig {
        let plan = mp_plan(items);
        let (st, dir) = fixture(tag, &nodes);
        {
            let mut g = st.lock().unwrap();
            stage_plan(&mut g, &plan).unwrap();
            g.commit().unwrap();
        }
        MpRig {
            st,
            dir,
            plan,
            new_id,
        }
    }

    /// ADD + one SUPERSEDE per old (revision pinned at build time); `new` is the replacement.
    fn mp_rig(tag: &str, olds: Vec<Node>, new: Node) -> MpRig {
        let mut items = vec![mp_item(Op::Add, None, None)];
        for o in &olds {
            items.push(mp_item(Op::Supersede, Some(o.id), Some(revision(o))));
        }
        let new_id = new.id;
        let mut all = olds;
        all.push(new);
        mp_rig_items(tag, all, items, new_id)
    }

    fn mp_lock_node(st: &Arc<Mutex<Store>>, id: u64) {
        let mut g = st.lock().unwrap();
        g.ensure_table(supersede::LOCKS).unwrap();
        g.put_raw(supersede::LOCKS, &id.to_be_bytes(), b"{}")
            .unwrap();
        g.commit().unwrap();
    }

    fn mp_lock_ns(st: &Arc<Mutex<Store>>, ns: &str) {
        let mut g = st.lock().unwrap();
        g.ensure_table(supersede::NS_LOCKS).unwrap();
        g.put_raw(supersede::NS_LOCKS, ns.as_bytes(), b"{}")
            .unwrap();
        g.commit().unwrap();
    }

    fn mp_edit(st: &Arc<Mutex<Store>>, id: u64, f: impl FnOnce(&mut Node)) {
        let mut g = st.lock().unwrap();
        let mut n = g.get_node(id).unwrap().unwrap();
        f(&mut n);
        g.put_node(&n).unwrap();
        g.commit().unwrap();
    }

    fn mp_tweak(kind: &str, n: &mut Node) {
        match kind {
            "organization_mismatch" => {
                n.organization = Some(crate::organization::Scope::new("tenant-a", "p1").unwrap())
            }
            "owner_space_mismatch" => n.owner_space = Some("team-a".into()),
            "acl_read_mismatch" => {
                n.acl_read = vec![crate::acl::Principal::parse("agent:agent1").unwrap()]
            }
            "acl_write_mismatch" => {
                n.acl_write = vec![crate::acl::Principal::parse("agent:agent1").unwrap()]
            }
            other => panic!("unknown tweak {other}"),
        }
    }

    /// (change_stamp, node row count, node JSON per id, raw plan row)
    type MpSnap = (u64, u64, Vec<String>, Option<Vec<u8>>);

    fn mp_snap(st: &Arc<Mutex<Store>>, ids: &[u64], plan_id: &str) -> MpSnap {
        let g = st.lock().unwrap();
        let nodes = ids
            .iter()
            .map(|i| {
                g.get_node(*i)
                    .unwrap()
                    .map(|n| serde_json::to_string(&n).unwrap())
                    .unwrap_or_default()
            })
            .collect();
        (
            g.change_stamp().unwrap(),
            g.node_row_count(),
            nodes,
            g.get_raw(PLANS, plan_id.as_bytes()).unwrap(),
        )
    }

    /// Signed route: a preflight refusal is typed AND leaves nodes, plan row, row count and the
    /// change stamp byte-identical (nothing staged, nothing committed, no audit in signed mode).
    fn mp_refused(
        r: &MpRig,
        who: &Approved,
        added: &[u64],
        code: u16,
        check: &str,
        ids: &[u64],
    ) -> Value {
        let before = mp_snap(&r.st, ids, &r.plan.id);
        let (c, v) = finish_plan(&r.st, who, added, 900);
        assert_eq!((c, v["error"].as_str()), (code, Some(check)), "{v}");
        assert_eq!(v["detail"]["phase"], "preflight", "{v}");
        assert_eq!(v["detail"]["nothing_changed"], true, "{v}");
        assert_eq!(
            mp_snap(&r.st, ids, &r.plan.id),
            before,
            "{check}: a refusal must leave nodes, plan row, row count and change stamp unchanged"
        );
        v
    }

    fn mp_refused_owner(r: &MpRig, added: &[u64], code: u16, check: &str, ids: &[u64]) -> Value {
        let before = mp_snap(&r.st, ids, &r.plan.id);
        let (c, v) = finish_plan(&r.st, &mp_owner(&r.plan), added, 900);
        assert_eq!((c, v["error"].as_str()), (code, Some(check)), "{v}");
        assert_eq!(v["detail"]["refusal_audit_persisted"], true, "{v}");
        let after = mp_snap(&r.st, ids, &r.plan.id);
        assert_eq!(
            (&after.1, &after.2, &after.3),
            (&before.1, &before.2, &before.3),
            "{check}"
        );
        let g = r.st.lock().unwrap();
        let rows = crate::owner::all_audit(&g).unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(
            (rows[0].kind.as_str(), rows[0].target.as_str()),
            ("plan-apply-refused", "plan:pl-mp")
        );
        v
    }

    // ---- refusal classes (each: store byte/stamp-unchanged) --------------------------------

    #[test]
    fn mp_missing_old_is_refused_not_skipped() {
        let r = mp_rig("missold", vec![mk(1, "old one")], mk(2, "replacement text"));
        {
            let mut g = r.st.lock().unwrap();
            assert!(g.delete_node(1).unwrap());
            g.commit().unwrap();
        }
        let v = mp_refused(&r, &mp_signed(&r.plan), &[2], 409, "missing_old", &[2]);
        assert_eq!(v["detail"]["node_id"], 1);
    }

    #[test]
    fn mp_new_node_must_exist_and_be_live() {
        let r = mp_rig("newlive", vec![mk(1, "old one")], mk(2, "replacement text"));
        let v = mp_refused(&r, &mp_signed(&r.plan), &[99], 409, "missing_new", &[1, 2]);
        assert_eq!(v["detail"]["node_id"], 99);
        mp_edit(&r.st, 2, |n| {
            n.state = crate::node::State::Retired { reason: "t".into() }
        });
        mp_refused(&r, &mp_signed(&r.plan), &[2], 422, "new_not_live", &[1, 2]);
    }

    #[test]
    fn mp_scope_mismatch_refuses_each_dimension_on_either_side() {
        for kind in [
            "organization_mismatch",
            "owner_space_mismatch",
            "acl_read_mismatch",
            "acl_write_mismatch",
        ] {
            // new node differs from the old one
            let mut new = mk(2, "replacement text");
            mp_tweak(kind, &mut new);
            let r = mp_rig(&format!("scope-new-{kind}"), vec![mk(1, "old one")], new);
            mp_refused(&r, &mp_signed(&r.plan), &[r.new_id], 422, kind, &[1, 2]);
            // old node differs from the new one (revision is taken AFTER the tweak, so the plan
            // is not stale: only the scope comparison can refuse)
            let mut old = mk(1, "old one");
            mp_tweak(kind, &mut old);
            let r = mp_rig(
                &format!("scope-old-{kind}"),
                vec![old],
                mk(2, "replacement text"),
            );
            mp_refused(&r, &mp_signed(&r.plan), &[r.new_id], 422, kind, &[1, 2]);
        }
        // owner route, one representative per dimension
        let mut new = mk(2, "replacement text");
        mp_tweak("acl_write_mismatch", &mut new);
        let r = mp_rig("scope-owner", vec![mk(1, "old one")], new);
        mp_refused_owner(&r, &[2], 422, "acl_write_mismatch", &[1, 2]);
    }

    #[test]
    fn mp_namespace_must_match_and_has_no_cross_namespace_flag() {
        let mut new = mk(2, "replacement text");
        new.namespace = "project/other".into();
        let r = mp_rig("ns", vec![mk(1, "old one")], new);
        mp_refused(
            &r,
            &mp_signed(&r.plan),
            &[2],
            422,
            "namespace_mismatch",
            &[1, 2],
        );
    }

    #[test]
    fn mp_signed_mode_refuses_a_locked_new_node() {
        let r = mp_rig("s-new", vec![mk(1, "old one")], mk(2, "replacement text"));
        mp_lock_node(&r.st, 2);
        let v = mp_refused(&r, &mp_signed(&r.plan), &[2], 423, "target_locked", &[1, 2]);
        assert_eq!(
            (v["detail"]["node_id"].clone(), v["detail"]["side"].clone()),
            (json!(2), json!("new"))
        );
    }

    #[test]
    fn mp_owner_mode_refuses_node_and_namespace_locks_on_either_side() {
        // node lock on the OLD target
        let r = mp_rig("o-old", vec![mk(1, "old one")], mk(2, "replacement text"));
        mp_lock_node(&r.st, 1);
        let v = mp_refused_owner(&r, &[2], 423, "target_locked", &[1, 2]);
        assert_eq!(
            (v["detail"]["node_id"].clone(), v["detail"]["side"].clone()),
            (json!(1), json!("old"))
        );
        // node lock on the NEW node
        let r = mp_rig("o-new", vec![mk(1, "old one")], mk(2, "replacement text"));
        mp_lock_node(&r.st, 2);
        let v = mp_refused_owner(&r, &[2], 423, "target_locked", &[1, 2]);
        assert_eq!(
            (v["detail"]["node_id"].clone(), v["detail"]["side"].clone()),
            (json!(2), json!("new"))
        );
        // covering namespace lock, exact and by prefix (covers both nodes: both sides are locked)
        for lock in [NS, "project"] {
            let r = mp_rig(
                &format!("o-ns-{}", lock.len()),
                vec![mk(1, "old one")],
                mk(2, "replacement text"),
            );
            mp_lock_ns(&r.st, lock);
            mp_refused_owner(&r, &[2], 423, "target_locked", &[1, 2]);
        }
    }

    #[test]
    fn mp_stale_revision_is_refused_for_content_and_for_scope_drift() {
        // content edited after planning
        let r = mp_rig("stale-c", vec![mk(1, "old one")], mk(2, "replacement text"));
        mp_edit(&r.st, 1, |n| n.content.push_str(" edited"));
        let v = mp_refused(
            &r,
            &mp_signed(&r.plan),
            &[2],
            409,
            "revision_changed",
            &[1, 2],
        );
        assert_eq!(v["detail"]["node"], 1);
        // ACL edited after planning (revision covers ACLs through the SD scope tail)
        let r = mp_rig("stale-a", vec![mk(1, "old one")], mk(2, "replacement text"));
        mp_edit(&r.st, 1, |n| mp_tweak("acl_read_mismatch", n));
        mp_refused(
            &r,
            &mp_signed(&r.plan),
            &[2],
            409,
            "revision_changed",
            &[1, 2],
        );
        // already superseded by someone else after planning
        let r = mp_rig("stale-s", vec![mk(1, "old one")], mk(2, "replacement text"));
        mp_edit(&r.st, 1, |n| {
            n.superseded_by = Some(77);
            n.state = crate::node::State::Superseded { by_id: 77 };
        });
        mp_refused(
            &r,
            &mp_signed(&r.plan),
            &[2],
            409,
            "revision_changed",
            &[1, 2],
        );
    }

    #[test]
    fn mp_internal_inconsistency_is_refused_duplicate_target_added_mismatch_cycle() {
        // the same node targeted twice (SUPERSEDE+SUPERSEDE, and SUPERSEDE+LINK)
        let o = mk(1, "old one");
        let rev = revision(&o);
        for second in [Op::Supersede, Op::Link] {
            let items = vec![
                mp_item(Op::Add, None, None),
                mp_item(Op::Supersede, Some(1), Some(rev.clone())),
                mp_item(second, Some(1), Some(rev.clone())),
            ];
            let r = mp_rig_items(
                &format!("dup-{second:?}"),
                vec![o.clone(), mk(2, "replacement text")],
                items,
                2,
            );
            let v = mp_refused(
                &r,
                &mp_signed(&r.plan),
                &[2],
                422,
                "duplicate_target",
                &[1, 2],
            );
            assert_eq!(v["detail"]["node_id"], 1);
        }
        // ADD count and added ids disagree
        let r = mp_rig("added", vec![mk(1, "old one")], mk(2, "replacement text"));
        mp_refused(&r, &mp_signed(&r.plan), &[], 422, "added_mismatch", &[1, 2]);
        mp_refused(
            &r,
            &mp_signed(&r.plan),
            &[2, 2],
            422,
            "added_mismatch",
            &[1, 2],
        );
        // /save's content dedup handing back the OLD id as the "replacement" is a cycle
        mp_refused(
            &r,
            &mp_signed(&r.plan),
            &[1],
            422,
            "supersession_cycle",
            &[1, 2],
        );
        // a SUPERSEDE with no target
        let items = vec![
            mp_item(Op::Add, None, None),
            mp_item(Op::Supersede, None, None),
        ];
        let r = mp_rig_items("notarget", vec![mk(2, "replacement text")], items, 2);
        mp_refused(
            &r,
            &mp_signed(&r.plan),
            &[2],
            422,
            "item_without_target",
            &[2],
        );
    }

    #[test]
    fn mp_plan_row_must_match_the_plan_being_applied() {
        let r = mp_rig("planrow", vec![mk(1, "old one")], mk(2, "replacement text"));
        {
            let mut g = r.st.lock().unwrap();
            let mut tampered = r.plan.clone();
            tampered.plan_hash = "tampered".into();
            stage_plan(&mut g, &tampered).unwrap();
            g.commit().unwrap();
        }
        mp_refused(&r, &mp_signed(&r.plan), &[2], 409, "plan_changed", &[1, 2]);
    }

    #[test]
    fn mp_unreadable_lock_table_fails_closed_in_both_modes() {
        let r = mp_rig("lockbad", vec![mk(1, "old one")], mk(2, "replacement text"));
        {
            let mut g = r.st.lock().unwrap();
            g.ensure_table(supersede::LOCKS).unwrap();
            g.put_raw(supersede::LOCKS, &[1, 2, 3], b"{}").unwrap(); // key is not an 8-byte id
            g.commit().unwrap();
        }
        mp_refused(
            &r,
            &mp_signed(&r.plan),
            &[2],
            503,
            "lock_table_unreadable",
            &[1, 2],
        );
        mp_refused_owner(&r, &[2], 503, "lock_table_unreadable", &[1, 2]);
    }

    #[test]
    fn mp_link_target_is_preflighted_even_though_it_is_never_written() {
        let mut linked = mk(3, "related fact");
        mp_tweak("organization_mismatch", &mut linked);
        let items = vec![
            mp_item(Op::Add, None, None),
            mp_item(Op::Link, Some(3), Some(revision(&linked))),
        ];
        let r = mp_rig_items("link", vec![linked, mk(2, "replacement text")], items, 2);
        mp_refused(
            &r,
            &mp_signed(&r.plan),
            &[2],
            422,
            "organization_mismatch",
            &[2, 3],
        );
        let items = vec![
            mp_item(Op::Add, None, None),
            mp_item(Op::Link, Some(9), Some("x".into())),
        ];
        let r = mp_rig_items("link-missing", vec![mk(2, "replacement text")], items, 2);
        let v = mp_refused(&r, &mp_signed(&r.plan), &[2], 409, "missing_old", &[2]);
        assert_eq!(v["detail"]["side"], "link");
    }

    // ---- the signed override is exactly what it was --------------------------------------

    #[test]
    fn mp_signed_override_still_supersedes_a_locked_old_target_and_says_so() {
        let r = mp_rig("ovr", vec![mk(1, "old one")], mk(2, "replacement text"));
        r.st.lock().unwrap().set_lock_enforce(true);
        mp_lock_node(&r.st, 1);
        mp_lock_ns(&r.st, "project"); // covers project/plan: old AND new sit in a locked namespace
        let (c, v) = finish_plan(&r.st, &mp_signed(&r.plan), &[2], 901);
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["superseded"], json!([1]));
        assert_eq!(v["lock_overridden"], json!([1]));
        let g = r.st.lock().unwrap();
        assert_eq!(g.get_node(1).unwrap().unwrap().superseded_by, Some(2));
        let row: Plan =
            serde_json::from_slice(&g.get_raw(PLANS, b"pl-mp").unwrap().unwrap()).unwrap();
        assert_eq!(row.state, "applied");
        assert!(
            crate::owner::all_audit(&g).unwrap().is_empty(),
            "signed mode writes no plan audit rows"
        );
    }

    // ---- happy paths, replay, audit ----------------------------------------------------

    #[test]
    fn mp_happy_path_applies_every_target_in_one_commit() {
        let r = mp_rig(
            "happy",
            vec![mk(1, "old one"), mk(3, "old three")],
            mk(4, "replacement text"),
        );
        let stamp = r.st.lock().unwrap().change_stamp().unwrap();
        let (c, v) = finish_plan(&r.st, &mp_signed(&r.plan), &[4], 900);
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["superseded"], json!([1, 3]));
        assert_eq!(v["lock_overridden"], json!([]));
        let g = r.st.lock().unwrap();
        for id in [1u64, 3] {
            let n = g.get_node(id).unwrap().unwrap();
            assert_eq!(n.superseded_by, Some(4));
            assert!(matches!(
                n.state,
                crate::node::State::Superseded { by_id: 4 }
            ));
        }
        let row: Plan =
            serde_json::from_slice(&g.get_raw(PLANS, b"pl-mp").unwrap().unwrap()).unwrap();
        assert_eq!(
            (row.state.as_str(), row.applied_ids.clone()),
            ("applied", vec![4])
        );
        assert_eq!(
            g.change_stamp().unwrap(),
            stamp + 1,
            "one commit for the whole batch"
        );
    }

    #[test]
    fn mp_owner_happy_path_audits_each_target_with_decision_hashes() {
        let r = mp_rig(
            "ohappy",
            vec![mk(1, "old one"), mk(3, "old three")],
            mk(4, "replacement text"),
        );
        let (c, v) = finish_plan(&r.st, &mp_owner(&r.plan), &[4], 900);
        assert_eq!(c, 200, "{v}");
        let g = r.st.lock().unwrap();
        let rows = crate::owner::all_audit(&g).unwrap();
        assert_eq!(
            rows.iter()
                .map(|a| (a.kind.as_str(), a.node_id, a.new_id))
                .collect::<Vec<_>>(),
            vec![
                ("supersede", Some(1), Some(4)),
                ("supersede", Some(3), Some(4))
            ]
        );
        assert!(rows.iter().all(|a| a.mode == "owner"
            && a.before_hash.is_some()
            && a.after_hash.is_some()
            && a.before_hash != a.after_hash));
    }

    #[test]
    fn mp_replay_converges_and_writes_nothing_twice() {
        let r = mp_rig("replay", vec![mk(1, "old one")], mk(2, "replacement text"));
        let who = mp_signed(&r.plan);
        assert_eq!(finish_plan(&r.st, &who, &[2], 900).0, 200);
        let (c, v) = finish_plan(&r.st, &who, &[2], 901);
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["superseded"], json!([]));
        assert_eq!(v["already_applied_targets"], json!([1]));
        let g = r.st.lock().unwrap();
        assert_eq!(
            g.get_node(1).unwrap().unwrap().valid_to,
            Some(900),
            "first apply's stamp is kept"
        );
    }

    // ---- atomicity: a failure anywhere mid-apply discards ALL staged work -------------------

    #[test]
    fn mp_mid_apply_failure_discards_all_staged_work_then_retry_succeeds() {
        let cases: [(&str, usize, bool, &str); 6] = [
            ("put_old", 0, false, "apply_put_node"),
            ("put_old", 1, false, "apply_put_node"), // first old already staged when the second fails
            ("plan_row", 0, false, "apply_plan_row"),
            ("commit", 0, false, "apply_commit"),
            ("audit", 0, true, "apply_audit"),
            ("audit", 1, true, "apply_audit"), // first old + its audit row already staged
        ];
        for (stage, idx, owner, want) in cases {
            let r = mp_rig(
                &format!("inj-{stage}-{idx}"),
                vec![mk(1, "old one"), mk(3, "old three")],
                mk(4, "replacement text"),
            );
            let who = if owner {
                mp_owner(&r.plan)
            } else {
                mp_signed(&r.plan)
            };
            let before = mp_snap(&r.st, &[1, 3, 4], &r.plan.id);
            let guard = MpFailGuard;
            set_fail_point(Some((stage, idx)));
            let (c, v) = finish_plan(&r.st, &who, &[4], 900);
            drop(guard);
            assert_eq!(
                (c, v["error"].as_str()),
                (500, Some(want)),
                "{stage}:{idx} {v}"
            );
            assert_eq!(v["detail"]["phase"], "apply", "{v}");
            assert_eq!(v["detail"]["nothing_changed"], true, "{v}");
            let after = mp_snap(&r.st, &[1, 3, 4], &r.plan.id);
            assert_eq!(
                (&after.1, &after.2, &after.3),
                (&before.1, &before.2, &before.3),
                "{stage}:{idx}: nodes, row count and plan row must be exactly as before"
            );
            if !owner {
                assert_eq!(
                    after.0, before.0,
                    "{stage}:{idx}: signed mode must not even move the change stamp"
                );
            }
            {
                let g = r.st.lock().unwrap();
                let kinds: Vec<String> = crate::owner::all_audit(&g)
                    .unwrap()
                    .into_iter()
                    .map(|a| a.kind)
                    .collect();
                assert!(
                    kinds.iter().all(|k| k == "plan-apply-refused"),
                    "{stage}:{idx}: no partial supersede audit row may survive: {kinds:?}"
                );
            }
            // the store is not poisoned: the same plan now applies in full
            let (c2, v2) = finish_plan(&r.st, &who, &[4], 901);
            assert_eq!(c2, 200, "{stage}:{idx} retry: {v2}");
            assert_eq!(v2["superseded"], json!([1, 3]));
        }
    }

    // ---- reachable-path tests -------------------------------------------------------------

    /// Path: owner route end to end (propose -> owner approval -> ADD via /save -> finish_plan).
    /// A human lock that lands AFTER approval and BEFORE apply is honoured (nothing is written).
    #[test]
    fn mp_e2e_owner_flow_honours_a_lock_placed_between_approval_and_apply() {
        let old = mk(
            1,
            "The memory engine listens on port 7510. The owner is Sam.",
        );
        let (st, dir) = fixture("mp-e2e", &[old]);
        let full = "The memory engine listens on port 7510. The owner is Sam. Restores are drilled weekly.";
        let (_, v) = propose_at(
            &st,
            json!({"namespace": NS, "content": full, "proposer": "agent1"})
                .to_string()
                .as_bytes(),
            &[1],
            500,
        );
        let plan: Plan = serde_json::from_value(v["plan"].clone()).unwrap();
        assert_eq!(ops(&plan.items), vec![Op::Add, Op::Supersede]);
        let body = json!({"plan_id": plan.id, "decision": "approve", "actor": "user:owner", "reason": "mp e2e"})
            .to_string()
            .into_bytes();
        let approved = decide_plan_owner_at(&st, &body, 600)
            .ok()
            .expect("owner approval");
        let new_id = {
            let mut g = st.lock().unwrap();
            let id = g.alloc_ids(1);
            g.put_node(&Node::new(id, "fact", full, NS, Class::Memory, "plan", 600))
                .unwrap();
            g.commit().unwrap();
            id
        };
        mp_lock_node(&st, 1); // lock lands after the approval
        let before =
            serde_json::to_string(&st.lock().unwrap().get_node(1).unwrap().unwrap()).unwrap();
        let (c, done) = finish_plan(&st, &approved, &[new_id], 601);
        assert_eq!(
            (c, done["error"].as_str()),
            (423, Some("target_locked")),
            "{done}"
        );
        let after =
            serde_json::to_string(&st.lock().unwrap().get_node(1).unwrap().unwrap()).unwrap();
        assert_eq!(after, before, "the locked node is untouched");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Path: signed /supersede/decide (supersede.rs decide_at -> put_node_approved). It does not
    /// re-run scope_mismatch at apply; it relies on revision() pinning both nodes' organization,
    /// owner_space and ACLs. Scope drift on the NEW node after the proposal must go stale (409),
    /// not apply.
    #[test]
    fn mp_signed_supersede_decide_goes_stale_when_the_new_nodes_scope_changes() {
        let (st, dir) = fixture("mp-sd", &[mk(1, "old one"), mk(2, "replacement text")]);
        let (c, v) = supersede::propose_at(
            &st,
            json!({"old_id": 1, "new_id": 2, "reason": "mp", "proposer": "agent1"})
                .to_string()
                .as_bytes(),
            300,
        );
        assert_eq!(c, 200, "{v}");
        let p: supersede::Proposal = serde_json::from_value(v["proposal"].clone()).unwrap();
        mp_edit(&st, 2, |n| mp_tweak("organization_mismatch", n));
        let msg = supersede::decision_message(
            &p.id, p.old_id, p.new_id, &p.old_rev, &p.new_rev, "approve",
        );
        let body = json!({"proposal_id": p.id, "decision": "approve", "approver": "owner", "approval_token": sig(&msg)})
            .to_string()
            .into_bytes();
        let (c, v) = supersede::decide_at(&st, &body, Some(&pubhex()), 400);
        assert_eq!(
            (c, v["error"].as_str()),
            (409, Some("revision_changed")),
            "{v}"
        );
        assert_eq!(
            st.lock()
                .unwrap()
                .get_node(1)
                .unwrap()
                .unwrap()
                .superseded_by,
            None
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    // ===================================================================================
    // Plan apply -- pre-ADD preflight + orphan retraction.
    // ===================================================================================

    /// Pre-ADD rig: only the OLD node exists. The ADD has NOT been written (the wire layer has not called /save).
    fn mg_pre_rig(tag: &str, old: Node) -> MpRig {
        let items = vec![
            mp_item(Op::Add, None, None),
            mp_item(Op::Supersede, Some(old.id), Some(revision(&old))),
        ];
        mp_rig_items(tag, vec![old], items, 2)
    }

    /// A pre-ADD refusal is typed, writes nothing and creates no node: change stamp, node row count, node JSON and
    /// the plan row are byte-identical, and node 2 (the would-be ADD) does not exist.
    fn mg_pre_refused(r: &MpRig, who: &Approved, code: u16, check: &str) -> Value {
        let before = mp_snap(&r.st, &[1, 2], &r.plan.id);
        let (c, v) = preflight_before_add(&r.st, who, 900).expect_err("a refusal was expected");
        assert_eq!((c, v["error"].as_str()), (code, Some(check)), "{v}");
        assert_eq!(v["detail"]["phase"], "preflight", "{v}");
        assert_eq!(v["detail"]["nothing_changed"], true, "{v}");
        assert_eq!(
            mp_snap(&r.st, &[1, 2], &r.plan.id),
            before,
            "{check}: the refusal changed the store"
        );
        assert!(
            r.st.lock().unwrap().get_node(2).unwrap().is_none(),
            "{check}: an ADD node exists"
        );
        v
    }

    #[test]
    fn mg_pre_add_refusals_create_no_node_and_change_nothing() {
        // revision changed
        let r = mg_pre_rig("mg-pre-rev", mk(1, "old one"));
        mp_edit(&r.st, 1, |n| n.content = "edited".into());
        mg_pre_refused(&r, &mp_signed(&r.plan), 409, "revision_changed");

        // missing old
        let r = mg_pre_rig("mg-pre-miss", mk(1, "old one"));
        {
            let mut g = r.st.lock().unwrap();
            assert!(g.delete_node(1).unwrap());
            g.commit().unwrap();
        }
        mg_pre_refused(&r, &mp_signed(&r.plan), 409, "missing_old");

        // scope: the projected ADD node has the DEFAULT scope /save would stamp, so an old node with another
        // organization / owner_space / ACL is refused before anything is written
        for kind in [
            "organization_mismatch",
            "owner_space_mismatch",
            "acl_read_mismatch",
            "acl_write_mismatch",
        ] {
            let mut old = mk(1, "old one");
            mp_tweak(kind, &mut old);
            let r = mg_pre_rig(&format!("mg-pre-{kind}"), old);
            mg_pre_refused(&r, &mp_signed(&r.plan), 422, kind);
        }

        // namespace: the ADD is saved into the plan's namespace
        let mut old = mk(1, "old one");
        old.namespace = "project/other".into();
        let r = mg_pre_rig("mg-pre-ns", old);
        mg_pre_refused(&r, &mp_signed(&r.plan), 422, "namespace_mismatch");

        // unreadable lock marker
        let r = mg_pre_rig("mg-pre-badlock", mk(1, "old one"));
        {
            let mut g = r.st.lock().unwrap();
            g.ensure_table(supersede::NS_LOCKS).unwrap();
            g.put_raw(supersede::NS_LOCKS, b"project", b"not json")
                .unwrap();
            g.commit().unwrap();
        }
        mg_pre_refused(&r, &mp_signed(&r.plan), 503, "lock_table_unreadable");

        // persisted plan row is not the approved plan
        let r = mg_pre_rig("mg-pre-plan", mk(1, "old one"));
        {
            let mut p = r.plan.clone();
            p.state = "pending".into();
            let mut g = r.st.lock().unwrap();
            stage_plan(&mut g, &p).unwrap();
            g.commit().unwrap();
        }
        mg_pre_refused(&r, &mp_signed(&r.plan), 409, "plan_changed");
    }

    #[test]
    fn mg_pre_add_locks_signed_route_covers_old_owner_route_refuses() {
        let r = mg_pre_rig("mg-pre-lock", mk(1, "old one"));
        mp_lock_node(&r.st, 1);
        // signed: the human signature covers the lock on the OLD target (unchanged semantics)
        assert!(preflight_before_add(&r.st, &mp_signed(&r.plan), 900).is_ok());
        // owner: a lock on either side refuses; nothing is created (the one audit row is the only write)
        let rows = r.st.lock().unwrap().node_row_count();
        let (c, v) = preflight_before_add(&r.st, &mp_owner(&r.plan), 900).unwrap_err();
        assert_eq!(
            (c, v["error"].as_str()),
            (423, Some("target_locked")),
            "{v}"
        );
        assert_eq!(v["detail"]["side"], "old", "{v}");
        let g = r.st.lock().unwrap();
        assert_eq!(g.node_row_count(), rows);
        assert!(g.get_node(2).unwrap().is_none());
    }

    #[test]
    fn mg_pre_add_passes_a_good_plan_and_skips_a_replay_without_writing() {
        let r = mg_pre_rig("mg-pre-ok", mk(1, "old one"));
        let before = mp_snap(&r.st, &[1, 2], &r.plan.id);
        assert!(preflight_before_add(&r.st, &mp_signed(&r.plan), 900).is_ok());
        assert!(preflight_before_add(&r.st, &mp_owner(&r.plan), 900).is_ok());
        assert_eq!(
            mp_snap(&r.st, &[1, 2], &r.plan.id),
            before,
            "a passing pre-ADD preflight wrote"
        );
        // replay: an `applied` plan row is finish_plan's business, not the pre-ADD check
        let mut p = r.plan.clone();
        p.state = "applied".into();
        {
            let mut g = r.st.lock().unwrap();
            stage_plan(&mut g, &p).unwrap();
            g.commit().unwrap();
        }
        assert!(preflight_before_add(&r.st, &mp_signed(&r.plan), 900).is_ok());
    }

    /// Post-ADD rig: the ADD node 2 exists with the actor the wire layer gives /save (or any other actor).
    fn mg_post_rig(tag: &str, actor: &str, tweak: impl Fn(&mut Node)) -> MpRig {
        let mut new = mk(2, "replacement text");
        new.actor = actor.into();
        tweak(&mut new);
        mp_rig(tag, vec![mk(1, "old one")], new)
    }
    fn mg_org_tweak(n: &mut Node) {
        n.organization = Some(crate::organization::Scope::new("tenant-a", "p1").unwrap());
    }

    /// GAP-3 layer 2: a PERMANENT post-ADD refusal retires the plan's own orphan; nothing is deleted, the old node and
    /// the plan row are untouched, the row count does not move (retire is an in-place update).
    #[test]
    fn mg_post_add_refusal_retires_only_the_plans_own_orphan() {
        let r = mg_post_rig("mg-orph", "plan:pl-mp", mg_org_tweak);
        let before = mp_snap(&r.st, &[1], &r.plan.id);
        let (c, v) = finish_plan(&r.st, &mp_signed(&r.plan), &[2], 900);
        assert_eq!(
            (c, v["error"].as_str()),
            (422, Some("organization_mismatch")),
            "{v}"
        );
        assert_eq!(v["detail"]["orphans"][0]["node_id"], 2, "{v}");
        assert_eq!(v["detail"]["orphans"][0]["retired"], true, "{v}");
        assert_eq!(
            v["detail"]["nothing_changed"], false,
            "a node was retired: {v}"
        );
        let after = mp_snap(&r.st, &[1], &r.plan.id);
        assert_eq!(
            (&after.1, &after.2, &after.3),
            (&before.1, &before.2, &before.3),
            "row count, old node or plan row moved"
        );
        let g = r.st.lock().unwrap();
        let n2 = g.get_node(2).unwrap().expect("never deleted");
        assert!(
            !n2.is_live() && n2.valid_to.is_some(),
            "the orphan must not stay live"
        );
        assert!(
            matches!(n2.state, crate::node::State::Retired { .. }),
            "{:?}",
            n2.state
        );
        let n1 = g.get_node(1).unwrap().unwrap();
        assert!(n1.is_live() && n1.superseded_by.is_none());
    }

    /// A node that is not this plan's own creation (/save's content dedup returned a pre-existing node) is never touched.
    #[test]
    fn mg_post_add_refusal_never_retires_a_node_the_plan_did_not_create() {
        let r = mg_post_rig("mg-orph-dedup", "test", mg_org_tweak);
        let (c, v) = finish_plan(&r.st, &mp_signed(&r.plan), &[2], 900);
        assert_eq!(
            (c, v["error"].as_str()),
            (422, Some("organization_mismatch")),
            "{v}"
        );
        assert_eq!(
            v["detail"]["orphans"][0]["why"], "not_created_by_this_plan",
            "{v}"
        );
        assert_eq!(v["detail"]["nothing_changed"], true, "{v}");
        assert!(r.st.lock().unwrap().get_node(2).unwrap().unwrap().is_live());
    }

    /// A lock is respected: a locked orphan is reported, not retired.
    #[test]
    fn mg_post_add_refusal_respects_a_lock_on_the_orphan() {
        let r = mg_post_rig("mg-orph-lock", "plan:pl-mp", |_: &mut Node| {});
        mp_lock_node(&r.st, 2);
        let (c, v) = finish_plan(&r.st, &mp_signed(&r.plan), &[2], 900);
        assert_eq!(
            (c, v["error"].as_str()),
            (423, Some("target_locked")),
            "{v}"
        );
        assert_eq!(v["detail"]["orphans"][0]["why"], "locked", "{v}");
        assert!(r.st.lock().unwrap().get_node(2).unwrap().unwrap().is_live());
    }

    /// Apply-phase failures keep MP's behaviour: staged batch dropped, nothing retracted, finish_plan retryable.
    #[test]
    fn mg_apply_phase_failure_is_not_retracted_and_the_retry_still_succeeds() {
        let r = mg_post_rig("mg-orph-apply", "plan:pl-mp", |_: &mut Node| {});
        let _guard = MpFailGuard;
        set_fail_point(Some(("commit", 0)));
        let (c, v) = finish_plan(&r.st, &mp_signed(&r.plan), &[2], 900);
        assert_eq!((c, v["error"].as_str()), (500, Some("apply_commit")), "{v}");
        assert!(
            v["detail"].get("orphans").is_none(),
            "an apply-phase failure must not retract: {v}"
        );
        assert!(r.st.lock().unwrap().get_node(2).unwrap().unwrap().is_live());
        set_fail_point(None);
        let (c2, v2) = finish_plan(&r.st, &mp_signed(&r.plan), &[2], 901);
        assert_eq!((c2, v2["applied"].as_bool()), (200, Some(true)), "{v2}");
    }

    /// The wire-layer entry point (a later ADD item failed to be written): retire the earlier ADD nodes, but only
    /// while the plan row is still `approved`.
    #[test]
    fn mg_retract_orphans_entry_point_for_a_failed_later_add_item() {
        let mut new = mk(2, "replacement text");
        new.actor = "plan:pl-mp".into();
        let items = vec![mp_item(Op::Add, None, None), mp_item(Op::Add, None, None)];
        let r = mp_rig_items("mg-orph-wire", vec![new], items, 2);
        let rep = retract_orphans(&r.st, &mp_signed(&r.plan), &[2], 900);
        assert_eq!(rep.len(), 1);
        assert_eq!(rep[0]["retired"], true, "{rep:?}");
        assert!(!r.st.lock().unwrap().get_node(2).unwrap().unwrap().is_live());

        // an `applied` plan owns its ADD nodes
        let mut new = mk(2, "replacement text");
        new.actor = "plan:pl-mp".into();
        let items = vec![mp_item(Op::Add, None, None)];
        let r = mp_rig_items("mg-orph-wire2", vec![new], items, 2);
        {
            let mut p = r.plan.clone();
            p.state = "applied".into();
            let mut g = r.st.lock().unwrap();
            stage_plan(&mut g, &p).unwrap();
            g.commit().unwrap();
        }
        let rep = retract_orphans(&r.st, &mp_signed(&r.plan), &[2], 900);
        assert_eq!(rep[0]["why"], "plan_not_approved", "{rep:?}");
        assert!(r.st.lock().unwrap().get_node(2).unwrap().unwrap().is_live());
    }

    #[test]
    fn mg_owner_route_post_add_refusal_audits_and_retires() {
        let r = mg_post_rig("mg-orph-owner", "plan:pl-mp", mg_org_tweak);
        let (c, v) = finish_plan(&r.st, &mp_owner(&r.plan), &[2], 900);
        assert_eq!(
            (c, v["error"].as_str()),
            (422, Some("organization_mismatch")),
            "{v}"
        );
        assert_eq!(v["detail"]["refusal_audit_persisted"], true, "{v}");
        assert_eq!(v["detail"]["orphans"][0]["retired"], true, "{v}");
        let g = r.st.lock().unwrap();
        let rows = crate::owner::all_audit(&g).unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].kind, "plan-apply-refused");
        assert!(!g.get_node(2).unwrap().unwrap().is_live());
    }
}

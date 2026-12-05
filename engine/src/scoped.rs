//! Scoped reversible maintenance, integrated from the SCOPED-DEDUP worker and
//! reviewed against the canonical engine. Validation receipts live in verification/.
//!
//! One module, three jobs, all conservative; nothing here relaxes the explicit
//! cross-namespace policy of `/supersede/apply` (`allow_cross_namespace` still
//! skips ONLY the namespace comparison).
//!
//!  1. SLEEP / CONSOLIDATION DEDUP. Groups form only inside ONE scope
//!     (namespace, organization, owner_space, acl_read set, acl_write set) AND
//!     one validity window (valid_from, valid_to) AND one semantic identity.
//!     Survivor = lowest UNLOCKED id. Locked nodes are never written (the
//!     existing W3-P3 `Proposer` gate still decides what happens to a locked
//!     NEWER duplicate: refused, or a PENDING proposal when lock enforcement is
//!     on). A demoted duplicate keeps the existing reversible move
//!     (`reach_prior`, `superseded_by`, `DuplicateOf`) AND now also records
//!     `consolidated_into = survivor` plus an `owner_audit` row of kind
//!     `dedup` that `/drift/revert` can undo. A reverted dedup is never redone.
//!  2. SUPERSEDE BOUNDARIES. `scope_mismatch` (organization, owner_space,
//!     ACLs), `scope_revision_tail` (joins `supersede::revision`),
//!     `decision_hash` (before/after hashes in audit rows).
//!  3. Canonical JSON helper shared with `inventory.rs`.
//!

use crate::node::{Node, Reach};
use crate::owner::{self, AuditRow};
use crate::store::{Store, StoreError};
use crate::supersede;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------- canonical

/// Canonical JSON: object keys sorted, no whitespace, numbers as serde prints
/// them. Deterministic regardless of serde_json's `preserve_order` feature.
pub fn canon_into(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => {
            out.extend_from_slice(serde_json::to_string(s).unwrap_or_default().as_bytes())
        }
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canon_into(x, out);
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut kv: Vec<(&String, &Value)> = m.iter().collect();
            kv.sort_by(|a, b| a.0.cmp(b.0));
            out.push(b'{');
            for (i, (k, x)) in kv.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(
                    serde_json::to_string(k.as_str())
                        .unwrap_or_default()
                        .as_bytes(),
                );
                out.push(b':');
                canon_into(x, out);
            }
            out.push(b'}');
        }
    }
}

pub fn canon_string(v: &Value) -> String {
    let mut out = Vec::new();
    canon_into(v, &mut out);
    String::from_utf8_lossy(&out).into_owned()
}

// -------------------------------------------------------------------- scope

/// The scope a record lives in. Two records may only be merged / superseded
/// into each other when every component is equal (namespace is compared by
/// the callers that own the explicit cross-namespace flag).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeKey {
    pub namespace: String,
    /// "" = unscoped legacy row; else "tenant/project".
    pub organization: String,
    /// `None` is normalised to `acl::OWNER_SPACE`.
    pub owner_space: String,
    /// Sorted, de-duplicated principal strings.
    pub acl_read: Vec<String>,
    pub acl_write: Vec<String>,
}

pub fn org_key(n: &Node) -> String {
    match &n.organization {
        Some(o) => format!("{}/{}", o.tenant_id(), o.project_id()),
        None => String::new(),
    }
}

fn acl_list(v: &[crate::acl::Principal]) -> Vec<String> {
    let mut out: Vec<String> = v.iter().map(|p| p.as_str().to_owned()).collect();
    out.sort();
    out.dedup();
    out
}

pub fn scope_key(n: &Node) -> ScopeKey {
    ScopeKey {
        namespace: n.namespace.clone(),
        organization: org_key(n),
        owner_space: crate::acl::space_of(n).to_owned(),
        acl_read: acl_list(&n.acl_read),
        acl_write: acl_list(&n.acl_write),
    }
}

/// Why `old` may not be superseded by `new` on scope grounds, or `None`.
/// Namespace is deliberately NOT compared here (the owner route's explicit
/// `allow_cross_namespace` governs it, unchanged).
pub fn scope_mismatch(old: &Node, new: &Node) -> Option<&'static str> {
    let (a, b) = (scope_key(old), scope_key(new));
    if a.organization != b.organization {
        return Some("organization_mismatch");
    }
    if a.owner_space != b.owner_space {
        return Some("owner_space_mismatch");
    }
    if a.acl_read != b.acl_read {
        return Some("acl_read_mismatch");
    }
    if a.acl_write != b.acl_write {
        return Some("acl_write_mismatch");
    }
    None
}

/// Refuse cleanup if a lock marker cannot be read. A failed scan is never an
/// empty lock table. Existing marker shapes remain unchanged.
pub fn validate_lock_tables(store: &Store) -> crate::store::Result<()> {
    for table in [supersede::LOCKS, supersede::NS_LOCKS] {
        let mut bad = None;
        store.for_each_raw_strict(table, &mut |key, value| {
            let key_ok = if table == supersede::LOCKS {
                key.len() == 8
            } else {
                std::str::from_utf8(key).is_ok_and(|s| !s.is_empty())
            };
            if !key_ok || !serde_json::from_slice::<Value>(value).is_ok_and(|v| v.is_object()) {
                bad = Some(StoreError::Codec(format!(
                    "invalid cleanup lock marker in {table}"
                )));
                return false;
            }
            true
        })?;
        if let Some(error) = bad {
            return Err(error);
        }
    }
    Ok(())
}

/// Extra element appended to `supersede::revision`'s hashed array. `None` for
/// the default scope (owner space, empty ACLs): such a node's revision is
/// byte-identical to every pre-SD revision, so pending proposals on it stay
/// valid. Any non-default owner_space / ACL changes the revision, so an ACL
/// edit between propose and apply makes the proposal stale (409).
pub fn scope_revision_tail(n: &Node) -> Option<Value> {
    let k = scope_key(n);
    if k.owner_space == crate::acl::OWNER_SPACE && k.acl_read.is_empty() && k.acl_write.is_empty() {
        return None;
    }
    Some(json!([
        "sd-scope-v1",
        k.owner_space,
        k.acl_read,
        k.acl_write
    ]))
}

/// Hash recorded in audit rows before and after a decision: the lock
/// projection (semantic revision + reach placement + consolidation) plus the
/// whole scope. Sees ACL / owner_space drift that `owner::snap` cannot.
pub fn decision_hash(n: &Node) -> String {
    let k = scope_key(n);
    let v = json!([
        "sd-decision-v1",
        supersede::lock_projection(n),
        k.organization,
        k.owner_space,
        k.acl_read,
        k.acl_write
    ]);
    blake3::hash(v.to_string().as_bytes()).to_hex().to_string()
}

// ----------------------------------------------------------------- identity

/// Reuse the store's conservative semantic identity, including provenance and
/// validity. A serialization failure refuses grouping rather than losing fields.
pub fn semantic_identity(n: &Node) -> [u8; 32] {
    match Store::dedup_key(n) {
        Ok(key) => *blake3::hash(&key).as_bytes(),
        Err(_) => *blake3::hash(format!("unserialisable:{n:?}").as_bytes()).as_bytes(),
    }
}

/// Everything that must be equal for two nodes to be merged by sleep dedup.
/// `scope` and `validity` are explicit (and individually tested) even though
/// the identity hash also covers them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DedupKey {
    pub scope: ScopeKey,
    pub valid_from: i64,
    pub valid_to: Option<i64>,
    pub identity: [u8; 32],
}

pub fn dedup_key(n: &Node) -> DedupKey {
    DedupKey {
        scope: scope_key(n),
        valid_from: n.valid_from,
        valid_to: n.valid_to,
        identity: semantic_identity(n),
    }
}

/// Who may enter a dedup group: live, unsuperseded, not a chunk, not a core
/// block, ambient, not already consolidated.
pub fn dedup_eligible(n: &Node) -> bool {
    n.is_live()
        && n.superseded_by.is_none()
        && !n.is_chunk()
        && n.block.is_none()
        && n.consolidated_into.is_none()
        && n.reach == Reach::Ambient
}

/// Nodes whose `dedup` audit row was reverted: never re-merged automatically.
pub fn reverted_dedup_nodes(store: &Store) -> Result<BTreeSet<u64>, String> {
    Ok(owner::all_audit(store)?
        .into_iter()
        .filter(|r| r.kind == "dedup" && r.reverted)
        .filter_map(|r| r.node_id)
        .collect())
}

/// Groups of >= 2 eligible nodes sharing a `DedupKey`. Ids ascending inside a
/// group; groups ordered by their lowest id. Pure scan: no locks consulted,
/// nothing written.
pub fn dedup_groups(store: &Store, blocked: &BTreeSet<u64>) -> crate::store::Result<Vec<Vec<u64>>> {
    let mut groups: BTreeMap<DedupKey, Vec<u64>> = BTreeMap::new();
    store.for_each_node_strict(&mut |n| {
        if dedup_eligible(&n) && !blocked.contains(&n.id) {
            groups.entry(dedup_key(&n)).or_default().push(n.id);
        }
        true
    })?;
    let mut out: Vec<Vec<u64>> = groups
        .into_values()
        .filter(|v| v.len() >= 2)
        .map(|mut v| {
            v.sort_unstable();
            v
        })
        .collect();
    out.sort_by_key(|v| v[0]);
    Ok(out)
}

fn with_consolidated(mut v: Value, c: Option<u64>) -> Value {
    if let Value::Object(m) = &mut v {
        m.insert("consolidated_into".into(), json!(c));
    }
    v
}

fn stage_dedup_audit(
    store: &mut Store,
    dup: &Node,
    keeper: u64,
    before: Value,
    before_hash: String,
    now: i64,
) -> crate::store::Result<u64> {
    let mut a = AuditRow {
        ts: now,
        kind: "dedup".into(),
        actor: "engine:sleep-dedup".into(),
        model: None,
        project: dup.organization.as_ref().map(|o| o.project_id().to_owned()),
        ns: Some(dup.namespace.clone()),
        reason: format!("scoped exact duplicate of survivor node {keeper}"),
        evidence_ids: vec![keeper],
        target: format!("node:{}", dup.id),
        node_id: Some(dup.id),
        new_id: Some(keeper),
        before: Some(with_consolidated(before, None)),
        after: Some(with_consolidated(owner::snap(dup), dup.consolidated_into)),
        before_hash: Some(before_hash),
        after_hash: Some(decision_hash(dup)),
        mode: "sleep".into(),
        ..Default::default()
    };
    owner::stage_audit(store, &mut a).map_err(StoreError::Backend)
}

/// The scoped replacement for the old `sleep::dedup_pass` body. Returns the
/// number of duplicates demoted. Stages only (the cycle commits).
pub fn run_dedup(store: &mut Store, now: i64) -> crate::store::Result<u64> {
    let result = run_dedup_inner(store, now);
    if result.is_err() {
        store.discard_staged()?;
    }
    result
}

fn run_dedup_inner(store: &mut Store, now: i64) -> crate::store::Result<u64> {
    validate_lock_tables(store)?;
    // Fail closed: an unreadable audit table means "do not merge this cycle".
    let blocked = reverted_dedup_nodes(store).map_err(StoreError::Backend)?;
    let groups = dedup_groups(store, &blocked)?;
    let mut demoted: u64 = 0;
    for ids in groups {
        if ids.len() < 2 {
            continue;
        }
        // Survivor: lowest UNLOCKED id. A locked member is never the target of
        // a write; a locked member OLDER than the survivor is left alone.
        let Some(keeper) = ids
            .iter()
            .copied()
            .find(|k| !supersede::is_locked(store, *k))
        else {
            continue;
        };
        for id in ids {
            if id <= keeper {
                continue;
            }
            let Some(mut dup) = store.get_node(id)? else {
                continue;
            };
            // SUPERSEDE-APPROVAL / W3-P3: unchanged. A locked duplicate is
            // refused (flag off) or becomes a PENDING proposal (flag on).
            match supersede::Proposer::sleep_dedup().gate(
                store,
                id,
                supersede::Action::Supersede,
                Some(keeper),
                "sleep: exact content_hash duplicate of the keeper",
                now,
            )? {
                supersede::Gate::Write => {}
                _ => continue,
            }
            // Re-check under the rows we actually hold: the scan is a snapshot
            // and this pass may already have staged changes.
            if dup.reach != Reach::Ambient || dup.consolidated_into.is_some() {
                continue;
            }
            let Some(survivor) = store.get_node(keeper)? else {
                continue;
            };
            if dedup_key(&survivor) != dedup_key(&dup) {
                continue;
            }
            let before = owner::snap(&dup);
            let before_hash = decision_hash(&dup);
            dup.reach_prior = Some((dup.reach, dup.reach_reason));
            dup.reach = Reach::OnDemand;
            dup.reach_reason = crate::node::ReachReason::DuplicateOf;
            dup.superseded_by = Some(keeper);
            dup.consolidated_into = Some(keeper);
            dup.reach_changed_at = Some(now);
            store.put_node(&dup)?;
            stage_dedup_audit(store, &dup, keeper, before, before_hash, now)?;
            demoted += 1;
        }
    }
    Ok(demoted)
}

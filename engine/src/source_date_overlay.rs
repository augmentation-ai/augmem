//! Guarded, source-only metadata overlay. This never encodes content and refuses
//! any row whose pre-overlay identity or source scope differs from the manifest.
use crate::{
    node::{Node, SourceLocalTime},
    store::{Store, StoreError},
    supersede,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayManifest {
    pub schema: String,
    pub source_store_sha256: String,
    pub source_dataset_sha256: String,
    pub source_crosswalk_sha256: String,
    pub source_map_sha256: String,
    pub entries: Vec<OverlayEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayEntry {
    pub node_id: u64,
    pub source_id: u64,
    pub namespace: String,
    /// SHA-256 of the complete pre-overlay serde representation.
    pub prior_node_sha256: String,
    pub source_local_time: SourceLocalTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignmentHeader {
    pub schema: String,
    pub source_dataset_sha256: String,
    pub scorer_crosswalk_sha256: String,
    pub source_map_sha256: String,
    pub source_rows: usize,
    pub sessions: usize,
    pub user_sessions: usize,
    pub native_nodes: usize,
    pub native_parents: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayAssignment {
    pub node_id: u64,
    pub source_id: u64,
    pub namespace: String,
    pub source_local_time: SourceLocalTime,
}

#[derive(Debug, Clone, Serialize)]
pub struct OverlayReport {
    pub updated: usize,
    pub source_store_sha256: String,
    pub manifest_entries: usize,
}

fn sha256(bytes: &[u8]) -> String {
    // sha2 0.11's digest output no longer implements LowerHex; format the bytes.
    hex_bytes(Sha256::digest(bytes))
}

fn hex_bytes(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn source_id(node: &Node) -> Option<u64> {
    let s = node.source.as_deref()?;
    let rest = s.strip_prefix("master:")?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn locked_strict(store: &Store, n: &Node) -> Result<bool, String> {
    if store
        .get_raw_strict(supersede::LOCKS, &n.id.to_be_bytes())
        .map_err(|e| format!("node lock table unreadable: {e}"))?
        .is_some()
    {
        return Ok(true);
    }
    let mut prefixes = Vec::new();
    store
        .for_each_raw_strict(supersede::NS_LOCKS, &mut |key, _| {
            match std::str::from_utf8(key) {
                Ok(p) if !p.is_empty() => prefixes.push(p.to_owned()),
                _ => prefixes.push(String::new()),
            }
            true
        })
        .map_err(|e| format!("namespace lock table unreadable: {e}"))?;
    if prefixes.iter().any(String::is_empty) {
        return Err("malformed namespace lock key; refusing overlay".into());
    }
    Ok(prefixes.iter().any(|p| {
        n.namespace == *p
            || (n.namespace.len() > p.len()
                && n.namespace.starts_with(p)
                && n.namespace.as_bytes()[p.len()] == b'/')
    }))
}

fn validate_manifest_header(m: &OverlayManifest) -> Result<(), String> {
    if m.schema != "source-date-overlay/1" {
        return Err("unsupported overlay manifest schema".into());
    }
    for (label, value) in [
        ("source_store_sha256", &m.source_store_sha256),
        ("source_dataset_sha256", &m.source_dataset_sha256),
        ("source_crosswalk_sha256", &m.source_crosswalk_sha256),
        ("source_map_sha256", &m.source_map_sha256),
    ] {
        if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("{label} must be a 64-character SHA-256"));
        }
    }
    if m.entries.is_empty() {
        return Err("overlay manifest has no entries".into());
    }
    Ok(())
}

/// Bind the converted assignment stream to the exact existing native-store
/// records, producing a reviewable mutation manifest without writing anything.
pub fn materialize_manifest(
    store: &Store,
    assignment_header: &AssignmentHeader,
    assignments: &[OverlayAssignment],
    source_store_sha256: &str,
) -> Result<OverlayManifest, String> {
    if assignment_header.schema != "source-date-overlay-assignments/1" {
        return Err("unsupported assignment header schema".into());
    }
    for (label, value) in [
        (
            "source_dataset_sha256",
            &assignment_header.source_dataset_sha256,
        ),
        (
            "scorer_crosswalk_sha256",
            &assignment_header.scorer_crosswalk_sha256,
        ),
        ("source_map_sha256", &assignment_header.source_map_sha256),
    ] {
        if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("{label} must be a 64-character SHA-256"));
        }
    }
    if assignment_header.native_nodes != assignments.len() || assignments.is_empty() {
        return Err("assignment count does not match header or is empty".into());
    }
    if source_store_sha256.len() != 64
        || !source_store_sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("source_store_sha256 must be a 64-character SHA-256".into());
    }
    let mut seen = HashSet::with_capacity(assignments.len());
    let mut source_dates: HashMap<(u64, String), SourceLocalTime> = HashMap::new();
    let mut entries = Vec::with_capacity(assignments.len());
    for a in assignments {
        if a.node_id == 0 || a.source_id == 0 || a.namespace.is_empty() || !seen.insert(a.node_id) {
            return Err("assignment contains duplicate or invalid node/source identity".into());
        }
        a.source_local_time
            .validate()
            .map_err(|x| format!("node {} source_local_time: {x}", a.node_id))?;
        let source_key = (a.source_id, a.namespace.clone());
        if let Some(prior) = source_dates.get(&source_key) {
            if prior != &a.source_local_time {
                return Err(format!(
                    "source {} in namespace {} has conflicting dates",
                    a.source_id, a.namespace
                ));
            }
        } else {
            source_dates.insert(source_key, a.source_local_time.clone());
        }
        let n = store
            .get_node(a.node_id)
            .map_err(|x| x.to_string())?
            .ok_or_else(|| format!("assignment node {} is missing from native store", a.node_id))?;
        if n.namespace != a.namespace || source_id(&n) != Some(a.source_id) {
            return Err(format!("node {} source identity mismatch", a.node_id));
        }
        if n.source_local_time.is_some() {
            return Err(format!("node {} already has source_local_time", a.node_id));
        }
        if n.class == crate::node::Class::Secret || n.title.trim().is_empty() {
            return Err(format!(
                "node {} cannot pass the native node write contract",
                a.node_id
            ));
        }
        if let Some(position) = &n.conversation {
            position
                .validate()
                .map_err(|x| format!("node {} conversation metadata invalid: {x}", a.node_id))?;
        }
        if locked_strict(store, &n)? {
            return Err(format!("node {} is locked/frozen", a.node_id));
        }
        entries.push(OverlayEntry {
            node_id: n.id,
            source_id: a.source_id,
            namespace: a.namespace.clone(),
            prior_node_sha256: sha256(&serde_json::to_vec(&n).map_err(|x| x.to_string())?),
            source_local_time: a.source_local_time.clone(),
        });
    }
    let manifest = OverlayManifest {
        schema: "source-date-overlay/1".into(),
        source_store_sha256: source_store_sha256.to_owned(),
        source_dataset_sha256: assignment_header.source_dataset_sha256.clone(),
        source_crosswalk_sha256: assignment_header.scorer_crosswalk_sha256.clone(),
        source_map_sha256: assignment_header.source_map_sha256.clone(),
        entries,
    };
    validate_manifest_header(&manifest)?;
    Ok(manifest)
}

/// Validate every target before making the first write, then update only the
/// typed source-local timestamp. Caller must separately enforce source/output
/// path separation, source and output file hashes, and quiescent-copy checks.
pub fn apply(
    store: &mut Store,
    manifest: &OverlayManifest,
    actual_source_store_sha256: &str,
) -> Result<OverlayReport, String> {
    validate_manifest_header(manifest)?;
    if !actual_source_store_sha256.eq_ignore_ascii_case(&manifest.source_store_sha256) {
        return Err("source store SHA-256 does not match manifest".into());
    }
    if !store.lock_enforce() {
        return Err("lock enforcement must be enabled".into());
    }
    let mut seen = HashSet::with_capacity(manifest.entries.len());
    let mut source_dates: HashMap<(u64, String), SourceLocalTime> = HashMap::new();
    let mut rows = Vec::with_capacity(manifest.entries.len());
    for e in &manifest.entries {
        if e.node_id == 0 || e.source_id == 0 || e.namespace.is_empty() {
            return Err("entry has missing/invalid node_id, source_id, or namespace".into());
        }
        if !seen.insert(e.node_id) {
            return Err(format!("duplicate node_id {}", e.node_id));
        }
        if e.prior_node_sha256.len() != 64
            || !e.prior_node_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(format!("node {} prior_node_sha256 malformed", e.node_id));
        }
        e.source_local_time
            .validate()
            .map_err(|x| format!("node {} source_local_time: {x}", e.node_id))?;
        let source_key = (e.source_id, e.namespace.clone());
        if let Some(prior) = source_dates.get(&source_key) {
            if prior != &e.source_local_time {
                return Err(format!(
                    "source {} in namespace {} has conflicting dates",
                    e.source_id, e.namespace
                ));
            }
        } else {
            source_dates.insert(source_key, e.source_local_time.clone());
        }
        let n = store
            .get_node(e.node_id)
            .map_err(|x| x.to_string())?
            .ok_or_else(|| format!("manifest node {} is missing from output copy", e.node_id))?;
        if n.namespace != e.namespace {
            return Err(format!("node {} namespace mismatch", e.node_id));
        }
        if source_id(&n) != Some(e.source_id) {
            return Err(format!("node {} source identity mismatch", e.node_id));
        }
        let current = sha256(&serde_json::to_vec(&n).map_err(|x| x.to_string())?);
        if !current.eq_ignore_ascii_case(&e.prior_node_sha256) {
            return Err(format!("node {} prior identity mismatch", e.node_id));
        }
        if n.source_local_time.is_some() {
            return Err(format!(
                "node {} already has source_local_time; refusing overwrite",
                e.node_id
            ));
        }
        if n.class == crate::node::Class::Secret || n.title.trim().is_empty() {
            return Err(format!(
                "node {} cannot pass the native node write contract",
                e.node_id
            ));
        }
        if let Some(position) = &n.conversation {
            position
                .validate()
                .map_err(|x| format!("node {} conversation metadata invalid: {x}", e.node_id))?;
        }
        if locked_strict(store, &n)? {
            return Err(format!("node {} is locked/frozen", e.node_id));
        }
        rows.push((n, e.source_local_time.clone()));
    }
    // Re-check all the exact rows immediately before the first write. Native
    // single-writer lock makes this stable for this handle; the check also
    // protects callers that supplied a non-native test backend.
    for (n, _) in &rows {
        let now = store
            .get_node(n.id)
            .map_err(|x| x.to_string())?
            .ok_or_else(|| format!("node {} disappeared before write", n.id))?;
        if sha256(&serde_json::to_vec(&now).map_err(|x| x.to_string())?)
            != sha256(&serde_json::to_vec(n).map_err(|x| x.to_string())?)
        {
            return Err(format!("node {} changed during validation", n.id));
        }
    }
    for (mut n, timestamp) in rows {
        n.source_local_time = Some(timestamp);
        store.put_node(&n).map_err(|x: StoreError| x.to_string())?;
    }
    store.commit().map_err(|x| x.to_string())?;
    Ok(OverlayReport {
        updated: seen.len(),
        source_store_sha256: manifest.source_store_sha256.clone(),
        manifest_entries: manifest.entries.len(),
    })
}

/// Compare a complete node while ignoring only the field this operation owns.
pub fn equal_except_source_local_time(a: &Node, b: &Node) -> Result<bool, String> {
    let mut a = serde_json::to_value(a).map_err(|x| x.to_string())?;
    let mut b = serde_json::to_value(b).map_err(|x| x.to_string())?;
    a.as_object_mut()
        .ok_or("node did not serialize as object")?
        .remove("source_local_time");
    b.as_object_mut()
        .ok_or("node did not serialize as object")?
        .remove("source_local_time");
    Ok(a == b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        encode::{EraId, Representation},
        node::{Class, Node},
    };
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    fn dir() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "source-date-overlay-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ))
    }
    fn timestamp() -> SourceLocalTime {
        SourceLocalTime {
            schema: SourceLocalTime::SCHEMA.into(),
            local_datetime: "2026-10-27T16:35".into(),
            timezone: "unspecified".into(),
            raw: "2026-10-27 16:35".into(),
        }
    }
    fn node(id: u64) -> Node {
        let mut n = Node::new(
            id,
            "fixture",
            "synthetic fixture only",
            "source/session",
            Class::Memory,
            "test",
            1234,
        );
        n.source = Some("master:42 (source fixture)".into());
        n.acl_read = vec![crate::acl::Principal::parse("agent:fixture").unwrap()];
        n.acl_write = vec![crate::acl::Principal::parse("user:fixture").unwrap()];
        n.representation = Some(Representation::test_vector(
            EraId([7; 8]),
            &[0.25, -0.5, 1.0],
        ));
        n
    }
    fn manifest(n: &Node) -> OverlayManifest {
        OverlayManifest {
            schema: "source-date-overlay/1".into(),
            source_store_sha256: "a".repeat(64),
            source_dataset_sha256: "b".repeat(64),
            source_crosswalk_sha256: "c".repeat(64),
            source_map_sha256: "d".repeat(64),
            entries: vec![OverlayEntry {
                node_id: n.id,
                source_id: 42,
                namespace: n.namespace.clone(),
                prior_node_sha256: sha256(&serde_json::to_vec(n).unwrap()),
                source_local_time: timestamp(),
            }],
        }
    }
    fn seeded() -> (PathBuf, Node) {
        let d = dir();
        let mut s = Store::open_native(&d).unwrap();
        let n = node(7);
        s.put_node(&n).unwrap();
        s.commit().unwrap();
        drop(s);
        let persisted = Store::open_native_readonly_file(&d.join("store.mdbx"))
            .unwrap()
            .get_node(n.id)
            .unwrap()
            .unwrap();
        (d, persisted)
    }

    #[test]
    fn native_overlay_reopens_and_changes_only_the_typed_date() {
        let (d, original) = seeded();
        let m = manifest(&original);
        let mut s = Store::open_native_wait(&d, std::time::Duration::ZERO).unwrap();
        s.set_lock_enforce(true);
        let r = apply(&mut s, &m, &"a".repeat(64)).unwrap();
        assert_eq!(r.updated, 1);
        drop(s);
        let reopened = Store::open_native_readonly_file(&d.join("store.mdbx")).unwrap();
        let got = reopened.get_node(original.id).unwrap().unwrap();
        assert_eq!(got.source_local_time, Some(timestamp()));
        assert!(equal_except_source_local_time(&original, &got).unwrap());
        assert_eq!(got.representation, original.representation);
        assert_eq!(got.acl_read, original.acl_read);
        assert_eq!(got.acl_write, original.acl_write);
        assert_eq!(got.created_at, original.created_at);
        assert_eq!(got.event_at, original.event_at);
    }

    #[test]
    fn malformed_duplicate_missing_wrong_source_and_existing_dates_fail_before_any_write() {
        let cases: Vec<(&str, Box<dyn Fn(&mut OverlayManifest)>)> = vec![
            (
                "malformed timestamp",
                Box::new(|m| m.entries[0].source_local_time.local_datetime = "not-a-date".into()),
            ),
            (
                "duplicate id",
                Box::new(|m| m.entries.push(m.entries[0].clone())),
            ),
            ("missing id", Box::new(|m| m.entries[0].node_id = 88)),
            ("wrong source", Box::new(|m| m.entries[0].source_id = 99)),
        ];
        for (_, mutate) in cases {
            let (d, original) = seeded();
            let mut m = manifest(&original);
            mutate(&mut m);
            let mut s = Store::open_native_wait(&d, std::time::Duration::ZERO).unwrap();
            s.set_lock_enforce(true);
            assert!(apply(&mut s, &m, &"a".repeat(64)).is_err());
            drop(s);
            let r = Store::open_native_readonly_file(&d.join("store.mdbx")).unwrap();
            assert_eq!(
                serde_json::to_value(r.get_node(original.id).unwrap().unwrap()).unwrap(),
                serde_json::to_value(&original).unwrap()
            );
        }
        let (d, original) = seeded();
        let mut s = Store::open_native_wait(&d, std::time::Duration::ZERO).unwrap();
        let mut with_date = original.clone();
        with_date.source_local_time = Some(timestamp());
        s.put_node(&with_date).unwrap();
        s.commit().unwrap();
        drop(s);
        let original = Store::open_native_readonly_file(&d.join("store.mdbx"))
            .unwrap()
            .get_node(original.id)
            .unwrap()
            .unwrap();
        let mut s = Store::open_native_wait(&d, std::time::Duration::ZERO).unwrap();
        s.set_lock_enforce(true);
        let m = manifest(&original);
        assert!(apply(&mut s, &m, &"a".repeat(64)).is_err());
        drop(s);
        let r = Store::open_native_readonly_file(&d.join("store.mdbx")).unwrap();
        assert_eq!(
            serde_json::to_value(r.get_node(original.id).unwrap().unwrap()).unwrap(),
            serde_json::to_value(&original).unwrap()
        );
    }

    #[test]
    fn mismatched_store_hash_and_missing_lock_enforcement_are_denied() {
        let (d, n) = seeded();
        let m = manifest(&n);
        let mut s = Store::open_native_wait(&d, std::time::Duration::ZERO).unwrap();
        assert!(apply(&mut s, &m, &"d".repeat(64)).is_err());
        assert!(apply(&mut s, &m, &"a".repeat(64)).is_err());
        assert_eq!(
            serde_json::to_value(s.get_node(n.id).unwrap().unwrap()).unwrap(),
            serde_json::to_value(&n).unwrap()
        );
    }

    #[test]
    fn explicit_node_lock_is_denied_without_mutation() {
        let (d, n) = seeded();
        let m = manifest(&n);
        let mut s = Store::open_native_wait(&d, std::time::Duration::ZERO).unwrap();
        s.set_lock_enforce(true);
        s.put_raw(supersede::LOCKS, &n.id.to_be_bytes(), b"locked")
            .unwrap();
        s.commit().unwrap();
        let err = apply(&mut s, &m, &"a".repeat(64)).unwrap_err();
        assert!(err.contains("locked/frozen"), "{err}");
        drop(s);
        let r = Store::open_native_readonly_file(&d.join("store.mdbx")).unwrap();
        assert_eq!(
            serde_json::to_value(r.get_node(n.id).unwrap().unwrap()).unwrap(),
            serde_json::to_value(&n).unwrap()
        );
    }

    #[test]
    fn namespace_freeze_is_denied_without_mutation() {
        let (d, n) = seeded();
        let m = manifest(&n);
        let mut s = Store::open_native_wait(&d, std::time::Duration::ZERO).unwrap();
        s.set_lock_enforce(true);
        s.put_raw(supersede::NS_LOCKS, b"source", b"locked")
            .unwrap();
        s.commit().unwrap();
        let err = apply(&mut s, &m, &"a".repeat(64)).unwrap_err();
        assert!(err.contains("locked/frozen"), "{err}");
        drop(s);
        let r = Store::open_native_readonly_file(&d.join("store.mdbx")).unwrap();
        assert_eq!(
            serde_json::to_value(r.get_node(n.id).unwrap().unwrap()).unwrap(),
            serde_json::to_value(&n).unwrap()
        );
    }

    #[test]
    fn chunks_or_siblings_for_one_source_cannot_receive_conflicting_dates() {
        let d = dir();
        let mut s = Store::open_native(&d).unwrap();
        let first = node(7);
        let second = node(8);
        s.put_node(&first).unwrap();
        s.put_node(&second).unwrap();
        s.commit().unwrap();
        drop(s);
        let view = Store::open_native_readonly_file(&d.join("store.mdbx")).unwrap();
        let first = view.get_node(7).unwrap().unwrap();
        let second = view.get_node(8).unwrap().unwrap();
        drop(view);
        let mut m = manifest(&first);
        let mut other = m.entries[0].clone();
        other.node_id = second.id;
        other.prior_node_sha256 = sha256(&serde_json::to_vec(&second).unwrap());
        other.source_local_time.local_datetime = "2026-10-27T16:36".into();
        other.source_local_time.raw = "2026-10-27 16:36".into();
        m.entries.push(other);
        let mut s = Store::open_native_wait(&d, std::time::Duration::ZERO).unwrap();
        s.set_lock_enforce(true);
        assert!(apply(&mut s, &m, &"a".repeat(64))
            .unwrap_err()
            .contains("conflicting dates"));
        drop(s);
        let view = Store::open_native_readonly_file(&d.join("store.mdbx")).unwrap();
        for before in [first, second] {
            let after = view.get_node(before.id).unwrap().unwrap();
            assert!(equal_except_source_local_time(&before, &after).unwrap());
            assert!(after.source_local_time.is_none());
        }
    }
}

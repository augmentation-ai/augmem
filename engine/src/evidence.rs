//! Exact source delivery after native retrieval. Evidence is not verified truth.
use crate::{
    node::{Class, Reach},
    organization::Scope,
    store::Store,
};
use std::collections::HashSet;
pub mod source_api;
pub mod sources;

pub const DEFAULT_BUDGET: usize = 32768;
/// Recheck delivery eligibility against the current source, not an old index.
pub(crate) fn validate_source_integrity(n: &crate::node::Node) -> Result<(), String> {
    if n.reach == Reach::Withheld || n.class == Class::Secret {
        return Err("selected evidence is not eligible for delivery".into());
    }
    if blake3::hash(n.content.as_bytes()).as_bytes() != &n.content_hash {
        return Err("selected evidence content hash mismatch".into());
    }
    Ok(())
}
pub fn validate_budget(bytes: usize) -> Result<(), String> {
    if !(512..=1_048_576).contains(&bytes) {
        return Err("evidence budget must be 512..1048576 serialized bytes".into());
    }
    Ok(())
}

pub fn render(
    store: &Store,
    query: &str,
    scope: Option<&Scope>,
    lane: &str,
    selected: &[(u64, f64)],
    max_bytes: usize,
) -> Result<String, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "cannot establish evidence observation time")?
        .as_secs();
    let now = i64::try_from(now).map_err(|_| "evidence observation time out of range")?;
    render_at(store, query, scope, lane, selected, max_bytes, now)
}

// An explicit-node grant does not authorize following a correction to a new
// node. Refuse stale/future evidence; context hydration owns scoped resolution.
fn render_at(
    store: &Store,
    query: &str,
    scope: Option<&Scope>,
    lane: &str,
    selected: &[(u64, f64)],
    max_bytes: usize,
    now: i64,
) -> Result<String, String> {
    validate_budget(max_bytes)?;
    let mut seen = HashSet::new();
    let mut hits = Vec::new();
    for &(id, score) in selected {
        if !seen.insert(id) || !score.is_finite() {
            return Err("invalid or duplicate selected evidence".into());
        }
        let n = store
            .get_node(id)
            .map_err(|_| "cannot read selected evidence")?
            .ok_or("selected evidence is no longer present")?;
        if scope.is_some() && n.organization.as_ref() != scope {
            return Err("selected evidence no longer matches requested scope".into());
        }
        if !n.is_live() || n.superseded_by.is_some() || n.valid_from > now {
            return Err("selected evidence is not eligible for delivery".into());
        }
        validate_source_integrity(&n)?;
        let content_hash = blake3::hash(n.content.as_bytes());
        hits.push(serde_json::json!({
            "id":n.id,"score":score,"title":n.title,"namespace":n.namespace,
            "content":n.content,"content_blake3":content_hash.to_hex().to_string(),
            "actor":n.actor,"source":n.source,"organization":n.organization,
            "created_at":n.created_at,"valid_from":n.valid_from,"valid_to":n.valid_to,
            "class":n.class,"memory_type":n.mem_type,"kind":n.kind,
            "derived_from":n.derived_from,"superseded_by":n.superseded_by,
            "parent":n.parent,"chunk_span":n.chunk_span,
            "external_source":sources::packet(store,n.id,scope)?
        }));
    }
    let packet = serde_json::json!({
        "schema":"augmem.evidence.v1","query":query,"scope":scope,
        "retrieval_lane":lane,"selected_count":hits.len(),"hits":hits,
        "semantic_verified":false,"source_text_complete":true,
        "scope_authorization":"operator-selected; caller authentication required separately",
        "index_consistency":"not a pinned cross-process index/source generation",
        "empty_result_semantics":"no evidence selected by this query, not proof of corpus-wide absence"
    });
    let mut encoded = serde_json::to_string(&packet).map_err(|_| "cannot serialize evidence")?;
    encoded.push('\n');
    if encoded.len() > max_bytes {
        return Err("evidence budget exceeded; no partial packet emitted".into());
    }
    Ok(encoded)
}

#[cfg(test)]
mod delivery_consistency_tests {
    use super::*;
    use crate::node::{Node, State};
    fn with_node(mut n: Node, check: impl FnOnce(&Store, u64)) {
        let root =
            std::env::temp_dir().join(format!("evidence-delivery-{}-{}", std::process::id(), n.id));
        assert!(!root.exists());
        std::fs::create_dir_all(&root).unwrap();
        let mut s = Store::open_native(&root).unwrap();
        n.namespace = "project/test".into();
        s.put_node(&n).unwrap();
        s.commit().unwrap();
        let before = serde_json::to_vec(&s.get_node(n.id).unwrap().unwrap()).unwrap();
        check(&s, n.id);
        assert_eq!(
            before,
            serde_json::to_vec(&s.get_node(n.id).unwrap().unwrap()).unwrap()
        );
        drop(s);
        std::fs::remove_dir_all(root).unwrap();
    }
    fn node(id: u64) -> Node {
        Node::new(
            id,
            "source",
            "exact source text",
            "project/test",
            Class::Memory,
            "test",
            1,
        )
    }
    #[test]
    fn explicit_supersession_never_emits_old_text() {
        let mut n = node(801);
        n.superseded_by = Some(802);
        with_node(n, |s, id| {
            assert!(render(s, "q", None, "explicit_node", &[(id, 1.0)], 32768).is_err())
        });
    }
    #[test]
    fn future_effective_never_emits_early() {
        let mut n = node(803);
        n.valid_from = i64::MAX;
        with_node(n, |s, id| {
            assert!(render(s, "q", None, "explicit_node", &[(id, 999999.0)], 32768).is_err())
        });
    }
    #[test]
    fn normal_source_still_emits_honest_unverified_evidence() {
        with_node(node(804), |s, id| {
            let v: serde_json::Value = serde_json::from_str(
                &render(s, "q", None, "explicit_node", &[(id, 0.1)], 32768).unwrap(),
            )
            .unwrap();
            assert_eq!(v["hits"][0]["content"], "exact source text");
            assert_eq!(v["semantic_verified"], false);
        });
    }
    #[test]
    fn superseded_state_without_pointer_remains_ineligible() {
        let mut n = node(805);
        n.state = State::Superseded { by_id: 806 };
        with_node(n, |s, id| {
            assert!(render(s, "q", None, "explicit_node", &[(id, 1.)], 32768).is_err())
        });
    }

    #[test]
    fn effective_time_boundary_is_inclusive_without_date_ranking() {
        let mut n = node(807);
        n.valid_from = 100;
        with_node(n, |s, id| {
            assert!(render_at(s, "q", None, "explicit_node", &[(id, 1.)], 32768, 99).is_err());
            assert!(render_at(s, "q", None, "explicit_node", &[(id, 1.)], 32768, 100).is_ok());
            assert!(render_at(s, "q", None, "explicit_node", &[(id, 1.)], 32768, 101).is_ok());
        });
    }
    #[test]
    fn empty_evidence_does_not_claim_corpus_absence() {
        with_node(node(808), |s, _| {
            let v: serde_json::Value = serde_json::from_str(
                &render_at(s, "unanswerable", None, "explicit_node", &[], 32768, 100).unwrap(),
            )
            .unwrap();
            assert_eq!(v["semantic_verified"], false);
            assert_eq!(v["selected_count"], 0);
            assert_eq!(
                v["empty_result_semantics"],
                "no evidence selected by this query, not proof of corpus-wide absence"
            );
        });
    }
}

//! Evidence identity for serving duplicate caps. Similarity is not identity.
use crate::node::Node;

/// Identical bytes in the same authorization, temporal and source context.
/// Titles and partial-prefix similarity never establish equivalence.
pub fn same_evidence(a: &Node, b: &Node) -> bool {
    if a.content.trim().is_empty()
        || a.content != b.content
        || crate::scoped::scope_key(a) != crate::scoped::scope_key(b)
        || a.class != b.class
        || a.actor != b.actor
        || a.source != b.source
        || a.project_navigation != b.project_navigation
        || a.derived_from != b.derived_from
        || a.consolidated_into != b.consolidated_into
        || a.parent != b.parent
        || a.chunk_ix != b.chunk_ix
        || a.chunk_span != b.chunk_span
        || a.block != b.block
        || a.verbatim != b.verbatim
        || a.mem_type != b.mem_type
        || a.valid_from != b.valid_from
        || a.valid_to != b.valid_to
        || a.event_at != b.event_at
    {
        return false;
    }
    match (&a.conversation, &b.conversation) {
        (None, None) => true,
        (Some(x), Some(y)) => x.validate().is_ok() && y.validate().is_ok() && x == y,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Class;
    use crate::turn_context::Position;
    fn node(id: u64, content: &str) -> Node {
        Node::new(
            id,
            "2023-02-01 conversation",
            content,
            "fixture/session",
            Class::Memory,
            "agent:test",
            100,
        )
    }
    #[test]
    fn titles_and_matching_prefixes_do_not_establish_identity() {
        let a = node(1, &format!("{} first fact", "same prefix ".repeat(40)));
        let b = node(2, &format!("{} second fact", "same prefix ".repeat(40)));
        assert!(!same_evidence(&a, &b));
    }
    #[test]
    fn same_text_in_distinct_conversation_events_remains_distinct() {
        let mut a = node(1, "Yes.");
        let mut b = node(2, "Yes.");
        a.conversation = Some(Position {
            stream: "source:1".into(),
            sequence: 1,
            speaker: "speaker".into(),
            previous_sequence: None,
        });
        b.conversation = Some(Position {
            sequence: 2,
            ..a.conversation.clone().unwrap()
        });
        assert!(!same_evidence(&a, &b));
        b.conversation = a.conversation.clone();
        assert!(same_evidence(&a, &b));
        b.conversation = None;
        assert!(!same_evidence(&a, &b));
    }
    #[test]
    fn exact_copies_still_dedupe_but_scopes_and_validity_do_not_merge() {
        let a = node(1, "identical body");
        let mut b = node(2, "identical body");
        assert!(same_evidence(&a, &b));
        b.namespace = "foreign/session".into();
        assert!(!same_evidence(&a, &b));
        b.namespace = a.namespace.clone();
        b.actor = "user:owner".into();
        assert!(!same_evidence(&a, &b));
        b.actor = a.actor.clone();
        b.valid_from += 1;
        assert!(!same_evidence(&a, &b));
        b.valid_from = a.valid_from;
        b.organization = Some(crate::organization::Scope::new("other", "project").unwrap());
        assert!(!same_evidence(&a, &b));
    }
    #[test]
    fn distinct_navigation_and_derivations_survive_equal_bodies() {
        let a = node(1, "identical body");
        let mut b = node(2, "identical body");
        b.derived_from = vec![99];
        assert!(!same_evidence(&a, &b));
        b.derived_from.clear();
        b.project_navigation=Some(serde_json::from_value(serde_json::json!({"project":"different project","git":"https://example.invalid/repo"})).unwrap());
        assert!(!same_evidence(&a, &b));
    }
}

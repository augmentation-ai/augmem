//! First-touch alias capture ("autocorrect seam"), .
//!
//! The mechanism was shown to be data-only: appending the
//! resolved user phrasing to a node's content flips the miss that no retrieval
//! over the original text can reach (impossibility argument).
//! This module is the promotable form: one verb, called at resolution time,
//! that appends the phrasing and leaves the index to pick it up on the next
//! build -- no ranking lanes, no expansion tables, no query-side state.
//!
//! Idempotence is the contract: resolving the same phrasing twice must not
//! double the line (an alias learned once stays one line, forever), and a
//! phrasing that is already IN the content verbatim is a no-op. The marker
//! `user phrasing:` is the on-node record that the seam ran.

use crate::node::Node;
use crate::store::Store;

pub const MARKER: &str = "user phrasing:";

/// Result of a resolve call, reported as JSON on stdout by the CLI.
#[derive(Debug, serde::Serialize)]
pub struct ResolveReceipt {
    pub node: u64,
    pub appended: bool,
    pub reason: String,
    pub content_len_before: usize,
    pub content_len_after: usize,
}

/// Append `phrasing` to node `id`'s content under the marker.
///
/// No-ops (appended=false):
///   - node absent              -> reason "node_not_found"
///   - phrasing empty/whitespace-> reason "empty_phrasing"
///   - exact line already there -> reason "already_learned" (idempotent)
///   - phrasing appears verbatim anywhere in content -> "already_in_content"
pub fn resolve(store: &mut Store, id: u64, phrasing: &str) -> ResolveReceipt {
    let phr = phrasing.trim().trim_end_matches('?').trim();
    let node = match store.get_node(id) {
        Ok(Some(n)) => n,
        _ => {
            return ResolveReceipt {
                node: id,
                appended: false,
                reason: "node_not_found".into(),
                content_len_before: 0,
                content_len_after: 0,
            }
        }
    };
    let before = node.content.len();
    let (appended, reason) = if phr.is_empty() {
        (false, "empty_phrasing".to_string())
    } else {
        let line = format!("\n{} {}", MARKER, phr);
        if node.content.contains(&line)
            || node.content.lines().any(|l| {
                l.trim_start().to_lowercase().starts_with(&format!(
                    "{} {}",
                    MARKER.to_lowercase(),
                    phr.to_lowercase()
                ))
            })
        {
            (false, "already_learned".to_string())
        } else if node.content.to_lowercase().contains(&phr.to_lowercase()) {
            (false, "already_in_content".to_string())
        } else {
            let mut staged = node.clone();
            staged.content.push_str(&line);
            // put_node re-stamps complements and refuses empty titles; the
            // staged write is the same write path every other node takes.
            match store.put_node(&staged) {
                Ok(()) => {
                    // The verb commits its own write: a resolve call is a
                    // completed resolution, not a staged one, and every later
                    // read (including the idempotence check) must see it.
                    if let Err(e) = store.commit() {
                        (false, format!("commit_failed: {e}"))
                    } else {
                        (true, "learned".to_string())
                    }
                }
                Err(e) => (false, format!("write_failed: {e}")),
            }
        }
    };
    let after = store
        .get_node(id)
        .map(|o| o.map(|n| n.content.len()).unwrap_or(0))
        .unwrap_or(0);
    ResolveReceipt {
        node: id,
        appended,
        content_len_before: before,
        content_len_after: after,
        reason,
    }
}

/// Batch form: resolve many (node, phrasing) pairs in one store transaction
/// (one commit), returning per-pair receipts. Used by the lab driver to
/// simulate 166 first-touch resolutions without 166 process spawns.
pub fn resolve_batch(store: &mut Store, pairs: &[(u64, &str)]) -> Vec<ResolveReceipt> {
    pairs.iter().map(|(id, p)| resolve(store, *id, p)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Class;

    fn tmp_store(tag: &str) -> (Store, u64) {
        let dir = std::env::temp_dir().join(format!("resolve-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open(&dir, 1).unwrap();
        let node = Node::new(
            store.next_id(),
            "wikrie statutory spacing entry",
            "wikrie statutory spacing record body w004f1 w02b5d",
            "proj/test/s1",
            Class::Derived,
            "agent:test",
            0,
        );
        let id = node.id;
        store.put_node(&node).unwrap();
        store.commit().unwrap();
        (store, id)
    }

    #[test]
    fn resolve_learns_and_is_idempotent() {
        let (mut store, id) = tmp_store(std::concat!(file!(), line!()));
        let r1 = resolve(
            &mut store,
            id,
            "what is the regulatory interval of the daba",
        );
        assert!(r1.appended, "first resolve must append: {:?}", r1.reason);
        assert_eq!(r1.reason, "learned");
        // idempotent: same phrasing again is a no-op
        let r2 = resolve(
            &mut store,
            id,
            "what is the regulatory interval of the daba?",
        );
        assert!(!r2.appended);
        assert_eq!(r2.reason, "already_learned");
        // and a verbatim repeat inside the content is also a no-op
        let r3 = resolve(&mut store, id, "wikrie statutory spacing record body");
        assert!(!r3.appended);
        assert_eq!(r3.reason, "already_in_content");
        // the node carries exactly one marker line
        let n = store.get_node(id).unwrap().unwrap();
        assert_eq!(
            n.content.lines().filter(|l| l.contains(MARKER)).count(),
            1,
            "marker must appear exactly once"
        );
    }

    #[test]
    fn resolve_rejects_bad_input() {
        let (mut store, id) = tmp_store(std::concat!(file!(), line!()));
        let r = resolve(&mut store, 999_999, "anything");
        assert!(!r.appended);
        assert_eq!(r.reason, "node_not_found");
        let r = resolve(&mut store, id, "   ");
        assert!(!r.appended);
        assert_eq!(r.reason, "empty_phrasing");
    }

    #[test]
    fn resolve_batch_counts() {
        let (mut store, id) = tmp_store(std::concat!(file!(), line!()));
        let rs = resolve_batch(
            &mut store,
            &[
                (id, "phrasing one"),
                (id, "phrasing one"), // dup -> no-op
                (id, "phrasing two"),
                (404, "phrasing three"),
            ],
        );
        assert_eq!(rs.len(), 4);
        assert!(rs[0].appended);
        assert!(!rs[1].appended);
        assert!(rs[2].appended);
        assert!(!rs[3].appended);
        store.commit().unwrap();
        let n = store.get_node(id).unwrap().unwrap();
        assert_eq!(n.content.lines().filter(|l| l.contains(MARKER)).count(), 2);
    }
}

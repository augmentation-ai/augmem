//! TWINDEDUP -- idempotent twin ingest.
//!
//! A TWIN is a second live unit with the SAME content_hash AND the SAME
//! normalized source-path key as an earlier unit. Detection happens at write
//! (ingest) and is ADD-ONLY: the new unit is written normally with
//! `twin_of: <cluster head id>`. Nothing is skipped, deleted, hidden or
//! rewritten. Old rows are never touched.
//!
//! Two flags, BOTH DEFAULT OFF, both read once per process:
//!   SUBSTRATE_TWIN_LINK=1      ingest stamps `twin_of` on a detected twin.
//!   SUBSTRATE_TWIN_COLLAPSE=1  /query folds twin_of members into the cluster
//!                              head (pool slots freed). Separate arm per the
//!                              prereg; falsifier lives in the prereg.
//! Flag off == code path byte-identical to the base binary: no field is
//! serialized for a node without a twin (`skip_serializing_if`), and the query
//! path is not entered.
//!
//! The twin key is (content_hash, source_path_key). Same content at a
//! different path is NOT a twin; same path with different content is NOT a
//! twin. A row with no source path has no key and can never be a twin.

use std::collections::HashMap;

pub use crate::twinkey::{normalize_source_path, source_path_key};

/// The path key of a stored `Node.source` string is defined ONCE, in
/// `crate::twinkey` (shared with the twincensus command); re-exported above.
/// A bare path (no `master:` prefix) is used as-is.

/// Twin key -> cluster head id (the FIRST live unit written with that key).
#[derive(Default, Debug)]
pub struct TwinIndex {
    heads: HashMap<([u8; 32], String), u64>,
}

impl TwinIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed from existing live NON-CHUNK parents, lowest id wins as head so
    /// the head is stable across runs. Fail-open: a store read error leaves
    /// whatever was gathered (worst case: a missed twin, never a bad link).
    pub fn seed_from_store(store: &crate::store::Store) -> Self {
        let mut found: Vec<(u64, [u8; 32], String)> = Vec::new();
        let _ = store.for_each_node(&mut |n: crate::node::Node| {
            if n.is_live() && n.parent.is_none() {
                if let Some(k) = n.source.as_deref().and_then(source_path_key) {
                    found.push((n.id, n.content_hash, k));
                }
            }
            true
        });
        found.sort_by_key(|(id, _, _)| *id);
        let mut t = Self::new();
        for (id, h, k) in found {
            t.heads.entry((h, k)).or_insert(id);
        }
        t
    }

    /// Look up the head for a candidate WITHOUT registering it.
    pub fn head_of(&self, hash: &[u8; 32], key: &str) -> Option<u64> {
        self.heads.get(&(*hash, key.to_string())).copied()
    }

    /// Register a newly written unit. Returns Some(head) when it is a twin of
    /// an existing head (caller stamps `twin_of`), None when it becomes a new
    /// head (or has no key).
    pub fn observe(&mut self, id: u64, hash: [u8; 32], key: Option<&str>) -> Option<u64> {
        let key = key?;
        match self.heads.get(&(hash, key.to_string())) {
            Some(&head) if head != id => Some(head),
            Some(_) => None,
            None => {
                self.heads.insert((hash, key.to_string()), id);
                None
            }
        }
    }

    pub fn len(&self) -> usize {
        self.heads.len()
    }
    pub fn is_empty(&self) -> bool {
        self.heads.is_empty()
    }
}

fn flag(name: &str) -> bool {
    std::env::var(name).map(|v| v == "1").unwrap_or(false)
}

/// Ingest-side flag, read once per process.
pub fn link_enabled() -> bool {
    static F: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *F.get_or_init(|| flag("SUBSTRATE_TWIN_LINK"))
}

/// Query-side pool-collapse sub-flag, read once per process.
pub fn collapse_enabled() -> bool {
    static F: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *F.get_or_init(|| flag("SUBSTRATE_TWIN_COLLAPSE"))
}

/// Fold a ranked list through a member->head map: each entry is re-labelled to
/// its cluster head and a head already emitted is skipped. Rank order of the
/// first occurrence of each cluster is preserved, then the list is truncated
/// to `k`. Entries with no twin_of are passed through untouched (id, score).
/// With an empty map this is exactly `list.truncate(k)`.
pub fn collapse_list(
    list: Vec<(u64, f64)>,
    heads: &HashMap<u64, u64>,
    k: usize,
) -> Vec<(u64, f64)> {
    if heads.is_empty() {
        let mut l = list;
        l.truncate(k);
        return l;
    }
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(k.min(list.len()));
    for (id, s) in list {
        let h = heads.get(&id).copied().unwrap_or(id);
        if seen.insert(h) {
            out.push((h, s));
            if out.len() >= k {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_is_lexical_and_deterministic() {
        assert_eq!(normalize_source_path("a/b/c").as_deref(), Some("a/b/c"));
        assert_eq!(
            normalize_source_path("./a//b/./c/").as_deref(),
            Some("a/b/c")
        );
        assert_eq!(normalize_source_path("a/x/../b").as_deref(), Some("a/b"));
        assert_eq!(normalize_source_path("a\\b\\c").as_deref(), Some("a/b/c"));
        assert_eq!(
            normalize_source_path("file:///home/x/./y").as_deref(),
            Some("/home/x/y")
        );
        assert_eq!(normalize_source_path("/a/../../b").as_deref(), Some("/b"));
        assert_eq!(normalize_source_path("../a").as_deref(), Some("../a"));
        assert_eq!(normalize_source_path("  /p/q  ").as_deref(), Some("/p/q"));
        assert_eq!(normalize_source_path(""), None);
        assert_eq!(normalize_source_path("   "), None);
        assert_eq!(normalize_source_path("./"), None);
        // case is preserved
        assert_ne!(normalize_source_path("A/b"), normalize_source_path("a/b"));
    }

    #[test]
    fn source_key_ignores_master_id_and_needs_a_path() {
        let a = source_path_key("master:11 (docs/x.md)");
        let b = source_path_key("master:99 (./docs//x.md)");
        assert_eq!(a, b);
        assert_eq!(a.as_deref(), Some("docs/x.md"));
        assert_eq!(source_path_key("master:11"), None);
        assert_eq!(source_path_key("docs/x.md").as_deref(), Some("docs/x.md"));
        assert_eq!(source_path_key(""), None);
    }

    fn h(s: &str) -> [u8; 32] {
        *blake3::hash(s.as_bytes()).as_bytes()
    }

    #[test]
    fn same_content_same_path_is_a_twin() {
        let mut t = TwinIndex::new();
        assert_eq!(t.observe(1, h("body"), Some("d/x.md")), None); // head
        assert_eq!(t.observe(2, h("body"), Some("d/x.md")), Some(1));
        assert_eq!(t.observe(3, h("body"), Some("d/x.md")), Some(1)); // head, not chain
    }

    #[test]
    fn same_content_different_path_is_not_a_twin() {
        let mut t = TwinIndex::new();
        assert_eq!(t.observe(1, h("body"), Some("d/x.md")), None);
        assert_eq!(t.observe(2, h("body"), Some("d/y.md")), None);
    }

    #[test]
    fn same_path_different_content_is_not_a_twin() {
        let mut t = TwinIndex::new();
        assert_eq!(t.observe(1, h("body one"), Some("d/x.md")), None);
        assert_eq!(t.observe(2, h("body two"), Some("d/x.md")), None);
    }

    #[test]
    fn no_path_never_twins() {
        let mut t = TwinIndex::new();
        assert_eq!(t.observe(1, h("body"), None), None);
        assert_eq!(t.observe(2, h("body"), None), None);
        assert!(t.is_empty());
    }

    #[test]
    fn collapse_list_folds_members_to_head_and_frees_slots() {
        let mut heads = HashMap::new();
        heads.insert(20u64, 10u64);
        heads.insert(30u64, 10u64);
        let list = vec![
            (5, 0.9),
            (20, 0.8),
            (7, 0.7),
            (10, 0.6),
            (30, 0.5),
            (8, 0.4),
        ];
        let out = collapse_list(list, &heads, 3);
        assert_eq!(out, vec![(5, 0.9), (10, 0.8), (7, 0.7)]);
    }

    #[test]
    fn collapse_list_without_twins_is_plain_truncate() {
        let heads = HashMap::new();
        let list = vec![(5, 0.9), (6, 0.8), (7, 0.7)];
        assert_eq!(collapse_list(list.clone(), &heads, 2), list[..2].to_vec());
        // non-empty map but no member in the list: identity on (id, score)
        let mut h2 = HashMap::new();
        h2.insert(99u64, 98u64);
        assert_eq!(collapse_list(list.clone(), &h2, 3), list);
    }
}

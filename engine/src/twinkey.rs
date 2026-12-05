//! TWINKEY -- the ONE definition of "same content" and "same source" shared by TWINCENSUS (offline
//! read-only scan) and TWINDEDUP (ingest-time `twin_of` link). The two builds must never count
//! different twins, so the census can predict the arm. Nothing else may define these rules.
//!
//! * `content_hash(content)` is blake3 over the exact UTF-8 body -- what
//!   `Node::new` and `Store::put_node` stamp into `Node.content_hash`
//!   (put_node re-stamps on every write). The census recomputes it from
//!   `content` and reports how many stored hashes disagree.
//! * `normalize_source_path` is LEXICAL only: no filesystem access, no symlink
//!   resolution, no case folding, no percent-decoding.
//! * `source_path_key` is the key of a stored `Node.source` string: ingest
//!   writes `master:<id> (<path>)`; the id is provenance of the master row and
//!   is NOT part of the key.

/// Stable content hash of a node body. Same function as `Node::new`.
pub fn content_hash(content: &str) -> [u8; 32] {
    *blake3::hash(content.as_bytes()).as_bytes()
}

/// Normalize a source path lexically (no filesystem access, deterministic):
/// trim; `\` -> `/`; strip a `file://` prefix; collapse `//`; drop `.`
/// segments; resolve `..` against preceding segments (a leading `..` that
/// cannot resolve is kept); strip the trailing `/`. Case is PRESERVED (the
/// sources are case-sensitive filesystems). Returns None for an empty result.
pub fn normalize_source_path(raw: &str) -> Option<String> {
    let mut s = raw.trim().replace('\\', "/");
    if let Some(rest) = s.strip_prefix("file://") {
        s = rest.to_string();
    }
    if s.is_empty() {
        return None;
    }
    let absolute = s.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if matches!(stack.last(), Some(l) if *l != "..") {
                    stack.pop();
                } else if !absolute {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        return if absolute {
            Some("/".to_string())
        } else {
            None
        };
    }
    let joined = stack.join("/");
    Some(if absolute {
        format!("/{joined}")
    } else {
        joined
    })
}

/// The path key of a stored `Node.source` string. Ingest writes
/// `master:<id> (<path>)`; the id part is provenance of the master row and is
/// NOT part of the key (two master ids of the same file are exactly the dup
/// case). A bare path (no `master:` prefix) is used as-is. `master:<id>` with
/// no parenthesised path has no key.
pub fn source_path_key(source: &str) -> Option<String> {
    let s = source.trim();
    if let Some(rest) = s.strip_prefix("master:") {
        let open = rest.find(" (")?;
        let inner = rest[open + 2..].strip_suffix(')')?;
        return normalize_source_path(inner);
    }
    normalize_source_path(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_matches_node_new() {
        let n = crate::node::Node::new(
            1,
            "t",
            "hello body",
            "ns",
            crate::node::Class::Memory,
            "a",
            1,
        );
        assert_eq!(n.content_hash, content_hash("hello body"));
    }

    // --- the two tests below are copied verbatim from TWINDEDUP's twin.rs ---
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
}

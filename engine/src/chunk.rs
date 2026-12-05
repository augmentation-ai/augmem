//! CHUNK AT WRITE, RETURN THE PARENT.
//!
//! WHY THIS EXISTS. The truncation finding:
//! **96.7% of tokens are discarded at 128 wordpieces, 94.2% at 256, ~89% at
//! 512.** Raising the cap is a measured null -- the corpus is dominated by a
//! tail at p90 = 3,744 tokens and max 203,292 that no window setting reaches.
//! Chunking is the only general route out.
//!
//! WHY IT IS NOT THE MECHANISM THAT ALREADY FAILED. The earlier arm built 289,328 chunk vectors
//! over 91,674 documents, then collapsed them to ONE SCORE PER DOCUMENT before ranking (max-over-
//! chunks). Result: pooled 145 (73.6%) vs 142 (72.1%), better 7 / worse 10, d=17 against a pre-
//! registered MDE of 6, sign p=0.6291, at **98.0% slate churn**. The mechanism worked -- single-
//! chunk reproduction cosine 1.000000, median multi-chunk cosine gain +0.0426 -- and the ranking
//! did not convert it.
//!
//! So here the chunk is the **unit of retrieval**: its own row, its own id, its
//! own postings, ranked as itself. `Node::return_id()` reports the parent, and
//! dedup-to-parent happens AFTER ranking. Collapsing before ranking is the one
//! thing this module must never do, and `dedup_to_parents` below is written so
//! the order is visible in the signature.
//!
//! THIS IS A BET AND IS LABELLED ONE. That chunk-as-unit converts
//! where max-over-chunks did not is not measured. The falsifier is the chunked-versus-unchunked comparison.

#[cfg(test)]
use crate::node::Kind;
use crate::node::Node;

/// Window geometry. Defaults match the earlier arm EXACTLY so that any
/// comparison against its numbers is a comparison of the ranking mechanism and
/// not of the geometry -- changing both at once is how a null becomes
/// uninterpretable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkGeometry {
    /// Window width in whitespace tokens.
    pub width: usize,
    /// Advance between window starts. `width - stride` tokens overlap.
    pub stride: usize,
    /// Maximum chunks per parent. `None` = unbounded.
    ///
    /// The earlier arm capped at 16, which at p90 = 3,744 tokens truncates
    /// the very tail chunking exists to reach. V2 defaults to `None`: the cap
    /// was a cost control, and the design already conceded the storage.
    pub max_chunks: Option<usize>,
    /// Documents at or below this many tokens are not chunked at all. 68.8% of
    /// the master is single-chunk (median 12 chars / 6 wordpieces), so most
    /// rows must pass through untouched or the index triples for nothing.
    pub min_tokens_to_chunk: usize,
}

/// THE UNIT OF `width` IS WHITESPACE TOKENS, AND THE RATIO TO EVERY OTHER UNIT
/// IS MEASURED HERE SO THAT NOBODY ASSUMES IT AGAIN.
///
/// WHY THIS BLOCK EXISTS. `an internal note` quoted this corpus's p90 as 461 and
/// said in as many words that the conversion to wordpieces "was not measured",
/// assuming 1.3-1.5x. It was later measured and the assumption was off
/// by 3-4x, which put every length budget in this deployment out by roughly a factor
/// of four. Two different ratios came out of that, they are NOT
/// interchangeable, and confusing them is what this comment is for:
///
///   MiniLM WORDPIECES per whitespace token, n=8,000 ambient nodes, live
///   tokenizer over `index_text()` imported from the served `semidx_append.py`:
///       mean 6.504   p10 1.949   p50 4.258   p90 9.826
///       (internal encoder-length displacement analysis)
///
///   THIS ENGINE'S OWN LEXICAL TOKENS (`index::tokenize`: lowercase, split on
///   every non-alphanumeric, drop len <= 2) per whitespace token, measured on
///   all 23,629 documents of the exact corpus v2 ingested:
///       mean 1.892   p10 0.864   p50 1.335   p90 2.946
///       whitespace p50 83, p90 461 (reproducing the published 461 exactly,
///       which is how we know it is the same corpus)
///
/// WHY 126 IS NOT CHANGED, AND THE CLAIM THAT IT SHOULD BE IS WRONG. THAT REASONING IMPORTS A CAP
/// THIS ENGINE DOES NOT HAVE. Checked at the source, three independent ways:
///   1. THERE IS NO ENCODER. `Cargo.toml`'s dependency policy is explicit --
///      "no embedding model -> D3. No MiniLM, no ONNX runtime, no tokenizer
///      crate." `/version` on the running engine answers `"encoder":
///      "none-yet"`. With no tokenizer crate there is no wordpiece count here
///      to be capped.
///   2. NOTHING IS EMBEDDED. `Node::representation` is assigned `None` in
///      `Node::new` and is assigned nowhere else in the tree.
///   3. NOTHING TRUNCATES. `index::Weights::default()` sets
///      `truncate_tokens: 0`. The only 128 in the indexing path is a NEGTEST
///      (`main.rs`), which exists to prove the term becomes unreachable WHEN
///      truncation is on.
/// And even if a cap existed, 6.504x would be the wrong multiplier for it: the
/// consumers here count in this engine's lexical tokens, where the measured
/// ratio is 1.892x. Rewriting width against the wordpiece ratio would shrink
/// the window ~6.6x and multiply the row count for a constraint that does not
/// exist.
///
/// WHAT TO DO WHEN AN ENCODER IS ACTUALLY WIRED (E3). Re-derive `width` THEN,
/// from that encoder's own tokenizer, in that encoder's own units, against that
/// encoder's cap -- and record the measurement here the way this block does.
/// Do not carry either number above across to a different tokenizer; they are
/// properties of a tokenizer and a corpus together, not constants.
impl Default for ChunkGeometry {
    fn default() -> Self {
        ChunkGeometry {
            width: 126,
            stride: 96,
            max_chunks: None,
            min_tokens_to_chunk: 126,
        }
    }
}

/// One chunk, before it becomes a node: the byte span and the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub ix: u32,
    /// Byte span `[start, end)` into the parent's content, so a retrieved chunk
    /// is quoted exactly rather than approximately re-found.
    pub span: (u32, u32),
    pub text: String,
}

/// Split content into windows over whitespace tokens, carrying exact byte spans.
///
/// Returns an empty vec when the content is at or below
/// `min_tokens_to_chunk` -- the caller then stores the row unchunked.
pub fn split(content: &str, g: ChunkGeometry) -> Vec<Chunk> {
    assert!(g.width > 0, "width must be positive");
    assert!(
        g.stride > 0,
        "stride must be positive (a zero stride does not advance)"
    );

    // (byte_start, byte_end) of every whitespace-delimited token.
    let toks: Vec<(usize, usize)> = content
        .split_whitespace()
        .map(|t| {
            let start = t.as_ptr() as usize - content.as_ptr() as usize;
            (start, start + t.len())
        })
        .collect();

    if toks.len() <= g.min_tokens_to_chunk {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut start_tok = 0usize;
    while start_tok < toks.len() {
        let end_tok = (start_tok + g.width).min(toks.len());
        let b0 = toks[start_tok].0;
        let b1 = toks[end_tok - 1].1;
        out.push(Chunk {
            ix: out.len() as u32,
            span: (b0 as u32, b1 as u32),
            text: content[b0..b1].to_string(),
        });
        if let Some(cap) = g.max_chunks {
            if out.len() >= cap {
                break;
            }
        }
        if end_tok == toks.len() {
            break;
        }
        start_tok += g.stride;
    }
    out
}

/// Build the child rows for a parent. Ids are assigned by the caller's allocator
/// so this function stays pure and testable.
///
/// A chunk inherits the parent's `namespace`, `class`, `kind` and `actor` --
/// membership is a property of the material, and a chunk of an ambient node must
/// not land in a different index from its parent. It inherits the title too, so
/// the title weight (D8) applies to chunks as well.
pub fn chunk_nodes(
    parent: &Node,
    g: ChunkGeometry,
    next_id: impl FnMut() -> u64,
    now: i64,
) -> Vec<Node> {
    nodes_for(parent, split(&parent.content, g), next_id, now)
}

/// The same construction, over chunks the caller has ALREADY split.
///
/// `Store::put_document` needs the chunk count before it can reserve an id
/// block, and splitting twice to learn it would mean the ids and the text came
/// from two different calls to `split`. So the split is hoisted and this is the
/// single place a chunk becomes a node -- `chunk_nodes` above delegates here
/// rather than keeping a second copy of the inheritance rules, because two
/// copies of "what a chunk inherits" is exactly how a chunk ends up in a
/// different index from its parent.
pub fn nodes_for(
    parent: &Node,
    chunks: Vec<Chunk>,
    mut next_id: impl FnMut() -> u64,
    now: i64,
) -> Vec<Node> {
    chunks
        .into_iter()
        .map(|c| {
            let mut n = Node::new(
                next_id(),
                parent.title.clone(),
                c.text,
                parent.namespace.clone(),
                parent.class,
                parent.actor.clone(),
                now,
            );
            n.kind = parent.kind;
            n.source = parent.source.clone();
            n.organization = parent.organization.clone();
            n.memory_record = parent.memory_record.clone();
            // A chunk contains the same source evidence. Preserve its time,
            // provenance and access boundaries instead of Node::new defaults.
            // Keep the new chunk's storage timestamp and fresh representation.
            n.event_at = parent.event_at;
            n.source_local_time = parent.source_local_time.clone();
            n.conversation = parent.conversation.clone();
            n.project_navigation = parent.project_navigation.clone();
            n.owner_space = parent.owner_space.clone();
            n.acl_read = parent.acl_read.clone();
            n.acl_write = parent.acl_write.clone();
            n.reach = parent.reach;
            n.reach_reason = parent.reach_reason;
            n.reach_prior = parent.reach_prior;
            n.reach_changed_at = parent.reach_changed_at;
            n.state = parent.state.clone();
            n.valid_from = parent.valid_from;
            n.valid_to = parent.valid_to;
            n.invalidate_reason = parent.invalidate_reason.clone();
            n.superseded_by = parent.superseded_by;
            n.consolidated_into = parent.consolidated_into;
            n.derived_from = parent.derived_from.clone();
            n.verbatim = parent.verbatim;
            // A CHUNK IS IN THE SAME STORE AS ITS PARENT. `mem_type` decides
            // fast vs slow and therefore what may consolidate or demote a row;
            // a chunk that disagreed with its parent could be aged out from
            // under a document that stayed, which makes the parent silently
            // partial. Inherited here for the same reason `class` is.
            n.mem_type = parent.mem_type;
            n.parent = Some(parent.id);
            n.chunk_ix = Some(c.ix);
            n.chunk_span = Some(c.span);
            n.importance = parent.importance;
            n
        })
        .collect()
}

/// Collapse a RANKED slate to parents, keeping each parent's best-ranked chunk.
///
/// The argument is already ranked and the order is preserved -- that is the
/// whole point. Calling this before ranking reproduces the max-over-chunks
/// mechanism that measured null, so the contract is: rank first, then this.
pub fn dedup_to_parents(ranked: &[(u64, u64)]) -> Vec<u64> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (_row_id, return_id) in ranked {
        if seen.insert(*return_id) {
            out.push(*return_id);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Class;

    fn parent(content: &str) -> Node {
        Node::new(1, "t", content, "ns/x", Class::Memory, "agent:test", 0)
    }

    #[test]
    fn short_content_is_not_chunked() {
        let g = ChunkGeometry::default();
        assert!(
            split("a b c", g).is_empty(),
            "68.8% of the master is single-chunk"
        );
    }

    #[test]
    fn spans_quote_the_parent_exactly() {
        let content: String = (0..400).map(|i| format!("w{i} ")).collect();
        let g = ChunkGeometry {
            width: 50,
            stride: 40,
            max_chunks: None,
            min_tokens_to_chunk: 10,
        };
        let chunks = split(&content, g);
        assert!(chunks.len() > 1);
        for c in &chunks {
            let (a, b) = (c.span.0 as usize, c.span.1 as usize);
            assert_eq!(
                &content[a..b],
                c.text,
                "span must quote the parent byte-exactly"
            );
        }
    }

    #[test]
    fn every_token_is_covered_by_some_chunk() {
        // The truncation defect is tokens that no window reaches. With no cap,
        // coverage must be total -- this is the test that the defect is fixed.
        let content: String = (0..1000).map(|i| format!("w{i} ")).collect();
        let g = ChunkGeometry {
            width: 126,
            stride: 96,
            max_chunks: None,
            min_tokens_to_chunk: 126,
        };
        let chunks = split(&content, g);
        let last = chunks.last().expect("expected chunks");
        assert_eq!(
            last.span.1 as usize,
            content.trim_end().len(),
            "the final chunk must reach the end of the content"
        );
    }

    #[test]
    fn a_cap_is_what_reintroduces_the_defect() {
        let content: String = (0..1000).map(|i| format!("w{i} ")).collect();
        let capped = ChunkGeometry {
            width: 126,
            stride: 96,
            max_chunks: Some(2),
            min_tokens_to_chunk: 126,
        };
        let chunks = split(&content, capped);
        assert_eq!(chunks.len(), 2);
        assert!(
            (chunks.last().unwrap().span.1 as usize) < content.trim_end().len(),
            "a cap leaves tail tokens unreachable -- this is the 16-chunk cap's defect, asserted"
        );
    }

    #[test]
    fn chunks_inherit_membership_and_point_at_their_parent() {
        let content: String = (0..400).map(|i| format!("w{i} ")).collect();
        let p = parent(&content);
        let mut id = 100u64;
        let kids = chunk_nodes(
            &p,
            ChunkGeometry::default(),
            || {
                id += 1;
                id
            },
            7,
        );
        assert!(!kids.is_empty());
        for k in &kids {
            assert_eq!(k.parent, Some(p.id));
            assert_eq!(k.return_id(), p.id, "a chunk is RETURNED as its parent");
            assert!(k.is_chunk());
            assert_eq!(k.class, p.class);
            assert_eq!(k.namespace, p.namespace);
            assert_eq!(
                k.reach, p.reach,
                "a chunk must not land in a different index from its parent"
            );
            assert_eq!(k.title, p.title);
        }
        let ixs: Vec<u32> = kids.iter().map(|k| k.chunk_ix.unwrap()).collect();
        assert_eq!(ixs, (0..kids.len() as u32).collect::<Vec<_>>());
    }

    #[test]
    fn dedup_keeps_the_best_ranked_chunk_and_preserves_order() {
        // chunk rows 11,12 belong to parent 1; row 21 to parent 2.
        let ranked = vec![(12u64, 1u64), (21, 2), (11, 1)];
        assert_eq!(dedup_to_parents(&ranked), vec![1, 2]);
    }

    #[test]
    fn a_chunk_and_a_document_are_the_same_type() {
        // SPEC 3.8: this is what makes files/images cost nothing extra.
        let p = parent("short");
        assert!(!p.is_chunk());
        let mut c = parent("short");
        c.parent = Some(1);
        c.kind = Kind::File;
        assert!(c.is_chunk());
    }
}

#[cfg(test)]
mod source_metadata_regression_tests {
    use super::*;
    #[test]
    fn source_metadata_children_keep_scope_acl_and_lifecycle() {
        let content = (0..400).map(|n| format!("source{n} ")).collect::<String>();
        let mut p = Node::new(
            1,
            "restricted source",
            content,
            "project/fixture",
            crate::node::Class::Memory,
            "agent:fixture",
            1000,
        );
        p.owner_space = Some("fixture-space".into());
        p.acl_read = vec![crate::acl::Principal::parse("agent:allowed").unwrap()];
        p.acl_write = vec![crate::acl::Principal::parse("user:owner").unwrap()];
        p.event_at = Some(20.5);
        p.valid_from = 900;
        p.consolidated_into = Some(77);
        p.source_local_time = Some(crate::node::SourceLocalTime {
            schema: crate::node::SourceLocalTime::SCHEMA.into(),
            local_datetime: "2023-05-20T02:21".into(),
            timezone: "unspecified".into(),
            raw: "2023/05/20 (Sat) 02:21".into(),
        });
        p.reach = crate::node::Reach::Withheld;
        p.reach_reason = crate::node::ReachReason::OperatorWithheld;
        p.valid_to = Some(1100);
        p.state = crate::node::State::Retired {
            reason: "fixture".into(),
        };
        p.invalidate_reason = Some("fixture".into());
        let outsider = crate::acl::Requester::parse_header(
            "space=fixture-space;sub=agent:outsider;role=member",
        )
        .unwrap();
        let default_owner = crate::acl::Requester::default_owner();
        let mut id = 1;
        let children = chunk_nodes(
            &p,
            ChunkGeometry::default(),
            || {
                id += 1;
                id
            },
            1200,
        );
        assert!(!children.is_empty());
        let path = std::env::temp_dir().join(format!(
            "source-metadata-acl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        let mut store = crate::store::Store::open_native(&path).unwrap();
        let receipt = store
            .put_document(&p, ChunkGeometry::default(), 1200)
            .unwrap();
        store.commit().unwrap();
        drop(store);
        let store =
            crate::store::Store::open_native_readonly_file(&path.join("store.mdbx")).unwrap();
        assert!(!receipt.chunk_ids.is_empty());
        let saved = receipt
            .chunk_ids
            .iter()
            .map(|id| store.get_node(*id).unwrap().unwrap())
            .collect::<Vec<_>>();
        for c in children.into_iter().chain(saved) {
            assert_eq!(crate::scoped::scope_key(&c), crate::scoped::scope_key(&p));
            assert!(!crate::acl::can_read(&outsider, &c));
            assert!(!crate::acl::can_read(&default_owner, &c));
            assert_eq!(c.event_at, p.event_at);
            assert_eq!(c.valid_from, p.valid_from);
            assert_eq!(c.valid_to, p.valid_to);
            assert_eq!(c.source_local_time, p.source_local_time);
            assert_eq!(c.reach, p.reach);
            assert_eq!(c.reach_reason, p.reach_reason);
            assert_eq!(c.state, p.state);
            assert_eq!(c.consolidated_into, p.consolidated_into);
            assert!(!c.is_live());
            assert_eq!(c.created_at, 1200);
            let (start, end) = c.chunk_span.unwrap();
            assert_eq!(&p.content[start as usize..end as usize], c.content);
        }
    }
}

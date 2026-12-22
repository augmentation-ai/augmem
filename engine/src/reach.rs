//!
//! WHY THIS EXISTS AND WHY IT IS NOT A RANKING SCORE.
//!
//! The finding that forces chunking is I4: **96.7% of tokens are discarded at
//! 128 wordpieces**, 94.2% at 256, ~89% at 512, and raising the cap is a
//! measured null because the corpus is dominated by a tail (p90 = 3,744 tokens,
//! max 203,292) that no window setting reaches. That figure was measured on the
//! whole master corpus. It has never been measured on
//! the ambient partition specifically -- the 23,629 rows that are actually the
//! migration target.
//!
//! This module measures it, per arm, on the store as written.
//!
//! IT IS NOT AN ANSWER TO "DOES CHUNKING RETRIEVE BETTER". A number from this module must never be
//! quoted as a retrieval improvement. It is quoted as what it is: the ceiling moving.
//!
//! WHY IT NEEDS NO QUESTION SET. It is a property of the corpus and the write
//! geometry, so it has the full n=23,629 behind it rather than the n=2
//! scoreable rows the only independent-provenance instrument currently offers.
//! That is why it is worth measuring.

use crate::node::Node;
use crate::store::{Result, Store};
use std::collections::HashMap;

/// Per-arm reachability, all counts measured over the store as written.
#[derive(Debug, Default)]
pub struct ReachReport {
    /// Documents (non-chunk rows) considered.
    pub documents: u64,
    /// Total whitespace tokens across those documents. THE DENOMINATOR, and it
    /// is the same for both arms because both arms hold the same documents.
    pub tokens_total: u64,
    /// Tokens sitting inside at least one scoreable unit after truncation.
    pub tokens_reachable: u64,
    /// Documents every one of whose tokens is reachable.
    pub documents_fully_reachable: u64,
    /// Documents with at least one unreachable token.
    pub documents_truncated: u64,
    /// Token-count percentiles of the document population, so the tail this is
    /// about is visible in the same output rather than cited from elsewhere.
    pub p50_tokens: u64,
    pub p90_tokens: u64,
    pub max_tokens: u64,
}

impl ReachReport {
    pub fn reachable_fraction(&self) -> f64 {
        if self.tokens_total == 0 {
            return 0.0;
        }
        self.tokens_reachable as f64 / self.tokens_total as f64
    }
    /// The number I4 is stated in: the fraction DISCARDED.
    pub fn discarded_fraction(&self) -> f64 {
        1.0 - self.reachable_fraction()
    }
}

/// Byte offset of every whitespace token in `s`, plus its end.
fn token_spans(s: &str) -> Vec<(usize, usize)> {
    s.split_whitespace()
        .map(|t| {
            let start = t.as_ptr() as usize - s.as_ptr() as usize;
            (start, start + t.len())
        })
        .collect()
}

/// Measure reachability at truncation `truncate_tokens` (0 = no truncation).
///
/// A token is REACHABLE iff it falls inside some scoreable unit, after that
/// unit's own truncation. The scoreable units are exactly what `index.rs`
/// builds over: a chunked parent is not a unit (its chunks are), an unchunked
/// row is its own unit.
pub fn measure(store: &Store, truncate_tokens: usize) -> Result<ReachReport> {
    // Pass 1: the documents, and which of them are represented by chunks.
    let mut parents: HashMap<u64, String> = HashMap::new();
    let mut chunk_spans: HashMap<u64, Vec<(u32, u32)>> = HashMap::new();
    store.for_each_node(&mut |n: Node| {
        if !n.is_live() {
            return true;
        }
        match n.parent {
            Some(p) => chunk_spans
                .entry(p)
                .or_default()
                .push(n.chunk_span.unwrap_or((0, 0))),
            None => {
                parents.insert(n.id, n.content);
            }
        }
        true
    })?;

    let mut rep = ReachReport::default();
    let mut lens: Vec<u64> = Vec::with_capacity(parents.len());

    for (id, content) in &parents {
        let toks = token_spans(content);
        let n_toks = toks.len() as u64;
        rep.documents += 1;
        rep.tokens_total += n_toks;
        lens.push(n_toks);

        let reachable: u64 = match chunk_spans.get(id) {
            // UNCHUNKED: the document is its own unit and truncation bites
            // directly. This is the live system's shape.
            None => {
                if truncate_tokens == 0 {
                    n_toks
                } else {
                    n_toks.min(truncate_tokens as u64)
                }
            }
            // CHUNKED: each chunk is its own unit and truncates independently.
            // Union the covered token positions -- chunks OVERLAP by
            // `width - stride`, so summing their lengths would overcount and
            // could report >100% reachability, which is how a coverage metric
            // becomes a lie.
            Some(spans) => {
                // BINARY SEARCH, NOT A SCAN OVER EVERY TOKEN PER CHUNK.
                //
                // The first version of this loop walked all tokens for each
                // chunk. That is O(chunks x tokens), and on this corpus the
                // tail document is 203,292 tokens -- roughly 2,100 chunks --
                // so a single row cost ~4e8 iterations and the command hung.
                // The tokens are sorted by byte offset by construction, so the
                // covered range is two binary searches.
                let mut covered = vec![false; toks.len()];
                for (a, b) in spans {
                    let (a, b) = (*a as usize, *b as usize);
                    let lo = toks.partition_point(|(ts, _)| *ts < a);
                    let mut hi = toks.partition_point(|(_, te)| *te <= b);
                    if truncate_tokens > 0 {
                        hi = hi.min(lo.saturating_add(truncate_tokens));
                    }
                    for c in covered.iter_mut().take(hi).skip(lo) {
                        *c = true;
                    }
                }
                covered.iter().filter(|c| **c).count() as u64
            }
        };
        rep.tokens_reachable += reachable;
        if reachable >= n_toks {
            rep.documents_fully_reachable += 1;
        } else {
            rep.documents_truncated += 1;
        }
    }

    lens.sort_unstable();
    if !lens.is_empty() {
        rep.p50_tokens = lens[lens.len() / 2];
        rep.p90_tokens = lens[((lens.len() as f64 * 0.9) as usize).min(lens.len() - 1)];
        rep.max_tokens = *lens.last().unwrap();
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunk::ChunkGeometry;
    use crate::node::{Class, Node};

    fn scratch(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("augmem-reach-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    fn doc(id: u64, n_words: usize) -> Node {
        let body: String = (0..n_words).map(|i| format!("w{i} ")).collect();
        Node::new(
            id,
            "t",
            body.trim(),
            "personal/x",
            Class::Memory,
            "agent:test",
            0,
        )
    }

    #[test]
    fn truncation_discards_the_tail_when_the_document_is_the_unit() {
        let p = scratch("unchunked");
        let mut s = Store::open(&p, 1).expect("open");
        let d = doc(1, 1000);
        s.put_node(&d).expect("put");
        s.commit().expect("commit");
        let r = measure(&s, 128).expect("measure");
        assert_eq!(r.documents, 1);
        assert_eq!(r.tokens_total, 1000);
        assert_eq!(r.tokens_reachable, 128, "only the window is reachable");
        assert_eq!(r.documents_truncated, 1);
        // I4's shape: the great majority of the document is discarded.
        assert!(r.discarded_fraction() > 0.87);
        let _ = std::fs::remove_dir_all(&p);
    }

    #[test]
    fn chunking_at_write_makes_the_same_tail_reachable() {
        let p = scratch("chunked");
        let mut s = Store::open(&p, 1).expect("open");
        let id = s.alloc_ids(1);
        let d = doc(id, 1000);
        let r = s
            .put_document(&d, ChunkGeometry::default(), 0)
            .expect("put_document");
        assert!(r.chunk_ids.len() > 1);
        s.commit().expect("commit");
        let rep = measure(&s, 128).expect("measure");
        assert_eq!(
            rep.documents, 1,
            "the parent is the document; chunks are not counted as documents"
        );
        assert_eq!(
            rep.tokens_total, 1000,
            "the denominator is unchanged by the write geometry"
        );
        assert_eq!(
            rep.tokens_reachable, 1000,
            "every token is inside some chunk"
        );
        assert_eq!(rep.documents_truncated, 0);
        let _ = std::fs::remove_dir_all(&p);
    }

    #[test]
    fn overlapping_chunks_are_unioned_not_summed() {
        // width 126 / stride 96 overlaps by 30 tokens. Summing chunk lengths
        // would exceed the document length and report >100% reachability.
        let p = scratch("overlap");
        let mut s = Store::open(&p, 1).expect("open");
        let id = s.alloc_ids(1);
        let d = doc(id, 400);
        s.put_document(&d, ChunkGeometry::default(), 0)
            .expect("put_document");
        s.commit().expect("commit");
        let rep = measure(&s, 0).expect("measure");
        assert!(
            rep.reachable_fraction() <= 1.0,
            "coverage can never exceed 1.0"
        );
        assert_eq!(rep.tokens_reachable, rep.tokens_total);
        let _ = std::fs::remove_dir_all(&p);
    }
}

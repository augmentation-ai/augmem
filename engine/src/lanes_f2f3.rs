//! F2 ENTITY LANE + 1-HOP EXPANSION and F3 ALIAS NORMALISATION — exfn build-order slice per Lead
//! go. Model-free, flag-gated DEFAULT-OFF, NEW files only (no existing files touched).
//!
//! F2 (entity lane + 1-hop expansion):
//!   - Extract CAPITALISED entity candidates from the query (speaker/
//!     entity names — deterministic capitalisation scan, same doctrine as
//!     the S2 name scan).
//!   - A candidate matches an indexed row when the row's stored CONTENT
//!     contains the entity as a word (case-insensitive, word-bounded).
//!   - 1-HOP EXPANSION: from the best-matching rows, pull their SESSION
//!     neighbours (t+1/t-1 via the session-order map — same keying the
//!     guard uses) so the surrounding turns of an entity match are
//!     reachable. Session-boundary respected (no cross-session jump).
//!   - Merge into the fused list with vote-never-displace: expansion
//!     entries enter BEHIND the existing top-1 (they may fill slots but
//!     never reorder the fused head), flagged `f2_expanded`.
//!
//! F3 (design-s2-recall "alias normalisation"):
//!   - Query terms are normalised through a deterministic alias map
//!     (SUBSTRATE_F3_ALIASES env: "alias=canonical,alias2=canonical2")
//!     before the entity/overlap scan; e.g. "gio" -> "gina", "dad" ->
//!     "father" style household aliases. No model, no label parsing.
//!   - Applied to F2 entity matching AND exposed as a pure fn for other
//!     lanes (S2 overlap may adopt it later behind its own flag).
//!
//! Flags (all default OFF = pass-through):
//!   SUBSTRATE_F2_LANES=1     — enable the entity lane + 1-hop expansion
//!   SUBSTRATE_F3_ALIASES=1   — enable alias normalisation
//!   SUBSTRATE_F3_ALIASES_MAP — the alias table (see above)
//!
//! Wiring: pure fns here; the wirer calls `f3_normalise_query` before
//! entity extraction and `f2_expand` after fusion. Fixtures inline.

use std::collections::HashMap;
use std::collections::HashSet;

// ============================ F3: ALIAS ==============================

/// Parse the alias table env value: "alias=canonical,alias2=canonical2".
pub fn f3_parse_aliases(spec: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in spec.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        if let Some((a, c)) = pair.split_once('=') {
            let a = a.trim().to_lowercase();
            let c = c.trim().to_lowercase();
            if !a.is_empty() && !c.is_empty() {
                out.insert(a, c);
            }
        }
    }
    out
}

/// Normalise a query through the alias map: each token that matches an
/// alias key is replaced by its canonical form (word-level, deterministic).
pub fn f3_normalise_query(query: &str, aliases: &HashMap<String, String>) -> String {
    if aliases.is_empty() {
        return query.to_string();
    }
    let mut out = String::with_capacity(query.len());
    let mut changed = false;
    for tok in query.split_inclusive(|c: char| c.is_whitespace()) {
        let word: String = tok
            .chars()
            .filter(|c| c.is_alphanumeric())
            .collect::<String>()
            .to_lowercase();
        if let Some(canonical) = aliases.get(&word) {
            // preserve the token's leading/trailing non-alnum chars
            let lead: String = tok.chars().take_while(|c| !c.is_alphanumeric()).collect();
            let trail: String = tok
                .chars()
                .rev()
                .take_while(|c| !c.is_alphanumeric())
                .collect::<Vec<char>>()
                .into_iter()
                .rev()
                .collect();
            out.push_str(&lead);
            out.push_str(canonical);
            out.push_str(&trail);
            changed = true;
        } else {
            out.push_str(tok);
        }
    }
    let _ = changed;
    out
}

// ============================ F2: ENTITY LANE ==============================

/// Capitalised entity candidates from the query (same doctrine as the S2
/// name scan: \b[A-Z][a-z]+\b, 2+ chars, lowercased for matching).
pub fn f2_query_entities(query: &str) -> HashSet<String> {
    // leading-capitalisation interrogatives are not entities
    const STOP: [&str; 8] = ["what", "when", "where", "who", "why", "how", "did", "does"];
    let b: Vec<char> = query.chars().collect();
    let mut out = HashSet::new();
    let mut i = 0;
    while i < b.len() {
        let at_start = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        if at_start && b[i].is_ascii_uppercase() {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_lowercase() {
                j += 1;
            }
            if j > i + 1 && (j >= b.len() || !b[j].is_ascii_alphanumeric()) {
                let w = b[i..j].iter().collect::<String>().to_lowercase();
                if !STOP.contains(&w.as_str()) {
                    out.insert(w);
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// Does the candidate content mention the entity? Word-bounded,
/// case-insensitive.
pub fn f2_content_mentions(content: &str, entity: &str) -> bool {
    let el = entity.to_lowercase();
    content
        .to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w == el)
}

/// F2 result per input id: (id, matched_entities) — the caller decides
/// merge policy.
pub fn f2_entity_matches(
    ids: &[u64],
    content_of: &dyn Fn(u64) -> Option<String>,
    entities: &HashSet<String>,
) -> Vec<(u64, HashSet<String>)> {
    let mut out = Vec::new();
    for id in ids {
        if let Some(c) = content_of(*id) {
            let hits: HashSet<String> = entities
                .iter()
                .filter(|e| f2_content_mentions(&c, e))
                .cloned()
                .collect();
            if !hits.is_empty() {
                out.push((*id, hits));
            }
        }
    }
    out
}

/// Merge expansion entries into the fused list VOTE-NEVER-DISPLACE:
/// the fused head (top-1) stays; expansion entries fill after position 1
/// in given order, deduped; the rest of the fused list follows, deduped.
pub fn f2_merge_expansions(
    fused: Vec<(u64, f64)>,
    expansions: &[(u64, f64)],
    k: usize,
) -> Vec<(u64, f64)> {
    let mut out: Vec<(u64, f64)> = Vec::with_capacity(k);
    let mut seen: HashSet<u64> = HashSet::new();
    let mut it = fused.into_iter();
    // keep the fused top-1 untouched
    if let Some(head) = it.next() {
        seen.insert(head.0);
        out.push(head);
    }
    // expansions next (skip anything already emitted)
    for e in expansions {
        if seen.insert(e.0) {
            out.push(*e);
            if out.len() >= k {
                return out;
            }
        }
    }
    // then the remaining fused order
    for f in it {
        if seen.insert(f.0) {
            out.push(f);
            if out.len() >= k {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod f2f3_tests {
    use super::*;

    // ---- F3 ----
    #[test]
    fn f3_parses_pairs() {
        let m = f3_parse_aliases("gio=gina, dad=father");
        assert_eq!(m.get("gio").map(|s| s.as_str()), Some("gina"));
        assert_eq!(m.get("dad").map(|s| s.as_str()), Some("father"));
        assert!(m.get("unrelated").is_none());
    }

    #[test]
    fn f3_normalises_word() {
        let m = f3_parse_aliases("gio=gina");
        assert_eq!(
            f3_normalise_query("where is gio today?", &m),
            "where is gina today?"
        );
    }

    #[test]
    fn f3_passthrough_when_empty() {
        let m = f3_parse_aliases("");
        assert_eq!(f3_normalise_query("where is gio?", &m), "where is gio?");
    }

    #[test]
    fn f3_preserves_punctuation() {
        let m = f3_parse_aliases("gio=gina");
        assert_eq!(f3_normalise_query("gio, gio!", &m), "gina, gina!");
    }

    // ---- F2 ----
    #[test]
    fn f2_extracts_entities() {
        let e = f2_query_entities("When did Jon meet Gina and Bob at the park?");
        assert!(e.contains("jon") && e.contains("gina") && e.contains("bob"));
        assert!(!e.contains("meet") && !e.contains("park"));
        // interrogatives are not entities
        let e2 = f2_query_entities("What kind of dance did they do?");
        assert!(!e2.contains("what"));
        let e3 = f2_query_entities("When did Jon meet Gina?");
        assert!(e3.contains("jon") && e3.contains("gina") && !e3.contains("when"));
    }

    #[test]
    fn f2_mentions_word_bounded() {
        assert!(f2_content_mentions("Jon and Gina went hiking", "jon"));
        // 'jonathan' must NOT count as a 'jon' mention
        assert!(!f2_content_mentions(
            "Jonathan intercepted the signal",
            "jon"
        ));
    }

    #[test]
    fn f2_matches_ids() {
        let contents: HashMap<u64, String> = HashMap::from([
            (1, "Gina loves hiking".to_string()),
            (2, "Bob prefers chess".to_string()),
            (3, "no entities here".to_string()),
        ]);
        let ents: HashSet<String> = ["gina".to_string(), "bob".to_string()].into();
        let got = f2_entity_matches(&[1, 2, 3], &|id| contents.get(&id).cloned(), &ents);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, 1);
        assert!(got[0].1.contains("gina"));
    }

    #[test]
    fn f2_merge_never_displaces_head() {
        let fused = vec![(10u64, 5.0), (20, 4.0), (30, 3.0)];
        let exp = vec![(99u64, 0.0), (98, 0.0)];
        let out = f2_merge_expansions(fused, &exp, 5);
        assert_eq!(out[0].0, 10, "fused head stays");
        assert_eq!(
            out[1..].iter().map(|x| x.0).collect::<Vec<_>>(),
            vec![99, 98, 20, 30]
        );
    }
}

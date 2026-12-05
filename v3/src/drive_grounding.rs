//! Lab design: customer drive + paired machine as current source of truth. Pure rerank step applied
//! AFTER V3 retrieval (retrieval itself unchanged). Inputs come from a trusted provider
//! implementing Dot's drive_bridge contract (binding, authorized head, exact immutable revision
//! read). Content stays untrusted; this only changes ORDER and FLAGS.
//!
//! Rules: (1) a memory bound to a drive document whose CURRENT authorized head revision equals the
//! memory's revision and whose bytes hash matches is "grounded_current" and boosted; (2) a memory
//! whose document has a NEWER head revision is "stale_revision" and demoted, and the newer head
//! (if retrieved) outranks it; (3) a document deleted/inaccessible at head => "source_unavailable",
//! demoted but never treated as deletion authority; (4) unbound memories (chat-only) are untouched;
//! (5) recency boost decays with age of the head revision. Git auto-commit project folders on the
//! paired machine are a provider of the same shape (revision = commit id, head = branch tip).
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub struct Binding {
    pub doc_id: String,
    pub revision: String,
    pub sha256: String,
}
#[derive(Debug, Clone)]
pub struct Head {
    pub revision: String,
    pub sha256: String,
    pub modified_unix: i64,
    pub authorized: bool,
    pub exists: bool,
}
#[derive(Debug, Clone)]
pub struct Hit {
    pub id: u64,
    pub score: f64,
    pub binding: Option<Binding>,
}
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Grounding {
    GroundedCurrent,
    StaleRevision,
    SourceUnavailable,
    Unbound,
}
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub current_boost: f64,
    pub recency_boost: f64,
    pub half_life_days: f64,
    pub stale_penalty: f64,
    pub unavailable_penalty: f64,
}
impl Default for Policy {
    fn default() -> Self {
        Policy {
            current_boost: 0.15,
            recency_boost: 0.10,
            half_life_days: 30.0,
            stale_penalty: 0.35,
            unavailable_penalty: 0.25,
        }
    }
}

pub fn classify(h: &Hit, heads: &HashMap<String, Head>) -> Grounding {
    let Some(b) = &h.binding else {
        return Grounding::Unbound;
    };
    match heads.get(&b.doc_id) {
        Some(hd) if hd.exists && hd.authorized => {
            if hd.revision == b.revision && hd.sha256 == b.sha256 {
                Grounding::GroundedCurrent
            } else {
                Grounding::StaleRevision
            }
        }
        _ => Grounding::SourceUnavailable,
    }
}
/// Returns hits re-ordered with their grounding class. Scores are relative (relevance-first): a
/// grounded/recency boost is multiplicative on relevance, so drive recency never surfaces irrelevant files.
pub fn rerank(
    hits: &[Hit],
    heads: &HashMap<String, Head>,
    now_unix: i64,
    p: Policy,
) -> Vec<(Hit, Grounding, f64)> {
    let mut out: Vec<(Hit, Grounding, f64)> = hits
        .iter()
        .map(|h| {
            let g = classify(h, heads);
            let mult = match g {
                Grounding::GroundedCurrent => {
                    let hd = &heads[&h.binding.as_ref().unwrap().doc_id];
                    let age_days = ((now_unix - hd.modified_unix).max(0) as f64) / 86_400.0;
                    1.0 + p.current_boost
                        + p.recency_boost * 0.5f64.powf(age_days / p.half_life_days)
                }
                Grounding::StaleRevision => 1.0 - p.stale_penalty,
                Grounding::SourceUnavailable => 1.0 - p.unavailable_penalty,
                Grounding::Unbound => 1.0,
            };
            (h.clone(), g, h.score * mult)
        })
        .collect();
    out.sort_by(|a, b| {
        b.2.partial_cmp(&a.2)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.0.id.cmp(&b.0.id))
    });
    out
}

/// Lab flag (default off): SUBSTRATE_V3_DRIVE_GROUNDING=1 reorders /context V3 candidates by drive grounding.
pub fn enabled() -> bool {
    std::env::var("SUBSTRATE_V3_DRIVE_GROUNDING")
        .map(|v| v == "1")
        .unwrap_or(false)
}
pub const HEADS: &str = "v3_drive_heads";
/// Writer convention (lab): a drive-synced node carries `[drive_doc=ID; drive_rev=REV; drive_sha256=HEX]` in its first line.
pub fn binding_of(n: &crate::node::Node) -> Option<Binding> {
    let line = n.content.lines().next()?.trim();
    let inner = line.strip_prefix("[drive_doc=")?.strip_suffix(']')?;
    let mut it = inner.split("; ");
    let doc = it.next()?.to_string();
    let rev = it.next()?.strip_prefix("drive_rev=")?.to_string();
    let sha = it.next()?.strip_prefix("drive_sha256=")?.to_string();
    Some(Binding {
        doc_id: doc,
        revision: rev,
        sha256: sha,
    })
}
/// Heads come from a native table filled by a trusted provider (none exists yet). Missing table => no heads.
pub fn heads_for(store: &crate::store::Store, docs: &[String]) -> HashMap<String, Head> {
    let mut out = HashMap::new();
    for d in docs {
        if let Ok(Some(raw)) = store.get_raw(HEADS, d.as_bytes()) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) {
                out.insert(
                    d.clone(),
                    Head {
                        revision: v["revision"].as_str().unwrap_or("").into(),
                        sha256: v["sha256"].as_str().unwrap_or("").into(),
                        modified_unix: v["modified_unix"].as_i64().unwrap_or(0),
                        authorized: v["authorized"].as_bool().unwrap_or(false),
                        exists: v["exists"].as_bool().unwrap_or(false),
                    },
                );
            }
        }
    }
    out
}
/// Reorder hydrated nodes; unbound nodes keep their relative order and score. Returns the grounding report.
pub fn rerank_nodes(
    store: &crate::store::Store,
    nodes: &[(crate::node::Node, f64)],
    now_unix: i64,
) -> (Vec<(crate::node::Node, f64)>, serde_json::Value) {
    let hits: Vec<Hit> = nodes
        .iter()
        .enumerate()
        .map(|(i, (n, _))| Hit {
            id: i as u64,
            score: 1.0 / (1.0 + i as f64),
            binding: binding_of(n),
        })
        .collect();
    let docs: Vec<String> = hits
        .iter()
        .filter_map(|h| h.binding.as_ref().map(|b| b.doc_id.clone()))
        .collect();
    if docs.is_empty() {
        return (
            nodes.to_vec(),
            serde_json::json!({"applied":false,"bound":0}),
        );
    }
    let heads = heads_for(store, &docs);
    let r = rerank(&hits, &heads, now_unix, Policy::default());
    let report = serde_json::json!({"applied":true,"bound":docs.len(),"classes":r.iter().map(|(h,g,_)| serde_json::json!([nodes[h.id as usize].0.id, format!("{g:?}")])).collect::<Vec<_>>()});
    (
        r.into_iter()
            .map(|(h, _, _)| nodes[h.id as usize].clone())
            .collect(),
        report,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn b(d: &str, r: &str) -> Option<Binding> {
        Some(Binding {
            doc_id: d.into(),
            revision: r.into(),
            sha256: format!("h{r}"),
        })
    }
    fn hd(r: &str, t: i64) -> Head {
        Head {
            revision: r.into(),
            sha256: format!("h{r}"),
            modified_unix: t,
            authorized: true,
            exists: true,
        }
    }
    const NOW: i64 = 1_800_000_000;
    #[test]
    fn newer_drive_revision_outranks_older_memory_and_flags_stale() {
        let heads = HashMap::from([("plan.md".to_string(), hd("r2", NOW - 86_400))]);
        let hits = vec![
            Hit {
                id: 1,
                score: 1.0,
                binding: b("plan.md", "r1"),
            },
            Hit {
                id: 2,
                score: 0.8,
                binding: b("plan.md", "r2"),
            },
        ];
        let r = rerank(&hits, &heads, NOW, Policy::default());
        assert_eq!(r[0].0.id, 2);
        assert_eq!(r[0].1, Grounding::GroundedCurrent);
        assert_eq!(r[1].1, Grounding::StaleRevision);
    }
    #[test]
    fn unbound_untouched_unavailable_demoted_not_deleted_and_relevance_dominates() {
        let mut heads = HashMap::from([("a".to_string(), hd("r1", NOW))]);
        heads.insert(
            "gone".into(),
            Head {
                exists: false,
                ..hd("r1", NOW)
            },
        );
        let hits = vec![
            Hit {
                id: 1,
                score: 0.2,
                binding: b("a", "r1"),
            },
            Hit {
                id: 2,
                score: 1.0,
                binding: None,
            },
            Hit {
                id: 3,
                score: 0.9,
                binding: b("gone", "r1"),
            },
        ];
        let r = rerank(&hits, &heads, NOW, Policy::default());
        assert_eq!(r[0].0.id, 2);
        assert_eq!(r[0].2, 1.0);
        assert_eq!(
            r.iter().find(|x| x.0.id == 3).unwrap().1,
            Grounding::SourceUnavailable
        );
        assert_eq!(r.len(), 3, "nothing is dropped or deleted");
        assert_eq!(
            r[2].0.id, 1,
            "a fresh but weakly relevant file does not jump a strong match"
        );
    }
    #[test]
    fn binding_header_parses_and_rejects_other_text() {
        let mut n = crate::node::Node::new(
            1,
            "t".to_string(),
            "[drive_doc=plan.md; drive_rev=r2; drive_sha256=abc]\nbody",
            "drive/x",
            crate::node::Class::Memory,
            "test",
            100,
        );
        assert_eq!(
            binding_of(&n),
            Some(Binding {
                doc_id: "plan.md".into(),
                revision: "r2".into(),
                sha256: "abc".into()
            })
        );
        n.content = "plain chat note".into();
        assert_eq!(binding_of(&n), None);
    }
    #[test]
    fn tampered_bytes_or_revoked_access_are_not_grounded() {
        let mut h = hd("r1", NOW);
        h.sha256 = "other".into();
        let heads = HashMap::from([
            ("a".to_string(), h),
            (
                "b".to_string(),
                Head {
                    authorized: false,
                    ..hd("r1", NOW)
                },
            ),
        ]);
        assert_eq!(
            classify(
                &Hit {
                    id: 1,
                    score: 1.0,
                    binding: b("a", "r1")
                },
                &heads
            ),
            Grounding::StaleRevision
        );
        assert_eq!(
            classify(
                &Hit {
                    id: 2,
                    score: 1.0,
                    binding: b("b", "r1")
                },
                &heads
            ),
            Grounding::SourceUnavailable
        );
    }
}

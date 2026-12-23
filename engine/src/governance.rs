//! Native zero-LLM Governance, Invariants Board, Session Bootstrap, Production
//! Retrieval Profile, and Lossless `<4 KB` `NOW.md` Rolling Compactor.
//!
//! Every check and compaction here is 100% deterministic Rust with cryptographic
//! SHA-256 receipts and zero LLM calls.

use crate::chunk::ChunkGeometry;
use crate::node::{Class, MemType, Node, Reach, ReachReason, State};
use crate::organization::Scope;
use crate::store::Store;
use crate::wiki_sync::{detect_inline_secret, slugify, sync_repo, SyncRepoOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Apply our full production retrieval defaults without clobbering any explicitly
/// set environment variable (`--profile production` / `AUGMEM_PROFILE=production`).
pub fn apply_production_profile() -> Vec<(&'static str, &'static str)> {
    const DEFAULTS: &[(&str, &str)] = &[
        ("SUBSTRATE_BM25_K1", "0.8"),
        ("SUBSTRATE_BM25_B", "0.5"),
        ("SUBSTRATE_LANES_TEMPORAL", "1"),
        ("SUBSTRATE_S2", "1"),
        ("SUBSTRATE_S2_GUARD", "1"),
        ("SUBSTRATE_S2_POOL", "200"),
        ("SUBSTRATE_WINDOW_FILTER", "1"),
        ("SUBSTRATE_WINDOW_EXT", "1"),
        ("SUBSTRATE_CTX_CURRENT_ONLY", "1"),
        ("SUBSTRATE_V3_ANSWER_GUIDE", "1"),
        ("SUBSTRATE_V3_EVIDENCE_GATE", "1"),
        ("SUBSTRATE_V3_EVIDENCE_RECEIPT", "1"),
        ("SUBSTRATE_V3_LEDGER_ROUTES", "1"),
        ("SUBSTRATE_V3_LOOKUP_K", "12"),
        ("SUBSTRATE_V3_OPEN_K", "12"),
        ("SUBSTRATE_V3_AGG_SESSIONS", "10"),
        ("SUBSTRATE_V3_EXCERPT_BYTES", "2000"),
        ("SUBSTRATE_KALM_DOC_WINDOW", "1"),
        ("SUBSTRATE_KALM_RECALL_TOPK", "50"),
        ("SUBSTRATE_RERANK_POOL", "50"),
        ("SUBSTRATE_NS_FAM_CAP", "2"),
        ("SUBSTRATE_MMR_POOL", "24"),
        ("SUBSTRATE_ABSTAIN_ENTITY", "1"),
        ("SUBSTRATE_RECALL_V2", "refmap,correction,abstain,diversity"),
        ("SUBSTRATE_RECALL_FEEDBACK", "1"),
        ("SUBSTRATE_FSRS", "1"),
        ("AUG_MEMORY_QUERY_VECTOR_REUSE", "1"),
    ];
    let mut applied = Vec::new();
    for &(k, v) in DEFAULTS {
        if std::env::var_os(k).is_none() {
            // Safe here: called during single-threaded startup before worker threads spawn.
            std::env::set_var(k, v);
            applied.push((k, v));
        }
    }
    applied
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn tokenize_keywords(text: &str) -> BTreeSet<String> {
    const STOP: &[&str] = &[
        "the", "and", "for", "with", "that", "this", "from", "into", "when", "will", "must",
        "should", "never", "always", "decision", "decided", "project", "why", "use", "using",
        "are", "was", "were", "have", "has", "not", "all", "any", "only", "but", "about", "our",
    ];
    let mut tokens = BTreeSet::new();
    let mut previous = None;
    for c in text.chars() {
        if matches!(c, '\u{3400}'..='\u{9fff}' | '\u{3040}'..='\u{30ff}' | '\u{ac00}'..='\u{d7af}')
        {
            if let Some(p) = previous {
                tokens.insert(format!("{p}{c}"));
            }
            previous = Some(c);
        } else {
            previous = None;
        }
    }
    tokens.extend(
        text.split(|c: char| !c.is_alphanumeric())
            .map(str::to_lowercase)
            .filter(|t| t.chars().count() >= 4 && !STOP.contains(&t.as_str())),
    );
    tokens
}

fn same_subject(a: &BTreeSet<String>, b: &BTreeSet<String>) -> bool {
    let common = |word: &str| a.contains(word) && b.contains(word);
    (["main", "primary", "default", "production"]
        .iter()
        .any(|w| common(w))
        && [
            "database",
            "language",
            "framework",
            "provider",
            "region",
            "backend",
            "storage",
        ]
        .iter()
        .any(|w| common(w)))
        || a.intersection(b)
            .filter(|word| !word.is_ascii() && word.chars().count() == 2)
            .count()
            >= 2
}

fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        inter / union
    }
}

/// Extract numeric decision IDs named in `Supersedes 123, 456:` prefixes.
pub fn parse_superseded_ids(content: &str) -> Vec<u64> {
    let trimmed = content.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    let Some(rest_idx) = lower.strip_prefix("supersedes ") else {
        return Vec::new();
    };
    let Some((head, _)) = rest_idx.split_once(':') else {
        return Vec::new();
    };
    if !head
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, ' ' | ',' | '#'))
    {
        return Vec::new();
    }
    head.split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<u64>().ok())
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionConflict {
    pub id: u64,
    pub overlap: f64,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecideRequest {
    pub content: String,
    pub project_id: Option<String>,
    pub supersedes: Vec<u64>,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecideOutcome {
    pub schema: String,
    pub status: String, // "saved" | "conflict_detected"
    pub saved_id: Option<u64>,
    pub supersedes: Vec<u64>,
    pub conflicts: Vec<DecisionConflict>,
    pub receipt_sha256: String,
}

/// Save a binding decision in `decisions` after running a deterministic conflict guard
/// against existing active (non-superseded) decisions.
pub fn decide(store: &mut Store, req: &DecideRequest) -> Result<DecideOutcome, String> {
    let trimmed = req.content.trim();
    if trimmed.is_empty() {
        return Err("decision content must be non-empty".into());
    }
    if let Some(rest) = trimmed
        .to_ascii_lowercase()
        .strip_prefix("supersedes ")
        .and_then(|r| r.split_once(':'))
    {
        let (head, body) = rest;
        if head
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, ' ' | ',' | '#'))
        {
            for tok in head.split(|c: char| !c.is_ascii_digit()) {
                if !tok.is_empty() && tok.parse::<u64>().is_err() {
                    return Err(format!("invalid decision ID in Supersedes header: {tok}"));
                }
            }
            if body.trim().is_empty() {
                return Err("decision content after Supersedes header must be non-empty".into());
            }
        }
    }
    if let Some(kind) = detect_inline_secret(trimmed) {
        return Err(format!(
            "refused decision containing secret pattern: {kind}"
        ));
    }

    let mut all_decisions: Vec<Node> = Vec::new();
    store
        .for_each_node_strict(&mut |n| {
            if n.state == State::Live
                && n.parent.is_none()
                && n.namespace == "decisions"
                && n.organization.as_ref().map(|o| o.project_id()) == req.project_id.as_deref()
            {
                all_decisions.push(n);
            }
            true
        })
        .map_err(|e| format!("failed scanning decisions: {e}"))?;

    // Validate every superseded target is an existing live decision in the EXACT same optional
    // project scope (global `None` only matches global `None`; project `Some(p)` only matches `Some(p)`).
    let valid_decision_ids: BTreeSet<u64> = all_decisions.iter().map(|n| n.id).collect();
    let mut superseded_set: BTreeSet<u64> = BTreeSet::new();
    for existing in &all_decisions {
        for sid in parse_superseded_ids(&existing.content) {
            if sid < existing.id && valid_decision_ids.contains(&sid) {
                superseded_set.insert(sid);
            }
        }
    }

    let mut explicit_supersedes = req.supersedes.clone();
    explicit_supersedes.extend(parse_superseded_ids(trimmed));
    explicit_supersedes.sort_unstable();
    explicit_supersedes.dedup();

    for sid in &explicit_supersedes {
        if !valid_decision_ids.contains(sid) {
            return Err(format!(
                "cannot supersede #{sid}: target must be an existing live decision in the same project scope"
            ));
        }
    }

    let new_tokens = tokenize_keywords(trimmed);
    let mut conflicts: Vec<DecisionConflict> = Vec::new();
    for existing in &all_decisions {
        if superseded_set.contains(&existing.id) || explicit_supersedes.contains(&existing.id) {
            continue;
        }
        let ex_tokens = tokenize_keywords(&existing.content);
        let overlap = jaccard(&new_tokens, &ex_tokens);
        let shared = new_tokens.intersection(&ex_tokens).count();
        if (overlap >= 0.28 && shared >= 3) || same_subject(&new_tokens, &ex_tokens) {
            let preview: String = existing.content.chars().take(180).collect();
            conflicts.push(DecisionConflict {
                id: existing.id,
                overlap: (overlap * 1000.0).round() / 1000.0,
                preview,
            });
        }
    }
    conflicts.sort_by(|a, b| {
        b.overlap
            .total_cmp(&a.overlap)
            .then_with(|| a.id.cmp(&b.id))
    });

    if !conflicts.is_empty() {
        let receipt = sha256_hex(format!("conflict|{}|{}", trimmed, conflicts.len()).as_bytes());
        return Ok(DecideOutcome {
            schema: "augmem.decide/1".into(),
            status: "conflict_detected".into(),
            saved_id: None,
            supersedes: explicit_supersedes,
            conflicts,
            receipt_sha256: receipt,
        });
    }

    let final_content = if !explicit_supersedes.is_empty() {
        let trimmed = if parse_superseded_ids(trimmed).is_empty() {
            trimmed
        } else {
            trimmed.split_once(':').unwrap().1.trim_start()
        };
        let ids_str = explicit_supersedes
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        format!("Supersedes {ids_str}: {trimmed}")
    } else {
        trimmed.to_owned()
    };

    let now = unix_now();
    let id = store.alloc_ids(1);
    let title: String = final_content
        .lines()
        .next()
        .unwrap_or("Decision")
        .chars()
        .take(96)
        .collect();
    let mut n = Node::new(
        id,
        title,
        &final_content,
        "decisions",
        Class::Memory,
        "governance".to_owned(),
        now,
    );
    n.mem_type = MemType::Decision;
    n.importance = 0.95;
    if let Some(pid) = &req.project_id {
        n.organization =
            Some(Scope::new("local", pid).map_err(|e| format!("invalid project_id: {e}"))?);
    }
    store
        .put_document(&n, ChunkGeometry::default(), now)
        .map_err(|e| format!("failed saving decision: {e}"))?;
    store
        .commit()
        .map_err(|e| format!("failed committing decision: {e}"))?;

    let receipt = sha256_hex(format!("saved|{id}|{final_content}").as_bytes());
    Ok(DecideOutcome {
        schema: "augmem.decide/1".into(),
        status: "saved".into(),
        saved_id: Some(id),
        supersedes: explicit_supersedes,
        conflicts,
        receipt_sha256: receipt,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinOutcome {
    pub schema: String,
    pub status: String, // "saved" | "already_pinned"
    pub id: u64,
    pub receipt_sha256: String,
}

/// Save a standing rule into the `pinned` namespace (idempotent on exact content match).
pub fn pin_rule(
    store: &mut Store,
    content: &str,
    project_id: Option<&str>,
) -> Result<PinOutcome, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("pinned rule content must be non-empty".into());
    }
    if let Some(kind) = detect_inline_secret(trimmed) {
        return Err(format!(
            "refused pinned rule containing secret pattern: {kind}"
        ));
    }
    let mut existing_id: Option<u64> = None;
    store
        .for_each_node_strict(&mut |n| {
            if n.state == State::Live
                && n.parent.is_none()
                && n.namespace == "pinned"
                && n.content.trim() == trimmed
                && n.organization.as_ref().map(|o| o.project_id()) == project_id
            {
                existing_id = Some(n.id);
                return false;
            }
            true
        })
        .map_err(|e| format!("failed scanning pinned rules: {e}"))?;

    if let Some(id) = existing_id {
        return Ok(PinOutcome {
            schema: "augmem.pin/1".into(),
            status: "already_pinned".into(),
            id,
            receipt_sha256: sha256_hex(format!("already|{id}|{trimmed}").as_bytes()),
        });
    }

    let now = unix_now();
    let id = store.alloc_ids(1);
    let title: String = trimmed
        .lines()
        .next()
        .unwrap_or("Pinned rule")
        .chars()
        .take(96)
        .collect();
    let mut n = Node::new(
        id,
        title,
        trimmed,
        "pinned",
        Class::Memory,
        "governance".to_owned(),
        now,
    );
    n.mem_type = MemType::Rule;
    n.importance = 1.0;
    if let Some(pid) = project_id {
        n.organization =
            Some(Scope::new("local", pid).map_err(|e| format!("invalid project_id: {e}"))?);
    }
    store
        .put_document(&n, ChunkGeometry::default(), now)
        .map_err(|e| format!("failed saving pinned rule: {e}"))?;
    store
        .commit()
        .map_err(|e| format!("failed committing pinned rule: {e}"))?;
    Ok(PinOutcome {
        schema: "augmem.pin/1".into(),
        status: "saved".into(),
        id,
        receipt_sha256: sha256_hex(format!("saved|{id}|{trimmed}").as_bytes()),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapRecord {
    pub id: u64,
    pub namespace: String,
    pub title: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapPacket {
    pub schema: String,
    pub project_id: Option<String>,
    pub pinned: Vec<BootstrapRecord>,
    pub active_decisions: Vec<BootstrapRecord>,
    pub wiki_namespaces: BTreeMap<String, usize>,
    pub skill_namespaces: BTreeMap<String, usize>,
    pub git_namespaces: BTreeMap<String, usize>,
    pub recent_lessons: Vec<BootstrapRecord>,
    pub markdown: String,
    pub receipt_sha256: String,
}

/// Generate a deterministic session-start priming packet: pinned rules, active
/// (non-superseded) decisions, synced wiki/skills/git inventory, and recent lessons.
pub fn bootstrap(
    store: &Store,
    project_id: Option<&str>,
    limit: usize,
) -> Result<BootstrapPacket, String> {
    let cap = limit.clamp(1, 200);
    let mut pinned = Vec::new();
    let mut decisions_all: Vec<(Option<String>, BootstrapRecord)> = Vec::new();
    let mut wiki_namespaces: BTreeMap<String, usize> = BTreeMap::new();
    let mut skill_namespaces: BTreeMap<String, usize> = BTreeMap::new();
    let mut git_namespaces: BTreeMap<String, usize> = BTreeMap::new();
    let mut lessons = Vec::new();

    store
        .for_each_node_strict(&mut |n| {
            if n.state != State::Live || n.parent.is_some() {
                return true;
            }
            if let Some(pid) = project_id {
                if n.organization.as_ref().map(|o| o.project_id()) != Some(pid)
                    && n.namespace != "pinned"
                {
                    return true;
                }
            }
            if n.namespace == "pinned" {
                pinned.push(BootstrapRecord {
                    id: n.id,
                    namespace: n.namespace,
                    title: n.title,
                    content: n.content,
                });
            } else if n.namespace == "decisions" {
                let proj = n.organization.as_ref().map(|o| o.project_id().to_owned());
                decisions_all.push((
                    proj,
                    BootstrapRecord {
                        id: n.id,
                        namespace: n.namespace,
                        title: n.title,
                        content: n.content,
                    },
                ));
            } else if n.namespace.starts_with("wiki/") {
                *wiki_namespaces.entry(n.namespace).or_insert(0) += 1;
            } else if n.namespace.starts_with("skills/") {
                *skill_namespaces.entry(n.namespace).or_insert(0) += 1;
            } else if n.namespace.starts_with("git/") {
                *git_namespaces.entry(n.namespace).or_insert(0) += 1;
            } else if n.namespace == "lessons" || n.namespace.starts_with("lessons/") {
                lessons.push(BootstrapRecord {
                    id: n.id,
                    namespace: n.namespace,
                    title: n.title,
                    content: n.content,
                });
            }
            true
        })
        .map_err(|e| format!("bootstrap scan failed: {e}"))?;

    let decision_projects: BTreeMap<u64, Option<String>> = decisions_all
        .iter()
        .map(|(proj, rec)| (rec.id, proj.clone()))
        .collect();
    let mut superseded_ids: BTreeSet<u64> = BTreeSet::new();
    for (cur_proj, rec) in &decisions_all {
        for old_id in parse_superseded_ids(&rec.content) {
            if old_id < rec.id && decision_projects.get(&old_id) == Some(cur_proj) {
                superseded_ids.insert(old_id);
            }
        }
    }

    pinned.sort_by_key(|r| r.id);
    let mut active_decisions: Vec<BootstrapRecord> = decisions_all
        .into_iter()
        .map(|(_, r)| r)
        .filter(|r| !superseded_ids.contains(&r.id))
        .collect();
    active_decisions.sort_by_key(|r| std::cmp::Reverse(r.id));
    active_decisions.truncate(cap);

    lessons.sort_by_key(|r| std::cmp::Reverse(r.id));
    lessons.truncate(cap.min(20));

    let mut md = String::new();
    md.push_str("# Augmem Session Bootstrap\n\n");
    if let Some(pid) = project_id {
        md.push_str(&format!("Project scope: `{pid}`\n\n"));
    }
    md.push_str(&format!("## Pinned Rules ({})\n", pinned.len()));
    for r in &pinned {
        md.push_str(&format!("- [#{id}] {c}\n", id = r.id, c = r.content.trim()));
    }
    md.push_str(&format!(
        "\n## Active Decisions ({})\n",
        active_decisions.len()
    ));
    for r in &active_decisions {
        md.push_str(&format!("- [#{id}] {c}\n", id = r.id, c = r.content.trim()));
    }
    if !wiki_namespaces.is_empty() || !skill_namespaces.is_empty() || !git_namespaces.is_empty() {
        md.push_str("\n## Synced Repository Knowledge\n");
        for (ns, cnt) in &wiki_namespaces {
            md.push_str(&format!("- `{ns}`: {cnt} sections\n"));
        }
        for (ns, cnt) in &skill_namespaces {
            md.push_str(&format!("- `{ns}`: {cnt} skills\n"));
        }
        for (ns, cnt) in &git_namespaces {
            md.push_str(&format!("- `{ns}`: {cnt} commit digests\n"));
        }
    }
    if !lessons.is_empty() {
        md.push_str(&format!("\n## Recent Lessons ({})\n", lessons.len()));
        for r in &lessons {
            md.push_str(&format!("- [#{id}] {c}\n", id = r.id, c = r.content.trim()));
        }
    }

    let receipt = sha256_hex(md.as_bytes());
    Ok(BootstrapPacket {
        schema: "augmem.bootstrap/1".into(),
        project_id: project_id.map(str::to_owned),
        pinned,
        active_decisions,
        wiki_namespaces,
        skill_namespaces,
        git_namespaces,
        recent_lessons: lessons,
        markdown: md,
        receipt_sha256: receipt,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantResult {
    pub id: String,
    pub status: String, // "HOLDS" | "WARN" | "VIOLATED"
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoardReport {
    pub schema: String,
    pub holding: usize,
    pub warnings: usize,
    pub violated: usize,
    pub total: usize,
    pub live_nodes: usize,
    pub namespaces: usize,
    pub invariants: Vec<InvariantResult>,
    pub markdown: String,
    pub receipt_sha256: String,
}

pub const ERA_NOTICE:&str = "Stored vectors use an incompatible encoder. Run augmem encode --force with the configured model and store, then restart the server.";

pub(crate) fn check_eras(
    store: &Store,
    active: impl FnOnce() -> Option<crate::encode::EraId>,
) -> Result<InvariantResult, String> {
    let mut first = None;
    let mut mixed = false;
    store
        .for_each_node_strict(&mut |n| {
            if n.is_live() {
                if let Some(rep) = n.representation {
                    mixed = *first.get_or_insert(rep.era()) != rep.era();
                }
            }
            !mixed
        })
        .map_err(|e| e.to_string())?;
    let (status, summary) = match first {
        None => ("HOLDS", "No stored vectors"),
        Some(_) if mixed => ("VIOLATED", ERA_NOTICE),
        Some(id) => match active() {
            None => ("WARN", "No available encoder to verify stored vectors"),
            Some(current) if id != current => ("VIOLATED", ERA_NOTICE),
            _ => ("HOLDS", "Stored vectors match the configured encoder"),
        },
    };
    Ok(InvariantResult {
        id: "INV-VECTOR-ERA".into(),
        status: status.into(),
        summary: summary.into(),
    })
}

pub fn vector_status(store: &Store) -> Result<InvariantResult, String> {
    // A server's encoder configuration stays fixed until restart.
    static ACTIVE: std::sync::OnceLock<Option<crate::encode::EraId>> = std::sync::OnceLock::new();
    check_eras(store, || *ACTIVE.get_or_init(crate::encode::configured_era))
}

pub fn warn_era(store: &Store) -> bool {
    match vector_status(store) {
        Ok(check) if check.status == "VIOLATED" => {
            eprintln!("augmem: {}", check.summary);
            true
        }
        Err(err) => {
            eprintln!("augmem: cannot verify vector era: {err}");
            false
        }
        _ => false,
    }
}

/// Deterministic zero-LLM Memory Invariants Board (`augmem board` / MCP `memory_board`).
pub fn run_board(
    store: &Store,
    store_path: Option<&Path>,
    project_id: Option<&str>,
) -> Result<BoardReport, String> {
    let mut live_nodes = 0usize;
    let mut namespaces: BTreeSet<String> = BTreeSet::new();
    let mut secret_hits: Vec<(u64, &'static str)> = Vec::new();
    let mut hash_counts: BTreeMap<(String, Option<String>, String), Vec<u64>> = BTreeMap::new();
    let mut wiki_count = 0usize;
    let mut skill_count = 0usize;
    let mut git_count = 0usize;
    let mut decisions: Vec<Node> = Vec::new();

    store
        .for_each_node_strict(&mut |n| {
            if n.state != State::Live || n.parent.is_some() {
                return true;
            }
            if let Some(pid) = project_id {
                if n.organization.as_ref().map(|o| o.project_id()) != Some(pid)
                    && n.namespace != "pinned"
                {
                    return true;
                }
            }
            live_nodes += 1;
            namespaces.insert(n.namespace.clone());
            if let Some(kind) = detect_inline_secret(&n.content) {
                secret_hits.push((n.id, kind));
            }
            let norm_hash = sha256_hex(n.content.trim().as_bytes());
            let proj_key = n.organization.as_ref().map(|o| o.project_id().to_owned());
            hash_counts
                .entry((n.namespace.clone(), proj_key, norm_hash))
                .or_default()
                .push(n.id);
            if n.namespace.starts_with("wiki/") {
                wiki_count += 1;
            } else if n.namespace.starts_with("skills/") {
                skill_count += 1;
            } else if n.namespace.starts_with("git/") {
                git_count += 1;
            } else if n.namespace == "decisions" {
                decisions.push(n);
            }
            true
        })
        .map_err(|e| format!("board scan failed: {e}"))?;

    let decision_projects: BTreeMap<u64, Option<String>> = decisions
        .iter()
        .map(|n| {
            (
                n.id,
                n.organization.as_ref().map(|o| o.project_id().to_owned()),
            )
        })
        .collect();
    let mut superseded: BTreeSet<u64> = BTreeSet::new();
    for n in &decisions {
        let cur_proj = n.organization.as_ref().map(|o| o.project_id().to_owned());
        for old_id in parse_superseded_ids(&n.content) {
            if old_id < n.id && decision_projects.get(&old_id) == Some(&cur_proj) {
                superseded.insert(old_id);
            }
        }
    }

    let mut invariants = Vec::new();

    // 1. Store integrity
    invariants.push(InvariantResult {
        id: "INV-STORE-INTEGRITY".into(),
        status: "HOLDS".into(),
        summary: format!(
            "strict decode clean across {live_nodes} live root document(s) in {} namespace(s) (backend={})",
            namespaces.len(),
            store.backend_name()
        ),
    });

    // 2. Secret hygiene (never prints secret text!)
    if secret_hits.is_empty() {
        invariants.push(InvariantResult {
            id: "INV-SECRET-HYGIENE".into(),
            status: "HOLDS".into(),
            summary: "0 secret-shaped tokens detected across live nodes".into(),
        });
    } else {
        let sample = secret_hits
            .iter()
            .take(5)
            .map(|(id, kind)| format!("#{id}({kind})"))
            .collect::<Vec<_>>()
            .join(", ");
        invariants.push(InvariantResult {
            id: "INV-SECRET-HYGIENE".into(),
            status: "VIOLATED".into(),
            summary: format!(
                "{} live node(s) matched secret pattern(s): {sample} (values never printed)",
                secret_hits.len()
            ),
        });
    }

    // 3. Decision conflict hygiene (exact same optional project scope only)
    let active_decisions: Vec<&Node> = decisions
        .iter()
        .filter(|d| !superseded.contains(&d.id))
        .collect();
    let mut conflict_pairs = 0usize;
    for i in 0..active_decisions.len() {
        let pi = active_decisions[i]
            .organization
            .as_ref()
            .map(|o| o.project_id());
        let ti = tokenize_keywords(&active_decisions[i].content);
        for j in (i + 1)..active_decisions.len() {
            let pj = active_decisions[j]
                .organization
                .as_ref()
                .map(|o| o.project_id());
            if pi != pj {
                continue;
            }
            let tj = tokenize_keywords(&active_decisions[j].content);
            if (jaccard(&ti, &tj) >= 0.28 && ti.intersection(&tj).count() >= 3)
                || same_subject(&ti, &tj)
            {
                conflict_pairs += 1;
            }
        }
    }
    invariants.push(InvariantResult {
        id: "INV-DECISIONS-HYGIENE".into(),
        status: if conflict_pairs == 0 { "HOLDS" } else { "WARN" }.into(),
        summary: format!(
            "{} active / {} superseded decision(s); {} high-overlap un-superseded pair(s)",
            active_decisions.len(),
            decisions.len().saturating_sub(active_decisions.len()),
            conflict_pairs
        ),
    });

    // 4. Duplicate health
    let dup_groups: usize = hash_counts.values().filter(|ids| ids.len() > 1).count();
    invariants.push(InvariantResult {
        id: "INV-DUPLICATE-HEALTH".into(),
        status: if dup_groups == 0 { "HOLDS" } else { "WARN" }.into(),
        summary: format!("{dup_groups} exact duplicate content group(s) across active nodes"),
    });

    // 5. Wiki/Skills/Git coverage
    invariants.push(InvariantResult {
        id: "INV-WIKI-COVERAGE".into(),
        status: "HOLDS".into(),
        summary: format!(
            "{wiki_count} wiki section(s), {skill_count} skill(s), {git_count} git digest(s) indexed"
        ),
    });

    // 6. Encryption & permissions posture
    let enc_label = if store.is_encrypted() {
        "AEAD v2 encrypted"
    } else {
        "plaintext v1"
    };
    let perm_note = store_path
        .and_then(|p| fs::symlink_metadata(p).ok())
        .map(|m| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                format!("mode {:04o}", m.permissions().mode() & 0o7777)
            }
            #[cfg(not(unix))]
            {
                let _ = m;
                "mode n/a".to_owned()
            }
        })
        .unwrap_or_else(|| "path unspecified".to_owned());
    invariants.push(InvariantResult {
        id: "INV-ENCRYPTION-POSTURE".into(),
        status: "HOLDS".into(),
        summary: format!("{enc_label} ({perm_note})"),
    });

    invariants.push(vector_status(store)?);
    let holding = invariants.iter().filter(|i| i.status == "HOLDS").count();
    let warnings = invariants.iter().filter(|i| i.status == "WARN").count();
    let violated = invariants.iter().filter(|i| i.status == "VIOLATED").count();
    let total = invariants.len();

    let mut md = String::new();
    md.push_str("# Augmem Invariants Board\n\n");
    md.push_str(&format!(
        "Summary: **{holding}/{total} hold**, **{violated} VIOLATED**, **{warnings} warning(s)**\n\n"
    ));
    md.push_str("| Invariant | Status | Summary |\n|---|---|---|\n");
    for inv in &invariants {
        md.push_str(&format!(
            "| `{}` | **{}** | {} |\n",
            inv.id, inv.status, inv.summary
        ));
    }

    let receipt = sha256_hex(md.as_bytes());
    Ok(BoardReport {
        schema: "augmem.board/1".into(),
        holding,
        warnings,
        violated,
        total,
        live_nodes,
        namespaces: namespaces.len(),
        invariants,
        markdown: md,
        receipt_sha256: receipt,
    })
}

/// Options for deterministic `<4 KB` `NOW.md` rolling compaction (`augmem compact-now`).
#[derive(Debug, Clone)]
pub struct CompactNowOptions {
    pub file: PathBuf,
    pub archive: PathBuf,
    pub max_bytes: usize,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactNowReport {
    pub schema: String,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub archive: PathBuf,
    pub archived_sections: usize,
    pub tokens_conserved: usize,
    pub dry_run: bool,
    pub changed: bool,
    pub receipt_sha256: String,
}

fn extract_receipt_tokens(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for raw in text.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '`' | '"' | '\'')
    }) {
        let tok = raw.trim_matches(|c: char| matches!(c, '.' | ':' | '!'));
        if tok.is_empty() {
            continue;
        }
        // Memory/issue IDs like #12345
        if let Some(digits) = tok.strip_prefix('#') {
            if (3..=7).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) {
                out.insert(tok.to_owned());
                continue;
            }
        }
        // Hex commit/digest prefixes (8..=64 lowercase hex with at least one digit and one hex letter, or >=12 hex)
        if (8..=64).contains(&tok.len())
            && tok.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
            let has_alpha = tok.bytes().any(|b| matches!(b, b'a'..=b'f'));
            if (has_digit && has_alpha) || tok.len() >= 12 {
                out.insert(tok.to_owned());
            }
        }
    }
    out
}

fn is_core_now_heading(heading: &str) -> bool {
    let l = heading.to_ascii_lowercase();
    l.contains("who i am")
        || l.contains("current goal")
        || l.contains("active")
        || l.contains("standing rule")
        || l.contains("rules")
        || l.contains("open")
        || l.contains("next")
}

/// Normalize a path cleanly for overlap detection even when the target does not yet exist.
fn resolve_path_for_overlap(p: &Path) -> Result<PathBuf, String> {
    if let Ok(canon) = p.canonicalize() {
        return Ok(canon);
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("cannot get cwd: {e}"))?
            .join(p)
    };
    let parent = abs
        .parent()
        .ok_or_else(|| format!("invalid path without parent: {}", p.display()))?;
    let name = abs
        .file_name()
        .ok_or_else(|| format!("invalid path without file name: {}", p.display()))?;
    if let Ok(canon_parent) = parent.canonicalize() {
        Ok(canon_parent.join(name))
    } else {
        Ok(abs)
    }
}

fn ensure_non_symlink_dir_nofollow(dir: &Path, label: &str) -> Result<(), String> {
    crate::http_auth::ensure_dir_no_symlink_ancestors(dir, false)
        .map_err(|e| format!("failed preparing {label} dir {}: {e}", dir.display()))
}

/// Losslessly compact a rolling `NOW.md` file under `max_bytes` (hard cap 4095 bytes)
/// while archiving displaced blocks and mechanically verifying 100% receipt token conservation.
fn read_regular_utf8_bounded(path: &Path, max_bytes: u64, label: &str) -> Result<String, String> {
    use std::io::Read;
    crate::augmemdb::refuse_symlink_ancestors(path)
        .map_err(|e| format!("failed opening {label} {}: {e}", path.display()))?;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("failed opening {label} {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed inspecting {label} {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{label} exceeds max allowed size ({max_bytes} bytes)"
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed reading {label} {}: {e}", path.display()))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "{label} exceeds max allowed size ({max_bytes} bytes)"
        ));
    }
    String::from_utf8(bytes)
        .map_err(|e| format!("invalid UTF-8 in {label} {}: {e}", path.display()))
}

pub fn compact_now(opts: &CompactNowOptions) -> Result<CompactNowReport, String> {
    if opts.max_bytes < 512 || opts.max_bytes > 4095 {
        return Err("max_bytes must be within 512..=4095".into());
    }
    crate::augmemdb::refuse_symlink_ancestors(&opts.file)
        .map_err(|e| format!("cannot inspect {}: {e}", opts.file.display()))?;
    crate::augmemdb::refuse_symlink_ancestors(&opts.archive)
        .map_err(|e| format!("cannot inspect {}: {e}", opts.archive.display()))?;
    let meta = fs::symlink_metadata(&opts.file)
        .map_err(|e| format!("cannot inspect {}: {e}", opts.file.display()))?;
    if !meta.file_type().is_file() {
        return Err("NOW.md target must be a regular non-symlink file".into());
    }
    let file_norm = resolve_path_for_overlap(&opts.file)?;
    let arch_norm = resolve_path_for_overlap(&opts.archive)?;
    if file_norm == arch_norm {
        return Err("refused compact-now: --file and --archive must be distinct paths".into());
    }
    if let Ok(ameta) = fs::symlink_metadata(&opts.archive) {
        if ameta.file_type().is_symlink() || !ameta.file_type().is_file() {
            return Err("archive path must be a regular non-symlink file".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.dev() == ameta.dev() && meta.ino() == ameta.ino() {
                return Err(
                    "refused compact-now: --file and --archive refer to the same underlying inode"
                        .into(),
                );
            }
        }
    }
    const MAX_COMPACT_INPUT_BYTES: u64 = 16 * 1024 * 1024;
    let input = read_regular_utf8_bounded(&opts.file, MAX_COMPACT_INPUT_BYTES, "NOW.md")?;
    if let Some(kind) = detect_inline_secret(&input) {
        return Err(format!(
            "refused compacting NOW.md containing secret pattern: {kind}"
        ));
    }
    let input_bytes = input.len();
    let input_tokens = extract_receipt_tokens(&input);

    if input_bytes <= opts.max_bytes {
        return Ok(CompactNowReport {
            schema: "augmem.compact-now/1".into(),
            input_bytes,
            output_bytes: input_bytes,
            archive: arch_norm,
            archived_sections: 0,
            tokens_conserved: input_tokens.len(),
            dry_run: opts.dry_run,
            changed: false,
            receipt_sha256: sha256_hex(input.as_bytes()),
        });
    }

    // Split into H1 preamble + H2 sections.
    let mut preamble = String::new();
    let mut sections: Vec<(String, String)> = Vec::new();
    let mut cur_head: Option<String> = None;
    let mut cur_body = String::new();
    for line in input.lines() {
        if line.starts_with("## ") {
            if let Some(h) = cur_head.take() {
                sections.push((h, cur_body.trim_end().to_owned()));
                cur_body.clear();
            }
            cur_head = Some(line.to_owned());
        } else if cur_head.is_some() {
            if !cur_body.is_empty() {
                cur_body.push('\n');
            }
            cur_body.push_str(line);
        } else {
            if !preamble.is_empty() {
                preamble.push('\n');
            }
            preamble.push_str(line);
        }
    }
    if let Some(h) = cur_head {
        sections.push((h, cur_body.trim_end().to_owned()));
    }

    let archive_name = arch_norm.display();
    let footer_sample = format!(
        "## Archive Receipt\n- Displaced 9999 section(s) -> `{archive_name}` (sha256 `0000000000000000`)\n"
    );
    let archive_footer_reserve = footer_sample.len() + 16;
    if archive_footer_reserve >= opts.max_bytes {
        return Err(format!(
            "max_bytes ({}) is too small to fit the archive receipt footer ({} bytes)",
            opts.max_bytes, archive_footer_reserve
        ));
    }
    let budget = opts.max_bytes.saturating_sub(archive_footer_reserve);

    // Partition into core (kept first) and chronological/older (displaced to archive as needed).
    let mut kept: Vec<(String, String)> = Vec::new();
    let mut displaced: Vec<(String, String)> = Vec::new();

    let mut used = preamble.len() + 2;
    for (idx, (h, b)) in sections.iter().enumerate() {
        let block_len = h.len() + b.len() + 4;
        let keep_priority = is_core_now_heading(h) || idx + 1 == sections.len();
        if keep_priority && used + block_len <= budget {
            kept.push((h.clone(), b.clone()));
            used += block_len;
        } else {
            displaced.push((h.clone(), b.clone()));
        }
    }
    // Fill remaining budget with newest non-core sections if space allows.
    let mut final_displaced = Vec::new();
    for (h, b) in displaced.into_iter().rev() {
        let block_len = h.len() + b.len() + 4;
        if used + block_len <= budget {
            kept.push((h, b));
            used += block_len;
        } else {
            final_displaced.push((h, b));
        }
    }
    final_displaced.reverse();

    // If still oversized (e.g., giant single preamble/section), truncate oldest lines into archive.
    let mut compacted = String::new();
    if !preamble.trim().is_empty() {
        compacted.push_str(preamble.trim_end());
        compacted.push_str("\n\n");
    }
    for (h, b) in &kept {
        compacted.push_str(h);
        compacted.push('\n');
        compacted.push_str(b);
        compacted.push_str("\n\n");
    }

    let mut archive_addition = String::new();
    for (h, b) in &final_displaced {
        let block = format!("{h}\n{b}\n");
        let bhash = sha256_hex(block.as_bytes());
        archive_addition.push_str(&format!(
            "\n<!-- augmem-now-archive-sha256:{bhash} -->\n{block}"
        ));
    }

    if compacted.len() + archive_footer_reserve > opts.max_bytes {
        // Move entire input into archive and keep bounded head so opts.max_bytes is strictly honored.
        let full_hash = sha256_hex(input.as_bytes());
        archive_addition.push_str(&format!(
            "\n<!-- augmem-now-archive-sha256:{full_hash} -->\n{input}\n"
        ));
        let keep_bytes = opts.max_bytes.saturating_sub(archive_footer_reserve);
        let mut cut = compacted.len().min(keep_bytes);
        while cut > 0 && !compacted.is_char_boundary(cut) {
            cut -= 1;
        }
        compacted.truncate(cut);
        compacted = compacted.trim_end().to_owned();
        if !compacted.is_empty() {
            compacted.push_str("\n\n");
        }
    }

    let arch_sha = sha256_hex(archive_addition.as_bytes());
    compacted.push_str(&format!(
        "## Archive Receipt\n- Displaced {} section(s) -> `{archive_name}` (sha256 `{}`)\n",
        final_displaced.len(),
        &arch_sha[..16]
    ));

    if compacted.len() > opts.max_bytes || compacted.len() > 4095 {
        return Err(format!(
            "compacted NOW.md exceeds cap ({} bytes > max_bytes {})",
            compacted.len(),
            opts.max_bytes
        ));
    }

    // Mechanically verify 100% Receipt Token Conservation across (compacted U existing_archive U archive_addition).
    const MAX_COMPACT_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
    let existing_archive = if opts.archive.exists() {
        read_regular_utf8_bounded(&opts.archive, MAX_COMPACT_ARCHIVE_BYTES, "archive")?
    } else {
        String::new()
    };
    let union_text = format!("{compacted}\n{existing_archive}\n{archive_addition}");
    let union_tokens = extract_receipt_tokens(&union_text);
    let missing: Vec<&String> = input_tokens.difference(&union_tokens).collect();
    if !missing.is_empty() {
        return Err(format!(
            "fail-closed: receipt token conservation failed ({} missing tokens, e.g. {})",
            missing.len(),
            missing[0]
        ));
    }

    if !opts.dry_run {
        struct TempFileGuard {
            path: PathBuf,
            armed: bool,
        }
        impl Drop for TempFileGuard {
            fn drop(&mut self) {
                if self.armed {
                    let _ = fs::remove_file(&self.path);
                }
            }
        }

        // Step 1: Reserve a brand-new exclusive temp file (O_CREAT|O_EXCL) in the target parent
        // directory BEFORE appending anything to the archive, so it can never overlap or truncate
        // `--file`, `--archive`, or any pre-existing hardlinked `*.tmp` file.
        let file_parent = opts
            .file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_non_symlink_dir_nofollow(file_parent, "--file")?;
        let mut reserved: Option<(PathBuf, fs::File)> = None;
        for attempt in 0u32..64 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let candidate = file_parent.join(format!(
                ".augmem-now-{}-{nanos}-{attempt}.tmp",
                std::process::id()
            ));
            let mut tmp_opts = OpenOptions::new();
            tmp_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                tmp_opts
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            match tmp_opts.open(&candidate) {
                Ok(f) => {
                    reserved = Some((candidate, f));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("failed reserving exclusive temp NOW.md: {e}")),
            }
        }
        let (tmp_path, mut tf) = reserved
            .ok_or_else(|| "failed reserving unique temporary file for NOW.md".to_owned())?;
        let mut tmp_guard = TempFileGuard {
            path: tmp_path,
            armed: true,
        };
        let tmp_meta = tf
            .metadata()
            .map_err(|e| format!("failed inspecting reserved temp NOW.md: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if tmp_meta.dev() == meta.dev() && tmp_meta.ino() == meta.ino() {
                return Err("refused compact-now: temp file overlaps --file inode".into());
            }
            if let Ok(ameta) = fs::symlink_metadata(&opts.archive) {
                if tmp_meta.dev() == ameta.dev() && tmp_meta.ino() == ameta.ino() {
                    return Err("refused compact-now: temp file overlaps --archive inode".into());
                }
            }
        }

        // Step 2: Write compacted content to the exclusive temp file and sync.
        tf.write_all(compacted.as_bytes())
            .and_then(|_| tf.sync_all())
            .map_err(|e| format!("failed writing temp NOW.md: {e}"))?;
        drop(tf);

        // Step 3: Append displaced blocks to archive (with live fd inode checks before any write).
        if let Some(parent) = opts.archive.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_non_symlink_dir_nofollow(parent, "--archive")?;
            }
        }
        if let Ok(ameta) = fs::symlink_metadata(&opts.archive) {
            if ameta.file_type().is_symlink() || !ameta.file_type().is_file() {
                return Err("archive path must be a regular non-symlink file".into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if (ameta.dev() == meta.dev() && ameta.ino() == meta.ino())
                    || (ameta.dev() == tmp_meta.dev() && ameta.ino() == tmp_meta.ino())
                {
                    return Err(
                        "refused compact-now: --archive inode overlaps --file or temp destination"
                            .into(),
                    );
                }
            }
        }
        if !archive_addition.is_empty() {
            let mut archive_opts = OpenOptions::new();
            archive_opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                archive_opts
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let mut af = archive_opts
                .open(&opts.archive)
                .map_err(|e| format!("failed opening archive: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let af_meta = af
                    .metadata()
                    .map_err(|e| format!("failed inspecting archive fd: {e}"))?;
                if (af_meta.dev() == meta.dev() && af_meta.ino() == meta.ino())
                    || (af_meta.dev() == tmp_meta.dev() && af_meta.ino() == tmp_meta.ino())
                {
                    return Err(
                        "refused compact-now: opened --archive inode overlaps --file or temp destination"
                            .into(),
                    );
                }
            }
            af.write_all(archive_addition.as_bytes())
                .and_then(|_| af.sync_all())
                .map_err(|e| format!("failed writing archive: {e}"))?;
        }

        // Step 4: Post-write on-disk readback verification BEFORE atomic rename.
        let on_disk_tmp = read_regular_utf8_bounded(&tmp_guard.path, 4096, "temp NOW.md")
            .map_err(|e| format!("post-write readback failed on temp NOW.md: {e}"))?;
        if on_disk_tmp != compacted
            || on_disk_tmp.len() > opts.max_bytes
            || on_disk_tmp.len() > 4095
        {
            return Err("fail-closed: post-write temp NOW.md verification failed".into());
        }
        let on_disk_archive = if opts.archive.exists() {
            read_regular_utf8_bounded(&opts.archive, MAX_COMPACT_ARCHIVE_BYTES, "archive")?
        } else {
            String::new()
        };
        if !existing_archive.is_empty() && !on_disk_archive.starts_with(&existing_archive) {
            return Err("fail-closed: post-write archive lost prior content".into());
        }
        if !archive_addition.is_empty() && !on_disk_archive.ends_with(&archive_addition) {
            return Err("fail-closed: post-write archive missing appended sections".into());
        }
        let post_union_tokens =
            extract_receipt_tokens(&format!("{on_disk_tmp}\n{on_disk_archive}"));
        let post_missing: Vec<&String> = input_tokens.difference(&post_union_tokens).collect();
        if !post_missing.is_empty() {
            return Err(format!(
                "fail-closed: post-write receipt token conservation failed ({} missing tokens, e.g. {})",
                post_missing.len(),
                post_missing[0]
            ));
        }

        // Step 5: Atomic commit after post-write proof holds.
        fs::rename(&tmp_guard.path, &opts.file)
            .map_err(|e| format!("atomic replace failed: {e}"))?;
        tmp_guard.armed = false;
    }

    Ok(CompactNowReport {
        schema: "augmem.compact-now/1".into(),
        input_bytes,
        output_bytes: compacted.len(),
        archive: arch_norm,
        archived_sections: final_displaced.len(),
        tokens_conserved: input_tokens.len(),
        dry_run: opts.dry_run,
        changed: true,
        receipt_sha256: sha256_hex(compacted.as_bytes()),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpkeepReport {
    pub schema: String,
    pub dry_run: bool,
    pub scanned_nodes: usize,
    pub duplicates_demoted: usize,
    pub decisions_linked: usize,
    pub protected_nodes: usize,
    pub receipt_sha256: String,
}

/// Deterministic zero-LLM memory upkeep (`augmem upkeep` / MCP `memory_upkeep`):
/// 1. Links `Supersedes <id>:` decisions onto older decision records (`superseded_by` + `State::Superseded`).
/// 2. Reversibly demotes exact content-hash duplicates within the same namespace to
///    `Reach::OnDemand` (`ReachReason::DuplicateOf`), keeping the earliest canonical record ambient.
/// 3. Never deletes records and never demotes `pinned` or `skills/*`.
pub fn upkeep(
    store: &mut Store,
    project_id: Option<&str>,
    dry_run: bool,
) -> Result<UpkeepReport, String> {
    let mut nodes: Vec<Node> = Vec::new();
    store
        .for_each_node_strict(&mut |n| {
            if n.state == State::Live && n.parent.is_none() {
                if let Some(pid) = project_id {
                    if n.organization.as_ref().map(|o| o.project_id()) != Some(pid)
                        && n.namespace != "pinned"
                    {
                        return true;
                    }
                }
                nodes.push(n);
            }
            true
        })
        .map_err(|e| format!("upkeep scan failed: {e}"))?;

    nodes.sort_by_key(|n| n.id);
    let scanned_nodes = nodes.len();

    // 1. Collect decision supersession edges (`old_id -> newer_id`) ONLY when `old_id` is ALSO
    // an older decision in `namespace == "decisions"` with the exact same project scope
    // (never allow superseding pinned rules, skills, or cross-project nodes).
    let decision_projects: BTreeMap<u64, Option<String>> = nodes
        .iter()
        .filter(|n| n.namespace == "decisions")
        .map(|n| {
            (
                n.id,
                n.organization.as_ref().map(|o| o.project_id().to_owned()),
            )
        })
        .collect();
    let mut supersede_map: BTreeMap<u64, u64> = BTreeMap::new();
    for n in &nodes {
        if n.namespace == "decisions" {
            let cur_proj = n.organization.as_ref().map(|o| o.project_id().to_owned());
            for old_id in parse_superseded_ids(&n.content) {
                if old_id < n.id && decision_projects.get(&old_id) == Some(&cur_proj) {
                    supersede_map.insert(old_id, n.id);
                }
            }
        }
    }

    // 2. Identify exact duplicates within (namespace, project_id, normalized content sha256).
    let mut first_seen: BTreeMap<(String, Option<String>, String), u64> = BTreeMap::new();
    let mut dup_ids: BTreeSet<u64> = BTreeSet::new();
    let mut protected_nodes = 0usize;

    for n in &nodes {
        let protected = n.namespace == "pinned" || n.namespace.starts_with("skills/");
        if protected {
            protected_nodes += 1;
            continue;
        }
        if n.reach != Reach::Ambient {
            continue;
        }
        let key = (
            n.namespace.clone(),
            n.organization.as_ref().map(|o| o.project_id().to_owned()),
            sha256_hex(n.content.trim().as_bytes()),
        );
        if let std::collections::btree_map::Entry::Vacant(e) = first_seen.entry(key) {
            e.insert(n.id);
        } else {
            dup_ids.insert(n.id);
        }
    }

    let mut decisions_linked = 0usize;
    let mut duplicates_demoted = 0usize;
    let mut mutated = false;

    for mut n in nodes {
        let mut changed = false;
        if let Some(&newer_id) = supersede_map.get(&n.id) {
            if n.superseded_by != Some(newer_id) || n.state == State::Live {
                n.superseded_by = Some(newer_id);
                n.state = State::Superseded { by_id: newer_id };
                n.reach = Reach::OnDemand;
                n.reach_reason = ReachReason::SupersededBy;
                decisions_linked += 1;
                changed = true;
            }
        } else if dup_ids.contains(&n.id) && n.reach == Reach::Ambient {
            n.reach = Reach::OnDemand;
            n.reach_reason = ReachReason::DuplicateOf;
            duplicates_demoted += 1;
            changed = true;
        }
        if changed && !dry_run {
            store
                .put_node(&n)
                .map_err(|e| format!("upkeep update failed for node {}: {e}", n.id))?;
            mutated = true;
        }
    }

    if mutated && !dry_run {
        store
            .commit()
            .map_err(|e| format!("upkeep commit failed: {e}"))?;
    }

    let receipt = sha256_hex(
        format!(
            "upkeep|{scanned_nodes}|{duplicates_demoted}|{decisions_linked}|{protected_nodes}|{dry_run}"
        )
        .as_bytes(),
    );
    Ok(UpkeepReport {
        schema: "augmem.upkeep/1".into(),
        dry_run,
        scanned_nodes,
        duplicates_demoted,
        decisions_linked,
        protected_nodes,
        receipt_sha256: receipt,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrillReport {
    pub schema: String,
    pub status: String, // "DRILL_OK"
    pub live_nodes: usize,
    pub restored_nodes: usize,
    pub live_digest_sha256: String,
    pub restored_digest_sha256: String,
    pub encrypted: bool,
    pub receipt_sha256: String,
}

fn store_content_digest(store: &Store) -> Result<(usize, String), String> {
    let mut rows: Vec<(u64, String, String)> = Vec::new();
    store
        .for_each_node_strict(&mut |n| {
            rows.push((n.id, n.namespace, sha256_hex(n.content.as_bytes())));
            true
        })
        .map_err(|e| format!("strict store scan failed: {e}"))?;
    rows.sort_by_key(|r| r.0);
    let mut h = Sha256::new();
    for (id, ns, dig) in &rows {
        h.update(format!("{id}|{ns}|{dig}\n").as_bytes());
    }
    Ok((rows.len(), format!("{:x}", h.finalize())))
}

fn write_regular_nofollow_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Ok(m) = fs::symlink_metadata(path) {
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            return Err(format!(
                "refusing symlink or non-regular output path: {}",
                path.display()
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_non_symlink_dir_nofollow(parent, "--board-out")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output path: {}", path.display()))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!(".{name}.tmp-{}-{nanos}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("failed creating temp output {}: {e}", tmp.display()))?;
    if !f
        .metadata()
        .map_err(|e| format!("stat {}: {e}", tmp.display()))?
        .file_type()
        .is_file()
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "temp path is not a regular file: {}",
            tmp.display()
        ));
    }
    if let Err(e) = f.write_all(data).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed writing temp output {}: {e}", tmp.display()));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed publishing output {}: {e}", path.display())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(d) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)
        {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

fn copy_regular_nofollow(src: &Path, dst: &Path) -> Result<(), String> {
    crate::augmemdb::refuse_symlink_ancestors(src)
        .map_err(|e| format!("open {} failed: {e}", src.display()))?;
    if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_non_symlink_dir_nofollow(parent, "copy destination")?;
    }
    let mut ro = OpenOptions::new();
    ro.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        ro.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut sf = ro
        .open(src)
        .map_err(|e| format!("open {} failed: {e}", src.display()))?;
    if !sf
        .metadata()
        .map_err(|e| format!("stat {} failed: {e}", src.display()))?
        .file_type()
        .is_file()
    {
        return Err(format!(
            "copy source is not a regular file: {}",
            src.display()
        ));
    }
    let mut wo = OpenOptions::new();
    wo.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        wo.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut df = wo
        .open(dst)
        .map_err(|e| format!("create {} failed: {e}", dst.display()))?;
    std::io::copy(&mut sf, &mut df)
        .and_then(|_| df.sync_all())
        .map_err(|e| format!("copy {} failed: {e}", src.display()))
}

fn copy_dir_non_symlink(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| format!("cannot inspect store path {}: {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        return Err("store path must not be a symlink".into());
    }
    if meta.is_file() {
        return copy_regular_nofollow(src, dst);
    }
    ensure_non_symlink_dir_nofollow(dst, "copy dir")?;
    for entry in fs::read_dir(src).map_err(|e| format!("read_dir failed: {e}"))? {
        let entry = entry.map_err(|e| format!("read_dir entry failed: {e}"))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.ends_with(".lock") || name_str.ends_with(".tmp") {
            continue;
        }
        let sp = entry.path();
        let emeta = fs::symlink_metadata(&sp)
            .map_err(|e| format!("metadata {} failed: {e}", sp.display()))?;
        if emeta.file_type().is_symlink() {
            continue;
        }
        let dp = dst.join(&name);
        if emeta.is_dir() {
            copy_dir_non_symlink(&sp, &dp)?;
        } else if emeta.is_file() {
            copy_regular_nofollow(&sp, &dp)?;
        }
    }
    Ok(())
}

/// Deterministic blind backup & restore proof drill (`augmem drill`):
/// copies the native store into a fresh isolated temp directory, opens the restored
/// copy read-only, verifies 100% strict node decode + SHA-256 content-digest parity,
/// and cleans up the temporary copy.
pub fn backup_restore_drill(
    store: &Store,
    store_path: &Path,
    key: Option<&crate::crypto::KeySource>,
) -> Result<DrillReport, String> {
    crate::augmemdb::refuse_symlink_ancestors(store_path)
        .map_err(|e| format!("cannot inspect store path {}: {e}", store_path.display()))?;
    let sp_meta = fs::symlink_metadata(store_path)
        .map_err(|e| format!("failed inspecting store path {}: {e}", store_path.display()))?;
    if sp_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlink store path in drill: {}",
            store_path.display()
        ));
    }
    let (live_nodes, live_digest) = store_content_digest(store)?;
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    let tmp_root =
        std::env::temp_dir().join(format!("augmem-drill-{:x}", u128::from_le_bytes(nonce)));
    let mut dir = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700);
    }
    dir.create(&tmp_root)
        .map_err(|e| format!("creating drill directory: {e}"))?;
    let restored_path = tmp_root.join("store.mdbx");
    let source = if sp_meta.file_type().is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(store_path)
                .map_err(|e| {
                    format!(
                        "failed opening store directory {}: {e}",
                        store_path.display()
                    )
                })?;
        }
        store_path.join("store.mdbx")
    } else if sp_meta.file_type().is_file() {
        store_path.to_owned()
    } else {
        return Err(format!(
            "store path must be a regular non-symlink file or directory: {}",
            store_path.display()
        ));
    };
    let copy_res = copy_dir_non_symlink(&source, &restored_path);
    if let Err(e) = copy_res {
        let _ = fs::remove_dir_all(&tmp_root);
        return Err(e);
    }
    let verify_res = (|| -> Result<(usize, String), String> {
        let restored = Store::open_native_readonly_file_with_key(&restored_path, key)
            .map_err(|e| format!("restored store failed to open: {e}"))?;
        store_content_digest(&restored)
    })();
    let _ = fs::remove_dir_all(&tmp_root);
    let (restored_nodes, restored_digest) = verify_res?;
    if live_nodes != restored_nodes || live_digest != restored_digest {
        return Err(format!(
            "DRILL_FAIL: parity mismatch live=({live_nodes},{live_digest}) vs restored=({restored_nodes},{restored_digest})"
        ));
    }
    let receipt =
        sha256_hex(format!("DRILL_OK|{live_nodes}|{live_digest}|{restored_digest}").as_bytes());
    Ok(DrillReport {
        schema: "augmem.drill/1".into(),
        status: "DRILL_OK".into(),
        live_nodes,
        restored_nodes,
        live_digest_sha256: live_digest,
        restored_digest_sha256: restored_digest,
        encrypted: store.is_encrypted(),
        receipt_sha256: receipt,
    })
}

#[derive(Debug, Clone)]
pub struct MaintainOptions {
    pub store_path: PathBuf,
    pub project_id: Option<String>,
    pub repos: Vec<PathBuf>,
    pub now_file: Option<PathBuf>,
    pub board_out: Option<PathBuf>,
    pub run_drill: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintainReport {
    pub schema: String,
    pub status: String, // "HEALTHY" | "ATTENTION"
    pub upkeep: UpkeepReport,
    pub repos_synced: usize,
    pub now_compacted: Option<CompactNowReport>,
    pub drill: Option<DrillReport>,
    pub board: BoardReport,
    pub receipt_sha256: String,
}

/// One-command deterministic self-maintenance cycle (`augmem maintain`):
/// runs `upkeep` -> optional repo wiki refresh -> optional `<4 KB` `NOW.md` compaction ->
/// optional blind backup/restore drill -> 7-invariant `board` health report. Zero LLMs.
pub fn maintain(store: &mut Store, opts: &MaintainOptions) -> Result<MaintainReport, String> {
    maintain_with_key(store, opts, None)
}
pub fn maintain_with_key(
    store: &mut Store,
    opts: &MaintainOptions,
    key: Option<&crate::crypto::KeySource>,
) -> Result<MaintainReport, String> {
    let upkeep_rep = upkeep(store, opts.project_id.as_deref(), opts.dry_run)?;
    let mut repos_synced = 0usize;
    for repo in &opts.repos {
        let sync_opts = SyncRepoOptions {
            source: repo.to_string_lossy().into_owned(),
            name: None,
            project_id: opts.project_id.clone(),
            core_only: false,
            git_log_limit: 20,
            dry_run: opts.dry_run,
            allow_remote_https: false,
        };
        let _ = sync_repo(store, &sync_opts)?;
        repos_synced += 1;
    }
    let now_compacted = if let Some(nf) = &opts.now_file {
        if nf.exists() {
            let archive = nf
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("archive")
                .join("NOW-archive.md");
            Some(compact_now(&CompactNowOptions {
                file: nf.clone(),
                archive,
                max_bytes: 3800,
                dry_run: opts.dry_run,
            })?)
        } else {
            None
        }
    } else {
        None
    };
    let drill = if opts.run_drill {
        Some(backup_restore_drill(store, &opts.store_path, key)?)
    } else {
        None
    };
    let board = run_board(store, Some(&opts.store_path), opts.project_id.as_deref())?;
    if let Some(out) = &opts.board_out {
        if !opts.dry_run {
            write_regular_nofollow_atomic(out, board.markdown.as_bytes())
                .map_err(|e| format!("failed writing board to {}: {e}", out.display()))?;
        }
    }
    let status = if board.violated == 0 {
        "HEALTHY"
    } else {
        "ATTENTION"
    }
    .to_owned();
    let receipt = sha256_hex(
        format!(
            "maintain|{status}|{}|{}|{}",
            upkeep_rep.receipt_sha256, repos_synced, board.receipt_sha256
        )
        .as_bytes(),
    );
    Ok(MaintainReport {
        schema: "augmem.maintain/1".into(),
        status,
        upkeep: upkeep_rep,
        repos_synced,
        now_compacted,
        drill,
        board,
        receipt_sha256: receipt,
    })
}

/// Default clean-room Perfect Memory standing operating rules seeded by `augmem seed-rules`.
pub const DEFAULT_OPERATING_RULES: &[&str] = &[
    "Standing Rule (Recall First): Always query memory (`memory_bootstrap` / `memory_context`) before answering or editing work that depends on prior decisions, architecture, or history; open full records whenever previews are incomplete.",
    "Standing Rule (Zero LLMs Organize Memory): Never use an LLM to organize, summarize, prune, or curate memory. All upkeep, deduplication, supersession linking, compaction, and invariant checks are strictly deterministic (`augmem upkeep`, `augmem maintain`, `augmem board`, `augmem compact-now`, `augmem tools`).",
    "Standing Rule (Additive-Only History): Never overwrite or silently delete past records. Record changes as new additive entries and supersede prior decisions explicitly with `Supersedes <id>:` via `memory_decide` / `augmem decide`.",
    "Standing Rule (Decision Conflict Check): Before changing plans, architecture, or public interfaces, check active `decisions`. If a proposed change contradicts an active decision, stop and confirm with the owner before superseding it.",
    "Standing Rule (Secret Hygiene): Never store, print, or commit raw API keys, tokens, passwords, or private keys in memory or repositories. Reference secrets by name only or custody them in `augvault`.",
    "Standing Rule (Verify Live & Receipted): Check live system state and deterministic verification receipts (`augmem board`, `augmem drill`, `augmem tools`) before quoting scores, health, or deployment status.",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedRulesReport {
    pub schema: String,
    pub saved: usize,
    pub already_pinned: usize,
    pub ids: Vec<u64>,
    pub receipt_sha256: String,
}

/// Idempotently seed the 6 clean-room Perfect Memory standing rules into `pinned`.
pub fn seed_skills(store: &mut Store, project: Option<&str>) -> Result<usize, String> {
    const BUILTINS: &[(&str, &str)] = &[
        (
            "codebase-architecture",
            include_str!("../../skills/codebase-architecture/SKILL.md"),
        ),
        (
            "decision-records",
            include_str!("../../skills/decision-records/SKILL.md"),
        ),
        (
            "diagnosing-bugs",
            include_str!("../../skills/diagnosing-bugs/SKILL.md"),
        ),
        ("grill-me", include_str!("../../skills/grill-me/SKILL.md")),
        (
            "handoff-and-dm",
            include_str!("../../skills/handoff-and-dm/SKILL.md"),
        ),
        (
            "perfect-memory",
            include_str!("../../skills/perfect-memory/SKILL.md"),
        ),
        (
            "retro-and-lessons",
            include_str!("../../skills/retro-and-lessons/SKILL.md"),
        ),
        (
            "review-changes",
            include_str!("../../skills/review-changes/SKILL.md"),
        ),
        (
            "scripted-tools",
            include_str!("../../skills/scripted-tools/SKILL.md"),
        ),
        (
            "self-maintenance",
            include_str!("../../skills/self-maintenance/SKILL.md"),
        ),
        (
            "tdd-and-mutation",
            include_str!("../../skills/tdd-and-mutation/SKILL.md"),
        ),
        (
            "wiki-in-memory",
            include_str!("../../skills/wiki-in-memory/SKILL.md"),
        ),
    ];
    let scope = project
        .map(|p| Scope::new("local", p))
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut existing = BTreeSet::new();
    store
        .for_each_node_strict(&mut |n| {
            if n.is_live()
                && n.parent.is_none()
                && n.organization.as_ref().map(|o| o.project_id()) == project
            {
                if let Some(slug) = n.namespace.strip_prefix("skills/") {
                    existing.insert(slug.to_owned());
                }
            }
            true
        })
        .map_err(|e| e.to_string())?;
    let mut saved = 0;
    for &(slug, content) in BUILTINS {
        if existing.contains(slug) {
            continue;
        }
        let now = unix_now();
        let mut n = Node::new(
            store.alloc_ids(1),
            slug,
            content,
            format!("skills/{slug}"),
            Class::Memory,
            "augmem",
            now,
        );
        n.organization = scope.clone();
        store
            .put_document(&n, ChunkGeometry::default(), now)
            .map_err(|e| e.to_string())?;
        saved += 1;
    }
    if saved > 0 {
        store.commit().map_err(|e| e.to_string())?;
    }
    Ok(saved)
}

pub fn seed_operating_rules(
    store: &mut Store,
    project_id: Option<&str>,
) -> Result<SeedRulesReport, String> {
    let mut saved = 0usize;
    seed_skills(store, project_id)?;
    let mut already_pinned = 0usize;
    let mut ids = Vec::new();
    for rule in DEFAULT_OPERATING_RULES {
        let out = pin_rule(store, rule, project_id)?;
        if out.status == "saved" {
            saved += 1;
        } else {
            already_pinned += 1;
        }
        ids.push(out.id);
    }
    let receipt = sha256_hex(format!("seed-rules|{saved}|{already_pinned}|{ids:?}").as_bytes());
    Ok(SeedRulesReport {
        schema: "augmem.seed-rules/1".into(),
        saved,
        already_pinned,
        ids,
        receipt_sha256: receipt,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmOutcome {
    pub schema: String,
    pub id: u64,
    pub namespace: String,
    pub from: String,
    pub to: String,
    pub receipt_sha256: String,
}

/// Send a caller-attributed asynchronous cross-agent DM into `dm/<recipient>` with a SHA-256 content receipt.
pub fn dm_send(
    store: &mut Store,
    to: &str,
    from: &str,
    message: &str,
    project_id: Option<&str>,
) -> Result<DmOutcome, String> {
    let to_slug = slugify(to);
    if from.chars().any(char::is_control) {
        return Err("invalid sender".into());
    }
    let from_clean = from.trim();
    let msg_clean = message.trim();
    if from_clean.is_empty() || msg_clean.is_empty() {
        return Err("both `from` and `message` must be non-empty".into());
    }
    if let Some(kind) = detect_inline_secret(msg_clean) {
        return Err(format!("refused DM containing secret pattern: {kind}"));
    }
    let ns = format!("dm/{to_slug}");
    let body = format!("From {from_clean}: {msg_clean}");
    let now = unix_now();
    let id = store.alloc_ids(1);
    let title: String = body
        .lines()
        .next()
        .unwrap_or("DM")
        .chars()
        .take(96)
        .collect();
    let mut n = Node::new(
        id,
        title,
        &body,
        &ns,
        Class::Memory,
        from_clean.to_owned(),
        now,
    );
    n.mem_type = MemType::Event;
    n.importance = 0.8;
    if let Some(pid) = project_id {
        n.organization =
            Some(Scope::new("local", pid).map_err(|e| format!("invalid project_id: {e}"))?);
    }
    store
        .put_document(&n, ChunkGeometry::default(), now)
        .map_err(|e| format!("failed saving DM: {e}"))?;
    store
        .commit()
        .map_err(|e| format!("failed committing DM: {e}"))?;
    Ok(DmOutcome {
        schema: "augmem.dm/1".into(),
        id,
        namespace: ns,
        from: from_clean.to_owned(),
        to: to_slug,
        receipt_sha256: sha256_hex(format!("dm|{id}|{body}").as_bytes()),
    })
}

/// Read recent messages from an agent's `dm/<recipient>` inbox.
pub fn dm_inbox(
    store: &Store,
    recipient: &str,
    project_id: Option<&str>,
    limit: usize,
) -> Result<Vec<BootstrapRecord>, String> {
    let ns = format!("dm/{}", slugify(recipient));
    let cap = limit.clamp(1, 100);
    let mut rows = Vec::new();
    store
        .for_each_node_strict(&mut |n| {
            if n.state == State::Live && n.parent.is_none() && n.namespace == ns {
                if let Some(pid) = project_id {
                    if n.organization.as_ref().map(|o| o.project_id()) != Some(pid) {
                        return true;
                    }
                }
                rows.push(BootstrapRecord {
                    id: n.id,
                    namespace: n.namespace,
                    title: n.title,
                    content: n.content,
                });
            }
            true
        })
        .map_err(|e| format!("dm inbox scan failed: {e}"))?;
    rows.sort_by_key(|r| std::cmp::Reverse(r.id));
    rows.truncate(cap);
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffOutcome {
    pub schema: String,
    pub id: u64,
    pub namespace: String,
    pub receipt_sha256: String,
}

/// Save a structured cross-session handoff packet into `handoffs/<topic>`.
pub fn handoff_save(
    store: &mut Store,
    topic: &str,
    from: &str,
    summary: &str,
    next_steps: &str,
    project_id: Option<&str>,
) -> Result<HandoffOutcome, String> {
    let topic_slug = slugify(topic);
    if from.chars().any(char::is_control) {
        return Err("invalid sender".into());
    }
    let from_clean = from.trim();
    if from_clean.is_empty() || summary.trim().is_empty() {
        return Err("`from` and `summary` are required for handoff".into());
    }
    let body = format!(
        "Handoff ({topic_slug}) from {from_clean}:\nSummary: {}\nNext steps: {}",
        summary.trim(),
        next_steps.trim()
    );
    if let Some(kind) = detect_inline_secret(&body) {
        return Err(format!("refused handoff containing secret pattern: {kind}"));
    }
    let ns = format!("handoffs/{topic_slug}");
    let now = unix_now();
    let id = store.alloc_ids(1);
    let mut n = Node::new(
        id,
        format!("Handoff: {topic_slug}"),
        &body,
        &ns,
        Class::Memory,
        from_clean.to_owned(),
        now,
    );
    n.mem_type = MemType::Event;
    n.importance = 0.9;
    if let Some(pid) = project_id {
        n.organization =
            Some(Scope::new("local", pid).map_err(|e| format!("invalid project_id: {e}"))?);
    }
    store
        .put_document(&n, ChunkGeometry::default(), now)
        .map_err(|e| format!("failed saving handoff: {e}"))?;
    store
        .commit()
        .map_err(|e| format!("failed committing handoff: {e}"))?;
    Ok(HandoffOutcome {
        schema: "augmem.handoff/1".into(),
        id,
        namespace: ns,
        receipt_sha256: sha256_hex(format!("handoff|{id}|{body}").as_bytes()),
    })
}

/// Namespace for additive, reversible recall-ranking feedback records (`augmem rate` / MCP `memory_rate`).
pub const RATINGS_NAMESPACE: &str = "feedback/ratings";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateRequest {
    pub op: String, // "rate" | "inspect" | "undo" | "reset"
    pub record_id: Option<u64>,
    pub verdict: Option<String>, // "useful" | "wrong" | "stale" | "irrelevant"
    pub correct_id: Option<u64>,
    pub rating_id: Option<u64>,
    pub note: Option<String>,
    pub project_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatingEvent {
    pub rating_id: u64,
    pub record_id: u64,
    pub verdict: String,
    pub prev_importance: f32,
    pub new_importance: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correct_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correct_prev_importance: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correct_new_importance: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub active: bool,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateOutcome {
    pub schema: String,
    pub op: String,
    pub status: String,
    pub rank_adjusted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rating_id: Option<u64>,
    pub reverted_count: usize,
    pub active_ratings: usize,
    pub events: Vec<RatingEvent>,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredRatingPayload {
    kind: String, // "rate" | "undo" | "reset"
    #[serde(default)]
    record_id: u64,
    #[serde(default)]
    verdict: String,
    #[serde(default)]
    prev_importance: f32,
    #[serde(default)]
    new_importance: f32,
    #[serde(default)]
    correct_id: Option<u64>,
    #[serde(default)]
    correct_prev_importance: Option<f32>,
    #[serde(default)]
    correct_new_importance: Option<f32>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    reverted_ids: Vec<u64>,
}

fn verdict_delta(verdict: &str) -> Result<f32, String> {
    match verdict {
        "useful" => Ok(0.08),
        "wrong" | "stale" | "irrelevant" => Ok(-0.12),
        other => Err(format!(
            "invalid verdict '{other}': must be useful, wrong, stale, or irrelevant"
        )),
    }
}

fn load_rating_log(
    store: &Store,
    project_id: Option<&str>,
) -> Result<(Vec<RatingEvent>, Option<u64>), String> {
    let mut raw: Vec<(u64, i64, StoredRatingPayload)> = Vec::new();
    store
        .for_each_node_strict(&mut |n| {
            // Exact optional-project scope equality (matches decide/bootstrap/upkeep):
            // global (None) and project-scoped (Some(p)) rating ledgers are strictly isolated.
            if n.state == State::Live
                && n.parent.is_none()
                && n.namespace == RATINGS_NAMESPACE
                && n.organization.as_ref().map(|o| o.project_id()) == project_id
            {
                if let Ok(payload) = serde_json::from_str::<StoredRatingPayload>(&n.content) {
                    raw.push((n.id, n.created_at, payload));
                }
            }
            true
        })
        .map_err(|e| format!("failed scanning rating log: {e}"))?;
    raw.sort_by_key(|(id, _, _)| *id);

    let mut reverted: BTreeSet<u64> = BTreeSet::new();
    let mut last_reset_id: Option<u64> = None;
    for (id, _, p) in &raw {
        if p.kind == "undo" || p.kind == "reset" {
            for rid in &p.reverted_ids {
                reverted.insert(*rid);
            }
        }
        if p.kind == "reset" {
            last_reset_id = Some(*id);
        }
    }

    let mut events = Vec::new();
    for (id, at, p) in raw {
        if p.kind == "rate" {
            events.push(RatingEvent {
                rating_id: id,
                record_id: p.record_id,
                verdict: p.verdict,
                prev_importance: p.prev_importance,
                new_importance: p.new_importance,
                correct_id: p.correct_id,
                correct_prev_importance: p.correct_prev_importance,
                correct_new_importance: p.correct_new_importance,
                note: p.note,
                active: !reverted.contains(&id),
                at,
            });
        }
    }
    Ok((events, last_reset_id))
}

fn load_rating_events(store: &Store, project_id: Option<&str>) -> Result<Vec<RatingEvent>, String> {
    Ok(load_rating_log(store, project_id)?.0)
}

/// Recompute exact importance for every affected node from its pre-rating baseline
/// (since the last `reset`, if any) by replaying all remaining active rating events in order.
fn replay_rating_importances(
    store: &mut Store,
    all_events: &[RatingEvent],
    last_reset_id: Option<u64>,
    newly_reverted: &BTreeSet<u64>,
    affected_nodes: &BTreeSet<u64>,
) -> Result<(), String> {
    let epoch_floor = last_reset_id.unwrap_or(0);
    for &nid in affected_nodes {
        // Find the earliest rating event in the current epoch (after last reset) that touched `nid`.
        let mut baseline: Option<f32> = None;
        for ev in all_events {
            if ev.rating_id <= epoch_floor {
                continue;
            }
            if ev.record_id == nid {
                baseline = Some(ev.prev_importance);
                break;
            }
            if ev.correct_id == Some(nid) {
                if let Some(cp) = ev.correct_prev_importance {
                    baseline = Some(cp);
                    break;
                }
            }
        }
        let Some(mut imp) = baseline else {
            continue;
        };
        for ev in all_events {
            if ev.rating_id <= epoch_floor || !ev.active || newly_reverted.contains(&ev.rating_id) {
                continue;
            }
            if ev.record_id == nid {
                if let Ok(d) = verdict_delta(&ev.verdict) {
                    imp = (imp + d).clamp(0.10, 1.00);
                }
            }
            if ev.correct_id == Some(nid) {
                imp = (imp + 0.10).clamp(0.10, 1.00);
            }
        }
        if let Ok(Some(mut node)) = store.get_node(nid) {
            node.importance = imp;
            store
                .put_node(&node)
                .map_err(|e| format!("failed replaying importance on #{nid}: {e}"))?;
        }
    }
    Ok(())
}

/// Deterministic, additive, reversible recall-ranking feedback loop (`augmem rate` / MCP `memory_rate`).
///
/// Logs every verdict (`useful` | `wrong` | `stale` | `irrelevant`, plus optional `correct_id`)
/// in `feedback/ratings`, nudges node ranking importance gently within `[0.10, 1.00]` without
/// ever editing the rated record's text, and supports exact `inspect`, `undo`, and `reset`.
pub fn rate_memory(store: &mut Store, req: &RateRequest) -> Result<RateOutcome, String> {
    let op = req.op.trim().to_ascii_lowercase();
    let pid = req.project_id.as_deref();
    match op.as_str() {
        "inspect" => {
            let events = load_rating_events(store, pid)?;
            let active_ratings = events.iter().filter(|e| e.active).count();
            let receipt =
                sha256_hex(format!("rate-inspect|{active_ratings}|{}", events.len()).as_bytes());
            Ok(RateOutcome {
                schema: "augmem.rate/1".into(),
                op: "inspect".into(),
                status: "ok".into(),
                rank_adjusted: false,
                rating_id: None,
                reverted_count: 0,
                active_ratings,
                events,
                receipt_sha256: receipt,
            })
        }
        "rate" => {
            let record_id = req
                .record_id
                .ok_or_else(|| "record_id is required for op=rate".to_owned())?;
            let verdict = req
                .verdict
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .ok_or_else(|| {
                    "verdict is required for op=rate (useful|wrong|stale|irrelevant)".to_owned()
                })?;
            let delta = verdict_delta(&verdict)?;
            if let Some(note) = req.note.as_deref() {
                if let Some(kind) = detect_inline_secret(note) {
                    return Err(format!(
                        "refused rating note containing secret pattern: {kind}"
                    ));
                }
            }
            let mut target = store
                .get_node(record_id)
                .map_err(|e| format!("failed loading record #{record_id}: {e}"))?
                .ok_or_else(|| format!("record #{record_id} not found"))?;
            if target.state != State::Live || target.parent.is_some() {
                return Err(format!("record #{record_id} is not an active root record"));
            }
            if target.organization.as_ref().map(|o| o.project_id()) != pid {
                return Err(format!(
                    "cannot rate #{record_id}: target record does not belong to the requested project scope"
                ));
            }
            let prev_imp = target.importance;
            let new_imp = (prev_imp + delta).clamp(0.10, 1.00);
            target.importance = new_imp;

            let mut correct_pair: Option<(Node, f32, f32)> = None;
            if let Some(cid) = req.correct_id {
                if cid == record_id {
                    return Err("correct_id must differ from record_id".into());
                }
                let mut cnode = store
                    .get_node(cid)
                    .map_err(|e| format!("failed loading correct_id #{cid}: {e}"))?
                    .ok_or_else(|| format!("correct_id #{cid} not found"))?;
                if cnode.state != State::Live || cnode.parent.is_some() {
                    return Err(format!("correct_id #{cid} is not an active root record"));
                }
                if cnode.organization.as_ref().map(|o| o.project_id()) != pid {
                    return Err(format!(
                        "cannot reference correct_id #{cid}: target record does not belong to the requested project scope"
                    ));
                }
                let c_prev = cnode.importance;
                let c_new = (c_prev + 0.10).clamp(0.10, 1.00);
                cnode.importance = c_new;
                correct_pair = Some((cnode, c_prev, c_new));
            }

            let rank_adjusted = (new_imp - prev_imp).abs() > f32::EPSILON
                || correct_pair
                    .as_ref()
                    .is_some_and(|(_, cp, cn)| (cn - cp).abs() > f32::EPSILON);

            store
                .put_node(&target)
                .map_err(|e| format!("failed updating importance on #{record_id}: {e}"))?;
            if let Some((ref cnode, _, _)) = correct_pair {
                store
                    .put_node(cnode)
                    .map_err(|e| format!("failed updating importance on #{}: {e}", cnode.id))?;
            }

            let now = unix_now();
            let rating_id = store.alloc_ids(1);
            let payload = StoredRatingPayload {
                kind: "rate".into(),
                record_id,
                verdict: verdict.clone(),
                prev_importance: prev_imp,
                new_importance: new_imp,
                correct_id: req.correct_id,
                correct_prev_importance: correct_pair.as_ref().map(|(_, cp, _)| *cp),
                correct_new_importance: correct_pair.as_ref().map(|(_, _, cn)| *cn),
                note: req.note.clone(),
                reverted_ids: Vec::new(),
            };
            let body = serde_json::to_string(&payload)
                .map_err(|e| format!("failed serializing rating event: {e}"))?;
            let mut log_node = Node::new(
                rating_id,
                format!("Rating #{rating_id}: {verdict} on #{record_id}"),
                &body,
                RATINGS_NAMESPACE,
                Class::Memory,
                "learnloop".to_owned(),
                now,
            );
            log_node.mem_type = MemType::Event;
            log_node.importance = 0.2;
            log_node.reach = Reach::OnDemand;
            if let Some(p) = pid {
                log_node.organization =
                    Some(Scope::new("local", p).map_err(|e| format!("invalid project_id: {e}"))?);
            }
            store
                .put_document(&log_node, ChunkGeometry::default(), now)
                .map_err(|e| format!("failed saving rating log: {e}"))?;
            store
                .commit()
                .map_err(|e| format!("failed committing rating: {e}"))?;

            let events = load_rating_events(store, pid)?;
            let active_ratings = events.iter().filter(|e| e.active).count();
            let receipt = sha256_hex(
                format!("rate|{rating_id}|{record_id}|{verdict}|{prev_imp:.4}|{new_imp:.4}")
                    .as_bytes(),
            );
            Ok(RateOutcome {
                schema: "augmem.rate/1".into(),
                op: "rate".into(),
                status: "recorded".into(),
                rank_adjusted,
                rating_id: Some(rating_id),
                reverted_count: 0,
                active_ratings,
                events,
                receipt_sha256: receipt,
            })
        }
        "undo" | "reset" => {
            let (all_events, last_reset_id) = load_rating_log(store, pid)?;
            let to_revert: Vec<RatingEvent> = if op == "reset" {
                all_events.iter().filter(|e| e.active).cloned().collect()
            } else if let Some(rid) = req.rating_id {
                let Some(ev) = all_events
                    .iter()
                    .find(|e| e.rating_id == rid && e.active)
                    .cloned()
                else {
                    return Err(format!("active rating #{rid} not found"));
                };
                vec![ev]
            } else {
                match all_events.iter().rev().find(|e| e.active).cloned() {
                    Some(ev) => vec![ev],
                    None => Vec::new(),
                }
            };

            let mut reverted_ids = Vec::new();
            let mut newly_reverted = BTreeSet::new();
            let mut affected_nodes = BTreeSet::new();
            for ev in &to_revert {
                reverted_ids.push(ev.rating_id);
                newly_reverted.insert(ev.rating_id);
                affected_nodes.insert(ev.record_id);
                if let Some(cid) = ev.correct_id {
                    affected_nodes.insert(cid);
                }
            }
            replay_rating_importances(
                store,
                &all_events,
                last_reset_id,
                &newly_reverted,
                &affected_nodes,
            )?;

            let reverted_count = reverted_ids.len();
            let mut log_id = None;
            if reverted_count > 0 {
                let now = unix_now();
                let rid = store.alloc_ids(1);
                let payload = StoredRatingPayload {
                    kind: op.clone(),
                    record_id: 0,
                    verdict: String::new(),
                    prev_importance: 0.0,
                    new_importance: 0.0,
                    correct_id: None,
                    correct_prev_importance: None,
                    correct_new_importance: None,
                    note: req.note.clone(),
                    reverted_ids: reverted_ids.clone(),
                };
                let body = serde_json::to_string(&payload)
                    .map_err(|e| format!("failed serializing {op} log: {e}"))?;
                let mut log_node = Node::new(
                    rid,
                    format!("Rating {op}: reverted {reverted_count}"),
                    &body,
                    RATINGS_NAMESPACE,
                    Class::Memory,
                    "learnloop".to_owned(),
                    now,
                );
                log_node.mem_type = MemType::Event;
                log_node.importance = 0.2;
                log_node.reach = Reach::OnDemand;
                if let Some(p) = pid {
                    log_node.organization = Some(
                        Scope::new("local", p).map_err(|e| format!("invalid project_id: {e}"))?,
                    );
                }
                store
                    .put_document(&log_node, ChunkGeometry::default(), now)
                    .map_err(|e| format!("failed saving {op} log: {e}"))?;
                store
                    .commit()
                    .map_err(|e| format!("failed committing {op}: {e}"))?;
                log_id = Some(rid);
            }

            let updated = load_rating_events(store, pid)?;
            let active_ratings = updated.iter().filter(|e| e.active).count();
            let receipt = sha256_hex(
                format!("rate-{op}|{reverted_count}|{reverted_ids:?}|{active_ratings}").as_bytes(),
            );
            Ok(RateOutcome {
                schema: "augmem.rate/1".into(),
                op,
                status: if reverted_count > 0 {
                    "reverted".into()
                } else {
                    "noop".into()
                },
                rank_adjusted: reverted_count > 0,
                rating_id: log_id,
                reverted_count,
                active_ratings,
                events: updated,
                receipt_sha256: receipt,
            })
        }
        other => Err(format!(
            "invalid rate op '{other}': must be rate, inspect, undo, or reset"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "augmem-gov-{tag}-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn decision_guard_detects_conflict_and_allows_explicit_supersession() {
        let dir = temp_dir("decide");
        let mut st = Store::open_native(&dir.join("store")).unwrap();

        let first = decide(
            &mut st,
            &DecideRequest {
                content:
                    "Always keep local memory adapter weights bundled inside public augmem releases"
                        .into(),
                project_id: Some("proj_1".into()),
                supersedes: vec![],
                force: false,
            },
        )
        .unwrap();
        assert_eq!(first.status, "saved");
        let first_id = first.saved_id.unwrap();

        // Overlapping decision without supersedes must trigger conflict_detected.
        let conflict = decide(
            &mut st,
            &DecideRequest {
                content:
                    "Never keep local memory adapter weights bundled inside public augmem releases"
                        .into(),
                project_id: Some("proj_1".into()),
                supersedes: vec![],
                force: false,
            },
        )
        .unwrap();
        assert_eq!(conflict.status, "conflict_detected");
        assert!(conflict.saved_id.is_none());
        assert_eq!(conflict.conflicts[0].id, first_id);

        // Explicit supersedes succeeds and retires old decision from bootstrap active list.
        let sup = decide(
            &mut st,
            &DecideRequest {
                content: "Ship local memory adapter weights as optional bundled artifact in public augmem".into(),
                project_id: Some("proj_1".into()),
                supersedes: vec![first_id],
                force: false,
            },
        )
        .unwrap();
        assert_eq!(sup.status, "saved");
        let sup_id = sup.saved_id.unwrap();

        let pin = pin_rule(&mut st, "Zero LLMs organize memory.", Some("proj_1")).unwrap();
        assert_eq!(pin.status, "saved");
        let pin_again = pin_rule(&mut st, "Zero LLMs organize memory.", Some("proj_1")).unwrap();
        assert_eq!(pin_again.status, "already_pinned");

        let boot = bootstrap(&st, Some("proj_1"), 50).unwrap();
        assert_eq!(boot.pinned.len(), 1);
        assert_eq!(boot.active_decisions.len(), 1);
        assert_eq!(boot.active_decisions[0].id, sup_id);

        let board = run_board(&st, Some(&dir.join("store")), Some("proj_1")).unwrap();
        assert_eq!(board.violated, 0);
        assert!(board.markdown.contains("INV-SECRET-HYGIENE"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_now_enforces_4kb_cap_and_conserves_all_receipt_tokens() {
        let dir = temp_dir("compact");
        let now_path = dir.join("NOW.md");
        let arch_path = dir.join("archive/NOW-archive.md");
        let mut content = String::from(
            "# Agent NOW\n\n## Current Goal\nShip v0.5.0 (#31874, commit a0d14e70c0d1).\n\n",
        );
        for i in 0..45 {
            content.push_str(&format!(
                "## 2026-12-16T10:{:02}Z Milestone {i}\n- Verified build artifact {:08x}aabbccdd and receipt #{:05} with detailed telemetry notes padding line length cleanly.\n\n",
                i % 60,
                i + 100,
                30000 + i
            ));
        }
        assert!(content.len() > 4096);
        fs::write(&now_path, &content).unwrap();

        let report = compact_now(&CompactNowOptions {
            file: now_path.clone(),
            archive: arch_path.clone(),
            max_bytes: 3600,
            dry_run: false,
        })
        .unwrap();
        assert!(report.changed);
        assert!(report.output_bytes <= 4095);
        assert!(report.archived_sections > 0);
        assert!(report.tokens_conserved >= 45);
        assert!(fs::read_to_string(&now_path).unwrap().len() <= 4095);
        assert!(arch_path.exists());

        // Regression P1-1: overlapping --file and --archive MUST be refused before any write.
        let overlap = compact_now(&CompactNowOptions {
            file: now_path.clone(),
            archive: now_path.clone(),
            max_bytes: 512,
            dry_run: false,
        });
        assert!(overlap.is_err(), "overlapping file/archive must be refused");

        // Regression P1-1b: --max-bytes 512 with long archive name must still stay <= 512 bytes.
        let long_arch = dir.join(format!("archive/{}-archive.md", "a".repeat(90)));
        fs::write(&now_path, &content).unwrap();
        let tight = compact_now(&CompactNowOptions {
            file: now_path.clone(),
            archive: long_arch.clone(),
            max_bytes: 512,
            dry_run: false,
        })
        .unwrap();
        assert!(
            tight.output_bytes <= 512,
            "got {} > 512",
            tight.output_bytes
        );
        assert!(fs::read_to_string(&now_path).unwrap().len() <= 512);

        // Regression P1-A (Round 2): pre-existing `<file>.tmp` hardlinked to `--archive`
        // MUST NEVER truncate the archive or lose receipt tokens / prior archive notes.
        #[cfg(unix)]
        {
            let hl_dir = dir.join("hardlink-attack");
            fs::create_dir_all(&hl_dir).unwrap();
            let roll = hl_dir.join("roll.md");
            let arch = hl_dir.join("archive.md");
            let decoy_tmp = hl_dir.join("roll.md.tmp");
            let prior_note = "<!-- prior-archive-sentinel #99901 deadbeef1234 -->\n";
            fs::write(&arch, prior_note).unwrap();
            fs::hard_link(&arch, &decoy_tmp).unwrap();
            let mut big_roll = String::from("# Roll\n\n## Active\n- Keep #88801 cafebabe1111.\n\n");
            for i in 0..18 {
                big_roll.push_str(&format!(
                    "## 2026-12-16T12:{:02}Z Step {i}\n- Receipt #{:05} {:08x}fedcba98 with padding text to force archive compaction.\n\n",
                    i,
                    88000 + i,
                    i + 1
                ));
            }
            fs::write(&roll, &big_roll).unwrap();
            let orig_tokens = extract_receipt_tokens(&big_roll);
            let rep = compact_now(&CompactNowOptions {
                file: roll.clone(),
                archive: arch.clone(),
                max_bytes: 512,
                dry_run: false,
            })
            .unwrap();
            assert!(rep.changed);
            assert!(rep.output_bytes <= 512);
            let final_roll = fs::read_to_string(&roll).unwrap();
            let final_arch = fs::read_to_string(&arch).unwrap();
            assert!(final_roll.len() <= 512);
            assert!(
                final_arch.starts_with(prior_note),
                "prior archive note must survive intact"
            );
            let post_tokens = extract_receipt_tokens(&format!("{final_roll}\n{final_arch}"));
            assert!(
                orig_tokens.is_subset(&post_tokens),
                "100% of original receipt tokens must survive on disk"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decide_and_upkeep_never_supersede_pinned_rules_or_cross_project_nodes() {
        let dir = temp_dir("pin-protect");
        let mut st = Store::open_native(&dir.join("store")).unwrap();
        let pin = pin_rule(
            &mut st,
            "Pinned rule must never be retired.",
            Some("proj_a"),
        )
        .unwrap();

        // Attempting to supersede a pinned rule via decide() must fail closed.
        let bad = decide(
            &mut st,
            &DecideRequest {
                content: "Try to retire pinned rule".into(),
                project_id: Some("proj_a".into()),
                supersedes: vec![pin.id],
                force: false,
            },
        );
        assert!(bad.is_err(), "decide must refuse superseding a pinned rule");

        // Regression P1-B (Round 2): global decision (project_id: None) MUST NOT supersede
        // a project-scoped decision, and project-scoped decision MUST NOT supersede a global one.
        let alpha_dec = decide(
            &mut st,
            &DecideRequest {
                content: "Alpha project uses deterministic hourly compaction".into(),
                project_id: Some("alpha".into()),
                supersedes: vec![],
                force: false,
            },
        )
        .unwrap();
        let alpha_id = alpha_dec.saved_id.unwrap();
        let global_hijack = decide(
            &mut st,
            &DecideRequest {
                content: "Global decision trying to supersede alpha".into(),
                project_id: None,
                supersedes: vec![alpha_id],
                force: false,
            },
        );
        assert!(
            global_hijack.is_err(),
            "global decide(project_id: None) must refuse superseding alpha decision"
        );
        let beta_hijack = decide(
            &mut st,
            &DecideRequest {
                content: "Beta decision trying to supersede alpha".into(),
                project_id: Some("beta".into()),
                supersedes: vec![alpha_id],
                force: false,
            },
        );
        assert!(
            beta_hijack.is_err(),
            "beta decide must refuse superseding alpha decision"
        );

        // Even if a rogue global record in the store writes `Supersedes <alpha_id>:`,
        // bootstrap (both global and alpha), board, and upkeep must all keep alpha_id active.
        let now = unix_now();
        let rogue_global_id = st.alloc_ids(1);
        let rogue_global = Node::new(
            rogue_global_id,
            "Rogue global decision",
            format!("Supersedes {alpha_id}: unauthorized cross-scope text"),
            "decisions",
            Class::Memory,
            "test",
            now,
        );
        st.put_document(&rogue_global, ChunkGeometry::default(), now)
            .unwrap();
        st.commit().unwrap();

        let boot_global = bootstrap(&st, None, 50).unwrap();
        assert!(
            boot_global
                .active_decisions
                .iter()
                .any(|d| d.id == alpha_id),
            "global bootstrap must keep alpha decision active despite rogue global edge"
        );
        let boot_alpha = bootstrap(&st, Some("alpha"), 50).unwrap();
        assert!(
            boot_alpha.active_decisions.iter().any(|d| d.id == alpha_id),
            "alpha bootstrap must keep alpha decision active"
        );
        let up_global = upkeep(&mut st, None, false).unwrap();
        assert_eq!(up_global.decisions_linked, 0);

        // Even if a raw decision record references pin.id in text, upkeep must NOT retire pin.id.
        let raw_id = st.alloc_ids(1);
        let mut raw = Node::new(
            raw_id,
            "Bad raw decision",
            format!("Supersedes {}: rogue text", pin.id),
            "decisions",
            Class::Memory,
            "test",
            now,
        );
        raw.organization = Some(Scope::new("local", "proj_a").unwrap());
        st.put_document(&raw, ChunkGeometry::default(), now)
            .unwrap();
        st.commit().unwrap();

        let up = upkeep(&mut st, Some("proj_a"), false).unwrap();
        assert_eq!(up.decisions_linked, 0);
        let boot = bootstrap(&st, Some("proj_a"), 50).unwrap();
        assert_eq!(boot.pinned.len(), 1);
        assert_eq!(boot.pinned[0].id, pin.id);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn upkeep_drill_maintain_seed_rules_dm_and_handoff_work_end_to_end() {
        let dir = temp_dir("maintain");
        let store_path = dir.join("store");
        let mut st = Store::open_native(&store_path).unwrap();

        // Seed 6 standing rules idempotently
        let s1 = seed_operating_rules(&mut st, Some("proj_m")).unwrap();
        assert_eq!(s1.saved, DEFAULT_OPERATING_RULES.len());
        let s2 = seed_operating_rules(&mut st, Some("proj_m")).unwrap();
        assert_eq!(s2.saved, 0);
        assert_eq!(s2.already_pinned, DEFAULT_OPERATING_RULES.len());

        // Insert exact duplicate notes in `notes` + superseded decision
        let now = unix_now();
        for _ in 0..2 {
            let id = st.alloc_ids(1);
            let mut n = Node::new(
                id,
                "Dup note",
                "Exact duplicate observation text",
                "notes",
                Class::Memory,
                "test",
                now,
            );
            n.organization = Some(Scope::new("local", "proj_m").unwrap());
            st.put_document(&n, ChunkGeometry::default(), now).unwrap();
        }
        st.commit().unwrap();

        let d1 = decide(
            &mut st,
            &DecideRequest {
                content: "Always run hourly deterministic memory maintenance drills".into(),
                project_id: Some("proj_m".into()),
                supersedes: vec![],
                force: false,
            },
        )
        .unwrap();
        let d1_id = d1.saved_id.unwrap();
        let _d2 = decide(
            &mut st,
            &DecideRequest {
                content: "Run deterministic memory maintenance drills every two hours".into(),
                project_id: Some("proj_m".into()),
                supersedes: vec![d1_id],
                force: false,
            },
        )
        .unwrap();

        // Cross-agent DM & handoff
        let dm = dm_send(
            &mut st,
            "codex",
            "claude",
            "Ready for review.",
            Some("proj_m"),
        )
        .unwrap();
        assert_eq!(dm.namespace, "dm/codex");
        let inbox = dm_inbox(&st, "codex", Some("proj_m"), 10).unwrap();
        assert_eq!(inbox.len(), 1);
        assert!(inbox[0].content.contains("From claude: Ready for review."));

        let ho = handoff_save(
            &mut st,
            "v050-release",
            "lead",
            "Built full self-maintaining stack",
            "Run CI and tag v0.5.0",
            Some("proj_m"),
        )
        .unwrap();
        assert_eq!(ho.namespace, "handoffs/v050-release");

        // Full self-maintenance pass (upkeep + blind restore drill + 7-invariant board)
        let maint = maintain(
            &mut st,
            &MaintainOptions {
                store_path: store_path.clone(),
                project_id: Some("proj_m".into()),
                repos: vec![],
                now_file: None,
                board_out: Some(dir.join("BOARD.md")),
                run_drill: true,
                dry_run: false,
            },
        )
        .unwrap();
        assert_eq!(maint.status, "HEALTHY");
        assert_eq!(maint.upkeep.duplicates_demoted, 1);
        assert_eq!(maint.upkeep.decisions_linked, 1);
        assert_eq!(maint.drill.as_ref().unwrap().status, "DRILL_OK");
        assert_eq!(maint.board.violated, 0);
        assert!(dir.join("BOARD.md").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rate_learnloop_nudges_importance_and_reverses_cleanly_on_undo_and_reset() {
        let dir = temp_dir("learnloop");
        let mut st = Store::open_native(&dir.join("store")).unwrap();
        let now = unix_now();
        let id_a = st.alloc_ids(1);
        let mut na = Node::new(
            id_a,
            "Fact A",
            "Server binds loopback 127.0.0.1 only.",
            "notes",
            Class::Memory,
            "test",
            now,
        );
        na.importance = 0.50;
        na.organization = Some(Scope::new("local", "proj_r").unwrap());
        st.put_document(&na, ChunkGeometry::default(), now).unwrap();

        let id_b = st.alloc_ids(1);
        let mut nb = Node::new(
            id_b,
            "Fact B",
            "Stale port note.",
            "notes",
            Class::Memory,
            "test",
            now,
        );
        nb.importance = 0.60;
        nb.organization = Some(Scope::new("local", "proj_r").unwrap());
        st.put_document(&nb, ChunkGeometry::default(), now).unwrap();
        st.commit().unwrap();

        let r1 = rate_memory(
            &mut st,
            &RateRequest {
                op: "rate".into(),
                record_id: Some(id_b),
                verdict: Some("stale".into()),
                correct_id: Some(id_a),
                rating_id: None,
                note: Some("Fact A is current".into()),
                project_id: Some("proj_r".into()),
            },
        )
        .unwrap();
        assert!(r1.rank_adjusted);
        assert_eq!(r1.active_ratings, 1);
        assert!((st.get_node(id_b).unwrap().unwrap().importance - 0.48).abs() < 1e-5);
        assert!((st.get_node(id_a).unwrap().unwrap().importance - 0.60).abs() < 1e-5);

        // Undo restores exact prior importance on both records.
        let u = rate_memory(
            &mut st,
            &RateRequest {
                op: "undo".into(),
                record_id: None,
                verdict: None,
                correct_id: None,
                rating_id: None,
                note: None,
                project_id: Some("proj_r".into()),
            },
        )
        .unwrap();
        assert_eq!(u.reverted_count, 1);
        assert_eq!(u.active_ratings, 0);
        assert!((st.get_node(id_b).unwrap().unwrap().importance - 0.60).abs() < 1e-5);
        assert!((st.get_node(id_a).unwrap().unwrap().importance - 0.50).abs() < 1e-5);

        // Multiple ratings then reset restores original importance cleanly.
        let _ = rate_memory(
            &mut st,
            &RateRequest {
                op: "rate".into(),
                record_id: Some(id_a),
                verdict: Some("useful".into()),
                correct_id: None,
                rating_id: None,
                note: None,
                project_id: Some("proj_r".into()),
            },
        )
        .unwrap();
        let _ = rate_memory(
            &mut st,
            &RateRequest {
                op: "rate".into(),
                record_id: Some(id_a),
                verdict: Some("useful".into()),
                correct_id: None,
                rating_id: None,
                note: None,
                project_id: Some("proj_r".into()),
            },
        )
        .unwrap();
        assert!((st.get_node(id_a).unwrap().unwrap().importance - 0.66).abs() < 1e-5);
        let reset = rate_memory(
            &mut st,
            &RateRequest {
                op: "reset".into(),
                record_id: None,
                verdict: None,
                correct_id: None,
                rating_id: None,
                note: None,
                project_id: Some("proj_r".into()),
            },
        )
        .unwrap();
        assert_eq!(reset.reverted_count, 2);
        assert_eq!(reset.active_ratings, 0);
        assert!((st.get_node(id_a).unwrap().unwrap().importance - 0.50).abs() < 1e-5);

        // Regression P1-2: selective undo of earlier rating A when later rating B is still active
        // MUST replay B from original baseline (0.50 -> A +0.08 = 0.58 -> B -0.12 = 0.46 -> undo A => 0.38 -> reset => 0.50 -> C +0.08 => 0.58).
        let ra = rate_memory(
            &mut st,
            &RateRequest {
                op: "rate".into(),
                record_id: Some(id_a),
                verdict: Some("useful".into()),
                correct_id: None,
                rating_id: None,
                note: None,
                project_id: Some("proj_r".into()),
            },
        )
        .unwrap();
        let rb = rate_memory(
            &mut st,
            &RateRequest {
                op: "rate".into(),
                record_id: Some(id_a),
                verdict: Some("wrong".into()),
                correct_id: None,
                rating_id: None,
                note: None,
                project_id: Some("proj_r".into()),
            },
        )
        .unwrap();
        assert!((st.get_node(id_a).unwrap().unwrap().importance - 0.46).abs() < 1e-5);
        assert!(rb.rating_id.is_some());
        let undo_a = rate_memory(
            &mut st,
            &RateRequest {
                op: "undo".into(),
                record_id: None,
                verdict: None,
                correct_id: None,
                rating_id: ra.rating_id,
                note: None,
                project_id: Some("proj_r".into()),
            },
        )
        .unwrap();
        assert_eq!(undo_a.reverted_count, 1);
        assert_eq!(undo_a.active_ratings, 1);
        assert!(
            (st.get_node(id_a).unwrap().unwrap().importance - 0.38).abs() < 1e-5,
            "selective undo of A must replay remaining active B from baseline 0.50 -> 0.38, got {}",
            st.get_node(id_a).unwrap().unwrap().importance
        );
        let reset2 = rate_memory(
            &mut st,
            &RateRequest {
                op: "reset".into(),
                record_id: None,
                verdict: None,
                correct_id: None,
                rating_id: None,
                note: None,
                project_id: Some("proj_r".into()),
            },
        )
        .unwrap();
        assert_eq!(reset2.active_ratings, 0);
        assert!((st.get_node(id_a).unwrap().unwrap().importance - 0.50).abs() < 1e-5);
        let _rc = rate_memory(
            &mut st,
            &RateRequest {
                op: "rate".into(),
                record_id: Some(id_a),
                verdict: Some("useful".into()),
                correct_id: None,
                rating_id: None,
                note: None,
                project_id: Some("proj_r".into()),
            },
        )
        .unwrap();
        assert!((st.get_node(id_a).unwrap().unwrap().importance - 0.58).abs() < 1e-5);

        // Regression P1-3: cross-project and global(None) rating / undo MUST be strictly isolated.
        assert!(
            rate_memory(
                &mut st,
                &RateRequest {
                    op: "rate".into(),
                    record_id: Some(id_a),
                    verdict: Some("wrong".into()),
                    correct_id: None,
                    rating_id: None,
                    note: None,
                    project_id: Some("beta".into()),
                },
            )
            .is_err(),
            "beta must not be able to rate proj_r record"
        );
        let global_undo = rate_memory(
            &mut st,
            &RateRequest {
                op: "undo".into(),
                record_id: None,
                verdict: None,
                correct_id: None,
                rating_id: None,
                note: None,
                project_id: None,
            },
        )
        .unwrap();
        assert_eq!(
            global_undo.reverted_count, 0,
            "global undo must not touch proj_r ratings"
        );
        let proj_inspect = rate_memory(
            &mut st,
            &RateRequest {
                op: "inspect".into(),
                record_id: None,
                verdict: None,
                correct_id: None,
                rating_id: None,
                note: None,
                project_id: Some("proj_r".into()),
            },
        )
        .unwrap();
        assert_eq!(proj_inspect.active_ratings, 1);

        let _ = fs::remove_dir_all(&dir);
    }
}

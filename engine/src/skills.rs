//! Native memory-backed skills and deterministic MCP prompt serving (`v0.3.0`).
//!
//! Skills are stored as ordinary encrypted, indexed memory records under namespace
//! `skills/<slug>` (or `skills` with frontmatter `slug:`/`name:`). Zero LLM calls
//! run anywhere in discovery, trigger matching, or prompt rendering.

use crate::node::{Class, Node};
use crate::store::{Store, StoreError};
use std::collections::{BTreeMap, BTreeSet};

/// Prefix for MCP prompt names exposed from native memory skills.
pub const SKILL_PROMPT_PREFIX: &str = "skill_";
/// Maximum cleaned triggers retained per skill.
pub const MAX_TRIGGERS_PER_SKILL: usize = 12;
/// Maximum matched skill hints appended per recall/query response.
pub const MAX_MATCHED_SKILLS: usize = 3;
/// Minimum trigger length in ASCII/UTF-8 bytes after cleaning.
pub const MIN_TRIGGER_LEN: usize = 3;
/// Maximum trigger length in bytes after cleaning.
pub const MAX_TRIGGER_LEN: usize = 60;

/// Single-word generic stopwords rejected as standalone skill triggers
/// (matches `GW-SKILL-TRIGGER-STOPWORDS-AND-PROJECT-SCOPE-01` parity).
const TRIGGER_STOPWORDS: &[&str] = &[
    "add", "agent", "api", "audit", "bug", "build", "check", "code", "config", "data", "date",
    "day", "deploy", "doc", "docs", "error", "file", "fix", "get", "help", "http", "info", "issue",
    "json", "line", "list", "log", "make", "memory", "name", "new", "note", "now", "open", "path",
    "plan", "prompt", "query", "read", "recall", "review", "run", "save", "search", "set", "setup",
    "show", "skill", "start", "status", "stop", "task", "test", "text", "time", "today", "tool",
    "update", "use", "verify", "work",
];

/// Parsed native skill backed by a live memory record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillRecord {
    pub id: u64,
    pub slug: String,
    pub namespace: String,
    pub name: String,
    pub description: String,
    pub triggers: Vec<String>,
    pub project_id: Option<String>,
    pub body: String,
}

impl SkillRecord {
    /// Canonical MCP prompt name (`skill_<slug>`).
    pub fn prompt_name(&self) -> String {
        prompt_name_for_slug(&self.slug)
    }
}

/// One deterministic skill trigger match for a recall/query call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillHit {
    pub id: u64,
    pub slug: String,
    pub prompt_name: String,
    pub matched_trigger: String,
}

impl SkillHit {
    /// Canonical hint line appended to recall/query responses.
    pub fn format_hint(&self) -> String {
        format!(
            "A skill applies: {} (prompt {}, id {}): open it before working.",
            self.slug, self.prompt_name, self.id
        )
    }
}

/// Format the canonical MCP prompt name for a skill slug.
pub fn prompt_name_for_slug(slug: &str) -> String {
    format!("{SKILL_PROMPT_PREFIX}{slug}")
}

/// Extract and validate the skill slug from an MCP prompt name (`skill_<slug>`).
pub fn parse_prompt_slug(prompt_name: &str) -> Option<String> {
    let raw = prompt_name.trim().strip_prefix(SKILL_PROMPT_PREFIX)?;
    sanitize_slug(raw)
}

/// Parse an MCP prompt name supporting both `skill_<slug>` and project-disambiguated
/// `skill_<slug>@<project_id>`.
pub fn parse_prompt_name(prompt_name: &str) -> Option<(String, Option<String>)> {
    let raw = prompt_name.trim().strip_prefix(SKILL_PROMPT_PREFIX)?;
    if let Some((raw_slug, raw_proj)) = raw.split_once('@') {
        let slug = sanitize_slug(raw_slug)?;
        let proj = raw_proj.trim().to_ascii_lowercase();
        if proj.is_empty() {
            return None;
        }
        Some((slug, Some(proj)))
    } else {
        Some((sanitize_slug(raw)?, None))
    }
}

/// Count how many distinct `(slug, project_id)` entries exist per `slug`.
pub fn skill_slug_counts(skills: &[SkillRecord]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for s in skills {
        *counts.entry(s.slug.clone()).or_insert(0) += 1;
    }
    counts
}

/// Format the MCP prompt name for a skill record, keeping `skill_<slug>` when unique
/// and disambiguating with `@<project_id>` only when multiple scopes define the same slug.
pub fn prompt_name_for_record(
    skill: &SkillRecord,
    slug_counts: &BTreeMap<String, usize>,
) -> String {
    if slug_counts.get(&skill.slug).copied().unwrap_or(0) > 1 {
        if let Some(proj) = skill.project_id.as_deref() {
            return format!("{SKILL_PROMPT_PREFIX}{}@{proj}", skill.slug);
        }
    }
    prompt_name_for_slug(&skill.slug)
}

/// Sanitize a skill slug into lowercase `[a-z0-9_-]`, bounded to 1..=64 bytes.
pub fn sanitize_slug(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        let lc = ch.to_ascii_lowercase();
        if lc.is_ascii_alphanumeric() || lc == '_' {
            out.push(lc);
            prev_dash = false;
        } else if (lc == '-' || lc == ' ' || lc == '/' || lc == '.')
            && !out.is_empty()
            && !prev_dash
        {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 64 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Normalize free text into lowercase single-space-separated alphanumeric tokens.
fn normalize_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            let trimmed = cur.trim_matches(|c| c == '-' || c == '.' || c == '_');
            if !trimmed.is_empty() {
                tokens.push(trimmed.to_owned());
            }
            cur.clear();
        }
    }
    if !cur.is_empty() {
        let trimmed = cur.trim_matches(|c| c == '-' || c == '.' || c == '_');
        if !trimmed.is_empty() {
            tokens.push(trimmed.to_owned());
        }
    }
    tokens
}

/// Clean a single trigger entry, rejecting generic single-word stopwords and out-of-bounds strings.
pub fn clean_trigger_entry(raw: &str) -> Option<String> {
    let stripped = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | '[' | ']' | '(' | ')'));
    let tokens = normalize_tokens(stripped);
    if tokens.is_empty() {
        return None;
    }
    let joined = tokens.join(" ");
    if joined.len() < MIN_TRIGGER_LEN || joined.len() > MAX_TRIGGER_LEN {
        return None;
    }
    if tokens.len() == 1 && TRIGGER_STOPWORDS.binary_search(&tokens[0].as_str()).is_ok() {
        return None;
    }
    Some(joined)
}

/// Parse a comma-separated / bracketed trigger list with stopword filtering and deduplication.
pub fn parse_triggers(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for part in trimmed.split([',', ';', '|']) {
        if let Some(clean) = clean_trigger_entry(part) {
            if seen.insert(clean.clone()) {
                out.push(clean);
                if out.len() >= MAX_TRIGGERS_PER_SKILL {
                    break;
                }
            }
        }
    }
    out
}

fn unquote(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| matches!(c, '"' | '\''))
        .trim()
        .to_owned()
}

fn first_non_empty_line(body: &str) -> String {
    for line in body.lines() {
        let t = line.trim().trim_start_matches('#').trim();
        if !t.is_empty() {
            let mut clipped: String = t.chars().take(200).collect();
            if t.chars().count() > 200 {
                clipped.push_str("...");
            }
            return clipped;
        }
    }
    String::new()
}

fn parse_frontmatter_and_body(content: &str) -> (BTreeMap<String, String>, String) {
    let mut meta = BTreeMap::new();
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return (meta, String::new());
    }

    // Case 1: YAML-style `---` frontmatter block.
    if lines[0].trim() == "---" {
        if let Some(end_idx) = lines.iter().skip(1).position(|l| l.trim() == "---") {
            let close_line = end_idx + 1;
            let mut active_list_key: Option<String> = None;
            let mut list_items: Vec<String> = Vec::new();
            for line in &lines[1..close_line] {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some(item) = trimmed.strip_prefix("- ") {
                    if active_list_key.is_some() {
                        list_items.push(unquote(item));
                        continue;
                    }
                }
                if let Some(prev_key) = active_list_key.take() {
                    if !list_items.is_empty() {
                        meta.insert(prev_key, list_items.join(", "));
                        list_items.clear();
                    }
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    if val.is_empty() {
                        active_list_key = Some(key);
                    } else {
                        meta.insert(key, unquote(val));
                    }
                }
            }
            if let Some(prev_key) = active_list_key.take() {
                if !list_items.is_empty() {
                    meta.insert(prev_key, list_items.join(", "));
                }
            }
            let body = lines[(close_line + 1)..].join("\n").trim().to_owned();
            return (meta, body);
        }
    }

    // Case 2: Leading `key: value` header lines followed by blank line / body.
    let mut consumed = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if consumed > 0 {
                consumed = idx + 1;
            }
            break;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            break;
        };
        let key = k.trim().to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "name" | "slug" | "description" | "triggers" | "project_id" | "project" | "scope"
        ) {
            meta.insert(key, unquote(v));
            consumed = idx + 1;
        } else {
            break;
        }
    }
    let body = if consumed > 0 {
        lines[consumed..].join("\n").trim().to_owned()
    } else {
        content.trim().to_owned()
    };
    (meta, body)
}

/// Extract a `SkillRecord` from a live memory node under `skills/<slug>` or `skills`.
pub fn parse_skill_node(node: &Node) -> Option<SkillRecord> {
    if !node.is_live()
        || node.parent.is_some()
        || node.class != Class::Memory
        || !node.derived_from.is_empty()
    {
        return None;
    }
    let ns = node.namespace.trim();
    let ns_slug = if let Some(rest) = ns.strip_prefix("skills/") {
        if rest.trim().is_empty() {
            return None;
        }
        sanitize_slug(rest)
    } else if ns == "skills" {
        None
    } else {
        return None;
    };

    let (meta, parsed_body) = parse_frontmatter_and_body(&node.content);
    let slug = ns_slug
        .or_else(|| meta.get("slug").and_then(|v| sanitize_slug(v)))
        .or_else(|| meta.get("name").and_then(|v| sanitize_slug(v)))
        .or_else(|| sanitize_slug(&node.title))?;

    let name = meta
        .get("name")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| {
            let t = node.title.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_owned())
            }
        })
        .unwrap_or_else(|| slug.clone());

    let body = if parsed_body.is_empty() {
        node.content.trim().to_owned()
    } else {
        parsed_body
    };

    let description = meta
        .get("description")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| {
            let first = first_non_empty_line(&body);
            if first.is_empty() {
                format!("Memory skill {slug}")
            } else {
                first
            }
        });

    let triggers = meta
        .get("triggers")
        .map(|raw| parse_triggers(raw))
        .unwrap_or_default();

    let project_id = meta
        .get("project_id")
        .or_else(|| meta.get("project"))
        .or_else(|| meta.get("scope"))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "*" && s != "global" && s != "all")
        .or_else(|| {
            node.organization
                .as_ref()
                .map(|o| o.project_id().trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        });

    Some(SkillRecord {
        id: node.id,
        slug,
        namespace: ns.to_owned(),
        name,
        description,
        triggers,
        project_id,
        body,
    })
}

fn node_visible_for_active_acl(store: &Store, node: &Node) -> bool {
    if !crate::acl::enabled() {
        return true;
    }
    match crate::acl::active() {
        Some(ref requester) => crate::acl::can_read_in(store, requester, node),
        None => false,
    }
}

/// Load all live, ACL-visible native skills from `store`, keeping the newest additive
/// record (highest `node.id`) per `(slug, project_id)` pair so sibling projects with
/// identically named skills never overwrite one another.
pub fn list_skills_all(store: &Store) -> Result<Vec<SkillRecord>, StoreError> {
    let mut by_key: BTreeMap<(String, Option<String>), SkillRecord> = BTreeMap::new();
    store.for_each_node(&mut |node| {
        if !node.is_live()
            || node.parent.is_some()
            || node.class != Class::Memory
            || !node.derived_from.is_empty()
        {
            return true;
        }
        let ns = node.namespace.trim();
        if ns != "skills" && !ns.starts_with("skills/") {
            return true;
        }
        if !node_visible_for_active_acl(store, &node) {
            return true;
        }
        if let Some(skill) = parse_skill_node(&node) {
            let key = (skill.slug.clone(), skill.project_id.clone());
            let replace = match by_key.get(&key) {
                Some(prev) => skill.id > prev.id,
                None => true,
            };
            if replace {
                by_key.insert(key, skill);
            }
        }
        true
    })?;
    Ok(by_key.into_values().collect())
}

/// Load all live, ACL-visible native skills from `store`, keeping the newest additive
/// record (highest `node.id`) per canonical `slug`, sorted deterministically by `slug`.
pub fn list_skills(store: &Store) -> Result<Vec<SkillRecord>, StoreError> {
    let mut by_slug: BTreeMap<String, SkillRecord> = BTreeMap::new();
    for skill in list_skills_all(store)? {
        let replace = match by_slug.get(&skill.slug) {
            Some(prev) => skill.id > prev.id,
            None => true,
        };
        if replace {
            by_slug.insert(skill.slug.clone(), skill);
        }
    }
    Ok(by_slug.into_values().collect())
}

/// Find one live, ACL-visible skill by canonical `slug` and optional `project_id` scope.
pub fn get_skill_by_prompt(
    store: &Store,
    slug: &str,
    project_id: Option<&str>,
) -> Result<Option<SkillRecord>, StoreError> {
    let Some(clean) = sanitize_slug(slug) else {
        return Ok(None);
    };
    let all = list_skills_all(store)?;
    if let Some(proj) = project_id
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
    {
        if let Some(exact) = all
            .iter()
            .find(|s| s.slug == clean && s.project_id.as_deref() == Some(proj.as_str()))
        {
            return Ok(Some(exact.clone()));
        }
        return Ok(all
            .into_iter()
            .find(|s| s.slug == clean && s.project_id.is_none()));
    }
    if let Some(global) = all
        .iter()
        .find(|s| s.slug == clean && s.project_id.is_none())
    {
        return Ok(Some(global.clone()));
    }
    Ok(all
        .into_iter()
        .filter(|s| s.slug == clean)
        .max_by_key(|s| s.id))
}

/// Find one live, ACL-visible skill by canonical `slug`.
pub fn get_skill_by_slug(store: &Store, slug: &str) -> Result<Option<SkillRecord>, StoreError> {
    get_skill_by_prompt(store, slug, None)
}

fn padded_contains(haystack_padded: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let wrapped = format!(" {needle} ");
    haystack_padded.contains(&wrapped)
}

fn project_scope_allows(
    skill_project: Option<&str>,
    query_padded: &str,
    project_scope: Option<&str>,
    ns_scope: Option<&str>,
) -> bool {
    let Some(required) = skill_project.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    // When an explicit project scope is provided, compare trimmed ASCII-lowercased
    // project IDs directly (matching `get_skill_by_prompt`) BEFORE any free-text
    // normalization so punctuation-distinct valid IDs like `alpha` and `_alpha` never
    // collide and mentioning a sibling project name in a query never leaks across scopes.
    if let Some(proj) = project_scope.map(str::trim).filter(|s| !s.is_empty()) {
        return proj.eq_ignore_ascii_case(required);
    }
    let req_norm = normalize_tokens(required).join(" ");
    if req_norm.is_empty() {
        return false;
    }
    if let Some(ns) = ns_scope {
        let ns_padded = format!(" {} ", normalize_tokens(ns).join(" "));
        if padded_contains(&ns_padded, &req_norm) {
            return true;
        }
    }
    padded_contains(query_padded, &req_norm)
}

/// Match query + optional project/namespace scope against `skills` deterministically.
///
/// Enforces:
/// 1. Word-boundary trigger matching (no substring false positives).
/// 2. Stopword-cleaned triggers only.
/// 3. Project-scope isolation when a skill sets `project_id`.
/// 4. Deterministic ordering (longest matched trigger first, then slug ascending), capped at 3.
pub fn match_skills(
    skills: &[SkillRecord],
    query: &str,
    project_scope: Option<&str>,
    ns_scope: Option<&str>,
) -> Vec<SkillHit> {
    let q_tokens = normalize_tokens(query);
    if q_tokens.is_empty() || skills.is_empty() {
        return Vec::new();
    }
    let q_padded = format!(" {} ", q_tokens.join(" "));
    let mut hits: Vec<SkillHit> = Vec::new();
    for skill in skills {
        if skill.triggers.is_empty() {
            continue;
        }
        if !project_scope_allows(
            skill.project_id.as_deref(),
            &q_padded,
            project_scope,
            ns_scope,
        ) {
            continue;
        }
        let best_trigger = skill
            .triggers
            .iter()
            .filter(|trig| padded_contains(&q_padded, trig))
            .max_by(|a, b| a.len().cmp(&b.len()).then_with(|| b.cmp(a)));
        if let Some(matched) = best_trigger {
            hits.push(SkillHit {
                id: skill.id,
                slug: skill.slug.clone(),
                prompt_name: skill.prompt_name(),
                matched_trigger: matched.clone(),
            });
        }
    }
    hits.sort_by(|a, b| {
        b.matched_trigger
            .len()
            .cmp(&a.matched_trigger.len())
            .then_with(|| a.slug.cmp(&b.slug))
    });
    hits.truncate(MAX_MATCHED_SKILLS);
    hits
}

/// Convenience helper: load skills from `store` and evaluate trigger matches.
/// When `UOS_MYELINATION` is armed, consults `MyelinTable::load_from_store` cleanly; when off
/// (default), returns bit-identical stock `match_skills`.
pub fn match_store_skills(
    store: &Store,
    query: &str,
    project_scope: Option<&str>,
    ns_scope: Option<&str>,
) -> Result<Vec<SkillHit>, StoreError> {
    let all_skills = list_skills_all(store)?;
    let slug_counts = skill_slug_counts(&all_skills);
    let q_tokens = normalize_tokens(query);
    let q_padded = format!(" {} ", q_tokens.join(" "));
    // Filter by scope BEFORE picking the winning record per slug so syncing identical
    // skills into project B never hides project A's skill triggers or prompt lookup.
    let mut eligible_by_slug: BTreeMap<String, SkillRecord> = BTreeMap::new();
    for skill in all_skills {
        if !project_scope_allows(
            skill.project_id.as_deref(),
            &q_padded,
            project_scope,
            ns_scope,
        ) {
            continue;
        }
        let replace = match eligible_by_slug.get(&skill.slug) {
            None => true,
            Some(prev) => {
                // Prefer project-specific match over global fallback; tie-break by newest id.
                match (&skill.project_id, &prev.project_id) {
                    (Some(_), None) => true,
                    (None, Some(_)) => false,
                    _ => skill.id > prev.id,
                }
            }
        };
        if replace {
            eligible_by_slug.insert(skill.slug.clone(), skill);
        }
    }
    let scoped_skills: Vec<SkillRecord> = eligible_by_slug.into_values().collect();
    let mut hits = if crate::myelination::enabled() {
        let myelin = crate::myelination::MyelinTable::load_from_store(store, true)?;
        route_skills_with_myelin(
            &scoped_skills,
            query,
            project_scope,
            ns_scope,
            project_scope.or(ns_scope),
            Some(&myelin),
        )
    } else {
        match_skills(&scoped_skills, query, project_scope, ns_scope)
    };
    let by_id: BTreeMap<u64, &SkillRecord> = scoped_skills.iter().map(|s| (s.id, s)).collect();
    for hit in &mut hits {
        if let Some(rec) = by_id.get(&hit.id) {
            hit.prompt_name = prompt_name_for_record(rec, &slug_counts);
        }
    }
    Ok(hits)
}

fn is_stopword(tok: &str) -> bool {
    TRIGGER_STOPWORDS.binary_search(&tok).is_ok()
}

/// Route matched skills using live `MyelinTable::relation_strength` when enabled.
/// When `myelin` is `None` or disabled (`!m.is_enabled()`), delegates directly to `match_skills`
/// preserving bit-identical output.
pub fn route_skills_with_myelin(
    skills: &[SkillRecord],
    query: &str,
    project_scope: Option<&str>,
    ns_scope: Option<&str>,
    anchor: Option<&str>,
    myelin: Option<&crate::myelination::MyelinTable>,
) -> Vec<SkillHit> {
    let Some(table) = myelin.filter(|t| t.is_enabled()) else {
        return match_skills(skills, query, project_scope, ns_scope);
    };
    let q_tokens = normalize_tokens(query);
    if q_tokens.is_empty() || skills.is_empty() {
        return Vec::new();
    }
    let q_padded = format!(" {} ", q_tokens.join(" "));
    let anchor_norm = anchor.map(str::trim).filter(|s| !s.is_empty());

    let mut scored: Vec<(f64, SkillHit)> = Vec::new();
    for skill in skills {
        if skill.triggers.is_empty() {
            continue;
        }
        if !project_scope_allows(
            skill.project_id.as_deref(),
            &q_padded,
            project_scope,
            ns_scope,
        ) {
            continue;
        }
        let best_trigger = skill
            .triggers
            .iter()
            .filter(|trig| padded_contains(&q_padded, trig))
            .max_by(|a, b| a.len().cmp(&b.len()).then_with(|| b.cmp(a)));
        if let Some(matched) = best_trigger {
            let mut strength = 0.0_f64;
            if let Some(ak) = anchor_norm {
                strength = strength.max(table.relation_strength(ak, &skill.slug));
            }
            for tok in &q_tokens {
                if tok.len() < MIN_TRIGGER_LEN || is_stopword(tok) {
                    continue;
                }
                strength = strength.max(table.relation_strength(tok, &skill.slug));
            }
            let route_score =
                (matched.len() as f64) + strength * crate::myelination::ROUTE_READER_WEIGHT;
            scored.push((
                route_score,
                SkillHit {
                    id: skill.id,
                    slug: skill.slug.clone(),
                    prompt_name: skill.prompt_name(),
                    matched_trigger: matched.clone(),
                },
            ));
        }
    }
    scored.sort_by(|(sa, a), (sb, b)| {
        sb.partial_cmp(sa)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.matched_trigger.len().cmp(&a.matched_trigger.len()))
            .then_with(|| a.slug.cmp(&b.slug))
    });
    scored.truncate(MAX_MATCHED_SKILLS);
    scored.into_iter().map(|(_, hit)| hit).collect()
}

/// Store-backed helper exposing explicit `MyelinTable` activation for unit/integration callers.
pub fn match_store_skills_with_myelin(
    store: &Store,
    query: &str,
    project_scope: Option<&str>,
    ns_scope: Option<&str>,
    anchor: Option<&str>,
    myelin_enabled: bool,
) -> Result<Vec<SkillHit>, StoreError> {
    let skills = list_skills(store)?;
    if !myelin_enabled {
        return Ok(match_skills(&skills, query, project_scope, ns_scope));
    }
    let myelin = crate::myelination::MyelinTable::load_from_store(store, true)?;
    Ok(route_skills_with_myelin(
        &skills,
        query,
        project_scope,
        ns_scope,
        anchor,
        Some(&myelin),
    ))
}

/// Format matched skills into the canonical multi-line hint string.
pub fn format_skill_hints(hits: &[SkillHit]) -> Option<String> {
    if hits.is_empty() {
        return None;
    }
    Some(
        hits.iter()
            .map(SkillHit::format_hint)
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Render the full prompt text returned by MCP `prompts/get`.
pub fn render_skill_prompt_text(skill: &SkillRecord, task: Option<&str>) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Skill: {} (id {})\n", skill.name, skill.id));
    if let Some(proj) = &skill.project_id {
        out.push_str(&format!("Project scope: {proj}\n"));
    }
    if !skill.description.is_empty() {
        out.push_str(&format!("Description: {}\n", skill.description));
    }
    out.push('\n');
    out.push_str(&skill.body);
    if let Some(extra) = task.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str("\n\n## Task Context\n");
        out.push_str(extra);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{Class, Node};

    fn make_node(id: u64, namespace: &str, content: &str) -> Node {
        Node::new(
            id,
            "",
            content,
            namespace,
            Class::Memory,
            "test",
            1_700_000_000,
        )
    }

    #[test]
    fn clean_trigger_rejects_stopwords_and_keeps_phrases() {
        assert_eq!(clean_trigger_entry("deploy"), None);
        assert_eq!(clean_trigger_entry("fix"), None);
        assert_eq!(clean_trigger_entry("check"), None);
        assert_eq!(clean_trigger_entry("ab"), None);
        assert_eq!(
            clean_trigger_entry("  \"Release Checklist\" "),
            Some("release checklist".to_owned())
        );
        assert_eq!(
            clean_trigger_entry("headscale-relay"),
            Some("headscale-relay".to_owned())
        );
    }

    #[test]
    fn parses_yaml_frontmatter_and_enforces_project_scope() {
        let n1 = make_node(
            10,
            "skills/release-check",
            "---\nname: Release Check\ndescription: Verify tags before release\ntriggers: [deploy, release checklist, tag v0.2]\n---\n1. Run cargo test\n2. Verify checksums",
        );
        let n2 = make_node(
            11,
            "skills/vpqn-mesh",
            "---\nname: VPQN Mesh Ops\ndescription: Manage headscale relays\ntriggers: [headscale relay, wireguard peer]\nproject_id: vpqn\n---\nCheck derper admission logs first.",
        );
        let s1 = parse_skill_node(&n1).expect("parse s1");
        let s2 = parse_skill_node(&n2).expect("parse s2");
        assert_eq!(s1.slug, "release-check");
        assert_eq!(s1.triggers, vec!["release checklist", "tag v0.2"]);
        assert_eq!(s2.project_id.as_deref(), Some("vpqn"));

        assert!(match_skills(&[s1.clone(), s2.clone()], "deploy now", None, None).is_empty());

        let hits = match_skills(
            &[s1.clone(), s2.clone()],
            "please run the release checklist",
            None,
            None,
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].format_hint(),
            "A skill applies: release-check (prompt skill_release-check, id 10): open it before working."
        );

        assert!(match_skills(
            &[s1.clone(), s2.clone()],
            "debug headscale relay",
            None,
            None
        )
        .is_empty());
        assert!(match_skills(
            &[s1.clone(), s2.clone()],
            "debug headscale relay",
            Some("other-proj"),
            None
        )
        .is_empty());

        let scoped_hits = match_skills(
            &[s1.clone(), s2.clone()],
            "debug headscale relay",
            Some("vpqn"),
            None,
        );
        assert_eq!(scoped_hits.len(), 1);
        assert_eq!(scoped_hits[0].slug, "vpqn-mesh");

        let query_mentioned = match_skills(&[s1, s2], "debug headscale relay in vpqn", None, None);
        assert_eq!(query_mentioned.len(), 1);
        assert_eq!(query_mentioned[0].slug, "vpqn-mesh");
    }

    #[test]
    fn wave5_d9_skill_reader_changes_routing_when_strong_and_parity_when_off() {
        let dir = std::env::temp_dir().join(format!("skills-myelin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open(&dir, 1).unwrap();

        let mut alpha = make_node(
            20,
            "skills/alpha-route",
            "---\nname: Alpha Route\ntriggers: [deploy checklist]\n---\nAlpha flow",
        );
        alpha.title = "Alpha Route".to_owned();
        let mut beta = make_node(
            21,
            "skills/zeta-route",
            "---\nname: Zeta Route\ntriggers: [deploy checklist]\n---\nZeta flow",
        );
        beta.title = "Zeta Route".to_owned();
        store.put_node(&alpha).unwrap();
        store.put_node(&beta).unwrap();
        store.commit().unwrap();

        let off_hits = match_store_skills_with_myelin(
            &store,
            "run deploy checklist",
            None,
            None,
            Some("anchor-workflow"),
            false,
        )
        .unwrap();
        assert_eq!(
            off_hits.iter().map(|h| h.slug.as_str()).collect::<Vec<_>>(),
            vec!["alpha-route", "zeta-route"],
            "flag off orders alphabetically on equal trigger length"
        );

        let cold_on = match_store_skills_with_myelin(
            &store,
            "run deploy checklist",
            None,
            None,
            Some("anchor-workflow"),
            true,
        )
        .unwrap();
        assert_eq!(cold_on, off_hits, "cold pair table preserves tie order");

        let mut myelin = crate::myelination::MyelinTable::new(true);
        for _ in 0..3 {
            myelin.deposit_trace("anchor-workflow", "zeta-route");
        }
        myelin
            .sleep_tick_persist(&mut store, 16, 1_700_000_200)
            .unwrap();

        let warm_on = match_store_skills_with_myelin(
            &store,
            "run deploy checklist",
            None,
            None,
            Some("anchor-workflow"),
            true,
        )
        .unwrap();
        assert_eq!(
            warm_on.iter().map(|h| h.slug.as_str()).collect::<Vec<_>>(),
            vec!["zeta-route", "alpha-route"],
            "strong relation_strength MUST promote zeta-route ahead of alpha-route"
        );

        // With flag OFF, even a persisted warm trace MUST remain bit-identical to pre-wave order.
        let off_after_write = match_store_skills_with_myelin(
            &store,
            "run deploy checklist",
            None,
            None,
            Some("anchor-workflow"),
            false,
        )
        .unwrap();
        assert_eq!(off_after_write, off_hits);

        // Decision #29298 SHUF null-control: include un-bumped candidate/decoy pairs (`0.0`) so the
        // strength multiset contains aligned `1.0` and decoy `0.0` entries; shuffling breaks
        // endpoint alignment while preserving exact pair count and strength multiset.
        let mut pair_aligned = crate::myelination::MyelinTable::new(true);
        for _ in 0..2 {
            for _ in 0..3 {
                pair_aligned.deposit_trace("anchor-workflow", "zeta-route");
            }
            pair_aligned.sleep_update();
        }
        pair_aligned.deposit_trace("anchor-workflow", "alpha-route");
        pair_aligned.deposit_trace("decoy-a", "unrelated-x");
        pair_aligned.deposit_trace("decoy-b", "unrelated-y");
        pair_aligned.sleep_update();

        let shuf = pair_aligned.shuffled_strengths(29298);
        assert_eq!(shuf.len(), pair_aligned.len());
        assert_ne!(
            shuf.relation_strength("anchor-workflow", "zeta-route"),
            pair_aligned.relation_strength("anchor-workflow", "zeta-route")
        );

        let skills = list_skills(&store).unwrap();
        let warm_direct = route_skills_with_myelin(
            &skills,
            "run deploy checklist",
            None,
            None,
            Some("anchor-workflow"),
            Some(&pair_aligned),
        );
        let shuf_direct = route_skills_with_myelin(
            &skills,
            "run deploy checklist",
            None,
            None,
            Some("anchor-workflow"),
            Some(&shuf),
        );
        assert_eq!(warm_direct[0].slug, "zeta-route");
        assert_eq!(
            shuf_direct
                .iter()
                .map(|h| h.slug.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha-route", "zeta-route"],
            "Decision #29298 SHUF null control: permuted strengths MUST falsify alignment gain"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave5_d9_stopword_filtering_and_bounded_weight_prevent_trigger_hijack() {
        let dir = std::env::temp_dir().join(format!("skills-stopword-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open(&dir, 1).unwrap();

        let mut generic = make_node(
            30,
            "skills/zeta-route",
            "---\nname: Zeta Route\ntriggers: [deploy production]\n---\nGeneric deploy",
        );
        generic.title = "Zeta Route".to_owned();
        let mut specific = make_node(
            31,
            "skills/specific-k8s-rollout",
            "---\nname: Specific Rollout\ntriggers: [deploy production kubernetes cluster safely]\n---\nSpecific k8s rollout",
        );
        specific.title = "Specific Rollout".to_owned();
        store.put_node(&generic).unwrap();
        store.put_node(&specific).unwrap();
        store.commit().unwrap();

        let mut myelin = crate::myelination::MyelinTable::new(true);
        for _ in 0..6 {
            myelin.deposit_trace("deploy", "zeta-route");
            myelin.deposit_trace("production", "zeta-route");
        }
        myelin
            .sleep_tick_persist(&mut store, 16, 1_700_000_300)
            .unwrap();

        let hits = match_store_skills_with_myelin(
            &store,
            "deploy production kubernetes cluster safely",
            None,
            None,
            Some("completely-different-anchor"),
            true,
        )
        .unwrap();
        assert_eq!(
            hits[0].slug, "specific-k8s-rollout",
            "generic stopword / bounded weight must NEVER let 17-char trigger hijack 43-char specific match"
        );

        // Stopword-paired decoy on equal-length triggers must NEVER promote via stopword tokens.
        let eq_a = make_node(
            32,
            "skills/alpha-eq",
            "---\nname: Alpha Eq\ntriggers: [deploy target]\n---\nAlpha eq",
        );
        let eq_b = make_node(
            33,
            "skills/zeta-eq",
            "---\nname: Zeta Eq\ntriggers: [deploy target]\n---\nZeta eq",
        );
        let mut sw_table = crate::myelination::MyelinTable::new(true);
        for _ in 0..6 {
            sw_table.deposit_trace("deploy", "zeta-eq");
        }
        sw_table.sleep_update();
        let eq_skills = vec![
            parse_skill_node(&eq_a).unwrap(),
            parse_skill_node(&eq_b).unwrap(),
        ];
        let eq_hits = route_skills_with_myelin(
            &eq_skills,
            "deploy target",
            None,
            None,
            Some("completely-different-anchor"),
            Some(&sw_table),
        );
        assert_eq!(
            eq_hits.iter().map(|h| h.slug.as_str()).collect::<Vec<_>>(),
            vec!["alpha-eq", "zeta-eq"],
            "TRIGGER_STOPWORDS query tokens must never trigger myelination routing boosts"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_project_identical_skills_keep_independent_triggers_and_prompt_lookup() {
        let dir = std::env::temp_dir().join(format!(
            "augmem-skills-multiproj-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut st = Store::open_native(&dir).unwrap();
        let mut na = Node::new(
            st.alloc_ids(1),
            "Alpha skill",
            "---\nname: diagnosing-bugs\ndescription: Alpha debug skill\ntriggers:\n  - regression\n---\nAlpha body",
            "skills/diagnosing-bugs",
            Class::Memory,
            "sync-repo",
            100,
        );
        na.organization = Some(crate::organization::Scope::new("local", "alpha").unwrap());
        let id_a = na.id;
        st.put_document(&na, crate::chunk::ChunkGeometry::default(), 100)
            .unwrap();

        let mut nb = Node::new(
            st.alloc_ids(1),
            "Beta skill",
            "---\nname: diagnosing-bugs\ndescription: Beta debug skill\ntriggers:\n  - regression\n---\nBeta body",
            "skills/diagnosing-bugs",
            Class::Memory,
            "sync-repo",
            200,
        );
        nb.organization = Some(crate::organization::Scope::new("local", "beta").unwrap());
        let id_b = nb.id;
        st.put_document(&nb, crate::chunk::ChunkGeometry::default(), 200)
            .unwrap();
        st.commit().unwrap();

        let hits_a = match_store_skills(&st, "diagnose a regression", Some("alpha"), None).unwrap();
        assert_eq!(hits_a.len(), 1);
        assert_eq!(hits_a[0].id, id_a);
        assert_eq!(hits_a[0].prompt_name, "skill_diagnosing-bugs@alpha");

        // Regression: explicitly selecting project "alpha" MUST NEVER leak project "beta"'s skill
        // even when the query mentions "beta" verbatim.
        let hits_a_mentions_beta = match_store_skills(
            &st,
            "diagnose a regression in the beta release",
            Some("alpha"),
            None,
        )
        .unwrap();
        assert_eq!(hits_a_mentions_beta.len(), 1);
        assert_eq!(hits_a_mentions_beta[0].id, id_a);
        assert_eq!(
            hits_a_mentions_beta[0].prompt_name,
            "skill_diagnosing-bugs@alpha"
        );

        let hits_b = match_store_skills(&st, "diagnose a regression", Some("beta"), None).unwrap();
        assert_eq!(hits_b.len(), 1);
        assert_eq!(hits_b[0].id, id_b);
        assert_eq!(hits_b[0].prompt_name, "skill_diagnosing-bugs@beta");

        // Regression: punctuation-distinct valid project IDs `alpha` and `_alpha` MUST NOT collide.
        let mut n_under = Node::new(
            st.alloc_ids(1),
            "Underscore alpha skill",
            "---\nname: diagnosing-bugs\ndescription: Underscore alpha debug skill\ntriggers:\n  - regression\n---\nUnderscore alpha body",
            "skills/diagnosing-bugs",
            Class::Memory,
            "sync-repo",
            300,
        );
        n_under.organization = Some(crate::organization::Scope::new("local", "_alpha").unwrap());
        let id_under = n_under.id;
        st.put_document(&n_under, crate::chunk::ChunkGeometry::default(), 300)
            .unwrap();
        st.commit().unwrap();

        let hits_alpha_strict =
            match_store_skills(&st, "diagnose a regression", Some("alpha"), None).unwrap();
        assert_eq!(hits_alpha_strict.len(), 1);
        assert_eq!(hits_alpha_strict[0].id, id_a);
        assert_eq!(
            hits_alpha_strict[0].prompt_name,
            "skill_diagnosing-bugs@alpha"
        );
        let hits_under_strict =
            match_store_skills(&st, "diagnose a regression", Some("_alpha"), None).unwrap();
        assert_eq!(hits_under_strict.len(), 1);
        assert_eq!(hits_under_strict[0].id, id_under);
        assert_eq!(
            hits_under_strict[0].prompt_name,
            "skill_diagnosing-bugs@_alpha"
        );

        let (slug_a, proj_a) = parse_prompt_name(&hits_a[0].prompt_name).unwrap();
        let opened_a = get_skill_by_prompt(&st, &slug_a, proj_a.as_deref())
            .unwrap()
            .unwrap();
        assert_eq!(opened_a.id, id_a);
        assert!(opened_a.body.contains("Alpha body"));

        let (slug_b, proj_b) = parse_prompt_name(&hits_b[0].prompt_name).unwrap();
        let opened_b = get_skill_by_prompt(&st, &slug_b, proj_b.as_deref())
            .unwrap()
            .unwrap();
        assert_eq!(opened_b.id, id_b);
        assert!(opened_b.body.contains("Beta body"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

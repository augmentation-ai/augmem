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
    if !node.is_live() || node.class != Class::Memory || !node.derived_from.is_empty() {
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
/// record (highest `node.id`) per canonical `slug`, sorted deterministically by `slug`.
pub fn list_skills(store: &Store) -> Result<Vec<SkillRecord>, StoreError> {
    let mut by_slug: BTreeMap<String, SkillRecord> = BTreeMap::new();
    store.for_each_node(&mut |node| {
        if !node.is_live() || node.class != Class::Memory || !node.derived_from.is_empty() {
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
            let replace = match by_slug.get(&skill.slug) {
                Some(prev) => skill.id > prev.id,
                None => true,
            };
            if replace {
                by_slug.insert(skill.slug.clone(), skill);
            }
        }
        true
    })?;
    Ok(by_slug.into_values().collect())
}

/// Find one live, ACL-visible skill by canonical `slug`.
pub fn get_skill_by_slug(store: &Store, slug: &str) -> Result<Option<SkillRecord>, StoreError> {
    let Some(clean) = sanitize_slug(slug) else {
        return Ok(None);
    };
    let skills = list_skills(store)?;
    Ok(skills.into_iter().find(|s| s.slug == clean))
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
    let Some(required) = skill_project else {
        return true;
    };
    let req_norm = normalize_tokens(required).join(" ");
    if req_norm.is_empty() {
        return true;
    }
    if let Some(proj) = project_scope {
        let proj_padded = format!(" {} ", normalize_tokens(proj).join(" "));
        if padded_contains(&proj_padded, &req_norm) {
            return true;
        }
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
pub fn match_store_skills(
    store: &Store,
    query: &str,
    project_scope: Option<&str>,
    ns_scope: Option<&str>,
) -> Result<Vec<SkillHit>, StoreError> {
    let skills = list_skills(store)?;
    Ok(match_skills(&skills, query, project_scope, ns_scope))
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
}

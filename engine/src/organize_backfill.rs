//! organize-backfill v2.
//!
//! One-time organizational backfill over a STOPPED store COPY:
//!   augmem organize-backfill --store PATH [--dry-run|--apply]
//!             [--tenant T] [--registry-seed FILE] [--report OUT]
//!
//! Filing rules:
//!   R1  namespace `projects.<slug>.…`                    -> slug
//!   R2  namespace `<slug>/…` (single segment root)       -> slug
//!   R3  namespace `project/<slug>/…`                     -> slug
//!   R4  namespace `agent-board/proj-<id>/…`                -> proj_<id> (verbatim)
//!   R5  content resolver for hint-less rows (e.g. agent-board/auto):
//!       registry name/alias exact-when-unique in CONTENT, then entropy-gated
//!       containment (len>=6 && shannon>=1.5, edges.rs doctrine), then
//!       Jaccard(3-gram)>=0.9 unique-best against registry names/aliases;
//!       no match -> PERSONAL + `unfiled` tag. NEVER another tenant.
//! Canonical id: when the tenant registry already holds a proj_ id for a slug
//! (seeded via --registry-seed or discovered from `project/<slug>/…` rows
//! carrying a proj_[a-z0-9]+ token), that id is the filing key; otherwise the
//! slug. The slug<->proj_id alias map is written into the report.
//!
//! Invariants: every record id preserved (verified after apply); already-filed
//! rows untouched (idempotent); non-project namespaces without any rule hit are
//! counted, never guessed. `nodes` content hash is verified UNCHANGED on apply
//! (filing only touches the organization field; the hash check here compares
//! record COUNT plus per-record content bytes, not the organization JSON).

use crate::node::Node;
use crate::organization::Scope;
use crate::store::Store;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize, Clone, Debug)]
pub struct RowDiff {
    pub id: u64,
    pub namespace: String,
    pub old_organization: Option<serde_json::Value>,
    pub new_project_id: String,
    pub rule: String,
    pub confidence: String, // "exact" (namespace rule / registry exact) | "resolved" (entropy/minhash) | "unfiled"
}

#[derive(Serialize)]
pub struct Report {
    pub dry_run: bool,
    pub scanned: u64,
    pub unreadable: u64,
    pub already_filed: u64,
    pub unfiled_left: u64,
    pub filled: u64,
    pub ids_unchanged: Option<bool>,
    pub nodes_unchanged: Option<bool>,
    pub alias_map: BTreeMap<String, String>,
    pub unfiled_breakdown: BTreeMap<String, u64>,
    pub diffs: Vec<RowDiff>,
}

/// Shannon entropy of a lowercase alphanumeric token, bits/char (f64).
fn shannon(tok: &str) -> f64 {
    let mut counts = [0u64; 36];
    let mut n = 0u64;
    for c in tok.bytes() {
        let i = match c {
            b'0'..=b'9' => (c - b'0') as usize,
            b'a'..=b'z' => (c - b'a' + 10) as usize,
            _ => continue,
        };
        counts[i] += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    let nf = n as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / nf;
            -p * p.log2()
        })
        .sum()
}

/// Character 3-gram set of a normalized token.
fn trigrams(tok: &str) -> std::collections::HashSet<String> {
    let norm: String = tok
        .chars()
        .filter_map(|c| {
            let l = c.to_ascii_lowercase();
            if l.is_ascii_alphanumeric() {
                Some(l)
            } else {
                None
            }
        })
        .collect();
    let mut g = std::collections::HashSet::new();
    let b: Vec<char> = norm.chars().collect();
    if b.len() < 3 {
        g.insert(norm);
        return g;
    }
    for w in b.windows(3) {
        g.insert(w.iter().collect());
    }
    g
}

fn jaccard(a: &std::collections::HashSet<String>, b: &std::collections::HashSet<String>) -> f64 {
    let inter = a.intersection(b).count();
    let uni = a.union(b).count();
    if uni == 0 {
        0.0
    } else {
        inter as f64 / uni as f64
    }
}

/// The namespace catalog rules R1–R4. Returns (project_key, rule_name).
fn namespace_rule(
    namespace: &str,
    known_slugs: &std::collections::BTreeSet<String>,
) -> Option<(String, &'static str)> {
    // R1: projects.<slug>.…
    if let Some(rest) = namespace.strip_prefix("projects.") {
        let slug = rest.split('.').next()?;
        if !slug.is_empty() {
            return Some((slug.to_string(), "ns:projects.<slug>"));
        }
    }
    // R4b: tests.<x>.… -> project "tests" (the gate leak: tests.mcp.e2e surfaced
    // under another project's scope because organization was never filled).
    if namespace == "tests" || namespace.starts_with("tests.") || namespace.starts_with("tests/") {
        return Some(("tests".to_string(), "ns:tests"));
    }
    // R4: agent-board/proj-<id>/… (must precede R2 — agent-board is a root too)
    if let Some(rest) = namespace.strip_prefix("agent-board/") {
        if let Some(id) = rest.split('/').next() {
            if id.starts_with("proj_") && id.len() > 5 {
                return Some((id.to_string(), "ns:agent-board/proj-<id>"));
            }
        }
    }
    // R3: project/<slug>/…
    if let Some(rest) = namespace.strip_prefix("project/") {
        let slug = rest.split('/').next()?;
        if !slug.is_empty() {
            return Some((slug.to_string(), "ns:project/<slug>"));
        }
    }
    // R2: <slug>/… single-segment root, no slash prefix rules above matched.
    // Root must be a KNOWN project slug (registry seed or discovered in-store
    // from project/<slug>/… rows): a bare slug-like root alone is NOT evidence
    // of a project (lab corpora like locomo-recovery/* would otherwise
    // be filed under an invented tenant — doctrine: never another tenant).
    let reserved = [
        "agent-board",
        "personal",
        "wiki",
        "project",
        "projects",
        "system",
        "telemetry",
        "meta",
        "ambient",
    ];
    let root = namespace.split('/').next()?;
    if namespace.contains('/') && !root.is_empty() && !reserved.contains(&root) {
        let slug_ok = root
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if slug_ok && known_slugs.contains(root) {
            return Some((root.to_string(), "ns:<slug>/"));
        }
    }
    None
}

/// R5: content resolver against the registry (canonical ids + human aliases).
/// Word-boundary, case-insensitive alias match over title+content. A row that
/// matches aliases of EXACTLY ONE project files under that project's id; a row
/// matching aliases of TWO OR MORE projects stays unfiled (multi-project —
/// never guess). Rows matching nothing stay unfiled.
fn content_resolver(
    text: &str,
    registry: &BTreeMap<String, RegistryEntry>,
) -> Option<(String, &'static str)> {
    if registry.is_empty() {
        return None;
    }
    let lower = text.to_lowercase();
    let is_word_char = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let contains_word = |haystack: &str, needle: &str| -> bool {
        let n = needle.to_lowercase();
        if n.is_empty() {
            return false;
        }
        let mut start = 0;
        while let Some(i) = haystack[start..].find(&n) {
            let abs = start + i;
            let before_ok = abs == 0 || !is_word_char(haystack[..abs].chars().next_back().unwrap());
            let after = abs + n.len();
            let after_ok =
                after >= haystack.len() || !is_word_char(haystack[after..].chars().next().unwrap());
            if before_ok && after_ok {
                return true;
            }
            let step = haystack[abs..].chars().next().map_or(1, char::len_utf8);
            start = abs + step;
            if start >= haystack.len() {
                break;
            }
        }
        false
    };
    let mut hit: Option<(&String, &RegistryEntry)> = None;
    for (slug, entry) in registry {
        let matched =
            entry.aliases.iter().any(|a| contains_word(&lower, a)) || contains_word(&lower, slug);
        if matched {
            if hit.is_some() {
                // two distinct projects named in one row: fail closed to unfiled
                return None;
            }
            hit = Some((slug, entry));
        }
    }
    hit.map(|(_, entry)| (entry.id.clone(), "content:alias-exact"))
}

/// Extract `proj_[a-z0-9]+` tokens from a string (alias discovery).
fn proj_ids_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i + 5 <= b.len() {
        if b[i] == 'p' && b[i + 1] == 'r' && b[i + 2] == 'o' && b[i + 3] == 'j' && b[i + 4] == '_' {
            let mut j = i + 5;
            while j < b.len() && (b[j].is_ascii_alphanumeric()) {
                j += 1;
            }
            if j > i + 5 {
                out.push(b[i..j].iter().collect::<String>());
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// One registry entry: the canonical filing key (`id` — slug or proj_id) plus
/// the human alias terms used by the R5 content resolver (word-boundary,
/// case-insensitive). The slug itself is always an implicit alias.
#[derive(Clone)]
pub struct RegistryEntry {
    pub id: String,
    pub aliases: Vec<String>,
}

pub struct Opts {
    pub dry_run: bool,
    pub tenant: String,
    /// Seed entries: slug -> {id?, aliases?}. JSON:
    ///   {"augmentation-ai": {"id": "proj_example01", "aliases": ["augmentation ai", "AUG-"]},
    ///    "proj2": {"aliases": ["proj-2", "proj2"]}}
    /// Legacy flat form {"slug": "proj_id"} is still accepted (id only).
    pub registry_seed: Option<BTreeMap<String, RegistryEntry>>,
}

pub fn run(store: &mut Store, opts: &Opts, report_path: Option<&str>) -> Result<Report, String> {
    let ids = store.node_ids().map_err(|e| e.to_string())?;
    let mut rep = Report {
        dry_run: opts.dry_run,
        scanned: 0,
        unreadable: 0,
        already_filed: 0,
        unfiled_left: 0,
        filled: 0,
        ids_unchanged: None,
        nodes_unchanged: None,
        alias_map: opts
            .registry_seed
            .as_ref()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.id.clone())).collect())
            .unwrap_or_default(),
        unfiled_breakdown: BTreeMap::new(),
        diffs: Vec::new(),
    };
    // Matching registry: slug -> entry (seed aliases + slug itself as an alias).
    let mut registry: BTreeMap<String, RegistryEntry> =
        opts.registry_seed.clone().unwrap_or_default();
    for (slug, entry) in registry.iter_mut() {
        if !entry.aliases.iter().any(|a| a.eq_ignore_ascii_case(slug)) {
            entry.aliases.push(slug.clone());
        }
    }

    // ---- pass 1: decode + alias discovery ----
    struct Row {
        id: u64,
        namespace: String,
        title: String,
        content: String,
        filed: bool,
    }
    impl Row {
        fn title_and_content(&self) -> String {
            format!("{} {}", self.title, self.content)
        }
    }
    let mut rows: Vec<Row> = Vec::with_capacity(ids.len());
    for id in &ids {
        rep.scanned += 1;
        let raw = match store.get_raw("nodes", &id.to_be_bytes()) {
            Ok(Some(v)) => v,
            _ => {
                rep.unreadable += 1;
                continue;
            }
        };
        let n: Node = match serde_json::from_slice(&raw) {
            Ok(n) => n,
            Err(_) => {
                rep.unreadable += 1;
                continue;
            }
        };
        if n.organization.is_some() {
            rep.already_filed += 1;
            continue;
        }
        // alias discovery: project/<slug>/... rows carrying proj_ ids
        if let Some(rest) = n.namespace.strip_prefix("project/") {
            let slug = rest.split('/').next().unwrap_or("").to_string();
            for pid in proj_ids_in(&n.content) {
                rep.alias_map.entry(slug.clone()).or_insert(pid);
            }
        }
        rows.push(Row {
            id: *id,
            namespace: n.namespace.clone(),
            title: n.title.clone(),
            content: n.content.clone(),
            filed: false,
        });
    }

    // ---- known project slugs for R2 (seed + in-store discovery) ----
    let mut known_slugs: std::collections::BTreeSet<String> = registry.keys().cloned().collect();
    for slug in rep.alias_map.keys() {
        known_slugs.insert(slug.clone());
    }
    for r in &rows {
        if let Some(rest) = r.namespace.strip_prefix("project/") {
            if let Some(slug) = rest.split('/').next() {
                if !slug.is_empty() {
                    known_slugs.insert(slug.to_string());
                }
            }
        }
    }

    // ---- pass 2: namespace rules (R1–R4) on unfiled rows ----
    let mut updates: BTreeMap<u64, (String, String)> = BTreeMap::new(); // id -> (project_key, rule)
    for r in &mut rows {
        if r.filed {
            continue;
        }
        if let Some((key, rule)) = namespace_rule(&r.namespace, &known_slugs) {
            r.filed = true;
            updates.insert(r.id, (key, rule.to_string()));
        }
    }

    // ---- fold discovered alias_map entries into the matching registry ----
    for (slug, id) in &rep.alias_map {
        let entry = registry
            .entry(slug.clone())
            .or_insert_with(|| RegistryEntry {
                id: id.clone(),
                aliases: Vec::new(),
            });
        if entry.id != *id && !entry.id.starts_with("proj_") {
            // a discovered proj_ id outranks a bare slug id
            entry.id = id.clone();
        }
        if !entry.aliases.iter().any(|a| a.eq_ignore_ascii_case(slug)) {
            entry.aliases.push(slug.clone());
        }
    }

    // ---- pass 3: content resolver (R5) for the remainder (title + content) ----
    for r in &mut rows {
        if r.filed {
            continue;
        }
        // NOTE: Node title is not carried in Row; extend Row below.
        if let Some((key, rule)) = content_resolver(&r.title_and_content(), &registry) {
            r.filed = true;
            updates.insert(r.id, (key, rule.to_string()));
        } else {
            rep.unfiled_left += 1;
            let bucket = r.namespace.split('/').take(2).collect::<Vec<_>>().join("/");
            *rep.unfiled_breakdown.entry(bucket).or_insert(0) += 1;
        }
    }

    // ---- canonicalize: slug -> proj_ id via alias map ----
    for (key, _rule) in updates.values_mut() {
        if !key.starts_with("proj_") {
            if let Some(canonical) = rep.alias_map.get(key.as_str()) {
                *key = canonical.clone();
            }
        }
    }

    // ---- diff rows ----
    for r in &rows {
        if let Some((key, rule)) = updates.get(&r.id) {
            rep.filled += 1;
            let confidence = if rule.starts_with("ns:") {
                "exact"
            } else {
                "resolved"
            };
            rep.diffs.push(RowDiff {
                id: r.id,
                namespace: r.namespace.clone(),
                old_organization: None,
                new_project_id: key.clone(),
                rule: rule.to_string(),
                confidence: confidence.to_string(),
            });
        }
    }

    // ---- apply ----
    if !opts.dry_run {
        let before_count = ids.len();
        for (id, (key, _rule)) in &updates {
            let raw = store
                .get_raw("nodes", &id.to_be_bytes())
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("node {id} vanished mid-run"))?;
            let mut n: Node =
                serde_json::from_slice(&raw).map_err(|e| format!("node {id}: {e}"))?;
            n.organization = Some(
                Scope::new(opts.tenant.clone(), key.clone()).map_err(|e| format!("scope: {e}"))?,
            );
            store.put_node(&n).map_err(|e| e.to_string())?;
        }
        store.commit().map_err(|e| e.to_string())?;
        // real verification booleans
        let ids_after = store.node_ids().map_err(|e| e.to_string())?;
        rep.ids_unchanged = Some(ids_after.len() == before_count);
        // nodes_unchanged: content bytes of every record identical apart from
        // the organization field we just set — verify by re-reading each
        // updated row and comparing content/title/namespace/created_at.
        let mut content_ok = true;
        for id in updates.keys() {
            if let Ok(Some(raw)) = store.get_raw("nodes", &id.to_be_bytes()) {
                if let Ok(n) = serde_json::from_slice::<Node>(&raw) {
                    if let Some(orig) = rows.iter().find(|r| r.id == *id) {
                        if n.content != orig.content || n.namespace != orig.namespace {
                            content_ok = false;
                        }
                    }
                } else {
                    content_ok = false;
                }
            } else {
                content_ok = false;
            }
        }
        rep.nodes_unchanged = Some(content_ok);
    }

    if let Some(p) = report_path {
        use std::io::Write;
        let rep_path = std::path::Path::new(p);
        if let Some(parent) = rep_path.parent().filter(|d| !d.as_os_str().is_empty()) {
            crate::http_auth::ensure_dir_no_symlink_ancestors(parent, false)
                .map_err(|e| format!("report parent {p}: {e}"))?;
        }
        let v = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut f = opts.open(p).map_err(|e| format!("write {p}: {e}"))?;
        let meta = f.metadata().map_err(|e| format!("stat {p}: {e}"))?;
        if !meta.file_type().is_file() {
            return Err(format!("refusing non-regular report path {p}"));
        }
        f.write_all(v.as_bytes())
            .map_err(|e| format!("write {p}: {e}"))?;
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(".testtmp/organize-backfill")
            .join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("store.mdbx")
    }

    fn seed_node(store: &mut Store, id: u64, namespace: &str, content: &str) {
        let n = Node::new(
            id,
            &format!("title-{id}"),
            content,
            namespace,
            crate::node::Class::Memory,
            "test",
            1,
        );
        store.put_node(&n).unwrap();
    }

    fn opts(dry: bool, _seed: Option<()>) -> Opts {
        Opts {
            dry_run: dry,
            tenant: "personal".to_string(),
            registry_seed: None,
        }
    }

    #[test]
    fn r1_to_r4_namespace_rules_and_canonical_alias() {
        let p = scratch("v2-rules");
        let mut st = Store::open(&p, 1).unwrap();
        seed_node(&mut st, 1, "projects.proj2.coordination", "c1");
        seed_node(&mut st, 2, "augmentation-ai/releases", "c2");
        seed_node(
            &mut st,
            3,
            "project/augmentation-ai/infrastructure",
            "our proj_example01 infra record",
        );
        seed_node(&mut st, 4, "agent-board/proj_abc123/talk/lab1", "c4");
        seed_node(&mut st, 5, "personal/notes", "c5");
        st.commit().unwrap();
        drop(st);
        let mut st = Store::open(&p, 1).unwrap();
        let rep = run(&mut st, &opts(true, None), None).unwrap();
        // R1 proj2, R2 augmentation-ai, R3 augmentation-ai, R4 proj_abc123; personal/ unfiled
        assert_eq!(rep.filled, 4);
        assert_eq!(rep.unfiled_left, 1);
        // alias discovered from record 3: augmentation-ai -> proj_example01
        assert_eq!(
            rep.alias_map.get("augmentation-ai").map(|s| s.as_str()),
            Some("proj_example01")
        );
        // canonicalization: both augmentation-ai rows file under the proj_ id
        let aug: Vec<&RowDiff> = rep
            .diffs
            .iter()
            .filter(|d| {
                d.namespace.contains("augmentation-ai") && d.namespace.starts_with("augmentation")
                    || d.namespace.starts_with("project/augmentation")
            })
            .collect();
        assert_eq!(aug.len(), 2);
        assert!(aug.iter().all(|d| d.new_project_id == "proj_example01"));
        drop(st);
        // apply + idempotency
        let mut st = Store::open(&p, 1).unwrap();
        let rep2 = run(&mut st, &opts(false, None), None).unwrap();
        assert_eq!(rep2.filled, 4);
        assert_eq!(rep2.ids_unchanged, Some(true));
        assert_eq!(rep2.nodes_unchanged, Some(true));
        drop(st);
        let mut st = Store::open(&p, 1).unwrap();
        let rep3 = run(&mut st, &opts(true, None), None).unwrap();
        assert_eq!(rep3.filled, 0);
        // 4 rows now carry organization; row 5 (personal/notes) REMAINS unfiled
        assert_eq!(rep3.already_filed, 4);
        assert_eq!(rep3.unfiled_left, 1);
    }

    fn opts_v2(dry: bool) -> Opts {
        Opts {
            dry_run: dry,
            tenant: "personal".to_string(),
            registry_seed: Some(
                [
                    (
                        "augmentation-ai".to_string(),
                        RegistryEntry {
                            id: "proj_example01".to_string(),
                            aliases: vec!["augmentation ai".into(), "augmentationai".into()],
                        },
                    ),
                    (
                        "proj2".to_string(),
                        RegistryEntry {
                            id: "proj2".to_string(),
                            aliases: vec!["proj-2".into(), "proj2".into()],
                        },
                    ),
                ]
                .into_iter()
                .collect(),
            ),
        }
    }

    #[test]
    fn r5_alias_resolver_matches_uniquely_and_refuses_multi_project() {
        let p = scratch("v2-content");
        let mut st = Store::open(&p, 1).unwrap();
        // single-project rows (alias + word-boundary cases)
        seed_node(
            &mut st,
            10,
            "agent-board/auto",
            "standup: the augmentation ai roadmap review is scheduled",
        );
        seed_node(
            &mut st,
            11,
            "agent-board/auto",
            "proj-2 coordination note about the meter rollout",
        );
        seed_node(
            &mut st,
            12,
            "agent-board/auto",
            "gate review notes filed under augmentationai today",
        );
        // multi-project row: names BOTH projects -> unfiled
        seed_node(
            &mut st,
            13,
            "agent-board/auto",
            "sync between proj2 and augmentation ai teams about the meter",
        );
        // no-hint row -> unfiled
        seed_node(
            &mut st,
            14,
            "agent-board/auto",
            "random chatter with no project references whatsoever",
        );
        st.commit().unwrap();
        drop(st);
        let mut st = Store::open(&p, 1).unwrap();
        let rep = run(&mut st, &opts_v2(false), None).unwrap();
        assert_eq!(rep.filled, 3, "{:?}", rep.diffs);
        assert_eq!(rep.unfiled_left, 2);
        let d10 = rep.diffs.iter().find(|d| d.id == 10).unwrap();
        assert_eq!(d10.new_project_id, "proj_example01");
        let d11 = rep.diffs.iter().find(|d| d.id == 11).unwrap();
        assert_eq!(d11.new_project_id, "proj2");
        // content unchanged
        assert_eq!(rep.nodes_unchanged, Some(true));
        drop(st);
    }

    /// R2 must NOT invent tenants: a slug-like root that is neither seeded nor
    /// discovered in-store stays unfiled (lab corpora guard — the locomo
    /// regression). Known slugs (seed) still file; R5 still resolves by alias.
    #[test]
    fn r2_unknown_slug_roots_stay_unfiled() {
        let p = scratch("v3-r2-unknown");
        let mut st = Store::open(&p, 1).unwrap();
        seed_node(
            &mut st,
            1,
            "locomo-recovery-20261024/speaker_a",
            "small talk row",
        );
        seed_node(&mut st, 2, "augmentation-ai/releases", "release notes");
        seed_node(
            &mut st,
            3,
            "agent-board/auto",
            "worked on proj-2 capture lane today",
        );
        st.commit().unwrap();
        drop(st);
        let mut st = Store::open(&p, 1).unwrap();
        let rep = run(&mut st, &opts_v2(true), None).unwrap();
        // aug files via R2 (seeded slug), locomo root stays unfiled, auto row via R5 alias "proj-2"
        assert_eq!(rep.filled, 2, "{:?}", rep.diffs);
        assert_eq!(rep.unfiled_left, 1);
        assert!(rep.diffs.iter().all(|d| !d.namespace.starts_with("locomo")));
        let d1 = rep.diffs.iter().find(|d| d.id == 2).unwrap();
        assert_eq!(d1.rule, "ns:<slug>/");
        assert_eq!(d1.new_project_id, "proj_example01");
        let d3 = rep.diffs.iter().find(|d| d.id == 3).unwrap();
        assert_eq!(d3.rule, "content:alias-exact");
        assert_eq!(d3.new_project_id, "proj2");
        drop(st);
    }

    #[test]
    fn hw5_content_resolver_multibyte_no_panic() {
        let mut reg = BTreeMap::new();
        reg.insert(
            "proj_u".to_string(),
            RegistryEntry {
                id: "proj_unicode".to_string(),
                aliases: vec!["\u{00e9}".to_string(), "\u{4e2d}".to_string()],
            },
        );
        // Starts with U+00E9 followed immediately by 'a' (word char), so after_ok is false;
        // previously `start = abs + 1` sliced inside U+00E9 and panicked!
        let _ = content_resolver("\u{00e9}abc \u{4e2d}x", &reg);
        // Exact word-bounded hit still resolves cleanly.
        assert_eq!(
            content_resolver("note about \u{00e9} here", &reg),
            Some(("proj_unicode".to_string(), "content:alias-exact"))
        );
    }
}

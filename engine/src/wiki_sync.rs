//! Native Git & GitHub repository wiki-in-memory ingestion (`augmem sync-repo`).
//!
//! Zero-LLM deterministic ingestion of repository documentation, Markdown wikis,
//! `SKILL.md` playbooks, and recent git commit digests into `wiki/<slug>`,
//! `skills/<slug>`, and `git/<slug>` namespaces with exact git commit/blob provenance,
//! heading breadcrumbs (`File.md § H1 > H2 > H3`), content-hash deduplication,
//! and inline secret hygiene checks.

use crate::chunk::ChunkGeometry;
use crate::node::{Class, MemType, Node, State};
use crate::organization::Scope;
use crate::store::Store;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB per Markdown file
const MAX_SECTION_BYTES: usize = 3200;
const MAX_GIT_LOG_DEFAULT: usize = 20;
const MAX_GIT_LOG_CAP: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncRepoOptions {
    /// Local git repository path or `https://github.com/org/repo[.git]` URL.
    pub source: String,
    /// Optional slug override (defaults to repository directory / name).
    pub name: Option<String>,
    /// Optional project scope stamped onto saved nodes.
    pub project_id: Option<String>,
    /// When true, only sync core docs (README, docs/, wiki/, ADR, CHANGELOG, SKILL.md, etc.).
    pub core_only: bool,
    /// Number of recent git commits to index into `git/<slug>` (0 disables).
    pub git_log_limit: usize,
    /// When true, scan and report without writing to the store.
    pub dry_run: bool,
    /// Allow cloning HTTPS GitHub/Git URLs (true for CLI, false for MCP unless explicitly enabled).
    pub allow_remote_https: bool,
}

impl Default for SyncRepoOptions {
    fn default() -> Self {
        Self {
            source: String::new(),
            name: None,
            project_id: None,
            core_only: false,
            git_log_limit: MAX_GIT_LOG_DEFAULT,
            dry_run: false,
            allow_remote_https: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncRepoReport {
    pub schema: String,
    pub slug: String,
    pub head_commit: String,
    pub remote_url: Option<String>,
    pub dry_run: bool,
    pub files_scanned: usize,
    pub sections_saved: usize,
    pub skills_saved: usize,
    pub commits_saved: usize,
    pub skipped_unchanged: usize,
    pub skipped_secret_guard: usize,
    pub skipped_non_regular: usize,
    pub namespaces: Vec<String>,
    pub saved_ids: Vec<u64>,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone)]
struct SectionChunk {
    heading_path: String,
    body: String,
}

struct TempCloneGuard {
    path: Option<PathBuf>,
}

impl Drop for TempCloneGuard {
    fn drop(&mut self) {
        if let Some(p) = &self.path {
            let _ = fs::remove_dir_all(p);
        }
    }
}

/// Normalize a repository name into a safe namespace slug (`[a-z0-9-]`).
pub fn slugify(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .rsplit('/')
        .next()
        .unwrap_or("repo");
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_dash = false;
    for ch in trimmed.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "repo".to_owned()
    } else {
        out
    }
}

fn is_non_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1])) // RFC 6598 shared address space /10
                || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // Benchmark 198.18.0.0/15
                || o[0] >= 240
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ip(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // Link-local fe80::/10
                || (seg[0] & 0xffc0) == 0xfec0 // Deprecated site-local fec0::/10
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // Documentation 2001:db8::/32
        }
    }
}

/// Strict HTTPS-only remote validation: refuses `file://`, `ssh://`, `ext::`, `-` flags,
/// bracketed IPv6 / IPv4-mapped loopback/private ranges, RFC 1918, CGNAT, link-local,
/// ULA, authority confusion (`?`/`#`), and hostnames resolving to non-public IPs.
pub fn validate_remote_https_url(url: &str) -> Result<String, String> {
    let u = url.trim();
    if u.is_empty() || u.len() > 512 {
        return Err("remote URL must be 1..=512 bytes".into());
    }
    if u.starts_with('-') || u.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(
            "remote URL contains invalid leading dash, whitespace, or control chars".into(),
        );
    }
    if !u.starts_with("https://") {
        return Err("only https:// remote repository URLs are permitted".into());
    }
    let rest = &u["https://".len()..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('%')
        || authority.contains("..")
    {
        return Err("remote URL host must not contain credentials, escapes, or traversal".into());
    }
    let (host_raw, port_opt, is_bracketed) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err("remote URL contains malformed bracketed IPv6 host".into());
        };
        let ipv6 = &after_open[..close_idx];
        let tail = &after_open[close_idx + 1..];
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err("remote URL contains malformed IPv6 authority".into());
        };
        (ipv6, port, true)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("remote URL IPv6 literal must be bracketed".into());
        }
        (h, Some(p), false)
    } else {
        (authority, None, false)
    };
    let port: u16 = match port_opt {
        None => 443,
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err("remote URL port must be numeric".into());
            }
            let n = p
                .parse::<u16>()
                .map_err(|_| "remote URL port out of range".to_string())?;
            if n == 0 {
                return Err("remote URL port must be non-zero".into());
            }
            n
        }
    };
    let host_lc = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host_lc.is_empty()
        || host_lc == "localhost"
        || host_lc.ends_with(".localhost")
        || host_lc.ends_with(".local")
        || host_lc.ends_with(".internal")
    {
        return Err("remote URL refuses loopback or private network hosts".into());
    }
    if is_bracketed {
        let ip = host_lc
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| "remote URL bracketed host must be a valid IPv6 literal".to_string())?;
        if is_non_public_ip(std::net::IpAddr::V6(ip)) {
            return Err("remote URL refuses loopback or private network hosts".into());
        }
    } else if let Ok(ip) = host_lc.parse::<std::net::IpAddr>() {
        if is_non_public_ip(ip) {
            return Err("remote URL refuses loopback or private network hosts".into());
        }
    } else {
        // Also reject numeric shorthand IPv4 literals (e.g. `2130706433`, `0x7f000001`, `127.1`, `0177.0.0.1`, `0x7f.0.0.1`).
        let all_numeric_labels = !host_lc.is_empty()
            && host_lc.split('.').all(|seg| {
                !seg.is_empty()
                    && (seg.bytes().all(|b| b.is_ascii_digit())
                        || seg.strip_prefix("0x").is_some_and(|hex| {
                            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                        }))
            });
        if all_numeric_labels {
            return Err("remote URL refuses non-canonical numeric IP shorthand".into());
        }
        // Best-effort DNS resolution check: if the hostname resolves in this environment
        // and ANY returned address is non-public, refuse immediately.
        use std::net::ToSocketAddrs;
        if let Ok(addrs) = (host_lc.as_str(), port).to_socket_addrs() {
            for sa in addrs {
                if is_non_public_ip(sa.ip()) {
                    return Err(
                        "remote URL hostname resolves to a loopback or private network address"
                            .into(),
                    );
                }
            }
        }
    }
    Ok(u.to_owned())
}

/// Deterministic check for inline secrets before saving repository text to memory.
pub fn detect_inline_secret(text: &str) -> Option<&'static str> {
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return Some("private_key_block");
    }
    for (label, prefix, min_tail) in [
        ("github_pat", "ghp_", 30usize),
        ("github_fine_pat", "github_pat_", 30),
        ("aws_access_key", "AKIA", 16),
        ("webhook_secret", "whsec_", 24),
        ("openai_proj_key", "sk-proj-", 24),
        ("anthropic_key", "sk-ant-", 24),
        ("stripe_live_key", "sk_live_", 24),
    ] {
        let mut rest = text;
        while let Some(idx) = rest.find(prefix) {
            let after = &rest[idx + prefix.len()..];
            let token_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if token_len >= min_tail {
                return Some(label);
            }
            rest = after;
        }
    }
    None
}

/// Returns true if a relative repo path qualifies under `--core-only`.
pub fn is_core_doc(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if !lower.ends_with(".md") {
        return false;
    }
    if !rel_path.contains('/') {
        return true; // Root markdown files (README.md, CHANGELOG.md, etc.)
    }
    lower.starts_with("docs/")
        || lower.starts_with("wiki/")
        || lower.starts_with("adr/")
        || lower.starts_with("handoffs/")
        || lower.ends_with("/skill.md")
        || lower.contains("readme")
        || lower.contains("roadmap")
        || lower.contains("north-star")
        || lower.contains("architecture")
}

/// Split Markdown text into heading-scoped sections (`H1 > H2 > H3`) bounded by `MAX_SECTION_BYTES`.
pub fn split_markdown_sections(markdown: &str) -> Vec<(String, String)> {
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut current_heading = String::new();
    let mut current_lines: Vec<String> = Vec::new();
    let mut raw_sections: Vec<(String, String)> = Vec::new();
    let mut in_fence = false;

    let flush = |heading: &str, lines: &mut Vec<String>, out: &mut Vec<(String, String)>| {
        let body = lines.join("\n").trim().to_owned();
        lines.clear();
        if !body.is_empty() {
            out.push((heading.to_owned(), body));
        }
    };

    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            current_lines.push(line.to_owned());
            continue;
        }
        if !in_fence && trimmed.starts_with('#') {
            let level = trimmed.bytes().take_while(|&b| b == b'#').count();
            if (1..=6).contains(&level) {
                let rest = trimmed[level..].trim();
                if !rest.is_empty() && trimmed.as_bytes().get(level) == Some(&b' ') {
                    flush(&current_heading, &mut current_lines, &mut raw_sections);
                    while stack.last().is_some_and(|(lvl, _)| *lvl >= level) {
                        stack.pop();
                    }
                    stack.push((level, rest.to_owned()));
                    current_heading = stack
                        .iter()
                        .map(|(_, h)| h.as_str())
                        .collect::<Vec<_>>()
                        .join(" > ");
                    continue;
                }
            }
        }
        current_lines.push(line.to_owned());
    }
    flush(&current_heading, &mut current_lines, &mut raw_sections);

    // Sub-split oversized sections cleanly on line boundaries.
    let mut bounded: Vec<(String, String)> = Vec::new();
    for (heading, body) in raw_sections {
        if body.len() <= MAX_SECTION_BYTES {
            bounded.push((heading, body));
            continue;
        }
        let mut part = 1usize;
        let mut buf = String::new();
        for line in body.lines() {
            if !buf.is_empty() && buf.len() + line.len() + 1 > MAX_SECTION_BYTES {
                let part_head = if heading.is_empty() {
                    format!("part {part}")
                } else {
                    format!("{heading} (part {part})")
                };
                bounded.push((part_head, buf.trim().to_owned()));
                buf.clear();
                part += 1;
            }
            if !buf.is_empty() {
                buf.push('\n');
            }
            buf.push_str(line);
        }
        if !buf.trim().is_empty() {
            let part_head = if heading.is_empty() {
                format!("part {part}")
            } else {
                format!("{heading} (part {part})")
            };
            bounded.push((part_head, buf.trim().to_owned()));
        }
    }
    bounded
}

fn isolated_git() -> Command {
    let mut git = Command::new("git");
    git.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .args([
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "diff.external=",
            "-c",
            "core.pager=cat",
            "-c",
            "protocol.allow=never",
        ]);
    git
}

fn run_git(repo_dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = isolated_git()
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run git {:?}: {e}", args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git {:?} exited {}: {}",
            args,
            out.status,
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn remote_to_web_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(".git");
    if let Some(rest) = trimmed.strip_prefix("https://") {
        // Strip any accidental userinfo before @
        let host_path = rest.rsplit('@').next().unwrap_or(rest);
        return Some(format!("https://{host_path}"));
    }
    if let Some(rest) = trimmed.strip_prefix("git@github.com:") {
        return Some(format!("https://github.com/{rest}"));
    }
    None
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

fn collect_existing_hashes(
    store: &Store,
    prefixes: &[String],
    project_id: Option<&str>,
) -> Result<BTreeSet<(String, String)>, String> {
    let mut seen = BTreeSet::new();
    store
        .for_each_node_strict(&mut |n| {
            if n.state == State::Live
                && n.parent.is_none()
                && (prefixes.contains(&n.namespace) || n.namespace.starts_with("skills/"))
                && n.organization.as_ref().map(|o| o.project_id()) == project_id
            {
                seen.insert((n.namespace, sha256_hex(n.content.as_bytes())));
            }
            true
        })
        .map_err(|e| format!("failed to scan existing wiki records: {e}"))?;
    Ok(seen)
}

/// Derive a clean skill namespace (`skills/<skill-slug>`) from a repo-relative `SKILL.md` path
/// so every synced playbook becomes its own native MCP prompt (`skill_<skill-slug>`) and auto-triggers.
fn skill_namespace_for_path(rel: &str, repo_slug: &str) -> String {
    let path = Path::new(rel);
    if let Some(parent_name) = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
    {
        let s = slugify(parent_name);
        if !s.is_empty() && s != "skills" && s != "repo" {
            return format!("skills/{s}");
        }
    }
    format!("skills/{repo_slug}")
}

/// Sync a local Git repository (or HTTPS GitHub repo URL) into `wiki/<slug>`, `skills/<slug>`, and `git/<slug>`.
pub fn sync_repo(store: &mut Store, opts: &SyncRepoOptions) -> Result<SyncRepoReport, String> {
    let src = opts.source.trim();
    if src.is_empty() {
        return Err("source path or HTTPS URL is required".into());
    }

    let mut _clone_guard = TempCloneGuard { path: None };
    let repo_dir: PathBuf = if src.starts_with("https://") || src.starts_with("http://") {
        if !opts.allow_remote_https {
            return Err(
                "remote HTTPS cloning is disabled in this mode; pass a local repo path".into(),
            );
        }
        let clean_url = validate_remote_https_url(src)?;
        let tmp_dir = std::env::temp_dir().join(format!(
            "augmem-sync-repo-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let status = isolated_git()
            .args([
                "-c",
                "core.symlinks=false",
                "-c",
                "protocol.https.allow=always",
                "-c",
                "http.followRedirects=false",
                "clone",
                "--depth",
                "1",
                "--no-tags",
                "--",
                &clean_url,
            ])
            .arg(&tmp_dir)
            .output()
            .map_err(|e| format!("failed to spawn git clone: {e}"))?;
        if !status.status.success() {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(format!(
                "git clone failed: {}",
                String::from_utf8_lossy(&status.stderr).trim()
            ));
        }
        _clone_guard.path = Some(tmp_dir.clone());
        tmp_dir
    } else {
        let p = PathBuf::from(src);
        let mut cursor = PathBuf::new();
        for comp in p.components() {
            cursor.push(comp.as_os_str());
            let anc_meta = fs::symlink_metadata(&cursor)
                .map_err(|e| format!("cannot inspect source path {}: {e}", cursor.display()))?;
            if anc_meta.file_type().is_symlink()
                && !crate::augmemdb::is_macos_system_root_symlink(&cursor)
            {
                return Err("source path must not traverse symlink directories".into());
            }
        }
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| format!("cannot inspect source path {}: {e}", p.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("source path must be a real non-symlink directory".into());
        }
        p.canonicalize()
            .map_err(|e| format!("cannot canonicalize source path: {e}"))?
    };

    let head = run_git(&repo_dir, &["rev-parse", "HEAD"])?
        .trim()
        .to_owned();
    let remote_web = run_git(&repo_dir, &["remote", "get-url", "origin"])
        .ok()
        .and_then(|u| remote_to_web_url(&u));

    let slug = match &opts.name {
        Some(n) if !n.trim().is_empty() => slugify(n),
        _ => {
            if let Some(web) = &remote_web {
                slugify(web)
            } else {
                slugify(
                    repo_dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("repo"),
                )
            }
        }
    };

    let wiki_ns = format!("wiki/{slug}");
    let skills_ns = format!("skills/{slug}");
    let git_ns = format!("git/{slug}");
    let tracked_namespaces = vec![wiki_ns.clone(), skills_ns.clone(), git_ns.clone()];
    let mut existing =
        collect_existing_hashes(store, &tracked_namespaces, opts.project_id.as_deref())?;

    let mut skipped_non_regular = 0usize;
    let ls_out = run_git(&repo_dir, &["ls-files", "-s", "--", "*.md", "*.MD"])?;
    let mut entries: Vec<(String, String)> = Vec::new();
    for line in ls_out.lines() {
        let Some((meta, rel)) = line.split_once('\t') else {
            continue;
        };
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let mode = parts[0];
        let blob = parts[1];
        if !matches!(mode, "100644" | "100755") {
            skipped_non_regular += 1;
            continue; // Refuse git symlinks
        }
        if rel.contains("..") || rel.starts_with('/') {
            continue;
        }
        if opts.core_only && !is_core_doc(rel) {
            continue;
        }
        entries.push((rel.to_owned(), blob.to_owned()));
    }
    entries.sort();

    let now = unix_now();
    let mut files_scanned = 0usize;
    let mut sections_saved = 0usize;
    let mut skills_saved = 0usize;
    let mut commits_saved = 0usize;
    let mut skipped_unchanged = 0usize;
    let mut skipped_secret_guard = 0usize;
    let mut saved_ids: Vec<u64> = Vec::new();
    let mut used_ns: BTreeSet<String> = BTreeSet::new();

    for (rel, blob) in &entries {
        // Walk every relative path component from repo_dir and refuse any intermediate
        // or leaf symlink before reading so a tracked directory swapped to a symlink
        // can never escape repo_dir.
        let mut cursor = repo_dir.clone();
        let mut component_ok = true;
        for comp in Path::new(rel).components() {
            match comp {
                std::path::Component::Normal(part) => {
                    cursor.push(part);
                    match fs::symlink_metadata(&cursor) {
                        Ok(m) if !m.file_type().is_symlink() => {}
                        _ => {
                            component_ok = false;
                            break;
                        }
                    }
                }
                _ => {
                    component_ok = false;
                    break;
                }
            }
        }
        if !component_ok {
            skipped_non_regular += 1;
            continue;
        }
        let full = cursor;
        let Ok(canon_full) = full.canonicalize() else {
            skipped_non_regular += 1;
            continue;
        };
        if !canon_full.starts_with(&repo_dir) {
            skipped_non_regular += 1;
            continue;
        }
        let mut open_opts = fs::OpenOptions::new();
        open_opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut f = match open_opts.open(&full) {
            Ok(fh) => fh,
            Err(_) => {
                skipped_non_regular += 1;
                continue;
            }
        };
        let Ok(meta) = f.metadata() else {
            skipped_non_regular += 1;
            continue;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_FILE_BYTES {
            skipped_non_regular += 1;
            continue;
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        if std::io::Read::read_to_end(
            &mut std::io::Read::take(&mut f, MAX_FILE_BYTES.saturating_add(1)),
            &mut bytes,
        )
        .is_err()
            || bytes.len() as u64 > MAX_FILE_BYTES
        {
            skipped_non_regular += 1;
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            skipped_non_regular += 1;
            continue;
        };
        files_scanned += 1;

        let changed_date = run_git(
            &repo_dir,
            &["log", "-1", "--format=%ad", "--date=short", "--", rel],
        )
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned());

        let mut blob_end = blob.len().min(10);
        while blob_end > 0 && !blob.is_char_boundary(blob_end) {
            blob_end -= 1;
        }
        let blob_short = &blob[..blob_end];
        let link_part = remote_web
            .as_ref()
            .map(|w| format!(", {w}/blob/{head}/{rel}"))
            .unwrap_or_default();

        let is_skill =
            rel.eq_ignore_ascii_case("SKILL.md") || rel.to_ascii_lowercase().ends_with("/skill.md");
        if is_skill {
            // Store each `SKILL.md` verbatim (preserving YAML frontmatter `name`, `description`,
            // and `triggers`) in its own `skills/<skill-slug>` namespace so `engine/src/skills.rs`
            // exposes it natively as MCP prompt `skill_<skill-slug>` with live auto-triggering.
            let skill_ns = skill_namespace_for_path(rel, &slug);
            let trimmed_skill = text.trim();
            if trimmed_skill.is_empty() {
                continue;
            }
            let content = format!(
                "{trimmed_skill}\n\n<!-- provenance: {slug} {rel} git blob {blob_short} changed {changed_date}{link_part} -->\n"
            );
            if detect_inline_secret(&content).is_some() {
                skipped_secret_guard += 1;
                continue;
            }
            let digest = sha256_hex(content.as_bytes());
            let key = (skill_ns.clone(), digest);
            if existing.contains(&key) {
                skipped_unchanged += 1;
                continue;
            }
            existing.insert(key);
            used_ns.insert(skill_ns.clone());
            if !opts.dry_run {
                let id = store.alloc_ids(1);
                let skill_label = skill_ns.strip_prefix("skills/").unwrap_or(&slug);
                let title = format!("Skill: {skill_label} ({rel})");
                let mut n = Node::new(
                    id,
                    title,
                    &content,
                    &skill_ns,
                    Class::Memory,
                    "sync-repo".to_owned(),
                    now,
                );
                n.mem_type = MemType::Rule;
                n.importance = 0.85;
                if let Some(pid) = &opts.project_id {
                    n.organization = Some(
                        Scope::new("local", pid).map_err(|e| format!("invalid project_id: {e}"))?,
                    );
                }
                store
                    .put_document(&n, ChunkGeometry::default(), now)
                    .map_err(|e| format!("failed storing synced skill {rel}: {e}"))?;
                saved_ids.push(id);
            }
            skills_saved += 1;
            continue;
        }

        let target_ns = &wiki_ns;
        let sections = split_markdown_sections(&text);

        for (heading, body) in sections {
            let section_hdr = if heading.is_empty() {
                format!(
                    "{slug} repository wiki: {rel} (git blob {blob_short}, changed {changed_date}{link_part}):"
                )
            } else {
                format!(
                    "{slug} repository wiki: {rel} § {heading} (git blob {blob_short}, changed {changed_date}{link_part}):"
                )
            };
            let content = format!("{section_hdr}\n{body}");
            if detect_inline_secret(&content).is_some() {
                skipped_secret_guard += 1;
                continue;
            }
            let digest = sha256_hex(content.as_bytes());
            let key = (target_ns.clone(), digest);
            if existing.contains(&key) {
                skipped_unchanged += 1;
                continue;
            }
            existing.insert(key);
            used_ns.insert(target_ns.clone());
            if !opts.dry_run {
                let id = store.alloc_ids(1);
                let title = if heading.is_empty() {
                    format!("{slug}: {rel}")
                } else {
                    format!("{slug}: {rel} § {heading}")
                };
                let mut n = Node::new(
                    id,
                    title,
                    &content,
                    target_ns,
                    Class::Memory,
                    "sync-repo".to_owned(),
                    now,
                );
                n.mem_type = if is_skill {
                    MemType::Rule
                } else {
                    MemType::Semantic
                };
                n.importance = if is_skill { 0.85 } else { 0.65 };
                if let Some(pid) = &opts.project_id {
                    n.organization = Some(
                        Scope::new("local", pid).map_err(|e| format!("invalid project_id: {e}"))?,
                    );
                }
                store
                    .put_document(&n, ChunkGeometry::default(), now)
                    .map_err(|e| format!("failed saving {rel}: {e}"))?;
                saved_ids.push(id);
            }
            if is_skill {
                skills_saved += 1;
            } else {
                sections_saved += 1;
            }
        }
    }

    // Index recent git commit digests by day into `git/<slug>`.
    let log_limit = opts.git_log_limit.min(MAX_GIT_LOG_CAP);
    if log_limit > 0 {
        let limit_arg = format!("-n{log_limit}");
        if let Ok(log_out) = run_git(
            &repo_dir,
            &[
                "log",
                &limit_arg,
                "--date=short",
                "--pretty=format:%ad\t%h\t%s",
            ],
        ) {
            let mut by_day: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for line in log_out.lines() {
                let mut parts = line.splitn(3, '\t');
                let (Some(day), Some(sha), Some(subj)) = (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                by_day
                    .entry(day.to_owned())
                    .or_default()
                    .push(format!("- {sha}: {subj}"));
            }
            for (day, commits) in by_day {
                let mut head_end = head.len().min(10);
                while head_end > 0 && !head.is_char_boundary(head_end) {
                    head_end -= 1;
                }
                let content = format!(
                    "{slug} git commit digest ({day}, head {}):\n{}",
                    &head[..head_end],
                    commits.join("\n")
                );
                if detect_inline_secret(&content).is_some() {
                    skipped_secret_guard += 1;
                    continue;
                }
                let digest = sha256_hex(content.as_bytes());
                let key = (git_ns.clone(), digest);
                if existing.contains(&key) {
                    skipped_unchanged += 1;
                    continue;
                }
                existing.insert(key);
                used_ns.insert(git_ns.clone());
                if !opts.dry_run {
                    let id = store.alloc_ids(1);
                    let mut n = Node::new(
                        id,
                        format!("{slug} git digest {day}"),
                        &content,
                        &git_ns,
                        Class::Memory,
                        "sync-repo".to_owned(),
                        now,
                    );
                    n.mem_type = MemType::Event;
                    n.importance = 0.55;
                    if let Some(pid) = &opts.project_id {
                        n.organization = Some(
                            Scope::new("local", pid)
                                .map_err(|e| format!("invalid project_id: {e}"))?,
                        );
                    }
                    store
                        .put_document(&n, ChunkGeometry::default(), now)
                        .map_err(|e| format!("failed saving git digest {day}: {e}"))?;
                    saved_ids.push(id);
                }
                commits_saved += 1;
            }
        }
    }

    if !opts.dry_run && !saved_ids.is_empty() {
        store
            .commit()
            .map_err(|e| format!("failed committing synced repo: {e}"))?;
    }

    let namespaces: Vec<String> = used_ns.into_iter().collect();
    let receipt_input = format!(
        "{slug}|{head}|{files_scanned}|{sections_saved}|{skills_saved}|{commits_saved}|{skipped_unchanged}|{skipped_secret_guard}"
    );
    Ok(SyncRepoReport {
        schema: "augmem.sync-repo/1".into(),
        slug,
        head_commit: head,
        remote_url: remote_web,
        dry_run: opts.dry_run,
        files_scanned,
        sections_saved,
        skills_saved,
        commits_saved,
        skipped_unchanged,
        skipped_secret_guard,
        skipped_non_regular,
        namespaces,
        saved_ids,
        receipt_sha256: sha256_hex(receipt_input.as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn local_and_clone_git_have_isolated_defaults() {
        let git = isolated_git();
        let vars: std::collections::BTreeMap<_, _> = git
            .get_envs()
            .map(|(k, v)| (k.to_str().unwrap(), v.map(|value| value.to_str().unwrap())))
            .collect();
        assert_eq!(vars["GIT_CONFIG_NOSYSTEM"], Some("1"));
        assert_eq!(vars["GIT_CONFIG_GLOBAL"], Some("/dev/null"));
        assert_eq!(vars["GIT_TERMINAL_PROMPT"], Some("0"));
        for k in [
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
            "GIT_DIR",
            "GIT_WORK_TREE",
        ] {
            assert_eq!(vars[k], None);
        }
        let args: Vec<_> = git.get_args().map(|s| s.to_str().unwrap()).collect();
        for v in [
            "core.fsmonitor=",
            "core.hooksPath=/dev/null",
            "protocol.allow=never",
        ] {
            assert!(args.windows(2).any(|p| p == ["-c", v]));
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "augmem-wikisync-{tag}-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn split_markdown_tracks_heading_breadcrumbs_and_ignores_fences() {
        let md = "# Guide\nIntro text.\n## Setup\n```bash\n# not a heading\necho hi\n```\n### Linux\nRun binary.\n";
        let secs = split_markdown_sections(md);
        assert_eq!(secs.len(), 3);
        assert_eq!(secs[0].0, "Guide");
        assert_eq!(secs[1].0, "Guide > Setup");
        assert!(secs[1].1.contains("# not a heading"));
        assert_eq!(secs[2].0, "Guide > Setup > Linux");
    }

    #[test]
    fn remote_url_validation_blocks_ssrf_and_non_https() {
        assert!(validate_remote_https_url("https://github.com/org/repo").is_ok());
        assert!(validate_remote_https_url("file:///etc/passwd").is_err());
        assert!(validate_remote_https_url("ssh://git@github.com/org/repo").is_err());
        assert!(validate_remote_https_url("https://127.0.0.1/repo").is_err());
        assert!(validate_remote_https_url("https://localhost/repo").is_err());
        assert!(validate_remote_https_url("--upload-pack=sh").is_err());
    }

    #[test]
    fn sync_repo_indexes_markdown_skills_git_log_dedups_and_blocks_secrets() {
        let root = temp_dir("e2e");
        let repo = root.join("sample-repo");
        fs::create_dir_all(repo.join("docs")).unwrap();
        fs::create_dir_all(repo.join("skills/deploy")).unwrap();

        let git = |args: &[&str]| {
            let st = Command::new("git")
                .current_dir(&repo)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Tester")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Tester")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .unwrap();
            assert!(st.success(), "git {:?} failed", args);
        };

        git(&["init", "-q"]);
        fs::write(
            repo.join("README.md"),
            "# Sample Project\nLocal-first architecture.\n## Quickstart\nRun augmem.\n",
        )
        .unwrap();
        let fake_tok = format!("{}{}", "ghp", "_1234567890abcdefghijklmnopqrstuvwxyz1234");
        fs::write(
            repo.join("docs/secrets-fixture.md"),
            format!("# Bad Section\nToken: {fake_tok}\n"),
        )
        .unwrap();
        fs::write(
            repo.join("skills/deploy/SKILL.md"),
            "# Deploy Skill\nAlways verify checksums before rollout.\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "initial docs and skill"]);

        let store_path = root.join("store");
        let mut store = Store::open_native(&store_path).unwrap();
        let opts = SyncRepoOptions {
            source: repo.to_string_lossy().into_owned(),
            name: Some("sample-project".into()),
            project_id: Some("proj_demo".into()),
            core_only: false,
            git_log_limit: 5,
            dry_run: false,
            allow_remote_https: false,
        };

        let first = sync_repo(&mut store, &opts).unwrap();
        assert_eq!(first.slug, "sample-project");
        assert_eq!(first.sections_saved, 2);
        assert_eq!(first.skills_saved, 1);
        assert_eq!(first.commits_saved, 1);
        assert_eq!(first.skipped_secret_guard, 1);
        assert!(first.namespaces.contains(&"skills/deploy".to_owned()));

        // Re-running must be 100% idempotent (0 new saves).
        let second = sync_repo(&mut store, &opts).unwrap();
        assert_eq!(second.sections_saved, 0);
        assert_eq!(second.skills_saved, 0);
        assert_eq!(second.commits_saved, 0);
        assert_eq!(second.skipped_unchanged, 4);

        // Syncing the same repo into a different project_id must NOT be deduplicated against proj_demo.
        let mut opts_beta = opts.clone();
        opts_beta.project_id = Some("proj_beta".into());
        let beta = sync_repo(&mut store, &opts_beta).unwrap();
        assert_eq!(beta.sections_saved, 2);
        assert_eq!(beta.skills_saved, 1);
        assert_eq!(beta.commits_saved, 1);
        assert_eq!(beta.skipped_unchanged, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_remote_https_url_blocks_ipv6_private_and_authority_ssrf() {
        let rfc1918_a = format!("https://{}.{}.{}.{}/org/repo", 172, 16, 0, 1);
        let rfc1918_b = format!("https://{}.{}.{}.{}/org/repo", 172, 31, 255, 254);
        let rfc6598 = format!("https://{}.{}.{}.{}/org/repo", 100, 64, 0, 1);
        for bad in [
            "https://[::1]/org/repo",
            "https://[::1%25lo]/org/repo",
            "https://[::ffff:127.0.0.1]/org/repo",
            "https://[fe80::1]/org/repo",
            "https://[fc00::1]/org/repo",
            rfc1918_a.as_str(),
            rfc1918_b.as_str(),
            "https://0.0.0.0/org/repo",
            rfc6598.as_str(),
            "https://localhost./org/repo",
            "https://sub.localhost/org/repo",
            "https://localhost?foo/bar",
            "https://127.0.0.1#frag",
            "https://2130706433/org/repo",
            "https://0x7f000001/org/repo",
            "http://github.com/augmentation-ai/augmem",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_remote_https_url(bad).is_err(),
                "SSRF url must be refused: {bad}"
            );
        }
        assert!(validate_remote_https_url("https://github.com/augmentation-ai/augmem").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn sync_repo_refuses_intermediate_directory_symlink_escape() {
        let root = std::env::temp_dir().join(format!(
            "augmem-wiki-symlink-escape-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = fs::remove_dir_all(&root);
        let outside = root.join("outside");
        let repo = root.join("repo");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(repo.join("docs")).unwrap();
        fs::write(
            outside.join("guide.md"),
            "# Secret Outside\nDO_NOT_READ_OUTSIDE_REPO\n",
        )
        .unwrap();
        fs::write(
            repo.join("docs/guide.md"),
            "# Safe Inside\nInside repo content.\n",
        )
        .unwrap();

        let git = |args: &[&str]| {
            let st = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .env("GIT_AUTHOR_NAME", "Tester")
                .env("GIT_AUTHOR_EMAIL", "tester@example.com")
                .env("GIT_COMMITTER_NAME", "Tester")
                .env("GIT_COMMITTER_EMAIL", "tester@example.com")
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {:?} failed", args);
        };
        git(&["init", "-q"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "initial"]);

        // Replace tracked docs/ dir in working tree with a symlink to outside/.
        fs::remove_dir_all(repo.join("docs")).unwrap();
        std::os::unix::fs::symlink(&outside, repo.join("docs")).unwrap();

        let mut store = Store::open_native(&root.join("store")).unwrap();
        let rep = sync_repo(
            &mut store,
            &SyncRepoOptions {
                source: repo.to_string_lossy().into_owned(),
                name: Some("escape-test".into()),
                project_id: None,
                core_only: false,
                git_log_limit: 0,
                dry_run: false,
                allow_remote_https: false,
            },
        )
        .unwrap();
        assert_eq!(rep.sections_saved, 0);
        assert_eq!(rep.skipped_non_regular, 1);
        let mut leaked = false;
        store
            .for_each_node_strict(&mut |n| {
                if n.content.contains("DO_NOT_READ_OUTSIDE_REPO") {
                    leaked = true;
                }
                true
            })
            .unwrap();
        assert!(!leaked, "outside symlinked file must never be stored");
        let _ = fs::remove_dir_all(&root);
    }
}

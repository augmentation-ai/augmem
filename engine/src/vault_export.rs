//! W3-P5 VAULT v2 -- export (MASTER-ARCHITECTURE W3-P5).
//!
//! Nodes -> an Obsidian-compatible markdown tree. Replaces the role of
//! `native-trial-harness/vault1/vault_gen.py` for node content. The export is
//! READ-ONLY on the store (it opens the snapshot file read-only) and writes only
//! under `--out`. Edits come back through `vault_import`, which never writes the
//! store either: it emits proposals.
//!
//! One note per exported node:
//!
//! ```text
//! ---
//! mx_id: 123
//! mx_rev: "<supersede::revision(node)>"        store-side revision at export
//! mx_ns: "project/foo/notes"
//! mx_tags: ["a","b"]
//! mx_src_rev: "<blake3(tags + body)>"          vault-side revision at export
//! mx_title: "..."
//! mx_class: "memory"
//! mx_state: "live"
//! mx_locked: true                              only on locked notes (owner lock)
//! ---
//! # heading
//!
//! <content, wikilink-escaped>
//!
//! <!-- mx:links -->
//! - superseded_by:: [[slug-456]]
//! - derived_from:: mx:789 (not exported)
//! ```
//!
//! `mx_rev` answers "did the STORE change since export", `mx_src_rev` answers
//! "did the VAULT change since export". Both changed = conflict (import).
//!
//! Links come from the structural relations that exist on this branch:
//! `superseded_by` (and `State::Superseded{by_id}`), `derived_from`,
//! `consolidated_into`, `parent`, `twin_of`. With `ExportOpts.edges` (the CLI
//! default since W3-P2) the current non-structural W3-P2 edges are added
//! (`supersedes`, `links_to`, `mentions`, ...): from the `edges` table when a
//! backfill exists, else derived in memory, read-only (`edges::export_links`).
//! A wikilink is written ONLY when the target is in the export, so
//! every `[[...]]` resolves; an out-of-export target is written as plain
//! `mx:<id>` text and counted.
//!
//! SECRETS are never exported: class Secret, reach_reason SecretRefused, any
//! Withheld reach, a secret-ish namespace segment, or credential-shaped content.
//!
//! Here a project is a canonical KEY (`project/<key>` or `projects/<key>`, case/sep-folded) and
//! Home gets exactly one entry per key.
//!
//! W3-P1 `_abstract.md` / `_overview.md` tiers are NOT on this branch
//! (engine-r9 does not contain w3-p1-paths-tiers), so they are not generated.

use crate::node::{Class, Node, Reach, ReachReason, State};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const LINKS_MARKER: &str = "<!-- mx:links -->";
pub const MANIFEST_DIR: &str = ".mx";
pub const MANIFEST_FILE: &str = "manifest.jsonl";
/// Zero-width word joiner used to break `[[` inside node content so content
/// never creates an unresolved wikilink. Escaping is bijective (see `esc`).
const WJ: char = '\u{2060}';

// ---------------------------------------------------------------------------
// selection
// ---------------------------------------------------------------------------

/// Why a node is withheld from the vault as sensitive. `None` = exportable as
/// far as sensitivity goes.
pub fn secret_reason(n: &Node) -> Option<&'static str> {
    if n.class == Class::Secret {
        return Some("class_secret");
    }
    if n.reach_reason == ReachReason::SecretRefused {
        return Some("reach_secret_refused");
    }
    if n.reach == Reach::Withheld {
        return Some("reach_withheld");
    }
    if n.block
        .as_ref()
        .map(|b| b.owner_scope.to_ascii_lowercase().contains("secret"))
        .unwrap_or(false)
    {
        return Some("block_secret_scope");
    }
    for seg in n.namespace.split('/') {
        let s = seg.trim().to_ascii_lowercase();
        if SECRET_SEGMENTS.iter().any(|p| s.starts_with(p)) {
            return Some("namespace_secret");
        }
    }
    if credential_shaped(&n.content) || credential_shaped(&n.title) {
        return Some("content_credential_shaped");
    }
    None
}

const SECRET_SEGMENTS: &[&str] = &[
    "secret",
    "credential",
    "creds",
    "password",
    "passwd",
    "apikey",
    "api-key",
    "api_key",
    "private-key",
    "private_key",
    "privkey",
    "bitwarden",
    "sensitive",
    "token-store",
];

/// Credential-shaped substrings. Conservative: a false positive costs one note
/// in the vault, a false negative leaks a key into a git repo.
pub fn credential_shaped(s: &str) -> bool {
    if s.contains("PRIVATE KEY-----") {
        return true;
    }
    const PREFIXES: &[(&str, usize)] = &[
        ("sk-ant-", 20),
        ("sk-proj-", 20),
        ("sk-or-v1-", 20),
        ("ghp_", 30),
        ("gho_", 30),
        ("github_pat_", 30),
        ("glpat-", 18),
        ("xoxb-", 20),
        ("xoxp-", 20),
        ("AKIA", 16),
        ("AIza", 30),
        ("hf_", 30),
        ("sk-", 32),
    ];
    for (p, min_tail) in PREFIXES {
        let mut from = 0;
        while let Some(i) = s[from..].find(p) {
            let at = from + i;
            let start = at + p.len();
            let boundary = at == 0 || !s.as_bytes()[at - 1].is_ascii_alphanumeric();
            let tail: String = s[start..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if boundary && tail.len() >= *min_tail && tail.bytes().any(|b| b.is_ascii_digit()) {
                return true;
            }
            from = start;
        }
    }
    // Telegram bot token: <8-10 digits>:<35 url-safe chars>
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b':' {
            let mut d = 0;
            while d < i && d < 11 && b[i - 1 - d].is_ascii_digit() {
                d += 1;
            }
            let lead_ok =
                (8..=10).contains(&d) && (i - d == 0 || !b[i - d - 1].is_ascii_alphanumeric());
            if lead_ok {
                let t = b[i + 1..]
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_' || **c == b'-')
                    .count();
                if t == 35 {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Export scope: lived experience and things derived from it. Reference corpora
/// and telemetry are not vault material; chunks are folded into their parent.
pub fn in_scope(n: &Node) -> bool {
    matches!(n.class, Class::Memory | Class::Derived) && n.parent.is_none()
}

// ---------------------------------------------------------------------------
// redaction: applied to every exported note (body AND frontmatter)
// ---------------------------------------------------------------------------
//
// Whole-note withholding (`secret_reason`) catches FULL credentials. A note
// that merely mentions a credential PREFIX (an audit note quoting
// `github_pat_` plus a few characters, a JWT header, an `Authorization: Bearer`
// line, a `password=` assignment) is still exported, but every such token is
// replaced by `[REDACTED:<kind>]` regardless of its length. Matching is
// word-bounded: a prefix only matches when the byte before it is not
// `[A-Za-z0-9_]`, so `task-`, `skeleton`, `risk-free`, `ASIAN` are untouched.
// The redacted text is what the vault carries; `mx_rev` is still the store's
// revision of the ORIGINAL node, and `mx_redacted: N` marks the note so an
// import never proposes the placeholder back into the store as an edit.

/// kind -> count
pub type Redactions = BTreeMap<&'static str, u64>;

/// (prefix, kind). Order matters: longer prefixes first (`sk-ant-` before `sk-`).
const REDACT_PREFIXES: &[(&str, &str)] = &[
    ("github_pat_", "github_pat"),
    ("sk-ant-", "anthropic_key"),
    ("glpat-", "gitlab_pat"),
    ("ghp_", "github_token"),
    ("gho_", "github_token"),
    ("ghs_", "github_token"),
    ("ghu_", "github_token"),
    ("ghr_", "github_token"),
    ("xoxa-", "slack_token"),
    ("xoxb-", "slack_token"),
    ("xoxp-", "slack_token"),
    ("xoxr-", "slack_token"),
    ("AIza", "google_api_key"),
    ("sk-", "sk_key"),
];

/// Identifier suffixes whose `=` assignment value is redacted.
const ASSIGN_KEYS: &[&str] = &[
    "password", "passwd", "secret", "token", "api_key", "apikey", "api-key",
];

/// Assignment values left alone: they carry no secret.
const ASSIGN_HARMLESS: &[&str] = &["true", "false", "null", "none", "yes", "no", "0", "1"];

/// Known non-secret variable / parameter names in code assignments.
pub const KNOWN_CODE_VARS: &[&str] = &[
    "hashed_password",
    "password_hash",
    "raw_password",
    "plain_password",
    "new_password",
    "old_password",
    "user_password",
    "password",
    "passwd",
    "hashedpassword",
    "passwordhash",
    "rawpassword",
    "plainpassword",
    "newpassword",
    "oldpassword",
    "userpassword",
    "access_token",
    "accesstoken",
    "auth_token",
    "authtoken",
    "api_key",
    "apikey",
    "secret_key",
    "secretkey",
];

/// Language keywords, boolean/null literals, or self identifiers.
pub const CODE_KEYWORDS: &[&str] = &[
    "none",
    "null",
    "nil",
    "undefined",
    "true",
    "false",
    "self",
    "this",
];

/// Known code / framework roots for call/index expressions.
pub const CODE_CALL_ROOTS: &[&str] = &[
    "db",
    "data",
    "req",
    "request",
    "os",
    "sys",
    "process",
    "env",
    "config",
    "settings",
    "form",
    "self",
    "this",
    "app",
    "user",
    "session",
    "flask",
    "werkzeug",
    "bcrypt",
    "argon2",
    "hashlib",
    "passlib",
    "jwt",
    "crypto",
    "pydantic",
    "wtforms",
    "sqlalchemy",
    "models",
    "fields",
    "forms",
    "serializers",
    "schemas",
    "validators",
    "json",
    "getpass",
    "input",
    "str",
    "int",
    "bool",
    "column",
    "field",
    "passwordfield",
    "stringfield",
    "charfield",
    "secretstr",
    "generate_password_hash",
    "check_password_hash",
    "hash_password",
    "make_password",
    "getenv",
    "environ",
];

/// Safe call prefixes for function/method calls.
pub const SAFE_CALL_PREFIXES: &[&str] = &[
    "get_",
    "fetch_",
    "load_",
    "read_",
    "hash_",
    "generate_",
    "make_",
    "encode_",
    "decode_",
    "parse_",
    "validate_",
];

/// Strict allowlist of known roots for dotted member accesses.
pub const CODE_DOTTED_ROOTS: &[&str] = &[
    "req",
    "request",
    "self",
    "this",
    "os",
    "sys",
    "process",
    "env",
    "config",
    "cfg",
    "settings",
    "app",
    "db",
    "data",
    "form",
    "body",
    "params",
    "args",
    "kwargs",
    "query",
    "headers",
    "cookies",
    "session",
    "user",
    "current_user",
    "account",
    "ctx",
    "context",
    "props",
    "state",
    "store",
    "payload",
    "model",
    "models",
    "schema",
    "fields",
    "forms",
    "client",
    "auth",
    "options",
    "opts",
    "obj",
    "row",
    "record",
    "node",
    "entry",
    "event",
    "msg",
    "message",
    "res",
    "response",
    "result",
    "flask",
    "django",
    "fastapi",
    "pydantic",
    "sqlalchemy",
    "wtforms",
    "marshmallow",
    "werkzeug",
    "bcrypt",
    "argon2",
    "passlib",
    "hashlib",
    "crypto",
    "jwt",
    "json",
    "dotenv",
];

/// Distinguish real secret literals from code expressions (method/function calls,
/// subscripts, dotted member accesses, non-secret variable references, or keywords).
pub fn is_code_expression(v: &str, quote: Option<u8>) -> bool {
    if quote.is_some() {
        // Quoted strings: ONLY empty "" is exempt.
        // All placeholder/your_*/replace_*/*_here exemptions removed.
        return v.is_empty();
    }

    let lower = v.to_ascii_lowercase();

    // 1. Strict call or index syntax: e.g. `db.Column(...)`, `data.get(...)`, `request.form[...]`
    if let Some(open_idx) = v.find(['(', '[']) {
        if open_idx == 0 {
            return false;
        }
        let callee = v[..open_idx].trim_end();
        if callee.is_empty() {
            return false;
        }
        // Callee must be a valid code identifier or dotted chain:
        // NO special password characters (@, !, $, etc.)
        let segments: Vec<&str> = callee.split('.').collect();
        let valid_callee = segments.iter().all(|seg| {
            if seg.is_empty() {
                return false;
            }
            let b = seg.as_bytes();
            (b[0].is_ascii_alphabetic() || b[0] == b'_')
                && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if !valid_callee {
            return false;
        }

        let root = segments[0].to_ascii_lowercase();
        let leaf = segments.last().unwrap().to_ascii_lowercase();

        let root_allowed = CODE_CALL_ROOTS.contains(&root.as_str())
            || (segments.len() > 1 && CODE_CALL_ROOTS.contains(&leaf.as_str()));
        let prefix_allowed = SAFE_CALL_PREFIXES.iter().any(|p| leaf.starts_with(p));

        return root_allowed || prefix_allowed;
    }

    // 2. Strict dotted member access: `obj.attr` (e.g. `req.body.password`, `process.env.OPENWEATHER_API_KEY`)
    //    Must NOT be a JWT, URL, IP/version, or arbitrary dotted passphrase.
    if v.contains('.') {
        // Guard against JWTs
        if v.starts_with("eyJ") || v.contains(".eyJ") {
            return false;
        }
        // Guard against URLs
        if v.contains("://")
            || v.starts_with("http")
            || v.contains('/')
            || v.contains('?')
            || v.contains('&')
        {
            return false;
        }
        // Guard against pure numbers/versions (e.g. `1.2.3`)
        if v.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return false;
        }
        let segments: Vec<&str> = v.split('.').collect();
        if segments.len() < 2 {
            return false;
        }
        let valid_identifiers = segments.iter().all(|seg| {
            if seg.is_empty() {
                return false;
            }
            let b = seg.as_bytes();
            (b[0].is_ascii_alphabetic() || b[0] == b'_')
                && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if !valid_identifiers {
            return false;
        }
        let root = segments[0].to_ascii_lowercase();
        return CODE_DOTTED_ROOTS.contains(&root.as_str());
    }

    // 3. Plain unquoted identifiers (no parens, brackets, dots):
    //    ONLY exempt language keywords/null/self OR known non-secret variable references.
    //    NEVER arbitrary unquoted values (e.g. hunter2, secret, 9f8e7d6c5b4a3210).
    CODE_KEYWORDS.contains(&lower.as_str()) || KNOWN_CODE_VARS.contains(&lower.as_str())
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
fn is_tok(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}
fn run(b: &[u8], from: usize, f: impl Fn(u8) -> bool) -> usize {
    let mut j = from;
    while j < b.len() && f(b[j]) {
        j += 1;
    }
    j
}

/// Try every rule at byte `i` (an ASCII byte at a word boundary).
/// Returns (end, replacement, kind).
fn redact_at(s: &str, i: usize, exempt_code_assign: bool) -> Option<(usize, String, &'static str)> {
    let b = s.as_bytes();
    let rest = &s[i..];
    // PEM armour headers / footers
    for p in ["-----BEGIN ", "-----END "] {
        if rest.starts_with(p) {
            let after = i + p.len();
            let lab = run(b, after, |c| {
                c.is_ascii_uppercase() || c.is_ascii_digit() || c == b' '
            });
            let end = if s[lab..].starts_with("-----") {
                lab + 5
            } else {
                lab
            };
            return Some((end, "[REDACTED:pem_header]".into(), "pem_header"));
        }
    }
    // assignment: <ident ending in a key> [ ]= [ ]['"]<value>
    if is_word(b[i]) {
        let id_end = run(b, i, |c| is_tok(c) || c == b'.');
        let ident = s[i..id_end].to_ascii_lowercase();
        let is_assign_key = ASSIGN_KEYS.iter().any(|k| ident.ends_with(k))
            || ident == "pass"
            || ident.ends_with("_pass")
            || ident.ends_with("-pass");
        if is_assign_key {
            let mut j = run(b, id_end, |c| c == b' ' || c == b'\t');
            if j < b.len() && b[j] == b'=' && !(j + 1 < b.len() && b[j + 1] == b'=') {
                j = run(b, j + 1, |c| c == b' ' || c == b'\t');
                let quote = if j < b.len() && (b[j] == b'"' || b[j] == b'\'') {
                    Some(b[j])
                } else {
                    None
                };
                let vs = if quote.is_some() { j + 1 } else { j };
                let ve = match quote {
                    Some(q) => run(b, vs, |c| c != q && c != b'\n' && c != b'\r'),
                    None => run(b, vs, |c| {
                        !(c.is_ascii_whitespace() || b"\"'&,;)]}<>`".contains(&c)) && c.is_ascii()
                    }),
                };
                let v = &s[vs..ve];
                let is_code = exempt_code_assign && is_code_expression(v, quote);
                let placeholder = v.is_empty()
                    || matches!(v.as_bytes()[0], b'$' | b'[' | b'{' | b'*' | b'%' | b'<')
                    || ASSIGN_HARMLESS.contains(&v.to_ascii_lowercase().as_str())
                    || is_code;
                if !placeholder {
                    return Some((
                        ve,
                        format!("{}[REDACTED:secret_assign]", &s[i..vs]),
                        "secret_assign",
                    ));
                }
            }
        }
    }
    // Bearer <token>
    if b.len() >= i + 7 && b[i..i + 6].eq_ignore_ascii_case(b"bearer") && b[i + 6] == b' ' {
        let ts = run(b, i + 6, |c| c == b' ');
        let te = run(b, ts, |c| {
            c.is_ascii_alphanumeric() || b"._~+/=-".contains(&c)
        });
        let t = &b[ts..te];
        let tokenish = t.len() >= 20
            || t.starts_with(b"eyJ")
            || t.iter()
                .any(|c| c.is_ascii_digit() || b"._~+/=-".contains(c));
        if !t.is_empty() && tokenish {
            return Some((te, format!("{}[REDACTED:bearer]", &s[i..ts]), "bearer"));
        }
    }
    // JWT-like: eyJ<b64url>[.<b64url>]*
    if rest.starts_with("eyJ") {
        let mut e = run(b, i + 3, is_tok);
        while e + 1 < b.len() && b[e] == b'.' && is_tok(b[e + 1]) {
            e = run(b, e + 1, is_tok);
        }
        return Some((e, "[REDACTED:jwt]".into(), "jwt"));
    }
    // AWS key ids: AKIA + any [A-Z0-9]*; ASIA only with a digit or a 12+ tail (`ASIAN` is prose)
    if rest.starts_with("AKIA") {
        let e = run(b, i + 4, |c| c.is_ascii_uppercase() || c.is_ascii_digit());
        return Some((e, "[REDACTED:aws_key_id]".into(), "aws_key_id"));
    }
    if rest.starts_with("ASIA") {
        let e = run(b, i + 4, |c| c.is_ascii_uppercase() || c.is_ascii_digit());
        let t = &b[i + 4..e];
        if t.iter().any(|c| c.is_ascii_digit()) || t.len() >= 12 {
            return Some((e, "[REDACTED:aws_key_id]".into(), "aws_key_id"));
        }
    }
    for (p, kind) in REDACT_PREFIXES {
        if rest.starts_with(p) {
            let e = run(b, i + p.len(), is_tok);
            return Some((e, format!("[REDACTED:{kind}]"), kind));
        }
    }
    None
}

/// Redact credential-shaped tokens and prefixes in `s`, counting by kind.
/// Keeps Vault export redaction 100% strict (never exempts code expressions).
/// Never returns or logs the matched text.
pub fn redact(s: &str, counts: &mut Redactions) -> String {
    redact_internal(s, counts, false)
}

/// Redact credential-shaped tokens and prefixes in `s` for save/ingest refusal checking.
/// When `exempt_code_assign` is true (under SUBSTRATE_CODE_ASSIGN_EXEMPT=1),
/// code expressions in assignments are recognized and exempted.
pub fn redact_for_refusal(s: &str, counts: &mut Redactions, exempt_code_assign: bool) -> String {
    redact_internal(s, counts, exempt_code_assign)
}

fn redact_internal(s: &str, counts: &mut Redactions, exempt_code_assign: bool) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        // rules start on an ASCII byte at a word boundary (`-----` may follow anything)
        let boundary = i == 0 || !is_word(b[i - 1]);
        let pem =
            c == b'-' && (s[i..].starts_with("-----BEGIN ") || s[i..].starts_with("-----END "));
        if c.is_ascii() && (boundary || pem) {
            if let Some((end, rep, kind)) = redact_at(s, i, exempt_code_assign) {
                if end > i {
                    out.push_str(&s[last..i]);
                    out.push_str(&rep);
                    *counts.entry(kind).or_default() += 1;
                    last = end;
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out.push_str(&s[last..]);
    out
}

/// A copy of `n` with title, content and namespace redacted.
pub fn redact_node(n: &Node, counts: &mut Redactions) -> Node {
    let mut r = n.clone();
    r.title = redact(&n.title, counts);
    r.content = redact(&n.content, counts);
    r.namespace = redact(&n.namespace, counts);
    r
}

// ---------------------------------------------------------------------------
// naming
// ---------------------------------------------------------------------------

pub fn slug(s: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
        if out.len() >= 60 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "note".into()
    } else {
        out
    }
}

pub fn display_title(n: &Node) -> String {
    let t = n.title.trim();
    if !t.is_empty() {
        return t.replace(['\n', '\r'], " ");
    }
    let head: String = n.content.trim().chars().take(70).collect();
    let head = head.replace(['\n', '\r'], " ");
    if head.trim().is_empty() {
        format!("node {}", n.id)
    } else {
        head
    }
}

/// `slug-id`: the note basename and the wikilink target. Unique because the id is.
pub fn note_name(n: &Node) -> String {
    format!("{}-{}", slug(&display_title(n)), n.id)
}

pub fn id_of_note_name(name: &str) -> Option<u64> {
    name.rsplit('-').next()?.parse().ok()
}

fn seg_safe(seg: &str) -> String {
    let s: String = seg
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut s = s.trim_matches('.').to_string();
    // a DIRECTORY named `x.md` reads as a note to every *.md glob
    if s.to_ascii_lowercase().ends_with(".md") {
        let k = s.len() - 3;
        s.replace_range(k..k + 1, "_");
    }
    let s: String = s.chars().take(80).collect();
    if s.is_empty() {
        "_".into()
    } else {
        s
    }
}

/// Namespace -> relative directory. Empty namespace -> `_root`.
pub fn ns_dir(ns: &str) -> PathBuf {
    let mut p = PathBuf::new();
    let mut any = false;
    for seg in ns.split('/').filter(|s| !s.trim().is_empty()) {
        p.push(seg_safe(seg.trim()));
        any = true;
    }
    if !any {
        p.push("_root");
    }
    p
}

/// Canonical project key, or None. `project/Foo_Bar/x` and `projects/foo-bar`
/// are the same project.
pub fn project_key(ns: &str) -> Option<String> {
    let mut it = ns.split('/');
    let head = it.next()?.trim().to_ascii_lowercase();
    if head != "project" && head != "projects" {
        return None;
    }
    let raw = it.next()?.trim();
    let k = slug(&raw.replace('_', "-"));
    if raw.is_empty() || k == "note" && !raw.eq_ignore_ascii_case("note") {
        return None;
    }
    Some(k)
}

/// Project IDENTITY: the key with separators dropped, so `augmentation-ai`
/// and `augmentationai` (both present in the live store) are one project.
pub fn project_ident(ns: &str) -> Option<String> {
    project_key(ns).map(|k| k.chars().filter(|c| c.is_ascii_alphanumeric()).collect())
}

// ---------------------------------------------------------------------------
// escaping (bijective)
// ---------------------------------------------------------------------------

/// Double every existing WJ, and put one WJ between consecutive '['.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    let mut prev = '\0';
    for c in s.chars() {
        if c == WJ {
            o.push(WJ);
            o.push(WJ);
        } else {
            if c == '[' && prev == '[' {
                o.push(WJ);
            }
            o.push(c);
        }
        prev = c;
    }
    o
}

pub fn unesc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == WJ {
            if it.peek() == Some(&WJ) {
                it.next();
                o.push(WJ);
            }
            // lone WJ = escape marker
        } else {
            o.push(c);
        }
    }
    o
}

// ---------------------------------------------------------------------------
// render / parse
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub rel: String,
    pub target: u64,
    /// true = rendered as a resolvable `[[slug-id]]`; false = plain `mx:<id>`.
    pub wikilink: bool,
}

/// Structural relations available on this branch, in a fixed order.
pub fn structural_links(n: &Node) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = Vec::new();
    let sup = n.superseded_by.or(match n.state {
        State::Superseded { by_id } => Some(by_id),
        _ => None,
    });
    if let Some(t) = sup {
        v.push(("superseded_by".into(), t));
    }
    for d in &n.derived_from {
        v.push(("derived_from".into(), *d));
    }
    if let Some(t) = n.consolidated_into {
        v.push(("consolidated_into".into(), t));
    }
    if let Some(t) = n.parent {
        v.push(("parent".into(), t));
    }
    if let Some(t) = n.twin_of {
        v.push(("twin_of".into(), t));
    }
    v.retain(|(_, t)| *t != n.id);
    let mut seen = HashSet::new();
    v.retain(|x| seen.insert(x.clone()));
    v
}

pub fn state_str(s: &State) -> &'static str {
    match s {
        State::Live => "live",
        State::Superseded { .. } => "superseded",
        State::Retired { .. } => "retired",
    }
}

fn class_str(c: Class) -> &'static str {
    match c {
        Class::Memory => "memory",
        Class::Reference => "reference",
        Class::Telemetry => "telemetry",
        Class::Secret => "secret",
        Class::Derived => "derived",
    }
}

pub fn norm_tags(tags: &[String]) -> Vec<String> {
    let mut t: Vec<String> = tags
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    t.sort();
    t.dedup();
    t
}

/// Vault-side revision: what the note SAYS (tags + body), not its frontmatter
/// bookkeeping. Import recomputes this from the file.
pub fn src_rev(tags: &[String], body: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"mx-vault-v1\n");
    h.update(norm_tags(tags).join(",").as_bytes());
    h.update(b"\n");
    h.update(body.as_bytes());
    h.finalize().to_hex().to_string()
}

/// Render the note body (everything after the frontmatter).
pub fn render_body(n: &Node, links: &[(String, u64, Option<String>)]) -> String {
    let mut b = String::new();
    b.push_str("# ");
    b.push_str(&esc(&display_title(n)));
    b.push_str("\n\n");
    b.push_str(&esc(&n.content));
    b.push_str("\n\n");
    b.push_str(LINKS_MARKER);
    b.push('\n');
    for (rel, t, name) in links {
        match name {
            Some(nm) => b.push_str(&format!("- {rel}:: [[{nm}]]\n")),
            None => b.push_str(&format!("- {rel}:: mx:{t} (not exported)\n")),
        }
    }
    b
}

/// Render one note. `resolve(id)` returns the note name of an exported target.
pub fn render(n: &Node, tags: &[String], resolve: &dyn Fn(u64) -> Option<String>) -> String {
    render_counted(n, tags, resolve).0
}

/// Render one note with the redaction pass applied to title, content,
/// namespace and tags. `mx_rev` is the store revision of the ORIGINAL node.
pub fn render_counted(
    orig: &Node,
    tags: &[String],
    resolve: &dyn Fn(u64) -> Option<String>,
) -> (String, Redactions) {
    render_counted_ext(orig, tags, resolve, &[])
}

/// `render_counted` plus extra (rel, target) links -- W3-P2 edges -- listed
/// after the structural ones (a pair already present is not repeated).
pub fn render_counted_ext(
    orig: &Node,
    tags: &[String],
    resolve: &dyn Fn(u64) -> Option<String>,
    extra: &[(String, u64)],
) -> (String, Redactions) {
    render_counted_locked(orig, tags, resolve, extra, false)
}

/// `render_counted_ext` plus `mx_locked: true` in the frontmatter when the node
/// is owner-locked, so a vault viewer (the future GUI checkbox) can show it.
/// Frontmatter only: `mx_src_rev` (tags + body) is unchanged by the flag.
pub fn render_counted_locked(
    orig: &Node,
    tags: &[String],
    resolve: &dyn Fn(u64) -> Option<String>,
    extra: &[(String, u64)],
    locked: bool,
) -> (String, Redactions) {
    let mut counts = Redactions::new();
    let red = redact_node(orig, &mut counts);
    let tags: Vec<String> = tags.iter().map(|t| redact(t, &mut counts)).collect();
    let n = &red;
    let mut rels = structural_links(n);
    for x in extra {
        if x.1 != n.id && !rels.contains(x) {
            rels.push(x.clone());
        }
    }
    let links: Vec<(String, u64, Option<String>)> = rels
        .into_iter()
        .map(|(r, t)| {
            let nm = resolve(t);
            (r, t, nm)
        })
        .collect();
    let tags = norm_tags(&tags);
    let body = render_body(n, &links);
    let sr = src_rev(&tags, &body);
    fn j<T: Serialize + ?Sized>(v: &T) -> String {
        serde_json::to_string(v).unwrap_or_else(|_| "null".into())
    }
    let mut s = String::from("---\n");
    s.push_str(&format!("mx_id: {}\n", n.id));
    s.push_str(&format!(
        "mx_rev: {}\n",
        j(&crate::supersede::revision(orig))
    ));
    s.push_str(&format!("mx_ns: {}\n", j(&esc(&n.namespace))));
    s.push_str(&format!("mx_tags: {}\n", j(&tags)));
    s.push_str(&format!("mx_src_rev: {}\n", j(&sr)));
    s.push_str(&format!("mx_title: {}\n", j(&esc(&n.title))));
    s.push_str(&format!("mx_class: {}\n", j(class_str(n.class))));
    s.push_str(&format!("mx_state: {}\n", j(state_str(&n.state))));
    if let Some(k) = project_ident(&n.namespace) {
        s.push_str(&format!("mx_project: {}\n", j(&k)));
    }
    if locked {
        s.push_str("mx_locked: true\n");
    }
    let nred: u64 = counts.values().sum();
    if nred > 0 {
        s.push_str(&format!("mx_redacted: {nred}\n"));
    }
    s.push_str("---\n");
    s.push_str(&body);
    (s, counts)
}

/// A parsed vault note.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Parsed {
    pub id: Option<u64>,
    pub rev: Option<String>,
    pub ns: Option<String>,
    pub tags: Vec<String>,
    pub src_rev: Option<String>,
    pub title: Option<String>,
    /// `# heading` line as written (display; may have been edited)
    pub heading: Option<String>,
    pub content: String,
    pub links: Vec<Link>,
    /// raw body after frontmatter
    pub body: String,
    /// frontmatter key -> raw value (all keys, incl. non-mx)
    pub fm: BTreeMap<String, String>,
}

impl Parsed {
    /// src_rev recomputed from what the file now says.
    pub fn current_src_rev(&self) -> String {
        src_rev(&self.tags, &self.body)
    }
}

fn parse_tags(v: &str) -> Vec<String> {
    let v = v.trim();
    if let Ok(t) = serde_json::from_str::<Vec<String>>(v) {
        return t;
    }
    // tolerate Obsidian rewriting the flow list: [a, b] or a, b
    let inner = v.trim_start_matches('[').trim_end_matches(']');
    inner
        .split(',')
        .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_str(v: &str) -> String {
    serde_json::from_str::<String>(v.trim())
        .unwrap_or_else(|_| v.trim().trim_matches('"').trim_matches('\'').to_string())
}

pub fn parse(text: &str) -> Parsed {
    let mut p = Parsed::default();
    let mut body = text;
    if let Some(rest) = text.strip_prefix("---\n") {
        if let Some(end) = rest.find("\n---\n") {
            let fm = &rest[..end];
            body = &rest[end + 5..];
            for line in fm.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    p.fm.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
        } else if let Some(fm) = rest.strip_suffix("\n---") {
            for line in fm.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    p.fm.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            body = "";
        }
    }
    p.body = body.to_string();
    p.id =
        p.fm.get("mx_id")
            .and_then(|v| v.trim().trim_matches('"').parse().ok());
    p.rev = p.fm.get("mx_rev").map(|v| parse_str(v));
    p.ns = p.fm.get("mx_ns").map(|v| unesc(&parse_str(v)));
    p.src_rev = p.fm.get("mx_src_rev").map(|v| parse_str(v));
    p.title = p.fm.get("mx_title").map(|v| unesc(&parse_str(v)));
    p.tags = norm_tags(
        &p.fm
            .get("mx_tags")
            .map(|v| parse_tags(v))
            .unwrap_or_default(),
    );

    // body: "# heading\n\n<content>\n\n<!-- mx:links -->\n<links>"
    let mut rest = body;
    if let Some(r) = rest.strip_prefix("# ") {
        let (h, after) = r.split_once('\n').unwrap_or((r, ""));
        p.heading = Some(unesc(h));
        rest = after.strip_prefix('\n').unwrap_or(after);
    }
    let marker = format!("\n\n{LINKS_MARKER}\n");
    let (content, links) = match rest.rfind(&marker) {
        Some(i) => (&rest[..i], &rest[i + marker.len()..]),
        None => match rest.strip_prefix(&marker[1..]) {
            // empty content renders "\n\n<marker>" right after the heading gap
            Some(l) => ("", l),
            None => (rest.trim_end_matches('\n'), ""),
        },
    };
    p.content = unesc(content);
    for line in links.lines() {
        let Some(l) = line.trim().strip_prefix("- ") else {
            continue;
        };
        let Some((rel, tgt)) = l.split_once("::") else {
            continue;
        };
        let tgt = tgt.trim();
        if let Some(inner) = tgt.strip_prefix("[[").and_then(|t| t.split("]]").next()) {
            let name = inner.split('|').next().unwrap_or(inner);
            if let Some(id) = id_of_note_name(name) {
                p.links.push(Link {
                    rel: rel.trim().into(),
                    target: id,
                    wikilink: true,
                });
            }
        } else if let Some(x) = tgt.strip_prefix("mx:") {
            let num: String = x.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(id) = num.parse() {
                p.links.push(Link {
                    rel: rel.trim().into(),
                    target: id,
                    wikilink: false,
                });
            }
        }
    }
    p
}

// ---------------------------------------------------------------------------
// store access (read-only, damage-tolerant)
// ---------------------------------------------------------------------------

/// Open a store for vault work, always read-only. `path` may be the
/// `store.mdbx` file or the store directory.
pub fn open_readonly(path: &Path) -> Result<Store, String> {
    let f = if path.is_dir() {
        path.join("store.mdbx")
    } else {
        path.to_path_buf()
    };
    Store::open_native_readonly_file(&f).map_err(|e| format!("open read-only {}: {e}", f.display()))
}

/// Decode one node; None = missing or undecodable (the known damage set).
pub fn read_node(st: &Store, id: u64) -> Option<Node> {
    let raw = st.get_raw("nodes", &id.to_be_bytes()).ok()??;
    serde_json::from_slice::<Node>(&raw).ok()
}

pub fn node_tags(st: &Store, id: u64) -> Vec<String> {
    crate::tagsfiles::tags_of_node(st, id).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub id: u64,
    pub path: String,
    pub rev: String,
    pub src_rev: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct ExportReport {
    pub node_keys: u64,
    pub damaged_skipped: u64,
    pub out_of_scope: u64,
    pub chunks_skipped: u64,
    pub secret_withheld: BTreeMap<String, u64>,
    /// redaction pass: tokens replaced by `[REDACTED:<kind>]`, by kind
    pub redactions: BTreeMap<String, u64>,
    pub redactions_total: u64,
    pub redacted_notes: u64,
    /// notes carrying `mx_locked: true` (node lock row, or a namespace lock
    /// from the store or `ExportOpts.locked_ns`), and the namespace locks used
    pub locked_notes: u64,
    pub locked_ns: Vec<String>,
    pub exported_notes: u64,
    pub index_notes: u64,
    pub files_total: u64,
    pub bytes_written: u64,
    pub links_total: u64,
    pub links_wikilinked: u64,
    pub links_outside_export: u64,
    /// W3-P2 edge links (subset of links_total), by relation, and where they came from
    pub edge_links_total: u64,
    pub edge_links_wikilinked: u64,
    pub edge_links_by_rel: BTreeMap<String, u64>,
    pub edges_source: Option<&'static str>,
    pub projects: u64,
    pub namespaces: u64,
    /// census over EVERY decodable node (not only the export): class counts and
    /// structural relation counts, so a low link count can be explained.
    pub class_counts: BTreeMap<String, u64>,
    pub store_structural_rels: BTreeMap<String, u64>,
    pub tiers: &'static str,
    pub dry_run: bool,
    pub elapsed_s: f64,
}

#[derive(Debug, Default)]
pub struct ExportOpts {
    pub dry_run: bool,
    pub limit: Option<u64>,
    /// W3-P2: add current non-structural edges as links (default false here;
    /// the CLI turns it on unless --no-edges).
    pub edges: bool,
    /// extra namespace locks (prefix, same rule as `supersede::ns_lock_covering`)
    /// on top of the store's own `locked_namespaces` table -- e.g. the live
    /// engine's `/locks` when exporting from a copy taken before they were set.
    pub locked_ns: Vec<String>,
}

struct Sel {
    rel_dir: PathBuf,
    name: String,
    ns: String,
}

/// Export `st` into `out`. Read-only on the store. Never deletes anything in
/// `out`: an existing note path is overwritten only if it was a generated note
/// (has `mx_id`); a pre-existing non-generated file at the same path is left
/// alone and counted.
pub fn export(st: &Store, out: &Path, opts: &ExportOpts) -> Result<ExportReport, String> {
    let t0 = std::time::Instant::now();
    let mut rep = ExportReport {
        tiers: "skipped: W3-P1 tiers not on this branch",
        dry_run: opts.dry_run,
        ..Default::default()
    };
    let mut ids = st.node_ids().map_err(|e| e.to_string())?;
    ids.sort_unstable();
    rep.node_keys = ids.len() as u64;

    // pass 1: selection + names
    let mut sel: HashMap<u64, Sel> = HashMap::new();
    let mut order: Vec<u64> = Vec::new();
    for &id in &ids {
        let Some(n) = read_node(st, id) else {
            rep.damaged_skipped += 1;
            continue;
        };
        *rep.class_counts
            .entry(class_str(n.class).to_string())
            .or_default() += 1;
        for (r, _) in structural_links(&n) {
            *rep.store_structural_rels.entry(r).or_default() += 1;
        }
        if let Some(r) = secret_reason(&n) {
            *rep.secret_withheld.entry(r.to_string()).or_default() += 1;
            continue;
        }
        if n.parent.is_some() && matches!(n.class, Class::Memory | Class::Derived) {
            rep.chunks_skipped += 1;
            continue;
        }
        if !in_scope(&n) {
            rep.out_of_scope += 1;
            continue;
        }
        if let Some(l) = opts.limit {
            if order.len() as u64 >= l {
                rep.out_of_scope += 1;
                continue;
            }
        }
        // names, directories and index pages come from the REDACTED node too
        let r = redact_node(&n, &mut Redactions::new());
        sel.insert(
            id,
            Sel {
                rel_dir: Path::new("Notes").join(ns_dir(&r.namespace)),
                name: note_name(&r),
                ns: r.namespace.clone(),
            },
        );
        order.push(id);
    }

    // projects / namespaces
    // ident -> namespaces (with counts); ident -> spelling variants (with counts)
    let mut by_ident: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut variants: HashMap<String, BTreeMap<String, u64>> = HashMap::new();
    let mut nss: BTreeMap<String, u64> = BTreeMap::new();
    for id in &order {
        let s = &sel[id];
        *nss.entry(s.ns.clone()).or_default() += 1;
        if let (Some(i), Some(k)) = (project_ident(&s.ns), project_key(&s.ns)) {
            *by_ident
                .entry(i.clone())
                .or_default()
                .entry(s.ns.clone())
                .or_default() += 1;
            *variants.entry(i).or_default().entry(k).or_default() += 1;
        }
    }
    // one entry per ident, named by its most-used spelling (ties: shortest, then lexical)
    let mut projects: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    for (i, nsmap) in by_ident {
        let v = &variants[&i];
        let name = v
            .iter()
            .max_by(|a, b| {
                a.1.cmp(b.1)
                    .then(b.0.len().cmp(&a.0.len()))
                    .then(b.0.cmp(a.0))
            })
            .map(|(k, _)| k.clone())
            .unwrap_or(i);
        projects.insert(name, nsmap);
    }
    rep.projects = projects.len() as u64;
    rep.namespaces = nss.len() as u64;

    let resolve = |t: u64| sel.get(&t).map(|s| s.name.clone());
    // W3-P2 edges (current, non-structural) as additional links
    let edge_links: HashMap<u64, Vec<(String, u64)>> = if opts.edges {
        let (m, how) = crate::edges::export_links(st)?;
        rep.edges_source = Some(how);
        m
    } else {
        HashMap::new()
    };
    let no_links: Vec<(String, u64)> = Vec::new();
    // owner locks: node lock rows + namespace locks (store table + opts.locked_ns)
    let mut lock_ns: Vec<String> = crate::supersede::ns_locks(st);
    for p in &opts.locked_ns {
        let p = p.trim().trim_end_matches('/').to_string();
        if !p.is_empty() && !lock_ns.contains(&p) {
            lock_ns.push(p);
        }
    }
    lock_ns.sort();
    rep.locked_ns = lock_ns.clone();
    if !opts.dry_run {
        ensure_non_symlink_dir(out)?;
    }
    let mut manifest: Vec<u8> = Vec::new();
    let mut made_dirs: HashSet<PathBuf> = HashSet::new();
    let mut write_file = |rel: &Path, text: &str, rep: &mut ExportReport| -> Result<(), String> {
        rep.files_total += 1;
        rep.bytes_written += text.len() as u64;
        if opts.dry_run {
            return Ok(());
        }
        let full = out.join(rel);
        if let Some(d) = full.parent() {
            if made_dirs.insert(d.to_path_buf()) {
                ensure_non_symlink_dir_under(out, d)?;
            }
        }
        write_regular_nofollow(&full, text.as_bytes())
    };

    // pass 2: notes
    for id in &order {
        let Some(n) = read_node(st, *id) else {
            continue;
        };
        let tags = node_tags(st, *id);
        let sl = structural_links(&n);
        for (_, t) in &sl {
            rep.links_total += 1;
            if sel.contains_key(t) {
                rep.links_wikilinked += 1;
            } else {
                rep.links_outside_export += 1;
            }
        }
        let extra = edge_links.get(id).unwrap_or(&no_links);
        for x in extra {
            if x.1 == n.id || sl.contains(x) {
                continue;
            }
            rep.links_total += 1;
            rep.edge_links_total += 1;
            *rep.edge_links_by_rel.entry(x.0.clone()).or_default() += 1;
            if sel.contains_key(&x.1) {
                rep.links_wikilinked += 1;
                rep.edge_links_wikilinked += 1;
            } else {
                rep.links_outside_export += 1;
            }
        }
        let locked = crate::supersede::node_locked(st, *id)
            || crate::supersede::ns_lock_covering(&lock_ns, &n.namespace).is_some();
        if locked {
            rep.locked_notes += 1;
        }
        let (text, rc) = render_counted_locked(&n, &tags, &resolve, extra, locked);
        if !rc.is_empty() {
            rep.redacted_notes += 1;
            for (k, c) in rc {
                *rep.redactions.entry(k.to_string()).or_default() += c;
                rep.redactions_total += c;
            }
        }
        let s = &sel[id];
        let rel = s.rel_dir.join(format!("{}.md", s.name));
        let p = parse(&text);
        let me = ManifestEntry {
            id: *id,
            path: rel.to_string_lossy().into_owned(),
            rev: p.rev.clone().unwrap_or_default(),
            src_rev: p.src_rev.clone().unwrap_or_default(),
            tags: p.tags.clone(),
        };
        manifest.extend_from_slice(serde_json::to_string(&me).unwrap().as_bytes());
        manifest.push(b'\n');
        write_file(&rel, &text, &mut rep)?;
        rep.exported_notes += 1;
    }

    // index notes: Home (one entry per project key), one page per project.
    let idx_fm = "---\nmx_kind: \"index\"\n---\n";
    let mut home = String::from(idx_fm);
    home.push_str("# Home\n\n## Projects\n");
    for (k, nsmap) in &projects {
        let total: u64 = nsmap.values().sum();
        home.push_str(&format!("- [[project-{k}]] ({total} notes)\n"));
    }
    home.push_str("\n## Namespaces\n");
    let mut roots: BTreeMap<String, u64> = BTreeMap::new();
    for (ns, c) in &nss {
        let r = ns.split('/').next().unwrap_or("").to_string();
        *roots
            .entry(if r.is_empty() { "_root".into() } else { r })
            .or_default() += c;
    }
    for (r, c) in &roots {
        home.push_str(&format!("- {r}/ ({c} notes)\n"));
    }
    write_file(Path::new("Home.md"), &home, &mut rep)?;
    rep.index_notes += 1;
    // project pages: every note of the project, grouped by namespace
    let mut by_ns: HashMap<&str, Vec<u64>> = HashMap::new();
    for id in &order {
        by_ns.entry(sel[id].ns.as_str()).or_default().push(*id);
    }
    for (k, nsmap) in &projects {
        let mut pg = String::from(idx_fm);
        pg.push_str(&format!("# Project {k}\n\nBack to [[Home]]\n"));
        for ns in nsmap.keys() {
            pg.push_str(&format!("\n## {ns}\n"));
            for id in by_ns.get(ns.as_str()).map(|v| v.as_slice()).unwrap_or(&[]) {
                pg.push_str(&format!("- [[{}]]\n", sel[id].name));
            }
        }
        write_file(
            &Path::new("Projects").join(format!("project-{k}.md")),
            &pg,
            &mut rep,
        )?;
        rep.index_notes += 1;
    }

    if !opts.dry_run {
        let mdir = out.join(MANIFEST_DIR);
        ensure_non_symlink_dir_under(out, &mdir)?;
        write_regular_nofollow(&mdir.join(MANIFEST_FILE), &manifest)?;
        let ob = out.join(".obsidian");
        ensure_non_symlink_dir_under(out, &ob)?;
        let app_json = ob.join("app.json");
        if std::fs::symlink_metadata(&app_json).is_err() {
            write_regular_nofollow(
                &app_json,
                b"{\"alwaysUpdateLinks\":true,\"newLinkFormat\":\"shortest\"}\n",
            )?;
        }
    }
    rep.elapsed_s = t0.elapsed().as_secs_f64();
    if !opts.dry_run {
        let body = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
        write_regular_nofollow(&out.join(MANIFEST_DIR).join("export.json"), body.as_bytes())?;
    }
    Ok(rep)
}

fn ensure_non_symlink_dir(dir: &Path) -> Result<(), String> {
    crate::http_auth::ensure_dir_no_symlink_ancestors(dir, false)
        .map_err(|e| format!("vault_export refuses {}: {e}", dir.display()))
}

fn ensure_non_symlink_dir_under(root: &Path, dir: &Path) -> Result<(), String> {
    ensure_non_symlink_dir(root)?;
    let Ok(rel) = dir.strip_prefix(root) else {
        return ensure_non_symlink_dir(dir);
    };
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp.as_os_str());
        ensure_non_symlink_dir(&cur)?;
    }
    Ok(())
}

pub(crate) fn read_regular_utf8_nofollow(path: &Path, max_bytes: u64) -> Result<String, String> {
    use std::io::Read;
    crate::augmemdb::refuse_symlink_ancestors(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "file exceeds {max_bytes} bytes: {}",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file exceeds {max_bytes} bytes: {}",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("utf8 {}: {e}", path.display()))
}

fn write_regular_nofollow(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    f.write_all(data)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn load_manifest(vault: &Path) -> Result<Vec<ManifestEntry>, String> {
    const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
    let p = vault.join(MANIFEST_DIR).join(MANIFEST_FILE);
    let t = read_regular_utf8_nofollow(&p, MAX_MANIFEST_BYTES)?;
    t.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).map_err(|e| e.to_string()))
        .collect()
}

/// Every `.md` under `root`, skipping dot-dirs (`.obsidian`, `.mx`, `.git`).
pub fn walk_md(root: &Path, skip_dirs: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if ensure_non_symlink_dir_ro(root).is_err() {
        return out;
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        if ensure_non_symlink_dir_ro(&d).is_err() {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if name.starts_with('.') || skip_dirs.contains(&name.as_str()) {
                    continue;
                }
                stack.push(p);
            } else if ft.is_file() && name.ends_with(".md") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn ensure_non_symlink_dir_ro(dir: &Path) -> Result<(), String> {
    let mut cursor = PathBuf::new();
    for comp in dir.components() {
        cursor.push(comp.as_os_str());
        let cm = std::fs::symlink_metadata(&cursor).map_err(|e| e.to_string())?;
        if cm.file_type().is_symlink() && !crate::augmemdb::is_macos_system_root_symlink(&cursor) {
            return Err(format!("symlink ancestor component: {}", cursor.display()));
        }
    }
    let m = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if m.file_type().is_symlink() || !m.file_type().is_dir() {
        return Err(format!("not a non-symlink directory: {}", dir.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[derive(Debug, Default, Serialize)]
pub struct LinkCheck {
    pub files: u64,
    pub links: u64,
    pub resolved: u64,
    pub unresolved: u64,
    pub unresolved_sample: Vec<String>,
    pub duplicate_basenames: u64,
    pub resolution_pct: f64,
}

/// Obsidian-style resolution: a `[[target|alias]]` resolves iff some note's
/// basename (without `.md`) equals `target` (or its last path segment).
pub fn check_links(root: &Path) -> LinkCheck {
    let files = walk_md(root, &[]);
    let mut names: HashMap<String, u32> = HashMap::new();
    for f in &files {
        if let Some(s) = f.file_stem() {
            *names.entry(s.to_string_lossy().into_owned()).or_default() += 1;
        }
    }
    let mut c = LinkCheck {
        files: files.len() as u64,
        ..Default::default()
    };
    c.duplicate_basenames = names.values().filter(|v| **v > 1).count() as u64;
    for f in &files {
        let Ok(t) = read_regular_utf8_nofollow(f, 16 * 1024 * 1024) else {
            continue;
        };
        let mut rest = t.as_str();
        while let Some(i) = rest.find("[[") {
            let after = &rest[i + 2..];
            let Some(j) = after.find("]]") else { break };
            let inner = &after[..j];
            rest = &after[j + 2..];
            if inner.contains('\n') {
                continue;
            }
            let target = inner
                .split('|')
                .next()
                .unwrap_or("")
                .split('#')
                .next()
                .unwrap_or("");
            let base = target
                .rsplit('/')
                .next()
                .unwrap_or(target)
                .trim_end_matches(".md");
            c.links += 1;
            if names.contains_key(base) {
                c.resolved += 1;
            } else {
                c.unresolved += 1;
                if c.unresolved_sample.len() < 20 {
                    c.unresolved_sample
                        .push(format!("{}: [[{inner}]]", f.display()));
                }
            }
        }
    }
    c.resolution_pct = if c.links == 0 {
        100.0
    } else {
        100.0 * c.resolved as f64 / c.links as f64
    };
    c
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn tmpdir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "vault-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    pub fn mk(id: u64, title: &str, content: &str, ns: &str) -> Node {
        Node::new(id, title, content, ns, Class::Memory, "test", 1_700_000_000)
    }

    /// A store fixture with links, tags, chunks, secrets and duplicate-project
    /// namespaces. Returns (store dir, store.mdbx path).
    pub fn fixture(tag: &str) -> (PathBuf, PathBuf) {
        let dir = tmpdir(tag);
        let mut st = Store::open(&dir, 1).unwrap();
        let mut a = mk(
            1,
            "Old plan",
            "Ship X in Q1.\n[[not a link]] and [[[triple]]]",
            "project/augmem-monolith/roadmap",
        );
        a.superseded_by = Some(2);
        a.state = State::Superseded { by_id: 2 };
        st.put_node(&a).unwrap();
        st.put_node(&mk(
            2,
            "New plan",
            "Ship Y in Q2.",
            "project/augmem-monolith/roadmap",
        ))
        .unwrap();
        let mut g = mk(
            3,
            "Gist",
            "Summary of 1 and 2",
            "project/Augmem_Monolith/notes",
        );
        g.class = Class::Derived;
        g.derived_from = vec![1, 2, 999_999];
        st.put_node(&g).unwrap();
        let mut ep = mk(
            4,
            "",
            "episode text with no title",
            "projects/augmem-monolith",
        );
        ep.consolidated_into = Some(3);
        ep.twin_of = Some(2);
        // untitled rows are refused by put_node today but exist in migrated stores
        assert!(st.put_node(&ep).is_err());
        st.put_raw(
            "nodes",
            &4u64.to_be_bytes(),
            &serde_json::to_vec(&ep).unwrap(),
        )
        .unwrap();
        st.put_node(&mk(
            5,
            "Harness note",
            "harness",
            "project/augmem-harness/wiki",
        ))
        .unwrap();
        st.put_node(&mk(
            14,
            "Variant",
            "same project, no separator",
            "project/AugmemMonolith/misc",
        ))
        .unwrap();
        // chunk of 5
        let mut ch = mk(6, "Harness note #1", "har", "project/augmem-harness/wiki");
        ch.parent = Some(5);
        ch.chunk_ix = Some(0);
        st.put_node(&ch).unwrap();
        // reference corpus: out of scope
        let mut r = mk(7, "wordnet", "dog: a canine", "reference/wordnet");
        r.class = Class::Reference;
        st.put_node(&r).unwrap();
        // secret by namespace / withheld / credential-shaped content
        st.put_node(&mk(8, "telegram", "bot token rotated", "secret/telegram"))
            .unwrap();
        let mut w = mk(9, "op", "withheld by operator", "people/x");
        w.reach = Reach::Withheld;
        w.reach_reason = ReachReason::OperatorWithheld;
        st.put_node(&w).unwrap();
        st.put_node(&mk(
            10,
            "env dump",
            "ANTHROPIC_API_KEY=sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "infra/env",
        ))
        .unwrap();
        // class=Secret is refused by put_node: write the row raw, as a legacy
        // or migrated store could carry it.
        let mut s = mk(11, "vault key", "hunter2", "infra/keys");
        s.class = Class::Secret;
        s.reach = Reach::Withheld;
        s.reach_reason = ReachReason::SecretRefused;
        assert!(st.put_node(&s).is_err());
        st.put_raw(
            "nodes",
            &11u64.to_be_bytes(),
            &serde_json::to_vec(&s).unwrap(),
        )
        .unwrap();
        let mut s2 = mk(
            12,
            "legacy",
            "class secret but reach left ambient",
            "notes/misc",
        );
        s2.class = Class::Secret;
        st.put_raw(
            "nodes",
            &12u64.to_be_bytes(),
            &serde_json::to_vec(&s2).unwrap(),
        )
        .unwrap();
        // damaged row
        st.put_raw("nodes", &13u64.to_be_bytes(), b"{not json")
            .unwrap();
        st.commit().unwrap();
        drop(st);
        let mut st = Store::open(&dir, 1).unwrap();
        crate::tagsfiles::tag_node(&mut st, 2, "Roadmap").unwrap();
        crate::tagsfiles::tag_node(&mut st, 2, "q2").unwrap();
        crate::tagsfiles::tag_node(&mut st, 3, "gist").unwrap();
        st.commit().unwrap();
        drop(st);
        (dir.clone(), dir.join("store.mdbx"))
    }

    #[test]
    fn w3p5_parse_render_round_trips_id_rev_tags_links() {
        let names: HashMap<u64, String> = [(2u64, "new-plan-2".to_string()), (3, "gist-3".into())]
            .into_iter()
            .collect();
        let resolve = |t: u64| names.get(&t).cloned();
        let mut cases = vec![];
        let mut n = mk(
            1,
            "Old: plan / \"quoted\" [[link-in-title]]",
            "line1\n\n---\nline3 [[x]] [[[y]]] \u{2060}wj\n",
            "project/a/b",
        );
        n.superseded_by = Some(2);
        n.derived_from = vec![3, 77];
        n.twin_of = Some(3);
        cases.push((n, vec!["B".to_string(), "a".into(), "a".into()]));
        cases.push((mk(42, "", "", ""), vec![]));
        cases.push((mk(45, "t", "c", "wiki/[[odd]]/page.md"), vec![]));
        cases.push((
            mk(
                43,
                "only title",
                "\n\n<!-- mx:links -->\n- fake:: [[evil-1]]\n",
                "x",
            ),
            vec!["t".into()],
        ));
        cases.push((
            mk(44, "trailing", "ends with newlines\n\n\n", "x/y"),
            vec![],
        ));
        for (n, tags) in cases {
            let text = render(&n, &tags, &resolve);
            let p = parse(&text);
            assert_eq!(p.id, Some(n.id));
            assert_eq!(
                p.rev.as_deref(),
                Some(crate::supersede::revision(&n).as_str())
            );
            assert_eq!(p.tags, norm_tags(&tags));
            assert_eq!(p.ns.as_deref(), Some(n.namespace.as_str()));
            assert_eq!(p.title.as_deref(), Some(n.title.as_str()));
            assert_eq!(p.content, n.content, "content round-trip for {}", n.id);
            let want: Vec<Link> = structural_links(&n)
                .into_iter()
                .map(|(rel, t)| Link {
                    rel,
                    target: t,
                    wikilink: names.contains_key(&t),
                })
                .collect();
            assert_eq!(p.links, want);
            // unedited file reproduces its own src_rev
            assert_eq!(p.current_src_rev(), p.src_rev.clone().unwrap());
            // the only `[[` in the file are the generated links
            let generated = p.links.iter().filter(|l| l.wikilink).count();
            assert_eq!(
                text.matches("[[").count(),
                generated,
                "content must not create wikilinks"
            );
        }
    }

    #[test]
    fn w3p5_md_suffixed_namespace_is_not_a_md_directory() {
        assert_eq!(ns_dir("wiki/notes.md/x"), PathBuf::from("wiki/notes_md/x"));
        assert_eq!(ns_dir(""), PathBuf::from("_root"));
    }

    #[test]
    fn w3p5_escape_is_bijective() {
        for s in [
            "",
            "[[",
            "[[[",
            "a[[b]]c",
            "\u{2060}",
            "[\u{2060}[",
            "\u{2060}\u{2060}[[\u{2060}",
            "plain",
        ] {
            let e = esc(s);
            assert!(!e.contains("[["), "{s:?}");
            assert_eq!(unesc(&e), s);
        }
    }

    #[test]
    fn w3p5_export_links_resolve_secrets_withheld_one_home_entry_per_project() {
        let (dir, file) = fixture("export");
        let st = open_readonly(&file).unwrap();
        let out = tmpdir("export-out");
        let rep = export(&st, &out, &ExportOpts::default()).unwrap();
        assert_eq!(rep.damaged_skipped, 1);
        assert_eq!(rep.chunks_skipped, 1);
        assert_eq!(rep.exported_notes, 6, "{rep:?}"); // 1,2,3,4,5,14
        let withheld: u64 = rep.secret_withheld.values().sum();
        assert_eq!(withheld, 5, "{:?}", rep.secret_withheld); // 8,9,10,11,12
                                                              // 100% of links resolve
        let lc = check_links(&out);
        assert!(lc.links > 0);
        assert_eq!(lc.unresolved, 0, "{:?}", lc.unresolved_sample);
        assert_eq!(lc.resolution_pct, 100.0);
        assert_eq!(lc.duplicate_basenames, 0);
        // secrets never exported: no id, no text
        let mut all = String::new();
        for f in walk_md(&out, &[]) {
            all.push_str(&std::fs::read_to_string(f).unwrap());
        }
        all.push_str(&std::fs::read_to_string(out.join(".mx/manifest.jsonl")).unwrap());
        for id in [8u64, 9, 10, 11, 12] {
            assert!(
                !all.contains(&format!("mx_id: {id}\n")),
                "secret {id} exported"
            );
            assert!(
                !all.contains(&format!("\"id\":{id},")),
                "secret {id} in manifest"
            );
        }
        for needle in [
            "hunter2",
            "sk-ant-api03",
            "bot token rotated",
            "withheld by operator",
            "class secret but",
        ] {
            assert!(!all.contains(needle), "secret text {needle} exported");
        }
        // one Home entry per project, and the case/sep variants fold together
        let home = std::fs::read_to_string(out.join("Home.md")).unwrap();
        let entries: Vec<&str> = home
            .lines()
            .filter(|l| l.starts_with("- [[project-"))
            .collect();
        assert_eq!(entries.len(), 2, "{home}");
        let uniq: HashSet<&str> = entries
            .iter()
            .map(|l| l.split("]]").next().unwrap())
            .collect();
        assert_eq!(uniq.len(), entries.len());
        assert!(
            home.contains("[[project-augmem-monolith]] (5 notes)"),
            "{home}"
        );
        // tags + superseded link in note 1 / 2
        let m = load_manifest(&out).unwrap();
        let e2 = m.iter().find(|e| e.id == 2).unwrap();
        assert_eq!(e2.tags, vec!["q2".to_string(), "roadmap".into()]);
        let e1 = m.iter().find(|e| e.id == 1).unwrap();
        let p1 = parse(&std::fs::read_to_string(out.join(&e1.path)).unwrap());
        assert!(p1.links.contains(&Link {
            rel: "superseded_by".into(),
            target: 2,
            wikilink: true
        }));
        let e3 = m.iter().find(|e| e.id == 3).unwrap();
        let p3 = parse(&std::fs::read_to_string(out.join(&e3.path)).unwrap());
        assert!(p3.links.contains(&Link {
            rel: "derived_from".into(),
            target: 999_999,
            wikilink: false
        }));
        // the store file is untouched by export (read-only)
        let _ = std::fs::remove_dir_all(&out);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn w3p5_locked_notes_carry_mx_locked_frontmatter() {
        let (dir, file) = fixture("locked");
        {
            // node lock on 14, namespace lock on the harness wiki (store table)
            let mut st = Store::open(&dir, 1).unwrap();
            st.ensure_table(crate::supersede::LOCKS).unwrap();
            st.ensure_table(crate::supersede::NS_LOCKS).unwrap();
            st.put_raw(crate::supersede::LOCKS, &14u64.to_be_bytes(), b"{}")
                .unwrap();
            st.put_raw(crate::supersede::NS_LOCKS, b"project/augmem-harness", b"{}")
                .unwrap();
            st.commit().unwrap();
        }
        let st = open_readonly(&file).unwrap();
        let out = tmpdir("locked-out");
        // extra lock from opts covers the roadmap namespace (notes 1, 2)
        let opts = ExportOpts {
            locked_ns: vec!["project/augmem-monolith/roadmap/".into()],
            ..Default::default()
        };
        let rep = export(&st, &out, &opts).unwrap();
        assert_eq!(rep.locked_notes, 4, "{rep:?}"); // 1, 2 (opts), 5 (store ns), 14 (node)
        assert_eq!(
            rep.locked_ns,
            vec![
                "project/augmem-harness".to_string(),
                "project/augmem-monolith/roadmap".into()
            ]
        );
        let m = load_manifest(&out).unwrap();
        for e in &m {
            let text = std::fs::read_to_string(out.join(&e.path)).unwrap();
            let p = parse(&text);
            let want = [1u64, 2, 5, 14].contains(&e.id);
            assert_eq!(
                p.fm.get("mx_locked").map(String::as_str) == Some("true"),
                want,
                "note {}: {text}",
                e.id
            );
            // the flag is frontmatter only: src_rev still matches tags + body
            assert_eq!(p.src_rev.as_deref(), Some(e.src_rev.as_str()));
        }
        // a prefix lock does not cover a sibling that merely shares the prefix
        let unlocked = export(
            &st,
            &tmpdir("locked-out2"),
            &ExportOpts {
                locked_ns: vec!["project/augmem".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(unlocked.locked_notes, 2, "{unlocked:?}"); // 5 (store ns) + 14 (node) only
        let _ = std::fs::remove_dir_all(&out);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn w3p5_secret_classifier() {
        let mut n = mk(1, "t", "c", "notes");
        assert_eq!(secret_reason(&n), None);
        n.class = Class::Secret;
        assert_eq!(secret_reason(&n), Some("class_secret"));
        let n = mk(1, "t", "c", "infra/Credentials/github");
        assert_eq!(secret_reason(&n), Some("namespace_secret"));
        let n = mk(1, "t", "c", "secrets");
        assert_eq!(secret_reason(&n), Some("namespace_secret"));
        for c in [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
            "token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            "AKIAIOSFODNN7EXAMPLE",
            "bot 1234567890:ABCdefGHIjklMNOpqrSTUvwxYZ012345678 x",
        ] {
            assert_eq!(
                secret_reason(&mk(1, "t", c, "notes")),
                Some("content_credential_shaped"),
                "{c}"
            );
        }
        for c in [
            "the sk- prefix is for keys",
            "disk-usage-report-for-the-whole-box-today-and-more",
            "time 12:30 and 2026-10-16",
            "ghp_ is a prefix",
            "risk-assessment",
        ] {
            assert_eq!(secret_reason(&mk(1, "t", c, "notes")), None, "{c}");
        }
    }

    fn red(s: &str) -> (String, Redactions) {
        let mut c = Redactions::new();
        let o = redact(s, &mut c);
        (o, c)
    }

    fn red_refusal(s: &str, exempt_code: bool) -> (String, Redactions) {
        let mut c = Redactions::new();
        let o = redact_for_refusal(s, &mut c, exempt_code);
        (o, c)
    }

    #[test]
    fn w3p5_redact_partial_prefixes_any_length() {
        // (input, kind, needle that must not survive)
        let cases: &[(&str, &str, &str)] = &[
            (
                "audit: saw github_pat_11ABCDEFGHIJKL in the log",
                "github_pat",
                "github_pat_",
            ),
            ("github_pat_", "github_pat", "github_pat_"),
            ("prefix ghp_abc only", "github_token", "ghp_"),
            ("gho_ and", "github_token", "gho_"),
            ("(ghs_x1)", "github_token", "ghs_"),
            ("ghu_Z", "github_token", "ghu_"),
            ("gitlab glpat-xY12", "gitlab_pat", "glpat-"),
            ("key sk-ant-api03-ab", "anthropic_key", "sk-ant-"),
            ("old key sk-proj-12", "sk_key", "sk-"),
            ("sk-", "sk_key", "sk-"),
            ("slack xoxb-12-34", "slack_token", "xoxb-"),
            ("xoxa-1 ", "slack_token", "xoxa-"),
            ("xoxp-", "slack_token", "xoxp-"),
            ("xoxr-abc", "slack_token", "xoxr-"),
            ("aws AKIAIOSF here", "aws_key_id", "AKIA"),
            ("AKIA", "aws_key_id", "AKIA"),
            ("sts ASIA2XYZ", "aws_key_id", "ASIA2"),
            ("google AIzaSyA", "google_api_key", "AIza"),
            (
                "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_abc",
                "jwt",
                "eyJ",
            ),
            (
                "-----BEGIN OPENSSH PRIVATE KEY-----",
                "pem_header",
                "-----BEGIN",
            ),
            ("x-----END RSA PRIVATE KEY-----", "pem_header", "-----END"),
            ("Authorization: Bearer abc123.def", "bearer", "abc123"),
            ("bearer eyJx", "bearer", "eyJ"),
            ("password=hunter2", "secret_assign", "hunter2"),
            ("DB_PASSWORD = 'p4ss word'", "secret_assign", "p4ss"),
            ("https://h/x?token=abcd&y=1", "secret_assign", "abcd"),
            ("CLIENT_SECRET=\"s3cr3t\"", "secret_assign", "s3cr3t"),
            ("api_key=AAAA", "secret_assign", "AAAA"),
            ("GH_TOKEN=ghp_abc", "secret_assign", "ghp_"),
            ("naïve ghp_abc é", "github_token", "ghp_"),
        ];
        for (inp, kind, needle) in cases {
            let (o, c) = red(inp);
            assert!(
                !o.contains(needle),
                "kind {kind}: needle survived in case #{}",
                inp.len()
            );
            assert!(
                c.get(kind).copied().unwrap_or(0) >= 1,
                "kind {kind} not counted: {c:?}"
            );
            assert!(o.contains(&format!("[REDACTED:{kind}]")));
        }
        // counting
        let (o, c) = red("ghp_a ghp_b github_pat_c");
        assert_eq!(c["github_token"], 2);
        assert_eq!(c["github_pat"], 1);
        assert_eq!(
            o,
            "[REDACTED:github_token] [REDACTED:github_token] [REDACTED:github_pat]"
        );
        // assignment keeps the key
        assert_eq!(
            red("password=hunter2").0,
            "password=[REDACTED:secret_assign]"
        );
        assert_eq!(
            red("Authorization: Bearer abc.123").0,
            "Authorization: Bearer [REDACTED:bearer]"
        );
    }

    #[test]
    fn w3p5_redact_leaves_ordinary_prose_alone() {
        for s in [
            "skeleton crew",
            "task-runner and task-",
            "risk-free",
            "desk-top",
            "flask-app",
            "mask-off",
            "ASIAN markets in ASIA",
            "Asia",
            "the Bearer token is sent",
            "Bearer tokens",
            "a password reset flow",
            "set token budget",
            "secret sauce",
            "eye",
            "BEGIN and END",
            "-----",
            "--- frontmatter",
            "my_ghp_x is an identifier",
            "kioskghp_",
            "aghp_x",
            "XAKIA",
            "is_secret=true",
            "token=$GH_TOKEN",
            "password=<from bitwarden>",
            "api_key=${KEY}",
            "x == token",
            "token==1",
            "\u{2060}[[link]]",
            "",
            "plain text 12:30 2026-10-16",
            "unicode é ü 漢字",
        ] {
            let (o, c) = red(s);
            assert_eq!(o, s, "prose mangled");
            assert!(c.is_empty(), "{c:?}");
        }
    }

    #[test]
    fn secret_filter_beam_matrix() {
        let fp_cases = [
            "password = db.Column(db.String(120), nullable=False)",
            "password = data.get('password')",
            "password = request.form['password']",
            "password = PasswordField('Password', validators=[DataRequired()])",
            "def check_password(self, password):",
            "password = generate_password_hash(password)",
            "new_user = User(username=username, password=hashed_password)",
            "const password = req.body.password;",
            "let password: str = input(\"Enter password: \")",
            "password = os.environ.get(\"DB_PASSWORD\")",
        ];

        // 1. Vault export `redact()`: 100% strict (NEVER exempts code expressions).
        // Assignments with password/secret keys are redacted to prevent export leakage.
        for s in fp_cases {
            let (o, c) = red(s);
            if s.starts_with("def ") || s.starts_with("let ") {
                assert!(c.is_empty(), "non-assignment code line: {s} -> {o}");
            } else {
                assert!(
                    c.contains_key("secret_assign"),
                    "vault export must strictly redact assignments: {s} -> {o}"
                );
            }
        }

        // 2. Refusal check with `exempt_code=true`: BEAM code false positives are ACCEPTED (zero redactions)
        for s in fp_cases {
            let (o, c) = red_refusal(s, true);
            assert_eq!(
                o, s,
                "code expression was redacted under refusal check: {s}"
            );
            assert!(
                c.is_empty(),
                "code expression counted redactions: {s} -> {c:?}"
            );
        }

        // ALL 10 quoted/token/PEM secrets: MUST REMAIN BLOCKED under refusal check
        let sec_cases = [
            ("password = \"hunter2!\"", "hunter2!"),
            (
                "password = \"correct_horse_battery_staple\"",
                "correct_horse",
            ),
            ("db_password = \"P@ssw0rd2026!\"", "P@ssw0rd2026!"),
            ("api_key = \"9f8e7d6c5b4a3210\"", "9f8e7d6c5b4a3210"),
            (
                "Authorization: Bearer a1b2c3d4e5f6g7h8i9j0k1l2m3n4",
                "a1b2c3d4e5f6g7h8i9j0k1l2m3n4",
            ),
            (
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
                "-----BEGIN RSA PRIVATE KEY-----",
            ),
            (
                "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
                "sk-ant-api03-",
            ),
            ("ghp_0123456789abcdefghijklmnopqrstuvwxyz", "ghp_0123456789"),
            ("AKIA1234567890ABCDEF", "AKIA1234567890ABCDEF"),
            (
                "AIzaSyD1234567890abcdefghijklmnopqrstuv",
                "AIzaSyD1234567890",
            ),
        ];
        for (s, needle) in sec_cases {
            let (o, c) = red_refusal(s, true);
            assert!(!o.contains(needle), "secret leaked in output: {s} -> {o}");
            assert!(!c.is_empty(), "secret not caught by redactions: {s}");
        }

        // PLUS 5 unquoted .env / JWT secret edge cases: MUST REMAIN BLOCKED under refusal check
        let env_cases = [
            ("DB_PASSWORD=hunter2", "hunter2"),
            ("API_KEY=9f8e7d6c5b4a3210", "9f8e7d6c5b4a3210"),
            ("password = MySuperSecret", "MySuperSecret"),
            ("token = eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8", "eyJhbGciOiJIUzI1NiJ9"),
            ("DB_PASS=secret123", "secret123"),
        ];
        for (s, needle) in env_cases {
            let (o, c) = red_refusal(s, true);
            assert!(
                !o.contains(needle),
                "unquoted secret leaked in output: {s} -> {o}"
            );
            assert!(
                !c.is_empty(),
                "unquoted secret not caught by redactions: {s}"
            );
        }

        // ALL 13 ADVERSARIAL BYPASS CASES: MUST REMAIN BLOCKED (refusal check with exempt_code=true)
        let adv_cases = [
            ("DB_PASSWORD=P@ss(w0rd)123!", "P@ss(w0rd)123!"),
            ("password=my[secret]99", "my[secret]99"),
            ("api_key=abc::def12345", "abc::def12345"),
            ("password=s3cr3t(2026)", "s3cr3t(2026)"),
            (
                "password=correct.horse.battery.staple",
                "correct.horse.battery.staple",
            ),
            ("api_key=prod.live_9f8e7d6c5b", "prod.live_9f8e7d6c5b"),
            ("DB_PASS=my.real.secret2026", "my.real.secret2026"),
            ("password = \"your_prod_pw_9941\"", "your_prod_pw_9941"),
            ("api_key = \"replace_k8s_live_987\"", "replace_k8s_live_987"),
            ("secret = \"k8s_live_987_here\"", "k8s_live_987_here"),
            ("password = \"secret\"", "secret"),
            ("DB_PASSWORD = \"password\"", "password"),
            ("token=foo->bar999", "foo->bar999"),
        ];
        for (s, _needle) in adv_cases {
            let (_o, c) = red_refusal(s, true);
            assert!(
                !c.is_empty(),
                "adversarial case bypassed refusal check: {s}"
            );
        }

        // Direct unit tests for `is_code_expression`:
        // All 13 adversarial values must evaluate to false
        assert!(!is_code_expression("P@ss(w0rd)123!", None));
        assert!(!is_code_expression("my[secret]99", None));
        assert!(!is_code_expression("abc::def12345", None));
        assert!(!is_code_expression("s3cr3t(2026)", None));
        assert!(!is_code_expression("correct.horse.battery.staple", None));
        assert!(!is_code_expression("prod.live_9f8e7d6c5b", None));
        assert!(!is_code_expression("my.real.secret2026", None));
        assert!(!is_code_expression("your_prod_pw_9941", Some(b'"')));
        assert!(!is_code_expression("replace_k8s_live_987", Some(b'"')));
        assert!(!is_code_expression("k8s_live_987_here", Some(b'"')));
        assert!(!is_code_expression("secret", Some(b'"')));
        assert!(!is_code_expression("password", Some(b'"')));
        assert!(!is_code_expression("foo->bar999", None));

        // Quoted empty string is exempt; non-empty quoted strings are NOT exempt
        assert!(is_code_expression("", Some(b'"')));
        assert!(is_code_expression("", Some(b'\'')));
        assert!(!is_code_expression("anything", Some(b'"')));
        assert!(!is_code_expression("dummy", Some(b'"')));

        // Valid code expressions return true
        assert!(is_code_expression(
            "db.Column(db.String(120), nullable=False)",
            None
        ));
        assert!(is_code_expression("data.get('password')", None));
        assert!(is_code_expression("request.form['password']", None));
        assert!(is_code_expression("PasswordField('Password')", None));
        assert!(is_code_expression("generate_password_hash(password)", None));
        assert!(is_code_expression("hashed_password", None));
        assert!(is_code_expression("req.body.password", None));
        assert!(is_code_expression("input(\"Enter password: \")", None));
        assert!(is_code_expression("os.environ.get(\"DB_PASSWORD\")", None));
    }

    #[test]
    fn w3p5_redaction_in_export_body_and_frontmatter() {
        let (dir, file) = fixture("redact");
        {
            let mut st = Store::open(&dir, 1).unwrap();
            st.put_node(&mk(
                20,
                "audit of ghp_AB",
                "found github_pat_11AB and sk-ant-x in notes",
                "audit/ghp_xy",
            ))
            .unwrap();
            st.commit().unwrap();
            drop(st);
            let mut st = Store::open(&dir, 1).unwrap();
            crate::tagsfiles::tag_node(&mut st, 20, "ghp_tag").unwrap();
            st.commit().unwrap();
        }
        let st = open_readonly(&file).unwrap();
        let out = tmpdir("redact-out");
        let rep = export(&st, &out, &ExportOpts::default()).unwrap();
        assert_eq!(rep.redacted_notes, 1, "{rep:?}");
        // title, content x2, namespace, tag
        assert_eq!(rep.redactions_total, 5, "{:?}", rep.redactions);
        assert_eq!(rep.redactions["github_token"], 3);
        assert_eq!(rep.exported_notes, 7);
        let mut all = String::new();
        for f in walk_md(&out, &[]) {
            all.push_str(&f.to_string_lossy());
            all.push_str(&std::fs::read_to_string(f).unwrap());
        }
        all.push_str(&std::fs::read_to_string(out.join(".mx/manifest.jsonl")).unwrap());
        for needle in ["ghp_", "github_pat_", "sk-ant-"] {
            assert!(!all.contains(needle), "{needle} exported");
        }
        let m = load_manifest(&out).unwrap();
        let e = m.iter().find(|e| e.id == 20).unwrap();
        let p = parse(&std::fs::read_to_string(out.join(&e.path)).unwrap());
        assert_eq!(p.fm.get("mx_redacted").map(String::as_str), Some("5"));
        // mx_rev is the ORIGINAL node's revision (import compares against the store)
        let orig = read_node(&st, 20).unwrap();
        assert_eq!(
            p.rev.as_deref(),
            Some(crate::supersede::revision(&orig).as_str())
        );
        assert_eq!(p.current_src_rev(), p.src_rev.clone().unwrap());
        // non-secret notes carry no mx_redacted and still round-trip exactly
        let e2 = m.iter().find(|e| e.id == 2).unwrap();
        let p2 = parse(&std::fs::read_to_string(out.join(&e2.path)).unwrap());
        assert!(!p2.fm.contains_key("mx_redacted"));
        assert_eq!(p2.content, "Ship Y in Q2.");
        let _ = std::fs::remove_dir_all(&out);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn w3p5_vault_gen_duplicate_defect_reproduced_and_gone() {
        // vault_gen.py keyed Home on project DIRECTORY; three dirs with one
        // title gave three identical Home lines. project_key folds them.
        let dirs = [
            "project/augmem-monolith",
            "project/Augmem_Monolith/wiki",
            "projects/augmem-monolith/x",
        ];
        let keys: HashSet<String> = dirs.iter().filter_map(|d| project_key(d)).collect();
        assert_eq!(keys.len(), 1);
        // live-store case: augmentation-ai vs augmentationai
        assert_eq!(
            project_ident("project/augmentation-ai/x"),
            project_ident("project/augmentationai")
        );
        assert_ne!(
            project_ident("project/augmem"),
            project_ident("project/augmem-mono")
        );
        assert_eq!(project_key("projectx/a"), None);
        assert_eq!(project_key("project"), None);
    }
}

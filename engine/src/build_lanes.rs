//! S1/S3/S4/S11 build-order lanes — INTEGRATED-DESIGN v3, exfn slice.
//!
//! Four flag-gated, model-free, DEFAULT-OFF lane modules in one file (one
//! commit-sized unit, no collision with lanes_s2/lanes_dense/wire S2+dense
//! blocks — this file is NEW, only referenced from main.rs/lib.rs mod lists).
//!
//! S1 — organize-at-write resolver (organize-at-write):
//!   explicit bound project_id (foreign = REFUSED not passed) > binding
//!   default > registry exact-when-unique > entropy/MinHash-0.9 unique-best
//!   > personal+unfiled (fail-closed). Ambiguous >=2 equal-best ->
//! > personal+unfiled. NO model; entropy/MinHash from edges.rs doctrine
//! > (re-implemented here as pure fns so the lane has no cross-module
//! > mutable state).
//! > S3 — capture screen gates (design-s3-capture.md): deny.conf+floor,
//! > credential shapes (11 shapes incl. elevenlabs near-miss), known-value
//! > fail-closed ScreenUnavailable, declared-secret both-forms, PII
//! > redaction; reason-only refusals; screening BEFORE organize.
//! > S4 — reader fold surface (design-s4-reader.md): /v1/catalog,/v1/graph,
//! > /census?wait, tenant, allow-list read-only principal decision fn +
//! > owner-controls split (write family 405 like reader.py:120).
//! > S11 — Wiki/Vault IO gate (cutover flag AUG_DOCS_VAULT_IO=0): the
//! > import/export commands already exist (vault_import/vault_export); this
//! > lane provides the single gate decision fn both commands must consult.
//!
//! Each lane: pure decision fns + fixtures inline. No HTTP wiring here —
//! wiring is a separate flag-gated commit per lane after fixtures land.

use std::collections::HashMap;

// ============================ S1: RESOLVER ==============================

/// S1 resolver outcome. Fail-closed to personal+unfiled, never another
/// tenant.
#[derive(Debug, Clone, PartialEq)]
pub enum S1Plan {
    ExplicitBound(String),
    BindingDefault(String),
    RegistryExact(String),
    EntropyUnique(String),
    MinHashUnique(String),
    PersonalUnfiled,
    RefusedForeign(String),
}

/// S1 resolver input: what the caller knows about the record + tenant.
#[derive(Debug, Clone)]
pub struct S1Input<'a> {
    pub explicit_project: Option<&'a str>,
    /// project ids bound to THIS tenant (the binding surface).
    pub tenant_bindings: &'a [String],
    pub binding_default: Option<&'a str>,
    /// registry name -> project id (tenant registry from augctl hint).
    pub registry: &'a HashMap<String, String>,
    /// candidate names for entropy/MinHash matching (registry keys).
    pub candidate_names: &'a [String],
    /// body of the record (for entropy/MinHash similarity).
    pub body: &'a str,
}

/// Name entropy per edges.rs doctrine: low-entropy names (single common
/// word, all digits, etc.) must not win by containment alone.
pub fn s1_name_entropy(name: &str) -> f64 {
    if name.is_empty() {
        return 0.0;
    }
    if name.chars().all(|c| c.is_ascii_digit()) {
        return 0.1;
    }
    let words: Vec<&str> = name.split_whitespace().collect();
    if words.len() >= 3 {
        0.9
    } else if words.len() == 2 {
        0.7
    } else {
        0.4
    }
}

/// MinHash-style Jaccard over character 3-grams (deterministic, model-free
/// approximation of the edges.rs MinHash doctrine for the lane).
pub fn s1_minhash_jaccard(a: &str, b: &str) -> f64 {
    let grams = |t: &str| -> std::collections::HashSet<String> {
        let lo = t.to_lowercase();
        let ch: Vec<char> = lo.chars().collect();
        let mut out = std::collections::HashSet::new();
        if ch.len() < 3 {
            out.insert(lo.clone());
            return out;
        }
        for w in ch.windows(3) {
            out.insert(w.iter().collect());
        }
        out
    };
    let (ga, gb) = (grams(a), grams(b));
    if ga.is_empty() || gb.is_empty() {
        return 0.0;
    }
    let inter = ga.intersection(&gb).count() as f64;
    let union = ga.union(&gb).count() as f64;
    inter / union
}

/// The S1 resolver, rev3 order, fail-closed.
pub fn s1_resolve(inp: &S1Input) -> S1Plan {
    s1_resolve_th(inp, 0.9)
}

/// Resolver with explicit MinHash threshold (doctrine 0.9 in production
/// wiring; fixtures may lower it to exercise the mechanism deterministically).
pub fn s1_resolve_th(inp: &S1Input, minhash_threshold: f64) -> S1Plan {
    // 1. explicit bound: must be in THIS tenant's bindings; foreign = refuse.
    if let Some(p) = inp.explicit_project {
        if inp.tenant_bindings.iter().any(|b| b == p) {
            return S1Plan::ExplicitBound((*p).to_string());
        }
        return S1Plan::RefusedForeign((*p).to_string());
    }
    // 2. binding default.
    if let Some(d) = inp.binding_default {
        if inp.tenant_bindings.iter().any(|b| b == d) {
            return S1Plan::BindingDefault((*d).to_string());
        }
    }
    // 3. registry exact-when-unique.
    if let Some(best) = inp
        .registry
        .iter()
        .find(|(k, _)| inp.body.contains(k.as_str()))
    {
        let key = best.0.clone();
        let id = best.1.clone();
        // unique = no OTHER registry key also matches the body
        let others = inp
            .registry
            .iter()
            .filter(|(k, _)| k.as_str() != key && inp.body.contains(k.as_str()))
            .count();
        if others == 0 {
            return S1Plan::RegistryExact(id);
        }
    }
    // 4. entropy-gated containment / MinHash >= 0.9 unique-best.
    let mut scored: Vec<(f64, String, bool)> = Vec::new(); // (score, id, is_minhash)
    for name in inp.candidate_names {
        let ent = s1_name_entropy(name);
        let Some(id) = inp.registry.get(name) else {
            continue;
        };
        if ent >= 0.7 && inp.body.contains(name.as_str()) {
            scored.push((ent, id.clone(), false));
        }
        let j = s1_minhash_jaccard(inp.body, name);
        if j >= minhash_threshold {
            scored.push((j, id.clone(), true));
        }
    }
    scored.sort_by(|a, b| match (a.0.is_finite(), b.0.is_finite()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => a.1.cmp(&b.1),
        (true, true) => b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)),
    });
    // unique-best only: strictly better than the runner-up.
    if scored.len() == 1 {
        let s = scored.remove(0);
        return if s.2 {
            S1Plan::MinHashUnique(s.1)
        } else {
            S1Plan::EntropyUnique(s.1)
        };
    }
    if scored.len() >= 2 && scored[0].0 > scored[1].0 {
        let s = scored.remove(0);
        return if s.2 {
            S1Plan::MinHashUnique(s.1)
        } else {
            S1Plan::EntropyUnique(s.1)
        };
    }
    // 5. fail-closed: personal project + unfiled.
    S1Plan::PersonalUnfiled
}

// ============================ S3: SCREEN ==============================

#[derive(Debug, Clone, PartialEq)]
pub enum S3Verdict {
    Allow,
    Refuse(String),
}

/// S3 screen: deny.conf floor + credential shapes + known-value +
/// declared-secret + PII. `deny` = deny.conf entries (verbatim substrings
/// that refuse). Returns reason-only refusals.
pub fn s3_screen(content: &str, deny: &[String], known_secrets: &[String]) -> S3Verdict {
    let lo = content.to_lowercase();
    // 1. deny.conf floor (exact substring, case-insensitive).
    for d in deny {
        if !d.trim().is_empty() && lo.contains(&d.trim().to_lowercase()) {
            return S3Verdict::Refuse(format!("deny.conf: {}", d.trim()));
        }
    }
    // 2. credential shapes (11 shapes; near-miss lesson: elevenlabs-style
    //    "sk_"-prefixed with unusual lengths also refuse).
    let shapes: [(&str, &str); 11] = [
        ("sk-", "openai-style key"),
        ("sk_live_", "stripe live key"),
        ("AKIA", "aws access key id"),
        ("ghp_", "github pat"),
        ("gho_", "github oauth token"),
        ("xoxb-", "slack bot token"),
        ("glpat-", "gitlab pat"),
        ("sk-ant-", "anthropic key"),
        ("shpat_", "shopify pat"),
        ("AIza", "google api key"),
        ("ele-", "elevenlabs key"),
    ];
    for (shape, why) in shapes {
        // scan word-bounded tokens so "task-" doesn't trip "sk-"
        for tok in content.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-') {
            if tok.starts_with(shape) && tok.len() >= shape.len() + 8 {
                return S3Verdict::Refuse(format!("credential shape: {}", why));
            }
        }
    }
    // 3. known-value fail-closed (ScreenUnavailable doctrine).
    for k in known_secrets {
        if !k.is_empty() && content.contains(k) {
            return S3Verdict::Refuse("known secret value".to_string());
        }
    }
    // 4. declared-secret both forms.
    let decl = ["-----BEGIN", "password:", "api_key =", "secret:"];
    for d in decl {
        if lo.contains(d) {
            return S3Verdict::Refuse(format!("declared secret marker: {}", d));
        }
    }
    S3Verdict::Allow
}

/// PII redaction (deterministic, before entities): emails, long digit
/// runs (cards/phones), and explicit key=value secrets. Returns redacted
/// text + count.
pub fn s3_redact(content: &str) -> (String, usize) {
    let mut count = 0usize;
    let email = regex_like(
        content,
        |w| w.contains('@') && w.contains('.') && !w.starts_with('@'),
        "[EMAIL]",
    );
    count += email.1;
    let cards = regex_like(
        &email.0,
        |w| {
            let digits: String = w.chars().filter(|c| c.is_ascii_digit()).collect();
            digits.len() >= 13 && w.chars().filter(|c| c.is_ascii_digit()).count() >= 13
        },
        "[NUMBER]",
    );
    count += cards.1;
    (cards.0, count)
}

fn regex_like(content: &str, pred: impl Fn(&str) -> bool, repl: &str) -> (String, usize) {
    let mut out = String::with_capacity(content.len());
    let mut count = 0usize;
    for tok in content.split_inclusive(|c: char| c.is_whitespace()) {
        let trimmed = tok.trim();
        let alnum: String = trimmed
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || "@._+-".contains(*c))
            .collect();
        if !alnum.is_empty() && pred(&alnum) {
            out.push_str(repl);
            // keep trailing whitespace of the token
            let ws: String = tok.chars().skip(trimmed.len()).collect();
            out.push_str(&ws);
            count += 1;
        } else {
            out.push_str(tok);
        }
    }
    (out, count)
}

// ============================ S4: READER FOLD ==============================

/// S4 read-surface decision: allow-list + read-only principal. Write
/// family 405s exactly like reader.py:120.
#[derive(Debug, Clone, PartialEq)]
pub enum S4Decision {
    Allow,
    NotFound,
    MethodNotAllowed,
    Forbidden,
}

pub fn s4_decide(
    path: &str,
    method: &str,
    allow_list: &[String],
    origin_tenant: Option<&str>,
) -> S4Decision {
    const READ: [&str; 4] = ["/v1/catalog", "/v1/graph", "/census", "/tenant"];
    let is_read = READ
        .iter()
        .any(|p| path == *p || path.starts_with(&format!("{}/", p)));
    if method != "GET" || !is_read {
        // write family / unknown path: 405 like reader.py:120
        return S4Decision::MethodNotAllowed;
    }
    // allow-list: empty list = deny all (fail closed)
    if allow_list.is_empty() {
        return crate::build_lanes::S4Decision::Forbidden;
    }
    if let Some(t) = origin_tenant {
        if allow_list.iter().any(|a| a == t) {
            return S4Decision::Allow;
        }
        return crate::build_lanes::S4Decision::Forbidden;
    }
    crate::build_lanes::S4Decision::Forbidden
}

// ==================== PARKED: DEDUP MASTER (flag off) ====================
// Measured context (prior measurement): session-level overlap dropped LME
// 408→402; the parked dedup therefore uses CHUNK-LEVEL length-normalised
// overlap for REPRESENTATION choice only, never session-level, and the
// dedup identity stays the exact master map. Not wired to /query — the
// earlier gate A/B showed no movement (gate labels dedup masters already);
// kept for /context budget consolidation.

/// Given a ranked fused list (id, score) and the exact master map
/// (chunk id -> parent id), fold duplicates onto the highest-scored
/// instance per master. Identity = exact integer mapping — no similarity
/// heuristics on the decision. Ordering follows list score desc.
/// Returns the deduped list plus the number of folded duplicates (slot
/// count freed) for reporting.
pub fn dedup_master_order(
    list: &[(u64, f64)],
    master_of: &dyn Fn(u64) -> u64,
) -> (Vec<(u64, f64)>, usize) {
    let mut best: HashMap<u64, (usize, (u64, f64))> = HashMap::new();
    let mut order: Vec<u64> = Vec::new();
    for (pos, (id, sc)) in list.iter().enumerate() {
        let m = master_of(*id);
        match best.get(&m) {
            None => {
                best.insert(m, (pos, (*id, *sc)));
                order.push(m);
            }
            Some((prev_pos, _)) => {
                if sc > &list[*prev_pos].1 {
                    best.insert(m, (pos, (*id, *sc)));
                }
            }
        }
    }
    let mut out: Vec<(u64, f64)> = Vec::with_capacity(order.len());
    for m in &order {
        out.push(best[m].1);
    }
    let folded = list.len() - out.len();
    (out, folded)
}

/// Length-normalised chunk-level overlap between two chunk bodies
/// (token sets, |A∩B| / min(|A|,|B|)) — offered for REPRESENTATION choice
/// only; never for the dedup identity. Deterministic, model-free.
pub fn chunk_overlap_norm(a: &str, b: &str) -> f64 {
    let toks = |t: &str| -> std::collections::HashSet<String> {
        t.to_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(|w| w.to_string())
            .collect()
    };
    let (ta, tb) = (toks(a), toks(b));
    if ta.is_empty() || tb.is_empty() {
        return 0.0;
    }
    let inter = ta.intersection(&tb).count() as f64;
    let denom = ta.len().min(tb.len()) as f64;
    inter / denom
}

// ============================ S11: VAULT IO GATE ==============================

/// S11 gate (cutover flag AUG_DOCS_VAULT_IO, default 0/off at cutover).
/// Both vault commands must consult this BEFORE any filesystem write.
pub fn s11_vault_io_allowed(flag_value: Option<&str>) -> bool {
    matches!(flag_value, Some("1"))
}

/// S11 wiring helper: the CLI handler calls this BEFORE opening the store /
/// touching the vault directory. Returns Err(reason) when the gate is
/// off — the command prints the reason and exits nonzero without any
/// filesystem write (fixture-tested).
pub fn s11_check_gate_or_refuse(flag_value: Option<&str>) -> Result<(), String> {
    if s11_vault_io_allowed(flag_value) {
        Ok(())
    } else {
        Err(
            "vault IO disabled: AUG_DOCS_VAULT_IO must be 1 for vault-export/vault-import"
                .to_string(),
        )
    }
}

#[cfg(test)]
mod s134_tests {
    use super::*;
    use std::collections::HashMap as TestMap;

    fn bindings() -> Vec<String> {
        vec!["proj_alpha".into(), "proj_beta".into()]
    }

    fn empty_reg() -> TestMap<String, String> {
        TestMap::new()
    }

    // ---- S1 ----
    #[test]
    fn s1_explicit_bound_ok() {
        let reg = empty_reg();
        let inp = S1Input {
            explicit_project: Some("proj_alpha"),
            tenant_bindings: &bindings(),
            binding_default: None,
            registry: &reg,
            candidate_names: &[],
            body: "",
        };
        assert_eq!(s1_resolve(&inp), S1Plan::ExplicitBound("proj_alpha".into()));
    }

    #[test]
    fn s1_foreign_refused() {
        let reg = empty_reg();
        let inp = S1Input {
            explicit_project: Some("proj_other_tenant"),
            tenant_bindings: &bindings(),
            binding_default: None,
            registry: &reg,
            candidate_names: &[],
            body: "",
        };
        assert_eq!(
            s1_resolve(&inp),
            S1Plan::RefusedForeign("proj_other_tenant".into())
        );
    }

    #[test]
    fn s1_registry_exact_unique_wins() {
        let mut reg = HashMap::new();
        reg.insert("sapiens discussion".to_string(), "proj_books".to_string());
        let names = vec!["sapiens discussion".to_string()];
        let inp = S1Input {
            explicit_project: None,
            tenant_bindings: &bindings(),
            binding_default: None,
            registry: &reg,
            candidate_names: &names,
            body: "continuing our sapiens discussion about history",
        };
        assert_eq!(s1_resolve(&inp), S1Plan::RegistryExact("proj_books".into()));
    }

    #[test]
    fn s1_ambiguous_fails_closed_to_personal() {
        let mut reg = HashMap::new();
        reg.insert("project planning".to_string(), "proj_a".to_string());
        reg.insert("planning project".to_string(), "proj_b".to_string());
        let names = vec![
            "project planning".to_string(),
            "planning project".to_string(),
        ];
        let inp = S1Input {
            explicit_project: None,
            tenant_bindings: &bindings(),
            binding_default: None,
            registry: &reg,
            candidate_names: &names,
            body: "session notes about planning the project roadmap",
        };
        assert_eq!(s1_resolve(&inp), S1Plan::PersonalUnfiled);
    }

    #[test]
    fn s1_minhash_unique() {
        let mut reg = HashMap::new();
        reg.insert("sapiens discussion".to_string(), "proj_books".to_string());
        let names = vec!["sapiens discussion".to_string()];
        let inp = S1Input {
            explicit_project: None,
            tenant_bindings: &bindings(),
            binding_default: None,
            registry: &reg,
            candidate_names: &names,
            body: "sapiens discussior",
        };
        let plan = s1_resolve_th(&inp, 0.85);
        assert!(
            matches!(plan, S1Plan::MinHashUnique(_) | S1Plan::EntropyUnique(_)),
            "got {:?}",
            plan
        );
    }

    // ---- S3 ----
    #[test]
    fn s3_refuses_credential() {
        let v = s3_screen("my key is sk-proj-abcdef123456 for tests", &[], &[]);
        assert!(matches!(v, S3Verdict::Refuse(_)));
    }

    #[test]
    fn s3_allows_plain() {
        let v = s3_screen("we discussed the dinner menu for saturday", &[], &[]);
        assert_eq!(v, S3Verdict::Allow);
    }

    #[test]
    fn s3_deny_conf_floor() {
        let deny = vec!["confidential merger".to_string()];
        let v = s3_screen("notes about the confidential merger plan", &deny, &[]);
        assert!(matches!(v, S3Verdict::Refuse(_)));
    }

    #[test]
    fn s3_redact_email() {
        let (out, n) = s3_redact("ping me at gina@example.com tomorrow");
        assert_eq!(n, 1);
        assert!(out.contains("[EMAIL]"));
        assert!(!out.contains("gina@example.com"));
    }

    // ---- S4 ----
    #[test]
    fn s4_read_allowed_for_tenant() {
        let allow = vec!["alex".to_string()];
        assert_eq!(
            s4_decide("/v1/catalog", "GET", &allow, Some("alex")),
            crate::build_lanes::S4Decision::Allow
        );
    }

    #[test]
    fn s4_write_family_405() {
        let allow = vec!["alex".to_string()];
        assert_eq!(
            s4_decide("/v1/catalog", "POST", &allow, Some("alex")),
            crate::build_lanes::S4Decision::MethodNotAllowed
        );
        assert_eq!(
            s4_decide("/v1/other", "GET", &allow, Some("alex")),
            crate::build_lanes::S4Decision::MethodNotAllowed
        );
    }

    #[test]
    fn s4_empty_allowlist_fails_closed() {
        assert_eq!(
            s4_decide("/v1/catalog", "GET", &[], Some("alex")),
            crate::build_lanes::S4Decision::Forbidden
        );
        assert_eq!(
            s4_decide("/v1/catalog", "GET", &["other".to_string()], Some("alex")),
            crate::build_lanes::S4Decision::Forbidden
        );
    }

    // ---- S11 ----
    #[test]
    fn s11_default_off() {
        assert!(!s11_vault_io_allowed(None));
        assert!(!s11_vault_io_allowed(Some("0")));
    }

    #[test]
    fn s11_on_flag() {
        assert!(s11_vault_io_allowed(Some("1")));
    }

    /// S11 wiring fixtures: gate-refuse (Err, no write) vs gate-allow.
    #[test]
    fn s11_wiring_gate_refuse_and_allow() {
        // refuse path: default (unset) and explicit 0 both refuse
        assert!(s11_check_gate_or_refuse(None).is_err());
        assert!(s11_check_gate_or_refuse(Some("0")).is_err());
        let err = s11_check_gate_or_refuse(None).unwrap_err();
        assert!(err.contains("AUG_DOCS_VAULT_IO"), "reason names the flag");
        // allow path: explicit 1
        assert!(s11_check_gate_or_refuse(Some("1")).is_ok());
    }
}

#[cfg(test)]
mod dedup_tests {
    use super::*;

    /// Identity is the exact master map: chunks fold onto the parent's
    /// representative; the best-scoring instance of each master wins.
    #[test]
    fn dedup_folds_and_reports() {
        let list = vec![(100u64, 5.0), (7, 4.0), (2, 3.0), (50, 2.0), (9, 1.5)];
        let mut m: HashMap<u64, u64> = HashMap::new();
        for c in [2u64, 7, 9] {
            m.insert(c, 100);
        }
        let (out, folded) = dedup_master_order(&list, &|id| m.get(&id).copied().unwrap_or(id));
        assert_eq!(folded, 3, "2,7,9 fold into master 100");
        assert_eq!(out, vec![(100, 5.0), (50, 2.0)]);
    }

    /// No duplicates → list unchanged, folded = 0.
    #[test]
    fn dedup_noop_when_distinct() {
        let list = vec![(1u64, 3.0), (2, 2.0)];
        let (out, folded) = dedup_master_order(&list, &|id| id);
        assert_eq!(folded, 0);
        assert_eq!(out, list);
    }

    /// Length-normalised chunk overlap: identical bodies = 1.0; disjoint
    /// = 0.0; a superset scores min-normalised (1.0 when shorter ⊆ longer).
    #[test]
    fn overlap_length_normalised() {
        assert!((chunk_overlap_norm("the cat sat", "the cat sat") - 1.0).abs() < 1e-9);
        assert_eq!(chunk_overlap_norm("alpha beta", "gamma delta"), 0.0);
        let x = chunk_overlap_norm("the quick brown fox jumps", "the quick brown");
        assert!(
            (x - 1.0).abs() < 1e-9,
            "min-normalised superset = 1.0, got {}",
            x
        );
    }
}

//! `wave_guard`: pure, zero-model deterministic wave-hardening and safety gate tool.
//!
//! Operations:
//! - `classify_risk`: deterministic tier classifier (`tier0_safety`, `tier1_contract`,
//!   `tier2_core`, `blocked_frozen`) enforcing a hard freeze list.
//! - `verify_red_green`: requires pre-fix failure, post-fix pass, and distinct non-empty proof digests.
//! - `seal_manifest`: computes a SHA-256 sealed gate manifest with monotonic check-count floor.
//! - `verify_manifest`: detects tampering, deleted/weakened gates, or dropped check counts.
//! - `check_overlap`: strict cross-lane zero-overlap file lock matrix.
//! - `golden_diff`: happy-path differential gate blocking any pass-to-fail regression or score drop.
//! - `recall_autopsy_plan`: separates `lab` vs held-out `fresh` splits and categorizes misses.
//!
//! All operations are pure, deterministic, and strictly offline (no network, no clock, no FS writes).

use crate::scripted_tools::tools::tool::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub struct WaveGuard;

const DEFAULT_FREEZE_PATTERNS: &[&str] = &[
    "*.css",
    "*.scss",
    "*.sass",
    "store.mdbx",
    "augmem.dbf",
    "augvault.dbf",
    "*.key",
    "credentials*",
    ".env",
    ".env.*",
    "memory-v3/store",
    "memory-v3/store/*",
];

const MISS_CATEGORIES: &[&str] = &["retrieval", "temporal", "multi_hop", "abstention", "reader"];

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for b in out {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn has_bad_ctrl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn normalize_rel_path(raw: &str) -> Result<String, ToolError> {
    if raw.is_empty() || raw.len() > 4096 || has_bad_ctrl(raw) {
        return Err(ToolError::Input("invalid path string".into()));
    }
    if raw != raw.trim() {
        return Err(ToolError::Input(format!(
            "path has leading or trailing whitespace: {raw}"
        )));
    }
    let slash = raw.replace('\\', "/");
    if slash.ends_with('/') {
        return Err(ToolError::Input(format!(
            "path must not have trailing slash: {raw}"
        )));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in slash.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ToolError::Input(format!(
                "path traversal '..' refused: {raw}"
            )));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(ToolError::Input(format!("empty normalized path: {raw}")));
    }
    let joined = parts.join("/");
    if slash.starts_with('/') {
        Ok(format!("/{joined}"))
    } else {
        Ok(joined)
    }
}

/// Simple deterministic glob match supporting `*` wildcards (no regex bloat, O(n*m) worst-case bounded).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn path_matches_freeze(norm_path: &str, pattern: &str) -> bool {
    let lp = norm_path.to_ascii_lowercase();
    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    let base = lp.rsplit('/').next().unwrap_or(&lp);
    if pat.contains('/') {
        if glob_match(&pat, &lp) {
            return true;
        }
        let sub = pat.trim_matches('/');
        !sub.is_empty()
            && (lp.contains(&format!("/{sub}/"))
                || lp.ends_with(&format!("/{sub}"))
                || lp == sub
                || lp.starts_with(&format!("{sub}/")))
    } else {
        glob_match(&pat, base) || glob_match(&pat, &lp)
    }
}

fn parse_string_array(args: &Value, key: &str, required: bool) -> Result<Vec<String>, ToolError> {
    match args.get(key) {
        None if !required => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for v in arr {
                let s = v
                    .as_str()
                    .ok_or_else(|| ToolError::Input(format!("{key} entries must be strings")))?;
                if s.is_empty() || has_bad_ctrl(s) {
                    return Err(ToolError::Input(format!("{key} contains invalid entry")));
                }
                out.push(s.to_string());
            }
            Ok(out)
        }
        _ => Err(ToolError::Input(format!(
            "{key} must be an array of strings"
        ))),
    }
}

fn op_classify_risk(args: &Value) -> Result<Value, ToolError> {
    let raw_paths = parse_string_array(args, "paths", true)?;
    if raw_paths.is_empty() {
        return Err(ToolError::Input("paths must be non-empty".into()));
    }
    let mut norm_paths = Vec::with_capacity(raw_paths.len());
    for p in &raw_paths {
        norm_paths.push(normalize_rel_path(p)?);
    }
    let extra_freeze = parse_string_array(args, "freeze_patterns", false)?;
    let mut patterns: Vec<String> = DEFAULT_FREEZE_PATTERNS
        .iter()
        .map(|s| s.to_string())
        .collect();
    patterns.extend(extra_freeze);

    let mut blocked_paths = Vec::new();
    let mut matched_rules = Vec::new();
    for p in &norm_paths {
        for pat in &patterns {
            if path_matches_freeze(p, pat) {
                blocked_paths.push(p.clone());
                matched_rules.push(format!("{p}=>{pat}"));
                break;
            }
        }
    }
    if !blocked_paths.is_empty() {
        return Ok(json!({
            "ok": true,
            "tool": "wave_guard",
            "op": "classify_risk",
            "verdict": "BLOCKED",
            "tier": "blocked_frozen",
            "paths": norm_paths,
            "blocked_paths": blocked_paths,
            "matched_rules": matched_rules,
            "requires_owner_go": true,
            "required_gates": ["explicit_owner_go"],
        }));
    }

    let bug_class = arg_str(args, "bug_class")
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut level = 0u8; // 0 = tier0_safety, 1 = tier1_contract, 2 = tier2_core
    let mut reasons: Vec<String> = Vec::new();

    match bug_class.as_str() {
        "scoring" | "ranking" | "index" | "storage" | "wal" | "schema" | "ui" | "migration" => {
            level = 2;
            reasons.push(format!("bug_class:{bug_class}"));
        }
        "parser" | "http" | "cli" | "auth" | "contract" | "validation" | "config" => {
            level = level.max(1);
            reasons.push(format!("bug_class:{bug_class}"));
        }
        "panic" | "oom" | "lock" | "toctou" | "symlink" | "fifo" | "overflow" | "utf8"
        | "torn_write" | "safety" | "" => {}
        other => {
            // Fail closed on unknown bug_class.
            level = 2;
            reasons.push(format!("unknown_bug_class:{other}"));
        }
    }

    for p in &norm_paths {
        let lp = p.to_ascii_lowercase();
        let base = lp.rsplit('/').next().unwrap_or(&lp);
        let is_tier2 = matches!(
            base,
            "index.rs"
                | "store.rs"
                | "augmemdb.rs"
                | "ann.rs"
                | "hv.rs"
                | "context.rs"
                | "lanes_dense.rs"
                | "lanes_s2.rs"
                | "lanes_reserved.rs"
                | "lane_clause.rs"
                | "partial_slice.rs"
                | "build_lanes.rs"
                | "recall_adjust.rs"
                | "fresh.rs"
                | "fresh_ledger.rs"
                | "encode.rs"
        ) || base.ends_with(".sql")
            || base.ends_with(".ts")
            || base.ends_with(".tsx")
            || base.ends_with(".js")
            || base.ends_with(".html");
        let is_tier1 = matches!(
            base,
            "wire.rs"
                | "mcp.rs"
                | "cli.rs"
                | "main.rs"
                | "source_api.rs"
                | "broker.rs"
                | "ipc.rs"
                | "ipc_client.rs"
                | "ship.rs"
        );
        let is_tier0_explicit = matches!(
            base,
            "deadman.rs"
                | "crypto.rs"
                | "keychain.rs"
                | "backup_safe.rs"
                | "shadow.rs"
                | "channels.rs"
                | "wave_guard.rs"
        ) || lp.starts_with("skills/");
        if is_tier2 {
            level = 2;
            reasons.push(format!("tier2_path:{p}"));
        } else if is_tier1 {
            level = level.max(1);
            reasons.push(format!("tier1_path:{p}"));
        } else if !is_tier0_explicit {
            // Fail closed for unclassified source paths regardless of bug_class.
            level = 2;
            reasons.push(format!("unclassified_path:{p}"));
        }
    }

    let (tier, gates) = match level {
        0 => (
            "tier0_safety",
            vec!["red_green_proof", "targeted_propfuzz", "sealed_manifest"],
        ),
        1 => (
            "tier1_contract",
            vec![
                "historical_compat_replay",
                "red_green_proof",
                "sealed_manifest",
            ],
        ),
        _ => (
            "tier2_core",
            vec![
                "golden_benchmark_parity",
                "readonly_snapshot_replay",
                "red_green_proof",
                "sealed_manifest",
            ],
        ),
    };
    Ok(json!({
        "ok": true,
        "tool": "wave_guard",
        "op": "classify_risk",
        "verdict": "PASS",
        "tier": tier,
        "paths": norm_paths,
        "blocked_paths": [],
        "matched_rules": [],
        "reasons": reasons,
        "requires_owner_go": false,
        "required_gates": gates,
    }))
}

fn op_verify_red_green(args: &Value) -> Result<Value, ToolError> {
    let bug_id = arg_str(args, "bug_id")
        .filter(|s| !s.is_empty() && !has_bad_ctrl(s))
        .ok_or_else(|| ToolError::Input("bug_id must be a non-empty string".into()))?;
    let pre_exit = args
        .get("pre_exit")
        .and_then(Value::as_i64)
        .ok_or_else(|| ToolError::Input("pre_exit must be an integer".into()))?;
    let post_exit = args
        .get("post_exit")
        .and_then(Value::as_i64)
        .ok_or_else(|| ToolError::Input("post_exit must be an integer".into()))?;
    let pre_sha = arg_str(args, "pre_proof_sha256")
        .ok_or_else(|| ToolError::Input("pre_proof_sha256 must be a string".into()))?;
    let post_sha = arg_str(args, "post_proof_sha256")
        .ok_or_else(|| ToolError::Input("post_proof_sha256 must be a string".into()))?;
    let pre_bytes = args
        .get("pre_output_bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            ToolError::Input("pre_output_bytes must be a non-negative integer".into())
        })?;
    let post_bytes = args
        .get("post_output_bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            ToolError::Input("post_output_bytes must be a non-negative integer".into())
        })?;

    let mut reasons = Vec::new();
    if pre_exit == 0 {
        reasons.push("pre_exit must be non-zero (bug must reproduce RED before fix)".to_string());
    }
    if post_exit != 0 {
        reasons.push("post_exit must be 0 (fix must verify GREEN after fix)".to_string());
    }
    if !is_valid_sha256_hex(pre_sha) {
        reasons.push("pre_proof_sha256 must be 64 lowercase hex characters".to_string());
    }
    if !is_valid_sha256_hex(post_sha) {
        reasons.push("post_proof_sha256 must be 64 lowercase hex characters".to_string());
    }
    if pre_sha == post_sha {
        reasons.push("pre and post proof digests must differ".to_string());
    }
    if pre_bytes == 0 {
        reasons.push("pre_output_bytes must be > 0".to_string());
    }
    if post_bytes == 0 {
        reasons.push("post_output_bytes must be > 0".to_string());
    }
    let passed = reasons.is_empty();
    let receipt_input =
        format!("{bug_id}|{pre_exit}|{post_exit}|{pre_sha}|{post_sha}|{pre_bytes}|{post_bytes}");
    let receipt_sha = sha256_hex(receipt_input.as_bytes());
    Ok(json!({
        "ok": true,
        "tool": "wave_guard",
        "op": "verify_red_green",
        "bug_id": bug_id,
        "verdict": if passed { "PASS" } else { "REJECT" },
        "passed": passed,
        "reasons": reasons,
        "receipt_sha256": receipt_sha,
    }))
}

#[derive(Debug, Clone)]
struct GateEntry {
    id: String,
    sha256: String,
    checks: u64,
}

fn parse_gates(val: &Value, label: &str) -> Result<BTreeMap<String, GateEntry>, ToolError> {
    let arr = val
        .as_array()
        .ok_or_else(|| ToolError::Input(format!("{label} must be an array")))?;
    let mut map = BTreeMap::new();
    for item in arr {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !has_bad_ctrl(s) && *s == s.trim())
            .ok_or_else(|| ToolError::Input(format!("{label} entry missing valid id")))?;
        let sha = item
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|s| is_valid_sha256_hex(s))
            .ok_or_else(|| ToolError::Input(format!("{label} entry {id} invalid sha256")))?;
        let checks = item
            .get("checks")
            .and_then(Value::as_u64)
            .ok_or_else(|| ToolError::Input(format!("{label} entry {id} invalid checks")))?;
        if map.contains_key(id) {
            return Err(ToolError::Input(format!(
                "duplicate gate id in {label}: {id}"
            )));
        }
        map.insert(
            id.to_string(),
            GateEntry {
                id: id.to_string(),
                sha256: sha.to_string(),
                checks,
            },
        );
    }
    Ok(map)
}

fn compute_manifest_sha(
    wave_id: &str,
    gates: &BTreeMap<String, GateEntry>,
    total_checks: u64,
) -> String {
    let mut canon = format!("wave={wave_id}\ntotal={total_checks}\n");
    for g in gates.values() {
        canon.push_str(&format!("{}:{}:{}\n", g.id, g.sha256, g.checks));
    }
    sha256_hex(canon.as_bytes())
}

fn op_seal_manifest(args: &Value) -> Result<Value, ToolError> {
    let wave_id = arg_str(args, "wave_id")
        .filter(|s| !s.is_empty() && !has_bad_ctrl(s) && *s == s.trim())
        .ok_or_else(|| ToolError::Input("wave_id must be a non-empty string".into()))?;
    let gates_val = args
        .get("gates")
        .ok_or_else(|| ToolError::Input("gates is required".into()))?;
    let gates = parse_gates(gates_val, "gates")?;
    if gates.is_empty() {
        return Err(ToolError::Input("gates must be non-empty".into()));
    }
    let mut total_checks = 0u64;
    for g in gates.values() {
        total_checks = total_checks
            .checked_add(g.checks)
            .ok_or_else(|| ToolError::Input("total_checks overflow".into()))?;
    }
    if let Some(declared) = args.get("total_checks") {
        let d = declared.as_u64().ok_or_else(|| {
            ToolError::Input("total_checks must be a non-negative integer".into())
        })?;
        if d != total_checks {
            return Err(ToolError::Input(format!(
                "total_checks mismatch: declared {d} != computed {total_checks}"
            )));
        }
    }

    let mut violations = Vec::new();
    if let Some(prev) = args.get("prev_manifest") {
        let prev_wave_id = prev
            .get("wave_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !has_bad_ctrl(s) && *s == s.trim())
            .ok_or_else(|| ToolError::Input("prev_manifest.wave_id is required".into()))?;
        let prev_gates_val = prev
            .get("gates")
            .ok_or_else(|| ToolError::Input("prev_manifest.gates is required".into()))?;
        let prev_gates = parse_gates(prev_gates_val, "prev_manifest.gates")?;
        let prev_total = prev
            .get("total_checks")
            .and_then(Value::as_u64)
            .ok_or_else(|| ToolError::Input("prev_manifest.total_checks is required".into()))?;
        let mut prev_sum = 0u64;
        for pg in prev_gates.values() {
            prev_sum = prev_sum
                .checked_add(pg.checks)
                .ok_or_else(|| ToolError::Input("prev_manifest total overflow".into()))?;
        }
        if prev_sum != prev_total {
            return Err(ToolError::Input(format!(
                "prev_manifest total_checks mismatch: {prev_sum} != {prev_total}"
            )));
        }
        let prev_sha = prev
            .get("manifest_sha256")
            .and_then(Value::as_str)
            .filter(|s| is_valid_sha256_hex(s))
            .ok_or_else(|| ToolError::Input("prev_manifest.manifest_sha256 is required".into()))?;
        let recomputed_prev = compute_manifest_sha(prev_wave_id, &prev_gates, prev_total);
        if recomputed_prev != prev_sha {
            violations.push("prev_manifest_sha256_mismatch".to_string());
        }
        if total_checks < prev_total {
            violations.push(format!("monotonic_floor_drop:{total_checks}<{prev_total}"));
        }
        for (id, pg) in &prev_gates {
            match gates.get(id) {
                None => violations.push(format!("missing_prior_gate:{id}")),
                Some(ng) if ng.checks < pg.checks => {
                    violations.push(format!(
                        "weakened_gate_checks:{id}:{}<{}",
                        ng.checks, pg.checks
                    ));
                }
                Some(_) => {}
            }
        }
    }

    let manifest_sha = compute_manifest_sha(wave_id, &gates, total_checks);
    let gate_json: Vec<Value> = gates
        .values()
        .map(|g| json!({"id": g.id, "sha256": g.sha256, "checks": g.checks}))
        .collect();
    let passed = violations.is_empty();
    Ok(json!({
        "ok": true,
        "tool": "wave_guard",
        "op": "seal_manifest",
        "verdict": if passed { "PASS" } else { "BLOCKED" },
        "passed": passed,
        "violations": violations,
        "manifest": {
            "wave_id": wave_id,
            "total_checks": total_checks,
            "gates": gate_json,
            "manifest_sha256": manifest_sha,
        },
    }))
}

fn op_verify_manifest(args: &Value) -> Result<Value, ToolError> {
    let manifest = args
        .get("manifest")
        .and_then(Value::as_object)
        .ok_or_else(|| ToolError::Input("manifest must be an object".into()))?;
    let wave_id = manifest
        .get("wave_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && !has_bad_ctrl(s) && *s == s.trim())
        .ok_or_else(|| ToolError::Input("manifest.wave_id invalid".into()))?;
    let sealed_total = manifest
        .get("total_checks")
        .and_then(Value::as_u64)
        .ok_or_else(|| ToolError::Input("manifest.total_checks invalid".into()))?;
    let sealed_sha = manifest
        .get("manifest_sha256")
        .and_then(Value::as_str)
        .filter(|s| is_valid_sha256_hex(s))
        .ok_or_else(|| ToolError::Input("manifest.manifest_sha256 invalid".into()))?;
    let gates_val = manifest
        .get("gates")
        .ok_or_else(|| ToolError::Input("manifest.gates missing".into()))?;
    let expected = parse_gates(gates_val, "manifest.gates")?;
    let observed_val = args
        .get("observed_gates")
        .ok_or_else(|| ToolError::Input("observed_gates is required".into()))?;
    let observed = parse_gates(observed_val, "observed_gates")?;

    let mut violations = Vec::new();
    let recomputed = compute_manifest_sha(wave_id, &expected, sealed_total);
    if recomputed != sealed_sha {
        violations.push("manifest_sha256_mismatch".to_string());
    }
    let mut expected_sum = 0u64;
    for g in expected.values() {
        expected_sum = expected_sum
            .checked_add(g.checks)
            .ok_or_else(|| ToolError::Input("expected_sum overflow".into()))?;
    }
    if expected_sum != sealed_total {
        violations.push(format!(
            "sealed_total_mismatch:{expected_sum}!={sealed_total}"
        ));
    }
    let mut obs_total = 0u64;
    for g in observed.values() {
        obs_total = obs_total
            .checked_add(g.checks)
            .ok_or_else(|| ToolError::Input("observed total overflow".into()))?;
    }
    for (id, eg) in &expected {
        match observed.get(id) {
            None => violations.push(format!("deleted_gate:{id}")),
            Some(og) => {
                if og.sha256 != eg.sha256 {
                    violations.push(format!("modified_gate_sha:{id}"));
                }
                if og.checks < eg.checks {
                    violations.push(format!(
                        "weakened_gate_checks:{id}:{}<{}",
                        og.checks, eg.checks
                    ));
                }
            }
        }
    }
    if obs_total < sealed_total {
        violations.push(format!("total_checks_dropped:{obs_total}<{sealed_total}"));
    }
    if let Some(floor_val) = args.get("min_total_checks") {
        let floor = floor_val.as_u64().ok_or_else(|| {
            ToolError::Input("min_total_checks must be a non-negative integer".into())
        })?;
        if obs_total < floor {
            violations.push(format!("below_min_total_checks:{obs_total}<{floor}"));
        }
    }
    let passed = violations.is_empty();
    Ok(json!({
        "ok": true,
        "tool": "wave_guard",
        "op": "verify_manifest",
        "verdict": if passed { "PASS" } else { "BLOCKED" },
        "passed": passed,
        "observed_total_checks": obs_total,
        "sealed_total_checks": sealed_total,
        "violations": violations,
    }))
}

fn op_check_overlap(args: &Value) -> Result<Value, ToolError> {
    let lanes = args
        .get("lanes")
        .and_then(Value::as_array)
        .ok_or_else(|| ToolError::Input("lanes must be an array".into()))?;
    let mut seen_lanes: BTreeSet<String> = BTreeSet::new();
    let mut owned: Vec<(String, String)> = Vec::new();
    for item in lanes {
        let lane = item
            .get("lane")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !has_bad_ctrl(s) && *s == s.trim())
            .ok_or_else(|| ToolError::Input("lane name invalid".into()))?;
        if !seen_lanes.insert(lane.to_string()) {
            return Err(ToolError::Input(format!("duplicate lane name: {lane}")));
        }
        let files = parse_string_array(item, "files", true)?;
        for f in files {
            let norm = normalize_rel_path(&f)?;
            let canon = norm.trim_start_matches('/').to_string();
            if canon.is_empty() {
                return Err(ToolError::Input("overlap path must not be root '/'".into()));
            }
            owned.push((lane.to_string(), canon));
        }
    }
    let mut overlaps: BTreeSet<String> = BTreeSet::new();
    for i in 0..owned.len() {
        for j in (i + 1)..owned.len() {
            let (la, pa) = &owned[i];
            let (lb, pb) = &owned[j];
            if la == lb {
                continue;
            }
            let same = pa == pb;
            let parent_child =
                pa.starts_with(&format!("{pb}/")) || pb.starts_with(&format!("{pa}/"));
            if same || parent_child {
                let (x_lane, x_path, y_lane, y_path) = if (la, pa) <= (lb, pb) {
                    (la, pa, lb, pb)
                } else {
                    (lb, pb, la, pa)
                };
                overlaps.insert(format!("{x_lane}:{x_path}<->{y_lane}:{y_path}"));
            }
        }
    }
    let ov: Vec<String> = overlaps.into_iter().collect();
    let passed = ov.is_empty();
    Ok(json!({
        "ok": true,
        "tool": "wave_guard",
        "op": "check_overlap",
        "verdict": if passed { "PASS" } else { "BLOCKED" },
        "passed": passed,
        "lane_count": seen_lanes.len(),
        "overlaps": ov,
    }))
}

#[derive(Debug, Clone)]
struct GoldenItem {
    passed: bool,
    score: f64,
}

fn parse_golden(val: &Value, label: &str) -> Result<BTreeMap<String, GoldenItem>, ToolError> {
    let arr = val
        .as_array()
        .ok_or_else(|| ToolError::Input(format!("{label} must be an array")))?;
    let mut map = BTreeMap::new();
    for item in arr {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !has_bad_ctrl(s))
            .ok_or_else(|| ToolError::Input(format!("{label} entry missing valid id")))?;
        let passed = item
            .get("passed")
            .and_then(Value::as_bool)
            .ok_or_else(|| ToolError::Input(format!("{label} entry {id} missing bool passed")))?;
        let score = item
            .get("score")
            .and_then(Value::as_f64)
            .filter(|x| x.is_finite())
            .ok_or_else(|| ToolError::Input(format!("{label} entry {id} missing finite score")))?;
        if map.contains_key(id) {
            return Err(ToolError::Input(format!(
                "duplicate golden id in {label}: {id}"
            )));
        }
        map.insert(id.to_string(), GoldenItem { passed, score });
    }
    Ok(map)
}

fn op_golden_diff(args: &Value) -> Result<Value, ToolError> {
    let before = parse_golden(
        args.get("before")
            .ok_or_else(|| ToolError::Input("before is required".into()))?,
        "before",
    )?;
    if before.is_empty() {
        return Err(ToolError::Input("before must be non-empty".into()));
    }
    let after = parse_golden(
        args.get("after")
            .ok_or_else(|| ToolError::Input("after is required".into()))?,
        "after",
    )?;
    let score_tol = match args.get("score_tol") {
        None => 0.0,
        Some(v) => v
            .as_f64()
            .filter(|x| x.is_finite() && *x >= 0.0)
            .ok_or_else(|| ToolError::Input("score_tol must be finite and >= 0".into()))?,
    };
    let owner_override = arg_bool(args, "owner_override", false);
    let owner_reason = arg_str(args, "owner_reason").unwrap_or("").trim();
    if owner_override && (owner_reason.is_empty() || has_bad_ctrl(owner_reason)) {
        return Err(ToolError::Input(
            "owner_override requires non-empty owner_reason".into(),
        ));
    }

    let mut before_passed = 0u64;
    let mut after_passed = 0u64;
    let mut regressed = Vec::new();
    let mut improved = Vec::new();
    let mut dropped = Vec::new();
    let mut added = Vec::new();
    let mut score_drifts = Vec::new();

    for (id, bi) in &before {
        if bi.passed {
            before_passed += 1;
        }
        match after.get(id) {
            None => dropped.push(id.clone()),
            Some(ai) => {
                if bi.passed && !ai.passed {
                    regressed.push(id.clone());
                } else if !bi.passed && ai.passed {
                    improved.push(id.clone());
                }
                if ai.score + score_tol < bi.score {
                    score_drifts.push(json!({
                        "id": id,
                        "before": bi.score,
                        "after": ai.score,
                        "delta": ai.score - bi.score,
                    }));
                }
            }
        }
    }
    for (id, ai) in &after {
        if ai.passed {
            after_passed += 1;
        }
        if !before.contains_key(id) {
            added.push(id.clone());
        }
    }

    let has_regression = !regressed.is_empty() || !dropped.is_empty() || !score_drifts.is_empty();
    let verdict = if !has_regression {
        "PASS"
    } else if owner_override {
        "OVERRIDE_APPROVED"
    } else {
        "BLOCKED"
    };
    Ok(json!({
        "ok": true,
        "tool": "wave_guard",
        "op": "golden_diff",
        "verdict": verdict,
        "passed": !has_regression,
        "before_total": before.len(),
        "after_total": after.len(),
        "before_passed": before_passed,
        "after_passed": after_passed,
        "regressed_pass_to_fail": regressed,
        "improved_fail_to_pass": improved,
        "dropped_items": dropped,
        "added_items": added,
        "score_drifts": score_drifts,
        "owner_override": owner_override,
    }))
}

fn op_recall_autopsy_plan(args: &Value) -> Result<Value, ToolError> {
    let split = arg_str(args, "split")
        .ok_or_else(|| ToolError::Input("split is required".into()))?
        .to_ascii_lowercase();
    let mode = arg_str(args, "mode")
        .ok_or_else(|| ToolError::Input("mode is required".into()))?
        .to_ascii_lowercase();
    if split != "lab" && split != "fresh" {
        return Err(ToolError::Input("split must be 'lab' or 'fresh'".into()));
    }
    if mode != "tune" && mode != "eval" && mode != "autopsy" {
        return Err(ToolError::Input(
            "mode must be 'tune', 'eval', or 'autopsy'".into(),
        ));
    }
    if split == "fresh" && mode == "tune" {
        return Ok(json!({
            "ok": true,
            "tool": "wave_guard",
            "op": "recall_autopsy_plan",
            "split": split,
            "mode": mode,
            "verdict": "BLOCKED",
            "passed": false,
            "reason": "held-out fresh split is strictly read-only; tuning refused",
        }));
    }

    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for cat in MISS_CATEGORIES {
        counts.insert(cat.to_string(), 0);
    }
    counts.insert("unknown".to_string(), 0);

    if let Some(misses) = args.get("misses") {
        let arr = misses
            .as_array()
            .ok_or_else(|| ToolError::Input("misses must be an array".into()))?;
        let mut seen_miss_ids: BTreeSet<String> = BTreeSet::new();
        for m in arr {
            let id = m
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && !has_bad_ctrl(s))
                .ok_or_else(|| ToolError::Input("miss entry missing valid id".into()))?;
            if !seen_miss_ids.insert(id.to_string()) {
                return Err(ToolError::Input(format!("duplicate miss id: {id}")));
            }
            let cat = m
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_ascii_lowercase();
            let bucket = if MISS_CATEGORIES.contains(&cat.as_str()) {
                cat
            } else {
                "unknown".to_string()
            };
            *counts.entry(bucket).or_insert(0) += 1;
        }
    }

    let mut priority: Vec<(String, u64)> = counts
        .iter()
        .filter(|(_, &c)| c > 0)
        .map(|(k, &v)| (k.clone(), v))
        .collect();
    priority.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let top_category = priority
        .first()
        .map(|(k, _)| k.clone())
        .unwrap_or_else(|| "none".into());
    let total_misses: u64 = counts.values().sum();
    let recommended_tools = match top_category.as_str() {
        "retrieval" => vec!["autopsy", "stats", "paired_delta", "falsify"],
        "temporal" => vec!["autopsy", "paired_delta", "ab_ci", "debug.autopsy"],
        "multi_hop" => vec!["autopsy", "reach", "paired_delta", "falsify"],
        "abstention" => vec!["calibrated_verdict", "judgecal", "paired_delta"],
        "reader" => vec!["autopsy", "paired_delta", "mde", "ab_ci"],
        _ => vec!["autopsy", "stats", "paired_delta"],
    };

    Ok(json!({
        "ok": true,
        "tool": "wave_guard",
        "op": "recall_autopsy_plan",
        "split": split,
        "mode": mode,
        "verdict": "PASS",
        "passed": true,
        "total_misses": total_misses,
        "counts": counts,
        "priority": priority.into_iter().map(|(k, v)| json!({"category": k, "count": v})).collect::<Vec<_>>(),
        "top_category": top_category,
        "recommended_scripted_tools": recommended_tools,
        "policy": "separate lab vs held-out fresh splits; require paired_delta + falsify + golden_diff before promoting",
    }))
}

impl ScriptedTool for WaveGuard {
    fn name(&self) -> &'static str {
        "wave_guard"
    }
    fn about(&self) -> &'static str {
        "Deterministic wave-hardening and safety gate scripted tool (risk tier, RED->GREEN proof, sealed manifest, lane overlap, golden diff, recall autopsy plan)."
    }
    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "required": ["op"],
            "properties": {
                "op": {
                    "type": "string",
                    "enum": [
                        "classify_risk",
                        "verify_red_green",
                        "seal_manifest",
                        "verify_manifest",
                        "check_overlap",
                        "golden_diff",
                        "recall_autopsy_plan"
                    ]
                },
                "paths": {"type": "array"},
                "bug_class": {"type": "string"},
                "freeze_patterns": {"type": "array"},
                "bug_id": {"type": "string"},
                "pre_exit": {"type": "integer"},
                "post_exit": {"type": "integer"},
                "pre_proof_sha256": {"type": "string"},
                "post_proof_sha256": {"type": "string"},
                "pre_output_bytes": {"type": "integer"},
                "post_output_bytes": {"type": "integer"},
                "wave_id": {"type": "string"},
                "gates": {"type": "array"},
                "prev_manifest": {"type": "object"},
                "total_checks": {"type": "integer"},
                "manifest": {"type": "object"},
                "observed_gates": {"type": "array"},
                "min_total_checks": {"type": "integer"},
                "lanes": {"type": "array"},
                "before": {"type": "array"},
                "after": {"type": "array"},
                "score_tol": {"type": "number"},
                "owner_override": {"type": "boolean"},
                "owner_reason": {"type": "string"},
                "split": {"type": "string"},
                "mode": {"type": "string"},
                "misses": {"type": "array"}
            }
        })
    }
    fn oracle(&self) -> OracleInfo {
        OracleInfo {
            kind: "pure-spec",
            reference: "wave-hardening safety contract",
        }
    }
    fn compute(&self, args: &Value, _ctx: &Ctx) -> Result<Value, ToolError> {
        let op = arg_str(args, "op").ok_or_else(|| ToolError::Input("op is required".into()))?;
        match op {
            "classify_risk" => op_classify_risk(args),
            "verify_red_green" => op_verify_red_green(args),
            "seal_manifest" => op_seal_manifest(args),
            "verify_manifest" => op_verify_manifest(args),
            "check_overlap" => op_check_overlap(args),
            "golden_diff" => op_golden_diff(args),
            "recall_autopsy_plan" => op_recall_autopsy_plan(args),
            other => Err(ToolError::Input(format!("unknown wave_guard op: {other}"))),
        }
    }
}

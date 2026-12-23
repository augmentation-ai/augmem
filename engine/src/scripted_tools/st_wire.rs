//! VB2: the crate-independent wiring layer for the ScriptedTools ops: profile settings, the Proteus shared-tools organ interface (FOLD1),
//! a jailed fixture reader for the CLI, and `doctor` (known-answer vectors, the runtime proof for `augmem scripted_tools doctor`).
//! std + serde_json only. The crate-bound glue (tool registration, engine HTTP sink, room sender, CLI) is in mcp.rs / main.rs.
use crate::scripted_tools::st_finding::{ns_allowed, room_name_ok, NAMESPACE_BASE};
use crate::scripted_tools::st_ops::{self as ops, Caller, OpErr, Perm};
use serde_json::{json, Value};
use std::path::{Component, Path};

// ---------------------------------------------------------------------------------------------- profile settings (default OFF)
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub enabled: bool,
    pub findings: bool,
    pub namespace: String,
    pub room: Option<String>,
    pub engine: Option<String>,
}
/// `http://127.0.0.1:P`, `http://localhost:P` or `http://[::1]:P` only (no userinfo, no path, no query). Anything else is None.
pub fn loopback_base(url: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?.trim_end_matches('/');
    if rest.contains(['@', '/', '?', '#', ' ']) {
        return None;
    }
    let (host, port) = rest.rsplit_once(':')?;
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]")
        || port.is_empty()
        || port.len() > 5
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port.parse::<u32>().ok()? > 65535
    {
        return None;
    }
    Some(format!("http://{host}:{port}"))
}
impl Settings {
    /// profile.json: `"scripted_tools": {"enabled": true, "findings": {"enabled": true, "namespace": "system/findings/scripted-tools", "room": "ops", "engine_url": "http://127.0.0.1:7510"}}`.
    /// Nothing is registered unless `scripted_tools.enabled` is true; findings need `scripted_tools.findings.enabled` as well, a loopback engine and an allowed namespace.
    pub fn from_profile(cfg: &Value) -> Settings {
        let j = &cfg["scripted_tools"];
        let enabled = j["enabled"].as_bool().unwrap_or(false);
        let f = &j["findings"];
        Settings {
            enabled,
            findings: enabled && f["enabled"].as_bool().unwrap_or(false),
            namespace: f["namespace"]
                .as_str()
                .filter(|n| ns_allowed(n))
                .unwrap_or(NAMESPACE_BASE)
                .to_string(),
            room: f["room"]
                .as_str()
                .filter(|r| room_name_ok(r))
                .map(String::from),
            engine: f["engine_url"]
                .as_str()
                .or(cfg["memory_engine"].as_str())
                .and_then(loopback_base),
        }
    }
}

// ---------------------------------------------------------------------------------------------- Proteus shared-tools organ (FOLD1)
#[derive(Debug, Clone)]
pub struct OrganScriptedTool {
    pub name: &'static str,
    pub organ: &'static str,
    pub write: bool,
    pub help: &'static str,
}
#[derive(Debug, Clone)]
pub enum OrganErr {
    Refused(String),
    Failed(String),
}
/// The organ surface is read class and least-privilege: it runs as `child.proteus`, so lead-only ops are neither listed nor runnable.
pub fn organ_catalog() -> Vec<OrganScriptedTool> {
    vec![
        OrganScriptedTool { name: "scripted_tools.list", organ: "scripted_tools", write: false, help: "scripted_tools.list: the allowlisted PURE ScriptedTools ops this organ may run (open permission only; no live reads, no writes)" },
        OrganScriptedTool { name: "scripted_tools.run", organ: "scripted_tools", write: false, help: "scripted_tools.run NAME JSON: run one open pure ScriptedTools op (stats, delta, judgecal, armplan, knobs, srsknobs, srs_due) on a snapshot argument" },
    ]
}
pub fn organ_owns(tool: &str) -> bool {
    organ_catalog().iter().any(|v| v.name == tool)
}
pub fn open_names() -> Vec<&'static str> {
    ops::catalog()
        .iter()
        .filter(|s| s.perm == Perm::Open)
        .map(|s| s.name)
        .collect()
}
pub fn organ_call(tool: &str, args: &[String]) -> Result<String, OrganErr> {
    match tool {
        "scripted_tools.list" => Ok(open_names().join(", ")),
        "scripted_tools.run" => {
            let name = args
                .first()
                .ok_or_else(|| OrganErr::Refused("need NAME".into()))?;
            let text = args
                .get(1)
                .ok_or_else(|| OrganErr::Refused("need JSON args".into()))?;
            let a: Value = serde_json::from_str(text)
                .map_err(|e| OrganErr::Refused(format!("args are not JSON: {e}")))?;
            match ops::run(name, &a, &Caller::child("proteus")) {
                Ok(r) => {
                    Ok(json!({"op": r.op, "result": r.result, "receipt": r.receipt}).to_string())
                }
                Err(e @ OpErr::TooLarge(_)) => {
                    Err(OrganErr::Failed(format!("{}: {}", e.code(), e.detail())))
                }
                Err(e) => Err(OrganErr::Refused(format!("{}: {}", e.code(), e.detail()))),
            }
        }
        other => Err(OrganErr::Refused(format!(
            "{other} is not a scripted_tools tool"
        ))),
    }
}

// ---------------------------------------------------------------------------------------------- jailed fixture reader (CLI)
/// Read a snapshot fixture that lives INSIDE `root`: relative path only, no `..`, no symlink, canonical path must stay under root, size-capped.
pub fn read_in_root(root: &Path, rel: &str) -> Result<String, String> {
    if rel.is_empty()
        || rel.contains('\0')
        || Path::new(rel).is_absolute()
        || Path::new(rel)
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err("fixture path must be relative and stay inside --root".into());
    }
    let mut root_cursor = std::path::PathBuf::new();
    for comp in root.components() {
        root_cursor.push(comp.as_os_str());
        let rm = std::fs::symlink_metadata(&root_cursor).map_err(|e| format!("root: {e}"))?;
        if rm.file_type().is_symlink()
            && !crate::augmemdb::is_macos_system_root_symlink(&root_cursor)
        {
            return Err("--root must not traverse symlink directories".into());
        }
    }
    let root_md = std::fs::symlink_metadata(root).map_err(|e| format!("root: {e}"))?;
    if root_md.file_type().is_symlink() || !root_md.is_dir() {
        return Err("--root must be a real non-symlink directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root)
            .map_err(|e| format!("root open: {e}"))?;
    }
    let croot = root.canonicalize().map_err(|e| format!("root: {e}"))?;
    let mut cursor = croot.clone();
    for comp in Path::new(rel).components() {
        if let Component::Normal(part) = comp {
            cursor.push(part);
            let cmd = std::fs::symlink_metadata(&cursor).map_err(|e| format!("{rel}: {e}"))?;
            if cmd.file_type().is_symlink() {
                return Err("fixture path must not traverse symlinks".into());
            }
        }
    }
    let p = cursor;
    let md = std::fs::symlink_metadata(&p).map_err(|e| format!("{rel}: {e}"))?;
    if md.file_type().is_symlink() || !md.is_file() {
        return Err("fixture must be a regular file (symlinks are refused)".into());
    }
    let canon = p.canonicalize().map_err(|e| e.to_string())?;
    if !canon.starts_with(&croot) {
        return Err("fixture resolves outside --root".into());
    }
    use std::io::Read;
    let cap = ops::MAX_ARGS_BYTES as u64;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(&canon).map_err(|e| e.to_string())?;
    let fmd = file.metadata().map_err(|e| e.to_string())?;
    if !fmd.file_type().is_file() {
        return Err("fixture must be a regular file".into());
    }
    if fmd.len() > cap {
        return Err(format!(
            "fixture is {} bytes; cap {}",
            fmd.len(),
            ops::MAX_ARGS_BYTES
        ));
    }
    let mut text = String::new();
    file.take(cap.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() as u64 > cap {
        return Err(format!("fixture grew past cap {}", ops::MAX_ARGS_BYTES));
    }
    Ok(text)
}

// ---------------------------------------------------------------------------------------------- doctor: known-answer vectors
type Check = fn(&Value) -> bool;
fn near(v: &Value, x: f64, tol: f64) -> bool {
    v.as_f64().map_or(false, |y| (y - x).abs() <= tol)
}
pub fn vectors() -> Vec<(&'static str, Value, Check)> {
    let tsv = "s1\ti1\t1\tA\ns1\ti2\t0\tA\ns1\ti3\t4\tA\ns1\ti4\t2\tA\n";
    let ranks_b = "s1\ti1\t2\tB\ns1\ti2\t3\tB\ns1\ti3\t1\tB\ns1\ti4\t2\tB\n";
    let knobs = "title_weight          3.000  [0.00..10.00]  Guessed\n    reference weight\nbm25_k1               1.200  [0.00..3.00]  MeasuredOnce\n    k1\n";
    let doc = "a b c d e f g h i j";
    vec![
        ("stats", json!({"tsv": tsv, "k": 3}), |r| {
            r["arms"][0]["n"] == 4
                && near(&r["arms"][0]["hit_at_k"], 0.5, 1e-9)
                && near(&r["arms"][0]["mrr"], 0.4375, 1e-9)
                && r["arms"][0]["misses"] == 1
                && r["arms"][0]["histogram"][3]["n"] == 1
        }),
        (
            "delta",
            json!({"a": tsv.to_string(), "b": ranks_b, "k": 3}),
            |r| {
                r["pairs"] == 4
                    && r["gained_hit_at_k"] == 2
                    && r["lost_hit_at_k"] == 0
                    && r["improved"] == 2
                    && r["worsened"] == 1
                    && near(&r["delta_hit_at_k_pp"], 50.0, 1e-9)
            },
        ),
        (
            "judgecal",
            json!({"pairs": [[0.0, 0], [0.0, 0], [1.0, 1], [1.0, 1]], "bins": 2}),
            |r| {
                near(&r["ece"], 0.0, 1e-9)
                    && near(&r["auc"], 1.0, 1e-9)
                    && r["verdict"] == "underpowered"
            },
        ),
        (
            "armplan",
            json!({"n_items": 1000, "discordant_rate": 0.2}),
            |r| near(&r["mde_pp"], 3.962, 0.01) && near(&r["z_alpha"], 1.959964, 1e-4),
        ),
        (
            "reach",
            json!({"documents": [{"id": 1, "content": doc}], "truncate_tokens": 4}),
            |r| {
                r["tokens_total"] == 10
                    && r["tokens_reachable"] == 4
                    && r["documents_truncated"] == 1
            },
        ),
        ("knobs", json!({"text": knobs}), |r| {
            r["n"] == 2
                && r["by_provenance"]["guessed"] == 1
                && near(&r["guessed_share"], 0.5, 1e-9)
        }),
        (
            "srsknobs",
            json!({"text": "target_retention   0.90000  PinnedIdentity\n    r\n"}),
            |r| r["n"] == 1 && r["pinned_identity"][0] == "target_retention",
        ),
        (
            "slatecensus",
            json!({"queries": [{"hits": ["episodic", "semantic"]}, {"hits": ["event"]}], "k": 6}),
            |r| {
                r["rows_emitted"] == 3
                    && r["rows_emitted_fast"] == 2
                    && r["questions_with_every_slot_fast"] == 1
            },
        ),
        (
            "srs_due",
            json!({"nodes": [{"id": "n1", "stability": 1.0, "last_review_unix": 0}], "now_unix": 86400}),
            |r| r["due_count"] == 1 && near(&r["due"][0]["retrievability"], 0.9, 1e-6),
        ),
        (
            "mirror",
            json!({"items": [{"id": 1, "text": "the quick brown fox"}, {"id": 2, "text": "The  quick brown FOX"}, {"id": 3, "text": "something else entirely here"}]}),
            |r| r["groups"] == 1 && r["group_list"][0]["kind"] == "exact",
        ),
        (
            "debug.autopsy",
            json!({"artifact": {"kind": "task", "id": "t1", "state": {"status": "failed"}, "deltas": [{"seq": 1, "field": "status", "from": "running", "to": "failed", "cause": "timeout"}]}}),
            |r| r["primary_cause"] == "terminal_failure",
        ),
        (
            "debug.watch",
            json!({"watch": {"event": "verdict"}, "events": [{"seq": 1, "kind": "verdict"}, {"seq": 2, "kind": "other"}]}),
            |r| r["fired"] == true && r["wake"]["next_after"] == 1,
        ),
        (
            "debug.diff_era",
            json!({"a": {"era": "e1", "store": {"n": 1}}, "b": {"era": "e2", "store": {"n": 3}}}),
            |r| r["era_changed"] == true && r["differences"]["store"] == 1,
        ),
        (
            "debug.replay",
            json!({"task_id": "t", "fixture": {"snapshot": true, "task_id": "t", "events": [{"seq": 1, "kind": "call", "name": "x", "args_sha": "a"}, {"seq": 2, "kind": "result", "ok": false}, {"seq": 3, "kind": "call", "name": "x", "args_sha": "a"}, {"seq": 4, "kind": "result", "ok": false}, {"seq": 5, "kind": "call", "name": "x", "args_sha": "a"}, {"seq": 6, "kind": "result", "ok": false}]}}),
            |r| r["verdict"] == "stuck_signature" && r["executed"] == 0,
        ),
        (
            "debug.diagnose",
            json!({"signals": [{"kind": "repeated_failure", "seq": 6}], "armed_by": "stuck_detector"}),
            |r| r["top_cause"] == "repeated_failure",
        ),
    ]
}
pub fn doctor() -> Value {
    let who = Caller::lead();
    let rows: Vec<Value> = vectors()
        .into_iter()
        .map(|(op, args, chk)| match ops::run(op, &args, &who) {
            Ok(r) => json!({"op": op, "ok": chk(&r.result), "detail": if chk(&r.result) { "known answer reproduced".to_string() } else { "WRONG ANSWER".to_string() }}),
            Err(e) => json!({"op": op, "ok": false, "detail": format!("{}: {}", e.code(), e.detail())}),
        })
        .collect();
    let covered: std::collections::BTreeSet<&str> =
        rows.iter().filter_map(|r| r["op"].as_str()).collect();
    let uncovered: Vec<&str> = ops::names()
        .into_iter()
        .filter(|n| !covered.contains(n))
        .collect();
    json!({"schema": "augmem.scripted-tool-doctor/1", "version": ops::VERSION, "all_ok": rows.iter().all(|r| r["ok"] == true) && uncovered.is_empty(), "vectors": rows, "ops_without_vector": uncovered})
}

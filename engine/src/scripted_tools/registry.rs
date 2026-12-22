//! One catalog over both registries: the 15 snapshot ops (st_ops, with their permissions and 42 tests) and the scripted-tools tools
//! (falsify, autopsy, paired_delta, ab_ci, mde, calibrated_verdict, forge_suggest). This backs `scripted_tools_run` across both pure
//! registries); the two keep their own allowlists, so the v2 tests that pin the 15-op catalog still hold as written.
use crate::scripted_tools::st_ops::{
    self as ops, canon, sha_hex, Caller, OpErr, OpRun, MAX_ARGS_BYTES, MAX_OUT_BYTES,
    SCHEMA_RECEIPT,
};
use crate::scripted_tools::tools::{Ctx, Registry, ToolError};
use serde_json::{json, Value};

pub const STATS_VERSION: &str = "scripted-tools/1";

pub(crate) fn canonical_op_name(name: &str) -> &str {
    match name {
        "wave_hardener" => "wave_guard",
        _ => name,
    }
}

fn stats_family(name: &str) -> &'static str {
    match canonical_op_name(name) {
        "falsify" | "autopsy" | "paired_delta" | "ab_ci" | "mde" => "stats",
        "calibrated_verdict" => "judge",
        "wave_guard" => "safety",
        _ => "curation",
    }
}

pub fn names() -> Vec<String> {
    let mut v: Vec<String> = ops::names().into_iter().map(String::from).collect();
    v.extend(Registry::standard().names().into_iter().map(String::from));
    v
}

/// Input field names of a schema, required ones marked with `*` ("tsv, ranks, k, arm" / "n*, sd*, alpha").
fn inputs_of(schema: &Value) -> String {
    let req: Vec<&str> = schema["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    schema["properties"]
        .as_object()
        .map(|p| {
            p.keys()
                .map(|k| {
                    if req.contains(&k.as_str()) {
                        format!("{k}*")
                    } else {
                        k.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

/// Compact listing: name, about, permission, family, input fields (`*` = required), and which registry runs it.
pub fn list() -> Value {
    let mut rows: Vec<Value> = ops::catalog().iter().map(|s| json!({"name": s.name, "about": s.about, "permission": s.perm.as_str(), "family": s.family, "inputs": inputs_of(&(s.schema)()), "registry": "snapshot"})).collect();
    let reg = Registry::standard();
    for n in reg.names() {
        let v = reg.get(n).unwrap();
        rows.push(json!({"name": n, "about": v.about(), "permission": "open", "family": stats_family(n), "inputs": inputs_of(&v.schema()), "registry": "tools"}));
    }
    Value::Array(rows)
}

/// Full description with schemas.
pub fn describe() -> Value {
    let mut rows: Vec<Value> = ops::describe().as_array().cloned().unwrap_or_default();
    let reg = Registry::standard();
    for n in reg.names() {
        let v = reg.get(n).unwrap();
        rows.push(json!({"name": n, "about": v.about(), "permission": "open", "family": stats_family(n), "origin": "Augmentation AI", "pure": true, "schema": v.schema()}));
    }
    Value::Array(rows)
}

pub fn schema(name: &str) -> Option<Value> {
    if let Some(s) = ops::spec(name) {
        return Some((s.schema)());
    }
    Registry::standard().get(name).map(|v| v.schema())
}

fn from_tool_err(e: ToolError) -> OpErr {
    match e {
        ToolError::Schema(v) => OpErr::Schema(v.join("; ")),
        ToolError::Input(s) | ToolError::Io(s) => OpErr::Input(s),
        ToolError::Jail(s) => OpErr::Denied(format!("jail: {s}")),
    }
}

/// Run one tool from either registry. Same order as `st_ops::run`: allowlist, live refusal, size cap, schema, compute, output cap, receipt.
/// `ctx` carries the jail root for `a_path`/`b_path` inputs of the scripted-tools tools (the snapshot ops take inline data only).
pub fn run(name: &str, args: &Value, who: &Caller, ctx: &Ctx) -> Result<OpRun, OpErr> {
    if ops::spec(name).is_some() {
        return ops::run(name, args, who);
    }
    let name = canonical_op_name(name);
    let reg = Registry::standard();
    let tool = reg.get(name).ok_or_else(|| {
        OpErr::Unknown(format!(
            "`{}` is not a scripted tool (run `augmem tools list` or MCP `scripted_tools_list`)",
            crate::scripted_tools::st_ops::clip(name, 60)
        ))
    })?;
    if args.get("live").and_then(Value::as_bool) == Some(true) {
        return Err(OpErr::Live);
    }
    let args_c = canon(args);
    if args_c.len() > MAX_ARGS_BYTES {
        return Err(OpErr::TooLarge(format!(
            "args are {} bytes; cap {}",
            args_c.len(),
            MAX_ARGS_BYTES
        )));
    }
    let result = tool.run(args, ctx).map_err(from_tool_err)?;
    let out_c = canon(&result);
    if out_c.len() > MAX_OUT_BYTES {
        return Err(OpErr::TooLarge(format!(
            "{} produced {} bytes; cap {} (outputs are bounded, never dumped)",
            name,
            out_c.len(),
            MAX_OUT_BYTES
        )));
    }
    let mut receipt = json!({
        "schema": SCHEMA_RECEIPT, "op": name, "version": STATS_VERSION, "permission": "open", "caller": who.actor(),
        "args_sha256": sha_hex(args_c.as_bytes()), "output_sha256": sha_hex(out_c.as_bytes()),
        "bytes_in": args_c.len(), "bytes_out": out_c.len(), "pure": true, "live": false
    });
    let reads = ctx.reads.lock().map(|r| r.clone()).unwrap_or_default();
    if !reads.is_empty() {
        receipt["inputs_read"] = Value::Array(reads);
    }
    Ok(OpRun {
        op: name.into(),
        result,
        receipt,
    })
}

/// A one-word verdict for the tools that have one (the plugin saves it with the finding); None for pure measurements.
pub fn verdict_of(op: &str, r: &Value) -> Option<String> {
    let s = |v: &Value| v.as_str().map(String::from);
    match canonical_op_name(op) {
        "falsify" | "judgecal" | "calibrated_verdict" | "debug.replay" | "wave_guard" => {
            s(&r["verdict"])
        }
        "debug.autopsy" => s(&r["primary_cause"]),
        "debug.diagnose" => s(&r["top_cause"]),
        "paired_delta" => Some(
            if r["significant_0_05"] == json!(true) {
                "significant"
            } else {
                "not_significant"
            }
            .into(),
        ),
        "ab_ci" => Some(
            if r["excludes_zero"] == json!(true) {
                "excludes_zero"
            } else {
                "spans_zero"
            }
            .into(),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn lead() -> Caller {
        Caller::lead()
    }
    #[test]
    fn one_catalog_lists_every_tool_once() {
        let n = names();
        assert_eq!(n.len(), 23, "{n:?}");
        let set: std::collections::BTreeSet<&String> = n.iter().collect();
        assert_eq!(set.len(), n.len());
        for want in [
            "stats",
            "falsify",
            "autopsy",
            "debug.autopsy",
            "paired_delta",
            "ab_ci",
            "mde",
            "calibrated_verdict",
            "forge_suggest",
            "wave_guard",
            "judgecal",
        ] {
            assert!(n.iter().any(|x| x == want), "{want}");
        }
        assert_eq!(list().as_array().unwrap().len(), 23);
        assert_eq!(describe().as_array().unwrap().len(), 23);
        assert!(names().iter().all(|n| schema(n).is_some()));
    }
    #[test]
    fn stats_tools_get_a_receipt_a_finding_and_a_refusal_path_like_the_snapshot_ops() {
        let ctx = Ctx::new(&[]);
        let a: String = (0..10)
            .map(|i| format!("s1\t{i}\t{}\tA\n", [1, 0, 3, 0, 9, 0, 2, 0, 0, 5][i]))
            .collect();
        let b: String = (0..10)
            .map(|i| format!("s1\t{i}\t{}\tB\n", [1, 2, 3, 4, 9, 0, 2, 0, 6, 5][i]))
            .collect();
        let r = run("falsify", &json!({"a_text": a, "b_text": b}), &lead(), &ctx).unwrap();
        assert_eq!(r.result["verdict"], "KEEP");
        assert_eq!(
            (
                r.receipt["pure"].clone(),
                r.receipt["live"].clone(),
                r.receipt["caller"].clone()
            ),
            (json!(true), json!(false), json!("lead"))
        );
        assert_eq!(
            r.receipt["output_sha256"],
            json!(sha_hex(canon(&r.result).as_bytes()))
        );
        let f = crate::scripted_tools::st_finding::make_finding(
            &r,
            &lead(),
            &crate::scripted_tools::st_finding::Lineage::default(),
        );
        assert!(
            f["summary"]
                .as_str()
                .unwrap()
                .starts_with("falsify: KEEP delta 30"),
            "{}",
            f["summary"]
        );
        assert_eq!(verdict_of("falsify", &r.result).as_deref(), Some("KEEP"));
        // refusals use the same codes
        assert_eq!(
            run(
                "falsify",
                &json!({"a_text": "x", "bogus": 1}),
                &lead(),
                &ctx
            )
            .err()
            .unwrap()
            .code(),
            "schema"
        );
        assert_eq!(
            run("falsify", &json!({"live": true}), &lead(), &ctx)
                .err()
                .unwrap()
                .exit(),
            75
        );
        assert_eq!(
            run("nope", &json!({}), &lead(), &ctx).err().unwrap().code(),
            "unknown_op"
        );
        assert_eq!(
            run(
                "falsify",
                &json!({"a_text": "s\ti\tA\t1\n", "b_text": "s\ti\t1\tB\n"}),
                &lead(),
                &ctx
            )
            .err()
            .unwrap()
            .code(),
            "input"
        );
    }
    #[test]
    fn path_inputs_stay_in_the_root_and_the_receipt_binds_the_file_content() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("scripted_tools-reg-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let t = "s\ta\t1\tA\ns\tb\t0\tA\ns\tc\t3\tA\n";
        std::fs::write(root.join("a.tsv"), t).unwrap();
        std::fs::write(
            root.join("b.tsv"),
            t.replace('A', "B").replace("\t0\t", "\t2\t"),
        )
        .unwrap();
        std::fs::write(root.join(".env"), t).unwrap();
        let ctx = Ctx::new(&[root.clone()]);
        let r = run(
            "paired_delta",
            &json!({"a_path": "a.tsv", "b_path": "b.tsv"}),
            &lead(),
            &ctx,
        )
        .unwrap();
        assert_eq!(r.result["gained"], 1);
        let reads = r.receipt["inputs_read"].as_array().unwrap();
        assert_eq!(reads.len(), 2);
        assert_eq!(reads[0]["sha256"], json!(sha_hex(t.as_bytes())));
        for bad in ["../x.tsv", "/etc/passwd", ".env"] {
            let e = run(
                "paired_delta",
                &json!({"a_path": bad, "b_path": "b.tsv"}),
                &lead(),
                &Ctx::new(&[root.clone()]),
            )
            .err()
            .unwrap_or_else(|| panic!("{bad} must be refused"));
            assert!(
                matches!(e.code(), "denied" | "input"),
                "{bad}: {}",
                e.to_json()
            );
        }
        assert_eq!(
            run(
                "paired_delta",
                &json!({"a_path": "a.tsv", "b_path": "b.tsv"}),
                &lead(),
                &Ctx::new(&[])
            )
            .err()
            .unwrap()
            .code(),
            "denied",
            "no root, no file reads"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

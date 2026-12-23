//! `scripted_tools list | describe | schema NAME | doctor | run NAME [ARGS.json|-] | usage DIR`.
//! JSON on stdin, one JSON line on stdout. Exit 0 ok, 2 refused (schema/input/denied/too_large/unknown), 75 for `live`, 1 usage.
use crate::scripted_tools::registry;
use crate::scripted_tools::st_finding as fnd;
use crate::scripted_tools::st_ops::{Caller, OpErr, MAX_ARGS_BYTES};
use crate::scripted_tools::st_usage::{observe, Observed, Outcome};
use crate::scripted_tools::tools::Ctx;
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;

pub const HELP: &str = "usage: augmem tools list | describe | schema NAME | doctor | usage DIR | run NAME [ARGS.json|-] [--root DIR] [--caller lead|child] [--finding] [--usage-dir DIR]\n\
\n\
  list       every tool: name, about, permission, family\n\
  describe   every tool with its full schema\n\
  schema     one tool's input schema (JSON)\n\
  doctor     replay the known-answer vectors (15 snapshot ops + 114 saved parity fixtures); exit 2 if any is wrong\n\
  run        run one tool: JSON args on stdin (or a file inside --root); prints {ok,op,result,receipt} (+ finding with --finding)\n\
             the receipt carries args_sha256 and output_sha256 (and the sha256 of any input file read)\n\
  usage      counts per tool and outcome from DIR/scripted-tools-usage.jsonl (written by `run --usage-dir DIR`; no arguments or results are logged)\n\
  Pure: no network, no clock, no environment, no model. Input files (a_path/b_path) are read only inside --root.\n";

fn opt(a: &[String], k: &str) -> Option<String> {
    a.iter()
        .position(|x| x == k)
        .and_then(|i| a.get(i + 1))
        .cloned()
}
fn flag(a: &[String], k: &str) -> bool {
    a.iter().any(|x| x == k)
}
/// Positional arguments: everything that is not a flag or a flag's value.
fn positionals(a: &[String]) -> Vec<&String> {
    let with_value = ["--root", "--caller", "--usage-dir"];
    let mut out = vec![];
    let mut skip = false;
    for x in a {
        if skip {
            skip = false;
        } else if with_value.contains(&x.as_str()) {
            skip = true;
        } else if !x.starts_with("--") {
            out.push(x);
        }
    }
    out
}

fn load(src: &str, ctx: &Ctx) -> Result<Value, String> {
    let text = if src == "-" {
        let mut s = String::new();
        std::io::stdin()
            .take(MAX_ARGS_BYTES as u64 + 1)
            .read_to_string(&mut s)
            .map_err(|e| e.to_string())?;
        if s.len() > MAX_ARGS_BYTES {
            return Err("stdin exceeds the args cap".into());
        }
        s
    } else {
        ctx.read_text(src).map_err(|e| e.detail())?
    };
    serde_json::from_str(&text).map_err(|e| format!("args are not JSON: {e}"))
}

pub fn usage_summary(dir: &str) -> Value {
    const MAX_USAGE_LOG_BYTES: u64 = 32 * 1024 * 1024;
    let dir_path = PathBuf::from(dir);
    let path = dir_path.join("scripted-tools-usage.jsonl");
    let text = (|| -> Option<String> {
        let mut cursor = PathBuf::new();
        for comp in dir_path.components() {
            cursor.push(comp.as_os_str());
            let cm = std::fs::symlink_metadata(&cursor).ok()?;
            if cm.file_type().is_symlink()
                && !crate::augmemdb::is_macos_system_root_symlink(&cursor)
            {
                return None;
            }
        }
        let dir_meta = std::fs::symlink_metadata(&dir_path).ok()?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&dir_path)
                .ok()?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = opts.open(&path).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.file_type().is_file() || meta.len() > MAX_USAGE_LOG_BYTES {
            return None;
        }
        let mut s = String::new();
        file.take(MAX_USAGE_LOG_BYTES.saturating_add(1))
            .read_to_string(&mut s)
            .ok()?;
        if s.len() as u64 > MAX_USAGE_LOG_BYTES {
            return None;
        }
        Some(s)
    })()
    .unwrap_or_default();
    let mut by: std::collections::BTreeMap<String, std::collections::BTreeMap<String, u64>> =
        Default::default();
    let (mut total, mut first, mut last) = (0u64, u64::MAX, 0u64);
    for l in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(l) else {
            continue;
        };
        let Some(obj) = v.as_object() else {
            continue;
        };
        let Some(at) = obj.get("at_unix_ms").and_then(Value::as_u64) else {
            continue;
        };
        let Some(op) = obj
            .get("op")
            .or_else(|| obj.get("tool"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(outcome) = obj
            .get("outcome")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                obj.get("ok")
                    .and_then(Value::as_bool)
                    .map(|ok| if ok { "ok" } else { "error" })
            })
        else {
            continue;
        };
        total += 1;
        first = first.min(at);
        last = last.max(at);
        *by.entry(op.into())
            .or_default()
            .entry(outcome.into())
            .or_default() += 1;
    }
    json!({"calls": total, "first_at_unix_ms": if total == 0 { Value::Null } else { json!(first) }, "last_at_unix_ms": if total == 0 { Value::Null } else { json!(last) }, "by_tool": by})
}

pub fn main_with(argv: &[String]) -> i32 {
    let a = argv.get(1..).unwrap_or(&[]);
    let pos = positionals(a);
    let Some(cmd) = pos.first().map(|s| s.as_str()) else {
        print!("{HELP}");
        return if flag(a, "--help") || flag(a, "-h") {
            0
        } else {
            1
        };
    };
    if flag(a, "--help") || flag(a, "-h") || cmd == "help" {
        print!("{HELP}");
        return 0;
    }
    match cmd {
        "list" => {
            println!("{}", registry::list());
            0
        }
        "describe" => {
            println!("{}", registry::describe());
            0
        }
        "schema" => match pos.get(1).and_then(|n| registry::schema(n)) {
            Some(s) => {
                println!("{s}");
                0
            }
            None => {
                println!(
                    "{}",
                    OpErr::Unknown(format!(
                        "no such tool: {}",
                        pos.get(1).map(|s| s.as_str()).unwrap_or("")
                    ))
                    .to_json()
                );
                2
            }
        },
        "doctor" => {
            let snap = crate::scripted_tools::st_wire::doctor();
            let stats = crate::scripted_tools::tools::doctor::doctor_embedded();
            let ok = snap["all_ok"] == json!(true) && stats["all_parity_ok"] == json!(true);
            println!(
                "{}",
                json!({"schema": "scripted_tools.doctor/1", "all_ok": ok, "snapshot_ops": snap, "tools": stats})
            );
            if ok {
                0
            } else {
                2
            }
        }
        "usage" => {
            println!(
                "{}",
                usage_summary(pos.get(1).map(|s| s.as_str()).unwrap_or("."))
            );
            0
        }
        "run" => {
            let Some(name) = pos.get(1).map(|s| s.to_string()) else {
                eprint!("{HELP}");
                return 1;
            };
            let root = opt(a, "--root").map(PathBuf::from);
            let ctx = Ctx::new(&root.clone().map(|r| vec![r]).unwrap_or_default());
            let who = if opt(a, "--caller").as_deref() == Some("child") {
                Caller::child("cli")
            } else {
                Caller::lead()
            };
            let args = match load(pos.get(2).map(|s| s.as_str()).unwrap_or("-"), &ctx) {
                Ok(v) => v,
                Err(e) => {
                    println!("{}", OpErr::Input(e).to_json());
                    return 2;
                }
            };
            let want_finding = flag(a, "--finding");
            let call = || registry::run(&name, &args, &who, &ctx);
            // usage telemetry only when the caller names a folder; it never holds arguments, results or error text
            let result: Result<crate::scripted_tools::st_ops::OpRun, OpErr> =
                match opt(a, "--usage-dir") {
                    Some(dir) => {
                        let mut slot: Option<Result<crate::scripted_tools::st_ops::OpRun, OpErr>> =
                            None;
                        let _ = observe(&PathBuf::from(dir), "cli", &who, &name, || {
                            let r = call();
                            let outcome = match &r {
                                Ok(_) => Outcome::Ok,
                                Err(OpErr::Denied(_)) => Outcome::Denied,
                                Err(_) => Outcome::Rejected,
                            };
                            let executed = r.is_ok();
                            slot = Some(r);
                            Observed {
                                result: Ok::<(), String>(()),
                                outcome,
                                executed,
                            }
                        });
                        slot.unwrap_or_else(|| Err(OpErr::Input("not run".into())))
                    }
                    None => call(),
                };
            match result {
                Ok(r) => {
                    let mut out =
                        json!({"ok": true, "op": r.op, "result": r.result, "receipt": r.receipt});
                    if want_finding {
                        let mut f = fnd::make_finding(&r, &who, &fnd::Lineage::default());
                        f["verdict"] = registry::verdict_of(&r.op, &r.result)
                            .map(Value::String)
                            .unwrap_or(Value::Null);
                        out["finding"] = f;
                    }
                    println!("{out}");
                    0
                }
                Err(e) => {
                    println!("{}", e.to_json());
                    e.exit()
                }
            }
        }
        _ => {
            eprint!("{HELP}");
            1
        }
    }
}

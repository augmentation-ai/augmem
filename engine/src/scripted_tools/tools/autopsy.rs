//! `autopsy`: per-set ANSWER-BEARING delta table from two `grade` stdout reports. Port of engine `augmem autopsy`.
//! Parse rule (identical to the oracle): a line starting `--- ` sets the current set name (text up to the next space);
//! a line containing `ANSWER-BEARING` with a `(` followed later by `%` yields the number between them for the current set.
//! The oracle prints an empty table when it parsed nothing (a misread input is silent); this port errors instead.
use crate::scripted_tools::tools::tool::*;
use serde_json::{json, Value};
use std::collections::HashMap;

pub struct Autopsy;

pub fn parse_report(raw: &str) -> Vec<(String, f64)> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("--- ") {
            if let Some(name) = rest.split(' ').next() {
                cur = Some(name.to_string());
            }
        } else if line.contains("ANSWER-BEARING") {
            if let Some(set) = &cur {
                if let Some(open) = line.find('(') {
                    if let Some(close) = line[open..].find('%') {
                        if let Ok(v) = line[open + 1..open + close].trim().parse::<f64>() {
                            if v.is_finite() {
                                out.push((set.clone(), v));
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

impl ScriptedTool for Autopsy {
    fn name(&self) -> &'static str {
        "autopsy"
    }
    fn about(&self) -> &'static str {
        "Per-set ANSWER-BEARING delta table (and MEAN row) from two grade stdout reports."
    }
    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "a_path": {"type": "string", "minLength": 1, "maxLength": 4096},
                "a_text": {"type": "string"},
                "b_path": {"type": "string", "minLength": 1, "maxLength": 4096},
                "b_text": {"type": "string"},
                "a_label": {"type": "string", "maxLength": 4096},
                "b_label": {"type": "string", "maxLength": 4096},
                "strict": {"type": "boolean"}
            }
        })
    }
    fn oracle(&self) -> OracleInfo {
        OracleInfo {
            kind: "engine-binary",
            reference: "augmem autopsy",
        }
    }
    fn compute(&self, args: &Value, ctx: &Ctx) -> Result<Value, ToolError> {
        let strict = arg_bool(args, "strict", true);
        let a_label = arg_str(args, "a_label")
            .or(arg_str(args, "a_path"))
            .unwrap_or("a_text")
            .to_string();
        let b_label = arg_str(args, "b_label")
            .or(arg_str(args, "b_path"))
            .unwrap_or("b_text")
            .to_string();
        let a = parse_report(&ctx.text_input(args, "a")?);
        let b = parse_report(&ctx.text_input(args, "b")?);
        if strict && ctx.guards.on(Guard::Pairing) {
            if a.is_empty() || b.is_empty() {
                return Err(ToolError::Input(format!(
                    "no '--- <set>' + 'ANSWER-BEARING ... (NN.N% ...)' rows parsed from {} (a: {} rows, b: {} rows): wrong file or wrong format",
                    if a.is_empty() { "a" } else { "b" },
                    a.len(),
                    b.len()
                )));
            }
        }
        let bmap: HashMap<String, f64> = b.iter().cloned().collect();
        let mut report = format!("AUTOPSY: {} vs {}\n", a_label, b_label);
        report += &format!(
            "  {:<40} {:>6} {:>6} {:>8}\n",
            "set", "base", "arm", "delta"
        );
        let (mut ta, mut tb, mut n) = (0.0, 0.0, 0.0);
        let mut rows = vec![];
        let mut unmatched = vec![];
        for (set, av) in &a {
            if let Some(bv) = bmap.get(set) {
                let delta = bv - av;
                if !av.is_finite() || !bv.is_finite() || !delta.is_finite() {
                    return Err(ToolError::Input(format!(
                        "non-finite score or delta in autopsy set `{set}`"
                    )));
                }
                report += &format!("  {:<40} {:6.1} {:6.1} {:+7.1}pp\n", set, av, bv, delta);
                rows.push(json!({"set": set, "base": av, "arm": bv, "delta_pp": delta}));
                ta += av;
                tb += bv;
                n += 1.0;
            } else {
                unmatched.push(json!(set));
            }
        }
        let mut mean = Value::Null;
        if n > 0.0 {
            let ma = ta / n;
            let mb = tb / n;
            let md = (tb - ta) / n;
            if !ma.is_finite() || !mb.is_finite() || !md.is_finite() {
                return Err(ToolError::Input(
                    "autopsy mean overflows finite f64 range for given inputs".into(),
                ));
            }
            report += &format!("  {:<40} {:6.1} {:6.1} {:+7.1}pp\n", "MEAN", ma, mb, md);
            mean = json!({"base": ma, "arm": mb, "delta_pp": md});
        } else if strict && ctx.guards.on(Guard::Pairing) {
            return Err(ToolError::Input(
                "no set names in common between a and b".into(),
            ));
        }
        Ok(
            json!({"ok": true, "tool": "autopsy", "rows": rows, "mean": mean, "unmatched_in_b": unmatched, "report": report}),
        )
    }
}

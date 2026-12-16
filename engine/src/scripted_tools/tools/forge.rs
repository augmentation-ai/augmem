//! `tools forge-suggest`: reads a JSONL of repeated commands and lists computations repeated >= N times
//! (the "three times you're late" rule). Suggestion only; nothing is built.
//! Input line forms (any mix): {"cmd":"..."} | {"command":"..."} | {"text":"..."} | {"argv":["a","b"]} | a bare JSON string.
//! Non-JSON lines are treated as plain command text (shell-history excerpt). Normalisation, so repeats match:
//! lowercase, numbers -> N, hex/long ids -> H, quoted strings -> S, absolute paths -> P, whitespace collapsed.
//! Trivial one-token commands (ls, cd, pwd, ...) are ignored.
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn command_of(line: &str) -> Option<String> {
    let t = line.trim();
    if t.is_empty() {
        return None;
    }
    match serde_json::from_str::<Value>(t) {
        Ok(Value::String(s)) => Some(s),
        Ok(Value::Object(o)) => {
            for k in ["cmd", "command", "text", "msg", "content"] {
                if let Some(s) = o.get(k).and_then(Value::as_str) {
                    return Some(s.to_string());
                }
            }
            o.get("argv").and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
        }
        Ok(_) => None,
        Err(_) => Some(t.to_string()),
    }
}

pub fn normalise(cmd: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = cmd.to_lowercase().chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] != c {
                j += 1;
            }
            out.push('S');
            i = (j + 1).min(chars.len());
        } else if c == '/' && (i == 0 || chars[i - 1].is_whitespace()) {
            let mut j = i;
            while j < chars.len() && !chars[j].is_whitespace() {
                j += 1;
            }
            out.push('P');
            i = j;
        } else if c.is_ascii_digit() && (i == 0 || !chars[i - 1].is_alphabetic()) {
            let mut j = i;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '.') {
                j += 1;
            }
            let tok: String = chars[i..j].iter().collect();
            out.push(
                if tok.len() >= 8 && tok.chars().any(|x| x.is_ascii_alphabetic()) {
                    'H'
                } else {
                    'N'
                },
            );
            i = j;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

const TRIVIAL: &[&str] = &[
    "ls",
    "cd",
    "pwd",
    "clear",
    "exit",
    "cat",
    "echo",
    "date",
    "git status",
    "history",
];

pub fn suggest(text: &str, min: usize) -> Value {
    let mut groups: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();
    let mut total = 0usize;
    for l in text.lines() {
        if let Some(c) = command_of(l) {
            let n = normalise(&c);
            if n.split(' ').count() < 2 || TRIVIAL.contains(&n.as_str()) {
                continue;
            }
            total += 1;
            let e = groups.entry(n).or_insert((0, vec![]));
            e.0 += 1;
            if e.1.len() < 3 {
                e.1.push(c.chars().take(160).collect());
            }
        }
    }
    let mut cands: Vec<Value> = groups
        .into_iter()
        .filter(|(_, (n, _))| *n >= min)
        .map(|(k, (n, ex))| {
            json!({"shape": k, "count": n, "examples": ex,
                   "rule": if n >= 3 { "3+ repeats: you are late, make it a tool" } else { "2 repeats: it is a tool candidate" }})
        })
        .collect();
    cands.sort_by(|a, b| {
        b["count"]
            .as_u64()
            .cmp(&a["count"].as_u64())
            .then(a["shape"].as_str().cmp(&b["shape"].as_str()))
    });
    json!({"ok": true, "lines_considered": total, "min_repeats": min, "candidates": cands, "auto_build": false})
}

pub fn render(r: &Value) -> String {
    let mut s = format!("FORGE-SUGGEST: {} command lines, repeat threshold {} (suggestions only; nothing is built)\n", r["lines_considered"], r["min_repeats"]);
    let c = r["candidates"].as_array().cloned().unwrap_or_default();
    if c.is_empty() {
        s += "  no computation repeated that often\n";
    }
    for x in c {
        s += &format!(
            "  x{:<3} {}\n        e.g. {}\n",
            x["count"],
            x["shape"].as_str().unwrap_or(""),
            x["examples"][0].as_str().unwrap_or("")
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalises_numbers_and_paths() {
        assert_eq!(
            normalise("python3 stats.py --seed 17 /tmp/x.tsv"),
            "python3 stats.py --seed N P"
        );
    }
    #[test]
    fn three_repeats_flagged_two_not() {
        let t = "{\"cmd\":\"python3 mcnemar.py --a 1 --b 2\"}\n{\"cmd\":\"python3 mcnemar.py --a 7 --b 9\"}\n{\"command\":\"python3 mcnemar.py --a 3 --b 4\"}\nrg foo bar\nrg foo baz\nls\nls\nls\n";
        let r = suggest(t, 3);
        assert_eq!(r["candidates"].as_array().unwrap().len(), 1);
        assert_eq!(r["candidates"][0]["count"], 3);
    }
}

// ---------------------------------------------------------------------------------------------- tool wrapper (scripted_tools-rs)
use crate::scripted_tools::tools::tool::{arg_u64, Ctx, OracleInfo, ScriptedTool, ToolError};

/// `forge_suggest`: which command shapes were repeated >= min times (the "three times you are late" rule). Suggestion only.
pub struct ForgeSuggest;
impl ScriptedTool for ForgeSuggest {
    fn name(&self) -> &'static str {
        "forge_suggest"
    }
    fn about(&self) -> &'static str {
        "Lists computations repeated >= min times in a JSONL/shell-history excerpt (numbers, paths, ids normalised): candidates for a new tool. Suggestion only."
    }
    fn schema(&self) -> Value {
        json!({"type": "object", "required": ["text"], "additionalProperties": false, "properties": {
            "text": {"type": "string", "minLength": 1, "maxLength": 1000000}, "min": {"type": "integer", "minimum": 2, "maximum": 1000}}})
    }
    fn oracle(&self) -> OracleInfo {
        OracleInfo {
            kind: "scripted-tools-source",
            reference: "scripted-tools forge.rs (VERB1), unit tests ported",
        }
    }
    fn compute(&self, args: &Value, _ctx: &Ctx) -> Result<Value, ToolError> {
        let mut r = suggest(
            args["text"].as_str().unwrap_or(""),
            arg_u64(args, "min", 3) as usize,
        );
        r["tool"] = json!("forge_suggest");
        let mut c = r["candidates"].as_array().cloned().unwrap_or_default();
        c.truncate(20); // bounded output
        r["candidates"] = Value::Array(c);
        Ok(r)
    }
}

//! `falsify`: paired A/B falsifier. Port of the engine `augmem falsify` tool (main.rs ~1630-1735).
//! Same math: answer-bearing := 0<rank<=k, per-item diff b-a, delta = mean, 10k-resample bootstrap with the oracle's
//! xorshift64 (seed 0x9E3779B97F4A7C15, shifts 13/7/17, index = next % n), CI = sorted[499], sorted[9749],
//! family guard (fd < -0.01), KEEP := lo>0 && delta_pp>=min_delta_pp && no guard violation.
//!
//! FINDING (oracle): the oracle iterates a Rust HashMap, so the order of the per-item diffs fed to the bootstrap changes
//! from process to process; on larger inputs the CI endpoints wobble by a grid step between runs. This port uses the
//! canonical (set,item) sorted order, so it is deterministic. Parity is therefore exact where the oracle is stable and
//! "inside the oracle's observed run-to-run range" where it is not (see vectors + doctor).
use crate::scripted_tools::tools::outcomes::{pair, parse_outcomes};
use crate::scripted_tools::tools::rng::{Mt19937, XorShift64, FALSIFY_SEED};
use crate::scripted_tools::tools::tool::*;
use serde_json::{json, Value};

pub struct Falsify;

pub const B: usize = 10_000;

impl ScriptedTool for Falsify {
    fn name(&self) -> &'static str {
        "falsify"
    }
    fn about(&self) -> &'static str {
        "Paired answer-bearing delta + 10k bootstrap CI + family guards + KEEP/DROP verdict from two outcome TSVs (set,item,rank,arm)."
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
                "k": {"type": "integer", "minimum": 1, "maximum": 100000},
                "min_delta_pp": {"type": "number"},
                "guard_families": {"type": "array", "maxItems": 64, "items": {"type": "string", "minLength": 1, "maxLength": 200}},
                "strict": {"type": "boolean"},
                "control": {"type": "string", "enum": ["swap_labels"]},
                "control_seed": {"type": "integer", "minimum": 0}
            }
        })
    }
    fn oracle(&self) -> OracleInfo {
        OracleInfo {
            kind: "engine-binary",
            reference: "augmem falsify",
        }
    }
    fn compute(&self, args: &Value, ctx: &Ctx) -> Result<Value, ToolError> {
        let k = arg_u64(args, "k", 6);
        let min_delta = arg_f64(args, "min_delta_pp", 0.5);
        let strict = arg_bool(args, "strict", true);
        let a = parse_outcomes(&ctx.text_input(args, "a")?, "a", &ctx.guards)?;
        let b = parse_outcomes(&ctx.text_input(args, "b")?, "b", &ctx.guards)?;
        if strict && ctx.guards.on(Guard::Pairing) {
            if a.duplicates > 0 || b.duplicates > 0 {
                return Err(ToolError::Input(format!(
                    "duplicate (set,item) keys (a: {}, b: {}); pass strict:false to keep last-wins like the oracle",
                    a.duplicates, b.duplicates
                )));
            }
        }
        let (keys, mut ah, mut bh, only_a, only_b) =
            pair(&a, &b, k, ctx.guards.on(Guard::KeyPairing));
        if strict && ctx.guards.on(Guard::Pairing) && (only_a > 0 || only_b > 0) {
            return Err(ToolError::Input(format!(
                "unpaired items: {} only in a, {} only in b; pass strict:false to score the intersection like the oracle",
                only_a, only_b
            )));
        }
        if keys.is_empty() {
            return Err(ToolError::Input("no paired items between a and b".into()));
        }
        // shuffled-label negative control: seeded per-item swap of the two arm labels. Null delta ~ 0.
        let mut control = Value::Null;
        if ctx.guards.on(Guard::Control) {
            if let Some(c) = arg_str(args, "control") {
                let seed = arg_u64(args, "control_seed", 20261001);
                let mut r = Mt19937::from_python_seed(seed);
                for i in 0..ah.len() {
                    if r.random() < 0.5 {
                        std::mem::swap(&mut ah[i], &mut bh[i]);
                    }
                }
                control = json!({"kind": c, "seed": seed});
            }
        }
        let diffs: Vec<f64> = ah
            .iter()
            .zip(bh.iter())
            .map(|(x, y)| (*y as i32 - *x as i32) as f64)
            .collect();
        let n = diffs.len();
        let delta = diffs.iter().sum::<f64>() / n as f64;
        let mut rng = XorShift64::new(FALSIFY_SEED);
        let mut means: Vec<f64> = Vec::with_capacity(B);
        for _ in 0..B {
            let mut s = 0f64;
            for _ in 0..n {
                s += diffs[(rng.next() as usize) % n];
            }
            means.push(s / n as f64);
        }
        means.sort_by(|x, y| x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal));
        let lo = means[499];
        let hi = means[9749];
        let mut guard_violation = String::new();
        let mut fams_seen: Vec<Value> = vec![];
        if let Some(fams) = args.get("guard_families").and_then(Value::as_array) {
            for fam in fams.iter().filter_map(Value::as_str) {
                let idx: Vec<usize> = (0..n).filter(|i| keys[*i].0.contains(fam)).collect();
                if idx.is_empty() {
                    fams_seen.push(json!({"family": fam, "n": 0}));
                    continue;
                }
                let fd: f64 = idx.iter().map(|i| diffs[*i]).sum::<f64>() / idx.len() as f64;
                fams_seen.push(json!({"family": fam, "n": idx.len(), "delta_pp": fd * 100.0}));
                if fd < -0.01 {
                    guard_violation = format!("family {} regressed {:.2}pp", fam, fd * 100.0);
                }
            }
        }
        let keep = lo > 0.0 && delta * 100.0 >= min_delta && guard_violation.is_empty();
        let mut report = format!("FALSIFY (paired, n={})\n", n);
        report += &format!("  answer-bearing delta  {:+.2}pp\n", delta * 100.0);
        report += &format!(
            "  bootstrap 95% CI     [{:+.2}pp, {:+.2}pp]\n",
            lo * 100.0,
            hi * 100.0
        );
        if !guard_violation.is_empty() {
            report += &format!("  GUARD VIOLATION: {}\n", guard_violation);
        }
        report += &format!("  VERDICT: {}\n", if keep { "KEEP" } else { "DROP" });
        Ok(json!({
            "ok": true,
            "tool": "falsify",
            "n": n,
            "k": k,
            "delta_pp": delta * 100.0,
            "ci_lo_pp": lo * 100.0,
            "ci_hi_pp": hi * 100.0,
            "guard_violation": if guard_violation.is_empty() { Value::Null } else { json!(guard_violation) },
            "families": fams_seen,
            "verdict": if keep { "KEEP" } else { "DROP" },
            "unpaired": {"only_a": only_a, "only_b": only_b},
            "duplicates": {"a": a.duplicates, "b": b.duplicates},
            "control": control,
            "report": report
        }))
    }
}

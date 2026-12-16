//! `ab_ci`: bootstrap CI for two arms measured over seeds (INT2 / E7 style).
//! paired (default): resample seed indices with replacement, mean of (b-a) per resample.
//! unpaired: resample a and b independently. B resamples, CPython `random.Random(seed).choices` index rule
//! (floor(random()*n)), interval = sorted[int(0.025 B)], sorted[int(0.975 B)] (percentile 95%).
use crate::scripted_tools::tools::rng::Mt19937;
use crate::scripted_tools::tools::tool::*;
use serde_json::{json, Value};

pub struct AbCi;

fn mean(v: &[f64]) -> f64 {
    let mut s = 0.0;
    for x in v {
        s += *x;
    }
    s / v.len() as f64
}

impl ScriptedTool for AbCi {
    fn name(&self) -> &'static str {
        "ab_ci"
    }
    fn about(&self) -> &'static str {
        "Seeded percentile bootstrap CI (B resamples) for the difference of two arms measured over seeds; paired or unpaired."
    }
    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "required": ["a", "b"],
            "additionalProperties": false,
            "properties": {
                "a": {"type": "array", "minItems": 2, "maxItems": 100000, "items": {"type": "number"}},
                "b": {"type": "array", "minItems": 2, "maxItems": 100000, "items": {"type": "number"}},
                "paired": {"type": "boolean"},
                "B": {"type": "integer", "minimum": 100, "maximum": 200000},
                "seed": {"type": "integer", "minimum": 0}
            }
        })
    }
    fn oracle(&self) -> OracleInfo {
        OracleInfo {
            kind: "python-reference",
            reference: "scripts/gen_vectors.py ab_ci (random.Random(seed).choices, B=10000)",
        }
    }
    fn compute(&self, args: &Value, ctx: &Ctx) -> Result<Value, ToolError> {
        let nums = |k: &str| -> Result<Vec<f64>, ToolError> {
            args[k]
                .as_array()
                .ok_or_else(|| ToolError::Input(format!("{} must be an array", k)))?
                .iter()
                .map(|x| {
                    x.as_f64()
                        .ok_or_else(|| ToolError::Input(format!("{} has a non-number", k)))
                })
                .collect()
        };
        let a = nums("a")?;
        let b = nums("b")?;
        let paired = arg_bool(args, "paired", true);
        let bn = arg_u64(args, "B", 10_000) as usize;
        let seed = arg_u64(args, "seed", 20261001);
        if ctx.guards.on(Guard::Range) {
            if !(100..=200_000).contains(&bn) {
                return Err(ToolError::Input("B out of range 100..200000".into()));
            }
            if a.len() < 2 || b.len() < 2 {
                return Err(ToolError::Input("need at least 2 values per arm".into()));
            }
        }
        if paired && ctx.guards.on(Guard::Pairing) && a.len() != b.len() {
            return Err(ToolError::Input(format!(
                "paired bootstrap needs equal-length arms, got {} and {}",
                a.len(),
                b.len()
            )));
        }
        let mut rng = Mt19937::from_python_seed(seed);
        let mut vals: Vec<f64> = Vec::with_capacity(bn);
        let (delta, sd) = if paired {
            let n = a.len().min(b.len());
            let d: Vec<f64> = (0..n).map(|i| b[i] - a[i]).collect();
            for _ in 0..bn {
                let mut s = 0.0;
                for _ in 0..n {
                    s += d[rng.choice_index(n)];
                }
                vals.push(s / n as f64);
            }
            let m = mean(&d);
            let mut ss = 0.0;
            for x in &d {
                ss += (x - m) * (x - m);
            }
            (m, (ss / (n as f64 - 1.0)).sqrt())
        } else {
            let (na, nb) = (a.len(), b.len());
            for _ in 0..bn {
                let mut sa = 0.0;
                for _ in 0..na {
                    sa += a[rng.choice_index(na)];
                }
                let mut sb = 0.0;
                for _ in 0..nb {
                    sb += b[rng.choice_index(nb)];
                }
                vals.push(sb / nb as f64 - sa / na as f64);
            }
            (mean(&b) - mean(&a), f64::NAN)
        };
        vals.sort_by(|x, y| x.partial_cmp(y).unwrap_or(std::cmp::Ordering::Equal));
        let lo = vals[(0.025 * bn as f64) as usize];
        let hi = vals[(0.975 * bn as f64) as usize];
        Ok(json!({
            "ok": true,
            "tool": "ab_ci",
            "paired": paired,
            "n_a": a.len(),
            "n_b": b.len(),
            "B": bn,
            "seed": seed,
            "mean_a": mean(&a),
            "mean_b": mean(&b),
            "delta": delta,
            "sd_diff": if sd.is_nan() { Value::Null } else { json!(sd) },
            "ci_lo": lo,
            "ci_hi": hi,
            "excludes_zero": lo > 0.0 || hi < 0.0
        }))
    }
}

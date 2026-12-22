//! `mde`: minimum detectable effect from n, SD, alpha, power:  MDE = (z_{1-alpha/2} + z_{power}) * sd / sqrt(n)
//! (one-sided: z_{1-alpha}). With `effect` given, also the n needed to detect it: ceil(((z_a + z_b) * sd / effect)^2).
use crate::scripted_tools::tools::stats::norm_inv_cdf;
use crate::scripted_tools::tools::tool::*;
use serde_json::{json, Value};

pub struct Mde;

impl ScriptedTool for Mde {
    fn name(&self) -> &'static str {
        "mde"
    }
    fn about(&self) -> &'static str {
        "Minimum detectable effect from n, SD, alpha, power (normal approximation); optionally the n required for a target effect."
    }
    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "required": ["n", "sd"],
            "additionalProperties": false,
            "properties": {
                "n": {"type": "integer", "minimum": 2, "maximum": 1000000000},
                "sd": {"type": "number", "minimum": 0},
                "alpha": {"type": "number", "minimum": 0.000001, "maximum": 0.5},
                "power": {"type": "number", "minimum": 0.5, "maximum": 0.999999},
                "two_sided": {"type": "boolean"},
                "effect": {"type": "number", "minimum": 0}
            }
        })
    }
    fn oracle(&self) -> OracleInfo {
        OracleInfo {
            kind: "python-reference",
            reference: "scripts/gen_vectors.py mde (statistics.NormalDist().inv_cdf)",
        }
    }
    fn compute(&self, args: &Value, ctx: &Ctx) -> Result<Value, ToolError> {
        let n = arg_u64(args, "n", 0);
        let sd = arg_f64(args, "sd", f64::NAN);
        let alpha = arg_f64(args, "alpha", 0.05);
        let power = arg_f64(args, "power", 0.8);
        let two = arg_bool(args, "two_sided", true);
        if ctx.guards.on(Guard::Range) {
            if n < 2 {
                return Err(ToolError::Input("n must be >= 2".into()));
            }
            if !(sd.is_finite() && sd >= 0.0) {
                return Err(ToolError::Input("sd must be finite and >= 0".into()));
            }
            if !(alpha > 0.0 && alpha < 0.5) || !(power >= 0.5 && power < 1.0) {
                return Err(ToolError::Input(
                    "alpha must be in (0,0.5), power in [0.5,1)".into(),
                ));
            }
        }
        let za = norm_inv_cdf(if two { 1.0 - alpha / 2.0 } else { 1.0 - alpha });
        let zb = norm_inv_cdf(power);
        let mde = (za + zb) * sd / (n as f64).sqrt();
        if !mde.is_finite() {
            return Err(ToolError::Input(
                "mde overflows finite range for given inputs".into(),
            ));
        }
        let mut o = json!({
            "ok": true, "tool": "mde", "n": n, "sd": sd, "alpha": alpha, "power": power, "two_sided": two,
            "z_alpha": za, "z_power": zb, "mde": mde
        });
        if let Some(e) = args.get("effect").and_then(Value::as_f64) {
            if (!e.is_finite() || e <= 0.0) && ctx.guards.on(Guard::Range) {
                return Err(ToolError::Input("effect must be finite and > 0".into()));
            }
            let req = ((za + zb) * sd / e).powi(2).ceil();
            if !req.is_finite() || req < 0.0 || req > u64::MAX as f64 {
                return Err(ToolError::Input(
                    "n_required overflows integer range for given effect".into(),
                ));
            }
            o["effect"] = json!(e);
            o["n_required"] = json!(req as u64);
        }
        Ok(o)
    }
}

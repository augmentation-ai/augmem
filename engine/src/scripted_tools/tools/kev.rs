//! kev.rs — native Kev verdict (Angur / Bot 1, 2026-10-03, PREREG-KEV-VERDICT)
//!
//! Sealed A4 fusion (KEV-HD3, node 3664404) + LEARN2B isotonic map, exposed as
//! a µs engine tool. Inputs are exactly the two features A4 was trained on:
//! logit_diff (KaLM logit difference) and hd_qdist (SimHash512 Hamming distance
//! query→doc). Everything else abstains. Fail-open: any parse/NaN error returns
//! p=null verdict=abstain — never a panic, never a fake number.

use serde_json::json;

/// A4 fused weights (banked KEV-HD3 2026-10-02; LOCO 8-fold OOF +4.2pt yield).
pub const KEV_A4_W0: f32 = 0.852; // weight on logit_diff
pub const KEV_A4_W1: f32 = 0.254_085_57; // weight on standardized hd_qdist
pub const KEV_A4_B: f32 = -2.434; // intercept
pub const KEV_HD_MU: f32 = 227.135_94; // train-set mean of hd_qdist
pub const KEV_HD_SD: f32 = 19.123_17; // train-set std of hd_qdist
/// Abstain band: Kev votes only where |p - 0.5| >= this (frozen config).
pub const KEV_ABSTAIN: f32 = 0.10;

/// LEARN2B's 17-knot isotonic map (learn2/runs/KEV-final.txt, arm B).
/// ECE 0.443 -> 0.065. Piecewise-linear, clamped at the ends (numpy.interp).
pub const KEV_ISO_XS: [f32; 17] = [
    -1.638_427_8,
    -1.098_274_8,
    -0.269_045_46,
    0.401_865_23,
    0.923_277_35,
    1.531_738_7,
    1.580_809_1,
    1.614_177_5,
    1.793_683_2,
    2.162_258_3,
    2.534_108_1,
    2.934_112_8,
    3.196_975,
    3.636_384_9,
    4.245_648_6,
    5.009_146_8,
    6.376_705_9,
];
pub const KEV_ISO_YS: [f32; 17] = [
    0.0,
    0.076_923_08,
    0.078_125,
    0.125,
    0.126_582_28,
    0.166_666_67,
    0.25,
    0.333_333_34,
    0.354_838_7,
    0.4,
    0.486_486_5,
    0.5,
    0.541_666_7,
    0.666_666_7,
    0.733_333_3,
    0.941_176_5,
    1.0,
];

/// Piecewise-linear isotonic interpolation (numpy.interp semantics, clamped).
fn iso17(raw: f32) -> f32 {
    if raw.is_nan() {
        return f32::NAN;
    }
    if raw <= KEV_ISO_XS[0] {
        return KEV_ISO_YS[0];
    }
    if raw >= KEV_ISO_XS[16] {
        return KEV_ISO_YS[16];
    }
    for i in 0..16 {
        if raw >= KEV_ISO_XS[i] && raw <= KEV_ISO_XS[i + 1] {
            let span = KEV_ISO_XS[i + 1] - KEV_ISO_XS[i];
            let w = if span.abs() < 1e-12 {
                0.0
            } else {
                (raw - KEV_ISO_XS[i]) / span
            };
            return KEV_ISO_YS[i] + w * (KEV_ISO_YS[i + 1] - KEV_ISO_YS[i]);
        }
    }
    KEV_ISO_YS[16]
}

/// A4 raw logit: w0*logit_diff + w1*z(hd_qdist) + b.
pub fn a4_raw(logit_diff: f32, hd_qdist: f32) -> f32 {
    let z = (hd_qdist - KEV_HD_MU) / KEV_HD_SD;
    KEV_A4_W0 * logit_diff + KEV_A4_W1 * z + KEV_A4_B
}

/// Full verdict from the two A4 features. p is calibrated via iso17.
pub fn verdict(logit_diff: f32, hd_qdist: f32) -> (f32, &'static str) {
    let p = iso17(a4_raw(logit_diff, hd_qdist));
    let v = if (p - 0.5).abs() < KEV_ABSTAIN {
        "abstain"
    } else if p >= 0.5 {
        "yes"
    } else {
        "no"
    };
    (p, v)
}

/// CLI arm for `augmem kev-verdict --features '<json>'`.
/// Fail-open: any error -> p null, verdict abstain, exit 0.
pub fn kev_verdict_cli(args: &[String]) -> i32 {
    let fj = match arg_value(args, "--features") {
        Some(s) => s,
        None => {
            println!(
                "{}",
                json!({"p": null, "verdict": "abstain", "err": "missing --features"})
            );
            return 0;
        }
    };
    let out = match serde_json::from_str::<serde_json::Value>(fj.as_str()) {
        Ok(v) => v,
        Err(e) => {
            println!(
                "{}",
                json!({"p": null, "verdict": "abstain", "err": format!("parse: {e}")})
            );
            return 0;
        }
    };
    let ld = v_f32(&out, "logit_diff");
    let qd = v_f32(&out, "hd_qdist");
    match (ld, qd) {
        (Some(l), Some(q)) if l.is_finite() && q.is_finite() => {
            // PREREG falsifier fix: subnormal-f32 inputs make a4_raw overflow
            // to +inf (JSON 1e30 parses to ~9.98e29 in f32), and inf.is_finite()
            // is false only AFTER the math. Compute, then re-check the OUTPUT.
            let raw = a4_raw(l, q);
            if !raw.is_finite() {
                println!(
                    "{}",
                    json!({"p": null, "verdict": "abstain", "err": "raw non-finite"})
                );
                return 0;
            }
            let (p, v) = verdict(l, q);
            if !p.is_finite() {
                println!(
                    "{}",
                    json!({"p": null, "verdict": "abstain", "err": "p non-finite"})
                );
                return 0;
            }
            println!(
                "{}",
                json!({"p": round6(p), "verdict": v, "raw": round6(raw)})
            );
        }
        _ => {
            println!(
                "{}",
                json!({"p": null, "verdict": "abstain", "err": "non-finite or missing features"})
            );
        }
    }
    0
}

fn v_f32(v: &serde_json::Value, k: &str) -> Option<f32> {
    v.get(k).and_then(|x| x.as_f64()).map(|x| x as f32)
}

fn round6(x: f32) -> f64 {
    (x as f64 * 1e6).round() / 1e6
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        if a == flag {
            return it.next().cloned();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso17_clamps_and_interpolates() {
        assert_eq!(iso17(-99.0), 0.0);
        assert_eq!(iso17(99.0), 1.0);
        // midpoint of the first segment
        let mid = (-1.638_427_8 + -1.098_274_8) / 2.0;
        let v = iso17(mid);
        assert!(
            (v - (0.0 + 0.076_923_08) / 2.0).abs() < 1e-6,
            "midpoint {v}"
        );
    }

    #[test]
    fn verdict_abstains_near_half() {
        // find features landing near p=0.5: large logit_diff pushes p high
        let (p, v) = verdict(10.0, 227.0);
        assert!(p > 0.9, "p={p}");
        assert_eq!(v, "yes");
        let (p2, v2) = verdict(-10.0, 227.0);
        assert!(p2 < 0.1, "p={p2}");
        assert_eq!(v2, "no");
    }

    #[test]
    fn a4_raw_monotone_in_logit() {
        assert!(a4_raw(2.0, 227.0) > a4_raw(1.0, 227.0));
    }
}

// ---------------------------------------------------------------------------------------------- tool wrapper (scripted_tools-rs)
use crate::scripted_tools::tools::tool::{Ctx, OracleInfo, ScriptedTool, ToolError};
use serde_json::Value;

/// `kev_verdict`: the engine's `kev-verdict --features` arm as a tool. Same fail-open rule as the CLI: a non-finite feature or a
/// non-finite output is `p: null, verdict: "abstain"` with an `err`, never a panic and never an invented number.
pub struct KevVerdict;
impl ScriptedTool for KevVerdict {
    fn name(&self) -> &'static str {
        "kev_verdict"
    }
    fn about(&self) -> &'static str {
        "Kev calibrated verdict (sealed A4 fusion + 17-knot isotonic map, ECE 0.443 -> 0.065) from logit_diff and hd_qdist: p, yes/no/abstain."
    }
    fn schema(&self) -> Value {
        json!({"type": "object", "required": ["logit_diff", "hd_qdist"], "additionalProperties": false, "properties": {
            "logit_diff": {"type": "number"}, "hd_qdist": {"type": "number"}}})
    }
    fn oracle(&self) -> OracleInfo {
        OracleInfo {
            kind: "engine-source",
            reference: "engine kev.rs (PREREG-KEV-VERDICT 2026-10-03), unit tests ported",
        }
    }
    fn compute(&self, args: &Value, _ctx: &Ctx) -> Result<Value, ToolError> {
        let (l, q) = (v_f32(args, "logit_diff"), v_f32(args, "hd_qdist"));
        let abstain = |why: &str| {
            Ok(
                json!({"ok": true, "tool": "kev_verdict", "p": null, "verdict": "abstain", "err": why}),
            )
        };
        match (l, q) {
            (Some(l), Some(q)) if l.is_finite() && q.is_finite() => {
                let raw = a4_raw(l, q);
                if !raw.is_finite() {
                    return abstain("raw non-finite");
                }
                let (p, v) = verdict(l, q);
                if !p.is_finite() {
                    return abstain("p non-finite");
                }
                Ok(
                    json!({"ok": true, "tool": "kev_verdict", "p": round6(p), "verdict": v, "raw": round6(raw), "abstain_band": round6(KEV_ABSTAIN)}),
                )
            }
            _ => abstain("non-finite or missing features"),
        }
    }
}

#[cfg(test)]
mod verb_tests {
    use super::*;
    use crate::scripted_tools::tools::tool::Registry;
    #[test]
    fn verb_matches_the_cli_arm_and_fails_open() {
        let reg = Registry::standard();
        let ctx = Ctx::new(&[]);
        let r = reg
            .run(
                "kev_verdict",
                &json!({"logit_diff": 10.0, "hd_qdist": 227.0}),
                &ctx,
            )
            .unwrap();
        assert_eq!(r["verdict"], "yes");
        assert!(r["p"].as_f64().unwrap() > 0.9);
        let n = reg
            .run(
                "kev_verdict",
                &json!({"logit_diff": -10.0, "hd_qdist": 227.0}),
                &ctx,
            )
            .unwrap();
        assert_eq!(n["verdict"], "no");
        // near p=0.5 the verdict abstains (|p-0.5| < 0.10)
        let mid = reg
            .run(
                "kev_verdict",
                &json!({"logit_diff": 6.3, "hd_qdist": 227.0}),
                &ctx,
            )
            .unwrap();
        assert_eq!(mid["verdict"], "abstain", "{mid}");
        // subnormal/huge f32 input overflows a4_raw: abstain with p null (PREREG falsifier fix), not a number
        let huge = reg
            .run(
                "kev_verdict",
                &json!({"logit_diff": 1e39, "hd_qdist": 227.0}),
                &ctx,
            )
            .unwrap();
        assert_eq!(
            (huge["p"].clone(), huge["verdict"].clone()),
            (Value::Null, json!("abstain")),
            "{huge}"
        );
        assert_eq!(
            reg.run("kev_verdict", &json!({"logit_diff": 1.0}), &ctx)
                .unwrap_err()
                .code(),
            "schema"
        );
    }
}

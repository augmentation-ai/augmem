//! `paired_delta`: hit@k flips between two arms over the same items, with the exact two-sided McNemar p.
//! Reads the same outcome TSVs as falsify (set,item,rank,arm); answer-bearing := 0<rank<=k.
//! Output counts: gained (b hit, a miss), lost (a hit, b miss), both, neither; delta_pp; mcnemar_exact_p.
use crate::scripted_tools::tools::outcomes::{pair, parse_outcomes};
use crate::scripted_tools::tools::stats::mcnemar_exact_p;
use crate::scripted_tools::tools::tool::*;
use serde_json::{json, Value};

pub struct PairedDelta;

impl ScriptedTool for PairedDelta {
    fn name(&self) -> &'static str {
        "paired_delta"
    }
    fn about(&self) -> &'static str {
        "hit@k flips (gained/lost/both/neither) between two outcome TSVs with the exact two-sided McNemar p-value."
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
                "strict": {"type": "boolean"}
            }
        })
    }
    fn oracle(&self) -> OracleInfo {
        OracleInfo {
            kind: "python-reference",
            reference: "scripts/gen_vectors.py paired_delta (independent: scipy-free exact binomial via math.comb)",
        }
    }
    fn compute(&self, args: &Value, ctx: &Ctx) -> Result<Value, ToolError> {
        let k = arg_u64(args, "k", 6);
        let strict = arg_bool(args, "strict", true);
        let a = parse_outcomes(&ctx.text_input(args, "a")?, "a", &ctx.guards)?;
        let b = parse_outcomes(&ctx.text_input(args, "b")?, "b", &ctx.guards)?;
        if strict && ctx.guards.on(Guard::Pairing) && (a.duplicates > 0 || b.duplicates > 0) {
            return Err(ToolError::Input(format!(
                "duplicate (set,item) keys (a: {}, b: {})",
                a.duplicates, b.duplicates
            )));
        }
        let (_keys, ah, bh, only_a, only_b) = pair(&a, &b, k, ctx.guards.on(Guard::KeyPairing));
        if strict && ctx.guards.on(Guard::Pairing) && (only_a > 0 || only_b > 0) {
            return Err(ToolError::Input(format!(
                "unpaired items: {} only in a, {} only in b",
                only_a, only_b
            )));
        }
        let n = ah.len();
        if n == 0 {
            return Err(ToolError::Input("no paired items between a and b".into()));
        }
        let (mut gained, mut lost, mut both, mut neither) = (0u64, 0u64, 0u64, 0u64);
        for i in 0..n {
            match (ah[i], bh[i]) {
                (false, true) => gained += 1,
                (true, false) => lost += 1,
                (true, true) => both += 1,
                (false, false) => neither += 1,
            }
        }
        let hit_a = both + lost;
        let hit_b = both + gained;
        let p = mcnemar_exact_p(gained, lost);
        Ok(json!({
            "ok": true,
            "tool": "paired_delta",
            "n": n,
            "k": k,
            "hit_a": hit_a,
            "hit_b": hit_b,
            "rate_a_pp": hit_a as f64 / n as f64 * 100.0,
            "rate_b_pp": hit_b as f64 / n as f64 * 100.0,
            "delta_pp": (hit_b as f64 - hit_a as f64) / n as f64 * 100.0,
            "gained": gained,
            "lost": lost,
            "both": both,
            "neither": neither,
            "discordant": gained + lost,
            "mcnemar_exact_p": p,
            "significant_0_05": p < 0.05,
            "unpaired": {"only_a": only_a, "only_b": only_b}
        }))
    }
}

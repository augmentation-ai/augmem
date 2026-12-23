//! ScriptedTools contract: the allowlisted PURE (read-only) ScriptedTools op registry. std + serde_json + sha2 only.
//!
//! Every op has a schema (hx::schema subset, `additionalProperties:false`), a permission (`Open` or `LeadOnly`, the latter where
//! the op reads sensitive state), and returns a bounded result plus a receipt (args/output sha256, sizes, caller role). Ops take
//! their data as ARGUMENTS (inline text/JSON snapshot fixtures); none opens a file, a socket, the clock or the environment, and
//! `live:true` is refused (exit 75, same as `augmem scripted_tools --live`). The five scripted-tools tools (falsify, autopsy [grade-report
//! delta], paired_delta, ab_ci, mde) are NOT re-implemented here; `debug.autopsy` below is the ARTIFACT autopsy and is a
//! different thing from the grade-report `autopsy`.
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const VERSION: &str = "scripted_tools-ops/1";
pub const SCHEMA_RECEIPT: &str = "augmem.scripted-tool-receipt/1";
pub const MAX_ARGS_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_OUT_BYTES: usize = 24_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Perm {
    Open,
    LeadOnly,
}
impl Perm {
    pub fn as_str(self) -> &'static str {
        match self {
            Perm::Open => "open",
            Perm::LeadOnly => "lead_only",
        }
    }
}

/// Who is calling. The lead is any caller whose profile has neither `_child` nor `_routine` (same rule as control_tools/core_block).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub lead: bool,
    pub child: Option<String>,
}
fn valid_id(i: &str) -> bool {
    !i.is_empty()
        && i.len() <= 56
        && i.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
impl Caller {
    pub fn lead() -> Caller {
        Caller {
            lead: true,
            child: None,
        }
    }
    pub fn child(id: &str) -> Caller {
        Caller {
            lead: false,
            child: Some(if valid_id(id) {
                id.to_string()
            } else {
                "unknown".into()
            }),
        }
    }
    pub fn from_cfg(cfg: &Value) -> Caller {
        if cfg.get("_child").is_some() {
            return Caller::child(cfg["_child"]["id"].as_str().unwrap_or("unknown"));
        }
        if cfg.get("_routine").is_some() {
            return Caller::child("routine");
        }
        Caller::lead()
    }
    pub fn role(&self) -> &'static str {
        if self.lead {
            "lead"
        } else {
            "child"
        }
    }
    /// Room identity: `lead` or `child.<id>` (a model cannot choose it).
    pub fn actor(&self) -> String {
        match &self.child {
            Some(c) => format!("child.{c}"),
            None => "lead".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum OpErr {
    Unknown(String),
    Denied(String),
    Schema(String),
    Input(String),
    TooLarge(String),
    Live,
}
impl OpErr {
    pub fn code(&self) -> &'static str {
        match self {
            OpErr::Unknown(_) => "unknown_op",
            OpErr::Denied(_) => "denied",
            OpErr::Schema(_) => "schema",
            OpErr::Input(_) => "input",
            OpErr::TooLarge(_) => "too_large",
            OpErr::Live => "live_refused",
        }
    }
    pub fn detail(&self) -> String {
        match self {
            OpErr::Unknown(s)
            | OpErr::Denied(s)
            | OpErr::Schema(s)
            | OpErr::Input(s)
            | OpErr::TooLarge(s) => s.clone(),
            OpErr::Live => {
                "live replay/reads are not linked: ops run on snapshot fixtures only".into()
            }
        }
    }
    pub fn to_json(&self) -> Value {
        json!({"ok": false, "error": {"code": self.code(), "detail": self.detail()}})
    }
    /// CLI exit code: 75 for `live` (same as `augmem scripted_tools --live`), 2 for every other refusal.
    pub fn exit(&self) -> i32 {
        if matches!(self, OpErr::Live) {
            75
        } else {
            2
        }
    }
}

pub struct OpSpec {
    pub name: &'static str,
    pub about: &'static str,
    pub perm: Perm,
    pub family: &'static str,
    pub origin: &'static str,
    pub schema: fn() -> Value,
}

// ---------------------------------------------------------------------------------------------- canonical JSON + hashing
const MAX_CANON_DEPTH: usize = 64;
pub fn canon(v: &Value) -> String {
    canon_depth(v, 0)
}
fn canon_depth(v: &Value, depth: usize) -> String {
    if depth > MAX_CANON_DEPTH {
        return "\"<max_depth>\"".to_string();
    }
    match v {
        Value::Object(m) => {
            let mut k: Vec<&String> = m.keys().collect();
            k.sort();
            let parts: Vec<String> = k
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        Value::String((*k).clone()),
                        canon_depth(&m[*k], depth + 1)
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!(
            "[{}]",
            a.iter()
                .map(|x| canon_depth(x, depth + 1))
                .collect::<Vec<_>>()
                .join(",")
        ),
        other => other.to_string(),
    }
}
pub fn sha_hex(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
pub fn r6(x: f64) -> f64 {
    if x.is_finite() {
        (x * 1e6).round() / 1e6
    } else {
        0.0
    }
}
pub fn clip(s: &str, n: usize) -> String {
    let mut o: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        o.push('~');
    }
    o
}

// ---------------------------------------------------------------------------------------------- schema validator (hx subset)
const MAX_VALIDATE_DEPTH: usize = 64;
pub fn validate(schema: &Value, v: &Value) -> Result<(), String> {
    check(schema, v, "args", 0)
}
fn check(s: &Value, v: &Value, p: &str, depth: usize) -> Result<(), String> {
    if depth > MAX_VALIDATE_DEPTH {
        return Err(format!(
            "{p}: max nesting depth {MAX_VALIDATE_DEPTH} exceeded"
        ));
    }
    let t = s["type"].as_str().unwrap_or("any");
    let ok = match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "integer" => v.is_i64() || v.is_u64(),
        "number" => v.is_number(),
        _ => true,
    };
    if !ok {
        return Err(format!("{p}: expected {t}"));
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array) {
        if !e.contains(v) {
            return Err(format!("{p}: not one of the allowed values"));
        }
    }
    let as_exact_i128 = |val: &Value| -> Option<i128> {
        val.as_i64()
            .map(i128::from)
            .or_else(|| val.as_u64().map(i128::from))
    };
    if let Some(mn_val) = s.get("minimum") {
        if let (Some(vi), Some(mni)) = (as_exact_i128(v), as_exact_i128(mn_val)) {
            if vi < mni {
                return Err(format!("{p}: below minimum {mni}"));
            }
        } else if let (Some(x), Some(mn)) = (v.as_f64(), mn_val.as_f64()) {
            if !x.is_finite() || !mn.is_finite() || x < mn {
                return Err(format!("{p}: below minimum {mn}"));
            }
        }
    }
    if let Some(mx_val) = s.get("maximum") {
        if let (Some(vi), Some(mxi)) = (as_exact_i128(v), as_exact_i128(mx_val)) {
            if vi > mxi {
                return Err(format!("{p}: above maximum {mxi}"));
            }
        } else if let (Some(x), Some(mx)) = (v.as_f64(), mx_val.as_f64()) {
            if !x.is_finite() || !mx.is_finite() || x > mx {
                return Err(format!("{p}: above maximum {mx}"));
            }
        }
    }
    if let Some(x) = v.as_str() {
        if let Some(mx) = s.get("maxLength").and_then(Value::as_u64) {
            if x.chars().count() as u64 > mx {
                return Err(format!("{p}: longer than {mx}"));
            }
        }
        if let Some(mn) = s.get("minLength").and_then(Value::as_u64) {
            if (x.chars().count() as u64) < mn {
                return Err(format!("{p}: shorter than {mn}"));
            }
        }
    }
    if let Some(a) = v.as_array() {
        if let Some(mx) = s.get("maxItems").and_then(Value::as_u64) {
            if a.len() as u64 > mx {
                return Err(format!("{p}: more than {mx} items"));
            }
        }
        if let Some(mn) = s.get("minItems").and_then(Value::as_u64) {
            if (a.len() as u64) < mn {
                return Err(format!("{p}: fewer than {mn} items"));
            }
        }
        if let Some(it) = s.get("items") {
            for (i, x) in a.iter().enumerate() {
                check(it, x, &format!("{p}[{i}]"), depth + 1)?;
            }
        }
    }
    if let Some(o) = v.as_object() {
        let props = s.get("properties").and_then(Value::as_object);
        if let Some(r) = s.get("required").and_then(Value::as_array) {
            for k in r.iter().filter_map(Value::as_str) {
                if !o.contains_key(k) {
                    return Err(format!("{p}: missing required field `{k}`"));
                }
            }
        }
        for (k, x) in o {
            match props.and_then(|pr| pr.get(k)) {
                Some(sub) => check(sub, x, &format!("{p}.{k}"), depth + 1)?,
                None if s["additionalProperties"] == json!(false) => {
                    return Err(format!("{p}: unknown field `{k}`"))
                }
                None => {}
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------- schema helpers
pub fn obj(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "additionalProperties": false, "required": required, "properties": props})
}
pub fn s_str(max: u64) -> Value {
    json!({"type": "string", "maxLength": max})
}
pub fn s_int(min: i64, max: i64) -> Value {
    json!({"type": "integer", "minimum": min, "maximum": max})
}
pub fn s_num(min: f64, max: f64) -> Value {
    json!({"type": "number", "minimum": min, "maximum": max})
}
pub fn s_arr(items: Value, max: u64) -> Value {
    json!({"type": "array", "items": items, "maxItems": max})
}
pub const TSV_MAX: u64 = 1_000_000;

// ---------------------------------------------------------------------------------------------- catalog
use crate::scripted_tools::st_calc as calc;
use crate::scripted_tools::st_debug as dbg;

fn sp(
    name: &'static str,
    about: &'static str,
    perm: Perm,
    family: &'static str,
    origin: &'static str,
    schema: fn() -> Value,
) -> OpSpec {
    OpSpec {
        name,
        about,
        perm,
        family,
        origin,
        schema,
    }
}

/// The allowlist. Anything not listed here is refused (`unknown_op`). Writers (`resolve`, ingest/grade, twinlink --apply) are NOT here.
pub fn catalog() -> Vec<OpSpec> {
    use Perm::{LeadOnly as L, Open as O};
    vec![
        sp("stats", "Rank histogram, hit@k and MRR per arm and set from outcome TSV rows (set,item,rank,arm).", O, "stats", "Augmentation AI", calc::sch_stats),
        sp("delta", "Item-level rank movement between two arms: improved/worsened/same, hit@k flips, top movers.", O, "stats", "Augmentation AI", calc::sch_delta),
        sp("judgecal", "Judge calibration from (probability, label) pairs: Brier, log-loss, AUC, ECE/MCE and reliability bins.", O, "engine", "Augmentation AI", calc::sch_judgecal),
        sp("armplan", "Paired-design arm plan: MDE at n or n for an effect, with Bonferroni vs one control (normal approx. of McNemar).", O, "engine", "Augmentation AI", calc::sch_armplan),
        sp("reach", "Token reachability census of supplied documents under a truncation (I4 re-measured); a census, never a retrieval score.", L, "engine", "Augmentation AI", calc::sch_reach),
        sp("knobs", "Audit a tunables table (name, value, [min..max], provenance): guessed share, out-of-range, drift vs a baseline.", O, "engine", "Augmentation AI", calc::sch_knobs),
        sp("srsknobs", "Audit the SRS parameter table (name, value, provenance, note) and compare with a baseline.", O, "engine", "Augmentation AI", calc::sch_srsknobs),
        sp("slatecensus", "Composition census of what memory type fills each emit slot (fast vs slow store); never a recall score.", L, "engine", "Augmentation AI", calc::sch_slatecensus),
        sp("srs_due", "Which nodes are due for refresh now (FSRS retrievability <= target), from supplied stability and last-review times.", O, "curation", "Augmentation AI", calc::sch_srs_due),
        sp("mirror", "Exact and near-duplicate (mirror) groups among supplied texts; candidates only, never invalidates anything.", L, "curation", "Augmentation AI", calc::sch_mirror),
        sp("debug.autopsy", "Autopsy ARTIFACT: bounded state dump + last-N deltas + a rule-based why (not the grade-report autopsy).", L, "debug", "Augmentation AI", dbg::sch_autopsy),
        sp("debug.watch", "Evaluate a watch (event match) over a snapshot event feed and return the wake payload (delta only).", L, "debug", "Augmentation AI", dbg::sch_watch),
        sp("debug.diff_era", "Compare two era snapshots (store census, knobs, code file hashes) and list what changed.", L, "debug", "Augmentation AI", dbg::sch_diff_era),
        sp("debug.replay", "Instrumented replay of a recorded task from a snapshot fixture (never live, never executes tools).", L, "debug", "Augmentation AI", dbg::sch_replay),
        sp("debug.diagnose", "Bounded diagnose loop over autopsy + stuck signals + era diff; armed by the stuck detector.", L, "debug", "Augmentation AI", dbg::sch_diagnose),
    ]
}
pub fn spec(name: &str) -> Option<OpSpec> {
    catalog().into_iter().find(|s| s.name == name)
}
pub fn names() -> Vec<&'static str> {
    catalog().iter().map(|s| s.name).collect()
}
pub fn describe() -> Value {
    Value::Array(
        catalog()
            .iter()
            .map(|s| json!({"name": s.name, "about": s.about, "permission": s.perm.as_str(), "family": s.family, "origin": s.origin, "pure": true, "schema": (s.schema)()}))
            .collect(),
    )
}

/// Compact listing for `scripted_tools_list` (name, permission, family); full schemas come from `scripted_tools_list` with a tool name.
pub fn summary() -> Value {
    Value::Array(
        catalog()
            .iter()
            .map(|s| json!({"name": s.name, "permission": s.perm.as_str(), "family": s.family}))
            .collect(),
    )
}

pub struct OpRun {
    pub op: String,
    pub result: Value,
    pub receipt: Value,
}

/// Run one allowlisted op. Order: allowlist, live refusal, permission, size cap, schema, compute, output cap, receipt.
pub fn run(name: &str, args: &Value, who: &Caller) -> Result<OpRun, OpErr> {
    let spec = spec(name).ok_or_else(|| {
        OpErr::Unknown(format!(
            "`{}` is not an allowlisted pure op (see catalog)",
            clip(name, 60)
        ))
    })?;
    if args.get("live").and_then(Value::as_bool) == Some(true) {
        return Err(OpErr::Live);
    }
    if spec.perm == Perm::LeadOnly && !who.lead {
        return Err(OpErr::Denied(format!(
            "{} reads sensitive state and is lead-only; caller is {}",
            spec.name,
            who.actor()
        )));
    }
    let args_c = canon(args);
    if args_c.len() > MAX_ARGS_BYTES {
        return Err(OpErr::TooLarge(format!(
            "args are {} bytes; cap {}",
            args_c.len(),
            MAX_ARGS_BYTES
        )));
    }
    validate(&(spec.schema)(), args).map_err(OpErr::Schema)?;
    let result = dispatch(spec.name, args)?;
    let out_c = canon(&result);
    if out_c.len() > MAX_OUT_BYTES {
        return Err(OpErr::TooLarge(format!(
            "{} produced {} bytes; cap {} (outputs are bounded, never dumped)",
            spec.name,
            out_c.len(),
            MAX_OUT_BYTES
        )));
    }
    let receipt = json!({
        "schema": SCHEMA_RECEIPT, "op": spec.name, "version": VERSION, "permission": spec.perm.as_str(), "caller": who.actor(),
        "args_sha256": sha_hex(args_c.as_bytes()), "output_sha256": sha_hex(out_c.as_bytes()),
        "bytes_in": args_c.len(), "bytes_out": out_c.len(), "pure": true, "live": false
    });
    Ok(OpRun {
        op: spec.name.into(),
        result,
        receipt,
    })
}

fn dispatch(name: &str, a: &Value) -> Result<Value, OpErr> {
    match name {
        "stats" => calc::op_stats(a),
        "delta" => calc::op_delta(a),
        "judgecal" => calc::op_judgecal(a),
        "armplan" => calc::op_armplan(a),
        "reach" => calc::op_reach(a),
        "knobs" => calc::op_knobs(a),
        "srsknobs" => calc::op_srsknobs(a),
        "slatecensus" => calc::op_slatecensus(a),
        "srs_due" => calc::op_srs_due(a),
        "mirror" => calc::op_mirror(a),
        "debug.autopsy" => dbg::op_autopsy(a),
        "debug.watch" => dbg::op_watch(a),
        "debug.diff_era" => dbg::op_diff_era(a),
        "debug.replay" => dbg::op_replay(a),
        "debug.diagnose" => dbg::op_diagnose(a),
        other => Err(OpErr::Unknown(other.into())),
    }
}

/// Hash chain over receipts (each receipt gets `chain:{prev,head}`); the hx executor chains the tool call, this chains the tool output.
pub struct ReceiptChain {
    pub head: String,
}
impl ReceiptChain {
    pub fn new() -> ReceiptChain {
        ReceiptChain {
            head: "0".repeat(64),
        }
    }
    pub fn append(&mut self, receipt: &mut Value) {
        let prev = self.head.clone();
        let head = sha_hex(format!("{prev}|{}", canon(receipt)).as_bytes());
        receipt["chain"] = json!({"prev": prev, "head": head});
        self.head = head;
    }
}
pub fn verify_chain(receipts: &[Value]) -> bool {
    let mut prev = "0".repeat(64);
    for r in receipts {
        let mut body = r.clone();
        let c = body.as_object_mut().and_then(|m| m.remove("chain"));
        let Some(c) = c else { return false };
        if c["prev"].as_str() != Some(prev.as_str()) {
            return false;
        }
        let head = sha_hex(format!("{prev}|{}", canon(&body)).as_bytes());
        if c["head"].as_str() != Some(head.as_str()) {
            return false;
        }
        prev = head;
    }
    true
}
pub fn map_of(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.into(), v);
    }
    Value::Object(m)
}

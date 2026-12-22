//! Snapshot diagnostics: the native DEBUG suite as pure ops over snapshot fixtures (no live reads, no tool execution):
//! `debug.autopsy` (artifact: state dump + last-N deltas + why; NOT the grade-report autopsy), `debug.watch` (event match + wake
//! payload), `debug.diff_era` (store/knob/code snapshot compare), `debug.replay` (instrumented, fixture only), `debug.diagnose`
//! (bounded loop armed by the S23 stuck detector). Every output is bounded: sizes, hashes, short previews, never content dumps.
use crate::scripted_tools::st_ops::{canon, clip, obj, r6, s_arr, s_int, s_str, sha_hex, OpErr};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn inp<T: Into<String>>(s: T) -> OpErr {
    OpErr::Input(s.into())
}
fn u(a: &Value, k: &str, d: u64) -> u64 {
    a.get(k).and_then(Value::as_u64).unwrap_or(d)
}
fn prev(v: &Value, n: usize) -> String {
    clip(&canon(v), n)
}

// ---------------------------------------------------------------------------------------------- artifact autopsy
fn delta_sch() -> Value {
    obj(
        json!({"seq": s_int(0, 4_000_000_000), "at": s_int(0, 4_102_444_800), "field": s_str(80), "from": {}, "to": {}, "cause": s_str(160)}),
        &["seq", "field", "to"],
    )
}
pub fn artifact_sch() -> Value {
    obj(
        json!({"kind": s_str(40), "id": s_str(120), "state": {"type": "object"}, "deltas": s_arr(delta_sch(), 2000)}),
        &["kind", "id", "state"],
    )
}
pub fn sch_autopsy() -> Value {
    obj(
        json!({"artifact": artifact_sch(), "last_n": s_int(1, 50), "stall_gap_s": s_int(1, 2_592_000)}),
        &["artifact"],
    )
}
#[derive(Clone)]
struct D {
    seq: i64,
    at: Option<i64>,
    field: String,
    from: Value,
    to: Value,
    cause: String,
}
fn deltas_of(art: &Value) -> Vec<D> {
    let mut v: Vec<D> = art["deltas"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|d| D {
            seq: d["seq"].as_i64().unwrap_or(0),
            at: d["at"].as_i64(),
            field: d["field"].as_str().unwrap_or("").into(),
            from: d["from"].clone(),
            to: d["to"].clone(),
            cause: clip(d["cause"].as_str().unwrap_or(""), 160),
        })
        .collect();
    v.sort_by_key(|d| d.seq);
    v
}
#[derive(Clone)]
pub struct Why {
    pub rule: &'static str,
    pub score: u32,
    pub evidence: Vec<String>,
    pub detail: String,
}
impl Why {
    pub fn to_json(&self) -> Value {
        json!({"rule": self.rule, "score": self.score, "evidence": self.evidence, "detail": self.detail})
    }
}
const FAILED: [&str; 7] = [
    "failed",
    "error",
    "blocked",
    "stuck",
    "timeout",
    "timed_out",
    "cancelled",
];
/// Deterministic rule engine. Rules in score order: terminal_failure 5, oscillation 4, retry_loop 4, revert 3, stall 3, no_deltas 2.
pub fn why_of(art: &Value, stall_gap: i64) -> Vec<Why> {
    let ds = deltas_of(art);
    let mut out: Vec<Why> = Vec::new();
    for key in ["status", "state", "phase"] {
        if let Some(s) = art["state"][key]
            .as_str()
            .filter(|s| FAILED.contains(&s.to_lowercase().as_str()))
        {
            let at = ds
                .iter()
                .rev()
                .find(|d| d.field == key && d.to.as_str() == Some(s));
            out.push(Why {
                rule: "terminal_failure",
                score: 5,
                evidence: at
                    .map(|d| vec![format!("seq:{}", d.seq)])
                    .unwrap_or_default(),
                detail: format!(
                    "`{key}` is `{}`{}",
                    clip(s, 30),
                    at.map(|d| format!(
                        " since seq {} (cause: {})",
                        d.seq,
                        if d.cause.is_empty() {
                            "unrecorded"
                        } else {
                            &d.cause
                        }
                    ))
                    .unwrap_or_else(|| " with no recorded delta".into())
                ),
            });
            break;
        }
    }
    let mut by: BTreeMap<&str, Vec<&D>> = BTreeMap::new();
    for d in &ds {
        by.entry(d.field.as_str()).or_default().push(d);
    }
    for (f, v) in &by {
        let vals: Vec<String> = v.iter().map(|d| canon(&d.to)).collect();
        let distinct: BTreeSet<&String> = vals.iter().collect();
        let alternates =
            vals.len() >= 4 && distinct.len() == 2 && vals.windows(2).all(|w| w[0] != w[1]);
        if alternates {
            out.push(Why {
                rule: "oscillation",
                score: 4,
                evidence: v
                    .iter()
                    .rev()
                    .take(4)
                    .rev()
                    .map(|d| format!("seq:{}", d.seq))
                    .collect(),
                detail: format!(
                    "`{}` flipped between two values {} times",
                    clip(f, 40),
                    vals.len()
                ),
            });
        } else if vals.len() >= 2
            && canon(&v[0].from) != "null"
            && vals.iter().skip(1).any(|x| *x == canon(&v[0].from))
        {
            out.push(Why {
                rule: "revert",
                score: 3,
                evidence: v.iter().take(3).map(|d| format!("seq:{}", d.seq)).collect(),
                detail: format!("`{}` returned to a value it had before", clip(f, 40)),
            });
        }
        let lf = f.to_lowercase();
        if ["attempt", "retry", "retries", "fail"]
            .iter()
            .any(|k| lf.contains(k))
        {
            let nums: Vec<f64> = v.iter().filter_map(|d| d.to.as_f64()).collect();
            if nums.len() >= 3 && nums.windows(2).all(|w| w[1] > w[0]) {
                out.push(Why {
                    rule: "retry_loop",
                    score: 4,
                    evidence: v
                        .iter()
                        .rev()
                        .take(3)
                        .rev()
                        .map(|d| format!("seq:{}", d.seq))
                        .collect(),
                    detail: format!(
                        "`{}` rose {} times to {}",
                        clip(f, 40),
                        nums.len(),
                        nums.last().unwrap()
                    ),
                });
            }
        }
    }
    let timed: Vec<&D> = ds.iter().filter(|d| d.at.is_some()).collect();
    if let Some(w) = timed
        .windows(2)
        .filter(|w| w[1].at.unwrap_or(0).saturating_sub(w[0].at.unwrap_or(0)) >= stall_gap)
        .max_by_key(|w| w[1].at.unwrap_or(0).saturating_sub(w[0].at.unwrap_or(0)))
    {
        out.push(Why {
            rule: "stall",
            score: 3,
            evidence: vec![format!("seq:{}", w[0].seq), format!("seq:{}", w[1].seq)],
            detail: format!(
                "{} s with no delta between seq {} and {}",
                w[1].at.unwrap_or(0).saturating_sub(w[0].at.unwrap_or(0)),
                w[0].seq,
                w[1].seq
            ),
        });
    }
    if ds.is_empty() {
        out.push(Why {
            rule: "no_deltas",
            score: 2,
            evidence: vec![],
            detail: "no deltas recorded: the state never changed, or was not instrumented".into(),
        });
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then(a.rule.cmp(b.rule)));
    out.truncate(6);
    out
}
pub fn op_autopsy(a: &Value) -> Result<Value, OpErr> {
    let art = &a["artifact"];
    let last_n = u(a, "last_n", 10) as usize;
    let gap = a.get("stall_gap_s").and_then(Value::as_i64).unwrap_or(600);
    let st = art["state"]
        .as_object()
        .ok_or_else(|| inp("artifact.state must be an object"))?;
    let keys: Vec<Value> = st.iter().take(40).map(|(k, v)| json!({"key": clip(k, 60), "type": match v { Value::Null => "null", Value::Bool(_) => "bool", Value::Number(_) => "number", Value::String(_) => "string", Value::Array(_) => "array", Value::Object(_) => "object" }, "bytes": canon(v).len(), "preview": prev(v, 80)})).collect();
    let ds = deltas_of(art);
    let tail: Vec<Value> = ds.iter().rev().take(last_n).rev().map(|d| json!({"seq": d.seq, "at": d.at, "field": clip(&d.field, 60), "from": prev(&d.from, 60), "to": prev(&d.to, 60), "cause": d.cause})).collect();
    let why = why_of(art, gap);
    Ok(json!({"artifact": {"kind": art["kind"], "id": art["id"]},
        "state_dump": {"keys": keys, "keys_total": st.len(), "bytes": canon(&art["state"]).len(), "state_sha256": sha_hex(canon(&art["state"]).as_bytes())},
        "last_deltas": tail, "deltas_total": ds.len(), "why": why.iter().map(Why::to_json).collect::<Vec<_>>(),
        "primary_cause": why.first().map(|w| w.rule).unwrap_or("no_rule_matched"),
        "note": "previews are clipped; the artifact itself is never copied into the finding"}))
}

// ---------------------------------------------------------------------------------------------- watch (event match with wake)
pub fn sch_watch() -> Value {
    let ev = obj(
        json!({"seq": s_int(0, 4_000_000_000), "kind": s_str(80), "data": {"type": "object"}}),
        &["seq", "kind"],
    );
    let w = obj(
        json!({"event": s_str(80), "where": {"type": "object"}, "after_seq": s_int(0, 4_000_000_000), "wake": {"type": "boolean"}, "max_events": s_int(1, 50)}),
        &["event"],
    );
    obj(
        json!({"watch": w, "events": s_arr(ev, 5000)}),
        &["watch", "events"],
    )
}
pub fn op_watch(a: &Value) -> Result<Value, OpErr> {
    let w = &a["watch"];
    let (kind, after) = (w["event"].as_str().unwrap_or("*"), u(w, "after_seq", 0));
    let wake = w.get("wake").and_then(Value::as_bool).unwrap_or(true);
    let maxe = u(w, "max_events", 10) as usize;
    let filt = w
        .get("where")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if filt.len() > 8 || filt.values().any(|v| v.is_object() || v.is_array()) {
        return Err(inp("`where` takes at most 8 scalar equality filters"));
    }
    let mut hits: Vec<(u64, String, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    for e in a["events"].as_array().into_iter().flatten() {
        let seq = e["seq"].as_u64().unwrap_or(0);
        if !seen.insert(seq) {
            return Err(inp(format!("duplicate event seq {seq}")));
        }
        if seq <= after || !(kind == "*" || e["kind"].as_str() == Some(kind)) {
            continue;
        }
        if filt.iter().all(|(k, v)| e["data"].get(k) == Some(v)) {
            hits.push((
                seq,
                clip(e["kind"].as_str().unwrap_or(""), 40),
                prev(&e["data"], 120),
            ));
        }
    }
    hits.sort();
    let next = hits.last().map(|h| h.0).unwrap_or(after);
    Ok(
        json!({"fired": !hits.is_empty(), "matched": hits.len(), "spec": {"event": kind, "where_fields": filt.keys().collect::<Vec<_>>(), "after_seq": after, "wake": wake},
        "wake": {"requested": wake, "mode": "delta_only", "delta": hits.iter().take(maxe).map(|h| json!({"seq": h.0, "kind": h.1, "summary": h.2})).collect::<Vec<_>>(), "delta_truncated": hits.len() > maxe, "next_after": next},
        "registration": "not performed: this op is pure. Subscribe by posting with wake_on_ack through the room store (native_room_send) and resume from next_after"}),
    )
}

// ---------------------------------------------------------------------------------------------- diff-era
fn era_sch() -> Value {
    obj(
        json!({"era": s_str(80), "store": {"type": "object"}, "knobs": {"type": "object"}, "code": {"type": "object"}}),
        &[],
    )
}
pub fn sch_diff_era() -> Value {
    obj(
        json!({"a": era_sch(), "b": era_sch(), "max": s_int(1, 50)}),
        &["a", "b"],
    )
}
fn code_hash(v: &Value) -> (String, Option<i64>) {
    match v {
        Value::String(s) => (clip(s, 80), None),
        o => (
            clip(o["sha256"].as_str().unwrap_or(""), 80),
            o["bytes"].as_i64(),
        ),
    }
}
fn diff_map(a: &Value, b: &Value, maxn: usize, code: bool) -> Value {
    let (ma, mb) = (
        a.as_object().cloned().unwrap_or_default(),
        b.as_object().cloned().unwrap_or_default(),
    );
    let added: Vec<&String> = mb.keys().filter(|k| !ma.contains_key(*k)).collect();
    let removed: Vec<&String> = ma.keys().filter(|k| !mb.contains_key(*k)).collect();
    let mut changed: Vec<Value> = Vec::new();
    let mut n_changed = 0;
    for (k, va) in &ma {
        let Some(vb) = mb.get(k) else { continue };
        if va == vb {
            continue;
        }
        n_changed += 1;
        if changed.len() < maxn {
            changed.push(if code {
                let ((ha, ba), (hb, bb)) = (code_hash(va), code_hash(vb));
                json!({"path": clip(k, 100), "sha_a": clip(&ha, 12), "sha_b": clip(&hb, 12), "bytes_delta": ba.zip(bb).and_then(|(x, y)| y.checked_sub(x))})
            } else {
                json!({"name": clip(k, 60), "from": prev(va, 40), "to": prev(vb, 40), "delta": vb.as_f64().zip(va.as_f64()).map(|(y, x)| y - x).filter(|d| d.is_finite()).map(r6)})
            });
        }
    }
    json!({"added": added.iter().take(maxn).collect::<Vec<_>>(), "added_total": added.len(), "removed": removed.iter().take(maxn).collect::<Vec<_>>(), "removed_total": removed.len(), "changed": changed, "changed_total": n_changed})
}
pub fn op_diff_era(a: &Value) -> Result<Value, OpErr> {
    let m = u(a, "max", 20) as usize;
    let (x, y) = (&a["a"], &a["b"]);
    let sec = |k: &str, code: bool| diff_map(&x[k], &y[k], m, code);
    let (store, knobs, code) = (sec("store", false), sec("knobs", false), sec("code", true));
    let tot = |v: &Value| {
        ["added_total", "removed_total", "changed_total"]
            .iter()
            .map(|k| v[*k].as_u64().unwrap_or(0))
            .sum::<u64>()
    };
    Ok(
        json!({"era_a": x["era"], "era_b": y["era"], "era_changed": x["era"] != y["era"], "store": store, "knobs": knobs, "code": code,
        "differences": {"store": tot(&store), "knobs": tot(&knobs), "code": tot(&code)}, "identical": tot(&store) + tot(&knobs) + tot(&code) == 0 && x["era"] == y["era"]}),
    )
}

// ---------------------------------------------------------------------------------------------- stuck detector (S23) + replay
#[derive(Clone, Debug, Default)]
pub struct Ev {
    pub seq: i64,
    pub kind: String,
    pub name: String,
    pub args_sha: String,
    pub ok: Option<bool>,
    pub timeout: bool,
    pub state_hash: Option<String>,
}
impl Ev {
    pub fn from_json(v: &Value) -> Ev {
        Ev {
            seq: v["seq"].as_i64().unwrap_or(0),
            kind: v["kind"].as_str().unwrap_or("").into(),
            name: clip(v["name"].as_str().unwrap_or(""), 60),
            args_sha: clip(v["args_sha"].as_str().unwrap_or(""), 64),
            ok: v["ok"].as_bool(),
            timeout: v["timeout"].as_bool().unwrap_or(false),
            state_hash: v["state_hash"].as_str().map(|s| clip(s, 64)),
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct StuckCfg {
    pub repeat_fail: u32,
    pub no_delta: u32,
    pub timeouts: u32,
}
impl Default for StuckCfg {
    fn default() -> Self {
        StuckCfg {
            repeat_fail: 3,
            no_delta: 6,
            timeouts: 3,
        }
    }
}
#[derive(Clone, Debug, PartialEq)]
pub struct Signal {
    pub kind: &'static str,
    pub seq: i64,
    pub detail: String,
}
impl Signal {
    pub fn to_json(&self) -> Value {
        json!({"kind": self.kind, "seq": self.seq, "detail": self.detail})
    }
}
/// S23 head-down signatures: repeated failing calls, results with no state delta, timeout loops. Pure state machine: the harness feeds it
/// tool-call events; a returned signal ARMS `debug.diagnose` (see `arm_request`). It never kills or interrupts anything by itself.
pub struct StuckDetector {
    cfg: StuckCfg,
    last_call: String,
    fail_sig: String,
    fail_run: u32,
    since_delta: u32,
    last_state: Option<String>,
    window: std::collections::VecDeque<bool>,
}
impl StuckDetector {
    pub fn new(cfg: StuckCfg) -> StuckDetector {
        StuckDetector {
            cfg,
            last_call: String::new(),
            fail_sig: String::new(),
            fail_run: 0,
            since_delta: 0,
            last_state: None,
            window: Default::default(),
        }
    }
    pub fn observe(&mut self, e: &Ev) -> Vec<Signal> {
        let mut out = Vec::new();
        if let Some(h) = &e.state_hash {
            if self.last_state.as_ref() != Some(h) {
                self.since_delta = 0;
                self.last_state = Some(h.clone());
            }
        }
        match e.kind.as_str() {
            "call" => self.last_call = format!("{}:{}", e.name, e.args_sha),
            "result" => {
                self.since_delta += 1;
                if self.since_delta == self.cfg.no_delta {
                    out.push(Signal {
                        kind: "no_state_delta",
                        seq: e.seq,
                        detail: format!("{} results with no state change", self.since_delta),
                    });
                }
                match e.ok {
                    Some(false) => {
                        if self.fail_sig == self.last_call {
                            self.fail_run += 1;
                        } else {
                            self.fail_sig = self.last_call.clone();
                            self.fail_run = 1;
                        }
                        if self.fail_run == self.cfg.repeat_fail {
                            out.push(Signal {
                                kind: "repeated_failure",
                                seq: e.seq,
                                detail: format!(
                                    "{} failed {} times in a row",
                                    clip(&self.fail_sig, 80),
                                    self.fail_run
                                ),
                            });
                        }
                    }
                    Some(true) => {
                        self.fail_run = 0;
                        self.fail_sig.clear();
                    }
                    None => {}
                }
                self.window.push_back(e.timeout);
                if self.window.len() > 8 {
                    self.window.pop_front();
                }
                let t = self.window.iter().filter(|x| **x).count() as u32;
                if t >= self.cfg.timeouts {
                    out.push(Signal {
                        kind: "timeout_loop",
                        seq: e.seq,
                        detail: format!("{t} timeouts in the last {} results", self.window.len()),
                    });
                    self.window.clear();
                }
            }
            _ => {}
        }
        out
    }
}
/// What the harness runs when the detector fires: a `debug.diagnose` call carrying the signals (the diagnose loop is armed automatically).
pub fn arm_request(task_id: &str, signals: &[Signal]) -> Value {
    json!({"op": "debug.diagnose", "armed_by": "stuck_detector", "task_id": clip(task_id, 100), "args": {"armed_by": "stuck_detector", "max_rounds": 4, "signals": signals.iter().take(20).map(Signal::to_json).collect::<Vec<_>>()}})
}

pub fn sch_replay() -> Value {
    let ev = obj(
        json!({"seq": s_int(0, 4_000_000_000), "kind": json!({"type":"string","enum":["call","result","state","note"]}), "name": s_str(60), "args_sha": s_str(64), "ok": {"type":"boolean"}, "timeout": {"type":"boolean"}, "state_hash": s_str(64), "ms": s_int(0, 86_400_000)}),
        &["seq", "kind"],
    );
    let fx = obj(
        json!({"snapshot": {"type":"boolean"}, "task_id": s_str(100), "events": s_arr(ev, 5000)}),
        &["snapshot", "task_id", "events"],
    );
    let st = obj(
        json!({"repeat_fail": s_int(2, 20), "no_delta": s_int(2, 100), "timeouts": s_int(2, 8)}),
        &[],
    );
    obj(
        json!({"task_id": s_str(100), "fixture": fx, "stuck": st}),
        &["task_id", "fixture"],
    )
}
pub fn op_replay(a: &Value) -> Result<Value, OpErr> {
    let fx = &a["fixture"];
    if fx["snapshot"] != json!(true) {
        return Err(inp(
            "replay runs only on snapshot fixtures: fixture.snapshot must be true (no live replay)",
        ));
    }
    if fx["task_id"] != a["task_id"] {
        return Err(inp("fixture.task_id does not match task_id"));
    }
    let c = StuckCfg {
        repeat_fail: u(&a["stuck"], "repeat_fail", 3).min(u32::MAX as u64) as u32,
        no_delta: u(&a["stuck"], "no_delta", 6).min(u32::MAX as u64) as u32,
        timeouts: u(&a["stuck"], "timeouts", 3).min(u32::MAX as u64) as u32,
    };
    let mut det = StuckDetector::new(c);
    let (mut calls, mut results, mut fails, mut tmo, mut trans) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let (mut last_seq, mut last_state): (i64, Option<String>) = (-1, None);
    let mut distinct = BTreeSet::new();
    let (mut sigs, mut trace): (Vec<Signal>, Vec<Value>) = (Vec::new(), Vec::new());
    for raw in fx["events"].as_array().into_iter().flatten() {
        let e = Ev::from_json(raw);
        if e.seq <= last_seq {
            return Err(inp(format!(
                "events must have strictly increasing seq; got {} after {}",
                e.seq, last_seq
            )));
        }
        last_seq = e.seq;
        match e.kind.as_str() {
            "call" => {
                calls += 1;
                distinct.insert(format!("{}:{}", e.name, e.args_sha));
            }
            "result" => {
                results += 1;
                fails += (e.ok == Some(false)) as u64;
                tmo += e.timeout as u64;
            }
            _ => {}
        }
        if let Some(h) = &e.state_hash {
            if last_state.as_ref() != Some(h) {
                if last_state.is_some() {
                    trans += 1;
                }
                last_state = Some(h.clone());
            }
        }
        let s = det.observe(&e);
        trace.push(json!({"seq": e.seq, "kind": e.kind, "name": e.name, "ok": e.ok, "signals": s.iter().map(|x| x.kind).collect::<Vec<_>>()}));
        sigs.extend(s);
    }
    let n = trace.len();
    let elided = n.saturating_sub(30);
    let shown: Vec<Value> = if n > 30 {
        trace[..15]
            .iter()
            .chain(trace[n - 15..].iter())
            .cloned()
            .collect()
    } else {
        trace
    };
    Ok(
        json!({"task_id": a["task_id"], "executed": 0, "live": false, "events": n, "calls": calls, "results": results, "failures": fails, "timeouts": tmo, "distinct_calls": distinct.len(), "state_transitions": trans,
        "failure_rate": r6(if results > 0 { fails as f64 / results as f64 } else { 0.0 }), "signals": sigs.iter().take(20).map(Signal::to_json).collect::<Vec<_>>(), "signals_total": sigs.len(),
        "verdict": if sigs.is_empty() { "no_stuck_signature" } else { "stuck_signature" }, "armed": if sigs.is_empty() { Value::Null } else { arm_request(a["task_id"].as_str().unwrap_or(""), &sigs) },
        "trace": shown, "trace_elided": elided, "note": "instrumented walk over recorded events; nothing was executed and no live store was read"}),
    )
}

// ---------------------------------------------------------------------------------------------- diagnose loop
pub fn sch_diagnose() -> Value {
    let sig = obj(
        json!({"kind": s_str(40), "seq": s_int(0, 4_000_000_000), "detail": s_str(160)}),
        &["kind", "seq"],
    );
    obj(
        json!({"artifact": artifact_sch(), "signals": s_arr(sig, 20), "era_a": era_sch(), "era_b": era_sch(), "max_rounds": s_int(1, 5), "armed_by": json!({"type":"string","enum":["stuck_detector","manual"]}), "last_n": s_int(1, 50)}),
        &[],
    )
}
fn add(
    h: &mut BTreeMap<String, (u32, Vec<String>)>,
    cause: &str,
    score: u32,
    ev: Vec<String>,
) -> bool {
    let new = !h.contains_key(cause);
    let e = h.entry(cause.to_string()).or_insert((score, vec![]));
    e.0 = e.0.max(score);
    for x in ev {
        if e.1.len() < 6 && !e.1.contains(&x) {
            e.1.push(x);
        }
    }
    new
}
pub fn op_diagnose(a: &Value) -> Result<Value, OpErr> {
    if let Some(art) = a.get("artifact") {
        if !art.is_object() {
            return Err(inp("artifact must be an object"));
        }
    }
    if let Some(ea) = a.get("era_a") {
        if !ea.is_object() {
            return Err(inp("era_a must be an object"));
        }
    }
    if let Some(eb) = a.get("era_b") {
        if !eb.is_object() {
            return Err(inp("era_b must be an object"));
        }
    }
    let has_art = a.get("artifact").is_some_and(Value::is_object);
    let sigs: Vec<&Value> = a["signals"]
        .as_array()
        .map(|v| v.iter().collect())
        .unwrap_or_default();
    let has_era = a.get("era_a").is_some_and(Value::is_object)
        && a.get("era_b").is_some_and(Value::is_object);
    if a.get("era_a").is_some() != a.get("era_b").is_some() {
        return Err(inp("give both era_a and era_b"));
    }
    if !has_art && sigs.is_empty() && !has_era {
        return Err(inp(
            "nothing to diagnose: give artifact, signals or an era pair",
        ));
    }
    let max_rounds_u = u(a, "max_rounds", 4);
    if max_rounds_u == 0 || max_rounds_u > 64 {
        return Err(inp("max_rounds must be in 1..=64"));
    }
    let max_rounds = max_rounds_u as usize;
    let mut h: BTreeMap<String, (u32, Vec<String>)> = BTreeMap::new();
    let mut rounds: Vec<Value> = Vec::new();
    let mut stopped = "max_rounds";
    for r in 1..=max_rounds {
        let before = h.len();
        let (name, added): (&str, Vec<String>) = match r {
            1 if has_art => {
                let mut v = vec![];
                for w in why_of(&a["artifact"], 600) {
                    if add(&mut h, w.rule, w.score, w.evidence.clone()) {
                        v.push(w.rule.to_string());
                    }
                }
                ("autopsy", v)
            }
            2 if !sigs.is_empty() => {
                let mut v = vec![];
                for s in &sigs {
                    let k = s["kind"].as_str().unwrap_or("signal");
                    let sc = if k == "no_state_delta" { 3 } else { 4 };
                    if add(&mut h, k, sc, vec![format!("signal:{}@seq{}", k, s["seq"])]) {
                        v.push(k.to_string());
                    }
                }
                ("stuck_signals", v)
            }
            3 if has_era => {
                let d = op_diff_era(&json!({"a": a["era_a"], "b": a["era_b"], "max": 5}))?;
                let mut v = vec![];
                for (sec, cause, sc) in [
                    ("code", "code_drift", 3u32),
                    ("knobs", "knob_drift", 2),
                    ("store", "store_drift", 1),
                ] {
                    let n = d["differences"][sec].as_u64().unwrap_or(0);
                    if n > 0 && add(&mut h, cause, sc, vec![format!("era:{sec}:{n}")]) {
                        v.push(cause.to_string());
                    }
                }
                ("era_diff", v)
            }
            4 if h.contains_key("terminal_failure")
                && (h.contains_key("repeated_failure") || h.contains_key("timeout_loop")) =>
            {
                let ev: Vec<String> = h["terminal_failure"]
                    .1
                    .iter()
                    .chain(
                        h.get("repeated_failure")
                            .or(h.get("timeout_loop"))
                            .map(|x| &x.1)
                            .into_iter()
                            .flatten(),
                    )
                    .cloned()
                    .collect();
                add(&mut h, "retry_exhaustion", 5, ev);
                ("cross_check", vec!["retry_exhaustion".to_string()])
            }
            _ => ("idle", vec![]),
        };
        let grew = h.len() > before;
        rounds.push(json!({"round": r, "step": name, "added": added}));
        stopped = if grew { "max_rounds" } else { "converged" };
    }
    let mut ranked: Vec<(&String, &(u32, Vec<String>))> = h.iter().collect();
    ranked.sort_by(|x, y| y.1 .0.cmp(&x.1 .0).then(x.0.cmp(y.0)));
    let checks = |c: &str| match c {
        "terminal_failure" | "retry_exhaustion" => {
            "debug.replay on the recorded task fixture to find the first failing step"
        }
        "repeated_failure" => {
            "change the failing call's arguments or approach; do not repeat it a fourth time"
        }
        "timeout_loop" => {
            "check the dependency's liveness before retrying; raise the deadline only with evidence"
        }
        "no_state_delta" => {
            "debug.autopsy the artifact: calls are completing without changing state"
        }
        "code_drift" => "debug.diff_era with per-file bytes to bound the change",
        "oscillation" | "revert" => "find the two writers of the flipping field",
        "stall" => "debug.watch the event that should have resumed work",
        _ => "no follow-up op; read the evidence refs",
    };
    Ok(
        json!({"armed_by": a["armed_by"].as_str().unwrap_or("manual"), "rounds": rounds, "stopped": stopped,
        "hypotheses": ranked.iter().take(8).enumerate().map(|(i, (c, (s, e)))| json!({"rank": i + 1, "cause": c, "score": s, "evidence": e, "next_check": checks(c)})).collect::<Vec<_>>(),
        "top_cause": ranked.first().map(|x| x.0.as_str()).unwrap_or("none"),
        "note": "rule-based and deterministic: ranked hypotheses with evidence refs, not a verdict; the model reads the finding and decides"}),
    )
}

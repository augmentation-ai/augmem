//! Snapshot diagnostics: "one tool -> structured FINDING node in the store -> room-visible". Pure: the store and the room are
//! reached through the `Sink` / `RoomOut` traits, so this module is testable without a service. A finding is TRUSTED only when
//! `persist` read the node back by id and matched namespace and content sha256 (`state == "verified"`); everything else is
//! shown as unverified, spooled or refused and the room text says so. Provenance is bounded: ids, hashes, sizes, <=8 short refs.
use crate::scripted_tools::st_ops::{canon, clip, sha_hex, Caller, OpRun};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const SCHEMA_FINDING: &str = "augmem.scripted-tool-finding/1";
pub const SCHEMA_LINEAGE: &str = "augmem.scripted-tool-parent-child/1";
pub const SCHEMA_CHILD_REPORT: &str = "augmem.scripted-tool-child-report/1";
pub const NAMESPACE_BASE: &str = "system/findings/scripted-tools";
pub const MAX_SUMMARY: usize = 240;
pub const MAX_REFS: usize = 8;
pub const MAX_NODE_BYTES: usize = 4096;
pub const MAX_ROOM_TEXT: usize = 1200;

// ---------------------------------------------------------------------------------------------- parent / child
/// Where a call sits in the delegation tree. Session ids are never carried raw (12 hex of their sha256).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Lineage {
    pub task_id: Option<String>,
    pub parent: Option<String>,
    pub session_tag: Option<String>,
}
impl Lineage {
    pub fn from_cfg(cfg: &Value, session: &str) -> Lineage {
        let c = if cfg.get("_child").is_some() {
            &cfg["_child"]
        } else {
            &cfg["_routine"]
        };
        let pick = |ks: &[&str]| ks.iter().find_map(|k| c[*k].as_str()).map(|s| clip(s, 100));
        Lineage {
            task_id: pick(&["task_id", "id"]),
            parent: pick(&["parent", "parent_id"]),
            session_tag: (!session.is_empty())
                .then(|| sha_hex(session.as_bytes())[..12].to_string()),
        }
    }
    pub fn to_json(&self, who: &Caller) -> Value {
        json!({"schema": SCHEMA_LINEAGE, "role": who.role(), "actor": who.actor(), "child_id": who.child, "parent_actor": if who.lead { Value::Null } else { json!(self.parent.clone().unwrap_or_else(|| "lead".into())) },
            "task_id": self.task_id, "session_tag": self.session_tag})
    }
}

// ---------------------------------------------------------------------------------------------- finding
fn num(v: &Value) -> String {
    v.as_f64()
        .map(|x| format!("{}", (x * 1e4).round() / 1e4))
        .unwrap_or_else(|| "?".into())
}
/// (severity, one-line summary, evidence refs) for a result. Deterministic; reads only the bounded result.
pub fn headline(op: &str, r: &Value) -> (&'static str, String, Vec<String>) {
    let refs = |v: &Value| -> Vec<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .flat_map(|w| w["evidence"].as_array().cloned().unwrap_or_default())
            .filter_map(|e| e.as_str().map(String::from))
            .take(MAX_REFS)
            .collect()
    };
    match crate::scripted_tools::registry::canonical_op_name(op) {
        "stats" => ("info", format!("stats: arm {} n={} hit@k={} mrr={} misses={}", r["arms"][0]["arm"].as_str().unwrap_or("?"), r["arms"][0]["n"], num(&r["arms"][0]["hit_at_k"]), num(&r["arms"][0]["mrr"]), r["arms"][0]["misses"]), vec![]),
        "delta" => (if r["lost_hit_at_k"].as_u64() > r["gained_hit_at_k"].as_u64() { "warning" } else { "info" }, format!("delta: hit@k +{}/-{} ({} pp), improved {} worsened {} of {} pairs", r["gained_hit_at_k"], r["lost_hit_at_k"], num(&r["delta_hit_at_k_pp"]), r["improved"], r["worsened"], r["pairs"]), vec![]),
        "judgecal" => (if r["verdict"] == "uncalibrated" { "warning" } else { "info" }, format!("judgecal: {} (ece {}, brier {}, auc {}, n={})", r["verdict"].as_str().unwrap_or("?"), num(&r["ece"]), num(&r["brier"]), num(&r["auc"]), r["n"]), vec![]),
        "armplan" => ("info", format!("armplan: MDE {} pp at n={} (d={}, {} arms)", num(&r["mde_pp"]), r["n_items"], num(&r["discordant_rate"]), r["arms"]), vec![]),
        "reach" => (if r["discarded_fraction"].as_f64().unwrap_or(0.0) > 0.5 { "notice" } else { "info" }, format!("reach: {} of tokens reachable at truncation {} over {} docs (census, not a score)", num(&r["reachable_fraction"]), r["truncate_tokens"], r["documents"]), vec![]),
        "knobs" | "srsknobs" => (if r["out_of_range"].as_array().map_or(false, |a| !a.is_empty()) { "warning" } else { "notice" }, format!("{}: {}", op, r["findings"][0].as_str().unwrap_or("audited")), vec![]),
        "slatecensus" => ("info", format!("slatecensus: pooled fast share {} over {} rows, {} queries (census, not recall)", num(&r["pooled_fast_share"]), r["rows_emitted"], r["queries"]), vec![]),
        "srs_due" => (if r["due_count"].as_u64().unwrap_or(0) > 0 { "notice" } else { "info" }, format!("srs_due: {} of {} nodes due at retention {}", r["due_count"], r["nodes"], num(&r["target_retention"])), vec![]),
        "mirror" => (if r["groups"].as_u64().unwrap_or(0) > 0 { "notice" } else { "info" }, format!("mirror: {} duplicate group(s) among {} items (candidates only)", r["groups"], r["items"]), vec![]),
        "debug.autopsy" => {
            let top = r["primary_cause"].as_str().unwrap_or("?");
            (if top == "terminal_failure" { "critical" } else if top == "no_rule_matched" { "info" } else { "warning" }, format!("autopsy {}/{}: {} - {}", r["artifact"]["kind"].as_str().unwrap_or("?"), r["artifact"]["id"].as_str().unwrap_or("?"), top, r["why"][0]["detail"].as_str().unwrap_or("no rule matched")), refs(&r["why"]))
        }
        "debug.watch" => (if r["fired"] == json!(true) { "notice" } else { "info" }, format!("watch {}: {} match(es), wake from seq {}", r["spec"]["event"].as_str().unwrap_or("?"), r["matched"], r["wake"]["next_after"]), vec![]),
        "debug.diff_era" => (if r["identical"] == json!(true) { "info" } else { "notice" }, format!("diff_era {} -> {}: store {} knobs {} code {} difference(s)", r["era_a"].as_str().unwrap_or("?"), r["era_b"].as_str().unwrap_or("?"), r["differences"]["store"], r["differences"]["knobs"], r["differences"]["code"]), vec![]),
        "debug.replay" => (if r["verdict"] == "stuck_signature" { "warning" } else { "info" }, format!("replay {}: {} ({} events, {} failures, {} signal(s), executed 0)", r["task_id"].as_str().unwrap_or("?"), r["verdict"].as_str().unwrap_or("?"), r["events"], r["failures"], r["signals_total"]), r["signals"].as_array().into_iter().flatten().map(|s| format!("signal:{}@seq{}", s["kind"].as_str().unwrap_or("?"), s["seq"])).take(MAX_REFS).collect()),
        "debug.diagnose" => ("warning", format!("diagnose ({}): top cause {} after {} round(s), {}", r["armed_by"].as_str().unwrap_or("manual"), r["top_cause"].as_str().unwrap_or("none"), r["rounds"].as_array().map_or(0, Vec::len), r["stopped"].as_str().unwrap_or("?")), refs(&r["hypotheses"])),
        // scripted_tools-rs additions: the five scripted-tools statistics tools, calibrated_verdict and forge_suggest (the v2 registry had no headline for them)
        "falsify" => (if r["verdict"] == "KEEP" { "info" } else { "notice" }, format!("falsify: {} delta {} pp, 95% CI [{}, {}] pp, n={}", r["verdict"].as_str().unwrap_or("?"), num(&r["delta_pp"]), num(&r["ci_lo_pp"]), num(&r["ci_hi_pp"]), r["n"]), vec![]),
        "autopsy" => ("info", format!("autopsy (grade reports): mean answer-bearing delta {} pp over {} set(s)", num(&r["mean"]["delta_pp"]), r["rows"].as_array().map_or(0, Vec::len)), vec![]),
        "paired_delta" => (if r["significant_0_05"] == json!(true) { "notice" } else { "info" }, format!("paired_delta: +{}/-{} flips, delta {} pp, McNemar p={}, n={}", r["gained"], r["lost"], num(&r["delta_pp"]), num(&r["mcnemar_exact_p"]), r["n"]), vec![]),
        "ab_ci" => ("info", format!("ab_ci: delta {} CI [{}, {}] ({}), n={}/{}", num(&r["delta"]), num(&r["ci_lo"]), num(&r["ci_hi"]), if r["excludes_zero"] == json!(true) { "excludes zero" } else { "spans zero" }, r["n_a"], r["n_b"]), vec![]),
        "mde" => ("info", format!("mde: {} at n={} sd={} (alpha {}, power {})", num(&r["mde"]), r["n"], num(&r["sd"]), num(&r["alpha"]), num(&r["power"])), vec![]),
        "calibrated_verdict" => ("info", format!("calibrated_verdict: {} (p={})", r["verdict"].as_str().unwrap_or("?"), if r["p"].is_null() { "null".to_string() } else { num(&r["p"]) }), vec![]),
        "forge_suggest" => (if r["candidates"].as_array().map_or(false, |a| !a.is_empty()) { "notice" } else { "info" }, format!("forge_suggest: {} command shape(s) repeated {}+ times among {} lines (suggestions only)", r["candidates"].as_array().map_or(0, Vec::len), r["min_repeats"], r["lines_considered"]), vec![]),
        "wave_guard" => (if r["verdict"] == "BLOCKED" || r["verdict"] == "REJECT" { "warning" } else { "info" }, format!("wave_guard {}: {}", r["op"].as_str().unwrap_or("?"), r["verdict"].as_str().unwrap_or("?")), vec![]),
        _ => ("info", format!("{op}: done"), vec![]),
    }
}
pub fn make_finding(run: &OpRun, who: &Caller, lin: &Lineage) -> Value {
    let (sev, summary, refs) = headline(&run.op, &run.result);
    let rc = &run.receipt;
    let id = format!(
        "jf-{}",
        &sha_hex(
            format!(
                "{}|{}|{}",
                run.op,
                rc["args_sha256"].as_str().unwrap_or(""),
                rc["output_sha256"].as_str().unwrap_or("")
            )
            .as_bytes()
        )[..16]
    );
    let refs: Vec<String> = refs
        .into_iter()
        .map(|s| clip(&s, 40))
        .take(MAX_REFS)
        .collect();
    json!({"schema": SCHEMA_FINDING, "id": id, "op": run.op, "severity": sev, "summary": clip(&summary, MAX_SUMMARY), "evidence_refs": refs,
        "receipt": {"op": rc["op"], "version": rc["version"], "permission": rc["permission"], "args_sha256": rc["args_sha256"], "output_sha256": rc["output_sha256"], "bytes_in": rc["bytes_in"], "bytes_out": rc["bytes_out"]},
        "lineage": lin.to_json(who), "pure": true, "live": false})
}

// ---------------------------------------------------------------------------------------------- node draft + durable save with read-back
#[derive(Clone, Debug, PartialEq)]
pub struct NodeDraft {
    pub namespace: String,
    pub title: String,
    pub content: String,
    pub idempotency_key: String,
    pub actor: String,
    pub class: &'static str,
}
/// Only `system/findings/scripted-tools...` is writable from here. Never a locked prefix, never a user namespace.
pub fn ns_allowed(ns: &str) -> bool {
    (ns == NAMESPACE_BASE
        || ns
            .strip_prefix(NAMESPACE_BASE)
            .is_some_and(|rest| rest.starts_with('/')))
        && ns.len() <= 200
        && !ns
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        && ns
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
}
pub fn to_node(finding: &Value, base: &str, who: &Caller) -> Result<NodeDraft, String> {
    let op = finding["op"].as_str().unwrap_or("op").replace('.', "/");
    let ns = format!("{base}/{op}");
    if !ns_allowed(&ns) {
        return Err(format!(
            "namespace `{}` is not an allowed finding namespace (must start with {NAMESPACE_BASE})",
            clip(&ns, 80)
        ));
    }
    let content = canon(finding);
    if content.len() > MAX_NODE_BYTES {
        return Err(format!(
            "finding is {} bytes; cap {MAX_NODE_BYTES}",
            content.len()
        ));
    }
    Ok(NodeDraft {
        namespace: ns,
        title: clip(
            &format!(
                "scripted_tools {} {}",
                finding["op"].as_str().unwrap_or(""),
                finding["summary"].as_str().unwrap_or("")
            ),
            120,
        ),
        content,
        idempotency_key: finding["id"].as_str().unwrap_or("").into(),
        actor: format!("scripted_tools-tools:{}", who.actor()),
        class: "telemetry",
    })
}
#[derive(Debug, Clone, PartialEq)]
pub struct SaveAck {
    pub id: u64,
    pub duplicate: bool,
}
#[derive(Debug, Clone, PartialEq)]
pub struct NodeView {
    pub id: u64,
    pub namespace: String,
    pub content: String,
}
#[derive(Debug, Clone, PartialEq)]
pub enum SinkErr {
    /// transport / 5xx: nothing was acknowledged, retryable (the record stays spooled)
    Unavailable(String),
    /// 4xx: definitively refused (secret, locked, invalid)
    Refused(String),
}
pub trait Sink {
    fn save(&mut self, d: &NodeDraft) -> Result<SaveAck, SinkErr>;
    fn read(&mut self, id: u64) -> Result<NodeView, SinkErr>;
}
#[derive(Debug, Clone, PartialEq)]
pub struct Persisted {
    /// verified | unverified | spooled | refused. Only `verified` may be shown as saved.
    pub state: &'static str,
    pub id: Option<u64>,
    pub duplicate: bool,
    pub reason: String,
    pub readback: Value,
}
impl Persisted {
    pub fn verified(&self) -> bool {
        self.state == "verified"
    }
    pub fn to_json(&self) -> Value {
        json!({"state": self.state, "verified": self.verified(), "node_id": self.id, "duplicate": self.duplicate, "reason": self.reason, "readback": self.readback})
    }
}
/// Save, then READ BACK BY ID and compare namespace and content sha256. An ack without a positive id, a failed read-back or any
/// mismatch is `unverified`: the caller must not treat the finding as stored.
pub fn persist(sink: &mut dyn Sink, d: &NodeDraft) -> Persisted {
    let mk = |state: &'static str, id: Option<u64>, dup: bool, reason: &str, rb: Value| Persisted {
        state,
        id,
        duplicate: dup,
        reason: clip(reason, 160),
        readback: rb,
    };
    let ack = match sink.save(d) {
        Err(SinkErr::Unavailable(m)) => {
            return mk(
                "spooled",
                None,
                false,
                &format!("engine unavailable: {m}"),
                Value::Null,
            )
        }
        Err(SinkErr::Refused(m)) => {
            return mk(
                "refused",
                None,
                false,
                &format!("refused: {m}"),
                Value::Null,
            )
        }
        Ok(a) => a,
    };
    if ack.id == 0 {
        return mk(
            "unverified",
            None,
            ack.duplicate,
            "ack carried no positive id",
            Value::Null,
        );
    }
    match sink.read(ack.id) {
        Err(e) => mk(
            "unverified",
            Some(ack.id),
            ack.duplicate,
            &format!("read-back by id failed: {e:?}"),
            json!({"by_id": ack.id, "ok": false}),
        ),
        Ok(n) => {
            let (id_ok, ns_ok, sha_ok) = (
                n.id == ack.id,
                n.namespace == d.namespace,
                sha_hex(n.content.as_bytes()) == sha_hex(d.content.as_bytes()),
            );
            let rb = json!({"by_id": ack.id, "id_match": id_ok, "namespace_match": ns_ok, "content_sha_match": sha_ok, "bytes": n.content.len()});
            if id_ok && ns_ok && sha_ok {
                mk(
                    "verified",
                    Some(ack.id),
                    ack.duplicate,
                    "read back by id; namespace and content sha256 match",
                    rb,
                )
            } else {
                mk(
                    "unverified",
                    Some(ack.id),
                    ack.duplicate,
                    "read-back differs from what was saved",
                    rb,
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------- room projection
#[derive(Debug, Clone, PartialEq)]
pub struct RoomPost {
    pub room: String,
    pub handoff_key: String,
    pub text: String,
    pub wake_on_ack: bool,
}
impl RoomPost {
    pub fn to_json(&self) -> Value {
        json!({"room": self.room, "handoff_key": self.handoff_key, "text": self.text, "wake_on_ack": self.wake_on_ack})
    }
}
pub fn room_name_ok(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= 64
        && r.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn h8(v: &Value) -> &str {
    let s = v.as_str().unwrap_or("");
    let mut end = s.len().min(8);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
/// A POINTER, not a dump: finding id, op, severity, node id + trust state, the one-line summary, <=6 refs, 8-hex hashes.
/// Warning/critical findings address `@primary` (wake-worthy); info/notice are transcript only. Only critical asks for a wake on ack.
pub fn project(finding: &Value, p: &Persisted, room: &str) -> Result<RoomPost, String> {
    if !room_name_ok(room) {
        return Err("invalid room name".into());
    }
    let node = match (p.state, p.id) {
        ("verified", Some(id)) => format!("node=#{id} VERIFIED"),
        ("unverified", Some(id)) => format!("node=#{id} UNVERIFIED({})", clip(&p.reason, 40)),
        ("spooled", _) => "node=SPOOLED(not saved yet)".into(),
        _ => format!("node=NOT SAVED({})", clip(&p.reason, 40)),
    };
    let sev = finding["severity"].as_str().unwrap_or("info");
    let refs: Vec<&str> = finding["evidence_refs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .take(6)
        .collect();
    let r = &finding["receipt"];
    let text = format!(
        "{}[finding {} {} sev={} {}] {}{} | args={} out={}",
        if matches!(sev, "warning" | "critical") {
            "@primary "
        } else {
            ""
        },
        finding["id"].as_str().unwrap_or("?"),
        finding["op"].as_str().unwrap_or("?"),
        sev,
        node,
        finding["summary"].as_str().unwrap_or(""),
        if refs.is_empty() {
            String::new()
        } else {
            format!(" | refs: {}", refs.join(", "))
        },
        h8(&r["args_sha256"]),
        h8(&r["output_sha256"])
    );
    Ok(RoomPost {
        room: room.into(),
        handoff_key: format!("scripted_tools-{}", finding["id"].as_str().unwrap_or("x")),
        text: clip(&text, MAX_ROOM_TEXT),
        wake_on_ack: sev == "critical",
    })
}
/// What a delegated child hands back to its parent: ids and trust state only (<= 700 bytes), never the finding body.
pub fn child_report(finding: &Value, p: &Persisted, who: &Caller, lin: &Lineage) -> Option<Value> {
    if who.lead {
        return None;
    }
    Some(
        json!({"schema": SCHEMA_CHILD_REPORT, "child": who.actor(), "parent": lin.parent.clone().unwrap_or_else(|| "lead".into()), "task_id": lin.task_id, "finding_id": finding["id"], "op": finding["op"],
        "severity": finding["severity"], "summary": clip(finding["summary"].as_str().unwrap_or(""), 160), "node_id": p.id, "state": p.state, "verified": p.verified()}),
    )
}

pub trait RoomOut {
    fn send(&mut self, post: &RoomPost) -> Result<Value, String>;
}
pub struct Recorded {
    pub finding: Value,
    pub persisted: Persisted,
    pub room_post: Option<RoomPost>,
    pub room_ack: Option<Result<Value, String>>,
    pub child_report: Option<Value>,
}
impl Recorded {
    pub fn to_json(&self) -> Value {
        json!({"finding": self.finding, "persisted": self.persisted.to_json(), "room": self.room_post.as_ref().map(RoomPost::to_json),
            "room_ack": self.room_ack.as_ref().map(|r| match r { Ok(v) => json!({"ok": true, "ack": v}), Err(e) => json!({"ok": false, "error": clip(e, 120)}) }), "child_report": self.child_report})
    }
}
/// Op result -> finding -> node (save + read-back) -> room projection (+ send when a room is given) -> child report.
pub fn record(
    run: &OpRun,
    who: &Caller,
    lin: &Lineage,
    sink: &mut dyn Sink,
    base: &str,
    room: Option<(&str, &mut dyn RoomOut)>,
) -> Result<Recorded, String> {
    let finding = make_finding(run, who, lin);
    let draft = to_node(&finding, base, who)?;
    let persisted = persist(sink, &draft);
    let (mut room_post, mut room_ack) = (None, None);
    if let Some((name, out)) = room {
        let post = project(&finding, &persisted, name)?;
        room_ack = Some(out.send(&post));
        room_post = Some(post);
    }
    let child_report = child_report(&finding, &persisted, who, lin);
    Ok(Recorded {
        finding,
        persisted,
        room_post,
        room_ack,
        child_report,
    })
}

// ---------------------------------------------------------------------------------------------- in-memory sinks (tests, --dry-run)
#[derive(Default)]
pub struct MemSink {
    pub nodes: BTreeMap<u64, NodeView>,
    pub keys: BTreeMap<String, u64>,
    pub mode: String,
    pub saves: u32,
}
impl Sink for MemSink {
    fn save(&mut self, d: &NodeDraft) -> Result<SaveAck, SinkErr> {
        self.saves += 1;
        match self.mode.as_str() {
            "down" => return Err(SinkErr::Unavailable("connection refused".into())),
            "refuse" => return Err(SinkErr::Refused("secret_refused".into())),
            "zero" => {
                return Ok(SaveAck {
                    id: 0,
                    duplicate: false,
                })
            }
            _ => {}
        }
        if let Some(id) = self
            .keys
            .get(&format!("{}\0{}", d.namespace, d.idempotency_key))
        {
            return Ok(SaveAck {
                id: *id,
                duplicate: true,
            });
        }
        let id = self.nodes.len() as u64 + 1;
        let content = if self.mode == "corrupt" {
            format!("{}x", d.content)
        } else {
            d.content.clone()
        };
        let ns = if self.mode == "wrongns" {
            "other/ns".to_string()
        } else {
            d.namespace.clone()
        };
        self.nodes.insert(
            id,
            NodeView {
                id,
                namespace: ns,
                content,
            },
        );
        self.keys
            .insert(format!("{}\0{}", d.namespace, d.idempotency_key), id);
        Ok(SaveAck {
            id,
            duplicate: false,
        })
    }
    fn read(&mut self, id: u64) -> Result<NodeView, SinkErr> {
        if self.mode == "noread" {
            return Err(SinkErr::Unavailable("read timed out".into()));
        }
        self.nodes
            .get(&id)
            .cloned()
            .ok_or_else(|| SinkErr::Refused("404".into()))
    }
}
#[derive(Default)]
pub struct MemRoom {
    pub sent: Vec<RoomPost>,
    pub fail: bool,
}
impl RoomOut for MemRoom {
    fn send(&mut self, post: &RoomPost) -> Result<Value, String> {
        if self.fail {
            return Err("room store unavailable".into());
        }
        self.sent.push(post.clone());
        Ok(json!({"seq": self.sent.len(), "duplicate": false}))
    }
}

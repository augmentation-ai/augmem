//! IN-ENGINE RECALL TUNER (recall self-tuning).
//!
//! Folds an external periodic tuning script into the
//! engine as an in-process background thread with its own persisted state.
//! The engine is the source of truth; the harness only reads `GET /tuner`.
//!
//! MEASUREMENT reproduces the gold-v2 producer that measure.sh reads
//! (recall-monitor run.py + score2.py): 66 cases, `GET /context` with k=6,
//! deadline_ms=20000 and the default exclude_ns; same verdict rules
//! (must_rank_above / expected_abstain / relevant_ids top5 / relevant_any_ids
//! top5). The thread calls its OWN listener over loopback, so it measures the
//! exact served path; probes carry `tuner_probe=1` so they write no SRS
//! evidence and touch no session trail. No LLM anywhere.
//!
//! TUNING policy: one knob per run; bounded steps (depth ±1 in
//! [4,10], budget ±10% in [1024,4096] tokens); a candidate is SHADOW-measured
//! (explicit k/budget_bytes, no live effect) and adopted only if its objective
//! does not drop below the live config and stays >= the floor (0.9848 =
//! 65/66 by default); an adopted change is re-checked on the next run and
//! reverted if the objective fell by more than the resolution (1/n);
//! CANNOT_TELL (any request error, or gold file unreadable) never changes
//! anything. Deterministic: fixed case order, no RNG.
//!
//! SAFETY: `SUBSTRATE_TUNER=1` to enable (default off = static defaults,
//! `tuner_source:"default"`, byte-identical serving). State file
//! `SUBSTRATE_TUNER_STATE`; missing/corrupt/out-of-bounds state => static
//! defaults. Gold set `SUBSTRATE_TUNER_GOLD` (recall-gold-v2-proposal.json).
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, RwLock};

pub const DEFAULT_DEPTH: usize = 6;
pub const DEFAULT_BUDGET_TOKENS: usize = 1536;
pub const DEPTH_MIN: usize = 4;
pub const DEPTH_MAX: usize = 10;
pub const BUDGET_MIN: usize = 1024;
pub const BUDGET_MAX: usize = 4096;
pub const DEFAULT_EXCLUDE_NS: &str = "theory/,corpus/,library/,meta/handoffs/default/,system/conversations/agent-a-code/,system/agent-a-code/,desktop-a/,conversations/agent-a-code/,conversations/desktop-a/";

#[derive(Debug, Clone)]
pub struct Effective {
    pub depth: Option<usize>,
    pub budget_tokens: Option<usize>,
    pub rev: u64,
    pub source: &'static str,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Metrics {
    pub pass_at_6: Option<f64>,
    pub recall_r10: Option<f64>,
    pub n: usize,
    pub hits_at_6: usize,
    pub hits_r10: usize,
    /// objective at the live tuned config (== pass_at_6 at defaults)
    pub objective: Option<f64>,
    pub state: String,
    pub evidence: String,
    pub failed_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Pending {
    pub from_depth: usize,
    pub from_budget: usize,
    pub baseline_objective: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct State {
    pub schema: String,
    pub rev: u64,
    pub last_run_at: Option<i64>,
    pub next_run_at: Option<i64>,
    pub depth: usize,
    pub budget_tokens: usize,
    pub metrics: Metrics,
    pub r10_baseline: Option<f64>,
    pub pending: Option<Pending>,
    pub history: Vec<String>,
}

impl Default for State {
    fn default() -> Self {
        State {
            schema: "augmem.tuner/1".into(),
            rev: 0,
            last_run_at: None,
            next_run_at: None,
            depth: DEFAULT_DEPTH,
            budget_tokens: DEFAULT_BUDGET_TOKENS,
            metrics: Metrics::default(),
            r10_baseline: None,
            pending: None,
            history: vec![],
        }
    }
}

impl State {
    pub fn in_bounds(&self) -> bool {
        (DEPTH_MIN..=DEPTH_MAX).contains(&self.depth)
            && (BUDGET_MIN..=BUDGET_MAX).contains(&self.budget_tokens)
    }
}

fn cur() -> &'static RwLock<Option<State>> {
    static C: std::sync::OnceLock<RwLock<Option<State>>> = std::sync::OnceLock::new();
    C.get_or_init(|| RwLock::new(None))
}

pub fn enabled() -> bool {
    std::env::var("SUBSTRATE_TUNER").as_deref() == Ok("1")
}
fn state_path() -> Option<std::path::PathBuf> {
    std::env::var("SUBSTRATE_TUNER_STATE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(Into::into)
}
fn gold_path() -> Option<std::path::PathBuf> {
    crate::encode::env_augmem_or_legacy("TUNER_GOLD").map(Into::into)
}
fn env_i64(k: &str, d: i64) -> i64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}
fn floor() -> f64 {
    std::env::var("SUBSTRATE_TUNER_FLOOR")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(65.0 / 66.0)
}

pub fn load(path: &std::path::Path) -> Option<State> {
    let s: State = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    s.in_bounds().then_some(s)
}
pub fn save(path: &std::path::Path, s: &State) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(s).unwrap_or_default())?;
    std::fs::rename(tmp, path)
}

/// What `/context` uses this request. Disabled or no valid state => None (static defaults).
pub fn effective() -> Effective {
    if !enabled() {
        return Effective {
            depth: None,
            budget_tokens: None,
            rev: 0,
            source: "default",
        };
    }
    match cur().read().ok().and_then(|g| g.clone()) {
        Some(s) if s.in_bounds() && s.rev > 0 => Effective {
            depth: Some(s.depth),
            budget_tokens: Some(s.budget_tokens),
            rev: s.rev,
            source: "tuned",
        },
        Some(s) => Effective {
            depth: None,
            budget_tokens: None,
            rev: s.rev,
            source: "default",
        },
        None => Effective {
            depth: None,
            budget_tokens: None,
            rev: 0,
            source: "default",
        },
    }
}

pub fn route(_path: &str) -> (u16, serde_json::Value) {
    let e = effective();
    let s = cur()
        .read()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default();
    (
        200,
        serde_json::json!({
            "rev": s.rev, "last_run_at": s.last_run_at, "next_run_at": s.next_run_at,
            "depth": e.depth.unwrap_or(DEFAULT_DEPTH), "budget_tokens": e.budget_tokens.unwrap_or(DEFAULT_BUDGET_TOKENS),
            "metrics": {"pass_at_6": s.metrics.pass_at_6, "recall_r10": s.metrics.recall_r10, "n": s.metrics.n,
                        "hits_at_6": s.metrics.hits_at_6, "objective": s.metrics.objective, "state": s.metrics.state,
                        "evidence": s.metrics.evidence, "failed_ids": s.metrics.failed_ids, "r10_baseline": s.r10_baseline},
            "source": e.source, "enabled": enabled(),
            "tuned": {"depth": s.depth, "budget_tokens": s.budget_tokens, "pending": s.pending},
            "history": s.history,
        }),
    )
}
pub fn health() -> serde_json::Value {
    let e = effective();
    serde_json::json!({"rev": e.rev, "source": e.source})
}

// ---------------------------------------------------------------- scoring
/// Port of score2.py `score()`; returns PASS?
pub fn score(case: &serde_json::Value, resp: &serde_json::Value) -> bool {
    let ids: Vec<u64> = resp["ids"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
        .unwrap_or_default();
    let rank = |g: u64| ids.iter().position(|x| *x == g);
    let exp = &case["expected"];
    let top5: Vec<u64> = ids.iter().take(5).copied().collect();
    let gl = |v: &serde_json::Value| -> Vec<u64> {
        v.as_array()
            .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
            .unwrap_or_default()
    };
    if let Some(m) = exp.get("must_rank_above").and_then(|v| v.as_array()) {
        let (c, s) = (
            m.first().and_then(|x| x.as_u64()),
            m.get(1).and_then(|x| x.as_u64()),
        );
        let (rc, rs) = (c.and_then(rank), s.and_then(rank));
        return match (rc, rs) {
            (Some(_), None) => true,
            (_, None) => false,
            (None, _) => false,
            (Some(a), Some(b)) => a < b,
        };
    }
    if exp
        .get("expected_abstain")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return ids.is_empty() || resp["abstain"].as_bool() == Some(true);
    }
    if let Some(g) = exp.get("relevant_ids") {
        let g = gl(g);
        return g.iter().all(|x| top5.contains(x));
    }
    if let Some(g) = exp.get("relevant_any_ids") {
        let g = gl(g);
        return g.iter().any(|x| top5.contains(x));
    }
    false
}

fn urlenc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                o.push(b as char)
            }
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn http_get(port: u16, path: &str, timeout_s: u64) -> Result<serde_json::Value, String> {
    use std::io::{Read, Write};
    const MAX_TUNER_HTTP_BYTES: u64 = 16 * 1024 * 1024;
    if !path.starts_with('/') || path.bytes().any(|b| b < 0x20 || b == 0x7f || b == b' ') {
        return Err("invalid HTTP request path".to_string());
    }
    let mut st = std::net::TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    st.set_read_timeout(Some(std::time::Duration::from_secs(timeout_s)))
        .ok();
    write!(
        st,
        "GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    st.take(MAX_TUNER_HTTP_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_TUNER_HTTP_BYTES {
        return Err("HTTP response exceeds 16 MiB limit".to_string());
    }
    let i = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no header end")?;
    serde_json::from_slice(&buf[i + 4..]).map_err(|e| e.to_string())
}

/// One gold pass. Ok((hits, n, failed_ids)) or Err(CANNOT_TELL reason).
pub fn gold_pass(
    port: u16,
    cases: &[serde_json::Value],
    k: usize,
    budget_bytes: Option<usize>,
) -> Result<(usize, usize, Vec<String>), String> {
    let excl = std::env::var("SUBSTRATE_TUNER_EXCLUDE_NS")
        .unwrap_or_else(|_| DEFAULT_EXCLUDE_NS.to_string());
    let mut hits = 0;
    let mut failed = vec![];
    for c in cases {
        let q = c["query"].as_str().unwrap_or("");
        let mut p = format!(
            "/context?q={}&k={k}&deadline_ms=20000&tuner_probe=1",
            urlenc(q)
        );
        if !excl.is_empty() {
            p.push_str(&format!("&exclude_ns={}", urlenc(&excl)));
        }
        if let Some(b) = budget_bytes {
            p.push_str(&format!("&budget_bytes={b}"));
        }
        let r = http_get(port, &p, 40).map_err(|e| format!("case {}: {e}", c["id"]))?;
        if r.get("error").is_some() {
            return Err(format!("case {}: engine error {}", c["id"], r["error"]));
        }
        if score(c, &r) {
            hits += 1
        } else {
            failed.push(c["id"].as_str().unwrap_or("?").to_string())
        }
    }
    Ok((hits, cases.len(), failed))
}

pub fn load_cases() -> Result<Vec<serde_json::Value>, String> {
    let p = gold_path().ok_or("AUGMEM_TUNER_GOLD unset")?;
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?)
            .map_err(|e| e.to_string())?;
    let c = v["cases"].as_array().cloned().ok_or("no cases[]")?;
    if c.is_empty() {
        return Err("empty gold set".into());
    }
    Ok(c)
}

/// The decision rule, separated from I/O so it is unit-tested.
/// `measure(depth, budget_tokens) -> Result<objective>`.
pub fn step(
    mut s: State,
    now: i64,
    period: i64,
    m6: Result<(usize, usize, Vec<String>), String>,
    r10: Result<(usize, usize), String>,
    measure: &mut dyn FnMut(usize, usize) -> Result<f64, String>,
) -> State {
    s.last_run_at = Some(now);
    s.next_run_at = Some(now + period);
    fn push(h: &mut Vec<String>, m: String) {
        h.push(m);
        if h.len() > 20 {
            h.remove(0);
        }
    }
    let (h6, n, failed) = match m6 {
        Ok(x) => x,
        Err(e) => {
            s.metrics.state = "CANNOT_TELL".into();
            s.metrics.evidence = e.clone();
            s.metrics.pass_at_6 = None;
            s.metrics.objective = None;
            push(
                &mut s.history,
                format!("{now}: CANNOT_TELL ({e}); no change"),
            );
            return s;
        }
    };
    let res = 1.0 / n.max(1) as f64;
    let p6 = h6 as f64 / n as f64;
    s.metrics = Metrics {
        pass_at_6: Some(p6),
        n,
        hits_at_6: h6,
        failed_ids: failed,
        state: "OK".into(),
        evidence: format!("gold-v2 n={n} k=6 via own /context"),
        ..Default::default()
    };
    if let Ok((h10, n10)) = r10 {
        s.metrics.recall_r10 = Some(h10 as f64 / n10 as f64);
        s.metrics.hits_r10 = h10;
        if s.r10_baseline.is_none() {
            s.r10_baseline = s.metrics.recall_r10;
        }
    }
    let live = if s.depth == DEFAULT_DEPTH && s.budget_tokens == DEFAULT_BUDGET_TOKENS {
        Ok(p6)
    } else {
        measure(s.depth, s.budget_tokens)
    };
    let Ok(obj) = live else {
        s.metrics.state = "CANNOT_TELL".into();
        push(
            &mut s.history,
            format!("{now}: objective CANNOT_TELL; no change"),
        );
        return s;
    };
    s.metrics.objective = Some(obj);
    s.rev += 1;
    // 1. re-check last run's adoption against its pre-change baseline
    if let Some(p) = s.pending.take() {
        if p.baseline_objective - obj > res + 1e-9 {
            push(&mut s.history, format!("{now}: REVERT depth {}->{} budget {}->{} (objective {obj:.4} < baseline {:.4} - res)", s.depth, p.from_depth, s.budget_tokens, p.from_budget, p.baseline_objective));
            s.depth = p.from_depth;
            s.budget_tokens = p.from_budget;
        } else {
            push(
                &mut s.history,
                format!(
                    "{now}: KEPT depth {} budget {} (objective {obj:.4} vs baseline {:.4})",
                    s.depth, s.budget_tokens, p.baseline_objective
                ),
            );
        }
        return s; // never grade and propose in the same run
    }
    // 2. propose ONE bounded step and shadow-measure it
    let fl = floor();
    let up = obj < fl;
    let knobs: [u8; 2] = if s.rev.is_multiple_of(2) {
        [0, 1]
    } else {
        [1, 0]
    };
    let mut cand = None;
    for kn in knobs {
        let (d, b) = match (kn, up) {
            (0, true) => (s.depth + 1, s.budget_tokens),
            (0, false) => (s.depth.saturating_sub(1), s.budget_tokens),
            (_, true) => (s.depth, (s.budget_tokens * 11 / 10).min(BUDGET_MAX)),
            (_, false) => (s.depth, (s.budget_tokens * 9 / 10).max(BUDGET_MIN)),
        };
        if (DEPTH_MIN..=DEPTH_MAX).contains(&d)
            && (BUDGET_MIN..=BUDGET_MAX).contains(&b)
            && (d, b) != (s.depth, s.budget_tokens)
        {
            cand = Some((d, b));
            break;
        }
    }
    let Some((d, b)) = cand else {
        push(&mut s.history, format!("{now}: at bounds; no candidate"));
        return s;
    };
    match measure(d, b) {
        Ok(c) if (up && c > obj + res - 1e-9) || (!up && c + 1e-9 >= obj && c + 1e-9 >= fl) => {
            push(&mut s.history, format!("{now}: ADOPT depth {}->{d} budget {}->{b} (shadow {c:.4} vs live {obj:.4})", s.depth, s.budget_tokens));
            s.pending = Some(Pending { from_depth: s.depth, from_budget: s.budget_tokens, baseline_objective: obj });
            s.depth = d; s.budget_tokens = b;
        }
        Ok(c) => push(&mut s.history, format!("{now}: REJECT depth {d} budget {b} (shadow {c:.4} vs live {obj:.4}, floor {fl:.4})")),
        Err(e) => push(&mut s.history, format!("{now}: candidate CANNOT_TELL ({e}); no change")),
    }
    s
}

pub fn run_once(port: u16) -> State {
    let now = crate::supersede::now_secs();
    let period = env_i64("SUBSTRATE_TUNER_PERIOD_SECS", 21_600).clamp(60, 7 * 86_400);
    let prev = cur()
        .read()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default();
    let cases = load_cases();
    let (m6, r10) = match &cases {
        Err(e) => (
            Err(format!("gold unreadable: {e}")),
            Err("gold".to_string()),
        ),
        Ok(c) => (
            gold_pass(port, c, 6, None),
            gold_pass(port, c, 10, None).map(|(h, n, _)| (h, n)),
        ),
    };
    let cs = cases.unwrap_or_default();
    let mut measure = |d: usize, b: usize| {
        gold_pass(port, &cs, d, Some(b * 4)).map(|(h, n, _)| h as f64 / n as f64)
    };
    let next = step(prev, now, period, m6, r10, &mut measure);
    if let Some(p) = state_path() {
        if let Err(e) = save(&p, &next) {
            eprintln!("augmem: tuner state save failed: {e}");
        }
    }
    if let Ok(mut g) = cur().write() {
        *g = Some(next.clone());
    }
    next
}

pub fn start(_store: Arc<Mutex<Store>>, port: u16) {
    if !enabled() {
        return;
    }
    let st = state_path().and_then(|p| load(&p));
    if let Ok(mut g) = cur().write() {
        *g = st;
    }
    let first = env_i64("SUBSTRATE_TUNER_FIRST_DELAY_SECS", 600).clamp(5, 86_400) as u64;
    let _ = std::thread::Builder::new()
        .name("recall-tuner".into())
        .spawn(move || {
            // resume schedule from persisted next_run_at when present
            let mut wait = first;
            if let Some(n) = cur()
                .read()
                .ok()
                .and_then(|g| g.as_ref().and_then(|s| s.next_run_at))
            {
                wait = (n - crate::supersede::now_secs()).clamp(first as i64, 7 * 86_400) as u64;
            }
            loop {
                std::thread::sleep(std::time::Duration::from_secs(wait));
                let s = run_once(port);
                wait = (s.next_run_at.unwrap_or(0) - crate::supersede::now_secs())
                    .clamp(60, 7 * 86_400) as u64;
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn ok(h: usize) -> Result<(usize, usize, Vec<String>), String> {
        Ok((h, 66, vec![]))
    }

    #[test]
    fn score_matches_score2_rules() {
        assert!(score(
            &json!({"expected":{"relevant_any_ids":[5,9]}}),
            &json!({"ids":[1,2,3,4,9,5]})
        ));
        assert!(
            !score(
                &json!({"expected":{"relevant_any_ids":[5]}}),
                &json!({"ids":[1,2,3,4,9,5]})
            ),
            "rank 6 is outside top5"
        );
        assert!(score(
            &json!({"expected":{"relevant_ids":[1,2]}}),
            &json!({"ids":[2,1]})
        ));
        assert!(!score(
            &json!({"expected":{"relevant_ids":[1,7]}}),
            &json!({"ids":[2,1]})
        ));
        assert!(score(
            &json!({"expected":{"expected_abstain":true}}),
            &json!({"ids":[]})
        ));
        assert!(!score(
            &json!({"expected":{"expected_abstain":true}}),
            &json!({"ids":[3]})
        ));
        assert!(score(
            &json!({"expected":{"must_rank_above":[1,2]}}),
            &json!({"ids":[1,2]})
        ));
        assert!(
            score(
                &json!({"expected":{"must_rank_above":[1,2]}}),
                &json!({"ids":[1]})
            ),
            "vacuous pass"
        );
        assert!(!score(
            &json!({"expected":{"must_rank_above":[1,2]}}),
            &json!({"ids":[2,1]})
        ));
        assert!(!score(
            &json!({"expected":{"must_rank_above":[1,2]}}),
            &json!({"ids":[]})
        ));
    }

    #[test]
    fn cannot_tell_never_changes_config() {
        let s = State {
            depth: 7,
            budget_tokens: 2000,
            rev: 3,
            ..Default::default()
        };
        let n = step(
            s.clone(),
            100,
            60,
            Err("timeout".into()),
            Err("x".into()),
            &mut |_, _| panic!("no measuring"),
        );
        assert_eq!((n.depth, n.budget_tokens, n.rev), (7, 2000, 3));
        assert_eq!(n.metrics.state, "CANNOT_TELL");
        assert!(n.metrics.pass_at_6.is_none(), "blindness is null, never 0");
    }

    #[test]
    fn reproduces_pass_at_6_and_adopts_only_bounded_non_regressing_step() {
        let s = State::default();
        let mut calls = vec![];
        let n = step(s, 100, 60, ok(65), Ok((66, 66)), &mut |d, b| {
            calls.push((d, b));
            Ok(65.0 / 66.0)
        });
        assert!((n.metrics.pass_at_6.unwrap() - 0.9848).abs() < 1e-4);
        assert_eq!(calls.len(), 1, "exactly one shadow candidate");
        let (d, b) = calls[0];
        assert!(d == 6 || b == 1536, "one knob only");
        assert!(n.pending.is_some());
        assert!(n.in_bounds());
    }

    #[test]
    fn rejects_candidate_that_drops_and_reverts_adopted_regression() {
        let n = step(
            State::default(),
            100,
            60,
            ok(65),
            Ok((66, 66)),
            &mut |_, _| Ok(60.0 / 66.0),
        );
        assert_eq!(
            (n.depth, n.budget_tokens),
            (DEFAULT_DEPTH, DEFAULT_BUDGET_TOKENS)
        );
        assert!(n.pending.is_none());
        // adopted last run; now it measures 2 cases worse -> revert
        let s = State {
            depth: 5,
            budget_tokens: 1536,
            rev: 1,
            pending: Some(Pending {
                from_depth: 6,
                from_budget: 1536,
                baseline_objective: 65.0 / 66.0,
            }),
            ..Default::default()
        };
        let n = step(
            s,
            200,
            60,
            ok(65),
            Ok((66, 66)),
            &mut |_, _| Ok(63.0 / 66.0),
        );
        assert_eq!(n.depth, 6, "reverted");
        assert!(n.pending.is_none());
        // within resolution -> kept
        let s = State {
            depth: 5,
            budget_tokens: 1536,
            rev: 1,
            pending: Some(Pending {
                from_depth: 6,
                from_budget: 1536,
                baseline_objective: 65.0 / 66.0,
            }),
            ..Default::default()
        };
        let n = step(
            s,
            200,
            60,
            ok(65),
            Ok((66, 66)),
            &mut |_, _| Ok(64.0 / 66.0),
        );
        assert_eq!(n.depth, 5, "a one-case move is inside resolution: kept");
    }

    #[test]
    fn deterministic() {
        let f = || {
            step(
                State::default(),
                100,
                60,
                ok(65),
                Ok((66, 66)),
                &mut |d, b| Ok(((d * 7 + b) % 3) as f64 / 3.0 * 0.0 + 65.0 / 66.0),
            )
        };
        assert_eq!(f(), f());
    }

    #[test]
    fn missing_or_out_of_bounds_state_falls_back() {
        let dir = std::env::temp_dir().join(format!("tuner-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("s.json");
        assert!(load(&p).is_none(), "missing");
        std::fs::write(&p, b"{not json").unwrap();
        assert!(load(&p).is_none(), "corrupt");
        let bad = State {
            depth: 99,
            ..Default::default()
        };
        save(&p, &bad).unwrap();
        assert!(load(&p).is_none(), "out of bounds");
        let good = State {
            depth: 7,
            rev: 2,
            ..Default::default()
        };
        save(&p, &good).unwrap();
        assert_eq!(load(&p).unwrap(), good, "persisted state round-trips");
        // disabled => static defaults regardless of state
        assert_eq!(effective().source, "default");
    }
}

//! r24 recall-fresh helpers (engine-r24-recall-fresh). EVERY behaviour here is behind an env flag and DEFAULT OFF;
//! with no flag set the engine is byte-identical to r23.
//!
//!  SUBSTRATE_NS_MULTI=1|error      /context `ns=a,b` scopes to the UNION of the listed subtrees (1) or answers 400 (error).
//!  SUBSTRATE_RECENCY=1             enables `since=`, `fresh=` request params and the env defaults below:
//!      SUBSTRATE_RECENCY_PRIOR     w >= 0: multiplicative fused-score prior 1 + w * 2^(-age_days / HALF_DAYS)
//!      SUBSTRATE_RECENCY_HALF_DAYS prior half-life (default 3)
//!      SUBSTRATE_RECENCY_SLOTS     N: guarantee N candidates younger than RECENCY_DAYS (default 3) in the rerank pool
//!      SUBSTRATE_RECENCY_SLOT_POS  pool position where guaranteed fresh candidates are inserted (default 8 = after the
//!                                  first soft-rerank chunk, so a partial rerank still scores them)
//!      SUBSTRATE_RECENCY_WIDE      fused candidates fetched and age-checked (default 150, 40..400)
//!  SUBSTRATE_ABSTAIN_SOFT=1        entity abstain only when >= SUBSTRATE_ABSTAIN_SOFT_FRAC (default 0.5) of the query's
//!                                  entity terms are absent from every candidate; otherwise degrade to the known terms.
//!  SUBSTRATE_V3_PARTIAL_KEEP=1     no low_margin tail drop when the rerank outcome is model_partial.
//!  SUBSTRATE_RERANK_SOFT_STRICT=1  rerank_soft_ms is honoured per small adaptive chunk (kalm_wire).
//!  SUBSTRATE_CTX_PRIO=1            `prio=interactive` on /context: queue-jump + SUBSTRATE_CTX_PRIO_EXTRA (default 1)
//!                                  reserved slot + precedence at the model scoring lock over non-priority requests.
//!  SUBSTRATE_INGEST_STATUS_FRESH=1 /ingest-status runs the bounded delta catch-up and reports recallable_* fields.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn flag(k: &str) -> bool {
    std::env::var(k).map(|v| v.trim() == "1").unwrap_or(false)
}
fn envf(k: &str, d: f64) -> f64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(d)
}
fn envn(k: &str, d: usize) -> usize {
    std::env::var(k)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(d)
}

// ---------------------------------------------------------------------------------------------- namespaces
/// 0 = off (r23: a comma list silently matches nothing), 1 = union scope, 2 = loud 400.
pub fn ns_multi_mode() -> u8 {
    match std::env::var("SUBSTRATE_NS_MULTI")
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        Ok("1") | Ok("on") | Ok("true") => 1,
        Ok("error") | Ok("loud") => 2,
        _ => 0,
    }
}
pub fn split_ns(ns: &str) -> Vec<String> {
    let mut v: Vec<String> = vec![];
    for p in ns.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !v.iter().any(|x| x == p) {
            v.push(p.to_string());
        }
    }
    v
}
/// Union of per-namespace ranked lists: best score first (scoped RRF scores are comparable across lists because each is
/// a fusion of at most 200+200 ranks), ties by id, de-duplicated.
pub fn merge_scoped(lists: Vec<Vec<(u64, f64)>>, take: usize) -> Vec<(u64, f64)> {
    let mut best: std::collections::HashMap<u64, f64> = Default::default();
    for l in lists {
        for (id, s) in l {
            let e = best.entry(id).or_insert(f64::NEG_INFINITY);
            if (s.is_finite() && (!e.is_finite() || s > *e)) || (!e.is_finite() && s.is_nan()) {
                *e = s;
            }
        }
    }
    let mut v: Vec<(u64, f64)> = best.into_iter().collect();
    v.sort_by(|a, b| match (a.1.is_finite(), b.1.is_finite()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => a.0.cmp(&b.0),
        (true, true) => b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)),
    });
    v.truncate(take);
    v
}

// ---------------------------------------------------------------------------------------------- recency
#[derive(Clone, Debug, Default)]
pub struct Cfg {
    pub since: Option<i64>,
    pub prior_w: f64,
    pub half_days: f64,
    pub slots: usize,
    pub slot_days: f64,
    pub slot_pos: usize,
    pub wide: usize,
}
impl Cfg {
    pub fn active(&self) -> bool {
        self.since.is_some() || self.prior_w > 0.0 || self.slots > 0
    }
}
pub fn recency_enabled() -> bool {
    flag("SUBSTRATE_RECENCY")
}
/// `since`: unix seconds, or `<n>d` / `<n>h` / `<n>m` relative to `now`. Garbage => None.
pub fn parse_since(v: &str, now: i64) -> Option<i64> {
    let v = v.trim();
    if v.is_empty() || !v.is_ascii() {
        return None;
    }
    let (num, unit) = v.split_at(v.len() - 1);
    let rel = |mult: i64| {
        num.parse::<f64>()
            .ok()
            .map(|x| x * mult as f64)
            .filter(|x| x.is_finite() && *x >= 0.0 && *x < i64::MAX as f64)
            .and_then(|x| now.checked_sub(x as i64))
    };
    match unit {
        "d" => rel(86_400),
        "h" => rel(3_600),
        "m" => rel(60),
        _ => v.parse::<i64>().ok().filter(|t| *t > 0),
    }
}
/// Build the request config. Returns the all-off default when SUBSTRATE_RECENCY is not 1.
pub fn cfg_from(
    since: Option<&str>,
    fresh_slots: Option<usize>,
    fresh_days: Option<f64>,
    now: i64,
) -> Cfg {
    if !recency_enabled() {
        return Cfg::default();
    }
    Cfg {
        since: since.and_then(|s| parse_since(s, now)),
        prior_w: envf("SUBSTRATE_RECENCY_PRIOR", 0.0).clamp(0.0, 5.0),
        half_days: envf("SUBSTRATE_RECENCY_HALF_DAYS", 3.0).clamp(0.05, 365.0),
        slots: fresh_slots
            .unwrap_or_else(|| envn("SUBSTRATE_RECENCY_SLOTS", 0))
            .min(16),
        slot_days: fresh_days
            .unwrap_or_else(|| envf("SUBSTRATE_RECENCY_DAYS", 3.0))
            .clamp(0.05, 3650.0),
        slot_pos: envn("SUBSTRATE_RECENCY_SLOT_POS", 8),
        wide: envn("SUBSTRATE_RECENCY_WIDE", 150).clamp(40, 400),
    }
}
/// Pure core (tested): `items` = (id, fused score, created_at). Returns the new pool and a report.
pub fn adjust_items(
    items: Vec<(u64, f64, i64)>,
    pool: usize,
    now: i64,
    cfg: &Cfg,
) -> (Vec<(u64, f64)>, serde_json::Value) {
    let considered = items.len();
    let mut v = items;
    let mut dropped_since = 0usize;
    if let Some(s) = cfg.since {
        let b = v.len();
        v.retain(|x| x.2 >= s);
        dropped_since = b - v.len();
    }
    let age_d = |c: i64| (now.saturating_sub(c).max(0) as f64) / 86_400.0;
    if cfg.prior_w.is_finite()
        && cfg.prior_w > 0.0
        && cfg.half_days.is_finite()
        && cfg.half_days > 0.0
    {
        for x in v.iter_mut() {
            if x.1.is_finite() {
                x.1 *= 1.0
                    + cfg.prior_w * (-(age_d(x.2)) / cfg.half_days * std::f64::consts::LN_2).exp();
            }
        }
    }
    v.sort_by(|a, b| match (a.1.is_finite(), b.1.is_finite()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => a.0.cmp(&b.0),
        (true, true) => b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)),
    });
    let pool = pool.max(1);
    let mut base: Vec<(u64, f64, i64)> = v.iter().take(pool).cloned().collect();
    let mut promoted = 0usize;
    if cfg.slots > 0 {
        let is_fresh = |c: i64| age_d(c) <= cfg.slot_days;
        let have = base.iter().filter(|x| is_fresh(x.2)).count();
        let need = cfg.slots.saturating_sub(have);
        if need > 0 {
            let extra: Vec<(u64, f64, i64)> = v
                .iter()
                .skip(pool)
                .filter(|x| is_fresh(x.2))
                .take(need)
                .cloned()
                .collect();
            if !extra.is_empty() {
                // evict from the tail, never an already-fresh member
                let mut evict = extra.len();
                let mut i = base.len();
                while evict > 0 && i > 0 {
                    i -= 1;
                    if !is_fresh(base[i].2) {
                        base.remove(i);
                        evict -= 1;
                    }
                }
                let pos = cfg.slot_pos.min(base.len());
                promoted = extra.len();
                for (j, e) in extra.into_iter().enumerate() {
                    base.insert((pos + j).min(base.len()), e);
                }
            }
        }
    }
    base.truncate(pool);
    let fresh_in_pool = base.iter().filter(|x| age_d(x.2) <= cfg.slot_days).count();
    let ages: Vec<f64> = base.iter().map(|x| age_d(x.2)).collect();
    let med = if ages.is_empty() {
        serde_json::Value::Null
    } else {
        let mut a = ages.clone();
        a.sort_by(|x, y| x.total_cmp(y));
        serde_json::json!((a[a.len() / 2] * 100.0).round() / 100.0)
    };
    let report = serde_json::json!({"considered": considered, "since": cfg.since, "dropped_since": dropped_since, "prior_w": cfg.prior_w, "slots": cfg.slots, "promoted": promoted, "pool": base.len(), "fresh_in_pool": fresh_in_pool, "median_age_days": med});
    (base.into_iter().map(|x| (x.0, x.1)).collect(), report)
}
/// Fetch created_at under a short store lock and apply `adjust_items`. Ids whose node cannot be read are kept last.
pub fn adjust(
    store: &Arc<Mutex<crate::store::Store>>,
    h: Vec<(u64, f64)>,
    pool: usize,
    now: i64,
    cfg: &Cfg,
) -> (Vec<(u64, f64)>, serde_json::Value) {
    if !cfg.active() || h.is_empty() {
        return (h, serde_json::Value::Null);
    }
    let items: Vec<(u64, f64, i64)> = {
        let g = store.lock().unwrap_or_else(|e| e.into_inner());
        h.iter()
            .take(cfg.wide.max(pool))
            .map(|(id, s)| {
                (
                    *id,
                    *s,
                    g.get_node(*id)
                        .ok()
                        .flatten()
                        .map(|n| n.created_at)
                        .unwrap_or(i64::MIN / 4),
                )
            })
            .collect()
    };
    adjust_items(items, pool, now, cfg)
}

/// Preserve the baseline recency selection and append bounded RM3 additions after
/// applying the same date fence and prior. Expansion must not consume base slots,
/// nor disappear at the original wide/pool cutoff before it reaches the scorer.
pub fn adjust_with_additions(
    store: &Arc<Mutex<crate::store::Store>>,
    h: Vec<(u64, f64)>,
    pool: usize,
    now: i64,
    cfg: &Cfg,
    admitted: &std::collections::HashSet<u64>,
) -> (Vec<(u64, f64)>, serde_json::Value) {
    if admitted.is_empty() || !cfg.active() || h.is_empty() {
        return adjust(store, h, pool, now, cfg);
    }
    let (additions, base): (Vec<_>, Vec<_>) =
        h.into_iter().partition(|(id, _)| admitted.contains(id));
    let (mut selected, mut report) = adjust(store, base, pool, now, cfg);
    let cap = additions.len();
    let (eligible, extra_report) = adjust(store, additions, cap, now, cfg);
    let mut seen: std::collections::HashSet<_> = selected.iter().map(|(id, _)| *id).collect();
    selected.extend(eligible.into_iter().filter(|(id, _)| seen.insert(*id)));
    if report.is_null() {
        report = serde_json::json!({});
    }
    report["rm3_additions"] = extra_report;
    report["pool_with_additions"] = serde_json::json!(selected.len());
    (selected, report)
}

// ---------------------------------------------------------------------------------------------- entity abstain
pub fn abstain_soft_enabled() -> bool {
    flag("SUBSTRATE_ABSTAIN_SOFT")
}
pub fn abstain_soft_frac() -> f64 {
    envf("SUBSTRATE_ABSTAIN_SOFT_FRAC", 0.5).clamp(0.01, 1.0)
}
/// Decide whether the absent entity terms should abstain the whole query. `total` = entity terms in the query.
pub fn soft_abstain_decision(missing: usize, total: usize, frac: f64) -> bool {
    total == 0 || (missing as f64) / (total as f64) >= frac
}

// ---------------------------------------------------------------------------------------------- v3 partial keep
pub fn v3_partial_keep_enabled() -> bool {
    flag("SUBSTRATE_V3_PARTIAL_KEEP")
}
pub fn trace_enabled() -> bool {
    flag("SUBSTRATE_FRESH_TRACE")
}
pub fn catchup_enabled() -> bool {
    flag("SUBSTRATE_FRESH_CATCHUP")
}
/// SUBSTRATE_RERANK_SOFT_FRAC (0 < f < 1; unset/0 = OFF, byte-identical): when the caller sent no `rerank_soft_ms`, spend only this
/// fraction of the time left (after the finish reserve) on the rerank, then serve the scored prefix + fused tail (`model_partial`).
pub fn derived_soft_ms(remaining_ms: u64, reserve_ms: u64) -> Option<u64> {
    soft_ms_from(
        envf("SUBSTRATE_RERANK_SOFT_FRAC", 0.0),
        remaining_ms,
        reserve_ms,
    )
}
/// Pure core of `derived_soft_ms`; clamped like the `rerank_soft_ms` request parameter (200 ms ..= 60 s).
pub fn soft_ms_from(frac: f64, remaining_ms: u64, reserve_ms: u64) -> Option<u64> {
    if !(frac > 0.0 && frac < 1.0) {
        return None;
    }
    Some((((remaining_ms.saturating_sub(reserve_ms)) as f64 * frac) as u64).clamp(200, 60_000))
}
#[cfg(test)]
#[path = "rc_tests.rs"]
mod rc_tests;
pub fn pump_ms() -> u64 {
    std::env::var("SUBSTRATE_FRESH_PUMP_MS")
        .ok()
        .and_then(|v| {
            let t = v.trim_matches(|c| c == ' ' || c == '\t');
            (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                .then(|| t.parse::<u64>().ok())
                .flatten()
        })
        .map(|v| if v == 0 { 0 } else { v.clamp(200, 60_000) })
        .unwrap_or(0)
}
static GAP: Mutex<Option<(u64, std::time::Instant)>> = Mutex::new(None);
/// An id below next_id that is not readable (reserved-but-unwritten, or deleted). Hold the catch-up cursor at it for up to
/// SUBSTRATE_FRESH_GAP_GRACE_S (default 15) so a row that lands a moment later is not skipped forever; then let it go.
pub fn gap_hold(id: u64) -> bool {
    let grace = std::time::Duration::from_secs(envn("SUBSTRATE_FRESH_GAP_GRACE_S", 15) as u64);
    let mut g = GAP.lock().unwrap_or_else(|p| p.into_inner());
    match *g {
        Some((i, t0)) if i == id => {
            if t0.elapsed() >= grace {
                *g = None;
                false
            } else {
                true
            }
        }
        _ => {
            *g = Some((id, std::time::Instant::now()));
            grace > std::time::Duration::ZERO
        }
    }
}
pub fn ingest_status_fresh_enabled() -> bool {
    flag("SUBSTRATE_INGEST_STATUS_FRESH")
}
pub fn soft_strict_enabled() -> bool {
    flag("SUBSTRATE_RERANK_SOFT_STRICT")
}

// ---------------------------------------------------------------------------------------------- priority lane
pub fn prio_enabled() -> bool {
    flag("SUBSTRATE_CTX_PRIO")
}
pub fn prio_extra() -> usize {
    if prio_enabled() {
        envn("SUBSTRATE_CTX_PRIO_EXTRA", 1).min(4)
    } else {
        0
    }
}
thread_local! { static PRIO: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
pub fn set_prio(p: bool) {
    PRIO.with(|c| c.set(p));
}
pub fn prio() -> bool {
    PRIO.with(|c| c.get())
}
pub fn take_prio() -> bool {
    PRIO.with(|c| c.replace(false))
}
static PRIO_WAITING: AtomicUsize = AtomicUsize::new(0);
pub fn prio_waiting() -> usize {
    PRIO_WAITING.load(Ordering::Acquire)
}
/// RAII marker: a priority request is waiting on the model scoring lock.
pub struct PrioWait(bool);
impl PrioWait {
    pub fn enter(on: bool) -> Self {
        if on {
            PRIO_WAITING.fetch_add(1, Ordering::AcqRel);
        }
        PrioWait(on)
    }
}
impl Drop for PrioWait {
    fn drop(&mut self) {
        if self.0 {
            PRIO_WAITING.fetch_sub(1, Ordering::AcqRel);
        }
    }
}
/// `prio=interactive|1|high` in a /context query string.
pub fn query_wants_prio(path: &str) -> bool {
    prio_enabled()
        && path
            .split_once('?')
            .map(|(_, q)| q)
            .unwrap_or("")
            .split('&')
            .any(|p| {
                matches!(
                    p,
                    "prio=interactive"
                        | "prio=1"
                        | "prio=high"
                        | "priority=interactive"
                        | "priority=high"
                )
            })
}

// ---------------------------------------------------------------------------------------------- soft strict chunking
/// Next chunk size for a strict soft budget. `per_doc_ms` = measured cost of scored docs so far (None before the first
/// chunk), `left_ms` = budget left, `max_chunk` = configured chunk. 0 => stop.
pub fn strict_next_chunk(
    per_doc_ms: Option<f64>,
    left_ms: f64,
    remaining_docs: usize,
    max_chunk: usize,
) -> usize {
    match per_doc_ms {
        None => 4.min(max_chunk).min(remaining_docs).max(1),
        Some(p) => {
            if left_ms <= 0.0 {
                return 0;
            }
            let fit = if p <= 0.0 {
                max_chunk
            } else {
                (left_ms / p).floor() as usize
            };
            fit.min(max_chunk).min(remaining_docs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: i64 = 2_000_000_000;
    const D: i64 = 86_400;
    fn cfg() -> Cfg {
        Cfg {
            since: None,
            prior_w: 0.0,
            half_days: 3.0,
            slots: 0,
            slot_days: 3.0,
            slot_pos: 2,
            wide: 150,
        }
    }
    #[test]
    fn additions_preserve_recency_slots_prior_and_date_fence() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("rm3-recency-core-{}-{nonce}", std::process::id()));
        let mut store = crate::store::Store::open_native(&path).unwrap();
        for (id, created) in [
            (1, NOW - 30 * D),
            (2, NOW - 30 * D),
            (3, NOW - 10),
            (4, NOW - 5),
            (5, NOW - 60 * D),
        ] {
            store
                .put_node(&crate::node::Node::new(
                    id,
                    "fixture",
                    "fixture",
                    "fixture",
                    crate::node::Class::Memory,
                    "fixture",
                    created,
                ))
                .unwrap();
        }
        store.commit().unwrap();
        let store = Arc::new(Mutex::new(store));
        let base = vec![(1, 0.9), (2, 0.8), (3, 0.1)];
        let mut combined = base.clone();
        combined.extend([(4, 100.0), (5, 1000.0), (4, 100.0)]);
        let admitted = [4, 5].into_iter().collect();
        let mut c = cfg();
        c.slots = 1;
        c.slot_pos = 1;
        c.prior_w = 0.5;
        c.wide = 3;
        for since in [None, Some(NOW - 2 * D)] {
            c.since = since;
            let expected = adjust(&store, base.clone(), 2, NOW, &c).0;
            let (out, _) = adjust_with_additions(&store, combined.clone(), 2, NOW, &c, &admitted);
            assert_eq!(
                &out[..expected.len()],
                &expected,
                "additions must not consume baseline freshness slots"
            );
            assert_eq!(out.iter().filter(|(id, _)| *id == 4).count(), 1);
            assert_eq!(out.iter().any(|(id, _)| *id == 5), since.is_none());
            assert!(
                out.iter().find(|(id, _)| *id == 4).unwrap().1 > 100.0,
                "same recency prior applies"
            );
            assert_eq!(
                adjust_with_additions(&store, base.clone(), 2, NOW, &c, &Default::default()),
                adjust(&store, base.clone(), 2, NOW, &c)
            );
        }
        assert_eq!(
            adjust_with_additions(&store, combined.clone(), 2, NOW, &cfg(), &admitted).0,
            combined,
            "inactive recency is untouched"
        );
    }
    #[test]
    fn split_and_merge_ns() {
        assert_eq!(split_ns(" a/b , c ,a/b,"), vec!["a/b", "c"]);
        let m = merge_scoped(vec![vec![(1, 0.5), (2, 0.4)], vec![(3, 0.5), (2, 0.45)]], 3);
        assert_eq!(m, vec![(1, 0.5), (3, 0.5), (2, 0.45)]);
    }
    #[test]
    fn since_parse() {
        assert_eq!(parse_since("3d", NOW), Some(NOW - 3 * D));
        assert_eq!(parse_since("12h", NOW), Some(NOW - 12 * 3600));
        assert_eq!(parse_since("1792195200", NOW), Some(1792195200));
        assert_eq!(parse_since("x", NOW), None);
        assert_eq!(parse_since("", NOW), None);
        assert_eq!(parse_since("-5d", NOW), None);
        for bad in ["é", "7日", "�", "🌑", "1e309d", "1e308h"] {
            assert_eq!(parse_since(bad, NOW), None, "{bad}");
        }
        assert_eq!(parse_since("1d", i64::MIN), None);
    }
    #[test]
    fn since_filters_hard() {
        let mut c = cfg();
        c.since = Some(NOW - 2 * D);
        let (v, r) = adjust_items(
            vec![
                (1, 0.9, NOW - 10 * D),
                (2, 0.5, NOW - D),
                (3, 0.4, NOW - 3600),
            ],
            5,
            NOW,
            &c,
        );
        assert_eq!(v.iter().map(|x| x.0).collect::<Vec<_>>(), vec![2, 3]);
        assert_eq!(r["dropped_since"], 1);
    }
    #[test]
    fn prior_promotes_fresh_not_across_big_gaps() {
        let mut c = cfg();
        c.prior_w = 0.5;
        let (v, _) = adjust_items(
            vec![(1, 0.0100, NOW - 60 * D), (2, 0.0090, NOW - 60)],
            2,
            NOW,
            &c,
        );
        assert_eq!(v[0].0, 2, "near-tie: fresh first");
        let (v, _) = adjust_items(
            vec![(1, 0.0200, NOW - 60 * D), (2, 0.0090, NOW - 60)],
            2,
            NOW,
            &c,
        );
        assert_eq!(v[0].0, 1, "big relevance gap is not overturned");
    }
    #[test]
    fn slots_pull_fresh_from_beyond_pool_and_place_them() {
        let mut c = cfg();
        c.slots = 2;
        c.slot_pos = 1;
        let old = |i: u64, s: f64| (i, s, NOW - 30 * D);
        let items = vec![
            old(1, 0.9),
            old(2, 0.8),
            old(3, 0.7),
            old(4, 0.6),
            (5, 0.1, NOW - 100),
            (6, 0.05, NOW - 200),
            old(7, 0.01),
        ];
        let (v, r) = adjust_items(items, 4, NOW, &c);
        assert_eq!(v.len(), 4);
        assert_eq!(v[0].0, 1);
        assert_eq!((v[1].0, v[2].0), (5, 6));
        assert_eq!(r["promoted"], 2);
        assert_eq!(r["fresh_in_pool"], 2);
    }
    #[test]
    fn slots_do_nothing_when_pool_already_fresh() {
        let mut c = cfg();
        c.slots = 2;
        let (v, r) = adjust_items(
            vec![
                (1, 0.9, NOW - 10),
                (2, 0.8, NOW - 20),
                (3, 0.7, NOW - 30 * D),
                (4, 0.1, NOW - 5),
            ],
            3,
            NOW,
            &c,
        );
        assert_eq!(v.iter().map(|x| x.0).collect::<Vec<_>>(), vec![1, 2, 3]);
        assert_eq!(r["promoted"], 0);
    }
    #[test]
    fn inactive_cfg_is_identity_marker() {
        assert!(!cfg().active());
    }
    #[test]
    fn soft_abstain_threshold() {
        assert!(soft_abstain_decision(1, 1, 0.5));
        assert!(soft_abstain_decision(1, 2, 0.5));
        assert!(!soft_abstain_decision(1, 4, 0.5));
        assert!(soft_abstain_decision(3, 4, 0.5));
    }
    #[test]
    fn strict_chunking() {
        assert_eq!(strict_next_chunk(None, 600.0, 40, 8), 4);
        assert_eq!(strict_next_chunk(Some(100.0), 350.0, 36, 8), 3);
        assert_eq!(strict_next_chunk(Some(100.0), 50.0, 36, 8), 0);
        assert_eq!(strict_next_chunk(Some(10.0), 5000.0, 3, 8), 3);
        assert_eq!(strict_next_chunk(Some(10.0), -1.0, 3, 8), 0);
    }
    #[test]
    fn prio_query_only_when_enabled() {
        std::env::remove_var("SUBSTRATE_CTX_PRIO");
        assert!(!query_wants_prio("/context?q=x&prio=interactive"));
    }
}

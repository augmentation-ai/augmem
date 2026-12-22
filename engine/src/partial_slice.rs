//! RM2 FLAG 1: PARTIAL-RERANK MITIGATION. Default OFF: SUBSTRATE_PARTIAL_SLICE=1 arms it (all sub-knobs inert otherwise).
//!
//! PROVEN MECHANISM: cold rerank cache + soft deadline => the strict scorer forwarded 3 of the 40
//! pooled candidates; the target sat at pre-rank 6, kept the FLOOR margin (min scored - 100 =
//! -102.315, i.e. UNSCORED), stayed behind the 3 scored ones in the fused tail, and `take(k=6)` cut
//! it. Warm, the same question scores it (margin 2.838777, rank 1) and delivers it.
//!
//! WHAT THIS CAN AND CANNOT DO. Re-ordering unscored candidates by pre-rank can NOT rescue a pre-rank-6 target when only 3
//! are scored and k=6 (slots 4..6 go to pre-rank 3,4,5 either way). The effective levers are therefore (a) score more of the
//! pool before the soft clock may stop (MIN_SCORED), and (b) choose WHICH candidates the first scoring slots see (PRIO);
//! WEAK_SLOTS is only the honest-delivery safety net. Nothing here touches the abstain decision: the plan runs AFTER
//! recall_adjust::run returned (an abstain has already returned), so PARTIAL_NO_ABSTAIN's regression (6 abstentions turned
//! into false evidence) cannot recur by construction. MIN_SCORED/PRIO do change which docs are scored, so root MUST run the
//! gate in RM2-GATE.md (all 6 abstain golds).
//!
//!   SUBSTRATE_PARTIAL_SLICE=1           master switch
//!   SUBSTRATE_PARTIAL_MIN_SCORED=N      (default 8 when armed; 0 = off) the soft clock may not stop the model before N
//!                                       pool docs are scored (hard deadline and cancellation still win). Prefix of the
//!                                       pool, so the existing bg_complete/exact-score cache contract is unchanged.
//!   SUBSTRATE_PARTIAL_PRIO=0|1          (default 1 when armed) for requests that carry a soft deadline, interleave the pool
//!                                       order the scorer sees: pool[0..2], then alternately the best query-term-coverage
//!                                       doc and the next pre-rank doc. A pure permutation of ids+texts; nothing is added.
//!   SUBSTRATE_PARTIAL_WEAK_SLOTS=R      (default 0) after the rerank, guarantee up to R delivered slots for unscored
//!                                       pre-rank leaders, taken ONLY from scored deliveries whose margin is below
//!                                       DISPLACE_MARGIN (default 0.0 = the model judged them irrelevant); never slot 0.
//!                                       Unscored deliveries are reported as weak (diag + adjust note + v3 margin kept off).
use crate::lane_variant::{is_frame, words};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub const FLAG_ENV: &str = "SUBSTRATE_PARTIAL_SLICE";
pub const MIN_SCORED_ENV: &str = "SUBSTRATE_PARTIAL_MIN_SCORED";
pub const PRIO_ENV: &str = "SUBSTRATE_PARTIAL_PRIO";
pub const WEAK_SLOTS_ENV: &str = "SUBSTRATE_PARTIAL_WEAK_SLOTS";
pub const DISPLACE_ENV: &str = "SUBSTRATE_PARTIAL_DISPLACE_MARGIN";
pub const DEFAULT_MIN_SCORED: usize = 8;
const MAX_MIN_SCORED: usize = 64;
/// The scorer floors unscored docs at (min scored margin) - 100.0 - j*1e-3; any gap this large is the scored/unscored cliff.
pub const FLOOR_GAP: f32 = 99.0;
const KEEP_HEAD: usize = 2;
const DIAG_LIST: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Knobs {
    pub on: bool,
    pub min_scored: usize,
    pub prio: bool,
    pub weak_slots: usize,
    pub displace_margin: f32,
}

impl Knobs {
    pub const OFF: Knobs = Knobs {
        on: false,
        min_scored: 0,
        prio: false,
        weak_slots: 0,
        displace_margin: 0.0,
    };

    /// Only "1" arms the master switch. Sub-knobs are ignored (inert) when it is not armed.
    pub fn parse(
        flag: Option<&str>,
        min_scored: Option<&str>,
        prio: Option<&str>,
        weak: Option<&str>,
        displace: Option<&str>,
    ) -> Knobs {
        if flag.map(|s| s.trim() != "1").unwrap_or(true) {
            return Knobs::OFF;
        }
        Knobs {
            on: true,
            min_scored: min_scored
                .and_then(|s| {
                    let t = s.trim_matches(|c| c == ' ' || c == '\t');
                    (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| t.parse::<usize>().ok())
                        .flatten()
                })
                .map(|n| n.min(MAX_MIN_SCORED))
                .unwrap_or(DEFAULT_MIN_SCORED),
            prio: prio.map(|s| s.trim() != "0").unwrap_or(true),
            weak_slots: weak
                .and_then(|s| {
                    let t = s.trim_matches(|c| c == ' ' || c == '\t');
                    (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| t.parse::<usize>().ok())
                        .flatten()
                })
                .map(|n| n.min(8))
                .unwrap_or(0),
            displace_margin: displace
                .and_then(|s| s.trim().parse::<f32>().ok())
                .filter(|v| v.is_finite())
                .unwrap_or(0.0),
        }
    }

    pub fn from_env() -> Knobs {
        static K: OnceLock<Knobs> = OnceLock::new();
        *K.get_or_init(|| {
            Knobs::parse(
                std::env::var(FLAG_ENV).ok().as_deref(),
                std::env::var(MIN_SCORED_ENV).ok().as_deref(),
                std::env::var(PRIO_ENV).ok().as_deref(),
                std::env::var(WEAK_SLOTS_ENV).ok().as_deref(),
                std::env::var(DISPLACE_ENV).ok().as_deref(),
            )
        })
    }
}

pub fn enabled() -> bool {
    Knobs::from_env().on
}

/// Docs the soft clock may not stop the model before scoring (0 when the flag is off = original behaviour).
pub fn min_scored() -> usize {
    let k = Knobs::from_env();
    if k.on {
        k.min_scored
    } else {
        0
    }
}

// ---------------------------------------------------------------------------------------------- scoring-loop helpers
/// Non-strict loop: may the soft clock stop the model now? `min_scored <= 1` reproduces the original
/// `!scores.is_empty() && (now >= soft || cancelled)` exactly. Cancellation always stops once something is scored.
pub fn soft_may_stop(
    scored: usize,
    min_scored: usize,
    soft_expired: bool,
    cancelled: bool,
) -> bool {
    scored >= 1 && (cancelled || (soft_expired && scored >= min_scored.max(1)))
}

/// Strict loop: raise the next chunk `n` so the scored count reaches `min_scored`. `min_scored == 0` returns `n`.
pub fn floor_chunk(
    n: usize,
    done: usize,
    min_scored: usize,
    chunk: usize,
    remaining: usize,
) -> usize {
    if min_scored == 0 || done >= min_scored {
        return n;
    }
    n.max((min_scored - done).min(chunk.max(1))).min(remaining)
}

// ---------------------------------------------------------------------------------------------- scoring priority (PRIO)
fn loose_match(qt: &str, dt: &str) -> bool {
    if qt == dt {
        return true;
    }
    let has_digit = |s: &str| s.bytes().any(|b| b.is_ascii_digit());
    if has_digit(qt) || has_digit(dt) {
        return false;
    }
    let m = qt.len().min(dt.len());
    if m < 3 {
        return false;
    }
    let cp = qt
        .bytes()
        .zip(dt.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    cp >= 3.max(m.saturating_sub(2))
}

/// Query-term coverage per doc (BM25-style idf computed over the pool itself, inflection-tolerant prefix match). Only used
/// to choose scoring ORDER; no score or margin is derived from it.
pub fn coverage(q: &str, texts: &[String]) -> Vec<f64> {
    let mut qt: Vec<String> = Vec::new();
    for w in words(q) {
        if (w.len() >= 3 || w.bytes().any(|b| b.is_ascii_digit()))
            && !is_frame(&w)
            && !qt.contains(&w)
        {
            qt.push(w);
        }
        if qt.len() >= 12 {
            break;
        }
    }
    let doc_tokens: Vec<HashSet<String>> = texts
        .iter()
        .map(|t| {
            words(&t.chars().take(1500).collect::<String>())
                .into_iter()
                .collect()
        })
        .collect();
    let n = texts.len() as f64;
    let mut cov = vec![0.0f64; texts.len()];
    for t in &qt {
        let hit: Vec<bool> = doc_tokens
            .iter()
            .map(|d| d.contains(t) || d.iter().any(|x| loose_match(t, x)))
            .collect();
        let df = hit.iter().filter(|h| **h).count() as f64;
        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
        for (i, h) in hit.iter().enumerate() {
            if *h {
                cov[i] += idf;
            }
        }
    }
    cov
}

/// A permutation of 0..n: the first `keep_head` pool docs stay put, then the best-coverage doc and the next pre-rank doc
/// alternate. Identity when no doc has coverage >= half of the best.
pub fn prio_order(q: &str, texts: &[String], keep_head: usize) -> (Vec<usize>, bool) {
    let n = texts.len();
    let ident: Vec<usize> = (0..n).collect();
    if n <= keep_head + 1 {
        return (ident, false);
    }
    let cov = coverage(q, texts);
    let best = cov.iter().cloned().fold(0.0f64, f64::max);
    if best <= 0.0 {
        return (ident, false);
    }
    let mut by_cov: Vec<usize> = (keep_head..n)
        .filter(|&i| cov[i] > 0.0 && cov[i] >= 0.5 * best)
        .collect();
    by_cov.sort_by(|&a, &b| cov[b].total_cmp(&cov[a]).then(a.cmp(&b)));
    let mut order: Vec<usize> = (0..keep_head).collect();
    let mut placed: HashSet<usize> = order.iter().copied().collect();
    let (mut c, mut p) = (0usize, keep_head);
    loop {
        let mut progressed = false;
        while c < by_cov.len() && placed.contains(&by_cov[c]) {
            c += 1;
        }
        if c < by_cov.len() {
            order.push(by_cov[c]);
            placed.insert(by_cov[c]);
            progressed = true;
        }
        while p < n && placed.contains(&p) {
            p += 1;
        }
        if p < n {
            order.push(p);
            placed.insert(p);
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    let changed = order != ident;
    (order, changed)
}

/// Glue entry: permute (ids, texts) for a soft-deadline request. Returns the permutation when it changed anything.
pub fn apply_prio(
    q: &str,
    ids: Vec<u64>,
    texts: Vec<String>,
    soft: bool,
    kn: Knobs,
) -> (Vec<u64>, Vec<String>, Option<Vec<usize>>) {
    if !(kn.on && kn.prio && soft) || ids.len() != texts.len() {
        return (ids, texts, None);
    }
    let (order, changed) = prio_order(q, &texts, KEEP_HEAD);
    if !changed {
        return (ids, texts, None);
    }
    let nid = order.iter().map(|&i| ids[i]).collect();
    let ntx = order.iter().map(|&i| texts[i].clone()).collect();
    (nid, ntx, Some(order))
}

// ---------------------------------------------------------------------------------------------- delivery plan (WEAK_SLOTS)
/// margin value m such that `margin <= m` means UNSCORED, found as the first value below a >= FLOOR_GAP cliff in the sorted
/// margins. None when there is no cliff (nothing was floored).
pub fn unscored_threshold(margins: &[f32]) -> Option<f32> {
    let mut v: Vec<f32> = margins.iter().copied().filter(|m| m.is_finite()).collect();
    v.sort_by(|a, b| b.total_cmp(a));
    v.windows(2)
        .find(|w| w[0] - w[1] >= FLOOR_GAP)
        .map(|w| w[1])
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DeliveryPlan {
    /// full order to hand to `take(k)`: delivered first, then the rest in original order
    pub order: Vec<u64>,
    pub delivered: Vec<u64>,
    pub weak: Vec<u64>,
    pub swapped_out: Vec<u64>,
    /// unscored candidates that were NOT delivered, in pre-rank order (never silent: reported in the diag)
    pub unscored_cut: Vec<u64>,
    pub scored_n: usize,
    pub unscored_n: usize,
    pub threshold: Option<f32>,
}

pub fn plan_delivery(
    order: &[u64],
    pre_rank: &[u64],
    margins: &HashMap<u64, f32>,
    outcome: &str,
    k: usize,
    kn: Knobs,
) -> DeliveryPlan {
    let k = k.min(order.len());
    let base: Vec<u64> = order[..k].to_vec();
    let mut plan = DeliveryPlan {
        order: order.to_vec(),
        delivered: base.clone(),
        scored_n: order.len(),
        ..Default::default()
    };
    if !kn.on || outcome != "model_partial" || margins.is_empty() {
        return plan;
    }
    let vals: Vec<f32> = order
        .iter()
        .filter_map(|id| margins.get(id).copied())
        .collect();
    let Some(thr) = unscored_threshold(&vals) else {
        return plan;
    };
    plan.threshold = Some(thr);
    let is_un = |id: &u64| margins.get(id).map(|m| *m <= thr).unwrap_or(false);
    plan.unscored_n = order.iter().filter(|i| is_un(i)).count();
    plan.scored_n = order.len() - plan.unscored_n;
    let pos: HashMap<u64, usize> = pre_rank
        .iter()
        .enumerate()
        .map(|(i, id)| (*id, i))
        .collect();
    let mut cut: Vec<u64> = order[k..].iter().filter(|i| is_un(i)).copied().collect();
    cut.sort_by_key(|id| pos.get(id).copied().unwrap_or(usize::MAX));
    plan.unscored_cut = cut.clone();
    let u_in = base.iter().filter(|i| is_un(i)).count();
    let need = kn.weak_slots.min(cut.len() + u_in).saturating_sub(u_in);
    let mut delivered = base;
    if need > 0 {
        let mut victims: Vec<usize> = Vec::new();
        let mut i = delivered.len();
        while i > 1 && victims.len() < need {
            i -= 1;
            let id = delivered[i];
            if !is_un(&id)
                && margins
                    .get(&id)
                    .map(|m| *m < kn.displace_margin)
                    .unwrap_or(false)
            {
                victims.push(i);
            }
        }
        for &i in &victims {
            plan.swapped_out.push(delivered.remove(i));
        }
        let repl: Vec<u64> = cut.iter().take(victims.len()).copied().collect();
        plan.unscored_cut.retain(|x| !repl.contains(x));
        delivered.extend(repl);
    }
    plan.weak = delivered.iter().filter(|i| is_un(i)).copied().collect();
    let dset: HashSet<u64> = delivered.iter().copied().collect();
    let mut full = delivered.clone();
    full.extend(order.iter().filter(|i| !dset.contains(i)).copied());
    plan.order = full;
    plan.delivered = delivered;
    plan
}

/// Per-stage record: candidate (pool, optional PRIO permutation) -> rerank (scored/unscored) -> delivered.
pub fn diag_json(
    kn: Knobs,
    k: usize,
    pre_rank: &[u64],
    prio: Option<&[usize]>,
    outcome: &str,
    forwards: u64,
    margins: &HashMap<u64, f32>,
    plan: &DeliveryPlan,
) -> serde_json::Value {
    let mut scored: Vec<(u64, f32)> = match plan.threshold {
        Some(t) => margins
            .iter()
            .filter(|(_, m)| **m > t)
            .map(|(i, m)| (*i, *m))
            .collect(),
        None => margins.iter().map(|(i, m)| (*i, *m)).collect(),
    };
    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    let lim = |v: &[u64]| v.iter().take(DIAG_LIST).copied().collect::<Vec<u64>>();
    let scorer_view: Vec<u64> = match prio {
        Some(p) => p.iter().filter_map(|&i| pre_rank.get(i).copied()).collect(),
        None => pre_rank.to_vec(),
    };
    serde_json::json!({
        "lane": "partial_slice", "v": 1,
        "knobs": {"min_scored": kn.min_scored, "prio": kn.prio, "weak_slots": kn.weak_slots, "displace_margin": kn.displace_margin},
        "candidate": {"n": pre_rank.len(), "pre_rank": pre_rank, "prio_applied": prio.is_some(), "scorer_view_head": lim(&scorer_view)},
        "rerank": {"outcome": outcome, "forwards": forwards, "scored_n": plan.scored_n, "unscored_n": plan.unscored_n,
                   "threshold": plan.threshold,
                   "scored_top": scored.iter().take(DIAG_LIST).map(|(i, m)| serde_json::json!([i, m])).collect::<Vec<_>>()},
        "delivered": {"k": k, "ids": plan.delivered, "weak": plan.weak, "swapped_out": plan.swapped_out,
                      "unscored_cut_n": plan.unscored_cut.len(), "unscored_cut_head": lim(&plan.unscored_cut)},
    })
}

#[cfg(test)]
#[path = "partial_slice_tests.rs"]
mod tests;

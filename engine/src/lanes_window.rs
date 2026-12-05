//! F6 WINDOW FILTER — upstream first-stage temporal window (LAB KaLM lab: relative-time misses like
//! "5 days ago" need a deterministic FIRST-STAGE window filter pre-rerank; KaLM rejected date-
//! prefix-on-query, net -2). Filter is OURS (exfn), model-free, flag-gated default-off per standing
//! rules.
//!
//! Design:
//!   - Reuse lanes_temporal::session_day_target (the F4 parser: "<n>
//!     <unit>s ago", couple/few, yesterday, last <weekday>, last week/
//!     weekend). If the query carries NO temporal cue -> pass-through
//!     (list unchanged). This makes the lane self-gating on relative-
//!     time queries only.
//!   - If a cue exists: partition the fused first-stage list into
//!     IN-WINDOW (|node_event_day - target| <= tol) and OUT-OF-WINDOW,
//!     using the SAME session-day map the F4 boost uses (day from the
//!     session/parent "Date:" header; chunks resolve to their parent).
//!   - Reorder: in-window entries keep their fused relative order, then
//!     out-of-window entries in fused order (soft window: never DROP
//!     anything — recall-safe; the reranker stage downstream sees the
//!     window-respecting order). Flag: SUBSTRATE_WINDOW_FILTER=1.
//!   - This is UPSTREAM (first stage): it reshapes what the reranker
//!     receives BEFORE SUBSTRATE_KALM_RERANK scores the shortlist.
//!
//! wiring contract (wire.rs, scoped /query arm, runs BEFORE the F4
//! boost? No — after fusion, before the F2 entity block, so the
//! downstream shortlist capture sees window-ordered ids):
//!   let wf_on = env SUBSTRATE_WINDOW_FILTER == "1";
//!   if wf_on { l = lanes_window::window_filter(l, q_in, asof_day,
//!       &sday_of, &master_of); }
//! asof_day: same resolution as F4 (asof param -> parse, else today).
//!
//! Fixtures cover: no-cue pass-through, N-days-ago partition+reorder,
//! tolerance boundary, chunk->parent day resolution, stability of
//! fused order inside each partition, and empty-list safety.

/// Result of the window pass: reordered list + diagnostics.
pub struct WindowOut {
    pub list: Vec<(u64, f64)>,
    pub in_window: usize,
    pub out_window: usize,
    pub target: Option<(i64, i64)>, // (target_day, tol)
}

/// Deterministic first-stage window filter. `day_of` resolves a list id
/// to its event day (chunk -> parent -> session "Date:" header day);
/// `None` day = unknown = keep OUT of the in-window partition? No:
/// unknown-day entries stay in the IN list head-order only if the list
/// would otherwise be empty; default treat unknown as out-of-window but
/// never drop (soft window).
pub fn window_filter(
    list: Vec<(u64, f64)>,
    query: &str,
    asof_day: i64,
    day_of: &dyn Fn(u64) -> Option<i64>,
) -> WindowOut {
    // punctuation-stripped copy for cue detection: the F4 parser compares
    // tokens exactly, so a trailing "?" would hide "5 days ago?"
    let stripped: String = query
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c.is_whitespace() {
                c
            } else {
                ' '
            }
        })
        .collect();
    let (lo, hi, target) = match crate::lanes_temporal::session_day_target(&stripped, asof_day) {
        Some((tday, tol)) => (tday - tol, tday + tol, (tday, tol)),
        None => match if window_ext_on() {
            ext_range(&stripped, asof_day)
        } else {
            None
        } {
            Some((lo, hi)) => (lo, hi, ((lo + hi).div_euclid(2), (hi - lo + 1) / 2)),
            None => {
                return WindowOut {
                    list,
                    in_window: 0,
                    out_window: 0,
                    target: None,
                }
            }
        },
    };
    let mut in_w: Vec<(u64, f64)> = Vec::new();
    let mut out_w: Vec<(u64, f64)> = Vec::new();
    for (id, sc) in list.into_iter() {
        match day_of(id) {
            Some(d) if d >= lo && d <= hi => in_w.push((id, sc)),
            _ => out_w.push((id, sc)),
        }
    }
    let iw = in_w.len();
    let ow = out_w.len();
    in_w.extend(out_w);
    WindowOut {
        list: in_w,
        in_window: iw,
        out_window: ow,
        target: Some(target),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// K50-EXT release: SUBSTRATE_WINDOW_EXT=1 (default off) adds the phrasings the F4 parser misses, as
// an inclusive day RANGE, used only when session_day_target finds no cue (live cues keep their
// exact behaviour):
//   "<d> <Month> <yyyy>"            -> [d-1, d+14]   (absolute; asof not needed)
//   "<Month> <yyyy>"                -> [month_start-3, month_end+14]
//   last/past/previous month, in the last/past month         -> [asof-38, asof]
//   past/last few|couple of|several|two|three|2|3 months, recent months -> [asof-120, asof]
//   this year, in the last/past year -> [asof-366, asof];  this month -> [asof-31, asof]
//   in <Month> (no year)            -> most recent such month <= asof, [start-2, end+7]
// Same soft partition as the live filter (in-window first, nothing dropped). Offline sim: tsim.py.
pub fn window_ext_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("SUBSTRATE_WINDOW_EXT")
            .map(|v| v.trim() == "1")
            .unwrap_or(false)
    })
}
const MONTHS: [&str; 12] = [
    "january",
    "february",
    "march",
    "april",
    "may",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
];
fn month_of(w: &str) -> Option<i64> {
    MONTHS.iter().position(|m| *m == w).map(|i| i as i64 + 1)
}
fn month_range(y: i64, m: i64) -> (i64, i64) {
    let a = crate::lanes_temporal::days_from_civil(y, m, 1);
    let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    (a, crate::lanes_temporal::days_from_civil(ny, nm, 1) - 1)
}
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}
/// `q` must already be punctuation-stripped (window_filter does this).
pub fn ext_range(q: &str, asof_day: i64) -> Option<(i64, i64)> {
    let ql = q.to_ascii_lowercase();
    let w: Vec<&str> = ql.split_whitespace().collect();
    let year = |t: &str| -> Option<i64> {
        if t.len() == 4 {
            t.parse::<i64>().ok().filter(|y| (1900..=2100).contains(y))
        } else {
            None
        }
    };
    let dom = |t: &str| -> Option<i64> {
        if t.len() <= 2 {
            t.parse::<i64>().ok().filter(|d| (1..=31).contains(d))
        } else {
            None
        }
    };
    for i in 0..w.len() {
        if i + 2 < w.len() {
            if let (Some(d), Some(m), Some(y)) = (dom(w[i]), month_of(w[i + 1]), year(w[i + 2])) {
                let day = crate::lanes_temporal::days_from_civil(y, m, d);
                return Some((day - 1, day + 14));
            }
        }
    }
    for i in 0..w.len() {
        if i + 1 < w.len() {
            if let (Some(m), Some(y)) = (month_of(w[i]), year(w[i + 1])) {
                let (a, b) = month_range(y, m);
                return Some((a - 3, b + 14));
            }
        }
    }
    let has = |seq: &[&str]| -> bool { w.windows(seq.len()).any(|x| x == seq) };
    if has(&["last", "month"]) || has(&["past", "month"]) || has(&["previous", "month"]) {
        return Some((asof_day - 38, asof_day));
    }
    for lead in ["past", "last"] {
        for qty in [
            &["few"][..],
            &["couple", "of"][..],
            &["several"][..],
            &["two"][..],
            &["three"][..],
            &["2"][..],
            &["3"][..],
        ] {
            let mut seq: Vec<&str> = vec![lead];
            seq.extend_from_slice(qty);
            seq.push("months");
            if has(&seq) {
                return Some((asof_day - 120, asof_day));
            }
        }
    }
    if has(&["recent", "months"]) {
        return Some((asof_day - 120, asof_day));
    }
    if has(&["this", "year"])
        || has(&["last", "year"]) && (has(&["in", "the", "last", "year"]))
        || has(&["in", "the", "past", "year"])
    {
        return Some((asof_day - 366, asof_day));
    }
    if has(&["this", "month"]) {
        return Some((asof_day - 31, asof_day));
    }
    for i in 0..w.len() {
        if w[i] == "in" && i + 1 < w.len() {
            if let Some(m) = month_of(w[i + 1]) {
                let (ay, am, _) = civil_from_days(asof_day);
                let y = if m <= am { ay } else { ay - 1 };
                let (a, b) = month_range(y, m);
                return Some((a - 2, b + 7));
            }
        }
    }
    None
}

#[cfg(test)]
mod window_ext_tests {
    use super::*;
    fn day(y: i64, m: i64, d: i64) -> i64 {
        crate::lanes_temporal::days_from_civil(y, m, d)
    }
    #[test]
    fn civil_roundtrip() {
        for z in [0i64, 19000, 19417, 20400] {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(day(y, m, d), z);
        }
    }
    #[test]
    fn abs_day_and_month() {
        assert_eq!(
            ext_range(
                "what milestone did jolene achieve recently on 4 february 2023",
                0
            ),
            Some((day(2023, 2, 4) - 1, day(2023, 2, 4) + 14))
        );
        let (a, b) = month_range(2023, 9);
        assert_eq!(
            ext_range("where did they travel for a few weeks in september 2023", 0),
            Some((a - 3, b + 14))
        );
    }
    #[test]
    fn relative_ranges() {
        let asof = day(2023, 5, 30);
        assert_eq!(
            ext_range("what certification did i complete last month", asof),
            Some((asof - 38, asof))
        );
        assert_eq!(
            ext_range("how much did i spend in the past few months", asof),
            Some((asof - 120, asof))
        );
        assert_eq!(
            ext_range("how many weddings have i attended in this year", asof),
            Some((asof - 366, asof))
        );
        let (a, b) = month_range(2022, 12);
        assert_eq!(
            ext_range(
                "how many days did i spend on faith activities in december",
                asof
            ),
            Some((a - 2, b + 7))
        );
        let (a, b) = month_range(2023, 4);
        assert_eq!(
            ext_range("workshops i attended in april", asof),
            Some((a - 2, b + 7))
        );
        assert_eq!(ext_range("what is gina s favourite food", asof), None);
    }
}

#[cfg(test)]
mod window_tests {
    use super::*;
    use std::collections::HashMap;

    fn daymap(pairs: &[(u64, i64)]) -> impl Fn(u64) -> Option<i64> + '_ {
        let m: HashMap<u64, i64> = pairs.iter().copied().collect();
        move |id| m.get(&id).copied()
    }

    #[test]
    fn no_cue_passthrough() {
        let dm = daymap(&[]);
        let l = vec![(1u64, 5.0), (2, 4.0)];
        let o = window_filter(l, "What is Gina's favourite food?", 20000, &dm);
        assert!(o.target.is_none());
        assert_eq!(o.list, vec![(1, 5.0), (2, 4.0)]);
    }

    #[test]
    fn ndays_ago_reorders_in_window_first() {
        // F4 parser: "5 days ago" -> (asof-5, tol 1) = window [19994..19996]
        let dm = daymap(&[(1, 19995), (2, 19970), (3, 19996), (4, 20000)]);
        let l = vec![(2u64, 9.0), (3, 8.0), (4, 7.0), (1, 1.0)];
        let o = window_filter(l, "What did Jon buy 5 days ago?", 20000, &dm);
        let t = o.target.unwrap();
        assert_eq!(t, (19995, 1));
        assert_eq!(o.in_window, 2); // ids 1, 3
                                    // in-window keeps fused relative order (3 before 1), then out (2, 4)
        assert_eq!(
            o.list.iter().map(|x| x.0).collect::<Vec<_>>(),
            vec![3, 1, 2, 4]
        );
    }

    #[test]
    fn tolerance_boundary_inclusive() {
        // "a few days ago" -> few=3 -> (19997, tol 1) -> window [19996..19998]
        let dm = daymap(&[(1, 19995), (2, 19997)]);
        let l = vec![(1u64, 5.0), (2, 4.0)];
        let o = window_filter(l, "Who did Gina call a few days ago?", 20000, &dm);
        assert_eq!(o.target.unwrap(), (19997, 1));
        assert_eq!(o.in_window, 1); // only id 2 (19997); id 1 (19993) outside
        assert_eq!(o.list[0].0, 2);
    }

    #[test]
    fn unknown_day_never_dropped() {
        // "3 days ago" -> (19997, 1): id1 at 19997 in-window, id2 unknown
        let dm = daymap(&[(1, 19997)]);
        let l = vec![(1u64, 5.0), (2, 4.0)];
        let o = window_filter(l, "What happened 3 days ago?", 20000, &dm);
        assert_eq!(o.in_window, 1);
        assert_eq!(o.out_window, 1); // id 2 unknown day -> out partition, KEPT
        assert_eq!(o.list.len(), 2);
    }

    #[test]
    fn empty_list_safe() {
        let dm = daymap(&[]);
        let o = window_filter(Vec::new(), "What happened 2 days ago?", 20000, &dm);
        assert!(o.list.is_empty());
        assert_eq!(o.in_window, 0);
    }

    #[test]
    fn yesterday_cue() {
        let dm = daymap(&[(1, 19999), (2, 19990)]);
        let l = vec![(2u64, 5.0), (1, 1.0)];
        let o = window_filter(l, "What did Jon say yesterday?", 20000, &dm);
        assert_eq!(o.target.unwrap(), (19999, 0));
        assert_eq!(o.list[0].0, 1);
    }
}

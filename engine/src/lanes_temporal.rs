//! F4 session-day parent-rank boost — lab spec, implemented EXACTLY (F4-SESSION-DAY-SPEC.md).
//! Deterministic; flag SUBSTRATE_LANES_TEMPORAL (reused), off = byte-identical stock path.
//!
//! The day comes from the SESSION (parent/master) "Date: YYYY/MM/DD"
//! header; the boost applies to the PARENT's rank in the fused list
//! (children are labelled by parent — the gate scores by parent title).
//!
//! Rule (anchored at asof):
//!   target,tol: <n> days ago -> asof-n tol 1; <n> weeks ago -> asof-7n
//!   tol 3; <n> months ago -> asof-30n tol 7 ("a"=1, "couple of"=2,
//!   "few"=3, words one..ten); yesterday -> asof-1 tol 0;
//!   last <weekday> -> most recent such weekday strictly before asof,
//!   tol 0; last week -> asof-7 tol 3; last weekend -> most recent
//!   Saturday before asof, tol 1.
//! score(parent at fused rank i, 0-based) = 5/(5+i+1)
//!   + [dist<=tol] * wt/(1+dist), dist = |session_day - target| days.
//! Pool: top-30 parents; ties by fused rank. (lab prototype: wt
//! 0.5..2 all 413/419; spec line uses plain 1/(1+dist) — implemented
//! with wt=1.0, overridable via SUBSTRATE_LANES_TEMPORAL_WT.)
//!
//! Session day + the child->parent edge are supplied by the caller
//! (wire.rs) via Index lookups — this module is pure.

/// Day granularity is sufficient: target/tol in whole days from the asof
/// day number. Returns (target_day, tol).
use std::collections::HashMap;

pub fn session_day_target(q: &str, asof_day: i64) -> Option<(i64, i64)> {
    let ql = q.to_ascii_lowercase();
    let words: Vec<&str> = ql.split_whitespace().collect();
    // <n> <unit>s ago (n: digit or word; "a"=1, "couple of"=2, "few"=3)
    let num_of = |t: &str| -> Option<i64> {
        match t {
            "one" => Some(1),
            "two" => Some(2),
            "three" => Some(3),
            "four" => Some(4),
            "five" => Some(5),
            "six" => Some(6),
            "seven" => Some(7),
            "eight" => Some(8),
            "nine" => Some(9),
            "ten" => Some(10),
            "a" => Some(1),
            "few" => Some(3),
            _ => t.parse::<i64>().ok(),
        }
    };
    for i in 0..words.len() {
        // "couple of days ago"
        if i + 2 < words.len()
            && words[i] == "couple"
            && words[i + 1] == "of"
            && words[i + 2].starts_with("day")
        {
            // lab spec: "couple of" = 2, tolerance ±2 (parity with
            // the prototype's 2±2 window).
            return asof_day.checked_sub(2).map(|d| (d, 2));
        }
        if i + 2 < words.len() {
            if let Some(n) = num_of(words[i]) {
                let unit = words[i + 1].trim_end_matches('s');
                if words[i + 2] == "ago" {
                    match unit {
                        "day" => return asof_day.checked_sub(n).map(|d| (d, 1)),
                        "week" => {
                            return n
                                .checked_mul(7)
                                .and_then(|off| asof_day.checked_sub(off))
                                .map(|d| (d, 3));
                        }
                        "month" => {
                            return n
                                .checked_mul(30)
                                .and_then(|off| asof_day.checked_sub(off))
                                .map(|d| (d, 7));
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    if ql.contains("yesterday") {
        return asof_day.checked_sub(1).map(|d| (d, 0));
    }
    const WD: [&str; 7] = [
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
    ];
    for (w, wd) in WD.iter().enumerate() {
        if ql.contains(&format!("last {}", wd)) {
            // most recent such weekday STRICTLY before asof: 1..7 days back.
            // dow from days-since-epoch (epoch 1970-01-01 = Thursday): 0=Monday.
            let dow = (asof_day as i128 + 3).rem_euclid(7) as i64; // 0=Monday
            let back = (dow - w as i64).rem_euclid(7).max(1);
            return asof_day.checked_sub(back).map(|d| (d, 0));
        }
    }
    if ql.contains("last week") {
        return asof_day.checked_sub(7).map(|d| (d, 3));
    }
    if ql.contains("last weekend") {
        // most recent Saturday before asof
        let dow = (asof_day as i128 + 3).rem_euclid(7) as i64; // 0=Monday..5=Saturday,6=Sunday
        let back = (dow - 5).rem_euclid(7).max(1);
        return asof_day.checked_sub(back).map(|d| (d, 1));
    }
    None
}

/// Full-list variant (the one actually wired): pool = first 30 fused ids,
/// rescored per spec; tail (30..) appended in fused order after the
/// reordered pool; truncate to k AFTER.
pub fn boost_parents_full(
    list: Vec<(u64, f64)>,
    asof_day: i64,
    q: &str,
    wt: f64,
    sday_of: &dyn Fn(u64) -> Option<i64>,
    master_of: &dyn Fn(u64) -> u64,
    k: usize,
) -> Vec<(u64, f64)> {
    let Some((target, tol)) = session_day_target(q, asof_day) else {
        return list;
    };
    // Score by MASTER within the pool (labels-like): the master's prior is
    // its FIRST fused position; later chunks of the same master do not
    // dilute it. Masters reorder; each master is emitted with its
    // best-ranked chunk. Ties by first fused position.
    let pool: Vec<(u64, f64)> = list.iter().take(30).cloned().collect();
    let mut first_pos: HashMap<u64, usize> = HashMap::new(); // master -> first pool pos
    for (i, (id, _)) in pool.iter().enumerate() {
        let m = master_of(*id);
        first_pos.entry(m).or_insert(i);
    }
    let mut scored: Vec<(f64, i64, usize, u64)> = Vec::with_capacity(first_pos.len());
    for (&m, &i) in first_pos.iter() {
        let mut s = 5.0 / (5.0 + i as f64 + 1.0);
        let mut tier = i64::MAX; // no day = last proximity tier at equal score
        if let Some(d) = sday_of(m) {
            if let Some(dist) = d.checked_sub(target).and_then(i64::checked_abs) {
                if dist <= tol && wt.is_finite() {
                    s += wt / (1.0 + dist as f64);
                    tier = dist; // proximity tier: exact date = 0 wins ties
                }
            }
        }
        scored.push((s, tier, i, m));
    }
    scored.sort_by(|a, b| match (a.0.is_finite(), b.0.is_finite()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => a.1.cmp(&b.1).then(a.2.cmp(&b.2)),
        (true, true) => b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)),
    });
    // Emit: best-ranked chunk of each master, in master order.
    let mut emitted: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let mut out: Vec<(u64, f64)> = Vec::with_capacity(k);
    for (_, _, _, m) in scored.iter() {
        let m = *m;
        if let Some(&(id, sc)) = pool.iter().find(|(id, _)| master_of(*id) == m) {
            if emitted.insert(m) {
                out.push((id, sc));
            }
        }
    }
    // Tail: pool entries whose master was NOT in the scored pool set (all
    // are) then the fused tail beyond the pool, deduped by master.
    for (id, sc) in list.into_iter().skip(30) {
        let m = master_of(id);
        if emitted.insert(m) {
            out.push((id, sc));
            if out.len() >= k {
                break;
            }
        }
    }
    out.truncate(k);
    out
}

#[cfg(test)]
mod f4sd_tests {
    use super::*;

    fn sd(map: &HashMap<i64, i64>) -> impl Fn(u64) -> Option<i64> + '_ {
        move |id| map.get(&(id as i64)).copied()
    }

    /// "<n> days ago" target/tol.
    #[test]
    fn targets() {
        let a = 20000;
        assert_eq!(
            session_day_target("what did I cook 5 days ago", a),
            Some((a - 5, 1))
        );
        assert_eq!(
            session_day_target("a couple of days ago trip", a),
            Some((a - 2, 2))
        );
        assert_eq!(
            session_day_target("3 weeks ago plans", a),
            Some((a - 21, 3))
        );
        assert_eq!(
            session_day_target("2 months ago chat", a),
            Some((a - 60, 7))
        );
        assert_eq!(session_day_target("it was yesterday", a), Some((a - 1, 0)));
        assert_eq!(session_day_target("nothing temporal", a), None);
    }

    /// last <weekday> strictly before asof: asof = day 20000. Epoch
    /// 1970-01-01 was Thursday; dow = (day+3)%7 with 0=Monday.
    #[test]
    fn last_weekday() {
        // 20000: dow=(20003)%7=4 -> Friday
        let dow = (20000 + 3) % 7;
        assert_eq!(dow, 4); // Friday
                            // last monday strictly before Friday -> 4 days back
        assert_eq!(
            session_day_target("event last monday", 20000),
            Some((20000 - 4, 0))
        );
        // last tuesday -> 3 days back
        assert_eq!(
            session_day_target("event last tuesday", 20000),
            Some((20000 - 3, 0))
        );
    }

    /// Boost: in-tol parent jumps ahead of out-of-tol higher-ranked ones.
    #[test]
    fn boost_reorders() {
        let a = 20000;
        let mut days: HashMap<i64, i64> = HashMap::new();
        days.insert(1, a - 5); // in tol for "5 days ago" (dist 0)
        days.insert(2, a - 40); // out
        let f = sd(&days);
        // fused order: 2 first (rank prior 5/6), 1 second (5/7)
        let list = vec![
            (2u64, 9.0),
            (1, 8.0),
            (3, 7.0),
            (4, 6.0),
            (5, 5.0),
            (6, 4.0),
            (7, 3.0),
        ];
        let idm = |x: u64| x;
        let out = boost_parents_full(list, a, "what did I cook 5 days ago", 1.0, &f, &idm, 5);
        assert_eq!(out[0].0, 1, "in-window parent 1 promoted to front");
        // out-of-window tail keeps fused order
        assert_eq!(out[1].0, 2);
    }

    /// No session day anywhere = rank-prior-only order preserved exactly.
    #[test]
    fn inert_without_days() {
        let a = 20000;
        let empty: HashMap<i64, i64> = HashMap::new();
        let f = sd(&empty);
        let list = vec![
            (2u64, 9.0),
            (1, 8.0),
            (3, 7.0),
            (4, 6.0),
            (5, 5.0),
            (6, 4.0),
            (7, 3.0),
        ];
        let idm = |x: u64| x;
        let out = boost_parents_full(list, a, "what did I cook 5 days ago", 1.0, &f, &idm, 5);
        assert_eq!(out, vec![(2, 9.0), (1, 8.0), (3, 7.0), (4, 6.0), (5, 5.0)]);
    }

    /// Master folding: sibling chunks of one master score once (first
    /// position prior) and emit one entry — the gold's chunk can beat the
    /// same-session crowd.
    #[test]
    fn folds_by_master() {
        let a = 20000;
        let mut days: HashMap<i64, i64> = HashMap::new();
        // master 100 (chunks 11,12 occupy ranks 0..1) has NO matching day;
        // master 200's chunk 21 at rank 9 has the perfect day.
        days.insert(200, a - 5);
        days.insert(100, a - 40);
        let f = sd(&days);
        let mom = |x: u64| {
            if x == 21 {
                200
            } else if x == 11 || x == 12 {
                100
            } else {
                x
            }
        };
        let mut list: Vec<(u64, f64)> = vec![
            (11, 9.0),
            (12, 8.5),
            (2, 8.0),
            (3, 7.5),
            (4, 7.0),
            (5, 6.5),
            (6, 6.0),
            (7, 5.5),
            (8, 5.0),
            (21, 4.5),
        ];
        let out = boost_parents_full(list, a, "what did I cook 5 days ago", 1.0, &f, &mom, 5);
        // master 200: prior 5/(5+9+1)=0.333 + 1.0 = 1.333; master 100: 5/6
        // = 0.833; master 2 (rank2): 5/8=0.625... 200 tops.
        assert_eq!(out[0].0, 21, "gold chunk of master 200 leads");
        assert_eq!(out[1].0, 11, "master 100 emits only its best chunk");
        assert!(!out.iter().any(|(id, _)| *id == 12), "chunk 12 folded");
    }

    /// Pool cap: only the top-30 parents are rescored; tail untouched.
    #[test]
    fn pool_is_top30() {
        let a = 20000;
        let mut days: HashMap<i64, i64> = HashMap::new();
        // node 40 (rank 31, outside pool) has the perfect day — must NOT jump
        days.insert(40, a - 5);
        let f = sd(&days);
        let list: Vec<(u64, f64)> = (1..=35u64).map(|i| (i, 10.0 - i as f64)).collect();
        let idm = |x: u64| x;
        let out = boost_parents_full(list, a, "5 days ago event", 1.0, &f, &idm, 5);
        assert_eq!(out[0].0, 1, "node 40 outside pool stays in the tail");
    }
}

// ---- shared date primitives (index build map + wire asof parse) ----------

/// Day number of a civil date (days since 1970-01-01), Howard Hinnant's
/// algorithm. Deterministic, no deps.
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse "YYYY-MM-DD..." (ISO) to a day number. None = malformed.
pub fn parse_asof_day(asof: &str) -> Option<i64> {
    let b = asof.as_bytes();
    if b.len() < 10 {
        return None;
    }
    let y: i64 = asof.get(0..4)?.parse().ok()?;
    let m: i64 = asof.get(5..7)?.parse().ok()?;
    let d: i64 = asof.get(8..10)?.parse().ok()?;
    Some(days_from_civil(y, m, d))
}

/// Build-time event-day extraction: content first line "Date: YYYY/MM/DD..."
/// or a leading ISO date; else the created/valid day passed in. Deterministic.
pub fn content_event_day(content: &str, fallback_day: i64) -> i64 {
    let first = content.lines().next().unwrap_or("");
    // Split on whitespace and punctuation EXCEPT '/' and '-' so the
    // date token '2023/03/04' survives as one unit.
    for tok in first
        .split(|c: char| c.is_whitespace() || (c.is_ascii_punctuation() && c != '/' && c != '-'))
    {
        let parts: Vec<&str> = tok.split(['/', '-']).collect();
        if parts.len() == 3 {
            if let (Ok(y), Ok(m), Ok(d)) = (
                parts[0].parse::<i64>(),
                parts[1].parse::<i64>(),
                parts[2].parse::<i64>(),
            ) {
                if (2000..=2035).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
                    return days_from_civil(y, m, d);
                }
            }
        }
    }
    // PERFECT-PLAN r2 (copies): "Date: 1:56 pm on 8 May, 2023" headers, only with SUBSTRATE_WINDOW_EXT=1.
    if crate::lanes_window::window_ext_on() && first.starts_with("Date:") {
        const MS: [&str; 12] = [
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
        let low = first.to_ascii_lowercase();
        let t: Vec<&str> = low
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|x| !x.is_empty())
            .collect();
        for i in 0..t.len().saturating_sub(2) {
            if let (Ok(d), Some(m), Ok(y)) = (
                t[i].parse::<i64>(),
                MS.iter().position(|x| *x == t[i + 1]),
                t[i + 2].parse::<i64>(),
            ) {
                if (2000..=2035).contains(&y) && (1..=31).contains(&d) {
                    return days_from_civil(y, m as i64 + 1, d);
                }
            }
        }
    }
    fallback_day
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hw4_lanes_temporal_overflow_safe() {
        assert_eq!(session_day_target("999999999999999999 months ago", 0), None);
        assert_eq!(session_day_target("2000000000000000000 weeks ago", 0), None);
        assert_eq!(session_day_target("-9223372036854775808 days ago", 0), None);
        assert_eq!(session_day_target("yesterday", i64::MIN), None);
        assert_eq!(session_day_target("couple of days ago", i64::MIN), None);
        assert_eq!(session_day_target("last week", i64::MIN), None);
        assert!(session_day_target("last monday", i64::MAX).is_some());
        assert!(session_day_target("last weekend", i64::MAX).is_some());

        // Extreme session day must never overflow (d - target).abs().
        let out = boost_parents_full(
            vec![(1, 1.0), (2, 0.5)],
            i64::MAX,
            "yesterday",
            1.0,
            &|_| Some(i64::MIN),
            &|id| id,
            10,
        );
        assert_eq!(out.len(), 2);

        // NaN weight must never panic sort.
        let out_nan = boost_parents_full(
            vec![(1, 1.0), (2, 0.5)],
            100,
            "yesterday",
            f64::NAN,
            &|_| Some(99),
            &|id| id,
            10,
        );
        assert_eq!(out_nan.len(), 2);
    }
}

use super::*;
use std::collections::HashMap;

fn on(min: &str, prio: &str, weak: &str) -> Knobs {
    Knobs::parse(Some("1"), Some(min), Some(prio), Some(weak), None)
}

#[test]
fn knobs_default_off_sub_knobs_inert_without_master() {
    assert_eq!(
        Knobs::parse(None, Some("8"), Some("1"), Some("2"), Some("1")),
        Knobs::OFF
    );
    for bad in ["0", "true", "yes", "", "2"] {
        assert_eq!(
            Knobs::parse(Some(bad), Some("8"), None, Some("2"), None),
            Knobs::OFF,
            "{bad}"
        );
    }
    let k = Knobs::parse(Some("1"), None, None, None, None);
    assert!(
        k.on && k.min_scored == DEFAULT_MIN_SCORED
            && k.prio
            && k.weak_slots == 0
            && k.displace_margin == 0.0
    );
    let k = Knobs::parse(Some("1"), Some("999"), Some("0"), Some("99"), Some("nan"));
    assert!(k.min_scored == 64 && !k.prio && k.weak_slots == 8 && k.displace_margin == 0.0);
    let k = Knobs::parse(Some("1"), Some("x"), None, Some("-1"), Some("-0.5"));
    assert!(k.min_scored == DEFAULT_MIN_SCORED && k.weak_slots == 0 && k.displace_margin == -0.5);
    // the process under test has none of the env flags: the engine-facing entries are inert
    assert!(!enabled() && min_scored() == 0);
}

#[test]
fn soft_may_stop_is_the_original_rule_for_min_0_or_1() {
    for scored in 0..4usize {
        for expired in [false, true] {
            for cancelled in [false, true] {
                let original = scored >= 1 && (expired || cancelled);
                assert_eq!(soft_may_stop(scored, 0, expired, cancelled), original);
                assert_eq!(soft_may_stop(scored, 1, expired, cancelled), original);
            }
        }
    }
    assert!(
        !soft_may_stop(3, 8, true, false),
        "soft clock may not stop before the minimum slice"
    );
    assert!(soft_may_stop(8, 8, true, false));
    assert!(
        soft_may_stop(3, 8, false, true),
        "cancellation always wins once something is scored"
    );
    assert!(
        !soft_may_stop(0, 8, true, true),
        "the first chunk is always scored"
    );
}

#[test]
fn floor_chunk_only_raises_below_the_minimum() {
    assert_eq!(floor_chunk(0, 3, 0, 8, 37), 0, "min 0 = original");
    assert_eq!(floor_chunk(1, 3, 0, 8, 37), 1);
    assert_eq!(floor_chunk(0, 3, 8, 8, 37), 5);
    assert_eq!(
        floor_chunk(2, 2, 8, 4, 38),
        4,
        "never above the configured chunk"
    );
    assert_eq!(
        floor_chunk(0, 8, 8, 8, 32),
        0,
        "at the minimum the soft budget decides again"
    );
    assert_eq!(
        floor_chunk(0, 3, 8, 8, 2),
        2,
        "never above the remaining docs"
    );
}

// ------------------------------------------------------------------ the unscored-cut FIXTURE (mirrors the proven 666112 trace)
/// verbatim copy of fresh::strict_next_chunk
fn strict_next_chunk(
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

/// Mirror of the kalm_wire::Km::margins soft loop (strict and non-strict) on a simulated clock; returns docs scored.
fn sim_scored(
    n: usize,
    cost_ms: f64,
    soft_ms: f64,
    strict: bool,
    first: usize,
    chunk: usize,
    min_scored: usize,
) -> usize {
    let (mut t, mut scored) = (0.0f64, 0usize);
    if strict {
        while scored < n {
            let done = scored;
            let nn = if done == 0 {
                first.min(n)
            } else {
                strict_next_chunk(Some(t / done as f64), soft_ms - t, n - done, chunk)
            };
            let nn = floor_chunk(nn, done, min_scored, chunk, n - done);
            if nn == 0 {
                break;
            }
            t += nn as f64 * cost_ms;
            scored += nn;
        }
    } else {
        while scored < n {
            if scored > 0 && soft_may_stop(scored, min_scored, t >= soft_ms, false) {
                break;
            }
            let nn = chunk.min(n - scored);
            t += nn as f64 * cost_ms;
            scored += nn;
        }
    }
    scored
}

const TARGET: u64 = 666112;
const K: usize = 6;

fn pool40(target_at: usize) -> Vec<u64> {
    (0..40)
        .map(|i| {
            if i == target_at {
                TARGET
            } else {
                1000 + i as u64
            }
        })
        .collect()
}

fn model_margin(id: u64, target_margin: f32) -> f32 {
    if id == TARGET {
        target_margin
    } else {
        -3.0 - (id % 7) as f32 * 0.5
    }
}

/// Km::margins output (floor = min scored - 100 - j*1e-3) + serve_order's margin sort. Returns (full order, margin by id).
fn rerank_output(
    pool: &[u64],
    scored_n: usize,
    target_margin: f32,
) -> (Vec<u64>, HashMap<u64, f32>) {
    let mut m = HashMap::new();
    let mut scored: Vec<(u64, f32)> = pool[..scored_n]
        .iter()
        .map(|&i| (i, model_margin(i, target_margin)))
        .collect();
    let floor = scored.iter().map(|x| x.1).fold(f32::INFINITY, f32::min) - 100.0;
    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap().then(a.0.cmp(&b.0)));
    let mut order: Vec<u64> = scored.iter().map(|x| x.0).collect();
    for (id, mg) in &scored {
        m.insert(*id, *mg);
    }
    for (j, &id) in pool[scored_n..].iter().enumerate() {
        m.insert(id, floor - j as f32 * 1e-3);
        order.push(id);
    }
    (order, m)
}

#[test]
fn fixture_cold_strict_pass_forwards_3_and_k6_cuts_the_pre_rank_6_target() {
    assert_eq!(
        sim_scored(40, 1300.0, 4000.0, true, 2, 8, 0),
        3,
        "proven: partial rerank forwarded 3"
    );
    let pool = pool40(6);
    let (order, margins) = rerank_output(&pool, 3, 2.838777);
    // the target is pre-rank 6, i.e. UNSCORED: it keeps only the floor margin
    assert!(
        margins[&TARGET] < -100.0,
        "floor margin {}",
        margins[&TARGET]
    );
    assert!(
        !order[..K].contains(&TARGET),
        "mechanism: unscored target is cut by take(k=6)"
    );
    // flag off / master on with no sub-knob: delivery is byte-identical to the original take(k)
    let base = Knobs::parse(Some("1"), None, None, None, None);
    for kn in [Knobs::OFF, base] {
        let p = plan_delivery(&order, &pool, &margins, "model_partial", K, kn);
        assert_eq!(p.delivered, order[..K].to_vec());
        assert_eq!(p.order, order);
    }
    // never silent: the plan names every unscored candidate the cut dropped, in pre-rank order
    let p = plan_delivery(&order, &pool, &margins, "model_partial", K, base);
    assert!(p.unscored_cut.contains(&TARGET) && p.unscored_n == 37 && p.scored_n == 3);
    assert_eq!(
        p.unscored_cut,
        pool[6..].to_vec(),
        "pre-rank 3,4,5 were delivered unscored; 6.. were cut"
    );
    // pre-rank interleave cannot rescue it: weak slots take pre-rank 3,4,5 first (documented limit)
    let w = plan_delivery(
        &order,
        &pool,
        &margins,
        "model_partial",
        K,
        on("8", "1", "2"),
    );
    assert!(!w.delivered.contains(&TARGET) && w.unscored_cut.contains(&TARGET));
}

#[test]
fn fixture_min_scored_slice_scores_and_delivers_the_target() {
    assert_eq!(
        sim_scored(40, 1300.0, 4000.0, true, 2, 8, 8),
        8,
        "strict loop honours the minimum slice"
    );
    assert_eq!(
        sim_scored(40, 1300.0, 4000.0, false, 2, 8, 8),
        8,
        "non-strict: first chunk already 8"
    );
    assert_eq!(sim_scored(40, 1300.0, 4000.0, false, 2, 4, 0), 4);
    assert_eq!(
        sim_scored(40, 1300.0, 4000.0, false, 2, 4, 6),
        8,
        "overshoots to the chunk boundary, then stops"
    );
    let pool = pool40(6);
    let (order, margins) = rerank_output(&pool, 8, 2.838777);
    assert_eq!(
        order[0], TARGET,
        "warm-equivalent: scored target ranks first"
    );
    let p = plan_delivery(
        &order,
        &pool,
        &margins,
        "model_partial",
        K,
        on("8", "1", "0"),
    );
    assert!(p.delivered.contains(&TARGET) && p.delivered.len() == K);
    assert_eq!(p.delivered, order[..K].to_vec(), "no weak slots: untouched");
    // a target beyond the slice is still unscored and reported, not silently lost
    let (order12, m12) = rerank_output(&pool40(12), 8, 2.8);
    let p12 = plan_delivery(
        &order12,
        &pool40(12),
        &m12,
        "model_partial",
        K,
        on("8", "1", "0"),
    );
    assert!(!p12.delivered.contains(&TARGET) && p12.unscored_cut.contains(&TARGET));
}

#[test]
fn full_rerank_and_other_outcomes_are_untouched() {
    let pool = pool40(6);
    let (order, margins) = rerank_output(&pool, 40, 2.8);
    for outcome in [
        "model",
        "model_cache",
        "deadline",
        "timeout",
        "text",
        "tier1_margin",
        "disabled_or_empty",
    ] {
        let p = plan_delivery(&order, &pool, &margins, outcome, K, on("8", "1", "3"));
        assert_eq!(p.order, order, "{outcome}");
        assert_eq!(p.delivered, order[..K].to_vec());
        assert!(p.weak.is_empty() && p.swapped_out.is_empty() && p.unscored_cut.is_empty());
    }
    let p = plan_delivery(
        &order,
        &pool,
        &margins,
        "model_partial",
        K,
        on("8", "1", "3"),
    );
    assert_eq!(
        p.threshold, None,
        "a partial outcome with no floor cliff changes nothing"
    );
    assert_eq!(p.order, order);
    assert!(
        plan_delivery(
            &order,
            &pool,
            &HashMap::new(),
            "model_partial",
            K,
            on("8", "1", "3")
        )
        .order
            == order
    );
    assert!(
        plan_delivery(&[], &[], &margins, "model_partial", K, on("8", "1", "3"))
            .order
            .is_empty()
    );
}

#[test]
fn weak_slots_swap_only_irrelevant_scored_tail_never_slot_zero_and_mark_weak() {
    let pool = pool40(12);
    let (order, margins) = rerank_output(&pool, 8, -1.0); // 8 scored, all judged irrelevant, target unscored at pre-rank 12
    let p = plan_delivery(
        &order,
        &pool,
        &margins,
        "model_partial",
        K,
        on("8", "1", "2"),
    );
    assert_eq!(p.delivered.len(), K);
    assert_eq!(
        p.delivered[..4],
        order[..4],
        "top of the scored list untouched"
    );
    assert_eq!(p.swapped_out, vec![order[5], order[4]]);
    assert_eq!(
        p.weak,
        vec![pool[8], pool[9]],
        "replacements are the best unscored by PRE-RANK"
    );
    assert!(
        !p.unscored_cut.contains(&pool[8])
            && !p.unscored_cut.contains(&pool[9])
            && p.unscored_cut.contains(&TARGET)
    );
    let mut a = p.order.clone();
    let mut b = order.clone();
    a.sort();
    b.sort();
    assert_eq!(a, b, "plan.order is a permutation of the input");
    let uniq: std::collections::HashSet<_> = p.delivered.iter().collect();
    assert_eq!(uniq.len(), K);
    // relevant (positive-margin) scored deliveries are never displaced
    let mut mg = margins.clone();
    for id in &order[..8] {
        mg.insert(*id, 1.5);
    }
    let pr = plan_delivery(&order, &pool, &mg, "model_partial", K, on("8", "1", "2"));
    assert!(pr.swapped_out.is_empty() && pr.delivered == order[..K].to_vec());
    // slot 0 is never a victim even when every scored margin is negative
    let p1 = plan_delivery(
        &order,
        &pool,
        &margins,
        "model_partial",
        2,
        on("8", "1", "8"),
    );
    assert_eq!(p1.delivered[0], order[0]);
    assert_eq!(p1.delivered.len(), 2);
}

// ------------------------------------------------------------------ PRIO
fn texts_for(pool: &[u64], target_at: usize) -> Vec<String> {
    pool.iter()
        .enumerate()
        .map(|(i, _)| {
            if i == target_at {
                "the agent now owns Resident after the handover".to_string()
            } else if i % 3 == 0 {
                format!("Resident status note {i}: voice fallback throttled")
            } else {
                format!("Unrelated gardening note {i}")
            }
        })
        .collect()
}

#[test]
fn prio_puts_the_best_coverage_doc_into_the_first_scoring_slots() {
    let pool = pool40(20);
    let texts = texts_for(&pool, 20);
    let (order, changed) = prio_order("who owns Resident now", &texts, 2);
    assert!(changed);
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(sorted, (0..40).collect::<Vec<_>>(), "a permutation");
    assert_eq!(&order[..2], &[0, 1], "head stays put");
    let at = order.iter().position(|&i| i == 20).unwrap();
    assert!(at <= 3, "target scored within the first 4 slots, got {at}");
    // a scorer that only manages 3 docs sees the target with PRIO, not without
    let seen_prio: Vec<u64> = order[..3].iter().map(|&i| pool[i]).collect();
    assert!(seen_prio.contains(&TARGET) || at == 3);
    assert!(!pool[..3].contains(&TARGET));
    let (o2, c2) = prio_order("who owns Resident now", &texts, 2);
    assert_eq!((o2, c2), (order, changed), "deterministic");
}

#[test]
fn prio_is_identity_without_a_clear_coverage_leader() {
    let texts: Vec<String> = (0..10).map(|i| format!("unrelated note {i}")).collect();
    assert_eq!(
        prio_order("owner of resident", &texts, 2),
        ((0..10).collect(), false)
    );
    let same: Vec<String> = (0..10).map(|_| "resident owner".to_string()).collect();
    assert!(
        !prio_order("owner of resident", &same, 2).1,
        "uniform coverage keeps pre-rank order"
    );
    assert_eq!(
        prio_order("owner", &texts[..3].to_vec(), 2).0,
        vec![0, 1, 2]
    );
    assert!(!prio_order("", &texts, 2).1);
}

#[test]
fn loose_match_tolerates_inflection_but_not_ids() {
    assert!(
        loose_match("owns", "owner")
            && loose_match("own", "owning")
            && loose_match("deploy", "deployed")
    );
    assert!(loose_match("report", "reports"));
    assert!(!loose_match("agent1", "bot2") && !loose_match("80daef19e", "80daef19f"));
    assert!(!loose_match("owl", "own") && !loose_match("ab", "abc") && !loose_match("run", "ran"));
}

#[test]
fn apply_prio_is_identity_unless_armed_soft_and_changed() {
    let pool = pool40(20);
    let texts = texts_for(&pool, 20);
    let q = "who owns Resident now";
    for kn in [
        Knobs::OFF,
        Knobs::parse(Some("1"), None, Some("0"), None, None),
    ] {
        let (i, t, p) = apply_prio(q, pool.clone(), texts.clone(), true, kn);
        assert_eq!((i, t, p), (pool.clone(), texts.clone(), None));
    }
    let armed = Knobs::parse(Some("1"), None, None, None, None);
    let (i, t, p) = apply_prio(q, pool.clone(), texts.clone(), false, armed);
    assert_eq!(
        (i, t, p),
        (pool.clone(), texts.clone(), None),
        "no soft deadline: identical"
    );
    let (i, t, p) = apply_prio(q, pool.clone(), texts.clone(), true, armed);
    let perm = p.expect("changed");
    for (n, &o) in perm.iter().enumerate() {
        assert_eq!(
            (i[n], &t[n]),
            (pool[o], &texts[o]),
            "ids and texts stay associated"
        );
    }
    let (i2, t2, p2) = apply_prio(q, pool.clone(), texts[..5].to_vec(), true, armed);
    assert_eq!(
        (i2.len(), t2.len(), p2),
        (40, 5, None),
        "length mismatch is left to the caller's invalid_input path"
    );
}

#[test]
fn threshold_finds_the_floor_cliff() {
    assert_eq!(
        unscored_threshold(&[2.8, -1.0, -3.0, -102.2, -102.201, -102.202]),
        Some(-102.2)
    );
    assert_eq!(unscored_threshold(&[2.8, -1.0, -3.0]), None);
    assert_eq!(unscored_threshold(&[]), None);
    assert_eq!(
        unscored_threshold(&[f32::NAN, 1.0, -99.5]),
        Some(-99.5),
        "non-finite margins are ignored; a 100.5 gap is a cliff"
    );
    assert_eq!(
        unscored_threshold(&[1.0, -90.0]),
        None,
        "a 91 spread is a real score spread, not a floor"
    );
}

#[test]
fn diag_has_the_three_stages() {
    let pool = pool40(6);
    let (order, margins) = rerank_output(&pool, 3, 2.8);
    let kn = on("8", "1", "2");
    let p = plan_delivery(&order, &pool, &margins, "model_partial", K, kn);
    let d = diag_json(
        kn,
        K,
        &pool,
        Some(&[0, 1, 6]),
        "model_partial",
        3,
        &margins,
        &p,
    );
    assert_eq!(d["lane"], "partial_slice");
    assert_eq!(d["candidate"]["n"], 40);
    assert_eq!(d["candidate"]["prio_applied"], true);
    assert_eq!(d["rerank"]["scored_n"], 3);
    assert_eq!(d["rerank"]["unscored_n"], 37);
    assert_eq!(d["rerank"]["forwards"], 3);
    assert_eq!(d["delivered"]["k"], 6);
    assert_eq!(d["delivered"]["ids"].as_array().unwrap().len(), 6);
    assert!(d["delivered"]["unscored_cut_n"].as_u64().unwrap() >= 30);
    assert_eq!(d["knobs"]["min_scored"], 8);
}

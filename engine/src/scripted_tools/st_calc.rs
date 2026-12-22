//! VB2: the numeric / census ops behind `st_ops` (pure: arguments in, bounded JSON out; no I/O, clock or env).
//! Where an engine arm exists in 79d the algorithm is a port (reach, knobs, srsknobs, slatecensus, srs retrievability);
//! stats, delta, judgecal, armplan have NO engine arm in 79d and are reconstructed from the engine's own prose (labcal.rs, judge.rs).
use crate::scripted_tools::st_ops::{clip, obj, r6, s_arr, s_int, s_num, s_str, OpErr, TSV_MAX};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn inp<T: Into<String>>(s: T) -> OpErr {
    OpErr::Input(s.into())
}
fn u(a: &Value, k: &str, d: u64) -> u64 {
    a.get(k).and_then(Value::as_u64).unwrap_or(d)
}
fn f(a: &Value, k: &str, d: f64) -> f64 {
    a.get(k).and_then(Value::as_f64).unwrap_or(d)
}

// ---------------------------------------------------------------------------------------------- outcome TSV (set, item, rank, arm)
pub struct Row {
    pub set: String,
    pub item: String,
    pub rank: u32,
    pub arm: String,
}
pub const MAX_ROWS: usize = 200_000;
/// Strict parse. Column 3 is the integer RANK (0 = miss), not a label: the skill's known trap.
pub fn parse_outcomes(text: &str) -> Result<Vec<Row>, OpErr> {
    let mut rows = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let l = line.trim_end_matches('\r');
        if l.trim().is_empty() {
            continue;
        }
        let c: Vec<&str> = l.split('\t').collect();
        if c.len() != 4 {
            return Err(inp(format!(
                "line {}: expected 4 tab-separated columns set,item,rank,arm; got {}",
                i + 1,
                c.len()
            )));
        }
        let rank = c[2].trim().parse::<u32>().map_err(|_| inp(format!("line {}: column 3 must be the integer rank (0 = miss), got `{}`: col 3 is rank, not label", i + 1, clip(c[2], 24))))?;
        if rows.len() >= MAX_ROWS {
            return Err(OpErr::TooLarge(format!("more than {MAX_ROWS} rows")));
        }
        rows.push(Row {
            set: c[0].into(),
            item: c[1].into(),
            rank,
            arm: c[3].trim().into(),
        });
    }
    if rows.is_empty() {
        return Err(inp("no rows"));
    }
    Ok(rows)
}
fn hit(rank: u32, k: u32) -> bool {
    rank > 0 && rank <= k
}
const BUCKETS: [(&str, u32, u32); 7] = [
    ("1", 1, 1),
    ("2", 2, 2),
    ("3", 3, 3),
    ("4-5", 4, 5),
    ("6-10", 6, 10),
    ("11-20", 11, 20),
    ("21+", 21, u32::MAX),
];

pub fn sch_stats() -> Value {
    obj(
        json!({"tsv": s_str(TSV_MAX), "ranks": s_arr(s_int(0, 1_000_000), 100_000), "k": s_int(1, 100), "arm": s_str(80)}),
        &[],
    )
}
pub fn op_stats(a: &Value) -> Result<Value, OpErr> {
    let k = u(a, "k", 6).min(u32::MAX as u64) as u32;
    let rows: Vec<Row> = match (
        a.get("tsv").and_then(Value::as_str),
        a.get("ranks").and_then(Value::as_array),
    ) {
        (Some(t), None) => parse_outcomes(t)?,
        (None, Some(r)) if !r.is_empty() => r
            .iter()
            .map(|x| Row {
                set: "-".into(),
                item: "-".into(),
                rank: x.as_u64().unwrap_or(0).min(u32::MAX as u64) as u32,
                arm: "ranks".into(),
            })
            .collect(),
        _ => return Err(inp("give exactly one non-empty `tsv` or `ranks`")),
    };
    let want = a.get("arm").and_then(Value::as_str);
    let mut by_arm: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for r in &rows {
        if want.map_or(true, |w| w == r.arm) {
            by_arm.entry(r.arm.as_str()).or_default().push(r);
        }
    }
    if by_arm.is_empty() {
        return Err(inp("no rows for that arm"));
    }
    let mut arms = Vec::new();
    for (arm, rs) in by_arm.iter().take(20) {
        let n = rs.len() as f64;
        let h = |kk: u32| rs.iter().filter(|r| hit(r.rank, kk)).count() as f64 / n;
        let mut hist: Vec<(String, u64)> = BUCKETS
            .iter()
            .map(|b| {
                (
                    b.0.to_string(),
                    rs.iter()
                        .filter(|r| r.rank >= b.1 && r.rank <= b.2 && r.rank > 0)
                        .count() as u64,
                )
            })
            .collect();
        hist.push((
            "miss".into(),
            rs.iter().filter(|r| r.rank == 0).count() as u64,
        ));
        let mut hits: Vec<u32> = rs.iter().filter(|r| r.rank > 0).map(|r| r.rank).collect();
        hits.sort_unstable();
        let mrr = rs
            .iter()
            .map(|r| if r.rank > 0 { 1.0 / r.rank as f64 } else { 0.0 })
            .sum::<f64>()
            / n;
        let mut sets: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
        for r in rs.iter() {
            let e = sets.entry(r.set.as_str()).or_default();
            e.0 += 1;
            e.1 += hit(r.rank, k) as u64;
        }
        let set_rows: Vec<Value> = sets.iter().take(20).map(|(s, (n, h))| json!({"set": clip(s, 60), "n": n, "hit_at_k": r6(*h as f64 / *n as f64)})).collect();
        arms.push(json!({"arm": clip(arm, 60), "n": rs.len(), "hit_at_1": r6(h(1)), "hit_at_3": r6(h(3)), "hit_at_k": r6(h(k)), "mrr": r6(mrr),
            "misses": hist.last().map(|x| x.1).unwrap_or(0), "median_rank_of_hits": hits.get(hits.len() / 2).copied(),
            "histogram": hist.iter().map(|(b, n)| json!({"bucket": b, "n": n})).collect::<Vec<_>>(), "sets": set_rows, "sets_total": sets.len()}));
    }
    Ok(
        json!({"k": k, "rows": rows.len(), "arms": arms, "arms_total": by_arm.len(), "note": "rank 0 = miss; answer-bearing = 0<rank<=k (falsify schema)"}),
    )
}

// ---------------------------------------------------------------------------------------------- delta
fn keyed(rows: Vec<Row>, which: &str) -> Result<BTreeMap<(String, String), u32>, OpErr> {
    let mut m = BTreeMap::new();
    for r in rows {
        if m.insert((r.set.clone(), r.item.clone()), r.rank).is_some() {
            return Err(inp(format!(
                "duplicate (set,item) key in {which}: {}/{}",
                clip(&r.set, 40),
                clip(&r.item, 40)
            )));
        }
    }
    Ok(m)
}
fn ord(rank: u32) -> u32 {
    if rank == 0 {
        u32::MAX
    } else {
        rank
    }
}
pub fn sch_delta() -> Value {
    obj(
        json!({"a": s_str(TSV_MAX), "b": s_str(TSV_MAX), "k": s_int(1, 100)}),
        &["a", "b"],
    )
}
pub fn op_delta(args: &Value) -> Result<Value, OpErr> {
    let k = u(args, "k", 6).min(u32::MAX as u64) as u32;
    let ma = keyed(parse_outcomes(args["a"].as_str().unwrap_or(""))?, "a")?;
    let mb = keyed(parse_outcomes(args["b"].as_str().unwrap_or(""))?, "b")?;
    let only_a = ma.keys().filter(|k| !mb.contains_key(*k)).count();
    let only_b = mb.keys().filter(|k| !ma.contains_key(*k)).count();
    if only_a + only_b > 0 {
        return Err(inp(format!(
            "unpaired items: {only_a} only in a, {only_b} only in b (pairing is strict)"
        )));
    }
    let (mut imp, mut wor, mut same, mut gained, mut lost) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut shifts: Vec<i64> = Vec::new();
    let mut movers: Vec<(i64, &(String, String), u32, u32)> = Vec::new();
    for (key, ra) in &ma {
        let rb = mb[key];
        match ord(rb).cmp(&ord(*ra)) {
            std::cmp::Ordering::Less => imp += 1,
            std::cmp::Ordering::Greater => wor += 1,
            _ => same += 1,
        }
        match (hit(*ra, k), hit(rb, k)) {
            (false, true) => gained += 1,
            (true, false) => lost += 1,
            _ => {}
        }
        if *ra > 0 && rb > 0 {
            let s = *ra as i64 - rb as i64;
            shifts.push(s);
            if s != 0 {
                movers.push((s, key, *ra, rb));
            }
        }
    }
    shifts.sort_unstable();
    movers.sort_by(|x, y| {
        y.0.unsigned_abs()
            .cmp(&x.0.unsigned_abs())
            .then(x.1.cmp(y.1))
    });
    let n = ma.len() as f64;
    Ok(
        json!({"k": k, "pairs": ma.len(), "improved": imp, "worsened": wor, "same": same, "gained_hit_at_k": gained, "lost_hit_at_k": lost,
        "delta_hit_at_k_pp": r6((gained as f64 - lost as f64) / n * 100.0), "median_rank_shift_both_hit": shifts.get(shifts.len() / 2).copied(),
        "top_movers": movers.iter().take(5).map(|(s, key, ra, rb)| json!({"set": clip(&key.0, 40), "item": clip(&key.1, 40), "rank_a": ra, "rank_b": rb, "shift": s})).collect::<Vec<_>>(),
        "note": "positive shift = item moved up in b; rank 0 (miss) sorts after every hit; hit flips only, no p-value: use paired_delta for McNemar"}),
    )
}

// ---------------------------------------------------------------------------------------------- normal quantiles (no table, no deps)
fn erf(x: f64) -> f64 {
    let ax = x.abs();
    let v = if ax < 3.0 {
        let (mut term, mut sum, mut n) = (ax, ax, 0.0f64);
        loop {
            n += 1.0;
            term *= -ax * ax / n;
            let t = term / (2.0 * n + 1.0);
            sum += t;
            if t.abs() < 1e-17 || n > 200.0 {
                break;
            }
        }
        sum * 2.0 / std::f64::consts::PI.sqrt()
    } else {
        // continued fraction for erfc, x >= 3
        let mut cf = 0.0f64;
        for i in (1..=60).rev() {
            cf = (i as f64 / 2.0) / (ax + cf);
        }
        1.0 - (-ax * ax).exp() / (std::f64::consts::PI.sqrt() * (ax + cf))
    };
    if x < 0.0 {
        -v
    } else {
        v
    }
}
pub fn norm_cdf(x: f64) -> f64 {
    0.5 * (1.0 + erf(x / std::f64::consts::SQRT_2))
}
/// Inverse normal CDF by bisection on `norm_cdf` (deterministic, ~1e-12).
pub fn norm_ppf(p: f64) -> f64 {
    if p.is_nan() || !(0.0..=1.0).contains(&p) {
        return f64::NAN;
    }
    if p == 0.0 {
        return f64::NEG_INFINITY;
    }
    if p == 1.0 {
        return f64::INFINITY;
    }
    let (mut lo, mut hi) = (-9.0f64, 9.0f64);
    for _ in 0..200 {
        let mid = 0.5 * (lo + hi);
        if norm_cdf(mid) < p {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    0.5 * (lo + hi)
}

// ---------------------------------------------------------------------------------------------- judgecal
pub fn sch_judgecal() -> Value {
    obj(
        json!({"pairs": s_arr(json!({"type":"array","items":{"type":"number"},"minItems":2,"maxItems":2}), 100_000), "bins": s_int(2, 20), "tolerance": s_num(0.0, 1.0)}),
        &["pairs"],
    )
}
pub fn op_judgecal(a: &Value) -> Result<Value, OpErr> {
    let bins = u(a, "bins", 10) as usize;
    if bins < 2 {
        return Err(inp("bins must be >= 2"));
    }
    let tol = f(a, "tolerance", 0.05);
    if !tol.is_finite() || !(0.0..=1.0).contains(&tol) {
        return Err(inp("tolerance must be finite in [0, 1]"));
    }
    let mut ps: Vec<(f64, bool)> = Vec::new();
    for (i, p) in a["pairs"].as_array().into_iter().flatten().enumerate() {
        let (pr, y) = (
            p[0].as_f64().unwrap_or(f64::NAN),
            p[1].as_f64().unwrap_or(f64::NAN),
        );
        if !(0.0..=1.0).contains(&pr) || !(y == 0.0 || y == 1.0) {
            return Err(inp(format!("pair {i}: need [p in 0..1, label 0 or 1]")));
        }
        ps.push((pr, y == 1.0));
    }
    let n = ps.len();
    if n == 0 {
        return Err(inp("no pairs"));
    }
    let npos = ps.iter().filter(|x| x.1).count();
    let brier = ps
        .iter()
        .map(|(p, y)| (p - *y as u8 as f64).powi(2))
        .sum::<f64>()
        / n as f64;
    let ll = ps
        .iter()
        .map(|(p, y)| {
            let q = if *y { *p } else { 1.0 - *p };
            -q.clamp(1e-12, 1.0).ln()
        })
        .sum::<f64>()
        / n as f64;
    let mut bs = vec![(0u64, 0.0f64, 0u64); bins];
    for (p, y) in &ps {
        let b = ((*p * bins as f64) as usize).min(bins - 1);
        bs[b].0 += 1;
        bs[b].1 += p;
        bs[b].2 += *y as u64;
    }
    let (mut ece, mut mce) = (0.0f64, 0.0f64);
    let mut rows = Vec::new();
    for (i, (c, sp, sy)) in bs.iter().enumerate() {
        if *c == 0 {
            continue;
        }
        let (mp, fp) = (sp / *c as f64, *sy as f64 / *c as f64);
        let gap = (mp - fp).abs();
        ece += gap * *c as f64 / n as f64;
        mce = mce.max(gap);
        rows.push(json!({"lo": r6(i as f64 / bins as f64), "hi": r6((i + 1) as f64 / bins as f64), "n": c, "mean_p": r6(mp), "frac_pos": r6(fp), "gap": r6(gap)}));
    }
    let nneg = n - npos;
    let auc = if npos > 0 && nneg > 0 {
        let mut idx: Vec<usize> = (0..n).collect();
        idx.sort_by(|&x, &y| ps[x].0.total_cmp(&ps[y].0).then_with(|| x.cmp(&y)));
        let (mut rank_sum, mut i) = (0.0f64, 0usize);
        while i < n {
            let mut j = i;
            while j + 1 < n && ps[idx[j + 1]].0 == ps[idx[i]].0 {
                j += 1;
            }
            let avg = (i + j) as f64 / 2.0 + 1.0;
            for t in i..=j {
                if ps[idx[t]].1 {
                    rank_sum += avg;
                }
            }
            i = j + 1;
        }
        Some(r6(
            (rank_sum - npos as f64 * (npos as f64 + 1.0) / 2.0) / (npos as f64 * nneg as f64)
        ))
    } else {
        None
    };
    let verdict = if n < 30 {
        "underpowered"
    } else if ece <= tol {
        "calibrated"
    } else {
        "uncalibrated"
    };
    Ok(
        json!({"n": n, "base_rate": r6(npos as f64 / n as f64), "brier": r6(brier), "log_loss": r6(ll), "auc": auc, "ece": r6(ece), "mce": r6(mce),
        "tolerance": tol, "verdict": verdict, "bins": rows, "note": "equal-width bins; n<30 is reported underpowered, never calibrated"}),
    )
}

// ---------------------------------------------------------------------------------------------- armplan
pub fn sch_armplan() -> Value {
    obj(
        json!({"n_items": s_int(2, 100_000_000), "discordant_rate": json!({"type":"number","minimum":0.0001,"maximum":1.0}), "alpha": json!({"type":"number","minimum":0.0001,"maximum":0.5}),
        "power": json!({"type":"number","minimum":0.5,"maximum":0.999}), "arms": s_int(2, 10), "effect_pp": json!({"type":"number","minimum":0.01,"maximum":100.0})}),
        &["n_items", "discordant_rate"],
    )
}
pub fn op_armplan(a: &Value) -> Result<Value, OpErr> {
    let n_u = u(a, "n_items", 2);
    if n_u < 2 {
        return Err(inp("n_items must be >= 2"));
    }
    let n = n_u as f64;
    let d = f(a, "discordant_rate", 0.2);
    let alpha = f(a, "alpha", 0.05);
    let power = f(a, "power", 0.8);
    let arms_u = u(a, "arms", 2);
    if arms_u < 2 {
        return Err(inp("arms must be >= 2"));
    }
    if !d.is_finite() || d <= 0.0 || d > 1.0 {
        return Err(inp("discordant_rate must be finite in (0, 1]"));
    }
    if !alpha.is_finite() || alpha <= 0.0 || alpha > 0.5 {
        return Err(inp("alpha must be finite in (0, 0.5]"));
    }
    if !power.is_finite() || power <= 0.0 || power >= 1.0 {
        return Err(inp("power must be finite in (0, 1)"));
    }
    let arms = arms_u as f64;
    let alpha_adj = alpha / (arms - 1.0);
    let (za, zb) = (norm_ppf(1.0 - alpha_adj / 2.0), norm_ppf(power));
    let mde = (za + zb) * (d / n).sqrt() * 100.0;
    let mut out = json!({"n_items": n as u64, "discordant_rate": d, "alpha": alpha, "alpha_adjusted": r6(alpha_adj), "power": power, "arms": arms as u64,
        "z_alpha": r6(za), "z_power": r6(zb), "mde_pp": r6(mde),
        "note": "normal approximation to paired McNemar: MDE = (z_a + z_b) * sqrt(d/n); arms>2 is Bonferroni against ONE control; a planning aid, not a test"});
    if let Some(e) = a.get("effect_pp").and_then(Value::as_f64) {
        if !e.is_finite() || e <= 0.0 {
            return Err(inp("effect_pp must be finite and > 0"));
        }
        let delta = e / 100.0;
        let req = ((za + zb).powi(2) * d / (delta * delta)).ceil();
        if !req.is_finite() || req < 0.0 || req > u64::MAX as f64 {
            return Err(inp(
                "n_required overflows integer range for given effect_pp",
            ));
        }
        out["effect_pp"] = json!(e);
        out["n_required"] = json!(req as u64);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------- reach (port of engine reach.rs measure)
fn token_spans(s: &str) -> Vec<(usize, usize)> {
    s.split_whitespace()
        .map(|t| {
            let st = t.as_ptr() as usize - s.as_ptr() as usize;
            (st, st + t.len())
        })
        .collect()
}
pub fn sch_reach() -> Value {
    let doc = obj(
        json!({"id": {}, "content": s_str(2_000_000), "chunks": s_arr(json!({"type":"array","items":{"type":"integer","minimum":0},"minItems":2,"maxItems":2}), 5000)}),
        &["id", "content"],
    );
    obj(
        json!({"documents": s_arr(doc, 5000), "truncate_tokens": s_int(0, 100_000)}),
        &["documents"],
    )
}
pub fn op_reach(a: &Value) -> Result<Value, OpErr> {
    let trunc = u(a, "truncate_tokens", 128) as usize;
    let (mut total, mut reach, mut full, mut cut) = (0u64, 0u64, 0u64, 0u64);
    let mut lens: Vec<u64> = Vec::new();
    for d in a["documents"].as_array().into_iter().flatten() {
        let c = d["content"].as_str().unwrap_or("");
        let toks = token_spans(c);
        let n = toks.len() as u64;
        total += n;
        lens.push(n);
        let spans: Vec<(usize, usize)> = d["chunks"]
            .as_array()
            .map(|v| {
                v.iter()
                    .map(|p| {
                        (
                            p[0].as_u64().unwrap_or(0) as usize,
                            p[1].as_u64().unwrap_or(0) as usize,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        if let Some(bad) = spans.iter().find(|(x, y)| x > y || *y > c.len()) {
            return Err(inp(format!(
                "chunk span {:?} is outside the document ({} bytes)",
                bad,
                c.len()
            )));
        }
        let r: u64 = if spans.is_empty() {
            if trunc == 0 {
                n
            } else {
                n.min(trunc as u64)
            }
        } else {
            let mut covered = vec![false; toks.len()];
            for (x, y) in &spans {
                let lo = toks.partition_point(|(ts, _)| ts < x);
                let mut hi = toks.partition_point(|(_, te)| te <= y);
                if trunc > 0 {
                    hi = hi.min(lo.saturating_add(trunc));
                }
                for cv in covered.iter_mut().take(hi).skip(lo) {
                    *cv = true;
                }
            }
            covered.iter().filter(|c| **c).count() as u64
        };
        reach += r;
        if r >= n {
            full += 1
        } else {
            cut += 1
        }
    }
    lens.sort_unstable();
    let (p50, p90, mx) = if lens.is_empty() {
        (0, 0, 0)
    } else {
        (
            lens[lens.len() / 2],
            lens[((lens.len() as f64 * 0.9) as usize).min(lens.len() - 1)],
            *lens.last().unwrap(),
        )
    };
    let frac = if total == 0 {
        0.0
    } else {
        reach as f64 / total as f64
    };
    Ok(
        json!({"documents": lens.len(), "truncate_tokens": trunc, "tokens_total": total, "tokens_reachable": reach, "documents_fully_reachable": full, "documents_truncated": cut,
        "p50_tokens": p50, "p90_tokens": p90, "max_tokens": mx, "reachable_fraction": r6(frac), "discarded_fraction": r6(1.0 - frac),
        "note": "census of the ceiling moving, NOT a retrieval score (engine reach.rs: I1 ranking-not-reach, I10)"}),
    )
}

// ---------------------------------------------------------------------------------------------- knobs / srsknobs
struct Knob {
    name: String,
    value: f64,
    min: Option<f64>,
    max: Option<f64>,
    prov: String,
    note: String,
}
fn prov_norm(p: &str) -> Option<&'static str> {
    match p.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
        "guessed" => Some("guessed"),
        "measuredonce" => Some("measured-once"),
        "measuredelsewhere" => Some("measured-elsewhere"),
        "fitted" => Some("fitted"),
        "pinnedidentity" => Some("pinned-identity"),
        _ => None,
    }
}
/// Parse `augmem knobs` (ranged=true: `name value [min..max] Prov` + indented note) or `srsknobs` (`name value Prov` + note).
fn parse_knobs(text: &str, ranged: bool) -> Result<Vec<Knob>, OpErr> {
    let mut out: Vec<Knob> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            match out.last_mut() {
                Some(k) if k.note.is_empty() => k.note = clip(line.trim(), 200),
                _ => {
                    return Err(inp(format!(
                        "line {}: a note line with no knob above it",
                        i + 1
                    )))
                }
            }
            continue;
        }
        let t: Vec<&str> = line.split_whitespace().collect();
        let want = if ranged { 4 } else { 3 };
        if t.len() != want {
            return Err(inp(format!(
                "line {}: expected {} fields (name value {}provenance), got {}",
                i + 1,
                want,
                if ranged { "[min..max] " } else { "" },
                t.len()
            )));
        }
        let value: f64 = t[1].parse().map_err(|_| {
            inp(format!(
                "line {}: value `{}` is not a number",
                i + 1,
                clip(t[1], 20)
            ))
        })?;
        if !value.is_finite() {
            return Err(inp(format!("line {}: value must be finite", i + 1)));
        }
        let (min, max) = if ranged {
            let b = t[2]
                .strip_prefix('[')
                .and_then(|x| x.strip_suffix(']'))
                .ok_or_else(|| inp(format!("line {}: range must look like [min..max]", i + 1)))?;
            let (lo, hi) = b
                .split_once("..")
                .ok_or_else(|| inp(format!("line {}: range must look like [min..max]", i + 1)))?;
            let lo_v = lo
                .parse::<f64>()
                .map_err(|_| inp(format!("line {}: bad min", i + 1)))?;
            let hi_v = hi
                .parse::<f64>()
                .map_err(|_| inp(format!("line {}: bad max", i + 1)))?;
            if !lo_v.is_finite() || !hi_v.is_finite() {
                return Err(inp(format!("line {}: range bounds must be finite", i + 1)));
            }
            if lo_v > hi_v {
                return Err(inp(format!("line {}: range min > max", i + 1)));
            }
            (Some(lo_v), Some(hi_v))
        } else {
            (None, None)
        };
        let p = prov_norm(t[want - 1]).ok_or_else(|| {
            inp(format!(
                "line {}: unknown provenance `{}`",
                i + 1,
                clip(t[want - 1], 30)
            ))
        })?;
        if out.len() >= 500 {
            return Err(OpErr::TooLarge("more than 500 knobs".into()));
        }
        out.push(Knob {
            name: clip(t[0], 60),
            value,
            min,
            max,
            prov: p.into(),
            note: String::new(),
        });
    }
    Ok(out)
}
fn rows_knobs(v: &Value) -> Result<Vec<Knob>, OpErr> {
    let mut out = Vec::new();
    for (i, r) in v.as_array().into_iter().flatten().enumerate() {
        let p = prov_norm(r["provenance"].as_str().unwrap_or(""))
            .ok_or_else(|| inp(format!("row {i}: unknown provenance")))?;
        let value = r["value"]
            .as_f64()
            .ok_or_else(|| inp(format!("row {i}: value is not a number")))?;
        if !value.is_finite() {
            return Err(inp(format!("row {i}: value must be finite")));
        }
        let min = match r.get("min") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let m = v
                    .as_f64()
                    .ok_or_else(|| inp(format!("row {i}: min is not a number")))?;
                if !m.is_finite() {
                    return Err(inp(format!("row {i}: min must be finite")));
                }
                Some(m)
            }
        };
        let max = match r.get("max") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let m = v
                    .as_f64()
                    .ok_or_else(|| inp(format!("row {i}: max is not a number")))?;
                if !m.is_finite() {
                    return Err(inp(format!("row {i}: max must be finite")));
                }
                Some(m)
            }
        };
        if let (Some(lo), Some(hi)) = (min, max) {
            if lo > hi {
                return Err(inp(format!("row {i}: range min > max")));
            }
        }
        out.push(Knob {
            name: clip(r["name"].as_str().unwrap_or("?"), 60),
            value,
            min,
            max,
            prov: p.into(),
            note: clip(r["note"].as_str().unwrap_or(""), 200),
        });
    }
    Ok(out)
}
fn table(a: &Value, text_k: &str, rows_k: &str, ranged: bool) -> Result<Option<Vec<Knob>>, OpErr> {
    match (a.get(text_k).and_then(Value::as_str), a.get(rows_k)) {
        (Some(t), None) => parse_knobs(t, ranged).map(Some),
        (None, Some(r)) => rows_knobs(r).map(Some),
        (None, None) => Ok(None),
        _ => Err(inp(format!("give `{text_k}` or `{rows_k}`, not both"))),
    }
}
fn knob_sch() -> Value {
    let row = obj(
        json!({"name": s_str(60), "value": {"type":"number"}, "min": {"type":"number"}, "max": {"type":"number"}, "provenance": s_str(30), "note": s_str(200)}),
        &["name", "value", "provenance"],
    );
    obj(
        json!({"text": s_str(200_000), "rows": s_arr(row.clone(), 500), "baseline_text": s_str(200_000), "baseline_rows": s_arr(row, 500)}),
        &[],
    )
}
pub fn sch_knobs() -> Value {
    knob_sch()
}
pub fn sch_srsknobs() -> Value {
    knob_sch()
}
fn audit(kind: &str, a: &Value, ranged: bool) -> Result<Value, OpErr> {
    let ks = table(a, "text", "rows", ranged)?
        .ok_or_else(|| inp("give `text` (CLI output) or `rows`"))?;
    if ks.is_empty() {
        return Err(inp("empty table"));
    }
    let base = table(a, "baseline_text", "baseline_rows", ranged)?;
    let mut by: BTreeMap<&str, u64> = BTreeMap::new();
    let mut names = BTreeSet::new();
    let mut dup = Vec::new();
    for k in &ks {
        *by.entry(k.prov.as_str()).or_default() += 1;
        if !names.insert(k.name.clone()) {
            dup.push(k.name.clone());
        }
    }
    let out_of_range: Vec<Value> = ks
        .iter()
        .filter(|k| matches!((k.min, k.max), (Some(lo), Some(hi)) if k.value < lo || k.value > hi))
        .take(20)
        .map(|k| json!({"name": k.name, "value": k.value, "min": k.min, "max": k.max}))
        .collect();
    let guessed = *by.get("guessed").unwrap_or(&0);
    let pinned: Vec<&str> = ks
        .iter()
        .filter(|k| k.prov == "pinned-identity")
        .take(20)
        .map(|k| k.name.as_str())
        .collect();
    let missing_note = ks.iter().filter(|k| k.note.is_empty()).count();
    let mut findings = vec![format!(
        "{} of {} {} are `guessed` (a constant with no recorded derivation)",
        guessed,
        ks.len(),
        kind
    )];
    if !out_of_range.is_empty() {
        findings.push(format!(
            "{} value(s) outside their own [min..max]",
            out_of_range.len()
        ));
    }
    if !dup.is_empty() {
        findings.push(format!("{} duplicate name(s)", dup.len()));
    }
    let drift = base.map(|b| {
        let bm: BTreeMap<&str, &Knob> = b.iter().map(|k| (k.name.as_str(), k)).collect();
        let cm: BTreeMap<&str, &Knob> = ks.iter().map(|k| (k.name.as_str(), k)).collect();
        let changed: Vec<Value> = cm.iter().filter_map(|(n, k)| bm.get(n).filter(|o| (o.value - k.value).abs() > 1e-12).map(|o| json!({"name": n, "from": o.value, "to": k.value}))).take(20).collect();
        let pc: Vec<Value> = cm.iter().filter_map(|(n, k)| bm.get(n).filter(|o| o.prov != k.prov).map(|o| json!({"name": n, "from": o.prov, "to": k.prov}))).take(20).collect();
        let added: Vec<&&str> = cm.keys().filter(|n| !bm.contains_key(*n)).take(20).collect();
        let removed: Vec<&&str> = bm.keys().filter(|n| !cm.contains_key(*n)).take(20).collect();
        json!({"compared": true, "changed": changed, "provenance_changed": pc, "added": added, "removed": removed})
    });
    if let Some(d) = &drift {
        let n = d["changed"].as_array().map_or(0, Vec::len)
            + d["added"].as_array().map_or(0, Vec::len)
            + d["removed"].as_array().map_or(0, Vec::len);
        findings.push(format!(
            "drift vs baseline: {n} knob(s) changed/added/removed"
        ));
    }
    Ok(
        json!({"kind": kind, "n": ks.len(), "by_provenance": by, "guessed_share": r6(guessed as f64 / ks.len() as f64), "pinned_identity": pinned, "out_of_range": out_of_range,
        "missing_note": missing_note, "duplicates": dup.iter().take(20).collect::<Vec<_>>(), "drift": drift.unwrap_or(json!({"compared": false})), "findings": findings}),
    )
}
pub fn op_knobs(a: &Value) -> Result<Value, OpErr> {
    audit("knobs", a, true)
}
pub fn op_srsknobs(a: &Value) -> Result<Value, OpErr> {
    audit("srsknobs", a, false)
}

// ---------------------------------------------------------------------------------------------- slatecensus (port of main.rs:2010 + node.rs MemType)
pub fn mem_type(s: &str) -> &'static str {
    match s.trim().to_ascii_lowercase().as_str() {
        "episodic" => "episodic",
        "semantic" => "semantic",
        "decision" => "decision",
        "rule" => "rule",
        "trait" => "trait",
        "observation" => "observation",
        "event" => "event",
        "system_status" | "system-status" | "systemstatus" => "system_status",
        _ => "unknown",
    }
}
pub fn is_fast(t: &str) -> bool {
    matches!(t, "episodic" | "observation" | "event" | "system_status")
}
pub fn sch_slatecensus() -> Value {
    obj(
        json!({"queries": s_arr(obj(json!({"hits": s_arr(s_str(40), 200)}), &["hits"]), 10_000), "k": s_int(1, 100)}),
        &["queries"],
    )
}
pub fn op_slatecensus(a: &Value) -> Result<Value, OpErr> {
    let k = u(a, "k", 6) as usize;
    let (mut nq, mut empty, mut emitted, mut all_fast) = (0u64, 0u64, 0u64, 0u64);
    let mut per: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut shares: Vec<f64> = Vec::new();
    for q in a["queries"].as_array().into_iter().flatten() {
        nq += 1;
        let hits: Vec<&'static str> = q["hits"]
            .as_array()
            .into_iter()
            .flatten()
            .take(k)
            .map(|h| mem_type(h.as_str().unwrap_or("")))
            .collect();
        if hits.is_empty() {
            empty += 1;
            continue;
        }
        let fast = hits.iter().filter(|t| is_fast(t)).count() as u64;
        for t in &hits {
            *per.entry(t).or_default() += 1;
            emitted += 1;
        }
        all_fast += fast;
        shares.push(fast as f64 / hits.len() as f64);
    }
    let all_fast_qs = shares.iter().filter(|s| **s >= 0.999).count();
    let mean = if shares.is_empty() {
        0.0
    } else {
        shares.iter().sum::<f64>() / shares.len() as f64
    };
    Ok(
        json!({"queries": nq, "queries_with_no_hit": empty, "k": k, "rows_emitted": emitted, "rows_emitted_fast": all_fast,
        "pooled_fast_share": r6(if emitted > 0 { all_fast as f64 / emitted as f64 } else { 0.0 }), "mean_per_question_fast_share": r6(mean),
        "questions_with_every_slot_fast": all_fast_qs, "by_mem_type": per, "note": "composition census, MUST NOT be quoted as recall (engine main.rs:2000)"}),
    )
}

// ---------------------------------------------------------------------------------------------- srs_due (srs.rs retrievability / interval_days)
const FACTOR: f64 = 19.0 / 81.0;
const DECAY: f64 = -0.5;
const SECS_PER_DAY: f64 = 86_400.0;
pub fn retrievability(stability: f64, elapsed_days: f64) -> f64 {
    (1.0 + FACTOR * (elapsed_days.max(0.0) / stability.max(1e-6))).powf(DECAY)
}
pub fn interval_days(stability: f64, target: f64) -> f64 {
    (stability / FACTOR) * (target.clamp(1e-6, 0.999_999).powf(1.0 / DECAY) - 1.0)
}
pub fn sch_srs_due() -> Value {
    let n = obj(
        json!({"id": {}, "stability": json!({"type":"number","minimum":0.0001,"maximum":100000.0}), "last_review_unix": s_int(0, 4_102_444_800)}),
        &["id", "stability", "last_review_unix"],
    );
    obj(
        json!({"nodes": s_arr(n, 20_000), "now_unix": s_int(0, 4_102_444_800), "target_retention": json!({"type":"number","minimum":0.5,"maximum":0.99}), "limit": s_int(1, 200)}),
        &["nodes", "now_unix"],
    )
}
pub fn op_srs_due(a: &Value) -> Result<Value, OpErr> {
    let now = a["now_unix"].as_i64().unwrap_or(0);
    let target = f(a, "target_retention", 0.9);
    let limit = u(a, "limit", 50) as usize;
    let mut due: Vec<(f64, String, f64, f64)> = Vec::new();
    let mut n = 0u64;
    for x in a["nodes"].as_array().into_iter().flatten() {
        n += 1;
        let s = x["stability"].as_f64().unwrap_or(1.0);
        let t =
            now.saturating_sub(x["last_review_unix"].as_i64().unwrap_or(now)) as f64 / SECS_PER_DAY;
        let r = retrievability(s, t);
        if r.is_finite() && r <= target + 1e-12 {
            let iv = interval_days(s, target);
            due.push((
                r,
                clip(x["id"].to_string().trim_matches('"'), 40),
                iv,
                t - iv,
            ));
        }
    }
    due.sort_by(|p, q| match (p.0.is_finite(), q.0.is_finite()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (false, false) => p.1.cmp(&q.1),
        (true, true) => p.0.total_cmp(&q.0).then(p.1.cmp(&q.1)),
    });
    Ok(
        json!({"nodes": n, "target_retention": target, "due_count": due.len(), "listed": due.len().min(limit),
        "due": due.iter().take(limit).map(|(r, id, iv, over)| json!({"id": id, "retrievability": r6(*r), "interval_days": r6(*iv), "overdue_days": r6(*over)})).collect::<Vec<_>>(),
        "note": "R=(1+19/81*t/S)^-0.5 (srs.rs); `now` is an argument, no clock is read; the engine's ranking prior stays pinned at identity"}),
    )
}

// ---------------------------------------------------------------------------------------------- mirror (dedupe / mirror-detect candidates)
fn words(s: &str) -> Vec<String> {
    s.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(String::from)
        .collect()
}
fn shingles(w: &[String]) -> BTreeSet<String> {
    if w.len() < 3 {
        return w.iter().cloned().collect();
    }
    w.windows(3).map(|x| x.join(" ")).collect()
}
pub fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    a.intersection(b).count() as f64 / a.union(b).count() as f64
}
pub fn sch_mirror() -> Value {
    let it = obj(
        json!({"id": {}, "text": s_str(20_000), "namespace": s_str(200)}),
        &["id", "text"],
    );
    obj(
        json!({"items": s_arr(it, 1000), "threshold": json!({"type":"number","minimum":0.5,"maximum":1.0})}),
        &["items"],
    )
}
struct MIt {
    id: String,
    ns: String,
    key: String,
    sh: BTreeSet<String>,
}
fn find(p: &mut Vec<usize>, x: usize) -> usize {
    let mut r = x;
    while p[r] != r {
        r = p[r];
    }
    let mut c = x;
    while p[c] != r {
        let nx = p[c];
        p[c] = r;
        c = nx;
    }
    r
}
pub fn op_mirror(a: &Value) -> Result<Value, OpErr> {
    let thr = f(a, "threshold", 0.9);
    let items: Vec<MIt> = a["items"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|x| {
            let w = words(x["text"].as_str().unwrap_or(""));
            MIt {
                id: clip(x["id"].to_string().trim_matches('"'), 40),
                ns: clip(x["namespace"].as_str().unwrap_or(""), 60),
                key: crate::scripted_tools::st_ops::sha_hex(w.join(" ").as_bytes()),
                sh: shingles(&w),
            }
        })
        .collect();
    let n = items.len();
    let mut parent: Vec<usize> = (0..n).collect();
    let mut min_sim: BTreeMap<usize, f64> = BTreeMap::new();
    let mut pairs = 0u64;
    for i in 0..n {
        for j in (i + 1)..n {
            let (la, lb) = (items[i].sh.len() as f64, items[j].sh.len() as f64);
            let sim = if items[i].key == items[j].key {
                1.0
            } else if la.min(lb) / la.max(lb).max(1.0) < thr {
                continue;
            } else {
                jaccard(&items[i].sh, &items[j].sh)
            };
            if sim >= thr {
                pairs += 1;
                let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
                if ri != rj {
                    parent[rj] = ri;
                }
                let r = find(&mut parent, i);
                let e = min_sim.entry(r).or_insert(1.0);
                *e = e.min(sim);
            }
        }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..n {
        let r = find(&mut parent, i);
        groups.entry(r).or_default().push(i);
    }
    let mut out: Vec<Value> = Vec::new();
    let mut total_groups = 0u64;
    for (r, m) in groups.iter().filter(|(_, m)| m.len() > 1) {
        total_groups += 1;
        let ns: BTreeSet<&str> = m.iter().map(|&i| items[i].ns.as_str()).collect();
        let exact = m.iter().all(|&i| items[i].key == items[m[0]].key);
        if out.len() < 20 {
            let mut ids: Vec<&str> = m.iter().map(|&i| items[i].id.as_str()).collect();
            ids.sort();
            out.push(json!({"kind": if exact { "exact" } else { "near" }, "size": m.len(), "ids": ids.iter().take(10).collect::<Vec<_>>(), "min_similarity": r6(*min_sim.get(r).unwrap_or(&1.0)), "cross_namespace": ns.len() > 1}));
        }
    }
    Ok(
        json!({"items": n, "threshold": thr, "similar_pairs": pairs, "groups": total_groups, "listed": out.len(), "group_list": out,
        "note": "read-only candidates. Invalidating a node does NOT remove it from recall until the lexical and semantic sidecars are rebuilt; this op never invalidates"}),
    )
}

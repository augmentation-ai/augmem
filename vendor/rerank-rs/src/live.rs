//! The reference Python rerank service policy, ported 1:1 (slate_order coverage-tier + kalm margin tiers + ORIGIN_FIRST), plus an
//! optional lexical shortlist for the MODEL path only. This is the policy the native server (models-rs-kalm `kalm_serve`) runs, so
//! the cutover replaces Python behaviour-for-behaviour; the only deliberate deviations from the Python service are
//!   (a) f32 native margins instead of bf16 torch margins,
//!   (b) the shortlist (cov1, M) in front of the model (text-decided pools never reach it),
//!   (c) the cooperative deadline.
//! Reference: the original Python rerank service this policy was ported from (slate_order, is_fragment, handle, origin_pairs).
//! Differences from the older `sv6_order` port in lib.rs (kept untouched for the earlier arms), all fixed here:
//!   * perfect branch: Python returns perfect + [every other index in engine order]; sv6_order put the non-perfect full docs first.
//!   * full-coverage family that fails the (long query | head_cov >= 0.5) test: Python falls through to the MODEL; sv6_order
//!     returned identity without a model call.
//!   * tail after a kalm pick that the guard/sibling rule vetoes: Python = [0] + the rest in KALM order; sv6_order = identity.
//!   * is_fragment counts raw tokens (stop words included) for the empty test.
//!   * chunk-card test is a regex search for `-- chunk \d+` anywhere in the first 120 chars of the first line.
use crate::{shortlist_pick_kind, Model};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

const STOP: &[&str] = &[
    "the", "a", "an", "of", "on", "in", "to", "for", "and", "or", "is", "are", "was", "were",
    "what", "who", "when", "where", "which", "how", "does", "did", "do",
];

/// python `_tok.findall(s.lower())`: maximal [a-z0-9]+ runs, all of them (no stop/len filter).
fn raw_tokens(s: &str) -> Vec<String> {
    let low = s.to_lowercase();
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in low.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// content tokens: not a stop word and len > 1 (python: `t not in STOP and len(t) > 1`), order and duplicates kept.
fn content_tokens(s: &str) -> Vec<String> {
    raw_tokens(s)
        .into_iter()
        .filter(|t| !STOP.contains(&t.as_str()) && t.len() > 1)
        .collect()
}

fn head_cov(q: &str, text: &str) -> f32 {
    let qt = content_tokens(q);
    if qt.is_empty() {
        return 0.0;
    }
    let first: String = text
        .split('\n')
        .next()
        .unwrap_or("")
        .chars()
        .take(120)
        .collect();
    let dt: HashSet<String> = raw_tokens(&first).into_iter().collect();
    qt.iter().filter(|t| dt.contains(*t)).count() as f32 / qt.len() as f32
}

fn is_file_card(text: &str) -> bool {
    text.split('\n')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase()
        .starts_with("file ")
}

fn chunk_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"-- chunk \d+").unwrap())
}

fn is_chunk_card(text: &str) -> bool {
    let first: String = text
        .split('\n')
        .next()
        .unwrap_or("")
        .chars()
        .take(120)
        .collect();
    chunk_re().is_match(&first)
}

/// python `is_fragment`
pub fn is_fragment(q: &str) -> bool {
    let t = raw_tokens(q);
    if t.is_empty() {
        return false;
    }
    if q.contains('?') {
        return false;
    }
    let ct = content_tokens(q);
    let ndig = ct
        .iter()
        .filter(|x| x.chars().any(|c| c.is_ascii_digit()))
        .count();
    if ndig >= 2 {
        return true;
    }
    if ct.len() <= 5 {
        return true;
    }
    const ACTION_WORDS: &[&str] = &[
        "did", "do", "was", "were", "is", "are", "had", "has", "have", "get", "got", "go", "went",
        "make", "made", "take", "took", "find", "found", "fix", "fixed", "deploy", "deployed",
        "build", "built", "run", "ran", "work", "worked", "see", "saw", "say", "said", "use",
        "used", "give", "gave", "keep", "kept", "put", "set", "start", "stop", "kill", "mean",
    ];
    if ct.iter().any(|x| ACTION_WORDS.contains(&x.as_str())) {
        return false;
    }
    let up = q.chars().filter(|c| c.is_uppercase()).count();
    (up as f64) > (q.chars().count() as f64) * 0.3
}

#[derive(Clone, Debug)]
pub struct LivePolicy {
    pub guard_t: f32,
    pub verbatim: bool,
    pub sib_m: f32,
    pub sv3_tq: usize,
    pub sv3_hs: f32,
    /// < 0 disables (python NAT_GUARD_T default -1)
    pub nat_guard_t: f32,
    pub origin_first: bool,
    pub of_tau: f64,
    pub of_minsh: usize,
    /// lexical shortlist size for the MODEL path (0 or >= n: full pool, exactly the python service).
    pub shortlist_m: usize,
    pub sl_kind: String,
}

impl LivePolicy {
    /// the live unit's env (kalm-rerank.service + b1kalm.conf): GUARD_T 1.5, VERBATIM 1, ORIGIN_FIRST 1, SV3_TQ 5, SV3_HS 0.5, SIB_M 0.3.
    pub fn python_live() -> Self {
        LivePolicy {
            guard_t: 1.5,
            verbatim: true,
            sib_m: 0.3,
            sv3_tq: 5,
            sv3_hs: 0.5,
            nat_guard_t: -1.0,
            origin_first: true,
            of_tau: 0.8,
            of_minsh: 12,
            shortlist_m: 0,
            sl_kind: "cov1".into(),
        }
    }
}

/// python `slate_order`: Some(order) when the pool is decided by TEXT alone (no model), else None.
pub fn slate_order(p: &LivePolicy, q: &str, texts: &[String]) -> Option<Vec<usize>> {
    let qt = content_tokens(q);
    if qt.is_empty() {
        return None;
    }
    let n = texts.len();
    let mut full = Vec::new();
    for (i, t) in texts.iter().enumerate() {
        let dt: HashSet<String> = raw_tokens(t).into_iter().collect();
        if qt.iter().all(|w| dt.contains(w)) && !is_file_card(t) && !is_chunk_card(t) {
            full.push(i);
        }
    }
    if full.is_empty() {
        return None;
    }
    let perfect: Vec<usize> = full
        .iter()
        .copied()
        .filter(|&i| head_cov(q, &texts[i]) >= 1.0)
        .collect();
    if !perfect.is_empty() {
        let mut o = perfect.clone();
        o.extend((0..n).filter(|i| !perfect.contains(i)));
        return Some(o);
    }
    if content_tokens(q).len() >= p.sv3_tq || head_cov(q, &texts[full[0]]) >= p.sv3_hs {
        let mut o = full.clone();
        o.extend((0..n).filter(|i| !full.contains(i)));
        return Some(o);
    }
    None
}

// ---- ORIGIN_FIRST --------------------------------------------------------------------------------------------------

fn card_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)^FILE\s+\S+\s*in folder\s+\S+\s*first\s+\d+\s+characters\s+of\s+\d+\s+extracted:?").unwrap())
}
fn chunkw_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)^#\s*\S+\s*--\s*chunk\s+\d+\s*#\s*\S+").unwrap())
}

fn wrapper_body(text: &str) -> (&str, bool) {
    if let Some(m) = card_re().find(text).or_else(|| chunkw_re().find(text)) {
        (&text[m.end()..], true)
    } else {
        (text, false)
    }
}

fn shingles(t: &str) -> HashSet<String> {
    let w = raw_tokens(t);
    let n = 5usize;
    let mut s = HashSet::new();
    if w.len() >= n {
        for i in 0..=(w.len() - n) {
            s.insert(w[i..i + n].join(" "));
        }
    }
    s
}

/// [(wrapper_idx, origin_idx)]: wrapper body contained (>= tau) in a non-wrapper doc of the same slate.
pub fn origin_pairs(p: &LivePolicy, texts: &[String]) -> Vec<(usize, usize)> {
    let info: Vec<(bool, HashSet<String>)> = texts
        .iter()
        .map(|t| {
            let (body, w) = wrapper_body(t);
            (w, shingles(if w { body } else { t }))
        })
        .collect();
    let mut out = Vec::new();
    for (wi, (isw, sw)) in info.iter().enumerate() {
        if !*isw || sw.len() < p.of_minsh {
            continue;
        }
        let mut best: Option<(f64, usize)> = None;
        for (oi, (ow, so)) in info.iter().enumerate() {
            if *ow || so.len() < p.of_minsh {
                continue;
            }
            let inter = sw.intersection(so).count();
            let c = inter as f64 / sw.len().min(so.len()) as f64;
            if c >= p.of_tau {
                let better = match best {
                    None => true,
                    Some((bc, boi)) => c > bc || (c == bc && oi < boi),
                };
                if better {
                    best = Some((c, oi));
                }
            }
        }
        if let Some((_, oi)) = best {
            out.push((wi, oi));
        }
    }
    out
}

/// move each origin to just above its wrapper if it ranks below it. Stable. (python `enforce_origin_before`)
pub fn enforce_origin_before(order: &[usize], pairs: &[(usize, usize)]) -> Vec<usize> {
    let mut o = order.to_vec();
    for _ in 0..=pairs.len() {
        let mut moved = false;
        for &(wi, oi) in pairs {
            let pw = o.iter().position(|&x| x == wi);
            let po = o.iter().position(|&x| x == oi);
            if let (Some(pw), Some(po)) = (pw, po) {
                if po > pw {
                    o.remove(po);
                    o.insert(pw, oi);
                    moved = true;
                }
            }
        }
        if !moved {
            break;
        }
    }
    o
}

// ---- the policy ----------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct LiveOut {
    /// indices into the ORIGINAL `cands` slice (before origin pre-ordering), best first; always a permutation of 0..n
    pub order: Vec<usize>,
    /// "text" (decided by coverage-tier text family, no forward) | "model" | "model_identity" | "empty_query_model" | "timeout" | "error" | "invalid_model_output" | "no_scorable_documents"
    pub outcome: String,
    /// docs sent through the model
    pub forwards: usize,
    /// margin per reordered-pool position (0.0 where not scored)
    pub margins: Vec<f32>,
}

fn id_num(id: &str, fallback: usize) -> i64 {
    // python int(id): strips whitespace; ValueError -> "not adjacent". A non-numeric id gets a unique far-apart sentinel.
    id.trim()
        .parse::<i64>()
        .unwrap_or(i64::MIN / 4 + (fallback as i64) * 1_000_003)
}

fn model_tail(p: &LivePolicy, q: &str, ids: &[i64], m: &[f32]) -> Vec<usize> {
    // over the (sub)pool: index 0 = engine #1. python lines 300-320.
    let n = m.len();
    let mut korder: Vec<usize> = (0..n).collect();
    korder.sort_by(|&a, &b| {
        m[b].partial_cmp(&m[a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.cmp(&b))
    });
    if !korder.is_empty() && korder[0] != 0 {
        let gap = m[korder[0]] - m[0];
        let veto = if !is_fragment(q) {
            let adjacent = (ids[korder[0]] as i128 - ids[0] as i128).abs() == 1;
            (adjacent && gap <= p.sib_m) || (p.nat_guard_t >= 0.0 && gap <= p.nat_guard_t)
        } else {
            p.guard_t >= 0.0 && gap <= p.guard_t
        };
        if veto {
            let mut o = vec![0usize];
            o.extend(korder.into_iter().filter(|&i| i != 0));
            return o;
        }
    }
    korder
}

pub fn serve_order(
    model: &dyn Model,
    p: &LivePolicy,
    q: &str,
    cands: &[(String, String)],
) -> LiveOut {
    serve_order_with_model_texts(model, p, q, cands, None)
}

/// Policy always sees the original passage. Optional source-bound context is
/// passed only to the model, following the same origin-first permutation.
pub fn serve_order_with_model_texts(
    model: &dyn Model,
    p: &LivePolicy,
    q: &str,
    cands: &[(String, String)],
    model_texts: Option<&[String]>,
) -> LiveOut {
    let n = cands.len();
    if model_texts.is_some_and(|m| m.len() != n) {
        return LiveOut {
            order: (0..n).collect(),
            margins: vec![0.0; n],
            outcome: "invalid_model_documents".into(),
            ..Default::default()
        };
    }
    // ORIGIN_FIRST input pre-ordering
    let mut perm: Vec<usize> = (0..n).collect();
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    if p.origin_first && n > 1 {
        let t0: Vec<String> = cands.iter().map(|c| c.1.clone()).collect();
        let p0 = origin_pairs(p, &t0);
        if !p0.is_empty() {
            let ident: Vec<usize> = (0..n).collect();
            perm = enforce_origin_before(&ident, &p0);
            let t1: Vec<String> = perm.iter().map(|&o| cands[o].1.clone()).collect();
            pairs = origin_pairs(p, &t1);
        }
    }
    let texts: Vec<String> = perm.iter().map(|&o| cands[o].1.clone()).collect();
    let ids: Vec<i64> = perm.iter().map(|&o| id_num(&cands[o].0, o)).collect();
    let mut out = LiveOut {
        margins: vec![0.0; n],
        ..Default::default()
    };

    let mut order: Vec<usize> = (0..n).collect();
    let sv = if p.verbatim {
        slate_order(p, q, &texts)
    } else {
        None
    };
    if let Some(o) = sv {
        order = o;
        out.outcome = "text".into();
    } else {
        // Missing/blank candidates cannot supply model evidence. Keep original
        // positions for the model contract and stable fallback, but shortlist only
        // eligible texts. The first readable candidate is the guard anchor.
        let eligible: Vec<usize> = (0..n).filter(|&i| !texts[i].trim().is_empty()).collect();
        let sl: Vec<usize> = if p.shortlist_m > 0 && p.shortlist_m < eligible.len() {
            let refs: Vec<&str> = eligible.iter().map(|&i| texts[i].as_str()).collect();
            shortlist_pick_kind(q, &refs, p.shortlist_m, &p.sl_kind)
                .into_iter()
                .map(|i| eligible[i])
                .collect()
        } else {
            eligible
        };
        if sl.is_empty() {
            out.outcome = "no_scorable_documents".into();
        } else {
            let model_docs: Option<Vec<String>> =
                model_texts.map(|m| perm.iter().map(|&i| m[i].clone()).collect());
            match model.margins_with_candidate_indices(
                q,
                model_docs.as_deref().unwrap_or(&texts),
                &sl,
                &perm,
            ) {
                Err(e) => {
                    let s = format!("{e:#}");
                    out.outcome = if s.contains("cancelled") {
                        "timeout".into()
                    } else {
                        "error".into()
                    };
                }
                Ok(ms) => {
                    if ms.len() != sl.len() || ms.iter().any(|x| !x.is_finite()) {
                        out.outcome = "invalid_model_output".into();
                    } else {
                        out.forwards = sl.len();
                        for (k, &i) in sl.iter().enumerate() {
                            out.margins[i] = ms[k];
                        }
                        let sub_ids: Vec<i64> = sl.iter().map(|&i| ids[i]).collect();
                        let sub = model_tail(p, q, &sub_ids, &ms);
                        let mut o: Vec<usize> = sub.iter().map(|&k| sl[k]).collect();
                        o.extend((0..n).filter(|i| !sl.contains(i)));
                        order = o;
                        out.outcome = "model".into();
                    }
                }
            }
        }
    }
    if p.origin_first && !pairs.is_empty() {
        order = enforce_origin_before(&order, &pairs);
    }
    out.order = order.into_iter().map(|k| perm[k]).collect();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Raw(Vec<f32>);
    impl Model for Raw {
        fn margins(&self, _: &str, _: &[String], _: &[usize]) -> anyhow::Result<Vec<f32>> {
            Ok(self.0.clone())
        }
    }
    struct Fixed(Vec<f32>);
    impl Model for Fixed {
        fn margins(&self, _q: &str, _t: &[String], idx: &[usize]) -> anyhow::Result<Vec<f32>> {
            Ok(idx.iter().map(|&i| self.0[i]).collect())
        }
    }
    struct FailingModel(&'static str);
    impl Model for FailingModel {
        fn margins(&self, _q: &str, _t: &[String], _i: &[usize]) -> anyhow::Result<Vec<f32>> {
            anyhow::bail!("{}", self.0)
        }
    }
    fn cands(t: &[&str]) -> Vec<(String, String)> {
        t.iter()
            .enumerate()
            .map(|(i, s)| ((100 + 7 * i).to_string(), s.to_string()))
            .collect()
    }
    fn pol() -> LivePolicy {
        LivePolicy::python_live()
    }
    #[test]
    fn perfect_branch_keeps_engine_order_for_everything_else() {
        // q covered by docs 1 (perfect, first line) and 3 (full, not head). Python: perfect + rest in ENGINE order = [1,0,2,3]
        let c = cands(&[
            "zzz",
            "alpha beta gamma\nx",
            "yyy",
            "intro\nalpha beta gamma here",
        ]);
        let o = serve_order(&Fixed(vec![0.0; 4]), &pol(), "alpha beta gamma", &c);
        assert_eq!(o.order, vec![1, 0, 2, 3]);
        assert_eq!(o.outcome, "text");
        assert_eq!(o.forwards, 0);
    }
    #[test]
    fn full_family_not_decisive_falls_to_model_not_identity() {
        // single content token q ("zeta"): full doc exists but is not perfect, query short, head_cov 0 -> python slate_order None -> model
        let c = cands(&["aaa", "bbb", "intro\nzeta later"]);
        let o = serve_order(&Fixed(vec![0.0, 0.0, 9.0]), &pol(), "zeta", &c);
        assert_eq!(o.outcome, "model");
        assert_eq!(o.forwards, 3);
        // fragment (<=5 tokens): gap 9 > guard 1.5 -> kalm order
        assert_eq!(o.order[0], 2);
    }
    #[test]
    fn veto_keeps_engine_first_then_kalm_order() {
        let c = cands(&["aaa", "bbb", "ccc", "ddd"]);
        // fragment q, kalm picks doc 2 by 1.0 <= guard 1.5 -> [0] + kalm order of the rest (3 then 1)
        let o = serve_order(&Fixed(vec![0.0, 0.2, 1.0, 0.5]), &pol(), "qqq rrr", &c);
        assert_eq!(o.order, vec![0, 2, 3, 1]);
    }
    #[test]
    fn natural_question_free_rein_unless_adjacent_sibling() {
        let q = "why did the qqq rrr sss ttt uuu vvv fail again?"; // has '?' -> not a fragment
        let mut c = cands(&["aaa", "bbb", "ccc"]);
        c[1].0 = "101".into();
        c[0].0 = "100".into();
        let o = serve_order(&Fixed(vec![0.0, 0.2, 0.1]), &pol(), q, &c);
        assert_eq!(
            o.order[0], 0,
            "adjacent id with gap 0.2 <= 0.3 -> engine #1"
        );
        let o2 = serve_order(&Fixed(vec![0.0, 2.0, 0.1]), &pol(), q, &c);
        assert_eq!(o2.order[0], 1, "gap 2.0 > sib -> kalm free rein");
    }
    #[test]
    fn failures_are_identity_and_typed() {
        let c = cands(&["aaa", "bbb", "ccc"]);
        let o = serve_order(
            &FailingModel("forward cancelled (deadline)"),
            &pol(),
            "qqq rrr",
            &c,
        );
        assert_eq!(
            (o.order.clone(), o.outcome.as_str()),
            (vec![0, 1, 2], "timeout")
        );
        let o = serve_order(&FailingModel("model error"), &pol(), "qqq rrr", &c);
        assert_eq!(o.outcome, "error");
        let o = serve_order(&Fixed(vec![0.0, f32::NAN, 1.0]), &pol(), "qqq rrr", &c);
        assert_eq!(
            (o.order, o.outcome.as_str()),
            (vec![0, 1, 2], "invalid_model_output")
        );
    }
    #[test]
    fn shortlist_limits_forwards_and_keeps_rest_in_engine_order() {
        let c = cands(&["a1", "b2", "c3", "d4", "e5", "f6"]);
        let mut p = pol();
        p.shortlist_m = 3;
        p.sl_kind = "dense".into(); // picks 0,1,2
        let o = serve_order(
            &Fixed(vec![0.0, 0.1, 9.0, 99.0, 0.0, 0.0]),
            &p,
            "qqq rrr",
            &c,
        );
        assert_eq!(o.forwards, 3);
        assert_eq!(&o.order[3..], &[3, 4, 5]);
        assert_eq!(
            o.order[0], 2,
            "gap 9 > guard: kalm pick inside the shortlist"
        );
    }
    #[test]
    fn origin_first_puts_origin_above_wrapper() {
        let body = "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty";
        let wrapper =
            format!("FILE x.md in folder docs first 100 characters of 900 extracted: {body}");
        let c = vec![
            ("1".into(), wrapper),
            ("2".into(), "unrelated words entirely here".into()),
            ("3".into(), format!("notes\n{body} more")),
        ];
        let o = serve_order(&Fixed(vec![0.0; 3]), &pol(), "qqq rrr", &c);
        let pw = o.order.iter().position(|&x| x == 0).unwrap();
        let po = o.order.iter().position(|&x| x == 2).unwrap();
        assert!(po < pw, "origin must precede its wrapper: {:?}", o.order);
        let mut s = o.order.clone();
        s.sort();
        assert_eq!(s, vec![0, 1, 2]);
    }

    #[test]
    fn origin_first_model_callback_keeps_original_candidate_indices() {
        struct CandidateIndexSpy(std::cell::RefCell<Option<(Vec<String>, Vec<usize>, Vec<usize>)>>);
        impl Model for CandidateIndexSpy {
            fn margins(&self, _: &str, _: &[String], idx: &[usize]) -> anyhow::Result<Vec<f32>> {
                Ok(vec![0.0; idx.len()])
            }
            fn margins_with_candidate_indices(
                &self,
                _: &str,
                texts: &[String],
                idx: &[usize],
                candidate_indices: &[usize],
            ) -> anyhow::Result<Vec<f32>> {
                self.0.replace(Some((
                    texts.to_vec(),
                    idx.to_vec(),
                    candidate_indices.to_vec(),
                )));
                Ok(vec![0.0; idx.len()])
            }
        }
        let body = "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty";
        let wrapper =
            format!("FILE x.md in folder docs first 100 characters of 900 extracted: {body}");
        let candidates = vec![
            ("1".into(), wrapper),
            ("2".into(), "unrelated words entirely here".into()),
            ("3".into(), format!("notes\n{body} more")),
        ];
        let model_docs = vec![
            "context-zero".into(),
            "context-one".into(),
            "context-two".into(),
        ];
        let spy = CandidateIndexSpy(std::cell::RefCell::new(None));
        let out =
            serve_order_with_model_texts(&spy, &pol(), "qqq rrr", &candidates, Some(&model_docs));
        assert_eq!(out.outcome, "model");
        let (docs, selected, original_indices) = spy.0.into_inner().unwrap();
        assert_eq!(selected, vec![0, 1, 2]);
        assert_eq!(docs.len(), 3);
        assert_eq!(original_indices.len(), 3);
        assert_eq!(
            original_indices
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            [0, 1, 2].into()
        );
        for (position, &original) in original_indices.iter().enumerate() {
            assert_eq!(docs[position], model_docs[original]);
        }
        assert!(
            original_indices.iter().position(|&i| i == 2).unwrap()
                < original_indices.iter().position(|&i| i == 0).unwrap(),
            "context docs must follow origin-first candidate permutation"
        );
    }

    #[test]
    fn angur_wrong_length_model_output_is_identity_not_panic() {
        let c = cands(&["aaa", "bbb", "ccc"]);
        for extra in [5usize, 2usize] {
            let o = serve_order(&Raw(vec![0.0; extra]), &pol(), "qqq rrr", &c);
            assert_eq!(o.outcome, "invalid_model_output", "len={extra}");
            assert_eq!(o.order, vec![0, 1, 2], "len={extra}");
            assert_eq!(o.forwards, 0, "len={extra}");
        }
    }
    #[test]
    fn angur_infinite_scores_are_rejected_like_nan() {
        let c = cands(&["aaa", "bbb", "ccc"]);
        for bad in [f32::INFINITY, f32::NEG_INFINITY] {
            let o = serve_order(&Fixed(vec![0.0, bad, 1.0]), &pol(), "qqq rrr", &c);
            assert_eq!(
                (o.order.clone(), o.outcome.as_str()),
                (vec![0, 1, 2], "invalid_model_output"),
                "bad={bad}"
            );
        }
    }
    #[test]
    fn angur_blank_candidates_keep_index_mapping_stable() {
        let c = vec![
            ("100".to_string(), String::new()),
            ("107".to_string(), "intro\nalpha beta gamma".to_string()),
            ("114".to_string(), String::new()),
            ("121".to_string(), "alpha beta gamma".to_string()),
        ];
        let o = serve_order(&Fixed(vec![0.0; 4]), &pol(), "alpha beta gamma", &c);
        assert_eq!(o.order.len(), 4, "no candidate may be dropped");
        let mut s = o.order.clone();
        s.sort_unstable();
        assert_eq!(
            s,
            vec![0, 1, 2, 3],
            "order must be a permutation of all indices"
        );
    }

    struct Spy {
        expected: Vec<usize>,
        scores: Vec<f32>,
        calls: std::cell::Cell<usize>,
    }
    impl Model for Spy {
        fn margins(&self, _: &str, texts: &[String], idx: &[usize]) -> anyhow::Result<Vec<f32>> {
            self.calls.set(self.calls.get() + 1);
            assert_eq!(idx, self.expected);
            assert!(idx.iter().all(|&i| !texts[i].trim().is_empty()));
            Ok(self.scores.clone())
        }
    }
    #[test]
    fn empty_and_allblank_never_invoke_model() {
        let spy = Spy {
            expected: vec![],
            scores: vec![],
            calls: std::cell::Cell::new(0),
        };
        for c in [vec![], cands(&["", " \n\t", "\u{2003}"])] {
            let out = serve_order(&spy, &pol(), "missing query", &c);
            assert_eq!(out.order, (0..c.len()).collect::<Vec<_>>());
            assert_eq!(out.outcome, "no_scorable_documents");
            assert_eq!(out.forwards, 0);
        }
        assert_eq!(spy.calls.get(), 0);
    }
    #[test]
    fn blank_exclusion_maps_original_indices_and_keeps_tail() {
        let c = cands(&["", "alpha", " \n", "beta", "gamma"]);
        for size in [0, 2] {
            let mut p = pol();
            p.verbatim = false;
            p.shortlist_m = size;
            p.sl_kind = "dense".into();
            let expected = if size == 0 { vec![1, 3, 4] } else { vec![1, 3] };
            let scores = if size == 0 {
                vec![0., 9., 2.]
            } else {
                vec![0., 9.]
            };
            let spy = Spy {
                expected,
                scores,
                calls: std::cell::Cell::new(0),
            };
            let out = serve_order(&spy, &p, "missing query", &c);
            assert_eq!(
                out.order,
                if size == 0 {
                    vec![3, 4, 1, 0, 2]
                } else {
                    vec![3, 1, 0, 2, 4]
                }
            );
            assert_eq!(
                out.margins,
                if size == 0 {
                    vec![0., 0., 0., 9., 2.]
                } else {
                    vec![0., 0., 0., 9., 0.]
                }
            );
            assert_eq!(out.forwards, spy.expected.len());
            assert_eq!(spy.calls.get(), 1);
        }
    }
    #[test]
    fn eligible_anchor_preserves_original_id_sibling_guard() {
        let c = vec![
            ("5".into(), "".into()),
            ("100".into(), "alpha".into()),
            ("500".into(), " ".into()),
            ("101".into(), "beta".into()),
        ];
        let mut p = pol();
        p.verbatim = false;
        for (scores, order) in [
            (vec![0., 0.2], vec![1, 3, 0, 2]),
            (vec![0., 2.], vec![3, 1, 0, 2]),
        ] {
            let spy = Spy {
                expected: vec![1, 3],
                scores,
                calls: std::cell::Cell::new(0),
            };
            assert_eq!(serve_order(&spy, &p, "why did this fail?", &c).order, order);
        }
    }
    #[test]
    fn mixed_blank_failures_retain_identity() {
        let c = cands(&["", "alpha", " ", "beta"]);
        let p = pol();
        for model in [
            &Raw(vec![]) as &dyn Model,
            &Raw(vec![0., f32::NAN]),
            &FailingModel("cancelled"),
            &FailingModel("failed"),
        ] {
            let out = serve_order(model, &p, "missing query", &c);
            assert_eq!(out.order, vec![0, 1, 2, 3]);
            assert_ne!(out.outcome, "model");
            assert_eq!(out.margins, vec![0.; 4]);
        }
    }
    #[test]
    fn model_ties_deterministic_after_blank_exclusion() {
        let c = cands(&["", "alpha", " ", "beta"]);
        for _ in 0..8 {
            let out = serve_order(&Raw(vec![1., 1.]), &pol(), "missing query", &c);
            assert_eq!(out.order, vec![1, 3, 0, 2]);
        }
    }

    #[test]
    fn blank_exclusion_keeps_fragment_guard_on_first_readable() {
        let c = cands(&["", "alpha", " ", "beta", "gamma"]);
        let out = serve_order(&Raw(vec![0., 1., 0.5]), &pol(), "missing query", &c);
        assert_eq!(out.order, vec![1, 3, 4, 0, 2]);
    }
    #[test]
    fn blank_exclusion_preserves_origin_reorder_mapping() {
        let body = "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty";
        let wrapper =
            format!("FILE x.md in folder docs first 100 characters of 900 extracted: {body}");
        let c = vec![
            ("100".into(), wrapper),
            ("107".into(), "".into()),
            ("114".into(), format!("notes\n{body} more")),
            ("121".into(), "unrelated".into()),
        ];
        // Preorder is original [2,0,1,3], so blank original 1 is position 2.
        let spy = Spy {
            expected: vec![0, 1, 3],
            scores: vec![0., 9., 2.],
            calls: std::cell::Cell::new(0),
        };
        let out = serve_order(&spy, &pol(), "missing query", &c);
        assert_eq!(out.order, vec![2, 0, 3, 1]);
        assert_eq!(out.margins, vec![0., 9., 0., 2.]);
        assert_eq!(out.forwards, 3);
    }
}

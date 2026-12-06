use super::*;
use std::collections::HashMap;

fn ids(v: &[(u64, f64)]) -> Vec<u64> {
    v.iter().map(|x| x.0).collect()
}

#[test]
fn knobs_default_off_and_only_one_arms() {
    assert!(!Knobs::parse(None, None, None, None).on);
    for bad in ["0", "true", "yes", "", "2", "on"] {
        assert!(!Knobs::parse(Some(bad), None, None, None).on, "{bad}");
    }
    let k = Knobs::parse(Some(" 1 "), Some("99"), Some("x"), None);
    assert!(k.on && k.cap == MAX_CAP && k.protect == DEFAULT_PROTECT && k.infl && k.core);
    let m = Knobs::parse(Some("1"), None, None, Some("core"));
    assert!(m.core && !m.infl);
    let typo = Knobs::parse(Some("1"), None, None, Some("inflection"));
    assert!(
        !typo.core && !typo.infl,
        "a misspelled mode list fails closed"
    );
    assert_eq!(Knobs::OFF.on, false);
}

#[test]
fn framing_core_is_exactly_the_proven_probe_shapes() {
    assert_eq!(
        core_query("what did the HTTP TaskTalk deploy report").as_deref(),
        Some("HTTP TaskTalk deploy report")
    );
    assert_eq!(
        core_query("who owns Resident now").as_deref(),
        Some("owns Resident")
    );
    assert_eq!(
        core_query("who is the owner of Resident now").as_deref(),
        Some("owner Resident")
    );
    assert_eq!(
        core_query("HTTP TaskTalk deploy report"),
        None,
        "nothing to strip"
    );
    assert_eq!(core_query("what is the"), None, "never an empty probe");
    assert_eq!(
        core_query("what did the TaskTalk?").as_deref(),
        Some("TaskTalk?")
    );
}

#[test]
fn variants_cover_the_proven_morphology_and_skip_ids() {
    let has = |t: &str, w: &str| variants(t).iter().any(|x| x == w);
    assert!(
        has("deploy", "deployed")
            && has("deploy", "deploying")
            && has("deploy", "deploys")
            && has("deploy", "deployment")
    );
    assert!(has("deployed", "deploy") && has("deployment", "deploy"));
    assert!(has("owns", "own") && has("owns", "owned") && has("owns", "owner"));
    assert!(has("owner", "own") && has("owning", "own") && has("own", "owns"));
    assert!(has("report", "reported") && has("reported", "report"));
    assert!(has("ran", "run") && has("running", "run") && has("written", "write"));
    assert!(has("stopping", "stop") && has("stop", "stopped"));
    for t in ["80daef19e", "the", "ab", "Deploy", "naïve", "http2", "what"] {
        assert!(variants(t).is_empty(), "{t} must not expand");
    }
    for t in ["deploy", "owns", "report", "running", "studies"] {
        let v = variants(t);
        assert!(!v.contains(&t.to_string()) && v.len() <= VARIANT_CEILING);
        let mut s = v.clone();
        s.sort();
        s.dedup();
        assert_eq!(s.len(), v.len(), "no duplicates for {t}");
    }
}

#[test]
fn extra_terms_keep_only_indexed_forms_and_cap_them() {
    let index: std::collections::HashSet<&str> = ["deployed", "deployment", "http", "tasktalk"]
        .into_iter()
        .collect();
    let e = extra_terms("what did the HTTP TaskTalk deploy report", &|t| {
        index.contains(t)
    });
    assert_eq!(e, vec!["deployed".to_string(), "deployment".to_string()]);
    assert!(extra_terms("zzz qqq", &|_| true).len() <= MAX_EXTRA_TERMS);
    let e2 = extra_terms("deployed deploy", &|t| t == "deployed" || t == "deploy");
    assert!(
        e2.is_empty(),
        "forms the query already says are not re-added"
    );
}

#[test]
fn combine_round_robins_and_dedups() {
    assert_eq!(
        combine(&[vec![1, 2, 3], vec![9, 2, 8]]),
        vec![1, 9, 2, 3, 8]
    );
    assert!(combine(&[]).is_empty());
}

fn pool(n: u64) -> Vec<(u64, f64)> {
    (0..n).map(|i| (100 + i, 1.0 - i as f64 * 0.01)).collect()
}

#[test]
fn merge_tail_is_additive_only() {
    let base = pool(40);
    let (out, adm, dropped) = merge_tail(base.clone(), &[7, 8, 9, 10, 11, 12], 4, 10);
    assert_eq!(adm, vec![7, 8, 9, 10]);
    assert!(dropped.is_empty(), "nothing is ever displaced");
    assert_eq!(out.len(), 44, "the pool grows by the admitted ids");
    assert_eq!(
        &out[..40],
        &base[..],
        "the base pool is an untouched prefix: ids, ranks and scores"
    );
    assert_eq!(ids(&out[40..]), vec![7, 8, 9, 10]);
    assert!(
        out.windows(2).all(|w| w[0].1 >= w[1].1),
        "scores non-increasing"
    );
    assert!(out[40..].iter().all(|x| x.1 == base[39].1));
}

#[test]
fn merge_tail_noops_and_small_pool_preservation() {
    let base = pool(40);
    assert_eq!(merge_tail(base.clone(), &[], 4, 10).0, base);
    assert_eq!(merge_tail(base.clone(), &[1, 2], 0, 10).0, base);
    assert_eq!(
        merge_tail(base.clone(), &[100, 101, 102], 4, 10).0,
        base,
        "ids already pooled add nothing"
    );
    let (small, admitted, dropped) = merge_tail(pool(10), &[1, 2], 4, 10);
    assert_eq!(&small[..10], &pool(10));
    assert_eq!(admitted, vec![1, 2]);
    assert!(dropped.is_empty());
    assert_eq!(merge_tail(vec![], &[1], 4, 10).1, vec![1]);
    let (out, adm, dropped) = merge_tail(pool(12), &[1, 2, 3, 4], 4, 10);
    assert_eq!(
        adm,
        vec![1, 2, 3, 4],
        "additive: every unpooled candidate up to cap is admitted"
    );
    assert!(dropped.is_empty());
    assert_eq!(&out[..12], &pool(12)[..]);
    // a pooled member the lane ranks above an admitted candidate is kept, like every other pooled id
    let (out, adm, dropped) = merge_tail(base.clone(), &[139, 1, 2], 2, 10);
    assert_eq!(adm, vec![1, 2]);
    assert!(dropped.is_empty() && ids(&out).contains(&139));
    assert_eq!(
        merge_tail(base.clone(), &[1, 1, 2], 4, 10).1,
        vec![1, 2],
        "duplicates among the extras are admitted once"
    );
}

// ------------------------------------------------------------------ the lexical-variant FIXTURE
struct Toy {
    docs: Vec<(u64, Vec<String>)>,
}

impl Toy {
    fn df(&self, t: &str) -> usize {
        self.docs
            .iter()
            .filter(|(_, d)| d.iter().any(|x| x == t))
            .count()
    }
    fn has(&self, t: &str) -> bool {
        self.df(t) > 0
    }
    /// sum of ln(1 + N/df) over the query tokens a doc contains: the EXISTING-ranker stand-in (exact tokens only, no stemming)
    fn rank(&self, q: &str, depth: usize) -> Vec<u64> {
        let n = self.docs.len() as f64;
        let mut w: HashMap<String, f64> = HashMap::new();
        for t in words(q) {
            let df = self.df(&t);
            if df > 0 {
                w.insert(t, (1.0 + n / df as f64).ln());
            }
        }
        let mut sc: Vec<(u64, f64)> = self
            .docs
            .iter()
            .map(|(id, d)| {
                (
                    *id,
                    w.iter()
                        .filter(|(t, _)| d.iter().any(|x| x == *t))
                        .map(|(_, v)| v)
                        .sum::<f64>(),
                )
            })
            .filter(|x| x.1 > 0.0)
            .collect();
        sc.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap().then(a.0.cmp(&b.0)));
        sc.into_iter().take(depth).map(|x| x.0).collect()
    }
}

const T_INFL: u64 = 666068; // says "deployed"; the query says "deploy"
const T_FRAME: u64 = 666112; // says "deploy" exactly; the question framing words bury it

fn corpus() -> Toy {
    let mut docs: Vec<(u64, Vec<String>)> = Vec::new();
    docs.push((T_INFL, words("http tasktalk deployed healthy relay")));
    docs.push((T_FRAME, words("quasar rollout done")));
    for i in 0..45u64 {
        docs.push((1000 + i, words("http tasktalk deploy report")));
    }
    for i in 0..45u64 {
        docs.push((2000 + i, words("what did the deploy report notes")));
    }
    for i in 0..30u64 {
        docs.push((
            3000 + i,
            words(&format!("unrelated filler number {i} gardens")),
        ));
    }
    Toy { docs }
}

fn base_pool(toy: &Toy, q: &str, n: usize) -> Vec<(u64, f64)> {
    toy.rank(q, n)
        .into_iter()
        .enumerate()
        .map(|(i, id)| (id, 1.0 / (61.0 + i as f64)))
        .collect()
}

fn on(modes: &str) -> Knobs {
    Knobs::parse(Some("1"), Some("4"), Some("10"), Some(modes))
}

#[test]
fn fixture_reproduces_the_miss_and_the_lane_recovers_inflection() {
    let toy = corpus();
    let q = "what did the HTTP TaskTalk deploy report";
    let base = base_pool(&toy, q, 40);
    assert!(
        !ids(&base).contains(&T_INFL),
        "mechanism: 'deploy' vs 'deployed' keeps the target out of the 40-pool"
    );
    let (out, d) = run_lane(
        q,
        base.clone(),
        400,
        on("infl,core"),
        &|t| toy.has(t),
        &|pq, depth| toy.rank(pq, depth),
    );
    assert_eq!(d.status, "admitted");
    assert!(d.admitted.contains(&T_INFL), "diag {:?}", d);
    assert!(d.extra_terms.contains(&"deployed".to_string()));
    assert!(ids(&out).contains(&T_INFL) && out.len() == base.len() + d.admitted.len());
    assert!(d.admitted.len() <= 4 && d.dropped.is_empty());
    assert_eq!(
        &out[..base.len()],
        &base[..],
        "the base pool is an untouched prefix"
    );
    for (id, s) in out.iter().filter(|x| !d.admitted.contains(&x.0)) {
        assert_eq!(
            base.iter().find(|b| b.0 == *id).unwrap().1,
            *s,
            "no existing score edited"
        );
    }
    let j = d.to_json();
    assert_eq!(j["lane"], "lex_variant");
    assert_eq!(j["status"], "admitted");
    assert!(!j["probes"].as_array().unwrap().is_empty());
}

#[test]
fn fixture_framing_alone_recovers_a_buried_exact_match_and_modes_ablate() {
    let toy = corpus();
    let q = "what did the quasar deploy report";
    let base = base_pool(&toy, q, 40);
    assert!(
        !ids(&base).contains(&T_FRAME),
        "mechanism: framing words fill the pool with 'what did the' docs"
    );
    let (_, d_core) = run_lane(
        q,
        base.clone(),
        400,
        on("core"),
        &|t| toy.has(t),
        &|pq, n| toy.rank(pq, n),
    );
    assert!(
        d_core.admitted.contains(&T_FRAME),
        "core mode recovers it: {:?}",
        d_core
    );
    let (out_i, d_infl) = run_lane(
        q,
        base.clone(),
        400,
        on("infl"),
        &|t| toy.has(t),
        &|pq, n| toy.rank(pq, n),
    );
    assert!(
        !d_infl.admitted.contains(&T_FRAME),
        "infl mode alone must not (nothing to inflect)"
    );
    assert_eq!(
        out_i.len(),
        base.len() + d_infl.admitted.len(),
        "additive: the pool grows by exactly what was admitted"
    );
    // and the inflection case is NOT recovered by core alone (the stripped query still says 'deploy')
    let q2 = "what did the HTTP TaskTalk deploy report";
    let (_, d2) = run_lane(
        q2,
        base_pool(&toy, q2, 40),
        400,
        on("core"),
        &|t| toy.has(t),
        &|pq, n| toy.rank(pq, n),
    );
    assert!(!d2.admitted.contains(&T_INFL));
}

#[test]
fn off_is_byte_identical_and_never_touches_the_index() {
    let toy = corpus();
    let q = "what did the HTTP TaskTalk deploy report";
    let base = base_pool(&toy, q, 40);
    let (out, d) = run_lane(
        q,
        base.clone(),
        400,
        Knobs::OFF,
        &|_| panic!("has_term called"),
        &|_, _| panic!("rank called"),
    );
    assert_eq!(out, base);
    assert_eq!(d.status, "off");
    let (o2, d2) = run_lane(
        q,
        base.clone(),
        0,
        on("infl,core"),
        &|_| panic!("has_term"),
        &|_, _| panic!("rank"),
    );
    assert_eq!(
        (o2, d2.status),
        (base.clone(), "guard"),
        "lexical budget 0 is the caller's lane-off contract"
    );
    let (o3, d3) = run_lane(
        q,
        base.clone(),
        400,
        Knobs {
            cap: 0,
            ..on("infl,core")
        },
        &|_| panic!(),
        &|_, _| panic!(),
    );
    assert_eq!((o3, d3.status), (base.clone(), "guard"));
}

#[test]
fn nothing_to_add_leaves_the_pool_identical() {
    let toy = corpus();
    let q = "gardens filler";
    let base = base_pool(&toy, q, 40);
    let (out, d) = run_lane(
        q,
        base.clone(),
        400,
        on("infl,core"),
        &|t| toy.has(t),
        &|pq, n| toy.rank(pq, n),
    );
    assert_eq!(out, base);
    assert_eq!(
        d.status, "no_probe",
        "no framing and no indexed variant: no probe is even run"
    );
}

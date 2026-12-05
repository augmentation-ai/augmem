use super::*;
use crate::lane_clause::{Live, Mode, Sidecar};
use std::sync::atomic::{AtomicBool, Ordering};

const Q: &str = "what did the quasar deploy report";
const CH: &str = "0000000000000000000000000000000000000000000000000000000000000007";

fn pool(n: u64) -> Vec<(u64, f64)> {
    (0..n).map(|i| (100 + i, 1.0 - i as f64 * 0.01)).collect()
}

fn kv() -> lane_variant::Knobs {
    lane_variant::Knobs::parse(Some("1"), Some("4"), Some("10"), None)
}

fn kc(mode: &str) -> lane_clause::Knobs {
    lane_clause::Knobs::parse(Some(mode), None, None, None)
}

fn sidecar() -> Sidecar {
    let h = r#"{"rm2_clause_sidecar":2,"era":"e1","store":"S","plan":"p","dim":4}"#;
    let r = format!(
        r#"{{"id":666068,"ix":0,"s":0,"e":10,"ns":"n/a","ch":"{CH}","v":[1.0,0.0,0.0,0.0]}}"#
    );
    Sidecar::from_jsonl(&format!("{h}\n{r}")).unwrap()
}

struct Fake<'a> {
    terms: Vec<&'static str>,
    ranking: Vec<u64>,
    excluded: Vec<u64>,
    sleep_ms: u64,
    cancel_on_first_rank: Option<&'a AtomicBool>,
    rank_calls: Cell<usize>,
    keep_calls: Cell<usize>,
    live_calls: Cell<usize>,
    sc: Option<Sidecar>,
    fresh: bool,
}

impl<'a> Fake<'a> {
    fn new(ranking: Vec<u64>) -> Fake<'a> {
        Fake {
            terms: Vec::new(),
            ranking,
            excluded: Vec::new(),
            sleep_ms: 0,
            cancel_on_first_rank: None,
            rank_calls: Cell::new(0),
            keep_calls: Cell::new(0),
            live_calls: Cell::new(0),
            sc: None,
            fresh: true,
        }
    }
}

impl Live for Fake<'_> {
    fn era_hex(&self) -> Option<String> {
        self.live_calls.set(self.live_calls.get() + 1);
        Some("e1".into())
    }
    fn store_id(&self) -> Option<String> {
        Some("S".into())
    }
    fn node_fresh(&self, id: u64, ns: &str, ch: &str) -> bool {
        self.fresh && id == 666068 && ns == "n/a" && ch == CH
    }
    fn scope_keep(&self, ids: Vec<u64>) -> Vec<u64> {
        self.keep_calls.set(self.keep_calls.get() + 1);
        ids.into_iter()
            .filter(|i| !self.excluded.contains(i))
            .collect()
    }
}

impl Deps for Fake<'_> {
    fn has_term(&self, t: &str) -> bool {
        self.terms.contains(&t)
    }
    fn rank(&self, _q: &str, _depth: usize) -> Vec<u64> {
        self.rank_calls.set(self.rank_calls.get() + 1);
        if self.sleep_ms > 0 {
            std::thread::sleep(Duration::from_millis(self.sleep_ms));
        }
        if let Some(f) = self.cancel_on_first_rank {
            f.store(true, Ordering::SeqCst);
        }
        self.ranking.clone()
    }
    fn sidecar(&self) -> Option<&Sidecar> {
        self.sc.as_ref()
    }
    fn live(&self) -> &dyn Live {
        self
    }
}

fn never() -> bool {
    false
}

fn roomy_gate() -> Gate<'static> {
    Gate::new(Duration::from_secs(30), None, &never)
}

fn no_clause() -> lane_clause::Knobs {
    lane_clause::Knobs::OFF
}

// ---------------------------------------------------------------------------------------------- D1
#[test]
fn diag_ctx_is_request_local_drains_and_is_bounded() {
    let a = DiagCtx::new();
    let b = DiagCtx::new();
    a.put("lex_variant", json!({"req": "A"}));
    b.put("lex_variant", json!({"req": "B"}));
    assert_eq!(a.take()["lex_variant"]["req"], "A");
    assert_eq!(b.take()["lex_variant"]["req"], "B");
    assert!(a.take().is_null() && b.take().is_null(), "take drains");
    a.put("x", json!(1));
    a.put("x", json!(2));
    a.put("x", json!(3));
    let t = a.take();
    assert_eq!(
        (t["x"].clone(), t["x@2"].clone(), t["x@3"].clone()),
        (json!(1), json!(2), json!(3)),
        "a second route run (DUALQ) is kept, not overwritten"
    );
    for i in 0..(MAX_RECORDS + 5) {
        a.put(&format!("lane{i}"), json!(i));
    }
    assert_eq!(a.take().as_object().unwrap().len(), MAX_RECORDS, "bounded");
}

#[test]
fn diag_ctx_threads_with_the_same_query_never_see_each_other() {
    let results: Vec<(usize, Value)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8usize)
            .map(|i| {
                s.spawn(move || {
                    let ctx = DiagCtx::new();
                    for _ in 0..50 {
                        ctx.put("lex_variant", json!({"req": i}));
                        std::thread::yield_now();
                    }
                    (i, ctx.take())
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (i, v) in results {
        let o = v.as_object().unwrap();
        assert!(
            o.len() <= MAX_RECORDS && o.values().all(|r| r["req"] == i),
            "thread {i}: {v}"
        );
    }
}

// ---------------------------------------------------------------------------------------------- gate
#[test]
fn rm3_probe_details_never_escape_the_acl_response_boundary() {
    let ctx = DiagCtx::new();
    ctx.put(
        "lex_variant",
        json!({"admitted":[991],"probes":[{"query":"private-form","top":[992]}],"pool_before":19}),
    );
    let v = ctx.take_for_request(false);
    assert_eq!(v, json!({"status":"probe_details_suppressed_for_acl"}));
    assert!(ctx.take().is_null());
}

#[test]
fn admissions_survive_diagnostic_suppression_and_cannot_be_forged_by_diagnostics() {
    let ctx = DiagCtx::new();
    let f = Fake {
        terms: vec!["deployed"],
        ..Fake::new(vec![7, 8])
    };
    expand(
        Q,
        &[1.0; 4],
        pool(40),
        400,
        &Scope::Global,
        kv(),
        no_clause(),
        &f,
        &ctx,
        &roomy_gate(),
    );
    ctx.put("untrusted_diagnostic", json!({"admitted":[999]}));
    assert_eq!(
        ctx.take_for_request(false),
        json!({"status":"probe_details_suppressed_for_acl"})
    );
    assert!(ctx.take().is_null());
    assert_eq!(ctx.admitted_ids(), [7, 8].into_iter().collect());
    assert!(
        DiagCtx::new().admitted_ids().is_empty(),
        "no request-to-request leakage"
    );
    ctx.remember_additions(&(0..1000).map(|id| (id, 1.0)).collect::<Vec<_>>());
    assert_eq!(ctx.admitted_ids().len(), MAX_ADMISSIONS);
}

#[test]
fn gate_stops_on_deadline_and_on_cancellation_and_caps_at_a_quarter_of_the_request() {
    assert_eq!(Gate::new(Duration::from_secs(5), None, &never).stop(), None);
    assert_eq!(
        Gate::new(Duration::ZERO, None, &never).stop(),
        Some("deadline")
    );
    assert_eq!(
        Gate::new(Duration::from_secs(5), Some(Duration::ZERO), &never).stop(),
        Some("deadline"),
        "no time left: stop at once"
    );
    let g = Gate::new(
        Duration::from_secs(5),
        Some(Duration::from_millis(40)),
        &never,
    );
    assert_eq!(g.stop(), None);
    std::thread::sleep(Duration::from_millis(25));
    assert_eq!(g.stop(), Some("deadline"), "limit = remaining/4 = 10 ms");
    let flag = AtomicBool::new(false);
    let c = || flag.load(Ordering::SeqCst);
    let g = Gate::new(Duration::from_secs(5), None, &c);
    assert_eq!(g.stop(), None);
    flag.store(true, Ordering::SeqCst);
    assert_eq!(g.stop(), Some("cancelled"));
    assert_eq!(stage_budget(None), Duration::from_millis(DEFAULT_STAGE_MS));
    assert_eq!(stage_budget(Some("50")), Duration::from_millis(50));
    assert_eq!(
        stage_budget(Some("999999")),
        Duration::from_millis(MAX_STAGE_MS)
    );
    for bad in ["0", "-3", "x", ""] {
        assert_eq!(
            stage_budget(Some(bad)),
            Duration::from_millis(DEFAULT_STAGE_MS),
            "{bad}"
        );
    }
}

// ---------------------------------------------------------------------------------------------- D3
#[test]
fn route_precedence_and_explicit_exclusions_are_preserved() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(Scope::from_request("", &[], &[]), Scope::Global);
    assert_eq!(
        Scope::from_request("", &[], &s(&["a/"])),
        Scope::Excluding(s(&["a/"]))
    );
    assert_eq!(
        Scope::from_request("p/q", &[], &s(&["a/"])),
        Scope::WithExclusions {
            scope: Box::new(Scope::Prefix("p/q".into())),
            excluded: s(&["a/"])
        }
    );
    assert_eq!(
        Scope::from_request("p/q", &s(&["m1", "m2"]), &[]),
        Scope::Multi(s(&["m1", "m2"])),
        "ns_multi wins over ns"
    );
    assert!(!Scope::Prefix("p".into()).allows_namespace("pine"));
    assert!(Scope::Prefix("p".into()).allows_namespace("p/q"));
    assert_eq!(
        [
            Scope::Global.label(),
            Scope::Excluding(vec![]).label(),
            Scope::Prefix(String::new()).label(),
            Scope::Multi(vec![]).label()
        ],
        ["global", "exclude_ns", "ns", "ns_multi"]
    );
}

#[test]
fn flags_off_returns_the_pool_and_records_nothing_and_never_calls_the_index() {
    let f = Fake::new(vec![7, 8]);
    let ctx = DiagCtx::new();
    let base = pool(40);
    for scope in [
        Scope::Global,
        Scope::Prefix("p".into()),
        Scope::Multi(vec!["m".into()]),
    ] {
        let out = expand(
            Q,
            &[1.0; 4],
            base.clone(),
            400,
            &scope,
            lane_variant::Knobs::OFF,
            no_clause(),
            &f,
            &ctx,
            &roomy_gate(),
        );
        assert_eq!(out, base);
    }
    assert!(ctx.take().is_null());
    assert!(ctx.admitted_ids().is_empty());
    assert_eq!((f.rank_calls.get(), f.keep_calls.get()), (0, 0));
}

#[test]
fn ns_routes_apply_both_lanes_with_scope_filtering() {
    let base = pool(40);
    for scope in [
        Scope::Prefix("p/q".into()),
        Scope::Multi(vec!["m1".into(), "m2".into()]),
    ] {
        let f = Fake {
            sc: Some(sidecar()),
            excluded: vec![7, 8, 666068],
            terms: vec!["deployed"],
            ..Fake::new(vec![7, 8])
        };
        let ctx = DiagCtx::new();
        let out = expand(
            Q,
            &[1.0, 0.0, 0.0, 0.0],
            base.clone(),
            400,
            &scope,
            kv(),
            kc("lane"),
            &f,
            &ctx,
            &roomy_gate(),
        );
        assert_eq!(out, base, "all added candidates were excluded");
        assert!(f.rank_calls.get() > 0 && f.keep_calls.get() > 0);
        let d = ctx.take();
        assert_eq!(d["rm3_scope"]["status"], "applied", "{d}");
        assert_eq!(d["rm3_scope"]["scope"], scope.label());
        assert!(d.get("lex_variant").is_some() && d.get("clause_repr").is_some());
    }
}

#[test]
fn global_route_applies_the_variant_lane_additively() {
    let mut f = Fake::new(vec![7, 8, 9]);
    f.terms = vec!["deployed"];
    let ctx = DiagCtx::new();
    let base = pool(40);
    let out = expand(
        Q,
        &[1.0; 4],
        base.clone(),
        400,
        &Scope::Global,
        kv(),
        no_clause(),
        &f,
        &ctx,
        &roomy_gate(),
    );
    assert_eq!(&out[..40], &base[..], "base pool is an untouched prefix");
    assert_eq!(
        out[40..].iter().map(|x| x.0).collect::<Vec<_>>(),
        vec![7, 8, 9]
    );
    let d = ctx.take();
    assert_eq!(d["lex_variant"]["status"], "admitted");
    assert_eq!(d["lex_variant"]["dropped"], json!([]));
    assert!(
        f.keep_calls.get() >= 1,
        "every probe ranking goes through the route scope"
    );
}

#[test]
fn exclude_ns_route_never_admits_an_excluded_id() {
    let mut f = Fake::new(vec![7, 8, 9]);
    f.excluded = vec![7];
    let ctx = DiagCtx::new();
    let base = pool(40);
    let out = expand(
        Q,
        &[1.0; 4],
        base.clone(),
        400,
        &Scope::Excluding(vec!["secret/".into()]),
        kv(),
        no_clause(),
        &f,
        &ctx,
        &roomy_gate(),
    );
    assert_eq!(&out[..40], &base[..]);
    assert_eq!(
        out[40..].iter().map(|x| x.0).collect::<Vec<_>>(),
        vec![8, 9]
    );
    assert!(out.iter().all(|x| x.0 != 7));
}

// ---------------------------------------------------------------------------------------------- bounded stages
#[test]
fn rm3_a_stage_that_overruns_its_budget_contributes_nothing_and_later_probes_never_start() {
    let mut f = Fake::new(vec![7, 8]);
    f.terms = vec!["deployed"];
    f.sleep_ms = 40;
    let ctx = DiagCtx::new();
    let base = pool(40);
    let gate = Gate::new(Duration::from_millis(10), None, &never);
    let out = expand(
        Q,
        &[1.0; 4],
        base.clone(),
        400,
        &Scope::Global,
        kv(),
        no_clause(),
        &f,
        &ctx,
        &gate,
    );
    assert_eq!(out, base, "overrun: base pool returned");
    assert!(
        ctx.admitted_ids().is_empty(),
        "timed-out candidates are not admissions"
    );
    assert_eq!(f.rank_calls.get(), 1, "the second probe was never started");
    let d = ctx.take();
    assert_eq!(
        (
            d["lex_variant"]["status"].clone(),
            d["lex_variant"]["admitted"].clone()
        ),
        (json!("deadline"), json!([]))
    );
}

#[test]
fn cancel_flag_stops_the_stage_between_probes() {
    let flag = AtomicBool::new(false);
    let mut f = Fake::new(vec![7, 8]);
    f.terms = vec!["deployed"];
    f.cancel_on_first_rank = Some(&flag);
    let c = || flag.load(Ordering::SeqCst);
    let gate = Gate::new(Duration::from_secs(30), None, &c);
    let ctx = DiagCtx::new();
    let base = pool(40);
    let out = expand(
        Q,
        &[1.0; 4],
        base.clone(),
        400,
        &Scope::Global,
        kv(),
        kc("lane"),
        &f,
        &ctx,
        &gate,
    );
    assert_eq!(out, base);
    assert_eq!(f.rank_calls.get(), 1);
    assert!(
        ctx.admitted_ids().is_empty(),
        "cancelled candidates are not admissions"
    );
    let d = ctx.take();
    assert_eq!(d["lex_variant"]["status"], "cancelled");
    assert_eq!(
        d["clause_repr"]["status"], "cancelled",
        "the clause stage does not start on a cancelled request"
    );
    // already cancelled before anything starts
    let f2 = Fake::new(vec![7]);
    let ctx2 = DiagCtx::new();
    let g2 = Gate::new(Duration::from_secs(30), None, &c);
    assert_eq!(
        expand(
            Q,
            &[1.0; 4],
            base.clone(),
            400,
            &Scope::Global,
            kv(),
            no_clause(),
            &f2,
            &ctx2,
            &g2
        ),
        base
    );
    assert_eq!(f2.rank_calls.get(), 0);
}

// ---------------------------------------------------------------------------------------------- both lanes, additive
#[test]
fn both_lanes_are_additive_and_the_clause_lane_sees_the_variant_additions() {
    let mut f = Fake::new(vec![7, 666068]);
    f.sc = Some(sidecar());
    let ctx = DiagCtx::new();
    let base = pool(40);
    let out = expand(
        Q,
        &[1.0, 0.0, 0.0, 0.0],
        base.clone(),
        400,
        &Scope::Global,
        kv(),
        kc("lane"),
        &f,
        &ctx,
        &roomy_gate(),
    );
    assert_eq!(&out[..40], &base[..]);
    let tail: Vec<u64> = out[40..].iter().map(|x| x.0).collect();
    assert_eq!(
        tail,
        vec![7, 666068],
        "variant admits 7 and 666068; the clause lane then finds 666068 already pooled"
    );
    let d = ctx.take();
    assert_eq!(d["clause_repr"]["status"], "no_new_candidate");
    // clause lane alone, fresh vs stale
    let mut f = Fake::new(vec![]);
    f.sc = Some(sidecar());
    let out = expand(
        Q,
        &[1.0, 0.0, 0.0, 0.0],
        base.clone(),
        400,
        &Scope::Global,
        lane_variant::Knobs::OFF,
        kc("lane"),
        &f,
        &DiagCtx::new(),
        &roomy_gate(),
    );
    assert_eq!((out.len(), out[40].0), (41, 666068));
    f.fresh = false;
    let ctx = DiagCtx::new();
    let out = expand(
        Q,
        &[1.0, 0.0, 0.0, 0.0],
        base.clone(),
        400,
        &Scope::Global,
        lane_variant::Knobs::OFF,
        kc("lane"),
        &f,
        &ctx,
        &roomy_gate(),
    );
    assert_eq!(out, base);
    assert_eq!(ctx.take()["clause_repr"]["stale"], json!([666068]));
    // measure never changes the pool
    f.fresh = true;
    let out = expand(
        Q,
        &[1.0, 0.0, 0.0, 0.0],
        base.clone(),
        400,
        &Scope::Global,
        lane_variant::Knobs::OFF,
        kc("measure"),
        &f,
        &DiagCtx::new(),
        &roomy_gate(),
    );
    assert_eq!(out, base);
    assert_eq!(kc("measure").mode, Mode::Measure);
}

#[test]
fn rm3_a_single_probe_that_overruns_is_discarded_after_it_returns() {
    let mut f = Fake::new(vec![7, 8]);
    f.sleep_ms = 40; // no indexed variant, so the plan has exactly one probe (the framing-stripped core)
    let ctx = DiagCtx::new();
    let base = pool(40);
    let gate = Gate::new(Duration::from_millis(10), None, &never);
    let out = expand(
        Q,
        &[1.0; 4],
        base.clone(),
        400,
        &Scope::Global,
        kv(),
        no_clause(),
        &f,
        &ctx,
        &gate,
    );
    assert_eq!(
        (out, f.rank_calls.get()),
        (base, 1),
        "the probe ran once, finished late, and its result was not used"
    );
    assert_eq!(ctx.take()["lex_variant"]["status"], "deadline");
}

#[test]
fn rm3_the_clause_stage_does_not_start_when_the_budget_is_already_spent() {
    let mut f = Fake::new(vec![]);
    f.sc = Some(sidecar());
    let ctx = DiagCtx::new();
    let base = pool(40);
    let gate = Gate::new(Duration::ZERO, None, &never);
    let out = expand(
        Q,
        &[1.0, 0.0, 0.0, 0.0],
        base.clone(),
        400,
        &Scope::Global,
        lane_variant::Knobs::OFF,
        kc("lane"),
        &f,
        &ctx,
        &gate,
    );
    assert_eq!(
        (out, f.live_calls.get()),
        (base, 0),
        "run_lane was never entered"
    );
    assert_eq!(ctx.take()["clause_repr"]["status"], "deadline");
}

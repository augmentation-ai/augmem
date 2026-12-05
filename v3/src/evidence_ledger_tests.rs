use super::*;
fn dir(t: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "v3-evidence-{t}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}
const T: &str = "tenant-a";
const A: &str = "agent-a";
fn ev(id: &str, text: &str, sup: Option<&str>, mem: bool) -> Value {
    let mut e = json!({"event_id":id,"tenant_id":T,"agent_id":A,"session_id":"s1","run_id":"r1","timestamp":"2026-11-04T20:00:00Z","source":"chat","actor":"user","consent":{"memory":mem},"payload":{"text":text}});
    if let Some(s) = sup {
        e["supersedes_event_id"] = json!(s);
    }
    e
}
const U1: &str = "00000000-0000-4000-8000-000000000001";
const U2: &str = "00000000-0000-4000-8000-000000000002";
const U3: &str = "00000000-0000-4000-8000-000000000003";
const U4: &str = "00000000-0000-4000-8000-000000000004";
const U9: &str = "00000000-0000-4000-8000-000000000009";
#[test]
fn digest_rejects_floats_and_is_key_order_independent() {
    assert!(event_digest(&json!({"x":1.5})).is_err());
    assert!(event_digest(&json!({"x":9007199254740992i64})).is_err());
    assert_eq!(
        event_digest(&json!({"a":1,"b":{"d":2,"c":3}})).unwrap(),
        event_digest(&json!({"b":{"c":3,"d":2},"a":1})).unwrap()
    );
}
#[test]
fn append_only_idempotent_conflict_scope_and_reopen() {
    let d = dir("a");
    {
        let mut s = Store::open_native(&d).unwrap();
        let mut l = Ledger::bind(&mut s, T, A).unwrap();
        assert_eq!(
            l.append(&ev(U1, "I moved to Lisbon", None, true)).unwrap(),
            1
        );
        assert_eq!(
            l.append(&ev(U1, "I moved to Lisbon", None, true)).unwrap(),
            1
        );
        assert!(l.append(&ev(U1, "I moved to Porto", None, true)).is_err());
        let mut f = ev(U2, "x", None, true);
        f["tenant_id"] = json!("other");
        assert!(l.append(&f).is_err());
        assert!(l.append(&ev(U2, "self", Some(U2), true)).is_err());
        assert!(l.append(&ev(U2, "fix", Some(U9), true)).is_err());
    }
    let mut s = Store::open_native(&d).unwrap();
    {
        let l = Ledger::bind(&mut s, "tenant-b", A).unwrap();
        assert!(l.get(U1, None).is_err());
    }
    let mut l = Ledger::bind(&mut s, T, A).unwrap();
    assert_eq!(
        l.get(U1, None).unwrap().event["payload"]["text"],
        "I moved to Lisbon"
    );
    assert!(l.get(U1, Some("other-session")).is_err());
    assert_eq!(
        l.append(&ev(U2, "Correction: I moved to Porto", Some(U1), true))
            .unwrap(),
        2
    );
    assert!(l.is_superseded(U1).unwrap());
    assert_eq!(l.pending_corrections("hindsight").unwrap(), 1);
    l.acknowledge(U2, "hindsight", &json!({"applied":true}))
        .unwrap();
    assert_eq!(l.pending_corrections("hindsight").unwrap(), 0);
    assert_eq!(
        l.get(U1, None).unwrap().event["payload"]["text"],
        "I moved to Lisbon",
        "original evidence is never rewritten"
    );
}
#[test]
fn assemble_grounds_exact_text_skips_superseded_and_unconsented_and_audits() {
    let d = dir("b");
    let mut s = Store::open_native(&d).unwrap();
    let mut l = Ledger::bind(&mut s, T, A).unwrap();
    l.append(&ev(U1, "I moved to Lisbon", None, true)).unwrap();
    l.append(&ev(U2, "Correction: I moved to Porto", Some(U1), true))
        .unwrap();
    l.append(&ev(U3, "private note", None, false)).unwrap();
    l.append(&ev(U4, "Where do I live?", None, true)).unwrap();
    let hs = vec![
        Derived {
            text: Some("User lives in Lisbon (observed 2026)".into()),
            document_id: Some(U1.into()),
            ..Default::default()
        },
        Derived {
            text: Some("lives in Porto".into()),
            document_id: Some(U2.into()),
            ..Default::default()
        },
        Derived {
            text: Some("p".into()),
            document_id: Some(U3.into()),
            ..Default::default()
        },
    ];
    let ms = vec![Derived {
        text: Some("obs".into()),
        source_event_ids: vec![U2.into()],
        ..Default::default()
    }];
    let audit = "00000000-0000-4000-8000-0000000000aa";
    let out = assemble(
        &mut l,
        &AssembleInput {
            request_event_id: U4,
            session_id: "s1",
            run_id: "r1",
            permissions: json!({}),
            hindsight: &hs,
            mastra: &ms,
            skills: &[],
            max_bytes: 16000,
            model_id: "m",
            audit_event_id: audit,
            now_rfc3339: "2026-11-04T20:01:00Z",
        },
    )
    .unwrap();
    let c = out["content"].as_str().unwrap();
    assert!(c.contains("Correction: I moved to Porto"));
    assert!(!c.contains("I moved to Lisbon"));
    assert!(!c.contains("private note"));
    assert!(
        !c.contains("observed 2026"),
        "derived text is never factual content"
    );
    assert_eq!(
        c.matches("Correction: I moved to Porto").count(),
        1,
        "dedup across hindsight and mastra"
    );
    assert_eq!(
        l.get(audit, None).unwrap().event["payload"]["grounding_policy"],
        "canonical-only/1"
    );
    assert!(assemble(
        &mut l,
        &AssembleInput {
            request_event_id: U4,
            session_id: "s1",
            run_id: "r1",
            permissions: json!({}),
            hindsight: &[],
            mastra: &[],
            skills: &[],
            max_bytes: 100,
            model_id: "m",
            audit_event_id: audit,
            now_rfc3339: "x"
        }
    )
    .is_err());
}
#[test]
fn hindsight_batch_with_late_correction_is_blocked_before_any_write() {
    let d = dir("c");
    let mut s = Store::open_native(&d).unwrap();
    let mut l = Ledger::bind(&mut s, T, A).unwrap();
    l.append(&ev(U1, "a", None, true)).unwrap();
    l.append(&ev(U2, "b", Some(U1), true)).unwrap();
    let ok = admit_hindsight_batch(&l, &[ev(U1, "a", None, true)], 1000);
    assert_eq!(ok["ok"], true);
    let r = admit_hindsight_batch(
        &l,
        &[ev(U1, "a", None, true), ev(U2, "b", Some(U1), true)],
        1000,
    );
    assert_eq!(r["ok"], false);
    assert_eq!(r["batch_index"], 1);
    assert_eq!(r["mutation"], "not_started");
    assert_eq!(r["automatic_retry_allowed"], false);
    assert_eq!(r["repair_required"], true);
    assert_eq!(
        admit_hindsight_batch(&l, &[ev(U3, "c", None, true)], 1000)["reason"],
        "source_not_in_ledger_scope"
    );
    assert_eq!(
        admit_hindsight_batch(&l, &[ev(U1, "a", None, false)], 1000)["reason"],
        "consent_missing"
    );
}

#[test]
fn live_routes_append_admit_assemble() {
    let d = dir("r");
    let mut s = Store::open_native(&d).unwrap();
    let w = |e: Value| json!({"tenant_id":T,"agent_id":A,"event":e});
    assert_eq!(
        route(
            &mut s,
            "/v3/ledger/append",
            &w(ev(U1, "I moved to Lisbon", None, true))
        )
        .0,
        200
    );
    assert_eq!(
        route(
            &mut s,
            "/v3/ledger/append",
            &w(ev(U2, "Correction: I moved to Porto", Some(U1), true))
        )
        .0,
        200
    );
    assert_eq!(
        route(
            &mut s,
            "/v3/ledger/append",
            &w(ev(U4, "Where do I live?", None, true))
        )
        .0,
        200
    );
    assert_eq!(
        route(
            &mut s,
            "/v3/ledger/append",
            &w(ev(U1, "conflict", None, true))
        )
        .0,
        409
    );
    let (c, v) = route(
        &mut s,
        "/v3/ledger/admit",
        &json!({"tenant_id":T,"agent_id":A,"batch":[ev(U2,"Correction: I moved to Porto",Some(U1),true)]}),
    );
    assert_eq!(c, 200);
    assert_eq!(v["outcome"], "blocked");
    assert_eq!(v["automatic_retry_allowed"], false);
    let (c, v) = route(
        &mut s,
        "/v3/ledger/admit",
        &json!({"tenant_id":T,"agent_id":A,"batch":[ev(U4,"Where do I live?",None,true)]}),
    );
    assert_eq!(c, 200);
    assert_eq!(v["outcome"], "admitted");
    let (c, v) = route(
        &mut s,
        "/v3/ledger/assemble",
        &json!({"tenant_id":T,"agent_id":A,"request_event_id":U4,"session_id":"s1","run_id":"r1","model_id":"m",
        "audit_event_id":"00000000-0000-4000-8000-0000000000ab","now":"2026-11-04T20:01:00Z","hindsight":[{"text":"x","document_id":U1},{"text":"y","document_id":U2}]}),
    );
    assert_eq!(c, 200, "{v}");
    let ct = v["content"].as_str().unwrap();
    assert!(ct.contains("Porto") && !ct.contains("Lisbon"));
    assert_eq!(
        route(
            &mut s,
            "/v3/ledger/admit",
            &json!({"agent_id":A,"batch":[]})
        )
        .0,
        400
    );
}

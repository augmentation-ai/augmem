use super::*;

const STORE: &str = "store-A";
const NS: &str = "ns/test";

fn node(id: u64, content: &str) -> NodeIn {
    NodeIn {
        id,
        namespace: NS.to_string(),
        content: content.to_string(),
        content_hash: format!("{:064x}", id),
    }
}

/// A live engine stand-in: era, store label, the nodes that exist (id, namespace, body hash) and the ids the request scope excludes.
struct TestLive {
    era: Option<String>,
    store: Option<String>,
    nodes: Vec<(u64, String, String)>,
    excluded: Vec<u64>,
}

impl Live for TestLive {
    fn era_hex(&self) -> Option<String> {
        self.era.clone()
    }
    fn store_id(&self) -> Option<String> {
        self.store.clone()
    }
    fn node_fresh(&self, id: u64, namespace: &str, content_hash_hex: &str) -> bool {
        self.nodes
            .iter()
            .any(|(i, n, c)| *i == id && n == namespace && c == content_hash_hex)
    }
    fn scope_keep(&self, ids: Vec<u64>) -> Vec<u64> {
        ids.into_iter()
            .filter(|i| !self.excluded.contains(i))
            .collect()
    }
}

fn live_for(ids: &[u64], era: &str) -> TestLive {
    TestLive {
        era: Some(era.to_string()),
        store: Some(STORE.to_string()),
        nodes: ids
            .iter()
            .map(|i| (*i, NS.to_string(), format!("{:064x}", i)))
            .collect(),
        excluded: Vec::new(),
    }
}

const RELAY: &str = "HTTP TaskTalk deployed and healthy at 80daef19e. Separately, the voice fallback is throttled on model-dev; the agent is handling it. \
Backups ran at 04:00 and the restore drill is scheduled for Friday. Unrelated: the garden sensors were re-calibrated.";

#[test]
fn knobs_default_off_and_parse() {
    assert_eq!(Knobs::parse(None, None, None, None).mode, Mode::Off);
    for bad in ["0", "on", "true", "", "laneX"] {
        assert_eq!(
            Knobs::parse(Some(bad), None, None, None).mode,
            Mode::Off,
            "{bad}"
        );
    }
    assert_eq!(
        Knobs::parse(Some("measure"), None, None, None).mode,
        Mode::Measure
    );
    assert_eq!(
        Knobs::parse(Some(" LANE "), Some("0.5"), Some("99"), Some("3")).mode,
        Mode::Lane
    );
    let k = Knobs::parse(Some("lane"), Some("7"), Some("99"), Some("3"));
    assert!(
        k.tau == 0.40 && k.cap == 8 && k.protect == 3,
        "bad tau falls back, cap clamps: {k:?}"
    );
    assert!(!enabled(), "process env has no flag");
}

#[test]
fn split_puts_the_opening_clause_first_and_stays_on_char_boundaries() {
    let s = split_clauses(RELAY, 6, 40, 400);
    assert!(s.len() >= 3 && s.len() <= 6);
    assert_eq!(
        &RELAY[s[0].start..s[0].end],
        "HTTP TaskTalk deployed and healthy at 80daef19e."
    );
    for w in s.windows(2) {
        assert!(w[0].end <= w[1].start);
    }
    let multi = "Zażółć gęślą jaźń — to jest bardzo długie zdanie po polsku. Drugie zdanie również jest dość długie, naprawdę. Ünïcödé ✓ ok.";
    for sp in split_clauses(multi, 6, 10, 30) {
        assert!(
            multi.is_char_boundary(sp.start) && multi.is_char_boundary(sp.end) && sp.start < sp.end
        );
        assert!(multi[sp.start..sp.end].chars().count() <= 30);
    }
    assert!(
        split_clauses("", 6, 40, 400).is_empty() && split_clauses("   \n ", 6, 40, 400).is_empty()
    );
    assert_eq!(
        split_clauses(RELAY, 2, 40, 400).len(),
        2,
        "max_spans keeps the opening clauses"
    );
    let one = split_clauses("short. tiny.", 6, 40, 400);
    assert_eq!(one.len(), 1, "short pieces merge");
    let long = "x".repeat(1000);
    assert!(
        split_clauses(&long, 6, 40, 400).len() == 3 || split_clauses(&long, 6, 40, 400).len() == 6
    );
}

fn fake_embed(t: &str) -> Result<Vec<f32>, String> {
    // 4-d toy: dim0 = "taskTalk-ness", dim1 = "other topics"
    let l = t.to_lowercase();
    Ok(vec![
        if l.contains("tasktalk") { 1.0 } else { 0.0 },
        if l.contains("voice") || l.contains("garden") || l.contains("backups") {
            1.0
        } else {
            0.1
        },
        0.0,
        0.05,
    ])
}

fn sidecar_for(ids: &[(u64, &str)], era: &str) -> Sidecar {
    let nodes: Vec<NodeIn> = ids.iter().map(|(i, c)| node(*i, c)).collect();
    let p = plan(&nodes, &ids.iter().map(|x| x.0).collect::<Vec<_>>()).unwrap();
    let tok = authorize_apply(&p, true, &p.digest.clone()).unwrap();
    let text = build_sidecar(&p, &nodes, &tok, era, STORE, &mut fake_embed).unwrap();
    Sidecar::from_jsonl(&text).unwrap()
}

#[test]
fn plan_is_dry_run_explicit_deterministic_and_bounded() {
    let nodes = vec![node(1, RELAY), node(2, "Another long enough sentence to be a clause of its own here. And a second one follows right after.")];
    let p = plan(&nodes, &[1, 2]).unwrap();
    assert!(p.dry_run);
    assert_eq!(p.digest, plan(&nodes, &[1, 2]).unwrap().digest);
    assert_ne!(
        p.digest,
        plan(&nodes, &[2, 1]).unwrap().digest,
        "order is part of the plan"
    );
    assert_ne!(
        p.digest,
        plan(
            &[node(1, "changed. text. here. now."), nodes[1].clone()],
            &[1, 2]
        )
        .unwrap()
        .digest
    );
    let j = p.to_json();
    assert_eq!(j["writes_store"], false);
    assert_eq!(j["dry_run"], true);
    assert!(j["rollback"]
        .as_str()
        .unwrap()
        .contains("delete the sidecar"));
    assert!(plan(&nodes, &[]).is_err());
    assert!(plan(&nodes, &[1, 1]).is_err());
    assert!(plan(&nodes, &[9]).is_err());
    assert!(plan(&nodes, &(0..=MAX_IDS as u64).collect::<Vec<_>>()).is_err());
    let line = audit_line("plan", &p, "rm2-test", 1);
    let a: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        (a["action"].as_str(), a["dry_run"].as_bool()),
        (Some("plan"), Some(true))
    );
}

#[test]
fn apply_needs_the_flag_and_the_exact_digest_and_aborts_cleanly() {
    let nodes = vec![node(1, RELAY)];
    let p = plan(&nodes, &[1]).unwrap();
    assert!(
        authorize_apply(&p, false, &p.digest).is_err(),
        "dry run by default"
    );
    assert!(authorize_apply(&p, true, "deadbeef").is_err());
    assert!(authorize_apply(&p, true, "").is_err());
    let tok = authorize_apply(&p, true, &format!(" {} ", p.digest)).unwrap();
    assert!(
        build_sidecar(&p, &nodes, &tok, "76d6b1a1aa0ad761", STORE, &mut |_| Err(
            "encoder down".into()
        ))
        .is_err(),
        "no partial sidecar"
    );
    assert!(build_sidecar(&p, &nodes, &tok, "e", STORE, &mut |_| Ok(vec![f32::NAN; 4])).is_err());
    let changed = vec![NodeIn {
        content_hash: "f".repeat(64),
        ..nodes[0].clone()
    }];
    assert!(
        build_sidecar(&p, &changed, &tok, "e", STORE, &mut fake_embed).is_err(),
        "node changed since the plan"
    );
    let moved = vec![NodeIn {
        namespace: "ns/other".to_string(),
        ..nodes[0].clone()
    }];
    assert!(
        build_sidecar(&p, &moved, &tok, "e", STORE, &mut fake_embed).is_err(),
        "namespace changed since the plan"
    );
    assert!(
        build_sidecar(&p, &nodes, &tok, "e", "  ", &mut fake_embed).is_err(),
        "a store label is required"
    );
    let other = plan(
        &[node(
            1,
            "A different node body that is long enough to be a clause.",
        )],
        &[1],
    )
    .unwrap();
    assert!(
        build_sidecar(&other, &nodes, &tok, "e", STORE, &mut fake_embed).is_err(),
        "token is bound to its plan"
    );
    assert!(
        plan(
            &[NodeIn {
                content_hash: "xyz".into(),
                ..nodes[0].clone()
            }],
            &[1]
        )
        .is_err(),
        "hash must be 64 lowercase hex"
    );
    assert!(
        plan(
            &[NodeIn {
                namespace: String::new(),
                ..nodes[0].clone()
            }],
            &[1]
        )
        .is_err(),
        "namespace required"
    );
}

#[test]
fn sidecar_roundtrip_and_search_finds_the_opening_clause() {
    let sc = sidecar_for(&[(666068, RELAY)], "76d6b1a1aa0ad761");
    assert_eq!(sc.dim, 4);
    assert!(sc.rows.len() >= 3 && sc.rows.iter().all(|r| r.id == 666068 && r.end > r.start));
    let hits = sc.search(&[1.0, 0.0, 0.0, 0.0]);
    assert_eq!(hits.len(), 1, "one hit per parent");
    assert_eq!((hits[0].id, hits[0].ix), (666068, 0));
    assert!(hits[0].cos > 0.9);
    assert!(
        sc.search(&[1.0, 0.0]).is_empty(),
        "wrong dimension finds nothing"
    );
    assert!(Sidecar::from_jsonl("").is_err() && Sidecar::from_jsonl("{\"x\":1}").is_err());
    assert!(Sidecar::from_jsonl(
        "{\"rm2_clause_sidecar\":1,\"era\":\"e\",\"dim\":2}\n{\"id\":1,\"ix\":0,\"v\":[1.0]}"
    )
    .is_err());
    assert_eq!(
        (sc.store.as_str(), hits[0].ns.as_str(), hits[0].ch.len()),
        (STORE, NS, 64),
        "v2 rows carry store, namespace and body hash"
    );
}

#[test]
fn v1_sidecar_and_rows_missing_ns_or_hash_are_rejected() {
    let h2 = "{\"rm2_clause_sidecar\":2,\"era\":\"e\",\"store\":\"s\",\"dim\":1}";
    let ch = format!("{:064x}", 7);
    let row = |id: u64, ns: &str, ch: &str| {
        format!(
            "{{\"id\":{id},\"ix\":0,\"s\":0,\"e\":4,\"ns\":\"{ns}\",\"ch\":\"{ch}\",\"v\":[1.0]}}"
        )
    };
    assert!(Sidecar::from_jsonl(&format!("{h2}\n{}", row(7, "a", &ch))).is_ok());
    let v1 = "{\"rm2_clause_sidecar\":1,\"era\":\"e\",\"dim\":1}\n{\"id\":7,\"ix\":0,\"v\":[1.0]}";
    assert!(
        Sidecar::from_jsonl(v1).unwrap_err().contains("v1"),
        "v1 has no freshness fields: refused"
    );
    assert!(
        Sidecar::from_jsonl(&format!(
            "{}\n{}",
            h2.replace("\"store\":\"s\",", ""),
            row(7, "a", &ch)
        ))
        .is_err(),
        "no store label"
    );
    assert!(
        Sidecar::from_jsonl(&format!(
            "{}\n{}",
            h2.replace("\"store\":\"s\"", "\"store\":\" \""),
            row(7, "a", &ch)
        ))
        .is_err(),
        "blank store label"
    );
    assert!(
        Sidecar::from_jsonl(&format!("{h2}\n{}", row(7, "", &ch))).is_err(),
        "empty namespace"
    );
    assert!(
        Sidecar::from_jsonl(&format!("{h2}\n{}", row(7, "a", "ABC"))).is_err(),
        "body hash must be 64 lowercase hex"
    );
    let letters = format!("{:064x}", 0xabcu64);
    assert!(Sidecar::from_jsonl(&format!("{h2}\n{}", row(7, "a", &letters))).is_ok());
    assert!(
        Sidecar::from_jsonl(&format!("{h2}\n{}", row(7, "a", &letters.to_uppercase()))).is_err(),
        "uppercase hex refused"
    );
    let mixed = format!("{h2}\n{}\n{}", row(7, "a", &ch), row(7, "b", &ch));
    assert!(
        Sidecar::from_jsonl(&mixed)
            .unwrap_err()
            .contains("inconsistent"),
        "rows of one id must agree"
    );
    assert!(
        Sidecar::from_jsonl(&h2.replace("\"dim\":1", "\"dim\":0")).is_err()
            && Sidecar::from_jsonl(&h2.replace("\"dim\":1", &format!("\"dim\":{}", MAX_DIM + 1)))
                .is_err()
    );
    let many: String = (0..=MAX_IDS as u64)
        .map(|i| row(i, "a", &format!("{:064x}", i)))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(Sidecar::from_jsonl(&format!("{h2}\n{many}"))
        .unwrap_err()
        .contains("distinct ids"));
}

fn pool(n: u64) -> Vec<(u64, f64)> {
    (0..n).map(|i| (100 + i, 1.0 - i as f64 * 0.01)).collect()
}

#[test]
fn lane_modes_off_measure_lane_and_every_guard() {
    let era = "76d6b1a1aa0ad761";
    let sc = sidecar_for(
        &[
            (666068, RELAY),
            (
                777,
                "Garden sensors. Voice fallback throttled. Backups ran at 04:00 and finished fine.",
            ),
        ],
        era,
    );
    let live = live_for(&[666068, 777], era);
    let q = [1.0f32, 0.0, 0.0, 0.0];
    let base = pool(40);
    let kn = |m: &str| Knobs::parse(Some(m), None, None, None);
    let (o, d) = run_lane(base.clone(), &q, Some(&sc), &live, Knobs::OFF);
    assert_eq!((o, d.status), (base.clone(), "off"));
    let (o, d) = run_lane(base.clone(), &q, Some(&sc), &live, kn("measure"));
    assert_eq!(
        (o, d.status),
        (base.clone(), "measured"),
        "measure never changes the pool"
    );
    assert_eq!(d.hits[0].0, 666068);
    assert_eq!(d.hits[0].3, None, "diag says it is not in the pool");
    assert!(d.to_json()["hits"][0]["cos"].as_f64().unwrap() > 0.9);
    let (o, d) = run_lane(base.clone(), &q, Some(&sc), &live, kn("lane"));
    assert_eq!(d.status, "admitted");
    assert_eq!(
        d.admitted,
        vec![666068],
        "only the clause above tau enters; 777 stays out"
    );
    assert!(d.dropped.is_empty(), "additive: nothing displaced");
    assert_eq!(o.len(), 41, "the pool grows by the admitted parent");
    assert_eq!(&o[..40], &base[..], "the base pool is an untouched prefix");
    assert_eq!(o[40].0, 666068);
    let in_pool = pool(40)
        .into_iter()
        .chain(std::iter::once((666068u64, 0.0)))
        .take(40)
        .collect::<Vec<_>>();
    let mut with = in_pool.clone();
    with[39] = (666068, 0.5);
    let (o, d) = run_lane(with.clone(), &q, Some(&sc), &live, kn("lane"));
    assert_eq!(
        (o, d.status),
        (with, "no_new_candidate"),
        "already pooled: nothing admitted"
    );
    let other_era = TestLive {
        era: Some("other-era".into()),
        ..live_for(&[666068, 777], era)
    };
    let no_era = TestLive {
        era: None,
        ..live_for(&[666068, 777], era)
    };
    assert_eq!(
        run_lane(base.clone(), &q, Some(&sc), &other_era, kn("lane"))
            .1
            .status,
        "era_mismatch"
    );
    assert_eq!(
        run_lane(base.clone(), &q, Some(&sc), &no_era, kn("lane"))
            .1
            .status,
        "era_mismatch"
    );
    assert_eq!(
        run_lane(base.clone(), &q, None, &live, kn("lane")).1.status,
        "no_sidecar"
    );
    assert_eq!(
        run_lane(base.clone(), &[1.0], Some(&sc), &live, kn("lane"))
            .1
            .status,
        "no_hits"
    );
    let (o, d) = run_lane(
        base.clone(),
        &[0.0, 1.0, 0.0, 0.0],
        Some(&sc),
        &live,
        Knobs::parse(Some("lane"), Some("0.9999"), None, None),
    );
    assert_eq!(
        (o, d.status),
        (base, "no_new_candidate"),
        "below tau: no admission"
    );
}

#[test]
fn rm3_d4_store_body_hash_and_namespace_are_checked_and_fail_closed() {
    let era = "76d6b1a1aa0ad761";
    let sc = sidecar_for(
        &[
            (666068, RELAY),
            (
                777,
                "Garden sensors. Voice fallback throttled. Backups ran at 04:00 and finished fine.",
            ),
        ],
        era,
    );
    let q = [1.0f32, 0.0, 0.0, 0.0];
    let base = pool(40);
    let lane = || Knobs::parse(Some("lane"), None, None, None);
    // fresh: admitted
    let live = live_for(&[666068, 777], era);
    assert_eq!(
        run_lane(base.clone(), &q, Some(&sc), &live, lane())
            .1
            .admitted,
        vec![666068]
    );
    // another store (or none): the whole sidecar is unusable
    for store in [Some("store-B".to_string()), Some(String::new()), None] {
        let l = TestLive {
            store,
            ..live_for(&[666068, 777], era)
        };
        let (o, d) = run_lane(base.clone(), &q, Some(&sc), &l, lane());
        assert_eq!((o, d.status), (base.clone(), "store_mismatch"));
    }
    // body changed: only that node is ignored
    let mut l = live_for(&[666068, 777], era);
    l.nodes[0].2 = format!("{:064x}", 1);
    let (o, d) = run_lane(base.clone(), &q, Some(&sc), &l, lane());
    assert_eq!(
        (o.len(), d.stale.clone(), d.admitted.clone()),
        (40, vec![666068], vec![]),
        "{d:?}"
    );
    assert!(
        d.status == "no_new_candidate" || d.status == "no_fresh_hits",
        "{}",
        d.status
    );
    // namespace moved
    let mut l = live_for(&[666068, 777], era);
    l.nodes[0].1 = "ns/moved".into();
    assert_eq!(
        run_lane(base.clone(), &q, Some(&sc), &l, lane()).1.stale,
        vec![666068]
    );
    // node gone from the live index
    let l = live_for(&[777], era);
    let (o, d) = run_lane(base.clone(), &q, Some(&sc), &l, lane());
    assert_eq!((o.len(), d.stale), (40, vec![666068]));
    // every node stale
    let l = live_for(&[], era);
    let (o, d) = run_lane(base.clone(), &q, Some(&sc), &l, lane());
    assert_eq!((o, d.status), (base.clone(), "no_fresh_hits"));
    // measure mode never reports a stale node as a hit
    let (_, d) = run_lane(
        base.clone(),
        &q,
        Some(&sc),
        &live_for(&[777], era),
        Knobs::parse(Some("measure"), None, None, None),
    );
    assert!(d.hits.iter().all(|h| h.0 != 666068) && d.stale == vec![666068]);
}

#[test]
fn request_filter_removes_parents_before_anything_is_reported() {
    let era = "76d6b1a1aa0ad761";
    let sc = sidecar_for(&[(666068, RELAY)], era);
    let q = [1.0f32, 0.0, 0.0, 0.0];
    let base = pool(40);
    let l = TestLive {
        excluded: vec![666068],
        ..live_for(&[666068], era)
    };
    let (o, d) = run_lane(
        base.clone(),
        &q,
        Some(&sc),
        &l,
        Knobs::parse(Some("lane"), None, None, None),
    );
    assert_eq!(
        (o, d.status, d.scope_dropped, d.stale, d.hits),
        (base, "no_hits", 1, vec![], vec![]),
        "an out-of-scope id is neither admitted nor reported"
    );
}

#[test]
fn fixture_dilution_whole_node_vector_misses_what_the_opening_clause_finds() {
    // 666068: a whole-node vector dominated by the other topics (cos .23 to the query) vs its opening clause (cos ~.49+)
    let q = [1.0f32, 0.0, 0.0, 0.0];
    let whole = [0.23f32, 0.97, 0.0, 0.0];
    let opening = [0.49f32, 0.87, 0.0, 0.0];
    assert!((cosine(&q, &whole) - 0.2314).abs() < 1e-3 || cosine(&q, &whole) > 0.22);
    assert!(
        cosine(&q, &opening) > cosine(&q, &whole) * 1.5,
        "clause beats the diluted whole"
    );
    assert_eq!(cosine(&q, &[0.0, 0.0, 0.0, 0.0]), 0.0);
    assert_eq!(cosine(&q, &[1.0]), 0.0);
}

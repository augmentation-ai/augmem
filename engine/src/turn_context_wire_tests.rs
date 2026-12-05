//! Real store/index/save/query/context dispatch; model substitutes test wiring,
//! not recall quality. All mutable process configuration is isolated per child.
use super::*;
pub(super) static TURN_CONTEXT_POLICY_INPUT: Mutex<Vec<(Vec<u64>, Vec<String>)>> =
    Mutex::new(Vec::new());
pub(super) static TURN_CONTEXT_TEST_INPUT: Mutex<Vec<(Vec<u64>, Vec<String>)>> =
    Mutex::new(Vec::new());
pub(super) type BeforeScorerMutation = Box<dyn FnOnce(&Arc<Mutex<Store>>) + Send>;
pub(super) static TURN_CONTEXT_BEFORE_SCORER: Mutex<Option<BeforeScorerMutation>> =
    Mutex::new(None);

use crate::{
    encode::{Encoder, HashEncoder},
    node::{Class, Node, Reach, ReachReason, State},
    turn_context::Position,
};

#[test]
fn turn_context_actual_routes_and_save_contract() {
    for (armed, reranker, companions) in [
        (false, true, false),
        (true, true, false),
        (true, false, false),
        (false, true, true),
        (true, true, true),
        (true, false, true),
    ] {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "wire::turn_context_wire_tests::isolated_turn_context",
                "--ignored",
                "--nocapture",
            ])
            .env("TURN_CONTEXT_TEST_CHILD", "1")
            .env("SUBSTRATE_TURN_CONTEXT", if armed { "1" } else { "0" })
            .env("SUBSTRATE_TURN_CANDIDATES", if armed { "1" } else { "0" })
            .env(
                "SUBSTRATE_CONTEXT_COMPANIONS",
                if companions { "1" } else { "0" },
            )
            .env("SUBSTRATE_RERANK_POOL", "1")
            .env("AUGMEM_ENGINE_RERANK", if reranker { "1" } else { "0" })
            .env("SUBSTRATE_CTX_WORKERS", "2")
            .env("SUBSTRATE_ACL", "1")
            .env("SUBSTRATE_RECENCY", "1")
            .env("SUBSTRATE_NS_MULTI", "1")
            .env_remove("SUBSTRATE_LEX_VARIANT_LANE")
            .env_remove("SUBSTRATE_CLAUSE_REPR")
            .env_remove("SUBSTRATE_PARTIAL_SLICE")
            .env_remove("SUBSTRATE_RECALL_V2")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "armed={armed}, companions={companions}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
#[ignore = "Executed by wrapper in isolated processes"]
fn isolated_turn_context() {
    assert_eq!(std::env::var("TURN_CONTEXT_TEST_CHILD").as_deref(), Ok("1"));
    let armed = crate::turn_context::scoring_enabled();
    let reranker = super::rerank_armed();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "source-context-wire-{}-{nonce}",
        std::process::id()
    ));
    let mut st = Store::open_native(&path).unwrap();
    let mut enc = HashEncoder::new(4);
    let era = enc.era_id();
    crate::encode::store_era(&mut st, enc.era()).unwrap();
    for (id, ns, seq, body, created, private) in [
        (1, "project/a", 2, "yoga practice years", 2, false),
        (
            100,
            "project/a",
            1,
            "I've done them for three years.",
            1,
            false,
        ),
        (200, "project/ab", 3, "FOREIGN SECRET yoga years", 2, false),
        (300, "project/a", 3, "PRIVATE SECRET yoga years", 2, true),
    ] {
        let mut n = Node::new(id, "message", body, ns, Class::Memory, "fixture", created);
        n.conversation = Some(Position {
            stream: "s".into(),
            sequence: seq,
            speaker: if id == 1 { "Amy" } else { "Bea" }.into(),
            previous_sequence: None,
        });
        if private {
            n.owner_space = Some("other-owner".into());
        }
        n.representation = Some(enc.encode(&["same vector"]).unwrap().remove(0));
        st.put_node(&n).unwrap();
    }
    st.commit().unwrap();
    let ix = crate::index::Index::build(&st).unwrap();
    let stamp = st.change_stamp().unwrap();
    *RESIDENT_ENCODER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap() = Some((era, Box::new(enc)));
    *crate::kalm_wire::TEST_RERANK.lock().unwrap() = Some(Arc::new(move |ids, _| Ok(ids.to_vec())));
    let seen = &TURN_CONTEXT_TEST_INPUT;
    let store = Arc::new(Mutex::new(st));
    let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
    let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
    for endpoint in ["/query", "/context"] {
        for suffix in [
            "&ns=project/a",
            "&ns=project/a,project/empty",
            "&exclude_ns=project/ab",
        ] {
            for since in ["", "&since=2"] {
                let path = format!(
                    "{endpoint}?q=yoga+practice+years&k=1&meta=1&deadline_ms=10000{suffix}{since}"
                );
                let before = seen.lock().unwrap().len();
                let (code, body) = route(
                    &store,
                    &idx,
                    &path,
                    &rebuilding,
                    &None,
                    &mut std::io::Cursor::new(Vec::<u8>::new()),
                );
                assert_eq!(code, 200, "{body}");
                if !reranker {
                    assert_eq!(
                        seen.lock().unwrap().len(),
                        before,
                        "disabled reranker called scorer: {body}"
                    );
                    let report = &body["lane_detail"]["turn_context"];
                    assert_eq!(report["outcome"], "no_reranker", "{body}");
                    assert_eq!(report["candidate_additions_applied"], false, "{body}");
                    assert_eq!(
                        report["candidate_additions_dropped"],
                        report["admitted_ids"].as_array().unwrap().len(),
                        "{body}"
                    );
                    assert_eq!(
                        report["scoring_context_status"], "not_applied_no_reranker",
                        "{body}"
                    );
                    let returned = if endpoint == "/context" {
                        body["ids"].as_array().unwrap().len()
                    } else {
                        body["hits"].as_array().unwrap().len()
                    };
                    let permitted =
                        if endpoint == "/context" && crate::turn_context::companions_enabled() {
                            1 + crate::turn_context::MAX_SOURCE_COMPANIONS
                        } else {
                            1
                        };
                    assert!(returned <= permitted, "only the bounded source-companion arm may append after the ranked result cap: {body}");
                    continue;
                }
                assert!(
                    seen.lock().unwrap().len() > before,
                    "scorer never called: {body}"
                );
                let (ids, texts) = seen.lock().unwrap().last().unwrap().clone();
                let (policy_ids, policy_texts) = TURN_CONTEXT_POLICY_INPUT
                    .lock()
                    .unwrap()
                    .last()
                    .unwrap()
                    .clone();
                assert_eq!(policy_ids, ids);
                let st = store.lock().unwrap();
                for (id, policy) in policy_ids.iter().zip(&policy_texts) {
                    assert_eq!(
                        policy,
                        &st.get_node(*id).unwrap().unwrap().content,
                        "neighbor words entered policy"
                    );
                }
                drop(st);
                assert_eq!(ids[0], 1, "base displaced: {body}");
                assert_eq!(
                    ids.contains(&100),
                    armed && since.is_empty(),
                    "addition/date fence: {body}"
                );
                assert!(!ids.contains(&200) && !ids.contains(&300));
                assert!(!texts.join(" ").contains("SECRET"), "scope leak to scorer");
                assert_eq!(
                    texts.iter().any(|t| t.contains("Target passage")),
                    armed && since.is_empty()
                );
                if !armed && !crate::turn_context::companions_enabled() {
                    assert!(body["lane_detail"].get("turn_context").is_none());
                } else {
                    let status = body["lane_detail"]["turn_context"]["scoring_context_status"]
                        .as_str()
                        .unwrap();
                    assert!(
                        matches!(
                            status,
                            "forwarded_all_context_candidates"
                                | "forwarded_some_context_candidates"
                                | "context_scored_from_cache"
                                | "context_not_in_model_candidates"
                                | "prepared_not_forwarded"
                                | "no_context_prepared"
                        ),
                        "{body}"
                    );
                    assert!(
                        body["lane_detail"]["turn_context"]
                            .get("scoring_rerank_outcome")
                            .is_some(),
                        "{body}"
                    );
                    assert_eq!(
                        body["lane_detail"]["turn_context"]["scoring_forwards"],
                        body["reranker"]["forwards"],
                        "per-request forward count must match scorer receipt: {body}"
                    );
                    let contextual_ids: Vec<u64> = ids
                        .iter()
                        .zip(&texts)
                        .filter(|(_, t)| t.contains("Target passage"))
                        .map(|(id, _)| *id)
                        .collect();
                    assert_eq!(body["lane_detail"]["turn_context"]["scoring_context_candidate_ids"],
                        serde_json::json!(contextual_ids), "reported model context IDs must align with post-permutation model_texts: {body}");
                    let forwarded: std::collections::HashSet<u64> = body["lane_detail"]
                        ["turn_context"]["scoring_context_forwarded_ids"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|v| v.as_u64())
                        .collect();
                    assert!(
                        forwarded.is_subset(&contextual_ids.iter().copied().collect()),
                        "forwarded context IDs must come from supplied model docs: {body}"
                    );
                }
            }
        }
    }
    let path = "/context?q=yoga+practice+years&k=1&meta=1&deadline_ms=10000&ns=project/a";
    let (code, body) = route(
        &store,
        &idx,
        path,
        &rebuilding,
        &None,
        &mut std::io::Cursor::new(Vec::<u8>::new()),
    );
    assert_eq!(code, 200, "{body}");
    if crate::turn_context::companions_enabled() {
        assert_eq!(
            body["ids"],
            serde_json::json!([1, 100]),
            "primary ID remains first and companion appends: {body}"
        );
        assert_eq!(
            body["source_companions"]["report"]["delivered"], 1,
            "{body}"
        );
        assert_eq!(
            body["source_companions"]["source_refs"][0]["id"], 100,
            "{body}"
        );
        assert_eq!(
            body["source_companions"]["source_refs"][0]["kind"], "companion",
            "{body}"
        );
        assert_eq!(
            body["source_companions"]["source_refs"][0]["speaker"], "Bea",
            "{body}"
        );
        assert!(
            body["context"]
                .as_str()
                .unwrap()
                .contains("companion for ranked #1, source #100, offset -1"),
            "{body}"
        );
        assert_eq!(
            body["source_refs"][0]["id"], 1,
            "primary source references remain the ordered prefix: {body}"
        );
        assert_eq!(
            body["source_refs"].as_array().unwrap().len(),
            body["ids"].as_array().unwrap().len(),
            "v2 IDs and source references stay aligned: {body}"
        );
        assert_eq!(body["source_refs"][0]["kind"], "ranked_center");
        assert_eq!(
            body["source_refs"][1]["kind"], "companion",
            "companion refs are separately typed: {body}"
        );
        assert!(
            body.get("context_v3").is_none(),
            "v3 was not requested: {body}"
        );
        let (code, v3) = route(
            &store,
            &idx,
            "/context?q=yoga+practice+years&k=1&meta=1&deadline_ms=10000&ns=project/a&render=v3",
            &rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        assert_eq!(code, 200, "{v3}");
        assert!(
            v3["context_v3"]
                .as_str()
                .unwrap()
                .contains("[m100] COMPANION | project/a | "),
            "{v3}"
        );
        assert_eq!(
            v3["ids"],
            serde_json::json!([1, 100]),
            "primary IDs remain an ordered prefix; companion ID appends: {v3}"
        );
        assert_eq!(
            v3["source_refs"].as_array().unwrap().len(),
            v3["ids"].as_array().unwrap().len(),
            "{v3}"
        );
        assert_eq!(v3["source_refs"][0]["kind"], "ranked_center");
        assert_eq!(v3["source_refs"][1]["kind"], "companion");
        assert_eq!(v3["v3"]["hits"][1]["tag"], "COMPANION");
        let (code, since) = route(
            &store,
            &idx,
            "/context?q=yoga+practice+years&k=1&meta=1&deadline_ms=10000&ns=project/a&since=2",
            &rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        assert_eq!(code, 200, "{since}");
        assert_eq!(
            since["source_companions"]["report"]["delivered"], 0,
            "date filter must apply to companions: {since}"
        );
    } else {
        assert!(
            body.get("source_companions").is_none(),
            "flag-off response schema changed: {body}"
        );
        assert_eq!(
            body["ids"],
            serde_json::json!([1]),
            "flag-off IDs keep legacy ranked-only shape: {body}"
        );
        assert_eq!(body["source_refs"].as_array().unwrap().len(), 1);
        assert!(!body["context"]
            .as_str()
            .unwrap()
            .contains("<source_companions>"));
    }
    // Save accepts explicit capture provenance, retains it durably and appends to
    // the same graph. Invalid fields fail before any encode/write.
    let save = |value: serde_json::Value| {
        let bytes = serde_json::to_vec(&value).unwrap();
        route(
            &store,
            &idx,
            "/save",
            &rebuilding,
            &Some(bytes.len()),
            &mut std::io::Cursor::new(bytes),
        )
    };
    let value = serde_json::json!({"namespace":"project/save","content":"capture body","conversation":{"stream":"save-s","sequence":1,"speaker":"Amy"},"idempotency_key":"turn-1"});
    let (code, body) = save(value.clone());
    assert_eq!(code, 200, "{body}");
    let id = body["id"].as_u64().unwrap();
    assert_eq!(
        store
            .lock()
            .unwrap()
            .get_node(id)
            .unwrap()
            .unwrap()
            .conversation
            .as_ref()
            .unwrap()
            .sequence,
        1
    );
    let (code, replay) = save(value.clone());
    assert_eq!(code, 200);
    assert_eq!(replay["id"], id);
    let mut bad = value.clone();
    bad["conversation"]["speaker"] = serde_json::json!("bad\nspeaker");
    let (code, _) = save(bad);
    assert_eq!(code, 400);
    let mut next = value;
    next["conversation"]["sequence"] = serde_json::json!(2);
    next["idempotency_key"] = serde_json::json!("turn-2");
    let (code, body) = save(next);
    assert_eq!(code, 200, "{body}");
    let next_id = body["id"].as_u64().unwrap();
    assert_ne!(id, next_id);
    let graph = idx.read().unwrap().as_ref().unwrap().1.turn_graph();
    assert_eq!(graph.neighbors(id), [(next_id, 1)]);

    // Exercise the new format through the real /save parser, durable store,
    // live-index append and /context dispatch. The writer's raw source
    // positions are sparse because filtered/control rows and a screened turn
    // do not all become nodes. A screened plain turn remains an explicit
    // missing-position barrier; a same-stream node in another namespace is
    // isolated by the graph's exact scope key.
    if crate::turn_context::companions_enabled() {
        let stream = "native-edge-v1:agent1:e1:g1:wire-session";
        let save_edge = |namespace: &str,
                         content: &str,
                         sequence: u64,
                         previous_sequence: Option<u64>,
                         key: &str| {
            let mut conversation = serde_json::json!({
                "stream": stream, "sequence": sequence, "speaker": "participant:agent1-user"
            });
            if let Some(previous) = previous_sequence {
                conversation["previous_sequence"] = serde_json::json!(previous);
            }
            save(serde_json::json!({
                "namespace": namespace, "content": content,
                "conversation": conversation, "idempotency_key": key
            }))
        };
        let anchor_req = serde_json::json!({
            "namespace":"project/save", "content":"sparse anchor qzxv source fixture",
            "conversation":{"stream":stream,"sequence":7284,"speaker":"participant:agent1-user"},
            "idempotency_key":"edge-wire-anchor"
        });
        let (code, anchor_body) = save(anchor_req.clone());
        assert_eq!(code, 200, "{anchor_body}");
        let anchor_id = anchor_body["id"].as_u64().unwrap();
        let (code, replayed) = save(anchor_req);
        assert_eq!(code, 200, "{replayed}");
        assert_eq!(
            replayed["id"], anchor_id,
            "idempotent replay must not duplicate the anchor"
        );

        let (code, middle_body) = save_edge(
            "project/save",
            "sparse adjacent source turn",
            7297,
            Some(7284),
            "edge-wire-middle",
        );
        assert_eq!(code, 200, "{middle_body}");
        let middle_id = middle_body["id"].as_u64().unwrap();
        let (code, barrier_body) = save_edge(
            "project/save",
            "turn after screened source barrier",
            7299,
            Some(7298),
            "edge-wire-barrier",
        );
        assert_eq!(code, 200, "{barrier_body}");
        let barrier_id = barrier_body["id"].as_u64().unwrap();
        let (code, foreign_body) = save_edge(
            "project/save/child",
            "same stream foreign namespace turn",
            7285,
            Some(7284),
            "edge-wire-foreign",
        );
        assert_eq!(code, 200, "{foreign_body}");
        let foreign_id = foreign_body["id"].as_u64().unwrap();

        // The same scoped edge is visible from both source traversal and the
        // materialized /context response. The screened barrier and the
        // namespace child are not returned as companions.
        let route_path =
            "/context?q=sparse+anchor+qzxv+source+fixture&k=1&deadline_ms=10000&ns=project/save";
        let (code, body) = route(
            &store,
            &idx,
            route_path,
            &rebuilding,
            &None,
            &mut std::io::Cursor::new(Vec::<u8>::new()),
        );
        assert_eq!(code, 200, "{body}");
        let ids: Vec<u64> = body["ids"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_u64())
            .collect();
        assert_eq!(
            ids.first(),
            Some(&anchor_id),
            "the ranked anchor remains first: {body}"
        );
        assert!(
            ids.contains(&middle_id),
            "the sparse explicit predecessor should be delivered: {body}"
        );
        assert!(
            !ids.contains(&barrier_id),
            "a missing screened predecessor is a barrier: {body}"
        );
        assert!(
            !ids.contains(&foreign_id),
            "same stream metadata cannot cross exact namespace scope: {body}"
        );
        assert_eq!(
            body["source_companions"]["report"]["companion_ids"],
            serde_json::json!([middle_id])
        );
    }

    // A concurrent correction or deletion after candidate hydration must never
    // send the stale row or a speculative neighbor through the scorer fallback.
    if armed && reranker {
        for endpoint in ["/query", "/context"] {
            for mutation in ["supersede_base", "delete_base", "delete_addition"] {
                let nonce = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let path = std::env::temp_dir().join(format!(
                    "turn-context-revalidate-{}-{nonce}",
                    std::process::id()
                ));
                let mut st = Store::open_native(&path).unwrap();
                let mut encoder = HashEncoder::new(4);
                let era = encoder.era_id();
                crate::encode::store_era(&mut st, encoder.era()).unwrap();
                let make_node = |id, sequence, body: &str, encoder: &mut HashEncoder| {
                    let mut n = Node::new(
                        id,
                        "message",
                        body,
                        "project/a",
                        Class::Memory,
                        "fixture",
                        sequence as i64,
                    );
                    n.conversation = Some(Position {
                        stream: format!("mutation-{mutation}"),
                        sequence,
                        speaker: "Amy".into(),
                        previous_sequence: None,
                    });
                    n.representation = Some(encoder.encode(&["same vector"]).unwrap().remove(0));
                    n
                };
                let base = make_node(
                    501,
                    2,
                    "orion quasar detail STALE_BASE_SECRET",
                    &mut encoder,
                );
                let addition = make_node(
                    502,
                    1,
                    "quasar adjacent STALE_ADDITION_SECRET",
                    &mut encoder,
                );
                st.put_node(&base).unwrap();
                st.put_node(&addition).unwrap();
                st.commit().unwrap();
                let ix = crate::index::Index::build(&st).unwrap();
                let stamp = st.change_stamp().unwrap();
                *RESIDENT_ENCODER
                    .get_or_init(|| Mutex::new(None))
                    .lock()
                    .unwrap() = Some((era, Box::new(encoder)));
                let store = Arc::new(Mutex::new(st));
                let idx = Arc::new(std::sync::RwLock::new(Some((stamp, ix))));
                let rebuilding = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let old_id = if mutation == "delete_addition" {
                    502
                } else {
                    501
                };
                let head = if mutation == "supersede_base" {
                    let mut n = base.clone();
                    n.id = 503;
                    n.title = "message current".into();
                    n.content = "orion quasar detail CURRENT_HEAD_SECRET".into();
                    n.content_hash = *blake3::hash(n.content.as_bytes()).as_bytes();
                    n.created_at = 3;
                    n.valid_from = 3;
                    n.valid_to = None;
                    Some(n)
                } else {
                    None
                };
                *TURN_CONTEXT_BEFORE_SCORER.lock().unwrap() = Some(Box::new(move |shared| {
                    let mut guard = shared.lock().unwrap();
                    if let Some(mut head) = head {
                        let mut old = guard.get_node(old_id).unwrap().unwrap();
                        old.state = State::Superseded { by_id: head.id };
                        old.superseded_by = Some(head.id);
                        old.valid_to = Some(3);
                        old.reach = Reach::OnDemand;
                        old.reach_reason = ReachReason::SupersededBy;
                        head.conversation = old.conversation.clone();
                        guard.put_node(&old).unwrap();
                        guard.put_node(&head).unwrap();
                    } else {
                        assert!(guard.delete_node(old_id).unwrap());
                    }
                    guard.commit().unwrap();
                }));
                let before = TURN_CONTEXT_TEST_INPUT.lock().unwrap().len();
                let route_path = format!(
                    "{endpoint}?q=orion+quasar+detail&k=1&meta=1&deadline_ms=10000&ns=project/a"
                );
                let (code, body) = route(
                    &store,
                    &idx,
                    &route_path,
                    &rebuilding,
                    &None,
                    &mut std::io::Cursor::new(Vec::<u8>::new()),
                );
                assert_eq!(code, 200, "{body}");
                let after = TURN_CONTEXT_TEST_INPUT.lock().unwrap();
                let scorer_called = after.len() > before;
                match mutation {
                    "supersede_base" => {
                        assert!(
                            scorer_called,
                            "current correction head should remain scoreable: {body}"
                        );
                        let (ids, texts) = after.last().unwrap();
                        assert_eq!(
                            ids,
                            &[503],
                            "old base and dropped addition must be re-resolved: {body}"
                        );
                        assert!(texts.join(" ").contains("CURRENT_HEAD_SECRET"), "{texts:?}");
                        assert!(!texts.join(" ").contains("STALE_BASE_SECRET"), "{texts:?}");
                        assert!(
                            !texts.join(" ").contains("STALE_ADDITION_SECRET"),
                            "{texts:?}"
                        );
                        assert_eq!(
                            body["lane_detail"]["turn_context"]["candidate_additions_applied"],
                            false,
                            "{body}"
                        );
                        assert_eq!(
                            body["lane_detail"]["turn_context"]["candidate_additions_dropped"], 1,
                            "{body}"
                        );
                    }
                    "delete_base" => {
                        assert!(scorer_called, "the rerank boundary should receive the revalidated empty candidate list: {body}");
                        let (ids, texts) = after.last().unwrap();
                        assert!(
                            ids.is_empty(),
                            "a deleted base must be omitted before scoring: {body}"
                        );
                        assert!(
                            texts.is_empty(),
                            "a deleted base must have no model text: {texts:?}"
                        );
                        assert!(!body.to_string().contains("STALE_BASE_SECRET"), "{body}");
                        assert!(
                            !body.to_string().contains("STALE_ADDITION_SECRET"),
                            "{body}"
                        );
                        let ids = if endpoint == "/context" {
                            &body["ids"]
                        } else {
                            &body["hits"]
                        };
                        assert_eq!(ids.as_array().unwrap().len(), 0, "{body}");
                    }
                    "delete_addition" => {
                        assert!(scorer_called, "surviving base should be scoreable: {body}");
                        let (ids, texts) = after.last().unwrap();
                        assert_eq!(
                            ids,
                            &[501],
                            "deleted speculative neighbor must be removed: {body}"
                        );
                        assert!(
                            !texts.join(" ").contains("STALE_ADDITION_SECRET"),
                            "{texts:?}"
                        );
                        assert_eq!(
                            body["lane_detail"]["turn_context"]["candidate_additions_applied"],
                            false,
                            "{body}"
                        );
                        assert_eq!(
                            body["lane_detail"]["turn_context"]["candidate_additions_dropped"], 1,
                            "{body}"
                        );
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
}

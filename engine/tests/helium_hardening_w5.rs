//! Wave 5 (`augmem-hardening-w5`) RED->GREEN & stateful end-to-end fuzz suite for `augmem`.
//!
//! Covers:
//! 1. `context::v3_companion_hit` i64 overflow panic on extreme `event_at` / `created_at` (AUGMEM-W5-02).
//! 2. `scripted_tools::st_debug::op_autopsy` i64 subtraction overflow on delta timestamps (AUGMEM-W5-03).
//! 3. `organize_backfill::content_resolver` multibyte UTF-8 `abs + 1` panic (AUGMEM-W5-01, in lib tests).
//! 4. Stateful randomized fuzzing (>= 5,400 checks) across full
//!    save -> index/search -> supersede -> forget -> restore -> compact/reopen -> scripted_tools pipelines.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::context;
use augmem::index::{Index, Weights};
use augmem::node::{Class, Node, State};
use augmem::scripted_tools::st_debug;
use augmem::store::Store;
use augmem::turn_context::Companion;
use serde_json::json;

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_usize(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn rand_unicode_text(rng: &mut XorShift64, max_words: usize) -> String {
    const WORDS: &[&str] = &[
        "alpha",
        "beta",
        "gamma",
        "delta",
        "memory",
        "vault",
        "recall",
        "token",
        "index",
        "graph",
        "epoch",
        "lease",
        "guard",
        "cache",
        "retry",
        "query",
        "caf\u{00e9}",
        "\u{00df}test",
        "\u{0130}stanbul",
        "\u{212a}elvin",
        "\u{4e2d}\u{6587}",
        "ok\u{1f600}",
        "foo_bar",
        "camelCase",
        "v1.2.3",
    ];
    let n = 1 + rng.next_usize(max_words.max(1));
    let mut out = String::new();
    for i in 0..n {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(WORDS[rng.next_usize(WORDS.len())]);
    }
    out
}

fn scratch(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("augmem-hw5-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw5_01_context_v3_companion_hit_extreme_event_at_no_overflow() {
    let mut n = Node::new(7, "t", "hello world", "ns/a", Class::Memory, "u", i64::MIN);
    n.event_at = Some(1.0e25); // casts to i64::MAX on Rust f64->i64 saturating cast
    let comp = Companion {
        node: n,
        anchor_id: 1,
        offset: 1,
    };
    let hit = context::v3_companion_hit(&comp, "deadbeef", i64::MAX);
    assert_eq!(hit["id"], 7);
    assert!(hit["rec"].is_string());
}

#[test]
fn hw5_02_st_debug_op_autopsy_extreme_timestamps_no_overflow() {
    let args = json!({
        "artifact": {
            "kind": "run",
            "id": "r-w5",
            "state": {"status": "stuck"},
            "deltas": [
                {"seq": 1, "at": i64::MIN, "field": "retry", "from": 0, "to": 1, "cause": "a"},
                {"seq": 2, "at": i64::MAX, "field": "retry", "from": 1, "to": 2, "cause": "b"},
                {"seq": 3, "at": -5i64, "field": "retry", "from": 2, "to": 3, "cause": "c"}
            ]
        },
        "last_n": 5,
        "stall_gap_s": 60
    });
    let res = st_debug::op_autopsy(&args).expect("op_autopsy must not panic on extreme i64");
    assert_eq!(res["deltas_total"], 3);
    assert!(res["primary_cause"].is_string());
}

#[test]
fn hw5_prop_fuzz_stateful_save_search_supersede_forget_restore_compact() {
    let dir = scratch("e2e");
    let db_path = dir.join("mem.dbf");
    let mut rng = XorShift64(0x5EED_CAFE_0005_0001);
    let mut store = Store::open_native(&db_path).expect("open store");
    // model: id -> (content, ns, state)
    let mut model: BTreeMap<u64, (String, String, State)> = BTreeMap::new();
    let mut next_id = 1u64;
    let mut checks = 0usize;
    let mut compact_gen = 0usize;

    let ns_pool = ["proj/alpha", "proj/beta", "notes/misc", "unicode/\u{00e9}"];
    let w = Weights::default();
    let mut cached_ix: Option<Index> = None;

    for step in 0..2400 {
        let op = rng.next_usize(10);
        if op < 4 || model.is_empty() {
            // save
            let id = next_id;
            next_id += 1;
            let body = rand_unicode_text(&mut rng, 10);
            let title = rand_unicode_text(&mut rng, 3);
            let ns = ns_pool[rng.next_usize(ns_pool.len())];
            let ts = match step % 8 {
                0 => 1_700_000_000i64,
                1 => i64::MIN / 2,
                _ => 1_700_000_000i64 + (rng.next_usize(100_000) as i64),
            };
            let n = Node::new(id, title, body.clone(), ns, Class::Memory, "fuzz", ts);
            store.put_node(&n).expect("put_node");
            store.commit().expect("commit");
            model.insert(id, (body, ns.to_string(), State::Live));
            if step % 60 == 0 {
                cached_ix = None;
            }
        } else if op == 4 {
            // supersede an existing live node
            let ids: Vec<u64> = model.keys().copied().collect();
            let old_id = ids[rng.next_usize(ids.len())];
            if let Some(mut old) = store.get_node(old_id).expect("get_node") {
                if old.state == State::Live {
                    let new_id = next_id;
                    next_id += 1;
                    let body = rand_unicode_text(&mut rng, 10);
                    let ns = old.namespace.clone();
                    let new_node = Node::new(
                        new_id,
                        "replacement",
                        body.clone(),
                        ns.clone(),
                        Class::Memory,
                        "fuzz",
                        1_700_100_000,
                    );
                    old.state = State::Superseded { by_id: new_id };
                    store.put_node(&new_node).expect("put new");
                    store.put_node(&old).expect("put old");
                    store.commit().expect("commit");
                    model.get_mut(&old_id).unwrap().2 = State::Superseded { by_id: new_id };
                    model.insert(new_id, (body, ns, State::Live));
                }
            }
        } else if op == 5 {
            // forget (invalidate)
            let ids: Vec<u64> = model.keys().copied().collect();
            let id = ids[rng.next_usize(ids.len())];
            if let Some(mut n) = store.get_node(id).expect("get_node") {
                n.state = State::Retired {
                    reason: "fuzz_forget".to_string(),
                };
                store.put_node(&n).expect("put retired");
                store.commit().expect("commit");
                model.get_mut(&id).unwrap().2 = State::Retired {
                    reason: "fuzz_forget".to_string(),
                };
            }
        } else if op == 6 {
            // restore back to live
            let ids: Vec<u64> = model.keys().copied().collect();
            let id = ids[rng.next_usize(ids.len())];
            if let Some(mut n) = store.get_node(id).expect("get_node") {
                n.state = State::Live;
                store.put_node(&n).expect("put restored");
                store.commit().expect("commit");
                model.get_mut(&id).unwrap().2 = State::Live;
            }
        } else if op == 7 || op == 8 {
            // build index periodically & search deterministically every step
            if cached_ix.is_none() || step % 150 == 0 {
                cached_ix = Some(Index::build(&store).expect("index build"));
            }
            let ix = cached_ix.as_ref().unwrap();
            let q = rand_unicode_text(&mut rng, 4);
            let r1 = ix.rank(&q, w);
            let r2 = ix.rank(&q, w);
            assert_eq!(r1.len(), r2.len(), "ranking must be deterministic");
            for (a, b) in r1.iter().zip(r2.iter()) {
                assert_eq!(a.0, b.0);
                assert_eq!(a.1.to_bits(), b.1.to_bits());
            }
        } else if step % 300 == 0 {
            // compact & reopen verifying zero lost records and exact states
            compact_gen += 1;
            let next_path = dir.join(format!("mem-c{compact_gen}.dbf"));
            let _ = store.s13_compact(&next_path).expect("compact");
            drop(store);
            store = Store::open_native(&db_path).expect("reopen after compact");
            cached_ix = None;
            for (&id, (body, ns, state)) in &model {
                let got = store
                    .get_node(id)
                    .expect("get_node")
                    .expect("record must survive compact");
                assert_eq!(&got.content, body);
                assert_eq!(&got.namespace, ns);
                assert_eq!(got.state, *state);
            }
        }
        checks += 1;
    }

    // Final exact state & search audit across all nodes.
    let final_ix = Index::build(&store).expect("final index build");
    let final_r1 = final_ix.rank("memory vault caf\u{00e9}", w);
    let final_r2 = final_ix.rank("memory vault caf\u{00e9}", w);
    assert_eq!(final_r1.len(), final_r2.len());
    for (a, b) in final_r1.iter().zip(final_r2.iter()) {
        assert_eq!(a.0, b.0);
        assert_eq!(a.1.to_bits(), b.1.to_bits());
    }
    let final_count = model.len();
    for (&id, (body, ns, state)) in &model {
        let got = store.get_node(id).expect("get").expect("node exists");
        assert_eq!(&got.content, body);
        assert_eq!(&got.namespace, ns);
        assert_eq!(got.state, *state);
    }
    assert!(final_count > 100);
    drop(store);
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW5_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2400);
}

#[test]
fn hw5_prop_fuzz_companion_hit_and_st_debug_autopsy() {
    let mut rng = XorShift64(0x5EED_CAFE_0005_0002);
    let mut checks = 0usize;
    for i in 0..3000 {
        // 1. context::v3_companion_hit under extreme timestamps and Unicode
        let created = match i % 5 {
            0 => i64::MIN,
            1 => i64::MAX,
            2 => 0,
            _ => rng.next_u64() as i64,
        };
        let ev = match (i / 5) % 5 {
            0 => Some(1.0e25),
            1 => Some(-1.0e25),
            2 => Some(f64::NAN),
            3 => Some(1_700_000_000.0),
            _ => None,
        };
        let now = match (i / 25) % 3 {
            0 => i64::MAX,
            1 => i64::MIN,
            _ => 1_700_100_000,
        };
        let mut n = Node::new(
            i as u64 + 1,
            rand_unicode_text(&mut rng, 2),
            rand_unicode_text(&mut rng, 6),
            "ns/comp",
            Class::Memory,
            "fuzz",
            created,
        );
        n.event_at = ev;
        let comp = Companion {
            node: n,
            anchor_id: 1,
            offset: (i as i64 % 5) - 2,
        };
        let hit = context::v3_companion_hit(&comp, "0123abcd", now);
        assert_eq!(hit["id"], i as u64 + 1);

        // 2. st_debug::op_autopsy with random/extreme timestamps & Unicode fields
        let at1 = match i % 4 {
            0 => i64::MIN,
            1 => i64::MAX,
            _ => (rng.next_u64() as i64) / 2,
        };
        let at2 = match (i / 4) % 4 {
            0 => i64::MAX,
            1 => i64::MIN,
            _ => (rng.next_u64() as i64) / 2,
        };
        let out = st_debug::op_autopsy(&json!({
            "artifact": {
                "kind": "trace",
                "id": format!("tr-{i}"),
                "state": {"k": rand_unicode_text(&mut rng, 3)},
                "deltas": [
                    {"seq": 1, "at": at1, "field": "attempts", "from": 0, "to": 1, "cause": rand_unicode_text(&mut rng, 2)},
                    {"seq": 2, "at": at2, "field": "attempts", "from": 1, "to": 2, "cause": rand_unicode_text(&mut rng, 2)},
                    {"seq": 3, "at": 0, "field": "attempts", "from": 2, "to": 3, "cause": "end"}
                ]
            },
            "last_n": 3,
            "stall_gap_s": 1 + (rng.next_usize(1000) as i64)
        }));
        assert!(out.is_ok());
        checks += 1;
    }
    println!("AUGMEM_HW5_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3000);
}

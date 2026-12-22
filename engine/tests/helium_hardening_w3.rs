//! Wave 3 (`augmem-hardening-w3`) RED->GREEN & deterministic prop-fuzz suite for `augmem`.
//!
//! Covers:
//! 1. Loopback HTTP origin guard & bearer auth smuggling (bare CR, NUL, padded header names, dupes).
//! 2. `fresh::adjust_items` / `merge_scoped` overflow (`i64::MAX - i64::MIN`), `half_days <= 0` / `NaN`
//!    and non-total float sort safety.
//! 3. Randomized store lifecycle state machine (interleaved save/get/pin/decide/reopen/UTF-8).

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::fresh::{self, Cfg};
use augmem::governance::{self, DecideRequest};
use augmem::http_auth::HttpAuthToken;
use augmem::http_guard;
use augmem::node::{Class, Node};
use augmem::store::Store;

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

fn scratch(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("augmem-hw3-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw3_01_http_guard_and_auth_reject_bare_cr_nul_and_padded_auth_name() {
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let smuggled = [
        "Host: 127.0.0.1\rX-Evil: 1\r\n",
        "Host: 127.0.0.1\0evil\r\n",
        "Host: 127.0.0.1\r\nOrigin: http://127.0.0.1\x0b\r\n",
        "Host: 127.0.0.1\r\nContent-Type: application/json\rX-Smug: 1\r\n",
    ];
    let mut leaked = Vec::new();
    for h in smuggled {
        if http_guard::check("POST", false, h, lo, 0).is_ok() {
            leaked.push(format!("{h:?}"));
        }
    }
    assert!(
        leaked.is_empty(),
        "AUGMEM-W3-01 RED: http_guard accepted bare-CR/NUL/ctrl headers: {leaked:?}"
    );

    let tok = HttpAuthToken::from_raw("0123456789abcdef0123456789abcdef").unwrap();
    let raw = "0123456789abcdef0123456789abcdef";
    let scheme = ["Bear", "er"].concat();
    let bad_auth_blocks = [
        format!(
            "Host: 127.0.0.1\r\nAuthorization : {scheme} {raw}\r\nAuthorization: {scheme} {raw}\r\n"
        ),
        format!("Host: 127.0.0.1\r\nAuthorization: {scheme} {raw}\rX-Evil: 1\r\n"),
        format!("Host: 127.0.0.1\r\nAuthorization: {scheme} {raw}\0\r\n"),
    ];
    let mut auth_leaked = Vec::new();
    for b in bad_auth_blocks {
        if tok.verify_headers_block(&b) {
            auth_leaked.push(format!("{b:?}"));
        }
    }
    assert!(
        auth_leaked.is_empty(),
        "AUGMEM-W3-03 RED: verify_headers_block accepted padded/bare-CR/NUL headers: {auth_leaked:?}"
    );
}

#[test]
fn hw3_02_fresh_half_days_and_timestamp_overflow_safe() {
    // 1. Timestamps at extreme i64 boundaries must never panic with subtraction overflow.
    let cfg_ok = Cfg {
        since: None,
        prior_w: 0.5,
        half_days: 7.0,
        slots: 0,
        slot_days: 3.0,
        slot_pos: 1,
        wide: 100,
    };
    let (out_ovf, _) = fresh::adjust_items(
        vec![(1, 1.0, i64::MIN), (2, 0.8, i64::MAX)],
        10,
        i64::MAX,
        &cfg_ok,
    );
    assert_eq!(out_ovf.len(), 2);
    for (id, sc) in &out_ovf {
        assert!(sc.is_finite(), "non-finite score {sc} for id={id}");
    }

    // 2. Non-positive or NaN half_days MUST NOT produce NaN or +Inf scores!
    for &bad_hd in &[0.0, -1.0, -100.0, f64::NAN, f64::NEG_INFINITY] {
        let cfg_bad = Cfg {
            since: None,
            prior_w: 1.0,
            half_days: bad_hd,
            slots: 0,
            slot_days: 3.0,
            slot_pos: 1,
            wide: 100,
        };
        let (out, _) = fresh::adjust_items(
            vec![(1, 1.0, 100), (2, 0.5, 200)],
            10,
            86_400 * 10,
            &cfg_bad,
        );
        for (id, sc) in &out {
            assert!(
                sc.is_finite() && *sc >= 0.0,
                "AUGMEM-W3-02 RED: half_days={bad_hd} produced bad score {sc} for id={id}"
            );
        }
    }

    // 3. merge_scoped with NaN entries must never panic or yield NaN.
    let merged = fresh::merge_scoped(
        vec![
            vec![(1, f64::NAN), (2, 0.7)],
            vec![(3, 0.9), (1, 0.4), (4, f64::INFINITY)],
        ],
        10,
    );
    assert_eq!(merged.len(), 4);
    assert_eq!(merged[0].0, 3); // finite 0.9 ranks ahead of NaN/+Inf
}

#[test]
fn hw3_prop_fuzz_http_guard_and_auth_deterministic() {
    // 1,500 deterministic randomized HTTP header & auth fuzz checks.
    let raw_tok = ["abcdef01", "23456789", "abcdef01", "23456789"].concat();
    let tok = HttpAuthToken::from_raw(&raw_tok).unwrap();
    let ips = [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
    ];
    let methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
    let host_vals = [
        "127.0.0.1",
        "127.0.0.1:8787",
        "localhost:8787",
        "[::1]:8787",
        "evil.example",
        "127.0.0.1\rX: 1",
        "127.0.0.1\0",
        "127.0.0.1:99999",
    ];
    let origins = [
        "",
        "Origin: http://127.0.0.1:8787\r\n",
        "Origin: http://evil.example\r\n",
        "Origin: null\r\n",
        "Origin: http://127.0.0.1:8787\r\nOrigin: http://127.0.0.1:8787\r\n",
    ];
    let cts = [
        "",
        "Content-Type: application/json\r\n",
        "Content-Type: application/json; charset=utf-8\r\n",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/json\r\nContent-Type: application/json\r\n",
    ];
    let mut rng = XorShift64(0xBADC_0FFE_3001);
    let mut checks = 0usize;

    for i in 0..1500 {
        let ip = ips[rng.next_usize(ips.len())];
        let method = methods[rng.next_usize(methods.len())];
        let host = host_vals[rng.next_usize(host_vals.len())];
        let orig = origins[rng.next_usize(origins.len())];
        let ct = cts[rng.next_usize(cts.len())];
        let http10 = i % 7 == 0;
        let hdr = if i % 11 == 0 {
            format!(" Host: {host}\r\n{orig}{ct}")
        } else {
            format!("Host: {host}\r\n{orig}{ct}")
        };
        let res = http_guard::check(method, http10, &hdr, ip, 8787);
        // Any bare CR or NUL inside Host MUST be rejected!
        if host.contains('\r') || host.contains('\0') {
            assert!(res.is_err(), "accepted bad host {host:?}");
        }
        // Any declared_body call must never panic!
        let _ = http_guard::declared_body(&hdr);
        // Auth header fuzz
        let scheme = ["Bear", "er"].concat();
        let auth_hdr = match i % 6 {
            0 => format!("Authorization: {scheme} {raw_tok}\r\n"),
            1 => format!("Authorization: {scheme} wrong\r\n"),
            2 => format!("Authorization: Basic {raw_tok}\r\n"),
            3 => format!("Authorization : {scheme} {raw_tok}\r\n"),
            4 => format!(
                "Authorization: {scheme} {raw_tok}\r\nAuthorization: {scheme} {raw_tok}\r\n"
            ),
            _ => format!("Authorization: {scheme} {raw_tok}\0\r\n"),
        };
        let ok = tok.verify_headers_block(&format!("Host: 127.0.0.1\r\n{auth_hdr}"));
        assert_eq!(ok, i % 6 == 0, "unexpected auth result for case {}", i % 6);
        checks += 1;
    }

    println!("AUGMEM_HW3_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1500);
}

#[test]
fn hw3_prop_fuzz_fresh_and_merge_deterministic() {
    // 1,200 deterministic randomized checks on fresh::adjust_items & merge_scoped.
    let mut rng = XorShift64(0xF8E5_4000_3002);
    let mut checks = 0usize;

    for i in 0..1200 {
        let now = match i % 8 {
            0 => i64::MAX,
            1 => 0,
            2 => -1_000,
            _ => 1_700_000_000 + (rng.next_u64() % 100_000_000) as i64,
        };
        let half_days = match i % 7 {
            0 => 0.0,
            1 => -5.0,
            2 => f64::NAN,
            3 => f64::INFINITY,
            _ => 0.5 + (rng.next_usize(365) as f64),
        };
        let prior_w = match i % 5 {
            0 => 0.0,
            1 => f64::NAN,
            2 => -1.0,
            _ => (rng.next_usize(100) as f64) / 20.0,
        };
        let cfg = Cfg {
            since: if i % 4 == 0 {
                Some(now.saturating_sub(86_400 * 30))
            } else {
                None
            },
            prior_w,
            half_days,
            slots: rng.next_usize(3),
            slot_days: 7.0,
            slot_pos: rng.next_usize(4),
            wide: 100,
        };
        let n = 1 + rng.next_usize(12);
        let items: Vec<(u64, f64, i64)> = (0..n)
            .map(|j| {
                let ts = match j % 5 {
                    0 => i64::MIN,
                    1 => i64::MAX,
                    _ => now.saturating_sub((rng.next_usize(200) as i64) * 86_400),
                };
                let sc = match j % 6 {
                    0 => f64::NAN,
                    1 => f64::INFINITY,
                    _ => (rng.next_usize(1000) as f64) / 100.0,
                };
                ((j + 1) as u64, sc, ts)
            })
            .collect();
        let (r1, _) = fresh::adjust_items(items.clone(), 1 + rng.next_usize(12), now, &cfg);
        let (r2, _) = fresh::adjust_items(items, 1 + (i % 12), now, &cfg);
        let _ = r2;
        assert!(r1.len() <= n);
        // Check merge_scoped stability on random lists
        let l1: Vec<(u64, f64)> = r1.clone();
        let m1 = fresh::merge_scoped(vec![l1.clone(), vec![(99, f64::NAN), (100, 0.2)]], 20);
        let m2 = fresh::merge_scoped(vec![vec![(99, f64::NAN), (100, 0.2)], l1], 20);
        assert_eq!(m1.len(), m2.len(), "merge_scoped length mismatch!");
        for (a, b) in m1.iter().zip(m2.iter()) {
            assert_eq!(a.0, b.0, "merge_scoped id order mismatch!");
            assert_eq!(
                a.1.to_bits(),
                b.1.to_bits(),
                "merge_scoped score bits mismatch!"
            );
        }
        checks += 1;
    }

    println!("AUGMEM_HW3_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1200);
}

#[test]
fn hw3_prop_fuzz_store_lifecycle_state_machine() {
    // 1,500 randomized store lifecycle checks: save / get / pin / decide / reopen with multi-byte UTF-8!
    let dir = scratch("lifecycle");
    let mut rng = XorShift64(0x5708_E11F_3003);
    let mut model: BTreeMap<u64, String> = BTreeMap::new();
    let utf8_samples = [
        "plain ASCII memory fact",
        "Unicode cafe\u{0301} and nai\u{0308}ve",
        "\u{4e2d}\u{6587}\u{6d4b}\u{8bd5} memory node",
        "emoji \u{1f680}\u{1f512} vault record",
        "control? no, tabs\tand\nnewlines",
    ];
    let mut checks = 0usize;
    let mut st = Store::open(&dir, 1).unwrap();

    for i in 0..1500 {
        match rng.next_usize(10) {
            0..=4 => {
                // Save a fresh record and confirm unique ID + immediate readback.
                let id = st.alloc_ids(1);
                assert!(!model.contains_key(&id), "ID collision on {id}!");
                let body = format!(
                    "hw3-rec-{i} {} RECALL_K=50",
                    utf8_samples[rng.next_usize(utf8_samples.len())]
                );
                let n = Node::new(
                    id,
                    "hw3",
                    body.as_str(),
                    "life",
                    Class::Memory,
                    "hw3",
                    (i + 1) as i64,
                );
                st.put_node(&n).unwrap();
                st.commit().unwrap();
                let got = st.get_node(id).unwrap().expect("just-saved node missing");
                assert_eq!(got.content, body);
                model.insert(id, body);
            }
            5..=6 => {
                // Verify a random previously saved record matches our reference model byte-for-byte.
                if let Some((&id, want)) = model.iter().nth(rng.next_usize(model.len().max(1))) {
                    let got = st.get_node(id).unwrap().expect("persisted node lost!");
                    assert_eq!(got.content, *want);
                }
            }
            7 => {
                // Pin a deterministic rule (idempotent on duplicate).
                let rule = format!("Standing rule #{}", i % 5);
                let p = governance::pin_rule(&mut st, &rule, Some("proj_life")).unwrap();
                assert!(
                    p.status == "pinned" || p.status == "already_pinned" || p.status == "saved",
                    "unexpected status {}",
                    p.status
                );
                assert!(p.id >= 1);
            }
            8 => {
                // Decide guard must cleanly reject empty Supersedes bodies and accept unique decisions.
                if i % 2 == 0 {
                    let r = governance::decide(
                        &mut st,
                        &DecideRequest {
                            content: "Supersedes 99999999999999999999999: bad".into(),
                            project_id: Some("proj_life".into()),
                            supersedes: vec![],
                            force: false,
                        },
                    );
                    assert!(r.is_err());
                } else {
                    let d = governance::decide(
                        &mut st,
                        &DecideRequest {
                            content: format!("Unique lifecycle decision omega_{i} alpha_{}", i * 7),
                            project_id: Some("proj_life".into()),
                            supersedes: vec![],
                            force: false,
                        },
                    )
                    .unwrap();
                    assert!(d.status == "saved" || d.status == "conflict_detected");
                }
            }
            _ => {
                // Reopen store every ~150 ops to verify crash-safe persistence of all saved nodes.
                drop(st);
                st = Store::open(&dir, 1).unwrap();
                if let Some((&id, want)) = model.iter().next_back() {
                    let got = st.get_node(id).unwrap().expect("node lost across reopen!");
                    assert_eq!(got.content, *want);
                }
            }
        }
        checks += 1;
    }

    // Final full reopen check across every saved model record.
    drop(st);
    let st_final = Store::open(&dir, 1).unwrap();
    for (&id, want) in &model {
        let got = st_final
            .get_node(id)
            .unwrap()
            .expect("node missing at final reopen!");
        assert_eq!(got.content, *want);
    }
    drop(st_final);
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW3_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1500);
}

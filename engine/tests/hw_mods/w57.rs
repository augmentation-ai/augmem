//! Wave 57 (`augmem-hardening-w57`) RED->GREEN & prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `scripted_tools::st_calc::norm_ppf` returns NaN for NaN/out-of-range inputs and
//!    exact -Inf/+Inf at 0.0/1.0 instead of finite +/-9.0 (AUGMEM-W57-01).
//! 2. `scripted_tools::st_debug::op_diagnose` refuses JSON `null` artifact/era fields
//!    instead of misdiagnosing `"artifact": null` as `no_deltas` (AUGMEM-W57-02).
//! 3. `scripted_tools::cli::usage_summary` ignores non-event JSON rows missing valid
//!    `at_unix_ms`/`op`/`outcome` instead of corrupting `first_at_unix_ms` to 0 (AUGMEM-W57-03).
//! 4. `scripted_tools::tools::outcomes::parse_outcomes` refuses empty `set` or `item` key
//!    columns in TSV rows (AUGMEM-W57-04).
//! 5. `navigation::ProjectNavigation` enforces valid host and optional `1..=65535` port
//!    syntax on `https://` locators (AUGMEM-W57-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 851,280+).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;

use augmem::navigation::ProjectNavigation;
use augmem::scripted_tools::cli::usage_summary;
use augmem::scripted_tools::st_calc::norm_ppf;
use augmem::scripted_tools::st_debug::op_diagnose;
use augmem::scripted_tools::tools::outcomes::parse_outcomes;
use augmem::scripted_tools::tools::{Guard, Guards};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("augmem-hw57-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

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

#[test]
fn hw57_01_st_calc_norm_ppf_refuses_nan_and_out_of_range() {
    assert!(norm_ppf(0.5).abs() < 1e-12);
    assert!(
        norm_ppf(f64::NAN).is_nan(),
        "norm_ppf(NaN) must return NaN instead of finite -9.0"
    );
    assert!(
        norm_ppf(-0.2).is_nan(),
        "norm_ppf(-0.2) must return NaN instead of finite -9.0"
    );
    assert!(
        norm_ppf(1.2).is_nan(),
        "norm_ppf(1.2) must return NaN instead of finite +9.0"
    );
    assert_eq!(norm_ppf(0.0), f64::NEG_INFINITY);
    assert_eq!(norm_ppf(1.0), f64::INFINITY);
}

#[test]
fn hw57_02_st_debug_diagnose_refuses_null_artifact_and_partial_era() {
    assert!(
        op_diagnose(&json!({"artifact": null})).is_err(),
        "op_diagnose must refuse null artifact instead of emitting no_deltas"
    );
    assert!(
        op_diagnose(&json!({"era_a": {"era": "e1"}, "era_b": null})).is_err(),
        "op_diagnose must refuse partial null era_b"
    );
    assert!(op_diagnose(&json!({"signals": [{"kind": "timeout_loop", "seq": 1}]})).is_ok());
}

#[test]
fn hw57_03_scripted_tools_cli_usage_ignores_malformed_json_rows() {
    let dir = scratch("usage");
    let log_path = dir.join("scripted-tools-usage.jsonl");
    let body = concat!(
        "{}\n",
        "123\n",
        "{\"op\":\"stats\"}\n",
        "{\"schema\":\"augmem.scripted-tool-usage/1\",\"at_unix_ms\":1700000001000,\"op\":\"stats\",\"route\":\"cli\",\"caller\":\"lead\",\"outcome\":\"ok\",\"executed\":true,\"duration_ms\":1}\n",
        "{\"schema\":\"augmem.scripted-tool-usage/1\",\"at_unix_ms\":1700000002000,\"op\":\"delta\",\"route\":\"cli\",\"caller\":\"lead\",\"outcome\":\"ok\",\"executed\":true,\"duration_ms\":2}\n",
    );
    fs::write(&log_path, body).unwrap();
    let summary = usage_summary(dir.to_str().unwrap());
    assert_eq!(
        summary["calls"], 2,
        "non-event JSON rows must not inflate usage calls: {summary}"
    );
    assert_eq!(
        summary["first_at_unix_ms"], 1_700_000_001_000u64,
        "non-event rows must not clobber first_at_unix_ms to 0: {summary}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw57_04_outcomes_refuses_empty_set_or_item_keys() {
    let g = Guards::default();
    assert!(parse_outcomes("s1\ti1\t1\tA\n", "a", &g).is_ok());
    for bad in [
        "\ti1\t1\tA\n",
        "s1\t\t1\tA\n",
        "  \ti1\t0\n",
        "s1\t   \t0\n",
    ] {
        assert!(
            parse_outcomes(bad, "a", &g).is_err(),
            "parse_outcomes must refuse empty set/item key in row {bad:?}"
        );
    }
    let _ = Guard::StrictRank;
}

#[test]
fn hw57_05_navigation_https_refuses_invalid_ports_and_hosts() {
    let ok = serde_json::from_value::<ProjectNavigation>(json!({
        "project": "AugMem",
        "git": "https://git.example:8443/org/repo"
    }));
    assert!(ok.is_ok());

    for bad in [
        "https://host:99999/repo",
        "https://host:0/repo",
        "https://host:/repo",
        "https://:443/repo",
        "https://foo..bar/repo",
        "https://a:b:443/repo",
    ] {
        assert!(
            serde_json::from_value::<ProjectNavigation>(json!({
                "project": "AugMem",
                "git": bad
            }))
            .is_err(),
            "ProjectNavigation must refuse malformed HTTPS locator {bad:?}"
        );
    }
}

#[test]
fn hw57_06_prop_st_calc_norm_ppf_fuzz_5000() {
    let mut rng = XorShift64(0x5706_2026_CAFE_1111);
    for i in 0..5000usize {
        match i % 5 {
            0 => assert!(norm_ppf(f64::NAN).is_nan()),
            1 => {
                let p = -0.01 - ((rng.next_u64() % 1000) as f64) / 100.0;
                assert!(norm_ppf(p).is_nan());
            }
            2 => {
                let p = 1.01 + ((rng.next_u64() % 1000) as f64) / 100.0;
                assert!(norm_ppf(p).is_nan());
            }
            3 => assert_eq!(norm_ppf(0.0), f64::NEG_INFINITY),
            _ => {
                let p = 0.001 + ((rng.next_u64() % 998) as f64) / 1000.0;
                let z = norm_ppf(p);
                assert!(z.is_finite());
                if p > 0.5 {
                    assert!(z > 0.0);
                } else if p < 0.5 {
                    assert!(z < 0.0);
                }
            }
        }
    }
    println!("AUGMEM_HW57_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw57_07_prop_navigation_https_host_port_fuzz_5000() {
    let mut rng = XorShift64(0x5707_2026_CAFE_2222);
    let bad_hosts = [
        "host:99999",
        "host:0",
        "host:",
        ":443",
        "foo..bar",
        "a:b:443",
        "-bad.example",
        "bad-.example",
    ];
    for i in 0..5000usize {
        if i % 3 == 0 {
            let port = 1 + (rng.next_u64() % 65535);
            let link = format!("https://repo-{}.example.org:{port}/docs", i % 50);
            assert!(
                serde_json::from_value::<ProjectNavigation>(json!({
                    "project": "AugMem",
                    "wiki": link
                }))
                .is_ok(),
                "{link}"
            );
        } else {
            let bh = bad_hosts[rng.next_usize(bad_hosts.len())];
            let link = format!("https://{bh}/docs");
            assert!(
                serde_json::from_value::<ProjectNavigation>(json!({
                    "project": "AugMem",
                    "wiki": link
                }))
                .is_err(),
                "{link}"
            );
        }
    }
    println!("AUGMEM_HW57_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw57_08_prop_outcomes_parse_fuzz_5000() {
    let mut rng = XorShift64(0x5708_2026_CAFE_3333);
    let g = Guards::default();
    let sets = ["", " ", "s1", "q_alpha", "dev"];
    let items = ["", "\t", "i1", "item_2"];
    for _ in 0..5000usize {
        let s = sets[rng.next_usize(sets.len())];
        let it = items[rng.next_usize(items.len())];
        let rk = rng.next_u64() % 10;
        let tsv = format!("{s}\t{it}\t{rk}\tA\n");
        let res = parse_outcomes(&tsv, "a", &g);
        if s.trim().is_empty() || it.trim().is_empty() {
            assert!(res.is_err(), "expected Err for empty key {tsv:?}");
        } else {
            assert!(res.is_ok(), "unexpected failure for {tsv:?}: {res:?}");
        }
    }
    println!("AUGMEM_HW57_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw57_09_prop_diagnose_null_rejection_fuzz_5000() {
    let mut rng = XorShift64(0x5709_2026_CAFE_4444);
    for i in 0..5000usize {
        let mode = rng.next_usize(4);
        match mode {
            0 => assert!(op_diagnose(&json!({"artifact": null})).is_err()),
            1 => assert!(
                op_diagnose(&json!({"era_a": {"era": format!("e{i}")}, "era_b": null})).is_err()
            ),
            2 => assert!(
                op_diagnose(&json!({"era_a": null, "era_b": {"era": format!("e{i}")}})).is_err()
            ),
            _ => assert!(op_diagnose(
                &json!({"signals": [{"kind": "repeated_failure", "seq": (i + 1) as u64}]})
            )
            .is_ok()),
        }
    }
    println!("AUGMEM_HW57_PROPFUZZ_CHECKS=5000");
}

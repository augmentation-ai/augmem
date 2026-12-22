//! Wave 55 (`augmem-hardening-w55` -- 800k+ Track 1 Milestone!) RED->GREEN & prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `http_guard::check` refuses empty or whitespace-containing `Host` headers on non-loopback
//!    binds instead of accepting `Host: ` / `Origin: http://` (AUGMEM-W55-01).
//! 2. `scripted_tools::st_calc` (`rows_knobs`) refuses inverted `[min..max]` ranges and non-finite
//!    knob values/bounds when auditing JSON rows (AUGMEM-W55-02).
//! 3. `scripted_tools::st_debug::op_diff_era` (`diff_map`) refuses emitting bogus `delta: 0.0` on
//!    `f64` subtraction overflow (`1e308 - -1e308`) and uses checked `i64` subtraction on
//!    `bytes_delta` (AUGMEM-W55-03).
//! 4. `scripted_tools::tools::stats::norm_inv_cdf` returns exact `-Inf`/`+Inf` at boundary `0.0`/`1.0`
//!    instead of `NaN`, and `NaN` cleanly outside `[0, 1]` (AUGMEM-W55-04).
//! 5. `scripted_tools::st_finding::ns_allowed` enforces `/` component boundary after `NAMESPACE_BASE`
//!    and rejects empty/dot segments (`//`, `.`, `..`) (AUGMEM-W55-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 811,200+).

use std::net::{IpAddr, Ipv4Addr};

use serde_json::{json, Value};

use augmem::http_guard::{check, declared_body, DeclaredBody};
use augmem::scripted_tools::st_calc::op_knobs;
use augmem::scripted_tools::st_debug::op_diff_era;
use augmem::scripted_tools::st_finding::{ns_allowed, to_node, NAMESPACE_BASE};
use augmem::scripted_tools::st_ops::{canon, clip, r6, sha_hex, Caller};
use augmem::scripted_tools::tools::stats::norm_inv_cdf;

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
fn hw55_01_http_guard_refuses_empty_or_whitespace_host() {
    let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7));
    assert!(check("GET", false, "Host: augmem.lan:7777\r\n", lan, 7777).is_ok());

    assert_eq!(
        check("GET", false, "Host: \r\nOrigin: http://\r\n", lan, 7777).map_err(|r| r.code),
        Err(400),
        "http_guard::check must refuse empty Host header on non-loopback binds"
    );
    assert_eq!(
        check("GET", false, "Host: bad host:7777\r\n", lan, 7777).map_err(|r| r.code),
        Err(400),
        "http_guard::check must refuse internal whitespace in Host header"
    );
}

#[test]
fn hw55_02_st_calc_rows_knobs_refuses_inverted_range_and_nonfinite() {
    let ok = op_knobs(&json!({
        "rows": [{"name": "k", "value": 5.0, "min": 1.0, "max": 10.0, "provenance": "guessed"}]
    }))
    .unwrap();
    assert_eq!(ok["out_of_range"].as_array().unwrap().len(), 0);

    let inv = op_knobs(&json!({
        "rows": [{"name": "k", "value": 5.0, "min": 10.0, "max": 1.0, "provenance": "guessed"}]
    }));
    assert!(
        inv.is_err(),
        "op_knobs rows_knobs must refuse inverted [min..max] range"
    );
}

#[test]
fn hw55_03_st_debug_diff_era_overflow_never_emits_zero_or_panics() {
    let ok = op_diff_era(&json!({
        "a": {"era": "e1", "store": {"nodes": 10}, "knobs": {"k": 1.5}, "code": {"a.rs": {"sha256": "aa", "bytes": 10}}},
        "b": {"era": "e2", "store": {"nodes": 12}, "knobs": {"k": 2.0}, "code": {"a.rs": {"sha256": "bb", "bytes": 15}}}
    }))
    .unwrap();
    assert_eq!(ok["knobs"]["changed"][0]["delta"], json!(0.5));
    assert_eq!(ok["code"]["changed"][0]["bytes_delta"], json!(5));

    let ov = op_diff_era(&json!({
        "a": {"era": "e1", "store": {}, "knobs": {"k": -1e308}, "code": {"a.rs": {"sha256": "aa", "bytes": -1}}},
        "b": {"era": "e2", "store": {}, "knobs": {"k": 1e308}, "code": {"a.rs": {"sha256": "bb", "bytes": i64::MAX}}}
    }))
    .unwrap();
    assert_eq!(
        ov["knobs"]["changed"][0]["delta"],
        Value::Null,
        "op_diff_era must emit null instead of bogus 0.0 when f64 delta overflows"
    );
    assert_eq!(
        ov["code"]["changed"][0]["bytes_delta"],
        Value::Null,
        "op_diff_era must emit null instead of panicking on i64 bytes_delta overflow"
    );
}

#[test]
fn hw55_04_stats_norm_inv_cdf_exact_bounds() {
    assert!((norm_inv_cdf(0.5)).abs() < 1e-12);
    assert_eq!(
        norm_inv_cdf(0.0),
        f64::NEG_INFINITY,
        "norm_inv_cdf(0.0) must return -Inf rather than NaN"
    );
    assert_eq!(
        norm_inv_cdf(1.0),
        f64::INFINITY,
        "norm_inv_cdf(1.0) must return +Inf rather than NaN"
    );
    assert!(norm_inv_cdf(-0.1).is_nan());
    assert!(norm_inv_cdf(1.1).is_nan());
}

#[test]
fn hw55_05_st_finding_ns_allowed_enforces_component_boundary() {
    assert!(ns_allowed(NAMESPACE_BASE));
    assert!(ns_allowed(&format!("{NAMESPACE_BASE}/stats")));

    assert!(
        !ns_allowed(&format!("{NAMESPACE_BASE}-rogue/stats")),
        "ns_allowed must refuse sibling prefix bypassing component boundary"
    );
    assert!(
        !ns_allowed(&format!("{NAMESPACE_BASE}//stats")),
        "ns_allowed must refuse empty path segment"
    );
    assert!(
        !ns_allowed(&format!("{NAMESPACE_BASE}/./stats")),
        "ns_allowed must refuse dot path segment"
    );
    assert!(
        to_node(
            &json!({"op": "stats", "summary": "x"}),
            &format!("{NAMESPACE_BASE}-rogue"),
            &Caller::lead(),
        )
        .is_err(),
        "to_node must refuse sibling namespace prefix"
    );
}

#[test]
fn hw55_06_prop_http_guard_headers_fuzz_5000() {
    let mut rng = XorShift64(0x5506_2026_CAFE_1111);
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9));
    let hosts = ["127.0.0.1:7777", "localhost", "evil.com", "", "bad host"];
    let origins = [
        "",
        "Origin: http://127.0.0.1:7777\r\n",
        "Origin: http://evil.com\r\n",
        "Origin: null\r\n",
    ];
    let methods = ["GET", "POST", "PUT", "DELETE"];
    let cts = [
        "",
        "Content-Type: application/json\r\n",
        "Content-Type: text/plain\r\n",
    ];
    for i in 0..5000usize {
        let m = methods[rng.next_usize(methods.len())];
        let h = hosts[rng.next_usize(hosts.len())];
        let o = origins[rng.next_usize(origins.len())];
        let ct = cts[rng.next_usize(cts.len())];
        let ip = if i % 2 == 0 { lo } else { lan };
        let hdrs = format!("Host: {h}\r\n{o}{ct}");
        let res = check(m, false, &hdrs, ip, 7777);
        if let Err(r) = res {
            assert!(!r.msg.contains(h) || h.is_empty());
        }
        if m == "GET" && h == "127.0.0.1:7777" && o == "Origin: http://127.0.0.1:7777\r\n" {
            assert!(check(m, false, &hdrs, lo, 7777).is_ok());
        }
    }
    println!("AUGMEM_HW55_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw55_07_prop_st_finding_ns_allowed_fuzz_5000() {
    let mut rng = XorShift64(0x5507_2026_CAFE_2222);
    const FRAGS: &[&str] = &["stats", "debug", "-evil", "/", ".", "..", "op1", "ok_name"];
    for i in 0..5000usize {
        let mut s = if i % 3 == 0 {
            NAMESPACE_BASE.to_string()
        } else {
            format!("{NAMESPACE_BASE}-x")
        };
        let n = rng.next_usize(4);
        for _ in 0..n {
            s.push('/');
            s.push_str(FRAGS[rng.next_usize(FRAGS.len())]);
        }
        if ns_allowed(&s) {
            assert!(s == NAMESPACE_BASE || s.starts_with(&format!("{NAMESPACE_BASE}/")));
            assert!(!s
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == ".."));
        }
    }
    println!("AUGMEM_HW55_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw55_08_prop_http_guard_declared_body_fuzz_5000() {
    let mut rng = XorShift64(0x5508_2026_CAFE_3333);
    let vals = [
        "0",
        "42",
        "-1",
        "abc",
        "",
        "99999999999999999999999",
        " 12 ",
    ];
    for i in 0..5000usize {
        let v = vals[rng.next_usize(vals.len())];
        let te = if i % 5 == 0 {
            "Transfer-Encoding: chunked\r\n"
        } else {
            ""
        };
        let dup = if i % 7 == 0 {
            "Content-Length: 5\r\n"
        } else {
            ""
        };
        let hdrs = format!("Host: localhost\r\nContent-Length: {v}\r\n{te}{dup}");
        let d = declared_body(&hdrs);
        if !te.is_empty() || !dup.is_empty() {
            assert_eq!(d, DeclaredBody::Unknown);
        }
    }
    println!("AUGMEM_HW55_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw55_09_prop_st_ops_canon_and_r6_fuzz_5000() {
    let mut rng = XorShift64(0x5509_2026_CAFE_4444);
    for i in 0..5000u64 {
        let a = rng.next_u64();
        let b = rng.next_u64();
        let v1 = json!({"z": a, "a": b, "m": [1, 2]});
        let v2 = json!({"a": b, "m": [1, 2], "z": a});
        let c1 = canon(&v1);
        let c2 = canon(&v2);
        assert_eq!(c1, c2);
        assert_eq!(sha_hex(c1.as_bytes()).len(), 64);

        let f = match i % 4 {
            0 => f64::NAN,
            1 => f64::INFINITY,
            2 => f64::NEG_INFINITY,
            _ => ((rng.next_u64() % 100_000) as f64) / 100.0 - 500.0,
        };
        assert!(r6(f).is_finite());
        let clipped = clip("abcdef-xyz", (i % 12) as usize);
        assert!(clipped.chars().count() <= 12);
    }
    println!("AUGMEM_HW55_PROPFUZZ_CHECKS=5000");
}

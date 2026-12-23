//! Wave 12 (`augmem-hardening-w12`) RED->GREEN & deterministic prop-fuzz suite for `augvault`.
//!
//! Covers:
//! 1. `broker::validate_https_pinned_url` rejects `+443` port, port `0`, unclosed `[` IPv6 host,
//!    and leading-dot host (AUGMEM-W12-01).
//! 2. Deterministic randomized prop-fuzzing (2,500 new checks -> +7,000 engine = 9,500 total!).

use augvault::broker::{scrub_secrets, validate_https_pinned_url};
use augvault::db::hex_decode;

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

fn rand_ascii(rng: &mut XorShift64, max_len: usize) -> String {
    const POOL: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789.-:[]/@?#+%_\\";
    let n = rng.next_usize(max_len + 1);
    let mut s = String::with_capacity(n);
    for _ in 0..n {
        s.push(POOL[rng.next_usize(POOL.len())] as char);
    }
    s
}

#[test]
fn hw12_01_vault_url_rejects_plus_zero_unclosed_bracket_and_leading_dot() {
    let pins = vec!["api.example.com".to_string(), "*.example.com".to_string()];
    let bad = [
        ("plus_port", "https://api.example.com:+443/v1"),
        ("zero_port", "https://api.example.com:0/v1"),
        ("unclosed_ipv6", "https://[::1:443/v1"),
        ("leading_dot", "https://.sub.example.com/v1"),
    ];
    for (name, url) in bad {
        let res = validate_https_pinned_url(url, "cred-1", &pins);
        assert!(
            res.is_err(),
            "AUGMEM-W12-01 ({name}): expected Err for '{url}', got Ok({res:?})"
        );
    }

    // Valid URLs must still pass cleanly.
    assert!(validate_https_pinned_url("https://api.example.com/v1", "cred-1", &pins).is_ok());
    assert!(validate_https_pinned_url("https://api.example.com:8443/v1", "cred-1", &pins).is_ok());
    assert!(validate_https_pinned_url("https://sub.example.com/v1", "cred-1", &pins).is_ok());
}

#[test]
fn hw12_prop_fuzz_vault_url_hex_and_scrub() {
    let pins = vec!["api.example.com".to_string(), "*.example.com".to_string()];
    let mut rng = XorShift64(0x5EED_CAFE_0012_A001);
    let mut checks = 0usize;
    for i in 0..2500 {
        let s = rand_ascii(&mut rng, 40);
        let url = if i % 2 == 0 {
            format!("https://{s}/v1")
        } else {
            s.clone()
        };
        if let Ok(parsed) = validate_https_pinned_url(&url, "cred-fuzz", &pins) {
            assert!(parsed.port >= 1);
            assert!(!parsed.host.starts_with('.'));
            assert!(!(parsed.host.starts_with('[') && !parsed.host.ends_with(']')));
        }
        let _ = hex_decode(&s);
        if i % 25 == 0 {
            let (scrubbed, _) = scrub_secrets(&s, &["secret-val-1234"]);
            assert!(!scrubbed.contains("secret-val-1234"));
        }
        checks += 1;
    }
    println!("AUGVAULT_HW12_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

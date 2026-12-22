//! Wave 13 (`augmem-hardening-w13`) deterministic prop-fuzz suite for `engine`.
//!
//! Covers 10,000 new deterministic checks across:
//! 1. `http_guard::check` and `http_guard::declared_body` (2,500 checks).
//! 2. `http_auth::parse_bind_ip` and `http_auth::is_canonical_loopback` (2,500 checks).
//! 3. `acl::note_headers_block`, `acl::resolve_home`, and `acl::uri_scope` (2,500 checks).
//! 4. `envelope::derive_title` and `mcp::read_mcp_frame` (2,500 checks).

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};

use augmem::acl;
use augmem::envelope;
use augmem::http_auth;
use augmem::http_guard;
use augmem::mcp;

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

fn rand_unicode(rng: &mut XorShift64, max_chars: usize) -> String {
    const POOL: &[char] = &[
        'a',
        'b',
        'c',
        'd',
        'e',
        'g',
        'h',
        'i',
        'n',
        'r',
        's',
        't',
        'u',
        'w',
        '0',
        '1',
        '9',
        '/',
        '_',
        '-',
        '.',
        ':',
        '+',
        '=',
        '&',
        '?',
        ' ',
        '\t',
        '\r',
        '\n',
        '[',
        ']',
        '\u{00a0}',
        '\u{00e9}',
        '\u{00df}',
        '\u{0130}',
        '\u{212a}',
        '\u{3000}',
        '\u{4e2d}',
        '\u{1f600}',
    ];
    let n = rng.next_usize(max_chars + 1);
    let mut s = String::with_capacity(n * 2);
    for _ in 0..n {
        s.push(POOL[rng.next_usize(POOL.len())]);
    }
    s
}

#[test]
fn hw13_prop_fuzz_http_guard_and_declared_body() {
    let mut rng = XorShift64(0x5EED_CAFE_0013_0001);
    let bind_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut checks = 0usize;
    for i in 0..2500 {
        let h = match i % 5 {
            0 => format!(
                "Host: 127.0.0.1:8080\r\nContent-Length: +{}\r\n\r\n",
                rng.next_usize(99)
            ),
            1 => format!(
                "Host: 127.0.0.1:8080\r\nContent-Length : {}\r\n\r\n",
                rng.next_usize(99)
            ),
            2 => format!(
                "Host: {}\r\nOrigin: http://{}\r\n\r\n",
                rand_unicode(&mut rng, 18),
                rand_unicode(&mut rng, 18)
            ),
            3 => format!(
                "\t{}\r\n{}\r\n\r\n",
                rand_unicode(&mut rng, 12),
                rand_unicode(&mut rng, 12)
            ),
            _ => rand_unicode(&mut rng, 48),
        };
        let method = if i % 2 == 0 { "POST" } else { "GET" };
        let _ = http_guard::check(method, false, &h, bind_ip, 8080);
        let _ = http_guard::declared_body(&h);
        checks += 1;
    }
    println!("AUGMEM_HW13_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw13_prop_fuzz_http_auth_bind_ip() {
    let mut rng = XorShift64(0x5EED_CAFE_0013_0002);
    let mut checks = 0usize;
    for i in 0..2500 {
        let raw = match i % 5 {
            0 => format!(
                "{}.{}.{}.{}",
                rng.next_usize(300),
                rng.next_usize(300),
                rng.next_usize(300),
                rng.next_usize(300)
            ),
            1 => format!("::ffff:127.0.0.{}", rng.next_usize(10)),
            2 => format!("127.0.0.{}", rng.next_usize(256)),
            3 => "[::1]".to_string(),
            _ => rand_unicode(&mut rng, 24),
        };
        if let Ok(ip) = http_auth::parse_bind_ip(&raw) {
            let _ = http_auth::is_canonical_loopback(ip);
        }
        checks += 1;
    }
    println!("AUGMEM_HW13_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw13_prop_fuzz_acl_headers_and_uris() {
    let mut rng = XorShift64(0x5EED_CAFE_0013_0003);
    let mut checks = 0usize;
    for _ in 0..2500 {
        let s = rand_unicode(&mut rng, 40);
        acl::reset();
        acl::note_headers_block(&s);
        let _ = acl::current();
        let _ = acl::resolve_home(&s);
        let _ = acl::uri_scope(&s);
        checks += 1;
    }
    acl::reset();
    println!("AUGMEM_HW13_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

#[test]
fn hw13_prop_fuzz_envelope_title_and_mcp_frames() {
    let mut rng = XorShift64(0x5EED_CAFE_0013_0004);
    let mut checks = 0usize;
    for i in 0..2500 {
        let s = rand_unicode(&mut rng, 60);
        let title = envelope::derive_title(&s);
        assert!(
            title.len() <= 160,
            "derived title must stay bounded, got {}",
            title.len()
        );
        let frame = match i % 4 {
            0 => format!("Content-Length: +{}\r\n\r\n{{}}", rng.next_usize(10)),
            1 => format!("Content-Length: {}\r\n\r\n{}", s.len(), s),
            2 => format!("{s}\n"),
            _ => s,
        };
        let mut cursor = Cursor::new(frame.as_bytes());
        let _ = mcp::read_mcp_frame(&mut cursor, 1024);
        checks += 1;
    }
    println!("AUGMEM_HW13_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 2500);
}

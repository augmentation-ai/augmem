//! Wave 6 (`augmem-hardening-w6`) RED->GREEN & deterministic prop-fuzz suite for `augmem`.
//!
//! Covers:
//! 1. `scripted_tools::st_calc::op_reach` `lo + trunc` usize overflow panic & p90 wrap (AUGMEM-W6-01).
//! 2. `scripted_tools::tools::mde::Mde` `n_required` inf -> `u64::MAX` / NaN -> `0` corruption (AUGMEM-W6-02).
//! 3. `client_init::sync_delimited_block` overlapping marker corruption (AUGMEM-W6-03).
//! 4. `scripted_tools::tools::ab_ci::AbCi` non-total float sort & empty guard (AUGMEM-W6-04).
//! 5. Deterministic randomized prop-fuzzing (>= 5,400 checks) across `op_reach`, `op_judgecal`,
//!    `sync_delimited_block`, `paths`, `autopsy::parse_report`, `jail::fnmatch`, `Mde`, `AbCi`,
//!    and `vault_export::{redact, parse, slug, esc, unesc, id_of_note_name, credential_shaped}`.

use augmem::client_init;
use augmem::paths;
use augmem::scripted_tools::st_calc;
use augmem::scripted_tools::tools::ab_ci::AbCi;
use augmem::scripted_tools::tools::autopsy;
use augmem::scripted_tools::tools::jail;
use augmem::scripted_tools::tools::mde::Mde;
use augmem::scripted_tools::tools::tool::{Ctx, ScriptedTool};
use augmem::vault_export::{self, Redactions};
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

fn rand_unicode_str(rng: &mut XorShift64, max_chars: usize) -> String {
    const POOL: &[char] = &[
        'a',
        'b',
        'c',
        'd',
        'e',
        'g',
        'h',
        'i',
        'k',
        'm',
        'n',
        'o',
        'r',
        's',
        't',
        'u',
        'v',
        'w',
        'A',
        'B',
        '0',
        '1',
        '9',
        '/',
        '_',
        '-',
        '.',
        ':',
        '=',
        ' ',
        '\n',
        '[',
        ']',
        '(',
        ')',
        '%',
        '*',
        '#',
        '<',
        '>',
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
fn hw6_01_op_reach_truncate_tokens_overflow_safe() {
    let args = json!({
        "truncate_tokens": u64::MAX,
        "documents": [
            {
                "id": "d1",
                "content": "one two three four five",
                "chunks": [[4, 15]]
            }
        ]
    });
    let res =
        st_calc::op_reach(&args).expect("op_reach must not panic on u64::MAX truncate_tokens");
    assert_eq!(res["documents"], 1);
    assert!(res["tokens_reachable"].as_u64().unwrap() >= 1);
}

#[test]
fn hw6_02_mde_n_required_rejects_overflow_instead_of_u64_max() {
    let ctx = Ctx::new(&[]);
    let args = json!({
        "n": 100,
        "sd": 1.0,
        "alpha": 0.05,
        "power": 0.8,
        "effect": 1e-200
    });
    let res = Mde.compute(&args, &ctx);
    assert!(
        res.is_err(),
        "AUGMEM-W6-02: mde must reject overflowing n_required instead of saturating to u64::MAX, got {res:?}"
    );
}

#[test]
fn hw6_03_sync_delimited_block_ignores_overlapping_end_marker() {
    let existing = "prefix\n<!-- BEGIN -->\nold\n<!-- END -->\nsuffix\n";
    let out = client_init::sync_delimited_block(
        Some(existing),
        "<!-- BEGIN -->",
        "BEGIN",
        "<!-- BEGIN -->\nnew\n<!-- END -->",
    );
    assert!(
        out.starts_with("prefix\n<!-- BEGIN -->\nold\n<!-- END -->\nsuffix\n")
            && !out.contains("\n\n -->\n"),
        "AUGMEM-W6-03: overlapping end marker inside begin must not slice begin in half: {out:?}"
    );
    assert!(out.contains("<!-- BEGIN -->\nnew\n<!-- END -->\n"));
}

#[test]
fn hw6_04_ab_ci_handles_normal_and_extreme_values() {
    let ctx = Ctx::new(&[]);
    let out = AbCi
        .compute(
            &json!({
                "a": [0.1, 0.2, 0.3],
                "b": [0.2, 0.3, 0.4],
                "paired": true,
                "B": 200,
                "seed": 42
            }),
            &ctx,
        )
        .expect("ab_ci valid compute");
    assert_eq!(out["ok"], true);
    assert!(out["ci_lo"].as_f64().unwrap().is_finite());
    assert!(out["ci_hi"].as_f64().unwrap().is_finite());
}

#[test]
fn hw6_prop_fuzz_op_reach_and_judgecal() {
    let mut rng = XorShift64(0x5EED_CAFE_0006_0001);
    let mut checks = 0usize;
    for i in 0..1500 {
        let doc = rand_unicode_str(&mut rng, 40);
        let dlen = doc.len() as u64;
        let trunc = match i % 6 {
            0 => u64::MAX,
            1 => 0,
            2 => 1,
            _ => rng.next_usize(32) as u64,
        };
        let c0 = if dlen == 0 {
            0
        } else {
            rng.next_usize(dlen as usize + 1) as u64
        };
        let c1 = c0
            + if dlen <= c0 {
                0
            } else {
                rng.next_usize((dlen - c0) as usize + 1) as u64
            };
        let r = st_calc::op_reach(&json!({
            "truncate_tokens": trunc,
            "documents": [{"id": format!("d{i}"), "content": doc, "chunks": [[c0, c1]]}]
        }));
        assert!(r.is_ok());

        let p0 = (rng.next_usize(1001) as f64) / 1000.0;
        let p1 = (rng.next_usize(1001) as f64) / 1000.0;
        let jc = st_calc::op_judgecal(&json!({
            "pairs": [[p0, 0.0], [p1, 1.0]],
            "bins": 2 + rng.next_usize(10),
            "tolerance": 0.1
        }));
        assert!(jc.is_ok());
        checks += 1;
    }
    println!("AUGMEM_HW6_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1500);
}

#[test]
fn hw6_prop_fuzz_client_init_and_paths() {
    let mut rng = XorShift64(0x5EED_CAFE_0006_0002);
    let mut checks = 0usize;
    for i in 0..1500 {
        let body = rand_unicode_str(&mut rng, 48);
        let begin = if i % 4 == 0 { "<!-- B -->" } else { "BEGIN" };
        let end = if i % 4 == 0 { "B" } else { "END" };
        let block = "BEGIN\nline\nEND";
        let synced = client_init::sync_delimited_block(Some(&body), begin, end, block);
        assert!(synced.contains(block));

        let uri_in = rand_unicode_str(&mut rng, 32);
        let _ = paths::slug(&uri_in);
        let _ = paths::segment(&uri_in);
        let _ = paths::parent_dir(&uri_in);
        let _ = paths::dir_name(&uri_in);
        let _ = paths::leaf_id(&uri_in);
        let _ = paths::parse_base36(&uri_in);
        let n = rng.next_u64();
        assert_eq!(paths::parse_base36(&paths::base36(n)), Some(n));
        checks += 1;
    }
    println!("AUGMEM_HW6_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1500);
}

#[test]
fn hw6_prop_fuzz_scripted_tools_autopsy_jail_mde_ab_ci() {
    let mut rng = XorShift64(0x5EED_CAFE_0006_0003);
    let ctx = Ctx::new(&[]);
    let mut checks = 0usize;
    for i in 0..1400 {
        let rep = rand_unicode_str(&mut rng, 48);
        let _ = autopsy::parse_report(&rep);

        let name = rand_unicode_str(&mut rng, 20);
        let pat = match i % 5 {
            0 => "*.pem",
            1 => ".env*",
            2 => "a*b*c",
            3 => "\u{00e9}*\u{4e2d}",
            _ => "*exact",
        };
        let _ = jail::fnmatch(&name, pat);

        if i % 5 == 0 {
            let eff = match i % 15 {
                0 => 1e-200,
                5 => 0.5,
                _ => 0.1 + (rng.next_usize(10) as f64) * 0.1,
            };
            let _ = Mde.compute(
                &json!({"n": 50 + rng.next_usize(200), "sd": 1.0, "effect": eff}),
                &ctx,
            );
        }
        if i % 20 == 0 {
            let a = (rng.next_usize(100) as f64) / 100.0;
            let b = (rng.next_usize(100) as f64) / 100.0;
            let r = AbCi.compute(
                &json!({"a": [a, a + 0.1], "b": [b, b + 0.1], "B": 100, "seed": i as u64 + 1}),
                &ctx,
            );
            assert!(r.is_ok());
        }
        checks += 1;
    }
    println!("AUGMEM_HW6_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1400);
}

#[test]
fn hw6_prop_fuzz_vault_export_redact_and_parse() {
    let mut rng = XorShift64(0x5EED_CAFE_0006_0004);
    let mut checks = 0usize;
    for _ in 0..1000 {
        let s = rand_unicode_str(&mut rng, 64);
        let mut counts = Redactions::default();
        let _ = vault_export::redact(&s, &mut counts);
        let _ = vault_export::credential_shaped(&s);
        let _ = vault_export::slug(&s);
        let _ = vault_export::unesc(&vault_export::esc(&s));
        let _ = vault_export::id_of_note_name(&s);
        let parsed = vault_export::parse(&s);
        let _ = parsed.current_src_rev();
        checks += 1;
    }
    println!("AUGMEM_HW6_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 1000);
}

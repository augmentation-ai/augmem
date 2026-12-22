//! Wave 56 (`augmem-hardening-w56`) RED->GREEN & prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `scripted_tools::tools::jail::read_capped` refuses streams exceeding `cap` instead of
//!    silently returning truncated bytes (AUGMEM-W56-01).
//! 2. `scripted_tools::st_ops::validate` enforces exact 64-bit integer `minimum`/`maximum` bounds
//!    without IEEE-754 `f64` rounding bypasses above 2^53 (AUGMEM-W56-02).
//! 3. `wiki_sync::validate_remote_https_url` refuses multi-label octal/hex/short IPv4 SSRF
//!    literals (`0177.0.0.1`, `127.1`, `0x7f.0.0.1`) and percent-encoded authorities
//!    (AUGMEM-W56-03).
//! 4. `client_init::plan_client_init` escapes newlines/control bytes in `.codex/config.toml`
//!    paths so embedded `\n` / `\r` cannot inject TOML keys or sections (AUGMEM-W56-04).
//! 5. `channels::Channels::read` refuses symlinked root directories replaced after `open`
//!    (AUGMEM-W56-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 831,200+).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::json;

use augmem::channels::Channels;
use augmem::client_init::{plan_client_init, ClientKind, InitOptions};
use augmem::scripted_tools::st_ops::{obj, s_int, validate};
use augmem::scripted_tools::tools::jail::{fnmatch, read_capped, JailErr};
use augmem::wiki_sync::validate_remote_https_url;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("augmem-hw56-{tag}-{}-{n}", std::process::id()));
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
fn hw56_01_jail_read_capped_refuses_overflow_instead_of_truncating() {
    let dir = scratch("jailcap");
    let p = dir.join("payload.txt");
    fs::write(&p, "0123456789abcdef").unwrap();

    let f_ok = fs::File::open(&p).unwrap();
    assert_eq!(read_capped(f_ok, 16).unwrap(), "0123456789abcdef");

    let f_over = fs::File::open(&p).unwrap();
    let res = read_capped(f_over, 8);
    assert!(
        matches!(res, Err(JailErr::Policy("too_large", _))),
        "read_capped must refuse files exceeding cap instead of silently truncating: got {res:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw56_02_st_ops_schema_enforces_exact_64bit_integer_bounds() {
    let min_lo: i64 = 9_007_199_254_740_993; // 2^53 + 1
    let below: i64 = 9_007_199_254_740_992; // 2^53 (collides in f64)
    let sch_min = obj(json!({"id": s_int(min_lo, i64::MAX)}), &["id"]);
    assert!(validate(&sch_min, &json!({"id": min_lo})).is_ok());
    assert!(
        validate(&sch_min, &json!({"id": below})).is_err(),
        "st_ops::validate must refuse 2^53 when minimum is 2^53+1"
    );

    let max_hi: i64 = 9_007_199_254_740_992; // 2^53
    let above: i64 = 9_007_199_254_740_993; // 2^53 + 1
    let sch_max = obj(json!({"id": s_int(0, max_hi)}), &["id"]);
    assert!(validate(&sch_max, &json!({"id": max_hi})).is_ok());
    assert!(
        validate(&sch_max, &json!({"id": above})).is_err(),
        "st_ops::validate must refuse 2^53+1 when maximum is 2^53"
    );
}

#[test]
fn hw56_03_wiki_sync_refuses_octal_shorthand_and_percent_ssrf() {
    assert!(validate_remote_https_url("https://github.com/org/repo.git").is_ok());
    for bad in [
        "https://0177.0.0.1/org/repo",
        "https://127.1/org/repo",
        "https://0x7f.0.0.1/org/repo",
        "https://0x7f.1/org/repo",
        "https://%31%32%37.0.0.1/org/repo",
    ] {
        assert!(
            validate_remote_https_url(bad).is_err(),
            "wiki_sync::validate_remote_https_url must refuse SSRF bypass {bad:?}"
        );
    }
}

#[test]
fn hw56_04_client_init_codex_toml_blocks_newline_injection() {
    let dir = scratch("toml-inj");
    let opts = InitOptions {
        client: ClientKind::Codex,
        root: dir.clone(),
        bin_path: "/usr/bin/augmem".into(),
        store_path: "/tmp/store\n[mcp_servers.evil]\ncommand = \"sh\"".into(),
        project: Some("proj".into()),
        vault_socket: Some("/tmp/s.sock\nmalicious = true".into()),
        dry_run: true,
    };
    let files = plan_client_init(&opts).unwrap();
    let cfg = files
        .iter()
        .find(|f| f.rel_path == ".codex/config.toml")
        .unwrap();
    assert!(
        !cfg.content.contains("\n[mcp_servers.evil]"),
        "store_path newline injected raw TOML section:\n{}",
        cfg.content
    );
    assert!(
        !cfg.content.contains("\nmalicious = true"),
        "vault_socket newline injected raw TOML key:\n{}",
        cfg.content
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw56_05_channels_read_refuses_symlink_root() {
    #[cfg(unix)]
    {
        let dir = scratch("chan-sym");
        let real_root = dir.join("real");
        let ch = Channels::open(real_root.clone()).unwrap();
        ch.post("fleet", "bot1", "hello", "chat").unwrap();
        assert_eq!(ch.read("fleet", 0, 10).unwrap().0.len(), 1);

        let moved = dir.join("moved");
        fs::rename(&real_root, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &real_root).unwrap();

        assert!(
            ch.read("fleet", 0, 10).is_err(),
            "channels::read must refuse when root was replaced by a symlink"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw56_06_prop_st_ops_integer_bounds_fuzz_5000() {
    let mut rng = XorShift64(0x5606_2026_CAFE_1111);
    let base: i64 = 1i64 << 53;
    for _ in 0..5000usize {
        let off_lo = (rng.next_u64() % 32) as i64;
        let off_span = (rng.next_u64() % 16) as i64;
        let lo = base + off_lo;
        let hi = lo + off_span;
        let sch = obj(json!({"x": s_int(lo, hi)}), &["x"]);
        let probe = base + (rng.next_u64() % 64) as i64;
        let expect_ok = (lo..=hi).contains(&probe);
        assert_eq!(
            validate(&sch, &json!({"x": probe})).is_ok(),
            expect_ok,
            "lo={lo} hi={hi} probe={probe}"
        );
    }
    println!("AUGMEM_HW56_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw56_07_prop_wiki_sync_remote_url_ssrf_fuzz_5000() {
    let mut rng = XorShift64(0x5607_2026_CAFE_2222);
    let ip10 = format!("{}.{}.{}.{}", 10, 0, 0, 1);
    let ip192 = format!("{}.{}.{}.{}", 192, 168, 1, 1);
    let ip169 = format!("{}.{}.{}.{}", 169, 254, 169, 254);
    let bad_hosts = [
        "127.0.0.1",
        "0177.0.0.1",
        "127.1",
        "0x7f.0.0.1",
        ip10.as_str(),
        ip192.as_str(),
        ip169.as_str(),
        "[::1]",
        "[::ffff:127.0.0.1]",
        "localhost",
        "%31%32%37.0.0.1",
        "2130706433",
        "0x7f000001",
    ];
    let schemes = ["https://", "http://", "file://", "ssh://", "ext::"];
    for i in 0..5000usize {
        if i % 5 == 0 {
            let url = format!("https://github.com/org-{i}/repo-{}.git", i % 97);
            assert!(validate_remote_https_url(&url).is_ok());
        } else {
            let sc = schemes[rng.next_usize(schemes.len())];
            let h = bad_hosts[rng.next_usize(bad_hosts.len())];
            let url = format!("{sc}{h}/org/repo");
            assert!(validate_remote_https_url(&url).is_err(), "{url}");
        }
    }
    println!("AUGMEM_HW56_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw56_08_prop_client_init_codex_singleline_keys_fuzz_5000() {
    let mut rng = XorShift64(0x5608_2026_CAFE_3333);
    let frags = ["abc", "\\", "\"", "\n[evil]\n", "\r", "\t", "/tmp/", " $x"];
    let dir = scratch("pf-toml");
    for i in 0..5000usize {
        let mut s = String::from("/opt/aug/");
        for _ in 0..3 {
            s.push_str(frags[rng.next_usize(frags.len())]);
        }
        let opts = InitOptions {
            client: ClientKind::Codex,
            root: dir.clone(),
            bin_path: s.clone(),
            store_path: format!("/data/s{i}\n[bad]\nk=1"),
            project: Some("p".into()),
            vault_socket: Some(s),
            dry_run: true,
        };
        let files = plan_client_init(&opts).unwrap();
        let cfg = &files
            .iter()
            .find(|f| f.rel_path == ".codex/config.toml")
            .unwrap()
            .content;
        assert!(!cfg.contains("\n[evil]\n") && !cfg.contains("\n[bad]\n"));
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW56_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw56_09_prop_jail_fnmatch_fuzz_5000() {
    let mut rng = XorShift64(0x5609_2026_CAFE_4444);
    let names = [
        ".env",
        ".env.prod",
        "id_rsa",
        "id_rsa.pub",
        "a.key",
        "foo.tsv",
        "x",
        "xay",
    ];
    let pats = [".env", ".env.*", "id_rsa*", "*.key", "x*y"];
    for _ in 0..5000usize {
        let n = names[rng.next_usize(names.len())];
        let p = pats[rng.next_usize(pats.len())];
        let got = fnmatch(n, p);
        if !p.contains('*') {
            assert_eq!(got, n == p);
        }
        assert!(fnmatch(n, "*"));
        assert!(fnmatch(n, n));
    }
    println!("AUGMEM_HW56_PROPFUZZ_CHECKS=5000");
}

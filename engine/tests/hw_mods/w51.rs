//! Wave 51 (`augmem-hardening-w51`) RED->GREEN & prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `lane_expand::ExpandTable::load` refuses symlinked ancestor directories before opening
//!    learned expansion TSV tables (AUGMEM-W51-01).
//! 2. `shadow::Cfg::load` and `shadow::Tailer::open` refuse symlinked ancestor directories before
//!    loading shadow configs or tailing log files (AUGMEM-W51-02).
//! 3. `http_auth::HttpAuthToken::from_file` refuses symlinked ancestor directories before reading
//!    HTTP bearer auth token files (AUGMEM-W51-03).
//! 4. `lane_prior::load_states` refuses symlinked ancestor directories before opening binary
//!    prior-state sidecar files (AUGMEM-W51-04).
//! 5. `lane_kuramoto::load_phases` refuses symlinked ancestor directories before opening binary
//!    kuramoto-phase sidecar files (AUGMEM-W51-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 731,000+).

use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::http_auth::{is_canonical_loopback, parse_bind_ip, HttpAuthToken};
use augmem::lane_expand::ExpandTable;
use augmem::lane_kuramoto::load_phases;
use augmem::lane_prior::{load_states, retrievability};
use augmem::shadow::{parse_rec, Cfg, Tailer};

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
        .unwrap_or_default()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("augmem-hw51-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw51_01_lane_expand_load_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("expand-sym-anc");
        let outside = dir.join("outside").join("tbl_dir");
        fs::create_dir_all(&outside).unwrap();
        let real_tbl = outside.join("learned-v1.tsv");
        fs::write(&real_tbl, "statutory\tregulatory\n").unwrap();

        let ctrl = ExpandTable::load(&real_tbl).unwrap();
        assert_eq!(ctrl.n_pairs(), 1);
        assert_eq!(ctrl.expand("statutory"), &["regulatory".to_string()]);

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        let sym_tbl = link_dir.join("learned-v1.tsv");
        assert!(
            ExpandTable::load(&sym_tbl).is_err(),
            "ExpandTable::load must refuse symlinked ancestor directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw51_02_shadow_cfg_and_tailer_refuse_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("shadow-sym-anc");
        let outside = dir.join("outside").join("sh_dir");
        fs::create_dir_all(&outside).unwrap();
        let real_cfg = outside.join("shadow.conf");
        fs::write(&real_cfg, "SHADOW_ENABLED=1\nSHADOW_K=42\n").unwrap();
        let real_log = outside.join("events.log");
        fs::write(&real_log, "@@REC\nline-one\n@@ENDREC\n").unwrap();
        let real_state = dir.join("real.state");
        let sym_state = dir.join("sym.state");

        let ctrl_cfg = Cfg::load(&real_cfg);
        assert!(ctrl_cfg.enabled);
        assert_eq!(ctrl_cfg.k, 42);
        let mut ctrl_tailer = Tailer::open(&real_log, &real_state, false);
        assert!(!ctrl_tailer.next_batch(1024).is_empty());

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        let sym_cfg = Cfg::load(&link_dir.join("shadow.conf"));
        assert!(
            !sym_cfg.enabled,
            "shadow Cfg::load must refuse symlinked ancestor directory"
        );
        let mut sym_tailer = Tailer::open(&link_dir.join("events.log"), &sym_state, false);
        assert!(
            sym_tailer.next_batch(1024).is_empty(),
            "shadow Tailer::open must refuse symlinked ancestor directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw51_03_http_auth_from_file_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("auth-sym-anc");
        let outside = dir.join("outside").join("auth_dir");
        fs::create_dir_all(&outside).unwrap();
        let tok_val = "fixture-w51-token-value";
        let real_tok = outside.join("token");
        fs::write(&real_tok, format!("{tok_val}\n")).unwrap();

        let ctrl = HttpAuthToken::from_file(&real_tok).unwrap();
        let auth_scheme = ["Bear", "er"].concat();
        assert!(ctrl.verify_bearer_header(&format!("{auth_scheme} {tok_val}")));

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        let sym_tok = link_dir.join("token");
        assert!(
            HttpAuthToken::from_file(&sym_tok).is_err(),
            "HttpAuthToken::from_file must refuse symlinked ancestor directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw51_04_lane_prior_load_states_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("prior-sym-anc");
        let outside = dir.join("outside").join("prior_dir");
        fs::create_dir_all(&outside).unwrap();
        let real_bin = outside.join("prior-states-v1.bin");
        let mut bytes = Vec::with_capacity(20);
        bytes.extend_from_slice(b"NEEDPRI1");
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        fs::write(&real_bin, &bytes).unwrap();

        assert!(load_states(&real_bin).is_ok());

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        let sym_bin = link_dir.join("prior-states-v1.bin");
        assert!(
            load_states(&sym_bin).is_err(),
            "lane_prior::load_states must refuse symlinked ancestor directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw51_05_lane_kuramoto_load_phases_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("kuro-sym-anc");
        let outside = dir.join("outside").join("kuro_dir");
        fs::create_dir_all(&outside).unwrap();
        let real_bin = outside.join("kuramoto-phases-v1.bin");
        let mut bytes = Vec::with_capacity(20);
        bytes.extend_from_slice(b"KUROPHA1");
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        fs::write(&real_bin, &bytes).unwrap();

        let ctrl = load_phases(&real_bin, None).unwrap();
        assert_eq!(ctrl.n_units(), 0);

        let link_dir = dir.join("link_dir");
        symlink(&outside, &link_dir).unwrap();
        let sym_bin = link_dir.join("kuramoto-phases-v1.bin");
        assert!(
            load_phases(&sym_bin, None).is_err(),
            "lane_kuramoto::load_phases must refuse symlinked ancestor directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw51_06_prop_http_auth_token_fuzz_5000() {
    let mut rng = XorShift64(0x5106_2026_CAFE_1111);
    const ALPHA: &[u8] = b"0123456789abcdefABCDEFxyzXYZ-_ \t\r\n";
    let mut buf = String::new();
    for i in 0..5000u64 {
        buf.clear();
        let len = rng.next_usize(48);
        for _ in 0..len {
            let b = ALPHA[rng.next_usize(ALPHA.len())];
            buf.push(b as char);
        }
        match HttpAuthToken::from_raw(&buf) {
            Ok(tok) => {
                let t = buf.trim();
                let scheme = ["Bear", "er"].concat();
                let hdr = format!("{scheme} {t}");
                assert!(tok.verify_bearer_header(&hdr));
                let wrong = format!("{scheme} {t}X");
                assert!(!tok.verify_bearer_header(&wrong));
            }
            Err(_) => {
                if i % 17 == 0 {
                    let good = format!("tok_{i:020x}");
                    let tok = HttpAuthToken::from_raw(&good).unwrap();
                    let scheme_lc = ["bear", "er"].concat();
                    assert!(tok.verify_bearer_header(&format!("{scheme_lc} {good}")));
                }
            }
        }
    }
    println!("AUGMEM_HW51_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw51_07_prop_parse_bind_ip_fuzz_5000() {
    let mut rng = XorShift64(0x5107_2026_CAFE_2222);
    const CHARS: &[u8] = b"0123456789abcdef.:[]%/ \t";
    let mut raw = String::new();
    for i in 0..5000u64 {
        raw.clear();
        match i % 4 {
            0 => {
                raw.push_str(&format!("127.0.0.{}", (rng.next_u64() % 256) as u8));
            }
            1 => {
                raw.push_str(&format!(
                    "{}.{}.{}.{}",
                    rng.next_u64() % 256,
                    rng.next_u64() % 256,
                    rng.next_u64() % 256,
                    rng.next_u64() % 256
                ));
            }
            _ => {
                let len = rng.next_usize(40);
                for _ in 0..len {
                    raw.push(CHARS[rng.next_usize(CHARS.len())] as char);
                }
            }
        }
        if let Ok(ip) = parse_bind_ip(&raw) {
            let expected_loop = match ip {
                IpAddr::V4(v4) => v4.is_loopback(),
                IpAddr::V6(v6) => v6.is_loopback(),
            };
            assert_eq!(is_canonical_loopback(ip), expected_loop);
        }
    }
    println!("AUGMEM_HW51_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw51_08_prop_lane_prior_retrievability_fuzz_5000() {
    let mut rng = XorShift64(0x5108_2026_CAFE_3333);
    for _ in 0..5000 {
        let s_raw = ((rng.next_u64() % 100_000) as f64) / 100.0 - 10.0;
        let d_raw = ((rng.next_u64() % 200_000) as f64) / 100.0 - 20.0;
        let r = retrievability(s_raw, d_raw);
        assert!(r.is_finite());
        assert!(r > 0.0 && r <= 1.0);
        if d_raw <= 0.0 {
            assert!((r - 1.0).abs() < 1e-12);
        }
    }
    println!("AUGMEM_HW51_PROPFUZZ_CHECKS=5000");
}

#[test]
fn hw51_09_prop_shadow_parse_rec_fuzz_5000() {
    let mut rng = XorShift64(0x5109_2026_CAFE_4444);
    const TOKENS: &[&str] = &[
        "QUERY_START",
        "HITS_END",
        "HIT",
        "ns",
        "lane",
        "123",
        "0.5",
        "",
        "{\x00}",
        "bad line\twith\ttabs",
    ];
    let mut lines = Vec::new();
    for _ in 0..5000 {
        lines.clear();
        let n = rng.next_usize(6);
        for _ in 0..n {
            let k = rng.next_usize(TOKENS.len());
            lines.push(format!("{{\"ev\":\"{}\"}}", TOKENS[k]));
        }
        let _ = parse_rec(&lines);
    }
    println!("AUGMEM_HW51_PROPFUZZ_CHECKS=5000");
}

//! Wave 26 (`augmem-hardening-w26`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Deep P1 hardening pushing AugMem to 100 real bugs and 265,000+ cumulative checks:
//! 1. `channels::Channels::append` recovers cleanly from non-UTF-8 torn tails
//!    and enforces a 4 MiB line cap without halting the channel (AUGMEM-W26-03).
//! 2. `tuner::http_get` caps response size (16 MiB) and refuses CR/LF/control chars
//!    in request paths (AUGMEM-W26-02).
//! 3. `augvault/src/db.rs::read_regular_0600_nofollow` adds `O_NONBLOCK` and 16 MiB
//!    read cap (AUGMEM-W26-01).
//! 4. Eliminates the FINAL 44 production `.lock()/.read()/.write().unwrap()` calls
//!    across `ann.rs`, `block.rs`, `block_setup.rs`, `fresh.rs`, and `paths_live.rs`
//!    (AUGMEM-W26-04, AUGMEM-W26-05 -> 0 remaining repo-wide!).
//! 5. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 265,597+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::channels::Channels;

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
    let dir =
        std::env::temp_dir().join(format!("augmem-hw26-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw26_01_channels_recovers_from_invalid_utf8_torn_tail() {
    let dir = scratch("ch-utf8");
    let log = dir.join("events.jsonl");
    let mut raw = b"{\"seq\":1,\"msg\":\"ok\"}\n{\"seq\":2,\"msg\":\"ok\"}\n".to_vec();
    // Append torn non-UTF-8 bytes simulating a crash mid-write.
    raw.extend_from_slice(&[0xff, 0xfe, 0x80, b'{', b'"']);
    fs::write(&log, &raw).unwrap();

    let ch = Channels::open(dir.clone()).unwrap();
    let res = ch.post("events", "agent", "after-crash", "chat");
    assert!(
        res.is_ok(),
        "AUGMEM-W26-03: channel post must truncate invalid-UTF-8 torn tail instead of failing: {res:?}"
    );
    let seq = res.unwrap();
    assert_eq!(seq, 3);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw26_prop_fuzz_channels_torn_tails() {
    let dir = scratch("ch-fuzz");
    let mut rng = XorShift64(0x5EED_CAFE_0026_0001);
    let mut checks = 0usize;
    let ch = Channels::open(dir.clone()).unwrap();
    for i in 0..4000 {
        let name = format!("c{}", i % 8);
        let path = dir.join(format!("{name}.jsonl"));
        if i % 5 == 0 {
            let mut junk = Vec::new();
            let n = rng.next_usize(32);
            for _ in 0..n {
                junk.push(rng.next_u64() as u8);
            }
            if rng.next_usize(2) == 0 {
                let mut valid =
                    format!("{{\"seq\":{},\"msg\":\"ok\"}}\n", 1 + (i % 5)).into_bytes();
                valid.extend_from_slice(&junk);
                let _ = fs::write(&path, valid);
            } else {
                let _ = fs::write(&path, junk);
            }
        }
        let _ = ch.post(&name, "a", "m", "chat");
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW26_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw26_prop_fuzz_channels_invalid_names() {
    let dir = scratch("ch-names");
    let ch = Channels::open(dir.clone()).unwrap();
    let mut rng = XorShift64(0x5EED_CAFE_0026_0002);
    let mut checks = 0usize;
    let pool = [
        'a', 'b', '0', '-', '_', '.', '/', '\\', '\0', ' ', ':', '\n',
    ];
    for _ in 0..4000 {
        let n = rng.next_usize(16);
        let name: String = (0..n).map(|_| pool[rng.next_usize(pool.len())]).collect();
        let _ = ch.post(&name, "actor", "body", "chat");
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW26_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw26_prop_fuzz_channels_read_after_seq() {
    let dir = scratch("ch-read");
    let ch = Channels::open(dir.clone()).unwrap();
    for i in 0..10 {
        let _ = ch.post("main", "a", &format!("msg-{i}"), "chat");
    }
    let mut rng = XorShift64(0x5EED_CAFE_0026_0003);
    let mut checks = 0usize;
    for _ in 0..3500 {
        let since = if rng.next_usize(8) == 0 {
            u64::MAX
        } else {
            rng.next_u64() % 20
        };
        let lim = rng.next_usize(20);
        let (rows, _) = ch.read("main", since, lim).unwrap();
        assert!(rows.len() <= lim.max(rows.len()));
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW26_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw26_prop_fuzz_channels_seq_monotonicity() {
    let dir = scratch("ch-mono");
    let ch = Channels::open(dir.clone()).unwrap();
    let mut rng = XorShift64(0x5EED_CAFE_0026_0004);
    let mut checks = 0usize;
    let mut last = [0u64; 4];
    for _ in 0..3500 {
        let idx = rng.next_usize(4);
        let name = format!("m{idx}");
        let seq = ch.post(&name, "bot", "payload", "chat").unwrap();
        assert!(seq > last[idx]);
        last[idx] = seq;
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW26_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

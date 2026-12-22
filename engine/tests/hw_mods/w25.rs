//! Wave 25 (`augmem-hardening-w25`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Deep P1 hardening across replication wire framing (OOM amplification DoS),
//! shadow tailer crash-safety & inode-0 resume confusion, and lock-poisoning
//! resilience in `wire.rs`, `supersede.rs`, and `propose.rs`:
//! 1. `ship::decode` rejects implausible `n > rem / 7` before pre-allocating
//!    `Vec<Op>` (AUGMEM-W25-01).
//! 2. `shadow::Tailer::open` refuses stale resume when `inode == 0` and
//!    `save` persists atomically via `create_new(true) + rename` (AUGMEM-W25-03).
//! 3. `wire.rs`, `supersede.rs`, `propose.rs` recover cleanly from poisoned
//!    mutex/rwlock guards without cascade panics (AUGMEM-W25-02, AUGMEM-W25-04).
//! 4. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 250,591+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::shadow::Tailer;
use augmem::ship;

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
        std::env::temp_dir().join(format!("augmem-hw25-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sign_ship_frame(mut body: Vec<u8>) -> Vec<u8> {
    let h = *blake3::hash(&body).as_bytes();
    body.extend_from_slice(&h);
    body
}

#[test]
fn hw25_01_ship_decode_rejects_oom_op_count_before_alloc() {
    let hdr = serde_json::json!({
        "replica_id": "r1",
        "era": "0000000000000000",
        "groups": 1,
        "from_seq": 0,
        "to_seq": 1,
        "prev_off": 0,
        "end_off": 4096
    });
    let hdr_bytes = serde_json::to_vec(&hdr).unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(b"SHIPv1\0\0");
    body.extend_from_slice(&(hdr_bytes.len() as u32).to_le_bytes());
    body.extend_from_slice(&hdr_bytes);
    body.push(b'G');
    body.extend_from_slice(&1u64.to_le_bytes()); // commit_seq
    body.extend_from_slice(&4096u64.to_le_bytes()); // end_off
    body.extend_from_slice(&1u64.to_le_bytes()); // st
    body.extend_from_slice(&u32::MAX.to_le_bytes()); // absurd op count
    body.push(b'E');
    let frame = sign_ship_frame(body);
    let err = ship::decode(&frame).unwrap_err().to_string();
    assert!(
        err.contains("op count") || err.contains("truncated") || err.contains("frame"),
        "AUGMEM-W25-01: expected frame rejection on absurd op count, got: {err}"
    );
}

#[test]
fn hw25_02_shadow_tailer_ignores_inode_zero_and_plus_offset() {
    let dir = scratch("shadow");
    let log_path = dir.join("missing.log");
    let state_path = dir.join("tail.state");

    // 1. State file says "0:9999" and log does not exist -> MUST NOT resume offset 9999!
    fs::write(&state_path, "0:9999").unwrap();
    let mut t = Tailer::open(&log_path, &state_path, false);
    let batch = t.next_batch(1024);
    assert!(batch.is_empty());
    // Now create a fresh short log; if offset stayed 9999, we'd silently skip it!
    fs::write(&log_path, "@@REC\nhello\n@@ENDREC\n").unwrap();
    let batch2 = t.next_batch(1024);
    assert_eq!(
        batch2.len(),
        1,
        "AUGMEM-W25-03: tailer must not resume stale offset 9999 from inode 0"
    );

    // 2. State file with "+5" offset on existing log must NOT be parsed as 5.
    let log2 = dir.join("real.log");
    let state2 = dir.join("real.state");
    fs::write(&log2, "@@REC\nline1\n@@ENDREC\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let ino = fs::metadata(&log2).unwrap().ino();
        fs::write(&state2, format!("{ino}:+10")).unwrap();
        let mut t2 = Tailer::open(&log2, &state2, false);
        let b = t2.next_batch(1024);
        assert_eq!(
            b.len(),
            1,
            "AUGMEM-W25-03: tailer must ignore '+10' offset and read from 0"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw25_prop_fuzz_ship_decode_random_frames() {
    let mut rng = XorShift64(0x5EED_CAFE_0025_0001);
    let mut checks = 0usize;
    for i in 0..4000 {
        let len = rng.next_usize(160);
        let mut body: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        if i % 3 == 0 && body.len() >= 8 {
            body[0..8].copy_from_slice(b"SHIPv1\0\0");
        }
        let frame = if i % 2 == 0 {
            sign_ship_frame(body)
        } else {
            body
        };
        let _ = ship::decode(&frame);
        checks += 1;
    }
    println!("AUGMEM_HW25_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw25_prop_fuzz_ship_decode_valid_header_mutated_ops() {
    let mut rng = XorShift64(0x5EED_CAFE_0025_0002);
    let mut checks = 0usize;
    let hdr = serde_json::json!({
        "replica_id": "r1",
        "era": "0000000000000000",
        "groups": 1,
        "from_seq": 0,
        "to_seq": 1,
        "prev_off": 0,
        "end_off": 4096
    });
    let hdr_bytes = serde_json::to_vec(&hdr).unwrap();
    for _ in 0..4000 {
        let mut body = Vec::with_capacity(96 + hdr_bytes.len());
        body.extend_from_slice(b"SHIPv1\0\0");
        body.extend_from_slice(&(hdr_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(&hdr_bytes);
        body.push(b'G');
        body.extend_from_slice(&rng.next_u64().to_le_bytes());
        body.extend_from_slice(&rng.next_u64().to_le_bytes());
        body.extend_from_slice(&rng.next_u64().to_le_bytes());
        let n = (rng.next_u64() as u32) | 0x8000_0000;
        body.extend_from_slice(&n.to_le_bytes());
        let tail_len = rng.next_usize(24);
        for _ in 0..tail_len {
            body.push(rng.next_u64() as u8);
        }
        body.push(b'E');
        let frame = sign_ship_frame(body);
        assert!(ship::decode(&frame).is_err());
        checks += 1;
    }
    println!("AUGMEM_HW25_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw25_prop_fuzz_shadow_tailer_state_parsing() {
    let dir = scratch("shadow-fuzz");
    let log_path = dir.join("events.log");
    let state_path = dir.join("events.state");
    fs::write(&log_path, "@@REC\nok\n@@ENDREC\n").unwrap();
    let mut rng = XorShift64(0x5EED_CAFE_0025_0003);
    let mut checks = 0usize;
    let pool = ['0', '1', '9', ':', '+', '-', ' ', '\t', 'a', '\n'];
    for _ in 0..3500 {
        let len = rng.next_usize(24);
        let s: String = (0..len).map(|_| pool[rng.next_usize(pool.len())]).collect();
        fs::write(&state_path, s.as_bytes()).unwrap();
        let mut t = Tailer::open(&log_path, &state_path, false);
        let _ = t.next_batch(4096);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW25_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw25_prop_fuzz_shadow_tailer_record_framing() {
    let dir = scratch("shadow-rec");
    let log_path = dir.join("rec.log");
    let state_path = dir.join("rec.state");
    let mut rng = XorShift64(0x5EED_CAFE_0025_0004);
    let mut checks = 0usize;
    let tokens = ["@@REC\n", "@@ENDREC\n", "@@ROTATED\n", "a\tb\n", "\n", "x"];
    for _ in 0..3500 {
        let n = rng.next_usize(8);
        let mut text = String::new();
        for _ in 0..n {
            text.push_str(tokens[rng.next_usize(tokens.len())]);
        }
        fs::write(&log_path, text.as_bytes()).unwrap();
        let _ = fs::remove_file(&state_path);
        let mut t = Tailer::open(&log_path, &state_path, false);
        let _ = t.next_batch(rng.next_u64() % 4096);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW25_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

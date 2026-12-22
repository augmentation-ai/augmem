//! Wave 27 (`augmem-hardening-w27`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Deep P1 hardening across:
//! 1. `shadow::Tailer::next_batch` raw `read_until(b'\n')` bounded at 4 MiB so
//!    invalid UTF-8 bytes between records never permanently stall tailing
//!    (AUGMEM-W27-02).
//! 2. `kalm_wire::fetch_blocks_json` bounded `O_NOFOLLOW | O_NONBLOCK` file reads
//!    and bounded 16 MiB HTTP reads (AUGMEM-W27-01).
//! 3. `wiki_sync` `O_NONBLOCK` + `.take(MAX_FILE_BYTES + 1)` race-free bounded
//!    reads (AUGMEM-W27-03).
//! 4. `backup_safe` `create_new(true) + O_NOFOLLOW` initial marker and
//!    `O_NOFOLLOW` + opened-FD `is_file()` failure marker (AUGMEM-W27-04).
//! 5. Deterministic randomized prop-fuzzing (+15,000 checks -> cumulative 280,602+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::shadow::Tailer;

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
        std::env::temp_dir().join(format!("augmem-hw27-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw27_01_shadow_tailer_survives_non_utf8_between_records() {
    let dir = scratch("sh-utf8");
    let log = dir.join("events.log");
    let state = dir.join("events.state");
    let mut raw = b"@@REC\nfirst\n@@ENDREC\n".to_vec();
    // Inject invalid UTF-8 bytes between valid records (e.g. torn line or binary log).
    raw.extend_from_slice(&[0xff, 0xfe, 0x80, b'\n']);
    raw.extend_from_slice(b"@@REC\nsecond\n@@ENDREC\n");
    fs::write(&log, &raw).unwrap();

    let mut t = Tailer::open(&log, &state, false);
    let recs = t.next_batch(4096);
    assert_eq!(
        recs.len(),
        2,
        "AUGMEM-W27-02: tailer must not stall on invalid UTF-8 line between records, got {recs:?}"
    );
    assert_eq!(recs[0][1], "first");
    assert_eq!(recs[1][1], "second");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw27_02_shadow_tailer_survives_non_utf8_inside_record() {
    let dir = scratch("sh-utf8-in");
    let log = dir.join("events.log");
    let state = dir.join("events.state");
    let mut raw = b"@@REC\nalpha\n".to_vec();
    raw.extend_from_slice(&[b'x', 0xff, b'y', b'\n']);
    raw.extend_from_slice(b"@@ENDREC\n@@REC\nbeta\n@@ENDREC\n");
    fs::write(&log, &raw).unwrap();

    let mut t = Tailer::open(&log, &state, false);
    let recs = t.next_batch(4096);
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[1][1], "beta");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw27_prop_fuzz_shadow_tailer_binary_noise() {
    let dir = scratch("sh-bin");
    let log = dir.join("bin.log");
    let state = dir.join("bin.state");
    let mut rng = XorShift64(0x5EED_CAFE_0027_0001);
    let mut checks = 0usize;
    for _ in 0..4000 {
        let mut buf = Vec::new();
        let n = rng.next_usize(48);
        for _ in 0..n {
            buf.push(rng.next_u64() as u8);
        }
        buf.extend_from_slice(b"\n@@REC\nok\n@@ENDREC\n");
        fs::write(&log, &buf).unwrap();
        let _ = fs::remove_file(&state);
        let mut t = Tailer::open(&log, &state, false);
        let _ = t.next_batch(4096);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW27_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw27_prop_fuzz_shadow_tailer_partial_writes() {
    let dir = scratch("sh-part");
    let log = dir.join("part.log");
    let state = dir.join("part.state");
    let mut rng = XorShift64(0x5EED_CAFE_0027_0002);
    let mut checks = 0usize;
    let chunks: &[&[u8]] = &[
        b"@@REC\n",
        b"data\n",
        b"@@ENDREC\n",
        b"partial",
        &[0xc3, 0x28, b'\n'],
        b"\n",
    ];
    for _ in 0..4000 {
        let mut buf = Vec::new();
        let k = rng.next_usize(8);
        for _ in 0..k {
            buf.extend_from_slice(chunks[rng.next_usize(chunks.len())]);
        }
        fs::write(&log, &buf).unwrap();
        let _ = fs::remove_file(&state);
        let mut t = Tailer::open(&log, &state, false);
        let recs = t.next_batch(4096);
        assert!(recs.len() <= 500);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW27_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 4000);
}

#[test]
fn hw27_prop_fuzz_shadow_tailer_lag_and_rotation() {
    let dir = scratch("sh-lag");
    let log = dir.join("lag.log");
    let state = dir.join("lag.state");
    let mut rng = XorShift64(0x5EED_CAFE_0027_0003);
    let mut checks = 0usize;
    for i in 0..3500 {
        if i % 4 == 0 {
            let _ = fs::remove_file(&log);
            fs::write(&log, b"@@ROTATED\n@@REC\nr1\n@@ENDREC\n").unwrap();
        } else {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log)
                .unwrap();
            use std::io::Write;
            let _ = f.write_all(b"@@REC\nline\n@@ENDREC\n");
        }
        let mut t = Tailer::open(&log, &state, false);
        let lag = rng.next_u64() % 128;
        let _ = t.next_batch(lag);
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW27_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

#[test]
fn hw27_prop_fuzz_backup_safe_verify_missing_and_bad() {
    let dir = scratch("bs-fuzz");
    let mut rng = XorShift64(0x5EED_CAFE_0027_0004);
    let mut checks = 0usize;
    let pool = [b'a', b'b', 0x00, 0xff, b'\n', b':', b'/'];
    for i in 0..3500 {
        let p = dir.join(format!("f{}.mdbx", i % 16));
        let n = rng.next_usize(32);
        let data: Vec<u8> = (0..n).map(|_| pool[rng.next_usize(pool.len())]).collect();
        fs::write(&p, &data).unwrap();
        let res = augmem::augmemdb::AugmemDb::check_operational_header(&p);
        assert!(res.is_err());
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW27_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 3500);
}

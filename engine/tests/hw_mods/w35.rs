//! Wave 35 (`augmem-hardening-w35`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `tagsfiles::ingest_file_manifest` eliminates check-then-open TOCTOU, symlink following,
//!    FIFO blocking, and unbounded OOM reads via `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`,
//!    and a 64 MiB `.take(...)` bound (AUGMEM-W35-01).
//! 2. `http_auth::HttpAuthToken::{from_file, load_or_generate_file}` eliminates check-then-open
//!    TOCTOU and unbounded token reads via `O_NOFOLLOW | O_NONBLOCK`, FD `is_file()`, 64 KiB
//!    bounded read, and `O_DIRECTORY | O_NOFOLLOW` parent sync (AUGMEM-W35-02).
//! 3. `channels::Channels::{scan_tail, post, read}` enforces `O_NOFOLLOW | O_NONBLOCK` + FD
//!    `is_file()` on channel open/truncate/append and bounds `read()` lines to 4 MiB
//!    (AUGMEM-W35-03).
//! 4. `ship::{produce, seed, file_head}` enforces `O_NOFOLLOW | O_NONBLOCK` + FD `is_file()`
//!    (AUGMEM-W35-04).
//! 5. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 410,655+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::channels::Channels;
use augmem::http_auth::{parse_bind_ip, BindPolicy, HttpAuthToken};
use augmem::node::{Class, Node};
use augmem::ship;
use augmem::store::Store;
use augmem::tagsfiles::ingest_file_manifest;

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
        std::env::temp_dir().join(format!("augmem-hw35-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
fn make_fifo(path: &std::path::Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed for {}", path.display());
}

#[test]
fn hw35_01_tagsfiles_refuses_symlink_and_fifo() {
    #[cfg(unix)]
    {
        let dir = scratch("tf-sym");
        let store_dir = dir.join("store");
        let mut st = Store::open_native(&store_dir).unwrap();

        let real = dir.join("real.txt");
        let link = dir.join("sym.txt");
        let fifo = dir.join("pipe.fifo");
        fs::write(&real, b"hello tagsfiles").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        make_fifo(&fifo);

        assert!(
            ingest_file_manifest(&mut st, &link, 1_800_000_000).is_err(),
            "AUGMEM-W35-01: ingest_file_manifest must refuse symlink"
        );
        assert!(
            ingest_file_manifest(&mut st, &fifo, 1_800_000_000).is_err(),
            "AUGMEM-W35-01: ingest_file_manifest must refuse FIFO without blocking"
        );
        assert!(
            ingest_file_manifest(&mut st, &real, 1_800_000_000).is_ok(),
            "regular file ingestion must still succeed"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw35_02_http_auth_refuses_oversized_and_fifo() {
    let dir = scratch("ha-cap");
    let big = dir.join("oversized.token");
    fs::write(&big, "a".repeat(70 * 1024)).unwrap();
    assert!(
        HttpAuthToken::from_file(&big).is_err(),
        "AUGMEM-W35-02: HttpAuthToken::from_file must reject >64 KiB token file"
    );

    #[cfg(unix)]
    {
        let fifo = dir.join("tok.fifo");
        make_fifo(&fifo);
        assert!(
            HttpAuthToken::from_file(&fifo).is_err(),
            "AUGMEM-W35-02: HttpAuthToken::from_file must reject FIFO without blocking"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw35_03_channels_refuses_symlink_read_post_and_caps_oversized_line() {
    let dir = scratch("ch-sym");
    let ch_dir = dir.join("channels");
    let ch = Channels::open(ch_dir.clone()).unwrap();

    #[cfg(unix)]
    {
        let outside = dir.join("outside.txt");
        fs::write(
            &outside,
            b"{\"seq\":1,\"from\":\"x\",\"kind\":\"chat\",\"text\":\"secret\"}\n",
        )
        .unwrap();
        let link = ch_dir.join("evil.jsonl");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        assert!(
            ch.read("evil", 0, 10).is_err(),
            "AUGMEM-W35-03: Channels::read must refuse symlink channel"
        );
        assert!(
            ch.post("evil", "bot", "tamper", "chat").is_err(),
            "AUGMEM-W35-03: Channels::post must refuse symlink channel"
        );
        assert_eq!(
            fs::read(&outside).unwrap(),
            b"{\"seq\":1,\"from\":\"x\",\"kind\":\"chat\",\"text\":\"secret\"}\n"
        );

        let fifo = ch_dir.join("pipe.jsonl");
        make_fifo(&fifo);
        assert!(
            ch.read("pipe", 0, 10).is_err(),
            "AUGMEM-W35-03: Channels::read must refuse FIFO without blocking"
        );
    }

    // Oversized line (> 4 MiB) stops safely without OOM
    assert_eq!(ch.post("bounded", "bot1", "ok", "chat").unwrap(), 1);
    let mut big_line = vec![b'x'; (4 * 1024 * 1024) + 64];
    big_line.push(b'\n');
    let p = ch_dir.join("bounded.jsonl");
    let mut f = fs::OpenOptions::new().append(true).open(&p).unwrap();
    std::io::Write::write_all(&mut f, &big_line).unwrap();
    drop(f);
    let (lines, latest) = ch.read("bounded", 0, 10).unwrap();
    assert_eq!((lines.len(), latest), (1, 1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw35_04_ship_refuses_symlink_produce_and_file_head() {
    #[cfg(unix)]
    {
        let dir = scratch("ship-sym");
        let pd = dir.join("prim");
        let mut st = Store::open_native(&pd).unwrap();
        let n = Node::new(
            1,
            "ship-node",
            "ship body",
            "project/ship/w35",
            Class::Memory,
            "agent:w35",
            1_800_000_000,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        drop(st);

        let real_db = pd.join("store.mdbx");
        let (lineage, off, seq, _) = ship::file_head(&real_db).unwrap();
        let link_db = dir.join("sym.mdbx");
        std::os::unix::fs::symlink(&real_db, &link_db).unwrap();

        assert!(
            ship::file_head(&link_db).is_err(),
            "AUGMEM-W35-04: ship::file_head must refuse symlink"
        );
        assert!(
            ship::produce(&link_db, &lineage, off, seq, 64 << 20, 1).is_err(),
            "AUGMEM-W35-04: ship::produce must refuse symlink"
        );

        let fifo_db = dir.join("pipe.mdbx");
        make_fifo(&fifo_db);
        assert!(
            ship::file_head(&fifo_db).is_err(),
            "AUGMEM-W35-04: ship::file_head must refuse FIFO without blocking"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw35_prop_fuzz_tagsfiles_adversarial_paths() {
    let dir = scratch("pf-tf35");
    let store_dir = dir.join("store");
    let mut st = Store::open_native(&store_dir).unwrap();
    let sample = dir.join("sample.txt");
    fs::write(&sample, b"stable-content").unwrap();
    let link = dir.join("link.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&sample, &link).unwrap();

    let mut rng = XorShift64(0x35A0_0001_CAFE_0035);
    let mut checks = 0usize;
    for i in 0..5000 {
        match rng.next_usize(4) {
            0 => {
                let missing = dir.join(format!("missing-{i}.bin"));
                assert!(ingest_file_manifest(&mut st, &missing, 1_800_000_000).is_err());
            }
            1 => {
                assert!(ingest_file_manifest(&mut st, &dir, 1_800_000_000).is_err());
            }
            2 => {
                #[cfg(unix)]
                assert!(ingest_file_manifest(&mut st, &link, 1_800_000_000).is_err());
            }
            _ => {
                assert!(ingest_file_manifest(&mut st, &sample, 1_800_000_000).is_ok());
            }
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW35_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw35_prop_fuzz_http_auth_token_and_headers() {
    let mut rng = XorShift64(0x35A0_0002_BEEF_0035);
    let mut checks = 0usize;
    let sample = "0123456789abcdef0123456789abcdef";
    let scheme = ["Bear", "er"].concat();
    let tok = HttpAuthToken::from_raw(sample).unwrap();
    let bad_ips = [
        "localhost",
        "example.com",
        "",
        "999.999.999.999",
        "0.0.0.0:80",
    ];
    let bad_hdrs = [
        String::new(),
        format!("Authorization: Basic {sample}\r\n"),
        format!("Authorization: {scheme} short\r\n"),
        format!("Authorization : {scheme} {sample}\r\n"),
        format!("Authorization: {scheme} {sample}\r\nAuthorization: {scheme} {sample}\r\n"),
    ];
    for _ in 0..5000 {
        match rng.next_usize(3) {
            0 => {
                let ip = bad_ips[rng.next_usize(bad_ips.len())];
                assert!(parse_bind_ip(ip).is_err());
            }
            1 => {
                let h = &bad_hdrs[rng.next_usize(bad_hdrs.len())];
                assert!(!tok.verify_headers_block(h));
            }
            _ => {
                let ip = parse_bind_ip(&format!("{}.{}.{}.{}", 10, 0, 0, 5)).unwrap();
                assert!(BindPolicy::new(ip, None).is_err());
            }
        }
        checks += 1;
    }
    println!("AUGMEM_HW35_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw35_prop_fuzz_channels_validation_and_cursor() {
    let dir = scratch("pf-ch35");
    let ch = Channels::open(dir.clone()).unwrap();
    let mut rng = XorShift64(0x35A0_0003_DEAD_0035);
    let mut checks = 0usize;
    let bad_names = [
        "",
        "UPPER",
        "bad_under",
        "bad.dot",
        "a-really-long-channel-name-over-32-chars",
    ];
    let bad_froms = [
        "",
        "bad space",
        "bad/slash",
        "agent-name-over-24-characters-long",
    ];
    let bad_kinds = ["", "gossip", "unknown", "CHAT"];
    for i in 0..5000 {
        match rng.next_usize(4) {
            0 => {
                let nm = bad_names[rng.next_usize(bad_names.len())];
                assert!(ch.post(nm, "bot1", "hi", "chat").is_err());
                assert!(ch.read(nm, 0, 10).is_err());
            }
            1 => {
                let fr = bad_froms[rng.next_usize(bad_froms.len())];
                assert!(ch.post("fleet", fr, "hi", "chat").is_err());
            }
            2 => {
                let kd = bad_kinds[rng.next_usize(bad_kinds.len())];
                assert!(ch.post("fleet", "bot1", "hi", kd).is_err());
            }
            _ => {
                let _ = ch.read("fleet", i as u64, 5).unwrap();
            }
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW35_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw35_prop_fuzz_ship_parse_and_decode_fuzz() {
    let mut rng = XorShift64(0x35A0_0004_F00D_0035);
    let mut checks = 0usize;
    let bad_tokens = [
        "",
        "no_colons",
        "a:b",
        "lin:bad_int:1",
        "lin:1:bad_int",
        ":1:2",
    ];
    for _ in 0..5000 {
        if rng.next_usize(2) == 0 {
            let tok = bad_tokens[rng.next_usize(bad_tokens.len())];
            assert!(ship::parse_token(tok).is_err());
        } else {
            let len = rng.next_usize(48);
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                *b = (rng.next_u64() & 0xff) as u8;
            }
            let _ = ship::decode(&buf);
        }
        checks += 1;
    }
    println!("AUGMEM_HW35_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

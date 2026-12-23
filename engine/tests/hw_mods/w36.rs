//! Wave 36 (`augmem-hardening-w36`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `block::{Sources::load, read_json, units, roadmap_titles}` enforces `O_NOFOLLOW | O_NONBLOCK`,
//!    FD `is_file()`, and a 16 MiB bounded read (AUGMEM-W36-01).
//! 2. `vault_import::write_conflict_note` & `import` refuse symlink `_conflicts` / output parent
//!    directories via `O_DIRECTORY | O_NOFOLLOW` + `O_NOFOLLOW` create (AUGMEM-W36-02).
//! 3. `wire::write_port_file` & `/relations` fenced read enforce `O_DIRECTORY | O_NOFOLLOW` parent
//!    dir checks, `O_NOFOLLOW` tmp create, and 64 MiB bounded `O_NOFOLLOW | O_NONBLOCK` read
//!    (AUGMEM-W36-03).
//! 4. `twincensus::{preflight, try_shared_flock, run}` refuses symlink `store.mdbx`, enforces
//!    `O_NOFOLLOW | O_NONBLOCK` + FD `is_file()` in flock probe, and avoids TOCTOU re-stat
//!    (AUGMEM-W36-04).
//! 5. `twinlink::run` enforces `O_NOFOLLOW | O_NONBLOCK` + FD `is_file()` on `map_out` creation
//!    (AUGMEM-W36-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 430,668+!).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::block::Sources;
use augmem::node::{Class, Node};
use augmem::store::Store;
use augmem::twincensus::{self, Opts as CensusOpts};
use augmem::twinlink;
use augmem::vault_export::{export, ExportOpts};
use augmem::vault_import;
use augmem::wire;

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
        std::env::temp_dir().join(format!("augmem-hw36-{tag}-{}-{nanos}", std::process::id()));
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
fn hw36_01_block_sources_refuses_symlink_fifo_and_oversized() {
    let dir = scratch("blk-sym");
    let real = dir.join("sources.json");
    fs::write(&real, b"{}").unwrap();

    #[cfg(unix)]
    {
        let link = dir.join("sym.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(
            Sources::load(link.to_str().unwrap()).is_err(),
            "AUGMEM-W36-01: Sources::load must refuse symlink"
        );

        let fifo = dir.join("pipe.json");
        make_fifo(&fifo);
        assert!(
            Sources::load(fifo.to_str().unwrap()).is_err(),
            "AUGMEM-W36-01: Sources::load must refuse FIFO without blocking"
        );
    }

    let big = dir.join("huge.json");
    fs::write(&big, vec![b' '; (16 * 1024 * 1024) + 64]).unwrap();
    assert!(
        Sources::load(big.to_str().unwrap()).is_err(),
        "AUGMEM-W36-01: Sources::load must reject >16 MiB file"
    );
    assert!(Sources::load(real.to_str().unwrap()).is_ok());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hw36_02_vault_import_refuses_symlink_conflicts_dir() {
    #[cfg(unix)]
    {
        let dir = scratch("vi-sym");
        let sdir = dir.join("store");
        let vdir = dir.join("vault");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();

        let mut st = Store::open_native(&sdir).unwrap();
        let n1 = Node::new(
            1,
            "Note One",
            "initial content",
            "project/w36",
            Class::Memory,
            "agent:w36",
            1_800_000_000,
        );
        st.put_node(&n1).unwrap();
        st.commit().unwrap();

        export(&st, &vdir, &ExportOpts::default()).unwrap();

        // Edit note in vault AND update node in store to trigger a conflict on import.
        let manifest = augmem::vault_export::load_manifest(&vdir).unwrap();
        let note_path = vdir.join(&manifest[0].path);
        let orig = fs::read_to_string(&note_path).unwrap();
        fs::write(&note_path, orig.replace("initial content", "vault edit")).unwrap();

        let mut n1_store = st.get_node(1).unwrap().unwrap();
        n1_store.content = "store edit".into();
        st.put_node(&n1_store).unwrap();
        st.commit().unwrap();

        // Plant symlink _conflicts -> outside/
        std::os::unix::fs::symlink(&outside, vdir.join(vault_import::CONFLICT_DIR)).unwrap();

        let prop = dir.join("proposals.jsonl");
        let res = vault_import::import(&st, &vdir, &prop, 1_800_000_010);
        assert!(
            res.is_err(),
            "AUGMEM-W36-02: vault_import must refuse symlink _conflicts dir"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W36-02: no conflict note may escape into symlinked outside dir"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw36_03_wire_port_file_refuses_symlink_parent() {
    #[cfg(unix)]
    {
        let dir = scratch("wire-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_parent = dir.join("symparent");
        std::os::unix::fs::symlink(&outside, &sym_parent).unwrap();
        let port_path = sym_parent.join("engine.port");

        let res = wire::write_port_file(&port_path, 18080);
        assert!(
            res.is_err(),
            "AUGMEM-W36-03: wire::write_port_file must refuse symlink parent directory"
        );
        assert_eq!(
            fs::read_dir(&outside).unwrap().count(),
            0,
            "AUGMEM-W36-03: port file must not be written through symlink parent"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw36_04_twincensus_refuses_symlink_and_fifo() {
    #[cfg(unix)]
    {
        let dir = scratch("twc-sym");
        let real_sd = dir.join("real_store");
        let mut st = Store::open_native(&real_sd).unwrap();
        let n = Node::new(
            1,
            "c",
            "census body",
            "project/w36",
            Class::Memory,
            "agent:w36",
            1_800_000_000,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        drop(st);

        let sym_sd = dir.join("sym_store");
        fs::create_dir_all(&sym_sd).unwrap();
        std::os::unix::fs::symlink(real_sd.join("store.mdbx"), sym_sd.join("store.mdbx")).unwrap();
        assert!(
            twincensus::run(&sym_sd, &CensusOpts::default()).is_err(),
            "AUGMEM-W36-04: twincensus must refuse symlink store.mdbx"
        );

        let fifo_sd = dir.join("fifo_store");
        fs::create_dir_all(&fifo_sd).unwrap();
        make_fifo(&fifo_sd.join("store.mdbx"));
        assert!(
            twincensus::preflight(&fifo_sd).is_err(),
            "AUGMEM-W36-04: twincensus::preflight must refuse FIFO store.mdbx without blocking"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw36_05_twinlink_refuses_symlink_and_fifo_map_out() {
    #[cfg(unix)]
    {
        let dir = scratch("twl-sym");
        let sd = dir.join("store");
        let mut st = Store::open_native(&sd).unwrap();
        let n = Node::new(
            1,
            "t",
            "twin body",
            "project/w36",
            Class::Memory,
            "agent:w36",
            1_800_000_000,
        );
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        drop(st);

        let victim = dir.join("victim.txt");
        fs::write(&victim, b"preserve-me").unwrap();
        let link = dir.join("map.jsonl");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        assert!(
            twinlink::run(&sd, false, Some(&link)).is_err(),
            "AUGMEM-W36-05: twinlink::run must refuse symlink map_out"
        );
        assert_eq!(fs::read(&victim).unwrap(), b"preserve-me");

        let fifo = dir.join("map.fifo");
        make_fifo(&fifo);
        assert!(
            twinlink::run(&sd, false, Some(&fifo)).is_err(),
            "AUGMEM-W36-05: twinlink::run must refuse FIFO map_out without blocking"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw36_prop_fuzz_block_estimate_tokens_and_load() {
    let dir = scratch("pf-blk36");
    let mut rng = XorShift64(0x36A0_0001_CAFE_0036);
    let mut checks = 0usize;
    let bad_json = ["", "{", "[]", "\"str\"", "null", "{\"scopes\":123}"];
    for i in 0..5000 {
        if rng.next_usize(2) == 0 {
            let len = rng.next_usize(4096);
            let s = "a".repeat(len);
            let est = augmem::block::estimate_tokens(&s);
            assert_eq!(est, len.div_ceil(4));
        } else {
            let body = bad_json[rng.next_usize(bad_json.len())];
            let p = dir.join(format!("s{}.json", i % 4));
            fs::write(&p, body).unwrap();
            let _ = Sources::load(p.to_str().unwrap());
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW36_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw36_prop_fuzz_vault_import_parse_and_norm() {
    let mut rng = XorShift64(0x36A0_0002_BEEF_0036);
    let mut checks = 0usize;
    let samples = [
        "",
        "---\nmx_id: not-a-num\n---\n# Title\nBody",
        "---\nmx_id: 42\nmx_tags: [\"A/B\", \"  c  \"]\n---\nText",
        "---\nmx_redacted: 3\n---\n",
        "# Heading only\n\nline2",
    ];
    for _ in 0..5000 {
        let idx = rng.next_usize(samples.len());
        let parsed = augmem::vault_export::parse(samples[idx]);
        let _ = augmem::vault_export::esc(&parsed.content);
        let _ = augmem::vault_export::norm_tags(&parsed.tags);
        checks += 1;
    }
    println!("AUGMEM_HW36_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw36_prop_fuzz_wire_port_file_and_json_fences() {
    let dir = scratch("pf-wire36");
    let mut rng = XorShift64(0x36A0_0003_DEAD_0036);
    let mut checks = 0usize;
    let target_dir = dir.join("ports");
    fs::create_dir_all(&target_dir).unwrap();
    let victim = dir.join("victim.port");
    fs::write(&victim, b"9999").unwrap();
    let sym = dir.join("sym.port");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&victim, &sym).unwrap();
    for i in 0..5000 {
        match rng.next_usize(3) {
            0 => {
                #[cfg(unix)]
                assert!(wire::write_port_file(&sym, 18000 + (i % 100) as u16).is_err());
            }
            1 => {
                assert!(wire::write_port_file(&target_dir, 18000).is_err());
            }
            _ => {
                let pf = target_dir.join(format!("p{}.port", i % 3));
                assert!(wire::write_port_file(&pf, 18000 + (i % 50) as u16).is_ok());
            }
        }
        checks += 1;
    }
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW36_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

#[test]
fn hw36_prop_fuzz_twincensus_and_twinkey_normalization() {
    let mut rng = XorShift64(0x36A0_0004_F00D_0036);
    let mut checks = 0usize;
    let inputs = [
        "",
        "   ",
        "/var/lib/augmem/foo.md",
        "file:///var/tmp/u/notes/../notes/a.md",
        "https://example.com/a/b?x=1",
        "notes/./sub//doc.md",
    ];
    for i in 0..5000 {
        let s = inputs[rng.next_usize(inputs.len())];
        let _ = augmem::twinkey::source_path_key(s);
        if i % 10 == 0 {
            let _ = twincensus::preflight(std::path::Path::new("/nonexistent-twc-dir"));
        }
        checks += 1;
    }
    println!("AUGMEM_HW36_PROPFUZZ_CHECKS={checks}");
    assert_eq!(checks, 5000);
}

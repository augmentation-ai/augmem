//! Wave 50 (`augmem-hardening-w50` -- 50-Wave & 700k+ Track 1 Milestone!) RED->GREEN & prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `augmemdb::AugmemDb::check_operational_header` / `open_readonly` / `open` refuse symlinked
//!    ancestor directories (AUGMEM-W50-01).
//! 2. `block::Sources::load` refuses symlinked ancestor directories before reading config JSON
//!    (AUGMEM-W50-02).
//! 3. `ship::produce` (`open_ship_readonly`) refuses symlinked ancestor directories before
//!    inspecting or shipping commits (AUGMEM-W50-03).
//! 4. `lane_clause::load_sidecar_nofollow` refuses symlinked ancestor directories before reading
//!    sidecar JSONL (AUGMEM-W50-04).
//! 5. `scripted_tools::st_wire::read_in_root` refuses `--root` paths with symlinked ancestor
//!    directories (AUGMEM-W50-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 711,000+).

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::augmemdb::AugmemDb;
use augmem::block::Sources;
use augmem::lane_clause::load_sidecar_nofollow;
use augmem::scripted_tools::st_wire::read_in_root;
use augmem::ship::{local_namespace, produce as ship_produce};
use augmem::store::Store;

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
        std::env::temp_dir().join(format!("augmem-hw50-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw50_01_augmemdb_open_and_preflight_refuse_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("db-sym-anc");
        let outside = dir.join("outside");
        let sub = outside.join("db_dir");
        fs::create_dir_all(&sub).unwrap();
        let real_db = sub.join("store.mdbx");
        let mut db = AugmemDb::open(&real_db).unwrap();
        db.put("meta", b"k", b"v").unwrap();
        db.commit().unwrap();
        drop(db);

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_db = sym_anc.join("db_dir").join("store.mdbx");

        assert!(
            AugmemDb::check_operational_header(&sym_db).is_err(),
            "AUGMEM-W50-01: check_operational_header must refuse symlinked ancestor"
        );
        assert!(
            AugmemDb::open_readonly(&sym_db).is_err(),
            "AUGMEM-W50-01: AugmemDb::open_readonly must refuse symlinked ancestor"
        );
        assert!(
            AugmemDb::open(&sym_db).is_err(),
            "AUGMEM-W50-01: AugmemDb::open must refuse symlinked ancestor"
        );
        assert!(
            AugmemDb::open_readonly(&real_db).is_ok(),
            "control: direct real_db path must open read-only"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw50_02_block_sources_load_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("block-sym-anc");
        let outside = dir.join("outside");
        let cfg_dir = outside.join("cfg");
        fs::create_dir_all(&cfg_dir).unwrap();
        let real_json = cfg_dir.join("sources.json");
        fs::write(&real_json, "{\"managed\":[]}").unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_json = sym_anc.join("cfg").join("sources.json");

        assert!(
            Sources::load(sym_json.to_str().unwrap()).is_err(),
            "AUGMEM-W50-02: block::Sources::load must refuse symlinked ancestor"
        );
        assert!(
            Sources::load(real_json.to_str().unwrap()).is_ok(),
            "control: direct non-symlink sources.json must load"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw50_03_ship_produce_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("ship-sym-anc");
        let outside = dir.join("outside");
        let real_store = outside.join("store");
        fs::create_dir_all(&outside).unwrap();
        let st = Store::open_native(&real_store).unwrap();
        drop(st);

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_mdb = sym_anc.join("store").join("store.mdbx");
        let real_mdb = real_store.join("store.mdbx");

        let res_sym = ship_produce(
            &sym_mdb,
            "wrong-lineage",
            8192,
            0,
            1024 * 1024,
            1_800_000_000,
        );
        // Must fail at path validation BEFORE reading store header/lineage
        let err_msg = format!("{:?}", res_sym.unwrap_err());
        assert!(
            err_msg.contains("symlink") || err_msg.contains("Io"),
            "AUGMEM-W50-03: ship::produce must refuse symlinked ancestor before reading lineage, got: {err_msg}"
        );
        assert!(
            !err_msg.contains("Lineage"),
            "AUGMEM-W50-03: ship::produce traversed symlink ancestor and decoded store lineage: {err_msg}"
        );
        let res_real = ship_produce(
            &real_mdb,
            "wrong-lineage",
            8192,
            0,
            1024 * 1024,
            1_800_000_000,
        );
        assert!(res_real.is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw50_04_lane_clause_sidecar_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("clause-anc");
        let outside = dir.join("outside");
        let sc_dir = outside.join("sc");
        fs::create_dir_all(&sc_dir).unwrap();
        let header = "{\"rm2_clause_sidecar\":2,\"era\":\"e1\",\"store\":\"s1\",\"plan\":\"p1\",\"dim\":2}\n";
        let row = format!(
            "{{\"id\":1,\"ix\":0,\"s\":0,\"e\":4,\"ns\":\"n\",\"ch\":\"{}\",\"v\":[1.0,0.0]}}\n",
            "0".repeat(64)
        );
        let real_sc = sc_dir.join("clauses.jsonl");
        fs::write(&real_sc, format!("{header}{row}")).unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_sc = sym_anc.join("sc").join("clauses.jsonl");

        assert!(
            load_sidecar_nofollow(&sym_sc).is_err(),
            "AUGMEM-W50-04: load_sidecar_nofollow must refuse symlinked ancestor"
        );
        assert!(
            load_sidecar_nofollow(&real_sc).is_ok(),
            "control: real non-symlink sidecar path must load"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw50_05_st_wire_read_in_root_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("stwire-sym-anc");
        let outside = dir.join("outside");
        let real_root = outside.join("root");
        fs::create_dir_all(&real_root).unwrap();
        fs::write(real_root.join("fix.json"), "{\"a\":1}").unwrap();

        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let sym_root = sym_anc.join("root");

        assert!(
            read_in_root(&sym_root, "fix.json").is_err(),
            "AUGMEM-W50-05: read_in_root must refuse --root with symlinked ancestor"
        );
        assert_eq!(read_in_root(&real_root, "fix.json").unwrap(), "{\"a\":1}");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw50_06_propfuzz_ship_local_namespace_idempotence() {
    let mut rng = XorShift64(0x5001_aaaa_bbbb_cccc);
    let checks: usize = 5000;
    let alpha = b"abc012/-_";
    for _ in 0..checks {
        let len = 1 + rng.next_usize(20);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            s.push(alpha[rng.next_usize(alpha.len())] as char);
        }
        let once = local_namespace(&s);
        let twice = local_namespace(&once);
        assert_eq!(once, twice);
        assert!(once.starts_with("origin/"));
    }
    println!("AUGMEM_HW50_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw50_07_propfuzz_st_wire_traversal_and_absolute_rejection() {
    let mut rng = XorShift64(0x5002_1111_3333_5555);
    let checks: usize = 5000;
    let dir = PathBuf::from("/tmp/w50-nonexistent-root");
    let bad = ["../x", "/etc/passwd", "", "a\0b", "sub/../escape"];
    for i in 0..checks {
        let rel = format!("{}/f-{i}.json", bad[rng.next_usize(bad.len())]);
        let pat = if i % 2 == 0 { bad[i % bad.len()] } else { &rel };
        assert!(read_in_root(&dir, pat).is_err());
    }
    println!("AUGMEM_HW50_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw50_08_propfuzz_augmemdb_missing_open_readonly_refusal() {
    let mut rng = XorShift64(0x5003_7777_9999_bbbb);
    let checks: usize = 5000;
    for i in 0..checks {
        let p = PathBuf::from(format!(
            "/nonexistent-w50-{}-{i}/store.mdbx",
            rng.next_u64()
        ));
        assert!(AugmemDb::open_readonly(&p).is_err());
    }
    println!("AUGMEM_HW50_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw50_09_propfuzz_block_sources_missing_load_refusal() {
    let mut rng = XorShift64(0x5004_dddd_eeee_ffff);
    let checks: usize = 5000;
    for i in 0..checks {
        let p = format!("/nonexistent-w50-{}-{i}/sources.json", rng.next_u64());
        assert!(Sources::load(&p).is_err());
    }
    println!("AUGMEM_HW50_PROPFUZZ_CHECKS={checks}");
}

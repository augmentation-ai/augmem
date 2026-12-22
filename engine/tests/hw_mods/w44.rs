//! Wave 44 (`augmem-hardening-w44`) RED->GREEN & deterministic prop-fuzz module.
//!
//! Strict Tier-0 safety discipline (#35075) -- zero changes to happy-path recall/ranking/org:
//! 1. `augmemdb::create_dir_owner_only` / `Store::open_native` refuses symlinked ancestor
//!    directories when creating missing store paths (AUGMEM-W44-01).
//! 2. `wire::write_port_file` refuses symlinked ancestor directories when creating missing parent
//!    directories (AUGMEM-W44-02).
//! 3. `vault_import::import` refuses symlinked ancestor directories for conflict/proposal outputs
//!    (AUGMEM-W44-03).
//! 4. `lane_prior::build_states` refuses symlinked ancestor directories when persisting sidecar
//!    files (AUGMEM-W44-04).
//! 5. `lane_kuramoto::build_phases` refuses symlinked ancestor directories when persisting
//!    Kuramoto phase sidecar files (AUGMEM-W44-05).
//! 6. Deterministic randomized prop-fuzzing (+20,000 checks -> cumulative 590,800+).

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use augmem::index::Weights;
use augmem::lane_kuramoto::{build_phases, sidecar_path as kuramoto_sidecar_path};
use augmem::lane_prior::{
    build_states, load_states, retrievability, sidecar_path as prior_sidecar_path,
};
use augmem::store::Store;
use augmem::vault_export::{export, ExportOpts};
use augmem::vault_import::import as import_vault;
use augmem::wire::write_port_file;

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
        std::env::temp_dir().join(format!("augmem-hw44-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn hw44_01_store_open_native_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("store-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let nested_store = sym_anc.join("nested").join("store");

        assert!(
            Store::open_native(&nested_store).is_err(),
            "AUGMEM-W44-01: Store::open_native must refuse symlink ancestor"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W44-01: symlink ancestor must prevent store dir creation outside root"
        );

        let safe_store = dir.join("safe").join("nested").join("store");
        let st = Store::open_native(&safe_store).unwrap();
        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw44_02_wire_write_port_file_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("port-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();
        let port_path = sym_anc.join("nested").join("augmem.port");

        assert!(
            write_port_file(&port_path, 4567).is_err(),
            "AUGMEM-W44-02: wire::write_port_file must refuse symlink ancestor"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W44-02: symlink ancestor must prevent port file creation outside root"
        );

        let safe_port = dir.join("safe").join("nested").join("augmem.port");
        write_port_file(&safe_port, 4567).unwrap();
        assert_eq!(fs::read_to_string(&safe_port).unwrap().trim(), "4567");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw44_03_vault_import_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("vimp-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();

        let store_dir = dir.join("store");
        let st = Store::open_native(&store_dir).unwrap();
        let vault_dir = dir.join("vault");
        export(&st, &vault_dir, &ExportOpts::default()).unwrap();

        let prop_path = sym_anc.join("nested").join("proposals.jsonl");
        assert!(
            import_vault(&st, &vault_dir, &prop_path, 1_800_000_000).is_err(),
            "AUGMEM-W44-03: vault_import::import must refuse symlink ancestor on proposals_out"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W44-03: symlink ancestor must prevent import output creation outside root"
        );

        let safe_prop = dir.join("safe").join("nested").join("proposals.jsonl");
        assert!(import_vault(&st, &vault_dir, &safe_prop, 1_800_000_000).is_ok());
        assert!(safe_prop.is_file());
        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw44_04_lane_prior_build_states_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("prior-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();

        let store_dir = dir.join("store");
        let st = Store::open_native(&store_dir).unwrap();
        let sidecar = sym_anc.join("nested").join("prior.bin");
        let empty = HashSet::new();

        assert!(
            build_states(&st, &empty, &empty, &empty, Some(&sidecar)).is_err(),
            "AUGMEM-W44-04: lane_prior::build_states must refuse symlink ancestor"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W44-04: symlink ancestor must prevent sidecar creation outside root"
        );

        let safe_sidecar = dir.join("safe").join("nested").join("prior.bin");
        build_states(&st, &empty, &empty, &empty, Some(&safe_sidecar)).unwrap();
        assert!(load_states(&safe_sidecar).is_ok());
        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw44_05_lane_kuramoto_build_phases_refuses_symlink_ancestor() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("kura-sym");
        let outside = dir.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let sym_anc = dir.join("sym_anc");
        symlink(&outside, &sym_anc).unwrap();

        let store_dir = dir.join("store");
        let st = Store::open_native(&store_dir).unwrap();
        let sidecar = sym_anc.join("nested").join("kuramoto.bin");

        assert!(
            build_phases(&st, Weights::default(), Some(&sidecar), None).is_err(),
            "AUGMEM-W44-05: lane_kuramoto::build_phases must refuse symlink ancestor"
        );
        assert!(
            !outside.join("nested").exists(),
            "AUGMEM-W44-05: symlink ancestor must prevent sidecar creation outside root"
        );

        let safe_sidecar = dir.join("safe").join("nested").join("kuramoto.bin");
        let ph = build_phases(&st, Weights::default(), Some(&safe_sidecar), None).unwrap();
        assert_eq!(ph.n_units(), 0);
        assert!(safe_sidecar.is_file());
        drop(st);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hw44_06_propfuzz_lane_prior_retrievability_bounds() {
    let mut rng = XorShift64(0x4401_a1b2_c3d4_e5f6);
    let checks: usize = 5000;
    for _ in 0..checks {
        let s = 0.01 + ((rng.next_usize(10_000) as f64) / 100.0);
        let d1 = (rng.next_usize(1000) as f64) / 10.0;
        let d2 = d1 + (rng.next_usize(500) as f64) / 10.0;
        let r1 = retrievability(s, d1);
        let r2 = retrievability(s, d2);
        assert!((0.0..=1.0).contains(&r1));
        assert!((0.0..=1.0).contains(&r2));
        assert!(r2 <= r1 + 1e-12);
    }
    println!("AUGMEM_HW44_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw44_07_propfuzz_sidecar_path_determinism() {
    let mut rng = XorShift64(0x4402_1234_5678_9abc);
    let checks: usize = 5000;
    for i in 0..checks {
        let root = PathBuf::from(format!("/tmp/hw44_{i}_{}", rng.next_u64() % 97));
        let p1 = prior_sidecar_path(&root);
        let p2 = prior_sidecar_path(&root);
        assert_eq!(p1, p2);
        let k1 = kuramoto_sidecar_path(&root);
        let k2 = kuramoto_sidecar_path(&root);
        assert_eq!(k1, k2);
        assert_ne!(p1, k1);
    }
    println!("AUGMEM_HW44_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw44_08_propfuzz_kuramoto_empty_phases_queries() {
    let dir = scratch("pf-kura");
    let st = Store::open_native(&dir).unwrap();
    let ph = build_phases(&st, Weights::default(), None, None).unwrap();
    let mut rng = XorShift64(0x4403_dead_beef_4444);
    let checks: usize = 5000;
    for i in 0..checks {
        let t = format!("term_{i}");
        let u = rng.next_u64() as u32;
        assert!(ph.phase_of(&t, u).is_none());
        assert_eq!(ph.coupling(u, &[&t]), 0.0);
    }
    drop(st);
    let _ = fs::remove_dir_all(&dir);
    println!("AUGMEM_HW44_PROPFUZZ_CHECKS={checks}");
}

#[test]
fn hw44_09_propfuzz_port_file_nofollow_rejects_symlinks() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let dir = scratch("pf-port");
        let real_p = dir.join("real.port");
        let sym_p = dir.join("sym.port");
        fs::write(&real_p, "1234\n").unwrap();
        symlink(&real_p, &sym_p).unwrap();
        let mut rng = XorShift64(0x4404_cafe_babe_4444);
        let checks: usize = 5000;
        for _ in 0..checks {
            let port = (1024 + rng.next_usize(60000)) as u16;
            assert!(write_port_file(&sym_p, port).is_err());
        }
        assert_eq!(fs::read_to_string(&real_p).unwrap(), "1234\n");
        let _ = fs::remove_dir_all(&dir);
        println!("AUGMEM_HW44_PROPFUZZ_CHECKS={checks}");
    }
}

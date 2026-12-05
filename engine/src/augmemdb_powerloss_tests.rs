// Power-loss image enumeration for the store file format.
//
// It builds the file bytes a power loss can leave when one commit moved the file from `before` to `after`,
// and opens each image. It is compiled as part of augmemdb.rs and uses `db2_legacy::{rows, tmp}` from Part A0
// of augmemdb_durability_tests.rs.
//
// Model: until the barrier (fdatasync) completes, page 0 is untouched (old) and the new pages are an
// arbitrary persisted subset (here: each new page zeroed with p = 1/2, then the file cut at a random page
// or mid-page). After the barrier every new page is intact and page 0 is old or new.

#[cfg(test)]
mod db2_powerloss_tests {
    use super::db2_legacy::{rows, tmp};
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Img {
        PreBarrier,
        PostBarrierOldSb,
        PostBarrierNewSb,
    }

    fn snapshot(p: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
        let db = AugmemDb::open(p).unwrap();
        rows(&db, "t")
    }

    fn seed(p: &Path, vlen: usize) {
        let mut db = AugmemDb::open(p).unwrap();
        for i in 0u64..30 {
            db.put("t", &i.to_be_bytes(), &vec![i as u8; vlen]).unwrap();
        }
        db.commit().unwrap();
    }

    fn second_commit(p: &Path, delta: bool, vlen: usize) {
        let mut db = AugmemDb::open(p).unwrap();
        db.put("t", &100u64.to_be_bytes(), &vec![0xAA; vlen]).unwrap();
        db.put("t", &3u64.to_be_bytes(), &vec![0xBB; vlen + 1000]).unwrap();
        assert!(db.del("t", &4u64.to_be_bytes()).unwrap());
        if delta {
            db.commit_delta(1000).unwrap()
        } else {
            db.commit().unwrap()
        }
    }

    fn images(before: &[u8], after: &[u8], seed: u64, n: usize) -> Vec<(Img, Vec<u8>)> {
        let old_sb = &before[..PAGE_LEN];
        let start = before.len();
        assert!(after.len() > start && start % PAGE_LEN == 0);
        let pages = (after.len() - start) / PAGE_LEN;
        let mut x = seed | 1;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut out = Vec::new();
        for _ in 0..n {
            let mut img = after.to_vec();
            img[..PAGE_LEN].copy_from_slice(old_sb);
            for k in 0..pages {
                if rnd() % 2 == 0 {
                    let o = start + k * PAGE_LEN;
                    img[o..o + PAGE_LEN].iter_mut().for_each(|b| *b = 0);
                }
            }
            let mut cut = start + (rnd() as usize % (pages + 1)) * PAGE_LEN;
            if rnd() % 4 == 0 {
                cut = cut.saturating_sub(rnd() as usize % PAGE_LEN).max(start);
            }
            img.truncate(cut);
            out.push((Img::PreBarrier, img));
        }
        let mut a = after.to_vec();
        a[..PAGE_LEN].copy_from_slice(old_sb);
        out.push((Img::PostBarrierOldSb, a));
        out.push((Img::PostBarrierNewSb, after.to_vec()));
        out
    }

    #[test]
    fn db2_a8_every_power_loss_image_of_the_patched_protocol_opens_to_exactly_n_or_n_plus_1() {
        for delta in [false, true] {
            let (root, p) = tmp(if delta { "img-delta" } else { "img-full" });
            seed(&p, 5000); // multi-page values on purpose (5000 > 4064 usable)
            let before = std::fs::read(&p).unwrap();
            let state_n = snapshot(&p);
            second_commit(&p, delta, 5000);
            let after = std::fs::read(&p).unwrap();
            let state_n1 = snapshot(&p);
            assert_ne!(state_n, state_n1);
            for (i, (cls, img)) in images(&before, &after, 0xD0B5EED, 48).into_iter().enumerate() {
                let q = root.join(format!("img{i}.mdbx"));
                std::fs::write(&q, &img).unwrap();
                let db = AugmemDb::open(&q)
                    .unwrap_or_else(|e| panic!("delta={delta} {cls:?} image {i} refused to open: {e}"));
                let (want, want_len) = if cls == Img::PostBarrierNewSb {
                    (&state_n1, after.len())
                } else {
                    (&state_n, before.len())
                };
                assert_eq!(&rows(&db, "t"), want, "delta={delta} {cls:?} image {i}: neither N nor N+1");
                assert_eq!(
                    std::fs::metadata(&q).unwrap().len() as usize,
                    want_len,
                    "delta={delta} {cls:?} image {i}: tail not cut to the sealed end"
                );
                drop(db);
            }
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn db2_a9_a_torn_page_zero_is_refused_by_the_gate_and_recovered_by_replay() {
        // RESIDUAL RISK, documented not fixed: page 0 is overwritten in place with no shadow copy. Sectors
        // 1-6 of both superblocks are zero, so a tear only matters when sector 0 (header + payload) and
        // sector 7 (CRC) come from different versions. The barrier guarantees the new commit is fully
        // durable by then, so offline replay recovers N+1 (multi-page values whole thanks to D3).
        let (root, p) = tmp("img-torn");
        seed(&p, 5000);
        let before = std::fs::read(&p).unwrap();
        second_commit(&p, false, 5000);
        let after = std::fs::read(&p).unwrap();
        let state_n1 = snapshot(&p);
        for (name, s0_new) in [("new-s0-old-s7", true), ("old-s0-new-s7", false)] {
            let mut img = after.clone();
            let (a, b) = if s0_new { (&after, &before) } else { (&before, &after) };
            img[..512].copy_from_slice(&a[..512]);
            img[PAGE_LEN - 512..PAGE_LEN].copy_from_slice(&b[PAGE_LEN - 512..PAGE_LEN]);
            assert!(page_decode(&img[..PAGE_LEN]).is_none(), "{name}: a sector mix must fail the page CRC");
            let q = root.join(format!("{name}.mdbx"));
            std::fs::write(&q, &img).unwrap();
            assert!(AugmemDb::check_operational_header(&q).is_err(), "{name}: operational open refuses");
            assert_eq!(snapshot(&q), state_n1, "{name}: replay recovers the durable N+1");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn db2_a10_the_pre_barrier_failure_image_is_unopenable_which_is_why_the_order_matters() {
        // Characterisation of the failure the barrier removes: new page 0 persisted, the chain/COMMIT pages
        // it names did not.
        let (root, p) = tmp("img-prebarrier");
        seed(&p, 100);
        let before = std::fs::read(&p).unwrap();
        second_commit(&p, false, 100);
        let mut img = std::fs::read(&p).unwrap();
        img[before.len()..].iter_mut().for_each(|b| *b = 0);
        let q = root.join("pre-barrier.mdbx");
        std::fs::write(&q, &img).unwrap();
        let e = AugmemDb::open(&q).err().expect("new page 0 + zeroed chain must not open");
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(root).unwrap();
    }
}

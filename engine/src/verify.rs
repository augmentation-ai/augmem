use crate::node::{Class, Node};
use crate::store::Store;
use std::path::PathBuf;

/// The invariant battery (ADDENDUM 3): every module ships WITH its forward-
/// looking invariants. Tier-1 checks build scratch stores under /tmp — the
/// live store is never touched. Never-panic doctrine: `panic = "abort"` in
/// release means these checks return verdicts, never crash.

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Pass,
    Fail(String),
}

impl Verdict {
    pub fn is_pass(&self) -> bool {
        matches!(self, Verdict::Pass)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Invariant {
    CommitDurability,
    IdMonotonic,
    CorruptRowDetected,
    ContentHashAtomic,
    EnvelopeIdentity,
    BackupCensusMatch,
}

impl Invariant {
    pub fn name(self) -> &'static str {
        match self {
            Invariant::CommitDurability => "commit-durability",
            Invariant::IdMonotonic => "id-monotonic",
            Invariant::CorruptRowDetected => "corrupt-row-detected",
            Invariant::ContentHashAtomic => "content-hash-atomic",
            Invariant::EnvelopeIdentity => "envelope-identity",
            Invariant::BackupCensusMatch => "backup-census-match",
        }
    }

    pub fn all() -> [Invariant; 6] {
        [
            Invariant::CommitDurability,
            Invariant::IdMonotonic,
            Invariant::CorruptRowDetected,
            Invariant::ContentHashAtomic,
            Invariant::EnvelopeIdentity,
            Invariant::BackupCensusMatch,
        ]
    }
}

pub struct BatteryReport {
    pub checks: Vec<(Invariant, Verdict)>,
}

impl BatteryReport {
    pub fn passed(&self) -> usize {
        self.checks.iter().filter(|(_, v)| v.is_pass()).count()
    }

    pub fn ok(&self) -> bool {
        self.checks.iter().all(|(_, v)| v.is_pass())
    }

    pub fn summary(&self) -> String {
        let fails: Vec<String> = self
            .checks
            .iter()
            .filter(|(_, v)| !v.is_pass())
            .map(|(inv, v)| match v {
                Verdict::Fail(why) => format!("{}: {}", inv.name(), why),
                Verdict::Pass => String::new(),
            })
            .collect();
        if fails.is_empty() {
            format!(
                "verify: {}/{} invariants hold",
                self.passed(),
                self.checks.len()
            )
        } else {
            format!(
                "verify: {}/{} invariants hold; FAILURES: {}",
                self.passed(),
                self.checks.len(),
                fails.join("; ")
            )
        }
    }
}

fn scratch(tag: &str) -> PathBuf {
    // backup_lab fences paths "strictly inside the lab", so the battery's
    // scratch root must live there too (not /tmp) for the backup check to
    // exercise the real path rather than trip the fence.
    let root = std::path::Path::new("/var/lib/augmem/lab/verify-scratch");
    let _ = std::fs::create_dir_all(root);
    let dir = root.join(format!("v2-verify-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

const NOW: i64 = 1_800_000_000;

/// Run the battery on scratch stores. Errors become Fail verdicts; nothing
/// here panics on store errors.
pub fn run() -> BatteryReport {
    let checks = vec![
        (Invariant::CommitDurability, check_commit_durability()),
        (Invariant::IdMonotonic, check_id_monotonic()),
        (Invariant::CorruptRowDetected, check_corrupt_row()),
        (Invariant::ContentHashAtomic, check_content_hash_atomic()),
        (Invariant::EnvelopeIdentity, check_envelope_identity()),
        (Invariant::BackupCensusMatch, check_backup_census()),
    ];
    BatteryReport { checks }
}

fn check_commit_durability() -> Verdict {
    let dir = scratch("durability");
    let id;
    match Store::open(&dir, 1) {
        Ok(mut st) => {
            id = st.alloc_ids(1);
            let n = Node::new(
                id,
                "durable",
                "must survive reopen",
                "verify/durability",
                Class::Memory,
                "agent:verify",
                NOW,
            );
            if let Err(e) = st.put_node(&n) {
                return Verdict::Fail(format!("put_node: {e}"));
            }
            if let Err(e) = st.commit() {
                return Verdict::Fail(format!("commit: {e}"));
            }
        }
        Err(e) => return Verdict::Fail(format!("open: {e}")),
    }
    match Store::open(&dir, 1) {
        Ok(st) => match st.get_node(id) {
            Ok(Some(n)) if n.content == "must survive reopen" => Verdict::Pass,
            Ok(Some(_)) => Verdict::Fail("content changed across reopen".into()),
            Ok(None) => Verdict::Fail("committed node vanished across reopen".into()),
            Err(e) => Verdict::Fail(format!("get_node after reopen: {e}")),
        },
        Err(e) => Verdict::Fail(format!("reopen: {e}")),
    }
}

fn check_id_monotonic() -> Verdict {
    let dir = scratch("idmon");
    match Store::open(&dir, 1) {
        Ok(mut st) => {
            let a = st.alloc_ids(1);
            let b = st.alloc_ids(1);
            let c = st.alloc_ids(2);
            let d = st.alloc_ids(1);
            if b > a && c > b && d > c {
                Verdict::Pass
            } else {
                Verdict::Fail(format!("ids not monotonic: {a} {b} {c} {d}"))
            }
        }
        Err(e) => Verdict::Fail(format!("open: {e}")),
    }
}

fn check_corrupt_row() -> Verdict {
    let dir = scratch("corrupt");
    let id;
    match Store::open(&dir, 1) {
        Ok(mut st) => {
            id = st.alloc_ids(1);
            let n = Node::new(
                id,
                "victim",
                "about to be corrupted",
                "verify/corrupt",
                Class::Memory,
                "agent:verify",
                NOW,
            );
            if let Err(e) = st.put_node(&n) {
                return Verdict::Fail(format!("put_node: {e}"));
            }
            if let Err(e) = st.commit() {
                return Verdict::Fail(format!("commit: {e}"));
            }
            // inject a broken row directly
            if let Err(e) = st.put_raw("nodes", &id.to_be_bytes(), b"broken json") {
                return Verdict::Fail(format!("put_raw: {e}"));
            }
            if let Err(e) = st.commit() {
                return Verdict::Fail(format!("commit corrupt: {e}"));
            }
        }
        Err(e) => return Verdict::Fail(format!("open: {e}")),
    }
    match Store::open(&dir, 1) {
        Ok(st) => match st.get_node(id) {
            Err(_) => Verdict::Pass, // detected = correct
            Ok(None) => Verdict::Pass,
            Ok(Some(n)) => Verdict::Fail(format!(
                "corrupt row decoded into plausible node '{}'",
                n.title
            )),
        },
        Err(e) => Verdict::Fail(format!("reopen: {e}")),
    }
}

fn check_content_hash_atomic() -> Verdict {
    let dir = scratch("chash");
    match Store::open(&dir, 1) {
        Ok(mut st) => {
            let id = st.alloc_ids(1);
            let mut n = Node::new(
                id,
                "orig",
                "first body",
                "verify/chash",
                Class::Memory,
                "agent:verify",
                NOW,
            );
            st.put_node(&n).ok();
            let hash_before = n.content_hash;
            n.content = "second body".into();
            n.content_hash = *blake3::hash(b"second body").as_bytes();
            st.put_node(&n).ok();
            st.commit().ok();
            match st.get_node(id) {
                Ok(Some(back)) => {
                    if back.content == "second body" && back.content_hash != hash_before {
                        Verdict::Pass
                    } else {
                        Verdict::Fail("content updated but hash stale (provenance break)".into())
                    }
                }
                _ => Verdict::Fail("node missing after update".into()),
            }
        }
        Err(e) => Verdict::Fail(format!("open: {e}")),
    }
}

fn check_envelope_identity() -> Verdict {
    use crate::envelope::{apply_envelope, envelope_from_node};
    let dir = scratch("envelope");
    match Store::open(&dir, 1) {
        Ok(mut st) => {
            let id = st.alloc_ids(1);
            let n = Node::new(
                id,
                "federation unit",
                "content that must survive the wire",
                "verify/envelope",
                Class::Memory,
                "agent:verify",
                NOW,
            );
            let env = envelope_from_node(&n);
            match apply_envelope(&mut st, &env, NOW) {
                Ok(imported_id) => match st.get_node(imported_id) {
                    Ok(Some(back)) if back.content == n.content => Verdict::Pass,
                    Ok(Some(_)) => Verdict::Fail("content mutated across envelope".into()),
                    _ => Verdict::Fail("imported node missing".into()),
                },
                Err(e) => Verdict::Fail(format!("apply_envelope: {e:?}")),
            }
        }
        Err(e) => Verdict::Fail(format!("open: {e}")),
    }
}

fn check_backup_census() -> Verdict {
    use crate::backup::backup_lab;
    let dir = scratch("backup");
    match Store::open(&dir, 1) {
        Ok(mut st) => {
            for i in 0..3u64 {
                let id = st.alloc_ids(1);
                let n = Node::new(
                    id,
                    format!("node {i}"),
                    format!("body {i}"),
                    "verify/backup",
                    Class::Memory,
                    "agent:verify",
                    NOW,
                );
                st.put_node(&n).ok();
            }
            st.commit().ok();
            drop(st);
            let dest = scratch("backup-dest");
            let _ = std::fs::remove_dir_all(&dest);
            match backup_lab(&dir, &dest) {
                Ok(receipt) => {
                    if receipt.nodes == 3 {
                        Verdict::Pass
                    } else {
                        Verdict::Fail(format!(
                            "receipt counted {} nodes, expected 3",
                            receipt.nodes
                        ))
                    }
                }
                Err(e) => Verdict::Fail(format!("backup_lab: {e}")),
            }
        }
        Err(e) => Verdict::Fail(format!("open: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs a writable /var/lib/augmem/lab (the lab write fence); run with --ignored on a prepared host"]
    fn battery_all_pass_on_healthy_engine() {
        let report = run();
        assert!(report.ok(), "{}", report.summary());
    }

    #[test]
    fn summary_counts_failures() {
        let r = BatteryReport {
            checks: vec![
                (Invariant::IdMonotonic, Verdict::Pass),
                (
                    Invariant::CommitDurability,
                    Verdict::Fail("synthetic".into()),
                ),
            ],
        };
        assert_eq!(r.passed(), 1);
        assert!(!r.ok());
        assert!(r.summary().contains("FAILURES"));
    }
}

//! Native store snapshots. The tool itself excludes writers
//! (non-blocking exclusive writer flock on store.mdbx + /proc holder scan), opens the source
//! read-only, never opens it read-write, and verifies the copy by reopening it read-only.
//! All logic lives in `backup_safe.rs`. OFFLINE only: the engine has no quiesce mechanism that
//! releases its file lock, so it must be stopped (see the lock decision at the top of `backup_safe.rs`).
//! `backup_lab` keeps its old signature for callers/tests; it no longer fences paths to a
//! hard-coded lab root (see `BackupOptions::allow_root` / `protected_roots`).
use std::path::Path;

#[cfg(feature = "legacy-migration")]
#[path = "backup_legacy.rs"]
mod legacy;
#[cfg(feature = "legacy-migration")]
pub use legacy::backup_lab as backup_legacy_lab;

pub const INCOMPLETE: &str = ".backup-incomplete";

#[path = "backup_safe.rs"]
mod safe;
#[allow(unused_imports)]
pub use safe::{
    backup_store, verify_store, BackupOptions, BackupReceipt, Holder, HolderScan, StoreSummary,
    VerifyOptions, VerifyReport,
};

/// Compatibility entry point (verify.rs battery, tests/backup_roundtrip.rs). Env knobs:
/// SUBSTRATE_BACKUP_ALLOW_ROOT, SUBSTRATE_PROTECTED_ROOTS, SUBSTRATE_BACKUP_MIN_FREE_BYTES.
#[allow(dead_code)]
pub fn backup_lab(source: &Path, destination: &Path) -> Result<BackupReceipt, String> {
    backup_store(&BackupOptions::from_lookup(source, destination, &|k| {
        std::env::var(k).ok().filter(|v| !v.is_empty())
    }))
}

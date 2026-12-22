//! Privacy-minimal call records for the ScriptedTools native tool route.
//!
//! Records contain only an allowlisted operation, route, caller class, outcome,
//! execution bit, wall-clock timestamp, and elapsed milliseconds. Arguments,
//! results, child IDs, session IDs, and error strings are never persisted.

use crate::scripted_tools::st_ops::{self, Caller};
use std::{
    fs::OpenOptions,
    io::Write,
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Ok,
    Denied,
    Rejected,
    Error,
}
impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::Rejected => "rejected",
            Self::Error => "error",
        }
    }
}

pub(crate) struct Observed<T> {
    pub result: Result<T, String>,
    pub outcome: Outcome,
    /// True only after the operation's calculation returned a result. A denied
    /// or invalid attempt must keep this false even though it gets an audit row.
    pub executed: bool,
}

fn known_operation(op: &str) -> bool {
    let op = crate::scripted_tools::registry::canonical_op_name(op);
    st_ops::spec(op).is_some()
        || matches!(
            op,
            "falsify"
                | "autopsy"
                | "paired_delta"
                | "ab_ci"
                | "mde"
                | "calibrated_verdict"
                | "forge_suggest"
                | "wave_guard"
        )
}

fn append_event(home: &Path, event: &serde_json::Value) {
    if crate::augmemdb::refuse_symlink_ancestors(home).is_err() {
        return;
    }
    let Ok(hm) = std::fs::symlink_metadata(home) else {
        return;
    };
    if hm.file_type().is_symlink() || !hm.file_type().is_dir() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(home)
            .is_err()
        {
            return;
        }
    }
    let Ok(mut bytes) = serde_json::to_vec(event) else {
        return;
    };
    bytes.push(b'\n');
    let path = home.join("scripted-tools-usage.jsonl");
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        // The profile-local event stream is best-effort. Across all Unix targets
        // (Linux x86_64/aarch64, macOS), refuse a final symlink atomically and
        // make special files nonblocking using portable libc constants.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let Ok(mut file) = opts.open(&path) else {
            return;
        };
        let Ok(metadata) = file.metadata() else {
            return;
        };
        if !metadata.file_type().is_file() {
            return;
        }
        // Protect an existing file too; the event stream is profile-local.
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        // This is observational telemetry, not an operation receipt. Avoid a
        // synchronous disk flush on every tool call; the OS may batch writes.
        let _ = file.write_all(&bytes);
    }
    #[cfg(not(unix))]
    {
        let Ok(mut file) = opts.open(&path) else {
            return;
        };
        let _ = file.write_all(&bytes);
    }
}

/// Run a ScriptedTools operation once, then record one bounded event for known tools.
/// Telemetry failure is intentionally fail-open and cannot change tool behavior.
pub(crate) fn observe<T>(
    home: &Path,
    route: &'static str,
    caller: &Caller,
    op: &str,
    call: impl FnOnce() -> Observed<T>,
) -> Result<T, String> {
    let start = Instant::now();
    let observed = call();
    let canonical_op = crate::scripted_tools::registry::canonical_op_name(op);
    if known_operation(canonical_op) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        append_event(
            home,
            &serde_json::json!({
                "schema": "augmem.scripted-tool-usage/1",
                "at_unix_ms": now.as_millis(),
                "op": canonical_op,
                "route": route,
                "caller": caller.role(),
                "outcome": observed.outcome.as_str(),
                "executed": observed.executed,
                "duration_ms": elapsed_ms(start.elapsed()),
            }),
        );
    }
    observed.result
}

fn elapsed_ms(d: Duration) -> u64 {
    d.as_millis().min(u64::MAX as u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn scratch() -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "scripted_tools-usage-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }
    fn events(home: &Path) -> Vec<Value> {
        fs::read_to_string(home.join("scripted-tools-usage.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn success_and_error_each_write_one_allowlisted_metadata_only_event() {
        let home = scratch();
        let calls = std::cell::Cell::new(0);
        let result = observe(&home, "run", &Caller::lead(), "stats", || {
            calls.set(calls.get() + 1);
            Observed {
                result: Ok(17),
                outcome: Outcome::Ok,
                executed: true,
            }
        });
        assert_eq!(result, Ok(17));
        let err: Result<(), String> =
            observe(&home, "run", &Caller::lead(), "paired_delta", || {
                calls.set(calls.get() + 1);
                Observed {
                    result: Err("fixture failure, never logged".into()),
                    outcome: Outcome::Error,
                    executed: true,
                }
            });
        assert_eq!(err, Err("fixture failure, never logged".into()));
        assert_eq!(calls.get(), 2, "the tool closure runs once per event");
        let rows = events(&home);
        assert_eq!(rows.len(), 2, "one event per completed known-tool call");
        assert_eq!(rows[0]["op"], "stats");
        assert_eq!(rows[0]["outcome"], "ok");
        assert_eq!(rows[1]["op"], "paired_delta");
        assert_eq!(rows[1]["outcome"], "error");
        assert!(rows[0]["executed"].as_bool().unwrap());
        assert!(!rows[1].to_string().contains("fixture failure"));
        let mut keys = rows[0]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "at_unix_ms",
                "caller",
                "duration_ms",
                "executed",
                "op",
                "outcome",
                "route",
                "schema"
            ]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(home.join("scripted-tools-usage.jsonl"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn denied_attempt_is_counted_as_denied_but_never_as_executed() {
        let home = scratch();
        let calls = std::cell::Cell::new(0);
        let result: Result<(), String> =
            observe(&home, "run", &Caller::child("worker"), "reach", || {
                calls.set(calls.get() + 1);
                Observed {
                    result: Err("denied".into()),
                    outcome: Outcome::Denied,
                    executed: false,
                }
            });
        assert_eq!(result, Err("denied".into()));
        assert_eq!(calls.get(), 1);
        let rows = events(&home);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["outcome"], "denied");
        assert_eq!(rows[0]["executed"], false);
        assert_eq!(rows[0]["caller"], "child");
    }

    #[test]
    fn unknown_names_and_catalog_are_not_recorded_as_tools() {
        let home = scratch();
        for op in ["catalog", "native_scripted_run", "made_up_private_name"] {
            let _: Result<(), String> = observe(&home, "run", &Caller::lead(), op, || Observed {
                result: Err("unknown".into()),
                outcome: Outcome::Rejected,
                executed: false,
            });
        }
        assert!(!home.join("scripted-tools-usage.jsonl").exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_without_touching_target_and_keeps_operation_result() {
        use std::os::unix::fs::symlink;
        let home = scratch();
        let target = home.join("unrelated.jsonl");
        fs::write(&target, b"preserve this file\n").unwrap();
        symlink(&target, home.join("scripted-tools-usage.jsonl")).unwrap();
        let result = observe(&home, "run", &Caller::lead(), "stats", || Observed {
            result: Ok("operation succeeded"),
            outcome: Outcome::Ok,
            executed: true,
        });
        assert_eq!(result, Ok("operation succeeded"));
        assert_eq!(fs::read(&target).unwrap(), b"preserve this file\n");
        assert!(
            fs::symlink_metadata(home.join("scripted-tools-usage.jsonl"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn refuses_fifo_without_blocking_or_changing_operation_result() {
        // scripted_tools-rs: rustix is not in the offline registry, so the FIFO is made with mkfifo(1); the test's meaning is unchanged
        use std::os::unix::fs::FileTypeExt;
        let home = scratch();
        assert!(std::process::Command::new("mkfifo")
            .arg(home.join("scripted-tools-usage.jsonl"))
            .status()
            .unwrap()
            .success());
        let result = observe(&home, "run", &Caller::lead(), "stats", || Observed {
            result: Ok("operation succeeded"),
            outcome: Outcome::Ok,
            executed: true,
        });
        assert_eq!(result, Ok("operation succeeded"));
        assert!(
            fs::symlink_metadata(home.join("scripted-tools-usage.jsonl"))
                .unwrap()
                .file_type()
                .is_fifo()
        );
    }

    #[test]
    fn wave_hardener_alias_normalizes_to_wave_guard_usage_event() {
        let home = scratch();
        assert!(known_operation("wave_hardener"));
        let res = observe(&home, "run", &Caller::lead(), "wave_hardener", || {
            Observed {
                result: Ok("blocked"),
                outcome: Outcome::Ok,
                executed: true,
            }
        });
        assert_eq!(res, Ok("blocked"));
        let rows = events(&home);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["op"], "wave_guard");
    }
}

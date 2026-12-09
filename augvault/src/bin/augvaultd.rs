//! `augvaultd` -- standalone sibling secret-vault daemon binary for `augmem` v0.3.0.
//!
//! `K_vault` exists ONLY inside this process's mlocked RAM. Never prints secret bytes to stdout
//! or stderr. Refuses symlinks and enforces `0700` dir / `0600` file + socket permissions.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use augvault::biometric::{BiometricGate, LinuxPolkitFido2Adapter};
use augvault::broker::{OfflineRefusingTransport, VaultBroker};
use augvault::db::{Argon2Cost, VaultDb};
use augvault::deadman::{DeadManConfig, DeadManLock};
use augvault::ipc::{current_effective_uid, VaultDaemonState, VaultIpcServer};
use augvault::now_unix_ms;

fn usage() {
    eprintln!(
        "usage: augvaultd --db <augvault.dbf> --socket <augvault.sock> [--heartbeat-timeout-ms <ms>] [--init-passphrase-env <VAR>] [--check-only]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut db_path: Option<PathBuf> = None;
    let mut socket_path: Option<PathBuf> = None;
    let mut heartbeat_timeout_ms: u64 = 30_000;
    let mut init_passphrase_env: Option<String> = None;
    let mut check_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--db" => {
                i += 1;
                db_path = args.get(i).map(PathBuf::from);
            }
            "--socket" => {
                i += 1;
                socket_path = args.get(i).map(PathBuf::from);
            }
            "--heartbeat-timeout-ms" => {
                i += 1;
                if let Some(raw) = args.get(i) {
                    match raw.parse::<u64>() {
                        Ok(v) if v >= 1_000 => heartbeat_timeout_ms = v,
                        _ => {
                            eprintln!("error: --heartbeat-timeout-ms must be integer >= 1000");
                            return ExitCode::from(2);
                        }
                    }
                }
            }
            "--init-passphrase-env" => {
                i += 1;
                init_passphrase_env = args.get(i).cloned();
            }
            "--check-only" => {
                check_only = true;
            }
            "-h" | "--help" => {
                usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("error: unknown argument: {other}");
                usage();
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (Some(db_path), Some(socket_path)) = (db_path, socket_path) else {
        usage();
        return ExitCode::from(2);
    };

    if let Some(env_var) = init_passphrase_env {
        let Ok(pass) = std::env::var(&env_var) else {
            eprintln!("error: environment variable {env_var} is not set");
            return ExitCode::from(2);
        };
        if let Err(e) = VaultDb::create(&db_path, pass.as_bytes(), Argon2Cost::default()) {
            eprintln!("error: init augvault.dbf failed: {e}");
            return ExitCode::from(1);
        }
    }

    if check_only {
        match VaultDb::open_readonly_envelope(&db_path) {
            Ok(db) => {
                println!(
                    "{{\"ok\":true,\"vault_dbf\":\"{}\",\"records\":{}}}",
                    db.path().display(),
                    db.record_count()
                );
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("error: check failed: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let deadman_cfg = DeadManConfig {
        heartbeat_timeout_ms,
        ..DeadManConfig::default()
    };
    let deadman = DeadManLock::new(deadman_cfg, now_unix_ms());
    let biometric = BiometricGate::new(
        Box::new(LinuxPolkitFido2Adapter::new("/usr/bin/pkcheck")),
        30_000,
    );
    let broker = VaultBroker::new(Box::new(OfflineRefusingTransport));
    let expected_uid = current_effective_uid();

    let state = Arc::new(Mutex::new(VaultDaemonState::new(
        db_path,
        deadman,
        biometric,
        broker,
        expected_uid,
    )));

    let server = match VaultIpcServer::bind(&socket_path, state) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: bind socket failed: {e}");
            return ExitCode::from(1);
        }
    };

    if let Err(e) = server.serve_until_stopped() {
        eprintln!("error: augvaultd exited with error: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

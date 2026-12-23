//! augmem -- the engine.
//!
//! One binary. One store directory. No external service, no daemon to configure,
//! no DBA. Installation is copying one file, which keeps onboarding simple for
//! tenants.
//!
//! The five deployment subcommands are designed in now, not retrofitted
//! once instances exist in the wild: START / HEALTH / BACKUP / UPGRADE / TEARDOWN.
//! The Go control plane provisions these later and the engine must never know it
//! is being provisioned.
//!
//! THE LIVE STORE IS NOT TOUCHED BY ANYTHING IN THIS BINARY. New store path,
//! new port, new container. `augmem-service`, `augmem-mcp-live` and the semantic
//! recall service on :7411 are somebody else's business and stay that way.

mod acl;
mod ann;
mod anthropy;
mod augmemdb;
mod backup;
mod block;
mod block_setup;
mod build_lanes;
mod channels;
mod chunk;
mod client_init;
mod coherence;
mod consolidation;
mod context;
mod crypto;
mod edges;
mod encode;
mod envelope;
mod eureka;
mod evidence;
mod fresh;
mod governance;
mod http_auth;
mod http_guard;
mod hv;
mod ident_split;
mod index;
mod ingest;
mod judge;
#[cfg(feature = "kalm")]
mod kalm_wire;
mod kev;
mod keychain;
mod lab;
/// RETIRED, compiled on purpose. See the header of `lab_v1.rs`: it
/// is the generator that produced every r0..r7 number, kept unaltered so those
/// numbers stay reproducible. `augmem gen-v1` is its only entry point.
#[allow(dead_code)]
mod lab_v1;
mod labcal;
#[allow(dead_code)]
mod lane_clause;
/// THE LEARNED QUERY-EXPANSION LANE (see lib.rs entry and the design note).
mod lane_expand;
/// THE KURAMOTO PHASE-COUPLING LANE (see lib.rs entry and the prereg).
mod lane_kuramoto;
/// THE NEED-PRIOR LANE (see lib.rs entry and the prereg). PORTED verbatim from the original
/// lane_prior.rs: frozen FSRS w-vector, NOW_REF, SHUFFLE_SEED, MAGIC all unchanged.
mod lane_prior;
mod lane_rerank;
#[allow(dead_code)]
mod lane_variant;
mod lanes_dedup;
mod lanes_f2f3;
mod lanes_reserved;
mod lanes_s2;
mod lanes_temporal;
mod lanes_window;
mod lesson_memory;
mod lineage;
/// Build row I-9: native MCP over stdio, entered via `augmem --mcp`.
mod mcp;
mod memory_record;
mod mods;
mod myelination;
mod navigation;
mod node;
mod organization;
mod owner;
mod p4_completion;
mod p4_real;
mod p4d;
mod p4f;
#[allow(dead_code)]
mod partial_slice;
mod paths;
mod paths_live;
mod propose;
mod reach;
mod recall_adjust;
mod recall_feedback;
/// THE FIRST-TOUCH ALIAS-CAPTURE TOOL ("autocorrect seam"): appends the
/// resolved user phrasing to a node's content at resolution time. One line per alias, learned once,
/// forever; idempotent by construction.
mod resolve;
#[allow(dead_code)]
mod rm2_diag;
#[allow(dead_code)]
mod rm3_ctx;
mod scripted_tools;
mod shadow;
mod ship;
mod skills;
mod sleep;
mod srs;
mod srs_weld;
mod store;
mod supersede;
mod tagsfiles;
mod temporal_events;
mod tiers;
mod topology;
mod tune;
mod turn_context;
mod twin;
mod twincensus;
mod twinkey;
mod twinlink;
mod vault_export;
mod vault_import;
mod verify;
mod vf_backfill;
mod wiki_sync;
mod wire;

/// relations-populate (bin tree mirrors lib).
mod relations_populate;

// A9: the bin's test build needs this module; the release binary does not compile it.
#[cfg(test)]
mod ppr_relations;

/// S2-dense second stage (bin tree mirrors the lib registration).
mod lanes_dense;
mod organize_backfill;
mod provenance;
mod recall_meta;
mod scoped;
mod session_trail;
mod srs_prior;
mod tuner;
#[path = "../../v3/src/mod.rs"]
mod v3;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn default_store() -> String {
    let dir = if cfg!(windows) {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .map(|p| p.join("augmem"))
    } else {
        None
    };
    dir.unwrap_or_else(|| {
        std::env::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".augmem")
    })
    .join("memory.store")
    .to_string_lossy()
    .into_owned()
}

fn usage_text() -> String {
    format!(
        "augmem {} -- local-first memory engine

USAGE:
  augmem start   [--store PATH] [--port N] [--profile production] [--port-file PATH] [--key-file PATH | --passphrase-file PATH]
                                                start the local HTTP API (loopback only)
  augmem --mcp   [--project ID] [--store PATH] [--profile production] [--key-file PATH | --passphrase-file PATH]
                                                run the Model Context Protocol server on stdio
  augmem hook    session-start|prompt|pre-compact|stop --client NAME [--store PATH] [--project ID]
  augmem init    --client claude|cursor|codex|windsurf|gemini|vscode [--root DIR] [--bin PATH] [--store PATH] [--vault-socket PATH] [--dry-run]
                                                configure MCP and rule files for supported CLI/IDE clients

  v0.5.3 OPERATING LAYER (ZERO-LLM WIKI, GOVERNANCE, SELF-MAINTENANCE & TOOLS):
  augmem sync-repo <DIR|HTTPS_URL> [--store PATH] [--project ID] [--name SLUG] [--core-only] [--git-log N] [--dry-run]
                                                index Markdown docs (wiki/*), SKILL.md playbooks (skills/<slug>), and git log (git/*)
  augmem seed-skills [--store PATH] [--project ID]
  augmem seed-rules [--store PATH] [--project ID]
                                                idempotently pin the 6 standing Perfect Memory operating rules
  augmem bootstrap  [--store PATH] [--project ID] [--k N] [--json]
                                                print deterministic session-start packet (pinned, active decisions, wikis, skills)
  augmem decide     \"Decision...\" [--store PATH] [--project ID] [--supersedes ID,ID]
                                                record a binding decision with conflict guard (exit 3 on overlap)
  augmem pin        \"Rule...\" [--store PATH] [--project ID]
                                                pin a permanent standing rule (idempotent)
  augmem board      [--store PATH] [--project ID] [--out BOARD.md] [--json]
                                                evaluate the 7-invariant Memory Health Board (exit 1 if violated)
  augmem upkeep     [--store PATH] [--project ID] [--dry-run]
                                                link Supersedes chains, fold recall feedback, and reversibly demote duplicates
  augmem drill      [--store PATH]              run a blind copy-and-restore parity drill (DRILL_OK + SHA-256 receipt)
  augmem maintain   [--store PATH] [--project ID] [--repo DIR]... [--now NOW.md] [--board-out BOARD.md] [--skip-drill] [--reencode-on-era-mismatch]
                                                one-command self-maintenance (upkeep + repo sync + compact-now + drill + board)
  augmem compact-now --file NOW.md [--archive PATH] [--max-bytes 3800] [--dry-run]
                                                lossless <4 KB NOW.md compaction with mechanical receipt token conservation
  augmem dm         send --to AGENT --from AGENT --text \"...\" [--store PATH] | inbox --for AGENT [--limit N]
                                                caller-attributed async cross-agent DM bus with SHA-256 receipts
  augmem handoff    --topic SLUG --from AGENT --summary \"...\" [--next \"...\"] [--store PATH]
                                                save a structured cross-session handoff packet
  augmem rate       --op rate|inspect|undo|reset [--record ID] [--verdict useful|wrong|stale|irrelevant] [--correct-id ID] [--project ID] [--store PATH]
                                                reversible auto-learning recall ranking loop (logs in feedback/ratings)
  augmem tools      list | describe NAME | schema NAME | doctor | run NAME [ARGS.json|-]
                                                run the 22 built-in deterministic (no model calls) statistical and debugging scripted tools
  augmem encrypt-store --store PATH (--key-file PATH | --passphrase-file PATH | --generate-key PATH)
                                                migrate unencrypted v1 store to encrypted augmem.dbf v2 (engine stopped)
  augmem rekey   --store PATH (--old-key-file PATH | --old-passphrase-file PATH | --old-keychain | --from-plaintext)
                              (--new-key-file PATH | --new-passphrase-file PATH | --generate-new-key PATH | --new-keychain | --to-plaintext)
                                                atomically encrypt v1->v2, rotate v2->v2 (KEK/DEK/store_uuid), or decrypt v2->v1 (0600, engine stopped)
  augmem keygen  --out PATH                     generate a 0600 256-bit key file (never prints key bytes)
  augmem paths-backfill [--store PATH] [--dry-run] [--mark-only] [--readonly-file F] [--hash-only]
                                                rebuild derived path/tier index tables (store offline)
  augmem edges-backfill [--store PATH] [--dry-run] [--readonly-file F] [--no-verify]
                                                rebuild derived relationship edge tables (store offline)
  augmem organize-backfill [--store PATH] [--dry-run] [--apply] [--tenant T] [--report OUT]
                                                run deterministic organization backfill on an offline store copy
  augmem vault-export --store X --out DIR [--dry-run] [--limit N] [--no-edges] [--locked-ns a,b]
                                                export records to a Markdown/Obsidian folder (read-only)
  augmem vault-import --store X --in DIR --proposals OUT.jsonl
                                                parse Markdown vault edits into reviewable proposals (read-only)
  augmem health  [--store PATH]              inspect store health and print summary (exit 0 or 1)
  augmem backup  --quiescent --to PATH --store PATH [--allow-root D] [--protect D]   create a locked, verified offline snapshot
  augmem verify-store --store PATH [--against PATH] [--expect-nodes N] [--expect-stamp N] [--expect-digest H]   verify store integrity (read-only)
  augmem --version | -V                      print engine version (no store access required)
  augmem version [--store PATH]              print engine version and store format details

  augmem selftest                            run built-in self-checks
  augmem eval-score --manifest F --manifest-blake3 H --observations F --sources F
  augmem eval <score|init|fold|status|due> --option value ...
                                                run offline evaluation commands against an isolated store
  augmem knowledge reason --bundle F --bundle-blake3 H --snapshot F --snapshot-blake3 H
                                                evaluate reviewed premises against a read-only snapshot
  augmem ingest  --from F.jsonl [--store P]  ingest JSONL records into a local store
  augmem encode  [--store P] [--only-missing] compute vector embeddings for stored records
                                                (--only-missing skips records already encoded)
  augmem query   \"text\" [--k N]              search the store and return ranked results
  augmem slatecensus --queries F [--k N]     inspect recall slot composition across queries
  augmem bench    --store P --suite lme|locomo   run retrieval benchmarks on an isolated test store
                     [--k 6] [--mmr] [--b V] [--prior V]

Defaults: --port {}  (pass --store PATH to select your local store file)

Store format: native single-file store (default); --native and --backend native are aliases.
Legacy directories require offline migration; --backend lmdb is refused.
All network listeners bind strictly to loopback (127.0.0.1).",
        env!("CARGO_PKG_VERSION"),
        wire::DEFAULT_PORT
    )
}

fn usage() -> ! {
    eprint!("{}", usage_text());
    std::process::exit(2)
}

fn help(args: &[String]) -> ! {
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let text = match cmd {
        "encode" => "augmem encode [--store PATH] [--batch N] [--only-missing | --force]\n                   [--dump-units PATH] [--fit-mu] [--sample N]\n\nEncode every live scoring unit in the selected native store with the configured encoder.\n--only-missing skips units that already carry this exact representation era.\n--dump-units writes the exact prepared text without invoking the encoder.\n--fit-mu embeds a deterministic sample and writes the configured centering mean.\nThis command does not support filtering by namespace.\n",
        "ingest" => "augmem ingest --from PATH.jsonl [--store PATH] [--conf PATH] [--batch N]\n\nIngest JSONL documents into a native store, applying configured classification and chunking.\n",
        "query" => "augmem query \"TEXT\" [--store PATH] [--k N] [--backend native]\n\nSearch the selected native store and return ranked evidence rows.\n",
        "encrypt-store" => "augmem encrypt-store --store PATH (--key-file PATH | --passphrase-file PATH | --generate-key PATH | --keychain)\n\nAtomically migrate an existing unencrypted v0/v1 store to encrypted augmem.dbf v2 (XChaCha20-Poly1305 per-page AEAD).\nStop the serving engine first; refuses if a writer lock is held or if the store is already encrypted.\nEnv alternatives: AUGMEM_KEY_FILE, AUGMEM_PASSPHRASE_FILE, AUGMEM_PASSPHRASE, AUGMEM_KEYCHAIN=1.\n",
        "rekey" => "augmem rekey --store PATH (--old-key-file PATH | --old-passphrase-file PATH | --old-keychain | --from-plaintext) (--new-key-file PATH | --new-passphrase-file PATH | --generate-new-key PATH | --new-keychain | --to-plaintext)\n\nAtomically migrate or rotate store encryption while preserving 0600 owner-only permissions and running full pre-rename byte-for-byte integrity verification:\n  - Plaintext v1 -> encrypted v2: pass --from-plaintext with --new-key-file, --new-passphrase-file, --generate-new-key, or --new-keychain\n  - Encrypted v2 -> encrypted v2: pass --old-* and --new-* (rotates KEK/KDF, store_uuid, DEK, and all page nonces)\n  - Encrypted v2 -> plaintext v1: pass --old-* with --to-plaintext\nStop the serving engine first; refuses if an exclusive writer lock is held or credentials are invalid.\nEnv alternatives: AUGMEM_OLD_KEY_FILE, AUGMEM_OLD_PASSPHRASE_FILE, AUGMEM_OLD_PASSPHRASE, AUGMEM_OLD_KEYCHAIN=1, AUGMEM_NEW_KEY_FILE, AUGMEM_NEW_PASSPHRASE_FILE, AUGMEM_NEW_PASSPHRASE, AUGMEM_NEW_KEYCHAIN=1.\n",
        "keygen" => "augmem keygen --out PATH\n\nGenerate a fresh 256-bit random key file (64 hex chars, mode 0600, refuses overwrite).\nNever prints key material to stdout or stderr.\n",
        _ => print_top_level_help(),
    };
    print!("{text}");
    std::process::exit(0)
}

fn print_top_level_help() -> ! {
    print!("{}", usage_text());
    std::process::exit(0)
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    // Last occurrence wins so explicit trailing flags (e.g. Docker/OCI `run` args)
    // override any earlier default. Supports both `--flag VALUE` and `--flag=VALUE`.
    for i in (0..args.len()).rev() {
        let a = &args[i];
        if a == flag {
            if let Some(val) = args.get(i + 1) {
                return Some(val.clone());
            }
        } else if let Some(rest) = a.strip_prefix(flag) {
            if let Some(val) = rest.strip_prefix('=') {
                return Some(val.to_string());
            }
        }
    }
    None
}

const MAX_CLI_IO_BYTES: u64 = 128 * 1024 * 1024;

fn cli_ensure_non_symlink_parent(parent: &Path) -> std::io::Result<()> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    match std::fs::symlink_metadata(parent) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.file_type().is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing symlink or non-directory parent: {}",
                        parent.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(parent)?;
        }
        Err(e) => return Err(e),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)?;
    }
    Ok(())
}

fn cli_read_regular_bytes_nofollow(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing non-regular file: {}", path.display()),
        ));
    }
    if meta.len() > MAX_CLI_IO_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds {MAX_CLI_IO_BYTES} bytes: {}", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
    file.take(MAX_CLI_IO_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_CLI_IO_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds {MAX_CLI_IO_BYTES} bytes: {}", path.display()),
        ));
    }
    Ok(buf)
}

fn cli_read_regular_utf8_nofollow(path: &Path) -> std::io::Result<String> {
    let bytes = cli_read_regular_bytes_nofollow(path)?;
    String::from_utf8(bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

fn cli_write_regular_nofollow(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing symlink or non-regular output: {}", path.display()),
            ));
        }
    }
    if let Some(parent) = path.parent() {
        cli_ensure_non_symlink_parent(parent)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = opts.open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing non-regular output: {}", path.display()),
        ));
    }
    f.write_all(data)?;
    f.sync_all()?;
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(d) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)
        {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

fn arg_value_strict(args: &[String], flag: &str) -> Result<Option<String>, String> {
    // Distinguish a flag supplied without a value (e.g. trailing `--rating-id`) from
    // an omitted optional flag so destructive/mutating operations never silently fall
    // back to a default target.
    for i in (0..args.len()).rev() {
        let a = &args[i];
        if a == flag {
            return match args.get(i + 1) {
                Some(val) => Ok(Some(val.clone())),
                None => Err(format!("{flag} requires a value")),
            };
        } else if let Some(rest) = a.strip_prefix(flag) {
            if let Some(val) = rest.strip_prefix('=') {
                return Ok(Some(val.to_string()));
            }
        }
    }
    Ok(None)
}

fn arg_values(args: &[String], flag: &str) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter(|(_, a)| a.as_str() == flag)
        .filter_map(|(i, _)| args.get(i + 1))
        .cloned()
        .collect()
}

fn env_nonempty(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn env_truthy(k: &str) -> bool {
    matches!(
        std::env::var(k)
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn store_file_path_for_keychain(raw_path: &Path) -> PathBuf {
    if raw_path.is_dir() {
        raw_path.join("store.mdbx")
    } else if raw_path.exists()
        || raw_path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.ends_with(".mdbx"))
    {
        raw_path.to_path_buf()
    } else {
        raw_path.join("store.mdbx")
    }
}

/// MB: `backup --quiescent --store S --to D` (env fallbacks: AUGMEM_BACKUP_SOURCE/_TO/_ALLOW_ROOT,
/// AUGMEM_PROTECTED_ROOTS). `--quiescent` stays REQUIRED (existing contract, pinned by
/// tests/native_policy.rs): it is the operator's acknowledgement that the engine is stopped. The
/// tool does not trust it: it takes the store writer lock itself and refuses a live engine.
fn backup_cli(args: &[String]) {
    if !args.iter().any(|a| a == "--quiescent") {
        eprintln!("backup requires --quiescent: stop all writers first; native online snapshots are not supported (the tool also refuses a live engine by taking the store writer lock)");
        std::process::exit(2);
    }
    let Some(src) =
        arg_value(args, "--store").or_else(|| encode::env_augmem_or_legacy("BACKUP_SOURCE"))
    else {
        eprintln!(
            "backup requires --store PATH or AUGMEM_BACKUP_SOURCE (no default store, no lab fence)"
        );
        std::process::exit(2);
    };
    let Some(to) = arg_value(args, "--to").or_else(|| encode::env_augmem_or_legacy("BACKUP_TO"))
    else {
        eprintln!("backup requires --to PATH or AUGMEM_BACKUP_TO");
        std::process::exit(2);
    };
    let mut o =
        backup::BackupOptions::from_lookup(&PathBuf::from(src), &PathBuf::from(to), &env_nonempty);
    if let Some(r) = arg_value(args, "--allow-root") {
        o.allow_root = Some(PathBuf::from(r));
    }
    o.protected_roots
        .extend(arg_values(args, "--protect").into_iter().map(PathBuf::from));
    o.holder_scan = !args.iter().any(|a| a == "--no-holder-scan");
    o.refuse_torn_tail = args.iter().any(|a| a == "--refuse-torn-tail");
    o.skip_source_logical = args.iter().any(|a| a == "--skip-source-logical");
    match backup::backup_store(&o) {
        Ok(receipt) => println!("{}", serde_json::to_string(&receipt).unwrap()),
        Err(error) => {
            eprintln!("backup refused/failed: {error}");
            std::process::exit(1);
        }
    }
}

/// MB: read-only `verify-store` (also reached as `verify --store P`; plain `verify` keeps the old battery).
fn verify_store_cli(args: &[String]) {
    let Some(store) =
        arg_value(args, "--store").or_else(|| encode::env_augmem_or_legacy("VERIFY_STORE"))
    else {
        eprintln!("verify-store requires --store PATH or AUGMEM_VERIFY_STORE");
        std::process::exit(2);
    };
    let num = |f: &str| {
        arg_value(args, f).map(|v| {
            v.parse::<u64>().unwrap_or_else(|_| {
                eprintln!("{f} must be an unsigned integer");
                std::process::exit(2)
            })
        })
    };
    let mut v = backup::VerifyOptions::new(&PathBuf::from(store));
    v.against = arg_value(args, "--against").map(PathBuf::from);
    v.file_digest = args.iter().any(|a| a == "--file-digest");
    v.expect_nodes = num("--expect-nodes");
    v.expect_stamp = num("--expect-stamp");
    v.expect_content_blake3 = arg_value(args, "--expect-digest");
    v.expect_file_blake3 = arg_value(args, "--expect-file-blake3");
    v.require_quiescent = args.iter().any(|a| a == "--require-quiescent");
    match backup::verify_store(&v) {
        Ok(report) => println!("{}", serde_json::to_string(&report).unwrap()),
        Err(error) => {
            eprintln!("verify-store FAILED: {error}");
            std::process::exit(1);
        }
    }
}

/// THE CERTIFIED RECALL SWITCHES AS THIS BINARY'S DEFAULTS. A switch that is set in the
/// environment, to any value, is left alone. `SUBSTRATE_DEFAULTS=off` leaves all of them alone, and
/// the engine then behaves as its source always did with nothing set.
///
/// Why: customer engines are started by a reviewed tool that sets a fixed list of settings and none of these, so
/// those accounts ran without the switches the gate certifies. Measured the same day on 2 CPUs, no reranker:
/// LoCoMo dev top 5: 125 of 272 without them, 204 with them; a frozen copy of a real store: 53 of 60 against 57.
/// They cost no time (plain search stays at about 60 ms). The reranker is NOT among them: it needs its model
/// files and seconds per recall, and stays off unless SUBSTRATE_KALM_RERANK is set.
const BAKED_DEFAULTS: &[(&str, &str)] = &[
    ("SUBSTRATE_LANES_TEMPORAL", "1"),
    ("SUBSTRATE_S2", "1"),
    ("SUBSTRATE_S2_GUARD", "1"),
    ("SUBSTRATE_S2_POOL", "200"),
    ("SUBSTRATE_WINDOW_FILTER", "1"),
    ("SUBSTRATE_WINDOW_EXT", "1"),
];

fn apply_baked_defaults() {
    if std::env::var("SUBSTRATE_DEFAULTS").as_deref() == Ok("off") {
        return;
    }
    for (k, v) in BAKED_DEFAULTS {
        if std::env::var_os(k).is_none() {
            // first statement of main, before any thread exists
            #[allow(unused_unsafe)]
            unsafe {
                std::env::set_var(k, v);
            }
        }
    }
}

fn encode_cli(args: &[String], st: &mut store::Store, report: bool) {
    let choice = encode::EncoderChoice::from_env();
    let batch: usize = arg_value(args, "--batch")
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);

    // The scoring units, by the SAME rule `Index::build` uses: a chunked
    // parent is a container, not a candidate. Encoding containers would
    // spend the time and then never retrieve with it.
    let mut chunked_parents: std::collections::HashSet<u64> = std::collections::HashSet::new();
    st.for_each_node(&mut |n: node::Node| {
        if n.is_live() {
            if let Some(p) = n.parent {
                chunked_parents.insert(p);
            }
        }
        true
    })
    .unwrap_or_else(|e| {
        eprintln!("scan: {e}");
        std::process::exit(1)
    });

    let mut units: Vec<(u64, String)> = Vec::new();
    // THE ERA EACH UNIT ALREADY CARRIES, collected in the SAME scan that
    // builds the unit list so the two can never disagree about which
    // rows exist. `None` means no representation at all.
    let mut have_era: std::collections::HashMap<u64, Option<encode::EraId>> =
        std::collections::HashMap::new();
    // The recipe this run mints its era with, resolved ONCE: the era
    // record and the doc bytes both branch on the same string, so a
    // tags-bearing run (SUBSTRATE_TEXT_RECIPE=tags) mints a new era
    // and feeds the tags -- the two can never disagree (TFP-01 fix).
    let recipe = encode::EncoderEra::recipe_from_env();
    st.for_each_node(&mut |n: node::Node| {
        if n.is_live() && !chunked_parents.contains(&n.id) {
            have_era.insert(n.id, n.representation.as_ref().map(|r| r.era()));
            units.push((n.id, encode::doc_text_for_node(st, &n, recipe)));
        }
        true
    })
    .unwrap_or_else(|e| {
        eprintln!("scan: {e}");
        std::process::exit(1)
    });
    eprintln!(
        "{} scoring units ({} chunked parents excluded)",
        units.len(),
        chunked_parents.len()
    );

    // The GEOMETRY LANE must measure the texts this encoder actually
    // sees, not a re-derivation of them. Chunks exist only in the
    // store, so a measurement rebuilt from the source JSONL would be
    // measuring documents while the index holds chunks -- a different
    // population wearing the same name.
    if let Some(p) = arg_value(args, "--dump-units") {
        let mut buf = String::new();
        for (id, t) in &units {
            use std::fmt::Write as _;
            let _ = writeln!(
                buf,
                "{id}\t{}",
                t.replace('\\', "\\\\").replace('\n', "\\n")
            );
        }
        cli_write_regular_nofollow(Path::new(&p), buf.as_bytes()).unwrap_or_else(|e| {
            eprintln!("{p}: {e}");
            std::process::exit(1)
        });
        println!("{{\"units\":{},\"path\":\"{p}\"}}", units.len());
        return;
    }

    let Some(spec) = choice.spec() else {
        eprintln!("AUGMEM_ENCODER=none -- nothing to do");
        std::process::exit(0);
    };

    if args.iter().any(|a| a == "--fit-mu") {
        let n: usize = arg_value(args, "--sample")
            .and_then(|v| v.parse().ok())
            .unwrap_or(8000);
        // Deterministic spread over the corpus rather than the first N,
        // which on an id-ordered store would be one namespace.
        let stride = (units.len() / n.max(1)).max(1);
        let sample: Vec<&str> = units
            .iter()
            .step_by(stride)
            .take(n)
            .map(|(_, t)| t.as_str())
            .collect();
        eprintln!(
            "fitting mu on {} texts (stride {stride}) with {}",
            sample.len(),
            spec.model
        );
        let t0 = std::time::Instant::now();
        let c = encode::fit_centring_from_texts(&spec, &sample, batch).unwrap_or_else(|e| {
            eprintln!("fit-mu: {e}");
            std::process::exit(1)
        });
        let p = encode::mu_path();
        c.save(&p).unwrap_or_else(|e| {
            eprintln!("saving {}: {e}", p.display());
            std::process::exit(1)
        });
        println!(
            "{{\"mu_id\":\"{}\",\"fit_n\":{},\"dim\":{},\"path\":\"{}\",\"seconds\":{:.1}}}",
            c.id(),
            c.fit_n(),
            c.dim(),
            p.display(),
            t0.elapsed().as_secs_f64()
        );
        return;
    }

    let producer = format!("augmem/{} encode", env!("CARGO_PKG_VERSION"));
    let mut enc = match encode::open_encoder(choice, &producer, &encode::now_utc()) {
        Ok(Some(e)) => e,
        Ok(None) => {
            eprintln!("no encoder configured");
            std::process::exit(0)
        }
        Err(e) => {
            eprintln!("encoder: {e}");
            std::process::exit(1)
        }
    };
    let era = enc.era().clone();
    eprintln!(
        "era {} model {} cap {} (native ctx {}) norm {:?}",
        era.id(),
        era.model,
        era.input_cap_tokens,
        era.model_native_ctx,
        era.normalisation
    );
    encode::store_era(st, &era).unwrap_or_else(|e| {
        eprintln!("era: {e}");
        std::process::exit(1)
    });

    // ----------------------------------------------------------------
    // --only-missing -- ENCODE THE ROWS THAT HAVE NO VECTOR IN THIS ERA,
    // AND LEAVE EVERY OTHER ROW BYTE-UNTOUCHED.
    //
    // WHY IT EXISTS. Adding a partition to a store that is already
    // encoded left 47,549 of 101,697 scoring units without a vector,
    // and the only way to fill them was a full re-encode: 2.7 hours, of
    // which 1.6 hours re-derives vectors that already exist. That is
    // not merely slow -- it REWRITES the already-encoded partition, so
    // the incremental run can no longer claim it left the old half
    // alone, and a later comparison of the two halves is comparing one
    // half against a rewritten copy of itself.
    //
    // THE TEST IS THE ERA, NOT THE PRESENCE OF BYTES. `EraId` is
    // content-addressed over everything that affects comparability
    // (model, dim, cap, normalisation), so a vector from a DIFFERENT
    // era is not a vector this run can leave in place -- it is a stale
    // one that must be replaced. `Some(other_era)` therefore re-encodes,
    // exactly as `None` does. Only an exact era match is skipped.
    //
    // IT IS OPT-IN, and deliberately. The default remains a full
    // re-encode: a flag that silently skipped rows would be the quiet
    // path to a half-encoded store that reports success, which is the
    // empty-index-rebuilt-successfully failure wearing a new
    // hat. A run that skips anything says so on stderr and puts the
    // counts in the receipt.
    // ----------------------------------------------------------------
    let only_missing = !has_flag(args, "--force") && args.iter().any(|a| a == "--only-missing");
    let units_total = units.len();
    let mut skipped_same_era = 0usize;
    if only_missing {
        let want = era.id();
        units.retain(|(id, _)| {
            let keep = encode::needs_encoding(have_era.get(id).copied().flatten(), want);
            if !keep {
                skipped_same_era += 1;
            }
            keep
        });
        eprintln!(
            "--only-missing: {} of {units_total} units already carry era {}; encoding {}",
            skipped_same_era,
            want,
            units.len()
        );
        if units.is_empty() {
            eprintln!("nothing to encode -- every unit already carries this era");
        }
    }

    let t0 = std::time::Instant::now();
    let mut done = 0usize;
    let mut rep_bytes = 0usize;
    for group in units.chunks(batch) {
        let texts: Vec<&str> = group.iter().map(|(_, t)| t.as_str()).collect();
        let reps = enc.encode(&texts).unwrap_or_else(|e| {
            eprintln!("\nencode: {e}");
            std::process::exit(1)
        });
        for ((id, _), rep) in group.iter().zip(reps) {
            let mut n = match st.get_node(*id) {
                Ok(Some(n)) => n,
                _ => continue,
            };
            rep_bytes += rep.bytes_len();
            n.representation = Some(rep);
            st.put_node(&n).unwrap_or_else(|e| {
                eprintln!("\nput: {e}");
                std::process::exit(1)
            });
        }
        done += group.len();
        // COMMIT CADENCE: commit() appends a FULL directory chain (~27B x live records).
        // Committing every batch made the 655k-node canon encode write ~390GB of dir pages
        // — O(N^2) in commits. One commit per 4096 units bounds total dir-chain bytes to
        // ~4GB for the full canon while still acking crash recovery every ~80s at encode
        // speed.
        if done % 4096 < group.len() {
            st.commit().unwrap_or_else(|e| {
                eprintln!("\ncommit: {e}");
                std::process::exit(1)
            });
        }
        let el = t0.elapsed().as_secs_f64();
        eprint!(
            "\r  {done}/{} units  {:.1}/s  eta {:.0}s        ",
            units.len(),
            done as f64 / el.max(1e-9),
            (units.len() - done) as f64 / (done as f64 / el.max(1e-9)).max(1e-9)
        );
    }
    // FINAL COMMIT: the cadence gate above can leave the last <4096 units staged but
    // unacked; a kill here would silently drop them. Always ack once at the end.
    st.commit().unwrap_or_else(|e| {
        eprintln!("\nfinal commit: {e}");
        std::process::exit(1)
    });
    let secs = t0.elapsed().as_secs_f64();
    let s = enc.stats();
    let (rows, enc_secs, tok_max, tok_sum) = (s.rows, s.encode_secs, s.tok_max_seen, s.tok_sum);
    eprintln!("\r  done{:40}", "");
    // SERIALISED, NOT HAND-ASSEMBLED. until a later revision this was a
    // format! string that interpolated the bare token
    // UNKNOWN-CAP-REACHED into the `truncated_rows` slot, unquoted.
    // That made `encode.json` INVALID JSON, the watcher that fills
    // the encode report died on it ("Expecting value: line 1 column
    // 239"), and the section was left saying the encode never wrote a
    // receipt — when it had, and the encode had in fact completed
    // 59,504/59,504. A receipt nobody can parse is worse than no
    // receipt, because it reads as absence rather than as breakage.
    //
    // And the value was never unknown: the sidecar counts n_at_cap on
    // every batch and always did. It is now read.
    if !report {
        return;
    }
    println!(
        "{}",
        serde_json::json!({
            "era": era.id().to_string(),
            "model": era.model,
            // `units` is what THIS RUN was asked to encode. Under
            // --only-missing that is not the corpus, so the corpus figure
            // and the skip count are both reported rather than left to be
            // inferred from a difference -- a receipt whose `units` silently
            // means two different things depending on a flag is how a
            // partial encode gets read as a complete one.
            "units": units.len(),
            "units_in_store": units_total,
            "only_missing": only_missing,
            "skipped_same_era": skipped_same_era,
            "encoded": done,
            "dim": era.dim,
            "cap_tokens": era.input_cap_tokens,
            "native_ctx": era.model_native_ctx,
            "cap_is_inert": era.cap_is_inert(),
            "tok_max_seen": tok_max,
            "tok_mean": if rows > 0 { tok_sum as f64 / rows as f64 } else { 0.0 },
            "truncated_rows": s.n_at_cap,
            "wall_seconds": secs,
            "model_seconds": enc_secs,
            "units_per_s": done as f64 / secs.max(1e-9),
            "representation_bytes": rep_bytes,
            "text_recipe": era.text_recipe,
        })
    );
}

fn hook_response(args: &[String]) -> Option<serde_json::Value> {
    use client_init::ClientKind;
    use serde_json::json;
    use std::io::Read;
    if acl::enabled() {
        return None;
    }
    let client = ClientKind::parse(&arg_value(args, "--client")?).ok()?;
    let action = args.get(1)?.as_str();
    let index = ["session-start", "prompt", "pre-compact", "stop"]
        .iter()
        .position(|&a| a == action)?;
    let event = client_init::events(client)[index];
    if event.is_empty() {
        return None;
    }
    let path = PathBuf::from(
        arg_value(args, "--store")
            .or_else(|| env_nonempty("AUGMEM_STORE"))
            .unwrap_or_else(default_store),
    );
    let key = crypto::KeySource::from_cli_or_env(
        arg_value(args, "--key-file").as_deref(),
        arg_value(args, "--passphrase-file").as_deref(),
    )
    .ok()?;
    let store = store::Store::open_native_readonly_file_with_key(
        &store_file_path_for_keychain(&path),
        key.as_ref(),
    )
    .ok()?;
    let project = arg_value(args, "--project").or_else(|| env_nonempty("AUGMEM_PROJECT"));
    let pid = project.as_deref();
    if index >= 2 {
        let packet = governance::bootstrap(&store, pid, 5).ok()?;
        let msg = format!(
            "augmem: {} pinned rules and {} current decisions available via memory_bootstrap.",
            packet.pinned.len(),
            packet.active_decisions.len()
        );
        return Some(match client {
            ClientKind::Claude | ClientKind::Gemini => json!({"systemMessage":msg}),
            ClientKind::Cursor if action == "stop" => json!({}),
            _ => {
                eprintln!("{msg}");
                json!({})
            }
        });
    }
    let mut context = governance::bootstrap(&store, pid, 8).ok()?.markdown;
    if action == "prompt" {
        let input: serde_json::Value =
            serde_json::from_reader(std::io::stdin().take(262144)).ok()?;
        let prompt = input["prompt"]
            .as_str()
            .or_else(|| input["tool_info"]["user_prompt"].as_str())?;
        let hits = skills::match_store_skills(&store, prompt, pid, None).ok()?;
        if let Some(hints) = skills::format_skill_hints(&hits) {
            context = format!("{hints}\n{context}");
        }
    }
    context.truncate(context.floor_char_boundary(6000));
    Some(match client {
        ClientKind::Cursor if index == 0 => json!({"additional_context":context}),
        ClientKind::Cursor => json!({"continue":true}),
        ClientKind::Windsurf => json!({}),
        ClientKind::Vscode => json!({"additionalContext":context}),
        ClientKind::Gemini => json!({"hookSpecificOutput":{"additionalContext":context}}),
        _ => json!({"hookSpecificOutput":{"hookEventName":event,"additionalContext":context}}),
    })
}

fn main() {
    // Bridge existing internal readers before defaults or worker threads start.
    for suffix in include_str!("legacy_env.txt").lines() {
        if let Some(value) = std::env::var_os(format!("AUGMEM_{suffix}")) {
            std::env::set_var(format!("SUBSTRATE_{suffix}"), value);
        }
    }
    apply_baked_defaults();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|s| s == "hook") && !has_flag(&args, "--help") {
        let (send, recv) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new().spawn(move || {
            let _ = send.send(hook_response(&args));
        });
        let response = recv
            .recv_timeout(std::time::Duration::from_millis(1400))
            .ok()
            .flatten()
            .unwrap_or_else(|| serde_json::json!({}));
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), "{response}");
        return;
    }
    // Help must be handled before option parsing, store-path selection, or any
    // command branch that can open a store or load an encoder. In particular,
    // `augmem encode --help` is a documentation request, never an encode.
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-V") {
        println!("augmem {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        help(&args);
    }
    let cmd = args.first().map(String::as_str).unwrap_or("");
    // Native is the only operational backend. --native is a compatibility alias.
    // Legacy access belongs to explicitly enabled offline migration tooling.
    let mut backend = None;
    for (i, arg) in args.iter().enumerate() {
        let value = if arg == "--backend" {
            Some(args.get(i + 1).map(String::as_str).unwrap_or(""))
        } else {
            arg.strip_prefix("--backend=")
        };
        if let Some(value) = value {
            if value != "native" || backend.is_some() {
                eprintln!("augmem: invalid or repeated --backend; expected native (LMDB requires offline migration)");
                std::process::exit(2);
            }
            backend = Some(value);
        }
    }
    let store_path = PathBuf::from(
        arg_value(&args, "--store")
            .or_else(|| env_nonempty("AUGMEM_STORE"))
            .unwrap_or_else(default_store),
    );
    let port: u16 = arg_value(&args, "--port")
        .and_then(|p| p.parse().ok())
        .unwrap_or(wire::DEFAULT_PORT);

    if cmd == "keygen" {
        let Some(out) = arg_value(&args, "--out") else {
            eprintln!("augmem keygen: requires --out PATH");
            std::process::exit(2);
        };
        if let Err(e) = crypto::generate_key_file(Path::new(&out)) {
            eprintln!("augmem keygen: {e}");
            std::process::exit(1);
        }
        println!(
            "{}",
            serde_json::json!({
                "generated": true,
                "path": out,
                "bits": 256,
                "mode": "0600"
            })
        );
        return;
    }

    if cmd == "encrypt-store" {
        let Some(store_arg) = arg_value(&args, "--store") else {
            eprintln!("augmem encrypt-store: requires --store PATH");
            std::process::exit(2);
        };
        let gen_key = arg_value(&args, "--generate-key");
        let cli_key_file = arg_value(&args, "--key-file");
        let cli_pass_file = arg_value(&args, "--passphrase-file");
        let use_keychain = has_flag(&args, "--keychain") || env_truthy("AUGMEM_KEYCHAIN");
        let raw_path = PathBuf::from(&store_arg);
        let file_path = if raw_path.is_dir() {
            raw_path.join("store.mdbx")
        } else {
            raw_path
        };

        if use_keychain {
            if gen_key.is_some()
                || cli_key_file.is_some()
                || cli_pass_file.is_some()
                || env_nonempty("AUGMEM_KEY_FILE").is_some()
                || env_nonempty("AUGMEM_PASSPHRASE_FILE").is_some()
                || env_nonempty("AUGMEM_PASSPHRASE").is_some()
            {
                eprintln!("augmem encrypt-store: --keychain cannot be combined with --generate-key, --key-file, --passphrase-file, or AUGMEM_KEY_FILE / AUGMEM_PASSPHRASE*");
                std::process::exit(2);
            }
            let provider = match keychain::OsKeychainProvider::detect() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("augmem encrypt-store: {e}");
                    std::process::exit(1);
                }
            };
            match provider.encrypt_store_with_keychain(&file_path) {
                Ok((rep, info)) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "encrypted": true,
                            "format": "augmem.dbf v2",
                            "cipher": "XChaCha20-Poly1305",
                            "kdf": rep.kdf,
                            "store_uuid": rep.store_uuid_hex,
                            "live_records": rep.live_records,
                            "old_bytes": rep.old_bytes,
                            "new_bytes": rep.new_bytes,
                            "keychain": {
                                "backend": info.backend,
                                "service": info.service,
                                "account": info.account,
                            }
                        })
                    );
                }
                Err(e) => {
                    eprintln!("augmem encrypt-store: {e}");
                    std::process::exit(1);
                }
            }
            return;
        }

        let key = if let Some(gen_path) = &gen_key {
            if cli_key_file.is_some() || cli_pass_file.is_some() {
                eprintln!("augmem encrypt-store: --generate-key cannot be combined with --key-file or --passphrase-file");
                std::process::exit(2);
            }
            if let Err(e) = crypto::generate_key_file(Path::new(gen_path)) {
                eprintln!("augmem encrypt-store: cannot generate key file: {e}");
                std::process::exit(1);
            }
            match crypto::KeySource::from_key_file(Path::new(gen_path)) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("augmem encrypt-store: cannot load generated key file: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            match crypto::KeySource::from_cli_or_env(
                cli_key_file.as_deref(),
                cli_pass_file.as_deref(),
            ) {
                Ok(Some(k)) => k,
                Ok(None) => {
                    eprintln!("augmem encrypt-store: requires --key-file PATH, --passphrase-file PATH, --generate-key PATH, --keychain, or AUGMEM_KEY_FILE / AUGMEM_PASSPHRASE_FILE / AUGMEM_PASSPHRASE / AUGMEM_KEYCHAIN=1");
                    std::process::exit(2);
                }
                Err(e) => {
                    eprintln!("augmem encrypt-store: {e}");
                    std::process::exit(2);
                }
            }
        };
        match augmemdb::AugmemDb::encrypt_store(&file_path, &key) {
            Ok(rep) => {
                println!(
                    "{}",
                    serde_json::json!({
                        "encrypted": true,
                        "format": "augmem.dbf v2",
                        "cipher": "XChaCha20-Poly1305",
                        "kdf": rep.kdf,
                        "store_uuid": rep.store_uuid_hex,
                        "live_records": rep.live_records,
                        "old_bytes": rep.old_bytes,
                        "new_bytes": rep.new_bytes,
                    })
                );
            }
            Err(e) => {
                eprintln!("augmem encrypt-store: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    if cmd == "rekey" {
        let Some(store_arg) = arg_value(&args, "--store") else {
            eprintln!("augmem rekey: requires --store PATH");
            std::process::exit(2);
        };
        let from_plaintext = has_flag(&args, "--from-plaintext");
        let to_plaintext = has_flag(&args, "--to-plaintext");
        let old_key_file = arg_value(&args, "--old-key-file");
        let old_pass_file = arg_value(&args, "--old-passphrase-file");
        let old_keychain = has_flag(&args, "--old-keychain") || env_truthy("AUGMEM_OLD_KEYCHAIN");
        let new_key_file = arg_value(&args, "--new-key-file");
        let new_pass_file = arg_value(&args, "--new-passphrase-file");
        let gen_new_key = arg_value(&args, "--generate-new-key");
        let new_keychain = has_flag(&args, "--new-keychain") || env_truthy("AUGMEM_NEW_KEYCHAIN");

        if from_plaintext && to_plaintext {
            eprintln!("augmem rekey: --from-plaintext and --to-plaintext cannot be combined");
            std::process::exit(2);
        }

        let raw_path = PathBuf::from(&store_arg);
        let file_path = if raw_path.is_dir() {
            raw_path.join("store.mdbx")
        } else {
            raw_path
        };

        // Mode A: Plaintext v1 -> Encrypted v2 (`--from-plaintext`)
        if from_plaintext {
            if old_keychain
                || old_key_file.is_some()
                || old_pass_file.is_some()
                || env_nonempty("AUGMEM_OLD_KEY_FILE").is_some()
                || env_nonempty("AUGMEM_OLD_PASSPHRASE_FILE").is_some()
                || env_nonempty("AUGMEM_OLD_PASSPHRASE").is_some()
            {
                eprintln!("augmem rekey: --from-plaintext cannot be combined with --old-key-file, --old-passphrase-file, --old-keychain, or AUGMEM_OLD_*");
                std::process::exit(2);
            }
            if new_keychain {
                if gen_new_key.is_some()
                    || new_key_file.is_some()
                    || new_pass_file.is_some()
                    || env_nonempty("AUGMEM_NEW_KEY_FILE").is_some()
                    || env_nonempty("AUGMEM_NEW_PASSPHRASE_FILE").is_some()
                    || env_nonempty("AUGMEM_NEW_PASSPHRASE").is_some()
                {
                    eprintln!("augmem rekey: --new-keychain cannot be combined with --new-key-file, --new-passphrase-file, --generate-new-key, or AUGMEM_NEW_*");
                    std::process::exit(2);
                }
                let provider = match keychain::OsKeychainProvider::detect() {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("augmem rekey: {e}");
                        std::process::exit(1);
                    }
                };
                match provider.encrypt_store_with_keychain(&file_path) {
                    Ok((rep, info)) => {
                        println!(
                            "{}",
                            serde_json::json!({
                                "rekeyed": true,
                                "mode": "plaintext-to-encrypted",
                                "format": "augmem.dbf v2",
                                "cipher": "XChaCha20-Poly1305",
                                "old_kdf": "plaintext-v1",
                                "new_kdf": rep.kdf,
                                "new_store_uuid": rep.store_uuid_hex,
                                "live_records": rep.live_records,
                                "old_bytes": rep.old_bytes,
                                "new_bytes": rep.new_bytes,
                                "keychain": {
                                    "backend": info.backend,
                                    "service": info.service,
                                    "account": info.account,
                                }
                            })
                        );
                    }
                    Err(e) => {
                        eprintln!("augmem rekey: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            let new_key = if let Some(gen_path) = &gen_new_key {
                if new_key_file.is_some()
                    || new_pass_file.is_some()
                    || env_nonempty("AUGMEM_NEW_KEY_FILE").is_some()
                    || env_nonempty("AUGMEM_NEW_PASSPHRASE_FILE").is_some()
                    || env_nonempty("AUGMEM_NEW_PASSPHRASE").is_some()
                {
                    eprintln!("augmem rekey: --generate-new-key cannot be combined with --new-key-file, --new-passphrase-file, or AUGMEM_NEW_*");
                    std::process::exit(2);
                }
                if let Err(e) = augmemdb::AugmemDb::verify_plaintext_source(&file_path) {
                    eprintln!("augmem rekey: {e}");
                    std::process::exit(1);
                }
                if let Err(e) = crypto::generate_key_file(Path::new(gen_path)) {
                    eprintln!("augmem rekey: cannot generate new key file: {e}");
                    std::process::exit(1);
                }
                match crypto::KeySource::from_key_file(Path::new(gen_path)) {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("augmem rekey: cannot load generated new key file: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                match crypto::KeySource::from_scoped_cli_or_env(
                    new_key_file.as_deref(),
                    new_pass_file.as_deref(),
                    "AUGMEM_NEW_KEY_FILE",
                    "AUGMEM_NEW_PASSPHRASE_FILE",
                    "AUGMEM_NEW_PASSPHRASE",
                    "new",
                ) {
                    Ok(Some(k)) => k,
                    Ok(None) => {
                        eprintln!("augmem rekey: --from-plaintext requires --new-key-file PATH, --new-passphrase-file PATH, --generate-new-key PATH, --new-keychain, or AUGMEM_NEW_*");
                        std::process::exit(2);
                    }
                    Err(e) => {
                        eprintln!("augmem rekey: {e}");
                        std::process::exit(2);
                    }
                }
            };
            match augmemdb::AugmemDb::encrypt_store(&file_path, &new_key) {
                Ok(rep) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "rekeyed": true,
                            "mode": "plaintext-to-encrypted",
                            "format": "augmem.dbf v2",
                            "cipher": "XChaCha20-Poly1305",
                            "old_kdf": "plaintext-v1",
                            "new_kdf": rep.kdf,
                            "new_store_uuid": rep.store_uuid_hex,
                            "live_records": rep.live_records,
                            "old_bytes": rep.old_bytes,
                            "new_bytes": rep.new_bytes,
                        })
                    );
                }
                Err(e) => {
                    eprintln!("augmem rekey: {e}");
                    std::process::exit(1);
                }
            }
            return;
        }

        let old_key = if old_keychain {
            if old_key_file.is_some()
                || old_pass_file.is_some()
                || env_nonempty("AUGMEM_OLD_KEY_FILE").is_some()
                || env_nonempty("AUGMEM_OLD_PASSPHRASE_FILE").is_some()
                || env_nonempty("AUGMEM_OLD_PASSPHRASE").is_some()
            {
                eprintln!("augmem rekey: --old-keychain cannot be combined with --old-key-file, --old-passphrase-file, or AUGMEM_OLD_*");
                std::process::exit(2);
            }
            let provider = match keychain::OsKeychainProvider::detect() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("augmem rekey: {e}");
                    std::process::exit(1);
                }
            };
            match provider.load_key_with_recovery(&file_path) {
                Ok((k, _)) => k,
                Err(e) => {
                    eprintln!("augmem rekey: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            match crypto::KeySource::from_scoped_cli_or_env(
                old_key_file.as_deref(),
                old_pass_file.as_deref(),
                "AUGMEM_OLD_KEY_FILE",
                "AUGMEM_OLD_PASSPHRASE_FILE",
                "AUGMEM_OLD_PASSPHRASE",
                "old",
            ) {
                Ok(Some(k)) => k,
                Ok(None) => {
                    eprintln!("augmem rekey: requires --old-key-file PATH, --old-passphrase-file PATH, --old-keychain, --from-plaintext, or AUGMEM_OLD_*");
                    std::process::exit(2);
                }
                Err(e) => {
                    eprintln!("augmem rekey: {e}");
                    std::process::exit(2);
                }
            }
        };

        // Mode C: Encrypted v2 -> Plaintext v1 (`--to-plaintext`)
        if to_plaintext {
            if new_keychain
                || gen_new_key.is_some()
                || new_key_file.is_some()
                || new_pass_file.is_some()
                || env_nonempty("AUGMEM_NEW_KEY_FILE").is_some()
                || env_nonempty("AUGMEM_NEW_PASSPHRASE_FILE").is_some()
                || env_nonempty("AUGMEM_NEW_PASSPHRASE").is_some()
            {
                eprintln!("augmem rekey: --to-plaintext cannot be combined with --new-key-file, --new-passphrase-file, --generate-new-key, --new-keychain, or AUGMEM_NEW_*");
                std::process::exit(2);
            }
            match augmemdb::AugmemDb::decrypt_store(&file_path, &old_key) {
                Ok(rep) => {
                    if old_keychain {
                        if let Ok(provider) = keychain::OsKeychainProvider::detect() {
                            let _ = provider.delete_slot_for_store(&file_path);
                        }
                    }
                    println!(
                        "{}",
                        serde_json::json!({
                            "rekeyed": true,
                            "mode": "encrypted-to-plaintext",
                            "format": "augmem.dbf v1",
                            "old_kdf": rep.old_kdf,
                            "new_kdf": "plaintext-v1",
                            "old_store_uuid": rep.old_store_uuid_hex,
                            "live_records": rep.live_records,
                            "old_bytes": rep.old_bytes,
                            "new_bytes": rep.new_bytes,
                            "key_memory_locked": rep.key_memory_locked,
                        })
                    );
                }
                Err(e) => {
                    eprintln!("augmem rekey: {e}");
                    std::process::exit(1);
                }
            }
            return;
        }

        if new_keychain {
            if gen_new_key.is_some()
                || new_key_file.is_some()
                || new_pass_file.is_some()
                || env_nonempty("AUGMEM_NEW_KEY_FILE").is_some()
                || env_nonempty("AUGMEM_NEW_PASSPHRASE_FILE").is_some()
                || env_nonempty("AUGMEM_NEW_PASSPHRASE").is_some()
            {
                eprintln!("augmem rekey: --new-keychain cannot be combined with --new-key-file, --new-passphrase-file, --generate-new-key, or AUGMEM_NEW_*");
                std::process::exit(2);
            }
            let provider = match keychain::OsKeychainProvider::detect() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("augmem rekey: {e}");
                    std::process::exit(1);
                }
            };
            match provider.rekey_store_to_keychain(&file_path, &old_key) {
                Ok((rep, info)) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "rekeyed": true,
                            "mode": "rotate",
                            "format": "augmem.dbf v2",
                            "cipher": "XChaCha20-Poly1305",
                            "old_kdf": rep.old_kdf,
                            "new_kdf": rep.new_kdf,
                            "old_store_uuid": rep.old_store_uuid_hex,
                            "new_store_uuid": rep.new_store_uuid_hex,
                            "live_records": rep.live_records,
                            "old_bytes": rep.old_bytes,
                            "new_bytes": rep.new_bytes,
                            "key_memory_locked": rep.key_memory_locked,
                            "keychain": {
                                "backend": info.backend,
                                "service": info.service,
                                "account": info.account,
                            }
                        })
                    );
                }
                Err(e) => {
                    eprintln!("augmem rekey: {e}");
                    std::process::exit(1);
                }
            }
            return;
        }

        let new_key = if let Some(gen_path) = &gen_new_key {
            if new_key_file.is_some()
                || new_pass_file.is_some()
                || env_nonempty("AUGMEM_NEW_KEY_FILE").is_some()
                || env_nonempty("AUGMEM_NEW_PASSPHRASE_FILE").is_some()
                || env_nonempty("AUGMEM_NEW_PASSPHRASE").is_some()
            {
                eprintln!("augmem rekey: --generate-new-key cannot be combined with --new-key-file, --new-passphrase-file, or AUGMEM_NEW_*");
                std::process::exit(2);
            }
            if let Err(e) = augmemdb::AugmemDb::verify_rekey_source(&file_path, &old_key) {
                eprintln!("augmem rekey: {e}");
                std::process::exit(1);
            }
            if let Err(e) = crypto::generate_key_file(Path::new(gen_path)) {
                eprintln!("augmem rekey: cannot generate new key file: {e}");
                std::process::exit(1);
            }
            match crypto::KeySource::from_key_file(Path::new(gen_path)) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("augmem rekey: cannot load generated new key file: {e}");
                    std::process::exit(1);
                }
            }
        } else {
            match crypto::KeySource::from_scoped_cli_or_env(
                new_key_file.as_deref(),
                new_pass_file.as_deref(),
                "AUGMEM_NEW_KEY_FILE",
                "AUGMEM_NEW_PASSPHRASE_FILE",
                "AUGMEM_NEW_PASSPHRASE",
                "new",
            ) {
                Ok(Some(k)) => k,
                Ok(None) => {
                    eprintln!("augmem rekey: requires --new-key-file PATH, --new-passphrase-file PATH, --generate-new-key PATH, --new-keychain, --to-plaintext, or AUGMEM_NEW_*");
                    std::process::exit(2);
                }
                Err(e) => {
                    eprintln!("augmem rekey: {e}");
                    std::process::exit(2);
                }
            }
        };

        match augmemdb::AugmemDb::rekey_store(&file_path, &old_key, &new_key) {
            Ok(rep) => {
                // Migrating out of OS keychain: remove old keychain slot only after atomic store rekey succeeded.
                if old_keychain {
                    if let Ok(provider) = keychain::OsKeychainProvider::detect() {
                        let _ = provider.delete_slot_for_store(&file_path);
                    }
                }
                println!(
                    "{}",
                    serde_json::json!({
                        "rekeyed": true,
                        "mode": "rotate",
                        "format": "augmem.dbf v2",
                        "cipher": "XChaCha20-Poly1305",
                        "old_kdf": rep.old_kdf,
                        "new_kdf": rep.new_kdf,
                        "old_store_uuid": rep.old_store_uuid_hex,
                        "new_store_uuid": rep.new_store_uuid_hex,
                        "live_records": rep.live_records,
                        "old_bytes": rep.old_bytes,
                        "new_bytes": rep.new_bytes,
                        "key_memory_locked": rep.key_memory_locked,
                    })
                );
            }
            Err(e) => {
                eprintln!("augmem rekey: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    // Resolve optional engine-process encryption key once from CLI flags or AUGMEM_* env.
    // Key material stays strictly inside this engine process and never crosses HTTP or MCP.
    let cli_key_file = arg_value(&args, "--key-file");
    let cli_pass_file = arg_value(&args, "--passphrase-file");
    let use_keychain = has_flag(&args, "--keychain") || env_truthy("AUGMEM_KEYCHAIN");
    let resolved_key = if use_keychain {
        if cli_key_file.is_some()
            || cli_pass_file.is_some()
            || env_nonempty("AUGMEM_KEY_FILE").is_some()
            || env_nonempty("AUGMEM_PASSPHRASE_FILE").is_some()
            || env_nonempty("AUGMEM_PASSPHRASE").is_some()
        {
            eprintln!("augmem: --keychain / AUGMEM_KEYCHAIN cannot be combined with --key-file, --passphrase-file, or AUGMEM_KEY_FILE / AUGMEM_PASSPHRASE*");
            std::process::exit(2);
        }
        let provider = match keychain::OsKeychainProvider::detect() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("augmem: {e}");
                std::process::exit(1);
            }
        };
        let kc_store = store_file_path_for_keychain(&store_path);
        match provider.load_key_with_recovery(&kc_store) {
            Ok((k, _)) => Some(k),
            Err(e) => {
                eprintln!("augmem: {e}");
                std::process::exit(1);
            }
        }
    } else {
        match crypto::KeySource::from_cli_or_env(cli_key_file.as_deref(), cli_pass_file.as_deref())
        {
            Ok(k) => k,
            Err(e) => {
                eprintln!("augmem: {e}");
                std::process::exit(2);
            }
        }
    };
    let _ = PROCESS_KEY.set(resolved_key);

    // Optional production retrieval profile (`--profile production` or `AUGMEM_PROFILE=production`)
    // enables the full multi-lane retrieval tuning defaults without overriding explicit user env.
    let profile_arg =
        arg_value(&args, "--profile").or_else(|| std::env::var("AUGMEM_PROFILE").ok());
    if let Some(prof) = profile_arg.as_deref() {
        if matches!(
            prof.trim().to_ascii_lowercase().as_str(),
            "production" | "prod" | "full"
        ) {
            let _ = governance::apply_production_profile();
        }
    }

    // Handle external CLI/IDE bot bootstrap & rule-file sync (`augmem init`, Decision #24640).
    if cmd == "init" {
        let Some(raw_client) = arg_value(&args, "--client") else {
            eprintln!("augmem init: requires --client claude|cursor|codex|windsurf|gemini|vscode");
            std::process::exit(2);
        };
        let client = match client_init::ClientKind::parse(&raw_client) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("augmem init: {e}");
                std::process::exit(2);
            }
        };
        let root = match arg_value(&args, "--root") {
            Some(r) => PathBuf::from(r),
            None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        };
        let bin_path = arg_value(&args, "--bin").unwrap_or_else(|| {
            std::env::current_exe()
                .expect("running binary")
                .display()
                .to_string()
        });
        let store_str = store_path.display().to_string();
        let vault_socket = arg_value(&args, "--vault-socket");
        let dry_run = args.iter().any(|a| a == "--dry-run");
        let opts = client_init::InitOptions {
            client,
            root,
            bin_path,
            store_path: store_str,
            project: arg_value(&args, "--project").or_else(|| env_nonempty("AUGMEM_PROJECT")),
            vault_socket,
            dry_run,
        };
        match client_init::run_client_init(&opts) {
            Ok(report) => {
                if !dry_run {
                    let mut st = open_or_die(&store_path);
                    if let Err(e) =
                        governance::seed_operating_rules(&mut st, opts.project.as_deref())
                    {
                        eprintln!("augmem init: {e}");
                        std::process::exit(1);
                    }
                }
                println!("{}", client_init::report_to_json(&report));
                return;
            }
            Err(e) => {
                eprintln!("augmem init: {e}");
                std::process::exit(1);
            }
        }
    }

    // Handle offline crypto admin subcommands before loading default process key config.
    match cmd {
        "version" => {
            // It now reports the CONFIGURED choice, and `encoder_era` reports what the store at
            // `--store` is actually in -- which are different questions, and conflating them is how
            // "the encoder is X" becomes a claim nobody checked against the rows.
            let choice = encode::EncoderChoice::from_env();
            let configured = match choice.spec() {
                Some(s) => s.model,
                None => "none".to_string(),
            };
            let st = open_or_die(&store_path);
            let era = index::Index::build(&st)
                .unwrap_or_else(|e| {
                    eprintln!(
                        "augmem: cannot diagnose {} index at {}: {e}",
                        st.backend_name(),
                        store_path.display()
                    );
                    std::process::exit(1);
                })
                .era()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "none".into());
            println!(
                "{}",
                serde_json::json!({
                    "engine": env!("CARGO_PKG_VERSION"),
                    "format_version": store::FORMAT_VERSION,
                    "encrypted": st.is_encrypted(),
                    "encoder": configured,
                    "encoder_era": era,
                    "licence_blocker": match choice {
                        encode::EncoderChoice::Granite => encode::BLOCKER_ENC_LICENCE,
                        encode::EncoderChoice::Nomic => "nomic-embed-text-v1.5 weights are licensed under Apache-2.0. See MODELS.md for the adapter licence.",
                        encode::EncoderChoice::None => "No encoder configured.",
                        _ => "See MODELS.md for the selected encoder and tokenizer licences.",
                    },
                    "backend": st.backend_name(),
                    "requested_store_path": store_path,
                })
            );
        }

        // RECLASS. The remediation command for stores written before a class rule existed (the arXiv-
        // atlas mislabel: 395k rows failed open to memory). Walks the store; for every node whose
        // namespace a classes.conf row CLAIMS but whose stored class disagrees, rewrites the node
        // with the table's class. Same-key put_node overwrite, batched commits, original timestamps
        // and content untouched — only the class byte changes. Nodes in namespaces with NO table
        // row are left alone (the default class stays legitimate for lived experience; the bulk-
        // guard handles future volume). --dry-run reports the would-be split instead.
        "reclass" => {
            let conf_path = arg_value(&args, "--conf")
                .or_else(|| std::env::var("AUGMEM_CLASSES").ok())
                .unwrap_or_else(|| "config/classes.conf".into());
            let dry = args.iter().any(|a| a == "--dry-run");
            let conf_src =
                cli_read_regular_utf8_nofollow(Path::new(&conf_path)).unwrap_or_else(|e| {
                    eprintln!("cannot read {conf_path}: {e}");
                    std::process::exit(1);
                });
            let table = ingest::ClassTable::parse(&conf_src).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1);
            });
            let mut st = open_or_die(&store_path);
            let dry_run = dry;
            // PASS 1 (read-only): collect the ids whose class disagrees with
            // the table. Collecting first avoids holding the walk's immutable
            // borrow across the mutation loop.
            let mut scanned: u64 = 0;
            let mut to_fix: Vec<(u64, crate::node::Class)> = Vec::new();
            let mut by_ns: std::collections::BTreeMap<String, u64> =
                std::collections::BTreeMap::new();
            st.for_each_node(&mut |n: node::Node| {
                scanned += 1;
                if !table.matched(&n.namespace) {
                    return true;
                }
                let (want, _why) = table.class_for(&n.namespace);
                if n.class == want || n.class == crate::node::Class::Secret {
                    return true;
                }
                *by_ns.entry(n.namespace.clone()).or_insert(0) += 1;
                to_fix.push((n.id, want));
                true
            })
            .unwrap_or_else(|e| {
                eprintln!("reclass walk failed: {e}");
                std::process::exit(1);
            });
            // PASS 2 (write): rewrite each collected node with the table's
            // class. put_node is a same-key overwrite: content, timestamps,
            // importance, chunks all unchanged — only the class moves.
            let changed: u64 = to_fix.len() as u64;
            let mut batch_n: usize = 0;
            let t0 = std::time::Instant::now();
            if !dry_run {
                for (id, want) in &to_fix {
                    let Some(mut n) = st.get_node(*id).unwrap_or_else(|e| {
                        eprintln!("reclass: read {id} failed: {e}");
                        std::process::exit(1);
                    }) else {
                        eprintln!("reclass: node {id} vanished mid-run");
                        std::process::exit(1);
                    };
                    n.class = *want;
                    if st.put_node(&n).is_err() {
                        eprintln!("reclass: put_node failed for {id}");
                        std::process::exit(1);
                    }
                    batch_n += 1;
                    if batch_n >= 500 {
                        if st.commit().is_err() {
                            eprintln!("reclass: commit failed");
                            std::process::exit(1);
                        }
                        batch_n = 0;
                    }
                }
                if batch_n > 0 {
                    st.commit().unwrap_or_else(|e| {
                        eprintln!("final commit failed: {e}");
                        std::process::exit(1);
                    });
                }
            }
            let secs = t0.elapsed().as_secs_f64();
            let top: Vec<String> = by_ns
                .iter()
                .take(8)
                .map(|(ns, c)| format!("{}={}", ns, c))
                .collect();
            println!(
                "{{\"scanned\":{},\"reclassed\":{},\"dry_run\":{},\"seconds\":{:.1},\"top_namespaces\":[{}]}}",
                scanned,
                changed,
                dry_run,
                secs,
                top.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(",")
            );
        }

        // delta-write ROLLBACK STEP: rewrite the full directory chain + a v1
        // superblock, folding any delta commits made by POST /ingest. After
        // this a pre-delta-write binary opens the store (it refuses a v2
        // superblock by design). Writes only metadata pages; run with the
        // serving engine STOPPED (single writer).
        "fold" => {
            let mut st = open_or_die(&store_path);
            let before = st.extent_info();
            st.commit().unwrap_or_else(|e| {
                eprintln!("fold: {e}");
                std::process::exit(1)
            });
            let after = st.extent_info();
            println!(
                "{}",
                serde_json::json!({"fold": "ok", "before": format!("{before:?}"), "after": format!("{after:?}"), "nodes": st.node_row_count()})
            );
        }

        // W3-P1 PATHS BACKFILL / REBUILD. Writes ONLY the derived paths_* side
        // tables (never a nodes row); run with the serving engine STOPPED
        // (single writer), standby first. Flags:
        //   --dry-run              compute and report, write nothing
        //   --readonly-file F      open F (a store.mdbx) read-only; implies --dry-run
        //   --mark-only            mark stale/pending, regenerate no summary
        //   --hash-only            print the nodes-table hash and exit
        // Prints one JSON report: damaged (skipped, counted), tree_hash,
        // nodes_hash_before/after, status counts.
        // W3-P2 EDGES BACKFILL / REBUILD. Writes ONLY the derived edges,
        // edges_adj, edges_meta (and creates edge_proposals) side tables, never
        // a nodes row (nodes hash before == after is verified unless
        // --no-verify); run with the serving engine STOPPED (single writer).
        //   --dry-run / --readonly-file F   compute and report, write nothing
        "edges-backfill" => {
            let ro = arg_value(&args, "--readonly-file");
            let has = |f: &str| args.iter().any(|a| a == f);
            let mut st = match &ro {
                Some(f) => store::Store::open_native_readonly_file_with_key(
                    std::path::Path::new(f),
                    process_key(),
                )
                .unwrap_or_else(|e| {
                    eprintln!("edges-backfill: cannot open {f} read-only: {e}");
                    std::process::exit(1)
                }),
                None => open_or_die(&store_path),
            };
            let dry = has("--dry-run") || ro.is_some();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let opts = edges::Options {
                dry_run: dry,
                verify_nodes_after: !dry && !has("--no-verify"),
                now,
            };
            let rep = edges::backfill(&mut st, &opts).unwrap_or_else(|e| {
                eprintln!("edges-backfill: {e}");
                std::process::exit(1)
            });
            let mut v = serde_json::to_value(&rep).unwrap();
            v["nodes_unchanged"] = serde_json::json!(rep
                .nodes_hash_after
                .as_ref()
                .map(|a| Some(a) == rep.nodes_hash_before.as_ref()));
            println!("{}", v);
        }
        "organize-backfill" => {
            // step-1a: one-time organization backfill on a STOPPED store COPY. --dry-run (default
            // without --apply) writes nothing.
            //   --tenant T      tenant_id for filled Scope rows (default "personal")
            //   --report OUT    write the full JSON diff report to OUT
            let has = |f: &str| args.iter().any(|a| a == f);
            let tenant = arg_value(&args, "--tenant").unwrap_or_else(|| "personal".to_string());
            let report = arg_value(&args, "--report");
            let dry = !has("--apply");
            // --registry-seed FILE: JSON slug -> {"id": "...", "aliases": [...]}
            // (id defaults to the slug; legacy flat {"slug": "proj_id"} accepted).
            // Aliases drive the R5 content resolver (word-boundary, case-insensitive).
            let registry_seed: Option<
                std::collections::BTreeMap<String, organize_backfill::RegistryEntry>,
            > = match arg_value(&args, "--registry-seed") {
                Some(f) => match cli_read_regular_utf8_nofollow(Path::new(&f)) {
                    Ok(t) => {
                        // parse both shapes: rich objects or legacy flat strings
                        let v: serde_json::Value = match serde_json::from_str(&t) {
                            Ok(v) => v,
                            Err(e) => {
                                eprintln!("organize-backfill: --registry-seed {f}: {e}");
                                std::process::exit(1)
                            }
                        };
                        let mut map = std::collections::BTreeMap::new();
                        let mut bad = false;
                        if let Some(obj) = v.as_object() {
                            for (slug, val) in obj {
                                let entry = match val {
                                    serde_json::Value::String(id) => {
                                        organize_backfill::RegistryEntry {
                                            id: id.clone(),
                                            aliases: Vec::new(),
                                        }
                                    }
                                    serde_json::Value::Object(o) => {
                                        let id = o
                                            .get("id")
                                            .and_then(|x| x.as_str())
                                            .unwrap_or(slug)
                                            .to_string();
                                        let aliases = o
                                            .get("aliases")
                                            .and_then(|x| x.as_array())
                                            .map(|a| {
                                                a.iter()
                                                    .filter_map(|y| {
                                                        y.as_str().map(|z| z.to_string())
                                                    })
                                                    .collect()
                                            })
                                            .unwrap_or_default();
                                        organize_backfill::RegistryEntry { id, aliases }
                                    }
                                    _ => {
                                        eprintln!("organize-backfill: --registry-seed {f}: bad entry for slug {slug}");
                                        bad = true;
                                        break;
                                    }
                                };
                                map.insert(slug.clone(), entry);
                            }
                        } else {
                            bad = true;
                        }
                        if bad {
                            std::process::exit(1);
                        }
                        Some(map)
                    }
                    Err(e) => {
                        eprintln!("organize-backfill: read {f}: {e}");
                        std::process::exit(1)
                    }
                },
                None => None,
            };
            let mut st = open_or_die(&store_path);
            let opts = organize_backfill::Opts {
                dry_run: dry,
                tenant,
                registry_seed,
            };
            let rep =
                organize_backfill::run(&mut st, &opts, report.as_deref()).unwrap_or_else(|e| {
                    eprintln!("organize-backfill: {e}");
                    std::process::exit(1)
                });
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": rep.dry_run,
                    "scanned": rep.scanned,
                    "unreadable": rep.unreadable,
                    "already_filed": rep.already_filed,
                    "unfiled_left": rep.unfiled_left,
                    "filled": rep.filled,
                    "ids_unchanged": rep.ids_unchanged,
                    "nodes_unchanged": rep.nodes_unchanged,
                    "alias_map_size": rep.alias_map.len(),
                    "report_file": report,
                })
            );
        }
        "paths-backfill" => {
            let ro = arg_value(&args, "--readonly-file");
            let has = |f: &str| args.iter().any(|a| a == f);
            let mut st = match &ro {
                Some(f) => store::Store::open_native_readonly_file_with_key(
                    std::path::Path::new(f),
                    process_key(),
                )
                .unwrap_or_else(|e| {
                    eprintln!("paths-backfill: cannot open {f} read-only: {e}");
                    std::process::exit(1)
                }),
                None => open_or_die(&store_path),
            };
            if has("--hash-only") {
                let (h, keys, bad) = paths::nodes_hash(&st).unwrap_or_else(|e| {
                    eprintln!("paths-backfill: {e}");
                    std::process::exit(1)
                });
                println!(
                    "{}",
                    serde_json::json!({"nodes_hash": h, "node_keys": keys, "unreadable": bad})
                );
                return;
            }
            let dry = has("--dry-run") || ro.is_some();
            let opts = paths::Options {
                mode: if has("--mark-only") {
                    paths::Mode::MarkOnly
                } else {
                    paths::Mode::Refresh
                },
                dry_run: dry,
                verify_nodes_after: !dry,
            };
            let t0 = std::time::Instant::now();
            let rep = paths::rebuild(&mut st, &opts).unwrap_or_else(|e| {
                eprintln!("paths-backfill: {e}");
                std::process::exit(1)
            });
            let persisted = if dry {
                None
            } else {
                Some(paths::persisted_tree_hash(&st))
            };
            let mut v = serde_json::to_value(&rep).unwrap();
            v["persisted_tree_hash"] = serde_json::json!(persisted);
            v["elapsed_s"] = serde_json::json!(t0.elapsed().as_secs_f64());
            v["nodes_unchanged"] = serde_json::json!(rep
                .nodes_hash_after
                .as_ref()
                .map(|a| *a == rep.nodes_hash_before));
            println!("{}", v);
        }

        "start" => {
            let bind_raw = arg_value(&args, "--bind")
                .or_else(|| std::env::var("AUGMEM_BIND").ok())
                .unwrap_or_else(|| "127.0.0.1".to_string());
            let bind_ip = http_auth::parse_bind_ip(&bind_raw).unwrap_or_else(|e| {
                eprintln!("augmem start: {e}");
                std::process::exit(2);
            });
            let generate_auth = args.iter().any(|a| a == "--generate-auth-token")
                || matches!(
                    std::env::var("AUGMEM_AUTH_TOKEN_AUTO").ok().as_deref(),
                    Some("1" | "true" | "TRUE" | "yes")
                );
            let token_file_opt = arg_value(&args, "--auth-token-file")
                .or_else(|| std::env::var("AUGMEM_AUTH_TOKEN_FILE").ok())
                .map(PathBuf::from)
                .or_else(|| {
                    if generate_auth {
                        Some(PathBuf::from(format!(
                            "{}.auth-token",
                            store_path.display()
                        )))
                    } else {
                        None
                    }
                });
            let auth_token: Option<Arc<http_auth::HttpAuthToken>> = if let Some(tf) = token_file_opt
            {
                let res = if generate_auth {
                    http_auth::HttpAuthToken::load_or_generate_file(&tf).map(|(tok, created)| {
                        eprintln!(
                            "augmem: HTTP bearer auth ENABLED (token_file={}, generated={})",
                            tf.display(),
                            created
                        );
                        tok
                    })
                } else {
                    http_auth::HttpAuthToken::from_file(&tf).inspect(|_| {
                        eprintln!(
                            "augmem: HTTP bearer auth ENABLED (token_file={})",
                            tf.display()
                        );
                    })
                };
                match res {
                    Ok(tok) => Some(Arc::new(tok)),
                    Err(e) => {
                        eprintln!("augmem start: auth token error: {e}");
                        std::process::exit(2);
                    }
                }
            } else if let Ok(raw) = std::env::var("AUGMEM_AUTH_TOKEN") {
                match http_auth::HttpAuthToken::from_raw(&raw) {
                    Ok(tok) => {
                        eprintln!("augmem: HTTP bearer auth ENABLED (source=AUGMEM_AUTH_TOKEN)");
                        Some(Arc::new(tok))
                    }
                    Err(e) => {
                        eprintln!("augmem start: invalid AUGMEM_AUTH_TOKEN: {e}");
                        std::process::exit(2);
                    }
                }
            } else {
                None
            };
            let policy = http_auth::BindPolicy::new(bind_ip, auth_token).unwrap_or_else(|e| {
                eprintln!("augmem start: {e}");
                std::process::exit(2);
            });
            let mut st = open_or_die(&store_path);
            eprintln!(
                "augmem: store {} opened, format v{}",
                store_path.display(),
                store::FORMAT_VERSION
            );
            governance::warn_era(&st);
            // relations-populate (slice): deterministic provenance edges into the relations
            // table BEFORE index build; SUBSTRATE_RELATIONS_POPULATE=1 arms it, default off.
            if let Some(rep) = relations_populate::populate_if_armed(&mut st) {
                eprintln!(
                    "augmem: relations populate: scanned {} nodes, wrote {} edges ({} already present)",
                    rep.nodes_scanned, rep.written, rep.already_present
                );
            }
            let port_file = arg_value(&args, "--port-file").map(PathBuf::from);
            let shared = Arc::new(Mutex::new(st));
            // RERANK-CACHE-PERSIST: optional SSD-tier warmer; no-op unless KALM_WARM=1.
            #[cfg(feature = "kalm")]
            kalm_wire::start_background_warmer_blocks(Some(Arc::clone(&shared)), port);
            #[cfg(feature = "kalm")]
            kalm_wire::recall_init_background(); // LAB: KaLM explicit-recall seat (SUBSTRATE_KALM_RERANK=1 only)
            if let Err(e) =
                wire::serve_with_policy_and_port_file(shared, port, policy, port_file.as_deref())
            {
                eprintln!("augmem: serve failed: {e}");
                std::process::exit(1);
            }
        }

        // HEALTH does WORK, not liveness. The harness grade rule is explicit: "a listening socket
        // is not a working service". This asks the store a question only a functioning store can
        // answer, and it FAILS on the two conditions that would mean the membership rule has been
        // violated. COMPACT: rewrite only live records to a fresh file and atomically rename it
        // over the store. Kills the dead pages left by the O(N^2) dir-chain blowup (encode
        // committed per batch → ~80GB of stale directory chains on the canon). Usage: compact
        // --store DIR [--native] [--out DIR] (default: DIR.compact-tmp).
        "compact" => {
            use crate::augmemdb::AugmemDb;
            let file = std::path::PathBuf::from(&store_path).join("store.mdbx");
            let out = arg_value(&args, "--out")
                .unwrap_or_else(|| format!("{}.compact-tmp/store.mdbx", store_path.display()));
            // Preflight also protects this direct page-layer open.
            store::Store::check_native_path(&store_path).unwrap_or_else(|e| {
                eprintln!("compact: {e}");
                std::process::exit(1);
            });
            let mut db = AugmemDb::open(&file).unwrap_or_else(|e| {
                eprintln!("open: {e}");
                std::process::exit(1);
            });
            let rep = db
                .compact(&std::path::PathBuf::from(&out))
                .unwrap_or_else(|e| {
                    eprintln!("compact: {e}");
                    std::process::exit(1);
                });
            // compact() renames the new file over the live path itself;
            // no second swap here (that was "No such file" — the source was
            // already consumed by the internal rename).
            println!(
                "{}",
                serde_json::json!({
                    "live_records": rep.live_records,
                    "bytes_before": rep.old_bytes,
                    "bytes_after": rep.new_bytes,
                    "reclaimed_bytes": rep.old_bytes.saturating_sub(rep.new_bytes),
                })
            );
        }
        "vf-survey" => {
            let dry = args.iter().any(|a| a == "--dry-run");
            vf_backfill::run(&store_path.display().to_string(), dry);
        }
        "health" => {
            let st = open_or_die(&store_path);
            match st.census() {
                Err(e) => {
                    println!("FAIL census: {e}");
                    std::process::exit(1);
                }
                Ok(c) => {
                    let mut diagnostic = serde_json::to_value(&c).expect("census JSON");
                    diagnostic["backend"] = serde_json::json!(st.backend_name());
                    diagnostic["requested_store_path"] = serde_json::json!(store_path);
                    diagnostic["health_scope"] = serde_json::json!("structural_census_only");
                    diagnostic["dense_readiness"] = serde_json::json!("not_checked");
                    let json = serde_json::to_string_pretty(&diagnostic).expect("diagnostic JSON");
                    println!("{json}");
                    let mut bad = Vec::new();
                    if c.withheld_without_reason > 0 {
                        bad.push(format!(
                            "{} node(s) withheld with NO REASON -- every node must be able to \
                             say why it is where it is",
                            c.withheld_without_reason
                        ));
                    }
                    if c.unreachable_at_any_rank > 0 {
                        bad.push(format!(
                            "{} node(s) unreachable at any rank -- under the membership rule \
                             this must be 0",
                            c.unreachable_at_any_rank
                        ));
                    }
                    if c.titleless > 0 {
                        bad.push(format!("{} node(s) have no title (D8)", c.titleless));
                    }
                    if bad.is_empty() {
                        println!("HEALTH: PASS");
                    } else {
                        for b in &bad {
                            println!("HEALTH: FAIL -- {b}");
                        }
                        std::process::exit(1);
                    }
                }
            }
        }

        "lineage-commit" => {
            // I-18 engine-native git: commit a node to a branch. Usage:
            // augmem lineage-commit --store <p> --node <id> --branch <name> --summary <s> [--author <a>]
            let node: u64 = arg_value(&args, "--node")
                .unwrap_or_default()
                .parse()
                .unwrap_or(0);
            let branch = arg_value(&args, "--branch").unwrap_or_else(|| "main".into());
            let summary = arg_value(&args, "--summary").unwrap_or_default();
            let author = arg_value(&args, "--author").unwrap_or_else(|| "agent:agent-d".into());
            if node == 0 || summary.is_empty() {
                eprintln!("usage: augmem lineage-commit --node <id> --branch <name> --summary <s>");
                std::process::exit(2);
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let mut st = open_or_die(&store_path);
            match lineage::commit(&mut st, node, &branch, &summary, &author, now) {
                Ok(id) => println!("commit {id} on {branch} for node {node}"),
                Err(e) => {
                    eprintln!("lineage-commit failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        "lineage-log" => {
            // Walk a branch history: newest-first commit summaries.
            let branch = arg_value(&args, "--branch").unwrap_or_else(|| "main".into());
            let st = open_or_die(&store_path);
            match lineage::log(&st, &branch, 20) {
                Ok(log) => {
                    if log.is_empty() {
                        println!("(no commits on {branch})");
                    }
                    for c in log {
                        println!("{} node={} {} :: {}", c.ts, c.node_id, c.id, c.summary);
                    }
                }
                Err(e) => {
                    eprintln!("lineage-log failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        "lineage-survey" => {
            // Whole-store lineage health: branches live/dead, commit totals.
            let st = open_or_die(&store_path);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match lineage::survey(&st, now) {
                Ok(s) => println!("{}", serde_json::to_string_pretty(&s).unwrap()),
                Err(e) => {
                    eprintln!("lineage-survey failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        "eureka" => {
            // Deterministic discovery pass: mine correlations against
            // unsolved/ problems, deposit Derived candidates with provenance.
            let mut st = open_or_die(&store_path);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match eureka::pass(&mut st, now) {
                Ok(report) => println!("{}", serde_json::to_string_pretty(&report).unwrap()),
                Err(error) => {
                    eprintln!("eureka pass failed: {error}");
                    std::process::exit(1);
                }
            }
        }

        "sleep" => {
            // One consolidation cycle on demand: intake gates -> dedupe ->
            // gists -> hierarchy -> prune, wall-clock budgeted.
            // `sleep --daemon` keeps cycling with adaptive backoff until
            // killed (live-analog); default is a single cycle.
            let Some(store_arg) = arg_value(&args, "--store") else {
                eprintln!("sleep requires explicit --store PATH (lab-only)");
                std::process::exit(2);
            };
            let st_rc = std::cell::RefCell::new(open_or_die(&PathBuf::from(store_arg)));
            let budget: u64 = arg_value(&args, "--budget-ms")
                .and_then(|v| v.parse().ok())
                .unwrap_or(150_000);
            let now = || {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0)
            };
            // W3-P4: --profile full|standby-safe (default full = unchanged),
            // --dry-run (count only, writes nothing), --at UNIX (lab clock).
            let profile = match arg_value(&args, "--profile") {
                None => sleep::SleepProfile::Full,
                Some(p) => sleep::SleepProfile::parse(&p).unwrap_or_else(|| {
                    eprintln!("sleep: --profile must be full or standby-safe");
                    std::process::exit(2);
                }),
            };
            let dry_run = args.iter().any(|a| a == "--dry-run");
            let at_override: Option<i64> = arg_value(&args, "--at").and_then(|v| v.parse().ok());
            let mut sleeper = sleep::SleepScheduler::with_profile(budget, profile, dry_run);
            let run_once = |sl: &mut sleep::SleepScheduler| {
                let report =
                    sl.run_cycle(&mut st_rc.borrow_mut(), at_override.unwrap_or_else(now))?;
                println!(
                    "{}",
                    serde_json::to_string(&report)
                        .unwrap_or_else(|_| "\"cycle report not serializable\"".into())
                );
                Ok::<(), store::StoreError>(())
            };
            if args.iter().any(|a| a == "--daemon") {
                loop {
                    if let Err(error) = run_once(&mut sleeper) {
                        eprintln!("sleep cycle failed: {error}");
                        std::process::exit(1);
                    }
                    let wait = sleeper.interval_ms();
                    std::thread::sleep(std::time::Duration::from_millis(wait));
                }
            } else if let Err(error) = run_once(&mut sleeper) {
                eprintln!("sleep cycle failed: {error}");
                std::process::exit(1);
            }
        }
        "nodes-digest" => {
            // W3-P4 gate tool: BLAKE3 over every raw `nodes` row (key ++ value),
            // and separately over the non-Derived rows, so a sleep run can be
            // shown byte-stable except Derived gists. Read-only.
            let Some(store_arg) = arg_value(&args, "--store") else {
                eprintln!("nodes-digest requires --store PATH");
                std::process::exit(2);
            };
            let st = open_or_die(&PathBuf::from(store_arg));
            let (mut all, mut base) = (blake3::Hasher::new(), blake3::Hasher::new());
            let (mut rows, mut derived) = (0u64, 0u64);
            let r = st.for_each_raw("nodes", &mut |k, v| {
                rows += 1;
                all.update(&(k.len() as u64).to_le_bytes());
                all.update(k);
                all.update(&(v.len() as u64).to_le_bytes());
                all.update(v);
                let is_derived = serde_json::from_slice::<serde_json::Value>(v)
                    .ok()
                    .map(|j| j.get("class").and_then(|c| c.as_str()) == Some("derived"))
                    .unwrap_or(false);
                if is_derived {
                    derived += 1;
                } else {
                    base.update(&(k.len() as u64).to_le_bytes());
                    base.update(k);
                    base.update(&(v.len() as u64).to_le_bytes());
                    base.update(v);
                }
                true
            });
            if let Err(e) = r {
                eprintln!("nodes-digest: {e}");
                std::process::exit(1);
            }
            println!(
                "{}",
                serde_json::json!({"rows": rows, "derived_rows": derived,
                    "digest_all": all.finalize().to_hex().to_string(),
                    "digest_non_derived": base.finalize().to_hex().to_string()})
            );
        }
        // S13 store.stats/1: read-only operational stats. Engine-side scripted tool (wire.rs is frozen for
        // F4; Root owns the /stats wire route).
        "store-stats" => {
            let st = open_or_die(&store_path);
            // Native-floor file stats come from the backend extent; the generic
            // floor reports record counts and file size from the directory.
            let records = st.node_ids().map(|v| v.len()).unwrap_or(0);
            let path_len = std::fs::metadata(store_path.join("store.mdbx"))
                .map(|m| m.len())
                .unwrap_or(0);
            let retired = st.s13_retired_rows().unwrap_or_else(|e| {
                eprintln!("store-stats: retired scan: {e}");
                std::process::exit(1);
            });
            // archived_rows: read the archive DB if present (same reader code).
            let archive_path = store_path.join("archive").join("store.mdbx");
            let archived_rows = if archive_path.exists() {
                crate::augmemdb::AugmemDb::open_readonly(&archive_path)
                    .map(|db| db.count_of("nodes"))
                    .unwrap_or(0)
            } else {
                0
            };
            // dead_ratio_estimate: only honest when a probe compact ran
            // without one it stays null. Probe runs on a COPY (lab
            // discipline) — never the live file — so this subcommand never mutates.
            // Probe compact runs on a COPY (lab discipline), never the live file.
            let mut dead_ratio_estimate: Option<f64> = None;
            if args.iter().any(|a| a == "--probe-compact") && path_len > 0 {
                let tmpdir = store_path.join(".stats-probe-tmp");
                let _ = std::fs::remove_dir_all(&tmpdir);
                if crate::augmemdb::create_dir_owner_only(&tmpdir).is_ok() {
                    let copy = tmpdir.join("store.mdbx");
                    let out = tmpdir.join("compact-tmp").join("store.mdbx");
                    let _ = crate::augmemdb::create_dir_owner_only(out.parent().unwrap());
                    if let Ok(src_bytes) =
                        cli_read_regular_bytes_nofollow(&store_path.join("store.mdbx"))
                    {
                        let mut co = std::fs::OpenOptions::new();
                        co.write(true).create_new(true);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::OpenOptionsExt;
                            co.mode(0o600)
                                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                        }
                        let ok = co.open(&copy).and_then(|mut df| {
                            use std::io::Write as _;
                            df.write_all(&src_bytes)?;
                            df.sync_all()?;
                            crate::augmemdb::enforce_owner_only_fd(&df)
                        });
                        if ok.is_ok() {
                            if let Ok(mut db) = crate::augmemdb::AugmemDb::open(&copy) {
                                if let Ok(rep) = db.compact(&out) {
                                    if rep.old_bytes > 0 {
                                        dead_ratio_estimate =
                                            Some(1.0 - rep.new_bytes as f64 / rep.old_bytes as f64);
                                    }
                                }
                            }
                        }
                    }
                    let _ = std::fs::remove_dir_all(&tmpdir);
                }
            }
            // Superblock v1.2 archive flag (None when the super doesn't state it).
            let archive_flag = st.s13_archive_state();
            println!(
                "{}",
                serde_json::json!({
                    "schema": "store.stats/1",
                    "records": records,
                    "bytes": path_len,
                    "retired_rows": retired,
                    "archived_rows": archived_rows,
                    "dead_ratio_estimate": dead_ratio_estimate,
                    "archive_flag": archive_flag.map(|(p, _)| p),
                    "archive_flag_rows": archive_flag.map(|(_, r)| r),
                })
            );
        }
        "inventory" => {
            std::process::exit(augmem::inventory::run(&args[1..]));
        }
        "verify-store" => verify_store_cli(&args),
        "verify" if arg_value(&args, "--store").is_some() => verify_store_cli(&args),
        "verify" => {
            // Invariant battery (ADDENDUM 3): corruption injection on scratch
            // stores inside the lab; never touches a real store.
            let report = augmem::verify::run();
            println!("{}", report.summary());
            if !report.ok() {
                std::process::exit(1);
            }
        }
        "backup" => {
            backup_cli(&args);
        }

        // Item 1 of the self-tuning programme: the engine enumerates its own
        // tunables. A knob nobody can enumerate is a knob nobody can tune, and a
        // constant with no recorded derivation is a guess with tenure.
        "knobs" => {
            let t = tune::Tunables::default();
            for k in t.enumerate() {
                println!(
                    "{:<18} {:>8.3}  [{:.2}..{:.2}]  {:?}\n    {}",
                    k.name, k.value, k.min, k.max, k.provenance, k.note
                );
            }
        }

        // SHADOW MODE. v2 answers the live path's questions and serves nobody.
        // It READS infra/srs/var/srs_events.tsv, which the live lane already
        // writes; it is not in the live call graph, not in the 5 s hook budget,
        // and holds no handle the live path could block on. The off switch is
        // SHADOW_ENABLED=0 in the conf, re-read every poll.
        "shadow" => {
            let conf = arg_value(&args, "--conf")
                .or_else(|| std::env::var("AUGMEM_SHADOW_CONF").ok())
                .unwrap_or_else(|| "config/shadow.conf".into());
            let once = args.iter().any(|a| a == "--once");
            std::process::exit(shadow::run(std::path::Path::new(&conf), once));
        }

        "knowledge" => match v3::knowledge_io::run(&args[1..]) {
            Ok(report) => println!(
                "{}",
                serde_json::to_string_pretty(&report).expect("report serialization")
            ),
            Err(error) => {
                eprintln!("knowledge: {error}");
                std::process::exit(2);
            }
        },
        "eval-score" | "eval" => {
            let eval_args = if args[0] == "eval-score" {
                let mut values = vec!["score".to_string()];
                values.extend_from_slice(&args[1..]);
                values
            } else {
                args[1..].to_vec()
            };
            match v3::evaluation_io::run(&eval_args) {
                Ok(report) => println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("report serialization")
                ),
                Err(error) => {
                    eprintln!("evaluation: {error}");
                    std::process::exit(2);
                }
            }
        }
        #[cfg(feature = "native-nomic")]
        "nomic-profile" => {
            // Write a Nomic compatibility profile for locally downloaded weights and print its BLAKE3 pin.
            // The numerical receipt is the BLAKE3 of the embedding of a fixed probe sentence, so a
            // different numerical stack produces a different pin.
            let out =
                arg_value(&args, "--out").unwrap_or_else(|| "models/nomic-profile.json".into());
            match augmem::encode::nomic_inprocess::write_profile(std::path::Path::new(&out)) {
                Ok(pin) => {
                    println!("{pin}");
                }
                Err(e) => {
                    eprintln!("nomic-profile: {e:?}");
                    std::process::exit(1);
                }
            }
        }
        "selftest" => selftest(),

        // ---- THE SRS (N6) ----------------------------------------------------
        // Train the memory model on MEASURED RETRIEVAL OUTCOMES. Each episode re-grades the same
        // question set under a different emit width at a simulated later date, which is a real
        // experiment and not a simulation: a node that is retrieved at width 9 and lost at width 6
        // IS less stably retrievable than one held at both, and that is exactly the quantity
        // `stability` is supposed to carry. P4 COMPLETION: the HDC amplification curve. Pure lab
        // command, no store access. Returns the recovery table.
        "p4-completion" => {
            let dims: Vec<usize> = arg_value(&args, "--dims")
                .map(|v| v.split(',').filter_map(|d| d.parse().ok()).collect())
                .unwrap_or_else(|| vec![4096, 8192, 16384]);
            let loads: Vec<usize> = arg_value(&args, "--loads")
                .map(|v| v.split(',').filter_map(|d| d.parse().ok()).collect())
                .unwrap_or_else(|| vec![1, 2, 4, 8, 16, 32, 64, 128]);
            let trials = arg_value(&args, "--trials")
                .and_then(|v| v.parse().ok())
                .unwrap_or(32);
            eprintln!("p4-completion: dims {dims:?} loads {loads:?} trials {trials}");
            let table = p4_completion::run(&dims, &loads, trials);
            println!("P4 COMPLETION (recovery = all-4-fillers top-1 after unbind; cue = item\'s own role bindings)");
            println!(
                "{:>6} {:>5} {:>10} {:>8}",
                "dim", "load", "recovery", "chance"
            );
            let mut best_amp: Option<(usize, usize)> = None; // (dim, load at >=0.9)
            for c in &table {
                println!(
                    "{:>6} {:>5} {:>10.4} {:>8.4}",
                    c.dim, c.load, c.recovery, c.chance
                );
                if c.recovery >= 0.9
                    && c.chance <= 0.05
                    && best_amp.map(|(_, l)| c.load > l).unwrap_or(true)
                {
                    best_amp = Some((c.dim, c.load));
                }
            }
            if let Some((d, l)) = best_amp {
                println!(
                    "AMPLIFICATION: {} items at once (d={}), recovery>=0.9, chance-controlled",
                    l, d
                );
            } else {
                println!("AMPLIFICATION: no load reached 0.9 with chance<=0.05 at any tested dim");
            }
        }
        // P4c REAL-CONTENT: matching pursuit on REAL LoCoMo
        // turns — bag-of-words FHRR items, complex-sum store, membership
        // decode against a pool of thousands of decoys.
        "p4-real" => {
            let pool_file = arg_value(&args, "--pool")
                .unwrap_or_else(|| "/var/lib/augmem/lab/locomo/native/nodes2.jsonl".to_string());
            let dims: Vec<usize> = arg_value(&args, "--dims")
                .map(|v| v.split(',').filter_map(|d| d.parse().ok()).collect())
                .unwrap_or_else(|| vec![2048, 4096]);
            let loads: Vec<usize> = arg_value(&args, "--loads")
                .map(|v| v.split(',').filter_map(|d| d.parse().ok()).collect())
                .unwrap_or_else(|| vec![2, 4, 8, 16]);
            let pool: Vec<String> = std::fs::read_to_string(&pool_file)
                .expect("read pool")
                .lines()
                .filter_map(|l| {
                    let o: serde_json::Value = serde_json::from_str(l).ok()?;
                    let t = o.get("content")?.as_str()?;
                    let tn = t.trim();
                    if tn.len() < 20 {
                        None
                    } else {
                        Some(tn.to_string())
                    }
                })
                .take(2000)
                .collect();
            eprintln!("p4-real: pool {} items from {}", pool.len(), pool_file);
            let table = p4_real::run_real(&pool, &dims, &loads);
            println!("P4c REAL-CONTENT DECODE (LoCoMo turns, BoW-FHRR, matching pursuit)");
            println!(
                "{:>6} {:>5} {:>10} {:>12}",
                "dim", "load", "recovery", "decoy_rate"
            );
            for c in &table {
                println!(
                    "{:>6} {:>5} {:>10.4} {:>12.4}",
                    c.dim, c.load, c.recovery, c.decoy_rate
                );
            }
        }
        // P4d: decorrelated item HVs (sign-projected REAL nomic vectors).
        "p4d" => {
            let pool_file = arg_value(&args, "--pool")
                .unwrap_or_else(|| "/var/lib/augmem/lab/locomo/native/nodes2.jsonl".to_string());
            let dims: Vec<usize> = arg_value(&args, "--dims")
                .map(|v| v.split(',').filter_map(|d| d.parse().ok()).collect())
                .unwrap_or_else(|| vec![2048, 4096]);
            let loads: Vec<usize> = arg_value(&args, "--loads")
                .map(|v| v.split(',').filter_map(|d| d.parse().ok()).collect())
                .unwrap_or_else(|| vec![2, 4, 8, 16, 32, 64]);
            let n_vec: usize = arg_value(&args, "--n")
                .and_then(|v| v.parse().ok())
                .unwrap_or(2000);
            // Read pool texts AND their real dense vectors from the locomo
            // native store: encode the first n texts through NomicChild.
            let pool: Vec<String> = std::fs::read_to_string(&pool_file)
                .expect("read pool")
                .lines()
                .filter_map(|l| {
                    let o: serde_json::Value = serde_json::from_str(l).ok()?;
                    let t = o.get("content")?.as_str()?;
                    let tn = t.trim();
                    if tn.len() < 20 {
                        None
                    } else {
                        Some(tn.to_string())
                    }
                })
                .take(n_vec)
                .collect();
            eprintln!("p4d: pool {} items from {}", pool.len(), pool_file);
            // Real vectors: spin the same encoder the engine uses.
            let vectors = crate::encode::embed_texts_for_lab(&pool).unwrap_or_else(|e| {
                eprintln!("p4d embed failed: {e}");
                std::process::exit(1);
            });
            let table = p4d::run_p4d(&pool, &vectors, &dims, &loads);
            println!("P4d DECORRELATED (sign-projected nomic) vs RANDOM control");
            println!(
                "{:>6} {:>5} {:>7} {:>10} {:>12}",
                "dim", "load", "mode", "recovery", "decoy_rate"
            );
            for c in &table {
                println!(
                    "{:>6} {:>5} {:>7} {:>10.4} {:>12.4}",
                    c.dim, c.load, c.mode, c.recovery, c.decoy_rate
                );
            }
        }
        // P4f ROLE BINDING: the correlation killer.
        "p4f" => {
            let pool_file = arg_value(&args, "--pool")
                .unwrap_or_else(|| "/var/lib/augmem/lab/locomo/native/nodes2.jsonl".to_string());
            let dims: Vec<usize> = arg_value(&args, "--dims")
                .map(|v| v.split(',').filter_map(|d| d.parse().ok()).collect())
                .unwrap_or_else(|| vec![4096, 8192]);
            let loads: Vec<usize> = arg_value(&args, "--loads")
                .map(|v| v.split(',').filter_map(|d| d.parse().ok()).collect())
                .unwrap_or_else(|| vec![8, 16, 32, 64, 128, 256]);
            let n_vec: usize = arg_value(&args, "--n")
                .and_then(|v| v.parse().ok())
                .unwrap_or(2000);
            let pool: Vec<String> = std::fs::read_to_string(&pool_file)
                .expect("read pool")
                .lines()
                .filter_map(|l| {
                    let o: serde_json::Value = serde_json::from_str(l).ok()?;
                    let t = o.get("content")?.as_str()?;
                    let tn = t.trim();
                    if tn.len() < 20 {
                        None
                    } else {
                        Some(tn.to_string())
                    }
                })
                .take(n_vec)
                .collect();
            eprintln!("p4f: pool {} items from {}", pool.len(), pool_file);
            let vectors = crate::encode::embed_texts_for_lab(&pool).unwrap_or_else(|e| {
                eprintln!("p4f embed failed: {e}");
                std::process::exit(1);
            });
            let table = p4f::run_roles(&vectors, &dims, &loads);
            println!("P4f ROLE BINDING (bind(sign(nomic), role_i)) + controls");
            println!(
                "{:>6} {:>5} {:>14} {:>10} {:>12}",
                "dim", "load", "mode", "recovery", "decoy_rate"
            );
            for c in &table {
                println!(
                    "{:>6} {:>5} {:>14} {:>10.4} {:>12.4}",
                    c.dim, c.load, c.mode, c.recovery, c.decoy_rate
                );
            }
        }
        // P4b ITERATIVE (matching pursuit): same grids, iterative decoder.
        "p4-completion-iter" => {
            let dims: Vec<usize> = arg_value(&args, "--dims")
                .map(|v| v.split(',').filter_map(|d| d.parse().ok()).collect())
                .unwrap_or_else(|| vec![4096, 8192]);
            let loads: Vec<usize> = arg_value(&args, "--loads")
                .map(|v| v.split(',').filter_map(|d| d.parse().ok()).collect())
                .unwrap_or_else(|| vec![1, 4, 8, 16, 32, 64]);
            let trials = arg_value(&args, "--trials")
                .and_then(|v| v.parse().ok())
                .unwrap_or(8);
            eprintln!("p4-completion-iter: dims {dims:?} loads {loads:?} trials {trials}");
            let table = p4_completion::run_iter(&dims, &loads, trials);
            println!("P4b ITERATIVE DECODE (matching pursuit, Möbius residual)");
            println!(
                "{:>6} {:>5} {:>10} {:>8}",
                "dim", "load", "recovery", "chance"
            );
            let mut best_amp: Option<(usize, usize)> = None;
            for c in &table {
                println!(
                    "{:>6} {:>5} {:>10.4} {:>8.4}",
                    c.dim, c.load, c.recovery, c.chance
                );
                if c.recovery >= 0.9
                    && c.chance <= 0.05
                    && best_amp.map(|(_, l)| c.load > l).unwrap_or(true)
                {
                    best_amp = Some((c.dim, c.load));
                }
            }
            match best_amp {
                Some((d, l)) => println!(
                    "AMPLIFICATION: {} items at once (d={}), recovery>=0.9, chance-controlled",
                    l, d
                ),
                None => println!("AMPLIFICATION: no load reached 0.9 with chance<=0.05"),
            }
        }
        // SRS-WELD: live learning loop closure.
        // --drain: read ratings.db read-only, advance FSRS memory per node.
        // --due: emit due set (R < target), weakest first. Pure scripted tools: they
        // never write the canon store; the env-gated seam boost is separate.
        "srs-weld" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let params = srs::Params::default();
            // --json: machine-readable output for MCP / cron / other systems.
            let json_mode = args.iter().any(|a| a == "--json");
            if args.iter().any(|a| a == "--drain") {
                match srs_weld::drain(now, &params) {
                    Ok(r) => {
                        if json_mode {
                            println!(
                                "{{\"tool\": \"srs-weld-drain\", \"ratings_seen\": {}, \"nodes_advanced\": {}, \"now\": {}}}",
                                r.ratings_seen, r.nodes_advanced, now
                            );
                        } else {
                            println!("SRS-WELD DRAIN");
                            println!("  ratings seen   {}", r.ratings_seen);
                            println!("  nodes advanced {}", r.nodes_advanced);
                        }
                    }
                    Err(e) => {
                        eprintln!("srs-weld drain failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
            if args.iter().any(|a| a == "--due") {
                let target = arg_value(&args, "--target")
                    .and_then(|v| v.parse::<f64>().ok())
                    .filter(|v| v.is_finite())
                    .unwrap_or(0.9);
                let limit = arg_value(&args, "--limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(50);
                match srs_weld::due(now, &params, target, limit) {
                    Ok(set) => {
                        if json_mode {
                            let ids: Vec<String> = set
                                .iter()
                                .map(|(id, r)| format!("{{\"id\": {id}, \"r\": {r:.4}}}"))
                                .collect();
                            println!(
                                "{{\"tool\": \"srs-weld-due\", \"target\": {target}, \"due\": [{}]}}",
                                ids.join(", ")
                            );
                        } else {
                            println!("SRS-WELD DUE (target R >= {target}, limit {limit})");
                            for (id, r) in &set {
                                println!("  {id}  R={r:.4}");
                            }
                            println!("  due count {}", set.len());
                        }
                    }
                    Err(e) => {
                        eprintln!("srs-weld due failed: {e}");
                        std::process::exit(1);
                    }
                }
            }
            if !args.iter().any(|a| a == "--drain" || a == "--due") {
                eprintln!("usage: augmem srs-weld --drain | --due [--target 0.9] [--limit 50]");
                std::process::exit(2);
            }
        }
        "srs" => {
            let episodes: usize = arg_value(&args, "--episodes")
                .and_then(|v| v.parse().ok())
                .unwrap_or(6);
            let st = open_or_die(&store_path);
            let tp = store_path.join("truth.jsonl");
            let Ok(raw) = std::fs::read_to_string(&tp) else {
                eprintln!(
                    "no ground truth at {} -- run `augmem gen` first",
                    tp.display()
                );
                std::process::exit(1);
            };
            let set = lab::qset_from_v1_truth(&raw, "srs-training");
            let mut w = index::Weights::default();
            let no_rel = std::env::args().any(|a| a == "--no-relations");
            if no_rel {
                w.ppr_relations_min_cos = None;
            }
            let idx = index::Index::build_with(&st, w).unwrap_or_else(|e| {
                eprintln!("index: {e}");
                std::process::exit(1)
            });

            // The widths are the varying condition. Deliberately spanning the
            // near-duplicate boundary measured on the ladder (k=6 loses, k=9
            // holds), because that is where the outcome actually varies and a
            // condition under which every outcome is identical teaches nothing.
            let widths = [3usize, 6, 9, 6, 12, 6, 4, 9];
            let mut events: Vec<srs::Event> = Vec::new();
            let day = 86_400i64;
            let t0 = 1_757_000_000i64;
            for ep in 0..episodes {
                let k = widths[ep % widths.len()];
                let now = t0 + (ep as i64 + 1) * 3 * day;
                let r = match index::grade_set(
                    &st,
                    &idx,
                    &set,
                    k,
                    w,
                    index::Criterion::TokenOverlap90,
                    index::Plant::None,
                    None,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("grade failed: {e}");
                        std::process::exit(1);
                    }
                };
                for (id, rank) in &r.outcomes {
                    let g = srs::Grade::from_outcome(*rank, k);
                    events.push(srs::Event {
                        node_id: *id,
                        at: now,
                        grade: g,
                        recalled: g != srs::Grade::Forgot,
                    });
                }
                eprintln!(
                    "episode {ep}: emit width {k} -> {} outcomes, {} recalled",
                    r.outcomes.len(),
                    r.outcomes
                        .iter()
                        .filter(|(_, rk)| matches!(rk, Some(x) if *x <= k))
                        .count()
                );
            }

            let start = srs::Params::default();
            let rep = srs::fit(&events, &start, 40);
            println!("SRS TRAINING");
            println!("  events                  {}", events.len());
            println!("  scorable (2nd+ per node){:>5}", rep.scorable_events);
            println!("  log-loss, FSRS-5 defaults   {:.5}", rep.loss_before);
            println!("  log-loss, fitted here       {:.5}", rep.loss_after);
            println!(
                "  log-loss, BASE-RATE CONTROL {:.5}   <- must be beaten, or nothing was learned",
                rep.baseline_loss
            );
            let beats = rep.loss_after < rep.baseline_loss;
            println!(
                "\n  VERDICT: {}",
                if beats {
                    "the fitted model beats the base rate -- it has learned something about WHICH nodes are fragile"
                } else {
                    "the fitted model does NOT beat the base rate. It has learned nothing. \
                 Reported as a null; the prior stays pinned at identity."
                }
            );
            let out = store_path.join("srs-params.json");
            let _ = std::fs::write(
                &out,
                serde_json::to_string_pretty(&rep.params).unwrap_or_default(),
            );
            let ev = store_path.join("srs-events.jsonl");
            let mut s = String::new();
            for e in &events {
                s.push_str(&serde_json::to_string(e).unwrap_or_default());
                s.push('\n');
            }
            let _ = std::fs::write(&ev, s);
            println!(
                "\n  params -> {}\n  events -> {}",
                out.display(),
                ev.display()
            );
            println!(
                "\n  prior_strength stays {:.1} (PINNED IDENTITY). Rule: an SRS trained",
                rep.params.prior_strength
            );
            println!("  against a broken retriever learns the retriever's mistakes. The pin comes");
            println!("  out when the instrument is trusted, and this run does not decide that.");
        }

        "srsknobs" => {
            let p = srs::Params::default();
            for (name, v, prov, note) in p.enumerate() {
                println!("{name:<26} {v:>10.5}  {prov:?}\n    {note}");
            }
        }

        // ---- THE LABORATORY --------------------------------
        // "inject as many test nodes as we want and not worry about polluting
        // it". Ingest and wipe are first-class subcommands, not afterthoughts.
        //
        // GENERATION 2. Builds the corpus AND the family of
        // independently-scoreable question sets in one pass, then refuses to
        // write any of it if the corpus gates do not hold.
        "gen" => {
            let mut plan = lab::Plan {
                n_nodes: arg_value(&args, "--nodes")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(120_000),
                per_set: arg_value(&args, "--per-set")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(500),
                seed: arg_value(&args, "--seed")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(1),
                entities_per_set: arg_value(&args, "--entities-per-set")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(4_000),
                attrs_per_set: arg_value(&args, "--attrs-per-set")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(9),
                vocab: arg_value(&args, "--vocab")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(20_000),
                zipf: arg_value(&args, "--zipf")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(1.0),
                families: lab::ALL_FAMILIES.to_vec(),
            };
            if let Some(only) = arg_value(&args, "--families") {
                plan.families = only
                    .split(',')
                    .filter_map(|nm| lab::ALL_FAMILIES.iter().copied().find(|f| f.name() == nm))
                    .collect();
                if plan.families.is_empty() {
                    eprintln!(
                        "--families matched nothing. Known: {}",
                        lab::ALL_FAMILIES
                            .iter()
                            .map(|f| f.name())
                            .collect::<Vec<_>>()
                            .join(",")
                    );
                    std::process::exit(2);
                }
            }
            let mut st = open_or_die(&store_path);
            let t0 = std::time::Instant::now();
            eprintln!(
                "LABORATORY GENERATION 2 -- {} sets x {} items, {} nodes, seed {}",
                plan.families.len(),
                plan.per_set,
                plan.n_nodes,
                plan.seed
            );
            let g = match lab::generate_corpus(&mut st, &plan) {
                Err(e) => {
                    eprintln!("gen failed: {e}");
                    std::process::exit(1);
                }
                Ok(g) => g,
            };
            let secs = t0.elapsed().as_secs_f64();
            eprintln!(
                "generated {} nodes in {:.1}s ({:.0} nodes/s)",
                g.n_nodes,
                secs,
                g.n_nodes as f64 / secs.max(1e-9)
            );

            // ---- THE CORPUS GATES ----------------------------------------
            // Asserted here, before a truth file exists, because generation
            // 1's published figures did not reproduce and nothing in its
            // output said so.
            println!("\nCORPUS GATES");
            println!(
                "  duplicate questions        {:>10}   (must be 0)",
                g.duplicate_questions
            );
            println!(
                "  leaked nonces              {:>10}   (must be 0)",
                g.leaked_nonces
            );
            println!(
                "  family profile collisions  {:>10}   (must be 0 -- V1-D3)",
                g.profile_collisions
            );
            println!("\nV1-D1  ID CARRIES NO SIGNAL ABOUT CORRECTNESS");
            println!(
                "  families measured          {:>10}",
                g.id_signal.n_families
            );
            println!(
                "  P(lowest id in family is a gold)  {:.4}",
                g.id_signal.p_gold_lowest
            );
            println!(
                "  chance                            {:.4}  +/- {:.4}",
                g.id_signal.expected, g.id_signal.sd
            );
            println!(
                "  z                                 {:+.2}     (|z| must be < 3)",
                g.id_signal.z
            );
            println!(
                "  point-biserial r(id, is_gold)     {:+.5}  (must be ~0)",
                g.id_signal.r_id_gold
            );
            println!("\nV1-D2  LENGTH DISTRIBUTION vs THE REAL STORE");
            println!(
                "  n {}  mean {:.1}  sd {:.1}  CV {:.3}",
                g.len_stats.n, g.len_stats.mean, g.len_stats.sd, g.len_stats.cv
            );
            println!(
                "  p50 {}  p90 {}  p99 {}  max {}",
                g.len_stats.p50, g.len_stats.p90, g.len_stats.p99, g.len_stats.max
            );
            println!(
                "  real store (3,376,239 nodes; 99,301 tokenised): mean 177.8  sd 675.3  CV 3.799"
            );
            println!("             p50 40  p90 549  p99 1069  max 47771");
            println!("  generation 1 for comparison:                    CV 0.0018  (0.85 tokens at mean 461.7)");

            let mut refuse: Vec<String> = Vec::new();
            if g.duplicate_questions > 0 {
                refuse.push(format!("{} duplicate questions", g.duplicate_questions));
            }
            if g.leaked_nonces > 0 {
                refuse.push(format!("{} leaked nonces", g.leaked_nonces));
            }
            if g.profile_collisions > 0 {
                refuse.push(format!(
                    "{} family profile/length collisions -- exact ties are REACHABLE",
                    g.profile_collisions
                ));
            }
            if g.id_signal.z.abs() >= 3.0 {
                refuse.push(format!("id carries signal: z = {:+.2}", g.id_signal.z));
            }
            if g.len_stats.cv < 3.799 * 0.8 || g.len_stats.cv > 3.799 * 1.2 {
                refuse.push(format!(
                    "length CV {:.3} is not within 20% of the real store's 3.799",
                    g.len_stats.cv
                ));
            }

            // ---- THE EMPIRICAL TIE PROBE ---------------------------------
            // The structural guarantee above is an argument. This runs the
            // actual scorer at b=0, where generation 1's ties were exact.
            eprintln!("\nbuilding index for the tie probe ...");
            let w0 = index::Weights::default();
            let idx = index::Index::build_with(&st, w0).unwrap_or_else(|e| {
                eprintln!("index: {e}");
                std::process::exit(1)
            });
            println!("\nV1-D3  EXACT TIES A GOLD IS PART OF, AT b IN {{0.0, 0.75}}, TOP 50");
            println!("  IN-FAMILY  = the gold tied with a document built to compete with it.");
            println!("               Generation 1's defect exactly. MUST BE 0.");
            println!("  OUT-FAMILY = the gold tied with unrelated background. Unavoidable BM25");
            println!("               arithmetic at b=0; reported, not refused. What must hold is");
            println!("               that the id tie-break resolving them is FAIR.");
            println!(
                "  {:<24} {:>7} {:>10} {:>11}  first",
                "family", "probed", "IN-FAMILY", "out-family"
            );
            let mut tie_total = 0usize;
            let mut out_total = 0usize;
            let mut tie_groups = 0usize;
            let mut gold_won = 0usize;
            for s in &g.sets {
                let p = index::count_reachable_ties(&idx, s, 50, &[0.0, 0.75]);
                tie_total += p.in_family;
                out_total += p.out_of_family;
                tie_groups += p.tie_groups;
                gold_won += p.gold_won;
                println!(
                    "  {:<24} {:>7} {:>10} {:>11}  {}",
                    s.family.name(),
                    p.probed,
                    p.in_family,
                    p.out_of_family,
                    match p.first_offender {
                        Some(q) => format!("item {q}"),
                        None => "clean".into(),
                    }
                );
            }
            if tie_total > 0 {
                refuse.push(format!(
                    "{tie_total} questions have an IN-FAMILY gold tie -- V1-D3 is NOT closed"
                ));
            }
            println!("\n  TIE-BREAK FAIRNESS -- does an exact tie favour the gold?");
            if tie_groups == 0 {
                println!("    no gold was in any tie group. Nothing to be unfair about.");
            } else {
                let won = gold_won as f64 / tie_groups as f64;
                // Chance depends on group size; with a shuffled id space the
                // gold holds the lowest id of a group of size m with
                // probability 1/m, and observed group sizes here are small.
                println!(
                    "    gold held the lowest id in {}/{} tie groups = {:.3}",
                    gold_won, tie_groups, won
                );
                println!(
                    "    generation 1 scored 1.000 on this by construction -- every gold id was"
                );
                println!(
                    "    allocated before any distractor existed, so it won every tie it entered."
                );
                if won > 0.75 {
                    refuse.push(format!(
                        "tie-break FAVOURS THE GOLD: it wins {won:.3} of tie groups. \
                         Ids are carrying signal after all."
                    ));
                }
            }

            if !refuse.is_empty() {
                eprintln!(
                    "\nREFUSING to write the question sets. A corpus that cannot identify its own"
                );
                eprintln!(
                    "answers, or whose id order is a proxy for correctness, or in which exact ties"
                );
                eprintln!(
                    "are reachable, cannot grade anything. No score may be quoted from this store."
                );
                for r in &refuse {
                    eprintln!("  - {r}");
                }
                std::process::exit(1);
            }

            // ---- WRITE THE SETS ------------------------------------------
            let sets_path = store_path.join("qsets.jsonl");
            let _ = std::fs::write(&sets_path, lab::sets_to_json(&g.sets));
            println!("\nQUESTION SETS");
            println!(
                "  {:<24} {:>6} {:>8} {:>7} {:>7}  {:<8} lock",
                "family", "items", "ceiling", "unansw", "dropped", "sealed"
            );
            for s in &g.sets {
                println!(
                    "  {:<24} {:>6} {:>8} {:>7} {:>7}  {:<8} {}",
                    s.family.name(),
                    s.items.len(),
                    s.ceiling(),
                    s.n_unanswerable(),
                    s.n_dropped(),
                    if s.sealed { "SEALED" } else { "-" },
                    &s.lock[..16]
                );
            }
            // The sealed set's lock goes in its own file, so the number that
            // has to still match on the day it is opened is recorded now and
            // not reconstructed later.
            if let Some(sealed) = g.sets.iter().find(|s| s.sealed) {
                let lockfile = store_path.join("SEALED.lock");
                let _ = std::fs::write(&lockfile, format!(
                    "SEALED HELD-OUT SET -- DO NOT SCORE\nname   {}\nitems  {}\nceiling {}\nlock   {}\n\
                     locked_at {}\n\nThe last held-out set in this deployment was contaminated to the point that\n\
                     heldout_questions_clean = 0, so nothing measured against it estimated\n\
                     generalisation at all. This one is locked before anything ran. `augmem grade`\n\
                     REFUSES to score it. Open it only when a decision is actually being made, and\n\
                     check this lock first.\n",
                    sealed.name, sealed.items.len(), sealed.ceiling(), sealed.lock,
                    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs()).unwrap_or(0)));
                println!("\n  sealed lock -> {}", lockfile.display());
            }
            let _ = std::fs::write(
                store_path.join("shape.json"),
                serde_json::json!({
                    "generator": "lab2", "n_nodes": g.n_nodes, "seed": plan.seed,
                    "per_set": plan.per_set, "entities_per_set": plan.entities_per_set,
                    "attrs_per_set": plan.attrs_per_set, "vocab": plan.vocab, "zipf": plan.zipf,
                    "families": plan.families.iter().map(|f| f.name()).collect::<Vec<_>>(),
                    "len_cv": g.len_stats.cv, "len_mean": g.len_stats.mean,
                    "len_p50": g.len_stats.p50, "len_p99": g.len_stats.p99, "len_max": g.len_stats.max,
                    "id_signal_z": g.id_signal.z, "id_signal_r": g.id_signal.r_id_gold,
                    "reachable_ties": tie_total
                }).to_string(),
            );
            println!("\n  question sets -> {}", sets_path.display());
            println!("\nALL CORPUS GATES HOLD. This store may be scored.");
        }

        // ---- GENERATION 1, RETIRED, KEPT REACHABLE ---------------------------
        // The generator that produced every r0..r7 number. It is wrong in four
        // named ways (see `lab_v1.rs`) and it stays here unaltered so those
        // numbers remain reproducible. Grade a corpus built by this with
        // `--criterion v1`, or the criterion changes underneath the comparison
        // and the reproduction is not one.
        "gen-v1" => {
            let n: u64 = arg_value(&args, "--nodes")
                .and_then(|v| v.parse().ok())
                .unwrap_or(10_000);
            let q: usize = arg_value(&args, "--questions")
                .and_then(|v| v.parse().ok())
                .unwrap_or(200);
            let seed: u64 = arg_value(&args, "--seed")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            let shape = lab_v1::ShapeV1 {
                entities: arg_value(&args, "--entities")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(4_000),
                attributes: arg_value(&args, "--attrs")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(64),
                vocab: arg_value(&args, "--vocab")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(20_000),
                zipf: arg_value(&args, "--zipf")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(1.0),
                filler_terms: arg_value(&args, "--filler")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(40),
                answer_depth: arg_value(&args, "--depth")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
                near_dupes: arg_value(&args, "--neardupes")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
                confusables: arg_value(&args, "--confusables")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
            };
            let mut st = open_or_die(&store_path);
            let t0 = std::time::Instant::now();
            eprintln!(
                "RETIRED GENERATOR v1 -- historical control only. See lab_v1.rs for the four"
            );
            eprintln!("defects this corpus has. Do not quote a new result from it.");
            eprintln!(
                "corpus shape: vocab={} zipf={} filler={}",
                shape.vocab, shape.zipf, shape.filler_terms
            );
            match lab_v1::generate_v1(&mut st, n, q, seed, shape) {
                Err(e) => {
                    eprintln!("gen failed: {e}");
                    std::process::exit(1);
                }
                Ok(g) => {
                    let secs = t0.elapsed().as_secs_f64();
                    eprintln!(
                        "generated {} nodes, {} questions with CONSTRUCTED ground truth, \
                         seed {seed}, in {:.1}s ({:.0} nodes/s)",
                        g.n_nodes,
                        g.truth.len(),
                        secs,
                        g.n_nodes as f64 / secs.max(1e-9)
                    );
                    // THE CORPUS GATES, asserted before any arm is allowed to
                    // quote a number. Both of these were VIOLATED by the first
                    // generator and neither was checked, which is why its
                    // published figures did not reproduce.
                    eprintln!(
                        "corpus gate: duplicate questions {} (must be 0) · leaked nonces {} (must be 0)",
                        g.duplicate_questions, g.leaked_nonces
                    );
                    if g.duplicate_questions > 0 || g.leaked_nonces > 0 {
                        eprintln!(
                            "REFUSING to write ground truth: a corpus that cannot identify its own \
                             answers cannot grade anything. No score may be quoted from this store."
                        );
                        std::process::exit(1);
                    }
                    let path = store_path.join("truth.jsonl");
                    let mut out = String::new();
                    for t in &g.truth {
                        out.push_str(&format!(
                            "{{\"question\":{},\"answer_node_id\":{},\"answer_text\":{},\"nonce\":{}}}\n",
                            serde_json::to_string(&t.question).unwrap(),
                            t.answer_node_id,
                            serde_json::to_string(&t.answer_text).unwrap(),
                            serde_json::to_string(&t.nonce).unwrap()
                        ));
                    }
                    let _ = std::fs::write(&path, out);
                    let _ = std::fs::write(
                        store_path.join("shape.json"),
                        serde_json::json!({
                            "entities": shape.entities, "attributes": shape.attributes,
                            "vocab": shape.vocab, "zipf": shape.zipf,
                            "filler_terms": shape.filler_terms, "answer_depth": shape.answer_depth,
                            "near_dupes": shape.near_dupes, "confusables": shape.confusables,
                            "n_nodes": g.n_nodes, "n_questions": g.truth.len(), "seed": seed
                        })
                        .to_string(),
                    );
                    eprintln!("ground truth -> {}", path.display());
                }
            }
        }

        "wipe" => {
            if !args.iter().any(|a| a == "--yes") {
                eprintln!("wipe DESTROYS {}. Re-run with --yes.", store_path.display());
                eprintln!("(Guarded: paths that look like a live store are refused outright.)");
                std::process::exit(2);
            }
            match lab::wipe(&store_path) {
                Ok(()) => eprintln!("wiped {}", store_path.display()),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }

        // SPEC 3.9 + 3.2 + 6/M2c. The shipped half of the migration: class at
        // write, chunk at write, into a PARALLEL store. The live augmem is
        // not read by this binary and not written by it -- the extraction is
        // `infra/augmem-v2/export-ambient.sh`, read-only, and it hands over
        // a JSONL file.
        "ingest" => {
            let Some(from) = arg_value(&args, "--from") else {
                eprintln!("usage: augmem ingest --from PATH.jsonl [--store PATH] [--conf PATH] [--batch N]");
                std::process::exit(2);
            };
            let conf_path = arg_value(&args, "--conf")
                .or_else(|| std::env::var("AUGMEM_CLASSES").ok())
                .unwrap_or_else(|| "config/classes.conf".into());
            let batch: usize = arg_value(&args, "--batch")
                .and_then(|v| v.parse().ok())
                .unwrap_or(500);

            let conf_src =
                cli_read_regular_utf8_nofollow(Path::new(&conf_path)).unwrap_or_else(|e| {
                    eprintln!("cannot read {conf_path}: {e}");
                    std::process::exit(1)
                });
            let table = ingest::ClassTable::parse(&conf_src).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(1)
            });
            let jsonl = cli_read_regular_utf8_nofollow(Path::new(&from)).unwrap_or_else(|e| {
                eprintln!("cannot read {from}: {e}");
                std::process::exit(1)
            });

            let mut st = open_or_die(&store_path);
            // THE CONTROL ARM. `--no-chunk` writes the SAME rows as whole
            // documents, so a chunked store and an unchunked store differ in
            // exactly one thing: the write geometry. That is what makes the
            // chunked-versus-unchunked falsifier a comparison of the mechanism rather than of two
            // different corpora.
            let g = if args.iter().any(|a| a == "--no-chunk") {
                chunk::ChunkGeometry {
                    min_tokens_to_chunk: usize::MAX,
                    ..chunk::ChunkGeometry::default()
                }
            } else {
                chunk::ChunkGeometry::default()
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            eprintln!(
                "ingest {from} -> {} (geometry {}/{}, cap {:?}, min {})",
                store_path.display(),
                g.width,
                g.stride,
                g.max_chunks,
                g.min_tokens_to_chunk
            );
            let t0 = std::time::Instant::now();
            let rep = ingest::ingest_jsonl(&mut st, &table, &jsonl, g, now, batch, |r| {
                eprint!(
                    "\r  {} docs, {} chunks",
                    r.documents_written, r.chunks_written
                );
            })
            .unwrap_or_else(|e| {
                eprintln!("\ningest: {e}");
                std::process::exit(1)
            });
            let secs = t0.elapsed().as_secs_f64();
            eprintln!("\r  done in {secs:.1}s{:20}", "");
            // The receipt, as JSON on stdout, so it can be diffed against the
            // census rather than read out of a log.
            println!(
                "{{\"lines_read\":{},\"documents_written\":{},\"documents_chunked\":{},\"chunks_written\":{},\
                  \"row_multiplier\":{:.4},\"parse_errors\":{},\"empty_content_skipped\":{},\"refused\":{},\
                  \"by_class\":{},\"by_mem_type\":{},\"seconds\":{:.1}}}",
                rep.lines_read, rep.documents_written, rep.documents_chunked, rep.chunks_written,
                rep.row_multiplier(), rep.parse_errors, rep.empty_content_skipped, rep.refused,
                serde_json::to_string(&rep.by_class).unwrap_or_else(|_| "{}".into()),
                serde_json::to_string(&rep.by_mem_type).unwrap_or_else(|_| "{}".into()),
                secs
            );
            // TWINDEDUP: a separate line, ONLY when the link flag is on, so the
            // flag-off stdout stays byte-identical to the base binary.
            if twin::link_enabled() {
                println!("{{\"twins_linked\":{}}}", rep.twins_linked);
            }
        }
        // E3. ASSIGN REPRESENTATIONS. The subcommand that took v2 from "can store and
        // rank lexically" to "can do semantic retrieval".
        //
        // Two modes, and the order between them is not optional:
        //   --fit-mu   embed a sample RAW and fit the centring mean. This is the
        //              only path in the program that handles an uncentred vector,
        //              and it returns a `Centring`, never a `Representation` --
        //              no storable vector is produced here.
        //   (default)  encode every scoring unit WITH that mean applied.
        // The granite arm refuses to start without the mean. There is no
        // "encode anyway, uncentred" flag, because uncentred granite measured
        // 0.893 effective dimension against 15.474 centred and a flag is exactly
        // how that regression would eventually ship.
        "encode" => encode_cli(&args, &mut open_or_die(&store_path), true),

        // THE EMIT-SLOT COMPETITION NUMBER, and it is a COMPOSITION CENSUS, not
        // a score. Nothing here is graded, no gold is consulted and no question
        // set is burned -- it counts what KIND of row occupies the slate, which
        // needs no ground truth and therefore needs no instrument.
        //
        // Six slots. This drives the real ranker.
        //
        // MUST NOT BE QUOTED AS RECALL. It says nothing about whether the right
        // answer was found -- only about who is standing in the doorway. I1
        // (ranking, not reach) is the standing warning.
        "slatecensus" => {
            let Some(qfile) = arg_value(&args, "--queries") else {
                eprintln!("usage: augmem slatecensus --queries FILE [--k N] [--store PATH]");
                std::process::exit(2);
            };
            let k: usize = arg_value(&args, "--k")
                .and_then(|v| v.parse().ok())
                .unwrap_or(6);
            let qs = cli_read_regular_utf8_nofollow(Path::new(&qfile)).unwrap_or_else(|e| {
                eprintln!("cannot read {qfile}: {e}");
                std::process::exit(1)
            });
            let st = open_or_die(&store_path);
            let idx = index::Index::build(&st).unwrap_or_else(|e| {
                eprintln!("index: {e}");
                std::process::exit(1)
            });
            let w = index::Weights::default();
            let mut per_type: std::collections::BTreeMap<String, u64> = Default::default();
            let mut emitted = 0u64;
            let mut n_q = 0u64;
            let mut empty = 0u64;
            // Per-question share, so the headline is not one long query's
            // slate dominating the pooled count.
            let mut fast_shares: Vec<f64> = Vec::new();
            let mut all_fast = 0u64;
            for line in qs.lines() {
                let q = line.trim();
                if q.is_empty() {
                    continue;
                }
                n_q += 1;
                let hits = idx.query_parents(q, k, w);
                if hits.is_empty() {
                    empty += 1;
                    continue;
                }
                let mut fast_here = 0u64;
                for (id, _) in &hits {
                    let mt = st
                        .get_node(*id)
                        .ok()
                        .flatten()
                        .map(|n| n.mem_type)
                        .unwrap_or(node::MemType::Unknown);
                    *per_type.entry(mt.as_str().to_string()).or_insert(0) += 1;
                    emitted += 1;
                    if mt.is_fast() {
                        fast_here += 1;
                    }
                }
                all_fast += fast_here;
                fast_shares.push(fast_here as f64 / hits.len() as f64);
                if fast_here as usize == hits.len() {
                    // every slot taken by the fast store
                }
            }
            let all_fast_qs = fast_shares.iter().filter(|s| **s >= 0.999).count();
            let mean_share = if fast_shares.is_empty() {
                0.0
            } else {
                fast_shares.iter().sum::<f64>() / fast_shares.len() as f64
            };
            println!(
                "{{\"queries\":{n_q},\"queries_with_no_hit\":{empty},\"k\":{k},\
                  \"rows_emitted\":{emitted},\"rows_emitted_fast\":{all_fast},\
                  \"pooled_fast_share\":{:.4},\"mean_per_question_fast_share\":{:.4},\
                  \"questions_with_every_slot_fast\":{all_fast_qs},\
                  \"by_mem_type\":{}}}",
                if emitted > 0 {
                    all_fast as f64 / emitted as f64
                } else {
                    0.0
                },
                mean_share,
                serde_json::to_string(&per_type).unwrap_or_else(|_| "{}".into())
            );
        }

        // TWINCENSUS: offline, READ-ONLY census of twin units (same content_hash / same normalized
        // source path / both) in a store COPY. Never opens a store a running process holds; never
        // touches a socket; never uses the default (live) store path -- --store is mandatory. Exit
        // codes: 0 ok, 1 failed, 2 usage, 3 refused (held / unsafe store). W3-P6 REPLICATION
        // primary -> replica (ship.rs). --store is mandatory on every subcommand; nothing here
        // defaults to a live store.
        "ship" => ship_cli(&args),

        "twincensus" => {
            let Some(sp) = arg_value(&args, "--store") else {
                eprintln!("usage: augmem twincensus --store DIR [--top N] [--include-chunks] [--all-states] [--no-hash-store] [--list-undecodable] [--out FILE]");
                eprintln!("  --store is mandatory (no default: this command must never default to a live store)");
                std::process::exit(2);
            };
            let mut o = twincensus::Opts::default();
            if let Some(t) = arg_value(&args, "--top").and_then(|v| v.parse().ok()) {
                o.top = t;
            }
            o.include_chunks = args.iter().any(|a| a == "--include-chunks");
            o.all_states = args.iter().any(|a| a == "--all-states");
            o.hash_store = !args.iter().any(|a| a == "--no-hash-store");
            o.list_undecodable = args.iter().any(|a| a == "--list-undecodable");
            match twincensus::run(std::path::Path::new(&sp), &o) {
                Ok(v) => {
                    let text = serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into());
                    if let Some(out) = arg_value(&args, "--out") {
                        if let Err(e) = cli_write_regular_nofollow(Path::new(&out), text.as_bytes())
                        {
                            eprintln!("twincensus: cannot write {out}: {e}");
                            std::process::exit(1);
                        }
                    }
                    println!("{text}");
                }
                Err(twincensus::CensusError::Refused(m)) => {
                    eprintln!("twincensus: REFUSED: {m}");
                    std::process::exit(3);
                }
                Err(twincensus::CensusError::Failed(m)) => {
                    eprintln!("twincensus: FAILED: {m}");
                    std::process::exit(1);
                }
            }
        }

        // TWINLINK: retro-backfill twin_of links on a store COPY. Dry-run by default;
        // --apply writes. --store mandatory (never defaults to live). Exit 0/1/2/3.
        "twinlink" => {
            let Some(sp) = arg_value(&args, "--store") else {
                eprintln!("usage: augmem twinlink --store DIR [--apply] [--map FILE]");
                eprintln!("  --store is mandatory (no default: this command must never default to a live store)");
                std::process::exit(2);
            };
            let apply = args.iter().any(|a| a == "--apply");
            let map_out = arg_value(&args, "--map").map(std::path::PathBuf::from);
            match twinlink::run(std::path::Path::new(&sp), apply, map_out.as_deref()) {
                Ok(r) => {
                    println!(
                        "{{\"groups\":{},\"members\":{},\"already_linked\":{},\"linked\":{},\"head_self_skipped\":{},\"applied\":{}}}",
                        r.groups, r.members, r.already_linked, r.linked, r.head_self_skipped, apply
                    );
                }
                Err(m) => {
                    let code = if m.starts_with("REFUSED") { 3 } else { 1 };
                    eprintln!("twinlink: {m}");
                    std::process::exit(code);
                }
            }
        }

        // I4, re-measured on the store as written. A CENSUS, not a score --
        // see the header of reach.rs for why it must not be quoted as a
        // retrieval improvement.
        "reach" => {
            let t: usize = arg_value(&args, "--truncate")
                .and_then(|v| v.parse().ok())
                .unwrap_or(128);
            let st = open_or_die(&store_path);
            let r = reach::measure(&st, t).unwrap_or_else(|e| {
                eprintln!("reach: {e}");
                std::process::exit(1)
            });
            println!(
                "{{\"truncate_tokens\":{},\"documents\":{},\"tokens_total\":{},\"tokens_reachable\":{},\
                  \"reachable_fraction\":{:.4},\"discarded_fraction\":{:.4},\
                  \"documents_fully_reachable\":{},\"documents_truncated\":{},\
                  \"p50_tokens\":{},\"p90_tokens\":{},\"max_tokens\":{}}}",
                t, r.documents, r.tokens_total, r.tokens_reachable,
                r.reachable_fraction(), r.discarded_fraction(),
                r.documents_fully_reachable, r.documents_truncated,
                r.p50_tokens, r.p90_tokens, r.max_tokens
            );
        }

        "resolve" => {
            let mut st = open_or_die(&store_path);
            if let Some(batch) = arg_value(&args, "--batch") {
                let src = cli_read_regular_utf8_nofollow(Path::new(&batch)).unwrap_or_else(|e| {
                    eprintln!("cannot read {batch}: {e}");
                    std::process::exit(1);
                });
                let rows: Vec<serde_json::Value> = serde_json::from_str(&src).unwrap_or_else(|e| {
                    eprintln!("cannot parse {batch} as JSON array: {e}");
                    std::process::exit(1);
                });
                let pairs: Vec<(u64, String)> = rows
                    .iter()
                    .filter_map(|r| {
                        Some((
                            r.get("node")?.as_u64()?,
                            r.get("phrasing")?.as_str()?.to_string(),
                        ))
                    })
                    .collect();
                let refs: Vec<(u64, &str)> = pairs.iter().map(|(n, p)| (*n, p.as_str())).collect();
                let receipts = resolve::resolve_batch(&mut st, &refs);
                let n_learned = receipts.iter().filter(|r| r.appended).count();
                st.commit().unwrap_or_else(|e| {
                    eprintln!("resolve: commit failed: {e}");
                    std::process::exit(1);
                });
                println!(
                    "{{\"batch\":true,\"pairs\":{},\"learned\":{},\"receipts\":{}}}",
                    pairs.len(),
                    n_learned,
                    serde_json::to_string(&receipts).unwrap_or_default()
                );
            } else {
                let Some(node) = arg_value(&args, "--node").and_then(|v| v.parse::<u64>().ok())
                else {
                    eprintln!("usage: augmem resolve --store PATH (--node ID --phrasing \"<user phrasing>\" | --batch PATH.jsonl)");
                    std::process::exit(2);
                };
                let Some(phrasing) = arg_value(&args, "--phrasing") else {
                    eprintln!("usage: augmem resolve --node ID --phrasing \"<user phrasing>\"");
                    std::process::exit(2);
                };
                let r = resolve::resolve(&mut st, node, &phrasing);
                st.commit().unwrap_or_else(|e| {
                    eprintln!("resolve: commit failed: {e}");
                    std::process::exit(1);
                });
                println!("{}", serde_json::to_string(&r).unwrap_or_default());
            }
        }

        "query" => {
            // Skip flag VALUES too.
            let mut q = String::new();
            let mut i = 1;
            while i < args.len() {
                if args[i].starts_with("--") {
                    i += if args[i].starts_with("--backend=")
                        || matches!(
                            args[i].as_str(),
                            "--yes" | "--json" | "--semantic" | "--hybrid" | "--native"
                        ) {
                        1
                    } else {
                        2
                    };
                    continue;
                }
                q = args[i].clone();
                break;
            }
            if q.is_empty() {
                eprintln!("usage: augmem query \"<text>\" [--k N]");
                std::process::exit(2);
            }
            let k: usize = arg_value(&args, "--k")
                .and_then(|v| v.parse().ok())
                .unwrap_or(6);
            let want_json = args.iter().any(|a| a == "--json");
            let max_bytes = if args.iter().any(|a| a == "--max-bytes") {
                arg_value(&args, "--max-bytes")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or_else(|| {
                        eprintln!("invalid evidence budget");
                        std::process::exit(2)
                    })
            } else {
                evidence::DEFAULT_BUDGET
            };
            evidence::validate_budget(max_bytes).unwrap_or_else(|e| {
                eprintln!("{e}");
                std::process::exit(2)
            });
            let scope = if args.iter().any(|a| a == "--tenant" || a == "--project") {
                match (arg_value(&args, "--tenant"), arg_value(&args, "--project")) {
                    (Some(t), Some(p)) if !t.starts_with("--") && !p.starts_with("--") => {
                        Some(organization::Scope::new(t, p).unwrap_or_else(|e| {
                            eprintln!("scope: {e}");
                            std::process::exit(2)
                        }))
                    }
                    _ => {
                        eprintln!("scope requires both --tenant ID and --project ID");
                        std::process::exit(2)
                    }
                }
            } else {
                None
            };
            let st = open_or_die(&store_path);
            let t0 = std::time::Instant::now();
            let idx = match scope.as_ref() {
                Some(s) => index::Index::build_scoped(&st, index::Weights::default(), s),
                None => index::Index::build(&st),
            }
            .unwrap_or_else(|e| {
                eprintln!("index: {e}");
                std::process::exit(1)
            });
            let build_ms = t0.elapsed().as_millis();
            let t1 = std::time::Instant::now();
            // SPEC 3.2: rank rows, RETURN PARENTS, dedup after ranking. On a
            // store with no chunks this is identical to `query` -- `ret_of` is
            // empty and every row returns itself -- so there is one served path
            // rather than two that can drift.
            // THE QUERY MUST BE EMBEDDED BY THE INDEX'S OWN ERA. Not by the
            // configured default, not by "whatever encoder is around" -- by the
            // era the stored vectors are in, read off the store and used to
            // rebuild the same encoder. A query embedded in a different geometry
            // than the corpus returns plausible nonsense and looks like a bad
            // model rather than a bug, which is how it would survive review.
            let lane = if args.iter().any(|a| a == "--semantic") {
                "semantic"
            } else if args.iter().any(|a| a == "--hybrid") {
                "hybrid"
            } else {
                "lexical"
            };
            let hits = if lane == "lexical" {
                idx.query_parents(&q, k, index::Weights::default())
            } else {
                let Some(era_id) = idx.era() else {
                    eprintln!("this store has no vectors -- run `augmem encode` first");
                    std::process::exit(1);
                };
                let era = match encode::load_era(&st, era_id) {
                    Ok(Some(e)) => e,
                    Ok(None) => {
                        eprintln!("store has vectors in era {era_id} but no era record for it");
                        std::process::exit(1)
                    }
                    Err(e) => {
                        eprintln!("era: {e}");
                        std::process::exit(1)
                    }
                };
                let choice = encode::choice_for_era(&era);
                let mut enc = match encode::open_encoder(choice, "augmem query", &encode::now_utc())
                {
                    Ok(Some(e)) => e,
                    _ => {
                        eprintln!("cannot open the encoder this index was built with");
                        std::process::exit(1)
                    }
                };
                if enc.era_id() != era_id {
                    eprintln!(
                        "REFUSING TO QUERY: this index is era {era_id} ({}) but the encoder \
                         available right now is era {} ({}). Embedding the query in a different \
                         geometry than the corpus would return plausible nonsense.",
                        era.model,
                        enc.era_id(),
                        enc.era().model
                    );
                    std::process::exit(1);
                }
                let qtext = encode::EncoderEra::query_text(&q);
                let qv = enc.encode(&[qtext.as_str()]).unwrap_or_else(|e| {
                    eprintln!("encode query: {e}");
                    std::process::exit(1)
                });
                let qv = qv[0].to_f32();
                if lane == "semantic" {
                    idx.semantic_query_parents(&qv, k)
                } else {
                    idx.hybrid_query_parents(&q, &qv, k, index::Weights::default(), 60.0)
                }
            };
            let query_us = t1.elapsed().as_micros();
            eprintln!(
                "index {} units ({} chunk rows, {} vectors, coverage {:.1}%, era {}) built in \
                 {build_ms}ms; {lane} query {query_us}us",
                idx.n_units(),
                idx.n_chunk_rows(),
                idx.n_vectors(),
                idx.vector_coverage() * 100.0,
                idx.era()
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "none".into())
            );
            if want_json {
                match evidence::render(&st, &q, scope.as_ref(), lane, &hits, max_bytes) {
                    Ok(packet) => print!("{packet}"),
                    Err(error) => {
                        eprintln!("evidence: {error}");
                        std::process::exit(2)
                    }
                }
            } else {
                for (id, sc) in hits {
                    if let Ok(Some(n)) = st.get_node(id) {
                        if scope.is_some() && n.organization.as_ref() != scope.as_ref() {
                            eprintln!(
                                "scope changed before source delivery; refusing stale result"
                            );
                            std::process::exit(1);
                        }
                        println!("{sc:8.3}  [{id}]  {}  ({})", n.title, n.namespace);
                    }
                }
            }
        }

        // THE GRADER (G1). Answer-bearing, with its controls in the code.
        "grade" | "labcal" => {
            let calibrating = cmd == "labcal";
            let k: usize = arg_value(&args, "--k")
                .and_then(|v| v.parse().ok())
                .unwrap_or(6);
            let st = open_or_die(&store_path);
            // GENERATION 2 sets if they exist; otherwise a generation-1
            // truth file, presented as a one-set single-gold set and graded
            // with v1's criterion so its numbers reproduce.
            let sp = store_path.join("qsets.jsonl");
            let tp = store_path.join("truth.jsonl");
            let (mut sets, criterion) = if sp.exists() {
                let raw = std::fs::read_to_string(&sp).unwrap_or_default();
                // --criterion gold|nonce|v1 (TWO-TOKEN flag: arg_value, the
                // silent-concatenation bug this tree once shipped). Default
                // nonce = generation 2, unchanged.
                let criterion = match arg_value(&args, "--criterion").as_deref() {
                    Some("gold") => index::Criterion::GoldRetrieval,
                    Some("v1") => index::Criterion::TokenOverlap90,
                    Some("nonce") | None => index::Criterion::NonceAnchored,
                    Some(other) => {
                        eprintln!("--criterion must be gold, nonce or v1 (got {other:?})");
                        std::process::exit(2);
                    }
                };
                (lab::sets_from_json(&raw), criterion)
            } else if tp.exists() {
                let raw = std::fs::read_to_string(&tp).unwrap_or_default();
                eprintln!(
                    "NOTE: no qsets.jsonl -- this is a GENERATION 1 corpus. Grading with v1's"
                );
                eprintln!("      criterion so its published numbers reproduce. See lab_v1.rs.");
                (
                    vec![lab::qset_from_v1_truth(&raw, "generation-1-historical")],
                    index::Criterion::TokenOverlap90,
                )
            } else {
                eprintln!(
                    "no question sets at {} and no ground truth at {} -- run `augmem gen`",
                    sp.display(),
                    tp.display()
                );
                std::process::exit(1);
            };
            if let Some(only) = arg_value(&args, "--set") {
                sets.retain(|s| s.family.name() == only || s.name == only);
            }
            // THE SEAL. Scoring the held-out set requires saying so out loud.
            let unseal = args.iter().any(|a| a == "--unseal-i-am-making-a-decision");
            if !unseal {
                sets.retain(|s| !s.sealed);
            }
            if sets.is_empty() {
                eprintln!("no sets to grade (the sealed set is excluded unless you pass");
                eprintln!("--unseal-i-am-making-a-decision, and you should not)");
                std::process::exit(1);
            }
            let mut w = index::Weights::default();
            w.truncate_tokens = arg_value(&args, "--truncate")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            w.passage_len = arg_value(&args, "--passage")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            if let Some(v) = arg_value(&args, "--tw").and_then(|v| v.parse().ok()) {
                w.title = v;
            }
            if let Some(v) = arg_value(&args, "--nsw").and_then(|v| v.parse().ok()) {
                w.namespace = v;
            }
            // NSZERO:
            // --ns-score V overrides the namespace weight; --ns-score 0 was
            // the certified winning arm (MRR@10 +2.25pp, P@1 +1.82pp, CI
            // excludes 0, cross-ns P@1 0.000->0.142) and is
            // now the V2 DEFAULT (Weights::default().namespace == 0.0).
            if let Some(v) = arg_value(&args, "--ns-score") {
                w.namespace = v.parse().unwrap_or(w.namespace);
            }
            // THE I-27 TYPO LANE FLAG. The lane is DEFAULT-ON in V2 (base verdict KEEP: +21.49pp on
            // corrupted queries, bit-identical on clean).
            // --no-typo-lane is the A/B arm-A flag restoring pre-lane
            // behaviour exactly.
            if args.iter().any(|a| a == "--no-typo-lane") {
                w.typo_lane = false;
            }
            if let Some(v) = arg_value(&args, "--bw").and_then(|v| v.parse().ok()) {
                w.body = v;
            }
            if let Some(v) = arg_value(&args, "--b").and_then(|v| v.parse().ok()) {
                w.b = v;
            }
            // THE MMR LANE FLAG. . Default OFF;
            // --mmr turns on the Carbonell-Goldstein re-rank (slots 3-6 from
            // the top-12 pool, slots 1-2 locked) ported from the base tree.
            if args.iter().any(|a| a == "--mmr") {
                w.mmr = true;
            }
            if let Some(v) = arg_value(&args, "--k1").and_then(|v| v.parse().ok()) {
                w.k1 = v;
            }
            if let Some(v) = arg_value(&args, "--idffloor").and_then(|v| v.parse().ok()) {
                w.idf_floor = v;
            }
            // THE ABSTENTION KNOB. Default 0.0 is today's behaviour -- the
            // system always answers -- and it scores 0% on the absence family
            // by construction, which is a real finding and not a broken set.
            if let Some(v) = arg_value(&args, "--abstain-floor").and_then(|v| v.parse().ok()) {
                w.abstain_floor = v;
            }
            // THE CLASS-PRIOR FLAG. The lane is DEFAULT-ON at Weights::default().class_prior =
            // 1.05; this flag lets a grade arm override it (e.g. 1.4286 for the domain-demotion
            // arm, 1.0 for a bit-identical lane-off control). Boost-only: the application point
            // clamps to >= 1.0.
            if let Some(v) = arg_value(&args, "--class-prior").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 1.0 {
                    eprintln!(
                        "--class-prior V must be >= 1.0 (boost-only; < 1.0 is vote displacement)"
                    );
                    std::process::exit(1);
                }
                w.class_prior = v;
            }
            // THE KURAMOTO LANE FLAG. Pre-registered (Amendment 1). W > 0 turns the lane ON: phase
            // table loaded (or built once and persisted) from the g2-sidecar dir, attached to the
            // index, and the boost-only fusion applied in rank(). W = 0 (the default, and any arm
            // not passing the flag) is bit-identical to a pre-lane binary. VOTE-NEVER-DISPLACE: the
            // fusion can only ever multiply a score by a factor >= 1.
            if let Some(v) = arg_value(&args, "--kuramoto").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!(
                        "--kuramoto W must be >= 0 (boost-only; negative W is vote displacement)"
                    );
                    std::process::exit(1);
                }
                w.kuramoto = v;
            }
            // THE PPR LANE FLAG. . W > 0 turns the lane ON: lexical-kNN personalised PageRank over
            // the top-100 BM25 pool, boost-only fusion (`score *= 1 + W * mass`, factor >= 1). W =
            // 0 (the default) is bit-identical to a pre-lane binary.
            if let Some(v) = arg_value(&args, "--ppr").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!("--ppr W must be >= 0 (boost-only; negative W is vote displacement)");
                    std::process::exit(1);
                }
                w.ppr = v;
            }
            // A0 CONTROL: --no-relations disarms the stored relations seeding for paired A/B. Parse
            // it here so grade/labcal honour it, and fail loudly if the arm combination is
            // degenerate.
            let no_relations = args.iter().any(|a| a == "--no-relations");
            if no_relations {
                if w.ppr == 0.0 {
                    eprintln!(
                        "--no-relations with ppr W = 0.0 is a NULL arm: the PPR lane is off, so \
                         relations were never consumable. Pass --ppr <W> (prereg primary 1.0) \
                         or drop --no-relations."
                    );
                    std::process::exit(2);
                }
                w.ppr_relations_min_cos = None;
                eprintln!("arm: PPR lane ON, stored relations seeding OFF (A0 control)");
            }
            // GRADE-ARM RELATIONS ARMING: the bench arm defaults min_cos to Some(0.55) when arming
            // (main.rs bench block); the grade arm had NO setter at all -- only --no-relations
            // could touch it, so a grade A1 with --ppr W alone left min_cos None and index.rs
            // loaded ZERO stored edges even with rows on disk. Every grade-side relations arm
            // before this commit was a NULL run.
            if let Some(v) = arg_value(&args, "--ppr-relations").and_then(|v| v.parse::<f32>().ok())
            {
                if !(0.0..=1.0).contains(&v) {
                    eprintln!("--ppr-relations MC must be in [0,1]");
                    std::process::exit(1);
                }
                w.ppr_relations_min_cos = Some(v);
            }
            if !no_relations && w.ppr > 0.0 && w.ppr_relations_min_cos.is_none() {
                // same default the bench arm uses, and the writer's min-cos
                w.ppr_relations_min_cos = Some(0.55);
            }
            // A2 EXPANSION
            if let Some(v) = arg_value(&args, "--ppr-expand").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!("--ppr-expand F must be >= 0");
                    std::process::exit(1);
                }
                w.ppr_expand = Some(v);
                eprintln!("arm: A2 pool expansion ON (factor {v})");
            } else if w.ppr > 0.0 {
                eprintln!(
                    "arm: PPR lane ON, stored relations seeding {} (min_cos {:?})",
                    if w.ppr_relations_min_cos.is_some() {
                        "ON"
                    } else {
                        "OFF"
                    },
                    w.ppr_relations_min_cos
                );
            }
            // THE NEED-PRIOR LANE FLAG. λ > 0 turns the lane ON: planted FSRS memory-state sidecar
            // loaded (or built once and persisted) from the <store>-sidecar dir, attached to the
            // index, boost-only fusion `unit_score *= 1 + λ·R` in rank(). λ = 0 (the default) is
            // bit-identical to a pre-lane binary. λ < 0 REFUSED (vote displacement). `--prior-
            // shuffle` is the registered falsifier: fixed-seed Fisher-Yates over the state triples.
            let prior_shuffle = args.iter().any(|a| a == "--prior-shuffle");
            // THE LEARNED QUERY-EXPANSION LANE FLAGS. `--expand <tsv>` loads the mined substitution
            // sidecar, attaches it to the index, and arms the lane (`w.expand = Some(armed)`).
            // `--expand-shuffle <tsv>` is the registered falsifier: the SAME table with its
            // expansion targets permuted by a fixed-seed Fisher-Yates (`ExpandTable::shuffled()`),
            // keys in place. Neither flag = lane absent, bit-identical to a pre-lane binary. argv
            // note: these are value flags -- `arg_value`, never substring matching.
            let expand_shuffle = args.iter().any(|a| a == "--expand-shuffle");
            // v2: all-tokens boost-only mode.
            let expand_v2 = args.iter().any(|a| a == "--expand-v2");
            let expand_v2_shuffle = args.iter().any(|a| a == "--expand-v2-shuffle");
            let expand_path: Option<std::path::PathBuf> = arg_value(&args, "--expand")
                .or_else(|| arg_value(&args, "--expand-v2"))
                .or_else(|| {
                    if expand_shuffle {
                        arg_value(&args, "--expand-shuffle")
                    } else if expand_v2_shuffle {
                        arg_value(&args, "--expand-v2-shuffle")
                    } else {
                        None
                    }
                })
                .map(std::path::PathBuf::from);
            if let Some(v) = arg_value(&args, "--prior").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!(
                        "--prior L must be >= 0 (boost-only; negative L is vote displacement)"
                    );
                    std::process::exit(1);
                }
                w.prior = v;
            }
            // THE TEMPORAL RECENCY LANE FLAG: `--temporal V` arms boost-only event-time recency
            // (score *= 1 + V*t, 90d linear horizon). V = 0/absent = bit-identical. Negative V
            // REFUSED (vote displacement). TAGPRIOR
            if let Some(v) = arg_value(&args, "--tagprior").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!("--tagprior F must be >= 0");
                    std::process::exit(1);
                }
                w.tagprior = v;
                eprintln!("grade arm: TAGPRIOR ON (multiplier x2 record / x0.5 other-generic)");
            }
            if let Some(v) = arg_value(&args, "--temporal").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!(
                        "--temporal V must be >= 0 (boost-only; negative V is vote displacement)"
                    );
                    std::process::exit(1);
                }
                w.temporal = v;
            }
            // SUPERSESSION BRIDGE FLAG:
            if let Some(v) = arg_value(&args, "--sbridge").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!(
                        "--sbridge W must be >= 0 (boost-only; negative W is vote displacement)"
                    );
                    std::process::exit(1);
                }
                w.sbridge = v;
            }
            // THE SIBLING-BRIDGE LANE FLAG. W > 0 arms boost-compete sibling bridging; W = 0/absent
            // = bit-identical.
            // --sibbridge-shuffle is the registered falsifier.
            if let Some(v) = arg_value(&args, "--sibbridge").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!(
                        "--sibbridge W must be >= 0 (boost-only; negative W is vote displacement)"
                    );
                    std::process::exit(1);
                }
                w.sibbridge = v;
            }
            if args.iter().any(|a| a == "--sibbridge-shuffle") {
                w.sibbridge_shuffle = true;
                w.sibbridge = if w.sibbridge == 0.0 { 1.0 } else { w.sibbridge };
                eprintln!("sibbridge: SHUFFLE CONTROL -- offsets permuted 2..=8 same-ns (fixed seed 0xABD)");
            }
            if let Some(v) = arg_value(&args, "--daybridge").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!("--daybridge W must be >= 0 (boost-only)");
                    std::process::exit(1);
                }
                w.daybridge = v;
            }
            if args.iter().any(|a| a == "--daybridge-shuffle") {
                w.daybridge_shuffle = true;
                w.daybridge = if w.daybridge == 0.0 { 0.5 } else { w.daybridge };
                eprintln!("daybridge: SHUFFLE CONTROL -- anchor ns hash-mapped to a different ns");
            }
            // deictic date normalization lane.
            let mut dn_table: Option<std::path::PathBuf> = None;
            let mut dn_shuffle = false;
            if let Some(v) = arg_value(&args, "--datenorm").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!(
                        "--datenorm W must be >= 0 (boost-only; negative W is vote displacement)"
                    );
                    std::process::exit(1);
                }
                w.datenorm = v;
            }
            if let Some(p) = arg_value(&args, "--datenorm-table") {
                dn_table = Some(std::path::PathBuf::from(p));
            }
            if args.iter().any(|a| a == "--datenorm-shuffle") {
                dn_shuffle = true;
                w.datenorm = if w.datenorm == 0.0 { 0.5 } else { w.datenorm };
                eprintln!("datenorm: SHUFFLE CONTROL -- session dates permuted across anchored ns, fixed seed");
            }
            // echo-phatic haircut lane.
            if let Some(v) = arg_value(&args, "--phatic").and_then(|v| v.parse::<f64>().ok()) {
                if !(0.0..=0.5).contains(&v) {
                    eprintln!("--phatic W must be in [0, 0.5] (haircut-only; above 0.5 can zero scores and flip ranks wholesale)");
                    std::process::exit(1);
                }
                w.phatic = v;
            }
            if args.iter().any(|a| a == "--phatic-shuffle") {
                w.phatic_shuffle = true;
                w.phatic = if w.phatic == 0.0 { 0.25 } else { w.phatic };
                eprintln!("phatic: SHUFFLE CONTROL -- haircut applied to deterministic 1/16 unit slice, fixed seed");
            }
            // question-reflection penalty lane.
            if let Some(v) = arg_value(&args, "--xdup").and_then(|v| v.parse::<f64>().ok()) {
                if !(0.0..=0.5).contains(&v) {
                    eprintln!("--xdup W must be in [0, 0.5]");
                    std::process::exit(1);
                }
                w.xdup = v;
            }
            if args.iter().any(|a| a == "--xdup-shuffle") {
                w.xdup_shuffle = true;
                w.xdup = if w.xdup == 0.0 { 0.25 } else { w.xdup };
                eprintln!(
                    "xdup: SHUFFLE CONTROL -- haircut on deterministic 1/16 unit slice, fixed seed"
                );
            }
            // in-process judge rerank lane.
            if let Some(v) = arg_value(&args, "--judge-lane").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!(
                        "--judge-lane W must be >= 0 (boost-only; negative W is vote displacement)"
                    );
                    std::process::exit(1);
                }
                w.judge = v;
            }
            if args.iter().any(|a| a == "--judge-shuffle") {
                w.judge_shuffle = true;
                w.judge = if w.judge == 0.0 { 0.5 } else { w.judge };
                eprintln!("judge-lane: SHUFFLE CONTROL -- p vector rotated one pool position, association broken");
            }
            if let Some(v) = arg_value(&args, "--sibbridge-d").and_then(|v| v.parse::<u32>().ok()) {
                if v != 1 && v != 2 {
                    eprintln!("--sibbridge-d must be 1 or 2");
                    std::process::exit(2);
                }
                w.sibbridge_d = v;
            }
            if let Some(v) = arg_value(&args, "--ppr-k").and_then(|v| v.parse().ok()) {
                if v == 0 {
                    eprintln!("--ppr-k K must be >= 1 (no graph to walk)");
                    std::process::exit(1);
                }
                w.ppr_k = v;
            }
            // NEUTRAL INSTRUMENT FLAG (Amendment 1, item 3): per-item best-gold
            // ranks + hit bits for the paired MRR@10 analysis. Appends one
            // JSONL row per adjudicated answerable item, identical in both
            // arms. Touches no scoring path.
            let outcomes_path: Option<std::path::PathBuf> =
                arg_value(&args, "--dump-outcomes").map(std::path::PathBuf::from);
            let label = arg_value(&args, "--label").unwrap_or_else(|| "unlabelled".into());
            // THE DENSE-RRF LANE FLAG. . Boolean: `--dense-rrf` arms the port of the query path's
            // hybrid RRF lane into the grader. Off (no flag) = the lexical path, byte-identical to
            // a pre-lane binary. The rrf_k constant is FIXED at 60.0 by the prereg (the query
            // command's own value), not a CLI knob -- there is no grid to sweep.
            let dense_rrf_on = args.iter().any(|a| a == "--dense-rrf");
            // GRAPH ARMS: bench honours the same PPR/relations/expansion knobs as grade so A/B arms
            // run through the LME suite without a separate harness.
            if let Some(v) = arg_value(&args, "--ppr").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!("--ppr W must be >= 0");
                    std::process::exit(1);
                }
                w.ppr = v;
            }
            if args.iter().any(|a| a == "--no-relations") {
                if w.ppr == 0.0 {
                    eprintln!("--no-relations with ppr 0.0 is a NULL arm");
                    std::process::exit(2);
                }
                w.ppr_relations_min_cos = None;
                eprintln!("bench arm: relations seeding OFF (A0)");
            } else if w.ppr > 0.0 {
                // default min_cos when arming without an explicit value:
                w.ppr_relations_min_cos = w.ppr_relations_min_cos.or(Some(0.55));
                eprintln!(
                    "bench arm: relations seeding ON (min_cos {:?})",
                    w.ppr_relations_min_cos
                );
            }
            if let Some(v) = arg_value(&args, "--ppr-expand").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!("--ppr-expand F must be >= 0");
                    std::process::exit(1);
                }
                w.ppr_expand = Some(v);
                eprintln!("bench arm: A2 expansion ON (factor {v})");
            }
            // SIBFAM TAGPRIOR
            if let Some(v) = arg_value(&args, "--tagprior").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!("--tagprior F must be >= 0");
                    std::process::exit(1);
                }
                w.tagprior = v;
                eprintln!("bench arm: TAGPRIOR ON (multiplier x2 record / x0.5 other-generic)");
            }
            if let Some(v) = arg_value(&args, "--sibfam").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!("--sibfam CAP must be >= 0");
                    std::process::exit(1);
                }
                w.sibfam = v;
                eprintln!(
                    "bench arm: SIBFAM family emit-dedup ON (cap {})",
                    v.max(1.0) as usize
                );
            }
            if args.iter().any(|a| a == "--sibfam-shuffle") {
                w.sibfam_shuffle = true;
                eprintln!("bench arm: SIBFAM SHUFFLE falsifier ON");
            }
            let t_idx = std::time::Instant::now();
            let mut idx = index::Index::build_with(&st, w).unwrap_or_else(|e| {
                eprintln!("index: {e}");
                std::process::exit(1)
            });

            // ---- THE LEARNED QUERY-EXPANSION LANE, armed only by ----------
            // --expand / --expand-shuffle.
            // Load the sidecar (hard-refuses malformed/empty), optionally
            // take the fixed-seed shuffled falsifier variant, attach it to
            // the index, and arm the knob. No flag = this block never runs:
            // bit-identical to a pre-lane binary.
            if let Some(ep) = &expand_path {
                let table = match lane_expand::ExpandTable::load(ep) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("expand table load failed: {e}");
                        std::process::exit(1);
                    }
                };
                let table = if expand_shuffle || expand_v2_shuffle {
                    eprintln!(
                        "expand: SHUFFLE CONTROL -- targets permuted (fixed seed 0x5EED_C0DE_5EED)"
                    );
                    table.shuffled()
                } else {
                    table
                };
                let (n_pairs, n_keys) = idx.attach_expand(table);
                w.expand = Some(lane_expand::ExpandKnobs {
                    armed: true,
                    all_tokens: expand_v2 || expand_v2_shuffle,
                });
                eprintln!(
                    "expand: lane ARMED ({} pairs over {} keys, discount {}, cap {}, mode {}) -- {} keys",
                    n_pairs,
                    n_keys,
                    lane_expand::DISCOUNT,
                    lane_expand::CAP,
                    if expand_v2 || expand_v2_shuffle { "v2 all-tokens" } else { "v1 zero-postings" },
                    n_keys
                );
            }

            // ---- THE DATENORM LANE -----------
            // Armed only by --datenorm-table; weight by --datenorm W.
            if let Some(p) = dn_table {
                match idx.attach_datenorm_table(&p, dn_shuffle) {
                    Ok(n) => eprintln!(
                        "datenorm: lane ARMED ({} anchored namespaces{})",
                        n,
                        if dn_shuffle { ", SHUFFLE CONTROL" } else { "" }
                    ),
                    Err(e) => {
                        eprintln!("datenorm: table load failed: {e}");
                        std::process::exit(1);
                    }
                }
            }

            // ---- THE RERANK LANE, armed only by --rerank-sidecar ---------
            // . Two-pass protocol: pass 1 `--dump-pools F` writes each item's top-20 parent pool
            // for the external offline evaluation scorer; pass 2 `--rerank-sidecar F` reloads the scored table and
            // reranks before the k-cut. No flag = the lane is absent and behavior is byte-identical
            // to stock.
            let rerank_shuffle = args.iter().any(|a| a == "--rerank-shuffle");
            if let Some(rp) = arg_value(&args, "--rerank-sidecar")
                .or_else(|| {
                    if rerank_shuffle {
                        arg_value(&args, "--rerank-sidecar")
                    } else {
                        None
                    }
                })
                .or_else(|| arg_value(&args, "--rerank-pools").filter(|_| false))
                .map(std::path::PathBuf::from)
            {
                let table = match lane_rerank::RerankTable::load(&rp) {
                    Ok(t) => t,
                    Err(e) => {
                        eprintln!("rerank sidecar load failed: {e}");
                        std::process::exit(1);
                    }
                };
                let table = if rerank_shuffle {
                    eprintln!("rerank: SHUFFLE CONTROL -- scores permuted within pools (fixed seed 0x5EED_C0DE_5EED)");
                    table.shuffled(0x5EED_C0DE_5EED)
                } else {
                    table
                };
                let n = idx.attach_rerank(table, None);
                eprintln!("rerank: lane ARMED ({n} scored items) -- top-20 pool rescored by sidecar, cut to k={k}");
            }
            if let Some(dp) = arg_value(&args, "--dump-pools").map(std::path::PathBuf::from) {
                let _ = std::fs::remove_file(&dp); // bench owns the file: truncate per arm
                idx.attach_rerank(
                    lane_rerank::RerankTable {
                        rows: Default::default(),
                        n_rows: 0,
                    },
                    Some(dp.clone()),
                );
                eprintln!(
                    "rerank: PASS 1 -- dumping top-20 pools to {} for the external scorer",
                    dp.display()
                );
                eprintln!("instrumentation: cert2mix-scoredump -- pool rows carry engine scores");
            }

            // ---- THE KURAMOTO LANE, attached only when W > 0 ---------------
            // Load the persisted sidecar if it exists; otherwise build it once
            // (one extra store scan) and persist. The phase table kept in
            // memory is FILTERED to the question terms of the sets being
            // graded, so the working set is small even on a 200k-term corpus;
            // the sidecar itself always carries every term.
            if w.kuramoto > 0.0 {
                let sc_path = lane_kuramoto::sidecar_path(&store_path);
                // The keep-set: every token of every question, same tokenize
                // and dedup the ranker admits.
                let mut keep: std::collections::HashSet<String> = std::collections::HashSet::new();
                for s in &sets {
                    for t in &s.items {
                        for tok in index::tokenize(&t.question) {
                            keep.insert(tok);
                        }
                    }
                }
                let phases = if sc_path.exists() {
                    match lane_kuramoto::load_phases(&sc_path, Some(&keep)) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("kuramoto sidecar load failed: {e}");
                            std::process::exit(1);
                        }
                    }
                } else {
                    eprintln!(
                        "kuramoto: no sidecar at {} -- building phase table (one scan) and persisting",
                        sc_path.display()
                    );
                    match lane_kuramoto::build_phases(&st, w, Some(&sc_path), Some(&keep)) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("kuramoto phase build failed: {e}");
                            std::process::exit(1);
                        }
                    }
                };
                match idx.attach_phases(phases) {
                    Ok(n_terms) => eprintln!(
                        "kuramoto: {} units, {} question terms attached (W={})",
                        idx.n_units(),
                        n_terms,
                        w.kuramoto
                    ),
                    Err(e) => {
                        eprintln!("kuramoto attach refused: {e}");
                        std::process::exit(1);
                    }
                }
            }

            // ---- NEED-PRIOR LANE ATTACH (
            // ported from the base engine). Load-or-build the
            // planted FSRS histories sidecar; `--prior-shuffle` permutes the
            // state triples with a fixed-seed Fisher-Yates (the registered
            // falsifier). Default (prior = 0.0) never enters this block --
            // bit-identical to a pre-lane binary.
            if w.prior > 0.0 {
                let sc_path = lane_prior::sidecar_path(&store_path);
                let mut states = if sc_path.exists() {
                    match lane_prior::load_states(&sc_path) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("prior sidecar load failed: {e}");
                            std::process::exit(1);
                        }
                    }
                } else {
                    // Roles from the unsealed sets being graded: golds get the
                    // successful spaced recipe, distractors+superseded get the
                    // lapse-heavy one, background stays neutral.
                    let mut golds: std::collections::HashSet<u64> =
                        std::collections::HashSet::new();
                    let mut dist: std::collections::HashSet<u64> = std::collections::HashSet::new();
                    let mut sup: std::collections::HashSet<u64> = std::collections::HashSet::new();
                    for s in sets.iter().filter(|s| !s.sealed) {
                        for i in &s.items {
                            golds.extend(i.gold_nodes.iter().copied());
                            dist.extend(i.distractor_nodes.iter().copied());
                            sup.extend(i.superseded_nodes.iter().copied());
                        }
                    }
                    eprintln!(
                        "prior: no sidecar at {} -- planting histories (golds {} / dist {} / sup {}) and persisting",
                        sc_path.display(),
                        golds.len(),
                        dist.len(),
                        sup.len()
                    );
                    match lane_prior::build_states(&st, &golds, &dist, &sup, Some(&sc_path)) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("prior history build failed: {e}");
                            std::process::exit(1);
                        }
                    }
                };
                if prior_shuffle {
                    states = lane_prior::shuffled(&states);
                    eprintln!("prior: SHUFFLE CONTROL -- state triples permuted (fixed seed)");
                }
                match idx.attach_prior(states) {
                    Ok(n_units) => eprintln!(
                        "prior: {} units stamped and attached (lambda={})",
                        n_units, w.prior
                    ),
                    Err(e) => {
                        eprintln!("prior attach refused: {e}");
                        std::process::exit(1);
                    }
                }
            }

            // ---- THE DENSE-RRF LANE, armed only by --dense-rrf ----------------
            // . The query subcommand's hybrid block, ported: era off the index, encoder rebuilt BY THAT
            // ERA, REFUSAL on era mismatch (a query embedded in a different geometry than the
            // corpus returns plausible nonsense). The encoder opens ONCE; every adjudicated item's
            // question is embedded up front (build_text -> encode -> to_f32), keyed (set name, item
            // index) for grade_set. No fallback: if the sidecar is unavailable the arm dies here
            // rather than grading a different ranker than the one registered.
            let dense_lane: Option<index::DenseRrf> = if dense_rrf_on {
                let Some(era_id) = idx.era() else {
                    eprintln!("this store has no vectors -- run `augmem encode` first");
                    std::process::exit(1);
                };
                let era = match encode::load_era(&st, era_id) {
                    Ok(Some(e)) => e,
                    Ok(None) => {
                        eprintln!("store has vectors in era {era_id} but no era record for it");
                        std::process::exit(1);
                    }
                    Err(e) => {
                        eprintln!("era: {e}");
                        std::process::exit(1);
                    }
                };
                let choice = encode::choice_for_era(&era);
                let mut enc = match encode::open_encoder(choice, "augmem grade", &encode::now_utc())
                {
                    Ok(Some(e)) => e,
                    _ => {
                        eprintln!("cannot open the encoder this index was built with");
                        std::process::exit(1);
                    }
                };
                if enc.era_id() != era_id {
                    eprintln!(
                        "REFUSING TO GRADE: this index is era {era_id} ({}) but the encoder \
                         available right now is era {} ({}). Embedding the queries in a different \
                         geometry than the corpus would return plausible nonsense.",
                        era.model,
                        enc.era_id(),
                        enc.era().model
                    );
                    std::process::exit(1);
                }
                // Precompute: one query vector per adjudicated item, every set.
                let mut jobs: Vec<((String, usize), String)> = Vec::new();
                for s in &sets {
                    for (qi, t) in s.items.iter().enumerate() {
                        if !t.adjudicated {
                            continue;
                        }
                        jobs.push((
                            (s.name.clone(), qi),
                            encode::EncoderEra::query_text(&t.question),
                        ));
                    }
                }
                eprintln!(
                    "dense-rrf: embedding {} question vectors (era {era_id}, model {}, rrf_k 60.0)",
                    jobs.len(),
                    era.model
                );
                let mut qvecs = std::collections::HashMap::with_capacity(jobs.len());
                const QBATCH: usize = 64;
                for chunk in jobs.chunks(QBATCH) {
                    let texts: Vec<&str> = chunk.iter().map(|(_, t)| t.as_str()).collect();
                    let reps = enc.encode(&texts).unwrap_or_else(|e| {
                        eprintln!("encode questions: {e}");
                        std::process::exit(1);
                    });
                    for ((key, _), rep) in chunk.iter().zip(reps.iter()) {
                        qvecs.insert(key.clone(), rep.to_f32());
                    }
                }
                Some(index::DenseRrf { rrf_k: 60.0, qvecs })
            } else {
                None
            };

            let idx_ms = t_idx.elapsed().as_millis();
            let t_q = std::time::Instant::now();

            // ---- CALIBRATION MODE --------------------------------------
            // `labcal` does not report a score. It reports whether a score
            // from this set would MEAN anything: its A/A floor, its MDE, its
            // recovery of planted effects of known size, and its negative
            // controls. A set that fails any of these does not ship, and the
            // exit code says so.
            if calibrating {
                let mut any_refusal = false;
                let mut out_json: Vec<serde_json::Value> = Vec::new();
                for s in &sets {
                    let c = match labcal::calibrate(&st, &idx, s, k, w) {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!("calibrate failed on {}: {e}", s.name);
                            std::process::exit(1);
                        }
                    };
                    println!("\n================================================================");
                    println!("SET  {}", c.set_name);
                    println!(
                        "     family {}   composer {}",
                        c.family, s.provenance.composer
                    );
                    println!(
                        "     entities [{}..{})  attrs [{}..{})  rng {:#x}  nonce '{}'",
                        s.provenance.entity_lo,
                        s.provenance.entity_hi,
                        s.provenance.attr_lo,
                        s.provenance.attr_hi,
                        s.provenance.rng_stream,
                        s.provenance.nonce_prefix
                    );
                    println!(
                        "     reads_gold_text {}   shares_source_with {:?}",
                        s.provenance.reads_gold_text, s.provenance.shares_source_with
                    );
                    println!("----------------------------------------------------------------");
                    println!(
                        "  items {}   ADJUDICATED CEILING {}   unanswerable {}   dropped {}",
                        c.n_items, c.ceiling, c.n_unanswerable, c.n_dropped
                    );
                    println!(
                        "  baseline (answer-bearing, over the ceiling)   {:>6.1}%  {}/{}",
                        c.baseline.rate() * 100.0,
                        c.baseline.hits,
                        c.ceiling
                    );
                    println!("  same score read as gold_nodes[0] only        {:>6.1}%   <- the {:.1}pp a",
                             c.baseline.gold0_rate() * 100.0,
                             (c.baseline.rate() - c.baseline.gold0_rate()) * 100.0);
                    println!("                                                        sibling-discarding");
                    println!(
                        "                                                        scorer would hide"
                    );
                    if c.n_unanswerable > 0 {
                        println!("  abstention (correctly returned nothing)      {:>6.1}%  {}/{}   floor {:.3}",
                                 c.baseline.abstain_rate() * 100.0, c.baseline.abstain_correct,
                                 c.n_unanswerable, w.abstain_floor);
                    }
                    println!("  per tier   easy {:>5.1}% ({})   medium {:>5.1}% ({})   limit {:>5.1}% ({})",
                             c.baseline.tier_rate(0) * 100.0, c.baseline.tier_n[0],
                             c.baseline.tier_rate(1) * 100.0, c.baseline.tier_n[1],
                             c.baseline.tier_rate(2) * 100.0, c.baseline.tier_n[2]);
                    println!(
                        "  tier spread easy-limit  {:+.1}pp   {}",
                        c.tier_spread_pp,
                        if c.discriminating {
                            "DISCRIMINATING"
                        } else {
                            "NOT DISCRIMINATING -- the ladder is not a ladder here"
                        }
                    );
                    println!("\n  CONTROLS");
                    println!(
                        "    A/A discordant pairs      {:>5}   (the noise floor; must be 0)",
                        c.aa.d
                    );
                    println!(
                        "    forced-move changed       {:>5}/{}  (must be > 0)",
                        c.baseline.forced_move_changed, c.baseline.forced_move_n
                    );
                    println!(
                        "    neg-control false accepts {:>5}   (must be 0 -- the LoCoMo failure)",
                        c.baseline.negative_control_false_accepts
                    );
                    println!(
                        "    leak arm                  {:>5}   (must be 0)",
                        c.baseline.leak_hits
                    );
                    println!(
                        "    SHUFFLED NEGATIVE         {:>5}   (must be 0 -- answers at chance)",
                        c.baseline.shuffled_hits
                    );
                    println!("\n  POWER");
                    println!("    smallest significant discordant count  {}", c.min_d);
                    println!(
                        "    MDE at this ceiling                    {:.2}pp",
                        c.mde_pp
                    );
                    println!(
                        "    n needed for a 5pp claim               {}",
                        labcal::n_for_mde(5.0)
                    );
                    println!(
                        "    LABEL: {}",
                        if c.powered_for_5pp {
                            "POWERED -- this set can carry a 5-point claim on its own"
                        } else {
                            "DIRECTIONAL ONLY -- too small for a 5-point claim; agreement across sets, not this one"
                        }
                    );
                    println!("\n  PLANTED EFFECTS -- known magnitude in, measured magnitude out");
                    println!(
                        "    {:<12} {:>8} {:>10} {:>10} {:>8} {:>9}  verdict",
                        "plant", "touched", "predicted", "measured", "d", "p"
                    );
                    for t in &c.trials {
                        println!(
                            "    {:<12} {:>8} {:>10} {:>10} {:>8} {:>9.4}  {}",
                            t.label,
                            t.n_planted,
                            format!("{} ({:.1}pp)", t.predicted_lost, t.predicted_pp),
                            format!("{} ({:.1}pp)", t.measured_lost, t.measured_pp),
                            t.paired.d,
                            t.paired.p,
                            if t.predicted_lost == 0 {
                                "no effect to find"
                            } else if !t.recovered {
                                "MISSED IT"
                            } else if t.significant {
                                "recovered, significant"
                            } else {
                                "recovered, under-powered at this size"
                            }
                        );
                    }
                    if !c.baseline.misses.is_empty() {
                        println!(
                            "\n  THE RESIDUAL -- {} misses, classified:",
                            c.baseline.misses.len()
                        );
                        for (mc, n) in c.baseline.miss_counts() {
                            println!(
                                "    {:<22} {:>5}  ({:.1}%)  {}",
                                format!("{mc:?}"),
                                n,
                                100.0 * n as f64 / c.ceiling.max(1) as f64,
                                miss_note(mc)
                            );
                        }
                    }
                    if !c.abstain_curve.is_empty() {
                        println!(
                            "\n  ABSTENTION TRADE-OFF -- a floor that declines the unanswerable"
                        );
                        println!("  also declines real answers. Where do they cross?");
                        println!(
                            "    {:>8} {:>24} {:>24}",
                            "floor", "unanswerable declined", "answerable still found"
                        );
                        for (f, ab, an) in &c.abstain_curve {
                            println!("    {:>8.1} {:>23.1}% {:>23.1}%", f, ab, an);
                        }
                    }
                    if !c.limitations.is_empty() {
                        println!(
                            "\n  LIMITATIONS (the instrument is sound; the SYSTEM is pinned):"
                        );
                        for l in &c.limitations {
                            println!("    - {l}");
                        }
                    }
                    if c.refusals.is_empty() {
                        println!(
                            "\n  CERTIFIED. This set ships calibrated{}.",
                            if c.limitations.is_empty() {
                                ""
                            } else {
                                ", with the limitations above on its label"
                            }
                        );
                    } else {
                        any_refusal = true;
                        println!("\n  NOT CERTIFIED -- THE INSTRUMENT IS BROKEN:");
                        for r in &c.refusals {
                            println!("    - {r}");
                        }
                    }
                    out_json.push(serde_json::json!({
                        "set": c.set_name, "family": c.family, "items": c.n_items,
                        "ceiling": c.ceiling, "unanswerable": c.n_unanswerable, "dropped": c.n_dropped,
                        "baseline": c.baseline.rate(), "gold0": c.baseline.gold0_rate(),
                        "abstain": c.baseline.abstain_rate(),
                        "tier_easy": c.baseline.tier_rate(0), "tier_medium": c.baseline.tier_rate(1),
                        "tier_limit": c.baseline.tier_rate(2), "tier_spread_pp": c.tier_spread_pp,
                        "aa_discordant": c.aa.d, "shuffled": c.baseline.shuffled_hits,
                        "leak": c.baseline.leak_hits, "mde_pp": c.mde_pp,
                        "powered_for_5pp": c.powered_for_5pp,
                        "trials": c.trials.iter().map(|t| serde_json::json!({
                            "label": t.label, "predicted": t.predicted_lost,
                            "measured": t.measured_lost, "d": t.paired.d, "p": t.paired.p,
                            "recovered": t.recovered, "significant": t.significant })).collect::<Vec<_>>(),
                        "refusals": c.refusals,
                        "limitations": c.limitations,
                        "abstain_curve": c.abstain_curve.iter()
                            .map(|(f,a,b)| serde_json::json!({"floor":f,"declined":a,"found":b}))
                            .collect::<Vec<_>>(),
                    }));
                }
                let cal = store_path.join("calibration.json");
                let _ = std::fs::write(
                    &cal,
                    serde_json::to_string_pretty(&out_json).unwrap_or_default(),
                );
                println!("\ncalibration -> {}", cal.display());
                if any_refusal {
                    println!("\nVERDICT: AT LEAST ONE SET IS NOT CERTIFIED. It does not ship.");
                    std::process::exit(1);
                }
                println!("\nVERDICT: EVERY SET CERTIFIED.");
                return;
            }

            // ---- PLAIN GRADING -----------------------------------------
            let mut total_ceiling = 0usize;
            let mut total_hits = 0usize;
            let mut all_interpretable = true;
            let mut n_q = 0usize;
            for s in &sets {
                let r = match index::grade_set(
                    &st,
                    &idx,
                    s,
                    k,
                    w,
                    criterion,
                    index::Plant::None,
                    dense_lane.as_ref(),
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("grade failed on {}: {e}", s.name);
                        std::process::exit(1);
                    }
                };
                n_q += r.ceiling + r.n_unanswerable;
                total_ceiling += r.ceiling;
                total_hits += r.hits;
                all_interpretable &= r.interpretable;
                // NEUTRAL INSTRUMENT (Amendment 1): per-item best-gold ranks for
                // the paired MRR@10 analysis. `outcomes` and `per_item_hit` are
                // both pushed for adjudicated+answerable items, in item order,
                // so the zip is aligned. Identical in both arms.
                if let Some(p) = &outcomes_path {
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(p)
                    {
                        use std::io::Write;
                        for (i, o) in r.outcomes.iter().enumerate() {
                            let hit = r.per_item_hit.get(i).copied().unwrap_or(false);
                            let _ = writeln!(
                                f,
                                "{}",
                                serde_json::json!({
                                    "set": r.set_name,
                                    "i": i,
                                    "gold": o.0,
                                    "rank": o.1.map(|x| x as u64),
                                    "hit": hit,
                                })
                            );
                        }
                    }
                }
                println!("\n--- {} ({}) ---", r.set_name, r.family);
                println!(
                    "  items {}   CEILING {}   unanswerable {}   dropped {}",
                    r.n_items, r.ceiling, r.n_unanswerable, r.n_dropped
                );
                println!(
                    "  ANSWER-BEARING             {} ({:.1}% of ceiling)   <- PRIMARY",
                    r.hits,
                    r.rate() * 100.0
                );
                println!("  gold_nodes[0] only         {} ({:.1}%)   <- what a sibling-discarding scorer sees",
                         r.gold0_hits, r.gold0_rate() * 100.0);
                if r.n_unanswerable > 0 {
                    println!(
                        "  abstained correctly        {} ({:.1}%)",
                        r.abstain_correct,
                        r.abstain_rate() * 100.0
                    );
                }
                println!(
                    "  easy/medium/limit          {:.1}% / {:.1}% / {:.1}%",
                    r.tier_rate(0) * 100.0,
                    r.tier_rate(1) * 100.0,
                    r.tier_rate(2) * 100.0
                );
                println!(
                    "  A/A discordant {}  forced-move {}/{}  neg-control {}  leak {}  shuffled {}",
                    r.aa_discordant,
                    r.forced_move_changed,
                    r.forced_move_n,
                    r.negative_control_false_accepts,
                    r.leak_hits,
                    r.shuffled_hits
                );
                println!(
                    "  median rank of the best gold  {}",
                    if r.median_answer_rank == usize::MAX {
                        "unscored".to_string()
                    } else {
                        r.median_answer_rank.to_string()
                    }
                );
                if !r.misses.is_empty() {
                    for (mc, n) in r.miss_counts() {
                        println!("    {:<22} {:>5}  {}", format!("{mc:?}"), n, miss_note(mc));
                    }
                }
                if !r.interpretable {
                    println!("  VERDICT: UNINTERPRETABLE -- this set quotes no score.");
                }
            }
            let query_us = t_q.elapsed().as_micros() as u64 / n_q.max(1) as u64;
            println!(
                "\nACROSS {} SETS: {}/{} = {:.1}%",
                sets.len(),
                total_hits,
                total_ceiling,
                100.0 * total_hits as f64 / total_ceiling.max(1) as f64
            );
            println!(
                "index {} nodes / {} units / {} terms in {}ms; {}us per question",
                idx.n_docs(),
                idx.n_units(),
                idx.n_terms(),
                idx_ms,
                query_us
            );

            // THE RUN LOG. Every arm is recorded with its corpus parameters
            // and its result, append-only, from the first run rather than
            // once somebody decides to fit something.
            let stats = tune::CorpusStats::measure(&st, &idx).unwrap_or_default();
            let shape_json: serde_json::Value =
                std::fs::read_to_string(store_path.join("shape.json"))
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or(serde_json::Value::Null);
            let rec = tune::RunRecord {
                ts: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
                label,
                corpus_seed: shape_json.get("seed").and_then(|v| v.as_u64()).unwrap_or(0),
                corpus_params: shape_json,
                stats,
                knobs: tune::Tunables::from_weights(&w, k),
                answer_bearing: total_hits as f64 / total_ceiling.max(1) as f64,
                id_rank: total_hits as f64 / total_ceiling.max(1) as f64,
                interpretable: all_interpretable,
                query_us,
            };
            let log = store_path.join("runs.jsonl");
            if let Err(e) = rec.append(&log) {
                eprintln!("run log: {e}");
            } else {
                eprintln!("run recorded -> {}", log.display());
            }

            if all_interpretable {
                println!("\nVERDICT: INTERPRETABLE");
            } else {
                println!("\nVERDICT: UNINTERPRETABLE -- this run quotes no score.");
                std::process::exit(1);
            }
        }

        // =====================================================================
        // THE BENCH SUBCOMMAND. External-suite scoring for the landscape comparison: LME-S as SCOPED
        // GOLD-RETRIEVAL and LoCoMo as answer-bearing rank diagnostics. FENCED to
        // the lab root -- bench ingests and appends to runs.jsonl, and neither belongs near
        // a live store. It reuses the grader's own machinery (index::grade_set) with the grade
        // knobs (--k/--mmr/--b/--prior/--dense-rrf), prints the per-category table + controls, and
        // appends a RunRecord.
        // =====================================================================
        "bench" => {
            let Some(suite) = arg_value(&args, "--suite") else {
                eprintln!("usage: augmem bench --store DIR --suite lme|locomo [\
                           --k 6] [--mmr] [--b V] [--prior V] [--dense-rrf] [--label L] [--dump-outcomes F]");
                std::process::exit(2);
            };
            // THE FENCE. bench writes (ingest, runs.jsonl): it must never
            // run against anything outside the lab tree.
            let norm = store_path
                .to_string_lossy()
                .trim_end_matches('/')
                .to_string();
            if !norm.starts_with("/var/lib/augmem/lab/") {
                eprintln!(
                    "REFUSING: bench is lab-fenced and only runs on stores under /var/lib/augmem/lab/ (got {norm})"
                );
                std::process::exit(1);
            }
            let (rows_src, qsets_src, default_criterion) = match suite.as_str() {
                "lme" => (
                    "/var/lib/augmem/lab/longmemeval/out/rows.jsonl",
                    "/var/lib/augmem/lab/longmemeval/out/qsets.jsonl",
                    index::Criterion::GoldRetrieval,
                ),
                "locomo" => (
                    "/var/lib/augmem/lab/locomo/out/rows.jsonl",
                    "/var/lib/augmem/lab/locomo/out/qsets.jsonl",
                    index::Criterion::NonceAnchored,
                ),
                other => {
                    eprintln!("--suite must be lme or locomo (got {other:?})");
                    std::process::exit(2);
                }
            };
            let k: usize = arg_value(&args, "--k")
                .and_then(|v| v.parse().ok())
                .unwrap_or(6);
            let mut w = index::Weights::default();
            if args.iter().any(|a| a == "--mmr") {
                w.mmr = true;
            }
            if let Some(v) = arg_value(&args, "--b").and_then(|v| v.parse::<f64>().ok()) {
                if v.is_finite() {
                    w.b = v;
                }
            }
            if let Some(v) = arg_value(&args, "--prior").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!("--prior L must be >= 0 (boost-only)");
                    std::process::exit(1);
                }
                w.prior = v;
            }
            // A1-relations bench pairing: bench previously had NO --ppr surface, so relations rows
            // on disk were NEVER consumable from bench — an A/B against them was structurally NULL
            // (two default-weight builds; edges load at index-build keyed on
            // ppr_relations_min_cos). Mirrors the grade arm's semantics at the --ppr site above
            // (A0/A1 pairing).
            if let Some(v) = arg_value(&args, "--ppr").and_then(|v| v.parse::<f64>().ok()) {
                if !v.is_finite() || v < 0.0 {
                    eprintln!("--ppr W must be >= 0 (boost-only; negative W is vote displacement)");
                    std::process::exit(1);
                }
                w.ppr = v;
                if args.iter().any(|a| a == "--no-relations") {
                    if w.ppr == 0.0 {
                        eprintln!("--no-relations with ppr 0.0 is a NULL arm");
                        std::process::exit(2);
                    }
                    w.ppr_relations_min_cos = None;
                    eprintln!("bench arm: relations seeding OFF (A0 control)");
                } else {
                    w.ppr_relations_min_cos = w.ppr_relations_min_cos.or(Some(0.55));
                    eprintln!(
                        "bench arm: relations seeding ON (min_cos {:?})",
                        w.ppr_relations_min_cos
                    );
                }
            } else if args.iter().any(|a| a == "--no-relations") {
                // Explicit refusal rather than silent ignore: --no-relations
                // without --ppr would run default weights silently, repeating
                // the silent-NULL trap this patch repairs.
                eprintln!(
                    "--no-relations requires --ppr <W>; without a PPR lane the stored \
                     relations were never consumable. Pass --ppr <W> (prereg primary 1.0) \
                     plus --no-relations for the A0 control."
                );
                std::process::exit(2);
            }
            let dense_rrf_on = args.iter().any(|a| a == "--dense-rrf");
            // THE DENSE-RRF LANE IS GLOBAL; scoped gold-retrieval is lexical. Arming --dense-rrf
            // switches an lme bench onto the answer-bearing lane AND THE LABEL SAYS SO.
            let (criterion, label) = if dense_rrf_on {
                (
                    index::Criterion::NonceAnchored,
                    format!(
                        "{}+rrf(answer-bearing)",
                        arg_value(&args, "--label").unwrap_or_else(|| format!("bench-{suite}"))
                    ),
                )
            } else {
                (
                    default_criterion,
                    arg_value(&args, "--label").unwrap_or_else(|| format!("bench-{suite}")),
                )
            };

            // ---- INGEST IF EMPTY; qsets always present -------------------
            let has_store =
                store_path.join("data.mdb").exists() || store_path.join("store.mdbx").exists();
            if !has_store {
                eprintln!(
                    "no store at {} -- ingesting {rows_src} (unchunked)",
                    store_path.display()
                );
                let conf_src =
                    std::fs::read_to_string("/var/lib/augmem/base/infra/recall-class/classes.conf")
                        .unwrap_or_else(|e| {
                            eprintln!("cannot read classes.conf: {e}");
                            std::process::exit(1);
                        });
                let table = ingest::ClassTable::parse(&conf_src).unwrap_or_else(|e| {
                    eprintln!("{e}");
                    std::process::exit(1);
                });
                let jsonl = std::fs::read_to_string(rows_src).unwrap_or_else(|e| {
                    eprintln!("cannot read {rows_src}: {e}");
                    std::process::exit(1);
                });
                let mut st = open_or_die(&store_path);
                let g = chunk::ChunkGeometry {
                    min_tokens_to_chunk: usize::MAX,
                    ..chunk::ChunkGeometry::default()
                };
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let rep = ingest::ingest_jsonl(&mut st, &table, &jsonl, g, now, 500, |_| {})
                    .unwrap_or_else(|e| {
                        eprintln!("ingest: {e}");
                        std::process::exit(1);
                    });
                eprintln!(
                    "ingested {} docs / {} chunks / {} parse errors",
                    rep.documents_written, rep.chunks_written, rep.parse_errors
                );
            }
            let qsets_in_store = store_path.join("qsets.jsonl");
            if !qsets_in_store.exists() {
                std::fs::copy(qsets_src, &qsets_in_store).unwrap_or_else(|e| {
                    eprintln!("copy qsets: {e}");
                    std::process::exit(1);
                });
            }
            let raw_sets = std::fs::read_to_string(&qsets_in_store).unwrap_or_else(|e| {
                eprintln!("cannot read {}: {e}", qsets_in_store.display());
                std::process::exit(1);
            });
            let sets = lab::sets_from_json(&raw_sets);
            if sets.is_empty() {
                eprintln!("no question sets parsed from {}", qsets_in_store.display());
                std::process::exit(1);
            }

            let t_idx = std::time::Instant::now();
            let st = open_or_die(&store_path);
            let mut idx = index::Index::build_with(&st, w).unwrap_or_else(|e| {
                eprintln!("index: {e}");
                std::process::exit(1);
            });

            // NEED-PRIOR LANE (same attach as grade; no shuffle arm here).
            if w.prior > 0.0 {
                let sc_path = lane_prior::sidecar_path(&store_path);
                let states = if sc_path.exists() {
                    match lane_prior::load_states(&sc_path) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("prior sidecar load failed: {e}");
                            std::process::exit(1);
                        }
                    }
                } else {
                    let mut golds = std::collections::HashSet::new();
                    let mut dist = std::collections::HashSet::new();
                    let mut sup = std::collections::HashSet::new();
                    for s in &sets {
                        for i in &s.items {
                            golds.extend(i.gold_nodes.iter().copied());
                            dist.extend(i.distractor_nodes.iter().copied());
                            sup.extend(i.superseded_nodes.iter().copied());
                        }
                    }
                    eprintln!(
                        "prior: planting histories (golds {}) and persisting",
                        golds.len()
                    );
                    match lane_prior::build_states(&st, &golds, &dist, &sup, Some(&sc_path)) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("prior history build failed: {e}");
                            std::process::exit(1);
                        }
                    }
                };
                match idx.attach_prior(states) {
                    Ok(n) => eprintln!("prior: {n} units stamped (lambda {})", w.prior),
                    Err(e) => {
                        eprintln!("prior attach refused: {e}");
                        std::process::exit(1);
                    }
                }
            }

            // DENSE-RRF LANE (grade's wiring verbatim: era-checked, no
            // fallback, refusing on geometry mismatch).
            let dense_lane: Option<index::DenseRrf> = if dense_rrf_on {
                let Some(era_id) = idx.era() else {
                    eprintln!("this store has no vectors -- run `augmem encode` first");
                    std::process::exit(1);
                };
                let era = match encode::load_era(&st, era_id) {
                    Ok(Some(e)) => e,
                    Ok(None) => {
                        eprintln!("store has vectors in era {era_id} but no era record");
                        std::process::exit(1);
                    }
                    Err(e) => {
                        eprintln!("era: {e}");
                        std::process::exit(1);
                    }
                };
                let choice = encode::choice_for_era(&era);
                let mut enc = match encode::open_encoder(choice, "augmem bench", &encode::now_utc())
                {
                    Ok(Some(e)) => e,
                    _ => {
                        eprintln!("cannot open the encoder this index was built with");
                        std::process::exit(1);
                    }
                };
                if enc.era_id() != era_id {
                    eprintln!(
                        "REFUSING TO BENCH: index era {era_id} but encoder era {} -- wrong geometry",
                        enc.era_id()
                    );
                    std::process::exit(1);
                }
                let mut jobs: Vec<((String, usize), String)> = Vec::new();
                for s in &sets {
                    for (qi, t) in s.items.iter().enumerate() {
                        if t.adjudicated {
                            jobs.push((
                                (s.name.clone(), qi),
                                encode::EncoderEra::query_text(&t.question),
                            ));
                        }
                    }
                }
                eprintln!(
                    "dense-rrf: embedding {} question vectors (era {era_id})",
                    jobs.len()
                );
                let mut qvecs = std::collections::HashMap::with_capacity(jobs.len());
                const QBATCH: usize = 64;
                for chunk in jobs.chunks(QBATCH) {
                    let texts: Vec<&str> = chunk.iter().map(|(_, t)| t.as_str()).collect();
                    let reps = enc.encode(&texts).unwrap_or_else(|e| {
                        eprintln!("encode questions: {e}");
                        std::process::exit(1);
                    });
                    for ((key, _), rep) in chunk.iter().zip(reps.iter()) {
                        qvecs.insert(key.clone(), rep.to_f32());
                    }
                }
                Some(index::DenseRrf { rrf_k: 60.0, qvecs })
            } else {
                None
            };
            let idx_ms = t_idx.elapsed().as_millis();

            // ---- GRADE ----------------------------------------------------
            let outcomes_path: Option<std::path::PathBuf> =
                arg_value(&args, "--dump-outcomes").map(std::path::PathBuf::from);
            if let Some(p) = &outcomes_path {
                // bench OWNS the file: truncate per arm, never append across
                // arms (grade's append contract is for its own runs).
                let _ = std::fs::remove_file(p);
            }
            let t_q = std::time::Instant::now();
            let mut reports: Vec<index::SetReport> = Vec::new();
            let mut n_q = 0usize;
            for s in &sets {
                let r = index::grade_set(
                    &st,
                    &idx,
                    s,
                    k,
                    w,
                    criterion,
                    index::Plant::None,
                    dense_lane.as_ref(),
                )
                .unwrap_or_else(|e| {
                    eprintln!("grade failed on {}: {e}", s.name);
                    std::process::exit(1);
                });
                n_q += r.ceiling + r.n_unanswerable;
                if let Some(p) = &outcomes_path {
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(p)
                    {
                        use std::io::Write;
                        for (i, o) in r.outcomes.iter().enumerate() {
                            let hit = r.per_item_hit.get(i).copied().unwrap_or(false);
                            let _ = writeln!(
                                f,
                                "{}",
                                serde_json::json!({
                                    "set": r.set_name,
                                    "i": i,
                                    "gold": o.0,
                                    "rank": o.1.map(|x| x as u64),
                                    "hit": hit,
                                })
                            );
                        }
                    }
                }
                reports.push(r);
            }
            let query_us = t_q.elapsed().as_micros() as u64 / n_q.max(1) as u64;

            // ---- REPORT ---------------------------------------------------
            println!(
                "augmem bench  suite={suite}  store={}  k={k}  criterion={:?}  mmr={}  b={}  prior={}  dense_rrf={}",
                store_path.display(),
                criterion,
                w.mmr,
                w.b,
                w.prior,
                dense_rrf_on
            );
            println!(
                "index {} nodes / {} units / {} terms in {idx_ms}ms; {query_us}us per question",
                idx.n_docs(),
                idx.n_units(),
                idx.n_terms()
            );
            println!(
                "  {:<30} {:>5} {:>8} {:>8} {:>8} {:>8} {:>9} {:>9}",
                "category", "n", "hit@k", "MRR", "P@1", "P@k", "chance", "gold0"
            );
            for r in &reports {
                println!(
                    "  {:<30} {:>5} {:>7.1}% {:>8.4} {:>8.4} {:>8.4} {:>8.1}% {:>8.1}%",
                    r.set_name,
                    r.ceiling,
                    r.rate() * 100.0,
                    r.mrr(),
                    r.rank_rate_at(1),
                    r.rank_rate_at(k),
                    r.chance_floor * 100.0,
                    r.gold0_rate() * 100.0
                );
            }
            let total_hits: usize = reports.iter().map(|r| r.hits).sum();
            let total_ceiling: usize = reports.iter().map(|r| r.ceiling).sum();
            let n_out: usize = reports.iter().map(|r| r.outcomes.len()).sum();
            let rank_hits = |kk: usize| {
                reports
                    .iter()
                    .flat_map(|r| r.outcomes.iter())
                    .filter(|(_, rr)| rr.map(|x| x <= kk).unwrap_or(false))
                    .count()
            };
            let p = total_hits as f64 / total_ceiling.max(1) as f64;
            let (lo, hi) = index::wilson95(p, total_ceiling);
            let chance_mean = if total_ceiling > 0 {
                reports
                    .iter()
                    .map(|r| r.chance_floor * r.ceiling as f64)
                    .sum::<f64>()
                    / total_ceiling as f64
            } else {
                0.0
            };
            let mrr = {
                let s: f64 = reports
                    .iter()
                    .flat_map(|r| r.outcomes.iter())
                    .map(|(_, rr)| rr.map(|x| 1.0 / x as f64).unwrap_or(0.0))
                    .sum();
                s / n_out.max(1) as f64
            };
            println!(
                "\nOVERALL n={total_ceiling}  hit@{k} {}/{} = {:.1}%  Wilson95 [{:.1}%, {:.1}%]  chance floor {:.1}%",
                total_hits,
                total_ceiling,
                p * 100.0,
                lo * 100.0,
                hi * 100.0,
                chance_mean * 100.0
            );
            println!(
                "MRR {mrr:.4}  P@1 {:.1}%  P@{k} {:.1}%  R@10 {:.1}%",
                100.0 * rank_hits(1) as f64 / n_out.max(1) as f64,
                100.0 * rank_hits(k) as f64 / n_out.max(1) as f64,
                100.0 * rank_hits(10) as f64 / n_out.max(1) as f64
            );
            if suite == "lme" && !dense_rrf_on {
                let r10 = 100.0 * rank_hits(10) as f64 / n_out.max(1) as f64;
                println!(
                    "LME-S scoped gold-retrieval R@10 = {r10:.1}%   delta vs inherited 94.3: {:+.1}pp",
                    r10 - 94.3
                );
            }
            let aa: usize = reports.iter().map(|r| r.aa_discordant).sum();
            let sh: usize = reports.iter().map(|r| r.shuffled_hits).sum();
            let nc: usize = reports
                .iter()
                .map(|r| r.negative_control_false_accepts)
                .sum();
            let lk: usize = reports.iter().map(|r| r.leak_hits).sum();
            let fm_c: usize = reports.iter().map(|r| r.forced_move_changed).sum();
            let fm_n: usize = reports.iter().map(|r| r.forced_move_n).sum();
            let gu: usize = reports.iter().map(|r| r.gold_unresolved).sum();
            let bound = reports
                .iter()
                .map(|r| r.shuffled_bound)
                .fold(0.0f64, f64::max);
            println!(
                "\nCONTROLS  A/A discordant {aa}  shuffled {sh} (binomial95 bound {:.1}%)  neg-control {nc}  leak {lk}  forced-move {fm_c}/{fm_n}  gold-unresolved {gu}",
                bound * 100.0
            );
            if criterion == index::Criterion::GoldRetrieval {
                println!(
                    "          (neg-control/leak are text-criterion controls: n/a for rank-based gold-retrieval)"
                );
            }
            let all_interp = reports.iter().all(|r| r.interpretable);
            if all_interp {
                println!("\nVERDICT: INTERPRETABLE");
            } else {
                println!(
                    "\nVERDICT: UNINTERPRETABLE -- rank metrics above are diagnostics, not certified scores"
                );
                println!(
                    "          (expected for free-text suites; a certified number needs a free-text-aware criterion)"
                );
            }

            // ---- RUN RECORD -----------------------------------------------
            let stats = tune::CorpusStats::measure(&st, &idx).unwrap_or_default();
            let shape_json: serde_json::Value =
                std::fs::read_to_string(store_path.join("shape.json"))
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or(serde_json::Value::Null);
            let rec = tune::RunRecord {
                ts: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
                label,
                corpus_seed: shape_json.get("seed").and_then(|v| v.as_u64()).unwrap_or(0),
                corpus_params: shape_json,
                stats,
                knobs: tune::Tunables::from_weights(&w, k),
                answer_bearing: p,
                // id_rank is its OWN fact here (prereg M3.3): the gold-id
                // rank rate at the emit width, not a copy of answer_bearing.
                id_rank: rank_hits(k) as f64 / n_out.max(1) as f64,
                interpretable: all_interp,
                query_us,
            };
            let log = store_path.join("runs.jsonl");
            match rec.append(&log) {
                Err(e) => eprintln!("run log: {e}"),
                Ok(()) => eprintln!("run recorded -> {}", log.display()),
            }
        }

        // Build row I-9: speak MCP natively, over stdio. See src/mcp.rs.
        // v0.2.0: per-RPC short-lived store flock so multiple local MCP clients
        // (e.g. Claude Code + Cursor + Codex) can stay connected simultaneously.
        "--mcp" => {
            if let Some(project) = arg_value(&args, "--project") {
                std::env::set_var("AUGMEM_PROJECT", project);
            }
            match arg_value_strict(&args, "--mcp-root") {
                Ok(Some(root)) => std::env::set_var("AUGMEM_MCP_ROOT", root),
                Ok(None) => {}
                Err(e) => {
                    eprintln!("augmem --mcp: {e}");
                    std::process::exit(2);
                }
            }
            if let Err(e) = mcp::serve_stdio_path(&store_path, process_key()) {
                eprintln!(
                    "augmem: cannot open native store at {}: {e}",
                    store_path.display()
                );
                std::process::exit(1);
            }
        }

        // : native µs calibrated verdict from the sealed A4 fusion + iso17 map. Storeless — pure
        // function, no open needed.
        "calibrated-verdict" | "kev-verdict" => {
            std::process::exit(kev::calibrated_verdict_cli(&args));
        }

        // v0.5.0: pure deterministic (no model calls) scripted tools (`augmem tools ...`).
        "tools" => {
            std::process::exit(scripted_tools::cli::main_with(&args));
        }

        // v0.5.0: Git / GitHub repository wiki-in-memory ingestion (`augmem sync-repo <dir-or-https-url>`).
        "sync-repo" => {
            let Some(source) = args.get(1).cloned() else {
                eprintln!(
                    "usage: augmem sync-repo <repo-dir-or-https-url> [--store PATH] [--name SLUG] [--project ID] [--core-only] [--git-log N] [--dry-run]"
                );
                std::process::exit(2);
            };
            let mut st = open_or_die(&store_path);
            let opts = wiki_sync::SyncRepoOptions {
                source,
                name: arg_value(&args, "--name"),
                project_id: arg_value(&args, "--project")
                    .or_else(|| arg_value(&args, "--project-id")),
                core_only: has_flag(&args, "--core-only"),
                git_log_limit: arg_value(&args, "--git-log")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(20),
                dry_run: has_flag(&args, "--dry-run"),
                allow_remote_https: true,
            };
            match wiki_sync::sync_repo(&mut st, &opts) {
                Ok(rep) => println!("{}", serde_json::to_string_pretty(&rep).unwrap()),
                Err(e) => {
                    eprintln!("augmem sync-repo: {e}");
                    std::process::exit(2);
                }
            }
        }

        // v0.5.0: binding decision ledger with deterministic conflict guard & additive supersession.
        "decide" => {
            let content = arg_value(&args, "--text")
                .or_else(|| {
                    args.get(1..)
                        .and_then(|s| s.iter().find(|a| !a.starts_with('-')).cloned())
                })
                .unwrap_or_default();
            if content.trim().is_empty() {
                eprintln!(
                    "usage: augmem decide \"Decision text...\" [--store PATH] [--project ID] [--supersedes ID,ID]"
                );
                std::process::exit(2);
            }
            let supersedes: Vec<u64> = arg_value(&args, "--supersedes")
                .unwrap_or_default()
                .split(',')
                .filter_map(|s| s.trim().parse::<u64>().ok())
                .collect();
            let mut st = open_or_die(&store_path);
            let req = governance::DecideRequest {
                content,
                project_id: arg_value(&args, "--project")
                    .or_else(|| arg_value(&args, "--project-id")),
                supersedes,
                force: has_flag(&args, "--force"),
            };
            match governance::decide(&mut st, &req) {
                Ok(out) => {
                    println!("{}", serde_json::to_string_pretty(&out).unwrap());
                    if out.status == "conflict_detected" {
                        std::process::exit(3);
                    }
                }
                Err(e) => {
                    eprintln!("augmem decide: {e}");
                    std::process::exit(2);
                }
            }
        }

        // v0.5.0: permanent standing rules in `pinned`.
        "pin" => {
            let content = arg_value(&args, "--text")
                .or_else(|| {
                    args.get(1..)
                        .and_then(|s| s.iter().find(|a| !a.starts_with('-')).cloned())
                })
                .unwrap_or_default();
            if content.trim().is_empty() {
                eprintln!("usage: augmem pin \"Standing rule...\" [--store PATH] [--project ID]");
                std::process::exit(2);
            }
            let project_id =
                arg_value(&args, "--project").or_else(|| arg_value(&args, "--project-id"));
            let mut st = open_or_die(&store_path);
            match governance::pin_rule(&mut st, &content, project_id.as_deref()) {
                Ok(out) => println!("{}", serde_json::to_string_pretty(&out).unwrap()),
                Err(e) => {
                    eprintln!("augmem pin: {e}");
                    std::process::exit(2);
                }
            }
        }

        // v0.5.0: deterministic session-start priming packet (pinned + active decisions + synced wikis).
        "bootstrap" => {
            let project_id =
                arg_value(&args, "--project").or_else(|| arg_value(&args, "--project-id"));
            let limit = arg_value(&args, "--k")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(50);
            let st = open_or_die(&store_path);
            match governance::bootstrap(&st, project_id.as_deref(), limit) {
                Ok(pkt) => {
                    if has_flag(&args, "--json") {
                        println!("{}", serde_json::to_string_pretty(&pkt).unwrap());
                    } else {
                        print!("{}", pkt.markdown);
                    }
                }
                Err(e) => {
                    eprintln!("augmem bootstrap: {e}");
                    std::process::exit(1);
                }
            }
        }

        // v0.5.0: deterministic zero-LLM Memory Invariants Board (`augmem board`).
        "board" => {
            let project_id =
                arg_value(&args, "--project").or_else(|| arg_value(&args, "--project-id"));
            let st = open_or_die(&store_path);
            match governance::run_board(&st, Some(&store_path), project_id.as_deref()) {
                Ok(rep) => {
                    if let Some(out_path) = arg_value(&args, "--out") {
                        if let Err(e) = cli_write_regular_nofollow(
                            Path::new(&out_path),
                            rep.markdown.as_bytes(),
                        ) {
                            eprintln!("augmem board: failed writing {out_path}: {e}");
                            std::process::exit(1);
                        }
                    }
                    if has_flag(&args, "--json") {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                    } else {
                        print!("{}", rep.markdown);
                    }
                    if rep.violated > 0 {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("augmem board: {e}");
                    std::process::exit(1);
                }
            }
        }

        // v0.5.0: lossless <4 KB NOW.md rolling compactor with mechanical receipt token conservation.
        "compact-now" => {
            let Some(file) = arg_value(&args, "--file").or_else(|| args.get(1).cloned()) else {
                eprintln!(
                    "usage: augmem compact-now --file NOW.md [--archive archive/NOW-archive.md] [--max-bytes 3800] [--dry-run]"
                );
                std::process::exit(2);
            };
            let file_path = std::path::PathBuf::from(&file);
            let archive_path = arg_value(&args, "--archive")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| {
                    file_path
                        .parent()
                        .unwrap_or_else(|| std::path::Path::new("."))
                        .join("archive")
                        .join("NOW-archive.md")
                });
            let max_bytes = arg_value(&args, "--max-bytes")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(3800);
            let opts = governance::CompactNowOptions {
                file: file_path,
                archive: archive_path,
                max_bytes,
                dry_run: has_flag(&args, "--dry-run"),
            };
            match governance::compact_now(&opts) {
                Ok(rep) => println!("{}", serde_json::to_string_pretty(&rep).unwrap()),
                Err(e) => {
                    eprintln!("augmem compact-now: {e}");
                    std::process::exit(2);
                }
            }
        }

        // v0.5.0: deterministic zero-LLM memory upkeep (supersession linking + reversible duplicate demotion).
        "upkeep" => {
            let project_id =
                arg_value(&args, "--project").or_else(|| arg_value(&args, "--project-id"));
            let dry_run = has_flag(&args, "--dry-run");
            let mut st = open_or_die(&store_path);
            match governance::upkeep(&mut st, project_id.as_deref(), dry_run) {
                Ok(rep) => println!("{}", serde_json::to_string_pretty(&rep).unwrap()),
                Err(e) => {
                    eprintln!("augmem upkeep: {e}");
                    std::process::exit(1);
                }
            }
        }

        // v0.5.0: blind backup-and-restore parity drill (`DRILL_OK` + SHA-256 receipt).
        "drill" => {
            let st = open_or_die(&store_path);
            match governance::backup_restore_drill(&st, &store_path, process_key()) {
                Ok(rep) => println!("{}", serde_json::to_string_pretty(&rep).unwrap()),
                Err(e) => {
                    eprintln!("augmem drill: {e}");
                    std::process::exit(1);
                }
            }
        }

        // v0.5.0: one-command full self-maintenance pass (upkeep + optional repo sync + compact-now + drill + board).
        "maintain" => {
            let project_id =
                arg_value(&args, "--project").or_else(|| arg_value(&args, "--project-id"));
            let mut repos = Vec::new();
            for (i, a) in args.iter().enumerate() {
                if a == "--repo" {
                    if let Some(p) = args.get(i + 1) {
                        repos.push(std::path::PathBuf::from(p));
                    }
                } else if let Some(p) = a.strip_prefix("--repo=") {
                    repos.push(std::path::PathBuf::from(p));
                }
            }
            let opts = governance::MaintainOptions {
                store_path: store_path.clone(),
                project_id,
                repos,
                now_file: arg_value(&args, "--now").map(std::path::PathBuf::from),
                board_out: arg_value(&args, "--board-out").map(std::path::PathBuf::from),
                run_drill: !has_flag(&args, "--skip-drill"),
                dry_run: has_flag(&args, "--dry-run"),
            };
            let mut st = open_or_die(&store_path);
            if !opts.dry_run
                && has_flag(&args, "--reencode-on-era-mismatch")
                && governance::warn_era(&st)
            {
                if encode::EncoderChoice::from_env() == encode::EncoderChoice::None {
                    eprintln!("augmem: configure an encoder before re-encoding");
                    std::process::exit(1);
                }
                encode_cli(&["encode".into(), "--force".into()], &mut st, false);
            }
            match governance::maintain_with_key(&mut st, &opts, process_key()) {
                Ok(rep) => {
                    if has_flag(&args, "--json") {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                    } else {
                        println!(
                            "augmem maintain: {} (upkeep: dup_demoted={}, decisions_linked={}, repos_synced={}, board={}/{} hold, violated={})",
                            rep.status,
                            rep.upkeep.duplicates_demoted,
                            rep.upkeep.decisions_linked,
                            rep.repos_synced,
                            rep.board.holding,
                            rep.board.total,
                            rep.board.violated
                        );
                        if let Some(d) = &rep.drill {
                            println!(
                                "  drill: {} ({} nodes verified, sha256={})",
                                d.status,
                                d.restored_nodes,
                                &d.receipt_sha256[..16]
                            );
                        }
                        println!("  receipt_sha256: {}", rep.receipt_sha256);
                    }
                    if rep.board.violated > 0 {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("augmem maintain: {e}");
                    std::process::exit(1);
                }
            }
        }

        // v0.5.0: idempotently seed the 6 standing Perfect Memory operating rules into `pinned`.
        "seed-skills" => {
            let mut st = open_or_die(&store_path);
            match governance::seed_skills(&mut st, arg_value(&args, "--project").as_deref()) {
                Ok(saved) => println!("{}", serde_json::json!({"saved":saved})),
                Err(e) => {
                    eprintln!("augmem seed-skills: {e}");
                    std::process::exit(1);
                }
            }
        }
        "seed-rules" => {
            let project_id =
                arg_value(&args, "--project").or_else(|| arg_value(&args, "--project-id"));
            let mut st = open_or_die(&store_path);
            match governance::seed_operating_rules(&mut st, project_id.as_deref()) {
                Ok(rep) => println!("{}", serde_json::to_string_pretty(&rep).unwrap()),
                Err(e) => {
                    eprintln!("augmem seed-rules: {e}");
                    std::process::exit(1);
                }
            }
        }

        // v0.5.0: cross-agent signed async DM bus (`augmem dm send|inbox ...`).
        "dm" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("");
            let project_id =
                arg_value(&args, "--project").or_else(|| arg_value(&args, "--project-id"));
            match sub {
                "send" => {
                    let Some(to) = arg_value(&args, "--to") else {
                        eprintln!("usage: augmem dm send --to AGENT --from AGENT --text \"...\" [--store PATH]");
                        std::process::exit(2);
                    };
                    let from = arg_value(&args, "--from").unwrap_or_else(|| "agent".into());
                    let msg = arg_value(&args, "--text").unwrap_or_default();
                    let mut st = open_or_die(&store_path);
                    match governance::dm_send(&mut st, &to, &from, &msg, project_id.as_deref()) {
                        Ok(out) => println!("{}", serde_json::to_string_pretty(&out).unwrap()),
                        Err(e) => {
                            eprintln!("augmem dm send: {e}");
                            std::process::exit(2);
                        }
                    }
                }
                "inbox" => {
                    let Some(who) = arg_value(&args, "--for").or_else(|| args.get(2).cloned())
                    else {
                        eprintln!("usage: augmem dm inbox --for AGENT [--limit N] [--store PATH]");
                        std::process::exit(2);
                    };
                    let limit = arg_value(&args, "--limit")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(20);
                    let st = open_or_die(&store_path);
                    match governance::dm_inbox(&st, &who, project_id.as_deref(), limit) {
                        Ok(rows) => println!("{}", serde_json::to_string_pretty(&rows).unwrap()),
                        Err(e) => {
                            eprintln!("augmem dm inbox: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                _ => {
                    eprintln!("usage: augmem dm <send|inbox> ...");
                    std::process::exit(2);
                }
            }
        }

        // v0.5.0: structured cross-session handoff packets (`augmem handoff ...`).
        "handoff" => {
            let Some(topic) = arg_value(&args, "--topic").or_else(|| args.get(1).cloned()) else {
                eprintln!("usage: augmem handoff --topic SLUG --from AGENT --summary \"...\" [--next \"...\"] [--store PATH]");
                std::process::exit(2);
            };
            let from = arg_value(&args, "--from").unwrap_or_else(|| "agent".into());
            let summary = arg_value(&args, "--summary").unwrap_or_default();
            let next_steps = arg_value(&args, "--next").unwrap_or_default();
            let project_id =
                arg_value(&args, "--project").or_else(|| arg_value(&args, "--project-id"));
            let mut st = open_or_die(&store_path);
            match governance::handoff_save(
                &mut st,
                &topic,
                &from,
                &summary,
                &next_steps,
                project_id.as_deref(),
            ) {
                Ok(out) => println!("{}", serde_json::to_string_pretty(&out).unwrap()),
                Err(e) => {
                    eprintln!("augmem handoff: {e}");
                    std::process::exit(2);
                }
            }
        }

        // v0.5.0: reversible auto-learning recall rating loop (`augmem rate ...`).
        "rate" => {
            let opt_str = |flag: &str| -> Option<String> {
                match arg_value_strict(&args, flag) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("augmem rate: {e}");
                        std::process::exit(2);
                    }
                }
            };
            let parse_opt_u64 = |flag: &str| -> Option<u64> {
                match opt_str(flag) {
                    None => None,
                    Some(raw) => match raw.trim().parse::<u64>() {
                        Ok(n) if n >= 1 => Some(n),
                        _ => {
                            eprintln!(
                                "augmem rate: {flag} must be a positive integer >= 1, got '{raw}'"
                            );
                            std::process::exit(2);
                        }
                    },
                }
            };
            let op = opt_str("--op")
                .or_else(|| args.get(1).filter(|a| !a.starts_with('-')).cloned())
                .unwrap_or_else(|| "rate".into());
            let record_id = parse_opt_u64("--record").or_else(|| parse_opt_u64("--record-id"));
            let req = governance::RateRequest {
                op,
                record_id,
                verdict: opt_str("--verdict"),
                correct_id: parse_opt_u64("--correct-id"),
                rating_id: parse_opt_u64("--rating-id"),
                note: opt_str("--note"),
                project_id: opt_str("--project").or_else(|| opt_str("--project-id")),
            };
            let mut st = open_or_die(&store_path);
            match governance::rate_memory(&mut st, &req) {
                Ok(out) => println!("{}", serde_json::to_string_pretty(&out).unwrap()),
                Err(e) => {
                    eprintln!("augmem rate: {e}");
                    std::process::exit(2);
                }
            }
        }

        // MODS: the native mods system. First mod: `you-should-know` — a side-reader that runs the
        // SAME hybrid lane the wire serves, on the SAME live store, and surfaces what the plain
        // query missed. Storeless plugins never fire on the serving path; this one opens the store
        // read-only in a one-shot CLI.
        "mods" => {
            std::process::exit(mods::mods_cli(&args));
        }

        // W3-P5 VAULT v2. Both subcommands open the store READ-ONLY (snapshot file).
        "vault-export" => {
            // S11: Vault IO gate (default OFF). Refuses before any store open / filesystem write.
            if let Err(reason) = crate::build_lanes::s11_check_gate_or_refuse(
                std::env::var("AUG_DOCS_VAULT_IO").ok().as_deref(),
            ) {
                eprintln!("vault-export: refused by S11 gate: {reason}");
                std::process::exit(3)
            }
            let Some(sp) = arg_value(&args, "--store") else {
                eprintln!("vault-export: --store PATH (store dir or store.mdbx) is required");
                std::process::exit(2)
            };
            let Some(out) = arg_value(&args, "--out") else {
                eprintln!("vault-export: --out DIR is required");
                std::process::exit(2)
            };
            let dry = args.iter().any(|a| a == "--dry-run");
            let limit = arg_value(&args, "--limit").and_then(|v| v.parse().ok());
            let st = vault_export::open_readonly(std::path::Path::new(&sp)).unwrap_or_else(|e| {
                eprintln!("vault-export: {e}");
                std::process::exit(1)
            });
            let out = std::path::PathBuf::from(out);
            let locked_ns: Vec<String> = arg_value(&args, "--locked-ns")
                .map(|v| {
                    v.split(',')
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let rep = vault_export::export(
                &st,
                &out,
                &vault_export::ExportOpts {
                    dry_run: dry,
                    limit,
                    edges: !args.iter().any(|a| a == "--no-edges"),
                    locked_ns,
                },
            )
            .unwrap_or_else(|e| {
                eprintln!("vault-export: {e}");
                std::process::exit(1)
            });
            let lc = if dry {
                None
            } else {
                Some(vault_export::check_links(&out))
            };
            println!("{}", serde_json::json!({"export": rep, "links": lc}));
        }
        "vault-import" => {
            // S11: Vault IO gate (default OFF). Refuses before any store open / filesystem write.
            if let Err(reason) = crate::build_lanes::s11_check_gate_or_refuse(
                std::env::var("AUG_DOCS_VAULT_IO").ok().as_deref(),
            ) {
                eprintln!("vault-import: refused by S11 gate: {reason}");
                std::process::exit(3)
            }
            let (Some(sp), Some(inp), Some(pf)) = (
                arg_value(&args, "--store"),
                arg_value(&args, "--in"),
                arg_value(&args, "--proposals"),
            ) else {
                eprintln!("vault-import: --store PATH --in DIR --proposals OUT.jsonl are required");
                std::process::exit(2)
            };
            let st = vault_export::open_readonly(std::path::Path::new(&sp)).unwrap_or_else(|e| {
                eprintln!("vault-import: {e}");
                std::process::exit(1)
            });
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            match vault_import::import(
                &st,
                std::path::Path::new(&inp),
                std::path::Path::new(&pf),
                now,
            ) {
                Ok(r) => println!(
                    "{}",
                    serde_json::json!({"import": r, "proposals": pf, "applied": 0})
                ),
                Err(e) => {
                    eprintln!("vault-import: {e}");
                    std::process::exit(1)
                }
            }
        }

        _ => usage(),
    }
}

/// What each residual class means for what to build next. A taxonomy with no
/// consequence attached is a table nobody acts on.
fn miss_note(c: index::MissClass) -> &'static str {
    use index::MissClass as M;
    match c {
        M::NoDiscriminatingTerm =>
            "no query term reaches the answer node at all -- NOT a ranking problem; needs a second lane",
        M::DeepPoolLoss => "scored, but past rank 10,000 -- effectively invisible",
        M::RankingLoss => "in the pool, below the cut -- this is the class a better ranker wins",
        M::TieBreakLoss => "tied with what displaced it -- the corpus gave the ranker nothing to use",
        M::EmittedButNotBorne => "the answer WAS emitted and the criterion said no -- a GRADER defect",
        M::SupersededPreferred =>
            "a SUPERSEDED version came back instead -- right document, wrong generation of it",
        M::FailedToAbstain =>
            "there is no answer and the system answered anyway -- raise --abstain-floor, or accept it",
    }
}

static PROCESS_KEY: std::sync::OnceLock<Option<crypto::KeySource>> = std::sync::OnceLock::new();

fn process_key() -> Option<&'static crypto::KeySource> {
    PROCESS_KEY.get().and_then(Option::as_ref)
}

fn open_or_die(path: &Path) -> store::Store {
    let opened = store::Store::open_native_with_key(path, process_key());
    match opened {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "augmem: cannot open native store at {}: {e}",
                path.display()
            );
            std::process::exit(1);
        }
    }
}

/// The built-in gates. D5: the grader is part of the system, from the first
/// commit. This is the seed of it -- it grows into the answer-bearing instrument
/// (G1-G7), it does not get replaced by a separate tool later.
fn selftest() {
    let mut pass = 0;
    let mut fail = 0;
    macro_rules! check {
        ($name:expr, $cond:expr) => {
            if $cond {
                println!("  PASS  {}", $name);
                pass += 1;
            } else {
                println!("  FAIL  {}", $name);
                fail += 1;
            }
        };
    }

    println!("augmem selftest");
    println!("\n[E1] the orthogonality bound -- the argument for the engine, executable");

    // A correlated population, structurally like hologram_v2 = fhrr_embed(MiniLM).
    let dim = 512;
    let shared = hv::Hypervector::random(42, dim);
    let correlated: Vec<hv::Hypervector> = (0..64)
        .map(|i| {
            let own = hv::Hypervector::random(1000 + i, dim);
            hv::Hypervector::bundle(&[&shared, &shared, &shared, &own])
        })
        .collect();
    let r = hv::grade_isotropy(&correlated);
    println!(
        "        correlated population: mean|sim| {:.4} vs matched control {:.4} = {:.2}x",
        r.mean_abs_sim, r.control_mean_abs_sim, r.ratio
    );
    check!("a hologram_v2-shaped population is REFUSED", !r.admitted);

    let proper: Vec<hv::Hypervector> = (0..64)
        .map(|i| hv::Hypervector::random(7000 + i, dim))
        .collect();
    let rp = hv::grade_isotropy(&proper);
    println!(
        "        proper population:     mean|sim| {:.4} vs matched control {:.4} = {:.2}x",
        rp.mean_abs_sim, rp.control_mean_abs_sim, rp.ratio
    );
    // NEGTEST: a bound that refuses everything is a wall, not a bound.
    check!(
        "a proper unit-phase population is ADMITTED (negtest)",
        rp.admitted
    );

    // ---------------------------------------------------------------------
    // [E3] SEMANTIC RETRIEVAL, END TO END.
    //
    // This section exists so that stops being true and STAYS stopped -- it builds a store, chunks
    // it, encodes it, queries it by vector, and checks the right parent comes back. If someone
    // unwires the encoder, this goes red.
    //
    // Uses `HashEncoder`, so it needs no model on disk and runs everywhere.
    // It therefore proves the MECHANISM, not the model's quality: exact-text
    // retrieval, dedup-to-parent, era discipline and coverage. Model quality is
    // a question for the instrument in lane local_e340e62d and is not graded
    // here or anywhere in this binary.
    // ---------------------------------------------------------------------
    println!("\n[E3] the encoder seam and semantic retrieval");
    {
        use encode::Encoder;
        let dir = std::env::temp_dir().join(format!("augmem-selftest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut st = store::Store::open(&dir, 1).expect("temp store");
        let now = 0i64;

        // Three documents long enough to chunk, on clearly different subjects.
        let docs = [
            (
                "crash recovery",
                "eng/store",
                "lmdb copy on write btree ".repeat(90),
            ),
            (
                "revenue",
                "biz/finance",
                "quarterly revenue growth margin ".repeat(90),
            ),
            (
                "tokenisers",
                "eng/encode",
                "wordpiece vocabulary tokenizer cap ".repeat(90),
            ),
        ];
        let mut parents = Vec::new();
        for (t, ns, body) in &docs {
            let id = st.alloc_ids(1);
            let n = node::Node::new(
                id,
                *t,
                body.clone(),
                *ns,
                node::Class::Memory,
                "selftest",
                now,
            );
            let r = st
                .put_document(&n, chunk::ChunkGeometry::default(), now)
                .expect("put");
            parents.push((id, r.chunk_ids.len()));
        }
        st.commit().expect("commit");
        let chunked = parents.iter().filter(|(_, c)| *c > 0).count();
        check!(
            "documents chunk at write (E3 needs chunks to dedup to parents)",
            chunked == 3
        );

        // --- encode every scoring unit, exactly as `augmem encode` does ---
        let mut enc = encode::HashEncoder::new(384);
        let mut units: Vec<(u64, String)> = Vec::new();
        let mut kids: std::collections::HashSet<u64> = std::collections::HashSet::new();
        st.for_each_node(&mut |n: node::Node| {
            if let Some(p) = n.parent {
                kids.insert(p);
            }
            true
        })
        .expect("scan");
        st.for_each_node(&mut |n: node::Node| {
            if n.is_live() && !kids.contains(&n.id) {
                units.push((
                    n.id,
                    encode::EncoderEra::build_text(&n.title, &n.namespace, &n.content),
                ));
            }
            true
        })
        .expect("scan");
        let texts: Vec<&str> = units.iter().map(|(_, t)| t.as_str()).collect();
        let reps = enc.encode(&texts).expect("encode");
        let era_id = enc.era_id();
        for ((id, _), rep) in units.iter().zip(reps) {
            let mut n = st.get_node(*id).expect("get").expect("node");
            n.representation = Some(rep);
            st.put_node(&n).expect("put");
        }
        encode::store_era(&mut st, enc.era()).expect("era");
        st.commit().expect("commit");

        let idx = index::Index::build(&st).expect("index");
        println!(
            "        {} units, {} vectors, coverage {:.1}%, era {}",
            idx.n_units(),
            idx.n_vectors(),
            idx.vector_coverage() * 100.0,
            idx.era()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "none".into())
        );
        check!(
            "every scoring unit carries a representation (coverage 100%)",
            (idx.vector_coverage() - 1.0).abs() < 1e-9 && idx.n_vectors() > 3
        );
        check!(
            "the index knows which era it is in",
            idx.era() == Some(era_id)
        );
        check!(
            "the era record round-trips out of the store",
            matches!(encode::load_era(&st, era_id), Ok(Some(e)) if e.id() == era_id)
        );

        // --- THE ACTUAL SEMANTIC LOOKUP ---------------------------------
        // Embed the text of one known chunk and ask the dense lane for it. Its
        // PARENT must come back first. This is the whole path: query -> vector
        // -> cosine over chunk vectors -> dedup to parents.
        let (probe_id, probe_text) = units
            .iter()
            .find(|(id, _)| {
                st.get_node(*id)
                    .ok()
                    .flatten()
                    .map(|n| n.is_chunk())
                    .unwrap_or(false)
            })
            .map(|(i, t)| (*i, t.clone()))
            .expect("at least one chunk unit");
        let want_parent = st.get_node(probe_id).unwrap().unwrap().return_id();
        let qv = enc.encode(&[probe_text.as_str()]).expect("encode query")[0].to_f32();
        let hits = idx.semantic_query_parents(&qv, 3);
        println!(
            "        semantic slate: {:?}",
            hits.iter()
                .map(|(i, s)| (*i, (s * 1000.0).round() / 1000.0))
                .collect::<Vec<_>>()
        );
        check!(
            "a semantic query returns ranked results at all (v2 could not, before today)",
            !hits.is_empty()
        );
        check!(
            "the probe chunk's PARENT ranks first, not the chunk",
            hits[0].0 == want_parent
        );
        check!("an exact-text match scores ~1.0", hits[0].1 > 0.999);
        check!("the slate is deduped to parents (no id appears twice)", {
            let mut s = std::collections::HashSet::new();
            hits.iter().all(|(i, _)| s.insert(*i))
        });
        check!(
            "a chunk id never appears in a parent slate",
            hits.iter()
                .all(|(i, _)| !st.get_node(*i).unwrap().unwrap().is_chunk())
        );

        // The hybrid lane must also run and also dedup.
        let hy = idx.hybrid_query_parents(
            "lmdb copy on write btree",
            &qv,
            3,
            index::Weights::default(),
            60.0,
        );
        check!(
            "the hybrid lane runs and returns parents",
            !hy.is_empty()
                && hy
                    .iter()
                    .all(|(i, _)| !st.get_node(*i).unwrap().unwrap().is_chunk())
        );

        // --- THE MIXED-ERA REFUSAL, exercised rather than asserted --------
        // Write ONE row from a second era into an otherwise clean store and
        // require the index build to fail. This is the failure the live store
        // carried invisibly for 61,376 vectors.
        let mut other = encode::HashEncoder::new_other_era(384);
        check!(
            "two eras really do have different ids",
            other.era_id() != era_id
        );
        let victim = units[0].0;
        let mut n = st.get_node(victim).unwrap().unwrap();
        n.representation = Some(other.encode(&["contaminant"]).unwrap().remove(0));
        st.put_node(&n).unwrap();
        st.commit().unwrap();
        check!(
            "a store containing two encoder eras REFUSES to build an index",
            index::Index::build(&st).is_err()
        );

        drop(st);
        let _ = std::fs::remove_dir_all(&dir);
    }

    println!("\n[E-ENC] the centring guarantee");
    {
        // The guarantee restated where an operator reading selftest output will
        // see it, not only where a cargo test will.
        let uncentred = encode::EncoderEra::new(
            "ibm-granite/granite-embedding-97m-multilingual-r2",
            "x",
            384,
            32768,
            32768,
            encode::Pooling::Cls,
            encode::Normalisation::L2Only,
            "selftest",
            encode::EncoderEra::TEXT_RECIPE,
            "epoch:0",
        );
        check!(
            "an UNCENTRED granite era cannot be constructed",
            uncentred.is_err()
        );
        let centred = encode::EncoderEra::new(
            "ibm-granite/granite-embedding-97m-multilingual-r2",
            "x",
            384,
            32768,
            32768,
            encode::Pooling::Cls,
            encode::Normalisation::CentredL2 {
                mu_id: "m".into(),
                mu_fit_n: 8000,
            },
            "selftest",
            encode::EncoderEra::TEXT_RECIPE,
            "epoch:0",
        );
        check!(
            "a CENTRED granite era can (negtest -- a rule that refuses everything is a wall)",
            centred.is_ok()
        );
        // THE CAP IS A MEASUREMENT, NOT THE MODEL'S BROCHURE FIGURE. Setting it
        // to granite's full 32,768 made `cap_is_inert()` true and then died
        // asking for a 490 GB attention buffer. The shipped cap is 2048, chosen
        // from p99.9=1465 over this corpus's 59,504 units, truncating 6 of them.
        let spec = encode::EncoderChoice::Granite.spec().expect("granite spec");
        println!(
            "        granite cap {} of native ctx {} (p99.9 of corpus = 1465 tokens)",
            spec.cap_tokens, spec.native_ctx
        );
        check!(
            "granite's cap is BELOW its native context, deliberately",
            spec.cap_tokens < spec.native_ctx && spec.cap_tokens >= 2048
        );
        check!(
            "MiniLM may ship uncentred -- its gain is 1.54x, not 17x",
            encode::EncoderEra::new(
                "sentence-transformers/all-MiniLM-L6-v2",
                "x",
                384,
                256,
                512,
                encode::Pooling::Mean,
                encode::Normalisation::L2Only,
                "selftest",
                encode::EncoderEra::TEXT_RECIPE,
                "epoch:0",
            )
            .is_ok()
        );
        println!("        {}", encode::BLOCKER_ENC_LICENCE);
    }

    println!("\n[E2] the algebra");
    let a = hv::Hypervector::random(1, 256);
    let b = hv::Hypervector::random(2, 256);
    check!(
        "bind is exactly invertible",
        a.bind(&b).unbind(&b).similarity(&a) > 0.9999
    );
    check!(
        "permute is a bijection",
        a.permute(7).permute(256 - 7).similarity(&a) > 0.9999
    );

    println!("\n[E4] cleanup capacity, WITH ITS PROTOCOL (the 0.7619 gate did not reproduce)");
    let cb: Vec<hv::Hypervector> = (0..256)
        .map(|i| hv::Hypervector::random(9000 + i, dim))
        .collect();
    for n in [1usize, 2, 4, 8] {
        let cap = hv::grade_capacity(&cb, n, 16);
        println!(
            "        N={:<2} recovery {:.3}   codebook {} dim {} trials {}",
            n, cap.recovery, cap.codebook_size, cap.dim, cap.trials
        );
    }
    let cap2 = hv::grade_capacity(&cb, 2, 16);
    check!(
        "proper population recovers > 0.95 at N=2",
        cap2.recovery > 0.95
    );

    println!("\n[S3/D8] the write path refuses what it must");
    let tmp = std::env::temp_dir().join(format!("augmem-selftest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    match store::Store::open(&tmp, 1) {
        Err(e) => {
            println!("  FAIL  open scratch store: {e}");
            fail += 1;
        }
        Ok(mut s) => {
            let now = 0i64;
            let secret = node::Node::new(
                1,
                "k",
                "hunter2",
                "system/secrets",
                node::Class::Secret,
                "test",
                now,
            );
            check!(
                "class=secret is REFUSED at the write path (not filtered at the index)",
                matches!(s.put_node(&secret), Err(store::StoreError::SecretRefused))
            );

            let titleless = node::Node::new(
                2,
                "   ",
                "body",
                "project/x",
                node::Class::Memory,
                "test",
                now,
            );
            check!(
                "a titleless node is REFUSED (D8)",
                matches!(
                    s.put_node(&titleless),
                    Err(store::StoreError::TitleRequired)
                )
            );

            let good = node::Node::new(
                3,
                "the membership rule",
                "a node is in the default set iff class is memory or derived and state is live",
                "meta/canon",
                node::Class::Memory,
                "test",
                now,
            );
            let wrote = s.put_node(&good).is_ok() && s.commit().is_ok();
            check!("a well-formed memory node is accepted and committed", wrote);
            check!(
                "it reads back identical",
                s.get_node(3).ok().flatten().map(|n| n.content_hash) == Some(good.content_hash)
            );
            check!(
                "an ambient node answers why_not_retrievable with None",
                good.why_not_retrievable().is_none()
            );

            let refnode = node::Node::new(
                4,
                "wordnet entry",
                "reference material",
                "theory/wordnet/dog",
                node::Class::Reference,
                "test",
                now,
            );
            check!(
                "a reference node says WHY it is not ambient, with a code",
                matches!(
                    refnode.why_not_retrievable(),
                    Some((node::Reach::OnDemand, node::ReachReason::ReferenceTier, _))
                )
            );

            let c = s.census().expect("census");
            check!("census reports the node we wrote", c.total >= 1);
            check!(
                "census: 0 withheld without a reason",
                c.withheld_without_reason == 0
            );
            check!(
                "census: 0 unreachable at any rank",
                c.unreachable_at_any_rank == 0
            );
            check!("census: 0 titleless", c.titleless == 0);
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);

    // -----------------------------------------------------------------------
    // [3.2] CHUNK AT WRITE, RETURN THE PARENT -- end to end, through the store
    // and the index, not through the pure functions in isolation.
    //
    // chunk.rs's own tests already prove `split` and `nodes_for` are correct.
    // They passed the whole time the write path did not exist and nothing
    // called them, which is precisely why these gates are here instead: they
    // fail if the connection between splitting and storing is ever broken
    // again, and a unit test on either half cannot see that.
    // -----------------------------------------------------------------------
    println!("\n[3.2] chunk at write / return the parent -- the write path end to end");
    let tmp2 = std::env::temp_dir().join(format!("augmem-chunkpath-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp2);
    match store::Store::open(&tmp2, 1) {
        Err(e) => {
            println!("  FAIL  open scratch store: {e}");
            fail += 1;
        }
        Ok(mut s) => {
            let g = chunk::ChunkGeometry::default();
            let now = 0i64;

            // A short document: 68.8% of the master. Must pass through whole.
            let short = node::Node::new(
                s.alloc_ids(1),
                "a short note",
                "the coordinator assigns the id",
                "meta/notes",
                node::Class::Memory,
                "agent:test",
                now,
            );
            let r_short = s.put_document(&short, g, now);
            check!(
                "a short document is stored WHOLE, not chunked",
                matches!(&r_short, Ok(r) if r.chunk_ids.is_empty())
            );

            // A long document with the answer buried past every window the
            // live encoder can reach. This is I4 made executable: at 128
            // wordpieces the needle is discarded, and no ranking change
            // recovers a token that was never indexed.
            let mut long = String::new();
            for i in 0..600 {
                long.push_str(&format!("filler{i} "));
            }
            long.push_str("the peregrine falcon nests on the escarpment ");
            for i in 600..1200 {
                long.push_str(&format!("filler{i} "));
            }
            let parent = node::Node::new(
                s.alloc_ids(1),
                "field notes",
                &long,
                "personal/birds",
                node::Class::Memory,
                "agent:test",
                now,
            );
            let receipt = s.put_document(&parent, g, now).expect("put_document");
            check!(
                "a long document is chunked at write",
                receipt.chunk_ids.len() > 1
            );
            check!("the write is committed", s.commit().is_ok());

            let kids: Vec<node::Node> = receipt
                .chunk_ids
                .iter()
                .filter_map(|id| s.get_node(*id).ok().flatten())
                .collect();
            check!(
                "every chunk row reads back",
                kids.len() == receipt.chunk_ids.len()
            );
            check!(
                "every chunk points at its parent and is RETURNED as it",
                kids.iter()
                    .all(|k| k.parent == Some(parent.id) && k.return_id() == parent.id)
            );
            check!(
                "every chunk quotes its parent byte-exactly via chunk_span",
                kids.iter().all(|k| {
                    let (a, b) = k.chunk_span.expect("span");
                    long.get(a as usize..b as usize) == Some(k.content.as_str())
                })
            );
            check!(
                "a chunk does not land in a different index from its parent",
                kids.iter()
                    .all(|k| k.reach == parent.reach && k.class == parent.class)
            );

            let c2 = s.census().expect("census");
            check!(
                "census counts the chunk rows",
                c2.chunks == receipt.chunk_ids.len() as u64
            );
            check!(
                "census: exactly one parent was chunked",
                c2.parents_chunked == 1
            );
            // A chunk that can be ranked and cannot be returned is an answer
            // dropped in silence. This must be zero on every store, forever.
            check!("census: 0 ORPHAN chunks", c2.orphan_chunks == 0);

            let idx = index::Index::build(&s).expect("index");
            check!(
                "the index sees the chunk rows as units",
                idx.n_chunk_rows() > 1
            );

            // THE FINDING, EXECUTABLE. The needle sits past token 600 of ~1200.
            let w = index::Weights::default();
            let rows = idx.query("peregrine falcon escarpment", 5, w);
            check!(
                "a term buried past the truncation window is RANKED at all",
                !rows.is_empty()
            );
            let parents = idx.query_parents("peregrine falcon escarpment", 5, w);
            check!(
                "and it is REPORTED as its parent document, not as a chunk id",
                parents.first().map(|(id, _)| *id) == Some(parent.id)
            );
            check!(
                "the parent appears ONCE however many of its chunks ranked",
                parents.iter().filter(|(id, _)| *id == parent.id).count() == 1
            );

            // THE CONTROL ARM, AND IT HAS TO BE A SEPARATE STORE.
            //
            // The obvious control -- rebuild THIS index with
            // truncate_tokens=128 -- was written first and FAILED, correctly.
            // Once a document is chunked at write, its units are ~126 tokens
            // each, so a 128-token truncation removes nothing and the needle
            // stays reachable. That is not the control failing; it is the
            // control being the wrong instrument, and it is worth recording
            // because it is the trap in every before/after on this boundary:
            // AFTER chunking, `truncate_tokens` no longer reproduces the live
            // system's defect, because the defect was a property of the UNIT.
            //
            // The real control stores the SAME document unchunked, which is
            // what the live system does, and truncates that.
            let tmp3 = std::env::temp_dir().join(format!("augmem-nochunk-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp3);
            let unchunked_finds = match store::Store::open(&tmp3, 1) {
                Ok(mut s3) => {
                    let mut whole = node::Node::new(
                        1,
                        "field notes",
                        &long,
                        "personal/birds",
                        node::Class::Memory,
                        "agent:test",
                        now,
                    );
                    whole.id = 1;
                    let _ = s3.put_node(&whole);
                    let _ = s3.commit();
                    let wt = index::Weights {
                        truncate_tokens: 128,
                        ..index::Weights::default()
                    };
                    let idx_t = index::Index::build_with(&s3, wt).expect("index");
                    check!(
                        "control store holds the document as ONE unchunked unit",
                        idx_t.n_chunk_rows() == 0 && idx_t.n_units() == 1
                    );
                    !idx_t.query("peregrine escarpment", 5, wt).is_empty()
                }
                Err(e) => {
                    println!("  FAIL  open control store: {e}");
                    fail += 1;
                    true
                }
            };
            let _ = std::fs::remove_dir_all(&tmp3);
            check!(
                "NEGTEST: unchunked + truncate_tokens=128, the same term is UNREACHABLE",
                !unchunked_finds
            );

            // THE ORDER GATE. dedup-to-parents must run AFTER ranking. Both
            // paths are asked for the same slate; if a future edit collapses
            // before ranking, these stop agreeing.
            let ranked: Vec<(u64, u64)> = idx
                .query("peregrine falcon escarpment", 50, w)
                .into_iter()
                .map(|(row, _)| {
                    (
                        row,
                        s.get_node(row)
                            .ok()
                            .flatten()
                            .map(|n| n.return_id())
                            .unwrap_or(row),
                    )
                })
                .collect();
            check!(
                "query_parents agrees with chunk::dedup_to_parents on the same ranked slate",
                chunk::dedup_to_parents(&ranked).first().copied()
                    == parents.first().map(|(id, _)| *id)
            );
        }
    }
    let _ = std::fs::remove_dir_all(&tmp2);

    // [S5] IN RUST, and it used to be a python3 heredoc inside the invariant check. A grading path
    // that needs an interpreter is a grading path that dies when the interpreter does -- which is
    // exactly how Anthropy went nine weeks dead after the gutted-numpy crash, unnoticed.
    // The check now runs this instead.
    // -----------------------------------------------------------------------
    println!("\n[N6] the SRS -- read-time decay, and the pin that keeps it honest");
    {
        let p = srs::Params::default();
        let t0 = 1_757_000_000i64;
        let day = 86_400i64;

        // THE PIN. prior_strength = 0 must multiply EVERY score by exactly 1.0,
        // including for a node with a long and glowing retrieval history. This
        // is the AaakLayer::identity pattern: a component that ships off must
        // prove it is off, not be documented as off.
        let m = srs::Memory::first(srs::Grade::Easy, t0, &p);
        check!(
            "prior_strength=0 is EXACTLY the identity (1.0), history or not",
            p.prior(Some(&m), t0 + 400 * day) == 1.0 && p.prior(None, t0) == 1.0
        );

        // THE DEFECT NOT CARRIED ACROSS. Decay must be a function of ELAPSED
        // TIME evaluated at read, never of a count of scheduler firings
        // (importance-decay.sh:57). The executable form of that claim: the same
        // memory state, read at two different times, gives two different
        // retrievabilities -- with nothing written in between.
        let r1 = m.retrievability(t0 + day);
        let r30 = m.retrievability(t0 + 30 * day);
        println!("        R at +1d {r1:.4}   R at +30d {r30:.4}   (same state, nothing written)");
        check!(
            "retrievability decays with ELAPSED TIME, read-side, no job to misfire",
            r30 < r1
        );
        check!(
            "retrievability is 1.0 at zero elapsed time",
            (m.retrievability(t0) - 1.0).abs() < 1e-9
        );
        check!("retrievability never leaves (0,1]", r30 > 0.0 && r30 <= 1.0);

        // Stability must grow on success and never grow on a lapse.
        let up = m.review(srs::Grade::Good, t0 + 10 * day, &p);
        let down = m.review(srs::Grade::Forgot, t0 + 10 * day, &p);
        println!(
            "        S {:.3} -> good {:.3} / lapse {:.3}",
            m.stability, up.stability, down.stability
        );
        check!(
            "a successful retrieval raises stability",
            up.stability > m.stability
        );
        check!(
            "a lapse never raises stability",
            down.stability <= m.stability
        );
        check!("a lapse is counted", down.lapses == m.lapses + 1);

        // The grade bridge -- the one piece with no counterpart in FSRS.
        use srs::Grade::*;
        check!(
            "rank 1 of 6 grades Easy",
            srs::Grade::from_outcome(Some(1), 6) == Easy
        );
        check!(
            "rank 2 of 6 grades Good",
            srs::Grade::from_outcome(Some(2), 6) == Good
        );
        check!(
            "rank 5 of 6 grades Hard (a delivered gold one notch from a miss)",
            srs::Grade::from_outcome(Some(5), 6) == Hard
        );
        check!(
            "rank 9 of 6 grades Forgot (past the cut IS a lapse)",
            srs::Grade::from_outcome(Some(9), 6) == Forgot
        );
        check!(
            "never retrieved grades Forgot",
            srs::Grade::from_outcome(None, 6) == Forgot
        );

        // NEGTEST for the log-loss: a model told the truth must beat a model
        // told the opposite. A loss function that does not order those is not
        // measuring anything.
        let ev_good: Vec<srs::Event> = (0..3)
            .map(|i| srs::Event {
                node_id: 1,
                at: t0 + i * day,
                grade: Good,
                recalled: true,
            })
            .collect();
        let ev_bad: Vec<srs::Event> = (0..3)
            .map(|i| srs::Event {
                node_id: 1,
                at: t0 + i * day,
                grade: Good,
                recalled: false,
            })
            .collect();
        check!(
            "log-loss ranks a well-predicted history below a contradicted one (negtest)",
            srs::log_loss(&ev_good, &p) < srs::log_loss(&ev_bad, &p)
        );
    }

    // -----------------------------------------------------------------------
    // [CLS] COMPLEMENTARY LEARNING SYSTEMS -- the fast/slow split, forgetting
    // as reduced accessibility, and retrieval practice, over ONE shared state.
    //
    // the internal human-memory architecture note. The claims under test are the
    // ones that make this safe to ship enabled: every accessibility drop keeps
    // the content, keeps the state, and has an exact inverse.
    // -----------------------------------------------------------------------
    println!("\n[CLS] two stores, two strengths, and an inverse for every drop");
    {
        use node::{Class, MemType, Reach, ReachReason};
        let p = srs::Params::default();
        let t0 = 1_757_000_000i64;
        let day = 86_400i64;

        // --- the label is a TABLE, read from the writer, never inferred ---
        check!(
            "writer's `type` parses to the fast store",
            MemType::parse("episodic") == MemType::Episodic
        );
        check!(
            "and to the slow store",
            MemType::parse("rule") == MemType::Rule && MemType::Rule.is_slow()
        );
        check!(
            "an UNRECOGNISED type is Unknown, NOT guessed as episodic",
            MemType::parse("thing-a-future-writer-invents") == MemType::Unknown
        );
        check!(
            "Unknown is in NEITHER store, so nothing may consolidate or demote it",
            !MemType::Unknown.is_fast() && !MemType::Unknown.is_slow()
        );

        // --- TWO STRENGTHS. Bjork's distinction, and FSRS alone does not have it.
        // An arbitrary grade sequence WITH lapses: retrieval strength may fall,
        // storage strength may not. This is the floor under forgetting.
        let mut m = srs::Memory::first(srs::Grade::Good, t0, &p);
        let mut peak_ok = true;
        let mut ever_fell = false;
        let seq = [
            srs::Grade::Easy,
            srs::Grade::Forgot,
            srs::Grade::Hard,
            srs::Grade::Forgot,
            srs::Grade::Good,
            srs::Grade::Forgot,
            srs::Grade::Forgot,
            srs::Grade::Easy,
        ];
        for (i, g) in seq.iter().enumerate() {
            let before = m.storage_strength();
            let next = m.review(*g, t0 + (i as i64 + 1) * day, &p);
            if next.storage_strength() < before - 1e-9 {
                peak_ok = false;
            }
            if next.stability < m.stability {
                ever_fell = true;
            }
            m = next;
        }
        println!(
            "        after 4 lapses: S {:.3}  storage {:.3}  R(+365d) {:.4}  recoverable_to {:.4}",
            m.stability,
            m.storage_strength(),
            m.retrieval_strength(t0 + 400 * day),
            m.recoverable_to(t0 + 400 * day)
        );
        check!(
            "FSRS stability DOES fall on a lapse (so it is not storage strength)",
            ever_fell
        );
        check!(
            "STORAGE STRENGTH never falls, across lapses (Bjork; monotone by construction)",
            peak_ok
        );
        check!(
            "a long-inaccessible trace is still RECOVERABLE above its current accessibility",
            m.recoverable_to(t0 + 400 * day) >= m.retrieval_strength(t0 + 400 * day)
        );

        // --- RETRIEVAL PRACTICE, and the entrenchment bound stated as a number.
        // The second retrieval of an already-accessible node must buy less than
        // the first. If it does not, the loop is a rich-get-richer ratchet.
        let a0 = srs::Memory::first(srs::Grade::Good, t0, &p);
        let a1 = a0.review(srs::Grade::Good, t0 + day, &p); // R still high
        let a2 = a1.review(srs::Grade::Good, t0 + 2 * day, &p); // R still high
        let g1 = a1.stability / a0.stability;
        let g2 = a2.stability / a1.stability;
        println!("        entrenchment: gain1 x{g1:.4}  gain2 x{g2:.4} (saturates as R->1)");
        check!(
            "repeated retrieval at high accessibility SATURATES, it does not compound",
            g2 < g1
        );
        check!(
            "a never-retrieved node is NEUTRAL in the prior, never penalised",
            p.prior(None, t0) == 1.0
        );

        // --- FORGETTING. Four refusals, then the round trip.
        let mut never = node::Node::new(1, "t", "body", "meta/x", Class::Memory, "agent:test", t0);
        never.mem_type = MemType::Episodic;
        check!(
            "a node with NO retrieval evidence is NEVER demoted (no demoting on ignorance)",
            !never.demote_low_signal(t0 + 10_000 * day, 0.9) && never.reach == Reach::Ambient
        );

        let mut rule = node::Node::new(2, "t", "body", "meta/x", Class::Memory, "agent:test", t0);
        rule.mem_type = MemType::Rule;
        rule.record_retrieval(None, 6, t0, &p);
        check!(
            "a SLOW-store row is never aged out, whatever its accessibility",
            !rule.demote_low_signal(t0 + 10_000 * day, 0.9) && rule.reach == Reach::Ambient
        );

        let mut kid = node::Node::new(3, "t", "body", "meta/x", Class::Memory, "agent:test", t0);
        kid.mem_type = MemType::Episodic;
        kid.parent = Some(1);
        kid.record_retrieval(None, 6, t0, &p);
        check!(
            "a CHUNK is never demoted out from under its parent",
            !kid.demote_low_signal(t0 + 10_000 * day, 0.9)
        );

        let mut ep = node::Node::new(
            4,
            "field notes",
            "the verbatim body",
            "meta/x",
            Class::Memory,
            "agent:test",
            t0,
        );
        ep.mem_type = MemType::Episodic;
        // An OPERATOR decision in force before the demotion -- the inverse must
        // restore THIS, not the class default.
        ep.reach = Reach::Ambient;
        ep.reach_reason = ReachReason::OperatorWithheld;
        ep.record_retrieval(Some(1), 6, t0, &p);
        let content_before = ep.content.clone();
        let hash_before = ep.content_hash;
        let state_before = format!("{:?}", ep.state);
        let mem_before = ep.memory;

        let acc = ep.accessibility(t0 + 3650 * day).unwrap_or(1.0);
        let dropped = ep.demote_low_signal(t0 + 3650 * day, 0.5);
        println!("        episode at +10y: accessibility {acc:.4} -> demoted {dropped}");
        check!(
            "an inaccessible EPISODE is demoted",
            dropped && ep.reach == Reach::OnDemand
        );
        check!(
            "with the reason recorded as low signal",
            ep.reach_reason == ReachReason::LowSignal
        );
        check!(
            "FORGETTING NEVER TOUCHES CONTENT -- bytes and hash identical",
            ep.content == content_before && ep.content_hash == hash_before
        );
        check!(
            "FORGETTING NEVER TOUCHES STATE -- no valid_to, no invalidate_reason \
             (this is the 305,856-node signature)",
            ep.valid_to.is_none()
                && ep.invalidate_reason.is_none()
                && format!("{:?}", ep.state) == state_before
        );
        check!(
            "FORGETTING NEVER TOUCHES THE MEMORY STATE either",
            ep.memory == mem_before
        );
        check!(
            "a demoted node still SAYS WHY, in one query",
            ep.why_not_retrievable().map(|(_, r, _)| r) == Some(ReachReason::LowSignal)
        );
        check!(
            "and it is on-demand, not withheld -- still addressable",
            ep.reach != Reach::Withheld
        );

        let back = ep.reinstate(t0 + 3651 * day);
        check!(
            "THE STATED INVERSE restores the EXACT prior reach, not the class default",
            back && ep.reach == Reach::Ambient && ep.reach_reason == ReachReason::OperatorWithheld
        );
        check!(
            "and the round trip left the content byte-identical",
            ep.content == content_before
        );
        check!(
            "reinstating twice is a no-op, not a corruption",
            !ep.reinstate(t0)
        );

        // --- CONSOLIDATION. What the slow store does to the episode, and it is
        // not deletion. Same one-field mechanism, therefore the same inverse.
        let mut src = node::Node::new(
            5,
            "session",
            "what actually happened, verbatim",
            "meta/x",
            Class::Memory,
            "agent:test",
            t0,
        );
        src.mem_type = MemType::Episodic;
        let mut gist = node::Node::new(
            6,
            "gist",
            "the abstraction",
            "meta/x",
            Class::Derived,
            "agent:consolidator",
            t0,
        );
        gist.mem_type = MemType::Semantic;
        gist.derived_from = vec![5, 7, 8];
        let verbatim_before = src.content.clone();
        check!(
            "an episode consolidates into a gist",
            src.consolidate_into(gist.id, t0)
        );
        check!(
            "THE VERBATIM SURVIVES CONSOLIDATION -- content untouched, state live",
            src.content == verbatim_before && src.valid_to.is_none() && src.is_live()
        );
        check!(
            "the episode is on-demand, NOT deleted and NOT superseded",
            src.reach == Reach::OnDemand && src.superseded_by.is_none()
        );
        check!(
            "consolidation is walkable BOTH directions",
            src.consolidated_into == Some(gist.id) && gist.derived_from.contains(&src.id)
        );
        check!(
            "a gist abstracts across MANY episodes (derived_from is a vector, not a scalar)",
            gist.derived_from.len() == 3
        );
        check!(
            "and consolidation has the same inverse as forgetting",
            src.reinstate(t0) && src.reach == Reach::Ambient
        );
        let mut slow = node::Node::new(9, "r", "a rule", "meta/x", Class::Memory, "agent:test", t0);
        slow.mem_type = MemType::Rule;
        check!(
            "NEGTEST: a slow-store row REFUSES to be consolidated (no abstracting an abstraction)",
            !slow.consolidate_into(6, t0)
        );

        // --- the old on-disk scalar form still reads. "Delete nothing" includes
        // "do not strand the rows you already wrote".
        let old = r#"{"id":1,"content":"c","title":"t","content_hash":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"namespace":"n","class":"memory","state":{"state":"live"},"reach":"ambient","reach_reason":"class-default","importance":0.5,"actor":"a","created_at":0,"valid_from":0,"valid_to":null,"invalidate_reason":null,"superseded_by":null,"derived_from":42,"representation":null,"descriptor":null,"topo_class":null}"#;
        match serde_json::from_str::<node::Node>(old) {
            Ok(n) => {
                check!(
                    "a row written with the SCALAR derived_from still deserialises, widened",
                    n.derived_from == vec![42]
                );
                check!(
                    "and a pre-split row is Unknown, not silently episodic",
                    n.mem_type == MemType::Unknown
                );
                check!("and has no invented memory state", n.memory.is_none());
            }
            Err(e) => {
                println!("  FAIL  legacy node row failed to deserialise: {e}");
                fail += 1;
            }
        }

        // --- THE CENSUS ASSERTION. Every demotion reversible; none invalidated.
        let tmpc = std::env::temp_dir().join(format!("augmem-cls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmpc);
        if let Ok(mut sc) = store::Store::open(&tmpc, 1) {
            let mut n1 = node::Node::new(
                1,
                "a",
                "episode body",
                "meta/x",
                Class::Memory,
                "agent:test",
                t0,
            );
            n1.mem_type = MemType::Episodic;
            n1.record_retrieval(Some(6), 6, t0, &p);
            n1.demote_low_signal(t0 + 3650 * day, 0.5);
            let mut n2 = node::Node::new(
                2,
                "b",
                "a settled rule",
                "meta/x",
                Class::Memory,
                "agent:test",
                t0,
            );
            n2.mem_type = MemType::Rule;
            let mut n3 = node::Node::new(
                3,
                "c",
                "unclassified",
                "meta/x",
                Class::Memory,
                "agent:test",
                t0,
            );
            n3.mem_type = MemType::Unknown;
            let _ = sc.put_node(&n1);
            let _ = sc.put_node(&n2);
            let _ = sc.put_node(&n3);
            let _ = sc.commit();
            let cc = sc.census().expect("census");
            println!(
                "        census: fast {} slow {} unclassified {} | ambient fast {} slow {} | demoted {} reversible {}",
                cc.fast_store, cc.slow_store, cc.unclassified_store,
                cc.ambient_fast, cc.ambient_slow, cc.demoted_low_signal, cc.reversibly_demoted
            );
            check!(
                "census splits the two stores",
                cc.fast_store == 1 && cc.slow_store == 1
            );
            check!(
                "and counts unclassified separately from both",
                cc.unclassified_store == 1
            );
            check!(
                "the demoted episode left the ambient lane; the rule did not",
                cc.ambient_fast == 0 && cc.ambient_slow == 1
            );
            check!(
                "only rows with retrieval evidence carry memory state",
                cc.with_memory_state == 1
            );
            check!(
                "EVERY accessibility drop is reversible (reach_prior present on all of them)",
                cc.reversibly_demoted == cc.demoted_low_signal + cc.consolidated
            );
            check!(
                "MUST BE ZERO: a demotion that also invalidated the row",
                cc.demoted_and_invalidated == 0
            );

            // NEGTEST. A check you cannot make fail is decoration, and this
            // particular check going green while blind would be the exact
            // failure it exists to catch. So plant the forbidden state by hand
            // -- a row demoted for low signal AND stamped valid_to, which is
            // the 305,856-node signature -- and require the census to SEE it.
            let mut sabotage = node::Node::new(
                4,
                "d",
                "demoted and invalidated",
                "meta/x",
                Class::Memory,
                "agent:test",
                t0,
            );
            sabotage.mem_type = MemType::Episodic;
            sabotage.reach = Reach::OnDemand;
            sabotage.reach_reason = ReachReason::LowSignal;
            sabotage.valid_to = Some(t0 + day);
            let _ = sc.put_node(&sabotage);
            let _ = sc.commit();
            let cbad = sc.census().expect("census");
            check!(
                "NEGTEST: the irreversibility check CAN fail -- a planted \
                 demoted+invalidated row is counted, not silently skipped",
                cbad.demoted_and_invalidated == 1
            );

            // AND THE INVERSE, EXECUTED AND READ BACK OUT OF THE STORE --
            // not asserted from the in-memory value, and not trusted from a
            // ROLLBACK: line in a header; this is the receipt for why:
            // 44 nodes went through a one-way door whose documented inverse had
            // never once been run.
            let round_trip = match sc.get_node(1) {
                Ok(Some(mut fetched)) => {
                    let before_content = fetched.content.clone();
                    let was = fetched.reach;
                    let undone = fetched.reinstate(t0 + 2 * day);
                    let _ = sc.put_node(&fetched);
                    let _ = sc.commit();
                    match sc.get_node(1) {
                        Ok(Some(after)) => {
                            println!(
                                "        inverse on stored row 1: reach {:?} -> {:?}, content {} bytes, valid_to {:?}",
                                was, after.reach, after.content.len(), after.valid_to
                            );
                            undone
                                && after.reach == Reach::Ambient
                                && after.reach_reason == ReachReason::ClassDefault
                                && after.content == before_content
                                && after.valid_to.is_none()
                                && after.reach_prior.is_none()
                        }
                        _ => false,
                    }
                }
                _ => false,
            };
            check!(
                "THE INVERSE IS EXECUTED AND READ BACK FROM THE STORE, not asserted",
                round_trip
            );
        } else {
            println!("  FAIL  open CLS census store");
            fail += 1;
        }
        let _ = std::fs::remove_dir_all(&tmpc);
    }

    println!("\n[S5] the store refuses an on-disk format it does not understand");
    let s5 = std::env::temp_dir().join(format!("augmem-s5-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&s5);
    let made = store::Store::open(&s5, 1).is_ok();
    check!("a fresh store opens and stamps its header", made);
    let mdb = s5.join("store.mdbx");
    let mut corrupted = false;
    if let Ok(mut bytes) = std::fs::read(&mdb) {
        if let Some(first) = bytes.first_mut() {
            *first ^= 0xff; // native page magic/CRC, not the retired LMDB meta header
            corrupted = std::fs::write(&mdb, &bytes).is_ok();
        }
    }
    check!(
        "the header magic can be located and corrupted (fixture works)",
        corrupted
    );
    match store::Store::open(&s5, 1) {
        Err(store::StoreError::NotOurStore) => {
            println!("  PASS  a store whose header is not ours is REFUSED, with a reason");
            pass += 1;
        }
        Err(e) => {
            println!("  PASS  refused ({e})");
            pass += 1;
        }
        Ok(_) => {
            println!(
                "  FAIL  the engine ACCEPTED a foreign store -- S5 says refuse, not best-effort"
            );
            fail += 1;
        }
    }
    let _ = std::fs::remove_dir_all(&s5);

    println!("\n{pass} passed, {fail} failed");
    if fail > 0 {
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// W3-P6 `augmem ship ...` (see ship.rs for the design).
// ---------------------------------------------------------------------------

fn ship_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn ship_usage() -> ! {
    eprintln!(
        "usage: augmem ship <subcommand> --store DIR ...\n\
         \x20 primary side (read-only, no writer lock):\n\
         \x20   produce --since LINEAGE.OFF.SEQ [--max-bytes N] [--out F]   sealed commits since the cursor -> frame on stdout\n\
         \x20   head                                                       newest sealed commit of the file (token)\n\
         \x20 replica side (single writer: engine stopped, else use the wire routes):\n\
         \x20   seed [--force]                 anchor a BYTE COPY of the primary at its own last commit\n\
         \x20   apply [--in F] [--ops-per-commit N]   apply a frame (stdin)\n\
         \x20   local-save --namespace NS --content C [--title T] [--actor A]\n\
         \x20   local-ack                      JSONL acks on stdin\n\
         \x20 either side (read-only):\n\
         \x20   cursor | parity [--out F] | local-export\n\
         \x20 primary COPY only (offline): propose   JSONL local items on stdin -> JSONL acks\n\
         \x20 TEST ONLY: synth-commit --nodes N [--touch ID] [--del ID] [--tag T]"
    );
    std::process::exit(2)
}

fn ship_cli(args: &[String]) {
    // The CLI opens 20 GB stores: never materialise the whole nodes table.
    if std::env::var("ENGRAM_STREAM").is_err() {
        std::env::set_var("ENGRAM_STREAM", "1");
    }
    let sub = args.get(1).map(String::as_str).unwrap_or("");
    let Some(store_dir) = arg_value(args, "--store").map(PathBuf::from) else {
        ship_usage()
    };
    let file = store_dir.join("store.mdbx");
    let die = |e: &dyn std::fmt::Display| -> ! {
        eprintln!("ship {sub}: {e}");
        std::process::exit(1)
    };
    let ro = || store::Store::open_native_readonly_file(&file).unwrap_or_else(|e| die(&e));
    let rw = || store::Store::open_native(&store_dir).unwrap_or_else(|e| die(&e));
    let size = |f: &str, d: usize| -> usize {
        arg_value(args, f)
            .map(|v| {
                let v = v.trim().to_ascii_uppercase();
                let (n, m) = match v.chars().last() {
                    Some('K') => (&v[..v.len() - 1], 1 << 10),
                    Some('M') => (&v[..v.len() - 1], 1 << 20),
                    Some('G') => (&v[..v.len() - 1], 1 << 30),
                    _ => (&v[..], 1),
                };
                n.parse::<usize>()
                    .unwrap_or_else(|_| die(&format!("bad {f}")))
                    * m
            })
            .unwrap_or(d)
    };
    let stdin_all = || {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut b).unwrap_or_else(|e| die(&e));
        b
    };
    let print = |v: serde_json::Value| println!("{}", serde_json::to_string_pretty(&v).unwrap());
    match sub {
        "produce" => {
            let since = arg_value(args, "--since").unwrap_or_else(|| ship_usage());
            let (l, o, sq) = ship::parse_token(&since).unwrap_or_else(|e| die(&e));
            let t0 = std::time::Instant::now();
            let b = ship::produce(&file, &l, o, sq, size("--max-bytes", 64 << 20), ship_now())
                .unwrap_or_else(|e| die(&e));
            let bytes = ship::encode(&b);
            eprintln!(
                "{}",
                serde_json::json!({"header": b.header, "frame_bytes": bytes.len(), "elapsed_ms": t0.elapsed().as_millis()})
            );
            match arg_value(args, "--out") {
                Some(out) => {
                    cli_write_regular_nofollow(Path::new(&out), &bytes).unwrap_or_else(|e| die(&e))
                }
                None => std::io::Write::write_all(&mut std::io::stdout().lock(), &bytes)
                    .unwrap_or_else(|e| die(&e)),
            }
        }
        "head" => {
            let (l, o, sq, end) = ship::file_head(&file).unwrap_or_else(|e| die(&e));
            print(
                serde_json::json!({"token": format!("{l}.{o}.{sq}"), "lineage": l, "anchor_off": o, "anchor_seq": sq, "valid_end": end}),
            );
        }
        "seed" => {
            let mut st = rw();
            let r = ship::seed(&mut st, ship_now(), args.iter().any(|a| a == "--force"))
                .unwrap_or_else(|e| die(&e));
            print(
                serde_json::json!({"seeded": true, "since": r.cursor.token(), "cursor": r.cursor, "replaced": r.replaced}),
            );
        }
        "cursor" => {
            let st = ro();
            let c = ship::load_cursor(&st).unwrap_or_else(|e| die(&e));
            print(
                serde_json::json!({"since": c.as_ref().map(|c| c.token()), "cursor": c, "change_stamp": st.change_stamp().ok()}),
            );
        }
        "apply" => {
            let bytes = match arg_value(args, "--in") {
                Some(f) => {
                    cli_read_regular_bytes_nofollow(Path::new(&f)).unwrap_or_else(|e| die(&e))
                }
                None => stdin_all(),
            };
            let batch = ship::decode(&bytes).unwrap_or_else(|e| die(&e));
            let mut st = rw();
            let opts = ship::ApplyOpts {
                ops_per_commit: size("--ops-per-commit", 20_000),
                abort_after_commits: arg_value(args, "--test-abort-after-commits")
                    .and_then(|v| v.parse().ok()),
            };
            let rep = ship::apply(&mut st, &batch, opts, ship_now()).unwrap_or_else(|e| die(&e));
            print(serde_json::json!({"applied": true, "report": rep, "header": batch.header}));
        }
        "parity" => {
            let st = ro();
            let p = ship::parity(&st).unwrap_or_else(|e| die(&e));
            let text = serde_json::to_string_pretty(&p).unwrap();
            if let Some(out) = arg_value(args, "--out") {
                cli_write_regular_nofollow(Path::new(&out), text.as_bytes())
                    .unwrap_or_else(|e| die(&e));
            }
            println!("{text}");
        }
        "local-save" => {
            let ns = arg_value(args, "--namespace").unwrap_or_else(|| ship_usage());
            let content = arg_value(args, "--content").unwrap_or_else(|| ship_usage());
            let title = arg_value(args, "--title").unwrap_or_else(|| {
                content
                    .lines()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take(60)
                    .collect()
            });
            let actor =
                arg_value(args, "--actor").unwrap_or_else(|| format!("replica:{}", ship::origin()));
            let mut st = rw();
            let id = ship::save_local(&mut st, &ns, &title, &content, &actor, ship_now())
                .unwrap_or_else(|e| die(&e));
            print(
                serde_json::json!({"saved": true, "id": id, "namespace": ship::local_namespace(&ns)}),
            );
        }
        "local-export" => {
            let st = ro();
            for it in ship::local_pending(&st).unwrap_or_else(|e| die(&e)) {
                println!("{}", serde_json::to_string(&it).unwrap());
            }
        }
        "local-ack" => {
            let text = String::from_utf8(stdin_all()).unwrap_or_else(|e| die(&e));
            let acks: Vec<ship::Ack> = text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).unwrap_or_else(|e| die(&e)))
                .collect();
            let mut st = rw();
            let n = ship::local_ack(&mut st, &acks).unwrap_or_else(|e| die(&e));
            print(serde_json::json!({"acked": n}));
        }
        "propose" => {
            let text = String::from_utf8(stdin_all()).unwrap_or_else(|e| die(&e));
            let items: Vec<ship::LocalItem> = text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| serde_json::from_str(l).unwrap_or_else(|e| die(&e)))
                .collect();
            let st = Arc::new(Mutex::new(rw()));
            for a in ship::propose_items(&st, &items, ship_now()) {
                println!("{}", serde_json::to_string(&a).unwrap());
            }
        }
        "synth-commit" => {
            // TEST ONLY: one primary-shaped commit on a store COPY (appends,
            // optional overwrite of --touch, optional delete of --del).
            let n: u64 = arg_value(args, "--nodes")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            let tag = arg_value(args, "--tag").unwrap_or_else(|| "synth".into());
            let mut st = rw();
            let now = ship_now();
            let first = st.alloc_ids(n);
            for i in 0..n {
                let id = first + i;
                let node = node::Node::new(
                    id,
                    format!("w3-p6 {tag} {id}"),
                    format!("W3-P6 replication drill row {id} ({tag}); shipped primary -> replica as a sealed commit."),
                    "project/augmem/w3-p6/ship-drill",
                    node::Class::Memory,
                    "agent:w3-p6-test",
                    now,
                );
                st.put_node(&node).unwrap_or_else(|e| die(&e));
            }
            if let Some(t) = arg_value(args, "--touch").and_then(|v| v.parse::<u64>().ok()) {
                if let Some(mut x) = st.get_node(t).unwrap_or_else(|e| die(&e)) {
                    x.importance = (x.importance + 0.01).min(1.0);
                    st.put_node(&x).unwrap_or_else(|e| die(&e));
                }
            }
            let deleted = arg_value(args, "--del")
                .and_then(|v| v.parse::<u64>().ok())
                .map(|d| st.delete_node(d).unwrap_or_else(|e| die(&e)));
            st.commit_delta(50_000).unwrap_or_else(|e| die(&e));
            let ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis();
            print(
                serde_json::json!({"committed": true, "first_id": first, "nodes": n, "deleted": deleted,
                                      "change_stamp": st.change_stamp().ok(), "committed_at_ms": ms}),
            );
        }
        _ => ship_usage(),
    }
}

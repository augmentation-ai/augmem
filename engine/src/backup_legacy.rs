//! Lab-only consistent LMDB backups. Never copy an active data.mdb with fs::copy.
//! Native LMDB copy owns the snapshot transaction. External writers may commit
//! during copying; this is a consistent committed snapshot, not a promised timestamp.
use crate::node::Node;
use crate::store::{FORMAT_VERSION, MAGIC};
use heed::{types::Bytes, CompactionOption, Database, Env, EnvFlags, EnvOpenOptions};
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

type Result<T> = std::result::Result<T, String>;
const LAB_ROOT: &str = "/var/lib/augmem/lab";
pub const INCOMPLETE: &str = ".backup-incomplete";

#[derive(Serialize)]
pub struct BackupReceipt {
    pub status: &'static str,
    pub format_version: u32,
    pub source: String,
    pub destination: String,
    pub nodes: u64,
    pub relations: u64,
    pub meta_entries: u64,
    pub data_bytes: u64,
    pub data_blake3: String,
    pub snapshot_semantics: &'static str,
}

fn safe_lab_path(path: &Path, existing: bool) -> Result<PathBuf> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("an absolute lab path without traversal is required".into());
    }
    let root = Path::new(LAB_ROOT)
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let mut prefix = PathBuf::new();
    for part in path.components() {
        prefix.push(part.as_os_str());
        match fs::symlink_metadata(&prefix) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err("symlink paths are refused".into())
            }
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        }
    }
    let resolved = if existing {
        path.canonicalize().map_err(|e| e.to_string())?
    } else {
        let parent = path.parent().ok_or("missing destination parent")?;
        parent
            .canonicalize()
            .map_err(|e| e.to_string())?
            .join(path.file_name().ok_or("missing destination name")?)
    };
    if resolved == root || !resolved.starts_with(&root) {
        return Err("backup paths must be strictly inside the lab".into());
    }
    Ok(resolved)
}

fn open_readonly(path: &Path) -> Result<Env> {
    let data = fs::symlink_metadata(path.join("data.mdb")).map_err(|e| e.to_string())?;
    if !data.is_file() || data.file_type().is_symlink() {
        return Err("data.mdb must be a regular non-symlink file".into());
    }
    // LMDB needs its normal lock file even for read-only readers. The data
    // pages are opened read-only; NO_LOCK is intentionally not used.
    unsafe {
        EnvOpenOptions::new()
            .max_dbs(32)
            .flags(EnvFlags::READ_ONLY)
            .open(path)
    }
    .map_err(|e| e.to_string())
}

fn validate(env: &Env) -> Result<(u64, u64, u64)> {
    let txn = env.read_txn().map_err(|e| e.to_string())?;
    let meta: Database<Bytes, Bytes> = env
        .open_database(&txn, Some("meta"))
        .map_err(|e| e.to_string())?
        .ok_or("missing meta table")?;
    let header = meta
        .get(&txn, b"header")
        .map_err(|e| e.to_string())?
        .ok_or("missing header")?;
    if header.len() != 20
        || &header[..16] != MAGIC
        || header[16..20] != FORMAT_VERSION.to_le_bytes()
    {
        return Err("unrecognized store format".into());
    }
    let nodes: Database<Bytes, Bytes> = env
        .open_database(&txn, Some("nodes"))
        .map_err(|e| e.to_string())?
        .ok_or("missing nodes table")?;
    let relations: Database<Bytes, Bytes> = env
        .open_database(&txn, Some("relations"))
        .map_err(|e| e.to_string())?
        .ok_or("missing relations table")?;
    for item in nodes.iter(&txn).map_err(|e| e.to_string())? {
        let (key, value) = item.map_err(|e| e.to_string())?;
        let node: Node = serde_json::from_slice(value).map_err(|e| e.to_string())?;
        if key != node.id.to_be_bytes() {
            return Err("node key/record id mismatch".into());
        }
    }
    Ok((
        nodes.len(&txn).map_err(|e| e.to_string())?,
        relations.len(&txn).map_err(|e| e.to_string())?,
        meta.len(&txn).map_err(|e| e.to_string())?,
    ))
}

pub fn backup_lab(source: &Path, destination: &Path) -> Result<BackupReceipt> {
    let source = safe_lab_path(source, true)?;
    let destination = safe_lab_path(destination, false)?;
    if destination.starts_with(&source) || source.starts_with(&destination) {
        return Err("source and destination must not overlap".into());
    }
    if source.join(INCOMPLETE).exists() {
        return Err("source backup is incomplete".into());
    }
    let env = open_readonly(&source)?;
    validate(&env)?;
    // Exclusive directory creation prevents accidental overwrite. Failed
    // attempts remain marked and retained for diagnosis, not quietly removed.
    fs::create_dir(&destination).map_err(|e| e.to_string())?;
    let mut marker = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination.join(INCOMPLETE))
        .map_err(|e| e.to_string())?;
    marker
        .write_all(b"UNVERIFIED BACKUP\n")
        .map_err(|e| e.to_string())?;
    marker.sync_all().map_err(|e| e.to_string())?;
    let data_path = destination.join("data.mdb");
    let mut output = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .open(&data_path)
        .map_err(|e| e.to_string())?;
    env.copy_to_file(&mut output, CompactionOption::Enabled)
        .map_err(|e| e.to_string())?;
    output.sync_all().map_err(|e| e.to_string())?;
    drop(output);
    drop(env);
    let restored = open_readonly(&destination)?;
    let (nodes, relations, meta_entries) = validate(&restored)?;
    drop(restored);
    let mut file = File::open(&data_path).map_err(|e| e.to_string())?;
    let mut hash = blake3::Hasher::new();
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        let n = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    let receipt = BackupReceipt {
        status: "verified", format_version: FORMAT_VERSION,
        source: source.display().to_string(), destination: destination.display().to_string(),
        nodes, relations, meta_entries,
        data_bytes: file.metadata().map_err(|e| e.to_string())?.len(),
        data_blake3: hash.finalize().to_hex().to_string(),
        snapshot_semantics: "LMDB committed snapshot; all named tables copied; not power-loss or concurrent-writer acceptance proof",
    };
    let mut manifest = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination.join("backup-receipt.json"))
        .map_err(|e| e.to_string())?;
    serde_json::to_writer_pretty(&mut manifest, &receipt).map_err(|e| e.to_string())?;
    manifest.write_all(b"\n").map_err(|e| e.to_string())?;
    manifest.sync_all().map_err(|e| e.to_string())?;
    File::open(&destination)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    fs::remove_file(destination.join(INCOMPLETE)).map_err(|e| e.to_string())?;
    File::open(&destination)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    File::open(destination.parent().ok_or("missing parent")?)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(receipt)
}

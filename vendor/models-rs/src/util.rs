//! Shared loader helpers: path resolution, weight-file validation, softmax, hashing.
//! Every seat goes through `check_weights` so a missing/corrupt file is a clean Err, never a panic.
use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Root of the on-disk model library (read-only). Override with MODELS_RS_MODELS for tests.
pub fn models_root() -> PathBuf {
    std::env::var("AUGMEM_MODELS")
        .or_else(|_| std::env::var("MODELS_RS_MODELS"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("models"))
}

/// Crate root (for configs/, oracle/, licences/).
pub fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// open-jev lives in the HF cache snapshot dir.
pub fn jev_dir() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("MODELS_RS_JEV") {
        return Ok(PathBuf::from(p));
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let snaps = PathBuf::from(home)
        .join(".cache/huggingface/hub/models--com-kotobalabs--open-jev-deberta-v3-large/snapshots");
    let mut it =
        std::fs::read_dir(&snaps).with_context(|| format!("open-jev snapshots dir {:?}", snaps))?;
    let e = it
        .next()
        .ok_or_else(|| anyhow!("open-jev snapshot dir empty"))??;
    Ok(e.path())
}

/// Validate a weight file before handing it to a loader: exists, non-empty, and the header
/// of the container format is sane. Returns the file size.
pub fn check_weights(p: &Path) -> Result<u64> {
    let md = std::fs::metadata(p).with_context(|| format!("weight file missing: {:?}", p))?;
    if !md.is_file() {
        bail!("not a regular file: {:?}", p);
    }
    if md.len() < 16 {
        bail!(
            "weight file too small / truncated ({} bytes): {:?}",
            md.len(),
            p
        );
    }
    let mut f = std::fs::File::open(p)?;
    let mut head = [0u8; 8];
    f.read_exact(&mut head)?;
    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
    match ext {
        "safetensors" => {
            let n = u64::from_le_bytes(head);
            if n == 0 || n > 100 * 1024 * 1024 || n + 8 > md.len() {
                bail!(
                    "corrupt safetensors header (len {}, file {}): {:?}",
                    n,
                    md.len(),
                    p
                );
            }
            let mut hb = vec![0u8; n as usize];
            f.read_exact(&mut hb)?;
            serde_json::from_slice::<serde_json::Value>(&hb)
                .with_context(|| format!("corrupt safetensors header JSON: {:?}", p))?;
        }
        "gguf" => {
            if &head[..4] != b"GGUF" {
                bail!("corrupt GGUF magic: {:?}", p);
            }
        }
        "bin" | "pt" => {
            // torch zip checkpoint ("PK") or legacy pickle (0x80)
            if !(head[0] == b'P' && head[1] == b'K') && head[0] != 0x80 {
                bail!("corrupt torch checkpoint magic: {:?}", p);
            }
        }
        _ => {}
    }
    Ok(md.len())
}

pub fn sha256_file(p: &Path) -> Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let digest = h.finalize();
    Ok(digest
        .as_slice()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

pub fn softmax(xs: &[f32]) -> Vec<f32> {
    let m = xs.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
    let es: Vec<f32> = xs.iter().map(|x| (x - m).exp()).collect();
    let s: f32 = es.iter().sum();
    es.iter().map(|e| e / s).collect()
}

pub fn sigmoid(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}

/// Set candle's CPU thread count (rayon global pool). Safe to call once per process.
pub fn set_threads(n: usize) {
    std::env::set_var("RAYON_NUM_THREADS", n.to_string());
}

pub fn max_abs_diff(a: &[f32], b: &[f32]) -> f32 {
    a.iter()
        .zip(b)
        .map(|(x, y)| (x - y).abs())
        .fold(0.0, f32::max)
}

/// Peak/current RSS in MB from /proc/self/status.
pub fn rss_mb() -> (f64, f64) {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let get = |k: &str| {
        s.lines()
            .find(|l| l.starts_with(k))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.0)
            / 1024.0
    };
    (get("VmRSS:"), get("VmHWM:"))
}

// Shared by build.rs (include!) and the crate's tests (include! inside a test module).
// Compile-time fingerprint of everything in THIS crate that can change an encoder output bit:
//   * every src/*.rs (name + bytes, sorted; sub-directories such as src/bin are not model code),
//   * the candle-* / gemm* / rayon* / half / safetensors dependency requirements in Cargo.toml,
//   * the same packages' resolved name+version+checksum from Cargo.lock (this crate's, plus an optional
//     extra lock named by KALM_RECIPE_LOCK so a build can also pin the embedding workspace's resolution).
// It deliberately does NOT see absolute paths, the engine, mtimes, *.bak files or any other file.
use std::path::Path;

fn fp_relevant_pkg(name: &str) -> bool {
    name.starts_with("candle-") || name.starts_with("gemm") || matches!(name, "rayon" | "rayon-core" | "half" | "safetensors")
}

/// Sorted "name version checksum" lines for the relevant packages of one Cargo.lock text.
pub fn lock_pins(lock: &str) -> Vec<String> {
    let mut out = Vec::new();
    for block in lock.split("[[package]]").skip(1) {
        let (mut name, mut version, mut sum) = ("", "", "");
        for line in block.lines() {
            let line = line.trim();
            let val = |k: &str| line.strip_prefix(k).map(|v| v.trim().trim_matches('"'));
            if let Some(v) = val("name =") { name = v; }
            else if let Some(v) = val("version =") { version = v; }
            else if let Some(v) = val("checksum =") { sum = v; }
        }
        if fp_relevant_pkg(name) { out.push(format!("{name} {version} {sum}")); }
    }
    out.sort();
    out
}

/// Hex blake3 of sources + dependency pins. `extra_lock` is an optional second Cargo.lock text.
pub fn source_fingerprint(manifest_dir: &Path, extra_lock: Option<&str>) -> std::io::Result<(String, Vec<String>)> {
    let mut h = blake3::Hasher::new();
    h.update(b"kalm-source-fingerprint-v1\n");
    let mut files: Vec<_> = std::fs::read_dir(manifest_dir.join("src"))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false) && e.path().extension().is_some_and(|x| x == "rs"))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    files.sort();
    for f in &files {
        let bytes = std::fs::read(manifest_dir.join("src").join(f))?;
        h.update(format!("src/{f}:{}\n", bytes.len()).as_bytes());
        h.update(&bytes);
    }
    let toml = std::fs::read_to_string(manifest_dir.join("Cargo.toml"))?;
    let mut reqs: Vec<String> = toml.lines().map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| fp_relevant_pkg(l.split(|c: char| c == ' ' || c == '=').next().unwrap_or(""))).collect();
    reqs.sort();
    for r in &reqs { h.update(format!("req:{r}\n").as_bytes()); }
    let mut pins = std::fs::read_to_string(manifest_dir.join("Cargo.lock")).map(|t| lock_pins(&t)).unwrap_or_default();
    if let Some(t) = extra_lock { pins.extend(lock_pins(t)); pins.sort(); pins.dedup(); }
    for p in &pins { h.update(format!("pin:{p}\n").as_bytes()); }
    Ok((h.finalize().to_hex().to_string(), pins))
}

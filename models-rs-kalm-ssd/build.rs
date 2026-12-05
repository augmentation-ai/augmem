//! Emits KALM_SRC_FINGERPRINT (sources + candle/gemm pins) and KALM_ENCODER_FINGERPRINT (that plus toolchain and
//! codegen inputs) so the SSD encoder-cache recipe can stop hashing the engine executable.
include!("build_fingerprint.rs");

fn main() {
    let dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    for p in [
        "src",
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        "build_fingerprint.rs",
    ] {
        println!("cargo:rerun-if-changed={p}");
    }
    println!("cargo:rerun-if-env-changed=KALM_RECIPE_LOCK");
    println!("cargo:rerun-if-env-changed=RUSTFLAGS");
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    let extra = std::env::var("KALM_RECIPE_LOCK")
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok());
    let (src, pins) = source_fingerprint(&dir, extra.as_deref()).expect("kalm source fingerprint");
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let ver = std::process::Command::new(rustc)
        .arg("-vV")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut h = blake3::Hasher::new();
    h.update(src.as_bytes());
    for k in [
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_CFG_TARGET_FEATURE",
        "CARGO_CFG_TARGET_ARCH",
        "OPT_LEVEL",
        "TARGET",
    ] {
        h.update(format!("{k}={}\n", std::env::var(k).unwrap_or_default()).as_bytes());
    }
    h.update(ver.as_bytes());
    println!("cargo:rustc-env=KALM_SRC_FINGERPRINT={src}");
    println!(
        "cargo:rustc-env=KALM_ENCODER_FINGERPRINT={}",
        h.finalize().to_hex()
    );
    println!("cargo:rustc-env=KALM_LOCK_PINS={}", pins.join(";"));
}

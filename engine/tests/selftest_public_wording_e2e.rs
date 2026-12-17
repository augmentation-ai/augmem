use std::path::{Path, PathBuf};
use std::process::Command;

fn augmem_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_augmem"))
}

#[test]
fn selftest_stdout_and_stderr_emit_zero_forbidden_public_terms() {
    let out = Command::new(augmem_bin())
        .arg("selftest")
        .output()
        .expect("run augmem selftest");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "augmem selftest failed ({:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status
    );
    assert!(
        stdout.contains("augmem selftest"),
        "expected augmem selftest banner in stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("augmem-s5-"),
        "expected augmem-s5- probe path in S5 selftest refusal output:\n{stdout}"
    );
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    let forbidden = [
        concat!("sub", "strate"),
        concat!("zit", "adel"),
        concat!("memory_", "script"),
    ];
    for term in forbidden {
        assert!(
            !combined.contains(term),
            "augmem selftest emitted forbidden public term {term:?}:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    // Also verify `augmem tools list` and `augmem tools describe` emit zero internal terms.
    for sub in ["list", "describe"] {
        let tout = Command::new(augmem_bin())
            .args(["tools", sub])
            .output()
            .expect("run augmem tools");
        assert!(tout.status.success(), "augmem tools {sub} failed");
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&tout.stdout),
            String::from_utf8_lossy(&tout.stderr)
        );
        for term in [
            concat!("sub", "strate"),
            concat!("ve", "rb"),
            concat!("ve", "rbs"),
            concat!("j", "ev"),
            concat!("zita", "del"),
        ] {
            let has_tok = text
                .to_ascii_lowercase()
                .split(|c: char| !c.is_ascii_alphabetic())
                .any(|tok| tok == term);
            assert!(
                !has_tok,
                "augmem tools {sub} emitted forbidden public token {term:?}"
            );
        }
    }
}

fn contains_word_ci(haystack: &str, needle: &str) -> bool {
    let lower = haystack.to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == needle)
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>) {
    if !root.exists() {
        return;
    }
    let mut ents: Vec<PathBuf> = std::fs::read_dir(root)
        .unwrap()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    ents.sort();
    for p in ents {
        if p.is_dir() {
            if p.file_name().and_then(|s| s.to_str()) == Some("__pycache__") {
                continue;
            }
            collect_files(&p, out);
        } else if p.is_file() {
            if matches!(p.extension().and_then(|s| s.to_str()), Some("pyc" | "pyo")) {
                continue;
            }
            out.push(p);
        }
    }
}

#[test]
fn engine_cargo_mcp_and_main_omit_forbidden_public_wording_and_preserve_env_aliases() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().expect("repo root");
    let forbidden_words = [
        concat!("sub", "strate"),
        concat!("ve", "rb"),
        concat!("ve", "rbs"),
        concat!("j", "ev"),
        concat!("zita", "del"),
        concat!("g", "lm"),
        concat!("memory_", "script"),
    ];

    let cargo_toml = std::fs::read_to_string(manifest_dir.join("Cargo.toml")).unwrap();
    assert!(
        cargo_toml.contains("name = \"augmem\""),
        "Cargo.toml package name must be augmem"
    );

    // Explicit allowlist of wire/format/crypto compatibility constants in unmodified engine/src files.
    let sub_word = concat!("sub", "strate");
    let compat_allowlist: Vec<(&str, String)> = vec![
        ("engine/src/block.rs", format!("\"{sub_word}-*\"")),
        (
            "engine/src/propose.rs",
            format!("PLAN_DOMAIN: &str = \"{sub_word}-plan-v1\""),
        ),
        (
            "engine/src/supersede.rs",
            format!("MSG_DOMAIN: &str = \"{sub_word}-supersede-v1\""),
        ),
        (
            "engine/src/supersede.rs",
            format!("LOCK_DOMAIN: &str = \"{sub_word}-lock-v1\""),
        ),
        (
            "engine/src/supersede.rs",
            format!("\"{sub_word}-supersede-v1|sp-test"),
        ),
    ];

    let mut targets: Vec<PathBuf> = vec![
        manifest_dir.join("Cargo.toml"),
        manifest_dir.join("Cargo.lock"),
    ];
    collect_files(&manifest_dir.join("src"), &mut targets);
    collect_files(&repo_root.join("python/src"), &mut targets);

    let mut violations = Vec::new();
    for path in &targets {
        let rel = path
            .strip_prefix(repo_root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let txt = std::fs::read_to_string(path).unwrap();
        for (idx, line) in txt.lines().enumerate() {
            let line_no = idx + 1;
            let allowed = compat_allowlist
                .iter()
                .any(|(ap, pat)| ap == &rel && line.contains(pat.as_str()));
            if allowed {
                continue;
            }
            for w in forbidden_words {
                if contains_word_ci(line, w) {
                    violations.push(format!("{rel}:{line_no} token={w} line={}", line.trim()));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "forbidden public wording tokens remain outside documented compat constants:\n{}",
        violations.join("\n")
    );

    // Wire/env/on-disk backwards compatibility preserved explicitly:
    let mcp_src = std::fs::read_to_string(manifest_dir.join("src/mcp.rs")).unwrap();
    let main_src = std::fs::read_to_string(manifest_dir.join("src/main.rs")).unwrap();
    let store_src = std::fs::read_to_string(manifest_dir.join("src/store.rs")).unwrap();
    assert!(mcp_src.contains(concat!("SUB", "STRATE_MCP_PRINCIPAL")));
    assert!(main_src.contains(concat!("SUB", "STRATE_DEFAULTS")));
    assert!(store_src.contains("pub const MAGIC: &[u8; 16]"));
    assert!(store_src.contains("STRATE-STORE\\0"));
    assert!(
        store_src.contains("const MAGIC_ARRAY: [u8; 16] = magic_bytes();")
            || store_src.contains(concat!("b\"SUB", "STRATE-STORE\\0\""))
    );
}

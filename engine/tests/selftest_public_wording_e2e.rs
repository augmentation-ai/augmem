use std::path::PathBuf;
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
}

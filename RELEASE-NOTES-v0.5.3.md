# augmem v0.5.3

## 0.5.3 - 2026-12-23

Cross-platform release packaging and build fix atop the v0.5.2 hardening rollup (Waves 1-42 across `engine`, `augvault`, and `python`):

- **Windows build fix (`engine/src/augmemdb.rs`):** Gate `let _ = OWNER_ONLY_DIR_MODE;` behind `#[cfg(unix)]` so `x86_64-pc-windows-msvc` compiles cleanly without undefined Unix mode constant errors.
- **Release skill-count verification (`.github/workflows/release.yml`):** Update the release archive smoke check from 12 to 13 bundled skills to include `skills/augmem-wave-hardener/SKILL.md`.
- **Container build diagnostics (`.github/workflows/publish-mcp.yml`):** Emit plain buildx diagnostics and structured annotations on failure while preserving digest-pinned `amd64` + `arm64` OCI builds.
- **Includes full v0.5.2 hardening rollup:** All 42 waves of Rust + Python hardening (`57/57` Rust suites / `851,305` checks, `472/472` Python tests, `wave_guard` scripted tool, Track 4 IPC/release hardening).

## Verification

- `cargo fmt --check` & `cargo clippy -D warnings` (Linux) + `cargo check --target x86_64-pc-windows-msvc` (Windows)
- `engine` + `augvault` + `python` full CI suites + `checks/audit_v051.py` + `gitleaks` 0 findings
- 5-platform verified release archives (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`), Python wheel + sdist, and `SHA256SUMS`

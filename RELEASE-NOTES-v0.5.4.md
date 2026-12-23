# AugMem v0.5.4

Cross-platform maintenance release building on `v0.5.2`/`v0.5.3` (Waves 1-42 Rust + Python hardening rollup).

## Highlights

- **macOS APFS root symlink compatibility:** Allowlists only Apple's exact read-only top-level system root symlinks (`/var -> private/var`, `/tmp -> private/tmp`, `/etc -> private/etc`, verified via `read_link`) inside ancestor-symlink checks across `engine/` and `augvault/` so macOS `$TMPDIR` (`/var/folders/...`) and `/tmp` store/workspace paths work out of the box while refusing every user-controlled or sub-path symlink.
- **Full 5-platform native coverage:** Verified across `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-apple-darwin`, and `x86_64-apple-darwin`, alongside the deterministic Python SDK wheel/sdist, multi-arch GHCR image, and Official MCP Registry listing.
- **Release smoke diagnostics:** Captures `scripts/smoke-release-bin.py` failure tails into GitHub Actions error annotations for faster triage.

**Full Changelog:** https://github.com/augmentation-ai/augmem/compare/v0.5.3...v0.5.4

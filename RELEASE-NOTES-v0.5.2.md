# augmem v0.5.2

## 0.5.2 - 2026-12-21

### Security and Release Hardening (Track 4)

- **IPC bind lock and staging path hardening (`SEC-T4-006`):** Hardens `augvault/src/ipc.rs` with bounded fallback staging candidate selection (`staging_candidates`, `create_staging_dir_in`, `VaultIpcServer::bind_with_staging`), enforcing `0600`/`0700` permissions, lock checks, staging directory collision retries, cleanup on exit, and real client ping verification. Adds Linux-gated 106/107-byte socket path tests alongside portable 102/103-byte Unix limit tests.
- **Digest validation in release automation (`SEC-T4-002`):** Validates explicit lowercase 64-hex SHA-256 digests (`WHEEL_SHA256`, `SDIST_SHA256`) for Python wheel and sdist artifacts before upload in `.github/workflows/release.yml`.
- **Fail-closed digest-pinned container and manylinux builds (`SEC-T4-007`):** Pins `Dockerfile` builder and runtime image arguments and validates `@sha256:<64-hex>` format (rejecting whitespace, unpinned tags, and all-zero placeholders). Hardens `scripts/build-manylinux228.sh` feature flags and requires a verified image digest before running Docker.
  - **Build note:** `Dockerfile` (`RUST_BUILDER_IMAGE`) and `scripts/build-manylinux228.sh` intentionally ship with offline placeholder digests that fail closed. When running `.github/workflows/publish-mcp.yml` via `workflow_dispatch`, supply the validated `rust_builder_image` input (required) and optional `debian_runtime_image` override (`@sha256:<64-hex>` digests forwarded as Docker `--build-arg` values after format checks).
- **Checkout credential isolation and tag publish guard (`SEC-T4-008`):** Disables persisted checkout credentials (`persist-credentials: false`) and gates release publication on `refs/tags/v0.5.2` in `.github/workflows/release.yml`.

### Compatibility and Benchmark Notes

- Existing stores stay in place. Use `AUGMEM_STORE` or `--store` to reuse them. Defaults remain `~/.augmem/memory.store` (Unix) and `%APPDATA%\augmem\memory.store` (Windows).
- Deterministic scripted tools and zero-LLM governance (`sync-repo`, `bootstrap`, `decide`, `pin`, `board`, `upkeep`, `drill`, `maintain`, `compact-now`, `dm`, `handoff`) remain unchanged from v0.5.1.
- **LongMemEval-S benchmark (self-reported):** `490/500 (98.0%)`, self-reported by Augmentation AI on December 12, 2026, end-to-end QA with `claude-opus-5-5` reader and official `evaluate_qa.py` (`gpt-4o-2024-08-06` judge). Breakdown: Lab-233 dev `228/233 (97.85%)`, Fresh-267 held out `262/267 (98.13%)`; prior baseline `473/500 (94.6%)`, McNemar `p = 0.00091052`. Note: the hosted system includes a private encoder adapter; running the public engine alone measures a different task. Verify packaged evidence locally with `python3 bench/longmemeval-s-20261212/verify.py`.

### License and Attribution

- Licensed under `AGPL-3.0-or-later`.
- Copyright (C) 2026 2821478 ALBERTA INC. (operating as Augmentation AI).

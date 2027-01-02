# Changelog

## 0.6.0 (release candidate - opt-in Pure-AugLang runtime, cutover HOLD)

- **Opt-in Pure-AugLang v3.0.0 runtime (`augmem-pure-auglang/`):** Adds release notes ([`RELEASE-NOTES-v0.6.0.md`](RELEASE-NOTES-v0.6.0.md)), installation and qualification guides, offline qualification receipts, asset verifier (`verify.aug`), and hardened Pure-AugLang v3.0.0 engine sources (`augmem-pure-auglang/src/`, `gateway.aug` `87,019` B, SHA-256 `30eb31660cb458b77ef65e79bba62ec4b6aff92d9b67e555d1f6fc95b1e2aed2`).
- **Live defaults unchanged:** The Rust engine (`v0.5.4`), Python client (`v0.5.5`), MCP server manifest (`server.json`), and hosted `98.0% (490/500)` LongMemEval-S / `98.13% (262/267)` Fresh-267 benchmark remain untouched.
- **Qualification boundaries (HOLD):** The `322 KiB` (`329,480` B) `100K`-record milestone measured `176.47 MB` store in `28.2 MiB` RSS, `171 ms` warm audit, `1.24 ms` p50 JSON repeat hit (`797 req/s`), and `SIGKILL` zero-loss recovery. The hardened `350 KiB` (`358,312` B, SHA-256 `3d6e2157...`) build adds Release 10 hardening (PIE/NX/Full RELRO/`BIND_NOW`/Canary/`FORTIFY`/`SIGPIPE=IMMUNE`/`POPCNT`, sole `libc.so.6`, `0` RPATH/RUNPATH, `0` IPv4 literals) with `70/70` `k=50` exact parity (`DIFFS=0`). Hosted cutover remains on hold pending official `490/500` end-to-end QA, resolving the `250K` `archive2001..2020` miss-p95 spike, and owner authorization.

## Python client 0.5.5

Added a demo showcase and direct links to documentation, source, release history and benchmarks. Client behavior, the native v0.5.4 engine and its MCP image are unchanged.

## 0.5.4 - 2026-12-23

macOS cross-platform symlink compatibility and release smoke diagnostics atop the v0.5.2/v0.5.3 hardening rollup:

- **macOS APFS root symlinks (`engine/`, `augvault/`):** Allow only Apple's read-only top-level system root symlinks (`/var -> private/var`, `/tmp -> private/tmp`, `/etc -> private/etc`, verified via `read_link`) in ancestor-symlink path guards so macOS `$TMPDIR` (`/var/folders/...`) and `/tmp` paths work cleanly while every user or sub-path symlink remains strictly refused.
- **Release smoke diagnostics (`.github/workflows/release.yml`):** Emit plain tail diagnostics via GitHub Actions `::error::` annotations if `scripts/smoke-release-bin.py` fails on any Unix target.

## 0.5.3 - 2026-12-23

Cross-platform release packaging and build fix atop the v0.5.2 hardening rollup (Waves 1-42 across `engine`, `augvault`, and `python`):

- **Windows build fix (`engine/src/augmemdb.rs`):** Gate `let _ = OWNER_ONLY_DIR_MODE;` behind `#[cfg(unix)]` so `x86_64-pc-windows-msvc` compiles cleanly without undefined Unix mode constant errors.
- **Release skill-count verification (`.github/workflows/release.yml`):** Update the release archive smoke check from 12 to 13 bundled skills to include `skills/augmem-wave-hardener/SKILL.md`.
- **Container build diagnostics (`.github/workflows/publish-mcp.yml`):** Emit plain buildx diagnostics and structured annotations on failure while preserving digest-pinned `amd64` + `arm64` OCI builds.
- **Includes full v0.5.2 hardening rollup:** All 42 waves of Rust + Python hardening (`57/57` Rust suites / `851,305` checks, `472/472` Python tests, `wave_guard` scripted tool, Track 4 IPC/release hardening).

## 0.5.2 - 2026-12-21

### Security and Release Hardening (Track 4)

- **IPC bind lock and staging path hardening (`SEC-T4-006`):** Hardens `augvault/src/ipc.rs` with bounded fallback staging candidate selection (`staging_candidates`, `create_staging_dir_in`, `VaultIpcServer::bind_with_staging`), enforcing `0600`/`0700` permissions, lock checks, staging directory collision retries, cleanup on exit, and real client ping verification. Adds Linux-gated 106/107-byte socket path tests alongside portable 102/103-byte Unix limit tests.
- **Digest validation in release automation (`SEC-T4-002`):** Validates explicit lowercase 64-hex SHA-256 digests (`WHEEL_SHA256`, `SDIST_SHA256`) for Python wheel and sdist artifacts before upload in `.github/workflows/release.yml`.
- **Fail-closed digest-pinned container and manylinux builds (`SEC-T4-007`):** Pins `Dockerfile` builder and runtime image arguments and validates `@sha256:<64-hex>` format (rejecting whitespace, unpinned tags, and all-zero placeholders). Hardens `scripts/build-manylinux228.sh` feature flags and requires a verified image digest before running Docker.
  - **Build note:** `Dockerfile` (`RUST_BUILDER_IMAGE`) and `scripts/build-manylinux228.sh` intentionally ship with offline placeholder digests that fail closed. Supply verified registry `@sha256:<64-hex>` digests at build time (including `--build-arg RUST_BUILDER_IMAGE=...` and `--build-arg DEBIAN_RUNTIME_IMAGE=...` if running `.github/workflows/publish-mcp.yml`).
- **Checkout credential isolation and tag publish guard (`SEC-T4-008`):** Disables persisted checkout credentials (`persist-credentials: false`) and gates release publication on `refs/tags/v0.5.2` in `.github/workflows/release.yml`.

### Compatibility and Benchmark Notes

- Existing stores stay in place. Use `AUGMEM_STORE` or `--store` to reuse them. Defaults remain `~/.augmem/memory.store` (Unix) and `%APPDATA%\augmem\memory.store` (Windows).
- Deterministic scripted tools and zero-LLM governance (`sync-repo`, `bootstrap`, `decide`, `pin`, `board`, `upkeep`, `drill`, `maintain`, `compact-now`, `dm`, `handoff`) remain unchanged from v0.5.1.
- **LongMemEval-S benchmark (self-reported):** `490/500 (98.0%)`, self-reported by Augmentation AI on December 12, 2026, end-to-end QA with `claude-opus-5-5` reader and official `evaluate_qa.py` (`gpt-4o-2024-08-06` judge). Breakdown: Lab-233 dev `228/233 (97.85%)`, Fresh-267 held out `262/267 (98.13%)`; prior baseline `473/500 (94.6%)`, McNemar `p = 0.00091052`. Note: the hosted system includes a private encoder adapter; running the public engine alone measures a different task. Verify packaged evidence locally with `python3 bench/longmemeval-s-20261212/verify.py`.

### License and Attribution

- Licensed under `AGPL-3.0-or-later`.
- Copyright (C) 2026 2821478 ALBERTA INC. (operating as Augmentation AI).

## 0.5.1 - 2026-12-17

- Repository sync isolates Git configuration for CLI, maintenance and MCP reads. Upgrade before indexing external repositories.
- The board checks vector compatibility. Back up the store, stop clients and run `augmem encode --force --store PATH` using the intended model when warned. Maintenance can opt in with `--reencode-on-era-mismatch`. The Python SDK refreshes the profile after engine upgrades.
- Encrypted stores support `drill --key-file PATH` and `maintain --key-file PATH`. Both verify the restored copy read-only.
- Existing stores stay in place. Set `AUGMEM_STORE` or `--store` to reuse them. New defaults are `~/.augmem/memory.store` or `%APPDATA%\augmem\memory.store` on Windows.
- Client initialization installs bounded hooks, rules and skills. MCP adds project defaults, paged `memory_open`, filtered tool listings and configurable sender identity.
- Decisions must explicitly supersede every conflicting record. The guard checks Unicode text and common subject phrases.
- Binary packages include license and privacy documents. Container builds target Linux amd64 and arm64.

## 0.5.0 - 2026-12-16

### Full Sovereign Memory & Operating Layer Release (Bundled Adapter + Repo Wiki-in-Memory + Governance + Deterministic Scripted Tools)

- **Bundled Rank-16 Nomic LoRA Adapter & Production Retrieval Profile:** Ships `adapters/augmem-t11-adapter.safetensors` (`2.3 MiB`, SHA-256 `f8b04b8404d36ab277d842caaf8a81cb5cd9fff155c4287d27770721f1800a5e`) directly in the repository and release bundle with automatic discovery in `nomic_inprocess` (opt-out via `AUGMEM_NO_ADAPTER=1`, override via `AUGMEM_NOMIC_ADAPTER`). Adds `--profile production` (`AUGMEM_PROFILE=production`) enabling the full multi-lane retrieval defaults (BM25 `k1=0.8`/`b=0.5`, temporal lanes, S2 guard & pool 200, window filtering, V3 evidence gate/receipts, and KaLM doc windowing) without overriding explicit user environment variables.
- **Native Git & GitHub Wiki-in-Memory (`augmem sync-repo` / MCP `memory_sync_repo`):** Deterministically indexes any local Git repository (or public `https://` GitHub repository via CLI with SSRF/symlink/traversal refusal) section-by-section with Markdown heading breadcrumbs (`File.md Section  H1 > H2 > H3`) into `wiki/<slug>`, `SKILL.md` playbooks into `skills/<slug>`, and recent git commit digests into `git/<slug>`. Enforces content-hash idempotency and inline secret hygiene guards with zero LLM calls.
- **Native Zero-LLM Governance Layer (`decide`, `pin`, `bootstrap`, `board`, `compact-now` + MCP tools):**
  - `augmem decide` / `memory_decide`: Saves binding decisions to `decisions` after running a deterministic conflict guard against active non-superseded decisions (exiting `3` / `conflict_detected` on overlap unless `--supersedes` or `--force` is passed).
  - `augmem pin` / `memory_pin`: Idempotent permanent standing rules in `pinned`.
  - `augmem bootstrap` / `memory_bootstrap`: One-shot deterministic session-start priming packet (pinned rules, active non-superseded decisions, synced repo wiki/skills/git inventory, recent lessons).
  - `augmem board` / `memory_board`: 6-invariant zero-LLM Memory Board (`INV-STORE-INTEGRITY`, `INV-SECRET-HYGIENE` without ever printing secret values, `INV-DECISIONS-HYGIENE`, `INV-DUPLICATE-HEALTH`, `INV-WIKI-COVERAGE`, `INV-ENCRYPTION-POSTURE`) outputting Markdown + SHA-256 receipt.
  - `augmem compact-now`: Lossless `<4 KB` rolling `NOW.md` compactor with append-safe archive deduplication and mechanical receipt token conservation.
- **deterministic (no model calls) Scripted Tools Engine (`augmem tools` / MCP `scripted_tools_list`, `scripted_tools_run`):** Embeds all 22 pure deterministic (no model calls) scripted tools directly into `augmem` with SHA-256 input/output receipts - `ab_ci`, `armplan`, `autopsy`, `debug.autopsy`, `debug.diagnose`, `debug.diff_era`, `debug.replay`, `debug.watch`, `delta`, `falsify`, `forge_suggest`, `judgecal`, `calibrated_verdict`, `knobs`, `mde`, `mirror`, `paired_delta`, `reach`, `slatecensus`, `srs_due`, `srsknobs`, and `stats` (plus CLI-only `augmem tools doctor`).
- **Self-Maintenance, Cross-Agent Messaging & 12 Clean-Room Playbooks:** Adds `augmem seed-rules`, `augmem upkeep` / `memory_upkeep` (project-scoped `Supersedes` linking + reversible duplicate demotion), `augmem drill` (blind backup-and-restore parity proof), `augmem maintain` (one-command full maintenance pass + `systemd` user timer templates), `augmem dm` / `memory_dm` (caller-attributed async cross-agent DMs with SHA-256 receipts), `augmem handoff` / `memory_handoff`, `templates/AGENTS.md`, and 12 clean-room `skills/*/SKILL.md` playbooks.

## 0.4.0 - 2026-12-14

### Deterministic Memory Engine & Scripted Tools Release

- **Public Wording & API Polish:** Cleaned public-facing source, documentation, wheel metadata, and scripts to use consistent `scripted tools` / `augmem` terminology while preserving full on-disk, HTTP wire, cryptographic domain-separation, and `SUBSTRATE_*` environment backwards compatibility.
- **SDK & Platform Wheel Packaging:** Strict `0600` auth-token file creation and symlink/permission validation, `.port` discovery for active local servers, Python `Memory` deadline/retry/search clamping, offline GLIBC floor verification (`check-glibc-floor.py`), and repeatable platform wheel assembly (`scripts/build-platform-wheel.py` / `scripts/build-manylinux228.sh`).
- **Delivery-Gated Skip-Seen Commit (`commit_shown`):** Records retrieved blocks as shown only after confirmed `state="ok"` complete HTTP `200` wire response delivery, preventing mid-turn client hangups, timeouts, or partial failures from suppressing unseen memories.
- **Co-Episodic Siblings, Channel Routing & Bounded Phase Coupling (`wave2`):** Hardened deterministic `co_episodic` recall, `Channel` routing bounds (`channels.rs`), and deterministic Kuramoto phase-coupling convergence checks.
- **Scoped Consolidation & Per-Namespace Housekeeping Caps (`wave4`):** Enforced namespace/scope and ACL partitioning during consolidation with fail-closed lock-table validation and configurable per-namespace housekeeping caps protecting pinned/decision records from unbounded growth.
- **Recall Feedback Ledger & Verified Failure Lessons (`b5/b3`):** Added atomic `flock`-serialized, size-capped `recall_feedback` recording (HTTP `409` on sequence/version conflict, corrupted tail defense) paired with verified `lesson_memory` tracking (`Candidate`/`Avoid`/`Verified` lifecycle with durable-first hydration and real retrieval integration).
- **Temporal Events & Bounded Myelination (`wave5`):** Added monotonic `temporal_events` sequencing (`clock`/`causal` tie-breaking with point-in-time `as_of` filtering) and bounded edge myelination bump/decay with per-namespace caps and active retrieval hooks.
- **Docker `--store` & OCI Persistence Boundaries:** `server.json` and `Dockerfile` run non-root (`10001:10001`) against `AUGMEM_STORE=/data/memory.store` with symlink/permission fail-closed checks in `scripts/docker-entrypoint.sh`; persistence across container restarts requires attaching a host bind mount or named volume at `/data` (`VOLUME ["/data"]`).

## 0.3.2 - 2026-12-12

### Security

- **The local HTTP server refuses requests a web page could have made.** `augmem start` (and the Python client's own server) answers only `Host` values for the address it is bound to (localhost or a loopback address, with or without its port), refuses any request whose `Origin` is not the server's own, requires `Content-Type: application/json` on every write, and sends no `Access-Control-*` headers. Before this, a web page open in your browser could write a note with a `text/plain` POST to `/save`, and a DNS-rebinding name could read nodes and context. Reverse proxies in front of a loopback server must pass the original `Host`; a server bound to another address still needs its bearer token.
- **`augmem init` writes hooks that cannot block your editor.** The 0.3.1 hooks called commands that do not exist and exited with status 2, which Claude Code treats as a blocking error. Each hook now runs `augmem --version`, prints nothing and always exits 0; the binary path is shell-quoted. Re-running `augmem init` removes the 0.3.1 hook entries and keeps every hook you wrote yourself.
- A header written with whitespace before the colon (`Host : x`) is refused with `400`, as RFC 9112 requires, so a proxy and the server can never read one request two ways. A refused request now answers at once instead of waiting up to 200 ms for a body that has already arrived.

### Linux

- **The Linux x86_64 release binary runs on Debian 12 and Ubuntu 22.04 without a warning.** It is now built on Ubuntu 22.04, and the release workflow fails if the binary needs a glibc newer than 2.36 or if `--version` or `--help` print anything on Debian 12. Before this, v0.3.0 and v0.3.1 printed `weak version GLIBC_2.39 not found` on every run on Debian 12.

### Installer

- **`install.sh` no longer says `INSTALL_OK` for an install that cannot run.** If a release does not publish a native engine for your platform (for example Linux ARM64, which has no archive yet), the installer stops with a clear message and installs nothing, instead of installing only the Python files. Releases before 0.3.1 keep their old behaviour.
- **An upgrade can no longer leave you without a working install.** The new version is built and checked in a private folder first and swapped in with one atomic exchange, or two renames on filesystems that have no exchange; if the swap fails it is undone and the previous install is kept. One previous install is kept for a manual rollback and older ones are removed. The Python wheel is unpacked and checked against its `RECORD` without `pip`, so it also works on systems without `pip`.
- `scripts/install.sh` in this repository is the same file the website serves at `https://augmentationai.com/download/install.sh`.

## 0.3.1

- Fresh stores report missing models immediately. Local MCP saves remain searchable by keyword and report when no vectors were written.
- Concurrent Python clients coordinate startup per store. Release archives include model setup instructions and examples.

## 0.3.0 - 2026-12-08

### Native Skills, Client Bootstrap, Sibling Secret Vault & Clean-Room Hardening

- **Native Memory-Backed Skills & MCP Prompts (`prompts/list`, `prompts/get`):** Deterministic, zero-LLM skill indexing and MCP prompt serving from local memory namespaces, keeping `tools/list` unchanged when no sibling vault socket is configured.
- **Zero-Friction Client Bootstrap (`augmem init`):** Deterministic `--client claude|cursor|codex|windsurf [--root DIR] [--bin PATH] [--store PATH] [--vault-socket PATH] [--dry-run]` command with non-destructive JSON/TOML merging, delimited rule-block updates, symlink component refusal (`O_NOFOLLOW`), and atomic `0600` writes.
- **Sibling Encrypted Secret Vault (`augvault` / `augvaultd`):** Opt-in local Unix-socket secret vault (`XChaCha20-Poly1305` + `Argon2id`, `mlock` RAM master key, dead-man's lock, domain-pinned HTTPS broker with zero redirect following and secret-echo scrubbing, `$file:` ephemeral `0600` drops confined to `AUGVAULT_DROP_DIR`, salted Argon2id emergency seal token, exponential unlock backoff, bounded concurrent IPC workers, and off-mutex Argon2id unlock). Exposes `vault_use` over MCP only when `AUGVAULT_SOCKET` is explicitly configured.
- **Clean-Room First-Run & Docker/OCI Hardening:** Preserves `0700` on native store directories/subdirectories and `0600` on regular files during Python bootstrap (fixing directory chmod lockout), adds actionable missing-model diagnostics, unifies Docker/OCI store configuration on `ENV AUGMEM_STORE=/data/memory.store` with last-flag-wins CLI parsing (`--flag VALUE` and `--flag=VALUE`), adds `augmem --version` / `-V` (exit `0` without store access), and binds resumable benchmark checkpoints strictly to dataset, engine binary, model assets, and retrieval configuration SHA-256 hashes.

## 0.2.0 - 2026-12-07 (not published as a release; rolled into 0.3.0)

### Encryption at Rest, Atomic Rekey & Key Memory Hygiene

- **Per-page AEAD encryption at rest (`augmem.dbf v2`):** Opt-in native `XChaCha20-Poly1305` encryption with 192-bit OS-CSPRNG nonces, Argon2id (`v0x13`, OWASP defaults `m=65536 KiB`, `t=3`, `p=1`) passphrase KDF or 256-bit raw key files, per-page AAD binding `(store_uuid, page_id, generation, ptype)`, and 100% backwards compatibility with unencrypted `v0`/`v1` stores.
- **Atomic `augmem rekey` across all transitions:** Supports offline plaintext `v1 -> v2` (`--from-plaintext`), encrypted `v2 -> v2` rotation (key file, Argon2id passphrase, or OS Keychain, rotating KEK/KDF, `store_uuid`, DEK, and all per-page nonces), and encrypted `v2 -> v1` (`--to-plaintext`). Enforces exclusive file locking, non-symlink `O_NOFOLLOW` `0600` sibling temp files, full pre-rename byte-for-byte record verification, `fsync`, atomic rename, and parent directory `fsync`.
- **Key zeroization & best-effort memory locking:** `KeyBytes`, `KeySource`, and `PageCipher` implement `ZeroizeOnDrop` with volatile zeroing across all key structs and intermediate buffers, plus page-isolated best-effort `mlock`/`munlock` (and Linux `MADV_DONTDUMP`) on Unix without requiring elevated privileges or breaking cross-platform Linux/macOS/Windows builds.
- **OS Keychain & Android Keystore custody:** Opt-in `--keychain` / `--old-keychain` / `--new-keychain` local custody (Linux Secret Service / `keyctl`, macOS Keychain via stdin-only `/usr/bin/security -i`, Windows current-user DPAPI, Android Keystore zeroizing bridge) with two-phase `:pending` crash recovery.
- **Concurrent multi-client stdio MCP:** Multiple local IDE/agent MCP clients can share the same store path cleanly via per-call lock acquisition with bounded jittered backoff (`AUGMEM_MCP_LOCK_WAIT_MS`, default `5000ms`), warm in-process embedding encoders, and lock-free `initialize`/`tools/list`/`ping`.
- **Opt-in loopback HTTP Bearer authentication:** Loopback HTTP server supports `--auth-token-file`, `AUGMEM_AUTH_TOKEN_FILE`, and `AUGMEM_AUTH_TOKEN` with constant-time verification, `Cache-Control: no-store` headers, and matching Python client support (`Memory(auth_token=..., auth_token_file=...)` plus strict loopback host resolution checks).

## 0.1.0

First public release of augmem, a local-first memory engine for AI agents.
This is the text for the GitHub Release named `v0.1.0`.

### What ships

One Rust binary and one local store file. Retrieval is hybrid BM25 plus dense
vectors (nomic-embed-text-v1.5, run in-process), with an optional cross-encoder
rerank. Records are organised at write time: namespaces, classes, supersession
and corrections, and provenance on every record. The engine binds to loopback,
sends no telemetry, and does not call a language model on the retrieval path.

A zero-dependency Python client is included (`pip install ./python`).

### Interfaces

- Loopback HTTP: `augmem start --store PATH --port 7500` (the default port is 7500).
- Python: `Memory(store=PATH)` starts an engine, or `Memory(url=loopback_url)` connects to one you started. The client refuses non-loopback URLs.
- MCP over stdio, protocol revision 2025-06-18: `augmem --mcp --store PATH`.
  The tools are `memory_context` (the retrieval tool to use), `memory_save`,
  and `memory_query` (lexical BM25 only, not the hybrid pipeline).

Model weights are not in the repository. `scripts/fetch-models.sh` downloads
nomic-embed-text-v1.5 and checks SHA-256. See MODELS.md before enabling the
optional KaLM reranker.

### Licence

Unless marked otherwise, project-authored code is AGPL-3.0-or-later. That
licence allows commercial use under its terms. A separate commercial agreement
is available for the portions 2821478 ALBERTA INC. (operating as Augmentation AI)
is authorized to license on different terms. See LICENSING.md. Third-party
components and model artifacts remain under their own licences.

### Not in this release

The orchestration product that sits on top of the engine (repository
integration, wiki and knowledge-base generation, project auto-creation, and
multi-agent orchestration) is a separate commercial product and is not in
this repository. The in-house encoder adapter used by the sealed benchmark
run is not included.

### Benchmark

On the official LongMemEval-S 500-question set, the deployed system scored
473 / 500 = 94.60% (95% Wilson CI 92.26-96.26%), sealed 2026-12-03, graded by
the unmodified official `evaluate_qa.py` and `gpt-4o-2024-08-06`.

Read the benchmark section of the README before quoting that number. In
particular: 233 of the 500 questions were used during development (held-out
267 scored 91.0%); the figure is end-to-end QA, not retrieval-only; the
deployed encoder adapter is not in this release; and this public build has
not been measured yet, so its score may differ.

### Security

The loopback HTTP interface has no authentication. Do not run it on a shared
host, and do not expose the port. Stores are plain files and are not
encrypted at rest. MCP is stdio to a local process, not a network listener.
Report vulnerabilities only through the channels in SECURITY.md.

# augmem v0.3.0

**Native Skills & MCP Prompts, `augmem init` Client Bootstrap, Opt-In Sibling Secret Vault (`augvaultd`), & Clean-Room First-Run Hardening**

`augmem v0.3.0` builds on engine changes that were not published as a `v0.2.0` release (single stripped native Rust binary, `0 MB` idle RAM, per-page `XChaCha20-Poly1305` encryption at rest, atomic `rekey`, concurrent multi-client stdio MCP, and opt-in loopback HTTP Bearer auth) with deterministic memory-backed skills, one-command IDE/CLI setup (`augmem init`), an opt-in local sibling secret vault (`augvaultd`), and clean-room first-run, Docker/OCI, and benchmark-resume hardening.

## Highlights Since the unpublished `v0.2.0` engine changes

- **Native Memory-Backed Skills & MCP Prompts:** Deterministic, zero-LLM skill indexing and MCP `prompts/list` / `prompts/get` serving from local memory namespaces.
- **One-Command Client Setup (`augmem init`):** Configure `claude`, `cursor`, `codex`, or `windsurf` with `--dry-run` preview, non-destructive config merging, delimited rule sync, `O_NOFOLLOW` symlink checks, and atomic `0600` writes.
- **Opt-In Sibling Encrypted Secret Vault (`augvault` / `augvaultd`):** Standalone encrypted local secret vault (`augvault.dbf` with `Argon2id` + `XChaCha20-Poly1305`, `mlock` RAM master key, dead-man's lock, domain-pinned HTTPS broker with all `3xx` redirects rejected and raw/URL/Base64/hex/JSON-escape secret scrubbing, `512`-byte default response previews, `$file:` ephemeral `0600` drops confined to `AUGVAULT_DROP_DIR`, salted Argon2id remote-seal verification, exponential unlock backoff, bounded concurrent Unix-socket workers, and off-mutex Argon2id unlock). MCP exposes `vault_use` only when `AUGVAULT_SOCKET` is explicitly set; default `tools/list` stays strictly `memory_context`, `memory_save`, `memory_query`.
- **Clean-Room First-Run Python Bootstrap Fix:** Enforces `0700` on store directories/subdirectories and `0600` on regular files inside (never stripping `+x` on native directory stores), cleans up interrupted directory bootstraps safely, and gives an actionable error when local embedding weights are absent.
- **Unified Docker/OCI Store Configuration & CLI Polish:** `Dockerfile` sets `ENV AUGMEM_STORE=/data/memory.store` (matching `server.json` and `templates/smithery.yaml`) with `ENTRYPOINT ["/usr/local/bin/augmem", "--mcp"]`, CLI flags use last-occurrence-wins (`--store PATH` and `--store=PATH`) overriding `AUGMEM_STORE` cleanly across container restarts, and `augmem --version` / `-V` exits `0` without opening a store.
- **Strict Resumable Benchmark Checkpoints:** Separates smoke/sample `--out` examples from full `--resume` runs and binds `bench/longmemeval_retrieval.py` checkpoints (`augmem.retrieval-run/2`) to dataset, engine binary, model assets, and retrieval configuration SHA-256 hashes so mixed-build resumes fail closed.

## Quickstart & `SHA256SUMS` Verification

Verify downloaded `v0.3.0` release archives against `SHA256SUMS` before unpacking:

```bash
mkdir -p augmem-v0.3.0 && cd augmem-v0.3.0
curl -fLO https://github.com/augmentation-ai/augmem/releases/download/v0.3.0/augmem-v0.3.0-x86_64-unknown-linux-gnu.tar.gz
curl -fLO https://github.com/augmentation-ai/augmem/releases/download/v0.3.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf augmem-v0.3.0-x86_64-unknown-linux-gnu.tar.gz
export AUGMEM_BIN="$PWD/augmem"
./augmem --version
./augmem init --client claude --dry-run
./scripts/fetch-models.sh
python3 -m venv .venv && .venv/bin/pip install ./python && .venv/bin/python examples/quickstart.py
```

Building from source remains supported on Rust `1.100.1+` via `scripts/build.sh` (Windows model fetch: `.\scripts\fetch-models.ps1`). Model weights are third-party and are not bundled in release archives; read `MODELS.md` before enabling optional rerankers.

## Benchmark & Open-Core Boundary

- **Deployed system end-to-end QA score (`https://augmentationai.com/benchmarks/`):** On the official LongMemEval-S 500-question set, our deployed open-core system scored **94.60% (473/500, self-reported, unmodified official grader)** overall and **91.01% (243/267)** on the held-out split.
- **Open-core boundary:** This repository and `v0.3.0` release ship the standalone Rust memory engine, encryption, deterministic retrieval rules, native skills, client bootstrap, sibling secret vault, and Python client under `AGPL-3.0-or-later`; the proprietary encoder adapter used in our deployed benchmark system remains closed. We explicitly do not claim this standalone public download alone reproduces `94.60%`.

## Companion Project & Optional Hosted Console

- **VPQN `v0.1.1` (`https://github.com/augmentation-ai/VPQN`):** Self-hosted post-quantum overlay mesh written in Go `1.27.4` using user-space `tsnet`, stock `headscale`, fail-closed `derper`/`vpqn-admit` relays, hybrid `ML-KEM-768 + X25519` WireGuard PQ, and `X25519MLKEM768` PQ TLS (`--pq require`), licensed `AGPL-3.0-or-later`, explicitly **pre-external-audit**.
- **Optional Hosted Augmentation AI Console (`https://augmentationai.com/pricing/`):** Self-hosted `augmem` and `VPQN` are free and open source (`AGPL-3.0-or-later`). Optional hosted Console plans: Starter `CAD $9.99/mo`, Pro `CAD $19.99/mo`, Unlimited `CAD $49.99/mo`, plus a Prepaid Usage Wallet from `CAD $10`.

## Security

Loopback HTTP mode binds to loopback only and supports opt-in Bearer token authentication (`--auth-token-file`, `AUGMEM_AUTH_TOKEN_FILE`, `AUGMEM_AUTH_TOKEN`). MCP mode uses `stdio` to a local process and opens no listening socket. The sibling `augvaultd` daemon listens only on a `0600` same-UID Unix domain socket inside a `0700` directory; set `AUGVAULT_DROP_DIR` to confine `$file:` ephemeral credential drops. Report vulnerabilities only through the channels listed in `SECURITY.md`.

## Licence

Copyright (C) 2026 2821478 ALBERTA INC. (operating as Augmentation AI).

Project-authored `augmem` code is licensed under GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`). A separate commercial agreement is available where 2821478 ALBERTA INC. is authorised to license on different terms (see `LICENSING.md` or email `admin@augmentationai.com`).

# augmem

[![GitHub stars](https://img.shields.io/github/stars/augmentation-ai/augmem?style=social)](https://github.com/augmentation-ai/augmem/stargazers)
[![CI](https://github.com/augmentation-ai/augmem/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/augmentation-ai/augmem/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/augmentation-ai/augmem?include_prereleases&color=2ea043)](https://github.com/augmentation-ai/augmem/releases/tag/v0.5.0)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-stdio%20%C2%B7%202025--06--18-6e40c9.svg)](https://modelcontextprotocol.io/specification/2025-06-18)
[![Rust](https://img.shields.io/badge/rust-1.100.1%2B-dea584.svg)](rust-toolchain.toml)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS-1f6feb.svg)](https://github.com/augmentation-ai/augmem/releases/tag/v0.5.0)
[![Companion: VPQN v0.2.0](https://img.shields.io/badge/companion-VPQN%20v0.2.0-0ea5e9.svg)](https://github.com/augmentation-ai/VPQN/releases/tag/v0.2.0)
[![M8ven score: B](https://m8ven.ai/badge/mcp/augmentation-ai/augmem)](https://m8ven.ai/mcp/augmentation-ai/augmem)

**A local, self-hosted long-term memory engine and zero-LLM operating layer for AI agents.** Single native Rust binary, bundled rank-16 Nomic LoRA retrieval adapter, Git/GitHub wiki-in-memory sync, native decision/invariant governance, and 22 deterministic zero-token scripted tools for statistics and debugging — zero LLM calls in memory or retrieval, loopback by default, zero telemetry. Native MCP (`stdio`) and zero-dependency Python client included.

> ⭐ **Enjoying `augmem`?** Please [**drop us a star on GitHub**](https://github.com/augmentation-ai/augmem) — it takes one click and helps other builders discover local-first, zero-LLM agent memory.

## What's new in v0.5.0

- **Bundled Custom LoRA Adapter, Production Ranking & Auto-Learning Loop:** Ships `adapters/augmem-t11-adapter.safetensors` (`2.3 MiB`, SHA-256 `f8b04b8404d36ab277d842caaf8a81cb5cd9fff155c4287d27770721f1800a5e`) right in the repository and release bundle with automatic discovery (`AUGMEM_NO_ADAPTER=1` to disable). Pass `--profile production` (`AUGMEM_PROFILE=production`) to activate full multi-lane retrieval (`BM25 k1=0.8/b=0.5`, temporal lanes, S2 guard, window filter, `RECALL_V2` correction/diversity/abstention, namespace family cap + MMR, live FSRS recall feedback, V3 evidence gate & receipts, and KaLM rerank support), plus reversible result ratings (`augmem rate` / MCP `memory_rate` — `rate|inspect|undo|reset`).
- **Git & GitHub Wiki-in-Memory + Auto-Triggering Skills (`augmem sync-repo` / MCP `memory_sync_repo`):** Indexes any local Git repo or public `https://` GitHub repository section-by-section with heading breadcrumbs (`File.md § H1 > H2 > H3`) into `wiki/<slug>`, each `SKILL.md` playbook verbatim into its own `skills/<skill-slug>` namespace (exposed natively as MCP `prompts/list` prompts with automatic `A skill applies:` trigger hints on matching queries), and recent `git log` digests into `git/<slug>` — zero LLM calls, content-hash idempotent, with inline secret refusal. Agents can also author or upgrade new `skills/<slug>` playbooks directly in memory via `memory_save`.
- **Native Zero-LLM Governance & Invariants Layer (`decide`, `pin`, `bootstrap`, `board`, `compact-now`):**
  - `augmem decide` / `memory_decide`: Binding decision ledger with automatic **Decision Conflict Guard** and additive `Supersedes` chains.
  - `augmem pin` / `memory_pin`: Permanent standing rules in `pinned`.
  - `augmem bootstrap` / `memory_bootstrap`: Deterministic session-start priming packet (pinned rules, active decisions, synced wikis/skills/git digests, recent lessons).
  - `augmem board` / `memory_board`: 6-invariant zero-LLM **Memory Board** (store integrity, secret hygiene without ever printing secret values, decision conflicts, duplicates, wiki coverage, encryption posture).
  - `augmem compact-now`: Lossless `<4 KB` `NOW.md` rolling compactor with mechanical receipt token conservation.
- **22 Zero-Token Deterministic Scripted Tools (`augmem tools` / MCP `scripted_tools_list`, `scripted_tools_run`):** Pure Rust statistical, evaluation, and debugging scripted tools with SHA-256 input/output receipts (`ab_ci`, `armplan`, `autopsy`, `debug.autopsy`, `debug.diagnose`, `debug.diff_era`, `debug.replay`, `debug.watch`, `delta`, `falsify`, `forge_suggest`, `judgecal`, `kev_verdict`, `knobs`, `mde`, `mirror`, `paired_delta`, `reach`, `slatecensus`, `srs_due`, `srsknobs`, `stats`; `augmem tools doctor` runs the built-in parity self-check from the CLI).

```bash
# 1. Seed the 6 standing Perfect Memory operating rules + index any Git/GitHub repo's docs, skills, and git log
augmem seed-rules --store ~/.augmem/memory.store
augmem sync-repo . --store ~/.augmem/memory.store

# 2. Record conflict-guarded decisions & send cross-agent DMs/handoffs
augmem decide "Ship local-first AGPL-3.0 memory with bundled LoRA adapter." --store ~/.augmem/memory.store
augmem dm send --to codex --from claude --text "v0.5.0 ready for verification" --store ~/.augmem/memory.store

# 3. Prime any new agent session & run full zero-LLM self-maintenance (upkeep + blind restore drill + 6-invariant board)
augmem bootstrap --store ~/.augmem/memory.store
augmem maintain --store ~/.augmem/memory.store --repo . --board-out BOARD.md

# 4. Run zero-token statistical & debugging scripted tools
augmem tools list
augmem tools doctor
```

> **Designed to pair with an agent IDE:** `augmem` is the standalone memory engine and zero-LLM operating layer — pair it over native MCP (`stdio`) with an agent IDE or MCP host such as **Cloudroom**, Claude Code, OpenAI Codex CLI, Cursor, Windsurf, or Gemini CLI so every thread and assistant shares one persistent brain, one decision ledger, synced repo wikis, and the same playbooks. Drop [`templates/AGENTS.md`](templates/AGENTS.md) at your project root and index [`skills/`](skills/) via `augmem sync-repo` to activate the complete self-maintaining protocol.

## Linux quickstart

**98.0% (490/500) on LongMemEval-S** for the [hosted system](#hosted-longmemeval-s-results) (the retrieval engine and rank-16 LoRA adapter are now bundled directly in `v0.5.0`; the hosted score also used a Claude reader). The local example below tests retrieval locally.

### Option A — Prebuilt `v0.5.0` release (Linux, macOS, Windows, PyPI, Docker)

Prebuilt `v0.5.0` archives and `SHA256SUMS` are published for Linux (`x86_64`, `aarch64`), macOS (`aarch64` Apple Silicon, `x86_64`), and Windows (`x86_64`) on the [GitHub Releases page](https://github.com/augmentation-ai/augmem/releases/tag/v0.5.0), alongside `pip install augmem` ([PyPI](https://pypi.org/project/augmem/)) and `ghcr.io/augmentation-ai/augmem:0.5.0` (or compile locally via [Option B](#option-b--build-from-source)).

For Linux `x86_64`:

```bash
mkdir -p "$HOME/.augmem" && cd "$HOME/.augmem" &&
curl -fsSLO https://github.com/augmentation-ai/augmem/releases/download/v0.5.0/augmem-v0.5.0-x86_64-unknown-linux-gnu.tar.gz &&
echo '6a9a9bd2476fc3209edaca5fe9aa314f0f5763e5805752ac92dda968e62e84d2  augmem-v0.5.0-x86_64-unknown-linux-gnu.tar.gz' | sha256sum -c - &&
tar -xzf augmem-v0.5.0-x86_64-unknown-linux-gnu.tar.gz
```

Verify the installed binary and initialize your local store in seconds (zero external downloads required for lexical + governance quickstart):

```bash
./augmem --version
./augmem seed-rules --store "$HOME/.augmem/memory.store"
./augmem board --store "$HOME/.augmem/memory.store"
```

All `v0.5.0` prebuilt platforms (`SHA256SUMS` on [v0.5.0 release](https://github.com/augmentation-ai/augmem/releases/tag/v0.5.0)):

| Platform | Archive |
|---|---|
| Linux `x86_64` | [`augmem-v0.5.0-x86_64-unknown-linux-gnu.tar.gz`](https://github.com/augmentation-ai/augmem/releases/download/v0.5.0/augmem-v0.5.0-x86_64-unknown-linux-gnu.tar.gz) |
| Linux `aarch64` | [`augmem-v0.5.0-aarch64-unknown-linux-gnu.tar.gz`](https://github.com/augmentation-ai/augmem/releases/download/v0.5.0/augmem-v0.5.0-aarch64-unknown-linux-gnu.tar.gz) |
| macOS Apple Silicon (`aarch64`) | [`augmem-v0.5.0-aarch64-apple-darwin.tar.gz`](https://github.com/augmentation-ai/augmem/releases/download/v0.5.0/augmem-v0.5.0-aarch64-apple-darwin.tar.gz) |
| macOS Intel (`x86_64`) | [`augmem-v0.5.0-x86_64-apple-darwin.tar.gz`](https://github.com/augmentation-ai/augmem/releases/download/v0.5.0/augmem-v0.5.0-x86_64-apple-darwin.tar.gz) |
| Windows `x86_64` | [`augmem-v0.5.0-x86_64-pc-windows-msvc.zip`](https://github.com/augmentation-ai/augmem/releases/download/v0.5.0/augmem-v0.5.0-x86_64-pc-windows-msvc.zip) |
| Python SDK (`PyPI`) | `pip install augmem` |
| Docker (`GHCR`) | `docker run -i --rm -v augmem-data:/data ghcr.io/augmentation-ai/augmem:0.5.0 --store /data/memory.store` |

For local embedding weights and the Python quickstart example (`examples/quickstart.py`), clone the `v0.5.0` source repo and run `./scripts/fetch-models.sh` (or `./scripts/fetch-models.ps1` on Windows), then `PYTHONPATH=./python/src AUGMEM_BIN="$HOME/.augmem/augmem" python3 examples/quickstart.py`.

### Check the evidence

The `v0.5.0` source includes the benchmark evidence. With Git and Python installed, run this once in a directory where `augmem-proof` does not yet exist. It downloads a shallow copy of the release tag and runs the verifier locally.

```bash
git clone --depth 1 --branch v0.5.0 https://github.com/augmentation-ai/augmem.git augmem-proof && python3 augmem-proof/bench/longmemeval-s-20261212/verify.py
```

Expect `Overall 490/500 98.00%`. The [proof files](bench/longmemeval-s-20261212/README.md) include [verify.py](bench/longmemeval-s-20261212/verify.py) for offline verification and [regrade.py](bench/longmemeval-s-20261212/regrade.py) for optional paid grading with the official evaluator. The offline check verifies the file hashes and recounts the saved labels.

For the commands below, add the installed binary to this shell’s path with `export PATH="$HOME/.augmem:$PATH"`. Run repository scripts from the root of the `augmem-proof` checkout.

### Connect an MCP client

Use stdio for local access. Encryption at rest and HTTP bearer authentication are opt-in. See [the security policy](SECURITY.md) before sharing a machine or enabling HTTP.

```bash
# Claude Code
claude mcp add augmem -- ~/.augmem/augmem --mcp --store ~/.augmem/memory.store

# OpenAI Codex CLI
codex mcp add augmem -- ~/.augmem/augmem --mcp --store ~/.augmem/memory.store

# Gemini CLI
gemini mcp add augmem ~/.augmem/augmem --mcp --store ~/.augmem/memory.store
```

- **Cursor / Windsurf / Claude Desktop / Cline / Zed:** use the client-specific JSON config from [INTEGRATIONS.md](INTEGRATIONS.md) or [`templates/`](templates/).
- **macOS & Windows:** `scripts/fetch-models.sh` works natively on macOS (`shasum -a 256` / `python3` fallback), and `scripts/fetch-models.ps1` (`Get-FileHash -Algorithm SHA256`) supports Windows PowerShell. Build natively on macOS/Windows from source with `scripts/build.sh`. From the repository root the same build is `cargo build --locked --release --manifest-path engine/Cargo.toml --features v3-monolith --bin augmem` (there is no root `Cargo.toml`). Multi-platform archives are produced by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a maintainer dispatches the workflow for the release tag with the approved SDK hashes.

## Live Demo Video (103s, 1080p)

- **Watch / download:** [`augmem-v0.1.0-live-hub-demo.mp4`](https://github.com/augmentation-ai/augmem/releases/download/v0.1.0/augmem-v0.1.0-live-hub-demo.mp4) (1080p, 30 fps, `faststart` MP4)
- The video shows three clients sharing one store, updating earlier decisions and retrieving notes across sessions.

## What's included, and what's not

This repository is the **complete local memory engine and zero-LLM self-maintaining operating layer**: the native Rust core, bundled rank-16 Nomic LoRA adapter (`adapters/augmem-t11-adapter.safetensors`), Git/GitHub wiki-in-memory ingestion (`sync-repo`), native governance & invariants board (`decide`, `pin`, `bootstrap`, `board`, `compact-now`, `seed-rules`), zero-LLM self-maintenance (`upkeep`, blind restore `drill`, one-command `maintain` + systemd timer templates), cross-agent async messaging (`dm`, `handoff`), 22 zero-token deterministic scripted tools (`tools` / `scripted_tools_list` / `scripted_tools_run`), 12 clean-room agent playbooks (`skills/` + `templates/AGENTS.md`), MCP `stdio` server (14 built-in tools + optional `vault_use`), Python client, and IDE integration templates. That includes:

- Hybrid retrieval (BM25 + dense vectors + bundled rank-16 LoRA adapter, fused, optional cross-encoder rerank, `--profile production` preset).
- Write-time organisation & governance: namespaces, classes, additive supersession with automatic conflict guards, pinned rules, session bootstrap, 6-invariant health board, provenance on every record, and a built-in secret guard that refuses credential-shaped saves.
- Repository knowledge in memory: `sync-repo` chunks Markdown docs/wikis, `SKILL.md` playbooks, and git digests directly into memory with zero LLM calls.
- Deterministic zero-token deterministic scripted tools engine (`falsify`, `paired_delta`, `ab_ci`, `mde`, `stats`, `debug.replay`, `debug.diagnose`, `debug.autopsy`) with cryptographic SHA-256 receipts.
- One local store file, loopback by default, zero telemetry, zero LLM calls in the retrieval/memory path, and no persistent daemon.
- The open-source memory engine and adapter used in our [hosted benchmark](bench/longmemeval-s-20261212/).

What stays separate: multi-tenant hosted sync, hosted connectors, and team billing at `augmentationai.com`.

## Hosted LongMemEval-S results

**98.0% (490/500) on LongMemEval-S**, self-reported on December 12, 2026. Augmentation AI retrieved and packed the evidence. Claude (`claude-opus-5-5`) answered. The unmodified official `evaluate_qa.py` graded every answer using `gpt-4o-2024-08-06`.

We pre-registered a miss-study. We used Lab-233 errors to design the fixes and never tuned on Fresh-267. We scored **228/233 on Lab** and **262/267 on Fresh**. The earlier reader scored 473/500 (94.6%). We gained 21 and lost four on the same IDs. We kept both known label issues among the ten misses and fell short of our 98.8% target.

This measures our hosted system, including a private encoder adapter and the reader. The public download provides the engine for local retrieval tests.

[Check the 500 labels, download the answers or re-grade them](https://github.com/augmentation-ai/augmem/tree/main/bench/longmemeval-s-20261212).

### Reproducible 500-question LongMemEval-S retrieval command (`$0.00`, zero API keys)

Verify local hybrid retrieval directly on your own machine (zero proprietary adapter weights, zero API keys, nothing leaves your host):

```bash
export AUGMEM_BIN="$HOME/.augmem/augmem"
curl -fLO https://huggingface.co/datasets/xiaowu0162/longmemeval-cleaned/resolve/main/longmemeval_s_cleaned.json
PYTHONPATH=./python/src python3 bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 500 --k 10 --out retrieval-500.jsonl --resume
```

More on the [encoder adapter](MODELS.md) and [benchmark methods](https://augmentationai.com/benchmarks/).

## Quickstart & Python Client

### Option B — Build from source

On Debian or Ubuntu, install the build prerequisites as root.

```bash
apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git build-essential pkg-config python3 python3-venv
```

Install [rustup](https://rustup.rs/) as your regular user, then build in a fresh directory.

The build needs Rust `1.100.1+` (`rust-toolchain.toml` pins `1.100.1`; `candle-core 0.11.1` does not compile on 1.89), Python 3.9+, and several GB of free disk space. Automated multi-platform archives for Linux, Windows (`x86_64-pc-windows-msvc`), and macOS (`arm64` / `x64`) are produced by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a maintainer dispatches the workflow for the release tag with the approved SDK hashes.

```bash
git clone --depth 1 --branch v0.5.0 https://github.com/augmentation-ai/augmem.git && cd augmem
scripts/build.sh                 # first build produces target/release/augmem
export AUGMEM_BIN="$PWD/target/release/augmem"
scripts/fetch-models.sh          # Linux/macOS (Windows PowerShell: .\scripts\fetch-models.ps1)
PYTHONPATH=./python/src python3 examples/quickstart.py
```

```text
'what breed is my dog?'      -> My dog Biscuit is a beagle and loves carrots.
'when is standup?'           -> Team standup is every Tuesday at 9am.
'where do I live?'           -> I moved to Lisbon in March 2024.
```

### Python API

```python
from augmem import Memory

with Memory(store="./my.store") as mem:        # starts a loopback engine on a free port
    receipt = mem.store("Alex prefers window seats.", namespace="user/prefs")
    hits = mem.search("seat preference?", k=3)  # -> [Hit(id, score, text, namespace)]
    record = mem.retrieve(hits[0].id)           # full record with provenance fields
```

`Memory(url="http://127.0.0.1:7500")` connects to an engine you run yourself (`target/release/augmem start --store PATH --port 7500`). The client refuses non-loopback URLs and does not follow redirects or use proxy settings. The HTTP interface has no authentication unless you set a bearer token (`--auth-token-file`, `AUGMEM_AUTH_TOKEN_FILE`, or `AUGMEM_AUTH_TOKEN`). Loopback is not a per-user boundary, so do not run it unauthenticated on a shared host (see [SECURITY.md](SECURITY.md)).

## MCP & IDE Integrations

The binary speaks the [Model Context Protocol](https://modelcontextprotocol.io/specification/2025-06-18) (revision `2025-06-18`) on stdin/stdout. It does not open a port in this mode. Ready-to-paste configs for **Claude Code, Claude Desktop, Cursor, Windsurf, Gemini CLI, Cline/Roo Code, OpenAI Codex CLI, and Zed** live in [INTEGRATIONS.md](INTEGRATIONS.md) and [`templates/`](templates/), alongside an MCP Registry manifest in [`server.json`](server.json).

`augmem init --client claude|cursor|codex|windsurf` writes the MCP config for that client. Pass `--store` (the default path is `/var/lib/augmem/memory.store`) and use `--dry-run` to preview. Details are in [INTEGRATIONS.md](INTEGRATIONS.md).

`--mcp` is the command, so it comes first:

```bash
augmem --mcp --store ~/.augmem/memory.store
```

### Docker / OCI Container Persistence

Always mount persistent storage at `/data` when running `ghcr.io/augmentation-ai/augmem` with `--rm`; without a volume or bind mount, the container's writable layer is discarded when it stops. The v0.5.0 MCP Registry manifest declares a named volume by default, bundles `adapters/augmem-t11-adapter.safetensors` alongside `/usr/local/bin/augmem`, includes `git` for `sync-repo`, and ships the 12 clean-room playbooks under `/usr/share/augmem/skills/`. For direct Docker runs, specify the mount explicitly.

```bash
# Use the default named volume
docker run -i --rm \
  --mount type=volume,src=augmem-data,dst=/data \
  ghcr.io/augmentation-ai/augmem:0.5.0 --store /data/memory.store

# Linux host bind mount: match your host UID so uid 1000 does not hit EACCES against uid 10001
mkdir -p ~/.augmem && chmod 700 ~/.augmem
docker run -i --rm \
  --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$HOME/.augmem,dst=/data" \
  ghcr.io/augmentation-ai/augmem:0.5.0 --store /data/memory.store
```

If you prefer keeping the default container user (`10001:10001`) with a host directory, point `--mount` at a dedicated `0700` folder recursively owned by `10001:10001` (`sudo chown -R 10001:10001 /path/to/augmem-data`, including existing `memory.store/store.mdbx`). Never run the container as `root` (`uid 0`).

`tools/list` advertises 14 built-in tools (plus optional `vault_use` when `AUGVAULT_SOCKET` is configured):

| Tool | Use it for |
|---|---|
| `memory_context` | Hybrid dense + BM25 retrieval (same scoped pipeline as HTTP `/context`). Pass `query` (required) and optionally `k`, `ns`, and `render` (`v2` or `v3`). |
| `memory_save` | Write one record (automatically embedded when local `nomic-embed-text-v1.5` weights are present). Requires `namespace` and `content`. |
| `memory_query` | Lexical BM25 only. This is not the hybrid pipeline. |
| `memory_bootstrap` | Deterministic zero-LLM session-start priming packet (`pinned` rules, active `decisions`, synced `wiki/*`, `skills/*`, `git/*`, recent `lessons/`). |
| `memory_decide` | Binding decision ledger with automatic conflict guard and additive `Supersedes` chains. |
| `memory_pin` | Idempotent standing rules in `pinned`. |
| `memory_board` | 6-invariant zero-LLM Memory Board (integrity, secret hygiene without printing values, decision hygiene, duplicates, wiki coverage, encryption posture). |
| `memory_upkeep` | Deterministic `Supersedes` graph linking + reversible exact-duplicate demotion (never deletes history or touches `pinned`/`skills/*`). |
| `memory_dm` | Caller-attributed async cross-agent messaging in `dm/<recipient>` (`send` / `inbox`) with SHA-256 content receipts. |
| `memory_handoff` | Structured cross-session handoff packets in `handoffs/<topic>`. |
| `memory_rate` | Reversible auto-learning recall ratings (`rate`, `undo`, `reset`, `inspect`) with deterministic importance replay and project scoping. |
| `memory_sync_repo` | Index a local Git repo's Markdown docs, `SKILL.md` playbooks, and recent git commit digests into memory (zero LLM calls, secret-guarded, project-scoped; requires `--mcp-root` or `AUGMEM_MCP_ROOT`). |
| `scripted_tools_list` | List all 22 deterministic zero-token scripted tools or fetch one tool's JSON input schema. |
| `scripted_tools_run` | Execute one deterministic zero-token scripted tool (`falsify`, `paired_delta`, `ab_ci`, `mde`, `stats`, `debug.replay`, `debug.diagnose`, `debug.autopsy`, etc.) with SHA-256 input/output receipts (optional `root` file reads require `--mcp-root` / `AUGMEM_MCP_ROOT`). |

**Zero-config dense retrieval:** After running `scripts/fetch-models.sh` (or `scripts/fetch-models.ps1` on Windows), `augmem --mcp --store ~/.augmem/memory.store` automatically finds `nomic-embed-text-v1.5` under `[$AUGMEM_MODELS, <exe_dir>/models, ./models, ~/.augmem/models]` and runs full hybrid dense + BM25 search with zero environment variables. Optional overrides use `AUGMEM_*` (`AUGMEM_MODELS`, `AUGMEM_ENCODER`, `AUGMEM_MODEL_PATH`, `AUGMEM_TOKENIZER_PATH`, `AUGMEM_DIM`).

## At-Rest Encryption & Atomic Key Rotation (shipped in `v0.3.0`)

`augmem` supports opt-in per-page authenticated encryption at rest (`augmem.dbf v2`, `XChaCha20-Poly1305` + `Argon2id` or 256-bit key files / OS Keychain) while staying 100% compatible with existing unencrypted `v1` stores. All key material implements `ZeroizeOnDrop` with dedicated page-aligned best-effort `mlock`/`munlock` (and Linux `MADV_DONTDUMP`) and never leaves the local engine process.

```bash
# Generate an owner-only (0600) 256-bit key file (never prints key bytes)
augmem keygen --out ~/.augmem/store.key

# Atomically encrypt an existing v1 store offline (stop the engine first)
augmem rekey --store ~/.augmem/memory.store --from-plaintext --new-key-file ~/.augmem/store.key
# (Equivalent: augmem encrypt-store --store ~/.augmem/memory.store --key-file ~/.augmem/store.key)

# Atomically rotate to a new key, passphrase, or OS Keychain slot (rotates KEK/DEK/store_uuid/nonces)
augmem rekey --store ~/.augmem/memory.store \
  --old-key-file ~/.augmem/store.key \
  --generate-new-key ~/.augmem/store.key.next

# Or rotate to an Argon2id passphrase, or back to plaintext v1 when needed
augmem rekey --store ~/.augmem/memory.store --old-key-file ~/.augmem/store.key.next --new-passphrase-file ~/.augmem/pass.txt
augmem rekey --store ~/.augmem/memory.store --old-passphrase-file ~/.augmem/pass.txt --to-plaintext

# Run MCP or HTTP against an encrypted store (or pass --keychain instead of --key-file)
augmem --mcp --store ~/.augmem/memory.store --key-file ~/.augmem/store.key.next
```

Full cryptographic specification, threat model, and OS Keychain design: [SECURITY.md](SECURITY.md) and [`docs/ADR-0002-os-keychain-and-android-keystore.md`](docs/ADR-0002-os-keychain-and-android-keystore.md).

## Reproducing the Benchmark

Three clean-checkout verification paths are documented in full in [`bench/README.md`](bench/README.md):

### Path A — Historical offline Cryptographic Receipt Verification ($0)

Verify pinned SHA-256 commitments, exact counts, Wilson 95% confidence intervals, and open-core disclosures from [`bench/receipts/`](bench/receipts/README.md) with zero external dependencies:

```bash
python3 bench/verify_receipts.py
```

### Path B — Standalone Open-Source Local Retrieval Check ($0, fully local)

No API keys, nothing leaves the machine. Download the pinned LongMemEval-S cleaned dataset, obtain or build the `augmem` binary, fetch local open embedding weights, and run a **1-question smoke check** before launching a 20-question or full 500-question run:

```bash
# 1. Download the pinned LongMemEval-S cleaned dataset
curl -fLO https://huggingface.co/datasets/xiaowu0162/longmemeval-cleaned/resolve/main/longmemeval_s_cleaned.json

# 2. Build from source
./scripts/build.sh
# Equivalent direct cargo build:
#   CARGO_TARGET_DIR=./target cargo build --locked --release --manifest-path engine/Cargo.toml --features v3-monolith --bin augmem

# 3. Fetch local open embedding weights (nomic-embed-text-v1.5)
./scripts/fetch-models.sh

# 4. Run a 1-question smoke check first
AUGMEM_BIN=./target/release/augmem PYTHONPATH=./python/src \
  python3 bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 1 --k 10 --out retrieval-smoke1.jsonl

# 5. Scale up to 20 questions or the full 500-question run (with resume)
AUGMEM_BIN=./target/release/augmem PYTHONPATH=./python/src \
  python3 bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 500 --k 10 --out retrieval-500.jsonl --resume
```

This builds a fresh store per question from that question's haystack and reports `recall_any@k` (plus `refused_credential_sessions` from the built-in secret guard). It measures standalone open-source retrieval recall, not the end-to-end QA score.

### Path C · Verify hosted answers

Run `python3 bench/longmemeval-s-20261212/verify.py` offline to recompute the 98.0% score. [Re-grading](bench/longmemeval-s-20261212/) requires an external judge and incurs charges.

## Layout

| Path | What |
|---|---|
| `engine/` | the engine crate (`augmem` binary): store, index, wire, MCP, CLI |
| `v3/src/` | evidence ledger, evaluation and knowledge modules compiled into the engine |
| `encoder/rust/` | in-process `nomic-embed-text-v1.5` inference (`candle`) |
| `models-rs-kalm-ssd/`, `vendor/` | optional KaLM reranker and model runtime |
| `python/` | `augmem` Python client |
| `templates/`, `INTEGRATIONS.md`, `server.json` | copy-paste MCP client configs & MCP Registry manifest |
| `bench/`, `examples/`, `scripts/` | benchmark helpers, examples, build/test/fetch (`fetch-models.sh` + `fetch-models.ps1`) |

## Development

```bash
scripts/check.sh     # cargo fmt --check, then clippy -D warnings
scripts/build.sh
scripts/test.sh
```

Contributions need a Developer Certificate of Origin sign-off on every commit (`git commit -s`). See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md). Release notes: [v0.1.0](RELEASE-NOTES-v0.1.0.md), [v0.2.0](RELEASE-NOTES-v0.2.0.md), [v0.3.0](RELEASE-NOTES-v0.3.0.md), [v0.3.1](RELEASE-NOTES-v0.3.1.md), [v0.3.2](RELEASE-NOTES-v0.3.2.md), [v0.5.0](RELEASE-NOTES-v0.5.0.md), and [CHANGELOG.md](CHANGELOG.md).

## Support the project

If `augmem` helps your agents keep context across sessions, please [**drop us a star on GitHub**](https://github.com/augmentation-ai/augmem) — every star helps other developers find local-first, zero-LLM agent memory.

## Privacy

augmem keeps your data in one local file and sends nothing anywhere: no telemetry, no analytics, loopback only. Full policy: [PRIVACY.md](PRIVACY.md).

## Licence

Copyright (C) 2026 2821478 ALBERTA INC. (operating as Augmentation AI).

Unless marked otherwise, project-authored `augmem` code is available under the [GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`), which permits commercial use under its terms. A separate commercial agreement is available for the portions 2821478 ALBERTA INC. is authorized to license on different terms — see [LICENSING.md](LICENSING.md) or email `admin@augmentationai.com`. Third-party components and model artifacts remain under their identified licences.

Model weights are third-party and are **not** included. See [MODELS.md](MODELS.md) for each one's licence, especially the note on the optional KaLM reranker.

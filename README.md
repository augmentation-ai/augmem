# augmem

[AugMem v0.6.0 opt-in Pure-AugLang candidate](RELEASE-NOTES-v0.6.0.md) - [Source](augmem-pure-auglang/src/README.md) - [Installation](augmem-pure-auglang/INSTALL.md) - [Qualification](augmem-pure-auglang/QUALIFICATION.md)

[![Official MCP Registry v0.5.4](https://img.shields.io/badge/Official%20MCP%20Registry-v0.5.4-1967ac.svg)](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.augmentation-ai%2Faugmem/versions/latest)
[![GitHub MCP Search](https://img.shields.io/badge/GitHub%20MCP-Search-1967ac.svg)](https://github.com/mcp?search=augmem)
[![PyPI v0.5.6](https://img.shields.io/badge/PyPI-v0.5.6-1967ac.svg)](https://pypi.org/project/augmem/)
[![Rust v0.5.4](https://img.shields.io/badge/Rust-v0.5.4-1967ac.svg)](https://github.com/augmentation-ai/augmem/releases/tag/v0.5.4)
[![Verification Briefs](https://img.shields.io/badge/Verification-Briefs-1967ac.svg)](https://augmentationai.com/security/#verification)

**Listed In & Verified Registries:**

[![Listed in Awesome MCP Servers](https://sagargupta.online/awesome-mcp-servers/badge.svg)](https://github.com/Sagargupta16/awesome-mcp-servers)
[![Hugging Face](https://img.shields.io/badge/Hugging%20Face-AugmentationAI%2Faugmem-ffcc4d.svg)](https://huggingface.co/AugmentationAI/augmem)
[![Glama](https://img.shields.io/badge/Glama-Listed-1967ac.svg)](https://glama.ai/mcp/servers/@augmentation-ai/augmem)
[![LibHunt](https://img.shields.io/badge/LibHunt-Listed-1967ac.svg)](https://www.libhunt.com/r/augmem)
[![DevHunt](https://img.shields.io/badge/DevHunt-Listed-1967ac.svg)](https://devhunt.org/tool/augmem-auglang-augur)
[![Freshcode](https://img.shields.io/badge/Freshcode-Listed-1967ac.svg)](https://freshcode.club/projects/augmem)

[Install the engine](#linux-quickstart) | [Set up MCP](MCP-QUICKSTART.md) | [Check the benchmarks](https://augmentationai.com/benchmarks/) | [Release Dossier](https://augmentationai.com/news/auglang-v3-0-0-and-sovereign-stack/) | [Full dossier](https://augmentationai.com/llms-full.txt)

**One memory for the assistants you already use.** Save a decision once. Search it from Python, your editor or a new chat. The native Rust engine stores and searches locally with keyword and vector retrieval. Storage and search require no generative model calls.

If this saves you setup time, [star augmem on GitHub](https://github.com/augmentation-ai/augmem) and share your use case.

## Release status: Live vs. Pure-AugLang v3.0.0 candidate

| Track | Status | Highlights |
| --- | --- | --- |
| **Rust engine `v0.5.4` / Python client `v0.5.5`** | **LIVE** (default) | Hosted LongMemEval-S **98.0% (490/500)** and held-out Fresh-267 **98.13% (262/267)** (self-reported, unmodified `evaluate_qa.py`, `gpt-4o-2024-08-06` grader, Claude reader; see [Hosted LongMemEval-S results](#hosted-longmemeval-s-results) for open-core scope). |
| **Pure-AugLang `v0.6.0` runtime** (`augmem-pure-auglang/`) | **OFFLINE-SEALED / cutover HOLD** | Single-binary local engine built with [AugLang v3.0.0](https://github.com/augmentation-ai/auglang/releases/tag/v3.0.0) (sole `libc.so.6`, `0` RPATH/RUNPATH, `0` IPv4 literals). **100K-record milestone (`322 KiB`, `329,480` B):** `176.47 MB` store in `28.2 MiB` RSS, `171 ms` warm audit, `1.24 ms` p50 repeat recall (`797 req/s`), `SIGKILL` zero-loss recovery. **Hardened source (`350 KiB`, `358,312` B):** PIE/NX/Full RELRO/`BIND_NOW`/Canary/`FORTIFY`/`SIGPIPE=IMMUNE`, `70/70` `k=50` parity (`DIFFS=0`). **Offline retrieval:** `470/470 (100%)` LongMemEval-S Recall@50 in `4.56 s`; surgical micro-packing `466/470 (99.15%)` gold sessions in `4 KiB` (~1,000 tokens); `7.8 us/Q` (`8 KiB`) / `8.3 us/Q` (`4 KiB`) deterministic grounding diff. **`scale-turbo-07` (`353.8 KiB` / `362,288` B, **45.57x smaller** than unpacked Rust `v0.5.4` `16.51 MB`):** Full RELRO (`BIND_NOW` + `NOW PIE`), `250K` / `835.5 MB` JSON miss **`p95=31.59 ms`**, SSE miss **`p95=41.49 ms`** (`<120 ms` PASS across standard, swap & restore), hits **`2.12/2.03 ms`**, `240/240` concurrent max **`42.96 ms`** (`foreign=0`), **`70/70` `k=50` parity (`DIFFS=0`)**, **`71/71` mutants**, `480/480` CAS. Cutover remains on hold pending official `490/500` end-to-end QA and owner authorization. |

## Demo showcase

[![Six models repair one Rust bug](https://i.ytimg.com/vi/JrXZK6kx014/hqdefault.jpg)](https://youtu.be/JrXZK6kx014)

**[Six models repair one Rust bug](https://youtu.be/JrXZK6kx014)**  
Augur, Neon, MiniMax, Z.ai, Astra and DeepSeek work through a packet rollover bug. Follow a changed rule into the fix, 12 passing tests and an independent check of 458,752 cases.

[![One bakery, four assistants](https://i.ytimg.com/vi/M8pCfC6Hpy8/hqdefault.jpg)](https://youtu.be/M8pCfC6Hpy8)

**[One bakery, four assistants](https://youtu.be/M8pCfC6Hpy8)**  
Save a flower preference and a flour order, change both, then open a fresh chat. Watch it find white orchids and Valley Flour and decline to invent a phone number.

[Original v0.1.0 Live Hub Demo](https://github.com/augmentation-ai/augmem/releases/download/v0.1.0/augmem-v0.1.0-live-hub-demo.mp4) | Three clients share a store and revisit a decision.

The films replay isolated work in the Console. The bakery uses synthetic data and a relevance filter. Reminders, messages, sign-in and the device map are illustrations. The Rust repair is a learning candidate. The films do not measure network speed or train model weights.

## Pick an interface

| Goal | Start with |
| --- | --- |
| Share project decisions across assistants | Connect your MCP clients to the same local store over stdio. |
| Build a Python app | Install the [client](https://pypi.org/project/augmem/) and the v0.5.4 native engine separately. |
| Inspect a change | Open a record by ID to compare the original with its correction. |
| Check a regression | Run `augmem tools list` for the available scripted tools. |

## What's new in v0.5.4

See the [upgrade notes](RELEASE-NOTES-v0.5.4.md) for Track 4 IPC/release hardening, digest-pinned container builds, vector migration, encrypted restore verification, automatic skills and [client hooks](plugins/README.md).

- **Bundled Custom LoRA Adapter, Production Ranking & Auto-Learning Loop:** Ships `adapters/augmem-t11-adapter.safetensors` (`2.3 MiB`, SHA-256 `f8b04b8404d36ab277d842caaf8a81cb5cd9fff155c4287d27770721f1800a5e`) right in the repository and release bundle with automatic discovery (`AUGMEM_NO_ADAPTER=1` to disable). Pass `--profile production` (`AUGMEM_PROFILE=production`) to activate full multi-lane retrieval (`BM25 k1=0.8/b=0.5`, temporal lanes, window filter, `RECALL_V2` correction/diversity/abstention, namespace family cap + MMR, live FSRS recall feedback, evidence checks & receipts, and KaLM rerank support), plus reversible result ratings (`augmem rate` / MCP `memory_rate` - `rate|inspect|undo|reset`).
- **Git & GitHub Wiki-in-Memory + Auto-Triggering Skills (`augmem sync-repo` / MCP `memory_sync_repo`):** Indexes any local Git repo or public `https://` GitHub repository section-by-section with heading breadcrumbs (`File.md Section  H1 > H2 > H3`) into `wiki/<slug>`, each `SKILL.md` playbook verbatim into its own `skills/<skill-slug>` namespace (exposed natively as MCP `prompts/list` prompts with automatic `A skill applies:` trigger hints on matching queries), and recent `git log` digests into `git/<slug>` - zero LLM calls, content-hash idempotent, with inline secret refusal. Agents can also author or upgrade new `skills/<slug>` playbooks directly in memory via `memory_save`.
- **Native Zero-LLM Governance & Invariants Layer (`decide`, `pin`, `bootstrap`, `board`, `compact-now`):**
  - `augmem decide` / `memory_decide`: Binding decision ledger with automatic **Decision Conflict Guard** and additive `Supersedes` chains.
  - `augmem pin` / `memory_pin`: Permanent standing rules in `pinned`.
  - `augmem bootstrap` / `memory_bootstrap`: Deterministic session-start priming packet (pinned rules, active decisions, synced wikis/skills/git digests, recent lessons).
  - `augmem board` / `memory_board`: 7-invariant zero-LLM **Memory Board** (store integrity, secret hygiene without ever printing secret values, decision conflicts, duplicates, wiki coverage, encryption posture, vector compatibility).
  - `augmem compact-now`: Lossless `<4 KB` `NOW.md` rolling compactor with mechanical receipt token conservation.
- **22 deterministic (no model calls) scripted tools (`augmem tools` / MCP `scripted_tools_list`, `scripted_tools_run`):** Pure Rust statistical, evaluation, and debugging scripted tools with SHA-256 input/output receipts (`ab_ci`, `armplan`, `autopsy`, `debug.autopsy`, `debug.diagnose`, `debug.diff_era`, `debug.replay`, `debug.watch`, `delta`, `falsify`, `forge_suggest`, `judgecal`, `calibrated_verdict`, `knobs`, `mde`, `mirror`, `paired_delta`, `reach`, `slatecensus`, `srs_due`, `srsknobs`, `stats`; `augmem tools doctor` runs the built-in parity self-check from the CLI).

```bash
# 1. Seed the 6 standing Perfect Memory operating rules + index any Git/GitHub repo's docs, skills, and git log
augmem seed-rules --store ~/.augmem/memory.store
augmem sync-repo . --store ~/.augmem/memory.store

# 2. Record conflict-guarded decisions & send cross-agent DMs/handoffs
augmem decide "Ship local-first AGPL-3.0 memory with bundled LoRA adapter." --store ~/.augmem/memory.store
augmem dm send --to codex --from claude --text "v0.5.4 ready for verification" --store ~/.augmem/memory.store

# 3. Prime any new agent session & run full zero-LLM self-maintenance (upkeep + blind restore drill + 7-invariant board)
augmem bootstrap --store ~/.augmem/memory.store
augmem maintain --store ~/.augmem/memory.store --repo . --board-out BOARD.md

# 4. Run deterministic (no model calls) statistical & debugging scripted tools
augmem tools list
augmem tools doctor
```

> **Designed to pair with an agent IDE:** `augmem` is the standalone memory engine and zero-LLM operating layer - pair it over native MCP (`stdio`) with an agent IDE or MCP host such as **Cloudroom**, Claude Code, OpenAI Codex CLI, Cursor, Windsurf, or Gemini CLI so every thread and assistant shares one persistent brain, one decision ledger, synced repo wikis, and the same playbooks. Drop [`templates/AGENTS.md`](templates/AGENTS.md) at your project root and index [`skills/`](skills/) via `augmem sync-repo` to activate the complete self-maintaining protocol.

## Linux quickstart

**98.0% (490/500) on LongMemEval-S** was measured on the [hosted system](#hosted-longmemeval-s-results) with Claude as the answer reader. This score measures end-to-end answering. The local quickstart tests retrieval only.

### Option A - Prebuilt release for Linux x86_64

Use Bash, curl, GNU coreutils, tar and Python 3.9+ on a glibc system. Download the latest verified release archive and `SHA256SUMS` from the [GitHub Releases page](https://github.com/augmentation-ai/augmem/releases) (or compile `v0.5.4` locally via [Option B](#option-b---build-from-source)).

```bash
mkdir -p "$HOME/.augmem" && cd "$HOME/.augmem" &&
base=https://github.com/augmentation-ai/augmem/releases/download/v0.5.4 &&
archive=augmem-v0.5.4-x86_64-unknown-linux-gnu.tar.gz &&
curl -fsSLO "$base/SHA256SUMS" &&
echo "cbf01d327de7c10e3f28232993fe5029feb342936973e40ef108b273d34a806f  SHA256SUMS" | sha256sum -c - &&
curl -fsSLO "$base/$archive" &&
grep -F "  $archive" SHA256SUMS | sha256sum -c - &&
tar -xzf "$archive"
```

In the same shell, fetch the public embedding weights, then run the example with the bundled Python client.

```bash
./scripts/fetch-models.sh
PYTHONPATH=./python/src AUGMEM_BIN="$PWD/augmem" python3 examples/quickstart.py
```

The example saves three notes in a temporary store. Look for a beagle, Tuesday at 9am and Lisbon.

### Check the evidence

The v0.5.4 source includes the benchmark evidence. With Git and Python installed, run this once in a directory where `augmem-proof` does not yet exist. It downloads a shallow copy of the release tag and runs the verifier locally.

```bash
git clone --depth 1 --branch v0.5.4 https://github.com/augmentation-ai/augmem.git augmem-proof && python3 augmem-proof/bench/longmemeval-s-20261212/verify.py
```

Expect `Overall 490/500 98.00%`. The [proof files](bench/longmemeval-s-20261212/README.md) include [verify.py](bench/longmemeval-s-20261212/verify.py) for offline verification and [regrade.py](bench/longmemeval-s-20261212/regrade.py) for optional paid grading with the official evaluator. The offline check verifies the file hashes and recounts the saved labels.

For the commands below, add the installed binary to this shell's path with `export PATH="$HOME/.augmem:$PATH"`. Run repository scripts from the root of the `augmem-proof` checkout.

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

## What's included, and what's not

This repository is the **complete local memory engine and zero-LLM self-maintaining operating layer**: the native Rust core, bundled rank-16 Nomic LoRA adapter (`adapters/augmem-t11-adapter.safetensors`), Git/GitHub wiki-in-memory ingestion (`sync-repo`), native governance & invariants board (`decide`, `pin`, `bootstrap`, `board`, `compact-now`, `seed-rules`), zero-LLM self-maintenance (`upkeep`, blind restore `drill`, one-command `maintain` + systemd timer templates), cross-agent async messaging (`dm`, `handoff`), 22 deterministic (no model calls) scripted tools (`tools` / `scripted_tools_list` / `scripted_tools_run`), 13 clean-room agent playbooks (`skills/` + `templates/AGENTS.md`), MCP `stdio` server (15 built-in tools + optional `vault_use`), Python client, and IDE integration templates. That includes:

- Hybrid retrieval (BM25 + dense vectors + bundled rank-16 LoRA adapter, fused, optional cross-encoder rerank, `--profile production` preset).
- Write-time organisation & governance: namespaces, classes, additive supersession with automatic conflict guards, pinned rules, session bootstrap, 7-invariant health board, provenance on every record, and a built-in secret guard that refuses credential-shaped saves.
- Repository knowledge in memory: `sync-repo` chunks Markdown docs/wikis, `SKILL.md` playbooks, and git digests directly into memory with zero LLM calls.
- deterministic (no model calls) scripted tools engine (`falsify`, `paired_delta`, `ab_ci`, `mde`, `stats`, `debug.replay`, `debug.diagnose`, `debug.autopsy`) with cryptographic SHA-256 receipts.
- One local store file, loopback by default, zero telemetry, zero LLM calls in the retrieval/memory path, and no persistent daemon.
- A bundled retrieval adapter. See [model details](MODELS.md) for the base encoder and adapter requirements.

What stays separate: multi-tenant hosted sync, hosted connectors, and team billing at `augmentationai.com`.

## Hosted LongMemEval-S results

**LongMemEval-S** | **98.0%** (490/500) overall and **98.13%** (262/267) on held-out Fresh-267. The full set includes development questions. The system handled 78/78 knowledge updates and 30/30 overlapping abstention items.

**Self-reported LongMemEval-S** on hosted augmem with Claude Opus 5.5 as the reader. The unmodified official `evaluate_qa.py` used `gpt-4o-2024-08-06` as grader.

**Open-core scope.** Standalone augmem includes a retrieval adapter. The hosted evaluation uses a separate answer reader and grader. The open-source package alone cannot reproduce the hosted answering pipeline. [Review the methods](https://augmentationai.com/benchmarks/) or [check the published labels](https://github.com/augmentation-ai/augmem/tree/main/bench/longmemeval-s-20261212).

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

### Option B - Build from source

On Debian or Ubuntu, install the build prerequisites as root.

```bash
apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git build-essential pkg-config python3 python3-venv
```

Install [rustup](https://rustup.rs/) as your regular user, then build in a fresh directory.

The build needs Rust `1.100.1+` (`rust-toolchain.toml` pins `1.100.1`; `candle-core 0.11.1` does not compile on 1.89), Python 3.9+, and several GB of free disk space. Automated multi-platform archives for Linux, Windows (`x86_64-pc-windows-msvc`), and macOS (`arm64` / `x64`) are produced by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a maintainer dispatches the workflow for the release tag with the approved SDK hashes.

```bash
git clone --depth 1 --branch v0.5.4 https://github.com/augmentation-ai/augmem.git && cd augmem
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
    record = mem.retrieve(receipt.id)           # full record with provenance fields
```

`Memory(url=loopback_url)` connects to an engine you run yourself (`target/release/augmem start --store PATH --port 7500`). The client refuses non-loopback URLs and does not follow redirects or use proxy settings. The HTTP interface has no authentication unless you set a bearer token (`--auth-token-file`, `AUGMEM_AUTH_TOKEN_FILE`, or `AUGMEM_AUTH_TOKEN`). Loopback is not a per-user boundary, so do not run it unauthenticated on a shared host (see [SECURITY.md](SECURITY.md)).

## MCP & IDE Integrations

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-augmentation-ai-augmem-ada8ed8d/badge.svg)](https://www.tensorblock.co/mcp/servers/github-augmentation-ai-augmem-ada8ed8d)

[Compare server metadata on Glama](https://glama.ai/mcp/servers/augmentation-ai/augmem).

The binary speaks the [Model Context Protocol](https://modelcontextprotocol.io/specification/2025-06-18) (revision `2025-06-18`) on stdin/stdout. It does not open a port in this mode. Ready-to-paste configs for **Claude Code, Claude Desktop, Cursor, Windsurf, Gemini CLI, Cline/Roo Code, OpenAI Codex CLI, and Zed** live in [INTEGRATIONS.md](INTEGRATIONS.md) and [`templates/`](templates/), alongside an MCP Registry manifest in [`server.json`](server.json).

Run `augmem init --client NAME` for Claude Code, Cursor, Codex, Windsurf, Gemini CLI or VS Code. Preview the changes with `--dry-run`. The [integration guide](INTEGRATIONS.md) covers store paths and [client hooks](plugins/README.md).

`--mcp` is the command, so it comes first:

```bash
augmem --mcp --store ~/.augmem/memory.store
```

### Docker / OCI Container Persistence

Build from the current source checkout with Docker BuildKit on Linux amd64 or arm64. The build downloads dependencies. The runtime starts MCP over stdio as UID 10001 with an empty writable volume and no model weights. Connect an MCP client with stdin open and no TTY. The first request is `initialize`, followed by `notifications/initialized` and `tools/list`. For vector search, supply the verified files separately under `/data/models`.

```bash
docker build -t augmem:local .
docker run --rm -i --network none --mount type=volume,src=augmem-local,dst=/data augmem:local
```

The registry descriptor separately targets the v0.5.4 image. Keep `/data` on a named volume or a bind mount to persist it across runs.

```bash
# Use the default named volume
docker run -i --rm \
  --mount type=volume,src=augmem-data,dst=/data \
  ghcr.io/augmentation-ai/augmem:0.5.4 --store /data/memory.store

# Linux host bind mount: match your host UID so uid 1000 does not hit EACCES against uid 10001
mkdir -p ~/.augmem && chmod 700 ~/.augmem
docker run -i --rm \
  --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$HOME/.augmem,dst=/data" \
  ghcr.io/augmentation-ai/augmem:0.5.4 --store /data/memory.store
```

If you prefer keeping the default container user (`10001:10001`) with a host directory, point `--mount` at a dedicated `0700` folder recursively owned by `10001:10001` (`sudo chown -R 10001:10001 /path/to/augmem-data`, including existing `memory.store/store.mdbx`). Never run the container as `root` (`uid 0`).

`tools/list` advertises 15 built-in tools (plus optional `vault_use` when `AUGVAULT_SOCKET` is configured):

| Tool | Use it for |
|---|---|
| `memory_context` | Hybrid dense + BM25 retrieval (same scoped pipeline as HTTP `/context`). Pass `query` (required) and optionally `k`, `ns`, and `render` (`v2` or `v3`). |
| `memory_save` | Write one record (automatically embedded when local `nomic-embed-text-v1.5` weights are present). Requires `namespace` and `content`. |
| `memory_query` | Lexical BM25 only. This is not the hybrid pipeline. |
| `memory_bootstrap` | Deterministic zero-LLM session-start priming packet (`pinned` rules, active `decisions`, synced `wiki/*`, `skills/*`, `git/*`, recent `lessons/`). |
| `memory_decide` | Binding decision ledger with automatic conflict guard and additive `Supersedes` chains. |
| `memory_pin` | Idempotent standing rules in `pinned`. |
| `memory_open` | Read a record by ID. Pass the returned cursor to read the next page. |
| `memory_board` | 7-invariant zero-LLM Memory Board (integrity, secret hygiene without printing values, decision hygiene, duplicates, wiki coverage, encryption posture, vector compatibility). |
| `memory_upkeep` | Deterministic `Supersedes` graph linking + reversible exact-duplicate demotion (never deletes history or touches `pinned`/`skills/*`). |
| `memory_dm` | Caller-attributed async cross-agent messaging in `dm/<recipient>` (`send` / `inbox`) with SHA-256 content receipts. |
| `memory_handoff` | Structured cross-session handoff packets in `handoffs/<topic>`. |
| `memory_rate` | Reversible auto-learning recall ratings (`rate`, `undo`, `reset`, `inspect`) with deterministic importance replay and project scoping. |
| `memory_sync_repo` | Index a local Git repo's Markdown docs, `SKILL.md` playbooks, and recent git commit digests into memory (zero LLM calls, secret-guarded, project-scoped; requires `--mcp-root` or `AUGMEM_MCP_ROOT`). |
| `scripted_tools_list` | List all 22 deterministic (no model calls) scripted tools or fetch one tool's JSON input schema. |
| `scripted_tools_run` | Execute one deterministic (no model calls) scripted tool (`falsify`, `paired_delta`, `ab_ci`, `mde`, `stats`, `debug.replay`, `debug.diagnose`, `debug.autopsy`, etc.) with SHA-256 input/output receipts (optional `root` file reads require `--mcp-root` / `AUGMEM_MCP_ROOT`). |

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

### Path A - Historical offline Cryptographic Receipt Verification ($0)

Verify pinned SHA-256 commitments, exact counts, Wilson 95% confidence intervals, and open-core disclosures from [`bench/receipts/`](bench/receipts/README.md) with zero external dependencies:

```bash
python3 bench/verify_receipts.py
```

### Path B - Standalone Open-Source Local Retrieval Check ($0, fully local)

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

### Path C / Verify hosted answers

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

Contributions need a Developer Certificate of Origin sign-off on every commit (`git commit -s`). See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md). Release notes: [v0.1.0](RELEASE-NOTES-v0.1.0.md), [v0.2.0](RELEASE-NOTES-v0.2.0.md), [v0.3.0](RELEASE-NOTES-v0.3.0.md), [v0.3.1](RELEASE-NOTES-v0.3.1.md), [v0.3.2](RELEASE-NOTES-v0.3.2.md), [v0.4.0](RELEASE-NOTES-v0.4.0.md), [v0.5.0](RELEASE-NOTES-v0.5.0.md), [v0.5.1](RELEASE-NOTES-v0.5.1.md), [v0.5.2](RELEASE-NOTES-v0.5.2.md), [v0.5.4](RELEASE-NOTES-v0.5.4.md) and [CHANGELOG.md](CHANGELOG.md).

## Privacy

augmem keeps your data in one local file and sends nothing anywhere: no telemetry, no analytics, loopback only. Full policy: [PRIVACY.md](PRIVACY.md).

## Licence

Copyright (C) 2026 2821478 ALBERTA INC. (operating as Augmentation AI).

Unless marked otherwise, project-authored `augmem` code is available under the [GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`), which permits commercial use under its terms. A separate commercial agreement is available for the portions 2821478 ALBERTA INC. is authorized to license on different terms - see [LICENSING.md](LICENSING.md) or [contact support](https://augmentationai.com/support/). Third-party components and model artifacts remain under their identified licences.

Model weights are third-party and are **not** included. See [MODELS.md](MODELS.md) for each one's licence, especially the note on the optional KaLM reranker.

---

Enjoying `augmem`? [Give it a star on GitHub](https://github.com/augmentation-ai/augmem) and share it with anyone building local-first AI agents.

## Augmentation AI Ecosystem

- [AugLang v3.0.1 (LIVE)](https://github.com/augmentation-ai/auglang/releases/tag/v3.0.1) - Typed systems language with explicit effects, Merkle build caching, and 36 stdlib modules.
- [augmem v0.5.4 (LIVE)](https://github.com/augmentation-ai/augmem/releases/tag/v0.5.4) - Deterministic zero-LLM AI memory engine and MCP server using scripted tools (`PyPI 0.5.6`).
- [Augur v0.6.2 (LIVE)](https://github.com/augmentation-ai/Augur/releases/tag/v0.6.2) - Local CPU-first AI runtime and streaming router (Apache-2.0).
- [VPQN v0.3.0 (LIVE)](https://github.com/augmentation-ai/VPQN/releases/tag/v0.3.0) - Self-hosted hybrid post-quantum device mesh and AugShell (`AGPL-3.0`, pre-external-audit).
- [augnet v0.2.0-alpha (LIVE)](https://github.com/augmentation-ai/augnet/releases/tag/v0.2.0-alpha) - Post-quantum peer-to-peer overlay network (testnet-only alpha, `MAINNET_ENABLED=false`).
- Release Dossier & Full Proofs: https://augmentationai.com/news/auglang-v3-0-0-and-sovereign-stack/ | https://augmentationai.com/llms-full.txt

## Community and related projects

[Website](https://augmentationai.com/) | [Docs](https://augmentationai.com/docs/) | [Changelog](https://augmentationai.com/changelog/) | [Benchmarks](https://augmentationai.com/benchmarks/) | [X @Augmemory](https://x.com/Augmemory) | [YouTube @AugTeam-v5z](https://www.youtube.com/@AugTeam-v5z)

[Augur](https://github.com/augmentation-ai/Augur) | [VPQN](https://github.com/augmentation-ai/VPQN) | [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.augmentation-ai%2Faugmem/versions/latest) | [GitHub MCP](https://github.com/mcp) | [PyPI client](https://pypi.org/project/augmem/)

[Glama server listing](https://glama.ai/mcp/servers/augmentation-ai/augmem) | [License](LICENSE) | [CI](https://github.com/augmentation-ai/augmem/actions/workflows/ci.yml)

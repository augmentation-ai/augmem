# augmem

[![CI](https://github.com/augmentation-ai/augmem/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/augmentation-ai/augmem/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/augmentation-ai/augmem?include_prereleases&color=2ea043)](https://github.com/augmentation-ai/augmem/releases/tag/v0.3.1)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-stdio%20%C2%B7%202025--06--18-6e40c9.svg)](https://modelcontextprotocol.io/specification/2025-06-18)
[![Rust](https://img.shields.io/badge/rust-1.100.1%2B-dea584.svg)](rust-toolchain.toml)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS-1f6feb.svg)](https://github.com/augmentation-ai/augmem/releases/tag/v0.3.1)
[![Companion: VPQN v0.1.1](https://img.shields.io/badge/companion-VPQN%20v0.1.1-0ea5e9.svg)](https://github.com/augmentation-ai/VPQN/releases/tag/v0.1.1)
[![M8ven score: B](https://m8ven.ai/badge/mcp/augmentation-ai/augmem)](https://m8ven.ai/mcp/augmentation-ai/augmem)

**A local, self-hosted long-term memory engine for AI agents.** Single native Rust binary, zero LLM calls in the memory or retrieval path, loopback-only, zero telemetry. Native MCP (`stdio`) and zero-dependency Python client included.

## 60-Second Quick Install & 1-Line MCP Setup

Use MCP over stdio for local access. Start `augmem --mcp --store ~/.augmem/memory.store` from your MCP client. It communicates over standard input and output without opening an HTTP listener.

At-rest encryption is opt-in. To create an encrypted store, run `augmem keygen --out ~/.augmem/store.key` and add `--key-file ~/.augmem/store.key` when opening a new store. For an existing plaintext store, follow the offline rekey instructions below. HTTP bearer authentication is also opt-in. For HTTP, start the engine with `--auth-token-file PATH` and configure the client with the same owner-readable token file.

**Linux (`x86_64`) — verified prebuilt binary + `nomic-embed-text-v1.5` weights:**

```bash
mkdir -p ~/.augmem && cd ~/.augmem && curl -fLO https://github.com/augmentation-ai/augmem/releases/download/v0.3.1/augmem-v0.3.1-x86_64-unknown-linux-gnu.tar.gz && curl -fLO https://github.com/augmentation-ai/augmem/releases/download/v0.3.1/SHA256SUMS && sha256sum -c --ignore-missing SHA256SUMS && tar -xzf augmem-v0.3.1-x86_64-unknown-linux-gnu.tar.gz && ./scripts/fetch-models.sh
```

**Connect your coding agent in 1 line (zero env vars — auto-discovers `./models` or `~/.augmem/models`):**

```bash
# Claude Code
claude mcp add augmem -- ~/.augmem/augmem --mcp --store ~/.augmem/memory.store

# OpenAI Codex CLI
codex mcp add augmem -- ~/.augmem/augmem --mcp --store ~/.augmem/memory.store

# Gemini CLI
gemini mcp add augmem ~/.augmem/augmem --mcp --store ~/.augmem/memory.store
```

- **Cursor / Windsurf / Claude Desktop / Cline / Zed:** paste the 4-line JSON config from [INTEGRATIONS.md](INTEGRATIONS.md) or [`templates/`](templates/).
- **macOS & Windows:** `scripts/fetch-models.sh` works natively on macOS (`shasum -a 256` / `python3` fallback), and `scripts/fetch-models.ps1` (`Get-FileHash -Algorithm SHA256`) supports Windows PowerShell. Build natively on macOS/Windows from source with `scripts/build.sh`. From the repository root the same build is `cargo build --locked --release --manifest-path engine/Cargo.toml --features v3-monolith --bin augmem` (there is no root `Cargo.toml`). Multi-platform archives are produced by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a maintainer dispatches the workflow for the release tag with the approved SDK hashes.

## Production Scale Efficiency (Measured)

| Metric | Measured Production Number |
|---|---|
| **Binary footprint** | **`14,721,656 bytes` (`14.7 MB`)** stripped `augmem` inside the `v0.3.1` Linux `x86_64` archive (`augmem-v0.3.1-x86_64-unknown-linux-gnu.tar.gz`). Zero Python/Node runtime required |
| **RAM before the model loads** | **`5.4-5.5 MiB`** `VmRSS` at start and **`6.5-6.6 MiB`** after MCP `initialize` + `tools/list` (`v0.3.1` Linux `x86_64`, 3 runs, no embedding model loaded). The MCP server exits when its client closes it, so nothing stays resident between sessions; zero background daemons, zero external vector DB |
| **Active RAM** | **`~547 MiB`** RSS after first `memory_save` (**`~1.06 GiB`** RSS / **`~1.55 GiB`** peak `VmHWM` during dense `memory_context` queries with default `nomic-embed-text-v1.5`; **`~6.0–9.8 MiB`** RSS with `AUGMEM_ENCODER=none`) |
| **Exact dense scan** | **`~37 ms`** exact cosine scan at **`1.03M x 384`** vectors (zero ANN recall loss) |
| **LLM calls in memory/retrieval** | **`0`** — purely deterministic BM25 + in-process Rust dense vectors (`candle`) |

- **Write-time organisation:** namespaces, classes, additive supersession/corrections, and immutable provenance on every record.
- **One binary, one local store file:** runs on Linux, Windows, and macOS. Nothing leaves your machine.

## Live Demo Video (103s, 1080p)

- **Watch / download:** [`augmem-v0.1.0-live-hub-demo.mp4`](https://github.com/augmentation-ai/augmem/releases/download/v0.1.0/augmem-v0.1.0-live-hub-demo.mp4) (1080p, 30 fps, `faststart` MP4)
- Real multi-model workflow across three fresh threads (**DeepSeek**, **Qwen**, and **Gemini**) sharing one local `./business.store` via `augmem v0.1.0` (*Ridgeline Electrical & HVAC*): saving immutable decisions in `18–27 ms`, additive supersession preserving full history, zero-keyword semantic recall in `0–25 ms`, honest abstention, and a live memory health & footprint readout (`116.0 KB` on disk for 7 records, `14,183,064 bytes` (`14.18 MB`) native Rust binary).

## What's included, and what's not

This repository is the **memory engine**: the native Rust core, MCP `stdio` server, Python client, and IDE integration templates. That includes:

- Hybrid retrieval (BM25 + dense vectors, fused, optional cross-encoder rerank).
- Write-time organisation: namespaces, classes, additive supersession/corrections, provenance on every record, and a built-in secret guard that refuses credential-shaped saves.
- One local store file, loopback-only, zero telemetry, zero LLM calls in the retrieval path, and no resident process between sessions (the MCP server exits when its client closes it).
- The engine core from the build that posted `94.60%` on LongMemEval-S (see the open-core benchmark disclosure below; the in-house encoder adapter is not part of this release).

It does **not** include the hosted platform suite we run at [augmentationai.com](https://augmentationai.com): cross-assistant hosted memory, deterministic scripted tools, zero-knowledge Vault, wiki and knowledge-base generation, multi-agent orchestration, and **VPQN (Virtual Post-Quantum Network)** — our post-quantum private network linking your PC, phone, and workspaces (standalone open-source release now live at [augmentation-ai/VPQN](https://github.com/augmentation-ai/VPQN) — [v0.1.1 Release](https://github.com/augmentation-ai/VPQN/releases/tag/v0.1.1)). The `augmem` engine is open under `AGPL-3.0-or-later` and runs fully standalone; the hosted suite is offered separately under a commercial licence. (The engine itself can also be licensed commercially; see Licence below.)

## Benchmark: LongMemEval-S, 94.60%, and exactly what that number means

### Deployed system end-to-end QA score

On the **official LongMemEval-S 500-question set**, our deployed system scored **473 / 500 = 94.60%** (95% Wilson CI `92.26–96.26%`), graded 2026-12-02 CST (2026-12-03 UTC), sealed 2026-12-03 CST.

| | |
|---|---|
| Grader | official `evaluate_qa.py` from [xiaowu0162/LongMemEval](https://github.com/xiaowu0162/LongMemEval), **0 edits** |
| Judge model | `gpt-4o-2024-08-06` (the official judge), 500/500 scored, 0 errors. Judge cost was under $1 |
| Reader (answer) model | a hosted LLM answering from `augmem`'s retrieved context |
| Retrieval | `augmem`, top-50 candidates per question |

Per-category: `single-session-assistant` 98.2%, `single-session-user` 97.1%, `knowledge-update` 94.9%, `temporal-reasoning` 94.7%, `single-session-preference` 93.3%, `multi-session` 91.7%, `abstention` 90.0%.

### Reproducible 500-question LongMemEval-S retrieval command (`$0.00`, zero API keys)

Verify local hybrid retrieval directly on your own machine (zero proprietary adapter weights, zero API keys, nothing leaves your host):

```bash
curl -LO https://huggingface.co/datasets/xiaowu0162/longmemeval-cleaned/resolve/main/longmemeval_s_cleaned.json
PYTHONPATH=./python/src python3 bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 500 --k 10 --out retrieval-500.jsonl --resume
```

### Standalone public `v0.1.0` clean-machine retrieval check (`$0.00`, public encoder only)

Running the prebuilt `v0.1.0` binary on a clean Rust-free Linux host with only the public `nomic-embed-text-v1.5` weights (zero proprietary adapter weights, zero API keys, zero LLM calls):

- **`examples/quickstart.py`:** `3/3` PASS (no process left running after exit).
- **Multi-session MCP `stdio` (`augmem --mcp`):** save across sessions, supersession recall, zero-keyword semantic recall, and honest abstention (`ids=[]`) PASS (no process left running between sessions).
- **Sequential 10-question `bench/longmemeval_retrieval.py --limit 10 --k 10`:** **`recall_any@10 = 10/10 (100.00%)`**, **`recall_all@10 = 10/10 (100.00%)`**, single-worker latency `p50 = 44.0 s`, `p95 = 47.5 s` (~50 haystack sessions ingested + embedded per question), no process left running after exit.
- **8-worker tester slice of `longmemeval_s_cleaned.json` (`k=10`):** **`recall_any@10 = 149/149 (100.00%)`** across `single-session-user` (`64/64`), `multi-session` (`62/62`), and `single-session-preference` (`23/23`); flushed JSONL subset `recall_all@10 = 107/113 (94.69%)`. `11` ShareGPT coding-example distractor sessions were refused by `augmem`'s built-in secret guard (`0/11` gold).

**Things you should know before quoting 94.60%:**

1. **233 of the 500 questions were used during development** (that subset scores `98.7%`). On the **267 questions we had not tuned on, the score is `91.0%`** (`243/267`). The held-out number is the more honest estimate of how it generalises.
2. `94.60%` is an **end-to-end QA** score: retrieval *and* a reader LLM *and* the GPT-4o judge. It is not a retrieval-only number, and it is not free to reproduce (the reader and judge are paid APIs, though cheap).
3. **Open-core boundary:** Where standalone public `augmem` scores below our deployed `94.60%` (`91.0%` held-out) LongMemEval-S score, the rest of the lift comes from our proprietary in-house encoder adapter kept closed for now (see [MODELS.md](MODELS.md)). We explicitly do not claim that this public download alone reproduces `94.60%`. **Build your own on top of augmem, or sign up at [augmentationai.com](https://augmentationai.com).** Receipts and split disclosure: <https://augmentationai.com/benchmarks/>.
4. Leaderboard numbers from other vendors are mostly self-reported and use different readers; compare like with like.

## Quickstart & Python Client

### Option A: Prebuilt Release Archive (~1 minute)

The `v0.3.1` GitHub Release has prebuilt archives for Linux `x86_64` (`augmem-v0.3.1-x86_64-unknown-linux-gnu.tar.gz`), Windows `x86_64` (`augmem-v0.3.1-x86_64-pc-windows-msvc.zip`), macOS Apple silicon (`augmem-v0.3.1-aarch64-apple-darwin.tar.gz`) and macOS Intel (`augmem-v0.3.1-x86_64-apple-darwin.tar.gz`). The commands below are for Linux; on other platforms download the matching archive. Needs Python 3.9+ (for the optional Python client) and about 1 GB of disk (for the `nomic-embed-text-v1.5` weights). The prebuilt archive is self-contained (`augmem`, `python/`, `scripts/fetch-models.sh`, `examples/quickstart.py`, `bench/longmemeval_retrieval.py`, `INTEGRATIONS.md`, `templates/`, `LICENSE`). Note: when the fetched `nomic-embed-text-v1.5` weights are present, this release binary runs hybrid BM25 plus that public in-process encoder. The optional proprietary encoder adapter is not included (see [MODELS.md](MODELS.md)).

```bash
mkdir -p augmem-v0.3.1 && cd augmem-v0.3.1
curl -fLO https://github.com/augmentation-ai/augmem/releases/download/v0.3.1/augmem-v0.3.1-x86_64-unknown-linux-gnu.tar.gz
curl -fLO https://github.com/augmentation-ai/augmem/releases/download/v0.3.1/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf augmem-v0.3.1-x86_64-unknown-linux-gnu.tar.gz
export AUGMEM_BIN="$PWD/augmem"
./augmem --help
./scripts/fetch-models.sh        # nomic-embed-text-v1.5 from Hugging Face, SHA-256 checked

# Debian/Ubuntu prerequisite for system Python: sudo apt install python3-venv
# PEP-668 safe (Debian/Ubuntu/Arch/macOS Homebrew):
python3 -m venv .venv && .venv/bin/pip install ./python && .venv/bin/python examples/quickstart.py
# Or zero-install with stdlib-only Python client:
PYTHONPATH=./python/src python3 examples/quickstart.py
```

### Option B: Build from Source (Linux, macOS, Windows)

Needs Rust `1.100.1+` (`rust-toolchain.toml` pins `1.100.1`; `candle-core 0.11.1` does not compile on 1.89), Python 3.9+, and about 1 GB of disk. Automated multi-platform archives for Linux, Windows (`x86_64-pc-windows-msvc`), and macOS (`arm64` / `x64`) are produced by [`.github/workflows/release.yml`](.github/workflows/release.yml) when a maintainer dispatches the workflow for the release tag with the approved SDK hashes.

```bash
git clone https://github.com/augmentation-ai/augmem && cd augmem
scripts/build.sh                 # first build takes several minutes: target/release/augmem
export AUGMEM_BIN="$PWD/target/release/augmem"
scripts/fetch-models.sh          # Linux/macOS (Windows PowerShell: .\scripts\fetch-models.ps1)
python3 -m venv .venv && .venv/bin/pip install ./python && .venv/bin/python examples/quickstart.py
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

`tools/list` advertises three tools:

| Tool | Use it for |
|---|---|
| `memory_context` | Hybrid dense + BM25 retrieval (same scoped pipeline as HTTP `/context`). Pass `query` (required) and optionally `k`, `ns`, and `render` (`v2` or `v3`). |
| `memory_save` | Write one record (automatically embedded when local `nomic-embed-text-v1.5` weights are present). Requires `namespace` and `content`. |
| `memory_query` | Lexical BM25 only. This is not the hybrid pipeline. |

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

### Path A — Offline Cryptographic Receipt Verification ($0, ~5 seconds)

Verify pinned SHA-256 commitments, exact counts, Wilson 95% confidence intervals, and open-core disclosures from [`bench/receipts/`](bench/receipts/README.md) with zero external dependencies:

```bash
python3 bench/verify_receipts.py
```

### Path B — Standalone Open-Source Local Retrieval Check ($0, fully local)

No API keys, nothing leaves the machine. Download the pinned LongMemEval-S cleaned dataset, obtain or build the `augmem` binary, fetch local open embedding weights, and run a **1-question smoke check** before launching a 20-question or full 500-question run:

```bash
# 1. Download the pinned LongMemEval-S cleaned dataset
curl -fLO https://huggingface.co/datasets/xiaowu0162/longmemeval-cleaned/resolve/main/longmemeval_s_cleaned.json

# 2. Build from source (or point AUGMEM_BIN at a downloaded v0.3.1 release binary)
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

### Path C — Hosted `473/500` (`94.60%`) End-to-End QA Open-Core Boundary

The sealed **`473/500` (`94.60%`, 95% CI `[92.26%, 96.26%]`)** LongMemEval-S end-to-end QA score (and `91.0%` held-out score) was produced by the **hosted Augmentation AI platform pipeline**—combining this open-source `augmem` engine with our proprietary hosted encoder adapter and answer-synthesis orchestration, graded with official `evaluate_qa.py` and `gpt-4o-2024-08-06` (~3.8 h retrieval + ~11 h reader time on CPU). Standalone open-source `augmem` runs 100% locally with open weights (`nomic-embed-text-v1.5`); see [`bench/README.md`](bench/README.md) and [`bench/receipts/README.md`](bench/receipts/README.md) for the exact open-core boundary and signed receipts.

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

Contributions need a Developer Certificate of Origin sign-off on every commit (`git commit -s`). See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md). Release notes: [v0.1.0](RELEASE-NOTES-v0.1.0.md), [v0.2.0](RELEASE-NOTES-v0.2.0.md), [v0.3.0](RELEASE-NOTES-v0.3.0.md), and [CHANGELOG.md](CHANGELOG.md).

## Privacy

augmem keeps your data in one local file and sends nothing anywhere: no telemetry, no analytics, loopback only. Full policy: [PRIVACY.md](PRIVACY.md).

## Licence

Copyright (C) 2026 2821478 ALBERTA INC. (operating as Augmentation AI).

Unless marked otherwise, project-authored `augmem` code is available under the [GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`), which permits commercial use under its terms. A separate commercial agreement is available for the portions 2821478 ALBERTA INC. is authorized to license on different terms — see [LICENSING.md](LICENSING.md) or email `admin@augmentationai.com`. Third-party components and model artifacts remain under their identified licences.

Model weights are third-party and are **not** included. See [MODELS.md](MODELS.md) for each one's licence, especially the note on the optional KaLM reranker.

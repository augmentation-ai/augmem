# augmem v0.1.0

First public release of **augmem**, a local-first, self-hosted long-term memory engine for AI agents written in Rust.

## Live Demo Video (103s, 1080p)

- **Watch / download:** [`augmem-v0.1.0-live-hub-demo.mp4`](https://github.com/augmentation-ai/augmem/releases/download/v0.1.0/augmem-v0.1.0-live-hub-demo.mp4) (1080p, 30 fps, `faststart` MP4)
- Live multi-model walkthrough across three fresh threads (**DeepSeek**, **Qwen**, and **Gemini**) sharing one local `./business.store` via `augmem v0.1.0` (*Ridgeline Electrical & HVAC*): saving immutable decisions in `18–27 ms`, additive supersession preserving full history, zero-keyword semantic recall in `0–25 ms`, honest abstention, and a live memory health & footprint check (`116.0 KB` on disk for 7 records, **`0 MB` idle RAM**, `14,183,064 bytes` (`14.18 MB`) native Rust binary).

## Production Efficiency (Live Measured)

- **Single stripped native Rust binary (`14,183,064 bytes`, `14.18 MB`)** + one local store file. The `v0.1.0` Linux `x86_64` archive's `augmem` is that size.
- **`1 ms` lazy record opens**, **`8–25 MiB` active RAM (measured across a five-account sample)**, **`0 MB` idle RAM** when closed, and **`~37 ms` exact cosine scan at `1.03M x 384` vectors**.
- **Zero per-user Python runtimes, zero external vector-DB daemons, zero telemetry, and zero LLM calls** in the memory or retrieval path.
- **Cross-platform:** prebuilt Linux `x86_64` archive attached to this release; build natively on Windows and macOS from source (`scripts/build.sh`, `scripts/fetch-models.sh`, `scripts/fetch-models.ps1`). `.github/workflows/release.yml` builds the multi-platform archives when a `v*` tag is pushed, not on ordinary pushes to `main`.

## Prebuilt Archive & SHA-256 Verification

The Linux `x86_64` archive is self-contained (`augmem`, `python/`, `scripts/fetch-models.sh`, `examples/quickstart.py`, `bench/longmemeval_retrieval.py`, `INTEGRATIONS.md`, `templates/`, `LICENSE`) — no Rust toolchain or `git clone` required (Python 3.9+ for the quickstart client). Verify against `SHA256SUMS` before unpacking:

```bash
mkdir -p augmem-v0.1.0 && cd augmem-v0.1.0
curl -fLO https://github.com/augmentation-ai/augmem/releases/download/v0.1.0/augmem-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
curl -fLO https://github.com/augmentation-ai/augmem/releases/download/v0.1.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf augmem-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
export AUGMEM_BIN="$PWD/augmem"
./augmem --help
./scripts/fetch-models.sh
# PEP-668 safe (Debian/Ubuntu/Arch/macOS Homebrew):
python3 -m venv .venv && .venv/bin/pip install ./python && .venv/bin/python examples/quickstart.py
# Or zero-install:
PYTHONPATH=./python/src python3 examples/quickstart.py
```

Building from source remains supported on Rust `1.100.1+` via `scripts/build.sh` (Windows model fetch: `.\scripts\fetch-models.ps1`).

## What Ships

- **Hybrid retrieval:** BM25 + dense vectors (`nomic-embed-text-v1.5`, run in-process in Rust via `candle`), fused deterministically, with an optional cross-encoder rerank.
- **Write-time organisation:** namespaces, classes, additive supersession/corrections, immutable provenance on every record, and a built-in secret guard that refuses credential-shaped saves.
- **Zero-dependency Python client:** `pip install ./python` (`Memory(store=PATH)` or `Memory(url="http://127.0.0.1:7500")`; refuses non-loopback URLs).
- **Native MCP over `stdio` (revision `2025-06-18`):** `augmem --mcp --store /absolute/path/to/my.store` auto-discovers local `nomic-embed-text-v1.5` weights (`[$AUGMEM_MODELS, <exe_dir>/models, ./models, ~/.augmem/models]`) for zero-config hybrid search, exposing `memory_context`, `memory_save`, and `memory_query`, plus copy-paste templates for 8 MCP clients (including Gemini CLI) in `INTEGRATIONS.md` / `templates/` and an MCP Registry manifest in `server.json`.
- **Resilient local benchmark harness (`bench/longmemeval_retrieval.py`):** supports `--resume` with per-row flushing and gracefully skips + counts credential-shaped distractor snippets caught by the built-in secret guard (`refused_credential_sessions`).

Model weights are third-party and are not bundled in the repository or release archives. `scripts/fetch-models.sh` downloads `nomic-embed-text-v1.5` from Hugging Face and verifies SHA-256 checksums. Read `MODELS.md` before enabling the optional KaLM reranker.

## Benchmark & Open-Core Boundary

### Deployed system end-to-end QA score

On the official **LongMemEval-S** 500-question set, **our deployed system** scored **473 / 500 = 94.60%** (95% Wilson CI `92.26%–96.26%`), graded 2026-12-02 CST and sealed 2026-12-03 CST with the unmodified official `evaluate_qa.py` grader (`0` edits) and the official `gpt-4o-2024-08-06` judge (`500/500` scored, `0` errors).

### Standalone public `v0.1.0` clean-machine retrieval tester (`$0.00`, public encoder only)

Verified on a clean Rust-free Linux machine using only the public `nomic-embed-text-v1.5` encoder (zero proprietary adapter weights, zero API keys):

- `examples/quickstart.py`: **3/3 PASS** (`0 MB` idle RAM)
- Multi-session MCP `stdio` (`augmem --mcp`): **ALL PASS** (save, supersede, semantic recall, honest abstention, `0 MB` idle RAM between sessions)
- Sequential 10q (`--limit 10 --k 10`): **`recall_any@10 = 10/10 (100.00%)`**, **`recall_all@10 = 10/10 (100.00%)`**, `p50 = 44.0 s`, `p95 = 47.5 s`, `0 MB` idle RAM
- 8-worker tester slice (`k=10`): **`recall_any@10 = 149/149 (100.00%)`** (`single-session-user` `64/64`, `multi-session` `62/62`, `single-session-preference` `23/23`); flushed JSONL subset `recall_all@10 = 107/113 (94.69%)`; `11` ShareGPT coding-example distractor sessions refused by the built-in secret guard (`0/11` gold).

**Read these disclosures before quoting 94.60%:**
1. **Held-out split (`243 / 267 = 91.0%`):** 233 of the 500 questions were used during development (`98.7%`); the **267 held-out questions scored 91.0% (`243 / 267`)**, which is the more honest estimate of generalisation.
2. **Deployed system vs. open-core engine:** Where standalone public `augmem` scores below our deployed `94.60%` (`91.0%` held-out) LongMemEval-S score, the rest of the lift comes from our **in-house proprietary encoder adapter** kept closed for now (see `MODELS.md`). This repository and `v0.1.0` release ship the standalone Rust memory engine and Python client under `AGPL-3.0-or-later`; we explicitly do **not** claim that this public download alone reproduces `94.60%`. **Build your own on top of augmem, or sign up at <https://augmentationai.com>.**
3. **End-to-end QA score:** `94.60%` measures retrieval + reader LLM + official GPT-4o judge. Per-question receipts and split disclosures are published at <https://augmentationai.com/benchmarks/>.
4. **Hosted Platform & VPQN:** Our higher-level hosted suite (cross-assistant memory, deterministic scripted tools, zero-knowledge Vault, and **VPQN — Virtual Post-Quantum Network** linking your PC, phone, and workspaces; standalone open-source release now live at [augmentation-ai/VPQN](https://github.com/augmentation-ai/VPQN) — [v0.1.0 Release](https://github.com/augmentation-ai/VPQN/releases/tag/v0.1.0)) is separate from this repository.

## Checksums (`SHA256SUMS`)

Verify every downloaded archive against the `SHA256SUMS` file attached to the [v0.1.0 GitHub Release](https://github.com/augmentation-ai/augmem/releases/tag/v0.1.0) before unpacking (`sha256sum -c --ignore-missing SHA256SUMS` on Linux/macOS, or `Get-FileHash -Algorithm SHA256` on Windows PowerShell).

*Note: Linux `x86_64` is currently the only prebuilt `v0.1.0` archive attached to this release. Native Windows (`x86_64-pc-windows-msvc`) and macOS (`arm64` / `x64`) users can build from source via Option B (`scripts/build.sh`) until additional platform archives are attached.*

## Security

The loopback HTTP interface has no authentication; do not run it on a shared host and do not expose the port. Store files are plain local files and are not encrypted at rest. MCP mode uses `stdio` to a local process and opens no listening socket. Report vulnerabilities only through the channels listed in `SECURITY.md`.

## Licence

Copyright (C) 2026 2821478 ALBERTA INC. (operating as Augmentation AI).

Project-authored `augmem` code is licensed under [GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)](https://github.com/augmentation-ai/augmem/blob/main/LICENSE). A separate commercial agreement is available where 2821478 ALBERTA INC. is authorised to license on different terms (see `LICENSING.md` or email `admin@augmentationai.com`). Third-party components and model weights retain their respective licences.

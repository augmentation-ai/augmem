# Public Benchmark Receipts

This directory contains cryptographically pinned, machine-readable benchmark receipts for
`augmem` alongside a standalone zero-dependency offline verifier.

## Verify Locally in One Command

From the repository root (Python 3.9+, zero third-party packages required):

```bash
python3 bench/verify_receipts.py
```

You can also check the file hashes directly with GNU `sha256sum`:

```bash
sha256sum -c bench/receipts/SHA256SUMS
```

And run the verifier's own tamper-detection test suite:

```bash
python3 -m unittest -v bench/test_verify_receipts.py
```

## What Each Receipt Proves (and What It Does Not)

### 1. `longmemeval-s-500-deployed-v10.receipt.json` — Deployed End-to-End QA

- **Score:** `473 / 500 = 94.60%` (95% Wilson CI `92.26%–96.26%`) on the official LongMemEval-S
  500-question set.
- **Held-out split:** `243 / 267 = 91.01%` (`91.0%`, 95% Wilson CI `86.97%–93.89%`); the other
  `233` questions were used during development (`98.7%`).
- **Dates:** Graded `2026-12-02` CST (`2026-12-03` UTC), sealed `2026-12-03` CST
  (`America/Regina`).
- **Grader & dataset commitments:**
  - Unmodified `evaluate_qa.py` (`0` edits):
    `ecce9c4c79dc89d99534ac17b383a5cbb5b9f0c69ee98adaf0684742e3d95251`
  - `longmemeval_s_cleaned.json`:
    `d6f21ea9d60a0d56f34a05b609c79c88a451d2ae03597821ea3d5a9678c3a442`
  - Official judge: `gpt-4o-2024-08-06` (`500 / 500` scored, `0` errors).
  - Sealed retrieval JSONL SHA-256:
    `54fe5d41dc2229ddb00bb1e59ef9c4f02d5a7f5efd54e1e03d70f2de098b3374`
  - Sealed judge output JSONL SHA-256:
    `4b2fc9ddf17cfca7efa0ea5207fadcb79116cfd209ae51b5ceb2db483659abf5`
- **Open-core boundary (honest disclosure):** This end-to-end QA score was produced by our
  **deployed system**, which pairs the `augmem` engine core with our proprietary in-house
  encoder adapter and a hosted reader LLM. The proprietary encoder adapter is **not** included
  in the public `augmem v0.1.0` binary. We do not claim that the standalone open-source binary
  alone reproduces `94.60%`. Build your own adapter on top of `augmem`, or sign up at
  <https://augmentationai.com>.

Per [MODELS.md](../../MODELS.md), this repository stores cryptographic SHA-256 commitments and
aggregate metrics only; it does not redistribute upstream dataset text, retrieved contexts,
generated answers, or judge transcripts.

### 2. `augmem-v0.1.0-public-retrieval.receipt.json` — Standalone Public `v0.1.0` Retrieval

- **Scope:** Standalone public `augmem v0.1.0` binary (`14,183,064 bytes`, `14.18 MB`, `0 MB` idle RAM) with only
  the public `nomic-embed-text-v1.5` weights (`$0.00` API cost, zero LLM calls, zero
  proprietary adapter).
- **Verified checks:**
  - `examples/quickstart.py`: `3 / 3` PASS (`0 MB` idle RAM).
  - Multi-session MCP `stdio` (`augmem --mcp`): cross-session save, additive supersession
    recall, zero-keyword semantic recall, and honest abstention PASS (`0 MB` idle RAM between
    sessions).
  - Sequential 10-question `bench/longmemeval_retrieval.py --limit 10 --k 10`:
    `recall_any@10 = 10 / 10 (100.00%)`, `recall_all@10 = 10 / 10 (100.00%)`,
    `p50 = 44.0 s`, `p95 = 47.5 s`, `0 MB` idle RAM after exit.
  - 8-worker slice (`k = 10`): `recall_any@10 = 149 / 149 (100.00%)` across
    `single-session-user` (`64 / 64`), `multi-session` (`62 / 62`), and
    `single-session-preference` (`23 / 23`); flushed JSONL subset
    `recall_all@10 = 107 / 113 (94.69%)`; `11` credential-shaped distractor sessions refused
    by the built-in secret guard (`0 / 11` gold).
- **Pinned harness SHA-256 (`bench/longmemeval_retrieval.py`):**
  `4ab958b2355ee2733fc5d9616822fa848b73015a75eac72e57e290aebeed963d`

## Re-run Public Retrieval Yourself (`$0.00`, Fully Local)

After downloading the `v0.1.0` release binary (or building with `scripts/build.sh`), fetching
the public weights (`scripts/fetch-models.sh`), and installing the Python client
(`pip install ./python`):

```bash
curl -LO https://huggingface.co/datasets/xiaowu0162/longmemeval-cleaned/resolve/main/longmemeval_s_cleaned.json
echo "d6f21ea9d60a0d56f34a05b609c79c88a451d2ae03597821ea3d5a9678c3a442  longmemeval_s_cleaned.json" | sha256sum -c -
python3 bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 10 --k 10 --out retrieval-10q.jsonl
```

For a longer resumable run across all 500 questions:

```bash
python3 bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 500 --k 10 --out retrieval-500.jsonl --resume
```

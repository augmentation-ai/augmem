# Reproducing `augmem` Benchmarks (Clean Checkout Guide)

This directory contains three clearly separated verification paths so anyone starting from a fresh checkout knows exactly what runs locally, what requires open weights, and what belongs to the hosted Augmentation AI platform.

## December 12 score · 98.0% (490/500)

[Download proof and re-grading instructions](longmemeval-s-20261212/). Verify the self-reported result from the repository root with `python3 bench/longmemeval-s-20261212/verify.py`. The older receipts below document earlier runs.

## Path A — Offline Cryptographic Receipt Verification ($0, ~5 seconds)

Zero network access, zero model downloads, zero third-party Python dependencies. Verifies the pinned SHA-256 commitments, exact counts, Wilson 95% confidence intervals, and open-core disclosures stored in [`receipts/`](receipts/README.md):

```bash
python3 bench/verify_receipts.py
python3 -m unittest bench/test_verify_receipts.py
```

## Path B — Standalone Open-Source Local Retrieval Check ($0, 100% local)

Measures standalone open-source retrieval (`recall_any@k`) on LongMemEval-S without any LLM API keys or outbound requests after downloading the dataset and open embedding weights:

1. **Download the pinned LongMemEval-S cleaned dataset:**
   ```bash
   curl -fLO https://huggingface.co/datasets/xiaowu0162/longmemeval-cleaned/resolve/main/longmemeval_s_cleaned.json
   ```
2. **Build the `augmem` release binary** (or download a prebuilt `v0.1.0` release binary and point `AUGMEM_BIN` at it):
   ```bash
   ./scripts/build.sh
   # Equivalent direct cargo command:
   #   CARGO_TARGET_DIR=./target cargo build --locked --release --manifest-path engine/Cargo.toml --features v3-monolith --bin augmem
   ```
3. **Fetch local open embedding weights (`nomic-embed-text-v1.5`):**
   ```bash
   ./scripts/fetch-models.sh
   ```
4. **Run a fast 1-question smoke check first** (verifies binary discovery, model loading, and JSONL output before committing CPU time):
   ```bash
   AUGMEM_BIN=./target/release/augmem PYTHONPATH=./python/src \
     python3 bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 1 --k 10 --out retrieval-smoke1.jsonl
   ```
5. **Run a 20-question sample or the full 500-question retrieval pass (resumable):**
   ```bash
   AUGMEM_BIN=./target/release/augmem PYTHONPATH=./python/src \
     python3 bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 20 --k 10 --out retrieval-sample20.jsonl

   AUGMEM_BIN=./target/release/augmem PYTHONPATH=./python/src \
     python3 bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 500 --k 10 --out retrieval-500.jsonl --resume
   ```

Each question builds a fresh isolated store from its haystack sessions and records whether a gold evidence session appears in the top-`k` results (`recall_any@k`), along with `refused_credential_sessions` from the built-in secret guard.

## Path C · Hosted evaluation

**98.0% (490/500) on LongMemEval-S**, self-reported on December 12, 2026. Augmentation AI retrieved and packed the evidence. Claude (`claude-opus-5-5`) answered. The unmodified official `evaluate_qa.py` graded every answer using `gpt-4o-2024-08-06`.

We pre-registered a miss-study. We used Lab-233 errors to design the fixes and never tuned on Fresh-267. We scored **228/233 on Lab** and **262/267 on Fresh**. The earlier reader scored 473/500 (94.6%). We gained 21 and lost four on the same IDs. We kept both known label issues among the ten misses and fell short of our 98.8% target.

This measures our hosted system, including a private encoder adapter and the reader. The public download provides the engine for local retrieval tests.

[Check the 500 labels, download the answers or re-grade them](https://github.com/augmentation-ai/augmem/tree/main/bench/longmemeval-s-20261212).

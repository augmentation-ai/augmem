# LongMemEval-S · 490/500 (98.0%)

**Self-reported by Augmentation AI on December 12, 2026.** This score measures end-to-end question answering. We retrieved the sessions and packed the evidence. Anthropic’s Claude model `claude-opus-5-5` read it and answered. The unmodified official [LongMemEval](https://github.com/xiaowu0162/LongMemEval) evaluator `evaluate_qa.py` used `gpt-4o-2024-08-06` to grade all 500 responses. The hosted system includes a private encoder adapter. Running the public engine alone measures a different task.

We designed the fixes using misses in Lab-233. We never tuned on Fresh-267. We pre-registered this as a **miss-study**. The full score includes the development questions. The held-out split gives the more useful estimate of performance beyond those questions.

| Split | Correct | Accuracy |
|---|---:|---:|
| Lab-233 · development | 228/233 | 97.85% |
| Fresh-267 · held out | 262/267 | 98.13% |
| Full set | 490/500 | 98.0% |

| Question type | Correct | Accuracy |
|---|---:|---:|
| Knowledge update | 78/78 | 100% |
| Multi-session | 128/133 | 96.24% |
| Single-session assistant | 56/56 | 100% |
| Single-session preference | 30/30 | 100% |
| Single-session user | 67/70 | 95.71% |
| Temporal reasoning | 131/133 | 98.50% |

All 30 abstention items passed. They overlap the six categories above. Two of the ten misses have known label issues. We kept both failures in the score. **We missed our 98.8% target.**

## Comparing the same 500 IDs

The earlier reader scored **473/500 (94.6%)**. Both runs passed 469 questions and missed six. The new run gained 21 and lost four, a net gain of 17 questions or 3.4 percentage points. The exact two-sided McNemar test gives **p = 0.00091052** (0.0009 rounded). The reader and the evidence preparation both changed. This comparison cannot isolate their individual effects.

## Cost in US dollars

| Phase | Claude reader | Judge |
|---|---:|---:|
| Development evaluation | 26.865392 | 0.1541675 |
| Targeted recheck | 3.541928 | 0.0233525 |
| Official 500 | 83.781638 | 0.4490100 |
| Three runs, rounded | 114.19 | 0.63 |

These amounts cover the recorded reader and grading calls. They exclude infrastructure and separate development tests.

## Check the scores offline

From this directory, run `python3 verify.py` with Python 3.9 or later. The script checks the hashes, matches the graded responses byte-for-byte as strings, and recomputes the tables and paired comparison. The hashes verify file integrity. The evaluator's judgments are model outputs.

- [labels.tsv](labels.tsv) has question IDs, original types, split, and both binary labels. A 1 means correct and a 0 means incorrect.
- [hypotheses.jsonl](hypotheses.jsonl) is the exact input to the grader. [Official results](hypotheses.jsonl.eval-results-gpt-4o) are the exact output. Some answers quote material from the public benchmark.
- [run.json](run.json) records costs, model IDs and the SHA-256 digests of the reader and batch kit manifests, pre-registration and evaluator. [SHA256SUMS](SHA256SUMS) covers the files in this directory.

## Independently re-grade the answers

This optional command sends data to OpenAI and incurs API charges. Obtain the [cleaned LongMemEval-S reference set](https://huggingface.co/datasets/xiaowu0162/longmemeval-cleaned) and the official evaluator from the upstream repository. Use Python with openai, tqdm, numpy and backoff installed. Set OPENAI_API_KEY privately. From the proof directory, run

```sh
python3 regrade.py --paid /path/to/evaluate_qa.py /path/to/longmemeval_s_cleaned.json
```

The wrapper requires evaluator SHA-256 `ecce9c4c79dc89d99534ac17b383a5cbb5b9f0c69ee98adaf0684742e3d95251`. Its official `gpt-4o` argument selects `gpt-4o-2024-08-06`. It writes fresh results to a private directory and leaves the originals untouched. A new judge run can disagree with the recorded labels and depends on access to that model snapshot.

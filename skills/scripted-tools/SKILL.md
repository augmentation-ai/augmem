---
name: scripted-tools
description: Use the 22 built-in zero-token deterministic scripted tools (`scripted_tools_list`, `scripted_tools_run`, `augmem tools`) for A/B statistics, bootstrap CIs, McNemar paired deltas, recall metrics, and stuck-loop debugging instead of hand arithmetic or LLM guesses.
---

# Deterministic Zero-Token Scripted Tools (`augmem tools`)

`augmem` embeds 22 pure, zero-token Rust scripted tools with SHA-256 input/output receipts:
- **Statistical & Eval:** `falsify` (bootstrap CI `KEEP`/`DROP`), `paired_delta` (flips + exact McNemar p-value), `delta`, `ab_ci`, `mde`, `armplan`, `stats` (`hit@k`, `MRR`, rank histogram), `autopsy`, `judgecal`, `kev_verdict`, `mirror`, `outcomes`.
- **Agent & Loop Debugging:** `debug.replay`, `debug.diagnose`, `debug.autopsy` — diagnose stuck loops, repeated errors, and trace regressions deterministically with zero LLM tokens.
- **Self-Test:** Run `augmem tools doctor` to replay all built-in known-answer parity vectors.

Rule: use a scripted tool for every comparison, CI, or loop diagnosis and cite its `output_sha256` receipt.

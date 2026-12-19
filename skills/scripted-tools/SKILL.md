---
name: scripted-tools
description: Use the 22 built-in deterministic (no model calls) scripted tools (`scripted_tools_list`, `scripted_tools_run`, `augmem tools`) for A/B statistics, bootstrap CIs, McNemar paired deltas, recall metrics, and stuck-loop debugging instead of hand arithmetic or LLM guesses.
triggers:
  - scripted tools
  - bootstrap ci
  - mcnemar
  - ab_ci
  - stuck loop
  - debug.autopsy
---

# deterministic (no model calls) Scripted Tools (`augmem tools`)

`augmem` embeds 22 pure, deterministic (no model calls) Rust scripted tools with SHA-256 input/output receipts:
- **Statistical & Eval (17):** `ab_ci`, `armplan`, `autopsy`, `delta`, `falsify` (bootstrap CI `KEEP`/`DROP`), `forge_suggest`, `judgecal`, `calibrated_verdict`, `knobs`, `mde`, `mirror`, `paired_delta` (flips + exact McNemar p-value), `reach`, `slatecensus`, `srs_due`, `srsknobs`, `stats` (`hit@k`, `MRR`, rank histogram).
- **Agent & Loop Debugging (5):** `debug.autopsy`, `debug.diagnose`, `debug.diff_era`, `debug.replay`, `debug.watch` — diagnose stuck loops, era diffs, repeated errors, and trace regressions deterministically with zero LLM tokens.
- **CLI Self-Test:** Run `augmem tools doctor` (CLI-only) to replay all built-in known-answer parity vectors.

Rule: use a scripted tool for every comparison, CI, or loop diagnosis and cite its `output_sha256` receipt.

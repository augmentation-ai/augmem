---
name: augmem-wave-hardener
description: Run continuous, zero-regression RED->GREEN hardening waves across any repository using deterministic scripted tools (`wave_guard`) and cross-repo bug-class memory without regressing working behavior.
triggers:
  - wave hardener
  - wave_guard
  - red green wave
  - golden diff
  - sealed manifest
  - recall autopsy plan
---

# Continuous Wave Hardening (`wave_guard`)

Use this workflow in any coding agent (Claude Code, Codex, Gemini, or local CLI) to run continuous bug-hunting and hardening waves safely using `augmem` deterministic scripted tools (zero model calls for gating, receipts, or math).

## 1. Classify Risk Before Editing (`classify_risk`)

Call `wave_guard` with `op: "classify_risk"`, your intended `paths`, and optional `bug_class`:
- **`blocked_frozen` (`BLOCKED`)**: matches a hard freeze pattern (for example `*.css`, database files, key files, or credential files). Stop immediately unless the owner gives explicit approval.
- **`tier0_safety`**: crash, panic, OOM, lock poisoning, symlink/FIFO TOCTOU, overflow, or UTF-8 boundary fix on invalid inputs. Requires `red_green_proof`, `targeted_propfuzz`, and `sealed_manifest`.
- **`tier1_contract`**: parser, HTTP, CLI, auth, or config strictness change. Requires `historical_compat_replay`, `red_green_proof`, and `sealed_manifest`.
- **`tier2_core`**: scoring, ranking, index, storage, schema, or UI change. Requires `golden_benchmark_parity`, `readonly_snapshot_replay`, `red_green_proof`, and `sealed_manifest`. Unclassified paths fail closed to `tier2_core`.

## 2. Prevent Parallel Lane Collisions (`check_overlap`)

Before starting parallel worker lanes, run `wave_guard` with `op: "check_overlap"` and every lane's normalized file list. Any exact or parent/child path collision returns `BLOCKED`.

## 3. Prove Every Fix RED -> GREEN (`verify_red_green`)

1. Write a minimal reproduction test before changing production code and capture its failing exit code, byte length, and SHA-256 output digest.
2. Apply the smallest fix that addresses the root cause.
3. Re-run the exact same test and capture its passing exit code, byte length, and SHA-256 output digest.
4. Pass both sets to `wave_guard` (`op: "verify_red_green"`). It rejects missing failures, failed post-runs, empty outputs, and identical proof digests.

## 4. Guard Happy-Path Behavior (`golden_diff`)

For any `tier1_contract` or `tier2_core` change, run `wave_guard` (`op: "golden_diff"`) over `before` and `after` item records (`{id, passed, score}`):
- Any `passed: true -> false` regression, dropped golden item, or score drop beyond `score_tol` returns `BLOCKED`.
- Only an explicit `owner_override: true` with a non-empty `owner_reason` yields `OVERRIDE_APPROVED`, and all regressions remain listed transparently.

## 5. Run Recall Autopsy Waves Safely (`recall_autopsy_plan`)

Keep tuning splits (`lab`) strictly separate from held-out evaluation splits (`fresh`):
- Calling `recall_autopsy_plan` with `split: "fresh"` and `mode: "tune"` returns `BLOCKED`.
- Categorize misses across `retrieval`, `temporal`, `multi_hop`, `abstention`, and `reader`, then follow the recommended scripted tools (`autopsy`, `paired_delta`, `falsify`, `ab_ci`, `mde`, `stats`, `calibrated_verdict`).

## 6. Seal and Verify Monotonic Gate Manifests (`seal_manifest` / `verify_manifest`)

After every wave:
1. Run `seal_manifest` with `wave_id`, per-gate `{id, sha256, checks}`, and `prev_manifest`. It enforces that no prior gate disappears or loses check count.
2. Re-verify future runs with `verify_manifest` against the sealed `manifest_sha256` and `min_total_checks`. Any tampering, missing gate, or check-count drop returns `BLOCKED`.

## 7. Cross-Repo Bug-Class Memory

After sealing a wave, store one compact lesson per newly discovered bug class in project memory (root cause, failing signature, minimal fix pattern, and verification command) so future waves check for the same class first.

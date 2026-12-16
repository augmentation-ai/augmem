---
name: diagnosing-bugs
description: Disciplined root-cause debugging loop for hard bugs, regressions, and performance issues. Enforces RED-first reproduction at real runtime seams, 3-5 falsifiable hypotheses, one-variable probes, regression tests, and saving root causes to lessons/.
triggers:
  - regression
  - root cause
  - flaky test
  - stack trace
  - reproduce failure
---

# Disciplined Bug Forensics

1. **Search memory first:** Call `memory_context` for `lessons/` and past fixes in the affected subsystem before theorizing.
2. **Build a RED-capable feedback loop first:** Reproduce the exact user-visible failure at the real runtime seam before changing a single line of production code.
3. **Form 3-5 falsifiable hypotheses:** Rank by likelihood and cost to test; eliminate each with a one-variable probe instead of guessing or stacking edits.
4. **Fix the root cause, not the symptom:** Keep the diff minimal and verify the original repro flips RED -> GREEN.
5. **Lock it in permanently:** Add an automated regression test (and an invariant check if it is a recurring class) and save the root cause + fix in `lessons/` via `memory_save`.

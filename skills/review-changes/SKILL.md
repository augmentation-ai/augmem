---
name: review-changes
description: Four-pass independent adversarial code review covering repo standards/smells, the owner's actual ask, active decisions/ADRs, and lessons from memory before merging or releasing.
triggers:
  - pull request
  - adversarial review
  - security audit
  - code review
  - release gate
---

# Four-Pass Adversarial Code Review

Run four distinct checks before approving any branch, PR, or release:
1. **Standards & security baseline:** Formatting, strict linter (`-D warnings`), no hardcoded secrets/paths, symlink/traversal defense, bounded allocations/inputs, zero silent error swallowing.
2. **Owner's actual ask:** Verify the diff solves the real request end-to-end without unasked scope creep or missing edge cases.
3. **Active `decisions` & ADRs:** Call `memory_bootstrap` / check `decisions` — confirm zero silent contradictions with settled choices (any intentional change must carry `Supersedes <id>:`).
4. **Memory `lessons/`:** Query `lessons/` for the touched modules to guarantee past bug classes are not reintroduced.

Never approve based on reading a summary alone — execute the real build and test suite cleanly in an isolated environment.

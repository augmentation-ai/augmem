---
name: self-maintenance
description: Run deterministic zero-LLM self-maintenance on your augmem store — upkeep, blind backup-and-restore parity drill, repo wiki refresh, <4 KB NOW.md compaction, and 7-invariant health board.
triggers:
  - self-maintenance
  - invariants board
  - backup drill
  - restore drill
  - augmem maintain
---

# Deterministic Self-Maintenance (`augmem maintain`)

Run one zero-LLM command manually or on an hourly cron / systemd timer:

```bash
augmem maintain \
  --store ~/.augmem/memory.store \
  --repo /path/to/your/repo \
  --now .augmem/NOW.md \
  --board-out .augmem/BOARD.md
```

What it proves deterministically (no model calls, SHA-256 receipt):
1. **`upkeep`:** Links `Supersedes` decision chains and reversibly demotes exact duplicates to `on-demand` reach while protecting `pinned` and `skills/*`.
2. **`sync-repo`:** Refreshes `wiki/<slug>`, `skills/<slug>`, and `git/<slug>` idempotently (skipping unchanged sections and refusing secret-shaped content).
3. **`compact-now`:** Enforces the strict `<4 KB` cap on `NOW.md` while mechanically verifying 100% receipt token conservation across `NOW.md ∪ archive`.
4. **`drill`:** Copies the store into a temp directory, strictly decodes every node from the copy, verifies exact SHA-256 content-digest parity (`DRILL_OK`), and cleans up.
5. **`board`:** Evaluates all 7 invariants (`INV-STORE-INTEGRITY`, `INV-SECRET-HYGIENE`, `INV-DECISIONS-HYGIENE`, `INV-DUPLICATE-HEALTH`, `INV-WIKI-COVERAGE`, `INV-ENCRYPTION-POSTURE`, `INV-VECTOR-ERA`) and exits non-zero if any invariant is `VIOLATED`.

---
name: decision-records
description: Record binding architectural and product decisions with deterministic conflict guards and additive supersession chains. Use before changing any plan, design, or public API.
triggers:
  - architectural decision
  - supersede
  - decision conflict
  - standing policy
  - memory_decide
---

# Binding Decision Records

1. **Check before changing:** Run `memory_bootstrap` or query `decisions` before modifying architecture, public interfaces, or standing policies.
2. **Record via `memory_decide` / `augmem decide`:**
   - The engine automatically checks active non-superseded decisions for overlap and returns `conflict_detected` (CLI exit `3`) before allowing silent contradictions.
   - To intentionally change an earlier decision, pass `supersedes: [<old_id>]` (or `--supersedes <old_id>`), preserving full auditability.
3. **Link superseded chains:** `augmem upkeep` / `memory_upkeep` deterministically links `superseded_by` on retired decisions so active recall stays clean while history remains walkable.

---
name: grill-me
description: Relentless design interview that settles an architecture or product plan one round of numbered questions at a time, checks memory first so settled decisions are never asked twice, and records every answer via memory_decide.
triggers:
  - grill me
  - design interview
  - settle plan
  - architecture trade-off
  - design fork
---

# Relentless Design Interview (`grill-me`)

1. **Check memory first:** Call `memory_bootstrap` and search `decisions` + `wiki/*` so you never re-ask anything already settled.
2. **Ask 3-5 sharp, numbered, high-leverage questions per round** targeting genuine forks, failure modes, security boundaries, and irreversible trade-offs. Offer a concrete recommendation for each.
3. **Record every settled answer immediately** via `memory_decide` (using `supersedes: [id]` if the owner changes their mind).
4. **Stop interviewing as soon as the critical path is unambiguous** and summarize the final spec + decision IDs before writing code.

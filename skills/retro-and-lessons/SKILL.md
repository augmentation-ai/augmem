---
name: retro-and-lessons
description: Post-mortem and continuous improvement playbook. After a rough session, bug, or failed release, fix the environment (skills, tests, invariant checks) and save concrete lessons in memory rather than hoping agents remember next time.
triggers:
  - retrospective
  - post-mortem
  - author a skill
  - build a skill
  - lesson learned
---

# Retrospective: Fix the Environment, Not Just the Prompt

1. **Identify where time was lost or a mistake slipped through** using real logs and `debug.diagnose` / `debug.autopsy` scripted tools.
2. **Save a crisp lesson in `lessons/`:** One self-contained record naming the exact failure mode, root cause, and mechanical prevention.
3. **Upgrade the guardrail:** Add a unit/E2E test, a linter rule, a `board` invariant, or update the relevant `SKILL.md` so the same failure is caught automatically on every future run.
4. **Verify the upgraded check catches the old bug** (RED on the old behavior, GREEN on the fix).
5. **Author or upgrade a live skill in memory (`skills/<slug>`):** Whenever a fix or workflow will recur, save a concise playbook via `memory_save` with `namespace: "skills/<slug>"` and YAML frontmatter (`name`, `description`, `triggers`). `augmem` immediately registers it as an MCP prompt (`skill_<slug>`) and auto-triggers it on matching future queries across every agent.
6. **Feed the reversible rating loop (`memory_rate` / `augmem rate`):** Mark helpful or stale recalled records (`useful|wrong|stale|irrelevant` + optional `correct_id`) so ranking improves deterministically while staying 100% reversible (`undo`/`reset`).

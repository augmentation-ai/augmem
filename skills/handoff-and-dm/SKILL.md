---
name: handoff-and-dm
description: Coordinate seamlessly across sessions and across multiple AI assistants (Claude Code, Codex, Cursor, Gemini, local models) using caller-attributed async DMs (`memory_dm`) and structured handoffs (`memory_handoff`).
triggers:
  - handoff
  - cross-agent
  - async dm
  - sibling agent
  - dm inbox
---

# Multi-Agent Handoffs & Async DMs

1. **Before stopping mid-task or handing off to another assistant:**
   - Call `memory_handoff` (`augmem handoff`) with exact topic, sender, verified state, commit SHAs, blockers, and concrete next steps.
   - Run `augmem compact-now --file .augmem/NOW.md` so the rolling status file stays under 4 KB with 100% receipt conservation.
2. **Direct cross-agent messaging:**
   - Leave targeted updates with `memory_dm` (`action: "send"`, caller-attributed `From <agent>:` with SHA-256 content receipt).
   - On startup, check `memory_dm` (`action: "inbox"`) for messages addressed to your role.
3. **Zero copy-paste tax:** Never ask the human to relay messages or paste files between assistants sharing the same `augmem` store.

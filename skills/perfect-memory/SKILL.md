---
name: perfect-memory
description: Use on every session start and before saving/editing anything that depends on prior project state, decisions, preferences, or architecture. Enforces zero-LLM memory curation, additive history, and recall-first discipline.
triggers:
  - perfect memory
  - session bootstrap
  - compact-now
  - memory upkeep
  - rate recall
---

# Perfect Memory Operating Protocol

1. **Recall first:** Call `memory_bootstrap` at session start and `memory_context` before answering questions or changing code that depends on prior decisions.
2. **Save lasting outcomes immediately:** One clear, self-contained fact per record with date (`YYYY-MM-DD`) and concrete identifiers. Never save small talk or secrets.
3. **Zero LLMs organize memory:** Never ask a model to summarize, reorganize, or delete memory. Run deterministic `memory_upkeep` / `augmem maintain` instead.
4. **Additive-only & reversible:** Never delete history. Exact duplicates are demoted reversibly to on-demand reach (`augmem upkeep`); changed decisions use `Supersedes <id>:`.
5. **Keep local working state `< 4 KB`:** Use `augmem compact-now --file .augmem/NOW.md` before context compaction so every commit SHA and receipt ID is mechanically conserved in `NOW.md ∪ archive`.

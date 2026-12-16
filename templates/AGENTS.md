# Agent Bootstrap Hook (`AGENTS.md`) — augmem Perfect Memory Protocol

> Drop this file at your project root (or symlink as `CLAUDE.md`) and run:
> ```bash
> augmem seed-rules --store ~/.augmem/memory.store
> augmem sync-repo . --store ~/.augmem/memory.store
> ```

Memory is the single live source of truth. Never rely on stale operational notes when live memory has newer decisions or synced repo docs.

## First Turn (Every New Session)
1. Call `memory_bootstrap` (or run `augmem bootstrap --store ~/.augmem/memory.store`) to load:
   - `pinned` standing rules (binding; never violate silently)
   - Active (non-superseded) `decisions`
   - Synced repository wikis (`wiki/*`), skills (`skills/*`), and git commit digests (`git/*`)
2. Call `memory_context` for your current task before answering or editing code that depends on prior work.
3. Check `memory_dm` (`action: "inbox"`) if working alongside other agents.

## Standing Safety & Quality Floor
- **Zero LLMs organize memory:** Never use a model to organize, prune, or curate memory. Maintenance is strictly deterministic (`memory_upkeep` / `augmem maintain` / `augmem board` / `augmem compact-now`).
- **Additive-only history:** Never overwrite or delete past knowledge. Record updates as new entries and supersede decisions explicitly via `memory_decide` (`supersedes: [id]`).
- **Decision conflict check:** Before changing architecture, plans, or public interfaces, call `memory_decide` or check active `decisions`. On conflict, stop and ask the owner.
- **Zero secrets in memory:** Never save, print, or commit API keys, tokens, passwords, or private keys. Use secret-by-name references or `augvault` (`vault_use`).
- **Zero-token math & debugging:** Use `scripted_tools_list` / `scripted_tools_run` (`falsify`, `paired_delta`, `ab_ci`, `mde`, `stats`, `debug.replay`, `debug.diagnose`, `debug.autopsy`) instead of hand-calculating stats or guessing why a loop stalled.
- **Keep `NOW.md` under 4 KB:** Run `augmem compact-now --file .augmem/NOW.md` to losslessly archive old logs while mechanically conserving every commit hash and receipt ID.

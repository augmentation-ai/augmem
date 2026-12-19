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
- **deterministic (no model calls) math & debugging:** Use `scripted_tools_list` / `scripted_tools_run` (`falsify`, `paired_delta`, `ab_ci`, `mde`, `stats`, `debug.replay`, `debug.diagnose`, `debug.autopsy`) instead of hand-calculating stats or guessing why a loop stalled.
- **Keep `NOW.md` under 4 KB:** Run `augmem compact-now --file .augmem/NOW.md` to losslessly archive old logs while mechanically conserving every commit hash and receipt ID.

## Compounding Skills & Auto-Learning Loop
- **Build & upgrade skills in memory:** Whenever you solve a non-trivial bug, discover a sharp gotcha, or establish a repeatable workflow, save it directly into `skills/<slug>` via `memory_save` with YAML frontmatter (`name`, `description`, `triggers: [...]`). `augmem` automatically exposes every `skills/<slug>` record as a native MCP prompt (`skill_<slug>`) and appends `A skill applies: ...` hints whenever a future query matches its triggers — across all sessions and sibling agents.
- **Rate recalled results (reversible learnloop):** When a recalled record is especially helpful, stale, wrong, or irrelevant, call `memory_rate` (`op: "rate"`, `record_id`, `verdict: "useful"|"wrong"|"stale"|"irrelevant"`, optional `correct_id`) or `augmem rate`. Ratings are logged additively in `feedback/ratings`, gently nudge ranking importance without editing record text, and are 100% reversible (`op: "inspect"|"undo"|"reset"`). Combined with `--profile production` (FSRS spaced-repetition feedback + `RECALL_V2` correction/diversity/abstention), recall quality compounds automatically over time.
- **Encrypted stores & keys:** Protect local stores at rest with `augmem keygen --out ~/.augmem/store.key` and `augmem encrypt-store --store ~/.augmem/memory.store --key-file ~/.augmem/store.key` (XChaCha20-Poly1305 AEAD v2; rotate anytime with `augmem rekey`), and keep external API secrets in `augvault` (`vault_use`).

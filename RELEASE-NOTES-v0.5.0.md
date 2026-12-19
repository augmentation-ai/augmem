# augmem v0.5.0

**The Complete Sovereign Agent Memory & Self-Maintaining Operating Layer — Single Native Rust Binary, Zero LLMs in Memory**

`augmem v0.5.0` bundles our production rank-16 Nomic LoRA retrieval adapter alongside the full zero-LLM self-maintaining memory operating layer: Git/GitHub repository wiki-in-memory ingestion, native governance & invariants board, blind restore drills, lossless `<4 KB` `NOW.md` rolling compaction, caller-attributed cross-agent messaging & handoffs, 12 clean-room agent playbooks, and all 22 deterministic (no model calls) scripted tools for statistics and debugging — all exposed over both CLI and native `stdio` MCP.

> **Designed to pair with an agent IDE:** Pair `augmem` over native MCP (`stdio`) with an agent IDE or MCP host such as **Cloudroom**, Claude Code, OpenAI Codex CLI, Cursor, Windsurf, or Gemini CLI so every thread and assistant shares one persistent brain, one conflict-guarded decision ledger, synced repo wikis, and the same playbooks.

## Highlights

### 1. Bundled Custom LoRA Adapter & Production Retrieval Profile
- Ships `adapters/augmem-t11-adapter.safetensors` (`2.3 MiB`, 24 `F32` tensors, zero embedded metadata/text strings, SHA-256 `f8b04b8404d36ab277d842caaf8a81cb5cd9fff155c4287d27770721f1800a5e`) directly in the repository, OCI image, and release bundle. See `MODELS.md` for provenance disclosure (the original training corpus is not published in-repo; disable anytime with `AUGMEM_NO_ADAPTER=1` to evaluate base `nomic-embed-text-v1.5` alone, or override with `AUGMEM_NOMIC_ADAPTER`).
- **Upgrading from `v0.4.x`:** Existing stores encoded without the adapter either run `augmem encode --store ~/.augmem/memory.store --force` once to upgrade vectors into the `v0.5.0` adapter era, or set `AUGMEM_NO_ADAPTER=1` to keep the `v0.4.x` era. MCP `memory_save` guards against mixed-era writes automatically.
- Pass `--profile production` (or `AUGMEM_PROFILE=production`) to activate the full production multi-lane retrieval defaults (`BM25 k1=0.8`/`b=0.5`, temporal lanes, S2 guard & pool 200, window filtering, V3 evidence gate & receipts, and KaLM doc windowing) without overriding explicit user env vars.

### 2. Git & GitHub Wiki-in-Memory (`augmem sync-repo` / MCP `memory_sync_repo`)
- Deterministically indexes any local Git repository (or public `https://` GitHub repository via CLI) into `wiki/<slug>` section-by-section with heading breadcrumbs (`File.md § H1 > H2 > H3`), `SKILL.md` playbooks into `skills/<slug>`, and recent `git log` commit digests into `git/<slug>`.
- Project-scoped content-hash idempotent re-syncs, exact git commit/blob provenance, SSRF/symlink/traversal refusal, and inline secret guards that refuse credential-shaped sections.

### 3. Native Zero-LLM Governance, Self-Maintenance & Cross-Agent Messaging
- **`augmem decide` / MCP `memory_decide`:** Binding decisions in `decisions` with an automatic deterministic **Decision Conflict Guard** against active non-superseded decisions (exiting `3` / `conflict_detected` on overlap until `--supersedes` or `--force` is passed; strictly restricted to existing older decisions in the same project scope).
- **`augmem pin` / MCP `memory_pin` + `augmem seed-rules`:** Idempotent permanent standing rules in `pinned`.
- **`augmem bootstrap` / MCP `memory_bootstrap`:** One-shot deterministic session-start priming packet (pinned rules, active non-superseded decisions, synced repo wikis/skills/git digests, recent lessons).
- **`augmem board` / MCP `memory_board`:** 6-invariant zero-LLM **Memory Board** (`INV-STORE-INTEGRITY`, `INV-SECRET-HYGIENE` without printing secret values, `INV-DECISIONS-HYGIENE`, `INV-DUPLICATE-HEALTH`, `INV-WIKI-COVERAGE`, `INV-ENCRYPTION-POSTURE`) outputting Markdown + SHA-256 receipt.
- **`augmem upkeep` / MCP `memory_upkeep`:** Deterministic `Supersedes` graph linking (strictly same-project decisions; never touches `pinned` or `skills/*`) + reversible exact-duplicate demotion (`Reach::OnDemand`).
- **`augmem drill` & `augmem maintain`:** Blind backup-and-restore SHA-256 parity drill (`DRILL_OK`) and one-command self-maintenance pass (`upkeep` + repo wiki refresh + `<4 KB` `compact-now` + blind restore `drill` + 6-invariant `board`) with `templates/augmem-maintain.{service,timer}`.
- **`augmem compact-now`:** Lossless `<4 KB` rolling `NOW.md` compactor with append-safe archive deduplication, overlap refusal, exact footer budgeting, and mechanical receipt token conservation.
- **`augmem dm` / `augmem handoff` / MCP `memory_dm`, `memory_handoff`:** Caller-attributed cross-agent async messaging (`dm/<recipient>`) with SHA-256 content receipts and structured `handoffs/<topic>` packets.
- **12 Clean-Room Agent Playbooks & Bootstrap Hook:** Bundled in `skills/*/SKILL.md` and `templates/AGENTS.md`.

### 4. 22 deterministic (no model calls) Scripted Tools (`augmem tools` / MCP `scripted_tools_list`, `scripted_tools_run`)
- Statistical & eval tools (17): `ab_ci`, `armplan`, `autopsy`, `delta`, `falsify` (bootstrap CI `KEEP`/`DROP`), `forge_suggest`, `judgecal`, `calibrated_verdict`, `knobs`, `mde`, `mirror`, `paired_delta` (exact McNemar), `reach`, `slatecensus`, `srs_due`, `srsknobs`, `stats`.
- Debugging tools (5): `debug.autopsy`, `debug.diagnose`, `debug.diff_era`, `debug.replay`, `debug.watch` — diagnose stuck loops, era diffs, and trace anomalies deterministically with zero LLM tokens and SHA-256 input/output receipts.
- CLI self-test: `augmem tools doctor` replays all built-in known-answer parity vectors (CLI-only).

## License
AGPL-3.0-or-later (commercial licensing available; see `LICENSING.md` and `MODELS.md`).

# augmem v0.5.0

**The Complete Sovereign Agent Memory & Operating Layer — Single Native Rust Binary, Zero LLMs in Memory**

`augmem v0.5.0` bundles our custom rank-16 Nomic LoRA retrieval adapter alongside the full zero-LLM memory operating layer: Git/GitHub repository wiki-in-memory ingestion, native governance & invariants board, lossless `<4 KB` `NOW.md` rolling compaction, and all 22 deterministic zero-token deterministic scripted tools for statistics and debugging — all exposed over both CLI and native `stdio` MCP.

## Highlights

### 1. Bundled Custom LoRA Adapter & Production Retrieval Profile
- Ships `adapters/augmem-t11-adapter.safetensors` (`2.3 MiB`, rank-16 Nomic LoRA, SHA-256 `f8b04b8404d36ab277d842caaf8a81cb5cd9fff155c4287d27770721f1800a5e`) directly in the repository and release bundle.
- Auto-discovered automatically when present alongside the binary (`./adapters/`, `<binary_dir>/adapters/`, `$AUGMEM_MODELS/adapters/`, or `~/.augmem/adapters/`). Override with `AUGMEM_NOMIC_ADAPTER` or disable anytime with `AUGMEM_NO_ADAPTER=1`.
- Pass `--profile production` (or `AUGMEM_PROFILE=production`) to activate the full production multi-lane retrieval defaults (BM25 `k1=0.8`/`b=0.5`, temporal lanes, S2 guard & pool 200, window filtering, V3 evidence gate & receipts, and KaLM rerank support) without clobbering explicit user env vars.

### 2. Git & GitHub Wiki-in-Memory (`augmem sync-repo` / MCP `memory_sync_repo`)
- Deterministically indexes any local Git repository (or public `https://` GitHub repository via CLI) into `wiki/<slug>` section-by-section with heading breadcrumbs (`File.md § H1 > H2 > H3`), `SKILL.md` playbooks into `skills/<slug>`, and recent `git log` commit digests into `git/<slug>`.
- Content-hash idempotent re-syncs, exact git commit/blob provenance, SSRF/symlink/traversal refusal, and inline secret guards that refuse credential-shaped sections.

### 3. Native Zero-LLM Governance & Invariants Layer
- **`augmem decide` / MCP `memory_decide`:** Binding decisions in `decisions` with an automatic deterministic **Decision Conflict Guard** against active non-superseded decisions (exiting `3` / `conflict_detected` on overlap until `--supersedes` or `--force` is passed).
- **`augmem pin` / MCP `memory_pin`:** Idempotent permanent standing rules in `pinned`.
- **`augmem bootstrap` / MCP `memory_bootstrap`:** One-shot deterministic session-start priming packet (pinned rules, active non-superseded decisions, synced repo wikis/skills/git digests, recent lessons).
- **`augmem board` / MCP `memory_board`:** 6-invariant zero-LLM **Memory Board** (`INV-STORE-INTEGRITY`, `INV-SECRET-HYGIENE` without printing secret values, `INV-DECISIONS-HYGIENE`, `INV-DUPLICATE-HEALTH`, `INV-WIKI-COVERAGE`, `INV-ENCRYPTION-POSTURE`) outputting Markdown + SHA-256 receipt.
- **`augmem compact-now`:** Lossless `<4 KB` rolling `NOW.md` compactor with append-safe archive deduplication and mechanical receipt token conservation.

### 4. 22 Zero-Token Deterministic Deterministic Scripted Tools for Statistics & Debugging (`augmem tools` / MCP `scripted_tools_list`, `scripted_tools_run`)
- Statistical & eval verbs: `falsify` (bootstrap CI KEEP/DROP), `paired_delta` (exact McNemar), `delta`, `ab_ci`, `mde`, `armplan`, `stats`, `autopsy`, `kev_verdict`, `judgecal`, `outcomes`, `mirror`, `doctor`, `forge_suggest`, `knobs`, `srsknobs`, `srs_due`.
- Agent debugging verbs: `debug.replay`, `debug.diagnose`, `debug.autopsy` — diagnose stuck loops and trace anomalies deterministically with zero LLM tokens and SHA-256 input/output receipts.

## License
AGPL-3.0-or-later (commercial licensing available; see `LICENSING.md` and `MODELS.md`).

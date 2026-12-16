---
name: wiki-in-memory
description: Keep any local Git or public GitHub repository's Markdown docs, wikis, SKILL.md playbooks, and recent git commit history indexed inside augmem with zero LLM calls.
triggers:
  - sync-repo
  - wiki in memory
  - index repository
  - github wiki
  - sync docs
---

# Repository & GitHub Wiki-in-Memory (`augmem sync-repo`)

```bash
# Sync a local Git repository (docs -> wiki/<slug>, SKILL.md -> skills/<slug>, commits -> git/<slug>)
augmem sync-repo /path/to/repo --store ~/.augmem/memory.store

# Sync any public GitHub repository directly (HTTPS-only, SSRF & symlink hardened)
augmem sync-repo https://github.com/org/repo --store ~/.augmem/memory.store
```

- Splits Markdown cleanly by heading hierarchy (`File.md § H1 > H2 > H3`) with git commit SHA, blob hash, and last-changed date.
- Re-syncs are 100% content-hash idempotent (unchanged sections are skipped).
- Automatically refuses sections matching secret patterns (`ghp_`, `github_pat_`, `AKIA`, `sk-proj-`, `sk-ant-`, private key blocks).

---
name: codebase-architecture
description: Design deep modules with narrow interfaces, clean testable seams, and minimal abstractions. Rank refactoring priorities from real git churn and memory lessons rather than aesthetic rewrites.
triggers:
  - architecture
  - refactor
  - module boundary
  - abstraction
  - codebase hotspot
---

# Deep Modules & Clean Seams

1. **Prefer deep modules:** Small, obvious public interface hiding complex implementation details. Avoid shallow pass-through wrappers and premature abstraction layers.
2. **Rank hotspots from evidence:** Cross-reference recent `git/<slug>` commit churn with `lessons/` bug records in memory to find where the codebase actually fights changes.
3. **Apply the deletion test:** Before adding a file, dependency, or helper, ask whether deleting or inlining it makes the design simpler and easier to test.
4. **Lock in the seam:** Every architectural cleanup must leave behind a narrow public contract verified by real integration tests.

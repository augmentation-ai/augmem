---
name: tdd-and-mutation
description: Test-driven development and mutation verification through public interfaces. Enforces real E2E seam smokes over mock-only tests and syntax-gated mutants to prove tests actually catch broken guards.
triggers:
  - mutation testing
  - red-first
  - tdd
  - regression test
  - mutant killed
---

# Public-Interface TDD & Mutation Verification

1. **Agree on seams first:** Test through real public CLI, HTTP, MCP, or library boundaries — never couple tests to private helper internals.
2. **One RED -> GREEN slice at a time:** Write the failing test for one behavior, confirm it fails for the expected reason, implement the simplest passing code, then refactor.
3. **No mock-only theater:** Mock only at true external boundaries. Storage, locks, sockets, permissions, and serialization must be exercised against real temp directories and real binaries.
4. **Prove your guards with mutants:** For security or data-integrity guards (symlinks, permissions, secret refusals, conflict checks), confirm that disabling the guard causes a real test to fail.
5. **Report failures honestly:** Never claim pass on a skipped check or hide flaky behavior.

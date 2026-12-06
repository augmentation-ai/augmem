# Changelog

## 0.1.0

First public release of augmem, a local-first memory engine for AI agents.
This is the text for the GitHub Release named `v0.1.0`.

### What ships

One Rust binary and one local store file. Retrieval is hybrid BM25 plus dense
vectors (nomic-embed-text-v1.5, run in-process), with an optional cross-encoder
rerank. Records are organised at write time: namespaces, classes, supersession
and corrections, and provenance on every record. The engine binds to loopback,
sends no telemetry, and does not call a language model on the retrieval path.

A zero-dependency Python client is included (`pip install ./python`).

### Interfaces

- Loopback HTTP: `augmem start --store PATH --port 7500` (the default port is 7500).
- Python: `Memory(store=PATH)` starts an engine, or `Memory(url="http://127.0.0.1:7500")` connects to one you started. The client refuses non-loopback URLs.
- MCP over stdio, protocol revision 2025-06-18: `augmem --mcp --store PATH`.
  The tools are `memory_context` (the retrieval tool to use), `memory_save`,
  and `memory_query` (lexical BM25 only, not the hybrid pipeline).

Model weights are not in the repository. `scripts/fetch-models.sh` downloads
nomic-embed-text-v1.5 and checks SHA-256. See MODELS.md before enabling the
optional KaLM reranker.

### Licence

Unless marked otherwise, project-authored code is AGPL-3.0-or-later. That
licence allows commercial use under its terms. A separate commercial agreement
is available for the portions 2821478 ALBERTA INC. (operating as Augmentation AI)
is authorized to license on different terms. See LICENSING.md. Third-party
components and model artifacts remain under their own licences.

### Not in this release

The orchestration product that sits on top of the engine (repository
integration, wiki and knowledge-base generation, project auto-creation, and
multi-agent orchestration) is a separate commercial product and is not in
this repository. The in-house encoder adapter used by the sealed benchmark
run is not included.

### Benchmark

On the official LongMemEval-S 500-question set, the deployed system scored
473 / 500 = 94.60% (95% Wilson CI 92.26–96.26%), sealed 2026-12-03, graded by
the unmodified official `evaluate_qa.py` and `gpt-4o-2024-08-06`.

Read the benchmark section of the README before quoting that number. In
particular: 233 of the 500 questions were used during development (held-out
267 scored 91.0%); the figure is end-to-end QA, not retrieval-only; the
deployed encoder adapter is not in this release; and this public build has
not been measured yet, so its score may differ.

### Security

The loopback HTTP interface has no authentication. Do not run it on a shared
host, and do not expose the port. Stores are plain files and are not
encrypted at rest. MCP is stdio to a local process, not a network listener.
Report vulnerabilities only through the channels in SECURITY.md.

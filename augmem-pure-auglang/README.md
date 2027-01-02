# AugMem v0.6.0 in Pure-AugLang v3.0.0

Use this optional runtime for a local memory service with an append-only event log, a resident index and cached queries. It serves authenticated JSON and SSE over loopback. Up to 16 workers handle requests. Saving, organizing and searching records require no generative model.

- [Build the hardened source](src/README.md)
- [Install in an isolated directory](INSTALL.md)
- [Check the measurements and limits](QUALIFICATION.md)
- [Return to the existing Rust engine](../engine/) or [Python SDK](../python/)

The native assets stay separate from the Git source tree. The three names (`augmemd`, `augctl-aug`, `augmem-import`) select the same executable. Commands select behavior. Existing databases, the Rust `v0.5.4` engine, the PyPI `v0.5.5` client, and package metadata are unchanged.

## Binary lineage (offline-sealed, cutover HOLD)

| Milestone | Binary size | Shared SHA-256 | Notes |
| --- | ---: | --- | --- |
| `100K`-record milestone (`scale-turbo-02`) | `329,480` B (`322 KiB`) | `9b8e717fbf3d6d209eb191e9a8c2b6db0991007d8cc1f7fb56d9b053c93825a1` | `100,000` records (`176.47 MB`), `28.2 MiB` RSS, `171 ms` warm audit, `1.24 ms` p50 repeat hit (`797 req/s`), `SIGKILL` zero-loss recovery. |
| `250K` qualification receipts (`assets.sha256`) | `346,296` B (`338 KiB`) | `a87217ca29ae8679dd7d1e49de9c8cf06f664fc7c1f62270893ff0f66658d3b8` | Receipts in [`receipts/`](receipts/) (`latency`, `swap`, `repeat`, `parent-scale`, `stress`, `post`). Discloses `archive2001..2020` miss-p95 spike. |
| Hardened source (`src/payload-r10.sha256`) | `358,312` B (`350 KiB`) | `3d6e21578be7292b008e1c5e5148e513a868f5cd3b09a92fa8cd4483b2a1f57f` | Built from [`src/gateway.aug`](src/gateway.aug) (`30eb3166...`) with PIE/NX/Full RELRO/`BIND_NOW`/Canary/`FORTIFY`/`SIGPIPE=IMMUNE`/`POPCNT`, `70/70` `k=50` exact parity (`DIFFS=0`), `SIGKILL` recovery. |
| **`v0.6.0-rc2` (`scale-turbo-07`, `assets-v060-rc2-scale-turbo-07.sha256`)** | **`362,288` B (`353.8 KiB`)** | `673114fc3bcf2f934217ab85e94444c3e3c6d8bde8d0d0e65522b572f37d933b` | **45.57x smaller** than unpacked Rust `v0.5.4` (`16,510,456` B). Closes `250K` / `835.5 MB` `archive2001..2020` spike with zero approximation: **`31.59 ms` JSON miss / `41.49 ms` SSE miss** (`<120 ms` PASS across standard, swap & restore), **`2.12/2.03 ms` hits**, **`42.96 ms` 240-concurrent max**, **`70/70` `k=50` parity (`DIFFS=0`)**, **`71/71` mutants**, **Full RELRO (`BIND_NOW` + `NOW PIE`)**, sole `libc.so.6` (`GLIBC_2.34`), `popcnt`, `0` IPv4 literals. |

The seven scripted tools are `memory_save`, `memory_recall`, `memory_open`, `memory_forget`, `memory_restore`, `memory_update_summary` and `memory_upkeep_done`. Recall defaults to 50. Forget and restore append visibility events. Neither erases content. Protect committed segments and retain an independently trusted root to detect wholesale replacement of a snapshot.

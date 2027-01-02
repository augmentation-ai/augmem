# AugMem v0.6.0 release candidate

The [opt-in Pure-AugLang v3.0.0 runtime](augmem-pure-auglang/README.md) adds a bounded worker pool and shared repeat-query cache. Each slot has a writer lock. After a successful write, the parent refreshes the affected index before dispatching the next reader. The first read can still pay for that refresh.

## What is included in this update

- **Hardened Pure-AugLang v3.0.0 source (`augmem-pure-auglang/src/`):** Single-source engine (`gateway.aug`, `87,019` B, SHA-256 `30eb31660cb458b77ef65e79bba62ec4b6aff92d9b67e555d1f6fc95b1e2aed2`), compiler driver (`driver.aug`), self-tests, and synthetic import fixture (`sample.jsonl`). Compiled binaries stay outside Git; `payload-r10.sha256` pins the hardened `358,312`-byte (`350 KiB`) binary digest (`3d6e2157...`).
- **Offline qualification receipts (`augmem-pure-auglang/receipts/`):** Reproducible synthetic `250K`-record latency, crossover, stress, isolation, and tamper receipts for the `346,296`-byte (`338 KiB`) baseline build (`assets.sha256`: `a87217ca...`) plus historical retrieval tables (`beam-03.tsv`, `grounding-02.tsv`, `micropack-04.tsv`).
- **Verified Pure-AugLang milestones (all offline / synthetic, zero live cutover):**
  - `322 KiB` (`329,480` B) `100K`-record engine milestone: `176,467,940` B (`176.47 MB`) store, `28,880 KiB` (`28.2 MiB`) RSS at readiness, `171 ms` warm audit, `1,236 us` (`1.24 ms`) p50 JSON repeat hit (`797 req/s`), `SIGKILL` zero-loss recovery.
  - `350 KiB` (`358,312` B) Release 10 hardened build: PIE, NX, Full RELRO (`BIND_NOW`), stack canary, `FORTIFY`, `SIGPIPE=IMMUNE`, hardware `POPCNT`, sole `libc.so.6` (`GLIBC_2.34`), `0` RPATH/RUNPATH, `0` IPv4 literals, `70/70` `k=50` exact parity (`DIFFS=0`), and `SIGKILL` zero-loss crash recovery.
  - Offline LongMemEval-S retrieval and packing: `470/470 (100%)` Any@50/All@50 in `4.56 s` (`MRR@50 = 0.939137`); surgical turn-level micro-packing retains `466/470 (99.15%)` any gold session in `4 KiB` (~1,000 tokens) and `467/470 (99.36%)` in `8 KiB` (~2,000 tokens); deterministic grounding diff runs in `8.3 us/Q` (`4 KiB`) and `7.8 us/Q` (`8 KiB`) with `138/470` answerable informational notes noted openly.
  - BEAM 100K development set: `337/360` any@50 (`236/360` all@50, `MRR@50 = 0.500609`); summary ranking (`33/40` any, `3/40` all) remains an open gap.

## `v0.6.0-rc2` (`scale-turbo-07`, `250K` `<120 ms` ceiling CLOSED)

- **Binary:** `362,288` B (`353.8 KiB` -- **45.57x smaller** than unpacked Rust `v0.5.4` `16,510,456` B; compressed Linux x86-64 tarball `418,412` B vs `9,236,148` B = **22.07x smaller**), SHA-256 `673114fc3bcf2f934217ab85e94444c3e3c6d8bde8d0d0e65522b572f37d933b` (pinned in `augmem-pure-auglang/assets-v060-rc2-scale-turbo-07.sha256`).
- **Hardening:** ELF64 x86-64 PIE, NX, **Full RELRO (`GNU_RELRO` + `BIND_NOW` + `NOW PIE`)**, sole `libc.so.6` (`GLIBC_2.34`), `0` RPATH/RUNPATH, `0` IPv4 literals, hardware `popcnt`, dual-umask `022 == 077` `BYTE_IDENTICAL`.
- **250K / `835,500,725` B latency (`<120 ms` PASS across all arms):** JSON miss **`p95=31.59 ms`** (hit **`2.12 ms`**, `522 req/s`), SSE miss **`p95=41.49 ms`** (hit **`2.03 ms`**, `530 req/s`, **16.9x faster** than `scale-turbo-06` `702.81 ms`), Swap JSON `2001..2020` **`39.96 ms`**, Swap SSE `1001..1020` **`31.63 ms`**, Restore JSON **`32.22 ms`**, Restore SSE **`40.09 ms`**.
- **Correctness & concurrency:** `70/70` `k=50` exact parity (`DIFFS=0` vs `-04` & `-06`), `71/71` compiled mutants (`0` survivors), `240/240` concurrent multi-scope (`foreign=0`, `max=42.96 ms`), `480/480` CAS (`torn=0 leak=0`), offline smoke `recall@1/@5/@50=1.0` (`miss_p95=4.44 ms`, `hit_p95=1.36 ms`).

## Live vs. Candidate boundary

The Rust engine (`v0.5.4`), Python package (`v0.5.5`), MCP manifest (`server.json`), and current defaults are unchanged. Hosted `v0.5.x` LongMemEval-S remains **98.0% (490/500)** overall and **98.13% (262/267)** on held-out Fresh-267 (self-reported, unmodified `evaluate_qa.py`, `gpt-4o-2024-08-06` grader, Claude reader). Use a separate disposable store when testing the Pure-AugLang runtime. See [installation](augmem-pure-auglang/INSTALL.md), [source build](augmem-pure-auglang/src/README.md), and [qualification](augmem-pure-auglang/QUALIFICATION.md).

Publication of prebuilt `v0.6.0` binaries requires owner authorization. Hosted cutover remains on hold pending an official end-to-end result of at least `490/500`, and owner authorization.

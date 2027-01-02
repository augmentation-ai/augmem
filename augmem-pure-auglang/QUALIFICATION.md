# Native runtime qualification

**The larger fixture missed the 120 ms p95 target.** Do not advertise a sub-120 ms miss guarantee. The slower requests followed the query range in a crossover check. The underlying bottleneck remains unresolved.

## Independent measurements

The 346296-byte Linux x86-64 PIE requires libc only through GLIBC 2.34. Dual umask builds matched all three executable assets. Their shared SHA-256 is a87217ca29ae8679dd7d1e49de9c8cf06f664fc7c1f62270893ff0f66658d3b8. Byte scans found no embedded dotted IPv4 addresses.

| Synthetic workload | JSON miss p95 | SSE miss p95 |
|---|---:|---:|
| Upstream receipt, 250000 rows, 402002106 bytes | 90.515 ms | 87.955 ms |
| Imported fixture, 250000 rows, 836700725 bytes | 106.115 ms | 1141.494 ms |
| After one write, ranges exchanged | 1195.025 ms | 135.510 ms |
| After one write, original ranges | 127.296 ms | 1167.755 ms |

Each arm measures 20 distinct queries after one warm-up, k=1, with an immediate repeat per query. P95 is the 19th sorted value. JSON used archive1001 through archive1020 and SSE used archive2001 through archive2020, reversed for the crossover. See receipts/latency, swap, repeat and parent-scale. These are shared-host observations. Profile the archive2001 range on long records before tuning transport.

The imported fixture uses three independent scopes of 100000, 50000 and 100000 rows. Three clients each issued 40 recalls and 40 opens with a two-second elapsed deadline per operation. All 240 succeeded with the expected scope markers and no foreign markers. A separate 16-client run completed 480 shared-key requests with no observed torn responses, cross-scope markers or stuck workers. The cache uses per-slot atomic writer exclusion and generation checks.

After a write the first read took 372.076 ms. The two subsequent cache hits took 4.031 and 2.316 ms, within the 15 ms target. The original smaller-store receipt records 296.131 ms for refresh and 3.240 and 5.496 ms for hits. The first read still pays for index refresh.

## 100K-record milestone (`322 KiB` binary)

In the earlier `329,480`-byte (`322 KiB`, SHA-256 `9b8e717fbf3d6d209eb191e9a8c2b6db0991007d8cc1f7fb56d9b053c93825a1`) synthetic single-scope benchmark:

- At `100,000` records, the store occupied `176,467,940` bytes (`176.47 MB`, `149,266,685` data bytes) with `28,880 KiB` (`28.2 MiB`) RSS at listener readiness.
- Warm-page Merkle audit completed in `171 ms`.
- Serial loopback `k=1` repeat hits measured `1,236 us` (`1.24 ms`) p50 / `1,483 us` p95 (`797 req/s`) over JSON, and `1,375 us` p50 / `1,565 us` p95 (`742 req/s`) over SSE (`42/42` repeats hit cache).
- Serial miss latency at `100,000` records measured `19,323 us` p50 / `84,910 us` p95 (`39 req/s`) JSON and `18,900 us` p50 / `95,435 us` p95 (`27 req/s`) SSE. These are selective `k=1` observations, not broad `k=50` or concurrent estimates.
- A simulated `SIGKILL` after persisting half an unpublished segment preserved all committed bytes and accepted the next append.

## `scale-turbo-07` (`353.8 KiB`, `250K` `<120 ms` ceiling CLOSED)

The updated [`src/gateway.aug`](src/gateway.aug) (`bb250a85bdb0206a50fd15b69ab07b44cfdf32c0cb92fd8012ca6c3433a6a01`) resolves the `archive2001..2020` miss-p95 spike completely with zero recall approximation.

- **Root cause:** 7 of 20 queries in `archive2001..2020` (`2001, 2004, 2006, 2008, 2011, 2013, 2018`) collided on the 2-bit `(x, y)` Bloom filter (`q+56`, `q+64`) with common words present in all `100,000` records (`0/20` in `archive1001..1020`). Because only `~327/100,000` records hit the 1024-bit filter (`vec_any`), `floor` stayed below `7010` for the first `~19,600` records, triggering `~19,600` unnecessary `refine_cached` / `c_memmem` JSON decodes when `bonus` was mathematically guaranteed to be `0`.
- **Exact fix:** Added three Pure-AugLang helpers (`can_skip_no_vec_exact`, `can_skip_no_bonus_exact`, `can_zero_bonus_exact`). Because `words()` produces space-bounded lowercase `[a-z0-9]` tokens for both `query` and `field(r, 9)`, whenever every query word hashes to `h > 1` (`q_words_ok && q_cnt > 0`) and `!vec_all` holds on the 1024-bit Bloom bitmap, exact phrase bonus is mathematically `0`. When `floor < 7010` and `space == ""` and resident `rd(d+104) != fingerprint("_upkeep")`, `bonus` resolves in `O(1)` without mapping or parsing the row.
- **Measured `250K` / `835,500,725` B / 3-scope results (`362,288` B, Full RELRO `BIND_NOW` + `NOW PIE`, SHA-256 `673114fc3bcf2f934217ab85e94444c3e3c6d8bde8d0d0e65522b572f37d933b`):**
  - JSON miss (`archive1001..1020`): `p50=20.05 ms`, **`p95=31.59 ms`** (`40 req/s`, PASS `<120 ms`) | hit: `p50=1.86 ms`, **`p95=2.12 ms`** (`522 req/s`)
  - SSE miss (`archive2001..2020`): `p50=31.12 ms`, **`p95=41.49 ms`** (`30 req/s`, PASS `<120 ms`, **16.9x faster** vs `scale-turbo-06`, **33.0x faster** vs `scale-turbo-04`) | hit: `p50=1.83 ms`, **`p95=2.03 ms`** (`530 req/s`)
  - Swap JSON (`2001..2020`) **`p95=39.96 ms`** (`max=40.50 ms`), Swap SSE (`1001..1020`) **`p95=31.63 ms`** (`max=34.08 ms`), Restore JSON **`p95=32.22 ms`**, Restore SSE **`p95=40.09 ms`**
  - Concurrent `240/240` (`3x80` string IDs): **`foreign=0`, `max=42.96 ms`** (**24.8x faster** vs `scale-turbo-06`)
  - `k=50` exact parity: **`70/70 IDENTICAL (DIFFS=0)`** against both `scale-turbo-04` and `scale-turbo-06`
  - Compiled mutants: **`71/71 passed`** (`0` survivors, unchanged control `rc=0`); `CAS 480/480` (`torn=0 leak=0`); post-write hits `1.23/1.10 ms`; offline smoke `recall@1/@5/@50=1.0`, `miss_p95=4.44 ms`, `hit_p95=1.36 ms`; dual-umask `022 == 077` `BYTE_IDENTICAL`; `SIGKILL` recovery & tamper `rc=65` PASS; `VmRSS=68,944 KiB` (`VmSwap=0 KiB`).

## Release 10 hardened build (`350 KiB`, source in `src/`)

The [`src/`](src/README.md) engine (`gateway.aug`, `87,019` B, SHA-256 `30eb31660cb458b77ef65e79bba62ec4b6aff92d9b67e555d1f6fc95b1e2aed2`) compiles dual-umask (`022 == 077`) to a `358,312`-byte (`350 KiB`) Linux x86-64 PIE (`3d6e21578be7292b008e1c5e5148e513a868f5cd3b09a92fa8cd4483b2a1f57f`) with NX, Full RELRO (`BIND_NOW`), stack canary, `FORTIFY`, `SIGPIPE=IMMUNE`, hardware `POPCNT`, sole `libc.so.6` (`GLIBC_2.34`), `0` RPATH/RUNPATH, and `0` IPv4 literals. Offline verification matched `70/70` `k=50` queries (`DIFFS=0`) against both the `338 KiB` receipt build and prior candidate, and passed `SIGKILL` crash recovery.

## Offline retrieval tables (archived development evidence)

The archived retrieval receipts in `receipts/` come from separate offline Pure-AugLang benchmarks (no reader model, no answer judge):

- **LongMemEval-S retrieval (`lme-abstain-03`):** `470/470 (100%)` Any@50 and All@50 in `4.56 s` (`4.559905 s` complete wall incl. preflight, `MRR@50 = 0.939137`). Zero-LLM lexical abstention reached `0.790745` AUROC (`+0.046880` over prior baseline); automatic refusal remains disabled pending semantic/entailment verification.
- **Surgical micro-packing (`receipts/micropack-04.tsv`):** `466/470 (99.15%)` any gold session and `440/470 (93.62%)` all gold sessions in `4 KiB` (`~1,000` tokens, `4.95 s` wall); `467/470 (99.36%)` any gold session in `8 KiB` (`~2,000` tokens).
- **Deterministic grounding diff (`receipts/grounding-02.tsv`):** `4.16 ms` (`8.3 us/Q`) at `4 KiB` and `3.89 ms` (`7.8 us/Q`) at `8 KiB` across 500 questions; `138/470` answerable rows receive informational notes (evaluate with reader models before tightening thresholds).
- **BEAM 100K dev set (`receipts/beam-03.tsv`):** `337/360` any@50, `236/360` all@50, `MRR@50 = 0.500609`; summarization (`33/40` any, `3/40` all) remains an open ranking gap.

## Safety and scope

The no-model check exercised direct operations under socket denial and a listener under outbound connection denial. The seven-tool catalog measured 1963 bytes. Invalid seed flags failed 16/16 and six invalid hosts failed with status 65. An interrupted synthetic append left the committed hashes intact and the next append succeeded. All 58 compiled mutants were detected after a successful unchanged control.

The archived retrieval tables are prior development evidence only. They are separate from this runtime replay and do not establish end-to-end answering accuracy. Official 490/500 QA and owner authorization remain required. No hosted switch or public release is included.

# Pure-AugLang v3.0.0 Engine Source

This directory contains the clean-room [AugLang v3.0.0](https://github.com/augmentation-ai/auglang/releases/tag/v3.0.0) source and synthetic verification harnesses for the opt-in `augmem` v0.6.0 runtime (offline-sealed, cutover **HOLD**).

Compiled binaries are **not** committed to Git. [`payload-r10.sha256`](payload-r10.sha256) pins the reproducible Linux x86-64 PIE digest for the hardened Release 10 build (`358,312` B / `350 KiB`, dual-umask `022 == 077`). The `346,296`-byte (`338 KiB`) build referenced by [`../assets.sha256`](../assets.sha256) corresponds to the earlier `250K` qualification receipts in [`../receipts/`](../receipts/).

## Contents

| File | Purpose |
| --- | --- |
| `gateway.aug` | Single-file engine, append-only WAL, Merkle audit, resident index, and authenticated loopback JSON/SSE gateway (`87,019` B, SHA-256 `30eb3166...`). |
| `driver.aug` | Compiler wrapper driver used with `--opt 3` (`-march=native`, `-Wl,--wrap=bcopy`, `-Wno-int-conversion`, `-ffp-contract=off`). |
| `witness.aug` | Unit self-check covering seed gating, constant-time bearer auth, and secret-prefix refusal. |
| `generate.aug` | Deterministic synthetic JSONL fixture generator for local scale tests. |
| `client.aug` | Loopback HTTP/SSE wire contract, pagination, and tenant-isolation probe. |
| `concurrent240.aug` | Multi-scope 240-operation concurrent deadline probe. |
| `cas_stress.aug` | 16-client shared-key compare-and-swap cache stress test. |
| `post_write_bench.aug` | Post-write refresh and repeat-hit latency probe. |
| `tamper.aug` | Single-bit `.wal` / segment / index tamper refusal test (`rc=65`). |
| `campaign.aug` | Compiled mutation-testing harness (`--opt 0` note below). |
| `sample.jsonl` | Two-row synthetic UTC leap-day import fixture. |
| `payload-r10.sha256` | Expected SHA-256 digest for the hardened Release 10 executable (`augmemd`, `augctl-aug`, `augmem-import`). |

## Building from source

Install [AugLang v3.0.0](https://github.com/augmentation-ai/auglang/releases/tag/v3.0.0) and a Linux x86-64 GCC toolchain, then build inside a private `0700` scratch directory:

```bash
umask 077
SCRATCH="$(mktemp -d)"
chmod 0700 "$SCRATCH"
export TMPDIR="$SCRATCH"
sed 's|/\^extern \.\* __open_2(/d|s/^extern .* __open_2(.*/extern int __open_2(const char *, int);/|' driver.aug > "$SCRATCH/driver_compat.aug"
auglang build "$SCRATCH/driver_compat.aug" --opt 2 -o "$SCRATCH/driver"
auglang build gateway.aug -o "$SCRATCH/augmemd" --opt 3 --cc "$SCRATCH/driver"
```

Note on `driver.aug`: the pinned `driver.aug` wrapper deletes `extern ... __open_2(` lines for the offline Part 11 compiler (which injects `-D_FORTIFY_SOURCE=2` automatically so `<bits/fcntl2.h>` declares `__open_2`). Rewriting that rule to an explicit prototype in `"$SCRATCH/driver_compat.aug"` as shown above keeps `driver.aug` untouched while compiling cleanly under both the public `auglang 3.0.0` binary and `--opt 0` builds (such as `campaign.aug`).

## Hardening profile (Release 10 build)

- `PIE` (`Type: DYN`, `FLAGS_1: NOW PIE`)
- `NX` (`GNU_STACK` non-executable)
- `Full RELRO` (`GNU_RELRO` + `BIND_NOW`)
- Stack canary (`__stack_chk_fail@GLIBC_2.4`) and `FORTIFY` (`__fprintf_chk`, `__memcpy_chk`, `__realpath_chk`, `__snprintf_chk`)
- `SIGPIPE` ignored at startup (`SIGPIPE=IMMUNE`)
- Hardware `POPCNT` emission (`popcnt %rax,%rax`)
- Sole runtime dependency: `libc.so.6` (max `GLIBC_2.34`), `0` `RPATH`/`RUNPATH`, `0` dotted IPv4 literals in `gateway.aug`
- `O_NOFOLLOW | O_CLOEXEC` on store opens, fail-closed `AUG_READONLY_GATE`, loopback-only bind guard (`rc=65` on non-loopback), and `TEST_SEED` gate (`rc=65` unless explicitly enabled)

## Licensing

These sources are part of the `augmem` repository and are distributed under the repository license (`AGPL-3.0-or-later`; see [`../../LICENSE`](../../LICENSE) and [`../../NOTICE`](../../NOTICE)). [AugLang v3.0.0](https://github.com/augmentation-ai/auglang/releases/tag/v3.0.0) is licensed separately under Apache-2.0 as an external compiler toolchain.

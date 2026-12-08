# augmem v0.2.0

**Encrypted Local Storage, Atomic Rekey, Concurrent Multi-Client MCP & Opt-In Loopback HTTP Auth**

`augmem v0.2.0` builds on `v0.1.0` (single stripped native Rust binary, `0 MB` idle RAM, `1 ms` lazy opens, `8-25 MiB` active RAM, `~37 ms` exact cosine scan at `1.03M x 384`, zero LLM calls in memory/retrieval) with opt-in per-page AEAD encryption at rest, unified atomic key rotation, OS Keychain / Android Keystore custody, concurrent multi-client stdio MCP, owner-only `0700`/`0600` store permissions, and opt-in loopback HTTP Bearer authentication.

## Highlights Since `v0.1.0`

- **Per-Page AEAD Encryption at Rest (`augmem.dbf v2`):** Opt-in `XChaCha20-Poly1305` per-page encryption supporting raw key files, `Argon2id` passphrase files, and OS Keychain / Android Keystore custody.
- **Key Zeroization & Best-Effort Memory Locking:** `KeyBytes`, `KeySource`, and `PageCipher` implement `ZeroizeOnDrop` with volatile zeroing across key structs and intermediate buffers, plus best-effort `mlock`/`munlock` (and Linux `MADV_DONTDUMP`) on Unix without breaking cross-platform Linux/macOS/Windows builds.
- **OS Keychain & Android Keystore Custody:** Opt-in `--keychain` / `--old-keychain` / `--new-keychain` local custody (Linux Secret Service / `keyctl`, macOS Keychain via stdin-only `/usr/bin/security -i`, Windows current-user DPAPI, Android Keystore zeroizing bridge) with two-phase `:pending` crash recovery.
- **Unified Atomic `augmem rekey`:** Migrate plaintext `v0.1.0` stores to encrypted, rotate raw keys or passphrases atomically with deep parity verification, or convert back to plaintext cleanly.
- **Concurrent Multi-Client Stdio MCP:** Multiple local IDE and coding-agent MCP clients (`Claude Code`, `Codex CLI`, `Gemini CLI`, `Cursor`, `Windsurf`, custom clients) can share one store file cleanly via per-call lock acquisition with bounded jittered backoff (`AUGMEM_MCP_LOCK_WAIT_MS`, default `5000ms`), warm in-process embedding encoders, and lock-free `initialize`/`tools/list`/`ping`. Exposes 3 native MCP tools (`memory_context`, `memory_save`, `memory_query`).
- **Opt-In Loopback HTTP Bearer Authentication:** Loopback HTTP server supports `--auth-token-file`, `AUGMEM_AUTH_TOKEN_FILE`, and `AUGMEM_AUTH_TOKEN` with constant-time verification and `Cache-Control: no-store` headers, paired with Python client support (`Memory(auth_token=..., auth_token_file=...)` and strict loopback host resolution checks).
- **Owner-Only Store Permissions:** Clamps store directories to `0700` and database files to `0600` across writes, compaction, and atomic recovery.

## Upgrading & Rekeying an Existing `v0.1.0` Store

```bash
# 1. Encrypt an existing plaintext v0.1.0 store with a key file
augmem rekey --store ~/.augmem/memory.store --from-plaintext --new-key-file ~/.augmem/store.key

# 2. Rotate to a freshly generated key atomically
augmem rekey --store ~/.augmem/memory.store \
  --old-key-file ~/.augmem/store.key \
  --generate-new-key ~/.augmem/store.key.next

# 3. Switch from key file to passphrase file
augmem rekey --store ~/.augmem/memory.store \
  --old-key-file ~/.augmem/store.key.next \
  --new-passphrase-file ~/.augmem/pass.txt

# 4. Decrypt back to plaintext if needed
augmem rekey --store ~/.augmem/memory.store \
  --old-passphrase-file ~/.augmem/pass.txt \
  --to-plaintext
```

## Prebuilt Archive & `SHA256SUMS` Verification

Verify downloaded `v0.2.0` release archives against `SHA256SUMS` before unpacking:

```bash
mkdir -p augmem-v0.2.0 && cd augmem-v0.2.0
curl -fLO https://github.com/augmentation-ai/augmem/releases/download/v0.2.0/augmem-v0.2.0-x86_64-unknown-linux-gnu.tar.gz
curl -fLO https://github.com/augmentation-ai/augmem/releases/download/v0.2.0/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf augmem-v0.2.0-x86_64-unknown-linux-gnu.tar.gz
export AUGMEM_BIN="$PWD/augmem"
./augmem --help
./scripts/fetch-models.sh
python3 -m venv .venv && .venv/bin/pip install ./python && .venv/bin/python examples/quickstart.py
```

Building from source remains supported on Rust `1.100.1+` via `scripts/build.sh` (Windows model fetch: `.\scripts\fetch-models.ps1`). Model weights are third-party and are not bundled in release archives; read `MODELS.md` before enabling optional rerankers.

## Benchmark & Open-Core Boundary

- **Deployed system end-to-end QA score (`https://augmentationai.com/benchmarks/`):** On the official LongMemEval-S 500-question set, our deployed open-core system scored **94.60% (473/500, self-reported, unmodified official grader)** overall and **91.01% (243/267)** on the held-out split.
- **Open-core boundary:** This repository and `v0.2.0` release ship the standalone Rust memory engine, encryption, deterministic retrieval rules, and Python client under `AGPL-3.0-or-later`; the proprietary encoder adapter used in our deployed benchmark system remains closed. We explicitly do not claim this standalone public download alone reproduces `94.60%`.

## Companion Project & Optional Hosted Console

- **VPQN `v0.1.0` (`https://github.com/augmentation-ai/VPQN`):** Self-hosted post-quantum overlay mesh written in Go `1.27.4` using user-space `tsnet`, stock `headscale`, fail-closed `derper`/`vpqn-admit` relays, hybrid `ML-KEM-768 + X25519` WireGuard PQ, and `X25519MLKEM768` PQ TLS (`--pq require`), licensed `AGPL-3.0`, explicitly **pre-external-audit**.
- **Optional Hosted Augmentation AI Console (`https://augmentationai.com/pricing/`):** Self-hosted `augmem` and `VPQN` are free and open source (`AGPL-3.0`). Optional hosted Console plans (open public sign-up): Starter `CAD $9.99/mo`, Pro `CAD $19.99/mo`, Unlimited `CAD $49.99/mo`, plus a Prepaid Usage Wallet from `CAD $10`.

## Security

Loopback HTTP mode binds to loopback only and now supports opt-in Bearer token authentication (`--auth-token-file`, `AUGMEM_AUTH_TOKEN_FILE`, `AUGMEM_AUTH_TOKEN`); do not expose the loopback HTTP port on untrusted networks. MCP mode uses `stdio` to a local process and opens no listening socket. Report vulnerabilities only through the channels listed in `SECURITY.md`.

## Licence

Copyright (C) 2026 2821478 ALBERTA INC. (operating as Augmentation AI).

Project-authored `augmem` code is licensed under GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`). A separate commercial agreement is available where 2821478 ALBERTA INC. is authorised to license on different terms (see `LICENSING.md` or email `hello@augmentationai.com`).

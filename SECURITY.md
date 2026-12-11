# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Report them only
through this project's public channels: GitHub's "Report a vulnerability"
(private security advisory) on this repository, or admin@augmentationai.com.
Do not contact individual maintainers.
We aim to acknowledge reports within 3 business days.

## Supported versions

| Version | Supported |
|---|---|
| 0.3.x | yes |
| 0.2.x | no (never released; the 0.2.0 changes shipped in `v0.3.0`) |
| 0.1.x | yes |

The published GitHub Releases are [`v0.3.0`](https://github.com/augmentation-ai/augmem/releases/tag/v0.3.0) and [`v0.1.0`](https://github.com/augmentation-ai/augmem/releases/tag/v0.1.0).

## Encryption at rest (`augmem.dbf v2` per-page AEAD)

Introduced in the `v0.3.0` release, `augmem` supports opt-in native per-page authenticated encryption at rest for `store.mdbx` (`augmem.dbf v2`, page magic `MST2`), while remaining 100% backwards-compatible with existing unencrypted `v0`/`v1` stores.

### Cryptographic design
- **Audited RustCrypto primitives only** (zero hand-rolled ciphers or KDFs):
  - **AEAD:** `chacha20poly1305::XChaCha20Poly1305` (256-bit key, 192-bit OS-CSPRNG nonces via `getrandom`, 128-bit Poly1305 authentication tag).
  - **Key derivation:** `argon2` (`Argon2id` v0x13, OWASP defaults `m=65536 KiB`, `t=3`, `p=1`, 128-bit random salt) for passphrases, plus domain-separated `blake3::derive_key` for DEK wrapping and page-key derivation.
  - **Memory hygiene:** `KeyBytes` backs every 256-bit key in a dedicated page-aligned allocation with best-effort `mlock(2)` (and Linux `MADV_DONTDUMP` to exclude key pages from core dumps) and volatile `zeroize` (`ZeroizeOnDrop`) before `munlock(2)` and deallocation, so unlocking one key never affects sibling pages. All intermediate KDF/DEK/plaintext buffers use `Zeroizing<...>` with redacted `Debug` output.
- **DEK wrapping in page 0:** Each encrypted store generates a random 128-bit `store_uuid` and a random 256-bit Data Encryption Key (DEK), wrapped in page 0 using the caller's KEK with AAD binding the superblock header (`magic`, `version`, `cipher_id`, `kdf_mode`, `store_uuid`, KDF parameters, and salt). Both `compact()` and `augmem rekey` rotate `store_uuid`, DEK, and all per-page nonces so pre-rotation/pre-compaction pages cannot be transplanted.
- **Owner-only permissions (`0600` / `0700`):** New store directories are created `0700` and database, compaction, encryption, and rekey temp files are created `0600` (`O_CREAT | O_NOFOLLOW` + exclusive lock + `fchmod` before truncation/writes, preserving any stricter owner-only mode such as `0400`). Every offline migration runs full pre-rename byte-for-byte record verification before atomic rename and parent-directory `fsync`.
- **OS Keychain / Android Keystore local key custody:** `engine/src/keychain.rs` implements `crypto::KeyProvider` with zero extra Cargo dependencies or C header requirements (Linux Secret Service `secret-tool` / kernel keyring `keyctl`, macOS Keychain via stdin-only `/usr/bin/security -i`, Windows current-user DPAPI, plus the Android Keystore zeroizing bridge), using two-phase `:pending` slot promotion and automatic post-crash recovery; see [`docs/ADR-0002-os-keychain-and-android-keystore.md`](docs/ADR-0002-os-keychain-and-android-keystore.md).
- **Per-page AAD:** Every 4096-byte page (`T_SUPER`, `T_DATA`, `T_COMMIT`, `T_DIR`, `T_DEL`) is encrypted to full fixed page size with a fresh 192-bit nonce and AAD binding:
  `b"augmem.dbf v2\0" || store_uuid (16 B) || page_id (u64 LE) || generation (u64 LE) || ptype (u8) || reserved (3 B)`
  This detects and fails closed on ciphertext bitflips, page swaps/reordering, page-type confusion, cross-store page transplants (even under the same master key), KDF parameter tampering, and generation replay.
- **Isolated engine-process key custody:** Key material is loaded only inside the engine process and never exposed over the loopback HTTP wire (`/health`, `/version`, recall/ingest responses), MCP stdio tools, logs, or error messages. Background read-only snapshot rebuilds reuse the unlocked in-process cipher handle.

### CLI usage and v1 migration
```bash
# Generate a 0600 256-bit key file (never prints key bytes):
augmem keygen --out ~/.augmem/store.key

# Start a new or existing encrypted store (HTTP or MCP):
augmem --mcp --store ~/.augmem/memory.store --key-file ~/.augmem/store.key
augmem start --store ~/.augmem/memory.store --port 7500 --key-file ~/.augmem/store.key

# Or supply credentials via environment variables (engine process only):
#   AUGMEM_KEY_FILE=/path/to/store.key
#   AUGMEM_PASSPHRASE_FILE=/path/to/passphrase.txt   (or AUGMEM_PASSPHRASE)

# Atomically migrate an existing unencrypted v1 store offline (stop engine first):
augmem encrypt-store --store ~/.augmem/memory.store --key-file ~/.augmem/store.key
# Equivalent via unified rekey:
augmem rekey --store ~/.augmem/memory.store --from-plaintext --new-key-file ~/.augmem/store.key

# Atomically rotate an encrypted store to a new key or passphrase (preserves 0600 perms,
# rotates KEK/KDF, store_uuid, DEK, and all page nonces; stop engine first):
augmem rekey --store ~/.augmem/memory.store \
  --old-key-file ~/.augmem/store.key \
  --generate-new-key ~/.augmem/store.key.next

# Atomically decrypt an encrypted v2 store back to plaintext v1 (preserves 0600 perms):
augmem rekey --store ~/.augmem/memory.store \
  --old-key-file ~/.augmem/store.key.next \
  --to-plaintext

# Or keep keys in your OS Keychain (zero key files on disk; two-phase crash-safe rotation):
augmem encrypt-store --store ~/.augmem/memory.store --keychain
augmem --mcp --store ~/.augmem/memory.store --keychain
augmem rekey --store ~/.augmem/memory.store --old-keychain --new-keychain
```
- Opening an unencrypted `v1` store without key flags continues to work unchanged.
- Opening an encrypted `v2` store without a key, or with the wrong key/passphrase, fails closed.
- Opening an unencrypted `v1` store while key flags are set refuses silent plaintext downgrade and instructs you to run `augmem encrypt-store`.

### Threat model boundaries
- **Protected:** Offline disk theft, unauthorized backup inspection, storage-layer tampering/swapping/replay, and accidental plaintext leaks on disk (zero record plaintext, table names, or keys appear in raw encrypted `store.mdbx` bytes).
- **Not protected by at-rest encryption alone:** An attacker with root/memory access to the running engine process, or any local process reaching the unauthenticated loopback HTTP port while the engine is unlocked.

## Local HTTP server and web pages

`augmem start` listens on loopback only, and a loopback port is reachable by every web page you open. Since 0.3.2 the server therefore:

- answers only the `Host` values of its own bound loopback address (`localhost`, `127.0.0.1`, `[::1]`, bare or with its port), which closes DNS rebinding;
- refuses a request that carries an `Origin` header other than its own, and refuses duplicate `Host`, `Origin` or `Content-Type` headers and folded header lines;
- requires `Content-Type: application/json` on every write (POST, PUT, PATCH, DELETE), so a web page cannot write with a no-preflight "simple" request;
- sends no CORS (`Access-Control-*`) headers and answers no preflight.

This guard does not replace the bearer token (`--auth-token-file`): a local process of your own user can still call an unauthenticated server. If you put a reverse proxy in front of a loopback server, it must pass the original `Host`.

## Design notes relevant to security

- The engine binds **127.0.0.1 only**. It has no remote listener, no
  telemetry, no update check and makes no outbound network connections
  during normal operation (the `mods` developer subcommand connects to the
  `http://` URL you give it and does not restrict that URL to loopback).
  Model weights are fetched only by `scripts/fetch-models.sh` (or
  `scripts/fetch-models.ps1` on Windows), which you run yourself, from the
  official Hugging Face repositories, with SHA-256 checks.
- The Python client refuses to connect to a non-loopback engine, does not follow HTTP redirects, and ignores
  proxy environment variables.
- Unencrypted stores (`v0`/`v1`) remain plain local files for backwards
  compatibility; protect them with filesystem permissions or migrate them to
  encrypted `augmem.dbf v2` with `augmem encrypt-store`.
- The `vault-export` path redacts common credential shapes (cloud keys,
  tokens, private-key blocks). Test fixtures for that redactor are synthetic
  strings, not real credentials.
- The loopback HTTP interface has **no authentication by default**, and does not validate
  the `Host` or `Origin` headers on the server. Any process running as any local user, and
  in principle a web page in a browser on the same machine (DNS rebinding),
  can reach it when authentication is disabled. Do not run it unauthenticated on a
  shared or multi-user host, and do not expose the port through a proxy or tunnel
  without authentication.
- **Optional HTTP bearer token hardening:** Pass `--auth-token-file PATH` (optionally with
  `--generate-auth-token` to auto-generate a 256-bit `0600` hex token file on first run
  without printing the secret), or set `AUGMEM_AUTH_TOKEN_FILE` / `AUGMEM_AUTH_TOKEN`.
  When enabled, every HTTP route (including `/sources/*` and `/context`, even when the
  source API is active) requires `Authorization: Bearer <token>` verified in constant time
  (via BLAKE3-256 digests), rejecting missing, malformed, wrong, or duplicate
  `Authorization` headers with `401 Unauthorized` (`WWW-Authenticate: Bearer`).
  Binding a non-loopback IP via `--bind` / `AUGMEM_BIND` is refused fail-closed unless an
  HTTP auth token is configured; numeric IP literals are required (hostnames such as
  `localhost` are rejected at bind time). DNS-rebinding mitigation relies on this opt-in
  bearer token plus client-side loopback resolution checks (there is no server-side
  `Host`/`Origin` allowlist). The Python client accepts `auth_token=...` or
  `auth_token_file=...` (or `AUGMEM_AUTH_TOKEN` / `AUGMEM_AUTH_TOKEN_FILE`) and verifies
  that `localhost` resolves exclusively to loopback addresses before connecting.

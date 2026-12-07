# ADR-0002: OS Keychain and Android Keystore Local Key Custody for `augmem`

- **Status:** Implemented (`v0.2.0`, Decision `#23852`, 2026-12-06 CST): `KeyProvider` trait seam in `engine/src/crypto.rs`, zero-extra-crate local OS Keychain backend (`engine/src/keychain.rs`, Linux Secret Service / `keyctl`, macOS Keychain via stdin-only `/usr/bin/security -i`, Windows current-user DPAPI, two-phase `:pending` crash-safe rotation, and Android Keystore `import_unwrapped_keystore_bytes` bridge), and CLI `--keychain` / `--old-keychain` / `--new-keychain` flags.
- **Context:** `augmem.dbf v2` encrypts every 4096-byte store page with XChaCha20-Poly1305 and wraps a random 256-bit DEK in page 0. Today users supply a `0600` raw key file (`--key-file`) or Argon2id passphrase (`--passphrase-file`). Desktop and mobile users want zero-file local key custody backed by their operating system's native keystore—without adding runtime bloat, background daemons, or cloud sync to default unencrypted or file-key builds.

## Decision

1. **Unified `KeyProvider` Seam (Zero Default Bloat):**
   - `engine/src/crypto.rs` defines the `KeyProvider` trait (`provider_name() -> &'static str`, `load_key(&self, store_path: &Path) -> io::Result<KeySource>`).
   - Default builds ship only `FileKeyProvider` (zero extra crates, zero binary size increase).
   - Platform keychain backends compile only when explicitly enabled via opt-in Cargo features (`--features os-keychain` on desktop; JNI/FFI bridge on Android).
   - Every backend delivers raw 256-bit key bytes directly into `KeyBytes`, which allocates a dedicated page-aligned buffer with best-effort `mlock(2)` / Linux `MADV_DONTDUMP` and volatile `zeroize` on drop.

2. **Deterministic Local-Only Key Naming:**
   - Service identifier: `com.augmentationai.augmem`
   - Account identifier: `store:<hex(blake3(canonical_store_path)[0..16])>`
   - **Never cloud-synced:** Keys stay strictly local to the physical device (`ThisDeviceOnly` / non-roaming flags). Users migrating devices use `augmem backup --quiescent` + `augmem rekey`.

3. **Platform Backends:**

| Platform | Native Backend | Local-Only & Security Attributes | Headless / Fallback Behavior |
|---|---|---|---|
| **Linux (Desktop)** | Secret Service D-Bus (`org.freedesktop.secrets`, GNOME Keyring / KWallet) | Collection `default` locked on session lock; attribute `xdg:schema=com.augmentationai.augmem.store-key` | If no D-Bus session exists (headless SSH/CI), optionally fall back to Linux kernel user keyring (`keyctl`, `@u`) or fail closed instructing `--key-file`. Never silently downgrade to plaintext. |
| **macOS** | Security Framework Keychain (`SecItemAdd` / `SecItemCopyMatching`) | `kSecClassGenericPassword`, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, `kSecAttrSynchronizable = kCFBooleanFalse` (blocks iCloud Keychain sync) | Fail closed on locked keychain / denied prompt; never fall back to plaintext. |
| **Windows** | Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) with optional Credential Manager (`CRED_PERSIST_LOCAL_MACHINE` disallowed; current-user scope only) | Current-user DPAPI blob (`dwFlags = CRYPTPROTECT_UI_FORBIDDEN`, without `CRYPTPROTECT_LOCAL_MACHINE`) stored at `%LOCALAPPDATA%\augmem\keys\<hash>.dpapi` with owner-only DACL | Bound to current Windows user logon credentials; unreadable by other local accounts or offline disk copies. |
| **Android (Connector App)** | Android Keystore (`StrongBox` preferred, TEE fallback) | Non-exportable hardware-backed AES-256-GCM wrapping key (`KeyProperties.PURPOSE_ENCRYPT \| PURPOSE_DECRYPT`, `BLOCK_MODE_GCM`, `ENCRYPTION_PADDING_NONE`, `setIsStrongBoxBacked(true)` with TEE fallback) wraps the 256-bit `augmem` store key stored as `nonce \|\| ciphertext \|\| tag` in `0600` app-private `filesDir` | Unwrapped only inside the connector process, passed over JNI directly into `KeyBytes` (`mlock` + `ZeroizeOnDrop`), and zeroized in the JVM `ByteArray` in a `finally` block immediately after transfer. |

4. **CLI Surface (`v0.2.x`):**
   - `augmem start --store PATH --keychain` / `augmem --mcp --store PATH --keychain`
   - `augmem encrypt-store --store PATH --keychain` (generates 256-bit CSPRNG key directly into OS keychain and encrypts atomically)
   - `augmem rekey --store PATH --old-key-file PATH --new-keychain` (migrates a file-keyed store to OS keychain custody, rotating DEK + `store_uuid` + nonces atomically)
   - `augmem rekey --store PATH --old-keychain --new-keychain` (rotates keychain-held key atomically; writes new keychain entry under a staging slot first, commits atomic store rename, promotes keychain slot, then deletes old slot so power loss never strands the store).

## Security Invariants & Crash-Safety for Keychain Rotation
- **Two-phase keychain commit:** Never overwrite an existing OS keychain slot in place before the atomic `store.mdbx` rename succeeds. Write `store:<hash>:pending`, run `AugmemDb::rekey_store`, verify read-only open with the new key, update `store:<hash>`, then delete `store:<hash>:pending`. On restart after a crash, if `store:<hash>` fails to unwrap page 0, check `store:<hash>:pending` once before failing closed.
- **Zero telemetry / zero network:** Keychain backends use strictly local OS IPC/syscalls.
- **Zero silent plaintext downgrade:** Supplying `--keychain` against an unencrypted `v0`/`v1` store fails closed and directs the user to `augmem encrypt-store`.

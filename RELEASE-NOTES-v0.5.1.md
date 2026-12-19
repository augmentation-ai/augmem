# augmem v0.5.1

## 0.5.1 - 2026-12-17

- Repository sync isolates Git configuration for CLI, maintenance and MCP reads. Upgrade before indexing external repositories.
- The board checks vector compatibility. Back up the store, stop clients and run `augmem encode --force --store PATH` using the intended model when warned. Maintenance can opt in with `--reencode-on-era-mismatch`. The Python SDK refreshes the profile after engine upgrades.
- Encrypted stores support `drill --key-file PATH` and `maintain --key-file PATH`. Both verify the restored copy read-only.
- Existing stores stay in place. Set `AUGMEM_STORE` or `--store` to reuse them. New defaults are `~/.augmem/memory.store` or `%APPDATA%\augmem\memory.store` on Windows.
- Client initialization installs bounded hooks, rules and skills. MCP adds project defaults, paged `memory_open`, filtered tool listings and configurable sender identity.
- Decisions must explicitly supersede every conflicting record. The guard checks Unicode text and common subject phrases.
- Binary packages include license and privacy documents. Container builds target Linux amd64 and arm64.

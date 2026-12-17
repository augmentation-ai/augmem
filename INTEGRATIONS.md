# Integrating `augmem` with MCP Clients (v0.5.0)

`augmem` speaks native Model Context Protocol (MCP) over `stdio` (`2025-06-18`) with a single local binary (`augmem --mcp --store ~/.augmem/memory.store`) and exposes 14 built-in tools: core memory (`memory_context`, `memory_query`, `memory_save`), governance & session bootstrap (`memory_bootstrap`, `memory_decide`, `memory_pin`, `memory_board`, `memory_upkeep`, `memory_dm`, `memory_handoff`, `memory_rate`), repo wiki-in-memory (`memory_sync_repo`), and 22 deterministic zero-token scripted tools for statistics and debugging (`scripted_tools_list`, `scripted_tools_run`) — plus optional `vault_use` when `AUGVAULT_SOCKET` is configured. There is no background daemon, zero telemetry, and zero LLM calls mutating your stored records.

> **Zero-config hybrid dense+BM25 + bundled LoRA adapter:** Run `./scripts/fetch-models.sh` (Linux/macOS) or `.\scripts\fetch-models.ps1` (Windows PowerShell) once to download `nomic-embed-text-v1.5`. When `augmem --mcp --store ~/.augmem/memory.store` starts with no environment variables set, it automatically discovers `nomic-embed-text-v1.5` and the bundled rank-16 LoRA adapter (`adapters/augmem-t11-adapter.safetensors`) and enables full hybrid semantic + BM25 search out of the box. Pass `--profile production` to enable the full multi-lane production retrieval defaults.

---

## 1-Line MCP Setup

- **Claude Code:**
  ```bash
  claude mcp add augmem -- /path/to/augmem --mcp --store ~/.augmem/memory.store
  ```
- **OpenAI Codex CLI:**
  ```bash
  codex mcp add augmem -- /path/to/augmem --mcp --store ~/.augmem/memory.store
  ```
- **Gemini CLI:**
  ```bash
  gemini mcp add augmem /path/to/augmem --mcp --store ~/.augmem/memory.store
  ```
- **Cursor:** drop [`templates/cursor.mcp.json`](templates/cursor.mcp.json) into `.cursor/mcp.json`.
- **Windsurf:** drop [`templates/windsurf.mcp.json`](templates/windsurf.mcp.json) into `~/.codeium/windsurf/mcp_config.json`.

`v0.3.0` can write the Claude Code, Cursor, Codex CLI, or Windsurf config for you. `--dry-run` prints the plan and does not write. With neither `--store` nor `AUGMEM_STORE`, the config points at `/var/lib/augmem/memory.store`, not the `~/.augmem/memory.store` path in the examples above. Pass the store you want:

```bash
augmem init --client claude --store ~/.augmem/memory.store --dry-run
augmem init --client cursor --bin /path/to/augmem --store ~/.augmem/memory.store
```

`--client` is `claude`, `cursor`, `codex`, or `windsurf`. The command refuses a path that contains a symlink.

---

## 1. Claude Code

Project `.mcp.json` (`templates/claude-code.mcp.json`):
```json
{
  "mcpServers": {
    "augmem": {
      "command": "/path/to/augmem",
      "args": ["--mcp", "--store", "/path/to/memory.store"]
    }
  }
}
```

## 2. Claude Desktop

Add to `claude_desktop_config.json` (`templates/claude-desktop.json`):
```json
{
  "mcpServers": {
    "augmem": {
      "command": "/path/to/augmem",
      "args": ["--mcp", "--store", "/path/to/memory.store"]
    }
  }
}
```

## 3. Cursor

Add to `.cursor/mcp.json` (`templates/cursor.mcp.json`):
```json
{
  "mcpServers": {
    "augmem": {
      "command": "/path/to/augmem",
      "args": ["--mcp", "--store", "/path/to/memory.store"]
    }
  }
}
```

## 4. Windsurf

Add to `~/.codeium/windsurf/mcp_config.json` (`templates/windsurf.mcp.json`):
```json
{
  "mcpServers": {
    "augmem": {
      "command": "/path/to/augmem",
      "args": ["--mcp", "--store", "/path/to/memory.store"]
    }
  }
}
```

## 5. Gemini CLI

Add to `~/.gemini/settings.json` (`templates/gemini-cli.settings.json`):
```json
{
  "mcpServers": {
    "augmem": {
      "command": "/path/to/augmem",
      "args": ["--mcp", "--store", "/path/to/memory.store"]
    }
  }
}
```

## 6. Cline / Roo Code

Add to `cline_mcp_settings.json` (`templates/cline.mcp.json`):
```json
{
  "mcpServers": {
    "augmem": {
      "command": "/path/to/augmem",
      "args": ["--mcp", "--store", "/path/to/memory.store"],
      "disabled": false,
      "autoApprove": ["memory_query", "memory_context"]
    }
  }
}
```

## 7. OpenAI Codex CLI

Add to `~/.codex/config.toml` (`templates/codex.config.toml`):
```toml
[mcp_servers.augmem]
command = "/path/to/augmem"
args = ["--mcp", "--store", "/path/to/memory.store"]
```

## 8. Zed

Add to Zed `settings.json` (`templates/zed.settings.json`):
```json
{
  "context_servers": {
    "augmem": {
      "command": {
        "path": "/path/to/augmem",
        "args": ["--mcp", "--store", "/path/to/memory.store"],
        "env": {}
      }
    }
  }
}
```

## 9. Docker / OCI (MCP Registry)

When running `ghcr.io/augmentation-ai/augmem` in MCP `stdio` mode, mount `/data` persistently so your memory store survives `--rm` container restarts. In v0.4.0, `server.json` declares `--mount type=volume,src={volume_name},dst=/data` (`volume_name` default `augmem-data`), the image initializes `/data` with mode `0700` for `10001:10001`, and the entrypoint refuses `uid 0` while checking `store.mdbx` permissions before launch.

- **Named volume (recommended -- works cleanly with default `uid 10001`):**
  ```bash
  docker run -i --rm \
    --mount type=volume,src=augmem-data,dst=/data \
    ghcr.io/augmentation-ai/augmem:0.4.0 --store /data/memory.store
  ```
- **Linux host bind mount (avoids `uid 1000` vs `uid 10001` `EACCES` without changing host home ownership):**
  ```bash
  mkdir -p ~/.augmem && chmod 700 ~/.augmem
  docker run -i --rm \
    --user "$(id -u):$(id -g)" \
    --mount "type=bind,src=$HOME/.augmem,dst=/data" \
    ghcr.io/augmentation-ai/augmem:0.4.0 --store /data/memory.store
  ```
  (Alternatively, use a dedicated directory recursively chowned with `sudo chown -R 10001:10001 /path/to/dir`.)

## Optional `AUGMEM_*` Environment Overrides

No environment variables are needed if models live in `<binary_dir>/models`, `./models`, or `~/.augmem/models`. To place models elsewhere, set `AUGMEM_MODELS=/path/to/models` (or override `AUGMEM_MODEL_PATH`, `AUGMEM_TOKENIZER_PATH`, `AUGMEM_ENCODER`, `AUGMEM_DIM`).

## Sharing One Memory Store Across Multiple Models

Point two or more MCP clients (for example Claude Code, Cursor, Gemini CLI, and Codex CLI) at the same `--store /path/to/memory.store` path:

- **`v0.3.0` and later (current version is `v0.5.0`, concurrent local `--mcp`):** Each `augmem --mcp` process validates the store (and optional `--key-file` / `--passphrase-file` / `--keychain` material) at startup and immediately releases the exclusive file lock (`flock`). Handshakes (`initialize`, `tools/list`, `ping`, `notifications/*`) run lock-free, any loaded in-process encoder stays warm in process memory, and each `tools/call` acquires the lock with bounded jittered retry/backoff (`AUGMEM_MCP_LOCK_WAIT_MS`, default `5000` ms), reads/commits against fresh on-disk state, and releases the lock before replying. Multiple MCP clients can stay open simultaneously on the same plaintext v1 or AEAD-encrypted v2 store and see each other's saves immediately.
- **`v0.1.0` release binary (sequential local `--mcp`):** The `v0.1.0` binary holds an exclusive `flock` for the entire lifetime of a running `--mcp` process, so a second simultaneous local `--mcp` client fails with `busy: native open: operation would block`. On `v0.1.0`, close the first client before opening the second on the same store file, run a single `augmem start --store ...` HTTP server, upgrade to the published `v0.3.0` release or later, or use **Hosted Memory MCP** at [augmentationai.com](https://augmentationai.com) for multi-device/multi-client concurrency.

Every saved decision stays local on your disk with immutable provenance, and another model can recall or supersede it immediately.

## Open-Core & Pairing Note

Starting in `v0.5.0`, `augmem` bundles the production rank-16 Nomic LoRA adapter (`adapters/augmem-t11-adapter.safetensors`; see [MODELS.md](MODELS.md) for provenance disclosure and `AUGMEM_NO_ADAPTER=1` opt-out) alongside the full zero-LLM self-maintaining operating layer, designed to pair with agent IDEs and MCP hosts such as **Cloudroom**, Claude Code, Codex CLI, Cursor, Windsurf, and Gemini CLI. The [hosted LongMemEval-S result](bench/longmemeval-s-20261212/) of **98.0% (490/500)** paired this retrieval engine and adapter with a Claude reader, graded with the official script using `gpt-4o-2024-08-06`.

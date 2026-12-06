# Integrating `augmem` with MCP Clients (v0.1.0)

`augmem` speaks native Model Context Protocol (MCP) over `stdio` with a single local binary (`augmem --mcp --store /path/to/memory.store`) and exposes 3 tools: `memory_save`, `memory_query`, and `memory_context`. There is no background daemon (**0 MB idle RAM between sessions**), zero telemetry, and zero LLM calls mutating your stored records.

> **Before you start:** unpack the self-contained `v0.1.0` archive (or build from source) and run `./scripts/fetch-models.sh` once to download local `nomic-embed-text-v1.5` weights. Replace `/path/to/augmem` and `/path/to/memory.store` below with your own paths.

---

## 1. Claude Code

CLI one-liner:
```bash
claude mcp add augmem -- /path/to/augmem --mcp --store ~/.augmem/memory.store
```

Or project `.mcp.json` (`templates/claude-code.mcp.json`):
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

## 5. Cline / Roo Code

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

## 6. OpenAI Codex CLI

Add to `~/.codex/config.toml` (`templates/codex.config.toml`):
```toml
[mcp_servers.augmem]
command = "/path/to/augmem"
args = ["--mcp", "--store", "/path/to/memory.store"]
```

## 7. Zed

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

## Sharing One Memory Store Across Multiple Models

Point two or more clients (for example Claude Code, Cursor, and Codex) at the same `--store /path/to/memory.store` file. Every saved decision stays local on your disk with immutable provenance, and a fresh thread in another model can recall or supersede it immediately.

## Open-Core Note

Standalone open-source `augmem` runs 100% locally with open weights (`nomic-embed-text-v1.5`). Where standalone public `augmem` scores below our deployed `94.60%` (`91.0%` held-out) LongMemEval-S score, the rest of the lift comes from our proprietary in-house encoder adapter kept closed for now — **Build your own on top of augmem, or sign up at augmentationai.com.**

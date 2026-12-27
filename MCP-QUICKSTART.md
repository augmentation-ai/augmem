# Connect augmem to your assistant

## Quickstart in 60 seconds

**Python client.** Install the wrapper, then [install the native engine](https://github.com/augmentation-ai/augmem#linux-quickstart) separately. The client and the engine have separate release numbers.

```sh
pip install augmem
```

**Docker with MCP over stdio.** Docker starts the server and keeps your store in a named volume after the container exits. The process waits for input from an MCP client.

```sh
docker run -i --rm --mount type=volume,src=augmem-data,dst=/data \
  ghcr.io/augmentation-ai/augmem:0.5.4 --store /data/memory.store
```

**Connect an editor.** Let the client start Docker for you. Stop the manual process first. Merge the entry into your existing configuration.

Use `claude_desktop_config.json` for Claude Desktop, `.cursor/mcp.json` for Cursor or `mcp_config.json` for Windsurf.

```json
{
  "mcpServers": {
    "augmem": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm", "--mount",
        "type=volume,src=augmem-data,dst=/data",
        "ghcr.io/augmentation-ai/augmem:0.5.4",
        "--store", "/data/memory.store"
      ]
    }
  }
}
```

For portable Copilot configuration use the first example in workspace-root `.mcp.json`. For a VS Code workspace using `.vscode/mcp.json`, use the `servers` key.

```json
{
  "servers": {
    "augmem": {
      "type": "stdio",
    "command": "docker",
      "args": [
        "run", "-i", "--rm", "--mount",
        "type=volume,src=augmem-data,dst=/data",
        "ghcr.io/augmentation-ai/augmem:0.5.4",
        "--store", "/data/memory.store"
      ]
    }
  }
}
```

**Claude Code** can register the same server from your terminal.

```sh
claude mcp add --transport stdio augmem -- docker run -i --rm \
  --mount type=volume,src=augmem-data,dst=/data \
  ghcr.io/augmentation-ai/augmem:0.5.4 --store /data/memory.store
```

**ChatGPT** requires a remote MCP service and an eligible workspace. Follow the [custom connector guide](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt). A local Docker command cannot be pasted into a remote URL field.

**Try a handoff.** Save a delivery date in one client. Correct it in another using the same store. Ask a fresh chat for today's plan and the previous date.

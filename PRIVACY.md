# Privacy policy: augmem (open-source engine)

_Last updated: 2026-12-09_

This policy covers the open-source `augmem` engine, its MCP server, and its Python client, as published in this repository and its release archives. The hosted service at augmentationai.com has its own policy: <https://augmentationai.com/privacy/>.

## Summary

augmem runs on your machine. The project and its maintainers receive none of your data.

## What augmem stores

- The text you or your AI client save with `memory_save`, plus the ids, timestamps and vectors the engine computes from it.
- All of it lives in one local store file at a path you choose (for example `~/.augmem/memory.store`).
- You can encrypt the store at rest (`augmem encrypt-store`) and keep the key in your OS keychain. See [SECURITY.md](SECURITY.md).

## What augmem sends over the network

- **Nothing during normal operation.** The engine has no telemetry, no analytics, no crash reporting and no update check.
- The HTTP engine listens on `127.0.0.1` only. MCP mode speaks stdin/stdout and does not open a port. Neither has a remote listener.
- The Python client refuses to connect to a non-loopback engine.
- Model weights are downloaded only when **you** run `scripts/fetch-models.sh` (or `.ps1`). That script fetches from Hugging Face (`huggingface.co`) and checks SHA-256 sums. Hugging Face's own privacy policy applies to that download.
- The `mods` developer subcommand connects to the URL you give it. Nothing else connects out.

## What the MCP tools do with your data

| Tool | Reads your store | Writes your store | Leaves your machine |
|---|---|---|---|
| `memory_query` | yes | no | no |
| `memory_context` | yes | adds a session trail when a `session_id` is given | no |
| `memory_save` | no | adds a new record; never deletes or overwrites one | no |

Your AI client (for example Claude, ChatGPT or Cursor) sees the tool results it asks for. What that client does with them is covered by its own privacy policy.

## Deleting your data

Delete the store file (and its key, if encrypted). Nothing else needs to be removed; augmem keeps no copy anywhere else.

## Children

augmem is a developer tool and does not knowingly process children's data.

## Changes and contact

Changes to this policy are made in this file and are visible in its git history. Questions: `admin@augmentationai.com`. Security issues: see [SECURITY.md](SECURITY.md).

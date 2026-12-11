# augmem 0.3.1

Start a local MCP client with `augmem --mcp --store PATH`. If models are missing, saves still return a record ID and explain how to enable semantic search for future saves. Run `scripts/fetch-models.sh` from the release directory to install the verified Nomic weights.

The Python client coordinates concurrent opens, bounds startup and reports permanent engine errors immediately. The installer checks the native binary, Python wheel and examples before replacing a previous installation.

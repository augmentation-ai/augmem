# augmem 0.3.1

Start a local MCP client with `augmem --mcp --store PATH`. If models are missing, saves still return a record ID and explain how to enable semantic search for future saves. Run `scripts/fetch-models.sh` from the release directory to install the verified Nomic weights.

The Python client coordinates concurrent opens, bounds startup and reports permanent engine errors immediately. The installer checks the native binary, Python wheel and examples before replacing a previous installation.

MCP save replies include the record ID and an encoding status of `complete`, `partial`, or `lexical`. A partial reply includes the number of unencoded chunks. After installing the models and closing the store, run `augmem encode --store PATH --only-missing` to retry.

For a release, build the wheel and sdist from a clean checkout of the final commit using `python scripts/build-python-release.py python dist`. The build reads the commit's committer timestamp. Test and hash those files before dispatching the workflow on the matching tag. Supply the two approved SHA-256 values as dispatch inputs. Both channels use the verified files.

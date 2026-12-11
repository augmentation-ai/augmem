# augmem (Python)

Use MCP over stdio for local access. Start `augmem --mcp --store ~/.augmem/memory.store` from your MCP client. It communicates over standard input and output without opening an HTTP listener.

At-rest encryption is opt-in. To create an encrypted store, run `augmem keygen --out ~/.augmem/store.key` and add `--key-file ~/.augmem/store.key` when opening a new store. For an existing plaintext store, use `augmem rekey --store PATH --from-plaintext --new-key-file ~/.augmem/store.key` with the engine stopped. HTTP bearer authentication is also opt-in. For HTTP, start the engine with `--auth-token-file PATH` and configure the client with the same owner-readable token file.


Zero-dependency Python client for the augmem memory engine. The engine is a
local Rust binary that listens on loopback only; this package starts it (or
connects to one you already run) and gives you three calls:

```python
from augmem import Memory

with Memory(store="./my.store") as mem:          # starts a local engine
    mem.store("My dog Biscuit is a beagle.", namespace="user/pets")
    for hit in mem.search("what breed is my dog?", k=3):
        print(hit.score, hit.text)
    node = mem.retrieve(hit.id)                   # full record by id
```

Install from PyPI:

```bash
pip install augmem
```

Or install from a source checkout:

```bash
pip install ./python
```

The engine binary is found via `AUGMEM_BIN`, then `augmem`/`augmem-engine`
on `PATH`, then `../target/release/augmem` in a source checkout. See the
top-level README for building it, fetching the embedding model, and speaking
MCP over stdio (`augmem --mcp`).

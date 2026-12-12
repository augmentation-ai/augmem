# augmem for Python

For local use, start with MCP over stdio. The native engine communicates with your MCP client over standard input and output. The Python SDK can also start a local engine or connect to its loopback HTTP endpoint.

## Install the engine and fetch the model

Use Python 3.9 or later. On Debian or Ubuntu, install `python3-venv` if needed. On Linux x86_64 with glibc, use Bash, curl, GNU coreutils, tar and gzip to install the verified release in your home directory. For macOS, download the matching [v0.3.2 archive](https://github.com/augmentation-ai/augmem/releases/tag/v0.3.2), verify it against the release checksums and unpack it in `~/.augmem` instead.

```bash
mkdir -p "$HOME/.augmem" && cd "$HOME/.augmem" && curl -fsSLO https://github.com/augmentation-ai/augmem/releases/download/v0.3.2/augmem-v0.3.2-x86_64-unknown-linux-gnu.tar.gz && curl -fsSLO https://github.com/augmentation-ai/augmem/releases/download/v0.3.2/SHA256SUMS && grep -F '  augmem-v0.3.2-x86_64-unknown-linux-gnu.tar.gz' SHA256SUMS | sha256sum -c - && tar -xzf augmem-v0.3.2-x86_64-unknown-linux-gnu.tar.gz
```

On either platform, continue in the same shell.

```bash
python3 -m venv "$HOME/.augmem/venv"
export AUGMEM_BIN="$HOME/.augmem/augmem"
"$AUGMEM_BIN" --version
export AUGMEM_MODELS="${AUGMEM_MODELS:-$HOME/.augmem/models}"
bash "$HOME/.augmem/scripts/fetch-models.sh"
```

The example sets `AUGMEM_BIN` to select the installed executable even when `$HOME/.augmem` is outside your `PATH`. This variable is optional. The SDK looks there first, then for `augmem` or `augmem-engine` on `PATH`, then in the Python environment’s executable directory, and finally in a source checkout’s `target/release` directory.

The fetch script verifies the Nomic model and tokenizer. If you already have both files under `nomic-embed-text-v1.5`, set `AUGMEM_MODELS` to its parent directory before running the commands.

In your MCP client, select the executable at `$HOME/.augmem/augmem` with arguments `--mcp --store $HOME/.augmem/memory.store`. Use absolute paths when the client does not expand shell variables.

## Use the Python client

The PyPI command pins the 0.3.1 client. The native engine above is v0.3.2.

```bash
"$HOME/.augmem/venv/bin/python" -m pip install augmem==0.3.1
"$HOME/.augmem/venv/bin/python" - <<'PYTHON'
from pathlib import Path
from augmem import Memory

with Memory(store=str(Path.home() / ".augmem" / "example.store")) as mem:
    receipt = mem.store("My dog Biscuit is a beagle.", namespace="user/pets")
    print(mem.retrieve(receipt.id).content)
    for hit in mem.search("What breed is my dog?", k=3):
        print(hit.score, hit.text)
PYTHON
```

At-rest encryption is opt-in. Create a key with `augmem keygen --out PATH` and pass `--key-file PATH` when opening a new store. For an existing plaintext store, stop the engine and use `augmem rekey --store STORE --from-plaintext --new-key-file PATH`. HTTP bearer authentication is also opt-in. Start the HTTP engine with `--auth-token-file PATH` and pass the same owner-readable file to `Memory` as `auth_token_file`.

## Typed records and Markdown

The Python API includes `save_record`, `list_records`, `match_records`,
`rate_record`, `import_markdown`, `export_markdown`, and `init_shim`.
These helpers call a local engine that implements the corresponding commands.
The 0.3.2 release engine supports the basic SDK example above. Typed operations require an engine with the corresponding typed command.

## License and commercial inquiries

The SDK is available under AGPL-3.0-or-later. The distribution includes the
license text. For commercial licensing inquiries, contact
admin@augmentationai.com.

# augmem for Python

For local use, start with MCP over stdio. The native engine communicates with your MCP client over standard input and output. The Python SDK can also start a local engine or connect to its loopback HTTP endpoint.

## Install the engine and fetch the model

Use Python 3.9 or later. On Debian or Ubuntu, install `python3-venv` if needed. On Linux x86_64 with glibc, use Bash, curl, GNU coreutils, and unzip to install the verified release in your home directory. For other platforms, see the [source build instructions](https://github.com/augmentation-ai/augmem/blob/v0.4.0/README.md#option-b--build-from-source).

```bash
mkdir -p "$HOME/.augmem" && cd "$HOME/.augmem" &&
curl -fsSLO https://github.com/augmentation-ai/augmem/releases/download/v0.4.0/augmem-v0.4.0-linux-x86_64.zip &&
echo '09ef7599ccc9e582d8de504278193b7de75bc06f2c4708014b1f7cc97e44a219  augmem-v0.4.0-linux-x86_64.zip' | sha256sum -c - &&
unzip -o augmem-v0.4.0-linux-x86_64.zip
```

Continue in the same Linux shell.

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

Install the Python client that matches the v0.4.0 engine.

```bash
"$HOME/.augmem/venv/bin/python" -m pip install augmem==0.4.0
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
Use the matching v0.4.0 engine for this example.

## License and commercial inquiries

The SDK is available under AGPL-3.0-or-later. The distribution includes the
license text. For commercial licensing inquiries, contact
admin@augmentationai.com.

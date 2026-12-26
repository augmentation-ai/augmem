# augmem for Python

Save a fact in one session and look it up from another. The v0.5.5 Python client has no runtime dependencies. Install the Rust engine separately for local search and scripted tools. This release updates documentation and metadata.

## Demo showcase

**[Six models repair one Rust bug](https://youtu.be/JrXZK6kx014)**  
Augur, Neon, MiniMax, Z.ai, Astra and DeepSeek work through a packet rollover bug. Follow a changed rule into the fix, 12 passing tests and an independent check of 458,752 cases.

**[One bakery, four assistants](https://youtu.be/M8pCfC6Hpy8)**  
Save a flower preference and a flour order, change both, then open a fresh chat. Watch it find white orchids and Valley Flour and decline to invent a phone number.

[Original v0.1.0 Live Hub Demo](https://github.com/augmentation-ai/augmem/releases/download/v0.1.0/augmem-v0.1.0-live-hub-demo.mp4) | Three clients share a store and revisit a decision.

The films replay isolated work in the Console. The bakery uses synthetic data and a relevance filter. Reminders, messages, sign-in and the device map are illustrations. The Rust repair is a learning candidate. The films do not measure network speed or train model weights.

For local use, start with MCP over stdio. The native engine communicates with your MCP client over standard input and output. The Python SDK can also start a local engine or connect to its loopback HTTP endpoint.

## Install the engine and fetch the model

Use Python 3.9 or later. On Debian or Ubuntu, install `python3-venv` if needed. On Linux x86_64 with glibc, use Bash, curl, GNU coreutils, and tar to install the verified release in your home directory. For other platforms, see the [source build instructions](https://github.com/augmentation-ai/augmem/blob/v0.5.4/README.md#quickstart--python-client).

```bash
mkdir -p "$HOME/.augmem" && cd "$HOME/.augmem" &&
base=https://github.com/augmentation-ai/augmem/releases/download/v0.5.4 &&
archive=augmem-v0.5.4-x86_64-unknown-linux-gnu.tar.gz &&
curl -fsSLO "$base/SHA256SUMS" &&
echo "cbf01d327de7c10e3f28232993fe5029feb342936973e40ef108b273d34a806f  SHA256SUMS" | sha256sum -c - &&
curl -fsSLO "$base/$archive" &&
grep -F "  $archive" SHA256SUMS | sha256sum -c - &&
tar -xzf "$archive"
```

Continue in the same Linux shell.

```bash
python3 -m venv "$HOME/.augmem/venv"
export AUGMEM_BIN="$HOME/.augmem/augmem"
"$AUGMEM_BIN" --version
export AUGMEM_MODELS="${AUGMEM_MODELS:-$HOME/.augmem/models}"
bash "$HOME/.augmem/scripts/fetch-models.sh"
```

The example sets `AUGMEM_BIN` to select the installed executable even when `$HOME/.augmem` is outside your `PATH`. This variable is optional. The SDK looks there first, then for `augmem` or `augmem-engine` on `PATH`, then in the Python environment's executable directory, and finally in a source checkout's `target/release` directory.

The fetch script verifies the Nomic model and tokenizer. If you already have both files under `nomic-embed-text-v1.5`, set `AUGMEM_MODELS` to its parent directory before running the commands.

In your MCP client, select the executable at `$HOME/.augmem/augmem` with arguments `--mcp --store $HOME/.augmem/memory.store`. Use absolute paths when the client does not expand shell variables.

## Use the Python client

Use Python client v0.5.5 with the v0.5.4 native engine.

```bash
"$HOME/.augmem/venv/bin/python" -m pip install augmem==0.5.5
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
Use the native v0.5.4 engine for this example.

## License and commercial inquiries

The SDK is available under AGPL-3.0-or-later. The distribution includes the
license text. For commercial licensing inquiries, visit [support](https://augmentationai.com/support/).

## Reading the numbers

**LongMemEval-S** | **98.0%** (490/500) overall and **98.13%** (262/267) on held-out Fresh-267. The full set includes development questions. The system handled 78/78 knowledge updates and 30/30 overlapping abstention items.

[Self-reported hosted results](https://augmentationai.com/benchmarks/) used a private encoder adapter and Claude Opus 5.5 as reader. The official `evaluate_qa.py` used `gpt-4o-2024-08-06` as grader. These scores measure answered questions. Local retrieval has its own [evaluation procedure](https://github.com/augmentation-ai/augmem/tree/main/bench/longmemeval-s-20261212).

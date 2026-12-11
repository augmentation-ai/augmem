"""For local MCP, start augmem --mcp --store PATH from your client and use stdio.
At-rest encryption is opt-in. Create a key with augmem keygen --out KEY and
pass --key-file KEY for a new encrypted store. HTTP bearer auth is opt-in.
Start the HTTP engine with --auth-token-file TOKEN and pass auth_token_file
to Memory when connecting to it.

This Python example stores three memories and searches them.

Run from the repository root after `scripts/build.sh` and `scripts/fetch-models.sh`:
    export AUGMEM_BIN="$PWD/target/release/augmem"
    python -m pip install ./python && python examples/quickstart.py
"""
import os
import tempfile
from pathlib import Path

from augmem import Memory

root = Path(__file__).resolve().parents[1]
exe = "augmem.exe" if os.name == "nt" else "augmem"
for candidate in (root / exe, root / "bin" / exe, root / "target" / "release" / exe):
    if candidate.is_file():
        os.environ.setdefault("AUGMEM_BIN", str(candidate))
        break

with tempfile.TemporaryDirectory() as tmp, Memory(store=str(Path(tmp) / "demo.store")) as mem:
    mem.store("My dog Biscuit is a beagle and loves carrots.", namespace="user/pets")
    mem.store("I moved to Lisbon in March 2024.", namespace="user/life")
    mem.store("Team standup is every Tuesday at 9am.", namespace="work/schedule")

    for question in ["what breed is my dog?", "when is standup?", "where do I live?"]:
        top = mem.search(question, k=1)[0]
        print(f"{question!r:28} -> {top.text}  (score {top.score:.3f})")

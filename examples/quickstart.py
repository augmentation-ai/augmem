"""Minimal augmem example: store three memories, then search them.

Run from the repository root after `scripts/build.sh` and `scripts/fetch-models.sh`:
    pip install ./python && python examples/quickstart.py
"""
import tempfile
from pathlib import Path

from augmem import Memory

with tempfile.TemporaryDirectory() as tmp, Memory(store=str(Path(tmp) / "demo.store")) as mem:
    mem.store("My dog Biscuit is a beagle and loves carrots.", namespace="user/pets")
    mem.store("I moved to Lisbon in March 2024.", namespace="user/life")
    mem.store("Team standup is every Tuesday at 9am.", namespace="work/schedule")

    for question in ["what breed is my dog?", "when is standup?", "where do I live?"]:
        top = mem.search(question, k=1)[0]
        print(f"{question!r:28} -> {top.text}  (score {top.score:.3f})")

"""Public MCP save contract on a fresh machine without model weights."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


class ReleaseMcpSave(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("AUGMEM_BIN"), "requires a native augmem binary"
    )
    def test_words_only_notice_and_persisted_id(self):
        binary = os.path.abspath(os.environ["AUGMEM_BIN"])
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            env = dict(
                HOME=work,
                PATH=os.defpath,
                AUGMEM_ENCODER="nomic",
                AUGMEM_MODEL_PATH=str(root / "absent.safetensors"),
            )
            store = root / "notes.store"

            def call(name, args):
                request = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": args},
                }
                result = subprocess.run(
                    [binary, "--mcp", "--store", str(store)],
                    input=json.dumps(request) + "\n",
                    text=True,
                    capture_output=True,
                    check=True,
                    timeout=30,
                    cwd=work,
                    env=env,
                )
                response = json.loads(result.stdout)["result"]
                self.assertFalse(response["isError"])
                return response["structuredContent"]

            saved = call(
                "memory_save",
                {"namespace": "notes", "content": "The copper finch nested."},
            )
            self.assertGreater(saved["id"], 0)
            self.assertIn("words-only", saved.get("notice", ""))
            self.assertIn("scripts/fetch-models.sh", saved["notice"])
            hits = call("memory_query", {"query": "copper finch"})["results"]
            self.assertIn(saved["id"], [hit["id"] for hit in hits])
            version = subprocess.check_output(
                [binary, "version", "--store", str(store)], env=env, cwd=work, text=True
            )
            data = json.loads(version)
            self.assertEqual(data["encoder_era"], "none")
            self.assertIn("nomic", data["licence_blocker"].lower())

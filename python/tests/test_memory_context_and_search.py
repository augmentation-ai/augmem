import os
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from collections.abc import Mapping
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from augmem import EngineError, Hit, Memory, Receipt, Record


def _augmem_binary() -> str:
    bin_path = os.environ.get("AUGMEM_BIN")
    if bin_path and Path(bin_path).is_file():
        return bin_path
    return ""


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _clean_engine_env() -> dict:
    # Minimal allowlisted environment for isolated local engine subprocesses.
    env = {
        k: os.environ[k]
        for k in ("PATH", "HOME", "USER", "TMPDIR", "LANG", "LC_ALL", "SYSTEMROOT")
        if k in os.environ
    }
    env["AUGMEM_ENGINE_RERANK"] = "0"
    return env


class MemorySdkErgonomicsAndContextUnit(unittest.TestCase):
    def _dummy_memory(self):
        mem = object.__new__(Memory)
        mem.url = "http://127.0.0.1:1"
        mem._auth_token = None
        mem._proc = None
        mem._stderr = None
        return mem

    def test_receipt_supports_both_attribute_and_dict_access(self):
        mem = self._dummy_memory()

        def fake_req(method, path, body=None, timeout=120.0):
            self.assertEqual(method, "POST")
            self.assertEqual(path, "/save")
            return {
                "saved": True,
                "id": 42,
                "era": "nomic-v1.5",
                "dim": 768,
                "queryable": True,
                "commit_stamp": 7,
                "note": "searchable now",
            }

        mem._request = fake_req
        receipt = mem.store("Alex prefers window seats.", namespace="user/prefs")
        self.assertIsInstance(receipt, Receipt)
        self.assertIsInstance(receipt, Mapping)

        # Attribute ergonomics (unified with Hit / Record)
        self.assertEqual(receipt.id, 42)
        self.assertTrue(receipt.saved)
        self.assertEqual(receipt.namespace, "user/prefs")
        self.assertTrue(receipt.queryable)
        self.assertEqual(receipt.commit_stamp, 7)
        self.assertEqual(receipt.raw["era"], "nomic-v1.5")
        self.assertNotIn("searchable now", repr(receipt))

        # Backwards-compatible dict/mapping ergonomics
        self.assertEqual(receipt["id"], 42)
        self.assertTrue(receipt["saved"])
        self.assertTrue(receipt.get("saved"))
        self.assertEqual(receipt["namespace"], "user/prefs")
        self.assertEqual(receipt["dim"], 768)
        self.assertIn("id", receipt)
        self.assertIn("saved", receipt)
        self.assertIn("namespace", receipt)
        self.assertIsNone(receipt.get("missing"))
        as_dict = dict(receipt)
        self.assertEqual(as_dict["id"], 42)
        self.assertEqual(as_dict["namespace"], "user/prefs")
        self.assertEqual(receipt.to_dict(), as_dict)
        self.assertEqual(receipt, as_dict)

    def test_record_retrieve_hybrid_ergonomics_and_concise_repr(self):
        mem = self._dummy_memory()
        engine_node = {
            "id": 9,
            "content": "Alex prefers window seats.",
            "title": "seat-pref",
            "namespace": "user/prefs",
            "actor": "agent",
            "created_at": 1796731789,
            "content_hash": [1, 2, 3, 4],
            "descriptor": {"nested": "opaque-blob"},
            "topo_class": "leaf",
        }

        mem._request = lambda method, path, body=None, timeout=120.0: engine_node
        rec = mem.retrieve(9)
        self.assertIsInstance(rec, Record)
        self.assertIsInstance(rec, Mapping)

        # Clean attribute ergonomics (matches Hit.text / Hit.id / Hit.namespace)
        self.assertEqual(rec.id, 9)
        self.assertEqual(rec.text, "Alex prefers window seats.")
        self.assertEqual(rec.content, "Alex prefers window seats.")
        self.assertEqual(rec.namespace, "user/prefs")
        self.assertEqual(rec.title, "seat-pref")
        self.assertEqual(rec.actor, "agent")
        self.assertEqual(rec.created_at, 1796731789)
        self.assertEqual(rec.raw["content_hash"], [1, 2, 3, 4])
        self.assertNotIn("opaque-blob", repr(rec))
        self.assertNotIn("content_hash", repr(rec))

        # Backwards-compatible dict/mapping ergonomics
        self.assertEqual(rec["id"], 9)
        self.assertEqual(rec["content"], "Alex prefers window seats.")
        self.assertEqual(rec["text"], "Alex prefers window seats.")
        self.assertEqual(rec["namespace"], "user/prefs")
        self.assertEqual(rec["created_at"], 1796731789)
        self.assertEqual(rec["content_hash"], [1, 2, 3, 4])
        self.assertIn("content", rec)
        self.assertIn("text", rec)
        self.assertEqual(rec.get("actor"), "agent")
        self.assertEqual(dict(rec)["content"], "Alex prefers window seats.")

        # None passthrough on empty body
        mem._request = lambda method, path, body=None, timeout=120.0: None
        self.assertIsNone(mem.retrieve(9))

    def test_hit_also_supports_mapping_access(self):
        hit = Hit(id=5, score=0.875, text="beagle", namespace="user/pets", raw={"id": 5})
        self.assertIsInstance(hit, Mapping)
        self.assertEqual(hit.id, 5)
        self.assertEqual(hit["id"], 5)
        self.assertEqual(hit["score"], 0.875)
        self.assertEqual(hit["text"], "beagle")
        self.assertEqual(hit["namespace"], "user/pets")
        self.assertIn("text", hit)
        self.assertEqual(
            dict(hit),
            {"id": 5, "score": 0.875, "text": "beagle", "namespace": "user/pets"},
        )

    def test_context_uses_get_with_encoded_query_and_scope_params(self):
        mem = self._dummy_memory()
        calls = []

        def fake_req(method, path, body=None, timeout=120.0):
            calls.append((method, path, body))
            return {"context": "ok", "ids": [1]}

        mem._request = fake_req
        out = mem.context(
            "deploy lock protocol",
            k=6,
            namespace="team/alpha/",
            project_id="  PROJECT: alpha  ",
            render="v3",
        )
        self.assertEqual(out["context"], "ok")
        self.assertEqual(len(calls), 1)
        method, path, body = calls[0]
        self.assertEqual(method, "GET")
        self.assertIsNone(body)
        parsed = urllib.parse.urlsplit(path)
        self.assertEqual(parsed.path, "/context")
        qs = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(qs["q"], ["deploy lock protocol"])
        self.assertEqual(qs["k"], ["6"])
        self.assertEqual(qs["ns"], ["team/alpha"])
        self.assertEqual(qs["project"], ["alpha"])
        self.assertEqual(qs["render"], ["v3"])

        for edge in ("", "   ", "project:", "global", "GLOBAL"):
            calls.clear()
            mem.context("deploy lock", project_id=edge)
            qs2 = urllib.parse.parse_qs(urllib.parse.urlsplit(calls[0][1]).query)
            self.assertNotIn("project", qs2)

    def test_search_forwards_ns_and_project_and_enforces_boundary_prefix(self):
        mem = self._dummy_memory()
        calls = []
        nodes = {
            1: {"id": 1, "namespace": "team/alpha/ops", "content": "alpha exact"},
            2: {"id": 2, "namespace": "team/alpha2/ops", "content": "alpha2 prefix trap"},
            3: {"id": 3, "namespace": "team/alpha", "content": "alpha root"},
            4: {"id": 4, "namespace": "team/beta/ops", "content": "beta leak"},
        }

        def fake_req(method, path, body=None, timeout=120.0):
            calls.append((method, path))
            if path.startswith("/query?"):
                return [[1, 9.0], [2, 8.0], [3, 7.0], [4, 6.0]]
            if path.startswith("/node/"):
                nid = int(path.rsplit("/", 1)[-1])
                return nodes[nid]
            raise AssertionError(f"unexpected request {method} {path}")

        mem._request = fake_req
        hits = mem.search("deploy", k=2, namespace="team/alpha/", project_id="project:alpha")
        self.assertEqual([h.id for h in hits], [1, 3])
        self.assertIs(type(hits[0].raw), dict)
        method, path = calls[0]
        self.assertEqual(method, "GET")
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
        self.assertEqual(qs["ns"], ["team/alpha"])
        self.assertEqual(qs["project"], ["alpha"])
        self.assertEqual(qs["k"], ["3"])

    def test_validation_fails_closed(self):
        mem = self._dummy_memory()
        for bad_k in (0, -1, True, False, "5"):
            with self.assertRaises(EngineError):
                mem.context("q", k=bad_k)  # type: ignore[arg-type]
            with self.assertRaises(EngineError):
                mem.search("q", k=bad_k)  # type: ignore[arg-type]
        for bad_r in (0, -1, True, False):
            with self.assertRaises(EngineError):
                mem.store("hi", retries=bad_r)  # type: ignore[arg-type]
        with self.assertRaises(EngineError):
            mem.retrieve(True)  # type: ignore[arg-type]
        with self.assertRaises(EngineError):
            mem.context("q", render="v99")
        with self.assertRaises(EngineError):
            mem.context("q", namespace=123)  # type: ignore[arg-type]
        with self.assertRaises(EngineError):
            mem.search("q", project_id=123)  # type: ignore[arg-type]
        with self.assertRaises(EngineError):
            Receipt.from_payload(["not-a-dict"])
        with self.assertRaises(EngineError):
            Record.from_payload(["not-a-dict"])


class MemoryContextAndSearchLiveHttpE2E(unittest.TestCase):
    @unittest.skipUnless(_augmem_binary(), "compiled augmem binary not configured via AUGMEM_BIN")
    def test_live_start_context_search_and_retrieve_ergonomics(self):
        bin_path = _augmem_binary()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = root / "live.store"
            conf = root / "classes.conf"
            conf.write_text("reference/\tondemand\n", encoding="utf-8")
            seed = root / "seed.jsonl"
            seed.write_text(
                "\n".join(
                    [
                        '{"id":1,"namespace":"team/alpha/ops","content":"sapphire deploy checklist alpha-marker-701","importance":0.9,"actor":"e2e","source":"py","organization":{"tenant_id":"personal","project_id":"alpha"}}',
                        '{"id":2,"namespace":"team/alpha2/ops","content":"sapphire deploy checklist alpha2-trap-702","importance":0.9,"actor":"e2e","source":"py","organization":{"tenant_id":"personal","project_id":"alpha2"}}',
                        '{"id":3,"namespace":"team/beta/ops","content":"sapphire deploy checklist beta-marker-703","importance":0.9,"actor":"e2e","source":"py","organization":{"tenant_id":"personal","project_id":"beta"}}',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            ing = subprocess.run(
                [bin_path, "ingest", "--from", str(seed), "--conf", str(conf), "--store", str(store)],
                env=_clean_engine_env(),
                capture_output=True,
                text=True,
            )
            self.assertEqual(ing.returncode, 0, msg=ing.stdout + ing.stderr)

            port = _free_port()
            proc = subprocess.Popen(
                [bin_path, "start", "--store", str(store), "--port", str(port)],
                env=_clean_engine_env(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                mem = Memory(url=f"http://127.0.0.1:{port}", startup_timeout=15.0)

                ctx_alpha = mem.context(
                    "sapphire deploy checklist",
                    k=6,
                    project_id="project:alpha",
                )
                ctx_blob = str(ctx_alpha)
                self.assertIn("alpha-marker-701", ctx_blob)
                self.assertNotIn("beta-marker-703", ctx_blob)
                self.assertNotIn("alpha2-trap-702", ctx_blob)

                hits = mem.search("sapphire deploy checklist", k=5, namespace="team/alpha")
                self.assertEqual(len(hits), 1)
                self.assertIn("alpha-marker-701", hits[0].text)
                self.assertEqual(hits[0]["text"], hits[0].text)

                rec = mem.retrieve(hits[0].id)
                self.assertIsInstance(rec, Record)
                self.assertEqual(rec.id, hits[0].id)
                self.assertEqual(rec.text, hits[0].text)
                self.assertEqual(rec.content, hits[0].text)
                self.assertEqual(rec["content"], hits[0].text)
                self.assertEqual(rec.namespace, "team/alpha/ops")
                self.assertIsInstance(rec.created_at, int)
                self.assertIn("content_hash", rec.raw)
                self.assertNotIn("content_hash", repr(rec))
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    unittest.main()

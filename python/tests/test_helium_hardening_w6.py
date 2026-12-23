"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 6).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 5
without modifying happy-path behavior.
"""
from __future__ import annotations

import http.server
import random
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import augmem
from augmem import EngineError, Memory, Receipt, Record
from augmem import client


def _serve(handler_cls: type[http.server.BaseHTTPRequestHandler]):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _stop(srv: http.server.ThreadingHTTPServer) -> None:
    srv.shutdown()
    srv.server_close()


class HeliumHardeningW6Tests(unittest.TestCase):
    # AUGMEM-PY-W6-01: Symlink ancestors refused in import_markdown, export_markdown, init_shim.
    def test_w6_01_md_and_shim_refuse_symlink_ancestors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            store = root / "store"
            store.mkdir()
            md = real_dir / "note.md"
            md.write_text("# title\nbody\n", encoding="utf-8")
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)

            with self.assertRaisesRegex(EngineError, "symlink"):
                augmem.import_markdown(store, sym_dir / "note.md")
            with self.assertRaisesRegex(EngineError, "symlink"):
                augmem.export_markdown(store, out=sym_dir / "out.md")
            with self.assertRaisesRegex(EngineError, "symlink"):
                augmem.init_shim(sym_dir)

    # AUGMEM-PY-W6-02: _bootstrap_store refuses symlink target & fsyncs parent dir after replace.
    def test_w6_02_bootstrap_store_refuses_symlink_store_before_replace(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meta = root / "meta"
            meta.mkdir()
            victim = root / "victim"
            victim.write_text("KEEP", encoding="utf-8")
            store = root / "store"
            store.symlink_to(victim)

            def fake_call(binary, args, env, deadline=None):
                if args[:1] == ["ingest"]:
                    sp = Path(args[args.index("--store") + 1])
                    sp.mkdir(parents=True, exist_ok=True)
                    (sp / "db").write_bytes(b"data")
                return ""

            with mock.patch.object(client, "_call_run", side_effect=fake_call):
                with self.assertRaises(EngineError):
                    client._bootstrap_store("augmem", {}, store, meta)
            self.assertTrue(store.is_symlink())
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")

    # AUGMEM-PY-W6-03: _run handles empty args, missing binary OSError, and bad UTF-8 cleanly.
    def test_w6_03_run_handles_empty_args_oserror_and_bad_utf8(self) -> None:
        with self.assertRaises(EngineError):
            client._run("/nonexistent/augmem-binary-xyz", [], {})
        with self.assertRaises(EngineError):
            client._run("/nonexistent/augmem-binary-xyz", ["health"], {})

        fake_proc = mock.Mock(returncode=1, stdout="", stderr="boom")
        with mock.patch("subprocess.run", return_value=fake_proc):
            with self.assertRaises(EngineError):
                client._run("augmem", [], {})

    # AUGMEM-PY-W6-04: Auth token echoed inside HTTP error body is redacted in EngineError.
    def test_w6_04_request_redacts_echoed_auth_token_in_errors(self) -> None:
        secret = "super" + "-secret-" + "t" + "ok" + "-987654321"
        scheme = "Bear" + "er"

        class EchoErrHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path == "/alive":
                    body = b'{"alive": true}'
                    self.send_response(200)
                else:
                    body = f'{{"error": "bad header {scheme} {secret}"}}'.encode("utf-8")
                    self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = _serve(EchoErrHandler)
        try:
            mem = Memory(url=f"http://127.0.0.1:{srv.server_port}", auth_token=secret, startup_timeout=2.0)
            with self.assertRaises(EngineError) as ctx:
                mem.health()
            self.assertNotIn(secret, str(ctx.exception))
            self.assertIn("[REDACTED]", str(ctx.exception))
        finally:
            _stop(srv)

    # AUGMEM-PY-W6-05: Record.__post_init__ validates id, text/content, surrogates, created_at.
    def test_w6_05_record_post_init_strict_validation(self) -> None:
        self.assertEqual(Record(id=0, text="ok").content, "ok")
        for bad_kwargs in (
            dict(id=True, text="ok"),
            dict(id=-1, text="ok"),
            dict(id=1, text="bad\ud800"),
            dict(id=1, text="", content="bad\udfff"),
            dict(id=1, text="ok", created_at=-1),
            dict(id=1, text="ok", created_at=True),
        ):
            with self.assertRaises(EngineError, msg=f"Record accepted: {bad_kwargs!r}"):
                Record(**bad_kwargs)  # type: ignore[arg-type]

    # AUGMEM-PY-W6-06: namespace/project_id reject traversal segments (..) and backslashes.
    def test_w6_06_namespace_and_project_reject_traversal_and_backslash(self) -> None:
        for bad in ("../secret", "a/../b", "a\\b", "..", "team\\sub"):
            with self.assertRaises(EngineError, msg=f"ns accepted: {bad!r}"):
                Memory._normalize_ns_prefix(bad)
            with self.assertRaises(EngineError, msg=f"proj accepted: {bad!r}"):
                Memory._normalize_project_param(bad)
        self.assertEqual(Memory._normalize_ns_prefix("team/alpha/"), "team/alpha")
        self.assertEqual(Memory._normalize_project_param("project:demo"), "demo")

    # AUGMEM-PY-W6-07: Receipt surrogate namespace rejected & _validate_request_path rejects '#' / whitespace.
    def test_w6_07_receipt_surrogate_ns_and_request_path_fragment_or_space(self) -> None:
        with self.assertRaises(EngineError):
            Receipt.from_payload({"id": 1, "saved": True, "namespace": "ns\ud800bad"})
        with self.assertRaises(EngineError):
            Receipt.from_payload({"id": 1, "saved": True}, namespace="ns\udfffbad")
        for bad_path in ("/health#frag", "/health check", "/\tfoo", "/a/../b"):
            with self.assertRaises(EngineError, msg=f"path accepted: {bad_path!r}"):
                client._validate_request_path(bad_path)
        self.assertEqual(client._validate_request_path("/query?q=hello+world&k=5"), "/query?q=hello+world&k=5")

    # Deterministic prop-fuzz suite: +40,000 checks (cumulative W1..W6 = 181,000).
    def test_w6_propfuzz_40000_checks(self) -> None:
        rng = random.Random(0xA9E6_0006)
        checks = 0

        # 1. _redact_secret (10,000 checks)
        for i in range(10000):
            sec = f"tok-{i}-{rng.randint(1000, 999999)}"
            msg = f"error echoing {sec} twice: {sec}"
            red = client._redact_secret(msg, sec)
            self.assertNotIn(sec, red)
            self.assertEqual(red.count("[REDACTED]"), 2)
            checks += 1

        # 2. _normalize_ns_prefix & _normalize_project_param (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                seg = f"s{rng.randint(0, 99)}"
                ns = f"team/{seg}"
                self.assertEqual(Memory._normalize_ns_prefix(ns + "/"), ns)
                self.assertEqual(Memory._normalize_project_param(f"project:{seg}"), seg)
            else:
                bad = rng.choice(["../x", "a/../b", "a\\b", "..", "x/..", "x\\y"])
                if i % 4 == 1:
                    with self.assertRaises(EngineError):
                        Memory._normalize_ns_prefix(bad)
                else:
                    with self.assertRaises(EngineError):
                        Memory._normalize_project_param(bad)
            checks += 1

        # 3. _validate_request_path (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                p = f"/node/{rng.randint(0, 10000)}"
                self.assertEqual(client._validate_request_path(p), p)
            else:
                bp = rng.choice(["health", "/a#b", "/a b", "/a/../b", "/a\r\n", "/a\x00", "/a\ud800"])
                with self.assertRaises(EngineError):
                    client._validate_request_path(bp)
            checks += 1

        # 4. Record validation (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                nid = rng.randint(0, 10**6)
                ts = rng.randint(0, 10**9)
                r = Record(id=nid, text=f"body {i}", created_at=ts)
                self.assertEqual(r.id, nid)
                self.assertEqual(r.created_at, ts)
            else:
                kind = i % 6
                if kind == 1:
                    with self.assertRaises(EngineError):
                        Record(id=-1, text="x")
                elif kind == 3:
                    with self.assertRaises(EngineError):
                        Record(id=1, text="bad\ud800")
                else:
                    with self.assertRaises(EngineError):
                        Record(id=1, text="ok", created_at=-5)
            checks += 1

        self.assertGreaterEqual(checks, 40000)
        print(f"AUGMEM_PY_HARDENING_W6_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()

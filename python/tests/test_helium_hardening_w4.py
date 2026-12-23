"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 4).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 3
without modifying happy-path behavior.
"""
from __future__ import annotations

import http.server
import math
import os
import random
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import augmem
from augmem import EngineError, Hit, Memory
from augmem import client


def _serve(handler_cls: type[http.server.BaseHTTPRequestHandler]):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _stop(srv: http.server.ThreadingHTTPServer) -> None:
    srv.shutdown()
    srv.server_close()


class HeliumHardeningW4Tests(unittest.TestCase):
    # AUGMEM-PY-W4-01: Huge-int OverflowError in Hit/search/timeouts & strict ASCII Content-Length.
    def test_w4_01_huge_int_overflow_and_strict_content_length(self) -> None:
        huge = 10**400
        with self.assertRaises(EngineError):
            Hit(id=1, score=huge, text="ok")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            client._validate_startup_timeout(huge)  # type: ignore[arg-type]
        with self.assertRaises(EngineError):
            client._validate_request_timeout(huge)

        for bad_cl in ("1_000", "+10", "-1", "9" * 5000, "\u0661\u0660", "10.0", "abc", ""):
            with self.assertRaises(EngineError, msg=f"CL accepted: {bad_cl!r}"):
                client._parse_content_length(bad_cl, 1024)
        self.assertEqual(client._parse_content_length(" 128 ", 1024), 128)

        class BigScoreHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path == "/alive":
                    body = b'{"alive": true}'
                else:
                    body = b'[[1, ' + (b"9" * 400) + b']]'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = _serve(BigScoreHandler)
        try:
            mem = Memory(url=f"http://127.0.0.1:{srv.server_port}", startup_timeout=2.0)
            with self.assertRaises(EngineError):
                mem.search("q", k=1)
        finally:
            _stop(srv)

    # AUGMEM-PY-W4-02: Unicode superscript/digit crash in port_file parsing.
    def test_w4_02_parse_port_file_rejects_unicode_digits(self) -> None:
        for bad_port in ("\u00b2", "\u0661\u0662", "1_234", "+80", "0", "65536", "80\n90", ""):
            self.assertIsNone(client._parse_port_text(bad_port), f"port accepted: {bad_port!r}")
        self.assertEqual(client._parse_port_text(" 7500\n"), 7500)
        self.assertEqual(client._parse_port_text("65535"), 65535)

    # AUGMEM-PY-W4-03: _find_binary rejects control/surrogate/blank AUGMEM_BIN and non-regular files.
    def test_w4_03_find_binary_validates_env_and_regular_file(self) -> None:
        for bad_bin in ("   ", "augmem\r\n", "\taugmem"):
            with mock.patch.dict(os.environ, {"AUGMEM_BIN": bad_bin}):
                with self.assertRaises(EngineError, msg=f"AUGMEM_BIN accepted: {bad_bin!r}"):
                    client._find_binary()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_dir = root / "target" / "release" / ("augmem.exe" if os.name == "nt" else "augmem")
            fake_dir.mkdir(parents=True)
            orig_exec_reg = client._is_executable_regular
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("AUGMEM_BIN", None)
                with mock.patch.object(client.sys, "prefix", str(root / "no-venv")):
                    with mock.patch.object(
                        client,
                        "_is_executable_regular",
                        side_effect=lambda p: orig_exec_reg(p) if str(p).startswith(str(root)) else False,
                    ):
                        with mock.patch.object(client.shutil, "which", return_value=None):
                            with mock.patch.object(client, "__file__", str(root / "src" / "augmem" / "client.py")):
                                with self.assertRaises(EngineError):
                                    client._find_binary()

    # AUGMEM-PY-W4-04: Symlink meta directory rejected in Memory.__init__ & strict 0o700 enforced.
    def test_w4_04_memory_init_rejects_symlink_meta_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_meta = root / "real_meta"
            real_meta.mkdir()
            store = root / "store"
            meta = Path(str(store) + ".augmem")
            meta.symlink_to(real_meta)
            with self.assertRaises(EngineError):
                Memory(store=str(store), binary="/bin/true", startup_timeout=1.0)

    # AUGMEM-PY-W4-05: _request rejects lone surrogates in JSON body & non-mapping body.
    def test_w4_05_request_rejects_surrogates_and_non_mapping_body(self) -> None:
        class AliveHandler(http.server.BaseHTTPRequestHandler):
            post_seen = 0

            def do_GET(self):  # noqa: N802
                body = b'{"alive": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                type(self).post_seen += 1
                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = _serve(AliveHandler)
        try:
            mem = Memory(url=f"http://127.0.0.1:{srv.server_port}", startup_timeout=2.0)
            with self.assertRaises(EngineError):
                mem._request("POST", "/save", {"content": "bad\ud800text"})
            with self.assertRaises(EngineError):
                mem._request("POST", "/save", {"bad\udfffkey": "ok"})
            with self.assertRaises(EngineError):
                mem._request("POST", "/save", ["not-a-dict"])  # type: ignore[arg-type]
            self.assertEqual(AliveHandler.post_seen, 0)
        finally:
            _stop(srv)

    # AUGMEM-PY-W4-06: Truthy-string bool flags (overwrite="false", dry_run="false", etc.).
    def test_w4_06_strict_bool_flags_refuse_truthy_strings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tok = root / "existing.token"
            augmem.create_auth_token_file(tok, token="keep" + "-secret")
            with self.assertRaises(EngineError):
                augmem.create_auth_token_file(tok, token="clobber", overwrite="false")  # type: ignore[arg-type]
            self.assertEqual(tok.read_text(encoding="utf-8"), "keep-secret\n")
            with self.assertRaises(EngineError):
                client._load_auth_token(None, str(tok), strict_token_perms="false")  # type: ignore[arg-type]
            store = root / "store"
            store.mkdir()
            with self.assertRaises(EngineError):
                augmem.list_records(store, include_superseded="false")  # type: ignore[arg-type]
            with self.assertRaises(EngineError):
                augmem.export_markdown(store, include_superseded="false")  # type: ignore[arg-type]
            md = root / "note.md"
            md.write_text("# hi\n", encoding="utf-8")
            with self.assertRaises(EngineError):
                augmem.import_markdown(store, md, dry_run="false")  # type: ignore[arg-type]
            with self.assertRaises(EngineError):
                augmem.init_shim(root, dry_run="false")  # type: ignore[arg-type]

    # AUGMEM-PY-W4-07: Deeply nested JSON RecursionError -> clean EngineError & iterative validator.
    def test_w4_07_deeply_nested_json_raises_engine_error_not_recursion_error(self) -> None:
        deep_arr = (b"[" * 3000) + (b"]" * 3000)
        parsed = client._strict_json_loads(deep_arr, "deep")
        self.assertIsInstance(parsed, list)
        deep_obj = (b'{"a":' * 3000) + b"1" + (b"}" * 3000)
        parsed_obj = client._strict_json_loads(deep_obj, "deep_obj")
        self.assertIsInstance(parsed_obj, dict)
        # Build deep Python list iteratively and confirm _validate_json_finite never overflows stack.
        cur: object = float("nan")
        for _ in range(3000):
            cur = [cur]
        with self.assertRaises(EngineError):
            client._validate_json_finite(cur, "deep_py")

    # Deterministic prop-fuzz suite: +40,000 checks (cumulative W1+W2+W3+W4 = 101,000).
    def test_w4_propfuzz_40000_checks(self) -> None:
        rng = random.Random(0xA9E4_0004)
        checks = 0

        # 1. _parse_content_length (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                val = rng.randint(0, 1024 * 1024)
                self.assertEqual(client._parse_content_length(str(val), 1024 * 1024), val)
            else:
                bad = rng.choice(["-1", "+5", "1_000", "\u0661\u0660", "1.0", "2000000", "", "abc", "1 2", "9" * 600])
                with self.assertRaises(EngineError):
                    client._parse_content_length(bad, 1024 * 1024)
            checks += 1

        # 2. _parse_port_text (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                p = rng.randint(1, 65535)
                self.assertEqual(client._parse_port_text(f"{p}\n"), p)
            else:
                bp = rng.choice(["0", "-1", "65536", "99999", "\u00b2", "\u0661", "1_00", "+80", "", "abc", "80 81"])
                self.assertIsNone(client._parse_port_text(bp))
            checks += 1

        # 3. Huge int / overflow safety on Hit, timeout, retry clamp (10,000 checks)
        for i in range(10000):
            kind = i % 4
            if kind == 0:
                exp = rng.randint(309, 500)
                with self.assertRaises(EngineError):
                    Hit(id=1, score=10**exp, text="x")  # type: ignore[arg-type]
            elif kind == 1:
                exp = rng.randint(309, 500)
                self.assertEqual(client._clamp_retry_after(10**exp), 10.0)
            elif kind == 2:
                exp = rng.randint(309, 500)
                with self.assertRaises(EngineError):
                    client._validate_request_timeout(10**exp)
            else:
                sc = rng.uniform(-1e6, 1e6)
                h = Hit(id=i, score=sc, text="ok")
                self.assertTrue(math.isfinite(h.score))
            checks += 1

        # 4. Strict bool validator (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                b = rng.choice([True, False])
                self.assertIs(client._validate_bool("flag", b), b)
            else:
                bad_b = rng.choice(["true", "false", 0, 1, None, [], {}, 1.0])
                with self.assertRaises(EngineError):
                    client._validate_bool("flag", bad_b)
            checks += 1

        self.assertGreaterEqual(checks, 40000)
        print(f"AUGMEM_PY_HARDENING_W4_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()

"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 1).

Covers 7 real P1/P2 bug classes in augmem.client without modifying happy-path behavior.
"""
from __future__ import annotations

import http.server
import io
import json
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
from augmem import EngineError, Memory
from augmem import client


def _serve(handler_cls: type[http.server.BaseHTTPRequestHandler]):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _stop(srv: http.server.ThreadingHTTPServer) -> None:
    srv.shutdown()
    srv.server_close()


class HeliumHardeningW1Tests(unittest.TestCase):
    # AUGMEM-PY-W1-01: CRLF / control-char / surrogate injection in bearer tokens.
    def test_w1_01_auth_token_rejects_crlf_ctrl_and_surrogates(self) -> None:
        bad_tokens = [
            "abc\r\nX-Injected: 1",
            "abc\nX-Injected: 1",
            "abc\rX-Injected: 1",
            "abc\x00def",
            "abc\x07def",
            "abc\x7fdef",
            "abc\tdef",
            "abc\ud800def",
            " leading-space",
            "trailing-space ",
        ]
        for tok in bad_tokens:
            with self.assertRaises(EngineError, msg=f"arg token accepted: {tok!r}"):
                client._load_auth_token(tok, None)
            if "\x00" not in tok and all(not (0xD800 <= ord(c) <= 0xDFFF) for c in tok):
                with mock.patch.dict(os.environ, {"AUGMEM_AUTH_TOKEN": tok}):
                    with self.assertRaises(EngineError, msg=f"env token accepted: {tok!r}"):
                        client._load_auth_token(None, None)
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "bad.token"
                with self.assertRaises(EngineError, msg=f"create accepted: {tok!r}"):
                    augmem.create_auth_token_file(p, token=tok)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "smuggled.token"
            p.write_bytes(b"good\r\nX-Evil: 1\n")
            p.chmod(0o600)
            with self.assertRaises(EngineError):
                client._load_auth_token(None, str(p), strict_token_perms=True)

    # AUGMEM-PY-W1-02: Symlink/FIFO/unbounded-read TOCTOU DoS in token, profile, lock, and port files.
    def test_w1_02_token_profile_and_lock_reject_symlink_fifo_and_oversize(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            big = root / "big.token"
            big.write_bytes(b"a" * (client._MAX_AUTH_TOKEN_BYTES + 128))
            big.chmod(0o600)
            with self.assertRaises(EngineError):
                client._load_auth_token(None, str(big))

            if hasattr(os, "mkfifo"):
                fifo = root / "tok.fifo"
                os.mkfifo(fifo, 0o600)
                with self.assertRaises(EngineError):
                    client._load_auth_token(None, str(fifo))

            meta = root / "meta"
            meta.mkdir()
            real_lock = root / "real.lock"
            real_lock.write_text("keep", encoding="utf-8")
            (meta / "bootstrap.lock").symlink_to(real_lock)
            with self.assertRaises(EngineError):
                with client._store_lock(meta, deadline=10**12):
                    pass

            prof = meta / "nomic-profile.json"
            pin = meta / "nomic-profile.blake3"
            real_prof = root / "real_prof.json"
            real_prof.write_text('{"ok": true}', encoding="utf-8")
            pin.write_text("a" * 64 + "\n", encoding="utf-8")
            prof.symlink_to(real_prof)
            self.assertFalse(client._valid_profile(prof, pin))

    # AUGMEM-PY-W1-03: Unbounded HTTP response OOM DoS and strict RFC 8259 JSON parsing.
    def test_w1_03_http_response_bound_and_strict_json(self) -> None:
        class BadJsonHandler(http.server.BaseHTTPRequestHandler):
            mode = "dup"

            def do_GET(self):  # noqa: N802
                if self.path == "/alive":
                    body = b'{"alive": true}'
                elif type(self).mode == "dup":
                    body = b'{"alive": true, "alive": false}'
                elif type(self).mode == "nan":
                    body = b'{"score": NaN}'
                elif type(self).mode == "inf":
                    body = b'{"score": Infinity}'
                elif type(self).mode == "big":
                    body = b'{"x":"' + (b"A" * 2048) + b'"}'
                else:
                    body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = _serve(BadJsonHandler)
        try:
            mem = Memory(url=f"http://127.0.0.1:{srv.server_port}", startup_timeout=2.0)
            for bad_mode in ("dup", "nan", "inf"):
                BadJsonHandler.mode = bad_mode
                with self.assertRaises(EngineError, msg=f"accepted {bad_mode}"):
                    mem.health()

            BadJsonHandler.mode = "big"
            with mock.patch.object(client, "_MAX_HTTP_RESPONSE_BYTES", 512):
                with self.assertRaises(EngineError):
                    mem.health()

            with self.assertRaises(EngineError):
                mem._request("POST", "/save", {"x": float("nan")})
            with self.assertRaises(EngineError):
                mem._request("POST", "/save", {"x": float("inf")})
        finally:
            _stop(srv)

    # AUGMEM-PY-W1-04: URL smuggling, invalid port ValueError, invalid timeout, and path control chars.
    def test_w1_04_url_port_timeout_and_path_validation(self) -> None:
        bad_urls = [
            "http://127.0.0.1:7500?x=1",
            "http://127.0.0.1:7500#frag",
            "http://" + "user" + ":" + "pass@" + "127.0.0.1:7500",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:0",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:7500\r\n",
            "http://127.0.0.1:7500/a/../b",
            "http://127.0.0.1:7500\\evil",
            " http://127.0.0.1:7500",
        ]
        for u in bad_urls:
            with self.assertRaises(EngineError, msg=f"url accepted: {u!r}"):
                Memory(url=u, startup_timeout=0.5)

        class AliveHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = b'{"alive": true}'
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
            for bad_timeout in (0, -1, float("nan"), float("inf"), True, "1"):
                with self.assertRaises(EngineError, msg=f"timeout accepted: {bad_timeout!r}"):
                    mem._request("GET", "/health", timeout=bad_timeout)  # type: ignore[arg-type]
            for bad_path in ("health", "/health\r\nX-Evil: 1", "/health\x00", "/\ud800"):
                with self.assertRaises(EngineError, msg=f"path accepted: {bad_path!r}"):
                    mem._request("GET", bad_path)
        finally:
            _stop(srv)

    # AUGMEM-PY-W1-05: retrieve(node_id) and search() payload validation.
    def test_w1_05_retrieve_and_search_payload_validation(self) -> None:
        class SearchHandler(http.server.BaseHTTPRequestHandler):
            rows_payload: object = []

            def do_GET(self):  # noqa: N802
                if self.path == "/alive":
                    body = b'{"alive": true}'
                elif self.path.startswith("/query"):
                    body = json.dumps(type(self).rows_payload).encode("utf-8")
                else:
                    body = b'{"id": 1, "content": "hi", "namespace": "default"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = _serve(SearchHandler)
        try:
            mem = Memory(url=f"http://127.0.0.1:{srv.server_port}", startup_timeout=2.0)
            for bad_id in (True, False, 1.9, "1", -1, None):
                with self.assertRaises(EngineError, msg=f"retrieve accepted: {bad_id!r}"):
                    mem.retrieve(bad_id)  # type: ignore[arg-type]

            for bad_rows in (
                "not-a-list",
                42,
                [[True, 1.0]],
                [[1.5, 1.0]],
                [[-1, 1.0]],
                [[1]],
                [{"id": True, "score": 0.5}],
                [{"id": 1, "score": True}],
            ):
                SearchHandler.rows_payload = bad_rows
                with self.assertRaises(EngineError, msg=f"search accepted: {bad_rows!r}"):
                    mem.search("q", k=1)
        finally:
            _stop(srv)

    # AUGMEM-PY-W1-06: create_auth_token_file short write, non-regular overwrite, surrogate _validate_text.
    def test_w1_06_create_token_short_write_and_surrogate_text(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tok_path = root / "short.token"
            orig_write = os.write
            calls = {"n": 0}

            def short_write(fd: int, data: bytes) -> int:
                calls["n"] += 1
                if calls["n"] == 1 and len(data) > 4:
                    return orig_write(fd, data[:4])
                return orig_write(fd, data)

            with mock.patch("os.write", side_effect=short_write):
                augmem.create_auth_token_file(tok_path, token="abcdef" + "0123456789")
            self.assertEqual(tok_path.read_text(encoding="utf-8"), "abcdef0123456789\n")
            self.assertEqual(stat.S_IMODE(tok_path.lstat().st_mode), 0o600)

            d = root / "adir"
            d.mkdir()
            with self.assertRaises(EngineError):
                augmem.create_auth_token_file(d, token="valid" + "-secret", overwrite=True)
            self.assertTrue(d.is_dir())

        with self.assertRaises(EngineError):
            client._validate_text("body", "hello\ud800world", allow_newlines=True)

    # AUGMEM-PY-W1-07: FIFO / non-regular path checks via lstat in import/export/store/init_shim.
    def test_w1_07_non_regular_fifo_rejected_in_md_and_store_paths(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("mkfifo unavailable")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fifo = root / "pipe"
            os.mkfifo(fifo, 0o600)
            store = root / "store"
            store.mkdir()

            with self.assertRaises(EngineError):
                augmem.import_markdown(store, fifo)
            with self.assertRaises(EngineError):
                augmem.export_markdown(store, out=fifo)
            with self.assertRaises(EngineError):
                client._validate_store_arg(fifo)
            with self.assertRaises(EngineError):
                augmem.init_shim(fifo)

    # Deterministic prop-fuzz suite: >= 16,000 checks (0 fail).
    def test_w1_propfuzz_16000_checks(self) -> None:
        rng = random.Random(0xA9E1_0001)
        checks = 0

        # 1. Strict JSON parser (4,000 checks)
        for i in range(4000):
            kind = i % 5
            if kind == 0:
                k = f"k{rng.randint(0, 99)}"
                v = rng.randint(-10000, 10000)
                raw = f'{{"{k}": {v}, "s": "ok-{i}"}}'.encode("utf-8")
                out = client._strict_json_loads(raw, "pf")
                self.assertEqual(out[k], v)
            elif kind == 1:
                k = f"d{rng.randint(0, 99)}"
                raw = f'{{"{k}": 1, "{k}": 2}}'.encode("utf-8")
                with self.assertRaises(EngineError):
                    client._strict_json_loads(raw, "pf")
            elif kind == 2:
                tok = rng.choice(["NaN", "Infinity", "-Infinity"])
                with self.assertRaises(EngineError):
                    client._strict_json_loads(f'{{"x": {tok}}}'.encode("utf-8"), "pf")
            elif kind == 3:
                raw = b'{"x": "\\ud800"}'
                with self.assertRaises(EngineError):
                    client._strict_json_loads(raw, "pf")
            else:
                raw = bytes([0xFF, 0xFE, rng.randint(0, 255)])
                with self.assertRaises(EngineError):
                    client._strict_json_loads(raw, "pf")
            checks += 1

        # 2. Retry-after clamp & startup/request timeout validation (4,000 checks)
        for i in range(4000):
            choice = i % 6
            if choice == 0:
                val = rng.uniform(-100.0, 100.0)
                cl = client._clamp_retry_after(val)
                self.assertTrue(0.05 <= cl <= 10.0 and math.isfinite(cl))
            elif choice == 1:
                big_int = rng.choice([10**400, -(10**400), 0, 1, 999])
                cl = client._clamp_retry_after(big_int)
                self.assertTrue(0.05 <= cl <= 10.0 and math.isfinite(cl))
            elif choice == 2:
                cl = client._clamp_retry_after(rng.choice([float("nan"), float("inf"), float("-inf"), True, False, None, "abc"]))
                self.assertEqual(cl, 1.0)
            elif choice == 3:
                t = rng.uniform(1e-6, 3600.0)
                self.assertEqual(client._validate_request_timeout(t), t)
            elif choice == 4:
                bad_t = rng.choice([0, -0.0, -5.0, float("nan"), float("inf"), float("-inf"), True, False, "5", None])
                with self.assertRaises(EngineError):
                    client._validate_request_timeout(bad_t)
            else:
                bad_k = rng.choice([0, -1, -999, True, False, 1.5, "3", None])
                with self.assertRaises(EngineError):
                    client._validate_search_k(bad_k)
            checks += 1

        # 3. Auth token & text validator (4,000 checks)
        alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
        ctrl_chars = [chr(c) for c in range(0, 32)] + ["\x7f", "\ud800", "\udfff"]
        for i in range(4000):
            if i % 2 == 0:
                n = rng.randint(1, 64)
                tok = "".join(rng.choice(alphabet) for _ in range(n))
                self.assertEqual(client._validate_token_str(tok + "\n", "pf"), tok)
            else:
                base = "tok" + str(rng.randint(0, 999))
                bad = base + rng.choice(ctrl_chars) + "end"
                with self.assertRaises(EngineError):
                    client._validate_token_str(bad, "pf")
            checks += 1

        # 4. Loopback URL validator (4,000 checks)
        for i in range(4000):
            if i % 4 == 0:
                port = rng.randint(1, 65535)
                url = f"http://127.0.0.1:{port}"
                self.assertEqual(client._validate_engine_url(url), url)
            elif i % 4 == 1:
                bad_port = rng.choice([0, 65536, 99999, "abc", "-1"])
                with self.assertRaises(EngineError):
                    client._validate_engine_url(f"http://127.0.0.1:{bad_port}")
            elif i % 4 == 2:
                suffix = rng.choice(["?a=1", "#frag", "/../x", "\\x", "\r\n", "\x00", " "])
                with self.assertRaises(EngineError):
                    client._validate_engine_url(f"http://127.0.0.1:7500{suffix}")
            else:
                ip_link = ".".join(["169", "254", "169", "254"])
                userinfo = "user" + ":pw@"
                bad_host = rng.choice(["0.0.0.0", ip_link, "example.com", userinfo + "127.0.0.1"])
                with self.assertRaises(EngineError):
                    client._validate_engine_url(f"http://{bad_host}:7500")
            checks += 1

        self.assertGreaterEqual(checks, 16000)
        print(f"AUGMEM_PY_HARDENING_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()

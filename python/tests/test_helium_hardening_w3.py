"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 3).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 2
without modifying happy-path behavior.
"""
from __future__ import annotations

import http.server
import math
import os
import random
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import augmem
from augmem import EngineError, Memory, Receipt, Record, TypedRecord
from augmem import client


def _serve(handler_cls: type[http.server.BaseHTTPRequestHandler]):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _stop(srv: http.server.ThreadingHTTPServer) -> None:
    srv.shutdown()
    srv.server_close()


class HeliumHardeningW3Tests(unittest.TestCase):
    # AUGMEM-PY-W3-01: HTTP method CRLF/injection & early Content-Length OOM check.
    def test_w3_01_http_method_injection_and_content_length_bound(self) -> None:
        class ClHandler(http.server.BaseHTTPRequestHandler):
            send_huge_cl = False

            def do_GET(self):  # noqa: N802
                if self.path == "/alive":
                    body = b'{"alive": true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if type(self).send_huge_cl:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(client._MAX_HTTP_RESPONSE_BYTES + 1024))
                    self.end_headers()
                    return
                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = _serve(ClHandler)
        try:
            mem = Memory(url=f"http://127.0.0.1:{srv.server_port}", startup_timeout=2.0)
            for bad_method in ("", "GET\r\nX-Evil: 1", "GET HTTP/1.1", "get", "BAD METHOD", "GET\x00", "TRACE", 123):
                with self.assertRaises(EngineError, msg=f"method accepted: {bad_method!r}"):
                    mem._request(bad_method, "/health")  # type: ignore[arg-type]

            ClHandler.send_huge_cl = True
            with self.assertRaises(EngineError):
                mem._request("GET", "/huge", timeout=2.0)
        finally:
            _stop(srv)

    # AUGMEM-PY-W3-02: Unbounded bearer token size & control chars in create_auth_token_file path.
    def test_w3_02_token_size_cap_and_create_path_validation(self) -> None:
        huge_tok = "a" * (client._MAX_AUTH_TOKEN_BYTES + 1)
        with self.assertRaises(EngineError):
            client._validate_token_str(huge_tok, "arg")
        with self.assertRaises(EngineError):
            client._load_auth_token(huge_tok, None)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tok"
            with self.assertRaises(EngineError):
                augmem.create_auth_token_file(p, token=huge_tok)
            with self.assertRaises(EngineError):
                augmem.create_auth_token_file(str(p) + "\x00evil")
            with self.assertRaises(EngineError):
                augmem.create_auth_token_file(str(p) + "\ud800")

    # AUGMEM-PY-W3-03: Unbounded search/context k, match limit, record_id, supersedes, retries.
    def test_w3_03_upper_bounds_on_k_limit_ids_and_retries(self) -> None:
        with self.assertRaises(EngineError):
            client._validate_search_k(10**9)
        with self.assertRaises(EngineError):
            client._validate_positive_int("limit", 10**30)
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "store"
            store.mkdir()
            with self.assertRaises(EngineError):
                augmem.match_records(store, "q", limit=client._MAX_MATCH_LIMIT + 1)
            mem = Memory.__new__(Memory)
            mem.url = "http://127.0.0.1:1"
            mem._proc = None
            mem._stderr = None
            mem._auth_token = None
            with self.assertRaises(EngineError):
                mem.store("hello", retries=client._MAX_STORE_RETRIES + 1)

    # AUGMEM-PY-W3-04: _run_json_cli non-bool ok field & _cli_env NUL/surrogate/non-str rejection.
    def test_w3_04_run_json_cli_ok_strict_bool_and_cli_env_validation(self) -> None:
        for bad_ok in ("false", "true", 0, 1, [], {}):
            payload = f'{{"ok": {bad_ok!r}}}'.replace("'", '"')
            with mock.patch.object(client, "_run", return_value=payload):
                with self.assertRaises(EngineError, msg=f"ok accepted: {bad_ok!r}"):
                    client._run_json_cli("augmem", ["record", "list"], {})
        for bad_env in (
            {"BAD\x00KEY": "v"},
            {"OK_KEY": "v\x00bad"},
            {"OK_KEY": "v\ud800bad"},
            {"OK_KEY": 123},
        ):
            with self.assertRaises(EngineError, msg=f"env accepted: {bad_env!r}"):
                client._cli_env(bad_env)  # type: ignore[arg-type]

    # AUGMEM-PY-W3-05: Nested NaN/Infinity/surrogates in TypedRecord feedback/score & negative Receipt/Record id.
    def test_w3_05_nested_nonfinite_and_negative_ids_rejected(self) -> None:
        base = {
            "id": 1, "kind": "rule", "slug": "s", "title": "t",
            "scope": "global", "body": "b", "triggers": [], "created_at": 0,
        }
        for bad_score in (
            {"bm25": float("nan")},
            {"nested": [float("inf")]},
            {"nested": {"neg": float("-inf")}},
            {"bad_s": "x\ud800"},
        ):
            with self.assertRaises(EngineError, msg=f"score accepted: {bad_score!r}"):
                TypedRecord.from_dict({**base, "score": bad_score})
            with self.assertRaises(EngineError, msg=f"feedback accepted: {bad_score!r}"):
                TypedRecord.from_dict({**base, "feedback": bad_score})
        with self.assertRaises(EngineError):
            Receipt.from_payload({"id": -1, "saved": True})
        with self.assertRaises(EngineError):
            Record.from_payload({"id": -1, "content": "hi"})

    # AUGMEM-PY-W3-06: Memory.__init__ validates store, extra_env, and models_dir before spawn.
    def test_w3_06_memory_init_and_default_env_pre_spawn_validation(self) -> None:
        with self.assertRaises(EngineError):
            client.default_engine_env(models_dir="/models\x00bad")
        with self.assertRaises(EngineError):
            client.default_engine_env(models_dir="/models\ud800bad")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sym_store = root / "sym_store"
            sym_store.symlink_to(root / "missing")
            with self.assertRaises(EngineError):
                Memory(store=str(sym_store), binary="/bin/true", startup_timeout=1.0)
            with self.assertRaises(EngineError):
                Memory(
                    store=str(root / "ok_store"),
                    binary="/bin/true",
                    extra_env={"BAD": "v\x00z"},
                    startup_timeout=1.0,
                )

    # AUGMEM-PY-W3-07: startup/request timeout upper bound prevents deadline=inf & URL double-slash.
    def test_w3_07_timeout_overflow_cap_and_url_double_slash(self) -> None:
        with self.assertRaises(ValueError):
            client._validate_startup_timeout(1e308)
        with self.assertRaises(EngineError):
            client._validate_request_timeout(1e308)
        with self.assertRaises(EngineError):
            client._validate_engine_url("http://127.0.0.1:7500//evil")

    # Deterministic prop-fuzz suite: +25,000 checks (cumulative W1+W2+W3 = 61,000).
    def test_w3_propfuzz_25000_checks(self) -> None:
        rng = random.Random(0xA9E3_0003)
        checks = 0

        # 1. HTTP method validator (5,000 checks)
        good_methods = ("GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS")
        bad_suffixes = ["\r", "\n", "\r\nX: 1", " ", "\x00", "\t", "a", "/", "\ud800"]
        for i in range(5000):
            if i % 2 == 0:
                m = rng.choice(good_methods)
                self.assertEqual(client._validate_http_method(m), m)
            else:
                bm = rng.choice(good_methods) + rng.choice(bad_suffixes)
                with self.assertRaises(EngineError):
                    client._validate_http_method(bm)
            checks += 1

        # 2. Bounded search k & positive int & retries (5,000 checks)
        for i in range(5000):
            if i % 3 == 0:
                k = rng.randint(1, client._MAX_SEARCH_K)
                self.assertEqual(client._validate_search_k(k), k)
            elif i % 3 == 1:
                bk = rng.choice([0, -1, client._MAX_SEARCH_K + 1, 10**12, True, False, 1.5])
                with self.assertRaises(EngineError):
                    client._validate_search_k(bk)
            else:
                bp = rng.choice([0, -5, client._MAX_POSITIVE_INT + 1, 10**30, True, "1"])
                with self.assertRaises(EngineError):
                    client._validate_positive_int("id", bp)
            checks += 1

        # 3. Recursive JSON-value finite/surrogate check (5,000 checks)
        for i in range(5000):
            if i % 2 == 0:
                obj = {"a": rng.uniform(-100.0, 100.0), "b": [rng.randint(-50, 50), f"ok{i}"]}
                client._validate_json_finite(obj, "pf")
            else:
                bad_v = rng.choice([float("nan"), float("inf"), float("-inf"), "x\ud800", "y\udfff"])
                nested = {"lvl1": [{"lvl2": bad_v}]}
                with self.assertRaises(EngineError):
                    client._validate_json_finite(nested, "pf")
            checks += 1

        # 4. Token size cap & timeout finite upper bound (5,000 checks)
        for i in range(5000):
            if i % 2 == 0:
                tlen = rng.randint(1, 128)
                tok = "t" * tlen
                self.assertEqual(client._validate_token_str(tok + "\r\n", "pf"), tok)
            else:
                bad_t = rng.choice([1e308, -1.0, 0.0, client._MAX_TIMEOUT_S + 1.0, float("nan"), float("inf"), True])
                with self.assertRaises(EngineError):
                    client._validate_request_timeout(bad_t)
            checks += 1

        # 5. URL double-slash, dot-seg, and loopback validation (5,000 checks)
        for i in range(5000):
            if i % 2 == 0:
                port = rng.randint(1, 65535)
                u = f"http://127.0.0.1:{port}/"
                self.assertEqual(client._validate_engine_url(u), f"http://127.0.0.1:{port}")
            else:
                bad_u = rng.choice([
                    "http://127.0.0.1:7500//x",
                    "http://127.0.0.1:7500/a/./b",
                    "http://127.0.0.1:7500/a/../b",
                    "http://[::ffff:" + ".".join(["169", "254", "169", "254"]) + "]:7500",
                    "http://127.0.0.1:7500?q=1",
                    "http://127.0.0.1:7500#f",
                ])
                with self.assertRaises(EngineError):
                    client._validate_engine_url(bad_u)
            checks += 1

        self.assertGreaterEqual(checks, 25000)
        print(f"AUGMEM_PY_HARDENING_W3_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()

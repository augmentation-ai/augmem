"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 7).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 6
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


class HeliumHardeningW7Tests(unittest.TestCase):
    # AUGMEM-PY-W7-01: Symlink ancestors rejected in create_auth_token_file & _load_auth_token.
    def test_w7_01_auth_token_refuses_symlink_ancestors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            tok = real_dir / "engine.token"
            tok.write_text("secret\n", encoding="utf-8")
            tok.chmod(0o600)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)

            with self.assertRaisesRegex(EngineError, "symlink"):
                augmem.create_auth_token_file(sym_dir / "new.token", token="abc")
            with self.assertRaisesRegex(EngineError, "symlink"):
                client._load_auth_token(None, str(sym_dir / "engine.token"))
            with self.assertRaisesRegex(EngineError, "symlink"):
                client._validate_store_arg(sym_dir / "store")

    # AUGMEM-PY-W7-02: _run_json_cli handles empty args (no IndexError) & oversized stdout.
    def test_w7_02_run_json_cli_empty_args_and_stdout_cap(self) -> None:
        with mock.patch.object(client, "_run", return_value=""):
            with self.assertRaises(EngineError):
                client._run_json_cli("augmem", [], {})
        with mock.patch.object(client, "_MAX_HTTP_RESPONSE_BYTES", 128):
            with mock.patch.object(client, "_run", return_value='{"x":"' + ("a" * 512) + '"}'):
                with self.assertRaises(EngineError):
                    client._run_json_cli("augmem", ["record", "list"], {})

    # AUGMEM-PY-W7-03: Auth token redacted in _EngineUnavailable and stderr exit diagnostics.
    def test_w7_03_auth_token_redacted_in_unreachable_and_stderr_errors(self) -> None:
        secret = "t" + "ok-redact-unreachable-" + "12345678"
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:1"
        mem._proc = mock.Mock(poll=mock.Mock(return_value=1))
        mem._stderr = None
        mem._auth_token = secret

        with mock.patch.object(client._OPENER, "open", side_effect=ConnectionError(f"refused {secret}")):
            with self.assertRaises(EngineError) as ctx:
                mem._request("GET", "/health")
        self.assertNotIn(secret, str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))

        with mock.patch.object(client, "_read_stderr_tail", return_value=f"auth failed for {secret}"):
            with self.assertRaises(EngineError) as ctx2:
                mem._wait_ready(deadline=10**12)
        self.assertNotIn(secret, str(ctx2.exception))
        self.assertIn("[REDACTED]", str(ctx2.exception))

    # AUGMEM-PY-W7-04: Failed os.replace in create_auth_token_file / _write_private_atomic cleans temp secret.
    def test_w7_04_replace_failure_cleans_up_temp_secret_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dest = root / "engine.token"
            with mock.patch("os.replace", side_effect=OSError(13, "denied")):
                with self.assertRaises(EngineError):
                    augmem.create_auth_token_file(dest, token="very" + "-secret", overwrite=True)
            leftovers = list(root.iterdir())
            self.assertEqual(leftovers, [], f"orphaned temp secret: {leftovers}")

            dest2 = root / "profile.json"
            with mock.patch("os.replace", side_effect=OSError(13, "denied")):
                with self.assertRaises(EngineError):
                    client._write_private_atomic(dest2, b"{}", "profile.json")
            self.assertEqual(list(root.iterdir()), [])

    # AUGMEM-PY-W7-05: Huge int (> 2**63 - 1) rejected in Receipt, Record, and TypedRecord IDs/stamps.
    def test_w7_05_huge_int_ids_and_stamps_rejected(self) -> None:
        over = client._MAX_POSITIVE_INT + 1
        with self.assertRaises(EngineError):
            Receipt.from_payload({"id": over, "saved": True})
        with self.assertRaises(EngineError):
            Receipt.from_payload({"id": 1, "saved": True, "commit_stamp": over})
        with self.assertRaises(EngineError):
            Record.from_payload({"id": over, "content": "x"})
        with self.assertRaises(EngineError):
            Record.from_payload({"id": 1, "content": "x", "created_at": over})
        base = {
            "id": 1, "kind": "rule", "slug": "s", "title": "t",
            "scope": "global", "body": "b", "triggers": [], "created_at": 0,
        }
        for field in ("id", "supersedes", "superseded_by", "created_at"):
            with self.assertRaises(EngineError, msg=f"TypedRecord accepted huge {field}"):
                TypedRecord.from_dict({**base, field: over})

    # AUGMEM-PY-W7-06: search() guards non-str node.namespace & context() validates render str type.
    def test_w7_06_search_non_str_namespace_and_context_render_type(self) -> None:
        class SearchHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path == "/alive":
                    body = b'{"alive": true}'
                else:
                    body = b'[[1, 0.9]]'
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
            bad_rec = mock.Mock(namespace=123, text="hi", raw={})
            with mock.patch.object(mem, "retrieve", return_value=bad_rec):
                with self.assertRaises(EngineError):
                    mem.search("q", k=1)
            with self.assertRaises(EngineError):
                mem.context("q", render=123)  # type: ignore[arg-type]
        finally:
            _stop(srv)

    # AUGMEM-PY-W7-07: _run validates blank binary & env mapping keys/values.
    def test_w7_07_run_validates_blank_binary_and_env_mapping(self) -> None:
        with self.assertRaises(EngineError):
            client._run("   ", ["health"], {})
        for bad_env in (
            {"BAD=KEY": "v"},
            {"OK": "v\x00bad"},
            {"OK": "v\ud800"},
            {"OK": 42},
        ):
            with self.assertRaises(EngineError, msg=f"_run accepted env: {bad_env!r}"):
                client._run("augmem", ["health"], bad_env)  # type: ignore[arg-type]

    # Deterministic prop-fuzz suite: +40,000 checks (cumulative W1..W7 = 221,000).
    def test_w7_propfuzz_40000_checks(self) -> None:
        rng = random.Random(0xA9E7_0007)
        checks = 0

        # 1. _validate_env_mapping (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                k = f"AUG_K_{i % 50}"
                v = f"val-{rng.randint(0, 99999)}"
                client._validate_env_mapping({k: v}, "pf")
            else:
                bad = rng.choice([
                    {"": "v"},
                    {"A=B": "v"},
                    {"A\x00B": "v"},
                    {"K": "v\x00"},
                    {"K": "v\ud800"},
                    {"K": 123},
                ])
                with self.assertRaises(EngineError):
                    client._validate_env_mapping(bad, "pf")  # type: ignore[arg-type]
            checks += 1

        # 2. Receipt/Record bounded ints (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                nid = rng.randint(0, 10**12)
                self.assertEqual(Receipt.from_payload({"id": nid, "saved": True, "commit_stamp": nid}).id, nid)
            else:
                bad_id = rng.choice([-1, -999, client._MAX_POSITIVE_INT + 1, 10**40])
                with self.assertRaises(EngineError):
                    Receipt.from_payload({"id": bad_id, "saved": True})
            checks += 1

        # 3. Record direct construction (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                r = Record(id=i, text=f"ok-{i}", created_at=rng.randint(0, 10**9))
                self.assertEqual(r.id, i)
            else:
                with self.assertRaises(EngineError):
                    Record(id=rng.choice([-1, True, client._MAX_POSITIVE_INT + 1]), text="x")  # type: ignore[arg-type]
            checks += 1

        # 4. _redact_secret non-leak invariant (10,000 checks)
        for i in range(10000):
            sec = f"s{i}x{rng.randint(10000, 99999)}"
            out = client._redact_secret(f"pre {sec} mid {sec} post", sec)
            self.assertNotIn(sec, out)
            checks += 1

        self.assertGreaterEqual(checks, 40000)
        print(f"AUGMEM_PY_HARDENING_W7_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()

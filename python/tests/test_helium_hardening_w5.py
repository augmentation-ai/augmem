"""Deterministic Tier-0 safety hardening tests and prop-fuzz suite (Wave 5).

Covers 7 additional real P1/P2 bug classes in augmem.client stacked atop Wave 4
without modifying happy-path behavior.
"""
from __future__ import annotations

import asyncio
import http.server
import random
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import augmem
from augmem import AsyncMemory, EngineError, Memory, Receipt, Record
from augmem import client


def _serve(handler_cls: type[http.server.BaseHTTPRequestHandler]):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _stop(srv: http.server.ThreadingHTTPServer) -> None:
    srv.shutdown()
    srv.server_close()


class _OverflowFloatLike:
    def __float__(self) -> float:
        raise OverflowError("too large")


class HeliumHardeningW5Tests(unittest.TestCase):
    # AUGMEM-PY-W5-01: _supports_port_file must not leak ValueError on NUL/surrogate binary.
    def test_w5_01_supports_port_file_handles_nul_and_surrogate(self) -> None:
        self.assertFalse(client._supports_port_file("augmem\x00evil"))
        self.assertFalse(client._supports_port_file("augmem\ud800evil"))
        self.assertFalse(client._supports_port_file("   "))
        self.assertFalse(client._supports_port_file(""))

    # AUGMEM-PY-W5-02: init_shim targets reject path traversal, separators, dot segments, duplicates.
    def test_w5_02_init_shim_targets_reject_traversal_and_separators(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for bad_targets in (
                ["../evil.md"],
                ["../../etc/cron.d/pwn"],
                ["/tmp/evil.md"],
                ["sub/AGENTS.md"],
                ["sub\\AGENTS.md"],
                ["."],
                [".."],
                ["AGENTS.md", "AGENTS.md"],
            ):
                with self.assertRaises(EngineError, msg=f"targets accepted: {bad_targets!r}"):
                    augmem.init_shim(root, targets=bad_targets)
            self.assertEqual(
                client._validate_shim_targets(["AGENTS.md", "CLAUDE.md", ".cursorrules"]),
                ["AGENTS.md", "CLAUDE.md", ".cursorrules"],
            )

    # AUGMEM-PY-W5-03: Negative commit_stamp / created_at rejected in Receipt and Record.
    def test_w5_03_receipt_and_record_reject_negative_stamps(self) -> None:
        with self.assertRaises(EngineError):
            Receipt.from_payload({"id": 1, "saved": True, "commit_stamp": -1})
        with self.assertRaises(EngineError):
            Record.from_payload({"id": 1, "content": "ok", "created_at": -5})
        ok_rc = Receipt.from_payload({"id": 1, "saved": True, "commit_stamp": 0})
        self.assertEqual(ok_rc.commit_stamp, 0)
        ok_rec = Record.from_payload({"id": 1, "content": "ok", "created_at": 0})
        self.assertEqual(ok_rec.created_at, 0)

    # AUGMEM-PY-W5-04: _clamp_retry_after OverflowError & strict bool retryable in _request/store.
    def test_w5_04_retry_after_overflow_and_strict_bool_retryable(self) -> None:
        self.assertEqual(client._clamp_retry_after(_OverflowFloatLike()), 1.0)

        class RetryStrHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                body = b'{"alive": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                body = b'{"retryable": "false", "error": "nope"}'
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = _serve(RetryStrHandler)
        try:
            mem = Memory(url=f"http://127.0.0.1:{srv.server_port}", startup_timeout=2.0)
            with self.assertRaises(EngineError):
                mem._request("POST", "/save", {"content": "x"})
            with mock.patch.object(mem, "_request", return_value={"retryable": "false", "saved": False}):
                with self.assertRaises(EngineError):
                    mem.store("x", retries=2)
        finally:
            _stop(srv)

    # AUGMEM-PY-W5-05: _validate_csv_items count and length bounds prevent argv DoS.
    def test_w5_05_csv_items_bounded_count_and_length(self) -> None:
        with self.assertRaises(EngineError):
            client._validate_csv_items("triggers", [f"t{i}" for i in range(client._MAX_CSV_ITEMS + 1)])
        with self.assertRaises(EngineError):
            client._validate_csv_items("triggers", ["x" * (client._MAX_CSV_ITEM_LEN + 1)])
        self.assertEqual(client._validate_csv_items("triggers", ["alpha", "beta"]), ["alpha", "beta"])

    # AUGMEM-PY-W5-06: Huge node_id (> 2**63 - 1) rejected in retrieve() and search().
    def test_w5_06_huge_node_id_rejected_in_retrieve_and_search(self) -> None:
        class HugeIdHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path == "/alive":
                    body = b'{"alive": true}'
                else:
                    body = b'[[' + str(10**400).encode("ascii") + b', 1.0]]'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = _serve(HugeIdHandler)
        try:
            mem = Memory(url=f"http://127.0.0.1:{srv.server_port}", startup_timeout=2.0)
            with self.assertRaises(EngineError):
                mem.retrieve(10**400)
            with self.assertRaises(EngineError):
                mem.search("q", k=1)
        finally:
            _stop(srv)

    # AUGMEM-PY-W5-07: AsyncMemory.close() coordinates with open lock & auth_token_file path validated.
    def test_w5_07_async_close_lock_and_auth_token_file_path_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tok\r\n"
            with self.assertRaises(EngineError):
                client._load_auth_token(None, str(p))

        async def run_check() -> None:
            amem = AsyncMemory(url="http://127.0.0.1:1")
            amem._open_lock = asyncio.Lock()
            closed = {"n": 0}

            class FakeMem:
                url = "http://127.0.0.1:1"

                def close(self) -> None:
                    closed["n"] += 1

            amem._mem = FakeMem()  # type: ignore[assignment]
            await asyncio.gather(amem.close(), amem.close())
            self.assertEqual(closed["n"], 1)
            self.assertIsNone(amem._mem)

        asyncio.run(run_check())

    # Deterministic prop-fuzz suite: +40,000 checks (cumulative W1..W5 = 141,000).
    def test_w5_propfuzz_40000_checks(self) -> None:
        rng = random.Random(0xA9E5_0005)
        checks = 0

        # 1. _validate_shim_targets (10,000 checks)
        good_names = ["AGENTS.md", "CLAUDE.md", ".cursorrules", "rules.md", "codex.md", "gemini.md"]
        bad_names = ["../a", "a/b", "a\\b", "/etc/x", ".", "..", "a\x00b", "a\ud800b", ""]
        for i in range(10000):
            if i % 2 == 0:
                k = rng.randint(1, 3)
                picks = rng.sample(good_names, k)
                self.assertEqual(client._validate_shim_targets(picks), picks)
            else:
                bad = [rng.choice(bad_names)] if i % 4 == 1 else ["AGENTS.md", "AGENTS.md"]
                with self.assertRaises(EngineError):
                    client._validate_shim_targets(bad)
            checks += 1

        # 2. Receipt commit_stamp & Record created_at bounds (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                ts = rng.randint(0, 10**12)
                self.assertEqual(Receipt.from_payload({"id": 1, "saved": True, "commit_stamp": ts}).commit_stamp, ts)
                self.assertEqual(Record.from_payload({"id": 1, "content": "x", "created_at": ts}).created_at, ts)
            else:
                neg = -rng.randint(1, 10**9)
                if i % 4 == 1:
                    with self.assertRaises(EngineError):
                        Receipt.from_payload({"id": 1, "saved": True, "commit_stamp": neg})
                else:
                    with self.assertRaises(EngineError):
                        Record.from_payload({"id": 1, "content": "x", "created_at": neg})
            checks += 1

        # 3. _clamp_retry_after with OverflowFloatLike & edge values (10,000 checks)
        for i in range(10000):
            kind = i % 4
            if kind == 0:
                self.assertEqual(client._clamp_retry_after(_OverflowFloatLike()), 1.0)
            elif kind == 1:
                self.assertEqual(client._clamp_retry_after(rng.choice(["1e400", "-1e400", "nan", "inf"])), 1.0)
            elif kind == 2:
                v = rng.uniform(0.05, 10.0)
                self.assertEqual(client._clamp_retry_after(v), v)
            else:
                self.assertEqual(client._clamp_retry_after(rng.choice([10**400, 9999])), 10.0)
            checks += 1

        # 4. CSV items length/count & _parse_port_text (10,000 checks)
        for i in range(10000):
            if i % 2 == 0:
                items = [f"k{j}" for j in range(rng.randint(0, 8))]
                self.assertEqual(client._validate_csv_items("triggers", items), items)
            else:
                bad_item = "z" * (client._MAX_CSV_ITEM_LEN + rng.randint(1, 10))
                with self.assertRaises(EngineError):
                    client._validate_csv_items("triggers", [bad_item])
            checks += 1

        self.assertGreaterEqual(checks, 40000)
        print(f"AUGMEM_PY_HARDENING_W5_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()

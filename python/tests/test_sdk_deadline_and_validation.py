"""Regression tests for single monotonic startup_timeout deadline & strict k<=0 validation."""
from __future__ import annotations

import http.server
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from augmem import EngineError, Memory


class _AliveOnlyHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/alive":
            body = json.dumps({"alive": True}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, fmt: str, *args) -> None:
        return


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.exists():
        try:
            fields = stat_path.read_text(encoding="utf-8").split()
            if len(fields) >= 3 and fields[2] == "Z":
                return False
        except OSError:
            pass
    return True


class TestStartupDeadlineAndSearchValidation(unittest.TestCase):
    def test_startup_timeout_non_positive_raises_value_error(self) -> None:
        for bad in (0, 0.0, -1, -0.5, False, True, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                Memory(url="http://127.0.0.1:9", startup_timeout=bad)  # type: ignore[arg-type]

    def test_search_and_context_reject_k_le_zero(self) -> None:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AliveOnlyHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            port = srv.server_address[1]
            with Memory(url=f"http://127.0.0.1:{port}", startup_timeout=5.0) as mem:
                for bad_k in (0, -1, -42, False, True):
                    with self.assertRaises(EngineError):
                        mem.search("hello", k=bad_k)  # type: ignore[arg-type]
                    with self.assertRaises(EngineError):
                        mem.context("hello", k=bad_k)  # type: ignore[arg-type]
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=2)

    def test_single_deadline_bounds_slow_setup_plus_readiness_with_zero_orphan_leak(self) -> None:
        base_tmp = Path.home() / "work" if (Path.home() / "work").is_dir() else Path.home()
        with tempfile.TemporaryDirectory(dir=str(base_tmp)) as td:
            td_path = Path(td)
            pid_log = td_path / "child_pids.txt"
            fake_bin = td_path / "fake-augmem"
            script_lines = [
                f"#!{sys.executable}",
                "import os, sys, time",
                f"pid_log = {str(pid_log)!r}",
                'cmd = sys.argv[1] if len(sys.argv) > 1 else ""',
                'with open(pid_log, "a", encoding="utf-8") as fh:',
                '    fh.write(f"{os.getpid()} {cmd}\\n")',
                '    fh.flush()',
                'if cmd == "--version":',
                '    print("augmem 0.5.2")',
                '    sys.exit(0)',
                'if cmd == "nomic-profile":',
                '    out = sys.argv[sys.argv.index("--out") + 1]',
                "    time.sleep(0.35)",
                '    with open(out, "w", encoding="utf-8") as f:',
                '        f.write(\'{"ok": true}\\n\')',
                '    print("a" * 64)',
                "    sys.exit(0)",
                'if cmd == "ingest":',
                '    store = sys.argv[sys.argv.index("--store") + 1]',
                "    time.sleep(0.35)",
                '    with open(store, "wb") as f:',
                '        f.write(b"seed")',
                "    sys.exit(0)",
                'if cmd == "encode":',
                "    time.sleep(0.35)",
                "    sys.exit(0)",
                'if cmd == "start":',
                "    time.sleep(30.0)",
                "    sys.exit(0)",
                "sys.exit(0)",
            ]
            fake_bin.write_text("\n".join(script_lines) + "\n", encoding="utf-8")
            fake_bin.chmod(stat.S_IRWXU)

            # Case 1: Total budget 0.6s is exhausted during slow setup steps (0.35 + 0.35 > 0.6)
            store_path = td_path / "test.dbf"
            t0 = time.monotonic()
            with self.assertRaises(EngineError) as ctx1:
                Memory(store=str(store_path), binary=str(fake_bin), startup_timeout=0.6)
            elapsed1 = time.monotonic() - t0
            self.assertIn("timed out", str(ctx1.exception).lower())
            self.assertLess(elapsed1, 2.5, f"setup timeout exceeded combined budget: {elapsed1:.2f}s")

            # Case 2: Total budget 1.4s covers setup (~1.05s) and bounds start readiness (~0.35s)
            store_path2 = td_path / "test2.dbf"
            t1 = time.monotonic()
            with self.assertRaises(EngineError) as ctx2:
                Memory(store=str(store_path2), binary=str(fake_bin), startup_timeout=1.4)
            elapsed2 = time.monotonic() - t1
            self.assertTrue(
                "timed out" in str(ctx2.exception).lower() or "ready in time" in str(ctx2.exception).lower(),
                str(ctx2.exception),
            )
            self.assertLess(elapsed2, 3.5, f"combined setup+readiness exceeded budget: {elapsed2:.2f}s")

            # Verify zero orphan/zombie child processes remain from either run
            time.sleep(0.15)
            lines = [ln.strip() for ln in pid_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertGreaterEqual(len(lines), 4, f"expected spawned helpers+start, saw: {lines}")
            for ln in lines:
                pid = int(ln.split()[0])
                self.assertFalse(_pid_alive(pid), f"leaked orphan child process: {ln}")


if __name__ == "__main__":
    unittest.main()

import importlib.util
import io
import os
from pathlib import Path
import random
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import urllib.error

import augmem.client as client
from augmem import EngineError, Memory

_SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"


def _load_script_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HeliumHardeningW33Tests(unittest.TestCase):
    # AUGMEM-PY-W33-01: Simultaneous auth_token and auth_token_file (or AUGMEM_AUTH_TOKEN_FILE extra_env) rejected.
    def test_w33_01_rejects_conflicting_auth_token_and_auth_token_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tok_file = Path(td) / "auth.token"
            tok_file.write_text("file-secret-0123456789\n", encoding="utf-8")
            os.chmod(tok_file, 0o600)

            with self.assertRaises(EngineError):
                client._load_auth_token("inline-secret-012345", str(tok_file))

            with self.assertRaises(EngineError):
                Memory(
                    url="http://127.0.0.1:7500",
                    auth_token="inline" + "-secret-" + "012345",
                    auth_token_file=str(tok_file),
                )

            with self.assertRaises(EngineError):
                Memory(
                    store=str(Path(td) / "store"),
                    binary="/bin/true",
                    auth_token="inline" + "-secret-" + "012345",
                    extra_env={"AUGMEM_AUTH_TOKEN_FILE": str(tok_file)},
                )

    # AUGMEM-PY-W33-02: Memory._request enforces Content-Length exact byte match on non-HEAD 2xx and HTTPError bodies.
    def test_w33_02_request_enforces_content_length_body_match(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None

        class _TruncResp:
            headers = {"Content-Length": "40"}
            _buf = io.BytesIO(b'{"id": 1}')

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        with mock.patch.object(client._OPENER, "open", return_value=_TruncResp()):
            with self.assertRaises(EngineError):
                mem._request("GET", "/health")

        err = urllib.error.HTTPError(
            "http://127.0.0.1:7500/save",
            503,
            "Unavailable",
            {"Content-Length": "50"},
            io.BytesIO(b'{"retryable": true}'),
        )
        with mock.patch.object(client._OPENER, "open", side_effect=err):
            with self.assertRaises(EngineError):
                mem._request("POST", "/save", {"content": "x"})

    # AUGMEM-PY-W33-03: _validate_store_arg rejects filesystem root '/' and trailing dot segment paths.
    def test_w33_03_validate_store_arg_rejects_root_and_trailing_dot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for bad_store in ("/", "///", f"{td}/.", f"{td}/sub/.", Path("/")):
                with self.assertRaises(EngineError, msg=f"accepted bad store {bad_store!r}"):
                    client._validate_store_arg(bad_store)

    # AUGMEM-PY-W33-04: Memory.store rejects untrimmed whitespace, leading '/', and whitespace-only segments in namespace.
    def test_w33_04_store_rejects_untrimmed_or_leading_slash_namespace(self) -> None:
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None
        mem._request = lambda method, path, body=None, timeout=120.0: {"id": 1, "saved": True, "namespace": body["namespace"]}

        for bad_ns in (" default", "default ", "/default", "/team/alpha", "team/ /alpha", "team/alpha/ "):
            with self.assertRaises(EngineError, msg=f"Memory.store accepted namespace {bad_ns!r}"):
                mem.store("hello", namespace=bad_ns)

    # AUGMEM-PY-W33-05: _find_binary validates AUGMEM_BIN with _validate_binary_arg (rejects leading '-' or untrimmed whitespace).
    def test_w33_05_find_binary_validates_augmem_bin_strictly(self) -> None:
        for bad_env in (" /usr/bin/augmem", "/usr/bin/augmem ", "-evil", " --help"):
            with mock.patch.dict(os.environ, {"AUGMEM_BIN": bad_env}):
                with self.assertRaises(EngineError, msg=f"_find_binary accepted AUGMEM_BIN={bad_env!r}"):
                    client._find_binary()

    # AUGMEM-PY-W33-06: build-platform-wheel._parse_version_tuple rejects zero major and leading-zero components.
    def test_w33_06_wheel_parse_version_tuple_rejects_zero_major_and_leading_zeros(self) -> None:
        bpw = _load_script_module("bpw_w33", "build-platform-wheel.py")
        for bad_ver in ("0.1", "0.36", "02.36", "2.036", "2.36.01"):
            with self.assertRaises(SystemExit, msg=f"_parse_version_tuple accepted {bad_ver!r}"):
                bpw._parse_version_tuple(bad_ver)

    # AUGMEM-PY-W33-07: test-python-release-metadata._read_sdist_safe enforces '.tar.gz' suffix and 'r:gz' gzip compression.
    def test_w33_07_read_sdist_safe_requires_tar_gz_and_gzip_stream(self) -> None:
        tprm = _load_script_module("tprm_w33", "test-python-release-metadata.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            plain_tar = td_p / "augmem-0.5.1.tar.gz"
            with tarfile.open(plain_tar, "w") as tf:
                info = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
                data = b"Metadata-Version: 2.1\nName: augmem\nVersion: 0.5.1\n"
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            with self.assertRaises(SystemExit):
                tprm._read_sdist_safe(plain_tar)

            wrong_suffix = td_p / "augmem-0.5.1.tgz"
            with tarfile.open(wrong_suffix, "w:gz") as tf:
                info = tarfile.TarInfo("augmem-0.5.1/PKG-INFO")
                data = b"Metadata-Version: 2.1\nName: augmem\nVersion: 0.5.1\n"
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            with self.assertRaises(SystemExit):
                tprm._read_sdist_safe(wrong_suffix)

    # AUGMEM-PY-W33-08: smoke-release-bin McpSession rejects upper symlink ancestors and closes pipes on EOF/oversized line.
    def test_w33_08_smoke_mcp_session_symlink_ancestors_and_pipe_close(self) -> None:
        srb = _load_script_module("srb_w33", "smoke-release-bin.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            fake_bin = td_p / "augmem"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_bin, 0o755)
            real_dir = td_p / "real"
            real_dir.mkdir()
            (real_dir / "existing").mkdir()
            sym_dir = td_p / "sym"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(AssertionError):
                srb.McpSession(fake_bin, sym_dir / "existing" / "store", {"PATH": "/bin"})

        sess = srb.McpSession.__new__(srb.McpSession)
        closed = {"pipes": 0}

        class _FakeStream:
            def __init__(self, line: str) -> None:
                self._line = line
                self.closed = False

            def write(self, _s: str) -> int:
                return len(_s)

            def flush(self) -> None:
                return None

            def readline(self, _n: int = -1) -> str:
                return self._line

            def read(self, _n: int = -1) -> str:
                return ""

            def close(self) -> None:
                if not self.closed:
                    self.closed = True
                    closed["pipes"] += 1

        for bad_line in ("", '{"jsonrpc":"2.0"', "x" * (srb._MAX_MCP_LINE_BYTES + 2)):
            closed["pipes"] = 0
            sess.next_id = 1
            sess.proc = mock.Mock(
                stdin=_FakeStream(""),
                stdout=_FakeStream(bad_line),
                stderr=_FakeStream(""),
            )
            with self.assertRaises(AssertionError):
                sess.call("initialize", {})
            self.assertEqual(closed["pipes"], 3)

    # AUGMEM-PY-W33-09: build-python-release rejects hardlinked sdist in _normalize_sdist and upper symlink ancestors in main.
    def test_w33_09_build_python_release_hardlink_and_upper_symlink_ancestors(self) -> None:
        bpr = _load_script_module("bpr_w33", "build-python-release.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src = td_p / "src"
            src.mkdir()
            arc = td_p / "pkg.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                info = tarfile.TarInfo("pkg/PKG-INFO")
                info.size = 2
                tf.addfile(info, io.BytesIO(b"ok"))
            arc_link = td_p / "pkg-hardlink.tar.gz"
            os.link(arc, arc_link)
            with self.assertRaises(SystemExit):
                bpr._normalize_sdist(arc, 1767225600)

            real_dir = td_p / "real_out"
            real_dir.mkdir()
            (real_dir / "existing").mkdir()
            sym_dir = td_p / "sym_out"
            sym_dir.symlink_to(real_dir)
            with mock.patch.object(sys, "argv", ["build-python-release.py", str(src), str(sym_dir / "existing" / "dist")]):
                with mock.patch.object(bpr.subprocess, "check_output", return_value="1767225600\n"):
                    with self.assertRaises(SystemExit):
                        bpr.main()

    # AUGMEM-PY-W33-10: check-glibc-floor rejects untrimmed binary paths, hardlinks, and same-size in-place overwrites.
    def test_w33_10_check_glibc_floor_path_trim_hardlink_and_mtime_check(self) -> None:
        cgf = _load_script_module("cgf_w33", "check-glibc-floor.py")
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            bin_p = td_p / "augmem"
            bin_p.write_bytes(b"\x7fELFdata")

            with self.assertRaises(ValueError):
                cgf.check(f" {bin_p} ", (2, 36))
            with self.assertRaises(ValueError):
                cgf.readelf(["-V"], f"{bin_p} ")

            link_p = td_p / "augmem_link"
            os.link(bin_p, link_p)
            with self.assertRaises(ValueError):
                cgf.check(str(bin_p), (2, 36))
            link_p.unlink()

            call_idx = {"n": 0}

            def _swap_same_size(_args, p):
                call_idx["n"] += 1
                if call_idx["n"] == 2:
                    os.utime(p, ns=(1767225600_000_000_123, 1767225600_000_000_123))
                    return "0 FUNC GLOBAL DEFAULT UND memcpy@GLIBC_2.14 (2)"
                return "Name: GLIBC_2.14"

            with mock.patch.object(cgf, "readelf", side_effect=_swap_same_size):
                with self.assertRaises(ValueError):
                    cgf.check(str(bin_p), (2, 36))

    # Deterministic prop-fuzz suite: +180,000 checks (cumulative W1..W33 propfuzz = 2,691,000).
    def test_w33_propfuzz_180000_checks(self) -> None:
        rng = random.Random(0xA9E6_0033)
        bpw = _load_script_module("bpw_w33_pf", "build-platform-wheel.py")
        cgf = _load_script_module("cgf_w33_pf", "check-glibc-floor.py")
        checks = 0

        # 1. Auth credential conflict + store root/dot rejection (45,000 checks)
        with tempfile.TemporaryDirectory() as td:
            tok_f = Path(td) / "auth.tok"
            tok_f.write_text("pf-secret-token-012345\n", encoding="utf-8")
            os.chmod(tok_f, 0o600)
            for i in range(45000):
                if i % 2 == 0:
                    self.assertEqual(client._load_auth_token(f"tok-{i % 19}", None), f"tok-{i % 19}")
                    self.assertEqual(client._validate_store_arg(Path(td) / f"store-{i % 11}"), str(Path(td) / f"store-{i % 11}"))
                else:
                    if i % 4 == 1:
                        with self.assertRaises(EngineError):
                            client._load_auth_token(f"tok-{i}", str(tok_f))
                    else:
                        bad_st = rng.choice(["/", "///", f"{td}/.", f"{td}/sub/."])
                        with self.assertRaises(EngineError):
                            client._validate_store_arg(bad_st)
                checks += 1

        # 2. Memory.store namespace whitespace/leading-slash guard + Content-Length check (45,000 checks)
        mem = Memory.__new__(Memory)
        mem.url = "http://127.0.0.1:7500"
        mem._auth_token = None
        mem._request = lambda method, path, body=None, timeout=120.0: {"id": 1, "saved": True, "namespace": body["namespace"]}

        class _ExactResp:
            def __init__(self, body_b: bytes, decl_len: int) -> None:
                self.headers = {"Content-Length": str(decl_len)}
                self._buf = io.BytesIO(body_b)

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        mem_http = Memory.__new__(Memory)
        mem_http.url = "http://127.0.0.1:7500"
        mem_http._auth_token = None

        for i in range(45000):
            if i % 2 == 0:
                ns = f"org/p{i % 23}"
                self.assertEqual(mem.store(f"v-{i}", namespace=ns).namespace, ns)
                payload = b'{"alive":true}'
                with mock.patch.object(client._OPENER, "open", return_value=_ExactResp(payload, len(payload))):
                    self.assertEqual(mem_http._request("GET", "/alive")["alive"], True)
            else:
                if i % 4 == 1:
                    bad_ns = rng.choice([" default", "default ", "/default", "team/ /x", "/a/b"])
                    with self.assertRaises(EngineError):
                        mem.store("msg", namespace=bad_ns)
                else:
                    payload = b'{"alive":true}'
                    with mock.patch.object(client._OPENER, "open", return_value=_ExactResp(payload, len(payload) + 5)):
                        with self.assertRaises(EngineError):
                            mem_http._request("GET", "/alive")
            checks += 1

        # 3. _find_binary AUGMEM_BIN guard + build-platform-wheel._parse_version_tuple (45,000 checks)
        for i in range(45000):
            if i % 2 == 0:
                maj = 2 + (i % 4)
                minor = i % 45
                self.assertEqual(bpw._parse_version_tuple(f"{maj}.{minor}"), (maj, minor))
                with mock.patch.dict(os.environ, {"AUGMEM_BIN": f"/usr/local/bin/augmem-{i % 7}"}):
                    self.assertTrue(client._find_binary().endswith(f"augmem-{i % 7}"))
            else:
                if i % 4 == 1:
                    bad_v = rng.choice(["0.1", "0.36", "02.36", "2.036", "2.36.05"])
                    with self.assertRaises(SystemExit):
                        bpw._parse_version_tuple(bad_v)
                else:
                    bad_b = rng.choice([" /bin/augmem", "/bin/augmem ", "-flag", " --opt"])
                    with mock.patch.dict(os.environ, {"AUGMEM_BIN": bad_b}):
                        with self.assertRaises(EngineError):
                            client._find_binary()
            checks += 1

        # 4. check-glibc-floor._parse_floor / parse_versions + path validation prop-fuzz (45,000 checks)
        for i in range(45000):
            if i % 2 == 0:
                maj = 2 + (i % 5)
                minor = i % 40
                self.assertEqual(cgf._parse_floor(f"{maj}.{minor}"), (maj, minor))
                self.assertEqual(cgf.parse_versions(f"sym@GLIBC_{maj}.{minor} (2)"), [(maj, minor)])
            else:
                if i % 4 == 1:
                    bad_p = rng.choice([" /tmp/a", "/tmp/a ", "bad\x00p", ""])
                    with self.assertRaises(ValueError):
                        cgf.check(bad_p, (2, 36))
                else:
                    bad_v = rng.choice(["0.10", "02.36", "2.01", "2", "1.2.3.4.5.6.7"])
                    with self.assertRaises(ValueError):
                        cgf._parse_floor(bad_v)
            checks += 1

        self.assertGreaterEqual(checks, 180000)
        print(f"AUGMEM_PY_HARDENING_W33_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()

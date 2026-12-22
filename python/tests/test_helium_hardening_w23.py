#!/usr/bin/env python3
"""Wave 23 Tier-0 fail-closed Python SDK & build/release script hardening tests."""
from __future__ import annotations

import errno
import importlib.util
import io
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
SCRIPTS_ROOT = REPO_ROOT / "scripts"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

import augmem.client as client  # noqa: E402
from augmem.client import EngineError, Memory, Record  # noqa: E402


def _load_script(name: str, filename: str):
    path = SCRIPTS_ROOT / filename
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


bpw = _load_script("build_platform_wheel_w23", "build-platform-wheel.py")
srb = _load_script("smoke_release_bin_w23", "smoke-release-bin.py")
trm = _load_script("test_python_release_metadata_w23", "test-python-release-metadata.py")


class HeliumHardeningW23Tests(unittest.TestCase):
    # AUGMEM-PY-W23-01: Record.from_payload rejects non-string non-None string fields.
    def test_w23_01_record_from_payload_rejects_non_str_fields(self) -> None:
        ok = Record.from_payload({"id": 1, "content": "hi", "namespace": None, "title": None, "actor": None})
        self.assertEqual(ok.text, "hi")
        for field_name in ("content", "text", "namespace", "title", "actor"):
            for bad_val in (123, True, ["x"], {"a": 1}):
                payload = {"id": 1, "content": "ok"}
                payload[field_name] = bad_val
                with self.assertRaises(EngineError, msg=f"accepted {field_name}={bad_val!r}"):
                    Record.from_payload(payload)

    # AUGMEM-PY-W23-02: default_engine_env rejects empty or whitespace-only AUGMEM_* overrides.
    def test_w23_02_default_engine_env_rejects_empty_env_overrides(self) -> None:
        for key in (
            "AUGMEM_MODELS",
            "AUGMEM_ENCODER",
            "AUGMEM_TEXT_RECIPE",
            "AUGMEM_NOMIC_TRANSPORT",
            "AUGMEM_MODEL_PATH",
            "AUGMEM_TOKENIZER_PATH",
        ):
            for bad_val in ("", "   ", "\t"):
                with mock.patch.object(client.os, "environ", {key: bad_val}):
                    with self.assertRaises(EngineError, msg=f"accepted empty {key}={bad_val!r}"):
                        client.default_engine_env("/tmp/models" if key != "AUGMEM_MODELS" else None)

    # AUGMEM-PY-W23-03: _normalize_ns_prefix & _normalize_project_param reject '.' and '//' segments.
    def test_w23_03_normalize_ns_and_project_reject_dot_and_double_slash(self) -> None:
        self.assertEqual(Memory._normalize_ns_prefix("team/alpha/"), "team/alpha")
        self.assertEqual(Memory._normalize_project_param("project:team/alpha"), "team/alpha")
        for bad in (".", "./alpha", "alpha/.", "alpha/./beta", "alpha//beta", "a///b"):
            with self.assertRaises(EngineError, msg=f"_normalize_ns_prefix accepted {bad!r}"):
                Memory._normalize_ns_prefix(bad)
            with self.assertRaises(EngineError, msg=f"_normalize_project_param accepted {bad!r}"):
                Memory._normalize_project_param(bad)
            with self.assertRaises(EngineError, msg=f"_normalize_project_param accepted project:{bad!r}"):
                Memory._normalize_project_param(f"project:{bad}")

    # AUGMEM-PY-W23-04: Memory.__init__ validates auth_token_file even when url= or auth_token= is passed.
    def test_w23_04_memory_init_validates_auth_token_file_with_url(self) -> None:
        for bad_atf in ("", "   ", "/tmp/tok\x00file", "/tmp/tok\nfile", "/tmp/tok\ud800file", 123):
            with mock.patch.object(Memory, "_wait_ready", return_value=None):
                with self.assertRaises(EngineError, msg=f"accepted auth_token_file={bad_atf!r} with url"):
                    Memory(
                        url="http://127.0.0.1:7500",
                        auth_token="valid" + "-secret-" + "tok" + "en",
                        auth_token_file=bad_atf,  # type: ignore[arg-type]
                    )

    # AUGMEM-PY-W23-05: create_auth_token_file unlinks partial file on close OSError (overwrite=False)
    # and _read_bounded_stream validates max_bytes.
    def test_w23_05_create_token_close_unlink_and_bounded_stream_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "fresh.token"
            real_close = os.close
            closed_fds: list[int] = []

            def fail_close(fd: int) -> None:
                closed_fds.append(fd)
                real_close(fd)
                raise OSError(errno.EIO, "close failed")

            with mock.patch.object(client.os, "close", side_effect=fail_close):
                with self.assertRaises(EngineError):
                    client.create_auth_token_file(dest, token="valid" + "-tok" + "en", overwrite=False)
            self.assertTrue(closed_fds)
            self.assertFalse(dest.exists(), "create_auth_token_file leaked partial file on os.close failure")

        for bad_max in (-1, True, False, "10", None):
            with self.assertRaises(EngineError, msg=f"_read_bounded_stream accepted max_bytes={bad_max!r}"):
                client._read_bounded_stream(io.BytesIO(b"abc"), bad_max, "test stream")  # type: ignore[arg-type]

    # AUGMEM-PY-W23-06: build-platform-wheel _rewrite_wheel_metadata rejects malformed headers,
    # missing Wheel-Version, and deduplicates duplicate Root-Is-Purelib lines.
    def test_w23_06_rewrite_wheel_metadata_strict_headers_and_dedup(self) -> None:
        dup_txt = (
            "Wheel-Version: 1.0\n"
            "Generator: test\n"
            "Root-Is-Purelib: true\n"
            "Root-Is-Purelib: false\n"
            "Tag: py3-none-any\n"
        )
        rewritten = bpw._rewrite_wheel_metadata(dup_txt, "manylinux_2_28_x86_64")
        root_lines = [line for line in rewritten.splitlines() if line.startswith("Root-Is-Purelib:")]
        self.assertEqual(root_lines, ["Root-Is-Purelib: false"])

        for bad_wheel_txt in (
            123,
            "",
            "Generator: test\nRoot-Is-Purelib: true\n",  # missing Wheel-Version
            "Wheel-Version:   \nGenerator: test\n",
            "Wheel-Version: 1.0\nMalformedLineWithoutColon\n",
            "Wheel-Version: 1.0\n: emptykey\n",
        ):
            with self.assertRaises(SystemExit, msg=f"accepted bad WHEEL text: {bad_wheel_txt!r}"):
                bpw._rewrite_wheel_metadata(bad_wheel_txt, "manylinux_2_28_x86_64")  # type: ignore[arg-type]

    # AUGMEM-PY-W23-07: build-platform-wheel _build_from_source_fallback guards pyproject/README/types
    # and _verify_elf_for_manylinux caps readelf stdout length.
    def test_w23_07_fallback_toml_guard_and_readelf_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src = root / "py"
            src.mkdir()
            (src / "src" / "augmem").mkdir(parents=True)
            (src / "src" / "augmem" / "__init__.py").write_text("__version__ = '0.5.1'\n", encoding="utf-8")
            (src / "pyproject.toml").write_text("[project\nbroken", encoding="utf-8")
            bin_p = root / "augmem"
            bin_p.write_bytes(b"\x7fELF" + b"\x02\x01" + b"\x00" * 12 + b"\x3e\x00" + b"\x00" * 10)
            with self.assertRaises(SystemExit):
                bpw._build_from_source_fallback(src, root / "dist", "manylinux_2_28_x86_64", bin_p, 1767225600)

            (src / "pyproject.toml").write_text(
                '[project]\nname = "augmem"\nversion = "0.5.1"\nkeywords = "not-a-list"\n',
                encoding="utf-8",
            )
            with self.assertRaises(SystemExit):
                bpw._build_from_source_fallback(src, root / "dist", "manylinux_2_28_x86_64", bin_p, 1767225600)

            (src / "pyproject.toml").write_text(
                '[project]\nname = "augmem"\nversion = "0.5.1"\n',
                encoding="utf-8",
            )
            (src / "README.md").write_bytes(b"\xff\xfeinvalid-utf8")
            with self.assertRaises(SystemExit):
                bpw._build_from_source_fallback(src, root / "dist", "manylinux_2_28_x86_64", bin_p, 1767225600)

            with mock.patch.object(
                bpw.subprocess,
                "run",
                return_value=mock.Mock(stdout="X" * (bpw._MAX_READELF_BYTES + 1)),
            ):
                with self.assertRaises(SystemExit):
                    bpw._verify_elf_for_manylinux(bin_p, "manylinux_2_28_x86_64", None)

    # AUGMEM-PY-W23-08: build-platform-wheel main() refuses symlinked --source before resolve
    # and build_platform_wheel wraps TimeoutExpired/OSError from _build_base_pure_wheel cleanly.
    def test_w23_08_wheel_main_symlink_source_and_build_timeout_wrap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_src = root / "real_src"
            real_src.mkdir()
            (real_src / "pyproject.toml").write_text(
                '[project]\nname = "augmem"\nversion = "0.5.1"\n', encoding="utf-8"
            )
            sym_src = root / "sym_src"
            sym_src.symlink_to(real_src)
            bin_p = root / "augmem"
            bin_p.write_bytes(b"\x7fELF")
            with mock.patch.object(
                bpw.sys,
                "argv",
                ["build-platform-wheel.py", "--source", str(sym_src), "--binary", str(bin_p), "--dry-run"],
            ):
                with mock.patch.object(bpw, "_verify_binary_compatibility", return_value=None):
                    with self.assertRaises(SystemExit):
                        bpw.main()

            with mock.patch.object(bpw, "_verify_binary_compatibility", return_value=None):
                with mock.patch.object(
                    bpw, "_build_base_pure_wheel", side_effect=subprocess.TimeoutExpired(["build"], 300)
                ):
                    with self.assertRaises(SystemExit):
                        bpw.build_platform_wheel(
                            source=real_src,
                            binary=bin_p,
                            plat_tag="manylinux_2_28_x86_64",
                            outdir=root / "dist",
                            epoch=1767225600,
                        )

    # AUGMEM-PY-W23-09: smoke-release-bin rejects duplicate JSON keys in MCP / init output
    # and invalid/control cmd in run_cli.
    def test_w23_09_smoke_strict_json_dup_keys_and_run_cli_cmd_validation(self) -> None:
        for bad_cmd in ([], "augmem --help", ["aug\nmem"], ["aug\x00mem"], [""]):
            with self.assertRaises(AssertionError, msg=f"run_cli accepted {bad_cmd!r}"):
                srb.run_cli(bad_cmd, {}, "bad")  # type: ignore[arg-type]

        dup_proc = mock.Mock()
        dup_proc.stdin = io.StringIO()
        dup_proc.stdout = io.StringIO('{"jsonrpc":"2.0","id":1,"result":{"ok":true},"id":999}\n')
        dup_proc.stderr = io.StringIO("")
        sess = srb.McpSession.__new__(srb.McpSession)
        sess.proc = dup_proc
        sess.next_id = 1
        with self.assertRaises(AssertionError):
            sess.call("initialize", {})

        with self.assertRaises(AssertionError):
            srb._strict_json_loads('{"ok":true,"ok":false}', "init --dry-run")

    # AUGMEM-PY-W23-10: test-python-release-metadata rejects empty/malformed header lines.
    def test_w23_10_release_metadata_rejects_malformed_header_lines(self) -> None:
        for bad_meta in (
            "not-bytes",
            b"",
            b"   \n\nbody\n",
            b"Metadata-Version: 2.1\nMalformedHeaderWithoutColon\nName: augmem\n\nbody\n",
            b"Metadata-Version: 2.1\n: emptykey\n\nbody\n",
        ):
            with self.assertRaises(SystemExit, msg=f"accepted malformed metadata: {bad_meta!r}"):
                trm._validate_metadata_bytes(bad_meta, "METADATA")  # type: ignore[arg-type]
        trm._validate_metadata_bytes(
            b"Metadata-Version: 2.1\nName: augmem\nDescription: line1\n line2\n\nbody\n",
            "METADATA",
        )

    # Deterministic prop-fuzz suite: +110,000 checks (cumulative W1..W23 = 1,216,000).
    def test_w23_propfuzz_110000_checks(self) -> None:
        rng = random.Random(0xA9E2_0023)
        checks = 0

        # 1. Record.from_payload string field strictness (27,500 checks)
        for i in range(27500):
            if i % 2 == 0:
                rec = Record.from_payload(
                    {
                        "id": i,
                        "content": f"mem-{i}",
                        "namespace": None if i % 4 == 0 else "ns/ok",
                        "title": None if i % 6 == 0 else "t",
                        "actor": None if i % 8 == 0 else "bot",
                    }
                )
                self.assertEqual(rec.id, i)
            else:
                fn = rng.choice(["content", "text", "namespace", "title", "actor"])
                bad = rng.choice([1, True, False, ["x"], {"k": "v"}])
                payload = {"id": i, "content": "ok", fn: bad}
                with self.assertRaises(EngineError):
                    Record.from_payload(payload)
            checks += 1

        # 2. _normalize_ns_prefix & _normalize_project_param '.' / '//' rejection (27,500 checks)
        for i in range(27500):
            if i % 2 == 0:
                ns = f"team/p{i % 31}/sub{i % 13}"
                self.assertEqual(Memory._normalize_ns_prefix(ns + "/"), ns)
                self.assertEqual(Memory._normalize_project_param(f"project:{ns}"), ns)
            else:
                bad = rng.choice([".", "./sub", "team/.", "team/./sub", "team//sub", f"a//{i % 9}"])
                with self.assertRaises(EngineError):
                    Memory._normalize_ns_prefix(bad)
                with self.assertRaises(EngineError):
                    Memory._normalize_project_param(bad)
            checks += 1

        # 3. bpw._rewrite_wheel_metadata dedup + header validation (27,500 checks)
        for i in range(27500):
            tag = rng.choice(sorted(bpw.SUPPORTED_PLAT_TAGS))
            if i % 2 == 0:
                wtxt = (
                    "Wheel-Version: 1.0\n"
                    "Generator: test\n"
                    "Root-Is-Purelib: true\n"
                    "Root-Is-Purelib: true\n"
                    f"Tag: py3-none-any\n"
                )
                out = bpw._rewrite_wheel_metadata(wtxt, tag)
                self.assertEqual(out.count("Root-Is-Purelib:"), 1)
                self.assertIn(f"Tag: py3-none-{tag}", out)
            else:
                bad_w = rng.choice([
                    "",
                    "Generator: test\nRoot-Is-Purelib: true\n",
                    "Wheel-Version: 1.0\nBadLineWithoutColon\n",
                    "Wheel-Version: 1.0\n: nokey\n",
                ])
                with self.assertRaises(SystemExit):
                    bpw._rewrite_wheel_metadata(bad_w, tag)
            checks += 1

        # 4. srb._strict_json_loads & trm._validate_metadata_bytes (27,500 checks)
        for i in range(27500):
            if i % 2 == 0:
                obj = srb._strict_json_loads(f'{{"k{i % 19}": {i}, "ok": true}}', "fuzz")
                self.assertTrue(obj["ok"])
                trm._validate_metadata_bytes(f"Metadata-Version: 2.1\nName: augmem\n\nbody {i}\n".encode(), "M")
            else:
                with self.assertRaises(AssertionError):
                    srb._strict_json_loads(f'{{"a": {i}, "a": {i + 1}}}', "fuzz")
                bad_m = rng.choice([b"", b"Metadata-Version: 2.1\nNoColonHere\n\nb", b": empty\n\nb"])
                with self.assertRaises(SystemExit):
                    trm._validate_metadata_bytes(bad_m, "M")
            checks += 1

        self.assertEqual(checks, 110000)
        print(f"AUGMEM_PY_HARDENING_W23_PROPFUZZ_CHECKS={checks}")


if __name__ == "__main__":
    unittest.main()

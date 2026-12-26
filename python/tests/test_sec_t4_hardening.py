"""Regression tests for Track 4 AugMem hardening: SEC-T4-002, SEC-T4-007, SEC-T4-008."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
RELEASE_YML = REPO_ROOT / ".github" / "workflows" / "release.yml"
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"
DOCKERFILE = REPO_ROOT / "Dockerfile"
BUILD_MANYLINUX = REPO_ROOT / "scripts" / "build-manylinux228.sh"

V701_CHECKOUT_SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
ZERO_DIGEST = "0" * 64


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _extract_sdk_run_block(wf_text: str) -> str:
    marker = "- name: Build and verify the release pair before any artifact upload\n"
    idx = wf_text.index(marker)
    rest = wf_text[idx + len(marker) :]
    run_idx = rest.index("        run: |\n")
    body_lines: list[str] = []
    for line in rest[run_idx + len("        run: |\n") :].splitlines():
        if line.startswith("          ") or line == "":
            body_lines.append(line[10:] if line.startswith("          ") else "")
        else:
            break
    return "\n".join(body_lines) + "\n"


def _extract_dockerfile_pin_checks(dockerfile_text: str) -> list[tuple[str, str]]:
    checks: list[tuple[str, str]] = []
    for var in ("RUST_BUILDER_IMAGE", "DEBIAN_RUNTIME_IMAGE"):
        pat = rf'RUN case "\${var}" in \\\n(.*?)\n      esac'
        m = re.search(pat, dockerfile_text, re.DOTALL)
        if not m:
            raise AssertionError(f"missing digest pin validation block for {var}")
        snippet = m.group(0)[4:].replace("\\\n", "\n")
        checks.append((var, snippet))
    return checks


class SecT4HardeningTests(unittest.TestCase):
    def test_sec_t4_002_release_yml_explicitly_validates_and_checks_digests(self) -> None:
        wf = RELEASE_YML.read_text(encoding="utf-8")
        sdk_script = _extract_sdk_run_block(wf)

        self.assertIn("WHEEL_SHA256", sdk_script)
        self.assertIn("SDIST_SHA256", sdk_script)
        self.assertIn("^[0-9a-f]{64}$", sdk_script)
        self.assertIn("sha256sum -c -", sdk_script)

        # Fail-closed ordering: regex validation happens before venv/pip/build.
        self.assertLess(sdk_script.index("WHEEL_SHA256"), sdk_script.index("pip install"))
        self.assertLess(sdk_script.index("SDIST_SHA256"), sdk_script.index("pip install"))
        # Artifact hash verification happens before upload-artifact.
        self.assertLess(wf.index("sha256sum -c -"), wf.index("actions/upload-artifact@"))

        # Execute the exact extracted validation lines against good & bad inputs.
        lines = sdk_script.splitlines()
        val_lines = ["set -euo pipefail"]
        for ln in lines:
            if "WHEEL_SHA256" in ln or "SDIST_SHA256" in ln:
                val_lines.append(ln)
            elif ln.strip().startswith(("echo ", "exit ", "fi", "wheel=", "sdist=", '[[ -f "$wheel"', '[[ -f "$sdist"')):
                if "echo " in ln or "exit " in ln or ln.strip() == "fi":
                    if val_lines and not val_lines[-1].startswith(("set ", "wheel=", "sdist=", '[[ -f')):
                        val_lines.append(ln)
                else:
                    val_lines.append(ln)
        check_script = "\n".join(val_lines) + "\n"

        with tempfile.TemporaryDirectory() as td:
            dist = Path(td) / "dist"
            dist.mkdir()
            wheel = dist / "augmem-0.5.4-py3-none-any.whl"
            sdist = dist / "augmem-0.5.4.tar.gz"
            wheel.write_bytes(b"fake-wheel-bytes")
            sdist.write_bytes(b"fake-sdist-bytes")
            good_w = _sha256_file(wheel)
            good_s = _sha256_file(sdist)

            ok = subprocess.run(
                ["bash", "-c", check_script],
                cwd=td,
                env={"PATH": os.environ["PATH"], "TAG": "v0.5.4", "WHEEL_SHA256": good_w, "SDIST_SHA256": good_s},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)

            bad_cases = [
                ("empty wheel", "", good_s),
                ("upper wheel", good_w.upper(), good_s),
                ("short sdist", good_w, "abc123"),
                ("wrong wheel", "a" * 64, good_s),
                ("wrong sdist", good_w, "b" * 64),
                ("regex meta", good_w + "\n", good_s),
            ]
            for label, w_sha, s_sha in bad_cases:
                res = subprocess.run(
                    ["bash", "-c", check_script],
                    cwd=td,
                    env={"PATH": os.environ["PATH"], "TAG": "v0.5.4", "WHEEL_SHA256": w_sha, "SDIST_SHA256": s_sha},
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(res.returncode, 0, f"{label} unexpectedly passed")

    def test_sec_t4_007_dockerfile_pins_and_validates_digests(self) -> None:
        df = DOCKERFILE.read_text(encoding="utf-8")
        from_lines = [ln.strip() for ln in df.splitlines() if ln.strip().startswith("FROM ")]
        self.assertEqual(len(from_lines), 2, from_lines)
        for ln in from_lines:
            self.assertNotIn("rust:bookworm", ln)
            self.assertNotIn("debian:bookworm-slim", ln)
            self.assertRegex(ln, r"^FROM \$\{[A-Z0-9_]+\} AS (builder|runtime)$")

        # Real Debian 12 digest matches release.yml; no fabricated builder digest.
        self.assertIn(
            "debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75",
            df,
        )
        self.assertNotIn(f"rust:bookworm@sha256:{ZERO_DIGEST}", df)
        self.assertNotIn("REPLACE_WITH_VERIFIED_RUST_BOOKWORM_DIGEST", df)
        self.assertRegex(df, r"ARG RUST_BUILDER_IMAGE=rust:bookworm@sha256:[0-9a-f]{64}\b")

        checks = _extract_dockerfile_pin_checks(df)
        self.assertEqual(len(checks), 2)
        valid_digest = "debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75"
        for var, snippet in checks:
            good = subprocess.run(
                ["sh", "-c", snippet],
                env={"PATH": os.environ["PATH"], var: valid_digest},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(good.returncode, 0, f"{var} valid digest failed: {good.stderr}")
            for label, bad_val in [
                ("mutable tag", "rust:bookworm"),
                ("slim tag", "debian:bookworm-slim"),
                ("zero digest", f"rust:bookworm@sha256:{ZERO_DIGEST}"),
                ("placeholder", "rust:bookworm@sha256:REPLACE_WITH_VERIFIED_RUST_BOOKWORM_DIGEST"),
                ("uppercase hex", f"debian@sha256:{'A' * 64}"),
                ("short hex", "debian@sha256:abcdef"),
                ("whitespace", f"{valid_digest} extra"),
            ]:
                bad = subprocess.run(
                    ["sh", "-c", snippet],
                    env={"PATH": os.environ["PATH"], var: bad_val},
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(bad.returncode, 0, f"{var} accepted {label}: {bad_val}")

    def test_sec_t4_007_build_manylinux_features_and_digest_pinning(self) -> None:
        sh_txt = BUILD_MANYLINUX.read_text(encoding="utf-8")
        # Must NOT interpolate $CARGO_FEATURES into bash -lc double quotes.
        self.assertNotIn('--features $CARGO_FEATURES', sh_txt)
        self.assertNotIn('bash -lc', sh_txt)
        self.assertIn('^[A-Za-z0-9_,-]+$', sh_txt)

        # Reject invalid CARGO_FEATURES even on --dry-run.
        for bad_feat in ["", "v3-monolith;id", "v3-monolith$(id)", "a b", "-leading", "a/b", "feat`id`"]:
            res = subprocess.run(
                ["bash", str(BUILD_MANYLINUX), "--dry-run", "--arch", "x86_64"],
                env={**os.environ, "CARGO_FEATURES": bad_feat},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(res.returncode, 0, f"bad CARGO_FEATURES accepted: {bad_feat!r}")

        # Accept valid comma/underscore/hyphen features on --dry-run.
        ok_dry = subprocess.run(
            ["bash", str(BUILD_MANYLINUX), "--dry-run", "--arch", "x86_64"],
            env={**os.environ, "CARGO_FEATURES": "v3-monolith,extra_feat"},
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(ok_dry.returncode, 0, ok_dry.stderr)
        self.assertIn("cargo_features: v3-monolith,extra_feat", ok_dry.stdout)

        # Reject malformed MANYLINUX_IMAGE_DIGEST even on --dry-run.
        for bad_dig in [f"sha256:{ZERO_DIGEST}", "sha256:bad", "md5:1234", "sha256:" + "A" * 64]:
            res = subprocess.run(
                ["bash", str(BUILD_MANYLINUX), "--dry-run", "--arch", "x86_64"],
                env={**os.environ, "MANYLINUX_IMAGE_DIGEST": bad_dig},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(res.returncode, 0, f"bad digest accepted: {bad_dig!r}")

        # With a stub docker binary, non-dry-run MUST refuse without a verified digest pin,
        # and MUST pass CARGO_FEATURES as a positional argument when a valid digest is supplied.
        exec_base: str | None = None
        for cand in (os.environ.get("TMPDIR"), tempfile.gettempdir(), str(REPO_ROOT.parent)):
            if not cand or not os.path.isdir(cand) or not os.access(cand, os.W_OK | os.X_OK):
                continue
            if hasattr(os, "ST_NOEXEC") and (os.statvfs(cand).f_flag & os.ST_NOEXEC):
                continue
            exec_base = cand
            break
        self.assertIsNotNone(exec_base, "no writable exec-enabled temp dir available (set TMPDIR)")
        with tempfile.TemporaryDirectory(dir=exec_base) as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            log_file = Path(td) / "docker.args"
            stub = bin_dir / "docker"
            stub.write_text(
                f'#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "{log_file}"\nexit 99\n',
                encoding="utf-8",
            )
            stub.chmod(stat.S_IRWXU)
            env_base = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
            env_base.pop("MANYLINUX_IMAGE_DIGEST", None)

            unpinned = subprocess.run(
                ["bash", str(BUILD_MANYLINUX), "--arch", "x86_64"],
                env=env_base,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(unpinned.returncode, 0)
            self.assertFalse(log_file.exists(), "docker must not be invoked without digest pin")

            valid_dig = "sha256:" + "1a" * 32
            pinned = subprocess.run(
                ["bash", str(BUILD_MANYLINUX), "--arch", "x86_64"],
                env={**env_base, "MANYLINUX_IMAGE_DIGEST": valid_dig, "CARGO_FEATURES": "v3-monolith,test_1"},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(pinned.returncode, 99, pinned.stderr)
            argv = log_file.read_text(encoding="utf-8").splitlines()
            self.assertIn(f"quay.io/pypa/manylinux_2_28_x86_64@{valid_dig}", argv)
            self.assertIn("v3-monolith,test_1", argv)
            self.assertIn("x86_64-unknown-linux-gnu", argv)

    def test_sec_t4_008_release_yml_checkout_and_publish_guard(self) -> None:
        wf = RELEASE_YML.read_text(encoding="utf-8")
        ci = CI_YML.read_text(encoding="utf-8")
        self.assertIn(f"actions/checkout@{V701_CHECKOUT_SHA} # v7.0.1", ci)

        # Zero old v4.4.0 checkout SHAs remain.
        self.assertNotIn("11d5960a326750d5838078e36cf38b85af677262", wf)
        matches = list(re.finditer(r"uses:\s+actions/checkout@([0-9a-f]{40})(?: # (v[0-9.]+))?", wf))
        self.assertEqual(len(matches), 4, f"expected 4 checkout steps, got {len(matches)}")
        for m in matches:
            self.assertEqual(m.group(1), V701_CHECKOUT_SHA)
            self.assertEqual(m.group(2), "v7.0.1")
            tail = wf[m.end() : m.end() + 120]
            self.assertIn("persist-credentials: false", tail, f"missing persist-credentials: false near {m.group(0)}")

        # publish job uses exact tag match, not startsWith().
        self.assertNotIn("startsWith(github.ref, 'refs/tags/v')", wf)
        self.assertIn("if: github.ref == 'refs/tags/v0.5.4'", wf)


if __name__ == "__main__":
    unittest.main()

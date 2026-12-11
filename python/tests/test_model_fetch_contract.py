import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "fetch-models.sh"


class FetchContract(unittest.TestCase):
    def run_fetch(self, root, dest, timeout="30"):
        curl = root / "curl"
        curl.write_text(
            """#!/bin/sh
echo "$*" >> "$CALLS"
while [ $# -gt 0 ]; do
  if [ "$1" = -o ]; then printf model > "$2"; exit 0; fi
  shift
done
exit 2
"""
        )
        curl.chmod(0o700)
        return subprocess.run(
            [
                "bash",
                "-c",
                'source "$1"; fetch org/repo rev model "$2" "$3"',
                "fetch",
                str(SCRIPT),
                str(dest),
                hashlib.sha256(b"model").hexdigest(),
            ],
            env=dict(
                os.environ,
                PATH=str(root) + os.pathsep + os.environ["PATH"],
                CALLS=str(root / "calls"),
                AUGMEM_FETCH_MODELS_LIB_ONLY="1",
                AUGMEM_FETCH_TIMEOUT=timeout,
            ),
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_file_verified_and_curl_total_budget(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dest = root / "models" / "model"
            run = self.run_fetch(root, dest)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(dest.read_bytes(), b"model")
            self.assertIn("--max-time", (root / "calls").read_text())

    def test_directory_at_target_is_not_a_model(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dest = root / "model"
            dest.mkdir()
            self.assertNotEqual(self.run_fetch(root, dest).returncode, 0)
            self.assertFalse((root / "calls").exists())

    def test_bad_budget_refused_before_download(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertNotEqual(self.run_fetch(root, root / "model", "0").returncode, 0)
            self.assertFalse((root / "calls").exists())

    def test_parent_validation_before_any_network_call(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real"
            real.mkdir()
            (root / "alias").symlink_to(real, target_is_directory=True)
            regular = root / "plain"
            regular.write_text("regular file")
            for path in (root / "alias" / "child", regular / "child"):
                res = subprocess.run(
                    [
                        "bash",
                        "-c",
                        'source "$1"; model_dir "$2"',
                        "validate",
                        str(SCRIPT),
                        str(path),
                    ],
                    env=dict(os.environ, AUGMEM_FETCH_MODELS_LIB_ONLY="1"),
                    capture_output=True,
                    timeout=5,
                )
                self.assertEqual(res.returncode, 1, res.stderr)
                self.assertFalse((real / "child").exists())

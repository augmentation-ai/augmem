import hashlib
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
FETCH_SH = REPO_ROOT / "scripts" / "fetch-models.sh"


@unittest.skipUnless(
    os.name == "posix" and shutil.which("bash") is not None,
    "POSIX bash tests for scripts/fetch-models.sh",
)
class TestFetchModelsScript(unittest.TestCase):
    def _run_bash(self, cmd, env_extra=None):
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            ["bash", "-c", cmd],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_cli_help_and_unknown_args_fail_closed(self):
        ok = subprocess.run(
            ["bash", str(FETCH_SH), "--help"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(ok.returncode, 0)

        for bad_args in (["--bogus"], ["--with-rerank"], ["--with-reranker", "extra"]):
            res = subprocess.run(
                ["bash", str(FETCH_SH), *bad_args],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(
                res.returncode,
                2,
                f"args={bad_args} got rc={res.returncode} stderr={res.stderr!r}",
            )

    def test_hf_base_rejects_non_https_and_whitespace(self):
        for bad_base in (
            "http://huggingface.co",
            "file:///etc/passwd",
            "ftp://example.com",
            "https://huggingface.co bad",
        ):
            env = dict(os.environ)
            env["AUGMEM_HF_BASE"] = bad_base
            res = subprocess.run(
                ["bash", str(FETCH_SH)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(
                res.returncode,
                2,
                f"AUGMEM_HF_BASE={bad_base!r} got rc={res.returncode} stderr={res.stderr!r}",
            )

    def test_sha256_verify_handles_spaces_and_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            spaced = root / "dir with space" / "model file.bin"
            spaced.parent.mkdir(parents=True)
            data = b"augmem-fetch-models-unit-payload\n"
            spaced.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()

            sym = root / "link.bin"
            os.symlink(spaced, sym)

            env = {"AUGMEM_FETCH_MODELS_LIB_ONLY": "1"}
            res_ok = self._run_bash(
                f'source "{FETCH_SH}" && sha256_verify "{digest.upper()}" "{spaced}"',
                env,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

            res_bad = self._run_bash(
                f'source "{FETCH_SH}" && sha256_verify "{"0" * 64}" "{spaced}"',
                env,
            )
            self.assertNotEqual(res_bad.returncode, 0)

            res_malformed = self._run_bash(
                f'source "{FETCH_SH}" && sha256_verify "not-a-sha" "{spaced}"',
                env,
            )
            self.assertNotEqual(res_malformed.returncode, 0)

            res_sym = self._run_bash(
                f'source "{FETCH_SH}" && sha256_verify "{digest}" "{sym}"',
                env,
            )
            self.assertNotEqual(res_sym.returncode, 0)

    def test_fetch_refuses_symlink_dest_and_reuses_verified_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            victim = root / "victim.txt"
            victim.write_bytes(b"untouched\n")
            sym_dest = root / "model.safetensors"
            os.symlink(victim, sym_dest)

            env = {"AUGMEM_FETCH_MODELS_LIB_ONLY": "1"}
            res_sym = self._run_bash(
                f'source "{FETCH_SH}" && fetch org/repo rev f "{sym_dest}" "{"a" * 64}"',
                env,
            )
            self.assertNotEqual(res_sym.returncode, 0)
            self.assertEqual(victim.read_bytes(), b"untouched\n")

            good = root / "good.bin"
            good.write_bytes(b"verified-bytes\n")
            good_sha = hashlib.sha256(b"verified-bytes\n").hexdigest()
            res_cached = self._run_bash(
                f'source "{FETCH_SH}" && fetch org/repo rev f "{good}" "{good_sha}"',
                env,
            )
            self.assertEqual(res_cached.returncode, 0, res_cached.stderr)
            self.assertIn("ok   ", res_cached.stdout)


if __name__ == "__main__":
    unittest.main()

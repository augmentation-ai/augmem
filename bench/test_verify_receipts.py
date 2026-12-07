"""Unit and tamper-detection tests for bench/verify_receipts.py."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
if str(BENCH_DIR) not in sys.path:
    sys.path.insert(0, str(BENCH_DIR))

import verify_receipts as vr  # noqa: E402


def _make_temp_repo(tmp_dir: Path) -> Path:
    """Copy only the benchmark files needed by verify_receipts into an isolated temp root."""
    dst = tmp_dir / "augmem"
    (dst / "bench" / "receipts").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "bench" / "longmemeval_retrieval.py", dst / "bench" / "longmemeval_retrieval.py")
    shutil.copy2(REPO_ROOT / "bench" / "verify_receipts.py", dst / "bench" / "verify_receipts.py")
    for src in (REPO_ROOT / "bench" / "receipts").iterdir():
        if src.is_file():
            shutil.copy2(src, dst / "bench" / "receipts" / src.name)
    return dst


def _rehash_sums(root: Path) -> None:
    lines = []
    for rel in vr.REQUIRED_SUMS_FILES:
        digest = vr.sha256_file(root / rel)
        lines.append(f"{digest}  {rel}")
    (root / vr.SHA256SUMS_REL).write_text("\n".join(lines) + "\n", encoding="utf-8")


class VerifyReceiptsTests(unittest.TestCase):
    def test_live_repo_passes_api_and_cli(self) -> None:
        report = vr.verify_all(REPO_ROOT)
        self.assertTrue(report["ok"], f"Unexpected verification errors: {report['errors']}")
        self.assertEqual(report["verified_files"], 3)

        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "bench" / "verify_receipts.py"), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["verified_files"], 3)

    def test_wilson_95_ci_math(self) -> None:
        self.assertEqual(vr.wilson_ci_pct(473, 500), (92.26, 96.26))
        self.assertEqual(vr.wilson_ci_pct(243, 267), (86.97, 93.89))
        self.assertEqual(vr.wilson_ci_pct(10, 10), (72.25, 100.0))
        self.assertEqual(vr.wilson_ci_pct(0, 10), (0.0, 27.75))
        with self.assertRaises(ValueError):
            vr.wilson_ci_pct(11, 10)
        with self.assertRaises(ValueError):
            vr.wilson_ci_pct(0, 0)

    def test_tampered_sha256sums_fails_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            sums = root / vr.SHA256SUMS_REL
            content = sums.read_text(encoding="utf-8")
            flipped = ("0" if content[0] != "0" else "1") + content[1:]
            sums.write_text(flipped, encoding="utf-8")

            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["sha256sums"]["ok"])

    def test_tampered_score_without_rehash_fails_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            p = root / vr.DEPLOYED_RECEIPT_REL
            data = json.loads(p.read_text(encoding="utf-8"))
            data["results"]["correct"] = 474
            p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["sha256sums"]["ok"])
            self.assertFalse(report["checks"]["deployed_receipt"]["ok"])

    def test_tampered_score_even_with_rehash_fails_ci_and_accuracy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            p = root / vr.DEPLOYED_RECEIPT_REL
            data = json.loads(p.read_text(encoding="utf-8"))
            data["results"]["correct"] = 474
            p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            _rehash_sums(root)

            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertTrue(report["checks"]["sha256sums"]["ok"])
            self.assertFalse(report["checks"]["deployed_receipt"]["ok"])

    def test_tampered_wilson_ci_even_with_rehash_fails_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            p = root / vr.DEPLOYED_RECEIPT_REL
            data = json.loads(p.read_text(encoding="utf-8"))
            data["results"]["wilson_95_ci_pct"]["low"] = 92.25
            p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            _rehash_sums(root)

            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["deployed_receipt"]["ok"])

    def test_tampered_open_core_disclosure_fails_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            p = root / vr.DEPLOYED_RECEIPT_REL
            data = json.loads(p.read_text(encoding="utf-8"))
            data["open_core_disclosure"]["public_v010_reproduces_this_score"] = True
            p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            _rehash_sums(root)

            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["deployed_receipt"]["ok"])

    def test_invalid_sha256_format_fails_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            p = root / vr.DEPLOYED_RECEIPT_REL
            data = json.loads(p.read_text(encoding="utf-8"))
            data["grader"]["sha256"] = "not-a-valid-sha256"
            p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            _rehash_sums(root)

            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["deployed_receipt"]["ok"])

    def test_tampered_retrieval_script_fails_even_if_sums_rehashed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            script = root / vr.RETRIEVAL_SCRIPT_REL
            script.write_text(script.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
            _rehash_sums(root)

            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["public_receipt"]["ok"])

    def test_cross_receipt_dataset_hash_mismatch_fails_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            p = root / vr.PUBLIC_RECEIPT_REL
            data = json.loads(p.read_text(encoding="utf-8"))
            data["harness"]["dataset_sha256"] = "a" * 64
            p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            _rehash_sums(root)

            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["public_receipt"]["ok"])

    def test_category_sum_mismatch_fails_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            p = root / vr.PUBLIC_RECEIPT_REL
            data = json.loads(p.read_text(encoding="utf-8"))
            data["checks"]["parallel_8_worker_slice"]["by_category"]["multi-session"]["hits"] = 61
            p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            _rehash_sums(root)

            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["public_receipt"]["ok"])

    def test_unhashed_stray_receipt_file_fails_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            (root / "bench" / "receipts" / "extra.receipt.json").write_text("{}\n", encoding="utf-8")

            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["sha256sums"]["ok"])

    def test_path_traversal_in_sha256sums_fails_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            sums = root / vr.SHA256SUMS_REL
            sums.write_text(
                sums.read_text(encoding="utf-8") + ("0" * 64) + "  ../escape.txt\n",
                encoding="utf-8",
            )
            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["sha256sums"]["ok"])

    def test_clean_room_catches_leaked_local_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            readme = root / "bench" / "receipts" / "README.md"
            readme.write_text(
                readme.read_text(encoding="utf-8") + "\nLeaked: /" + "home/devuser/private\n",
                encoding="utf-8",
            )
            report = vr.verify_all(root)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["clean_room"]["ok"])

    def test_clean_room_catches_leaked_private_ip_and_domain(self) -> None:
        synthetic_ip = ".".join(["100", "88", "12", "34"])
        synthetic_domain = ".".join(["box", "tail1234", "ts", "net"])
        for leak in (f"Host: {synthetic_ip}", f"Endpoint: {synthetic_domain}"):
            with self.subTest(leak=leak):
                findings = vr.scan_text_clean_room(leak, "fixture.md")
                self.assertTrue(findings, f"Expected clean-room failure for {leak}")

    def test_clean_room_catches_leaked_credential_shape(self) -> None:
        # Constructed dynamically so static secret scanners see no literal credentials.
        synthetic_key = "".join(["sk", "-", "proj", "-", "a1b2c3d4e5f6g7h8i9j0k1l2"])
        findings = vr.scan_text_clean_room(f"leaked={synthetic_key}", "fixture.json")
        self.assertTrue(findings)

    def test_clean_room_catches_restricted_phrase_and_denylist_token(self) -> None:
        self.assertEqual(len(vr.DENYLIST_TOKEN_SHA256), 18)
        self.assertEqual(len(vr.DENYLIST_BIGRAM_SHA256), 6)

        # Dynamically constructed restricted marketing phrase -> must fail RED.
        phrase = "".join(["to", "ken", " ", "sav", "ings"])
        findings_phrase = vr.scan_text_clean_room(f"Claim: huge {phrase}!", "fixture.md")
        self.assertTrue(findings_phrase)

        # Synthetic denylisted token injected via extra_denylist_token_sha256 -> must fail RED.
        synth_token = "internal-codename-99"
        extra = frozenset({vr.sha256_text(synth_token)})
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_temp_repo(Path(tmp))
            readme = root / "bench" / "receipts" / "README.md"
            readme.write_text(readme.read_text(encoding="utf-8") + f"\nLeak: {synth_token}\n", encoding="utf-8")
            report = vr.verify_all(root, extra_denylist_token_sha256=extra)
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["clean_room"]["ok"])


if __name__ == "__main__":
    unittest.main()

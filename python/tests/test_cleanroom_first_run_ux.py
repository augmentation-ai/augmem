import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from augmem import client


class CleanroomFirstRunUxTests(unittest.TestCase):
    def test_bootstrap_store_preserves_0700_on_directory_store(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = root / "demo.store"
            meta = root / "demo.store.augmem"
            meta.mkdir(parents=True)

            def fake_run(_binary, args, _env, **kwargs):
                if args[0] == "ingest":
                    p = Path(args[args.index("--store") + 1])
                    p.mkdir(parents=True, exist_ok=True)
                    (p / "records.db").write_bytes(b"ok")
                return ""

            with mock.patch.object(client, "_run", side_effect=fake_run):
                client._bootstrap_store("augmem", {}, store, meta)

            self.assertTrue(store.is_dir())
            self.assertEqual(stat.S_IMODE(store.stat().st_mode), 0o700)
            self.assertEqual((store / "records.db").read_bytes(), b"ok")

    def test_bootstrap_store_sets_0600_on_single_file_store(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = root / "single.dbf"
            meta = root / "single.dbf.augmem"
            meta.mkdir(parents=True)

            def fake_run(_binary, args, _env, **kwargs):
                if args[0] == "ingest":
                    p = Path(args[args.index("--store") + 1])
                    p.write_bytes(b"dbf-data")
                return ""

            with mock.patch.object(client, "_run", side_effect=fake_run):
                client._bootstrap_store("augmem", {}, store, meta)

            self.assertTrue(store.is_file())
            self.assertEqual(stat.S_IMODE(store.stat().st_mode), 0o600)

    def test_bootstrap_store_cleans_up_directory_on_encode_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = root / "broken.store"
            meta = root / "broken.store.augmem"
            meta.mkdir(parents=True)

            def fake_run(_binary, args, _env, **kwargs):
                if args[0] == "ingest":
                    p = Path(args[args.index("--store") + 1])
                    p.mkdir(parents=True, exist_ok=True)
                    (p / "partial").write_bytes(b"x")
                    return ""
                raise client.EngineError("simulated encode failure")

            with mock.patch.object(client, "_run", side_effect=fake_run):
                with self.assertRaises(client.EngineError):
                    client._bootstrap_store("augmem", {}, store, meta)

            self.assertFalse(store.exists())
            self.assertEqual(list(root.glob(".broken.store.bootstrap*.tmp")), [])

    def test_ensure_profile_gives_actionable_missing_models_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            meta = root / "meta"
            meta.mkdir(parents=True)
            env = client.default_engine_env(str(root / "no-models-here"))

            with mock.patch.object(client, "_run", side_effect=["augmem 0.5.1", client.EngineError("nomic-profile failed: os error 2")]):
                with self.assertRaises(client.EngineError) as ctx:
                    client._ensure_profile("augmem", env, meta)

            msg = str(ctx.exception)
            self.assertIn("scripts/fetch-models.sh", msg)
            self.assertIn("models_dir=PATH", msg)



    def test_benchmark_resume_rejects_changed_binary_models_or_config(self):
        import importlib.util
        import json as _json

        bench_path = Path(__file__).resolve().parents[2] / "bench" / "longmemeval_retrieval.py"
        spec = importlib.util.spec_from_file_location("lme_bench_ux", bench_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bin_v1 = root / "augmem-v1"
            bin_v2 = root / "augmem-v2"
            bin_v1.write_bytes(b"engine-build-v1")
            bin_v2.write_bytes(b"engine-build-v2")

            models_a = root / "models-a" / "nomic-embed-text-v1.5"
            models_b = root / "models-b" / "nomic-embed-text-v1.5"
            models_a.mkdir(parents=True)
            models_b.mkdir(parents=True)
            (models_a / "model.safetensors").write_bytes(b"weights-a")
            (models_a / "tokenizer.json").write_bytes(b"tok-a")
            (models_b / "model.safetensors").write_bytes(b"weights-b")
            (models_b / "tokenizer.json").write_bytes(b"tok-a")

            data_sha = "a" * 64
            env_a = {"AUGMEM_MODELS": str(root / "models-a")}
            env_b = {"AUGMEM_MODELS": str(root / "models-b")}
            env_cfg_changed = {
                "AUGMEM_MODELS": str(root / "models-a"),
                "AUGMEM_TEXT_RECIPE": "custom-recipe",
            }

            meta_v1 = mod._build_run_meta(
                data_sha256=data_sha,
                k=10,
                limit=500,
                engine_binary_sha256=mod._resolve_engine_binary_sha256(str(bin_v1)),
                models_sha256=mod._compute_models_sha256(env_a),
                retrieval_config_sha256=mod._compute_retrieval_config_sha256(10, env_a),
            )
            out_path = root / "retrieval-500.jsonl"
            out_path.write_text(
                _json.dumps({"_meta": meta_v1}) + "\n"
                + _json.dumps({"question_id": "q1", "hit": True, "refused_credential_sessions": 0}) + "\n",
                encoding="utf-8",
            )

            # Same binary + models + config resumes cleanly.
            done, hits, scored, _ = mod._load_done_qids(out_path, meta_v1)
            self.assertEqual((done, hits, scored), ({"q1"}, 1, 1))

            # Rebuilt binary (different SHA-256) is rejected.
            meta_v2_bin = mod._build_run_meta(
                data_sha256=data_sha,
                k=10,
                limit=500,
                engine_binary_sha256=mod._resolve_engine_binary_sha256(str(bin_v2)),
                models_sha256=mod._compute_models_sha256(env_a),
                retrieval_config_sha256=mod._compute_retrieval_config_sha256(10, env_a),
            )
            with self.assertRaises(SystemExit):
                mod._load_done_qids(out_path, meta_v2_bin)

            # Swapped model weights are rejected.
            meta_v2_model = mod._build_run_meta(
                data_sha256=data_sha,
                k=10,
                limit=500,
                engine_binary_sha256=mod._resolve_engine_binary_sha256(str(bin_v1)),
                models_sha256=mod._compute_models_sha256(env_b),
                retrieval_config_sha256=mod._compute_retrieval_config_sha256(10, env_a),
            )
            with self.assertRaises(SystemExit):
                mod._load_done_qids(out_path, meta_v2_model)

            # Changed retrieval config is rejected.
            meta_v2_cfg = mod._build_run_meta(
                data_sha256=data_sha,
                k=10,
                limit=500,
                engine_binary_sha256=mod._resolve_engine_binary_sha256(str(bin_v1)),
                models_sha256=mod._compute_models_sha256(env_a),
                retrieval_config_sha256=mod._compute_retrieval_config_sha256(10, env_cfg_changed),
            )
            with self.assertRaises(SystemExit):
                mod._load_done_qids(out_path, meta_v2_cfg)

if __name__ == "__main__":
    unittest.main()

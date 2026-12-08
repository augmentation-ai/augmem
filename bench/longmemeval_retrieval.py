"""$0, fully local LongMemEval-S *retrieval* check for augmem.

For each question it builds a fresh store from that question's haystack sessions,
asks the question, and records whether any gold evidence session is in the top-k.
No LLM, no API key, nothing leaves the machine. This measures retrieval recall,
NOT the end-to-end QA accuracy (which also needs a reader LLM and the official judge;
see README "Reproducing the benchmark").

    python bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 20 --k 10 --out retrieval-smoke20.jsonl
    python bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 500 --k 10 --out retrieval-500.jsonl --resume
"""
import argparse
import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Mapping, Optional

from augmem import Memory
from augmem.client import EngineError, _find_binary, default_engine_env

_META_SCHEMA = "augmem.retrieval-run/2"
_META_BINDING_KEYS = (
    "run_id",
    "data_sha256",
    "k",
    "limit",
    "engine_binary_sha256",
    "models_sha256",
    "retrieval_config_sha256",
)
_CONFIG_ENV_PREFIXES = ("AUGMEM_", "SUBSTRATE_", "NOMIC_", "KALM_")
_CONFIG_ENV_PATH_EXCLUDES = {
    "AUGMEM_BIN",
    "AUGMEM_STORE",
    "AUGMEM_MODELS",
    "AUGMEM_MODEL_PATH",
    "AUGMEM_TOKENIZER_PATH",
}


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _resolve_engine_binary_sha256(binary_path: Optional[str] = None) -> str:
    resolved = Path(binary_path or _find_binary()).resolve()
    if not resolved.is_file():
        raise SystemExit(f"Cannot fingerprint engine binary: {resolved} is not a file.")
    return _file_sha256(resolved)


def _compute_models_sha256(
    env: Optional[Mapping[str, str]] = None,
    models_dir: Optional[str] = None,
) -> str:
    base_env = default_engine_env(models_dir)
    if env is not None:
        if env.get("AUGMEM_MODELS"):
            base_env = default_engine_env(env["AUGMEM_MODELS"])
        for key in ("AUGMEM_MODEL_PATH", "AUGMEM_TOKENIZER_PATH"):
            if env.get(key):
                base_env[key] = env[key]
    assets: dict[str, str] = {}
    for label, key in (("model", "AUGMEM_MODEL_PATH"), ("tokenizer", "AUGMEM_TOKENIZER_PATH")):
        raw_path = base_env.get(key, "")
        p = Path(raw_path).resolve() if raw_path else Path()
        if not raw_path or not p.is_file():
            raise SystemExit(
                f"Cannot fingerprint model assets: missing {label} at {raw_path!r}. "
                f"Run scripts/fetch-models.sh or set AUGMEM_MODELS."
            )
        assets[label] = _file_sha256(p)
    payload = json.dumps(assets, sort_keys=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _compute_retrieval_config_sha256(
    k: int,
    env: Optional[Mapping[str, str]] = None,
    models_dir: Optional[str] = None,
) -> str:
    source_env = os.environ if env is None else env
    effective = default_engine_env(models_dir or source_env.get("AUGMEM_MODELS"))
    cfg: dict[str, Any] = {
        "k": k,
        "encoder": effective.get("AUGMEM_ENCODER", ""),
        "text_recipe": effective.get("AUGMEM_TEXT_RECIPE", ""),
        "nomic_transport": effective.get("AUGMEM_NOMIC_TRANSPORT", ""),
    }
    overrides: dict[str, str] = {}
    for key, val in source_env.items():
        if key in _CONFIG_ENV_PATH_EXCLUDES:
            continue
        if key.startswith(_CONFIG_ENV_PREFIXES):
            overrides[key] = val
    cfg["env"] = overrides
    payload = json.dumps(cfg, sort_keys=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _compute_run_id(
    data_sha256: str,
    k: int,
    limit: int,
    engine_binary_sha256: str = "",
    models_sha256: str = "",
    retrieval_config_sha256: str = "",
) -> str:
    payload = json.dumps(
        {
            "schema": _META_SCHEMA,
            "data_sha256": data_sha256,
            "k": k,
            "limit": limit,
            "engine_binary_sha256": engine_binary_sha256,
            "models_sha256": models_sha256,
            "retrieval_config_sha256": retrieval_config_sha256,
        },
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:24]


def _build_run_meta(
    data_sha256: str,
    k: int,
    limit: int,
    engine_binary_sha256: str,
    models_sha256: str,
    retrieval_config_sha256: str,
) -> dict[str, Any]:
    return {
        "schema": _META_SCHEMA,
        "run_id": _compute_run_id(
            data_sha256,
            k,
            limit,
            engine_binary_sha256=engine_binary_sha256,
            models_sha256=models_sha256,
            retrieval_config_sha256=retrieval_config_sha256,
        ),
        "data_sha256": data_sha256,
        "k": k,
        "limit": limit,
        "engine_binary_sha256": engine_binary_sha256,
        "models_sha256": models_sha256,
        "retrieval_config_sha256": retrieval_config_sha256,
    }


def _load_done_qids(
    out_path: Path, expected_meta: dict[str, Any]
) -> tuple[set[str], int, int, int]:
    """Load already-scored question IDs for the exact matching run when --resume is passed."""
    done: set[str] = set()
    hits = scored = refused_total = 0
    if not out_path.exists() or out_path.stat().st_size == 0:
        return done, hits, scored, refused_total

    raw = out_path.read_bytes()
    lines = raw.splitlines(keepends=True)
    if not lines:
        return done, hits, scored, refused_total

    # Validate the first non-empty line is a matching run-metadata header.
    try:
        first = json.loads(lines[0].decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise SystemExit(
            f"Cannot --resume {out_path}: first line is not valid JSON run metadata ({exc})."
        ) from None
    meta = first.get("_meta") if isinstance(first, dict) else None
    if not isinstance(meta, dict) or meta.get("schema") != _META_SCHEMA:
        raise SystemExit(
            f"Cannot --resume {out_path}: missing or incompatible run metadata header "
            f"(refusing to mix runs)."
        )
    for key in _META_BINDING_KEYS:
        if meta.get(key) != expected_meta.get(key):
            raise SystemExit(
                f"Cannot --resume {out_path}: run mismatch on {key} "
                f"(file={meta.get(key)!r}, current={expected_meta.get(key)!r}). "
                f"Use a separate --out path or match binary, models, config, and --data/--k/--limit."
            )

    # Parse scored rows; if the very last line was truncated by a hard kill, truncate cleanly.
    valid_end = len(lines[0])
    for idx, raw_line in enumerate(lines[1:], start=1):
        stripped = raw_line.strip()
        if not stripped:
            valid_end += len(raw_line)
            continue
        try:
            row = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            if idx == len(lines) - 1:
                # Truncate torn final line back to the last complete newline boundary.
                with open(out_path, "r+b") as f:
                    f.truncate(valid_end)
                    f.flush()
                    os.fsync(f.fileno())
                break
            raise SystemExit(
                f"Cannot --resume {out_path}: corrupt JSON on line {idx + 1}."
            ) from None
        valid_end += len(raw_line)
        qid = row.get("question_id")
        if qid and qid not in done:
            done.add(qid)
            scored += 1
            hits += int(bool(row.get("hit")))
            refused_total += int(row.get("refused_credential_sessions", 0))
    return done, hits, scored, refused_total


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="longmemeval_s_cleaned.json from the LongMemEval release")
    ap.add_argument("--limit", type=int, default=20, help="Max questions to process (0 = all)")
    ap.add_argument("--k", type=int, default=10)
    ap.add_argument(
        "--out",
        default="retrieval.jsonl",
        help="Output JSONL path (use distinct paths for smoke vs full --resume runs)",
    )
    ap.add_argument("--resume", action="store_true", help="Resume from an existing --out JSONL file")
    args = ap.parse_args()

    data_path = Path(args.data)
    data_sha256 = _file_sha256(data_path)
    engine_binary_sha256 = _resolve_engine_binary_sha256()
    models_sha256 = _compute_models_sha256(os.environ)
    retrieval_config_sha256 = _compute_retrieval_config_sha256(args.k, os.environ)
    run_meta = _build_run_meta(
        data_sha256=data_sha256,
        k=args.k,
        limit=args.limit,
        engine_binary_sha256=engine_binary_sha256,
        models_sha256=models_sha256,
        retrieval_config_sha256=retrieval_config_sha256,
    )
    raw_items = json.load(open(data_path, encoding="utf-8"))
    items = raw_items if args.limit <= 0 else raw_items[: args.limit]
    out_path = Path(args.out)

    write_header = True
    if args.resume and out_path.exists() and out_path.stat().st_size > 0:
        done_qids, hits, scored, refused_total = _load_done_qids(out_path, run_meta)
        mode = "a"
        write_header = False
    else:
        done_qids, hits, scored, refused_total = set(), 0, 0, 0
        mode = "w"

    with open(out_path, mode, encoding="utf-8") as out:
        if write_header:
            out.write(json.dumps({"_meta": run_meta}) + "\n")
            out.flush()
        for n, item in enumerate(items, 1):
            qid = item["question_id"]
            gold = set(item.get("answer_session_ids") or [])
            if not gold or qid.endswith("_abs"):
                continue  # abstention questions have no gold session
            if qid in done_qids:
                continue
            t0 = time.time()
            refused_cred = 0
            with tempfile.TemporaryDirectory() as tmp, Memory(store=str(Path(tmp) / "q.store")) as mem:
                for sid, date, session in zip(
                    item["haystack_session_ids"],
                    item["haystack_dates"],
                    item["haystack_sessions"],
                ):
                    text = "\n".join(f"{t['role']}: {t['content']}" for t in session)
                    try:
                        mem.store(f"Date: {date}\n{text}", namespace=f"session/{sid}")
                    except EngineError as exc:
                        if "credential-shaped data refused" in str(exc):
                            # augmem's built-in secret guard refuses credential-shaped coding
                            # snippets in distractor haystack sessions; skip and count them.
                            refused_cred += 1
                            continue
                        raise
                ranked = [h.namespace.split("/", 1)[1] for h in mem.search(item["question"], k=args.k)]
            ok = bool(gold & set(ranked))
            hits += ok
            scored += 1
            refused_total += refused_cred
            done_qids.add(qid)
            row = {
                "question_id": qid,
                "gold": sorted(gold),
                "ranked": ranked,
                "hit": ok,
                "refused_credential_sessions": refused_cred,
            }
            out.write(json.dumps(row) + "\n")
            out.flush()
            extra = f" refused_cred={refused_cred}" if refused_cred else ""
            print(
                f"[{n}/{len(items)}] {qid} hit@{args.k}={ok} ({time.time() - t0:.0f}s){extra} running {hits}/{scored}",
                flush=True,
            )
    print(
        f"recall_any@{args.k}: {hits}/{scored} = {100.0 * hits / max(scored, 1):.2f}% "
        f"(refused_credential_sessions={refused_total})"
    )


if __name__ == "__main__":
    main()

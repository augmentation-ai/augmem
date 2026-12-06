"""$0, fully local LongMemEval-S *retrieval* check for augmem.

For each question it builds a fresh store from that question's haystack sessions,
asks the question, and records whether any gold evidence session is in the top-k.
No LLM, no API key, nothing leaves the machine. This measures retrieval recall,
NOT the end-to-end QA accuracy (which also needs a reader LLM and the official judge;
see README "Reproducing the benchmark").

    python bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 20 --k 10
    python bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 500 --k 10 --resume
"""
import argparse
import json
import tempfile
import time
from pathlib import Path

from augmem import Memory
from augmem.client import EngineError


def _load_done_qids(out_path: Path) -> tuple[set[str], int, int, int]:
    """Load already-scored question IDs when --resume is passed."""
    done: set[str] = set()
    hits = scored = refused_total = 0
    if not out_path.exists():
        return done, hits, scored, refused_total
    with open(out_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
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
    ap.add_argument("--out", default="retrieval.jsonl")
    ap.add_argument("--resume", action="store_true", help="Resume from an existing --out JSONL file")
    args = ap.parse_args()

    raw_items = json.load(open(args.data, encoding="utf-8"))
    items = raw_items if args.limit <= 0 else raw_items[: args.limit]
    out_path = Path(args.out)

    if args.resume:
        done_qids, hits, scored, refused_total = _load_done_qids(out_path)
        mode = "a"
    else:
        done_qids, hits, scored, refused_total = set(), 0, 0, 0
        mode = "w"

    with open(out_path, mode, encoding="utf-8") as out:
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

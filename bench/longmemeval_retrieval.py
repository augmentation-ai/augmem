"""$0, fully local LongMemEval-S *retrieval* check for augmem.

For each question it builds a fresh store from that question's haystack sessions,
asks the question, and records whether any gold evidence session is in the top-k.
No LLM, no API key, nothing leaves the machine. This measures retrieval recall,
NOT the end-to-end QA accuracy (which also needs a reader LLM and the official judge;
see README "Reproducing the benchmark").

    python bench/longmemeval_retrieval.py --data longmemeval_s_cleaned.json --limit 20 --k 10
"""
import argparse
import json
import tempfile
import time
from pathlib import Path

from augmem import Memory


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="longmemeval_s_cleaned.json from the LongMemEval release")
    ap.add_argument("--limit", type=int, default=20)
    ap.add_argument("--k", type=int, default=10)
    ap.add_argument("--out", default="retrieval.jsonl")
    args = ap.parse_args()

    items = json.load(open(args.data))[: args.limit]
    hits = scored = 0
    with open(args.out, "w") as out:
        for n, item in enumerate(items, 1):
            gold = set(item.get("answer_session_ids") or [])
            if not gold or item["question_id"].endswith("_abs"):
                continue  # abstention questions have no gold session
            t0 = time.time()
            with tempfile.TemporaryDirectory() as tmp, Memory(store=str(Path(tmp) / "q.store")) as mem:
                for sid, date, session in zip(item["haystack_session_ids"], item["haystack_dates"], item["haystack_sessions"]):
                    text = "\n".join(f"{t['role']}: {t['content']}" for t in session)
                    mem.store(f"Date: {date}\n{text}", namespace=f"session/{sid}")
                ranked = [h.namespace.split("/", 1)[1] for h in mem.search(item["question"], k=args.k)]
            ok = bool(gold & set(ranked))
            hits += ok
            scored += 1
            out.write(json.dumps({"question_id": item["question_id"], "gold": sorted(gold), "ranked": ranked, "hit": ok}) + "\n")
            print(f"[{n}/{len(items)}] {item['question_id']} hit@{args.k}={ok} ({time.time() - t0:.0f}s) running {hits}/{scored}")
    print(f"recall_any@{args.k}: {hits}/{scored} = {100.0 * hits / max(scored, 1):.2f}%")


if __name__ == "__main__":
    main()

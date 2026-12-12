#!/usr/bin/env python3
"""Standalone zero-dependency offline verifier for augmem public benchmark receipts.

Checks:
  1. Cryptographic integrity of bench/receipts/SHA256SUMS (all required files listed,
     no path traversal, no duplicate entries, no unhashed *.receipt.json files, and every
     digest matches the file bytes on disk).
  2. Schema, SHA-256 format, date format, exact Wilson 95% confidence interval math,
     split consistency, and open-core boundary disclosure for the deployed LongMemEval-S
     end-to-end QA receipt.
  3. Schema, live SHA-256 match against bench/longmemeval_retrieval.py, cross-receipt
     dataset SHA-256 consistency, exact check arithmetic, and open-core disclosure for
     the standalone public v0.1.0 retrieval receipt.
  4. Clean-room public compliance across bench/receipts/* and this verifier (no local
     home/server paths, no private/CGNAT IPv4 addresses or private domains, no
     credential-shaped tokens, and no restricted internal terms or marketing claims).

Usage:
    python3 bench/verify_receipts.py
    python3 bench/verify_receipts.py --json
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import ipaddress
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

WILSON_95_Z = 1.959963984540054
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

REQUIRED_SUMS_FILES = (
    "bench/longmemeval_retrieval.py",
    "bench/receipts/augmem-v0.1.0-public-retrieval.receipt.json",
    "bench/receipts/longmemeval-s-500-deployed-v10.receipt.json",
)

DEPLOYED_RECEIPT_REL = "bench/receipts/longmemeval-s-500-deployed-v10.receipt.json"
PUBLIC_RECEIPT_REL = "bench/receipts/augmem-v0.1.0-public-retrieval.receipt.json"
RETRIEVAL_SCRIPT_REL = "bench/longmemeval_retrieval.py"
SHA256SUMS_REL = "bench/receipts/SHA256SUMS"

# Clean-room structural patterns (generic, zero internal infrastructure leaked).
LOCAL_PATH_PATTERNS = (
    ("local_unix_path", re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users|srv|root)/[A-Za-z0-9._-]+")),
    ("local_windows_path", re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+")),
)
PRIVATE_DOMAIN_RE = re.compile(
    r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:ts\.net|internal|local)\b",
    re.IGNORECASE,
)
IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
CREDENTIAL_PATTERNS = (
    ("private_key_block", re.compile(r"-----BEGIN(?:\s+[A-Z0-9]+)*\s+PRIVATE\s+KEY-----")),
    ("api_key_sk", re.compile(r"(?<![A-Za-z0-9])sk-(?:ant-|proj-|or-v1-)?[A-Za-z0-9_-]{20,}")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9])(?:ghp_|gho_|github_pat_)[A-Za-z0-9_]{20,}")),
    ("hf_token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}")),
    ("aws_key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("google_key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{30,}")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])xox[bpa]-[A-Za-z0-9-]{20,}")),
)

# One-way SHA-256 digests of lowercase restricted internal tokens and marketing bigrams.
# Checking digests enforces clean-room hygiene without storing restricted strings in source.
DENYLIST_TOKEN_SHA256: frozenset[str] = frozenset(
    {
        "28656e2d38ed71d240ab09a56e28655725356133dad2ab63dbcb2fd1f533b48b",
        "2bf548d8056029c73e6e28132d19a3a277a49daf32b1c1ba7b0b7fc7e78bf5cd",
        "2d16203597c5a488e6fa380229bf2df664c236c83cee80b9ef96822c07f2fb58",
        "37592da4ef63b456fd7669ca1f107c2a413ad71265baa9c21615d3503548db73",
        "382a803dcc0de9618b141c904dde30f933985956df74ce7fd9886494c7a35a60",
        "418673e084cd2ca2c9ef1070c0a1f1f0013f82504cb4cef4d34a51e95ba9bcee",
        "64b68c9e035d65e0046638003c170901813fb78972131a8888b909402a40aa37",
        "6806f86a17f0ae04d4ad43168fcdd0651c0fe99108b992f5ac398fd6bf235331",
        "6a06691c61e69c68ecd1ab4465751c6a48d2c1382d5a2861ceaf326cfcb9233b",
        "713824a0429ee5517687e87f591c58253dc5ca78236aabe0f6c9e2da7c27786b",
        "73e71343348496f08845be330087e596de48fb66548b326a2c699b9bae9ee5c4",
        "768e0fa81cb639e8ff44dd29522061f0bb154512eeedc42495588659cb1bf790",
        "7f871cbf905f6e0cd598b11609f33f609e60a61892ac6b37e80cf1de282ee367",
        "9cad66723ea7e3c9af89c0664e03c40fcfee95014fef070c8461751006cb75bd",
        "9e66a118b9a0fb8cada5eb0f357806a21cc067fa4b9d9f76eb9773a24e022438",
        "add43a9c8c736b50c110e712fb54331421e0bd545d55a131996b0378670a4bf6",
        "df5e69a6000eaee68a8f7f7baa620ac6401fef79ba563ff7acec9d4ecef7888b",
        "fe07ac540eefe6b314033fa2b6313f55ce535baad7118fb13c1d3ba7dcab71ce",
    }
)

DENYLIST_BIGRAM_SHA256: frozenset[str] = frozenset(
    {
        "2afd5aa36ab2929de4ae7211f5711e0db3b73e3de854a4620fd1752b896cda6c",
        "5026c8c6ab8f6c89f3413ca844c623dd794365d4583326121bb893b6bcac7565",
        "57b9ec830c41936f9f1d598fa1f10e16484a6b14da44ebe253a4c2c343d00346",
        "842b849f54cf4ca662c6e2c0f5dfccf0933026d2b5c8c7d825a6f5ad1ea8cbfa",
        "cb4053e6da68e6758d890810bf72775cfd83b5c0e78b37e76ae32fc237f41b04",
        "e297a82ad3fa0de9b4dc697f54576252fda28bb963cf55ba782d4745f2c610f3",
    }
)

TOKEN_COMPOUND_RE = re.compile(r"#?[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*")
TOKEN_SIMPLE_RE = re.compile(r"#?[A-Za-z0-9_]+")
WORD_RE = re.compile(r"[A-Za-z]+")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def wilson_ci_pct(correct: int, total: int, z: float = WILSON_95_Z) -> tuple[float, float]:
    if not isinstance(correct, int) or isinstance(correct, bool):
        raise ValueError("correct must be an int")
    if not isinstance(total, int) or isinstance(total, bool) or total <= 0:
        raise ValueError("total must be a positive int")
    if correct < 0 or correct > total:
        raise ValueError("correct must satisfy 0 <= correct <= total")
    p = correct / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total) / denom
    lo = max(0.0, center - half) * 100.0
    hi = min(1.0, center + half) * 100.0
    return round(lo, 2), round(hi, 2)


def is_valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.match(value))


def is_valid_iso_date(value: Any) -> bool:
    if not isinstance(value, str) or not ISO_DATE_RE.match(value):
        return False
    try:
        datetime.date.fromisoformat(value)
        return True
    except ValueError:
        return False


def _is_private_or_cgnat_ipv4(ip_text: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_text)
    except ValueError:
        return False
    if addr.is_loopback:
        return False
    octets = addr.packed
    is_cgnat = octets[0] == 100 and 64 <= octets[1] <= 127
    return addr.is_private or is_cgnat or addr.is_link_local


def verify_sha256sums(root: Path) -> tuple[list[str], dict[str, str]]:
    errors: list[str] = []
    verified_hashes: dict[str, str] = {}
    sums_path = root / SHA256SUMS_REL
    if not sums_path.is_file():
        return [f"Missing {SHA256SUMS_REL}"], verified_hashes

    resolved_root = root.resolve()
    seen: set[str] = set()
    raw_lines = sums_path.read_text(encoding="utf-8").splitlines()
    for lineno, raw in enumerate(raw_lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([0-9a-f]{64})\s+\*?(.+)$", line)
        if not m:
            errors.append(f"{SHA256SUMS_REL}:{lineno}: malformed SHA256SUMS entry")
            continue
        expected_hash, rel_str = m.group(1), m.group(2).strip()
        rel_path = Path(rel_str)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            errors.append(f"{SHA256SUMS_REL}:{lineno}: disallowed path traversal: {rel_str}")
            continue
        posix_rel = rel_path.as_posix()
        if posix_rel in seen:
            errors.append(f"{SHA256SUMS_REL}:{lineno}: duplicate entry: {posix_rel}")
            continue
        seen.add(posix_rel)
        target = root / posix_rel
        try:
            resolved_target = target.resolve()
            resolved_target.relative_to(resolved_root)
        except (OSError, ValueError):
            errors.append(f"{SHA256SUMS_REL}:{lineno}: path escapes repository root: {posix_rel}")
            continue
        if not target.is_file():
            errors.append(f"{SHA256SUMS_REL}:{lineno}: referenced file missing: {posix_rel}")
            continue
        actual_hash = sha256_file(target)
        if actual_hash != expected_hash:
            errors.append(
                f"{SHA256SUMS_REL}:{lineno}: hash mismatch for {posix_rel} "
                f"(expected {expected_hash}, got {actual_hash})"
            )
            continue
        verified_hashes[posix_rel] = actual_hash

    for req in REQUIRED_SUMS_FILES:
        if req not in seen:
            errors.append(f"{SHA256SUMS_REL}: missing required file entry {req}")

    receipts_dir = root / "bench" / "receipts"
    if receipts_dir.is_dir():
        for p in sorted(receipts_dir.glob("*.receipt.json")):
            rel = p.relative_to(root).as_posix()
            if rel not in seen:
                errors.append(f"{SHA256SUMS_REL}: unhashed receipt file present: {rel}")

    return errors, verified_hashes


def _require_dict(obj: Any, name: str, errors: list[str]) -> dict[str, Any]:
    if not isinstance(obj, dict):
        errors.append(f"{name}: expected JSON object")
        return {}
    return obj


def _check_sha256_field(parent: dict[str, Any], key: str, label: str, errors: list[str]) -> str | None:
    val = parent.get(key)
    if not is_valid_sha256(val):
        errors.append(f"{label}.{key}: invalid or missing lowercase 64-hex SHA-256")
        return None
    return val


def verify_deployed_receipt(root: Path) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    path = root / DEPLOYED_RECEIPT_REL
    if not path.is_file():
        return [f"Missing {DEPLOYED_RECEIPT_REL}"], {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"{DEPLOYED_RECEIPT_REL}: invalid JSON: {exc}"], {}

    data = _require_dict(data, DEPLOYED_RECEIPT_REL, errors)
    if data.get("schema_version") != "augmem-benchmark-receipt/v1":
        errors.append(f"{DEPLOYED_RECEIPT_REL}: unsupported schema_version")
    if data.get("receipt_id") != "lme-s-500-v10-official":
        errors.append(f"{DEPLOYED_RECEIPT_REL}: unexpected receipt_id")
    if data.get("scope") != "deployed-end-to-end-qa":
        errors.append(f"{DEPLOYED_RECEIPT_REL}: unexpected scope")

    bench = _require_dict(data.get("benchmark"), "deployed.benchmark", errors)
    _check_sha256_field(bench, "dataset_sha256", "deployed.benchmark", errors)
    if bench.get("question_count") != 500:
        errors.append("deployed.benchmark.question_count: expected 500")

    timeline = _require_dict(data.get("timeline"), "deployed.timeline", errors)
    for k in ("graded_date_cst", "graded_date_utc", "sealed_date_cst"):
        if not is_valid_iso_date(timeline.get(k)):
            errors.append(f"deployed.timeline.{k}: expected valid YYYY-MM-DD date")

    grader = _require_dict(data.get("grader"), "deployed.grader", errors)
    _check_sha256_field(grader, "sha256", "deployed.grader", errors)
    if grader.get("script") != "evaluate_qa.py":
        errors.append("deployed.grader.script: expected evaluate_qa.py")
    if grader.get("unmodified") is not True or grader.get("edits") != 0:
        errors.append("deployed.grader: must record unmodified=true and edits=0")
    if grader.get("judge_model") != "gpt-4o-2024-08-06":
        errors.append("deployed.grader.judge_model: expected gpt-4o-2024-08-06")
    if grader.get("scored_questions") != 500 or grader.get("errors") != 0:
        errors.append("deployed.grader: expected scored_questions=500 and errors=0")

    artifacts = _require_dict(data.get("artifacts"), "deployed.artifacts", errors)
    _check_sha256_field(artifacts, "retrieval_jsonl_sha256", "deployed.artifacts", errors)
    _check_sha256_field(artifacts, "judge_output_jsonl_sha256", "deployed.artifacts", errors)
    if artifacts.get("contents_included_in_repo") is not False:
        errors.append("deployed.artifacts.contents_included_in_repo: expected false")

    results = _require_dict(data.get("results"), "deployed.results", errors)
    correct = results.get("correct")
    total = results.get("total")
    acc = results.get("accuracy_pct")
    if not (isinstance(correct, int) and not isinstance(correct, bool) and isinstance(total, int) and not isinstance(total, bool) and total > 0):
        errors.append("deployed.results: correct and total must be valid integers")
    else:
        if total != 500 or grader.get("scored_questions") != total:
            errors.append("deployed.results.total: must equal 500 and match grader.scored_questions")
        expected_acc = round(100.0 * correct / total, 2)
        if not isinstance(acc, (int, float)) or abs(float(acc) - expected_acc) > 1e-9:
            errors.append(
                f"deployed.results.accuracy_pct: expected {expected_acc} for {correct}/{total}, got {acc}"
            )
        ci = _require_dict(results.get("wilson_95_ci_pct"), "deployed.results.wilson_95_ci_pct", errors)
        try:
            exp_lo, exp_hi = wilson_ci_pct(correct, total)
        except ValueError as exc:
            errors.append(f"deployed.results.wilson_95_ci_pct: {exc}")
        else:
            if ci.get("low") != exp_lo or ci.get("high") != exp_hi:
                errors.append(
                    f"deployed.results.wilson_95_ci_pct: expected [{exp_lo}, {exp_hi}] "
                    f"for {correct}/{total}, got [{ci.get('low')}, {ci.get('high')}]"
                )

    split = _require_dict(results.get("split_disclosure"), "deployed.results.split_disclosure", errors)
    dev_q = split.get("development_questions")
    held_q = split.get("held_out_questions")
    held_c = split.get("held_out_correct")
    if all(isinstance(v, int) and not isinstance(v, bool) for v in (dev_q, held_q, held_c)):
        if isinstance(total, int) and dev_q + held_q != total:
            errors.append(f"deployed.results.split_disclosure: {dev_q} + {held_q} != {total}")
        exp_held_acc = round(100.0 * held_c / held_q, 2)
        if split.get("held_out_accuracy_pct") != exp_held_acc:
            errors.append(
                f"deployed.results.split_disclosure.held_out_accuracy_pct: "
                f"expected {exp_held_acc}, got {split.get('held_out_accuracy_pct')}"
            )
        held_ci = _require_dict(
            split.get("held_out_wilson_95_ci_pct"),
            "deployed.results.split_disclosure.held_out_wilson_95_ci_pct",
            errors,
        )
        exp_hlo, exp_hhi = wilson_ci_pct(held_c, held_q)
        if held_ci.get("low") != exp_hlo or held_ci.get("high") != exp_hhi:
            errors.append(
                f"deployed.results.split_disclosure.held_out_wilson_95_ci_pct: "
                f"expected [{exp_hlo}, {exp_hhi}], got [{held_ci.get('low')}, {held_ci.get('high')}]"
            )
    else:
        errors.append("deployed.results.split_disclosure: missing integer split counts")

    disclosure = _require_dict(data.get("open_core_disclosure"), "deployed.open_core_disclosure", errors)
    if disclosure.get("public_v010_reproduces_this_score") is not False:
        errors.append("deployed.open_core_disclosure.public_v010_reproduces_this_score: must be false")
    if disclosure.get("uses_proprietary_encoder_adapter") is not True:
        errors.append("deployed.open_core_disclosure.uses_proprietary_encoder_adapter: must be true")
    summary = disclosure.get("summary")
    if not isinstance(summary, str) or "adapter" not in summary.lower() or "not" not in summary.lower():
        errors.append("deployed.open_core_disclosure.summary: must clearly disclose the excluded adapter boundary")

    return errors, data


def verify_public_receipt(root: Path, deployed_data: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
    errors: list[str] = []
    path = root / PUBLIC_RECEIPT_REL
    if not path.is_file():
        return [f"Missing {PUBLIC_RECEIPT_REL}"], {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"{PUBLIC_RECEIPT_REL}: invalid JSON: {exc}"], {}

    data = _require_dict(data, PUBLIC_RECEIPT_REL, errors)
    if data.get("schema_version") != "augmem-benchmark-receipt/v1":
        errors.append(f"{PUBLIC_RECEIPT_REL}: unsupported schema_version")
    if data.get("receipt_id") != "augmem-v0.1.0-public-retrieval":
        errors.append(f"{PUBLIC_RECEIPT_REL}: unexpected receipt_id")
    if data.get("scope") != "standalone-public-binary-retrieval":
        errors.append(f"{PUBLIC_RECEIPT_REL}: unexpected scope")

    release = _require_dict(data.get("release"), "public.release", errors)
    if release.get("version") != "v0.1.0":
        errors.append("public.release.version: expected v0.1.0")
    if release.get("idle_ram_mb") != 0:
        errors.append("public.release.idle_ram_mb: expected 0")
    if release.get("uses_proprietary_encoder_adapter") is not False:
        errors.append("public.release.uses_proprietary_encoder_adapter: must be false")
    if release.get("llm_calls_in_retrieval_path") != 0:
        errors.append("public.release.llm_calls_in_retrieval_path: expected 0")
    if release.get("api_cost_usd") != 0.0:
        errors.append("public.release.api_cost_usd: expected 0.0")

    harness = _require_dict(data.get("harness"), "public.harness", errors)
    if harness.get("script_path") != RETRIEVAL_SCRIPT_REL:
        errors.append(f"public.harness.script_path: expected {RETRIEVAL_SCRIPT_REL}")
    pinned_script_sha = _check_sha256_field(harness, "script_sha256", "public.harness", errors)
    if harness.get("current_script_sha256") is not None:
        pinned_script_sha = _check_sha256_field(harness, "current_script_sha256", "public.harness", errors)
    pinned_dataset_sha = _check_sha256_field(harness, "dataset_sha256", "public.harness", errors)

    script_file = root / RETRIEVAL_SCRIPT_REL
    if not script_file.is_file():
        errors.append(f"Missing {RETRIEVAL_SCRIPT_REL}")
    elif pinned_script_sha is not None:
        live_script_sha = sha256_file(script_file)
        if live_script_sha != pinned_script_sha:
            errors.append(
                f"public.harness.script_sha256 mismatch with {RETRIEVAL_SCRIPT_REL} on disk "
                f"(receipt={pinned_script_sha}, disk={live_script_sha})"
            )

    deployed_dataset_sha = (deployed_data.get("benchmark") or {}).get("dataset_sha256")
    if pinned_dataset_sha and deployed_dataset_sha and pinned_dataset_sha != deployed_dataset_sha:
        errors.append("public.harness.dataset_sha256 does not match deployed.benchmark.dataset_sha256")

    repro_cmds = harness.get("reproduction_commands")
    if not isinstance(repro_cmds, list) or not any("longmemeval_retrieval.py" in str(c) for c in repro_cmds):
        errors.append("public.harness.reproduction_commands: must include longmemeval_retrieval.py command")

    checks = _require_dict(data.get("checks"), "public.checks", errors)
    qs = _require_dict(checks.get("quickstart"), "public.checks.quickstart", errors)
    if qs.get("passed") != 3 or qs.get("total") != 3 or qs.get("status") != "PASS":
        errors.append("public.checks.quickstart: expected 3/3 PASS")

    seq = _require_dict(checks.get("sequential_10q"), "public.checks.sequential_10q", errors)
    for prefix in ("recall_any", "recall_all"):
        hits = seq.get(f"{prefix}_hits")
        tot = seq.get(f"{prefix}_total")
        pct = seq.get(f"{prefix}_pct")
        if not (isinstance(hits, int) and isinstance(tot, int) and tot > 0):
            errors.append(f"public.checks.sequential_10q.{prefix}: missing integer hits/total")
        elif pct != round(100.0 * hits / tot, 2):
            errors.append(f"public.checks.sequential_10q.{prefix}_pct: arithmetic mismatch")
    p50 = seq.get("latency_p50_seconds")
    p95 = seq.get("latency_p95_seconds")
    if not (isinstance(p50, (int, float)) and isinstance(p95, (int, float)) and 0 < p50 <= p95):
        errors.append("public.checks.sequential_10q: expected 0 < latency_p50_seconds <= latency_p95_seconds")

    par = _require_dict(checks.get("parallel_8_worker_slice"), "public.checks.parallel_8_worker_slice", errors)
    par_hits = par.get("recall_any_hits")
    par_tot = par.get("recall_any_total")
    par_pct = par.get("recall_any_pct")
    if not (isinstance(par_hits, int) and isinstance(par_tot, int) and par_tot > 0):
        errors.append("public.checks.parallel_8_worker_slice: missing integer recall_any_hits/total")
    else:
        if par_pct != round(100.0 * par_hits / par_tot, 2):
            errors.append("public.checks.parallel_8_worker_slice.recall_any_pct: arithmetic mismatch")
        by_cat = _require_dict(par.get("by_category"), "public.checks.parallel_8_worker_slice.by_category", errors)
        cat_hits = sum(int(v.get("hits", -1)) for v in by_cat.values() if isinstance(v, dict))
        cat_tot = sum(int(v.get("total", -1)) for v in by_cat.values() if isinstance(v, dict))
        if not by_cat or cat_hits != par_hits or cat_tot != par_tot:
            errors.append(
                f"public.checks.parallel_8_worker_slice.by_category sum ({cat_hits}/{cat_tot}) "
                f"does not equal total ({par_hits}/{par_tot})"
            )
    flushed = _require_dict(
        par.get("flushed_jsonl_subset_recall_all"),
        "public.checks.parallel_8_worker_slice.flushed_jsonl_subset_recall_all",
        errors,
    )
    fh, ft, fp = flushed.get("hits"), flushed.get("total"), flushed.get("pct")
    if not (isinstance(fh, int) and isinstance(ft, int) and ft > 0) or fp != round(100.0 * fh / ft, 2):
        errors.append("public.checks.parallel_8_worker_slice.flushed_jsonl_subset_recall_all: arithmetic mismatch")
    if par.get("refused_credential_gold_sessions") != 0:
        errors.append("public.checks.parallel_8_worker_slice.refused_credential_gold_sessions: expected 0")

    disclosure = _require_dict(data.get("open_core_disclosure"), "public.open_core_disclosure", errors)
    if disclosure.get("public_v010_reproduces_this_score") is not True:
        errors.append("public.open_core_disclosure.public_v010_reproduces_this_score: expected true")
    if disclosure.get("is_retrieval_only") is not True:
        errors.append("public.open_core_disclosure.is_retrieval_only: expected true")

    return errors, data


def scan_text_clean_room(
    text: str,
    label: str,
    *,
    extra_denylist_token_sha256: frozenset[str] = frozenset(),
    extra_denylist_bigram_sha256: frozenset[str] = frozenset(),
) -> list[str]:
    findings: list[str] = []
    token_deny = DENYLIST_TOKEN_SHA256 | extra_denylist_token_sha256
    bigram_deny = DENYLIST_BIGRAM_SHA256 | extra_denylist_bigram_sha256

    for lineno, line in enumerate(text.splitlines(), 1):
        for rule_name, pat in LOCAL_PATH_PATTERNS:
            if pat.search(line):
                findings.append(f"{label}:{lineno}: clean-room violation ({rule_name})")
        if PRIVATE_DOMAIN_RE.search(line):
            findings.append(f"{label}:{lineno}: clean-room violation (private_domain)")
        for m in IPV4_RE.finditer(line):
            if _is_private_or_cgnat_ipv4(m.group(1)):
                findings.append(f"{label}:{lineno}: clean-room violation (private_or_cgnat_ip)")
        for rule_name, pat in CREDENTIAL_PATTERNS:
            if pat.search(line):
                findings.append(f"{label}:{lineno}: clean-room violation ({rule_name})")

        tokens = set(TOKEN_COMPOUND_RE.findall(line)) | set(TOKEN_SIMPLE_RE.findall(line))
        for tok in tokens:
            if sha256_text(tok.lower()) in token_deny:
                findings.append(f"{label}:{lineno}: clean-room violation (restricted_term)")
                break

        words = [w.lower() for w in WORD_RE.findall(line)]
        for i in range(len(words) - 1):
            if sha256_text(f"{words[i]} {words[i + 1]}") in bigram_deny:
                findings.append(f"{label}:{lineno}: clean-room violation (restricted_phrase)")
                break

    return findings


def verify_clean_room(
    root: Path,
    *,
    extra_denylist_token_sha256: frozenset[str] = frozenset(),
    extra_denylist_bigram_sha256: frozenset[str] = frozenset(),
) -> list[str]:
    findings: list[str] = []
    receipts_dir = root / "bench" / "receipts"
    targets: list[Path] = []
    if receipts_dir.is_dir():
        targets.extend(sorted(p for p in receipts_dir.rglob("*") if p.is_file()))
    verifier_path = root / "bench" / "verify_receipts.py"
    if verifier_path.is_file():
        targets.append(verifier_path)
    for path in targets:
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        findings.extend(
            scan_text_clean_room(
                text,
                rel,
                extra_denylist_token_sha256=extra_denylist_token_sha256,
                extra_denylist_bigram_sha256=extra_denylist_bigram_sha256,
            )
        )
    return findings


def verify_all(
    root: Path,
    *,
    extra_denylist_token_sha256: frozenset[str] = frozenset(),
    extra_denylist_bigram_sha256: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    sums_errors, verified_hashes = verify_sha256sums(root)
    deployed_errors, deployed_data = verify_deployed_receipt(root)
    public_errors, public_data = verify_public_receipt(root, deployed_data)
    clean_room_errors = verify_clean_room(
        root,
        extra_denylist_token_sha256=extra_denylist_token_sha256,
        extra_denylist_bigram_sha256=extra_denylist_bigram_sha256,
    )

    all_errors = sums_errors + deployed_errors + public_errors + clean_room_errors
    return {
        "ok": len(all_errors) == 0,
        "root": root.name,
        "verified_files": len(verified_hashes),
        "hashes": verified_hashes,
        "checks": {
            "sha256sums": {"ok": len(sums_errors) == 0, "errors": sums_errors},
            "deployed_receipt": {"ok": len(deployed_errors) == 0, "errors": deployed_errors},
            "public_receipt": {"ok": len(public_errors) == 0, "errors": public_errors},
            "clean_room": {"ok": len(clean_room_errors) == 0, "errors": clean_room_errors},
        },
        "summary": {
            "deployed_score": (
                f"{deployed_data['results']['correct']}/{deployed_data['results']['total']} "
                f"({deployed_data['results']['accuracy_pct']:.2f}%, "
                f"95% Wilson CI {deployed_data['results']['wilson_95_ci_pct']['low']:.2f}%-"
                f"{deployed_data['results']['wilson_95_ci_pct']['high']:.2f}%)"
                if isinstance(deployed_data.get("results"), dict)
                and "correct" in deployed_data["results"]
                and "total" in deployed_data["results"]
                and isinstance(deployed_data["results"].get("wilson_95_ci_pct"), dict)
                else "unavailable"
            ),
            "public_retrieval_script_sha256": (public_data.get("harness") or {}).get("script_sha256"),
        },
        "errors": all_errors,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline verifier for augmem public benchmark receipts.")
    ap.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to the augmem repository root (default: parent of bench/).",
    )
    ap.add_argument("--json", action="store_true", help="Print machine-readable JSON report.")
    ap.add_argument("--quiet", action="store_true", help="Suppress stdout on PASS.")
    args = ap.parse_args(argv)

    report = verify_all(args.root)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    elif not args.quiet or not report["ok"]:
        if report["ok"]:
            print(f"PASS: verified {report['verified_files']} hashed files and all receipt/clean-room checks.")
            print(f"  Historical hosted LongMemEval-S QA: {report['summary']['deployed_score']}")
            print(f"  Public retrieval harness SHA-256: {report['summary']['public_retrieval_script_sha256']}")
        else:
            print(f"FAIL: {len(report['errors'])} verification error(s):", file=sys.stderr)
            for err in report["errors"]:
                print(f"  - {err}", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

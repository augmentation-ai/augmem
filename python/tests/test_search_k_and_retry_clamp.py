"""Hermetic unit tests for Memory.search() k validation (P2-2) and Memory.store() retry_after_s clamp (P3-3)."""
from __future__ import annotations

import unittest
from unittest import mock

from augmem import client as augmem_client
from augmem.client import BOOTSTRAP_NAMESPACE, Memory, _clamp_retry_after, _validate_search_k


def _make_stub_memory() -> Memory:
    """Create a Memory instance without spawning an engine process."""
    return Memory.__new__(Memory)


class TestSearchKValidation(unittest.TestCase):
    def test_rejects_zero_negative_bool_and_non_int_before_request(self) -> None:
        mem = _make_stub_memory()
        calls = []

        def fail_request(*args, **kwargs):
            calls.append((args, kwargs))
            raise AssertionError("_request must not be called for invalid k")

        mem._request = fail_request  # type: ignore[method-assign]

        for bad_k in (0, -1, -5, -100, True, False, 1.5, 0.0, "5", None, [1]):
            with self.subTest(k=bad_k):
                with self.assertRaisesRegex(ValueError, r"^k must be an integer >= 1$"):
                    mem.search("hello", k=bad_k)  # type: ignore[arg-type]
        self.assertEqual(calls, [])

    def test_validate_helper_accepts_positive_ints(self) -> None:
        self.assertEqual(_validate_search_k(1), 1)
        self.assertEqual(_validate_search_k(50), 50)

    def test_valid_k_caps_returned_hits_and_skips_bootstrap(self) -> None:
        mem = _make_stub_memory()
        seen_paths = []
        nodes = {
            1: {"namespace": BOOTSTRAP_NAMESPACE, "content": "bootstrap"},
            2: {"namespace": "work/notes", "content": "first"},
            3: {"namespace": "work/notes", "content": "second"},
            4: {"namespace": "work/notes", "content": "third"},
        }

        def fake_request(method, path, *args, **kwargs):
            seen_paths.append((method, path))
            if path.startswith("/query?"):
                return [{"id": 1, "score": 0.99}, {"id": 2, "score": 0.9}, {"id": 3, "score": 0.8}, {"id": 4, "score": 0.7}]
            raise AssertionError(f"unexpected path: {path}")

        mem._request = fake_request  # type: ignore[method-assign]
        mem.retrieve = lambda node_id: augmem_client.Record.from_payload(nodes[int(node_id)], fallback_id=node_id)  # type: ignore[method-assign]

        hits = mem.search("hello", k=2, namespace="work")
        self.assertEqual(len(hits), 2)
        self.assertEqual([h.id for h in hits], [2, 3])
        self.assertEqual(seen_paths, [("GET", "/query?q=hello&k=3&ns=work")])


class TestStoreRetryAfterClamp(unittest.TestCase):
    def test_clamp_helper_boundaries_and_fallbacks(self) -> None:
        # Invalid, boolean, negative, NaN, and Inf all fall back safely to 1.0.
        for bad in (None, True, False, "abc", {}, [], -0.5, -0.0001, -100, float("nan"), float("inf"), float("-inf")):
            with self.subTest(raw=bad):
                self.assertEqual(_clamp_retry_after(bad), 1.0)
        # Small non-negative values clamp up to 0.05.
        for tiny in (0, 0.0, -0.0, 0.001, 0.049, "0.01"):
            with self.subTest(raw=tiny):
                self.assertEqual(_clamp_retry_after(tiny), 0.05)
        # In-range numeric values pass through accurately.
        self.assertEqual(_clamp_retry_after(0.05), 0.05)
        self.assertEqual(_clamp_retry_after(0.75), 0.75)
        self.assertEqual(_clamp_retry_after("2.5"), 2.5)
        self.assertEqual(_clamp_retry_after(10.0), 10.0)
        # Large values clamp down to 10.0.
        for huge in (10.1, 60, 999999.0, "120"):
            with self.subTest(raw=huge):
                self.assertEqual(_clamp_retry_after(huge), 10.0)

    def test_store_loop_survives_hostile_retry_after_values_without_crashing(self) -> None:
        mem = _make_stub_memory()
        replies = [
            {"retryable": True, "saved": False, "retry_after_s": -0.5},
            {"retryable": True, "saved": False, "retry_after_s": float("nan")},
            {"retryable": True, "saved": False, "retry_after_s": float("inf")},
            {"retryable": True, "saved": False, "retry_after_s": "bogus"},
            {"retryable": True, "saved": False, "retry_after_s": 0.001},
            {"retryable": True, "saved": False, "retry_after_s": 999.0},
            {"retryable": True, "saved": False, "retry_after_s": 1.25},
            {"saved": True, "id": 42},
        ]
        idx = {"n": 0}

        def fake_request(method, path, body=None, **kwargs):
            self.assertEqual(method, "POST")
            self.assertEqual(path, "/save")
            out = replies[idx["n"]]
            idx["n"] += 1
            return out

        mem._request = fake_request  # type: ignore[method-assign]
        sleeps = []
        with mock.patch.object(augmem_client.time, "sleep", side_effect=sleeps.append):
            receipt = mem.store("remember this", retries=10)

        self.assertEqual(receipt.raw, {"saved": True, "id": 42})
        self.assertEqual(sleeps, [1.0, 1.0, 1.0, 1.0, 0.05, 10.0, 1.25])


if __name__ == "__main__":
    unittest.main()

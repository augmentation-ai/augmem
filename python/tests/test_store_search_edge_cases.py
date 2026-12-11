"""Hermetic tests for Memory.store() retry edges and Memory.search() on a retryable error reply (0.3.1 release audit)."""
from __future__ import annotations

import unittest
from unittest import mock

from augmem import client as augmem_client
from augmem.client import EngineError, Memory


def _stub() -> Memory:
    return Memory.__new__(Memory)


WARMING = {"saved": False, "retryable": True, "reason": "warming_up", "retry_after_s": 900}


class TestStoreRetryEdges(unittest.TestCase):
    def test_retries_below_one_is_a_clear_value_error_before_any_request(self) -> None:
        mem = _stub()
        mem._request = mock.Mock(side_effect=AssertionError("no request for invalid retries"))  # type: ignore[method-assign]
        for bad in (0, -1, True, 1.5, None, "3"):
            with self.subTest(retries=bad):
                with self.assertRaisesRegex(ValueError, r"^retries must be an integer >= 1$"):
                    mem.store("hello", retries=bad)  # type: ignore[arg-type]
        mem._request.assert_not_called()

    def test_no_sleep_after_the_last_attempt(self) -> None:
        mem = _stub()
        mem._request = mock.Mock(return_value=dict(WARMING))  # type: ignore[method-assign]
        with mock.patch.object(augmem_client.time, "sleep") as sleep:
            with self.assertRaises(EngineError):
                mem.store("hello", retries=3)
        self.assertEqual(mem._request.call_count, 3)
        self.assertEqual(sleep.call_count, 2, "sleeps only between attempts")
        for call in sleep.call_args_list:
            self.assertLessEqual(call.args[0], 10.0, "engine-supplied wait stays clamped")

    def test_single_attempt_never_sleeps(self) -> None:
        mem = _stub()
        mem._request = mock.Mock(return_value=dict(WARMING))  # type: ignore[method-assign]
        with mock.patch.object(augmem_client.time, "sleep") as sleep:
            with self.assertRaises(EngineError):
                mem.store("hello", retries=1)
        sleep.assert_not_called()

    def test_success_after_a_retry_returns_the_receipt(self) -> None:
        mem = _stub()
        ok = {"saved": True, "id": 7}
        mem._request = mock.Mock(side_effect=[dict(WARMING), ok])  # type: ignore[method-assign]
        with mock.patch.object(augmem_client.time, "sleep"):
            self.assertEqual(mem.store("hello", retries=5).raw, ok)


class TestHugeIntegerRetryAfter(unittest.TestCase):
    """A JSON integer can exceed float range (float(10**309) raises OverflowError, not ValueError)."""

    def test_clamp_bounds_huge_integers_instead_of_raising(self) -> None:
        self.assertEqual(augmem_client._clamp_retry_after(10**309), 10.0)
        self.assertEqual(augmem_client._clamp_retry_after(-(10**309)), 1.0)
        self.assertEqual(augmem_client._clamp_retry_after(3), 3.0)

    def test_store_reaches_the_next_attempt_after_a_huge_integer_wait(self) -> None:
        mem = _stub()
        ok = {"saved": True, "id": 9}
        huge = {"saved": False, "retryable": True, "reason": "warming_up", "retry_after_s": 10**309}
        mem._request = mock.Mock(side_effect=[huge, ok])  # type: ignore[method-assign]
        with mock.patch.object(augmem_client.time, "sleep") as sleep:
            self.assertEqual(mem.store("hello", retries=2).raw, ok)
        self.assertEqual(mem._request.call_count, 2)
        sleep.assert_called_once_with(10.0)


class TestSearchOnRetryableError(unittest.TestCase):
    def test_retryable_error_dict_from_query_raises_instead_of_iterating_keys(self) -> None:
        mem = _stub()
        mem._request = mock.Mock(return_value={"retryable": True, "reason": "warming_up", "error": "warming up"})  # type: ignore[method-assign]
        mem.retrieve = mock.Mock(side_effect=AssertionError("no retrieve on an error reply"))  # type: ignore[method-assign]
        with self.assertRaisesRegex(EngineError, "warming_up"):
            mem.search("hello", k=3)
        mem.retrieve.assert_not_called()


if __name__ == "__main__":
    unittest.main()

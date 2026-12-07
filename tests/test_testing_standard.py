"""Offline stdlib-only unit tests for the BIONZ Verification & Test Standard (`src.a6400.testing`)."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from src.a6400.testing import (
    BinaryPin,
    InvariantRule,
    InvariantSuite,
    Prediction,
    PredictionStatus,
    ReadOnlyVerdict,
    SimTransport,
    StateCase,
    UnexpectedActionError,
    VerdictLevel,
    assert_putback_exact,
    build_foreign_body_cases,
    check_rbuf_header,
    check_uptime_monotonic,
    evaluate_predictions,
    redact_private_fields,
    run_state_matrix,
    verify_all_pins,
)


class TestVerdictAndPins(unittest.TestCase):
    def test_binary_pin_validates_sha256_and_size_fail_closed(self) -> None:
        payload = b"LIRO-test-payload"
        digest = hashlib.sha256(payload).hexdigest()
        pin = BinaryPin("helper.so", digest, min_size=4, max_size=64)

        ok, msg = pin.verify_bytes(payload)
        self.assertTrue(ok, msg)

        ok_bad_hash, _ = pin.verify_bytes(b"LIRO-test-tamperd")
        self.assertFalse(ok_bad_hash)

        ok_too_small, _ = pin.verify_bytes(b"ab")
        self.assertFalse(ok_too_small)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "helper.so"
            self.assertFalse(pin.verify_path(p)[0])
            p.write_bytes(payload)
            self.assertTrue(pin.verify_path(p)[0])

        all_ok, msgs = verify_all_pins([(pin, payload), (pin, b"wrong")])
        self.assertFalse(all_ok)
        self.assertEqual(len(msgs), 2)

    def test_uptime_and_rbuf_checks(self) -> None:
        self.assertTrue(check_uptime_monotonic(10.0, 12.5)[0])
        self.assertFalse(check_uptime_monotonic(20.0, 2.0)[0])
        self.assertFalse(check_uptime_monotonic(-1.0, 5.0)[0])

        self.assertTrue(check_rbuf_header(b"RBUF\x00\x00\x00\x01")[0])
        self.assertFalse(check_rbuf_header(b"DEAD\x00\x00")[0])
        self.assertFalse(check_rbuf_header(b"RB")[0])


class TestInvariantSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.suite = InvariantSuite(
            "geometry",
            [
                InvariantRule("G1", "even", lambda v: (v % 2 == 0, f"v={v}")),
                InvariantRule("G2", "positive", lambda v: (v > 0, f"v={v}")),
            ],
        )

    def test_three_way_passes_when_expected_rules_trigger(self) -> None:
        self.suite.verify_three_way(
            stock_cases=[("stock", 4)],
            working_cases=[("target", 10)],
            failed_cases=[("odd", 3, "G1"), ("zero", 0, "G2")],
        )

    def test_three_way_rejects_unexpectedly_passing_negative_case(self) -> None:
        with self.assertRaises(AssertionError):
            self.suite.verify_three_way(
                stock_cases=[("stock", 4)],
                working_cases=[("target", 10)],
                failed_cases=[("not-broken", 6, "G1")],
            )

    def test_three_way_rejects_wrong_failure_rule(self) -> None:
        with self.assertRaises(AssertionError):
            self.suite.verify_three_way(
                stock_cases=[("stock", 4)],
                working_cases=[("target", 10)],
                failed_cases=[("odd", 3, "G2")],
            )


class TestStateMatrixAndPutback(unittest.TestCase):
    def test_putback_exact_and_variant_guard(self) -> None:
        stock = b"\x10\x20\x30\x40"

        def apply_fn(buf: bytes) -> bytes:
            return b"\x99\x20\x30\x40"

        def putback_fn(buf: bytes) -> bytes:
            if buf[0] != 0x99:
                raise ValueError("unexpected state")
            return b"\x10\x20\x30\x40"

        def wrong_putback_fn(buf: bytes) -> bytes:
            if buf[0] != 0x88:
                raise ValueError("mismatched variant")
            return b"\x10\x20\x30\x40"

        assert_putback_exact(stock, apply_fn, putback_fn, wrong_putback_fn=wrong_putback_fn)

        with self.assertRaises(AssertionError):
            assert_putback_exact(stock, apply_fn, lambda b: b"\x10\x20\x30\x41")

    def test_foreign_body_cases_and_matrix(self) -> None:
        foreign = build_foreign_body_cases("ilce_6400")
        self.assertIn("ilce_6400a", foreign)
        self.assertIn("ilce_7m3", foreign)
        self.assertNotIn("ilce_6400", foreign)

        cases = [
            (
                StateCase("stock", VerdictLevel.READY, "all stock"),
                lambda: ReadOnlyVerdict(VerdictLevel.READY, "ilce_6400", "all stock"),
            ),
            (
                StateCase("foreign", VerdictLevel.NOT_READY, "foreign"),
                lambda: ReadOnlyVerdict(VerdictLevel.NOT_READY, "ilce_6700", "foreign body"),
            ),
        ]
        verdicts = run_state_matrix(cases)
        self.assertEqual(len(verdicts), 2)
        self.assertTrue(verdicts[0].is_ready)
        self.assertFalse(verdicts[1].is_ready)


class TestSimTransportGuard(unittest.TestCase):
    def test_unexpected_ops_and_devmem_policy_are_caught(self) -> None:
        tx = SimTransport(
            allowed_ops={"ptp_get_info"},
            devmem_go_pages=frozenset({0x035C6000}),
            devmem_catching=True,
        )
        self.assertTrue(tx.record_op("ptp_get_info", "0x1001"))
        ok_oril, _ = tx.check_devmem_access(0x035C6000)
        self.assertTrue(ok_oril)
        tx.assert_clean()

        # Forbidden /dev/mem read() and disallowed op must land in `unexpected`
        ok_read, _ = tx.check_devmem_access(0x035C6000, method="read")
        self.assertFalse(ok_read)
        self.assertFalse(tx.record_op("ptp_write_nvram", "forbidden"))
        self.assertEqual(len(tx.unexpected), 2)
        with self.assertRaises(AssertionError):
            tx.assert_clean()

        strict_tx = SimTransport(allowed_ops={"ptp_get_info"}, strict=True)
        with self.assertRaises(UnexpectedActionError):
            strict_tx.check_devmem_access(0x000F8000)


class TestPredictionsAndRedaction(unittest.TestCase):
    def test_evaluate_predictions_and_redact_pii(self) -> None:
        preds = [
            Prediction(
                "P1",
                "model matches ILCE-6400",
                lambda s: (
                    PredictionStatus.CONFIRMED if s.get("model") == "ILCE-6400" else PredictionStatus.REFUTED,
                    f"model={s.get('model')}",
                ),
            ),
        ]
        self.assertEqual(evaluate_predictions(preds, None)[0].status, PredictionStatus.NOT_RUN)
        self.assertEqual(evaluate_predictions(preds, {"model": "ILCE-6400"})[0].status, PredictionStatus.CONFIRMED)
        self.assertEqual(evaluate_predictions(preds, {"model": "ILCE-7M3"})[0].status, PredictionStatus.REFUTED)

        raw = {
            "model": "ILCE-6400",
            "serial_number": "12345678",
            "nested": {"wifi_key": "secret-psk", "patch_count": 152},
        }
        clean = redact_private_fields(raw)
        self.assertEqual(clean["model"], "ILCE-6400")
        self.assertEqual(clean["serial_number"], "[REDACTED]")
        self.assertEqual(clean["nested"]["wifi_key"], "[REDACTED]")
        self.assertEqual(clean["nested"]["patch_count"], 152)


if __name__ == "__main__":
    unittest.main()

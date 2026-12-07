"""Unit and Unicorn regression tests for ILCE-6400 squeezed Open Gate."""
from __future__ import annotations

import unittest

from src.a6400.testing import (
    PredictionStatus,
    SimTransport,
    StateCase,
    VerdictLevel,
    assert_putback_exact,
    build_foreign_body_cases,
    redact_private_fields,
    run_state_matrix,
)
from tools.research.a6400_open_gate import (
    AVCAM_SHA256,
    AVCAM_SIZE,
    DEFAULT_AVCAM_PATH,
    FE_ALL_OFFSETS,
    FE_SCALE_BASE_20E,
    MODE_24P_INDEX,
    MODE_25P_INDEX,
    STOCK_TIMING_HV,
    STOCK_Y_CENTER_SUM,
    OpenGateLintSubject,
    apply_step_to_image,
    build_open_gate_linter,
    build_patch_plan,
    build_runtime_timing_targets,
    check_readonly_image,
    compute_fe_field_value,
    compute_sensor_geometry,
    compute_timing_hv,
    evaluate_open_gate_predictions,
    putback_image,
    subject_from_step,
    verify_offline,
)


def _has_unicorn() -> bool:
    try:
        import unicorn  # noqa: F401
        return True
    except Exception:
        return False


class TestOpenGateMath(unittest.TestCase):
    def test_sensor_geometry_keeps_vertical_center_and_bayer_parity(self) -> None:
        for dy, exp in ((0, (342, 3396)), (160, (262, 3556)), (312, (186, 3708)), (624, (30, 4020))):
            y_start, y_size = compute_sensor_geometry(dy)
            self.assertEqual((y_start, y_size), exp)
            self.assertEqual(y_start * 2 + y_size, STOCK_Y_CENTER_SUM)
            self.assertEqual(y_start % 4, 2)
        with self.assertRaises(ValueError):
            compute_sensor_geometry(156)

    def test_fe_field_formulas_match_a7iii_design(self) -> None:
        self.assertEqual(len(FE_ALL_OFFSETS), 66)
        self.assertEqual(compute_fe_field_value(0x00A, 3392, 624), 4016)
        self.assertEqual(compute_fe_field_value(0x1E4, 1711, 624), 2023)
        self.assertEqual(compute_fe_field_value(0x250, 848, 624), 1004)
        self.assertEqual(compute_fe_field_value(0x20E, FE_SCALE_BASE_20E, 160), 6092)
        self.assertEqual(compute_fe_field_value(0x20E, FE_SCALE_BASE_20E, 312), 6353)
        self.assertEqual(compute_fe_field_value(0x20E, FE_SCALE_BASE_20E, 624), 6888)

    def test_timing_product_within_0_1_percent(self) -> None:
        for mode_idx in (MODE_24P_INDEX, MODE_25P_INDEX):
            h0, v0 = STOCK_TIMING_HV[mode_idx]
            base_prod = h0 * v0
            for dy in (0, 160, 312, 624):
                h, v = compute_timing_hv(mode_idx, dy)
                rel_err = abs(h * v - base_prod) / base_prod
                self.assertLess(rel_err, 0.001, f"mode={mode_idx} dy={dy} err={rel_err}")

    def test_runtime_t14_targets_cover_both_pairs_and_vactive(self) -> None:
        targets = build_runtime_timing_targets("test2")
        self.assertEqual(len(targets), 6)
        self.assertEqual(
            [t.va for t in targets],
            [0x64201A14, 0x64201A74, 0x64201A8C, 0x64201AEC, 0x64201A5C, 0x64201AD4],
        )


class TestOpenGateStandardOffline(unittest.TestCase):
    """Tiers 1-4 and 6 offline checks following docs/TESTING_STANDARD.md (no firmware needed)."""

    def test_invariant_linter_three_way(self) -> None:
        linter = build_open_gate_linter()
        base = subject_from_step("test2")
        linter.verify_three_way(
            stock_cases=[("putback", subject_from_step("putback"))],
            working_cases=[
                ("test4", subject_from_step("test4")),
                ("test3", subject_from_step("test3")),
                ("test2", base),
            ],
            failed_cases=[
                ("bad-center-G1", OpenGateLintSubject(32, base.y_size, 66, base.fe_20e, base.dy, base.hv_24p, base.hv_25p), "G1"),
                ("bad-bayer-G2", OpenGateLintSubject(28, 4024, 66, base.fe_20e, base.dy, base.hv_24p, base.hv_25p), "G2"),
                ("bad-timing-T1", OpenGateLintSubject(base.y_start, base.y_size, 66, base.fe_20e, base.dy, (900, 2052), base.hv_25p), "T1"),
                ("bad-vtot-T2", OpenGateLintSubject(base.y_start, base.y_size, 66, base.fe_20e, base.dy, (862, 1740), base.hv_25p), "T2"),
                ("bad-fe-FE1", OpenGateLintSubject(base.y_start, base.y_size, 65, base.fe_20e, base.dy, base.hv_24p, base.hv_25p), "FE1"),
            ],
        )

    def test_synthetic_wrong_firmware_and_foreign_bodies_fail_closed(self) -> None:
        self.assertGreaterEqual(len(build_foreign_body_cases("ilce_6400")), 5)
        self.assertEqual(check_readonly_image(b"BAD!" + b"\x00" * 16).level, VerdictLevel.NOT_READY)
        self.assertEqual(check_readonly_image(b"LIRO" + b"\x00" * 16).level, VerdictLevel.NOT_READY)
        fake_full = b"LIRO" + b"\x00" * (AVCAM_SIZE - 4)
        self.assertEqual(check_readonly_image(fake_full).level, VerdictLevel.NOT_MATCHING)

    def test_sim_transport_and_devmem_policy_guard(self) -> None:
        targets = build_runtime_timing_targets("test2")
        go_pages = frozenset(t.phys_addr & ~0xFFF for t in targets)
        tx = SimTransport(
            allowed_ops={"ro_page_read"},
            devmem_go_pages=go_pages,
            devmem_catching=True,
        )
        tx.record_op("ro_page_read", "t14_check")
        for pa in go_pages:
            permitted, verdict = tx.check_devmem_access(pa)
            self.assertTrue(permitted, f"Expected GO permission for {pa:#x}: {verdict}")
        tx.assert_clean()

        # Forbidden accesses must be caught in `unexpected`
        bad_read, _ = tx.check_devmem_access(next(iter(go_pages)), method="read")
        bad_hole, _ = tx.check_devmem_access(0x000F8000)
        self.assertFalse(bad_read)
        self.assertFalse(bad_hole)
        self.assertEqual(len(tx.unexpected), 2)

    def test_frozen_predictions_and_redaction(self) -> None:
        good_snap = {
            "magic": "LIRO",
            "size": AVCAM_SIZE,
            "y_start": 30,
            "y_size": 4020,
            "t14_24p": (731, 2052, 731, 2052),
            "t14_25p": (701, 2052, 701, 2052),
            "vactive_24p": 4000,
            "vactive_25p": 4000,
            "uptime_before": 100.0,
            "uptime_after": 105.0,
            "serial_number": "SN999999",
        }
        outcomes = {o.pid: o for o in evaluate_open_gate_predictions(good_snap)}
        self.assertTrue(all(o.status == PredictionStatus.CONFIRMED for o in outcomes.values()))

        no_uptime = dict(good_snap)
        no_uptime.pop("uptime_after")
        outcomes_no_up = {o.pid: o for o in evaluate_open_gate_predictions(no_uptime)}
        self.assertEqual(outcomes_no_up["P5"].status, PredictionStatus.NOT_RUN)

        reboot_snap = dict(good_snap, uptime_after=2.0)
        outcomes_reboot = {o.pid: o for o in evaluate_open_gate_predictions(reboot_snap)}
        self.assertEqual(outcomes_reboot["P5"].status, PredictionStatus.REFUTED)

        clean = redact_private_fields(good_snap)
        self.assertEqual(clean["serial_number"], "[REDACTED]")
        self.assertEqual(clean["vactive_24p"], 4000)


@unittest.skipUnless(DEFAULT_AVCAM_PATH.is_file() and _has_unicorn(), "Requires av-cam.bin and unicorn")
class TestOpenGateRealFirmware(unittest.TestCase):
    def test_state_matrix_and_bit_exact_putback(self) -> None:
        image = DEFAULT_AVCAM_PATH.read_bytes()
        applied_t2 = apply_step_to_image(image, "test2")
        partial = bytearray(image)
        first_patch = build_patch_plan(image, "test2")[0]
        partial[first_patch.file_offset : first_patch.file_offset + len(first_patch.patched)] = first_patch.patched

        run_state_matrix([
            (StateCase("stock", VerdictLevel.READY, "stock"), lambda: check_readonly_image(image, AVCAM_SHA256)),
            (StateCase("applied-test2", VerdictLevel.READY, "applied:test2"), lambda: check_readonly_image(applied_t2, AVCAM_SHA256)),
            (StateCase("partial", VerdictLevel.NOT_MATCHING, "partial"), lambda: check_readonly_image(bytes(partial), AVCAM_SHA256)),
            (StateCase("wrong-pin", VerdictLevel.NOT_MATCHING), lambda: check_readonly_image(image, "0" * 64)),
        ])

        assert_putback_exact(
            image,
            lambda buf: apply_step_to_image(buf, "test2"),
            lambda buf: putback_image(buf, "test2"),
            wrong_putback_fn=lambda buf: putback_image(buf, "test4"),
        )
        with self.assertRaises(ValueError):
            build_patch_plan(applied_t2, "test2", verify_stock=True)

        tx = SimTransport(
            allowed_ops={"ro_page_read"},
            devmem_go_pages=frozenset(p.phys_addr & ~0xFFF for p in build_patch_plan(image, "test2")),
            devmem_catching=True,
        )
        for p in build_patch_plan(image, "test2"):
            ok, _ = tx.check_devmem_access(p.phys_addr & ~0xFFF)
            self.assertTrue(ok)
        tx.assert_clean()

    def test_patch_counts_and_verify_offline_unicorn(self) -> None:
        image = DEFAULT_AVCAM_PATH.read_bytes()
        self.assertEqual(len(build_patch_plan(image, "test1")), 4 + 132 + 8 + 2 + 6)
        self.assertEqual(len(build_patch_plan(image, "test2")), 4 + 132 + 8 + 2 + 6)

        reports = verify_offline(DEFAULT_AVCAM_PATH)
        by_name = {r["step"]: r for r in reports}
        self.assertEqual((by_name["test1"]["y_start"], by_name["test1"]["y_size"]), (30, 4020))
        self.assertEqual((by_name["test2"]["y_start"], by_name["test2"]["y_size"]), (30, 4020))
        self.assertEqual(by_name["test2"]["t14_results"][MODE_24P_INDEX], (731, 2052, 731, 2052))  # type: ignore[index]
        self.assertEqual(by_name["test2"]["t14_results"][MODE_25P_INDEX], (701, 2052, 701, 2052))  # type: ignore[index]
        self.assertEqual(by_name["test2"]["t14_vactive"][MODE_24P_INDEX], 4000)  # type: ignore[index]
        self.assertEqual(by_name["test2"]["t14_vactive"][MODE_25P_INDEX], 4000)  # type: ignore[index]


if __name__ == "__main__":
    unittest.main()

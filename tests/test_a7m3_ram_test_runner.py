"""Offline unit tests for tools.research.run_a7m3_ram_test (zero real USB access)."""
from __future__ import annotations

import shutil
import struct
import tempfile
import unittest
from pathlib import Path

from tools.research import run_a7m3_ram_test as runner

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_DIR = REPO_ROOT / "artifacts" / "tests" / "a7m3-senser-ramkit-test-v2" / "a7m3-fw404-ram-test-pack-v2"


class _FakeUsbUtil:
    def __init__(self):
        self.claimed = []
        self.disposed = []

    def claim_interface(self, dev, iface):
        self.claimed.append((dev.idProduct, iface))

    def dispose_resources(self, dev):
        self.disposed.append(dev.idProduct)


class _FakeUsbDev:
    def __init__(self, pid: int):
        self.idProduct = pid

    def set_configuration(self):
        pass


class _FakeAuth:
    def __init__(self, drv, log_list):
        self.driver = drv
        self.log = log_list
        self.pid = drv.dev.idProduct

    def start(self):
        self.log.append(("auth_start", self.pid))

    def authenticate(self):
        self.log.append(("auth_ok", self.pid))

    def stop(self):
        self.log.append(("auth_stop", self.pid))


class _FakeSenserDev:
    def __init__(self, drv, log_list, fail_on_code: int | None = None):
        self.log = log_list
        self.fail_on_code = fail_on_code

    def sendSenserPacket(self, pfunc: int, data: bytes):
        assert pfunc == 0x40
        cat, code = struct.unpack_from("<HH", data, 0)
        assert cat == 0x1001
        body = data[4:]
        self.log.append(("cmd", code, body))
        if self.fail_on_code == code:
            return 0, struct.pack("<I", 0x10000011)
        return 0, struct.pack("<I", 0)


class RunnerTests(unittest.TestCase):
    def test_verify_bundle_passes_on_real_pack(self):
        if not PACK_DIR.is_dir():
            self.skipTest("a7m3-fw404-ram-test-pack not built locally")
        res = runner.verify_bundle(PACK_DIR)
        self.assertEqual(set(res), {"MLV2.TAR", "libJit.so"})
        self.assertEqual(res["MLV2.TAR"]["bytes"], 727040)
        self.assertEqual(res["libJit.so"]["bytes"], 21212)

    def test_verify_bundle_fails_closed_on_tampered_or_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            for name, (sz, _) in runner.PINNED_FILES.items():
                (td / name).write_bytes(b"\x00" * sz)
            with self.assertRaises(ValueError):
                runner.verify_bundle(td)
            (td / "MLV2.TAR").unlink()
            with self.assertRaises(FileNotFoundError):
                runner.verify_bundle(td)

    def test_validate_camera_pids_guards(self):
        with self.assertRaisesRegex(RuntimeError, "Mass Storage"):
            runner.validate_camera_pids({0x0C01: object()})
        with self.assertRaisesRegex(RuntimeError, "Unsupported Sony camera PID"):
            runner.validate_camera_pids({0x0E76: object()})
        with self.assertRaisesRegex(RuntimeError, "No Sony camera"):
            runner.validate_camera_pids({})
        self.assertEqual(runner.validate_camera_pids({0x0C02: object()}), 0x0C02)
        self.assertEqual(runner.validate_camera_pids({0x0336: object()}), 0x0336)

    def _make_fake_stack(self, usb_log, fail_on_code: int | None = None):
        state = {"stage": 0}
        usb_util = _FakeUsbUtil()

        class _UsbCore:
            @staticmethod
            def find(find_all=False, idVendor=None, backend=None):
                assert find_all and idVendor == 0x054C
                if state["stage"] == 0:
                    state["stage"] = 1
                    return [_FakeUsbDev(0x0C02)]
                return [_FakeUsbDev(0x0336)]

        class _UsbBackend:
            def __init__(self, dev):
                self.dev = dev

        class _GenericDriver:
            def __init__(self, bk):
                self.dev = bk.dev

        return {
            "usb_core": _UsbCore,
            "usb_util": usb_util,
            "backend": object(),
            "GenericUsbDriver": _GenericDriver,
            "UsbBackend": _UsbBackend,
            "SonySenserAuthDevice": lambda drv: _FakeAuth(drv, usb_log),
            "SonySenserDevice": lambda drv: _FakeSenserDev(drv, usb_log, fail_on_code=fail_on_code),
        }

    def test_execute_ram_launch_happy_path(self):
        usb_log = []
        events = []
        stack = self._make_fake_stack(usb_log)
        payload = b"\x7fELF-fake-libjit"
        runner.execute_ram_launch(stack, payload, events, poll_sleep=0)

        cmds = [(c, b) for kind, *rest in usb_log if kind == "cmd" for c, b in [tuple(rest)]]
        self.assertEqual(
            cmds,
            [
                (0x4002, b"\x00\x00"),
                (0x400F, b"\x00/tmp/jiritsu/libJit.so\x00"),
                (0x4010, b"\x00\xff\x00" + payload),
                (0x400F, b"\x00/tmp/jiritsu/libJit.so\x00"),
                (0x4012, b"\x00"),
                (0x4002, b"\x00\x01"),
            ],
        )
        self.assertIn(("auth_stop", 0x0336), usb_log)

    def test_execute_ram_launch_cleans_up_on_set_file2_failure(self):
        usb_log = []
        events = []
        stack = self._make_fake_stack(usb_log, fail_on_code=0x4010)
        with self.assertRaises(runner.JiritsuStatus):
            runner.execute_ram_launch(stack, b"\x7fELF", events, poll_sleep=0)

        cmds = [rest[0] for kind, *rest in usb_log if kind == "cmd"]
        self.assertEqual(cmds, [0x4002, 0x400F, 0x4010, 0x400F, 0x4012, 0x4002])
        self.assertIn(("auth_stop", 0x0336), usb_log)


if __name__ == "__main__":
    unittest.main()

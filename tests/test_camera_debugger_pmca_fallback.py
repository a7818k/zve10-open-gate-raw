"""Offline tests for the PMCA libusb fallback used by camera detection (fakes, no USB)."""
from __future__ import annotations

import contextlib
import sys
import types
import unittest
from unittest import mock

from tools import camera_debugger, setup_usb_debugger


class FakePmca:
    """Fake ``pmca.commands.usb`` / ``pmca.usb.sony`` modules that record driver contexts."""

    def __init__(self, devices_by_driver: dict | None = None) -> None:
        self.events: list[tuple[str, object]] = []
        self.open_drivers: list[object] = []
        self.devices_by_driver = devices_by_driver or {}
        pmca = self

        class Context:
            def __init__(self, name):
                self.name = name

            def __enter__(self):
                pmca.events.append(("enter", self.name))
                pmca.open_drivers.append(self.name)
                return f"driver:{self.name}"

            def __exit__(self, *exc):
                pmca.events.append(("exit", self.name))
                pmca.open_drivers.remove(self.name)
                return False

        class SonyDevice:
            pass

        self.SonyDevice = SonyDevice
        self.usb = types.SimpleNamespace(
            importDriver=Context,
            getDevice=lambda driver: self.devices_by_driver.get(driver),
            listDevices=lambda driver, _flag: self.devices_by_driver.get(driver, []),
        )
        self.sony = types.SimpleNamespace(
            SonyExtCmdDevice=SonyDevice,
            SonyMscExtCmdDevice=SonyDevice,
            SonyMtpExtCmdDevice=type("MtpDevice", (), {}),
            SonyExtCmdCamera=object,
            SonyUpdaterCamera=object,
        )

    def find(self, driver):
        return self.devices_by_driver.get(driver)

    def patch(self) -> contextlib.AbstractContextManager:
        modules = {
            "pmca": types.SimpleNamespace(),
            "pmca.commands": types.SimpleNamespace(usb=self.usb),
            "pmca.commands.usb": self.usb,
            "pmca.usb": types.SimpleNamespace(sony=self.sony),
            "pmca.usb.sony": self.sony,
        }
        return mock.patch.dict("sys.modules", modules)


def kext_installed(value: bool, platform: str = "darwin"):
    return contextlib.ExitStack() if platform is None else _platform_kext(value, platform)


@contextlib.contextmanager
def _platform_kext(value: bool, platform: str):
    with mock.patch.object(camera_debugger.sys, "platform", platform), \
            mock.patch.object(camera_debugger, "_native_msc_driver_selected", return_value=value):
        yield


FALLBACK_EVENTS = [("enter", None), ("exit", None), ("enter", "libusb"), ("exit", "libusb")]
WIN32_FALLBACK_EVENTS = [("enter", "native"), ("exit", "native"), ("enter", "libusb"), ("exit", "libusb")]


class NativeDriverPredicateTests(unittest.TestCase):
    def _predicate(self, platform: str, available: bool) -> bool:
        osx = types.SimpleNamespace(isMscDriverAvailable=lambda: available)
        modules = {"pmca.usb.driver": types.SimpleNamespace(osx=osx), "pmca.usb.driver.osx": osx}
        with mock.patch.object(camera_debugger.sys, "platform", platform), \
                mock.patch.dict("sys.modules", modules):
            return camera_debugger._native_msc_driver_selected()

    def test_only_macos_with_kext_installed(self) -> None:
        self.assertTrue(self._predicate("darwin", True))
        self.assertFalse(self._predicate("darwin", False))
        self.assertFalse(self._predicate("win32", True))
        self.assertFalse(self._predicate("linux", True))


class PmcaFallbackTests(unittest.TestCase):
    def test_found_on_default_driver_does_not_retry(self) -> None:
        fake = FakePmca({"driver:None": "cam"})
        with fake.patch(), kext_installed(True), camera_debugger.pmca_device_with_fallback(fake.find) as found:
            self.assertEqual(found, "cam")
        self.assertEqual(fake.events, [("enter", None), ("exit", None)])

    def test_retries_with_libusb_after_closing_default_driver(self) -> None:
        fake = FakePmca({"driver:libusb": "cam"})
        with fake.patch(), kext_installed(True), camera_debugger.pmca_device_with_fallback(fake.find) as found:
            self.assertEqual(found, "cam")
            self.assertEqual(fake.open_drivers, ["libusb"])
        self.assertEqual(fake.events, FALLBACK_EVENTS)

    def test_no_retry_when_native_driver_is_not_selected(self) -> None:
        fake = FakePmca({"driver:libusb": "cam"})
        with fake.patch(), kext_installed(False), camera_debugger.pmca_device_with_fallback(fake.find) as found:
            self.assertIsNone(found)
        self.assertEqual(fake.events, [("enter", None), ("exit", None)])

    def test_nothing_found_yields_none(self) -> None:
        fake = FakePmca()
        with fake.patch(), kext_installed(True), camera_debugger.pmca_device_with_fallback(fake.find) as found:
            self.assertIsNone(found)
        self.assertEqual(fake.events, FALLBACK_EVENTS)

    def test_find_device_error_propagates_without_retry(self) -> None:
        fake = FakePmca()

        def boom(driver):
            raise OSError("usb read failed")

        with fake.patch(), kext_installed(True), self.assertRaises(OSError):
            with camera_debugger.pmca_device_with_fallback(boom):
                self.fail("body must not run")
        self.assertEqual(fake.events, [("enter", None), ("exit", None)])

    def test_block_error_after_fallback_propagates_and_exits_both_contexts(self) -> None:
        fake = FakePmca({"driver:libusb": "cam"})
        with fake.patch(), kext_installed(True), self.assertRaises(ValueError):
            with camera_debugger.pmca_device_with_fallback(fake.find):
                raise ValueError("pmca failure")
        self.assertEqual(fake.events, FALLBACK_EVENTS)

    def test_win32_uses_native_without_touching_libusb_when_found(self) -> None:
        fake = FakePmca({"driver:native": "cam"})

        def find_without_libusb(driver):
            if driver == "driver:libusb":
                raise NotImplementedError("Operation not supported or unimplemented on this platform")
            return fake.find(driver)

        with fake.patch(), kext_installed(False, platform="win32"), \
                camera_debugger.pmca_device_with_fallback(find_without_libusb) as found:
            self.assertEqual(found, "cam")
        self.assertEqual(fake.events, [("enter", "native"), ("exit", "native")])

    def test_win32_falls_back_to_libusb_when_native_finds_nothing(self) -> None:
        fake = FakePmca({"driver:libusb": "cam"})
        with fake.patch(), kext_installed(False, platform="win32"), \
                camera_debugger.pmca_device_with_fallback(fake.find) as found:
            self.assertEqual(found, "cam")
            self.assertEqual(fake.open_drivers, ["libusb"])
        self.assertEqual(fake.events, WIN32_FALLBACK_EVENTS)


class CallSiteTests(unittest.TestCase):
    def test_connect_device_reports_no_camera_after_both_attempts(self) -> None:
        fake = FakePmca()
        clock = types.SimpleNamespace(sleep=lambda _s: None, monotonic=lambda: 0.0)
        with fake.patch(), kext_installed(True), \
                mock.patch.object(camera_debugger, "_ensure_pmca_path"), \
                mock.patch.object(camera_debugger, "host_lock", contextlib.nullcontext), \
                mock.patch.object(camera_debugger, "time", clock):
            with self.assertRaisesRegex(RuntimeError, "found 0"):
                with camera_debugger.connect_device():
                    self.fail("body must not run")
        self.assertEqual(fake.events, FALLBACK_EVENTS)

    def test_wait_for_msc_finds_camera_through_libusb(self) -> None:
        fake = FakePmca()
        fake.devices_by_driver["driver:libusb"] = [fake.SonyDevice()]
        clock = types.SimpleNamespace(sleep=lambda _s: None, monotonic=lambda: 0.0)
        with fake.patch(), kext_installed(True), \
                mock.patch.object(camera_debugger, "_ensure_pmca_path"), \
                mock.patch.object(camera_debugger, "time", clock):
            self.assertTrue(camera_debugger.wait_for_msc(timeout=1))

    def test_detect_msc_camera_not_found_after_both_attempts(self) -> None:
        fake = FakePmca()
        with fake.patch(), kext_installed(True):
            with self.assertRaisesRegex(RuntimeError, "No Sony camera found"):
                setup_usb_debugger.detect_msc_camera()
        self.assertEqual(fake.events, FALLBACK_EVENTS)

    def test_detect_msc_camera_reads_identity_while_libusb_is_open(self) -> None:
        fake = FakePmca()
        fake.devices_by_driver["driver:libusb"] = fake.SonyDevice()
        seen_open: list[list[object]] = []

        class FakeCamera:
            def __init__(self, device):
                self.device = device

            def getCameraInfo(self):
                seen_open.append(list(fake.open_drivers))
                return types.SimpleNamespace(modelName=" ILCE-6400 ", modelCode=" 0032850340 ")

        fake.sony.SonyExtCmdCamera = FakeCamera
        spec = types.SimpleNamespace(bootstrap_mode="other")
        with fake.patch(), kext_installed(True), \
                mock.patch.object(setup_usb_debugger, "find_debugger_target_by_model", return_value=spec):
            identity = setup_usb_debugger.detect_msc_camera()
        self.assertEqual(seen_open, [["libusb"]])
        self.assertEqual(identity["model_name"], "ILCE-6400")
        self.assertEqual(identity["model_code"], "0032850340")

    def test_request_msc_switch_uses_driver_fallback_on_win32(self) -> None:
        fake = FakePmca()
        switched: list[str] = []

        class FakeMtp:
            def __init__(self, handle):
                self.handle = handle

            def switchToMsc(self):
                switched.append(str(self.handle))

        fake.sony.SonyMtpExtCmdDevice = FakeMtp
        dev = types.SimpleNamespace(idVendor=0x054C, idProduct=0x0CAA)
        with fake.patch(), kext_installed(False, platform="win32"), \
                mock.patch.object(camera_debugger, "_ensure_pmca_path"), \
                mock.patch.object(camera_debugger, "sony_ptp_devices", side_effect=lambda drv: [(dev, drv)] if drv == "driver:native" else []):
            attempts = camera_debugger.request_msc_switch()
        self.assertEqual(len(attempts), 1)
        self.assertTrue(attempts[0]["sent"])
        self.assertEqual(switched, ["driver:native"])
        self.assertEqual(fake.events, [("enter", "native"), ("exit", "native")])


if __name__ == "__main__":
    unittest.main()

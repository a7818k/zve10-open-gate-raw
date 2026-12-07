"""Tests for tools/native_camera/ram_patch_ctl.c (fail-closed 2-phase commit)."""
from __future__ import annotations

from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HOST_BIN = ROOT / "artifacts" / "tests" / "camera-lab-build-1" / "ram_patch_ctl_host"


def _win_to_wsl(p: Path) -> str:
    s = str(p.resolve())
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}" + s[2:].replace("\\", "/")
    return s.replace("\\", "/")


class TestRamPatchCtl(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not HOST_BIN.is_file() or not shutil.which("wsl.exe"):
            raise unittest.SkipTest("ram_patch_ctl_host or wsl.exe unavailable")
        cls.tmp = Path(tempfile.mkdtemp(prefix="ram_patch_test_"))

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _make_image(self, name: str = "ram.bin") -> Path:
        img = bytearray(0x4000)
        # ORIL header at offset 0x0000 (PA 0x035C6000)
        struct.pack_into("<III", img, 0x00, 0xEA00000A, 0x4C49524F, 4)
        struct.pack_into("<II", img, 0xB8, 0x644F1000, 0x000D0798)
        # Sites in page 1 (PA 0x035C7000 + off)
        struct.pack_into("<H", img, 0x1010, 0x6F05)
        struct.pack_into("<I", img, 0x1020, 3840)
        img[0x1030:0x1034] = b"\x01\x02\x03\x04"
        p = self.tmp / name
        p.write_bytes(img)
        return p

    def _make_spec(self, name: str = "test.spec", oril_va: str = "0x644F1000") -> Path:
        p = self.tmp / name
        p.write_text(
            f"# sample spec\n"
            f"ORIL 0x035C6000 {oril_va} 0x000D0798\n"
            f"U16 0x035C7010 0x6F05 0x2500\n"
            f"U32 0x035C7020 0x00000F00 0x00000CA8\n"
            f"BYTES 0x035C7030 01020304 AABBCCDD\n",
            encoding="utf-8",
        )
        return p

    def _run_host(self, img: Path, cmd: str, spec: Path) -> subprocess.CompletedProcess[str]:
        wsl_bin = _win_to_wsl(HOST_BIN)
        wsl_img = _win_to_wsl(img)
        wsl_spec = _win_to_wsl(spec)
        sh = f"RAM_PATCH_IMAGE='{wsl_img}' RAM_PATCH_BASE=0x035C6000 '{wsl_bin}' '{cmd}' '{wsl_spec}'"
        return subprocess.run(["wsl.exe", "--exec", "bash", "-lc", sh], capture_output=True, text=True)

    def test_check_apply_restore_roundtrip(self) -> None:
        img = self._make_image("rt.bin")
        spec = self._make_spec("rt.spec")

        r0 = self._run_host(img, "check", spec)
        self.assertEqual(r0.returncode, 0, r0.stdout)
        self.assertIn("STATE=STOCK sites=3", r0.stdout)

        r1 = self._run_host(img, "apply", spec)
        self.assertEqual(r1.returncode, 0, r1.stdout)
        self.assertIn("STATE=APPLIED written=3 unchanged=0", r1.stdout)

        r2 = self._run_host(img, "check", spec)
        self.assertEqual(r2.returncode, 0)
        self.assertIn("STATE=APPLIED sites=3", r2.stdout)

        # Idempotent re-apply
        r3 = self._run_host(img, "apply", spec)
        self.assertEqual(r3.returncode, 0)
        self.assertIn("STATE=APPLIED written=0 unchanged=3", r3.stdout)

        r4 = self._run_host(img, "restore", spec)
        self.assertEqual(r4.returncode, 0)
        self.assertIn("STATE=STOCK written=3 unchanged=0", r4.stdout)

    def test_fail_closed_on_oril_and_foreign_bytes(self) -> None:
        img = self._make_image("bad.bin")
        orig = img.read_bytes()

        bad_oril = self._make_spec("bad_oril.spec", oril_va="0xDEADBEEF")
        r_oril = self._run_host(img, "apply", bad_oril)
        self.assertEqual(r_oril.returncode, 1)
        self.assertIn("STATE=ORIL_MISMATCH", r_oril.stdout)
        self.assertEqual(img.read_bytes(), orig)

        # Plant foreign value at site 1 (U32)
        buf = bytearray(orig)
        struct.pack_into("<I", buf, 0x1020, 0x12345678)
        img.write_bytes(buf)
        spec = self._make_spec("good.spec")
        r_mis = self._run_host(img, "apply", spec)
        self.assertEqual(r_mis.returncode, 1)
        self.assertIn("STATE=MISMATCH idx=1", r_mis.stdout)
        # Site 0 must NOT have been touched!
        self.assertEqual(struct.unpack_from("<H", img.read_bytes(), 0x1010)[0], 0x6F05)


if __name__ == "__main__":
    unittest.main()

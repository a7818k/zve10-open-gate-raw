#!/usr/bin/env python3
"""Tests for ``tools.research.avcam_a7m3_vtotal_bias``."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import tempfile
import unittest

from tools.research import avcam_a7m3_vtotal_bias as vb

ROOT = Path(__file__).resolve().parents[1]
CANDIDATES = (
    os.environ.get("A7M3_AVCAM_BIN", ""),
    str(ROOT / "artifacts" / "tests" / "a7m3-qemu-data" / "av-cam.bin"),
    str(ROOT / "artifacts" / "qemu-a7m3-4.04" / "data" / "av-cam.bin"),
)


def _real_image() -> Path | None:
    for c in CANDIDATES:
        if c and Path(c).is_file():
            if hashlib.sha256(Path(c).read_bytes()).hexdigest() == vb.IMAGE_SHA256_404:
                return Path(c)
    return None


def _synthetic() -> bytes:
    size = max(va for va, _ in vb.SITES) - vb.ORIL_BASE + 4
    buf = bytearray(size)
    for va, reg in vb.SITES:
        struct.pack_into("<HH", buf, va - vb.ORIL_BASE, *vb.encode_add_imm(reg, reg, vb.BASELINE))
    return bytes(buf)


class EncodingTests(unittest.TestCase):
    def test_known_encodings(self) -> None:
        # add.w r1, r1, #0x1000 = 01 f5 80 51 in the 4.04 image.
        self.assertEqual(struct.pack("<HH", *vb.encode_add_imm(1, 1, 0x1000)), bytes.fromhex("01f58051"))
        self.assertEqual(struct.pack("<HH", *vb.encode_add_imm(2, 2, 0x1000)), bytes.fromhex("02f58052"))
        # +0x140 changes only the imm8 byte (0x80 -> 0x8a), the byte upstream's test18 listed.
        self.assertEqual(struct.pack("<HH", *vb.encode_add_imm(1, 1, 0x1140)), bytes.fromhex("01f58a51"))

    def test_round_trip_and_rejects_unencodable(self) -> None:
        for v in (0x1000, 0x1140, 0x1200, 0x1800, 0xFF):
            self.assertEqual(vb.decode_add_imm(*vb.encode_add_imm(3, 3, v)), (3, 3, v))
        with self.assertRaises(ValueError):
            vb.encode_add_imm(1, 1, 0x1001)

    def test_plan_refuses_unexpected_instruction(self) -> None:
        data = bytearray(_synthetic())
        data[vb.SITES[0][0] - vb.ORIL_BASE] ^= 1
        with self.assertRaises(ValueError):
            vb.plan(bytes(data), 0x140)

    def test_apply_changes_only_the_sites(self) -> None:
        data = _synthetic()
        out = vb.apply(data, vb.plan(data, 0x140))
        diff = [i for i in range(len(data)) if data[i] != out[i]]
        self.assertEqual(diff, [va - vb.ORIL_BASE + 2 for va, _ in vb.SITES])

    def test_main_refuses_foreign_image_and_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            src = Path(t, "in.bin")
            src.write_bytes(_synthetic())
            self.assertEqual(vb.main([str(src), str(Path(t, "out.bin"))]), 2)
            self.assertEqual(vb.main([str(src), str(src), "--allow-other-image"]), 2)


class RunShTests(unittest.TestCase):
    def test_run_sh_patches_only_the_run_copy(self) -> None:
        text = (ROOT / "emulators" / "qemu-a6400" / "run.sh").read_text()
        self.assertIn("AVCAM_VTOTAL_BIAS", text)
        block = text[text.index('if [ -n "${AVCAM_VTOTAL_BIAS:-}" ]'):]
        block = block[:block.index("\nfi\n")]
        self.assertIn("tools.research.avcam_a7m3_vtotal_bias", block)
        self.assertNotIn('"$AVCAM" "$R', block)
        self.assertNotIn("$D/av-cam.bin", block)


@unittest.skipIf(_real_image() is None, "ILCE-7M3 4.04 av-cam.bin not present locally")
class RealImageTests(unittest.TestCase):
    def test_real_image_patch(self) -> None:
        src = _real_image()
        with tempfile.TemporaryDirectory() as t:
            out = Path(t, "av-cam-vtotal.bin")
            self.assertEqual(vb.main([str(src), str(out)]), 0)
            a, b = src.read_bytes(), out.read_bytes()
            self.assertEqual(len(a), len(b))
            self.assertEqual(sum(x != y for x, y in zip(a, b)), 4)
            self.assertEqual(hashlib.sha256(a).hexdigest(), vb.IMAGE_SHA256_404)


if __name__ == "__main__":
    unittest.main()

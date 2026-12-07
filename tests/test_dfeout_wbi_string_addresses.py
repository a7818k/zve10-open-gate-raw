"""E8145. Look for outstanding literal pointers in the packaged a6400 WBI."""

import hashlib
import struct
import unittest

from project_paths import PROJECT_ROOT
from tests.test_dfeout_unresolved_string_operands import (
    POINTER_CONTROLS, UNRESOLVED,
)
from tests.test_dfeout_diagnostic_references import IMAGE_SHA256, _find_avcam_image
from tools.research.wbi_memory import decode_section, parse_sections


def physical_runs(raw, sections):
    """Keep contiguous bytes together. Never match across a physical hole."""
    run = bytearray()
    start = end = 0
    for section in sorted(sections, key=lambda s: s["physical"]):
        address = section["physical"]
        if address < end:
            raise ValueError("Overlapping WBI sections")
        if address != end:
            if run:
                yield start, run
            start, run = address, bytearray()
        data, _, _ = decode_section(raw, section)
        run.extend(data)
        end = address + len(data)
    if run:
        yield start, run


class WbiStringAddresses(unittest.TestCase):
    def test_retained_regions(self):
        image = _find_avcam_image()
        if image is None:
            self.skipTest("local ILCE-6400 v2.00 updater required")
        firmware = image.read_bytes()
        self.assertEqual(hashlib.sha256(firmware).hexdigest(), IMAGE_SHA256)
        image_start = 0x035C6000
        image_end = image_start + len(firmware)
        wbi = image.parents[1] / "nflasha5"
        if not wbi.is_file():
            self.skipTest("local ILCE-6400 v2.00 warm-boot image required")
        raw = wbi.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "19a702b030306a32f4287131da314e5c89d66163997f0f9a23b0967981b0001b")
        header, sections = parse_sections(raw)
        self.assertEqual((len(sections), header["expanded_size"]), (644, 145162240))
        words = {va: struct.pack("<I", va)
                 for va in UNRESOLVED | {0x63EF28AD} | POINTER_CONTROLS}
        hits = {}
        regions = total = 0
        for address, data in physical_runs(raw, sections):
            self.assertTrue(address + len(data) <= image_start or address >= image_end)
            regions += 1
            total += len(data)
            for va, packed in words.items():
                offset = data.find(packed)
                while offset >= 0:
                    hits.setdefault(va, []).append(address + offset)
                    offset = data.find(packed, offset + 1)
        self.assertEqual((regions, total), (535, header["expanded_size"]))
        self.assertEqual(hits, {
            0x63EB3D76: [0x01B8F237, 0x01B90D7B, 0x096756B7, 0x096771FB],
            0x63F135A5: [0x01BB623F, 0x08DDC6BF],
            0x63F3D8A1: [0x01BC4333, 0x08DEA7B3],
            0x63F87C8E: [0x01B171AF, 0x01BF0D2F],
        })

    def test_running_oril_and_bss(self):
        capture = PROJECT_ROOT / "artifacts/analysis/dfeout-qemu-8143"
        snapshots = {
            "run60/preview60.bin": "5b3c6a95a666b90777d38906b4fc075f76c168cc2be6ace9bf13474cfc948ae6",
            "full-idle/actual60.bin": "9c7ca8f75c9bec484e5b7e367b1cef0fd10b1c9d0f7d4be3756ac735acd8f26b",
        }
        if not all((capture / name).is_file() for name in snapshots):
            self.skipTest("local packaged-QEMU preview and REC memory samples required")
        expected = {0x63EB3D76: 4, 0x63F135A5: 2, 0x63F3D8A1: 2, 0x63F87C8E: 2}
        for name, digest in snapshots.items():
            with self.subTest(snapshot=name):
                data = (capture / name).read_bytes()
                self.assertEqual(len(data), 24 * 1024 * 1024)
                self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                for va in UNRESOLVED | {0x63EF28AD} | POINTER_CONTROLS:
                    self.assertEqual(data.count(struct.pack("<I", va)), expected.get(va, 0))

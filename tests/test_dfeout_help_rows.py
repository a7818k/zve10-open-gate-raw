"""E8127. Reproduce the registration and help-formatting paths on stock ARM code."""

import hashlib
import json
from pathlib import Path
import struct
import unittest

import unicorn as u
from unicorn import arm_const as arm

from tests.test_dfeout_diagnostic_references import (
    BASE, GPRS, IMAGE_SHA256, STACK, _find_avcam_image, prepare_guest,
)

TABLE = 0x64550770
ROW_COUNT = 69
SENTINEL = TABLE + ROW_COUNT * 12


class HelpRows(unittest.TestCase):
    def test_registration_listing_and_sentinel(self):
        path = _find_avcam_image()
        if path is None:
            self.skipTest("local ILCE-6400 2.00 image required")
        image = path.read_bytes()
        self.assertEqual(hashlib.sha256(image).hexdigest(), IMAGE_SHA256)
        vm = prepare_guest(image, 0)
        for page in (0x64195000, 0x6445D000):
            vm.mem_protect(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)

        def run(start, until, budget=16000):
            vm.emu_start(start | 1, until, count=budget)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), until)

        def word(address):
            return struct.unpack("<I", vm.mem_read(address, 4))[0]

        def cstring(address):
            offset = address - BASE
            return image[offset:image.index(b"\0", offset)]

        run(0x63634168, 0x63634186)
        self.assertEqual(word(0x641954C4), 2)
        self.assertEqual(word(0x641954D0), TABLE)
        reads = []
        vm.hook_add(u.UC_HOOK_MEM_READ, lambda uc, kind, a, n, *_: reads.append(
            (uc.reg_read(arm.UC_ARM_REG_PC), a, n)), begin=TABLE, end=SENTINEL + 11)
        # Each iteration starts with the cursor following the preceding row. The
        # transport call after formatting is outside this individual row contract.
        vm.reg_write(GPRS[4], word(0x641954D0))
        rendered_descriptions = set()
        for index in range(ROW_COUNT):
            row = TABLE + 12 * index
            token, help_va, handler = struct.unpack_from("<3I", image, row - BASE)
            self.assertTrue(BASE < (handler & ~1) < 0x63DD6000 and handler & 1)
            reads.clear()
            run(0x636339B4, 0x636339AE)
            self.assertEqual(reads, [(0x636339B4, row, 4), (0x6363399C, row + 4, 4)])
            self.assertEqual(vm.reg_read(GPRS[4]), row + 12)
            sp = vm.reg_read(arm.UC_ARM_REG_SP)
            self.assertTrue(STACK <= sp < STACK + 0x10000 - 140)
            output = bytes(vm.mem_read(sp + 12, 128)).split(b"\0", 1)[0]
            self.assertEqual(len(output), vm.reg_read(GPRS[0]))
            self.assertTrue(output.startswith(cstring(token)))
            self.assertTrue(output.endswith(cstring(help_va)))
            rendered_descriptions.add(help_va)
        reads.clear()
        run(0x636339B4, 0x636339BC)
        self.assertEqual(reads, [(0x636339B4, SENTINEL, 4)])

        shard = Path(__file__).resolve().parents[1] / "docs/dfeout-map/shards/O2C_rdcw0_aif_dma.json"
        entries = json.loads(shard.read_text())["strings"]
        targets = {int(entry["va"], 16) for entry in entries}
        self.assertEqual(len(targets & rendered_descriptions), 35)
        for entry in entries:
            if "E8127" in entry["evidence"]:
                self.assertIn(int(entry["va"], 16), rendered_descriptions)

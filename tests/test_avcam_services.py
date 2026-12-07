"""tools/research/avcam_services.py: service thunks and kernel_cfg-style root tables.

Constructed Thumb fixtures only; no firmware image or liro.ko is needed.
"""
import struct
import unittest

from tools.research import avcam_services as sv

BASE = sv.ind.ORIL_BASE
CODE = ((BASE + 0x1000, BASE + 0x3000),)
LEAF = struct.pack("<HH", 0x2000, 0x4770)          # movs r0,#0 ; bx lr


def bl(pc: int, target: int) -> bytes:
    offset = target - (pc + 4)
    s = (offset >> 24) & 1
    i1, i2 = (offset >> 23) & 1, (offset >> 22) & 1
    j1, j2 = (~i1 ^ s) & 1, (~i2 ^ s) & 1
    return struct.pack("<HH", 0xF000 | (s << 10) | ((offset >> 12) & 0x3FF),
                       0xD000 | (j1 << 13) | (j2 << 11) | ((offset >> 1) & 0x7FF))


def build(count: int = 3, bound: int = 3):
    image = bytearray(0x4000)
    functions = {}

    def put(va, blob, function=True):
        image[va - BASE:va - BASE + len(blob)] = blob
        if function:
            functions[va] = len(blob)

    handlers = [BASE + 0x1100 + 0x10 * k for k in range(count)]
    for h in handlers:
        put(h, LEAF)
    # thunk at 0x1400: ldr r3,[pc,#4]; add r3,pc; ldr r3,[r3,#0]; bx r3; .word slot-(add+4)
    thunk = BASE + 0x1400
    slot = sv.SERVICE_TABLE + 0x158
    put(thunk, struct.pack("<HHHHI", 0x4B01, 0x447B, 0x681B, 0x4718, (slot - (thunk + 2 + 4)) & 0xFFFFFFFF))
    # config table at 0x2800: {inhno, 0, handler|1, 1} x count
    table = BASE + 0x2800
    for k, h in enumerate(handlers):
        put(table + 0x10 * k, struct.pack("<IIII", 40 + k, 0, h | 1, 1), function=False)
    # caller at 0x1500: ldr r3,[pc,#8]; add r3,pc; cmp r4,#bound; bl thunk; bx lr; .word table-(add+4)
    caller = BASE + 0x1500
    body = struct.pack("<HHH", 0x4B02, 0x447B, 0x2C00 | bound) + bl(caller + 6, thunk | 1) + \
        struct.pack("<H", 0x4770)
    body += struct.pack("<I", (table - (caller + 2 + 4)) & 0xFFFFFFFF)
    put(caller, body)
    return bytes(image), functions, handlers, thunk, table


class ConfigTableTests(unittest.TestCase):
    def setUp(self):
        self.image, self.functions, self.handlers, _, self.table = build()
        self.in_code = lambda v: bool(v & 1) and CODE[0][0] <= v < CODE[0][1]

    def test_stride_and_entry_offset_are_found_when_the_count_is_a_loop_bound(self):
        stride, first, records = sv.parse_config_table(self.image, self.table, self.in_code, {3})
        self.assertEqual((stride, first), (16, 8))
        self.assertEqual(records, [(40 + k, h) for k, h in enumerate(self.handlers)])

    def test_count_times_stride_also_counts_as_a_bound(self):
        self.assertIsNotNone(sv.parse_config_table(self.image, self.table, self.in_code, {48}))

    def test_without_a_matching_bound_nothing_is_returned(self):
        self.assertIsNone(sv.parse_config_table(self.image, self.table, self.in_code, {7}))


class ScanTests(unittest.TestCase):
    def test_thunk_is_named_and_table_roots_carry_their_ids(self):
        image, functions, handlers, thunk, table = build()
        thunks, root_thunks, roots, calls, tables = sv.scan(image, functions, CODE, {0x158: "def_inh"})
        self.assertEqual(thunks, {thunk: 0x158})
        self.assertEqual(root_thunks, {thunk: "def_inh"})
        self.assertEqual(calls["def_inh"], 1)
        self.assertEqual([(t.base, t.stride, len(t.records)) for t in tables], [(table, 16, 3)])
        self.assertEqual(sorted((r.ident, r.entry) for r in roots), [(40 + k, h) for k, h in enumerate(handlers)])

    def test_a_table_whose_length_is_not_a_loop_bound_is_rejected(self):
        image, functions, *_ = build(count=3, bound=9)
        *_, roots, _calls, tables = sv.scan(image, functions, CODE, {0x158: "def_inh"})
        self.assertEqual(tables, [])


if __name__ == "__main__":
    unittest.main()

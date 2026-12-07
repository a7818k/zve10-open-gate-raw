"""tools/research/avcam_indirect.py: function-pointer tables and indirect call edges.

Constructed Thumb fixtures only; no firmware image is needed.
"""
import struct
import unittest

from tools.research import avcam_indirect as ind

BASE = ind.ORIL_BASE
LEAF = struct.pack("<HH", 0x2000, 0x4770)          # movs r0,#0 ; bx lr


def pic_loader(pc: int, target: int, reg: int = 3) -> bytes:
    """ldr rR,[pc,#4] ; add rR,pc ; bx lr ; nop ; .word target-(add+4).  pc must be word aligned."""
    add_at = pc + 2
    return struct.pack("<HHHHI", 0x4801 | (reg << 8), 0x4478 | reg, 0x4770, 0xBF00,
                       (target - (add_at + 4)) & 0xFFFFFFFF)


class Image:
    def __init__(self, size: int = 0x2000) -> None:
        self.data = bytearray(size)
        self.functions: dict[int, int] = {}

    def put(self, va: int, blob: bytes, function: bool = True) -> int:
        self.data[va - BASE:va - BASE + len(blob)] = blob
        if function:
            self.functions[va] = len(blob)
        return va

    def words(self, va: int, values) -> None:
        self.put(va, struct.pack(f"<{len(values)}I", *values), function=False)


def fixture():
    img = Image()
    leaves = [img.put(BASE + 0x100 + 0x10 * k, LEAF) for k in range(6)]
    code = ((BASE + 0x100, BASE + 0x800),)
    # consecutive table at 0x1000: three indexed leaves and one code pointer the catalogue missed
    img.words(BASE + 0x1000, [leaves[0] | 1, leaves[1] | 1, (BASE + 0x1F2) | 1, leaves[2] | 1])
    # record array at 0x1100, stride 16, handler column at +4
    for row in range(4):
        img.words(BASE + 0x1100 + 16 * row, [row, leaves[3 + row % 3] | 1, 7, 0])
    # an object at 0x1200 whose first word points into the 0x1000 table
    img.words(BASE + 0x1200, [BASE + 0x1000, 0x55])
    callers = {
        "table": img.put(BASE + 0x400, pic_loader(BASE + 0x400, BASE + 0x1000)),
        "record": img.put(BASE + 0x420, pic_loader(BASE + 0x420, BASE + 0x1104)),
        "object": img.put(BASE + 0x440, pic_loader(BASE + 0x440, BASE + 0x1200)),
        "callback": img.put(BASE + 0x460, pic_loader(BASE + 0x460, leaves[5] | 1, reg=0)),
    }
    return img, leaves, code, callers


class TableTests(unittest.TestCase):
    def test_runs_records_and_unindexed_pointers(self):
        img, leaves, code, _ = fixture()
        tables = {t.start: t for t in ind.find_tables(bytes(img.data), set(img.functions), BASE, code)}
        run = tables[BASE + 0x1000]
        self.assertEqual((run.stride, run.entries, run.unindexed),
                         (4, (leaves[0], leaves[1], leaves[2]), (BASE + 0x1F2,)))
        record = tables[BASE + 0x1104]
        self.assertEqual(record.stride, 16)
        self.assertEqual(len(record.entries), 4)

    def test_short_or_data_only_runs_are_not_tables(self):
        img = Image()
        a = img.put(BASE + 0x100, LEAF)
        img.words(BASE + 0x1000, [a | 1, a | 1])             # only two words
        img.words(BASE + 0x1100, [(BASE + 0x900) | 1] * 5)   # outside code, not indexed
        self.assertEqual(ind.find_tables(bytes(img.data), set(img.functions), BASE,
                                         ((BASE + 0x100, BASE + 0x800),)), [])


class EdgeTests(unittest.TestCase):
    def setUp(self):
        self.img, self.leaves, code, self.callers = fixture()
        tables, edges = ind.scan(bytes(self.img.data), self.img.functions, BASE, code)
        self.by = {}
        for e in edges:
            self.by.setdefault(e.caller, []).append(e)

    def test_pic_address_of_a_table_links_every_indexed_entry(self):
        edges = self.by[self.callers["table"]]
        self.assertEqual(sorted(e.callee for e in edges), sorted(self.leaves[:3]))
        self.assertTrue(all(e.kind == "table" and e.via == "pic" and e.table == BASE + 0x1000 for e in edges))

    def test_address_inside_a_record_array_links_its_column(self):
        callees = {e.callee for e in self.by[self.callers["record"]]}
        self.assertEqual(callees, set(self.leaves[3:6]))

    def test_object_first_word_is_followed_one_step(self):
        edges = self.by[self.callers["object"]]
        self.assertEqual({e.via for e in edges}, {"object"})
        self.assertEqual({e.callee for e in edges}, set(self.leaves[:3]))

    def test_exact_thumb_address_is_address_taken(self):
        (edge,) = self.by[self.callers["callback"]]
        self.assertEqual((edge.callee, edge.kind, edge.via), (self.leaves[5], "address-taken", "pic"))

    def test_leaves_form_no_edges(self):
        self.assertFalse(any(leaf in self.by for leaf in self.leaves))


if __name__ == "__main__":
    unittest.main()

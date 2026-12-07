"""tools/research/avcam_xbuild.py: cross-build function matching and address translation.

Constructed Thumb fixtures only; no firmware image is needed.
"""
import struct
import unittest

from tools.research import avcam_xbuild as x

BASE = x.ORIL_BASE


def bl(pc: int, target: int) -> bytes:
    """Thumb-2 BL encoding from pc to target."""
    offset = target - (pc + 4)
    s = (offset >> 24) & 1
    i1, i2 = (offset >> 23) & 1, (offset >> 22) & 1
    imm10, imm11 = (offset >> 12) & 0x3FF, (offset >> 1) & 0x7FF
    j1, j2 = (~i1 ^ s) & 1, (~i2 ^ s) & 1
    return struct.pack("<HH", 0xF000 | (s << 10) | imm10, 0xD000 | (j1 << 13) | (j2 << 11) | imm11)


def h(*halfwords: int) -> bytes:
    return struct.pack(f"<{len(halfwords)}H", *halfwords)


def leaf(tag: int, length: int = 8) -> bytes:
    """push {r4,lr}; movs r0,#tag; (length) x adds r0,#1; pop {r4,pc}."""
    return h(0xB510, 0x2000 | tag) + h(*([0x3001] * length)) + h(0xBD10)


def caller(pc: int, callees: list[int], literal: int) -> bytes:
    """push; ldr r3,[pc,#k]; add r3,pc; bl ...; pop; align; .word literal."""
    body = bytearray(h(0xB510))
    ldr_at = len(body)
    body += h(0x4B00)                      # patched below
    add_at = len(body)
    body += h(0x447B)                      # add r3, pc
    for target in callees:
        body += bl(pc + len(body), target)
    body += h(0xBD10)
    while (len(body) % 4) != 0:
        body += h(0xBF00)
    literal_at = len(body)
    imm = literal_at - ((ldr_at + 4) & ~3)
    body[ldr_at:ldr_at + 2] = h(0x4B00 | (imm // 4))
    pic = (literal - (pc + add_at + 4)) & 0xFFFFFFFF
    body += struct.pack("<I", pic)
    return bytes(body)


def make_build(shift: int, data_shift: int, tags=(1, 2, 3), strings=None, refs=None) -> x.Build:
    """Three leaves, one caller of all three, then a data region; code moved by `shift`."""
    image = bytearray(0x2000)
    functions = {}
    pc = BASE + 0x100 + shift
    leaf_vas = []
    for tag in tags:
        code = leaf(tag, 6 + tag)
        image[pc - BASE:pc - BASE + len(code)] = code
        functions[pc] = len(code)
        leaf_vas.append(pc)
        pc += len(code) + 0x10
    pc = (pc + 3) & ~3                     # the caller's literal offset assumes a word-aligned start
    data_va = BASE + 0x1000 + data_shift
    code = caller(pc, [v | 1 for v in leaf_vas], data_va + 0x40)
    image[pc - BASE:pc - BASE + len(code)] = code
    functions[pc] = len(code)
    image[data_va - BASE:data_va - BASE + 0x80] = bytes(range(0x80))
    return x.Build(bytes(image), functions, strings or {}, refs or {})


class FingerprintTests(unittest.TestCase):
    def test_masks_branch_targets_and_pc_literals(self):
        a, b = make_build(0, 0), make_build(0x40, 0x80)
        a.fingerprint_all()
        b.fingerprint_all()
        ca, cb = a.fp[max(a.fp)], b.fp[max(b.fp)]
        self.assertEqual(ca.strict, cb.strict)
        self.assertEqual(len(ca.calls), 3)
        self.assertEqual([c & ~1 for c in cb.calls], sorted(b.fp)[:3])
        self.assertEqual(ca.addresses, [BASE + 0x1040])
        self.assertEqual(cb.addresses, [BASE + 0x10C0])

    def test_immediate_change_keeps_loose_but_not_strict(self):
        one = x.fingerprint(leaf(1) + b"\0" * 4, BASE, len(leaf(1)))
        two = x.fingerprint(leaf(2) + b"\0" * 4, BASE, len(leaf(2)))
        self.assertNotEqual(one.strict, two.strict)
        self.assertEqual(one.loose, two.loose)

    def test_build_paths_are_cut_to_file_names(self):
        self.assertEqual(x.normalize_text("/home/a/181H/src/mcTsk/mcConfig.h"), "mcConfig.h")
        self.assertEqual(x.normalize_text("plain"), "plain")


class MatchAndTranslateTests(unittest.TestCase):
    def setUp(self):
        self.old, self.new = make_build(0, 0), make_build(0x40, 0x80)
        self.old.fingerprint_all()
        self.new.fingerprint_all()
        self.matcher = x.Matcher(self.old, self.new)
        self.matcher.run(use_commands=False)

    def test_every_function_pairs_with_its_moved_copy(self):
        self.assertEqual(self.matcher.pairs, {a: a + 0x40 for a in self.old.functions})

    def test_code_offsets_survive_and_keep_the_thumb_bit(self):
        anchors = self.matcher.data_anchors()
        t = x.Translator(self.old, self.new, self.matcher.pairs, anchors)
        first = min(self.old.functions)
        r = t.translate(first + 4 | 1)
        self.assertEqual((r.new, r.method), (first + 0x44 | 1, "function-exact"))

    def test_data_anchor_comes_from_matched_pic_load(self):
        anchors = self.matcher.data_anchors()
        self.assertEqual(anchors, {BASE + 0x1040: BASE + 0x10C0})
        t = x.Translator(self.old, self.new, self.matcher.pairs, anchors)
        self.assertEqual(t.translate(BASE + 0x1040).method, "data-anchor")

    def test_data_between_agreeing_anchors_is_bracketed_and_byte_checked(self):
        anchors = {BASE + 0x1000: BASE + 0x1080, BASE + 0x1060: BASE + 0x10E0}
        t = x.Translator(self.old, self.new, self.matcher.pairs, anchors)
        r = t.translate(BASE + 0x1010)
        self.assertEqual((r.new, r.method), (BASE + 0x1090, "data-bracketed"))
        self.assertTrue(r.detail.endswith("bytes-equal"))

    def test_fail_closed_cases(self):
        anchors = {BASE + 0x1000: BASE + 0x1080, BASE + 0x1060: BASE + 0x1100,
                   BASE + 0x1800: BASE + 0x1880, BASE + 0x1A00: BASE + 0x1B00}
        t = x.Translator(self.old, self.new, {}, anchors)
        # deltas disagree, but the 32 bytes at the address recur exactly once nearby
        recovered = t.translate(BASE + 0x1010)
        self.assertEqual((recovered.new, recovered.method), (BASE + 0x1090, "data-window"))
        # deltas disagree over zero-filled bytes: no unique window, so no address
        closed = t.translate(BASE + 0x1900)
        self.assertEqual((closed.new, closed.method), (None, "data-delta-changes"))
        self.assertEqual(t.translate(min(self.old.functions)).method, "unmatched-function")
        self.assertEqual(t.translate(BASE + 0x1F00).method, "no-anchor")


class VetoTests(unittest.TestCase):
    def test_disjoint_string_texts_block_a_pair(self):
        old = make_build(0, 0, strings={BASE + 0x1800: "enc/a_i.cpp"}, refs=None)
        new = make_build(0x40, 0x80, strings={BASE + 0x1880: "enc/b_i.cpp"})
        first_old, first_new = min(old.functions), min(new.functions)
        old.string_refs[BASE + 0x1800].add(first_old)
        new.string_refs[BASE + 0x1880].add(first_new)
        old.ref_texts[first_old].add("a_i.cpp")
        new.ref_texts[first_new].add("b_i.cpp")
        old.fingerprint_all()
        new.fingerprint_all()
        m = x.Matcher(old, new)
        m.run(use_commands=False)
        self.assertNotIn(first_old, m.pairs)
        self.assertGreaterEqual(m.vetoed, 1)


class ReverseAndWindowTests(unittest.TestCase):
    def setUp(self):
        self.old, self.new = make_build(0, 0), make_build(0x40, 0x80)
        self.old.fingerprint_all()
        self.new.fingerprint_all()
        m = x.Matcher(self.old, self.new)
        m.run(use_commands=False)
        self.pairs, self.anchors = m.pairs, m.data_anchors()

    def test_invert_drops_shared_targets(self):
        self.assertEqual(x.invert({1: 10, 2: 20, 3: 20}), {10: 1})

    def test_reverse_translation_undoes_the_forward_one(self):
        back = x.Translator(self.new, self.old, x.invert(self.pairs), x.invert(self.anchors))
        first = min(self.new.functions)
        self.assertEqual(back.translate(first + 4 | 1).new, first - 0x40 + 4 | 1)
        self.assertEqual(back.translate(BASE + 0x10C0).new, BASE + 0x1040)

    def test_unpaired_function_falls_back_to_a_unique_window_between_paired_neighbours(self):
        middle = sorted(self.old.functions)[1]
        pairs = dict(self.pairs)
        del pairs[middle]
        t = x.Translator(self.old, self.new, pairs, self.anchors)
        r = t.translate(middle | 1)
        self.assertEqual((r.new, r.method), (middle + 0x40 | 1, "code-window"))

    def test_window_without_paired_neighbours_stays_closed(self):
        middle = sorted(self.old.functions)[1]
        t = x.Translator(self.old, self.new, {}, self.anchors)
        self.assertIsNone(t.translate(middle | 1).new)


if __name__ == "__main__":
    unittest.main()

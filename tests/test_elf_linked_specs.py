"""Tests for the linked replay of libmpr.so / libObj.so exports (E2749).

The fixture is a pair of small ELF32 ARM shared objects built here byte by
byte (no firmware byte): a target ``libt.so`` whose exported function calls an
import through an A32 PLT entry, and a provider ``libp.so`` that defines it.
The last class checks the tracked ledgers against the shards.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research import elf_leaf_specs as specs  # noqa: E402
from tools.research import elf_linked_specs as linked  # noqa: E402

try:
    import unicorn  # noqa: F401
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False


def blx(site: int, target: int) -> bytes:
    """Thumb-2 ``BLX #imm`` (to A32) at ``site``."""
    offset = target - ((site + 4) & ~3)
    sign = 1 if offset < 0 else 0
    j1 = (~((offset >> 23) & 1 ^ sign)) & 1
    j2 = (~((offset >> 22) & 1 ^ sign)) & 1
    hw1 = 0xF000 | (sign << 10) | ((offset >> 12) & 0x3FF)
    hw2 = 0xC000 | (j1 << 13) | (j2 << 11) | ((offset >> 1) & 0x7FE)
    return struct.pack("<HH", hw1, hw2)


PLT, SLOT, ENTRY = 0xC0, 0x1010, 0x100
# add ip, pc, #0; add ip, ip, #0xf00; ldr pc, [ip, #0x48]!  ->  ip = 0xc8 + 0xf00 + 0x48 = 0x1010
PLT_WORDS = (0xE28FC000, 0xE28CCC0F, 0xE5BCF048)
# push {r7, lr}; blx PLT; adds r0, #1; pop {r7, pc}
TARGET_CODE = bytes.fromhex("80b5") + blx(ENTRY + 2, PLT) + bytes.fromhex("013080bd")
PROVIDER_CODE = bytes.fromhex("07207047")           # movs r0, #7; bx lr
# ldr r1, [pc, #4]; add r1, pc; ldr r0, [r1]; bx lr; .word 0x1300 - 0x106
# (reads the zero .bss word at 0x1300 of the target's writable segment)
BSS_READ_CODE = bytes.fromhex("0149794408687047") + struct.pack("<I", 0x1300 - 0x106)


def build_so(soname: str, needed: list[str], code: bytes, exports: list[tuple[str, int, int]],
             imports: list[str], with_plt: bool) -> bytes:
    """Two PT_LOADs (r-x at 0, rw- at 0x1000), .dynsym/.dynstr/.dynamic, optional PLT/GOT."""
    image = bytearray(0x1400)
    image[ENTRY:ENTRY + len(code)] = code
    if with_plt:
        image[PLT:PLT + 12] = struct.pack("<3I", *PLT_WORDS)
    dynstr = bytearray(b"\0")

    def string(text: str) -> int:
        offset = len(dynstr)
        dynstr.extend(text.encode() + b"\0")
        return offset

    dynsym = bytearray(16)
    for name, value, size in exports:
        dynsym += struct.pack("<IIIBBH", string(name), value, size, 0x12, 0, 4)
    first_import = len(dynsym) // 16
    for name in imports:
        dynsym += struct.pack("<IIIBBH", string(name), 0, 0, 0x12, 0, 0)
    needed_offsets = [string(name) for name in needed]
    soname_offset = string(soname)
    dynsym_off, dynstr_off, rel_off = 0x200, 0x300, 0x380
    image[dynsym_off:dynsym_off + len(dynsym)] = dynsym
    image[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    rel = b""
    if with_plt:
        rel = struct.pack("<II", SLOT, (first_import << 8) | linked.R_ARM_JUMP_SLOT)
        image[rel_off:rel_off + len(rel)] = rel
        image[SLOT:SLOT + 4] = struct.pack("<I", PLT - 20)   # lazy value: PLT0
    dynamic = b"".join(struct.pack("<iI", linked.DT_NEEDED, offset) for offset in needed_offsets)
    dynamic += struct.pack("<iI", linked.DT_SONAME, soname_offset)
    if with_plt:
        dynamic += struct.pack("<iIiIiI", 23, rel_off, 2, len(rel), 20, 17)
    dynamic += struct.pack("<iI", 0, 0)
    dyn_off = 0x1100
    image[dyn_off:dyn_off + len(dynamic)] = dynamic
    shstr = b"\0.dynsym\0.dynstr\0.text\0.plt\0.dynamic\0.shstrtab\0"
    shstr_off = 0x1300
    image[shstr_off:shstr_off + len(shstr)] = shstr
    sections = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (1, 11, 2, dynsym_off, dynsym_off, len(dynsym), 2, 1, 4, 16),
        (9, 3, 2, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0),
        (17, 1, 6, ENTRY, ENTRY, 0x40, 0, 0, 4, 0),
        (23, 1, 6, PLT, PLT, 12 if with_plt else 0, 0, 0, 4, 0),
        (28, 6, 3, dyn_off, dyn_off, len(dynamic), 2, 0, 4, 8),
        (37, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]
    shoff = len(image)
    image += b"".join(struct.pack("<10I", *section) for section in sections)
    phoff = 0x34
    header = bytearray(0x34)
    header[:16] = b"\x7fELF\x01\x01\x01" + bytes(9)
    struct.pack_into("<HHIIIIIHHHHHH", header, 16, 3, 40, 1, 0, phoff, shoff, 0x05000000,
                     0x34, 32, 3, 40, len(sections), 6)
    image[:0x34] = header
    image[phoff:phoff + 32] = struct.pack("<8I", 1, 0, 0, 0, 0x1000, 0x1000, 5, 0x1000)
    image[phoff + 32:phoff + 64] = struct.pack("<8I", 1, 0x1000, 0x1000, 0x1000, 0x200, 0x400,
                                               6, 0x1000)
    image[phoff + 64:phoff + 96] = struct.pack("<8I", 2, dyn_off, dyn_off, dyn_off,
                                               len(dynamic), len(dynamic), 6, 4)
    return bytes(image)


class Fixture(unittest.TestCase):
    provided = True
    target_code = TARGET_CODE

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        tree = Path(self.tmp.name)
        lib15, lib7 = tree / linked.LIB_DIRS[0], tree / linked.LIB_DIRS[1]
        lib15.mkdir(parents=True)
        lib7.mkdir(parents=True)
        (lib15 / "libt.so").write_bytes(build_so(
            "libt.so", ["libp.so"], self.target_code,
            [("t_export", ENTRY | 1, len(self.target_code))],
            ["p_func"], True))
        provided = [("p_func", ENTRY | 1, 4)] if self.provided else [("p_other", ENTRY | 1, 4)]
        (lib7 / "libp-1.0.so").write_bytes(build_so("libp.so", [], PROVIDER_CODE, provided,
                                                    [], False))
        self.tree = tree

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def image(self, base: int = 0) -> linked.LinkedImage:
        return linked.LinkedImage(self.tree, "libt.so", check_pins=False, target_base=base)


class LinkedSet(Fixture):
    def test_closure_by_soname(self) -> None:
        order, index = linked.closure(self.tree, "libt.so")
        self.assertEqual(order, ["libp.so"])
        self.assertEqual(index["libp.so"].name, "libp-1.0.so")

    def test_unpinned_inputs_are_refused(self) -> None:
        with self.assertRaises(SystemExit):
            linked.LinkedImage(self.tree, "libt.so")

    def test_jump_slot_bound_eagerly(self) -> None:
        image = self.image()
        provider = image.by_name["libp.so"]
        self.assertEqual(provider.base, linked.PROVIDER_BASE)
        self.assertEqual(image.word(SLOT), linked.PROVIDER_BASE + (ENTRY | 1))
        self.assertEqual(image.places[SLOT]["provider"], "libp.so")
        self.assertEqual(image.plt_slots, {PLT: SLOT})

    def test_plt_slot_decode(self) -> None:
        self.assertEqual(linked._plt_slot(PLT, PLT_WORDS), SLOT)
        # libmpr.so .plt entry shape: add ip, pc, #0xa00000; add ip, ip, #0x76000; ldr pc, [ip, #0xd7c]!
        self.assertEqual(linked._plt_slot(0x1919D8, (0xE28FC60A, 0xE28CCA76, 0xE5BCFD7C)),
                         0x1919E0 + 0xA00000 + 0x76000 + 0xD7C)
        self.assertIsNone(linked._plt_slot(0, (0xE28FC000, 0xE28CCC0F, 0xE59CF048)))

    def test_return_and_pc_writers(self) -> None:
        self.assertTrue(linked._is_return("bx", "lr"))
        self.assertTrue(linked._is_return("pop", "{r4, pc}"))
        self.assertTrue(linked._is_return("ldr", "pc, [sp], #4"))
        self.assertFalse(linked._is_return("bx", "r3"))
        self.assertTrue(linked._writes_pc("bx", "r3"))
        self.assertTrue(linked._writes_pc("ldr", "pc, [r3, #4]"))
        self.assertFalse(linked._writes_pc("str", "pc, [sp]"))

    def test_decode_row_names_the_plt_provider(self) -> None:
        decoded = linked.decode_row(self.image(), ENTRY, ENTRY + len(TARGET_CODE))
        self.assertEqual(decoded["plt"], {ENTRY + 2: PLT})
        self.assertEqual(decoded["returns"], [ENTRY + 8])
        self.assertEqual(len(decoded["insns"]), 4)


@unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
class Tiers(Fixture):
    def test_symbolic_tier_runs_the_provider(self) -> None:
        result = linked.symbolic_tier(self.image(), ENTRY, len(TARGET_CODE))
        self.assertEqual(result["status"], "proven", result)
        self.assertIn("ret r0=8", result["contract"])
        self.assertEqual(result["plt_calls"], [{"entry": f"{PLT:#010x}", "symbol": "p_func",
                                                "provider": "libp.so"}])
        self.assertEqual(result["provider_instruction_count"], 2)

    def test_concrete_tier_returns_through_the_provider(self) -> None:
        machine = linked.Machine(self.image(linked.RUN_BASE))
        result = linked.concrete_tier(self.image(), machine, ENTRY, len(TARGET_CODE))
        self.assertEqual(result["status"], "decompiled", result)
        for run in result["runs"]:
            self.assertEqual((run["outcome"], run["r0_r1"][0], run["provider_instructions"]),
                             ("return", "0x8", 2))
        self.assertEqual(result["own_executed_clean"], 4)
        addresses = result["addresses"]
        self.assertEqual(addresses["direct_callees"], [f"{PLT:#010x}"])
        self.assertEqual(addresses["plt_calls"],
                         [[f"{ENTRY + 2:#010x}", f"{PLT:#010x}", "p_func", "libp.so"]])
        self.assertEqual(addresses["branches"], [])
        self.assertEqual(addresses["return_sites"], [f"{ENTRY + 8:#010x}"])
        self.assertEqual(addresses["body_sha256"], hashlib.sha256(TARGET_CODE).hexdigest())
        self.assertEqual(addresses["decode_sha256"], result["decode_sha256"])
        self.assertIsNone(result["startup_state"])


@unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
class StartupState(Fixture):
    target_code = BSS_READ_CODE

    def test_unwritten_zero_read_of_own_segment_is_flagged(self) -> None:
        machine = linked.Machine(self.image(linked.RUN_BASE))
        result = linked.concrete_tier(self.image(), machine, ENTRY, len(BSS_READ_CODE))
        self.assertEqual(result["status"], "decompiled", result)
        for run in result["runs"]:
            self.assertEqual((run["outcome"], run["startup_zero_reads"],
                              run["first_startup_zero_read"]), ("return", 1, "0x00001300"))
        self.assertEqual(result["startup_state"],
                         {"clean_runs": 4, "zero_reads": 1, "first_zero_read": "0x00001300"})


@unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
class Unbound(Fixture):
    provided = False

    def test_unbound_import_stops_both_tiers(self) -> None:
        image = self.image()
        self.assertTrue(image.places[SLOT]["unbound"])
        result = linked.symbolic_tier(image, ENTRY, len(TARGET_CODE))
        self.assertEqual((result["status"], result["reason"]), ("rejected", "unbound-import"))
        machine = linked.Machine(self.image(linked.RUN_BASE))
        concrete = linked.concrete_tier(image, machine, ENTRY, len(TARGET_CODE))
        self.assertEqual(concrete["status"], "rejected")
        self.assertEqual({run["outcome"] for run in concrete["runs"]}, {"unbound-import"})
        self.assertEqual({run["detail"] for run in concrete["runs"]}, {"p_func"})


class LedgerRules(unittest.TestCase):
    def record(self, **changes) -> dict:
        record = {"va": "0x00000100", "roles": {"linked": ["E2749"]}, "shard": "T1",
                  "origins": ["dynsym-export"], "symbols": ["f"], "state": "DECOMPILED",
                  "runs": [["a", "return", 3, 0, 3, "", 0], ["b", "return", 3, 0, 3, "", 0]],
                  "proof": ["x; receipt sha256 abc"], "receipt_sha256": "abc"}
        record.update({key: [] for key in linked.ADDRESS_FIELDS})
        record.update(changes)
        return record

    def test_decompiled_needs_two_clean_runs(self) -> None:
        linked.check_ledger([self.record()])
        with self.assertRaises(ValueError):
            linked.check_ledger([self.record(runs=[["a", "return", 3, 0, 3, "", 0],
                                                   ["b", "svc", 3, 0, 3, "libc.so.6+0x10", 0]])])

    def test_decompiled_needs_its_addresses_and_startup_flag(self) -> None:
        record = self.record()
        del record["direct_callees"]
        with self.assertRaises(ValueError):
            linked.check_ledger([record])
        flagged = [["a", "return", 3, 0, 3, "", 1], ["b", "return", 3, 0, 3, "", 2]]
        with self.assertRaises(ValueError):
            linked.check_ledger([self.record(runs=flagged)])
        linked.check_ledger([self.record(runs=flagged, startup_state={
            "clean_runs": 2, "zero_reads": 1, "first_zero_read": "0x00001300"})])

    def test_spec_ready_needs_a_plt_call(self) -> None:
        with self.assertRaises(ValueError):
            linked.check_ledger([self.record(state="SPEC_READY", plt_calls=[], contract="x")])

    def test_order_and_receipt(self) -> None:
        with self.assertRaises(ValueError):
            linked.check_ledger([self.record(), self.record()])
        with self.assertRaises(ValueError):
            linked.check_ledger([self.record(proof=["no receipt"])])


class TrackedLedgers(unittest.TestCase):
    """The tracked E2749 ledgers agree with the shards (no firmware needed)."""

    def test_ledgers_agree_with_the_shards(self) -> None:
        for library in specs.LIBRARIES.values():
            map_dir = ROOT / library.map_dir
            path = map_dir / linked.LEDGER
            if not path.is_file():
                continue
            with self.subTest(library=library.name):
                self.assertLess(path.stat().st_size, 2 * 1024 * 1024)
                records = specs.read_ledger(path)
                linked.check_ledger(records)
                graded = {}
                superseded = {}
                for shard_path in sorted((map_dir / "shards").glob("*.json")):
                    shard = json.loads(shard_path.read_text(encoding="utf-8"))
                    for item in shard["exports"]:
                        if item["evidence"] == [linked.EVIDENCE]:
                            graded[item["symbol"]] = (shard["domain"], item["state"])
                        elif linked.EVIDENCE in item["evidence"]:
                            superseded[item["symbol"]] = (shard["domain"], item["state"])
                    block = shard["functions"]
                    self.assertEqual(block["total"], block["unmapped"] + block["located"]
                                     + block["decompiled"] + block["spec_ready"])
                expected = {name: (record["shard"], record["state"]) for record in records
                            if record["state"] != linked.STATE_KEPT
                            for name in record["symbols"]}
                for name, (domain, state) in superseded.items():
                    self.assertIn(name, expected)
                    self.assertEqual(domain, expected[name][0])
                    self.assertIn(state, ("DECOMPILED", "SPEC_READY"))
                self.assertEqual(graded, {k: v for k, v in expected.items() if k not in superseded})


if __name__ == "__main__":
    unittest.main()

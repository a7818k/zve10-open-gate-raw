"""Unit tests for ``tools.research.elf_tag_xrefs`` on a constructed ELF32 Thumb fixture.

The fixture is assembled by hand (no firmware bytes): Thumb functions that
materialize tag-string addresses through each supported pattern, plus negative
cases (register rewritten, conditional rewrite in an IT block, unreached code,
data-only and unreferenced strings).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest

from tools.research import elf_tag_xrefs as tx

TEXT, RODATA, DATA, RELDYN = 0x1000, 0x1100, 0x1200, 0x1300
DYNSYM, DYNSTR, EXIDX, SHSTR, SHDR = 0x1400, 0x1440, 0x1500, 0x1600, 0x1700
FILE_SIZE = 0x2000

STRINGS = [
    ("ADRT", b"[ADRT] adr target"),
    ("PIC", b"[PIC] pic string"),
    ("REDEF", b"[REDEF] rewritten"),
    ("PFX", b"\t[PFX] prefixed"),
    ("DEAD", b"[DEAD] unreached"),
    ("DATA", b"[DATA] data only"),
    ("NONE", b"[NONE] no ref"),
    ("MOVW", b"[MOVW] movw str"),
    ("COND", b"[COND] conditional"),
    ("KEEP", b"[KEEP] already located"),
    ("ARMT", b"[ARMT] arm pair"),
]
FUNCS = (0x1000, 0x1020, 0x1040, 0x1060, 0x1070, 0x1080, 0x10A0)


def _movw_movt(rd: int, imm16: int, top: bool) -> bytes:
    imm4, i, imm3, imm8 = imm16 >> 12, (imm16 >> 11) & 1, (imm16 >> 8) & 7, imm16 & 0xFF
    hw1 = (0xF2C0 if top else 0xF240) | (i << 10) | imm4
    hw2 = (imm3 << 12) | (rd << 8) | imm8
    return struct.pack("<HH", hw1, hw2)


def build_fixture() -> tuple[bytes, dict[str, int]]:
    buf = bytearray(FILE_SIZE)
    # .rodata: tag strings, the first one 4-aligned for ADR.
    addr: dict[str, int] = {}
    cur = RODATA
    for tag, text in STRINGS:
        addr[tag] = cur
        buf[cur:cur + len(text) + 1] = text + b"\x00"
        cur += len(text) + 1
    pfx_cstart = addr["PFX"]           # the tab byte; the indexer string starts one byte later

    def put(at: int, hws: list[int]) -> None:
        for k, h in enumerate(hws):
            struct.pack_into("<H", buf, at + 2 * k, h)

    # F 0x1000: push; ldr r0,[pc,#8]; add r0,pc; nop; pop; nop; literal (PIC pair)
    put(0x1000, [0xB510, 0x4802, 0x4478, 0xBF00, 0xBD10, 0xBF00])
    struct.pack_into("<I", buf, 0x100C, (addr["PIC"] - (0x1004 + 4)) & 0xFFFFFFFF)
    # G 0x1020: push; ldr r1,[pc,#8]; movs r1,#0; add r1,pc; pop; nop; literal (rewritten)
    put(0x1020, [0xB510, 0x4902, 0x2100, 0x4479, 0xBD10, 0xBF00])
    struct.pack_into("<I", buf, 0x102C, (addr["REDEF"] - (0x1026 + 4)) & 0xFFFFFFFF)
    # H 0x1040: ldr r0,[pc,#0]; bx lr; relocated literal -> tab before [PFX]
    put(0x1040, [0x4800, 0x4770])
    struct.pack_into("<I", buf, 0x1044, pfx_cstart)
    # dead code after H's literal (no exidx entry, no caller): ldr r2,[pc,#4]; add r2,pc; bx lr
    put(0x1048, [0x4A01, 0x447A, 0x4770, 0xBF00])
    struct.pack_into("<I", buf, 0x1050, (addr["DEAD"] - (0x104A + 4)) & 0xFFFFFFFF)
    # K 0x1060: adr r0, [ADRT]; bx lr
    imm8 = (addr["ADRT"] - ((0x1060 + 4) & ~3)) // 4
    put(0x1060, [0xA000 | imm8, 0x4770])
    # M 0x1070: movw r3,#lo; movt r3,#hi; add r3,pc; bx lr
    value = (addr["MOVW"] - (0x1078 + 4)) & 0xFFFFFFFF
    buf[0x1070:0x1074] = _movw_movt(3, value & 0xFFFF, False)
    buf[0x1074:0x1078] = _movw_movt(3, value >> 16, True)
    put(0x1078, [0x447B, 0x4770])
    # N 0x1080: ldr r0,[pc,#8]; cmp r1,#0; it eq; moveq r0,#1; add r0,pc; bx lr; literal
    put(0x1080, [0x4802, 0x2900, 0xBF08, 0x2001, 0x4478, 0x4770])
    struct.pack_into("<I", buf, 0x108C, (addr["COND"] - (0x1088 + 4)) & 0xFFFFFFFF)

    # A 0x10A0 (ARM): ldr r0,[pc,#4]; add r0,pc,r0; bx lr; literal
    struct.pack_into("<III", buf, 0x10A0, 0xE59F0004, 0xE08F0000, 0xE12FFF1E)
    struct.pack_into("<I", buf, 0x10AC, (addr["ARMT"] - (0x10A4 + 8)) & 0xFFFFFFFF)

    # .data: relocated pointer to [DATA]
    struct.pack_into("<I", buf, DATA, addr["DATA"])
    # .rel.dyn: R_ARM_RELATIVE at H's literal and at the data word
    struct.pack_into("<II", buf, RELDYN, 0x1044, tx.R_ARM_RELATIVE)
    struct.pack_into("<II", buf, RELDYN + 8, DATA, tx.R_ARM_RELATIVE)
    # .dynstr / .dynsym: one exported Thumb function F
    dynstr = b"\x00TagFunc\x00"
    buf[DYNSTR:DYNSTR + len(dynstr)] = dynstr
    struct.pack_into("<IIIBBH", buf, DYNSYM + 16, 1, 0x1001, 0x10, (1 << 4) | 2, 0, 1)
    # .ARM.exidx: one CANTUNWIND entry per function
    for k, f in enumerate(FUNCS):
        e = EXIDX + 8 * k
        struct.pack_into("<II", buf, e, (f - e) & 0x7FFFFFFF, 1)

    names = ["", ".text", ".rodata", ".data", ".rel.dyn", ".dynsym", ".dynstr",
             ".ARM.exidx", ".shstrtab"]
    shstr = b""
    offs = {}
    for nm in names:
        offs[nm] = len(shstr)
        shstr += nm.encode() + b"\x00"
    buf[SHSTR:SHSTR + len(shstr)] = shstr
    secs = [
        ("", 0, 0, 0, 0, 0, 0),
        (".text", 1, TEXT, TEXT, 0x100, 0, 0),
        (".rodata", 1, RODATA, RODATA, 0x100, 0, 0),
        (".data", 1, DATA, DATA, 0x10, 0, 0),
        (".rel.dyn", 9, RELDYN, RELDYN, 16, 8, 5),
        (".dynsym", 11, DYNSYM, DYNSYM, 32, 16, 6),
        (".dynstr", 3, DYNSTR, DYNSTR, len(dynstr), 0, 0),
        (".ARM.exidx", 0x70000001, EXIDX, EXIDX, 8 * len(FUNCS), 0, 1),
        (".shstrtab", 3, 0, SHSTR, len(shstr), 0, 0),
    ]
    for k, (nm, typ, va, off, size, entsize, link) in enumerate(secs):
        struct.pack_into("<10I", buf, SHDR + 40 * k, offs[nm], typ, 0, va, off, size, link, 0, 4, entsize)
    # ELF header + one PT_LOAD covering the file at vaddr == offset
    buf[0:16] = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    struct.pack_into("<HHIIIIIHHHHHH", buf, 16, 3, 40, 1, 0, 52, SHDR, 0x05000000,
                     52, 32, 1, 40, len(secs), len(secs) - 1)
    struct.pack_into("<8I", buf, 52, 1, 0, 0, 0, FILE_SIZE, FILE_SIZE, 5, 0x1000)
    return bytes(buf), addr


def write_map(root: Path, data: bytes, prior: dict[str, str] | None = None) -> Path:
    prior = prior or {}
    (root / "shards").mkdir(parents=True)
    (root / "denominators.json").write_text(json.dumps({
        "image_sha256": hashlib.sha256(data).hexdigest(), "tag_count": len(STRINGS)}), encoding="utf-8")
    tags = [{"tag": t, "occurrences": 1, "sample_vaddr": None,
             "state": prior.get(t, "UNMAPPED"), "evidence": []} for t, _ in sorted(STRINGS)]
    (root / "shards" / "X1_all.json").write_text(
        json.dumps({"domain": "X1", "tags": tags}, indent=2) + "\n", encoding="utf-8")
    return root


class ElfTagXrefsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data, self.addr = build_fixture()
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.image = self.root / "fixture.so"
        self.image.write_bytes(self.data)
        self.map_dir = write_map(self.root / "map", self.data, {"KEEP": "LOCATED"})

    def tearDown(self) -> None:
        self.td.cleanup()

    def _records(self) -> dict[str, dict]:
        result = tx.run(self.image, self.map_dir)
        return {r["tag"]: r for r in result["records"]}, result

    def test_tag_strings_use_indexer_rule_and_c_string_prefix(self) -> None:
        im = tx.Image(self.data)
        ts = tx.collect_tag_strings(self.data, im.sections)
        self.assertEqual(sorted(ts.occurrences), sorted(t for t, _ in STRINGS))
        pfx = self.addr["PFX"]
        self.assertEqual(ts.by_tag["PFX"], [pfx + 1])          # indexer skips the tab
        self.assertEqual(ts.suffix_tags(pfx), {"PFX"})          # C string starting at the tab
        self.assertEqual(ts.suffix_tags(pfx + 1), {"PFX"})
        self.assertEqual(ts.suffix_tags(pfx + 3), set())        # "FX] ..." no longer has the tag
        self.assertEqual(ts.suffix_tags(self.addr["PFX"] - 1), set())  # the previous NUL

    def test_located_and_rejected_cases(self) -> None:
        recs, result = self._records()
        f = recs["PIC"]
        self.assertEqual(f["state"], "LOCATED")
        cols = list(tx.CODE_REF_COLUMNS)
        row = dict(zip(cols, f["code_refs"][0]))
        self.assertEqual(row["kind"], "thumb_ldr_add_pc")
        self.assertEqual((row["load"], row["site"]), ("0x00001002", "0x00001004"))
        self.assertEqual(row["function"], "0x00001000")
        self.assertEqual(row["function_source"], "export")
        self.assertEqual(row["symbol"], "TagFunc")

        pfx = dict(zip(cols, recs["PFX"]["code_refs"][0]))
        self.assertEqual(pfx["kind"], "thumb_ldr_literal_reloc")
        self.assertEqual(pfx["target"], f"0x{self.addr['PFX']:08x}")
        self.assertIsNone(pfx["symbol"])
        self.assertEqual(dict(zip(cols, recs["ADRT"]["code_refs"][0]))["kind"], "thumb_adr")
        mv = dict(zip(cols, recs["MOVW"]["code_refs"][0]))
        self.assertEqual((mv["kind"], mv["load"], mv["movt"], mv["site"]),
                         ("thumb_movw_movt_add_pc", "0x00001070", "0x00001074", "0x00001078"))

        arm = dict(zip(cols, recs["ARMT"]["code_refs"][0]))
        self.assertEqual((arm["kind"], arm["load"], arm["site"], arm["function"]),
                         ("arm_ldr_add_pc", "0x000010a0", "0x000010a4", "0x000010a0"))
        self.assertEqual(recs["REDEF"]["state"], "UNMAPPED")
        self.assertEqual(recs["REDEF"]["rejected_counts"], {"register_redefined": 1})
        self.assertEqual(recs["REDEF"]["reason"], "string_without_reference")
        self.assertEqual(recs["COND"]["rejected_counts"], {"register_redefined": 1})
        self.assertEqual(recs["DEAD"]["reason"], "code_reference_unverified")
        self.assertEqual(recs["DEAD"]["unverified_sites"][0]["reason"], "not_reached")
        self.assertEqual(recs["DATA"]["reason"], "data_reference_only")
        self.assertEqual(recs["DATA"]["data_refs"][0]["kind"], "rel_relative")
        self.assertEqual(recs["NONE"]["reason"], "string_without_reference")
        self.assertEqual(recs["KEEP"]["state"], "LOCATED")
        self.assertNotIn("code_refs", recs["KEEP"])
        c = result["header"]["counts"]
        self.assertEqual(c["newly_located"], 5)
        self.assertEqual(c["prior_LOCATED"], 1)

    def test_ledger_is_deterministic_and_has_no_string_text(self) -> None:
        a, b = self.root / "a.jsonl", self.root / "b.jsonl"
        tx.write_ledger(tx.run(self.image, self.map_dir), a)
        tx.write_ledger(tx.run(self.image, self.map_dir), b)
        self.assertEqual(a.read_bytes(), b.read_bytes())
        text = a.read_text(encoding="ascii")
        for _tag, s in STRINGS:
            body = s.decode().split("] ", 1)[1]
            self.assertNotIn(body, text)

    def test_update_shards_only_raises_unmapped_to_located(self) -> None:
        result = tx.run(self.image, self.map_dir)
        self.assertEqual(tx.update_shards(result, "E9999"), 5)
        shard = json.loads((self.map_dir / "shards" / "X1_all.json").read_text(encoding="utf-8"))
        st = {t["tag"]: (t["state"], t["evidence"]) for t in shard["tags"]}
        for t in ("PIC", "PFX", "ADRT", "MOVW", "ARMT"):
            self.assertEqual(st[t], ("LOCATED", ["E9999"]))
        for t in ("REDEF", "COND", "DEAD", "DATA", "NONE"):
            self.assertEqual(st[t], ("UNMAPPED", []))
        self.assertEqual(st["KEEP"], ("LOCATED", []))

    def test_rerun_after_update_reproduces_ledger(self) -> None:
        a, b = self.root / "a.jsonl", self.root / "b.jsonl"
        first = tx.run(self.image, self.map_dir, "E9999")
        tx.write_ledger(first, a)
        tx.update_shards(first, "E9999")
        second = tx.run(self.image, self.map_dir, "E9999")
        tx.write_ledger(second, b)
        self.assertEqual(a.read_bytes(), b.read_bytes())
        self.assertEqual(tx.update_shards(second, "E9999"), 0)

    def test_fail_closed_on_hash_and_occurrence_mismatch(self) -> None:
        other = self.root / "other"
        write_map(other, self.data + b"x")
        with self.assertRaises(tx.XrefError):
            tx.run(self.image, other)
        shard_p = self.map_dir / "shards" / "X1_all.json"
        shard = json.loads(shard_p.read_text(encoding="utf-8"))
        shard["tags"][0]["occurrences"] = 2
        shard_p.write_text(json.dumps(shard), encoding="utf-8")
        with self.assertRaises(tx.XrefError):
            tx.run(self.image, self.map_dir)

    def test_flow_decoder_reaching_definitions(self) -> None:
        im = tx.Image(self.data)
        dec = tx.FlowDecoder(im)
        flow = dec.decode(0x1080, 0x1090, True)
        self.assertIn(0x1088, flow.insns)
        reach = dec.reaching(flow, 0)
        self.assertEqual(reach[0x1088], frozenset({0x1080, 0x1086}))
        flow_f = dec.decode(0x1000, 0x1020, True)
        self.assertNotIn(0x100C, flow_f.insns)  # the literal pool is not decoded as code
        self.assertEqual(dec.reaching(flow_f, 0)[0x1004], frozenset({0x1002}))

    def test_sign_extend_and_arm_immediate(self) -> None:
        self.assertEqual(tx._sx(0x1FFFFFE, 25), -2)
        self.assertEqual(tx._sx(0x0000010, 25), 16)
        self.assertEqual(tx._arm_expand_imm(0x4FF), 0xFF000000)
        self.assertEqual(tx._arm_expand_imm(0x010), 0x10)


if __name__ == "__main__":
    unittest.main()

"""Camera profiles (tools/fw_profiles): catalogue, learning, resolver, ingest, report.

Offline and read-only. Most cases run on small ARM ELF files built here, so no firmware byte
is needed or kept. The real-body cases use the private cache (FW_PROFILES_CACHE, else the
repository's ignored .cache/fw-cache) and are skipped when the ILCE-6400 2.00 or the ILCE-6400A
1.01 is not in it; the container case is skipped without Docker and the wifisync-build:24.04
image.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from tests.test_wifisync_hook_profile import Thumb, build_im_elf
from tools import wifisync_hook_profile as hp
from tools.fw_profiles import catalog as catmod
from tools.fw_profiles import inbox
from tools.fw_profiles import ingest as ig
from tools.fw_profiles import learn as L
from tools.fw_profiles import report as rep
from tools.fw_profiles import resolve as R
from tools.fw_profiles import wifisync as ws

ROOT = Path(__file__).resolve().parents[1]
K57, KA = "ilce6400-fw200-8257", "ilce6400a-fw101-8276"
CACHE = ig.default_cache()
HAVE_BODIES = all((CACHE / k / "usr" / "lib" / "libObj.so").is_file() for k in (K57, KA))
R_ARM_ABS32, R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT, R_ARM_RELATIVE = 2, 21, 22, 23


# ------------------------------------------------------------ a synthetic library

def build_lib(variant: str) -> tuple[bytes, dict]:
    """A small PIC ARM library shaped like the firmware's: exported and hidden Thumb functions,
    a literal pool, a unique string read with ldr + add pc, two identical functions, a vtable
    with RTTI, an imported function behind a PLT stub and an imported variable behind a GOT word.

    Variant A is the reference; B moves everything by 0x40; C (the 'new body') moves by 0x80
    and pads 0x20 bytes before the hook function, so the hook's call offset changes."""
    shift = {"A": 0, "B": 0x40, "C": 0x80}[variant]
    pad = 0x20 if variant == "C" else 0
    TEXT = 0x400 + shift
    RODATA, EXIDX, DATA, GOT = 0xC00 + shift, 0xD00 + shift, 0xE00 + shift, 0xE80 + shift
    PLT = 0x340
    names = ["", "Widget_isHit", "gObj", "Bar", "gImported"]
    dynstr = b"\0" + b"".join(n.encode() + b"\0" for n in names[1:])
    s = {"hello": RODATA, "rtti": RODATA + 0x20, "other": RODATA + 0x30}
    rodata = bytearray(0x40)
    rodata[0:len(b"menu/HELLO_UNIQUE\0")] = b"menu/HELLO_UNIQUE\0"
    rodata[0x20:0x20 + len(b"7MyClass\0")] = b"7MyClass\0"
    rodata[0x30:0x30 + len(b"other\0")] = b"other\0"

    funcs = {}
    text = bytearray()

    def add(name: str, code: bytes, align: int = 4):
        while len(text) % align:
            text.extend(b"\x00\xbf")
        funcs[name] = TEXT + len(text)
        text.extend(code)

    f1 = Thumb(TEXT).h(0xB580, 0x2001, 0xBD80, 0xBF00).finish()           # exported: push; movs r0,#1; pop
    add("F1", f1)
    if pad:
        add("PAD", b"\x00\xbf" * (pad // 2))
    f2 = Thumb(TEXT + len(text))
    f2.h(0xB5F0, 0x4604).call(funcs["F1"], False).ldr(3, 0x12345678 + shift).h(0x6018, 0x2700, 0x3701, 0x2F04,
                                                                               0xD1FC, 0xBDF0)
    add("F2", f2.finish())
    f3 = Thumb(TEXT + len(text))
    f3.h(0xB510)
    add_va = f3.here + 2
    f3.ldr(0, s["hello"] - (add_va + 4)).h(0x4478, 0x2105, 0x2206, 0x2307, 0xBD10)
    add("F3", f3.finish())
    twin = Thumb(0).h(*([0xB570, 0x4605, 0x460C, 0x2600] + [0x3601, 0x1936, 0x42A6] * 15 + [0xBD70])).finish()
    add("F4", twin)
    add("F5", twin)
    text_len = len(text)
    assert TEXT + text_len <= RODATA

    # PLT: header + one stub for Bar through its GOT word.
    got = {"Bar": GOT + 12, "gImported": GOT + 16}
    plt = bytearray(struct.pack("<5I", 0xE52DE004, 0xE59FE004, 0xE08FE00E, 0xE5BEF008, 0))
    stub = PLT + len(plt)
    diff = got["Bar"] - (stub + 8)
    plt += struct.pack("<3I", 0xE28FC600, 0xE28CCA00 | (diff >> 12), 0xE5BCF000 | (diff & 0xFFF))

    # .data.rel.ro: typeinfo (vptr, name) then the vtable (offset-to-top, typeinfo, F1, F2).
    TI, VT = DATA, DATA + 0x10
    data = struct.pack("<4I", 0, s["rtti"], 0, 0) + struct.pack("<4I", 0, TI, funcs["F1"] | 1, funcs["F2"] | 1)
    gobj = DATA + 0x20
    data += struct.pack("<I", 0x55AA)

    def sym(name, value, size, info, shndx):
        return struct.pack("<IIIBBH", dynstr.index(name.encode() + b"\0") if name else 0, value, size, info, 0, shndx)
    dynsym = sym("", 0, 0, 0, 0) + sym("Widget_isHit", funcs["F1"] | 1, len(f1), 0x12, 6) + \
        sym("gObj", gobj, 4, 0x11, 9) + sym("Bar", 0, 0, 0x12, 0) + sym("gImported", 0, 0, 0x11, 0)
    rel_dyn = struct.pack("<II", TI + 4, R_ARM_RELATIVE) + struct.pack("<II", VT + 4, R_ARM_RELATIVE) + \
        struct.pack("<II", VT + 8, R_ARM_RELATIVE) + struct.pack("<II", VT + 12, R_ARM_RELATIVE) + \
        struct.pack("<II", got["gImported"], 4 << 8 | R_ARM_GLOB_DAT)
    rel_plt = struct.pack("<II", got["Bar"], 3 << 8 | R_ARM_JUMP_SLOT)
    order = ["F1", "F2", "F3", "F4", "F5"] if not pad else ["F1", "PAD", "F2", "F3", "F4", "F5"]
    exidx = b"".join(struct.pack("<II", (funcs[f] - (EXIDX + 8 * i)) & 0x7FFFFFFF, 1) for i, f in enumerate(order))
    gotb = struct.pack("<5I", 0, 0, 0, PLT, 0)

    image = bytearray(GOT + len(gotb))
    def put(va, blob):
        image[va:va + len(blob)] = blob
    put(0x100, dynsym)
    put(0x200, dynstr)
    put(0x280, rel_dyn)
    put(0x300, rel_plt)
    put(PLT, plt)
    put(TEXT, text)
    put(RODATA, rodata)
    put(EXIDX, exidx)
    put(DATA, data)
    put(GOT, gotb)
    shstr = b"\0.dynsym\0.dynstr\0.rel.dyn\0.rel.plt\0.plt\0.text\0.rodata\0.ARM.exidx\0.data.rel.ro\0.got\0.shstrtab\0"
    shstr_off = len(image)
    image += shstr + bytes(-len(shstr) % 4)
    shoff = len(image)

    def sh(name, typ, flags, addr, size, link=0, entsize=0):
        return struct.pack("<10I", shstr.index(name.encode() + b"\0") if name else 0, typ, flags, addr,
                           addr if name != ".shstrtab" else shstr_off, size, link, 0, 4, entsize)
    shdrs = [sh("", 0, 0, 0, 0), sh(".dynsym", 11, 2, 0x100, len(dynsym), 2, 16), sh(".dynstr", 3, 2, 0x200, len(dynstr)),
             sh(".rel.dyn", 9, 2, 0x280, len(rel_dyn), 1, 8), sh(".rel.plt", 9, 2, 0x300, len(rel_plt), 1, 8),
             sh(".plt", 1, 6, PLT, len(plt)), sh(".text", 1, 6, TEXT, text_len), sh(".rodata", 1, 2, RODATA, len(rodata)),
             sh(".ARM.exidx", 0x70000001, 0x82, EXIDX, len(exidx), 6), sh(".data.rel.ro", 1, 3, DATA, len(data)),
             sh(".got", 1, 3, GOT, len(gotb)), sh(".shstrtab", 3, 0, 0, len(shstr))]
    image += b"".join(shdrs)
    phdrs = struct.pack("<8I", 1, 0, 0, 0, DATA, DATA, 5, 0x1000) + \
        struct.pack("<8I", 1, DATA, DATA, DATA, GOT + len(gotb) - DATA, GOT + len(gotb) - DATA, 6, 0x1000)
    image[0x34:0x34 + len(phdrs)] = phdrs
    struct.pack_into("<16sHHIIIIIHHHHHH", image, 0, b"\x7fELF\x01\x01\x01" + bytes(9), 3, 40, 1, 0, 0x34,
                     shoff, 0x5000002, 52, 32, 2, 40, len(shdrs), len(shdrs) - 1)
    facts = dict(funcs, VT=VT + 8, gObj=gobj, Bar_plt=stub, gImported_got=got["gImported"])
    return bytes(image), facts


def synthetic_catalog(facts_a: dict, facts_b: dict, caveat_on: str | None = None) -> catmod.Catalog:
    """Sites of the synthetic library, pinned on bodies A and B."""
    def site(sid, kind, key, thumb=True, patch=0):
        pins = {"A": facts_a[key] | (1 if thumb else 0), "B": facts_b[key] | (1 if thumb else 0)}
        return catmod.Site(id=sid, group="T", lib="libT.so", kind=kind, pins=pins, used_by=["m"], study39=True,
                           patch_len=patch, caveat="ports_disagree" if sid == caveat_on else None)
    sites = [site("T.NAMED", "code", "F1"), site("T.HOOK", "code", "F2", thumb=False, patch=12),
             site("T.STRING", "code", "F3"), site("T.TWIN", "code", "F4"),
             site("T.VTABLE", "vtable", "VT", thumb=False), site("T.OBJ", "data", "gObj", thumb=False),
             site("T.IMPORT", "import", "Bar_plt", thumb=False), site("T.GOT", "data", "gImported_got", thumb=False)]
    return catmod.Catalog(known={"A": {}, "B": {}}, files={}, mods={"m": {"label": "M"}}, sites=sites)


class SyntheticBodies:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.facts = {}
        self.bodies = {}
        for v in "ABC":
            data, facts = build_lib(v)
            d = Path(self.tmp.name) / v
            (d / "usr" / "lib").mkdir(parents=True)
            (d / "usr" / "lib" / "libT.so").write_bytes(data)
            self.facts[v] = facts
            self.bodies[v] = L.Body(d)

    def close(self):
        self.tmp.cleanup()


class TestSyntheticResolver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = SyntheticBodies()
        cls.cat = synthetic_catalog(cls.s.facts["A"], cls.s.facts["B"])
        cls.learned = L.learn(cls.cat, {k: cls.s.bodies[k] for k in "AB"})
        cls.prof = R.resolve_body(cls.s.bodies["C"], cls.cat, cls.learned)

    @classmethod
    def tearDownClass(cls):
        cls.s.close()

    def site(self, sid):
        return self.prof["sites"][sid]

    def test_learned_methods(self):
        ls = self.learned["sites"]
        self.assertEqual(ls["T.NAMED"]["name"]["names"], ["Widget_isHit"])
        self.assertEqual(ls["T.VTABLE"]["rtti"], {"class": "7MyClass", "delta": 0})
        self.assertEqual([a["text"] for a in ls["T.STRING"]["strings"]], ["menu/HELLO_UNIQUE"])
        self.assertIn("T.HOOK", [n["site"] for n in ls["T.TWIN"]["neighbours"]])
        self.assertEqual(ls["T.IMPORT"]["name"]["access_by_body"], {"A": "plt-arm", "B": "plt-arm"})

    def test_exported_name(self):
        r = self.site("T.NAMED")
        self.assertEqual(r["value"], hp.hx(self.s.facts["C"]["F1"] | 1))
        self.assertEqual(r["found_by"], ["name"])            # its 8 bytes are followed by other code in C
        self.assertEqual(r["confidence"], "medium")
        on_b = R.resolve_body(self.s.bodies["B"], self.cat, self.learned)["sites"]["T.NAMED"]
        self.assertEqual((on_b["confidence"], on_b["found_by"]), ("high", ["name", "signature"]))

    def test_signature_masks_the_moved_call_and_literal(self):
        r = self.site("T.HOOK")
        self.assertEqual(r["methods"]["signature"]["result"], "unique")
        self.assertEqual(int(r["methods"]["signature"]["value"], 16), self.s.facts["C"]["F2"])

    def test_changed_hook_bytes_need_a_person(self):
        r = self.site("T.HOOK")
        self.assertEqual(r["patch"]["same_as"], [])
        self.assertTrue(r["needs_human"])
        self.assertEqual(r["confidence"], "doubtful")

    def test_string_anchor(self):
        r = self.site("T.STRING")
        self.assertEqual(r["methods"]["string"]["result"], "unique")
        self.assertEqual(r["value"], hp.hx(self.s.facts["C"]["F3"] | 1))

    def test_rtti_vtable(self):
        r = self.site("T.VTABLE")
        self.assertEqual(r["value"], hp.hx(self.s.facts["C"]["VT"]))
        self.assertEqual(r["found_by"], ["string"])

    def test_imports_and_data(self):
        self.assertEqual(self.site("T.IMPORT")["value"], hp.hx(self.s.facts["C"]["Bar_plt"]))
        self.assertEqual(self.site("T.OBJ")["value"], hp.hx(self.s.facts["C"]["gObj"]))
        self.assertEqual(self.site("T.GOT")["value"], hp.hx(self.s.facts["C"]["gImported_got"]))
        self.assertEqual(self.site("T.GOT")["access"], "got")

    def test_ambiguous_signature_picked_only_by_two_neighbours(self):
        r = self.site("T.TWIN")
        self.assertEqual(r["methods"]["signature"]["result"], "ambiguous")
        self.assertEqual(len(r["candidates"]), 2)
        self.assertTrue(r.get("picked_by_neighbours"))
        self.assertEqual(r["value"], hp.hx(self.s.facts["C"]["F4"] | 1))

    def test_ambiguous_without_neighbours_is_not_guessed(self):
        learned = json.loads(json.dumps(self.learned))
        learned["sites"]["T.TWIN"]["neighbours"] = []
        r = R.resolve_body(self.s.bodies["C"], self.cat, learned)["sites"]["T.TWIN"]
        self.assertIsNone(r["value"])
        self.assertTrue(r["needs_human"])
        self.assertEqual(len(r["candidates"]), 2)

    def test_caveat_always_needs_a_person(self):
        cat = synthetic_catalog(self.s.facts["A"], self.s.facts["B"], caveat_on="T.NAMED")
        r = R.resolve_body(self.s.bodies["C"], cat, self.learned)["sites"]["T.NAMED"]
        self.assertIsNone(r["value"])
        self.assertTrue(r["needs_human"])
        self.assertIn(self.s.facts["C"]["F1"], [int(c, 16) for c in r["candidates"]])

    def test_disagreeing_methods_need_a_person(self):
        learned = json.loads(json.dumps(self.learned))
        learned["sites"]["T.STRING"]["name"] = {"names": ["Widget_isHit"], "delta": 0, "access_by_body": {}}
        r = R.resolve_body(self.s.bodies["C"], self.cat, learned)["sites"]["T.STRING"]
        self.assertEqual(r["confidence"], "doubtful")
        self.assertIn("disagree", r["why"])

    def test_missing_library(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "usr").mkdir()
            prof = R.resolve_body(L.Body(Path(tmp)), self.cat, self.learned)
        self.assertTrue(all(r["confidence"] == "missing" for r in prof["sites"].values()))
        self.assertFalse(prof["mods"]["m"]["automatic"])

    def test_known_bodies_reproduce_their_pins(self):
        for v in "AB":
            prof = R.resolve_body(self.s.bodies[v], self.cat, self.learned)
            # the self body ids are A and B: pins are compared when the body id is in the pins
            for sid, r in prof["sites"].items():
                self.assertTrue(r["matches_pin"], (v, sid, r["value"], r.get("pin")))

    def test_profile_holds_no_firmware_bytes(self):
        text = json.dumps(self.prof)
        self.assertNotIn("pattern", text)
        self.assertNotIn("mask", text)
        data = (self.s.bodies["C"].dir / "usr" / "lib" / "libT.so").read_bytes()
        for word in re.findall(r"[0-9a-f]{16,}", text):
            self.assertNotIn(bytes.fromhex(word[:16]), data, word)


# ------------------------------------------------------------ catalogue and pins

    def test_report_is_plain_english(self):
        text = rep.markdown(self.cat, [self.prof], None, Path("unused-cache"))
        self.assertIn("## In short", text)
        self.assertIsNone(re.search(r"[^\x00-\x7f]", text), "the report is plain English")


class TestCatalog(unittest.TestCase):
    def test_every_pin_matches_its_source(self):
        res = catmod.check_pins(catmod.load())
        bad = [r for r in res if r["ok"] is False]
        self.assertEqual(bad, [])
        self.assertGreaterEqual(sum(1 for r in res if r["ok"]), 85)

    def test_thirty_nine_study_sites(self):
        cat = catmod.load()
        self.assertEqual(sum(s.study39 for s in cat.sites), 39)
        self.assertEqual({s.group for s in cat.sites if s.study39}, {"MTF", "MLV2", "MTL", "WiFiSync"})
        self.assertEqual(sorted(s.id for s in cat.sites if s.caveat), ["MTF.NODE_IDX_CHILD", "MTF.WGT_INH_MODE"])

    def test_zve10_target_against_its_committed_profile(self):
        # E2770: the port resolved by hand the two sites the tool leaves to a person; every other value
        # of the port is the tool's own. The committed profile is enough: no firmware file needed.
        prof = json.loads((ROOT / "tools/fw_profiles/profiles/zve10-fw202-8276.json").read_text(encoding="utf-8"))
        checks = {c["target"]: c for c in catmod.check_repo_targets(catmod.load(), [prof])}
        verdicts = {r["site"]: r["verdict"] for r in checks["MLV2_TARGET_ZVE10"]["rows"]}
        flagged = {"MLV2.HOOK_REFRESH", "MLV2.RECT_TBL2_SLOT6"}
        self.assertEqual({s: v for s, v in verdicts.items() if s in flagged}, dict.fromkeys(flagged, "not found"))
        self.assertTrue(all(v == "same" for s, v in verdicts.items() if s not in flagged), verdicts)
        self.assertEqual(len(verdicts), 13)

    def test_catalog_holds_no_firmware_bytes(self):
        text = catmod.CATALOG.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"[0-9a-f]{12,}", text.replace("0x", "")))

    def test_c_defines_follow_the_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.h"
            p.write_text("#define BASE 0x1000u\n#ifdef TARGET_A\n#define V (BASE + 0x10u)\n"
                         "#elif defined(TARGET_B) || defined(TARGET_C)\n#define V 0x20u\n#else\n#define V 0x30u\n#endif\n")
            self.assertEqual(catmod.c_defines(p, {"TARGET_A"})["V"], 0x1010)
            self.assertEqual(catmod.c_defines(p, {"TARGET_C"})["V"], 0x20)
            self.assertEqual(catmod.c_defines(p, set())["V"], 0x30)
            s = Path(tmp) / "b.sh"
            s.write_text('if [[ "$TARGET" == "a" ]]; then\n  X=0x10\nelif [[ "$TARGET" == "b" ]]; then\n  X=0x20\nfi\n')
            self.assertEqual(catmod.shell_var(s, "X", "b"), 0x20)


# ------------------------------------------------------------ ingest (host side)

class TestInboxHost(unittest.TestCase):
    def test_folder_and_zip_of_extracted_files(self):
        data, _ = build_lib("A")
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "loose"
            src.mkdir()
            (src / "libObj.so").write_bytes(data)
            (src / "im.elf").write_bytes(build_im_elf()[0])
            for inp in (src, self._zip(src, Path(tmp) / "x.zip")):
                work, out = Path(tmp) / f"w{inp.suffix}", Path(tmp) / f"o{inp.suffix}"
                work.mkdir()
                steps = []
                source, _ = inbox.classify(inp, work, steps)
                m = source.fetch(out, ["lib/libObj.so", "bin/im.elf", "lib/libmpr.so"], [], ["bin/wl"], [])
                self.assertEqual(source.kind, "loose")
                self.assertEqual(m["usr_files"]["lib/libObj.so"]["size"], len(data))
                self.assertIsNone(m["usr_files"]["lib/libmpr.so"])
                self.assertFalse(m["usr_presence"]["bin/wl"])

    @staticmethod
    def _zip(src: Path, dest: Path) -> Path:
        with zipfile.ZipFile(dest, "w") as z:
            for p in src.iterdir():
                z.write(p, f"dump/{p.name}")
            z.writestr("dump/nflasha2.bin", b"private settings")      # never extracted
        return dest

    def test_zip_never_extracts_private_partitions(self):
        with tempfile.TemporaryDirectory() as tmp:
            z = Path(tmp) / "d.zip"
            with zipfile.ZipFile(z, "w") as f:
                f.writestr("nflasha2.bin", b"x" * 2048)
                f.writestr("nflasha15.bin", b"y" * 2048)
            work = Path(tmp) / "w"
            work.mkdir()
            with self.assertRaises(inbox.Unsupported):
                inbox.classify(z, work, [])
            extracted = [p.name for p in work.rglob("*") if p.is_file()]
            self.assertNotIn("nflasha2.bin", extracted)

    def test_dat_is_carved_by_its_chunks(self):
        dat = inbox.UFU_MAGIC + struct.pack(">I4s", 6, b"DATV") + b"DEND00" + struct.pack(">I4s", 0, b"DEND")
        exe = b"MZ" + bytes(100) + dat + b"trailing"
        with tempfile.TemporaryDirectory() as tmp:
            e, d = Path(tmp) / "u.exe", Path(tmp) / "f.dat"
            e.write_bytes(exe)
            self.assertTrue(inbox.carve_dat(e, d))
            self.assertEqual(d.read_bytes(), dat)

    def test_other_partition_formats_and_rtos_only_folders_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "PXW-TEST"
            d.mkdir()
            (d / "nflasha15.raw").write_bytes(b"hsqs" + bytes(4096))
            with self.assertRaisesRegex(inbox.Unsupported, "squashfs, not ext2"):
                inbox.classify(d, Path(tmp), [])
            (d / "nflasha15.raw").unlink()
            (d / "av-cam.bin").write_bytes(b"\x0a\x00\x00\xea" + bytes(64))
            (d / "notes.md").write_text("x")
            with self.assertRaisesRegex(inbox.Unsupported, "av-cam.bin"):
                inbox.classify(d, Path(tmp), [])

    def test_sdm_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = TestIngestContainer.full_flash(Path(tmp) / "f", {7: b"r" * 512, 15: b"u" * 1024})
            table = inbox.sdm_partitions(img)
            self.assertEqual(sorted(table), [7, 15])
            self.assertEqual(table[15], (0x10000 + 512, 1024))

    def test_dmg_is_refused_with_advice(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Update.dmg"
            p.write_bytes(bytes(4096) + b"koly" + bytes(508))
            with self.assertRaisesRegex(inbox.Unsupported, r"\.exe"):
                inbox.classify(p, Path(tmp), [])

    def test_identity_from_the_known_system_version(self):
        cat = catmod.load()
        with tempfile.TemporaryDirectory() as tmp:
            st = Path(tmp)
            (st / "root").mkdir()
            (st / "root" / "version.txt").write_text("38117_03.2026041003")
            ident = ig.identify(st, {"format": "dump"}, st, cat)
            self.assertEqual((ident["body"], ident["firmware"]), ("ILCE-6400A", "1.01"))
            (st / "root" / "version.txt").write_text("39999_03.2027010101")
            ident = ig.identify(st, {"format": "dump"}, st, cat)
            self.assertIsNone(ident["body"])
            self.assertTrue(ident["id"].startswith("unknown39999-fwunknown-"))
            ident = ig.identify(st, {"format": "dump"}, st, cat, hint="ILCE-7C:2.01")
            self.assertEqual(ident["id"].split("-")[:2], ["ilce7c", "fw201"])
            self.assertIn("command line", ident["body_how"])


def docker_image() -> str | None:
    if not shutil.which("docker"):
        return None
    try:
        ok = subprocess.run(["docker", "image", "inspect", ig.BASE_IMAGE], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return None
    return ig.BASE_IMAGE if ok else None


@unittest.skipUnless(docker_image(), "needs Docker and the wifisync-build:24.04 image")
class TestIngestContainer(unittest.TestCase):
    """A synthetic dump set (ext2 images made with mke2fs in the container) through the whole
    ingest: only nflasha15 and nflasha7 are opened, the body is unknown unless labelled."""

    def test_dump_set(self):
        base = ROOT / ".cache"
        base.mkdir(exist_ok=True)
        tmp = Path(tempfile.mkdtemp(dir=base))
        try:
            usr, root, dump = tmp / "usr", tmp / "root", tmp / "dump"
            (usr / "lib").mkdir(parents=True)
            (usr / "bin").mkdir()
            (root).mkdir()
            dump.mkdir()
            (usr / "lib" / "libObj.so").write_bytes(build_lib("A")[0])
            (usr / "bin" / "im.elf").write_bytes(build_im_elf()[0])
            (usr / "bin" / "wl").write_bytes(b"#!/bin/sh\n")
            (root / "version.txt").write_text("39999_03.2027010101\n")
            (dump / "nflasha2.bin").write_bytes(b"private" * 100)
            p = subprocess.run(["docker", "run", "--rm", "--network", "none",
                                "--mount", f"type=bind,src={tmp},dst=/t", ig.BASE_IMAGE, "sh", "-c",
                                "mke2fs -q -t ext2 -d /t/usr /t/dump/nflasha15.bin 2M && "
                                "mke2fs -q -t ext2 -d /t/root /t/dump/nflasha7.bin 1M"],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(p.returncode, 0, p.stderr)
            cache = tmp / "cache"
            ident = ig.ingest(dump, cache, ig.BASE_IMAGE, "ILCE-TEST:9.99")
            d = Path(ident["dir"])
            self.assertEqual(ident["id"], "ilcetest-fw999-nobuild")
            self.assertEqual((d / "usr" / "lib" / "libObj.so").read_bytes(), build_lib("A")[0])
            m = json.loads((d / "manifest.json").read_text())
            self.assertTrue(m["usr_presence"]["bin/wl"])
            self.assertIn("no other partition opened", m["steps"][0])
            self.assertEqual(ident["system_version"], "39999_03.2027010101")
            self.assertEqual(ident["platform"], "ARM 32-bit")

            # The same partitions as .img files in a nested folder with spaces, under a folder
            # named after the body: the folder names give the body and the firmware.
            nested = tmp / "ILCE-TEST" / "Sony TEST 9.99 dump" / "partitions"
            nested.mkdir(parents=True)
            for n in (2, 7, 15):
                shutil.copyfile(dump / f"nflasha{n}.bin", nested / f"nflasha{n}.img")
            ident = ig.ingest(tmp / "ILCE-TEST", cache, ig.BASE_IMAGE)
            self.assertEqual(ident["id"], "ilcetest-fw999-nobuild")
            self.assertIn("folder name", ident["body_how"])

            # A full-flash image with an SDM partition table: only 15 and 7 are copied out.
            parts = {2: (dump / "nflasha2.bin").read_bytes(), 7: (dump / "nflasha7.bin").read_bytes(),
                     15: (dump / "nflasha15.bin").read_bytes()}
            ident2 = ig.ingest(self.full_flash(tmp / "flash", parts), cache, ig.BASE_IMAGE, "ILCE-FLASH:1.00")
            m = json.loads((Path(ident2["dir"]) / "manifest.json").read_text())
            self.assertIn("copied out 15 and 7 only", " ".join(m["steps"]))
            self.assertEqual((Path(ident2["dir"]) / "usr" / "lib" / "libObj.so").read_bytes(), build_lib("A")[0])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    @staticmethod
    def full_flash(folder: Path, parts: dict[int, bytes]) -> Path:
        folder.mkdir()
        table = bytearray(b"82461.00" + struct.pack("<I", 30) + bytes(20))
        body, offset = bytearray(), 0x10000
        for n in range(1, 31):
            blob = parts.get(n, b"")
            table += struct.pack("<4I", offset if blob else 0, len(blob), 0, 0xFFFFFFFF if blob else 0)
            body += blob
            offset += len(blob)
        image = bytes(table) + bytes(0x10000 - len(table)) + bytes(body)
        (folder / "full-flash.bin").write_bytes(image + bytes((64 << 20) + 1 - len(image)) if len(image) < (64 << 20) else image)
        return folder / "full-flash.bin"


# ------------------------------------------------------------ the two real bodies

@unittest.skipUnless(HAVE_BODIES, f"needs {K57} and {KA} in {CACHE}")
class TestRealBodies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cat = catmod.load()
        bodies = L.known_bodies(cls.cat, CACHE)
        cls.learned = L.learn(cls.cat, bodies)
        cls.prof = {k: R.resolve_body(b, cls.cat, cls.learned, ws.check) for k, b in bodies.items()}

    def check_pins(self, body: str):
        for sid, r in self.prof[body]["sites"].items():
            site = self.cat.site(sid)
            if site.caveat:
                self.assertIsNone(r["value"], sid)
                self.assertTrue(r["needs_human"] and r["pin_among_candidates"], sid)
            else:
                self.assertEqual(r["value"], r["pin"], (body, sid, r["why"]))
                self.assertIn(r["confidence"], ("high", "medium"), sid)

    def test_8257_reproduces_the_existing_pins(self):
        self.check_pins(K57)

    def test_6400a_reproduces_the_existing_pins(self):
        self.check_pins(KA)

    def test_8257_wifisync_matches_its_target(self):
        pins = hp.pinned_targets(hp.MOD_SRC.read_text(encoding="utf-8"))["ilce_6400_8257"]
        items = {i["name"]: i for i in self.prof[K57]["wifisync"]["items"]}
        self.assertEqual(items["libmpr.so identity"]["size"], pins["LIBMPR_LEN"])
        self.assertEqual(int(items["libmpr.so identity"]["fnv4096"], 16), pins["LIBMPR_FNV4096"])
        self.assertEqual(items["libInfraFsys.so identity"]["size"], pins["LIBFSYS_LEN"])
        self.assertEqual(int(items["libInfraFsys.so identity"]["fnv4096"], 16), pins["LIBFSYS_FNV4096"])
        self.assertEqual(items["suspend hook (im.elf)"]["existing_profile"], K57)
        self.assertEqual(items["ConPutWriteStill literal word (+0x10C)"]["value"], "0x00b2d17c")
        self.assertTrue(self.prof[K57]["mods"]["wifisync"]["automatic"])

    def test_6400a_wifisync_matches_the_study(self):
        items = {i["name"]: i for i in self.prof[KA]["wifisync"]["items"]}
        self.assertEqual((items["libmpr.so identity"]["size"], items["libmpr.so identity"]["fnv4096"]),
                         (12666664, "0xb8343b5e"))
        self.assertEqual((items["libInfraFsys.so identity"]["size"], items["libInfraFsys.so identity"]["fnv4096"]),
                         (411536, "0x70bb59f6"))
        self.assertEqual(items["ConPutWriteStill literal word (+0x10C)"]["value"], "0x00b1b8cc")
        # The ILCE-6400A's suspend-hook profile is matched when the repository carries one
        # (hook or camera profiles, wherever tools/wifisync_hook_profile.py keeps them).
        have_ka = (hp.PROFILE_DIR / f"{KA}.json").is_file()
        self.assertEqual(items["suspend hook (im.elf)"]["existing_profile"], KA if have_ka else None)
        self.assertEqual(items["program wpa_cli"]["status"], "info")           # ap.sh no longer needs it
        self.assertEqual(items["Wi-Fi power pin (WL_REG_ON)"]["status"], "ok")    # group 9, bit 18, as the 6400

    def test_study_replay_gives_the_study_numbers(self):
        res = rep.study_replay(self.cat, CACHE)
        self.assertTrue(res["same_as_study"], res["counts"])
        self.assertEqual(res["counts"]["final_wrong"], 0)
        self.assertEqual(res["counts"]["final_flagged"], 2)

    def test_profiles_hold_no_firmware_bytes(self):
        for body, prof in self.prof.items():
            text = json.dumps(prof)
            shas = {f["sha256"] for f in prof["files"].values()}
            for word in re.findall(r"[0-9a-f]{16,}", text):
                self.assertIn(word, shas | {self.prof[body]["identity"].get("sha256", "")}, (body, word))

    def test_8260_blind_check_against_the_default_targets(self):
        """ILCE-6400 2.00 build 8.2.6.0 is never learned from: its default-target pins must be
        found as they are, or as another access path of the same name, or flagged."""
        body = CACHE / "ilce6400-fw200-8260"
        if not (body / "usr" / "lib" / "libObj.so").is_file():
            self.skipTest("the ILCE-6400 8.2.6.0 dump is not in the cache")
        prof = R.resolve_body(L.Body(body), self.cat, self.learned, ws.check)
        for sid, r in prof["sites"].items():
            self.assertTrue(r["matches_pin"] or r.get("pin_same_symbol") or
                            (r["needs_human"] and r["pin_among_candidates"]), (sid, r["value"], r["pin"]))
        items = {i["name"]: i for i in prof["wifisync"]["items"]}
        self.assertEqual(items["suspend hook (im.elf)"]["existing_profile"], K57)
        pins = hp.pinned_targets(hp.MOD_SRC.read_text(encoding="utf-8"))["ilce_6400"]
        self.assertEqual(items["libmpr.so identity"]["size"], pins["LIBMPR_LEN"])
        self.assertEqual(int(items["libInfraFsys.so identity"]["fnv4096"], 16), pins["LIBFSYS_FNV4096"])

    def test_repo_targets_of_other_bodies(self):
        profs = [json.loads(p.read_text()) for p in CACHE.glob("*/profile.json")]
        checks = {c["target"]: c for c in catmod.check_repo_targets(self.cat, profs)}
        if "MLV2_TARGET_A6100" in checks:
            self.assertTrue(all(r["verdict"] == "same" for r in checks["MLV2_TARGET_A6100"]["rows"]))
        if "MLV2_TARGET_A7C" in checks:
            verdicts = {r["site"]: r["verdict"] for r in checks["MLV2_TARGET_A7C"]["rows"]}
            self.assertEqual(verdicts["MLV2.HOOK_SET_ROOT"], "same")
            # E2766 corrected these two PLT offsets (they were 0x40 short); the tool found them.
            self.assertEqual(verdicts["MLV2.SET_TEXT"], "same")
            self.assertEqual(verdicts["MLV2.SET_MODE"], "same")

    def test_report_mentions_every_body(self):
        text = rep.markdown(self.cat, list(self.prof.values()), None, CACHE)
        self.assertIn("ILCE-6400A 1.01", text)
        self.assertIn("## In short", text)
        self.assertIsNone(re.search(r"[^\x00-\x7f]", text), "the report is plain English")
        self.assertNotIn("—", text)


class TestPlatform(unittest.TestCase):
    def test_another_platform_makes_every_mod_not_applicable(self):
        s = SyntheticBodies()
        try:
            cat = synthetic_catalog(s.facts["A"], s.facts["B"])
            learned = L.learn(cat, {k: s.bodies[k] for k in "AB"})
            body = s.bodies["C"]
            body.identity["platform"] = "AArch64 64-bit"
            prof = R.resolve_body(body, cat, learned)
            self.assertEqual(prof["mods"]["m"]["status"], "not applicable")
            self.assertIn("AArch64", prof["mods"]["m"]["not_applicable"])
        finally:
            s.close()

    def test_elf_platform_and_folder_hints(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "im.elf"
            p.write_bytes(b"\x7fELF\x02\x01\x01" + bytes(11) + struct.pack("<H", 183) + bytes(40))
            self.assertEqual(ig.elf_platform(p), "AArch64 64-bit")
        self.assertEqual(ig.folder_hints({"input": "ILCE-7C", "found_in": "Sony A7C 2.00 dump/partitions"}),
                         ("ILCE-7C", "2.00"))
        self.assertEqual(ig.folder_hints({"input": "dump"}), (None, None))


class TestCli(unittest.TestCase):
    def test_neutral_defaults(self):
        from tools.fw_profiles import __main__ as cli
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FW_PROFILES_CACHE", None)
            self.assertEqual(ig.default_cache(), ROOT / ".cache" / "fw-cache")
        with mock.patch.dict(os.environ, {"FW_PROFILES_CACHE": "/some/cache"}):
            self.assertEqual(ig.default_cache(), Path("/some/cache"))
        self.assertIn(".cache/", (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines())
        self.assertEqual(cli.default_report(Path("/some/cache")), Path("/some/cache") / "coverage.md")

    def test_labels_and_collections(self):
        from tools.fw_profiles import __main__ as cli
        self.assertEqual(cli.label_for(Path("x/ZV-E10"), ["ILCE-6400=ILCE-6400:2.00", "ZV-E10=ZV-E10:2.02"]),
                         "ZV-E10:2.02")
        self.assertIsNone(cli.label_for(Path("x/ILCE-7C"), ["ZV-E10=ZV-E10:2.02"]))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "fw-collection"
            (root / "sorted" / "ILCE-7C" / "deep").mkdir(parents=True)
            (root / "sorted" / "ZV-E10").mkdir()
            (root / "loose-updater.exe").write_bytes(b"MZ")
            self.assertEqual([p.name for p in cli.expand(root)], ["loose-updater.exe", "ILCE-7C", "ZV-E10"])

    def test_pins_command(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            from tools.fw_profiles.__main__ import main
            self.assertEqual(main(["pins"]), 0)
        self.assertIn("pins match their source", out.getvalue())


if __name__ == "__main__":
    unittest.main()

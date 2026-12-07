"""Unit tests for the libmpr.so Phase 0 scanner, shards, dashboard, and SVG renderer."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import tempfile
import unittest

from tools.research import libmpr_dashboard as dashboard
from tools.research import libmpr_domains as domains
from tools.research import libmpr_image as img
from tools.research import libmpr_indexer as indexer
from tools.research import libmpr_shards as shards
from tools.research import render_libmpr_status as renderer

ROOT = Path(__file__).resolve().parents[1]
TRACKED_MAP = ROOT / "docs" / "libmpr-map"


def _make_synthetic_elf() -> bytes:
    """Build a minimal valid ELF32 ARM LE image with .text, .rodata, .dynsym, .dynstr, .ARM.exidx."""
    # Layout:
    # 0x0000: ELF header (52 B)
    # 0x0100: .text (64 B) - contains 'dhkt' at +0x10
    # 0x0200: .rodata (64 B) - "[SEQ] start\x00[XAVC] mux\x00"
    # 0x0300: .dynstr
    # 0x0400: .dynsym (3 entries * 16 B)
    # 0x0500: .ARM.exidx (1 entry * 8 B -> points to 0x0100)
    # 0x0600: .shstrtab
    # 0x0700: section headers (7 * 40 B)
    buf = bytearray(0x1000)

    text_off, text_sz = 0x100, 0x40
    buf[text_off + 0x10 : text_off + 0x14] = b"dhkt"  # 'tkhd' LE

    ro_off = 0x200
    ro_bytes = b"[SEQ] start\x00[XAVC] mux\x00"
    buf[ro_off : ro_off + len(ro_bytes)] = ro_bytes

    dynstr_off = 0x300
    dynstr_bytes = b"\x00_ZN5MprIf4InitEv\x00osal_snd_msg\x00"
    buf[dynstr_off : dynstr_off + len(dynstr_bytes)] = dynstr_bytes

    dynsym_off = 0x400
    # sym 0: null
    # sym 1: _ZN5MprIf4InitEv (FUNC, defined in .text = shndx 1, value 0x101)
    struct.pack_into("<IIIBBH", buf, dynsym_off + 16, 1, 0x101, 16, (1 << 4) | 2, 0, 1)
    # sym 2: osal_snd_msg (UND)
    struct.pack_into("<IIIBBH", buf, dynsym_off + 32, 18, 0, 0, (1 << 4) | 2, 0, 0)

    exidx_off = 0x500
    # PREL31 from 0x500 to 0x100 => delta = -0x400 = 0x7ffffc00 (31-bit signed)
    prel31 = (-0x400) & 0x7FFFFFFF
    struct.pack_into("<II", buf, exidx_off, prel31, 0x1)

    shstr_off = 0x600
    names = ["", ".text", ".rodata", ".dynstr", ".dynsym", ".ARM.exidx", ".shstrtab"]
    name_offs = {}
    cur = 0
    for n in names:
        name_offs[n] = cur
        enc = n.encode("ascii") + b"\x00"
        buf[shstr_off + cur : shstr_off + cur + len(enc)] = enc
        cur += len(enc)

    sh_off = 0x700
    secs = [
        ("", 0, 0, 0, 0, 0, 0, 0),
        (".text", 1, text_off, text_off, text_sz, 0, 0, 0),
        (".rodata", 1, ro_off, ro_off, len(ro_bytes), 0, 0, 0),
        (".dynstr", 3, dynstr_off, dynstr_off, len(dynstr_bytes), 0, 0, 0),
        (".dynsym", 11, dynsym_off, dynsym_off, 48, 3, 0, 16),
        (".ARM.exidx", 0x70000001, exidx_off, exidx_off, 8, 1, 0, 4),
        (".shstrtab", 3, 0, shstr_off, cur, 0, 0, 0),
    ]
    for idx, (nm, typ, addr, off, sz, lnk, inf, es) in enumerate(secs):
        struct.pack_into("<10I", buf, sh_off + idx * 40, name_offs[nm], typ, 0, addr, off, sz, lnk, inf, 4, es)

    # ELF header
    struct.pack_into("<4sBBBBB7xHHIIIIIHHHHHH", buf, 0,
                     b"\x7fELF", 1, 1, 1, 0, 0, 3, 40, 1, 0, 0, sh_off, 0, 52, 0, 0, 40, len(secs), 6)
    return bytes(buf)


class TestLibmprPhase0(unittest.TestCase):
    def test_synthetic_elf_pipeline(self) -> None:
        elf = _make_synthetic_elf()
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            img_path = td_path / "libmpr.so"
            img_path.write_bytes(elf)
            out_dir = td_path / "out"
            db_path = indexer.build_index(img_path, out_dir)
            counts = shards.build_shards(db_path, out_dir)
            self.assertEqual(counts["exports"], 1)
            self.assertEqual(counts["imports"], 1)
            self.assertEqual(counts["tags"], 2)
            self.assertEqual(counts["functions"], 1)
            summary = dashboard.write(out_dir)
            self.assertEqual(summary["overall_pct"], 0.0)
            svg = renderer.render_svg(out_dir)
            self.assertIn("0.00%", svg)

    def test_tracked_map_validates_and_matches_svg(self) -> None:
        summary = dashboard.compute_summary(TRACKED_MAP)
        self.assertEqual(summary["metrics"]["abi"]["denominator"], len(domains.ABI_CONTRACTS))
        self.assertEqual(summary["metrics"]["exports"]["denominator"], 3020)
        self.assertEqual(summary["metrics"]["imports"]["denominator"], 586)
        self.assertEqual(summary["metrics"]["tags"]["denominator"], 998)
        self.assertEqual(summary["metrics"]["functions"]["denominator"], 37576)
        self.assertEqual(renderer.main(["--check"]), 0)

    def test_fail_closed_on_tampered_shard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "shards").mkdir()
            (td_path / "denominators.json").write_text(
                (TRACKED_MAP / "denominators.json").read_text(encoding="utf-8"), encoding="utf-8"
            )
            for p in (TRACKED_MAP / "shards").glob("M*.json"):
                (td_path / "shards" / p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
            m2b = td_path / "shards" / "M2B_xavcs_mp4_muxer.json"
            data = json.loads(m2b.read_text(encoding="utf-8"))
            data["exports"].pop()
            m2b.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(dashboard.DashboardError):
                dashboard.compute_summary(td_path)


if __name__ == "__main__":
    unittest.main()

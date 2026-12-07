"""Replay the ILCE-6400 FW 2.00 (8.2.5.7) frame-size gates on the retail bytes (Unicorn, read-only).

Three firmware checks decide whether a recording size is accepted on the XAVC S path:

* ``libmpr.so`` ``AviSeqCommon`` size lookup at ``+0x272570`` ("gate B"): copies an 18 x 12-byte
  table from ``+0x97A0AC`` and maps ``(u16 width, u16 height, u8 flag)`` to a ``size_id``; a miss
  returns ``0x32000002`` and leaves the out word untouched.
* ``av-cam.bin`` height classifier ``0x63D557C8`` (``r1`` width, ``r2`` height): 2 for 720p/1080/2160,
  0 or 4 for 480-line sizes, 6 for every other height.
* ``av-cam.bin`` ``rec_fmt_tbl`` ``0x63DFF1C8`` (19 rows of ``w, h, progressive, -, section, -, id``),
  searched by ``0x6375523C``.

The replay runs Sony's own instructions (no re-implementation) and prints JSON. Live-emulator
evidence for the same path: gate B rejects 2560x1440 with ``0x32000002`` and, once a row is re-keyed,
only ``size_id`` travels on (``MarkDcfContentRecStart`` receives width = height = 0).

Usage::

    python -m tools.research.a6400_size_gates [--libmpr PATH] [--avcam PATH] [--size WxH ...]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Iterable, Sequence

from project_paths import PROJECT_ROOT

A6400_DEV = PROJECT_ROOT / "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev"
DEFAULT_LIBMPR = A6400_DEV / "nflasha15_unpacked/lib/libmpr.so"
DEFAULT_AVCAM = A6400_DEV / "nflasha3_unpacked/av-cam.bin"
LIBMPR_SHA256 = "40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12"
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
AVCAM_BASE = 0x635C6000

GATE_B = 0x272570
GATE_B_TABLE = 0x97A0AC
GATE_B_ROWS = 18
GATE_B_MISS = 0x32000002
MEMCPY_PLT = 0x192410
LOGGER = 0x259BCC
HEIGHT_CLASS = 0x63D557C8
REC_FMT_TBL = 0x63DFF1C8
REC_FMT_ROWS = 19

STACK = 0x7EFF0000
RETURN = 0x10
DEFAULT_SIZES = ((1920, 1080), (3840, 2160), (1440, 1080), (1280, 720), (3240, 2160), (3200, 2160),
                 (3264, 2160), (3840, 2560), (2560, 1440), (2880, 1620), (2400, 1350))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def decode_gate_b_table(blob: bytes) -> list[dict]:
    """Decode the 12-byte rows of the gate B table: u16 w, u16 h, u8 flag, 3 pad, u32 size_id."""
    rows = []
    for i in range(len(blob) // 12):
        w, h, flag = struct.unpack_from("<HHB", blob, i * 12)
        size_id = struct.unpack_from("<I", blob, i * 12 + 8)[0]
        rows.append({"row": i, "w": w, "h": h, "flag": flag, "size_id": size_id})
    return rows


def decode_rec_fmt_table(blob: bytes) -> list[dict]:
    """Decode 16-byte ``rec_fmt_tbl`` rows up to the 0xFFFF sentinel id."""
    rows = []
    for i in range(len(blob) // 16):
        w, h, prog, _, section, _, ident, _ = struct.unpack_from("<8H", blob, i * 16)
        if ident == 0xFFFF:
            break
        rows.append({"row": i, "w": w, "h": h, "progressive": prog, "section": section, "id": ident})
    return rows


class ReplayIncomplete(RuntimeError):
    """Sony's routine did not return to the sentinel within the instruction budget."""


def _run(uc, entry: int, regs: dict, stack_words: Sequence[int] = (), stubs: dict | None = None,
         limit: int = 20000) -> None:
    """Run ``entry`` until it returns to ``RETURN``; raise ``ReplayIncomplete`` if it does not."""
    from unicorn import UC_HOOK_CODE
    from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP

    sp = STACK + 0x8000
    if stack_words:
        uc.mem_write(sp, struct.pack(f"<{len(stack_words)}I", *stack_words))
    for reg, value in regs.items():
        uc.reg_write(reg, value)
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_LR, RETURN | 1)

    def code(cpu, pc, _size, _user):
        if stubs and pc in stubs:
            stubs[pc](cpu)
            cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    hook = uc.hook_add(UC_HOOK_CODE, code)
    try:
        uc.emu_start(entry | 1, RETURN, count=limit)
    finally:
        uc.hook_del(hook)
    pc = uc.reg_read(UC_ARM_REG_PC)
    if pc & ~1 != RETURN:
        raise ReplayIncomplete(f"0x{entry:X} stopped at pc 0x{pc:X} after at most {limit} instructions "
                               f"without reaching the return sentinel 0x{RETURN:X}")


def load_libmpr(path: Path):
    from elftools.elf.elffile import ELFFile
    from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc

    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    with path.open("rb") as f:
        for seg in ELFFile(f).iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            lo = seg["p_vaddr"] & ~0xFFF
            hi = (seg["p_vaddr"] + seg["p_memsz"] + 0xFFF) & ~0xFFF
            uc.mem_map(lo, hi - lo, 7)
            f.seek(seg["p_offset"])
            uc.mem_write(seg["p_vaddr"], f.read(seg["p_filesz"]))
    uc.mem_map(STACK, 0x10000, 3)
    return uc


def gate_b(uc, width: int, height: int, flag: int) -> dict:
    """Run Sony's gate B on one request; returns the return code, size_id and whether it logged."""
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3

    out = STACK + 0x100
    canary = 0xCAFEBABE
    uc.mem_write(out, struct.pack("<I", canary))
    logged = []

    def memcpy(cpu):
        dst, src, n = (cpu.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
        cpu.mem_write(dst, bytes(cpu.mem_read(src, n)))

    _run(uc, GATE_B, {UC_ARM_REG_R0: 0, UC_ARM_REG_R1: width, UC_ARM_REG_R2: height, UC_ARM_REG_R3: flag},
         stack_words=(out,), stubs={MEMCPY_PLT: memcpy, LOGGER: lambda cpu: logged.append(True)})
    ret = uc.reg_read(UC_ARM_REG_R0)
    value = struct.unpack("<I", uc.mem_read(out, 4))[0]
    return {"w": width, "h": height, "flag": flag, "ret": ret,
            "size_id": None if value == canary else value, "logged": bool(logged)}


def height_class(avcam: bytes, width: int, height: int) -> int:
    """Run Sony's height classifier leaf ``0x63D557C8``."""
    from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2

    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    page = HEIGHT_CLASS & ~0xFFF
    uc.mem_map(page, 0x2000, 5)
    uc.mem_write(page, avcam[page - AVCAM_BASE:page - AVCAM_BASE + 0x2000])
    uc.mem_map(STACK, 0x10000, 3)
    _run(uc, HEIGHT_CLASS, {UC_ARM_REG_R0: 0, UC_ARM_REG_R1: width, UC_ARM_REG_R2: height}, limit=200)
    return uc.reg_read(UC_ARM_REG_R0)


def replay(libmpr: Path, avcam: Path, sizes: Iterable[tuple[int, int]]) -> dict:
    if _sha256(libmpr) != LIBMPR_SHA256:
        raise SystemExit(f"{libmpr}: not the 8.2.5.7 libmpr.so ({LIBMPR_SHA256[:12]}...)")
    raw_av = avcam.read_bytes()
    if hashlib.sha256(raw_av).hexdigest() != AVCAM_SHA256:
        raise SystemExit(f"{avcam}: not the 8.2.5.7 av-cam.bin ({AVCAM_SHA256[:12]}...)")
    uc = load_libmpr(libmpr)
    sizes = list(sizes)
    rec_off = REC_FMT_TBL - AVCAM_BASE
    return {
        "gate_b_table": decode_gate_b_table(bytes(uc.mem_read(GATE_B_TABLE, 12 * GATE_B_ROWS))),
        "gate_b": [gate_b(uc, w, h, f) for (w, h) in sizes for f in (0, 1)],
        "height_class": {f"{w}x{h}": height_class(raw_av, w, h) for (w, h) in sizes},
        "rec_fmt_tbl": decode_rec_fmt_table(raw_av[rec_off:rec_off + 16 * (REC_FMT_ROWS + 1)]),
    }


def _size(text: str) -> tuple[int, int]:
    w, h = text.lower().split("x")
    return int(w), int(h)


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--libmpr", type=Path, default=DEFAULT_LIBMPR)
    ap.add_argument("--avcam", type=Path, default=DEFAULT_AVCAM)
    ap.add_argument("--size", type=_size, action="append", help="WxH (repeatable); default: a fixed set")
    args = ap.parse_args(argv)
    print(json.dumps(replay(args.libmpr, args.avcam, args.size or DEFAULT_SIZES), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())

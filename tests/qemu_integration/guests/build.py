"""Assemble runctl_selftest_cp.S into raw images (needs clang with the ARM target).

    python3 -m tests.qemu_integration.guests.build [OUTDIR]

Writes <OUTDIR>/runctl_selftest_cp{,_wfe,_echo,_refuse}.bin and a .syms JSON with the label offsets.
The test module calls build_all() itself and skips when no suitable clang exists.
"""
from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "runctl_selftest_cp.S"
VARIANTS = {"": [], "_wfe": ["-DWFE"], "_echo": ["-DECHO"], "_refuse": ["-DREFUSE"]}
CP_ENTRY = 0x108000


def _read_elf(path: Path) -> tuple[bytes, dict[str, int]]:
    """Return (.text bytes, {symbol: offset in .text}) of a little-endian ELF32 relocatable."""
    data = path.read_bytes()
    shoff, = struct.unpack_from("<I", data, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x2E)
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(
            "<IIIIIIIIII", data, shoff + i * shentsize)
        secs.append({"name": name, "type": typ, "off": off, "size": size, "link": link})
    strtab = secs[shstrndx]

    def sname(sec: dict) -> str:
        start = strtab["off"] + sec["name"]
        return data[start:data.index(b"\0", start)].decode()

    text_idx = next(i for i, s in enumerate(secs) if sname(s) == ".text")
    text = data[secs[text_idx]["off"]:secs[text_idx]["off"] + secs[text_idx]["size"]]
    syms: dict[str, int] = {}
    for s in secs:
        if s["type"] != 2:   # SHT_SYMTAB
            continue
        names = secs[s["link"]]
        for k in range(s["size"] // 16):
            st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(
                "<IIIBBH", data, s["off"] + k * 16)
            if st_shndx == text_idx and st_name:
                start = names["off"] + st_name
                nm = data[start:data.index(b"\0", start)].decode()
                syms[nm] = st_value
    return text, syms


def build_all(outdir: Path, clang: str = "clang") -> dict[str, dict]:
    """Assemble every variant; returns {suffix: {"bin": Path, "syms": {label: absolute address}}}."""
    outdir.mkdir(parents=True, exist_ok=True)
    result: dict[str, dict] = {}
    for suffix, defs in VARIANTS.items():
        obj = outdir / f"runctl_selftest_cp{suffix}.o"
        subprocess.run([clang, "--target=armv7a-none-eabi", "-march=armv7-a", "-c", *defs,
                        str(SOURCE), "-o", str(obj)], check=True, capture_output=True)
        text, syms = _read_elf(obj)
        binp = outdir / f"runctl_selftest_cp{suffix}.bin"
        binp.write_bytes(text)
        result[suffix] = {"bin": binp,
                          "syms": {k: CP_ENTRY + v for k, v in sorted(syms.items(), key=lambda kv: kv[1])}}
        (outdir / f"runctl_selftest_cp{suffix}.syms").write_text(
            json.dumps({k: hex(v) for k, v in result[suffix]["syms"].items()}, indent=1))
    return result


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "build"
    res = build_all(out)
    for k, v in res.items():
        print(v["bin"], v["bin"].stat().st_size, "bytes")

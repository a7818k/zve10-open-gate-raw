"""Write the bss-cap sidecar of a Mod Loader v2 reference layout (<layout stem>.bss.json).

For every library in a /proc/PID/maps reference layout, record how many bytes of anonymous bss its own ELF
maps after the file-backed part of its last PT_LOAD segment. tools/research/pack_mod_v2.read_layout uses
these caps so that an unrelated anonymous mapping the kernel placed (or merged) right after a library in the
capture is not taken for the library's bss, which would relocate values that are not library addresses.
E0811 shows such neighbours change between captures (27 of 90 ILCE-7M3 libraries, QEMU vs the camera).

The library files are resolved under local roots (longest prefix wins), e.g. for ILCE-7M3 4.04 the unpacked
updater partitions:

    python -m tools.research.layout_bss_caps \
        --layout tools/native_camera/mlv2/reference_layout_ilce7m3.txt \
        --root /usr=firmware/extracted_a7iii_v4.04/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked \
        --root /=firmware/extracted_a7iii_v4.04/firmware.tar_unpacked/0700_part_image/dev/nflasha7_unpacked

Only sizes and SHA-256 digests are written; no firmware bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path

from tools.research.pack_mod_v2 import layout_sha256

PAGE = 4096


def page_up(value: int) -> int:
    return (value + PAGE - 1) & ~(PAGE - 1)


def anon_bss_bytes(loads: list[tuple[int, int, int]]) -> int:
    """Anonymous bss bytes after the file-backed part of the last PT_LOAD ((p_vaddr, p_filesz, p_memsz))."""
    if not loads:
        raise ValueError("no PT_LOAD segment")
    vaddr, filesz, memsz = max(loads, key=lambda s: s[0] + s[2])
    if memsz < filesz:
        raise ValueError("PT_LOAD with p_memsz < p_filesz")
    return page_up(vaddr + memsz) - page_up(vaddr + filesz)


def elf_loads(raw: bytes) -> list[tuple[int, int, int]]:
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(raw))
    if elf["e_type"] != "ET_DYN":
        raise ValueError("not a shared object")
    return [(s["p_vaddr"], s["p_filesz"], s["p_memsz"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]


def layout_libraries(text: str) -> dict[str, str]:
    """File name -> full path, in the order the layout lists them (pack_mod_v2 keys ranges by file name)."""
    libs: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) > 5 and "-" in parts[0] and parts[5].startswith("/"):
            libs.setdefault(parts[5].rsplit("/", 1)[-1], parts[5])
    return libs


def resolve(path: str, roots: list[tuple[str, Path]]) -> Path:
    for prefix, root in sorted(roots, key=lambda r: -len(r[0])):
        if prefix == "/" or path == prefix or path.startswith(prefix.rstrip("/") + "/"):
            rel = path[len(prefix.rstrip("/")):].lstrip("/")
            return root / rel
    raise ValueError(f"no --root covers {path}")


def build(layout: Path, roots: list[tuple[str, Path]]) -> dict:
    text = layout.read_text(encoding="utf-8")
    entries, missing = {}, []
    for name, full in layout_libraries(text).items():
        local = resolve(full, roots)
        if not local.is_file():
            missing.append(full)
            continue
        raw = local.read_bytes()
        entries[name] = {"path": full, "anon_bss": anon_bss_bytes(elf_loads(raw)),
                         "elf_sha256": hashlib.sha256(raw).hexdigest()}
    if missing:
        raise SystemExit(f"library files not found under the roots: {missing}")
    return {"layout": layout.name, "layout_sha256": layout_sha256(layout),
            "method": "anonymous bss of the last PT_LOAD: page_up(p_vaddr+p_memsz) - page_up(p_vaddr+p_filesz)",
            "libraries": entries}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--layout", type=Path, required=True)
    ap.add_argument("--root", action="append", default=[], help="PREFIX=DIR, e.g. /usr=.../nflasha15_unpacked")
    ap.add_argument("--out", type=Path, help="default: <layout stem>.bss.json next to the layout")
    a = ap.parse_args(argv)
    roots = []
    for spec in a.root:
        prefix, sep, directory = spec.partition("=")
        if not sep or not prefix.startswith("/"):
            raise SystemExit(f"invalid --root {spec!r}; expected /PREFIX=DIR")
        roots.append((prefix, Path(directory)))
    doc = build(a.layout, roots)
    out = a.out or a.layout.with_name(a.layout.stem + ".bss.json")
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    capped = sum(1 for e in doc["libraries"].values() if e["anon_bss"])
    print(f"{out}: {len(doc['libraries'])} libraries, {capped} with anonymous bss")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

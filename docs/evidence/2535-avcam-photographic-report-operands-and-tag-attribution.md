# E2535 — Recording and proxy geometry reports and six unresolved photographic tags

The stock image contains distinct reporting formats for recording and proxy geometry. [E2725](2725-avcam-panorama-decode-recpin-and-raw-dump-windows.md) identified the row and diagnostic argument layout. In this replay a writer suffix at `0x6392a7b2` first copies a staged descriptor into a real row. A separate call window at `0x6392bb84` then runs the stock predicate and formatter on that same memory. The two windows run in the same private VM.

For selectors 1 and 2, the observed writer executes 17 stores. Four source halfwords at +0x2c, +0x2e, +0x20 and +0x22 become the row values printed as vx, vy, rx and ry. With the high bit of the flag byte set, the original code formats all four as unsigned decimal, including 65,535 and 32,768. The verifier checks the channel, message length, exact ASCII bytes and NUL at the formatter's output handoff. The second profile checks that handoff and the four source-derived row fields with all hooks removed. Both extractions produced eight messages and 48 bypasses per profile. The cases include full-word selectors 0x101 and 0x102. Entry-to-entry orchestration, live row provenance and delivery lie beyond these windows.

The additional attribution check covers 11 complete stock formats for six outstanding fixed tags. These are `PBX` (5), `AFMAP` (2), `LensData0`, `LensData1`, `LensDrive` and `ImagerDrive` (1 each). The corrected index provides zero direct string references and zero string pointers to those formats. The stock image has zero absolute address words for them, and a bounded search for nearby Thumb literal loads followed by a PC addition found no address pairs. It finds positive controls at the exact recording and proxy formats. The 787 checked companion files contain zero complete target formats and zero target address words. Two files have nine bare PBX substrings between them. The file set omits symlinks and the kmod and network subtrees. Indirect tables, other addressing forms and producers outside those files remain open.

All 748 fixed tag keys match the corrected index. This packet carries zero grade transitions. For reproduction, retain each extracted image in its original package tree and save the companion Python block as `photographic_tags.py` next to `geometry_reports.py`.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in geometry_reports; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `geometry_reports.py` | `37cfb635f3abd69efe66c2b47657a1407b575157c5c18ce59991926def6ff56f` |

## geometry_reports.py

```python
"""Reproduce the fixed-tag roster and native RECPin report boundary."""
import hashlib
import itertools
import json
from pathlib import Path
import struct
import sys

import unicorn as u
from unicorn import arm_const as r

from photographic_tags import IMAGE_PATH, inspect

SHARDS = "docs/avcam-map/shards"
BASE = 0x635C6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK = 0x20000800
FLAG = 0x20001000
SOURCE = 0x20001200
PRODUCER, PRODUCER_END = 0x6392A7B2, 0x6392A82A
GLOBAL = 0x64359A08
FORMAT_PC = 0x6393FF2C
AFTER_FORMAT = 0x6393FF30
FORMAT_OUTPUT = 0x6393F794
START = 0x6392BB84
PRED = 0x63D3D98E
FORMATS = {1: (0x63F18B0A, "RECPin"), 2: (0x63F18B33, "PROXYPin")}


def fixed_tag_keys():
    tags = [r['tag'] for path in sorted(Path(SHARDS).glob('*.json'))
            for r in json.loads(path.read_bytes())['items']['tags']]
    assert len(set(tags)) == len(tags) == 748
    return set(tags)


def replay(image, selector, flag, values, observed):
    guest = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    guest.ctl_set_cpu_model(r.UC_CPU_ARM_CORTEX_A9)
    image_size = (len(image) + 4095) & ~4095
    guest.mem_map(BASE, image_size)
    guest.mem_write(BASE, image)
    guest.mem_protect(BASE, image_size, u.UC_PROT_READ)
    guest.mem_protect(BASE, 0x63DD6000 - BASE, u.UC_PROT_READ | u.UC_PROT_EXEC)
    guest.mem_protect(GLOBAL & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    guest.mem_protect(0x643AA000, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    guest.mem_protect(0x6455E000, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    guest.mem_map(STACK & ~4095, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
    guest.mem_write(FLAG + 3, bytes((flag,)))
    guest.reg_write(r.UC_ARM_REG_SP, STACK)
    calls = {}
    pcs = set()
    stop = None
    row = None
    stores = []

    def trace(uc, pc, _width, _data):
        nonlocal stop
        pcs.add(pc)
        if pc == FORMAT_PC:
            fmt = uc.reg_read(r.UC_ARM_REG_R2)
            args = uc.reg_read(r.UC_ARM_REG_R3)
            calls["native_formatter"] = [hex(fmt), list(struct.unpack("<4I", uc.mem_read(args, 16)))]
        if pc == AFTER_FORMAT:
            calls["formatter_return"] = uc.reg_read(r.UC_ARM_REG_R0)
        if pc == FORMAT_OUTPUT:
            size = uc.reg_read(r.UC_ARM_REG_R2)
            assert size <= 0x80
            message = bytes(uc.mem_read(uc.reg_read(r.UC_ARM_REG_R1), size + 1))
            calls["formatted_output"] = [uc.reg_read(r.UC_ARM_REG_R0), size, message.decode("ascii")]
        if pc in (FORMAT_OUTPUT, 0x6392BC02, 0x6392BBD8):
            stop = pc
            uc.emu_stop()

    def track_write(uc, _kind, address, size, value, _data):
        if STACK - 0x800 <= address < address + size <= STACK + 8:
            return
        pc = uc.reg_read(r.UC_ARM_REG_PC)
        if row is not None:
            assert row <= address < address + size <= row + 0x3C
            stores.append((address - row, size, value & ((1 << (size * 8)) - 1)))
            return
        assert 0x643AA2C0 <= address < address + size <= 0x643AA300 or 0x6455E6D0 <= address < address + size <= 0x6455E6F0, (hex(pc), hex(address), size)

    if observed:
        guest.hook_add(u.UC_HOOK_CODE, trace)
        guest.hook_add(u.UC_HOOK_MEM_WRITE, track_write)
    if selector in FORMATS:
        source = bytearray(b"\x71" * 0x108)
        for offset, value in zip((0x2C, 0x2E, 0x20, 0x22), values[selector], strict=True):
            struct.pack_into("<H", source, offset, value)
        struct.pack_into("<I", source, 0x104, 1024)
        guest.mem_write(SOURCE, bytes(source))
        guest.reg_write(r.UC_ARM_REG_R4, SOURCE)
        guest.reg_write(r.UC_ARM_REG_R5, selector)
        row = GLOBAL + 0x3C * selector
        guest.emu_start(PRODUCER | 1, PRODUCER_END, count=400)
        assert guest.reg_read(r.UC_ARM_REG_PC) == PRODUCER_END
        expected_fields = {(0x20, 2): values[selector][0], (0x22, 2): values[selector][1],
                           (0x14, 2): values[selector][2], (0x16, 2): values[selector][3],
                           (0x38, 2): 400}
        actual_fields = {(offset, size): value for offset, size, value in stores}
        if observed:
            assert len(stores) == 17 and expected_fields.items() <= actual_fields.items()
        assert all(int.from_bytes(guest.mem_read(row+off,size),'little')==val
                   for (off,size),val in expected_fields.items())
        row = None
    guest.reg_write(r.UC_ARM_REG_R5, selector)
    guest.reg_write(r.UC_ARM_REG_SB, FLAG)
    emitted = selector in FORMATS and flag >= 0x80
    expected_stop = FORMAT_OUTPUT if emitted else 0x6392bc02
    guest.emu_start(START | 1, 0 if observed else expected_stop, count=20000)
    assert guest.reg_read(r.UC_ARM_REG_PC) == expected_stop
    if observed:
        assert stop == expected_stop and PRED in pcs
    if selector in FORMATS and flag >= 0x80:
        fmt, tag = FORMATS[selector]
        expected = "FW: [{}] vx[{}] vy[{}] rx[{}] ry[{}]".format(tag, *values[selector])
        channel, pointer, size = [guest.reg_read(reg) for reg in
            (r.UC_ARM_REG_R0,r.UC_ARM_REG_R1,r.UC_ARM_REG_R2)]
        assert channel == 1 and size == len(expected)
        assert guest.mem_read(pointer,size+1) == expected.encode('ascii')+b"\0"
        if observed:
            assert calls == {"native_formatter": [hex(fmt), list(values[selector])],
                             "formatter_return":size,
                             "formatted_output":[channel,size,expected+"\0"]}
    else:
        expected = None
        assert not calls
    return {"selector": selector, "flag":flag,"stop":hex(expected_stop),
            "message":expected}


def main():
    assert __debug__
    package = Path(sys.argv[1]).resolve().parents[1]
    image = (package / IMAGE_PATH).read_bytes()
    assert len(image) == 16674456 and hashlib.sha256(image).hexdigest() == IMAGE_SHA
    assert u.__version__ == "2.1.4"
    attribution = inspect(image, package, sys.argv[2], fixed_tag_keys())
    layouts = [
        {1: (1920, 1080, 10, 20), 2: (1280, 720, 30, 40)},
        {1: (0xFFFF, 0x8000, 0, 0x7FFF), 2: (0x8001, 0xFFFE, 1, 0xFFFD)},
    ]
    cases = []
    for selector, flag, layout in itertools.product(
            (0,1,2,3,0x101,0x102,0xffffffff), (0,0x7f,0x80,0xff), layouts):
        result = replay(image,selector,flag,layout,True)
        assert result == replay(image,selector,flag,layout,False)
        cases.append(result)
    print(json.dumps({"image":IMAGE_SHA,"cases": cases,"attribution":attribution},
                     indent=2,sort_keys=True))


if __name__ == "__main__":
    main()
```

## photographic_tags.py

```python
"""Find exact stock diagnostic references and screen the packaged companions."""
from collections import Counter
import hashlib
from pathlib import Path
import sqlite3
import struct

from index_identity import verify_index

BASE = 0x635C6000
IMAGE_PATH = "nflasha3_unpacked/av-cam.bin"
TARGETS = {"PBX": 5, "AFMAP": 2, "LensData0": 1, "LensData1": 1,
           "LensDrive": 1, "ImagerDrive": 1}
CONTROLS = (0x63F25030, 0x63F2510E, 0x63EEBE17, 0x63EF9E8D)


def immediate_pic(image, code_end, destinations):
    """Census nearby Thumb LDR literal / high-register ADD-PC candidates."""
    code = memoryview(image)[:code_end - BASE].cast("H")
    assert struct.pack("@H", 1) == b"\x01\x00"
    hits = {addr: [] for addr in destinations}
    for i, word in enumerate(code):
        if word & 0xFF78 != 0x4478:
            continue
        reg = (word & 7) | ((word >> 4) & 8)
        for j in range(max(0, i - 8), i):
            h = code[j]
            if h & 0xF800 == 0x4800 and (h >> 8) & 7 == reg:
                displacement = (h & 255) * 4
            elif j + 1 < i and h in (0xF8DF, 0xF85F) and code[j + 1] >> 12 == reg:
                displacement = (code[j + 1] & 0xFFF) * (1 if h == 0xF8DF else -1)
            else:
                continue
            pool = ((BASE + 2 * j + 4) & ~3) + displacement
            if not BASE <= pool <= BASE + len(image) - 4:
                continue
            immediate = struct.unpack_from("<I", image, pool - BASE)[0]
            target = (immediate + BASE + 2 * i + 4) & 0xFFFFFFFF
            if target in destinations:
                hits[target].append([hex(BASE + 2 * j), hex(BASE + 2 * i)])
    return hits


def inspect(image, root, index, fixed_tags):
    digest = verify_index(index)
    rows = {}
    counts = {}
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        keys = {row[0] for row in db.execute("SELECT DISTINCT tag FROM string_tag")}
        assert keys == fixed_tags
        code_end, = db.execute("SELECT end_va FROM region WHERE kind = 'code'").fetchone()
        for tag, count in {**TARGETS, "RECPin": 1, "PROXYPin": 1,
                           "NSX_OPD": 59, "IDT": 391}.items():
            matches = db.execute(
                """SELECT va, text,
                    (SELECT COUNT(*) FROM string_ref WHERE string_va = va),
                    (SELECT COUNT(*) FROM string_pointer WHERE string_va = va)
                    FROM string JOIN string_tag ON va = string_va
                    WHERE tag = ? ORDER BY va""", (tag,)
            ).fetchall()
            assert len(matches) == count
            for addr, term, _, _ in matches:
                offset = addr - BASE
                assert image[offset:offset + len(term) + 1] == term.encode("ascii") + b"\0"
            counts[tag] = [len(matches), sum(x[2] for x in matches), sum(x[3] for x in matches)]
            if tag in (*TARGETS, "RECPin", "PROXYPin"):
                rows[tag] = {addr: term for addr, term, _, _ in matches}
        controls = {}
        for address in CONTROLS:
            term, = db.execute("SELECT text FROM string WHERE va = ?", (address,)).fetchone()
            count, = db.execute("SELECT COUNT(*) FROM string_ref WHERE string_va = ?", (address,)).fetchone()
            assert count > 0
            offset = address - BASE
            assert image[offset:offset + len(term) + 1] == term.encode("ascii") + b"\0"
            controls[hex(address)] = [term, count]

    addresses = {address for tags in rows.values() for address in tags} | set(CONTROLS)
    pics = immediate_pic(image, code_end, addresses)
    assert all(pics[addr] for addr in (*CONTROLS, 0x63F18B0A, 0x63F18B33))
    assert not any(pics[addr] for tag in TARGETS for addr in rows[tag])

    exact_addresses = {hex(addr): struct.pack("<I", addr) for tag in TARGETS for addr in rows[tag]}
    exact_formats = {f"{tag}:{addr:#x}": term.encode("ascii") + b"\0"
                     for tag in TARGETS for addr, term in rows[tag].items()}
    assert all(image.count(word) == 0 for word in exact_addresses.values())
    manifest = hashlib.sha256()
    matches = {}
    aliases = {}
    found_addresses = Counter()
    tested = 0
    for path in sorted(root.glob("*_unpacked/**/*")):
        relative = path.relative_to(root)
        if path.is_symlink() or not path.is_file() or {"kmod", "network"}.intersection(relative.parts):
            continue
        tested += 1
        data = path.read_bytes()
        manifest.update(f"{relative.as_posix()} {hashlib.sha256(data).hexdigest()}\n".encode())
        if relative.as_posix() == IMAGE_PATH:
            continue
        hits = [label for label, probe in exact_formats.items() if probe in data]
        if hits:
            matches[relative.as_posix()] = hits
        found_addresses.update({addr: data.count(word) for addr, word in exact_addresses.items() if word in data})
        substrings = {tag: data.count(tag.encode("ascii")) for tag in TARGETS if tag.encode("ascii") in data}
        if substrings:
            # Even a repeated raw substring need not have textual or code meaning.
            aliases[relative.as_posix()] = substrings

    assert tested == 788
    assert manifest.hexdigest() == "e4dffea732a17de8be449448409276dfdee9863aa520885fc557c0c7209115bc"
    assert not matches and not found_addresses
    assert sorted(aliases.values(), key=lambda row: row["PBX"]) == [{"PBX": 2}, {"PBX": 7}]
    return {"index_digest": digest, "counts_strings_xrefs_pointers": counts, "stock_controls": controls,
            "pic_candidates": {hex(addr): sites for addr, sites in pics.items()},
            "package_manifest": manifest.hexdigest(), "companion_files": tested - 1,
            "companion_exact_formats": matches, "companion_absolute_addresses": dict(found_addresses),
            "companion_substrings": aliases}
```

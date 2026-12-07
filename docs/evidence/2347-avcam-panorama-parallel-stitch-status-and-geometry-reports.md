# E2347 — Panorama parallel stitch status and geometry reports

The stock panorama owner at `0x638bd9d0` uses twelve formats bearing the exact `seq_panoramaParallelStitch` tag. They share seven calls to the original reporter at `0x638bb910`. E0782 identified the result of one stage as a report operand. E1867 followed the rotation geometry writes up to reporter entry. This study follows each format through the original formatting routine at `0x63abea24`. It checks the exact text, source file, decimal line number, returned character count, NUL and remaining bytes of the 129-byte local buffer.

| Error text in the stock format | Source line (hex) | Printed status |
| --- | ---: | --- |
| getJPGListI | 144 | Supplied result |
| setStitchImageObjectInfo | 14c | Supplied result |
| DecodeControl | 155 | Supplied result |
| SRotateControl | 160 | Supplied result |
| StitchControl | 169 | Supplied result |
| wai_flg | 177 | Fixed 32 |
| clr_flg | 184 | Fixed 32 |
| Decode Interrupt | 18f | Supplied result |
| SRotate Interrupt | 19a | Supplied result |
| Stitch Interrupt | 1a4 | Supplied result |
| cmp_getBackStitchParam | 1b8 | Supplied result |

Each error window starts at a local test of a result held in a register. A zero result follows the original branch to the recorded continuation without emitting that format. For each nonzero result, the original prints an eight-digit lower-case hexadecimal word. At lines 0x177 and 0x184 the printed word is always `00000020`, including for supplied values `1`, `80000000` and `ffffffff`. The other nine windows pass all 32 bits of the supplied value. All eleven use `still_seq_panoramaStitch.cpp`. The operations that produced the status are outside the experiment.

**Geometry and the twelfth format.** The independent window begins at the original result check at `0x638be356`. A nonzero incoming status branches away before the cached word is used. With status zero, the original reads a word at `0x6432e5ec`. A stable nonzero value branches away before any geometry write. A zero value enters the original E1867 writeback with a prepared destination, source, parameter record and stack. The native code makes eleven stores. In particular the halfword at destination +0x1a is the low 16 bits of source +0x14 minus source +0x1c. The zero-status, zero-cache route continues from its last store through the original reporter and formatter. Its complete text is `[seq_panoramaParallelStitch][OK] SRotateLeftProc OK : still_seq_panoramaStitch.cpp:467`. It contains the source and line only. The 21 geometry cases include six in which the tested difference is negative before narrowing. The controls verify that both nonzero-status and nonzero-cache paths preserve all bytes of the prepared destination.

Each stock extraction reproduces 98 formatted buffers (63 forwarded-error, 14 fixed-error and 21 geometry reports) and 95 stops on branches that bypass the tested format. All twelve observed format addresses match the canonical strings in the corrected index. The original PC-relative instructions, literal words and reporter calls in the owner are verified independently. All preparations use private data. The upstream stage results, physical image stitching, subsequent log delivery and any concurrent changes to the cached word are outside the evidence.

The single S2A tag advances from LOCATED to DECOMPILED for its local report behavior. The S9R `OK` tag, the distinct `PanoramaStitch` tag in E2153 and all function grades retain their existing attribution.

## Reproduction

Save the two Python fences under `PACKET` and run from the repository root with Python assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. The verifier uses the SHA-pinned E2153 formatting harness. Both independently unpacked ILCE-6400 v2.00 ORIL images are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f c324a9fe
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f c324a9fe
```

The matching receipt SHA-256 is `3b14e86f84852267406d775b6e8d4c41713b6a755b28d80fb02a0fd156225485`.

### verify.py

```python
"""Verify the local decisions and resulting text of the panorama parallel stitch reporter."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, pack_into
import sys

TAG = "seq_panoramaParallelStitch"
SOURCE = 0x63f0962d
SOURCE_TEXT = "still_seq_panoramaStitch.cpp"
SUCCESS = 0x63f09bb1
CACHE = 0x6432e5ec
# Format, local status test, no-report stop, reporter BL, status register, source line, text.
ERRORS = (
    (0x63f096af, 0x638bda4e, 0x638bda66, 0x638bda96, 0, 0x144, "getJPGListI"),
    (0x63f096ec, 0x638bda80, 0x638bdaa4, 0x638bda96, 0, 0x14c, "setStitchImageObjectInfo"),
    (0x63f09736, 0x638bdbe0, 0x638bdc00, 0x638bdbf6, 0, 0x155, "DecodeControl"),
    (0x63f09775, 0x638bdd34, 0x638be3b8, 0x638bdd4e, 0, 0x160, "SRotateControl"),
    (0x63f097b5, 0x638bdea4, 0x638bdec4, 0x638bdeba, 0, 0x169, "StitchControl"),
    (0x63f097f4, 0x638bded8, 0x638bdeda, 0x638bdf1c, 0, 0x177, "wai_flg"),
    (0x63f0982d, 0x638bdee8, 0x638bdf00, 0x638bdf1c, 0, 0x184, "clr_flg"),
    (0x63f09866, 0x638bdf5a, 0x638bdf86, 0x638be246, 0, 0x18f, "Decode Interrupt"),
    (0x63f098a8, 0x638bdfde, 0x638be002, 0x638be246, 0, 0x19a, "SRotate Interrupt"),
    (0x63f09aee, 0x638be200, 0x638be212, 0x638be246, 4, 0x1a4, "Stitch Interrupt"),
    (0x63f09b30, 0x638be228, 0x638be24c, 0x638be246, 0, 0x1b8, "cmp_getBackStitchParam"),
)
FORMATS = {fmt: f"[{TAG}] {name} Err: 0x%08x : %s:%d" for fmt, *_, name in ERRORS}
FORMATS[SUCCESS] = f"[{TAG}][OK] SRotateLeftProc OK : %s:%d"
FIXED_CODES = {0x63f097f4, 0x63f0982d}
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"


def formatter():
    path = Path("docs/evidence/2153-avcam-panorama-canvas-sequence-and-stitch-record-publication.md")
    script, = re.findall(r"^### verify\.py\n\n```python\n(.*?)^```", path.read_text(), re.M | re.S)
    assert sha256(script.encode()).hexdigest() == "19b1393e450e175b072ba7d42ca659826fc469e8f3849a3f7625a8fb8466d3f9"
    env = {"__name__": "e2153"}
    exec(compile(script, str(path), "exec"), env)
    env["CODE"] += (0x638bd000, 0x638be000)
    env["DATA"] += (0x63f09000, CACHE & ~4095)
    env["FORMATS"] = FORMATS
    env["FILES"] = {SOURCE: SOURCE_TEXT}
    return env


def verify(path):
    env = formatter()
    image = env["stock"](path)
    assert env["SHA"] == SHA
    p = env["Panorama"](image)
    statuses = (0, 1, 0x10, 0x20, 0x1234abcd, 0x80000000, 0xfffffffe, 0xffffffff)
    for fmt, start, quiet, call, reg, line, _ in ERRORS:
        for status in statuses:
            registers = {0: 0x11221122, 4: 0x44554455, 7: 0x77887788, reg: status}
            code = 32 if fmt in FIXED_CODES else status
            report = (call, fmt, code, SOURCE, line) if status else ()
            p.run("fixed" if fmt in FIXED_CODES else "forwarded", start, registers, report, quiet)
            assert p.stores == []

    # The initial status and cached word are separate, explicitly supplied inputs.
    rec, dst, sp = env["REC"], env["AUX"] + 16, env["SP"]
    src = rec + 1024
    full = bytes([0xc7]) * 76
    geometry_hash = sha256()
    underflows = 0
    widths = ((0, 0), (17, 17), (0, 1), (31, 32), (31, 0), (6000, 18), (65535, 1))
    shapes = ((0, 65535), (2, 0), (3840, 2160))
    for (width, cut), (first, second) in product(widths, shapes):
        primary = (width << 16) | cut
        secondary = (first << 16) | second
        saved = primary ^ secondary ^ 0x589acd16
        fixtures = [(rec + 0x2e4, pack("<I", primary)), (sp + 0x38, pack("<I", secondary)),
                    (src + 0x14, pack("<H", width)), (src + 0x1c, pack("<H", cut)),
                    (src + 0x24, pack("<HH", first, second)), (dst - 16, full)]
        regs = {0: 0, 4: 0, 5: dst, 6: src, 7: rec, 8: saved}
        diff = (width - cut) & 65535
        writes = [(0x18, 2, 0), (0, 4, primary), (0x1e, 2, first), (0x20, 2, 0),
                  (0x14, 4, secondary), (0x22, 2, 0), (0x1a, 2, diff), (0x28, 4, saved),
                  (0x24, 2, second), (0x1c, 2, second), (0x26, 2, first)]
        p.run("geometry", 0x638be356, regs, (0x638be3dc, SUCCESS, SOURCE, 0x1d3),
              fixture=[*fixtures, (CACHE, pack("<I", 0))], allowed=[(dst, 44)])
        assert p.stores == [(dst + off, size, value) for off, size, value in writes]
        target = bytearray(full)
        for off, size, value in writes:
            pack_into("<H" if size == 2 else "<I", target, 16 + off, value)
        assert p.vm.mem_read(dst - 16, len(full)) == target
        geometry_hash.update(target)
        underflows += width < cut
        for status, cache, quiet in ((1, 0, 0x638be3c6), (0x80000000, 1, 0x638be3c6),
                                     (0, 1, 0x638be39a), (0, 0x100, 0x638be39a)):
            p.run("geometry", 0x638be356, dict(regs) | {0: status}, quiet=quiet,
                  fixture=[*fixtures, (CACHE, pack("<I", cache))])
            assert p.stores == [] and p.vm.mem_read(dst - 16, len(full)) == full

    assert p.formats == set(FORMATS)
    return {"image": SHA, "formats": len(FORMATS), "counts": p.counts, "narrowed_differences": underflows,
            "geometry_sha256": geometry_hash.hexdigest(), "report_sha256": p.digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1]), sort_keys=True))
```

### membership.py

```python
"""Authenticate every canonical format and its original panorama reporting instruction."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_MEM, ARM_REG_PC, ARM_REG_R0
from verify import ERRORS, FORMATS, SHA, SUCCESS, TAG

BASE = 0x635c6000
OWNER, LOGGER = 0x638bd9d0, 0x638bb910
SITES = (
    (0x63f096af, 0x638bda56, 0x638bda62, 0x638be3f4),
    (0x63f096ec, 0x638bda88, 0x638bda94, 0x638be3fc),
    (0x63f09736, 0x638bdbe4, 0x638bdbf2, 0x638be420),
    (0x63f09775, 0x638bdd3c, 0x638bdd4a, 0x638be454),
    (0x63f097b5, 0x638bdea8, 0x638bdeb6, 0x638be498),
    (0x63f097f4, 0x638bdeec, 0x638bdefa, 0x638be4a0),
    (0x63f0982d, 0x638bdf0a, 0x638bdf18, 0x638be4a8),
    (0x63f09866, 0x638bdf72, 0x638bdf80, 0x638be4c4),
    (0x63f098a8, 0x638bdfee, 0x638bdffc, 0x638be4e4),
    (0x63f09aee, 0x638be202, 0x638be20c, 0x638be554),
    (0x63f09b30, 0x638be238, 0x638be242, 0x638be564),
    (0x63f09bb1, 0x638be3d0, 0x638be3d8, 0x638be594),
)


def check(path, index, refs):
    from hashlib import sha256
    image = Path(path).read_bytes()
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    assert image.count(f"[{TAG}]".encode()) == len(FORMATS)
    assert {row[0] for row in SITES} == set(FORMATS)
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True

    def op(pc):
        insn, = md.disasm(image[pc - BASE:pc - BASE + 4], pc, 1)
        return insn

    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        assert dict(db.execute("SELECT key,value FROM meta"))["image_sha256"] == SHA
        assert db.execute("SELECT COUNT(*) FROM function").fetchone() == (58144,)
        assert db.execute("SELECT size,origins FROM function WHERE va=?", (OWNER,)).fetchone() == (2848, "prologue")
        strings = dict(db.execute("SELECT s.va,s.text FROM string_tag t JOIN string s ON s.va=t.string_va "
                                  "WHERE tag=?", (TAG,)))
        assert strings == FORMATS
        for fmt, load, add, pool in SITES:
            assert OWNER <= load < add < OWNER + 2848
            ldr, combine = op(load), op(add)
            left, right = ldr.operands
            assert ldr.mnemonic in ("ldr", "ldr.w") and left.reg == ARM_REG_R0
            assert right.type == ARM_OP_MEM and right.mem.base == ARM_REG_PC
            assert ((load + 4) & ~3) + right.mem.disp == pool
            assert (combine.mnemonic, combine.op_str) == ("add", "r0, pc")
            assert (add + 4 + unpack_from("<I", image, pool - BASE)[0]) & 0xffffffff == fmt
            text = FORMATS[fmt].encode() + b"\0"
            assert image[fmt - BASE:fmt - BASE + len(text)] == text
        calls = {row[3] for row in ERRORS} | {0x638be3dc}
        for pc in calls:
            assert (op(pc).mnemonic, op(pc).op_str) == ("bl", f"#{LOGGER:#x}")
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",
                              (pc,)).fetchone() == (OWNER, LOGGER, "bl")
    assert op(0x638be398).op_str == "#0x638be3d0" and SUCCESS == SITES[-1][0]
    for ref in refs:
        data = subprocess.check_output(("git", "show", f"{ref}:docs/avcam-map/shards/S2A_mode_sequencer.json"))
        row, = [r for r in json.loads(data)["items"]["tags"] if r["tag"] == TAG]
        assert (row["state"], row["strings"]) == ("LOCATED", len(FORMATS))
    return {"image": SHA, "owner": hex(OWNER), "formats": len(FORMATS), "distinct_report_calls": len(calls),
            "prior_state": "LOCATED", "refs": list(refs)}


if __name__ == "__main__":
    print(json.dumps(check(sys.argv[1], sys.argv[2], sys.argv[3:] or ("edd7be1f", "c324a9fe")), sort_keys=True))
```

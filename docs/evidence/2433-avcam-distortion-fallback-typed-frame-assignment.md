# E2433 — Seven typed frame assignments in the distortion fallback

The stock ILCE-6400 2.00 distortion fallback at `0x63d9ebe2` assigns seven sets of unsigned-halfword rectangle coordinates and extents. E2076 reached this helper under the object-frame distortion caller. Its membership check established that the original BL target was absent from the fixed index, and the packet awarded no function credit for the helper. The corrected index contains the 100-byte prologue key `0x63d9ebe6`, four bytes after the actual call target. The original `add.w r1, r0, #0xf20` at the native entry belongs to the method.

The caller window starts at `0x63b08724`, which moves the prepared enclosing object into r0 and then makes its indexed BL at `0x63b08726`. The replay includes the original method's six ordinary calls and its final tail branch to the unindexed assignment leaf at `0x63cd3bae`. Each assignment transfers four numerical halfwords from source +4, +6, +8, and +10 to the matching destination offsets. The source and destination pairs relative to the enclosing object are `0xf2c→0xf38`, `0xf44→0xf50`, `0x1ec→0x1f8`, `0x264→0x270`, `0x228→0x234`, `0x288→0x294`, and `0x2a0→0x2ac`, in that order. The final leaf returns the last destination pointer in r0. The caller resumes at `0x63b0872a` with its SP and callee-saved registers restored.

The fixtures use the original `Camera::FC::FrameBase<unsigned short>` type pointer in all fourteen frame records. Stock RTTI and the image's packaged pointer slot authenticate that type word. Each source supplies positive, distinguishable, in-bounds origin and extent values for 640 × 480, 1440 × 960 or 6000 × 4000 canvases. The native operation reads only the numerical fields. All fourteen type words, source rectangles, padding, and surrounding bytes survive unchanged. The replay verifies ordinary field assignment using prepared typed records. Their upstream producers and the enabled distortion transformation remain open.

Each extract passes 12 full direct native returns and 12 runs from the original caller window. The independent oracle checks seven ordered dispatches, 28 ordered numerical reads and 28 ordered numerical writes per run, and the exact full guarded object. The longest path contains 91 instructions against a 130-instruction cap.

Advance only the exact S9R key `0x63d9ebe6` from **UNMAPPED → SPEC_READY** for this normal typed-assignment contract. Pinned upstream `2ed054042736695f1dce2ded0bd6491611523475` and photographic topic `078f8280ebeb94f199b91ebae2ce52f3c2780bbb` have no owning grade at the prologue, native entry, or either Thumb form. E2076's LOCATED grade belongs to the enclosing `0x63b082d0` and its SPEC_READY grade to the different `0x63d9ec4a` record saver. The unindexed common copy leaf and enclosing caller receive no additional credit. The measured assignments are distinct from typed record construction.

## Reproduction

Save the Python fence as `verify.py` in a temporary directory named by `PACKET`. Run from the repository root. Use Python 3.15.2 with assertions, Unicorn 2.1.4, and both independent ILCE-6400 2.00 extracts.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > receipt-a.json
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

The two 16,674,456-byte originals have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The 58,144-row SQLite index has SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The matching receipts have SHA-256 `592727b40db693e13f1f3c577e20a3529e5f6a08994ff5a35b86318aca8f8601`.

## Executable verifier

```python
"""Verify the original seven-rectangle distortion fallback copy."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from tools.research.avcam_leaf_specs import Index

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
IMAGE_SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
INDEX_SHA = '14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd'
ENTRY, KEY, COPY = 0x63D9EBE2, 0x63D9EBE6, 0x63CD3BAE
CALLER, CONTINUE, RETURN = 0x63B08724, 0x63B0872A, 0x23000000
OBJ, SP = 0x22000000, 0x24000400
FRAME = 0x644FA520
PAIRS = ((0xF2C, 0xF38), (0xF44, 0xF50), (0x1EC, 0x1F8), (0x264, 0x270),
         (0x228, 0x234), (0x288, 0x294), (0x2A0, 0x2AC))
CODE = ((ENTRY, 0x63D9EC42), (COPY, 0x63CD3BC0), (CALLER, CONTINUE))
SAVED = [getattr(a, f'UC_ARM_REG_R{i}') for i in range(4, 12)]


def page(address):
    return address & ~0xFFF


def exercise(raw, via_caller, offset, image_shape, bias):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for p in {p for lo, hi in CODE for p in range(page(lo), hi, 4096)}:
        vm.mem_map(p, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(p, raw[p - BASE:p - BASE + 4096])
    vm.mem_map(OBJ, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(page(SP), 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    origin = OBJ + offset
    prior = bytearray(b'\xA5' * 8192)
    reads, writes = [], []
    expected_reads, expected_writes, expected_pairs = [], [], []
    w, h = image_shape
    for i, (src, dst) in enumerate(PAIRS, 1):
        field_values = (bias + i * 4, bias + i * 3, w // 4 - i, h // 3 - i)
        assert field_values[0] + field_values[2] <= w
        assert field_values[1] + field_values[3] <= h
        pack_into('<I4H', prior, offset + src, FRAME, *field_values)
        pack_into('<I4H', prior, offset + dst, FRAME, 3, 5, w // 2, h // 2)
        expected_reads.extend((origin + src + off, 2) for off in (4, 6, 8, 10))
        expected_writes.extend((origin + dst + off, 2, v)
                               for off, v in zip((4, 6, 8, 10), field_values))
        expected_pairs.append((origin + dst, origin + src))
    vm.mem_write(OBJ, bytes(prior))
    expected = bytearray(prior)
    for address, _, value in expected_writes:
        pack_into('<H', expected, address - OBJ, value)

    seed = [0xD0000000 + i for i in range(8)]
    if via_caller:
        seed[0] = origin
    for reg, value in zip(SAVED, seed):
        vm.reg_write(reg, value)
    vm.reg_write(a.UC_ARM_REG_R0, origin)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, RETURN | 1)
    pairs, pcs = [], []

    def code(_cpu, pc, width, _unused):
        assert any(lo <= pc and pc + width <= hi for lo, hi in CODE), hex(pc)
        pcs.append(pc)
        if pc == ENTRY:
            assert vm.reg_read(a.UC_ARM_REG_R0) == origin
            assert vm.reg_read(a.UC_ARM_REG_LR) == (CONTINUE if via_caller else RETURN) | 1
        if pc == COPY:
            pairs.append((vm.reg_read(a.UC_ARM_REG_R0), vm.reg_read(a.UC_ARM_REG_R1)))

    def memory(_cpu, kind, address, width, value, _unused):
        if SP - 8 <= address < address + width <= SP:
            return
        assert OBJ <= address < address + width <= OBJ + 8192
        if kind == u.UC_MEM_READ:
            reads.append((address, width))
        else:
            writes.append((address, width, value))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    start, boundary = (CALLER, CONTINUE) if via_caller else (ENTRY, RETURN)
    vm.emu_start(start | 1, boundary, count=130)
    assert vm.reg_read(a.UC_ARM_REG_PC) == boundary
    assert vm.reg_read(a.UC_ARM_REG_R0) == origin + 0x2AC
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert [vm.reg_read(reg) for reg in SAVED] == seed
    assert pairs == expected_pairs
    assert reads == expected_reads and writes == expected_writes
    assert vm.mem_read(OBJ, 8192) == expected
    return (start, origin, image_shape, bias, pairs, pcs, reads, writes)


def main(image, index):
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    assert u.__version__ == '2.1.4'
    raw = Path(image).read_bytes()
    idx = Path(index).resolve()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    assert sha256(idx.read_bytes()).hexdigest() == INDEX_SHA

    def word(address):
        return unpack_from('<I', raw, address - BASE)[0]

    assert word(0x645A4370) + 8 == FRAME
    type_name = word(word(FRAME - 4) + 4)
    name = b'N6Camera2FC9FrameBaseItEE\0'
    assert raw[type_name-BASE:type_name-BASE+len(name)] == name
    assert Index(idx).shard(KEY) == "9R"
    with sqlite3.connect(idx.as_uri() + '?immutable=1&mode=ro', uri=True) as db:
        assert db.execute('select count(*) from function').fetchone() == (58144,)
        assert db.execute('select va,size,region from function where va in (?,?)',
                          (ENTRY, KEY)).fetchall() == [(KEY, 100, 'code')]
        assert db.execute('select site_va,caller_va,callee_va from call_edge where callee_va in (?,?)',
                          (KEY, ENTRY)).fetchall() == [(0x63B08726, 0x63B082D0, ENTRY)]
        sites = [0x63D9EBF0, 0x63D9EBFE, 0x63D9EC0A, 0x63D9EC16, 0x63D9EC22, 0x63D9EC2E]
        assert db.execute('select site_va from call_edge where caller_va=? and callee_va=? order by site_va',
                          (KEY, COPY)).fetchall() == [(site,) for site in sites]

    digest, counts, maximum = sha256(), Counter(), 0
    for args in product((False, True), (0, 0x100), ((640, 480), (1440, 960), (6000, 4000)), (0, 17)):
        case = exercise(raw, *args)
        maximum = max(maximum, len(case[5]))
        counts['caller' if args[0] else 'direct'] += 1
        digest.update(json.dumps(case, separators=(',', ':')).encode())
    print(json.dumps(dict(image=IMAGE_SHA, index=INDEX_SHA, unicorn=u.__version__, routes=counts,
                          maximum_instructions=maximum, observations_sha256=digest.hexdigest()), indent=2))


if __name__ == '__main__':
    main(*sys.argv[1:])
```

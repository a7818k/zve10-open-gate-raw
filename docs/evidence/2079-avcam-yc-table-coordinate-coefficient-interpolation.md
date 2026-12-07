# E2079 — YC capture coefficient conversion and interpolation

The corrected 58,144-function S9R index contains an 88-byte Thumb prologue at `0x6397feec`. The original E1959 capture continuation `0x639809f8` calls it at `0x63981290`. Immediately before that BL, the original loads halfwords at r5+4 and +6 into r1/r2, +8 into r3 and +0xa onto the outgoing stack. It supplies the previously prepared word from live SP+0x38 in r0. The E1959 sibling caller `0x6398047a` calls the same routine at `0x639805be`. The third indexed incoming BL is `0x6397f940` in `0x6397f8a8`. The sole exact address reference on checked baselines `14eada64` and `c11afe60` is the end of a data-read interval in E1956's verifier. Neither the E1956 surface nor E1959's callers confer a prior function grade.

## Local arithmetic and observable contract

The literal at `0x6397ff40` and Thumb PC-add at `0x6397fefe` resolve the original 128 halfwords starting at `0x63e62edc`. For an encoding v, the table index is `(v & 254) / 2`. The low bit is ignored in all three coordinate inputs. For admitted encodings, the native coordinate function is `(1024 << shift) + table[index]`, where shift is the signed arithmetic right shift by 8 of original r0 for the query, and of r3 and the unsigned incoming stack halfword minus one for the two bounds. More precisely, the subtraction follows the shift. The native function narrows each coordinate to u16 before the proper tail branch at `0x6397ff3c` into E1873's `0x63d4196c`.

At the tail, r0/r1/r2 hold the transformed query, lower and upper coordinates and r3 holds incoming r1. The wrapper writes the full original r2 word to the incoming stack argument slot before tail-branching. The interpolation leaf reads its low halfword as the upper ordinate. The oracle calculates the lower ordinate plus the nonnegative interpolation step rounded to nearest with ties upward. For equal coordinates, the original returns the lower ordinate. Native SP and r4–r11 are restored. The incoming argument slot retains the overwritten word.

The supported coordinate domain has query shift 0–4 and knot shifts 0–5 after adjustment, ordered knots enclosing the query, and no overflow in the coordinate sums or in the unsigned interpolation numerator plus half-denominator. Ordinates are nondecreasing unsigned halfwords. The direct replay uses an 8-byte-aligned private stack and proves the result through the original interpolation and unsigned division code to the incoming return sentinel. It checks all three original table-read PCs, addresses and halfword widths, exact outgoing arguments, the full incoming-slot overwrite and nearby sentinels. Register high halves outside the normal caller are used as narrow-read discriminators where the ABI permits. Remaining signed exponent, wrap, descending and out-of-interval behavior, photographic meaning of individual caller encodings, and the broader capture continuation are outside this grade. None of the incoming owners or shared callees receives new credit.

The two original ILCE-6400 v2.00 extractions have size 16,674,456 bytes, load base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each replay verifies 2,788 complete native returns. These include all 256 low bytes independently at each of the three coordinate inputs, coincident knots, endpoints and rounding ties. Identical receipt SHA-256 is `f0d3a7ac673c766392f3727706145295cf96a3e1f6272ab8dfd984bbd1d579b2`.

## Reproduction

Use Capstone 5.0.7 and Unicorn 2.1.4. From the repository root, save the verifier and membership Python blocks as `verify.py` and `membership.py` in `PACKET`. Supply the two stock extractions and a corrected image-matched SQLite index built with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/yc-r44-index`. For a clone without the integration reference, pass `14eada64` as the sole trailing membership argument.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64
```

### verify.py

```python
"""Replay the native YC capture coefficient adapter through its original tail return."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
ENTRY = 0x6397feec
LEAF = 0x63d4196c
ROUND = 0x63d4195a
TABLE = 0x63e62edc
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
TABLE_SHA = "c0c6fbf27e5fbb35f19ea422161b8417ab80443dd134990f556ca654cbd45d8c"
SP = 0x10000800
RET = 0x10001000
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((ENTRY, 0x6397ff40), (LEAF, 0x63d41986), (ROUND, LEAF), (0x635d9b28,0x635da034))


def stock(path):
    assert __debug__
    data = Path(path).read_bytes()
    assert len(data) == 16_674_456 and sha256(data).hexdigest() == SHA
    return data


def test(image, knots, x, left, right, y0, y1, incoming_r2, high):
    def coordinate(value, adjust):
        bucket, low = divmod(value, 256)
        return (1024 << (bucket - adjust)) + knots[low // 2]

    q, a, b = coordinate(x, 0), coordinate(left, 1), coordinate(right, 1)
    assert a <= b and a <= q <= b and 0 <= y0 <= y1 <= 65535
    numerator, denominator = (q-a)*(y1-y0), b-a
    assert numerator+denominator//2 < 2**32
    want = y0 + ((numerator+denominator//2)//denominator if denominator else 0)
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(SP & -4096, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(RET, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    pages = {va & -4096 for va in (ENTRY, LEAF, TABLE, 0x635d9b28, 0x635da030)}
    for page in pages:
        vm.mem_map(page, 4096)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
        vm.mem_protect(page, 4096, u.UC_PROT_READ | (0 if page == TABLE & -4096 else u.UC_PROT_EXEC))
    initial = (x, y0, incoming_r2, left, *range(104,113))
    for reg, value in zip(REG, initial):
        vm.reg_write(reg, value)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_LR, RET | 1)
    vm.mem_write(SP-64, b"\xa6"*128)
    vm.mem_write(SP, struct.pack("<I", high << 16 | right))
    leaf, table_reads, writes, returned = [], [], [], []
    def code(vm, pc, width, _):
        if pc == RET:
            returned.append(pc)
            vm.emu_stop()
            return
        assert any(lo <= pc and pc + width <= hi for lo,hi in CODE), hex(pc)
        if pc == LEAF:
            leaf.append(tuple(vm.reg_read(r) for r in REG[:4]))
    def mem(vm, access, addr, width, value, _):
        pc = vm.reg_read(arm.UC_ARM_REG_PC)
        if access == u.UC_MEM_WRITE:
            assert SP-64 <= addr and addr+width <= SP+4
            if addr >= SP:
                writes.append((pc, addr, width, value))
        elif not SP-64 <= addr < SP+64:
            if addr != 0x6397ff40:
                table_reads.append((pc, addr, width))
    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, mem)
    vm.emu_start(ENTRY | 1, 0, count=160)
    assert returned == [RET] and leaf == [(q,a,b,y0)]
    assert vm.reg_read(REG[0]) == want
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    assert [vm.reg_read(r) for r in REG[4:12]] == list(initial[4:12])
    assert writes == [(0x6397ff08, SP, 4, incoming_r2)]
    assert bytes(vm.mem_read(SP,32)) == struct.pack("<I", incoming_r2)+b"\xa6"*28
    raw = (x, left, right)
    expected = [(pc,TABLE+(v&0xfe),2) for pc,v in zip((0x6397ff0a,0x6397ff1e,0x6397ff30),raw)]
    assert table_reads == expected
    return (x,left,right,y0,y1,incoming_r2,high,want)


def verify(path):
    image = stock(path)
    coefficient_bytes = image[TABLE-BASE:TABLE-BASE+256]
    assert sha256(coefficient_bytes).hexdigest() == TABLE_SHA
    knots = struct.unpack("<128H", coefficient_bytes)
    rows = []
    for bucket, i, gap, lowbit, (y0,y1), high in product(
        range(5), range(10), (0,1), (0,1), ((0,0),(0,65535),(20,21),(0,50),(32768,65535)), (0,65535)
    ):
        x = bucket*256 + 2*i + lowbit
        left = (bucket+1)*256 + (2*i if gap else 0) + lowbit
        right = (bucket+1+gap)*256 + (2*i if gap else 18) + lowbit
        incoming_r2 = high << 16 | y1
        rows.append(test(image,knots,x,left,right,y0,y1,incoming_r2,high))
    for i, y1 in product(range(10), (7,65535)):
        rows.append(test(image,knots,2*i,0x100+2*i,0x100+2*i+1,7,y1,0x87650000|y1,0x1234))
    for value in range(256):
        for x, left, right in ((0x100+value,0x100,0x300),
                               (0x100,0x100+value,0x300),
                               (0x100,0x100,0x300+value)):
            rows.append(test(image,knots,x,left,right,23,853,0x12340000|853,0x4567))
    return {"image_sha256":SHA,"native_returns":len(rows),
            "candidate_result_sha256": sha256(json.dumps(rows).encode()).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1]),indent=2))
```

### membership.py

```python
"""Verify the original YC caller and stock coefficient transform index entry."""
import sqlite3
import subprocess
import sys
from pathlib import Path
import struct

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tools.research import avcam_shards
from verify import BASE, ENTRY, LEAF, SHA, TABLE, stock

PARENT = 0x639809f8
SITE = 0x63981290
TAIL = 0x6397ff3c


def git(*args):
    return subprocess.check_output(("git", *args), text=True)


def main(image_file, index_file, *refs):
    data = stock(image_file)
    index = Path(index_file).resolve()
    with sqlite3.connect(index.as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute(
            "SELECT size,region,origins FROM function WHERE va=?", (ENTRY,)
        ).fetchall()==[(88,"code","prologue")]
        assert db.execute(
            "SELECT site_va,caller_va FROM call_edge WHERE callee_va=? ORDER BY site_va", (ENTRY,)
        ).fetchall()==[(0x6397f940,0x6397f8a8),(0x639805be,0x6398047a),(SITE,PARENT)]
    thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    def instructions(start, end):
        return [(i.mnemonic,i.op_str) for i in thumb.disasm(data[start-BASE:end-BASE],start)]
    assert instructions(0x63981284,0x63981294)==[
        ("ldrh","r0, [r5, #0xa]"), ("ldrh","r3, [r5, #8]"),
        ("ldrh","r1, [r5, #4]"), ("ldrh","r2, [r5, #6]"),
        ("str","r0, [sp]"), ("ldr","r0, [sp, #0x38]"), ("bl",f"#{ENTRY:#x}")]
    for site in (0x6397f940, 0x639805be, SITE):
        assert instructions(site,site+4)==[("bl",f"#{ENTRY:#x}")]
    assert instructions(TAIL,TAIL+4)==[("b.w",f"#{LEAF:#x}")]
    assert instructions(0x6397fef2,0x6397fef4)==[("ldr","r5, [pc, #0x4c]")]
    assert instructions(0x6397fefe,0x6397ff00)==[("add","r5, pc")]
    assert struct.unpack_from("<I",data,0x6397ff40-BASE)[0]+0x6397ff02==TABLE
    for ref in refs or ("14eada64","c11afe60"):
        # Use fixed-string grep independent of Git's regex configuration.
        p=subprocess.run(("git","grep","-inF","6397feec",ref,"--","docs"),
                         capture_output=True,text=True)
        assert p.returncode in (0,1),p.stderr
        for line in p.stdout.splitlines():
            assert "1956-avcam-yc-coefficient-surface" in line and "data=((" in line,line
        assert "YC coefficient request producers" in git("show",f"{ref}:docs/evidence/1959-avcam-yc-coefficient-request-producers.md")
    print(f"{ENTRY:#x}: S9R 88-byte prologue; authentic capture BL and interpolation tail")


if __name__=="__main__":
    main(*sys.argv[1:])
```

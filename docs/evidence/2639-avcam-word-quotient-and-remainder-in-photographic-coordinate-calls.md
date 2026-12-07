# E2639 — Unsigned word quotient and remainder in photographic arithmetic

The native wrapper at `0x635d9d84` returns the unsigned word quotient in r0 and remainder in r1. Its contract accepts any 32-bit unsigned numerator and a positive 32-bit unsigned divisor. The corrected index assigns it the key `0x635d9d88`, four bytes into the wrapper. The complete native wrapper is the half-open interval `[0x635d9d84,0x635d9d9e)`.

## Why the result holds over the word domain

The quotient helper handles divisor one, numerator below or equal to the divisor, and power-of-two divisors directly. Otherwise let `k = bit_length(n) - bit_length(d)`. Since `n > d ≥ 3`, k is between 0 and 30 and the aligned divisor `d << k` fits in a word. At the start of step j the residual is less than twice the current aligned divisor. The unsigned comparison supplies the next quotient bit through the carry flag and conditionally subtracts the divisor. The new residual lies in `[0, d << j)`, establishing the invariant for the next step. After step zero, the residual is below d and the quotient is the integer part of n/d. The wrapper recovers the remainder with a word multiply and subtraction. The quotient times the divisor is at most n, so that product is representable.

The verifier checks the instruction pattern in all 32 blocks of the quotient helper. The observed cases exercise all 31 reachable starting shifts and both comparison outcomes for each reachable bit. Each extraction and profile checks 2,871 direct inputs against integer `divmod`, 61 original coordinate call windows returning the remainder, and five complete [E2633](2633-avcam-q13-photographic-color-powers-and-packed-halfwords.md) color windows returning an independently predicted packed word. Those color windows make ten calls across two distinct operand pairs. The coordinate window starts with prepared arguments. The ordinary return contract excludes a zero divisor.

## Fixed-row accounting

The corrected index gives this key 688 bytes. Its fixed extent includes the separately callable signed divider at `0x635d9da0`. The unsigned wrapper's short preamble and the nested quotient entry at `0x635d9b28` lie inside the prior fixed span keyed at `0x635d9920`. [E1952](1952-avcam-metering-fallback-records.md) documents a nested prologue, and [E2202](2202-avcam-image-coordinate-remainder-and-downward-alignment.md) credits coordinate callers. The fixed inventory initializes candidates as UNMAPPED and the three audited trees (`3f861ca7`, `72a561c6`, `dc9b25c8`) have no explicit higher booking for this key. This record adds one UNMAPPED → SPEC_READY transition for the unsigned wrapper's result. The signed divider and nested quotient helper receive no additional credit.

## Reproduction

Save `color_lanes.py` from [E2633](2633-avcam-q13-photographic-color-powers-and-packed-halfwords.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in word_divrem; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `word_divrem.py` | `bc6cb03c15dfdec6de68fed95fcc1abee36cbf2f0acb723c9a5d6ca9dfcf0da7` |

## word_divrem.py

```python
"""Measure the stock 32-bit unsigned divmod wrapper on nonzero denominators."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import random
import sqlite3
from struct import pack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import color_lanes as color
from index_identity import IMAGE_SHA256, verify_index

ENTRY, KEY, QUOTIENT = 0x635d9d84, 0x635d9d88, 0x635d9b28
BLOCK = 0x635d9b60
COORD, COORD_BL = 0x63c66e0a, 0x63c66e10
COLOR_SITES = (0x63ac41f6,0x63ac4230)
MASK = (1 << 32)-1


def word_pairs():
    pairs = set()
    for bit in range(32):
        for d in (1, 2, 3, 5, 7, (1<<bit)-1, 1<<bit, (1<<bit)+1, MASK):
            if 0 < d <= MASK:
                for n in (0, 1, d-1, d, d+1, 1<<bit, MASK):
                    if 0 <= n <= MASK:
                        pairs.add((n,d))
        # Make each reachable variable shift the first step of a division by three.
        for n in ((3<<bit)-1, 3<<bit, (3<<bit)+1, 1<<(bit+1)):
            if n<=MASK:
                pairs.add((n,3))
    rng = random.Random(2639)
    for _ in range(2048):
        pairs.add((rng.getrandbits(32),rng.randrange(1,1<<32)))
    return sorted(pairs)


def check_blocks(image):
    cs = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for bit in range(32):
        start = BLOCK + 16*(31-bit)
        ops = list(cs.disasm(image[start-color.BASE:start-color.BASE+16],start))
        assert [i.address-start for i in ops] == [0,4,6,10,12]
        assert [i.mnemonic for i in ops] == ["cmp.w","nop","adc.w","it","subhs.w"]
        cmp_base, _, cmp_shift = ops[0].op_str.partition(", lsl #")
        sub_base, _, sub_shift = ops[4].op_str.partition(", lsl #")
        assert cmp_base=="r0, r1" and sub_base=="r0, r0, r1"
        assert int(cmp_shift or "0",0)==bit and int(sub_shift or "0",0)==bit
        assert ops[2].op_str=="r2, r2, r2" and ops[3].op_str=="hs"


def run(image, trace):
    machine = color.Machine(image,False)
    vm = machine.vm
    coordinate_page = COORD & -4096
    vm.mem_map(coordinate_page,4096,5)
    vm.mem_write(coordinate_page,image[coordinate_page-color.BASE:coordinate_page-color.BASE+4096])
    start_steps, decisions, wrapper_pcs = set(), set(), set()
    calls, entries, counts = [], [], Counter()
    digest = sha256()

    def words():
        return tuple(vm.reg_read(reg) for reg in color.REG[:2])

    def guard(cpu, pc, width, _):
        if ENTRY<=pc<0x635d9d9e:
            wrapper_pcs.add(pc)
        if pc==ENTRY:
            dividend, divisor=words()
            assert divisor
            entries.append((cpu.reg_read(color.a.UC_ARM_REG_LR)&~1, dividend, divisor))
        if entries and pc==entries[-1][0]:
            stop,n,d=entries.pop()
            assert words()==divmod(n,d)
            calls.append((stop,n,d,*words()))
        if pc == 0x635d9b58:
            start_steps.add(31-(cpu.reg_read(color.REG[3])-BLOCK)//16)
        if BLOCK <= pc < BLOCK+512 and (pc-BLOCK)%16==0:
            bit=31-(pc-BLOCK)//16
            num,den=words()
            assert den << bit <= MASK
            decisions.add((bit,num>=den<<bit))

    if trace:
        vm.hook_add(color.u.UC_HOOK_CODE,guard)
    def scalar(n,d,coordinate):
        machine.reset()
        calls.clear()
        if coordinate:
            for reg,val in zip(color.REG,(0,n,d)):
                vm.reg_write(reg,val)
            machine.finish(COORD,color.STOP)
            assert vm.reg_read(color.REG[0])==n%d
            if trace:
                assert calls==[(COORD_BL+4,n,d,*divmod(n,d))]
        else:
            for reg,val in zip(color.REG,(n,d)):
                vm.reg_write(reg,val)
            machine.finish(ENTRY,color.STOP)
            # Unicorn stops before invoking a code hook at the emulation end PC.
            if trace:
                assert entries.pop()==(color.STOP,n,d)
            assert words()==divmod(n,d)
        assert not entries
        counts["coordinate" if coordinate else "word"]+=1
        digest.update(pack("<4I",n,d,*divmod(n,d)))

    for n,d in word_pairs():
        scalar(n,d,False)
    for d in (1,3,7,16,31,255,256,257,4095,65535):
        for n in sorted({0,1, d-1,d,min(d+1,65535), (65535//d)*d,65535}):
            scalar(n,d,True)

    table = color.interval_table()
    light_operands=set()
    for x,y in ((0,0),(1,8191),(8192,16384),(1000,40000),(65535,32767)):
        calls.clear()
        result = machine.packed(x,y,4096)
        assert not entries
        assert result==color.reference(table,x)[1] | (color.reference(table,y)[1]<<16)
        if trace:
            assert [site for site,*_ in calls]==[s+4 for s in COLOR_SITES]
            light_operands.update((n,d) for _,n,d,_,_ in calls)
        counts["color"]+=1
        digest.update(pack("<3I",x,y,result))
    if trace:
        assert start_steps==set(range(31))
        assert decisions=={(k,flag) for k in range(31) for flag in (True,False)}
        assert wrapper_pcs=={ENTRY,ENTRY+2,KEY,0x635d9d8c,0x635d9d90,0x635d9d94,0x635d9d98,0x635d9d9c}
    return dict(counts,digest=digest.hexdigest()), sorted(light_operands)


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    image=Path(sys.argv[1]).read_bytes()
    assert color.u.__version__=="2.1.4"
    assert sha256(image).hexdigest()==IMAGE_SHA256 and len(image)==16674456
    index=Path(sys.argv[2]).resolve()
    logical=verify_index(index)
    with sqlite3.connect(index.as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select va,size from function where va between ? and ?",(ENTRY,0x635d9da0)).fetchall()==[(KEY,688)]
        for site in (*COLOR_SITES,COORD_BL):
            assert db.execute("select callee_va,kind from call_edge where site_va=?",(site,)).fetchall()==[(ENTRY,"bl")]
        assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=0x635d9d8c").fetchall()==[(KEY,QUOTIENT,"bl")]
    check_blocks(image)
    traced,operands=run(image,True)
    clean,_=run(image,False)
    assert traced==clean
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,unicorn=color.u.__version__,
                          profiles=traced,color_operands=operands),indent=2))
```

# E2522 — Sharpening predicate and rounded final gain

A late branch of the sharpening parent optionally rescales its gain before publishing the three output fields. The original predicate receives the full request words at +0x18 and +0x38. It is true when the first equals 3 or the second equals 8. The fixtures vary these words independently and include 0x00010003 and 0x00010008 to discriminate full-word comparisons.

The genuine parent entry runs the enabled fixed-pair path in [E2521](2521-avcam-yc-sharpening-parent-through-gain-and-byte-publication.md). The first adjustment has priority over the staged second predicate word, allowing the transform input to be computed independently. On the true edge the call at `0x6399f3d0` supplies the current gain, byte +0x359 from calibration bank `0x64422748`, divisor 128, ceiling 511 and a zero stack word for the floor. The callee multiplies in 32 bits and adds 64 in 32 bits, divides by 128, and caps the quotient at 511. The parent stores its return at `0x6399f3d4` before final publication. On the false edge the intermediate store is absent.

| Gain entering transform | Coefficient | Significance | Stored result |
| ---: | ---: | --- | ---: |
| 1 | 63 | Immediately below a half | 0 |
| 1 | 64 | Exactly a half | 1 |
| 256 | 255 | Below the cap | 510 |
| 511 | 128 | Exactly the cap | 511 |
| 257 | 255 | Rounded quotient 512 | 511 |
| 33,554,432 | 128 | Multiplication wraps to zero | 0 |
| 65,075,262 | 66 | Low product 0xfffffffc wraps on addition of 64 | 0 |

Each extract reproduced 7,560 full parent returns in each of two profiles, with 3,240 true and 4,320 false outcomes. The observer verifies the receiving registers and stack word, the transform return, ordered writes and all fifteen instructions in the late sequence. The hook-free controls check final memory, preserved source, calibration buffers and registers. Positive staged factor rows generate each boundary value through the original gain routine.

[E1861](1861-avcam-yc-apgain-quantized-gain.md) already credits the scale-and-clamp helper, and [E1873](1873-avcam-yc-rounding-and-yknee-recurrence.md) credits its rounded divider. This evidence extends the parent proof without an additional helper grade. Live sharpening settings and physical effects remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in gain_predicate; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `gain_predicate.py` | `735ac22d310f94cd879feba25a9a9c30fc8be55c1a90b3bfffd576ae8bde0630` |

## gain_predicate.py

```python
"""Verify the predicate-true sharpening gain path from stock CalcApgain entry."""
from hashlib import sha256
from itertools import product
from math import prod
from pathlib import Path
import json
import sqlite3
import struct
import sys

import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index


BASE, CAL, ALT, FLAG = 0x635c6000, 0x64422748, 0x64332340, 0x6449131d
SOURCE, OUT, STACK, STOP = 0x21000000, 0x21001000, 0x21003000, 0x21004000
OWNER, GAIN = 0x6399efc0, STACK - 0x88 + 0x5c
PREDICATE, TRANSFORM = 0x63d41abc, 0x63d41ad0
MASK = 0xffffffff
ARGUMENTS = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)
SAVED = tuple(getattr(a, f'UC_ARM_REG_R{i}') for i in range(4, 12))
SENTINELS = tuple(0x11330000 + i for i in range(8))

def run(raw, mode):
    owner_transfers = set()
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(raw)+4095)&~4095, 5)
    vm.mem_write(BASE, raw)
    vm.mem_map(SOURCE, 0x4000, 3)
    vm.mem_protect(SOURCE, 4096, 1)
    vm.mem_map(STOP, 4096, 5)
    for address in (CAL, ALT, FLAG):
        vm.mem_protect(address & ~4095, 4096, 1)

    trace, stores, receiving = [], [], []
    def observe_instruction(uc, pc, width, _):
        assert any(lo <= pc and pc + width <= hi for lo, hi in (
            (OWNER, 0x6399f40a),
            (0x63997948, 0x63997bcc),
            (PREDICATE, 0x63d41af0),
            (0x63d4195a, 0x63d4196c),
            (0x6399eb84, 0x6399efb2),
            (0x63d40d10, 0x63d40daa),
            (0x6394897a, 0x63948a2c),
            (0x635d9b28, 0x635da034),
        )), hex(pc)
        trace.append(pc)
        if pc == PREDICATE:
            receiving.append((pc, *(uc.reg_read(reg) for reg in ARGUMENTS[:2])))
        if pc == TRANSFORM:
            sp = uc.reg_read(a.UC_ARM_REG_SP)
            stack_argument = struct.unpack('<I', uc.mem_read(sp, 4))[0]
            receiving.append((pc, *(uc.reg_read(reg) for reg in ARGUMENTS), sp, stack_argument))
        if pc in (0x6399f3ba, 0x6399f3d4):
            receiving.append((pc, uc.reg_read(a.UC_ARM_REG_R0)))

    def observe_write(uc, access, addr, width, value, _):
        if OUT <= addr < OUT+4 or addr == GAIN:
            cpsr = uc.reg_read(a.UC_ARM_REG_CPSR)
            if cpsr & 0x0600FC00:
                uc.reg_write(a.UC_ARM_REG_CPSR, cpsr & ~0x0600FC00)
            stores.append((addr, width, value & ((1 << (8*width))-1)))
        else:
            assert STACK-768 <= addr <= STACK-width, hex(addr)

    if mode == 'observed':
        vm.hook_add(u.UC_HOOK_CODE, observe_instruction)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, observe_write)

    def put(buf, offset, fmt, *values):
        struct.pack_into('<'+fmt, buf, offset, *values)

    def row(knots, knot_offset, values, value_offset, n, ordinate):
        put(knots, knot_offset, 'H'*n, *range(2, 2+20*n, 20))
        put(values, value_offset, 'H'*n, *([ordinate]*n))

    def fixtures(tuple_of_factors, subtract, predicate, coefficient, q6, q7_gate, lanes, request_mode):
        bank, alt, source = bytearray(0x700), bytearray(0x100), bytearray(4096)
        for offset in (0x70, 0x72, 0x76, 0x94):
            put(source, offset, 'H', 13)
        for offset, value in ((0x18,predicate[0]), (0x38,predicate[1]), (0x34,1), (0x88,request_mode), (0x90,1)):
            put(source, offset, 'I', value)
        put(source, 0x99, 'B', q7_gate)
        row(alt, 0x50, bank, 0x16, 4, tuple_of_factors[0])
        row(bank, 0x4d8, bank, 0x4e4, 6, tuple_of_factors[1])
        row(bank, 0x5a, bank, 0x62, 4, tuple_of_factors[2])
        row(alt, 0x3a, bank, 0, 11, tuple_of_factors[3])
        put(bank, 0x574, '2H', 2, 22)
        put(bank, 0x434, 'H', subtract)
        put(bank, 0x359, 'B', coefficient)
        put(bank, 0x3f5, 'B', 96)
        put(bank, 0x24, '2B', *reversed(lanes))
        return ((CAL, bytes(bank)), (ALT, bytes(alt)), (SOURCE, bytes(source)), (FLAG, bytes((1,q6))))

    def expected(tuple_of_factors, subtract, predicate, coefficient, q6, q7_gate, lanes):
        first = ((prod(tuple_of_factors)+(1<<20)) >> 21) & MASK
        adjusted = max(0, first-subtract)
        scaled = ((adjusted*q6)&MASK) // 64
        gain = scaled if q7_gate else ((scaled*96)&MASK) // 128
        result = int(predicate[0] == 3 or predicate[1] == 8)
        mathematical_product = gain*coefficient
        rounded = (((mathematical_product&MASK)+64)&MASK) // 128
        transformed = min(511, rounded)
        final = transformed if result else gain
        out = struct.pack('<HBB', min(final, 511), *[min(15,lane) for lane in lanes])
        words = [(GAIN,4,0), (OUT+3,1,lanes[1]), (OUT+2,1,lanes[0]),
                 (GAIN,4,first), (GAIN,4,adjusted), (GAIN,4,scaled)]
        if not q7_gate:
            words.append((GAIN,4,gain))
        args = [(PREDICATE,*predicate), (0x6399f3ba,result)]
        if result:
            words.append((GAIN,4,transformed))
            args += [(TRANSFORM,gain,coefficient,128,511,STACK-0x88,0), (0x6399f3d4,transformed)]
        words.append((OUT,2,min(final,511)))
        words += [(OUT+2+i,1,15) for i,lane in enumerate(lanes) if lane>15]
        return out, words, args, gain, rounded, transformed, result, mathematical_product

    gains = (0,1,63,64,65,255,256,257,510,511,512,513,1023,1024,1025)
    profiles = [((gain+1,128,128,128),1) for gain in gains]
    profiles += [((4096,4096,4096,1024), subtract) for subtract in (0,1)]
    profiles.append(((993,65534,1024,2048),0))
    conditions = ((3,0),(0,8),(3,8),(2,7),(4,9),(0xffffffff,0x00010008),(0x00010003,0xffffffff))
    coverage = set()
    witnesses = {}
    digest = sha256()
    longest = count = true_cases = false_cases = 0
    for profile, predicate, coefficient, q6, q7_gate in product(
            profiles, conditions, (0,1,32,63,64,66,127,128,129,255), (32,64,96), (0,1)):
        factors, subtract = profile
        lanes = ((14,15),(15,16),(16,14),(255,16))[count%4]
        request_mode = (3,4,6)[count%3]
        payloads = fixtures(factors,subtract,predicate,coefficient,q6,q7_gate,lanes,request_mode)
        out, words, args, gain, rounded, transformed, predicate_result, wide = expected(
            factors,subtract,predicate,coefficient,q6,q7_gate,lanes)
        case = (factors,subtract,predicate,coefficient,q6,q7_gate,lanes,request_mode)
        for addr,payload in payloads:
            vm.mem_write(addr,payload)
        vm.mem_write(OUT,b'\xa7'*4096)
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        for reg,value in zip(SAVED,SENTINELS):
            vm.reg_write(reg,value)
        for reg,value in zip(ARGUMENTS[:2],(OUT,SOURCE)):
            vm.reg_write(reg,value)
        vm.reg_write(a.UC_ARM_REG_SP,STACK)
        vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
        trace.clear()
        stores.clear()
        receiving.clear()
        vm.emu_start(OWNER|1, STOP, count=2300)
        assert vm.reg_read(a.UC_ARM_REG_PC)==STOP and vm.reg_read(a.UC_ARM_REG_SP)==STACK, case
        assert tuple(vm.reg_read(reg) for reg in SAVED)==SENTINELS, case
        assert vm.mem_read(OUT,4096)==out+b'\xa7'*4092, (case,out.hex(),vm.mem_read(OUT,4).hex())
        assert vm.mem_read(GAIN,4)==struct.pack('<I',transformed if predicate_result else gain), case
        for addr,payload in payloads:
            assert vm.mem_read(addr,len(payload))==payload, case
        if mode=='observed':
            assert receiving==args, (case,receiving,args)
            assert stores==words, (case,stores,words)
            assert all(pc in trace for pc in (OWNER,0x6399f352,0x6399efae,0x6399f356,0x6399f3ba,0x6399f3e2,0x6399f406)), case
            assert (0x6399f3d4 in trace)==bool(predicate_result), case
            coverage.update(trace)
            owner_transfers.update((x,y) for x,y in zip(trace,trace[1:])
                                       if 0x6399efc0 <= x < 0x6399f40a)
        if predicate_result:
            true_cases+=1
            for key,condition in (
                    ('below_half',wide==63), ('half',wide==64), ('above_half',wide==65),
                    ('below_cap',rounded==510), ('at_cap',rounded==511), ('above_cap',rounded==512),
                    ('multiply_wrap_to_zero',wide==1<<32),
                    ('round_bias_wrap_to_zero',MASK-63<=wide<=MASK and rounded==0),
                    ('identity',coefficient==128 and 0<gain<511),
                    ('attenuation',0<transformed<gain<511), ('amplification',gain<transformed<511)):
                if condition:
                    witnesses.setdefault(key,dict(case=case,gain=gain,wide_product=wide,rounded=rounded,result=transformed))
        else:
            false_cases+=1
        longest=max(longest,len(trace))
        digest.update(repr((case,args,words,out.hex())).encode())
        count+=1

    assert len(witnesses)==11, sorted(witnesses)
    if mode=='observed':
        assert all(pc in coverage for pc in (0x63d41aca,0x63d41ace,0x63d41aea,0x63d41aee))
    return dict(owner_transfers=sorted(owner_transfers),returns=count,true_cases=true_cases,false_cases=false_cases,longest_observed=longest,
                late_coverage=sorted(hex(pc) for pc in coverage if 0x6399f3b2<=pc<0x6399f3d8),
                digest=digest.hexdigest(),witnesses=witnesses)

if __name__ == "__main__":
    image,index = sys.argv[1:]

    if not __debug__:
        raise RuntimeError('Assertions are required')
    assert __debug__ and u.__version__ == '2.1.4'
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    identity = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select size,region,origins from function where va=?', (OWNER,)).fetchall() == [(1128, 'code', 'prologue')]
        for caller, site, target in (
            (OWNER, 0x6399f352, 0x6399ec98),
            (OWNER, 0x6399f3b6, PREDICATE),
            (OWNER, 0x6399f3d0, TRANSFORM),
            (TRANSFORM, 0x63d41ad8, 0x63d4195a),
            (0x63d4195a, 0x63d41962, 0x635d9b28),
        ):
            assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?', (site,)).fetchall() == [(caller, target, 'bl')]
    for slot, address in ((0x645aa864, ALT), (0x645a3298, CAL)):
        assert struct.unpack_from('<I', raw, slot-BASE) == (address,)

    profiles = {mode:run(raw,mode) for mode in ('observed','control')}
    assert profiles['observed']['digest']==profiles['control']['digest']
    print(json.dumps(dict(index=identity,**profiles),indent=2,sort_keys=True))
```

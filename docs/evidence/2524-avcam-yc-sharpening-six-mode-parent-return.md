# E2524 — Sharpening gain and byte outputs for all six ordinary modes

The stock sharpening parent selects a three-factor calculation when mode is 1 or 2, request word +0x2c is zero, the enable byte equals 1, and request byte +0x79 equals 1. Its original BL at `0x6399f046` passes the profile subrecord to the gain routine previously verified in [E1865](1865-avcam-yc-apgain-composition.md). The three keys are 0, 4096 and 0. The return path joins the enabled adjustment and Q6 scaling code at `0x6399f054`. Changing +0x79 to 2 selects the four-factor routine. Changing the enable byte to 0 or 2 selects the separate profile-byte route.

The two mode-1/2 predicate-true branches use a tuning byte at +0x101. With +0x2c zero, the parent calls the rounded gain transform at `0x6399f0c8`, then applies the signed user adjustment when the word at +0 is exactly 1 and the signed byte at +0x81 is in −7 through 7. A zero command selects a switch entry that makes no additional gain store. With +0x2c nonzero, the parent loads the same tuning byte through a previously resolved base and reaches the transform at `0x6399f3d0`. That call passes gain, coefficient, divisor 128, cap 511 and floor zero. It proceeds to final publication. The mode 3/4/6 route uses a different bank and offset, as measured in [E2522](2522-avcam-yc-sharpening-predicate-and-rounded-final-gain.md).

Each extraction reproduced 10,080 mode-1 and 10,080 mode-2 native returns with observation hooks and again without them. The observer checked the expected selector, call site, transform register arguments, caller stack word, and ordered gain and byte stores. The hook-free runs verified the output page, local gain after return, unchanged staged inputs, SP, and callee-saved registers. The verifier uses the E0657 workaround for observed Thumb stores. Initial trials identified an observer-dependent byte discrepancy and corrected a tuning-base assumption on the second predicate path.

## Complete ordinary-mode grade

The fixed S9R row begins at `0x6399efc0` and spans 1,128 bytes. The parent returns at the POP at `0x6399f406`. Before the literal pool its 1,098-byte body contains a 15-entry halfword branch table and 392 instruction starts. Across four independently modeled sets of parent returns, 388 instructions executed. The four others form the invalid-mode report at `0x6399f3d8` through `0x6399f3de`. The two branches to that block require a mode greater than 6 or a mode with none of the six accepted bits set. Thus neither is reachable for an integer mode from 1 through 6. The paired traces account for the other 46 of 48 explicit conditional-branch outcomes, all 15 native destinations of the signed user switch, and both outcomes of the predicated gain store.

| Parent evidence on each independent extract | Observed returns | Hook-free returns |
| --- | ---: | ---: |
| [E2521](2521-avcam-yc-sharpening-parent-through-gain-and-byte-publication.md), fixed and selected gain pairs including both photographic BLs | 7,200 | 7,200 |
| [E2522](2522-avcam-yc-sharpening-predicate-and-rounded-final-gain.md), predicate and rounding boundaries | 7,560 | 7,560 |
| [E2523](2523-avcam-yc-sharpening-profile-and-inline-calibration-modes.md), profile and inline paths including the mode-five wide accumulator | 19,603 | 19,603 |
| E2524, enabled three-factor branch and mode-1/2 alternate continuations | 20,160 | 20,160 |
| **Total per extraction** | **54,523** | **54,523** |

The earlier manual booking in [E2446](2446-avcam-yc-sharpening-gain-dispatch-and-output-clamps.md) identifies this parent as **DECOMPILED** on the topic. The newer [E2518](2518-avcam-yc-aperture-gain-calibration-and-adjusted-word.md) credits the distinct 808-byte child. The combined evidence upgrades the 1,128-byte parent **once to SPEC_READY** for the local numerical output of valid modes 1–6, disjoint records, valid profile indices and the staged calibration contracts. The full caller outside the verified BL, the physical calibration values and the actual image effect remain open.

Before running the commands below, reproduce E2521, E2522 and E2523 in the same `PACKET` directory. The instruction census checks the matching receipt pairs from all four records. Run the gain verifier here before the census so its two receipts are present.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in gain_user_modes owner_census; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `gain_user_modes.py` | `2391c0406680b777611a3703b498c7584d96d74df829b5b7a2f8d2d3b32fbf72` |
| `owner_census.py` | `c7c2bbfa4fd6d1d1ff35db02f6ef1aa557d9d462b8ce6dad82913604ebe034e8` |

## gain_user_modes.py

```python
"""Replay the original CalcApgain parent with staged photographic inputs."""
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

def run(raw, mode):
    BASE, CAL, TUNE = 0x635c6000, 0x64422748, 0x644248a8
    SRC, OUT, STACK = 0x21000000, 0x21001000, 0x21003000
    START, STOP = 0x6399efc0, 0x21004000
    FLAG = 0x6449131d
    GAIN = STACK - 0x88 + 0x5c
    vm_version = u.__version__
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    CODE = (
        (START, 0x6399f40a), (0x639978d4, 0x63997940), (0x63997948, 0x639979d8),
        (0x639979e0, 0x63997bcc), (0x63997c28, 0x63997cb4), (0x639982dc, 0x63998366),
        (0x6399e91c, 0x6399ead8), (0x6399eae4, 0x6399eb78), (0x63d4195a,0x63d4196c),
        (0x63d41ad0,0x63d41af0), (0x635d9b28,0x635d9da0), (0x63d40d10, 0x63d40daa), (0x63d419f2, 0x63d41a00),
        (0x63d41abc, 0x63d41ad0), (0x639488e8, 0x63948980), (0x63948988, 0x63948a24),
        (0x635d9da0, 0x635da034),
    )
    LITERALS = (0x63f2cc73, 0x645a3298, 0x645a9af4, 0x645a771c)
    pages = {pc & ~4095 for lo, hi in CODE for pc in range(lo, hi)}
    for page in pages | {va & ~4095 for va in LITERALS + (CAL, TUNE, TUNE+0x12ff, FLAG)}:
        perms = u.UC_PROT_READ | (u.UC_PROT_EXEC if page in pages else 0)
        vm.mem_map(page, 4096, perms)
        vm.mem_write(page, raw[page-BASE:page-BASE+4096])
    vm.mem_map(SRC, 0x4000, 3)
    vm.mem_protect(SRC, 4096, 1)
    vm.mem_map(STOP, 4096, 5)
    for slot, addr in ((0x645a9af4, TUNE), (0x645a3298, CAL)):
        assert struct.unpack_from('<I', raw, slot-BASE)==(addr,)

    trace, stores, operands, calls = [], [], [], []
    ARG_REGS = tuple(getattr(a,f'UC_ARM_REG_R{i}') for i in range(4))
    pending = None
    def code(uc, pc, width, _):
        assert any(lo <= pc and pc+width <= hi for lo, hi in CODE), hex(pc)
        assert not (0x6399f3bc <= pc < 0x6399f3c8 or 0x6399f3d8 <= pc < 0x6399f3e2), hex(pc)
        if pc == 0x6399f1d8:
            assert uc.reg_read(a.UC_ARM_REG_R5) == TUNE
        if pc == 0x6399f0bc:
            assert uc.reg_read(a.UC_ARM_REG_R3) == TUNE
        if pc in (0x63d41abc, 0x63d41ad0):
            regs = tuple(map(uc.reg_read, ARG_REGS))
            lr = uc.reg_read(a.UC_ARM_REG_LR) & ~1
            floor = struct.unpack('<I',uc.mem_read(uc.reg_read(a.UC_ARM_REG_SP),4))[0] if pc == 0x63d41ad0 else None
            calls.append((lr, regs if floor is not None else regs[:2], floor))
        nonlocal pending
        if pending is not None and pc == pending[0]:
            operands.append((pending[1], uc.reg_read(a.UC_ARM_REG_R0)))
            pending = None
        if pc in (0x63948988, 0x639488e8):
            pending = (uc.reg_read(a.UC_ARM_REG_LR)&~1, uc.reg_read(a.UC_ARM_REG_R1))
        trace.append(pc)

    def write(uc, access, addr, width, value, _):
        if OUT <= addr < OUT+4 or addr == GAIN:
            cpsr = uc.reg_read(a.UC_ARM_REG_CPSR)
            if cpsr & 0x0600FC00:
                uc.reg_write(a.UC_ARM_REG_CPSR, cpsr & ~0x0600FC00)
            stores.append((addr,width,value & ((1 << (8*width))-1)))
        else:
            assert STACK-768 <= addr <= STACK-width, hex(addr)

    if mode == 'observed':
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)

    def interpolate(q, keys, values):
        pairs = sorted(zip(keys, values))
        if q <= pairs[0][0]:
            return pairs[0][1]
        if q >= pairs[-1][0]:
            return pairs[-1][1]
        for (x,y),(xx,yy) in zip(pairs,pairs[1:]):
            if q <= xx:
                delta, span = yy-y, xx-x
                numerator = (q-x)*delta + (span//2)*(int(delta>0)-int(delta<0))
                signed = ((numerator+2**31)%2**32)-2**31
                return (y+(abs(signed)//span)*(-1 if signed<0 else 1))&0xffff
        raise AssertionError(q)

    def put(buf, offset, fmt, *values):
        struct.pack_into('<'+fmt, buf, offset, *values)


    def rounded_product(factors):
        return (((prod(factors) + 2**20) & (2**64-1)) >> 21) & 0xffffffff


    def scale(value, coefficient, bits):
        return ((value * coefficient) & 0xffffffff) >> bits


    def fixture(case):
        request_mode, subtype, table_a, table_b, query, variant, lane_cmd, gain_cmd = case
        special, enable, profile, extra, adjustment, user_enable, user_bias, predicate = subtype
        cal, tune, source = bytearray(0x300), bytearray(0x1300), bytearray(0x100)
        factors, expected_operands = [], []
        put(source, 0x2c, 'I', special)
        put(source, 0x14, 'I', variant)
        put(source, 0x18, 'I', predicate[0])
        put(source, 0x38, 'I', predicate[1])
        put(source, 0x79, 'B', profile)
        put(source, 0x34, 'I', adjustment)
        put(source, 0x5e, 'B', extra)
        put(source, 0x78, 'B', 0x20 if extra else 0)
        put(source, 0x7a, 'B', gain_cmd)
        put(source, 0x7b, 'B', table_a)
        put(source, 0x80, 'b', lane_cmd)
        put(source, 0, 'I', user_enable)
        put(source, 0x81, 'b', user_bias)
        put(source, 0x88, 'I', request_mode)
        put(source, 0xa4, 'BB', table_a, table_b)

        def row(ko, vo, n, q, seed, byte_values=False):
            keys = [3+19*i for i in range(n)]
            values = [seed + (i*37+vo)%83 for i in range(n)]
            if variant % 2:
                keys.reverse()
                values = [v*4 for v in values] if not byte_values else values[::-1]
            put(tune, ko, 'H'*n, *keys)
            put(tune, vo, ('B' if byte_values else 'H')*n, *values)
            value = interpolate(q, keys, values)
            expected_operands.append((TUNE+vo, value))
            return value

        for offset, delta in ((0x94, 0), (0x70, 5), (0x76, 11), (0x72, 17)):
            put(source, offset, 'H', query+delta)
        # The stock +0xa4 mapping sends 0→0, 1→1, 2→1, 3→0.
        key_row = (0, 1, 1, 0)[table_a]
        three = not special and enable == 1 and profile == 1
        if three:
            factors.append(row(0x11f0+8*key_row, 0x1200+8*table_a, 4, 0, 112))
            factors.append(row(0x10, 0x18, 4, 4096, 147))
            factors.append(row(0x20, 0x268, 4, 0, 92))
            gain = ((prod(factors) + 8192) & 0xffffffff) >> 14
        else:
            factors.append(row(0x11f0+8*key_row, 0x1200+8*table_a, 4, query, 112))
            factors.append(row(0x10, 0x18, 4, query+5, 147))
            factors.append(row(0x550+8*table_b, 0x690+8*table_b, 4, query+11, 92))
            factors.append(row(0x5d0+12*table_b, 0x710+12*table_b, 6, query+17, 107))
            gain = rounded_product(factors)
        gain_values = [gain]
        put(tune, 0x34e, 'B', 96)
        if variant and not special and not three:
            gain = scale(gain, 96, 7)
            gain_values.append(gain)

        lanes = (9, 18) if variant == 0 else (250, 4)
        put(tune, 0x780+table_a, 'B', lanes[0])
        put(tune, 0x770+table_a, 'B', lanes[1])
        flag = bytearray(range(64, 80)) + bytes(32)
        flag[0] = enable
        if enable == 1 and not special:
            lanes = (table_a, 3-table_a)
            offset_a, offset_b = ((0x27,0x22),(0x28,0x23),(0x29,0x24),(0x27,0x22))[table_a]
            put(flag, offset_a, 'B', lanes[0]*64)
            put(flag, offset_b, 'B', lanes[1]*64)

        lane_stores = [(OUT+2,1,lanes[0]), (OUT+3,1,lanes[1])]
        stores = [(GAIN,4,0)]
        stores.extend(lane_stores)
        stores.extend((GAIN,4,v) for v in gain_values)
        if extra:
            coefficient = row(0, 0x974, 4, query, 55, byte_values=True)
            gain = scale(gain, coefficient, 6)
            stores.append((GAIN,4,gain))
        if enable == 1 and not special:
            index = gain_cmd+1 if gain_cmd <= 7 else 0x108-gain_cmd
            gain = scale(gain, flag[index], 6)
            stores.append((GAIN,4,gain))
        adjust_lanes = not special
        if lane_cmd and adjust_lanes:
            offset = 0x1b5 if lane_cmd < 0 else 0x1ad
            at = offset + 2*abs(lane_cmd)
            delta_a, delta_b = 13,7
            put(tune, at-1, 'BB', delta_b, delta_a)
            if lane_cmd < 0:
                lanes = (max(0,lanes[0]-delta_a), max(0,lanes[1]-delta_b))
            else:
                lanes = ((lanes[0]+delta_a)%256, (lanes[1]+delta_b)%256)
            stores.extend(((OUT+2,1,lanes[0]), (OUT+3,1,lanes[1])))

        if not special and adjustment in (1,4,5) and (adjustment != 1 or user_enable == 0):
            limit = {1:73,4:241,5:999}[adjustment]
            put(tune, 0x1a4+2*(adjustment-1 if adjustment==1 else adjustment-3), 'H', limit)
            gain = max(0,gain-limit)
            stores.append((GAIN,4,gain))

        expected_calls = [(0x6399f1d2 if special else 0x6399f0b2, predicate, None)]
        predicate_true = 3 == predicate[0] or 8 == predicate[1]
        if predicate_true:
            coefficient = (63, 227)[variant]
            put(tune, 0x101, 'B', coefficient)
            expected_calls.append((0x6399f3d4 if special else 0x6399f0cc, (gain, coefficient, 128, 511), 0))
            gain = min(511, ((gain * coefficient + 64) & 0xffffffff) // 128)
            stores.append((GAIN,4,gain))
        if not special and user_enable == 1 and -7 <= user_bias <= 7 and user_bias:
            if user_bias < 0:
                offset = 0x27c-2*user_bias
            else:
                offset = 0x26e+2*user_bias
            delta = 129+abs(user_bias)*7
            put(tune,offset,'H',delta)
            gain = max(0,gain-delta) if user_bias < 0 else (gain+delta)&0xffffffff
            stores.append((GAIN,4,gain))

        stores.append((OUT,2,min(gain,511)))
        stores.extend((OUT+i,1,15) for i,v in zip((2,3),lanes) if v>15)
        result = struct.pack('<HBB',min(gain,511),*(min(v,15) for v in lanes))
        payloads = ((CAL,cal),(TUNE,tune),(SRC,source),(OUT,b'\xa7'*4096),(FLAG,flag))
        return payloads, expected_operands, stores, result, (gain>511, lanes[0]>15, lanes[1]>15), expected_calls


    digest = sha256()
    coverage, output_coverage, per_mode, owner_transfers = set(), set(), {}, set()
    longest = 0
    branch_sites = (0x6399f046, 0x6399f050, 0x6399f088, 0x6399f0c8, 0x6399f0e4,
                    0x6399f1be, 0x6399f1ce, 0x6399f3d0, 0x6399f310)
    hit_counts = dict.fromkeys(map(hex, branch_sites), 0)
    for request_mode in (1,2):
        subtypes = [
            (special, enable, profile, extra, adjustment, user_enable, user_bias, predicate)
            for special, enable, profile in ((0,1,1),(0,1,2),(0,2,1),(0,0,1),(1,1,1),(2,0,1))
            for predicate in ((0,0),(3,0),(0,8),(3,8),(0x10003,0x10008))
            for user_enable,user_bias in ((0,3),(2,0),(1,0),(1,-8),(1,8),(1,-7),(1,7))
            for extra,adjustment in ((0,0),(1,4))
        ]
        count = 0
        for subtype, table_a, table_b, q, variant, lane_cmd in product(
                subtypes, (0,1,2,3), (0,), (24,), range(2), (-4,0,4)):
            gain_cmd = (0,1,7,249,255)[(1,24,49,89,145).index(q)]
            case = (request_mode, subtype, table_a, table_b, q, variant, lane_cmd, gain_cmd)
            payloads, expected_operands, expected_stores, result, clamp, expected_calls = fixture(case)
            for address, payload in payloads:
                vm.mem_write(address,bytes(payload))
            vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
            saved = [0x11330000+i for i in range(8)]
            for i,value in enumerate(saved,4):
                vm.reg_write(getattr(a,f'UC_ARM_REG_R{i}'),value)
            vm.reg_write(a.UC_ARM_REG_R0,OUT)
            vm.reg_write(a.UC_ARM_REG_R1,SRC)
            vm.reg_write(a.UC_ARM_REG_SP,STACK)
            vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
            trace.clear()
            stores.clear()
            operands.clear()
            calls.clear()
            pending = None
            vm.emu_start(START|1, STOP, count=2300)
            assert vm.reg_read(a.UC_ARM_REG_PC)==STOP and vm.reg_read(a.UC_ARM_REG_SP)==STACK, case
            assert [vm.reg_read(getattr(a,f'UC_ARM_REG_R{i}')) for i in range(4,12)]==saved
            assert vm.mem_read(GAIN,4)==struct.pack('<I', [value for addr,_,value in expected_stores if addr==GAIN][-1]), case
            assert vm.mem_read(OUT,4096)==result+b'\xa7'*(4096-4), (case,result.hex(),vm.mem_read(OUT,4).hex())
            for address,payload in payloads:
                if address != OUT:
                    assert vm.mem_read(address,len(payload))==payload
            if mode=='observed':
                assert pending is None, case
                assert operands==expected_operands, (case, operands, expected_operands)
                assert stores==expected_stores,(case,expected_stores,stores)
                assert all(pc in trace for pc in (START,0x6399f3e2,0x6399f406)), case
                assert calls == expected_calls, (case,calls,expected_calls)
                special, enable, profile, extra, adjustment, user_enable, bias, predicate = subtype
                three = not special and enable == 1 and profile == 1
                predicate_true = predicate[0] == 3 or predicate[1] == 8
                signed_dispatch = not special and user_enable == 1 and -7 <= bias <= 7
                expected_hits = (three, not special and enable == 1 and not three,
                                 not special and enable != 1, not special and predicate_true,
                                 signed_dispatch, bool(special), bool(special),
                                 bool(special and predicate_true), signed_dispatch and bool(bias))
                assert tuple(pc in trace for pc in branch_sites) == expected_hits, case
                for site in branch_sites:
                    hit_counts[hex(site)] += site in trace
                coverage.update(trace)
                owner_transfers.update((pc, next_pc) for pc, next_pc in zip(trace,trace[1:])
                                       if START <= pc < 0x6399f40a)
            longest=max(longest,len(trace))
            output_coverage.add(clamp)
            digest.update(repr((case,expected_operands,expected_stores,expected_calls,result.hex())).encode())
            count+=1
        per_mode[request_mode] = count
    return dict(returns=per_mode,longest_observed=longest,digest=digest.hexdigest(),
                output_coverage=sorted(output_coverage),unique_instructions=len(coverage),
                site_hits=hit_counts,owner_transfers=sorted(owner_transfers))

if __name__ == "__main__":
    image,index = sys.argv[1:]

    assert __debug__
    assert __debug__ and u.__version__ == '2.1.4'
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    identity = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        for site, callee in ((0x6399f046,0x6399eae4),(0x6399f0ae,0x63d41abc),(0x6399f1ce,0x63d41abc),
                             (0x6399f0c8,0x63d41ad0),(0x6399f3d0,0x63d41ad0),(0x6399f034,0x639978d4),(0x6399f050,0x6399e91c),
                             (0x6399f088,0x6399e91c),(0x6399f1be,0x6399e91c),
                             (0x6399f214,0x63948988),(0x6399f22e,0x63948988),
                             (0x6399f258,0x63948988),(0x6399f284,0x63948988),
                             (0x6399f2ee,0x63997c28),(0x6399f2fe,0x639979e0)):
            rows = db.execute('select caller_va,callee_va,kind from call_edge where site_va=?', (site,))
            assert rows.fetchall() == [(0x6399efc0, callee, 'bl')]
        assert db.execute('select size,region,origins from function where va=0x6399efc0').fetchall()==[(1128,'code','prologue')]
        assert db.execute('select 1 from string_ref where function_va=0x6399efc0 and string_va=0x63f2a3b1').fetchall()==[(1,)]

    profiles = {mode:run(raw,mode) for mode in ('observed','control')}
    assert profiles['observed']['digest']==profiles['control']['digest']
    print(json.dumps(dict(index=identity,**profiles),indent=2,sort_keys=True))
```

## owner_census.py

```python
"""Recompute exact instruction and branch coverage from the portable numerical reports."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from index_identity import IMAGE_SHA256, verify_index

def census(image, packets):
    begin,end = 0x6399efc0,0x6399f40a
    raw = Path(image).read_bytes()
    base = 0x635c6000
    assert len(raw) == 16674456 and sha256(raw).hexdigest()==IMAGE_SHA256
    decode = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    instructions = []
    # Exclude fifteen halfwords of switch data. The normal route returns before final literals.
    for lo,hi in ((begin,0x6399f0e8),(0x6399f106,end)):
        instructions.extend(decode.disasm(raw[lo-base:hi-base],lo))
    transfers = set()
    for path in packets:
        receipt = json.loads(path.read_text())
        assert receipt['observed']['digest']==receipt['control']['digest']
        transfers.update(tuple(pair) for pair in receipt['observed']['owner_transfers'])
    reached = {pc for pc,_ in transfers}
    # Each parent epilogue is also followed by a stop. The stock POP is observed when present
    # as a successor even if the simulator ends before calling a hook at the return site.
    reached.update(next_pc for _,next_pc in transfers if begin <= next_pc < end)
    assert reached <= {op.address for op in instructions}
    missing_edges = []
    branches = 0
    for op in instructions:
        name = op.mnemonic.removesuffix('.w')
        if name in ('beq','bne','bhi','bls','bhs','blo','cbz','cbnz'):
            branches += 1
            targets = (int(op.op_str.split('#')[-1],0),op.address+op.size)
            missing_edges.extend([hex(op.address),hex(t)] for t in targets if (op.address,t) not in transfers)
    return dict(local=len(instructions),visited=len(reached),conditional_branches=branches,
                missing=[hex(op.address) for op in instructions if op.address not in reached],
                missing_edges=missing_edges,switch_targets=sorted(hex(t) for pc,t in transfers if pc==0x6399f0e4))

if __name__ == '__main__':
    image, index = sys.argv[1:]
    assert __debug__
    identity = verify_index(index)
    folder=Path(__file__).parent
    filenames = ['gain_parent','gain_predicate','gain_modes','gain_user_modes']
    files=[folder/(name+'-a.json') for name in filenames]
    for name,file in zip(filenames,files):
        assert file.read_bytes() == (folder/(name+'-b.json')).read_bytes()
        assert json.loads(file.read_text())['index']==identity
    report=census(image,files)
    assert (report['local'],report['visited'],report['conditional_branches']) == (392,388,24)
    assert report['missing'] == [hex(v) for v in (0x6399f3d8,0x6399f3da,0x6399f3dc,0x6399f3de)]
    assert report['missing_edges'] == [[hex(v),hex(0x6399f3d8)] for v in (0x6399effa,0x6399f016)]
    raw = Path(image).read_bytes()
    table_base = 0x6399f0e8
    offset = table_base-0x635c6000
    import struct
    stock_targets = {hex(table_base+2*v) for v in struct.unpack_from('<15H',raw,offset)}
    assert len(stock_targets) == 15 and stock_targets==set(report['switch_targets'])
    print(json.dumps(dict(index=identity,**report),indent=2))
```

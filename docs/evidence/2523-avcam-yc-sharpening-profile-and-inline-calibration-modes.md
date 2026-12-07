# E2523 — Sharpening profile and inline calibration modes

Modes 1, 2 and 5 of `CalcApgain` compute an aperture gain from four calibrated factors. The parent runs from `0x6399efc0` to its original epilogue with staged positive calibration rows and disjoint output and request records. All three use the factor keys at request +0x94, +0x70, +0x76 and +0x72. The respective ordinate banks used in these fixtures are +0x1200+8A, +0x18, +0x690+8B and +0x710+12B from tuning base `0x644248a8`. A is a profile byte at +0xa4 and B at +0xa5. A packaged four-entry prefix remaps the first knot axis. The first three factors have four entries and the fourth has six. The product is rounded by adding 2²⁰ and shifting right 21 before narrowing to the result word.

Modes 1 and 2 share their arithmetic. With word +0x2c zero, a clear enable byte selects the profile pair at +0x780+A and +0x770+A. In the enabled cases verified here, a clear request byte +0x79 selects the four-factor child, a pair of bytes from the bank selector, and an additional Q6 gain stage. A nonzero word +0x2c selects separate call sites. The verifier exercises the signed user-gain switch with all seven negative and all seven positive commands. A negative command subtracts the indexed halfword with a floor at zero, and a positive command adds its halfword modulo 2³². The final cap is independent of the two published byte caps.

Mode 5 executes the four factor lookups within the parent. The optional Q7 step uses tuning byte +0x34e when request +0x14 is nonzero and +0x2c is zero. In its special adjustment path, +0x2c must equal 1, byte +0x5e must be nonzero and the word at +0x10 must differ from 4. In all other cases it takes the signed byte-adjustment route. The durable corpus distinguishes +0x2c values 1 and 0x10001 and +0x10 values 4 and 0x10004. It checks which call executed, the resulting bytes and gain, and the final Q4 scale using calibration byte +0x2f.

Each stock extraction passed **19,603 cases per profile**. Modes 1 and 2 each contribute 8,400 returns, and mode 5 contributes 2,803. Three directed mode-five cases check the intermediate gain store. Flat factors (32,768, 32,768, 32,768, 256) produce 2⁵³ before rounding, which becomes 2³² after the shift and stores zero. Two other cases distinguish the low-word rounding carry, the Q4 multiplication wrap and Q7 scaling enabled or disabled. Both predicate inputs at +0x18 and +0x38 are zero throughout this record. The two profiles check the independent output oracle, input preservation, the entire final output page, native return, restored SP and registers. The observed run additionally checks the full ordered gain and lane stores and the interpolation calls' ordinate pointers and results. An initial run corrected the fixture's calibration-bank address using the original pointer slot.

The 1,128-byte parent has the existing E2446 grade. This record supplies a numerical result for three additional ordinary modes. The enabled three-factor branch in modes 1 and 2 and their true-predicate continuations are outside these fixtures. No component is booked twice. [E2521](2521-avcam-yc-sharpening-parent-through-gain-and-byte-publication.md) covers the outputs of the other three modes.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in gain_modes; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `gain_modes.py` | `7e68f4695417791725d38b7f74dd8dba80464fa4f7fed6319e337c5d4622fd98` |

## gain_modes.py

```python
"""Replay the original CalcApgain parent with staged photographic inputs."""
from hashlib import sha256
from itertools import chain, product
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
    owner_transfers = set()
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    CODE = (
        (START, 0x6399f40a), (0x639978d4, 0x63997940), (0x63997948, 0x639979d8),
        (0x639979e0, 0x63997bcc), (0x63997c28, 0x63997cb4), (0x639982dc, 0x63998366),
        (0x6399e91c, 0x6399ead8), (0x63d40d10, 0x63d40daa), (0x63d419f2, 0x63d41a00),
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
    vm.mem_map(STOP, 4096, 5)
    for slot, addr in ((0x645a9af4, TUNE), (0x645a3298, CAL)):
        assert struct.unpack_from('<I', raw, slot-BASE)==(addr,)

    trace, stores, operands = [], [], []
    pending = None
    def code(uc, pc, width, _):
        assert any(lo <= pc and pc+width <= hi for lo, hi in CODE), hex(pc)
        assert not (0x6399f0b4 <= pc < 0x6399f0ce or 0x6399f3bc <= pc < 0x6399f3e2), hex(pc)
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


    wide_profiles = {2:(32768,32768,32768,256), 3:(65532,65535,65535,65535)}
    def fixture(case):
        request_mode, subtype, table_a, table_b, query, variant, lane_cmd, gain_cmd = case
        special, enable, extra, adjustment, user_bias = subtype
        cal, tune, source = bytearray(0x300), bytearray(0x1300), bytearray(0x100)
        factors, expected_operands = [], []
        # These full words distinguish equality at +0x2c and +0x10 in mode five.
        special_four = request_mode == 5 and special == 1 and extra and table_b == 2
        special_adjust = special == 1 and extra and not special_four
        put(source, 0x10, 'I', 4 if special_four else 0x10004)
        put(source, 0x2c, 'I', special)
        first_scale = variant == 1 or (variant == 3 and query == 24)
        put(source, 0x14, 'I', int(first_scale))
        put(source, 0x34, 'I', adjustment)
        put(source, 0x5e, 'B', extra)
        put(source, 0x78, 'B', 0x20 if extra else 0)
        put(source, 0x7a, 'B', gain_cmd)
        put(source, 0x7b, 'B', table_a)
        put(source, 0x80, 'b', lane_cmd)
        put(source, 0, 'I', int(user_bias != 0))
        put(source, 0x81, 'b', user_bias)
        put(source, 0x88, 'I', request_mode)
        put(source, 0xa4, 'BB', table_a, table_b)

        def row(ko, vo, n, q, seed, byte_values=False):
            keys = [3+19*i for i in range(n)]
            values = [seed + (i*37+vo)%83 for i in range(n)]
            if variant % 2:
                keys.reverse()
                values = [v*4 for v in values] if not byte_values else values[::-1]
            if variant in wide_profiles:
                assert not byte_values
                values = [wide_profiles[variant][len(factors)]] * n
            put(tune, ko, 'H'*n, *keys)
            put(tune, vo, ('B' if byte_values else 'H')*n, *values)
            value = interpolate(q, keys, values)
            expected_operands.append((TUNE+vo, value))
            return value

        for offset, delta in ((0x94, 0), (0x70, 5), (0x76, 11), (0x72, 17)):
            put(source, offset, 'H', query+delta)
        # The stock +0xa4 mapping sends 0→0, 1→1, 2→1, 3→0.
        key_row = (0, 1, 1, 0)[table_a]
        factors.append(row(0x11f0+8*key_row, 0x1200+8*table_a, 4, query, 112))
        factors.append(row(0x10, 0x18, 4, query+5, 147))
        factors.append(row(0x550+8*table_b, 0x690+8*table_b, 4, query+11, 92))
        factors.append(row(0x5d0+12*table_b, 0x710+12*table_b, 6, query+17, 107))
        gain = rounded_product(factors)
        gain_values = [gain]
        put(tune, 0x34e, 'B', 96)
        if first_scale and not special:
            gain = scale(gain, 96, 7)
            gain_values.append(gain)

        lanes = (9, 18) if variant == 0 else (250, 4)
        put(tune, 0x780+table_a, 'B', lanes[0])
        put(tune, 0x770+table_a, 'B', lanes[1])
        flag = bytearray(range(64, 80)) + bytes(32)
        flag[0] = enable
        if enable and not special and request_mode in (1, 2):
            lanes = (table_a, 3-table_a)
            offset_a, offset_b = ((0x27,0x22),(0x28,0x23),(0x29,0x24),(0x27,0x22))[table_a]
            put(flag, offset_a, 'B', lanes[0]*64)
            put(flag, offset_b, 'B', lanes[1]*64)

        lane_stores = [(OUT+2,1,lanes[0]), (OUT+3,1,lanes[1])]
        stores = [(GAIN,4,0)]
        if request_mode == 5:
            stores.extend((GAIN,4,v) for v in gain_values)
            stores.extend(lane_stores)
        else:
            stores.extend(lane_stores)
            stores.extend((GAIN,4,v) for v in gain_values)
            if extra:
                coefficient = row(0, 0x974, 4, query, 55, byte_values=True)
                gain = scale(gain, coefficient, 6)
                stores.append((GAIN,4,gain))
            if enable and not special:
                index = gain_cmd+1 if gain_cmd <= 7 else 0x108-gain_cmd
                gain = scale(gain, flag[index], 6)
                stores.append((GAIN,4,gain))

        adjust_lanes = (request_mode == 5 and not special_adjust) or (
            request_mode in (1,2) and not special)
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

        apply_adjustment = not special if request_mode in (1,2) else special_adjust
        if apply_adjustment and adjustment in (1,4,5) and (adjustment != 1 or not user_bias):
            limit = {1:73,4:241,5:999}[adjustment]
            put(tune, 0x1a4+2*(adjustment-1 if adjustment==1 else adjustment-3), 'H', limit)
            gain = max(0,gain-limit)
            stores.append((GAIN,4,gain))

        if request_mode == 5:
            coefficient = (11,29,16,255)[variant]
            put(cal, 0x2f, 'B', coefficient)
            gain = scale(gain, coefficient, 4)
            stores.append((GAIN,4,gain))
        elif not special and user_bias:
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
        return payloads, expected_operands, stores, result, (gain>511, lanes[0]>15, lanes[1]>15)


    digest = sha256()
    coverage, output_coverage, per_mode = set(), set(), {}
    longest = 0
    for request_mode in (1,2,5):
        subtypes = [
            (0,0,0,0,0), (0,0,1,4,-7), (0,0,0,5,7),
            (1,0,0,4,0), (1,0,1,5,0), (0,0,0,1,0),
        ]
        if request_mode == 5:
            subtypes.append((0x10001,0,1,5,0))
        if request_mode != 5:
            subtypes += [(0,1,0,0,0), (0,1,1,4,-1), (0,1,0,5,1)]
            subtypes += [(0,0,0,0,bias) for bias in range(-6,7) if bias]
        count = 0
        ordinary = product(
                subtypes, range(4), (0,2), (1,24,49,89,145), range(2), (-4,-1,0,1,4))
        wide_cases = []
        if request_mode == 5:
            wide_cases = [((0,0,0,0,0),0,0,q,var,0) for q,var in ((1,2),(1,3),(24,3))]
        for subtype, table_a, table_b, q, variant, lane_cmd in chain(ordinary,wide_cases):
            gain_cmd = (0,1,7,249,255)[(1,24,49,89,145).index(q)]
            case = (request_mode, subtype, table_a, table_b, q, variant, lane_cmd, gain_cmd)
            payloads, expected_operands, expected_stores, result, clamp = fixture(case)
            if variant >= 2:
                first_gain = expected_stores[1]
                target = {2:0,3:0xc8007800}[variant]
                assert first_gain == (GAIN,4,target)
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
            pending = None
            vm.emu_start(START|1, STOP, count=2300)
            assert vm.reg_read(a.UC_ARM_REG_PC)==STOP and vm.reg_read(a.UC_ARM_REG_SP)==STACK, case
            assert [vm.reg_read(getattr(a,f'UC_ARM_REG_R{i}')) for i in range(4,12)]==saved
            assert vm.mem_read(OUT,4096)==result+b'\xa7'*(4096-4), (case,result.hex(),vm.mem_read(OUT,4).hex())
            for address,payload in payloads:
                if address != OUT:
                    assert vm.mem_read(address,len(payload))==payload
            if mode=='observed':
                assert pending is None, case
                assert operands==expected_operands, (case, operands, expected_operands)
                assert stores==expected_stores,(case,expected_stores,stores)
                assert all(pc in trace for pc in (START,0x6399f3e2,0x6399f406)), case
                special, enable, extra, adjustment, user_bias = subtype
                if request_mode == 5:
                    assert all(pc in trace for pc in (0x6399f1e0,0x6399f284,0x6399f310))
                    assert (0x6399f2ee in trace)==bool(special == 1 and extra and table_b != 2), case
                    assert (0x6399f2fe in trace)==(not (special == 1 and extra and table_b != 2)), case
                else:
                    assert (0x6399f1be in trace)==bool(special), case
                    assert (0x6399f050 in trace)==bool(enable and not special), case
                    assert (0x6399f088 in trace)==(not (enable or special)), case
                    assert (0x6399f0e4 in trace)==bool(user_bias), case
                    assert (0x6399f0ae in trace, 0x6399f1ce in trace)==(not special, bool(special)), case
                coverage.update(trace)
                owner_transfers.update((x,y) for x,y in zip(trace,trace[1:])
                                       if 0x6399efc0 <= x < 0x6399f40a)
            longest=max(longest,len(trace))
            output_coverage.add(clamp)
            digest.update(repr((case,expected_operands,expected_stores,result.hex())).encode())
            count+=1
        per_mode[request_mode] = count
    return dict(owner_transfers=sorted(owner_transfers),returns=per_mode,longest_observed=longest,digest=digest.hexdigest(),
                output_coverage=sorted(output_coverage),unique_instructions=len(coverage))

if __name__ == "__main__":
    image,index = sys.argv[1:]

    assert __debug__ and u.__version__ == '2.1.4'
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    identity = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        for site, callee in ((0x6399f034,0x639978d4),(0x6399f050,0x6399e91c),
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

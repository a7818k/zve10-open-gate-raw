# E2521 — Sharpening gain and byte publication through the original parent

The stock sharpening routine `CalcApgain` publishes a four-byte record containing a gain halfword and two auxiliary bytes. [E2446](2446-avcam-yc-sharpening-gain-dispatch-and-output-clamps.md) separately established the entry, table dispatch and output clamps. This replay runs continuously from the original owner or from one of its original BLs, with a staged request and disjoint output and calibration records. The verifier rotates between direct entry and stock BLs `0x6399fb88` and `0x6399fed0`, checking the appropriate return PC on every case.

## Gain and byte sources

For request modes 3, 4 and 6, the enable byte at `0x6449131d` and the request byte at +0x79 select three calculations.

| Enable byte | Request +0x79 | Gain and byte source |
| --- | --- | --- |
| 0, the packaged value, or staged 2 | Any tested value | Copy the fixed pair from calibration, then call the four-factor routine at `0x6399f384`. Skip the byte adjustment and Q6 multiplier. |
| 1 | Other than 1 | Copy the same fixed pair and call the four-factor routine at `0x6399f352`. Adjust the bytes and apply the Q6 multiplier. |
| 1 | 1 | Select a byte pair through the original bank selector. The three-factor gain child takes the subrecord at request +0xa4. Adjust the bytes and apply the Q6 multiplier. |

The fixed pair comes from offsets +0x25 and +0x24 of bank `0x64422748`, in output lane order. On the profile route the bank selector takes the high two bits of each selected byte. The verifier supplies selectors 0, 1, 2, 3, 254 and 255 and independent calibration contents. It checks the three-factor gain with the packaged selector remap and the low-word rounded shift by 14 described in [E1865](1865-avcam-yc-apgain-composition.md). The four-factor gain and adjustment are verified in [E2518](2518-avcam-yc-aperture-gain-calibration-and-adjusted-word.md).

## Publication through the native return

The byte adjustment uses the signed request at +0x80. The tested negative commands floor subtraction at zero and the positive commands preserve the low eight bits of the sum. [E2284](2284-avcam-yc-aperture-byte-adjustment.md) covers the underlying byte helper. The Q6 table uses the command at +0x7a. Where enabled, the parent retains the low word of the gain-times-coefficient product and shifts it right by six.

The following Q7 stage is skipped when selector +0x90 is one of the values set in bit mask `0x08103b80` for indices at most 27, or when request byte +0x99 is nonzero. Otherwise it multiplies the gain by calibration byte +0x3f5 and shifts the low product word right by seven. With both predicate-input words zero in this record, the parent then publishes a gain capped at 511 and two bytes capped independently at 15. All eight combinations of the three caps were observed.

Each extraction reproduced **7,200 observed returns and 7,200 hook-free returns**. Each of four configurations accounts for 1,800, including the packaged enable byte, a different non-one byte, and both enabled selection routes. The observed executions checked the relevant interpolation operands, ordered stores and native call sites. Every execution checked the complete output page, the staged source, fixed calibration payloads, r4–r11 and SP. The observer uses the E0657 workaround for Unicorn 2.1.4's Thumb IT state. The hook-free replay returns the same final output in every case. An early observer reported 263 for a byte store whose architectural value was 7. The verifier masks observed writes to their actual width.

E2446 already credits `0x6399efc0` as DECOMPILED. This packet establishes the continuous modes 3, 4 and 6 return for the stated inputs. The true predicate and the other ordinary modes require separate evidence. There is no independent credit for a call site, a clamp or a previously graded child.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in gain_parent; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `gain_parent.py` | `1b92cdee45d7acb9b32c3821b98043f1f494cb8ef77168060227e5d30ac69d6b` |

## gain_parent.py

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
    BASE, CAL, ALT = 0x635c6000, 0x64422748, 0x64332340
    SRC, OUT, STACK = 0x21000000, 0x21001000, 0x21003000
    START, STOP = 0x6399efc0, 0x21004000
    FLAG, BANK = 0x6449131d, 0x644248a8
    caller_sites = (0x6399fb88,0x6399fed0)
    assert raw[FLAG-BASE] == 0
    assert raw[0x63f2cc73-BASE:0x63f2cc73-BASE+3] == bytes((0,1,1))
    GAIN = STACK - 0x88 + 0x5c
    owner_transfers = set()
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(raw)+4095)&~4095, 5)
    vm.mem_write(BASE, raw)
    vm.mem_map(SRC, 0x4000, 3)
    vm.mem_map(STOP, 4096, 5)
    for addr in (CAL, ALT, FLAG):
        vm.mem_protect(addr&~4095, 4096, 1)
    for slot, addr in ((0x645aa864, ALT), (0x645a3298, CAL)):
        assert struct.unpack_from('<I', raw, slot-BASE)==(addr,)

    trace, stores, operands = [], [], []
    pending = None
    def code(uc, pc, width, _):
        assert any(lo <= pc and pc+width <= hi for lo,hi in (
            (caller_sites[0],caller_sites[0]+4),(caller_sites[1],caller_sites[1]+4),
            (START,0x6399f40a),(0x639978d4,0x63997940),(0x6399eae4,0x6399eb78),(0x63997948,0x63997bcc),(0x63d41abc,0x63d41ad0),(0x6399eb84,0x6399efb2),(0x63d40d10,0x63d40daa),
            (0x6394897a,0x63948a2c),(0x635d9da0,0x635da034))), hex(pc)
        nonlocal pending
        if pending is not None and pc == pending[0]:
            operands.append((pending[1], uc.reg_read(a.UC_ARM_REG_R0)))
            pending = None
        if pc == 0x63948988:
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

    digest = sha256()
    count = longest = 0
    coverage = set()
    output_coverage = set()
    paths = ("enabled_fixed","stock_enable","other_enable","enabled_profile")
    path_counts = dict.fromkeys(paths,0)
    for selector, gate, q, variant, adjustment, route in product(
            range(1,31),(0,1),(1,10,31,91,251),range(2),(0,1,9),paths):
        bank, alt, source = bytearray(0x700), bytearray(0x100), bytearray(0x100)
        factors, expected_operands = [], []
        def put(buf, offset, fmt, *values):
            struct.pack_into('<'+fmt, buf, offset, *values)
        def row(kbuf, ko, vo, n, factor=None):
            keys = [2+20*i for i in range(n)]
            values = [126+((i*97+vo*3)%470) for i in range(n)]
            if variant:
                keys.reverse()
                values = [v*4 for v in values]
            put(kbuf, ko, 'H'*n, *keys)
            put(bank, vo, 'H'*n, *values)
            if factor is not None:
                factor_q = q + factor*3
                factors.append(interpolate(factor_q, keys, values))
                expected_operands.append((CAL+vo, factors[-1]))
        for factor, offset in enumerate((0x70,0x72,0x76,0x94)):
            put(source,offset,'H',q+factor*3)
        put(source,0x90,'I',selector)
        put(source,0x62,'B',gate)
        put(source,0x50,'I',6 if gate else 1)
        put(source,0x68,'I',gate)
        put(source,0x34,'I',adjustment)
        row(alt,0x50,0x16,4,0)
        extra = selector==9
        if selector in (7,11,12,13) and not gate:
            six, four = 0x4fc, 0x498
        elif selector in (8,20):
            six, four = 0x508, 0x4a0
        elif selector == 27:
            six, four = 0x4f0, 0x490
        else:
            six, four = 0x4e4, 0x62
        if selector != 28:
            row(bank,0x4d8,six,6,1)
        else:
            factors.append(128)
        row(bank,0x5a,four,4,2)
        if selector == 15:
            row(alt,0x14,0x212,4,3)
        elif selector in (8,18,20) and gate:
            row(alt,0x1c,0x254,11,3)
        else:
            row(alt,0x3a,0,11,3)
        put(bank,0x434,'H',73)
        put(bank,0x306,'H',101)
        if adjustment == 9:
            put(alt,0,'3H',2,22,42)
            put(bank,0x168,'3H',53,122,276)
        gain = (((prod(factors)+2**20)&0xffffffffffffffff)>>21)&0xffffffff
        expected = [gain]
        if adjustment == 1:
            expected.append(max(0,gain-73))
        elif adjustment == 9:
            expected.append(interpolate(q+9,[2,22,42],[53,122,276]))
        if extra:
            expected.append((expected[-1]+101)&0xffffffff)
        request_mode = (3,4,6)[selector%3]
        put(source,0x88,'I',request_mode)
        lane_command = (-4,-1,0,1,4)[(1,10,31,91,251).index(q)]
        gain_command = (0,1,3,7,249,255)[selector%6]
        put(source,0x80,'b',lane_command)
        put(source,0x7a,'B',gain_command)
        put(source,0x99,'B',gate)
        lane_a, lane_b = (9,18) if variant == 0 else (250,4)
        put(bank,0x24,'BB',lane_b,lane_a)
        lane_stores = [(OUT+3,1,lane_b),(OUT+2,1,lane_a)]
        if lane_command < 0:
            offsets = (0x42f-lane_command,0x427-lane_command)
        elif lane_command > 0:
            offsets = (0x42b+lane_command,0x423+lane_command)
        if lane_command:
            delta_a, delta_b = 13,7
            put(bank,offsets[0],'B',delta_a)
            put(bank,offsets[1],'B',delta_b)
            if lane_command < 0:
                lane_a,lane_b = max(0,lane_a-delta_a),max(0,lane_b-delta_b)
            else:
                lane_a,lane_b = (lane_a+delta_a)%256,(lane_b+delta_b)%256
        scale_offset = gain_command+1 if gain_command <= 7 else 0x108-gain_command
        scaler = bytearray(range(64,80))
        scaler[0] = {"stock_enable":0,"other_enable":2}.get(route,1)
        scaler.extend(bytes((55*i+27)%256 for i in range(32)))
        profile = route == "enabled_profile"
        put(source,0x79,'B',1 if profile or route == "other_enable" else (0 if gate else 2))
        if profile:
            bank3 = bytearray(0x1250)
            j = selector % 3
            k = (0,1,1)[j]
            key_byte = (0,1,2,3,254,255)[selector%6]
            put(source,0x7b,'B',key_byte)
            put(source,0xa4,'B',j)
            off_a,off_b = {1:(0x28,0x23),2:(0x29,0x24),254:(0x25,0x20),
                           255:(0x26,0x21)}.get(key_byte,(0x27,0x22))
            lane_a,lane_b = scaler[off_a]>>6,scaler[off_b]>>6
            lane_stores = [(OUT+2,1,lane_a),(OUT+3,1,lane_b)]
            # Profile bytes are adjusted through the same E2284 call as fixed bytes.
            if lane_command < 0:
                lane_a,lane_b = max(0,lane_a-delta_a),max(0,lane_b-delta_b)
            elif lane_command > 0:
                lane_a,lane_b = (lane_a+delta_a)%256,(lane_b+delta_b)%256
            expected_operands = []
            for key,ko,vo,index3 in ((0,0x11f0+8*k,0x1200+8*j,0),
                                     (4096,0x10,0x18,1),(0,0x20,0x268,2)):
                knots = (0,2048,8192,9000) if variant else (9500,8200,4000,10)
                vals = [51+(selector*31+i*7919+67*index3)%60000 for i in range(4)]
                put(bank3,ko,'4H',*knots)
                put(bank3,vo,'4H',*vals)
                expected_operands.append((BANK+vo,interpolate(key,knots,vals)))
            vm.mem_write(BANK,bytes(bank3))
            factors = [v for _,v in expected_operands]
            expected = [((prod(factors)+8192)&0xffffffff)>>14]
        adjusts = route in ("enabled_fixed","enabled_profile")
        if not adjusts:
            lane_a,lane_b = bank[0x25],bank[0x24]
        scaled = ((expected[-1]*scaler[scale_offset]) & 0xffffffff)>>6
        if not adjusts:
            scaled = expected[-1]
        scale_again = not gate and not (selector <= 27 and ((1<<selector)&0x08103b80))
        put(bank,0x3f5,'B',96)
        final = ((scaled*96)&0xffffffff)>>7 if scale_again else scaled
        expected_stores = [(GAIN,4,0), *lane_stores, *((GAIN,4,value) for value in expected)]
        if adjusts and lane_command:
            expected_stores.extend(((OUT+2,1,lane_a),(OUT+3,1,lane_b)))
        if adjusts:
            expected_stores.append((GAIN,4,scaled))
        if scale_again:
            expected_stores.append((GAIN,4,final))
        expected_stores.append((OUT,2,min(final,511)))
        expected_stores.extend((OUT+i,1,15) for i,v in ((2,lane_a),(3,lane_b)) if v>15)
        payloads = ((CAL,bank),(ALT,alt),(SRC,source),(OUT,b'\xa7'*4096),(FLAG,scaler))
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
        start = (START, *caller_sites)[(selector+gate+adjustment)%3]
        end = STOP if start == START else start+4
        vm.emu_start(start|1, end, count=2300)
        case = (selector,gate,q,variant,adjustment,route,start)
        assert vm.reg_read(a.UC_ARM_REG_PC)==end and vm.reg_read(a.UC_ARM_REG_SP)==STACK, case
        assert [vm.reg_read(getattr(a,f'UC_ARM_REG_R{i}')) for i in range(4,12)]==saved
        result = struct.pack('<HBB',min(final,511),min(lane_a,15),min(lane_b,15))
        assert vm.mem_read(OUT,4096)==result+b'\xa7'*(4096-4), (case,result.hex(),vm.mem_read(OUT,4).hex())
        for address,payload in payloads:
            if address != OUT:
                assert vm.mem_read(address,len(payload))==payload
        if mode=='observed':
            assert operands[:len(expected_operands)]==expected_operands, (case, operands, expected_operands)
            assert stores==expected_stores,(case,factors,expected_stores,stores)
            required = [START,0x6399f3b6,0x6399f3e2,0x6399f406]
            if profile:
                required.extend((0x6399f32e,0x6399f338,0x6399eb76))
            else:
                required.extend((0x6399f352 if adjusts else 0x6399f384,0x6399efae))
            if adjusts:
                required.extend((0x6399f356,0x6399f360,0x6399f36a))
            assert all(pc in trace for pc in required), case
            assert (0x6399f36a in trace) == adjusts
            coverage.update(trace)
            owner_transfers.update((x,y) for x,y in zip(trace,trace[1:])
                                       if 0x6399efc0 <= x < 0x6399f40a)
        longest=max(longest,len(trace))
        output_coverage.add((final>511,lane_a>15,lane_b>15))
        digest.update(repr((case,request_mode,factors,expected_stores,result.hex())).encode())
        path_counts[route] += 1
        count+=1
    assert output_coverage == set(product((False,True),repeat=3))
    return dict(owner_transfers=sorted(owner_transfers),returns=count,paths=path_counts,longest_observed=longest,digest=digest.hexdigest(),
                output_coverage=sorted(output_coverage),unique_instructions=len(coverage))

if __name__ == "__main__":
    assert __debug__ and u.__version__ == "2.1.4"
    image, index = sys.argv[1:]
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    identity = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select size,region,origins from function where va=0x6399efc0').fetchall()==[(1128,'code','prologue')]
        assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=0x6399f352').fetchall()==[(0x6399efc0,0x6399ec98,'bl')]
        assert db.execute('select site_va from call_edge where callee_va=0x6399efc0 order by site_va').fetchall()==[(0x6399fb88,),(0x6399fed0,)]
        assert db.execute('select 1 from string_ref where function_va=0x6399efc0 and string_va=0x63f2a3b1').fetchall()==[(1,)]
    modes = {mode:run(raw,mode) for mode in ('observed','control')}
    assert modes['observed']['digest']==modes['control']['digest']
    print(json.dumps(dict(index=identity,**modes),indent=2,sort_keys=True))
```

# E2547 — YC capture classification, threshold interpolation and pair publication

The stock capture classifier at `0x639a397c` returns a Boolean decision. Its two original callers use that value in different byte lanes. The BL at `0x639a33fa` writes output +0, and the BL at `0x639a4558` writes output +0x10. Both replays begin at the instruction that moves the prepared request pointer into r0 and end after the original byte store. The adjacent two-byte paths publish a staged pair to the working record or to a packed word reached through the original object pointer.

## Capture classifier

The low nibble at request +0x34 overrides selection when it is 1 or 2, returning 0 or 1 respectively. Otherwise a nonzero low configuration nibble at +0x30 selects the packaged six-byte row `00 01 00 00 00 01` for values 1–6, with zero returned for higher values. With a zero configuration nibble, the original helper at `0x63798294` reads two bytes at `0x6452e60c+0x19` and +0x1a. Either nonzero byte produces the classifier's zero result. The numerical route starts when both bytes are zero.

The primary measurement is the unsigned halfword `x` at request +0x10. Calibration +0x30 and +0x32 provide the upper and lower boundaries `U` and `L`. The admitted fixtures have `0 ≤ L < U < 4096`. The selection uses the first nonzero among request bytes +0x2d and +0x2e only as a Boolean. A separate byte at +0x22 determines the comparison width and ordinate family. Each row has three unsigned halfwords.

| Comparison at request +0x22 | Both +0x2d and +0x2e zero | Either nonzero |
| --- | ---: | ---: |
| Zero | Calibration +0x1d8 | Calibration +0x1d0 |
| Nonzero | Calibration +0x1e8 | Calibration +0x1e0 |

If `x > U`, the threshold comes from the first two ordinates with descending abscissae (4096, U). When `x > 4095`, the native path takes the first ordinate directly. If `L < x ≤ U`, it interpolates the last two ordinates with abscissae (U, L). If `x ≤ L`, the threshold is the third ordinate. The region also selects a pair of decision bytes.

| Region | Comparison fails | Comparison succeeds |
| --- | ---: | ---: |
| `x > U` | +0x75 | +0x7d |
| `L < x ≤ U` | +0x76 | +0x7e |
| `x ≤ L` | +0x77 | +0x7f |

With request +0x22 zero, success means the unsigned halfword at +0xe is at most the threshold. On the other path, success means the entire unsigned word at +0x24 is at least the threshold or the word at +0x28 is nonzero. The result is one when the selected calibration byte's low nibble is nonzero, and zero otherwise. Fixtures distinguish equal values, high-nibble-only bytes and word values whose low halfword is zero.

## Threshold interpolation

The native two-point interpolation helper enters at `0x63d427a8`. Its initial compare precedes the fixed index prologue at `0x63d427aa`. Both capture sites pass two endpoints and two ordinates in r0–r3. They store the halfword key as a word in the entry stack slot. The helper loads only the low halfword of that slot.

For unsigned halfword arguments and distinct endpoints, out-of-range keys return the ordinate at the closest endpoint. Inside the range, let `n = signed32((x-k0)*(v1-v0))` and `d = k1-k0`. The result is the low halfword of `v0 + trunc(n/d)`, with signed division toward zero. At an equal coordinate pair, keys at or above the shared coordinate return the first ordinate and lower keys return the second. The verifier quantifies multiplication at word width and includes rising and falling ordinate pairs, both axis orders, equal knots and wide products. It checks the exact returned coefficient at both original continuations, as well as the final classifier byte in each enclosing caller.

Of the 38 helper instruction starts, 36 execute directly. At `0x63d427be`, the repeated comparison is already known to be unsigned less-than because the path entered via the opposite-operand greater-than branch at `0x63d427b6`. The alternate conditional move at `0x63d427c4` cannot execute. At `0x63d427e8` the repeated comparison is unsigned higher-than because of the reversed compare and lower-than branch at `0x63d427ca`. The alternate move at `0x63d427ee` is similarly unreachable. Both photographic interpolation windows cover the in-range descending path with a positive distance to their lower endpoint. Publication of a threshold beyond these caller continuations remains outside the helper evidence.

## Staged byte-pair publication

The windows at `0x639a4ad6`, `0x639a4c98` and `0x63d46958` enter `0x639a34c8`. The request mode at +0x30 supplies the four-entry branch. In modes 1, 2 and 4, the two selected bytes are at staged input offsets +0 and +0x14. Mode 3 selects the full word at +4, publishes it as the first byte for values 0 or 1 and preserves the destination for value 2. Through the stock packer, successful selection writes a single word equal to the first byte plus sixteen times the second at the address obtained from object +4 and offset +0x3384. The destination is private emulator memory. The corpus includes byte values above fifteen to discriminate full-width byte operands, nibble masking and bitwise OR.

The window at `0x639a3f0c` branches to `0x639a3580`, two bytes before the fixed prologue. The window loads the mode from the staged caller stack, resolves the pair input through the pointer at caller record +0xb0 and offset +0x254, and passes its destination from r4. The same selection rule writes two separate bytes at output +0 and +1. Mode 3 with value 2 preserves both. These routines both publish an optional history pair. They write history +0x301a and +0x301b for modes 1 and 2, or +0x2fab and +0x2fac for mode 3. This requires bit 0 of configuration +0x1c or equality to 6 at configuration +0x1f. Mode 4 only publishes the primary destination. Diagnostics for unsupported modes or a mode-3 word above 2 remain outside scope.

Each stock extraction produces 11,496 observed returns and 11,496 matching hook-free controls, including 784 direct interpolation returns. The 3,276 cases per classifier caller include 2,088 interpolations. The dedicated original interpolation windows check another 112 and 160 exact returns. Each staged-pair window verifies 972 cases, 81 of which preserve the destination. The observation checks the bound and argument provenance of the caller windows, selected return values, store widths and order, and admissible instruction starts. Both profiles check the specified destination canaries, prepared input contents, restored SP, preserved registers and original continuations. The classifier, packed publication and unpacked publication execute all 160, 56 and 52 ordinary starts respectively. The packer and all arithmetic dependencies run as original instructions.

## Fixed-row accounting

All four keys have exact [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED records in pinned upstream `3f861ca7` and topic `e2424fee`. The first classifier row occurs in `linked-decompiled-functions-1.jsonl`, both pair publishers occur in `linked-decompiled-functions-3.jsonl`, and the interpolation row occurs in `linked-decompiled-functions-4.jsonl`. Later ledger references are dependency or caller credits. Exact searches of the key and native alias in the evidence, map sources and manual S9R accounting found no later promotion on either revision. The index has no separate row at either before-prologue alias.

| Fixed key | Native entry | Bytes | Upstream prior | Topic prior | Proposed |
| --- | --- | ---: | --- | --- | --- |
| `0x639a397c` | `0x639a397c` | 444 | DECOMPILED | DECOMPILED | SPEC_READY |
| `0x639a34c8` | `0x639a34c8` | 186 | DECOMPILED | DECOMPILED | SPEC_READY |
| `0x639a3582` | `0x639a3580` | 330 | DECOMPILED | DECOMPILED | SPEC_READY |
| `0x63d427aa` | `0x63d427a8` | 80 | DECOMPILED | DECOMPILED | SPEC_READY |

The upstream S9R counters before this packet are 1,144 UNMAPPED, 386 LOCATED, 12,711 DECOMPILED and 42,541 SPEC_READY. The topic counters are 1,134, 385, 12,697 and 42,566 respectively. Apply −4 DECOMPILED and +4 SPEC_READY to either baseline. No separate credit is due for the two aliases, the original caller rows or the already graded stock packer at `0x63cc993a`. The other capture decision at `0x639a3b38` is distinct and remains outside this packet.

All input records and output objects are staged. This boundary supports the ordinary local decoding, arithmetic and stores. The origin of camera calibration, units of physical measurements, complete production callers and physical response remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in capture_pairs; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `capture_pairs.py` | `2f1f63773db1e476e2bc1af0d7d6d46622be390f8d441c33041ba12a14817d81` |

## capture_pairs.py

```python
"""Verify original YC capture classifications, interpolation and publication."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
CL, RAMP = 0x639a397c, 0x63d427a8
PUB, PAIR = 0x639a34c8, 0x639a3580
CFG, CAL, HIST = 0x6433bc70, 0x64429648, 0x6435cc38
LOCK, FB = 0x6452e60c, 0x63f2cdf8
SP, REQ, OUT, OBJECT, BANK = 0x21100800, 0x21102200, 0x21102500, 0x21103100, 0x21104100
DEV, END = 0x21106000, 0x21109000
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
RAMP_ROUTES = ((0x639a3a32,0x639a3a38,0x639a3a3c),(0x639a3a9c,0x639a3aa2,0x639a3aa6))
CLASS_ROUTES = ((0x639a33cc,0x639a33f8,0x639a33fa,0x639a3400,0),
                (0x639a4518,0x639a4556,0x639a4558,0x639a455e,0x10))
PUB_ROUTES = ((0x639a4934,0x639a4ad0,0x639a4ad6,0x639a4ada),
              (0x639a4934,0x639a4c92,0x639a4c98,0x639a4c9c),
              (0x63d46924,0x63d46952,0x63d46958,0x63d4695c))
PAIR_ROUTE = (0x639a3cb8,0x639a3f00,0x639a3f0c,0x639a3f10)
DIV = (0x635d9da0,0x635da034)
CL_BODY = ((CL,0x639a3b26),)
RAMP_BODY = ((RAMP,0x63d427fa),)
PUB_BODY = ((PUB,0x639a34dc),(0x639a34e0,0x639a34fa),(0x639a350c,0x639a356a))
PAIR_BODY = ((PAIR,0x639a3592),(0x639a3596,0x639a35ac),(0x639a35c2,0x639a360e))
AUX_BODY = ((0x63798294,0x637982a4),)
PACK_BODY = ((0x63cc992e,0x63cc994e),(0x63cbe090,0x63cbe094))
SLOTS = ((0x645a8420,CFG),(0x645a39c8,CAL),(0x645a6094,HIST))
FALLBACK = (0,1,0,0,0,1)


def page(address):
    return address & ~4095


def signed(word):
    return (word+2**31)%2**32-2**31


def ramp(k0,k1,v0,v1,key):
    if k0 == k1:
        return v0 if key>=k0 else v1
    if key < min(k0,k1):
        return v0 if k0<k1 else v1
    if key > max(k0,k1):
        return v1 if k0<k1 else v0
    n,d = signed((key-k0)*(v1-v0)),k1-k0
    magnitude = abs(n)//abs(d)
    return (v0 + (-magnitude if (n<0)!=(d<0) else magnitude))%65536


def classification(f, thresholds, choices):
    override, config, lock_a, lock_b, x, flag_a, flag_b, measure_kind, sy, wide, gate = f
    if override in (1,2):
        return override-1,None
    if config:
        return (FALLBACK[config-1] if config<=len(FALLBACK) else 0),None
    if lock_a or lock_b:
        return 0,None
    upper, lower, curves = thresholds
    pair = curves[2*measure_kind+int(bool(flag_a or flag_b))]
    if x > upper:
        region = 0
        args = (4096,upper,pair[0],pair[1],x) if x<=4095 else None
        threshold = ramp(*args) if args else pair[0]
    elif x > lower:
        region = 1
        args = (upper,lower,pair[1],pair[2],x)
        threshold = ramp(*args)
    else:
        region, args, threshold = 2,None,pair[2]
    selected = sy<=threshold if measure_kind==0 else wide>=threshold or gate
    return int(bool(choices[region+(3 if selected else 0)]&15)),args


def vm_for(image, code, stock_pages, mutable, observe, watch):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    executables = {page(a) for lo,hi in code for a in range(lo,hi,2)}
    for p in executables | {page(a) for a in stock_pages}:
        vm.mem_map(p,4096,5 if p in executables else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in {page(a) for a in mutable}:
        vm.mem_map(p,4096,3)
    seen, stores = set(), []
    if observe:
        def execute(cpu,pc,width,_):
            assert any(a<=pc<pc+width<=b for a,b in code),hex(pc)
            seen.add(pc)
            watch(cpu,pc)

        def write(_,kind,address,width,value,_opaque):
            if SP-64<=address<address+width<=SP:
                return
            stores.append((address,width,value & ((1<<(8*width))-1)))
        vm.hook_add(u.UC_HOOK_CODE,execute)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    return vm,seen,stores


def reset(vm, values):
    regs = [0x91924000+i for i in range(13)]
    for i,value in values.items():
        regs[i] = value
    vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
    for reg,value in zip(REG,regs,strict=True):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,END|1)
    return regs


def finish(vm, stop, regs):
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:12]]==regs[4:12]


def classify_cases():
    nominal = (1900,700,((140,180,210),(240,190,96),(320,321,151),(900,200,401)))
    wide = (50,0,((65535,0,65535),(0,65535,0),(65535,1,0),(0,1,65535)))
    for override,config in product(range(16),range(16)):
        yield (override,config,0,0,0,0,0,0,0,0,0),nominal,(9,0,3,0,10,0)
    for a,b in product((0,129),(0,208)):
        yield (0,0,a,b,4096,0,0,0,0xffff,0,0),nominal,(9,0,3,0,10,0)
    for thresholds in (nominal,wide):
        hi,lo,_ = thresholds
        xs = sorted({0,lo,lo+1,hi-1,hi,hi+1,2048,4094,4095,4096,65535})
        for x,fa,fb,kind,gate in product(xs,(0,3),(0,7),(0,1),(0,0x80000000)):
            first = (0,0,0,0,x,fa,fb,kind,0,0,gate)
            _,args = classification(first,thresholds,(0,)*6)
            upper,lower,rows = thresholds
            row = rows[2*kind+int(bool(fa or fb))]
            threshold = ramp(*args) if args else row[0 if x>upper else 2]
            measures = sorted({0,max(0,threshold-1),threshold,min(65535,threshold+1),65535})
            for y,polarity in product(measures,(0,1)):
                results = (0xf0,0x0b,0x80,0x93,0x30,0x95)
                if polarity:
                    results = results[3:]+results[:3]
                yield (0,0,0,0,x,fa,fb,kind,y,(0x10000 if y==65535 else y),gate),thresholds,results


def classify(image, route, observe):
    _,start,site,stop,out_off = route
    visits, ramp_returns = [], []

    def watch(vm,pc):
        if pc==CL:
            assert vm.reg_read(REG[0])==REQ and vm.reg_read(arm.UC_ARM_REG_LR)==site+5
        if pc==RAMP:
            visits.append(tuple(vm.reg_read(r) for r in REG[:4])+
                          (int.from_bytes(vm.mem_read(vm.reg_read(arm.UC_ARM_REG_SP),2),'little'),))
        if pc in (0x639a3a3c,0x639a3aa6) and visits:
            ramp_returns.append(vm.reg_read(REG[0]))
    code = ((start,stop),)+CL_BODY+RAMP_BODY+AUX_BODY+(DIV,)
    vm,seen,stores = vm_for(image,code,[s for s,_ in SLOTS]+[FB],[SP,REQ,CAL,CFG,LOCK],observe,watch)
    digest,counts = sha256(),Counter()
    for f,thresholds,choices in classify_cases():
        override,cfg,la,lb,x,fa,fb,kind,sy,wide,gate=f
        req,cal,flags = bytearray(0x38),bytearray(0x1ee),bytearray(0x42)
        flags[0x30]=cfg|0xb0
        req[0x34],req[0x2d],req[0x2e],req[0x22]=override|0xe0,fa,fb,kind
        pack_into('<HH',req,0xe,sy,x)
        pack_into('<II',req,0x24,wide,gate)
        hi,lo,rows=thresholds
        pack_into('<HH',cal,0x30,hi,lo)
        for offset,vals in zip((0x1d8,0x1d0,0x1e8,0x1e0),rows,strict=True):
            pack_into('<3H',cal,offset,*vals)
        for offset,val in zip((0x75,0x76,0x77,0x7d,0x7e,0x7f),choices,strict=True):
            cal[offset]=val
        lock = bytes((la,lb))
        for where,value in ((REQ,req),(CFG,flags),(CAL,cal),(LOCK+0x19,lock),(OUT,b'\xad'*24)):
            vm.mem_write(where,bytes(value))
        regs=reset(vm,{4:OUT,5:REQ})
        visits.clear()
        ramp_returns.clear()
        stores.clear()
        expected,args = classification(f,thresholds,choices)
        vm.emu_start(start|1,stop,count=500)
        finish(vm,stop,regs)
        assert vm.reg_read(REG[0])==expected,(f,expected,vm.reg_read(REG[0]))
        memory = bytes(vm.mem_read(OUT,24))
        assert memory==b'\xad'*out_off+bytes((expected,))+b'\xad'*(23-out_off)
        assert vm.mem_read(REQ,len(req))==req and vm.mem_read(CAL,len(cal))==cal
        assert vm.mem_read(CFG,len(flags))==flags and vm.mem_read(LOCK+0x19,2)==lock
        if observe:
            assert stores==[(OUT+out_off,1,expected)]
            assert visits==([args] if args else []),(f,visits,args)
            assert ramp_returns==([ramp(*args)] if args else [])
        counts[f'value_{expected}']+=1
        counts['returns']+=1
        counts['interpolations']+=args is not None
        digest.update(repr((f,thresholds,choices,memory)).encode())
    return dict(counts=counts,sha256=digest.hexdigest()),seen


def ramps(image, route, observe):
    start,site,stop = route if route else (RAMP,None,END)

    def watch(vm,pc):
        if pc==RAMP and site is not None:
            assert vm.reg_read(arm.UC_ARM_REG_LR)==site+5
            assert tuple(vm.reg_read(r) for r in REG[:4])==(a,b,c,d)
            assert vm.mem_read(SP,4)==key.to_bytes(4,'little')

    code = ((start,stop),)+RAMP_BODY+(DIV,) if route else RAMP_BODY+(DIV,)
    vm,seen,stores=vm_for(image,code,[],[SP],observe,watch)
    digest,n=sha256(),0
    axes = ((0,65535),(65535,0),(9,9),(214,900),(900,214))
    if route==RAMP_ROUTES[0]:
        axes = ((4096,0),(4096,900),(4096,4094))
    for (a,b),c,d in product(axes,(0,1,112,65535),(0,1,331,65535)):
        keys={0,1,65535,32768,32769,65534,(a+b)//2}
        keys.update(min(65535,max(0,k+z)) for k,z in product((a,b),(-1,0,1)))
        for key in sorted(keys):
            if route==RAMP_ROUTES[0] and not b<key<4096:
                continue
            if route==RAMP_ROUTES[1] and not b<key<=a:
                continue
            incoming = {0:a,1:b,2:c,3:d}
            stack=key.to_bytes(2,'little')+b'\x11\xee'
            if route:
                incoming[0]=key
                stack=key.to_bytes(4,'little')
                if route==RAMP_ROUTES[1]:
                    incoming[1],incoming[6]=a,b
            regs=reset(vm,incoming)
            vm.mem_write(SP,b'\x91'*4 if route else stack)
            stores.clear()
            expected=ramp(a,b,c,d,key)
            vm.emu_start(start|1,stop,count=200)
            finish(vm,stop,regs)
            actual=vm.reg_read(REG[0])
            assert actual==expected,(a,b,c,d,key,actual,expected)
            assert vm.mem_read(SP,4)==stack
            if observe:
                assert stores==([(SP,4,key)] if route else [])
            digest.update(repr((a,b,c,d,key,actual)).encode())
            n+=1
    return dict(returns=n,sha256=digest.hexdigest()),seen


def publications(image, route, observe, is_pair):
    _,start,site,stop=route
    entry=PAIR if is_pair else PUB
    history_slots=[0x645a8420,0x645a6094]
    device_store=DEV+0x3384
    expected_arguments = None

    def watch(vm,pc):
        if pc==entry:
            regs = tuple(vm.reg_read(r) for r in REG[:3])
            assert regs==expected_arguments,(hex(pc),regs,expected_arguments)
            assert vm.reg_read(arm.UC_ARM_REG_LR)==site+5

    code = ((start,stop),)+(PAIR_BODY if is_pair else PUB_BODY+PACK_BODY)
    vm,seen,stores=vm_for(image,code,history_slots,
                         [SP,CFG,HIST+0x301b,HIST+0x2fac,REQ,OUT,BANK,OBJECT,device_store],
                         observe,watch)
    digest,counts=sha256(),Counter()
    for mode,word,a,b,flag,status in product(range(1,5),(0,1,2),(0,13,255),(0,9,255),(0,1,2),(5,6,7)):
        flags = bytearray(0x20)
        flags[0x1c],flags[0x1f]=flag,status
        vm.mem_write(CFG,bytes(flags))
        will_write = mode!=3 or word!=2
        value = word if mode==3 else a
        expected=[]
        hist_positions=(HIST+0x301a,HIST+0x2fab)
        for pos in hist_positions:
            vm.mem_write(pos-2,b'\x96'*6)
        vm.mem_write(device_store-4,b'\x84'*12)
        vm.mem_write(OUT,b'\x81'*12)
        if is_pair:
            bank_pointer=bytearray(0xb4)
            pack_into('<I',bank_pointer,0xb0,BANK)
            req=bytearray(0x15)
            req[0],req[0x14]=a,b
            pack_into('<I',req,4,word)
            vm.mem_write(REQ,bytes(bank_pointer))
            vm.mem_write(BANK+0x254,bytes(req))
            vm.mem_write(SP+0x30,mode.to_bytes(4,'little'))
            regs=reset(vm,{4:OUT,5:REQ})
            expected_arguments=(mode,BANK+0x254,OUT)
            if will_write:
                expected.extend(((OUT,1,value),(OUT+1,1,b)))
        else:
            req=bytearray(0x34)
            pack_into('<I',req,0x30,mode)
            pair=bytearray(0x15)
            pair[0],pair[0x14]=a,b
            pack_into('<I',pair,4,word)
            vm.mem_write(OBJECT+4,DEV.to_bytes(4,'little'))
            if site==0x63d46958:
                ip,op=SP,OUT
                regs=reset(vm,{4:OUT,5:OBJECT})
            else:
                ip,op=SP+0x64,SP+8
                regs=reset(vm,{8:OBJECT})
            vm.mem_write(ip,bytes(req))
            vm.mem_write(op,bytes(pair))
            expected_arguments=(OBJECT,ip,op)
            if will_write:
                expected.append((device_store,4,value+16*b))
        histories=[bytearray(b'\x96'*6) for _ in hist_positions]
        if will_write and mode!=4 and (flag&1 or status==6):
            i = int(mode==3)
            histories[i][2:4]=bytes((value,b))
            expected.extend(((hist_positions[i],1,value),(hist_positions[i]+1,1,b)))
        stores.clear()
        vm.emu_start(start|1,stop,count=200)
        finish(vm,stop,regs)
        if is_pair:
            out=bytes((value,b))+b'\x81'*10 if will_write else b'\x81'*12
            assert vm.mem_read(OUT,12)==out
            assert vm.mem_read(REQ,len(bank_pointer))==bank_pointer
            assert vm.mem_read(BANK+0x254,len(req))==req
            assert vm.mem_read(SP+0x30,4)==mode.to_bytes(4,'little')
        else:
            out=b'\x84'*4+((value+16*b).to_bytes(4,'little') if will_write else b'\x84'*4)+b'\x84'*4
            assert vm.mem_read(device_store-4,12)==out
            assert vm.mem_read(ip,len(req))==req and vm.mem_read(op,len(pair))==pair
            assert vm.mem_read(OBJECT+4,4)==DEV.to_bytes(4,'little')
        assert vm.mem_read(CFG,len(flags))==flags
        assert all(vm.mem_read(pos-2,6)==data for pos,data in zip(hist_positions,histories,strict=True))
        if observe:
            assert stores==expected,(hex(site),mode,word,flag,status,stores,expected)
        counts['returns']+=1
        counts['stores']+=len(expected)
        counts['preserved']+=not will_write
        digest.update(repr((mode,word,a,b,flag,status,out,tuple(map(bytes,histories)))).encode())
    return dict(counts=counts,sha256=digest.hexdigest()),seen


def setup(image, index):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instructions(ranges):
        result=set()
        for lo,hi in ranges:
            decoded=list(decoder.disasm(image[lo-BASE:hi-BASE],lo))
            assert sum(i.size for i in decoded)==hi-lo
            result.update(i.address for i in decoded)
        return result

    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    for address,value in SLOTS:
        assert unpack_from('<I',image,address-BASE)==(value,)
    assert tuple(image[FB-BASE:FB-BASE+6])==FALLBACK
    for start,raw in ((0x639a34dc,b'\x02\x02\x06\x02'),(0x639a3592,b'\x02\x02\x05\x02')):
        assert image[start-BASE:start-BASE+len(raw)]==raw
    uri=Path(index).resolve().as_uri()+'?mode=ro'
    with sqlite3.connect(uri,uri=True) as db:
        for entry,key,size,routes in ((CL,CL,444,CLASS_ROUTES),(PUB,PUB,186,PUB_ROUTES),
                                      (PAIR,0x639a3582,330,(PAIR_ROUTE,)),(RAMP,0x63d427aa,80,None)):
            assert db.execute('select va,size,region,origins from function where va in (?,?)',
                              (entry,key)).fetchall()==[(key,size,'code','prologue')]
            indexed=db.execute("select caller_va,site_va,kind from call_edge where callee_va in (?,?)",
                               (entry,key)).fetchall()
            measured=[(owner,site,'bl') for owner,_,site,*_ in routes] if routes else [
                (CL,0x639a3a38,'bl'),(CL,0x639a3aa2,'bl')]
            assert (sorted(indexed)==sorted(measured) if routes else set(measured)<=set(indexed)),indexed
            for _,site,_ in measured:
                op,=decoder.disasm(image[site-BASE:site-BASE+4],site)
                assert (op.mnemonic,op.op_str)==('bl',f'#{entry:#x}')
    return logical,instructions


def main(image_path,index_path):
    image=Path(image_path).read_bytes()
    logical,instructions=setup(image,index_path)
    rows={}
    profiles = ([('classification',f'{r[2]:#x}',classify,(image,r),CL_BODY) for r in CLASS_ROUTES]
        + [('publication',f'{r[2]:#x}',publications,(image,r),PUB_BODY) for r in PUB_ROUTES]
        + [('pair',f'{PAIR_ROUTE[2]:#x}',publications,(image,PAIR_ROUTE),PAIR_BODY)]
        + [('ramp',f'{r[1]:#x}',ramps,(image,r),RAMP_BODY) for r in RAMP_ROUTES]
        + [('ramp','direct',ramps,(image,None),RAMP_BODY)])
    for name,key,run,args,body in profiles:
        opts=dict(is_pair=name=='pair') if run is publications else {}
        observed,visited=run(*args,True,**opts)
        plain,no_visits=run(*args,False,**opts)
        assert observed==plain and not no_visits
        targets=instructions(body)
        clipped=(targets-visited)
        dead = {0x63d427c4,0x63d427ee}
        if name!='ramp':
            assert not clipped
        elif key=='direct':
            assert clipped==dead
        else:
            assert dead<=clipped
        print(name,key,len(targets),[hex(x) for x in sorted(clipped)],file=sys.stderr)
        rows.setdefault(name,{})[key]=dict(observed,ordinary_instructions=len(targets&visited),
                                           uncovered=list(map(hex,sorted(clipped))))
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,rows=rows),indent=2,sort_keys=True))


if __name__=='__main__':
    main(*sys.argv[1:])
```

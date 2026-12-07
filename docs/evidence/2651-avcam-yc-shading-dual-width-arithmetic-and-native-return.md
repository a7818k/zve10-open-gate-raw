# E2651 — YC dual-width shading arithmetic and native return

The original packer at `0x6398a4b0` takes the output object, selector pointer and two descriptors in `r0`–`r3`, with the lane at `[sp]`. For each descriptor, let `(a,b,c,d,e)` be its signed coefficient vector, `(w,h)` its dimensions, `S` signed low-32-bit reduction and `T(n,d)` signed division toward zero. With `x=S(a*w)` and `y=S(c*h)`, the constant is `S(e-T(S(b*w),128)-T(S(d*h),128)+T(S(x*w),16384)+T(S(y*h),16384))`. The slopes are `S(b-2*T(x,128))` and `S(d-2*T(y,128))`. Width B zero leaves B's horizontal slope equal to `bB` and keeps its vertical terms. Each lane stores `aA,cA,constantA,horizontalA,verticalA,constantB,horizontalB,verticalB` in index order `0,3,6,1,4,7,2,5`. The two square terms clamp to −256 through 255, both constants to −4096 through 4095 and all slopes to −2048 through 2047. At gate byte 5 and selectors 1–16, the clamp writes a flag before each halfword. Only an input outside its inclusive limits sets the flag.

When the bank copy bypasses, `r0` holds the signed clipped B constant or, if override bit 1 is set, the zero-extended halfword at `0x6441d848+0x12e`. When the copy runs, `r0` is the zero-extended halfword from the final packed object at +0x34 for selector 1, +0x38 for 3, 4, 10 and 11, or +0x3e for the other routed selectors. The override replaces all four lanes before the copy. [E2650](2650-avcam-yc-shading-dual-width-override-and-bank-publication.md) establishes the bank payload and copy order.

The stock subtype-one parent at `0x6398b5a0` calls through BLs `0x6398b76e` and `0x6398b796` for lanes 0 and 3. It passes widths `start>>2` and `(end-start)>>2`, a shared height and a shared vector restaged for each lane. The original unsigned checks admit `end==start`. The first return PC `0x6398b772` overwrites `r0` with the workspace pointer. At `0x6398b79a` the parent clears the two middle lanes and returns with the second packer's `r0`. With staged unity calibration and gate 4, the original calls yield `(0,89)` for widths 6/0 and height 32, `(4095,-4096)` for widths 1000/0 and height 3000, and `(2,83)` for widths 6/4 and height 32.

Each extraction completes 3,900 direct cases in each of two profiles and three native parent cases in each of three profiles, with a 15,000-instruction cap per segment. The observed profile verifies all 12 product and 12 quotient sites, signed wrapping, clip endpoints, ordered stores and 643 ordinary packer plus 44 clamp instruction starts. Hook-free runs verify complete output and native return. The [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) 1,860-byte row in `docs/avcam-map/linked-v4-decompiled-functions-2.jsonl` is the sole packer credit at topic `a77ed68e`. Its ordinary numerical contract supports DECOMPILED → SPEC_READY. The scope is offline execution with staged calibration and valid disjoint records, with intentional vector sharing in the stock caller. The out-of-range lane diagnostic, invalid geometry and alias cases, runtime calibration provenance, downstream consumption and physical behavior remain open.

## Reproduction

Save `shading_packer.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory. Save `shape.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory. Save `shading_dual_lane.py` from [E2649](2649-avcam-yc-shading-dual-width-unequal-positive-caller-returns.md) in the same directory. Save `yc_shading_dual_publication.py` from [E2650](2650-avcam-yc-shading-dual-width-override-and-bank-publication.md) in the same directory. Save `shading_dual_copy.py` from [E2650](2650-avcam-yc-shading-dual-width-override-and-bank-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_shading_dual_arithmetic; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_shading_dual_arithmetic.py` | `66d8ca7afce03eb2cbd10f9da39c42028f087137a8fc38a4faf6bca5def79625` |

## yc_shading_dual_arithmetic.py

```python
"""Verify the ordinary stock dual-width YC packer, including native r0."""
import sys

if not __debug__:
    raise SystemExit("Run with Python assertions enabled.")
sys.dont_write_bytecode = True

from hashlib import sha256
from importlib.metadata import version
from itertools import chain, product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from shading_dual_copy import GROUP_B, REPLACE_SOURCE, ROUTES
from shading_dual_lane import LIMITS, ORDER
from shading_packer import RAW, divide, s32
from yc_shading_dual_publication import (
    BANK, BASE, CAL, CLIP, ENTRY, FRAME, GATE, GRID, KNOT, LOCAL, MAP1, MAP2,
    OUT, OVERRIDE, PARENT, PUBLICATION, R, RANGES, RET, RO, SP, SRC, STACK,
    arm, bank_index, checked_image, identify, u,
)

PAGE = 4096
MASK = 2**32-1
CAP = 15000
SP_REG, PC, LR = arm.UC_ARM_REG_SP, arm.UC_ARM_REG_PC, arm.UC_ARM_REG_LR
DESC_A, DESC_B = SRC+0x100, SRC+0x140
COEFF_A, COEFF_B = SRC+0x180, SRC+0x1c0
DIRECT_CODE = ((CLIP,0x6398a46c),(0x6398a47c,0x6398a4a4),
               (ENTRY,0x6398a62c),(0x6398a630,0x6398a7b0),
               (0x6398a7be,0x6398a878),(0x6398a898,0x6398abde))
PACK_RETURNS = (0x6398b772,0x6398b79a)
# Order within each descriptor: a*w, c*h, b*w, d*h, (a*w)*w, (c*h)*h.
PRODUCT_CHECKS = (
    ((0x6398a4da,LR),(0x6398a504,R[2]),(0x6398a51e,R[0]),(0x6398a52c,R[0]),
     (0x6398a546,R[0]),(0x6398a55e,R[2])),
    ((0x6398a58e,R[0]),(0x6398a5b0,R[3]),(0x6398a5d2,R[0]),(0x6398a5ec,R[0]),
     (0x6398a5fe,R[0]),(0x6398a60e,R[3])),
)
# The last three quotients per descriptor are consumed as shifted operands.
QUOTIENT_CHECKS = (
    ((0x6398a4f4,R[2],0),(0x6398a512,R[11],0),(0x6398a530,R[10],0),
     (0x6398a546,R[11],7),(0x6398a56a,LR,14),(0x6398a56e,R[2],14)),
    ((0x6398a5a8,R[10],0),(0x6398a5c6,R[12],0),(0x6398a5e4,R[11],0),
     (0x6398a5f8,R[12],7),(0x6398a618,R[0],14),(0x6398a61c,R[3],14)),
)
DENOMINATORS = (128,128,128,128,16384,16384)
BASE_COEFF = ((-141,103,43,-57,-31),(117,-79,-39,53,29))
CANARY = tuple(0x9101+37*i for i in range(32))
SAVED = tuple(0x11220000+i for i in range(8))
FILL = b'\x96'*PAGE
BANK_FILL = b'\xa5'*PAGE


def model(coeff, width, height):
    a,b,c,d,e = coeff
    x,y = s32(a*width),s32(c*height)
    exact = (a*width,c*height,b*width,d*height,x*width,y*height)
    words = tuple(map(s32,exact))
    qx,qy,qb,qd,qxx,qyy = map(divide,words,DENOMINATORS)
    values = (s32(e-qb-qd+qxx+qyy),s32(b-2*qx),s32(d-2*qy))
    return exact,words,(qx,qy,qb,qd,qxx,qyy),values


def oracle(coeffs, dims):
    first,second = (model(c,*wh) for c,wh in zip(coeffs,dims,strict=True))
    raw = (coeffs[0][0],coeffs[0][2],*first[3],*second[3])
    clipped = tuple(max(-limit,min(limit-1,x)) for x,limit in zip(raw,LIMITS,strict=True))
    return (first,second),raw,clipped


def thresholds(limit):
    return (-limit-1,-limit,-limit+1,limit-2,limit-1,limit)


def quotient_inputs(denominator):
    d = denominator
    return (-2**31,-2**31+1,-d-1,-d,-d+1,-1,0,1,d-1,d,d+1,2**31-1)


def fixtures():
    for dims in (((768,3001),(732,3001)),((1500,4000),(500,4000)),
                 ((500,3000),(1000,2500)),((6,32),(0,32)),((1000,3000),(0,3000))):
        yield ("geometry",dims),BASE_COEFF,dims

    # Invert an odd dimension's multiplier modulo 2**32 to place each low word.
    dims = ((127,257),(129,255))
    for side,(w,h) in enumerate(dims):
        for slot,(field,factor,d) in enumerate(zip((0,2,1,3,0,2),(w,h,w,h,w*w,h*h),DENOMINATORS)):
            inv = pow(factor,-1,2**32)
            for target in quotient_inputs(d):
                coeffs = [list(c) for c in BASE_COEFF]
                coeffs[side][field] = s32(target*inv)
                assert model(coeffs[side],w,h)[1][slot] == target
                yield ("quotient",side,slot,target),coeffs,dims

    dims = ((127,257),(129,255))
    fields = ((0,0),(0,2),(0,4),(0,1),(0,3),(1,4),(1,1),(1,3))
    for slot,(side,field) in enumerate(fields):
        for target in thresholds(LIMITS[slot]):
            coeffs = [list(c) for c in BASE_COEFF]
            coeffs[side][field] = 0
            offset = oracle(coeffs,dims)[1][slot]
            coeffs[side][field] = s32(target-offset)
            assert oracle(coeffs,dims)[1][slot] == target
            yield ("clamp",slot,target),coeffs,dims

    for side,sign in product(range(2),(-1,1)):
        coeffs = [list(c) for c in BASE_COEFF]
        edge = 2**31-1 if sign>0 else -2**31
        w,h = dims[side]
        coeffs[side] = [0,-sign*128,0,-sign*128,edge]
        assert model(coeffs[side],w,h)[3][0]==s32(edge+sign*(w+h))
        yield ("constant-wrap",side,sign),coeffs,dims
        coeffs[side] = [-sign*128,edge,-sign*128,edge,0]
        assert model(coeffs[side],w,h)[3][1:]==(s32(edge+sign*2*w),s32(edge+sign*2*h))
        yield ("slope-wrap",side,sign),coeffs,dims


def make_vm(image, ranges, extra_ro=(), bank_pages=(), extra_scratch=()):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {p:5 for lo,hi in ranges for p in range(lo & -PAGE,hi,PAGE)}
    pages.update(dict.fromkeys((GATE & -PAGE,OVERRIDE & -PAGE,0x645a6000,
                               0x645a8000,0x645aa000,0x645ac000,*extra_ro),1))
    pages.update(dict.fromkeys(bank_pages,3))
    for page,perm in sorted(pages.items()):
        data = image[page-BASE:page-BASE+PAGE]
        assert len(data)==min(PAGE,BASE+len(image)-page) and data,hex(page)
        vm.mem_map(page,PAGE,perm)
        vm.mem_write(page,data)
    for page,perm in ((SRC,1),(OUT,3),(STACK,3),(RET,5),*extra_scratch):
        vm.mem_map(page,PAGE,perm)
    return vm


def start(vm, args):
    vm.mem_write(STACK,FILL)
    for reg,value in zip(R[4:12],SAVED,strict=True):
        vm.reg_write(reg,value)
    for reg,value in zip(R,args):
        vm.reg_write(reg,value)
    vm.reg_write(SP_REG,SP)
    vm.reg_write(LR,RET|1)


def run(vm, begin, end):
    try:
        vm.emu_start(begin|1,end,count=CAP)
    except u.UcError as error:
        raise AssertionError((hex(vm.reg_read(PC)),[hex(vm.reg_read(r)) for r in R[:4]],str(error))) from error
    assert vm.reg_read(PC)==end,(hex(vm.reg_read(PC)),[hex(vm.reg_read(r)) for r in R[:4]],"instruction cap")
    return vm.reg_read(R[0])


def check_abi(vm, source, stack_input=b''):
    assert vm.reg_read(SP_REG)==SP
    assert tuple(vm.reg_read(reg) for reg in R[4:12])==SAVED
    assert vm.mem_read(SRC,PAGE)==source
    assert vm.mem_read(STACK,1400)==FILL[:1400]
    assert vm.mem_read(SP,PAGE//2)==stack_input+FILL[:PAGE//2-len(stack_input)]


def replay_direct(image, observed):
    bank_pages = (PUBLICATION & -PAGE,(PUBLICATION & -PAGE)+PAGE)
    vm = make_vm(image,DIRECT_CODE,bank_pages=bank_pages)
    vm.mem_write(OVERRIDE+0x110,pack('<20H',*RAW))
    starts,checks,clamps,writes = set(),{},[],[]
    product_regs = {pc:reg for side in PRODUCT_CHECKS for pc,reg in side}
    quotient_regs = {pc:(reg,shift) for side in QUOTIENT_CHECKS for pc,reg,shift in side}

    def observe(cpu,pc,size,_):
        assert any(lo<=pc and pc+size<=hi for lo,hi in DIRECT_CODE),hex(pc)
        starts.add(pc)
        if pc in product_regs:
            checks["product",pc] = s32(cpu.reg_read(product_regs[pc]))
        if pc in quotient_regs:
            reg,shift = quotient_regs[pc]
            checks["quotient",pc] = s32(cpu.reg_read(reg)) >> shift
        if pc==CLIP:
            clamps.append((cpu.reg_read(R[0]),s32(cpu.reg_read(R[1])),
                           cpu.reg_read(R[2]),cpu.reg_read(LR)-5))

    def store(cpu,kind,addr,size,value,_):
        if not STACK<=addr<addr+size<=SP:
            writes.append((addr,size,value % (1 << (size*8))))

    if observed:
        vm.hook_add(u.UC_HOOK_CODE,observe)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    records,wraps = [],{(side,i):set() for side,i in product(range(2),range(6))}
    boundary = product(fixtures(),range(4),(4,5,6),(1,),(0,))
    matrix = product(((("routes",),BASE_COEFF,((6,32),(4,32))),),range(4),
                     (0,4,5,6,0x85),range(18),range(4))
    for (name,coeffs,dims),lane,gate,selector,flags in chain(boundary,matrix):
        expected,raw,values = oracle(coeffs,dims)
        assert coeffs[0]!=coeffs[1] and dims[0][0]>0 and dims[1][0]>=0
        source = bytearray(PAGE)
        pack_into('<I',source,0,selector)
        for descriptor,vector,c,(w,h) in zip((DESC_A,DESC_B),(COEFF_A,COEFF_B),coeffs,dims,strict=True):
            assert h>0
            pack_into('<3I',source,descriptor-SRC,vector,w,h)
            pack_into('<5i',source,vector-SRC,*c)
        vm.mem_write(SRC,bytes(source))
        vm.mem_write(GATE,bytes([gate]))
        vm.mem_write(OVERRIDE+0x140,bytes([flags]))
        vm.mem_write(OUT,pack('<32H',*CANARY)+FILL[64:])
        for page in bank_pages:
            vm.mem_write(page,BANK_FILL)
        start(vm,(OUT,SRC,DESC_A,DESC_B))
        lane_input = pack('<I',lane)
        vm.mem_write(SP,lane_input)
        checks.clear()
        clamps.clear()
        writes.clear()
        actual = run(vm,ENTRY,RET)
        check_abi(vm,source,lane_input)

        after = list(CANARY)
        after[8*lane:8*lane+8] = [v & 65535 for v in values]
        if flags & 2:
            after = [RAW[5*i+j] for i in range(4) for j in REPLACE_SOURCE]
        routed = gate==5 and 1<=selector<=16
        slot = 26 if selector==1 else 28 if selector in GROUP_B else 31
        if routed:
            returned = after[slot]
        else:
            returned = RAW[15] if flags & 2 else values[5] & MASK
        context = (name,lane,gate,selector,flags)
        assert actual==returned,(context,hex(actual),hex(returned))
        assert vm.mem_read(OUT,PAGE)==pack('<32H',*after)+FILL[64:],context

        flag_addr = None
        ignored = ()
        if routed:
            key = selector if selector in (1,16) else 3 if selector in GROUP_B else 2
            _,flag_off,copy_off,dim_off = ROUTES[key]
            flag_addr = PUBLICATION+flag_off
            ignored = ((PUBLICATION+copy_off,64),(PUBLICATION+dim_off,8))
        flag_values = tuple(int(raw[j]!=values[j]) for j in ORDER)
        bank_image = bytearray().join(vm.mem_read(page,PAGE) for page in bank_pages)
        expected_bank = bytearray(BANK_FILL*len(bank_pages))
        if routed:
            offset = flag_addr-bank_pages[0]
            pack_into('<I',expected_bank,offset,flag_values[-1])
            for addr,n in ignored:
                offset = addr-bank_pages[0]
                bank_image[offset:offset+n] = b'\xa5'*n
        assert bank_image==expected_bank,context

        if observed:
            terms = {}
            for side,(_,words,quotients,_) in enumerate(expected):
                terms.update({("product",pc):value for (pc,_),value in zip(PRODUCT_CHECKS[side],words,strict=True)})
                terms.update({("quotient",pc):value for (pc,_,_),value in zip(QUOTIENT_CHECKS[side],quotients,strict=True)})
            assert checks==terms,(context,checks,terms)
            assert clamps==[(SRC,raw[j],LIMITS[j].bit_length(),0x6398a634+lane*0x60+k*12)
                            for k,j in enumerate(ORDER)],(context,clamps)
            expected_writes = []
            numeric = [(OUT+16*lane+2*j,2,values[j]&65535) for j in ORDER]
            for i,write in enumerate(numeric):
                if routed:
                    expected_writes.append((flag_addr,4,flag_values[i]))
                expected_writes.append(write)
            assert writes[:len(expected_writes)]==expected_writes,(context,writes)
            for addr,n,_ in writes[len(expected_writes):]:
                replacement = flags & 2 and OUT<=addr and addr+n<=OUT+64
                assert replacement or any(b<=addr and addr+n<=b+m for b,m in ignored),context
        for side,(exact,words,_,_) in enumerate(expected):
            for i,(before,after_word) in enumerate(zip(exact,words,strict=True)):
                if before!=after_word:
                    wraps[side,i].add(after_word<0)
        records.append((context,coeffs,dims,expected,raw,values,actual))
    assert all(signs=={False,True} for signs in wraps.values()),wraps
    return records,starts


def replay_parent(image, profile):
    bank_pages = (PUBLICATION & -PAGE,(PUBLICATION & -PAGE)+PAGE)
    vm = make_vm(image,RANGES,extra_ro=(KNOT & -PAGE,CAL & -PAGE,0x63e63000,*(p for p,_ in RO)),
                 bank_pages=bank_pages,extra_scratch=((GRID,1),(MAP1,1),(MAP2,1),(BANK,1)))
    vm.mem_write(GRID,bytes((1,1,1,1))+bytes(8)+pack('<2I',MAP1,MAP2))
    for j,key in enumerate((29,28,31,30,33,32,35,34)):
        vm.mem_write(BANK+2*j,pack('<h',(-317,205,91,-129,177,-196,215,-234)[j]))
        vm.mem_write(MAP2+4*bank_index(key),pack('<I',BANK+2*j))
    for off in (0x32,0x88):
        vm.mem_write(KNOT+off,pack('<4H',100,200,300,400))
    vm.mem_write(CAL+0x1f3,bytes((40,180,90,240,240,90,180,40)))
    vm.mem_write(CAL+0x202,pack('<2H',300,100))
    calibration = ((113,-201,307,-415,-53),(-701,503,-389,277,129))
    vm.mem_write(OVERRIDE+0x110,pack('<20H',*(tuple(v&65535 for v in calibration[0])+RAW[5:15]+
                                               tuple(v&65535 for v in calibration[1]))))
    for address,data in ((CAL+0x26a,b'\0'),(CAL+0x1c7,bytes((113,0))),
                         (CAL+0x1fd,b'\0\0'),(CAL+0x200,b'\0\1'),(CAL+0x1d4,b'\0'),
                         (GATE,b'\x04'),(OVERRIDE+0x140,b'\x01')):
        vm.mem_write(address,data)
    handoffs,returns,endpoint = [],[],[]

    def capture_return(cpu):
        assert cpu.reg_read(SP_REG)==FRAME
        return s32(cpu.reg_read(R[0])),bytes(cpu.mem_read(OUT,64)).hex()

    def observe(cpu,pc,size,_):
        assert any(lo<=pc and pc+size<=hi for lo,hi in RANGES),hex(pc)
        if pc==0x6398b6d8:
            endpoint.append((cpu.reg_read(R[1]),cpu.reg_read(R[2])))
        if pc==ENTRY:
            out,src,a,b = (cpu.reg_read(reg) for reg in R[:4])
            handoffs.append((cpu.reg_read(LR)-5,out,src,a,b,
                             unpack('<3I',cpu.mem_read(a,12)),unpack('<3I',cpu.mem_read(b,12)),
                             unpack('<5i',cpu.mem_read(LOCAL,20)),unpack('<I',cpu.mem_read(FRAME,4))[0]))
        if pc in PACK_RETURNS:
            returns.append(capture_return(cpu))

    if profile=="observed":
        vm.hook_add(u.UC_HOOK_CODE,observe)
    records = []
    for width,second,height in ((24,0,32),(4000,0,3000),(24,16,32)):
        source = bytearray(PAGE)
        pack_into('<I',source,0,1)
        source[4] = 1
        source[8:12] = bytes([7]*4)
        pack_into('<3I',source,0x1c,width,height,width+second+16)
        pack_into('<2I',source,0x2c,width,height)
        pack_into('<I',source,0x40,width+second)
        pack_into('<H',source,0x9e,150)
        pack_into('<H',source,0xa2,150)
        source[0xdd:0xe1] = bytes([1]*4)
        pack_into('<I',source,0x130,GRID)
        vm.mem_write(SRC,bytes(source))
        vm.mem_write(OUT,pack('<32H',*CANARY)+FILL[64:])
        for page in bank_pages:
            vm.mem_write(page,BANK_FILL)
        start(vm,(OUT,SRC))
        desc_a,desc_b = (LOCAL,width//4,height),(LOCAL,second//4,height)
        dims = (desc_a[1:],desc_b[1:])
        predicted = bytearray(pack('<32H',*CANARY)+FILL[64:])
        expected_returns,expected_handoffs = [],[]
        for lane,coeff,site in zip((0,3),calibration,(0x6398b76e,0x6398b796),strict=True):
            resized = tuple(divide(v*113,255) for v in coeff[:4])+(coeff[4],)
            _,_,values = oracle((resized,resized),dims)
            pack_into('<8h',predicted,16*lane,*values)
            expected_returns.append((values[5],predicted[:64].hex()))
            expected_handoffs.append((site,OUT,SRC,FRAME+0x2c,FRAME+0x20,desc_a,desc_b,resized,lane))
        predicted[16:48] = bytes(32)
        predicted[0x68] = 0
        pack_into('<5H',predicted,0x6a,113,0,0,0,0)
        handoffs.clear()
        returns.clear()
        endpoint.clear()
        begin = PARENT
        if profile=="hook-free checkpoints":
            for end in PACK_RETURNS:
                vm.ctl_flush_tb()
                run(vm,begin,end)
                returns.append(capture_return(vm))
                begin = end
        vm.ctl_flush_tb()
        returned = s32(run(vm,begin,RET))
        if profile=="observed":
            assert endpoint==[(width,width+second)],endpoint
            assert handoffs==expected_handoffs,(handoffs,expected_handoffs)
        if profile!="hook-free":
            assert returns==expected_returns,(returns,expected_returns)
        assert returned==expected_returns[-1][0]
        check_abi(vm,source)
        assert vm.mem_read(OUT,PAGE)==predicted
        assert unpack('<3I',vm.mem_read(FRAME+0x2c,12))==desc_a
        assert unpack('<3I',vm.mem_read(FRAME+0x20,12))==desc_b
        assert all(vm.mem_read(page,PAGE)==BANK_FILL for page in bank_pages)
        records.append(dict(endpoints=(width,width+second),height=height,descriptors=dims,
                            handoffs=expected_handoffs,pack_returns=expected_returns,parent_r0=returned))
    return records


def main():
    if len(sys.argv)!=3:
        raise SystemExit(f"Usage: {Path(sys.argv[0]).name} IMAGE INDEX")
    path,index = map(Path,sys.argv[1:])
    assert u.__version__=="2.1.4" and version("capstone")=="5.0.9"
    identity = identify(index)
    expected_clips = {0x6398a634+lane*0x60+k*12 for lane,k in product(range(4),range(8))}
    with sqlite3.connect(index.resolve().as_uri()+'?mode=ro',uri=True) as db:
        inbound = db.execute("select caller_va,site_va from call_edge where callee_va=? and kind='bl'",
                             (ENTRY,)).fetchall()
        assert set(inbound)=={(PARENT,0x6398b76e),(PARENT,0x6398b796)}
        assert db.execute('select size from function where va=?',(CLIP,)).fetchall()==[(128,)]
        assert {site for site, in db.execute("select site_va from call_edge where caller_va=? and callee_va=? and kind='bl'",
                                           (ENTRY,CLIP))}==expected_clips
    image,parent_span,packer_span = checked_image(path)
    direct,starts = replay_direct(image,True)
    clean,_ = replay_direct(image,False)
    assert direct==clean
    decoder = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    ordinary = {ins.address for lo,hi in DIRECT_CODE for ins in decoder.disasm(image[lo-BASE:hi-BASE],lo)}
    assert starts==ordinary,(sorted(ordinary-starts),sorted(starts-ordinary))
    profiles = ("observed","hook-free","hook-free checkpoints")
    parent = replay_parent(image,profiles[0])
    assert parent==replay_parent(image,profiles[1])==replay_parent(image,profiles[2])
    print(json.dumps(dict(
        image=sha256(image).hexdigest(),index=identity,packer_span=packer_span,parent_span=parent_span,
        clamp_span=sha256(image[CLIP-BASE:ENTRY-BASE]).hexdigest(),unicorn=u.__version__,capstone=version("capstone"),
        cap=CAP,indexed_callers=sorted(inbound),clamp_sites=sorted(expected_clips),direct_cases=len(direct),
        direct_profiles=profiles[:2],parent_profiles=profiles,ordinary_instruction_starts=sorted(starts),
        direct_records=direct,parent_records=parent,
    ),separators=(',',':')))


if __name__=='__main__':
    main()
```

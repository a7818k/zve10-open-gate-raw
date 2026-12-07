# E2606 — Photometric vector length and coordinate rounding

The photographic routines use the same binary64 magnitude wrapper in three original call windows. In the two windows inside 0x63b6236c, the caller interprets both components as signed halfwords. A nonzero selector calls 0x63c019d8 at 0x63b62de2 or 0x63b62e92, takes the unsigned integral part of the binary64 result, and narrows it to a halfword. The caller stores the value in its stack word at +0x34 or +0x38. With selector zero, it sums the absolute values and narrows that sum. Two inputs of −32768 therefore give zero on the latter route.

The third call at 0x63af6db0 belongs to 0x63af6ce8. One prepared suffix at 0x63af6d5e forms the per-axis floor mean of the current and previous unsigned halfword coordinates. The other at 0x63af6d78 uses the previous coordinates directly. The resulting differences range from −32768 through 32767 or from −65535 through 65535 respectively. After magnitude returns, this caller converts the result to binary32, adds binary32 0.5, truncates to an unsigned integer and keeps its low halfword. Components 500 and 2450 produce 2501. Performing the addition in binary64 before truncation would produce 2500. Components 65535 and 443 give 1 after narrowing. The replay ends at 0x63af6dde before the threshold decision.

## Arithmetic and verification

For nonzero components in this integer domain the exponent gap is at most 16. The normal scaling blocks are bypassed. The kernel's two compensated expressions both reduce to the exact integer sum of squares. That sum is below 2^33 and the input values are exactly representable. An integer square-root oracle locates the two candidate binary64 results and compares the squared midpoint using integers. It then models the caller-specific conversions. The per-case checks distinguish the strict split at larger > 2 × smaller with (3,2), (4,2) and (5,2) and the swapped cases. Zero operands have separate checks for the dominance shortcut and the zero return.

On each stock extraction, 653 distinct pairs produced 2612 Euclidean samples, 1306 absolute-sum samples and 754 coordinate samples per profile. Observed runs check the genuine BLs, the paths inside the kernel, both square-root sites, and the restored stack pointer and preserved registers when the magnitude wrapper returns. A separate hook-free machine checks the arithmetic, destination and stack guards. Input state before each suffix is staged. Upstream coordinate production, selection before either suffix, and subsequent application behavior remain open.

The exact wrapper, kernel and square-root keys are 0x63c019d8 (252 indexed bytes), 0x63c01ad4 (646), and 0x63ab48e8 (600). All three have earlier DECOMPILED entries at 3f861ca7 and 2a64d01d. The integer photographic windows add no grade by themselves. [E2607](2607-avcam-binary64-vector-magnitude-kernel.md) and [E2608](2608-avcam-binary64-square-root-rounding-and-trial-equality.md) separately examine the numerical kernels over a wider domain.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in photometric_norms; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `photometric_norms.py` | `54a5d89a5cb3f4641476d5898c4c821ed5c3602377af0cae509c9e81953880c7` |

## photometric_norms.py

```python
"""Verify the two component norms stored in a stock photometric work frame."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from math import isqrt
from pathlib import Path
from random import Random
import sqlite3
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
FRAME, META, PARAM = 0x15010000, 0x15011000, 0x15012000
STACK = 0x15000000
SP = STACK + 0x800
WRAPPER, CORE, SQRT = 0x63c019d8, 0x63c01ad4, 0x63ab48e8
# start, original BL, first instruction after the store, output stack offset
WINDOWS = ((0x63b62dbe,0x63b62de2,0x63b62e08,0x34),
           (0x63b62e6e,0x63b62e92,0x63b62efa,0x38))
PAGES = (0x63af6000,0x63b62000,0x63c01000,0x63ab4000,0x63ac3000)
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))


def sqrt_bits(n):
    """Round sqrt(n) to binary64 by comparing squared integer midpoints."""
    if n == 0:
        return 0
    exponent = (n.bit_length() - 1) // 2
    scaled = n << (2 * (52 - exponent))
    mantissa = isqrt(scaled)
    cmp = 4 * scaled - (2 * mantissa + 1) ** 2
    mantissa += cmp > 0 or (cmp == 0 and mantissa % 2 == 1)
    return ((exponent + 1022) << 52) + mantissa


def pair64(vm, lo):
    return vm.reg_read(REG[lo]) | vm.reg_read(REG[lo+1]) << 32


def bits(x):
    return unpack("<Q",pack("<d",x))[0]


class Replay:
    def __init__(self, data, observed):
        vm = self.vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        self.observed = observed
        for page in PAGES:
            vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(page, data[page-BASE:page-BASE+4096])
        vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        for page in (FRAME,META,PARAM):
            vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_WRITE if page==META else 0))
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(arm.UC_ARM_REG_C1_C0_2,0xf << 20)
        vm.reg_write(arm.UC_ARM_REG_FPEXC,1 << 30)
        self.branches = set()
        if observed:
            for pc in (WRAPPER, CORE, SQRT, 0x63c019f0, 0x63c01c0c,
                       0x63c01c08, 0x63c01d16, 0x63c01a06, 0x63c01a72,
                       0x63c01b80, 0x63c01ba4, 0x63c01c82, 0x63c01c76, 0x63c01b48):
                vm.hook_add(u.UC_HOOK_CODE, self.observe, begin=pc, end=pc)
            for call in (0x63af6db0,*(w[1] for w in WINDOWS)):
                vm.hook_add(u.UC_HOOK_CODE, self.observe, begin=call+4, end=call+4)
            vm.hook_add(u.UC_HOOK_MEM_WRITE, self.store)

    def store(self, vm, access, addr, size, value, _):
        if self.call == 0x63af6db0 and addr in (META+0x33,SP,SP+4):
            self.writes.append((addr,size,value&((1<<(8*size))-1)))
        elif addr == SP+self.offset:
            self.writes.append((size,value))
        else:
            assert SP-0x200 <= addr < addr+size <= SP

    def observe(self, vm, pc, width, _):
        if pc in (WRAPPER,CORE):
            assert (pair64(vm,0),pair64(vm,2)) == (bits(self.x),bits(self.y))
            if pc==WRAPPER:
                self.saved_at_call=tuple(vm.reg_read(r) for r in (*REG[4:12],arm.UC_ARM_REG_SP))
            self.visits.append(pc)
        elif pc == SQRT:
            assert pair64(vm,0) == bits(self.x**2+self.y**2)
            self.visits.append(pc)
        elif pc in (0x63c019f0,self.call+4):
            assert pair64(vm,0) == self.result
            if pc==self.call+4:
                assert self.saved_at_call==tuple(vm.reg_read(r) for r in (*REG[4:12],arm.UC_ARM_REG_SP))
            self.visits.append(pc)
        else:
            self.branches.add(pc)
            self.path.append(pc)

    def check_path(self,enabled):
        small,large=sorted((abs(self.x),abs(self.y)))
        if not enabled:
            expected=[]
        elif not large:
            expected=[0x63c01b48]
        elif not small:
            expected=[0x63c01c76]
        elif large>2*small:
            expected=[0x63c01b80,0x63c01ba4,0x63c01c08,0x63c01c0c]
        else:
            expected=[0x63c01b80,0x63c01c82,0x63c01d16,0x63c01c0c]
        if enabled:
            expected.extend((0x63c01a06,0x63c01a72))
        assert self.path==expected,(self.x,self.y,self.path,expected)

    def run(self, window, x, y, selector):
        start,self.call,stop,self.offset = window
        self.x, self.y = x,y
        self.visits,self.writes,self.path=[],[],[]
        self.result = sqrt_bits(x*x+y*y)
        expected = (isqrt(x*x+y*y) if selector else abs(x)+abs(y)) & 0xffff
        vm = self.vm
        for i,reg in enumerate(REG):
            vm.reg_write(reg, 0x12340000 + i)
        vm.reg_write(REG[2],0x7e120000 | (y & 0xffff))
        vm.reg_write(REG[3],0xd8240000 | (x & 0xffff))
        vm.reg_write(REG[10],selector)
        vm.reg_write(arm.UC_ARM_REG_LR,0x11110001)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.mem_write(STACK,b"\xb7"*4096)
        vm.emu_start(start|1,stop,count=20000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(REG[i]) for i in range(4,12)] == [
            selector if i==10 else 0x12340000+i for i in range(4,12)]
        assert vm.mem_read(STACK,0x600)==b"\xb7"*0x600
        high = bytearray(b"\xb7"*0x800)
        high[self.offset:self.offset+4] = pack("<I",expected)
        assert vm.mem_read(SP,0x800) == high
        if self.observed:
            visits = [WRAPPER,CORE] + ([SQRT] if x and y else []) + [0x63c019f0,self.call+4]
            assert self.visits == (visits if selector else [])
            self.check_path(bool(selector))
            assert self.writes == [(4,expected)]
        return expected

    def coordinate_window(self, current, previous, mode):
        # The two original routes use a stored center or its mean with the current center.
        old_x, old_y = previous
        cur_x, cur_y = current
        target_x, target_y = previous if mode==3 else ((cur_x+old_x)//2,(cur_y+old_y)//2)
        dx,dy = target_x-cur_x,target_y-cur_y
        self.x,self.y = dy,dx
        self.call,self.offset = 0x63af6db0,-0x600
        self.result = sqrt_bits(dx*dx+dy*dy)
        f32 = lambda v: unpack("<f",pack("<f",v))[0]
        magnitude = unpack("<d",pack("<Q",self.result))[0]
        rounded = int(f32(f32(magnitude)+0.5)) & 0xffff
        self.writes,self.visits,self.path=[],[],[]
        vm=self.vm
        for i,reg in enumerate(REG):
            vm.reg_write(reg,0x12480000+i)
        vm.reg_write(REG[3],META)
        vm.reg_write(REG[4],FRAME)
        vm.reg_write(REG[6],cur_y)
        vm.reg_write(REG[7],cur_x|0xb3df0000)
        vm.reg_write(REG[11],PARAM)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.mem_write(FRAME+0x14c,pack("<HH",*previous))
        vm.mem_write(PARAM+0xa36,pack("<H",12345))
        vm.mem_write(META,b"\xe3"*4096)
        vm.mem_write(STACK,b"\xb7"*4096)
        vm.emu_start((0x63af6d78 if mode==3 else 0x63af6d5e)|1,0x63af6dde,count=20000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==0x63af6dde
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(REG[11])==rounded and vm.reg_read(REG[8])==12345
        assert vm.mem_read(STACK,0x600)==b"\xb7"*0x600
        assert vm.mem_read(SP,0x800)==pack("<ii",dy,dx)+b"\xb7"*0x7f8
        assert vm.mem_read(META,4096)==b"\xe3"*0x33+bytes([mode])+b"\xe3"*(4096-0x34)
        if self.observed:
            self.check_path(True)
            assert self.writes==[(META+0x33,1,mode),(SP,4,dy&0xffffffff),(SP+4,4,dx&0xffffffff)]
            assert self.visits==[WRAPPER,CORE]+([SQRT] if dx and dy else [])+[0x63c019f0,self.call+4]
        if mode==3 and (current,previous)==((0,0),(500,2450)):
            assert rounded==2501
        if mode==3 and (current,previous)==((65535,443),(0,0)):
            assert rounded==1
        return rounded


def main():
    image, index = map(Path,sys.argv[1:])
    data = image.read_bytes()
    assert len(data)==16674456 and sha256(data).hexdigest()==IMAGE_SHA256
    logical = verify_index(index)
    with sqlite3.connect(f"{index.resolve().as_uri()}?mode=ro",uri=True) as db:
        for key,size in ((WRAPPER,252),(CORE,646),(SQRT,600)):
            assert db.execute("SELECT size FROM function WHERE va=?",(key,)).fetchall()==[(size,)]
        assert db.execute("SELECT site_va FROM call_edge WHERE callee_va=? ORDER BY site_va",(WRAPPER,)).fetchall()==[(0x63af6db0,),(0x63b62de2,),(0x63b62e92,)]
        assert db.execute("SELECT site_va FROM call_edge WHERE callee_va=?",(CORE,)).fetchall()==[(0x63c019ec,)]
        for _,call,_,_ in WINDOWS:
            assert db.execute("SELECT caller_va,callee_va FROM call_edge WHERE site_va=?",(call,)).fetchall()==[(0x63b6236c,WRAPPER)]
    axes = (-32768,-32767,-30000,-4096,-257,-5,-4,-3,-2,-1,0,1,2,3,4,5,257,4096,30000,32766,32767)
    pairs = set(product(axes,repeat=2))
    rand = Random(2606)
    pairs.update((rand.randint(-32768,32767),rand.randint(-32768,32767)) for _ in range(192))
    for k in (1,7,8191):
        for a,b in ((3*k,4*k),(4*k,3*k)):
            for da,db in ((0,0),(-1,0),(1,0),(0,-1),(0,1)):
                if 0<=a+da<=32767 and 0<=b+db<=32767:
                    pairs.add((a+da,b+db))
    obs,ctl = Replay(data,True),Replay(data,False)
    digest=sha256()
    counts=Counter()
    for window,(x,y),selector in product(WINDOWS,sorted(pairs),(0,1,0x10000)):
        value=obs.run(window,x,y,selector)
        assert ctl.run(window,x,y,selector)==value
        counts["euclidean" if selector else "absolute_sum"]+=1
        digest.update(pack("<IhhII",window[1],x,y,selector,value))
    points=((0,0),(1,2),(2,1),(3,4),(500,2450),(10000,100),(65535,443),
            (32767,32768),(65535,65535),(17,65535),(65535,1))
    records=set(product(points,repeat=2))
    records.update(((rand.randrange(65536),rand.randrange(65536)),
                    (rand.randrange(65536),rand.randrange(65536))) for _ in range(256))
    for (current,previous),mode in product(sorted(records),(2,3)):
        value=obs.coordinate_window(current,previous,mode)
        assert ctl.coordinate_window(current,previous,mode)==value
        counts["coordinate"]+=1
        digest.update(pack("<4HBBH",*current,*previous,mode,0,value))
    assert obs.branches=={0x63c01c08,0x63c01d16,0x63c01a06,0x63c01a72}|{0x63c01c0c,0x63c01b80,0x63c01ba4,0x63c01c82,0x63c01c76,0x63c01b48}
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,unique_pairs=len(pairs),
        cases_per_profile=dict(counts),observed_core_sites=sorted(map(hex,obs.branches)),
        output_digest=digest.hexdigest()),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
```

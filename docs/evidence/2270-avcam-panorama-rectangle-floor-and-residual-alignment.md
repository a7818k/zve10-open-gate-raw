# E2270 — Panorama rectangle floor and residual alignment

The original panorama owner 0x638bcb38 contains a local two-axis rectangle preparation window. The native BL from 0x638bd9d0 at 0x638bda7c identifies the parent. E0782 verified its caller's diagnostic status boundary. This study follows only the parent's original arithmetic on positive extents and private local frame data. It executes neither the owner's first instructions nor its full return.

The exact 14-byte S9R helper 0x63d2afc0 executes the original unsigned divide at 0x635d9b28 and returns the low 16 bits of (n // unit) × unit. Here n is an unsigned word and unit is a positive unsigned word. The product is at most n. This helper's UXTH distinguishes it from E2265's full-word floor operation. For example, n=65,537 and unit=1 return 1. Membership verifies all nine original incoming BLs, including the two measured panorama calls at 0x638bcd4c and 0x638bcd56.

The parent probe enters the original 0x638bcd3c window with prepared live registers. The first two values are in r3 and in the low halfword of r1, with units in r2 and r11. The two positive extent terms are in r12 and r6, with a separate nonnegative pad term in r9. The instructions write the first aligned origin at SP+0x18, hold the second in r10, and keep the second-axis residual at SP+0x14. The original upward helper rounds the pad to the second unit and keeps that result in r8. If the second origin is zero and the pad is nonzero, the original overwrites the residual with rounded pad minus pad. The later upward helper calls align first origin plus first extent minus aligned origin and second residual plus second extent. The first aligned span is stored at SP+0x20 and the second remains in r0. The probe stops at 0x638bcdaa, before the next instruction consumes them.

Each stock extraction reproduces 295 full native returns from the floor helper and 4,320 original parent windows, including 648 with the zero-origin override. Parent fixtures use small positive extents, origins including zero, different units by axis, equality and nonmultiples, and in-range geometric sums. Direct helper fixtures distinguish full-word arithmetic from narrowed outputs and cover positive units both below and above the halfword boundary. The oracle verifies ordered divider operands, frame reads and writes, result registers, restored SP and preserved registers on complete returns, and both private stack guards.

The helper advances from UNMAPPED to SPEC_READY. The 2,376-byte parent advances from UNMAPPED to LOCATED for the continuous local geometry only. Prior shard notes and E0782 cite the original parent as report provenance without awarding it a function grade. E2254, E2261 and E2265 mention the helper as a supporting range or bound. No tag changes. In particular, the local window adds no report proof for the twelve-format seq_panoramaParallelStitch tag. The panorama MakerNote format identifies an error path, and seq_panoramaResize's success format is tied to an effect step whose numerical result remains unverified. The two existing tag limits remain open.

## Reproduction

Run from the repository root with assertions enabled, Capstone and Unicorn, and the corrected 58,144-entry SQLite index. Both independent ILCE-6400 v2.00 stock ORIL extractions are 16,674,456 bytes at base 0x635c6000 with SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e. Save the scripts together under PACKET and set AVCAM_INDEX to the image-matched index.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 92656712 7fc25853
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 92656712 7fc25853
```

Matching receipt SHA-256 is 86ca20cf48c7925d3613fc7a2e74c1624d90972900a695b06c810d35ff74489e.

### verify.py

```python
"""Verify the still-image halfword floor and local panorama geometry window."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FLOOR,CEIL,DIV=0x63d2afc0,0x63d2af9e,0x635d9b28
OWNER,START,STOP=0x638bcb38,0x638bcd3c,0x638bcdaa
CODE=((FLOOR,FLOOR+14),(CEIL,0x63d2afb0),(DIV,0x635d9d7a),(START,STOP))
STACK,RET=0x1d800000,0x1d900000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
U16,U32=0xffff,0xffffffff


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({lo&~4095 for lo,_ in CODE}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for lo,hi in CODE:
        vm.mem_write(lo,image[lo-BASE:hi-BASE])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    calls,writes,reads=[],[],[]

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (FLOOR,CEIL,DIV):
            calls.append((pc,cpu.reg_read(R[0]),cpu.reg_read(R[1])))

    def memory(cpu,kind,a,n,v,_):
        assert n==4 and not a%4
        if SP-8<=a<SP:
            return
        assert SP+4<=a<=SP+0x20
        if kind==u.UC_MEM_WRITE:
            writes.append((a-SP,v&U32))
        else:
            reads.append(a-SP)

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    seed=[0xe6758c10+i for i in range(13)]
    sentinel=bytes((103+i*31)%256 for i in range(4096))
    counts=Counter()
    digest=sha256()

    def run(entry,stop,regs,expected,want_reads,want_writes):
        vm.mem_write(STACK,sentinel)
        for reg,v in zip(R,regs,strict=True):
            vm.reg_write(reg,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        for log in (calls,writes,reads):
            log.clear()
        vm.emu_start(entry|1,stop,count=420)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert calls==expected and writes==want_writes and reads==want_reads,(calls,writes,reads)
        stack=bytearray(sentinel)
        for off,v in want_writes:
            pack_into("<I",stack,0x800+off,v)
        assert vm.mem_read(STACK,0x7f8)==stack[:0x7f8]
        assert vm.mem_read(SP,0x800)==stack[0x800:]
        digest.update(repr((entry,regs,calls,writes,reads,vm.reg_read(R[0]))).encode())

    for unit in (1,2,3,4,7,8,16,31,63,64,255,256,511,65535,65536,65537,0x80000000,U32):
        nums={0,1,2,0xffff,0x10000,0x10001,0x1ffff,0x80000000,U32}
        nums.update((unit*k+j)&U32 for k,j in product((1,2,7),(-1,0,1)))
        for n in sorted(nums):
            regs=seed.copy()
            regs[:2]=n,unit
            run(FLOOR,RET,regs,[(FLOOR,n,unit),(DIV,n,unit)],[],[])
            assert vm.reg_read(R[0])==(n//unit*unit)&U16
            assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
            counts["floor_returns"]+=1

    for x,y,width,height,pad,(ax,ay) in product((0,1,7,14,31,64),(0,1,9,15,32),
            (1,17,128),(1,9,96),(0,1,5,16),((2,4),(8,16),(16,8),(3,7))):
        regs=seed.copy()
        for reg,value in ((3,x),(1,y),(12,width),(6,height),(9,pad),(2,ax),(11,ay)):
            regs[reg]=value
        fx=x//ax*ax
        fy=y//ay*ay
        up_pad=((pad+ay-1)//ay*ay)&U16
        residual=y-fy
        trace=[(FLOOR,x,ax),(DIV,x,ax),(FLOOR,y,ay),(DIV,y,ay),
               (CEIL,pad,ay),(DIV,pad+ay-1,ay)]
        writes=[(0x10,y),(8,ax),(4,x),(0xc,width),(0x18,fx),(0x14,residual)]
        if y==0 and pad:
            residual=up_pad-pad
            writes.append((0x14,residual))
            counts["zero_origin_pad_adjustment"]+=1
        ax_n=x+width-fx
        ay_n=residual+height
        ax_up=(ax_n+ax-1)//ax*ax
        ay_up=(ay_n+ay-1)//ay*ay
        trace += [(CEIL,ax_n,ax),(DIV,ax_n+ax-1,ax),(CEIL,ay_n,ay),(DIV,ay_n+ay-1,ay)]
        writes.append((0x20,ax_up))
        run(START,STOP,regs,trace,[0x10,0x10,0x10,8,4,0xc,0x18,0x14],writes)
        assert (vm.reg_read(R[0]),vm.reg_read(R[8]),vm.reg_read(R[10]))==(ay_up,up_pad,fy)
        assert vm.reg_read(R[9])==(residual if y==0 and pad else pad)
        counts["parent_windows"]+=1
    print(json.dumps(dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest()),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    verify(stock(sys.argv[1]))
```

### membership.py

```python
"""Confirm local panorama geometry ownership and frozen non-credit mentions."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CEIL,DIV,FLOOR,OWNER,SHA,START,STOP,stock

CALLS={
    FLOOR:((0x638bcd4c,OWNER),(0x638bcd56,OWNER),(0x638bd116,OWNER),(0x638bd120,OWNER),
           (0x63d2aa74,0x63d2aa2c),(0x63d2aa90,0x63d2aa2c),(0x63d2aaa2,0x63d2aa2c),
           (0x63d2add4,0x63d2aca6),(0x63d2adea,0x63d2aca6)),
    OWNER:((0x638bda7c,0x638bd9d0),),
}
SHARD_A="docs/avcam-map/shards/S2A_mode_sequencer.json"
SHARD_R="docs/avcam-map/shards/S9R_residue.json"
OWNER_MENTIONS={SHARD_A,SHARD_R,"docs/evidence/0782-avcam-panorama-and-image-fill-diagnostics.md"}
FLOOR_MENTIONS={
    "docs/evidence/2254-avcam-still-image-size-and-quality-retry.md",
    "docs/evidence/2261-avcam-still-image-rectangle-rounding.md",
    "docs/evidence/2265-avcam-still-image-block-count-and-descriptor.md",
}


def check(path,index,*refs):
    image=stock(path)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=md.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    assert op(FLOOR+4)==("bl",f"#{DIV:#x}") and op(FLOOR+10)==("uxth","r0, r0")
    assert op(FLOOR+12)==("pop","{r4, pc}")
    assert op(START)==("mov","r0, r3")
    assert op(STOP)==("ldrh","r3, [r4, #0x1c]")
    for pc in (0x638bcd6a,0x638bcd98,0x638bcda6):
        assert op(pc)==("bl",f"#{CEIL:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size in ((FLOOR,14),(OWNER,2376)):
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,parent,"bl") for site,parent in CALLS[va]]
            assert all(op(site)==("bl",f"#{va:#x}") for site,_ in CALLS[va])
        assert not db.execute("SELECT 1 FROM function WHERE va=?",(CEIL,)).fetchall()
    refs=refs or ("92656712",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert not set(CALLS).intersection(int(str(r["va"]),0) for r in map(json.loads,raw.splitlines()))
        for va in CALLS:
            hit=subprocess.run(["git","grep","-il",f"{va:x}",ref,"--","docs/evidence","docs/map/sources",
                                "docs/avcam-map/shards"],capture_output=True,text=True)
            assert not hit.stderr and hit.returncode in (0,1)
            paths={line.split(":",1)[1] for line in hit.stdout.splitlines()}
            assert paths==OWNER_MENTIONS if va==OWNER else paths<=FLOOR_MENTIONS
        content=subprocess.check_output(["git","show",f"{ref}:{SHARD_A}"],text=True)
        tags={r["tag"]:(r["state"],r["strings"]) for r in json.loads(content)["items"]["tags"]}
        assert tags["seq_panoramaParallelStitch"]==("LOCATED",12)
        assert tags["seq_makePanoramaMakerNoteData"]==("UNMAPPED",1)
        assert tags["seq_panoramaResize"]==("UNMAPPED",2)
    print(json.dumps(dict(image=SHA,shard="S9R",entries=[hex(a) for a in CALLS],
                          index_sizes=[14,2376],refs=refs),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    check(*sys.argv[1:])
```

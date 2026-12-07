# E1985 — Crop adapter entry and shared input record

The pinned ILCE-6400 v2.00 ORIL is 16,674,456 bytes at 0x635c6000 with
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected 58,144-function index lists a 116-byte S9R prologue
candidate at 0x63cd08fc. The preceding builder returns at 0x63cd08f6.
The next Thumb instruction at 0x63cd08fa copies r0 to r3 and falls
through to the push at 0x63cd08fc. The instructions through the
adapter return at 0x63cd0910 constitute a 24-byte interval starting
at 0x63cd08fa. The prologue heuristic starts two bytes into it and
includes subsequent instruction blocks beyond the return.

E1941 verified the outgoing call at 0x63cd090c to the separately
graded builder at 0x63cd0866. E1945 used 0x63cd08fc as the exclusive
end of an earlier code window. The index has no incoming call for
either candidate start. There is no accepted witness to a distinct
entry at 0x63cd08fc. The prior proposal for that row is withdrawn.
This packet contributes **zero dashboard credit**.

## Complete original replay

From 0x63cd08fa, the adapter takes one aligned readable source record
in r0 and an aligned writable 32-byte output in r1. An independent
readable record filled with a distinct canary is passed in r3. The
original instruction overwrites r3, and no access to the decoy
occurs. The replay asserts these four ordered word reads from the
single source:

| Offset | Native operand |
| ---: | --- |
| 0x70 | Variant |
| 0x194 | Input width |
| 0x60 | Mode |
| 0x198 | Input height |

The adapter passes mode, variant, width and height in r0–r3 and the
output pointer as the fifth argument to the original builder. The
admitted positive dimensions keep scaled width at most 65,536 and
scaled height plus two within u16. In modes 3 and 4, variant zero
chooses scale factors (20,3) and a nonzero variant chooses (14,1).
Both routes write flag zero. Otherwise the factors are (21,2) for
modes 6 or 8 or variant 1, and (12,6) for the remaining combinations.
Those routes write flag one. The selectors use full-word comparisons.

For scaled width w and height h, the ordered output fields are
`[((w−1)<<16)+h+2, 0, ((w−1)<<16)+h−1, 0, ((w−1)<<16)+h−1, phase, flag, 0]`.
The sixth word, phase, is zero for flag zero, and
`((w−3)<<16)+h+2` for flag one. Actual store order is
+0, +4, +12, +8, +16, +24, +28, +20. The native return preserves SP and
r4–r11. It leaves the residual entry SP minus 44 in r0, the output
pointer in r1 and r2, and the incoming r2 word in r3. No use of the
residual address is attributed to a caller.

The verifier separately enters the indexed interior at 0x63cd08fc
with a prepared split-source fixture. That experiment supplies mode
through r0 and the other three fields through r3 to explain the
earlier misleading result. It is purely an interior replay, with
different verified source addresses and no independent function claim.

Across 480 runs per start, both original executions produce identical
output values when their inputs encode the same fields. Each group
checks 3,840 actual ordered stores and exact native returns. The two
independent stock extractions produce byte-identical receipts, SHA-256
`403fed0c0a702754c91947572e88eaf3626d860a69b74d96a7a90fe0e6ab4f49`.
The APS-C, frame-size and view-angle grades remain unchanged.
Original caller entry selection and runtime source producers remain open.

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected first-party
index. Save the two Python blocks in the directory named by `PACKET` and run from the repository root.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay the original geometry-record adapter and its stock crop builder."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FULL, INDEXED, BUILD=0x63cd08fa,0x63cd08fc,0x63cd0866
RET, STACK, MODE, SOURCE, OUT=(0x10000000+i*4096 for i in range(5))
SP=STACK+2048
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12))
SAVED=tuple(0xa7710000+i for i in range(8))
CODE=((FULL,0x63cd0912),(BUILD,0x63cd08fa),(0x63cd07e4,0x63cd0846),
      (0x635d9b28,0x635d9d7a),(0x635d9d84,0x635d9d9e))

ORDER=(0,4,12,8,16,24,28,20)
MASK=(1<<32)-1


def model(mode, variant, width, height):
    if mode in (3,4):
        scale_x,scale_y,flag=(14,1,0) if variant else (20,3,0)
    elif mode in (6,8) or variant==1:
        scale_x,scale_y,flag=(21,2,1)
    else:
        scale_x,scale_y,flag=(12,6,1)
    w=width*scale_x
    h=height*scale_y
    last=w-1
    shifted=(((w-3)<<16)+h+2) if flag else 0
    # The admitted positive width ensures a flagged period of at least 12.
    return tuple(x&MASK for x in ((last<<16)+h+2,0,(last<<16)+h-1,0,
                                  (last<<16)+h-1,shifted,flag,0))


def replay(image,entry,mode,variant,width,height):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({page for lo,hi in CODE for page in range(lo&~4095,(hi+4095)&~4095,4096)}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (MODE,SOURCE):
        vm.mem_map(page,4096,u.UC_PROT_READ)
    for page in (STACK,OUT):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    source=bytearray(0x19c)
    pack_into("<I",source,0x70,variant)
    pack_into("<II",source,0x194,width,height)
    pack_into("<I",source,0x60,mode)
    if entry==FULL:
        vm.mem_write(MODE,bytes(source))
        # Incoming r3 points to an independent, inconsistent private record.
        vm.mem_write(SOURCE,bytes([0x6e])*len(source))
        active=MODE
    else:
        vm.mem_write(SOURCE,bytes(source))
        vm.mem_write(MODE+0x60,pack("<I",mode))
        active=SOURCE
    expected_reads=((active+0x70,4),(active+0x194,4),(MODE+0x60,4),(active+0x198,4))
    vm.mem_write(OUT,bytes([0xc7])*48)
    output=OUT+8
    inputs=(MODE,output,0x4aac9b33,SOURCE)
    for reg,value in zip(R,(*inputs,*SAVED)):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes,builder=[],[],[]

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==BUILD:
            stack=cpu.reg_read(arm.UC_ARM_REG_SP)
            builder.append((tuple(cpu.reg_read(r) for r in R[:4]),stack,bytes(cpu.mem_read(stack,4))))

    def memory(cpu,kind,addr,n,value,_):
        if SP-128<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert (addr,n) in expected_reads,(hex(addr),n)
            reads.append((addr,n))
        else:
            assert n==4 and addr-output in ORDER,(hex(addr),n)
            writes.append((addr-output,value&MASK))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=500)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(vm.reg_read(r) for r in R[4:])==SAVED
    assert tuple(vm.reg_read(r) for r in R[1:4])==(output,output,inputs[2])
    assert vm.reg_read(R[0])==SP-44
    assert reads==list(expected_reads)
    assert builder==[((mode,variant,width,height),SP-16,pack("<I",output))]
    words=model(mode,variant,width,height)
    assert writes==[(off,words[off//4]) for off in ORDER]
    assert vm.mem_read(OUT,48)==bytes([0xc7])*8+pack("<8I",*words)+bytes([0xc7])*8
    return [mode,variant,width,height,list(words),SP-44]


def main():
    assert __debug__
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    fixtures=list(product((*range(12),0x103,0x104,0x106,0x108),
                  (0,1,2,0x100,0x101),((1,1),(8,5),(32,27),(160,90),(300,400),(3000,1000))))
    groups={hex(entry):[replay(image,entry,mode,variant,w,h)
                         for mode,variant,(w,h) in fixtures] for entry in (FULL,INDEXED)}
    assert groups[hex(FULL)]==groups[hex(INDEXED)]
    print(json.dumps({"image_sha256":SHA,"native_returns":sum(map(len,groups.values())),
                      "ordered_stores":8*sum(map(len,groups.values())),"cases":groups},separators=(",",":")))



if __name__=="__main__":
    main()
```

### membership.py

```python
"""Check exact arithmetic membership, stock calibration edges, source context and overlap."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS={0x63cd08fc:116}
BL=((0x63cd090c,0x63cd08fc,0x63cd0866),)


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    with shards._connect(index) as db:
        data=shards._signals(db)
        owner=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for address,size in ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(address,)).fetchall()==[
                (size,"code","prologue")]
            assert owner.get(address,"9R")=="9R"
        assert not db.execute("SELECT 1 FROM call_edge WHERE callee_va IN (?,?)",(0x63cd08fa,0x63cd08fc)).fetchone()
        assert not db.execute("SELECT 1 FROM function WHERE va=?",(0x63cd08fa,)).fetchone()
        assert insn(0x63cd08f6)==("pop.w","{r0, r1, r2, r3, r4, r5, r6, r7, r8, pc}")
        assert insn(0x63cd08fa)==("mov","r3, r0")
        assert insn(0x63cd08fc)==("push","{r0, r1, r2, lr}")
        assert insn(0x63cd0910)==("pop","{r1, r2, r3, pc}")
        for site,caller,target in BL:
            assert insn(site)==("bl",f"#{target:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'",
                              (site,caller,target)).fetchone()
    matcher=re.compile(r"(?<!\w)(?:"+"|".join(s for va in ROWS for s in (hex(va),str(va)))+r")(?!\w)",re.I)
    for path in prior:
        assert not matcher.search(path.read_text()), f"possible address overlap in {path}"
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "indexed_rows":{hex(va):size for va,size in ROWS.items()},
            "outgoing_bl":[hex(site) for site,_,_ in BL],"indexed_incoming":0,"whole_start":"0x63cd08fa","scoreboard_delta":0,"overlap_inputs":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```

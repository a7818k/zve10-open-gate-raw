# E2001 — Panorama callback arguments and saved-result consumers

The official ILCE-6400 v2.00 updater yields the flat ORIL image at `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E1809 established the incoming result writes and the condition that selects each tag's only diagnostic. This replay follows the original caller-side pointer setup, distinguishes the three local return paths, and checks two downstream consumers of the saved first word.

| S2A tag | Caller evidence | Local result handling |
| --- | --- | --- |
| `seqSRotateCallBack` | At `0x638be640` the caller stores `0x638bcaa5` at stack +8 and calls `0x63d2a99e`. | After the preceding operations succeed, `0x638be672` reads the first saved word at `0x6432e5ec`. Zero takes the next processing branch. Nonzero is forwarded in r1. |
| `seqStitchCallBack` | At `0x638bd876` the caller stores `0x638bcad5` at stack +16 and calls `0x63d2a9b2`. | `0x638bd8b6` reads the saved word at `0x6432e8d8`. Value `0x40` bypasses the report. Otherwise the downstream call receives `0x400000` and either the saved word or `0x20` when any bit of mask `0x81` is set. |
| `seqClippingDecCallback` | `0x638bdbd2` puts `0x638bcb05` at stack +8. The original BL at `0x638bdbdc` enters `0x638bd480`. | The original callee reads halfwords at record offsets +0x1c, +0x1e, +0x24 and +0x26. At the first zero it loads the pointer from its adjusted stack +0x58 and invokes the callback. The callback stores the record pointer and zero at `0x6432e5d8/0x6432e5dc` before its first external call. |

All four zero-position fixtures in the clipping row begin before the caller places the callback on the stack. The verifier checks each ordered prefix of dimension reads, the indirect call and both stores in one execution. With all four dimensions positive the original branch reaches `0x638bd4ae` before any callback store. The stop is the start of further processing.

The post-call fixtures supply independent return words to the instructions that test the helper's result. On zero all three callbacks restore their frame and return zero. Rotation and stitch call the logger on nonzero and return zero if it returns. Clipping restores the caller's return address and tail-branches to the logger, whose own return value remains open. The named tags retain their LOCATED grade. Rotation and stitch pointer staging stops at callee entry; their consumer fixtures begin with prepared saved results. Runtime dispatch, external services, JPEG decoding and image output remain open.

## Reproduction

Save the verifier below as `verify.py`. Use Python with Unicorn 2.1.4 and point each image variable to one independent stock extraction.

```sh
python verify.py "$ORIL_IMAGE" > first.json
python verify.py "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
```

Both 48-case receipts have SHA-256 `1a7e82c1fa7eaf0273e7e3109a3dd42dc09576443e03ca806dc60f8177631d41`. The fixtures run original instructions up to the stated boundaries and use separate scratch records for the prepared local states.

### verify.py

```python
"""Replay stock panorama callback handoffs, local returns and consumption."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, RECORD, RETURN = 0x17000000, 0x17001000, 0x17002000
SP = STACK + 0x800
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
NEXT, LOG = 0x635dd27c, 0x638bb910
ROWS = (
    ("seqSRotateCallBack", 0x638bcaa4, 0x638bcaba, 0x638bcac6, 0x63f09588, 0x6432e5ec, 1),
    ("seqStitchCallBack", 0x638bcad4, 0x638bcaec, 0x638bcaf8, 0x63f095aa, 0x6432e8d8, 2),
    ("seqClippingDecCallback", 0x638bcb04, 0x638bcb1c, 0x638bcb2c, 0x63f095cb, 0x6432e5d8, 2),
)

def run(image, start, stop, spans, regs=None, words=None, globals_=(), halfwords=None):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    rx = {q for lo, hi in spans for q in range(lo & ~4095, (hi+4095) & ~4095, 4096)}
    # ADR/LDR look forwards to these original literal pools.
    for p in rx | {0x638be000}:
        vm.mem_map(p, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(p, image[p-BASE:p-BASE+4096])
    for p in {STACK,RECORD} | {a & ~4095 for a in globals_}:
        vm.mem_map(p, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(p, bytes([0xa5])*4096)
    for addr,val in (words or {}).items():
        vm.mem_write(addr, pack("<I", val))
    for addr,val in (halfwords or {}).items():
        vm.mem_write(addr, pack("<H", val))
    for i,r in enumerate(R):
        vm.reg_write(r,(regs or {}).get(i,0x12340000+i))
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    visited, reads, writes = [], [], []
    def code(m,pc,size,_):
        assert any(lo <= pc < pc+size <= hi for lo,hi in spans), hex(pc)
        visited.append(pc)
    def access(m,kind,a,n,v,_):
        if kind == u.UC_MEM_WRITE:
            writes.append((a,n,v & (2**(8*n)-1)))
        else:
            reads.append((a,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(start|1,stop,count=100)
    assert visited and vm.reg_read(arm.UC_ARM_REG_PC)==stop, (hex(start),hex(stop))
    return vm,visited,reads,writes

def verify(image):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    totals=Counter()
    for tag,entry,post,ret,fmt,field,count in ROWS:
        assert image.count(f"[{tag}]".encode())==1
        assert image[fmt-BASE:].split(b"\0",1)[0]==f"[{tag}] ercd: 0x%08x".encode()
        for a,b in ((0,0),(0x40,11),(0x81,2),(0xa1234567,0x89abcdef)):
            _,_,_,w=run(image,entry,NEXT,[(entry,post)],{0:a,1:b},globals_=[field])
            assert [(p,n,v) for p,n,v in w if p>=BASE]==[(field+4*i,4,v) for i,v in enumerate((a,b)[:count])]
            totals["callback result stores"]+=1
        frame={SP:0xbbaa7051,SP+4:RETURN|1}
        for status in (0,1,0x80000001,0xffffffff):
            stop=LOG if status else RETURN
            m,pcs,_,w=run(image,post,stop,[(post,ret+4)],{0:status},frame)
            assert not [t for t in w if t[0]>=BASE]
            if status:
                assert [m.reg_read(r) for r in R[:2]]==[fmt,status]
                expected_lr=RETURN|1 if count==2 and tag=="seqClippingDecCallback" else ret|1
                assert m.reg_read(arm.UC_ARM_REG_LR)==expected_lr
            else:
                assert m.reg_read(R[0])==0 and m.reg_read(arm.UC_ARM_REG_SP)==SP+8
            totals["callback return or log edge"]+=1
        if tag!="seqClippingDecCallback":
            for logger_result in (0,0xf0302010):
                m,_,_,_=run(image,ret,RETURN,[(ret,ret+4)],{0:logger_result},frame)
                assert m.reg_read(R[0])==0 and m.reg_read(arm.UC_ARM_REG_SP)==SP+8
                totals["after logger returns"]+=1

    rotate,stitch,clip=(row[1] for row in ROWS)
    # Replayed caller windows. Stop as each original BL enters its callee.
    setups=(
      (0x638be63a,0x638be648,0x63d2a99e,{4:RECORD},{RECORD:17},8,rotate),
      (0x638bd86c,0x638bd87e,0x63d2a9b2,{}, {SP+0x98:19,SP+0xfc:23},16,stitch),
      (0x638bdbc0,0x638bdbe0,0x638bd480,{}, {},8,clip),
    )
    for start,end,callee,regs,words,slot,cb in setups:
        m,pcs,_,w=run(image,start,callee,[(start,end)],regs,words)
        assert (SP+slot,4,cb|1) in w and pcs[-1]==end-4
        assert unpack("<I",m.mem_read(SP+slot,4))[0]==cb|1
        totals["callback pointer staged at callee entry"]+=1
    dimensions = (0x1c,0x1e,0x24,0x26)
    for missing in range(5):
        fields={RECORD+p:int(i!=missing) for i,p in enumerate(dimensions)}
        # Trace the original caller BL, callee frame setup and indirect BLX in one run.
        m,pcs,reads,w=run(image,0x638bdbc0,NEXT if missing<4 else 0x638bd4ae,[(0x638bdbc0,0x638bdbe0),(0x638bd480,0x638bd4ae),(clip,0x638bcb12)],
                            {7:RECORD-0x24},globals_=[0x6432e5d8],halfwords=fields)
        assert [(a,n) for a,n in reads if RECORD<=a<RECORD+4096]==[(RECORD+p,2) for p in dimensions[:missing+1]]
        if missing==4:
            assert 0x638bd4aa not in pcs and (SP+8,4) not in reads
            assert not [t for t in w if t[0]>=BASE]
            totals["all dimensions nonzero control"]+=1
            continue
        assert 0x638bd4aa in pcs and (SP+8,4) in reads
        assert [(p,n,v) for p,n,v in w if p>=BASE]==[(0x6432e5d8,4,RECORD),(0x6432e5dc,4,0)]
        totals["clipping caller through callback stores"]+=1
    for status in (0,1,0x40,0x80,0x81,0xfffffffe):
        dest=0x638be67a if status==0 else 0x638be696
        m,_,r,w=run(image,0x638be66e,dest,[(0x638be66e,0x638be67a)],words={0x6432e5ec:status},globals_=[0x6432e5ec])
        assert (0x6432e5ec,4) in r and not w
        if status: assert m.reg_read(R[1])==status
        dest=0x638bd8dc if status==0x40 else 0x63d2af70
        m,_,r,w=run(image,0x638bd8b2,dest,[(0x638bd8b2,0x638bd8da)],words={0x6432e8d8:status},globals_=[0x6432e8d8])
        assert (0x6432e8d8,4) in r and not w
        if status!=0x40: assert [m.reg_read(v) for v in R[:2]]==[0x400000,0x20 if status & 0x81 else status]
        totals["original consumers of saved result"]+=2
    return {"image_sha256":SHA,"cases":sum(totals.values()),"observations":dict(totals)}

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

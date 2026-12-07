# E2228 — Astra independent-axis Q10 rectangle scaling

The stock ILCE-6400 v2.00 index assigns the original Thumb
entry `0x63db212c` one 272-byte S9R row. Three direct original
BLs reach it. E1998's `CalcSdevOutSize` owner at `0x63b1e5f4`
calls geometry thunk `0x63db2124` at `0x63b1e6bc`. That thunk
branches to the E2034 geometry routine at `0x63b34304`, which
calls this scaler at `0x63b3438c`. The other two calls are
`0x63b34452` and `0x63b344e0` in `0x63b343b0`. E1998 and E2034
previously exercised this scaler as a dependency. Neither gave
it separate function credit. The indexed 272 bytes include
adjacent instructions after the real return at `0x63db2182`.

## Numerical contract

r0 points to the unsigned reference width and height halfwords.
r1 points to the source rectangle's four unsigned halfwords in
width, height, x, y order. Registers r2 and r3 supply the desired
width and height. The pointer word at incoming SP selects a
writable eight-byte output. The admitted inputs have positive
unsigned-halfword reference and desired dimensions, a positive
rectangle within the reference bounds, and aligned disjoint
private records.

Let (g_x = \lfloor 1024 W_{out}/W_{ref}\rfloor) and
(g_y = \lfloor 1024 H_{out}/H_{ref}\rfloor). The original loads
the two reference halfwords separately and executes the
stock signed divider twice with nonnegative products and
positive divisors. Each rectangle field v is transformed to
`floor((v × g + 512)/1024)`, using the gain for its own axis.
A half tie rounds upward. The original writes four halfwords
at output offsets +0,+2,+6,+4 in that order. Native r0 contains
the full scaled y coordinate. SP and r4–r11 are restored.

Both extractions reproduce 108 full returns with 432 ordered
stores and 24 half-tie fields. The cases distinguish horizontal
and vertical ratios, expansion and reduction, full-reference
and edge-touching rectangles, an exact unity mapping and 24
zero quantized gains despite positive extents. The replay checks
the argument widths and read order, both divider calls, the full
destination and canaries, and the real return.

Only the exact scaler advances from UNMAPPED to SPEC_READY for
the stated ordinary arithmetic. The larger Astra owner and its
tag remain at their prior grades. The original call at
`0x63b1e6ec` to `0x63767ca8` still separates E1998's geometry
window from the success-only 14-field publication. This replay
does not run that callee or supply its result. Zero reference
extents, physical geometry application and other owners stay
outside this proof.

## Reproduction

Use Unicorn 2.1.4, Capstone distribution 5.0.9 (module 5.0.7)
and the corrected 58,144-row SQLite index. Both stock
ILCE-6400 v2.00 extractions are 16,674,456 bytes at base
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Save both scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is
`0353e85be00e70b67aeef743f0fddd4e32621fa2c162aa5de6a8872629a0acfa`.
Membership defaults to `add90a8b` and `93cafe37`.

### verify.py

```python
"""Verify native Astra Q10 scaling for both independent rectangle axes."""
from collections import Counter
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
ENTRY,DIV=0x63db212c,0x635d9da0
REF,RECT,OUT,STACK,RET=(0x26000000+4096*i for i in range(5))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRY,0x63db2186),(0x635d9b28,0x635da022))


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in sorted(code):
        vm.mem_map(p,4096,5)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,permission in ((REF,1),(RECT,1),(OUT,3),(STACK,3),(RET,4)):
        vm.mem_map(p,4096,permission)
    pcs,reads,writes,calls=[],[],[],[]

    def exec_pc(cpu,pc,n,_):
        pcs.append(pc)
        if pc==RET:
            cpu.emu_stop()
        else:
            assert any(a<=pc and pc+n<=b for a,b in CODE),hex(pc)
        if pc==DIV:
            calls.append(tuple(cpu.reg_read(r) for r in REG[:2]))

    def access(cpu,kind,addr,n,value,_):
        if SP-128<=addr<addr+n<=SP+4:
            if addr>=SP:
                assert kind==u.UC_MEM_READ and (addr,n)==(SP,4)
                reads.append((addr,n))
            return
        if kind==u.UC_MEM_WRITE:
            assert OUT<=addr<addr+n<=OUT+8 and n==2
            writes.append((addr-OUT,value&65535))
        else:
            assert kind==u.UC_MEM_READ
            reads.append((addr,n))

    vm.hook_add(u.UC_HOOK_CODE,exec_pc)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    digest=sha256()
    counts=Counter()
    for (rw,rh,ow,oh),at,seed in product(
        ((640,480,640,480),(4032,3024,640,426),(640,426,2048,3072),
         (1920,1080,320,240),(16,32,8,48),(17,21,16,23),
         (65535,32768,65534,32767),(4096,8192,1,1),(1,1,8192,4096)),
        range(6),(0x72,0xa5)):
        rects=((rw,rh,0,0),(max(1,rw//2),max(1,rh//2),rw//3,rh//3),
               (1,1,rw-1,rh-1),(1,1,0,0),
               (max(1,rw//3),max(1,rh//3),rw//2,rh//2),
               (max(1,rw-1),1,min(1,rw-1),rh//2))
        w,h,x,y=rects[at]
        assert x+w<=rw and y+h<=rh
        gx=(ow*1024)//rw
        gy=(oh*1024)//rh
        products=(w*gx,h*gy,x*gx,y*gy)
        scaled=tuple((v+512)//1024 for v in products)
        origin=bytes([seed])*4096
        expected=bytearray(origin)
        pack_into("<4H",expected,0,*scaled)
        for p,b in ((REF,pack("<2H",rw,rh)),(RECT,pack("<4H",w,h,x,y)),
                    (OUT,origin),(STACK,origin),(SP,pack("<I",OUT))):
            vm.mem_write(p,b)
        vals=[REF,RECT,ow,oh]+[0x6d890000+i for i in range(4,13)]
        for r,v in zip(REG,vals):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        pcs.clear()
        reads.clear()
        writes.clear()
        calls.clear()
        vm.emu_start(ENTRY|1,0,count=500)
        assert pcs[-2:]==[0x63db2182,RET]
        assert calls==[(ow*1024,rw),(oh*1024,rh)]
        assert reads==[(REF,2),(REF+2,2),(SP,4),*((RECT+i,2) for i in (0,2,4,6))]
        assert writes==[(i,scaled[i//2]) for i in (0,2,6,4)]
        assert vm.mem_read(OUT,4096)==expected
        assert vm.reg_read(REG[0])==scaled[3]
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REG[4:12]]==vals[4:12]
        counts["native_returns"]+=1
        counts["half_ties"]+=sum(v%1024==512 for v in products)
        counts["zero_ratios"]+=(gx==0)+(gy==0)
        counts["ordered_stores"]+=len(writes)
        digest.update(repr((rw,rh,ow,oh,w,h,x,y,seed,calls,reads,writes)).encode()+expected)
    return dict(image_sha256=SHA,**counts,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Authenticate the true native scaler row and its Astra geometry provenance."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,DIV,ENTRY,SHA,stock

CALLS=((0x63b3438c,0x63b34304),(0x63b34452,0x63b343b0),(0x63b344e0,0x63b343b0))
EARLIER={"1998-avcam-astra-output-size-and-geometry-transfer.md",
         "2034-avcam-astra-rectangle-scaling-and-expansion.md"}


def check(path,index,refs):
    image=stock(path)
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=d.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    for pc,target in ((0x63b1e6bc,0x63db2124),(0x63db213a,DIV),(0x63db2146,DIV),
                      *((a,ENTRY) for a,_ in CALLS)):
        assert op(pc)==("bl",f"#{target:#x}")
    assert op(0x63db2124)==("b.w","#0x63b34304")
    assert op(0x63db2182)[0]=="pop.w"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (272,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall()==[(site,owner,"bl") for site,owner in CALLS]
        assert not db.execute("select va from function where va=?",(0x63db2124,)).fetchall()
        assert db.execute("select 1 from string_ref where function_va=? and string_va=?",
                          (0x63b1e5f4,0x63f72cdf)).fetchone()
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            blob=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,blob.splitlines()))
        result=subprocess.run(["git","grep","-il","63db212c",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"],
                              capture_output=True,text=True)
        assert result.returncode==0 and not result.stderr
        assert {Path(line.split(":",1)[1]).name for line in result.stdout.splitlines()}==EARLIER
        for name in EARLIER:
            old=subprocess.check_output(["git","show",f"{ref}:docs/evidence/{name}"],text=True)
            assert "|`0x63db212c`|" not in old.replace(" ","")
    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),index_size=272,shard="S9R",refs=refs)))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("add90a8b","93cafe37"))
```

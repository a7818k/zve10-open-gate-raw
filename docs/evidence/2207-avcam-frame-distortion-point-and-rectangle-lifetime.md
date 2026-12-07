# E2207 — Distortion point-pair and frame lifetime records

The original `FC/Alg/fc_alg_distortion.cpp` source label is indexed
to `0x63b080f0`. Its local path places the compound record at
frame `+0x10` and calls `0x63d9ec5e` at `0x63b0814c`. Subsequent
instructions write inclusive origin or far-edge coordinates to
the two point records at frame `+0x14/+0x16` and `+0x1c/+0x1e`.
They pass the compound point pair to `0x63b07f94` at `0x63b0824e`,
then pass the frame subrecord at stack `+0x24` as r1 to
`0x63cd3bae` at `0x63b08256`. The parent normally calls the
finalizer `0x63d9ec8e` at `0x63b0828a`. A second static reference
at `0x63b08294` belongs to its cleanup landing pad. These are
static parent observations. The replay executes only the two
compound helpers and their original local children.

The packaged slots resolve address-point `0x644fa578` for
`Camera::FC::PositionBase<short>` and `0x644fa520` for
`Camera::FC::FrameBase<unsigned short>`. Both slots are read
through original PC-relative literals. The names come from the
two original typeinfo records. E1826 and E1832 independently
document the local FC frame layouts and their signedness.

| Exact S9R entry | Indexed bytes | Normal return instruction | Operation |
| --- | ---: | --- | --- |
| `0x63d9ec5e` | 48 | `0x63d9ec7a` | Construct two points, then one frame |
| `0x63d9ec8e` | 52 | `0x63d9ecac` | Finalize frame, second point, then first point |

The constructor takes a writable word-aligned compound record
of 32 bytes. The first point at `+0` and the second at `+8`
each receive the point address-point word and two zero coordinate
halfwords. The frame at `+0x14` receives its own address-point
word followed by four zero halfwords. The four bytes at
`+0x10..+0x13` stay unchanged. The finalizer writes the same
three address-point words in reverse subrecord order and
preserves all coordinate, extent and intervening bytes. Both
return the compound pointer in r0 and restore SP and r4–r11.

The fixtures vary aligned object locations, signed point
coordinates, positive image extents and surrounding canaries.
Each stock extraction reproduces 48 complete native returns and
336 ordered object stores. All non-stack writable bytes are
checked against the independent record oracle. The original
helpers return before the subsequent cleanup landing pads.
Only the two exact compound rows move from UNMAPPED to
SPEC_READY for normal local record behavior. The parent,
children, exceptional cleanup and downstream geometry receive
no additional credit here.

## Reproduction

Run from the repository root with Unicorn 2.1.4, Capstone
distribution 5.0.9 (module 5.0.7) and the corrected 58,144-entry
SQLite index. The stock ILCE-6400 v2.00 packaged ORIL at
`0x635c6000` is 16,674,456 bytes with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Use two independent extractions and save both scripts together.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is
`3631531bf505b92a64ecd94b2d859da8872c865b7df327b50535baa311017fb7`.
Membership defaults to `75337506` and `50418a46`.

### verify.py

```python
"""Replay the original compound FC distortion geometry construction and finalization."""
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
INIT,FINISH=0x63d9ec5e,0x63d9ec8e
POINT,FRAME=0x644fa578,0x644fa520
OBJECT,STACK,RET=0x26000000,0x26001000,0x26002000
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
PLANS={
    INIT:((0x63763c8c,0,POINT,(4,6)),(0x63763c8c,8,POINT,(4,6)),
          (0x63763b78,0x14,FRAME,(4,6,8,10))),
    FINISH:((0x63763b48,0x14,FRAME,()),(0x63763c20,8,POINT,()),
            (0x63763c20,0,POINT,())),
}
CODE=((INIT,0x63d9ec7c),(FINISH,0x63d9ecae),(0x63763c8c,0x63763ca0),
      (0x63763b78,0x63763b90),(0x63763c20,0x63763c2e),(0x63763b48,0x63763b56))


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def replay(image):
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page,perm in ((INIT&~4095,5),(0x63763000,5),(0x645a2000,1),(0x645a4000,1)):
        cpu.mem_map(page,4096,perm)
        cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (OBJECT,STACK):
        cpu.mem_map(page,4096,3)
    cpu.mem_map(RET,4096,4)
    calls,writes,pcs=[],[],[]
    ptr=0

    def step(vm,pc,n,_):
        pcs.append(pc)
        if pc==RET:
            vm.emu_stop()
            return
        assert any(a<=pc and pc+n<=b for a,b in CODE),hex(pc)
        if pc in (0x63763c8c,0x63763b78,0x63763b48,0x63763c20):
            calls.append((pc,vm.reg_read(REG[0])-ptr))

    def write(vm,kind,address,size,value,_):
        if OBJECT<=address<OBJECT+4096:
            writes.append((address-ptr,size,value))
        else:
            assert SP-16<=address and address+size<=SP,(hex(address),size)

    cpu.hook_add(u.UC_HOOK_CODE,step)
    cpu.hook_add(u.UC_HOOK_MEM_WRITE,write)
    results={}
    digest=sha256()
    for entry,seed,offset,(ax,ay,bx,by,x,y,w,h) in product(
        PLANS,(0x71,0xa5),(0x20,0x184,0x504),
        ((-120,10,640,400,1,2,641,479),(19,-18,2048,1080,17,21,1920,1088),
         (-33,-11,120,-1,0,0,320,240),(0,0,37,24,11,23,60,48))):
        ptr=OBJECT+offset
        buf=bytearray([seed])*4096
        for rel,values,fmt in ((4,(ax,ay),"<hh"),(12,(bx,by),"<hh"),
                               (0x18,(x,y,w,h),"<4H")):
            pack_into(fmt,buf,offset+rel,*values)
        if entry==FINISH:
            for rel,table in ((0,POINT),(8,POINT),(0x14,FRAME)):
                pack_into("<I",buf,offset+rel,table)
        expected=bytearray(buf)
        events=[]
        for _,rel,table,fields in PLANS[entry]:
            pack_into("<I",expected,offset+rel,table)
            events.append((rel,4,table))
            for f in fields:
                pack_into("<H",expected,offset+rel+f,0)
                events.append((rel+f,2,0))
        cpu.mem_write(OBJECT,bytes(buf))
        cpu.mem_write(STACK,bytes([seed])*4096)
        values=[ptr]+[0x5eaa0000+i for i in range(1,13)]
        for reg,value in zip(REG,values):
            cpu.reg_write(reg,value)
        cpu.reg_write(arm.UC_ARM_REG_SP,SP)
        cpu.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear()
        writes.clear()
        pcs.clear()
        cpu.emu_start(entry|1,0,count=100)
        assert pcs[-2:]==[0x63d9ec7a if entry==INIT else 0x63d9ecac,RET]
        assert calls==[(pc,rel) for pc,rel,_,_ in PLANS[entry]]
        assert writes==events and cpu.mem_read(OBJECT,4096)==expected
        assert cpu.reg_read(REG[0])==ptr and cpu.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [cpu.reg_read(reg) for reg in REG[4:12]]==values[4:12]
        count,n=results.get(hex(entry),(0,0))
        results[hex(entry)]=(count+1,n+len(events))
        digest.update(repr((entry,offset,seed,calls,writes,pcs)).encode()+expected)
    return dict(image_sha256=SHA,returns_and_object_stores=results,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Verify stock geometry identities, parent usage and prior credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,FINISH,FRAME,INIT,POINT,SHA,stock

ROWS={INIT:(48,(0x63b0814c,)),FINISH:(52,(0x63b0828a,0x63b08294))}
PARENT=0x63b080f0


def check(path,index,refs):
    img=stock(path)
    word=lambda p: unpack_from("<I",img,p-BASE)[0]
    for table,typ,name in ((POINT,0x6452be28,b"N6Camera2FC12PositionBaseIsEE"),
                           (FRAME,0x6452be18,b"N6Camera2FC9FrameBaseItEE")):
        assert word(table-8)==0 and word(table-4)==typ
        string=word(typ+4)
        assert img[string-BASE:string-BASE+len(name)+1]==name+b"\0"
    for pc,a,b,slot,table in (
        (0x63763c94,0x63763ca0,0x63763ca4,0x645a2380,POINT),
        (0x63763b80,0x63763b90,0x63763b94,0x645a4370,FRAME),
        (0x63763c28,0x63763c30,0x63763c34,0x645a2380,POINT),
        (0x63763b50,0x63763b58,0x63763b5c,0x645a4370,FRAME)):
        assert (pc+word(a)+word(b))&0xffffffff==slot and word(slot)+8==table
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=d.disasm(img[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    for pc,callee in ((0x63d9ec62,0x63763c8c),(0x63d9ec6c,0x63763c8c),(0x63d9ec74,0x63763b78),
                      (0x63d9ec9a,0x63763b48),(0x63d9eca0,0x63763c20),(0x63d9eca6,0x63763c20),
                      (0x63b0824e,0x63b07f94),(0x63b08256,0x63cd3bae)):
        assert op(pc)==("bl",f"#{callee:#x}")
    for pc,expected in {0x63b0813c:("add","r0, sp, #0x10"),0x63b08248:("mov","r1, r5"),
                        0x63b08246:("add","r0, sp, #0x10"),0x63b08254:("add","r1, sp, #0x24"),
                        0x63b08288:("add","r0, sp, #0x10"),
                        0x63b08230:("strh.w","r2, [sp, #0x14]"),
                        0x63b08238:("strh.w","r3, [sp, #0x16]"),
                        0x63b0823c:("strh.w","r2, [sp, #0x1c]"),
                        0x63b0824a:("strh.w","r3, [sp, #0x1e]")}.items():
        assert op(pc)==expected,(hex(pc),op(pc),expected)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domain=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,sites) in ROWS.items():
            assert domain.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[(size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (va,)).fetchall()==[(pc,PARENT,"bl") for pc in sites]
            assert all(op(pc)==("bl",f"#{va:#x}") for pc in sites)
        anchor,=db.execute("select distinct s.va from string s join string_ref r on s.va=r.string_va "
                           "where r.function_va=? and s.text='FC/Alg/fc_alg_distortion.cpp'",(PARENT,)).fetchone()
        assert img[anchor-BASE:anchor-BASE+29]==b"FC/Alg/fc_alg_distortion.cpp\0"
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(r["va"]),0) not in ROWS for r in map(json.loads,text.splitlines()))
        hit=subprocess.run(["git","grep","-ilE","63d9ec5e|63d9ec8e",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"],
                           capture_output=True,text=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr
    print(json.dumps(dict(image=SHA,refs=refs,shard="S9R",source_pointer=hex(anchor),
                          entries={hex(va):row[0] for va,row in ROWS.items()})))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("75337506","50418a46"))
```

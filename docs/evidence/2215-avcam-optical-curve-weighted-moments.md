# E2215 — Bell-weighted fit initialization and moments

Original numeric fit owner `0x63cece2a` constructs the Bell
weight record at frame `+0x58` via BL `0x63cece48`. It invokes
the first accumulator initializer at `0x63cece4e` and the
second-pass reset at `0x63ceced2`, both on frame `+8`. After
each, the original attach helper stores the weight pointer at
accumulator `+0x48`. Two original sample BLs at `0x63cece8a`
and `0x63cecf00` take focus sample coordinates and binary64
values into the same accumulator. Both passes then call the
original solve with degree two. This evidence replays the
initializers and per-sample accumulator directly, and authenticates
their caller statically.

| Exact S9R entry | Bytes | Verified operation |
| --- | ---: | --- |
| `0x63cecdec` | 16 | First-pass initialization clears bytes 0–75 and returns the record address |
| `0x63cecdfc` | 32 | Nested reset clears bytes 0–71, preserves the weight pointer, and leaves record +0x28 in r0 |
| `0x63cece1c` | 14 | Second-pass reset invokes the nested reset and clears the weight pointer, with record +0x28 left in r0 |
| `0x63cfc260` | 142 | Append one ordinary numerical sample to the weighted moments |

The clears retain all surrounding bytes. The verifier checks
each cleared byte in original order and the two reset fill
calls with lengths 40 and 24. The additional two words at
`+0x40/+0x44` are cleared separately. The first-pass helper
uses a different original, unindexed clear child. That child
and the outer fit owner receive no separate grade.

## Per-sample update

The accumulator takes a word-aligned record in r0, signed
coordinate x in r1, and a binary64 response y in r2:r3 with
the low word first. The replay uses 8-byte-aligned records.
If the record word at `+0x48` is zero, the native tail uses
unit weight and preserves the accumulator pointer in r0.
Otherwise the only admitted object points to the packaged
`Camera::LC::BellWeightFunction` table at `0x644fbc90`.
That table's first entry resolves to the original callback
at `0x63cecd04`. The actual callback and its abs-difference
helper execute, with no injected return. Its record contains
unsigned radius and center words at `+4/+8`, and an unsigned
slope byte at `+0xc`. In the tested signed-safe range, for
d = abs(center − x), penalty is floor(d/2) when slope is zero
and floor(slope × d/16) otherwise. The weight is
max(0, radius + 1 − penalty). A zero weight bypasses all
eight record stores. The weighted branch leaves the weight
in r0, including zero.

For weight w, the original adds w×x^i to the five binary64
moments at `+0,+8,+0x10,+0x18,+0x20` for i from 0 to 4.
It also adds w×y×x^i to the three binary64 response fields at
`+0x28,+0x30,+0x38` for i from 0 to 2. The original alternates
those store families for the first three powers, then writes
the remaining two moment fields. The independent oracle tests
small integer coordinates, exact binary-fraction responses
and nonzero retained values so that each intermediate is
representable in binary64. Signed fixture values distinguish
odd powers and the signed coordinate conversion. Neither
unbounded floating-point rounding nor non-Bell callbacks
are established by these fixtures.

Each extraction reproduces 27 initializer/reset returns and
288 accumulator returns, including 72 unit weights, 104 accepted
Bell weights and 112 zero weights. The verifier checks full
records, exact update order, the real return and ABI
preservation. All four exact rows move from UNMAPPED to
SPEC_READY for the stated local contracts. The solve, coefficient
selection, peak calculation and physical autofocus response
remain outside this packet.

## Reproduction

Use Unicorn 2.1.4, Capstone distribution 5.0.9 (module 5.0.7)
and the corrected 58,144-entry SQLite index. Both independent
ILCE-6400 v2.00 ORIL extracts use base `0x635c6000`, length
16,674,456 bytes and SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Save both scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching receipt SHA-256 is
`6be9d692ca9076b351c39f9f94f9c61992ae7b00d8b8ed408391ebca8634832c`.
Membership defaults to `f7c96706` and `55d188ae`.

### verify.py

```python
"""Verify original Bell-weighted fit moment initialization and reset."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INIT,CLEAR,RESET=0x63cecdec,0x63cecdfc,0x63cece1c
OBJ,STACK,RET=0x26000000,0x26001000,0x26002000
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
RANGES=((0x63cecdc4,0x63cece2a),(0x63ab877c,0x63ab88a0))
ROWS={INIT:(16,76,0x63cecdfa),CLEAR:(32,72,0x63cece1a),RESET:(14,76,0x63cece28)}


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def replay(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for a,b in RANGES:
        for page in range(a&~4095,((b-1)&~4095)+4096,4096):
            vm.mem_map(page,4096,5)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (OBJ,STACK):
        vm.mem_map(page,4096,3)
    vm.mem_map(RET,4096,4)
    pcs,writes,fill=[],[],[]
    ptr=0

    def step(cpu,pc,n,_):
        pcs.append(pc)
        if pc==RET:
            cpu.emu_stop()
            return
        assert any(a<=pc and pc+n<=b for a,b in RANGES),hex(pc)
        if pc==0x63ab877c:
            fill.append(tuple(cpu.reg_read(r) for r in REG[:3]))

    def write(cpu,k,a,n,v,_):
        if OBJ<=a<OBJ+4096:
            assert v==0
            writes.extend(range(a-ptr,a-ptr+n))
        else:
            assert SP-32<=a and a+n<=SP

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    digest=sha256()
    counts={}
    for (entry,(_,extent,pop)),offset,seed in product(ROWS.items(),(0x18,0x280,0x668),(0x58,0xb1,0x27)):
        ptr=OBJ+offset
        buf=bytearray((i*13+seed)%256 for i in range(4096))
        expected=bytearray(buf)
        expected[offset:offset+extent]=bytes(extent)
        vm.mem_write(OBJ,bytes(buf))
        vm.mem_write(STACK,b"\xa5"*4096)
        vals=[ptr]+[0x74210000+i for i in range(1,13)]
        for reg,n in zip(REG,vals):
            vm.reg_write(reg,n)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        pcs.clear()
        writes.clear()
        fill.clear()
        vm.emu_start(entry|1,0,count=240)
        assert pcs[-2:]==[pop,RET],(hex(entry),pcs[-4:])
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(reg) for reg in REG[4:12]]==vals[4:12]
        assert vm.reg_read(REG[0])==(ptr if entry==INIT else ptr+0x28)
        assert vm.mem_read(OBJ,4096)==expected
        assert writes==list(range(extent)),(hex(entry),writes)
        assert fill==([] if entry==INIT else [(ptr,0,40),(ptr+40,0,24)])
        assert pcs.count(0x63cecdc4)==int(entry==INIT)
        assert pcs.count(CLEAR)==int(entry!=INIT)
        counts[hex(entry)]=counts.get(hex(entry),0)+1
        digest.update(repr((entry,offset,seed,fill,writes,pcs)).encode()+expected)
    return dict(image=SHA,counts=counts,transcript_sha256=digest.hexdigest())


ACC=0x63cfc260
BELL=0x644fbc90
WEIGHT=0x26003000
MOM=(0,8,16,24,32)
RHS=(40,48,56)
ACC_CODE=((ACC,0x63cfc2ee),(0x63cfc0dc,0x63cfc12e),
          (0x63cecd04,0x63cecd30),(0x63ce9526,0x63ce952c),(0x63cdf89c,0x63cdf8a4))


def moments(image):
    from struct import pack,pack_into,unpack,unpack_from

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={a&~4095 for a,_ in ACC_CODE}
    for p in sorted(code|{BELL&~4095}):
        vm.mem_map(p,4096,5 if p in code else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,perm in ((OBJ,3),(STACK,3),(WEIGHT,1),(RET,4)):
        vm.mem_map(p,4096,perm)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    trace,stores=[],[]

    def run(cpu,pc,n,_):
        trace.append(pc)
        if pc==RET:
            cpu.emu_stop()
        else:
            assert any(a<=pc and pc+n<=b for a,b in ACC_CODE),hex(pc)
        if pc==0x63cecd04:
            assert cpu.reg_read(REG[0])==WEIGHT and cpu.reg_read(REG[1])==x&0xffffffff

    def write(cpu,k,p,n,value,_):
        if OBJ<=p<OBJ+4096:
            assert n==8
            stores.append((p-OBJ,value))
        else:
            assert SP-64<=p and p+n<=SP

    vm.hook_add(u.UC_HOOK_CODE,run)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    counts=dict(unity=0,weighted=0,skipped=0)
    digest=sha256()
    for weighting,x,y,prior in product((None,(4,3,0),(4,3,12),(15,7,21)),
                                        (-5,0,2,4,5,7,11,15,22),
                                        (-2.5,0,0.75,19.125),(0,1)):
        if weighting:
            center,radius,slope=weighting
            delta=abs(center-x)
            penalty=slope*delta//16 if slope else delta//2
            weight=max(0,radius+1-penalty)
            vm.mem_write(WEIGHT,pack("<3IB",BELL,radius,center,slope))
        else:
            weight=1
        buf=bytearray(b"\x91"*4096)
        for i,p in enumerate((*MOM,*RHS)):
            pack_into("<d",buf,p,prior*(3.5-i/4))
        pack_into("<I",buf,0x48,WEIGHT if weighting else 0)
        expected=bytearray(buf)
        ops=[]
        if weight:
            for i,p in enumerate(MOM):
                ops.append((p,weight*x**i))
                if i<3:
                    ops.append((RHS[i],weight*y*x**i))
        for p,n in ops:
            old,=unpack_from("<d",expected,p)
            pack_into("<d",expected,p,old+n)
        vm.mem_write(OBJ,bytes(buf))
        vm.mem_write(STACK,b"\xa5"*4096)
        vals=[OBJ,x&0xffffffff,*unpack("<2I",pack("<d",y)),
              *[0x74210000+i for i in range(4,13)]]
        for reg,n in zip(REG,vals):
            vm.reg_write(reg,n)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.reg_write(arm.UC_ARM_REG_D8,0xb1550123456789ab)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        trace.clear()
        stores.clear()
        vm.emu_start(ACC|1,0,count=260)
        assert trace[-2:]==[0x63cfc2ec if weighting else 0x63cfc12c,RET]
        assert trace.count(0x63cecd04)==bool(weighting)
        assert trace.count(0x63cfc0dc)==(weighting is None)
        assert vm.mem_read(OBJ,4096)==expected
        assert stores==[(p,unpack_from("<q",expected,p)[0]) for p,_ in ops],(weighting,x,y,stores)
        assert vm.reg_read(REG[0])==(weight if weighting else OBJ)
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(arm.UC_ARM_REG_D8)==0xb1550123456789ab
        assert [vm.reg_read(r) for r in REG[4:12]]==vals[4:12]
        counts["unity" if not weighting else "weighted" if weight else "skipped"]+=1
        digest.update(repr((weighting,x,y,prior,weight,stores)).encode()+expected)
    return dict(counts=counts,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    image=stock(sys.argv[1])
    print(json.dumps(dict(initializers=replay(image),moments=moments(image)),indent=2,sort_keys=True))
```

### membership.py

```python
"""Verify the weighted-fit entry identities, original call edges, and prior credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ACC,BASE,BELL,CLEAR,INIT,RESET,ROWS,SHA,stock

PARENT=0x63cece2a
INCOMING={
    INIT:(16,((0x63cece4e,PARENT),)),
    CLEAR:(32,((0x63cece20,RESET),)),
    RESET:(14,((0x63ceced2,PARENT),)),
    ACC:(142,((0x63cece8a,PARENT),(0x63cecf00,PARENT))),
}


def verify(path,index,refs):
    image=stock(path)
    word=lambda a:unpack_from("<I",image,a-BASE)[0]
    assert [word(a) for a in (BELL-8,BELL-4,0x645319c0,BELL)]==[
        0,0x645319bc,0x63efb5e3,0x63cecd05]
    assert image[0x63efb5e3-BASE:].split(b"\0",1)[0]==b"N6Camera2LC18BellWeightFunctionE"
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=cs.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return (i.mnemonic,i.op_str)

    for pc,target in ((0x63cece48,0x637e1408),(0x63cece58,0x63cecd9a),(0x63ceceda,0x63cecd9a),
                      (0x63cecdf0,0x63cecdc4),(0x63cece9a,0x63cfc1ce),(0x63cecf10,0x63cfc1ce)):
        assert op(pc)==("bl",f"#{target:#x}")
    assert op(0x63cecd9a)==("str","r1, [r0, #0x48]")
    for pc in (0x63cece54,0x63ceced8):
        assert op(pc)==("add","r1, sp, #0x58")
    assert op(0x63cfc278)==("blx","r3")
    assert op(0x63cfc2e4)==("b.w","#0x63cfc0dc")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domain=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,sites) in INCOMING.items():
            assert domain.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[(size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (va,)).fetchall()==[(site,owner,"bl") for site,owner in sites]
            assert all(op(site)==("bl",f"#{va:#x}") for site,_ in sites)
        assert not db.execute("select va from function where va in (?,?)",(0x63cecdc4,0x63cfc0dc)).fetchall()
    pattern="|".join(f"{va:x}" for va in INCOMING)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(r["va"]),0) not in INCOMING for r in map(json.loads,text.splitlines()))
        hit=subprocess.run(["git","grep","-ilE",pattern,ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"],
                           capture_output=True,text=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr
    print(json.dumps(dict(image=SHA,shard="S9R",refs=refs,rows={hex(va):r[0] for va,r in INCOMING.items()})))


if __name__=="__main__":
    verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ("f7c96706","55d188ae"))
```

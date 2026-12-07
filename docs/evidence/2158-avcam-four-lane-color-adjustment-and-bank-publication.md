# E2158 — Photographic color lane adjustment and reference bank publication

Three exact S9R entries belong to the original color calibration path. The four-lane builder is called at `0x63acad64` by the same routine that calls E2150's two-axis calibration. It is also called by the original bank wrapper and a caller of E2147's color coefficient operators. The bank wrapper and the bounded mode router have independent original incoming BLs in that color family.

| Exact entry | Index bytes | Original incoming BL | Observations per image | Proposal |
| --- | ---: | --- | ---: | --- |
| `0x63d8e4d0` | 96 | `0x63acac0c`, `0x63acad64`, `0x63d8e5ac` | 80 complete returns | UNMAPPED → SPEC_READY |
| `0x63acabc8` | 88 | `0x63acbd4c` | 120 complete returns | UNMAPPED → SPEC_READY |
| `0x63d8e530` | 86 | `0x63acba48` | 63 bounded stops | UNMAPPED → LOCATED |

## Four unsigned source lanes and signed adjustment

The original dereferences r3 to get the lane record. It reads unsigned halfwords at +0x1b8, +0x1bc, +0x1c0 and +0x1c4, and writes them to the four adjacent output halfwords in r2. Mode r0 equal to one then reads four signed halfword factors from r1 and invokes E2150's original Q16 helper on each lane in order. With source x and signed factor a, the helper preserves x for zero a. Otherwise its result is `low32(x × (65536 + a) + 32768) >> 16` with a logical shift. Each adjusted halfword overwrites its corresponding output lane in order. The adjusted path returns the fourth adjusted value. The copy-only path returns the original mode word. Native helper arguments distinguish sign extension from unsigned halfword widening.

## Reference bank wrapper

The packaged pointer slot `0x645a5dc4` selects the numerical table at `0x644242a8`. The fixture prepares its first eight halfwords. Bank word one selects the second pair from table +4. Other bank words select the pair at +0. The original writes that pair as two halfwords through r3. It forwards the four signed factors at table +8 through +0xe, output pointer r2, mode r1 and the pointer slot at +0x44 of the descriptor passed in the first incoming stack word to the original lane builder. Bank one then replaces the first output pair with the second using one 32-bit store. The second pair stays in place. The wrapper retains the lane builder's return. The prepared input, descriptor, pair output and lane output are aligned and disjoint.

## Mode router and original continuation

The original `0x63d8e530` obtains a reference pointer and publication pointer from the record behind r2. Mode zero invokes the existing E1966 publication leaf for bank zero. Mode one invokes it for bank one. Mode three invokes both in bank order. Other modes bypass it. For each selected bank, the leaf copies one alternate pair into table +8 plus the bank offset, and copies one primary pair into both its original publication record and the table. The replay checks six ordered halfword writes per selected bank and the original leaf arguments. At `0x63d8e580` it verifies restored SP and LR and the two outgoing arguments, then stops before the distinct tail branch. The continuation remains open.

All memory fixtures are private, including the numerical table at the original pointer destination. Native reads are bounded to the declared fields, actual non-stack stores are compared with an independent model, and full private pages and stack canaries are checked. The packet covers numerical and byte-layout contracts. The live producers of the staged values, physical meaning of individual lanes and their later consumers remain open. E1966's publisher and E2150's Q16 helper keep their existing credit.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 from the repository root. Save the Python fences in `PACKET`. Supply two independently extracted ILCE-6400 v2.00 stock ORIL images and the corrected, image-matched SQLite index. Membership defaults to merged `3e23890e`. The optional `7cc4f412` check also passed on both images.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Both extractions reproduced 200 complete native returns and 63 bounded stops with receipt SHA-256 `a2d8797d7fe0f6f09322343dbe5499b247edd31d7dc2a38014e2ac27f00cab7e`.

### verify.py

```python
"""Replay three original local photographic color record routines."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import calcsize, pack_into, unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LANES,BANK,ROUTE=0x63d8e4d0,0x63acabc8,0x63d8e530
PUBLISH,STOP=0x63acaafc,0x63d8e580
SIZES={LANES:96,BANK:88,ROUTE:86}
Q16=0x63d8e89c
SLOT,TABLE=0x645a5dc4,0x644242a8
A,B,C,D,E,STACK,RET=(0x1d000000+4096*i for i in range(7))
SP=STACK+0x800
MASK=0xffffffff
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
QCODE=((Q16,0x63d8e8c2),(0x63d3c1fe,0x63d3c210))
LCODE=((LANES,0x63d8e530),*QCODE)
CODE={LANES:LCODE,BANK:((BANK,0x63acac18),*LCODE),ROUTE:((ROUTE,STOP),(PUBLISH,0x63acab38),(0x63d8db2a,0x63d8db32))}
LITERALS={LANES:(),BANK:((0x63acac18,0x63acac20),(SLOT,SLOT+4)),
          ROUTE:((0x63acab38,0x63acab40),(SLOT,SLOT+4))}


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def signed16(word):
    return ((word+32768)&65535)-32768


def adjusted(x,y):
    return x if y==0 else ((x*(65536+y)+32768)&MASK)>>16


def replay(image,entry,args,fixture,expected,stores,child_args,stack_arg=None):
    uc=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in (*CODE[entry],*LITERALS[entry]) for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in sorted(pages):
        uc.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        uc.mem_write(p,image[p-BASE:p-BASE+4096])
    private={p:bytearray(b"\xa7"*4096) for p in (A,B,C,D,E,TABLE&~4095)}
    for p,fmt,values in fixture:
        pack_into(fmt,private[p&~4095],p&4095,*values)
    write_pages={p&~4095 for p,_,_ in stores}
    for p,raw in private.items():
        uc.mem_map(p,4096,3 if p in write_pages else 1)
        uc.mem_write(p,bytes(raw))
    uc.mem_map(STACK,4096,3)
    uc.mem_write(STACK,b"\x62"*4096)
    if stack_arg is not None:
        uc.mem_write(SP,stack_arg.to_bytes(4,"little"))
    uc.mem_map(RET,4096,5)
    for i,r in enumerate(REG):
        uc.reg_write(r,args[i] if i<4 else 0x92a80000+i)
    uc.reg_write(arm.UC_ARM_REG_SP,SP)
    uc.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes,calls=[],[],[]
    read_span=(*LITERALS[entry],*((p,p+calcsize(fmt)) for p,fmt,_ in fixture))
    if entry!=ROUTE:
        read_span+=((C,C+8),)
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE[entry]),(hex(entry),hex(pc))
        if pc==Q16:
            calls.append(tuple(uc.reg_read(reg) for reg in REG[:2]))
        if pc==PUBLISH:
            calls.append(tuple(uc.reg_read(reg) for reg in REG[:4]))
    def mem(_,kind,p,n,v,__):
        if SP-128<=p<p+n<=SP or (stack_arg is not None and kind==u.UC_MEM_READ and p==SP and n==4):
            return
        if kind==u.UC_MEM_WRITE:
            writes.append((p,n,v% (1<<(8*n))))
            assert writes[-1:]==stores[len(writes)-1:len(writes)],(hex(entry),writes,stores)
        else:
            assert any(lo<=p<p+n<=hi for lo,hi in read_span),(hex(entry),hex(p),n)
            reads.append((p,n))
    uc.hook_add(u.UC_HOOK_CODE,code)
    uc.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    stop=STOP if entry==ROUTE else RET
    uc.emu_start(entry|1,stop,count=3000)
    assert uc.reg_read(arm.UC_ARM_REG_PC)==stop and uc.reg_read(arm.UC_ARM_REG_SP)==SP
    if entry==ROUTE:
        assert uc.reg_read(REG[1])==args[3] and uc.reg_read(arm.UC_ARM_REG_LR)==RET|1
    assert uc.reg_read(REG[0])==expected and writes==stores and calls==child_args
    assert [uc.reg_read(r) for r in REG[4:12]]==[0x92a80000+i for i in range(4,12)]
    for p,n,v in stores:
        private[p&~4095][p&4095:(p&4095)+n]=v.to_bytes(n,"little")
    for p,raw in private.items():
        assert uc.mem_read(p,4096)==raw
    assert uc.mem_read(STACK,0x800-128)==b"\x62"*(0x800-128)
    guard=stack_arg.to_bytes(4,"little") if stack_arg is not None else b"\x62"*4
    assert uc.mem_read(SP,32)==guard+b"\x62"*28
    return [hex(entry),args,fixture,stack_arg,expected,reads,writes,calls]


def lane_model(mode, raw, factors):
    vals=list(raw)
    stores=[(C+2*i,2,x) for i,x in enumerate(vals)]
    calls=[]
    if mode==1:
        for i,(x,a) in enumerate(zip(raw,factors,strict=True)):
            s=signed16(a)
            calls.append((x,s&MASK))
            vals[i]=adjusted(x,s)
            stores.append((C+2*i,2,vals[i]))
    return vals,stores,calls


def lane_cases(image):
    samples=((0,4096,32768,65535),(1,255,1023,32767),(246,532,328,1202),(32767,32768,65534,65535))
    scales=((0,0,0,0),(0,1,32767,65535),(32768,49152,32768,17),(0,4,3000,0xffbe),(0x8001,0x7fff,0xffff,1))
    for mode,raw,factors in product((0,1,2,0xffffffff),samples,scales):
        vals,writes,calls=lane_model(mode,raw,factors)
        data=[(D,"<I",(B,)),(A,"<4H",factors),
              *((B+off,"<H",(x,)) for off,x in zip((0x1b8,0x1bc,0x1c0,0x1c4),raw,strict=True))]
        yield replay(image,LANES,(mode,A,C,D),data,vals[-1] if mode==1 else mode,writes,calls)


def bank_cases(image):
    for bank,mode,raw,params in product((0,1,2,0x100,0xffffffff),(0,1,2,0xffffffff),
            ((1,1000,2000,3000),(0,65535,64873,0x97af)),
            ((230,451,637,850,0,0,0,0),(4095,0,65535,8192,32768,65535,0,32767),(255,32768,0x11,0x89,1,0x8001,0x7fff,0xffff))):
        idx=2 if bank==1 else 0
        vals,stores,calls=lane_model(mode,raw,params[4:])
        stores=[(D,2,params[idx]),(D+2,2,params[idx+1])]+stores
        if bank==1:
            stores.append((C,4,vals[2]|(vals[3]<<16)))
        data=[(TABLE,"<8H",params),(E+0x44,"<I",(B,)),
              *((B+off,"<H",(x,)) for off,x in zip((0x1b8,0x1bc,0x1c0,0x1c4),raw,strict=True))]
        yield replay(image,BANK,(bank,mode,C,D),data,vals[-1] if mode==1 else mode,stores,calls,E)


def publication_cases(image):
    for mode,primary,other in product((0,1,2,3,4,0x100,0xffffffff),
            ((0x10,0x1180,0x200,0xffff),(0,1,2,3),(0x1234,0xfedc,0xabcd,0x7654)),
            ((450,625,4095,4096),(0xffff,0,0xe000,0x55aa),(0x5555,0xaaaa,0x0100,0x8000))):
        stores,calls=[],[]
        banks=(0,1) if mode==3 else (mode,) if mode in (0,1) else ()
        for bank in banks:
            offset=4*bank
            x,y=primary[2*bank:2*bank+2]
            r,s=other[2*bank:2*bank+2]
            stores.extend(((TABLE+8+offset,2,r),(TABLE+10+offset,2,s),(D+0x28+offset,2,x),
                           (TABLE+offset,2,x),(D+0x2a+offset,2,y),(TABLE+offset+2,2,y)))
            calls.append((bank,A,E+0x1c,D+0x28))
        fixture=[(A,"<4H",primary),(C,"<I",(B,)),(B+0x19c,"<2I",(E,D)),
                 (E+0x1c,"<4H",other)]
        yield replay(image,ROUTE,(mode,A,C,E),fixture,C,stores,calls)


def verify(image):
    assert unpack_from("<I",image,SLOT-BASE)==(TABLE,)
    rows=[*lane_cases(image),*bank_cases(image),*publication_cases(image)]
    return {"image_sha256":SHA,"native_returns":{hex(e):sum(r[0]==hex(e) for r in rows) for e in (LANES,BANK)},
            "bounded_stops":{hex(ROUTE):sum(r[0]==hex(ROUTE) for r in rows)},
            "transcript_sha256":sha256(json.dumps(rows,separators=(",",":")).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify original geometry call provenance and exact S9R index membership."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BANK, BASE, LANES, PUBLISH, ROUTE, SHA, SIZES, STOP, stock

INCOMING={LANES:((0x63acac0c,BANK),(0x63acad64,0x63acad40),(0x63d8e5ac,0x63d8e586)),
          BANK:((0x63acbd4c,0x63acba68),),ROUTE:((0x63acba48,0x63acb784),)}


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(at):
        decoded,=cs.disasm(image[at-BASE:at-BASE+4],at,count=1)
        return decoded.mnemonic,decoded.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,sites in INCOMING.items():
            assert domains.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (SIZES[entry],"code","prologue")]
            actual=db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (entry,)).fetchall()
            assert actual==[(site,caller,"bl") for site,caller in sites]
            for site,_ in sites:
                assert instruction(site)==("bl",f"#{entry:#x}")
    for site,target in ((0x63acad8a,0x63acac20),(0x63d8e504,0x63d8e89c),
                        (0x63d8e510,0x63d8e89c),(0x63d8e51c,0x63d8e89c),
                        (0x63d8e528,0x63d8e89c),(0x63d8e55c,PUBLISH),(0x63d8e574,PUBLISH)):
        assert instruction(site)==("bl",f"#{target:#x}")
    assert instruction(0x63acac06)==("ldr","r3, [sp, #0x18]")
    assert instruction(STOP)==("b.w","#0x63acab40")
    for ref in refs:
        existing=[]
        for name in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                va=int(va,16) if isinstance(va,str) else va
                assert va not in SIZES
                if va==PUBLISH:
                    existing.append(row["state"])
        assert existing==["SPEC_READY"],(ref,existing)
        found=subprocess.run(["git","grep","-ilE","|".join(f"{va:x}" for va in SIZES),
                              ref,"--","docs/evidence"],text=True,capture_output=True)
        assert found.returncode==1,(ref,found.stdout,found.stderr)
        names=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"docs/evidence"],text=True)
        assert not any(name.startswith("docs/evidence/2158-") for name in names.splitlines())
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entries":{hex(va):size for va,size in SIZES.items()},
            "previous_grades":{r:dict.fromkeys(map(hex,SIZES),"UNMAPPED") for r in refs},
            "existing_publication_leaf":{"va":hex(PUBLISH),"state":"SPEC_READY"}}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["3e23890e"]),indent=2))
```

# E2140 — Photographic mode-based geometry subrecord

One exact 180-byte S9R entry at `0x63cff0dc` produces an 11-byte subrecord for the original focal and geometry record caller `0x63805dfc`. At `0x63806048` that caller supplies its output subrecord at +0x340, passes its source at `0x63806050` and calls the verified function at `0x63806052`. The same caller supplies the E1990 focal pair and takes an E2132 geometry predicate result. This packet credits just the new local subrecord builder.

The original writes words at output +0 and +4, a little-endian halfword at +8 and a byte at +10. Incoming mode is the full word at source +0x90.

- Modes 1 and 3 write zero, two, zero and zero respectively to +0, +4, +8 and +10. The actual store order is +0, +10, +4, +8.
- Other modes write the source word +0x88 at output +0, one at output +4 and source byte +0x8c at output +10. Mode 2 calculates the +8 halfword and writes in order +0, +10, +4, +8. For modes outside 1 through 3, the halfword is zero. On those modes only, source word +0x1f4 equal to one switches the middle stores to +4 then +10.
- Mode 2 returns the final scaled word. The other modes return the input source pointer.

For mode 2 with source word +0x94 equal to one, use signed words +0x98 and +0x9c as numerator candidate and divisor candidate. Clamp the divisor to at least one. Otherwise use source byte +0x8c plus one as numerator candidate and eight as divisor. Take the signed minimum of the numerator candidate and divisor, multiply by `0xa347`, reduce to its low word and divide that signed word by the positive divisor with truncation toward zero. Narrow the quotient to an unsigned halfword. A word +0xf0 of one multiplies the narrowed quotient by `0x4cb9` and shifts right by 14. A word +0xf0 of two multiplies by five and shifts right by two. Other values preserve it. The final scaled word is this stage shifted right by six. The low halfword is written at +8.

The verifier covers the mode defaults, alternate store order, both numerator sources, signed minima and maxima, one/equality divisors, modular multiplication and both adjustment choices. It checks every non-stack read and write with original widths and order, the original return, restored SP and preserved registers, and whole private-page canaries. The prepared source and destination are disjoint and aligned. Their live producers, later consumers and physical units remain open.

Both stock extractions independently produced 507 complete native returns with matching receipts. The only proposal is **UNMAPPED → SPEC_READY**. It remains distinct from the E2136 table operators and does not grade any original divider or caller.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save both Python fences in `PACKET`, then run from the repository root with two independent ILCE-6400 v2.00 stock extractions and the corrected image-matched SQLite index. Membership defaults to merged `ffd8e757`. Both files also pass the optional `6d743e06` check.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Matching receipts have SHA-256 `2100b466431da77f62c468d4f448c9e2304746a957d491d7b584e82f080ac14c`.

### verify.py

```python
"""Replay the stock mode-based geometry record builder."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import calcsize,pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE,ENTRY=0x635c6000,0x63cff0dc
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OBJ,OUT,STACK,RET=(0x1d000000+4096*i for i in range(4))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRY,0x63cff190),(0x635d9da0,0x635da022))
MASK=0xffffffff


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def signed(word):
    return ((word+0x80000000)&MASK)-0x80000000


def quotient(a,b):
    return (-1 if a<0 else 1)*(abs(a)//b)


def oracle(mode,source,byte,flag,numer,denom,adjust,order):
    active=mode==2
    forced=mode in (1,3)
    lane=0 if forced else source
    selector=2 if forced else 1
    tag=0 if forced else byte
    first=[(OUT,4,lane)]
    pair=[(OUT+4,4,selector),(OUT+10,1,tag)]
    if order!=1 or active or forced:
        pair.reverse()
    fields=first+pair
    if active:
        if flag==1:
            n,d=signed(numer),max(1,signed(denom))
        else:
            n,d=byte+1,8
        q=quotient(signed(min(n,d)*0xa347),d)&65535
        if adjust==1:
            q=signed(q*0x4cb9)>>14
        elif adjust==2:
            q=(q*5)>>2
        value=q>>6
        result=value&MASK
    else:
        value,result=0,OBJ
    return result,fields+[(OUT+8,2,value&65535)]


def replay(image,controls):
    mode,source,byte,flag,numer,denom,adjust,order=controls
    expected,writes=oracle(*controls)
    fields=[(0x90,"<I",mode),(0x88,"<I",source),(0x8c,"<B",byte),
            (0x94,"<I",flag),(0x98,"<I",numer),(0x9c,"<I",denom),
            (0xf0,"<I",adjust),(0x1f4,"<I",order)]
    obj=bytearray(b"\xa5"*4096)
    out=bytearray(b"\x4c"*4096)
    for off,fmt,v in fields:
        pack_into(fmt,obj,off,v&MASK)
    read_order=[0x90]
    if mode not in (1,3):
        if mode==2:
            read_order += [0x88,0x8c,0x94]
            read_order += [0x9c,0x98] if flag==1 else [0x8c]
            read_order += [0xf0]
        else:
            read_order += [0x1f4,0x88,0x8c]
    lengths={off:calcsize(fmt) for off,fmt,_ in fields}
    expected_reads=[(OBJ+off,lengths[off]) for off in read_order]
    uc=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in CODE for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in sorted(pages):
        uc.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        uc.mem_write(p,image[p-BASE:p-BASE+4096])
    for a,data,perm in ((OBJ,obj,1),(OUT,out,3),(STACK,b"\xfe"*4096,3),(RET,bytes(4096),5)):
        uc.mem_map(a,4096,perm)
        uc.mem_write(a,bytes(data))
    for i,r in enumerate(REG):
        uc.reg_write(r,(OBJ,OUT)[i] if i<2 else 0xb8810000+i)
    uc.reg_write(arm.UC_ARM_REG_SP,SP)
    uc.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,stores=[],[]

    def on_code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)

    def on_memory(_,kind,a,n,v,__):
        if SP-128<=a<a+n<=SP:
            return
        seq,expected_seq,row=(reads,expected_reads,(a,n)) if kind==u.UC_MEM_READ else (
            stores,writes,(a,n,v% (1<<(8*n))))
        seq.append(row)
        assert seq[-1:]==expected_seq[len(seq)-1:len(seq)],(controls,seq,expected_seq)

    uc.hook_add(u.UC_HOOK_CODE,on_code)
    uc.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,on_memory)
    uc.emu_start(ENTRY|1,RET,count=1200)
    assert uc.reg_read(arm.UC_ARM_REG_PC)==RET and uc.reg_read(arm.UC_ARM_REG_SP)==SP
    assert uc.reg_read(REG[0])==expected and reads==expected_reads and stores==writes
    assert [uc.reg_read(r) for r in REG[4:12]]==[0xb8810000+i for i in range(4,12)]
    for a,n,v in writes:
        out[a-OUT:a-OUT+n]=v.to_bytes(n,"little")
    assert uc.mem_read(OBJ,4096)==obj and uc.mem_read(OUT,4096)==out
    assert uc.mem_read(STACK,0x800-128)==b"\xfe"*(0x800-128)
    assert uc.mem_read(SP,32)==b"\xfe"*32
    return [controls,expected,reads,stores]


def verify(image):
    rows=[replay(image,(mode,0xa347fe22,byte,flag,45,8,0,order)) for mode,byte,flag,order in
          product((0,1,3,4,0xffffffff),(0,127,255),(0,1,2),(0,1,2))]
    rows.extend(replay(image,(2,0x9316e280,byte,flag,n,d,adjust,0)) for
                byte,flag,n,d,adjust in product((0,1,6,7,8,255),(0,2), (0,), (0,), (0,1,2,3)))
    extremes=(0,1,2,7,8,9,0x7fffffff,0x80000000,0xffffffff)
    rows.extend(replay(image,(2,0x0671f9e2,0x80,1,n,d,adjust,0)) for
                n,d,adjust in product(extremes,extremes,(0,1,2,3)))
    return {"image_sha256":SHA,"entry":hex(ENTRY),"native_returns":len(rows),
            "mode_counts":{mode:sum(r[0][0]==mode for r in rows) for mode in (0,1,2,3,4,0xffffffff)},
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
from verify import BASE, ENTRY, SHA, stock

CALLER=0x63805dfc
INCOMING={ENTRY:(0x63806052,)}
SIZES={ENTRY:180}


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
            assert actual==[(site,CALLER,"bl") for site in sites]
            for site in sites:
                assert instruction(site)==("bl",f"#{entry:#x}")
    assert instruction(0x63805fee)==("bl","#0x63cfdd0e")
    assert instruction(0x6380603a)==("bl","#0x63cfe812")
    assert instruction(0x63806048)==("add.w","r1, r4, #0x340")
    assert instruction(0x63806050)==("mov","r0, r5")
    assert instruction(0x63cff13a)==("bl","#0x635d9da0")
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in SIZES
        found=subprocess.run(["git","grep","-ilE","|".join(f"{va:x}" for va in SIZES),
                              ref,"--","docs"],text=True,capture_output=True)
        assert found.returncode==1,(ref,found.stdout,found.stderr)
        names=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"docs/evidence"],text=True)
        assert not any(name.startswith("docs/evidence/2140-") for name in names.splitlines())
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entries":{hex(va):size for va,size in SIZES.items()},
            "previous_grades":{r:dict.fromkeys(map(hex,SIZES),"UNMAPPED") for r in refs}}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757"]),indent=2))
```

# E1991 — Color-correction coefficient averages, ratios and gains

Stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Two exact S9R prologues in the corrected 58,144-row index share the original CC caller `0x63aea4a6`. It calls the first at `0x63aea4d4` and `0x63aea518`, the second at `0x63aea4dc` and `0x63aea520`, and E1805's matrix caller at `0x63aea4f2`.

| Entry | Indexed bytes | Local contract | Grade |
| --- | ---: | --- | --- |
| `0x63d92800` | 402 | Default, direct, averaged or ratio lanes | SPEC_READY |
| `0x63ae882c` | 416 | Three averaged lanes and optional two-stage Q7 adjustment | SPEC_READY |

Both use disjoint aligned prepared records and a private stack. The object in r0 contains pointers to a parameter record P at +0 and source table T at +4. The descriptor in r1 points through the slot at +0x34 to output O. Earlier producer decisions, the operation's colorimetric units and later rendering remain unresolved.

## First coefficient record

A nonzero word at P+0x10c or byte at P+0x190 writes three halfwords of 256 at O+0x50/+0x52/+0x54 and three of 16,384 at +0x56/+0x58/+0x5a. With both fields zero, P+1 and T+0x0c select the other branches.

- P+1 equal to one and T+0x0c equal to three copy six u16 values from T offsets `0x318, 0x31a, 0x31e, 0x320, 0x322, 0x326` into the six output slots.
- If P+1 equals one, T+0x0c differs from three, and the native predicate returns one, the three ratio lanes use eight u16 values `a..h` from the descriptor's +0x28 table pointer. The original predicate returns the byte at offset +0x4a of the object’s +0x10 record if P+0xd8 is nonzero. Numerators are `min(2047,e)`, `min(2047,floor((f+g)/2))` and `min(2047,h)`. Denominators are `a`, `floor((b+c)/2)` and `d`. Each lane stores 2047 for a zero denominator or `min(2047,floor(256*numerator/denominator))` otherwise. This path preserves O+0x56 through +0x5b.
- The remaining branch reads four halfwords at T+0x300 through +0x306. It stores the first, the floor average of the middle pair, and the fourth, each capped at 2047. It fills the other three halfwords with 16,384.

All routes store one at O+0x5c then the low halfword of `1023 − floor(u16(P+0x16a)/4)` at +0x5e/+0x60/+0x62. SP and r4–r11 are restored. r0–r3 retain their incoming values on the default, direct and averaged branches. The ratio branch reuses those saved stack slots as scratch and returns their modified contents. r0 packs the first two capped numerators, r1 replaces only its low halfword with the third numerator, r2 packs the first two denominators and r3 replaces only its low halfword with the third denominator. These are residual register contents.

## Second coefficient record

If either P+0x10c or P+0x190 is nonzero, form the three averaged lanes from T+0x300 exactly as above. Otherwise the three lanes start at 256. The original writes them to O+0x64/+0x66/+0x68.

Only when P+1 is zero and P+0x18 is 0 or 4 does the routine consider the optional stages. For the first stage, bit 5 of byte +2 at the stock configuration record must be set and u16 P+0x142 must be nonzero. Clamp that gain to 128–256, then write each scaled lane `floor((lane × gain + 64)/128)`. For the second stage, a nonzero u16 P+0x144 applies the same rounding with its full gain, capped at 65,535. Before that stage, unequal current lanes set the byte at +0x36 in the record addressed by descriptor+0x24 only if the byte was zero.

All routes cap the final three coefficients at 4,095. The other fields are zero at O+0x6a, one at +0x6c, and the same trailing halfword as the first routine at +0x6e/+0x70/+0x72. The native r0 contains the third capped coefficient. The stock configuration pointer is `0x645a3cb4 → 0x643349b8`. The verifier stages its byte privately.

## Reproduction

Use Python, Unicorn 2.1.4 and Capstone 5.0.7 with the corrected first-party SQLite index. Run from the repository root with pinned main `e888e0ba` in Git history. Set `PACKET` to the directory containing both scripts. The verifier checks exact ordered writes, whole output canaries, bounded reads, the original child calls and actual native returns. Membership checks thirteen BL edges and the configuration pointer calculation. E1834 uses the first entry only as an exclusive code boundary. The #405 leaf ledger and owned heads through #410 were separately checked for overlap.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The two independent stock extractions produced byte-identical receipts for 5,760 native returns and 68,166 ordered non-stack stores. Receipt SHA-256 is `4527ffa7ef4145291743e20ff4f7e180bd273b5b04256e7e1dbb0e6f323e8001`. Two SPEC_READY rows add about 0.001032 overall percentage points on the frozen denominator.

### verify.py

```python
"""Verify two original CC three-lane coefficient producers."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FIRST, SECOND=0x63d92800,0x63ae882c
MIN, CLIP, BIT, SELECT, DIV=0x63d1161c,0x63d115f8,0x63d8dcce,0x63d9707c,0x635d9b28
SAT=0x63d8e614
SLOT, CONFIG=0x645a3cb4,0x643349b8
RET,STACK,CALLER,DESCRIPTOR,REFERENCE,PARAM,TABLE,OUT,AUX,FLAG=(
    0x10000000+i*4096 for i in range(10))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def run(image,entry,fixtures,reads,expected,calls_expected,return_expected):
    if entry==FIRST:
        code=((FIRST,0x63d92986),(MIN,MIN+8),(SAT,SAT+8),(SELECT,0x63d9709a),
              (DIV,0x635d9d7a))
        original=()
    else:
        code=((SECOND,0x63ae89c2),(MIN,MIN+8),(CLIP,0x63d11606),
              (BIT,BIT+8),(SAT,SAT+8))
        original=((0x63ae89c4,0x63ae89cc),(SLOT,SLOT+4))
    def pages(ranges):
        return {p for lo,hi in ranges for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    text=pages(code)
    for p in text|pages(original)|{RET}:
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in text|{RET} else 0))
        if p!=RET:
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (STACK,CALLER,DESCRIPTOR,REFERENCE,PARAM,TABLE,OUT,AUX,FLAG,CONFIG&~4095):
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p in (STACK,OUT,FLAG) else 0))
        vm.mem_write(p,b"\x9d"*4096)
    for a,value in (*fixtures,(REFERENCE,pack("<I",OUT)),(CALLER,pack("<2I",PARAM,TABLE)),
                     (CALLER+0x10,pack("<I",AUX)),(DESCRIPTOR+0x24,pack("<2I",FLAG,AUX)),
                     (DESCRIPTOR+0x34,pack("<I",REFERENCE))):
        vm.mem_write(a,value)
    initial=[CALLER,DESCRIPTOR,*[0xcafe0000+i for i in range(2,13)]]
    for reg,value in zip(REG,initial):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    writes,calls=[],[]
    expected_bytes={a+i for a,n,_ in expected for i in range(n)}

    def control(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),hex(pc)
        if pc in (MIN,SAT,DIV,CLIP,BIT,SELECT):
            width=3 if pc==CLIP else 1 if pc==SELECT else 2
            calls.append((pc,*(vm.reg_read(reg) for reg in REG[:width])))

    def memory(_,kind,a,n,value,__):
        if SP-128<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=a<a+n<=hi for lo,hi in reads+original),(hex(a),n)
        else:
            assert all(a+i in expected_bytes for i in range(n)),(hex(a),n)
            writes.append((a,n,value&((1<<(8*n))-1)))
    vm.hook_add(u.UC_HOOK_CODE,control)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=1000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:12]]==initial[4:12]
    if entry==FIRST:
        assert tuple(vm.reg_read(r) for r in REG[:4])==return_expected
    else:
        assert vm.reg_read(REG[0])==return_expected
    assert writes==expected and calls==calls_expected,(writes,expected,calls,calls_expected)
    after=bytearray(b"\x9d"*4096)
    for a,n,value in expected:
        if OUT<=a and a+n<=OUT+4096:
            after[a-OUT:a-OUT+n]=value.to_bytes(n,"little")
        else:
            assert vm.mem_read(a,n)==value.to_bytes(n,"little")
    assert vm.mem_read(OUT,4096)==after
    return writes,calls,[vm.reg_read(reg) for reg in REG[:4 if entry==FIRST else 1]]


def span(addr,n):
    return (addr,addr+n)


COMMON=(span(CALLER,8),span(DESCRIPTOR+0x34,4),span(REFERENCE,4),
        span(PARAM+1,1),span(PARAM+0x10c,4),span(PARAM+0x16a,2),span(PARAM+0x190,1))


def first(image):
    outcome=[]
    routes=set()
    for enable,adjust,kind,source,available,linked,v,vec in product(
            (0,1),(0,3),(0,1,2),(1,3),(0,1),(0,1),(0,4095,65535),
            ((0,7,11,512,65535,17,514,2048),(11,65530,65534,333,222,17,514,23))):
        old=(4095,11,2048,555)
        direct=(10011,10012,10013,10014,10015,10016)
        raw=[min(2047,x) for x in (old[0],(old[1]+old[2])//2,old[3])]
        fixtures=((PARAM+1,bytes([kind])),(PARAM+0x10c,pack("<I",enable)),
                  (PARAM+0x190,bytes([adjust])),(PARAM+0xd8,bytes([available])),
                  (PARAM+0x16a,pack("<H",v)),(TABLE+0xc,bytes([source])),
                  (TABLE+0x300,pack("<4H",*old)),(AUX,pack("<8H",*vec)),
                  (AUX+0x4a,bytes([linked])),
                  *((TABLE+a,pack("<H",h)) for a,h in zip(
                     (0x318,0x31a,0x31e,0x320,0x322,0x326),direct,strict=True)))
        reads=COMMON+(span(CALLER+0x10,4),span(PARAM+0xd8,1),span(DESCRIPTOR+0x28,4),
                      span(TABLE+0xc,1),span(TABLE+0x300,8),span(TABLE+0x318,16),
                      span(AUX,16),span(AUX+0x4a,1))
        writes,calls=[],[]
        result=(CALLER,DESCRIPTOR,0xcafe0002,0xcafe0003)
        if enable or adjust:
            routes.add("default")
            writes.extend((OUT+0x50+2*i,2,x) for i,x in enumerate([256]*3+[16384]*3))
        elif kind==1 and source==3:
            routes.add("direct")
            for i in (1,2,0,4,3,5):
                writes.append((OUT+0x50+2*i,2,direct[i]))
        elif kind==1 and available and linked:
            routes.add("ratio")
            numer=[min(2047,x) for x in (vec[4],(vec[5]+vec[6])//2,vec[7])]
            denom=(vec[0],(vec[1]+vec[2])//2,vec[3])
            result=(numer[0]+(numer[1]<<16),(DESCRIPTOR&0xffff0000)+numer[2],
                    denom[0]+(denom[1]<<16),0xcafe0000+denom[2])
            calls.extend([(SELECT,CALLER),*((MIN,2047,x) for x in (vec[4],(vec[5]+vec[6])//2,vec[7]))])
            for i,(a,b) in enumerate(zip(numer,denom,strict=True)):
                y=2047
                if b:
                    q=(256*a)//b
                    calls.extend(((DIV,256*a,b),(SAT,2047,q)))
                    y=min(2047,q)
                writes.append((OUT+0x50+2*i,2,y))
        else:
            routes.add("fallback")
            if kind==1:
                calls.append((SELECT,CALLER))
            calls.extend((MIN,2047,x) for x in (old[0],(old[1]+old[2])//2,old[3]))
            writes.extend((OUT+0x50+2*i,2,(raw+[16384]*3)[i]) for i in (0,1,3,4,5,2))
        tail=(1023-(v//4))&65535
        writes.extend((OUT+off,2,h) for off,h in ((0x5c,1),(0x5e,tail),(0x60,tail),(0x62,tail)))
        outcome.append(run(image,FIRST,fixtures,reads,writes,calls,result))
    assert routes=={"default","direct","ratio","fallback"}
    return outcome


def second(image):
    outcome=[]
    for enable,adjust,mode,sub,flag,scale1,scale2,v,flag_before,vec in product(
            (0,1),(0,3),(0,1),(0,4,5),(0x20,0),(0,130,500),(0,127,65535),
            (0,4095,65535),(0,1),((4196,11,2048,555),(160,160,160,160))):
        fixtures=((PARAM+1,bytes([mode])),(PARAM+0x10c,pack("<I",enable)),
            (PARAM+0x190,bytes([adjust])),(PARAM+0x18,bytes([sub])),
            (PARAM+0x16a,pack("<H",v)),(PARAM+0x142,pack("<2H",scale1,scale2)),
            (TABLE+0x300,pack("<4H",*vec)),(CONFIG+2,bytes([flag])),(FLAG+0x36,bytes([flag_before])))
        reads=COMMON+(span(PARAM+0x18,1),span(PARAM+0x142,4),span(TABLE+0x300,8),
                      span(CONFIG+2,1),span(DESCRIPTOR+0x24,4),span(FLAG+0x36,1),span(OUT+0x64,6))
        raw= (vec[0],(vec[1]+vec[2])//2,vec[3])
        calls=[(MIN,2047,x) for x in raw] if enable or adjust else []
        coeff=[min(2047,x) for x in raw] if calls else [256]*3
        def write_triplet(numbers):
            return [(OUT+0x64+2*i,2,x) for i,x in enumerate(numbers)]
        writes=write_triplet(coeff)
        if mode==0 and sub in (0,4):
            calls.append((BIT,flag,5))
            if flag&0x20 and scale1:
                calls.append((CLIP,256,128,scale1))
                gain=min(256,max(128,scale1))
                coeff=[(x*gain+64)//128 for x in coeff]
                writes+=write_triplet(coeff)
            if scale2:
                if len(set(coeff))!=1 and not flag_before:
                    writes.append((FLAG+0x36,1,1))
                wide=[(x*scale2+64)//128 for x in coeff]
                calls.extend((SAT,65535,x) for x in wide)
                coeff=[min(65535,x) for x in wide]
                writes+=write_triplet(coeff)
        calls.extend((MIN,4095,x) for x in coeff)
        final=[min(4095,x) for x in coeff]
        tail=(1023-(v//4))&65535
        writes.extend((OUT+off,2,h) for off,h in ((0x64,final[0]),(0x66,final[1]),(0x6a,0),
                      (0x6c,1),(0x6e,tail),(0x70,tail),(0x72,tail),(0x68,final[2])))
        outcome.append(run(image,SECOND,fixtures,reads,writes,calls,final[2]))
    return outcome


if __name__=="__main__":
    image=stock(sys.argv[1])
    assert image[SLOT-BASE:SLOT-BASE+4]==pack("<I",CONFIG)
    data={}
    for e,probe in ((FIRST,first),(SECOND,second)):
        runs=probe(image)
        data[hex(e)]=dict(returns=len(runs),stores=sum(len(stores) for stores,_,_ in runs),
                          result_sha256=sha256(json.dumps(runs,separators=(",",":")).encode()).hexdigest())
    print(json.dumps(dict(image_sha256=SHA,entries=data),indent=2))
```

### membership.py

```python
"""Confirm two CC operators' exact indexed entries and invocation edges."""
import json
from pathlib import Path
import re
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, FIRST, SECOND, SHA, SLOT, CONFIG, stock

BASELINE="e888e0ba2c6518e03c553de5609eacd8c0721d2c"
ROWS={FIRST:402,SECOND:416}
EDGES=(
    (0x63aea4d4,0x63aea4a6,FIRST),(0x63aea518,0x63aea4a6,FIRST),
    (0x63aea4dc,0x63aea4a6,SECOND),(0x63aea520,0x63aea4a6,SECOND),
    (0x63aea4f2,0x63aea4a6,0x63ae8c68),
    (0x63d92860,FIRST,0x63d9707c),(0x63d928a0,FIRST,0x63d1161c),
    (0x63d928da,FIRST,0x635d9b28),(0x63d928e4,FIRST,0x63d8e614),
    (0x63ae8878,SECOND,0x63d1161c),(0x63ae88b8,SECOND,0x63d8dcce),
    (0x63ae88ca,SECOND,0x63d115f8),(0x63ae8938,SECOND,0x63d8e614),
)
CONTEXT="docs/evidence/1834-avcam-signed-color-rounding-and-matrix-composition.md"


def main():
    path,index,*ledgers=sys.argv[1:]
    image=stock(path)
    db=sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True)
    signals=avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58_144
    owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
    for va,size in ROWS.items():
        assert owners.get(va,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
            (size,"code","prologue")]
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,caller,target in EDGES:
        assert db.execute("select kind from call_edge where site_va=? and caller_va=? and callee_va=?",
                          (site,caller,target)).fetchall()==[("bl",)]
        ins,=d.disasm(image[site-BASE:site-BASE+4],site)
        assert (ins.mnemonic,int(ins.op_str[1:],0))==("bl",target)
    def word(a):
        return unpack_from("<I",image,a-BASE)[0]
    assert 0x63ae8844+word(0x63ae89c4)+word(0x63ae89c8)==SLOT
    assert word(SLOT)==CONFIG
    terms="|".join(item for va in ROWS for item in (f"{va:08x}",str(va)))
    exact=re.compile("|".join(fr"(?<![0-9a-f])(?:0x)?{va:08x}(?![0-9a-f])|(?<![0-9]){va}(?![0-9])"
                              for va in ROWS),re.I)
    prior=subprocess.run(["git","grep","-inE",terms,BASELINE,"--","docs/evidence","docs/avcam-map"],
                         capture_output=True,text=True,check=True)
    only,=[line for line in prior.stdout.splitlines() if exact.search(line.split(":",3)[3])]
    assert only.startswith(f"{BASELINE}:{CONTEXT}:") and "(MATRIX,0x63d92800)" in only,only
    for path in ledgers:
        assert not exact.search(Path(path).read_text()),path
    print(json.dumps(dict(image_sha256=SHA,denominator=58144,shard="9R",
        rows={hex(va):size for va,size in ROWS.items()},baseline=BASELINE,earlier_boundary=CONTEXT,
        verified_bl_edges=[[hex(x) for x in edge] for edge in EDGES],
        configuration_slot=hex(SLOT),configuration_record=hex(CONFIG),optional_ledgers=len(ledgers)),indent=2))


if __name__=="__main__":
    main()
```

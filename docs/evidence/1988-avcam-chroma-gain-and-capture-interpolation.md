# E1988 — Chroma gain and capture calibration interpolation

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes, base
0x635c6000, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected 58,144-entry index assigns both exact prologues to S9R.

| Entry | Indexed bytes | Original photographic caller | Native returns |
| --- | ---: | --- | ---: |
| 0x639753cc | 178 | YC CalcCnr owner 0x63977750, BL 0x63977c46 | 1,024 |
| 0x63b4ddfc | 138 | EC_CaptureRaw.cpp owner 0x63b85bbc, BL 0x63b85e5a | 5,140 |

## Six YC coefficient writes

The original caller sets r2 to r0+0x1c and r3 to r0+0x18. It obtains
two further unsigned halfwords from the second record at +0x10 and
+0xe and places them in the first two caller stack slots. The verifier
uses this same aliasing arrangement. For each input halfword h and
a stable gain byte g at 0x64337afa, the original writes
`min(1023, floor(h*g/16))`. The first output record receives halfwords
at +0x1c, +0x18, +0x1e and +0x1a in that order. The second receives
halfwords at +0x10 and +0xe. No other output bytes change. The
native r0 is the first output pointer plus four.

The staged gain byte is accessed through the original pointer slot
0x645a8eb8, which identifies the record at 0x64336658. All 256 byte
values are tested with four coefficient vectors. The fixtures cover
truncation, zero, both sides of saturation and the original caller's
input/output alias. Exact stack reads, ordered coefficient reads and
stores, return and preserved registers are checked. The live gain
producer and the image's eventual rendering remain open.

## Seven stock capture knots

The original caller supplies an unsigned halfword from record +0x170.
The exact stock knot values at 0x63e6adb0 are 0x1000, 0x1100, 0x1180,
0x1200, 0x1300, 0x1400 and 0x1500. These are common to both the search
and numerical interpolation instruction paths. The code obtains the
seven unsigned ordinate bytes from 0x6442f760 via stock slot
0x645a285c. The tested local contract admits a stable byte vector.

For x below 0x1000, the result is the first byte. At x equal to
0x1000 it is zero. Above 0x1500 the result is the last byte. Otherwise
let i be the first interval with x no larger than its upper knot,
and let `q = floor(65536*(x−lo)/(hi−lo))`. The stock divider
receives a nonnegative numerator and positive denominator. The
returned value is `ordinate[i] + floor(q*(ordinate[i+1]−ordinate[i])/65536)`.
The final arithmetic shift rounds a negative product downward.
The native result is a zero-extended halfword.

These runs exercise every input between the extreme knots, the
special origin and both exterior routes. They use the original image
ordinate bytes and three private vectors with rising, falling and
alternating slopes. The verifier checks the exact ordered knot and
ordinate reads, stock divider arguments, r0 and no output writes.
The runtime producer and physical meaning of the ordinate bytes
remain open.

## Reproduction and accounting

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected project
index. Membership independently checks caller provenance and exact
literal resolutions. Save both Python blocks under the directory named by
`PACKET`. Run from the repository root. Additional proposal files may
follow the index path in the membership command.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The two extraction receipts match SHA-256
`ef894750370eac77d5d7c60800afe37485ba64e15fc292d99f55b897d11cf263`.
Neither exact entry had function credit on main e888e0ba, #405
cc093fa6 including E2113's leaf ledger, #407 584d1cb7, or the 164
prior proposals checked. The two local contracts support
`UNMAPPED → SPEC_READY`. Their combined dashboard contribution
is `30*2/58144`, about **0.001032 percentage points**. The packet
does not change a tag, shared divider, or photographic setting grade.

### verify.py

```python
"""Replay stock capture interpolation and YC color coefficient scaling."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
EC,CNR,DIV,SDIV=0x63b4ddfc,0x639753cc,0x63db490a,0x635d9da0
KNOTS,COEF,GAIN=0x63e6adb0,0x6442f760,0x64337afa
RET,STACK,A,B=(0x10000000+i*4096 for i in range(4))
SP=STACK+2048
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12))
SAVED=tuple(0xcaa54d00+i for i in range(8))
CNR_FIELDS=(0x1c,0x18,0x1e,0x1a)
U32=0xffffffff


def replay(image,entry,regs,initial,expected_reads,expected_writes,expected_r0,div_args=()):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    if entry==EC:
        code=((EC,0x63b4de74),(DIV,0x63db491a),(SDIV,0x635da022))
        literals=((0x63b4de74,0x63b4de84),(0x645a285c,0x645a2860),(KNOTS,KNOTS+14))
        data=((COEF,COEF+7),)
    else:
        code=((CNR,0x63975474),)
        literals=((0x63975474,0x6397547c),(0x645a8eb8,0x645a8ebc))
        data=((GAIN,GAIN+1),)
    regions=(*code,*literals,*data)
    for page in sorted({page for lo,hi in regions for page in range(lo&~4095,(hi+4095)&~4095,4096)}):
        executable=any(lo<page+4096 and hi>page for lo,hi in code)
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if executable else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (STACK,A,B):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for addr,raw in initial:
        vm.mem_write(addr,raw)
    for reg,value in zip(R,(*regs,*SAVED)):
        vm.reg_write(reg,value&U32)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes,divides=[],[],[]

    def instruction(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),hex(pc)
        if pc in (DIV,SDIV):
            divides.append((pc,*(cpu.reg_read(r) for r in R[:2])))

    def memory(cpu,kind,addr,n,value,_):
        if SP-32<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert (addr,n) in expected_reads or any(lo<=addr<addr+n<=hi for lo,hi in literals),hex(addr)
            if (addr,n) in expected_reads:
                reads.append((addr,n))
        else:
            assert any((addr,n)==(a,k) for a,k,_ in expected_writes),hex(addr)
            writes.append((addr,n,value&65535))

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=450)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(vm.reg_read(r) for r in R[4:])==SAVED
    assert vm.reg_read(R[0])==expected_r0
    assert reads==expected_reads and writes==expected_writes and divides==list(div_args)
    for addr,raw in initial:
        if addr not in (A,B):
            continue
        expected=bytearray(raw)
        for loc,n,v in writes:
            if addr<=loc<loc+n<=addr+len(raw):
                expected[loc-addr:loc-addr+n]=v.to_bytes(n,"little")
        assert vm.mem_read(addr,len(raw))==expected
    return [expected_r0,len(reads),len(writes)]


def capture(image,knots,x,coeff):
    if x==knots[0]:
        result,reads,divides=0,[],[]
    elif x<knots[0] or x>knots[-1]:
        i=0 if x<knots[0] else 6
        result,reads,divides=coeff[i],[(COEF+i,1)],[]
    else:
        i=next(i for i in range(6) if x<=knots[i+1])
        p=(x-knots[i])*65536
        q=knots[i+1]-knots[i]
        interp=coeff[i]+((coeff[i+1]-coeff[i])*(p//q)>>16)
        # The first five upper knots are tested in the search. The last
        # interval is selected by its loop limit.
        reads=[(KNOTS+2*j,2) for j in range(1,min(5,i+1)+1)]
        reads.extend(((KNOTS+2*i,2),(COEF+i,1),(KNOTS+2*(i+1),2),(COEF+i+1,1)))
        result,divides=interp,[(DIV,p,q),(SDIV,p,q)]
    return replay(image,EC,(x,0,0,0),((COEF,bytes(coeff)),),reads,[],result,divides)


def chroma(image,values,gain):
    raw_a=bytearray(b"\xa1"*40)
    raw_b=bytearray(b"\xb2"*24)
    for offset,value in zip(CNR_FIELDS,values):
        raw_a[offset:offset+2]=pack("<H",value)
    for offset,value in zip((0x10,0xe),values[4:]):
        raw_b[offset:offset+2]=pack("<H",value)
    calc=lambda value:min(1023,(value*gain)//16)
    offsets=tuple(A+i for i in CNR_FIELDS)+(B+0x10,B+0xe)
    writes=[(addr,2,calc(value)) for addr,value in zip(offsets,values)]
    reads=[(SP,2),(SP+4,2)]
    for addr in offsets[:4]:
        reads.extend(((addr,2),(GAIN,1)))
    reads.extend(((GAIN,1),(GAIN,1)))
    return replay(image,CNR,(A,B,A+0x1c,A+0x18),
                  ((A,bytes(raw_a)),(B,bytes(raw_b)),(GAIN,bytes([gain])),
                   (SP,pack("<II",*values[4:]))),
                  reads,writes,A+4)


def main():
    assert __debug__
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    knots=unpack_from("<7H",image,KNOTS-BASE)
    assert knots==(0x1000,0x1100,0x1180,0x1200,0x1300,0x1400,0x1500)
    vectors=(tuple(image[COEF-BASE:COEF-BASE+7]),(0,3,7,15,31,63,255),(255,117,62,25,13,1,0),(11,201,12,194,13,193,14))
    ec=[capture(image,knots,x,v) for v,x in product(vectors,(0,0xfff,*range(0x1000,0x1502),65535))]
    requests=((0,1,15,16,1023,65535),(1022,1023,1024,1025,2,1000),
              (16,1,16383,16384,65535,0),(3,1024,32767,7,63,1022))
    cnr=[chroma(image,v,gain) for v,gain in product(requests,range(256))]
    print(json.dumps({"image_sha256":SHA,"knots":knots,"ec_cases":len(ec),"cnr_cases":len(cnr),
                      "ec_results":ec,"cnr_results":cnr},separators=(",",":")))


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
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS={0x639753cc:178,0x63b4ddfc:138}
BL=((0x63977c46,0x63977750,0x639753cc),(0x63b85e5a,0x63b85bbc,0x63b4ddfc))
SOURCES=((0x63977750,0x63f25145,b"YC: CalcCnr: ApiIdx = 0x%x"),
         (0x63b85bbc,0x63f79d63,b"EC_CaptureRaw.cpp\0"))
PC_LITERALS=((0x63975474,0x639753e0,0x645a21e4),
             (0x63b4de74,0x63b4de08,0x645a21e4),
             (0x63b4de7c,0x63b4de30,0x63e6adb0),
             (0x63b4de80,0x63b4de48,0x63e6adb0))


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    def word(address):
        return unpack_from("<I",image,address-BASE)[0]
    for literal,pc,address in PC_LITERALS:
        assert word(literal)+pc==address
    assert 0x645a21e4+word(0x63975478)==0x645a8eb8
    assert 0x645a21e4+word(0x63b4de78)==0x645a285c
    assert word(0x645a8eb8)+0x14a2==0x64337afa
    assert word(0x645a285c)+0x38==0x6442f760
    assert insn(0x63977c38)==("add.w","r2, r4, #0x1c")
    assert insn(0x63977c42)==("add.w","r3, r4, #0x18")
    assert insn(0x63b85e52)==("ldrh.w","r0, [r3, #0x170]")
    with shards._connect(index) as db:
        data=shards._signals(db)
        owner=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for address,size in ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(address,)).fetchall()==[
                (size,"code","prologue")]
            assert owner.get(address,"9R")=="9R"
        for site,caller,target in BL:
            assert insn(site)==("bl",f"#{target:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'",
                              (site,caller,target)).fetchone()
        for caller,va,label in SOURCES:
            assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(caller,va)).fetchone()
            assert image[va-BASE:va-BASE+len(label)]==label
    matcher=re.compile(r"(?<!\w)(?:"+"|".join(s for va in ROWS for s in (hex(va),str(va)))+r")(?!\w)",re.I)
    for path in prior:
        assert not matcher.search(path.read_text()), f"possible address overlap in {path}"
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "indexed_rows":{hex(va):size for va,size in ROWS.items()},
            "direct_bl":[hex(site) for site,_,_ in BL],"overlap_inputs":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```

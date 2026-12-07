# E1992 — Capture metadata record and paired exposure fields

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at 0x635c6000,
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Both exact Thumb prologues belong to S9R in the corrected 58,144-row
index.

| Entry | Indexed bytes | Original provenance | Full native returns |
| --- | ---: | --- | ---: |
| 0x63db892e | 162 | EC_CaptureRaw.cpp owner 0x63b85bbc, BL 0x63b85e8e | 480 |
| 0x63b74480 | 128 | Original lookup from the record builder at BL 0x63db89aa | 480 |

Membership checks both exact prologues, all four indexed incoming
BLs, the capture source string at 0x63f79d63 and the original
mode-table literals and pointer slots.

## Paired reference conversion

The original byte table at 0x63f7ae46 admits modes 0, 3 and 28.
Other modes skip the reference arithmetic and store the sentinel
pair 0xffff, 0xffff. A zero code limit supplies zero for the first
active value. Otherwise the first value converts that limit.
The second value uses r2 when the r1 selection byte is nonzero
and r3 otherwise. Both transformations execute the original
reference-code conversion of E1934 and the subsequent
reference/calibration adjustment.

For an input halfword x, let r and c be the stable staged reference
and calibration bytes. Let b be 255 if r equals 255, and
`clamp(r,1,50)` otherwise. The first conversion computes
`z = u16(x − 4096 + trunc(256*(59 − b)/3))`. If its low byte is
255, the original adds one modulo 65,536. The second conversion
adds `trunc(256*(r − c)/3)` and narrows to u16. Both divisions
truncate toward zero. The original stores the two resulting
halfwords in order at 0x6416ff10 and +2.

The routine returns one if the mode is outside the table's admitted
set, the converted first value is zero, or the second value exceeds
the first. Otherwise, in the verified selector domain, it returns
the staged byte at 0x6449aa90 when nonzero and the low caller stack
byte when that override is zero. The tested effective selectors are
0, 1, 2 and 4. The continuation for odd selectors other than 1 and the
runtime origin of the reference and calibration remain open.
The two halfwords represent local calculation outputs. Their
physical units remain unresolved.

## Capture metadata record

The parent accepts private disjoint source and destination records.
It transfers the input header, source halfwords and words, and
six independently varied source bytes into a mixed-width metadata
record. It copies the original 52-byte payload into destination
offset +0x24. It supplies the capture mode and both code candidates
to 0x63b74480, immediately stores the returned byte at +0x0c, and
finishes the final marker byte and word. The original r0 carries
the same selected byte at return. The verifier checks exact
helper arguments, both shared halfword stores, all 28 ordered
metadata stores and the full destination including preserved
padding and neighboring canaries. The independent helper calls
verify the same results without the parent.

The fixtures distinguish the native active modes from an inactive
table entry and a mode above the table, both code selection paths,
zero and nonzero limits, both signs of the reference correction,
sentinel reference 255, output range tests, and an override
distinct from the incoming selector byte. The complete admitted
returns and open alternate-selector path support DECOMPILED for
both entries.

## Reproduction and accounting

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected first-party
index. Membership may take prior address-bearing proposal files
after the index argument. Save both Python blocks in the directory named by `PACKET` and run from the repository root.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The two stock extractions produced identical receipts across 960
native returns and 15,360 verified ordered stores, SHA-256
`de331a8efc943b05e19b1aaf2129b3c2a70b437ddddb4efe2fbd55e31ea7d381`.
Main e888e0ba, #405 cc093fa6, #409 cf2541b2, #410 ecae4f1e and 168
prior proposals give neither exact address an earlier grade. Two
nearby transfer helpers are already in #405's leaf ledger and
are outside this packet. Two `UNMAPPED → DECOMPILED` transitions
add approximately 0.000619 percentage points. There is no tag
promotion or new credit for the existing reference algorithms.

### verify.py

```python
"""Replay the original EC capture metadata and paired code calculations."""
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
WRAP,PAIR=0x63db892e,0x63b74480
REF,CAL,LIMIT,OVERRIDE,PAIR_OUT=0x64563b2c,0x64334358,0x64334386,0x6449aa90,0x6416ff10
RET,STACK,STATE,CHOICE,SOURCE,PAYLOAD,EXTRA,OUT=(0x10000000+i*4096 for i in range(8))
SP=STACK+2048
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12))
SAVED=tuple(0xc0011200+i for i in range(8))
CODE=((WRAP,0x63db89be),(PAIR,0x63b744ee),(0x63b74430,0x63b74440),
      (0x63b74444,0x63b74456),(0x63b74470,0x63b74476),
      (0x63db524a,0x63db526c),(0x63db520c,0x63db5234),
      (0x63b4d2c8,0x63b4d2d2),(0x63b4d2d8,0x63b4d2fc),(0x635d9da0,0x635da022))
LITERALS=((0x63b74440,0x63b74444),(0x63b744f0,0x63b74500),(0x63f7ae46,0x63f7ae63),
          (0x645ac5ac,0x645ac5b0),(0x645a2554,0x645a2558),(0x645ac434,0x645ac438),
          (0x63b4d2d4,0x63b4d2d8),(0x63b4d2fc,0x63b4d304))
CONFIG=((REF,REF+4),(CAL,CAL+1),(LIMIT,LIMIT+2),(OVERRIDE,OVERRIDE+1),(PAIR_OUT,PAIR_OUT+4))
INPUTS=((STATE,STATE+0x458),(CHOICE,CHOICE+0x168),(SOURCE,SOURCE+0x88),
        (PAYLOAD,PAYLOAD+52),(EXTRA,EXTRA+0x2c2))


def div3(x):
    return (abs(x)//3)*(-1 if x<0 else 1)


def adjusted(code,ref,cal):
    q=ref if ref==255 else min(max(ref,1),50)
    z=(code-4096+div3((59-q)*256))&65535
    z=(z+int((z&255)==255))&65535
    return (z+div3((ref-cal)*256))&65535


def pair_model(mode,pick,b,c,limit,ref,cal,override,normal):
    if mode not in (0,3,28):
        return (65535,65535,1)
    high=adjusted(limit,ref,cal) if limit else 0
    low=adjusted(b if pick else c,ref,cal)
    return high,low,(override or normal) if high and low<=high else 1


def run(image,entry,mode,pick,b,c,limit,ref,cal,override,normal,salt):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for p in sorted({p for lo,hi in (*CODE,*LITERALS,*CONFIG)
                     for p in range(lo&~4095,(hi+4095)&~4095,4096)}):
        executable=any(lo<p+4096 and hi>p for lo,hi in CODE)
        vm.mem_map(p,4096,3 if p==PAIR_OUT&~4095 else u.UC_PROT_READ|(u.UC_PROT_EXEC if executable else 0))
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for page in (STACK,STATE,CHOICE,SOURCE,PAYLOAD,EXTRA,OUT):
        vm.mem_map(page,4096,3 if page in (STACK,OUT) else 1)
    state=bytearray(0x458)
    for off,fmt,value in ((0xfa,"H",0x3b32+salt),(0x2b0,"I",mode),
                          (0x348,"I",0x7732ad00+salt),(0x454,"I",0x2c384900+salt)):
        pack_into("<"+fmt,state,off,value)
    source=bytearray(0x88)
    src_fields=(0x87,0x49,0x4a,0x4b,0x38,0x39)
    for i,off in enumerate(src_fields):
        source[off]=(salt+13*i)&255
    pack_into("<HH",source,0xc,0x4321+salt,0x6412+salt)
    payload=bytearray((i*17+salt)&255 for i in range(52))
    payload[0x2c]=normal
    for addr,buf in ((REF,pack("<I",0x11223300|ref)),(CAL,bytes([cal])),
                     (LIMIT,pack("<H",limit)),(OVERRIDE,bytes([override])),
                     (PAIR_OUT-4,b"\xa3"*12),(OUT,b"\xc7"*100),
                     (STATE,bytes(state)), (CHOICE+0x166,pack("<H",c)), (SOURCE,bytes(source)),
                     (PAYLOAD,bytes(payload)),(EXTRA+2,bytes([pick])),(EXTRA+0x2c0,pack("<H",b))):
        vm.mem_write(addr,buf)
    header=(0xd9c62000+salt,0xa7f1+salt)
    marker=(53+salt)&255
    if entry==WRAP:
        inputs=(*header,STATE,CHOICE)
        vm.mem_write(SP,pack("<IIIII",SOURCE,PAYLOAD,EXTRA,marker,OUT))
    else:
        inputs=(mode,pick,b,c)
        vm.mem_write(SP,pack("<I",normal))
    for reg,val in zip(R,(*inputs,*SAVED)):
        vm.reg_write(reg,val)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    writes,observed=[],[]
    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==PAIR:
            observed.append(tuple(cpu.reg_read(r) for r in R[:4]))
    def memory(cpu,kind,addr,n,value,_):
        if SP-128<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*INPUTS,*CONFIG,*LITERALS,(SP,SP+(20 if entry==WRAP else 4)))),hex(addr)
        else:
            assert PAIR_OUT<=addr<addr+n<=PAIR_OUT+4 or entry==WRAP and OUT<=addr<addr+n<=OUT+88
            writes.append((addr,n,value&((1<<(8*n))-1)))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=4000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(vm.reg_read(r) for r in R[4:])==SAVED
    hi,lo,answer=pair_model(mode,pick,b,c,limit,ref,cal,override,normal)
    assert vm.reg_read(R[0])==answer
    assert observed==[(mode,pick,b,c)]
    pair_writes=[(PAIR_OUT,2,hi),(PAIR_OUT+2,2,lo)]
    assert vm.mem_read(PAIR_OUT-4,12)==b"\xa3"*4+pack("<HH",hi,lo)+b"\xa3"*4
    if entry==PAIR:
        assert writes==pair_writes
    else:
        pre=[(6,2,0x3b32+salt),(0,4,header[0]),(4,2,header[1]),(8,4,0x7732ad00+salt)]
        pre.extend((0xd+i,1,source[off]) for i,off in enumerate(src_fields))
        pre.extend(((0x14,2,0x4321+salt),(0x16,2,0x6412+salt)))
        pre.extend((0x24+i,4,int.from_bytes(payload[i:i+4],"little")) for i in range(0,52,4))
        later=[(0xc,1,answer),(0x20,1,marker),(0x18,4,0x2c384900+salt)]
        assert writes==[(OUT+o,n,v) for o,n,v in pre]+pair_writes+[(OUT+o,n,v) for o,n,v in later]
        want=bytearray(b"\xc7"*100)
        for off,n,v in (*pre,*later):
            want[off:off+n]=v.to_bytes(n,"little")
        assert vm.mem_read(OUT,100)==want
    return [mode,pick,b,c,limit,ref,cal,override,normal,salt,hi,lo,answer,len(writes)]


def main():
    assert __debug__
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert image[0x63f7ae46-BASE:0x63f7ae63-BASE]==bytes(int(i in (0,3,28)) for i in range(29))
    fixtures=[(m,p,b,c,l,r,t,o,n,index%200) for index,(m,p,(b,c,l),(r,t),(o,n)) in enumerate(product(
              (0,1,3,28,29),(0,129),((4096,4098,0),(8192,8194,4096),(4097,4096,8192),(65535,0,0xffff)),
              ((0,0),(31,93),(255,16)),((0,0),(0,1),(0,2),(4,1))))]
    result={hex(entry):[run(image,entry,*row) for row in fixtures] for entry in (PAIR,WRAP)}
    print(json.dumps({"image_sha256":SHA,"cases":result},separators=(",",":")))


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
ROWS={0x63b74480:128,0x63db892e:162}
BL=((0x63db89aa,0x63db892e,0x63b74480),
    (0x63b829ec,0x63b8278c,0x63db892e),(0x63b85e8e,0x63b85bbc,0x63db892e),
    (0x63b8a88a,0x63b8a3e4,0x63db892e))
SOURCES=((0x63b85bbc,0x63f79d63,b"EC_CaptureRaw.cpp\0"),)
SLOTS=((0x63b744f4,0x645ac5ac,0x6449aa90),
       (0x63b744f8,0x645a2554,0x64333ef8),
       (0x63b744fc,0x645ac434,0x6416e348))


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]
    assert word(0x63b744f0)+0x63b74492==0x645a21e4
    assert word(0x63b74440)+0x63b7443a==0x63f7ae46
    assert image[0x63f7ae46-BASE:0x63f7ae63-BASE]==bytes(int(i in (0,3,28)) for i in range(29))
    for pool,slot,target in SLOTS:
        assert 0x645a21e4+word(pool)==slot and word(slot)==target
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

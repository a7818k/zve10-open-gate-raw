# E1970 — Aperture presentation at native return

E1940 verified two interior calculations in the ILCE-6400 v2.00 aperture presenter. Its ratio replay stopped at the second state check, immediately after the first two output writes. Here the replay starts at the original entry `0x6386437c` (264 indexed bytes in S9R) and observes the complete ordered halfword writes and final fields on three returning paths. The original callers invoke it at `0x63864d98` and `0x638665da`.

## Lens state and output

The selectors at `0x63864324` and `0x63864354` read the same class and revision words at `0x642ff3b0` and `0x642ff3b8`. The class is compared to a constant and the revision uses a **signed** comparison with 3. When the class is 4 and the revision is at most 3, the first selector also reads the byte at `0x6448bf3c`. No selector is stubbed. The fixture provides stable, read-only words and bytes for a single invocation. Their live producers and the camera meaning of the numeric classes remain open.

| Stable state | Writes at destination +0x30 and +0x32 |
| --- | --- |
| Class 4 and either revision > 3 or a nonzero flag | The two packed bytes at lens record +0x15 and +0x16 are each converted as `100 × high_nibble + 10 × low_nibble`. A zero first byte gives two zeros. A zero second byte uses the first result. |
| Class 5 and revision > 3, with a zero input payload and a matching stock label | The lookup, copy, decimal decoder and divider execute natively. The first pair of writes reflects the aperture fractions. The original calls the second selector again, and overwrites **both** halfwords with zero. |
| Neither selection holds | The two writes set both fields to zero. |

The lens record is at `0x6448bb0f`. On the lookup path the original constructs the complete eight-byte payload from +0x10 through +0x17 and takes the key from +0x23 and +0x24 in little-endian order. Layout word 2 at `0x6453964c` swaps the second and third payload bytes and the fourth and fifth. The other tested layout values preserve their order. The replay checks all eight bytes and the registers at the original lookup branch.

For example, stock key 20, row 68, has a label and aperture numerators 28 and 28 with denominators 10. In a prepared class-5 state the original stores 280 and 280, then 0 and 0, to exactly the same two halfwords. The output-record neighbors keep their canaries. This refines the interpretation of E1940's before-return observations. E1926 describes the separate decision between stock labels and the formatter.

## Replay limits and evidence

The 1,548 fixtures produce **1,407 complete returns** and **141 stops** at `0x63855ed6`, immediately before the alternate label formatter. Those stops include supplied nonzero payloads, unmatched keys and matches without a label. The verifier checks the actual formatter arguments and the original stack depth at the stop. The final values for those paths remain open. Across the complete returns, 25 fixtures execute both the ratio writes and the subsequent zero overwrite. The evidence supports upgrading this entry from LOCATED to DECOMPILED. It assigns no new grade to its selectors, label lookup or decoder.

The fixtures exercise the signed revision boundary, all 256 first packed bytes, five distinct second bytes, the stock keys, direct and scaled key lookup, and four payload layouts with asymmetric fields. The two local stock extractions have 16,674,456 bytes at `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each run checks the instruction and memory bounds, selector reads, output store order, untouched neighbors, and the stack and saved registers on native return.

## Reproduction

Save the Python blocks below in the directory named by `PACKET`. From the repository root, use Python with Unicorn 2.1.4 and Capstone 5.0.7. Set `ORIL_IMAGE` and `ORIL_REEXTRACTED_IMAGE` to independent local extractions. Build a corrected index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/aperture-return-index` and set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 21ac1d48
```

Both native replay receipts have SHA-256 `27655bbbf737d9e6b51352e8fb236b7e479613376aa17c5628d60b556d0cafc1`.

### verify.py

```python
"""Replay the original aperture presenter with immutable prepared lens state."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, MODE4, MODE5 = 0x6386437c, 0x63864324, 0x63864354
LOOKUP, WRAPPER, FORMAT, DECODER = 0x63d12326, 0x63855e6c, 0x63855ed6, 0x63d12296
KIND, REV, FLAG, ORDER, RECORD = 0x642ff3b0, 0x642ff3b8, 0x6448bf3c, 0x6453964c, 0x6448bb0f
TABLE, DEFAULT = 0x64538efc, 0x6448b301
STACK, OUTPUT, RETURN = 0x11000000, 0x11010000, 0x11020000
SP = STACK + 0xd00
REG = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(12))
SAVED = [0x72760000+i for i in range(8)]
CODE = ((ENTRY,0x63864476),(MODE4,0x63864348),(MODE5,0x63864372),(0x638604f8,0x63860500),
        (LOOKUP,LOOKUP+4),(WRAPPER,0x63855ee6),(0x63d121ea,0x63d12224),
        (0x63d1223a,0x63d122fe),(0x635d9b28,0x635d9d7a),
        (0x63d122fe,0x63d12326),(0x63ab9e9c,0x63ab9eb4))
POOLS = ((0x63864348,0x63864354),(0x63864374,0x6386437c),(0x63864478,0x63864484),
         (0x63860500,0x63860504),(0x63855ee8,0x63855ef4))
CONFIG = ((KIND,KIND+4),(REV,REV+4),(FLAG,FLAG+1),(ORDER,ORDER+4),(RECORD,RECORD+0x25))
TRACK = (MODE4, MODE5, LOOKUP, WRAPPER, DECODER)

def stock(path):
    if not __debug__:
        raise RuntimeError("Use Python with assertions enabled")
    image = Path(path).read_bytes()
    assert len(image) == SIZE and sha256(image).hexdigest() == SHA
    return image

def dial(byte):
    return 10*(byte >> 4) + (byte & 15)

def record_fields(data):
    def decoded(value):
        return dial(value) if value>>4 < 10 and value&15 < 10 else 0
    first = decoded(data[5])
    return 10*first, 10*(decoded(data[6]) or first) if first else 0

class Presenter:
    def __init__(self,image):
        self.image=image
        self.rows={}
        labels={}
        for i in range(98):
            va=TABLE+i*16
            key,label=unpack_from("<II",image,va-BASE)
            self.rows.setdefault(key,(va,label))
            if label:
                length=image.index(b"\0",label-BASE,label-BASE+64)-(label-BASE)+1
                labels[label]=length
        self.labels=tuple((va,va+n) for va,n in labels.items())
        self.data=(*POOLS,*CONFIG,(TABLE,TABLE+98*16),*self.labels)
        self.cpu=cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        pages={p for lo,hi in (*CODE,*self.data) for p in range(lo&~4095,(hi+4095)&~4095,4096)}
        for p in pages:
            cpu.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
            cpu.mem_write(p,image[p-BASE:p-BASE+4096])
        for p in (STACK,OUTPUT):
            cpu.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        cpu.hook_add(u.UC_HOOK_CODE,self.step)
        cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)

    def step(self,cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc in TRACK:
            self.calls.append(pc)
        if pc==LOOKUP:
            sp=cpu.reg_read(arm.UC_ARM_REG_SP)
            assert tuple(cpu.reg_read(r) for r in REG[:3])==(sp,sp+0x60,self.key)
            assert bytes(cpu.mem_read(sp+0x60,8))==self.payload

    def access(self,cpu,kind,addr,size,value,_):
        if STACK+0xb00<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert addr in (OUTPUT+0x30,OUTPUT+0x32) and size==2
            self.writes.append((addr-OUTPUT,value&65535))
        else:
            assert any(a<=addr<addr+size<=b for a,b in self.data),(hex(addr),size)
            if addr in (KIND,REV,FLAG,ORDER):
                self.config_reads.append((addr,size))

    def replay(self,kind,revision,flag,order,key,raw):
        cpu=self.cpu
        signed=revision if revision < 2**31 else revision-2**32
        selected4=kind==4 and (signed>3 or flag!=0)
        selected5=kind==5 and signed>3
        self.key=key
        self.payload=raw if order!=2 else bytes(raw[i] for i in (0,2,1,4,3,5,6,7))
        for a,b in ((KIND,pack("<I",kind)),(REV,pack("<I",revision)),(FLAG,bytes([flag])),
                    (ORDER,pack("<I",order)),(RECORD+0x10,raw),(RECORD+0x23,pack("<H",key))):
            cpu.mem_write(a,b)
        cpu.mem_write(STACK+0xb00,b"\xb1"*0x200)
        cpu.mem_write(OUTPUT,b"\xa6"*0x48)
        for r,x in zip(REG,[OUTPUT,0,0,0,*SAVED],strict=True):
            cpu.reg_write(r,x)
        cpu.reg_write(arm.UC_ARM_REG_SP,SP)
        cpu.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        self.calls,self.writes,self.config_reads=[],[],[]
        calls=[MODE4]
        reads=[(KIND,4)]
        if kind==4:
            reads.append((REV,4))
            if signed<=3:
                reads.append((FLAG,1))
        expected=[]
        def pair(x,y):
            expected.extend(((0x30,x),(0x32,y)))
        stop=RETURN
        if selected4:
            first=10*dial(raw[5])
            pair(first, (10*dial(raw[6]) or first) if first else 0)
        else:
            calls.append(MODE5)
            reads.append((KIND,4))
            if kind==5:
                reads.append((REV,4))
            if selected5:
                calls.extend((LOOKUP,WRAPPER))
                reads.append((ORDER,4))
                normalized=key if key<4096 else key//10
                row,label=self.rows.get(normalized,(None,None))
                if any(self.payload) or not label:
                    stop=FORMAT
                    payload_pointer=SP-0x78+0x60 if any(self.payload) else row+8 if row else DEFAULT
                else:
                    calls.extend((DECODER,MODE5))
                    reads.extend(((KIND,4),(REV,4)))
                    pair(*record_fields(self.image[row-BASE+8:row-BASE+16]))
                    pair(0,0)
            else:
                pair(0,0)
        cpu.emu_start(ENTRY|1,stop,count=2400)
        assert cpu.reg_read(arm.UC_ARM_REG_PC)==stop
        assert self.calls==calls and self.config_reads==reads and self.writes==expected
        out=bytearray(b"\xa6"*0x48)
        for offset,value in expected:
            out[offset:offset+2]=pack("<H",value)
        assert bytes(cpu.mem_read(OUTPUT,len(out)))==out
        if stop==RETURN:
            assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP
            assert [cpu.reg_read(r) for r in REG[4:]]==SAVED
        else:
            assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP-0x88
            assert (cpu.reg_read(REG[0]),cpu.reg_read(REG[1]))==(SP-0x78,payload_pointer)
        return [kind,revision,flag,order,key,raw.hex(),hex(stop),expected]

def main(path):
    image=stock(path)
    runner=Presenter(image)
    cases=[]
    for kind,rev,flag in product((0,3,4,5,6,0xffffffff),(0,3,4,0x7fffffff,0x80000000,0xffffffff),(0,1,0xff)):
        cases.append(runner.replay(kind,rev,flag,3,20,bytes(8)))
    for first,second in product(range(256),(0,1,0x28,0x99,0xfa)):
        raw=bytes((0,0,0,0,0,first,second,0))
        cases.append(runner.replay(4,4,0,3,20,raw))
    keys=sorted(set(runner.rows)|{0xfff,0x1000,0xffff}|{k*10+9 for k in runner.rows if 4096<=k*10+9<=65535})
    for key in keys:
        cases.append(runner.replay(5,4,0,3,key,bytes(8)))
    for order in (0,2,3,0xffffffff):
        cases.append(runner.replay(5,4,0,order,20,bytes((1,2,3,4,5,6,7,8))))
    totals=Counter(c[6] for c in cases)
    print(json.dumps(dict(image_sha256=SHA,cases=cases,stops=totals),separators=(",",":")))

if __name__=="__main__":
    main(sys.argv[1])
```

### membership.py

```python
"""Verify the exact aperture presenter, original control edges and prior grade."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import (BASE, SHA, ENTRY, MODE4, MODE5, LOOKUP, WRAPPER, FORMAT, DECODER,
                    KIND, REV, FLAG, ORDER, RECORD, TABLE, DEFAULT, stock)

PREVIOUS = "docs/evidence/1940-avcam-aperture-presentation-values.md"
BRANCHES = (
    (0x63864388,"cbz","r0",0x638643bc),
    (0x63864392,"beq",None,0x63864468),
    (0x638643aa,"beq",None,0x6386446a),
    (0x638643c2,"beq",None,0x6386446e),
    (0x63864436,"cbz","r0",0x6386445a),
    (0x6386443a,"cbz","r1",0x6386445a),
    (0x6386444a,"cbz","r0",0x6386445e),
    (0x6386444e,"cbz","r1",0x6386445e),
    (0x63864464,"cbz","r0",0x63864472),
    (0x63855e7a,"cbz","r0",0x63855ed2),
    (0x63855e9e,"cbnz","r2",0x63855eae),
    (LOOKUP,"b.w",None,WRAPPER),
    (0x63855ee2,"b.w",None,DECODER),
)
CALLS = (
    (0x63864d98,0x63864cf0,ENTRY),(0x638665da,0x63866210,ENTRY),
    (0x63864382,ENTRY,MODE4),(0x638643bc,ENTRY,MODE5),(0x638643de,ENTRY,0x638604f8),
    (0x63864430,ENTRY,LOOKUP),(0x63864440,ENTRY,0x635d9b28),(0x63864452,ENTRY,0x635d9b28),
    (0x63864460,ENTRY,MODE5),(0x63855e76,WRAPPER,0x63d121ea),
    (0x63855e86,WRAPPER,0x635d9b28),(0x63855eb8,WRAPPER,0x63d122fe),(FORMAT,WRAPPER,0x63855b74),
)
PIC = (
    (0x63864324,0x63864348,0x63864326,KIND),(0x6386432e,0x6386434c,0x63864330,REV),
    (0x63864338,0x63864350,0x6386433a,FLAG),(0x63864354,0x63864374,0x63864356,KIND),
    (0x6386435e,0x63864378,0x63864360,REV),(0x6386438a,0x63864478,0x6386438c,RECORD),
    (0x638643c4,0x6386447c,0x638643c8,RECORD),(0x63864414,0x63864480,0x6386441a,RECORD),
    (0x638604f8,0x63860500,0x638604fa,ORDER),(0x63855e8e,0x63855ee8,0x63855e92,TABLE),
    (0x63855ea8,0x63855eec,0x63855eaa,DEFAULT),(0x63855ebc,0x63855ef0,0x63855ec0,TABLE),
)


def check(image,database,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(pc):
        return next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))

    with sqlite3.connect(Path(database).resolve().as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (264,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(site,owner,"bl") for site,owner,_ in CALLS[:2]]
        for site,owner,target in CALLS:
            assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                              (site,owner,target)).fetchall()==[("bl",)]
            i=insn(site)
            assert (i.mnemonic,int(i.op_str[1:],0))==("bl",target)

    for site,opcode,register,target in BRANCHES:
        i=insn(site)
        assert i.mnemonic==opcode
        assert i.op_str==((register+", ") if register else "")+f"#{target:#x}"
    assert [insn(pc).op_str for pc in (0x63864468,0x6386446a)]==["r3, [r4, #0x30]","r3, [r4, #0x32]"]
    assert all(insn(pc).mnemonic=="strh" for pc in (0x63864468,0x6386446a))
    for site,literal,add,target in PIC:
        i=insn(site)
        register,operand=i.op_str.split(", ",1)
        assert i.mnemonic=="ldr" and operand.startswith("[pc, #")
        assert ((site+4)&~3)+int(operand.split("#")[1][:-1],0)==literal
        j=insn(add)
        assert (j.mnemonic,j.op_str)==("add",register+", pc")
        assert (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff==target

    for ref in refs:
        locations=subprocess.check_output(["git","grep","-il",f"{ENTRY:08x}",ref,"--","docs"],text=True)
        assert locations.splitlines()==[f"{ref}:{PREVIOUS}"],(ref,locations)
        text=subprocess.check_output(["git","show",f"{ref}:{PREVIOUS}"],text=True)
        assert "support LOCATED for the containing entry" in text

    print(json.dumps({"image_sha256":SHA,"entry":hex(ENTRY),"size":264,"domain":"9R",
                      "previous":"LOCATED","checked_refs":refs,"indexed_calls":len(CALLS),
                      "original_branches":len(BRANCHES),"pic_resolutions":len(PIC),
                      "formatter_call_site":hex(FORMAT),"formatter_entry":"0x63855b74"},indent=2))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["21ac1d48"])
```

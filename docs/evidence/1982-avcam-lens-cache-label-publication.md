# E1982 — Publication of the cached lens label

The input is ILCE-6400 v2.00 stock ORIL, 16,674,456 bytes at 0x635c6000,
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected index has one canonical S9R T4.5 string at 0x63f0140c.
E1889 identified the stock table lookup and copy. E1926 established
the wrapper and a formatter boundary. E1981 verifies complete
label composition and the resulting numeric fields. This packet follows the
result into the native cache and publication path.

Stock table row 68 pairs key 20 with the label pointer at 0x64539340 for
`135mm F2.8 [T4.5] STF`. The same key with the nonzero canonical
row payload `0001350000280020` produces `135mm F2.8 STF` through
the original formatter. The verifier runs both through the same
pinned stock code with fixed stock formatting strings. It also uses
the resulting 64-byte label regions as opposite comparison inputs in
private, read-only-by-contract provider records.

The parent at 0x6383a210 runs its original cache-miss branch from
private record inputs. At 0x6383a284 it copies the input's eight bytes
to 0x64488427. At 0x6383a290 it invokes the original lookup with that
cache and the destination record at 0x642fbf28. The original sets
cache-valid byte 0x6448842f, then reaches the optional replacement
call at 0x6383a2ae only when its prepared predicates pass. The
record word at 0x6453964c must equal one in the tested branch. The
probe admits the original branch in which the value 18 at 0x642f3c04
returns zero from the local prerequisite compare and the later
prepared status word at 0x642fedec is zero. Other prerequisite states
and their producers remain outside the claim.

The replacement helper at 0x63860e30 checks type 0x3f using the
original selector at 0x63855f80. A zero enable byte at 0x6448b348
returns without writing the label. A nonzero byte reaches the
original 0x639c0010 Thumb-to-ARM interworking branch and then the
native copy at 0x63ab8098. Its exact sources and destination are:

- Destination 0x642fbf48, the cached record's label field at +0x20.
- Source at +0x17b of the separate prepared provider referenced through
  0x642fe7b8, whose stock image word is zero.
- Copy length 64 bytes.

This branch **replaces** the cached label. The parent publishes
the completed cache pointer into its original r7 output slot at
0x6383a2b6, publishes the raw payload cache into its second pointer
slot, and records key 20. The 32 preceding fraction bytes remain
consistent with the original lookup on both branches.

Ten native parent returns cross both original label routes with
five level/type pairs. The eight bypass controls retain the raw
native labels. The two eligible cases demonstrate replacement in
both directions, including a stock T4.5 label replaced with
`135mm F2.8 STF`. The verifier checks full label bytes, including
NUL and following bytes, the exact copy operand tuple, the original
published pointers, cache key, saved registers and restored SP.
The two receipts from separate extractions match SHA-256
`3b185c599f575473a1062098bf9e2122c32c354de5d3e4e6a5ca6ba836da096b`.

The tag supports LOCATED → DECOMPILED for this original record
publication path. Provider-pointer population, cache-hit behavior,
physical lens operation and UI presentation remain outside the
replay. This changes no function grade and claims no downstream
display sink. Main 21ac1d48 and #401 e4991726 still place the tag at
LOCATED, and live peer diffs through #405 did not promote it.

Save both Python blocks together in the directory named by `PACKET`. Save the `verify.py` block from [E1981](1981-avcam-complete-stock-lens-labels-and-aperture.md) alongside them as `lens_names.py`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected SQLite index. To check the prior grade from the merged upstream baseline, save its shard in the packet directory.

```sh
git show e888e0ba:docs/avcam-map/shards/S9R_residue.json > "$PACKET/prior-S9R.json"
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" "$PACKET/prior-S9R.json"
```

### verify.py

```python
"""Verify original publication of the cached lens name using the E1981 replay."""
from struct import pack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm
from lens_names import (BASE, INIT, LOCALE, LOOKUP, ORDER, OUT, PAYLOAD, R, RET,
                        Replay, SCRATCH, SHA, SIZE, SP, TABLE, TABLE_LABEL,
                        display, fraction_bytes, stock)

PUBLISH, REPLACE = 0x6383a210,0x63860e30
CACHE, CACHE_RAW, VALID, CACHE_KEY = 0x642fbf28,0x64488427,0x6448842f,0x6458df1a
PROVIDER_SLOT, PROVIDER, TYPE_ENABLE = 0x642fe7b8,0x13400000,0x6448b348
PUB_OUT, INPUT = OUT+0x100,OUT+0x104
AUX_CTX = 0x642fedec
CAPTURE = (PUBLISH,REPLACE,0x6383a290,0x6383a2ae,0x6383a2b2,0x639c0010)


class Route(Replay):
    def __init__(self,data):
        super().__init__(data)
        for p in (0x63829000,0x6383a000,0x6385a000,0x6385c000,0x639c0000,0x63d7a000):
            self.cpu.mem_map(p,4096,5)
            self.cpu.mem_write(p,self.original(p,4096))
        for p in (0x642f3000,0x642fb000,0x642fe000,0x64488000,0x645ab000,0x6458d000,0x645a2000,0x645a9000,PROVIDER):
            self.cpu.mem_map(p,4096,3)
            if p!=PROVIDER:
                self.cpu.mem_write(p,self.original(p,4096))
        for pc in CAPTURE:
            self.cpu.hook_add(u.UC_HOOK_CODE,self.trace,begin=pc,end=pc)

    def trace(self,cpu,pc,size,_):
        self.path.append((pc,*(cpu.reg_read(r) for r in R[:3])))

    def write(self,cpu,kind,va,size,value,_):
        if any(a<=va<va+size<=b for a,b in ((CACHE,CACHE+96),(CACHE_RAW,CACHE_RAW+9),
                                            (CACHE_KEY,CACHE_KEY+2),(PUB_OUT,INPUT+4),
                                            (0x6448b6f2,0x6448b6f3))):
            self.public_writes.append((va,size,value))
            return
        super().write(cpu,kind,va,size,value,_)

    def publish(self,raw,other,level,type_bit):
        cpu=self.cpu
        self.path,self.public_writes,self.writes,self.entries,self.side=[],[],[],[],set()
        self.handoffs,self.named_copy=[],[]
        for va,n in ((LOCALE,54),(INIT,8),(SCRATCH,21)):
            cpu.mem_write(va,self.original(va,n))
        for va,p in ((CACHE,b"\xa5"*96),(CACHE_RAW,bytes(9)),(CACHE_KEY,bytes(2)),
                     (PAYLOAD,raw),(PUB_OUT,bytes(4)),(INPUT,pack("<I",PAYLOAD)),
                     (ORDER,pack("<I",level)),(TYPE_ENABLE,bytes([type_bit])),
                     (0x642f3c04,pack("<I",18)),(AUX_CTX,bytes(4)),
                     (PROVIDER_SLOT,pack("<I",PROVIDER)),(PROVIDER+0x17b,other)):
            cpu.mem_write(va,p)
        saved=[0x52ab0000+n for n in range(8)]
        for r,v in zip(R,[PUB_OUT,INPUT,20,0,*saved],strict=True):
            cpu.reg_write(r,v)
        cpu.reg_write(arm.UC_ARM_REG_SP,SP)
        cpu.reg_write(arm.UC_ARM_REG_LR,RET|1)
        try:
            cpu.emu_start(PUBLISH|1,RET,count=60000)
        except u.UcError as error:
            raise AssertionError((hex(cpu.reg_read(arm.UC_ARM_REG_PC)),self.path)) from error
        assert cpu.reg_read(arm.UC_ARM_REG_PC)==RET
        assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP and [cpu.reg_read(r) for r in R[4:]]==saved
        assert bytes(cpu.mem_read(PUB_OUT,8))==pack("<II",CACHE,CACHE_RAW)
        assert bytes(cpu.mem_read(CACHE_RAW,9))==raw+b"\x01"
        assert bytes(cpu.mem_read(CACHE_KEY,2))==pack("<H",20)
        label=display(raw) if any(raw) else TABLE_LABEL
        stored=other if level==1 and type_bit else (label+bytes(1)).ljust(64,b"\xa5")
        assert bytes(cpu.mem_read(CACHE+32,64))==stored
        numeric_payload=raw if any(raw) else self.rows[20][2]
        assert bytes(cpu.mem_read(CACHE,32))==fraction_bytes(numeric_payload)[0]
        expected_copy=[(0x639c0010,CACHE+32,PROVIDER+0x17b,64)] if level==1 and type_bit else []
        assert [row for row in self.path if row[0]==0x639c0010]==expected_copy
        assert [row[0] for row in self.path]==[PUBLISH,0x6383a290,*([0x6383a2ae,REPLACE] if level==1 else []),*([0x639c0010] if level==1 and type_bit else []),0x6383a2b2]
        return [raw.hex(),level,type_bit,stored.split(bytes(1))[0].decode(),self.path,self.public_writes]


def main(path):
    data=stock(path)
    base=Replay(data)
    packed=base.rows[20][2]
    named=bytes.fromhex(base.run(LOOKUP,20,bytes(8))[8])[32:]
    generated=bytes.fromhex(base.run(LOOKUP,20,packed)[8])[32:]
    vm=Route(data)
    rows=[]
    for raw,other in ((bytes(8),generated),(packed,named)):
        for level,type_bit in ((0,0),(0,1),(1,0),(1,1),(2,1)):
            rows.append(vm.publish(raw,other,level,type_bit))
    print(json.dumps({"image_sha256":SHA,"publisher_returns":len(rows),"cases":rows},separators=(",",":")))


if __name__=="__main__":
    main(sys.argv[1])
```

### membership.py

```python
"""Check the stock lens tag, record row and original publication literals."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from verify import BASE,SHA,SIZE,TABLE,TABLE_LABEL,CACHE,CACHE_RAW,VALID,CACHE_KEY,PROVIDER_SLOT

FORMAT=0x63f0140c
PIC=((0x6383a288,0x6383a28e,"r0",CACHE),
     (0x6383a2a8,0x6383a2aa,"r0",CACHE),
     (0x6383a2b2,0x6383a2b4,"r3",CACHE),
     (0x6383a27a,0x6383a280,"r4",CACHE_RAW),
     (0x6383a294,0x6383a298,"r3",VALID),
     (0x6383a2be,0x6383a2c0,"r3",CACHE_KEY),
     (0x63860e34,0x63860e38,"r4",0x645a21e4),
     (0x63855f84,0x63855f86,"r3",0x6448b309))


def verify(image,index,ledgers):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==SIZE and sha256(image).hexdigest()==SHA
    thumb=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    arm=Cs(CS_ARCH_ARM,CS_MODE_ARM)

    def insn(va,decoder=thumb):
        i=next(decoder.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str

    def word(va):
        return unpack_from("<I",image,va-BASE)[0]

    for load,add,reg,want in PIC:
        m,op=insn(load)
        assert m=="ldr" and op.startswith(f"{reg}, [pc, #")
        pool=((load+4)&~3)+int(op.rsplit("#",1)[1][:-1],0)
        assert insn(add)==("add",f"{reg}, pc")
        assert (word(pool)+add+4)&0xffffffff==want
    assert 0x645a21e4+word(0x63860e60)==0x645a9088
    assert word(0x645a9088)==PROVIDER_SLOT and word(PROVIDER_SLOT)==0
    assert insn(0x6383a290)==("bl","#0x63d12326")
    assert insn(0x6383a2ae)==("bl","#0x63860e30")
    assert insn(0x6383a2b6)==("str","r3, [r7]")
    assert insn(0x63860e54)==("b.w","#0x639c0010")
    assert insn(0x639c0010)==("bx","pc")
    assert insn(0x639c0014,arm)==("b","#0x63ab8098")
    assert [word(TABLE+68*16+i) for i in (0,4)]==[20,FORMAT]
    assert image[FORMAT-BASE:FORMAT-BASE+len(TABLE_LABEL)+1]==TABLE_LABEL+bytes(1)
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchall()==[(SHA,)]
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        assert db.execute("select string_va from string_tag where tag='T4.5'").fetchall()==[(FORMAT,)]
        for address,size in ((0x6383a210,224),(0x63860e30,64)):
            assert db.execute("select size,region,origins from function where va=?",(address,)).fetchall()==[
                (size,"code","prologue")
            ]
    for path in ledgers:
        data=json.loads(path.read_text())
        assert data["domain"]=="9R" and data["image"]["sha256"]==SHA
        item,=(r for r in data["items"]["tags"] if r["tag"]=="T4.5")
        assert (item["strings"],item["state"])==(1,"LOCATED")
    return {"image_sha256":SHA,"tag":"T4.5","shard":"9R","format":hex(FORMAT),
            "cache":hex(CACHE),"provider_pointer_slot":hex(PROVIDER_SLOT),
            "original_publisher":"0x6383a210","original_replacement":"0x63860e30",
            "prior_ledgers_checked":len(ledgers)}


if __name__=="__main__":
    image,index,*ledgers=map(Path,sys.argv[1:])
    assert ledgers
    print(json.dumps(verify(image.read_bytes(),index,ledgers),indent=2))
```

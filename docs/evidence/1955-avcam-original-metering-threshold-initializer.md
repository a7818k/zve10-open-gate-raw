# E1955 — Original initializer for the forty metering thresholds

The ILCE-6400 v2.00 updater ORIL is 16,674,456 bytes at base
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected index has 58,144 function rows. The two exact S9R
prologues are `0x63b02580` (746 indexed bytes) and `0x63d991aa`
(16 indexed bytes).

The original initializer at `0x63b02580` writes the table at
`0x643b6c10` through 39 direct calls to the row writer at
`0x63d991aa` and one final tail branch at `0x63b027c6`. Membership
resolves the base directly from the original load and add at
`0x63b02584` and `0x63b0258a`. The E1948 consumer at `0x63b02334`,
attributed to `FC/aed/region_provider.cpp` by its original report source
at `0x63f6f270`, resolves the same table base at `0x63b02422–0x63b02428`
and `0x63b0243a–0x63b02446`. An aligned stock word at `0x63dcaf78`
holds the initializer's Thumb pointer `0x63b02581`. The corrected
index contains no direct incoming edge for that initializer.

Each of the 40 rows occupies 12 bytes. For row index `i` from 0 to 39,
the level is `floor(i/8)`, the extent is `64 + 8*(i mod 8)`, and the
threshold is the binary32 rounding of `(extent * 2**level) / 640`.
All 40 stock thresholds are distinct. Their original instruction
sources are 31 PC-relative floating-point bit patterns and nine
`mov.w` immediates. The writer stores the threshold word at +0, the
level word at +4, and the low extent halfword at +8 in that order.
It preserves the two padding bytes at +10 and +11 and returns the
input row pointer. The initializer returns the final row pointer,
`0x643b6de4`, through its last writer tail.

## Original replay and controls

The verifier copies the stock image bytes of the table page into private
emulator memory. The supplied image's 480 bytes at the table address
are all zero. Before original initialization, the control case with
width 640 and index 0 scans to slot 39, reads zero level and extent,
and stops at the original invalid-priority report `0x63b1d2ec`.
The verifier checks the report line, source and format operands and
the untouched output record.

The first original initializer return produces the 40 rows in that
same emulator instance. Three complete initializer calls verify all
40 writer argument tuples and exactly 120 ordered stores per call.
The second call produces the same table. A third call starts with
padding and fields deliberately filled with `0xa9` and verifies
that each writer replaces only the three fields. In 96 separate
direct returns, the writer's independent varied input words verify
narrowing, store order, adjacent canaries and its native return.

The consumer runs 128 times against the values written by the first
original initializer, without replacing the table with fixture
thresholds. Widths one below, at, and one above each threshold's
unscaled integer numerator, plus eight boundary widths, exercise all
40 selected row offsets. The verifier checks the exact ordered table
reads, selected level and extent, destination writes, preserved bytes
and normal returns. These are prepared offline consumer fixtures.
The replay establishes the producer and consumer on one private copy
of the table. Physical startup, scheduling, and the table contents
on a running camera remain unobserved. Physical boot status is
unchanged.

The local initialized-table and individual writer contracts support
two S9R `UNMAPPED → SPEC_READY` transitions. E1948's consumer and
report evidence retains its prior attribution.

## Reproduction

Use Python, Unicorn 2.1.4 and Capstone 5.0.7, the pinned ORIL input and
the corrected first-party index. Keep both scripts together
and run membership from the repository root. Optional prior
address-bearing ledgers can follow the index argument.

Save the Python blocks below as `verify.py` and `membership.py` in `PACKET`. To build a fresh stock index, run `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/round24-index` and set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

- Full twin receipt SHA-256 `620854f02336f5df383a03e76b726b4de6bdbd508a76c7520235a9daad0de8be`
- Published 480-byte table SHA-256 `f2cd2665f8b797a486d4af420d56a0fe8d567e092783d178e7140110c993387f`
- Published table with preserved `0xa9` padding SHA-256 `046ad9836700e8e0be13f20e652fc0f22c88436d4d7f26549ab51caa7a0c3a7c`

### verify.py

```python
"""Run the original threshold publisher, then its metering-region consumer in the same VM."""
from hashlib import sha256
from pathlib import Path
from random import Random
from struct import pack, pack_into, unpack
import json
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
SIZE = 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
PUBLISH, WRITE, CONSUME = 0x63b02580, 0x63d991aa, 0x63b02334
TABLE, REPORT, SLOT = 0x643b6c10, 0x63b1d2ec, 0x645a2380
STACK, OUT, CONTEXT, SOURCE, OFFSETS, RETURN = (0x12000000+i*0x10000 for i in range(6))
SP = STACK+0xc00
REGS = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
SAVED = tuple(0x45250000+i for i in range(8))
ROW_FIELDS = ((0,4),(4,4),(8,2))
RECORD_FIELDS = ((0,4),(4,4),(8,2),(10,2),(12,2),(14,2),(16,2),(18,1),(20,4),(24,1))
CODE = ((PUBLISH,0x63b027ca),(WRITE,0x63d991b6),(CONSUME,0x63b02562),
        (0x63d989b8,0x63d989f4),(0x63d98038,0x63d98146),(0x63d98f0e,0x63d98f18),
        (0x63d98f56,0x63d98f6e),(0x63d9925a,0x63d9932c),(0x63d99d06,0x63d99d2e),
        (0x63763ca8,0x63763cbe),(0x63763c20,0x63763c2e),(0x635d9b28,0x635d9d7a),
        (0x635d9d84,0x635d9d9e))
LITERALS = ((0x63b02564,0x63b02580),(0x63b027cc,0x63b0284c),(0x63763cc0,0x63763cc8),
            (0x63763c30,0x63763c38),(0x63d9808c,0x63d98092),(0x63d980ac,0x63d980b2),
            (SLOT,SLOT+4))
PRIVATE = ((STACK,4096),(OUT,4096),(CONTEXT,0x4000),(SOURCE,4096),(OFFSETS,4096))
U32 = 0xffffffff

def f32(value):
    return unpack("<f",pack("<f",value))[0]

def bits(value):
    return unpack("<I",pack("<f",value))[0]

def row(index):
    level, column = divmod(index,8)
    extent = 64+8*column
    threshold = f32((extent<<level)/640.0)
    return bits(threshold),level,extent

def record(level,extent,index,priority,pad):
    buf=bytearray([pad]*28)
    x=(32>>level)&~1
    y=16>>level
    distance=(x*(1<<level)-17)**2+(y*(1<<level)+9)**2
    pack_into("<IIHHHHHB",buf,0,level,index,x,y,extent,extent,0,priority)
    pack_into("<IB",buf,20,distance,0)
    return buf

class Replay:
    def __init__(self,image):
        self.cpu=cpu=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
        for p in sorted({p for lo,hi in (*CODE,*LITERALS) for p in range(lo&~4095,(hi+4095)&~4095,4096)}):
            cpu.mem_map(p,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
            cpu.mem_write(p,image[p-BASE:p-BASE+4096])
        # The sole writable image page is a private copy of the original data page.
        page=TABLE&~4095
        cpu.mem_map(page,4096,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        cpu.mem_write(page,image[page-BASE:page-BASE+4096])
        for p,n in PRIVATE:
            cpu.mem_map(p,n,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        cpu.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
        cpu.hook_add(uc.UC_HOOK_CODE,self.instruction)
        cpu.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.access)

    def instruction(self,cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc==WRITE:
            self.writer_args.append(tuple(cpu.reg_read(r) for r in REGS[:4]))

    def access(self,cpu,kind,address,size,value,_):
        if TABLE<=address<address+size<=TABLE+480:
            if kind==uc.UC_MEM_READ:
                self.table_reads.append((address-TABLE,size))
            else:
                self.writes.append((address,size,value & ((1<<(8*size))-1)))
            return
        if any(lo<=address<address+size<=hi for lo,hi in LITERALS):
            assert kind==uc.UC_MEM_READ
            return
        assert any(p<=address<address+size<=p+n for p,n in PRIVATE),hex(address)
        if kind==uc.UC_MEM_WRITE and not STACK<=address<STACK+4096:
            self.writes.append((address,size,value & ((1<<(size*8))-1)))

    def call(self,start,args,stop=RETURN):
        self.writes=[]
        self.table_reads=[]
        self.writer_args=[]
        c=self.cpu
        for reg,val in zip(REGS,(*args,*SAVED),strict=True):
            c.reg_write(reg,val)
        c.reg_write(arm.UC_ARM_REG_D8,0x400c000041200000)
        c.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        c.reg_write(arm.UC_ARM_REG_SP,SP)
        c.emu_start(start|1,stop,count=6000)
        assert c.reg_read(arm.UC_ARM_REG_PC)==stop
        if stop==RETURN:
            assert c.reg_read(arm.UC_ARM_REG_SP)==SP
            assert tuple(c.reg_read(r) for r in REGS[4:])==SAVED
            assert c.reg_read(arm.UC_ARM_REG_D8)==0x400c000041200000

    def publish(self):
        c=self.cpu
        before=bytes(c.mem_read(TABLE-4,488))
        expected=bytearray(before)
        args=[]
        writes=[]
        for i in range(40):
            addr=TABLE+12*i
            values=row(i)
            args.append((addr,*values))
            pack_into("<IIH",expected,4+i*12,*values)
            writes.extend((addr+o,n,v) for (o,n),v in zip(ROW_FIELDS,values,strict=True))
        self.call(PUBLISH,(0,0,0,0))
        assert self.writer_args==args and self.writes==writes and not self.table_reads
        assert bytes(c.mem_read(TABLE-4,488))==expected
        assert c.reg_read(REGS[0])==TABLE+39*12
        return sha256(expected[4:-4]).hexdigest()

    def consume(self,width,index,published):
        c=self.cpu
        src=bytearray(16)
        pack_into("<HHH",src,8,32,16,width)
        bank=CONTEXT+0x50+28*index
        for a,data in ((SOURCE,src),(OFFSETS,bytes(8)),(OUT,b"\xc7"*28),(bank,b"\xa3"*28),
                       (CONTEXT+0x3258,pack("<hh",17,-9)),(CONTEXT+0x32dc,pack("<HH",640,480)),
                       (SP,pack("<II",OFFSETS,bits(1.0)))):
            c.mem_write(a,bytes(data))
        selection=next((i for i in range(40) if f32(width/640.0)<=unpack("<f",pack("<I",row(i)[0]))[0]),39) if published else 39
        _,level,extent=row(selection) if published else (0,0,0)
        self.call(CONSUME,(OUT,CONTEXT,index,SOURCE),RETURN if published else REPORT)
        assert self.table_reads==[(12*i,4) for i in range(selection+1)]+[(12*selection+8,2),(12*selection+4,4)]
        expected=record(level,extent,index,int(published),0)
        assert bytes(c.mem_read(bank,28))==expected[:25]+b"\xa3"*3
        writes=[(bank+i,4) for i in range(0,24,4)]+[(bank+24,1)]
        if published:
            output=record(level,extent,index,1,0xc7)
            assert c.reg_read(REGS[0])==OUT and bytes(c.mem_read(OUT,28))==output
            writes.extend((OUT+i,n) for i,n in RECORD_FIELDS)
        else:
            assert tuple(c.reg_read(r) for r in REGS[:3])==(0x152,0x63f6f270,0x63f6f2b8)
            assert bytes(c.mem_read(OUT,28))==b"\xc7"*28
        assert [(a,n) for a,n,_ in self.writes]==writes
        return width,index,selection,level,extent

def run(image):
    assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
    assert image[TABLE-BASE:TABLE-BASE+480]==bytes(480)
    vm=Replay(image)
    control=vm.consume(640,0,False)
    digest=vm.publish()
    seen=[]
    for i in range(40):
        _,level,extent=row(i)
        for offset in (-1,0,1):
            seen.append(vm.consume((extent<<level)+offset,(0,399)[i%2],True))
    for width in (0,1,639,640,1919,1920,1921,65535):
        seen.append(vm.consume(width,1,True))
    assert {s[2] for s in seen}==set(range(40))
    assert digest==vm.publish()     # A second original call preserves the populated table.
    vm.cpu.mem_write(TABLE,b"\xa9"*480)
    padding_digest=vm.publish()
    assert padding_digest!=digest
    random=Random(2455)
    for _ in range(96):
        values=tuple(random.getrandbits(32) for _ in range(3))
        vm.cpu.mem_write(OUT,b"\x91"*20)
        vm.call(WRITE,(OUT+4,*values))
        narrowed=(*values[:2],values[2]&65535)
        assert bytes(vm.cpu.mem_read(OUT,20))==b"\x91"*4+pack("<IIH",*narrowed)+b"\x91"*6
        assert vm.writes==[(OUT+4+o,n,v) for (o,n),v in zip(ROW_FIELDS,narrowed,strict=True)]
        assert vm.cpu.reg_read(REGS[0])==OUT+4
    return {"image_sha256":SHA,"published_table_sha256":digest,"padding_table_sha256":padding_digest,
            "publisher_returns":3,"writes_each":120,"writer_returns":96,"uninitialized_control":control,
            "consumer_returns":len(seen),"selected_rows":len({s[2] for s in seen}),
            "ordered_cases_sha256":sha256(json.dumps(seen,separators=(",",":")).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(run(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check exact metering-table function membership and stock references."""
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import pack, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INIT, WRITER, TAIL = 0x63b02580, 0x63d991aa, 0x63b027c6
TABLE, POINTER = 0x643b6c10, 0x63dcaf78
ROWS = {INIT:746,WRITER:16}
PIC = ((0x63b02584,"r4",0x63b0258a),
       (0x63b02422,"r2",0x63b02424),
       (0x63b0243a,"r2",0x63b0243e))


def verify(image,index,prior):
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs = Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def disasm(lo,hi):
        return list(cs.disasm(image[lo-BASE:hi-BASE],lo))

    def word(va):
        return unpack_from("<I",image,va-BASE)[0]

    for load,reg,add in PIC:
        i = disasm(load,load+4)[0]
        j = disasm(add,add+4)[0]
        assert i.mnemonic=="ldr" and i.op_str.startswith(f"{reg}, [pc, #")
        assert (j.mnemonic,j.op_str)==("add",f"{reg}, pc")
        immediate = int(i.op_str.rsplit("#",1)[1][:-1],0)
        pool = ((load+4)&~3)+immediate
        assert (word(pool)+add+4)&0xffffffff==TABLE

    original = disasm(INIT,TAIL+4)
    calls, offsets, threshold_words = [], [], []
    literal_count = immediate_count = 0
    destination = threshold = None
    for i in original:
        if i.mnemonic=="mov" and i.op_str=="r0, r4":
            destination=0
        elif i.mnemonic=="add.w" and i.op_str.startswith("r0, r4, #"):
            destination=int(i.op_str.rsplit("#",1)[1],0)
        if i.mnemonic=="ldr" and i.op_str.startswith("r1, [pc, #"):
            assert threshold is None
            imm=int(i.op_str.rsplit("#",1)[1][:-1],0)
            threshold=word(((i.address+4)&~3)+imm)
            literal_count+=1
        elif i.mnemonic=="mov.w" and i.op_str.startswith("r1, #"):
            assert threshold is None
            threshold=int(i.op_str.rsplit("#",1)[1],0)
            immediate_count+=1
        if i.mnemonic in ("bl","b.w"):
            assert i.op_str==f"#{WRITER:#x}" and destination is not None
            calls.append((i.address,i.mnemonic))
            offsets.append(destination)
            assert threshold is not None
            threshold_words.append(threshold)
            destination=threshold=None
    assert len(calls)==40 and offsets==list(range(0,480,12))
    assert (literal_count,immediate_count)==(31,9)
    expected_words = [int.from_bytes(pack("<f",(extent<<level)/640.0),"little")
                      for level in range(5) for extent in range(64,121,8)]
    assert threshold_words==expected_words and len(set(threshold_words))==40
    assert calls[-1]==(TAIL,"b.w") and all(kind=="bl" for _,kind in calls[:-1])

    # This is an aligned address-bearing word only. It is not a claim that
    # a live caller loads the pointer or that the initializer executes at boot.
    assert word(POINTER)==INIT|1

    with avcam_shards._connect(index) as db:
        data = avcam_shards._signals(db)
        owners = avcam_shards._propagate(avcam_shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for va,size in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")
            ]
        assert not db.execute("SELECT 1 FROM call_edge WHERE callee_va=?",(INIT,)).fetchone()
        assert db.execute(
            "SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
            (WRITER,),
        ).fetchall()==[(site,INIT,"bl") for site,_ in calls[:-1]]

    matcher = re.compile(
        r"(?<!\w)(?:"+"|".join(form for va in ROWS for form in (hex(va),str(va)))+r")(?!\w)",re.I
    )
    for path in prior:
        assert not matcher.search(path.read_text()),path
    return {"image_sha256":SHA,"total_index_rows":58144,"shard":"9R",
            "entries":{hex(va):size for va,size in ROWS.items()},
            "indexed_initializer_incoming":0,"initializer_pointer_word":hex(POINTER),
            "table":hex(TABLE),"physical_rows":len(offsets),"stride":12,
            "distinct_thresholds":len(set(threshold_words)),
            "threshold_load_forms":{"pc_literal":literal_count,"mov_immediate":immediate_count},
            "direct_writer_calls":len(calls)-1,"writer_tail":hex(TAIL),
            "prior_files_checked":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```

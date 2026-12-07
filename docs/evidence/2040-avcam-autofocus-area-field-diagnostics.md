# E2040 — Autofocus area fields and comparison order

The package is the stock ILCE-6400 v2.00 ORIL at `0x635c6000`,
16,674,456 bytes with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E0780 identifies the AF-area comparison sites. E0781 identifies the
local writer. E1904 distinguishes the separate AF Area with Comparison
boundary. The eight proposed rows are canonical single-format S9R tags.

| Tag | Request | Saved address/type | Compare | Format |
| --- | --- | --- | --- | --- |
| af_area | +0x08 u8 | 0x64408104 word | 0x63bd7420 | 0x63f7e25f |
| af_area_alt | +0x11 u8 | 0x64408108 word | 0x63bd7436 | 0x63f7e293 |
| focus_area_local_num | +0x0d u16 LE | 0x6440810c u16 | 0x63bd748a | 0x63f7e32f |
| focus_area_semiwide_num | +0x0f u16 LE | 0x6440810e u16 | 0x63bd74a6 | 0x63f7e370 |
| focus_area_semiwide_num_ex | +0x14 u16 LE | 0x64408110 u16 | 0x63bd74c2 | 0x63f7e3b4 |
| focus_area_semimulti_num | +0x12 u16 LE | 0x64408112 u16 | 0x63bd74de | 0x63f7e3fb |
| spot_size | +0x16 u8 | 0x644081dc word | 0x63bd74f4 | 0x63f7e440 |
| focus_area_tracking_mode | +0x17 u8 | 0x644081e8 word | 0x63bd750a | 0x63f7e476 |

The original writer at `0x63bde14c` copies the fields from an isolated
prepared input record. It assembles halfwords from adjacent bytes,
zero-extends the word fields, and stores every input bit. Its fifteen
ordered stores include Spot X and Y and five other word fields.
It stores `spot_size` before the semimulti halfword. Before these
stores it increments the byte at `0x64408209` modulo 256 only when
the previous area word is nonzero and differs from the requested
byte. The verifier exercises all counter seeds under explicit
zero, equal and distinct prior-word fixtures. Using the packaged
quiet condition at slot `0x645a6be0 → 0x643334e8`, bit 0 of +0x32
clear, the writer returns 1 natively.

The original checker at `0x63bd7408` requires the entire marker word
to equal 1. It checks area and alternate area, then two additional
Spot X/Y coordinates, then the six remaining rows in table order.
There is no filtering by area or tracking enum in this comparison
sequence. The coordinate controls use saved `0x644080e8/ea`,
requests +9/+0x0b and the same sole formats `0x63f7e2cb/2fd`
that E2028 follows through the Touch Spot Focus checker. Here
they render with the distinct stock name `CheckSetAfArea`.
This additional use earns no coordinate grade. The writer's
0–255 domain is exhaustive on each byte operand. The six u16
lanes including the coordinates use 519 sampled values, covering
the constituent-byte sweeps and selected thresholds, rather than
all 65,536 halfwords. Separately staged wide words in the four
word slots confirm full-word comparisons and signed decimal
display, including signed 32-bit endpoints. No wider writer
is inferred.

The original formatter uses the stock name `CheckSetAfArea`
at `0x63f866d1` and the canonical format to produce:

```text
FW: LiroSeq ParamCheckErr@CheckSetAfArea[<tag>] cur:<decimal> req:<decimal>
```

The replay checks all 129 buffer bytes, the returned length
excluding NUL and registers at the first consumer `0x6393f794`,
where r0=1, r1 points to the buffer and r2 is the length capped
at 128. Before that consumer executes, the replay stops.
Tracking Mode mismatch tail-branches and earlier mismatches
call the logger normally. The quiet paths return with restored
SP and `0x64407c40` in r0. Both original setting rows share this
checker. The replay uses the ordinary local writer only. The AF
Area with Comparison writer and its delivery path remain outside
this proof, as do later reports, physical autofocus and display.

## Reproduction

Save both scripts in PACKET. Use Python, Unicorn 2.1.4, Capstone
5.0.7 and the corrected SQLite index for the pinned stock image.
Membership defaults to main `14eada64`. The same eight rows
were checked at `a2c3c52c` and the Round 38 heads `1438f752`,
`ecff2d18`, `02c8fffd` and `bf3573c7`. Those revisions may be
provided after the index path for another attribution check.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > first.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The verifier covers all 1,024 full-checker mismatch masks with
marker 1 and five alternate marker values including `0x101`.
Two independent stock extractions produced identical receipts
with 15,228 cases each, 9,319 first-consumer stops and 5,909 quiet
native returns. The receipt SHA-256 is
`be0adc6b9b2721c3f8c3bc52ce6bc81143330ad686e5a4567f254bc2fc970edf`.

The eight local format proposals advance DECOMPILED to SPEC_READY,
about 0.064171 overall percentage points. No command or function
credit is added.

### verify.py

```python
"""Render the stock AF-area setting records and local diagnostic text through their first local consumer."""
from hashlib import sha256
from pathlib import Path
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOGGER, FORMATTED, HANDOFF = 0x6393ff0c, 0x6393ff30, 0x6393f794
SAVED,SET,CHECK,LABEL=0x64407c40,0x63bde14c,0x63bd7408,0x63f866d1
NAME="CheckSetAfArea"
FIELDS=(
    ("af_area",8,0x64408104,4,0x63f7e25f),
    ("af_area_alt",0x11,0x64408108,4,0x63f7e293),
    ("spotX",9,0x644080e8,2,0x63f7e2cb),
    ("spotY",0x0b,0x644080ea,2,0x63f7e2fd),
    ("focus_area_local_num",0x0d,0x6440810c,2,0x63f7e32f),
    ("focus_area_semiwide_num",0x0f,0x6440810e,2,0x63f7e370),
    ("focus_area_semiwide_num_ex",0x14,0x64408110,2,0x63f7e3b4),
    ("focus_area_semimulti_num",0x12,0x64408112,2,0x63f7e3fb),
    ("spot_size",0x16,0x644081dc,4,0x63f7e440),
    ("focus_area_tracking_mode",0x17,0x644081e8,4,0x63f7e476),
)
OTHER_STORES=((0x644081ec,0x18),(0x64408114,0x19),(0x64408118,0x1a),
              (0x6440811c,0x1b),(0x64408120,0x1c))
COUNTER=0x64408209
ORDER=(0,1,2,3,4,5,6,8,7,9)
CONFIG_SLOT, CONFIG = 0x645a6be0, 0x643334e8
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bde000,0x63bd7000,0x63bd8000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x64408000,0x63e39000,0x63e3a000,0x63ed8000,0x63f7e000,0x63f7f000,0x63f86000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)
def s32(value):
    return value if value<0x80000000 else value-0x100000000

class Renderer:
    def __init__(self,image):
        assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
        self.image=image
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for p in CODE+DATA:
            perms=u.UC_PROT_READ
            if p in CODE: perms|=u.UC_PROT_EXEC
            if p in (SAVED&~4095,0x64408000,LOCALE&~4095,INIT&~4095): perms|=u.UC_PROT_WRITE
            vm.mem_map(p,4096,perms)
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(INPUT,4096,u.UC_PROT_READ)
        vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.read,begin=0x64408000,end=0x64408fff)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        label=NAME.encode()+b"\0"
        assert self.original(LABEL,len(label))==label
        assert int.from_bytes(self.original(CONFIG_SLOT,4),"little")==CONFIG
        assert self.original(CONFIG+0x32,1)[0]&1==0
        for tag,_,_,_,fmt_va in FIELDS:
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode()+b"\0"
            assert self.original(fmt_va,len(fmt))==fmt
            assert image.count(f"[{tag}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if 0x64408000<=a<a+n<=0x64409000:
            assert self.writing
            self.stores.append((a,n,value&((1<<(8*n))-1)))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

    def read(self,vm,kind,a,n,value,_):
        if not self.writing:
            self.reads.append((a,n))

    def enter(self,vm,pc,size,_):
        self.calls.append(tuple(vm.reg_read(r) for r in R[:4]))

    def complete(self,vm,pc,size,_):
        self.buffer=vm.reg_read(arm.UC_ARM_REG_SP)
        self.length=vm.reg_read(R[0])
        self.text=bytes(vm.mem_read(self.buffer,129))

    def handoff(self,vm,pc,size,_):
        assert self.buffer==vm.reg_read(arm.UC_ARM_REG_SP)
        assert (vm.reg_read(R[0]),vm.reg_read(R[1]),vm.reg_read(R[2]))==(1,self.buffer,min(self.length,128))
        assert self.text==bytes(vm.mem_read(self.buffer,129))
        vm.emu_stop()

    def run(self,old,new,marker,wide=None,previous=0,counter=0):
        vm=self.vm
        for a,n in ((INIT,8),(LOCALE,54)):
            vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,b"\xa5"*8192)
        self.reads=[];self.stores=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        baseline=bytearray((17+3*i)&127 for i in range(0x36))
        def request(values):
            for (_,offset,_,width,_),value in zip(FIELDS,values):
                size=2 if width==2 else 1
                baseline[offset:offset+size]=value.to_bytes(size,"little")
            vm.mem_write(INPUT,bytes(baseline))
        request(old)
        vm.mem_write(FIELDS[0][2],previous.to_bytes(4,"little"))
        vm.mem_write(COUNTER,bytes([counter]))
        page=bytearray(vm.mem_read(0x64408000,4096))
        self.writing=True
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        self.writing=False
        expected=[]
        if previous and previous!=old[0]:
            expected.append((COUNTER,1,(counter+1)&255))
        expected.extend((FIELDS[i][2],FIELDS[i][3],old[i]) for i in ORDER)
        expected.extend((addr,4,baseline[offset]) for addr,offset in OTHER_STORES)
        assert self.stores==expected,(previous,counter,self.stores,expected)
        for addr,width,value in expected:
            off=addr-0x64408000
            page[off:off+width]=value.to_bytes(width,"little")
        assert bytes(vm.mem_read(0x64408000,4096))==page
        for (_,_,addr,width,_),value in zip(FIELDS,old):
            assert bytes(vm.mem_read(addr,width))==value.to_bytes(width,"little")
        actual=old.copy()
        if wide is not None:
            lane,value=wide
            assert FIELDS[lane][3]==4 and value>255 and value&255==old[lane]
            actual[lane]=value
            vm.mem_write(FIELDS[lane][2],value.to_bytes(4,"little"))
        saved=tuple(bytes(vm.mem_read(a,4096)) for a in (0x64407000,0x64408000))
        request(new)
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert tuple(bytes(vm.mem_read(a,4096)) for a in (0x64407000,0x64408000))==saved
        i=next((i for i in range(len(actual)) if actual[i]!=new[i]),None)
        count=0 if marker!=1 else len(FIELDS) if i is None else i+1
        assert self.reads==[(field[2],field[3]) for field in FIELDS[:count]]
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==SAVED
            return ""
        tag,_,_,_,format_va=FIELDS[i]
        lhs,rhs=actual[i],new[i]
        expected=f"FW: LiroSeq ParamCheckErr@{NAME}[{tag}] cur:{s32(lhs)} req:{rhs}".encode()
        assert self.calls==[(format_va,LABEL,lhs,rhs)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        return self.text[:self.length].decode()


def verify(image):
    vm=Renderer(image)
    records=[]
    halves=sorted(set(range(256))|{x<<8 for x in range(256)}|
                  {257,999,1000,9999,10000,32767,32768,65534,65535})
    for i,(_,_,_,width,_) in enumerate(FIELDS):
        for value in (halves if width==2 else range(256)):
            old=[0x59]*10
            old[i]=value
            new=old.copy()
            limit=65535 if width==2 else 255
            for different in (value^limit,(value+1)&limit):
                new[i]=different
                records.append(vm.run(old,new,1))
    for mask in range(1024):
        old=[11,13,65535,256,1,32768,1024,10000,255,128]
        new=[v^(1 if mask&(1<<i) else 0) for i,v in enumerate(old)]
        for marker in (1,0,2,255,0x101,0xffffffff):
            records.append(vm.run(old,new,marker))
    for lane in (0,1,8,9):
        for value in (0x100,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
            old=[0x53]*10
            old[lane]=value&255
            records.append(vm.run(old,old,1,wide=(lane,value)))
            records.append(vm.run(old,old,0x101,wide=(lane,value)))
    for counter in range(256):
        old=[counter,0,3,4,5,6,7,8,9,10]
        for previous in (0,counter,256):
            records.append(vm.run(old,old,1,previous=previous,counter=counter))
    stats={}
    for tag,*_ in FIELDS:
        lengths=[len(text) for text in records if f"[{tag}]" in text]
        assert lengths
        stats[tag]={"renders":len(lengths),"min_length":min(lengths),"max_length":max(lengths)}
    return {"image_sha256":SHA,"cases":len(records),"formatted":sum(map(bool,records)),
            "quiet":records.count(""),"halfword_samples":len(halves),"formats":stats,
            "result_sha256":sha256(json.dumps(records).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2,sort_keys=True))
```

### membership.py

```python
"""Check canonical AF area labels and original comparison and writer sites."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FIELDS, LABEL, LOGGER, SAVED, SET, SHA

REFS=("14eada64",)


def verify(path,index,refs):
    assert __debug__
    blob=Path(path).read_bytes()
    assert len(blob)==16_674_456 and sha256(blob).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instruction(a):
        i=next(cs.disasm(blob[a-BASE:a-BASE+4],a))
        return i.mnemonic,i.op_str
    def pic(load,add,register):
        op,args=instruction(load)
        assert op=="ldr" and args.startswith(f"{register}, [pc, #")
        assert instruction(add)==("add",f"{register}, pc")
        offset=int(args.split("#")[1][:-1],0)
        return (unpack_from("<I",blob,((load+4)&~3)+offset-BASE)[0]+add+4)&0xffffffff
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        for command,writer in ((0x4029,SET),(0x412d,0x63be00fc)):
            assert db.execute("SELECT handler,checker FROM command WHERE command_id=?",(command,)).fetchone()==(writer|1,CHECK|1)
        assert instruction(0x63bd7412)==("cmp","r6, #1")
        assert instruction(0x63bd7416)==("bne.w","#0x63bd751e")
        compare_sites=(0x63bd7420,0x63bd7436,0x63bd7452,0x63bd746e,0x63bd748a,
                       0x63bd74a6,0x63bd74c2,0x63bd74de,0x63bd74f4,0x63bd750a)
        store_sites=(0x63bde17c,0x63bde180,0x63bde18e,0x63bde19e,0x63bde1ae,
                     0x63bde1bc,0x63bde1ca,0x63bde1dc,0x63bde1d2,0x63bde1e2)
        for i,(tag,req,addr,width,fmt) in enumerate(FIELDS):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=compare_sites[i]
            offset=addr-SAVED
            if width==2:
                assert instruction(compare-12)==("ldrb",f"r1, [r4, #{req+1:#x}]")
                low=str(req) if req<10 else hex(req)
                assert instruction(compare-10)==("ldrb",f"r3, [r4, #{low}]")
                assert instruction(compare-8)==("ldrh.w",f"r2, [r5, #{offset:#x}]")
                assert instruction(compare-4)==("orr.w","r3, r3, r1, lsl #8")
            else:
                base="r0" if i==0 else "r5"
                assert instruction(compare-6)==("ldr.w",f"r2, [{base}, #{offset:#x}]")
                arg=str(req) if req<10 else hex(req)
                assert instruction(compare-2)==("ldrb",f"r3, [r4, #{arg}]")
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            assert instruction(compare+(12 if i<9 else 16))==("bl" if i<9 else "b.w",f"#{LOGGER:#x}")
            m,operands=instruction(store_sites[i])
            assert m==("strh.w" if width==2 else "str.w") and operands.endswith(f", [r4, #{offset:#x}]")
        assert instruction(0x63bde15e)==("cmp","r1, r4")
        assert instruction(0x63bde162)==("beq","#0x63bde170")
        assert instruction(0x63bde164)==("cbz","r1, #0x63bde170")
        assert instruction(0x63bde16c)==("strb.w","r1, [r2, #0x5c9]")
        assert instruction(0x6393ff46)==("bl","#0x6393f794")
    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        rows={r["tag"]:r for r in shard["items"]["tags"]}
        assert all((rows[t]["state"],rows[t]["strings"])==("DECOMPILED",1) for t,*_ in FIELDS if t not in ("spotX","spotY"))
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "tags":{t:hex(fmt) for t,_,_,_,fmt in FIELDS if t not in ("spotX","spotY")},"prior_revisions":list(refs)}


if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:3],sys.argv[3:] or REFS),indent=2))
```

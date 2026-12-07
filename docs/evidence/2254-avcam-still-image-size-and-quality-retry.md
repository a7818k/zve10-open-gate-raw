# E2254 — BRC encode local sizing and retry decisions

E1784 verifies the native image rectangle predicate and the first `seq_brcEncode` format. The corrected stock index identifies all eight canonical formats and an original 896-byte owner at `0x638bc6e8`. The original Thumb literal and ADD sequences identify 12 argument producers, including repeated use of three formats. The generic index supplies three of these references. This packet verifies the original pointer and argument setup for every format.

| Format | Original report kind | Verified source line or operand class |
| --- | --- | --- |
| `0x63f0911c` | Image-object area error | `still_seq_enc.cpp` + line 0x71 |
| `0x63f0916d` | Stream-size error | same source + line 0x79 |
| `0x63f091b4` | Estimate error | same source + lines 0x9e, 0xaa, 0xba |
| `0x63f091e7` | Graph construction error | same source + lines 0xb3, 0xc3 |
| `0x63f0921e` | Quality estimation error | same source + line 0xcf |
| `0x63f09257` | Graph remake error | same source + line 0xe1 |
| `0x63f09290` | RetryEnc | status word, size word, retry count, binary64 promotion of binary32 quality |
| `0x63f092e7` | Retry Encode NG | status constant 12, size word, retry count |

The error windows enter independently after the corresponding earlier calls. Supplied status zero reaches the native quiet continuation. A nonzero word reaches the original report BL with unchanged status. No provider return is injected. Separately, original code computes the unsigned low word of record[+0x5c] − record[+0x64]. Values at or below 1,000 produce stream-size status 12. Above 1,000 it writes span − (span >> 4) at frame +0x1c and prepares the initial local record-copy call. The replay stops before that copy.

The initial encode-call preparation reduces binary32 quality by 5 only for mode 2 with quality strictly above 5. The post-encode window uses separately supplied status and encoded size. It computes limit as the low word of span + expansion. Status zero with unsigned size at or below limit publishes the quality word before the epilogue. A status other than zero or 0x33 with in-limit size preserves quality and forwards the status. Status 0x33 or unsigned size above limit reaches the RetryEnc BL at `0x638bc966`. The observed words and the stack binary64 value are report arguments. The logger body is outside the replay.

A separate window enters `0x638bc96a`, the original post-report continuation. The retry count is signed for the comparison to 3. Count 4 uses binary32 quality 50. Counts above 4 publish the current quality and reach Retry Encode NG. At counts up to 3, mode 2 also chooses 50. Mode 1 with a previous nonzero expansion reaches NG without publishing quality. With expansion zero, the original local getter reads the privately prepared numeric extent, and the original arithmetic rounds it up to 4 KiB, adds it to the stored end and rounds that sum up to 4 KiB. It writes the same result at record +0x5c and +0x60. These alignment checks use positive extents and in-range sums. The remaining retry paths subtract binary32 2 from quality. Each retry that continues increments the count and reaches the original encoder BL with the frame quality word, three prepared record addresses and the two original stack arguments. No encoding call executes.

Both stock extractions reproduce 404 bounded windows. These comprise 32 fixed-site error reports, 8 zero continuations, 16 span cases, 12 initial quality cases, 72 retry reports, 24 accepted and 48 unchanged-error decisions, 68 NG cases and 124 prepared retries. They include unsigned size equality and wrapped limits, count 3/4/5, signed-high-bit controls and distinct binary32 quality paths. The local code, report operands and subsequent retry preparation support LOCATED → DECOMPILED for the single S2A tag. The external encoding, report formatting or delivery, connected retry sequence and full owner return remain open.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root using Python with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Both independently unpacked ILCE-6400 v2.00 stock images have 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to `95a044f7`. Both copies also pass explicit refs `95a044f7 db04b76f 6ff81eea` after the index path. Matching receipt SHA-256 is `4fca157d6892e21a58fc6c330c4c8e36f46caf3d25d72c0661f409ca16f2c7a3`.

### verify.py

```python
"""Replay local span, report operands, and retry preparation in stock seq_brcEncode."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER=0x638bc6e8
FORMATS=(0x63f0911c,0x63f0916d,0x63f091b4,0x63f091e7,0x63f0921e,0x63f09257,0x63f09290,0x63f092e7)
SITES=((0x638bc702,0x638bc714,0,0x71),(0x638bc7ee,0x638bc800,2,0x9e),
       (0x638bc820,0x638bc832,2,0xaa),(0x638bc842,0x638bc896,3,0xb3),
       (0x638bc862,0x638bc874,2,0xba),(0x638bc884,0x638bc896,3,0xc3),
       (0x638bc8a4,0x638bc8b6,4,0xcf),(0x638bc8de,0x638bc8f0,5,0xe1))
LOG,RETRYLOG,NG,ENC,EPILOGUE=0x638bc732,0x638bc966,0x638bca3c,0x638bc928,0x638bca44
EXTENT=0x6432da24
DATA,STACK=0x22300000,0x22301000
REC,SIZE,OUT,IMG,AUX=(DATA+v for v in (0,0x200,0x300,0x400,0x600))
SP=STACK+0x800
M=0xffffffff
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((0x638bc702,0x638bc75c),(0x638bc7ee,0x638bc800),(0x638bc820,0x638bc832),
      (0x638bc842,0x638bc854),(0x638bc862,0x638bc874),(0x638bc884,0x638bc896),
      (0x638bc8a4,0x638bc8b6),(0x638bc8de,RETRYLOG),(0x638bc96a,0x638bc9b6),
      (0x638bca14,EPILOGUE),(0x63d2a98a,0x63d2a99e),(0x638bb6f8,0x638bb700),
      (0x63d2afb0,0x63d2afc0),(0x635d9b28,0x635d9b3e),(0x635d9d64,0x635d9d7a))


def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def bits(value):
    return unpack_from("<I",pack("<f",value))[0]


def f32(value):
    return unpack_from("<f",pack("<f",value))[0]


def align4k(value):
    return (value+4095)//4096*4096


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    rx={lo&~4095 for lo,hi in CODE}
    for page in rx|{EXTENT&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in rx else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (DATA,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    stops=set()
    stores=[]

    def instruction(cpu,pc,n,_):
        if pc in stops:
            cpu.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)

    def write(cpu,kind,address,size,value,_):
        assert SP-32<=address<address+size<=SP+0x10c or (
            REC+0x5c<=address<address+size<=REC+0x64 or address==OUT and size==4)
        if address>=SP or address<STACK:
            stores.append((address,size,value&((1<<(size*8))-1)))

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    counts=Counter()
    digest=sha256()

    def run(start,ends,regs,frame_words,data_words,extra=0):
        stops.clear()
        stops.update(ends)
        stores.clear()
        frame=bytearray(b"\xa5"*4096)
        data=bytearray(b"\x72"*4096)
        for off,value in frame_words.items():
            pack_into("<I",frame,0x800+off,value&M)
        for off,value in data_words.items():
            pack_into("<I",data,off,value&M)
        vm.mem_write(DATA,bytes(data))
        vm.mem_write(STACK,bytes(frame))
        vm.mem_write(EXTENT,pack("<I",extra))
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        for i,r in enumerate(R):
            vm.reg_write(r,regs.get(i,0x73450000+i)&M)
        vm.emu_start(start|1,0,count=220)
        stop=vm.reg_read(arm.UC_ARM_REG_PC)
        assert stop in stops and vm.reg_read(arm.UC_ARM_REG_SP)==SP,(hex(start),hex(stop))
        for address,size,value in stores:
            buf,offset=(data,address-DATA) if address<STACK else (frame,address-STACK)
            buf[offset:offset+size]=value.to_bytes(size,"little")
        assert vm.mem_read(DATA,4096)==data
        assert vm.mem_read(STACK,0x7e0)==frame[:0x7e0]
        assert vm.mem_read(SP,0x800)==frame[0x800:]
        out=[vm.reg_read(r) for r in R]
        digest.update(repr((start,stop,tuple(out[:4]),stores)).encode("ascii"))
        return stop,out

    for (start,quiet,key,line),status in product(SITES,(0,1,12,0x33,0x80000001)):
        stop,out=run(start,(quiet,LOG),{0:status},{},{})
        assert not stores
        if status:
            assert (stop,out[:4],out[4])==(LOG,[FORMATS[key],status,0x63f0915b,line],status),(hex(start),out[:4])
            counts["producer_reports"]+=1
        else:
            assert stop==quiet
            counts["producer_quiet"]+=1

    for span,start_offset in product((0,999,1000,1001,1023,1024,0x80000001,0xffffffff),(16,10000)):
        stop,out=run(0x638bc714,(LOG,0x638bc75c),{5:IMG,7:REC,4:0},{},
                     {0x5c:(start_offset+span)&M,0x64:start_offset})
        if span<=1000:
            assert (stop,out[:4],stores)==(LOG,[FORMATS[1],12,0x63f0915b,0x79],[])
        else:
            assert stop==0x638bc75c and out[:3]==[SP+0x24,IMG,0x84]
            assert stores==[(SP+offset,4,value) for offset,value in (
                (0xcc,0),(0xc8,bits(95)),(0xc0,bits(50)),(0xc4,0),
                (0xb8,bits(10)),(0xbc,0),(0x1c,span-(span>>4)))]
        counts["span"]+=1

    for status,(span,extra),offset,quality,tries in product(
            (0,1,0x33,0xffffffff),((1001,0),(1001,13),(0xfffffff0,32)),(-1,0,1),(5.5,73.25),(0,4)):
        limit=(span+extra)&M
        size=(limit+offset)&M
        stop,out=run(0x638bc92c,(RETRYLOG,EPILOGUE),{0:status,5:SIZE,6:tries,9:extra,11:span},
                     {0xd4:bits(quality),0x10c:OUT},{0x200:size})
        if status==0x33 or size>limit:
            assert (stop,out[:4])==(RETRYLOG,[FORMATS[6],status,size,tries])
            assert bytes(vm.mem_read(SP,8))==pack("<d",quality)
            counts["retry_reports"]+=1
        elif status==0:
            assert (stop,out[4],stores)==(EPILOGUE,0,[(OUT,4,bits(quality))])
            counts["accepted"]+=1
        else:
            assert (stop,out[4],stores)==(EPILOGUE,status,[])
            counts["unchanged_errors"]+=1

    for mode,quality in product((0,1,2),(3.0,5.0,5.125,74.25)):
        stop,out=run(0x638bc8f0,(ENC,),{5:IMG,7:REC,8:SIZE,10:AUX},
                     {0xd4:bits(quality),0x104:mode},{})
        q=bits(quality-5 if mode==2 and quality>5 else quality)
        assert (stop,out[:4],out[6],out[9])==(ENC,[IMG,REC,AUX,q],0,0)
        assert bytes(vm.mem_read(SP,8))==pack("<II",SIZE,0)
        initial=[(SP+0xd4,4,q)] if mode==2 and quality>5 else []
        assert stores==initial+[(SP+4,4,0),(SP,4,SIZE)]
        counts["initial_quality"]+=1

    for mode,tries,quality,extra,staged in product(
            (0,1,2),(0,1,3,4,5,9,0x80000000,0xffffffff),(5.5,72.25),(0,4096),(1,4097)):
        stop,out=run(0x638bc96a,(ENC,NG),{5:SIZE,6:tries,7:REC,8:IMG,9:extra,10:AUX},
                     {0xd4:bits(quality),0x104:mode,0x10c:OUT},{0x200:3456,0x5c:65537},staged)
        signed=tries-(1<<32) if tries&1<<31 else tries
        if signed>4 or (signed<=3 and mode==1 and extra):
            assert (stop,out[:4],out[4])==(NG,[FORMATS[7],12,3456,tries],12)
            assert stores==([(OUT,4,bits(quality))] if signed>4 else [])
            counts["retry_ng"]+=1
        else:
            q=50 if signed==4 or mode==2 else f32(quality-2)
            assert (stop,out[:4],out[6])==(ENC,[IMG,REC,AUX,bits(q)],(tries+1)&M)
            assert bytes(vm.mem_read(SP,8))==pack("<II",SIZE,0)
            adjustment=[]
            if signed<=3 and mode==1:
                rounded=align4k(staged)
                expected=align4k(65537+rounded)
                assert out[9]==rounded
                adjustment=[(REC+0x5c,4,expected),(REC+0x60,4,expected)]
            assert stores==adjustment+[(SP+0xd4,4,bits(q)),(SP+4,4,0),(SP,4,SIZE)]
            counts["retry_ready"]+=1
    return dict(image_sha256=SHA,observations=dict(sorted(counts.items())),
                transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify all eight canonical formats and the stock code that constructs arguments."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from verify import BASE,ENC,EXTENT,FORMATS,LOG,NG,OWNER,RETRYLOG,SHA,stock

TAG="seq_brcEncode"
FORMAT_SITES=((0x638bc706,0x638bc70e,0),(0x638bc726,0x638bc72e,1),
              (0x638bc7f2,0x638bc7fa,2),(0x638bc824,0x638bc82c,2),
              (0x638bc846,0x638bc84e,3),(0x638bc866,0x638bc86e,2),
              (0x638bc888,0x638bc890,3),(0x638bc8a8,0x638bc8b0,4),
              (0x638bc8e2,0x638bc8ea,5),(0x638bc95a,0x638bc95e,6),
              (0x638bc97a,0x638bc97e,7),(0x638bca26,0x638bca2e,7))
UNIQUE_XREFS={2:0x638bc82c,3:0x638bc890,4:0x638bc8b0}


def check(image,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=dc.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    def word(addr):
        return unpack_from("<I",image,addr-BASE)[0]
    def string(addr):
        return image[addr-BASE:addr-BASE+140].split(b"\0",1)[0].decode("ascii")

    for load,add,key in FORMAT_SITES:
        mnemonic,operand=op(load)
        assert mnemonic=="ldr" and operand.startswith("r0, [pc, #")
        literal=((load+4)&~3)+int(operand.split("#",1)[1][:-1],0)
        assert op(add)==("add","r0, pc")
        assert (word(literal)+add+4)&0xffffffff==FORMATS[key]
    for pc in LOG,RETRYLOG,NG:
        assert op(pc)==("bl","#0x638bb910")
    assert op(ENC)==("bl","#0x63d2a80a")
    assert op(0x638bc71e)==("bl","#0x63d2a990")
    assert op(0x638bc73e)==("bl","#0x63d2a98a")
    assert op(0x63d2a990)==("cmp.w","r0, #0x3e8")
    assert op(0x63d2a98a)==("sub.w","r0, r0, r0, lsr #4")
    assert 0x638bb6fe+word(0x638bb700)+0x14==EXTENT
    assert word(EXTENT)==0 and unpack_from("<f",image,0x638bca4c-BASE)[0]==50.0
    assert string(0x63f0915b)=="still_seq_enc.cpp"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("select size,region from function where va=?",(OWNER,)).fetchall()==[(896,"code")]
        assert db.execute("select string_va from string_tag where tag=? order by string_va",(TAG,)).fetchall()==[
            (va,) for va in FORMATS]
        for i,va in enumerate(FORMATS):
            assert "[seq_brcEncode]" in string(va)
            assert db.execute("select text from string where va=?",(va,)).fetchall()==[(string(va),)]
            got=db.execute("select function_va,site_va from string_ref where string_va=?",(va,)).fetchall()
            assert got==([(OWNER,UNIQUE_XREFS[i])] if i in UNIQUE_XREFS else [])
    for ref in refs:
        path="docs/avcam-map/shards/S2A_mode_sequencer.json"
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))
        item,=[t for t in shard["items"]["tags"] if t["tag"]==TAG]
        assert (item["state"],item["strings"],item["auto"]["domain"])==("LOCATED",8,"2A")
        assert "E1784" in item["notes"]
    print(json.dumps(dict(image=SHA,shard="S2A",formats=[hex(va) for va in FORMATS],
                          native_pointer_sites=len(FORMAT_SITES),refs=refs)))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("95a044f7",))
```

# E2153 — Panorama canvas sequence checks and stitch record publication

The stock ILCE-6400 v2.00 panorama code uses different rules for its stitch and canvas end messages. It also compares an incoming request byte with a widened sequence number. The comparison crosses 255 without wrapping to zero. This study runs the original local branches and formatter for all seven `PanoramaStitch` formats, eight `UpdateSweepCanvas` formats, and the single `Panorama` capture-start marker.

The ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0782 and E1878 identify earlier report operands. E2149 examines the separate start and end routines. The trials here exercise the stitch owner at `0x638ba69c`, the canvas owner at `0x638bb184`, and a separate capture-start label.

## Stitch decision and publication

At `0x638ba884` the original reads the unsigned byte at +0x14 of the prepared record. Values 1, 3, 6 and 8 advance. The other 252 values produce the line-0x112 diagnostic. Five separate post-open and five post-close windows render their respective source lines after a nonzero incoming result. Each zero control reaches its local continuation. The actual open, close and stitch operations precede these windows.

At `0x638ba9aa`, a nonzero end-stage result is printed at line 0x176. The value the owner retains in R5 prefers the preceding stitch result if it was nonzero, even when the text prints the newer result. For an incoming zero end-stage result the original copies eleven words from stack +0x64 to `0x6432d850`. It then copies four bytes from +0xa of the pointed-to record to `0x6441b8ce` using the stock copy routine. Thirty-two fixtures verify the exact 48 destination byte addresses, their order and contents, and the adjacent canaries.

At the final branch beginning at `0x638baaba`, R4 zero bypasses this report regardless of the earlier R5. When R4 is nonzero the original formats R5 if nonzero, otherwise R4. The canvas final branch beginning at `0x638bb5e8` instead reports the first nonzero of R4 and R5. Only two zero values suppress its message.

## Canvas sequence and first error

At `0x638bb266`, the local code reads the incoming record's +0x48 word and request byte. It stores the supplied preceding R0 into two local stack slots. The table follows the decisions in their original order. The “status” column is the printed hexadecimal status field. It is separate from the error word, which is 1 on the listed reporting paths.

| First matching condition | Result |
| --- | --- |
| The incoming +0x48 word equals 1 | Reports status 0x100. |
| The companion count at +4 is zero | Reports status 0x2. |
| Saved word +0x10 equals 1 | Request 0 advances. Other request bytes report status 0x10. |
| The widened saved byte plus one differs from the request byte | Reports status 0x10. |
| The matching next value is at least the unsigned count | Reports status 0x4. |
| The saved word at +8 is zero | Reports status 0x8. |
| All preceding conditions pass | Advances to `0x638bb33c`. |

The saved record for the latter decisions starts at `0x6432da10`. In the complete previous-byte sweep, each value is paired with the nominal successor and both adjacent request bytes at count 257. Previous byte 254 matches request 255. Previous byte 255 matches no incoming byte. The original increments the widened byte to 256. A separate private-record latch at `0x638bb576` stores and reports the new status only when that status is nonzero and the old word at +0xc is zero. Every latch trial verifies its exact write or absence of writes.

The single capture-start string uses another reporter. Mode 7, flag zero and a nonzero count reach an intervening call with R0 equal to 150. A separate post-call window at `0x638c3ad4` renders the literal marker. The intervening operation and downstream use remain open.

## Verified scope and reproduction

The two stock reporting routines call the native formatter at `0x63abea24`. Each formatted case checks the call arguments, the genuine return length, exact ASCII bytes, terminating NUL and the rest of its 129-byte destination. Each preparation, copy, branch and formatted result runs in bounded emulation with stock code and declared private data. The 2,681 trials per extraction comprise 2,095 formatted results and 586 other observed stops, including 32 completed local publications. A complete capture, an external log sink and the live producers of prepared records remain outside these results.

All three S9R tags advance from LOCATED to DECOMPILED for the verified local operations. Save the two Python fences under `PACKET`. Run from the repository root using Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$SECOND_ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" ffd8e757 9c9d6aac
PYTHONPATH=. python "$PACKET/membership.py" "$SECOND_ORIL_IMAGE" "$AVCAM_INDEX" ffd8e757 9c9d6aac
```

The byte-identical receipts from two independent stock extractions have SHA-256 `553e615dadb2acd63581737e1cf0c9023bb5322edfb678400b343bf7f00aa4dc`.

### verify.py

```python
"""Verify local panorama record selection, publication and diagnostic formatting."""
from hashlib import sha256
from itertools import product
import json
import re
from pathlib import Path
from struct import pack, pack_into
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16674456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, SP, REC, AUX = 0x16000000, 0x16003600, 0x16005000, 0x16006000
STATE, OUTPUT, SMALL = 0x6432da10, 0x6432d850, 0x6441b8ce
LOG, MARK, FORMAT, RETURN, MARK_RETURN = 0x638bb910, 0x6393ff0c, 0x63abea24, 0x638bb926, 0x6393ff30
WORK = ((0x643aa2c0,54),(0x6455e6d4,8))
CODE = (0x638ba000,0x638bb000,0x638c3000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
        0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA = (0x63e39000,0x63e3a000,0x63ed8000,0x63f08000,0x63f0a000,
        0x643aa000,0x6455e000,STATE&~4095,SMALL&~4095)
R = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
STITCH, SWEEP = 0x63f08687, 0x63f08903
FILES = {STITCH:"still_cnt_panoramaStitch.cpp",SWEEP:"still_cnt_panoramaSweep.cpp"}
FORMATS = {
 0x63f08657:"[PanoramaStitch] UnitOpen() Err: 0x%08x : %s:%d",
 0x63f086a4:"[PanoramaStitch] Err: 0x%08x : %s:%d",
 0x63f086c9:"[PanoramaStitch] seq_initStitch() Err! err: 0x%08x %s:%d",
 0x63f08702:"[PanoramaStitch] seq_panoramaParallelStitch() Err! err: 0x%08x %s:%d",
 0x63f08747:"[PanoramaStitch] seq_endStitch() Err! err: 0x%08x %s:%d",
 0x63f0877f:"[PanoramaStitch] UnitClose() Err: 0x%08x : %s:%d",
 0x63f087b0:"[PanoramaStitch] End  err: 0x%08x",
 0x63f089e5:"[UpdateSweepCanvas] UnitOpen() Err: 0x%08x : %s:%d",
 0x63f08a18:"[UpdateSweepCanvas] Err: 0x%08x, status: 0x%08x ReqID: 0x%04x",
 0x63f08a56:"[UpdateSweepCanvas] Err! %s:%d",
 0x63f08a75:"[UpdateSweepCanvas] seq_brcEncode() Err! %s:%d",
 0x63f08aa4:"[UpdateSweepCanvas] SWEEP_ERROR Err: 0x%08x, ReqID: 0x%04x",
 0x63f08adf:"[UpdateSweepCanvas] SWEEP_ERROR! %s:%d",
 0x63f08b06:"[UpdateSweepCanvas] UnitClose() Err: 0x%08x : %s:%d",
 0x63f08b3a:"[UpdateSweepCanvas] End  err: 0x%08x",
 0x63f0a888:"FW: [Panorama][DEBUG]CAPTURE_START"}
# Independent windows beginning just after a preceding photographic operation.
STATUS_SITES = (
 (0x638ba796,0x638ba7a8,0x638ba94c,0x63f08657,0xc3),
 (0x638ba7d2,0x638ba7e4,0x638ba94c,0x63f08657,0xcd),
 (0x638ba800,0x638ba812,0x638ba94c,0x63f08657,0xd7),
 (0x638ba82e,0x638ba840,0x638ba94c,0x63f08657,0xe1),
 (0x638ba868,0x638ba87a,0x638ba94c,0x63f08657,0xeb),
 (0x638ba93a,0x638ba954,0x638ba94c,0x63f086c9,0x13b),
 (0x638ba98c,0x638ba9a6,0x638ba9a2,0x63f08702,0x16d),
 (0x638baa0a,0x638baa20,0x638baa1c,0x63f0877f,0x190),
 (0x638baa30,0x638baa46,0x638baa42,0x63f0877f,0x198),
 (0x638baa56,0x638baa6c,0x638baa68,0x63f0877f,0x1a0),
 (0x638baa7c,0x638baa92,0x638baa8e,0x63f0877f,0x1a8),
 (0x638baaa2,0x638baace,0x638baab4,0x63f0877f,0x1b0),
 (0x638bb206,0x638bb21e,0x638bb258,0x63f089e5,0x152),
 (0x638bb246,0x638bb25e,0x638bb258,0x63f089e5,0x161),
 (0x638bb5a8,0x638bb5c2,0x638bb5ba,0x63f08b06,0x298),
 (0x638bb5d0,0x638bb5f6,0x638bb5e2,0x63f08b06,0x2a0))
STATUS = (0,1,7,0xff,0x12345678,0x80000000,0xffffffff)


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
    for va,string in (FILES|FORMATS).items():
        expected=string.encode()+b"\0"
        assert image[va-BASE:va-BASE+len(expected)]==expected
    return image


class Panorama:
    def __init__(self,image):
        self.image=image
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page in (*CODE,*DATA):
            perms=u.UC_PROT_READ
            if page in CODE: perms|=u.UC_PROT_EXEC
            if page in (STATE&~4095,SMALL&~4095,0x643aa000,0x6455e000): perms|=u.UC_PROT_WRITE
            vm.mem_map(page,4096,perms)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(STACK,16384,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(REC,4096,u.UC_PROT_READ)
        vm.mem_map(AUX,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        self.initial=vm.context_save()
        for pc in (LOG,MARK,FORMAT): vm.hook_add(u.UC_HOOK_CODE,self.observe,begin=pc,end=pc)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.writes)
        self.formats=set()
        self.counts={}
        self.digest=sha256()

    def writes(self,vm,kind,addr,width,value,data):
        if STACK<=addr<addr+width<=SP+0x80 or any(lo<=addr<addr+width<=lo+n for lo,n in WORK):return
        assert any(lo<=addr<addr+width<=lo+n for lo,n in self.allowed),(hex(addr),width)
        self.stores.append((addr,width,value&((1<<(8*width))-1)))

    def observe(self,vm,pc,width,data):
        call,fmt,*args=self.report
        marker=fmt==0x63f0a888
        if pc==FORMAT:
            frame=vm.reg_read(arm.UC_ARM_REG_SP)
            assert tuple(vm.reg_read(reg) for reg in R[:3])==(frame+(0 if marker else 4),129,fmt)
            assert vm.reg_read(arm.UC_ARM_REG_LR)==((MARK_RETURN if marker else RETURN)|1)
        else:
            assert pc==(MARK if marker else LOG) and vm.reg_read(arm.UC_ARM_REG_LR)==call+5
            assert tuple(vm.reg_read(reg) for reg in R[:1+len(args)])==(fmt,*args)
        self.events.append(pc)

    def run(self,kind,start,regs,report=(),quiet=None,fixture=(),allowed=()):
        vm=self.vm
        vm.context_restore(self.initial)
        vm.mem_write(STACK,b"\xa5"*16384)
        for lo,n in WORK: vm.mem_write(lo,self.image[lo-BASE:lo-BASE+n])
        for addr,data in fixture: vm.mem_write(addr,data)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        for reg,val in regs.items():vm.reg_write(R[reg],val)
        self.report,self.allowed=report,allowed
        self.stores,self.events=[],[]
        marker=bool(report) and report[1]==0x63f0a888
        stop=(MARK_RETURN if marker else RETURN) if report else quiet
        vm.emu_start(start|1,stop,count=60000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop,(hex(start),hex(stop))
        result=b""
        if report:
            _,fmt,*args=report
            assert self.events==[MARK if marker else LOG,FORMAT]
            conversions=re.findall(r"%[0-9]*([dsx])",FORMATS[fmt])
            values=tuple(FILES[value] if code=="s" else value
                         for code,value in zip(conversions,args,strict=True))
            result=(FORMATS[fmt]%values).encode()
            frame=vm.reg_read(arm.UC_ARM_REG_SP)+(0 if marker else 4)
            suffix=b"\0" if marker else b"\xa5"
            assert vm.reg_read(R[0])==len(result)
            assert vm.mem_read(frame,129)==result+b"\0"+suffix*(128-len(result))
            self.formats.add(fmt)
        else: assert not self.events
        key=kind+("_formatted" if report else "_quiet")
        self.counts[key]=self.counts.get(key,0)+1
        self.digest.update(pack("<II",start,stop)+result+b"\0")


def verify(path):
    p=Panorama(stock(path))
    for start,quiet,call,fmt,line in STATUS_SITES:
        source=SWEEP if start>=0x638bb000 else STITCH
        for status in STATUS:
            report=(call,fmt,status,source,line) if status else ()
            p.run("status",start,{0:status},report,quiet)
    for kind in range(256):
        ok=kind in (1,3,6,8)
        p.run("stitch_byte",0x638ba884,{5:REC},() if ok else (0x638ba8a8,0x63f086a4,1,STITCH,0x112),
              0x638ba8ae,[(REC+0x14,bytes([kind]))])
    for x,y in product(STATUS,repeat=2):
        p.run("stitch_end",0x638ba9aa,{0:x,6:y},
              (0x638ba9c6,0x63f08747,x,STITCH,0x176) if x else (),0x638ba9cc)
        assert p.vm.reg_read(R[5])==(y or x)
        p.run("stitch_final",0x638baaba,{4:x,5:y},
              (0x638baac8,0x63f087b0,y or x) if x else (),0x638baace)
        p.run("canvas_final",0x638bb5e8,{4:x,5:y},
              (0x638bb5fe,0x63f08b3a,x or y) if x or y else (),0x638bb602)
    for seed in range(32):
        wide=bytes((seed*13+i*17)&255 for i in range(44))
        tail=bytes((seed*37+i)&255 for i in range(4))
        p.run("stitch_publish",0x638ba9aa,{0:0,6:seed},quiet=0x638ba9fa,fixture=(
            (SP+0x64,wide),(SP+0x50,pack("<I",REC)),(REC+10,tail),
            (OUTPUT-1,b"\x65"*46),(SMALL-1,b"\x7c"*6)),allowed=((OUTPUT,44),(SMALL,4)))
        assert p.vm.mem_read(OUTPUT-1,46)==b"\x65"+wide+b"\x65"
        assert p.vm.mem_read(SMALL-1,6)==b"\x7c"+tail+b"\x7c"
        written=[addr+i for addr,n,value in p.stores for i in range(n)]
        assert written==[*range(OUTPUT,OUTPUT+44),*range(SMALL,SMALL+4)]
    for mode,count,first,request,previous,extent in product((0,1,2),(0,1,256,257),
            (0,1,2),(0,1,2,255),(0,1,254,255),(0,1)):
        seq=previous+1
        if mode==1: bit,site=256,0x638bb27c
        elif count==0: bit,site=2,0x638bb29a
        elif first==1: bit,site=(16,0x638bb2c2) if request else (0,0)
        elif seq!=request: bit,site=16,0x638bb32a
        elif seq>=count: bit,site=4,0x638bb2ea
        elif extent==0: bit,site=8,0x638bb310
        else: bit,site=0,0
        p.run("canvas_sequence",0x638bb266,{0:0xa360502e,5:REC,7:AUX},
              (site,0x63f08a18,1,bit,request) if bit else (),0x638bb33c,
              ((REC,bytes([request])),(REC+0x48,pack("<I",mode)),(AUX+4,pack("<I",count)),
               (STATE,bytes([previous])),(STATE+8,pack("<I",extent)),(STATE+0x10,pack("<I",first))))
        assert p.vm.mem_read(SP+0x70,8)==pack("<II",0xa360502e,0xa360502e)
    for previous,delta in product(range(256),(-1,0,1)):
        request=(previous+1+delta) & 255
        good=(previous+1==request)
        p.run("canvas_byte",0x638bb266,{0:0,5:REC,7:AUX},
              () if good else (0x638bb32a,0x63f08a18,1,16,request),0x638bb33c,
              ((REC,bytes([request])),(REC+0x48,pack("<I",0)),(AUX+4,pack("<I",257)),
               (STATE,bytes([previous])),(STATE+8,pack("<I",1)),(STATE+0x10,pack("<I",0))))
    for request,prior,now in product((0,1,255),STATUS,STATUS):
        p.run("canvas_latch",0x638bb576,{3:AUX,4:now,5:REC},
              (0x638bb586,0x63f08aa4,now,request) if now and not prior else (),0x638bb59a,
              ((AUX+12,pack("<I",prior)),(REC,bytes([request]))),((AUX+12,4),))
        assert p.stores==([(AUX+12,4,now)] if now and not prior else [])
        assert p.vm.mem_read(AUX+12,4)==pack("<I",prior or now)
    for start,call,fmt,line in ((0x638bb280,0x638bb53c,0x63f08a56,0x1a0),
             (0x638bb530,0x638bb53c,0x63f08a75,0x270),(0x638bb58a,0x638bb596,0x63f08adf,0x28c)):
        p.run("canvas_source",start,{},(call,fmt,SWEEP,line))
    for mode,flag,count in product((6,7,8),(0,1,255),STATUS):
        hit=mode==7 and flag==0 and count!=0
        p.run("capture_gate",0x638c3aba,{4:REC,8:AUX},quiet=0x638c3ad0 if hit else 0x638c3adc,
              fixture=((REC+0x200,pack("<I",mode)),(REC+0x1f8,pack("<I",count)),(AUX+0x7e,bytes([flag]))))
        if hit: assert p.vm.reg_read(R[0])==150
    p.run("capture_label",0x638c3ad4,{},(0x638c3ad8,0x63f0a888))
    assert p.formats==set(FORMATS)
    print(json.dumps(dict(image_sha256=SHA,formats=len(p.formats),cases=p.counts,
                          transcript_sha256=p.digest.hexdigest()),indent=2))


if __name__=="__main__":
    verify(sys.argv[1])
```

### membership.py

```python
"""Verify stock panorama format provenance and singleton shard membership."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
# Original literal load, PC addition, report BL, destination string and exact text.
STITCH=(
    (0x638ba804,0x638ba80c,0x638ba816,0x63f08657,"[PanoramaStitch] UnitOpen() Err: 0x%08x : %s:%d"),
    (0x638ba896,0x638ba8a0,0x638ba8a8,0x63f086a4,"[PanoramaStitch] Err: 0x%08x : %s:%d"),
    (0x638ba93e,0x638ba948,0x638ba94c,0x63f086c9,"[PanoramaStitch] seq_initStitch() Err! err: 0x%08x %s:%d"),
    (0x638ba994,0x638ba99e,0x638ba9a2,0x63f08702,"[PanoramaStitch] seq_panoramaParallelStitch() Err! err: 0x%08x %s:%d"),
    (0x638ba9b0,0x638ba9ba,0x638ba9c6,0x63f08747,"[PanoramaStitch] seq_endStitch() Err! err: 0x%08x %s:%d"),
    (0x638baa0e,0x638baa18,0x638baa1c,0x63f0877f,"[PanoramaStitch] UnitClose() Err: 0x%08x : %s:%d"),
    (0x638baabc,0x638baac6,0x638baac8,0x63f087b0,"[PanoramaStitch] End  err: 0x%08x"),
)
CANVAS=(
    (0x638bb24a,0x638bb254,0x638bb258,0x63f089e5,"[UpdateSweepCanvas] UnitOpen() Err: 0x%08x : %s:%d"),
    (0x638bb272,0x638bb27a,0x638bb27c,0x63f08a18,"[UpdateSweepCanvas] Err: 0x%08x, status: 0x%08x ReqID: 0x%04x"),
    (0x638bb2ee,0x638bb2f6,0x638bb2fa,0x63f08a56,"[UpdateSweepCanvas] Err! %s:%d"),
    (0x638bb530,0x638bb538,0x638bb53c,0x63f08a75,"[UpdateSweepCanvas] seq_brcEncode() Err! %s:%d"),
    (0x638bb57c,0x638bb582,0x638bb586,0x63f08aa4,"[UpdateSweepCanvas] SWEEP_ERROR Err: 0x%08x, ReqID: 0x%04x"),
    (0x638bb58a,0x638bb592,0x638bb596,0x63f08adf,"[UpdateSweepCanvas] SWEEP_ERROR! %s:%d"),
    (0x638bb5ac,0x638bb5b6,0x638bb5ba,0x63f08b06,"[UpdateSweepCanvas] UnitClose() Err: 0x%08x : %s:%d"),
    (0x638bb5ea,0x638bb5f2,0x638bb5fe,0x63f08b3a,"[UpdateSweepCanvas] End  err: 0x%08x"),
)
CAPTURE=((0x638c3ad4,0x638c3ad6,0x638c3ad8,0x63f0a888,"FW: [Panorama][DEBUG]CAPTURE_START"),)
GROUPS={"PanoramaStitch":(0x638ba69c,1316,0x638bb910,STITCH),
        "UpdateSweepCanvas":(0x638bb184,1408,0x638bb910,CANVAS),
        "Panorama":(0x638c38ec,768,0x6393ff0c,CAPTURE)}


def check(path,index,refs):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(at):
        item,=cs.disasm(image[at-BASE:at-BASE+4],at,count=1)
        return item.mnemonic,item.op_str

    def pic(load,add,register,value):
        mnemonic,operands=instruction(load)
        match=re.fullmatch(rf"{register}, \[pc, #(0x[0-9a-f]+)\]",operands)
        assert mnemonic in ("ldr","ldr.w") and match,(hex(load),mnemonic,operands)
        pool=((load+4)&~3)+int(match[1],16)
        assert instruction(add)==("add",f"{register}, pc")
        word,=unpack_from("<I",image,pool-BASE)
        assert (word+add+4)&0xffffffff==value,(hex(load),hex(value))
        return pool

    provenance={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        for tag,(entry,size,logger,rows) in GROUPS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (size,"code","prologue")]
            actual=db.execute("SELECT s.va,s.text FROM string s JOIN string_tag t ON t.string_va=s.va "
                              "WHERE t.tag=? ORDER BY s.va",(tag,)).fetchall()
            assert actual==[(ptr,fmt) for _,_,_,ptr,fmt in rows]
            report_rows=[]
            for load,add,call,ptr,fmt in rows:
                assert entry<=load<add<call<entry+size
                pool=pic(load,add,"r0",ptr)
                assert image[ptr-BASE:ptr-BASE+len(fmt)+1]==fmt.encode("ascii")+b"\0"
                target=0x638bc558 if call==0x638ba816 else logger
                assert instruction(call)==("bl",f"#{target:#x}")
                report_rows.append([hex(x) for x in (load,pool,add,call,target,ptr)])
            provenance[tag]=report_rows
    pub=(
        (0x638bb33c,0x638bb340,"r3",0x6432da10,0x638bb342,"strb","r2, [r3]"),
        (0x638bb56a,0x638bb56c,"r3",0x6432da10,0x638bb574,"str","r0, [r3, #8]"),
        (0x638ba9ce,0x638ba9d4,"ip",0x6432d850,0x638ba9d8,"stm.w","lr!, {r0, r1, r2, r3}"),
        (0x638ba9ec,0x638ba9f4,"r0",0x6441b8ce,0x638ba9f6,"blx","#0x63ab8098"),
    )
    for load,add,register,value,site,op,operands in pub:
        pic(load,add,register,value)
        assert instruction(site)==(op,operands)
    assert instruction(0x638ba9d6)==("mov","lr, ip")
    assert instruction(0x638ba9de)==("stm.w","lr!, {r0, r1, r2, r3}")
    assert instruction(0x638ba9e6)==("stm.w","lr, {r0, r1, r2}")
    assert instruction(0x638ba9f2)==("movs","r2, #4")
    assert instruction(0x638c3ad0)==("bl","#0x635dce50")
    states={}
    for ref in refs:
        rows=json.loads(subprocess.check_output(["git","show",
            f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))["items"]["tags"]
        states[ref]={}
        for tag,(_,_,_,formats) in GROUPS.items():
            row,=[r for r in rows if r["tag"]==tag]
            assert (row["state"],row["strings"],row["auto"]["domain"])==("LOCATED",len(formats),"9R")
            states[ref][tag]={"state":row["state"],"strings":row["strings"]}
        names=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"docs/evidence"],text=True)
        assert not any(p.startswith("docs/evidence/2153-") for p in names.splitlines())
    return {"image_sha256":SHA,"tag_counts":states,"formats":[len(STITCH),len(CANVAS),len(CAPTURE)],
            "format_provenance":provenance,"publication_destinations":[hex(row[3]) for row in pub]}


if __name__=="__main__":
    print(json.dumps(check(sys.argv[1],sys.argv[2],sys.argv[3:] or ["ffd8e757"]),indent=2))
```

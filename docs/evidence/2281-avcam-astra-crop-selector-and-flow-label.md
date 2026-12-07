# E2281 — Original ASTRA crop selector and processing-flow label

The stock ILCE-6400 v2.00 ORIL contains two canonical formats for the case-sensitive S2C tag `ASTRA`. Neither generic xref is resolved in the corrected index. The original PC-relative load/add pairs resolve both format addresses and both original formatter sites. The E9105 size cap belongs to a distinct ILCE-6100 image. E1998 and E2231 verify ordinary ILCE-6400 size arithmetic and cite the distinct mixed-case `Astra` inventory. The two uppercase formats report a crop selector and a name, respectively.

| Original format and address | Native report instruction | Original local data |
| --- | --- | --- |
| `FW: [ASTRA][DEBUG SW 01] Capture Crop Type: %d` at `0x63f06bc5` | Tail branch `0x638aa5b0` | Bit 0 admits the report. Bits 1–2 become a word at private context +0x580 and the signed-decimal argument in r1, with values 0–3. |
| `FW: [ASTRA][DEBUG SW 01] FC::Api::SyncGetPrcFlowInfo` at `0x63f19068` | BL `0x6392d008` | Bit 4 admits the exact label without conversion operands. The entry reads the old context +0x63e byte into r6. The label takes no data from that byte. |

The two original pointer constructions select packaged slot `0x645a6be0`, which points to `0x643334e8`. The original reads the byte at +0xe6 once per case. That byte is zero in the packaged image. The experiment varies only this byte in a private replay mapping. It leaves the original pointer intact. The crop report starts at the local entry `0x638aa590` and returns to the original incoming link on the quiet route with no record writes. The other report starts at the original directly called entry `0x6392cfe4` and stops at `0x6392d012` on the quiet route. The positive report's return link is `0x6392d00d`, preceding original code that stores 1 at +0x63e. That store and continuation are only located statically. The test executes neither on the positive route.

Each extraction covers all 256 values of the prepared gate byte at both sites and two independent old-marker values at the second site. This yields 128 formatted crop reports, 128 quiet crop returns, 256 formatted entry labels and 256 quiet entry stops. The verifier checks original ordered reads, exact register operands and link values, the crop word store, complete 129-byte formatter buffers and lengths, and first handoff arguments at `0x6393f794`. The handoff does not execute. No dimensions, physical crop changes, subsequent processing-flow behavior, or diagnostic configuration in a running camera are established.

Both canonical format paths now have stock local data and complete original text evidence, supporting one S2C `LOCATED → DECOMPILED` transition. The mixed-case `Astra` row and all function grades are outside this change. The denominator remains 748 tags. At the project's 15% tag weight, the contribution is `15 × (0.60 − 0.25) / 748 = 0.00701871658` overall percentage points. Applied alone to `b0716cbf`, the dashboard changes from 43.56647156% to 43.57349028%.

## Reproduction

Extract both Python blocks into `PACKET` and run from the repository root with Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched 58,144-row SQLite index. Both stock ILCE-6400 v2.00 images are 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The identical receipt SHA-256 is `3bf860969ef828f6017a2ef66403efb5ef1343a7b0f793208b381a8047b93063`. Membership defaults to merged `b0716cbf`, local stack `469bb949`, earlier baselines `68e4011a` and `633888a9`, and observed peer heads `c095888f`, `9b93b07e` and `c4b60cff`. Optional trailing revisions select other pre-credit baselines.

### verify.py

```python
"""Replay both exact uppercase ASTRA formats from the original local gates."""
from hashlib import sha256
from pathlib import Path
from struct import pack,unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SLOT,GATE=0x645a6be0,0x643335ce
LOCALE,INIT=0x643aa2c0,0x6455e6d4
LOGGER,FORMATTED,CONSUMER=0x6393ff0c,0x6393ff30,0x6393f794
CROP,ENTRY,CROP_TAIL,ENTRY_CALL=0x638aa590,0x6392cfe4,0x638aa5b0,0x6392d008
CROP_FMT,ENTRY_FMT=0x63f06bc5,0x63f19068
FORMATS={CROP_FMT:b"FW: [ASTRA][DEBUG SW 01] Capture Crop Type: %d",
         ENTRY_FMT:b"FW: [ASTRA][DEBUG SW 01] FC::Api::SyncGetPrcFlowInfo"}
FORMATTER=(0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,
           0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
RO=(0x63e39000,0x63e3a000,0x63ed8000,0x63f06000,0x63f19000,0x645a6000)
CTX,STACK,RET=0x22800000,0x22801000,0x22803000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    b=Path(path).read_bytes()
    assert __debug__ and len(b)==16_674_456 and sha256(b).hexdigest()==SHA
    assert unpack("<I",b[SLOT-BASE:SLOT-BASE+4])==(GATE-0xe6,)
    assert b[GATE-BASE]==0
    for addr,fmt in FORMATS.items():
        assert b[addr-BASE:addr-BASE+len(fmt)+1]==fmt+b"\0"
    return b


class Replay:
    def __init__(self,b):
        self.image=b
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page in (*FORMATTER,0x638aa000,0x6392c000,0x6392d000):
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
            vm.mem_write(page,b[page-BASE:page-BASE+4096])
        for page in (*RO,GATE&~4095,LOCALE&~4095,INIT&~4095):
            perms=u.UC_PROT_READ
            if page in (LOCALE&~4095,INIT&~4095):
                perms|=u.UC_PROT_WRITE
            vm.mem_map(page,4096,perms)
            vm.mem_write(page,b[page-BASE:page-BASE+4096])
        vm.mem_map(CTX,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RET,4096,u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.instruction)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)

    def instruction(self,vm,pc,size,_):
        if pc==LOGGER:
            assert not self.in_formatter
            self.in_formatter=True
            self.args=tuple(vm.reg_read(r) for r in R[:4])
            self.lr=vm.reg_read(arm.UC_ARM_REG_LR)
        elif pc==FORMATTED:
            self.buffer=vm.reg_read(arm.UC_ARM_REG_SP)
            self.length=vm.reg_read(R[0])
            self.text=bytes(vm.mem_read(self.buffer,129))
        elif pc==CONSUMER:
            assert tuple(vm.reg_read(r) for r in R[:3])==(1,self.buffer,self.length)
            assert vm.mem_read(self.buffer,129)==self.text
            vm.emu_stop()
        if self.in_formatter:
            assert (pc&~4095) in FORMATTER,hex(pc)
        else:
            lo,hi=(CROP,0x638aa5b6) if self.entry==CROP else (ENTRY,0x6392d00c)
            assert lo<=pc<pc+size<=hi,hex(pc)

    def access(self,_,kind,addr,size,value,__):
        if STACK<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            if not self.in_formatter:
                assert self.entry==CROP and (addr,size)==(CTX+0x580,4)
                self.stores.append(value)
            else:
                assert LOCALE<=addr<addr+size<=LOCALE+54 or INIT<=addr<addr+size<=INIT+8
        elif not self.in_formatter:
            allowed={(SLOT,4),(GATE,1),(0x638aa5b8,4),(0x638aa5bc,4),(0x638aa5c0,4),
                     (0x6392d2f0,4),(0x6392d2f4,4),(0x6392d2f8,4),(CTX+0x63e,1)}
            assert (addr,size) in allowed,(hex(addr),size)
            self.reads.append((addr,size))

    def run(self,entry,gate,marker):
        vm=self.vm
        self.entry=entry
        self.in_formatter=False
        self.args=self.text=self.lr=None
        self.stores,self.reads=[],[]
        for adr,size in ((LOCALE,54),(INIT,8)):
            vm.mem_write(adr,self.image[adr-BASE:adr-BASE+size])
        vm.mem_write(GATE,bytes([gate]))
        record=bytearray(b"\xa5"*4096)
        record[0x63e]=marker
        vm.mem_write(CTX,bytes(record))
        vm.mem_write(STACK,b"\xa5"*8192)
        for j,r in enumerate(R):
            vm.reg_write(r,0x11100000+j)
        vm.reg_write(R[0],CTX)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        quiet=RET if entry==CROP else 0x6392d012
        vm.emu_start(entry|1,quiet,count=20000)
        active=bool(gate&(1 if entry==CROP else 16))
        assert vm.reg_read(arm.UC_ARM_REG_PC)==(CONSUMER if active else quiet)
        result=None
        if active:
            if entry==CROP:
                selector=(gate>>1)&3
                assert self.args[:2]==(CROP_FMT,selector) and self.lr==RET|1
                assert self.stores==[selector]
                record[0x580:0x584]=pack("<I",selector)
                result=FORMATS[CROP_FMT]%selector
            else:
                assert self.args[0]==ENTRY_FMT and self.lr==0x6392d00d
                assert self.args[1:]==(0x11100001,0x49fc,gate)
                assert not self.stores
                result=FORMATS[ENTRY_FMT]
            assert self.length==len(result) and self.text==result+b"\0"*(129-len(result)),self.text
        else:
            assert not self.stores and self.args is None and self.text is None
            if entry==CROP:
                assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert bytes(vm.mem_read(CTX,4096))==record
        if entry==CROP:
            expected=[(0x638aa5b8,4),(0x638aa5bc,4),(SLOT,4),(GATE,1)]
            if active:
                expected.append((0x638aa5c0,4))
            else:
                assert vm.reg_read(R[0])==CTX
        else:
            expected=[(0x6392d2f0,4),(0x6392d2f4,4),(SLOT,4),(CTX+0x63e,1),(GATE,1)]
            if active:
                expected.append((0x6392d2f8,4))
            else:
                assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-0x80
                assert vm.reg_read(R[6])==marker
        assert self.reads==expected,self.reads
        return result


def verify(image):
    vm=Replay(image)
    digest=sha256()
    counts={}
    for entry in (CROP,ENTRY):
        positive=quiet=0
        for gate in range(256):
            for marker in ((0,) if entry==CROP else (0,0xa7)):
                out=vm.run(entry,gate,marker)
                positive+=out is not None
                quiet+=out is None
                digest.update(pack("<IBB",entry,gate,marker)+(out or b"")+b"\0")
        counts[hex(entry)]={"formatted":positive,"quiet":quiet}
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check both case-sensitive ASTRA strings, original sites and the unchanged baseline."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from verify import BASE,SHA,CROP_FMT,ENTRY_FMT,FORMATS,SLOT,LOGGER,stock

REFS=("b0716cbf","469bb949","68e4011a","633888a9","c095888f","9b93b07e","c4b60cff")
SHARD="docs/avcam-map/shards/S2C_isp_imaging.json"
SITES=((0x638aa590,0x638aa594,0x638aa5b8,0x638aa5bc,
        0x638aa5ac,0x638aa5ae,0x638aa5c0,0x638aa5b0,"b.w",CROP_FMT),
       (0x6392cfe4,0x6392cfe8,0x6392d2f0,0x6392d2f4,
        0x6392d004,0x6392d006,0x6392d2f8,0x6392d008,"bl",ENTRY_FMT))


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(image,index,refs):
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        ins,=dec.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return ins.mnemonic,ins.op_str

    def word(va):
        return unpack_from("<I",image,va-BASE)[0]

    for gload,gadd,gpool,goff,load,add,pool,site,kind,format_va in SITES:
        assert op(gload)==("ldr",f"r3, [pc, #{gpool-((gload+4)&~3):#x}]")
        assert op(gload+2)==("ldr",f"r2, [pc, #{goff-((gload+6)&~3):#x}]")
        assert op(gadd)==("add","r3, pc")
        assert (word(gpool)+word(goff)+gadd+4)&0xffffffff==SLOT
        assert op(load)==("ldr",f"r0, [pc, #{pool-((load+4)&~3):#x}]")
        assert op(add)==("add","r0, pc")
        assert (word(pool)+add+4)&0xffffffff==format_va
        assert op(site)==(kind,f"#{LOGGER:#x}")
    assert op(0x638aa5a8)==("str.w","r1, [r0, #0x580]")
    assert op(0x6392d00e)==("strb.w","r3, [r4, #0x63e]")
    assert op(0x638fdb9e)==("bl","#0x6392cfe4")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchall()==[(SHA,)]
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        formats=db.execute("select string_va,text from string_tag join string on string.va=string_va "
                           "where tag='ASTRA' order by string_va").fetchall()
        assert formats==[(va,text.decode()) for va,text in sorted(FORMATS.items())]
        for va in FORMATS:
            assert not db.execute("select site_va from string_ref where string_va=?",(va,)).fetchall()
    checked={}
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        tags=json.loads(git("show",f"{commit}:{SHARD}"))["items"]["tags"]
        upper,=(row for row in tags if row["tag"]=="ASTRA")
        mixed,=(row for row in tags if row["tag"]=="Astra")
        assert (upper["strings"],upper["state"],upper["notes"])==(
            2,"LOCATED","SyncGetPrcFlow/Astra 640x480 cap (E9105)")
        assert mixed["strings"]==43
        checked[commit]=[upper["state"],mixed["state"]]
    return dict(image=SHA,formats=[hex(k) for k in FORMATS],refs=checked,
                sites=[hex(s[7]) for s in SITES])


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

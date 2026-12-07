# E2349 — Twin-sequence timing report

E1822 located the sole canonical S9R `twin_seq` format at `0x63f1d8be` and verified its original argument handoff. This replay follows the original reporting gate and all nine values through the first complete native formatted buffer. It separately exercises the two quiet conditions and a joined path from the enclosing original function entry.

The joined path enters `0x6393a242`. The original saves incoming r0 in r4 and incoming r1 in r5. With the byte at incoming r3+0x74e clear, it reads the timing byte at `0x64493910`. Values above five branch directly to `0x6393ad90`. The private object linked at incoming r0+0x54 has a word at +0x128. A value different from 0xa1 bypasses the earlier optional call. Fixtures include 0x100a1 to distinguish full-word comparison from halfword comparison. The original pointer slot at `0x645a45e0` then resolves the reporting gate record at `0x6441c938`. This preserves the original r0/r1 record provenance as far as the local numerical reads. The scope excludes the other entry paths and the original production of those two records.

The report gate starts at `0x6393ada4`. Bit 0x10 of the gate record's byte +5 and a nonzero byte at `0x64493910` are both required. Either failed test reaches `0x6393adf2` without calling the reporter. The first condition also bypasses the second byte read when clear. The direct gate replay uses the same private records and tests all 256 flag bytes against zero and four nonzero values of the timing byte. It permits the low nonzero values at the gate without claiming that the joined original-entry path reaches it for those selectors.

| Displayed fields | Original source and width |
| --- | --- |
| First pair | Unsigned bytes `0x64493910` and `0x64493911` |
| First three-field group | Unsigned bytes +0x74c/+0x74d/+0x74e through the first word of the original incoming r0 record |
| Second three-field group | Unsigned bytes +0x74/+0x76/+0x78 of the original incoming r1 record |
| Final field | Sign-extended byte at `0x64493912` |

The exact original BL at `0x6393adee` enters `0x6393ff0c`. It clears the 129-byte private report buffer and passes the original format and variadic records to the stock formatter at `0x63abea24`. The replay checks the actual four formatter arguments, returned length, exact ASCII, NUL and the zero-cleared buffer remainder. It stops before the first consumer at `0x6393f794`, with r0 equal to one and the original buffer address and returned length in r1/r2. For example, the original prints `TC: [twin_seq] 6 255 / 3 61 127 / 128 229 11 / -128` when the last source byte is 0x80.

Each stock extraction reproduces 1,864 trials. There are 1,078 exact formatted buffers and 786 quiet continuations. Of the 328 trials starting at the enclosing original entry, 310 reach the first complete text and 18 reach the quiet continuation. The other 1,536 start at the isolated gate. All 256 signed final-byte encodings are rendered through both variants. Independent high-bit fixtures distinguish the unsigned lanes. The verifier checks actual record read addresses, read order and widths, exact stock report operands and preserved private records and stack guards.

The sole tag advances from DECOMPILED to SPEC_READY for the admitted local report and quiet-path contract. That claim covers the report's two original inputs, gates, numerical argument ordering and first formatted buffer. It ends before the reporting consumer or the broader timing continuation and does not assign credit to any function row or establish live timing units.

## Reproduction

Save the two Python fences in `PACKET` and run from the repository root using Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected stock SQLite index. Both independently extracted ILCE-6400 v2.00 ORIL images are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 409cfb94
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 409cfb94
```

The matching receipt SHA-256 is `22bff0ef74e9f5cdeaf26a4891edbf2386c96a180bd9d51421c349a0221c87df`.

### verify.py

```python
"""Replay the original twin-sequence report and its quiet branch."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,JOIN,GATE,QUIET=0x6393a242,0x6393ad90,0x6393ada4,0x6393adf2
REPORT,FORMAT,DONE,HANDOFF=0x6393ff0c,0x63f1d8be,0x6393ff30,0x6393f794
FORMATTER=0x63abea24
FLAGS,SLOT,BYTES=0x6441c938,0x645a45e0,0x64493910
LOCALE,INIT=0x643aa2c0,0x6455e6d4
STACK,OBJECT,SECOND,SELECT=0x23490000,0x23492000,0x23493000,0x23494000
FIRST,LINK=OBJECT+0x100,OBJECT+0x900
SP=STACK+0x1f00
REGS=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
FORMAT_BYTES=b"TC: [twin_seq] %d %d / %d %d %d / %d %d %d / %d"
FORMAT_CODE=(0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,
             0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
SITES=((ENTRY,0x6393a286),(JOIN,0x6393ad9c),(0x6393ada0,QUIET),(REPORT,0x6393ff4a))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    assert image[FORMAT-BASE:FORMAT-BASE+len(FORMAT_BYTES)+1]==FORMAT_BYTES+b"\0"
    assert unpack("<I",image[SLOT-BASE:SLOT+4-BASE])==(FLAGS,)
    return image


def signed(v):
    return v if v<128 else v-256


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    observe_pages={a&~4095 for a in (SLOT,FLAGS,BYTES,FORMAT,LOCALE,INIT)}
    stock_pages=observe_pages|set(FORMAT_CODE)|{0x6393a000,0x63e39000,0x63e3a000,0x63ed8000}
    for page in sorted(stock_pages):
        perm=1
        if page in (*FORMAT_CODE,0x6393a000):
            perm|=4
        if page in {x&~4095 for x in (LOCALE,INIT,FLAGS,BYTES)}:
            perm|=2
        vm.mem_map(page,4096,perm)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,8192,3)
    for page in (OBJECT,SECOND,SELECT):
        vm.mem_map(page,4096,1)
    reads,calls,formatted,formatter_args=[],[],[],[]
    counts=Counter()
    digest=sha256()

    def step(cpu,pc,size,_):
        if pc in (QUIET,HANDOFF):
            cpu.emu_stop()
            return
        assert any(lo<=pc<pc+size<=hi for lo,hi in SITES) or (
            pc&~4095 in FORMAT_CODE and pc&~4095!=0x6393f000),hex(pc)
        if pc==REPORT:
            args=tuple(cpu.reg_read(r) for r in REGS[:4])
            addr=cpu.reg_read(arm.UC_ARM_REG_SP)
            tail=unpack("<6I",cpu.mem_read(addr,24))
            calls.append((*args,*tail))
        if pc==FORMATTER:
            formatter_args.append(tuple(cpu.reg_read(r) for r in REGS[:4]))
        if pc==DONE:
            addr=cpu.reg_read(arm.UC_ARM_REG_SP)
            formatted.append((addr,cpu.reg_read(REGS[0]),bytes(cpu.mem_read(addr,129))))

    def memory(cpu,kind,a,n,value,_):
        if kind==u.UC_MEM_WRITE:
            assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP+24),(LOCALE,LOCALE+54),(INIT,INIT+8))), (hex(a),n)
        elif any(lo<=a<a+n<=hi for lo,hi in ((OBJECT,OBJECT+4096),(SECOND,SECOND+4096),
             (SELECT,SELECT+4096),(FLAGS,FLAGS+8),(BYTES,BYTES+3),(SLOT,SLOT+4))):
            reads.append((a,n))

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)

    def run(full,flag,values,link_word):
        timing0,timing1,s,src0,src1,src2,data0,data1,data2=values
        caller=bytearray([0x9f])*4096
        pack_into("<I",caller,0,FIRST)
        pack_into("<I",caller,0x54,LINK)
        pack_into("<I",caller,LINK-OBJECT+0x128,link_word)
        caller[FIRST-OBJECT+0x74c:FIRST-OBJECT+0x74f]=bytes((src0,src1,src2))
        data=bytearray([0xcc])*4096
        data[0x74],data[0x76],data[0x78]=data0,data1,data2
        stage=bytearray([0xae])*4096
        stage[0x74e]=0
        for a,b in ((OBJECT,caller),(SECOND,data),(SELECT,stage),(FLAGS,bytes([0x6b])*8),
                    (BYTES,bytes((timing0,timing1,s))),(STACK,bytes([0xa5])*8192)):
            vm.mem_write(a,bytes(b))
        vm.mem_write(FLAGS+5,bytes([flag]))
        for a,n in ((LOCALE,54),(INIT,8)):
            vm.mem_write(a,image[a-BASE:a+n-BASE])
        for i,reg in enumerate(REGS):
            vm.reg_write(reg,0x23495000+i*41)
        for i,v in ((0,OBJECT),(1,SECOND),(3,SELECT if full else FLAGS),(4,OBJECT),(5,SECOND)):
            vm.reg_write(REGS[i],v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,0x23495f01)
        reads.clear()
        calls.clear()
        formatted.clear()
        formatter_args.clear()
        vm.emu_start((ENTRY if full else GATE)|1,0,count=10000)
        pc=vm.reg_read(arm.UC_ARM_REG_PC)
        active=bool(flag&16) and bool(timing0)
        owner_sp=SP-64 if full else SP
        expected_reads=[(SELECT+0x74e,1),(BYTES,1),(OBJECT+0x54,4),(LINK+0x128,4),(SLOT,4)] if full else []
        expected_reads.append((FLAGS+5,1))
        if flag&16:
            expected_reads.append((BYTES,1))
        if active:
            expected_reads.extend(((OBJECT,4),(FIRST+0x74d,1),(BYTES+1,1),(FIRST+0x74c,1),
                                   (FIRST+0x74e,1),(SECOND+0x74,1),(SECOND+0x76,1),
                                   (SECOND+0x78,1),(BYTES+2,1)))
            args=(timing0,timing1,src0,src1,src2,data0,data1,data2,signed(s))
            assert calls==[(FORMAT,*[x&0xffffffff for x in args])]
            expected=FORMAT_BYTES%args
            assert len(formatted)==1 and pc==HANDOFF
            addr,n,text=formatted[0]
            assert addr==owner_sp-168 and n==len(expected)<128
            assert formatter_args==[(addr,129,FORMAT,owner_sp-12)]
            assert text==expected+bytes(129-len(expected))
            assert tuple(vm.reg_read(r) for r in REGS[:3])==(1,addr,n)
            assert bytes(vm.mem_read(addr,129))==text
            counts["native_text"]+=1
            digest.update(text)
        else:
            assert pc==QUIET and not calls and not formatted and not formatter_args
            assert vm.reg_read(arm.UC_ARM_REG_SP)==owner_sp
            counts["quiet"]+=1
        assert reads==expected_reads,(reads,expected_reads)
        assert vm.mem_read(OBJECT,4096)==caller and vm.mem_read(SECOND,4096)==data
        assert vm.mem_read(SELECT,4096)==stage and vm.mem_read(BYTES,3)==bytes((timing0,timing1,s))
        assert vm.mem_read(FLAGS,8)==bytes((107,107,107,107,107,flag,107,107))
        assert vm.mem_read(STACK,0x100)==bytes([165])*0x100 and vm.mem_read(SP+24,232)==bytes([165])*232
        counts["from_original_entry" if full else "from_local_gate"]+=1
        digest.update(repr((full,flag,values,link_word,pc,reads,calls,formatter_args)).encode())

    for f,t0 in product(range(256),(0,1,5,6,255)):
        run(False,f,(t0,13,0xf3,33,44,56,71,87,105),0)
    for signed_byte in range(256):
        sample=(6,0xff,signed_byte,3,61,127,128,229,11)
        run(False,16,sample,0)
        run(True,0xd0,sample,0x100a1)
    for lane,extreme in product((1,3,4,5,6,7,8),(0,1,127,128,254,255)):
        sample=[255,37,0x81,85,61,214,129,5,9]
        sample[lane]=extreme
        run(True,16,tuple(sample),0)
    for f,t0,word in product((0,8,0x80,16,0x91),(6,7,255),(0,0x100a1)):
        run(True,f,(t0,2,127,4,5,6,7,8,9),word)
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True,indent=2))
```

### membership.py

```python
"""Check the sole twin_seq format, original source links and grade history."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, BYTES, ENTRY, FLAGS, FORMAT, FORMAT_BYTES, FORMATTER, HANDOFF, REPORT, SHA, SLOT, stock

REFS=("edd7be1f","409cfb94")
SHARD="docs/avcam-map/shards/S9R_residue.json"
OLD="docs/evidence/1822-avcam-timecode-and-frame-report-fields.md"
ORIGIN="a156848c4dee441ad341459963af19b78e4631b0"


def git(*args):
    return subprocess.check_output(("git",*args),text=True).strip()


def row(ref):
    rows=[r for r in json.loads(git("show",f"{ref}:{SHARD}"))["items"]["tags"] if r["tag"]=="twin_seq"]
    item,=rows
    assert item["strings"]==1 and item["auto"]["domain"]=="9R"
    return item


def verify(image,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=dc.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str
    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]
    for pc,target in ((0x6393adee,REPORT),(0x6393ff2c,FORMATTER),(0x6393ff46,HANDOFF)):
        assert op(pc)==("bl",f"#{target:#x}")
    for load,pool,add,addr in (
        (0x6393a248,0x6393abcc,0x6393a254,0x645a21e4),
        (0x6393a278,0x6393abd8,0x6393a27c,BYTES),
        (0x6393adae,0x6393ae20,0x6393adb0,BYTES),
        (0x6393adb8,0x6393ae24,0x6393adbe,BYTES+1),
        (0x6393ade0,0x6393ae28,0x6393ade2,BYTES+2),
        (0x6393adea,0x6393ae2c,0x6393adec,FORMAT)):
        assert op(load)[0].startswith("ldr") and op(add)[0]=="add"
        assert (word(pool)+add+4)&0xffffffff==addr
    assert 0x645a21e4+word(0x6393ae1c)==SLOT and word(SLOT)==FLAGS
    for pc,want in (
        (0x6393a246,("mov","r4, r0")),(0x6393a252,("mov","r5, r1")),
        (0x6393a282,("bhi.w","#0x6393ad90")),(0x6393adac,("cbz","r3, #0x6393adf2")),
        (0x6393adb4,("cbz","r1, #0x6393adf2")),
        (0x6393ade4,("ldrsb.w","r0, [r0]"))):
        assert op(pc)==want,(hex(pc),op(pc),want)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("select string_va from string_tag where tag='twin_seq'").fetchall()==[(FORMAT,)]
        assert db.execute("select text from string where va=?",(FORMAT,)).fetchone()==(FORMAT_BYTES.decode("ascii"),)
        assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=0x6393adee").fetchone()==(ENTRY,REPORT,"bl")
    old=row(ORIGIN)
    assert row(ORIGIN+"^")["state"]=="UNMAPPED" and old["state"]=="DECOMPILED"
    assert "0x63f1d8be" in old["notes"] and "E1822" in old["notes"]
    revisions=[]
    for ref in refs:
        revision=git("rev-parse",ref)
        assert row(revision)==old
        assert git("show",f"{revision}:{OLD}")==git("show",f"{ORIGIN}:{OLD}")
        hits=git("grep","-il","twin_seq",revision,"--","docs/evidence","docs/map/sources")
        assert hits==f"{revision}:{OLD}"
        revisions.append(revision)
    return dict(image=SHA,tag="twin_seq",format=hex(FORMAT),state="DECOMPILED",refs=revisions)


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

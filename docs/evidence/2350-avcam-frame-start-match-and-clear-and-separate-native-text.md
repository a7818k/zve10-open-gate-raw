# E2350 — Frame-start match-and-clear and separate native text

The S9R tag `judge_start` has one canonical stock format at
`0x63eb20e5`. E1822 verifies the two unsigned report words
at the original call. This replay starts earlier in its owner at
`0x6367aef0`. The original code loads both words from incoming
local SP+0x540 and +0x544 and calls its local comparison at BL
`0x6367aefe`.

The first saved word is at receiver +0x24 and the second at +0x28.
If the first saved word equals 0xffffffff, or either saved word
differs from its corresponding input, the comparison returns
zero and leaves both saved words unchanged. Otherwise it writes
zero at +0x28, then 0xffffffff at +0x24, and returns one.
A match takes the original quiet branch to `0x6367af7a`.
The replay stops there before the next operation. The comparison
at `0x63c3d2d0` lacks an exact function-denominator entry.

A nonmatch reaches the original reporter through the warm lookup
with bit 0 of the private guard word at `0x64386fac` set. The
original packaged PIC references select the singleton address
`0x6438569c`. The verifier supplies an initialized private copy of
the needed fields at that address. It independently varies the
suppression byte, and observes either a native suppressed return to
`0x6367af78` or the enabled path's call to the header-value producer
at `0x63d5ad2e`. Execution stops before entering that producer.
The reporter boundary confirms both full-width words, the source
file pointer, source line and independently loaded logging byte.
No provider result is substituted.

A separate window begins after header preparation at
`0x639d3dec` with a prepared output buffer and two original
format operands. It executes the stock format code to
`0x639d3dfa`, compares the entire buffer and returned length, and
stops before any downstream delivery. Input 0x87654321 and
0x80000000 produces
`[INPUT V   ][judge_start] main = 0x87654321, sub = 0x80000000`
with a terminal NUL. Both operand positions cover zero, high-bit
values and 0xffffffff independently.

Each stock extraction yields 24 matching bypasses, 52 nonmatching
warm suppressed returns, 52 enabled header-boundary stops and 16
separate formatter results. The input-word producers and the joined
enabled route across the header dependency remain open. The original
tag stays DECOMPILED, with zero function or tag credit.

## Reproduction

From the repository root use Python with assertions, Unicorn 2.1.4,
Capstone 5.0.7 and the corrected 58,144-row index. The two original
ILCE-6400 v2.00 extractions are 16,674,456 bytes at
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The separate formatting harness borrows the original page layout
from the SHA-checked E2340 verifier in the tracked evidence tree.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Twin receipt SHA-256
`af2484c19cc22c9975f3f5dd7a4c5146d7753ecf93af9721f53e03d4cd39dd6f`.

### verify.py

```python
"""Replay the frame-word comparison and separate stock format body."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FMT=0x63eb20e5
TAG="judge_start"
TEXT="[INPUT V   ][judge_start] main = 0x%x, sub = 0x%x"
START,MATCH,QUIET,HEADER=0x6367aef0,0x6367af7a,0x6367af78,0x63d5ad2e
LEAF=0x63c3d2d0
OBJECT,GUARD=0x6438569c,0x64386fac
OLD=Path("docs/evidence/2340-avcam-frame-count-scaling-and-retained-minimum.md")
OLD_VERIFY_SHA="2061f310b2881107e1de687cf8a70fde4933be6acfb15dac85d050ae19af62ce"
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
RANGES=((START,0x6367af08),(0x6367af40,QUIET),(LEAF,0x63c3d2fa),
        (0x639d3d68,0x639d3d7a),(0x639d3d96,0x639d3d9c),(0x63c15e4a,0x63c15e4e),
        (0x63d5ad58,0x63d5ad80),(0x639d3e04,0x639d3e7a),(0x639d3f24,0x639d3f2c),
        (0x639d3db4,0x639d3dca),(0x63d5ad1a,HEADER),(0x63ab877c,0x63ab8894))
U32=0xffffffff

def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    assert image[FMT-BASE:FMT-BASE+len(TEXT)+1]==TEXT.encode()+b"\0"
    return image

def frame(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({p for a,b in RANGES for p in range(a&~4095,(b+4095)&~4095,4096)}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    pool=0x6367b000
    vm.mem_map(pool,4096,u.UC_PROT_READ)
    vm.mem_write(pool,image[pool-BASE:pool-BASE+4096])
    vm.mem_map(OBJECT&~4095,0x2000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    stack,rec=0x13000000,0x14000000
    sp=stack+0x1000
    vm.mem_map(stack,0x2000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(rec,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    writes=[]
    calls=[]
    seen=[]
    def code(cpu,pc,size,_):
        if pc in (MATCH,QUIET,HEADER):
            cpu.emu_stop()
            return
        assert any(a<=pc and pc+size<=b for a,b in RANGES),hex(pc)
        seen.append(pc)
        if pc==0x63d5ad58:
            args=tuple(cpu.reg_read(r) for r in R[:4])
            calls.append((args,bytes(cpu.mem_read(sp,28))))
    def write(cpu,kind,a,n,value,_):
        assert (stack<=a and a+n<=sp+28) or (rec+0x24<=a and a+n<=rec+0x2c),(hex(a),n)
        if rec<=a<rec+4096:
            writes.append((a-rec,n,value))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    stats=Counter()
    for main,sub,blocked_main,blocked_sub,inhibit in product((0,1,0x80000000,U32),(0,7,0x80000000,U32),
                                                           (False,True),(False,True),(False,True)):
        old_main=main^int(blocked_main)
        old_sub=sub^int(blocked_sub)
        expected=old_main!=U32 and old_main==main and old_sub==sub
        record=bytearray(b"\xa5"*0x100)
        record[:4]=pack("<I",rec+0x60)
        record[0x60:0x68]=pack("<II",rec+0x70,0x11111111)
        record[0x74:0x78]=pack("<I",0x12345681)
        record[0x24:0x2c]=pack("<II",old_main,old_sub)
        vm.mem_write(rec,bytes(record))
        vm.mem_write(stack,b"\x6d"*0x2000)
        vm.mem_write(sp+0x540,pack("<II",main,sub))
        vm.mem_write(GUARD,pack("<I",1))
        vm.mem_write(OBJECT+0x1908,bytes([inhibit]))
        for off in (0x1824,0x188c):
            vm.mem_write(OBJECT+off,b"\x01")
        vm.reg_write(R[4],rec)
        vm.reg_write(arm.UC_ARM_REG_SP,sp)
        calls.clear()
        writes.clear()
        seen.clear()
        try:
            vm.emu_start(START|1,0,count=2400)
        except u.UcError as exc:
            raise AssertionError([hex(x) for x in seen[-8:]]) from exc
        pc=vm.reg_read(arm.UC_ARM_REG_PC)
        if expected:
            assert pc==MATCH and vm.reg_read(R[0])==1 and not calls
            assert writes==[(0x28,4,0),(0x24,4,U32)]
            record[0x24:0x2c]=pack("<II",U32,0)
            stats["matching_quiet"]+=1
        else:
            assert writes==[]
            (args,operands),=calls
            assert args==(OBJECT,0x57,4,0)
            assert operands[:8]==pack("<II",1,0xffffff81)
            assert operands[8:12]==pack("<I",0x63eb1ec0)
            assert operands[12:]==pack("<IIII",0x195,FMT,main,sub)
            assert pc==(QUIET if inhibit else HEADER),(hex(pc),inhibit)
            if inhibit:
                assert vm.reg_read(arm.UC_ARM_REG_SP)==sp
            stats["warm_suppressed_return" if inhibit else "warm_pre_header_stop"]+=1
        assert vm.mem_read(rec,0x100)==record
    return dict(stats)

def format_image(image):
    body,=re.findall(r"^### verify\.py\n\n```python\n(.*?)^```",OLD.read_text(),re.M|re.S)
    # A pinned existing verifier supplies the tested original formatting environment.
    assert sha256(body.encode()).hexdigest()==OLD_VERIFY_SHA
    ns={"__name__":"e2340"}
    exec(compile(body,str(OLD),"exec"),ns)
    ns["LITERAL"]=FMT
    src=ns["DATA"]
    ns["DATA"]=tuple(dict.fromkeys((*src,FMT&~4095)))
    digest=sha256()
    for a,b in product((0,1,0x87654321,U32),(0,0x10,0x80000000,U32)):
        # Use the same original post-header formatting instructions with two u32 values.
        text=replay_hex(ns,image,a,b)
        digest.update(text+b"\0")
    return digest.hexdigest()

def replay_hex(ns,image,a,b):
    stack,sp,dst=(ns[k] for k in ("STACK","SP","DEST"))
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in ns["CODE"]+ns["DATA"]:
        perm=u.UC_PROT_READ
        if page in ns["CODE"]:
            perm|=u.UC_PROT_EXEC
        if page in (ns["LOCALE"]&~4095,ns["INIT"]&~4095):
            perm|=u.UC_PROT_WRITE
        vm.mem_map(page,4096,perm)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(stack,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(stack,b"\xa5"*8192)
    vm.mem_write(sp+0x20,pack("<II",FMT,sp+0x44))
    vm.mem_write(sp+0x44,pack("<II",a,b))
    vm.reg_write(R[4],dst)
    vm.reg_write(R[5],0x14)
    vm.reg_write(arm.UC_ARM_REG_SP,sp)
    def write(cpu,kind,x,n,value,_):
        assert any(lo<=x and x+n<=hi for lo,hi in ((dst,dst+0x1ec),(sp-4096,sp),
            (ns["LOCALE"],ns["LOCALE"]+54),(ns["INIT"],ns["INIT"]+8))),hex(x)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    vm.emu_start(ns["START"]|1,ns["STOP"],count=40000)
    expected=(f"[INPUT V   ][judge_start] main = 0x{a:x}, sub = 0x{b:x}").encode()
    assert vm.reg_read(arm.UC_ARM_REG_PC)==ns["STOP"]
    assert vm.reg_read(R[0])==len(expected)
    assert vm.mem_read(dst-8,0x1fc)==b"\xa5"*8+(expected+b"\0").ljust(0x1f4,b"\xa5")
    return expected

if __name__=="__main__":
    assert __debug__
    image=stock(sys.argv[1])
    print(json.dumps(dict(image=SHA,frame=frame(image),post_header_cases=16,
                          format_sha256=format_image(image)),sort_keys=True,indent=2))
```

### membership.py

```python
"""Check canonical judge_start membership and the original numerical branches."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from verify import BASE,FMT,LEAF,SHA,TAG,TEXT,stock

REFS=("edd7be1f","409cfb94")
OWNER=0x6367ae68

def check(path,index,refs):
    image=stock(path)
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return i.mnemonic,i.op_str
    for pc,expected in {
        0x6367aef0:("ldr.w","r5, [sp, #0x540]"),
        0x6367aef4:("ldr.w","r6, [sp, #0x544]"),
        0x6367aefe:("bl",f"#{LEAF:#x}"),
        0x6367af04:("bne","#0x6367af7a"),
        0x6367af06:("b","#0x6367af40"),
        0x6367af40:("bl","#0x639d3d68"),
        0x6367af4a:("bl","#0x63c15e4a"),
        0x6367af74:("bl","#0x63d5ad58"),
        0x63c3d2ea:("str","r3, [r0, #0x28]"),
        0x63c3d2ec:("str","r2, [r0, #0x24]"),
        0x63d5ad2e:("bl","#0x63d6749a"),
        0x6367af68:("add","r3, pc"),
        0x6367af64:("ldr","r3, [pc, #0x2fc]"),
    }.items():
        assert op(pc)==expected,(hex(pc),op(pc))
    assert (0x6367af6c+unpack_from("<I",image,0x6367b264-BASE)[0])&0xffffffff==FMT
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        assert db.execute("select s.va,s.text from string_tag t join string s on s.va=t.string_va where t.tag=?",(TAG,)).fetchall()==[(FMT,TEXT)]
        assert db.execute("select 1 from function where va=?",(LEAF,)).fetchone() is None
        for pc,dest in ((0x6367aefe,LEAF),(0x6367af74,0x63d5ad58)):
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(pc,)).fetchone()==(OWNER,dest,"bl")
    for ref in refs:
        data=subprocess.check_output(("git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"))
        row,=(x for x in json.loads(data)["items"]["tags"] if x["tag"]==TAG)
        assert (row["strings"],row["state"])==(1,"DECOMPILED")
    return dict(tag=TAG,format=hex(FMT),owner=hex(OWNER),leaf_indexed=False,prior="DECOMPILED",refs=list(refs))

if __name__=="__main__":
    assert __debug__
    print(json.dumps(check(sys.argv[1],sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

# E2234 — Fourth front_eshutter report owner

E2111 reproduced the first three owners of the shared `front_eshutter` format. The fourth owner, at `0x63bd9248`, compares a saved 32-bit word with four little-endian request bytes. The corrected index links all four owners to the single format `0x63f8025c`. The fourth site's original label is `CheckSetRAWExternalOutput`. That label identifies the code and does not establish an external-output behavior.

The E1903 writer at `0x63be0648` stores three words at `0x644084b8`, `0x644084bc`, and `0x644084c0`. It zero-extends the bytes at request +8 and +9 and assembles the little-endian word at +0xa from four byte reads. With the packaged clear reporting bit, execution reaches the instruction at `0x63be0690`. The replay stops before that call executes, with the writer's stack frame still active. A fresh checker entry then uses the captured private record with a fresh stack and a separately prepared request. The wide saved-word discriminator cases additionally stage one saved byte-lane word with its low byte unchanged. This preserves the distinction between what the writer can produce locally and what the checker compares.

| Priority | Original report field | Saved operand | Request operand |
| --- | --- | --- | --- |
| 1 | `raw_external_output` | u32 at `0x644084b8` | u8 at +8 |
| 2 | `output_mode` | u32 at `0x644084bc` | u8 at +9 |
| 3 | `front_eshutter` | u32 at `0x644084c0` | little-endian u32 at +0xa |

The checker compares fields only when the incoming 32-bit marker equals one. The first differing field is the first report. It prints the compared register words as signed decimal. For example, the third field reports `cur:-2147483648 req:2147483647` for words `0x80000000` and `0x7fffffff` when earlier fields match. Both zero-extended request bytes retain unsigned byte values in the formatter. The checker returns quietly when the marker differs from one or all fields match. The mismatch paths use the stock formatter and stop before executing the first consumer at `0x6393f794`. No reporter return or delivery is supplied.

Both extractions reproduce 3,134 writer stops and independent checker cases with all eight mismatch masks. There are 1,579 quiet returns, 265 first reports for `raw_external_output`, 263 for `output_mode`, and 1,027 for `front_eshutter`. The fixtures cover all values in each byte lane, all byte positions in the third word, the signed dword endpoints, exact operand reads, exact three writer stores, unchanged checker state, and the full 129-byte local text buffer with native length and first-consumer arguments.

As in E2099, the local checker evidence and bounded writer evidence leave the writer continuation open. The S9R tag stays DECOMPILED. Only its note changes.

## Reproduction

Use Capstone and Unicorn with Python assertions enabled from the repository root. Both independent ILCE-6400 v2.00 stock ORIL images must have length 16,674,456 bytes, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Place the scripts together under `PACKET`. Use the corrected 58,144-entry first-party SQLite index as `AVCAM_INDEX`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" add90a8b 0ff369b1
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" add90a8b 0ff369b1
```

The matching receipt SHA-256 is `8a27a9add8b3cff6d0d8cfa81f54e161ecf09f17db9c1b2a67a14f1764015059`.

### verify.py

```python
"""Verify the local fourth shutter writer and independently entered checker."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
WRITER, STOP, CHECKER, GETTER=0x63be0648,0x63be0690,0x63bd9248,0x63be0c7c
SAVED=0x644084b8
LOGGER, FORMATTED, HANDOFF=0x6393ff0c,0x6393ff30,0x6393f794
LOCALE, INIT=0x643aa2c0,0x6455e6d4
FORMATS=(0x63f80c04,0x63f80c44,0x63f8025c)
TAGS=("raw_external_output","output_mode","front_eshutter")
LABEL, NAME=0x63f85bc2,"CheckSetRAWExternalOutput"
FMT_CODE=(0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,
          0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
CODE=tuple((p,p+4096) for p in FMT_CODE)+((WRITER,STOP),(CHECKER,0x63bd92b2),(GETTER,GETTER+6))
DATA=(0x63e39000,0x63e3a000,0x63f80000,0x63f85000,0x643aa000,0x6455e000,
      0x64408000,0x645a6000,0x64333000)
STACK, INPUT, END=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
SEED=tuple(0x9834a0b0+i for i in range(13))


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def signed(value):
    return value if value<0x80000000 else value-0x100000000


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    original=lambda a,n:image[a-BASE:a-BASE+n]
    writable={a&~4095 for a in (LOCALE,INIT,SAVED)}
    text={a&~4095 for a,_ in CODE}
    for page in sorted(set(DATA)|text):
        vm.mem_map(page,4096,u.UC_PROT_READ|
                   (u.UC_PROT_WRITE if page in writable else 0)|
                   (u.UC_PROT_EXEC if page in text else 0))
        vm.mem_write(page,original(page,4096))
    vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(INPUT,4096,u.UC_PROT_READ)
    assert int.from_bytes(original(0x645a6be0,4),"little")==0x643334e8
    assert not original(0x6433351a,1)[0]&1
    assert original(LABEL,len(NAME)+1)==NAME.encode()+b"\0"
    for p,tag in zip(FORMATS,TAGS,strict=True):
        expected=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode()+b"\0"
        assert original(p,len(expected))==expected
    reads, writes, calls, rendered=[],[],[],[]
    stop=STOP

    def code(cpu,pc,size,_):
        if pc==stop:
            cpu.emu_stop()
            return
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc==LOGGER:
            calls.append((*[cpu.reg_read(r) for r in R[:4]],cpu.reg_read(arm.UC_ARM_REG_LR)))
        elif pc==FORMATTED:
            buffer=cpu.reg_read(arm.UC_ARM_REG_SP)
            rendered.append((buffer,cpu.reg_read(R[0]),bytes(cpu.mem_read(buffer,129))))

    def access(cpu,kind,a,n,v,_):
        if kind==u.UC_MEM_WRITE:
            if SAVED<=a<a+n<=SAVED+12:
                writes.append((a,n,v&0xffffffff))
            else:
                assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(LOCALE,LOCALE+54),(INIT,INIT+8)))
        elif SAVED<=a<SAVED+12 or INPUT<=a<INPUT+32 or a==0x6433351a:
            reads.append((a,n))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    counts=Counter()
    digest=sha256()
    sentinel=bytes((i*13+101)%256 for i in range(28))

    def run(entry,end,vals,marker):
        nonlocal stop
        stop=HANDOFF if entry==CHECKER else STOP
        for a,n in ((LOCALE,54),(INIT,8)):
            vm.mem_write(a,original(a,n))
        vm.mem_write(STACK,b"\xa5"*8192)
        inp=bytearray(b"\x97"*32)
        pack_into("<BBI",inp,8,*vals)
        vm.mem_write(INPUT,bytes(inp))
        for r,v in zip(R,(INPUT,marker,*SEED[2:]),strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        for trace in (reads,writes,calls,rendered):
            trace.clear()
        vm.emu_start(entry|1,end,count=48000)
        assert vm.mem_read(INPUT,32)==inp
        assert all(vm.mem_read(a,32)==b"\xa5"*32 for a in (STACK,SP))

    anchors=(0x83,0xe1,0x2456ab78)
    masks=set()
    fixtures=[]
    for marker,mask in product((0,1,2,255,0x101,0xffffffff),range(8)):
        new=tuple(a^(hi if mask&(1<<i) else 0) for i,(a,hi) in
                  enumerate(zip(anchors,(255,255,0xffffffff),strict=True)))
        fixtures.append((anchors,new,marker,None))
    for lane in (0,1):
        for value in range(256):
            a=list(anchors)
            a[lane]=value
            for target in (value,value^255):
                b=a.copy()
                b[lane]=target
                fixtures.append((tuple(a),tuple(b),1,None))
        for word in (0x100,0x00010000,0x7fffffff,0x80000000,0xffffffff):
            a=list(anchors)
            a[lane]=word&255
            fixtures.append((tuple(a),tuple(a),1,(lane,word)))
    dwords={0,1,0x7fffffff,0x80000000,0xffffffff}
    dwords.update((anchors[2]&~(255<<(lane*8)))|(value<<(lane*8))
                  for lane,value in product(range(4),range(256)))
    for value in sorted(dwords):
        a=(*anchors[:2],value)
        for target in (value,value^0xffffffff):
            fixtures.append((a,(*anchors[:2],target),1,None))

    for old,new,marker,staged in fixtures:
        vm.mem_write(SAVED-8,sentinel)
        run(WRITER,STOP,old,marker)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP-16
        assert not calls and not rendered
        assert reads==[(INPUT+i,1) for i in (8,9,11,10,12,13)]+[(0x6433351a,1)]
        assert writes==[(SAVED+4*i,4,v) for i,v in enumerate(old)]
        record=bytearray(sentinel)
        pack_into("<3I",record,8,*old)
        assert vm.mem_read(SAVED-8,28)==record
        saved=list(old)
        if staged is not None:
            lane,word=staged
            saved[lane]=word
            pack_into("<I",record,8+lane*4,word)
            vm.mem_write(SAVED-8,bytes(record))
        run(CHECKER,END,new,marker)
        assert not writes and vm.mem_read(SAVED-8,28)==record
        mask=sum((a!=b)<<i for i,(a,b) in enumerate(zip(saved,new,strict=True)))
        if marker==1:
            masks.add(mask)
        first=next((i for i in range(3) if mask&(1<<i)),None) if marker==1 else None
        want=[]
        if marker==1:
            according=3 if first is None else first+1
            want=[(SAVED,4),(INPUT+8,1),(SAVED+4,4),(INPUT+9,1),
                  (INPUT+11,1),(INPUT+10,1),(SAVED+8,4),(INPUT+12,1),(INPUT+13,1)]
            want=want[:(2,4,9)[according-1]]
        assert reads==want
        if first is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert vm.reg_read(R[0])==0x64407c40 and not calls and not rendered
            assert tuple(vm.reg_read(r) for r in R[4:12])==SEED[4:12]
            text=""
            counts["quiet"]+=1
        else:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF
            v,w=saved[first],new[first]
            assert calls==[(FORMATS[first],LABEL,v,w,(0x63bd926f,0x63bd9285,END|1)[first])]
            text=f"FW: LiroSeq ParamCheckErr@{NAME}[{TAGS[first]}] cur:{signed(v)} req:{signed(w)}"
            (buffer,length,raw),=rendered
            assert length==len(text) and raw==text.encode().ljust(129,b"\0")
            assert vm.reg_read(arm.UC_ARM_REG_SP)==buffer
            assert tuple(vm.reg_read(r) for r in R[:3])==(1,buffer,length)
            assert vm.mem_read(buffer,129)==raw
            counts[TAGS[first]]+=1
        digest.update(repr((old,new,marker,staged,mask,text)).encode())
    assert masks==set(range(8))
    print(json.dumps(dict(image=SHA,cases=len(fixtures),masks=sorted(masks),counts=counts,
                          trace_sha256=digest.hexdigest()),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    verify(stock(sys.argv[1]))
```

### membership.py

```python
"""Verify the fourth stock report source and the held singleton tag."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE,CHECKER,FORMATS,GETTER,LABEL,LOGGER,SAVED,SHA,STOP,WRITER,stock

REFS = ((0x63bd8ae0,0x63bd8afc),(0x63bd8e78,0x63bd8e94),
        (0x63bd900c,0x63bd9028),(CHECKER,0x63bd92a4))


def check(path,index,*refs):
    image=stock(path)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=md.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    def pointer(load,add,reg):
        insn,args=op(load)
        assert insn=="ldr" and args.startswith(reg+", [pc, #")
        assert op(add)==("add",f"{reg}, pc")
        off=int(args.split("#")[1][:-1],0)
        literal=((load+4)&~3)+off
        return (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff

    assert pointer(GETTER,GETTER+2,"r0")==SAVED-0x878
    assert op(GETTER+4)==("bx","lr")
    assert pointer(WRITER+6,WRITER+10,"r0")==SAVED-0x878
    for pc,reg,offset in ((0x63be0656,"r1",0x878),(0x63be065c,"r2",0x87c),(0x63be0674,"r3",0x880)):
        assert op(pc)==("str.w",f"{reg}, [r0, #{offset:#x}]")
    assert op(STOP)==("bl","#0x63dc41e0")
    assert op(0x63bd924e)==("bl",f"#{GETTER:#x}") and op(0x63bd9252)==("cmp","r6, #1")
    for pos,(load,add,name_load,name_add,edge) in enumerate((
            (0x63bd9262,0x63bd9266,0x63bd9264,0x63bd9268,0x63bd926a),
            (0x63bd9278,0x63bd927c,0x63bd927a,0x63bd927e,0x63bd9280),
            (0x63bd92a0,0x63bd92a4,0x63bd92a2,0x63bd92a6,0x63bd92ac))):
        assert pointer(load,add,"r0")==FORMATS[pos] and pointer(name_load,name_add,"r1")==LABEL
        assert op(edge)==("b.w" if pos==2 else "bl",f"#{LOGGER:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        assert db.execute("SELECT string_va FROM string_tag WHERE tag='front_eshutter'").fetchall()==[(FORMATS[2],)]
        assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=? ORDER BY site_va",
                          (FORMATS[2],)).fetchall()==list(REFS)
    refs=refs or ("add90a8b",)
    for ref in refs:
        path="docs/avcam-map/shards/S9R_residue.json"
        rows=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        row,=[row for row in rows if row["tag"]=="front_eshutter"]
        assert (row["state"],row["strings"],row["auto"]["domain"])==("DECOMPILED",1,"9R")
    print(json.dumps(dict(image=SHA,tag="front_eshutter",grade="DECOMPILED",original_sites=4,refs=refs),
                     sort_keys=True))


if __name__=="__main__":
    assert __debug__
    check(*sys.argv[1:])
```

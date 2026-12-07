# E1874 — Still-image split rectangle records

The source is the 16,674,456-byte ILCE-6400 v2.00 ORIL at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index contains the following unique S9R entries. Each original table header has offset-to-top zero, an exact named typeinfo reference and the listed odd Thumb pointer at its slot.

| Class attribution | Entry | Indexed bytes | Table slot address | Complete calls |
| --- | --- | ---: | --- | ---: |
| `ModuleSplitDecodeCopy` | `0x63c70444` | 128 | `0x644ea1f8` | 36 |
| `ModuleSplitDecodeCopyRotate` | `0x63c70794` | 110 | `0x644ea230` | 36 |
| `ModuleSplitDecodeResize` | `0x63c7093e` | 142 | `0x644ea29c` | 36 |

The offline replay enters each method directly on a staged record. The original table slots identify the classes. The fixtures execute no virtual dispatch, decoder, or input stream processing. The first two routines use the original ModuleMath temporary and vertical alignment selection seen in E1871. No earlier function receives additional credit.

## Copy and copy-rotate records

Both helpers operate on the aligned writable object addressed by r0. Internal source and destination spans are disjoint. The native copy takes 124 bytes into object +0x380. Copy uses source +0x2f4 when word +0x598 is 2 and source +0x38 otherwise. CopyRotate uses source +0x1d4. Each overwrites the destination's halfword pair at +0x3d8/+0x3da. Copy stores the fields from +0xb8 and +0x12c in that order. CopyRotate reverses their order.

The u32 at +0xcc selects vertical alignment 16 when equal to one and eight otherwise. The native helper rounds unsigned y at +0xb6 downward to that alignment. Each writes the low halfword of the aligned origin plus word +0xf8 at +0xbe. Copy reads a u32 extent at +0x370, stores its low halfword at +0xc2 and adds the full extent to the u32 accumulator at +0xf8. CopyRotate reads only the extent halfword at +0x370, stores it at +0xc2 and leaves the accumulator unchanged. The replay uses positive dimensions and sums fitting their output widths. Nonzero upper extent bits distinguish the word update from the halfword publication. It verifies each copy source and length and the alignment call's operands. Residual r0 holds a private stack address on these paths and has no output-record role.

## Resize record and reversible scale estimate

At `0x63c7093e`, r0 addresses an aligned writable rectangle object. Input r1+4 holds a pointer to a separate aligned record. The function copies 24 bytes from that record's +0x44 into object +0x114 and duplicates them at +0xfc. It reads the copied halfwords at object +0x112 and +0x10e and extends them to words at +0x134/+0x138. Let ay be 16 when object word +0xcc is one and eight otherwise. The original writes pad = ay + 5 and the unadjusted height from +0x8a as halfwords at +0x3b2/+0x3b4.

For positive finite binary32 scale s from +0x38c and height `H > 2*pad`, the original multiplies `f32(H-2*pad)` by s in binary32. It truncates the product toward zero to a u32 pixel count at +0x378. Then it converts that count to binary32 and divides by s, writing the resulting binary32 at +0x37c. The oracle applies binary32 rounding at each operation and checks exact bytes. The admitted fixture domain has finite nonnegative products that fit u32 and an aligned stack. It uses FPSCR zero and enabled VFP. The original returns zero in r0.

The two runs each check 108 complete native returns, original store byte coverage, full output objects and untouched neighbors. Every call restores SP and r4–r11. Both copy routines run the original RAM copy and alignment instructions. The results support SPEC_READY for the stated local record and arithmetic contracts. Runtime callers' state generation and physical scaling remain open.

## Reproduction

Run with Python and Unicorn 2.1.4. The independent membership script uses the corrected index with xrefs and accepts optional ledger paths after the database.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

Both receipts match SHA-256 `5c0454ba26a5225653367a7f8335a60a67b999d3f18b2bd52abf98e3993b4b7a`. The exact-address check found no overlap across 81 prior ledger paths, upstream main `eba703e`, #278 `6ea3694` or the ten open owned topic heads checked.

### verify.py

```python
"""Replay native rectangle record math for three named still-image classes."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None,caller_stack_word=False):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,4):
            return
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


from collections import Counter
from itertools import product
from struct import pack_into, unpack

COPY, ROTATE, RESIZE = 0x63c70444,0x63c70794,0x63c7093e
HELPERS=((0x636b4704,0x636b4712),(0x636b471c,0x636b472a),(0x63c66c38,0x63c66c4c),
         (0x63c6fcee,0x63c6fd00),(0x635d9b28,0x635d9da0),(0x63ab8098,0x63ab8200))
ORIGINAL=((0x636b4714,0x636b471c),(0x636b472c,0x636b4734),(0x645a68ac,0x645a68b0))
SAVED={i:0x78534500+i for i in range(4,12)}


def written_bytes(stores):
    return Counter(offset for addr,width,_ in stores for offset in range(addr-DEST,addr-DEST+width))


def byte_spans(ranges):
    return Counter(byte for start,size in ranges for byte in range(start,start+size))


def copy_cases():
    cases=[]
    fixtures=((16,640,480,319,380),(17,641,481,320,381),
              (23,642,482,321,382),(24,643,483,322,383),
              (25,644,484,323,384),(34,645,485,324,385))
    for entry,mode,variant,params in product((COPY,ROTATE),(0,1,2),(0,2),fixtures):
        y,w,h,extent,acc=params
        extent_word=extent|(0x1260000 if variant==2 else 0)
        align = 16 if mode==1 else 8
        start = y//align*align
        sources={COPY:0x2f4 if variant==2 else 0x38,ROTATE:0x1d4}
        state=bytearray(b"\xa5"*0x5ac)
        for j,offset in enumerate((0x38,0x1d4,0x2f4)):
            state[offset:offset+0x7c]=bytes((j*17+13*i)&255 for i in range(0x7c))
        for off,n in ((0xcc,mode),(0x598,variant),(0x370,extent_word),(0xf8,acc)):
            pack_into("<I",state,off,n)
        for off,n in ((0xb6,y),(0xb8,w),(0x12c,h)):
            pack_into("<H",state,off,n)
        expected=state.copy()
        offset=sources[entry]
        expected[0x380:0x3fc]=state[offset:offset+0x7c]
        pack_into("<2H",expected,0x3d8,*( (w,h) if entry==COPY else (h,w)))
        pack_into("<H",expected,0xbe,acc+start)
        pack_into("<H",expected,0xc2,extent)
        if entry==COPY:
            pack_into("<I",expected,0xf8,acc+extent_word)
        end,last=(0x63c704ba,0x63c704b8) if entry==COPY else (0x63c707f8,0x63c707f6)
        r,writes,calls,pcs,(actual,),regs=replay(entry,{**SAVED,0:DEST},((entry,end),*HELPERS),
            scratch=((DEST,DEST+len(state)),),original=ORIGINAL,staged=((DEST,state),),
            calls=(0x63ab8098,0x63c6fcee),stack_bytes=120,limit=1200)
        assert pcs[-1]==last and regs[4:12]==tuple(SAVED.values())
        assert r==SP-(20 if entry==COPY else 12)
        assert actual==expected
        ranges=[(0x380,0x7c),(0x3d8,4),(0xbe,2),(0xc2,2)]
        if entry==COPY:
            ranges.append((0xf8,4))
        assert written_bytes(writes)==byte_spans(ranges)
        assert [(pc,rs[1:3]) for pc,rs in calls]==[(0x63ab8098,(DEST+offset,124)),(0x63c6fcee,(y,align))]
        cases.append([hex(entry),mode,variant,params,extent_word,start,sha256(actual).hexdigest()])
    return cases


def f32(value):
    return unpack("<f",pack("<f",value))[0]


def resize_cases():
    cases=[]
    token = bytes((9*i+3)&255 for i in range(24))
    for mode,height,scale in product((0,1,2),(240,481,6000),(1.0,0.625,0.8125,1.1875)):
        ay=16 if mode==1 else 8
        pad=ay+5
        pixels=int(f32(f32(height-2*pad)*scale))
        recovered=f32(f32(pixels)/scale)
        state=bytearray(b"\xa5"*0x3c0)
        pack_into("<I",state,0xcc,mode)
        pack_into("<H",state,0x8a,height)
        pack_into("<f",state,0x38c,scale)
        expected=state.copy()
        expected[0x114:0x12c]=token
        expected[0xfc:0x114]=token
        pack_into("<2H",expected,0x3b2,pad,height)
        pack_into("<I",expected,0x378,pixels)
        pack_into("<f",expected,0x37c,recovered)
        pack_into("<I",expected,0x134,unpack_from("<H",expected,0x112)[0])
        pack_into("<I",expected,0x138,unpack_from("<H",expected,0x10e)[0])
        r, stores, _, pcs,(actual,),regs=replay(RESIZE,{**SAVED,0:DEST,1:B},
            ((RESIZE,0x63c709cc),(0x63c66c38,0x63c66c4c)),
            readonly=((B+4,B+8),(A+0x44,A+0x5c)),scratch=((DEST,DEST+len(state)),),
            staged=((B+4,pack("<I",A)),(A+0x44,token),(DEST,state)),stack_bytes=40,limit=200)
        assert r==0 and pcs[-1]==0x63c709ca and regs[4:12]==tuple(SAVED.values())
        assert actual==expected,(mode,height,scale,pixels)
        assert written_bytes(stores)==byte_spans(((0xfc,48),(0x134,8),(0x378,8),(0x3b2,4)))
        cases.append([mode,height,scale,pixels,pack("<f",recovered).hex(),sha256(actual).hexdigest()])
    return cases


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"copied":copy_cases(),"resized":resize_cases()}))
```

### membership.py

```python
"""Verify exact named image record entries and their native vtable links."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from tools.research import avcam_shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
image = Path(sys.argv[1]).read_bytes()
assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
signals=avcam_shards._signals(db)
assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
entries=((0x63c70444,128,0x644ea1d8,0x644ea1f8,b"21ModuleSplitDecodeCopy"),
         (0x63c70794,110,0x644ea210,0x644ea230,b"27ModuleSplitDecodeCopyRotate"),
         (0x63c7093e,142,0x644ea278,0x644ea29c,b"23ModuleSplitDecodeResize"))

def word(va):
    return unpack_from("<I",image,va-BASE)[0]

results=[]
for va,size,header,slot,name in entries:
    assert owners.get(va,"9R")=="9R"
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[(size,"code","prologue")]
    assert word(header)==0 and word(slot)==va|1
    typeinfo=word(header+4)
    name_address=word(typeinfo+4)
    assert image[name_address-BASE:].split(bytes(1),1)[0]==name
    results.append([hex(va),size,hex(header),hex(slot),hex(name_address),name.decode()])
for path in sys.argv[3:]:
    raw=Path(path).read_text().lower()
    assert all(f"{va:08x}" not in raw and str(va) not in raw for va,*_ in entries),path
print(json.dumps({"denominator":58144,"shard":"9R","rows":results,"checked_ledgers":len(sys.argv[3:])},indent=2))
```

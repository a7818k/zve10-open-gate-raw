# E1971 — Lens presentation gates and output fields

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at 0x635c6000,
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected 58,144-row index assigns 0x63864484 (86 indexed bytes)
and 0x63864cf0 (1,364 indexed bytes) to S9R. E1940 identifies 0x63864cf0
as the original caller of its already credited aperture routine.
E1970 covers the aperture routine separately.

## Complete original return at 0x63864484

The original reads a little-endian unsigned word of two bytes at
0x6448bb0f+3 and a second two-byte field at +0x1a, retaining only
the low 12 bits of the latter. Call those values a and b. Its gate
at 0x63864324 accepts when word 0x642ff3b0 is 4 and either the signed
word at 0x642ff3b8 is greater than 3 or the byte at 0x6448bf3c is
nonzero. If that gate fails, the original calls 0x63864354 and
returns zero. Otherwise, it returns the low 16 bits of a+b, with
the low five bits cleared if and only if b is nonzero.

The 1,512 native returns cover gate failure, alternate helper
execution, upper-bit discrimination, masked high nibble, zero
12-bit input, wraparound and low-five clearing. The verifier checks
the original call order, r0, restored SP, preserved r4–r11 and no
writes outside the stack. The complete local contract supports
SPEC_READY for stable readable numeric fields.

## Parent window at 0x63864d9c

The original reads an unsigned index byte at 0x6448bc71, then a byte v
at 0x6448bf0e+index. This is a 256-byte addressable window, all zero in
the supplied stock file. Its runtime producer and logical populated size
are unverified. If v is zero, the parent stores zero at output +0x34
without division. For v>0, let k=floor(log2(v)) and p=2**k.
The original unsigned divider receives `(v−p)*256, p`. The result
stored at +0x34 is `0x1a00 − 256*k − floor((v−p)*256/p)`.

The window continues through the original read-only gate helpers.
It writes one at +0x36 exactly when the gate passes and the byte
at 0x6448bb0f+0xc is nonzero. It writes the low 12-bit numeric field
at +0x38 when enabled and zero otherwise. The parent calls
0x63864484 at 0x63864e0a and stores its unmodified halfword at
+0x3a at 0x63864e18. The replay stops at 0x63864e1a before the next
record access. It checks the immediate parent r0, all four stores,
padding, and original call and divider operands.

The 584 bounded windows comprise 256 index trials on the stock
zero-byte window, 256 independently staged byte values at index zero,
and 72 selector and feature trials. The gate byte 0x6448bf3c aliases
index 46 of the byte window. That case uses one shared fixture byte,
including the native selector bypass. Actual table publication and
the complete parent remain unverified. This slice supports LOCATED
for 0x63864cf0.

Membership verifies both exact prologues, eight original call edges,
and the PC-relative base resolutions. Main 21ac1d48, checked peers
including #400, and 156 prior proposals assign no prior grade to these
two entries. E1940 mentions the parent only as caller provenance.
The twin receipts match SHA-256
`9ad111df0bb6530604a3b7559789338081faabf097de24d1923a86f9b24dedd2`.

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected first-party
index with xrefs. Run membership from the repository root.

Save both Python blocks in the directory named by `PACKET`. From the repository root, use the corrected stock SQLite index as `AVCAM_INDEX`. Additional address ledgers may follow the index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay ordinary lens presentation arithmetic on stock instructions."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, SLICE, END = 0x63864484,0x63864d9c,0x63864e1a
GATE, ALT, DIV = 0x63864324,0x63864354,0x635d9b28
LENS, INDEX, TABLE = 0x6448bb0f,0x6448bc71,0x6448bf0e
MODE, SUB, ENABLE = 0x642ff3b0,0x642ff3b8,0x6448bf3c
LATER = 0x6448bbf1
RET, STACK, OUT = 0x10000000,0x10001000,0x10002000
SP = STACK+0x800
R = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12))
SAVED = tuple(0xc2e00000+i for i in range(8))
BODY = ((ENTRY,0x638644ca),(GATE,0x63864348),(ALT,0x63864372))
CODE = (*BODY,(SLICE,END),(DIV,0x635d9d7a))
LITERALS = ((0x638644cc,0x638644d0),(0x63864348,0x63864354),
            (0x63864374,0x6386437c),(0x63865188,0x638651a0))
DATA = ((LENS+3,LENS+5),(LENS+0xc,LENS+0xd),(LENS+0x1a,LENS+0x1c),
        (INDEX,INDEX+1),(TABLE,TABLE+256),(MODE,MODE+4),(SUB,SUB+4),(LATER,LATER+1))
OUTPUTS = ((0x34,2),(0x36,1),(0x38,2),(0x3a,2))


def replay(image, start, a, b, mode, sub, enable, feature, index=0, injected=None):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({page for lo,hi in (*CODE,*LITERALS,*DATA) for page in range(lo&~4095,(hi+4095)&~4095,4096)}):
        exec_page = any(lo&~4095==page for lo,hi in CODE)
        vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if exec_page else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (STACK,OUT):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for address,raw in ((LENS+3,pack("<H",a)),(LENS+0x1a,pack("<H",b)),
                        (MODE,pack("<I",mode)),(SUB,pack("<i",sub)),
                        (ENABLE,bytes([enable])),(LENS+0xc,bytes([feature])),
                        (INDEX,bytes([index]))):
        vm.mem_write(address,raw)
    if injected is not None:
        assert TABLE+index!=ENABLE
        vm.mem_write(TABLE+index,bytes([injected]))
    initial = bytes([0xa5])*64
    vm.mem_write(OUT,initial)
    for reg,value in zip(R[4:],SAVED):
        vm.reg_write(reg,value)
    if start==SLICE:
        vm.reg_write(R[4],OUT)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    divides,reads,writes,calls = [],[],[],[]

    def step(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in (BODY if start==ENTRY else CODE)),hex(pc)
        if pc==DIV:
            divides.append(tuple(cpu.reg_read(r) for r in R[:2]))
        if pc in (GATE,ALT,ENTRY):
            calls.append(pc)

    def memory(cpu,kind,addr,n,value,_):
        if SP-24 <= addr < addr+n <= SP:
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*LITERALS,*DATA)),hex(addr)
            reads.append((addr,n))
        else:
            assert start==SLICE and (addr-OUT,n) in OUTPUTS,hex(addr)
            writes.append((addr-OUT,n,value&((1<<(8*n))-1)))

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    stop=RET if start==ENTRY else END
    vm.emu_start(start|1,stop,count=450)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP

    flag = mode==4 and (sub>3 or enable!=0)
    b12=b&4095
    combined=(a+b12)&65535
    value=(combined&~31 if b12 else combined) if flag else 0
    if start==ENTRY:
        assert vm.reg_read(R[0])==value and not writes and not divides
        assert calls==[ENTRY,GATE]+([] if flag else [ALT])
        assert tuple(vm.reg_read(r) for r in R[4:])==SAVED
        result=value
    else:
        raw=enable if TABLE+index==ENABLE else (injected or 0)
        if raw:
            order=raw.bit_length()-1
            base=1<<order
            operands=((raw-base)*256,base)
            assert divides==[operands]
            scaled=0x1a00-256*order-operands[0]//base
        else:
            assert not divides
            scaled=0
        assert reads.count((TABLE+index,1))==(1+3*(mode==4 and sub<=3) if TABLE+index==ENABLE else 1)
        assert calls==[GATE,GATE]+([] if flag else [ALT])+[ENTRY,GATE]+([] if flag else [ALT])
        result=(scaled,int(flag and feature!=0),b12 if flag else 0,value)
        assert vm.reg_read(R[0])==value
        assert writes==[(off,n,v) for (off,n),v in zip(OUTPUTS,result)]
    expected=bytearray(initial)
    for off,n,v in writes:
        expected[off:off+n]=v.to_bytes(n,"little")
    assert vm.mem_read(OUT,64)==expected
    return [a,b,mode,sub,enable,feature,index,injected,result]


def main():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert image[TABLE-BASE:TABLE-BASE+256]==bytes(256)
    whole=[replay(image,ENTRY,a,b,mode,sub,enable,0)
           for a,b,mode,sub,enable in product(
               (0,1,31,32,65504,65535),(0,1,31,32,4095,4096,65535),
               (3,4,5,0x104),(-1,3,4),(0,1,255))]
    stock=[replay(image,SLICE,125,0xf033,4,4,0,1,i) for i in range(256)]
    staged=[replay(image,SLICE,65535,0xf021,4,4,0,255,0,value) for value in range(256)]
    gates=[replay(image,SLICE,36,0x101f,mode,sub,enable,feature,i)
           for mode,sub,enable,feature,i in product((3,4,5),(-1,3,4),(0,128),(0,128),(0,46))]
    print(json.dumps({"image_sha256":SHA,"whole":whole,"stock_table":stock,
                      "staged_table":staged,"gates":gates},separators=(",",":")))


if __name__=="__main__":
    main()
```

### membership.py

```python
"""Check exact arithmetic membership, stock calibration edges, source context and overlap."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS={0x63864484:86,0x63864cf0:1364}
BL=((0x63864e0a,0x63864cf0,0x63864484),(0x63866600,0x63866210,0x63864484),
    (0x63865360,0x63865244,0x63864cf0),(0x6386548e,0x63865390,0x63864cf0),
    (0x63865b8a,0x638654c0,0x63864cf0),(0x63865f9e,0x63865f10,0x63864cf0),
    (0x638665b6,0x63866210,0x63864cf0),(0x63864d98,0x63864cf0,0x6386437c))
PIC=((0x63864d9c,0x63864da0,"r2",0x6448bc71),
     (0x63864d9e,0x63864da2,"r3",0x6448bf0e),
     (0x63864486,0x63864488,"r4",0x6448bb0f))


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    for load,add,reg,target in PIC:
        mnemonic,operand=insn(load)
        assert mnemonic=="ldr" and operand.startswith(f"{reg}, [pc, #")
        assert insn(add)==("add",f"{reg}, pc")
        pool=((load+4)&~3)+int(operand.rsplit("#",1)[1][:-1],0)
        assert (unpack_from("<I",image,pool-BASE)[0]+add+4)&0xffffffff==target
    assert image[0x6448bf0e-BASE:0x6448bf0e-BASE+256]==bytes(256)
    with shards._connect(index) as db:
        data=shards._signals(db)
        owner=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for address,size in ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(address,)).fetchall()==[
                (size,"code","prologue")]
            assert owner.get(address,"9R")=="9R"
        for site,caller,target in BL:
            assert insn(site)==("bl",f"#{target:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'",
                              (site,caller,target)).fetchone()
    matcher=re.compile(r"(?<!\w)(?:"+"|".join(s for va in ROWS for s in (hex(va),str(va)))+r")(?!\w)",re.I)
    for path in prior:
        assert not matcher.search(path.read_text()), f"possible address overlap in {path}"
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "indexed_rows":{hex(va):size for va,size in ROWS.items()},
            "direct_bl":[hex(site) for site,_,_ in BL],"overlap_inputs":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```

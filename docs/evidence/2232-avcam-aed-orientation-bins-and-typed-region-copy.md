# E2232 — AED orientation bins and typed region copy

The stock `Camera::FC::aed::ResultConverter` route reaches the region copy from `0x63b03350` at BL `0x63b03396` and its orientation selector at BL `0x63b0358e`. The E2229 score caller also uses the copy at `0x63b02ebc`. Membership authenticates the stock RTTI, exact direct calls and the two exact corrected S9R rows. Both were UNMAPPED.

## Two-axis orientation selector

The 252-byte indexed entry `0x63b03228` takes two aligned binary32 values, x and y. It adds 90 to x when x is below −45, subtracts 90 when x exceeds 45 and leaves x alone otherwise. That single fold uses original binary32 arithmetic. It chooses column 1 below −15, column 2 above 15 and column 0 in between, including equality. The y rows in ascending order are 3 below −45, 1 from −45 up to −15, 0 from −15 through 15, 2 above 15 through 45, and 4 above 45. The native function copies the 15 stock words beginning at `0x63e3b494` into its private frame and returns table[row×3+column] in r0. On this exact image the words are 0 through 14.

The corpus uses finite inputs with x in [−180,180] and y in [−90,90]. It tests exact and neighboring binary32 values at both fold boundaries and both folded-bin boundaries, plus all y cuts. The local result is an orientation bin number. Its subsequent application and the provenance of a live input angle remain outside the replay.

## Typed region copy

The 80-byte entry `0x63d98314` takes disjoint word-aligned destination and source records in r0 and r1, each at least 84 bytes. It copies the outer header and the nested mixed-width geometry record, preserving padding. Its three position copy helpers use the stock relocation at `0x645a4ab0` to install the `Camera::FC::PositionBase<float>` table at destination +0x24, +0x30 and +0x3c, then copy the coordinate words at +4/+8 within each position. The final three words at +0x48 are copied verbatim. The script checks the individual store offsets and widths, two source and two destination placements, distinct input byte patterns, full-page canaries and the native destination-pointer return.

Each extraction reproduces 405 orientation returns spanning all 15 labels and 344 complete region copies. Both routines restore the native frame and callee-saved registers. These results support two UNMAPPED → SPEC_READY changes for the local contracts. The parent and uncredited support routines receive no new grade.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Both independently extracted ILCE-6400 v2.00 ORIL files have 16,674,456 bytes, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to merged `add90a8b`. Both extracts also pass with explicit refs `add90a8b 0ff369b1` after the index. Matching receipt SHA-256 is `4a04586a8225f57c51a2067dc4e8885d9972b6a8c1f6273478e3cf98e549585e`.

### verify.py

```python
"""Verify the original AED orientation bin and typed region copy."""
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
BIN,COPY,TABLE,SLOT,VPTR=0x63b03228,0x63d98314,0x63e3b494,0x645a4ab0,0x644fa560
DATA,STACK,END=0x1e100000,0x1e101000,0x1e102000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((0x63b031f8,0x63b0321e),(BIN,0x63b032fa),(COPY,COPY+80),
      (0x63d98056,0x63d98080),(0x63b00550,0x63b00568))
FIELDS=((0,4),(4,4),(8,4),(12,4),(16,2),(18,2),(20,2),(22,2),(24,2),
        (26,1),(28,4),(32,1),(36,4),(40,4),(44,4),(48,4),(52,4),(56,4),
        (60,4),(64,4),(68,4),(72,4),(76,4),(80,4))


def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def f32(x):
    return unpack_from("<f",pack("<f",x))[0]


def neighborhood(x):
    raw=unpack_from("<I",pack("<f",x))[0]
    return tuple(unpack_from("<f",pack("<I",raw+i))[0] for i in (-1,0,1))


def oracle(x,y):
    x=f32(x + (90 if x<-45 else -90 if x>45 else 0))
    row=3 if y<-45 else 1 if y<-15 else 0 if y<=15 else 2 if y<=45 else 4
    column=1 if x<-15 else 2 if x>15 else 0
    return row*3+column


def run(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    rx={lo&~4095 for lo,_ in CODE}
    for page in rx|{TABLE&~4095,SLOT&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in rx else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in DATA,STACK:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    writes,reads=[],[]

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)

    def memory(cpu,kind,va,size,value,_):
        if SP-128<=va<va+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert DATA<=va<va+size<=DATA+4096
            writes.append((va,size,value&((1<<(8*size))-1)))
        else:
            reads.append((va,size))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)

    def enter(entry,r0,r1):
        writes.clear()
        reads.clear()
        vm.reg_write(R[0],r0)
        vm.reg_write(R[1],r1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        for i in range(4,12):
            vm.reg_write(R[i],0x6ea10000+i)
        vm.reg_write(arm.UC_ARM_REG_D8,0x0123456789abcdef)
        vm.emu_start(entry|1,END,count=160)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(R[i]) for i in range(4,12)]==[0x6ea10000+i for i in range(4,12)]
        assert vm.reg_read(arm.UC_ARM_REG_D8)==0x0123456789abcdef
        return vm.reg_read(R[0])

    xs=tuple(q for x in (-105,-75,-45,-15,15,45,75,105) for q in neighborhood(x))+(-180,0,180)
    ys=tuple(q for y in (-45,-15,15,45) for q in neighborhood(y))+(-90,0,90)
    labels=set()
    digest=sha256()
    for x,y in product(xs,ys):
        vm.mem_write(DATA,pack("<ff",x,y))
        n=enter(BIN,DATA,0)
        assert n==oracle(x,y) and not writes,(x,y,n)
        assert [addr for addr,size in reads if TABLE<=addr<TABLE+60]==list(range(TABLE,TABLE+60,4))
        assert (DATA,4) in reads and (DATA+4,4) in reads
        labels.add(n)
        digest.update(pack("<ffI",x,y,n))
    assert labels==set(range(15))

    copies=0
    for src,dst,seed in product((0x10,0x340),(0x580,0x880),range(0,256,3)):
        data=bytearray((i*13+i//17+seed)&255 for i in range(4096))
        vm.mem_write(DATA,bytes(data))
        assert enter(COPY,DATA+dst,DATA+src)==DATA+dst
        for off,size in FIELDS:
            value=VPTR.to_bytes(4,"little") if off in (36,48,60) else data[src+off:src+off+size]
            data[dst+off:dst+off+size]=value
        assert writes==[(DATA+dst+off,size,int.from_bytes(data[dst+off:dst+off+size],"little"))
                        for off,size in FIELDS]
        assert vm.mem_read(DATA,4096)==data
        digest.update(data[dst:dst+84])
        copies+=1
    return dict(image_sha256=SHA,orientation_returns=len(xs)*len(ys),labels=len(labels),
                region_copy_returns=copies,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(run(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Authenticate both exact indexed AED entries and the stock lookup table."""
from pathlib import Path
import json
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,BIN,COPY,SHA,SLOT,TABLE,VPTR,stock


def check(image,index,refs):
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]
    assert 0x63b032d4+word(0x63b03308)==TABLE
    assert unpack_from("<15I",image,TABLE-BASE)==tuple(range(15))
    assert (0x63b00558+word(0x63b00568)+word(0x63b0056c))&0xffffffff==SLOT
    assert word(SLOT)+8==VPTR
    assert tuple(word(addr) for addr in (0x63b032fc,0x63b03300,0x63b03304))==(
        0x42b40000,0xc2340000,0x42340000)
    name=word(word(VPTR-4)+4)
    typename=b"N6Camera2FC12PositionBaseIfEE\x00"
    assert image[name-BASE:name-BASE+len(typename)]==typename
    assert (word(0x64502224),word(0x64502230))==(0x64561384,0x63d9abf7)
    name=word(0x64561388)
    typename=b"N6Camera2FC3aed15ResultConverterE\x00"
    assert image[name-BASE:name-BASE+len(typename)]==typename
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    edges=[(0x63d9ac54,0x63d9abf6,0x63b03350),(0x63b0358e,0x63b03350,BIN),
           (0x63b03396,0x63b03350,COPY),(0x63b02ebc,0x63b02dc0,COPY),
           (0x63b0323a,BIN,0x63b031f8),(0x63d9832a,COPY,0x63d98056)]
    edges.extend((pc,COPY,0x63b00550) for pc in (0x63d98336,0x63d98342,0x63d98350))
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size,count in ((BIN,252,1),(COPY,80,15)):
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select count(*) from call_edge where callee_va=?",(va,)).fetchone()==(count,)
        for site,caller,target in edges:
            insn,=dc.disasm(image[site-BASE:site-BASE+4],site,1)
            assert (insn.mnemonic,insn.op_str)==("bl",f"#{target:#x}")
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(caller,target,"bl")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0) not in (BIN,COPY) for line in raw.splitlines())
        hit=subprocess.run(["git","grep","-ilE",f"{BIN:x}|{COPY:x}",ref,"--","docs/evidence","docs/map/sources",
                            "docs/avcam-map"],capture_output=True,text=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr
    print(json.dumps(dict(image=SHA,shard="S9R",rows=[hex(BIN),hex(COPY)],refs=refs)))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("add90a8b",))
```

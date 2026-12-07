# E2009 — Geometry pairs and signed rectangle operations

The packaged ILCE-6400 v2.00 ORIL comprises 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected SQLite index assigns these three exact prologues to S9R.

| Exact entry | Indexed bytes | Original BL and owner | Grade |
| --- | ---: | --- | --- |
| `0x63cfd432` | 120 | `0x63805e7e` in `0x63805dfc` | SPEC_READY |
| `0x63cfd952` | 68 | `0x63cfdaa6` in `0x63cfda3a` | SPEC_READY |
| `0x63cfd996` | 164 | `0x63cfdab6` in `0x63cfda3a` | SPEC_READY |

The first caller also supplies E1990 focal metadata. E2002 cites `0x63cfd432` as a direct caller of the previously graded table reader. The two rectangle calls follow construction of a frame rectangle and one centered on a geometry pair from the same table reader. This packet credits the three separate entries. E1966's adjacent rectangle constructor and the unindexed predicate below receive no additional credit.

## Bitmap-selected halfword lanes

The original reads 41 bitmap bytes from source r0+0x5c4. Visit bytes in ascending order and set bits from low to high. For each set bit the original reads that bit again from the same prepared record and requests the one-based bit index from the original table reader at `0x638065fc`. With the admitted count in 1–19, the requested pair is at `min(bit_index + 1, count−1)` in the private 19-row table whose stock address is `0x6429fadc`. Here `bit_index` is the zero-based position in the complete 41-byte mask. For selected ordinal n starting at zero, the first low halfword goes to destination r1+0x16c+2n and the second to r1+0x18c+2n. The stores always alternate first and second lane in that order. The empty mask leaves both lanes untouched and returns the original source pointer in r0. Otherwise r0 holds the last full first word read from the table.

The 60 complete calls use immutable private bitmap and table records and at most 16 set bits, keeping the two lanes disjoint. Fixtures cover empty masks, sparse bits in the last byte, multi-byte masks and the full admitted lane capacity. Outputs, neighbors, ordered reads and writes, and original return state are checked.

## Signed rectangle operations

Use aligned separate records of four signed words in lower-x, lower-y, upper-x, upper-y order. The in-place clip receives the output in r0, the two lower bounds in r1/r2, the first upper bound in r3, and the second upper bound at entry SP. The native code conditionally raises each lower coordinate to its respective bound and lowers each upper coordinate to its respective bound. The four comparisons and conditional stores follow record order. Equal values do not store. Native r0 retains the record pointer. All 256 full returns distinguish every affected field and verify the untouched neighbors. A clipped rectangle may become empty.

The intersection function takes a separate output pointer in r0 and input rectangles in r1/r2. It writes the signed maximum of the corresponding lower endpoints followed by the signed minimum of the corresponding upper endpoints. The original BL at `0x63cfd9ca` then calls the unindexed helper at `0x63cfd978`. The helper subtracts lower from upper in 32-bit arithmetic and treats the low word as signed. It returns 1 as soon as either signed span is nonpositive, testing x before y, and 0 when both are positive. On 1, the parent clears all four output words in reverse order. On 0, it keeps the candidate. It returns the predicate result in r0. Where the subtractions fit in signed 32 bits, this is the ordinary empty-intersection test. Signed endpoint extrema in the corpus also distinguish low-word wrap from unbounded arithmetic. The 256 paired fixtures check exact memory order, output canaries, restored stack and registers, and equality of the joined return and the independently executed predicate return.

The first Unicorn attempt reached the nested call but did not complete. The earlier receipt covered only the candidate writes and separately executed predicate. The verifier now applies the same mask as `UnicornMachine._clear_mid_tb_itstate` in `src/a6400/execution/unicorn_machine.py` inside each intersection guest memory callback. Unicorn 2.1.4 can materialize transient CPSR ITSTATE during an in-block memory callback while the translated block already owns the active Thumb instruction conditions. The callback clears only bits `0x0600fc00` when they are present. The original instructions perform all calculations, branches, loads and stores. The callback supplies no flags, data, or return values.

## Reproduction

Place both scripts under `PACKET` and run from the repository root with Python, Unicorn 2.1.4 and Capstone 5.0.7. Supply the corrected SQLite index and use two local extractions of the pinned image. Membership checks the exact function rows, original call sites and prior function ledgers. The default baseline is `f0f1bfa0`; optional additional Git refs give peer overlap checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The two receipts match SHA-256 `32b9dd2df7fde80b01eac3ce1cbd7e467cb5e861d4f9163b596ea60fcc1e6d62`. Each covers 572 full native returns across the three credited entries (60 lane packing, 256 clipping, 256 intersections) and 256 independent unindexed predicate returns.

An independent replay ran the complete intersection with no user-installed code or memory callbacks. All 441 signed rectangle pairs per extraction matched the expected return, stack pointer and final 16 output bytes with both canaries intact. Save the additional script as `unhooked.py` and run `python "$PACKET/unhooked.py" "$ORIL_IMAGE"` on each image. Each run prints `441`.

### verify.py

```python
"""Verify the original photographic coordinate packing and rectangle operations."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LANES,CLIP,INTERSECT=0x63cfd432,0x63cfd952,0x63cfd996
EMPTY=0x63cfd978
TABLE,COUNT=0x6429fadc,0x6429fb9c
STACK,SRC,OTHER,OUT,RET=(0x1d000000+i*4096 for i in range(5))
SP=STACK+0x800
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12))
RANGES={LANES:((LANES,0x63cfd4a0),(0x63cfd420,LANES),(0x63cfc802,0x63cfc80a),
               (0x638065fc,0x63806622),(0x638064dc,0x638064f8)),
        CLIP:((CLIP,EMPTY),),INTERSECT:((EMPTY,INTERSECT),(INTERSECT,0x63cfd9dc)),EMPTY:((EMPTY,INTERSECT),)}
LITERALS=(0x63806624,0x638064f8)


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def run(image,entry,args,records,read_expected,write_expected,result,stack_arg=0):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={p for a,b in RANGES[entry] for p in range(a&~4095,(b+4095)&~4095,4096)}
    for p in sorted(code|({TABLE&~4095} if entry==LANES else set())):
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in code else 0))
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for p in (SRC,OTHER,OUT):
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p==OUT else 0))
    for p,b in records.items():
        vm.mem_write(p,bytes(b))
    vm.mem_write(SP,pack("<i",stack_arg))
    for i,reg in enumerate(R):
        vm.reg_write(reg,args[i]&0xffffffff if i<len(args) else 0x76440000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes=[],[]

    def code_hook(_,pc,n,__):
        assert any(a<=pc<pc+n<=b for a,b in RANGES[entry]),hex(pc)

    def mem(vm,kind,a,n,v,__):
        # Clear mid-TB ITSTATE materialized by Unicorn memory callbacks.
        cpsr=vm.reg_read(arm.UC_ARM_REG_CPSR)
        if entry==INTERSECT and cpsr & 0x0600fc00:
            vm.reg_write(arm.UC_ARM_REG_CPSR,cpsr & ~0x0600fc00)
        if SP-64<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            if a in LITERALS and n==4 and entry==LANES:
                return
            reads.append((a,n))
            assert reads[-1]==read_expected[len(reads)-1],(hex(a),n)
        else:
            writes.append((a,n,v&((1<<(n*8))-1)))
            assert writes[-1]==write_expected[len(writes)-1],(hex(a),n,v)

    vm.hook_add(u.UC_HOOK_CODE,code_hook)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    vm.emu_start(entry|1,RET,count=12000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in R[4:]]==[0x76440000+i for i in range(4,12)]
    returned=vm.reg_read(R[0])
    assert returned==(result&0xffffffff)
    assert (reads,writes)==(read_expected,write_expected)
    for p,data in records.items():
        expected=bytearray(data)
        for a,n,v in writes:
            if p<=a<p+len(data):
                expected[a-p:a-p+n]=v.to_bytes(n,"little")
        assert vm.mem_read(p,len(data))==expected
    return [entry,args,returned,writes]


def lane_case(image,indices,count,salt):
    source=bytearray(b"\x71"*0x600)
    source[0x5c4:0x5c4+41]=bytes(41)
    for index in indices:
        source[0x5c4+index//8]|=1<<(index%8)
    rows=[(0x71a50000+i*0x31+salt,0xbcd00000+i*0x97+salt) for i in range(19)]
    reads,writes=[],[]
    last=SRC
    for group in range(41):
        reads.append((SRC+0x5c4+group,1))
        for n,index in enumerate(indices):
            if index//8!=group:
                continue
            ix=min(index+1,count-1)
            p=TABLE+8*ix
            x,y=rows[ix]
            reads.extend(((SRC+0x5c4+group,1),(COUNT,4),(p,4),(p+4,4)))
            writes.extend(((OUT+0x16c+n*2,2,x&65535),(OUT+0x18c+n*2,2,y&65535)))
            last=x
    fixtures={SRC:source,OUT:b"\xcd"*0x220,TABLE:b"".join(pack("<II",*r) for r in rows),
              COUNT:pack("<I",count)}
    return run(image,LANES,[SRC,OUT],fixtures,reads,writes,last)


def rect_case(image,entry,a,b):
    if entry==CLIP:
        values=tuple(max(a[i],b[i]) if i<2 else min(a[i],b[i]) for i in range(4))
        reads=[(OUT,4),(SP,4),(OUT+4,4),(OUT+8,4),(OUT+12,4)]
        writes=[(OUT+4*i,4,v&0xffffffff) for i,v in enumerate(values) if v!=a[i]]
        return run(image,CLIP,[OUT,*b[:3]],{OUT:pack("<4i",*a)+b"\xcd"*32},reads,writes,OUT,b[3])
    candidate=tuple(max(a[i],b[i]) if i<2 else min(a[i],b[i]) for i in range(4))
    reads=[(OTHER,4),(SRC,4),(OTHER+4,4),(SRC+4,4),(OTHER+8,4),(SRC+8,4),
           (OTHER+12,4),(SRC+12,4)]
    writes=[(OUT+4*i,4,v&0xffffffff) for i,v in enumerate(candidate)]
    left,top,right,bottom=candidate
    predicate_reads=[(OUT+8,4),(OUT,4)]
    def positive_difference(end,start):
        return 0 < ((end-start)&0xffffffff) <= 0x7fffffff

    horizontal=positive_difference(right,left)
    is_empty=not (horizontal and positive_difference(bottom,top))
    if horizontal:
        predicate_reads.extend(((OUT+12,4),(OUT+4,4)))
    pred=run(image,EMPTY,[OUT],{OUT:pack("<4i",*candidate)+b"\xcd"*32},predicate_reads,[],
             int(is_empty))
    clears=[(OUT+4*i,4,0) for i in reversed(range(4))] if is_empty else []
    completed=run(image,INTERSECT,[OUT,SRC,OTHER],
                  {SRC:pack("<4i",*a),OTHER:pack("<4i",*b),OUT:b"\xcd"*48},
                  reads+predicate_reads,writes+clears,int(bool(clears)))
    assert completed[2]==pred[2]
    return completed,pred


def main(image):
    rows=[]
    masks=[(),(0,),(7,),(8,),(18,),(319,),(327,),(0,2,8,13,17,21,232,319,327),
           tuple(range(16)),tuple(i*19 for i in range(16))]
    for indices,count,salt in product(masks,(1,4,19),(0,123)):
        rows.append(lane_case(image,indices,count,salt))
    rects=((-50,-60,-20,-16),(-80,-60,32,65),(0,0,1,1),(1,1,5,8),(5,1,9,7),
           (2,8,3,13),(2,3,6,7),(8,14,17,23),(0,10,16,19),(5,8,5,8),
           (-(1<<31),-4,(1<<31)-1,4),(-4,-(1<<31),4,(1<<31)-1),
           ((1<<31)-1,0,-(1<<31),1),(0,(1<<31)-1,1,-(1<<31)),
           (-1,-1,(1<<31)-1,1),(1,1,-(1<<31)+1,5))
    for a,b in product(rects,rects):
        rows.append(rect_case(image,CLIP,a,b))
        rows.extend(rect_case(image,INTERSECT,a,b))
    tally={hex(e):sum(row[0]==e for row in rows) for e in RANGES}
    helper=tally.pop(hex(EMPTY))
    print(json.dumps({"image_sha256":SHA,"returns":tally,
                      "independent_unindexed_predicate_returns":helper,"total":len(rows),
                      "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check the three photographic entries and their exact native callers."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,LANES,CLIP,INTERSECT,EMPTY,stock

ROWS={LANES:(120,0x63805e7e,0x63805dfc),CLIP:(68,0x63cfdaa6,0x63cfda3a),
      INTERSECT:(164,0x63cfdab6,0x63cfda3a)}
LEAF="docs/avcam-map/leaf-functions.jsonl"
SETTING="docs/avcam-map/setting-functions.jsonl"
EARLIER="docs/evidence/2002-avcam-photo-geometry-selection-scaling-and-clipping.md"


def main(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def decode(site):
        return next(d.disasm(image[site-BASE:site-BASE+4],site))
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,(size,site,caller) in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(va,)).fetchall()==[
                (site,caller,"bl")]
            i=decode(site)
            assert (i.mnemonic,i.op_str)==("bl",f"#{va:#x}")
        for site,caller,target in ((0x63cfd466,LANES,0x638065fc),(0x63cfd9ca,INTERSECT,EMPTY)):
            i=decode(site)
            assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
            assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                              (site,caller,target)).fetchall()==[("bl",)]
        assert db.execute("SELECT va FROM function WHERE va=?",(EMPTY,)).fetchall()==[]
    for ref in refs:
        for path in (LEAF,SETTING):
            rows=subprocess.check_output(["git","show",f"{ref}:{path}"],text=True).splitlines()
            assert not (ROWS.keys() & {int(row["va"],16) for line in rows if (row:=json.loads(line)).get("va")})
        hit=subprocess.run(["git","grep","-inE","|".join(f"{a:08x}" for a in ROWS),ref,"--","docs"],
                           capture_output=True,text=True)
        assert hit.returncode in (0,1),(ref,hit.stderr)
        for line in hit.stdout.splitlines():
            assert line.startswith(f"{ref}:{EARLIER}:") and "(0x63cfd466,0x63cfd432)" in line,(ref,line)
    print(json.dumps({"image_sha256":SHA,"domain":"9R","denominator":58144,"checked_refs":refs,
                      "rows":{hex(va):[size,hex(site),hex(caller)] for va,(size,site,caller) in ROWS.items()}},
                     indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["f0f1bfa0"])
```

### unhooked.py

```python
"""Check final intersection results with an uninstrumented stock Thumb run."""
from hashlib import sha256
from pathlib import Path
from struct import pack
from itertools import product
import sys
import unicorn as u
from unicorn import arm_const as a
BASE=0x635c6000
FN=0x63cfd996
STACK,LEFT,RIGHT,OUT,END=(0x15000000+4096*i for i in range(5))
def signed(v):
    return (v+2**31)%2**32-2**31
def check(image):
    assert __debug__ and sha256(image).hexdigest()=="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
    d=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    page=FN&~4095
    d.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    d.mem_write(page,image[page-BASE:page-BASE+4096])
    for p in (STACK,LEFT,RIGHT,OUT): d.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    d.mem_map(END,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    bounds=(-2147483648,-100,-1,0,1,100,2147483647)
    shapes=[(l,b,r,t) for l,r in product(bounds,repeat=2) for b,t in [(0,5),(5,5),(6,2)]]
    count=0
    for i,r1 in enumerate(shapes):
        for r2 in (shapes[(i+31)%len(shapes)],(-2147483648,-5,2147483647,6),(-2,-2,4,3)):
            candidates=(max(r1[0],r2[0]),max(r1[1],r2[1]),min(r1[2],r2[2]),min(r1[3],r2[3]))
            empty=int(signed(candidates[2]-candidates[0])<=0 or signed(candidates[3]-candidates[1])<=0)
            d.mem_write(LEFT,pack("<4i",*r1));d.mem_write(RIGHT,pack("<4i",*r2));d.mem_write(OUT,bytes([0xa5])*24)
            d.reg_write(a.UC_ARM_REG_R0,OUT+4);d.reg_write(a.UC_ARM_REG_R1,LEFT);d.reg_write(a.UC_ARM_REG_R2,RIGHT)
            d.reg_write(a.UC_ARM_REG_SP,STACK+0x900);d.reg_write(a.UC_ARM_REG_LR,END|1)
            d.emu_start(FN|1,END,count=100)
            assert d.reg_read(a.UC_ARM_REG_PC)==END and d.reg_read(a.UC_ARM_REG_SP)==STACK+0x900
            assert d.reg_read(a.UC_ARM_REG_R0)==empty
            expected=bytes(16) if empty else pack("<4i",*candidates)
            assert d.mem_read(OUT,24)==bytes([0xa5])*4+expected+bytes([0xa5])*4
            count+=1
    return count
if __name__=='__main__':print(check(Path(sys.argv[1]).read_bytes()))
```

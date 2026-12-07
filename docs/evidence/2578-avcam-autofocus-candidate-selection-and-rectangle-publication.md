# E2578 — Autofocus candidate containment, nearest center and result publication

The original photographic caller at `0x63db0aea` copies a 308-byte request with the native memory-copy routine and clears two result flags. With its selection gate enabled, the original BL at `0x63db0b14` enters fixed row `0x63da575a` with the copied request and its separate result record. The replay ends at the original continuation `0x63db0b18` after the selector returns. [E7039](7039-avcam-linked-scale-engine-v6-batch-2.md) already grades this 388-byte S9R row DECOMPILED. [E1832](1832-avcam-frame-distance-ratios-and-rectangle-order.md) verified the nested two-rectangle distance comparison. This record grades the enclosing choice and the complete local output for zero through eleven complete 16-byte candidates in the copied photographic request.

The original reads a point and each candidate’s unsigned x, y, width and height. With the adjustment byte clear, the near edges are inclusive and the far edges are exclusive. Sums for the far edges widen to 32 bits. With the adjustment byte set, the routine builds an original pair-of-frames record and uses sixteenths of a pixel with inclusive bounds on both edges. Let `p` and `q` be the two byte scales, and let `half` divide a signed value by two toward zero. For candidate `(x,y,w,h)` the lower x and y bounds and scaled extents are as follows.

| Layout | Lower x | Lower y | Span x | Span y |
| --- | --- | --- | --- | --- |
| 0 | `16x − half((p−16)w)` | `16y` | `pw` | `qh` |
| 1 | `16x` | `16y − half((p−16)h)` | `qw` | `ph` |
| 2 | `16x + (16−q)w` | `16y − half((p−16)h)` | `qw` | `ph` |

For accepted candidates, the center of each axis is `low16(origin + floor(extent/2))`. The selector retains the smallest unsigned low word of the sum of the two squared differences to the point. Ties retain the earlier candidate. A directed case at point (60,000, 60,000) distinguishes full-width distance ordering from the native low word. One accepted candidate measures 25,000,000. The other has a full squared distance of 4,302,250,000 and a stored comparison value of 7,282,704. Both candidate orders select the latter.

An empty result returns zero and preserves the earlier output record beyond the caller’s initial resets. When a candidate wins, the owner sets two flags, copies its rectangle, its 32-bit field and two distinct bytes, then stores two unsigned coordinate pairs. The observer checks exact ordered stores, arguments to the geometric predicates, and which two candidate records were compared. Both profiles check the complete object and input pages, SP at the caller continuation, registers and stack canaries. Both stock extractions yield 854 returns per profile, 574 pairwise comparisons and 192 cases selecting a later candidate. Every one of the 122 ordinary native instruction starts and all 18 outgoing edges of the nine explicit conditional branches execute. Normal returns end at `0x63da58cc` exclusive. The trailing cleanup continuation and invalid layout diagnostics lie outside the valid request contract. The original source of the prepared request and later use by the photographic caller remain open. The sole transition is **DECOMPILED → SPEC_READY** for `0x63da575a`.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in af_candidates; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `af_candidates.py` | `e1a30ca773c1c09f2e530475bf7547795a0b0ffe804eab24fc87115cd494ad44` |

## af_candidates.py

```python
"""Original photographic candidate selection, from request copy to returned rectangle."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack, pack_into
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
CALLER, BL, STOP, OWNER, END = 0x63db0aea, 0x63db0b14, 0x63db0b18, 0x63da575a, 0x63da58cc
CONTAINS, NEARER = 0x63b0d4fc, 0x63da56ba
COPY = 0x63ab8098
OBJ, SOURCE, STACK = 0x21800000, 0x21803000, 0x21805000
SP = STACK+0xb00
REG = tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
CODE = ((CALLER,STOP),(OWNER,END),(CONTAINS,0x63b0d5d6),(NEARER,0x63da5738),
        (COPY,0x63ab82e0),(0x63da5654,0x63da5670),(0x63da567a,0x63da5690),
        (0x63763b78,0x63763b92),(0x63763b48,0x63763b56),(0x63763b98,0x63763bb6),
        (0x63763c50,0x63763c64),(0x63763c6c,0x63763c82),(0x63763c08,0x63763c16),
        (0x63cd1806,0x63cd181c),(0x63cd1d72,0x63cd1d86),(0x63d98254,0x63d9825e))


def half_toward_zero(value):
    return value//2 if value >= 0 else -((-value)//2)


def accepts(point, rect, adjusted, primary, secondary):
    px,py = point
    x,y,width,height,layout = rect
    if not adjusted:
        return x <= px < x+width and y <= py < y+height
    if layout==0:
        left = 16*x-half_toward_zero((primary-16)*width)
        top = 16*y
        w,h = width*primary,height*secondary
    else:
        left = 16*x if layout==1 else 16*x+(16-secondary)*width
        top = 16*y-half_toward_zero((primary-16)*height)
        w,h = width*secondary,height*primary
    return left <= 16*px <= left+w and top <= 16*py <= top+h


def distance(point, rect):
    x,y,width,height,_ = rect
    dx = ((x+width//2)&65535)-point[0]
    dy = ((y+height//2)&65535)-point[1]
    return (dx*dx + dy*dy) & 0xffffffff


def cases():
    standard = ((20,30,17,13,0),(12,20,20,30,1),(18,28,12,8,2),
                (18,28,12,8,0),(24,30,0,9,1),(65532,65530,24,21,2),
                (10,30,1,1,2),(21,30,0,0,0),(26,26,9,18,1),
                (0,0,65535,65535,2),(5,30,45,1,0))
    for mode in (0,1,255):
        for factors in ((0,0),(15,17),(16,16),(17,15),(31,33),(255,255)):
            for point in ((0,0),(11,19),(20,30),(21,30),(24,32),(37,43),
                          (36,42),(65532,65530),(65535,65535)):
                for count in (0,1,2,5,11):
                    yield point,standard[:count],mode,*factors
    # Tied distances, a later nearer region, right/bottom equality and one-pixel neighbors.
    for layout in range(3):
        rect = (30,32,15,17,layout)
        for point in ((29,32),(30,32),(44,48),(45,49),(46,50),(36,40),(37,40)):
            for mode in (0,1):
                yield point,(rect,rect,(point[0],point[1],1,1,layout)),mode,16,16
    # The second center wraps to (0,33500). Its squared distance wraps to 7,282,704.
    # The first candidate has an ordinary distance of 25,000,000.
    pair = ((50000,59999,10001,3,0),(60000,5000,11072,57000,1))
    for ordered in (pair,pair[::-1]):
        yield (60000,60000),ordered,0,16,16


class Replay:
    def __init__(self,image,traced):
        self.traced = traced
        self.vm = vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        code_pages = {p for lo,hi in CODE for p in range(lo&-4096,(hi+4095)&-4096,4096)}
        for p in sorted(code_pages|{0x645a2000,0x645a4000}):
            vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in code_pages else 0))
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(OBJ,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(SOURCE,4096,u.UC_PROT_READ)
        vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        self.pcs=set()
        self.edges=set()
        if traced:
            vm.hook_add(u.UC_HOOK_CODE,self.owner, begin=OWNER,end=END-1)
            for entry in (COPY,CONTAINS,NEARER,BL):
                vm.hook_add(u.UC_HOOK_CODE,self.call,begin=entry,end=entry)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)

    def owner(self,vm,pc,width,_):
        if self.previous is not None:
            self.edges.add((self.previous,pc))
        self.previous=pc
        self.pcs.add(pc)
        if pc==OWNER:
            assert (vm.reg_read(REG[0]),vm.reg_read(REG[1]),vm.reg_read(a.UC_ARM_REG_LR)) == (OBJ+16,OBJ+0x4a0,STOP|1)

    def call(self,vm,pc,width,_):
        values=tuple(vm.reg_read(reg) for reg in REG[:3])
        if pc==COPY:
            assert values==(OBJ+16,SOURCE+4,0x134)
        if pc==CONTAINS:
            ptr=values[0]
            self.contains.append(bytes(vm.mem_read(ptr+4,8))+bytes(vm.mem_read(ptr+0x10,11)))
        if pc==NEARER:
            self.comparisons.append(values[1:])

    def write(self,vm,kind,addr,size,value,_):
        if SP-472 <= addr < addr+size <= SP:
            return
        if OBJ+16 <= addr < addr+size <= OBJ+16+0x134:
            assert COPY <= vm.reg_read(a.UC_ARM_REG_PC) < 0x63ab82e0
            self.copies.append((addr-OBJ-16,size))
            return
        if vm.reg_read(a.UC_ARM_REG_PC)<OWNER or vm.reg_read(a.UC_ARM_REG_PC)>=END:
            assert addr in (OBJ+0x4a0,OBJ+0x4c4) or (OBJ+0x4a4<=addr<OBJ+0x4b4)
        self.writes.append((addr-OBJ,size,value&((1<<(8*size))-1)))

    def case(self,point,records,mode,primary,secondary):
        vm=self.vm
        src=bytearray([0x41])*4096
        dst=bytearray([0xac])*4096
        st=bytearray([0x53])*4096
        start=4
        pack_into('<HH',src,start+0x6c,*point)
        src[start+0x71:start+0x77]=bytes((0xde,0xba,1,mode,primary,secondary))
        src[start+0x78]=len(records)
        expected_contains=[]
        expected_compare=[]
        selected=None
        accepted=[]
        for i,rec in enumerate(records):
            x,y,width,height,layout=rec
            pack_into('<4HIBB',src,start+0x7c+16*i,x,y,width,height,0x73400000+i,layout,0xa0+i)
            if mode:
                expected_contains.append(pack('<4H',*point,0,0)+pack('<4H3B',x,y,width,height,layout,primary,secondary))
            if accepts(point,rec,mode,primary,secondary):
                accepted.append(i)
                if selected is not None:
                    expected_compare.append((OBJ+16+0x7c+16*selected,OBJ+16+0x7c+16*i))
                if selected is None or distance(point,rec)<distance(point,records[selected]):
                    selected=i
        expected=dst.copy()
        expected[16:16+0x134]=src[4:4+0x134]
        writes=[(0x4a0,1,0),(0x4c4,1,0)]
        if selected is not None:
            x,y,width,height,layout=records[selected]
            writes.extend(((0x4a0,1,1),(0x4a1,1,1),(0x4b4,2,x),(0x4b6,2,y),
                           (0x4b8,2,width),(0x4ba,2,height),(0x4bc,4,0x73400000+selected),
                           (0x4c0,1,0xa0+selected),(0x4c1,1,layout),
                           (0x4a8,2,0xde),(0x4aa,2,0xba),(0x4b0,2,point[0]),(0x4b2,2,point[1])))
        for off,width,value in writes:
            expected[off:off+width]=value.to_bytes(width,'little')
        for where,buf in ((SOURCE,src),(OBJ,dst),(STACK,st)):
            vm.mem_write(where,bytes(buf))
        for i,r in enumerate(REG):
            vm.reg_write(r,0x13430000+i)
        vm.reg_write(REG[0],OBJ)
        vm.reg_write(REG[1],SOURCE)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,0x62000001)
        self.previous,self.writes,self.contains,self.comparisons,self.copies=None,[],[],[],[]
        vm.emu_start(CALLER|1,STOP,count=18000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==STOP and vm.reg_read(a.UC_ARM_REG_SP)==SP-24
        assert vm.reg_read(REG[0])==int(selected is not None)
        assert vm.reg_read(REG[4])==OBJ and vm.reg_read(REG[5])==OBJ+16
        assert all(vm.reg_read(REG[i])==0x13430000+i for i in range(6,12))
        assert vm.mem_read(OBJ,4096)==expected and vm.mem_read(SOURCE,4096)==src
        assert vm.mem_read(SP,STACK+4096-SP)==st[SP-STACK:]
        assert vm.mem_read(STACK,SP-472-STACK)==st[:SP-472-STACK]
        if self.traced:
            assert self.writes==writes and self.contains==expected_contains
            assert self.comparisons==expected_compare
            copied = [offset+i for offset,size in self.copies for i in range(size)]
            assert copied==list(range(0x134))
        return accepted,selected,sha256(expected).hexdigest()


def main():
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    index=Path(sys.argv[2]).resolve()
    identity=verify_index(index)
    with sqlite3.connect(index.as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select va,size from function where va in (?,?)',(OWNER,OWNER+1)).fetchall()==[(OWNER,388)]
        assert db.execute('select site_va,caller_va from call_edge where callee_va=?',(OWNER,)).fetchall()==[(BL,CALLER)]
    ops=list(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(image[OWNER-BASE:END-BASE],OWNER))
    pcs={op.address for op in ops}
    branches={op.address:{op.address+op.size,int(op.op_str.split('#')[-1],0)} for op in ops
              if op.mnemonic in ('beq','bne','cbz','cbnz','bhi','blt','bge')}
    receipts=[]
    for traced in (True,False):
        vm=Replay(image,traced)
        counts=Counter()
        digest=sha256()
        for fixture in cases():
            accepted,selected,expected=vm.case(*fixture)
            counts['returns']+=1
            counts['selected' if selected is not None else 'empty']+=1
            counts['comparison_calls']+=max(0,len(accepted)-1)
            counts['later_selected']+=bool(accepted and selected!=accepted[0])
            digest.update(bytes.fromhex(expected))
        if traced:
            assert vm.pcs==pcs,sorted(pcs-vm.pcs)
            assert all({(pc,t) for t in dests}<=vm.edges for pc,dests in branches.items())
        receipts.append({'counts':counts,'sha256':digest.hexdigest()})
    assert receipts[0]==receipts[1]
    print(json.dumps(dict(image=IMAGE_SHA256,index=identity,owner=hex(OWNER),ordinary_starts=len(pcs),
                          conditional_edges=sum(map(len,branches.values())),profiles=receipts),indent=2,sort_keys=True))


if __name__=='__main__':
    main()
```

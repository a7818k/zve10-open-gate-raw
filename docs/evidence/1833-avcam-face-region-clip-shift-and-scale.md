# E1833 — Face-region clipping, shifting and Q16 scaling

The source is the ILCE-6400 v2.00 packaged ORIL `av-cam.bin`,
16,674,456 bytes at `0x635c6000` with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The original caller at `0x63766538` resolves to the FACE image
geometry family through its original VGA offset diagnostic. The
diagnostic is static attribution only. The numerical tests execute
three original local helpers to completion. Each exact prologue is
in 9R in the pinned 58,144-row index.

| Entry | Indexed size | Original BLs | Scoped maturity |
| --- | ---: | --- | --- |
| `0x63cd1f9a` | 130 | `0x637666ea`, `0x63cd24ba` | SPEC_READY for overlapping center/radius regions |
| `0x63cd2050` | 52 | `0x637666a0`, `0x63cd21a0` | SPEC_READY for local field shifts |
| `0x63cd2084` | 48 | `0x63cd2166` | SPEC_READY for bounded Q16 updates |

The FACE caller also reaches the enclosing arithmetic caller
`0x63cd20b4` at `0x63766680` and `0x637666ba`. The membership
script verifies the seven original edges and index attribution.
Neither enclosing caller receives credit. None of the three
exact entries overlaps main `69ab31f` or the reviewed #236/#237
evidence.

## Center/radius crop

The record at `r0` contains four 32-bit origin and extent fields
at `+0x28,+0x2c,+0x30,+0x34`. The record at `r1` supplies
signed center halfwords at `+0/+2` and an unsigned radius byte at
`+4`. For each axis in the admitted domain, the helper computes

```
lo = max(old_origin, center - radius)
hi = min(old_origin + old_extent, center + radius)
extent = hi - lo
result = (lo, extent) if extent >= 26 else (max(0, hi - 26), 26)
```

The domain uses nonnegative origins, positive extents, positive
overlap and signed 32-bit representable intermediates. The
helper first writes the initially intersected origins and extents,
then applies the width and height minimums independently. When
the candidate origin for the minimum is negative, the original
writes that candidate and then overwrites it with zero. A region
with origin zero skips the intermediate origin write. The minimum
extension can move the final origin outside the original input
region.

The 82 fixtures include edge intersections, minimum extension on
one or both axes, the boundary at 25/26, and the intermediate
negative-origin write followed by clamping. Sixteen cases use
overlapping regions centered at `(-7,28)`, `(34,-5)` or `(-3,-4)`.
Interpreting their negative halfwords as unsigned would move a
center beyond the fixture region and change the initial intersection.
The replay verifies all 492 ordered object writes. Disjoint geometry
and wrapped signed comparisons remain outside the contract.

## Shifted region fields

The second function takes a destination at `r0`, input record at
`r1`, nonnegative scalar at `r2`, and shift in `r3` (every value
from `0` through `7` is tested). Reads are six u16s. For source
offsets `+4,+6,+8,+0xa,+0xc,+0xe`, shifted values go to destination
words `+8,+0xc,+0x10,+0x14,+0x18,+0x1c` respectively. Shifted
source fields `+4/+6` are also saved in destination words
`+0x20/+0x24`. Native arithmetic right shift acts as ordinary
division by a power of two on the admitted nonnegative inputs.
The byte at `+0x4c` receives the low eight bits of shifted r2.
Word `+0x38` receives the original shift. The 72 runs verify all
720 ordered writes, including low-byte truncation.

## Q16 region and scale update

The third function receives a multiplier-word pointer in `r0`,
output record in `r1`, mutable scale-word pointer in `r2`, and
first dimension in `r3`. The second dimension is the word at
incoming `sp+0`. It reads the original scale once. For each of
the two dimensions and the multiplier, it computes
`q(v) = floor((scale*v + 32768)/65536)`. The native computation
has a low-32-bit product, addition and logical right shift.
The stated formula requires nonnegative inputs and each product
plus 32768 to fit u32. This is round-to-nearest with upward half
ties. It writes dimension results to record `+0x20/+0x24`.
When the rounded second result is at most 25, it overwrites
that slot with the result plus one. Finally it stores the
rounded multiplier result at `[r2]`. All 180 tests verify
648 ordered writes, including 108 second-dimension increments.

Each bounded local ABI assumes aligned disjoint buffers and a
private stack. All three functions restore SP, reach the original
return sentinel and leave `r0` equal to its incoming pointer.
The replay does not establish later face detection, crop delivery,
or physical output. No function call is replaced and no reporter,
device, or other service executes.

## Reproduction

Run with Python 3.15.2, Unicorn 2.1.4 and, for ownership,
Capstone 5.0.7. The behavioral script requires only the supplied
image and Unicorn.

```sh
python verify.py /path/to/av-cam.bin > receipt.json
python verify.py /path/to/av-cam.bin > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py /path/to/av-cam.bin /path/to/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

The 334 cases check exact original reads, ordered writes,
neighboring bytes, final register and return boundary. Both
receipts have SHA-256
`29e3fc997a64743387cc72b3cb25e158d1eeb1f3f38d91c721c8fb6ea295fd4c`.

### verify.py

```python
"""Replay three original FACE-region geometry helpers."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
from sys import argv

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, OBJECT, SOURCE, FACTOR, RETURN = (0x10000000+i*4096 for i in range(5))
SP = STACK+0x800
CLIP, SHIFT, SCALE = 0x63cd1f9a, 0x63cd2050, 0x63cd2084
R = [getattr(a,f"UC_ARM_REG_R{i}") for i in range(13)]


def native(image, start, end, seeds, fields, reads, writes, stack_words):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {start & ~4095, (end-1) & ~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page in (STACK,OBJECT,FACTOR):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(SOURCE,4096,u.UC_PROT_READ)
    initial = bytearray(b"\xa5"*0x60)
    vm.mem_write(OBJECT,bytes(initial))
    for addr,data in fields:
        vm.mem_write(addr,data)
        if OBJECT <= addr < OBJECT+len(initial):
            initial[addr-OBJECT:addr-OBJECT+len(data)] = data
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,RETURN|1)
    for reg,value in seeds.items():
        vm.reg_write(R[reg],value)
    stack = [(SP-4*stack_words+4*i,4) for i in range(stack_words)]
    pcs, actual_reads, actual_writes, stack_reads, stack_writes = [],[],[],[],[]

    def code(cpu,pc,width,_):
        pcs.append(pc)
        if pc == RETURN:
            cpu.emu_stop()
        else:
            assert start <= pc and pc+width <= end,hex(pc)

    def load(cpu,kind,addr,width,value,_):
        if (addr,width) in stack:
            stack_reads.append((addr,width))
        else:
            assert (addr,width) in reads,(hex(addr),width)
            actual_reads.append((addr,width))

    def store(cpu,kind,addr,width,value,_):
        if (addr,width) in stack:
            stack_writes.append((addr,width))
        else:
            actual_writes.append((addr,width,value&((1<<(8*width))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ,load)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    vm.emu_start(start|1,0,count=128)
    assert pcs[-1] == RETURN and vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert stack_reads == stack_writes == stack
    assert actual_reads == reads and actual_writes == writes
    for addr,width,value in writes:
        if OBJECT <= addr < OBJECT+len(initial):
            initial[addr-OBJECT:addr-OBJECT+width] = value.to_bytes(width,"little")
    assert bytes(vm.mem_read(OBJECT,len(initial))) == initial
    ret = vm.reg_read(R[0])
    assert ret == seeds[0]
    return dict(ret=ret, stop=RETURN, reads=actual_reads,writes=actual_writes)


def clip_cases(image):
    cases = []
    for region,point,radius in product(((0,0,640,480),(17,29,200,141)),
            ((12,12),(17,30),(23,43),(29,41),(36,42),(151,137),(206,163),(-7,28),(34,-5),(-3,-4)), (11,12,13,14,29)):
        x,y,w,h = region
        cx,cy = point
        left,top = max(x,cx-radius),max(y,cy-radius)
        right,bottom = min(x+w,cx+radius),min(y+h,cy+radius)
        if right <= left or bottom <= top:
            continue
        spanx,spany = right-left,bottom-top
        writes = [(OBJECT+0x2c,4,top),(OBJECT+0x28,4,left),
                  (OBJECT+0x30,4,spanx),(OBJECT+0x34,4,spany)]
        reads = [(SOURCE,2),(SOURCE+4,1),(SOURCE+2,2),(OBJECT+0x30,4),
                 (OBJECT+0x28,4),(OBJECT+0x2c,4),(OBJECT+0x34,4),(OBJECT+0x34,4)]
        final = []
        for off,low,length in ((0x28,left,spanx),(0x2c,top,spany)):
            if length <= 25:
                if off == 0x2c:
                    reads.append((OBJECT+off,4))
                if low:
                    new_low = low+length-26
                    writes.append((OBJECT+off,4,new_low&0xffffffff))
                    if new_low < 0:
                        writes.append((OBJECT+off,4,0))
                writes.append((OBJECT+off+8,4,26))
                final.extend([max(0,low+length-26),26])
            else:
                final.extend([low,length])
        obs = native(image,CLIP,0x63cd201c,{0:OBJECT,1:SOURCE},
            ((OBJECT+0x28,pack("<4I",*region)),(SOURCE,pack("<hhB",*point,radius))),
            reads,writes,5)
        cases.append(dict(region=region,center=point,radius=radius,axis_pairs=final,**obs))
    return cases


def shift_cases(image):
    cases = []
    read_offsets = (8,4,6,10,12,14)
    for values,shift,route in product(((1920,1080,301,219,377,181),(4031,3023,1023,511,7,15),
            (83,127,64,31,201,143)),range(8),(0,37,513)):
        scaled = {offset:value>>shift for offset,value in zip(range(4,16,2),values)}
        writes = [(OBJECT+dest,4,scaled[source]) for dest,source in
                  ((0x10,8),(8,4),(0xc,6),(0x14,10),(0x20,4),(0x24,6),(0x18,12),(0x1c,14))]
        writes += [(OBJECT+0x4c,1,(route>>shift)&255),(OBJECT+0x38,4,shift)]
        obs = native(image,SHIFT,0x63cd2084,{0:OBJECT,1:SOURCE,2:route,3:shift},
            ((SOURCE+4,pack("<6H",*values)),),[(SOURCE+off,2) for off in read_offsets],writes,4)
        cases.append(dict(fields=values,shift=shift,side_value=route,**obs))
    return cases


def scale_cases(image):
    cases = []
    for initial,x,y,multiplier in product((16384,32768,49152,65536),
            (17,64,193),(25,26,49,50,51),(8192,24576,49152)):
        def q16(n):
            wide = initial*n+32768
            assert 0 <= wide <= 0xffffffff
            return wide//65536
        writes = [(OBJECT+0x20,4,q16(x)),(OBJECT+0x24,4,q16(y))]
        if q16(y) <= 25:
            writes.append((OBJECT+0x24,4,q16(y)+1))
        writes.append((FACTOR,4,q16(multiplier)))
        obs = native(image,SCALE,0x63cd20b4,{0:SOURCE,1:OBJECT,2:FACTOR,3:x},
            ((SP,pack("<I",y)),(SOURCE,pack("<I",multiplier)),(FACTOR,pack("<I",initial))),
            [(FACTOR,4),(SP,4),(SOURCE,4)],writes,2)
        cases.append(dict(initial=initial,x=x,y=y,multiplier=multiplier,**obs))
    return cases


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image = Path(argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    print(json.dumps(dict(image_sha256=SHA,clip=clip_cases(image),shift=shift_cases(image),
                          scale=scale_cases(image)),separators=(",",":")))
```

### membership.py

```python
"""Check exact Phase 0 function rows and original FACE call edges."""
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
from sys import argv

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS = {0x63cd1f9a:130,0x63cd2050:52,0x63cd2084:48}
CALLS = {0x637666ea:0x63cd1f9a,0x63cd24ba:0x63cd1f9a,
         0x637666a0:0x63cd2050,0x63cd21a0:0x63cd2050,
         0x63cd2166:0x63cd2084,0x63766680:0x63cd20b4,0x637666ba:0x63cd20b4}

image = Path(argv[1]).read_bytes()
assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
with sqlite3.connect(Path(argv[2]).resolve().as_uri()+"?mode=ro",uri=True) as db:
    index = avcam_shards._signals(db)
    assert index["meta"]["image_sha256"] == SHA and len(index["functions"]) == 58144
    assigned = avcam_shards._propagate(avcam_shards._own_domains(index),index)
    for address,size in ROWS.items():
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(address,)).fetchone() == (size,"code","prologue")
        assert assigned.get(address,"9R") == "9R"
    decoder = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,target in CALLS.items():
        insn, = decoder.disasm(image[site-BASE:site-BASE+4],site)
        assert (insn.mnemonic,int(insn.op_str[1:],16)) == ("bl",target)
        assert db.execute("SELECT callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchone() == (target,"bl")
    assert db.execute("SELECT 1 FROM string_ref WHERE function_va=0x63766538 AND string_va=0x63eec84e").fetchone()
for path in argv[3:]:
    ledger = Path(path).read_text().lower()
    assert all(hex(address) not in ledger for address in ROWS),path
print(json.dumps(dict(function_denominator=58144,domain="9R",
                      rows={hex(k):v for k,v in ROWS.items()},calls={hex(k):hex(v) for k,v in CALLS.items()}),indent=2))
```

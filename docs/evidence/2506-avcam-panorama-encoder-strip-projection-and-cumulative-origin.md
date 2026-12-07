# E2506 — Panorama encoder strip projection and cumulative origin

The panorama encoder divides a positive image height into strips of at most 240 rows and writes a 32-byte geometry descriptor for each strip. The sole indexed call into the projection routine is at `0x636c2832` inside the encoder that references `ModulePanoramaCcnrEncode.cpp`. The caller's count bound admits heights 1 through 20,640 and up to 86 records on its ordinary positive path.

The sequence replay starts at `0x636c27ca`, immediately after successful acquisition. It supplies valid image and output records, the success result and its saved frame. The cumulative source origin starts at zero. The stock instructions calculate the strip count, initialize the published halfword count, call the original projection at `0x636c2524` once per strip, and return with the final origin equal to the image height. The before-acquisition path, actual camera calibration and independently supplied nonzero initial origins remain outside this result.

## Descriptor calculation

Let H be the height, E the unsigned Q12 extent, P the unsigned pitch word and F = floor(E/4096). For strip i the source origin is S = 240i and the length is L = min(240, H−S). The two original unsigned division calls project these values to `A = floor(E*S/H)` and `B = floor(E*L/H)`. Quarter-pixel and subpixel boundaries are preserved in those Q12 values. To obtain the whole-pixel interval, the routine floors the start, rounds the end upward, adds margins of up to four pixels and aligns the width to four. More precisely, the independent model uses:

```text
lo    = max(0, 4*floor(floor(A/4096)/4) - 4)
right = min(F, 4*ceil((ceil((A+B)/4096) + 4)/4))
width = 4*ceil((right - lo)/4)
left  = right - width
```

For mode 6 with direction 2 or 3, the offset is `4096*right − A − B`. For all other tested mode/direction pairs it is `A − 4096*left`. The published coordinate is the low word of the following expression. Each signed division truncates toward zero.

```text
trunc((E - H*P)/2) + trunc((E - 4096*H)/(2*H)) + offset
```

The eight output words are strip index, signed left coordinate, width, computed coordinate, source strip length, zero, zero and source origin. At a 641-pixel right edge an interval covering the frame can start at −3 and have width 644. This preserves the right edge and aligned width. For height 481, extent 641 + 4095/4096 pixels, pitch 4,097 and forward orientation, the three output intervals are (0, 328), (313, 328) and (633, 8), in (left, width) order. Their source lengths are 240, 240 and 1.

## Native execution and boundaries

The initial corpus gives 1,088 fixtures in each of four profiles per extract: direct entry and original BL window, each with and without observation. The sequence corpus adds 250 whole-loop returns and 3,570 descriptors per extract, plus the same 250 returns and 3,570 descriptors in a hook-free VM. It includes both sides of 240-row boundaries, 20,640 rows, signed clipping at the right edge, fractional Q12 extents, high-word arithmetic, maximum unsigned extent and pitch, and both reverse-direction codes. All data bytes are checked through return, including the encoder state, table guards, each of the eight words and the final published count. The observer separately checks field access widths, computed order and values of the stores, each original call's arguments and link, and the cumulative origin at each strip. Earlier direct fixtures exposed two missing arithmetic dependency ranges and host-model errors in orientation and signed rounding. The final direct and whole-loop controls reproduce the corrected numerical oracle.

The callable child body is `[0x636c2524, 0x636c2782)`, 606 bytes. The fixed 632-byte row also includes trailing padding and literals. The sequence runs observe **191 of 222** decoded starts. The ordinary input contract accounts for the remaining starts and the single-successor branch edges:

- The last strip has `1 ≤ H−240(N−1) ≤ 240` for `N = ceil(H/240)`. Its Q12 length cannot be zero. The 26 instructions in the zero-length diagnostic branch are excluded.
- Since `S+L ≤ H`, `floor(E*S/H) + floor(E*L/H) ≤ E`. The sum fits in a word. The conditional shortening instruction at `0x636c2608` cannot execute.
- H is positive and `H*4096` fits in a signed word. The four negative-scale adjustment instructions at `0x636c26de..0x636c26e8` are excluded.
- At `0x636c269a` an upward-rounded width has already exceeded `F−lo`. If that available width had been divisible by four, rounding a width at most `F−lo` up to a multiple of four would still fit. The equality edge therefore cannot be taken. All other reachable two-way branches in the child have both observed successors.

The E7020 ledger carries the exact DECOMPILED row at `0x636c2524` in both upstream `2ed05404` and topic `e4c35db9`; the E7034 ledger cites it as a callee of its parent. The odd Thumb address names the same routine. This record promotes the one S9R strip routine to **SPEC_READY** for the caller's positive geometry and zero-initial-origin contract. The two wide dividers supply supporting arithmetic. [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md), [E2500](2500-avcam-weighted-white-balance-quotient-and-remainder.md), [E2503](2503-avcam-signed-quotient-and-remainder-for-color-dot-products.md)

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in strip_projection strip_sequence; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `strip_projection.py` | `7fb731e75720830bd7449c75788ff5e2b415b25e1a8f553db2a8c0faef62babe` |
| `strip_sequence.py` | `5f91a068c393b689f38daf93862a941b79caa5af904b4ca2e7abf6978335945c` |

## strip_projection.py

```python
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack
import json
import sys
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY = 0x636c2524
STOP = 0x13000000
DATA = 0x12000000
SP = 0x11000800
SLOT = 0x636c2538 + 0xedfcac + 0xa73c
RANGES = ((0x636c282a, 0x636c2836), (ENTRY, 0x636c2782), (0x63ac40c8, 0x63ac4858), (0x635d9b28, 0x635d9da0))
REG = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]


def words(*values):
    return pack('<' + 'I'*len(values), *(x & 0xffffffff for x in values))


def trunc(numerator, divisor):
    return (abs(numerator) // divisor) * (-1 if numerator < 0 else 1)


def expected(pixels, height, index, source, pitch, reverse):
    strip = min(240, height - 240*index)
    length = pixels * strip // height
    start = pixels * source // height
    start_pixel = start // 4096
    end_pixel = min(pixels, start + length)
    lo = max(0, (start_pixel // 4)*4 - 4)
    hi = min(pixels // 4096, (end_pixel + 4095)//4096 + 4)
    hi = min(pixels // 4096, (hi+3)//4*4)
    width = (hi-lo+3)//4*4
    lo = hi-width if hi-lo != width else lo
    offset = (hi*4096 - start - length) if reverse else (start-lo*4096)
    coordinate = trunc(pixels-height*pitch, 2) + trunc(pixels-height*4096, 2*height) + offset
    return words(index, lo, width, coordinate, strip, 0, 0, source), source+strip


def run(image, hook, caller=False):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {ENTRY & ~4095, 0x63ac4000, 0x635d9000}:
        vm.mem_map(page, 4096, 5)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page,length,perm in ((SP & ~4095,4096,3), (DATA,8192,3), (SLOT & ~4095,4096,1)):
        vm.mem_map(page,length,perm)
    vm.mem_write(SLOT,words(DATA+0x1000))
    pcs=set()
    writes=[]
    if hook:
        def code(vm, pc, width, _):
            assert any(a <= pc and pc+width <= b for a,b in RANGES), hex(pc)
            pcs.add(pc)
        def write(vm, _, address, width, value, __):
            assert SP-256 <= address and address+width <= SP or address in approved, hex(address)
            if address in approved:
                assert width == 4
                writes.append(address)
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    digest=sha256()
    cases=0
    for height, full, fraction, reverse, pitch in product((239,240,241,479,480,481,719,720), (640,641,719,1000), (0,1,2048,4095), (False,True), (2048,4096)):
        pixels=full*4096+fraction
        count=(height+239)//240
        for index in range(count):
            source=index*240
            record=DATA+0x1000+index*32
            approved={DATA+0x684} | {record+x for x in range(0,32,4)}
            writes.clear()
            vm.mem_write(DATA,b'\xa5'*8192)
            vm.mem_write(DATA+0x380,words(pitch))
            vm.mem_write(DATA+0x684,words(source))
            vm.mem_write(DATA+0x710,words(DATA+0x800))
            vm.mem_write(DATA+0x7dc,bytes((6,2) if reverse else (0,0)))
            vm.mem_write(DATA+0x800,words(DATA+0x900))
            vm.mem_write(DATA+0x908,words(pixels))
            vm.mem_write(DATA+0x910,words(height))
            for reg,value in zip(REG,(DATA, DATA+0x700,index,count,*range(4,13))):
                vm.reg_write(reg,value)
            if caller:
                for register, value in ((5,index), (6,DATA), (7,DATA+0x700), (8,count)):
                    vm.reg_write(REG[register],value)
            saved = [vm.reg_read(reg) for reg in REG[4:12]]
            target, stop = (0x636c282a, 0x636c2836) if caller else (ENTRY, STOP)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
            try:
                vm.emu_start(target|1, stop, count=4000)
            except u.UcError as error:
                raise RuntimeError(hex(vm.reg_read(arm.UC_ARM_REG_PC)), height,full,fraction,reverse,pitch,index) from error
            assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
            assert vm.reg_read(REG[0])==0
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert [vm.reg_read(reg) for reg in REG[4:12]]==saved
            want,next_source=expected(pixels,height,index,source,pitch,reverse)
            table=bytearray(b'\xa5'*4096)
            i=record-DATA-4096
            table[i:i+32]=want
            got=bytes(vm.mem_read(DATA+4096,4096))
            assert got==table, (height,full,fraction,reverse,pitch,index,want.hex(),got[i:i+32].hex())
            assert vm.mem_read(DATA+0x684,4)==words(next_source)
            if hook:
                assert writes==[record+x for x in (0,16,28,4,8,12,20,24)]+[DATA+0x684]
            digest.update(want+words(next_source))
            cases+=1
    return dict(cases=cases, result_sha256=digest.hexdigest(), observed_pcs=len(pcs))


if __name__ == '__main__':
    if not __debug__ or u.__version__ != '2.1.4':
        raise RuntimeError('Use Python assertions and Unicorn 2.1.4')
    image=Path(sys.argv[1]).read_bytes()
    assert sha256(image).hexdigest()==IMAGE_SHA256
    result=dict(sha256=IMAGE_SHA256, unicorn=u.__version__, index=verify_index(sys.argv[2]))
    result['observed']=run(image,True)
    result['hook_free']=run(image,False)
    assert result['observed']['result_sha256']==result['hook_free']['result_sha256']
    result['caller_observed']=run(image,True,True)
    result['caller_hook_free']=run(image,False,True)
    assert len({result[k]['result_sha256'] for k in ('observed','hook_free','caller_observed','caller_hook_free')})==1
    print(json.dumps(result,indent=2))
```

## strip_sequence.py

```python
"""Reproduce strip descriptors and their cumulative origins in the original panorama loop."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
from struct import pack_into, unpack
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index
from strip_projection import BASE, DATA, ENTRY, REG, SLOT, SP, STOP, expected, words

LOOP, CHILD_END = 0x636c27ca, 0x636c2782
COUNT_BL, STRIP_BL = 0x636c27d4, 0x636c2832
PARENT_END = 0x636c2874
EXTENTS = ((ENTRY, CHILD_END), (LOOP, PARENT_END), (0x63ac40c8, 0x63ac4834),
           (0x635d9b28, 0x635d9da0))
PITCH, COUNT, SOURCE = 0x380, 0x314, 0x684
TABLE = DATA + 4096
STACK_PAGE = SP & ~4095
SAVED = tuple(0x64000400 + i for i in range(8))

def fixtures():
    heights = (1, 2, 239, 240, 241, 479, 480, 481, 719, 720, 721, 960, 1080,
               2160, 4000, 20400, 20401, 20639, 20640)
    for i, height in enumerate(heights):
        for j, width in enumerate((1, 3, 4, 7, 641, 1920, 6000)):
            fraction = (0, 1, 2048, 4095)[(i+j)%4]
            pitch = (1, 2048, 4095, 4096, 4097, 8192, 16383)[(2*i+j)%7]
            orientation = ((0, 0), (6, 1), (6, 2), (6, 3), (6, 4), (5, 2), (7, 3))[(i+j)%7]
            yield height, width*4096 + fraction, pitch, *orientation
    rng = Random(2506)
    for _ in range(96):
        height = rng.randrange(1, 3001)
        extent = (rng.randrange(1, 12_001) << 12) | rng.randrange(4096)
        yield height, extent, rng.randrange(1, 16385), rng.choice((5, 6, 7)), rng.randrange(1, 5)
    # Highest representable Q12 extents exercise high-word unsigned products.
    for height in (1, 241, 479, 721, 20640):
        yield height, 0xffffffff, 16384, 6, 3

    for pitch in (0, 0x7fffffff, 0x80000000, 0xffffffff):
        for mode, direction in ((6, 0), (6, 255), (6, 3), (255, 2)):
            yield 481, 641*4096 + 2048, pitch, mode, direction

class LoopReplay:
    def __init__(self, image, observed):
        self.vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        self.observed = observed
        pages = {p for start, end in EXTENTS
                 for p in range(start & ~4095, (end+4095)&~4095, 4096)}
        for p in pages:
            self.vm.mem_map(p, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
            self.vm.mem_write(p, image[p-BASE:p-BASE+4096])
        self.vm.mem_map(SLOT & ~4095, 4096, u.UC_PROT_READ)
        self.vm.mem_write(SLOT, words(TABLE))
        self.vm.mem_map(DATA, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        self.vm.mem_map(STACK_PAGE, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        self.visited = set()
        self.edges = defaultdict(set)
        self.taken = Counter()
        if observed:
            self.vm.hook_add(u.UC_HOOK_CODE, self.observe_code)
            self.vm.hook_add(u.UC_HOOK_MEM_WRITE, self.observe_write)
            self.vm.hook_add(u.UC_HOOK_MEM_READ, self.observe_read)

    def observe_code(self, vm, pc, width, _):
        assert any(lo <= pc and pc+width <= hi for lo,hi in EXTENTS), hex(pc)
        if self.previous is not None and ENTRY <= self.previous < CHILD_END:
            self.edges[self.previous].add(pc)
        self.previous = pc
        if ENTRY <= pc < CHILD_END:
            self.visited.add(pc)
        if pc == COUNT_BL:
            assert [vm.reg_read(r) for r in REG[:2]] == [self.height+239, 240]
            self.taken['count'] += 1
        if pc == ENTRY:
            i = len(self.indices)
            assert vm.reg_read(arm.UC_ARM_REG_LR) == (STRIP_BL+4)|1
            assert tuple(vm.reg_read(r) for r in REG[:4]) == (DATA, DATA+0x700, i, self.count)
            assert unpack('<I', vm.mem_read(DATA+SOURCE, 4))[0] == 240*i
            self.indices.append(i)

    def observe_read(self, vm, _, addr, width, value, __):
        if SP-512 <= addr and addr+width <= SP:
            return
        if ENTRY <= vm.reg_read(arm.UC_ARM_REG_PC) < CHILD_END and 0x636c2784 <= addr < LOOP:
            assert width == 4 and addr in (0x636c2784, 0x636c2798)
            return
        fields = {DATA+PITCH:4, DATA+SOURCE:4, DATA+COUNT:2, DATA+0x710:4,
                  DATA+0x800:4, DATA+0x908:4, DATA+0x910:4,
                  DATA+0x7dc:1, DATA+0x7dd:1, SLOT:4}
        assert fields.get(addr) == width, (hex(vm.reg_read(arm.UC_ARM_REG_PC)), hex(addr), width)

    def observe_write(self, vm, _, addr, width, value, __):
        if SP-512 <= addr and addr+width <= SP:
            return
        assert DATA <= addr and addr+width <= DATA+8192
        self.writes.append((addr, width, value & ((1 << (8*width))-1)))

    def run(self, case):
        height, extent, pitch, mode, direction = case
        count = (height+239)//240
        self.height, self.count = height, count
        vm = self.vm
        data = bytearray(b'\xa5' * 8192)
        for pos, value in ((PITCH, pitch), (SOURCE, 0), (0x710, DATA+0x800),
                           (0x800, DATA+0x900), (0x908, extent), (0x910, height)):
            pack_into('<I', data, pos, value)
        data[0x7dc:0x7de] = bytes([mode, direction])
        vm.mem_write(DATA, bytes(data))
        vm.mem_write(STACK_PAGE, b'\xcd'*4096)
        # Model the saved frame of the successful caller immediately after acquisition.
        frame = SP-40
        vm.mem_write(frame+16, words(*SAVED[:5], STOP|1))
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x30)
        for i, reg in enumerate(REG):
            vm.reg_write(reg, SAVED[i-4] if 4 <= i < 12 else 0x51000000+i)
        vm.reg_write(REG[4], 0)
        vm.reg_write(REG[6], DATA)
        vm.reg_write(REG[7], DATA+0x700)
        vm.reg_write(arm.UC_ARM_REG_SP, frame)
        vm.reg_write(arm.UC_ARM_REG_LR, STOP|1)
        self.indices, self.writes, self.previous = [], [], None
        vm.emu_start(LOOP|1, STOP, count=200000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(REG[0])==0 and tuple(vm.reg_read(r) for r in REG[4:12])==SAVED
        assert vm.mem_read(STACK_PAGE, SP-512-STACK_PAGE)==b'\xcd'*(SP-512-STACK_PAGE)
        assert vm.mem_read(SP, 2048)==b'\xcd'*2048
        reverse = mode==6 and direction in (2,3)
        stores = [(DATA+COUNT, 2, 0)]
        for i in range(count):
            record, origin = expected(extent, height, i, 240*i, pitch, reverse)
            pos = 4096+32*i
            data[pos:pos+32] = record
            fields = unpack('<8I', record)
            for k in (0, 4, 7, 1, 2, 3, 5, 6):
                stores.append((DATA+pos+4*k, 4, fields[k]))
            stores.extend([(DATA+SOURCE,4,origin),(DATA+COUNT,2,i+1)])
        pack_into('<H', data, COUNT, count)
        pack_into('<I', data, SOURCE, height)
        assert vm.mem_read(DATA, 8192)==data, case
        if self.observed:
            assert self.indices == list(range(count))
            assert self.writes == stores, case
        return count, bytes(data[4096:4096+32*count])

def main(stock, index):
    image = Path(stock).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical_digest = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size,region,origins from function where va in (?,?,?) order by va',
                          (ENTRY,ENTRY|1,0x636c279c)).fetchall()==[
                              (ENTRY,632,'code','prologue'), (0x636c279c,264,'code','prologue')]
        assert db.execute('select site_va,caller_va from call_edge where callee_va=?',(ENTRY,)).fetchall()==[(STRIP_BL,0x636c279c)]
    observed, control = LoopReplay(image, True), LoopReplay(image, False)
    digest = sha256()
    cases, records = 0, 0
    for case in fixtures():
        result = observed.run(case)
        assert control.run(case)==result
        count, blob = result
        digest.update(words(*case, count)+blob)
        cases += 1
        records += count
    assert observed.taken['count']==cases
    body = image[ENTRY-BASE:CHILD_END-BASE]
    decoded = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(body, ENTRY))
    assert sum(i.size for i in decoded)==len(body)
    branches = {i.address for i in decoded if i.mnemonic.split('.')[0] in ('blo','bne','beq','bls','bhi','bge')}
    unseen = {i.address for i in decoded} - observed.visited
    excluded = {i.address for i in decoded if 0x636c2556 <= i.address < 0x636c259c}
    excluded.update((0x636c2608, 0x636c26de, 0x636c26e2, 0x636c26e4, 0x636c26e8))
    assert len(decoded)==222 and len(observed.visited)==191 and unseen==excluded
    one_way = {pc for pc in branches if len(observed.edges[pc]) != 2}
    assert one_way == {0x636c2554,0x636c269a,0x636c26dc}
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical_digest, cases=cases, descriptors=records,
                          digest=digest.hexdigest(), native=hex(ENTRY), exclusive_end=hex(CHILD_END),
                          decoded=len(decoded), seen=len(observed.visited), unseen=[hex(i.address) for i in decoded if i.address not in observed.visited],
                          successors={hex(pc):[hex(x) for x in sorted(observed.edges[pc])] for pc in sorted(branches)}),indent=2))

if __name__ == '__main__':
    if not __debug__ or u.__version__ != '2.1.4':
        raise RuntimeError('Run with assertions and Unicorn 2.1.4')
    main(*sys.argv[1:])
```

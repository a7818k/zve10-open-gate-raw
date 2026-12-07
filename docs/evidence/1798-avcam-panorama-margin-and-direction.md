# E1798 — Panorama margin and signed directional offset

This follows the local numerical paths near the panorama table builder documented in [E1792](https://github.com/ivica00/bionz-x-research/pull/209). The image is the ILCE-6400 v2.00 packaged ORIL at base `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Both helpers are exact original Thumb entries distinct from the earlier table builder and arithmetic windows.

| Entry | Index row | Deterministic shard | Original caller | Proposed state |
| --- | --- | --- | --- | --- |
| `0x638ba364` | 160 bytes, code, prologue | 9R | BL `0x638bb0f2` | SPEC_READY for local ordinary margin arithmetic |
| `0x638ba404` | 116 bytes, code, prologue | 9R | BL `0x638ba520`, `0x638ba5f2`, `0x638ba614`, `0x638ba63a`, `0x638bd9fe` | SPEC_READY for local mode 1 and 2 offsets |

The original direction helper at `0x63d2ac56` has no function row and earns no separate credit. The membership replay checks the exact caller instructions, index rows and shard attribution. The two proposed functions had no address overlap across twelve prior ledgers and evidence inputs. The neighboring E1792 table builder retains its separate 1C attribution.

## Margin

The r0 selector is a mode value in the byte domain 0–255, r1 is a positive one-based position, r2 addresses the destination geometry object and r3 addresses a record descriptor. The original GOT word at `0x645a4fa0` supplies the configuration object at `0x6448f9c0`. The replay seeds its unsigned bytes `+0x18`, `+0x1a` and `+0x1f`. The descriptor stores a u16 row count at +0 and the row pointer at +4. Each six-byte row holds u16 coordinates at +2 and +4. The unsigned width is at r2+0x22.

Modes 0 and 4 clear the margin and return zero immediately. Mode 1 takes padding from the configuration byte at +0x18. Modes 2 and 3 take `(position - 1) * u8[config+0x1a]` modulo 65,536. The other mode-byte values scan with zero padding. Counts 0, 1 and 2 have no interior rows and give zero. The first and last rows are excluded.

The oracle starts with margin zero and visits the interior rows in order. For each row, it replaces the margin with the larger of its current value and `padding - left`, then reduces that winner modulo 65,536. It performs the same comparison and reduction for `right + padding - width`. A winning candidate equal to 65,536 therefore resets the margin to zero. A later row may raise it even when that row is smaller than a pre-wrap candidate. There is no saturation. The helper writes one u16 to r2+0x730. A newly computed zero returns zero and a nonzero margin returns the unsigned configuration byte at +0x1f.

The 876 runs include 360 ordinary combinations, all 256 mode bytes crossed with both count zero and usable interior rows, and four isolated boundary fixtures. The four boundary margins are 0 after a 65,536 winner, 24 when a subsequent differing candidate follows that wrap, 65,535 at the largest representable margin, and 0 after the mode-2 padding product wraps to zero. All exact stores and untouched adjacent bytes match.

## Signed geometry offset

The second helper receives its mode in r0. On entry, SP+0 and SP+4 supply low-byte operands and SP+8 supplies a pointer for one 32-bit offset. The script deliberately sets the upper three bytes in both operand slots.

In mode 1, r1 selects a direction group from 1, 3, 6 or 8 and r2 selects orientation 0–3. The native direction helper returns status zero and writes a local bit of zero only for group 6 with orientation 2 or 3. Otherwise it writes a bit of one for those groups and orientations. Offset magnitude is the unsigned configuration byte +0x18. The sign is negative for internal bit zero and positive for bit one, then inverted if the first stack byte is one. The original stores a signed 32-bit offset and returns zero. Unsupported direction group or orientation propagates the native direction helper's return of one. A reversal byte other than 0 or 1 also returns one. Each failure leaves the destination untouched. The 200 runs for mode 1 include all 64 supported combinations, unsupported group 2, orientation 4 and reversal bytes 2 and 255.

For mode 2, r3 is the unsigned index bound. If the first stack byte is below that bound, the helper writes `(second stack byte - first stack byte - 1) * u8[config+0x1a]` as a signed 32-bit offset and returns zero. With bound 5, index 2, span 2 and stride 11 the exact result is −11. At or above the bound the helper returns one and leaves the output unchanged. The 90 mode-2 cases yield eight negative, six zero and 40 positive offsets, plus 36 untouched destinations at or above the bound. All 254 other mode-byte selectors return one without storing. Across the 544 offset runs, the totals are 40 negative, six zero, 72 positive and 426 untouched. These are local geometry codes. Their menu names and the downstream panorama stitching result are outside the experiment.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. From a repository root with the companion scripts available:

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python replay.py "$image" > receipt.json
python -m tools.research.avcam_indexer build "$image" --out artifacts/analysis/panorama-margin-index
PYTHONPATH=. python membership.py "$image" artifacts/analysis/panorama-margin-index/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

Both functions start in Thumb state and return to a dedicated LR sentinel. The margin run allows 256 instructions and the offset run allows 128. Reads, code and non-stack writes are allowlisted separately. The code and original literals are immutable to the guest, and fixture data is non-executable. No external service is stubbed. The initial setup stopped before executing because staged width and output share one fixture page. The final setup maps that page as writable and checks the exact native destination write in the memory hook. The final receipt was identical on two runs, with SHA-256 `b98479dc44e5f587affb1db89305df99fde7f92430d3c02dfab76cc2b9668ad8`.

### replay.py

```python
"""Replay original panorama geometry margin and signed offset arithmetic."""
from hashlib import sha256
from itertools import chain, product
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
           stop=RET,calls=(),stack_bytes=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]
    stack_accesses=[]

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
        if STACK<=addr<addr+n<=STACK+4096:
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
                stack_accesses.append(addr)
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
        assert min(stack_accesses)==SP-stack_bytes
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch]


GOT = 0x645a4fa0
CONFIG = 0x6448f9c0
MARGIN = 0x638ba364
OFFSET = 0x638ba404
DIRECTION = 0x63d2ac56
OUT_MARGIN = DEST + 0x730
TABLE = B + 0x100


def parameters(left, stride, status):
    values = bytearray(8)
    values[0], values[2], values[7] = left, stride, status
    return bytes(values)


def margins():
    # The two omitted endpoints are deliberately oversized discriminators.
    cases = (
        ((0, 420), (40, 760), (165, 790), (1, 4000)),
        ((0, 420), (5, 350), (20, 790), (1, 4000)),
        ((0, 420), (230, 530), (280, 630), (1, 4000)),
        ((0, 420), (1, 4000)),
        ((0, 420),),
        ((0, 420), (35, 813), (33, 806), (48, 802), (1, 4000)),
    )
    configs = ((23, 11, 17), (3, 7, 91))
    mode_cases = ((mode, 2, records, 800, configs[0])
                  for mode, records in product(range(256), ((), cases[-1])))
    wrap_rows = ((0, 0), (3, 23), (24, 65535), (2, 23), (0, 0))
    boundary_cases = (
        (1, 1, wrap_rows[:3] + wrap_rows[-1:], 22, configs[0]),
        (1, 1, wrap_rows, 22, configs[0]),
        (1, 1, wrap_rows[:3] + wrap_rows[-1:], 23, configs[0]),
        (2, 65537, cases[1], 800, configs[0]),
    )
    nominal = product(range(5), (1, 2, 4), cases, (800, 1024), configs)
    checked = 0
    boundary_results = []
    for mode, frame, records, width, flags in chain(nominal, mode_cases, boundary_cases):
        left, stride, status = flags
        padding = left if mode == 1 else (stride * (frame - 1)) % 65536 if mode in (2, 3) else 0
        delta = 0
        if mode not in (0, 4):
            for start, end in records[1:-1]:
                delta = max(delta, padding - start) % 65536
                delta = max(delta, end + padding - width) % 65536
        expected_status = status if delta else 0
        cursor = pack("<HHI", len(records), 0xc3d2, TABLE)
        rows = b"".join(pack("<HHH", 0x137, start, end) for start, end in records)
        value, writes, _, _, (patch,) = replay(
            MARGIN, {0: mode, 1: frame, 2: DEST, 3: B}, ((MARGIN, 0x638ba3fa),),
            readonly=((CONFIG + 24, CONFIG + 32), (B, B + 8),
                      (TABLE, TABLE + len(rows)), (DEST + 0x22, DEST + 0x24)),
            scratch=((OUT_MARGIN, OUT_MARGIN + 4),),
            original=((GOT, GOT + 4), (0x638ba3fc, 0x638ba404)),
            staged=((CONFIG + 24, parameters(*flags)), (B, cursor), (TABLE, rows),
                    (DEST + 0x22, pack("<H", width)), (OUT_MARGIN, b"\xa5" * 4)),
            limit=256)
        assert value == expected_status and writes == [(OUT_MARGIN, 2, delta)]
        assert patch == pack("<H", delta) + b"\xa5\xa5"
        if (mode, frame, records, width, flags) in boundary_cases:
            boundary_results.append(delta)
        checked += 1
    assert boundary_results == [0, 24, 65535, 0]
    return {"cases":checked,"boundary_margins":boundary_results}


def offsets():
    configs = ((23, 11, 17), (3, 7, 91))
    directions = ((1, shape, orient, 3, reverse, 4, config)
                  for shape, orient, reverse, config in product(
                      (1, 3, 6, 8, 2), range(5), (0, 1, 2, 255), configs))
    indexed = ((2, 1, 0, count, index, span, config)
               for count, index, span, config in product(
                   (1, 3, 5), range(5), (2, 5, 9), configs))
    other_modes = ((mode, 1, 0, 3, 0, 4, configs[0]) for mode in range(256)
                   if mode not in (1, 2))
    counts = {"negative":0, "zero":0, "positive":0, "untouched":0}
    for mode, shape, orient, bound, first, second, config in chain(
            directions, indexed, other_modes):
        expected = None
        if mode == 1 and shape in (1, 3, 6, 8) and orient < 4 and first < 2:
            base_sign = -1 if shape == 6 and orient in (2, 3) else 1
            expected = config[0] * base_sign * (-1 if first else 1)
        if mode == 2 and first < bound:
            expected = config[1] * (second - first - 1)
        value,writes,_,_,(actual,) = replay(
            OFFSET, {0:mode,1:shape,2:orient,3:bound},
            ((OFFSET,0x638ba46e),(DIRECTION,0x63d2ac8a)),
            readonly=((CONFIG+24,CONFIG+32),),scratch=((DEST,DEST+8),),
            original=((GOT,GOT+4),(0x638ba470,0x638ba478)),
            staged=((SP,pack("<III",0x37ad1000|first,0x62ab4200|second,DEST)),
                    (CONFIG+24,parameters(*config)),(DEST,b"\xa5"*8)))
        if expected is None:
            assert value==1 and not writes and actual==b"\xa5"*8
            counts["untouched"]+=1
        else:
            assert value==0 and writes==[(DEST,4,expected&0xffffffff)]
            assert actual==pack("<i",expected)+b"\xa5"*4
            counts["negative" if expected<0 else "positive" if expected>0 else "zero"]+=1
    return {"cases":sum(counts.values()),**counts}


if __name__ == "__main__":
    assert unpack_from("<I", DATA, GOT - BASE)[0] == CONFIG
    print(json.dumps({"image_sha256": SHA, "margin_cases": margins(),
                      "offset_cases": offsets()}, indent=2))
```

### membership.py

```python
"""Verify true entries, direct calls, and deterministic function shard."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)

entries = {0x638ba364: 160, 0x638ba404: 116}
calls = {
    0x638bb0f2: 0x638ba364,
    0x638ba520: 0x638ba404, 0x638ba5f2: 0x638ba404,
    0x638ba614: 0x638ba404, 0x638ba63a: 0x638ba404,
    0x638bd9fe: 0x638ba404, 0x638ba430: 0x63d2ac56,
}
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site, target in calls.items():
    (insn,) = disasm.disasm(image[site - BASE:site - BASE + 4], site)
    assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    assert db.execute("SELECT callee_va, kind FROM call_edge WHERE site_va=?",
                      (site,)).fetchone() == (target, "bl")
for va, size in entries.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                      (va,)).fetchone() == (size, "code", "prologue")
    assert owners.get(va, "9R") == "9R"
assert db.execute("SELECT va FROM function WHERE va=0x63d2ac56").fetchone() is None
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```

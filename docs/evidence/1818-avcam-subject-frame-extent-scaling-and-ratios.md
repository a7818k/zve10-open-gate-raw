# E1818 — Subject-frame extent scaling and ratios

These two routines operate on local unsigned-halfword frame records
in the packaged ILCE-6400 v2.00 image. ORIL base is `0x635C6000`;
size is 16,674,456 bytes and SHA-256 is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

Both are exact prologue entries in the corrected 58,144-row index,
assigned to S9R. `0x63CD1A32` is 116 indexed bytes; `0x63CD1B3A` is
94. Original DRT at `0x63B14F14` directly calls the former at
`0x63B14FE0` on the non-null target branch and passes object-relative
pointers `+0x3C` and `+0x1C` as the second record and output.
[E1801](1801-avcam-subject-frame-and-stability-count.md)'s separate null-target report and [E1813](https://github.com/ivica00/bionz-x-research/pull/224)'s tracking reports
and patch limits concern different sites.

The original pointer word at `0x645A4370` names vtable base
`0x644FA518` with active pointer `0x644FA520`. The native type
name at `0x63EEBCDF` identifies `Camera::FC::FrameBase<unsigned short>`.
The active table contains original odd Thumb pointers for both
routines at `+0x20/+0x24` and for the center method
`0x63CD1806` at `+0x18`. The replay starts directly at each of the two entries. The scaling
entry calls the original center method through the native table slot at +0x18. It supplies the rectangle record,
so it does not claim how the runtime selected its class.

## Scaled rectangle, 0x63CD1A32

For the native rectangle class above, r0 points to four unsigned
halfwords at offsets `+4/+6/+8/+0xA`, interpreted here as
`x,y,w,h`. The percentages are the u16 words at `+4/+6` of the
second record in r1. The output r2 gets four stores, in this order:

| Output offset | Value |
| --- | --- |
| `+8` | `new_w = floor(w * percent_x / 100)` |
| `+0xA` | `new_h = floor(h * percent_y / 100)` |
| `+4` | `max(0, x + floor(w/2) - floor(new_w/2))` |
| `+6` | `max(0, y + floor(h/2) - floor(new_h/2))` |

The center method computes the two center coordinates and stores
them as halfwords before centering the scaled rectangle. The
original stores dimensions and positions as u16. The supported
domain uses nonnegative frame data with products inside signed
32-bit range and with the centers and scaled dimensions fitting in u16.
It includes asymmetric ratios, odd sizes and lower-edge clamp.
The original leaves the output header and surrounding bytes intact.
The caller uses the output record. At return r0 still holds the
address used for the private temporary record, which is not an
output buffer.

## Percentage ratios, 0x63CD1B3A

With two rectangle records in r0 and r1, the original uses their
u16 extents at `+8/+0xA` and computes
`floor(100 * w0 / max(1,w1))` and
`floor(100 * h0 / max(1,h1))`. The clamp-to-one denominator is
visible in original comparator `0x63CD1ADC`. Twenty fixtures use positive reference dimensions. Four additional
fixtures set one or both reference dimensions to zero. The largest uses
65535 for both numerator extents and yields a quotient of 6553500. The original writes the two low halfwords at
output `+4/+6`, preserves all other bytes and leaves the full
second quotient in r0. The fixtures include ratios below, equal
to and above 100 and noninteger intermediates.

For both tested ABIs, use distinct aligned records, a writable
output and private stack, and a normal valid return address.
The replay provides eight-byte-aligned incoming SP and up to
128 bytes of private stack below it, and verifies restored SP.
Each method qualifies as SPEC_READY for the stated local domain.
Other virtual classes and upstream autofocus, downstream target
selection or rendering are outside the claim.

## Reproduction

Run `python verify.py /path/to/av-cam.bin` with Unicorn 2.1.4.
The standalone verifier checks original image and vtable words,
restricts original PCs and stack writes, and checks every ordered
output store, the exact output bytes, r0 and return. All original
helpers execute including the signed integer division and virtual
center method. Two runs each completed 15 scaling and 24 ratio
cases and produced receipt SHA-256
`d831805f71bc23da446a8adc8afb6b6758b72ffeb648ee6b3a4e130bf6ed41e3`.

### verify.py

```python
"""Replay original Camera::FC frame scaling and ratio routines."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, RECORD, RETURN = 0x10000000, 0x10001000, 0x10002000
SP = STACK+0x800
SRC, FACTORS, DEST = RECORD, RECORD+0x100, RECORD+0x200
SCALE, RATIO = 0x63CD1A32, 0x63CD1B3A
VPTR, CENTER = 0x644FA520, 0x63CD1806
TABLE_SLOT = 0x645A4370
SHARED = [(0x635D9DA0,0x635DA022)]
SCALING = [(SCALE,0x63CD1A9C),(CENTER,CENTER+0x16),
           (0x63763C50,0x63763C64),(0x63763C08,0x63763C16),*SHARED]
RATIOS = [(RATIO,0x63CD1B8C),(0x63CD1ADC,0x63CD1AE8),*SHARED]


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual,expected))


def run(image, spans, source, factors, expected, r0):
    vm = Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    code = {p for a,b in spans for p in range(a & ~4095,(b+4095) & ~4095,4096)}
    for page in code | {VPTR & ~4095, TABLE_SLOT & ~4095, 0x645A2000}:
        perm = UC_PROT_READ | UC_PROT_EXEC if page in code else UC_PROT_READ
        vm.mem_map(page,4096,perm)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (STACK,RECORD):
        vm.mem_map(page,4096,UC_PROT_READ|UC_PROT_WRITE)
    vm.mem_map(RETURN,4096,UC_PROT_READ|UC_PROT_EXEC)
    vm.mem_write(SRC,source)
    vm.mem_write(FACTORS,factors)
    vm.mem_write(DEST,b"\xa5"*16)
    for r,v in ((UC_ARM_REG_R0,SRC),(UC_ARM_REG_R1,FACTORS),(UC_ARM_REG_R2,DEST),
                (UC_ARM_REG_LR,RETURN|1),(UC_ARM_REG_SP,SP)):
        vm.reg_write(r,v)
    reached,writes = [],[]
    def execute(machine,pc,n,_):
        if pc == RETURN:
            reached.append(pc)
            vm.emu_stop()
        elif not any(lo <= pc < pc+n <= hi for lo,hi in spans):
            raise AssertionError(f"Unexpected original instruction at {pc:#x}")
    def store(machine,kind,address,width,value,_):
        if not SP-0x80 <= address < address+width <= SP:
            writes.append((address-DEST,width,value & ((1 << (8*width))-1)))
    vm.hook_add(UC_HOOK_CODE,execute)
    vm.hook_add(UC_HOOK_MEM_WRITE,store)
    vm.emu_start(spans[0][0]|1,0,count=400)
    expect(reached,[RETURN])
    expect(writes,[(offset,2,value) for offset,value in expected])
    final = bytearray(b"\xa5"*16)
    for offset,value in expected:
        final[offset:offset+2] = pack("<H",value)
    expect(bytes(vm.mem_read(DEST,16)),bytes(final))
    expect(vm.reg_read(UC_ARM_REG_SP),SP)
    expect(vm.reg_read(UC_ARM_REG_R0),r0)


def verify(image):
    expect(sha256(image).hexdigest(),DIGEST)
    for location,word in ((TABLE_SLOT,VPTR-8),(VPTR+0x18,CENTER|1),
                          (VPTR+0x20,SCALE|1),(VPTR+0x24,RATIO|1)):
        expect(unpack_from("<I",image,location-BASE)[0],word)
    scaled, ratios = 0, 0
    for (x,y,w,h),(sx,sy) in product(((0,0,41,61),(103,83,193,101),(10,7,640,481)),
                                    ((25,120),(100,100),(130,40),(180,180),(100,180))):
        nw,nh = w*sx//100,h*sy//100
        nx,ny = max(0,x+w//2-nw//2),max(0,y+h//2-nh//2)
        run(image,SCALING,pack("<I4H",VPTR,x,y,w,h),pack("<I2H",0,sx,sy),
            [(8,nw),(10,nh),(4,nx),(6,ny)],SP-24)
        scaled+=1
    for (w,h),(tw,th) in product(((41,61),(320,241),(641,481),(852,480)),
                                 ((20,32),(320,240),(641,481),(1280,720),(852,480))):
        rw,rh = 100*w//tw,100*h//th
        run(image,RATIOS,pack("<I4H",VPTR,0,0,w,h),pack("<I4H",VPTR,0,0,tw,th),
            [(4,rw),(6,rh)],rh)
        ratios+=1
    zero_reference = (
        (41,61,0,32), (320,241,320,0), (641,481,0,0), (65535,65535,0,0),
    )
    for w,h,tw,th in zero_reference:
        rw = 100*w // max(1,tw)
        rh = 100*h // max(1,th)
        run(image,RATIOS,pack("<I4H",VPTR,0,0,w,h),pack("<I4H",VPTR,0,0,tw,th),
            [(4,rw & 0xffff),(6,rh & 0xffff)],rh)
    return {"image_sha256":DIGEST,"scaling_cases":scaled,"positive_ratio_cases":ratios,
            "zero_reference_ratio_cases":len(zero_reference)}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

Run the membership check with the repository root on PYTHONPATH, passing the firmware image, its Phase 0 SQLite index and the tracked settings-function ledger as positional arguments.

### membership.py

```python
"""Check subject-frame function membership and the direct call from DRT."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

if not __debug__:
    raise RuntimeError("Run without -O so all evidence checks execute")

image_path, index_path, *ledgers = map(Path, sys.argv[1:])
image = image_path.read_bytes()
digest = sha256(image).hexdigest()
assert digest == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
rows = {0x63CD1A32: 116, 0x63CD1B3A: 94}
site = 0x63B14FE0
offset = site - 0x635C6000
insn, = Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(image[offset:offset+4], site)
assert (insn.mnemonic, insn.op_str) == ("bl", "#0x63cd1a32")

with sqlite3.connect(index_path.resolve().as_uri() + "?mode=ro", uri=True) as db:
    signals = avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"] == digest
    assert len(signals["functions"]) == 58144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
    for va, size in rows.items():
        row = db.execute("SELECT size, region, origins FROM function WHERE va=?", (va,)).fetchone()
        assert row == (size, "code", "prologue")
        assert owners.get(va, "9R") == "9R"
    edge = db.execute("SELECT callee_va, kind FROM call_edge WHERE site_va=?", (site,)).fetchone()
    assert edge == (0x63CD1A32, "bl")
for path in ledgers:
    existing = path.read_text().lower()
    assert all(f"{va:08x}" not in existing and str(va) not in existing for va in rows)
print(json.dumps({hex(va): {"size": size, "shard": "9R"} for va, size in rows.items()}, indent=2))
```

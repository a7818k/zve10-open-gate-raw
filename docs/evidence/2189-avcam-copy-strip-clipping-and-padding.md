# E2189 — Original Copy strip clipping and padding

The packaged `ModuleSplitDecodeCopy` table header at `0x644ea1d8`
has offset-to-top zero and typeinfo `0x6451fb04`, whose name is
`21ModuleSplitDecodeCopy`. Its slot `0x644ea200` holds the Thumb
pointer `0x63c6fffd`. The corrected index has a single 350-byte S9R
prologue row at `0x63c6fffc` and no direct incoming edges to this
method. E1874 verifies the different Copy rectangle helper. E2183
credits two distinct constructors reached later in this method.
The parent itself had no prior credit on either checked revision.

## Verified geometry

The first path starts at the original method entry with a private
receiver and caller record. The prologue clears receiver words
`+0xf4` and `+0xf8` and copies caller word `+0x10` to receiver
word `+0x598`. The native loop gate at `0x63c70140` loads the
current offset and height and enters the first strip. Later-strip
cases start at interior instruction `0x63c70018` with the
corresponding prepared index and offset registers. They do not
require or simulate a preceding strip return.

For fixture height H from receiver word `+0x134`, nominal extent W
from word `+0x370`, current offset O, index i, and additive
padding P from word `+0x138`, the native slice publishes:

| Receiver field | Width | Result |
| --- | --- | --- |
| `+0x12c` | word | min(W, H − O) |
| `+0x12a` | halfword | low halfword of the clipped extent |
| `+0x126` | halfword | low halfword of max(0, H + P − (i + 1) × W) for mode 2, or O + P for tested mode 1 |

The fixtures use positive dimensions, offsets strictly below
height, and representable arithmetic and results. The verifier
tests extent smaller than, equal to and larger than the remaining
rows, and mode-2 padding below, at and above zero. The oracle
checks the whole receiver and caller records. All 72 native
first-strip entries and 216 staged later-strip entries stop at
`0x63c70068` before the first indirect call. The original pointer
load resolves the stock child `0x63c70445` from table offset
`+0x18`, and r0 still addresses the receiver. The child does
not run here. Later iteration behavior, image copying and the
whole method return are outside this evidence. Only the parent
moves from UNMAPPED to LOCATED.

## Reproduction

Use Unicorn 2.1.4, Capstone 5.0.9 (module version 5.0.7), and
the corrected 58,144-function SQLite index with image metadata.
Use two local copies of the 16,674,456-byte ILCE-6400 v2.00 ORIL
at base `0x635c6000`. Both must have SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Save the two scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The receipt SHA-256 is
`0393b9afb0779eeb8851b9be966b37f45c18c6b02dcc3e7947dd7e8e70c8c207`.
Membership defaults to `75337506` and `a3016969`.

### verify.py

```python
"""Replay the original Copy strip extent and padding up to its first method call."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, STRIP, STOP = 0x63c6fffc, 0x63c70018, 0x63c70068
TABLE, NEXT = 0x644ea1e0, 0x63c70445
OBJ, SOURCE, STACK = 0x26000000, 0x26001000, 0x26002000
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    return image


def replay(image):
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for address, permission in ((ENTRY,5),(STRIP,5),(TABLE,1)):
        page = address & ~4095
        vm.mem_map(page,4096,permission)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for address in (OBJ,SOURCE,STACK):
        vm.mem_map(address,4096,UC_PROT_READ | (0 if address == SOURCE else UC_PROT_WRITE))
    emitted = []

    def instruction(cpu, pc, size, _):
        assert (ENTRY <= pc < STRIP or STRIP <= pc <= STOP or
                0x63c70140 <= pc <= 0x63c7014a), hex(pc)
        emitted.append(pc)
        if pc == STOP:
            cpu.emu_stop()

    vm.hook_add(UC_HOOK_CODE,instruction)
    totals = dict(first=0,later=0,short=0,full=0,equal=0,pad_clamped=0,pad_zero=0)
    receipt = sha256()
    cases = product((0,1,2,5),(1,2),(8,16,128,320),(-3,0,5),(0,2,5))
    for index,mode,step,remainder,pad in cases:
        offset = index*step
        height = offset+step+remainder
        assert 0 <= offset < height and 0 < step <= 320
        initial = bytearray(b"\xa5"*4096)
        for at,value in ((0,TABLE),(0x134,height),(0x138,pad),(0x370,step)):
            pack_into("<I",initial,at,value)
        if index:
            for at,value in ((0xf4,offset),(0xf8,0x1234),(0x598,mode)):
                pack_into("<I",initial,at,value)
        expected = bytearray(initial)
        if not index:
            for at,value in ((0xf4,0),(0xf8,0),(0x598,mode)):
                pack_into("<I",expected,at,value)
        extent = min(height-offset,step)
        pad_raw = height+pad-(index+1)*step if mode==2 else offset+pad
        for at,fmt,value in ((0x12c,"I",extent),(0x12a,"H",extent),(0x126,"H",max(0,pad_raw))):
            pack_into("<"+fmt,expected,at,value)
        caller = bytearray(32)
        pack_into("<I",caller,0x10,mode)
        vm.mem_write(SOURCE,bytes(caller))
        vm.mem_write(OBJ,bytes(initial))
        vm.mem_write(STACK,b"\x5a"*4096)
        regs = [OBJ,SOURCE,0x11223344,0xdeadbeef]+[0x7c2d0000+i for i in range(4,13)]
        if index:
            regs[2:4] = [offset,height]
            regs[5:8] = [OBJ,SOURCE,index]
        for reg,value in zip(REG,regs):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,0x12345679)
        emitted.clear()
        vm.emu_start((STRIP if index else ENTRY)|1,0,count=90)
        assert emitted[-1]==STOP and emitted.count(STRIP)==1
        assert (vm.reg_read(REG[0]),vm.reg_read(REG[3]))==(OBJ,NEXT)
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-(0 if index else 40)
        assert bytes(vm.mem_read(OBJ,4096))==expected
        assert bytes(vm.mem_read(SOURCE,32))==caller
        if index:
            assert bytes(vm.mem_read(STACK,4096))==b"\x5a"*4096
        totals["first" if not index else "later"] += 1
        totals["short" if remainder<0 else "equal" if remainder==0 else "full"] += 1
        totals["pad_clamped"] += pad_raw<0
        totals["pad_zero"] += pad_raw==0
        receipt.update(repr((index,mode,step,remainder,pad,extent,pad_raw,emitted)).encode())
        receipt.update(expected)
    return dict(totals,image_sha256=SHA,transcript_sha256=receipt.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Check the original Copy class method and the absence of prior parent credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, NEXT, SHA, STOP, STRIP, TABLE, stock


def verify(image, index, refs):
    word = lambda p: unpack_from("<I",image,p-BASE)[0]
    header, typeinfo, name, slot = TABLE-8, 0x6451fb04, 0x63ece20a, TABLE+0x20
    assert [word(p) for p in (header,header+4,typeinfo+4,slot,TABLE+0x18)] == [
        0,typeinfo,name,ENTRY|1,NEXT]
    assert image[name-BASE:].split(b"\0",1)[0]==b"21ModuleSplitDecodeCopy"
    cs = Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn, = cs.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return insn.mnemonic,insn.op_str

    for pc,want in {
        ENTRY:("push.w","{r0, r1, r2, r3, r4, r5, r6, r7, r8, lr}"),
        0x63c7014a:("blt.w",f"#{STRIP:#x}"),0x63c70064:("ldr","r3, [r5]"),
        0x63c70066:("ldr","r3, [r3, #0x18]"),STOP:("blx","r3"),
        0x63c7009a:("bl","#0x63c6ff4a"),0x63c700e2:("bl","#0x63c6ff02"),
    }.items():
        assert op(pc)==want,(hex(pc),op(pc),want)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[(350,"code","prologue")]
        assert db.execute("SELECT va FROM function WHERE va=?",(STRIP,)).fetchall()==[]
        assert db.execute("SELECT site_va FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall()==[]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            blob=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,blob.splitlines()))
        found=subprocess.run(["git","grep","-ilE","63c6fffc|644ea200",ref,"--","docs/evidence","docs/map","docs/avcam-map"],
                             capture_output=True,text=True)
        assert found.returncode in (0,1) and not found.stderr
        assert {line.split(":",1)[1] for line in found.stdout.splitlines()} <= {
            "docs/evidence/2183-avcam-still-image-picture-strip-record-construction.md",
            "docs/map/imaging-pipeline.md","docs/map/qemu-a6400.md"}
    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),index_size=350,shard="S9R",refs=refs,
                          table_slot=hex(slot),first_resolved_child=hex(NEXT))))


if __name__=="__main__":
    verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("75337506","a3016969"))
```

# E1863 — JPEG code-length report operands

Two original Thumb tails in the pinned ILCE-6400 v2.00 image forward
a saved JPEG code-length word to two substitutions of the same report.

| Exact tag | Save incoming word | Tail entry | Original tail branch | Format address |
| --- | --- | --- | --- | --- |
| ddl_jpeg_tanz_encode | 0x639f56f0 | 0x639f56f8 | 0x639f5704 | 0x63f58347 |
| ddl_jpeg_tanz_ready | 0x639f5718 | 0x639f5720 | 0x639f572c | 0x63f583a3 |

The straight-line sequence before each tail is `mov r4,r1`,
`mov r1,r3`, and `bl 0x63c154f4`. The original copies the complete
incoming r1 word to callee-saved r4 across that call. This is an
instruction-level provenance check and uses the ARM ABI's r4
preservation rule. The replay begins after that call with the saved
word in r4 and a staged saved-register pair. It verifies both
original full-width copies to r1/r2, the exact format in r0, and
restoration of the caller's r4, LR, and stack position. The
reporting callee at 0x63c154f4 is the stop, before execution.

The two formats contain `[cb] codeLength : 0x%x (%d)` after the
named tag. Both substitutions receive the same raw 32-bit word.
The fixtures use ordinary nonnegative lengths, including zero,
and demonstrate that the tail does not narrow the value to a byte
or halfword. The upstream length producer, encoder behavior and
final rendered text remain outside the evidence.

Corrected-index and shard coverage is one of one indexed formats
for ddl_jpeg_tanz_encode, one of two for ddl_jpeg_tanz_ready, and
two of ten for cb. Both formats bind independently to canonical cb,
whose prior row is UNMAPPED. Each format contributes once to each
exact tag it carries. Propose LOCATED for these three rows and no
function grade. Full format coverage of the encode tag alone
does not establish its upstream input producer.

Run `python verify.py /path/to/av-cam.bin` with Python 3, Capstone
5.0.7 and Unicorn 2.1.4. The 16,674,456-byte stock image SHA-256 is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Two ten-case receipts match at SHA-256
`59800dc43e87f531d5f22c2061ce32b135715cfa0653546b8c6fc162c0553177`.

Run the independent canonical-format check from the repository root with
`PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX"`.

### verify.py

```python
"""Verify original JPEG code-length reporting tails."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK = 0x10000800
STOP = 0x63C154F4
SITES = (
    ("ddl_jpeg_tanz_encode", 0x639F56F0, 0x639F56F8, 0x639F5704, 0x639F570C, 0x63F58347),
    ("ddl_jpeg_tanz_ready", 0x639F5718, 0x639F5720, 0x639F572C, 0x639F5734, 0x63F583A3),
)


def verify(image):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    out = []
    for tag, save, start, branch, literal, fmt in SITES:
        expected = f"[{tag}][cb] codeLength : 0x%x (%d)".encode()+b"\0"
        assert image[fmt-BASE:fmt-BASE+len(expected)] == expected
        preceding = [(i.mnemonic, i.op_str) for i in cs.disasm(image[save-BASE:start-BASE], save)]
        assert preceding == [("mov", "r4, r1"), ("mov", "r1, r3"), ("bl", f"#{STOP:#x}")]
        for length in (0, 1, 4096, 0x123456, 0x01abcdef):
            vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
            for address in (start, STOP):
                page = address & ~4095
                vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
                vm.mem_write(page, image[page-BASE:page-BASE+4096])
            vm.mem_map(STACK & ~4095, 4096, u.UC_PROT_READ)
            caller_r4, caller_lr = 0x76543210, 0x10001001
            vm.mem_write(STACK, pack("<II", caller_r4, caller_lr))
            vm.reg_write(a.UC_ARM_REG_SP, STACK)
            vm.reg_write(a.UC_ARM_REG_R4, length)
            pcs, reads = [], []

            def code(cpu, pc, width, _):
                pcs.append(pc)
                if pc == STOP:
                    cpu.emu_stop()
                else:
                    assert start <= pc < pc+width <= branch+4

            def read(cpu, kind, address, width, value, _):
                reads.append((address, width))

            vm.hook_add(u.UC_HOOK_CODE, code)
            vm.hook_add(u.UC_HOOK_MEM_READ, read)
            vm.emu_start(start | 1, 0, count=10)
            assert pcs == [start,start+2,start+4,start+6,start+8,branch,STOP]
            assert reads == [(literal,4),(STACK,4),(STACK+4,4)]
            regs = tuple(vm.reg_read(reg) for reg in (a.UC_ARM_REG_R0,a.UC_ARM_REG_R1,a.UC_ARM_REG_R2,
                                                      a.UC_ARM_REG_R4,a.UC_ARM_REG_LR,a.UC_ARM_REG_SP))
            assert regs == (fmt,length,length,caller_r4,caller_lr,STACK+8)
            out.append({"tag": tag, "branch": hex(branch), "format": hex(fmt), "operands": [length,length]})
    return {"image_sha256": SHA, "stop": hex(STOP), "cases": out}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Confirm the two nominal code-length formats belong to three canonical tag rows."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from verify import SHA, SITES
from tools.research import avcam_shards

image,index=map(Path,sys.argv[1:3])
assert __debug__ and image.stat().st_size==16_674_456 and sha256(image.read_bytes()).hexdigest()==SHA
db=sqlite3.connect(index.resolve().as_uri()+'?mode=ro',uri=True)
signals=avcam_shards._signals(db)
assert signals['meta']['image_sha256']==SHA
formats={site[0]:site[-1] for site in SITES}
denominators={'ddl_jpeg_tanz_encode':1,'ddl_jpeg_tanz_ready':2,'cb':10}
for tag,num in denominators.items():
    addresses={a for a, in db.execute('SELECT string_va FROM string_tag WHERE tag=?',(tag,))}
    assert len(addresses)==num
    witness=set(formats.values()) if tag=='cb' else {formats[tag]}
    assert addresses.intersection(formats.values())==witness
print(json.dumps({'image_sha256':SHA,'formats':formats,'indexed':denominators},sort_keys=True))
```

# E1867 — Panorama geometry writeback and its success report

The stock ILCE-6400 v2.00 image contains the indexed format
`[seq_panoramaParallelStitch][OK] SRotateLeftProc OK : %s:%d` at
0x63f09bb1. The original call at 0x638be3dc receives that format,
the source literal `still_seq_panoramaStitch.cpp` at 0x63f0962d,
and line 0x1d3. The post-call zero condition at 0x638be356 is
upstream of the geometry window. Its producer is outside this test.

The replay begins on the path that writes the geometry record
at 0x638be36a. In the fixtures r4 is zero, r5 points to a writable
destination, and r6 to a separate read-only geometry record.
The native code stores the u16 difference of source +0x14 and
+0x1c at destination +0x1a, copies source +0x24 into destination
+0x1e/+0x26, and copies source +0x26 into destination +0x24/+0x1c.
It also copies three opaque words and writes three halfwords from r4.
The four synthetic inputs all have nonnegative differences; no field
units or camera limits are inferred. The last original branch
0x638be398 leads from that writeback to the report preparation.

All four bounded traces check eleven ordered writes, exact reads,
untouched state bytes, and the outgoing format/source/line immediately
before the reporter at 0x638bb910. The format has source and line
operands only; the geometry values are published in the destination
record, not printed. The window does not establish upstream image
rotation, successful pipeline operation, or a whole function return.

S9R `OK` remains UNMAPPED in the comparison integration 98af4ad
and has ten canonical indexed formats. This original success
attribution qualifies one of ten formats for LOCATED. The S2A
`seq_panoramaParallelStitch` row already is LOCATED under E0782 and
receives no new credit here. No function grade is proposed.
The alternative `SMOD` size/line-width formats at 0x63eeff2c and
0x63eeff4e were excluded after locating their failed geometry checks.
The earlier PanoramaSweepEnd zero-success hold still applies.

Use `python verify.py /path/to/av-cam.bin` with Unicorn 2.1.4. The
16,674,456-byte input SHA-256 is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The two receipts matched with SHA-256
`2203ba40ce27312ce30889809a66e36f6d6355d7c98c0c848fc7fe0f6f49327f`.

### verify.py

```python
"""Replay local panorama geometry publication and stop at the reporter."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, pack_into
import sys
import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START, CALL, STOP = 0x638be36a, 0x638be3dc, 0x638bb910
SRC, DST, PARAM, STACK = (0x10000000+i*4096 for i in range(4))
FMT, SOURCE = 0x63f09bb1, 0x63f0962d


def verify(image):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    assert image[FMT-BASE:].split(b"\0",1)[0] == b"[seq_panoramaParallelStitch][OK] SRotateLeftProc OK : %s:%d"
    assert image[SOURCE-BASE:].split(b"\0",1)[0] == b"still_seq_panoramaStitch.cpp"
    cases = []
    for width, cut, extent_a, extent_b in ((6000,18,3100,2000),(4096,0,1080,3839),
                                            (5120,120,1024,1),(1920,32,860,1919)):
        vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page in {START&~4095,STOP&~4095}:
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        for page in (SRC,DST,PARAM,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page==DST else 0))
        for offset,value in ((0x14,width),(0x1c,cut),(0x24,extent_a),(0x26,extent_b)):
            vm.mem_write(SRC+offset,pack("<H",value))
        vm.mem_write(PARAM+0x2e4,pack("<I",0x13579bdf))
        vm.mem_write(STACK+0x38,pack("<I",0x54672839))
        initial = b"\xa5"*44
        vm.mem_write(DST,initial)
        for reg,value in ((a.UC_ARM_REG_R4,0),(a.UC_ARM_REG_R5,DST),(a.UC_ARM_REG_R6,SRC),
                          (a.UC_ARM_REG_R7,PARAM),(a.UC_ARM_REG_R8,0x78ace022),(a.UC_ARM_REG_SP,STACK)):
            vm.reg_write(reg,value)
        reads,writes,pcs = [],[],[]

        def execute(cpu,pc,size,_):
            pcs.append(pc)
            if pc == STOP:
                cpu.emu_stop()
            else:
                assert START <= pc < pc+size <= CALL+4

        def memory(cpu,kind,address,size,value,_):
            if kind == u.UC_MEM_READ:
                reads.append((address,size))
            else:
                assert DST <= address < address+size <= DST+len(initial)
                writes.append((address-DST,size,value))

        vm.hook_add(u.UC_HOOK_CODE,execute)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
        vm.emu_start(START|1,0,count=48)
        assert pcs[-2:] == [CALL,STOP]
        assert reads == [(PARAM+0x2e4,4),(SRC+0x24,2),(STACK+0x38,4),(SRC+0x1c,2),
                         (SRC+0x14,2),(SRC+0x26,2),(SRC+0x24,2),(0x638be594,4),(0x638be598,4)]
        expected = [(0x18,2,0),(0,4,0x13579bdf),(0x1e,2,extent_a),(0x20,2,0),
                    (0x14,4,0x54672839),(0x22,2,0),(0x1a,2,width-cut),(0x28,4,0x78ace022),
                    (0x24,2,extent_b),(0x1c,2,extent_b),(0x26,2,extent_a)]
        assert writes == expected
        updated = bytearray(initial)
        for offset,size,value in expected:
            pack_into("<H" if size==2 else "<I",updated,offset,value)
        assert vm.mem_read(DST,len(initial)) == updated
        assert tuple(vm.reg_read(reg) for reg in (a.UC_ARM_REG_R0,a.UC_ARM_REG_R1,a.UC_ARM_REG_R2,
                                                  a.UC_ARM_REG_LR,a.UC_ARM_REG_SP)) == (
            FMT,SOURCE,0x1d3,(CALL+4)|1,STACK)
        cases.append({"geometry":(width,cut,extent_a,extent_b),"writes":writes})
    return {"image_sha256":SHA,"format":hex(FMT),"call":hex(CALL),"cases":cases}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Verify the canonical panorama format, tag population, and native reporting edge."""
from hashlib import sha256
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

digest = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
image = Path(sys.argv[1]).read_bytes()
assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == digest
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (digest,)
fmt = 0x63f09bb1
assert db.execute("SELECT tag,position FROM string_tag WHERE string_va=? ORDER BY position",
                  (fmt,)).fetchall() == [("seq_panoramaParallelStitch", 0), ("OK", 1)]
assert db.execute("SELECT count(DISTINCT string_va) FROM string_tag WHERE tag='OK'").fetchone() == (10,)
assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?", (fmt,)).fetchall() == [
    (0x638bd9d0, 0x638be3d8)]
report_call = 0x638be3dc
assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",
                  (report_call,)).fetchall() == [(0x638bd9d0, 0x638bb910, "bl")]
offset = report_call - 0x635c6000
insn, = Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(image[offset:offset+4], report_call)
assert (insn.mnemonic, insn.op_str) == ("bl", "#0x638bb910")
print("Confirmed the OK tag's ten formats, the panorama format's cross-reference and its reporting edge.")
```

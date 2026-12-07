# E2212 — AED result-calculator metering history

The stock `Camera::FC::aed::ResultCalculator` table at `0x645021f8` has the Thumb method pointer `0x63b02ee5`. Its type information at `0x64561370` points to the packaged class name. The constructor at `0x63b02864` resolves the original relocation cell `0x645aca74`, adds eight to the table header address and installs the resulting method table in the private object. Three original indexed BLs reach this constructor. The corrected index contains a 564-byte S9R entry at `0x63b02ee4` with zero incoming direct BLs. The stock class table supplies the method ownership.

The bounded replay enters the native method at `0x63b02ee4` and follows its first BL at `0x63b02eec` into the history update at `0x63d9a8bc`. The method loads the prepared state pointer from object +0xc. The history helper uses the input record at state +4 and ten 76-byte destination records beginning at state +0x50. The original reads and updates the head and count at state +0x348 and +0x34c. For the admitted heads 0–9 and counts 0–10, it writes `(head + 1) % 10`, selects that destination slot and writes `min(count + 1, 10)`.

The copy writes exactly these half-open byte ranges within the selected record: [0,1), [4,24), [28,36), [40,44), [48,76). The source marker at state +4 is copied verbatim, then cleared. The oracle checks all 4 KiB of the private state page and the complete write footprint, including untouched record padding and neighboring slots. Only the private state and stack are writable. Two byte patterns and raw markers 0, 1 and 255 cross each of the 110 head/count pairs. Each extraction yields 660 original stops, including 66 head wraps and 60 inputs already at capacity.

The first helper returns naturally to `0x63b02ef0`, where replay stops before subsequent processing. The parent frame is still active at that stop. Later providers, rectangle selection and the method's full return remain open, so this is one UNMAPPED → LOCATED change. The two neighboring typed slots `0x63d9a2a0` and `0x63d9aed0` were excluded because their bounded entry behavior is cleanup. E1952 already owns the distinct numerical scale helper `0x63d9aee2`.

## Reproduction

Save the two Python scripts together in `PACKET`. From the repository root, use Python with Unicorn 2.1.4 and Capstone 5.0.7, the fixed corrected SQLite index, and two independent packaged ILCE-6400 v2.00 extractions. Both ORIL inputs are 16,674,456 bytes with base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Membership defaults to merged `f7c96706`. The integration audit also checked `55d188ae`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Both receipts have SHA-256 `d3723e544db035723ee06cf2906ec1d17ef47fe5f439161fd887cdd4e64d210d`.

### verify.py

```python
"""Replay the stock ResultCalculator history-copy prefix on private records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START, STOP, TABLE = 0x63b02ee4, 0x63b02ef0, 0x645021f8
RANGES = ((START, STOP), (0x63d9a87a, 0x63d9a8d0), (0x63d98254, 0x63d982e0))
SELF, HISTORY, STACK = 0x14000000, 0x14001000, 0x14002000
SP = STACK + 2048
COPY = ((0, 1), (4, 24), (28, 36), (40, 44), (48, 76))


def stock(path):
    assert __debug__
    data = Path(path).read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == SHA
    return data


def verify(image):
    digest = sha256()
    cases = wraps = saturated = 0
    for head, count, presence, salt in product(range(10), range(11), (0, 1, 255), (0, 177)):
        guest = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in {lo & ~4095 for lo, _ in RANGES}:
            guest.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
            guest.mem_write(page, image[page-BASE:page-BASE+4096])
        guest.mem_map(SELF, 4096, u.UC_PROT_READ)
        guest.mem_map(HISTORY, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        guest.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        guest.mem_write(SELF, bytes(12) + HISTORY.to_bytes(4, "little"))
        before = bytearray((offset*131+offset//11+salt) & 255 for offset in range(4096))
        before[4] = presence
        pack_into("<II", before, 0x348, head, count)
        guest.mem_write(HISTORY, bytes(before))
        after = bytearray(before)
        next_head = (head+1) % 10
        row = 0x50 + 76*next_head
        for lo, hi in COPY:
            after[row+lo:row+hi] = before[4+lo:4+hi]
        after[4] = 0
        pack_into("<II", after, 0x348, next_head, min(count+1, 10))
        writes, callees = [], []

        def code(cpu, pc, size, _):
            assert any(lo <= pc < pc+size <= hi for lo,hi in RANGES), hex(pc)
            if pc in (0x63d9a8bc, 0x63d9a88e, 0x63d9a87a):
                callees.append((pc, cpu.reg_read(arm.UC_ARM_REG_R0)))

        def store(cpu, kind, addr, width, value, _):
            if SP-0x120 <= addr < addr+width <= SP:
                return
            assert HISTORY <= addr < addr+width <= HISTORY+0x350
            writes.append((addr-HISTORY, width))

        guest.hook_add(u.UC_HOOK_CODE, code)
        guest.hook_add(u.UC_HOOK_MEM_WRITE, store)
        guest.reg_write(arm.UC_ARM_REG_R0, SELF)
        guest.reg_write(arm.UC_ARM_REG_SP, SP)
        guest.emu_start(START|1, STOP, count=180)
        assert guest.reg_read(arm.UC_ARM_REG_PC) == STOP
        assert guest.reg_read(arm.UC_ARM_REG_SP) == SP-0x90
        assert guest.reg_read(arm.UC_ARM_REG_R4) == SELF
        assert callees == [(0x63d9a8bc,HISTORY),(0x63d9a88e,HISTORY+0x50),(0x63d9a87a,HISTORY+row)]
        assert bytes(guest.mem_read(HISTORY,len(after))) == after
        offsets = [i for addr, width in writes for i in range(addr,addr+width)]
        assert sorted(offsets) == sorted([4,*range(0x348,0x350),*(
            i for lo,hi in COPY for i in range(row+lo,row+hi))])
        digest.update(bytes(after))
        cases += 1
        wraps += next_head == 0
        saturated += count == 10
    return {"stock_sha256":SHA,"prefix_stops":cases,"slot_wraps":wraps,
            "full_count_inputs":saturated,"exact_after_images_sha256":digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(stock(sys.argv[1])), indent=2))
```

### membership.py

```python
"""Check typed stock provenance and fixed S9R denominator membership."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, START, TABLE, stock


def check(image, index, refs):
    def word(address):
        return unpack_from("<I", image, address-BASE)[0]

    typeinfo = 0x64561370
    name = b"N6Camera2FC3aed16ResultCalculatorE\x00"
    ptr = word(typeinfo+4)
    assert image[ptr-BASE:ptr-BASE+len(name)] == name
    assert (word(TABLE-8), word(TABLE-4), word(TABLE)) == (0, typeinfo, START|1)
    original_slot = 0x63b0286c + word(0x63b0287c) + word(0x63b02880)
    assert original_slot == 0x645aca74 and word(original_slot)+8 == TABLE
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    edges = ((0x63b01fe4,0x63b01fa2,0x63b02864),(0x63b0204e,0x63b01fa2,0x63b02864),
             (0x63b02234,0x63b02134,0x63b02864),(0x63b02eec,START,0x63d9a8bc))
    instructions = {site:("bl",f"#{callee:#x}") for site,_,callee in edges}
    instructions.update({
        0x63b02864:("ldr","r3, [pc, #0x14]"), 0x63b02866:("ldr","r2, [pc, #0x18]"),
        0x63b02868:("add","r3, pc"), 0x63b0286e:("ldr","r3, [r3, r2]"),
        0x63b02870:("adds","r3, #8"), 0x63b02872:("str","r3, [r0]"),
        0x63d9a898:("cmp","r3, #9"), 0x63d9a8b0:("cmp","r3, #0xa"),
        0x63d9a8cc:("strb","r3, [r4, #4]"),
    })
    for pc, expected in instructions.items():
        insn, = decoder.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        assert (insn.mnemonic,insn.op_str)==expected, (hex(pc), expected)

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(START,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(START,)).fetchall()==[
            (564,"code","prologue")]
        assert db.execute("SELECT site_va FROM call_edge WHERE callee_va=?",(START,)).fetchall()==[]
        for site, caller, callee in edges:
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",
                              (site,)).fetchall()==[(caller,callee,"bl")]

    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text = subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0)!=START for line in text.splitlines())
        hits = subprocess.run(["git","grep","-il",f"{START:x}",ref,"--",
                               "docs/evidence","docs/map/sources","docs/avcam-map"],capture_output=True)
        assert hits.returncode==1 and not hits.stdout and not hits.stderr
    print(f"Verified S9R {START:#x}, typed stock table, and four original BL sites.")


if __name__ == "__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("f7c96706",))
```

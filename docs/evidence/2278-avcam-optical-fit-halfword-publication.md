# E2278 — Optical-fit halfword publication

The original optical-fit caller at `0x637e0a4c` reaches `0x63cecad4` at both `0x637e0ba8` and `0x637e0c00`. The exact S9R index row spans 74 bytes. The original body occupies 54 bytes and ends with `pop.w` at `0x63cecb06`.

The function takes a table of five output pointers in r1. It checks slots 3, 1, 2, 4 and 0 in that order. If any pointer is zero, it performs no output stores. Otherwise it writes five halfwords in the same order. Their sources are entry SP+4, r3, entry SP, entry SP+8 and r2, respectively. Stores retain the low 16 bits. The direct replay checks disjoint destinations and a shared destination, for which slot 0's store is last. The architectural r0 value remains the incoming word when a guard exits at slot 3, 1 or 2. Once the function reaches the slot 4 load, r0 retains that slot's pointer, including zero at the slot 4 guard. This register behavior does not imply that the caller consumes a return value.

Two original caller suffixes execute through the publisher's native return. Both take the incoming word at SP+0x18, use the pointer table at SP+0x5c, and read the same source halfwords at SP+0x3c and SP+0x9c. Both take the low halfword of r4 for slot 4. The early suffix begins at `0x637e0b92` and supplies zeros to slots 0 and 3. The second begins at `0x637e0be8` and supplies the low halfwords of r5 and r6 to slots 0 and 3. E2239 identifies r6 as the original rounded second-fit vertex. This replay begins after the preceding calls and uses prepared frame and register values. Earlier calculations and publication after the verifier's return boundaries remain outside the proof.

Each stock extraction reproduces 192 direct native returns, 192 early suffixes ending at `0x637e0bac`, and 192 second-fit suffixes ending at `0x637e0c04`. Each set includes all 32 pointer masks, independent input words with changing low and nonzero upper halves, and disjoint and aliased output pointers. The verifier checks ordered stores, exact written bytes, surrounding memory, stack and preserved registers. Pointer records are word-aligned and separate from the output region. Supplied nonnull output pointers are halfword-aligned.

Only the exact publisher advances from UNMAPPED to SPEC_READY. The caller and the fit keep their existing evidence and grades. Membership verified both incoming BLs, the pointer gates, and absent prior exact-address or ledger entries at `68e4011a`, `633888a9`, and peer heads `c095888f`, `9b93b07e`, `c4b60cff`, `f0a92958`.

## Reproduction

Save both scripts under PACKET. Run from the repository root with Python assertions, Unicorn, Capstone and the corrected 58,144-row SQLite index. The two original ILCE-6400 v2.00 stock ORIL extracts are 16,674,456 bytes at base `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching receipt SHA-256 is `dbcc0f711d86f5a1249e01ffde358b144223eb68ac67dda0df4da50f64710991`.

### verify.py

```python
"""Check the original optical halfword publisher and its two caller suffixes."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
PUBLISH = 0x63cecad4
SUFFIX = ((0x637e0b92, 0x637e0bac), (0x637e0be8, 0x637e0c04))
DATA, STACK, END = 0x22900000, 0x22901000, 0x22902000
SP = STACK + 0x500
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
WRITES = (3, 1, 2, 4, 0)
GATES = (3, 1, 2, 4, 0)


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    return image


def verify(image):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    spans = ((PUBLISH, 0x63cecb0a), *SUFFIX)
    for page in {address & ~4095 for address, _ in spans}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (DATA, STACK):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    emitted = []
    seen = []
    digest = sha256()

    def code(cpu, pc, size, _):
        assert any(lo <= pc < pc+size <= hi for lo, hi in spans), hex(pc)
        if pc == PUBLISH:
            seen.append(tuple(cpu.reg_read(reg) for reg in REG[:4]))

    def read(cpu, access, address, size, value, _):
        assert (DATA <= address < address+size <= DATA+20 or
                SP-24 <= address < address+size <= SP+0xa0), hex(address)

    def write(cpu, access, address, size, value, _):
        if SP-24 <= address < address+size <= SP:
            return
        assert (DATA+0x100 <= address < address+size <= DATA+0x120 or
                SP <= address < address+size <= SP+12), hex(address)
        emitted.append((address, size, value & ((1 << (8*size))-1)))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ, read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)

    def run(kind, locations, vals):
        emitted.clear()
        seen.clear()
        data = bytearray([0xc7])*4096
        stack = bytearray([0x59])*4096
        table = DATA if kind == 0 else SP+0x5c
        parent = DATA+0xe0
        for i, dest in enumerate(locations):
            if kind == 0:
                pack_into("<I", data, 4*i, dest)
            else:
                pack_into("<I", stack, table-STACK+4*i, dest)
        a,b,c,d,e = vals
        args = [parent,table,a,b] + [0x11440000+i for i in range(4, 13)]
        writes = []
        if kind == 0:
            pack_into("<III", stack, SP-STACK, c,d,e)
            entry, stop = PUBLISH, END
        else:
            pack_into("<I", stack, SP-STACK+0x18, parent)
            pack_into("<H", stack, SP-STACK+0x3c, c & 0xffff)
            pack_into("<H", stack, SP-STACK+0x9c, b & 0xffff)
            args[4:7] = [e,a,d]
            a,b,c,d,e = (0 if kind == 1 else a & 0xffff), b & 0xffff, c & 0xffff, (0 if kind == 1 else d & 0xffff), e & 0xffff
            writes.extend([(SP,4,c),(SP+8,4,e),(SP+4,4,d)] if kind == 1
                          else [(SP,4,c),(SP+4,4,d),(SP+8,4,e)])
            entry, stop = SUFFIX[kind-1]
        r0 = parent
        for i in GATES:
            if i == 4:
                r0 = locations[4]
            if not locations[i]:
                break
        else:
            fields = (a,b,c,d,e)
            writes.extend((locations[i],2,fields[i]&0xffff) for i in WRITES)
        vm.mem_write(DATA, bytes(data))
        vm.mem_write(STACK, bytes(stack))
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END | 1)
        for reg, value in zip(REG, args):
            vm.reg_write(reg, value)
        vm.emu_start(entry | 1, stop, count=100)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop and vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert vm.reg_read(REG[0]) == r0
        assert [vm.reg_read(reg) for reg in REG[4:12]] == args[4:12]
        assert seen == [(parent,table,a,b)]
        assert emitted == writes, (emitted, writes)
        for address, size, value in writes:
            buf, base = (data,DATA) if address < STACK else (stack,STACK)
            buf[address-base:address-base+size] = value.to_bytes(size, "little")
        assert vm.mem_read(DATA, 4096) == data
        assert vm.mem_read(STACK, SP-STACK-24) == stack[:SP-STACK-24]
        assert vm.mem_read(SP, 4096-(SP-STACK)) == stack[SP-STACK:]
        digest.update(json.dumps([kind, locations, vals, emitted, r0]).encode())

    counts = [0,0,0]
    for kind, mask, salt, alias in product(range(3), range(32), (0,0x8000,0xffff), (False,True)):
        positions = [DATA+0x100+(0 if alias else 2*i) if mask & (1<<i) else 0 for i in range(5)]
        values = [(0x7340+i)*65536+((salt+203*i+i*i)&0xffff) for i in range(5)]
        run(kind, positions, values)
        counts[kind] += 1
    return dict(image=SHA, direct_returns=counts[0], early_suffixes=counts[1],
                second_fit_suffixes=counts[2], trace_sha256=digest.hexdigest())


if __name__ == "__main__":
    print(json.dumps(verify(stock(sys.argv[1])), sort_keys=True))
```

### membership.py

```python
"""Authenticate the publisher's two optical callers and exact index ownership."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, PUBLISH, SHA, stock

CALLER = 0x637e0a4c
EDGES = (0x637e0ba8, 0x637e0c00)


def check(image, index, refs):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(pc):
        instruction, = decoder.disasm(image[pc-BASE:pc-BASE+4], pc, 1)
        return instruction.mnemonic, instruction.op_str

    for site in EDGES:
        assert op(site) == ("bl", f"#{PUBLISH:#x}")
    assert op(0x63cecad4) == ("push.w", "{r4, r5, r6, r7, r8, lr}")
    assert op(0x63cecb06) == ("pop.w", "{r4, r5, r6, r7, r8, pc}")
    for site, source in ((0x63cecada,"ip"), (0x63cecade,"r8"), (0x63cecae2,"r7")):
        assert op(site) == ("ldrh.w", f"{source}, [sp, #{0x18+site-0x63cecada:#x}]")
    for site, register in ((0x63cecae6,"r6"), (0x63cecaea,"r5"), (0x63cecaee,"r4"),
                           (0x63cecaf2,"r0"), (0x63cecaf6,"r1")):
        assert op(site) == ("cbz", f"{register}, #0x63cecb06")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        assert owners.get(PUBLISH, "9R") == "9R"
        assert db.execute("select size,region,origins from function where va=?", (PUBLISH,)).fetchall() == [
            (74, "code", "prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (PUBLISH,)).fetchall() == [(site,CALLER,"bl") for site in EDGES]
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            ledger = subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"], text=True)
            assert all(int(str(json.loads(row)["va"]),0) != PUBLISH for row in ledger.splitlines())
        search = subprocess.run(["git","grep","-il",f"{PUBLISH:x}",ref,"--","docs/evidence","docs/map/sources",
                                 "docs/avcam-map"], capture_output=True,text=True)
        assert search.returncode == 1 and not search.stdout and not search.stderr
    print(json.dumps(dict(image=SHA, owner=f"{PUBLISH:#x}", index_size=74,
                          refs=refs, caller=f"{CALLER:#x}", native_bl=list(map(hex,EDGES))),sort_keys=True))


if __name__ == "__main__":
    check(stock(sys.argv[1]), sys.argv[2], sys.argv[3:] or ("68e4011a","633888a9"))
```

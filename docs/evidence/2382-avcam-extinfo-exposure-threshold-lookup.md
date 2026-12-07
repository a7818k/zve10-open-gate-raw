# E2382 — ExtInfo exposure threshold lookup

## Observed return

The ExtInfo routine at `0x63b9bd48` maps an unsigned 32-bit key to a 16-bit result. It selects the last of 41 stock rows whose threshold is at most the key. Keys at or above the final threshold (65535) select the final row. The index records one incoming call at `0x63b9cbc8`. The caller shares an upstream owner with the ExtInfo path in [E1898](1898-avcam-stock-exponent-and-exposure-factors.md).

The routine calls the four-instruction helper at `0x638604f8` to read a mode word. If that word equals 2 and the selected value is 180, the routine returns 170. Exactly one row contains 180, so this override applies to keys 4496 through 4559 inclusive. The raw image contains 3 at the mode slot. The tests stage six mode values in private emulator memory. The active mode on a physical camera and the units of the table remain unverified.

## Verification and grade

Each of two extractions of the stock ILCE-6400 2.00 updater produced 744 native returns. The 124 keys include values on and around every threshold and both unsigned extrema. The verifier checks the selected result, ordered table and mode reads, stack writes, restored stack pointer and preserved registers. It limits each execution to 500 instructions and checks all 24 parent instructions, four child instructions and both outcomes at all four conditional branches. The child executes from its original image bytes.

Count one S9R DECOMPILED to SPEC_READY transition for `0x63b9bd48`. At upstream `4c855a43` the row in the E7020 decompiled function ledger covered 23 of the 24 local instructions. The new credit applies only to the indexed 64-byte entry.

## Reproduction

Use Capstone 5.0.7 and Unicorn 2.1.4. Save the Python fence as `$PACKET/verify.py`. Supply the corrected Phase 0 index and separate copies of the extracted image. The verifier checks the 16,674,456-byte image SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` before emulation. Both input paths must reproduce the same receipt. The case digest is `d8b7abc91bd98829287a25db22547742698eb3dce1784a82066d0df923f15690`.

```sh
python -B "$PACKET/verify.py" "$INDEX" "$IMAGE_A" "$IMAGE_B"
```

```python
"""Verify the stock exposure-code threshold lookup and mode-two override."""
from bisect import bisect_right
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as a

BASE, SIZE = 0x635C6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, END, CHILD = 0x63B9BD48, 0x63B9BD7E, 0x638604F8
TABLE, MODE = 0x63E74918, 0x6453964C
STACK, STOP = 0x20001800, 0x30000000
REGS = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(12))
CALLEE = REGS[4:]
CANARY = tuple(0x2A200000 + i for i in range(8))
U32 = 0xFFFFFFFF


def check(path, callsite):
    image = path.read_bytes()
    assert len(image) == SIZE and hashlib.sha256(image).hexdigest() == SHA
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)

    def read_word(address):
        return struct.unpack_from("<I", image, address-BASE)[0]

    def decode(start, end):
        return tuple(md.disasm(image[start-BASE:end-BASE], start))

    parent = decode(ENTRY, END)
    child = decode(CHILD, CHILD+8)
    assert len(parent) == 24 and len(child) == 4
    assert parent[-1].address + parent[-1].size == END
    assert child[-1].mnemonic == "bx" and child[-1].op_str == "lr"
    for site, target in ((callsite, ENTRY), (0x63B9BD6C, CHILD)):
        i, = decode(site, site+4)
        assert i.mnemonic == "bl" and int(i.op_str.lstrip("#"), 16) == target

    assert read_word(0x63B9BD80) + 0x63B9BD56 == TABLE
    assert read_word(0x63B9BD84) + 0x63B9BD68 == TABLE
    assert read_word(0x63860500) + 0x638604FE == MODE
    assert read_word(MODE) == 3
    packed = struct.unpack_from("<82H", image, TABLE - BASE)
    keys, outputs = packed[::2], packed[1::2]
    assert keys[0] == 0 and keys[-1] == 65535
    assert [i for i, value in enumerate(outputs) if value == 180] == [5]
    assert keys[5:7] == (4496, 4560) and outputs[-1] == 65535
    assert all(x < y for x, y in zip(keys, keys[1:]))

    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (SIZE+4095) & ~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, image)
    vm.mem_map(STACK & ~4095, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(STOP, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
    instructions = {i.address for i in (*parent, *child)}
    trace, reads, writes = [], [], []

    def code(_cpu, pc, _size, _data):
        assert pc in instructions, hex(pc)
        trace.append(pc)

    def read(_cpu, _access, address, size, _value, _data):
        if not STACK-8 <= address < STACK:
            reads.append((address, size))

    def write(_cpu, _access, address, size, _value, _data):
        assert STACK-8 <= address and address+size <= STACK, hex(address)
        writes.append((address, size))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ, read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    snapshot = vm.context_save()
    coverage, edges = set(), set()
    received = hashlib.sha256()
    count = 0

    # Partition the u32 key domain by every inclusive table lower bound.
    test_keys = {0, 1, 65536, 0x80000000, U32}
    for key in keys:
        test_keys.update(k for k in (key-1, key, key+1) if 0 <= k <= U32)
    for mode, key in product((0, 1, 2, 3, 0x10002, U32), sorted(test_keys)):
        vm.context_restore(snapshot)
        vm.mem_write(MODE, struct.pack("<I", mode))
        for reg, value in zip(CALLEE, CANARY):
            vm.reg_write(reg, value)
        vm.reg_write(REGS[0], key)
        vm.reg_write(a.UC_ARM_REG_SP, STACK)
        vm.reg_write(a.UC_ARM_REG_LR, STOP | 1)
        trace.clear()
        reads.clear()
        writes.clear()
        vm.emu_start(ENTRY | 1, STOP, count=500)
        assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
        assert vm.reg_read(a.UC_ARM_REG_SP) == STACK
        assert tuple(vm.reg_read(reg) for reg in CALLEE) == CANARY
        assert writes == [(STACK-8, 4), (STACK-4, 4)]
        idx = bisect_right(keys, key) - 1
        selected = outputs[idx]
        expected = 170 if mode == 2 and selected == 180 else selected
        assert vm.reg_read(REGS[0]) == expected
        lookups = list(range(1, min(40, idx+1)+1))
        expected_reads = [item for i in lookups for item in
                          ((0x63B9BD80, 4), (TABLE+4*i, 2))]
        expected_reads += [(0x63B9BD84, 4), (TABLE+4*idx+2, 2), (0x63860500, 4), (MODE, 4)]
        assert reads == expected_reads, (reads, expected_reads)
        coverage.update(trace)
        edges.update(zip(trace, trace[1:]))
        received.update(struct.pack("<IIIII", mode, key, idx, selected, expected))
        count += 1
    assert coverage == instructions
    for site, outcomes in ((0x63B9BD5A, {0x63B9BD5C, 0x63B9BD62}),
                           (0x63B9BD60, {0x63B9BD4E, 0x63B9BD62}),
                           (0x63B9BD72, {0x63B9BD74, 0x63B9BD7A}),
                           (0x63B9BD76, {0x63B9BD78, 0x63B9BD7A})):
        assert {target for source, target in edges if source == site} == outcomes
    return dict(image_sha256=SHA, capstone=capstone.__version__, unicorn=u.__version__,
                parent_pcs=len(parent), child_pcs=len(child), table_rows=len(keys),
                emitted_pc_count=len(coverage), cases=count, key_count=len(test_keys),
                reached_original_callee=True, replay_sha256=received.hexdigest())


def main():
    index, a_path, b_path = map(Path, sys.argv[1:])
    assert a_path.resolve() != b_path.resolve()
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro", uri=True) as db:
        assert db.execute("select count(*) from function").fetchone() == (58_144,)
        assert db.execute("select value from meta where key='image_sha256'").fetchone() == (SHA,)
        assert db.execute("select size,origins from function where va=?", (ENTRY,)).fetchone() == (
            64, "prologue")
        calls = db.execute(
            "select site_va,caller_va from call_edge where callee_va=?", (ENTRY,)).fetchall()
        assert calls == [(0x63B9CBC8, 0x63B9CB60)]
    first, second = [check(path, calls[0][0]) for path in (a_path, b_path)]
    assert first == second
    print(json.dumps(first, indent=2))


if __name__ == "__main__":
    main()
```

## Lookup selection in the original caller

At `0x63b9cb60`, with the owning record's word at +0x6e8 equal to two, the original caller compares the unsigned key to the halfword at +0xd6e. A nonzero halfword caps the key at that value. Zero disables the cap. With the first stacked argument equal to two, the caller searches a separate 28-row stock table at `0x63e745da`. Stacked values one and three take the E2382 41-row lookup in this replay. The 28-row table selects 180 from key 4432 through 4559. The 41-row table first selects 180 at 4496. Both change 180 to 170 when the mode helper reads two.

Each stock extraction reached the common instruction at `0x63b9cbce` in 2,916 cases. The fixture stages owner fields, stacked arguments and the mode word. It checks the capped key in r6, the selected output in r7, the owner and mode reads, and the actual path into or around the 41-row lookup. The caller's later calculation and return remain open. This observation adds zero credits to E2382 or the previously DECOMPILED caller.

Save the following fence separately and run it once per extracted image with `python -B "$CALLER_VERIFIER" "$IMAGE"`. The case digest is `6e6dbf0c9fef551e674797d4b7b0ae49e894ef6be3657b5c229eff8dd61716c9`.

```python
"""Replay the two threshold tables from their original shared exposure caller."""
from bisect import bisect_right
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE, OWNER, HANDOFF = 0x635c6000, 0x63b9cb60, 0x63b9cbce
HELPER, MODE_HELPER, MODE = 0x63b9bd48, 0x638604f8, 0x6453964c
TABLES = ((0x63e74918, 41), (0x63e745da, 28))
OBJECT, STACK = 0x20000000, 0x20100800
R = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]
stock = Path(sys.argv[1]).read_bytes()
assert sha256(stock).hexdigest() == '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
tables = []
for address, count in TABLES:
    rows = [unpack_from('<HH', stock, address - BASE + 4*i) for i in range(count)]
    assert rows[0][0] == 0 and rows[-1] == (65535, 65535)
    assert all(previous[0] < following[0] for previous, following in zip(rows,rows[1:]))
    tables.append(rows)
vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
ranges=((OWNER,HANDOFF), (HELPER,0x63b9bd7e), (MODE_HELPER,0x63860500))
pages={p & ~4095 for p in (OWNER, HELPER, MODE_HELPER, MODE, *[v for v,n in TABLES])}
for page in pages:
    vm.mem_map(page,4096,u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(page,stock[page-BASE:page-BASE+4096])
vm.mem_map(OBJECT,4096,u.UC_PROT_READ)
vm.mem_map(STACK & ~4095,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
def code(_vm, pc, width, _):
    assert any(lo<=pc<pc+width<=hi for lo,hi in ranges), hex(pc)
    trace.add(pc)
def write(_vm, access, address, size, value, _):
    assert STACK-56 <= address < address+size <= STACK
def read(_vm,access,address,size,value,_):
    if OBJECT <= address < OBJECT+4096: seen_fields.append((address-OBJECT,size))
    if address==MODE: mode_reads.append(size)
vm.hook_add(u.UC_HOOK_CODE,code)
vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
vm.hook_add(u.UC_HOOK_MEM_READ,read)
snapshot=vm.context_save()
limits={0,1,65536,0xffffffff}
for tbl in tables:
    for threshold, _ in tbl:
        limits.update(i for i in (threshold-1,threshold,threshold+1) if 0 <= i <= 0xffffffff)
digest=sha256()
cases=0
for key, cap, form, mode in product(sorted(limits), (0,4496,65535), (1,2,3), (2,3)):
    vm.context_restore(snapshot)
    vm.mem_write(OBJECT+0x6e8,pack('<I',2))
    vm.mem_write(OBJECT+0xd6e,pack('<H',cap))
    vm.mem_write(MODE,pack('<I',mode))
    vm.mem_write(STACK,pack('<II',form,0))
    for reg, value in zip(R,[OBJECT,key,0,0]): vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,STACK)
    trace,seen_fields,mode_reads=set(),[],[]
    vm.emu_start(OWNER|1,HANDOFF,count=800)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and vm.reg_read(arm.UC_ARM_REG_SP)==STACK-48
    clamped=min(key,cap) if cap else key
    tbl=tables[int(form==2)]
    row=bisect_right([x for x,y in tbl],clamped)-1
    result=tbl[row][1]
    expected=170 if result==180 and mode==2 else result
    assert (HELPER in trace)==(form!=2) and MODE_HELPER in trace
    assert seen_fields==[(0x6e8,4),(0xd6e,2)] and mode_reads==[4]
    assert vm.reg_read(R[6])==clamped and vm.reg_read(R[7])==expected
    digest.update(pack('<6I',key,cap,form,mode,clamped,expected))
    cases+=1
print(json.dumps({'stock':sha256(stock).hexdigest(),'cases':cases,'at':hex(HANDOFF),'case_sha256':digest.hexdigest(),'grades':0},indent=2))
```

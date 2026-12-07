# E2405 — Metering state predicates and binary32 point publication

The stock metering code tests two different words in its shared record. It also publishes a pair of binary32 coordinates from either a prepared halfword pair or a pair of fixed fallback values. This replay verifies the two predicates independently and joins both publication windows to the stock `Camera::FC::PositionBase<float>` constructor and the original coordinate copy.

| Fixed S9R key | Native entry | Indexed size | Verified return |
| --- | --- | ---: | --- |
| `0x63d98528` | `0x63d98528` | 22 | Returns one exactly when the word at record +0 is two. |
| `0x63d9853e` | `0x63d9853e` | 24 | Returns one exactly when the word at record +0x74 is four. |
| `0x63763ce6` | `0x63763ce4` | 30 | Writes the incoming coordinate words at +4 and +8 and the original type table pointer at +0. Returns the destination pointer. |

## State inputs

Both functions call the stock getter at `0x63b00d68`, which resolves the metering record at `0x64166ed8`. The first function uses the getter for word +0. The second uses the address helper for +0x74. The comparisons use all 32 bits. Values with a matching low byte and a different high part therefore take the false path.

For each of 121 input pairs, the original caller window at `0x63b0309a` takes the supplied word in r5 and passes it through a stack local to the native writer for +0x74. The fixture supplies the record pointer in r7 and initializes word +0 separately. After the store, the verifier restores the initial CPU registers for each independent predicate call while preserving the record. Each function returns from direct entry and from every indexed BL site. This gives 242 returns for the first predicate and 484 for the second. The verifier checks the exact word read, the return value, and stack restoration.

## Coordinate publication

The corrected index starts its constructor row at the PUSH, two bytes after the first PC-relative load. All nine indexed BLs target the preceding native entry. The image resolves the slot at `0x645a4ab0` to the original type table header at `0x644fa558`. Its type name identifies the binary32 specialization. The constructor writes both coordinate bit patterns before writing the table pointer `0x644fa560`. The 100 direct returns cover finite positive and negative values, fractions and both signs of zero. The surrounding destination bytes retain their sentinels.

Two separate windows in `0x63b03974` reach the original point constructor and the original coordinate publisher.

- Starting at `0x63b039c4`, the caller reads the two prepared unsigned halfwords on its stack and converts each to binary32. Across 121 coordinate pairs it constructs the temporary point and copies its components to shared record +0x6c and +0x70.
- Starting at `0x63b039a2` with both state words used by the E2257 predicate set to a value other than two, the original branch selects the packaged pair (−640.0, −480.0). The same two shared fields receive those exact bits.

Both windows stop at `0x63b03a0a` before cleanup. The comparison checks all 144 shared-record bytes and both ordered four-byte writes. The prepared coordinate-producing method, the enclosing method's full return and any effect on a camera image remain open.

## Grade and provenance

All three fixed keys advance from UNMAPPED to SPEC_READY for the local contracts above. [E2257](2257-avcam-metering-state-and-record-initialization.md) used the constructor to initialize three zero positions and verified the separate predicate at `0x63d9851a`. [E2211](2211-avcam-eye-region-distance-selection.md) identified an incoming call to the second predicate while studying eye-region distances. [E2394](2394-avcam-frame-position-constructors.md) covers the halfword position types. Checks against upstream `4c855a43`, topic `a953a719` and the 19 open PR heads through #855 found no owning grade for the three keys. The pointer getter, the field accessors and the enclosing publication method receive no additional credit.

## Reproduction

Save the Python fence as `verify.py`. Set `IMAGE_A` and `IMAGE_B` to two stock ILCE-6400 2.00 extractions and `INDEX` to the corrected SQLite index. Run with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4.

```sh
python -B verify.py "$IMAGE_A" "$INDEX" > receipt-a.json
python -B verify.py "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

The image is 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index SHA-256 is `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The receipts have SHA-256 `6fd003cf996d28a2129ea61e4fb8dd488ea0fa44c113602c4107d3270c414471`.

## Executable verifier

```python
"""Check the stock metering predicates and typed binary32 position publication."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import sys

import capstone
import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
IMAGE_HASH = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_HASH = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
POINT, FIRST, FOURTH = 0x63763ce4, 0x63d98528, 0x63d9853e
GETTER, SINGLETON = 0x63b00d68, 0x64166ed8
ARG, SP, RETURN = 0x22000000, 0x23000800, 0x24000000
SLOT, VTABLE = 0x645a4ab0, 0x644fa558
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(12)]
INPUTS = (0, 1, 2, 3, 4, 5, 8, 0x102, 0x104, 0xffff0002, 0xffff0004)
PIXELS = (0, 1, 7, 319, 480, 640, 1080, 1920, 4096, 10480, 65535)


def run(image_path, index_path):
    raw = Path(image_path).read_bytes()
    index = Path(index_path)
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_HASH
    assert sha256(index.read_bytes()).hexdigest() == INDEX_HASH

    def word(address):
        return unpack_from("<I", raw, address - BASE)[0]

    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        for key, entry, size, count in ((FIRST, FIRST, 22, 1), (FOURTH, FOURTH, 24, 3),
                                        (POINT + 2, POINT, 30, 9)):
            assert db.execute("select size from function where va=?", (key,)).fetchall() == [(size,)]
            sites = db.execute("select site_va from call_edge where callee_va=?", (entry,)).fetchall()
            assert len(sites) == count
            for (site,) in sites:
                insn, = decoder.disasm(raw[site - BASE:site - BASE + 4], site)
                assert insn.mnemonic == "bl" and int(insn.op_str[1:], 16) == entry
        assert not db.execute("select va from function where va=?", (POINT,)).fetchall()
        assert not db.execute("select site_va from call_edge where callee_va=?", (POINT + 2,)).fetchall()
    assert word(0x63b00d70) + 0x63b00d6e == SINGLETON
    assert word(0x63763cfc) + 0x63763cec + word(0x63763d00) == SLOT
    assert word(SLOT) == VTABLE and word(VTABLE) == 0
    type_name = word(word(VTABLE + 4) + 4) - BASE
    assert raw[type_name:].startswith(b"N6Camera2FC12PositionBaseIfEE\0")
    table_pointer = VTABLE + 8
    ranges = (
        (POINT, 0x63763cfa), (FIRST, 0x63d98556), (GETTER, GETTER + 6),
        (0x63d9884e, 0x63d98852), (0x63d98872, 0x63d98878),
        (0x63d9887c, 0x63d9889e), (0x63d9851a, FIRST), (0x63d97fae, 0x63d97fb8),
        (0x63b0309a, 0x63b030a6), (0x63b039a2, 0x63b039ae),
        (0x63b039c4, 0x63b03a0a),
    )
    call_sites = (0x63b036a2, 0x63b0335c, 0x63d97e20, 0x63d9ac5a)
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    pages = {address & ~4095 for span in ranges for address in (span[0], span[1] - 1)}
    pages.update(site & ~4095 for site in call_sites)
    for page in pages:
        vm.mem_map(page, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        vm.mem_write(page, raw[page - BASE:page - BASE + 4096])
    for address in (SLOT, SINGLETON):
        page = address & ~4095
        rights = uc.UC_PROT_READ if address == SLOT else uc.UC_PROT_READ | uc.UC_PROT_WRITE
        vm.mem_map(page, 4096, rights)
        vm.mem_write(page, raw[page - BASE:page - BASE + 4096])
    vm.mem_map(ARG, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    vm.mem_map(SP & ~4095, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    vm.mem_map(RETURN, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    vm.reg_write(arm.UC_ARM_REG_C1_C0_2, vm.reg_read(arm.UC_ARM_REG_C1_C0_2) | (15 << 20))
    vm.reg_write(arm.UC_ARM_REG_FPEXC, 1 << 30)
    vm.reg_write(arm.UC_ARM_REG_FPSCR, 0)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
    context = vm.context_save()
    counts = Counter()
    digest = sha256()
    writes = []
    reads = []
    trace = []

    def on_code(_cpu, pc, size, _user):
        assert pc in call_sites or any(lo <= pc < pc + size <= hi for lo, hi in ranges), hex(pc)
        trace.append(pc)

    def on_write(_cpu, _access, address, size, value, _user):
        assert SP - 64 <= address < address + size <= SP + 128 or (
            SINGLETON <= address < address + size <= SINGLETON + 0x78
        ) or ARG <= address < address + size <= ARG + 12
        writes.append((address, size, value))

    def on_read(_cpu, _access, address, size, _value, _user):
        if SINGLETON <= address < SINGLETON + 0x78:
            reads.append((address, size))

    vm.hook_add(uc.UC_HOOK_CODE, on_code)
    vm.hook_add(uc.UC_HOOK_MEM_WRITE, on_write)
    vm.hook_add(uc.UC_HOOK_MEM_READ, on_read)

    def reset():
        vm.context_restore(context)
        vm.mem_write(SINGLETON, bytes([0x7a]) * 0x90)
        vm.mem_write(ARG, bytes([0x55]) * 32)
        vm.mem_write(SP - 0x100, bytes([0xa5]) * 512)

    def execute(start, stop):
        trace.clear()
        writes.clear()
        reads.clear()
        vm.emu_start(start | 1, stop, count=160)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP

    def record(label, values):
        counts[label] += 1
        digest.update(repr((label, values, trace, reads, writes)).encode())

    first_sites = (FIRST, 0x63b036a2)
    fourth_sites = (FOURTH, 0x63b0335c, 0x63d97e20, 0x63d9ac5a)
    for a, b in product(INPUTS, repeat=2):
        reset()
        vm.mem_write(SINGLETON, pack("<I", a))
        vm.reg_write(REGS[5], b)
        vm.reg_write(REGS[7], SINGLETON)
        execute(0x63b0309a, 0x63b030a6)
        assert writes == [(SP + 0x74, 4, b), (SINGLETON + 0x74, 4, b)]
        record("writer", (a, b))
        for start in first_sites + fourth_sites:
            first = start in first_sites
            entry = FIRST if first else FOURTH
            word_address = SINGLETON if first else SINGLETON + 0x74
            expected = int(a == 2) if first else int(b == 4)
            vm.context_restore(context)
            execute(start, RETURN if start == entry else start + 4)
            assert entry in trace and GETTER in trace and reads == [(word_address, 4)]
            assert vm.reg_read(REGS[0]) == expected
            assert all(SP - 8 <= address < address + size <= SP for address, size, _ in writes)
            record("first predicate" if first else "fourth predicate", (start, a, b, expected))

    def float_bits(value):
        return int.from_bytes(pack("<f", value), "little")

    direct = (-640.0, -480.0, -3.5, -0.0, 0.0, 0.125, 1.0, 319.5, 1920.0, 65535.0)
    for x, y in product(direct, repeat=2):
        reset()
        xx, yy = float_bits(x), float_bits(y)
        for reg, value in zip(REGS[:3], (ARG, xx, yy)):
            vm.reg_write(reg, value)
        execute(POINT, RETURN)
        assert vm.reg_read(REGS[0]) == ARG
        assert [w for w in writes if w[0] >= ARG and w[0] < ARG + 32] == [
            (ARG + 4, 4, xx), (ARG + 8, 4, yy), (ARG, 4, table_pointer)]
        assert bytes(vm.mem_read(ARG, 32)) == pack("<III", table_pointer, xx, yy) + bytes([0x55]) * 20
        record("binary32 constructor", (xx, yy))

    for default, x, y in [(True, 0, 0)] + [(False, x, y) for x, y in product(PIXELS, repeat=2)]:
        reset()
        before = bytearray(vm.mem_read(SINGLETON, 0x90))
        if default:
            start, temp, xx, yy = 0x63b039a2, SP + 4, float_bits(-640.0), float_bits(-480.0)
        else:
            start, temp = 0x63b039c4, SP + 0x10
            vm.reg_write(REGS[4], SINGLETON)
            vm.mem_write(SP + 0x1c, pack("<HH", x, y))
            xx, yy = float_bits(x), float_bits(y)
        execute(start, 0x63b03a0a)
        assert POINT in trace and 0x63d98872 in trace and 0x63d97fae in trace
        assert bytes(vm.mem_read(temp, 12)) == pack("<III", table_pointer, xx, yy)
        assert [w for w in writes if SINGLETON <= w[0] < SINGLETON + 0x90] == [
            (SINGLETON + 0x6c, 4, xx), (SINGLETON + 0x70, 4, yy)]
        before[0x6c:0x74] = pack("<II", xx, yy)
        assert bytes(vm.mem_read(SINGLETON, len(before))) == before
        record("default publication" if default else "coordinate publication", (x, y, xx, yy))

    print(json.dumps(dict(image=IMAGE_HASH, index=INDEX_HASH, unicorn=uc.__version__,
                          capstone=capstone.__version__, cases=counts, digest=digest.hexdigest()), indent=2))


if __name__ == "__main__":
    run(*sys.argv[1:])
```

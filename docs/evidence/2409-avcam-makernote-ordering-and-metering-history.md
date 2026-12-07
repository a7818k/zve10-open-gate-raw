# E2409 — MakerNote record ordering and metering-history assignment

Two stock photo metadata callers reference `FC/Alg/fc_alg_exif_makernote.cpp` and the MakerNote size format. Their tail calls at `0x63b094a0` and `0x63b09584` enter `0x63b00868`. Its BL at `0x63b00a16` reaches the three-record preparation at `0x63b0045c`. This replay starts at that preparation entry, checks its input bank selection and follows the original ordering call to its return. A separate replay verifies the typed assignment used by the metering-history caller in [E2212](2212-avcam-aed-result-calculator-metering-history.md) and [E2255](2255-avcam-metering-history-record-projections.md).

## MakerNote ordering and record exchange

The native producer reads an active-bank byte and selects a record bank with stride 0x244. It copies records into three 28-byte stack slots, passes the count at bank +0xe8 to the ordering function, and continues at `0x63b004c4`. The stock ordering routine compares the unsigned word at each record's +4. For counts 0–3, 312 caller replays covered both selected banks and every combination of five key values, including duplicates and high-bit values. On return the records were in ascending unsigned order. Each field tuple identified by the verifier appeared exactly as often in the output as in the input. The proof assigns no ordering guarantee to equal-key records.

The native exchange at `0x63d982e0` swaps the fields in two 28-byte records. These are two words at +0 and +4, five halfwords at +8 through +16, a byte at +18, a word at +20 and a byte at +24 (decimal offsets). Across 48 direct returns, the verifier compares those fields under disjoint and same-record calls. It checks the widths and order of the stores in both directions, restoration of r4–r11 and SP, and the surrounding memory. Bytes +19 and +25–27 are alignment bytes outside the field tuple. The parser and writer for the eventual image metadata remain outside this replay.

## Metering-history assignment

The assignment has a native entry at `0x63d9825e` and a fixed-index key at `0x63d98260`. The preceding MOV is part of the original call target. The wrapper at `0x63d982d4` calls that entry at `0x63d982d8`; the history path reaches the wrapper at `0x63d9a886`. In the 72-byte record the assignment copies byte ranges [0,20), [24,32), [36,40), and [44,72). It preserves the destination's three embedded point-table words at +20, +32 and +40. For each embedded point it calls the original halfword copy on the two coordinate fields. The separate initialization path at `0x63d98146` places a typed point at each of these three offsets.

Across 48 direct and 48 wrapper returns, the verifier checks the 18 ordered stores, all 256 bytes in the fixture, the three original nested call arguments, the returned destination pointer, and restoration of the stack pointer and r4–r11. The fixtures include self-assignment and disjoint records. E2212 and E2255 exercised the assignment while grading their own callers.

## Attribution

| Function | Fixed key | Indexed bytes | Grade |
| --- | --- | ---: | --- |
| MakerNote record exchange | `0x63d982e0` | 52 | UNMAPPED → SPEC_READY |
| Metering-history assignment | `0x63d98260` | 116 | UNMAPPED → SPEC_READY |
| Ordering routine, native entry `0x63b00340` | `0x63b00342` | 284 | Existing E7020 DECOMPILED retained |

The existing E7027 preparation and E7001 assignment wrapper retain their grades. The fixed-index and manual-credit audit covered upstream `4c855a43`, topic `87dc0c93`, and 20 open upstream heads through #856. The shared comparator and point-copy leaves receive no new grade. General ordering beyond this producer's three records and downstream photographic use remain open.

## Reproduction

Save the Python fence below as `verify.py`. Set `IMAGE_A` and `IMAGE_B` to independent stock ILCE-6400 2.00 extractions and `INDEX` to the corrected SQLite index. Run with Python assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4.

```sh
python -B verify.py "$IMAGE_A" "$INDEX" > receipt-a.json
python -B verify.py "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

The image is 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The index SHA-256 is `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. Both receipts have SHA-256 `a51c838176d7a6fe82adced742a64d0c102683a01d2ce60587fbfab965e7a4f7`.

## Executable verifier

```python
"""Replay fixed-size photographic record ordering and metering history assignment."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

import capstone
import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
PACKER, ORDER, SWAP = 0x63b0045c, 0x63b00340, 0x63d982e0
ASSIGN, WRAPPER, COORDS = 0x63d9825e, 0x63d982d4, 0x63d98254
BANK, BANK_NUMBER = 0x643b66f4, 0x64499b65
DATA, STACK, RETURN = 0x21000000, 0x22000900, 0x23000000
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(12)]
SAVED = [0x55440000 + i for i in range(4, 12)]


def row(key, label):
    block = bytearray((label * 19 + i * 3) % 256 for i in range(28))
    pack_into("<II", block, 0, label, key)
    return bytes(block)


def fields(record):
    # The semantic fields exclude alignment bytes at +19 and +25..27.
    return bytes(record[:19] + record[20:25])


def run(image_path, index_path):
    image = Path(image_path).read_bytes()
    index = Path(index_path)
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA
    assert sha256(index.read_bytes()).hexdigest() == INDEX_SHA

    def word(address):
        return unpack_from("<I", image, address - BASE)[0]

    assert word(0x63b00544) + 0x63b00464 == BANK_NUMBER
    assert word(0x63b00548) + 0x63b004b4 == BANK
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        for site, target in ((0x63b00a16, PACKER), (0x63b094a0, 0x63b00868),
                             (0x63b09584, 0x63b00868), (0x63d9a886, WRAPPER)):
            op, = decoder.disasm(image[site - BASE:site - BASE + 4], site)
            assert op.mnemonic in ("bl", "b.w") and int(op.op_str[1:], 16) == target
        for text_va, prefix in ((0x63f7010f, b"FC/Alg/fc_alg_exif_makernote.cpp"),
                                (0x63f70147, b"FC MakerNote address: ")):
            assert image[text_va - BASE:].startswith(prefix)
        for key, size in ((SWAP, 52), (ASSIGN + 2, 116), (ORDER + 2, 284)):
            assert db.execute("select size from function where va=?", (key,)).fetchone() == (size,)
        for start in (ASSIGN, ORDER):
            assert not db.execute("select va from function where va=?", (start,)).fetchall()
            assert not db.execute("select site_va from call_edge where callee_va=?", (start + 2,)).fetchall()
        for start, sites in ((SWAP, (0x63b003aa,0x63b003b8,0x63b00402,0x63b00448)),
                             (ASSIGN, (0x63d982d8,)), (ORDER, (0x63b003e0,0x63b0042a,0x63b004c0))):
            observed = db.execute("select site_va from call_edge where callee_va=? order by site_va", (start,)).fetchall()
            assert observed == [(site,) for site in sites]
            for site in sites:
                op, = decoder.disasm(image[site - BASE:site - BASE + 4], site)
                assert op.mnemonic == "bl" and int(op.op_str[1:], 16) == start

    code = ((PACKER, 0x63b004c4), (ORDER, 0x63b00456), (0x63d98024, 0x63d9802e),
            (0x63d98038, 0x63d98080), (COORDS, 0x63d98314))
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    for page in {a & ~4095 for lo, hi in code for a in (lo, hi-1)}:
        vm.mem_map(page, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for addr in (BANK, BANK_NUMBER):
        page = addr & ~4095
        vm.mem_map(page, 4096, uc.UC_PROT_READ)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(DATA, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    vm.mem_map(STACK & ~4095, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    vm.mem_map(RETURN, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    for reg, value in zip(REGS[4:], SAVED):
        vm.reg_write(reg, value)
    vm.reg_write(arm.UC_ARM_REG_SP, STACK)
    vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
    initial = vm.context_save()
    calls, writes = [], []
    counts = Counter()
    digest = sha256()

    def instruction(cpu, pc, size, _user):
        assert any(lo <= pc < pc+size <= hi for lo,hi in code), hex(pc)
        if pc in (SWAP, ASSIGN, COORDS, ORDER):
            calls.append((pc, cpu.reg_read(REGS[0]), cpu.reg_read(REGS[1])))

    def on_write(_cpu, _access, address, size, value, _user):
        if STACK - 640 <= address < address + size <= STACK:
            return
        assert DATA <= address < address + size <= DATA + 256
        writes.append((address,size,value))

    vm.hook_add(uc.UC_HOOK_CODE, instruction)
    vm.hook_add(uc.UC_HOOK_MEM_WRITE, on_write)

    def reset():
        vm.context_restore(initial)
        vm.mem_write(STACK - 640, bytes([0xa5]) * 640)
        vm.mem_write(DATA, bytes([0x6b]) * 256)
        calls.clear()
        writes.clear()

    def execute(start, stop):
        vm.emu_start(start | 1, stop, count=3000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop
        if stop == RETURN:
            assert vm.reg_read(arm.UC_ARM_REG_SP) == STACK
            assert [vm.reg_read(r) for r in REGS[4:]] == SAVED

    def record(group, result):
        counts[group] += 1
        digest.update(repr((group,result,calls,writes)).encode())

    # Normal three-slot photographic producer, from its entry to the returned ordering BL.
    for bank_no in (0, 1):
        area = BANK + 0x244 * bank_no
        for count in range(4):
            for keys in product((0, 1, 15, 0x80000000, 0xffffffff), repeat=count):
                reset()
                originals = [row(key, i+1) for i,key in enumerate(keys)]
                vm.mem_write(BANK_NUMBER, bytes([bank_no]))
                vm.mem_write(area + 0xe8, bytes([count]))
                vm.mem_write(area + 0x94, b"".join(originals).ljust(84, b"\x91"))
                execute(PACKER, 0x63b004c4)
                frame = STACK - 112
                assert vm.reg_read(arm.UC_ARM_REG_SP) == frame
                assert [call for call in calls if call[0] == ORDER] == [(ORDER, frame, count)]
                result = [bytes(vm.mem_read(frame + i*28, 28)) for i in range(count)]
                assert [unpack_from("<I", r, 4)[0] for r in result] == sorted(keys)
                assert sorted(fields(r) for r in result) == sorted(fields(r) for r in originals)
                assert not writes
                record("caller ordering", (bank_no,keys,result))

    for offset in (0, 32, 64):
        for first, second in product((0, 1, 17, 0xffffffff), repeat=2):
            reset()
            left, right = DATA, DATA + offset
            vm.mem_write(left, row(first, 1))
            vm.mem_write(right, row(second, 2))
            before = bytes(vm.mem_read(DATA, 256))
            vm.reg_write(REGS[0], left)
            vm.reg_write(REGS[1], right)
            execute(SWAP, RETURN)
            after = bytes(vm.mem_read(DATA, 256))
            assert fields(after[:28]) == fields(before[offset:offset+28])
            assert fields(after[offset:offset+28]) == fields(before[:28])
            # Check store widths for both records, and compare the separately defined fields above.
            stores = []
            for target_record in (left, right):
                stores.extend((target_record + off, 4) for off in range(0, 24, 4))
                stores.append((target_record + 24, 1))
            assert [(address, size) for address, size, _ in writes] == stores
            allowed = set(range(25)) | set(range(offset,offset+25))
            assert all(after[i] == before[i] for i in range(256) if i not in allowed)
            assert all(set(range(address-DATA,address-DATA+size)) <= allowed for address,size,_ in writes)
            record("record exchange", (offset,first,second,after))

    # The history assignment preserves the three embedded point table pointers.
    for entry, offset, salt in product((ASSIGN, WRAPPER), (0, 80, 128), range(16)):
        reset()
        dest, source = DATA, DATA + offset
        image_data = bytes((i * (2*salt+3) + 19*salt + (i >> 4)) & 255 for i in range(256))
        vm.mem_write(DATA, image_data)
        vm.reg_write(REGS[0], dest)
        vm.reg_write(REGS[1], source)
        execute(entry, RETURN)
        assert vm.reg_read(REGS[0]) == dest
        expected = bytearray(image_data)
        for lo, hi in ((0,20),(24,32),(36,40),(44,72)):
            expected[lo:hi] = image_data[offset+lo:offset+hi]
        assert bytes(vm.mem_read(DATA, 256)) == expected
        assert [(pair[1]-dest, pair[2]-source) for pair in calls if pair[0] == COORDS] == [
            (20,20), (32,32), (40,40)]
        assignment_stores = ((0,4), (4,4), (8,4), (12,4), (16,4),
                             (24,2), (26,2), (28,4), (36,2), (38,2), (44,2), (46,2),
                             (48,4), (52,4), (56,4), (60,4), (64,4), (68,4))
        assert [(address-DATA,size) for address,size,_ in writes] == list(assignment_stores)
        target = {i for address,size,_ in writes for i in range(address-DATA,address-DATA+size)}
        assert target == set(range(72)) - set(range(20,24)) - set(range(32,36)) - set(range(40,44))
        record("history assignment" if entry == ASSIGN else "history wrapper", (offset,salt))
    print(json.dumps(dict(image=IMAGE_SHA,index=INDEX_SHA,unicorn=uc.__version__,
                          capstone=capstone.__version__,cases=counts,case_sha256=digest.hexdigest()),indent=2))


if __name__ == "__main__":
    run(*sys.argv[1:])
```

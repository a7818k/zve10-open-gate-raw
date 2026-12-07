# E2383 — Color-grid preset publication and nine-word matrix copy

The stock ILCE-6400 2.00 firmware publishes an optional 78-byte color-grid record with its dimensions. A separate helper copies nine color-matrix words. Both contracts cover the original code from its caller-targeted entry through its return.

| S9R index key | Native entry | Verified behavior per extraction |
| --- | --- | --- |
| `0x63d91ffc` (64 indexed bytes) | `0x63d91ffc` | 2,048 returns, 25 local instructions, both outcomes of the optional-payload branch |
| `0x63d9209a` (56 indexed bytes) | `0x63d92094` | 608 returns, 24 local instructions, nine ordered 32-bit stores in every case |

## Color-grid record

The caller at `0x63aea2ec` targets the publisher. It obtains the destination from `[[r1 + 0x34] + 0x20]` and the optional payload from `[[r0 + 0x0c] + 0x48]`. Destination byte zero records whether the payload pointer is nonzero. The original copy helper copies 78 bytes to offset +6 when the payload exists. With a null pointer those bytes keep their previous contents. Byte +1 keeps its previous value in both cases.

The E2162 selector reads the preset byte, converts 3 to 0 and stores the normalized value. Preset 1 yields 352 × 240, presets 2, 5 and 6 yield 384 × 208, and all other values yield 320 × 240. The publisher stores width at +2 and height at +4, and returns their packed value with width in the low halfword. Fixtures vary all 256 input bytes, payload presence and four source alignments. The destination is aligned and disjoint from its source. Actual preset selection and downstream sensor behavior remain open.

## Color-matrix copy

Three original callers target `0x63d92094`. Its first two instructions read the first source word and calculate the second-row address before the indexed push at +6. The function copies nine 32-bit lanes from r1 to r0 in ascending order and returns the original r0. It reads each lane before storing it. A destination one word above the source therefore repeats the first word through the output. The verifier compares the complete data page against a forward-copy reference and checks all nine store addresses, widths and their order. It covers 32 different matrices at every aligned source-to-destination displacement from −36 through +36 bytes, including both disjoint limits and exact aliasing. Unaligned matrix records are outside the tested inputs.

## Credit attribution

Advance two S9R entries from UNMAPPED to SPEC_READY. Previous grades are inferred from the outstanding shard counts, address ledgers and manual credit history. E2065 names the publisher only as the exclusive end of a different routine. E1805 and E1834 credit parent routines that use the copy. Neither the true copy entry nor the publisher already receives a credit there.

The preceding index row at `0x63d92072` nominally extends across six bytes of the copy. Its earlier ledger credits only the 15 instructions from `0x63d9206e` through the return at `0x63d92092`. The verifier checks the exact hash of that body. The copy starts at the next instruction. On the publisher side the next routine starts at `0x63d9203a`, immediately after the publisher's return. Index sizes identify the rows and the stock return instructions delimit their executed bodies. The two credits belong to `0x63d91ffc` and `0x63d9209a` only. The audit covered main `4c855a43` and the proposed changes in open PRs #836 through #847 and #849.

## Reproduction

Use Capstone 5.0.7 and Unicorn 2.1.4 with assertions enabled. Save the Python fence to a local file and run it from the repository root with each extracted stock image and the corrected Phase 0 index. The verifier pins both inputs by SHA-256 and runs only listed native code in sparse memory. It enforces a 2,000-instruction budget per call, checks the return PC and register preservation, and bounds writes to the private records, stack and one preset byte. Unmapped accesses fail the run. The experiments use no device or modeled callee.

```sh
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_A" "$INDEX" > "$RECEIPT_A"
PYTHONPATH=. python -B "$VERIFIER" "$IMAGE_B" "$INDEX" > "$RECEIPT_B"
cmp "$RECEIPT_A" "$RECEIPT_B"
```

Both independently extracted, byte-identical images produced receipt SHA-256 `f7c3b4fcc9a6b4850fabdf3fe74494a3a3e9283e4c10751a03c6cae1e5d421f7`.

```python
"""Replay two ordinary color-record functions in a firmware-only address space."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import capstone
import unicorn as uc
from unicorn import arm_const as arm

from tools.research.avcam_leaf_specs import Index

BASE = 0x635c6000
STOCK = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
GRID, MATRIX, MATRIX_KEY = 0x63d91ffc, 0x63d92094, 0x63d9209a
RAW, NORMALIZED = 0x6449a9da, 0x6449a9d0
DATA, STACK, RETURN = 0x20000000, 0x20100000, 0x20200000
SP = STACK + 0x800
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
GRID_CODE = ((GRID, 0x63d9203a), (0x63d91f40, 0x63d91f50),
             (0x63d91f56, 0x63d91f72), (0x63b37edc, 0x63b37efc),
             (0x63ab8098, 0x63ab82d8))
MATRIX_CODE = ((MATRIX, 0x63d920cc),)


class Replay:
    def __init__(self, stock, ranges):
        self.cpu = vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        stock_pages = {page for start, end in ranges for page in
                       range(start & ~0xfff, ((end - 1) & ~0xfff) + 0x1000, 0x1000)}
        for page in stock_pages:
            vm.mem_map(page, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
            vm.mem_write(page, stock[page - BASE:page - BASE + 0x1000])
        for page in (DATA, STACK, RAW & ~0xfff):
            vm.mem_map(page, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)

        def code(vm, pc, size, _data):
            assert any(start <= pc < pc + size <= end for start, end in ranges), hex(pc)
            self.trace.append(pc)

        def write(_vm, _access, address, size, _value, _data):
            assert (DATA <= address < address + size <= DATA + 0x1000 or
                    SP - 64 <= address < address + size <= SP or
                    (address, size) == (NORMALIZED, 1)), hex(address)
            self.writes.append((address, size))

        vm.hook_add(uc.UC_HOOK_CODE, code)
        vm.hook_add(uc.UC_HOOK_MEM_WRITE, write)

    def call(self, entry, arguments, data, expected_r0, raw=0):
        vm = self.cpu
        vm.mem_write(DATA, bytes(data))
        vm.mem_write(STACK, bytes([0x5a]) * 0x1000)
        vm.mem_write(RAW & ~0xfff, bytes([0xa6]) * 0x1000)
        vm.mem_write(RAW, bytes([raw]))
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        for i, reg in enumerate(R):
            vm.reg_write(reg, arguments[i] if i < len(arguments) else 0x55aa0000 | i)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        self.trace, self.writes = [], []
        vm.emu_start(entry | 1, RETURN, count=2000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert all(vm.reg_read(R[i]) == 0x55aa0000 | i for i in range(4, 12))
        assert vm.reg_read(R[0]) == expected_r0
        return bytes(vm.mem_read(DATA, 0x1000))


def grid_cases(stock):
    replay = Replay(stock, GRID_CODE)
    visits, edges, rows = set(), set(), []
    src_obj, dst_obj, src_info, dst_info, dst = (0, 0x100, 0x200, 0x300, 0x400)
    for raw, source_present, alignment in product(range(256), (False, True), range(4)):
        source = 0x600 + alignment
        data = bytearray([0xe2]) * 0x1000
        for slot, value in ((src_obj + 0xc, src_info), (dst_obj + 0x34, dst_info),
                            (dst_info + 0x20, dst)):
            data[slot:slot+4] = pack("<I", DATA + value)
        data[src_info + 0x48:src_info + 0x4c] = pack("<I", DATA + source if source_present else 0)
        payload = bytes((raw + 31*i + alignment) & 255 for i in range(78))
        data[source:source + 78] = payload
        expected = bytearray(data)
        expected[dst] = int(source_present)
        normalized = 0 if raw == 3 else raw
        width, height = {1: (352, 240), 2: (384, 208), 5: (384, 208), 6: (384, 208)}.get(
            normalized, (320, 240))
        expected[dst + 2:dst + 6] = pack("<2H", width, height)
        if source_present:
            expected[dst + 6:dst + 84] = payload
        assert replay.call(GRID, [DATA + src_obj, DATA + dst_obj], data, width | height << 16, raw) == expected
        selector_page = bytearray([0xa6]) * 0x1000
        selector_page[RAW & 0xfff] = raw
        selector_page[NORMALIZED & 0xfff] = normalized
        assert replay.cpu.mem_read(RAW & ~0xfff, 0x1000) == selector_page
        assert replay.trace.count(0x63d91f40) == 1
        assert replay.trace.count(0x63ab8098) == int(source_present)
        local = [pc for pc in replay.trace if GRID <= pc < 0x63d9203a]
        visits.update(local)
        edges.update(zip(local, local[1:]))
        rows.append([raw, source_present, alignment, width, height, len(replay.trace)])
    assert (0x63d92008, 0x63d9200a) in edges and (0x63d92008, 0x63d9201e) in edges
    return rows, visits


def matrix_cases(stock):
    replay = Replay(stock, MATRIX_CODE)
    visits, rows = set(), []
    for seed, word_offset in product(range(32), range(-9, 10)):
        source = 0x400
        dst = source + 4 * word_offset
        lanes = [(0x9e3779b1 * (i+1) * (seed+1)) & 0xffffffff for i in range(9)]
        data = bytearray([0x5b]) * 0x1000
        data[source:source + 36] = pack("<9I", *lanes)
        expected = bytearray(data)
        for lane in range(0, 36, 4):
            expected[dst + lane:dst + lane + 4] = expected[source + lane:source + lane + 4]
        assert replay.call(MATRIX, [DATA + dst, DATA + source], data, DATA + dst) == expected
        assert [(address, size) for address, size in replay.writes if DATA <= address < DATA + 0x1000] == [
            (DATA + dst + 4*i, 4) for i in range(9)]
        visits.update(replay.trace)
        rows.append([seed, word_offset, len(replay.trace)])
    return rows, visits


def main():
    image_path, database = map(Path, sys.argv[1:])
    stock = image_path.read_bytes()
    assert len(stock) == 16674456 and sha256(stock).hexdigest() == STOCK
    assert sha256(database.read_bytes()).hexdigest() == INDEX_SHA
    index = Index(database)
    assert index.rows[GRID] == (64, "code", "prologue") and index.shard(GRID) == "9R"
    assert index.rows[MATRIX_KEY] == (56, "code", "prologue") and index.shard(MATRIX_KEY) == "9R"
    assert MATRIX not in index.rows
    assert index.rows[0x63d92072] == (40, "code", "prologue")
    prior_body = stock[0x63d9206e - BASE:MATRIX - BASE]
    assert sha256(prior_body).hexdigest() == "b2fba13e80b855bc5343f32cdda599a2ffdab0d5719db4222627a71a0f382bc3"

    assert (0x63aea2ec, 0x63ae9e98) in index.callers[GRID]
    assert (0x63d921aa, 0x63d92154) in index.callers[MATRIX]
    assert (0x63d92260, 0x63d921b4) in index.callers[MATRIX]
    assert (0x63d922be, 0x63d9226a) in index.callers[MATRIX]
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    evidence = {}
    for address, end, run in ((GRID, 0x63d9203a, grid_cases), (MATRIX, 0x63d920cc, matrix_cases)):
        text = stock[address - BASE:end - BASE]
        required = {i.address for i in decoder.disasm(text, address)}
        instructions = list(decoder.disasm(text, address))
        assert sum(i.size for i in instructions) == len(text)
        assert instructions[-1].mnemonic == "pop" and "pc" in instructions[-1].op_str
        cases, visits = run(stock)
        assert visits == required, (required - visits, visits - required)
        evidence[hex(address)] = {"whole_returns": len(cases), "local_instructions": len(visits),
                                  "body_sha256": sha256(text).hexdigest(),
                                  "case_sha256": sha256(json.dumps(cases).encode()).hexdigest()}
    print(json.dumps({"stock_sha256": STOCK, "index_sha256": INDEX_SHA,
                      "unicorn": uc.__version__, "capstone": capstone.__version__,
                      "functions": evidence}, indent=2))


if __name__ == "__main__":
    main()
```

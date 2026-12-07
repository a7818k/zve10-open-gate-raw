# E2443 — Rectangle update history for centers and extents

The evidence supports **DECOMPILED → SPEC_READY** for S9R key `0x63da2b0c`. The stock native entry is `0x63da2b0a`. Its initial comparison supplies flags across the indexed prologue. The corrected 88-byte index interval extends past the native return at `0x63da2b4a` into a separate following method. The replay credits the receiver through its actual return.

The receiver compares the first and second measurement in r1 and r2. It updates a signed history counter through r3, subject to the supplied nonnegative cap on the stack. On an increase, it discards positive history and decrements toward the negative cap. On a decrease, it discards negative history and increments toward the positive cap. Equal measurements preserve the counter. Strictly inside the cap interval, the original returns the second measurement. At or beyond either cap, it returns the first measurement. When the cap is reached or exceeded, a flag supplied on the stack clears the counter before the final store. With zero cap the original always returns the first measurement and still applies the flag. The routine always stores the resulting history word.

The original caller window at `0x63da2bd0` selects a slot in the object and computes doubled X and Y centers from two rectangular records. It calls the receiver at `0x63da2c2a` and `0x63da2c46` with flag clear and the center cap handed off by E2442. The calls at `0x63da2c60` and `0x63da2c78` use the corresponding widths and heights, a separately supplied cap and flag set. This verifies why the original uses different reset semantics for center and extent comparisons. At `0x63da2c7c` the four outputs reside in caller SP+0x14, r11, r7 and r0 respectively. The replay stops there before the caller derives the new rectangle origin.

Fixtures supply two positive-area rectangles wholly inside a 640×480, 1440×960 or 6000×4000 canvas. They cover all four original slots, increase/decrease/equality for each dimension, center caps 0, 4, 7 and 14 reproduced in E2442, and ordinary extent caps 13 and 19. History spans just inside, at and just beyond the current cap, including sign changes and cleared counters. The earlier caller setup, the cap, and prior history are prepared as inputs. No temporal control or live focus behavior is inferred.

Each stock extraction produced 1,296 original caller-window paths and 5,184 complete receiver returns. The verifier checks all four original incoming argument sets, return PCs, return registers, restored SP and callee-saved registers, ordered history stores and every byte of the guarded object. All 30 local instructions and both outcomes of five conditional branches occur in the traces. The longest path contains 133 instructions against a 200-instruction cap.

## Prior credit

Upstream `2ed05404`, merged baseline `b466cc5d`, and photographic topic `1c83d8e0` all carry the same E7020 DECOMPILED record in `docs/avcam-map/linked-decompiled-functions-2.jsonl`. Ownership searches for the prologue, native entry and their Thumb forms found no higher credit. The four BLs target the receiver from the already separately credited owner `0x63da2b64`. E2442 grades the step selector `0x63da2ac4` and stops before the first call to this receiver. E2441 grades other copy and axis-constraint methods.

## Reproduction

Save the Python fence as `verify.py` in a temporary directory named by `PACKET`. From the repository root, run with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. The stock ILCE-6400 v2.00 image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The verifier pins each stock extract and the corrected 58,144-row SQLite index by SHA-256. The matched receipts have SHA-256 `d985ac05b446ff84d3cb2870528d9874d3a70a0955e5e852a0afbbe8319463e1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > receipt-a.json
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

## Executable verifier

```python
"""Verify the rectangle update's four native comparisons and history stores."""

from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack, unpack_from
import sys

from tools.research.avcam_leaf_specs import Index

import capstone
import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
ENTRY, KEY, OWNER = 0x63DA2B0A, 0x63DA2B0C, 0x63DA2B64
START, STOP = 0x63DA2BD0, 0x63DA2C7C
CALLS = (0x63DA2C2A, 0x63DA2C46, 0x63DA2C60, 0x63DA2C78)
OBJ, SP = 0x22000000, 0x22100800
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


def oracle(reference, candidate, limit, reset, state):
    if reference < candidate:
        state = min(state, 0)
        if state > -limit:
            state -= 1
    elif reference > candidate:
        state = max(state, 0)
        if state < limit:
            state += 1
    if -limit < state < limit:
        return candidate, state
    return reference, 0 if reset else state


def exercise(raw, shape, slot, cap, direction, state_index):
    w, h = shape
    first = (w // 3, h // 3, 2 * (w // 16), 2 * (h // 16))
    direction_x, direction_y, direction_w, direction_h = direction
    second = (first[0] + direction_x * 13, first[1] + direction_y * 11,
              first[2] + direction_w * 12, first[3] + direction_h * 8)
    block = 0x34 * slot
    fixture = bytearray(b"\x91" * 4096)
    for position, (cx, cy, rw, rh) in ((0x208, first), (0x214, second)):
        x, y = cx - rw // 2, cy - rh // 2
        assert rw > 0 and rh > 0 and 0 <= x < x + rw <= w and 0 <= y < y + rh <= h
        pack_into("<I4H", fixture, block + position, 0x644FA520, x, y, rw, rh)
    width_cap = 19 if slot in (0, 2) else 13
    inputs, inputs_after, responses = [], [], []
    expect = bytearray(fixture)
    cap_sets = (cap, cap, width_cap, width_cap)
    for i, (ref, cand, limit) in enumerate(zip(first, second, cap_sets)):
        p = block + 0x1F8 + 4*i
        factor = 2 if i < 2 else 1
        state = (-limit - 1, -limit, -limit + 1, -1, 0, 1, limit - 1, limit, limit + 1)[
            (state_index + i) % 9]
        pack_into("<i", fixture, p, state)
        response, after = oracle(ref*factor, cand*factor, limit, i >= 2, state)
        pack_into("<i", expect, p, after)
        inputs.append((OBJ, ref*factor, cand*factor, OBJ + p, limit, int(i >= 2), state))
        inputs_after.append((OBJ + p, after))
        responses.append(response)

    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    page = ENTRY & ~4095
    vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(page, raw[page - BASE:page - BASE + 4096])
    vm.mem_map(OBJ, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(OBJ, bytes(fixture))
    vm.mem_map(SP & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(SP & ~4095, b"\xa5" * 4096)
    supplied = {4: slot, 5: OBJ, 8: width_cap, 9: cap, 12: 23 if slot in (0, 2) else 17}
    for i, value in supplied.items():
        vm.reg_write(REG[i], value)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    pcs, observed, written, saved = [], [], [], []
    continuations = tuple(site + 4 for site in CALLS)

    def code(_cpu, pc, width, _unused):
        assert START <= pc < pc+width <= STOP or ENTRY <= pc < pc+width <= 0x63DA2B4C
        pcs.append(pc)
        if pc == ENTRY:
            i = len(observed)
            args = tuple(vm.reg_read(register) for register in REG[:4])
            extra = unpack("<2I", vm.mem_read(SP, 8))
            state = unpack("<i", vm.mem_read(args[3], 4))[0]
            assert args + extra + (state,) == inputs[i]
            assert vm.reg_read(a.UC_ARM_REG_LR) == (CALLS[i] + 4) | 1
            assert vm.reg_read(a.UC_ARM_REG_SP) == SP
            observed.append(pc)
            saved.append(tuple(vm.reg_read(register) for register in REG[4:12]))
        if pc in continuations[:-1]:
            assert vm.reg_read(REG[0]) == responses[len(observed) - 1]
            assert tuple(vm.reg_read(register) for register in REG[4:12]) == saved[-1]
            assert vm.reg_read(a.UC_ARM_REG_SP) == SP

    def memory(_cpu, kind, address, width, value, _unused):
        if SP - 16 <= address < address+width <= SP+24:
            return
        assert OBJ <= address < address+width <= OBJ+0x2D0
        if kind == u.UC_MEM_WRITE:
            assert width == 4
            signed = value if value < (1 << 31) else value - (1 << 32)
            written.append((address, signed))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(START | 1, STOP, count=200)
    assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert vm.reg_read(REG[0]) == responses[-1]
    assert tuple(vm.reg_read(register) for register in REG[4:12]) == saved[-1]
    assert vm.reg_read(REG[7]) == responses[-2]
    assert vm.reg_read(REG[11]) == responses[-3]
    assert unpack("<I", vm.mem_read(SP + 20, 4))[0] == responses[0]
    assert observed == [ENTRY] * 4 and pcs.count(KEY) == 4
    assert written == inputs_after and vm.mem_read(OBJ, 4096) == expect
    assert vm.mem_read(SP + 24, 32) == b"\xa5" * 32
    return (shape, slot, cap, direction, state_index, responses, pcs, written)


def verify(image, index):
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    assert u.__version__ == "2.1.4"
    raw = image.read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    assert sha256(index.read_bytes()).hexdigest() == INDEX_SHA
    assert Index(index).shard(KEY) == "9R"
    end = 0x63DA2B4C
    body = raw[ENTRY - BASE:end - BASE]
    ledger = Path("docs/avcam-map/linked-decompiled-functions-2.jsonl")
    rows = (json.loads(line) for line in ledger.read_text().splitlines())
    previous, = (row for row in rows if row["va"] == hex(KEY))
    assert previous["roles"]["linked_decompiled"] == ["E7020"]
    assert (previous["state"], previous["index_size"], previous["entry_va"]) == ("DECOMPILED", 88, hex(ENTRY))
    assert previous["body_sha256"] == sha256(body).hexdigest()
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM function").fetchone() == (58144,)
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (KEY,)).fetchone() == (
            88, "code", "prologue")
        assert db.execute("SELECT va FROM function WHERE va IN (?,?,?)", (ENTRY, ENTRY | 1, KEY | 1)).fetchall() == []
        assert db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall() == [(site, OWNER) for site in CALLS]
    direction_cases = ((-1, 1, 0, -1), (0, -1, 1, 0), (1, 0, -1, 1))
    cases = [exercise(raw, *case) for case in product(
        ((640, 480), (1440, 960), (6000, 4000)), range(4), (0, 4, 7, 14), direction_cases, range(9))]
    disassembler = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    instructions = list(disassembler.disasm(body, ENTRY))
    expected_pcs = {op.address for op in instructions}
    observed_pcs = {pc for case in cases for pc in case[-2] if ENTRY <= pc < end}
    assert observed_pcs == expected_pcs and len(expected_pcs) == previous["body_insns"]
    expected_edges = set()
    for op in instructions:
        if op.mnemonic in ("bgt", "bge", "blt", "ble", "beq", "bne"):
            expected_edges.update(((op.address, op.address + op.size), (op.address, int(op.op_str[1:], 0))))
    taken = {(pc, nxt) for case in cases for pc, nxt in zip(case[-2], case[-2][1:])}
    assert len(expected_edges) == 2 * previous["cond_branches"] and expected_edges <= taken
    return {
        "image_sha256": IMAGE_SHA,
        "index_sha256": INDEX_SHA,
        "indexed_key": hex(KEY),
        "caller_paths": len(cases),
        "method_returns": 4 * len(cases),
        "max_instructions": max(len(case[-2]) for case in cases),
        "trace_sha256": sha256(json.dumps(cases, separators=(",", ":")).encode()).hexdigest(),
        "instruction_counts": sorted(Counter(len(case[-2]) for case in cases).items()),
    }


if __name__ == "__main__":
    print(json.dumps(verify(*map(Path, sys.argv[1:])), indent=2))
```

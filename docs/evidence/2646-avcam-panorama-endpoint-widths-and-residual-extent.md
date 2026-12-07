# E2646 — Panorama endpoint widths and residual extent

The stock ILCE-6400 v2.00 ORIL at `0x635c6000` is 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected [E2450](2450-avcam-makernote-parent-field-windows.md) index identifies the 548-byte S9R `code` / `prologue` row at native Thumb entry `0x638ba478`. Its sole indexed incoming BL is `0x63d2ad02` from the 554-byte `code` / `prologue` row at `0x63d2aca6`. The programs use the E2450 logical identity and verify the exact indexed rows and incoming and outgoing edges for the endpoint routine. Both program files and the E2450 `index_identity.py` helper belong in the same directory.

## Local arithmetic

At the direct entry r0–r3 hold mode, direction group, orientation and packed reserve. The first four stack words supply the low-byte bound, index or reversal, position and span. SP+16 points to a descriptor with u16 row count at +0, row pointer at +4 and u16 extent at +0x12. SP+20/+24/+28 point to three disjoint halfword destinations A, B and C. The routine reads the first and last of at least one six-byte row even for modes 0 and 4. Each width is `(end - start + 1) & 0xffff` using endpoints at row +2 and +4. The stock GOT word at `0x645a4fa0` selects configuration `0x6448f9c0`. Padding P, extra Q and stride D are bytes at configuration +0x18/+0x19/+0x1a. The initial matrix stages 13, 7 and 11. Supplemental controls vary these bytes.

- Modes 0 and 4 use the incoming A and B as provisional widths, leave A alone and write C then B, with B receiving C.
- Mode 1 begins from `max(0, first - 2*P)` and `max(0, last - 2*P)`. It validates group 1, 3, 6 or 8, orientation 0–3 and reversal 0 or 1 through [E1798](1798-avcam-panorama-margin-and-direction.md)'s helper. It adds P+Q to A if the XOR of group 6 with orientation 2 or 3, orientation 1 or 2, and reversal 1 is true. Otherwise it adds P+Q to B. The ordered stores are both base widths, the selected padded width, C, then final B.
- Mode 2 calls the E1798 helper at `0x638ba5f2`, `0x638ba614` and `0x638ba63a` with byte ordinals index, position−1 and 2×span−position−1. For an admitted ordinal i below the bound the signed offset is `(span - i - 1)*D`. With the three offsets named current, left and right, A is first+left−current and provisional B is last+current−right. A negative signed width rejects before publishing widths. The stores on success are A, provisional B, C and final B.
- The original residual helper at `0x63d2ac3a` subtracts the narrowed u16 sum of provisional widths from the extent. It compares that difference as an unsigned word against the reserve and stores the positive unsigned excess or zero to C, narrowed to a halfword. Modes 1 and 2 add C to provisional B and narrow final B to a halfword. One wrap witness with widths 65,525 and 100, extent 50 and reserve zero produces a narrowed sum of 89 and a difference of −39 interpreted as unsigned 4,294,967,257. The returned halfwords are `(65525,61,65497)`.

## Caller reserve and replay boundary

The child uses the high halfword of its r3 as reserve. The original caller zeroes its three local outputs and swaps the two halfwords of incoming r3, so its effective reserve is incoming r3 low16. The E2646 caller fixtures all have low16 zero, including fixtures with upper halfword 20. The initial mode 2 recipe yields `(89,391,238)` directly with child reserve 20 and `(89,411,258)` through the caller with effective reserve zero. [E2647](2647-avcam-panorama-crop-origin-and-complete-descriptor-return.md) covers nonzero incoming low16. Successful caller runs stop immediately after the child returns at `0x63d2ad06`. Rejection controls continue through `0x63d2ad08` and `0x63d2aec2` to the caller's LR with status 1 and the original stack and preserved registers. They check that the external records are preserved and that the caller's three local outputs contain only the prologue zero stores. Direct rejections preserve their seeded outputs. Successful downstream publication is outside these windows.

Each stock extraction runs 221 ordinary fixtures across direct and original caller entry, with and without observation, for 884 successful executions and 442 hook-free runs. The 84 supplemental fixtures use the same four profiles for 336 executions including 284 accepts, 52 rejects and 168 hook-free runs. Their cases cover all 32 mode 1 direction combinations, padding and residual thresholds, three distinct mode 2 ordinal failures, low-byte narrowing, individual signed width failures, invalid modes 3 and 5, and directed halfword wraps. Observed controls check the exact ordered output stores and offset callsites. Hook-free controls check final outputs, status, stop PC, SP and external bytes independently, with preserved registers checked at native returns. Both programs bound each run to 1,024 instructions and use unpatched stock code with no stubs. The two stock extractions produce byte-identical receipts using Unicorn 2.1.4 and Capstone binding 5.0.7.

## Function credit

The completed exact-credit audits at `1145bc31`, `72a561c6` and `3f861ca7` support one UNMAPPED to SPEC_READY transition for `0x638ba478`. E1798 already credits its `0x638ba404` child and lists four BLs in the endpoint routine as provenance. Its literal interval ends just before `0x638ba478`. [E2003](2003-avcam-panorama-row-overlap-and-allowance.md) and [E2026](2026-avcam-panorama-row-coordinator.md) cover distinct 12-byte rows and binary32 overlap arithmetic. Their credits do not extend to this six-byte-row routine. The supported contract is local numerical behavior with valid, populated descriptor and row storage, disjoint halfword outputs, the stock configuration layout and the exercised modes and boundary cases. The inputs and configuration values are constructed. Physical operation, malformed descriptors, zero row count, aliased outputs and exhaustive halfword combinations remain outside the proof.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in panorama_margin panorama_margin_controls; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `panorama_margin.py` | `3c92ff848953140a225768a8fd4ccf92fc466dabe79341cca1eadbdb0f61e1f9` |
| `panorama_margin_controls.py` | `1d7846df7bf21159a4769ea648c1800f4814940772e14bbab5f246d1bb22ade8` |

## panorama_margin.py

```python
"""Replay stock panorama geometry using synthetic ordinary inputs."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE, ENTRY, CALLER, RETURN = 0x635c6000, 0x638ba478, 0x63d2aca6, 0x63d2ad06
STACK, DESC, ROWS, OUT, STOP = range(0x10000000, 0x10005000, 0x1000)
SP = STACK + 0x800
GOT, CONFIG = 0x645a4fa0, 0x6448f9c0
CODE = ((0x638ba404, 0x638ba69c), (0x63d2ac06, RETURN))
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def oracle(mode, group, orientation, index, position, span, rows, extent, reserve, seed):
    if mode in (0, 4):
        a, b = seed
    else:
        first, last = (row[2] - row[1] + 1 for row in (rows[0], rows[-1]))
        if mode == 1:
            a, b = max(0, first - 26), max(0, last - 26)
            reverse = (group == 6 and orientation >= 2) ^ (orientation in (1, 2))
            if reverse ^ bool(index):
                a += 20
            else:
                b += 20
        else:
            current, left, right = ((span - i - 1) * 11 for i in
                                    (index, position - 1, 2 * span - position - 1))
            a, b = first + left - current, last + current - right
            assert min(a, b) >= 0
    assert a + b <= extent
    remainder = max(0, extent - a - b - reserve)
    return a, b + remainder if mode in (1, 2) else remainder, remainder


def replay(data, case, caller, observed):
    mode, group, orientation, index, pos, span, widths, extent, reserve = case
    rows = [(0, 10 + i, 9 + i + w) for i, w in enumerate(widths)]
    seed = (0, 0) if caller else (21, 31)
    packed_reserve = reserve << 16
    # The caller swaps the halfwords. These fixtures supply a zero incoming low halfword.
    effective_reserve = packed_reserve & 0xffff if caller else packed_reserve >> 16
    expected = oracle(mode, group, orientation, index, pos, span, rows, extent, effective_reserve, seed)
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {a & ~4095 for a, _ in CODE} | {GOT & ~4095}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page != GOT & ~4095 else 0))
        vm.mem_write(page, data[page-BASE:page-BASE+4096])
    for page in (STACK, DESC, ROWS, OUT, CONFIG & ~4095):
        perms = u.UC_PROT_READ | (u.UC_PROT_WRITE if page in (STACK, OUT) else 0)
        vm.mem_map(page, 4096, perms)
    vm.mem_write(CONFIG + 0x18, bytes((13, 7, 11)))
    vm.mem_write(DESC, pack('<H2xI10xH', len(rows), ROWS, extent))
    vm.mem_write(ROWS, b''.join(pack('<3H', *row) for row in rows))
    vm.mem_write(OUT, pack('<5H', 0xaaaa, *seed, 0xbbbb, 0xcccc))
    args = [8, index, pos, span, DESC]
    args += [0, 0] if caller else [OUT+2, OUT+4, OUT+6]
    vm.mem_write(SP, pack('<' + 'I'*len(args), *args))
    for reg, value in zip(REGS, [mode, group, orientation, packed_reserve] + list(range(4, 13))):
        vm.reg_write(reg, value)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
    vm.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xf00000)
    vm.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
    visited, stores = [], []
    budget = 1024
    if observed:
        def instruction(machine, pc, size, _):
            assert any(lo <= pc < pc+size <= hi for lo, hi in CODE), hex(pc)
            visited.append(pc)

        def memory(machine, kind, address, size, value, _):
            if STACK <= address < address + size <= SP + 32:
                return
            if kind == u.UC_MEM_WRITE:
                assert address in (OUT+2, OUT+4, OUT+6) and size == 2
                stores.append(address-OUT)
                return
            ranges = (*CODE, (GOT, GOT+4), (CONFIG+0x18, CONFIG+0x1b),
                      (DESC, DESC+20), (ROWS, ROWS+6*len(rows)), (OUT+2, OUT+8))
            assert any(lo <= address < address+size <= hi for lo, hi in ranges), hex(address)

        vm.hook_add(u.UC_HOOK_CODE, instruction)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    end = RETURN if caller else STOP
    vm.emu_start((CALLER if caller else ENTRY) | 1, end, count=budget)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == end
    assert vm.reg_read(REGS[0]) == 0
    if caller:
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP - 0x68
        actual = tuple(unpack('<HHH', vm.mem_read(SP-0x68+0x30, 6))[::-1])
        if observed:
            assert 0x63d2ad02 in visited and ENTRY in visited
    else:
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert [vm.reg_read(reg) for reg in REGS[4:12]] == list(range(4, 12))
        before, *actual, after = unpack('<5H', vm.mem_read(OUT, 10))
        assert before == 0xaaaa and after == 0xcccc
        actual = tuple(actual)
    if observed and not caller:
        assert stores == ([2, 4, 2 if (group == 6 and orientation >= 2) ^
                           (orientation in (1, 2)) ^ bool(index) else 4, 6, 4]
                          if mode == 1 else [2, 4, 6, 4] if mode == 2 else [6, 4])
    assert actual == expected, (case, caller, actual, expected)
    return dict(case=case, caller=caller, output=actual, instructions=len(visited), stores=stores)


def check_membership(index_path):
    index = Path(index_path).resolve()
    identity = verify_index(index)
    with sqlite3.connect(index.as_uri() + "?mode=ro", uri=True) as db:
        rows = db.execute("SELECT * FROM function WHERE va IN (?,?) ORDER BY va", (ENTRY, CALLER)).fetchall()
        assert rows == [(ENTRY, 548, "code", "prologue"), (CALLER, 554, "code", "prologue")]
        incoming = db.execute(
            "SELECT site_va, caller_va, kind FROM call_edge WHERE callee_va=?", (ENTRY,),
        ).fetchall()
        assert incoming == [(RETURN-4, CALLER, "bl")]
        outgoing = db.execute(
            "SELECT site_va, callee_va, kind FROM call_edge WHERE caller_va=? ORDER BY site_va", (ENTRY,),
        ).fetchall()
        assert outgoing == [
            (0x638ba4fe, 0x63d2ac3a, "bl"),
            (0x638ba520, 0x638ba404, "bl"),
            (0x638ba55c, 0x63d2ac06, "bl"),
            (0x638ba56c, 0x63d2ac8a, "bl"),
            (0x638ba5d0, 0x63d2ac3a, "bl"),
            (0x638ba5f2, 0x638ba404, "bl"),
            (0x638ba614, 0x638ba404, "bl"),
            (0x638ba63a, 0x638ba404, "bl"),
            (0x638ba676, 0x63d2ac3a, "bl"),
        ]
    return identity, rows, incoming, outgoing


def main(image_path, index_path):
    data = Path(image_path).read_bytes()
    assert len(data) == 16_674_456 and sha256(data).hexdigest() == IMAGE_SHA256
    assert u.__version__ == "2.1.4"
    identity, rows, incoming, outgoing = check_membership(index_path)
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    call, = cs.disasm(data[RETURN-4-BASE:RETURN-BASE], RETURN-4)
    assert (call.mnemonic, call.op_str) == ("bl", f"#{ENTRY:#x}")
    cases = [(2, 1, 0, 1, 3, 4, (100, 198, 120), 500, 20)]
    cases += [(m, g, o, i, 3, 4, w, 500, r)
              for m,g,o,i,w,r in product(range(3), (1,6), range(4), range(2),
                                         ((24, 77, 29), (100, 198, 120)), (20, 500))]
    cases += [(2, 1, 0, i, p, 4, widths, 640, 45)
              for i, p, widths in product((0, 3, 7), (1, 4, 7),
                                          ((100,), (100, 120), (100, 40, 63, 120)))]
    cases += [(4, 1, 0, 0, 3, 4, (100, 120), 500, 20)]
    assert len(cases) == 221
    receipts = [replay(data, case, caller, observed)
                for case, caller, observed in product(cases, (False, True), (True, False))]
    print(json.dumps(dict(image=IMAGE_SHA256, index=identity, index_rows=rows,
                          incoming=incoming, outgoing=outgoing,
                          unicorn=u.__version__, bl=call.op_str,
                          first_mode2=receipts[:4], runs=len(receipts), receipts=receipts),
                     sort_keys=True))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {Path(sys.argv[0]).name} IMAGE INDEX")
    main(*sys.argv[1:])
```

## panorama_margin_controls.py

```python
"""Replay stock endpoint arithmetic and the original caller's rejection path."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256
from panorama_margin import check_membership

BASE, ENTRY, CALLER, AFTER = 0x635c6000, 0x638ba478, 0x63d2aca6, 0x63d2ad06
STACK, DESC, ROWS, OUT, STOP = range(0x10000000, 0x10005000, 4096)
SP = STACK + 0x800
GOT, CONFIG = 0x645a4fa0, 0x6448f9c0
CODE = ((0x638ba404, 0x638ba69c), (0x63d2ac06, 0x63d2ad0c), (0x63d2aec2, 0x63d2aecc))
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def cases():
    def case(name, mode=2, group=1, orientation=0, index=3, pos=4, span=4,
             bound=8, widths=(100, 120), extent=500, reserve=20, config=(13, 7, 11)):
        return locals()

    for g, o, i in product((1, 3, 6, 8), range(4), range(2)):
        yield case(f"direction-{g}-{o}-{i}", 1, g, o, i, config=(17, 253, 199))
    for mode in (0, 4):
        yield case(f"pass-through-{mode}", mode)
    for mode in (3, 5):
        yield case(f"invalid-mode-{mode}", mode)
    yield case("invalid-reversal", mode=1, index=2)
    yield case("invalid-group", mode=1, group=2, index=0)
    yield case("invalid-orientation", mode=1, orientation=4, index=0)
    yield case("first-index", index=5, bound=5)
    yield case("left-index", index=0, pos=6, bound=5)
    yield case("right-index", index=0, pos=2, bound=5)
    yield case("left-byte-wrap-reject", index=0, pos=0, bound=255)
    yield case("negative-A", index=1, widths=(21, 100))
    yield case("negative-B", index=5, widths=(100, 21))
    for delta in (-1, 0, 1):
        yield case(f"mode1-width-{delta}", mode=1, index=0, widths=(34+delta,)*2,
                   config=(17, 9, 0))
        yield case(f"mode2-A-width-{delta}", index=1, widths=(22+delta, 100))
        yield case(f"mode2-B-width-{delta}", index=5, widths=(100, 22+delta))
        for mode, total in ((0, 52), (1, 188), (2, 220), (4, 52)):
            for reserve in (0, 20):
                yield case(f"residual-{mode}-{reserve}-{delta}", mode=mode, index=0 if mode==1 else 3,
                           extent=total+reserve+delta, reserve=reserve)
    yield case("required-wrap", widths=(65525, 100), extent=50, reserve=0)
    yield case("negative-current-success", index=7, widths=(100, 100))
    yield case("mode2-adjusted-wrap", index=5, widths=(65525, 100), extent=100, reserve=0)
    yield case("mode1-padding-wrap", mode=1, group=3, index=1, widths=(65535, 100),
               config=(1, 255, 0))
    yield case("varied-bound-config", index=11, pos=6, span=6, bound=12,
               widths=(2000, 37, 3000), extent=12345, config=(0, 255, 255))
    yield case("byte-narrowing", index=259, pos=260, span=260, bound=264, config=(255, 0, 0))


def oracle(c, caller):
    mode, g, o, i, p, span, bound = (c[k] for k in
        ("mode", "group", "orientation", "index", "pos", "span", "bound"))
    i, p, span, bound = (n % 256 for n in (i, p, span, bound))
    first, last = c["widths"][0], c["widths"][-1]
    padding, extra, stride = c["config"]
    values = [0, 0, 0] if caller else [21, 31, 0xbbbb]
    stores = [(slot, 0) for slot in range(3)] if caller else []
    child_stores = []
    calls = []

    def store(slot, value):
        values[slot] = value % 65536
        child_stores.append((slot, values[slot]))

    error = None
    if mode == 1:
        calls.append(0x638ba520)
        if g not in (1, 3, 6, 8) or o not in range(4) or i not in (0, 1):
            error = "direction"
        else:
            store(0, max(0, first - 2*padding))
            store(1, max(0, last - 2*padding))
            # With reversal clear the A orientations are 1/2, or 1/3 for group 6.
            a_orientations = (1, 3) if g == 6 else (1, 2)
            slot = int((o in a_orientations) == bool(i))
            store(slot, values[slot] + padding + extra)
    elif mode == 2:
        for site, ordinal in zip((0x638ba5f2, 0x638ba614, 0x638ba63a),
                                 (i, (p-1)%256, (2*span-p-1)%256)):
            calls.append(site)
            if ordinal >= bound:
                error = f"ordinal-{len(calls)}"
                break
        if error is None:
            current, left, right = ((span-1-n)*stride for n in (i, (p-1)%256, (2*span-p-1)%256))
            a, b = first+left-current, last+current-right
            if a < 0 or b < 0:
                error = "negative-A" if a < 0 else "negative-B"
            else:
                store(0, a)
                store(1, b)
    elif mode not in (0, 4):
        error = "dispatch"
    if error is None:
        residual = (c["extent"] - (sum(values[:2]) % 65536)) % (1 << 32)
        packed_reserve = c["reserve"] << 16
        # Caller fixtures vary the high halfword and leave the effective low halfword zero.
        reserve = packed_reserve & 0xffff if caller else packed_reserve >> 16
        store(2, max(0, residual-reserve))
        store(1, values[2] + (values[1] if mode in (1, 2) else 0))
    return error, values, stores+child_stores, calls


def replay(image, c, caller, observed):
    error, expected, ordered, calls = oracle(c, caller)
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {lo & ~4095 for lo, _ in CODE} | {GOT & ~4095}:
        vm.mem_map(page, 4096, 1 if page == GOT & ~4095 else 5)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (STACK, DESC, ROWS, OUT, CONFIG & ~4095):
        vm.mem_map(page, 4096, 3 if page in (STACK, OUT) else 1)
    vm.mem_write(CONFIG+0x18, bytes(c["config"]))
    # Full geometry descriptor and disjoint external camera record buffers.
    descriptor = pack("<H2xIffHH", len(c["widths"]), ROWS, 1.0, 1.0, 320, c["extent"])
    row_data = b"".join(pack("<3H", 0, 0, width-1) for width in c["widths"])
    vm.mem_write(DESC, descriptor)
    vm.mem_write(ROWS, row_data)
    external = bytearray(bytes((0xa5,))*256)
    external[:10] = pack("<5H", 0xaaaa, 21, 31, 0xbbbb, 0xcccc)
    # Seed geometry records with positive dimensions and nonzero output fields.
    for offset in (0x14, 0x1c, 0x24):
        external[0x20+offset:0x24+offset] = pack("<2H", 320, 256)
    external[0x80:0x8e] = pack("<7H", 41, 43, 47, 320, 256, 320, 256)
    external = bytes(external)
    vm.mem_write(OUT, external)
    args = [c[k] for k in ("bound", "index", "pos", "span")] + [DESC]
    args += [OUT+0x20, OUT+0x80] if caller else [OUT+2, OUT+4, OUT+6]
    vm.mem_write(SP, pack("<"+"I"*len(args), *args))
    for reg, value in zip(REGS, [c["mode"], c["group"], c["orientation"], c["reserve"] << 16]
                          + list(range(4, 13))):
        vm.reg_write(reg, value)
    for reg, value in ((arm.UC_ARM_REG_SP, SP), (arm.UC_ARM_REG_LR, STOP|1),
                       (arm.UC_ARM_REG_D8, 0x123456789abcdef0),
                       (arm.UC_ARM_REG_C1_C0_2, 0xf00000), (arm.UC_ARM_REG_FPEXC, 0x40000000)):
        vm.reg_write(reg, value)
    frame = SP-0x68
    slots = [frame+offset for offset in (0x34, 0x32, 0x30)] if caller else [OUT+2, OUT+4, OUT+6]
    visited, stores = [], []
    if observed:
        def instruction(_, pc, size, __):
            assert any(lo <= pc < pc+size <= hi for lo, hi in CODE), hex(pc)
            visited.append(pc)

        def memory(_, kind, address, size, value, __):
            if any(address < slot+2 and slot < address+size for slot in slots) and kind == u.UC_MEM_WRITE:
                assert address in slots and size == 2
                stores.append((slots.index(address), value & 0xffff, hex(vm.reg_read(arm.UC_ARM_REG_PC))))
                return
            if STACK <= address < address+size <= SP+4*len(args):
                return
            assert kind != u.UC_MEM_WRITE, hex(address)
            ranges = (*CODE, (GOT, GOT+4), (CONFIG+0x18, CONFIG+0x1b),
                      (DESC, DESC+len(descriptor)), (ROWS, ROWS+len(row_data)), (OUT+2, OUT+8))
            assert any(lo <= address < address+size <= hi for lo, hi in ranges), hex(address)

        vm.hook_add(u.UC_HOOK_CODE, instruction)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    end = AFTER if caller and error is None else STOP
    vm.emu_start((CALLER if caller else ENTRY)|1, end, count=1024)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == end
    status = vm.reg_read(REGS[0])
    assert status == int(error is not None)
    assert vm.reg_read(arm.UC_ARM_REG_SP) == (frame if end == AFTER else SP)
    if end == STOP:
        assert [vm.reg_read(reg) for reg in REGS[4:12]] == list(range(4, 12))
        assert vm.reg_read(arm.UC_ARM_REG_D8) == 0x123456789abcdef0
    actual = [unpack("<H", vm.mem_read(slot, 2))[0] for slot in slots]
    assert actual == expected, (c, caller, actual, expected)
    expected_external = external if caller else external[:2]+pack("<3H", *expected)+external[8:]
    assert vm.mem_read(OUT, len(external)) == expected_external
    branch_sites = (0x638ba520, 0x638ba5f2, 0x638ba614, 0x638ba63a)
    path = [pc for pc in visited if pc in branch_sites]
    if observed:
        assert [(slot, val) for slot, val, _ in stores] == ordered
        assert path == calls
        assert ENTRY in visited
        if caller:
            assert 0x63d2ad02 in visited
            if error:
                assert all(pc in visited for pc in (AFTER, 0x63d2ad08, 0x63d2aec2))
        if error in ("negative-A", "negative-B"):
            assert 0x638ba64a in visited
            assert (0x638ba654 in visited) == (error == "negative-B")
    return dict(name=c["name"], caller=caller, observed=observed, status=status,
                error=error, output=actual, stop=hex(end), stores=stores,
                offset_calls=[hex(pc) for pc in path], instructions=len(visited),
                rejection_sites=[hex(pc) for pc in visited if pc in (
                    0x638ba46a, 0x638ba64a, 0x638ba654, 0x638ba688, 0x63d2ad08, 0x63d2aec2)])


def main(image_path, index_path):
    image = Path(image_path).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert u.__version__ == "2.1.4"
    identity, index_rows, incoming, outgoing = check_membership(index_path)
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    call, = cs.disasm(image[AFTER-4-BASE:AFTER-BASE], AFTER-4)
    assert (call.mnemonic, call.op_str) == ("bl", f"#{ENTRY:#x}")
    fixtures = list(cases())
    assert len(fixtures) == 84
    assert oracle(next(c for c in fixtures if c["name"] == "required-wrap"), False)[1] == [
        65525, 61, 65497]
    rows = [replay(image, c, caller, observed)
            for c, caller, observed in product(fixtures, (False, True), (True, False))]
    assert sum(row["status"] == 1 for row in rows) == 52
    print(json.dumps(dict(image=IMAGE_SHA256, index=identity, index_rows=index_rows,
                          incoming=incoming, outgoing=outgoing, unicorn=u.__version__, fixtures=fixtures,
                          runs=len(rows), receipts=rows), sort_keys=True, indent=2))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {Path(sys.argv[0]).name} IMAGE INDEX")
    main(*sys.argv[1:])
```

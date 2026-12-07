# E2411 — Panorama partition and row initialization through native return

The stock ILCE-6400 2.00 Thumb routine at `0x63d2a508` registers five scratch segments, builds the cubic and reciprocal tables, provisions three groups of row metadata and returns 1. E2408 reached the first row builder at `0x638b9db8` from the composition entry. E1792 measured that builder's arithmetic tail with prepared table pointers. This replay starts at the original composition call sequence at `0x638bbf28` and obtains the row pointers through the original segment allocator. It follows the wrapper, both row-setup calls, and the final auxiliary setup to the original composition continuation at `0x638bbf2e`.

## Admitted inputs and contract

At entry, `r0` points to a writable private context and `r1` to a read-only 25-byte descriptor. Context halfwords at offsets `0x74..0x7c` are `N, W, H, A, B` in order. The replay prepares the shared context at its packaged address. The fixtures use `N = 100 or 150`, `W = 32`, and `(A,H,B) = (4,16,40) or (24,32,480)`. The descriptor supplies three base/length pairs with the E2408 layout and a final byte at offset `0x18` equal to 0 or 1. The private pool has capacity `0x180000` and the input pairs for segments 1 and 2 have capacities `0x400` and `0x2000`. The table starts with either the packaged cold flag or a prepared warm flag. Context offset `0x6c` starts with zero or a private pointer.

E2401 established the sweep-end producer's base/length pairs. The caller copies those six words onto its stack at `0x638baf0c..0x638baf22`. In the sweep-end mode-zero route, `0x638baf3e` writes descriptor byte `+0x18` as 0 when both optional planes are absent and 1 when both are supplied. The bridge at `0x638ba094` passes that descriptor through to the composition entry at `0x638bbf00`. E2402 traces the selector that chooses the initial 100 or 150. E2408 verifies the first initializer writes it at context `+0x74`. In this replay the wrapper at `0x638b9a94` reads the stock context slot at `0x645a3620` and makes the indexed BL at `0x638b9aa0` with that exact context and the descriptor. The other context halfwords are staged fixture inputs.

- At `0x63d2a550..0x63d2a582`, the routine registers segments 0, 3, 4, 1 and 2 in that order. Segment 3 has size `4 × (N + 3A − 1) + A + B` and segment 4 has size `12N`. Segment 0 is the prefix left after accounting for both tails. Entry +8 is the running segment cursor. The allocator at `0x63d27c96` advances the cursor by the requested length rounded up to four bytes for the admitted allocations. The unregistered sixth table entry is cleared only in the cold case.
- The call at `0x63d2a58c` resets the segment-2 cursor and reserves 60, 68, 1024 and `16N` bytes in sequence. It installs the argument, cubic, reciprocal and row pointers at context offsets `0x5c`, `0x64`, `0x68` and `0x60` respectively. The argument record links the two tables at offsets `0x38` and `0x34`. The 17 cubic coefficients use the E1792 piecewise polynomial scaled by 4096. The 256 reciprocal entries truncate the binary32 result of `262144/i + 0.5` for `i = 1..256`. The `16N` reservation supplies storage for subsequent consumers.
- The call at `0x63d2a594` resets the segment-1 cursor and reserves 48 and `6N` bytes. The first pointer is stored at context offset 8 and links the second pointer at record offset 4.
- The branch at `0x63d2a59a` clears an existing nonzero context pointer at offset `0x6c` before rebuilding the auxiliary state at context offset `0xd8`. The call at `0x63d2a5b0` resets the segment-0 cursor, builds the common `6N` and `72N` reservations and their records, and finally stores two `4(N − 1)` reservation pointers at auxiliary offsets `0x94` and `0x98`. With descriptor byte 1 it also builds a `16N`-byte list with `N` row records each referencing `10(W + H)` bytes and a `12N`-byte list with `N` records each referencing `4H` bytes. Each row record stores current position zero, element count and pointer. The auxiliary list counters advance to `N`. Descriptor byte 0 skips both lists.
- The final store at `0x63d2a5b4` installs the rebuilt auxiliary pointer at context offset `0x6c`. The original epilogue restores the stack pointer and callee-saved registers used by the routine, and returns 1 to the wrapper. The wrapper converts that value to 0 and returns to the original composition continuation.

## Result and grade

Each of two independent stock extractions passed 64 cases with 32 per descriptor mode. The full cross-product also varies pool base, count, geometry tuple, table flag and previous context pointer. The verifier checks 62,464 ordered non-stack stores per extraction, including exact table values, list records and cursor movement. The two paths through the branch at `0x63d2a59a` together exercise all 65 instructions in the indexed body. The longest path takes 20,536 instructions against a 25,000-instruction cap. All callees execute their stock code. The verifier bounds every instruction and data access, with separate allowances for literals, stack and fixture data. Pixel planes are unmapped and row payloads are untouched. Descriptors and geometry halfwords are preserved.

At baseline `2ed054042736695f1dce2ded0bd6491611523475`, the exact 180-byte 9R entry `0x63d2a508` is DECOMPILED in `docs/avcam-map/linked-v6-decompiled-functions-2.jsonl:335`. Its body digest and indexed call from `0x638b9aa0` agree with the baseline row. Retain **DECOMPILED** with zero maturity change. Both target branch outcomes and the sole normal return are covered, and the caller reaches that return in the successful-allocation domain. The production bounds of the staged halfwords and the resulting segment-0 capacity preconditions remain open. Later row consumption, composed pixels, and physical camera behavior are outside this result.

## Reproduction

Save the Python fence as `verify.py`. Use Python 3.15.2 with assertions enabled and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to two independently extracted stock ILCE-6400 2.00 images and `INDEX` to the corrected 58,144-row SQLite index.

```sh
python -B verify.py "$IMAGE_A" "$INDEX" > receipt-a.json
python -B verify.py "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

Both images are 16,674,456 bytes and have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The index SHA-256 is `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The two receipts have SHA-256 `95f691e63d84227e71285b24303cb4acb70cd8dbb84c202a94378b15df2f9194`.

## Executable verifier

```python
"""Replay the stock panorama partition initializer and its row setup."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
IMAGE_SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
INDEX_SHA = '14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd'
BODY_SHA = '1fbecff2e37b075aa060dd47d246edfea9f457ed50ca8394bd830fd6c0019aa6'
ENTRY = 0x63D2A508
ONCE, TABLE = 0x6432D638, 0x6432D63C
CTX, DESC, STACK = 0x6432D684, 0x22100000, 0x24000800
WRAPPER, COMPOSITION_CALL, COMPOSITION_RESUME = 0x638B9A94, 0x638BBF28, 0x638BBF2E
SLOT = 0x645A3620
CODE = (
    (COMPOSITION_CALL, COMPOSITION_RESUME), (WRAPPER, 0x638B9AAC),
    (ENTRY, 0x63D2A5BC), (0x63D29C28, 0x63D29C2C),
    (0x638B9048, 0x638B9068), (0x63D27C72, 0x63D27CCA),
    (0x638B9DB8, 0x638B9EB4), (0x638B99EC, 0x638B9A28),
    (0x63D27D52, 0x63D27DB8), (0x63D27DB8, 0x63D27DDA),
    (0x638B9124, 0x638B921C), (0x63D27856, 0x63D2785E),
    (0x638B8D20, 0x638B8D86), (0x63D277BA, 0x63D277F0),
)
LITERALS = (
    (0x638B9AAC, 0x638B9AB4), (SLOT, SLOT + 4), (0x638B9068, 0x638B9074), (0x638B9EB4, 0x638B9ECC),
    (0x638B9A28, 0x638B9A30), (0x638B921C, 0x638B9234),
    (0x638B8D88, 0x638B8D90),
)


def page(address):
    return address & ~0xFFF


def f32(value):
    return unpack('<f', pack('<f', value))[0]


def model(pool, n, x, y, b, mode, warm, previous, descriptor):
    expected = []

    def store(addr, value, width=4):
        expected.append((addr, width, value & ((1 << (width * 8)) - 1)))

    def record(addr, base, size):
        store(addr + 8, base)
        store(addr + 4, size)
        store(addr, 0)

    size3 = 4 * (n + 3*x - 1) + x + b
    size4 = 12*n
    size0 = descriptor[5] - size3 - size4
    cursor = [pool, descriptor[0], descriptor[2], pool + size0, pool + size0 + size3]
    ends = [addr + size for addr, size in zip(cursor, (size0, descriptor[1], descriptor[3], size3, size4))]
    assert ends[4] == pool + descriptor[5]
    if not warm:
        for i in range(18):
            store(TABLE + 4*i, 0)
        store(ONCE, 1)
    for i in (0, 3, 4, 1, 2):
        store(TABLE + 12*i, cursor[i])
        store(TABLE + 12*i + 4, ends[i] - cursor[i])
        store(TABLE + 12*i + 8, cursor[i])

    def allocate(segment, size):
        addr = cursor[segment]
        cursor[segment] += (size + 3) & ~3
        assert cursor[segment] <= ends[segment]
        store(TABLE + 12*segment + 8, cursor[segment])
        return addr

    store(TABLE + 32, cursor[2])
    args = allocate(2, 60)
    store(CTX + 0x5C, args)
    cubic = allocate(2, 68)
    store(CTX + 0x64, cubic)
    reciprocal = allocate(2, 1024)
    store(CTX + 0x68, reciprocal)
    rows = allocate(2, 16*n)
    store(CTX + 0x60, rows)
    store(args + 56, cubic)
    store(args + 52, reciprocal)
    for i in range(17):
        t = i / 8
        value = t**3 - 2*t*t + 1 if i < 8 else -t**3 + 5*t*t - 8*t + 4
        store(cubic + 4*i, int(4096*value))
    for i in range(1, 257):
        store(reciprocal + 4*(i - 1), int(f32(f32(262144 / i) + 0.5)))

    store(TABLE + 20, cursor[1])
    other_args = allocate(1, 48)
    store(CTX + 8, other_args)
    store(other_args + 4, allocate(1, 6*n))
    if previous:
        store(CTX + 0x6C, 0)
    aux = CTX + 0xD8
    for offset, store_width, value in ((4, 1, 0), (12, 4, 1), (6, 2, 0), (8, 2, 0), (10, 2, 0),
                                 (16, 4, 0), (20, 2, 0), (22, 2, 0), (0x94, 4, 0), (0x98, 4, 0)):
        store(aux + offset, value, store_width)
    for offset in (0x30, 0x18, 0x24):
        record(aux + offset, 0, 0)
    store(TABLE + 8, pool)
    record(aux + 0x18, allocate(0, 6*n), n)
    record(aux + 0x24, allocate(0, 72*n), n)
    if mode:
        row_list = allocate(0, 16*n)
        record(aux + 0x30, row_list, n)
        for i in range(n):
            addr = allocate(0, 10*(32 + y))
            store(aux + 0x30, i + 1)
            record(row_list + 16*i + 4, addr, 32 + y)
        small_list = allocate(0, 12*n)
        record(aux + 0x68, small_list, n)
        for i in range(n):
            addr = allocate(0, 4*y)
            store(aux + 0x68, i + 1)
            record(small_list + 12*i, addr, y)
    for offset in (0x94, 0x98):
        store(aux + offset, allocate(0, 4*(n - 1)))
    store(CTX + 0x6C, aux)
    return expected


def run_case(raw, pool, n, geometry, mode, warm, previous):
    x, y, b = geometry
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for p in {page(p) for lo, hi in CODE for p in range(page(lo), hi, 4096)}:
        vm.mem_map(p, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(p, raw[p - BASE:p - BASE + 4096])
    vm.mem_map(page(SLOT), 4096, u.UC_PROT_READ)
    vm.mem_write(page(SLOT), raw[page(SLOT) - BASE:page(SLOT) - BASE + 4096])
    vm.mem_map(page(ONCE), 4096)
    vm.mem_write(page(ONCE), raw[page(ONCE) - BASE:page(ONCE) - BASE + 4096])
    if warm:
        vm.mem_write(ONCE, pack('<I', 1))
    vm.mem_write(TABLE, bytes(range(72)))
    descriptor = (pool + 0x181C00, 0x400, pool + 0x182000, 0x2000, pool, 0x180000)
    vm.mem_map(DESC, 4096, u.UC_PROT_READ)
    vm.mem_write(DESC, pack('<6IB', *descriptor, mode))
    vm.mem_write(CTX, b'\xa5' * 0x300)
    for p in (pool, pool + 0x181000, pool + 0x182000, page(STACK)):
        vm.mem_map(p, 4096)
        vm.mem_write(p, b'\xa5' * 4096)
    vm.mem_write(CTX + 0x74, pack('<5H', n, 32, y, x, b))
    vm.mem_write(CTX + 0x6C, pack('<I', CTX + 0x300 if previous else 0))
    vm.reg_write(a.UC_ARM_REG_FPEXC, 0x40000000)
    vm.reg_write(a.UC_ARM_REG_FPSCR, 0)
    vm.reg_write(a.UC_ARM_REG_SP, STACK)
    registers = (a.UC_ARM_REG_R4, a.UC_ARM_REG_R5, a.UC_ARM_REG_R6, a.UC_ARM_REG_R7,
                 a.UC_ARM_REG_R8, a.UC_ARM_REG_R9, a.UC_ARM_REG_R10)
    for i, reg in enumerate(registers):
        vm.reg_write(reg, 0xABC000 + i)
    callee_saved = [0xABC000 + i for i in range(len(registers))]
    callee_saved[1] = DESC
    vm.reg_write(a.UC_ARM_REG_R5, DESC)
    expected = model(pool, n, x, y, b, mode, warm, previous, descriptor)
    # Map only pages used by the predicted metadata writes. Image planes and row payloads stay unmapped.
    mapped = {pool, pool + 0x181000, pool + 0x182000}
    for addr, _, _ in expected:
        p = page(addr)
        if pool <= p < pool + 0x184000 and p not in mapped:
            vm.mem_map(p, 4096)
            vm.mem_write(p, b'\xa5' * 4096)
            mapped.add(p)
    writes, pcs, reads = [], [], []
    covered = {(addr, width) for addr, width, _ in expected}
    permitted = ((DESC, DESC + 25), (ONCE, TABLE + 72), (CTX + 0x6C, CTX + 0x7E),
                 (STACK - 128, STACK), *LITERALS)

    def code(_vm, pc, width, _):
        assert any(lo <= pc and pc + width <= hi for lo, hi in CODE), hex(pc)
        pcs.append(pc)
        if pc == ENTRY:
            assert vm.reg_read(a.UC_ARM_REG_R0) == CTX
            assert vm.reg_read(a.UC_ARM_REG_R1) == DESC
            assert vm.reg_read(a.UC_ARM_REG_LR) == 0x638B9AA5
        if pc == 0x638B9AA4:
            assert vm.reg_read(a.UC_ARM_REG_R0) == 1
        assert pc != 0x63D27CBA, "Unexpected allocation failure"

    def memory(_vm, kind, addr, width, value, _):
        pc = vm.reg_read(a.UC_ARM_REG_PC)
        if kind == u.UC_MEM_READ:
            assert (addr, width) in covered or any(lo <= addr and addr + width <= hi for lo, hi in permitted), (hex(pc), hex(addr), width)
            reads.append((pc, addr, width))
        elif not STACK - 128 <= addr < addr + width <= STACK:
            assert (addr, width) in covered, (hex(pc), hex(addr), width)
            writes.append((pc, addr, width, value & ((1 << (width * 8)) - 1)))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(COMPOSITION_CALL | 1, COMPOSITION_RESUME, count=25000)
    assert vm.reg_read(a.UC_ARM_REG_PC) == COMPOSITION_RESUME
    assert vm.reg_read(a.UC_ARM_REG_R0) == 0
    assert vm.reg_read(a.UC_ARM_REG_SP) == STACK
    assert [vm.reg_read(reg) for reg in registers] == callee_saved
    assert set(pc for pc in pcs if ENTRY <= pc < ENTRY + 180) == ENTRY_PCS - ({0x63D2A59C, 0x63D2A59E} if not previous else set())
    actual = [event[1:] for event in writes]
    for i, pair in enumerate(zip(actual, expected)):
        assert pair[0] == pair[1], (i, tuple(map(hex, writes[i])), tuple(map(hex, pair[1])))
    assert len(actual) == len(expected), (len(actual), len(expected))
    assert vm.mem_read(TABLE + 60, 12) == (bytes(range(60, 72)) if warm else bytes(12))
    assert vm.mem_read(DESC, 25) == pack('<6IB', *descriptor, mode)
    assert vm.mem_read(CTX + 0x74, 10) == pack('<5H', n, 32, y, x, b)
    return dict(inputs=[pool, n, geometry, mode, warm, previous], pcs=pcs, reads=reads, writes=writes)


ENTRY_PCS = {
    0x63D2A508, 0x63D2A50C, 0x63D2A50E, 0x63D2A512, 0x63D2A514, 0x63D2A518,
    0x63D2A51C, 0x63D2A51E, 0x63D2A520, 0x63D2A522, 0x63D2A524, 0x63D2A526,
    0x63D2A52A, 0x63D2A52C, 0x63D2A52E, 0x63D2A532, 0x63D2A536, 0x63D2A53A,
    0x63D2A53E, 0x63D2A540, 0x63D2A542, 0x63D2A544, 0x63D2A548, 0x63D2A54C,
    0x63D2A54E, 0x63D2A550, 0x63D2A554, 0x63D2A556, 0x63D2A558, 0x63D2A55A,
    0x63D2A55C, 0x63D2A560, 0x63D2A562, 0x63D2A564, 0x63D2A568, 0x63D2A56A,
    0x63D2A56E, 0x63D2A572, 0x63D2A574, 0x63D2A576, 0x63D2A57A, 0x63D2A57C,
    0x63D2A57E, 0x63D2A580, 0x63D2A582, 0x63D2A586, 0x63D2A588, 0x63D2A58C,
    0x63D2A590, 0x63D2A592, 0x63D2A594, 0x63D2A598, 0x63D2A59A, 0x63D2A59C,
    0x63D2A59E, 0x63D2A5A0, 0x63D2A5A4, 0x63D2A5A6, 0x63D2A5AA, 0x63D2A5AC,
    0x63D2A5AE, 0x63D2A5B0, 0x63D2A5B4, 0x63D2A5B6, 0x63D2A5B8,
}


def main(image, index):
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    assert u.__version__ == '2.1.4'
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    assert sha256(raw[ENTRY - BASE:ENTRY - BASE + 180]).hexdigest() == BODY_SHA
    assert unpack('<I', raw[ONCE - BASE:ONCE - BASE + 4])[0] == 0
    idx = Path(index).resolve()
    assert sha256(idx.read_bytes()).hexdigest() == INDEX_SHA
    with sqlite3.connect(idx.as_uri() + '?immutable=1&mode=ro', uri=True) as db:
        assert db.execute('select count(*) from function').fetchone() == (58144,)
        assert db.execute('select size from function where va=?', (ENTRY,)).fetchall() == [(180,)]
        for site, caller, target in ((0x638BBF2A, 0x638BBF00, WRAPPER), (0x638B9AA0, 0x638B9A94, ENTRY), (0x63D2A58C, ENTRY, 0x638B9DB8)):
            assert db.execute('select caller_va,callee_va from call_edge where site_va=?', (site,)).fetchall() == [(caller, target)]
    counts, digest, maximum, writes = Counter(), sha256(), 0, 0
    for args in product((0x26000000, 0x28000000), (100, 150), ((4, 16, 40), (24, 32, 480)),
                        (0, 1), (False, True), (False, True)):
        result = run_case(raw, *args)
        maximum = max(maximum, len(result['pcs']))
        writes += len(result['writes'])
        counts[f'mode_{args[3]}'] += 1
        digest.update(json.dumps(result, separators=(',', ':')).encode())
    print(json.dumps(dict(image=IMAGE_SHA, index=INDEX_SHA, body=BODY_SHA, unicorn=u.__version__,
                          cases=counts, maximum_instructions=maximum, checked_writes=writes,
                          observations_sha256=digest.hexdigest()), indent=2))


if __name__ == '__main__':
    main(*sys.argv[1:])
```

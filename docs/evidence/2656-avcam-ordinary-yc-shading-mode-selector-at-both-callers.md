# E2656 — Ordinary YC shading mode selection at both callers

The 76-byte fixed row at `0x63957f88` contains 60 bytes of executable Thumb code followed by four literal words. Both indexed callers enter at the row's first instruction. The byte at `0x6433c571` must equal one for the code to read the mode at `0x6433bc88`. For active modes 1 through 5, firmware shifts one by the mode and tests the resulting bit against 0x36. For mode 3 it recognizes bit 0x08 and returns the zero produced by the first mask. Every other enable value returns zero before reading the mode byte. The checker uses a separately transcribed five-entry table to predict the result.

The original GetDitherMode call at `0x63984bec` returns to `0x63984bf0`. After the caller loads a word from its staged object, its conditional branch selects `0x63984bf8` or `0x63984c20`. The asynchronous shading call at `0x6398d39a` returns to the original comparison at `0x6398d39e`. Zero reaches `0x6398d3a4` and one reaches `0x6398d7b8`. [E2655](2655-avcam-yc-shading-synchronous-handoff-and-asynchronous-mode-selection.md) follows those outcomes to the measured shading handoffs. This verifier stops at the original branch destinations.

Each stock extraction ran 1,280 fixtures per call site and profile. The observed and hook-free runs checked the returned bits and continuation. The observed profile reached all 23 ordinary instructions in the 26-instruction body. The other three prepare and invoke a diagnostic outside modes 1–5. The [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md)-linked DECOMPILED row was originally booked in [E7023](7023-avcam-linked-decompiled-contracts-batch-1.md) at d42c3e2e. The exact address and body retain that grade at 3f861ca7, 72a561c6 and a77ed68e. Advance this row once for its ordinary contract. The two caller rows have separate ownership. Mode and enable bytes are staged, and their live producers remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_mode_selector; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_mode_selector.py` | `53f53c8f82afd649e3d30e7ad0ff458bb433707815a2f5987f17afaf7f2bc907` |

## yc_mode_selector.py

```python
"""E2656 stock ILCE-6400 v2.00 ordinary YC mode selection and caller decisions."""
import sys

if not __debug__:
    raise SystemExit('Run with assertions enabled (without -O or PYTHONOPTIMIZE).')
sys.dont_write_bytecode = True

from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from

import capstone as cs
import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE, IMAGE_SIZE = 0x635c6000, 16674456
ENTRY, POOL, END = 0x63957f88, 0x63957fc4, 0x63957fd4
GOT, ENABLE_SLOT, MODE_SLOT = 0x645a21e4, 0x645a9a60, 0x645a8420
ENABLE, MODE = 0x6433c571, 0x6433bc88
STACK, OBJECT, PAGE, CAP = 0x11000000, 0x11001000, 4096, 64
SP = STACK + PAGE // 2
R = tuple(getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13))
# Caller owner, indexed size, BL, branch, zero endpoint, one endpoint.
CALLERS = (
    (0x63984be8, 144, 0x63984bec, 0x63984bf6, 0x63984bf8, 0x63984c20),
    (0x6398d2bc, 4276, 0x6398d39a, 0x6398d3a0, 0x6398d3a4, 0x6398d7b8),
)
# Independent expected return table for enabled, ordinary numeric modes.
# Intentionally expressed without the guest shift or mask operations.
ENABLED_RESULT = {1: 1, 2: 1, 3: 0, 4: 1, 5: 1}
SELECTED_BIT = {1: 2, 2: 4, 3: 8, 4: 16, 5: 32}
EARLY = (0x63957f88, 0x63957f8a, 0x63957f8c, 0x63957f8e, 0x63957f90,
         0x63957f92, 0x63957f94, 0x63957f96)
ACTIVE = (0x63957f98, 0x63957f9a, 0x63957f9c, 0x63957f9e, 0x63957fa0,
          0x63957fa2, 0x63957fa4, 0x63957fa8, 0x63957fac)
POSITIVE = (0x63957fc0, 0x63957fc2)
MODE_THREE = (0x63957fae, 0x63957fb2, 0x63957fc2)
DISABLED = (0x63957fbc, 0x63957fbe)
STACK_SEED = b'\x9b' * PAGE
OBJECT_SEED = pack('<I', 0x10) + b'\xc7' * (PAGE - 4)


def stock_slice(image, start, end):
    assert BASE <= start < end <= BASE + len(image), (hex(start), hex(end))
    return image[start - BASE:end - BASE]


def identity(image, index):
    assert len(image) == IMAGE_SIZE and sha256(image).hexdigest() == IMAGE_SHA256
    index_digest = verify_index(index)
    spans = [(ENTRY, END - ENTRY), *((owner, size) for owner, size, *_ in CALLERS)]
    edges = [(call, owner, ENTRY, 'bl') for owner, _, call, *_ in CALLERS]
    with sqlite3.connect(index.resolve().as_uri() + '?mode=ro', uri=True) as db:
        for start, size in spans:
            rows = db.execute('SELECT va,size,region,origins FROM function '
                              'WHERE va < ? AND va+size > ?', (start + size, start)).fetchall()
            assert rows == [(start, size, 'code', 'prologue')], rows
        assert db.execute('SELECT * FROM call_edge WHERE callee_va=? ORDER BY site_va',
                          (ENTRY,)).fetchall() == edges
    assert unpack_from('<4I', stock_slice(image, POOL, END)) == (
        GOT - 0x63957f92, ENABLE_SLOT - GOT, MODE_SLOT - GOT, 0x5ca508,
    )
    for slot, pointer in ((ENABLE_SLOT, ENABLE - 1), (MODE_SLOT, MODE - 0x18)):
        assert stock_slice(image, slot, slot + 4) == pack('<I', pointer)
    decoder = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    decoder.detail = True
    body = list(decoder.disasm(stock_slice(image, ENTRY, POOL), ENTRY))
    assert len(body) == 26 and body[-1].address + body[-1].size == POOL
    assert sha256(stock_slice(image, ENTRY, POOL)).hexdigest() == (
        'f5502eb045b134d70868162e2d1fbad6d5ff723e92e32d6c7316a1b4488dc379'
    )
    windows = []
    for _, _, call, branch, zero, one in CALLERS:
        window = list(decoder.disasm(stock_slice(image, call, zero), call))
        bl, conditional = window[0], window[-1]
        assert bl.mnemonic == 'bl' and bl.operands[0].imm == ENTRY
        assert conditional.address == branch and conditional.address + conditional.size == zero
        assert conditional.mnemonic in ('cbnz', 'bne.w') and conditional.operands[-1].imm == one
        windows.append(tuple(insn.address for insn in window))
    return index_digest, spans, windows, {insn.address for insn in body}


def replay(image, caller, window, enable, mode, observed):
    _, _, call, _, zero, one = caller
    active = enable == 1
    expected_result = ENABLED_RESULT[mode] if active else 0
    expected_stop = (zero, one)[expected_result]
    expected_pcs = (call, *EARLY, *(ACTIVE + (POSITIVE if expected_result else MODE_THREE)
                                   if active else DISABLED), *window[1:])
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    code_pages = {a & -PAGE for a in (ENTRY, call, zero, one)}
    data_pages = {a & -PAGE for a in (ENABLE_SLOT, MODE_SLOT, ENABLE, MODE, 0x63984c68)}
    for page in sorted(code_pages | data_pages):
        vm.mem_map(page, PAGE, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in code_pages else 0))
        vm.mem_write(page, stock_slice(image, page, page + PAGE))
    vm.mem_write(ENABLE, bytes((enable,)))
    vm.mem_write(MODE, bytes((mode,)))
    vm.mem_map(STACK, PAGE, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(STACK, STACK_SEED)
    if call == CALLERS[0][2]:
        vm.mem_map(OBJECT, PAGE, u.UC_PROT_READ)
        vm.mem_write(OBJECT, OBJECT_SEED)
    vm.ctl_exits_enabled(True)
    vm.ctl_set_exits([zero, one])
    initial = [0x34567010 + 0x101 * i for i in range(len(R))]
    initial[5] = OBJECT
    for reg, value in zip(R, initial):
        vm.reg_write(reg, value)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    return_pc = call + 4
    saved = pack('<II', initial[3], return_pc | 1)

    trace, reads, writes, masks = [], [], [], []
    if observed:
        def code(cpu, pc, _size, _data):
            args = tuple(cpu.reg_read(reg) for reg in R[:4])
            assert len(trace) < len(expected_pcs) and pc == expected_pcs[len(trace)], (
                'unexpected instruction', hex(pc), args, enable, mode,
            )
            trace.append(pc)
            if pc == 0x63957fac:
                masks.append((args[3], args[0]))
            if pc in (0x63957fc2, 0x63957fbe, return_pc):
                assert args[0] == expected_result, ('selector return', hex(pc), args)
            if pc == ENTRY:
                assert cpu.reg_read(arm.UC_ARM_REG_LR) == return_pc | 1

        def memory(cpu, kind, addr, size, value, _data):
            pc = cpu.reg_read(arm.UC_ARM_REG_PC)
            if kind == u.UC_MEM_WRITE:
                writes.append((pc, addr, size, value))
            else:
                reads.append((pc, addr, size))

        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    try:
        vm.emu_start(call | 1, 0, count=CAP)
    except u.UcError as error:
        raise AssertionError((str(error), hex(vm.reg_read(arm.UC_ARM_REG_PC)),
                              [hex(vm.reg_read(reg)) for reg in R[:4]], enable, mode)) from error
    stop = vm.reg_read(arm.UC_ARM_REG_PC)
    result = vm.reg_read(R[0])
    assert (stop, result) == (expected_stop, expected_result), (hex(stop), result, enable, mode)
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    assert vm.reg_read(arm.UC_ARM_REG_LR) == return_pc | 1
    assert [vm.reg_read(reg) for reg in R[5:12]] == initial[5:12]
    assert vm.reg_read(R[3]) == initial[3]
    assert vm.mem_read(STACK, PAGE) == STACK_SEED[:PAGE//2 - 8] + saved + STACK_SEED[PAGE//2:]
    if call == CALLERS[0][2]:
        assert vm.reg_read(R[1]) == 0x10 and vm.reg_read(R[4]) == 0x645a21e4
        assert vm.mem_read(OBJECT, PAGE) == OBJECT_SEED
    else:
        flags = vm.reg_read(arm.UC_ARM_REG_CPSR) & 0xf0000000
        assert flags == (0x20000000 if expected_result else 0x60000000), hex(flags)
    for address, value in ((ENABLE, enable), (MODE, mode)):
        assert vm.mem_read(address, 1) == bytes((value,))
    if observed:
        assert tuple(trace) == expected_pcs
        expected_reads = [(0x63957f8a, POOL, 4), (0x63957f8c, POOL + 4, 4),
                          (0x63957f90, ENABLE_SLOT, 4), (0x63957f92, ENABLE, 1)]
        if active:
            expected_reads += [(0x63957f98, POOL + 8, 4), (0x63957f9a, MODE_SLOT, 4),
                               (0x63957f9c, MODE, 1)]
        pop = 0x63957fc2 if active else 0x63957fbe
        expected_reads += [(pop, SP - 8, 4), (pop, SP - 4, 4)]
        if call == CALLERS[0][2]:
            expected_reads += [(0x63984bf0, 0x63984c68, 4), (0x63984bf2, OBJECT, 4)]
        assert reads == expected_reads, (reads, expected_reads)
        assert writes == [(ENTRY, SP - 8, 4, initial[3]), (ENTRY, SP - 4, 4, return_pc | 1)], writes
        assert masks == ([(SELECTED_BIT[mode], SELECTED_BIT[mode] if expected_result else 0)]
                         if active else []), masks
    return (enable, mode, result, hex(stop)), trace


def main(image_path, index):
    image = image_path.read_bytes()
    assert (u.__version__, cs.__version__, version('capstone')) == ('2.1.4', '5.0.7', '5.0.9')
    index_digest, spans, windows, body_pcs = identity(image, index)
    calls = []
    branches = {0x63957f96, 0x63957fa0, 0x63957fac, 0x63957fb2}
    for caller, window in zip(CALLERS, windows):
        owner, size, call, branch, zero, one = caller
        visited = set()
        branch_edges = set()
        outcomes = []
        for enable in range(256):
            for mode in ENABLED_RESULT:
                observed, trace = replay(image, caller, window, enable, mode, True)
                control, _ = replay(image, caller, window, enable, mode, False)
                assert observed == control
                visited.update(trace)
                branch_edges.update((pc, target) for pc, target in zip(trace, trace[1:])
                                    if pc in branches)
                outcomes.append(control)
        assert len(outcomes) == 1280 and sum(row[2] for row in outcomes) == 4
        assert body_pcs - visited == {0x63957fb4, 0x63957fb6, 0x63957fb8}
        calls.append(dict(owner=hex(owner), owner_size=size, bl=hex(call), branch=hex(branch),
                          stop_zero=hex(zero), stop_one=hex(one), cases_per_profile=len(outcomes),
                          returns_one=4, returns_zero=1276, active_mode_reads=5,
                          inactive_mode_reads=0, ordered_stack_stores=2 * len(outcomes),
                          outcome_sha256=sha256(json.dumps(outcomes).encode('ascii')).hexdigest(),
                          selector_branch_edges=[[hex(pc), hex(target)]
                                                 for pc, target in sorted(branch_edges)],
                          selector_visited=[hex(pc) for pc in sorted(visited & body_pcs)],
                          selector_unvisited=[hex(pc) for pc in sorted(body_pcs - visited)],
                          caller_visited=[hex(pc) for pc in sorted(visited - body_pcs)]))
    print(json.dumps(dict(evidence='E2656', image_sha256=IMAGE_SHA256, image_size=len(image),
                          load_base=hex(BASE), index_logical_sha256=index_digest,
                          unicorn=u.__version__, capstone_binding=cs.__version__,
                          capstone_distribution=version('capstone'),
                          profiles=['observed', 'hook-free'], instruction_cap_per_case=CAP,
                          enable_values=[0, 255], modes=sorted(ENABLED_RESULT),
                          active_table={mode: {'selected_bit': SELECTED_BIT[mode], 'r0': result}
                                        for mode, result in ENABLED_RESULT.items()},
                          spans={hex(start): {'size': size, 'end_exclusive': hex(start + size),
                                              'sha256': sha256(stock_slice(image, start, start + size)).hexdigest()}
                                 for start, size in spans}, selector_native_end_exclusive=hex(POOL),
                          selector_native_instruction_starts=len(body_pcs), callers=calls),
                     indent=2, sort_keys=True))


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit(f'Usage: {Path(sys.argv[0]).name} IMAGE INDEX')
    main(Path(sys.argv[1]), Path(sys.argv[2]))
```

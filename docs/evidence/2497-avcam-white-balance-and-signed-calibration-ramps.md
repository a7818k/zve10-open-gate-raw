# E2497 — White-balance and signed color-calibration ramps

Two stock fixed-point ramp helpers convert 16-bit measures between pairs of knots. The fixed index identifies each routine two bytes after its native entry, at the PUSH following the first comparison. The first comparison supplies flags consumed by the first conditional branch. Both replay paths start before that comparison.

| Fixed key | Native entry | Indexed bytes | Native body extent in bytes | Fixed owner | Transition |
| --- | --- | ---: | ---: | --- | --- |
| `0x63d909c8` | `0x63d909c6` | 60 | 60 | S9R | UNMAPPED → SPEC_READY |
| `0x63d90a04` | `0x63d90a02` | 66 | 60 | S9R | UNMAPPED → SPEC_READY |

Both fixed rows are `code` with origin `prologue`. The corrected index contains no second entry at either native address. The native body of each ends at the next independently identified function. The bytes after each native return do not belong to its executed contract.

## Original caller behavior

The white-balance child at native `0x63aef858` has corrected index key `0x63aef860`. The staged, non-underflowing neighborhood window at `0x63af022a` takes the upper knot from the preceding division's return register and the span and disagreement count from the original stack. The original code builds the lower knot, prepares endpoints 0 and 256, and calls the helper at `0x63af023c`. After return at `0x63af0240` it takes the 16-bit complement against 256, observed at `0x63af024a`. Disagreement 73 between knots 52 and 92 produces ramp 134 and complement 122. The same indexed child also calls this helper at `0x63aefa9e`, `0x63aefe74` and `0x63af05be`. The corrected index records 87 BL sites from 30 distinct indexed callers overall. [E2487](2487-avcam-white-balance-residual-votes-and-second-history.md), [E2488](2488-avcam-white-balance-neighborhood-score-and-ordinary-return.md)

The photographic color-calibration owner at `0x63ae2b24` calls the signed helper at `0x63ae2cf6`, its sole indexed incoming edge. The verified window starts at `0x63ae2cd6` just after the preceding helper returns. The owner reads the unsigned measure from the record selected by object offset +0x0c, at measure offset +0x38. It reads the first knot from calibration +0x160 and the signed first endpoint from calibration +0x168. It subtracts calibration +0x174 from the staged preceding result and truncates to a halfword to form the second knot. Here the owner passes zero as the second endpoint. On return it stores the signed result's low halfword at +0x12 of the result record selected by object offset +0x20. It also clears the adjacent halfword at +0x14. [E2386](2386-avcam-calibration-line-and-region-selection.md)

## Arithmetic

Let `x` be the u16 measure, `a0` and `a1` the u16 input knots, and `y0` and `y1` the output endpoints. The direct corpus uses zero-extended input knots and measure. It uses zero-extended output endpoints for the unsigned routine and sign-extended output endpoints for the signed routine. In each ABI, r0–r3 receive `x, a0, a1, y0`, and the helper reads the low halfword at its incoming SP for `y1`.

The unsigned helper returns `y0` for `x < a0`; this check takes precedence even for descending knots. It then returns `y1` for `x >= a1`. In the remaining interval, set `d = a1 - a0`. It returns:

```text
u16(y0 + u32((x - a0) * (y1 - y0) + floor(d / 2)) // d)
```

The original comparison at `0x63d909d8` receives an interval already constrained by `a0 <= x < a1`. The fall-through of its BLO to the three-instruction midpoint fallback is unreachable. The native divider at `0x635d9b28` interprets the wrapped numerator as unsigned. For example, `(11,10,12,209,11)` sends numerator `0xffffff3b` and divisor 2, yielding 110 after adding the endpoint and truncating to u16. With descending knots `(92,52)` and output endpoints `(0,256)`, measures 51 and 52 both return zero, and 92 returns 256.

The signed helper treats each input knot as associated with its output endpoint. Outside the interval it returns the endpoint for that side. At equal knots it uses `y0` below the knot and `y1` at or above it. For the interpolated side, set `d = a1 - a0`. Its signed divisor is `d` and its signed numerator is `s32((x - a0) * (y1 - y0) + floor(d / 2))`. The floor for negative odd span follows the arithmetic shift. The divider at `0x635d9da0` truncates toward zero. The quotient is added to `y0` and the final low halfword is sign-extended. With measure 11 and ascending knots 10 and 12, endpoints `(-6,0)` return −3 and endpoints `(6,0)` return 4. Both cases preserve those results with the knots reversed while keeping the original endpoint argument order. At `(65534,0,65535,-32768,32767)` the numerator wraps to `0xfffd8001` and the native result is 32766.

## Grade and receipts

The S9R ownership is computed by the repository's fixed shard assignment from the corrected index signal and call graph. Exact-key and native-VA searches in tracked ledger and evidence records at upstream `2ed054042736695f1dce2ded0bd6491611523475` and topic `41880b5023ced22e9a305c9a888b3c8bd4b47036` show no existing grade for either routine. The manual citation scanner flags unsigned native `0x63d909c6` and signed native `0x63d90a02` in its conservative scan. In the actual matched evidence, the first is a nested callee in weighted AWB history and ordinary AWB windows, and the second is the exclusive end of the first helper's allowed execution range. E2312 grades the parent at `0x63aedabc`; E2438 grades the first child at `0x63aed39a`. The neighboring AWB square-root helper remains credited at key `0x63d90a46` through E7017. No earlier grade was assigned to either new fixed row. [E2312](2312-avcam-white-balance-history-and-q8-reduction.md), [E2438](2438-avcam-white-balance-q8-ramp-and-overrides.md), [E7017](7017-avcam-linked-function-contracts-batch-1.md)

| Routine | Direct returns per extract | Caller returns per extract | Original instructions | Reachable branch edges | Native body SHA-256 |
| --- | ---: | ---: | --- | --- | --- |
| Unsigned | 1,021 | 45 | 24/24 reachable, 24/27 decoded | 5/5 | `7c3984c9938690ccf1039825f6c8521f366b223de354b3fba37354e04c5cae36` |
| Signed | 1,105 | 252 | 27/27 | 10/10 | `74fba13ce39bdc821df1dd65f91a68a81173ea01d6e5b3fafdd2b3aaf32fb3c9` |

Every observed case has a fresh hook-free control on each extraction. The verifier checks the original divider operands, original BL and return linkage, the instruction boundaries, SP, r4–r11, and all fixture pages outside the 16-byte saved-register frame. The only other writable areas are the original caller's outgoing stack fields and signed result halfwords. The caller windows stage typed inputs immediately after preceding helper returns and cover local arithmetic and stores. The full calling parents, physical calibration provenance and signal-to-image behavior remain outside this evidence.


The AWB neighborhood caller loads its disagreement count as a word. The verified numerical contract above uses unsigned 16-bit measures. E2496 adds full child returns with a wrapped lower knot at this call site.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to the av-cam.bin files from two separate extractions. The stock ILCE-6400 v2.00 ORIL image has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Its base is `0x635c6000`. Use Python with assertions and Unicorn 2.1.4. Save the Python fence as `color_ramps.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in a temporary directory named by `PACKET`. Use Capstone 5.0.7.

From the repository root, build the index with `python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"`. The expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/color_ramps.py" "$IMAGE_A" "$INDEX" > "$PACKET/receipt-a.json"
python -B "$PACKET/color_ramps.py" "$IMAGE_B" "$INDEX" > "$PACKET/receipt-b.json"
cmp "$PACKET/receipt-a.json" "$PACKET/receipt-b.json"
```

Both receipts have SHA-256 `93166133459925dcc75a42428ee3ebdbcc2ec310c33995ccdfc7db8c39565e26`.

## color_ramps.py

```python
"""Verify the original unsigned AWB and signed color-calibration knot ramps."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sqlite3
from struct import pack_into
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
RAMP = {"unsigned": (0x63d909c6, 0x63d90a02), "signed": (0x63d90a02, 0x63d90a3e)}
DIV = {"unsigned": (0x635d9b28, 0x635d9d7a), "signed": (0x635d9da0, 0x635da022)}
CALL = {"unsigned": (0x63af022a, 0x63af023c, 0x63af024a, 0x63aef860),
        "signed": (0x63ae2cd6, 0x63ae2cf6, 0x63ae2d08, 0x63ae2b24)}
STK, OBJ, CAL, MEASURE, RESULT, RETURN = range(0x10000000, 0x10006000, 0x1000)
SP = STK + 0x800
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


def signed(word, width):
    word %= 1 << width
    return word - (1 << width) if word >= 1 << (width - 1) else word


def oracle(kind, x, a0, a1, y0, y1):
    if kind == "unsigned":
        if x < a0:
            return y0, None
        if x >= a1:
            return y1, None
        span = a1 - a0
        numerator = ((x - a0) * (y1 - y0) + span // 2) % (1 << 32)
        return (y0 + numerator // span) % (1 << 16), (numerator, span)

    if x < min(a0, a1):
        return (y0 if a0 <= a1 else y1), None
    if x >= max(a0, a1):
        return (y1 if a0 <= a1 else y0), None
    span = a1 - a0
    numerator = signed((x - a0) * (y1 - y0) + span // 2, 32)
    quotient = abs(numerator) // abs(span)
    if (numerator < 0) != (span < 0):
        quotient = -quotient
    return signed(y0 + quotient, 16), (numerator % (1 << 32), span % (1 << 32))


def cases(kind):
    pairs = [(0, 0), (10, 10), (0, 1), (10, 11), (10, 12), (10, 13), (52, 92),
             (92, 52), (12, 10), (13, 10), (0, 65535), (65535, 0),
             (0x7fff, 0x8001), (0x8001, 0x7fff), (65520, 65535)]
    outputs = ([(0, 256), (11, 209), (209, 11), (65535, 0), (0, 65535), (0, 0)]
               if kind == "unsigned" else
               [(-6, 0), (6, 0), (0, -6), (0, 6), (-32768, 32767),
                (32767, -32768), (0, 0)])
    seen = set()
    for lo, hi in pairs:
        middle = (lo + hi) // 2
        xs = {max(0, min(65535, x + d)) for x in (lo, hi, middle) for d in (-1, 0, 1)}
        seen.update((x, lo, hi, y0, y1) for x in xs for y0, y1 in outputs)
    rng = Random(2497)
    for _ in range(517):
        x, lo, hi = sorted((rng.randrange(65536) for _ in range(3)))
        x, lo = lo, x
        if rng.randrange(2):
            lo, hi = hi, lo
        low = 0 if kind == "unsigned" else -32768
        y0, y1 = [rng.randrange(low, low + 65536) for _ in range(2)]
        seen.add((x, lo, hi, y0, y1))
    return sorted(seen)


def caller_cases(kind):
    values = cases(kind)
    if kind == "unsigned":
        return [v for v in values if v[3:] == (0, 256) and 0 <= v[2] - v[1] <= 255]
    return [v for v in values if v[4] == 0]


def run(image, kind, args, via_caller, observe):
    x, lo, hi, y0, y1 = args
    entry, end = RAMP[kind]
    div, div_end = DIV[kind]
    caller, bl, resume, _owner = CALL[kind]
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {}
    ranges = [(entry, end), (div, div_end)]
    if via_caller:
        ranges.append((caller, resume))
    for start, stop in ranges:
        for page in range(start & ~4095, (stop + 4095) & ~4095, 4096):
            pages[page] = image[page - BASE:page - BASE + 4096]
    for page, data in pages.items():
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data)

    initial = {addr: bytearray(b"\xa5" * 4096) for addr in range(STK, RETURN, 4096)}
    expected = {addr: bytearray(data) for addr, data in initial.items()}

    def write(records, fmt, addr, *values):
        pack_into("<" + fmt, records[addr & ~4095], addr & 4095, *values)

    regs = [0x41000000 + i for i in range(13)]
    allowed_reads = []
    allowed_writes = []
    if not via_caller:
        regs[:4] = [x, lo, hi, y0]
        write(initial, "I", SP, (y1 & 0xffff) | 0x6eed0000)
        allowed_reads.append((SP, SP + 2))
    elif kind == "unsigned":
        regs[0] = hi
        write(initial, "I", SP + 0x1c, x)
        write(initial, "I", SP + 0x38, hi - lo)
        allowed_reads += [(SP, SP + 2), (SP + 0x1c, SP + 0x20), (SP + 0x38, SP + 0x3c)]
        allowed_writes += [(SP, SP + 4)]
    else:
        regs[0], regs[4], regs[5], regs[11] = (hi + 11) & 0xffff, OBJ, CAL, 0
        write(initial, "II", OBJ + 0xc, MEASURE, 0x44444444)
        write(initial, "I", OBJ + 0x20, RESULT)
        write(initial, "H", MEASURE + 0x38, x)
        write(initial, "H", CAL + 0x160, lo)
        write(initial, "h", CAL + 0x168, y0)
        write(initial, "H", CAL + 0x174, 11)
        allowed_reads += [(SP, SP + 2), (SP + 0x30, SP + 0x34), (OBJ + 0xc, OBJ + 0x10),
                          (OBJ + 0x20, OBJ + 0x24), (MEASURE + 0x38, MEASURE + 0x3a),
                          (CAL + 0x160, CAL + 0x162), (CAL + 0x168, CAL + 0x16a),
                          (CAL + 0x174, CAL + 0x176), (RESULT + 0x10, RESULT + 0x11)]
        allowed_writes += [(SP, SP + 4), (SP + 0x30, SP + 0x34), (RESULT + 0x12, RESULT + 0x16)]
    expected = {addr: bytearray(data) for addr, data in initial.items()}
    y, div_args = oracle(kind, *args)
    if via_caller and kind == "unsigned":
        write(expected, "I", SP, 256)
    if via_caller and kind == "signed":
        write(expected, "I", SP, 0)
        write(expected, "I", SP + 0x30, RESULT)
        write(expected, "HH", RESULT + 0x12, y & 0xffff, 0)

    for addr, data in initial.items():
        vm.mem_map(addr, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(addr, bytes(data))
    for reg, value in zip(REG, regs):
        vm.reg_write(reg, value & 0xffffffff)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, RETURN | 1)
    local, instructions, division, incoming, linkage = [], [], [], [], []

    def code(_vm, pc, width, _):
        assert any(start <= pc and pc + width <= stop for start, stop in ranges), hex(pc)
        instructions.append(pc)
        if entry <= pc < end:
            local.append(pc)
        if pc == entry:
            incoming.append(tuple(vm.reg_read(r) for r in REG[:4]))
            assert vm.reg_read(a.UC_ARM_REG_LR) == ((bl + 4 if via_caller else RETURN) | 1)
        if pc == div:
            division.append(tuple(vm.reg_read(r) for r in REG[:2]))
        if via_caller and pc == bl + 4:
            linkage.append(vm.reg_read(REG[0]))

    def memory(_vm, access, addr, width, _value, _):
        allowed = allowed_reads if access == u.UC_MEM_READ else allowed_writes
        assert any(lo <= addr and addr + width <= hi for lo, hi in [(SP-16, SP), *allowed]), (
            hex(vm.reg_read(a.UC_ARM_REG_PC)), access, hex(addr), width)

    if observe:
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    stop = resume if via_caller else RETURN
    vm.emu_start((caller if via_caller else entry) | 1, stop, count=512)
    raw = y & 0xffffffff
    result = ((256 - y) & 0xffff) if via_caller and kind == "unsigned" else raw
    assert vm.reg_read(a.UC_ARM_REG_PC) == stop
    assert vm.reg_read(REG[0]) == result, (kind, args, via_caller, vm.reg_read(REG[0]), result)
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert [vm.reg_read(r) for r in REG[4:12]] == regs[4:12]
    for addr, data in expected.items():
        # The callee save area is scratch below SP. Check every other byte.
        got = bytearray(vm.mem_read(addr, 4096))
        if addr == STK:
            got[0x7f0:0x800] = data[0x7f0:0x800]
        assert got == data, (kind, args, via_caller, hex(addr))
    if observe:
        assert incoming == [(x, lo, hi, y0 & 0xffffffff)]
        assert division == ([div_args] if div_args else []), (kind, args, division, div_args)
        assert not via_caller or linkage == [raw]
    return result, local, list(zip(local, local[1:])), division


def main(image_path, index_path):
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    index_digest = verify_index(index_path)
    index_uri = Path(index_path).resolve().as_uri() + "?mode=ro"
    out = {"image_sha256": IMAGE_SHA256, "index_sha256": index_digest, "ramps": {}}
    with sqlite3.connect(index_uri, uri=True) as db:
        for kind, (entry, end) in RAMP.items():
            _start, site, _resume, owner = CALL[kind]
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (entry+2,)).fetchall() == [
                ((60 if kind == "unsigned" else 66), "code", "prologue")]
            assert not db.execute("SELECT va FROM function WHERE va=?", (entry,)).fetchall()
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?", (site,)).fetchall() == [
                (owner, entry, "bl")]
            edges = db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=?", (entry,)).fetchall()
            body = image[entry-BASE:end-BASE]
            disasm = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(body, entry))
            local_set, edge_set, observations = set(), set(), []
            for via_caller, corpus in [(False, cases(kind)), (True, caller_cases(kind))]:
                for args in corpus:
                    result, local, flow, division = run(image, kind, args, via_caller, True)
                    assert run(image, kind, args, via_caller, False)[0] == result
                    local_set.update(local)
                    edge_set.update(flow)
                    observations.append([via_caller, args, result, division])
            # The unsigned midpoint fallback requires x >= lo, x < hi and lo >= hi.
            dead = {0x63d909dc, 0x63d909de, 0x63d909e0} if kind == "unsigned" else set()
            assert set(i.address for i in disasm) - local_set == dead
            branch_edges = {hex(i.address): sorted(hex(dst) for src, dst in edge_set if src == i.address)
                            for i in disasm if i.mnemonic in ("blo", "bhi", "bhs")}
            impossible = {"0x63d909da"} if kind == "unsigned" else set()
            assert {pc for pc, dests in branch_edges.items() if len(dests) != 2} == impossible
            out["ramps"][kind] = {
                "entry": hex(entry), "index_key": hex(entry+2), "body_sha256": sha256(body).hexdigest(),
                "site": hex(site), "indexed_callers": len({owner for _, owner in edges}),
                "indexed_bl_sites": len(edges), "instruction_counts": [len(local_set), len(disasm)],
                "branch_edges": branch_edges, "observations": observations,
                "counts": dict(Counter("caller" if row[0] else "direct" for row in observations)),
            }
    print(json.dumps(out, sort_keys=True, indent=2))


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 3:
        raise SystemExit("Run with assertions enabled: python verify.py IMAGE CORRECTED_INDEX")
    main(*sys.argv[1:])
```

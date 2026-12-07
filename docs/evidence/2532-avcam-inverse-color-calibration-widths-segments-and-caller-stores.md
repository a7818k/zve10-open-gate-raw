# E2532 — Inverse color calibration widths, segment selection and caller stores

The inverse color owner at `0x63ae5d24` maps a packed two-halfword input to a scalar. [E2361](2361-avcam-calibrated-color-level-selection-and-reciprocal-limits.md) verified the fixed-result return and two handoffs to the separate lookup at `0x63ad6624`. Here the ordinary lookup, projection and normalization execute natively, followed by either interpolation policy and the measured caller's publication. The two original pointer slots retain their packaged values. Both destination calibration objects contain constructed numerical fixtures.

With either gate clear the owner returns the lookup's low halfword. The gates test bit 0 in the first object and bit 4 of byte +3 in the second. With the gates enabled, bit 1 of byte +6 selects the fixed 3,200 result, including when bit 0 is also set. Otherwise bit 0 selects reciprocal or raw interpolation. High flag bits distinguish the bit tests from whole-byte comparisons. The verified lookup configuration uses its original projection and piecewise normalizer, including the intermediate region between 0x4000 and 0x5028, plus upper and lower regions. Its alternate matrix and table-based normalizations remain separate dependency work.

The owner bounds its count byte to 3–20. It chooses the first key strictly below the request or the last segment, reads the preceding endpoint, and interpolates its value. Ties at a scanned key advance when another segment is available. Tests compare all five operands and the ordered halfword reads for each active interpolation call. Separate positive tables place the same computed level in each of the 20 segments, in both raw and reciprocal coordinate modes. Equal interpolation coordinates preserve the selected ordinate. One equal-key fixture returns 23,000 in both modes.

The raw calculation narrows the product of the two differences to signed 32 bits, divides toward zero, adds the base ordinate in 32 bits, interprets that word as signed and clamps to 1–65,535. Review found a valid strictly descending table where unbounded host arithmetic predicted 1 and the stock routine returned 65,535. Both extracts reproduced that correction. Another pair differs by one in the base ordinate with the same product. With coordinate difference −32,896 and ordinate difference 65,281, the product −2,147,483,776 narrows to 2,147,483,520. Adding 127 reaches INT32_MAX and the result clips to 65,535. Adding 128 wraps to INT32_MIN and the result clips to 1. Reciprocal coordinates use the separate signed 64-bit interpolation path and the stock reciprocal output conversion.

The original caller suffix starts at `0x63ae8726`, packs the input and calls the owner at `0x63ae872c`. The observed runs check the returned scalar at `0x63ae8730` and the ordered stores to caller fields +0x204, +0x202 and +0x208. The final halfword is clamped to 1,500–50,000. The hook-free runs compare the complete destination page, unchanged fixture records and restored registers. The other three indexed caller BLs are statically checked.

Each stock extraction produced **1,056 observed and 1,056 hook-free runs** covering all 122 native owner instructions and both outcomes of all seven explicit conditional branches. The 352-byte fixed row carries the prior E2361 **LOCATED** grade. This one row advances to **SPEC_READY** for its ordinary local numerical contract under the documented lookup configuration and valid supplied curves. The separate 564-byte lookup row and interpolation helpers receive no additional credit. Caller continuation after the measured stores and runtime calibration values remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in inverse_color; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `inverse_color.py` | `08cf47784fd63041aba27aca5e20b117f578c04643ab52a64e881264ed4dd275` |

## inverse_color.py

```python
"""Verify inverse photographic calibration using native dependencies and independent arithmetic."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

import capstone
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY, PACK, BL, STOP = 0x63ae5d24, 0x63ae8726, 0x63ae872c, 0x63ae8750
LOOKUP, PROJECTION, NORMALIZER = 0x63ad6624, 0x63ad5e50, 0x63ad6374
GATE, CFG = 0x643349b8, 0x64338060
GATE_SLOT, CFG_SLOT = 0x645a3cb4, 0x645a5c48
K = 2048000000
STACK, OUT = 0x17610000, 0x17611000
SP = STACK + 0x900
R = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(13))
RANGES = (
    (PACK, STOP), (ENTRY, 0x63ae5e76), (LOOKUP, 0x63ad6642),
    (0x63ad67ee, 0x63ad681c), (PROJECTION, 0x63ad5f10),
    (0x63ad5f18, 0x63ad5f62), (NORMALIZER, 0x63ad6472),
    (0x63ae5b94, 0x63ae5b9c), (0x63ae5ba0, 0x63ae5bc2),
    (0x63d906fc,0x63d9072c), (0x63d90206, 0x63d9020c), (0x63d90262, 0x63d902e2),
    (0x63d90314, 0x63d9033e), (0x63d8dcce, 0x63d8dcd6),
    (0x63d8df78, 0x63d8df86), (0x63d8d77a, 0x63d8d788),
    (0x63d8e614, 0x63d8e61c), (0x63d8e18c, 0x63d8e19a),
    (0x63d115f8, 0x63d11606), (0x63d91d42, 0x63d91d60),
    (0x635d9b28, 0x635d9d7a), (0x635d9d84, 0x635da022),
    (0x63ac40c8, 0x63ac40fe), (0x63ac412c, 0x63ac415e), (0x63ac4194, 0x63ac4510),
)
DATA = (
    (GATE, GATE+0xc90), (CFG, CFG+0x500), (GATE_SLOT, GATE_SLOT+4), (CFG_SLOT, CFG_SLOT+4),
    (0x63ae5e78, 0x63ae5e84), (0x63ae5b9c, 0x63ae5ba0), (0x63ae5bc4, 0x63ae5bc8),
    (0x63ad6824, 0x63ad682c), (0x63ad5f10, 0x63ad5f18), (0x63ad5f64, 0x63ad5f70),
    (0x63ad6474, 0x63ad6480),
)
CALLS = {0x63ae872c: 0x63ae86a2, 0x63aea20e: 0x63ae9e98,
         0x63aea292: 0x63ae9e98, 0x63aeb6ba: 0x63aeb5b8}


def contains(ranges, address, size):
    return any(lo <= address < address + size <= hi for lo, hi in ranges)


def check_index(index, stock):
    digest = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for at, row in ((ENTRY, [(352, "code", "prologue")]), (LOOKUP, []),
                        (LOOKUP+8, [(564, "code", "prologue")])):
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (at,)).fetchall() == row
        edges = db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?", (ENTRY,)).fetchall()
        assert sorted(edges) == [(site, caller, "bl") for site, caller in sorted(CALLS.items())]
        owner_edges = db.execute("SELECT site_va FROM call_edge WHERE caller_va=? AND callee_va=? ORDER BY site_va",
                                 (ENTRY, LOOKUP)).fetchall()
        assert owner_edges == [(0x63ae5e12,), (0x63ae5e2a,)]
    decode = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for site, dest in [(site, ENTRY) for site in CALLS] + [(0x63ae5e12, LOOKUP), (0x63ae5e2a, LOOKUP)]:
        ins, = decode.disasm(stock[site-BASE:site-BASE+4], site)
        assert ins.mnemonic == "bl" and int(ins.op_str[1:], 0) == dest
    assert unpack("<I", stock[GATE_SLOT-BASE:GATE_SLOT-BASE+4]) == (GATE,)
    assert unpack("<I", stock[CFG_SLOT-BASE:CFG_SLOT-BASE+4]) == (CFG,)
    return digest


def clip(value, lo, hi):
    return max(lo, min(hi, value))


def trunc(num, den):
    sign = -1 if (num < 0) != (den < 0) else 1
    return sign * (abs(num) // abs(den))


def project(lo, hi):
    score = 4 * lo - hi
    if score <= 0x4ff7:
        x, y, slope = 0x7428, 0x2908, 0x40
    elif score <= 0x83d7:
        x, y, slope = 0x6428, 0x2d08, 0x66
    elif score <= 0xbfff:
        x, y, slope = 0x5028, 0x3500, 0xae
    else:
        x, y, slope = 0x4000, 0x4000, 0x125
    offset = trunc((y - lo + ((slope * (x - hi) + 128) >> 8)) * 256, (slope + 64) * 4)
    return clip(lo + offset, 0, 65535), clip(hi + 4 * offset, 0, 65535)


def lookup_model(lo, hi, center, average):
    _, coord = project(lo, hi)
    if coord > 0x5028:
        slope = 0x71 if coord > 0x6428 else 0x4b
        output = 0x16a8 + ((slope * (coord - 0x6428) + 128) >> 8)
    else:
        slope = (256*(4300-center)+(0x5028-0x4000)//2)//(0x5028-0x4000) if coord>0x4000 else 0x72
        output = center + ((slope * (coord - 0x4000) + 128) >> 8)
    if output < center and average:
        output = (output + center) // 2
    return clip(output, 0, 65535)


def reciprocal(value):
    return (K + value // 2) // value if value else K


def signed(value, width):
    return (value + (1 << (width-1))) % (1 << width) - (1 << (width-1))

def invert(value, xs, ys, count, mode):
    end = clip(count, 3, 20)
    # Index i names the segment between numbered knots i and i+1.
    # Knot zero is stored separately by the firmware.
    i = next((i for i in range(end-1) if value > xs[i+1]), end-1)
    args = (value, xs[i+1], xs[i], ys[i+1], ys[i])
    if mode & 1:
        args = tuple(map(reciprocal, args))
    value, x1, x0, y1, y0 = args
    width = 64 if mode & 1 else 32
    result = y1
    if x0 != x1:
        numerator = signed((value-x1)*(y0-y1),width)
        result = signed(y1 + trunc(numerator,x0-x1),width)
    if mode & 1:
        result = reciprocal(min(K, max(0, result) & 0xffffffff))
    return clip(result, 1, 65535), i, args


def replay(stock, case, caller, observed):
    lo, hi, gate, enabled, mode, count, xs, ys, center, average = case
    packed = hi << 16 | lo
    fixed = bool(gate & 1 and enabled & 16 and mode & 2)
    normal = not fixed
    expected_lookup = lookup_model(lo, hi, center, average) if normal else None
    curve = bool(gate & 1 and enabled & 16 and not fixed)
    if curve:
        expected, segment, operands = invert(expected_lookup, xs, ys, count, mode)
    else:
        expected = 3200 if fixed else expected_lookup
        segment = operands = None

    gate_bytes = bytearray(0xc90)
    gate_bytes[0] = gate
    gate_bytes[0xe] = 0x20 if average else 0x60
    gate_bytes[0x632:0x634] = pack("<H", 0x4000)
    gate_bytes[0xc50] = center - 3200
    gate_bytes[0xc54:0xc56] = pack("<H", 65535)
    cfg_bytes = bytearray(0x500)
    cfg_bytes[3], cfg_bytes[6], cfg_bytes[31] = enabled, mode, count
    cfg_bytes[0x4a0:0x4c8] = pack("<20H", *ys[1:])
    cfg_bytes[0x70:0x98] = pack("<20H", *xs[1:])
    cfg_bytes[0x4c8:0x4cc] = pack("<HH", ys[0], xs[0])

    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    code_pages = {page for lo, hi in RANGES for page in range(lo & ~4095, ((hi-1) & ~4095) + 1, 4096)}
    data_pages = {page for lo, hi in DATA for page in range(lo & ~4095, ((hi-1) & ~4095) + 1, 4096)}
    for page in code_pages | data_pages:
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in code_pages else 0))
        vm.mem_write(page, stock[page-BASE:page-BASE+4096])
    vm.mem_write(GATE, bytes(gate_bytes))
    vm.mem_write(CFG, bytes(cfg_bytes))
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(OUT, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    destination = bytearray(b"\xa5" * 4096)
    vm.mem_write(OUT, bytes(destination))
    values = {r: 0x56300000 + i for i, r in enumerate(R)}
    values[R[0]] = hi if caller else packed
    if caller:
        values.update({R[4]: OUT, R[5]: 90, R[6]: lo})
    for r, value in values.items():
        vm.reg_write(r, value)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, STOP | 1)
    reads, edges, actual_ops, owner_path, writes = [], [], [], [], []

    def code(_vm, pc, size, _):
        assert contains(RANGES, pc, size), f"unexpected PC {pc:#x}"
        if ENTRY <= pc < 0x63ae5e76:
            owner_path.append(pc)
        if pc == BL + 4:
            assert vm.reg_read(R[0]) == expected
        if pc in (ENTRY, LOOKUP, PROJECTION, NORMALIZER, 0x63ae5e2e, 0x63ae5e16, 0x63d90314):
            edges.append((pc, vm.reg_read(R[0])))
        if pc in (0x63d91d42, 0x63d90270):
            sp = vm.reg_read(a.UC_ARM_REG_SP)
            if pc == 0x63d91d42:
                actual_ops.append(tuple(vm.reg_read(r) for r in R[:4]) + unpack("<I", vm.mem_read(sp, 4)))
            else:
                register_words = tuple(vm.reg_read(r) for r in R[:4])
                stack_words = unpack("<6I", vm.mem_read(sp, 24))
                words = register_words + stack_words
                actual_ops.append(tuple(words[i] | words[i+1] << 32 for i in range(0, 10, 2)))

    def mem(_vm, access, addr, size, value, _):
        allowed = ((SP-512, SP), (OUT+0x202, OUT+0x203),
                   (OUT+0x204, OUT+0x208), (OUT+0x208, OUT+0x20a))
        if access == u.UC_MEM_READ:
            assert contains(allowed + DATA, addr, size), (hex(vm.reg_read(a.UC_ARM_REG_PC)), hex(addr), size)
            if CFG+0x70 <= addr < CFG+0x98 or CFG+0x4a0 <= addr < CFG+0x4cc:
                reads.append((addr-CFG, size))
        else:
            assert contains(allowed, addr, size), (hex(vm.reg_read(a.UC_ARM_REG_PC)), hex(addr), size)
            if OUT <= addr < OUT+4096:
                writes.append((addr-OUT, size, value))

    if observed:
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, mem)
    vm.emu_start((PACK if caller else ENTRY) | 1, STOP, count=10000)
    assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
    result = vm.reg_read(R[0])
    assert result == (clip(expected, 1500, 50000) if caller else expected), (case[:6], result, expected)
    if caller:
        destination[0x202] += 1
        destination[0x204:0x20a] = pack("<IH", 90, clip(expected, 1500, 50000))
    assert vm.mem_read(OUT, 4096) == destination
    assert vm.mem_read(GATE, len(gate_bytes)) == gate_bytes
    assert vm.mem_read(CFG, len(cfg_bytes)) == cfg_bytes
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    saved = {r: values[r] for r in R[4:12]}
    if caller:
        saved[R[6]] = packed
    assert [vm.reg_read(r) for r in saved] == list(saved.values())
    if observed:
        expected_edges = [(ENTRY, packed)]
        if fixed:
            expected_edges.append((0x63d90314, packed))
        else:
            coord = project(lo, hi)[1]
            ret = 0x63ae5e2e if curve else 0x63ae5e16
            delta = (coord-hi) & 65535
            expected_edges.extend([(LOOKUP, packed), (PROJECTION, packed), (NORMALIZER, coord),
                                   (ret, delta << 16 | expected_lookup)])
        assert edges == expected_edges, (edges, expected_edges)
        assert actual_ops == ([operands] if curve else [])
        expected_reads = []
        if curve:
            expected_reads.extend((0x70+2*i, 2) for i in range(min(segment+1, clip(count, 3, 20)-1)))
            expected_reads.extend([(0x70+2*(segment-1), 2), (0x4a0+2*(segment-1), 2)]
                                  if segment else [(0x4ca, 2), (0x4c8, 2)])
            expected_reads.extend([(0x70+2*segment, 2), (0x4a0+2*segment, 2)])
        assert reads == expected_reads, (segment, reads, expected_reads)
        expected_writes = [(0x204, 4, 90), (0x202, 1, 0xa6), (0x208, 2, clip(expected, 1500, 50000))]
        assert writes == (expected_writes if caller else [])
    return result, expected_lookup, segment, owner_path


def main(image, index):
    stock = Path(image).read_bytes()
    assert __debug__ and len(stock) == 16674456 and sha256(stock).hexdigest() == IMAGE_SHA256
    assert u.__version__ == "2.1.4" and capstone.__version__ == "5.0.7"
    index_digest = check_index(index, stock)
    result_digest = sha256()
    counts, coverage, segments, key_equalities, strides = Counter(), set(), set(), set(), set()
    for profile, (gate, enabled, mode), count, (lo, hi), caller in product(
        range(2), [(1, 16, 0), (1, 16, 1), (1, 16, 2), (0, 16, 0), (1, 0, 0), (0x81,0x90,0xa0), (0x81,0x90,0xa1), (0x81,0x90,3), (0x80,0x90,3), (0x81,0x80,3)],
        [0, 7, 255], [(4000, 36000), (8600, 34000), (12000, 33000), (15000, 33000),
                       (23500, 30000), (27500, 29500), (30500, 28700), (11000,10000)], [False, True],
    ):
        keys = [12500 - 370*i - i*i*2 + profile*183 for i in range(21)]
        keys[6] = 10230
        xs = tuple(keys)
        ys = tuple((10200 if profile == 0 else 42000) - (320 if profile == 0 else 510)*i - i*i for i in range(21))
        case = lo, hi, gate, enabled, mode, count, xs, ys, 3200 + profile*42, bool(profile)
        coord = project(lo, hi)[1]

        assert all(0 < right < left <= 65535 for points in (xs, ys)
                   for left, right in zip(points, points[1:]))
        direct = replay(stock, case, caller, False)
        result, level, segment, observed = replay(stock, case, caller, True)
        assert direct[:3] == (result, level, segment)
        coverage.update(observed)
        strides.update(zip(observed, observed[1:]))
        if segment is not None:
            segments.add(segment)
            if level in xs[1:clip(count, 3, 20)]:
                key_equalities.add((mode & 1, xs.index(level), segment))
        key = ("reciprocal" if mode & 1 else "linear") if segment is not None else ("fixed" if level is None else "gate_clear")
        counts[key + ("_caller" if caller else "_direct")] += 1
        result_digest.update(repr((case, caller, result, level, segment)).encode("ascii") + b"\n")
    widths = {}
    regular_x = (65535,65534,65533,60000,*range(59999,59982,-1))
    regular_y = (65535,65534,65533,18,*range(17,0,-1))
    equal_x = (10000,10000,*range(9000,8981,-1))
    equal_y = (40000,23000,*range(20000,19981,-1))
    for label,lo,hi,xs,ys in [('wide',30500,28700,regular_x,regular_y),
                              ('equal',4000,36000,equal_x,equal_y),
                              ('before_add_wrap',30500,28700,(65535,65534,32897,32896,*range(32701,32684,-1)),
                               (65535,65534,65408,127,*range(126,109,-1))),
                              ('add_wrap',30500,28700,(65535,65534,32897,32896,*range(32701,32684,-1)),
                               (65535,65534,65409,128,*range(126,109,-1)))]:
        for mode,caller in product((0xa0,0xa1),(False,True)):
            case = lo,hi,0x81,0x90,mode,3,xs,ys,3200,False
            result,level,segment,observed = replay(stock,case,caller,True)
            assert replay(stock,case,caller,False)[:3] == (result,level,segment)
            if not caller:
                widths[label+hex(mode)] = result
            counts['width_caller' if caller else 'width_direct']+=1
            result_digest.update(repr((case, caller, result,level,segment)).encode()+b'\n')
    # Place the same independently predicted level in each segment of a 20-step curve.
    all_segments = {'raw':set(),'reciprocal':set()}
    lo,hi = 11000,10000
    level = lookup_model(lo,hi,3200,False)
    for idx,mode,caller in product(range(20),(0xa0,0xa1),(False,True)):
        xs = tuple(level+(idx-j)*40+20 for j in range(21))
        ys = tuple(38000-390*j for j in range(21))
        case = lo,hi,0x81,0x90,mode,20,xs,ys,3200,False
        result,actual_level,actual_segment,_ = replay(stock,case,caller,True)
        assert replay(stock,case,caller,False)[:3] == (result,level,idx)
        assert actual_segment == idx and level == actual_level
        method = 'reciprocal' if mode & 1 else 'raw'
        all_segments[method].add(idx)
        counts['sweep_caller' if caller else 'sweep_direct']+=1
        result_digest.update(repr((case,caller,result,idx)).encode()+b'\n')
    assert all(items == set(range(20)) for items in all_segments.values())
    assert widths['before_add_wrap0xa0']==65535 and widths['add_wrap0xa0']==1
    assert widths['wide0xa0']==65535 and widths['equal0xa0']==equal_y[1]
    decode = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    owner = list(decode.disasm(stock[ENTRY-BASE:0x63ae5e76-BASE], ENTRY))
    owner_starts = {ins.address for ins in owner}
    branches = [ins for ins in owner if ins.mnemonic.startswith("b") and ins.mnemonic not in
                ("bl", "b", "b.w") or ins.mnemonic == "cbnz"]
    for ins in branches:
        destinations = {int(ins.op_str.split("#")[-1], 0), ins.address + ins.size}
        assert {(ins.address, target) for target in destinations} <= strides
    assert len(owner_starts) == 122 and coverage == owner_starts
    assert key_equalities == {(0, 6, 6), (1, 6, 6)}, key_equalities
    print(json.dumps({"image": IMAGE_SHA256, "index": index_digest, "cases_per_run": counts,
                      "width_cases":widths, "twenty_row_sweep":{k:sorted(v) for k,v in all_segments.items()}, "curve_segments": sorted(segments), "exact_keys": sorted(key_equalities),
                      "owner_explicit_branch_outcomes": 2*len(branches),
                      "owner_instruction_starts": [hex(x) for x in sorted(coverage)],
                      "trace_sha256": result_digest.hexdigest()}, sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:])
```

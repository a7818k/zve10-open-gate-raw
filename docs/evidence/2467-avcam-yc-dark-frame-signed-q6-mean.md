# E2467 — Signed Q6 mean of dark-frame photo samples

The stock routine at `0x639438b8` reduces a signed dark-frame lane sum and its sample count to a signed Q6 mean. The two stock extractions reproduced every one of its 73 callable instruction addresses and the four original calls that publish means to the output record. The exact S9R function advances from **DECOMPILED to SPEC_READY**.

## Scalar contract

The routine accepts a writable status record, a signed 32-bit sum S and a nonnegative signed 32-bit count N in r0 through r2. Its result is a signed word in r0. A zero count returns zero and sets status byte +0xb to 1. For a positive count the stock arithmetic is:

1. Set M = 2³¹ − 1 and A = min(abs(S), M). The literal and conditional move at `0x639438d4` map the magnitude of INT32_MIN to M.
2. Select k = max(0, bit_length(A) − 25), in [0, 6], and D = N >> k. When D is zero, return zero and write 2 at status +0xb.
3. Compute B = min(M, (A << (6 − k)) + floor(D / 2)). The stock divider at `0x635d9da0` computes floor(B / D). Restore the sign of S. Success preserves the status byte.

The bias rounds the adjusted ratio (A << (6 − k)) / D to nearest, with half ties away from zero after restoring the sign. Saturation of the biased numerator can reduce that result. A count with discarded low bits can also change the result relative to division using the original count. The 137 direct calls exercise both signs, all six shift thresholds and neighbors, count residues, half ties, both status writes and the signed endpoint.

For zero-initialized lanes with u16 black coefficient C, each u16 sample contributes a residual in [−C, 16,383 − C] after the sample's low two bits are discarded. With a valid plane and ROI and representable intermediate sums, N(−C) ≤ S ≤ N(16,383 − C). In particular |S| ≤ 65,535N. Selecting any nonzero k requires |S| ≥ 2^(24+k), so N > 2^k. A valid accumulated lane with N > 0 therefore has a positive D. The status-2 tests exercise the scalar ABI with sums and counts outside those lane bounds.

## Original publication

E2457 identifies the caller context, and E2461 verifies the stock four-lane reducer at `0x63943964`. Each replay starts at `0x63944174` within `0x63943f60` with prepared source, descriptor, zero accumulators and mode byte +0x49 clear. It runs the stock reducer and the four mean calls at `0x639441a6`, `0x639441b4`, `0x639441c2` and `0x639441d0`. The verifier checks the accumulator words against a separate pixel reduction. It then verifies each original argument and return address, the four word stores and the entire 4 KiB destination page. The unchanged status sentinel, source, descriptor, SP and saved registers are checked after each window. Execution ends at `0x639441d8`, after all four stores.

| ROI | Samples per lane | Coefficients | Observed result |
| --- | ---: | --- | --- |
| 12 × 8 | 24 | 0 and 96 | Two lanes change sign. |
| 256 × 128 | 8,192 | 0 and 96 | Each publication spans three scale bands. |
| 512 × 512 | 65,536 | 0 and 33,279 | The first lane reaches INT32_MIN and publishes −2,097,151. |
| 1,024 × 512 | 131,072 | 0 and 96 | With zero coefficient the fourth lane selects k = 6 and publishes 1,048,448. |

Both coefficient settings in a pair use identical source pixels. The stock coefficient is zero. The test stages the other coefficients in private guest memory. The 512 × 512 fixture establishes arithmetic reachability of INT32_MIN. Physical calibration and live sensor inputs remain open.

The longest of eight joined windows took 5,903,606 instructions under a 30-million-instruction cap. All 137 scalar calls and eight joined windows also passed from restored initial state with the code hook removed. The uninstrumented reruns check the same outputs and return or stop. Instruction coverage, store order and call arguments come from the instrumented run.

## Dashboard credit

Both `2ed05404` and `44766014` contain the same 172-byte E7020 index row. Its 168 callable bytes end before the literal at `0x63943960` and hash to `ae8feb231fdcd7c942556d7357c7faa83e53754f0ce7b05aca6c4473c9fd321f`. E2461 credited the two reducers and left the Q6 mean open at the signed endpoint and insufficient-count guard. The adjacent integer mean already carries E7042. This record adds one Q6 mean promotion worth 0.0002063841 percentage points on the fixed dashboard.

## Reproduction

Save the Python fence as `dark_mean.py` under a temporary directory named by `PACKET`. Save `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) alongside it. Use Python with assertions and Unicorn 2.1.4 from the repository root. The dark-frame verifier also checks Capstone 5.0.7. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Both images contain 16,674,456 bytes and have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The loader maps them at `0x635c6000`. The verifier checks the corrected index's logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/dark_mean.py" "$IMAGE_A" "$INDEX" > "$PACKET/dark_mean-a.json"
python -B "$PACKET/dark_mean.py" "$IMAGE_B" "$INDEX" > "$PACKET/dark_mean-b.json"
cmp "$PACKET/dark_mean-a.json" "$PACKET/dark_mean-b.json"
```

The two JSON receipts have SHA-256 `d8b6687a5e5ce6500ec477ffe064e52c08b63cd2f57320236059ea280b79113f`.

## dark_mean.py

```python
"""Verify the native YC dark-frame Q6 mean and its four publication sites."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
SP, SOURCE, STATUS, DEST, RET = 0x21000800, 0x21100000, 0x23000000, 0x23002000, 0x23004000
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
REDUCER, REDUCER_END = 0x63943964, 0x63943a60
MEAN, MEAN_END = 0x639438b8, 0x63943960
CALLER, WINDOW, STOP = 0x63943f60, 0x63944174, 0x639441d8
SITES = (0x639441a6, 0x639441b4, 0x639441c2, 0x639441d0)
STORES = (0x639441ae, 0x639441bc, 0x639441ca, 0x639441d4)
COEFFICIENT = 0x6433c5ea
M = (1 << 31) - 1


def average(total, count):
    if count == 0:
        return 0, 1
    magnitude = min(abs(total), M)
    shift = max(0, magnitude.bit_length() - 25)
    divisor = count >> shift
    if divisor == 0:
        return 0, 2
    biased = (magnitude << (6 - shift)) + divisor // 2
    value = min(M, biased) // divisor
    return (-value if total < 0 else value), None


def reduce_grid(samples, stride, x, y, w, h, black, initial):
    assert 0 < stride <= 0xffff and len(samples) % stride == 0
    rows = len(samples) // stride
    assert 0 < rows <= 0xffff and SOURCE + 2 * len(samples) <= 1 << 32
    assert all(0 <= field <= 0xffff for field in (x, y, w, h, black))
    xx, yy, ww, hh = [n & ~1 for n in (x, y, w, h)]
    assert xx + ww <= stride and yy + hh <= rows
    assert len(initial) == 8 and all(0 <= count <= M for count in initial[4:])
    assert all(0 <= sample <= 0xffff for sample in samples)
    per_lane = (ww // 2) * (hh // 2)
    assert all(count + per_lane <= M for count in initial[4:])
    sums, counts = list(initial[:4]), list(initial[4:])
    for row,column in product(range(hh),range(ww)):
        lane = (row % 2)*2 + (column % 2)
        sums[lane] += (samples[(yy+row)*stride+xx+column]//4)-black
        assert -M-1 <= sums[lane] <= M
        counts[lane] += 1
    return sums+counts


def verify(image_file, index_file):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    raw = Path(image_file).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    assert u.__version__ == "2.1.4" and capstone.__version__ == "5.0.7"
    digest = verify_index(index_file)
    cs = capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB)
    def stock(a,n):
        assert BASE <= a and a+n <= BASE+len(raw)
        return raw[a-BASE:a-BASE+n]

    def word(a):
        return struct.unpack("<I",stock(a,4))[0]

    table = (0x63943980 + 4 + word(0x63943a60)) & 0xffffffff
    assert table == 0x645a21e4 and table + word(0x63943a64) == 0x645a9a60
    assert word(0x645a9a60) + 0x7a == COEFFICIENT
    assert stock(COEFFICIENT, 2) == bytes(2) and word(MEAN_END) == 0x80000001
    with sqlite3.connect(Path(index_file).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for entry, size in ((REDUCER, 324), (MEAN, 172)):
            row = db.execute("select size,region,origins from function where va=?", (entry,)).fetchall()
            assert row == [(size, "code", "prologue")]
        for site, callee in ((0x6394417a, REDUCER), *((site, MEAN) for site in SITES)):
            row = db.execute("select caller_va,callee_va,kind from call_edge where site_va=?", (site,)).fetchall()
            assert row == [(CALLER, callee, "bl")]
            instruction = next(cs.disasm(stock(site, 4), site))
            assert (instruction.mnemonic, instruction.op_str) == ("bl", f"#{callee:#x}")
        for lane, site in enumerate(STORES):
            instruction = next(cs.disasm(stock(site, 4), site))
            assert instruction.mnemonic in ("str", "str.w")
            assert instruction.op_str == f"r0, [r5, #{0x80 + lane * 4:#x}]"

    static = {ins.address for ins in cs.disasm(stock(MEAN, MEAN_END - MEAN), MEAN)}
    pcs = set()
    coverage = Counter()
    hash_output = sha256()
    grids = []

    def run(*, descriptor=None, samples=b"", sums_counts=None, black=0, summed=None, count=None):
        window = descriptor is not None
        start, stop = (WINDOW, STOP) if window else (MEAN, RET)
        regions = [(MEAN, MEAN_END), (0x635d9da0, 0x635da034)]
        if window:
            regions.extend(((WINDOW, STOP), (REDUCER, REDUCER_END)))
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        size = (len(raw) + 4095) & ~4095
        vm.mem_map(BASE, size, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(BASE, raw)
        vm.mem_write(COEFFICIENT, struct.pack("<H", black))
        stack_base = SP & ~4095
        vm.mem_map(stack_base, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(SOURCE, max(4096, (len(samples) + 4095) & ~4095), u.UC_PROT_READ)
        vm.mem_map(STATUS, 0x3000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(STATUS, bytes([0xd7]) * 4096)
        vm.mem_write(STATUS + 0x49, bytes(1))
        vm.mem_write(DEST, bytes([0xcd]) * 4096)
        initial_status = bytes(vm.mem_read(STATUS, 0x3000))
        registers = {4:STATUS, 5:DEST, 6:SP+0x7c, 7:0x11220007, 8:0x11220008,
                     9:0x11220009, 10:0x1122000a, 11:0 if window else 0x1122000b}
        if window:
            vm.mem_write(SOURCE, samples)
            vm.mem_write(SP+0x9c, descriptor)
            outputs = [average(v, n)[0] for v, n in zip(sums_counts[:4], sums_counts[4:], strict=True)]
            expected_status = 0xd7
        else:
            registers.update({0:STATUS, 1:summed & 0xffffffff, 2:count})
            value, error = average(summed, count)
            expected_status = 0xd7 if error is None else error
        for i, v in registers.items():
            vm.reg_write(REG[i], v)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RET | 1)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
        initial_context = vm.context_save()
        initial_stack = bytes(vm.mem_read(stack_base, 8192))
        insns = 0
        calls, stores = [], []
        reducer_visits = 0

        def step(machine, pc, width, _):
            nonlocal insns, reducer_visits
            insns += 1
            assert any(lo <= pc and pc + width <= hi for lo, hi in regions), hex(pc)
            if MEAN <= pc < MEAN_END:
                pcs.add(pc)
            if pc == REDUCER:
                reducer_visits += 1
            if pc == MEAN and window:
                calls.append(tuple(machine.reg_read(reg) for reg in
                                   (REG[0], REG[1], REG[2], arm.UC_ARM_REG_LR)))
            if pc in STORES:
                stores.append((pc, machine.reg_read(REG[5]), machine.reg_read(REG[0])))

        hook = vm.hook_add(u.UC_HOOK_CODE, step)
        for instrumented in (True, False):
            if not instrumented:
                vm.hook_del(hook)
                vm.context_restore(initial_context)
                vm.mem_write(stack_base, initial_stack)
                vm.mem_write(STATUS, initial_status)
            vm.emu_start(start | 1, stop, count=30000000)
            assert vm.reg_read(arm.UC_ARM_REG_PC) == stop and vm.reg_read(arm.UC_ARM_REG_SP) == SP
            assert all(vm.reg_read(REG[i]) == registers[i] for i in range(4, 12))
            assert vm.mem_read(STATUS+0xb, 1)[0] == expected_status
            if window:
                assert list(struct.unpack("<8i", vm.mem_read(SP+0x7c, 32))) == sums_counts
                assert vm.mem_read(SP+0x9c, len(descriptor)) == descriptor
                assert vm.mem_read(SOURCE, len(samples)) == samples
                expected_page = bytearray([0xcd]) * 4096
                struct.pack_into("<4i", expected_page, 0x80, *outputs)
                assert vm.mem_read(DEST, 4096) == expected_page
            else:
                assert vm.reg_read(REG[0]) == value & 0xffffffff
        if window:
            assert reducer_visits == 1
            assert calls == [(STATUS, v & 0xffffffff, n, (site+4) | 1)
                             for v, n, site in zip(sums_counts[:4], sums_counts[4:], SITES, strict=True)]
            assert stores == [(site, DEST, v & 0xffffffff) for site, v in zip(STORES, outputs, strict=True)]
            grids.append(dict(rectangle=list(struct.unpack("<II6H", descriptor)[2:]),
                              source_sha256=sha256(samples).hexdigest(), black=black,
                              sums=sums_counts[:4], counts=sums_counts[4:],
                              shifts=[max(0, min(abs(v), M).bit_length()-25) for v in sums_counts[:4]],
                              outputs=outputs))
            hash_output.update(struct.pack("<8i4i", *sums_counts, *outputs))
        coverage["maximum_instructions"] = max(coverage["maximum_instructions"], insns)
        coverage["window_0" if window else "scalar_0"] += 1
        coverage["hook_free_controls"] += 1

    # Realizable sums for a single lane with a fixed black level of 8192.
    for shift in range(1,7):
        threshold = 1 << (24+shift)
        for mag in (threshold-1, threshold, threshold+1):
            for sign in (-1,1):
                n = (mag+8190)//8191
                for count in (n, n+1, n+63):
                    assert -8192*count <= sign*mag <= 8191*count
                    run(summed=sign*mag,count=count)
        # Scalar ABI guards only: no valid lane can have this magnitude and count.
        for count in (1, (1 << shift)-1):
            run(summed=threshold,count=count)
        run(summed=threshold,count=1 << shift)
    for total,count in ((0,0),(0,9),(1,128),(-1,128),(1,129),(-1,129),
                        (1,127),(-1,127),(M,131081),(-M,131081),(-M-1,65536)):
        run(summed=total,count=count)

    # Every compared window uses the same source bytes for both black settings.
    # Positive halfwords vary by lane. The 512 by 512 grid realizes INT32_MIN.
    for width,height,levels,coefficients in (
            (12,8,(7,21,111,255),(0,96)),
            (256,128,(4095,8191,12000,16383),(0,96)),
            (512,512,(511,1023,8191,16383),(0,33279)),
            (1024,512,(511,1023,8191,16382),(0,96))):
        stride,rows = width+4,height+4
        samples = [4*levels[(row%2)*2+column%2]+1
                   for row in range(rows) for column in range(stride)]
        request = struct.pack("<II6H",0,SOURCE,stride,rows,2,2,width,height)
        packed = struct.pack(f"<{len(samples)}H",*samples)
        for black in coefficients:
            model = reduce_grid(samples,stride,2,2,width,height,black,[0]*8)
            count = width*height//4
            assert model == [(level-black)*count for level in levels]+[count]*4
            run(descriptor=request,samples=packed,black=black,
                sums_counts=model)
    assert pcs == static and len(pcs) == 73
    assert coverage["scalar_0"] == 137 and coverage["window_0"] == 8
    return {"image_sha256": IMAGE_SHA256, "index_logical_sha256": digest,
            "output_sha256": hash_output.hexdigest(), "observations": dict(coverage), "grids": grids,
            "entries": {hex(MEAN): {"callable_end": hex(MEAN_END), "executed_pcs": len(pcs),
                                    "static_pcs": len(static), "unobserved_pcs": [],
                                    "native_body_sha256": sha256(stock(MEAN, MEAN_END-MEAN)).hexdigest()}}}


if __name__ == "__main__":
    print(json.dumps(verify(*sys.argv[1:]), indent=2, sort_keys=True))
```

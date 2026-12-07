# E2531 — Forward color calibration through three photographic callers

The forward color routine at `0x63ae5c10` accepts a word in r0. [E2361](2361-avcam-calibrated-color-level-selection-and-reciprocal-limits.md) established its scalar handoff to the packing wrapper. The present replay runs from the complete native entry or a prepared original caller suffix, executes the converter, and checks the packed result after the forward owner's POP. All three direct BL sites in the corrected index now reach native return.

| Caller BL | Source verified by the replay |
| --- | --- |
| `0x63aea174` | The preceding LDRB loads the request from the prepared source record. |
| `0x63af0850` | The LDRB at `0x63af084a` supplies the byte. The original MUL uses the staged value 100 in r5, consistent with the earlier immediate at `0x63af083e`. |
| `0x63af8efc` | The original byte loads and zero-flag branch at `0x63af8ef0` feed the immediate 100 and multiply for this BL. |

The initial mode gates test bit 0 of the first object's byte and bit 4 at +3 of the second. If either is clear, the original input word passes to the wrapper. Otherwise the count byte is clipped to 3–20. The scan compares unsigned halfword keys with the full request, chooses the first eligible segment or falls through to the last, and loads the preceding endpoint from the table or the separately stored initial pair. The verifier checks the order of scanned keys and the five operands passed to the selected interpolation routine.

Raw mode uses a signed low-word multiply, signed division toward zero and a word addition. Reciprocal mode transforms the input and both endpoints, uses the verified signed 64-bit interpolator and converts its result back through the stock rounded reciprocal. Equal coordinates return the designated ordinate. The measured selected scalar is constrained to 1–65,535 on the curve path. Only the packing wrapper unconditionally narrows its input to a halfword. This distinction is checked at both native entries with direct requests including 65,535, 65,536, 0x80000000 and 0xffffffff. The two multiplying callers are also exercised at requests 0, 100, 1,200 and 25,500.

The original converter returns via the calibrated coefficient fallback, the table route, or finite powered lanes under independently staged settings. The active power tests place the first lane around the 7.5 output rounding boundary and the second near the 16-bit cap. An early observed run on a finite input took an unexpected math-library path while its hook-free control returned the predicted result. Restricting read observation to the key table restored agreement. Every final observed run still checks the original instruction path and write bounds. Both profiles check the exact packed result, calibrated input pages, SP and saved registers.

Each extraction produced **3,028 observed returns and 3,028 hook-free returns**. Both raw and reciprocal modes selected every segment in three- and twenty-entry tables, including the first and last. The receipts distinguish equal operands and both scalar clipping endpoints. All 100 instructions in the 264-byte native body and both outcomes of all six local conditional branches executed. The 276-byte corrected-index span includes additional literals and alignment after the last native path.

The existing E2361 **DECOMPILED** grade advances to **SPEC_READY** for this owner's local calculation on the stated gate, table and returning converter paths. The original caller windows check up to the instruction immediately after each BL. The enclosing callers, physical calibration provenance and converter modes outside their cited domains remain open.

Save `color_edges.py` from [E2519](2519-avcam-color-table-length-and-paired-endpoint-corrections.md), `color_thresholds.py` from [E2525](2525-avcam-color-pair-threshold-width-and-calibrated-slopes.md), and `power_packing.py` from [E2529](2529-avcam-color-scalar-packing-and-finite-powered-returns.md) in the same `PACKET` directory.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in forward_color; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `forward_color.py` | `31b27cf219f15173382279f6477259d9c189260dc2bf71ec592532866e4ffc2a` |

## forward_color.py

```python
"""Model and replay the stock forward photographic scalar and packed return."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index

from collections import Counter
from struct import unpack_from
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from color_edges import model as pair_model
from color_thresholds import oracle as fallback
from power_packing import (BASE, CALL, CALLER_SAVED, CONVERTER, PAGES, POWER, SAVED, SLOT,
                           STACK, WRAPPER, WRAPPER_PC, model, power_result, truncate)

FORWARD, END, PARENT, PARENT_RETURN = 0x63AE5C10, 0x63AE5D18, 0x63AEA172, 0x63AEA178
GATE, CFG, CFG_SLOT = 0x643349B8, 0x64338060, 0x645A5C48
SP, SYNTH_RETURN, ARG = STACK + 2048, STACK + 8192, STACK + 12288
K = 2048000000
INTERP_RAW, INTERP_RECIP = 0x63D91D42, 0x63D90270
EXTRA_CODE = (0x63D8E000, 0x63D11000, 0x63AEA000, 0x63D91000, 0x63AD5000, 0x63AD6000)
DATA_PAGES = {x & ~4095 for x in (GATE, GATE+0xc90, CFG, SLOT, CFG_SLOT, 0x63DD2000)}
VFP = (a.UC_ARM_REG_D8, a.UC_ARM_REG_D9, a.UC_ARM_REG_D10)


def reciprocal(value):
    return (K + value // 2) // value if value else K


def signed(value, width):
    return (value + 2**(width-1)) % 2**width - 2**(width-1)


def forward_oracle(request, gate, enabled, mode, count, keys, values, previous):
    if not ((gate & 1) and (enabled & 16)):
        return request, None, (), None
    length = max(3, min(20, count))
    idx = next((i for i in range(length-1) if keys[i] < request), length-1)
    x1, y1 = keys[idx], values[idx]
    x0, y0 = (keys[idx-1], values[idx-1]) if idx else previous
    args = (request, x1, x0, y1, y0)
    if mode & 1:
        args = tuple(map(reciprocal, args))
    point, x1, x0, y1, y0 = args
    value = y1
    if x0 != x1:
        width = 64 if mode & 1 else 32
        numerator = signed((point-x1)*(y0-y1), width)
        value = signed(y1 + truncate(numerator * (-1 if x0 < x1 else 1), abs(x0-x1)), width)
    preclip = value
    if mode & 1:
        value = reciprocal(min(max(0, value) & 0xFFFFFFFF, K))
    return max(1, min(65535, value)), idx, args, preclip


def replay(data, case, observed):
    route, start, request, gate, enabled, mode, count, keys, values, previous = case
    scalar, segment, operands, preclip = forward_oracle(*case[2:])
    stop = {PARENT:PARENT_RETURN,MULT_A:0x63af0854,MULT_B:0x63af8f00}.get(start,SYNTH_RETURN)
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    code_pages = set(PAGES + EXTRA_CODE) | {MULT_A&~4095,MULT_B&~4095}
    for page in sorted(code_pages | DATA_PAGES):
        vm.mem_map(page, 4096, 5 if page in code_pages else 1)
        vm.mem_write(page, data[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, 3)
    vm.mem_map(ARG, 4096, 1)
    vm.mem_write(ARG+3, bytes([request & 255]))
    if start in (MULT_A,MULT_B):
        assert request % 100 == 0 and 0 <= request//100 < 256
        vm.mem_write(ARG + (0x274 if start==MULT_A else 0x1b),bytes([request//100]))
    vm.mem_write(STACK, b"\xA5" * 4096)
    vm.mem_write(GATE, bytes([gate, 16 if route == "powered" else 0]))
    vm.mem_write(CFG, bytes([1 if route == "paired" else 0, 0, 0, enabled, 0, 0, mode]))
    vm.mem_write(CFG+31, bytes([count]))
    vm.mem_write(CFG+0x70, pack("<20H", *values))
    vm.mem_write(CFG+0x4a0, pack("<20H", *keys))
    vm.mem_write(CFG+0x4c8, pack("<HH", *previous))
    if route == "powered":
        low = scalar & 65535
        r = (K + low//2) // low if low else 0x7FFFFFFF
        # Both signed matrix outputs give finite, nonzero powers in these fixtures.
        coeff = (23813 + low%3, -(131070+low%4), 2**20, r, -(2**20))
        selector = (r, 0)
        divisor = 3
        vm.mem_write(GATE+0xc60, pack("<5i", *coeff))
        vm.mem_write(GATE+0xc74, pack("<4I2B", selector[0], 0, selector[1], 0, divisor, 211))
        x, y = model(scalar, coeff, selector)
        assert 0 <= min(x, y) <= max(x, y) <= 131073
        expected = power_result(x) | (power_result(y) << 16)
    elif route == "paired":
        lanes_a, lanes_b = (17500,)*20, (6500,)*20
        vm.mem_write(CFG+0x20, pack("<20H", *lanes_a))
        vm.mem_write(CFG+0x48, pack("<20H", *lanes_b))
        vm.mem_write(CFG+0xe8, pack("<4H", 256,512,768,1024))
        vm.mem_write(CFG+0x110, pack("<4I",5000,5600,7200,9000))
        expected = pair_model(scalar, lanes_a, lanes_b, mode&1, values, count)["packed"]
    else:
        vm.mem_write(GATE+0xc50, pack("<b", 1))
        vm.mem_write(GATE+0xc54, pack("<4H",142,41,5,3400))
        vm.mem_write(GATE+0x630, pack("<2H",0x4abc,0x4000))
        expected = fallback(scalar, 0, (1,142,41,5,3400,0x4abc,0x4000))
    fixtures = {page: vm.mem_read(page, 4096) for page in DATA_PAGES | {ARG}}
    saved = SAVED.copy()
    if start == PARENT:
        saved[a.UC_ARM_REG_R7] = ARG
    if start==MULT_A:
        saved[a.UC_ARM_REG_R5] = 100
        saved[a.UC_ARM_REG_R6] = ARG
    if start==MULT_B:
        vm.reg_write(a.UC_ARM_REG_R2,ARG)
    for reg, value in saved.items():
        vm.reg_write(reg,value)
    for i, reg in enumerate(VFP):
        vm.reg_write(reg, 0x1234567887654321+i)
    vm.reg_write(a.UC_ARM_REG_FPEXC, 1<<30)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, stop | 1)
    vm.reg_write(a.UC_ARM_REG_R0, request if start == FORWARD else 0xCC)
    path, seen_segments, calls, keys_read, powers, inner = [], [], [], [], [], []
    if observed:
        def code(_, pc, size, __):
            assert (pc & ~4095) in code_pages, hex(pc)
            path.append(pc)
            if pc == 0x63AE5C62:
                seen_segments.append(vm.reg_read(a.UC_ARM_REG_R6))
            if pc in (INTERP_RAW, INTERP_RECIP) and path[-2] in (0x63AE5D04,0x63AE5CD0):
                words = [vm.reg_read(reg) for reg in CALLER_SAVED]
                stack = vm.reg_read(a.UC_ARM_REG_SP)
                if pc == INTERP_RAW:
                    calls.append((*words, *unpack("<I",vm.mem_read(stack,4))))
                else:
                    calls.append((words[0] | words[1]<<32, words[2] | words[3]<<32,
                                  *unpack("<3Q",vm.mem_read(stack,24))))
            if pc == FORWARD:
                assert vm.reg_read(a.UC_ARM_REG_R0)==request
            if pc == CONVERTER:
                assert vm.reg_read(a.UC_ARM_REG_R0)==scalar & 65535
            if pc == WRAPPER:
                assert vm.reg_read(a.UC_ARM_REG_R0) == scalar
            if pc == POWER:
                words = [vm.reg_read(reg) for reg in CALLER_SAVED]
                powers.append(unpack("<2d",pack("<4I",*words)))
            if pc in (0x635DA0E0, 0x635DA29C, 0x63AD5FB0, 0x63D9018A):
                inner.append(pc)

        def read(_, access, address, size, value, __):
            assert address & ~4095 in code_pages | DATA_PAGES | {STACK, ARG}, hex(address)
            if CFG+0x4a0 <= address < CFG+0x4c8:
                keys_read.append((vm.reg_read(a.UC_ARM_REG_PC), (address-CFG-0x4a0)//2, size))

        def write(_, access, address, size, value, __):
            assert SP-1024 <= address < address+size <= SP

        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ,read,begin=CFG+0x4a0,end=CFG+0x4c7)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    try:
        vm.emu_start(start | 1, stop, count=20000)
    except u.UcError as error:
        raise RuntimeError(route, hex(vm.reg_read(a.UC_ARM_REG_PC)), [hex(pc) for pc in path[-10:]], case[:7], scalar, powers, inner) from error
    assert vm.reg_read(a.UC_ARM_REG_PC) == stop
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert all(vm.reg_read(reg) == value for reg,value in saved.items())
    assert all(vm.reg_read(reg) == 0x1234567887654321+i for i,reg in enumerate(VFP))
    assert all(vm.mem_read(page, 4096) == value for page,value in fixtures.items())
    actual = vm.reg_read(a.UC_ARM_REG_R0)
    assert actual == expected, (route, hex(actual), hex(expected), scalar, case)
    if observed:
        assert (PARENT in path and PARENT+2 in path) == (start == PARENT)
        assert [pc for pc in path if WRAPPER <= pc < WRAPPER+18] == list(WRAPPER_PC)
        assert path[-2:] == [0x63AE5CEC, 0x63AE5CEE]
        assert (0x63AE5C32 in path) == bool(gate & 1)
        assert (0x63AE5CE6 in path) == (segment is None)
        assert seen_segments == ([] if segment is None else [segment])
        assert calls == ([operands] if operands else [])
        assert (0x63AE5CD0 in path, 0x63AE5D04 in path) == (
            segment is not None and bool(mode&1), segment is not None and not (mode&1))
        if segment is not None:
            length = max(3,min(20,count))
            scanned = min(segment+1,length-1)
            assert [idx for pc,idx,size in keys_read if pc == 0x63AE5C50 and size == 2] == list(range(scanned))
        else:
            assert not keys_read
        if route == "powered":
            assert inner == [0x635DA0E0]
            assert powers == [(2.0,x/8192),(2.0,y/8192)]
        else:
            assert not powers
            assert inner == ([0x635DA29C,0x63AD5FB0,0x63D9018A] if route == "paired"
                             else [0x635DA29C]), [hex(pc) for pc in inner]
    return (actual, scalar, segment, operands, preclip), path
MULT_A, MULT_B = 0x63af084a,0x63af8ef0

def inputs():
    base_keys = tuple(220-10*i for i in range(20))
    descending = tuple(62000-3000*i for i in range(20))
    ascending = descending[::-1]
    profiles = (
        (base_keys, descending, (240, 65000)),
        (base_keys, ascending, (240, 2)),
        ((220,220,220,*base_keys[3:]), descending, (220,65000)),
    )
    for start, request, mode, count, profile in product(
            (FORWARD,PARENT), tuple(sorted({1,30,31,190,199,200,209,210,220,221,240,255} | {key+1 for key in base_keys})),
            (0xa0,0xa1), (0,3,20,255), profiles):
        yield ("fallback",start,request,0xa1,0x90,mode,count,*profile)
        yield ("powered",start,request,0xa1,0x90,mode,count,*profile)
    for start, request, (gate, enabled), route in product(
            (FORWARD,PARENT),(1,215,255),((0xa0,0x90),(0xa1,0x80),(0xa0,0x80)),
            ("powered","fallback")):
        yield (route,start,request,gate,enabled,0xa0,3,*profiles[0])
    for start,mode,count,request in product(
            (FORWARD,PARENT),(0xa0,0xa1),(3,20),(31,199,210,220,221,255)):
        yield ("paired",start,request,0xa1,0x90,mode,count,*profiles[0])


    wide_profile=((65534,100,1,*range(1,18)),(65533,60000,1,*range(1,18)),(65535,65535))
    for mode,(gate,enabled),request in product((0xa0,0xa1),((0xa1,0x90),(0xa0,0x90)),
                                               (0,256,1000,25500,65535,65536,0x80000000,0xffffffff)):
        yield ("fallback",FORWARD,request,gate,enabled,mode,3,*wide_profile)
    for start,mode,(gate,enabled),request in product((MULT_A,MULT_B),(0xa0,0xa1),
                                                    ((0xa1,0x90),(0xa0,0x90)),(0,100,1200,25500)):
        yield ("fallback",start,request,gate,enabled,mode,3,*wide_profile)

def main():
    assert __debug__ and u.__version__ == "2.1.4"
    source, index = map(Path, sys.argv[1:])
    data = source.read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == IMAGE_SHA256
    assert tuple(unpack_from("<I",data,addr-BASE)[0] for addr in (SLOT,CFG_SLOT)) == (GATE,CFG)
    identity = verify_index(index)
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (FORWARD,)).fetchall() == [
            (276,"code","prologue")]
        callers = db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? ORDER BY site_va",
                             (FORWARD,)).fetchall()
        assert callers == [(0x63AEA174,0x63AE9E98),(0x63AF0850,0x63AF083A),(0x63AF8EFC,0x63AF8D6C)]
        for site,target in ((0x63AE5CD0,INTERP_RECIP),(0x63AE5CDC,0x63D902C6),(0x63AE5CE0,0x63AE5BA0),
                            (0x63AE5CE8,WRAPPER),(0x63AE5D04,INTERP_RAW)):
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall() == [
                (FORWARD,target,"bl")]
    disasm = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    starts = {i.address for i in disasm.disasm(data[FORWARD-BASE:END-BASE],FORWARD)}
    seen, adjacency, segments = set(), set(), set()
    counts, witnesses, digest = Counter(), {}, sha256()
    for case in inputs():
        result, path = replay(data,case,True)
        assert replay(data,case,False)[0] == result
        actual, scalar, segment, operands, preclip = result
        route, start, request, gate, enabled, mode, count, *_ = case
        counts[route, {PARENT:"byte_caller",MULT_A:"first_times_100_caller",MULT_B:"second_times_100_caller",FORWARD:"direct"}[start]] += 1
        adjacency.update(zip(path,path[1:]))
        seen.update(path)
        if segment is not None:
            method = "reciprocal" if mode & 1 else "raw"
            length = max(3,min(20,count))
            segments.add((method,length,segment))
            if operands[1] == operands[2]:
                witnesses.setdefault(method+"_equal", [request, length, segment, scalar, hex(actual)])
            if scalar in (1,65535):
                witnesses.setdefault(f"{method}_limit_{scalar}",[request,length,segment,preclip,hex(actual)])
        digest.update((json.dumps([case,result,path],separators=(",",":"))+"\n").encode())
    assert starts <= seen, sorted(map(hex,starts-seen))
    conditionals = (0x63AE5C2A,0x63AE5C3A,0x63AE5C56,0x63AE5C60,0x63AE5C62,0x63AE5C8E)
    branch_outcomes = {hex(site):sorted(hex(b) for a,b in adjacency if a==site) for site in conditionals}
    assert all(len(targets)==2 for targets in branch_outcomes.values()), branch_outcomes
    assert all((mode,length,idx) in segments for mode,length in product(("raw","reciprocal"),(3,20))
               for idx in range(length))
    assert all(name in witnesses for name in ("raw_equal","reciprocal_equal","raw_limit_1","raw_limit_65535"))
    print(json.dumps({"case_digest":digest.hexdigest(),"index":identity,"image":IMAGE_SHA256,
                      "case_counts":{"/".join(key):n for key,n in sorted(counts.items())},
                      "cases_observed":sum(counts.values()),"cases_hook_free":sum(counts.values()),
                      "instruction_starts":len(starts),"branch_outcomes":branch_outcomes,
                      "executed_segments":[list(s) for s in sorted(segments)],"witnesses":witnesses,
                      "row_sha256":sha256(data[FORWARD-BASE:FORWARD-BASE+276]).hexdigest(),
                      "unicorn":u.__version__},indent=2,sort_keys=True))


if __name__ == "__main__":
    main()
```

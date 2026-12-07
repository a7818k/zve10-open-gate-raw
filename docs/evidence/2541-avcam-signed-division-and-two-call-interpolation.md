# E2541 — Signed division and two-call interpolation

Two stock calls use the 40-byte S9R interpolator at `0x63dbdfb4` to form a pair of numerical halfwords. The caller suffix begins at `0x63bb6922`, executes the BLs at `0x63bb693e` and `0x63bb6950` with denominator 16,384, and stores the resulting values in a record. In 40 cases per extract and observation mode, an independent model predicts both arguments, both result halfwords, the mode byte, a staged third halfword and the preserved reserved byte. The verifier stops at `0x63bb695a`. The two callers in the index supply 21 sites in total. This packet executes two sites in one caller. The physical units and the remaining caller paths are open.

Treat `wrap32(x)` as the low 32 bits subsequently interpreted as a signed two's-complement integer, `u16(x)` as the low 16 bits, and `q(a,b)` as integer division truncated toward zero for nonzero `b`. The external answer is a register word.

- **Six rounded quotients.** Entry saves `r3,lr`. A zero second word returns the first word unchanged without calling the divider. Otherwise the two additions form `wrap32(a + q(b,2))` using the sign bit correction before the arithmetic shift, and the original `BL` calls `0x635d9da0` with that word and the original signed divisor. The result is `q(wrap32(a + q(b,2)),b)` modulo 2³². Calling this nearest rounding without qualification would be misleading for opposite signs and intermediate wrap.
- **Interpolation.** The zero first word returns the third word, even if the second word is also zero. Otherwise the unsigned comparison returns the fourth word when the second word is at most the first. These endpoint returns preserve all 32 bits. In the remaining route, the second word is strictly greater than the positive first word in unsigned order, so the subsequent zero guard is infeasible. The multiply-accumulate combines the first word, `u16(high-low)` and the arithmetic half of the signed second word. The stock divider receives that low product-plus-bias word and the original second word as signed inputs. The result is `u16(low + q(wrap32(a*u16(high-low) + floor(signed32(b)/2)),signed32(b)))`. The explicit overflow and signedness fixtures also discriminate this from a widened, purely unsigned lerp.

The stock signed divider reaches four ordinary return families. It computes the unsigned operand magnitudes and selects the unit, magnitude-less/equal, power-of-two or general restoring division path. In the general path, the difference between the two CLZ results selects a suffix of the unrolled table. Each slot compares the remainder to the shifted divisor, appends the comparison bit to the quotient, and conditionally subtracts the divisor. Sign restoration negates the result only when the signs differ. Magnitudes are at most 2³¹, and the general route requires a magnitude divisor of at least three. The shift-31 slot is therefore unreachable. The shift-30 candidate, when present, exceeds 2³¹ and cannot take its subtraction. The two padding NOPs before the table are skipped by the indirect transfer. These account for the eight starts outside the observed 197 of 205 pre-zero-handler starts. The owner's zero guards keep `0x635da022` outside the admitted call domain.

The six other keys are `0x63ce3656`, `0x63ce36d4`, `0x63ce36f8`, `0x63ce370a`, `0x63ce371c` and `0x63ce372e`. The last has a 52-byte index span. Each native body is 18 bytes. Each direct-entry experiment verifies all six executable instructions. The stock reference search found no unconditional Thumb B, B.W or BL to any of these entries or absolute odd pointer word for them, and the index contains no incoming BL. The original source of a call or a packaged registration remains open. [E7043](7043-avcam-linked-scale-engine-v9-dual-pool-rtti.md) and [E7047](7047-avcam-linked-scale-engine-v10-s5-band.md) retain DECOMPILED for an entry identified solely by its prologue and local control flow. This record retains all six of those grades.

Per stock extraction, the signed-division group executes 35,031 direct returns per key and the distinct interpolator executes 3,980. All 214,166 returns are repeated with hooks disabled, in addition to the 40 caller sequences in each profile. The observed paths check native returns, ordered stack accesses and preserved registers. [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) records the interpolator as DECOMPILED. The stock arithmetic agreement and two original call sites support one SPEC_READY promotion under its local register contract.

The reproduction uses the two previously published function ledgers at their tracked paths and the corrected stock index.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in division_blend blend_caller; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `division_blend.py` | `d314fcb5c0bbeb4a5015aa7f8b4c547d032126924429cfa2876083bc246c70aa` |
| `blend_caller.py` | `bc35954b2988f0540911429bcbdc95dd0420de949c1e7ac04e4385db3e959c7d` |

## division_blend.py

```python
"""Replay signed numerical contracts on stock ILCE-6400 instructions."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0

from index_identity import IMAGE_SHA256 as IMAGE_SHA

BASE = 0x635c6000
from index_identity import verify_index

DIVIDE = 0x635d9da0
DIVIDE_END = 0x635da022
RETURN = 0x100000
STACK = 0x201000
MASK = (1 << 32) - 1
WRAPPERS = (0x63ce3656, 0x63ce36d4, 0x63ce36f8, 0x63ce370a, 0x63ce371c, 0x63ce372e)
BLEND = 0x63dbdfb4

def signed(x):
    return ((x + (1 << 31)) & MASK) - (1 << 31)

def quotient(numerator, divisor):
    magnitude, _ = divmod(abs(numerator), abs(divisor))
    return -magnitude if (numerator < 0) != (divisor < 0) else magnitude

def expected(va, args):
    a, b, low, high = args
    if va in WRAPPERS:
        if b == 0:
            return a, False
        return quotient(signed(a + quotient(signed(b), 2)), signed(b)) & MASK, True
    if a == 0:
        return low, False
    if b <= a:
        return high, False
    weighted = a * ((high - low) % 65536) + signed(b) // 2
    return (low + quotient(signed(weighted), signed(b))) % 65536, True

def cases(va):
    rng = random.Random(2541)
    if va in WRAPPERS:
        axis = {-2**31, -2**31+1, 2**31-1, 2**31-2, -17, -7, -5, -3, -2, -1, 0, 1, 2, 3, 5, 7, 17}
        axis.update(x for i in range(31) for sign in (-1, 1) for x in (sign*(1 << i), sign*(1 << i)-1, sign*(1 << i)+1))
        axis = sorted(x for x in axis if -2**31 <= x < 2**31)
        pairs = ((a, b) for a in axis for b in axis)
        directed = [(n - quotient(d, 2), d) for d in (-127, -7, -3, 3, 7, 127) for n in (d-1, d, d+1, -d-1, -d, -d+1, 0)]
        pairs = list(pairs) + directed + [(rng.getrandbits(32), rng.getrandbits(32)) for _ in range(1500)]
        return [(a & MASK, b & MASK, rng.getrandbits(32), rng.getrandbits(32)) for a, b in pairs]
    axis = [0, 1, 2, 3, 5, 17, 127, 32767, 65535, 65536, (1 << 31) - 1, 1 << 31, MASK-1, MASK]
    points = [(0, 0), (0, 65535), (65535, 0), (32768, 32767), (0x12345678, 0xfedcba98)]
    return [(a,b,low,high) for a in axis for b in axis for low, high in points] + [tuple(rng.getrandbits(32) for _ in range(4)) for _ in range(3000)]

def execute(image, va, body, inputs, traced):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    pages = sorted({address & -4096 for address in [va, va+len(body)-1, DIVIDE, DIVIDE_END-1]})
    for page in pages:
        cpu.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(page, image[page-BASE:page-BASE+4096])
    cpu.mem_map(STACK-4096, 4096, UC_PROT_READ | UC_PROT_WRITE)
    cpu.mem_map(RETURN, 4096, UC_PROT_READ | UC_PROT_EXEC)
    count_by_route = Counter()
    instructions = set()
    divider_instructions = set()
    trace = []
    memory = []
    if traced:
        def code(uc, pc, size, data):
            if va <= pc < va + len(body):
                instructions.add(pc)
            elif DIVIDE <= pc < DIVIDE_END:
                divider_instructions.add(pc)
            else:
                raise RuntimeError(f"Execution escaped the pure window at {pc:#x}")
            trace.append(pc)
        def access(uc, kind, address, size, value, data):
            if not (STACK - 16 <= address < address + size <= STACK):
                raise RuntimeError(f"Data access escaped the ABI stack at {address:#x}")
            memory.append((kind == UC_MEM_WRITE, address-STACK, size))
        cpu.hook_add(UC_HOOK_CODE, code)
        cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    result_digest = hashlib.sha256()
    for args in inputs:
        trace.clear()
        memory.clear()
        cpu.reg_write(UC_ARM_REG_CPSR, 0x30)
        cpu.reg_write(UC_ARM_REG_SP, STACK)
        cpu.reg_write(UC_ARM_REG_LR, RETURN | 1)
        preserved = {i: (0x15151515 * i + args[2]) & MASK for i in range(4, 12)}
        for register, value in list(enumerate(args)) + list(preserved.items()):
            cpu.reg_write(UC_ARM_REG_R0 + register, value)
        cpu.emu_start(va | 1, RETURN, count=240)
        actual = cpu.reg_read(UC_ARM_REG_R0)
        ref, calls_divider = expected(va, args)
        if actual != ref or cpu.reg_read(UC_ARM_REG_PC) != RETURN or cpu.reg_read(UC_ARM_REG_SP) != STACK:
            raise RuntimeError(f"{va:#x} {args} expected {ref:#x}, observed {actual:#x}, stop {cpu.reg_read(UC_ARM_REG_PC):#x}")
        if any(cpu.reg_read(UC_ARM_REG_R0 + reg) != val for reg, val in preserved.items()):
            raise RuntimeError("Callee-saved register corruption")
        if traced:
            if trace.count(DIVIDE) != int(calls_divider):
                raise RuntimeError(f"Unexpected divider reachability {va:#x} {args}")
            width = (8 if va in WRAPPERS else 16)
            words = [(off, 4) for off in range(-width, 0, 4)]
            if [(off, size) for write, off, size in memory if write] != words or [(off, size) for write, off, size in memory if not write] != words:
                raise RuntimeError("Unexpected stack access sequence")
            route = tuple(pc-va for pc in trace if va <= pc < va+len(body))
            count_by_route[route] += 1
        result_digest.update(b"".join(word.to_bytes(4, "little") for word in (*args, actual)))
    return {"cases": len(inputs), "result_sha256": result_digest.hexdigest(),
            "observed_local_instructions": sorted(hex(pc) for pc in instructions),
            "observed_divider_instructions": sorted(hex(pc) for pc in divider_instructions),
            "route_counts": [[list(route), count] for route, count in sorted(count_by_route.items())]}

def main():
    image = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(image).hexdigest() != IMAGE_SHA:
        raise ValueError("Unexpected stock image digest")
    root = Path("docs/avcam-map")
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    out = {}
    verified_index = verify_index(sys.argv[2])
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True) as db:
        if db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchall() != [(IMAGE_SHA,)]:
            raise ValueError("Index and image differ")
        for va in (*WRAPPERS, BLEND):
            filename = ("linked-v6-decompiled-functions-1.jsonl" if va in WRAPPERS
                        else "linked-decompiled-functions-3.jsonl")
            rows = ((i,json.loads(line)) for i,line in enumerate((root/filename).read_text().splitlines(),1))
            (line,row), = [(i,r) for i,r in rows if int(r["va"],16) == va]
            assert row["shard"] == "9R"
            size, region, origins = db.execute("SELECT size,region,origins FROM function WHERE va=?", (va,)).fetchone()
            incoming = db.execute("SELECT caller_va,site_va FROM call_edge WHERE callee_va IN (?,?)", (va,va|1)).fetchall()
            if va == BLEND:
                assert len(incoming) == 21 and {owner for owner,_ in incoming} == {0x63bb68c0,0x63bb6b68}
                assert {(0x63bb68c0,0x63bb693e),(0x63bb68c0,0x63bb6950)} <= set(incoming)
            else:
                assert not incoming and row["entry_witness"] == {"kind": "prologue-cfg"}
            span = 18 if va in WRAPPERS else 40
            body = image[va-BASE:va-BASE+span]
            assert size == row["index_size"] and region == "code"
            assert hashlib.sha256(body).hexdigest() == row["body_sha256"]
            positions = [op.address for op in md.disasm(body,va)]
            assert len(positions) == row["body_insns"]
            inputs = cases(va)
            observed = execute(image, va, body, inputs, True)
            control = execute(image, va, body, inputs, False)
            if set(observed["observed_local_instructions"]) != set(hex(pc) for pc in positions):
                raise RuntimeError(f"Incomplete local instruction coverage {va:#x}")
            if observed["result_sha256"] != control["result_sha256"]:
                raise RuntimeError(f"Trace changed local outcome {va:#x}")
            out[hex(va)] = {"owner": [filename, line, row["shard"], "DECOMPILED"],
                            "body_sha256": row["body_sha256"], "decoded_bytes": len(body),
                            "index_size": size, "index_origins": origins, "entry_witness": row["entry_witness"],
                            "traced": observed, "hook_free": control}
    print(json.dumps({"image_sha256": IMAGE_SHA, "index_logical_sha256": verified_index, "pure_divider_span": [hex(DIVIDE), hex(DIVIDE_END)], "rows": out}, indent=2))

if __name__ == "__main__":
    main()
```

## blend_caller.py

```python
"""Reproduce the original numerical caller window and check static wrapper references."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_R0

from division_blend import BASE, IMAGE_SHA, STACK, DIVIDE, BLEND, WRAPPERS, expected

BEGIN = 0x63bb6922
STOP = 0x63bb695a
DATA = 0x250000
RECORD = DATA+0x100

def static_references(image):
    wrappers = set(WRAPPERS)
    refs = {hex(va): {"code_candidates": [], "odd_word_candidates": []} for va in WRAPPERS}
    for off in range(0, 0x810000-4, 2):
        pc = BASE + off
        first = image[off+1]
        if first & 0xf8 == 0xe0 and min(WRAPPERS)-2048 <= pc+4 <= max(WRAPPERS)+2048:
            h1, = struct.unpack_from("<H", image, off)
            delta = h1 & 0x7ff
            target = pc+4+((delta-(1 << 11) if delta & 0x400 else delta) << 1)
            if target in wrappers:
                refs[hex(target)]["code_candidates"].append([hex(pc), "b"])
        if first & 0xf8 != 0xf0 or image[off+3] & 0xd0 not in (0x90, 0xd0):
            continue
        h1, h2 = struct.unpack_from("<HH", image, off)
        sign = (h1 >> 10) & 1
        j1 = (h2 >> 13) & 1
        j2 = (h2 >> 11) & 1
        delta = (sign << 24) | ((1 ^ j1 ^ sign) << 23) | ((1 ^ j2 ^ sign) << 22)
        delta |= ((h1 & 0x3ff) << 12) | ((h2 & 0x7ff) << 1)
        target = pc+4+delta-(sign << 25)
        if target in wrappers:
            refs[hex(target)]["code_candidates"].append([hex(pc), "bl" if h2 & 0x4000 else "b.w"])
    for va in WRAPPERS:
        pattern = struct.pack("<I", va | 1)
        offset = image.find(pattern)
        while offset >= 0:
            refs[hex(va)]["odd_word_candidates"].append(hex(BASE + offset))
            offset = image.find(pattern, offset + 1)
    return refs

def caller(image, trace):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in {va & -4096 for va in (BEGIN, BLEND, DIVIDE, 0x635da020)}:
        cpu.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (STACK-4096, DATA):
        cpu.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
    entries = []
    calls = []
    if trace:
        valid = [(BEGIN, STOP), (BLEND, BLEND+40), (DIVIDE, 0x635da022)]
        def observe(uc, pc, size, data):
            if not any(start <= pc < end for start, end in valid):
                raise ValueError(f"Escaped numerical caller at {pc:#x}")
            if pc == BLEND:
                entries.append(tuple(cpu.reg_read(UC_ARM_REG_R0+i) for i in range(4)))
            if pc in (0x63bb693e, 0x63bb6950):
                calls.append(pc)
        cpu.hook_add(UC_HOOK_CODE, observe)
    digest = sha256()
    axis = [0, 1, 2, 0x1fff, 0x2000, 0x3fff, 0x4000, 0x4001, 0x7fff, 0xfffe]
    endpoints = [(0, 65535, 32768, 1), (50000, 127, 0, 65535), (512, 512, 65535, 0), (0xffff, 0xffff, 3, 10)]
    count = 0
    for a in axis:
        for lo1, hi1, lo2, hi2 in endpoints:
            entries.clear()
            calls.clear()
            cpu.reg_write(UC_ARM_REG_CPSR, 0x30)
            cpu.reg_write(UC_ARM_REG_SP, STACK-16)
            for register, value in [(4, RECORD), (5, DATA), (7, DATA+2), (9, lo1), (10, hi1), (11, lo2)]:
                cpu.reg_write(UC_ARM_REG_R0+register, value)
            cpu.mem_write(DATA, struct.pack("<HH", a, a+1))
            cpu.mem_write(STACK-16, struct.pack("<IIII", 0xeeeeeeee, hi2, 0x9abc, 0xffffffff))
            cpu.mem_write(RECORD, b"\xcd"*8)
            cpu.emu_start(BEGIN | 1, STOP, count=500)
            arguments = [(a, 0x4000, lo1, hi1), (a, 0x4000, lo2, hi2)]
            first, second = [expected(BLEND, args)[0] & 0xffff for args in arguments]
            record = cpu.mem_read(RECORD, 8)
            if bytes(record) != struct.pack("<BBHHH", 5, 0xcd, first, second, 0x9abc):
                raise RuntimeError(f"Unexpected caller record {record.hex()}")
            if cpu.reg_read(UC_ARM_REG_PC) != STOP or cpu.reg_read(UC_ARM_REG_SP) != STACK-16:
                raise RuntimeError("Caller did not reach its continuation")
            if trace and (calls != [0x63bb693e, 0x63bb6950] or entries != arguments):
                raise RuntimeError(f"Unexpected caller inputs {entries}")
            digest.update(bytes(record))
            count += 1
    return {"count": count, "record_sha256": digest.hexdigest()}

def main():
    image = Path(sys.argv[1]).read_bytes()
    if sha256(image).hexdigest() != IMAGE_SHA:
        raise ValueError("Unexpected image")
    traced = caller(image, True)
    hook_free = caller(image, False)
    if traced != hook_free:
        raise RuntimeError("Caller observations changed the result")
    print(json.dumps({"caller": [hex(BEGIN), hex(STOP)], "traced": traced, "hook_free": hook_free,
                      "wrapper_static_references": static_references(image)}, indent=2))

if __name__ == "__main__":
    main()
```

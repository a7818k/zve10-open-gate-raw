# E2502 — Color mixing, coefficient interpolation and quadratic thresholds

The ILCE-6400 v2.00 stock image and corrected 58,144-function index identify three previously ungraded S9R functions. Each native body was replayed from its real entry as well as by an original photographic caller window.

| Fixed key | Native entry | Indexed bytes | Direct and caller windows per extract | Local instructions | Conditional edges | Grade transition |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `0x63d906d4` | `0x63d906d4` | 64 | 263 + 104 | 17/17 | 4/4 | UNMAPPED → SPEC_READY |
| `0x63d9072e` | `0x63d9072c` | 28 | 263 + 124 | 14/14 | 2/2 | UNMAPPED → SPEC_READY |
| `0x63d9105e` | `0x63d91056` | 34 | 518 + 376 | 19/19 | 4/4 | UNMAPPED → SPEC_READY |

The indexed size measures the distance to the next recovered row. Native execution ends exclusively at `0x63d906fc`, `0x63d9074a` and `0x63d91080` respectively. The corrected index contains no second key at either pre-prologue entry. The final two cases each start at the instructions that prepare the first condition before the indexed PUSH.

## Two-lane mixture at 0x63d906d4

This child takes four unsigned words `(a,b,w0,w1)`. If both weights are zero, it returns the full unsigned word `u32(a+b) >> 1`. Otherwise it forms the low 64 bits of `a*w1+b*w0`, interprets that numerator as signed 64-bit, and divides it by the zero-extended `u32(w0+w1)` with truncation toward zero. It returns the low halfword. The portable verifier compares the exact limbs passed to the stock signed divider. The ordinary caller has denominator 100. Direct profiles admit a positive wrapped denominator or the explicit both-zero route. Nonzero pairs whose sum wraps to zero reach the divider's separate zero-denominator path and are outside the verified contract.

The original caller (native entry `0x63af6714`, E6017 fixed key `0x63af6716`) blends the two packed halfword color values independently. Its first branch calls the stock unsigned cap at `0x63d8fb86`, then calls the mixture at `0x63af674c` and `0x63af675a`. For capped weight `w=min(input,100)`, both calls receive weights `(100-w,w)`. The original tail at `0x63af681c` packs the two results. The staged suffix begins at `0x63af672e` on the selected first branch and executes through the pack, stopping at the first epilogue instruction. Input profiles include every percentage and three cap witnesses. The alternative branch of that same owner uses the stock packed color lookup `0x63ad6624` at `0x63af676a` and `0x63af6780`, blends the transformed components and invokes the stock color converter `0x635da098` at `0x63af6814`. Its packed result joins the same tail. E2287 and E2388 left the adjacent mixture without independent credit. [E2287](2287-avcam-signed-color-calibration-history.md), [E2388](2388-avcam-signed-color-history-weight-wrap.md), [E2361](2361-avcam-calibrated-color-level-selection-and-reciprocal-limits.md), [E2369](2369-avcam-color-scalar-conversion.md).

## Signed linear interpolation at 0x63d9072e

The true entry at `0x63d9072c` compares the two knot words before PUSH. Registers r0–r3 contain `(x,x0,x1,y0)`. The fifth word `y1` is at the entry SP. Equal knots return `y0`. Otherwise the result is `u32(y0+trunc(s32((x-x0)*(y1-y0))/s32(x1-x0)))`. The two operands wrap before the division. There is no clamp or half-span bias in this routine. The original signed divider executes; the verifier also checks its exact operands.

The stock eight-byte coefficient record builder at `0x63ad5660` calls the native entry at `0x63ad57a8` and `0x63ad5832`. The tested first window begins at `0x63ad579a`, stages signed knot registers and stack-resident unsigned endpoint halfwords, and executes the original fifth-argument store, BL and result halfword store to destination `+2`. Its initial state is prepared after the caller's admission branches. Direct and staged edge cases demonstrate interpolation arithmetic outside the span and equal knots without implying those cases pass the earlier caller branches. E2114, E2118 and E2358 cited this child while verifying their own parents. [E2114](2114-avcam-color-coefficient-record-builders.md), [E2118](2118-avcam-color-coefficient-record-assembly.md), [E2358](2358-avcam-paired-color-calibration-curves-and-round-trip.md).

## Quadratic threshold at 0x63d9105e

The true entry at `0x63d91056` uses r0–r2 as `(x,y,z)`. Form `R=s32(z*x-y*y)` and the sequence `T[i]=s32(i*x*x)` for `0 <= i <= 254`. Compare R to each threshold in increasing index order. If the first rejection occurs at zero, return 255. If the first rejection occurs at index i > 0, return i−1. If all thresholds are accepted, return 254. Comparisons are signed and accept equality. The independent model searches for the first rejected threshold using multiplication. The stock routine adds the squared input to a 32-bit accumulator on each loop iteration. Direct fixtures return every byte value and exercise threshold wrap.

Both indexed BLs are in stock `0x63ae1ea8`, whose recovered string references include `CC: IE     Get   [LightNum:   %2d][MapNum:   %2d][ResAdress:%10lx]`. That owner also calls the original unsigned history updater and E2497 ramp. The paired caller window begins at `0x63ae20ac`, uses the common unsigned halfword at source `+0xb2`, the distinct halfwords at `+0xb4/+0xb6` and the words at `+0xb8/+0xbc`, and runs both original BLs at `0x63ae20bc/0x63ae20d4`. The stock writes land at source record `+0x26e/+0x26f` in order. The numeric behavior and photographic ownership are supported. The physical meaning of those bytes and the calibration values observed on a camera are open.

## Evidence boundaries and credit

Both the instrumented run and its hook-free control check output memory, designated registers and the expected stopping instruction. A direct run returns to its sentinel. The paired color windows stop after producing their result, before the remainder of the caller. In the observed contexts the verifier also checks original BL arguments and return addresses, each scalar's branch successors, and the order, width and values of the published stores. The direct linear fixture `(0x80000000, 0, 0xffffffff, 0, 1)` verifies the low-word result `0x80000000` after division of signed minimum by −1. Earlier harness attempts exposed an insufficient stack scratch range, an irrelevant register comparison and a short budget for two long loops. The successful replay allows 256 bytes of stack scratch and at most 8,192 instructions per invocation.

The manual and generated records at `68f2794f` and `2ed05404` were searched for all fixed and native keys, Thumb aliases and decimal representations. Prior matches identify callees and neighboring code ranges. E6017 credits the distinct packed-color parent. These three exact S9R keys each move from **UNMAPPED to SPEC_READY**. The mixture contract includes the two-zero-weight route and positive wrapped denominators. The prepared caller windows establish photographic usage of the numerics. Live source calibration and physical meaning of the two threshold bytes remain open.

## Reproduction

Use two separate extractions of the same stock ILCE-6400 v2.00 image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `IMAGE_A` and `IMAGE_B` to those files. In a temporary directory named by `PACKET`, save the Python fence as `color_numerics.py` and the index verifier from [E2450](2450-avcam-makernote-parent-field-windows.md) as `index_identity.py`. Run from the repository root with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. The corrected index's logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/color_numerics.py" "$IMAGE_A" "$INDEX" > "$PACKET/color_numerics-a.json"
python -B "$PACKET/color_numerics.py" "$IMAGE_B" "$INDEX" > "$PACKET/color_numerics-b.json"
cmp "$PACKET/color_numerics-a.json" "$PACKET/color_numerics-b.json"
```

Each extraction produced the same receipt, SHA-256 `5c3d757127f7c87ad92c2238b23f597787c1b65dd5c2a76dbab707a7fd83f9f7`.

## color_numerics.py

```python
"""Replay three stock photographic numerical routines and their caller windows."""
import json
from hashlib import sha256
from pathlib import Path
from random import Random
import sqlite3
from struct import pack, pack_into
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
STOP, STACK, DATA = 0x25200000, 0x25201000, 0x25202000
SP = STACK + 0x800
MASK = (1 << 32) - 1
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
# Native entry, exclusive end, fixed key, indexed size, parent window.
FUNCTIONS = {
    "weighted_pair": (0x63d906d4, 0x63d906fc, 0x63d906d4, 64,
                      [(0x63af672e, 0x63af6760), (0x63af681c, 0x63af6822)]),
    "linear": (0x63d9072c, 0x63d9074a, 0x63d9072e, 28, [(0x63ad579a, 0x63ad57ae)]),
    "quadratic": (0x63d91056, 0x63d91080, 0x63d9105e, 34, [(0x63ae20ac, 0x63ae20dc)]),
}
BL = {
    "weighted_pair": [(0x63af674c, 0x63af6716), (0x63af675a, 0x63af6716)],
    "linear": [(0x63ad57a8, 0x63ad5660)],
    "quadratic": [(0x63ae20bc, 0x63ae1ea8), (0x63ae20d4, 0x63ae1ea8)],
}
SIGNED_DIV = (0x635d9da0, 0x635da022)
WIDE_DIV = [(0x63ac412c, 0x63ac415e),
            (0x63ac4194, 0x63ac4510), (0x635d9b28, 0x635da022)]


def signed(word, bits=32):
    return (word + (1 << (bits - 1))) % (1 << bits) - (1 << (bits - 1))


def trunc_div(numerator, divisor):
    magnitude = abs(numerator) // abs(divisor)
    return -magnitude if (numerator < 0) != (divisor < 0) else magnitude


def weighted(a, b, w0, w1):
    if w0 == w1 == 0:
        return ((a + b) & MASK) >> 1
    denominator = (w0 + w1) & MASK
    numerator = signed(a*w1 + b*w0, 64)
    return trunc_div(numerator, denominator) & 0xffff


def linear(x, x0, x1, y0, y1):
    span = signed(x1-x0)
    if span == 0:
        return y0 & MASK
    quotient = trunc_div(signed((x-x0)*(y1-y0)), span)
    return (y0 + quotient) & MASK


def quadratic(x, y, z):
    residual = signed(z*x-y*y)
    # Determine the first rejected cumulative threshold. A rejection at
    # zero is the sentinel; the largest accepted index is 254.
    first_rejected = next((i for i in range(255) if residual < signed(i*x*x)), 255)
    return first_rejected-1 if first_rejected else 255


ORACLE = {"weighted_pair": weighted, "linear": linear, "quadratic": quadratic}


def direct_cases(name):
    rng = Random(2502)
    if name == "weighted_pair":
        yield from [(1, 2, 0, 0), (MASK, 5, 0, 0), (552, 174, 0, 1),
                    (552, 174, 1, 0), (MASK, MASK, MASK, MASK),
                    (0, MASK, MASK, 2), (MASK, MASK, 0x80000000, 1)]
        for _ in range(256):
            a, b, w0, w1 = [rng.getrandbits(32) for _ in range(4)]
            if (w0 + w1) & MASK:
                yield a, b, w0, w1
    elif name == "linear":
        yield from [(1, 2, 2, 99, 5), (11, 10, 13, 30, 0), (15, 20, 10, 40, 100),
                    (MASK, 1, 0, 0, 0x40000000), (0x80000000, 0, MASK, 0, 1),
                    (3, 10, 20, 0, 9), (MASK, 0, 7, 0, 0x80000000)]
        for _ in range(256):
            yield tuple(rng.getrandbits(32) for _ in range(5))
    else:
        yield from [(1, 0, n) for n in range(256)]
        yield from [(0, 0, 0), (0, 1, 0), (65535, 65535, MASK),
                    (0x80000000, 0, 0), (2, 3, 4), (2, 3, 5)]
        for _ in range(256):
            yield rng.getrandbits(16), rng.getrandbits(16), rng.getrandbits(32)


def caller_cases(name):
    rng = Random(2503)
    if name == "weighted_pair":
        for weight in [*range(101), 101, 255, MASK]:
            yield weight, *(rng.getrandbits(16) for _ in range(4))
    elif name == "linear":
        yield from [(10, 10, 10, 500, 300), (11, 10, 13, 30, 0),
                    (-2, -7, 8, 65535, 0), (15, 20, 10, 40, 100)]
        for _ in range(120):
            yield *(rng.randrange(-128, 128) for _ in range(3)), rng.getrandbits(16), rng.getrandbits(16)
    else:
        yield from [(1, 0, 1, n, 0) for n in range(256)]
        for _ in range(120):
            yield *(rng.getrandbits(16) for _ in range(3)), rng.getrandbits(32), rng.getrandbits(32)


class Replay:
    def __init__(self, firmware, name, observe):
        self.name = name
        self.entry, self.end, _, _, self.windows = FUNCTIONS[name]
        self.ranges = [(self.entry, self.end), *self.windows]
        if name == "weighted_pair":
            self.ranges += [(0x63ac40c8, 0x63ac40fe), (0x63d8fb86, 0x63d8fb8e), *WIDE_DIV]
        if name == "linear":
            self.ranges.append(SIGNED_DIV)
        self.vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        pages = {p for lo, hi in self.ranges for p in range(lo & ~4095, (hi+4095)&~4095, 4096)}
        for p in sorted(pages):
            self.vm.mem_map(p, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
            self.vm.mem_write(p, firmware[p-BASE:p-BASE+4096])
        for page in (STACK, DATA):
            self.vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        self.vm.mem_map(STOP, 4096, u.UC_PROT_EXEC)
        self.observe = observe
        if observe:
            self.vm.hook_add(u.UC_HOOK_CODE, self.on_code)
            self.vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, self.on_memory)

    def on_code(self, vm, pc, width, _):
        assert any(lo <= pc and pc + width <= hi for lo, hi in self.ranges), hex(pc)
        if self.entry <= pc < self.end:
            self.trace.append(pc)
        if pc == self.entry:
            regs = tuple(vm.reg_read(r) for r in REG[:3 if self.name == "quadratic" else 4])
            if self.name == "linear":
                extra = int.from_bytes(vm.mem_read(vm.reg_read(arm.UC_ARM_REG_SP), 4), "little")
                regs += (extra,)
            linkage = vm.reg_read(arm.UC_ARM_REG_LR)
            self.calls.append([list(regs), linkage, pc])
        if pc in (0x63ac40c8, SIGNED_DIV[0]):
            self.division.append([pc, *[vm.reg_read(r) for r in REG[:4 if pc == 0x63ac40c8 else 2]]])

    def on_memory(self, vm, access, addr, width, _value, _):
        allowed = self.reads if access == u.UC_MEM_READ else self.writes
        if access == u.UC_MEM_WRITE and DATA <= addr < DATA+4096:
            self.data_stores.append((addr - DATA, width, _value & ((1 << (8*width)) - 1)))
        in_frame = SP-256 <= addr and addr+width <= SP
        assert in_frame or any(a <= addr and addr+width <= b for a,b in allowed), (
            self.name, hex(vm.reg_read(arm.UC_ARM_REG_PC)), access, hex(addr), width)

    def run(self, args, caller):
        self.trace, self.calls, self.division, self.data_stores = [], [], [], []
        self.reads, self.writes = [], []
        regs = [0x51000000+i for i in range(13)]
        data, stack = bytearray(b"\xa5"*4096), bytearray(b"\xcd"*4096)
        start, stop = self.entry, STOP
        expected_write = []
        calls = [args]
        if not caller:
            regs[:min(4,len(args))] = args[:4]
            if self.name == "linear":
                pack_into("<I", stack, 0x800, args[4])
                self.reads.append((SP, SP+4))
            result = ORACLE[self.name](*args)
        else:
            start, stop = self.windows[0][0], self.windows[-1][1]
            if self.name == "weighted_pair":
                weight, a, b, c, d = args
                regs[0], regs[1], regs[9], regs[5] = weight, b | (d << 16), a | (c << 16), b | (d << 16)
                weight = min(weight, 100)
                calls = [(a,b,100-weight,weight), (c,d,100-weight,weight)]
                first, second = (weighted(*call) for call in calls)
                result = first | (second << 16)
            elif self.name == "linear":
                x, x0, x1, y0, y1 = args
                regs[1], regs[2], regs[5], regs[7], regs[8] = x0, x1, DATA, x, 0
                pack_into("<HH", stack, 0x814, y0, y1)
                self.reads += [(SP,SP+4), (SP+0x14, SP+0x18)]
                self.writes += [(SP,SP+4), (DATA+2, DATA+4)]
                result = linear(*args)
                expected_write = [(2, pack("<H", result & 0xffff))]
            else:
                x, y0, y1, z0, z1 = args
                regs[5] = DATA
                pack_into("<I", data, 8, DATA+0x100)
                pack_into("<HHHII", data, 0x1b2, x, y0, y1, z0, z1)
                self.reads += [(DATA+8,DATA+12), (DATA+0x1b2, DATA+0x1c0)]
                self.writes += [(DATA+0x36e,DATA+0x370)]
                calls = [(x,y0,z0), (x,y1,z1)]
                first, result = (quadratic(*call) for call in calls)
                expected_write = [(0x36e, bytes([first, result]))]
        expected_data = data.copy()
        for offset, raw in expected_write:
            expected_data[offset:offset+len(raw)] = raw
        vm = self.vm
        vm.mem_write(DATA, bytes(data))
        vm.mem_write(STACK, bytes(stack))
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x30)
        for reg, value in zip(REG, regs):
            vm.reg_write(reg, value & MASK)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        vm.emu_start(start | 1, stop, count=8192)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop, (self.name, args, caller, hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        assert vm.reg_read(REG[0]) == result, (self.name, args, caller, vm.reg_read(REG[0]), result)
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        modified_regs = {"weighted_pair": {4,5,6,7,8}, "linear": set(), "quadratic": {9}}
        if caller and self.name == "weighted_pair":
            assert [vm.reg_read(REG[i]) for i in range(4,9)] == [weight, first, 100-weight, c, d]
        for i in range(4,12):
            if not caller or i not in modified_regs[self.name]:
                assert vm.reg_read(REG[i]) == (regs[i] & MASK), (self.name, i)
        if caller and self.name == "linear":
            pack_into("<I", stack, 0x800, args[4])
        assert vm.mem_read(SP, 2048) == stack[2048:]
        assert vm.mem_read(STACK, 1792) == stack[:1792]
        assert vm.mem_read(DATA, 4096) == expected_data
        if self.observe:
            sites = [site+4 for site, _ in BL[self.name]] if caller else [STOP]
            expected_calls = [[list(v & MASK for v in x), ret|1, self.entry]
                              for x, ret in zip(calls, sites, strict=True)]
            if caller and self.name == "quadratic":
                assert self.data_stores == [(0x36e, 1, first), (0x36f, 1, result)]
            elif caller and self.name == "linear":
                assert self.data_stores == [(2, 2, result & 0xffff)]
            else:
                assert not self.data_stores
            assert self.calls == expected_calls, (self.name, self.calls, expected_calls)
            expected_division = []
            for v in calls:
                if self.name == "linear":
                    x, x0, x1, y0, y1 = v
                    if x1 != x0:
                        expected_division.append([SIGNED_DIV[0], (x-x0)*(y1-y0)&MASK, (x1-x0)&MASK])
                if self.name == "weighted_pair":
                    a,b,w0,w1 = v
                    if w0 or w1:
                        total = (a*w1+b*w0) % (1<<64)
                        expected_division.append([0x63ac40c8,total&MASK,total>>32,(w0+w1)&MASK,0])
            assert self.division == expected_division, (self.name, self.division, expected_division)
        return result


def main(image_path, index_path):
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    result = {"image_sha256": IMAGE_SHA256, "logical_index_sha256": verify_index(index_path), "functions": {}}
    dis = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    with sqlite3.connect(Path(index_path).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for name, (entry,end,key,size,_) in FUNCTIONS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (key,)).fetchall() == [
                (size,"code","prologue")]
            if entry != key:
                assert db.execute("SELECT va FROM function WHERE va=?", (entry,)).fetchall() == []
            for site, owner in BL[name]:
                assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall() == [
                    (owner,entry,"bl")]
            edges, coverage, observations = set(), set(), []
            observed, control = Replay(image,name,True), Replay(image,name,False)
            for caller, cases in ((False,direct_cases(name)), (True,caller_cases(name))):
                for args in cases:
                    raw = observed.run(args,caller)
                    assert control.run(args,caller) == raw
                    coverage.update(observed.trace)
                    edges.update(zip(observed.trace,observed.trace[1:]))
                    observations.append([caller,args,raw,observed.division])
            body = image[entry-BASE:end-BASE]
            insns = list(dis.disasm(body, entry))
            assert coverage == {i.address for i in insns}, (name, {hex(i.address) for i in insns if i.address not in coverage})
            branch_edges = {hex(i.address): sorted(hex(dst) for src,dst in edges if src==i.address)
                            for i in insns if i.mnemonic in ("cbnz","beq","blt")}
            assert all(len(targets) == 2 for targets in branch_edges.values()), branch_edges
            result["functions"][name] = {
                "entry":hex(entry),"index_key":hex(key),"native_body_sha256":sha256(body).hexdigest(),
                "branch_edges":branch_edges,"body_instruction_count":len(coverage),
                "caller_sites":BL[name], "observations":observations,
                "direct":sum(not row[0] for row in observations),
                "caller":sum(row[0] for row in observations),
            }
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 3:
        raise SystemExit("Run with assertions enabled: python verify.py IMAGE CORRECTED_INDEX")
    main(*sys.argv[1:])
```

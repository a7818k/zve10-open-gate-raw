# E2530 — YC CalcAcmp output fields across six ordinary modes

The named stock routine `YC: CalcAcmp` writes two or four fields in a six-byte destination record. This replay starts at the 510-byte fixed index key `0x6399f51a`, with mode and source already in r1 and r2. For the native entry at `0x6399f514` and its two photographic callers, see [E2537](2537-avcam-yc-acmp-native-entry-and-photographic-callers.md). The packaged name reference and original BL at `0x6399f6b8` link it to the byte-producing child already verified in [E1870](1870-avcam-yc-interpolated-byte-outputs.md).

| Mode | Ordinary outputs |
| --- | --- |
| 1 and 2 | Destination +0 receives the tuning byte. The original profile selects the halfword for +2. Two independently staged four-entry byte rows supply +4 and +5 after bucket selection, or the selected packed nibble byte supplies both. |
| 5 | The tuning byte and profile halfword are stored at +0 and +2. The two later bytes retain their input values. |
| 3, 4 and 6 | The base bank supplies +0 and +2. For +4 and +5 the routine selects the nibble pair or calls the original interpolation child. Its protected-destination branches can retain +4. |

The packaged remap for profiles 0, 1, 2 and 3 is 0, 1, 1 and 0. For modes 1 and 2 the mapped profile selects four halfword knots, while the two output-byte rows retain the original profile. The routine compares the **first two knots** to select its scan direction. A strictly increasing pair selects the number of knots at or below the key, capped at three, on an ascending row. Otherwise the scan stops at the first knot at or below the key and selects zero if all four exceed it. In particular a nondecreasing row beginning with two identical low knots selects this second scan. Direction does not depend on comparing the first and last entries.

The nibble override in modes 1 and 2 requires the bank byte to equal 1, the full word at source +0x2c to equal zero, source +0x79 to equal 1 and the selector at +0x7c to be at most four. The fixtures discriminate a nonzero upper half of the source word. Each of the two five-way switch tables supplies the low nibble to +4 and high nibble to +5. Modes 3, 4 and 6 omit the +0x2c test. The tests cover all five selectors and the out-of-range fallback, both table orders, flat and repeated knots, and twelve child-input patterns.

Each extract passed **39,600 observed calls and 39,600 hook-free calls** with independent expected destination pages. Both profiles check the source bytes, surrounding canaries, SP and r4–r11. All 172 ordinary instruction starts from the indexed prologue executed. In the 16 explicit conditional branches, the only two untaken outcomes enter invalid-mode reporting. Each five-way switch reached all five destinations. Two embedded jump tables are excluded from the instruction count.

The S9R row advances once from **UNMAPPED to SPEC_READY** for the six ordinary modes, profile indices 0–3, ordered valid calibration and disjoint buffers. E1870 identified this caller as provenance for `0x6399f428` and graded that child and a separate routine. It booked no grade for the CalcAcmp parent. The earlier strengthening of the separate sharpening parent in [E2524](2524-avcam-yc-sharpening-six-mode-parent-return.md) also has its own row. Photographic effects on a running camera remain unmeasured.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in acmp; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `acmp.py` | `effdf9e922c14a23531910aac14efa34008859ec5520492611f225d4ba9f98ae` |

## acmp.py

```python
"""Verify the ordinary stock CalcAcmp calibration outputs."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index


BASE = 0x635C6000
ENTRY, END = 0x6399F51A, 0x6399F6F0
TUNE, BANK, AXIS, FLAGS = 0x644248A8, 0x64422748, 0x64332340, 0x6449131D
SOURCE, OUT, STACK, STOP = 0x21000000, 0x21001000, 0x21003000, 0x21004000
SAVE = [getattr(a, f'UC_ARM_REG_R{i}') for i in range(4, 12)]
SENTINELS = [0x44700000 + i for i in range(len(SAVE))]
NIBBLES = bytes([0xA1, 0x72, 0x43, 0xC4, 0x95])
AXIS6 = (0, 40, 90, 150, 220, 320)
LEFT = (20, 39, 68, 51, 91, 126)
RIGHT = (180, 161, 133, 100, 54, 18)
PROFILES = (0, 1, 2, 3)


def interpolate(key, ordinates):
    pairs = list(zip(AXIS6, ordinates))
    if key <= pairs[0][0]:
        return pairs[0][1]
    if key >= pairs[-1][0]:
        return pairs[-1][1]
    for (x0, y0), (x1, y1) in zip(pairs, pairs[1:]):
        if key <= x1:
            numerator = (key - x0) * (y1 - y0)
            span = x1 - x0
            rounded = (2 * abs(numerator) + span) // (2 * span)
            return y0 + (rounded if numerator >= 0 else -rounded)
    raise AssertionError(key)


def write(vm, address, fmt, *values):
    vm.mem_write(address, struct.pack('<' + fmt, *values))


def run(raw, observed):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(raw) + 4095) & ~4095, 5)
    vm.mem_write(BASE, raw)
    vm.mem_map(SOURCE, 0x4000, 3)
    vm.mem_protect(SOURCE, 4096, 1)
    vm.mem_map(STOP, 4096, 5)
    ranges = ((ENTRY, END), (0x6399F428, 0x6399F506),
              (0x63D40D10, 0x63D40DAA), (0x63948988, 0x63948A2C),
              (0x635D9DA0, 0x635DA034))
    seen = set()
    edges = set()
    # Restrict the transfer census to actual local branch and switch starts.
    regions = ((ENTRY,0x6399f5e8),(0x6399f5ee,0x6399f66e),(0x6399f674,END))
    dis = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    decoded = [i for lo,hi in regions for i in dis.disasm(raw[lo-BASE:hi-BASE],lo)]
    branch = {i.address:i for i in decoded if i.mnemonic.split('.')[0] in
              {'bhi','beq','bne','bhs','blo','bls','cbz','cbnz','tbb'}}
    traces = []

    def observe(uc, pc, width, _):
        assert any(lo <= pc and pc + width <= hi for lo, hi in ranges), hex(pc)
        if traces and traces[-1] in branch:
            edges.add((traces[-1],pc))
        seen.add(pc)
        traces.append(pc)

    if observed:
        vm.hook_add(u.UC_HOOK_CODE, observe)

    write(vm, AXIS + 6, '6H', *AXIS6)
    write(vm, BANK + 0x15c, '6H', *LEFT)
    write(vm, BANK + 0x17a, '6H', *RIGHT)
    write(vm, BANK + 0x1be, '4H', 0x12c1, 0x23d2, 0x34e3, 0x45f4)
    write(vm, BANK + 0x41c, '4H', 30, 190, 154, 38)
    write(vm, BANK + 0x3f6, 'B', 0x91)
    write(vm, BANK + 0x403, 'B', 0x74)
    write(vm, BANK + 0x152, 'H', 0x5678)
    vm.mem_write(FLAGS + 0x12, NIBBLES)
    write(vm, TUNE + 0x1035, 'B', 0x59)
    for profile in PROFILES:
        write(vm, TUNE + 0x10c0 + 2 * profile, 'H', 0x8123 + profile * 67)
        vm.mem_write(TUNE + 0x930 + 4 * profile, bytes(24 + 7 * profile + j for j in range(4)))
        vm.mem_write(TUNE + 0x9f0 + 4 * profile, bytes(184 + 9 * profile + j for j in range(4)))
    assert list(raw[0x63F2CC73 - BASE:0x63F2CC77 - BASE]) == [0, 1, 1, 0]

    keys = (0, 39, 40, 41, 79, 80, 81, 120, 159, 160, 161, 229, 230, 231, 65535)
    shapes = ((40, 80, 160, 230), (230, 160, 80, 40), (40,40,160,230), (230,160,160,40), (80,80,80,80))
    gates = [(0, 0, 1, 2), (2, 0, 1, 2), (1, 0x10000, 1, 2), (1, 1, 1, 2), (1, 0, 2, 2),
             (1, 0, 1, 5)] + [(1, 0, 1, i) for i in range(5)]
    routes = [(0, 0, 0, 0, 0, 0), (1, 8, 0, 0, 0, 0), (4, 0, 0, 0, 0, 0),
              (5, 0, 0, 0, 0, 0), (0, 9, 0, 0, 0, 0), (0, 12, 0, 0, 0, 0),
              (0, 8, 2, 1, 1, 5), (0, 0, 4, 0, 0, 0), (0, 0, 9, 0, 0, 0),
              (0, 0, 2, 0, 0, 0), (0, 0, 0, 1, 1, 5), (0, 0, 0, 1, 0, 5)]
    canary = bytes((0xD6,)) * 4096
    digest = sha256()
    cases = 0
    longest = 0
    for mode, profile, key, shape, gate in product(range(1, 7), PROFILES, keys, shapes, gates):
        if mode in (3, 4, 6):
            selected_routes = routes if gate in (gates[0], gates[-1]) else [routes[0]]
        else:
            selected_routes = [routes[0]]
        for route in selected_routes:
            flag, override, enabled, selector = gate
            a34, a38, a18, a28, a54, a58 = route
            write(vm, FLAGS, 'B', flag)
            write(vm, TUNE + 0x11f0, '4H', *shape)
            write(vm, TUNE + 0x11f8, '4H', *(x + 1 for x in shape))
            query_knots = shape if profile in (0, 3) else tuple(x + 1 for x in shape)
            src = bytearray(256)
            for offset, value in ((0x34,a34),(0x38,a38),(0x18,a18),(0x28,a28),
                                  (0x54,a54),(0x58,a58),(0x2c,override)):
                struct.pack_into('<I', src, offset, value)
            src[0x79], src[0x7c], src[0xa4] = enabled, selector, profile
            struct.pack_into('<H', src, 0x94, key)
            vm.mem_write(SOURCE, bytes(src))
            vm.mem_write(OUT, canary)
            for reg, value in zip(SAVE, SENTINELS):
                vm.reg_write(reg, value)
            for register, value in ((a.UC_ARM_REG_R0, OUT + 64), (a.UC_ARM_REG_R1, mode),
                                    (a.UC_ARM_REG_R2, SOURCE), (a.UC_ARM_REG_SP, STACK),
                                    (a.UC_ARM_REG_LR, STOP | 1)):
                vm.reg_write(register, value)
            expected = bytearray(canary)
            if mode in (1, 2, 5):
                expected[64] = 0x59
                struct.pack_into('<H', expected, 66, 0x8123 + profile * 67)
                if mode != 5:
                    if flag == 1 and override == 0 and enabled == 1 and selector < 5:
                        expected[68], expected[69] = NIBBLES[selector] & 15, NIBBLES[selector] >> 4
                    else:
                        if query_knots[0] < query_knots[1]:
                            bucket = min(3, sum(k <= key for k in query_knots))
                        else:
                            bucket = next((i for i,k in enumerate(query_knots) if k <= key), 0)
                        expected[68], expected[69] = 24 + 7 * profile + bucket, 184 + 9 * profile + bucket
            else:
                expected[64] = 0x91
                struct.pack_into('<H', expected, 66, 0x5678)
                if flag == 1 and enabled == 1 and selector < 5:
                    expected[68], expected[69] = NIBBLES[selector] & 15, NIBBLES[selector] >> 4
                else:
                    expected[69] = interpolate(key, RIGHT)
                    if a34 in (1, 4, 5):
                        expected[68] = {1:0xc1, 4:0xd2, 5:0xe3}[a34]
                    elif a38 in (9,12):
                        expected[68] = 0x74
                    elif a38 == 8:
                        pass
                    elif a18 in (4,9):
                        expected[68] = 0x74
                    elif a18 == 2:
                        expected[68] = 0xf4
                    elif a28 and a54 == 1:
                        pass
                    elif a28 and a58 == 5:
                        expected[68] = 0x74
                    else:
                        expected[68] = interpolate(key, LEFT)
            traces.clear()
            case = mode, profile, key, shape, gate, route
            vm.emu_start(ENTRY | 1, STOP, count=1200)
            assert vm.reg_read(a.UC_ARM_REG_PC) == STOP, case
            assert vm.reg_read(a.UC_ARM_REG_SP) == STACK, case
            assert [vm.reg_read(reg) for reg in SAVE] == SENTINELS, case
            assert vm.mem_read(SOURCE, len(src)) == src, case
            actual = bytes(vm.mem_read(OUT, len(canary)))
            assert actual == expected, (case, actual[64:70].hex(), expected[64:70].hex())
            digest.update(actual[64:70])
            cases += 1
            longest = max(longest, len(traces))
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    ordinary = {ins.address for lo, hi in ((ENTRY, 0x6399f5e8), (0x6399f5ee, 0x6399f66e),
                                            (0x6399f674, END))
                for ins in md.disasm(raw[lo-BASE:hi-BASE], lo)}
    result = dict(cases=cases, outputs=digest.hexdigest())
    if observed:
        missing = ordinary - seen
        assert not missing, [hex(pc) for pc in sorted(missing)]
        for pc,ins in branch.items():
            dest = {y for x,y in edges if x==pc}
            if ins.mnemonic == 'tbb':
                assert len(dest)==5,(hex(pc),dest)
            else:
                target = int(ins.op_str.split('#')[-1],0)
                fallthrough = pc + ins.size
                required = {target,fallthrough} - {END}
                assert dest == required, (hex(pc),dest,required)
        result.update(ordinary_instructions=len(ordinary), longest=longest,
                      transfers=sorted([hex(x),hex(y)] for x,y in edges))
    return result


if __name__ == '__main__':
    image, index = map(Path, sys.argv[1:])
    assert __debug__ and u.__version__ == "2.1.4"
    raw = image.read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    with sqlite3.connect(index.resolve().as_uri() + '?mode=ro', uri=True) as db:
        assert db.execute('select size,region,origins from function where va=?', (ENTRY,)).fetchall() == [(510, 'code', 'prologue')]
        assert db.execute('select site_va,callee_va,kind from call_edge where caller_va=? and site_va=?', (ENTRY, 0x6399f6b8)).fetchall() == [(0x6399f6b8,0x6399f428,'bl')]
        assert db.execute('select 1 from string_ref where function_va=? and string_va=?', (ENTRY, 0x63f2a3cf)).fetchall() == [(1,)]
    identity = verify_index(index)
    observed = run(raw, True)
    control = run(raw, False)
    assert observed['cases'] == control['cases'] and observed['outputs'] == control['outputs']
    print(json.dumps(dict(index=identity, observed=observed, control=control), indent=2))
```

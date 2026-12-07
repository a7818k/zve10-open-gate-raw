# E2573 — Lens-mount shading profile selection and knot scaling

The stock lens-mount shading routine prepares a 14-halfword profile for a subsequent search. The verified window begins at the original parent dispatch at `0x6398ba28` with its calibration, request and destination pointers staged in r4–r6. With the calibration gate at +0x1d5 set, selector 1 takes the BL at `0x6398ba42`, and selectors 0 and 4 take the BL at `0x6398ba82`. Both enter the same stock body at `0x63985de0`. Both replay profiles stop at the original instruction `0x63986002`, after every transformed halfword has been stored. The output here is an internal profile on the guest stack.

## Calibration and profile

In context 2, a nonzero calibration flag at +0x1e1 selects the split byte at +0x1e2 and a second parameter at +0x1e3. The other cases use +0x1d6 and +0x1d8. A split above 12 becomes 4. The divisor is the byte at +0x1d7 if it is in [32,128], otherwise it is 64. The routine also substitutes 8192 for a zero halfword at +0x1de. Two separate context halfwords at +0x1e6 and +0x1e8 are copied for contexts 0, 1, 3, 4 and 5 and are both zeroed for context 2. At this checkpoint the routine has widened the destination gain byte at +0x101 before adding one. Input 255 gives 256.

Request byte +0xcc equal to 16 selects one pair of packaged 32-byte tables and a nominal scale of 15. The other tested layout selects another pair and scale 10. Calibration byte +0x2b2 equal to one invokes the original [E1875](1875-avcam-yc-coefficient-banks-and-shading-gain.md) level calculation. For the staged inputs its unsigned ratio is 16 and its thresholds are 1 and 2, so the five independently selected calibration levels 5 through 9 each select their own 14-halfword packaged curve. A gate of zero or two takes the fixed level-9 curve. On both paths the scaled level is the nearest integer to the nominal scale multiplied by level and divided by ten, with ties rounded up.

Let `T[0..13]` be the original signed-halfword table selected by this level and let `k` be the accepted split. For each of the first `k` entries the routine writes `low16(16384 − T[i+1])`. For entries `k..13` it writes `low16(16384 − round(32 × T[i] / divisor))` using the original signed rounding helper graded in [E1873](1873-avcam-yc-rounding-and-yknee-recurrence.md). The selected stock tables have positive ordinates. Each halfword appears in increasing index order. This window establishes the meanings of the shifted index, the split, and the divisor. Later use of the profile and physical calibration provenance remain open.

## Coverage and ownership

Per extraction there are 756 observed windows and 756 hook-free repeats. The selector-1 call contributes 252 windows per profile and the shared selector-0/4 call contributes 504. All six context values and all five original calibration curves occur. Each case checks all three table copies, all 14 independently calculated halfwords, the source and destination pages, stack position, lower stack guard, scale and level. The observer separately checks each original callee argument for the table copies, level calculation and signed rounding, and all 14 ordered profile writes. The firmware runs with only the declared original code, stock tables, private input pages and stack. The first setup attempt allocated only the first page of the calibration fixture. The completed setup includes the final bytes on its second page.

The corrected index has one 2,402-byte S9R row at `0x63985de8`. The unique native span through its final return instruction is 2,292 bytes starting at `0x63985de0`. The indexed extent includes literal data and the next routine’s six-byte prefix. At upstream `3f861ca7` and topic `71a533c0` an exact ownership audit checked both entry forms, Thumb aliases, decimal spellings, and row and native byte hashes. The historical mentions in commits `0a1f950e` and `d3988a19` belong to E1873 and E1875, where the credited functions are the two scalar callees. The new transition is **UNMAPPED → DECOMPILED** for this one enclosing routine. The original profile search, later coefficient outputs and return are outside the verified window.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in lens_shading_profile; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `lens_shading_profile.py` | `97f7a7d6d70900bb39f5c6de53851957f2feab53c89f7bb118f3d98760358ac6` |

## lens_shading_profile.py

```python
"""Reproduce the two original lens-shading calls up to the profile search."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack_into, unpack_from
import json
import sqlite3
import sys

import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
DISPATCH, ENTRY, LIMIT = 0x6398ba28, 0x63985de0, 0x63986002
CAL, SLOT = 0x64335c58, 0x645a99a8
COPY, CLASSIFY, ROUND = 0x63ab8098, 0x63983538, 0x63d41986
SRC, DST, STACK = 0x25000000, 0x25001000, 0x25002000
SP = STACK + 0x800
FRAME = SP - 0x160
TABLES = {
    5: 0x63e634da, 6: 0x63e634f6, 7: 0x63e63512,
    8: 0x63e6352e, 9: 0x63e63136,
}
AUX = {False: (0x63f2c0bd, 0x63f2c073), True: (0x63f2c09d, 0x63f2c0e9)}
CODE = ((DISPATCH, 0x6398ba86), (ENTRY, LIMIT),
        (COPY, 0x63ab82e0), (CLASSIFY, 0x639835be),
        (ROUND, 0x63d419a8), (0x635d9b28, 0x635da034))
REG = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))


class Replay:
    def __init__(self, image, traced):
        self.image = image
        self.traced = traced
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        executable = {p for start, end in CODE for p in range(start & -4096, (end+4095) & -4096, 4096)}
        ro = (ENTRY + 0x904, SLOT, CAL, CAL+0x3ff, *TABLES.values(), *AUX[True], *AUX[False])
        for page in sorted(executable | {loc & -4096 for loc in ro}):
            vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in executable else 0))
            vm.mem_write(page, image[page-BASE:page-BASE+4096])
        for page in (SRC, DST, STACK):
            vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_WRITE if page == STACK else 0))
        if traced:
            vm.hook_add(u.UC_HOOK_CODE, self.observe)
            vm.hook_add(u.UC_HOOK_MEM_WRITE, self.store)

    def observe(self, vm, pc, width, _):
        assert any(start <= pc < pc+width <= end for start, end in CODE), hex(pc)
        if pc in (0x6398ba42, 0x6398ba82, ENTRY, CLASSIFY, ROUND, COPY):
            count = {ROUND: 2, COPY: 3, CLASSIFY: 1}.get(pc, 2)
            self.calls.append((pc, *(vm.reg_read(reg) for reg in REG[:count])))

    def store(self, vm, access, address, width, value, _):
        assert FRAME-64 <= address < address+width <= SP
        if FRAME+0x11c <= address < FRAME+0x138:
            self.stores.append((address, width, value & 65535))

    def case(self, selector, context, i):
        vm = self.vm
        src, dst = bytearray([0x59])*4096, bytearray([0xa3])*4096
        block = bytearray(self.image[CAL-BASE:CAL-BASE+0x400])
        pack_into('<I', src, 0x64, selector)
        pack_into('<I', src, 0x7c, context)
        layout = i % 2 == 0
        src[0xcc] = 16 if layout else 17
        for offset in (0xae, 0xb4, 0xb8, 0xc2):
            pack_into('<h', src, offset, 0)
        dst[0x101] = (5, 127, 255)[i % 3]
        count = (0, 1, 4, 12, 13, 255)[i % 6]
        divisor = (31, 32, 63, 64, 128, 129, 255)[i % 7]
        override = i % 3
        block[0x1d5] = 1 if i % 2 else 2
        block[0x1d6:0x1d9] = bytes((count, divisor, 117))
        block[0x1e1:0x1e4] = bytes((override, 12-count if count <= 12 else 0, 203))
        opt = (0, 1, 0x2107, 65535)[i % 4]
        pack_into('<H', block, 0x1de, opt)
        pack_into('<HH', block, 0x1e6, 0x3210, 0x92ac)
        active = i % 7 not in (0, 6)
        level = 5 + (i // 2) % 5
        block[0x2b2:0x2b6] = bytes((1 if active else (0 if i%2 else 2), 1, 2, level))
        for location, data in ((CAL, block), (SRC, src), (DST, dst), (STACK, bytes([0xcd])*4096)):
            vm.mem_write(location, bytes(data))
        for j, reg in enumerate(REG):
            vm.reg_write(reg, 0x59800000+j)
        vm.reg_write(REG[4], CAL)
        vm.reg_write(REG[5], SRC)
        vm.reg_write(REG[6], DST)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        self.calls, self.stores = [], []
        vm.emu_start(DISPATCH | 1, LIMIT, count=5000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == LIMIT
        assert vm.reg_read(arm.UC_ARM_REG_SP) == FRAME
        level = level if active else 9
        alternate = bool(override and context == 2)
        split = block[0x1e2 if alternate else 0x1d6]
        split = split if split <= 12 else 4
        divisor = divisor if 32 <= divisor <= 128 else 64
        table = TABLES[level]
        first, second = AUX[layout]
        route = 0x6398ba42 if selector == 1 else 0x6398ba82
        expected_calls = [(route, SRC, DST), (ENTRY, SRC, DST),
                          (COPY, FRAME+0xe0, first, 32), (COPY, FRAME+0xc0, second, 32)]
        if active:
            expected_calls.append((CLASSIFY, SRC))
        expected_calls.append((COPY, FRAME+0x100, table, 28))
        raw_table = self.image[table-BASE:table-BASE+28]
        terms = unpack_from('<14h', raw_table)
        result = []
        for j in range(14):
            if j < split:
                result.append((0x4000 - terms[j+1]) & 65535)
            else:
                value = terms[j] * 32
                expected_calls.append((ROUND, value & 0xffffffff, divisor))
                q = (abs(value) + divisor//2) // divisor
                result.append((0x4000 - (q if value >= 0 else -q)) & 65535)
        assert list(unpack_from('<14H', vm.mem_read(FRAME+0x11c, 28))) == result
        assert vm.mem_read(FRAME+0x100, 28) == raw_table
        for offset, target in ((0xe0, first), (0xc0, second)):
            assert vm.mem_read(FRAME+offset, 32) == self.image[target-BASE:target-BASE+32]
        expected = {0x14: divisor, 0x1c: 0 if context==2 else 0x92ac,
                    0x20: 203 if alternate else 117, 0x24: opt or 8192,
                    0x28: DST, 0x30: 0 if context==2 else 0x3210, 0x34: level}
        for offset, word in expected.items():
            assert int.from_bytes(vm.mem_read(FRAME+offset,4),'little') == word
        assert vm.reg_read(REG[8]) == dst[0x101]+1
        assert vm.reg_read(REG[9]) == ((15 if layout else 10)*level+5)//10
        assert vm.mem_read(SRC,4096) == src and vm.mem_read(DST,4096) == dst
        assert vm.mem_read(CAL,len(block)) == block
        assert vm.mem_read(STACK, FRAME-64-STACK) == bytes([0xcd])*(FRAME-64-STACK)
        if self.traced:
            assert self.calls == expected_calls, (self.calls, expected_calls)
            assert self.stores == [(FRAME+0x11c+2*j, 2, value) for j,value in enumerate(result)]
        return route, level, bytes(vm.mem_read(FRAME+0x11c, 28))


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert unpack_from('<I', image, SLOT-BASE) == (CAL,)
    index = Path(sys.argv[2]).resolve()
    identity = verify_index(index)
    with sqlite3.connect(index.as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size from function where va between ? and ?', (ENTRY, ENTRY+9)).fetchall() == [(ENTRY+8, 2402)]
        sites = db.execute('select site_va,caller_va from call_edge where callee_va=? order by site_va', (ENTRY,)).fetchall()
        assert sites == [(0x6398ba42,0x6398b7d8),(0x6398ba82,0x6398b7d8)]
    receipt = {}
    for observer in (True, False):
        replay = Replay(image, observer)
        digest = sha256()
        routes, levels = Counter(), set()
        for selector in (0,1,4):
            for context in range(6):
                for i in range(42):
                    route, level, output = replay.case(selector, context, i)
                    digest.update(output)
                    routes[hex(route)] += 1
                    levels.add(level)
        assert levels == set(range(5,10))
        receipt['traced' if observer else 'hook_free'] = dict(routes=routes, levels=sorted(levels), profiles_sha256=digest.hexdigest())
    assert receipt['traced'] == receipt['hook_free']
    print(json.dumps(dict(receipt, image=IMAGE_SHA256, index=identity, stop=hex(LIMIT)), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
```

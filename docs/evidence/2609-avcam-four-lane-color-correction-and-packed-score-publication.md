# E2609 — Four-lane color correction through packed score publication

## Identity and ownership

The fixed row is S9R `0x63acad40`, 220 bytes, code/prologue, at ORIL
offset `0x504d40`. Native instructions end at `0x63acae0c`. The remaining
16 bytes of the fixed span are literals. The corrected SQLite index yields
one incoming BL, at `0x63acbcc0` in the function indexed at `0x63acba68`.
The original argument moves from `0x63acbcb8` supply selector, bank code,
calibration object and measurement descriptor. Replay begins at those
moves with constructed inputs and ends at the original continuation
`0x63acbcc4` or the explicit diagnostic boundary.

The topic `2a64d01d` and comparison `3f861ca7` have no dispatcher-owned
grade or verified original symbol in the checked ledgers and evidence.
“Color dispatcher” is a descriptive label. The historical S9R citation
heuristic reports the address on both pins because it also collects caller
references. [E2150](2150-avcam-two-axis-color-calibration-and-fixed-point-conversions.md)'s grade table owns the classifier and numerical entries,
and [E2158](2158-avcam-four-lane-color-adjustment-and-bank-publication.md)'s grade table owns the four-lane builder, bank wrapper and
bounded router. Neither grade table owns this dispatcher.

## Verified contract

The dispatcher follows the calibration object's root +0x19c and reads its
mode byte at +8. It passes the packaged reference slot's table +8 for the
four signed halfword corrections, the newly allocated stack output, and
descriptor +0x44 to the native builder. The builder reads unsigned source
halfwords at +0x1b8, +0x1bc, +0x1c0 and +0x1c4. With mode byte one each lane
is independently predicted by the upper half of the 32-bit modular
product-plus-rounding expression `x * (65536 + signed_factor) + 32768`.
Other tested mode bytes preserve the source words. The observed replay
checks all four signed helper arguments and the original copy and
overwrite order. The hook-free replay checks the resulting four halfwords.

Unsigned bank codes 1–6 map to banks 0–5, and other tested codes map to
bank zero. Selector 1 classifies the second pair, selector 3 classifies
both pairs in mode 0 then mode 1 order, and other tested selectors
classify the first pair. The oracle evaluates Q12 reference ratios, signed
coefficient scaling, the Q18 numerator wrap, saturation, and two-axis
thresholds. It compares division arguments, ordered stores and complete
fixture pages. The dispatcher alone writes three additional banked
halfwords at publication offsets `2*(bank+0x50)`, `2*(bank+0x40)` and
`2*(bank+0x48)`, in that order. Their sources are root +0x14c, root +0x14e
and the halfword addressed by descriptor +0x4c.

The flag-setting addition at `0x63acadde` produces
`class0 + 256*class1`. Its Z flag governs `0x63acadee`. A nonzero score
enters the three-instruction publisher at `0x63d8db24`. This original
leaf stores the score in descriptor +0x3c's pointed-to record at +0x34.
Its instructions consist of one pointer load, one word store and a
return. The dispatcher then restores its frame and returns the score to
the original caller continuation. A zero score reaches `0x63acadf0`
after the three halfword stores with the frame still in place. Both VMs
stop there using Unicorn exits, before the first diagnostic instruction
and ahead of the subsequent call at `0x63acadf4`. The first trial unexpectedly reached the zero-score boundary. The final verifier predicts that stop independently for every case and checks the frame there. The score-zero
service behavior and rejoin remain unverified.

## Results

Each extract passed 63,180 cases in each profile, with 55,170 native
returns and 8,010 zero-score boundary stops. The receipts match across
the two extracts. The observed profile hit all 73 ordinary dispatcher
instruction starts. Six starts belong to the excluded diagnostic branch.
The matrix produced 50 distinct packed scores. The oracle receipt digest is
`d6c9bd496ba620e17316dfedfdc892b020d3908422ae040048fe48777e0491a3`.

## Grade

This evidence adds one S9R `UNMAPPED → DECOMPILED` credit for the 220-byte dispatcher.
This is based on the dispatcher-owned argument routing, banked halfword
stores, zero-score boundary, and complete nonzero returns. Its diagnostic
branch stays outside the verified contract. The classifier, Q18 helper,
Q16 helper, and lane builder retain existing credit. This is offline
original-code execution with constructed in-memory records and positive
computed divisors. Upstream caller logic before the argument moves and
live producer/consumer behavior remain outside the experiment.

Save calibration_dispatch.py from [E2604](2604-avcam-two-axis-color-calibration-and-q18-conversion.md) in the same temporary directory as the verifier. It supplies the common emulator setup. The dispatcher has a separate oracle for its four-lane input preparation, classifications and publication.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_record_producer; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_record_producer.py` | `e4ea13af51a09f9bf39477590d1537ff0d806735f819e310cdf863721fc35d68` |

## color_record_producer.py

```python
"""Bounded stock replay of the color dispatcher from its incoming caller."""
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u

import calibration_dispatch as prior
from index_identity import IMAGE_SHA256, verify_index
from tools.research import avcam_shards

ENTRY, FIRST, RETURN = 0x63acad40, 0x63acbcb8, 0x63acbcc4
LANES, Q16, RESULT = 0x63d8e4d0, 0x63d8e89c, 0x63d8db24
DIAG = 0x63acadf0
prior.RANGES = (
    (FIRST, RETURN), (ENTRY, DIAG), (0x63acae00, 0x63acae0c),
    (LANES, 0x63d8e530), (Q16, 0x63d8e8c2), (0x63d3c1fe, 0x63d3c210),
    (RESULT, 0x63d8db2a),
    *prior.RANGES[1:],
)
from calibration_dispatch import BASE, DATA, STACK, OBJ, ROOT, OUT, SP, REF, PUB, CAL, REG, arm

MODE, DESC, SOURCE, STATUS, LAST = [DATA + i for i in (0x200, 0x500, 0x600, 0x900, 0xa00)]
FRAME = SP - 32
SITES = dict(zip((0, 1, 3), ((0x63acadb8,), (0x63acada6,), (0x63acad8a, 0x63acad98))))
MASK = 2**32-1


def oracle(selector, bank_code, adjust, raw, factors, seed, refs, table):
    lanes = tuple(((value * (65536 + correction) + 32768) % 2**32) // 65536
                  if adjust == 1 else value for value, correction in zip(raw, factors))
    bank = bank_code - 1 if bank_code in range(1, 7) else 0
    modes = (0, 1) if selector == 3 else (int(selector == 1),)
    stores, calls, divisions = [], [], []
    scores = [0, 0]
    for mode, site in zip(modes, SITES.get(selector, SITES[0])):
        calls.append((site, mode, bank, FRAME, OBJ))
        ratios, scales = [], []
        for axis in (0, 1):
            value = lanes[2 * mode + axis]
            ref = refs[2 * mode + axis]
            if ref:
                ratios.append((4096 * value, ref))
            norm = min(65535, 4096 * value // ref) if ref else 4096
            coeff = table[(8 if mode else 96) + 2 * bank + axis]
            divisor = 262144 + coeff * (seed - 2240) // 64
            assert divisor > 0
            numerator = (norm % 16384) * 262144
            scales.append((numerator, divisor))
            value = min(65535, numerator // divisor)
            stores.append((PUB + 4 * (bank + 8 * mode) + 2 * axis, 2, value))
            category = 1 if value < table[4 + axis] else 2 if value > table[6 + axis] else 0
            scores[mode] += category * 16**axis
        for axis in (0, 1):
            value = lanes[2 * mode + axis]
            stores.extend(((OUT + 0x28 + 4 * mode + 2 * axis, 2, value),
                           (PUB + 0x40 + 4 * (bank + 6 * mode) + 2 * axis, 2, value)))
        divisions.extend(ratios + scales)
    score = scores[0] + 256 * scores[1]
    stores.extend(((PUB + 2 * (bank + 0x50), 2, seed),
                   (PUB + 2 * (bank + 0x40), 2, 0xabcd),
                   (PUB + 2 * (bank + 0x48), 2, 0x7843),
                   ))
    if score:
        stores.append((STATUS + 0x34, 4, score))
    return lanes, calls, divisions, stores, score


class Replay(prior.Replay):
    def __init__(self, image, observe):
        super().__init__(image, observe)
        self.owner = set()
        self.stops = Counter()
        self.vm.ctl_exits_enabled(True)
        self.vm.ctl_set_exits([RETURN, DIAG, 0x635dd650])

    def code(self, vm, pc, size, data):
        super().code(vm, pc, size, data)
        if ENTRY <= pc < 0x63acae0c:
            self.owner.add(pc)
        if pc == Q16:
            self.factors.append(tuple(vm.reg_read(r) for r in REG[:2]))
        if pc == RESULT:
            self.result = tuple(vm.reg_read(r) for r in REG[:3])

    def store(self, vm, access, addr, size, value, data):
        if SP - 256 <= addr < addr + size <= SP:
            if FRAME <= addr < FRAME + 8 and size == 2:
                self.lane_stores.append((addr, value))
            return
        self.writes.append((addr, size, value))

    def run(self, args):
        selector, bank_code, adjust, raw, factors, seed, refs, table = args
        lanes, calls, divisions, stores, score = oracle(*args)
        vm = self.vm
        data = bytearray(b'\xa5' * 4096)
        pub = bytearray(b'\xce' * 4096)
        def place(addr, fmt, *values):
            struct.pack_into('<' + fmt, data, addr - DATA, *values)
        place(OBJ, 'I', ROOT)
        place(ROOT + 0x19c, 'II', MODE, OUT)
        place(ROOT + 0x14c, 'HH', seed, 0xabcd)
        place(MODE + 8, 'B', adjust)
        place(DESC + 0x3c, 'I', STATUS)
        place(DESC + 0x44, 'I', SOURCE)
        place(DESC + 0x4c, 'I', LAST)
        place(LAST, 'H', 0x7843)
        for i, value in enumerate(raw):
            place(SOURCE + 0x1b8 + 4 * i, 'H', value)
        vm.mem_write(DATA, bytes(data))
        vm.mem_write(PUB & -4096, bytes(pub))
        vm.mem_write(REF, struct.pack('<4H4h', *refs, *factors))
        vm.mem_write(CAL, struct.pack('<108H', *(x & 65535 for x in table)))
        vm.mem_write(STACK, b'\xa7' * 4096)
        regs = [0x82900000+i for i in range(13)]
        regs[4:7] = OBJ, DESC, bank_code
        regs[9] = selector
        for reg, value in zip(REG, regs):
            vm.reg_write(reg, value)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        self.calls, self.divisions, self.writes, self.factors, self.lane_stores = [], [], [], [], []
        self.result = None
        vm.emu_start(FIRST | 1, RETURN, count=6500)
        pc = vm.reg_read(arm.UC_ARM_REG_PC)
        self.stops[hex(pc)] += 1
        assert pc == (RETURN if score else DIAG), (hex(pc), score, args[:7])
        assert vm.reg_read(arm.UC_ARM_REG_SP) == (SP if score else FRAME)
        assert vm.reg_read(REG[0]) == score
        if score:
            assert [vm.reg_read(r) for r in REG[4:12]] == regs[4:12]
        assert bytes(vm.mem_read(FRAME, 8)) == struct.pack('<4H', *lanes)
        if self.observe:
            assert self.calls == calls and self.divisions == divisions, (self.calls, calls, self.divisions, divisions)
            assert self.writes == stores, (self.writes, stores)
            assert self.result == ((score, OBJ, DESC) if score else None)
            expected = list(zip(range(FRAME, FRAME+8, 2), raw))
            if adjust == 1:
                expected += list(zip(range(FRAME, FRAME+8, 2), lanes))
            assert self.lane_stores == expected
            assert self.factors == ([(x, a & MASK) for x, a in zip(raw, factors)] if adjust == 1 else [])
        for addr, width, value in stores:
            buf, base = (data, DATA) if DATA <= addr < DATA + 4096 else (pub, PUB & -4096)
            buf[addr-base:addr-base+width] = value.to_bytes(width, 'little')
        assert vm.mem_read(DATA, 4096) == data and vm.mem_read(PUB & -4096, 4096) == pub
        assert vm.mem_read(STACK, SP-256-STACK) == b'\xa7' * (SP-256-STACK)
        assert vm.mem_read(SP, 2048) == b'\xa7' * 2048
        return lanes, stores, score


def main():
    image, index = map(Path, sys.argv[1:])
    blob = image.read_bytes()
    assert len(blob) == 16674456 and hashlib.sha256(blob).hexdigest() == IMAGE_SHA256
    logical = verify_index(index)
    assert all(blob[k-BASE:k-BASE+4] == struct.pack('<I', v) for k,v in prior.SLOTS.items())
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    def instructions(lo, hi):
        return list(md.disasm(blob[lo-BASE:hi-BASE], lo))
    assert [(i.mnemonic, i.op_str) for i in instructions(0x63acbcc0, RETURN)] == [('bl', '#0x63acad40')]
    with sqlite3.connect(index.resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select size,region,origins from function where va=?',(ENTRY,)).fetchall() == [(220,'code','prologue')]
        assert db.execute('select site_va,caller_va,kind from call_edge where callee_va=?',(ENTRY,)).fetchall() == [(0x63acbcc0,0x63acba68,'bl')]
        sig = avcam_shards._signals(db)
        assert avcam_shards._propagate(avcam_shards._own_domains(sig),sig).get(ENTRY,'9R') == '9R'
    obs, ctl = Replay(blob, True), Replay(blob, False)
    digest, scores, cases = hashlib.sha256(), set(), 0
    axes = ((0,1,65534,65535),(32768,32767,16383,16384),(4999,5000,7000,9001),
            *((x,y,x,y) for x,y in product((2999,3000,3001,6999,7000,7001),(4999,5000,5001,8999,9000,9001))))
    settings = ((0,0,0,0),(-32768,-1,1,32767),(-1,32767,-32768,1),(1024,-1024,-1536,1536))
    for selector, bank, adjust, raw, factors, (seed, refs, coeff) in product(
        (0,1,2,3,MASK), (0,1,2,3,4,5,6,7,MASK), (0,1,2), axes, settings,
        ((2240,(4096,)*4,0),(1728,(0,1,4097,65535),32767),(4096,(4097,0,4096,1),-1024))):
        table = (0,0,0,0,3000,5000,7000,9000,*[(coeff - i*3 if coeff else 0) for i in range(100)])
        args = selector, bank, adjust, raw, factors, seed, refs, table
        observed = obs.run(args)
        assert ctl.run(args) == observed
        digest.update(repr((args, observed)).encode())
        scores.add(observed[-1])
        cases += 1
    all_starts = {i.address for i in instructions(ENTRY, 0x63acae0c)}
    assert all_starts - obs.owner == {i.address for i in instructions(DIAG, 0x63acae00)}
    assert len(scores) >= 9
    print(json.dumps(dict(cases=cases, observed_stops=obs.stops, hook_free_stops=ctl.stops,
        distinct_scores=len(scores), owner_starts=len(obs.owner), diagnostic_starts=len(all_starts-obs.owner),
        sha256=digest.hexdigest(), index=logical, image=IMAGE_SHA256, unicorn=u.__version__), indent=2))


if __name__ == '__main__':
    main()
```

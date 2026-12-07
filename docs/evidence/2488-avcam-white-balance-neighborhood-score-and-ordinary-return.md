# E2488 — White-balance neighborhood statistics and ordinary-bank return

The stock white-balance child at `0x63aef858` returns to the instruction after the dispatcher's BL at `0x63aee6aa` on all 20 ordinary-bank fixtures. It restores SP and R4–R11. Twenty fresh hook-free runs per extraction reproduce the final bytes of seven records. This extends [E2487](2487-avcam-white-balance-residual-votes-and-second-history.md) from the second flag to the child return using the packaged selector value zero and staged photographic samples.

## Current and previous neighborhoods

The code writes the residual-admission count to history `+0x46` and context `+0x19d`. Each eight-byte sample record in the current bank has a fourth unsigned halfword at `+6`. The stock code counts how many of the 99 such values fall strictly between the two calibration endpoints. It publishes the count at auxiliary output `+0x1d2` and context `+0x19f`.

A separate pass computes the truncated mean of current samples in the 7 × 9 interior. It excludes the 65535 sentinel and uses zero for an empty set. History `+0x40` receives the mean. Auxiliary output `+0x1d4` receives the sum and `+0x1d8` receives the count of included samples. The previous mean is at history `+0x3e`. History `+0x44` and context `+0x1a0` receive the absolute difference. Its flag uses a strict less-than cutoff.

For each of those 63 interior positions, the code visits all nine positions in its 3 × 3 neighborhood. It checks whether the neighbor exceeds the center plus calibration byte `+0x3b6`, once using the current frame and once using the previous frame. It counts disagreements. The comparisons use the prepared halfwords directly, including sentinel values where present. With 92 samples inside the global range, 61 valid interior samples total 8,231 and give mean 134. The fixture has 73 neighborhood disagreements.

When the global range count meets its minimum, the upper knot is the floor of count times the slope divided by 100. Subtracting the span gives the lower knot for the tested non-underflowing values. The code applies a rounded ascending Q8 ramp to the disagreement count and takes its complement. Below the count minimum it inserts zero. It updates a third, independent Q16 history at history offset zero. With knots 52 and 92, the 73 disagreements produce Q8 122 and a smoothed value of 56. This score is flagged only when strictly above its cutoff.

## Decision and snapshot

The test holds the separate frame override guard in one state. Within it, the stock code returns five result codes through the control record. “Valid” below means that both the current and previous valid-sample counts exceed their cutoff. The rows are tested in the order shown.

| Condition | Code |
| --- | ---: |
| Valid, first smoothed flag and residual flag | 1 |
| Valid, residual flag and neighborhood score flag | 2 |
| Neighborhood score and small-difference flags, valid | 3 |
| Neighborhood score and small-difference flags, below or at the validity cutoff | 4 |
| Remaining tested cases | 0 |

When the result selects a snapshot, the output receives the new prior labels, statistics and bin counts. History receives the new prior valid count and mean. State receives four saved halfwords, a saved word and a packed pair of rounded weighted means. Four prepared records with positive total weight produce the packed word `0x00da008f` (143 and 218). With a zero countdown, the two frame-indicator fixtures exercise both taking and holding the snapshot.

The replay checks separate 4 KiB pages for context, output, history, state, auxiliary result, controls and frame. The state record contains a nonzero sentinel between two saved fields. The original code restores the callee-saved registers and leaves the frame record intact. The proof covers class zero with prepared coefficients, a matching prior history mode and the stated override guard. The fixed owner keeps its DECOMPILED grade. Runtime calibration, the full parent and other settings require separate evidence.

## Reproduction

Use Python with assertions enabled and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separate stock ILCE-6400 v2.00 extractions. Each image contains 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The image base is `0x635c6000`. Set `PACKET` to a temporary directory. Save the Python fence as `awb_neighborhood.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Place `awb_regions.py` from [E2486](2486-avcam-white-balance-region-labels-and-first-cutoff.md), `awb_residual.py` from [E2487](2487-avcam-white-balance-residual-votes-and-second-history.md), and `awb_history_reset.py` from [E2491](2491-avcam-bank-change-history-reset.md) beside the verifier.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/awb_neighborhood.py" "$IMAGE_A" "$INDEX" > "$PACKET/neighborhood-a.json"
python -B "$PACKET/awb_neighborhood.py" "$IMAGE_B" "$INDEX" > "$PACKET/neighborhood-b.json"
cmp "$PACKET/neighborhood-a.json" "$PACKET/neighborhood-b.json"
```

Both receipts have SHA-256 `b6124089c86e982c1e6905e145f1fe492b587cb9525b5c5fc1a95dbbc478f022`.

## awb_neighborhood.py

```python
"""Replay ordinary mode-class-zero AWB through its child return."""
import json
from pathlib import Path
import sqlite3
from index_identity import IMAGE_SHA256, INDEX_SHA256, verify_index
from hashlib import sha256
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as a
from awb_regions import classify
from awb_residual import inverse_q8, residual_model, threshold_pair, round_nonnegative
from awb_history_reset import predict

BASE, CAL, SLOT = 0x635c6000, 0x643349b8, 0x645a3cb4
START, CHILD, STOP = 0x63aee64e, 0x63aef858, 0x63aee6aa
DATA, CTX, BANK, OBJ, OUT, HIST, STACK = range(0x25100000, 0x25107000, 0x1000)
SP = STACK + 0x800
STATE, AUX, CONTROL, FRAME = range(STACK+0x1000, STACK+0x5000, 0x1000)
RESET, RESET_CALL, AFTER_RESET = 0x63aef5a4, 0x63aef8a0, 0x63aef8a4
CODE = ((RESET, 0x63aef6a8), (START, STOP), (CHILD, 0x63aefede), (0x63af0098, 0x63af02c6), (0x63af0374, 0x63af040a),
        (0x63af0418, 0x63af059c), (0x63af05ac, 0x63af05ca),
        (0x63ad699c, 0x63ad6a14), (0x63d906c4, 0x63d906d4), (0x63ad696c, 0x63ad6980),
        (0x63d8dcce, 0x63d8dcd6), (0x63d9084a, 0x63d908f0),
        (0x63d909c6, 0x63d90a02), (0x63d90a3e, 0x63d90a64), (0x635d9b28, 0x635da034),
        (0x63ac4100, 0x63ac412c), (0x63ac4160, 0x63ac4194),
        (0x63ac4510, 0x63ac45cc), (0x63ac45f6, 0x63ac4686),
        (0x63ac478e, 0x63ac4816), (0x63ac4822, 0x63ac4834))
TAIL = 0x63aee26c


def ordinary_tail(current, prior, *, bounds, delta, minimum, slope, span,
                  history, weights, previous_average, score_cutoff, difference_cutoff):
    """Compute bounded grid statistics and the Q8 history for mode class zero."""
    lo, hi = bounds
    in_range = sum(lo < n < hi for n in current)
    interior = [11 * row + col for row in range(1, 8) for col in range(1, 10)]
    admitted = [current[i] for i in interior if current[i] != 65535]
    total = sum(admitted)
    average = total // len(admitted) if admitted else 0
    mismatches = sum(
        (prior[i + step] > prior[i] + delta) != (current[i + step] > current[i] + delta)
        for i in interior
        for step in (-12, -11, -10, -1, 0, 1, 10, 11, 12)
    )
    knots = None
    q8 = 0
    if in_range >= minimum:
        upper = slope * in_range // 100
        lower = (upper - span) & 0xffff
        knots = (lower, upper)
        q8 = inverse_q8(mismatches, lower, upper)
    updated = (q8 << 16, *history[:3])
    if sum(weights):
        updated = (round_nonnegative(sum(w * v for w, v in zip(weights, updated)),
                                     sum(weights)), *updated[1:])
    score = round_nonnegative(updated[0], 65536)
    difference = abs(previous_average - average)
    return dict(in_range=in_range, interior_count=len(admitted), interior_sum=total,
                average=average, mismatch=mismatches, knots=knots, q8=q8, history=updated,
                score=score, score_flag=int(score > score_cutoff), difference=difference,
                difference_flag=int(difference < difference_cutoff))


def run(image, enabled, mode, configured, invalid_count, weights, slope=80, span=40, *, statistic, count_cutoff, residual_slope,
        residual_span, result_cutoff, suppress_prior, variant, tail_settings, previous=0, observe=True):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(image)+4095)&~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, image)
    for page in range(DATA, FRAME+4096, 4096):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    def write(address, fmt, *values):
        vm.mem_write(address, pack('<'+fmt, *values))
    write(DATA, 'III', CTX, FRAME, BANK)
    write(FRAME+0x2a2, 'H', statistic)
    write(CTX+0x7c, 'I', mode)
    write(OBJ+0x10, 'I', OUT)
    write(OBJ+0x20, 'I', HIST)
    if enabled:
        write(CAL+8, 'B', 16)
    rows, cols = (3, 4) if configured else (0, 0)
    if configured:
        write(CAL+0x344, '4H3B', 300, 100, 20, 15, 0, rows, cols)
        write(CAL+0x342, 'B', slope)
        write(CAL+0x3ac, 'B', span)
        write(CAL+0x3a6, '4B', *weights)
    grid = [(300-20*(i%3)-(i%2)*19, 100+15*(i%4)+(i%3)*7) for i in range(99)]
    rejected = [(301, 100), (300, 160), (65535, 100), (240, 100), (300, 99)]
    for i in range(invalid_count):
        grid[i] = rejected[i % len(rejected)]
    regions = [(240, 301, 100, 160, (-256, 320), (256, 230)),
               (240, 301, 100, 160, (0, 239), (0, 301))]
    regions += [(400, 450, 160, 200, (0, 399), (0, 450))] * 6
    if configured:
        grid[-12:] = [(269, 100), (270, 100), (271, 100), (279, 100),
                      (280, 100), (281, 100), (240, 100), (300, 159),
                      (301, 159), (400, 160), (450, 199), (300, 65535)]
        write(CAL+0x34c, 'B', mode >> 8)
        write(CAL+0x3aa, 'B', mode & 255)
        for i, (xmin, xmax, ymin, ymax, low, high) in enumerate(regions):
            write(OUT+0xa8+i*32, '4H', ymin, ymax, xmax, xmin)
            write(OUT+0xc0+i*32, '4h', *high, *low)
    for i, sample in enumerate(grid):
        write(BANK+(0xeb+i)*8, '2H', *sample)
    caps = [1+i%3 for i in range(99)]
    vm.mem_write(OUT+0x400, bytes(caps))
    history = [21<<16, 110<<16, 230<<16, 251<<16]
    write(HIST+0xa0, '4I', *history)
    pairs = ((3, 4), (5, 6), (7, 8), (9, 10), (11, 12))
    write(CAL+0x350, '2B10H', count_cutoff, residual_slope,
          *(value for pair in pairs for value in pair))
    write(CAL+0x3ab, 'B', result_cutoff)
    write(CAL+0x3ad, 'B', residual_span)
    prior_labels = bytes(255 if suppress_prior and i % 13 == 0 else i % 8
                        for i in range(99))
    vm.mem_write(OUT+0x20b, prior_labels)
    dx = (-12, -9, -7, -5, -3, 0, 3, 5, 7, 9, 12, 12, 12, 12)
    dy = (-12, -10, -8, -6, -4, 0, 4, 6, 8, 10, 12, 12, 12, 12)
    centers = [(max(100, min(500, x-dx[i % len(dx)])), max(50, min(300, y-dy[(i*3) % len(dy)])))
               for i, (x, y) in enumerate(grid)]
    for i, center in enumerate(centers):
        write(OUT+0x474+i*8, '2H', *center)
    write(OUT+0x272, 'H', 321)
    residual_history = (48<<16, 119<<16, 172<<16, 231<<16)
    write(HIST+0xb0, '4I', *residual_history)
    for offset, record in ((8, AUX), (12, STATE), (0x1c, CONTROL), (0x2c, CONTROL+1)):
        write(OBJ+offset, 'I', record)
    write(OBJ, "I", CONTROL+4)
    write(CONTROL+4, "I", CTX)
    write(CONTROL, '2B', 0x55, tail_settings["countdown"])
    write(CTX+0x12b, 'B', tail_settings["frame_indicator"])
    frame_guard = tail_settings.get("frame_guard", 1)
    state_class = tail_settings.get("state_class", 2)
    reset_count = tail_settings.get("reset_count", 8)
    write(FRAME+0x2e3, 'B', frame_guard)
    write(STATE+0x28, 'B', state_class)
    write(STATE+0x36, '5H', 444, 445, 446, 447, 0x5aa5)
    write(STATE+0x40, 'I', 1000)
    write(STATE+0x44, '4HIBB', 111, 222, 333, 444, 4321, 1, 0)
    weighted_records = [(130, 195, 3), (150, 210, 14), (125, 245, 11), (174, 193, 5)]
    for i, record in enumerate(weighted_records):
        write(FRAME+0x11c+8*i, '3H', *record)
    current = [100 + (7*i + i//9) % 70 for i in range(99)]
    prior = list(current)
    if variant in ("mixed", "close"):
        for i in range(0, 99, 7):
            prior[i] += 5 if variant == "close" else 45
        current[23:25] = [65535, 65535]
        current[34], current[35] = tail_settings["bounds"]
    if variant == "missing":
        current = [65535]*99
    for i, (new, old) in enumerate(zip(current, prior)):
        write(BANK+(0xeb+i)*8+6, 'H', new)
        write(OUT+0x474+i*8+6, 'H', old)
    tail_history = (34<<16, 110<<16, 240<<16, 55<<16)
    write(HIST, '4I', *tail_history)
    write(HIST+0x3b, 'B', tail_settings["previous_count"])
    write(HIST+0x3e, 'H', tail_settings["previous_average"])
    write(CAL+0x34f, 'B', reset_count)
    write(CAL+0x3ae, '4B2H4B', tail_settings["span"], tail_settings["difference_cutoff"],
          tail_settings["slope"], 0, *tail_settings["bounds"], tail_settings["delta"],
          0, tail_settings["minimum"], tail_settings["score_cutoff"])
    write(CAL+0x3ba, '2B', 0, tail_settings["valid_cutoff"])
    write(HIST+0xc0, '8I', *(n << 16 for n in range(10,18)))
    write(HIST+0xe0, 'B', 1)
    write(HIST+0xe1, 'B', previous)
    write(OUT+0xa0, '4B', 0x71, 0x72, 0x73, 0x74)
    write(OUT+0x46f, 'B', 0x75)
    write(OUT+0x471, 'B', 0x76)
    write(AUX+0x1d4, 'IB', 0x10203040, 0x77)
    write(STATE+0x54, '2H', 0xaaaa, 0xbbbb)
    pages = dict(frame=FRAME, ctx=CTX, state=STATE, control=CONTROL, aux=AUX,
                 out=OUT, hist=HIST, bank=BANK, data=DATA, obj=OBJ)
    before = {name: vm.mem_read(address, 4096) for name, address in pages.items()}
    checkpoint, expected, first = predict(
        before, 0, previous, True, reset_count, weighted_records, grid, caps,
        { 0: (0, slope, span) }, weights)
    first_pages = {name: bytes(page) for name, page in expected.items()}
    expected_frame, expected_ctx, expected_state, expected_control, expected_aux, expected_out, expected_hist = (
        expected[name] for name in ("frame", "ctx", "state", "control", "aux", "out", "hist"))
    stop = STOP
    if stop == STOP:
        histogram = expected_out[0x437:0x46e]
        outside, score, lower = first["outside"], first["score"], first["knots"][0]
        residual_history = unpack_from("<4I", checkpoint["hist"], 0xb0)
        occupied = sum(histogram[11*row+col] > 0 for row in range(rows) for col in range(cols))
        result = unpack_from('<H', expected_out, 0xa4)[0]
        expected_out[0x46f] = occupied
        expected_out[0xa2] = int(occupied < mode >> 8)
        expected_out[0xa0] = int(occupied >= mode >> 8 and result > (mode & 255))
        labels = bytes(classify(sample, regions if configured else []) for sample in grid)
        expected_out[0x1a8:0x20b] = labels
        thresholds = threshold_pair(statistic, pairs)
        residual = residual_model(grid, labels, prior_labels, centers, thresholds,
                                  count_cutoff, residual_slope, residual_span,
                                  residual_history, weights)
        expected_out[0x26e:0x272] = bytes(residual["votes"])
        if residual["magnitude"] is not None:
            pack_into('<H', expected_out, 0x272, residual["magnitude"])
        pack_into('<4I', expected_hist, 0xb0, *residual["history"])
        pack_into('<H', expected_out, 0xa6, residual["smoothed"])
        expected_out[0xa1] = int(residual["smoothed"] > result_cutoff)
        numeric_settings = {key: tail_settings[key] for key in
                            ("bounds", "delta", "minimum", "slope", "span", "previous_average",
                             "score_cutoff", "difference_cutoff")}
        tail = ordinary_tail(current, prior, **numeric_settings, history=unpack_from("<4I", checkpoint["hist"]),
                             weights=weights)
        expected_hist[0x46] = expected_ctx[0x19d] = residual["count"]
        pack_into('<4I', expected_hist, 0, *tail["history"])
        for offset, value in ((0x38, tail["score"]), (0x40, tail["average"]),
                              (0x44, tail["difference"])):
            pack_into('<H', expected_hist, offset, value)
        expected_hist[0x35] = expected_state[0x28]
        expected_hist[0x3a] = tail["score_flag"]
        expected_hist[0x42] = tail["difference_flag"]
        expected_ctx[0x19f] = expected_aux[0x1d2] = tail["in_range"]
        expected_aux[0x1d8] = tail["interior_count"]
        pack_into('<I', expected_aux, 0x1d4, tail["interior_sum"])
        kind = 0
        both_valid = min(expected_hist[0x3b], expected_hist[0x3c]) > tail_settings["valid_cutoff"]
        if both_valid and expected_out[0xa0] and expected_out[0xa1]:
            kind = 1
        elif both_valid and expected_out[0xa1] and tail["score_flag"]:
            kind = 2
        elif tail["score_flag"] and tail["difference_flag"]:
            kind = 3 if both_valid else 4
        if kind:
            countdown = max(0, checkpoint["control"][1]-1)
            expired = int(checkpoint["control"][1] == 0)
        else:
            low = tail_settings["valid_cutoff"]
            x = residual["count"]
            countdown = 0 if x < low else reset_count if x >= 99 else round_nonnegative(reset_count*(x-low), 99-low)
            expired = 0
        override = frame_guard == 0 and state_class == 1
        if override:
            kind, countdown, expired = 3, reset_count, 0
        expected_control[:2] = bytes((kind, countdown))
        expected_ctx[0x1a8:0x1aa] = bytes((countdown, kind))
        pack_into('<H', expected_ctx, 0x1a0, tail["difference"])
        expected_out[0x471] = tail_settings["frame_indicator"]
        expected_out[0xa2] = 2 if expired and expected_out[0x471] else 0
        if override:
            expected_out[0xa2] = 3
        expected_out[0xa3] = int(expired and not expected_out[0x471])
        expected_out[0x470] = 1-expected_out[0xa3]
        if expected_out[0x470]:
            for row in range(rows):
                for col in range(cols):
                    b = 11*row+col
                    expected_out[0x400+b] = expected_out[0x437+b]
            expected_out[0x20b:0x26e] = labels
            for i, ((x, y), sample) in enumerate(zip(grid, current)):
                pack_into('<2H', expected_out, 0x474+8*i, x, y)
                pack_into('<H', expected_out, 0x47a+8*i, sample)
            expected_hist[0x3b] = expected_hist[0x3c]
            pack_into('<H', expected_hist, 0x3e, tail["average"])
            expected_state[0x36:0x3e] = expected_state[0x44:0x4c]
            # The prior four halfwords and total are copied; adjacent bytes are independent fields.
            expected_state[0x40:0x44] = expected_state[0x4c:0x50]
            total_weight = sum(record[2] for record in weighted_records)
            x, y = (round_nonnegative(sum(record[k] * record[2] for record in weighted_records),
                                      total_weight) for k in (0, 1))
            pack_into('<I', expected_state, 0x54, x | (y << 16))
        expected_ctx[0x1a4:0x1a6] = expected_state[0x50:0x52]
        expected_ctx[0x1aa:0x1ad] = bytes((expected_out[0x471], expected_out[0xa3], expected_out[0xa2]))
        tail.update(kind=kind, countdown=countdown, expired=expired,
                    snapshot=bool(expected_out[0x470]))
    vm.reg_write(a.UC_ARM_REG_SP, SP-16)
    vm.reg_write(a.UC_ARM_REG_R4, DATA)
    vm.reg_write(a.UC_ARM_REG_R5, OBJ)
    vm.reg_write(a.UC_ARM_REG_R6, 0x645a21e4)
    write(SP-16, '4I', 4, 5, 6, 0x63aced4d)
    saved = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(4, 12)]
    for i, reg in enumerate(saved[3:], 7):
        vm.reg_write(reg, 0x41000000 + i)
    trace, stores, at_bl = [], [], []
    def code(_vm, pc, width, _):
        assert any(lo<=pc and pc+width<=hi for lo,hi in CODE), hex(pc)
        trace.append(pc)
        if pc == AFTER_RESET:
            for name, address in pages.items():
                assert vm.mem_read(address, 4096) == checkpoint[name], name
        if pc == 0x63aefacc:
            for name, address in pages.items():
                assert vm.mem_read(address, 4096) == first_pages[name], name
        if pc == 0x63aee6a6:
            at_bl.extend(vm.reg_read(reg) for reg in saved)
        if pc == 0x63af0208:
            assert vm.reg_read(a.UC_ARM_REG_R0) == tail["average"]
        if pc == 0x63af01ee:
            assert unpack_from("<I", vm.mem_read(vm.reg_read(a.UC_ARM_REG_SP)+0x1c, 4))[0] == tail["mismatch"]
        if pc in (0x63aefe74, 0x63af023c):
            ramp = residual if pc == 0x63aefe74 else tail
            query = residual["magnitude"] if pc == 0x63aefe74 else tail["mismatch"]
            actual = tuple(vm.reg_read(register) for register in (
                a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3))
            assert actual == (query, *ramp["knots"], 0)
            assert unpack_from("<I", vm.mem_read(vm.reg_read(a.UC_ARM_REG_SP), 4)) == (256,)
        if pc == 0x63af024a:
            assert vm.reg_read(a.UC_ARM_REG_R0) == tail["q8"]
        if pc == 0x63aefd12:
            assert (vm.reg_read(a.UC_ARM_REG_R1), vm.reg_read(a.UC_ARM_REG_R2)) == thresholds
        if pc == 0x63aefe28:
            assert vm.reg_read(a.UC_ARM_REG_R7) == residual["count"]
        if pc == 0x63aefe82:
            assert vm.reg_read(a.UC_ARM_REG_R0) == residual["q8"]
    def memory(_vm, kind, address, width, value, _):
        pc = vm.reg_read(a.UC_ARM_REG_PC)
        spans = [(SP-512,SP), (OUT,OUT+0x78c), (HIST,HIST+0xe2),
                 (CTX+0x19d,CTX+0x1ad), (STATE+0x28,STATE+0x58),
                 (AUX+0x1d2,AUX+0x1d9), (CONTROL,CONTROL+2)]
        if kind == u.UC_MEM_READ:
            spans += [(0x63aef6a8,0x63aef6b0),(0x63f6c024,0x63f6c045),(0x63ad6980,0x63ad6984),(CONTROL+4,CONTROL+8),(DATA,DATA+12),(OBJ,OBJ+0x30),(CTX,CTX+0x2a4),
                      (BANK+0xeb*8,BANK+(0xeb+99)*8),(FRAME+0x11c,FRAME+0x13a),
                      (FRAME+0x2a2,FRAME+0x2a4),(FRAME+0x2e3,FRAME+0x2e4),(CAL,CAL+0x3bc),
                      (SLOT,SLOT+4),(0x63af040c,0x63af0414),(0x63aee720,0x63aee724),
                      (0x63ad6a14,0x63ad6a18),(0x63f6c06a,0x63f6c06e)]
        assert any(lo<=address and address+width<=hi for lo,hi in spans), (hex(pc),hex(address),width)
        if kind == u.UC_MEM_WRITE and not (SP-512<=address<SP):
            stores.append((pc,address,width,value))
    if observe:
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    def unexpected_memory(_vm, kind, address, width, _value, _):
        print("unexpected access", hex(vm.reg_read(a.UC_ARM_REG_PC)), kind, hex(address),
              width, file=sys.stderr)
        return False

    if observe:
        vm.hook_add(u.UC_HOOK_MEM_INVALID, unexpected_memory)
    vm.emu_start(START|1, stop, count=65000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==stop, (hex(vm.reg_read(a.UC_ARM_REG_PC)), len(trace))
    for name in ("data", "bank", "obj"):
        assert vm.mem_read(pages[name], 4096) == before[name]
    if observe:
        assert trace.count(RESET) == trace.count(RESET_CALL) == int(previous != 0)
        assert trace.count(AFTER_RESET) == trace.count(0x63aefacc) == 1
        assert trace.count(0x63af0434) == int(override)
        assert trace.count(0x63af023c) == int(tail["knots"] is not None)
        assert trace.count(0x63aefe74) == int(residual["knots"] is not None)
        assert trace.count(CHILD) == 1 and trace[-1] == 0x63af0598
        assert [vm.reg_read(reg) for reg in saved] == at_bl
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP-16
    assert vm.mem_read(OUT,4096)==expected_out, [(hex(i),v,expected_out[i]) for i,v in enumerate(vm.mem_read(OUT,4096)) if v!=expected_out[i]][:10]
    for page, expected in ((HIST, expected_hist), (CTX, expected_ctx), (STATE, expected_state),
                           (AUX, expected_aux), (CONTROL, expected_control), (FRAME, expected_frame)):
        actual = vm.mem_read(page, 4096)
        assert actual == expected, (hex(page), [(hex(i),old,new) for i,(old,new) in
                                                 enumerate(zip(actual, expected)) if old != new][:10])
    return dict(bank=0, previous=previous, first=first, checkpoint_timer=checkpoint["control"][1],
                first_page_sha256={k: sha256(v).hexdigest() for k,v in first_pages.items()},
                checkpoint_sha256={k: sha256(v).hexdigest() for k,v in checkpoint.items()},
                enabled=enabled, mode=mode, configured=configured, invalid=invalid_count,
                weights=weights, slope=slope, span=span, pc=hex(stop), instructions=len(trace), stores=len(stores),
                result=unpack_from('<H',expected_out,0xa4)[0],
                score=score if stop==STOP else None, lower=lower if stop==STOP else None,
                labels=list(labels) if stop==STOP else None,
                occupied=occupied if stop==STOP else None,
                boundary_samples=grid[-12:] if configured else None,
                flags=list(expected_out[0xa0:0xa3]),
                outside=outside if stop==STOP else None,
                statistic=statistic, count_cutoff=count_cutoff, residual_slope=residual_slope,
                residual_span=residual_span, result_cutoff=result_cutoff, suppress_prior=suppress_prior,
                thresholds=thresholds, residual=residual, tail=tail,
                variant=variant, tail_settings=tail_settings,
                page_sha256={name: sha256(vm.mem_read(page, 4096)).hexdigest()
                             for name, page in pages.items()},
                weighted_snapshot=hex(unpack_from("<I",expected_state,0x54)[0]),
                trace_sha256=sha256(repr((trace,stores)).encode()).hexdigest())




def settings():
    base = dict(statistic=0x4000, count_cutoff=5, residual_slope=40, residual_span=30,
                result_cutoff=50, suppress_prior=True)
    tail_base = dict(bounds=(100, 169), delta=6, minimum=60, slope=100, span=40,
                     previous_average=134, score_cutoff=100, difference_cutoff=5,
                     valid_cutoff=99, previous_count=98, countdown=3, frame_indicator=0)
    return base, tail_base


def main(image_path, index):
    image = Path(image_path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert verify_index(index)
    assert unpack_from("<I", image, SLOT-BASE) == (CAL,)
    assert image[CAL-BASE:CAL-BASE+0x3bc] == bytes(0x3bc)
    owner_offset = 0x63aef860 - BASE
    assert sha256(image[owner_offset:owner_offset+3436]).hexdigest() == (
        "14dd7758ef0abc7ff2933cf5c4b0c2597b220ef8d80f6c0196d544425cd52502")
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size,region from function where va=?',(0x63aef860,)).fetchall()==[(0x63aef860,3436,'code')]
        assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(0x63aee6a6,)).fetchall()==[(0x63aee5fa,CHILD,'bl')]
    base = dict(statistic=0x4000, count_cutoff=5, residual_slope=40, residual_span=30,
                result_cutoff=50, suppress_prior=True)
    tail_base = dict(bounds=(100, 169), delta=6, minimum=60, slope=100, span=40,
                     previous_average=134, score_cutoff=100, difference_cutoff=5,
                     valid_cutoff=99, previous_count=98, countdown=3, frame_indicator=0)
    def replay(variant="mixed", weights=(1,3,0,0), result_cutoff=50, **overrides):
        args = base | {"result_cutoff": result_cutoff, "variant": variant,
                       "tail_settings": tail_base | overrides}
        observed = run(image, True, 0, True, 0, weights, **args)
        control = run(image, True, 0, True, 0, weights, **args, observe=False)
        assert observed["page_sha256"] == control["page_sha256"]
        return observed
    results = [replay(), replay("close"), replay("same"), replay("missing"), replay(minimum=99),
               replay("same", score_cutoff=80, countdown=0),
               replay("same", score_cutoff=80, countdown=0, frame_indicator=1),
               replay("same", valid_cutoff=30), replay("same", weights=(0,0,0,0))]
    results += [replay("same", weights=(0,0,0,0), valid_cutoff=30),
                replay("same", result_cutoff=255, score_cutoff=80, valid_cutoff=30),
                replay(valid_cutoff=95, previous_count=94),
                replay(span=19), replay(slope=80, span=22)]
    assert {case["tail"]["kind"] for case in results} == {0, 1, 2, 3, 4}
    assert [case["tail"]["snapshot"] for case in results[5:7]] == [False, True]
    assert results[-1]["tail"]["q8"] == 0 and results[-1]["tail"]["knots"] == (51, 73)
    assert results[-2]["tail"]["q8"] == 256 and results[-2]["tail"]["knots"] == (73, 92)
    reference = results[0]["tail"]
    results.extend(replay(minimum=n) for n in (reference["in_range"], reference["in_range"]+1))
    results.extend(replay(score_cutoff=n) for n in (reference["score"]-1, reference["score"]))
    results.extend(replay(difference_cutoff=n + 2, previous_average=reference["average"]+2)
                   for n in (0, 1))
    print(json.dumps({"hook_free_controls": len(results), "image_sha256": IMAGE_SHA256, "index_logical_sha256": INDEX_SHA256,
                      "cases": results}, indent=2))


if __name__=='__main__':
    if not __debug__ or u.__version__ != "2.1.4":
        raise RuntimeError("Run with Python assertions enabled and Unicorn 2.1.4")
    main(*sys.argv[1:])
```

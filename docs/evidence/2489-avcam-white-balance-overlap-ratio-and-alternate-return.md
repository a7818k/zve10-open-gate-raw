# E2489 — Alternate white-balance bank overlap, ratio and return

With context selector 1 and matching saved history mode, the stock white-balance child takes the alternate numerical branch after its second score. It compares four current frame weights with four prior weights, updates two separate histories and returns to `0x63aee6aa`. Seventeen observed and 17 hook-free cases per stock extract verify the return and the byte contents of seven records. This follows the earlier [residual](2487-avcam-white-balance-residual-votes-and-second-history.md) and [ordinary-bank](2488-avcam-white-balance-neighborhood-score-and-ordinary-return.md) measurements.

## Two histories

The original order table selects current frame halfwords at `+0x120+8*i` in order 0, 1, 2, 3. The four saved weights occupy state offsets `+0x36..+0x3c` and their independently stored total is at `+0x40`. When both totals are positive, the stock code scales each vector to rounded Q8 shares, with halfway ties upward. The overlap is the sum of the four pairwise minima capped at 255. If either total is zero, both share vectors are zero for this calculation. The overlap updates its own Q16 history at `+0xc0` and the rounded byte goes to context `+0x1a3`. Its flag is set if either total is below the calibrated minimum times sixteen, or if the rounded byte strictly exceeds its cutoff.

The second history measures the ratio of totals. The stock code rounds 256 times the current total divided by the saved total, saturates to 65,535 and inserts the result at history `+0xd0`. It inserts zero for a zero prior total. Context `+0x1a6` receives the rounded smoothed halfword. This flag admits equality with its cutoff. The four current weights and their sum are saved separately.

With current weights (3, 14, 11, 5) and prior weights (14, 3, 13, 6), the raw overlap and ratio are 168 and 235. Their smoothed outputs are 68 and 114. Replacing only the prior weights and their total with the current values gives raw outputs 255 and 256 and smoothed outputs 89 and 120. The earlier smoothed scores remain 16 and 68. The fixtures separately exercise a zero total on either side, ratio saturation, cutoff equality and both snapshot outcomes.

## History latch

The two original getter calls read one byte each from `0x6448f9a8` and `0x6448f9a6`. Both values are zero in the package. With the history latch at `+0xe0` set to one and both getters returning zero, the measured branch consumes the latch, sets the output flag to 4 and publishes result kind 0. With either guard byte prepared as one, or both prepared as one, it preserves the latch and publishes kind 5 for exactly the same weights and earlier scores. The four combinations were checked at native return with independent whole-page comparisons. Other cases exercise result kind 1 and retention of a prior kind when the ratio flag is clear.

The active calibration, prior mode, frame data and guard-byte overlays are explicit inputs. Runtime conditions that produce their values and the later dispatcher continuation remain open. The function retains its E6012 DECOMPILED grade.

## Reproduction

Use Python with assertions enabled and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separate stock ILCE-6400 v2.00 extractions. Each image contains 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The image base is `0x635c6000`. Set `PACKET` to a temporary directory. Save the Python fence as `awb_alternate.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Place `awb_regions.py` from [E2486](2486-avcam-white-balance-region-labels-and-first-cutoff.md), `awb_residual.py` from [E2487](2487-avcam-white-balance-residual-votes-and-second-history.md), and `awb_history_reset.py` from [E2491](2491-avcam-bank-change-history-reset.md) beside the verifier.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/awb_alternate.py" "$IMAGE_A" "$INDEX" > "$PACKET/alternate-a.json"
python -B "$PACKET/awb_alternate.py" "$IMAGE_B" "$INDEX" > "$PACKET/alternate-b.json"
cmp "$PACKET/alternate-a.json" "$PACKET/alternate-b.json"
```

Both receipts have SHA-256 `56526737c64f158bd81d08888ee169fac1f8f2770958eb85ceb07af64a1434d1`.

## awb_alternate.py

```python
"""Replay alternate mode-class-one AWB through its child return."""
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
from awb_residual import residual_model, threshold_pair, round_nonnegative
from awb_history_reset import predict

BASE, CAL, SLOT = 0x635c6000, 0x643349b8, 0x645a3cb4
START, CHILD, STOP = 0x63aee64e, 0x63aef858, 0x63aee6aa
DATA, CTX, BANK, OBJ, OUT, HIST, STACK = range(0x25100000, 0x25107000, 0x1000)
SP = STACK + 0x800
STATE, AUX, CONTROL, FRAME = range(STACK+0x1000, STACK+0x5000, 0x1000)
SELECTOR_TABLE = 0x63f6c024
ORDER = 0x63f6c072
GLOBAL_FLAGS = (0x6448f9a8, 0x6448f9a6)
RESET, RESET_CALL, AFTER_RESET = 0x63aef5a4, 0x63aef8a0, 0x63aef8a4
CODE = ((RESET, 0x63aef6a8), (START, STOP), (CHILD, 0x63af0098), (0x63af02b6, 0x63af0374),
        (0x63af0458, 0x63af05ac), (0x638a5afc, 0x638a5b04), (0x638a5b70, 0x638a5b78),
        (0x63ab877c, 0x63ab888c), (0x63d94eba, 0x63d94ed6), (0x63d8e614, 0x63d8e61c),
        (0x63ad699c, 0x63ad6a14), (0x63d906c4, 0x63d906d4), (0x63ad696c, 0x63ad6980),
        (0x63d8dcce, 0x63d8dcd6), (0x63d9084a, 0x63d908f0),
        (0x63d909c6, 0x63d90a02), (0x63d90a3e, 0x63d90a64), (0x635d9b28, 0x635da034),
        (0x63ac4100, 0x63ac412c), (0x63ac4160, 0x63ac4194),
        (0x63ac4510, 0x63ac45cc), (0x63ac45f6, 0x63ac4686),
        (0x63ac478e, 0x63ac4816), (0x63ac4822, 0x63ac4834))
TAIL = 0x63aee26c


def run(image, enabled, mode, configured, invalid_count, weights, slope=80, span=40, *, statistic, count_cutoff, residual_slope,
        residual_span, result_cutoff, suppress_prior, variant, tail_settings, previous=1, observe=True):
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
    write(CTX+0x2a2, 'H', statistic ^ 0x8000)
    write(CTX+0x59, 'B', 1)
    write(OBJ+0x10, 'I', OUT)
    write(OBJ+0x20, 'I', HIST)
    if enabled:
        write(CAL+8, 'B', 16)
    rows, cols = (3, 4) if configured else (0, 0)
    if configured:
        write(CAL+0x344, '4H3B', 300, 100, 20, 15, 0, rows, cols)
        write(CAL+0x26b, 'B', slope)
        write(CAL+0x26e, 'B', span)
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
                      (301, 159), (400, 160), (450, 199), (300, 156)]
        write(CAL+0x26c, 'B', mode >> 8)
        write(CAL+0x26d, 'B', mode & 255)
        for i, (xmin, xmax, ymin, ymax, low, high) in enumerate(regions):
            write(OUT+0xa8+i*32, '4H', ymin, ymax, xmax, xmin)
            write(OUT+0xc0+i*32, '4h', *high, *low)
    for i, sample in enumerate(grid):
        write(BANK+(0xeb+i)*8, '2H', *sample)
    caps = [1+i%3 for i in range(99)]
    vm.mem_write(OUT+0x400, bytes(caps))
    history = [21<<16, 110<<16, 230<<16, 251<<16]
    write(HIST+0xa0, '4I', *history)
    pairs = ((4, 3), (6, 5), (8, 7), (10, 9), (12, 11))
    write(CAL+0x250, '2B10H', count_cutoff, residual_slope,
          *(value for pair in pairs for value in pair))
    write(CAL+0x266, 'B', result_cutoff)
    write(CAL+0x267, 'B', residual_span)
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
    write(CONTROL, '2B', tail_settings["prior_kind"], tail_settings["countdown"])
    write(CTX+0x12b, 'B', tail_settings["frame_indicator"])
    write(FRAME+0x2e3, 'B', 1)
    write(STATE+0x28, 'B', 2)
    old_weights = tail_settings["old_weights"]
    old_total = tail_settings["old_total"]
    write(STATE+0x36, '5H', *old_weights, 0x5aa5)
    write(STATE+0x40, 'I', old_total)
    write(STATE+0x44, '4HIBB', 111, 222, 333, 444, 4321, 0x51, 0x52)
    write(HIST+0x44, 'H', 0x321)
    write(HIST+0xe0, 'B', tail_settings["history_flag"])
    latch_inputs = tail_settings["guard_inputs"]
    for address, value in zip(GLOBAL_FLAGS, latch_inputs):
        if value:
            write(address, 'B', value)
    weighted_records = tuple(zip((130, 150, 125, 174), (195, 210, 245, 193),
                                 tail_settings["new_weights"]))
    for i, record in enumerate(weighted_records):
        write(FRAME+0x11c+8*i, '3H', *record)
    current = [100 + (7*i + i//9) % 70 for i in range(99)]
    for i, sample in enumerate(current):
        write(BANK+(0xeb+i)*8+6, 'H', sample)
        write(OUT+0x474+i*8+6, 'H', sample+12)
    similarity_history = (34<<16, 110<<16, 240<<16, 55<<16)
    ratio_history = (74<<16, 71<<16, 72<<16, 73<<16)
    write(HIST+0xc0, '4I', *similarity_history)
    write(HIST+0xd0, '4I', *ratio_history)
    write(HIST+0x3b, 'B', 98)
    write(HIST+0x3e, 'H', 123)
    write(HIST+0x40, 'H', 456)
    write(CAL+0x34f, 'B', 8)
    write(CAL+0x268, '2B', tail_settings["similarity_cutoff"], tail_settings["ratio_cutoff"])
    write(CAL+0x6a2, 'B', tail_settings["minimum"])
    write(CAL+0x11, 'B', tail_settings["policy"])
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
        before, 1, previous, True, 8, weighted_records, grid, caps,
        { 1: (0, slope, span) }, weights)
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
        expected_hist[0x46] = expected_ctx[0x19d] = residual["count"]
        similarity_history = unpack_from("<4I", checkpoint["hist"], 0xc0)
        ratio_history = unpack_from("<4I", checkpoint["hist"], 0xd0)
        new_weights = tail_settings["new_weights"]
        new_total = sum(new_weights)
        if new_total and old_total:
            new_q8 = tuple(round_nonnegative(w*256, new_total) for w in new_weights)
            old_q8 = tuple(round_nonnegative(w*256, old_total) for w in old_weights)
        else:
            new_q8 = old_q8 = (0, 0, 0, 0)

        def smooth(offset, source, value):
            shifted = (value << 16, *source[:3])
            if sum(weights):
                shifted = (round_nonnegative(sum(w*v for w,v in zip(weights, shifted)),
                                             sum(weights)), *shifted[1:])
            pack_into('<4I', expected_hist, offset, *shifted)
            return round_nonnegative(shifted[0], 65536)

        similarity = min(255, sum(min(x, y) for x, y in zip(new_q8, old_q8)))
        smoothed_similarity = smooth(0xc0, similarity_history, similarity) & 255
        min_weight = tail_settings["minimum"] * 16
        similarity_flag = int(min(new_total, old_total) < min_weight or
                              smoothed_similarity > tail_settings["similarity_cutoff"])
        ratio = min(65535, round_nonnegative(new_total*256, old_total)) if old_total else 0
        smoothed_ratio = smooth(0xd0, ratio_history, ratio)
        ratio_flag = int(smoothed_ratio >= tail_settings["ratio_cutoff"])

        pack_into('<4HI2B', expected_state, 0x44, *new_weights, new_total,
                  similarity_flag, ratio_flag)
        expected_ctx[0x1a3] = smoothed_similarity
        pack_into('<H', expected_ctx, 0x1a6, smoothed_ratio)
        countdown = checkpoint["control"][1]
        expired = False
        kind = 0
        if not expected_out[0xa2]:
            if expected_out[0xa0] and similarity_flag:
                kind = 5
            elif tail_settings["policy"] & 16 and expected_out[0xa0] and expected_out[0xa1]:
                kind = 1
            elif not ratio_flag:
                kind = checkpoint["control"][0]
            if checkpoint["hist"][0xe0] == 1 and not any(latch_inputs):
                expected_hist[0xe0] = 0
                expected_out[0xa2] = 4
                kind = 0
        if kind:
            expired = countdown == 0
            countdown = max(0, countdown-1)
        else:
            countdown = 8
        expected_control[:2] = bytes((kind, countdown))
        expected_ctx[0x1a8:0x1aa] = bytes((countdown, kind))
        pack_into('<H', expected_ctx, 0x1a0, unpack_from("<H", checkpoint["hist"], 0x44)[0])
        expected_out[0x471] = tail_settings["frame_indicator"]
        if expired and expected_out[0x471]:
            expected_out[0xa2] = 2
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
            pack_into('<H', expected_hist, 0x3e, unpack_from("<H", checkpoint["hist"], 0x40)[0])
            pack_into('<4H', expected_state, 0x36, *new_weights)
            pack_into('<I', expected_state, 0x40, new_total)
            x, y = (round_nonnegative(sum(record[k] * record[2] for record in weighted_records),
                                      new_total) if new_total else 0 for k in (0, 1))
            pack_into('<I', expected_state, 0x54, x | (y << 16))
        expected_ctx[0x1a4:0x1a6] = expected_state[0x50:0x52]
        expected_ctx[0x1aa:0x1ad] = bytes((expected_out[0x471], expected_out[0xa3], expected_out[0xa2]))
        tail = dict(old_q8=old_q8, new_q8=new_q8, similarity=similarity,
                    smoothed_similarity=smoothed_similarity, similarity_flag=similarity_flag,
                    ratio=ratio, smoothed_ratio=smoothed_ratio, ratio_flag=ratio_flag,
                    kind=kind, countdown=countdown, expired=expired,
                    snapshot=bool(expected_out[0x470]))
    vm.reg_write(a.UC_ARM_REG_SP, SP-16)
    vm.reg_write(a.UC_ARM_REG_R4, DATA)
    vm.reg_write(a.UC_ARM_REG_R5, OBJ)
    vm.reg_write(a.UC_ARM_REG_R6, 0x645a21e4)
    write(SP-16, '4I', 4, 5, 6, 0x63aced4d)
    saved = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(4, 12)]
    for i, reg in enumerate(saved[3:], 7):
        vm.reg_write(reg, 0x41000000 + i)
    trace, stores, flag_reads, at_bl = [], [], [], []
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
        if pc == 0x63aeff9e:
            sp = vm.reg_read(a.UC_ARM_REG_SP)
            assert unpack_from("<4I", vm.mem_read(sp + 0x70, 16)) == new_q8
            assert unpack_from("<4I", vm.mem_read(sp + 0x60, 16)) == old_q8
        if pc == 0x63aeffd6:
            assert vm.reg_read(a.UC_ARM_REG_R0) == similarity
        if pc == 0x63af006e:
            assert vm.reg_read(a.UC_ARM_REG_R0) == ratio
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
            if address in GLOBAL_FLAGS:
                flag_reads.append((pc, address, width))
            spans += [(0x63aef6a8,0x63aef6b0),(0x63f6c024,0x63f6c045),(0x63ad6980,0x63ad6984),(CONTROL+4,CONTROL+8),(DATA,DATA+12),(OBJ,OBJ+0x30),(CTX,CTX+0x2a4),
                      (BANK+0xeb*8,BANK+(0xeb+99)*8),(FRAME+0x11c,FRAME+0x13a),
                      (FRAME+0x2a2,FRAME+0x2a4),(FRAME+0x2e3,FRAME+0x2e4),(CAL,CAL+0x6a3),
                      (0x63ad6980,0x63ad6984),(SELECTOR_TABLE,SELECTOR_TABLE+33),
                      (0x63af0414,0x63af0418),(ORDER,ORDER+4),
                      (0x638a5b04,0x638a5b08),(0x638a5b78,0x638a5b7c),
                      *((flag,flag+1) for flag in GLOBAL_FLAGS),(SLOT,SLOT+4),(0x63af040c,0x63af0414),(0x63aee720,0x63aee724),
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
        assert trace.count(RESET) == trace.count(RESET_CALL) == int(previous != 1)
        assert trace.count(AFTER_RESET) == trace.count(0x63aefacc) == 1
        assert CHILD in trace and 0x63aefede in trace
        assert 0x63af0098 not in trace and trace[-1] == 0x63af0598
        assert [vm.reg_read(reg) for reg in saved] == at_bl
        assert flag_reads == [(0x638a5b00, GLOBAL_FLAGS[0], 1),
                              (0x638a5b74, GLOBAL_FLAGS[1], 1)]
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP-16
    assert vm.mem_read(OUT,4096)==expected_out, [(hex(i),v,expected_out[i]) for i,v in enumerate(vm.mem_read(OUT,4096)) if v!=expected_out[i]][:10]
    for page, expected in ((HIST, expected_hist), (CTX, expected_ctx), (STATE, expected_state),
                           (AUX, expected_aux), (CONTROL, expected_control), (FRAME, expected_frame)):
        actual = vm.mem_read(page, 4096)
        assert actual == expected, (hex(page), [(hex(i),old,new) for i,(old,new) in
                                                 enumerate(zip(actual, expected)) if old != new][:10])
    return dict(bank=1, previous=previous, first=first, checkpoint_timer=checkpoint["control"][1],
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
    tail_base = dict(old_weights=(14, 3, 13, 6), old_total=36, new_weights=(3,14,11,5),
                     similarity_cutoff=55, ratio_cutoff=113, minimum=1, policy=0,
                     prior_kind=6, countdown=3, frame_indicator=0, history_flag=0, guard_inputs=(0, 0))
    return base, tail_base


def main(image_path, index):
    image = Path(image_path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert verify_index(index)
    assert unpack_from("<I", image, SLOT-BASE) == (CAL,)
    assert image[CAL-BASE:CAL-BASE+0x6a3] == bytes(0x6a3)
    assert image[ORDER-BASE:ORDER-BASE+4] == bytes(range(4))
    assert all(image[f-BASE] == 0 for f in GLOBAL_FLAGS)
    owner_offset = 0x63aef860 - BASE
    assert sha256(image[owner_offset:owner_offset+3436]).hexdigest() == (
        "14dd7758ef0abc7ff2933cf5c4b0c2597b220ef8d80f6c0196d544425cd52502")
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size,region from function where va=?',(0x63aef860,)).fetchall()==[(0x63aef860,3436,'code')]
        assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(0x63aee6a6,)).fetchall()==[(0x63aee5fa,CHILD,'bl')]
    base = dict(statistic=0x4000, count_cutoff=5, residual_slope=40, residual_span=30,
                result_cutoff=50, suppress_prior=True)
    tail_base = dict(old_weights=(14, 3, 13, 6), old_total=36, new_weights=(3,14,11,5),
                     similarity_cutoff=55, ratio_cutoff=113, minimum=1, policy=0,
                     prior_kind=6, countdown=3, frame_indicator=0, history_flag=0, guard_inputs=(0, 0))
    cases = (
        ("mixed", {}),
        ("matched", dict(old_weights=(3,14,11,5), old_total=33)),
        ("expiry_hold", dict(countdown=0)),
        ("expiry_capture", dict(countdown=0, frame_indicator=1)),
        ("policy", dict(similarity_cutoff=255, policy=16)),
        ("ratio_hold", dict(similarity_cutoff=255, ratio_cutoff=255)),
        ("ratio_reset", dict(similarity_cutoff=255)),
        ("history_latch", dict(history_flag=1)),
        ("first_guard", dict(history_flag=1, guard_inputs=(1, 0))),
        ("second_guard", dict(history_flag=1, guard_inputs=(0, 1))),
        ("both_guards", dict(history_flag=1, guard_inputs=(1, 1))),
        ("cutoff_equality", dict(similarity_cutoff=68, ratio_cutoff=114)),
        ("ratio_one_above", dict(similarity_cutoff=68, ratio_cutoff=115)),
        ("low_total", dict(minimum=3, similarity_cutoff=255)),
        ("zero_prior", dict(old_weights=(0,0,0,0), old_total=0)),
        ("zero_current", dict(new_weights=(0,0,0,0))),
        ("saturated_ratio", dict(old_weights=(1,0,0,0), old_total=1,
                                 new_weights=(111,222,333,444))),
    )
    results = []
    for name, changes in cases:
        settings = tail_base | changes
        observed, control = (
            run(image, True, 0, True, 0, (1,3,0,0), **base, variant=name,
                tail_settings=settings, observe=observe) for observe in (True, False))
        assert observed["page_sha256"] == control["page_sha256"]
        assert observed["pc"] == control["pc"] == hex(STOP)
        observed["hook_free"] = True
        results.append(observed)
    tails = {case["variant"]: case["tail"] for case in results}
    assert tails["mixed"]["similarity"] != tails["matched"]["similarity"] == 255
    assert tails["mixed"]["smoothed_ratio"] != tails["matched"]["smoothed_ratio"]
    assert tails["expiry_hold"]["snapshot"] is False
    assert tails["expiry_capture"]["snapshot"] is True
    assert (tails["cutoff_equality"]["similarity_flag"],
            tails["cutoff_equality"]["ratio_flag"]) == (0, 1)
    assert tails["ratio_one_above"]["ratio_flag"] == 0
    assert tails["history_latch"]["kind"] == 0
    assert all(tails[key]["kind"] == 5 for key in ("first_guard", "second_guard", "both_guards"))
    assert tails["saturated_ratio"]["ratio"] == 65535
    print(json.dumps({"hook_free_controls": len(results), "image_sha256": IMAGE_SHA256, "index_logical_sha256": INDEX_SHA256,
                      "cases": results}, indent=2))


if __name__=='__main__':
    if not __debug__ or u.__version__ != "2.1.4":
        raise RuntimeError("Run with Python assertions enabled and Unicorn 2.1.4")
    main(*sys.argv[1:])
```

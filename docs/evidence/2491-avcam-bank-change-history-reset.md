# E2491 — White-balance bank changes clear five histories before the next grid

When the context's calibration bank differs from the saved history bank, the stock child takes the BL at `0x63aef8a0` to `0x63aef5a4`. In 18 cases per stock extract, eight bank changes called the reset once, eight matched-bank controls skipped it, and two gate-clear controls bypassed the grid and preserved the previous mode. The test compares ten complete fixture pages immediately after the reset or its bypass and after the first smoothed result. Hook-free runs reproduce the state at each applicable checkpoint.

## Reset stores

At the call continuation the saved selector at history `+0xe1` still holds the old value. The grid later replaces it with the selected bank. Both matched and switched paths have already cleared output `+0xa2`. A switch adds the following writes.

| Record | Observed result |
| --- | --- |
| Output | Clears the four bytes starting at +0xa0, halfwords +0xa4, +0xa6 and +0x272, the four directional counts and the occupied-bin and frame-indicator bytes. |
| History | Clears four Q16 words at each of +0x00, +0xa0, +0xb0, +0xc0 and +0xd0. Clears halfwords +0x38, +0x40 and +0x44 and bytes +0x3a, +0x3c, +0x42, +0x46 and +0xe0. The prior sample count and mean at +0x3b and +0x3e survive. |
| Auxiliary result | Clears the word at +0x1d4 and the byte at +0x1d8. |
| Object controls | Clears the pointed-to result kind and copies the calibration countdown byte at +0x34f to the pointed-to timer. |
| State | Four populated frame records supply two rounded weighted means at +0x54 and +0x56. The two profiles produce (143, 218) and (144, 204). |

The reset preserves the per-bin caps, prior labels and prior grid. Two countdown values, 8 and 9, distinguish the calibration source from a constant initializer.

## Effect on the first score

The original history updater reads the newly cleared words while shifting the Q16 history and mixing the current sample. With weights (1, 3, 0, 0), switching from bank 1 to 0 gives 24, compared with same-bank values of 46 and 68 for the two initial histories. Switching from bank 0 to 1 gives 20, compared with 41 and 64. With zero weights the first result is the inserted Q8 value on either path, 96 in bank 0 and 78 in bank 1. The shifted history words still distinguish the paths. The test also checks that the separately seeded control, auxiliary and state fields are not read between the reset continuation and this first result.

Execution stops at `0x63aefacc` immediately after the first halfword store. Calibration, input samples, frame weights and previous histories are staged. The reset already carries E7020 SPEC_READY credit at key `0x63aef5a6` and receives no separate upgrade here.

## Reproduction

Use Python with assertions enabled and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separate stock ILCE-6400 v2.00 extractions. Each image contains 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The image base is `0x635c6000`. Set `PACKET` to a temporary directory. Save the Python fence as `awb_history_reset.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/awb_history_reset.py" "$IMAGE_A" "$INDEX" > "$PACKET/reset-a.json"
python -B "$PACKET/awb_history_reset.py" "$IMAGE_B" "$INDEX" > "$PACKET/reset-b.json"
cmp "$PACKET/reset-a.json" "$PACKET/reset-b.json"
```

Both receipts have SHA-256 `20de8194d0e90e9817ed49a8280b6f19eadb985c6ca0e51367e9b978245ba73c`.

## awb_history_reset.py

```python
"""Run stock AWB from dispatcher suffix to reset return and first smoothed grid store."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, INDEX_SHA256, verify_index
from struct import pack_into, unpack_from


def round_half_up(numerator, denominator):
    return (numerator + denominator // 2) // denominator


def predict(before, current, previous, enabled, countdown, records, samples, caps,
            gates, weights):
    pages = {name: bytearray(page) for name, page in before.items()}
    if not enabled:
        return None, pages, None
    out, hist = pages["out"], pages["hist"]
    out[0xa2] = 0
    if current != previous:
        for offset, size in ((0xa0, 2), (0xa3, 5), (0x26e, 6), (0x46f, 1), (0x471, 1)):
            out[offset:offset + size] = bytes(size)
        for offset, size in ((0x38, 3), (0x3c, 1), (0x40, 3), (0x44, 2), (0x46, 1), (0xe0, 1)):
            hist[offset:offset + size] = bytes(size)
        for offset in (0x00, 0xa0, 0xb0, 0xc0, 0xd0):
            hist[offset:offset + 16] = bytes(16)
        pages["aux"][0x1d4:0x1d9] = bytes(5)
        pages["control"][:2] = bytes((0, countdown))
        total = sum(weight for _, _, weight in records)
        centroids = [round_half_up(sum(row[axis] * row[2] for row in records), total)
                     if total else 0 for axis in (0, 1)]
        pack_into("<2H", pages["state"], 0x54, *centroids)
    checkpoint = {name: bytes(page) for name, page in pages.items()}
    hist[0xe1] = current
    hist[0x3c] = sum(x != 65535 and y != 65535 for x, y in samples)
    bins = [0] * 33
    outside = 0
    for i, (x, y) in enumerate(samples):
        row = (300 - x) // 20 if 240 < x <= 300 else 255
        col = (y - 100) // 15 if 100 <= y < 160 else 255
        pack_into("<2H", out, 0x274 + 4*i, row, col)
        if 255 in (row, col):
            outside += 1
        else:
            bins[row*11+col] += 1
    active_bins = [r*11+c for r in range(3) for c in range(4)]
    for i in active_bins:
        out[0x437 + i] = bins[i]
    out[0x46e] = outside
    score = sum(min(bins[i], caps[i]) for i in active_bins)
    cutoff, slope, span = gates[current]
    lower = slope * (99 - outside) // 100
    upper = lower + span
    if score < cutoff or score < lower:
        raw = 0
    elif score >= upper:
        raw = 256
    else:
        raw = round_half_up(256 * (score - lower), span)
    shifted = [raw << 16, *unpack_from("<3I", hist, 0xa0)]
    if sum(weights):
        shifted[0] = round_half_up(sum(w * x for w, x in zip(weights, shifted)), sum(weights))
    pack_into("<4I", hist, 0xa0, *shifted)
    result = round_half_up(shifted[0], 65536)
    pack_into("<H", out, 0xa4, result)
    return checkpoint, pages, dict(score=score, knots=[lower, upper], raw_q8=raw,
                                   q16=shifted, result=result, outside=outside)

BASE, CAL, SLOT = 0x635c6000, 0x643349b8, 0x645a3cb4
START, CHILD, STOP, BYPASS = 0x63aee64e, 0x63aef858, 0x63aefacc, 0x63aee26c
RESET, RESET_CALL, AFTER_RESET = 0x63aef5a4, 0x63aef8a0, 0x63aef8a4
DATA, CTX, BANK, OBJ, OUT, HIST, STACK, FRAME, AUX, STATE, CONTROL = range(
    0x25100000, 0x2510b000, 0x1000)
SP = STACK + 0x800
PAGES = dict(out=OUT, hist=HIST, aux=AUX, state=STATE, control=CONTROL,
             ctx=CTX, frame=FRAME, bank=BANK, data=DATA, obj=OBJ)
CODE = ((START, 0x63aee6f0), (CHILD, STOP), (RESET, 0x63aef6a8),
        (0x63ad696c, 0x63ad6980), (0x63ad699c, 0x63ad6a14),
        (0x63d8dcce, 0x63d8dcd6), (0x63d9084a, 0x63d908f0),
        (0x63d909c6, 0x63d90a02), (0x635d9b28, 0x635da034),
        (0x63ac4100, 0x63ac412c), (0x63ac4160, 0x63ac4194),
        (0x63ac4510, 0x63ac45cc), (0x63ac45f6, 0x63ac4686),
        (0x63ac478e, 0x63ac4816), (0x63ac4822, 0x63ac4834))
RW = [(SP-512, SP), (OUT, OUT+0x500), (HIST, HIST+0xe2),
      (AUX+0x1d4, AUX+0x1d9), (STATE+0x54, STATE+0x58), (CONTROL, CONTROL+2)]
RO = [(DATA, DATA+12), (OBJ, OBJ+0x30), (CTX, CTX+0x80),
      (BANK+0xeb*8, BANK+(0xeb+99)*8), (FRAME+0x11c, FRAME+0x13a),
      (CAL, CAL+0x3ad), (SLOT, SLOT+4), (0x63af040c, 0x63af0414),
      (0x63aee720, 0x63aee724), (0x63ad6980, 0x63ad6984),
      (0x63f6c024, 0x63f6c045), (0x63ad6a14, 0x63ad6a18),
      (0x63f6c06a, 0x63f6c06e), (0x63aef6a8, 0x63aef6b0)]


def fixture(image, current, previous, enabled, profile, weights):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(image)+4095)&~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, image)
    for page in range(DATA, CONTROL+4096, 4096):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)

    def put(address, fmt, *values):
        vm.mem_write(address, pack("<" + fmt, *values))

    for page in (OUT, HIST, AUX, STATE, CONTROL):
        vm.mem_write(page, bytes(5 + (i*37 + profile*3) % 247 for i in range(4096)))
    put(DATA, "3I", CTX, FRAME, BANK)
    put(CTX+0x59, "B", current)
    put(CTX+0x7c, "I", 0)
    for field, page in ((8, AUX), (12, STATE), (16, OUT), (0x1c, CONTROL),
                        (0x20, HIST), (0x2c, CONTROL+1)):
        put(OBJ+field, "I", page)
    put(HIST+0xe1, "B", previous)
    for j, offset in enumerate((0, 0xa0, 0xb0, 0xc0, 0xd0)):
        put(HIST+offset, "4I", *((21+15*i+8*j+30*profile) << 16 for i in range(4)))
    gates = ((2, 10, 40), (3, 14, 36))
    countdown = 8 + profile
    put(CAL+8, "B", 16 if enabled else 0)
    put(CAL+0x344, "4H4B", 300, 100, 20, 15, 0, 3, 4, countdown)
    put(CAL+0x3a6, "4B", *weights)
    put(CAL+0x340, "3B", gates[0][0], 0, gates[0][1])
    put(CAL+0x3ac, "B", gates[0][2])
    put(CAL+0x26a, "5B", gates[1][0], gates[1][1], 0, 0, gates[1][2])
    samples = [(300-20*(i%3)-(i%2)*19, 100+15*(i%4)+(i%3)*7) for i in range(99)]
    samples[:(3+profile)] = [(301, 100), (300, 160), (65535, 100), (300, 99)][:3+profile]
    caps = [1+i%3 for i in range(99)]
    vm.mem_write(OUT+0x400, bytes(caps))
    for i, sample in enumerate(samples):
        put(BANK+(0xeb+i)*8, "2H", *sample)
    records = [(130, 195, 3), (150, 210, 14), (125, 245, 11),
               (174, 193, 5)] if profile == 0 else [(127, 188, 0), (144, 201, 2),
                                                    (151, 218, 1), (135, 195, 1)]
    for i, record in enumerate(records):
        put(FRAME+0x11c+8*i, "3H", *record)
    vm.reg_write(a.UC_ARM_REG_SP, SP-16)
    vm.reg_write(a.UC_ARM_REG_R4, DATA)
    vm.reg_write(a.UC_ARM_REG_R5, OBJ)
    vm.reg_write(a.UC_ARM_REG_R6, 0x645a21e4)
    put(SP-16, "4I", 4, 5, 6, 0x63aced4d)
    before = pages(vm)
    expected = predict(before, current, previous, enabled, countdown,
                       records, samples, caps, gates, weights)
    return vm, expected


def pages(vm):
    return {name: bytes(vm.mem_read(address, 4096)) for name, address in PAGES.items()}


def compare(vm, expected):
    actual = pages(vm)
    for name in actual:
        assert actual[name] == expected[name], (name, [(hex(i), x, y) for i, (x, y) in
                                                      enumerate(zip(actual[name], expected[name])) if x != y][:12])
    return {name: sha256(value).hexdigest() for name, value in actual.items()}


def run(image, current, previous, enabled, profile, weights):
    vm, (checkpoint, expected, numbers) = fixture(image, current, previous, enabled, profile, weights)
    stop = STOP if enabled else BYPASS
    trace, stores, grid_reads = [], [], []
    reset_checkpoint = {}
    other_reset_reads = []

    def code(_vm, pc, width, _):
        assert any(lo <= pc and pc+width <= hi for lo, hi in CODE), hex(pc)
        trace.append(pc)
        if pc == AFTER_RESET:
            reset_checkpoint.update(compare(vm, checkpoint))

    def memory(_vm, kind, address, width, value, _):
        pc = vm.reg_read(a.UC_ARM_REG_PC)
        spans = RW + RO if kind == u.UC_MEM_READ else RW
        assert any(lo <= address and address+width <= hi for lo, hi in spans), (hex(pc), hex(address), width)
        if kind == u.UC_MEM_WRITE and not SP-512 <= address < SP:
            stores.append((pc, address, width, value))
        if kind == u.UC_MEM_READ and HIST+0xa0 <= address < HIST+0xb0:
            grid_reads.append((pc, address-HIST, width))
        if (kind == u.UC_MEM_READ and AFTER_RESET <= pc < STOP and
                any(page <= address < page+4096 for page in (AUX, STATE, CONTROL))):
            other_reset_reads.append((pc, address, width))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(START | 1, stop, count=20000)
    assert vm.reg_read(a.UC_ARM_REG_PC) == stop
    changed = enabled and current != previous
    assert trace.count(RESET_CALL) == trace.count(RESET) == int(changed)
    assert trace.count(AFTER_RESET) == int(enabled)
    final = compare(vm, expected)
    if enabled:
        assert [x[1] for x in grid_reads if x[0] == 0x63d90874] == [0xa8, 0xa4, 0xa0]
        assert [x[1] for x in grid_reads if x[0] == 0x63d908b0] == [0xa0, 0xa4, 0xa8, 0xac]
        assert trace[-1] == 0x63aefac8
        assert other_reset_reads == []

    control, _ = fixture(image, current, previous, enabled, profile, weights)
    control.emu_start(START | 1, stop, count=20000)
    assert control.reg_read(a.UC_ARM_REG_PC) == stop
    assert compare(control, expected) == final
    if enabled:
        control, _ = fixture(image, current, previous, enabled, profile, weights)
        control.emu_start(START | 1, AFTER_RESET, count=20000)
        assert control.reg_read(a.UC_ARM_REG_PC) == AFTER_RESET
        assert compare(control, checkpoint) == reset_checkpoint
        numbers["checkpoint_history_mode"] = checkpoint["hist"][0xe1]
        numbers["checkpoint_timer"] = checkpoint["control"][1]
        numbers["checkpoint_weighted_pair"] = unpack_from("<2H", checkpoint["state"], 0x54)
        numbers["final_history_mode"] = expected["hist"][0xe1]
    return dict(current=current, previous=previous, enabled=enabled, profile=profile,
                weights=weights, reset_taken=changed, stop=hex(stop), instructions=len(trace),
                nonstack_stores=len(stores), first_history_reads=[[hex(pc), off, size] for pc, off, size in grid_reads],
                trace_sha256=sha256(repr((trace, stores)).encode()).hexdigest(),
                checkpoint_pages=reset_checkpoint, final_pages=final, numbers=numbers,
                post_reset_aux_state_control_reads=len(other_reset_reads), hook_free_agreement=True)


def main(image_path, index):
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert verify_index(index) == INDEX_SHA256
    assert unpack_from("<I", image, SLOT-BASE) == (CAL,)
    assert image[CAL-BASE:CAL-BASE+0x3ad] == bytes(0x3ad)
    assert image[0x63f6c024-BASE:0x63f6c026-BASE] == b"\x01\x00"
    assert image[0x63f6c06a-BASE:0x63f6c06e-BASE] == bytes(range(4))
    bodies = ((0x63aef5a6, 272, RESET, 260, "bb7825eb2a5d1bf6f79a7f00e7dfbca5f48428a2ef104839cdf5bcbc03e53124"),
              (0x63aef860, 3436, 0x63aef860, 3436, "14dd7758ef0abc7ff2933cf5c4b0c2597b220ef8d80f6c0196d544425cd52502"))
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for address, size, body, length, digest in bodies:
            assert sha256(image[body-BASE:body-BASE+length]).hexdigest() == digest
            assert db.execute("SELECT size,region FROM function WHERE va=?", (address,)).fetchall() == [(size, "code")]
        for site, caller, callee in ((0x63aee6a6, 0x63aee5fa, CHILD),
                                     (RESET_CALL, 0x63aef860, RESET)):
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",
                              (site,)).fetchall() == [(caller, callee, "bl")]
    cases = []
    for current in (0, 1):
        for profile in (0, 1):
            for weights in ((1, 3, 0, 0), (0, 0, 0, 0)):
                matched = run(image, current, current, True, profile, weights)
                switched = run(image, current, 1-current, True, profile, weights)
                cases.extend((matched, switched))
                assert matched["numbers"]["raw_q8"] == switched["numbers"]["raw_q8"]
                if any(weights):
                    assert switched["numbers"]["result"] < matched["numbers"]["result"]
                else:
                    assert switched["numbers"]["result"] == matched["numbers"]["result"]
        cases.append(run(image, current, 1-current, False, 0, (1, 3, 0, 0)))
    print(json.dumps(dict(image_sha256=IMAGE_SHA256, index_logical_sha256=INDEX_SHA256,
                          cases=cases), indent=2))


if __name__ == "__main__":
    if not __debug__ or u.__version__ != "2.1.4":
        raise RuntimeError("Run with assertions enabled and Unicorn 2.1.4")
    main(*sys.argv[1:])
```

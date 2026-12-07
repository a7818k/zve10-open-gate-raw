# E2542 — Sharpening enable, low-pass and mask records in both photographic callers

Two stock sharpening callers prepare a 14-byte prefix before calling the coring routine in [E2538](2538-avcam-yc-coring-clamp-publication-through-both-photographic-callers.md). The first window starts at `0x6399fb3e` with a prepared state index, result pointer and the packaged pointer-table base. It reads a profile byte from the first calibration object at `+0x1000+index`, stores it in the request and runs all three original calls. The second window starts at `0x6399fe9e` with a prepared stack request. It computes its three destinations on the stack. Both return to the instruction that starts preparing the next coring call.

| Stock method | Native entry | Fixed key | Output |
| --- | --- | --- | --- |
| CalcOnOff | `0x63996ff0` | `0x63996ffa` | Enable and three following bytes at offsets 0–3 |
| CalcLpf | `0x639970b0` | `0x639970ba` | Four low-pass bytes at offsets 4–7 |
| CalcMask | `0x6399713c` | `0x63997146` | Six mask bytes at offsets 8–13 |

For CalcOnOff, modes 1 and 2 use the four calibration bytes at A+0x1030. Modes 3 through 6 use B+0x3f7. Mode 4 always writes zero to the first byte. In the other modes a request control of 0 copies the calibrated enable, 1 writes zero, 2 writes one and every other byte value falls through without writing that lane. All six modes copy the remaining three bytes. The two subsequent calls use a different mode grouping. Modes 1, 2 and 5 select the indexed low-pass pair, two fixed bytes and the six indexed mask rows in bank A. Modes 3, 4 and 6 use the fixed low-pass and mask bytes in bank B.

The packaged pointer slots resolve to A and B on both extracts. Their tested source regions are all zero in the updater. Two distinct nonzero calibration patterns exercise byte order and routing. Each extraction executes 900 first-caller and 1,440 second-caller sequences per observation mode. Each observed sequence checks the arguments at all three entries and all ordered output stores. The hook-free repeats check both the numerical result and the surrounding memory. Every ordinary instruction start in the three methods executes, respectively 63, 40 and 59. The five request controls cover 0, 1, 2, 3 and 255. The second caller exercises all 16 prepared profile indices.

The 192-byte CalcOnOff row has the DECOMPILED grade from [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md). Searches of the receiving and upstream ledgers, manual evidence and S9R notes found no later promotion of its key or native entry. This record promotes it to SPEC_READY for the six ordinary photographic modes and valid disjoint records. [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) already promoted CalcLpf and CalcMask. The proof ends before CalcCoring. Runtime calibration production, the earlier state selection and the invalid-mode report remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_controls; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_controls.py` | `1836ae3cdc4cf1baea6c50b5c72f93621386f836e67f692e880ea5434eac8dfe` |

## yc_controls.py

```python
"""Replay the three consecutive YC sharpening calls with two prepared caller frames."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
PIC = 0x645a21e4
A, B = 0x644248a8, 0x64422748
STACK, SP = 0x12000000, 0x12000800
DATA = 0x11000000
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
# native entry, end of ordinary paths, fixed row, row length
METHODS = ((0x63996ff0, 0x63997090, 0x63996ffa, 192),
           (0x639970b0, 0x6399711c, 0x639970ba, 140),
           (0x6399713c, 0x639971e0, 0x63997146, 186))
WINDOWS = (
    (0x6399f718, 0x6399fb3e, (0x6399fb58, 0x6399fb60, 0x6399fb6a)),
    (0x6399fbf8, 0x6399fe9e, (0x6399fea2, 0x6399feaa, 0x6399feb2)),
)


def bank(image, base, size, pattern):
    if pattern == 0:
        return image[base-BASE:base-BASE+size]
    salt = 49 if base == A else 137
    return bytes((salt + pattern * 41 + i * (17 if pattern == 1 else 29)
                  + 7 * (i >> 8)) % 256 for i in range(size))


def oracle(mode, control, profile, initial, bank_a, bank_b):
    first = bank_a[0x1030:0x1034] if mode in (1, 2) else bank_b[0x3f7:0x3fb]
    if mode == 4 or control == 1:
        enabled = 0
    elif control == 0:
        enabled = first[0]
    elif control == 2:
        enabled = 1
    else:
        enabled = initial
    if mode in (1, 2, 5):
        lowpass = (bank_a[0x1050+profile], bank_a[0x1040+profile],
                   bank_a[0x1037], bank_a[0x1036])
        mask = [bank_a[row+profile] for row in range(0x1060, 0x10c0, 0x10)]
    else:
        lowpass = tuple(bank_b[k] for k in (0x27, 0x26, 0xb3, 0xb2))
        mask = bank_b[0x28:0x2e]
    return bytes((enabled, *first[1:], *lowpass, *mask))


def replay(image, decoder, window, observed):
    _, start, sites = window
    stop = sites[-1] + 4
    first_caller = start == WINDOWS[0][1]
    src = SP + (4 if first_caller else 12)
    out = DATA + 0x280 if first_caller else SP + 0xb4
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {start & ~4095, stop & ~4095, (PIC+0x7910) & ~4095,
             (PIC+0x10b4) & ~4095}
    ordinary = {}
    for entry, end, _, _ in METHODS:
        pages.update(range(entry & ~4095, end, 4096))
        body = decoder.disasm(image[entry-BASE:end-BASE], entry)
        ordinary[entry] = {op.address for op in body}
    for page in pages:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in {A & ~4095, (A+0x10ff) & ~4095, B & ~4095}:
        vm.mem_map(page, 4096, u.UC_PROT_READ)
    for page in (STACK, DATA):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)

    seen, stores, at_entry = set(), [], []
    if observed:
        def code(vm, pc, width, _):
            assert start <= pc < stop or any(pc in group for group in ordinary.values()), hex(pc)
            seen.add(pc)
            if pc in ordinary:
                at_entry.append(tuple(vm.reg_read(reg) for reg in
                                      (REGS[0], REGS[1], arm.UC_ARM_REG_LR)))

        def write(vm, _, addr, size, value, __):
            if out <= addr < out + 14:
                stores.append((addr-out, size, value))
            else:
                assert SP-20 <= addr and addr+size <= SP or (
                    first_caller and (addr, size) in ((SP+0xa0,4),(SP+0xa4,4),(SP+0xa8,1))
                ), (hex(addr), size)
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)

    digest = sha256()
    cases = writes = 0
    for pattern in range(3):
        bank_a = bytearray(bank(image, A, 0x1100, pattern))
        bank_b = bank(image, B, 0x400, pattern)
        if pattern:
            # One selected profile byte for each of the ten tested caller state values.
            bank_a[0x1000:0x100a] = bytes((n * 7 + pattern) % 16 for n in range(10))
        vm.mem_write(A, bytes(bank_a))
        vm.mem_write(B, bank_b)
        for mode, control, selector in product(range(1,7), (0,1,2,3,255),
                                               range(10 if first_caller else 16)):
            source = bytearray([0x96])*4096
            output = bytearray([0xc3])*4096 if first_caller else source
            frame = src - STACK
            pack_into("<I", source, frame+0x88, mode)
            source[frame+0x8c] = control
            initial = 0xc3 if first_caller else 0x96
            profile = bank_a[0x1000+selector] if first_caller else selector
            if not first_caller:
                source[frame+0xa4] = selector
            expected = oracle(mode, control, profile, initial, bank_a, bank_b)
            vm.mem_write(STACK, bytes(source))
            if first_caller:
                vm.mem_write(DATA, bytes(output))
            regs = [0x77110000+i for i in range(13)]
            if first_caller:
                regs[3], regs[5], regs[6] = selector, out, PIC
            vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
            for reg, value in zip(REGS, regs):
                vm.reg_write(reg,value)
            vm.reg_write(arm.UC_ARM_REG_SP, SP)
            stores.clear()
            at_entry.clear()
            vm.emu_start(start | 1, stop, count=256)
            assert vm.reg_read(arm.UC_ARM_REG_PC) == stop and vm.reg_read(arm.UC_ARM_REG_SP) == SP
            assert vm.reg_read(REGS[0]) == out+8
            assert all(vm.reg_read(REGS[n]) == regs[n] for n in range(4,12))
            result = bytes(vm.mem_read(out,14))
            assert result == expected, (hex(start), pattern, mode, control, selector, result, expected)
            if observed:
                assert at_entry == [(out+off,src,site+5) for off,site in zip((0,4,8),sites)]
                indices = range(1,14) if control > 2 and mode != 4 else range(14)
                assert stores == [(n,1,expected[n]) for n in indices]
                writes += len(stores)
            if first_caller:
                pack_into("<II", source, SP-STACK+0xa0, selector, 0)
                source[SP-STACK+0xa8] = profile
            dest_offset = out-(DATA if first_caller else STACK)
            output[dest_offset:dest_offset+14] = expected
            # The only unchecked bytes are the actual saved-register area below SP.
            assert vm.mem_read(STACK, SP-STACK-20) == source[:SP-STACK-20]
            assert vm.mem_read(SP, 4096-(SP-STACK)) == source[SP-STACK:]
            if first_caller:
                assert vm.mem_read(DATA, 4096) == output
            digest.update(bytes((pattern,mode,control,selector)) + result)
            cases += 1
    if observed:
        for entry, group in ordinary.items():
            assert group <= seen, (hex(entry), sorted(group-seen))
    return dict(cases=cases, result_sha256=digest.hexdigest(), observed_stores=writes,
                ordinary_instructions={hex(k):len(v & seen) for k,v in ordinary.items()})


def main(image_path, index_path):
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    assert unpack_from("<I", image, PIC+0x7910-BASE)[0] == A
    assert unpack_from("<I", image, PIC+0x10b4-BASE)[0] == B
    assert image[A-BASE:A-BASE+0x1100] == bytes(0x1100)
    assert image[B-BASE:B-BASE+0x400] == bytes(0x400)
    receipt = dict(index=verify_index(index_path), image=IMAGE_SHA256, windows={})
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    with sqlite3.connect(Path(index_path).resolve().as_uri()+'?mode=ro', uri=True) as db:
        for n,(entry, _, key, size) in enumerate(METHODS):
            assert db.execute('select va,size from function where va in (?,?)',(key,entry)).fetchall() == [(key,size)]
            edges = db.execute('select caller_va,site_va from call_edge where callee_va=? order by site_va',(entry,)).fetchall()
            assert edges == [(owner,sites[n]) for owner,_,sites in WINDOWS]
        for window in WINDOWS:
            recorded = replay(image,decoder,window,True)
            plain = replay(image,decoder,window,False)
            assert (recorded['cases'],recorded['result_sha256']) == (plain['cases'],plain['result_sha256'])
            receipt['windows'][hex(window[1])] = dict(observed=recorded,hook_free=plain)
    print(json.dumps(receipt,sort_keys=True,indent=2))


if __name__ == '__main__':
    main(*sys.argv[1:])
```

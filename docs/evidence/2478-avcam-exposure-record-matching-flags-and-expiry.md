# E2478 — Exposure record matching, flags and expiry

The capture exposure writer maintains eight 36-byte records. The stock routine at `0x63ba4c04` returned to its caller in 640 fixtures per extraction. The independent model checks the resulting pool and final slot flags, including updates from later source lanes in the same call.

## Which records change

A nonzero second argument enables the eight lane-selection bits. Class 3 refreshes every active record with the source key. If the key is absent, it takes the highest-numbered free slot. An unmatched source leaves a full pool untouched even if a slot expires later in that call. Classes 1, 4 and 5 require bits 2, 1 and 0, respectively, in configuration byte `+0x2b`. An enabled lane of one of these classes can update existing matches only. Later selected lanes with the same key can overwrite values from earlier lanes.

Every update copies the lane's u32 to record `+0x14` and stores the product of the two coordinate differences modulo 65,536 at `+0x0e`. Reversing one fixture axis gives 65,386, and reversing both gives 225. The flag at record `+1` identifies a class-3 update, while the other admitted classes set `+2`. Both kinds set `+0x18`.

A class-3 refresh sets the slot flag to 3 above the area threshold or 4 at or below it. A nonzero record byte at `+0x1e` enables two further tests. With feature bit 0 set, a small area sets record `+0x12` and slot flag 6. With feature bit 1 set, a measurement at or above its threshold sets `+0x12` and supersedes the slot flag with 10. The first argument selects configuration byte `+0x2c` when zero and `+0x2d` otherwise. Alternate admitted classes normally produce flag 5. A nonzero `+0x1e` with feature bit 2 sets `+0x12` and selects flag 9, 8 or 7 for class 1, 4 or 5. Allocation clears `+0x1e` and initializes the lifetime.

## Lifetime arithmetic

For active records, either update flag selects an increase. Otherwise the lifetime decreases. Each entry below gives offsets for unsigned coefficient bytes. The last row also uses the low halfword of the stack scale.

| Inputs | Increase | Decrease |
| --- | --- | --- |
| First argument zero, mode byte nonzero | `[0x29] × [0x44]` | `[0x2a] × [0x45]` |
| First argument zero, mode byte zero | `[0x29] × [0x2e]` | `[0x2a] × [0x2f]` |
| First argument nonzero, getter nonzero, selector 26 | `[0x29] × [0x42]` | `[0x2a] × [0x43]` |
| Other cases with a nonzero first argument | `[0x29] × [0x46] × scale mod 65536` | `[0x2a] × [0x47] × scale mod 65536` |

An increase caps the sum at 16,384. A decrease floors the difference at zero. A zero delta chooses the corresponding endpoint directly. A nonzero force word writes the endpoint after the ordinary result. The final sweep clears the whole active record and sets slot flag 12 when the lifetime is zero or the second argument is zero.

Each extraction reproduced 7,040 area and source-word stores, 5,888 lifetime stores and 4,864 curve publications. The verifier checks the full private buffer, original scalar arguments, ordered lifetime stores, SP and restored registers. The longest call took 2,909 instructions under a cap of 5,000. The verifier begins at the original call instruction with prepared arguments, coefficients, getter byte and pool contents. The combined grade and the full-width parameter tests are recorded in [E2479](2479-avcam-second-exposure-caller-and-writer-contract.md).

## Reproduction

Save the two Python fences under their indicated filenames in a temporary directory named by `PACKET`. Place the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) alongside them. From the repository root, use Python 3.11 or later with Unicorn 2.1.4 and SQLite 3.33 or later. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Each is 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The loader maps them at `0x635c6000`. The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/photographic_replay.py" first-site "$IMAGE_A" "$INDEX" > "$PACKET/first-a.json"
python -B "$PACKET/photographic_replay.py" first-site "$IMAGE_B" "$INDEX" > "$PACKET/first-b.json"
cmp "$PACKET/first-a.json" "$PACKET/first-b.json"
```

Both receipts have SHA-256 `6ae293d47f1f0fb6d5b4bbda0820fd1f39730cd90c4062d900d1299f382e0485`.

## record_expectation.py

```python
"""Pure expectation for one stock exposure-record writer call."""
import struct


def expected(x, lo, hi, low):
    if not lo or not hi or x >= hi and x > lo:
        return 255
    if x <= lo:
        return low
    span = hi - lo
    return (2 * (low * (hi - x) + 255 * (x - lo)) + span) // (2 * span)

def model_records(original_records, inputs, coefficients, record_address, classes,
                  features, special, gate, selector, mode, scale, force, active, mask):
    records = [bytearray(record) for record in original_records]
    flags = [11 if rec[0] == 1 else 0 for rec in records]
    for rec in records:
        rec[1] = rec[2] = rec[0x18] = 0
    production = []
    enabled = {kind for kind,bit in ((1,4),(4,2),(5,1)) if classes&bit}
    for i,(key,word,coords,kind,num,tag) in enumerate(inputs):
        if not active or not mask & (1<<i) or kind not in enabled | {3}:
            continue
        matching = [j for j,rec in enumerate(records)
                    if rec[0] == 1 and struct.unpack_from('<I',rec,4)[0] == key]
        free = [j for j,rec in enumerate(records) if rec[0] == 0]
        allocate = kind == 3 and not matching and bool(free)
        targets = free[-1:] if allocate else matching
        x,y,X,Y = coords
        area = ((X-x)*(Y-y)) % 65536
        for j in targets:
            rec = records[j]
            rec[:3] = bytes([1,kind==3,kind!=3])
            rec[0x18] = 1
            rec[8:13] = bytes([tag,*coords])
            rec[0x10] = num
            rec[0x12] = 0
            struct.pack_into('<H',rec,0xe,area)
            struct.pack_into('<I',rec,0x14,word)
            small = area <= 100
            if allocate:
                struct.pack_into('<I',rec,4,key)
                rec[0x11] = 0
                rec[0x1a:0x1f] = bytes(5)
                rec[0x20:0x22] = bytes(2)
                flag = 2 if small else 1
                pcs = (0x63ba4e4e,0x63ba4e8a)
            elif kind == 3:
                flag = 4 if small else 3
                if rec[0x1e] and features&1 and small:
                    rec[0x12],flag = 1,6
                if rec[0x1e] and features&2 and num >= (74 if special else 70):
                    rec[0x12],flag = 1,10
                pcs = (0x63ba4d88,0x63ba4da2)
            else:
                flag = 5
                if rec[0x1e] and features&4:
                    rec[0x12],flag = 1,{1:9,4:8,5:7}[kind]
                pcs = (0x63ba4ecc,0x63ba4efc)
            flags[j] = flag
            addr = record_address+36*j
            production.extend([(pcs[0],addr+0x14,4,word),(pcs[1],addr+0xe,2,area)])
    loop_writes, expected_calls, tail_writes = [], [], []
    for j,rec in enumerate(records):
        if rec[0] != 1:
            continue
        query = struct.unpack_from('<H',rec,0xe)[0]
        rec[0x11] = expected(query,100,650,9)
        loop_writes.append((record_address+36*j+0x11,1,rec[0x11]))
        expected_calls.append((query,100,650,9,255))
        rising = bool(rec[1] or rec[2])
        if not special:
            field = (0x44 if mode else 0x2e) if rising else (0x45 if mode else 0x2f)
        elif gate and selector == 26:
            field = 0x42 if rising else 0x43
        else:
            field = 0x46 if rising else 0x47
        delta = coefficients[0x29 if rising else 0x2a]*coefficients[field]
        if field in (0x46,0x47):
            delta = delta*scale % 65536
        old = struct.unpack_from('<H',rec,0x1a)[0]
        updated = (min(16384,old+delta) if delta else 16384) if rising else max(0,old-delta) if delta else 0
        addr = record_address+36*j+0x1a
        tail_writes.append((addr,2,updated))
        if force:
            updated = 16384 if rising else 0
            tail_writes.append((addr,2,updated))
        struct.pack_into('<H',rec,0x1a,updated)
        if not active or not updated:
            rec[:] = bytes(36)
            flags[j] = 12
    return records, flags, production, loop_writes, expected_calls, tail_writes
```

## photographic_replay.py

```python
"""Replay stock exposure preparation, record lifetime and aggregate publication."""
from hashlib import sha256
from pathlib import Path
import argparse
import itertools
import json
import sqlite3
import struct

from index_identity import IMAGE_SHA256, verify_index
from record_expectation import model_records

BASE = 0x635c6000
ENTRY = 0x63db9676
SITE = 0x63db96a8
OWNER = 0x63ba4c04
STOP = 0x20000000
CONFIG = 0x6442fd48
GOT = 0x645a450c
DATA = 0x22000000
RECORD = DATA + 0x100
FLAGS = DATA + 0x300
CONTEXT = DATA + 0x800
INPUT = CONTEXT + 0x134c
VALID = DATA + 0x400
OUTPUT = DATA + 0x410
SP = DATA + 0x3800
FIRST_SITE = 0x63ba51c2
COMMON_CODE = (
    (OWNER, 0x63ba50c6), (0x63db833e, 0x63db8372), (0x638a5b70, 0x638a5b78),
    (0x63d901de, 0x63d901e6), (0x63d8e614, 0x63d8e61c), (0x63ab877c, 0x63ab887c),
)
FIRST_CODE = COMMON_CODE + ((FIRST_SITE, FIRST_SITE + 4), (0x635d9da0, 0x635da034))
SECOND_CODE = COMMON_CODE + (
    (ENTRY, 0x63db96c0), (0x63ba4ad8, 0x63ba4b58), (0x63ac4100, 0x63ac412c),
    (0x63ac4160, 0x63ac4650), (0x635d9b28, 0x635da034),
)


def check(condition, message):
    if not condition:
        raise ValueError(f"Replay verification failed: {message}")


def run(raw, suite, layout, kinds, classes, features, special, gate, selector, mode,
        scale, force, active, mask, variant=0):
    import unicorn
    from unicorn import arm_const

    def reg(name):
        return getattr(arm_const, 'UC_ARM_REG_' + name.upper())

    second = suite == "second-site"
    entry, stop = (ENTRY, STOP) if second else (FIRST_SITE, FIRST_SITE + 4)
    code = SECOND_CODE if second else FIRST_CODE
    source_address = INPUT if second else DATA + 0x1000
    vm = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB)
    pages = {p for first, last in code for p in range(first & ~4095, last, 4096)}
    pages.update((CONFIG & ~4095, GOT & ~4095, 0x6448f000))
    if second:
        pages.update((0x645a4000, 0x645ac000, 0x645aa000, 0x6449a000, 0x6443e000))
    for page in pages:
        vm.mem_map(page, 4096, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
        vm.mem_write(page, raw[page-BASE:page-BASE+4096])
    check(struct.unpack('<I', vm.mem_read(GOT, 4))[0] == CONFIG, 'stock configuration pointer')
    coefficients = {0x29: 251, 0x2a: 253, 0x42: 17, 0x43: 19, 0x44: 7,
                    0x45: 3, 0x46: 249, 0x47: 247, 0x2e: 11, 0x2f: 13}
    if suite == "selector-26":
        coefficients[0x42] = coefficients[0x43] = 0
    if variant & 4:
        coefficients[0x29] = coefficients[0x2a] = 0
    for offset, value in (coefficients | {0x20: features, 0x22: 100, 0x2b: classes,
                                          0x2c: 70, 0x2d: 74}).items():
        vm.mem_write(CONFIG + offset, bytes([value]))
    vm.mem_write(CONFIG + 0x24, struct.pack('<HHB', 100, 650, 9))
    vm.mem_write(0x6448f9a6, bytes([gate]))
    vm.mem_map(DATA, 0x4000, unicorn.UC_PROT_READ | unicorn.UC_PROT_WRITE)
    aggregate_mode = variant & 3
    source = source_address - DATA
    if second:
        vm.mem_write(0x6449ab5e, b'\0')
        initial = bytearray([0xa5] * 0x2800)
        initial[CONTEXT-DATA+0x1a1] = active
        initial[CONTEXT-DATA+0xa36] = aggregate_mode
        struct.pack_into("<H", initial, source+0xabc, mask)
    else:
        initial = bytearray(0x2000)
        initial[source + 0xabc] = mask
    records = [bytearray([0x5a]*36) for _ in range(8)]
    inputs = []
    for i, record in enumerate(records):
        key = 0x8190a000 + (0 if layout == 'duplicates' and i < 3 else i)
        status = 0 if layout == 'free' and i >= 4 else 1
        if variant & 8 and i == 3:
            status = 0xff
        record[:3] = bytes([status, 1, 1])
        record[0x1e] = 0 if i%2 else 0x80
        struct.pack_into('<I',record,4,key)
        struct.pack_into('<H',record,0x1a,(0,100,16380,65535,400,9000,3600,1)[i])
        offset = RECORD-DATA + i*36
        initial[offset:offset+36] = record
        source_key = key if layout == 'duplicates' else 0x8190a000 + i
        if layout == 'full' and i >= 4:
            source_key += 16
        word = 0xfedcba98 ^ (i * 0x01020304)
        coords = ((1,1,11,11),(20,1,5,11),(20,20,5,5),(0,0,255,255))[i%4]
        kind = kinds[i]
        number = 69+i
        struct.pack_into('<I',initial,source+4*i,word)
        struct.pack_into('<I',initial,source+0xa9c+4*i,source_key)
        for offset,value in zip((0xabe,0xac6,0xace,0xad6,0xade,0xae6,0xaee),
                                (21+i,*coords,kind,number)):
            initial[source+offset+i] = value
        inputs.append((source_key,word,coords,kind,number,21+i))
    records, flags, production, loop_writes, expected_calls, tail_writes = model_records(
        records, inputs, coefficients, RECORD, classes, features, special, gate, selector,
        mode, scale, force, active, mask,
    )
    wanted = initial.copy()
    wanted[RECORD-DATA:RECORD-DATA+288] = b''.join(records)
    wanted[FLAGS-DATA:FLAGS-DATA+8] = bytes(flags)
    vm.mem_write(DATA, bytes(initial))
    if second:
        survivors = [struct.unpack_from('<I', rec, 0x14)[0] for rec in records if rec[0] == 1]
        if aggregate_mode == 1:
            survivors = [(value << 3) & 0xffffffff for value in survivors]
        quotient = sum(survivors) // len(survivors) if survivors else 0
        wanted[VALID-DATA] = bool(survivors)
        struct.pack_into('<I', wanted, OUTPUT-DATA, quotient)
        incoming = struct.pack("<III", OUTPUT, selector, 0xb9a38200 | mode)
        vm.mem_write(SP, incoming)
        registers = {'r0': CONTEXT, 'r1': RECORD, 'r2': FLAGS, 'r3': VALID, 'sp': SP, 'lr': stop | 1}
    else:
        vm.mem_write(SP, struct.pack('<IIIII', FLAGS, selector, mode, force, scale))
        registers = {'r0': special, 'r1': active, 'r2': source_address, 'r3': RECORD, 'sp': SP}
    saved = {f'r{i}':0x12340000+i for i in range(4,12)}
    for name,value in (registers | saved).items():
        vm.reg_write(reg(name),value)
    seen, stores, calls, produced, visits = [], [], [], [], []

    def arguments():
        return tuple(vm.reg_read(reg(f'r{i}')) for i in range(4))

    boundary = {}

    def instruction(_, pc, size, __):
        check(
            any(lo <= pc and pc + size <= hi for lo,hi in code),
            f"invalid instruction fetch at {pc:#x}",
        )
        seen.append(pc)
        if second and pc == OWNER:
            check(vm.reg_read(reg('lr')) == SITE + 5, 'writer link register')
            stack = struct.unpack('<IIIII', vm.mem_read(SP-0x30, 20))
            check(vm.reg_read(reg('sp')) == SP-0x30, 'writer entry stack pointer')
            boundary['writer'] = (*arguments(), *stack)
            check(
                boundary['writer'] == (0, int(bool(active)), INPUT, RECORD, FLAGS, selector, mode, 0, 1),
                'writer call arguments',
            )
        if second and pc == SITE+4:
            check(vm.reg_read(reg('sp')) == SP-0x30, 'writer return stack pointer')
            boundary['writer_return'] = pc
        if second and pc == 0x63ba4ad8:
            boundary['aggregate'] = arguments()
            check(boundary['aggregate'] == (RECORD, VALID, OUTPUT, aggregate_mode), 'aggregate call arguments')
            check(vm.reg_read(reg('sp')) == SP, 'aggregate stack pointer')
            check(vm.reg_read(reg('lr')) == stop | 1, 'aggregate link register')
        if second and pc == 0x63ac4100:
            total = sum(survivors)
            check(
                arguments() == (total & 0xffffffff, total >> 32, len(survivors), 0),
                'aggregate divide arguments',
            )
        if pc == 0x63ba4f6c:
            visits.append(vm.reg_read(reg('r7')))
        if pc == 0x63db833e:
            check(vm.reg_read(reg('lr')) == 0x63ba4f93, 'curve link register')
            calls.append(arguments() +
                         struct.unpack('<I', vm.mem_read(vm.reg_read(reg('sp')), 4)))

    actual_tail = []
    stack_write_end = SP if second else SP + 0x14

    def write(_, access, address, size, value, __):
        check(
            (second and (address, size) in ((VALID, 1), (OUTPUT, 4)))
            or RECORD <= address and address + size <= RECORD + 0x120
            or FLAGS <= address and address + size <= FLAGS + 8
            or SP - 0x200 <= address and address + size <= stack_write_end,
            f"invalid write at {address:#x}",
        )
        pc = vm.reg_read(reg('pc'))
        if pc in (0x63ba503c,0x63ba5044,0x63ba5070,0x63ba507e,0x63ba5086):
            actual_tail.append((address,size,value))
        if RECORD <= address < RECORD+0x120:
            field = (address-RECORD)%0x24
            if field in (0x0e,0x14) and OWNER <= pc < 0x63ba50c6:
                produced.append((pc,address,size,value))
            if field == 0x11 and pc in (0x63ba4f80,0x63ba4f92):
                stores.append((address,size,value))
    vm.hook_add(unicorn.UC_HOOK_CODE, instruction)
    vm.hook_add(unicorn.UC_HOOK_MEM_WRITE, write)
    read_ranges = (
        (RECORD, RECORD + 0x120), (source_address, source_address + 0xaf6), (SP - 0x200, SP + 0x14),
        (CONFIG, CONFIG + 0x48), (GOT, GOT + 4), (0x63ba4ca6, 0x63ba4cab), (0x63ba50c8, 0x63ba50d0),
        (0x638a5b78, 0x638a5b7c), (0x6448f9a6, 0x6448f9a7),
    )
    if second:
        read_ranges += (
            (CONTEXT + 0x1a1, CONTEXT + 0x1a2), (CONTEXT + 0xa36, CONTEXT + 0xa37),
            (0x63ba4b58, 0x63ba4b68), (0x645a485c, 0x645a4860), (0x6449ab5e, 0x6449ab5f),
        )

    def read(_, access, address, size, value, __):
        check(
            any(lo <= address and address + size <= hi for lo, hi in read_ranges),
            f"invalid read at {address:#x}",
        )

    vm.hook_add(unicorn.UC_HOOK_MEM_READ, read)
    try:
        vm.emu_start(entry | 1, stop, count=5000)
    except Exception as error:
        raise RuntimeError(hex(vm.reg_read(reg("pc"))), [hex(pc) for pc in seen[-8:]]) from error
    check(vm.reg_read(reg('pc')) == stop, 'return PC')
    check(vm.reg_read(reg('sp')) == SP, 'restored stack pointer')
    if second:
        check(vm.reg_read(reg('r0')) == quotient, 'aggregate return value')
        check(vm.mem_read(SP, len(incoming)) == incoming, 'incoming stack preservation')
        check(set(boundary) == {'writer', 'writer_return', 'aggregate'}, 'second-site boundaries')
    check(all(vm.reg_read(reg(k)) == v for k,v in saved.items()), 'callee-saved registers')
    check(visits == [RECORD+i*0x24 for i in range(8)], 'record visits')
    check(stores == loop_writes, 'curve publications')
    check(vm.mem_read(DATA,len(wanted)) == wanted, 'private memory snapshot')
    check(produced == production, 'area and word production')
    check(calls == expected_calls, 'curve call arguments')
    check(actual_tail == tail_writes, 'lifetime stores')
    extras = dict(boundary=boundary, quotient=quotient, variant=variant) if second else {}
    return dict(layout=layout,kinds=kinds,classes=classes,features=features,special=special,
                gate=gate,selector=selector,mode=mode,scale=scale,force=force,active=active,mask=mask,
                stop=hex(stop),**extras,instructions=len(seen),production=produced,tail=actual_tail,
                flags=flags,final_records=[r.hex() for r in records],publications=stores,
                path_sha256=sha256(json.dumps(seen).encode()).hexdigest())


def cases_for(suite):
    kinds = (3, 3, 4, 5, 1, 3, 3, 3)
    if suite == "first-site":
        for layout, fixture_kinds, classes, features in itertools.product(
            ('free', 'full', 'duplicates'), ((1, 4, 5, 3, 3, 2, 0, 255), kinds), range(8), range(8),
        ):
            yield layout, fixture_kinds, classes, features, 0, 0, 0, 1, 1, 0, 1, 255
        for special, gate, selector, mode, scale, force, active in itertools.product(
            (0, 1), (0, 1), (0, 26), (0, 1), (0, 1, 257, 65535), (0, 1), (0, 1),
        ):
            yield 'duplicates', kinds, 7, 7, special, gate, selector, mode, scale, force, active, 0x57
    elif suite == "selector-26":
        for force, active in itertools.product((0, 1), (0, 1)):
            yield 'duplicates', kinds, 7, 7, 1, 1, 26, 0, 1, force, active, 0x77
    else:
        for layout, mode, active, mask, variant in itertools.product(
            ('free', 'full', 'duplicates'), (0, 1, 255), (0, 1, 255),
            (0, 0x8500, 0x8157, 0xff), (0, 1, 2, 4, 8),
        ):
            yield layout, kinds, 7, 7, 0, 0, 0xabc1001a, mode, 1, 0, active, mask, variant


def verify_edges(index, suite):
    second = suite == "second-site"
    edges = [(0x63b95b3a, 0x63b914e4, 0x63ba50d0), (0x63ba4f8e, OWNER, 0x63db833e)]
    if second:
        edges += [
            (SITE, ENTRY, OWNER),
            (0x63b80912, 0x63b807a8, ENTRY),
            (0x63b80a4e, 0x63b807a8, ENTRY),
            (0x63b8161e, 0x63b80e94, ENTRY),
            (0x638e04ae, 0x638e03ac, 0x63b80e94),
        ]
    else:
        edges.append((FIRST_SITE, 0x63ba50d0, OWNER))
    with sqlite3.connect(Path(index).resolve().as_uri() + '?mode=ro', uri=True) as db:
        owner = db.execute(
            'select va,size from function where va in (?,?)', (OWNER, OWNER | 1),
        ).fetchall()
        check(owner == [(OWNER, 1228)], 'writer index row')
        for site, caller, callee in edges:
            sql = 'select caller_va,callee_va from call_edge where site_va=?'
            args = (site,)
            if second:
                sql += ' and callee_va=?'
                args += (callee,)
            check(db.execute(sql, args).fetchall() == [(caller, callee)], f'index edge {site:#x}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('suite', choices=('first-site', 'second-site', 'selector-26'))
    parser.add_argument('image', type=Path)
    parser.add_argument('index', type=Path)
    args = parser.parse_args()

    import unicorn

    check(unicorn.__version__ == '2.1.4' and unicorn.uc_version() == (2, 1, 0x020104ff), 'Unicorn 2.1.4 binding and core required')
    check(sqlite3.sqlite_version_info >= (3, 33), 'SQLite 3.33 or later required')
    raw = args.image.read_bytes()
    check(len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256, 'stock image identity')
    identity = verify_index(args.index)
    verify_edges(args.index, args.suite)
    cases = []
    for case in cases_for(args.suite):
        try:
            cases.append(run(raw, args.suite, *case))
        except Exception as error:
            raise RuntimeError(f'{args.suite} case {case!r}') from error
    expected_counts = {'first-site': 640, 'second-site': 540, 'selector-26': 4}
    check(len(cases) == expected_counts[args.suite], 'fixture count')
    print(json.dumps(dict(index=identity, image=IMAGE_SHA256, cases=cases), indent=2))


if __name__ == '__main__':
    main()
```

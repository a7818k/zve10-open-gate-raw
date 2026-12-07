# E2398 — Gamma work-record preparation and row selection

The original EC caller at `0x63b8cca0` passes an object, a source record at its input +0x748, and the stock work-record pointer to `0x63dba69e`. The caller's BL at `0x63b8ccb4` and its GOT slot at `0x645ac8d8` establish those arguments. E2318 traced the preparation through the first fields of the work record. This replay enters at the enclosing caller and follows the subsequent selection of three gamma bytes. The fixture supplies the nested objects and source values.

## Observed writes

The preparation uses the original copy routine twice. Each copy moves 56 bytes. Source +0xee and +0x126 go to work +0x64e and +0x686 respectively. The preparation then branches to the native entry at `0x63ba82fc` with the object and work pointers. After the eight typed fields previously identified in E2318, the tail selects one of two packaged tables.

| Fixture condition | Table | Row |
| --- | --- | --- |
| Alternate selector equals zero | `0x63f7b439` | Primary selector |
| Alternate selector is nonzero | `0x63f7b411` | Alternate selector |

The primary and alternate selectors are words at +0x13c and +0x634 in the record pointed to by object +0. A row contains two bytes. Marker 0 or 4 at offset +0x726 of the record pointed to by object +0x38 selects lane zero. Marker 1 selects lane one. The native tail writes the selected lane to work +0x639 and +0x637, then writes the first lane to +0x638. When the gate byte at `0x6442f7c0` is zero, lane one is active, and the primary record word at +0x640 is two, the original instructions overwrite those fields from the packaged override table. The verifier checks the table addresses, widths, read order and resulting bytes against the image.

## Coverage and boundaries

Each extraction completes 300 caller-prefix trials. Normal rows 0–12 account for 143 ordinary cases and 13 overrides. Alternate rows 1–12, each paired with primary selector `alternate % 3`, account for 132 ordinary cases and 12 overrides. The verifier checks the original copy arguments, field writes and all 1,792 work-record bytes. It stops before the instruction at `0x63ba83ea` with the stack pointer 56 bytes below its entry value. Each case has a 1,000-instruction cap. The rest of the enclosing function, other selectors, physical camera state and image output remain open.

Advance the 86-byte S9R preparation entry at `0x63dba69e` from LOCATED to DECOMPILED. E2318 and E2362 establish its prior grade. The caller and the tail's indexed prologue at `0x63ba82fe` receive no additional function credit. The audit covered upstream `4c855a43`, topic baseline `8bf2003f`, and open upstream changes through #855.

## Reproduction

Save the Python fence below and set `VERIFIER` to its path. Set `IMAGE_A` and `IMAGE_B` to the two stock ILCE-6400 2.00 extractions and `INDEX` to the corrected SQLite index. Run with Python assertions enabled and Unicorn 2.1.4.

```sh
python -B "$VERIFIER" "$IMAGE_A" "$INDEX" > receipt-a.json
python -B "$VERIFIER" "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

Both 16,674,456-byte images have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index has SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. Both receipts have SHA-256 `8e55cccf7477a825b2daedea346c949ea2d5700871a7b7ac57e7cb988177bfb4`. Their case digest is `3189ff5fba7b36304f3907558e33aef8b6e2ae890f83655c0e6d68f9ff3cec80`.

## Executable verifier

```python
"""Trace gamma work-record preparation and row selection from the original caller."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
FW = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
OWNER, PREP, COPY, TAIL, STOP = 0x63b8cca0, 0x63dba69e, 0x63ab8098, 0x63ba82fc, 0x63ba83ea
GOT, WORK, CFG = 0x645a21e4, 0x643e910c, 0x64429848
NORMAL, ALTERNATE, OVERRIDE_ROWS, GATE = 0x63f7b439, 0x63f7b411, 0x63f7b433, 0x6442f728
OBJ, INPUT, STACK = 0x21000000, 0x21001000, 0x21002800
FIELDS = {0x84: 0x21004000, 0x40: 0x21005000, 0x38: 0x21006000,
          8: 0x21007000, 0: 0x21008000, 0x34: 0x21009000}
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((OWNER, 0x63b8ccb8), (PREP, 0x63dba6f0), (COPY, 0x63ab829c),
        (TAIL, STOP), (0x63ba8836, 0x63ba8866))


def main(image_path, index_path):
    raw = Path(image_path).read_bytes()
    db = Path(index_path)
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == FW
    assert sha256(db.read_bytes()).hexdigest() == INDEX_SHA
    with sqlite3.connect(db.resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as conn:
        assert conn.execute("select size from function where va=?", (PREP,)).fetchone() == (86,)
        assert conn.execute("select caller_va,callee_va from call_edge where site_va=0x63b8ccb4").fetchall() == [(OWNER, PREP)]

    def word(address):
        return unpack_from("<I", raw, address - BASE)[0]

    assert word(0x63b8cce4) + 0x63b8ccb2 == GOT
    assert word(0x63ba8868) + 0x63ba8312 == GOT
    literals = ((0x63b8cce8, WORK), (0x63ba886c, CFG), (0x63ba8870, NORMAL),
                (0x63ba888c, ALTERNATE), (0x63ba8874, GATE), (0x63ba8878, OVERRIDE_ROWS))
    for literal, target in literals:
        assert word(GOT + word(literal)) == target

    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    code_pages = {pc & ~4095 for start, end in CODE for pc in (start, end-1)}
    pages = code_pages | {v & ~4095 for v in (NORMAL, ALTERNATE, OVERRIDE_ROWS, GATE, CFG, WORK)}
    pages.update((GOT + word(literal)) & ~4095 for literal, _ in literals)
    for page in pages:
        perm = uc.UC_PROT_READ | (uc.UC_PROT_EXEC if page in code_pages else 0)
        if page == WORK & ~4095:
            perm |= uc.UC_PROT_WRITE
        vm.mem_map(page, 4096, perm)
        vm.mem_write(page, raw[page-BASE:page-BASE+4096])
    for page in (OBJ, INPUT, *FIELDS.values()):
        vm.mem_map(page, 4096, uc.UC_PROT_READ)
    vm.mem_map(STACK & ~4095, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    for off, ptr in FIELDS.items():
        vm.mem_write(OBJ + off, pack("<I", ptr))

    def code(cpu, pc, size, _):
        assert any(a <= pc < pc+size <= z for a,z in CODE), hex(pc)
        if pc in (PREP,COPY,TAIL):
            calls.append((pc, *(cpu.reg_read(r) for r in R[:3])))
        if pc == 0x63ba83d4:
            override_hits.append(pc)

    def write(_cpu, _access, addr, size, value, _):
        if STACK-128 <= addr < addr+size <= STACK:
            return
        assert WORK <= addr < addr+size <= WORK+0x700
        writes.append((addr-WORK,size,value & ((1 << (8*size))-1)))

    def read(_cpu, _access, addr, size, _value, _):
        if ALTERNATE <= addr < NORMAL + 26:
            table_reads.append((addr,size))

    vm.hook_add(uc.UC_HOOK_CODE, code)
    vm.hook_add(uc.UC_HOOK_MEM_WRITE, write)
    vm.hook_add(uc.UC_HOOK_MEM_READ, read)
    initial = vm.context_save()
    digest, outcomes = sha256(), Counter()
    # Use rows whose two packaged selector bytes are both in range.
    settings = [(i,0) for i in range(13)] + [(i % 3,i) for i in range(1,13)]
    for main_row, alt_row in settings:
        for marker, gate, setting in product((0,1,4), (0,1), (1,2)):
            vm.context_restore(initial)
            vm.mem_write(WORK, bytes([0xa5]) * 0x700)
            vm.mem_write(STACK & ~4095, bytes([0x76]) * 4096)
            source = bytes((i*29 + 17*main_row + 3*alt_row + marker) & 255 for i in range(0x180))
            vm.mem_write(INPUT+0x748, source)
            trial = main_row + 13*alt_row + marker
            val1, val2, val3 = trial & 255, (6121+trial) & 65535, (0x829c2100+trial)
            val4, val5 = 0x01010040+trial, (0xd144+trial) & 65535
            color = (trial*17) & 255
            for addr, fmt, value in ((FIELDS[0x84]+0xb,"B",val1),(FIELDS[0x40]+0x1e4,"H",val2),
                    (FIELDS[0x38]+0x726,"B",marker),(FIELDS[8]+0x500,"I",val3),
                    (FIELDS[0]+0x78,"I",val4),(FIELDS[0x34]+0xa,"H",val5),
                    (FIELDS[0]+0x13c,"I",main_row),(FIELDS[0]+0x634,"I",alt_row),
                    (FIELDS[0]+0x640,"I",setting),(CFG+0xd6,"B",color),(GATE+0x98,"B",gate)):
                vm.mem_write(addr,pack("<"+fmt,value))
            for i,reg in enumerate(R):
                vm.reg_write(reg,(OBJ,INPUT)[i] if i<2 else 0x53000000+i)
            vm.reg_write(arm.UC_ARM_REG_SP, STACK)
            calls,writes,table_reads,override_hits = [],[],[],[]
            vm.emu_start(OWNER|1,STOP,count=1000)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP
            assert vm.reg_read(arm.UC_ARM_REG_SP)==STACK-56
            assert [row[0] for row in calls]==[PREP,COPY,COPY,TAIL]
            assert calls[0][1:]==(OBJ,INPUT+0x748,WORK)
            assert calls[1][1:]==(WORK+0x64e,INPUT+0x748+0xee,56)
            assert calls[2][1:]==(WORK+0x686,INPUT+0x748+0x126,56)
            assert calls[3][1:3]==(OBJ,WORK)
            lane = int(marker not in (0,4))
            table,row = (ALTERNATE,alt_row) if alt_row else (NORMAL,main_row)
            base=table+2*row
            wanted_reads=[(base+lane,1),(base+lane,1),(base,1)]
            selected,first=raw[base+lane-BASE],raw[base-BASE]
            typed=[(0x6db,1,val1),(0x6c2,1,source[0]),(0x6be,2,val2),
                   (0x6c4,1,lane),(0x643,1,color),(0x6d1,1,val3&255),
                   (0x6d4,4,val4),(0x644,2,val5),(0x639,1,selected),
                   (0x637,1,selected),(0x638,1,first)]
            take_override = gate==0 and lane==1 and setting==2
            if take_override:
                wanted_reads += [(OVERRIDE_ROWS+5,1),(OVERRIDE_ROWS+4,1)]
                typed += [(0x639,1,raw[OVERRIDE_ROWS+5-BASE]),(0x637,1,raw[OVERRIDE_ROWS+5-BASE]),
                          (0x638,1,raw[OVERRIDE_ROWS+4-BASE])]
            assert bool(override_hits)==take_override and table_reads==wanted_reads
            assert writes[-len(typed):]==typed
            before=writes[:-len(typed)]
            assert all(0x64e<=off<off+width<=0x6be for off,width,_ in before)
            expected=bytearray([0xa5])*0x700
            expected[0x64e:0x686]=source[0xee:0x126]
            expected[0x686:0x6be]=source[0x126:0x15e]
            for off,width,value in typed:
                expected[off:off+width]=value.to_bytes(width,"little")
            assert vm.mem_read(WORK,len(expected))==expected
            name=("alternate" if alt_row else "normal")+("_override" if take_override else "")
            outcomes[name]+=1
            digest.update(json.dumps([main_row,alt_row,marker,gate,setting,table_reads,typed]).encode())
    print(json.dumps(dict(stock=FW,index=INDEX_SHA,unicorn=uc.__version__,stop=hex(STOP),
                          cases=sum(outcomes.values()),outcomes=outcomes,case_sha256=digest.hexdigest()),indent=2))


if __name__=="__main__":
    main(*sys.argv[1:])
```

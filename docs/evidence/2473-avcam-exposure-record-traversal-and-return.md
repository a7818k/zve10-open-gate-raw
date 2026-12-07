# E2473 — Exposure compensation record traversal and return

The exposure record owner retains **DECOMPILED**. The original 1,228-byte owner at `0x63ba4c04` returned normally to the photographic caller in 28 configured prepared-record fixtures per extract. Four further cases per extract used the packaged configuration and stopped after the exposure publication loop. Together the 32 cases exercised 256 visits and 128 checked publications per extract. The two extractions of the same stock build produced identical receipts.

## Original operation

The corrected index gives `0x63b95b3a → 0x63ba50d0` and `0x63ba51c2 → 0x63ba4c04`. Replay starts on the real BL at `0x63ba51c2` with prepared registers and stack arguments. It executes the owner from its prologue. A fixture source with an empty selection mask leaves queries in the prepared records. The owner initializes its state fields, then visits eight records in order at stride `0x24`, from `0x63ba4f6c` to `0x63ba4f98`.

- A status byte other than 1 skips the publication. Fixtures represent inactive status with 0.
- If either configuration halfword at `+0x24/+0x26` is zero, the owner writes byte 255 at record `+0x11`.
- Otherwise the BL at `0x63ba4f8e` passes the record's u16 at `+0x0e`, the two halfwords, the configuration byte at `+0x28`, and 255 to the native rounded scalar. The result is published at `0x63ba4f92`. The oracle applies lower-endpoint precedence, upper saturation and half-up rounding of the interior weighted average. Fixtures cover ordered, equal and reversed knots, zero in either position, constant ordinates, threshold neighbors and the u16 maximum.

The packaged pointer from `0x645a450c` targets `0x6442fd48`. Its three curve fields are zero in the extracted image, so only bypass and skip were observed with packaged configuration bytes. Device-initialized values remain unknown. Configured fixtures alter only five curve bytes and two tail coefficients in emulator memory. The tail uses a prepared scale of 1, subtracts 6 from active records' `+0x1a` field initialized to 300 and preserves the published bytes. The verifier checks the original return to `0x63ba51c6`, SP, all eight callee-saved registers, ordered publications, scalar arguments and the resulting data buffer. The full caller and its live producers were outside this replay. The packaged configuration cases deliberately stop at `0x63ba4f9a`, before tail effects.

## Boundaries and accounting

Active producer entries, record allocation or matching, other tail states including record clearing, and subsequent caller publication remain open. The fixture getter and subtraction clamp execute native instructions inside the limited numerical path. They and the alternate upper clamp have no separate exact or odd fixed key in the corrected index. The other E2471 interpolation owners retain their earlier window evidence.

**Field correction.** The previous revision attributed the downstream average to the halfword at `+0x1a`. The caller passes the same record base from r6 in r3 to `0x63ba4c04` and then in r0 to `0x63ba4ad8`. The downstream loop selects records with status byte 1, loads a **32-bit word at +0x14** at `0x63ba4af8` and advances the record pointer by 0x24. The preceding exposure tail updates a **16-bit field at +0x1a**. The writer of the averaged word remains open in this replay. The 144-byte aggregate already carries an E6023 SPEC_READY upgrade. [E6023 grade ledger](../avcam-map/s4-band-upgrades-9.jsonl#L29)

The corrected index has one 1,228-byte row at the owner and no odd-address alias. Both `dcb07874` and `2ed05404` retain the historical DECOMPILED grade. The loops and prepared normal return yield zero new credits. The longest case took 1,443 instructions under a cap of 5,000. The first attempted replay stopped at the tail getter, which the completed replay executes from the stock image.

## Reproduction

Save the Python fence as `exposure_records.py` under a temporary directory named by `PACKET`. Place the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in the same directory. From the repository root, use assertion-enabled Python with Unicorn 2.1.4 and Capstone 5.0.7. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The loader maps them at `0x635c6000`. The full corrected index has logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/exposure_records.py" "$IMAGE_A" "$INDEX" > "$PACKET/2473-a.json"
python -B "$PACKET/exposure_records.py" "$IMAGE_B" "$INDEX" > "$PACKET/2473-b.json"
cmp "$PACKET/2473-a.json" "$PACKET/2473-b.json"
```

The two JSON receipts have SHA-256 `266abd543354bf9acf3e276f6e2cd92363cef97288e71baa55c05594dbb9f172`.

## exposure_records.py

```python
"""Execute the original caller BL and complete callee in the prepared-record domain."""
from hashlib import sha256
from pathlib import Path
import capstone
import unicorn
import itertools
import json
import sqlite3
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ, UC_PROT_READ, UC_PROT_EXEC
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
SITE = 0x63ba51c2
OWNER = 0x63ba4c04
STOP = SITE + 4
CONFIG = 0x6442fd48
GOT = 0x645a450c
DATA = 0x22000000
RECORD = DATA + 0x100
FLAGS = DATA + 0x300
INPUT = DATA + 0x1000
SP = DATA + 0x3800
QUERIES = (0, 100, 101, 151, 199, 200, 201, 65535)
CODE = ((SITE, STOP), (OWNER, 0x63ba50c6), (0x63db833e, 0x63db8372),
        (0x635d9da0, 0x635da034), (0x638a5b70, 0x638a5b78), (0x63d901de, 0x63d901e6))

def reg(name):
    return getattr(arm, 'UC_ARM_REG_' + name.upper())

def expected(x, lo, hi, low):
    if not lo or not hi or x >= hi and x > lo:
        return 255
    if x <= lo:
        return low
    span = hi - lo
    return (2 * (low * (hi - x) + 255 * (x - lo)) + span) // (2 * span)

def run(raw, mask, knots, fixture):
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    pages = {p for first, last in CODE for p in range(first & ~4095, last, 4096)}
    pages.update((CONFIG & ~4095, GOT & ~4095, 0x6448f000))
    for page in pages:
        vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(page, raw[page-BASE:page-BASE+4096])
    assert struct.unpack('<I', vm.mem_read(GOT, 4))[0] == CONFIG
    if fixture:
        vm.mem_write(CONFIG + 0x24, struct.pack('<HHB', *knots))
        vm.mem_write(CONFIG + 0x2a, b'\x02')
        vm.mem_write(CONFIG + 0x47, b'\x03')
    lo, hi, low = knots if fixture else struct.unpack_from('<HHB', raw, CONFIG-BASE+0x24)
    vm.mem_map(DATA, 0x4000)
    initial = bytearray(0x2000)
    wanted = initial.copy()
    loop_writes, visits = [], []
    for i, x in enumerate(QUERIES):
        off = RECORD - DATA + i * 0x24
        active = int(bool(mask & (1 << i)))
        initial[off:off+0x24] = bytes([0x5a]) * 0x24
        initial[off:off+3] = bytes((active, 1, 1))
        struct.pack_into('<H', initial, off + 0xe, x)
        struct.pack_into('<H', initial, off + 0x1a, 300)
        wanted[off:off+0x24] = initial[off:off+0x24]
        for field in (1, 2, 0x18):
            wanted[off+field] = 0
        if active:
            value = expected(x, lo, hi, low)
            wanted[off+0x11] = value
            loop_writes.append((DATA+off+0x11, 1, value))
            if fixture:
                struct.pack_into('<H', wanted, off+0x1a, 294)
        wanted[FLAGS-DATA+i] = 11 * active
    vm.mem_write(DATA, bytes(initial))
    vm.mem_write(SP, struct.pack('<IIIII', FLAGS, 0, 0, 0, 1))
    registers = {'r0': 1, 'r1': 1, 'r2': INPUT, 'r3': RECORD, 'sp': SP}
    saved = {f'r{i}':0x12340000+i for i in range(4,12)}
    for name,value in (registers | saved).items():
        vm.reg_write(reg(name),value)
    seen, stores, calls = [], [], []
    def instruction(_, pc, size, __):
        assert any(lo <= pc and pc + size <= hi for lo,hi in CODE), hex(pc)
        seen.append(pc)
        if pc == 0x63ba4f6c:
            visits.append(vm.reg_read(reg('r7')))
        if pc == 0x63db833e:
            assert vm.reg_read(reg('lr')) == 0x63ba4f93
            calls.append(tuple(vm.reg_read(reg(f'r{i}')) for i in range(4)) +
                         struct.unpack('<I', vm.mem_read(vm.reg_read(reg('sp')), 4)))
    def write(_, access, address, size, value, __):
        assert RECORD <= address and address + size <= RECORD + 0x120 or (
            FLAGS <= address and address + size <= FLAGS + 8) or (
            SP-0x200 <= address and address + size <= SP+0x14), hex(address)
        if RECORD <= address < RECORD+0x120 and (address-RECORD)%0x24 == 0x11:
            stores.append((address,size,value))
    vm.hook_add(UC_HOOK_CODE, instruction)
    vm.hook_add(UC_HOOK_MEM_WRITE, write)
    stop = STOP if fixture else 0x63ba4f9a
    def read(_, access, address, size, value, __):
        assert any(lo <= address and address+size <= hi for lo,hi in (
            (RECORD, RECORD+0x120), (INPUT, INPUT+0xaf6), (SP-0x200, SP+0x14),
            (CONFIG,CONFIG+0x48),(GOT,GOT+4),(0x63ba50c8,0x63ba50d0),
            (0x638a5b78,0x638a5b7c),(0x6448f9a6,0x6448f9a7),
        )), hex(address)
    vm.hook_add(UC_HOOK_MEM_READ, read)
    try:
        vm.emu_start(SITE | 1, stop, count=5000)
    except Exception as error:
        raise RuntimeError(hex(vm.reg_read(reg("pc"))), [hex(pc) for pc in seen[-8:]]) from error
    assert vm.reg_read(reg('pc')) == stop
    if fixture:
        assert vm.reg_read(reg('sp')) == SP
        assert all(vm.reg_read(reg(k)) == v for k,v in saved.items())
    assert visits == [RECORD+i*0x24 for i in range(8)]
    assert stores == loop_writes
    assert vm.mem_read(DATA,len(wanted)) == wanted
    assert calls == [(x,lo,hi,low,255) for i,x in enumerate(QUERIES)
                     if lo and hi and mask & (1 << i)]
    return dict(stop=hex(stop), configuration='fixture' if fixture else 'packaged', knots=[lo,hi,low], mask=mask, instructions=len(seen),
                publications=stores, scalar_arguments=calls, path_sha256=sha256(json.dumps(seen).encode()).hexdigest())

def main(image, index):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    assert unicorn.__version__ == "2.1.4"
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    assert capstone.__version__ == "5.0.7"
    thumb = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    # Pin the two caller arguments and the distinct field access widths.
    for site, operation, operands in (
        (0x63ba51bc, "mov", "r3, r6"),
        (0x63ba51c2, "bl", "#0x63ba4c04"),
        (0x63ba51c6, "mov", "r0, r6"),
        (0x63ba51ce, "bl", "#0x63ba4ad8"),
        (0x63ba4af8, "ldr", "r1, [r0, #0x14]"),
        (0x63ba4b0c, "adds", "r0, #0x24"),
        (0x63ba503c, "strh", "r0, [r6, #0x1a]"),
    ):
        instruction = next(thumb.disasm(raw[site-BASE:site-BASE+4], site, count=1))
        assert (instruction.mnemonic, instruction.op_str) == (operation, operands)
    identity = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size from function where va in (?,?)',
                          (OWNER,OWNER|1)).fetchall() == [(OWNER,1228)]
        for site, caller, callee in [(SITE,0x63ba50d0,OWNER),
                                    (0x63b95b3a,0x63b914e4,0x63ba50d0),
                                    (0x63ba4f8e,OWNER,0x63db833e)]:
            assert db.execute('select caller_va,callee_va from call_edge where site_va=?',
                              (site,)).fetchall() == [(caller,callee)]
    cases = [run(raw, mask, knots, knots is not None)
             for mask,knots in itertools.product((0,0x55,0xaa,0xff),
                 (None,(0,200,7),(100,0,7),(100,200,7),(100,100,128),(200,100,128),
                  (100,200,255),(1,65535,0)))]
    print(json.dumps(dict(index=identity,image=IMAGE_SHA256,cases=cases),indent=2))

if __name__ == '__main__':
    main(*sys.argv[1:])
```

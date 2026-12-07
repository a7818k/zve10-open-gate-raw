# E2455 — Two-plane optical distortion grid interpolation

The stock ILCE-6400 v2.00 optical grid generator at `0x63885560` has a branch that interpolates two signed coefficient grids from adjacent slabs. Its original argument setup at `0x63885628` calls the numerical routine at `0x63d1b13c` via BL `0x6388562e`. The replay starts at `0x63885606`, exercises the stock gates and argument setup, follows that BL and observes the original return at `0x63885632`. The parent stack control, positive knot coordinates, slab data and destinations are prepared fixtures. The position and provenance of the caller gate and attenuation fields come from stock literal and pointer checks.

## Numerical contract

The native child reads its knot count at input +0x0c, byte-knot pointer at +0x10, and unsigned Q7 query at +0x3c. The field at +0x14 selects a record whose +8 pointer names the coefficient slab base. Each slab is 324 bytes and holds two consecutive 81-element planes of signed halfwords. The first plane starts at +0 and the second at +0xa2. The two output pointers come from the original caller's r5 and r6.

For increasing byte knots, multiply each knot by 128 to compare it with the query. A query below the first or at/above the last knot selects the corresponding endpoint slab twice with weight zero. Otherwise the child uses the adjacent lower and higher slabs, and computes a Q16 weight as the nearest unsigned quotient of `65536 × (query − lower_knot) / (higher_knot − lower_knot)`, with half ties up. For every cell, the output is `lower_cell + floor((higher_cell − lower_cell) × weight / 65536)` on the tested signed ranges. Each plane is written in row order as nine rows of nine halfwords at output +0x18 with a 22-byte row stride. The border contents and all other destination bytes remain intact.

The original attenuation reader takes a signed halfword at `0x6431698a` or, when it is zero, a signed fallback halfword at `0x64316784`. If control byte +6 and the resolved attenuation are both nonzero, a separate pass multiplies each interpolated halfword by `16384 − attenuation` and takes the arithmetic shift right by 14. The fixtures cover disabled scaling, enabled scaling with zero attenuation, a primary Q14 value of 1024, a fallback value of 4096, and primary precedence when both fields are populated. The packaged reset-state values of both fields are zero. The nonzero values are staged in the emulator to exercise the existing stock reader and scaler.

The full-scale fixtures include adjacent signed halfword extremes, negative Q14 attenuation and a positive attenuation above unity. The stock multiply retains the low word. In interpolation, losing an entire power-of-two word before shifting by 16 changes the intermediate result by a multiple of 65,536. The halfword store therefore preserves the mathematical result modulo 65,536. The scaling pass loads that stored halfword as signed and also stores the low 16 bits of its result. These fixtures observe 1,104 interpolation products outside signed-word range and 1,294 scaled results outside signed-halfword range. The private coefficients establish the arithmetic at these limits. Their use in packaged lens profiles remains open.

## Results and grade

Each of two independent stock extractions gives 288 native child returns, 93,312 ordered coefficient halfword reads, 46,656 interpolation stores, and 26,244 subsequent attenuation stores. The corpus checks two strictly increasing four-knot layouts, three signed slab surfaces, endpoints and fractional query positions including the first query just below the first knot. The oracle verifies the width, address and value of each destination write, all coefficient read addresses, the complete shared destination page, untouched input bytes, the original SP and preserved registers. All 125 child instructions and both edges of all seven local conditional branches execute. Entry, 402-byte corrected index row and body span coincide. The executable body SHA-256 is `d27e0d0cb0a9874c412b9eed20c1241a20d1cf5d8d5c6e4fe4aa233fc9f6081b`.

The exact S9R key `0x63d1b13c` advances from DECOMPILED to SPEC_READY for the verified local coefficient contract. Both `2ed05404` and `65ef8e79` give it the same E7020 grade at line 1843 of `linked-decompiled-functions-4.jsonl`. Its other exact-address ledger occurrence is as a dependency of parent `0x63885560`. Both pins retain DECOMPILED for the 1,120-byte producer and its 172-byte caller `0x6388e1b4`, and for the alternate 878-byte child `0x638851b0`. That alternate branch uses different coefficient sources and arithmetic, including a separate mode path at `0x63885294`.

The packaged lens-file source of the slabs, the physical meaning of the knot axis, and the alternate child’s numerical contract remain open. The replay ends at the child’s original return site. The parents’ subsequent execution, downstream expansion of the verified interiors, and end-to-end equivalence with the prepared E2448 coordinate-warp grids remain outside this evidence.

## Reproduction

Save the accompanying verifier as `replay2455.py` in a temporary directory designated by `PACKET`. Save the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) next to it. Use assertion-enabled Python, Capstone 5.0.7 and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to two independently extracted ILCE-6400 v2.00 stock ORIL files. Each is 16,674,456 bytes, loaded at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-row SQLite index has logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. The shared verifier authenticates its schema and rows while allowing the stock extraction path to differ. Set `INDEX` to an existing corrected index, or build it from the repository root as shown.

```sh
# Run these two lines only when building INDEX.
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/replay2455.py" "$IMAGE_A" "$INDEX" > "$PACKET/receipt-a.json"
python -B "$PACKET/replay2455.py" "$IMAGE_B" "$INDEX" > "$PACKET/receipt-b.json"
cmp "$PACKET/receipt-a.json" "$PACKET/receipt-b.json"
shasum -a 256 "$PACKET/receipt-a.json"
```

The two byte-identical receipts have SHA-256 `732d452f563771a663b808aca35248aeb1f9a0096bb9d67a1c540170254415ba`.

## replay2455.py

```python
"""Verify stock two-plane optical grid interpolation through its original caller."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into
import sys

import capstone
import unicorn as u
from unicorn import arm_const as a

from index_identity import verify_index

BASE = 0x635C6000
IMAGE_SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
START, CALL, STOP = 0x63885606, 0x6388562E, 0x63885632
KEY, END = 0x63D1B13C, 0x63D1B2CE
PRIMARY, FALLBACK, FLAG = 0x6431698A, 0x64316784, 0x6441B1BB
STACK, DATA, OUTPUT = 0x25000000, 0x25001000, 0x25002000
OBJECT, KNOTS, SLABS = DATA+0x40, DATA+0x80, DATA+0x100
SP = STACK+0x800
DEST_A, DEST_B = OUTPUT+0x40, OUTPUT+0x240
CODE = (
    (START, STOP), (KEY, END), (0x63D1B0D6, KEY),
    (0x63887E54, 0x63887E6C), (0x635D9B28, 0x635DA022),
)
BRANCHES = (0x63D1B268, 0x63D1B27A, 0x63D1B284, 0x63D1B286,
            0x63D1B2B2, 0x63D1B2B6, 0x63D1B2C6)
REG = tuple(getattr(a, f'UC_ARM_REG_R{i}') for i in range(13))


def bracket(knots, query):
    phases = [knot*128 for knot in knots]
    if query < phases[0]:
        return 0, 0, 0
    if query >= phases[-1]:
        last = len(phases)-1
        return last, last, 0
    higher = next(i for i, phase in enumerate(phases) if phase > query)
    lower = higher-1
    span = phases[higher]-phases[lower]
    weight = ((query-phases[lower])*65536 + span//2)//span
    return lower, higher, weight


def verify(image_file, index_file):
    image = Path(image_file).read_bytes()
    index = Path(index_file).resolve()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA
    index_digest = verify_index(index)

    def stock(address, size):
        assert BASE <= address and address+size <= BASE+len(image)
        return image[address-BASE:address-BASE+size]

    with sqlite3.connect(f'{index.as_uri()}?mode=ro', uri=True) as db:
        assert db.execute('select count(*) from function').fetchone() == (58144,)
        for key, size in ((0x6388E1B4,172), (0x63885560,1120), (0x638851B0,878), (KEY,402)):
            assert db.execute('select size,region,origins from function where va=?', (key,)).fetchall() == [(size,'code','prologue')]
        assert db.execute('select site_va,caller_va,kind from call_edge where callee_va=?', (KEY,)).fetchall() == [(CALL,0x63885560,'bl')]
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    local = {ins.address for ins in md.disasm(stock(KEY, END-KEY), KEY)}
    assert len(local) == 125
    assert [(ins.mnemonic,ins.op_str) for ins in md.disasm(stock(CALL,4),CALL)] == [('bl',f'#{KEY:#x}')]
    assert stock(0x645AAE60, 4) == pack('<I', PRIMARY-0x16)
    assert stock(0x645A5DE4, 4) == pack('<I', FALLBACK-0x18)
    assert stock(0x645A965C, 4) == pack('<I', FLAG-3)
    assert stock(FLAG,1) == b'\0'
    assert stock(PRIMARY,2) == stock(FALLBACK,2) == b'\0\0'

    emu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {pc & ~0xFFF for lo,hi in CODE for pc in (lo,hi-1)}
    stock_inputs = {FLAG, PRIMARY, FALLBACK, 0x645AAE60, 0x645A5DE4}
    executable_pages = set(pages)
    pages.update(address & ~0xFFF for address in stock_inputs)
    for page in sorted(pages):
        perm = u.UC_PROT_READ | (u.UC_PROT_EXEC if page in executable_pages else 0)
        emu.mem_map(page, 4096, perm)
        emu.mem_write(page, stock(page, 4096))
    for page in (STACK, DATA, OUTPUT):
        emu.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_WRITE if page != DATA else 0))
    pcs, reads, writes, globals_read = [], [], [], []
    branches, coverage = set(), set()
    counts = Counter()
    output_hash = sha256()

    def step(_, pc, width, __):
        assert any(lo <= pc and pc+width <= hi for lo, hi in CODE), hex(pc)
        pcs.append(pc)

    def access(_, kind, address, width, value, __):
        is_read = kind == u.UC_MEM_READ
        if STACK <= address and address+width <= STACK+4096:
            assert SP-0x80 <= address and address+width <= SP+0x70
        elif DATA <= address and address+width <= DATA+4096:
            assert is_read
            if SLABS <= address:
                reads.append((address,width))
            else:
                assert (address,width) in {
                    (OBJECT+8,4), *((KNOTS+i,1) for i in range(4))
                }
        elif OUTPUT <= address and address+width <= OUTPUT+4096:
            assert width == 2
            if not is_read:
                writes.append((address,width,value & 0xFFFF))
        else:
            assert is_read and (
                (address,width) in {(FLAG,1),(PRIMARY,2),(FALLBACK,2),(0x645AAE60,4),(0x645A5DE4,4),
                                    (0x63887E6C,4),(0x63887E70,4),(0x63887E74,4)}
                or any(lo<=address and address+width<=hi for lo,hi in CODE)
            ), (hex(address),width)
            if address in (FLAG,PRIMARY,FALLBACK):
                globals_read.append((address,width))

    emu.hook_add(u.UC_HOOK_CODE,step)
    emu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,access)
    fixture_knots = ((18,41,95,160), (9,10,32,220))
    ordinary = ((0,0,0),(0,1024,0),(1,0,0),(1,1024,0),(1,0,4096),(1,1024,4096))
    usual = product(fixture_knots, (0,1), ordinary)
    full_scale = product(fixture_knots, (2,), ((0,0,0),(1,1024,0),(1,-2048,0),(1,0,32767)))
    for knots, variation, optional in (*usual, *full_scale):
        enabled,primary,fallback = optional
        emu.mem_write(PRIMARY,pack('<h',primary))
        emu.mem_write(FALLBACK,pack('<h',fallback))
        slabs = [[[(((-1)**(x+y+axis+variation)) * (29+5*x+13*y) +
                    (entry-1)*((x-y)*7 + (axis+1)*29 + variation*31))
                   for y in range(9) for x in range(9)] for axis in range(2)] for entry in range(4)]
        if variation == 2:
            levels = (-32768, 32767, -32767, 32766, -1, 0, 1)
            slabs = [[[levels[(cell + 3*axis + entry) % len(levels)]
                       for cell in range(81)] for axis in range(2)] for entry in range(4)]
        nested = bytearray(b'\xD3'*4096)
        pack_into('<I',nested,OBJECT-DATA+8,SLABS)
        nested[KNOTS-DATA:KNOTS-DATA+4] = bytes(knots)
        pack_into('<648h',nested,SLABS-DATA,*(v for slab in slabs for plane in slab for v in plane))
        emu.mem_write(DATA,bytes(nested))
        queries = (128*knots[0]-1, 128*knots[0], 128*knots[0]+1,
                   64*(knots[0]+knots[1]), 128*knots[1], 128*knots[2]-1,
                   64*(knots[2]+knots[3])+3, 128*knots[-1], 128*knots[-1]+63)
        for query in sorted(set(queries)):
            pcs.clear()
            writes.clear()
            reads.clear()
            globals_read.clear()
            emu.mem_write(OUTPUT,b'\xA7'*4096)
            stack = bytearray(b'\xD9'*4096)
            control = SP+0x30-STACK
            stack[control:control+0x40] = bytes(0x40)
            stack[control+1] = 1
            stack[control+6] = enabled
            stack[control+0xC] = len(knots)
            pack_into('<2I',stack,control+0x10,KNOTS,OBJECT)
            pack_into('<H',stack,control+0x3C,query)
            emu.mem_write(STACK,bytes(stack))
            emu.reg_write(a.UC_ARM_REG_CPSR,0x30)
            seed = {register: 0x37000000+i for i,register in enumerate(REG)}
            seed.update({REG[5]:DEST_A, REG[6]:DEST_B, REG[11]:FLAG-3})
            for register,value in seed.items():
                emu.reg_write(register,value)
            emu.reg_write(a.UC_ARM_REG_SP,SP)
            emu.emu_start(START | 1, STOP, count=12000)
            assert emu.reg_read(a.UC_ARM_REG_PC) == STOP, (query,pcs[-12:])
            assert emu.reg_read(a.UC_ARM_REG_SP) == SP
            assert all(emu.reg_read(reg) == seed[reg] for reg in REG[4:12])
            assert pcs.count(CALL) == pcs.count(KEY) == 1
            coverage.update(local.intersection(pcs))
            branches.update((pc,nxt) for pc,nxt in zip(pcs,pcs[1:]) if pc in BRANCHES)

            low,high,weight = bracket(knots,query)
            attenuation = primary or fallback
            scale = 16384-attenuation
            expected_reads, interpolated, rescaled = [], [], []
            output = bytearray(b'\xA7'*4096)
            for axis, destination in enumerate((DEST_A, DEST_B)):
                for cell,(lower,higher) in enumerate(zip(slabs[low][axis],slabs[high][axis],strict=True)):
                    expected_reads.extend(((SLABS+0x144*low+0xA2*axis+2*cell,2),
                                           (SLABS+0x144*high+0xA2*axis+2*cell,2)))
                    value = lower+((higher-lower)*weight//65536)
                    if variation == 2 and abs((higher-lower)*weight) > 0x7fffffff:
                        counts['wide_interpolation_products'] += 1
                    address = destination+0x18+2*(11*(cell//9)+cell%9)
                    interpolated.append((address,2,value & 0xFFFF))
                    if enabled and attenuation:
                        value = value*scale//16384
                        rescaled.append((address,2,value & 0xFFFF))
                    if value < -32768 or value > 32767:
                        counts['rescaled_halfword_wraps'] += 1
                    pack_into('<H',output,address-OUTPUT,value & 0xFFFF)
            assert reads == expected_reads, (reads[:4],expected_reads[:4])
            assert writes == interpolated+rescaled, (query, optional)
            assert globals_read == [(FLAG,1),(PRIMARY,2)]+([(FALLBACK,2)] if not primary else [])
            assert emu.reg_read(REG[0]) == ((scale if enabled and attenuation else attenuation) & 0xffffffff)
            assert bytes(emu.mem_read(OUTPUT,4096)) == output
            assert bytes(emu.mem_read(DATA,4096)) == nested
            assert bytes(emu.mem_read(SP,0x70)) == stack[SP-STACK:SP-STACK+0x70]
            output_hash.update(output)
            counts['returns'] += 1
            counts['interpolated_halfwords'] += len(interpolated)
            counts['rescaled_halfwords'] += len(rescaled)
            counts['coefficient_halfword_reads'] += len(reads)
            counts['phase_below_first' if query < 128*knots[0] else
                   'phase_at_or_above_last' if query >= 128*knots[-1] else 'phase_between_knots'] += 1

    assert counts['wide_interpolation_products'] > 0 and counts['rescaled_halfword_wraps'] > 0
    assert coverage == local, [hex(pc) for pc in sorted(local-coverage)]
    assert len(branches) == 14, sorted(branches)
    return {
        'image_sha256':IMAGE_SHA, 'index_logical_sha256':index_digest,
        'body_sha256':sha256(stock(KEY,END-KEY)).hexdigest(),
        'caller_bl':hex(CALL), 'local_instruction_count':len(coverage),
        'local_branch_edges':len(branches), 'output_sha256':output_hash.hexdigest(), **counts,
    }


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Run with Python assertions enabled')
    if len(sys.argv) != 3:
        raise SystemExit('Usage: python replay2455.py IMAGE INDEX')
    print(json.dumps(verify(*sys.argv[1:]),indent=2,sort_keys=True))
```

# E2536 — Noise-reduction profiles, repeated knots and fixed-bank outputs

[E2453](2453-avcam-yc-noise-reduction-coefficient-interpolation.md) gave the 616-byte fixed S9R entry `0x6397cfdc` its DECOMPILED grade. It produces twenty-six ordered writes to a 36-byte noise-reduction coefficient record. [E2465](2465-avcam-yc-noise-reduction-profile-producers.md) traces ordinary request fields at its two photographic call sites. [E2468](2468-avcam-zero-key-noise-reduction-curve-selection.md) verifies zero keys and [E2514](2514-avcam-yc-byte-and-halfword-calibration-interpolators.md) identifies the signed 32-bit multiply-add and halfword narrowing in its interpolation child.

In profiles 2, 4 and 7 the owner reads only the 32-bit profile at source +0x5c. It copies fields from the fixed bank and returns the address of the initialized stack work record in r0. High-word patterns in the two selector fields and changes in the key leave the output identical. Those ignored-field patterns are direct input tests. The prepared profile-7 caller window uses the same fixed numerical route. The historical producer replay documents its ordinary supplied selector values.

In profiles 0, 1, 3, 5 and 6 the owner reads the profile word, key halfword at +0x70, detail word at +0x9c and pair word at +0x98, in that order. The pair selector is 0 or 1 and the detail selector is 0, 1 or 2. Two eleven-knot curves supply the halfwords at destination +0x20 and +0x22. The second value is returned in r0. All other published fields and the two independent selector tables are checked against the supplied calibration bytes.

For nondecreasing knots the bracket advances past entries equal to the key. For nonincreasing knots with distinct end values it advances only past entries strictly greater than the key. Thus equality selects the last tied ordinate in the former ordering and the first tied ordinate in the latter. At key 300 the repeated-knot fixtures produce (4,286, 7,876) in ascending order and (4,963, 7,067) in descending order. An all-300 axis selects the last pair, (7,671, 3,831). The stock reset rows and a wide signed-arithmetic fixture are included. The verifier uses binary search and a signed-word numerical oracle independently of the original scan. The shared bracket was previously described in [E1840](1840-avcam-yc-color-interpolation-bracket.md).

Each extraction produced 3,042 direct returns, 234 returns through the profile-7 caller and 2,808 through the other caller. The two observer profiles agree on the complete record in all 6,084 cases. The observed runs also check the ordered store widths, source-read widths and native path. All 174 instructions in the ordinary paths executed. Of the 216 starts in the 586-byte native body, 42 are in the three invalid-input diagnostic blocks. Profiles 0–7 are partitioned by the two masks 0x94 and 0x6b. A valid profile reaches one of those groups. The two remaining diagnostics require a detail selector outside 0–2 or a pair selector outside 0–1 on the interpolated route. These facts account for the four untaken outcomes among the eight conditional branches.

The one existing CalcSk row advances to SPEC_READY for valid disjoint records, the ordinary profile and selector domain and monotonic unsigned calibration knots, including repeated knots. Physical calibration, complete upstream producer execution and the diagnostic routes remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in noise_profiles; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `noise_profiles.py` | `2081c58f76af26d0c7c533b4fd65e565a179b01baf595527e507168a82132587` |

## noise_profiles.py

```python
"""Verify the stock CalcSk noise coefficient record on valid photographic requests."""
from bisect import bisect_left, bisect_right
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY, END = 0x6397cfdc, 0x6397d226
FIXED, AXIS, CURVE = 0x64338b70, 0x64332340 + 0x3a, 0x64336658
STARTS = (ENTRY, 0x6397ec9a, 0x6397f1ea)
STOPS = (0x22009000, 0x6397eca4, 0x6397f1f6)
SP, SRC, DEST = 0x22000800, 0x220020a0, 0x220040a0
REG = [getattr(arm, 'UC_ARM_REG_R' + str(i)) for i in range(13)]
BODY_BYTES = (12, 13, 14, 15, 16, 17, 18, 19, 0, 1, 2)
BODY_WORDS = (4, 6, 8, 10, 24, 26)
EXCLUDED = ((0x6397d080, 0x6397d08e), (0x6397d0ca, 0x6397d0da), (0x6397d1e4, 0x6397d220))
PAGE = bytes([0xab]) * 4096


def predict(knots, values, key):
    # For equal knots use the original table order when applying the strict comparison.
    ascending = knots[0] <= knots[-1]
    index = bisect_right(knots, key) if ascending else bisect_left(tuple(-x for x in knots), -key)
    if index in (0, len(knots)):
        return values[0 if index == 0 else -1], index
    low, high = (index-1, index) if ascending else (index, index-1)
    span, distance = knots[high] - knots[low], key - knots[low]
    assert 0 < span <= 65535 and 0 <= distance < span
    delta = values[high] - values[low]
    numerator = distance * delta + ((span // 2) if delta >= 0 else -(span // 2))
    signed = (numerator + 2**31) % 2**32 - 2**31
    step = (abs(signed) // span) * (-1 if signed < 0 else 1)
    return (values[low] + step) & 65535, index


def field(record, offset, width):
    return int.from_bytes(record[offset:offset+width], 'little')


def model(profile, detail, pair, key, fixed, knots, curve):
    def fields(record, sources):
        return [(d, n, field(record, s, n)) for d, n, s in sources]
    if profile in (2, 4, 7):
        order = (21, 20, 22, *BODY_BYTES)
        source = [(d, 1, 0x420+i) for i, d in enumerate(order)]
        source += [(d, 2, 0x432+2*i) for i, d in enumerate(BODY_WORDS)]
        source += [(28+i, 1, 0x42e+i) for i in range(4)]
        source += [(32, 2, 0x468), (34, 2, 0x46a)]
        return fields(fixed, source), SP-44, None
    values = [struct.unpack_from('<11H', curve, b) for b in (0x6e8, 0xb28)]
    (a, i), (b, j) = [predict(knots, row, key) for row in values]
    assert i == j
    source = [(d, 1, s+detail) for d, s in ((21, 0x4cf), (20, 0x4d2), (22, 0x4d5))]
    source += [(28+k, 1, 0x6e0+2*k-pair) for k in range(4)]
    source += [(d, 1, 0x6d4+k) for k, d in enumerate(BODY_BYTES)]
    source += [(d, 2, 0x96a+2*k) for k, d in enumerate(BODY_WORDS)]
    return [(32, 2, a), (34, 2, b), *fields(curve, source)], b, i


def replay(raw, observed, starts):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    mapped = set()
    for lo, hi in ((ENTRY, END+32), (STARTS[1], STOPS[1]), (STARTS[2], STOPS[2]),
                   (0x63948988, 0x63948a24), (0x63d40d10, 0x63d40daa),
                   (0x635d9da0, 0x635da034), (FIXED, FIXED+0x46c), (AXIS, AXIS+22),
                   (CURVE, CURVE+0xb3e), (0x645a6b04, 0x645a6b08),
                   (0x645aa864, 0x645aa868), (0x645a8eb8, 0x645a8ebc)):
        for page in range(lo & ~4095, ((hi-1) & ~4095)+4096, 4096):
            if page not in mapped:
                vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
                vm.mem_write(page, raw[page-BASE:page-BASE+4096])
                mapped.add(page)
    pages = tuple(x & ~4095 for x in (SP, SRC, DEST))
    for page in pages:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
    seen, branches, slots = set(), set(), set()
    counts = Counter()
    digest = sha256()
    examples = {}
    instruction_path = []
    writes, request_reads = [], []

    def step(uc, pc, size, data):
        if ENTRY <= pc < END:
            instruction_path.append(pc)
            assert pc in starts
        if pc == ENTRY:
            assert uc.reg_read(REG[0]) == destination and uc.reg_read(REG[1]) == request

    def memory(uc, access, addr, size, value, data):
        if access == u.UC_MEM_WRITE:
            if SP-128 <= addr and addr+size <= SP:
                return
            assert destination <= addr and addr+size <= destination+36
            writes.append((addr-destination, size, value))
        elif request <= addr and addr+size <= request+0xa0:
            request_reads.append((addr-request, size))

    if observed:
        vm.hook_add(u.UC_HOOK_CODE, step)
        vm.hook_add(u.UC_HOOK_MEM_WRITE | u.UC_HOOK_MEM_READ, memory)
    styles = {
        'reset': struct.unpack('<11H', raw[AXIS-BASE:AXIS-BASE+22]),
        'ascending': (17, 17, 150, 300, 300, 300, 750, 900, 1024, 65000, 65000),
        'descending': (65000, 65000, 1024, 900, 750, 600, 300, 300, 300, 17, 17),
        'constant': (300,) * 11,
        'wide': (0,) * 10 + (65535,),
    }
    for style, knots in styles.items():
        fixed = bytearray(raw[FIXED-BASE:FIXED-BASE+0x46c])
        curve = bytearray(raw[CURVE-BASE:CURVE-BASE+0xb3e])
        if style != 'reset':
            fixed[:] = bytes((i*73+11) % 256 for i in range(len(fixed)))
            curve[:] = bytes((i*43+29) % 256 for i in range(len(curve)))
            for addr, values in ((0x6e8, [901+677*i for i in range(11)]),
                                 (0xb28, [11921-809*i for i in range(11)])):
                if style == 'wide':
                    values = ([0]*10+[65535]) if addr == 0x6e8 else ([65535]*10+[0])
                struct.pack_into('<11H', curve, addr, *values)
        vm.mem_write(FIXED, bytes(fixed))
        vm.mem_write(CURVE, bytes(curve))
        vm.mem_write(AXIS, struct.pack('<11H', *knots))
        keys = sorted({0, 65535, 32767, 32768, 32769, 40000,
                       *(k+d for k in knots for d in (-1, 0, 1) if 0 <= k+d <= 65535)})
        for profile in range(8):
            fixed_route = profile in (2, 4, 7)
            choices = ((0xffffffff, 0x10000), (0x10000, 0xffffffff), (0, 0)) if fixed_route else (
                (0, 0), (0, 1), (1, 0), (1, 1), (2, 0), (2, 1))
            for detail, pair in choices:
                for key in keys:
                    # Reproduce the two ordinary caller domains from E2465.
                    for site in ((0, 1) if profile == 7 else (0, 2)):
                        request = (SRC, SP+4, SP+0xac)[site]
                        destination = (DEST, DEST, SP+0x6a)[site]
                        buf = bytearray((i*31+17) % 256 for i in range(0xa0))
                        for offset, fmt, value in ((0x5c, '<I', profile), (0x70, '<H', key),
                                                   (0x98, '<I', pair), (0x9c, '<I', detail)):
                            struct.pack_into(fmt, buf, offset, value)
                        expected, result, bracket = model(profile, detail, pair, key, fixed, knots, curve)
                        pages_expected = {p: bytearray(PAGE) for p in pages}
                        for p in pages:
                            vm.mem_write(p, PAGE)
                        vm.mem_write(request, bytes(buf))
                        reqpage, destpage = request & ~4095, destination & ~4095
                        pages_expected[reqpage][request-reqpage:request-reqpage+len(buf)] = buf
                        for off, width, val in expected:
                            pos = destination - destpage + off
                            pages_expected[destpage][pos:pos+width] = val.to_bytes(width,'little')
                        regs = [0x41230000+17*i for i in range(13)]
                        if site == 0:
                            regs[:2] = [destination, request]
                        if site == 1:
                            regs[4] = destination-0x66
                        for reg, val in zip(REG, regs):
                            vm.reg_write(reg, val)
                        vm.reg_write(arm.UC_ARM_REG_SP, SP)
                        vm.reg_write(arm.UC_ARM_REG_LR, STOPS[0] | 1)
                        instruction_path.clear()
                        request_reads.clear()
                        writes.clear()
                        vm.emu_start(STARTS[site] | 1, STOPS[site], count=768)
                        assert vm.reg_read(arm.UC_ARM_REG_PC) == STOPS[site]
                        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
                        assert [vm.reg_read(r) for r in REG[4:12]] == regs[4:12]
                        assert vm.reg_read(REG[0]) == result, (style, profile, key, result)
                        for page, data in pages_expected.items():
                            got = bytes(vm.mem_read(page, 4096))
                            if page == SP & ~4095:
                                assert got[:0x780] == data[:0x780] and got[0x800:] == data[0x800:]
                            else:
                                assert got == data
                        if observed:
                            assert writes == expected
                            assert request_reads == ([(0x5c,4)] if fixed_route else
                                [(0x5c,4), (0x70,2), (0x9c,4), (0x98,4)])
                            seen.update(instruction_path)
                            branches.update((a,b) for a,b in zip(instruction_path, instruction_path[1:]) if a in starts and starts[a])
                        counts[style] += 1
                        counts['entry'+str(site)] += 1
                        if bracket is not None:
                            slots.add((style, bracket))
                            if profile == 0 and key == 300 and detail == pair == 0:
                                examples[style] = [x[2] for x in expected[:2]]
                        digest.update(bytes(vm.mem_read(destination,36)))
        assert vm.mem_read(FIXED,len(fixed)) == fixed and vm.mem_read(CURVE,len(curve)) == curve
    outcome = {'cases':dict(counts), 'records':digest.hexdigest(),'equality_examples':examples,
               'table_indices':sorted(slots)}
    assert examples['ascending'] == [4286, 7876] and examples['descending'] == [4963, 7067]
    assert examples['constant'] == [7671, 3831]
    if observed:
        assert len(branches) == 12
        excluded = {a for a in starts if any(lo <= a < hi for lo,hi in EXCLUDED)}
        assert seen == set(starts)-excluded and len(seen)==174 and len(excluded)==42
        outcome['observed_pcs'] = len(seen)
        outcome['branch_successors'] = {hex(a):[hex(b) for b in sorted(y for x,y in branches if x==a)]
                                        for a in starts if starts[a]}
    return outcome


def verify(image,index):
    assert __debug__ and u.__version__=='2.1.4' and capstone.__version__=='5.0.7'
    raw=Path(image).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size from function where va in (?,?)',(ENTRY,ENTRY|1)).fetchall()==[(ENTRY,616)]
        assert db.execute('select site_va from call_edge where callee_va=? order by site_va',(ENTRY,)).fetchall()==[(STOPS[1]-4,),(STOPS[2]-4,)]
    decode = capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB)
    owner = raw[ENTRY-BASE:END-BASE]
    starts = {i.address:i.mnemonic in ('bhi.w','bne.w','beq.w','beq','cbnz','cbz','bne')
              for i in decode.disasm(owner,ENTRY)}
    assert len(starts)==216 and sum(starts.values())==8
    observed=replay(raw,True,starts)
    control=replay(raw,False,starts)
    assert all(observed[k]==v for k,v in control.items())
    return {'image':IMAGE_SHA256,'index':logical,'native_body':sha256(owner).hexdigest(),
            'observed':observed,'hook_free_matches':True}


if __name__=='__main__':
    print(json.dumps(verify(*sys.argv[1:]),sort_keys=True,indent=2))
```

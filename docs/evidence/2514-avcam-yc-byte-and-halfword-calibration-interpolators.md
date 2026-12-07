# E2514 — YC byte and halfword calibration interpolation

Two small routines read a stock calibration bracket and interpolate unsigned ordinates. One reads bytes for GNR noise reduction. The other reads halfwords for CalcSk. [E2453](2453-avcam-yc-noise-reduction-coefficient-interpolation.md) verified the larger callers and their output fields. Here each interpolator has a separately checked numeric specification, with the original caller publications reproduced on both extractions of the ILCE-6400 v2.00 stock build.

| Fixed S9R key | Native entry | Native body | Indexed extent | Photographic call sites and stores |
| --- | --- | ---: | ---: | --- |
| `0x639488ea` | `0x639488e8` | 152 bytes | 160 bytes | GNR at `0x6397d3ec`, result byte at +7 |
| `0x6394898a` | `0x63948988` | 156 bytes | 162 bytes | CalcSk at `0x6397d026` and `0x6397d034`, halfwords at +0x20 and +0x22 |

Each indexed prologue omits the native two-byte selector load. The byte row includes eight literal bytes past its native body and the next routine's selector load. The halfword row ends after its eight literal bytes. The corrected index has one fixed key for each piece of executable code. At `2ed05404` and `81bd2485`, the exact-key, native-entry, Thumb-alias and body-hash searches found prior references as callees. Neither the function ledgers nor the manual shard notes credit either row. Both move from **UNMAPPED to SPEC_READY** for the three ordinary selectors. The bracket producer, divider, GNR and CalcSk receive no additional credit.

## Numerical contract

The descriptor has a byte count at +0, word selector at +4, word distance and span at +8 and +12, and byte index or endpoint flag at +16. The positive-count endpoint selector (0) returns the first ordinate for flag zero and the last otherwise. Selector 1 anchors at table index i−1 and moves toward i. Selector 2 anchors at i and moves toward i−1. For either interpolation selector the table has at least two elements, `1 ≤ i < count ≤ 255`, a positive signed span, and a distance from zero through that span.

Let A be the anchor, B the other ordinate, d the distance and H the span. Compute `d*(B−A)`, add `floor(H/2)` for a nondecreasing slope and subtract it for a decreasing slope, then interpret the low 32 bits as a signed numerator. Divide toward zero by H, add A, and narrow to 8 or 16 bits. If the biased numerator is representable, this rounds the interpolated distance to the nearest integer, with ties away from the anchor. With a wide halfword interval the multiply-add can wrap. The published output can then differ from interpolation in unbounded precision.

Both true photographic callers obtain the key from a halfword, have 4 or 11 knots, respectively, and receive selectors 0, 1 or 2 from the stock bracket routine. A monotonic nonconstant segment bounds H by 65,535. The direct scalar corpus additionally uses word-wide positive spans and describes them as ABI fixtures. It checks 4,198 cases per function and per extraction with observation, then repeats without hooks. The byte-width direct corpus has 264 wrapped numerators and the halfword corpus has 384. The tests exercise counts 1 through 255 at selected boundaries, byte indices up to 254, and distinct nonzero padding around the byte descriptor fields. Both observed runs reach all 56 ordinary instruction starts and check every table and descriptor access width. The six remaining starts in each body serve the out-of-domain selector report.

## Original caller returns

For four- and eleven-knot tables the independent model orders the knots and applies the word-level rule to the two bracketing ordinates. Tests preserve the packaged tables in one profile and use distinct ascending, descending or wide calibration fixtures in the others. Both observed and hook-free runs check full output records, guards, saved registers and native return. Observed runs also check the ordered output stores. Across 180 GNR and 3,327 CalcSk returns per extract and mode, the GNR byte call executes 180 times. Each of the two halfword calls executes 3,300 times. The other CalcSk returns use its fixed-coefficient route.

In the wide fixture the eleven knots include one interval of 60,000, with the two coefficient pairs spanning 0–65,535 in opposite directions. A positive key of 40,000 publishes **37,644 and 27,891**. Unbounded numerator arithmetic would give 43,690 and 21,845. Both ascending and descending tables produce the checked bytes. The case uses constructed calibration data. The live calibration range and physical image response remain open.

An initial byte-row coverage assertion included the branch into the diagnostic block. The ordinary selectors already branch around it. The corrected verifier checks the 56 reachable starts, whole caller records and width-specific arithmetic separately.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_interpolate yc_coefficient_calls; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_interpolate.py` | `3abe491bd76e4c8dd5cd86d2acd9af3d3fdd1fe0bee40283219f8099b35db45c` |
| `yc_coefficient_calls.py` | `5a61877f7df2d2b85667326b43d9edf3930f1dd585106182a8b085382e884086` |

## yc_interpolate.py

```python
"""Replay the two original YC scalar interpolators under the ordinary bracket ABI."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
DATA = 0x21000000
STOP = DATA + 0x3000
SP = DATA + 0x2800
DIV = (0x635d9da0, 0x635da034)
ROWS = [(0x639488e8, 160, 0x63948980, 0x6394896e, 0x6394897a, 1),
        (0x63948988, 162, 0x63948a24, 0x63948a12, 0x63948a1e, 2)]


def replay(image, index, mode):
    if not __debug__:
        raise RuntimeError("Enable assertions for the fixture checks")
    observed = mode == "observed"
    assert observed or mode == "control"
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    assert u.__version__ == "2.1.4" and capstone.__version__ == "5.0.7"
    identity = verify_index(index)
    regs = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    output = {}
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for entry, size, end, diagnostic, resume, width in ROWS:
            key = entry + 2
            assert db.execute("select size,region,origins from function where va=?", (key,)).fetchall() == [
                (size, "code", "prologue")]
            assert not db.execute("select va from function where va in (?,?,?)", (entry, entry+1, key+1)).fetchall()
            digest = sha256(raw[key-BASE:key+size-BASE]).hexdigest()
            native_digest = sha256(raw[entry-BASE:end-BASE]).hexdigest()
            expected_pcs = {i.address for i in decoder.disasm(raw[entry-BASE:end-BASE], entry)
                            if i.address != entry + 0x12 and not diagnostic <= i.address < resume}
            hits = Counter()
            table_reads = []
            descriptor_reads = []
            wrapped = 0
            results = sha256()
            cases = 0
            limit = (1 << (width * 8)) - 1
            vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
            vm.mem_map(BASE, (len(raw) + 4095) & ~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(BASE, raw)
            vm.mem_map(DATA, 0x3000)

            def instruction(uc, pc, length, user):
                assert pc in expected_pcs or DIV[0] <= pc < DIV[1], hex(pc)
                if pc in expected_pcs:
                    hits[pc] += 1

            def memory(uc, access, addr, size, value, user):
                if SP-64 <= addr <= SP-size:
                    return
                assert access == u.UC_MEM_READ
                if DATA <= addr <= DATA + 20 - size:
                    descriptor_reads.append((addr-DATA, size))
                else:
                    assert size == width and DATA + 0x100 <= addr <= DATA + 0x100 + len(table) - width
                    assert (addr - DATA - 0x100) % width == 0
                    table_reads.append((addr - DATA - 0x100) // width)

            if observed:
                vm.hook_add(u.UC_HOOK_CODE, instruction)
                vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)

            table = b""

            def run(selector, index_byte, distance, span, values, expected):
                nonlocal cases, table
                descriptor = struct.pack("<B3sIIIB3s", len(values), b"abc", selector,
                                         distance, span, index_byte, b"xyz")
                table = b"".join(v.to_bytes(width, "little") for v in values)
                table_reads.clear()
                descriptor_reads.clear()
                vm.mem_write(DATA, descriptor)
                vm.mem_write(DATA+0x100, table)
                for i, reg in enumerate(regs):
                    vm.reg_write(reg, 0x11223000+i if 4 <= i <= 11 else 0)
                vm.reg_write(regs[0], DATA)
                vm.reg_write(regs[1], DATA+0x100)
                vm.reg_write(arm.UC_ARM_REG_SP, SP)
                vm.reg_write(arm.UC_ARM_REG_LR, STOP|1)
                vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
                vm.emu_start(entry|1, STOP, count=400)
                assert vm.reg_read(arm.UC_ARM_REG_PC) == STOP
                assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
                assert all(vm.reg_read(regs[i]) == 0x11223000+i for i in range(4, 12))
                actual = vm.reg_read(regs[0])
                assert actual == expected, (selector, index_byte, distance, span, values, actual, expected)
                if observed:
                    if selector:
                        assert sorted(table_reads) == [index_byte-1, index_byte]
                        assert sorted(descriptor_reads) == [(4,4),(8,4),(12,4),(16,1)]
                    else:
                        assert table_reads == [len(values)-1 if index_byte else 0]
                        fields = [(4,4),(16,1)]
                        if index_byte:
                            fields.append((0,1))
                        assert sorted(descriptor_reads) == sorted(fields)
                assert vm.mem_read(DATA, 20) == descriptor and vm.mem_read(DATA+0x100, len(table)) == table
                results.update(struct.pack("<I", actual))
                cases += 1

            for selector, knot, start, finish, span in product(
                    (1, 2), (1, 2, 3), (0, 1, limit//2, limit), (0, 1, limit//2, limit),
                    (1, 2, 3, 10, 255, 32767, 65535, 0x10000, 0x7fffffff)):
                for dist in sorted({0, 1, span//2, (span+1)//2, span-1, span}):
                    delta = finish - start
                    table = [23, 45, 67, 89]
                    if selector == 1:
                        table[knot-1:knot+1] = [start, finish]
                    else:
                        table[knot-1:knot+1] = [finish, start]
                    # Compare neighboring integer distances, choosing the step away from the anchor on a tie.
                    numerator = dist * delta + (span//2 if delta >= 0 else -(span//2))
                    signed_word = (numerator + (1 << 31)) % (1 << 32) - (1 << 31)
                    correction = abs(signed_word) // span
                    answer = (start + (correction if signed_word >= 0 else -correction)) & limit
                    if signed_word == numerator:
                        step, remainder = divmod(dist*abs(delta), span)
                        step += 2*remainder >= span
                        assert answer == start + (step if delta >= 0 else -step)
                    else:
                        wrapped += 1
                    run(selector, knot, dist, span, table, answer)
            for count in (1, 2, 4, 11, 128, 255):
                values = [(19 + 27*i) & limit for i in range(count)]
                for flag in (0, 1, 255):
                    run(0, flag, 0, 0, values, values[-1] if flag else values[0])
                for knot in sorted({1, count//2, count-1}):
                    if 1 <= knot < count:
                        for selector in (1,2):
                            anchor, other = (values[knot-1],values[knot])
                            if selector == 2:
                                anchor, other = other, anchor
                            run(selector, knot, 0, 65535, values, anchor)
                            run(selector, knot, 65535, 65535, values, other)
            if observed:
                assert set(hits) == expected_pcs, sorted(expected_pcs-set(hits))
            output[hex(key)] = dict(index_size=size, indexed_sha256=digest, native_sha256=native_digest,
                                    cases=cases, wrapped_numerators=wrapped, result_sha256=results.hexdigest(),
                                    covered=len(hits), ordinary_instructions=len(expected_pcs))
    return dict(index=identity, image_sha256=IMAGE_SHA256, mode=mode, rows=output)


if __name__ == "__main__":
    result = {mode: replay(*sys.argv[1:], mode) for mode in ("observed","control")}
    for key, observed in result["observed"]["rows"].items():
        control = result["control"]["rows"][key]
        assert {k:v for k,v in observed.items() if k != "covered"} == {k:v for k,v in control.items() if k != "covered"}
    print(json.dumps(result, indent=2, sort_keys=True))
```

## yc_coefficient_calls.py

```python
"""Verify original YC noise-reduction coefficient selection and publication."""
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

from index_identity import verify_index
import capstone
import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
GNR, SK = 0x6397d3c0, 0x6397cfdc
SP, SOURCE, DEST, RET = 0x21000800, 0x21002000, 0x21004000, 0x21006000
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
PRESERVED = {i: 0x12345000 + i for i in range(4, 12)}
CALLS = {
    GNR: ((0x6397d9f2, 0x6397d9f8, 0x6397d440), (0x6397dbea, 0x6397dbf0, 0x6397d440),
          (0x6397dd1c, 0x6397dd22, 0x6397d440)),
    SK: ((0x6397ec9a, 0x6397eca0, 0x6397eb20), (0x6397f1ea, 0x6397f1f2, 0x6397ed10)),
}
RESOLUTIONS = {0x645a6b04: 0x64338b70, 0x645aa864: 0x64332340, 0x645a8eb8: 0x64336658}
COMMON = ((0x63d40d10, 0x63d40daa), (0x635d9da0, 0x635da034))
END = {GNR: 0x6397d438, SK: 0x6397d226}
SIZE = {GNR: 128, SK: 616}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def interpolate(knots, values, key):
    """Piecewise linear arithmetic with endpoint hold and nearest step."""
    if knots[0] == knots[-1]:
        return values[0] if key < knots[0] else values[-1]
    ascending = knots[0] < knots[-1]
    pairs = list(zip(knots, values, strict=True))
    if not ascending:
        pairs.reverse()
    if key <= pairs[0][0]:
        return pairs[0][1]
    for (low, bottom), (high, top) in zip(pairs, pairs[1:]):
        if key <= high:
            span = high - low
            delta = top - bottom
            biased = (key-low) * delta + (span//2 if delta >= 0 else -(span//2))
            signed_word = (biased + (1 << 31)) % (1 << 32) - (1 << 31)
            magnitude = abs(signed_word) // span
            return (bottom + (magnitude if signed_word >= 0 else -magnitude)) & 0xffff
    return pairs[-1][1]


def verify(image, index, mode):
    observed = mode == "observed"
    if not __debug__:
        raise RuntimeError("Enable assertions")
    raw = Path(image).read_bytes()
    index = Path(index).resolve()
    assert u.__version__ == "2.1.4" and capstone.__version__ == "5.0.7"
    assert len(raw) == 16674456 and digest(raw) == IMAGE_SHA
    identity = verify_index(index)

    def stock(address, size):
        assert BASE <= address <= BASE + len(raw) - size
        return raw[address - BASE:address - BASE + size]

    def word(address):
        return struct.unpack("<I", stock(address, 4))[0]

    assert (0x6397d3d8 + word(0x6397d438)) == (0x6397cff6 + word(0x6397d228)) == 0x645a21e4
    assert {word(a) + 0x645a21e4 for a in (0x6397d43c, 0x6397d22c, 0x6397d230, 0x6397d23c)} == set(RESOLUTIONS)
    assert all(word(a) == b for a, b in RESOLUTIONS.items())
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    with sqlite3.connect(index.as_uri() + "?mode=ro", uri=True) as db:
        for entry, callers in CALLS.items():
            assert db.execute("select size,region,origins from function where va=?", (entry,)).fetchall() == [
                (SIZE[entry], "code", "prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va", (entry,)).fetchall() == [
                (site, owner, "bl") for _, site, owner in callers]
            for start, site, owner in callers:
                decoded = list(decoder.disasm(stock(start, site + 4 - start), start))
                assert (decoded[-1].address, decoded[-1].mnemonic, decoded[-1].op_str) == (site, "bl", f"#{entry:#x}")
                assert sum(op.size for op in decoded) == site + 4 - start
        context = dict(db.execute("select function_va,text from string_ref join string on va=string_va "
                                  "where function_va in (?,?)", (0x6397d440, SK)))
        assert context[0x6397d440] == "YC: NR::CalcGnr: ApiIdx = 0x%x"
        assert context[SK] == "YC: NR::CalcSk: IsoSensitivity_2Stage = 0x%x"

    gnr_base, sk_x_base, sk_y_base = RESOLUTIONS.values()
    source_ranges = ((gnr_base, gnr_base + 0x46c), (sk_x_base + 0x3a, sk_x_base + 0x50),
                     (sk_y_base, sk_y_base + 0xb3e))
    stock_banks = {a: stock(a, b - a) for a, b in source_ranges}

    def run(entry, args, request, banks, caller, expected_out, expected_return):
        start, stop, output = entry, RET, DEST
        entry_sp = SP
        initial = dict(PRESERVED)
        if caller is not None:
            start, site, _ = caller
            stop = site + 4
            if entry == GNR:
                initial[5] = SOURCE - 0x94
                output = SP + 4
            elif start == 0x6397ec9a:
                initial[4] = DEST - 0x66
            else:
                output = SP + 0x6a
        code = ((entry, END[entry]), *COMMON, (0x639488e8, 0x63948a24))
        if caller is not None:
            code += ((start, stop),)
        literals = [(0x6397d438, 0x6397d440), (0x6397d228, 0x6397d244)]
        literals.extend((a, a + 4) for a in RESOLUTIONS)
        read_rom = [*literals, *source_ranges]
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.mem_map(BASE, (len(raw) + 4095) & ~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(BASE, raw)
        for address, bank in banks.items():
            vm.mem_write(address, bytes(bank))
        vm.mem_map(SP & ~4095, 0x5000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        req = SOURCE if caller is None or entry == GNR else (SP + 4 if start == 0x6397ec9a else SP + 0xac)
        vm.mem_write(req, request)
        output_canary = bytes([0xcd] * 0x24)
        vm.mem_write(output, output_canary)
        for n, register in enumerate(REG):
            vm.reg_write(register, initial.get(n, 0))
        if caller is None:
            vm.reg_write(REG[0], output)
            vm.reg_write(REG[1], req)
        vm.reg_write(arm.UC_ARM_REG_SP, entry_sp)
        vm.reg_write(arm.UC_ARM_REG_LR, RET | 1)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
        stores, seen = [], set()
        count = 0

        def instruction(uc, address, size, data):
            nonlocal count
            count += 1
            assert any(a <= address and address + size <= b for a, b in code), ("instruction", hex(address))
            if address == entry:
                assert uc.reg_read(REG[0]) == output and uc.reg_read(REG[1]) == req
            seen.add(address)

        def memory(uc, access, address, size, value, data):
            if SP - 128 <= address and address + size <= SP:
                return
            if access == u.UC_MEM_WRITE:
                assert output <= address and address + size <= output + len(output_canary), ("write", hex(address))
                stores.append((address - output, size, value))
                return
            assert req <= address and address + size <= req + len(request) or any(
                a <= address and address + size <= b for a, b in read_rom), ("read", hex(address))

        if observed:
            vm.hook_add(u.UC_HOOK_CODE, instruction)
            vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
        vm.emu_start(start | 1, stop, count=512)
        pc = vm.reg_read(arm.UC_ARM_REG_PC)
        assert pc == stop and (not observed or entry in seen), ("boundary", hex(entry), hex(pc), args)
        assert vm.reg_read(arm.UC_ARM_REG_SP) == entry_sp
        assert all(vm.reg_read(REG[i]) == value for i, value in initial.items())
        actual_return = vm.reg_read(REG[0])
        assert actual_return == expected_return, ("return", hex(actual_return), hex(expected_return), args)
        if observed:
            assert stores == expected_out, ("stores", stores, expected_out, args)
        result = bytearray(output_canary)
        for off, width, value in expected_out:
            result[off:off + width] = value.to_bytes(width, "little")
        assert vm.mem_read(output, len(result)) == result
        assert vm.mem_read(req, len(request)) == request
        return (count, seen, bytes(result))

    def extract(banks, bank, offset, width):
        return int.from_bytes(banks[bank][offset:offset + width], "little")

    def lane(banks, bank, layout):
        return [(dst, size, extract(banks, bank, src, size)) for dst, size, src in layout]

    gnr_layout = ((8, 1, 0x44c), (9, 1, 0x44d), (0, 1, 9), (1, 1, 10), (2, 1, 11),
                  (4, 2, 0xc0), (0xa, 1, 0xc2), (0xb, 1, 0xc3), (0xc, 1, 0xf6),
                  (0xd, 1, 0xf7), (0xe, 1, 0x150), (0xf, 1, 0x152))
    sk_body = [*range(0xc, 0x14), 0, 1, 2]
    sk_ends = (4, 6, 8, 0xa, 0x18, 0x1a)
    styles = ("stock", "ascending", "descending", "wide ascending", "wide descending")
    stats = {entry: Counter() for entry in CALLS}
    coverage = {entry: set() for entry in CALLS}
    outputs = hashlib.sha256()
    max_instructions = Counter()
    inner_calls = Counter()

    def record(entry, args, req, banks, caller, expected, result):
        count, seen, out = run(entry, args, req, banks, caller, expected, result)
        coverage[entry].update(pc for pc in seen if entry <= pc < END[entry])
        max_instructions[entry] = max(max_instructions[entry], count)
        for site in (0x6397d3ec, 0x6397d026, 0x6397d034):
            if site in seen:
                inner_calls[hex(site)] += 1
        stats[entry]["direct" if caller is None else hex(caller[1])] += 1
        stats[entry][args[0]] += 1
        outputs.update(out)

    for style in styles:
        wide = style.startswith("wide")
        desc = style.endswith("descending")
        banks = {a: bytearray(b) for a, b in stock_banks.items()}
        gnr = banks[gnr_base]
        if style != "stock":
            x = [101, 133, 188, 240]
            if desc:
                x.reverse()
            struct.pack_into("<4H", gnr, 0x456, *x)
            gnr[0x448:0x44c] = bytes([15, 28, 99, 32])
            for i, (_, size, src) in enumerate(gnr_layout, 1):
                gnr[src:src + size] = (17 * i).to_bytes(size, "little")
        knots = struct.unpack_from("<4H", gnr, 0x456)
        gnr_keys = () if wide else (1, 100, 101, 117, 132, 133, 134, 160, 187, 188, 212, 239, 240, 241, 1023)
        for key, caller in product(gnr_keys, (None, *CALLS[GNR])):
            result = interpolate(knots, gnr[0x448:0x44c], key)
            record(GNR, (style, key), struct.pack("<H", key), banks, caller,
                   [(7, 1, result), *lane(banks, gnr_base, gnr_layout)], result)

        skx, sky = banks[sk_x_base + 0x3a], banks[sk_y_base]
        if style != "stock":
            skx[:] = struct.pack("<11H", *(range(400, 40, -34) if desc else range(60, 420, 34)))
            for i in range(len(sky)):
                sky[i] = (i * 37 + 19) % 251
            for addr, factor in ((0x6e8, 4), (0xb28, -3)):
                struct.pack_into("<11H", sky, addr, *(850 + factor * i * (i + 11) for i in range(11)))
            gnr[0x420:0x43e] = bytes(range(20, 50))
            struct.pack_into("<2H", gnr, 0x468, 1786, 2949)
        if wide:
            axis = [0]*10 + [60000]
            skx[:] = struct.pack("<11H", *(axis[::-1] if desc else axis))
            for addr, low, high in ((0x6e8, 0, 65535), (0xb28, 65535, 0)):
                points = [low]*10 + [high]
                struct.pack_into("<11H", sky, addr, *(points[::-1] if desc else points))
        knots = struct.unpack("<11H", skx)
        keys = sorted({1, 1023, *(k + d for k in knots if k for d in (-1, 0, 1, 17))})
        if wide:
            keys = [32766,32767,32768,32769,40000,59999]
        for profile in ((0,) if wide else range(8)):
            fixed = profile in (2, 4, 7)
            choices = product((0,), (0,), keys[:1]) if fixed else product(range(3), range(2), keys)
            for detail, second, key in choices:
                req = bytearray(0xa0)
                for addr, fmt, value in ((0x5c, "<I", profile), (0x70, "<H", key),
                                         (0x98, "<I", second), (0x9c, "<I", detail)):
                    struct.pack_into(fmt, req, addr, value)
                if fixed:
                    dsts = (0x15, 0x14, 0x16, *sk_body)
                    expected = lane(banks, gnr_base, [(off, 1, 0x420 + i) for i, off in enumerate(dsts)] +
                                    [(off, 2, 0x432 + 2 * i) for i, off in enumerate(sk_ends)] +
                                    [(0x1c + i, 1, 0x42e + i) for i in range(4)] +
                                    [(0x20, 2, 0x468), (0x22, 2, 0x46a)])
                    result = SP - 44
                else:
                    a, b = [interpolate(knots, struct.unpack_from("<11H", sky, addr), key) for addr in (0x6e8, 0xb28)]
                    if wide and key == 40000:
                        assert (a,b) == (37644,27891)
                    expected = [(0x20, 2, a), (0x22, 2, b), *lane(banks, sk_y_base,
                        [(off, 1, start + detail) for off, start in ((0x15, 0x4cf), (0x14, 0x4d2), (0x16, 0x4d5))] +
                        [(0x1c + i, 1, 0x6e0 - second + 2 * i) for i in range(4)] +
                        [(off, 1, 0x6d4 + i) for i, off in enumerate(sk_body)] +
                        [(off, 2, 0x96a + 2 * i) for i, off in enumerate(sk_ends)])]
                    result = b
                callers = (None, *CALLS[SK]) if key in (keys[0], keys[len(keys) // 2]) else (None,)
                for caller in callers:
                    record(SK, (style, profile, detail, second, key), bytes(req), banks, caller, expected, result)
    result = {"image_sha256": IMAGE_SHA, "index": identity, "output_sha256": outputs.hexdigest(), "entries": {}}
    for entry in CALLS:
        static = {ins.address for ins in decoder.disasm(stock(entry, END[entry] - entry), entry)}
        result["entries"][hex(entry)] = {"cases": dict(stats[entry]), "size": SIZE[entry],
            "stock_body_sha256": digest(stock(entry, END[entry] - entry)),
            "index_extent_sha256": digest(stock(entry, SIZE[entry])),
            "observed_instructions": len(coverage[entry]), "static_instructions": len(static),
            "unobserved": [hex(x) for x in sorted(static - coverage[entry])],
            "max_instructions": max_instructions[entry]}
    result["cases_reaching_interpolator_call"] = dict(inner_calls)
    if observed:
        assert len(inner_calls) == 3 and inner_calls["0x6397d026"] == inner_calls["0x6397d034"]
    return result


if __name__ == "__main__":
    result = {mode: verify(*sys.argv[1:], mode) for mode in ("observed","control")}
    assert result["observed"]["output_sha256"] == result["control"]["output_sha256"]
    print(json.dumps(result, indent=2, sort_keys=True))
```

# E2453 — YC noise-reduction coefficient interpolation and publication

The two original ILCE-6400 v2.00 ORIL extractions reproduce four-knot byte and eleven-knot halfword interpolation in two YC noise-reduction coefficient paths. The original routines publish 13 and 26 ordered output writes respectively. Both programs return normally from their exact entries and from the verified original caller windows. The requests use positive in-range u16 numerical fixtures. The measured inputs are coefficient lookup keys, with no established direct pixel-sample ABI.

| Exact S9R key | Corrected index extent | Complete returns per extract | Observed body PCs | Supported grade |
| --- | ---: | ---: | ---: | --- |
| `0x6397d3c0` | 128 | 180 | 46/46 | UNMAPPED → SPEC_READY, local monotonic calibration ABI |
| `0x6397cfdc` | 616 | 3,207 | 174/216 | UNMAPPED → DECOMPILED, ordinary numerical routes |

## Four-knot byte path

The stock owner `0x6397d440` refers to `YC: NR::CalcGnr: ApiIdx = 0x%x`. At three caller sites the original instructions pass `SP+4` as the output and request record `r5+0x94` as the input. The verified BLs are `0x6397d9f8`, `0x6397dbf0` and `0x6397dd22`. Each replay stops just after the return to its caller.

The callee reads the first unsigned halfword of the request, initializes a four-knot index record, resolves the packaged data pointer via GOT word `0x645a6b04`, and uses four unsigned halfword knots at bank `0x64338b70+0x456` and four coefficient bytes at bank +0x448. It stores the interpolated coefficient as a byte at output +7, then copies byte pairs and one halfword from fixed fields of the same bank. The ordered output offsets are 7, 8, 9, 0, 1, 2, 4, 10, 11, 12, 13, 14 and 15. Offset 4 is the halfword. Return r0 holds the zero-extended interpolated byte. The verifier checks the complete destination including the unchanged bytes between fields.

## Eleven-knot halfword path

The original owner has the diagnostic `YC: NR::CalcSk: IsoSensitivity_2Stage = 0x%x`. Original site `0x6397eca0` passes `r4+0x66` and `SP+4`. Original site `0x6397f1f2` passes `SP+0x6a` and `SP+0xac`. Each window executes its argument instructions and BL.

For u32 profile at input +0x5c in {0, 1, 3, 5, 6}, the routine interpolates the unsigned halfword at input +0x70 against the eleven u16 knots at `0x64332340+0x3a`. It evaluates two eleven-element u16 coefficient curves at `0x64336658+0x6e8` and +0xb28. It publishes these at output +0x20 and +0x22, in order, and returns the second coefficient in r0. Three byte lanes depend on the u32 selector 0–2 at input +0x9c. Four paired calibration bytes depend on u32 selector 0–1 at input +0x98. A fixed sequence of eleven byte values and six halfwords completes the ordinary output. Profiles 2, 4 and 7 instead use bank `0x64338b70` fixed fields for all 26 stores and return with the initialized stack work-record address in r0. The output receipt checks widths and order for both paths.

The three diagnostic alternatives for an invalid profile or selector are outside the replay. The 42 missing body PCs listed in each receipt distinguish that boundary from the completed ordinary returns.

## Arithmetic and fixtures

For a query between distinct knots, order the pair by increasing knot. Let `d` be the positive knot span, `p` the query distance above the lower knot, and `delta` the upper-knot coefficient minus the lower-knot coefficient. The result is the lower-knot coefficient plus `sign(delta) × floor((p × abs(delta) + floor(d/2)) / d)`. Thus an exact half-step rounds towards the upper knot's coefficient, whether that coefficient increases or decreases. The endpoint branches hold the applicable first or last coefficient. They include the degenerate packaged knot arrays.

The native paths use the E1840 bracket at `0x63d40d20`, the original byte and halfword interpolation helpers `0x639488e8` and `0x63948988`, and the software signed divider at `0x635d9da0`. No callees are substituted. Each invocation checks the native stop, SP, preserved registers, return value, ordered non-stack stores, final canary bytes and unchanged input. Execution and data accesses have explicit bounds.

The read-only stock reset image has zero bytes at the tested knot and curve arrays. The additional ascending and descending banks are prepared in an isolated emulator between runs. They distinguish nonzero coefficients, the two orders, increasing and decreasing coefficient slopes, end holds, exact knots, half-step rounding and neighboring values. The native GOT entries and caller instructions remain original. The tests do not establish the live calibration bank producer, optical response, or full caller publication beyond the call windows. In particular, the fixtures do not establish a raw pixel interpretation for the lookup keys.

## Identity and accounting

The corrected index has 58,144 rows. The two independent extraction paths have the same 16,674,456-byte image at `0x635c6000`, digest `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The ownership audit verifies exact membership, sizes, S9R ownership and all five call edges. An exact-key, Thumb alias, decimal and indexed/native body-hash search found zero matches in the pinned evidence and ledgers at `2ed05404` and `65ef8e79`. E1840 credits the shared bracket. E2341, E2345, E2360, E2380, E2446 and E2447 describe separate numerical or mode paths. No prior grade is counted again.

The first development attempt failed during preparation when a byte canary exceeded 255. The retained failure log records the exception. The corrected generator uses distinct values that fit all admitted fields.

## Reproduction

The corrected index has logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. The historic extraction's SQLite file SHA-256 was `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The shared verifier checks every schema definition and table row, except the value of `meta.image_path`, which records the extraction path.

Save the Python verifier below as `$PACKET/replay2453.py` and save the shared `index_identity.py` from E2450 next to it. Run from the repository root with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to the two separately extracted stock images and `INDEX` to the corrected SQLite index identified above. To rebuild that index, use the indexer command below.

```sh
PACKET=$(mktemp -d)
# Save replay2453.py and the E2450 index_identity.py in "$PACKET".
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/replay2453.py" "$IMAGE_A" "$INDEX" > "$PACKET/2453-a.json"
python -B "$PACKET/replay2453.py" "$IMAGE_B" "$INDEX" > "$PACKET/2453-b.json"
cmp "$PACKET/2453-a.json" "$PACKET/2453-b.json"
shasum -a 256 "$PACKET/2453-a.json"
```

The two replay receipts have SHA-256 `8edc9546de57d3939c5a41d7b39e6a6726e2ab7e7dc13cc115c43ff2d9d7ac10`. The pinned ownership receipt has SHA-256 `cd05a0dbc74bd773b71d01bf3bf996d61c91d84ec2442a9a7415617cca137ac6`.

## replay2453.py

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

import capstone
import unicorn as u
from unicorn import arm_const as arm

from index_identity import verify_index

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
            step = ((key - low) * abs(top - bottom) + span // 2) // span
            return bottom + (step if top >= bottom else -step)
    return pairs[-1][1]


def verify(image, index):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    raw = Path(image).read_bytes()
    index = Path(index).resolve()
    assert u.__version__ == "2.1.4" and capstone.__version__ == "5.0.7"
    assert len(raw) == 16674456 and digest(raw) == IMAGE_SHA
    index_digest = verify_index(index)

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

        vm.hook_add(u.UC_HOOK_CODE, instruction)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
        vm.emu_start(start | 1, stop, count=512)
        pc = vm.reg_read(arm.UC_ARM_REG_PC)
        assert pc == stop and entry in seen, ("boundary", hex(entry), hex(pc), args)
        assert vm.reg_read(arm.UC_ARM_REG_SP) == entry_sp
        assert all(vm.reg_read(REG[i]) == value for i, value in initial.items())
        actual_return = vm.reg_read(REG[0])
        assert actual_return == expected_return, ("return", hex(actual_return), hex(expected_return), args)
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
    styles = ("stock", "ascending", "descending")
    stats = {entry: Counter() for entry in CALLS}
    coverage = {entry: set() for entry in CALLS}
    outputs = hashlib.sha256()
    max_instructions = Counter()

    def record(entry, args, req, banks, caller, expected, result):
        count, seen, out = run(entry, args, req, banks, caller, expected, result)
        coverage[entry].update(pc for pc in seen if entry <= pc < END[entry])
        max_instructions[entry] = max(max_instructions[entry], count)
        stats[entry]["direct" if caller is None else hex(caller[1])] += 1
        stats[entry][args[0]] += 1
        outputs.update(out)

    for style in styles:
        banks = {a: bytearray(b) for a, b in stock_banks.items()}
        gnr = banks[gnr_base]
        if style != "stock":
            x = [101, 133, 188, 240]
            if style == "descending":
                x.reverse()
            struct.pack_into("<4H", gnr, 0x456, *x)
            gnr[0x448:0x44c] = bytes([15, 28, 99, 32])
            for i, (_, size, src) in enumerate(gnr_layout, 1):
                gnr[src:src + size] = (17 * i).to_bytes(size, "little")
        knots = struct.unpack_from("<4H", gnr, 0x456)
        for key, caller in product((1, 100, 101, 117, 132, 133, 134, 160, 187, 188, 212, 239, 240, 241, 1023),
                                   (None, *CALLS[GNR])):
            result = interpolate(knots, gnr[0x448:0x44c], key)
            record(GNR, (style, key), struct.pack("<H", key), banks, caller,
                   [(7, 1, result), *lane(banks, gnr_base, gnr_layout)], result)

        skx, sky = banks[sk_x_base + 0x3a], banks[sk_y_base]
        if style != "stock":
            skx[:] = struct.pack("<11H", *(range(400, 40, -34) if style == "descending" else range(60, 420, 34)))
            for i in range(len(sky)):
                sky[i] = (i * 37 + 19) % 251
            for addr, factor in ((0x6e8, 4), (0xb28, -3)):
                struct.pack_into("<11H", sky, addr, *(850 + factor * i * (i + 11) for i in range(11)))
            gnr[0x420:0x43e] = bytes(range(20, 50))
            struct.pack_into("<2H", gnr, 0x468, 1786, 2949)
        knots = struct.unpack("<11H", skx)
        keys = sorted({1, 1023, *(k + d for k in knots if k for d in (-1, 0, 1, 17))})
        for profile in range(8):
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
                    expected = [(0x20, 2, a), (0x22, 2, b), *lane(banks, sk_y_base,
                        [(off, 1, start + detail) for off, start in ((0x15, 0x4cf), (0x14, 0x4d2), (0x16, 0x4d5))] +
                        [(0x1c + i, 1, 0x6e0 - second + 2 * i) for i in range(4)] +
                        [(off, 1, 0x6d4 + i) for i, off in enumerate(sk_body)] +
                        [(off, 2, 0x96a + 2 * i) for i, off in enumerate(sk_ends)])]
                    result = b
                callers = (None, *CALLS[SK]) if key in (keys[0], keys[len(keys) // 2]) else (None,)
                for caller in callers:
                    record(SK, (style, profile, detail, second, key), bytes(req), banks, caller, expected, result)
    result = {"image_sha256": IMAGE_SHA, "index_logical_sha256": index_digest, "output_sha256": outputs.hexdigest(), "entries": {}}
    for entry in CALLS:
        static = {ins.address for ins in decoder.disasm(stock(entry, END[entry] - entry), entry)}
        result["entries"][hex(entry)] = {"cases": dict(stats[entry]), "size": SIZE[entry],
            "stock_body_sha256": digest(stock(entry, END[entry] - entry)),
            "index_extent_sha256": digest(stock(entry, SIZE[entry])),
            "observed_instructions": len(coverage[entry]), "static_instructions": len(static),
            "unobserved": [hex(x) for x in sorted(static - coverage[entry])],
            "max_instructions": max_instructions[entry]}
    return result


if __name__ == "__main__":
    print(json.dumps(verify(*sys.argv[1:]), indent=2, sort_keys=True))
```

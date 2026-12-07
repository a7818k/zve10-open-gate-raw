# E2465 — Ordinary CalcSk request producers

The two indexed direct BLs to the 616-byte S9R entry `0x6397cfdc` enter its ordinary coefficient routes under the contracts below. All three CalcSk diagnostic alternatives are excluded by the produced field ranges. The proof is local to these two direct sites, with intact caller records, disjoint source and destination storage, and normal intervening callees that preserve the four request fields. The replay executes the field-producing slices and then the original call windows in separate bounded contexts. It does not establish continuous execution through the enclosing owners or indirect reachability throughout the image.

| Owner / call | Request | Profile producer | Detail selector | Second selector |
| --- | --- | --- | --- | --- |
| `0x6397eb20 / 0x6397eca0` | `SP+4` | 7 at `0x6397ebb4–0x6397ebb6`, stored at `SP+0x60` | 0 at `0x6397ebfe` | 0 at `0x6397ebf8` |
| `0x6397ed10 / 0x6397f1f2` | `SP+0xac` | 0–6 at `SP+0x108` | 0–2 at `SP+0x148` | 0–1 at `SP+0x144` |

## First caller

`0x6397eb28` reads the incoming object's u16 at +0x22. The caller sets its first request halfword from that value and copies it to `SP+0x74` at `0x6397ebdc`. The two selector stores use zero held in r6 under ordinary callee preservation. The separate u16 store at `SP+0x98` is request +0x94 and is outside both selector words. Profile 7 takes the fixed branch, so CalcSk consumes neither the key nor the selectors. A positive first-caller fixture merely carries an ordinary u16 key into the request.

## Second caller

The owner dispatches on r6. Mode 3 stores profile 1 at `0x6397efe4`. Mode 4 stores profile 2 at `0x6397f070`. The ordinary mode-1 path indexes the first TBB by the unsigned adjusted value `[SP+0xb4] - 6`. The original entry can normalize incoming 6 to 0 at `0x6397ed32` when the associated +0x9a4 word is 2. Adjusted indices 0 and 11 enter `0x6397eec6`, index 1 enters `0x6397ee9c`, and the other entries of the 15-byte table and the out-of-range edge use `0x6397ef7e`. The latter two paths store profile 0. At `0x6397eec6` the request word at `SP+0xe8` selects which of the packaged bytes at the bank +0x96 or +0x97 to use. For admitted byte values 0–3 the two checked TBB tables reach the same stores and produce profiles 4, 3, 5 and 6 respectively. The fallback diagnostics for other caller modes and calibration bytes were excluded from execution. The profile set for ordinary mode-1 is therefore {0, 3, 4, 5, 6}.

The ordinary key at `SP+0x11c` is a u16. Its default source is the incoming object's +0x1e3e at `0x6397ed4e`. Modes 1, 3 and 4 can choose a replacement. For the adjusted mode word 9, the selector at object +0x7a4 uses mask 0x36 to choose the u16 at +0x3c4c for values 1, 2, 4 and 5. For words 8 and 20 the caller uses the low halfword returned by `0x6395a830` with object +0x1ba0 and +0x1d8 arguments. The alternate sources are traced statically to the store. The replay uses the ordinary direct-input slice and positive keys. Positivity is an input contract for the test. The stores are unsigned halfwords and the traced caller instructions establish no blanket nonzero guarantee.

At `0x6397ee30–0x6397ee4c`, call the key k and the two u16 fields at coefficient bank +0xc56 and +0xc58 L and H. Detail is 0 for k >= L, 2 for k < L and k < H, and 1 otherwise. At `0x6397f0fe–0x6397f116`, the second selector is 1 exactly when k is below the u16 at the knot bank +0x66. These bounds hold for every unsigned threshold value. GOT base 0x645a21e4 and literals at `0x6397f854` and `0x6397f858` resolve to cells 0x645a8eb8 and 0x645aa864. Their packaged targets are 0x64336658 and 0x64332340 respectively. In CalcSk the same banks supply the two curves (+0x6e8 and +0xb28) and knots (+0x3a). Profiles 2, 4 and 7 instead use the fixed bank at 0x64338b70. Private thresholds exercise all selector cases. Their combination with curve fixtures does not establish correlations in physical calibration or physical key units.

## Diagnostic exclusion

- `0x6397d1e4` requires a profile outside 0–7 or a profile rejected by both masks. The two masks 0x94 and 0x6b partition all eight positions.
- `0x6397d080` requires an interpolated profile and detail outside 0–2. The second caller's ternary result excludes this.
- `0x6397d0ca` requires an interpolated profile and second selector outside 0–1. Its binary comparison excludes this.

The first caller bypasses both selector tests. The arguments exclude these three branch targets even for a zero key. Positive keys bound the replay of the arithmetic under E2453's fixture contract.

## Receipts and accounting

Each extract completed 2,829 genuine CalcSk returns, 3 from the fixed-profile site and 2,826 from the second site. The replay matched 26 ordered output writes per case, destination canaries, return value, stack and callee-saved state, and an unchanged request. It observed 174 of 216 CalcSk body instructions, capped execution at 512 instructions per call, and rejected entry to all three diagnostic targets. The longest call-window run took 385 instructions. The producer slices use a separate 32-instruction cap and private memory bounds. Intermediate register inputs are supplied at the documented slice boundaries. The attempt does not verify physical provenance, intervening helper preservation end to end, or the complete producer return.

Both replay receipts have SHA-256 `e8d84aec33de87acae3dcec64b4c3dd4b09568413a6d13f48c642f81780bac58`. The grade receipt found no exact-key, Thumb alias, decimal, or body hash references in the pinned evidence and mapping paths at `2ed05404`. At `231c0c75` the matches are the E2453 evidence and its S9R ledger credit. This packet claims zero new grade moves and retains DECOMPILED.


## Reproduction

Save the Python fences as `replay2465.py` and `calcsk_producer.py` under a temporary directory named by `PACKET`. Save `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in the same directory. Run from the repository root with assertions, Unicorn 2.1.4 and Capstone 5.0.7. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Each is 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected stock index has logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/replay2465.py" "$IMAGE_A" "$INDEX" > "$PACKET/2465-a.json"
python -B "$PACKET/replay2465.py" "$IMAGE_B" "$INDEX" > "$PACKET/2465-b.json"
cmp "$PACKET/2465-a.json" "$PACKET/2465-b.json"
shasum -a 256 "$PACKET/2465-a.json"
```

The two replay receipts have SHA-256 `e8d84aec33de87acae3dcec64b4c3dd4b09568413a6d13f48c642f81780bac58`.

## replay2465.py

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
from calcsk_producer import make_producer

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
    produce, producer_counts = make_producer(raw)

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
            assert address not in (0x6397d080, 0x6397d0ca, 0x6397d1e4), ("diagnostic", hex(address))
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
                callers = CALLS[SK][:1] if profile == 7 else CALLS[SK][1:]
                for caller in callers:
                    produced = produce(caller[1], profile, detail, second, key)
                    assert produced == req
                    record(SK, (style, profile, detail, second, key), produced, banks, caller, expected, result)
    result = {"image_sha256": IMAGE_SHA, "index_logical_sha256": index_digest, "output_sha256": outputs.hexdigest(), "entries": {}, "producer_slice_counts": dict(producer_counts)}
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

## calcsk_producer.py

```python
"""Bounded stock CalcSk request-field producer slices."""
from collections import Counter
import struct

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SP = 0x21000800
DATA = 0x22000000
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]

def make_producer(raw):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(raw) + 4095) & ~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, raw)
    vm.mem_map(SP & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(DATA, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    counts = Counter()

    def stock(a, n):
        return raw[a-BASE:a-BASE+n]

    assert tuple(stock(0x6397ee8c, 15)) == (29, 8, 121, 121, 121, 121, 121, 121, 121, 121, 121, 29, 121, 121, 121)
    for table in (0x6397eedc, 0x6397ef0e):
        assert tuple(table + 2 * x for x in stock(table, 4)) == (0x6397ef12, 0x6397ef1c, 0x6397ef24, 0x6397ef2c)

    def put(addr, fmt, value):
        vm.mem_write(addr, struct.pack(fmt, value))

    def go(start, stop, regs, reads, writes):
        def instruction(uc, address, size, data):
            assert start <= address and address + size <= stop, hex(address)
        def memory(uc, access, addr, size, value, data):
            allowed = writes if access == u.UC_MEM_WRITE else reads
            assert any(a <= addr and addr + size <= b for a, b in allowed), (hex(start), hex(addr))
        handles = [vm.hook_add(u.UC_HOOK_CODE, instruction),
                   vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)]
        for i, reg in enumerate(REG):
            vm.reg_write(reg, regs.get(i, 0))
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
        vm.emu_start(start | 1, stop, count=32)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop
        for handle in handles:
            vm.hook_del(handle)
        counts[hex(start)] += 1

    def request(site, profile, detail, second, key):
        vm.mem_write(SP, b'\xcd' * 0x180)
        stack = [(SP, SP + 0x180)]
        source = [(DATA, DATA + 4096)]
        if site == 0x6397eca0:
            assert (profile, detail, second) == (7, 0, 0)
            put(DATA + 0x22, '<H', key)
            go(0x6397eb28, 0x6397eb38, {2: DATA, 5: DATA}, source, stack)
            go(0x6397ebb0, 0x6397ebb8, {}, [], stack)
            go(0x6397ebd4, 0x6397ebe0, {}, stack, stack)
            put(DATA + 0x51c, '<H', 0x8001)
            go(0x6397ebf4, 0x6397ec16, {5: DATA}, [*source, (0x6397ecf4, 0x6397ecf8)], stack)
            off = 4
        else:
            assert site == 0x6397f1f2
            start, end = {0: (0x6397eea2,0x6397eeaa), 1: (0x6397efe2,0x6397efe6),
                          2: (0x6397f06e,0x6397f074), 3: (0x6397ef1c,0x6397ef20),
                          4: (0x6397ef12,0x6397ef14), 5: (0x6397ef24,0x6397ef28),
                          6: (0x6397ef2c,0x6397ef30)}[profile]
            go(start, end, {3: 4}, [], stack)
            put(DATA + 0x3e, '<H', key)
            go(0x6397ed4e, 0x6397ed5a, {3: DATA}, source, stack)
            go(0x6397ee1c, 0x6397ee24, {}, stack, stack)
            low, high = ((key, key), (key + 1, key), (key + 1, key + 1))[detail]
            put(DATA + 0xc56, '<H', low)
            put(DATA + 0xc58, '<H', high)
            go(0x6397ee30, 0x6397ee4e, {4: DATA, 3: key}, [*stack, *source], stack)
            # At the comparison boundary r2 is the stored key and r3 the bank threshold.
            go(0x6397f10e, 0x6397f118, {2: key, 3: key + second}, [], stack)
            off = 0xac
        # The intervening caller record is modeled with zero-filled unrelated fields.
        result = bytearray(0xa0)
        for addr, size in ((0x5c, 4), (0x70, 2), (0x98, 4), (0x9c, 4)):
            result[addr:addr+size] = vm.mem_read(SP + off + addr, size)
        assert struct.unpack_from('<I', result, 0x5c)[0] == profile
        assert struct.unpack_from('<H', result, 0x70)[0] == key
        assert struct.unpack_from('<II', result, 0x98) == (second, detail)
        return bytes(result)

    return request, counts
```

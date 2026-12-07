# E2630 — YC shading coefficient rescaling and calibration-bank publication

The stock YC shading helper at `0x63983784` rescales five signed coefficients. It returns the fifth word and conditionally publishes all five words to a calibration bank. The five original call instructions return to their respective continuations with identical results on two extractions of the same official image.

## Which caller inputs are established

The replay executes the original shift-byte getter at `0x6398a418` and supplies its result to a separate caller window. Each window begins at the final argument moves, using a staged five-word buffer at SP+12.

| Original BL | Return PC | Fourth argument | Ratios used |
| --- | --- | ---: | --- |
| `0x6398b614` | `0x6398b618` | 0 | All four bytes equal one |
| `0x6398b66e` | `0x6398b672` | 0 | Non-unity ratios and zero-axis cases |
| `0x6398b692` | `0x6398b696` | 3 | Non-unity ratios and zero-axis cases |
| `0x6398b75e` | `0x6398b762` | 0 | Non-unity ratios and zero-axis cases |
| `0x6398b786` | `0x6398b78a` | 3 | Non-unity ratios and zero-axis cases |

The earlier caller branch admits the first site only with subtype zero and four unity ratio bytes. [E2628](2628-avcam-yc-shading-coefficient-rescaling.md) supplied the registers after that branch and used denominators 7 and 9. Its bounded result applies to the helper's prepared arguments. Starting earlier in the enclosing parent, E2635 checks the unity condition and runs both the coefficient producer and this rescaler continuously. Capture-mode selection and the sources of the runtime calibration records remain open.

## Arithmetic and publication

If both numerator bytes are nonzero, the routine multiplies words 1 and 3 by their respective numerator and words 0 and 2 by its square. Each multiply retains the low signed word. The stock divider truncates toward zero, dividing once by the axis denominator for the linear terms and twice for the squared terms. A zero numerator on either axis skips all four ratio stores. The routine then divides each coefficient by the signed word formed by shifting one left by the shift byte. It stores indices 3, 2, 1, 0 and 4 in that order. The tested contract covers shifts 0–31, disjoint records, both preliminary range checks passing, and positive denominator bytes when ratios are applied.

Two directed cases distinguish the arithmetic widths. At the second call site, ratio bytes `(2, 3, 2, 3)`, shift zero and coefficients `(1073741824, 1073741824, -1073741824, -1073741825, 0)` produce `(0, -715827882, 0, 715827882, 0)`. At the first call site, a unity ratio, shift 31 and fifth coefficient `INT32_MIN` produce a fifth store and return value of one. Two further windows exercise the upper admitted preliminary factor product of 2,050.

A gate byte of 5 and a zero fourth argument enable publication for selector words 1 through 16. The stores use index order 0 through 4 at the following offsets from the stock bank base `0x6435cc38`.

| Selector | Offset |
| --- | --- |
| 1 | `0x738` |
| 3, 4, 10, 11 | `0xfb0` |
| 16 | `0x2fc` |
| Other values from 1 through 16 | `0xb74` |

Control cases include selectors 0, 17, 65,537 and the largest unsigned word, fourth argument 3, and gate bytes 0, 4, 6 and 255. The oracle checks the local stores and final bank contents. Each extraction passed 21,515 observed cases and the same number of hook-free controls, including 5,636 bank publications per profile. The observed executions reached every decoded instruction in the native extent except the eight instructions of the two excluded range diagnostics. A preliminary verifier used an incorrect selector table. The corrected table and complete receipt above reproduce the actual bank writes.

The E2628 booking on `6f37988d` covers the single 400-byte fixed key. The native extent ends at `0x639838fc` before the literals. This record promotes it from DECOMPILED to SPEC_READY for the declared local numerical and publication contract. Live shift frequencies, later bank consumption and physical shading effects remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in shading_complete; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `shading_complete.py` | `c46c25b72be988d1d7f3540bd732106333f1e0ca6092f6ed0c37957c6d526068` |

## shading_complete.py

```python
"""Verify bounded stock YC rescaling, publication, and caller continuations."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE, ENTRY, END = 0x635c6000, 0x63983784, 0x639838fc
SRC, STACK, CONTEXT = 0x10001000, 0x10002000, 0x10003000
CALLS = {0x6398b614: 0, 0x6398b66e: 0, 0x6398b692: 3,
         0x6398b75e: 0, 0x6398b786: 3}
BANKS = dict.fromkeys(range(1,17), 0xb74)
BANKS.update(dict.fromkeys((3,4,10,11), 0xfb0))
BANKS.update({1: 0x738, 16: 0x2fc})
RATIOS = ((0, 1, 21, 255), (255, 31, 0, 19), (1, 1, 1, 1),
          (2, 255, 255, 17), (255, 3, 254, 255), (13, 16, 29, 19))
SPECIAL = [
    (0x6398b66e,1,0,5,(2,3,2,3),(1<<30,1<<30,-(1<<30),-(1<<30)-1,0)),
    (0x6398b614,16,31,5,(1,1,1,1),(1,-1,0,1,-(1<<31))),
]
for call in (0x6398b66e, 0x6398b75e):
    SPECIAL.append((call, 3, 0, 5, (82,127,82,255), (1,-13,17,0,-1)))
for selector in (0,17,0x10001,0xffffffff):
    SPECIAL.append((0x6398b614,selector,1,5,(1,1,1,1),(-7,8,-9,10,-11)))
for gate in (4,6,0xff):
    SPECIAL.append((0x6398b614,1,1,gate,(1,1,1,1),(-7,8,-9,10,-11)))


def fixtures():
    for call in CALLS:
        for selector in range(1,17):
            for shift in range(32):
                for gate_byte in (0,5):
                    ratios = ((1,1,1,1),) if call == 0x6398b614 else RATIOS[:2]+RATIOS[3:]
                    for ratio in ratios:
                        sign = -1 if (selector + shift) % 2 else 1
                        initial = tuple(sign * n for n in (32767,-18007,-32767,27013,-515003))
                        yield call, selector, shift, gate_byte, ratio, initial
    yield from SPECIAL


def trunc(numerator, divisor):
    quotient = abs(numerator) // abs(divisor)
    return -quotient if (numerator < 0) != (divisor < 0) else quotient


def oracle(initial, ratio, shift, publish):
    h, hd, v, vd = ratio
    values = list(initial)
    writes = []
    if h and v:
        for index, n, d in ((1, h, hd), (3, v, vd),
                            (0, h*h, hd*hd), (2, v*v, vd*vd)):
            product = initial[index]*n
            product = (product + (1 << 31)) % (1 << 32) - (1 << 31)
            values[index] = trunc(product, d)
            writes.append((index, values[index]))
    divisor = 1 << shift if shift < 31 else -(1 << 31)
    for index in (3, 2, 1, 0, 4):
        values[index] = trunc(values[index], divisor)
        writes.append((index, values[index]))
    return values, writes, list(enumerate(values)) if publish else []


def replay(image, trace):
    def word(address):
        return unpack_from("<I", image, address - BASE)[0]

    base = 0x6398379c + word(0x63983900)
    gate_slot, bank_slot = (base + word(addr) for addr in (0x6398390c, 0x63983910))
    gate, bank = word(gate_slot) + 31, word(bank_slot)
    shift_slot = 0x6398a420 + word(0x6398a428) + word(0x6398a42c)
    shift_source = word(shift_slot) + 0x1c8
    assert (gate, bank) == (0x6433bc8f, 0x6435cc38)
    assert word(0x639838fc) == 0x00402010
    assert word(0x6398b7c4) == 0x01010100

    cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    ranges = [(ENTRY, END), (0x635d9da0, 0x635da034), (0x6398a418, 0x6398a428)]
    ranges.extend((call-8, call+4) for call in CALLS)
    pages = {addr & ~4095: 1 for addr in (gate_slot, bank_slot, shift_slot, gate, shift_source)}
    bank_pages = sorted({(bank + offset) & ~4095 for offset in BANKS.values()})
    pages.update({page: 1 for page in bank_pages})
    for lo, hi in ranges:
        for page in range(lo & ~4095, ((hi-1) & ~4095)+1, 4096):
            pages[page] = 5
    for page, permission in pages.items():
        cpu.mem_map(page, 4096, permission)
        cpu.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (*bank_pages, shift_source & ~4095, gate & ~4095):
        cpu.mem_protect(page, 4096, 3)
    for page in (SRC, STACK, CONTEXT):
        cpu.mem_map(page, 4096, 3)
    registers = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]
    sp = STACK + 2048
    out = sp + 12
    entries, writes, divisors = [], [], []

    reached = set()

    def step(vm, pc, width, _):
        if ENTRY <= pc < END:
            reached.add(pc)
        assert any(lo <= pc < pc+width <= hi for lo, hi in ranges), hex(pc)
        if pc == 0x635d9da0:
            divisors.append(vm.reg_read(registers[1]))
        if pc == ENTRY:
            entries.append(tuple(vm.reg_read(reg) for reg in registers[:4]))

    def store(vm, kind, addr, width, value, _):
        if sp-256 <= addr and addr+width <= sp:
            return
        writes.append((addr, width, value))

    if trace:
        cpu.hook_add(u.UC_HOOK_CODE, step)
        cpu.hook_add(u.UC_HOOK_MEM_WRITE, store)
    result = sha256()
    counts = dict(cases=0, publications=0)
    witnesses = []
    for case in fixtures():
        call, selector, shift, gate_byte, ratio, initial = case
        lane = CALLS[call]
        source = bytearray(4096)
        source[:4] = pack("<I", selector)
        source[4] = int(call >= 0x6398b75e)
        source[8] = source[10] = 25 if ratio == (82,127,82,255) else 7
        source[0xdd:0xe1] = bytes(ratio)
        offset = BANKS.get(selector) if gate_byte == 5 and lane == 0 else None
        values, local, bank_writes = oracle(initial, ratio, shift, offset is not None)
        bank_expected = {page: bytearray(b"\xa5"*4096) for page in bank_pages}
        for page, data in bank_expected.items():
            cpu.mem_write(page, bytes(data))
        for index, value in bank_writes:
            addr = bank + offset + index*4
            pack_into = addr & 4095
            bank_expected[addr & ~4095][pack_into:pack_into+4] = pack("<i", value)
        cpu.mem_write(SRC, bytes(source))
        cpu.mem_write(STACK, b"\x96"*4096)
        cpu.mem_write(out, pack("<5i", *initial))
        cpu.mem_write(gate, bytes([gate_byte]))
        cpu.mem_write(shift_source, bytes([shift]))
        cpu.mem_write(CONTEXT, b"\xc3"*4096)
        writes.clear()
        cpu.reg_write(registers[0], CONTEXT+0x68)
        cpu.reg_write(a.UC_ARM_REG_LR, (call-8)|1)
        cpu.emu_start(0x6398a419, call-8, count=32)
        assert cpu.reg_read(a.UC_ARM_REG_PC) == call-8
        assert cpu.mem_read(CONTEXT,4096) == b"\xc3"*0x68 + bytes([shift]) + b"\xc3"*(4096-0x69)
        if trace:
            assert writes == [(CONTEXT+0x68, 1, shift)]
        cpu.reg_write(a.UC_ARM_REG_SP, sp)
        saved = (CONTEXT, SRC, cpu.mem_read(CONTEXT+0x68,1)[0], 0, out, 0, 0, 0)
        for reg, value in zip(registers[4:12], saved, strict=True):
            cpu.reg_write(reg, value)
        writes.clear()
        entries.clear()
        divisors.clear()
        cpu.emu_start((call-8)|1, call+4, count=5000)
        assert cpu.reg_read(a.UC_ARM_REG_PC) == call+4
        assert cpu.reg_read(a.UC_ARM_REG_SP) == sp
        assert tuple(cpu.reg_read(reg) for reg in registers[4:12]) == saved
        assert cpu.reg_read(registers[0]) == values[4] & 0xffffffff
        payload = pack("<5i", *values)
        assert cpu.mem_read(SRC,4096) == source
        assert cpu.mem_read(STACK,2048-256) == b"\x96"*(2048-256)
        assert cpu.mem_read(sp,2048) == b"\x96"*12 + payload + b"\x96"*(2048-32)
        for page, data in bank_expected.items():
            assert cpu.mem_read(page, 4096) == data
        if trace:
            assert entries == [(out, SRC, shift, lane)]
            h, hd, v, vd = ratio
            ratio_divisors = [hd, vd, hd, hd, vd, vd] if h and v else []
            assert divisors == ratio_divisors + [1 << shift]*5
            expected = [(out+4*i, 4, val & 0xffffffff) for i,val in local]
            expected.extend((bank+offset+4*i, 4, val & 0xffffffff) for i,val in bank_writes)
            assert writes == expected
        result.update(pack("<IIBB", call, selector, shift, gate_byte))
        result.update(bytes(ratio) + payload)
        counts["cases"] += 1
        counts["publications"] += bool(bank_writes)
        if case in SPECIAL:
            witnesses.append((call, selector, shift, gate_byte, values, offset))
    assert witnesses[0][4] == [0,-715827882,0,715827882,0]
    assert witnesses[1][4] == [0,0,0,0,1]
    assert all(offset is None for *_, offset in witnesses[4:])
    if trace:
        decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        stops = {0x639837a4, 0x639837a6, 0x639837a8, 0x639837b8, 0x639837ba,
                 0x639837bc, 0x639837be, 0x639837c2}
        instructions = {ins.address for lo,hi in ((ENTRY,0x63983880),(0x63983890,END))
                        for ins in decoder.disasm(image[lo-BASE:hi-BASE],lo)}
        assert reached == instructions - stops, sorted(map(hex,(instructions-stops)^reached))
    return dict(counts, digest=result.hexdigest(), shift_source=hex(shift_source),
                gate=hex(gate), bank=hex(bank), witnesses=witnesses)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    assert u.__version__ == "2.1.4"
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    index = Path(sys.argv[2]).resolve()
    index_digest = verify_index(index)
    with sqlite3.connect(index.as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT size FROM function WHERE va=?", (ENTRY,)).fetchall() == [(400,)]
        assert db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? AND kind='bl' ORDER BY site_va",
                          (ENTRY,)).fetchall() == [(call,0x6398b5a0) for call in CALLS]
    for size in (400, END-ENTRY):
        assert image.count(image[ENTRY-BASE:ENTRY-BASE+size]) == 1

    traced = replay(image, True)
    control = replay(image, False)
    assert traced == control
    print(json.dumps(dict(image=IMAGE_SHA256, index=index_digest, unicorn=u.__version__,
                          traced=traced, hook_free=control), indent=2))
```

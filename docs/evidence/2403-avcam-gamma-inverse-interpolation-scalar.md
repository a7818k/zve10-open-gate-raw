# E2403 — Rounded interpolation in the EC gamma inverse resampler

The original EC gamma inverse resampler in [E1788](1788-avcam-color-lut-and-gamma-inverse.md) calls a rounded segment interpolator at `0x63ba8e34` and uses its return value to compute work-record field +0x6c8. This replay calls the interpolator independently and checks its complete native return. The other EC interpolators studied in [E1887](1887-avcam-gamma-table-interpolation-helpers.md) use different rounding and endpoint rules.

| Corrected S9R index key | True Thumb entry | Indexed bytes | Original caller |
| --- | --- | ---: | --- |
| `0x63db8340` | `0x63db833e` | 50 | EC gamma inverse resampler at `0x63ba8d24`, BL at `0x63ba8e34` |

The true entry starts with the unsigned query comparison before falling through to the indexed PUSH. The 58,144-row index records five original BLs targeting that comparison and no direct call to the PUSH. The comparison address has no separate function row. E1788 exercised this scalar through the gamma caller and left the scalar row uncredited.

## Arithmetic contract

Registers r0–r3 hold the unsigned 32-bit query `x`, lower coordinate `l`, upper coordinate `r` and zero-extended u16 lower ordinate `a`. The routine reads upper ordinate `b` as a u16 from incoming SP. It reads that halfword even when it returns through the lower endpoint. The gamma caller supplies zero-extended u16 ordinates.

1. If `x ≤ l`, return `a`. This test wins at equal knots and when both endpoint comparisons hold on reversed coordinates.
2. If `x ≥ r`, return `b`.
3. Otherwise calculate `s = low16(r-l)`. If `s == 0`, return `a`.
4. Otherwise calculate `n = signed32(low32((x-l) × low16(b-a) + floor(s/2)))`, then return `low16(a + trunc_toward_zero(n/s))`.

For increasing u16 knots and ordinates with a nonnegative, unwrapped numerator, the interior path is ordinary rounded linear interpolation. The original signed software divider at `0x635d9da0` also executes on fixtures that wrap the biased product into a negative signed word. Wider coordinates, descending ordinates and product wraps are constructed cases for the scalar ABI. The gamma caller's reachability of such inputs, physical image response and the downstream use of the fourth packaged gamma coefficient remain open.

## Coverage and grade

Each stock extraction produces 77,568 complete native returns. The cases include 1,985 lower endpoints, 2,241 upper endpoints, 2,176 interior zero-reduced-span fallbacks and 71,166 division calls. Of the division calls, 34,014 receive a negative signed numerator. The replay sweeps every u16 query on one increasing segment and observes all 23 local instructions and both outcomes of each of the three local conditional branches.

Each invocation has a 256-instruction limit. The verifier checks divider arguments, return value, stack restoration, callee-saved registers, the four ordered stack stores and the incoming stack guards. Executable addresses are confined to the interpolator and its original divider, and data accesses to the active stack. An unexpected access, incomplete return or instruction limit fails the replay.

Advance the single S9R row `0x63db8340` from UNMAPPED to SPEC_READY for this scalar contract. The grade audit found no owning row for the key or its true-entry alias on upstream `4c855a4330ab3b86da7a35988d92831e57c91373`, topic baseline `a953a719cb14ccbf011fc0291d755fe84a3b0db4`, or the 19 then-open upstream PR heads through #855. The 58,144-function inventory is unchanged. No caller or tag receives credit from this record.

## Reproduction

Use Capstone 5.0.7 and Unicorn 2.1.4 with Python assertions enabled. Set `IMAGE_A` and `IMAGE_B` to two independently extracted stock ILCE-6400 2.00 ORIL images, and `INDEX` to the corrected SQLite index. Each image is 16,674,456 bytes, loaded at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The index used for these receipts has SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. To generate an index from the stock image, run `python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"` from the repository root and point `INDEX` to `$INDEX_DIR/avcam_map.sqlite`. The verifier checks the image hash, index metadata, row identity and exact call edges. SQLite serialization may vary with the local build.

From the repository root:

```sh
receipts=$(mktemp -d)
awk '/^```python$/{copy=1; next} /^```$/{if(copy) exit} copy' \
  docs/evidence/2403-avcam-gamma-inverse-interpolation-scalar.md > "$receipts/verify.py"
python -B "$receipts/verify.py" "$INDEX" "$IMAGE_A" > "$receipts/image-a.json"
python -B "$receipts/verify.py" "$INDEX" "$IMAGE_B" > "$receipts/image-b.json"
cmp "$receipts/image-a.json" "$receipts/image-b.json"
```

Both receipts have SHA-256 `70b633c52dc65f24ad0d6b17fad02a63aaac957c7f3262b689f950cd3297075d`. Their case digest is `d8c19a9e076c879c99170362ca6e17fb16ea5b483157ea30cb0564f14a58ab91`.

## Executable verifier

```python
"""Replay the original endpoint-clamped EC gamma segment interpolator."""
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
import unicorn as u
from unicorn import arm_const as a

BASE, SIZE = 0x635C6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, KEY, END = 0x63DB833E, 0x63DB8340, 0x63DB8372
DIV, DIV_END = 0x635D9DA0, 0x635DA034
SP, STOP = 0x23400800, 0x24000000
ARGS = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)
PRESERVED = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(4, 12))
SEEDS = tuple(0x53535300 + i for i in range(len(PRESERVED)))
CALLERS = (
    (0x63B629DA, 0x63B6236C), (0x63B7DCAA, 0x63B7D0FC),
    (0x63BA4F8E, 0x63BA4C04), (0x63BA8E34, 0x63BA8D24),
    (0x63BC8666, 0x63BC84D4),
)


def model(x, left, right, low, high_word):
    high = high_word % 65536
    if x <= left:
        return low, "left", None
    if x >= right:
        return high, "right", None
    span = (right - left) % 65536
    if span == 0:
        return low, "zero_span", None
    raw = ((x - left) * ((high - low) % 65536) + span // 2) % 2**32
    signed = raw if raw < 2**31 else raw - 2**32
    quotient = abs(signed) // span
    if signed < 0:
        quotient = -quotient
    return (low + quotient) % 65536, "interior", (raw, span)


def cases():
    ordinates = (0, 1, 2, 7, 32767, 32768, 65534, 65535)
    for (left, right), (low, high) in product(
        ((0, 0), (5, 4), (5, 5), (0, 1), (50, 52), (8, 11), (0, 65535),
         (555, 556), (0, 65536), (2, 65539), (0, 131072), (0, 0xffffffff),
         (0x7fffff00, 0x80000001), (0x80000000, 0xffffffff)),
        product(ordinates, repeat=2),
    ):
        span = max(0, right - left)
        xs = {0, max(0, left - 1), left, left + 1, right, max(0, right - 1),
              min(0xffffffff, right + 1), 0xffffffff}
        xs.update(left + span * i // 16 for i in range(17))
        for x in sorted(xs):
            yield x, left, right, low, high | 0xa5700000
    for x in range(65536):
        yield x, 0, 65535, 0, 65535


def verify(index, path):
    image = path.read_bytes()
    assert len(image) == SIZE and hashlib.sha256(image).hexdigest() == SHA
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("select count(*) from function").fetchone() == (58144,)
        assert db.execute("select value from meta where key='image_sha256'").fetchone() == (SHA,)
        assert db.execute("select size,region,origins from function where va=?", (KEY,)).fetchone() == (50, "code", "prologue")
        assert db.execute("select 1 from function where va=?", (ENTRY,)).fetchone() is None
        for addr, expected in ((ENTRY, CALLERS), (KEY, ())):
            assert tuple(db.execute("select site_va,caller_va from call_edge where callee_va=? order by site_va", (addr,))) == expected
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    calls = [(site, ENTRY) for site, _ in CALLERS] + [(0x63DB8362, DIV)]
    for site, target in calls:
        instruction, = decoder.disasm(image[site-BASE:site-BASE+4], site)
        assert instruction.mnemonic == "bl" and int(instruction.op_str[1:], 16) == target
    body = {i.address for i in decoder.disasm(image[ENTRY-BASE:END-BASE], ENTRY)}
    assert max(body) == END-2

    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {address & ~4095 for address in (ENTRY, END - 1, DIV, DIV_END - 1)}
    for page in sorted(pages):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page - BASE:page - BASE + 4096])
    vm.mem_map(SP & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(STOP, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    pristine = vm.context_save()
    hits, pcs, reads, writes, divides = set(), [], [], [], []
    edges = set()

    def on_code(cpu, pc, size, _):
        assert pc in body or DIV <= pc < DIV_END, (hex(pc), size)
        if pc in body:
            pcs.append(pc)
        if pc == DIV:
            divides.append(tuple(cpu.reg_read(reg) for reg in ARGS[:2]))

    def on_read(_, access, address, size, value, data):
        assert SP-16 <= address < address+size <= SP+2
        reads.append((address, size))

    def on_write(_, access, address, size, value, data):
        assert SP-16 <= address < address+size <= SP
        writes.append((address, size))

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    stats = Counter()
    digest = hashlib.sha256()
    guards = struct.pack("<IIII", 0x3c3c3c3c, 0x45454545, 0x51515151, 0xeaeaeaea)
    for arguments in cases():
        expected, route, division = model(*arguments)
        vm.context_restore(pristine)
        for events in (pcs, reads, writes, divides):
            events.clear()
        for reg, value in zip(ARGS, arguments):
            vm.reg_write(reg, value)
        for reg, value in zip(PRESERVED, SEEDS):
            vm.reg_write(reg, value)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        vm.reg_write(a.UC_ARM_REG_LR, STOP|1)
        incoming = struct.pack("<I", arguments[-1]) + guards
        vm.mem_write(SP, incoming)
        vm.emu_start(ENTRY|1, STOP, count=256)
        assert vm.reg_read(a.UC_ARM_REG_PC) == STOP and vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert tuple(vm.reg_read(reg) for reg in PRESERVED) == SEEDS
        got = vm.reg_read(ARGS[0])
        assert got == expected, (arguments, got, expected)
        assert bytes(vm.mem_read(SP, len(incoming))) == incoming
        assert [event for event in reads if event[0] >= SP] == [(SP, 2)]
        assert writes == [(SP-offset, 4) for offset in (16, 12, 8, 4)]
        assert divides == ([] if division is None else [division]), (arguments, divides, division)
        hits.update(pcs)
        edges.update(zip(pcs, pcs[1:]))
        stats[route] += 1
        if division and division[0] >= 2**31:
            stats["signed_negative_numerator"] += 1
        digest.update(struct.pack("<6I", *arguments, got))

    assert hits == body
    assert all(sum(source == branch for source, _ in edges) == 2
               for branch in (0x63DB834A, 0x63DB834E, 0x63DB8354))
    return dict(sha256=SHA, capstone=capstone.__version__,
                unicorn=u.__version__, body_instructions=len(hits),
                routes=dict(stats), case_sha256=digest.hexdigest())


if __name__ == "__main__":
    print(json.dumps(verify(*map(Path, sys.argv[1:])), indent=2))
```

# E2073 — YC CaptureAfterDev interpolation adapter and signed coefficient leaf

Both exact S9R entries are supported by original code in the ILCE-6400
v2.00 image, 16,674,456 bytes at `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Indexed entry | Bytes | Original evidence | Proposed grade |
| --- | ---: | --- | --- |
| `0x63d45ed8` | 42 | Native input-to-tail arithmetic and exact outgoing fields | `UNMAPPED` → `LOCATED` |
| `0x63d419a8` | 26 | Signed interpolation with a native return and proven YC coefficient-surface caller | `UNMAPPED` → `SPEC_READY` |

## Capture adapter

The original caller at `0x639a0bd4` references
`YC: api_YC_CaptureAfterDev` at `0x63f2a719`. Its BL at
`0x639a0c62` and a second direct BL at `0x639a0aae` target
`0x63d45ed8`. Both load an unsigned halfword at a prepared base
plus `0x62` into R0. Inside the adapter, the stock interpolation
leaf `0x63d4196c` receives knots 0 and 16,384 with ordinates 0 and
128. For the admitted range of x from 0 through 16,384, the
independent exact-rational oracle rounds x/128 to the nearest
integer, with half ties upward. The replay checks both endpoints
and one below, on, and one above all 128 ties. The original
adapter reads unsigned halfwords at input R1+0x28c and +0x29e.
At the real tail `0x639809f8`, it supplies the rounded result,
those two zero-extended halfwords, and incoming R2 in R0–R3.
SP, caller LR and callee-saved registers are restored.

The experiment stops at that tail before any of its instructions
execute. E1959 credits a separate interior window of the 2,844-byte
tail target. The adapter's execution has no independent native
return of its own. Since its downstream result remains open, its
new credit is limited to `LOCATED`.

## Signed coefficient interpolation

E1956 identifies the original YC coefficient-surface owner
`0x6397fd3c`, its two incoming calls, and three original calls
at `0x6397fe12/0x6397fe54/0x6397fe72` into this leaf. For ordered
u16 positions with x0 ≤ x ≤ x1 and signed halfword endpoints y0
and y1, the native leaf calculates y0 plus the nearest integer
to `(x−x0)×(y1−y0)/(x1−x0)`, rounding ties away from zero.
The signed product, biased numerator and arithmetic quotient must
fit signed 32-bit range. A zero span returns y0. R0 is the
sign-extended low halfword. The independent exact-rational oracle
covers rising and falling extrema, constant rows, signed half ties,
zero width, and interior offsets at two coordinate bases. The
replay checks nested divider operands, original return, restored
SP and callee-saved registers, with no non-stack writes.

## Prior credit and reproduction

E1873 held the signed leaf despite native numeric results because
named photographic ownership was still open. Its joint introduction
with E1874 at `0a1f950e` added exactly eight S9R `SPEC_READY`
entries. The explicit count is five E1873 entries and three E1874
rectangles. E1956 later calls the signed leaf “already-credited” in
prose. The joint E1955–E1957 delta at `275601aa` establishes the
actual allocation. Its four `SPEC_READY` increases are two E1955
threshold routines, the E1956 coefficient surface and the E1957
crop promotion. The E1956 adapter `0x63d45eac` accounts for the
offsetting `LOCATED` addition. Neither bundle credits the signed
leaf or the distinct adapter `0x63d45ed8`. The pinned evidence and
exact-address JSONL audit verifies this on `14eada64` and `bccdfd28`.
No earlier entry changes grade.

Both independent extractions gave identical receipts with 386
adapter tail stops and 576 signed leaf returns. Receipt SHA-256
`9d6ff757e0cfe77ae4cebf61d9bc3d60a540772fd15b76822349210358c179ee`.

Use Python with Capstone 5.0.7 and Unicorn 2.1.4 from the repository
root. Set `PACKET` to the directory of the two scripts, `IMAGE_A` and
`IMAGE_B` to independent stock extractions, and `INDEX_DIR` to a fresh
index directory. Keep the two baseline and two historical evidence
commits locally available for the read-only membership audit.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
PYTHONPATH=. python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" 14eada64 bccdfd28
python "$PACKET/verify.py" "$IMAGE_A" > "$PACKET/receipt.json"
python "$PACKET/verify.py" "$IMAGE_B" > "$PACKET/receipt-repeat.json"
cmp "$PACKET/receipt.json" "$PACKET/receipt-repeat.json"
shasum -a 256 "$PACKET/receipt.json"
```

### verify.py

```python
"""Replay the original YC adapter prefix and its separate signed interpolation leaf."""
from fractions import Fraction
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ADAPTER, TAIL, SIGNED = 0x63d45ed8, 0x639809f8, 0x63d419a8
STACK, SOURCE, DEST, RETURN = 0x13000000, 0x13002000, 0x13003000, 0x13004000
SP = STACK+0x800
REGS = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)
SAVED = (a.UC_ARM_REG_R4, a.UC_ARM_REG_R5, a.UC_ARM_REG_R6, a.UC_ARM_REG_R7,
         a.UC_ARM_REG_R8, a.UC_ARM_REG_R9, a.UC_ARM_REG_R10, a.UC_ARM_REG_R11)
MASK = 0xffffffff
SPANS = ((ADAPTER, ADAPTER+42), (0x63d4195a, 0x63d41986),
         (0x63d41986, SIGNED+26), (0x635d9b28, 0x635da034))


def nearest(numerator, denominator):
    if not denominator:
        return 0
    magnitude = Fraction(abs(numerator), denominator) + Fraction(1, 2)
    return (-1 if numerator < 0 else 1) * int(magnitude)


class Replay:
    def __init__(self, image):
        assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
        vm = self.vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        pages = {addr&~4095 for lo, hi in SPANS for addr in (lo, hi-1)}
        pages.add(TAIL&~4095)
        for page in pages:
            vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(page, image[page-BASE:page-BASE+4096])
        vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(SOURCE, 4096, u.UC_PROT_READ)
        vm.mem_map(DEST, 4096, u.UC_PROT_READ)
        vm.mem_map(RETURN, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE, self.step)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.read)

    def prepare(self, args, stop):
        vm = self.vm
        self.stop = stop
        self.last = None
        self.calls = []
        self.data_reads = []
        vm.mem_write(STACK, b"\xa5"*4096)
        for reg, value in zip(REGS, args):
            vm.reg_write(reg, value&MASK)
        for j, reg in enumerate(SAVED):
            vm.reg_write(reg, 0xa1010100+j)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        vm.reg_write(a.UC_ARM_REG_LR, RETURN|1)

    def step(self, vm, pc, width, _):
        if pc == TAIL:
            assert pc == self.stop and self.last == 0x63d45efe
            self.last = pc
            vm.emu_stop()
            return
        assert any(lo <= pc < pc+width <= hi for lo, hi in SPANS), hex(pc)
        if pc in (0x63d4196c, 0x63d41986):
            args = tuple(vm.reg_read(reg) for reg in REGS)
            word = bytes(vm.mem_read(vm.reg_read(a.UC_ARM_REG_SP), 2)).hex() if pc == 0x63d4196c else ""
            self.calls.append((pc, args, word))
        self.last = pc

    def write(self, vm, kind, address, size, value, _):
        assert SP-96 <= address < address+size <= SP

    def read(self, vm, kind, address, size, value, _):
        if SOURCE <= address < RETURN:
            assert self.stop == TAIL and address in (SOURCE+0x28c, SOURCE+0x29e) and size == 2
            self.data_reads.append((address, size))
        else:
            assert SP-96 <= address < address+size <= SP+2

    def execute(self, entry):
        vm = self.vm
        vm.emu_start(entry|1, RETURN, count=700)
        assert vm.reg_read(a.UC_ARM_REG_PC) == self.stop
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert tuple(vm.reg_read(reg) for reg in SAVED) == tuple(0xa1010100+j for j in range(8))
        return tuple(vm.reg_read(reg) for reg in REGS)

    def adapter(self, x, field1, field2):
        self.prepare((x, SOURCE, DEST, 0x71717171), TAIL)
        self.vm.mem_write(SOURCE+0x28c, pack("<H", field1))
        self.vm.mem_write(SOURCE+0x29e, pack("<H", field2))
        result = self.execute(ADAPTER)
        assert self.last == TAIL
        assert self.vm.reg_read(a.UC_ARM_REG_LR) == RETURN|1
        assert self.calls == [(0x63d4196c, (x, 0, 0x4000, 0), "8000")]
        assert self.data_reads == [(SOURCE+0x28c, 2), (SOURCE+0x29e, 2)]
        assert result == (nearest(x, 128), field1, field2, DEST)
        return [x, field1, field2, result[0]]

    def signed(self, x, x0, x1, y0, y1):
        self.prepare((x, x0, x1, y0), RETURN)
        self.vm.mem_write(SP, pack("<h", y1))
        result = self.execute(SIGNED)[0]
        span = x1-x0
        numerator = (x-x0)*(y1-y0)
        assert len(self.calls) == 1
        assert self.calls[0][0] == 0x63d41986 and self.calls[0][1][:2] == (numerator&MASK, span)
        assert self.last == SIGNED+24 and not self.data_reads
        assert result == (y0+nearest(numerator, span))&MASK
        return [x, x0, x1, y0, y1, result]


def verify(image):
    replay = Replay(image)
    samples = {0, 0x4000} | {128*i+64+delta for i in range(128) for delta in (-1, 0, 1)}
    adapter = [replay.adapter(x, (17*x+0x8000)&0xffff, (0xffff-31*x)&0xffff) for x in sorted(samples)]
    widths = (0, 1, 2, 3, 5, 8, 64, 257)
    endpoints = ((-32768, 32767), (32767, -32768), (-17, -17), (-1, 0),
                 (0, -1), (-3, 4), (4, -3), (3, 13), (13, 3))
    signed = []
    for x0, width, (y0,y1) in product((0, 0x7f00), widths, endpoints):
        for tick in sorted({0, min(width,1), width//2, (width+1)//2, max(0,width-1), width}):
            signed.append(replay.signed(x0+tick, x0, x0+width, y0, y1))
    return {"image_sha256": SHA, "adapter_stops": len(adapter), "signed_returns": len(signed),
            "values_sha256": sha256(json.dumps([adapter, signed]).encode()).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Match native YC entries, call ownership and historical row accounting."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards
from verify import ADAPTER, BASE, SHA, SIGNED, TAIL

SHARD = "docs/avcam-map/shards/S9R_residue.json"
E1873 = "docs/evidence/1873-avcam-yc-rounding-and-yknee-recurrence.md"
E1956 = "docs/evidence/1956-avcam-yc-coefficient-surface-and-capture-fields.md"
EDGES = (
    (0x639a0aae, 0x639a0a20, ADAPTER), (0x639a0c62, 0x639a0bd4, ADAPTER),
    (0x63d45eea, ADAPTER, 0x63d4196c), (0x6398057c, 0x6398047a, 0x6397fd3c),
    (0x63980cb0, TAIL, 0x6397fd3c), (0x6397fe12, 0x6397fd3c, SIGNED),
    (0x6397fe54, 0x6397fd3c, SIGNED), (0x6397fe72, 0x6397fd3c, SIGNED),
)


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def compare_counters(ref, expected):
    names = ("unmapped", "located", "decompiled", "spec_ready")
    before, after = (json.loads(git("show", f"{rev}:{SHARD}"))["functions"]
                     for rev in (ref+"^", ref))
    actual = tuple(after[name]-before[name] for name in names)
    assert actual == expected, (ref, actual)
    return list(actual)


def membership(image, index, refs):
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def insn(pc):
        o = next(decoder.disasm(image[pc-BASE:pc-BASE+4], pc))
        return o.mnemonic, o.op_str

    assert insn(0x63d45efe) == ("b.w", f"#{TAIL:#x}")
    assert insn(0x63d45eee) == ("ldrh.w", "r1, [r4, #0x28c]")
    assert insn(0x63d45ef2) == ("ldrh.w", "r2, [r4, #0x29e]")
    assert insn(0x639a0c5a) == ("ldrh.w", "r0, [r3, #0x62]")
    assert insn(0x639a0aa6) == ("ldrh.w", "r0, [r3, #0x62]")
    assert insn(0x63d419ac) == ("ldrsh.w", "r3, [sp, #8]")
    assert insn(0x63d419be) == ("sxth", "r0, r0")
    with shards._connect(index) as db:
        data = shards._signals(db)
        owner = shards._propagate(shards._own_domains(data), data)
        assert data["meta"]["image_sha256"] == SHA and len(data["functions"]) == 58144
        for addr, size in ((ADAPTER,42),(SIGNED,26)):
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (addr,)).fetchall() == [(size,"code","prologue")]
            assert owner.get(addr, "9R") == "9R"
        for site, caller, target in EDGES:
            assert insn(site) == ("bl", f"#{target:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'", (site,caller,target)).fetchone()
        assert db.execute("SELECT 1 FROM string_ref WHERE function_va=0x639a0bd4 AND string_va=0x63f2a719").fetchone()
        off = 0x63f2a719-BASE
        assert image[off:].startswith(b"YC: api_YC_CaptureAfterDev")
    historical = {
        "0a1f950e": compare_counters("0a1f950e", (-8, 0, 0, 8)),
        "275601aa": compare_counters("275601aa", (-4, 0, 0, 4)),
    }
    for ref in refs:
        old_math = git("show", f"{ref}:{E1873}")
        surface = git("show", f"{ref}:{E1956}")
        signed_row, = [line for line in old_math.splitlines() if line.startswith("| 0x63d419a8 |")]
        assert "| Hold |" in signed_row
        assert not any(line.startswith(("| 0x63d419a8 |","| 0x63d45ed8 |")) for line in surface.splitlines())
        assert "already-credited interpolator" in surface
        found = subprocess.run(["git","grep","-niE","63d419a8|63d45ed8",ref,"--","docs/avcam-map/*.jsonl","docs/evidence"],
                               capture_output=True, text=True)
        assert found.returncode == 0, found.stderr
        paths = {line.split(":",3)[1] for line in found.stdout.splitlines()}
        assert paths == {E1873,E1956}, paths
    return {"prior_revisions": refs, "historical_deltas": historical, "rows": ["0x63d419a8","0x63d45ed8"]}


if __name__ == "__main__":
    print(json.dumps(membership(Path(sys.argv[1]).read_bytes(), sys.argv[2], sys.argv[3:] or ["14eada64", "bccdfd28"]), indent=2))
```

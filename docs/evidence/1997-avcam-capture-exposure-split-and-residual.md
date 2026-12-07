# E1997 — Capture exposure components and signed residual

The ILCE-6400 v2.00 ORIL image is 16,674,456 bytes, based at
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E1988 and E1992 establish the neighboring capture-calibration and
capture-metadata paths in the same stock source. The original
`EC_CaptureRaw.cpp` owner at `0x63b85bbc` calls `0x63b74500`
at `0x63b85e9a`. That caller passes the component inputs and the
pointers to its two halfword locals at `0x63b7467e`. The callee
`0x63db8820` is an exact 140-byte S9R entry.

Write `x, lo, hi, lower_bias` for the unsigned halfword-valued inputs
in r0–r3. The fifth input, `upper_bias`, is a halfword at incoming
SP. The output pointers occupy incoming SP+4 and SP+8. Fixtures
use distinct aligned output halfwords, disjoint from the stack.
Let `T(c,b) = max(0,c+b-4096) mod 65536`. The ordered split is

| First applicable condition | Pair written | Residual before signed narrowing |
| --- | --- | --- |
| x ≥ T(hi,upper_bias) | hi, upper_bias | x − T(hi,upper_bias) |
| x ≥ hi | hi, x+4096−hi | 0 |
| x ≥ lo | x, 4096 | 0 |
| x ≥ T(lo,lower_bias) | lo, x+4096−lo | 0 |
| Otherwise | lo, lower_bias | x − T(lo,lower_bias) |

The return is the residual narrowed to signed 16 bits and sign-extended
to r0. The six-byte clamp leaf at `0x63db881a` runs as original code
and has no independently indexed row. The verifier checks both outputs,
their store order, neighbor bytes, input stack loads, route-specific
PC, native return, restored SP and preserved r4–r11. Each extraction
covers 648 combinations with 328, 87, 60, 24 and 149 cases in the table's
order. The domain is the local operation on prepared exposure codes
with lo ≤ hi. The cases cover equal boundaries, zero, adjustment and
residual routes, signed narrowing on both sides and threshold wrap.
Runtime bias production and the photographic or physical interpretation
of the two components remain open.

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected project
SQLite index. Set PACKET to the directory holding both scripts. Run
from the checkout root with independently extracted inputs.

Save the two scripts below in the directory named by `PACKET`. Run them from the repository root.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is
`a04bdc1ac63e7a4389ca9e00b69ed9e112b8723a4b1f6f5e6ef887a0a5e80f0a`.
The membership script accepts prior ledger files after the index path for the
overlap check. The exact target was absent from the published evidence
and address ledgers on main e888e0ba, #405 and stacked #411 db2a70ef,
and prior local proposal files. This supports one `UNMAPPED → SPEC_READY`
transition, worth `30/58144` or approximately 0.000516 percentage points.

### verify.py

```python
"""Replay the stock capture exposure split with distinct private halfword outputs."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, CODE_LO, CODE_HI = 0x63db8820, 0x63db881a, 0x63db88ac
STACK, OUT, RET = 0x10000000, 0x10001000, 0x10002000
SP = STACK + 2048
R = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(12))
SAVED = tuple(0x32415700 + i for i in range(8))


def model(x, lo, hi, lower_bias, upper_bias):
    b = 4096
    lat = max(0, hi + upper_bias - b) % 65536
    if x >= lat:
        route, pair, remainder = "upper", (hi, upper_bias), x - lat
    elif x >= hi:
        route, pair, remainder = "upper_adjust", (hi, x + b - hi), 0
    elif x >= lo:
        route, pair, remainder = "lower", (x, b), 0
    else:
        lat = max(0, lo + lower_bias - b) % 65536
        if x >= lat:
            route, pair, remainder = "lower_adjust", (lo, x + b - lo), 0
        else:
            route, pair, remainder = "lower_residual", (lo, lower_bias), x - lat
    return route, pair, ((remainder + 32768) % 65536 - 32768) & 0xffffffff


def replay(data):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(CODE_LO & ~4095, 4096, 5)
    vm.mem_write(CODE_LO, data[CODE_LO-BASE:CODE_HI-BASE])
    vm.mem_map(STACK, 8192, 3)
    vm.mem_map(RET, 4096, 5)
    reads, writes, routes_seen = [], [], []
    branch_pc = {0x63db8852: "upper", 0x63db8866: "upper_adjust",
                 0x63db8878: "lower", 0x63db888c: "lower_adjust",
                 0x63db889a: "lower_residual"}

    def code(cpu, pc, size, _):
        assert CODE_LO <= pc < pc + size <= CODE_HI
        if pc in branch_pc:
            routes_seen.append(branch_pc[pc])

    def memory(cpu, kind, address, size, value, _):
        if SP - 40 <= address < address + size <= SP:
            return
        if kind == u.UC_MEM_READ:
            reads.append((address, size))
            assert (address, size) in ((SP, 2), (SP+4, 4), (SP+8, 4))
        else:
            assert size == 2 and address in (OUT+4, OUT+10)
            writes.append((address, value & 65535))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    digest, routes = sha256(), {}
    for x, (lo, hi), (lower_bias, upper_bias) in product(
        (0, 1, 100, 4094, 4095, 4096, 4097, 4351, 4352, 4353, 8191, 8192,
         8193, 16384, 32767, 32768, 65534, 65535),
        ((0,0), (1,4096), (4096,4352), (4096,4096), (4096,8192), (32768,65535)),
        ((0,0), (1,4096), (4096,4096), (8192,4095), (32768,32768), (65535,65535)),
    ):
        route, pair, r0 = model(x, lo, hi, lower_bias, upper_bias)
        out0, out1 = OUT+10, OUT+4
        vm.mem_write(SP-40, b"\xd4"*56)
        vm.mem_write(SP, pack("<III", 0xa7c20000 | upper_bias, out0, out1))
        vm.mem_write(OUT, b"\xa5"*16)
        for reg, value in zip(R, (x, lo, hi, lower_bias, *SAVED)):
            vm.reg_write(reg, value)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RET | 1)
        reads.clear()
        writes.clear()
        routes_seen.clear()
        vm.emu_start(ENTRY | 1, RET, count=80)
        assert routes_seen == [route]
        assert vm.reg_read(arm.UC_ARM_REG_PC) == RET
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert tuple(vm.reg_read(r) for r in R[4:]) == SAVED
        assert vm.reg_read(R[0]) == r0, (x, lo, hi, lower_bias, upper_bias)
        assert reads == [(SP, 2), (SP+4, 4), (SP+8, 4)]
        assert writes == list(zip((out0, out1), pair))
        assert bytes(vm.mem_read(OUT,16)) == b"\xa5"*4+pack("<H",pair[1])+b"\xa5"*4+pack("<H",pair[0])+b"\xa5"*4
        routes[route] = routes.get(route, 0) + 1
        digest.update(pack("<7HI", x, lo, hi, lower_bias, upper_bias, *pair, r0))
    assert len(routes) == 5
    return {"cases":sum(routes.values()), "routes":routes, "outputs_sha256":digest.hexdigest()}


if __name__ == "__main__":
    assert __debug__
    stock = Path(sys.argv[1]).read_bytes()
    assert len(stock) == 16_674_456 and sha256(stock).hexdigest() == SHA
    print(json.dumps({"image_sha256":SHA, **replay(stock)}, sort_keys=True, indent=2))
```

### membership.py

```python
"""Check capture source ownership, exact native call sites and supplied prior ledgers."""
from hashlib import sha256
from pathlib import Path
import json
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards
from verify import BASE, ENTRY, SHA

EDGES = ((0x63b85e9a, 0x63b85bbc, 0x63b74500),
         (0x63b7467e, 0x63b74500, ENTRY))
SOURCE = 0x63f79d63
LABEL = b"EC_CaptureRaw.cpp\0"


def verify(image, index, prior):
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    assert image[SOURCE-BASE:SOURCE-BASE+len(LABEL)] == LABEL
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    with shards._connect(index) as db:
        data = shards._signals(db)
        owner = shards._propagate(shards._own_domains(data), data)
        assert data["meta"]["image_sha256"] == SHA and len(data["functions"]) == 58144
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (ENTRY,)).fetchall() == [(140, "code", "prologue")]
        assert owner.get(ENTRY,"9R") == "9R"
        assert db.execute("SELECT 1 FROM function WHERE va=?", (0x63db881a,)).fetchone() is None
        assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?", (EDGES[0][1], SOURCE)).fetchone()
        for site, caller, callee in EDGES:
            insn = next(cs.disasm(image[site-BASE:site-BASE+4], site))
            assert (insn.mnemonic, insn.op_str) == ("bl", f"#{callee:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'",
                              (site, caller, callee)).fetchone()
    pattern = re.compile(rf"(?<!\w)(?:{ENTRY:#x}|{ENTRY})(?!\w)", re.I)
    for path in prior:
        assert not pattern.search(path.read_text()), f"possible overlap in {path}"
    return {"size":140, "shard":"9R", "denominator":58144,
            "overlap_inputs":len(prior), "entry":f"{ENTRY:#x}"}


if __name__ == "__main__":
    assert __debug__
    image, index, *prior = map(Path, sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(), index, prior), indent=2, sort_keys=True))
```

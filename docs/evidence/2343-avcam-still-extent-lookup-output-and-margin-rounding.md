# E2343 — Still-image extent lookup output and margin rounding

E1802 identifies the original lookup at `0x638df004` and its stock table. E1899 maps seventeen selectors of the still-image extent owner at `0x638df920`. Selectors 9 and 13 both call the lookup, which asks a separate provider for a width and height. This study verifies how each selector uses the pair. The data provider's result remains unknown.

| Still-image selector | Call to the lookup | Continuation | Use of width and height |
| --- | --- | --- | --- |
| 9 | `0x638dfaf4` | `0x638dfaf8` | Enforce minimum margins of 80 and 12, then round the width up to 32. |
| 13 | `0x638dfb60` | `0x638dfb64` | Copy both halfwords directly to output +0x34 and +0x36. |

**Before the lookup result.** The first replay starts at the original still-image extent entry. The stock halfword branch table selects the two call sites. Both pass a private four-byte destination at caller SP+0xc, a size selector of zero and the angle and aspect inputs from the caller's context. The original lookup obtains the key from the stock table at `0x6453f6e4`. Execution stops on entry to `0x635dd5a8` with the observed key and the address of the lookup's four-byte result area. Selector 9 has already copied the baseline width and height to the output. Selector 13 has not touched it.

**After the lookup result.** A separate emulator starts at `0x638df0ac`, the instruction after the provider call. Its private stack reproduces the observed geometry frames and contains an explicitly supplied pair of unsigned halfwords. Caller-saved registers r0–r3 and LR are independently seeded. The lookup copies both supplied halfwords to its caller's private destination, sets r0 to one, and returns to the original still-image code. Neither experiment executes the provider or links a table key to a measured pair.

For selector 9 the original compares each baseline halfword to the widened width + 80 or height + 12. A strictly larger bound replaces the corresponding baseline. The halfword store narrows the selected value before the width is loaded for alignment, so margin arithmetic can wrap on a prepared input near 65,535. The original `0x63d3258e` rounds the resulting width up to a multiple of 32 and narrows it again to a halfword. This aligned width is also returned in r0. For a baseline and supplied pair both equal to 1920 × 1080, the original produces **2016 × 1092**. Selector 13 produces **1920 × 1080** and returns one. Physical dimensions and the set of pairs produced by an actual camera are outside this experiment.

Each stock image reproduces 576 prefix stops and 576 independent suffix returns per selector. Across the 576 selector-9 cases, the original selects the width margin 304 times and the height margin 320 times. The width margin wraps in 64 cases, the height margin wraps in 128, and width alignment narrows to zero in 176. The replay checks the complete private output page and the stack, together with the saved registers, final SP and returned word. There are no memory callbacks or changes to CPSR.

The corrected 226-byte S9R lookup entry advances from UNMAPPED to LOCATED. Membership resolves all seven incoming direct calls and four outgoing direct calls. Earlier studies stop at the provider, cite the lookup as a boundary, or use its address as a literal range end. The separate E1899 still-image owner and the shared alignment routine retain their existing attribution.

## Reproduction

Save the two Python fences in `PACKET`. Run from the repository root with Python assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-row index. Each independently unpacked ILCE-6400 v2.00 stock ORIL image has 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f ac37ca11
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f ac37ca11
```

The matching receipt SHA-256 is `cbd0c348a552aecfd5d6c1dd7a6a7115e71095f217c87be7829e06be18349bbb`.

### verify.py

```python
"""Replay the still-image geometry lookup and its two independent post-lookup windows."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER, LOOKUP, PROVIDER = 0x638df920, 0x638df004, 0x635dd5a8
SUFFIX, ROUND = 0x638df0ac, 0x63d3258e
SLOT, TABLE = 0x645a970c, 0x6453f6e4
ROUTES = {9: (0x638dfada, 0x638dfaf4), 13: (0x638dfb4e, 0x638dfb60)}
STACK, CTX, RECORD, RETURN = 0x23430000, 0x23431000, 0x23432000, 0x23433000
SP = STACK + 2048
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CALLEE_SAVED = list(range(4, 12))
CODE = ((OWNER, 0x638df932), (0x638dfada, 0x638dfb20), (0x638dfb4e, 0x638dfb72),
        (0x638dfb92, 0x638dfb96), (LOOKUP, 0x638df0c4), (ROUND, ROUND + 12))


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA
    assert unpack_from("<I", image, SLOT - BASE)[0] == TABLE
    return image


class Replay:
    def __init__(self, image):
        self.vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        pages = {p for lo, hi in CODE for p in range(lo & ~4095, ((hi - 1) & ~4095) + 4096, 4096)}
        for page in pages | {SLOT & ~4095, TABLE & ~4095}:
            self.vm.mem_map(page, 4096, 5 if page in pages else 1)
            self.vm.mem_write(page, image[page - BASE:page - BASE + 4096])
        for page in (STACK, CTX, RECORD):
            self.vm.mem_map(page, 4096, 1 if page == CTX else 3)
        self.vm.hook_add(uc.UC_HOOK_CODE, self.step)
        self.pcs = []

    def step(self, vm, pc, size, _):
        assert any(lo <= pc < pc + size <= hi for lo, hi in CODE), hex(pc)
        self.pcs.append(pc)
        if pc == ROUND:
            self.round_args.append((vm.reg_read(REGS[0]), vm.reg_read(REGS[1])))
        if pc == LOOKUP:
            self.lookup_args.append(tuple(vm.reg_read(reg) for reg in REGS[:4]))
        if pc == 0x638df0a4:
            self.key_indices.append(vm.reg_read(REGS[8]))

    def start(self, pc, stop, regs, sp, lr, stack, context, record):
        vm = self.vm
        for reg, value in zip(REGS, regs, strict=True):
            vm.reg_write(reg, value)
        vm.reg_write(arm.UC_ARM_REG_SP, sp)
        vm.reg_write(arm.UC_ARM_REG_LR, lr)
        vm.mem_write(STACK, bytes(stack))
        vm.mem_write(CTX, bytes(context))
        vm.mem_write(RECORD, bytes(record))
        self.pcs, self.round_args, self.lookup_args, self.key_indices = [], [], [], []
        vm.emu_start(pc | 1, stop, count=160)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop
        assert vm.mem_read(CTX, 4096) == context


def verify(image):
    prefix, suffix = Replay(image), Replay(image)
    totals, digest = Counter(), sha256()
    defaults = [0x16100000 + i * 0x1001 for i in range(13)]
    # Separate observation windows. The second machine starts at SUFFIX with a
    # prepared pair in the lookup's private scratch. The provider never executes.
    def check(selector, aspect, aux, angle, baseline, pair):
        context = bytearray([0xa9]) * 4096
        for offset, value in ((0x34, aspect), (0x7c, aux), (0x80, angle)):
            pack_into("<I", context, offset, value)
        record = bytearray([0x59]) * 4096
        pack_into("<HH", record, 0, *baseline)
        stack = bytes([0xc7]) * 4096
        regs = defaults.copy()
        regs[:3] = (selector, CTX, RECORD)
        prefix.start(OWNER, PROVIDER, regs, SP, RETURN | 1, stack, context, record)
        vm = prefix.vm
        lookup_sp = SP - 72
        dst = SP - 32 + 12
        probe_regs = [vm.reg_read(r) for r in REGS]
        index = 2 * (1, 4, 3, 0)[aspect] + int(aux == 1 or angle in (1, 2))
        assert probe_regs[:2] == [unpack_from("<I", image, TABLE - BASE + 4 * index)[0], lookup_sp]
        assert probe_regs[6] == dst and vm.reg_read(arm.UC_ARM_REG_SP) == lookup_sp
        assert vm.reg_read(arm.UC_ARM_REG_LR) == SUFFIX | 1
        assert prefix.lookup_args == [(dst, aspect, 0, aux)] and prefix.key_indices == [index]
        route, site = ROUTES[selector]
        assert route in prefix.pcs and site in prefix.pcs
        staged = bytearray(record)
        if selector == 9:
            pack_into("<HH", staged, 0x34, *baseline)
        assert vm.mem_read(RECORD, 4096) == staged
        frame = bytearray(vm.mem_read(STACK, 4096))
        assert unpack_from("<I", frame, lookup_sp - STACK + 36)[0] == (site + 4) | 1
        pack_into("<HH", frame, lookup_sp - STACK, *pair)
        # Volatile registers after the unexecuted provider are unconstrained.
        probe_regs[:4] = [0xf1040000 + i for i in range(4)]
        suffix.start(SUFFIX, RETURN, probe_regs, lookup_sp, 0x17771111, frame, context, staged)
        vm = suffix.vm
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert [vm.reg_read(REGS[i]) for i in CALLEE_SAVED] == [defaults[i] for i in CALLEE_SAVED]
        assert suffix.pcs[0] == SUFFIX and site + 4 in suffix.pcs
        assert not suffix.lookup_args and not suffix.key_indices
        result = bytearray(staged)
        if selector == 13:
            expected = pair
            residual = 1
            assert not suffix.round_args
        else:
            w, h = baseline
            grown_w = max(w, pair[0] + 80) & 65535
            grown_h = max(h, pair[1] + 12) & 65535
            residual = (32 * ((grown_w + 31) // 32)) & 65535
            expected = (residual, grown_h)
            assert suffix.round_args == [(grown_w, 32)]
            totals["width_margin_selected"] += pair[0] + 80 > w
            totals["height_margin_selected"] += pair[1] + 12 > h
            totals["width_margin_wraps"] += pair[0] + 80 > 65535
            totals["height_margin_wraps"] += pair[1] + 12 > 65535
            totals["alignment_wraps"] += grown_w > 65504
        pack_into("<HH", result, 0x34, *expected)
        assert vm.mem_read(RECORD, 4096) == result and vm.reg_read(REGS[0]) == residual
        final_stack = bytearray(frame)
        pack_into("<HH", final_stack, dst - STACK, *pair)
        assert vm.mem_read(STACK, 4096) == final_stack
        digest.update(repr((selector, aspect, aux, angle, baseline, pair, expected, residual)).encode())
        totals[f"selector_{selector}"] += 1

    baselines = ((0, 0), (1920, 1080), (1000, 224), (65535, 65535))
    pairs = ((0, 0), (1, 2), (919, 211), (920, 212), (921, 213), (1920, 1080),
             (65424, 65523), (65425, 65524), (65535, 65535))
    controls = ((0, 0), (0, 1), (0, 2), (1, 0))
    for selector, aspect, (aux, angle), baseline, pair in product(ROUTES, range(4), controls, baselines, pairs):
        check(selector, aspect, aux, angle, baseline, pair)
    return {"image_sha256": IMAGE_SHA, "counts": dict(totals), "trace_sha256": digest.hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(stock(sys.argv[1])), sort_keys=True))
```

### membership.py

```python
"""Bind the geometry lookup and its genuine caller continuations to the corrected index."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, IMAGE_SHA, LOOKUP, OWNER, PROVIDER, ROUND, ROUTES, SUFFIX, stock

REFS = ("edd7be1f", "ac37ca11")
INCOMING = {
    0x638df0e6: (0x638df13a, 0x638df1c4),
    OWNER: (0x638dfaf4, 0x638dfb60),
    0x63bdf5e8: (0x63bdf600, 0x63bdf616, 0x63bdf67a),
}
PRIOR = {"0783", "1777", "1802", "1810", "1899", "1901", "1904", "README.md"}


def git(*args):
    return subprocess.check_output(("git", *args), text=True)


def verify(image, index, refs):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(pc):
        insn, = decoder.disasm(image[pc - BASE:pc - BASE + 4], pc, 1)
        return insn.mnemonic, insn.op_str

    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == IMAGE_SHA and len(signals["functions"]) == 58144
        domains = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        assert domains.get(LOOKUP, "9R") == "9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (LOOKUP,)).fetchone() == (
            226, "code", "prologue")
        wanted = sorted((site, owner, "bl") for owner, sites in INCOMING.items() for site in sites)
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (LOOKUP,)).fetchall() == wanted
        for site, _, _ in wanted:
            assert op(site) == ("bl", f"#{LOOKUP:#x}")
        outgoing = [(0x638df032, 0x6393ff0c), (0x638df05a, 0x6393ff0c), (0x638df07c, 0x6393ff0c),
                    (0x638df0a8, PROVIDER)]
        assert db.execute("SELECT site_va,callee_va FROM call_edge WHERE caller_va=? ORDER BY site_va",
                          (LOOKUP,)).fetchall() == outgoing
        for site, target in outgoing:
            assert op(site) == ("bl", f"#{target:#x}")
    for selector, (route, _) in ROUTES.items():
        offset = unpack_from("<H", image, 0x638df932 - BASE + selector * 2)[0]
        assert 0x638df932 + 2 * offset == route
    assert op(0x638df92e) == ("tbh", "[pc, r0, lsl #1]")
    assert op(SUFFIX) == ("ldrh.w", "r3, [sp]")
    assert op(0x638df0b0) == ("ldrh.w", "r1, [sp, #2]")
    assert op(0x638df0b6) == ("strh", "r3, [r6]")
    assert op(0x638df0b8) == ("strh", "r1, [r6, #2]")
    assert op(0x638dfb18) == ("bl", f"#{ROUND:#x}")
    for ref in refs:
        for name in ("leaf-functions", "setting-functions"):
            rows = git("show", f"{ref}:docs/avcam-map/{name}.jsonl").splitlines()
            assert LOOKUP not in {int(json.loads(row)["va"], 16) for row in rows}
        references = git("grep", "-li", "638df004", ref, "--", "docs/evidence").splitlines()
        cited = {Path(line).name.split("-", 1)[0] for line in references}
        assert cited == PRIOR, (ref, cited)
        for eid, phrase in (("1802", "No command, function"), ("1899", "They are outside replay")):
            doc, = [line.split(":", 1)[1] for line in references if Path(line).name.startswith(eid + "-")]
            assert phrase in git("show", f"{ref}:{doc}")
    return {"image_sha256": IMAGE_SHA, "row": [hex(LOOKUP), 226, "9R"], "incoming_calls": len(wanted),
            "outgoing_calls": len(outgoing), "refs": list(refs)}


if __name__ == "__main__":
    print(json.dumps(verify(stock(sys.argv[1]), sys.argv[2], sys.argv[3:] or REFS), sort_keys=True))
```

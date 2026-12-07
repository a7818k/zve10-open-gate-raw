# E2534 — Autofocus rectangle assignment and history copies

Three exact stock S9R entries assign four 16-bit rectangle fields at +4, +6, +8 and +0x0a from the source record to the destination record. Each preserves the existing leading word and all other destination bytes. The original Thumb code returns the destination in r0. The final source halfword is left zero-extended in r1. The input domain is normal nonnull, aligned, disjoint prepared geometry records. The verifier checks the bit-preserving assignment independently of the signed interpretation of each field.

| Fixed key and native entry | Indexed bytes | Verified stock BL sites (parent) |
| --- | ---: | --- |
| `0x63b0a10c` | 56 | `0x63da33cc` (`0x63da32bc`) |
| `0x63b0a144` | 56 | `0x63da2f8c` (`0x63da2f2e`), `0x63da3000` (`0x63da2fac`), `0x63da333c` and `0x63da334c` (`0x63da32bc`) |
| `0x63b0a17c` | 56 | `0x63da33f0` (`0x63da32bc`) |

E2101 identifies the original fixed and interpolated square-size parents. The replay starts at their original post-composition argument setup, where the already-composed rectangles at object +0x18 and +0 are assigned to object +0x24 and +0xc. In the E2106 history caller, two other windows copy original geometry slots from object +0 and +0x18 into stack records. A fifth window uses the stock setup for `0x63da33cc`: a 12-byte stack record at slot i goes to object +0x208 + 52i. At the final site the direction is reversed from another part of the same object bank: object +0x220 + 52i is copied to stack +12i. All four ordinals run through both original indexing sequences. These windows begin after production of the input rectangles or selection of the active slot and stop at the respective real post-BL continuations. The branch at each leaf's +2 selects a separate destination-null diagnostic path that is outside the verified contract.

Each extraction and observation mode reproduced 384 stock caller-window returns. The test crosses eight geometry records with four ordinals and two contrasting page canaries per site. The data cover zero and odd extents, near-boundary positive origins, and different ordinary frame sizes. The observer checks actual BL targets, incoming pointers, original LR, the four ordered halfword stores, and all 11 instructions on each normal path. Its longest window executes 19 instructions under a cap of 64. Both observation modes assert restoration of SP, the expected saved-register state after native caller setup, the two return registers, the exact continuation PC, and the complete stack and data pages. Source and adjacent guards remain intact. The verifier uses a fresh VM with zero hooks for each control window; it uses executable stock pages and private data/stack pages with no substituted callees. The two stock extractions yield byte-identical receipts.

## Item identity and prior credit

The corrected index has a single exact code/prologue row within four bytes of each entry. The 22-byte normal bodies are identical and occur at exactly these three image addresses. Each 56-byte fixed row has a different SHA-256 and occurs once in the stock bytes. The corrected index records 5, 16 and 2 original direct BL sites respectively, with no odd-key alternate. The first-party shard attribution resolves all three to S9R. This is three fixed rows with independent caller provenance and a shared numerical contract.

The topic `9af28bb2`, upstream `3f861ca7` and previous upstream `2ed05404` were screened for even/odd and decimal equivalents and exact row/body hashes. E2086 explicitly credits its three geometry owners while excluding shared leaves. E2098 and E2101 use the candidate entries in the executable allowlist but enumerate separate credited owners. E2437 retains the existing DECOMPILED grade for `0x63b0ce00` and uses `0x63b0a17c` only in its original-code bounds. The structured E7020/E7025 and E7049 appearances of `0x63b0a144` describe the separate parent row `0x63da4ae8`. E2155 manual reconciliation does not credit these leaves. E2433 assignments and E2441 typed constructors have different fixed keys.

Three S9R rows advance from **UNMAPPED to SPEC_READY** at `0x63b0a10c`, `0x63b0a144`, and `0x63b0a17c` on normal camera rectangle records. The replay adds no grades for callers, diagnostics, tags, or other image addresses.

The original photographic callers are documented in [E2101](2101-avcam-square-geometry-adapters-and-knot-interpolation.md) and [E2106](2106-avcam-rectangle-history-and-group-geometry.md). The earlier helper use and restored grades are recorded in [E2086](2086-avcam-rectangle-clip-centered-box-and-af-overlap-expansion.md), [E2098](2098-avcam-four-rectangle-adjustment-origin-and-midpoint.md), [E2155](2155-avcam-s9r-accounting-reconciliation.md) and [E2437](2437-avcam-af-overlap-orientation-caller.md).

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in rectangle_assignments; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `rectangle_assignments.py` | `8a84330471d28fa67f75a0ad1470994b38e502b0b830c0dbab7739ba73eb6afe` |

## rectangle_assignments.py

```python
"""Verify stock rectangle assignments from their original caller windows."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index
from tools.research import avcam_shards as shards

BASE = 0x635c6000
DATA = 0x11000000
STACK = 0x12000000
SP = STACK + 0x800
REG = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(13))
FIRST, SECOND, THIRD = 0x63b0a10c, 0x63b0a144, 0x63b0a17c
# label, owner, start, BL, target
WINDOWS = (
    ("history-bank", 0x63da32bc, 0x63da33b8, 0x63da33cc, FIRST),
    ("square-fixed", 0x63da2f2e, 0x63da2f86, 0x63da2f8c, SECOND),
    ("square-knots", 0x63da2fac, 0x63da2ffa, 0x63da3000, SECOND),
    ("history-stack-first", 0x63da32bc, 0x63da3338, 0x63da333c, SECOND),
    ("history-stack-second", 0x63da32bc, 0x63da3344, 0x63da334c, SECOND),
    ("history-publish", 0x63da32bc, 0x63da33e4, 0x63da33f0, THIRD),
)
RECTANGLES = (
    (0, 0, 1, 1), (97, 63, 21, 17), (3838, 2158, 2, 2),
    (639, 479, 1, 1), (0, 0, 6000, 4000), (111, 321, 0, 0),
    (32760, 30000, 7, 9), (32766, 32765, 1, 2),
)

def fixture(label, slot):
    regs = [0x70190100 + i for i in range(13)]
    regs[4] = DATA + 0x400
    regs[5] = slot
    regs[8] = DATA + 0xa00
    if label == "history-bank":
        return regs, SP+12*slot, regs[4]+0x208+52*slot
    if label == "history-publish":
        regs[7] = SP+12*slot
        return regs, regs[4]+0x220+52*slot, regs[7]
    if label == "square-fixed":
        regs[5] = regs[4]+0x18
        return regs, regs[5], regs[4]+0x24
    if label == "square-knots":
        return regs, regs[4], regs[4]+12
    if label == "history-stack-first":
        return regs, regs[4], SP
    assert label == "history-stack-second"
    return regs, regs[4]+0x18, SP+0x18

def replay(image, window, observe):
    label, _, start, site, key = window
    stop = site + 4
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {key & ~4095, start & ~4095, stop & ~4095}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (DATA, STACK):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    visited, stores, incoming = [], [], []
    if observe:
        def code(vm, pc, width, _):
            assert start <= pc and pc + width <= stop or key <= pc and pc + width <= key+22, hex(pc)
            visited.append(pc)
            if pc == key:
                incoming.append(tuple(vm.reg_read(reg) for reg in (REG[0], REG[1], a.UC_ARM_REG_LR)))
        def write(vm, _, addr, size, value, __):
            if not SP-8 <= addr < SP:
                stores.append((addr, size, value))
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    digest = sha256()
    pcs = set()
    for slot, rectangle, seed in product(range(4), RECTANGLES, (0xe3, 0x16)):
        visited.clear()
        stores.clear()
        incoming.clear()
        regs, src, dst = fixture(label, slot)
        initial = {DATA: bytearray([seed])*4096, STACK: bytearray([seed ^ 0xff])*4096}
        source_bank = STACK if STACK <= src < STACK+4096 else DATA
        pack_into("<I4H", initial[source_bank], src-source_bank, 0x82101234, *rectangle)
        for page, data in initial.items():
            vm.mem_write(page, bytes(data))
        vm.reg_write(a.UC_ARM_REG_CPSR, 0x33)
        for reg, value in zip(REG, regs):
            vm.reg_write(reg, value)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        vm.reg_write(a.UC_ARM_REG_LR, 0x13000001)
        vm.emu_start(start|1, stop, count=64)
        assert vm.reg_read(a.UC_ARM_REG_PC) == stop
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert vm.reg_read(REG[0]) == dst
        assert vm.reg_read(REG[1]) == rectangle[-1]
        assert vm.reg_read(a.UC_ARM_REG_LR) == stop | 1
        expected_preserved = regs.copy()
        if label == "history-bank":
            expected_preserved[7] = src
        elif label == "history-stack-second":
            expected_preserved[9] = src
        for n in range(4, 12):
            assert vm.reg_read(REG[n]) == expected_preserved[n], (label, n)
        bank = STACK if STACK <= dst < STACK+4096 else DATA
        pack_into("<4H", initial[bank], dst-bank+4, *rectangle)
        pack_into("<2I", initial[STACK], SP-STACK-8, regs[4], stop|1)
        for page, model in initial.items():
            assert vm.mem_read(page, 4096) == model, (label, slot, rectangle, hex(page))
        if observe:
            assert incoming == [(dst, src, stop|1)]
            assert stores == [(dst+off, 2, element) for off, element in zip((4, 6, 8, 10), rectangle)]
            pcs.update(visited)
        digest.update(initial[bank][dst-bank:dst-bank+12])
    return {"cases": 64, "digest": digest.hexdigest(), "pcs": list(map(hex, sorted(pcs)))}

def main(image_arg, index_arg):
    image = Path(image_arg).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    index = verify_index(index_arg)
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    with shards._connect(Path(index_arg)) as connection:
        signals = shards._signals(connection)
    domains = shards._propagate(shards._own_domains(signals), signals)
    report = {"image": IMAGE_SHA256, "index": index, "rows": {}, "windows": {}}
    with sqlite3.connect(Path(index_arg).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for key in (FIRST, SECOND, THIRD):
            assert db.execute("select * from function where va between ? and ?", (key-4, key+4)).fetchall() == [
                (key, 56, "code", "prologue")]
            assert domains.get(key, "9R") == "9R"
            inbound = db.execute("select * from call_edge where callee_va in (?, ?) order by 1", (key, key+1)).fetchall()
            assert all(target == key and kind == "bl" for _, _, target, kind in inbound)
            row = image[key-BASE:key-BASE+56]
            matching_bodies = []
            offset = image.find(row[:22])
            while offset != -1:
                matching_bodies.append(BASE + offset)
                offset = image.find(row[:22], offset + 1)
            assert matching_bodies == [FIRST, SECOND, THIRD]
            assert image.count(row) == 1
            body = list(decoder.disasm(row[:22], key))
            assert len(body) == 11 and body[-1].mnemonic == "pop"
            report["rows"][hex(key)] = {
                "shard": "9R", "index_size": 56, "sha256": sha256(row).hexdigest(),
                "normal_body_sha256": sha256(row[:22]).hexdigest(),
                "byte_identical_success_bodies": list(map(hex, matching_bodies)),
                "inbound": [[hex(site), hex(owner)] for site, owner, _, _ in inbound],
            }
            for window in (w for w in WINDOWS if w[-1] == key):
                label, owner, start, site, _ = window
                assert (site, owner, key, "bl") in inbound
                bl, = decoder.disasm(image[site-BASE:site-BASE+4], site)
                assert bl.mnemonic == "bl" and int(bl.op_str[1:], 16) == key
                observed = replay(image, window, True)
                control = replay(image, window, False)
                assert observed["cases"] == control["cases"] and observed["digest"] == control["digest"]
                assert all(hex(ins.address) in observed["pcs"] for ins in body)
                report["windows"][label] = {"start": hex(start), "site": hex(site), "entry": hex(key),
                                            "observed": observed, "control": control}
    print(json.dumps(report, indent=2, sort_keys=True))

if __name__ == "__main__":
    main(*sys.argv[1:])
```

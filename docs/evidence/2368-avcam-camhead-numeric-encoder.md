# E2368 — CamHead numeric encoder and function accounting

- **Date:** 2026-11-30

The stock CamHead virtual method at `0x63cbf9e0` merits one S9R transition from UNMAPPED to SPEC_READY for its local numeric contract. The exact indexed method is 30 bytes. Both CAM-HEAD pages, `0xf3003000` and `0xf3103000`, retain LOCATED on `fa7efbe8` and `5af7c019`.

## Exact ownership and prior credit

| Native entry | Native bytes | Index disposition | Evidence of ingress |
| --- | ---: | --- | --- |
| `0x63cbf9e0` | 30 | Exact prologue, code, S9R | Stock CamHead vtable address point `0x644f9810`, slot `+0x10` contains Thumb pointer `0x63cbf9e1`. No indexed incoming BL. |
| `0x63cbf988` | 88 | Interior prologue `0x63cbf98c` has 84 indexed bytes | Original BL at `0x63cbf9e4` targets the preceding selector load at `0x63cbf988`. |
| `0x63cbf788` | 14 | No exact entry | Original tail branch at `0x63cbf9da`. |
| `0x63cbf796` | 14 | No exact entry | Original tail branch at `0x63cbf9cc`. |

The receipt distinguishes static indexed incoming BL candidates from the edges verified in the executed native window. In particular, the index assigns other direct-call candidates for the lane helpers to `0x63cbfb76`. Their wider path is outside this experiment.

At each baseline, the leaf, setting and seven DAG ledgers contain zero rows for these exact entries or the interior prologue. The tracked-tree audit includes code, tests, documentation and metadata, with address, offset and decimal aliases and CamHead terminology. The semantic hits concern adjacent hardware-page labels, older CamHead latches, or the shading-center routines E2304–E2306. None describe this method. The neighboring SPEC_READY constructor has exact prior credit in `docs/avcam-map/dag-functions-2.jsonl:403` (E7001, `0x63cbf920`). Its 108-byte index span includes the first four bytes of the encoder, but its ledger contract ends through a different tail and covers initialization of the selector, value and step. The original encoder's stock vtable ingress distinguishes it from the constructor's initialization contract. The native encoder and both lane helpers are documented under the single exact owner in this proposal. A future denominator correction can evaluate the missing starts separately.

## Native behavior and replay result

The method executes the original BL at `0x63cbf9e4` with the incoming object. Selector at object `+0x16c` activates only `0xfd` and `0xfe`. With value at `+0x170` and step at `+0x174`, unsigned 32-bit lookahead `value+4` selects step `0xffffffff` at or above 320, step 1 at or below 22, and the previous step otherwise. The new value is `value + 4*step` modulo 2^32. Root is loaded from object `+4` by original code. Selector `0xfd` replaces bits 16–28 at root `+0x3310` and `0xfe` replaces bits 0–12. The independent oracle unpacks two little-endian halfwords and replaces the selected halfword's remainder modulo 8192, preserving its upper three bits and the other halfword. Inactive selectors skip the state and lane stores.

The genuine caller then reloads the root and tail-branches at `0x63cbf9fa`. The original tail stores `1 + 256*u8(object+0x168)` at fixture root `+0x410` on every path and returns via `bx lr` at `0x63cbf516`. The verifier checks store order, store PCs, values, final memory, preserved SP and R4, and the native return to the sentinel. The replay admits only original PC windows and accesses to the declared private fixture ranges. The fixtures supply disjoint valid object, root and stack memory. Threshold edges, wraparound, arbitrary retained steps, discarded high bits, inactive selectors and both halfwords are exercised with two roots and distinct initial words.

Each stock extraction passed 1,980 trials across seven distinct native PC paths, each limited to 64 instructions. An earlier isolated replay stopped at the inner routine's return and left the accounting open. The new replay reaches the virtual method's actual return. The physical producer of the root and the interpretation of the encoded quantity remain open, as do ordinary DCL and OPB behavior. The companion store is recorded only as a local consequence of reaching the genuine return.

## Reproduction

Use Python assertions and Unicorn 2.1.4, with Capstone 5.0.7 (5.0.9 distribution). Both independently extracted copies are the same ILCE-6400 v2.00 build. Each stock ORIL is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the Python fence as `portable.py` in a separate `PACKET` directory. Set `IMAGE_A` and `IMAGE_B` to the stock files and run from the repository root. Use an empty writable `INDEX_DIR` and the corrected indexer from the tracked checkout. Its function table must contain 58,144 entries. The two provenance revisions `fa7efbe8` and `5af7c019` must be available as local Git objects.

```sh
PYTHONPATH=. python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
PYTHONPATH=. python -B "$PACKET/portable.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" > receipt.json
PYTHONPATH=. python -B "$PACKET/portable.py" "$IMAGE_B" "$INDEX_DIR/avcam_map.sqlite" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

The identical receipts have SHA-256 `58d11c6e96545fec228c9c17fc5915f23553f8cf811f9be103186a7c777e8d4e`.

### portable.py

```python
"""Audit baseline credit and replay the stock CamHead numeric encoder offline."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
import sqlite3
import struct
import subprocess
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OUTER, INNER, LOW, HIGH = 0x63cbf9e0, 0x63cbf988, 0x63cbf788, 0x63cbf796
WINDOWS = {OUTER: 30, INNER: 88, LOW: 14, HIGH: 14, 0x63cbe090: 4, 0x63cbf50a: 14}
MASK = 2**32 - 1
OBJ, STACK, STOP = 0x10000, 0x11000, 0x20000
PAGES = ("0xf3003000", "0xf3103000")
LEDGERS = ("leaf-functions", "setting-functions",
           *(f"dag-functions-{i}" for i in range(1, 8)))
DIRECT = "63cbf(788|78c|78e|792|794|796|79a|79c|7a0|7a2|988|98c|9cc|9da|9de|9e0|9e1|9e4|50a|512|516)|644f98(10|20)"
DIRECT += r"|6f(9788|9796|9988|998c|99e0)\b|\b(1674311560|1674311574|1674312072|1674312076|1674312160|7313288|7313302|7313800|7313804|7313888)\b"
SEARCH = DIRECT + "|cam.?head|headopb|optical.{0,12}encoder|0x3310|13.bit lane"


def git(*args):
    return subprocess.check_output(("git", *args), text=True)


def audit(index):
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        meta = dict(db.execute("SELECT key,value FROM meta"))
        assert (meta["image_sha256"], meta["oril_base"], meta["image_size"]) == (
            SHA, hex(BASE), "16674456")
        starts = {}
        edges = {}
        for va in (*WINDOWS, INNER+4, 0x63cbf920):
            starts[hex(va)] = db.execute(
                "SELECT size,region,origins FROM function WHERE va=?", (va,)).fetchone()
            edges[hex(va)] = [
                [hex(site), hex(owner), kind] for site, owner, kind in db.execute(
                    "SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va,caller_va",
                    (va,))]
    assert starts[hex(OUTER)] == (30, "code", "prologue")
    assert starts[hex(INNER+4)] == (84, "code", "prologue")
    assert all(starts[hex(va)] is None for va in (INNER, LOW, HIGH))
    assert [hex(OUTER+4), hex(OUTER), "bl"] in edges[hex(INNER)]
    baselines = {}
    for ref in ("fa7efbe8", "5af7c019"):
        counts = {}
        for ledger in LEDGERS:
            rows = [json.loads(line) for line in git(
                "show", f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines()]
            counts[ledger] = len(rows)
            assert all(int(row["va"], 16) not in (*WINDOWS, INNER+4) for row in rows)
        hits = subprocess.run(("git", "grep", "-inIE", SEARCH, ref, "--", "."),
                              capture_output=True, text=True, check=True).stdout.splitlines()
        assert not any(re.search(DIRECT, line.split(":", 3)[-1], re.I) for line in hits)
        shard = json.loads(git("show", f"{ref}:docs/avcam-map/shards/S2C_isp_imaging.json"))
        pages = {row["page"]: row["state"] for row in shard["items"]["mmio"]
                 if row["page"] in PAGES}
        assert pages == dict.fromkeys(PAGES, "LOCATED")
        baselines[ref] = dict(commit=git("rev-parse", ref).strip(), ledgers=counts,
                              manual_hits=hits, pages=pages)
    return dict(index_starts=starts, index_incoming_bl_candidates=edges, baselines=baselines)


def replay(image):
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    assert struct.unpack_from("<I", image, 0x644f9820-BASE)[0] == OUTER | 1
    edges = ((0x63cbf9e4, "bl", INNER), (0x63cbf9ea, "bl", 0x63cbe090),
             (0x63cbf9cc, "b.w", HIGH), (0x63cbf9da, "b.w", LOW),
             (0x63cbf9fa, "b.w", 0x63cbf50a))
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for site, mnemonic, target in edges:
        instruction, = decoder.disasm(image[site-BASE:site-BASE+4], site)
        assert (instruction.mnemonic, instruction.op_str) == (mnemonic, f"#{target:#x}")
    returns = 0
    paths = set()
    for root, mode, val, step, byte in product(
        (0x30000, 0x40000), (0, 0xfc, 0xfd, 0xfe, 0xff, MASK),
        (0, 18, 19, 315, 316, 317, 8191, 8192, 0xfffffffb, 0xfffffffc, MASK),
        (0, 1, 2, MASK, 0x40000000), (0, 0x81, 0xff)
    ):
        cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in {va & ~4095 for va in WINDOWS} | {STOP}:
            cpu.mem_map(page, 4096)
        for va, size in WINDOWS.items():
            cpu.mem_write(va, image[va-BASE:va-BASE+size])
        for page in (OBJ, STACK, root, root+0x3000):
            cpu.mem_map(page, 4096)
        word, packed = root+0x3310, root+0x410
        old = 0xa55ae369 if root == 0x30000 else 0x13579bdf
        for address, value in ((OBJ+4, root), (OBJ+0x168, byte | 0xaabbcc00),
                               (OBJ+0x16c, mode), (OBJ+0x170, val),
                               (OBJ+0x174, step), (word, old), (packed, MASK)):
            cpu.mem_write(address, struct.pack("<I", value))
        sp = STACK+0xff0
        for reg, value in ((arm.UC_ARM_REG_R0, OBJ), (arm.UC_ARM_REG_SP, sp),
                           (arm.UC_ARM_REG_LR, STOP|1), (arm.UC_ARM_REG_R4, 0x98765432)):
            cpu.reg_write(reg, value)
        trace, writes = [], []

        def code(_, pc, size, __):
            assert any(va <= pc and pc+size <= va+length for va, length in WINDOWS.items()), hex(pc)
            trace.append(pc)

        def access(_, kind, addr, size, value, __):
            if sp-16 <= addr and addr+size <= sp:
                return
            if kind == u.UC_MEM_READ:
                assert (addr, size) in ((OBJ+4, 4), (OBJ+0x168, 1),
                                       (OBJ+0x16c, 4), (OBJ+0x170, 4),
                                       (OBJ+0x174, 4), (word, 4))
            else:
                assert size == 4 and addr in (OBJ+0x174, OBJ+0x170, word, packed)
                writes.append((cpu.reg_read(arm.UC_ARM_REG_PC), addr, value & MASK))

        cpu.hook_add(u.UC_HOOK_CODE, code)
        cpu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
        cpu.emu_start(OUTER|1, STOP, count=64)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP and trace[-1] == 0x63cbf516
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == sp
        assert cpu.reg_read(arm.UC_ARM_REG_R4) == 0x98765432
        assert cpu.reg_read(arm.UC_ARM_REG_R0) == root
        assert cpu.reg_read(arm.UC_ARM_REG_R2) == 1 + 256*byte

        expected = []
        lanes = list(struct.unpack("<HH", old.to_bytes(4, "little")))
        if mode in (0xfd, 0xfe):
            lookahead = (val+4) % 2**32
            if lookahead >= 320 or lookahead <= 22:
                step = MASK if lookahead >= 320 else 1
                expected.append((0x63cbf9ae, OBJ+0x174, step))
            val = (val+4*step) % 2**32
            expected.append((0x63cbf9bc, OBJ+0x170, val))
            lane = int(mode == 0xfd)
            lanes[lane] = lanes[lane] // 8192 * 8192 + val % 8192
            expected.append(((0x63cbf792, 0x63cbf7a0)[lane], word,
                             int.from_bytes(struct.pack("<HH", *lanes), "little")))
            assert (LOW, HIGH)[lane] in trace and (HIGH, LOW)[lane] not in trace
        else:
            assert LOW not in trace and HIGH not in trace
        expected.append((0x63cbf512, packed, 1+256*byte))
        assert writes == expected, (mode, val, step, writes, expected)
        assert cpu.mem_read(word, 4) == struct.pack("<HH", *lanes)
        assert cpu.mem_read(OBJ+0x170, 8) == struct.pack("<II", val, step)
        assert cpu.mem_read(packed, 4) == struct.pack("<I", 1+256*byte)
        paths.add(tuple(trace))
        returns += 1
    return dict(native_returns=returns, distinct_pc_paths=len(paths), cap=64,
                windows={hex(va): size for va, size in WINDOWS.items()},
                verified_edges=[(hex(site), mnemonic, hex(target)) for site, mnemonic, target in edges],
                virtual_entry=dict(slot="0x644f9820", thumb_target="0x63cbf9e1"))


if __name__ == "__main__":
    assert __debug__ and len(sys.argv) == 3
    image, index = map(Path, sys.argv[1:])
    print(json.dumps(dict(accounting=audit(index), unicorn=u.__version__, image_sha256=SHA,
                          replay=replay(image.read_bytes())), indent=2, sort_keys=True))
```

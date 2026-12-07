# E2378 — YC ISO-control predicate and report return

The stock YC predicate returns a Boolean and can report the decision with the unsigned ISO value. The indexed S9R function at `0x639752a2` begins execution six bytes earlier, at `0x6397529c`. The original call at `0x639a1754` targets that entry. E1811 covered an override path. E2262 traced its caller. E7033 resolved the same body for the YC and NLAP tags and covered 41 of its 55 local instructions.

## Observed decision

A nonzero override bypasses the mode and ISO tests and returns true only for override 2. Without an override, the function first requires a present record and a pre-gate value other than 1. It then tests the mode as follows.

| Mode | Condition for passing the mode test |
| --- | --- |
| 0 | Bytes at record offsets 0x34 and 0x35 are both zero |
| 1 | Word at 0x30 equals 4 |
| 9 | Word at 0x28 equals 7 |
| 8, 10, 20 | Word at 0x08 equals zero |
| 2, 3, 23, 24, 27, 28 | Pass |
| Other tested modes | Fail |

A passing mode returns true when the unsigned ISO halfword at offset zero is at most the threshold. A separate report gate equal to 8 invokes the stock logger with the result-specific format and ISO. The observed returns preserve SP and r4 through r11.

## Attribution and limits

Count one S9R function transition from UNMAPPED to DECOMPILED at the indexed start, using its witnessed entry. The two addresses denote the same function. Neither has a function ledger row at `4c855a43`. E1811 and E7033 credited tags. E2262's function transition belonged to `0x63d43b58`. The prior function state is inferred from those records and the shard's aggregate accounting.

The initial replay returned in all 150 profiles per extraction, covering 55/55 local instructions and 26/26 required edges. A subsequent external-service audit found that the 50 reporting profiles used modeled `memset` and spin lock/unlock. The initialization phase also recorded an unhandled `__rt_mutex_init`. The earlier counters for service stubs and unhandled calls omitted allowed models.

The [fail-closed replay in E2380](2380-avcam-yc-dfe-mode-gate.md) stopped before modeled dispatch. It verified 100 native quiet returns, covering 47 of 55 local instructions and 23 of 26 required edges. The other 50 runs verified the original logger's format and ISO arguments and stopped at its first modeled dependency. They provide no diagnostic return credit. The three additional YC/NLAP formats still require consumer attribution.

## Reproduction

Use the project Python environment with Capstone 5.0.7 and Unicorn 2.1.4. `TAR_A` and `TAR_B` are the two ILCE-6400 2.00 `firmware.tar_unpacked` trees. The image is 16,674,456 bytes, base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The linked harness checks its module and preset identities. `INDEX` is the corrected Phase 0 index. Save the Python block below as `$PACKET/verify.py` and run from the repository root.

```sh
PYTHONPATH=. python -B "$PACKET/verify.py" "$TAR_A" "$TAR_B" "$INDEX" > "$PACKET/first.json"
PYTHONPATH=. python -B "$PACKET/verify.py" "$TAR_B" "$TAR_A" "$INDEX" > "$PACKET/second.json"
cmp "$PACKET/first.json" "$PACKET/second.json"
```

The observed receipt SHA-256 was `89b68a2e26af1fb095541a5684dc4f09fb9f10a0ba0d677849d83e483abcba5b` with index SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.

```python
"""Exercise the original YC/NLAP consumer and classify the local replay boundary."""
from collections import Counter
from hashlib import sha256
import json
import sqlite3
from pathlib import Path
from struct import pack
import sys

from capstone import __version__ as capstone_version
from unicorn import UcError, UC_HOOK_CODE, __version__ as unicorn_version
from unicorn import arm_const as arm

from tools.research import avcam_linked_v3_specs as linked, avcam_leaf_specs as leaf

BASE = 0x635c6000
STOCK_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEXED = 0x639752a2
ENTRY = 0x6397529c
END = 0x63975338
OBS = 0x6433bc70
GATE = 0x6441d248
THRESHOLD = 0x6442e9ee
LOGGER = 0x6393ff0c
FORMATS = {True: 0x63f24e00, False: 0x63f24e2b}
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]

def put(cpu, address, value, size):
    cpu.mem_write(address, value.to_bytes(size, "little"))

def run(harness, profile, local_pcs):
    override, gate, mode, present, pre_gate, w8, w28, w30, b34, b35, iso, limit = profile
    cpu = harness.mu
    harness.reset_for_fn()
    harness.stub_hits.clear()
    harness.unhandled_ext_hits.clear()
    data = harness.p0
    record = bytearray(0x38)
    for offset, value, size in ((0, iso, 2), (8, w8, 4), (0x10, mode, 4),
                                (0x14, present, 4), (0x28, w28, 4), (0x30, w30, 4),
                                (0x34, b34, 1), (0x35, b35, 1)):
        record[offset:offset + size] = value.to_bytes(size, "little")
    cpu.mem_write(data, bytes(record))
    put(cpu, OBS + 0x1e, override, 1)
    put(cpu, OBS + 0x11, gate, 1)
    put(cpu, GATE + 0xf0, pre_gate, 1)
    put(cpu, THRESHOLD, limit, 2)

    route = {
        0: not b34 and not b35, 1: w30 == 4, 9: w28 == 7,
        **{m: not w8 for m in (8, 10, 20)},
        **{m: True for m in (2, 3, 23, 24, 27, 28)},
    }
    result = override == 2 if override else bool(
        pre_gate != 1 and present and route.get(mode, False) and limit >= iso)
    cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
    cpu.reg_write(arm.UC_ARM_REG_SP, harness.sp_init)
    cpu.reg_write(arm.UC_ARM_REG_LR, harness.ret_base | 1)
    for number, reg in enumerate(REGS):
        cpu.reg_write(reg, data if number == 0 else 0x55aa0000 | number)
    trace, logs = [], []

    def trace_code(vm, pc, _size, _data):
        if pc in local_pcs:
            trace.append(pc)
        if pc == LOGGER:
            logs.append([vm.reg_read(reg) for reg in REGS[:2]])
    hook = cpu.hook_add(UC_HOOK_CODE, trace_code)
    error = None
    try:
        cpu.emu_start(ENTRY | 1, harness.ret_base, count=180_000)
    except UcError as exc:
        error = str(exc)
    finally:
        cpu.hook_del(hook)

    assert logs == ([[FORMATS[result], iso]] if gate == 8 else []), (profile, logs)
    pc = cpu.reg_read(arm.UC_ARM_REG_PC)
    clean = (error is None and pc == harness.ret_base and
             not harness.stub_hits and not harness.unhandled_ext_hits)
    if clean:
        assert cpu.reg_read(REGS[0]) == result, (profile, result)
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == harness.sp_init
        assert all(cpu.reg_read(REGS[i]) == 0x55aa0000 | i for i in range(4, 12))
    return trace, {
        "profile": profile, "clean": clean, "expected_return": int(result),
        "logs": logs, "stop_pc": hex(pc), "error": error,
        "stub_hits": list(harness.stub_hits), "external_hits": list(harness.unhandled_ext_hits),
    }

def main():
    primary, twin, database = map(Path, sys.argv[1:])
    cpu = linked.LinkedHarnessV3(primary)
    image_twin = next(twin.rglob("av-cam.bin")).read_bytes()
    assert len(cpu.img) == 16674456 and sha256(cpu.img).hexdigest() == STOCK_SHA
    assert cpu.img == image_twin
    index = leaf.Index(database)
    book = linked.WitnessBookV3(cpu.img, index, database, Path.cwd())
    assert len(index.rows) == 58144
    size = index.rows[INDEXED][0]
    assert INDEXED + size >= END
    assert size == 170
    resolved = book.resolve_and_decode(INDEXED, size)
    assert resolved is not None and resolved[0] == ENTRY
    local_pcs, edges, *_ = resolved[2]
    assert len(local_pcs) == 55 and len(set(edges)) == 26
    bodies = [next(book.md_strict.disasm(cpu.img[pc - BASE:pc - BASE + 4], pc)).bytes
              for pc in sorted(local_pcs)]
    body_sha = sha256(b"".join(bodies)).hexdigest()
    assert body_sha == "ef9ff58600348f393a7c58098cb8d701593a4e9b697705067c23ddbdf56cf314"
    with sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True) as conn:
        meta = dict(conn.execute("SELECT key,value FROM meta"))
        assert meta["image_sha256"] == STOCK_SHA
        tag_strings = dict.fromkeys(("YC", "NLAP"))
        for tag in tag_strings:
            tag_strings[tag] = [
                [hex(va), cpu.img[va - BASE:].split(b"\0", 1)[0].decode("ascii"), refs]
                for va, refs in conn.execute(
                    "SELECT t.string_va, count(r.site_va) FROM string_tag AS t "
                    "LEFT JOIN string_ref AS r ON t.string_va = r.string_va "
                    "WHERE t.tag = ? GROUP BY t.string_va ORDER BY t.string_va", (tag,),
                )
            ]
    assert len(tag_strings["YC"]) == 5 and tag_strings["YC"] == tag_strings["NLAP"]

    default = (0, 0, 0, 1, 0, 0, 7, 4, 0, 0, 100, 100)
    variants = [default]
    for field, values in {
        0: (1, 2, 255), 2: range(1, 31), 3: (0,), 4: (1, 2), 5: (1,),
        6: (6,), 7: (3,), 8: (1,), 9: (1,), 10: (99, 101, 65535),
        11: (0, 65535),
    }.items():
        for value in values:
            profile = list(default)
            profile[field] = value
            variants.append(tuple(profile))
    variants.extend((0, 0, mode, 1, 0, 1, 6, 3, 0, 0, 100, 100)
                    for mode in (1, 8, 9))
    traces, receipts = [], []
    for profile in variants:
        for gate in (0, 8, 9):
            result, receipt = run(cpu, (profile[0], gate, *profile[2:]), local_pcs)
            traces.append(result)
            receipts.append(receipt)
    clean = [trace for trace, receipt in zip(traces, receipts) if receipt["clean"]]
    visited = {pc for trace in clean for pc in trace}
    traversed = {edge for trace in clean for edge in zip(trace, trace[1:])}
    assert len(clean) == 150 and visited == local_pcs and set(edges) <= traversed
    print(json.dumps({
        "capstone": capstone_version, "unicorn": unicorn_version,
        "body_sha256": body_sha, "tag_string_text_and_index_reference_counts": tag_strings,
        "stock_sha256": STOCK_SHA, "indexed_start": hex(INDEXED), "stock_entry": hex(ENTRY),
        "runs": len(receipts), "clean_runs": len(clean), "local_instruction_count": len(local_pcs),
        "clean_instruction_count": len(visited), "required_edge_count": len(set(edges)),
        "missing_clean_instructions": [hex(pc) for pc in sorted(local_pcs - visited)],
        "missing_clean_edges": [[hex(pc) for pc in edge] for edge in sorted(set(edges) - traversed)],
        "stop_counts": sorted(Counter((r["clean"], r["stop_pc"]) for r in receipts).items()),
        "receipts": receipts,
    }, indent=2))

if __name__ == "__main__":
    main()
```

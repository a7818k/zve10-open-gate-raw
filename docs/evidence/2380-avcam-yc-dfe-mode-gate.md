# E2380 — YC DFE noise-reduction mode gate

The original Thumb routine at `0x63979be0` is an exact 76-byte S9R `code/prologue` row in the corrected 58,144-function index. The original BL at `0x63d43f1c` in `0x63d43f14` targets that entry. The YC ISO preparation caller examined in [E2262](2262-avcam-photographic-iso-selection.md) reaches it via the BL at `0x639a173a` to `0x63d43d74`, which moves r1 to r0 and tail-branches to the gate.

## Observed decision

The gate reads the byte at `0x64337a8c` and uses its high nibble. The original `LSRS #4` discards the low nibble. When the high nibble is 1, the gate returns one. When it is 2, the gate returns zero. Both cases bypass the input object.

For any other high nibble, the gate reads the unsigned byte at offset zero of the input object.

| Input byte | Decoded return on completion | Diagnostic |
| --- | --- | --- |
| 0 or 1 | 1 | Suppressed |
| 2 | 0 | Suppressed |
| 3 through 255 | 1 | Passes the input byte to the logger |

The diagnostic uses the original `IsDfeNrDisabled` format at `0x63f2535b`. The initial linked-harness run returned in all 160 cases on each extract. The 56 diagnostic cases used modeled memory clearing and spin locks. With modeled dispatch disabled during the measured call, the 104 quiet cases returned and the 56 diagnostic cases reached the expected format and byte at the stock logger entry. Those 56 runs stopped at the first external dependency. The byte classification follows the original comparisons. The physical producer's range remains open.

## Function accounting

Count one S9R transition from UNMAPPED to DECOMPILED for `0x63979be0`. E2262 credited only `0x63d43b58`. The E7026 and E7034 function ledgers mention this gate as a callee of `0x63d43f14`. At `4c855a43` they contain no row crediting the gate itself. The prior state is inferred from the per-address ledger entries and historical grade records.

## Reproduction

Run from the repository root with Python assertions enabled, Capstone 5.0.7, Unicorn 2.1.4, and two extractions of ILCE-6400 2.00. Each image has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The verifier checks the stock and corrected index hashes. Save the Python fence below as `$PACKET/verify.py`.

```sh
PYTHONPATH=. python -B "$PACKET/verify.py" "$TAR_A" "$INDEX" > "$PACKET/first.json"
PYTHONPATH=. python -B "$PACKET/verify.py" "$TAR_B" "$INDEX" > "$PACKET/second.json"
cmp "$PACKET/first.json" "$PACKET/second.json"
```

Both stock extractions produced byte-identical receipts with SHA-256 `1a97b4e0efc1400dc90c31301855fa80ce27dfa6484663b1423a0cdf5bb906ff`.

The guard wraps the existing V3 harness dispatcher across its modeled external range. Initialization calls the original dispatcher. In measured profiles, the wrapper records the first range entry and stops the VM before calling the dispatcher. No modeled service executes after the stop. The verifier checks the original logger's exact r0 and r1 operands before that boundary, reached at `0x001f00a0` (`memset`) with LR `0x00104f30` on all diagnostic cases. Quiet cases must return normally with the expected Boolean, restored SP and preserved r4 through r11.

| Evidence | Verified native returns | Diagnostic stops | Quiet local instructions | Quiet required edges |
| --- | ---: | ---: | ---: | ---: |
| E2378 | 100 | 50 | 47/55 | 23/26 |
| E2380 | 104 | 56 | 26/29 | 7/8 |

Diagnostic returns remain unverified without external model execution. The evidence supports `DECOMPILED` for each local function.

```python
"""Verify YC quiet returns and stop diagnostic paths before modeled dispatch."""
from collections import Counter
from hashlib import sha256
from itertools import product
import inspect
import json
from pathlib import Path
import sys

import capstone
import unicorn as uc
from unicorn import arm_const as arm

from tools.research import avcam_leaf_specs as leaf
from tools.research import avcam_linked_v3_specs as linked

BASE = 0x635c6000
LOGGER = 0x6393ff0c
STOCK = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
R = [getattr(arm, f"UC_ARM_REG_R{n}") for n in range(13)]
ENTRIES = {"E2378": (0x639752a2, 0x6397529c, 170), "E2380": (0x63979be0, 0x63979be0, 76)}


def store(vm, address, value, size):
    vm.mem_write(address, value.to_bytes(size, "little"))


def iso_cases():
    default = (0, 0, 0, 1, 0, 0, 7, 4, 0, 0, 100, 100)
    cases = [default]
    for field, values in {
        0: (1, 2, 255), 2: range(1, 31), 3: (0,), 4: (1, 2), 5: (1,),
        6: (6,), 7: (3,), 8: (1,), 9: (1,), 10: (99, 101, 65535), 11: (0, 65535),
    }.items():
        for value in values:
            case = list(default)
            case[field] = value
            cases.append(tuple(case))
    cases.extend((0, 0, mode, 1, 0, 1, 6, 3, 0, 0, 100, 100) for mode in (1, 8, 9))
    return [(case[0], gate, *case[2:]) for case in cases for gate in (0, 8, 9)]


def iso_fixture(harness, case):
    override, gate, mode, present, pre, w8, w28, w30, b34, b35, iso, limit = case
    vm = harness.mu
    vm.mem_write(harness.p0, bytes(0x38))
    for offset, value, size in ((0, iso, 2), (8, w8, 4), (0x10, mode, 4),
                                (0x14, present, 4), (0x28, w28, 4), (0x30, w30, 4),
                                (0x34, b34, 1), (0x35, b35, 1)):
        store(vm, harness.p0 + offset, value, size)
    for address, value, size in (
        (0x6433bc8e, override, 1), (0x6433bc81, gate, 1),
        (0x6441d338, pre, 1), (0x6442e9ee, limit, 2),
    ):
        store(vm, address, value, size)

    mode_admitted = {
        0: not b34 and not b35, 1: w30 == 4, 9: w28 == 7,
        **{m: not w8 for m in (8, 10, 20)},
        **{m: True for m in (2, 3, 23, 24, 27, 28)},
    }
    result = override == 2 if override else bool(
        pre != 1 and present and mode_admitted.get(mode, False) and limit >= iso)
    fmt = 0x63f24e00 if result else 0x63f24e2b
    return int(result), [[fmt, iso]] if gate == 8 else []


def dfe_fixture(harness, case):
    high, low, value = case
    store(harness.mu, 0x64337a8c, high << 4 | low, 1)
    store(harness.mu, harness.p0, value, 1)
    result = high != 2 if high in (1, 2) else value != 2
    return int(result), [[0x63f2535b, value]] if high not in (1, 2) and value > 2 else []


def make_harness(stock):
    original = linked.v2.Uc
    state = {"active": False, "entries": [], "initialization_hits": Counter(), "guard_count": 0}

    def create(*args, **kwargs):
        vm = original(*args, **kwargs)
        add = vm.hook_add

        def wrap(kind, callback, *args, **kwargs):
            if kind != uc.UC_HOOK_CODE or callback.__name__ != "on_ext":
                return add(kind, callback, *args, **kwargs)
            assert (kwargs["begin"], kwargs["end"]) == (0x001f0000, 0x001f1fff)
            names = inspect.getclosurevars(callback).nonlocals["ext_rev"]
            state["guard_count"] += 1

            def guard(vm, pc, size, data):
                name = names.get(pc & ~3, "unassigned")
                if state["active"]:
                    state["entries"].append((pc, name, vm.reg_read(arm.UC_ARM_REG_LR)))
                    vm.emu_stop()
                    return
                state["initialization_hits"][name] += 1
                callback(vm, pc, size, data)

            return add(kind, guard, *args, **kwargs)

        vm.hook_add = wrap
        return vm

    try:
        linked.v2.Uc = create
        harness = linked.LinkedHarnessV3(stock)
    finally:
        linked.v2.Uc = original
    assert state["guard_count"] == 1
    assert state["initialization_hits"]["__rt_mutex_init"] == 1
    return harness, state


def run(record, harness, guard, database):
    indexed, entry, length = ENTRIES[record]
    index = leaf.Index(database)
    assert index.rows[indexed] == (length, "code", "prologue")
    assert index.shard(indexed) == "9R"
    image = harness.img
    book = linked.WitnessBookV3(image, index, database, Path.cwd())
    witness = book.resolve_and_decode(indexed, length)
    assert witness is not None and witness[0] == entry
    pcs, edges, *_ = witness[2]
    cases, fixture = ((iso_cases(), iso_fixture) if record == "E2378" else
                      (list(product(range(16), (0, 15), (0, 1, 2, 3, 255))), dfe_fixture))
    vm = harness.mu
    quiet_pcs, quiet_edges, rows = set(), set(), []
    for case in cases:
        harness.reset_for_fn()
        harness.stub_hits.clear()
        harness.unhandled_ext_hits.clear()
        expected, expected_logs = fixture(harness, case)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        vm.reg_write(arm.UC_ARM_REG_SP, harness.sp_init)
        vm.reg_write(arm.UC_ARM_REG_LR, harness.ret_base | 1)
        for number, reg in enumerate(R):
            vm.reg_write(reg, harness.p0 if number == 0 else 0x55aa0000 | number)
        log, trace = [], []

        def see(vm, pc, _size, _data):
            if pc in pcs:
                trace.append(pc)
            if pc == LOGGER:
                log.append([vm.reg_read(reg) for reg in R[:2]])

        hook = vm.hook_add(uc.UC_HOOK_CODE, see)
        guard["entries"].clear()
        guard["active"] = True
        try:
            vm.emu_start(entry | 1, harness.ret_base, count=180_000)
        finally:
            guard["active"] = False
            vm.hook_del(hook)
        assert not harness.stub_hits and not harness.unhandled_ext_hits
        assert log == expected_logs
        pc = vm.reg_read(arm.UC_ARM_REG_PC)
        if expected_logs:
            assert len(guard["entries"]) == 1, case
            boundary, name, lr = guard["entries"][0]
            assert pc == boundary and name in linked.v2.ALLOWED_KERNEL_EXTS_V2
            assert (boundary, name, lr) == (0x001f00a0, "memset", 0x00104f30)
            rows.append({"case": case, "route": "before modeled external dispatch",
                         "logger_operands": log, "stop_pc": hex(pc), "symbol": name,
                         "external_lr": hex(lr)})
        else:
            assert not guard["entries"] and pc == harness.ret_base
            assert vm.reg_read(R[0]) == expected
            assert vm.reg_read(arm.UC_ARM_REG_SP) == harness.sp_init
            assert all(vm.reg_read(R[i]) == 0x55aa0000 | i for i in range(4, 12))
            quiet_pcs.update(trace)
            quiet_edges.update(zip(trace, trace[1:]))
            rows.append({"case": case, "route": "native return", "r0": expected,
                         "stop_pc": hex(pc)})
    boundary_counts = Counter(
        (row["stop_pc"], row["symbol"], row["external_lr"]) for row in rows if "symbol" in row)
    counts = Counter(row["route"] for row in rows)
    assert counts == (
        {"native return": 100, "before modeled external dispatch": 50} if record == "E2378" else
        {"native return": 104, "before modeled external dispatch": 56}
    )
    return {
        "flows": dict(counts), "quiet_local_instructions": [len(quiet_pcs), len(pcs)],
        "quiet_required_edges": [len(set(edges) & quiet_edges), len(set(edges))],
        "external_boundaries": [
            {"pc": pc, "symbol": name, "lr": lr, "cases": count}
            for (pc, name, lr), count in sorted(boundary_counts.items())
        ],
        "case_digest": sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest(),
    }


def main():
    stock, database = map(Path, sys.argv[1:])
    assert sha256(database.read_bytes()).hexdigest() == INDEX
    harness, guard = make_harness(stock)
    assert len(harness.img) == 16674456 and sha256(harness.img).hexdigest() == STOCK
    results = {}
    for record in ENTRIES:
        results[record] = run(record, harness, guard, database)
    print(json.dumps({
        "stock_sha256": STOCK, "index_sha256": INDEX,
        "capstone": capstone.__version__, "unicorn": uc.__version__,
        "initialization_external_entries": dict(sorted(guard["initialization_hits"].items())),
        "measured": results,
    }, indent=2))


if __name__ == "__main__":
    main()
```

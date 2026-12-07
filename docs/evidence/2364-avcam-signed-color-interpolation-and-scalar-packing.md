# E2364 — Signed color interpolation and scalar packing

The original reciprocal color calibration calls the same signed interpolator from its forward and inverse selections. The forward path later passes a calibrated scalar to the original packing wrapper. These are local CPU observations on stock ILCE-6400 2.00 firmware.

| S9R entry | Corrected-index size | Proposed transition | Observed boundary |
| --- | ---: | --- | --- |
| `0x63d90270` | 86 bytes | UNMAPPED → SPEC_READY | Complete signed interpolation and return from direct entry and both reciprocal call sites. |
| `0x63d90366` | 34 bytes | UNMAPPED → DECOMPILED | Original entry and caller reach the stock converter with the verified packed operand. |

## Original arithmetic

The interpolator takes five 64-bit words in this order: key, current key, next key, current value, next value. The first two occupy r0:r1 and r2:r3, low half first. The other three occupy consecutive stack doublewords at caller SP, SP+8 and SP+16. The return is r0:r1. Equal keys bypass division and return the current value. Otherwise the original code forms the low 64 bits of `(key - current_key) * (next_value - current_value)`, interprets that and the wrapped key difference as signed, divides toward zero and adds the quotient to the current value modulo 2^64. The original signed divide starts at `0x63ac40c8`. The independent integer oracle covers both denominator directions, repeated keys, interpolation and extrapolation, negative values, wide operands and wrapped products. The signed quotient overflow pair (minimum signed word divided by -1) is outside the tested domain.

The forward and inverse caller windows begin at the stock BL instructions `0x63ae5cd0` and `0x63ae5df0`, with prepared call arguments, and stop on the first instruction after the BL. This supplies 1,125 cases at each site and a further 1,125 direct-entry returns per extract. The earlier color selection and reciprocal provenance come from E2361. The seven other indexed call sites are verified statically against stock BL bytes.

## Packed handoff

The wrapper pushes four words, clears its private word at SP+4, overwrites the low halfword with r0 and reloads the complete word into r0. The stock BL at `0x63d90372` transfers that operand to `0x635da098`. Direct entry and the forward caller's BL at `0x63ae5ce8` each verify ten inputs, including the full halfword range endpoints and dirty upper halves. Replay verifies the staged stack word and converter r0, then stops before the first converter instruction. The authenticated wrapper entry reaches its converter after 16 executed bytes. The corrected row includes the wrapper's subsequent return and adjacent short instruction sequences. The indexed extent is used for accounting, with credit limited to the original entry's demonstrated behavior. Converter behavior and physical image response remain open. The E2361 parent grades stay at DECOMPILED and LOCATED.

[E2369](2369-avcam-color-scalar-conversion.md) follows the stock converter and wrapper to the original return of `0x00010001` when both rounded lanes are zero. Other lane pairs remain bounded at the first floating-point call. The wrapper retains DECOMPILED.

## Prior credit and reproduction

All four function ledgers at both `db7386ce` and `e082153c` have neither exact entry. Manual address searches cover evidence, shard and map sources. E1837 and E2065 mention `0x63d90270` as an exclusive code-range endpoint. E2361 exercised that interpolator within its parent and checked its call operands. It stopped at `0x63d90366`. The new packet isolates the interpolator's returned 64-bit word and executes the packing entry to the next stock dependency. There are no tag, field, page or command transitions.

From the repository root under Python with assertions enabled, use Unicorn 2.1.4 and Capstone 5.0.7. Each stock image is 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The index is opened immutable and its identity, 58,144 function rows, target extents, domain assignment and exact incoming call edges are checked.

Both receipts match, with SHA-256 `c0e9ea00a216b4665cc82e16a10ca7f38deaa730ca9e745c3ca6238ac0bb2378`. Original executable ranges are allowlisted. Both calls are bounded to 1,500 instructions per case, with stock read-only code pages and a private stack. The first verifier draft stopped at an unmapped stock divider helper. After including the already verified helper ranges, the next draft rejected a stack access 148 bytes below caller SP. The retained failure receipt records that stop. The final replay allows up to 512 private stack bytes and verifies the exact stop PC, saved registers, stack pointer and preservation of stack arguments.

A separate rebase audit checked both entries against all nine function ledgers in upstream commit `fa7efbe8` (seven DAG ledgers, one leaf ledger and one settings ledger). Neither entry was present.

## Run the verifier

Save the Python block below as `verify.py` in a directory of your choice. From the repository root, set `VERIFY` to that file and `IMAGE_A` and `IMAGE_B` to paths to two local stock extractions. Use Python with assertions enabled.

Set `INDEX_DIR` to a new directory. Build the corrected index with `python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"` from commit `fa7efbe8cbdacabe033a8273c5fb9a9450d37405`. Set `AVCAM_INDEX` to `$INDEX_DIR/avcam_map.sqlite`.

Run the verifier with the repository's `tools.research.avcam_shards` module on PYTHONPATH.

The color verifier also reads Git history at `db7386ce` and `e082153c`. Use a clone containing both commits.

```sh
PYTHONPATH=. python -B "$VERIFY" "$IMAGE_A" "$AVCAM_INDEX" > receipt.json
PYTHONPATH=. python -B "$VERIFY" "$IMAGE_B" "$AVCAM_INDEX" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

```python
"""Replay two original color arithmetic entries and their stock call sites."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import subprocess
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, __version__ as capstone_version
import unicorn as u
from unicorn import arm_const as a
from tools.research import avcam_shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INTERP, PACKER, CONVERTER = 0x63d90270, 0x63d90366, 0x635da098
STACK, STOP = 0x17700000, 0x17701000
SP = STACK + 0x800
MASK = (1 << 64) - 1
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]
ROWS = {INTERP: 86, PACKER: 34}
SITES = {0x63ad6062: (0x63ad5fb0, INTERP), 0x63ad608e: (0x63ad5fb0, INTERP),
         0x63ad60be: (0x63ad5fb0, INTERP), 0x63ad60f8: (0x63ad5fb0, INTERP),
         0x63ad6132: (0x63ad5fb0, INTERP), 0x63ad6168: (0x63ad5fb0, INTERP),
         0x63ad6248: (0x63ad61c0, INTERP), 0x63ae5cd0: (0x63ae5c10, INTERP),
         0x63ae5df0: (0x63ae5d24, INTERP), 0x63ae5ce8: (0x63ae5c10, PACKER)}
RANGES = ((INTERP, 0x63d902c6), (PACKER, 0x63d90376),
          (0x63ac40c8, 0x63ac40fe), (0x63ac412c, 0x63ac415e),
          (0x63ac4194, 0x63ac4510), (0x635d9b28, 0x635d9d7a),
          (0x635d9d84, 0x635da022)) + tuple((p, p+4) for p in SITES)


def signed(word):
    return ((word + 2**63) & MASK) - 2**63


def interpolate(key, current, next_key, value, next_value):
    denominator = signed(next_key - current)
    if denominator == 0:
        return value & MASK
    numerator = signed((key-current)*(next_value-value))
    quotient = abs(numerator) // abs(denominator)
    if (numerator < 0) != (denominator < 0):
        quotient = -quotient
    return (value + quotient) & MASK


def membership(raw, index):
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    edges = []
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        domains = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        for va, length in ROWS.items():
            assert domains.get(va, "9R") == "9R"
            assert db.execute("select size,region,origins from function where va=?", (va,)).fetchall() == [(length, "code", "prologue")]
            found = db.execute("select site_va,caller_va,callee_va,kind from call_edge where callee_va=? order by site_va", (va,)).fetchall()
            expected = [(site, owner, target, "bl") for site, (owner, target) in sorted(SITES.items()) if target == va]
            assert found == expected
            edges.extend(found)
    for site, _, target, _ in edges + [(0x63d90372, PACKER, CONVERTER, "bl")]:
        insn, = cs.disasm(raw[site-BASE:site-BASE+4], site, 1)
        assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    reviews = {}
    for ref in ("db7386ce", "e082153c"):
        commit = subprocess.check_output(["git", "rev-parse", ref], text=True).strip()
        for ledger in ("leaf-functions", "setting-functions", "dag-functions-1", "dag-functions-2"):
            rows = subprocess.check_output(["git", "show", f"{commit}:docs/avcam-map/{ledger}.jsonl"], text=True)
            assert all(int(str(json.loads(line)["va"]), 0) not in ROWS for line in rows.splitlines())
        for va in ROWS:
            hit = subprocess.run(["git", "grep", "-inE", f"{va:x}|{va:d}", commit, "--",
                                  "docs/evidence", "docs/avcam-map", "docs/map/sources"],
                                 capture_output=True, text=True)
            assert hit.returncode in (0, 1) and not hit.stderr
            reviews[f"{ref}:{va:#x}"] = sorted({line.split(":", 2)[1] for line in hit.stdout.splitlines()})
    return {"edges": edges, "manual_mentions": reviews}


class Replay:
    def __init__(self, raw):
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in {page for lo, hi in RANGES for page in range(lo & ~4095, ((hi-1) & ~4095)+1, 4096)} | {CONVERTER & ~4095}:
            vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
            vm.mem_write(page, raw[page-BASE:page-BASE+4096])
        vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(STOP, 4096, u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE, self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, self.memory)
        self.digest = sha256()

    def code(self, vm, pc, size, _):
        assert any(lo <= pc < pc+size <= hi for lo, hi in RANGES), hex(pc)
        self.trace.append(pc)

    def memory(self, vm, access, address, size, value, _):
        end = SP if access == u.UC_MEM_WRITE else SP+24
        if access == u.UC_MEM_READ and 0x63ac40c8 <= vm.reg_read(a.UC_ARM_REG_PC) < 0x63ac4510:
            if 0x63ac4000 <= address < address+size <= 0x63ac5000:
                return
        assert SP-512 <= address < address+size <= end, hex(address)

    def run(self, start, stop, words, stack):
        vm = self.vm
        self.trace = []
        vm.mem_write(STACK, b"\xa5"*4096)
        vm.mem_write(SP, stack)
        saved = list(range(0x35800000, 0x35800008))
        for reg, value in zip(REG, [*words, *saved, 0], strict=True):
            vm.reg_write(reg, value)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        vm.reg_write(a.UC_ARM_REG_LR, STOP|1)
        try:
            vm.emu_start(start|1, stop, count=1500)
        except u.UcError as error:
            raise RuntimeError(hex(start), hex(vm.reg_read(a.UC_ARM_REG_PC)), [hex(pc) for pc in self.trace[-12:]]) from error
        assert vm.reg_read(a.UC_ARM_REG_PC) == stop
        assert [vm.reg_read(r) for r in REG[4:12]] == saved
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP-(16 if stop == CONVERTER else 0)
        assert bytes(vm.mem_read(SP, len(stack))) == stack
        result = tuple(vm.reg_read(r) for r in REG[:2])
        self.digest.update(repr((start,stop,words,stack.hex(),result,self.trace)).encode())
        return result


def main(image, index):
    raw = Path(image).read_bytes()
    assert __debug__ and len(raw) == 16674456 and sha256(raw).hexdigest() == SHA
    proof = membership(raw, index)
    test = Replay(raw)
    cases = list(product((-2**40, -17, 0, 17, 2**40), (-3, 0, 3),
                         (-2**32, -3, 0, 3, 2**32), (-5, 0, 5),
                         (-2**40, -3, 0, 3, 2**40)))
    interp = 0
    for entry in (INTERP, 0x63ae5cd0, 0x63ae5df0):
        for args in cases:
            key, current, next_key, value, next_value = (x & MASK for x in args)
            registers = [key & 0xffffffff, key >> 32, current & 0xffffffff, current >> 32]
            stop = STOP if entry == INTERP else entry+4
            lo, hi = test.run(entry, stop, registers, pack("<3Q", next_key, value, next_value))
            assert INTERP in test.trace
            assert (lo | hi << 32) == interpolate(*args), args
            interp += 1
    packer = 0
    for entry in (PACKER, 0x63ae5ce8):
        for word in (0, 1, 255, 256, 32767, 32768, 65535, 65536, 0xa5a51234, 0xffffffff):
            result, _ = test.run(entry, CONVERTER, [word, 0xaaaaaaaa, 0xbbbbbbbb, 0xcccccccc], b"")
            assert PACKER in test.trace and result == word & 0xffff
            assert bytes(test.vm.mem_read(SP-12, 4)) == pack("<I", result)
            packer += 1
    print(json.dumps(dict(proof, image_sha256=SHA, interpolator_returns=interp,
                          packing_handoffs=packer, trace_sha256=test.digest.hexdigest(),
                          unicorn=u.__version__, capstone=capstone_version), sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:])
```

# E2000 — Capture exposure reference predicate

The pinned ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

Original `EC_CaptureRaw.cpp` owner `0x63b85bbc` calls
`0x63b74500` at `0x63b85e9a`. In that function, the E1997
exposure-code split at `0x63b7467e` precedes another numeric decision.
The load at `0x63b746fa` supplies the 32-bit field at r4+8 to the
predicate `0x63db5760` via the BL at `0x63b746fc`. The following
comparison and conditional move clear the pending halfword candidate
when the predicate returns zero. The observed store is at
`0x63b74714`. This identifies the caller's local use.

For input word x equal to zero, the original predicate returns zero
without reading the reference. For all other inputs it calls the
original leaf at `0x63b4d2c8`, which loads the word at `0x64563b2c`
and zero-extends its low byte. The return is 1 if signed int32 x is
less than that unsigned byte, and 0 otherwise. Thus equality is false
and negative words compare below even reference zero. The comparison
is an interpretation of the original instructions. Signed-limit
fixtures verify the local comparison and do not establish which
values occur in captured metadata.

The verifier exercises all 256 reference bytes, two unrelated
upper-word patterns with the same low byte, signed limits, zero and
both sides of each boundary. It checks 5,108 direct native returns,
including 512 zero-route cases, 2,550 below-reference cases and
2,046 nonzero at-or-above cases. It checks fixed native PC intervals,
the conditional reference read, absence of non-stack writes,
a restored SP and preserved r4–r11. Runtime reference production and
the physical significance of the caller's candidate remain open.

The corrected index gives the predicate one 56-byte S9R row. Its
index span extends beyond the last reachable return at `0x63db5774`;
the replay is restricted to the actual entry path and its reference
leaf. No independent grade is proposed for trailing bytes, the shared
leaf or the enclosing caller.

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected stock
project index. Set PACKET to the directory containing both scripts,
then run from the repository root.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The two extraction receipts match SHA-256
`6f64abcf7599edc6870fe82aa62baf3e1ce85e177149a6bbb4eb3f9b84507e77`.
Membership validates the exact row, stock source string and both
original BLs. Run in a checkout containing the three pinned historical
commits. Membership checks tracked docs and both exact-address JSONL
ledgers on merged #412 `dbc5b7e5`, photo stack #415 `9517a14f`, and
Astra stack #417 `809d3af4`. It confirms E1993–E1998 are represented
across these refs and checks that none mentions the proposed address.
Optional later proposal files may follow the index path for a separate
overlap check. The single `UNMAPPED → SPEC_READY` transition
adds `30/58144` or approximately 0.000516 percentage points overall.

### verify.py

```python
"""Verify the native signed exposure-reference comparison."""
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
ENTRY, REF, GET = 0x63db5760, 0x64563b2c, 0x63b4d2c8
CODE = ((ENTRY, 0x63db5776), (GET, 0x63b4d2d2))
STOCK_READS = ((0x63b4d2d4, 4), (REF, 4))
STACK, RET = 0x10000000, 0x10001000
SP = STACK + 2048


def witness(image):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for va in (ENTRY, REF, GET):
        page = va & ~4095
        vm.mem_map(page, 4096, 1 if va == REF else 5)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, 3)
    vm.mem_map(RET, 4096, 5)
    reads = []

    def code(cpu, pc, size, _):
        assert any(lo <= pc < pc+size <= hi for lo, hi in CODE)

    def access(cpu, kind, address, size, value, _):
        if SP-8 <= address < address+size <= SP:
            return
        assert kind == u.UC_MEM_READ and (address,size) in STOCK_READS
        reads.append((address,size))

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    saved = tuple((getattr(arm,f"UC_ARM_REG_R{i}"), 0xa7d00400+i) for i in range(4,12))
    digest = sha256()
    hist = {"zero": 0, "below": 0, "at_or_above": 0}
    for ref, upper in product(range(256), (0x001122, 0xfedcba)):
        vm.mem_write(REF, pack("<I", (upper << 8) | ref))
        for x in sorted(set((-(1<<31),-65536,-1,0,1,ref-1,ref,ref+1,65535,(1<<31)-1))):
            reads.clear()
            vm.reg_write(arm.UC_ARM_REG_R0, x & 0xffffffff)
            vm.reg_write(arm.UC_ARM_REG_SP, SP)
            vm.reg_write(arm.UC_ARM_REG_LR, RET|1)
            for reg, value in saved:
                vm.reg_write(reg, value)
            vm.emu_start(ENTRY|1, RET, count=32)
            expected = int(x != 0 and x < ref)
            assert vm.reg_read(arm.UC_ARM_REG_R0) == expected
            assert vm.reg_read(arm.UC_ARM_REG_PC) == RET
            assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
            assert all(vm.reg_read(reg)==value for reg,value in saved)
            assert reads == (list(STOCK_READS) if x else [])
            hist["below" if expected else "at_or_above" if x else "zero"] += 1
            digest.update(pack("<iI",x,(upper<<8)|ref)+bytes([expected]))
    return {"image_sha256":SHA,"cases":sum(hist.values()),"routes":hist,"outputs_sha256":digest.hexdigest()}


if __name__ == "__main__":
    assert __debug__
    data = Path(sys.argv[1]).read_bytes()
    assert len(data) == 16_674_456 and sha256(data).hexdigest() == SHA
    print(json.dumps(witness(data),indent=2,sort_keys=True))
```

### membership.py

```python
"""Check capture source ownership, exact native call sites and supplied prior ledgers."""
from hashlib import sha256
from pathlib import Path
import json
import re
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards
from verify import BASE, ENTRY, SHA

EDGES = ((0x63b85e9a, 0x63b85bbc, 0x63b74500),
         (0x63b746fc, 0x63b74500, ENTRY))
SOURCE = 0x63f79d63
LABEL = b"EC_CaptureRaw.cpp\0"

# #412 merged, #415 photo stack, #417 Astra stack.
HISTORICAL_REFS = (
    "dbc5b7e5d6ab33ef03391d9d73edf48bfe4a7f61",
    "9517a14f9eba1e2c14469fe6e5ebaaff4a284a03",
    "809d3af4e46a1cc6d536fa3e5e0ea6e3d9f65ccf",
)
LEDGERS = ("docs/avcam-map/leaf-functions.jsonl",
           "docs/avcam-map/setting-functions.jsonl")


def history():
    evidence = set()
    for ref in HISTORICAL_REFS:
        for file in LEDGERS:
            text = subprocess.check_output(["git", "show", f"{ref}:{file}"], text=True)
            assert all(int(str(row["va"]), 0) != ENTRY
                       for row in map(json.loads, text.splitlines())), (ref, file)
        result = subprocess.run(
            ["git", "grep", "-nEi", rf"(^|[^[:alnum:]_])({ENTRY:#x}|{ENTRY})([^[:alnum:]_]|$)",
             ref, "--", "docs"], capture_output=True, text=True)
        assert result.returncode == 1 and not result.stdout, (ref,result.stdout,result.stderr)
        files = subprocess.check_output(
            ["git", "ls-tree", "-r", "--name-only", ref, "docs/evidence"], text=True)
        evidence.update(int(match) for match in re.findall(r"(?m)^docs/evidence/(199[3-8])-", files))
    assert evidence == set(range(1993,1999)), evidence
    return sorted(evidence)



def verify(image, index, prior):
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    assert image[SOURCE-BASE:SOURCE-BASE+len(LABEL)] == LABEL
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    with shards._connect(index) as db:
        data = shards._signals(db)
        owner = shards._propagate(shards._own_domains(data), data)
        assert data["meta"]["image_sha256"] == SHA and len(data["functions"]) == 58144
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (ENTRY,)).fetchall() == [(56, "code", "prologue")]
        assert owner.get(ENTRY,"9R") == "9R"
        assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?", (EDGES[0][1], SOURCE)).fetchone()
        for site, caller, callee in EDGES:
            insn = next(cs.disasm(image[site-BASE:site-BASE+4], site))
            assert (insn.mnemonic, insn.op_str) == ("bl", f"#{callee:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'",
                              (site, caller, callee)).fetchone()
    pattern = re.compile(rf"(?<!\w)(?:{ENTRY:#x}|{ENTRY})(?!\w)", re.I)
    for path in prior:
        assert not pattern.search(path.read_text()), f"possible overlap in {path}"
    return {"size":56, "shard":"9R", "denominator":58144,
            "overlap_inputs":len(prior), "entry":f"{ENTRY:#x}",
            "historical_refs":list(HISTORICAL_REFS), "historical_evidence":history()}


if __name__ == "__main__":
    assert __debug__
    image, index, *prior = map(Path, sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(), index, prior), indent=2, sort_keys=True))
```

# E1921 — Masked mean of eight exposure words

The ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at base 0x635c6000.
The stock SHA-256 is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

S9R entry 0x63dbb582 has an exact 98-byte prologue row in the corrected
58,144-entry index. Two original Thumb calls at 0x63b7c5fc and 0x63b7c6a0
belong to the same EC_CaptureDev.cpp owner (0x63b7c29c, label 0x63f79adf).
Both pass r0 = r4 + 0x134c. The second loads r1 from the unsigned byte
at r4 + 0xa36, then compares the native result with 65535 and selects
the lesser value. E1893 establishes separate logarithm and exponent
operations in this exposure area.

The local reducer reads bytes at offsets 0xabd and 0xabc, in that order,
to form a little-endian u16 mask. Only bits 0–7 select values. Each
selected bit i causes exactly four byte reads starting at offset 4*i.
The four bytes form a little-endian u32 word. When the selector in r1
equals 1, the reducer multiplies each selected word by 8. It accumulates
the selected terms modulo 2^32. For a nonzero selected count, the stock
unsigned divider at 0x635d9b28 returns the floor quotient of the sum
by that count. For zero count, the reducer returns zero without entering
the divider. It writes only to its stack and returns the result in r0.

The replay uses a private staging record with distinct words, all 256
low masks and both selectors 0 and 1 for two sets of words. A second
set of cases varies the upper mask byte and distinguishes selector 1
from 0, 2 and 255. Small positive values and arithmetic-width stress
values check truncation, scaling, overflow and the empty selection.
The 1,144 complete original returns assert exact read addresses, native
divider operands, output, restored SP, and preserved r4–r11. The numeric
contract applies to stable readable ordinary records with this layout
and the original caller's byte selector. The word units, mask producer,
and downstream exposure decisions remain outside this contract.

Run with Python, Unicorn 2.1.4, Capstone 5.0.7, a pinned ORIL input,
and the corrected first-party index with string xrefs. Run membership
from the repository root. Optional arguments are prior evidence or
address-bearing ledgers for overlap checks.

```sh
python verify.py "$ORIL_IMAGE" > replay.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...]
```

Two byte-identical replay receipts have SHA-256
`bc08ded9fde6686d8119e01fbc6ed8ed1cb034a1c20042df5ba779fa52e01c14`.
The evidence supports one UNMAPPED → SPEC_READY transition, for the
original reducer. The caller, divider and source tag receive no grade
in this packet. No input images or stock bytes accompany the evidence.

### verify.py

```python
"""Replay the original EC masked reduction on the pinned ORIL image."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, DIV, RET = 0x63dbb582, 0x635d9b28, 0x10000000
RECORD, STACK = 0x10001000, 0x10002000
SP = STACK + 0x800
CODE = ((ENTRY, ENTRY + 98), (DIV, 0x635d9d7a))
REGS = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
U32 = (1 << 32) - 1


def replay(image, mask, words, selector):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for lo, hi in CODE:
        page = lo & ~4095
        assert hi <= page + 4096
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(RECORD, 4096, u.UC_PROT_READ)
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(RECORD, pack("<8I", *words))
    vm.mem_write(RECORD + 0xabc, pack("<H", mask))
    preserved = tuple(0x9a001000 + i for i in range(8))
    for reg, value in zip(REGS[4:12], preserved):
        vm.reg_write(reg, value)
    vm.reg_write(REGS[0], RECORD)
    vm.reg_write(REGS[1], selector)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    vm.reg_write(arm.UC_ARM_REG_LR, RET | 1)
    reads, div_args, stops, faults = [], [], [], []

    def instruction(machine, pc, size, _):
        assert any(lo <= pc < pc + size <= hi for lo, hi in CODE), hex(pc)
        if pc == DIV:
            div_args.append((machine.reg_read(REGS[0]), machine.reg_read(REGS[1])))

    def memory(machine, kind, addr, size, value, _):
        if SP-24 <= addr < addr+size <= SP:
            return
        assert kind == u.UC_MEM_READ and size == 1, (kind, hex(addr), size)
        assert RECORD <= addr < RECORD+32 or addr in (RECORD+0xabc, RECORD+0xabd)
        reads.append(addr - RECORD)

    def invalid(machine, kind, addr, size, value, _):
        if kind == u.UC_MEM_FETCH_UNMAPPED and addr == RET:
            stops.append(addr)
        else:
            faults.append((kind, hex(addr)))
        return False

    vm.hook_add(u.UC_HOOK_CODE, instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, invalid)
    try:
        vm.emu_start(ENTRY | 1, 0, count=500)
    except u.UcError as error:
        assert error.errno == u.UC_ERR_FETCH_UNMAPPED, error
    assert stops == [RET] and not faults
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    assert tuple(vm.reg_read(r) for r in REGS[4:12]) == preserved

    indexes = [i for i in range(8) if mask & (1 << i)]
    expected_reads = [0xabd, 0xabc]
    expected_reads.extend(4*i+j for i in indexes for j in range(4))
    assert reads == expected_reads
    scaled_sum = (sum(words[i] for i in indexes) * (8 if selector == 1 else 1)) & U32
    assert div_args == ([(scaled_sum, len(indexes))] if indexes else [])
    expected = scaled_sum // len(indexes) if indexes else 0
    result = vm.reg_read(REGS[0])
    assert result == expected, (mask, words, selector, result, expected)
    return [mask, selector, result, reads, div_args]


def main():
    if not __debug__:
        raise RuntimeError("Run without -O")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    patterns = (
        (3, 8, 14, 33, 64, 99, 155, 561),
        (U32, 0x80000000, 0x20000000, 0x20000001, 0, 127, 256, 0x7fffffff),
    )
    cases = [
        replay(image, mask, words, selector)
        for words in patterns for selector in (0, 1)
        for mask in range(256)
    ]
    cases.extend(replay(image, (upper << 8) | mask, words, selector)
                 for words in patterns for selector in (0, 1, 2, 255)
                 for upper in (1, 128, 255) for mask in (0, 1, 0x55, 0xfe, 0xff))
    print(json.dumps({
        "image_sha256": SHA, "entry": hex(ENTRY), "patterns": patterns,
        "native_returns": len(cases), "cases": cases,
    }, separators=(",", ":")))


if __name__ == "__main__":
    main()
```

### membership.py

```python
"""Check the exact S9R row, original caller, and optional prior evidence."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, SIZE = 0x63dbb582, 98
OWNER, SOURCE = 0x63b7c29c, 0x63f79adf
SITES = (0x63b7c5fc, 0x63b7c6a0)
CALLER_OPERANDS = {
    0x63b7c5f6: ("add.w", "r0, r4, #0x1340"),
    0x63b7c5fa: ("adds", "r0, #0xc"),
    0x63b7c692: ("add.w", "r0, r4, #0x1340"),
    0x63b7c696: ("ldrb.w", "r1, [r4, #0xa36]"),
    0x63b7c69a: ("adds", "r0, #0xc"),
    0x63b7c6a4: ("movw", "r3, #0xffff"),
    0x63b7c6a8: ("cmp", "r0, r3"),
    0x63b7c6ac: ("mov", "r3, r0"),
}


def verify(image, index, prior):
    if not __debug__:
        raise RuntimeError("Run without -O")
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def instruction(va):
        insn = next(cs.disasm(image[va-BASE:va-BASE+4], va))
        return insn.mnemonic, insn.op_str

    label = b"EC_CaptureDev.cpp\0"
    assert image[SOURCE-BASE:SOURCE-BASE+len(label)] == label
    for va, expected in CALLER_OPERANDS.items():
        assert instruction(va) == expected, (hex(va), instruction(va))
    for site in SITES:
        assert instruction(site) == ("bl", f"#{ENTRY:#x}")
    with shards._connect(index) as db:
        data = shards._signals(db)
        domains = shards._propagate(shards._own_domains(data), data)
        assert data["meta"]["image_sha256"] == SHA and len(data["functions"]) == 58144
        assert domains.get(ENTRY, "9R") == "9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (ENTRY,)).fetchall() == [
            (SIZE, "code", "prologue")
        ]
        assert db.execute(
            "SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va", (ENTRY,)
        ).fetchall() == [(site, OWNER, "bl") for site in SITES]
        assert db.execute(
            "SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?", (OWNER, SOURCE)
        ).fetchone()
    matcher = re.compile(rf"(?<!\w)(?:{ENTRY:#x}|{ENTRY})(?!\w)", re.I)
    for path in prior:
        assert not matcher.search(path.read_text()), f"Potential overlap in {path}"
    return {
        "image_sha256": SHA, "total_index_rows": 58144, "shard": "9R",
        "entry": hex(ENTRY), "size": SIZE, "caller": hex(OWNER),
        "source": label[:-1].decode(), "call_sites": [hex(site) for site in SITES],
        "prior_files_checked": len(prior),
    }


if __name__ == "__main__":
    image, index, *prior = map(Path, sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(), index, prior), indent=2))
```

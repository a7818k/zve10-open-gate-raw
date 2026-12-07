# E2055 — Still-image fill diagnostic text

E1799 and E1819 identify the sole indexed `cmp_fill` format and the unchanged
status forwarded by its caller. E1784 establishes the original rectangle
predicate and both rejection paths. E2031 checks `cmp_fill` membership
independently of neighboring unlocated formats. This replay executes the
stock formatter on those three paths through the first allocation entry.

| Tag | Start and input | Native reporter call | Format | Source and line |
| --- | --- | ---: | ---: | --- |
| `cmp_fill` | `0x638b9fc2`, staged post-render status in R0 | `0x638b9fd2` | `0x63f085c5` | `still_cmp_effect.cpp:47` |
| `dda_jpg_fill` | `0x638bbcfc`, prepared geometry record through native rectangle test | `0x638bbd98` | `0x63f08f3a` | `still_dda_jpg.cpp:779` |
| `dda_rc_fill` | `0x638bbdc8`, prepared geometry record through native rectangle test | `0x638bbe58` | `0x63f09093` | `still_dda_rc.cpp:183` |

The `cmp_fill` fixture begins after rendering with the native saved-register
stack layout. Zero bypasses the reporter and returns zero through the
original epilogue. The eight nonzero cases forward exactly the supplied
32 bits, including `0x80000000` and `0xffffffff`. The stock formatter uses
eight lowercase hexadecimal digits including leading zeroes. For example,
the staged value 1 yields `[cmp_fill] Err: 0x00000001 : still_cmp_effect.cpp:47`.
The failure statuses are controlled inputs to the post-render path.

The JPG and Rcrt cases start at their original rectangle-call prefixes.
Four separate positive-coordinate, one-unit extent violations exercise
inner and outer containment on both axes. The native predicate at
`0x63d2aeec` produces status 1. The renderer never runs. The original
formats produce `[dda_jpg_fill] csl_checkImageObjectArea Err: 0x00000001 : still_dda_jpg.cpp:779`
and `[dda_rc_fill] csl_checkImageObjectArea Err: 0x00000001 : still_dda_rc.cpp:183`.
Two accepted controls per path, including exact equality, stop at the
original accepted PCs `0x638bbd16` and `0x638bbde0` with R0 equal to zero,
before rendering. The post-operation formats already covered to their
logger operands in E1784 are outside this replay.

All three observed report paths call the original reporter `0x638bb910`
with the exact format address, status, source address and decimal line.
The replay checks the complete text at SP+4, terminating NUL, unchanged
remaining buffer bytes and actual length in R0 at `0x638bb926`. It checks
the same text at `0x635dd4ac`, reached from the original call at
`0x638bb940`, and stops before any instruction there runs. No renderer,
allocation, delivery or external service runs and no return is supplied.

The fixed `cmp_fill` text and quiet branch justify proposing
`LOCATED` → `DECOMPILED` for its S2C tag. Both S9R rectangle tags retain
their existing `DECOMPILED` grades. No enclosing function grade is proposed.

Two stock ILCE-6400 v2.00 extractions matched the 16,674,456-byte image
at base `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Each receipt contains 21 cases, 16 formatted allocation-entry stops
and five quiet or accepted stops. Receipt SHA-256
`de8e7a07b8f6d2b761b98e8941fa38d1b5f514c7d1f91344866c0644c7f33ca8`.

From the repository root, use Capstone 5.0.7 and Unicorn 2.1.4. Set
`PACKET` to the scripts' directory, `IMAGE_A` and `IMAGE_B` to
independent original extractions, and `INDEX_DIR` to a fresh output directory.
Membership checks both explicit stock PIC operands for each report, each
call edge and index owner, the complete three tag format sets and prior
grades on main `14eada64` and the prior integration `a709aa0c`.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite"
python "$PACKET/verify.py" "$IMAGE_A" > "$PACKET/receipt.json"
python "$PACKET/verify.py" "$IMAGE_B" > "$PACKET/receipt-repeat.json"
cmp "$PACKET/receipt.json" "$PACKET/receipt-repeat.json"
shasum -a 256 "$PACKET/receipt.json"
```

### verify.py

```python
"""Replay three original still-image diagnostics to their first allocation stop."""
import json
from hashlib import sha256
from pathlib import Path
import struct
import sys
import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOG, FORMATTED, ALLOC = 0x638bb910, 0x638bb926, 0x635dd4ac
FMT_FN, AREA = 0x63abea24, 0x63d2aeec
STACK, RECORD, END = 0x13000000, 0x13002000, 0x13003000
SP = STACK+0x1f00
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
REGS = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)
# tag, start, native call site, quiet boundary, format, source address, source, line
SITES = (
    ("cmp_fill", 0x638b9fc2, 0x638b9fd2, END, 0x63f085c5, 0x63f085e4, "still_cmp_effect.cpp", 47),
    ("dda_jpg_fill", 0x638bbcfc, 0x638bbd98, 0x638bbd16, 0x63f08f3a, 0x63f08e70, "still_dda_jpg.cpp", 779),
    ("dda_rc_fill", 0x638bbdc8, 0x638bbe58, 0x638bbde0, 0x63f09093, 0x63f08fe4, "still_dda_rc.cpp", 183),
)
PRINTF_PAGES = (0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
                0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f08000, 0x63f09000,
        0x643aa000, 0x6455e000)


class Replay:
    def __init__(self, image):
        assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
        self.image = image

    def original(self, address, size):
        return self.image[address-BASE:address-BASE+size]

    def text(self, pointer):
        return self.image[pointer-BASE:].split(b"\0", 1)[0].decode("ascii")

    def run(self, which, staged=None, box=None):
        tag, start, call, quiet, format_va, source_va, source, line = SITES[which]
        valid = False
        if which == 0:
            assert box is None and staged is not None
            status = staged
            prefix = f"[{tag}]"
            spans = ((start, 0x638b9fda),)
        else:
            assert staged is None and box is not None
            ow, oh, x, y, w, h, ix, iy, iw, ih = box
            valid = x+w <= ow and y+h <= oh and ix+iw <= w and iy+ih <= h
            status = int(not valid)
            prefix = f"[{tag}] csl_checkImageObjectArea"
            spans = ((start, quiet), (call, call+4), (AREA, 0x63d2af28))
        assert self.text(format_va) == prefix + " Err: 0x%08x : %s:%d"
        assert self.text(source_va) == source
        want = f"{prefix} Err: 0x{status:08x} : {source}:{line}".encode("ascii")
        pages = {addr & ~4095 for lo, hi in spans for addr in (lo, hi-1)}
        writable = (LOCALE & ~4095, INIT & ~4095)
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        executable = pages | set(PRINTF_PAGES) | {LOG&~4095, ALLOC&~4095}
        for page in executable | set(DATA):
            perms = u.UC_PROT_READ
            if page in executable:
                perms |= u.UC_PROT_EXEC
            if page in writable:
                perms |= u.UC_PROT_WRITE
            vm.mem_map(page, 4096, perms)
            vm.mem_write(page, self.original(page, 4096))
        vm.mem_map(STACK, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(RECORD, 4096, u.UC_PROT_READ)
        vm.mem_map(END, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(STACK, b"\xa5"*8192)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        vm.reg_write(a.UC_ARM_REG_LR, END|1)
        if which == 0:
            # The original function's saved r4/LR frame, positioned at the post-render window.
            vm.mem_write(SP, struct.pack("<II", 0x15567788, END|1))
            vm.reg_write(REGS[0], staged)
        else:
            vm.mem_write(RECORD+0x14, struct.pack("<10H", *box))
            vm.reg_write((a.UC_ARM_REG_R4, a.UC_ARM_REG_R5)[which-1], RECORD)
        trace = []
        observed = {}

        def regs(cpu):
            return tuple(cpu.reg_read(reg) for reg in REGS)

        def step(cpu, pc, size, _):
            previous = trace[-1] if trace else None
            trace.append(pc)
            if pc == quiet:
                assert not status and "text" not in observed
                cpu.emu_stop()
            elif pc == ALLOC:
                assert status and previous == 0x638bb940 and observed["text"] == want
                frame = cpu.reg_read(a.UC_ARM_REG_SP)
                assert regs(cpu) == (0x8f013a, frame+0x88, len(want)+0x20, 0), regs(cpu)
                assert cpu.mem_read(frame+4, len(want)+1) == want+b"\0"
                cpu.emu_stop()
            elif pc == LOG:
                assert status and previous == call
                assert regs(cpu) == (format_va, status, source_va, line)
            elif pc == FORMATTED:
                frame = cpu.reg_read(a.UC_ARM_REG_SP)
                assert cpu.reg_read(REGS[0]) == len(want)
                observed["text"] = bytes(cpu.mem_read(frame+4, len(want)))
                assert observed["text"] == want and cpu.mem_read(frame+4+len(want), 1) == b"\0"
                assert cpu.mem_read(frame+4+len(want)+1, 128-len(want)) == b"\xa5"*(128-len(want))
            elif not (any(lo <= pc < pc+size <= hi for lo, hi in spans)
                      or LOG <= pc < pc+size <= 0x638bb944
                      or pc & ~4095 in PRINTF_PAGES):
                raise AssertionError(f"Execution escaped local windows at {pc:#010x}")

        def write(cpu, kind, address, size, value, _):
            assert any(lo <= address < address+size <= hi for lo, hi in
                       ((STACK, SP), (LOCALE, LOCALE+54), (INIT, INIT+8)))

        vm.hook_add(u.UC_HOOK_CODE, step)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
        try:
            vm.emu_start(start|1, 0, count=48000)
        except u.UcError as error:
            raise RuntimeError(f"{tag}: native stop at {vm.reg_read(a.UC_ARM_REG_PC):#x}; last {trace[-4:]}") from error
        assert trace[-1] == (ALLOC if status else quiet)
        assert (AREA in trace) == (which != 0)
        if not status:
            assert LOG not in trace and FMT_FN not in trace
            if which == 0:
                assert vm.reg_read(REGS[0]) == 0
                assert vm.reg_read(a.UC_ARM_REG_R4) == 0x15567788
                assert vm.reg_read(a.UC_ARM_REG_SP) == SP+8
            else:
                assert valid and vm.reg_read(REGS[0]) == 0
        else:
            assert LOG in trace and FMT_FN in trace
        return {"fixture": staged if which == 0 else box, "status": status,
                "text": observed.get("text", b"").decode("ascii"), "stop": hex(trace[-1])}


def verify(image):
    replay = Replay(image)
    evidence = {"cmp_fill": [replay.run(0, staged=x) for x in
                            (0, 1, 2, 0x23, 0x53, 0x100, 0x01020304, 0x80000000, 0xffffffff)]}
    equal = (640, 480, 320, 240, 320, 240, 160, 120, 160, 120)
    boxes = [equal, (640, 480, 8, 8, 320, 240, 16, 16, 256, 192)]
    for field in (2, 3, 6, 7):
        delta = list(equal)
        delta[field] += 1
        boxes.append(tuple(delta))
    for i, site in enumerate(SITES[1:], 1):
        evidence[site[0]] = [replay.run(i, box=box) for box in boxes]
    return {"image_sha256": SHA, "cases": sum(map(len, evidence.values())), "evidence": evidence}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Verify stock format ownership, direct edges and prior ledger state."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import ALLOC, AREA, BASE, LOG, SHA, SITES

OWNERS = (0x638b9fb2, 0x638bbce4, 0x638bbdb4)
FORMATS = ((0x63f085c5,), (0x63f08f3a, 0x63f08f76), (0x63f09093, 0x63f090ce))
PICS = ((0x638b9fc6, 0x638b9fce, 0x638b9fca, 0x638b9fd0),
        (0x638bbd06, 0x638bbd10, 0x638bbd0a, 0x638bbd12),
        (0x638bbdd2, 0x638bbdda, 0x638bbdd6, 0x638bbddc))


def membership(image_path, index, refs):
    image = Path(image_path).read_bytes()
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def insn(addr):
        i = next(decoder.disasm(image[addr-BASE:addr-BASE+4], addr))
        return i.mnemonic, i.op_str

    def pic(load, add, register):
        op, args = insn(load)
        assert op == "ldr" and args.startswith(f"{register}, [pc, #")
        assert insn(add) == ("add", f"{register}, pc")
        off = ((load+4)&~3) + int(args.split("#")[1][:-1], 0) - BASE
        return (int.from_bytes(image[off:off+4], "little")+add+4)&0xffffffff

    assert insn(0x638bb922) == ("bl", "#0x63abea24")
    assert insn(0x638bb926) == ("subs", "r4, r0, #0")
    assert insn(0x638bb940) == ("bl", f"#{ALLOC:#x}")
    assert insn(0x638b9fc4) == ("cbz", "r0, #0x638b9fd6")
    assert insn(0x638b9fb2) == ("push", "{r4, lr}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        for i, ((tag, start, call, _, fmt, src, _, _), owner, pointers) in enumerate(zip(SITES, OWNERS, PICS)):
            assert insn(call) == ("bl", f"#{LOG:#x}")
            assert pic(*pointers[:2], "r0") == fmt
            assert pic(*pointers[2:], "r2") == src
            if i:
                assert insn(start+2) == ("bl", f"#{AREA:#x}")
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=? ORDER BY string_va", (tag,)).fetchall() == [(va,) for va in FORMATS[i]]
            size, = db.execute("SELECT size FROM function WHERE va=?", (owner,)).fetchone()
            assert owner <= start <= call < owner+size

    for ref in refs:
        for i, (tag, *_) in enumerate(SITES):
            name = "S2C_isp_imaging" if i == 0 else "S9R_residue"
            path = f"docs/avcam-map/shards/{name}.json"
            rows = json.loads(subprocess.check_output(["git", "show", f"{ref}:{path}"]))["items"]["tags"]
            assert [(r["state"], r["strings"]) for r in rows if r["tag"] == tag] == [
                ("LOCATED", 1) if i == 0 else ("DECOMPILED", 2)
            ]
    return {"prior_revisions": refs, "tags": [site[0] for site in SITES]}


if __name__ == "__main__":
    print(json.dumps(membership(sys.argv[1], sys.argv[2], sys.argv[3:] or ["14eada64"]), indent=2))
```

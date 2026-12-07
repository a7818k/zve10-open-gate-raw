# E8548 — Movie recorder model-name selection

2026-12-02. The ILCE-6400 v2.00 movie recorder initializer selects a diagnostic name by comparing its object ID with the IDs of up to 32 model keys. A match supplies the corresponding bracketed label as the source for a 64-byte copy into the object. If all comparisons miss, the initializer supplies a separate default label. **32 O9R tags advance from LOCATED to DECOMPILED.** [Per-tag PCs, key hashes and label addresses](../libobj-map/movie-recorder-model-names.jsonl)

## What the original code establishes

The fresh SQLite index puts the unnamed entry at 0x0061b9f4 and the next indexed entry at 0x0061df84. This is an unwind interval containing both Thumb code and literal data. At 0x0061ba00 r4 receives the object pointer from entry r0. At 0x0061ba32–0x0061ba38 the caller passes it to 0x00356fd8 and keeps the returned word in r6. The helper loads the 32-bit word at object+0x18 at 0x00356fdc, then returns at 0x00356fde. r6 is callee-saved. This evidence covers label selection inside the interval. The initializer return ABI and recording behavior remain open.

| Stage | Original behavior |
| --- | --- |
| Key lookup | Starting at 0x0061bcb4, a PC-relative load and add supply a distinct NUL-terminated key pointer in r0. Each lookup calls the ARM PLT entry 0x00101b2c for the defined Thumb export IdGenerator::Get(char const*), symbol value 0x00402db5, size 272. The receipt gives the 32 key addresses, hashes excluding the terminator, call PCs and comparison PCs in execution order. |
| First 31 comparisons | Each comparison tests r6 against the returned r0. On equality the path loads the associated label pointer into r1 and branches to 0x0061c170. On inequality it goes directly to the next key lookup. For example, 0x0061bcc0 compares, 0x0061bcc2 branches to 0x0061bcd0 on a mismatch, and 0x0061bccc forms the matched label address 0x00fa82a2. |
| Final comparison | 0x0061bfa8 compares the registers; the two instructions that follow compute the destination without changing the flags. At 0x0061bfb2 the unequal branch selects the fallback through 0x0061c16c. The matched source is 0x00fa84e4 and the fallback source is 0x00fa84f7. |
| Copy arguments and terminator | At 0x0061c170 r2 becomes 64. At 0x0061c172 r6 becomes object+0x24. At 0x0061c176 the strncpy call has r0 = object+0x326, r1 = selected label, r2 = 64. On its normal continuation, 0x0061c17a sets r3 to zero, 0x0061c17c moves r6 to r0 and 0x0061c17e writes one byte at object+0x365, the last byte of the field. EventFilter::attachEventId(int) is the next call at 0x0061c184. |

E2742 provides one reachable Thumb reference and one string occurrence per tag. The new evidence identifies both operands of the comparison, the ordered mismatch path, the key-to-label correspondence, and the copy arguments. Every credited source decodes to exactly the bracketed O9R tag. The final default is 12 bytes before its terminator. Firmware strings are kept in the local image. [Prior tag reference method](2742-libmpr-libobj-tag-string-xrefs.md)

## Replay and limits

The runner executes 32 lookup-argument fragments, 128 comparison fragments and one independent terminator fragment. Every comparison has two equal cases (zero and a high-bit word) and two unequal cases in opposite directions. The fixture supplies r6 and r0 at the comparison as independent inputs. Original code computes each selected source and destination. The first lookup also stores the incoming r3 at object+0x2e4 before its resolver call. The terminator fixture starts with a full page of 0xa5 and checks that only the byte at +0x365 changed.

All fragment stops are explicit instruction PCs. The resolver, strncpy and event attachment receive no synthetic replies. The numeric IDs require the registry behind IdGenerator. For these 32 non-0x40-prefixed keys the export calls 0x00402600 at 0x00402dc2 before its std::string constructor call at 0x00402dd2. This analysis does not execute those dependencies, the copy, or an initializer return. No candidate failed a receipt assertion in the final run. An exploratory Capstone operand query required enabling instruction detail; the reproduction below uses the executed pointer values instead.

## Reproduction

The clean upstream commit was `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Run from the repository root with a fresh ignored directory. The map query for each selected tag returned no direct claim. E2742 and the IdGenerator claims in the L3 userspace area supplied the existing references and resolver identity.

```sh
source .venv/bin/activate
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
UPDATER=firmware/Update_ILCE6400V200.exe
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/movie-names.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -m tools.research.knowledge_map query 0x0061b9f4
python -m tools.research.knowledge_map query IdGenerator
python -m tools.research.knowledge_map query E2742
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8548-libobj-movie-recorder-model-names.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/movie-recorder-model-names.jsonl
wc -l "$OUT/results.jsonl"
```

Both hashes passed. The indexer reported 10 ABI items, 1,853 exports, 1,919 imports, 1,548 tags and 60,213 functions. The clean-tree map status was empty. The output reproduced the 32 JSONL rows.

```python
import hashlib
import json
import os
import sqlite3
from pathlib import Path

from tools.research.libobj_abi_replay import Image
from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R6, UC_ARM_REG_PC)

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
owner = 0x61b9f4
bounds = db.execute("select vaddr,name from functions where vaddr>=? order by vaddr limit 2",
                    (owner,)).fetchall()
assert bounds[0] == (owner, None) and bounds[1][0] == 0x61df84
get_id = "_ZN11IdGenerator3GetEPKc"
assert image.byname[get_id] == (0x402db5, 272, "STT_FUNC")
assert image.plt[0x101b2c]["name"] == get_id
assert image.plt[0xfe734]["name"] == "strncpy"
assert image.plt[0x104654]["name"] == "_ZN11EventFilter13attachEventIdEi"

def insn(pc):
    return next(image.md.disasm(image.read(pc, 4), pc, count=1))

def at(pc, mnemonic, operands):
    i = insn(pc)
    assert (i.mnemonic, i.op_str) == (mnemonic, operands), (hex(pc), i.mnemonic, i.op_str)

def hx(address):
    return f"0x{address:08x}"

for pc, mnemonic, operands in (
    (0x61ba00, "mov", "r4, r0"), (0x61ba32, "mov", "r0, r4"),
    (0x61ba34, "bl", "#0x356fd8"), (0x356fdc, "ldr", "r0, [r0, #0x18]"),
    (0x356fde, "pop", "{r7, pc}"), (0x61ba38, "mov", "r6, r0"),
    (0x61c170, "movs", "r2, #0x40"), (0x61c172, "add.w", "r6, r4, #0x24"),
    (0x61c176, "blx", "#0xfe734"), (0x61c17e, "strb.w", "r3, [r4, #0x365]"),
    (0x61c184, "blx", "#0x104654"),
):
    at(pc, mnemonic, operands)

uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
for page in (0x61b000, 0x61c000):
    uc.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(page, image.read(page, 4096))
obj = 0x20000000
uc.mem_map(obj, 4096, UC_PROT_READ | UC_PROT_WRITE)
trace = []
boundary = None

def observe(emu, pc, width, _):
    if pc == boundary:
        emu.emu_stop()
    else:
        trace.append(pc)
        if insn(pc).mnemonic in ("bl", "blx"):
            raise AssertionError(f"unexpected call at {pc:#x}")

uc.hook_add(UC_HOOK_CODE, observe)

def run(start, stop):
    global boundary
    boundary = stop
    trace.clear()
    uc.emu_start(start | 1, 0, count=18)
    assert uc.reg_read(UC_ARM_REG_PC) == stop and trace[0] == start
    return tuple(trace)

# The shared post-call fragment starts with a completely fresh object.
fill = b"\xa5" * 4096
uc.mem_write(obj, fill)
uc.reg_write(UC_ARM_REG_R4, obj)
uc.reg_write(UC_ARM_REG_R6, obj + 0x24)
assert run(0x61c17a, 0x61c182) == (0x61c17a, 0x61c17c, 0x61c17e)
assert bytes(uc.mem_read(obj, 4096)) == fill[:0x365] + b"\0" + fill[0x366:]
assert uc.reg_read(UC_ARM_REG_R0) == obj + 0x24

rows = [r for s in Path("docs/libobj-map/tag-xrefs.jsonl").read_text().splitlines()
        if (r := json.loads(s)).get("code_refs") and r["code_refs"][0][5] == hx(owner)]
assert len(rows) == 32
keys = set()
out = []
for r in rows:
    tag = r["tag"]
    assert r["domain"] == "O9R" and r["occurrences"] == r["code_ref_count"] == 1
    assert len(r["code_refs"]) == 1 and not r["data_refs"]
    ref = r["code_refs"][0]
    add, load, label = (int(ref[n], 16) for n in (0, 2, 4))
    assert db.execute("select occurrences,sample_vaddr from tags where tag=?", (tag,)).fetchone() == (1, label)
    assert image.cstr(label) == "[" + tag + "]"

    last = load == 0x61bfb6
    cmp_pc = load - (14 if last else 4)
    branch = load - (4 if last else 2)
    call = cmp_pc - 4
    start = 0x61bcb4 if load == 0x61bcc4 else call - 4
    at(call, "blx", "#0x101b2c")
    at(cmp_pc, "cmp", "r6, r0")
    assert insn(branch).mnemonic == ("bne.w" if last else "bne")
    miss = int(insn(branch).op_str.removeprefix("#"), 16)
    at(add, "add", "r1, pc")
    at(add + 2, "b", "#0x61c170")
    if last:
        assert miss == 0x61c16c
    else:
        assert miss == add + 4

    uc.reg_write(UC_ARM_REG_R4, obj)
    uc.reg_write(UC_ARM_REG_R3, 0xa5)
    run(start, call)
    key = uc.reg_read(UC_ARM_REG_R0)
    key_text = image.cstr(key).encode("latin1")
    assert key not in keys and key_text and key_text[:1] != b"@"
    keys.add(key)
    fallback = None
    for lhs, rhs in ((0, 0), (0x80000001, 0x80000001), (0, 0xffffffff), (0xffffffff, 0)):
        equal = lhs == rhs
        for reg, value in ((UC_ARM_REG_R0, rhs), (UC_ARM_REG_R6, lhs),
                           (UC_ARM_REG_R1, 0), (UC_ARM_REG_R2, 0)):
            uc.reg_write(reg, value)
        executed = run(cmp_pc, 0x61c176 if equal or last else miss)
        assert (add in executed) == equal
        if not (equal or last):
            assert uc.reg_read(UC_ARM_REG_R6) == lhs
            continue
        assert uc.reg_read(UC_ARM_REG_R0) == obj + 0x326
        assert uc.reg_read(UC_ARM_REG_R2) == 64 and uc.reg_read(UC_ARM_REG_R6) == obj + 0x24
        source = uc.reg_read(UC_ARM_REG_R1)
        if equal:
            assert source == label
        else:
            assert miss in executed and source != label and len(image.cstr(source)) == 12
            fallback = hx(source)
    out.append(dict(tag=tag, key_load=hx(start), key_va=hx(key),
                    key_sha256=hashlib.sha256(key_text).hexdigest(),
                    resolver_call=hx(call), compare=hx(cmp_pc), branch=hx(branch),
                    mismatch=hx(miss), label_load=hx(load), label_add=hx(add),
                    label_va=hx(label), fallback_va=fallback))
# Check that a mismatch in the first 31 entries enters the next key lookup.
ordered = sorted(out, key=lambda row: row["compare"])
assert [r["mismatch"] for r in ordered[:-1]] == [r["key_load"] for r in ordered[1:]]
assert len({r["key_sha256"] for r in out}) == len(out)
for row in ordered:
    print(json.dumps(row, separators=(",", ":")))
```

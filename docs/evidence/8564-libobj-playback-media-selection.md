# E8564 — How playback models select a media type

Sixteen stock callers in fifteen playback and editing subsystems resolve a media ID through the same catalog. They all take their unknown-media branch when a matching catalog entry has type zero. A missing ID takes a different path inside the lookup. It can reach an external tree iterator or a diagnostic before the caller receives a result.

Fifteen O9R tags advance from LOCATED to DECOMPILED for these consumers. The browser has two independently verified callers under one tag. The receipt gives the exact load, call, branch and diagnostic addresses per consumer, plus the paired table calls where applicable. These results cover media selection before a playback operation. A successful playback, edit or storage operation remains open. [Per-caller receipts](../libobj-map/O9R-playback-media-selection.jsonl)

## Catalog lookup

The Thumb routine at 0x0038a410 ends before 0x0038a46c. It takes the unsigned 32-bit media ID in r0. The begin and end helpers reference the same catalog at 0x013ee484. The end iterator is the header at catalog+4. The begin helper reads the pointer at catalog+12. At 0x0038a426 the routine reads the node key at node+16 and compares it with the requested ID. On equality, 0x0038a42c reads the descriptor pointer at node+20. The word at descriptor+0 returns in r0 through 0x0038a456.

A constructed one-node catalog used ID 0x81234567. Twenty-two distinct descriptor values, including zero and 0xffffffff, returned unchanged with the stack restored and zero stubbed calls. A different ID in that catalog stopped at the external tree-increment routine at 0x0010274c with the node pointer in r0. On an empty catalog the original code entered its diagnostic at 0x0038a464 and stopped at memset, 0x000ffdbc, with fill zero and size 24. Neither case supplies a completed lookup result for an absent ID. The fixture establishes the read contract. The source of a running camera's catalog remains open.

## Two columns for the selected type

At 0x003899f0 and 0x00389a1c the binary has two callable Thumb entries in one unwind interval. Each accepts the type word in r0, searches twenty 12-byte rows at 0x00f123cc and returns zero after the twentieth mismatch. The first loads column A at row+4 (0x00389a06). The second loads column B at row+8 (0x00389a32). Both match against row+0. They compare for equality, so the order of the rows does not determine the returned value.

| Type | Column A | Column B |
| ---: | ---: | ---: |
| 0 | 0 | 0 |
| 1 | 20 | 15 |
| 10 | 32 | 0 |
| 19 | 70 | 0 |
| 0xffffffff | 0 | 0 |

All twenty keys and 241 absent keys were tested independently at both function entries. All 522 executions returned through original code with the expected value and stack pointer. The earlier linked-function ledger already covers the unwind start at 0x003899f0. Here the callers distinguish the adjacent entry and its second column. The function aggregate receives no additional credit. [Earlier linked replay](2751-libmpr-libobj-linked-internal-row-replay.md)

## Which paths each model takes

| Playback or editing consumer | Behavior after lookup |
| --- | --- |
| 3D and panorama | Read B first. When B is zero, both take a separate branch before reading A. |
| Browser (two callers), delete, demo movie, divide, DPOF print, highlight-point edit, mixed playback, protect, rich slideshow, rotate, selected editing and playback zoom | On the tested table path, read B and A in that order. Both full lookups run even when B is zero. |
| Playback capture | Stores the returned type at model+0x90 before testing it at 0x0066c120. This caller does not use either table entry. |

At each caller the original load supplies its media ID from the r7 frame at offset 0, 4 or 8. Five matching descriptor values were tested from that load through the actual lookup return and conditional branch. Only zero took the diagnostic branch. Four nonzero table pairs and five cases with column B equal to zero were then exercised from the actual column-B call at each of the fifteen table consumers. These later fixtures establish the handling of the selected type after any intervening local calls.

For fourteen callers a single run from the media-ID load reached testmode_debugPrint at 0x000fe3c4 with the matching tag's format address in r3 and the original media ID at sp+4. For divide the first stop was local helper 0x003fe2a0. For playback zoom it was local helper 0x003fe414. In both cases an independent run from the recorded label load reached the diagnostic import with the expected format pointer. Digests identify the messages without distributing their contents. Rendering, device enumeration, diagnostic output and topology allocation are outside the verified path.

## Reproduction

Measured on 2026-12-02 at upstream commit `2ed054042736695f1dce2ded0bd6491611523475` with CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. The updater and ELF matched the SHA-256 values below. The fresh index reported 60,213 function entries and 1,548 tags. Indexing produced no tracked-map changes. E2742 previously identified the format references. The replay verifies their consumers' inputs, branches and selected values. [Earlier tag cross-references](2742-libmpr-libobj-tag-string-xrefs.md)

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/playback-media.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(sorted({json.loads(s)["tag"] for s in open("docs/libobj-map/O9R-playback-media-selection.jsonl")})))' > "$OUT/tags"
while read -r tag; do python -m tools.research.knowledge_map query "$tag"; done < "$OUT/tags"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8564-libobj-playback-media-selection.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O9R-playback-media-selection.jsonl
```

All sixteen receipts reproduced. The verifier uses the original image with guest writes disabled, supplies catalog state through the existing tree fixture builder, and stops on external calls. Every independent run restores the initial CPU context. The first disassembly query returned the same unwind row for both table functions. The caller branches, literal-pool boundaries and separate returns identify the second entry inside that row. No additional image or provider was loaded.

```python
import hashlib
import json
import os
import sqlite3
import struct
from pathlib import Path

from tools.research.libobj_abi_replay import Emu, Image, REGS, RET_TRAP, STACK, STACK_SIZE, build_map
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
entries = (
    ("M_3dPb", 0x3aae84, 0x3aaede),
    ("M_BROWSER", 0x42ab9c, 0x42abcc),
    ("M_BROWSER", 0x42ad88, 0x42adb8),
    ("M_Delete", 0x5230e4, 0x523122),
    ("M_DemoMoviePb", 0x527df4, 0x527e88),
    ("M_Divide", 0x5380b4, 0x5380ec),
    ("M_DpofPrint", 0x546ddc, 0x546e1a),
    ("M_HLP_Edit", 0x5b05ec, 0x5b061c),
    ("M_MixPb", 0x617ac0, 0x617aee),
    ("M_PanoramaPb", 0x66a16c, 0x66a1e8),
    ("M_PbCap", 0x66c09c, 0x66c12c),
    ("M_PbZoom", 0x66d0e4, 0x66d136),
    ("M_Protect", 0x672f40, 0x672f7e),
    ("M_RSS", 0x6af628, 0x6af696),
    ("M_Rotate", 0x6b6098, 0x6b6148),
    ("M_SelectEdit", 0x6c1984, 0x6c19c0),
)
references = {}
for line in Path("docs/libobj-map/tag-xrefs.jsonl").read_text().splitlines():
    row = json.loads(line)
    if row.get("tag") in {tag for tag, _, _ in entries}:
        for add, _, load, _, address, owner, *_ in row["code_refs"]:
            references[row["tag"], int(owner, 16), int(load, 16)] = int(address, 16)

emu = Emu(image)
emu.uc.mem_protect(0, image.mapped()[0], UC_PROT_READ | UC_PROT_EXEC)
pristine = emu.uc.context_save()
model = emu.alloc(1024, "playback model")
descriptor = emu.alloc(32, "media description", 0xa5)
frame = STACK + 0x20000
global_map = image.word(0x389d28)
assert global_map == image.word(0x389d50) == 0x13ee484
media_id = 0x81234567
table = image.word(0x389a18)
assert table == image.word(0x389a44) == 0xf123cc
values = dict((k, (a, b)) for k, a, b in struct.iter_unpack("<III", image.read(table, 240)))
assert set(values) == set(range(20))
assert values[1] == (20, 15) and values[10] == (32, 0) and values[19] == (70, 0)

def full(entry, arg):
    emu.uc.context_restore(pristine)
    stop = emu.call(entry, (arg,))
    return stop

def fragment(start, end, registers):
    emu.uc.context_restore(pristine)
    for reg, value in registers.items():
        emu.uc.reg_write(REGS[reg], value)
    emu.uc.reg_write(UC_ARM_REG_SP, frame - 0x200)
    emu.uc.reg_write(UC_ARM_REG_LR, RET_TRAP | 1)
    emu.stop = None
    emu.writes.clear()
    emu.trace.clear()
    emu.count = 0
    emu.stops[end] = "fixture endpoint"
    try:
        emu.uc.emu_start(start | 1, 0, count=500)
        pc = emu.uc.reg_read(UC_ARM_REG_PC)
        assert pc == end and len(emu.trace) < 500, (hex(start), hex(end), hex(pc), emu.stop)
        return emu._regs()
    finally:
        del emu.stops[end]

def regs_for_frame():
    return {4: model, 5: model, 6: model, 7: frame, 8: model, 9: model, 10: model, 11: model}

for key in (*range(257), 0x10000, 0x7fffffff, 0x80000000, 0xffffffff):
    for entry, result in zip((0x3899f0, 0x389a1c), values.get(key, (0, 0)), strict=True):
        assert full(entry, key) == ("return",) and emu.r0 == result
        assert emu.sp_out == STACK + STACK_SIZE - 0x1000

build_map(emu, global_map, [], "empty media catalog")
empty = full(0x38a410, media_id)
assert empty[:3] == ("plt", 0xffdbc, "memset") and empty[3][1:3] == [0, 24]
node, = build_map(emu, global_map, [(media_id, descriptor)], "synthetic media catalog")
missing = full(0x38a410, media_id + 1)
assert missing[:2] == ("plt", 0x10274c) and missing[3][0] == node
for kind in (*range(20), 0x80000000, 0xffffffff):
    emu.w32(descriptor, kind)
    assert full(0x38a410, media_id) == ("return",) and emu.r0 == kind
    assert emu.sp_out == STACK + STACK_SIZE - 0x1000

for tag, owner, label_load in entries:
    _, end = db.execute("select vaddr,(select min(vaddr) from functions where vaddr>?) "
                        "from functions where vaddr=? and domain='O9R'", (owner, owner)).fetchone()
    instructions = list(image.md.disasm(image.read(owner, end - owner), owner))
    lookup, = [i for i in instructions if i.mnemonic == "bl" and i.op_str == "#0x38a410"]
    pos = instructions.index(lookup)
    load = instructions[pos - 1]
    assert load.mnemonic == "ldr" and load.op_str in ("r0, [r7]", "r0, [r7, #4]", "r0, [r7, #8]")
    offset = 0 if "#" not in load.op_str else int(load.op_str.split("#")[1][:-1])
    branch = next(i for i in instructions[pos+1:pos+6] if i.mnemonic == "cbnz" and i.op_str.startswith("r0, "))
    zero_path = branch.address + branch.size
    active_path = int(branch.op_str.split("#")[1], 16)
    for kind in (0, 1, 10, 19, 0xffffffff):
        emu.w32(frame + offset, media_id)
        emu.w32(descriptor, kind)
        result = fragment(load.address, active_path if kind else zero_path, regs_for_frame())
        assert result[0] == kind and 0x38a42e in emu.trace
        if tag == "M_PbCap":
            assert emu.r32(model + 0x90) == kind
    # Run a matched zero type from the caller load to its diagnostic boundary.
    emu.w32(descriptor, 0)
    logging_boundary = {"M_Divide": 0x3fe2a0, "M_PbZoom": 0x3fe414}.get(tag, 0xfe3c4)
    joined = fragment(load.address, logging_boundary, regs_for_frame())
    if logging_boundary == 0xfe3c4:
        assert label_load in emu.trace
        assert emu.r32(frame - 0x200 + 4) == media_id, (tag, hex(emu.r32(frame - 0x200 + 4)))
    label = references[tag, owner, label_load]
    text = image.cstr(label)
    assert "[" + tag + "]" in text
    debug = fragment(label_load, 0xfe3c4, regs_for_frame())
    assert debug[3] == label
    out = dict(tag=tag, start=hex(owner), end=hex(end), media_load=hex(load.address),
               stack_offset=offset, lookup=hex(lookup.address), zero_branch=hex(branch.address),
               zero_path=hex(zero_path), active_path=hex(active_path), label_load=hex(label_load),
               label_sha256=hashlib.sha256(text.encode("latin1")).hexdigest(),
               debug_call=hex(emu.trace[-2]), zero_first_stop=hex(logging_boundary))
    first = [i for i in instructions if i.mnemonic == "bl" and i.op_str == "#0x389a1c"]
    second = [i for i in instructions if i.mnemonic == "bl" and i.op_str == "#0x3899f0"]
    if tag == "M_PbCap":
        assert not first and not second
    else:
        call_b, = first
        call_a, = second
        saved = instructions[instructions.index(call_a) - 1]
        assert saved.mnemonic == "mov" and saved.op_str.startswith("r0, r")
        kind_register = int(saved.op_str.split(", r")[1])
        capture = instructions[instructions.index(call_b) + 1]
        assert capture.mnemonic == "mov" and capture.op_str.endswith(", r0")
        register_name = capture.op_str.partition(",")[0]
        register_number = {"sb": 9, "sl": 10, "fp": 11}.get(register_name)
        if register_number is None:
            register_number = int(register_name.removeprefix("r"))
        for kind in (1, 2, 9, 18):
            regs = regs_for_frame()
            regs.update({0: kind, kind_register: kind})
            result = fragment(call_b.address, call_a.address + call_a.size, regs)
            assert result[0] == values[kind][0] and result[register_number] == values[kind][1]
            assert 0x389a32 in emu.trace and 0x389a06 in emu.trace
        for kind in (10, 11, 12, 19, 0xffffffff):
            regs = regs_for_frame()
            regs.update({0: kind, kind_register: kind})
            if tag in ("M_3dPb", "M_PanoramaPb"):
                test = instructions[instructions.index(capture) + 1]
                assert test.mnemonic == "cbnz" and test.op_str.startswith("r0, ")
                result = fragment(call_b.address, test.address + test.size, regs)
                assert call_a.address not in emu.trace and result[0] == 0
            else:
                result = fragment(call_b.address, call_a.address + call_a.size, regs)
                assert result[0] == values.get(kind, (0, 0))[0] and result[register_number] == 0
        out.update(column_b_call=hex(call_b.address), column_a_call=hex(call_a.address))
    print(json.dumps(out, separators=(",", ":")))
```

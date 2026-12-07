# E8558 — Collection and playback model initialization

The ten ILCE-6400 v2.00 factories below return the start of their allocation after construction and copy the caller's second argument to byte offset 0x20. This distinguishes their ABI from the nine playback models in E8550 that return an interior base pointer. The common constructor sets two state words to −10 and another to −1 before requesting a clear. Ten O2A exports advance from LOCATED to DECOMPILED. [Earlier playback models](8550-libobj-playback-model-bases.md) · [Per-export receipts](../libobj-map/O2A-collection-models.jsonl)

| Model | Thumb entry | Bytes allocated | Constructor | Word store from incoming r1 |
| --- | --- | ---: | --- | --- |
| Cluster | 0x004f5b08 | 168 | 0x004f5ae0 | 0x004f5b1a |
| ClusterIndex | 0x004f74d8 | 472 | 0x004f74a8 | 0x004f74ec |
| ContentPosition | 0x004fefb4 | 132 | 0x004fef8c | 0x004fefc6 |
| Folder | 0x00555adc | 168 | 0x00555ab4 | 0x00555aee |
| SelectFolder | 0x006c3cb0 | 304 | 0x006c3c88 | 0x006c3cc4 |
| SelectEdit | 0x006c12a8 | 176 | 0x006c1280 | 0x006c12ba |
| DemoPb | 0x0052907c | 172 | 0x00529054 | 0x0052908e |
| MvPb | 0x0063a170 | 144 | 0x0063a148 | 0x0063a182 |
| PanoramaPb | 0x00669dd8 | 260 | 0x00669c44 | 0x00669dec |
| RichSlideShow | 0x006af430 | 940 | 0x006af408 | 0x006af444 |

## Construction and return

The factory replaces incoming r0 with the size in the table, saves r1 in r5, and calls the allocation import. All 30 entry replays stopped there with the expected size and saved argument. After a successful allocation the original instructions move its address into r4 and pass the same address to the class constructor. The normal suffix writes r5 to the allocation at +0x20 and returns the allocation in r0. Three independent suffix fixtures for each model used zero, 0x12345678 and 0xffffffff. Each restored the caller's stack and changed exactly one four-byte word. Allocation failure, exception cleanup and successful end-to-end construction remain open. The receipt gives the delete and unwind call sites for each factory.

All ten class constructors pass an unadjusted object to ModelBase at 0x003fe58c. From each constructor entry, the original code made the following writes before its first external call. The replay initialized the object to 0xa5 and the remaining argument registers to zero. The offsets are relative to the supplied object.

| PC | Offset | Four-byte value or meaning |
| --- | ---: | --- |
| 0x003fdc7e | 0 | Initial FSM address point 0x0133e4b0 |
| 0x003fdc84 | 4 | 0xfffffff6 (−10) |
| 0x003fdc86 | 12 | 0xfffffff6 (−10) |
| 0x003fdc8a | 16 | 0xffffffff (−1) |
| 0x003fdcae | 0 | Model address point 0x0133e478 |
| 0x003cb1ea | 36 | Member address point 0x0133acc0 |

At 0x003cab98 the constructor called memset with r0 equal to the allocation plus 0x2c, r1 equal to zero and r2 equal to 16. The replay stopped at the PLT entry 0x000ffdbc. The 16 fixture bytes still contained 0xa5. The meaning of the signed sentinels in each playback mode remains open.

Static analysis identifies the final primary and secondary address points from the in-image relocations and the class-specific RTTI. Each class installs table+8 at object+0 and table+0x5c at object+0x24 after the base call. ClusterIndex additionally passes object+0x14c to its member constructor at 0x00350d18. The class-specific table stores and that member call lie beyond the memset stop. [Base constructor](8526-libobj-o2a-model-factories.md) · [Static verifier](8549-libobj-photo-model-factories.md)

## Reproduction

2026-12-02. Upstream commit `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, Capstone 5.0.7, pyelftools 0.33, Unicorn 2.1.4 and SQLite 3.54.1. Both input hashes matched. The fresh index reported 1,853 exports and the tracked-map status was empty. The E8549 verifier supplies the per-symbol instruction and relocation checks. Its default run still reproduces all ten earlier receipts byte for byte.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/collection-models.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
for name in Cluster ClusterIndex ContentPosition Folder SelectFolder SelectEdit DemoPb MvPb PanoramaPb RichSlideShow; do
  python -m tools.research.knowledge_map query "Model${name}ToInstance"
done
for id in E8526 E8549 E8550; do python -m tools.research.knowledge_map query "$id"; done
export FACTORY_CHECK="$OUT/photo_factory.py"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8549-libobj-photo-model-factories.md > "$FACTORY_CHECK"
PYTHONPATH=. python "$FACTORY_CHECK" > "$OUT/earlier.jsonl"
cmp "$OUT/earlier.jsonl" docs/libobj-map/O2A-photo-model-factories.jsonl
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8558-libobj-collection-models.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/rows.jsonl"
cmp "$OUT/rows.jsonl" docs/libobj-map/O2A-collection-models.jsonl
```

Ten constructor prefixes stopped on memset. Thirty factory prefixes stopped on operator new and thirty independently initialized factory suffixes returned. The suffix uses the saved stack and r5 from the corresponding prefix plus a constructed allocation in r4. No external call received a return value. The next boundary is the base constructor after the clear and its dependencies.

```python
import json
import os
import runpy
import struct
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, RET_TRAP, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_SP

previous = runpy.run_path(os.environ["FACTORY_CHECK"])
image = previous["image"]
emu = Emu(image)
emu.uc.mem_protect(0, image.mapped()[0], UC_PROT_READ | UC_PROT_EXEC)
emu.max_insns = 300
models = ("Cluster", "ClusterIndex", "ContentPosition", "Folder", "SelectFolder",
          "SelectEdit", "DemoPb", "MvPb", "PanoramaPb", "RichSlideShow")
for model in models:
    row = previous["inspect_model"](model, "E8558")
    n = row["allocation_size"]
    obj = emu.alloc(n, model, fill=0xa5)
    result = emu.call(int(row["ctor"], 16), (obj,))
    assert result[:3] == ("plt", 0x000ffdbc, "memset")
    assert result[3][:3] == [obj + 0x2c, 0, 16] and result[4] == 0x003cab9d
    changes = [(pc, a-obj, w, v) for pc, a, w, v in emu.writes if not STACK <= a < STACK+STACK_SIZE]
    assert changes == [(0x3fdc7e,0,4,0x133e4b0), (0x3fdc84,4,4,0xfffffff6),
                       (0x3fdc86,12,4,0xfffffff6), (0x3fdc8a,16,4,0xffffffff),
                       (0x3fdcae,0,4,0x133e478), (0x3cb1ea,0x24,4,0x133acc0)]
    assert bytes(emu.uc.mem_read(obj + 0x2c, 16)) == b"\xa5" * 16
    row["base_clear_call"] = "0x003cab98"
    row["ctor_stop"] = "memset(obj+0x2c,0,16)"
    store = int(row["argument_store"], 16)
    for word in (0, 0x12345678, 0xffffffff):
        result = emu.call(int(row["entry"], 16), (0xabababab, word))
        assert result[:3] == ("plt", 0x000fd974, "_Znwj") and result[3][0] == n
        assert result[3][5] == word
        original = bytearray(b"\xa5" * n)
        emu.uc.mem_write(obj, bytes(original))
        emu.uc.reg_write(UC_ARM_REG_R4, obj)
        emu.uc.reg_write(UC_ARM_REG_R0, 0xdead0000)
        emu.trace.clear()
        emu.writes.clear()
        emu.stop = None
        emu.uc.emu_start(store | 1, RET_TRAP, count=10)
        assert emu.uc.reg_read(UC_ARM_REG_PC) == RET_TRAP
        assert emu.uc.reg_read(UC_ARM_REG_SP) == STACK + STACK_SIZE - 0x1000
        assert emu.uc.reg_read(UC_ARM_REG_R0) == obj
        assert emu.writes == [(store, obj+0x20, 4, word)]
        struct.pack_into("<I", original, 0x20, word)
        assert bytes(emu.uc.mem_read(obj, n)) == original
    row["factory_suffix_returns"] = 3
    print(json.dumps(row, separators=(",", ":")))
```

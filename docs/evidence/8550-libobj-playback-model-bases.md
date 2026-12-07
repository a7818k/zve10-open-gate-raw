# E8550 — Playback factories return the ModelBase subobject

2026-12-02. Nine stock ILCE-6400 v2.00 playback factories return a ModelBase pointer inside the allocated object. The caller's second argument is stored one word wide at returned pointer+0x20. A caller that assumes the returned pointer always equals the allocation would address the wrong fields for all nine. **Nine O2A exports advance from LOCATED to DECOMPILED.** [Original instruction addresses and measured offsets](../libobj-map/O2A-playback-model-bases.jsonl)

## Factory contract

On entry, r1 is the word to retain. The factory saves r1 in r5, overwrites r0 with the class allocation size and calls operator new(unsigned) at PLT 0x000fd974. It keeps the allocated pointer in r4 and passes it in r0 to the local constructor. After normal construction, the nonzero-pointer path reads the primary vptr from [r4], reads a 32-bit displacement from [vptr-0x10], and adds it to r4. It stores r5 at [r0+0x20] and returns this adjusted r0. The zero-pointer conditional arm also reaches that store. The separate cleanup arm passes the original r4 to operator delete(void*) at PLT 0x000fef74 and calls __cxa_end_cleanup at 0x000fee50. Only successful, nonzero allocation fixtures are used below.

Each constructor passes object+displacement in r0 to the ModelBase constructor 0x003fe58c. Independently, the constructor's PC-relative GOT lookup selects a relocated class vtable. It stores table+0x10 at the beginning of the allocated object as the primary vptr. The word at [vptr-4] leads to the expected type name through relocated RTTI. The word at [vptr-0x10] equals the displacement measured at the ModelBase call. All offsets in the table are relative to the allocation.

| Model | Factory entry | Allocation | ModelBase returned in r0 | Field written from entry r1 |
| --- | --- | ---: | ---: | ---: |
| Calendar | 0x0042fdb8 | 0x138 | 0xb4 | 0xd4 |
| ContShotsPb | 0x004fcecc | 0x8e8 | 0x864 | 0x884 |
| GroupingBrowse | 0x0058d32c | 0x8b8 | 0x834 | 0x854 |
| Highlight | 0x0058f0ac | 0x99c | 0x918 | 0x938 |
| IndexPb | 0x005b86b8 | 0x1c0 | 0x13c | 0x15c |
| MixPb | 0x0061744c | 0x8e0 | 0x85c | 0x87c |
| ScrollSinglePb | 0x006c08a0 | 0x94c | 0x8c8 | 0x8e8 |
| SinglePb | 0x006c7034 | 0x934 | 0x8b0 | 0x8d0 |
| Slideshow | 0x006c7be8 | 0x8cc | 0x848 | 0x868 |

E8526 identified an adjusted base for BrowseLineout. E8549 established ten factories that use the allocation directly. These nine playback factories all have a 48-byte symbol extent and a 16-byte displacement from the primary address point to the offset word. [Base constructor](8526-libobj-o2a-model-factories.md) · [Other photographic factories](8549-libobj-photo-model-factories.md)

## Reproduction and limits

The verified updater SHA-256, ELF SHA-256, clean upstream base, tool versions and fresh SQLite index are the same as E8549. The shared input paths and full hash checks are repeated below. Queries for the nine named factories were run before reading the matching area and prior evidence. Variants outside the listed symbols were excluded.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/playback-models.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
export INDEX="$OUT/index/libobj_map.sqlite"
for m in Calendar ContShotsPb GroupingBrowse Highlight IndexPb MixPb ScrollSinglePb SinglePb Slideshow; do
  python -m tools.research.knowledge_map query "Model${m}ToInstance"
done
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8550-libobj-playback-model-bases.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O2A-playback-model-bases.jsonl
wc -l "$OUT/results.jsonl"
```

All nine constructor prefixes reached their first call, ModelBase construction, within 20 instructions. Each run checked r0 against the displacement taken from the class vtable. In 27 separate runs the factory resumed after its local constructor with an allocated-object fixture, the identified primary vptr, an explicit saved-register frame, and one of three words in r5. The original factory returned the expected interior pointer and changed exactly the four expected bytes of the test object for each input. A complete-page comparison checked the surrounding object state. Each return came from the original function epilogue to a named sentinel. Each of the 18 instructions per factory was decoded to the symbol boundary.

These disjoint fragments do not execute the allocator, the base or derived constructors to completion, or exception unwinding. The first dependency for a whole-factory replay is operator new at the call PC and size in each row. Zero guest services or stubs were used. There were no failed cases in the completed replay. The tables establish object construction ABI only; they make no claim about playback output.

```python
import json
import os
import sqlite3
import struct
from pathlib import Path
from tools.research.libobj_abi_replay import Image
from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_R5,
                               UC_ARM_REG_PC, UC_ARM_REG_SP)

image = Image(Path(os.environ["LIBOBJ"]))
image.md.detail = True
index = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
models = ("Calendar", "ContShotsPb", "GroupingBrowse", "Highlight", "IndexPb",
          "MixPb", "ScrollSinglePb", "SinglePb", "Slideshow")
obj, stack, stop = 0x20000000, 0x20001000, 0x20002000

def hx(n):
    return f"0x{n:08x}"

def literal(i):
    assert i.mnemonic == "ldr" and "[pc, #" in i.op_str
    return image.word(((i.address+4) & ~3) + i.operands[1].mem.disp)

def check(i, op, args):
    assert (i.mnemonic, i.op_str) == (op, args), hx(i.address)

def target(i):
    return i.operands[0].imm

for model in models:
    classname = "Model" + model
    name = classname + "ToInstance"
    tagged, size, kind = image.byname[name]
    pc = tagged & ~1
    assert (tagged & 1, size, kind) == (1, 48, "STT_FUNC")
    assert index.execute("select vaddr,size,domain from exports where symbol=?",
                         (name,)).fetchone() == (pc, size, "O2A")
    body = list(image.md.disasm(image.read(pc,size),pc))
    assert len(body) == 18 and body[-1].address + body[-1].size == pc + size
    check(body[0],"push","{r4, r5, r7, lr}")
    assert body[1].mnemonic in ("movw","mov.w") and body[1].op_str.startswith("r0, #")
    alloc = body[1].operands[1].imm
    check(body[2],"add","r7, sp, #0")
    check(body[3],"mov","r5, r1")
    check(body[5],"mov","r4, r0")
    assert body[6].mnemonic == "bl"
    ctor = target(body[6])
    check(body[7],"cbz",f"r4, #{body[12].address:#x}")
    check(body[8],"ldr","r3, [r4]")
    check(body[9],"ldr","r0, [r3, #-0x10]")
    check(body[10],"adds","r0, r4, r0")
    check(body[11],"b",f"#{body[13].address:#x}")
    check(body[12],"mov","r0, r4")
    check(body[13],"str","r5, [r0, #0x20]")
    check(body[14],"pop","{r4, r5, r7, pc}")
    check(body[15],"mov","r0, r4")
    for pos, symbol in ((4,"_Znwj"),(16,"_ZdlPv"),(17,"__cxa_end_cleanup")):
        assert body[pos].mnemonic == "blx" and image.plt[target(body[pos])]["name"] == symbol
    seq = []
    for i in image.md.disasm(image.read(ctor,pc-ctor),ctor):
        seq.append(i)
        if i.mnemonic.startswith("pop") and "pc}" in i.op_str:
            break
    base = next(i for i in seq if i.mnemonic in ("bl","blx"))
    check(base,"bl","#0x3fe58c")
    got_add, = [i for i in seq if i.mnemonic == "add" and i.op_str.endswith(", pc")]
    reg = got_add.op_str.split(",")[0]
    got_load, = [i for i in seq if i.mnemonic == "ldr" and i.address < got_add.address
                 and i.op_str.startswith(f"{reg}, [pc, #")]
    adjust, = [j for j,i in enumerate(seq) if (i.mnemonic,i.op_str) == ("add.w","r2, r3, #0x10")]
    check(seq[adjust-1],"ldr",f"r3, [{reg}, r3]")
    load = next(i for i in reversed(seq[:adjust]) if i.mnemonic == "ldr" and i.op_str.startswith("r3, [pc, #"))
    save = seq[adjust+1]
    assert save.mnemonic == "str" and save.op_str in ("r2, [r4]", "r2, [r5]")
    obj_reg = save.op_str[5:7]
    assert any(i.mnemonic == "mov" and i.op_str == f"{obj_reg}, r0" for i in seq if i.address < base.address)
    slot = (literal(got_load) + got_add.address + 4 + literal(load)) & 0xffffffff
    table = image.relative[slot]
    primary = table + 16
    typeinfo = image.relative[primary-4]
    assert image.cstr(image.relative[typeinfo+4]) == f"{len(classname)}{classname}"
    delta = image.word(primary-16)
    assert 0 < delta and delta+0x24 <= alloc < 4096

    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    pages = {a & ~4095 for a in range(ctor,pc+size,2)}
    for page in pages:
        uc.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(page, image.read(page,4096))
    page = table & ~4095
    uc.mem_map(page,4096,UC_PROT_READ)
    uc.mem_write(page,image.read(page,4096))
    uc.mem_map(obj,8192,UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(stop,4096,UC_PROT_READ | UC_PROT_EXEC)
    boundary = base.address
    def observe(emu, address, width, _):
        if address == boundary:
            emu.emu_stop()
    uc.hook_add(UC_HOOK_CODE,observe)
    uc.reg_write(UC_ARM_REG_R0,obj)
    uc.reg_write(UC_ARM_REG_SP,stack+0x800)
    uc.emu_start(ctor|1,0,count=20)
    assert uc.reg_read(UC_ARM_REG_PC) == boundary and uc.reg_read(UC_ARM_REG_R0) == obj+delta

    boundary = stop
    for word in (0, 0x12345678, 0xffffffff):
        original = bytearray(b"\xa5" * 4096)
        struct.pack_into("<I",original,0,primary)
        uc.mem_write(obj,bytes(original))
        uc.mem_write(stack, struct.pack("<4I",1,2,3,stop|1))
        uc.reg_write(UC_ARM_REG_SP,stack)
        uc.reg_write(UC_ARM_REG_R0,0xdead0000)
        uc.reg_write(UC_ARM_REG_R4,obj)
        uc.reg_write(UC_ARM_REG_R5,word)
        uc.emu_start(body[7].address|1,0,count=16)
        assert uc.reg_read(UC_ARM_REG_PC) == stop and uc.reg_read(UC_ARM_REG_R0) == obj+delta
        struct.pack_into("<I",original,delta+0x20,word)
        assert bytes(uc.mem_read(obj,4096)) == original
    print(json.dumps(dict(symbol=name, entry=hx(pc), end=hx(pc+size), state="DECOMPILED",
        evidence=["E8550"], allocation_size=alloc, allocation_call=hx(body[4].address),
        ctor=hx(ctor), ctor_call=hx(body[6].address), base_ctor_call=hx(base.address),
        primary_vptr_store=hx(save.address), primary_vptr=hx(primary), got_slot=hx(slot),
        offset_load=hx(body[9].address), base_offset=delta, argument_offset=delta+0x20,
        argument_store=hx(body[13].address), factory_return=hx(body[14].address),
        delete_call=hx(body[16].address), cleanup_call=hx(body[17].address)), separators=(",",":")))
```

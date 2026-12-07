# E8565 — Menu entries, option values and inherited icons

A menu category whose icon is −1 inherits the icon of its selected child. If that child is itself a category with icon −1, the search continues at its own cursor. An explicit icon ends the search. The same selection worked with the caller-supplied state array and the ordered map used by the stock menu data object.

Four O1C exports advance from DECOMPILED to SPEC_READY. They read the child count, child descriptor, option number and option-string pointer. Two text getters and the indexed icon getter retain DECOMPILED. Their built-in resource paths returned through original code, while a client resource provider introduces a callback whose result remains open. Across all seven exports, 1,822 bounded calls returned with their expected values and writes, and nine separate probes stopped before a client callback. [Per-export receipts](../libobj-map/O1C-menu-item-resources.jsonl)

## Child and option lookup

The receiver is in r0. The parent descriptor is in r1. Indexed calls take the child index in r2. A child descriptor occupies 40 bytes. At 0x0040b5d0 the common helper tests the parent pointer and at 0x0040b5d2 it reads the child-array pointer at parent+0. The replay exercised all 255 valid positions of a populated 255-child fixture.

| Export | Outcome for a parent with children | Null parent or absent child array |
| --- | --- | --- |
| getCountAll at 0x0040b902 | Returns the unsigned count byte from parent+4 at 0x40b910. All counts from 0 to 255 returned unchanged. | A null parent returns −1 at 0x40b914. A present parent with a null child array returns zero at 0x40b918. |
| getSubItem at 0x0040b91a | Stores the child descriptor address through r3 at 0x40b934 and returns 1. | Returns 0 and preserves the output word. |
| getOptionNum at 0x0040b6a0 | Returns the word at child+0x20, loaded at 0x40b6b6. | Returns −1 at 0x40b6ba. |
| getOptionString at 0x0040b680 | Loads the pointer at child+0x24 and stores it through r3 at 0x40b69c. A valid child with a null option string still writes zero and returns 1. | Returns 0 and preserves the output word. |

## Text and icons

The concrete CmnViewMenuData vtable invokes its indexed first-line, second-line and icon implementations via 0x40b868, 0x40b80c and 0x40b8f2 respectively. The corresponding slots are +0x38, +0x40 and +0x30. With no client provider the text values come from the words at child+0x0c (0x40b562) and child+0x10 (0x40b51c). The icon word comes from child+0x18 at 0x40ca80. Resource values with the top bit set were returned intact.

When that icon word is −1 and the descriptor has children, 0x40ca92 reads the category cursor and 0x40ca9c calls the indexed icon getter again. The replay resolved its PLT slot to the matching Thumb export in the same ELF. For both cursor-store layouts, nine cursor pairs selected the expected icons across two nested categories. An explicit icon on the intermediate category cut the recursion from two calls to one. An explicit icon on the outer category selected its own icon without recursion. A childless category with icon −1 returned −1.

With a client provider at menu+0x4c, the selected descriptor's ID is resolved by the stock getId export. At the callback boundary r0 is the provider, r1 is the selected item ID and r2 points to the built-in resource value on the stack. A memory-read observer verified a four-byte read from provider vtable slot +8 for the first line, +12 for the second and +20 for the icon. Probes for three different children per method stopped immediately before the indirect call at 0x40b582, 0x40b53c or 0x40caca. The fixture supplied no provider method or return value.

## Reproduction

Measured on 2026-12-02 from upstream commit `2ed054042736695f1dce2ded0bd6491611523475` and the E8554 menu-cursor branch. CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Both input SHA-256 values matched. Indexing the selected ELF into a fresh ignored directory left the tracked map clean. E2748 identified the base vtable and item fields. E8554 established the cursor state at byte 0 of each three-byte item record. [Earlier menu ABI](2748-libobj-defroot-boot-and-menu-data-abi.md) · [Cursor state](8554-libobj-menu-cursor.md)

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/menu-item-resources.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["symbol"] for s in open("docs/libobj-map/O1C-menu-item-resources.jsonl")))' > "$OUT/symbols"
while read -r sym; do python -m tools.research.knowledge_map query "$sym"; done < "$OUT/symbols"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8565-libobj-menu-item-resources.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O1C-menu-item-resources.jsonl
```

All seven rows reproduced. Every normal call restored its stack pointer, made exactly the expected non-stack writes and executed fewer than 1,500 original instructions. The longest return took 657 instructions. Only the two identified, defined libObj.so symbols were bound through PLT entries. Earlier probes had stopped at the getId PLT entry. The current runs reached the next boundary at the client's virtual call. Dynamic resource replacement, menu registration and the client that supplies the resources remain open.

```python
import json
import os
import sqlite3
from collections import Counter
from pathlib import Path

from tools.research.libobj_abi_replay import Emu, Image, STACK, STACK_SIZE, VT_CVMD, build_map
from unicorn import UC_HOOK_MEM_READ, UC_PROT_EXEC, UC_PROT_READ

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
option_string, option_count = 0x40b680, 0x40b6a0
second_line, first_line, icon = 0x40b7ee, 0x40b84a, 0x40b8d0
count, subitem = 0x40b902, 0x40b91a
exports = {
    option_string: ("getOptionString", 32),
    option_count: ("getOptionNum", 32),
    second_line: ("getTextLine2", 40),
    first_line: ("getText", 40),
    icon: ("getIconResID", 50),
    count: ("getCountAll", 24),
    subitem: ("getSubItem", 30),
}
symbols = {}
for entry, (name, expected_size) in exports.items():
    symbol, size, shard = db.execute("select symbol,size,domain from exports where vaddr=?", (entry,)).fetchone()
    assert name in symbol and "CmnViewMenuData" in symbol and shard == "O1C"
    assert size == expected_size and image.byname[symbol][:2] == (entry | 1, size)
    symbols[entry] = symbol

# The recursive icon and getId calls use these two defined methods in the same ELF.
linkage = {}
thunks = set()
for plt, method in ((0x101c70, "getIconResID"), (0x101edc, "getId")):
    slot = image.plt[plt]
    name = slot["name"]
    assert "CmnViewMenuData" in name and method in name
    linkage[slot["got"]] = image.byname[name][0]
    arm = slot.get("arm_stub", plt)
    thunks.update((plt, arm, arm + 4, arm + 8))

class MenuReplay(Emu):
    def _code(self, uc, address, width, context):
        if address in thunks:
            self.trace.append(address)
            self.count += 1
        else:
            super()._code(uc, address, width, context)

emu = MenuReplay(image)
for got, address in linkage.items():
    emu.w32(got, address)
emu.uc.mem_protect(0, image.mapped()[0], UC_PROT_READ | UC_PROT_EXEC)
pristine = emu.uc.context_save()
emu.max_insns = 1500
obj = emu.alloc(0x50, "menu data")
parent = emu.alloc(0x28, "parent")
children = emu.alloc(255 * 0x28, "255 item descriptors")
names = emu.alloc(255 * 8, "fixture option strings")
out = emu.alloc(4, "pointer output")
emu.w32(obj, VT_CVMD)
emu.w32(parent, children)
emu.w8(parent + 4, [255])
returns = Counter()
stops = Counter()
maximum = Counter()
MISSING = 0xffffffff

def call(pc, args, expected, writes=(), via=()):
    emu.uc.context_restore(pristine)
    result = emu.call(pc, args)
    assert result == ("return",) and emu.r0 == expected, (hex(pc), result, hex(emu.r0), hex(expected))
    assert emu.sp_out == STACK + STACK_SIZE - 0x1000 and emu.count < emu.max_insns
    changes = [(addr, width, val) for _, addr, width, val in emu.writes if not STACK <= addr < STACK+STACK_SIZE]
    assert changes == list(writes)
    for addr, width, value in writes:
        assert int.from_bytes(emu.uc.mem_read(addr, width), "little") == value
    assert all(addr in emu.trace for addr in via)
    returns[pc] += 1
    maximum[pc] = max(maximum[pc], emu.count)

for n in range(255):
    child = children + 0x28 * n
    emu.uc.mem_write(names + 8 * n, f"v{n:03d}".encode() + b"\0")
    for offset, value in ((8, n), (12, 0x32100000+n), (16, 0x76500000+n),
                          (24, 0x98700000+n), (32, n*0x01010101),
                          (36, names+8*n if n%2 else 0)):
        emu.w32(child + offset, value)

for n in range(256):
    emu.w8(parent + 4, [n])
    call(count, [obj, parent], n)
emu.w8(parent + 4, [255])
for n in range(255):
    child = children + 0x28 * n
    pointer = names + 8 * n if n % 2 else 0
    emu.w32(out, 0xa5a5a5a5)
    call(option_string, [obj, parent, n, out], 1, [(out, 4, pointer)])
    call(option_count, [obj, parent, n], n * 0x01010101)
    call(subitem, [obj, parent, n, out], 1, [(out, 4, child)])
    call(first_line, [obj, parent, n], 0x32100000+n, via=[0x40b554, 0x40b562])
    call(second_line, [obj, parent, n], 0x76500000+n, via=[0x40b50e, 0x40b51c])
    call(icon, [obj, parent, n], 0x98700000+n, via=[0x40ca72, 0x40ca80])

empty = emu.alloc(0x28, "item with no child array")
for item in (0, empty):
    call(count, [obj, item], MISSING if item == 0 else 0)
    for pc in (option_count, first_line, second_line, icon):
        call(pc, [obj, item, 0], MISSING)
    for pc in (option_string, subitem):
        emu.w32(out, 0x55667788)
        call(pc, [obj, item, 0, out], 0)
        assert emu.r32(out) == 0x55667788

# A category with the default icon inherits the icon of the selected descendant.
# Use original menu data and both registered cursor-store layouts from E8554.
group = children
subgroup = emu.alloc(3 * 0x28, "subgroups")
leaves = emu.alloc(3 * 0x28, "leaf entries")
emu.w32(group, subgroup)
emu.w8(group+4, [3])
emu.w32(group+8, 1)
emu.w32(group+24, MISSING)
for n in range(3):
    sg = subgroup + 0x28*n
    emu.w32(sg, leaves)
    emu.w8(sg+4, [3])
    emu.w32(sg+8, 2+n)
    emu.w32(sg+24, MISSING if n==1 else 0x50000000+n)
    emu.w32(leaves+0x28*n+24, 0x60000000+n)
state = emu.alloc(5 * 3, "menu cursor array")
for backing in ("array", "map"):
    if backing == "array":
        emu.w32(obj+12, state)
    else:
        emu.w32(obj+12, 0)
        build_map(emu, obj+0x14, [(1, state+3), (3, state+9)], "registered categories")
    for first in range(3):
        for second in range(3):
            emu.w8(state+3, [first, 2, 1])
            emu.w8(state+9, [second, 2, 1])
            expect = 0x60000000 + second if first == 1 else 0x50000000 + first
            call(icon, [obj, parent, 0], expect, via=[0x40ca92, 0x101c70])
            assert emu.trace.count(0x40ca9c) == (2 if first == 1 else 1)
    emu.w32(subgroup+0x28+24, 0x12345678)
    emu.w8(state+3, [1, 2, 1])
    call(icon, [obj, parent, 0], 0x12345678)
    assert emu.trace.count(0x40ca9c) == 1
    emu.w32(subgroup+0x28+24, MISSING)
emu.w32(group+24, 0x76543210)
call(icon, [obj, parent, 0], 0x76543210)
assert 0x40ca9c not in emu.trace
emu.w32(group, 0)
emu.w32(group+24, MISSING)
call(icon, [obj, parent, 0], MISSING)
assert 0x40ca9c not in emu.trace

# Stop before a client-supplied callback executes. No callback result is synthesized.
provider = emu.alloc(4, "client data provider")
vtable = emu.alloc(0x20, "provider slot fixture")
emu.w32(provider, vtable)
emu.w32(obj+0x4c, provider)
slot_reads = []
def observe_slot(uc, access, addr, width, value, context):
    slot_reads.append((addr - vtable, width))
emu.uc.hook_add(UC_HOOK_MEM_READ, observe_slot, begin=vtable, end=vtable+0x1f)
for pc, site, slot, offset in ((first_line, 0x40b582, 8, 12), (second_line, 0x40b53c, 12, 16),
                               (icon, 0x40caca, 20, 24)):
    emu.stops[site] = "resource override boundary"
    for ix in (1, 2, 254):
        child = children + ix*0x28
        emu.uc.context_restore(pristine)
        slot_reads.clear()
        result = emu.call(pc, [obj, parent, ix])
        assert result[:2] == ("logger", site) and result[3][:2] == [provider, ix]
        output = result[3][2]
        assert STACK <= output < STACK + STACK_SIZE and emu.r32(output) == emu.r32(child+offset)
        assert 0x101edc in emu.trace and slot_reads == [(slot, 4)]
        stops[pc] += 1
    del emu.stops[site]

for pc, (_, size) in exports.items():
    grade = "DECOMPILED" if stops[pc] else "SPEC_READY"
    print(json.dumps(dict(symbol=symbols[pc], entry=hex(pc), size=size, state=grade,
                          evidence=["E8565"], returns=returns[pc], provider_stops=stops[pc],
                          max_return_instructions=maximum[pc], stubbed_calls=0), separators=(",", ":")))
```

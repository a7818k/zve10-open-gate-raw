# E8559 — Clock event fields and typed parameter lookup

Two stock ILCE-6400 v2.00 clock routines read the year as a halfword and month, day, hour, minute and second as bytes. Both consume a four-byte value from the matched event parameter and retain only the low bits that fit. They accept 2024-02-29 23:59:58 as supplied. Neither routine range-checks the individual fields in the measured interval. One routine also accepts the area-time offset in minutes. This evidence covers event decoding through the prepared fields. The clock setting, persistent storage and calendar date-provider behavior remain open.

Seven O9R tags and the O9R export `ParamList::get(unsigned long, unsigned long) const` advance from LOCATED to DECOMPILED. E2742 located the diagnostic references. E2749's generic lookup fixtures had no clean returns. The new fixtures use the stock event, list and parameter representations. [Tag cross-references](2742-libmpr-libobj-tag-string-xrefs.md) · [Earlier linked runs](2749-libmpr-libobj-linked-export-replay.md) · [Per-item receipts](../libobj-map/O9R-clock-event-fields.jsonl)

## Reading the clock parameters

The first clock routine occupies the indexed interval [0x004f2b84, 0x004f2eac). The second occupies [0x004f2fc0, 0x004f3230). Both execute Thumb code at load base zero. The lookup helper at 0x003fe07a reads the event pointer from model+0x14, then the original Event::getParamList reads the list from event+0xc at 0x0035dbb8. The caller supplies the field ID in r1. The wrapper at 0x003490f0 selects type 1 in r2. For a match, 0x003490ea loads a 32-bit word from parameter+0x10. The clock routines store the low byte or halfword into their frames as follows.

| Field | Key | Offset from frame register r7 | Width | Store in first routine | Store in second routine |
| --- | --- | ---: | ---: | --- | --- |
| PARAMID_YEAR | 0x101 | 4 | 2 | 0x4f2bc0 | 0x4f2ff6 |
| PARAMID_MONTH | 0x102 | 6 | 1 | 0x4f2bfc | 0x4f3032 |
| PARAMID_DATE | 0x103 | 7 | 1 | 0x4f2c38 | 0x4f306e |
| PARAMID_HOUR | 0x104 | 8 | 1 | 0x4f2c74 | 0x4f30aa |
| PARAMID_MINUTE | 0x105 | 9 | 1 | 0x4f2cb0 | 0x4f30e6 |
| PARAMID_SECOND | 0x106 | 10 | 1 | 0x4f2cec | 0x4f313a |
| PARAMID_AREA_TIME_MINUTE | 0x108 | 16 | 2 | 0x4f2d28 | Separate first-routine field |

The ordinary date fields start at r7+4. The area offset occupies a separate halfword at r7+0x10. The first routine uses a signed halfword load at 0x004f2daa. An input of 0xffffffc4 retained 0xffc4 (−60). The first routine next looks up key 0x109 with type 5 and reads its byte at +0x10. Fixtures supplied zero there. A nonzero value reaches the separate clock lookup at 0x004f2d68, outside this replay.

Six complete field decodes ran with ordinary values, overflowing words, and duplicate IDs, three for each consumer. Another 26 runs either removed one required field or supplied it with type 5. All 26 stopped at the original call boundary 0x000fe3c4 with r0=1, r1=2, r2=0 and r3 pointing to the matching diagnostic. The caller did not write the missing field. The first successful fixture stopped before the log call at 0x004f2d8c and the second before the log call at 0x004f313e. Start PCs are after the entry logger and the 12-byte clear. The fixture supplies the zeroed frame and original register layout at that point.

## Why duplicate IDs matter

The exported getter at 0x00841ea4 takes the list in r0, the 32-bit ID in r1 and the 32-bit type in r2. It returns a pointer to a matching parameter or zero. The list stores a vector pointer at +0, a pointer to the sorted flag at +8 and a pointer to the mode flag at +0x10. Parameter+4 is its type and +8 its ID.

| List condition | Observed selection |
| --- | --- |
| Mode byte zero | Scans the vector from the last pointer backward at 0x00841f62. The checks at 0x00841f82 and 0x00841f8c require both ID and type. For two matching entries the later one wins. |
| Mode byte nonzero, sorted byte nonzero | Uses lower bound at 0x00841f02, then confirms ID and type at 0x00841f2e and 0x00841f38. The comparator at 0x008411fa orders by unsigned type and then unsigned ID. The first equal entry wins. |
| Mode byte nonzero, sorted byte zero | Calls the sort helper at 0x00841f50, sets the sorted flag at 0x00841e84 after sorting, then re-enters the original getter. Already ordered, empty and single-entry fixtures completed. The out-of-order fixture stopped at the memmove call at 0x00841732 with destination vector-data+4, source vector-data and size 4. Its sorted flag remained zero. |

The direct getter ran to its original return 72 times with zero stubbed calls, including misses, duplicates, empty vectors and unsigned boundary keys. The unresolved move prevents a general claim for arbitrary unsorted lists. No external provider supplied a return value. Function aggregate counts and denominators retain their upstream values.

## Reproduction

2026-12-02. Upstream commit `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Both input hashes matched. The fresh index reported 1,853 exports, 1,548 tags and 60,213 functions. The tracked-map status was empty.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/clock-event-fields.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
for name in YEAR MONTH DATE HOUR MINUTE SECOND AREA_TIME_MINUTE; do
  python -m tools.research.knowledge_map query "PARAMID_$name"
done
for k in _ZNK9ParamList3getEmm 0x004f2b84 0x004f2fc0 E2742 E2749; do python -m tools.research.knowledge_map query "$k"; done
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8559-libobj-clock-event-fields.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/rows.jsonl"
cmp "$OUT/rows.jsonl" docs/libobj-map/O9R-clock-event-fields.jsonl
```

The verifier binds three jump slots to definitions in the selected ELF. It runs the original instructions for the event getter, list getter and parameter base constructor. All other PLT entries stop execution. The measured clock fragments allow writes only to the fixture stack. The direct getter additionally permits its pending sort to write the pointer array and its one-byte sorted flag. The limit is 6,000 instructions per run.

```python
import json
import os
import sqlite3
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, REGS, STACK, STACK_SIZE
from unicorn import UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
refs = {r["tag"]: r.get("code_refs", []) for line in Path("docs/libobj-map/tag-xrefs.jsonl").read_text().splitlines()
        if (r := json.loads(line)).get("record") == "tag"}
fields = ("YEAR", "MONTH", "DATE", "HOUR", "MINUTE", "SECOND", "AREA_TIME_MINUTE")
ids = (0x101, 0x102, 0x103, 0x104, 0x105, 0x106, 0x108)
offsets = (4, 6, 7, 8, 9, 10, 16)
widths = (2, 1, 1, 1, 1, 1, 2)
owners = ((0x4f2b84, 0x4f2ba4, 0x4f2d8c, 7), (0x4f2fc0, 0x4f2fe0, 0x4f313e, 6))
rows = {k: dict(tag="PARAMID_" + fields[i], id=hex(k), type=1, payload_offset=16,
                frame_offset=offsets[i], width=widths[i], state="DECOMPILED",
                evidence=["E8559"], consumers=[]) for i, k in enumerate(ids)}
bound = {0x10460c: 0x841ea4, 0xfd554: 0x35dbb4, 0x102e3c: 0x3455f0}
allowed = set()
for veneer, target in bound.items():
    reloc = image.plt[veneer]
    assert image.byname[reloc["name"]][0] == target | 1
    arm = reloc.get("arm_stub", veneer)
    allowed.update((veneer, arm, arm + 4, arm + 8))

class ClockReplay(Emu):
    def _code(self, uc, pc, size, context):
        if pc in allowed and self.count < self.max_insns:
            self.trace.append(pc)
            self.count += 1
        else:
            super()._code(uc, pc, size, context)

emu = ClockReplay(image)
emu.max_insns = 6000
for veneer, target in bound.items():
    emu.w32(image.plt[veneer]["got"], target | 1)
emu.uc.mem_protect(0, image.mapped()[0], UC_PROT_READ | UC_PROT_EXEC)
model = emu.alloc(0x24, "clock model")
event = emu.alloc(0x14, "event")
params = emu.alloc(0x14, "parameter list")
flag = emu.alloc(4, "reverse linear search")
vector = emu.alloc(12, "vector")
items = emu.alloc(16 * 4, "pointers")
slots = [emu.alloc(20, "parameter") for _ in range(16)]
for address, value in ((model+0x14, event), (event+0xc, params), (params, vector),
                       (params+0x10, flag), (vector, items)):
    emu.w32(address, value)
frame = STACK + STACK_SIZE - 0x1000

def load_entries(entries):
    for i, (key, kind, value) in enumerate(entries):
        emu.w32(items + 4*i, slots[i])
        emu.w32(slots[i]+4, kind)
        emu.w32(slots[i]+8, key)
        emu.w32(slots[i]+16, value)
    emu.w32(vector + 4, items + 4*len(entries))

def run(start, until, entries):
    load_entries(entries)
    for reg in REGS:
        emu.uc.reg_write(reg, 0)
    emu.uc.reg_write(REGS[4], model)
    emu.uc.reg_write(REGS[7], frame)
    emu.uc.reg_write(UC_ARM_REG_SP, frame - 16)
    emu.uc.mem_write(frame, bytes(32))
    emu.count = 0
    emu.stop = None
    emu.trace.clear()
    emu.writes.clear()
    emu.uc.emu_start(start | 1, until, count=emu.max_insns+1)
    pc = emu.uc.reg_read(UC_ARM_REG_PC)
    assert pc == until and all(STACK <= a and a+n <= STACK+STACK_SIZE for _,a,n,_ in emu.writes), (hex(pc),emu.stop)
    return bytes(emu.uc.mem_read(frame, 32))

for owner, start, done, count in owners:
    owner_end = db.execute("select vaddr from functions where vaddr>? order by vaddr limit 1", (owner,)).fetchone()[0]
    assert db.execute("select domain from functions where vaddr=?", (owner,)).fetchone() == ("O9R",)
    assert owner < start < done < owner_end
    selected = ids[:count]
    diagnostics = {}
    for key in selected:
        ref, = (r for r in refs[rows[key]["tag"]] if int(r[5],16)==owner)
        site, text = int(ref[0],16), int(ref[4],16)
        assert f'[{rows[key]["tag"]}]' in image.cstr(text)
        diagnostics[key] = (site, text)
    valid = [(key, 1, v) for key,v in zip(selected,(2024,2,29,23,59,58,0xffffffc4))]
    extra = [(0x109, 5, 0)] if count == 7 else []
    for case in range(3):
        data = (valid if case == 0 else
                [(key,1,(0xabcd0000 | (0x180+i))) for i,key in enumerate(selected)])
        entries = data + extra
        if case == 2:
            entries = valid + list(reversed(entries)) + [(selected[0],5,0)]
        result = run(start, done, entries)
        for i,(key,_,value) in enumerate(data):
            w, off = widths[i], offsets[i]
            target = value & ((1 << (8*w))-1)
            assert result[off:off+w] == target.to_bytes(w,"little")
            hits = [(pc,n) for pc,a,n,v in emu.writes if a == frame+off and n == w and v == target]
            assert len(hits)==1
            if case == 0:
                rows[key]["consumers"].append(dict(entry=hex(owner),end=hex(owner_end),start=hex(start),
                    store=hex(hits[0][0]),ready=hex(done),label_add=hex(diagnostics[key][0]),
                    label_va=hex(diagnostics[key][1]),valid_cases=3,missing_or_wrong_type=2))
    for i,key in enumerate(selected):
        for replacement in ([],[(key,5,0xffffffff)]):
            entries = [v for v in valid if v[0] != key] + replacement + extra
            run(start,0x0fe3c4,entries)
            assert emu.uc.reg_read(REGS[3]) == diagnostics[key][1]
            assert diagnostics[key][0] in emu.trace and emu._regs()[:3] == [1,2,0]
            store = int(rows[key]["consumers"][-1]["store"],16)
            assert store not in emu.trace
for row in rows.values():
    print(json.dumps(row,separators=(",",":")))

# Compare the two lookup representations using the same entries and query keys.
lookup = 0x841ea4
symbol = "_ZNK9ParamList3getEmm"
assert image.byname[symbol] == (lookup | 1, 284, "STT_FUNC")
assert db.execute("select vaddr,size,domain from exports where symbol=?", (symbol,)).fetchone() == (lookup,284,"O9R")
ready = emu.alloc(4, "sorted flag")
emu.w32(params+8, ready)
pool = [(8,1,1),(3,1,2),(3,5,3),(3,1,4),(0xffffffff,1,5),(0,0xffffffff,6)]
queries = ((8,1),(3,1),(3,5),(0xffffffff,1),(0,0xffffffff),(2,1),(3,2),(0x7fffffff,0xffffffff))
calls = [0,0,0]
for mode in range(3):
    for entries in ([],pool[:1],pool):
        if mode:
            entries = sorted(entries, key=lambda x: (x[1],x[0]))
        for key, kind in queries:
            load_entries(entries)
            emu.w32(flag,int(mode>0))
            emu.w32(ready,int(mode==1))
            answer = emu.call(lookup,(params,key,kind))
            assert answer == ("return",) and emu.sp_out == frame
            matches = [slots[i] for i,(k,t,v) in enumerate(entries) if k == key and t == kind]
            assert emu.r0 == (matches[0 if mode else -1] if matches else 0)
            assert emu.r32(ready) == int(mode>0)
            assert all(emu.r32(items+4*i) == slots[i] for i in range(len(entries)))
            for _,a,n,_ in emu.writes:
                assert (STACK <= a and a+n <= STACK+STACK_SIZE) or (mode==2 and
                       ((a,n)==(ready,1) or (items <= a and a+n <= items+4*len(entries))))
            calls[mode] += 1
load_entries([(7,1,1),(3,1,2),(11,5,3)])
emu.w32(flag,1)
emu.w32(ready,0)
answer=emu.call(lookup,(params,3,1))
assert answer[:3] == ("plt",0xfe654,"memmove")
assert answer[3][:3] == [items+4,items,4] and emu.r32(ready)==0
print(json.dumps(dict(symbol=symbol,entry=hex(lookup),end=hex(lookup+284),state="DECOMPILED",
    evidence=["E8559"],reverse_linear_returns=calls[0],sorted_returns=calls[1],
    already_ordered_initial_sort_returns=calls[2],unsorted_stop="memmove",
    unsorted_call=hex(emu.trace[-2])),separators=(",",":")))
```

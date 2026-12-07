# E8547 — Still-capture metadata selectors in the recorder and ImageMgr

2026-12-02. Two copies of the stock ILCE-6400 v2.00 diagnostic formatter translate the same metadata words into the same JPEG, aspect, color-space, recording-mode and GPS labels. **66 tags advance from LOCATED to DECOMPILED** (58 O9R and eight O2C). Of these, 41 appear in both message paths. Another 25 have a single consumer in the recorder object dump. Each has one indexed string occurrence and no data reference in the E2742 ledger. The grade covers these consumers and their input fields. Producer behavior, valid camera settings and output delivery remain open.

## Inputs and boundaries

The clean upstream base was `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2 on macOS, Capstone 5.0.7, pyelftools 0.33, Unicorn 2.1.4 and Python SQLite 3.54.1. The input paths and SHA-256 checks are in the reproduction commands. Addresses are ELF VAs at load base zero. SQLite identifies all five consumers as unnamed function rows. The recorder object dump occupies the row 0x0098c3c0–0x0098cfe4. The other four bounds are 0x0099ccac–0x0099d280 and 0x00df0054–0x00df0614 for the GPS helpers, and 0x0099d280–0x0099d824 and 0x00df0614–0x00df0b90 for the message handlers.

E8508 decoded both parent handlers, their message ID 0x1000 filter, the optional parameter copies, and the five camera-mode tags. It left the other tags open. Here the fixtures begin at the original 32-bit field load after the copy, or at the preceding presence-byte or mode test. The final instruction boundary for each label is the call to `MonCtrl::ConPrintfMessage(char const*, ...) const`, PLT 0x001036dc. There r0 is the monitor receiver and r1 is the exact stock format pointer. For the paired selectors one copy loads the receiver through [r4] and the other uses r4 directly. The recorder object dump reads its receiver from [r4+0xd8]. The runner stops before the call and supplies no callee result. These are bounded fragments. Neither a full handler return nor emitted output is claimed. [E8508 parent handlers](8508-libobj-o2a-camera-mode-tags.md) · [E2742 reference method](2742-libmpr-libobj-tag-string-xrefs.md)

## Field contracts

Every offset in the tables is relative to the start of the named parameter's value. The eight selectors in the parent handlers operate on local copies. Parameter 0x1005 is 32 bytes, starting at r7+0x264. Parameter 0x100e is eight bytes, starting at r7+0x290. The presence and receiver setup preceding the selectors are documented in E8508.

| Param | Offset | Field | Unsigned word to selected label |
| --- | ---: | --- | --- |
| 0x1005 | +0x04 | JPEG quality | 0 standard, 1 fine, 2 extra fine, otherwise a separate fallback |
| 0x1005 | +0x0c | File format | 0 JPG, 1 JPG+RAW, 2 RAW, 3 S3, 4 S3_SMV, otherwise fallback |
| 0x1005 | +0x18 | Still size, mode 0 | 0 L, 1 M, 2 S, 3 VGA, otherwise fallback |
| 0x1005 | +0x1c | Still aspect, mode 0 | 0 3:2, 1 4:3, 2 16:9, otherwise fallback |
| 0x1005 | +0x1c | Panorama size, mode 1 | 0 wide, 1 standard, 2 16:9, otherwise fallback |
| 0x1005 | +0x1c | Movie aspect, mode 3 | 0 4:3, 1 16:9, otherwise fallback |
| 0x100e | +0x00 | Color space | 0 sRGB, every other word Adobe RGB |
| 0x100e | +0x04 | Recording mode | 0 JPG only, 1 RAW only, 2 JPG+RAW, every other word JPG_MPOBV |

The 0x1005 mode word is at +0. The mode gate at 0x0099d4e8 or 0x00df085a chooses which meaning +0x18/+0x1c has. Inputs 2, 4, 0x80000000 and 0xffffffff skipped these blocks. The selected labels describe the diagnostic representation. For example, an out-of-range color-space value prints the same label as 1.

Parameter 0x1007 supplies 0x90 bytes of GPS metadata. Both GPS helpers keep its base in r5. Each tested group first reads a separate presence **byte**. A zero byte branches over that group's output. Values 1 and 255 both reached the group's **word** load. No coordinates or personal metadata are needed.

| Flag byte | Word | Field | Unsigned word to selected label |
| ---: | ---: | --- | --- |
| +0x05 | +0x08 | Latitude reference | 0 N, otherwise S |
| +0x18 | +0x1c | Longitude reference | 0 E, otherwise W |
| +0x4c | +0x50 | GPS status | 0 A, otherwise V |
| +0x54 | +0x58 | Measurement mode | 0 mode 2, otherwise mode 3 |
| +0x62 | +0x64 | Speed reference | 0 K, 1 M, otherwise N |
| +0x6c | +0x70 | Track reference | 0 T, otherwise M |
| +0x78 | +0x7c | Image direction reference | 0 T, otherwise M |

## Recorder object fields

An independent diagnostic at 0x0098c3c0 takes the recorder object in r0 and saves it in r4 at 0x0098c3c4. Its input layout differs from the message structures above. All 25 credited tags in this group have exactly one code reference in the E2742 ledger. The comparisons use unsigned words. The labels in the table are in ascending selector order starting at zero.

| Object offset | Labels and fallback |
| ---: | --- |
| +0x120 | Still capture at zero, record image otherwise |
| +0x128 | Continuation, bracket, then unknown for every other word |
| +0x138 | Playback capture, trim, red-eye, focus revision, then paint for every other word |
| +0x13c | L, M, S, VGA, then auto for every other word |
| +0x140 | Standard, fine, then extra fine for every other word |
| +0x108 | None, APS-C, then a separate fallback |
| +0x110 when [+0xf8] is 1 | Vertical, horizontal, then a separate fallback |
| +0x110 when [+0xf8] is 5 | 1920×1080, 640×360, 640×480, then a separate fallback |

The recorder's gate at 0x0098cb7a reads the context word at +0xf8. Values 0 and 3 select other blocks at 0x0098cb82 and 0x0098ccac. The tested values 2, 4, 6, 0x80000000 and 0xffffffff skip the size/aspect blocks at 0x0098cd80. The context word and offsets apply to this diagnostic object only.

The receipt gives the source (message parameter or recorder object), field offset and unsigned predicate for each item. Its selector arrays are in recorder/ImageMgr order for the paired paths. Within each array the four VAs are the word load, the executed PIC string-reference instruction, the logger call boundary and the selected format pointer. Raw strings and instruction listings stay in the local ELF. [66 tag receipts](../libobj-map/still-metadata-selectors.jsonl)

## Reproduction and observations

Run from the root with a fresh ignored output directory. Both hashes matched. The fresh index returned 10 ABI items, 1,853 exports, 1,548 tags, 60,213 function rows and 1,919 imports. Indexing produced no tracked map changes.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=artifacts/analysis/libobj-still-metadata
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
awk '/^```python$/{emit=1; next} /^```$/{emit=0} emit' docs/evidence/8547-libobj-still-metadata-selectors.md > "$OUT/replay.py"
PYTHONPATH=. python "$OUT/replay.py" > "$OUT/reproduced.jsonl"
cmp "$OUT/reproduced.jsonl" docs/libobj-map/still-metadata-selectors.jsonl
```

All **9,804** word selections (15 paired and eight single-consumer groups × 258 inputs per consumer), **42** GPS presence tests and **23** mode tests reached the expected boundary. The word cases include all values 0–255 and the high-bit values 0x80000000 and 0xffffffff. Inspection of the executed instructions confirms that the comparisons use only zero and the enumerated equality values. For each paired selector with an unlisted fallback, both copies selected the same format pointer. The four guest code pages are read/execute only, and the constructed data page is read-only during execution. The initial prototype stopped before replay because it expected a non-const monitor symbol. Reading the PLT relocation established the const qualifier, and subsequent reruns then produced identical receipts. One recorder mode test observed Unicorn 2.1.4 pass the requested end PC at 0x0098cc1e and stop at an unmapped logger fetch. The final runner also stops in the instruction hook on the declared boundary and verifies the actual PC for every case. Construction of the records, monitor output, later consumers and storage remain outside this evidence.

```python
import json
import os
import sqlite3
from collections import defaultdict
from pathlib import Path
from tools.research.libobj_abi_replay import Image
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R7, UC_ARM_REG_PC

image = Image(Path(os.environ["LIBOBJ"]))
ledger = Path("docs/libobj-map/tag-xrefs.jsonl")
refs = {row["tag"]: row for line in ledger.read_text().splitlines()
        if (row := json.loads(line)).get("record") == "tag"}
index = sqlite3.connect("file:artifacts/analysis/libobj-still-metadata/index/libobj_map.sqlite?mode=ro", uri=True)
# Start and stop at the word load and logger call site in the recorder copy.
# Both copies use the same r7-relative frame layout and selection order.
groups = (
    (0x99d470,0x99d49c,0x268,"JPG_QUALITY_STD JPG_QUALITY_FINE JPG_QUALITY_EXFINE",False),
    (0x99d4a0,0x99d4e4,0x270,"FILE_FORMAT_JPG FILE_FORMAT_JPG_RAW FILE_FORMAT_RAW FILE_FORMAT_S3 FILE_FORMAT_S3_SMV",False),
    (0x99d4fa,0x99d532,0x27c,"STILL_SIZE_L STILL_SIZE_M STILL_SIZE_S STILL_SIZE_VGA",False),
    (0x99d536,0x99d5f2,0x280,"STILL_ASPECT_3_2 STILL_ASPECT_4_3 STILL_ASPECT_16_9",False),
    (0x99d596,0x99d5f2,0x280,"PANORAMA_SIZE_WIDE PANORAMA_SIZE_STD PANORAMA_SIZE_16_9",False),
    (0x99d5d2,0x99d5f2,0x280,"MOVIE_ASPECT_4_3 MOVIE_ASPECT_16_9",False),
    (0x99d620,0x99d634,0x290,"SCS_S_RGB SCS_ADOBE_RGB",True),
    (0x99d638,0x99d664,0x294,"SRM_ONLY_JPG SRM_ONLY_RAW SRM_JPG_RAW SRM_JPG_MPOBV",True),
)
gps_groups = (
    (0x99cd1a,0x99cd30,0x08,"LATITUDE_REF_N LATITUDE_REF_S",True),
    (0x99cdc0,0x99cdd2,0x1c,"LONGITUDE_REF_E LONGITUDE_REF_W",True),
    (0x99cf82,0x99cf94,0x50,"GPS_STATUS_A GPS_STATUS_V",True),
    (0x99cfac,0x99cfbe,0x58,"GPS_MEASURE_MODE_2 GPS_MEASURE_MODE_3",True),
    (0x99d010,0x99d02e,0x64,"SPEED_REF_K SPEED_REF_M SPEED_REF_N",True),
    (0x99d06c,0x99d07e,0x70,"TRACK_REF_T TRACK_REF_M",True),
    (0x99d0bc,0x99d0ce,0x7c,"IMG_DIRECTION_REF_T IMG_DIRECTION_REF_M",True),
)
recorder_groups = (
    (0x98c752,0x98c76e,0x120,"RECMODE_STILL_CAPTURE RECMODE_RECORD_IMAGE",True),
    (0x98c850,0x98c87c,0x128,"CONTINUATION BRACKET Unknown",True),
    (0x98c8e4,0x98c930,0x138,"RIM_PB_CAP RIM_TRIM RIM_REDEYE RIM_FOCUS_REVISION RIM_PAINT",True),
    (0x98c934,0x98c980,0x13c,"IMAGE_SIZE_L IMAGE_SIZE_M IMAGE_SIZE_S IMAGE_SIZE_VGA IMAGE_SIZE_AUTO",True),
    (0x98c984,0x98c9b0,0x140,"IMAGE_QUALITY_STD IMAGE_QUALITY_FINE IMAGE_QUALITY_EXFINE",True),
    (0x98cb50,0x98cb76,0x108,"NONE APSC",False),
    (0x98cc1e,0x98cc44,0x110,"VERTICAL HORIZONTAL",False),
    (0x98cd48,0x98cd7c,0x110,"1920x1080 640x360 640x480",False),
)
# Per-group presence byte and branch target when the byte is zero.
gps_guards = {
    0x08:(5,0x99cdae), 0x1c:(0x18,0x99ce48), 0x50:(0x4c,0x99cf98),
    0x58:(0x54,0x99cfc2), 0x64:(0x62,0x99d058), 0x70:(0x6c,0x99d0a8),
    0x7c:(0x78,0x99d0f8),
}
uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
for page in (0x98c000,0x99c000,0x99d000,0xdf0000):
    uc.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
    uc.mem_write(page, image.read(page, 4096))
frame = 0x20000000
owner = frame + 0x400
monitor = frame + 0x800
uc.mem_map(frame,4096,UC_PROT_READ)
uc.mem_write(owner, monitor.to_bytes(4,"little"))
uc.mem_write(frame+0xd8, monitor.to_bytes(4,"little"))
trace = []
boundary_pc = None
def observe(uc, pc, width, _):
    if pc == boundary_pc:
        uc.emu_stop()
    else:
        trace.append(pc)
uc.hook_add(UC_HOOK_CODE, observe)

def run_until(entry, stop, count):
    global boundary_pc
    boundary_pc = stop
    uc.emu_start(entry, stop, count=count)

def insn(pc):
    return next(image.md.disasm(image.read(pc,4),pc,count=1))

def hexa(n):
    return f"0x{n:08x}"

receipts = defaultdict(list)
fallbacks = {}
cases = 0
metadata = {}
guard_runs = 0
families = (
    ("message", groups, (0x99d280,0xdf0614), (0,0xdf07e2-0x99d470), "r7"),
    ("gps", gps_groups, (0x99ccac,0xdf0054), (0,0xdf00b6-0x99cd1a), "r5"),
    ("recorder", recorder_groups, (0x98c3c0,), (0,), "r4"),
)
for family, selectors, handlers, deltas, base_reg in families:
    for start, stop, offset, labels, catch_all in selectors:
        if family == "message":
            param = 0x1005 if offset < 0x290 else 0x100e
            field = offset - (0x264 if param == 0x1005 else 0x290)
        else:
            param = 0x1007 if family == "gps" else None
            field = offset
        tags = labels.split()
        for handler, delta in zip(handlers,deltas):
            begin, end = start+delta, stop+delta
            first, call = insn(begin), insn(end)
            assert first.mnemonic in ("ldr","ldr.w")
            assert first.op_str in (f"r3, [{base_reg}, #{offset}]",f"r3, [{base_reg}, #{offset:#x}]")
            if family == "gps":
                flag, skip = gps_guards[offset]
                uc.reg_write(UC_ARM_REG_R5, frame)
                for present in (0,1,255):
                    uc.mem_write(frame+flag,bytes([present]))
                    trace.clear()
                    boundary = begin if present else skip+delta
                    run_until((begin-6)|1,boundary,count=4)
                    assert uc.reg_read(UC_ARM_REG_PC)==boundary and len(trace) in (2,3)
                    guard_runs += 1
            assert call.mnemonic == "blx" and call.op_str == "#0x1036dc"
            assert image.plt[0x1036dc]["name"] == "_ZNK7MonCtrl16ConPrintfMessageEPKcz"
            receiver = frame if family == "recorder" else (owner if delta==0 else monitor)
            seen = set()
            for word in (*range(256),0x80000000,0xffffffff):
                tag = tags[word] if word < len(tags) else tags[-1] if catch_all else None
                uc.mem_write(frame+offset,word.to_bytes(4,"little"))
                for reg,val in ((UC_ARM_REG_R0,0),(UC_ARM_REG_R1,0),(UC_ARM_REG_R4,receiver),(UC_ARM_REG_R7,frame)):
                    uc.reg_write(reg,val)
                trace.clear()
                run_until(begin|1,end,count=32)
                assert trace and trace[0]==begin and max(trace)<end and min(trace)>=begin
                assert uc.reg_read(UC_ARM_REG_PC)==end and uc.reg_read(UC_ARM_REG_R0)==monitor
                seen.update(trace)
                target = uc.reg_read(UC_ARM_REG_R1)
                if tag:
                    row=refs[tag]
                    assert row["occurrences"]==1 and len(row["code_refs"])==len(handlers) and not row["data_refs"]
                    sites = {int(x[5],16):(int(x[0],16),int(x[4],16)) for x in row["code_refs"]}
                    assert set(sites)==set(handlers)
                    site, expected=sites[handler]
                    assert site in trace and target==expected and f"[{tag}]" in image.cstr(target)
                    if word==tags.index(tag):
                        indexed = index.execute("SELECT occurrences,sample_vaddr,domain FROM tags WHERE tag=?", (tag,)).fetchone()
                        assert indexed == (1, target, row["domain"])
                        receipts[tag].append([hexa(begin),hexa(site),hexa(end),hexa(target)])
                        metadata[tag] = {"source": hex(param) if param else "recorder-object", "field": hex(field), "value": word,
                                         "match": "at-least" if catch_all and tag==tags[-1] else "equal"}
                else:
                    assert target not in {int(s,16) for t in tags for s in refs[t]["strings"]}
                    assert target==fallbacks.setdefault(start,target)
                cases+=1
            # Between field load and call, the only tests of r3 are zero and explicit equalities.
            compares = set()
            for pc in sorted(seen - {begin}):
                op = insn(pc)
                if op.mnemonic == "cmp":
                    assert op.op_str.startswith("r3, #")
                    compares.add(int(op.op_str.split("#")[1],0))
                elif op.mnemonic == "cbnz":
                    assert op.op_str.startswith("r3, #")
                else:
                    assert op.mnemonic in ("ldr","ldr.w","add","mov","b","bne")
                    if op.mnemonic in ("ldr","ldr.w","add","mov"):
                        assert op.op_str.split(",")[0] in ("r0","r1")
            assert compares == set(range(1,len(tags)-int(catch_all)))
assert cases == 9804 and guard_runs == 42 and len(receipts) == 66
assert sum(len(sites) for sites in receipts.values()) == 107
# Independently verify which mode-specific block the parent handlers enter.
for delta in (0,0xdf07e2-0x99d470):
    uc.reg_write(UC_ARM_REG_R7,frame)
    uc.reg_write(UC_ARM_REG_R4,owner if delta==0 else monitor)
    for mode in (0,1,2,3,4,0x80000000,0xffffffff):
        uc.mem_write(frame+0x264,mode.to_bytes(4,"little"))
        boundary = {0:0x99d4f6,1:0x99d56e,3:0x99d5ce}.get(mode,0x99d5f6)+delta
        trace.clear()
        run_until((0x99d4e8+delta)|1,boundary,count=16)
        assert uc.reg_read(UC_ARM_REG_PC)==boundary and len(trace)<16
uc.reg_write(UC_ARM_REG_R4,frame)
for mode in (0,1,2,3,4,5,6,0x80000000,0xffffffff):
    uc.mem_write(frame+0xf8,mode.to_bytes(4,"little"))
    boundary = {0:0x98cb82,1:0x98cc1e,3:0x98ccac,5:0x98cd48}.get(mode,0x98cd80)
    trace.clear()
    run_until(0x98cb7b,boundary,count=16)
    assert uc.reg_read(UC_ARM_REG_PC)==boundary and len(trace)<16
for tag, sites in sorted(receipts.items()):
    print(json.dumps({"tag":tag,"shard":refs[tag]["domain"],"state":"DECOMPILED","evidence":["E8547"],**metadata[tag],"selectors":sites},separators=(",",":")))
```

# E2459 — Four panorama labels without a verified method owner

The four S9R labels remain **UNMAPPED**, with zero dashboard change. The two stock ILCE-6400 v2.00 extractions contain exactly 15 distinct diagnostic strings across these tag entries. The nested JPEG labels share four formats already counted under `PanoramaResizeEncode`. Whole-image searches for the literal label bytes found no separate plain label, mangled symbol or type name. The extra raw substring occurrences of `PanoramaResize` are all inside `PanoramaResizeEncode`.

| Label | Tagged formats | Indexed code references | Indexed data pointers |
| --- | ---: | ---: | ---: |
| `PanoramaResize` | 5 | 0 | 0 |
| `PanoramaResizeEncode` | 10 | 0 | 0 |
| `JpegSweepInfo` | 2 | 0 | 0 |
| `JpegResizeEncodeInfo` | 2 | 0 | 0 |

## Positive ownership controls

Four nearby stock code references provide controls. The verified Thumb literal load and PC add at `0x638ba93e` and `0x638ba948` name the PanoramaStitch initialization report. The referenced PanoramaStitch end report at `0x63f087b0` is extracted from the original pair at `0x638baabc` and `0x638baac6`, despite having zero direct SQLite references. The original owner `0x638babc0` resolves the PanoramaSweepStart report at `0x638babe8`. The unindexed end of UpdateSweepCanvas resolves at `0x638bb5fa`. The sweep controls lie between the two tested blocks in read-only data. Independent positive table controls find packaged absolute references to `ApiPanoramaCcnrEncode`, `ModulePanoramaCcnrEncode`, `PanoramaStripSequence` and `FeaturePanorama`. Their exact type or feature names differ from the four labels under review.

## Negative registration and reference evidence

The scan checks 908 bytes covering all tested strings including interior addresses and terminators. Four raw absolute word equalities occur only at unaligned positions in code and target interior bytes. No aligned absolute word points to any member of either diagnostic block. Aligned words in the packaged data and read-only data regions produce no matches under the ORIL-base, stock GOT-base or containing-section-base interpretation.

Field-relative and next-word-relative arithmetic gives 12 equalities across six physical fields. Eleven target interior bytes. The one exact-start equality treats `0x00010001` at `0x63ef8bec` as a relative word and lands at `0x63f08bed`, the JpegResizeEncodeInfo UnitOpen report. The original reader at `0x6378ba22–0x6378ba32` resolves table base `0x63ef8be7`, loads a single entry byte with LDRB and inserts its low bit into a flag byte. This stock use identifies the local bytes as a numeric lookup. There is no evidence for a separate pointer consumer in the inspected registration layouts. The remaining fields sit in numeric records containing repeated scalar fields or address/value pairs. Equality alone supplies no record schema, function pointer, or owned label reference.

The full code-region literal/PC-add screen checks 16-bit LDR and 32-bit LDR.W pairs within 256 bytes. It recovers all four positive neighbors and ten coarse target matches. All ten use an older r0 load across a later r0 definition in the live PanoramaStitch code. Correctly paired, the four ADDs resolve genuine sibling report strings and none of the 15 target formats. The receipt gives the actual load and target for each ADD. An early verifier attempt used the intervening compare as one positive control's starting instruction. Its assertion stopped before the scan. Correcting the start to the original literal load recovers the stock report.

This identity-matched result agrees with the prior S9R negative notes and the earlier focused photographic checks. E4018's related S2A zero-site audit also used ADR, MOVW/MOVT, constant-taint and Ghidra checks on related stages. It established that live PanoramaStitch references coexist with retained resize-format text. E2270 and the named stock neighbors establish photographic geometry and sweep routes with their own identities. Shared topics or adjacent code give no exact ownership of these four labels.

The evidence supports orphan diagnostic strings in the inspected static stock image. An exclusion from the original link is consistent with the boundary, but code absence by every possible indirect registration scheme is unproved. An independently resolved stock reference from an owned method would be needed for LOCATED. The audit found none and replayed no stage behavior.

## Reproduction

Save the Python fence as `replay2459.py` in a temporary directory named by `PACKET`. Place the shared `index_identity.py` verifier from [E2450](2450-avcam-makernote-parent-field-windows.md) alongside it. Run from the repository root with assertions and Capstone 5.0.7. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images of 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected stock index has logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/replay2459.py" "$IMAGE_A" "$INDEX" > "$PACKET/2459-a.json"
python -B "$PACKET/replay2459.py" "$IMAGE_B" "$INDEX" > "$PACKET/2459-b.json"
cmp "$PACKET/2459-a.json" "$PACKET/2459-b.json"
shasum -a 256 "$PACKET/2459-a.json"
```

At both `2ed05404` and `65ef8e79`, the S9R shard records these four tags at UNMAPPED. The stock receipts agree byte for byte with SHA-256 `bd7a97963e2965a1e8a24182b7dcac8faced734598d7ba73a9f1e6c2f8f668b5`.

## replay2459.py

```python
"""Audit whether four stock panorama labels have static method ownership."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
import struct
import sys

import capstone

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
LABELS = {"PanoramaResize": 5, "PanoramaResizeEncode": 10, "JpegSweepInfo": 2, "JpegResizeEncodeInfo": 2}
CODE_WITNESSES = (
    (0x638ba69c, 0x638ba93e, 0x638ba948, 0x63f086c9, True),
    (0x638ba69c, 0x638baabc, 0x638baac6, 0x63f087b0, False),
    (0x638babc0, 0x638babe0, 0x638babe8, 0x63f088da, True),
    (0x638bb184, 0x638bb5f8, 0x638bb5fa, 0x63f08b3a, False),
)
DATA_WITNESSES = (
    (0x6451f674, 0x63eccd74, "21ApiPanoramaCcnrEncode"),
    (0x6451fa54, 0x63ece087, "24ModulePanoramaCcnrEncode"),
    (0x6453dc70, 0x63f1b62e, "21PanoramaStripSequence"),
    (0x64561c40, 0x63f78d97, "N6Camera2FC15FeaturePanoramaE"),
)
GOT = 0x645a21e4


def verify(image_file, index_file):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    raw = Path(image_file).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    assert capstone.__version__ == "5.0.7"
    digest = verify_index(index_file)
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    decoder.detail = True

    def stock(address, n):
        assert BASE <= address and address+n <= BASE+len(raw)
        return raw[address-BASE:address-BASE+n]

    def word(address):
        return struct.unpack("<I", stock(address, 4))[0]

    def cstring(address):
        index = address-BASE
        return raw[index:raw.index(b"\0", index)].decode("ascii")

    controls, labels, members, raw_name_counts = {}, {}, {}, {}
    with sqlite3.connect(Path(index_file).resolve().as_uri() + "?mode=ro", uri=True) as db:
        regions = db.execute("select kind,start_va,end_va from region order by start_va").fetchall()
        def region(va):
            return next(kind for kind, a, b in regions if a <= va < b)

        for tag, count in LABELS.items():
            items = db.execute("select va,text from string join string_tag on va=string_va "
                               "where tag=? order by va", (tag,)).fetchall()
            assert len(items) == count
            occurrences = {BASE+m.start() for m in re.finditer(rb"(?<![A-Za-z0-9_])" + tag.encode() +
                                                               rb"(?![A-Za-z0-9_])", raw)}
            expected_occurrences = {va+text.index(tag) for va,text in items}
            assert occurrences == expected_occurrences
            byte_matches = {BASE+m.start() for m in re.finditer(tag.encode(), raw)}
            suffix_matches = set()
            if tag == "PanoramaResize":
                suffix_matches = {BASE+m.start() for m in re.finditer(b"PanoramaResizeEncode", raw)}
            assert byte_matches == expected_occurrences | suffix_matches
            raw_name_counts[tag] = len(byte_matches)
            labels[tag] = []
            for va, text in items:
                assert cstring(va) == text and region(va) == "rodata"
                assert db.execute("select * from string_ref where string_va=?", (va,)).fetchall() == []
                assert db.execute("select * from string_pointer where string_va=?", (va,)).fetchall() == []
                owner_tags = members.setdefault((va, va+len(text)+1), [])
                owner_tags.append(tag)
                labels[tag].append([hex(va), text])

        for owner, load, add, va, indexed in CODE_WITNESSES:
            ops = list(decoder.disasm(stock(load, add+2-load), load))
            assert ops[0].mnemonic.startswith("ldr") and ops[-1].mnemonic == "add"
            assert ops[-1].address == add and ops[0].op_str.startswith("r0, [pc, #")
            assert ops[-1].op_str == "r0, pc"
            assert all(decoder.reg_name(register) != "r0" for ins in ops[1:-1] for register in ins.regs_access()[1])
            literal = ((load+4)&~3) + ops[0].operands[1].mem.disp
            assert (word(literal)+add+4)&0xffffffff == va
            if indexed:
                assert (owner, add) in db.execute("select function_va,site_va from string_ref where string_va=?",
                                                   (va,)).fetchall()
            controls[hex(va)] = {"owner":hex(owner), "literal":hex(literal), "load":hex(load),
                                 "add":hex(add), "text":cstring(va), "indexed": indexed}
        for source, target, text in DATA_WITNESSES:
            assert word(source) == target and cstring(target) == text
            assert (source,) in db.execute("select location_va from string_pointer where string_va=?", (target,)).fetchall()
            controls[hex(target)] = {"absolute_pointer":hex(source), "text":text}

    targets = {va for start,end in members for va in range(start,end)}
    starts = {va for va,_ in members}
    absolute = []
    for va in sorted(targets):
        pattern = struct.pack("<I", va)
        offset = raw.find(pattern)
        while offset >= 0:
            absolute.append((hex(BASE+offset), hex(va), region(BASE+offset), offset%4))
            offset = raw.find(pattern, offset+1)
    assert not any(alignment == 0 for _,_,_,alignment in absolute)

    # Examine common fixed layouts in data and rodata, then report every candidate
    # rather than treating arithmetic equality alone as a registration.
    relative = defaultdict(list)
    for kind, start, end in regions:
        if kind not in {"data", "rodata"}:
            continue
        for offset, (value,) in enumerate(struct.iter_unpack("<I", stock(start,end-start))):
            field = start+4*offset
            choices = {"self":field+value, "next_word":field+4+value, "image_base":BASE+value,
                       "got":GOT+value, "section_base":start+value}
            for form, potential in choices.items():
                target = potential&0xffffffff
                if target in targets:
                    relative[form].append([hex(field),hex(target),target in starts])
    code_start, code_end = next((a,b) for kind,a,b in regions if kind == "code")
    add_sites = [[] for _ in range(16)]
    literal_sites = []
    code = stock(code_start, code_end-code_start)
    for off, (half,) in enumerate(struct.iter_unpack("<H",code)):
        pc = code_start + 2*off
        if half & 0xff78 == 0x4478:
            reg = (half&7) + ((half>>4)&8)
            add_sites[reg].append(pc)
        if half & 0xf800 == 0x4800:
            reg = (half>>8)&7
            literal_sites.append((pc, 2, reg, ((pc+4)&~3) + 4*(half&255)))
        if half in (0xf8df,0xf85f):
            ext = struct.unpack_from("<H",raw,pc-BASE+2)[0]
            literal_sites.append((pc, 4, ext>>12, ((pc+4)&~3) + (1 if half==0xf8df else -1)*(ext&4095)))

    # An address calculation alone is not a decoded reference. Retain all hits
    # for the exact label bytes and the few relative data candidates for review.
    relative_fields = {int(source,16) for candidates in relative.values() for source,_,_ in candidates}
    table_neighborhoods = {va for field in relative_fields for va in range(field-16,field+20)}
    code_controls = {va for _,_,_,va,_ in CODE_WITNESSES}
    witness_pairs = {(load,add,va) for _,load,add,va,_ in CODE_WITNESSES}
    full_pic_candidates, data_owner_leads, matched_controls = [], [], set()
    for load, width, reg, literal in literal_sites:
        if not BASE <= literal <= BASE+len(raw)-4:
            continue
        adds = add_sites[reg]
        first = bisect_left(adds,load+width)
        last = bisect_right(adds,load+0x100)
        offset = word(literal)
        for add in adds[first:last]:
            target = (offset+add+4)&0xffffffff
            if target in targets:
                full_pic_candidates.append([hex(load),hex(add),hex(target)])
            if target in table_neighborhoods:
                data_owner_leads.append([hex(load),hex(add),hex(target)])
            if target in code_controls and (load,add,target) in witness_pairs:
                matched_controls.add((load,add,target))
    assert matched_controls == witness_pairs

    actual_loads = {0x638baa64: 0x638baa5a, 0x638baa8a: 0x638baa80,
                    0x638baab0: 0x638baaa6, 0x638baac6: 0x638baabc}
    actual_references = {}
    for false_load, add_ref, _ in full_pic_candidates:
        add = int(add_ref,16)
        load = actual_loads[add]
        assert int(false_load,16) < load
        decode = list(decoder.disasm(stock(load,add+2-load),load))
        assert decode[0].op_str.startswith("r0, [pc, #") and decode[-1].op_str == "r0, pc"
        literal = ((load+4)&~3) + decode[0].operands[1].mem.disp
        actual = (word(literal)+add+4)&0xffffffff
        assert actual not in targets
        actual_references[add_ref] = {"latest_load":hex(load),"actual_string":hex(actual),"text":cstring(actual)}

    assert data_owner_leads == [["0x6378ba22","0x6378ba2a","0x63ef8be7"]]
    flag_lookup = [f"{op.mnemonic} {op.op_str}"
                   for op in decoder.disasm(stock(0x6378ba22,0x12),0x6378ba22)]
    assert flag_lookup == ["ldr r3, [pc, #0x204]", "add.w r1, r2, r1, lsl #1", "movs r2, #0", "add r3, pc",
                           "ldrb r3, [r3, r1]", "bfi r2, r3, #2, #1", "strb r2, [r4, #0xa]"]
    assert word(0x6378bc28)+0x6378ba2e == 0x63ef8be7
    assert 0x63ef8bec+word(0x63ef8bec) == 0x63f08bed

    return {"image_sha256":IMAGE_SHA256, "index_logical_sha256":digest, "labels":labels,
            "unique_formats":len(members), "format_and_interior_bytes":len(targets),
            "indexed_reference_sites":0, "indexed_absolute_pointers":0, "controls":controls,
            "raw_substring_matches":raw_name_counts, "absolute_raw_matches":absolute,
            "aligned_relative_matches":dict(relative),"pic_candidates":full_pic_candidates,
            "pic_controls_found":len(matched_controls),"pic_latest_original_loads":actual_references,
            "relative_table_owner_leads":data_owner_leads,"relative_table_original_reader":flag_lookup}


if __name__ == "__main__":
    print(json.dumps(verify(*sys.argv[1:]), indent=2, sort_keys=True))
```

# E2421 — Remaining E7043 prior-credit audit

Of the 37 E7043 rows held by E2415 for possible prior credit, 29 have incidental references, seven have a booked DECOMPILED prerequisite, and one has unresolved native-entry attribution. The 36 resolved rows contribute `(−29, 0, +5, +24)` in UNMAPPED, LOCATED, DECOMPILED, SPEC_READY order. Applying only this correction to receiving commit `a362fc800b57aea60c28dd7e4ace581e6f8a2177` moves `(1217, 388, 12320, 42857)` to `(1188, 388, 12325, 42881)`. The fixed S9R inventory is 56,782.

| Disposition | Key count | Counter movement |
| --- | ---: | --- |
| Incidental citation, UNMAPPED → DECOMPILED | 12 | `(−12, 0, +12, 0)` |
| Incidental citation, UNMAPPED → SPEC_READY | 17 | `(−17, 0, 0, +17)` |
| Booked DECOMPILED prerequisite, DECOMPILED → SPEC_READY | 7 | `(0, 0, −7, +7)` |
| Unresolved native entry | 1 | `(0, 0, 0, 0)` |

## Historical attribution

The receipt identifies each cited line, its evidence subject, the publishing Git commit, and the change to its four S9R counters. E1932 changes MMIO items. The E2702 callback and E2736 SPI observations support tag grades. E6006, E6008 and E6010 book function credits in shard 2F. E5013 and E7046 book S9R tag changes. E0557 precedes the S9R inventory. Caller, ABI, address-boundary and tag-provenance references in the remaining records carry no S9R function counter movement. The cited map claims summarize their evidence records.

The seven actual prior DECOMPILED rows come from E7030, E7032, E7035, E7036 and E7039. The checker verifies the exact prior row, alias, indexed size and stock digest against the E7043 row. It reconstructs the batch-19 aggregate from the seven authored components, checks the batch-20 and batch-22 movements against their direct authored vectors, and verifies the E7036 and E7039 contributions at batch 23. The 23 subsequent first-parent snapshots through upstream `2ed054042736695f1dce2ded0bd6491611523475` account for their booked components and omit E7043's authored vector.

The 37 original E7043 rows are byte-identical across their authored files at `76aa9853f08b00867669012d65ee1dfcf7694018`, the batch-25 merge `c461ff74`, upstream, and the receiver. The 36 restored keys and their aliases do not overlap previously applied E24xx rows or the E2420 data roster. The checker scans 24 S9R note snapshots and removed first-parent prose or ledger lines from the first S9R shard commit onward. No competing or removed address-level booking appears. Manual aggregate changes without per-key attribution remain outside that result.

## Held callback

E7043 lists fixed key `0x638bcb06` as its entry. E1809, E2001, E2256, E2268 and E2702 identify native callback entry `0x638bcb04` or its Thumb pointer. The corrected index has no separate row at `0x638bcb04`. Both stock extracts confirm the prefix immediately before the indexed start, and the E7043 digest authenticates its recorded byte selection. That digest does not establish a shared entry extent. Keep this key held until the overlap between the earlier native callback and the indexed start is resolved.

Together, E2415, E2417 and E2419 account for all 42 E6019 rows. E2415, E2417, E2418 and E2421 account for 245 of the 247 E7043 rows. The unresolved E7043 keys are `0x638bcb06` above and `0x639a2bbe` from E2418.

## Reproduction

Run from the root with the pinned Git objects and Capstone 5.0.7. Supply independent stock ORIL extractions with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` and the corrected 58,144-row SQLite index with SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The checker also pins the E2415, E2417, E2418, E2419 and E2420 receipts by SHA-256. It authenticates each row using the source-defined raw indexed extent or ordered static instruction bytes. It reads the index immutably and does not execute firmware.

Save the Python fence as `verify_e2421.py`. In a directory named by `RECEIPTS`, place the public verifier outputs named `e2415.json`, `e2417.json`, `e2418.json`, `e2419.json` and `e2420.json`.

```sh
python -B verify_e2421.py "$IMAGE_A" "$INDEX" "$RECEIPTS" > a.json
python -B verify_e2421.py "$IMAGE_B" "$INDEX" "$RECEIPTS" > b.json
cmp a.json b.json
```

The receipts give the exact per-key classification, ledger coordinates, citation sources and hashes, and the independent byte identity for each stock extract.

## Executable verifier

```python
"""Verify the remaining E7043 accounting against citations and stock bytes."""
import argparse
import ast
from hashlib import sha256
import json
import re
from pathlib import Path
import sqlite3
import subprocess
from types import SimpleNamespace

import capstone
from capstone import arm

TARGET = "2ed054042736695f1dce2ded0bd6491611523475"
LEDGER_HISTORY_START = "364e48adf1f915f63c54885d5befad25aba613b8"
BOOKING_BASE = "4c855a4330ab3b86da7a35988d92831e57c91373"
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
PRIOR_SHA = "390ae1180f7a527ee717fe6d201d3c472cb1be1195a4288c8901465fd67d447e"
BASE = 0x635C6000
SPECIAL = "0x63bcd84c"
SHARD = "docs/avcam-map/shards/S9R_residue.json"
E7043 = "76aa9853f08b00867669012d65ee1dfcf7694018"
MERGE25 = "c461ff74"
CREDIT_PATH = "docs/avcam-map/linked-v9-decompiled-functions-1.jsonl"
RECEIVER = "a362fc800b57aea60c28dd7e4ace581e6f8a2177"
STATES = ("unmapped", "located", "decompiled", "spec_ready")
PACKET_HASHES = {
    "E2415": PRIOR_SHA,
    "E2417": "2b2c9e6aaa1f8d047c2fe694bf8f50fd2761172586cc7251f661dafddd3e6b4a",
    "E2418": "8bbf087d0259045519067fec4da2a5c3fe9e51e53074b9d0b44a87527dee3c47",
    "E2419": "af77afc658a55f72db89df6d658bb4bd6566bc826117162bbcafdf22494ad83e",
    "E2420": "d6aa15223318b7ca68b9b641cf13cabf6661a0c6244b2687d8eb63ed8ce7d797",
}
EARLIER = {
    "0557": ("c97419b553cafdb306a018f13e96f53cbadc0562", "QEMU caller context before the S9R inventory"),
    "0784": ("29e15c2bcd79bd5f31f58e9e6494f00c5f67bdbe", "2F tag analysis"),
    "0788": ("d3b88f192e360beeb09a18262002a1448d22ac9f", "2D MMIO and tag analysis"),
    "1907": ("255626c68b028556ccbe27767e91029af5cce564", "ORIL symbol table entry in a 1A report"),
    "1932": ("0b68d4614c2696c42aee65564d8b4490406625ad", "S9R MMIO items only"),
    "1969": ("3e12960f6d197c3340d1f7129f53bea9776b3306", "range boundary in a tag verifier"),
    "1976": ("311bd8bff8f1bd78a61e74e363b278f685e1296a", "2D tag and caller analysis"),
    "2030": ("24f42ca2ccbcd398c851baac9fa9f2309fe1dcf2", "2E context"),
    "2702": ("c095888f0d87926eb94ca19f6477f1c575d5c61b", "callback replay supports a tag grade"),
    "2736": ("171a05b26483192d342a50489345e37ae0991d56", "SPI replay supports S2F tag grade"),
    "2860": ("207fe2b2222727dd333305655e1d856fb98e13d6", "S9R tag consumer provenance"),
    "2865": ("727a5ac4b90d91ea7e75185f1d25d42da86124df", "S9R tag consumer provenance"),
    "3008": ("664ffba9a4df618741f82d7f6b6c74c909ce83e2", "S2C tag consumer provenance"),
    "4000": ("5ffc2c569a1576fd54801ab8deefc9071a647ffa", "MMIO attribution example"),
    "4010": ("9e6b2bcfdef74a1eff164045d32058c10610eaef", "S2A scope and callback mention"),
    "5013": ("c54625e654e0944976b44c97e96f7e3aeb04c979", "S9R tag consumer provenance"),
    "6006": ("5582ca8599829cfb672d02dad0d13e039cb979fa", "S2F tag and function grades"),
    "6008": ("d2885eb2c0e2103bb3a1b15f4171410ccc6aa273", "S9R helper used in 2F tag study"),
    "6010": ("0fa2a4b2d52a03c89ed61bd923e78aedb2312ebe", "S2F worker scope"),
    "7035": ("38ce45d163279e5c1170ddfe2590eb363db450c8", "actual prior DECOMPILED ledger"),
    "7046": ("2b4f7314f63f16a040e2d8f2f19078ab0432e22c", "later S9R tag grades only"),
}
MAP_CITATIONS = {
    ("qemu-a6400.toml", 2084): "3008",
    ("qemu-a6400.toml", 5087): "2736",
    ("qemu-a6400.toml", 5552): "1976",
    ("qemu-a6400.toml", 5897): "6006",
    ("imaging-pipeline.toml", 3599): "5013",
}
PRIOR_BOOKINGS = {
    "linked-v3-decompiled-functions-1.jsonl": ("2b47cb8f", "412b0222"),
    "linked-v3-decompiled-functions-2.jsonl": ("af2d85ed", "f798ddf9"),
    "linked-v4-decompiled-functions-1.jsonl": ("38ce45d1", "4c855a43"),
    "linked-v4-decompiled-functions-2.jsonl": ("38ce45d1", "4c855a43"),
    "linked-v5-decompiled-functions-1.jsonl": ("9cab417d", "5fcef14f"),
    "linked-v6-decompiled-functions-2.jsonl": ("6ae96911", "5fcef14f"),
}

def git(*args):
    return subprocess.check_output(("git", *args))

def blob(ref, path):
    return git("show", f"{ref}:{path}")

def digest(raw):
    return sha256(raw).hexdigest()

def code_extent(image, start, size):
    offset = start - BASE
    assert 0 <= offset < offset + size <= len(image)
    return image[offset:offset + size]

def load_decoder():
    # Load only the pinned static decoder function, without importing replay code.
    path = "tools/research/avcam_linked_v2_specs.py"
    source = ast.parse(blob(TARGET, path))
    function = next(node for node in source.body if isinstance(node, ast.FunctionDef)
                    and node.name == "decode_local_cfg_v2")
    module = ast.Module(body=[function], type_ignores=[])
    scope = {"BASE": BASE, "Cs": capstone.Cs, "cs_arm": arm,
             "leaf": SimpleNamespace(AL=arm.ARM_CC_AL)}
    exec(compile(module, path, "exec"), scope)
    return scope[function.name]

def assembled_bytes(static_decoder, md, img, entry, end):
    graph = static_decoder(img, md, entry, end, max_insns=4096)
    assert graph is not None
    local_pcs = sorted(graph[0])
    blocks = [bytes(next(md.disasm(code_extent(img, pc, 4), pc)).bytes) for pc in local_pcs]
    assert all(pc + len(block) <= end for pc, block in zip(local_pcs, blocks))
    return len(local_pcs), b"".join(blocks)

def check_removed_credits(keys):
    terms = {int(key, 16) for key in keys}
    terms.update(key | 1 for key in tuple(terms))
    address = re.compile(rb"(?<![0-9a-f])[0-9a-f]{8}(?![0-9a-f])", re.I)
    common = ("log", "--first-parent", "--diff-merges=first-parent", "--format=", "-p",
              "-U0", f"{LEDGER_HISTORY_START}..{TARGET}", "--")
    prose = git(*common, "docs/evidence", "docs/map/sources", "docs/archives",
                ":(exclude)docs/evidence/README.md")
    for line in prose.splitlines():
        if line.startswith(b"-") and not line.startswith(b"---"):
            assert not any(int(match[0], 16) in terms for match in address.finditer(line))
    ledgers = git(*common, "docs/avcam-map/*functions*.jsonl",
                  "docs/avcam-map/*upgrades*.jsonl", "docs/avcam-map/*located*.jsonl")
    for line in ledgers.splitlines():
        if line.startswith(b"-{"):
            row = json.loads(line[1:])
            assert all(int(row.get(field) or "0", 16) not in terms
                       for field in ("va", "entry_va", "native_entry"))
    return {"first_parent_from": LEDGER_HISTORY_START, "through": TARGET,
            "removed_prose_or_ledger_matches": 0}

def vector(ref):
    data = json.loads(blob(ref, SHARD))["functions"]
    values = tuple(data[state] for state in STATES)
    assert sum(values) == data["total"] == 56782
    return values

def delta(new, old):
    return tuple(a - b for a, b in zip(new, old))

def entire_blob(source, merge, path):
    authored = blob(source, path)
    assert authored == blob(merge, path) == blob(TARGET, path)
    return authored

def check_trajectory(previous):
    first_parent = git("rev-list", "--first-parent", "--reverse",
                       f"{BOOKING_BASE}..{TARGET}").decode().splitlines()
    assert first_parent == [row["ref"] for row in previous["first_parent"]]
    author_to_snapshot = {}
    last = BOOKING_BASE
    for sequence in previous["first_parent"]:
        ref = sequence["ref"]
        before, after = vector(last), vector(ref)
        booked = sequence["booked_components"]
        measured = delta(after, before)
        assert tuple(sequence["counts"]) == after
        assert tuple(sequence["delta"]) == measured
        components = [0] * len(STATES)
        for evidence, declared in booked.items():
            source = previous["booked_authored_refs"][evidence]
            assert delta(vector(source), vector(f"{source}^1")) == tuple(declared)
            subprocess.check_call(("git", "merge-base", "--is-ancestor", source, ref))
            assert evidence not in author_to_snapshot
            author_to_snapshot[evidence] = {"ref": ref, "source": source, "pre_counts": before,
                                            "post_counts": after, "component": declared}
            components = [a + b for a, b in zip(components, declared)]
        assert tuple(components) == measured
        assert "E7043" not in booked
        last = ref
    assert delta(vector(E7043), vector(E7043 + "^1")) == (-78, 0, -108, 186)
    assert author_to_snapshot["E6021"]["ref"].startswith(MERGE25)
    return author_to_snapshot

def witness_digest(row, image, md, decoder, raw_definition):
    key, entry = int(row["va"], 16), int(row.get("entry_va", row["va"]), 16)
    size = row["index_size"]
    if raw_definition:
        selected = code_extent(image, key, size)
        count = None
    else:
        count, selected = assembled_bytes(decoder, md, image, entry, key + size)
        assert count == row["body_insns"]
    checksum = digest(selected)
    assert checksum == row["body_sha256"]
    return {"start": f"0x{entry:08x}", "length": len(selected), "static_instruction_count": count,
            "definition": ("raw indexed extent" if raw_definition else "ordered static instruction bytes"),
            "sha256": checksum}

def check_recorded_alias(row, image, md):
    key, entry = int(row["va"], 16), int(row.get("entry_va", row["va"]), 16)
    if entry == key:
        return
    witness = row["entry_witness"]
    if "site" in witness:
        va = int(witness["site"], 16)
        ins = next(md.disasm(code_extent(image, va, 4), va))
        assert ins.insn_name() in {"b", "bl", "blx"}
        assert (ins.operands[0].imm & ~1) == entry
    elif "slot" in witness:
        va = int(witness["slot"], 16)
        assert int.from_bytes(code_extent(image, va, 4), "little") & ~1 == entry
    else:
        raise AssertionError((row["va"], witness))

def check_shard_notes(keys):
    timeline = [BOOKING_BASE, *git("rev-list", "--first-parent", "--reverse",
                                 f"{BOOKING_BASE}..{TARGET}").decode().splitlines()]
    assert len(timeline) == 24
    for ref in timeline:
        shard = json.loads(blob(ref, SHARD))
        function_mentions = " ".join(
            value for value in shard["notes"] if isinstance(value, str)
        ).lower()
        breaks = [key for key in keys if key.lower() in function_mentions or
                  f"0x{int(key,16)|1:08x}" in function_mentions]
        assert not breaks, (ref, breaks)
    return timeline

def audit_prior_vectors(previous):
    batch19 = ("37cff9ec", "aa25bcc6", "ac93e2cc", "d85f0f35",
               "c7e139e0", "2b47cb8f", "48c3fe54")
    added = [delta(vector(ref), vector(f"{ref}^1")) for ref in batch19]
    assert tuple(map(sum, zip(*added))) == delta(vector("412b0222"), vector("412b0222^1"))
    assert delta(vector("2b47cb8f"), vector("2b47cb8f^1")) == (-1265, 0, 1265, 0)
    for authored, merge, expected in (("af2d85ed", "f798ddf9", (-1396, 0, 1396, 0)),
                                      ("38ce45d1", "4c855a43", (-6809, 0, 6809, 0))):
        assert delta(vector(authored), vector(f"{authored}^1")) == expected
        assert delta(vector(merge), vector(f"{merge}^1")) == expected
    return check_trajectory(previous)

def citation_proof(item):
    result = []
    for path, number in item["manual_candidates"]:
        source_lines = blob(TARGET, path).decode().splitlines()
        text = source_lines[number - 1]
        basename = Path(path).name
        id_ = MAP_CITATIONS.get((basename, number)) if basename.endswith(".toml") else basename[:4]
        authored, subject = EARLIER[id_]
        if id_ == "0557":
            assert not git("ls-tree", authored, SHARD) and not git("ls-tree", authored + "^1", SHARD)
            change = None
        else:
            change = delta(vector(authored), vector(f"{authored}^1"))
            assert change == ((-6809, 0, 6809, 0) if id_ == "7035" else (0, 0, 0, 0))
        result.append({"path": path, "line": number, "line_sha256": digest(text.encode()),
                       "authors_ref": authored, "subject": subject, "s9r_delta": change})
    return result

def other_cohort_keys(packets):
    e2415, e2417, e2418, e2419, e2420 = (packets[key] for key in PACKET_HASHES)
    result = {key for item in e2415["cohort"].values() if item["decision"] == "restore"
              for key in (item["row"]["key"], *item["resolved_aliases"])}
    result.update(address for key, aliases in e2415["photo_topic_roster"].items()
                  for address in (key, *aliases))
    result.update(("0x63d0e454", "0x638bcb38"))
    result.update(key for item in e2417["results"] for key in (item["key"], item["entry"]))
    result.update(key for item in e2418["roster"]
                  for key in (item["key"], item["source_identity"]["start"], item["upgrade_identity"]["start"]))
    result.update(e2419["roster"])
    result.update(key for cohort in e2420["cohorts"].values() for key in cohort)
    return result

def callback_alias_hold(image, md, db):
    checks = {
        "1809-avcam-panorama-callback-results.md": "cc80481e5396eed4bd3d220e834ccb2decf626f8",
        "2001-avcam-panorama-callback-registration-and-consumers.md": "47f47138c2d6623ae5d75c86d869a557373c9adf",
        "2256-avcam-panorama-clipping-geometry-and-decode-status.md": "ad8ec9a30917f98b6f433d4c6d9fe88d16a031dc",
        "2268-avcam-panorama-callback-status-formatting.md": "25865988bd26f0c632c0bd4f1a98d00e76d334e6",
        "2702-avcam-panorama-callback-full-replay.md": EARLIER["2702"][0],
    }
    details = []
    for name, authored in checks.items():
        path = f"docs/evidence/{name}"
        lines = blob(TARGET, path).decode().splitlines()
        matches = [number for number, line in enumerate(lines, 1)
                   if re.search(r"0x638bcb0[45]", line, re.I)]
        assert matches and delta(vector(authored), vector(f"{authored}^1")) == (0, 0, 0, 0)
        details.append({"path": path, "lines": matches, "authored": authored})
    assert db.execute("SELECT va FROM function WHERE va=0x638bcb04").fetchall() == []
    prefix = code_extent(image, 0x638bcb04, 4)
    assert [ins.insn_name() for ins in md.disasm(prefix, 0x638bcb04)] == ["ldr", "push"]
    return {"earlier_native_entry": "0x638bcb04", "listed_native_entry": "0x638bcb06",
            "earlier_records": details}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("index", type=Path)
    parser.add_argument("receipts_dir", type=Path)
    args = parser.parse_args()
    assert capstone.__version__ == "5.0.7"
    image = args.image.read_bytes()
    assert len(image) == 16_674_456 and digest(image) == IMAGE_SHA
    assert digest(args.index.read_bytes()) == INDEX_SHA
    packets = {}
    for packet, expected in PACKET_HASHES.items():
        raw = (args.receipts_dir / f"{packet.lower()}.json").read_bytes()
        assert digest(raw) == expected
        packets[packet] = json.loads(raw)
    previous = packets["E2415"]
    bookings = audit_prior_vectors(previous)
    for evidence in ("E7036", "E7039"):
        assert bookings[evidence]["ref"].startswith("5fcef14f")
    decoder = load_decoder()
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = True
    candidates = [item for item in previous["cohort"].values()
                  if item["evidence"] == "E7043" and item["decision"] == "possible_prior_credit"]
    assert len(candidates) == 37
    result = []
    examined = set()
    uri = args.index.resolve().as_uri() + "?mode=ro&immutable=1"
    with sqlite3.connect(uri, uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM function").fetchone() == (58144,)
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (IMAGE_SHA,)
        for item in candidates:
            exact = item["row"]
            key, size = exact["key"], exact["index_size"]
            path = exact["path"]
            authored = entire_blob(E7043, MERGE25, path)
            assert authored == blob(RECEIVER, path)
            row = json.loads(authored.splitlines()[exact["line"] - 1])
            assert row["va"] == key and row["body_sha256"] == exact["body_sha256"]
            assert row["shard"] == "9R" and row["from_state"] == exact["from"]
            assert not item["later_rows"] and not item["reclassification"]
            entry = row.get("entry_va", key)
            examined.update((key, entry, *item["resolved_aliases"]))
            fixed = db.execute("SELECT size, region, origins FROM function WHERE va=?", (int(key,16),)).fetchall()
            assert len(fixed) == 1 and fixed[0][:2] == (size, "code") and "prologue" in fixed[0][2]
            if entry != key:
                assert db.execute("SELECT va FROM function WHERE va>=? AND va<?",
                                  (int(entry,16), int(key,16))).fetchall() == []
            check_recorded_alias(row, image, md)
            identity = witness_digest(row, image, md, decoder, row["decode_mode"] == "DECOMPILED_SWITCH_CFG")
            original_booking = None
            if len(item["prior_rows"]) == 1:
                assert row["from_state"] == "DECOMPILED"
                earlier = item["prior_rows"][0]
                assert earlier["grade"] == "DECOMPILED"
                assert all(earlier[field] == exact[field]
                           for field in ("key", "aliases", "index_size", "body_sha256"))
                earlier_file = earlier["path"]
                source, merge = PRIOR_BOOKINGS[Path(earlier_file).name]
                prior_ledger = entire_blob(source, merge, earlier_file)
                assert prior_ledger == blob(RECEIVER, earlier_file)
                prior_row = json.loads(prior_ledger.splitlines()[earlier["line"] - 1])
                assert prior_row["va"] == key and prior_row["body_sha256"] == identity["sha256"]
                original_booking = {"authored": source, "first_parent": merge, "row": earlier}
                classification = "booked DECOMPILED prerequisite"
            else:
                assert not item["prior_rows"] and row["from_state"] == "UNMAPPED"
                classification = "incidental citation"
            identity_hold = None
            if key == "0x638bcb06":
                assert entry == key
                identity_hold = callback_alias_hold(image, md, db)
                examined.add(identity_hold["earlier_native_entry"])
                classification = "unresolved native entry"
            citations = citation_proof(item)
            assert citations
            movement = [-int(state.upper() == row["from_state"]) + int(state.upper() == row["state"])
                        for state in STATES]
            if identity_hold:
                movement = [0, 0, 0, 0]
            result.append({"key": key, "indexed_bytes": size, "classification": classification,
                           "source": exact, "native_entry": entry, "identity": identity,
                           "earlier_booked_row": original_booking, "manual_references": citations,
                           "counter_delta": movement, "entry_conflict": identity_hold})
    assert not examined.intersection(other_cohort_keys(packets))
    removed = check_removed_credits(examined)
    notes = check_shard_notes(examined)
    assert not git("diff", "--name-only", TARGET, RECEIVER, "--", "docs/avcam-map/*.jsonl")
    movement = list(map(sum, zip(*(item["counter_delta"] for item in result))))
    assert movement == [-29, 0, 5, 24]
    assert len([item for item in result if item["earlier_booked_row"]]) == 7
    baseline = vector(RECEIVER)
    print(json.dumps({"target": TARGET, "receiver": RECEIVER, "stock_sha256": IMAGE_SHA,
                      "index_sha256": INDEX_SHA, "prior_receipts": PACKET_HASHES,
                      "aggregate_before": baseline, "counter_delta": movement,
                      "aggregate_after": [a + b for a,b in zip(baseline, movement)],
                      "disjoint_key_or_alias_overlap": [], "removed_credit_audit": removed,
                      "shard_note_snapshots": len(notes),
                      "roster": result}, indent=2))

if __name__ == "__main__":
    main()
```

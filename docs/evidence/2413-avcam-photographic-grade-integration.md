# E2413 — Photographic S9R grade integration audit

The 18-commit photographic topic from `4c855a4330ab3b86da7a35988d92831e57c91373` (2026-11-30 05:33:32 +01:00) to `d529546d8d28b5d7b6737e757859489059af29dd` (2026-11-30 11:14:43 +03:00) authored the S9R function delta `(-25, -2, -1, +28)`. In order, the counters are UNMAPPED, LOCATED, DECOMPILED and SPEC_READY. The original snapshots are `(4330, 141, 17830, 34481)` and `(4305, 139, 17829, 34509)`. Re-evaluation against upstream `2ed054042736695f1dce2ded0bd6491611523475` (2026-12-02 14:15:32 +01:00) supports 32 advances and a net historical contribution of `(-22, -2, -1, +25)`. Applying this contribution to the published base moves `(1268, 391, 12491, 42632)` to `(1246, 389, 12490, 42657)`. The fixed inventory is 56,782. Fresh E2411 and E2412 replays fall outside this accounting.

## Exact transitions

The original E-records carry the firmware and index identities, bounded native replay procedures, admitted domains, stop conditions and results. The Git-only audit reuses those grades for the proven domains. It matches the corrected 58,144-row ILCE-6400 v2.00 index keys and their documented native aliases. The receipt gives patch history, per-key source and destination grades, existing ledger rows with body hashes and lines, evidence citations, and the original notes.

| Evidence | Fixed key | Native alias | Upstream → supported grade |
| --- | --- | --- | --- |
| E2378 | `0x639752a2` | `0x6397529c` | UNMAPPED → DECOMPILED |
| E2380 | `0x63979be0` | Same start | UNMAPPED → DECOMPILED |
| E2381 | `0x63b9bd88` | Same start | DECOMPILED → SPEC_READY |
| E2382 | `0x63b9bd48` | Same start | DECOMPILED → SPEC_READY |
| E2383 | `0x63d91ffc` | Same start | UNMAPPED → SPEC_READY |
| E2383 | `0x63d9209a` | `0x63d92094` | UNMAPPED → SPEC_READY |
| E2385 | `0x63d920d2` | `0x63d920cc` | UNMAPPED → SPEC_READY |
| E2385 | `0x63d922cc` | `0x63d922c8` | UNMAPPED → SPEC_READY |
| E2386 | `0x63d91538` | Same start | UNMAPPED → SPEC_READY |
| E2386 | `0x63d9158a` | Same start | DECOMPILED → SPEC_READY |
| E2388 | `0x63d908f8` | Same start | DECOMPILED → SPEC_READY |
| E2390 | `0x63d0e3b2` | Same start | DECOMPILED → SPEC_READY |
| E2391 | `0x63bc8098` | Same start | UNMAPPED → DECOMPILED |
| E2392 | `0x63d27946` | Same start | UNMAPPED → SPEC_READY |
| E2394 | `0x63763b98` | Same start | UNMAPPED → SPEC_READY |
| E2394 | `0x63763c6e` | `0x63763c6c` | UNMAPPED → SPEC_READY |
| E2394 | `0x63763caa` | `0x63763ca8` | UNMAPPED → SPEC_READY |
| E2397 | `0x63ba812a` | `0x63ba8124` | UNMAPPED → SPEC_READY |
| E2397 | `0x63ba80da` | `0x63ba80d8` | UNMAPPED → SPEC_READY |
| E2398 | `0x63dba69e` | Same start | LOCATED → DECOMPILED |
| E2401 | `0x63d3453c` | Same start | UNMAPPED → DECOMPILED |
| E2402 | `0x638ba094` | Same start | LOCATED → DECOMPILED |
| E2403 | `0x63db8340` | `0x63db833e` | UNMAPPED → SPEC_READY |
| E2405 | `0x63763ce6` | `0x63763ce4` | UNMAPPED → SPEC_READY |
| E2405 | `0x63d98528` | Same start | UNMAPPED → SPEC_READY |
| E2405 | `0x63d9853e` | Same start | UNMAPPED → SPEC_READY |
| E2406 | `0x63d0e5e4` | Same start | DECOMPILED → SPEC_READY |
| E2406 | `0x63d0e6de` | Same start | DECOMPILED → SPEC_READY |
| E2407 | `0x63ba8d24` | Same start | DECOMPILED → SPEC_READY |
| E2408 | `0x638bbf00` | Same start | UNMAPPED → DECOMPILED |
| E2409 | `0x63d982e0` | Same start | UNMAPPED → SPEC_READY |
| E2409 | `0x63d98260` | `0x63d9825e` | UNMAPPED → SPEC_READY |

## Holds and overlap

- E2376 starts `0x63b1e928` and `0x63b1eab0` already reach SPEC_READY in E6022. E2377's two consumer functions are already SPEC_READY through E7034.
- E2386 predicate `0x63ae28e4` already reaches SPEC_READY in E6024. E2389/E2392 wrapper `0x63d27d0e` and E2404 builder `0x63d0e010` already reach SPEC_READY in E7049.
- E2395 interpolation owner `0x63d0e454` and E2409 ordering key `0x63b00342` retain DECOMPILED under their original replay boundaries.
- E2407 signed threshold helper `0x63db8372` already reaches SPEC_READY in E7042. Its E7036 and E7042 ledger rows agree on exact start, 56-byte indexed size and body SHA-256 `955da98ed23c51aa877bea68168cd9d6dc7595629855a4727676ac58ec4d3585`. The distinct inverse gamma routine `0x63ba8d24` advances from its E1788 DECOMPILED grade.
- The topic's two authored tag increases, E2377 `set_avcon_info` and E2384 `NotifyStillInfo`, are already SPEC_READY in the target. The E2377 getter tag `get_sa_info` and E2401's `PanoramaSweepEnd` are independently SPEC_READY there as well.

## Manual grades and inference limits

The receipt's manual citation inventory searches the pinned upstream evidence records, map sources, archives and S9R shard for exact indexed starts, documented original entries and their Thumb forms. A call operand, included dependency, exclusive code bound or separately graded caller carries no grade for the referenced routine. Examples include E2257's exclusive bound at `0x63d98528` and use of the point constructor, E1788's call to the scalar at `0x63db833e`, and E1939's composition handoff to `0x638bbf00`. The named manual baselines are E2287 for `0x63d908f8`, E2371 for `0x63d0e3b2`, E2318 with E2362 for `0x63dba69e`, E1939 for `0x638ba094` and E1788 for `0x63ba8d24`. The testable absence claim is limited to exact ledger rows and identifiable manual attributions. An aggregate-only counter movement without a recoverable attribution cannot be exhaustively assigned to addresses from Git.

E2410 carries no new maturity. First batch 23 incorporated the uncorrected authored E7036 overlap, verified by the exact counter vector at `5fcef14f`. Its historical correction `(+6, 0, -5, -1)` stays outside this contribution because the later aggregate reconciliations do not establish whether an offsetting correction already occurred. The six related keys and their current highest grades remain in the receipt.

## Reproduction

Save the Python fence as `verify_e2413.py` and run `python3 -B verify_e2413.py > receipt.json` from the root of a clone containing the pinned objects. The checker uses only Git and the Python standard library. The receipt includes all 18 original full commit IDs and committer dates. The firmware itself is not executed by this audit.

```python
"""Reconcile photographic S9R grade proposals using pinned Git objects."""
from collections import Counter
import json
import re
import subprocess
from hashlib import sha256

BASE = "4c855a4330ab3b86da7a35988d92831e57c91373"
SOURCE = "d529546d8d28b5d7b6737e757859489059af29dd"
TARGET = "2ed054042736695f1dce2ded0bd6491611523475"
SHARD = "docs/avcam-map/shards/S9R_residue.json"
STATES = ("UNMAPPED", "LOCATED", "DECOMPILED", "SPEC_READY")
BATCH23 = "5fcef14f"
BATCH23_VECTORS = {
    "E6012": (-235, 0, 190, 45),
    "E7036": (-1601, 0, -171, 1772),
    "E6013": (0, 0, -237, 237),
    "E7038": (-271, 0, 115, 156),
    "E7039": (-587, 0, 378, 209),
    "E6014": (-24, 0, -100, 124),
    "E7040": (0, 0, -1550, 1550),
    "E6015": (0, 0, -116, 116),
}
E2410_CORRECTION = (6, 0, -5, -1)

# Each record contains evidence ID, fixed key, documented true entry, and
# original source and destination grades. The second wrapper move uses E2389.
ROWS = """
2376 63b1e928 - U D
2376 63b1eab0 - U D
2377 639d790a 639d7908 S S
2377 639d79b4 - S S
2378 639752a2 6397529c U D
2380 63979be0 - U D
2381 63b9bd88 - D S
2382 63b9bd48 - D S
2383 63d91ffc - U S
2383 63d9209a 63d92094 U S
2385 63d920d2 63d920cc U S
2385 63d922cc 63d922c8 U S
2386 63d91538 - U S
2386 63ae28e4 63ae28e0 D S
2386 63d9158a - D S
2388 63d908f8 - D S
2389 63d27d0e - U D
2390 63d0e3b2 - D S
2391 63bc8098 - U D
2392 63d27946 - U S
2392 63d27d0e - D S
2394 63763b98 - U S
2394 63763c6e 63763c6c U S
2394 63763caa 63763ca8 U S
2395 63d0e454 - D D
2397 63ba812a 63ba8124 U S
2397 63ba80da 63ba80d8 U S
2398 63dba69e - L D
2401 63d3453c - U D
2402 638ba094 - L D
2403 63db8340 63db833e U S
2404 63d0e010 - D S
2405 63763ce6 63763ce4 U S
2405 63d98528 - U S
2405 63d9853e - U S
2406 63d0e5e4 - D S
2406 63d0e6de - D S
2407 63ba8d24 - D S
2408 638bbf00 - U D
2409 63d982e0 - U S
2409 63d98260 63d9825e U S
2409 63b00342 63b00340 D D
"""
MANUAL = {
    "0x63d0e3b2": ("DECOMPILED", "E2371 booked by 60ca6c9e merge of 357445a5"),
    "0x63d908f8": ("DECOMPILED", "E2287 booking, 910701c9"),
    "0x63dba69e": ("LOCATED", "E2318 prior grade restored by E2362"),
    "0x638ba094": ("LOCATED", "E1939 geometry bridge credit, cited by E2402"),
    "0x63ba8d24": ("DECOMPILED", "E1788 manual booking, d9237c24"),
    "0x63ad04dc": ("SPEC_READY", "E1788 manual booking, d9237c24"),
    "0x63bd99c8": ("SPEC_READY", "E6011 grade and E7036 booked restoration, after E1789"),
    "0x63bd9a64": ("SPEC_READY", "E6011 grade and E7036 booked restoration, after E1789"),
    "0x638e6180": ("DECOMPILED", "E1790 manual booking, 14a1d5e8"),
    "0x638e6278": ("DECOMPILED", "E1790 manual booking, 14a1d5e8"),
}
E2410_KEYS = ("0x63ad04dc", "0x63ba8d24", "0x63bd99c8", "0x63bd9a64", "0x638e6180", "0x638e6278")
SIGNED = "0x63db8372"

def git(*args):
    return subprocess.check_output(("git", *args), text=True)

def shard(ref):
    return json.loads(git("show", f"{ref}:{SHARD}"))

def grade(path, row):
    explicit = row.get("to_state") or row.get("state") or row.get("decode_mode")
    if explicit in STATES:
        return explicit
    if explicit and explicit.startswith("DECOMPILED"):
        return "DECOMPILED"
    if "decompiled-functions" in path or "setting-functions" in path or "-band-functions-" in path:
        return "DECOMPILED"
    if re.search(r"/(?:dag|leaf|linked).*functions|/.*-upgrades-", path):
        return "SPEC_READY"
    if "-located-" in path:
        return "LOCATED"
    return None

def rank(state):
    return STATES.index(state)

def ledger_hits(ref, keys):
    hits = {key: [] for key in keys}
    paths = git("ls-tree", "-r", "--name-only", ref, "docs/avcam-map").splitlines()
    for path in paths:
        if not path.endswith(".jsonl"):
            continue
        for line_num, line in enumerate(git("show", f"{ref}:{path}").splitlines(), 1):
            if not any(key in line.lower() for aliases in keys.values() for key in aliases):
                continue
            row = json.loads(line)
            addresses = {str(row.get(field, "")).lower() for field in ("va", "entry_va", "native_entry", "entry")}
            for key, aliases in keys.items():
                if not addresses.intersection(aliases):
                    continue
                state = grade(path, row)
                if state is None or row.get("shard", "9R") != "9R":
                    continue
                hits[key].append({
                    "path": path, "line": line_num, "grade": state,
                    "va": row.get("va"), "entry_va": row.get("entry_va"),
                    "body_sha256": row.get("body_sha256"), "index_size": row.get("index_size"),
                    "from_state": row.get("from_state"), "roles": row.get("roles"),
                })
    return hits

def tag_states(ref):
    return {row["tag"]: row["state"] for row in shard(ref)["items"]["tags"]}

def vector(counts):
    return tuple(counts[state.lower()] for state in STATES)

def batch23_accounting():
    before = vector(shard(f"{BATCH23}^1")["functions"])
    after = vector(shard(BATCH23)["functions"])
    recorded_delta = tuple(new - old for old, new in zip(before, after))
    authored_sum = tuple(map(sum, zip(*BATCH23_VECTORS.values())))
    assert recorded_delta == authored_sum
    return {
        "merge": git("rev-parse", BATCH23).strip(),
        "authored_vectors": BATCH23_VECTORS,
        "recorded_delta": recorded_delta,
        "e2410_corrected_delta_for_batch23": tuple(
            actual + correction for actual, correction in zip(recorded_delta, E2410_CORRECTION)
        ),
    }

def manual_citations(ref, keys):
    # Collect mentions for human review, including unprefixed native/Thumb keys.
    forms = {key: {form for address in aliases
                   for form in (address[2:], f"{int(address, 16) | 1:08x}")}
             for key, aliases in keys.items()}
    terms = sorted(set().union(*forms.values()))
    pattern = r"(^|[^0-9a-f])(" + "|".join(terms) + r")([^0-9a-f]|$)"
    search = subprocess.run(
        ("git", "grep", "-inE", pattern, ref, "--", "docs/evidence",
         "docs/map/sources", "docs/archives", "docs/avcam-map/shards/S9R_residue.json",
         ":(exclude)docs/evidence/README.md"),
        text=True, capture_output=True,
    )
    if search.returncode not in (0, 1):
        raise RuntimeError(search.stderr)
    results = {key: [] for key in keys}
    for line in search.stdout.splitlines():
        _, path, number, content = line.split(":", 3)
        addresses = set(re.findall(r"(?<![0-9a-f])[0-9a-f]{8}(?![0-9a-f])",
                                   content.lower()))
        for key, aliases in forms.items():
            matching = sorted(addresses & aliases)
            if matching:
                results[key].append({
                    "path": path, "line": int(number), "addresses": matching,
                    "line_sha256": sha256(content.encode()).hexdigest(),
                })
    return results

def main():
    source_notes = shard(SOURCE)["notes"]
    target_notes = shard(TARGET)["notes"]
    notes = {note.split()[0].rstrip(":"): note for note in source_notes
             if isinstance(note, str) and re.match(r"E(?:2378 and E2380|238[0-9]|239\d|240\d|2410):", note)}
    rows = []
    keys = {key: {key} for key in (*E2410_KEYS, SIGNED)}
    grades = dict(zip("ULDS", STATES))
    for evidence, fixed, native, old, new in map(str.split, ROWS.strip().splitlines()):
        key = f"0x{fixed}"
        alias = f"0x{native}" if native != "-" else key
        if evidence not in {"2376", "2377"}:
            assert key in notes[f"E{evidence}"]
        keys[key] = {key, alias}
        rows.append((f"E{evidence}", key, grades[old], grades[new]))
    assert set(notes) == {row[0] for row in rows} - {"E2376", "E2377"}
    ledger = ledger_hits(TARGET, keys)
    deltas = Counter()
    orig_delta = Counter()
    result = []
    previous = {}
    for evidence, key, old, new in rows + [("E2407 follow-up", SIGNED, "SPEC_READY", "SPEC_READY")]:
        current = max([previous.get(key, "UNMAPPED"), old if key not in previous else "UNMAPPED",
                       *(hit["grade"] for hit in ledger[key]),
                       MANUAL.get(key, ("UNMAPPED",))[0]], key=rank)
        if evidence != "E2407 follow-up":
            orig_delta[old] -= 1
            orig_delta[new] += 1
        else:
            assert current == "SPEC_READY"
        effective = max(current, new, key=rank)
        deltas[current] -= 1
        deltas[effective] += 1
        previous[key] = effective
        result.append({
            "evidence": evidence, "key": key, "aliases": sorted(keys[key] - {key}),
            "source": [old, new], "current": current, "proposed": effective,
            "disposition": "hold" if current == effective else "advance",
            "manual_credit": MANUAL.get(key),
        })
    base_counts, source_counts, target_counts = (shard(ref)["functions"] for ref in (BASE, SOURCE, TARGET))
    assert all(orig_delta[state] == source_counts[state.lower()] - base_counts[state.lower()] for state in STATES)
    assert sum(deltas.values()) == 0
    tags = list(map(tag_states, (BASE, SOURCE, TARGET)))
    report = {
        "refs": {"base": BASE, "source": SOURCE, "target": TARGET},
        "ref_dates": {ref: git("show", "-s", "--format=%cI", ref).strip()
                      for ref in (BASE, SOURCE, TARGET)},
        "source_commits": git("log", "--reverse", "--format=%H %cI %s", f"{BASE}..{SOURCE}").splitlines(),
        "baseline_counts": base_counts, "source_counts": source_counts, "target_counts": target_counts,
        "source_note_delta": {state: orig_delta[state] for state in STATES},
        "net_delta": {state: deltas[state] for state in STATES},
        "projected_counts": {state: target_counts[state.lower()] + deltas[state] for state in STATES},
        "rows": result, "ledger": ledger,
        "manual_citation_candidates": manual_citations(TARGET, keys),
        "tag_context": {tag: [snapshot[tag] for snapshot in tags] for tag in
                        ("set_avcon_info", "get_sa_info", "NotifyStillInfo", "PanoramaSweepEnd")},
        "e2410_booked_credit": {key: {"manual": MANUAL[key], "highest_target": max(
            [MANUAL[key][0], *(hit["grade"] for hit in ledger[key])], key=rank)
        } for key in E2410_KEYS},
        "e2410_pending_stack_correction": dict(zip(STATES, E2410_CORRECTION)),
        "e2410_batch23_accounting": batch23_accounting(),
        "source_notes": notes,
        "target_restoration_notes": [note for note in target_notes if isinstance(note, str) and note.startswith(("E6011:", "E7036 and"))],
    }
    assert len(report["source_commits"]) == 18
    assert tuple(deltas[state] for state in STATES) == (-22, -2, -1, 25)
    assert sum(row["disposition"] == "advance" for row in result) == 32
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
```

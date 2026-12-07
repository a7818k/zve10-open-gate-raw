# E2420 — Verified non-code ceiling in the fixed av-cam dashboard

The fixed ILCE-6400 `av-cam.bin` dashboard has an evidence-compatible upper bound of **99.9024834893%**. The baseline `2ed054042736695f1dce2ded0bd6491611523475` and photographic topic `a362fc800b57aea60c28dd7e4ace581e6f8a2177` retain the same inventory. This Git-only audit counts 252 distinct indexed candidates that original evidence identifies as data and explicitly grades LOCATED. The bound assumes every other item reaches SPEC_READY. Other evidence may narrow this upper bound.

## Verified subset

| Evidence | Shard | Fixed keys | Recorded disposition |
| --- | --- | ---: | --- |
| [E3107](3107-avcam-9r-s1-band-unmapped-and-upgrades.md) | 9R | 150 | Thumb LDR/VLDR literal data with exact reader instructions, LOCATED |
| [E5015](5015-avcam-9r-s3-band-v15-exif-ifd-and-bss-upgrades.md) | 9R | 94 | Exact LDR evidence for 92 corrected false starts and two additional literal words, LOCATED |
| [E5010](5010-avcam-s2c-cmp-and-154-real-functions-closure.md) | 2C | 2 | Embedded PIC literal words `0x6390a43c` and `0x63bb52ec`, LOCATED |
| [E7049](7049-avcam-linked-scale-engine-v11-s5-band.md) | 9R | 6 | Non-code numeric and lookup-table data in .rodata, LOCATED |
| **Disjoint total** | | **252** | |

The verifier reads the Git-tracked address lists used by the first three studies and the six E7049 records in [the LOCATED ledger](../avcam-map/linked-v11-located-1.jsonl). It counts the union, normalizes exact addresses and Thumb forms, and follows recorded native aliases transitively in the pinned ledgers. The union has four further recorded alias addresses and six matching ledger records, all LOCATED. Neither the fixed keys nor known aliases have a higher ledger grade. The pinned photographic and upstream references share the same ledgers. The 34 photographic transitions of E2413, E2414 and E2416 are disjoint, including their known aliases. The audit also checks the 289 distinct source keys of E6019 and E7043, a superset of the 228 restored by E2415 and E2417. Their known aliases are disjoint as well. [E2413](2413-avcam-photographic-grade-integration.md), [E2414](2414-avcam-lens-profile-normalization.md), [E2415](2415-avcam-restored-function-ledger-credits.md), [E2416](2416-avcam-parallel-stitch-geometry-query.md), [E2417](2417-avcam-restored-ledger-body-identities.md)

A separate exact-address search of both refs' evidence, archives, map sources and shards found the same documents on both. E5014's earlier higher treatment of 92 candidates is explicitly superseded by E5015. The E5004 serializer reference identifies the containing code and labels the candidate word as data. E5007 records that word within the two LOCATED pseudo-entries. These references add no conflicting current grade. [E5014](5014-avcam-9r-s3-band-unmapped-sweep-and-upgrades.md), [E5015](5015-avcam-9r-s3-band-v15-exif-ifd-and-bss-upgrades.md), [E5004](5004-avcam-s2c-camcore-pages-astra-cc-and-uipc-contracts.md), [E5007](5007-avcam-s2c-staple-cmr-face-astra-and-isp-contracts.md)

## Dashboard consequence

The rules give LOCATED 0.25 credit and weight 58,144 fixed function candidates at 30%. The verified subset therefore leaves a deficit of `30 × 252 × (1 − 0.25) / 58,144`, or **0.0975165107 percentage points**. The verifier checks the fixed non-function key sets in both snapshots, the per-shard aggregate function totals, and the published topic's function movement. The tracked denominator file gives 17 ABI items, 285 commands, 748 tags and 174 MMIO pages alongside the function count. The baseline recomputes to **96.0037664647%** and the photographic snapshot to **96.0665330443%**. The 141 other baseline LOCATED functions fall outside this structural count. [Dashboard implementation](../../tools/research/avcam_dashboard.py), [pinned denominators](../avcam-map/denominators.json), [research map](../AVCAM_RESEARCH_MAP.md)

Both refs have 23 UNMAPPED and 12 DECOMPILED tags. Their current deficit is 0.5574866310 percentage points. Negative reference evidence, including E4018's zero-site sequencer group and E5012's two zero-reference S2C tags, supports holding their individual grades under the evidence reviewed. Positive attributed references on the DECOMPILED rows still leave specific semantic gaps. This audit assigns no structural deficit to those tags. Its conditional calculation gives every tag full credit when isolating the proven function blocker. [E4018](4018-avcam-s2a-zero-site-seq-tags.md), [E5012](5012-avcam-s2c-golfshot-trk-complete-live-closure.md)

The result concerns the existing fixed definition. It does not change the inventories, rubric or any maturity entry.

## Reproduction

Save the Python fence as `verify.py`. Run from the repository root with both pinned snapshots and their history available, Git, and Python 3.9 or later with assertions enabled. The verifier reads only tracked Git objects and uses the Python standard library. The second execution gives an identical receipt.

```sh
python3 -B verify.py > receipt.json
python3 -B verify.py > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

Receipt SHA-256 `d6aa15223318b7ca68b9b641cf13cabf6661a0c6244b2687d8eb63ed8ce7d797`.

## Executable verifier

```python
"""Audit the fixed av-cam upper bound using pinned Git objects only."""
import ast
from collections import Counter, defaultdict
from fractions import Fraction
import json
import re
import subprocess

BASE = "2ed054042736695f1dce2ded0bd6491611523475"
TOPIC = "a362fc800b57aea60c28dd7e4ace581e6f8a2177"
ROOT = "docs/avcam-map/"
DENOMINATORS = ROOT + "denominators.json"
E2415 = "docs/evidence/2415-avcam-restored-function-ledger-credits.md"
STATES = ("UNMAPPED", "LOCATED", "DECOMPILED", "SPEC_READY")
MATURITY = dict(zip(STATES, (0, Fraction(1, 4), Fraction(3, 5), 1)))
WEIGHTS = {"abi": 15, "commands": 20, "tags": 15, "functions": 30, "mmio": 20}
ALIAS_FIELDS = ("va", "entry_va", "start_va", "index_va", "func_va", "function_va",
                "native_entry", "entry", "true_entry", "aligned_va")
RESTORATION = {
    "e9f503187d11af2259f1f72203b4edfcfc921e7c": ("s4-band-upgrades-8.jsonl",),
    "76aa9853f08b00867669012d65ee1dfcf7694018": (
        "linked-v9-upgrades-1.jsonl", "linked-v9-functions-1.jsonl", "linked-v9-decompiled-functions-1.jsonl",
    ),
}


def git(*args):
    return subprocess.check_output(("git", *args), text=True)


def blob(ref, path):
    return git("show", f"{ref}:{path}")


def paths(ref, prefix):
    return git("ls-tree", "-r", "--name-only", ref, prefix).splitlines()


def literal(source, name):
    for node in ast.parse(source).body:
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", None) == name:
            return ast.literal_eval(node.value)
        if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == [name]:
            return ast.literal_eval(node.value)
    raise AssertionError(name)


def addr(value):
    if isinstance(value, str) and re.fullmatch(r"0x[0-9a-f]{8}", value, re.I):
        return int(value, 16) & ~1
    if type(value) is int and 0x635C6000 <= value < 0x64600000:
        return value & ~1
    return None


def aliases(row):
    lookups = [row.get(k) for k in ALIAS_FIELDS]
    witness = row.get("entry_witness")
    if isinstance(witness, dict):
        lookups.append(witness.get("split_pre_prologue_body"))
    return {parsed for value in lookups if (parsed := addr(value)) is not None}


def ledger(ref, path):
    return [json.loads(line) for line in blob(ref, path).splitlines() if line]


def connected(neighbors, initial):
    todo, seen = list(initial), set(initial)
    while todo:
        fresh = neighbors[todo.pop()] - seen
        seen.update(fresh)
        todo.extend(fresh)
    return seen


def grade(path, row):
    value = row.get("to_state") or row.get("state") or row.get("decode_mode")
    if value in STATES:
        return value
    if isinstance(value, str) and value.startswith("DECOMPILED"):
        return "DECOMPILED"
    if "decompiled-functions" in path or "setting-functions" in path:
        return "DECOMPILED"
    if "upgrades-" in path or re.search(r"/(?:dag|leaf|linked).*functions", path):
        return "SPEC_READY"
    return None


def snapshot(ref, denominators):
    counts = {kind: Counter() for kind in WEIGHTS}
    sets = {kind: set() for kind in WEIGHTS if kind != "functions"}
    for path in paths(ref, ROOT + "shards"):
        shard = json.loads(blob(ref, path))
        functions = shard["functions"]
        assert sum(functions[state.lower()] for state in STATES) == functions["total"]
        for state in STATES:
            counts["functions"][state] += functions[state.lower()]
        for kind, field in (("abi", "id"), ("commands", "id"), ("tags", "tag"), ("mmio", "page")):
            for row in shard["items"][kind]:
                key = int(row[field], 0) if kind == "mmio" else row[field]
                assert key not in sets[kind]
                sets[kind].add(key)
                counts[kind][row["state"]] += 1
    for kind, keys in sets.items():
        expected = {int(key, 0) for key in denominators[kind]} if kind == "mmio" else set(denominators[kind])
        assert keys == expected, kind
    assert sum(counts["functions"].values()) == denominators["function_count"] == 58144
    assert all(c.keys() <= set(STATES) for c in counts.values())
    overall = sum(weight * sum(MATURITY[s] * n for s, n in counts[kind].items())
                  / Fraction(sum(counts[kind].values())) for kind, weight in WEIGHTS.items())
    return counts, overall


def main():
    if not __debug__:
        raise RuntimeError("Assertions must be enabled")
    subprocess.check_call(("git", "merge-base", "--is-ancestor", BASE, TOPIC))
    assert blob(BASE, DENOMINATORS) == blob(TOPIC, DENOMINATORS)
    denominators = json.loads(blob(BASE, DENOMINATORS))
    assert denominators["meta"]["image_sha256"] == (
        "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
    )
    cohorts = {}
    fixtures = {
        "E3107": ("tests/test_avcam_s9r_s1_band_unmapped_and_upgrades.py", "S1_LITERAL_POOLS", 150),
        "E5015": ("tests/test_avcam_s9r_s3_band_v15_exif_ifd_upgrades.py", "PROVEN_LITERAL_POOL_LDR_PAIRS_94", 94),
        "E5010": ("tests/test_avcam_s2c_cmp_and_final_functions_closure.py", "S2C_PSEUDO_LITERAL_POOLS_2", 2),
    }
    for evidence, (path, name, size) in fixtures.items():
        entries = literal(blob(BASE, path), name)
        keys = {item[0] if isinstance(item, tuple) else item for item in entries}
        assert len(entries) == len(keys) == size
        cohorts[evidence] = keys
    rodata = ledger(BASE, ROOT + "linked-v11-located-1.jsonl")
    assert len(rodata) == 6 and all(row["state"] == "LOCATED" and
                                  row["decode_mode"] == "LOCATED_NON_CODE_RODATA_TABLE" for row in rodata)
    cohorts["E7049"] = {addr(row["va"]) for row in rodata}
    candidates = set.union(*cohorts.values())
    assert len(candidates) == sum(map(len, cohorts.values())) == 252

    # Topic changes only the shard aggregate. Inspect all pinned ledger schemas once.
    assert git("diff", "--name-only", BASE, TOPIC, "--", ROOT).splitlines() == [
        ROOT + "shards/S9R_residue.json"
    ]
    rows, neighbors = [], defaultdict(set)
    for path in paths(BASE, ROOT):
        if not path.endswith(".jsonl"):
            continue
        for line, row in enumerate(ledger(BASE, path), 1):
            keys = aliases(row)
            if not keys:
                continue
            for key in keys:
                neighbors[key].update(keys)
            rows.append((path, line, keys, grade(path, row)))
    known = connected(neighbors, candidates)
    hits = [{"path": p, "line": line, "grade": state}
            for p, line, keys, state in rows if keys & known]
    assert len(hits) == 6 and all(hit["grade"] == "LOCATED" for hit in hits), hits

    # Check all authored restoration rows, a superset of the 228 booked ones.
    paper = blob(TOPIC, E2415).split("```python\n", 1)[1].split("\n```", 1)[0]
    photo = literal(paper, "PHOTO_33")
    assert len(photo) == 33 and "0x6383144c" in photo
    photo["0x638bcb38"] = []
    photo_keys = {addr(ref) for k, entries in photo.items() for ref in (k, *entries)}
    restoration_keys, restoration_aliases = set(), set()
    for ref, files in RESTORATION.items():
        for filename in files:
            path = ROOT + filename
            assert blob(BASE, path) == blob(ref, path)
            for row in ledger(ref, path):
                restoration_keys.add(addr(row["va"]))
                restoration_aliases.update(aliases(row))
    assert len(restoration_keys) == 289
    assert not known & connected(neighbors, photo_keys | restoration_aliases)

    base_counts, base_score = snapshot(BASE, denominators)
    topic_counts, topic_score = snapshot(TOPIC, denominators)
    assert base_counts["tags"] == {"UNMAPPED": 23, "DECOMPILED": 12, "SPEC_READY": 713}
    assert topic_counts["tags"] == base_counts["tags"]
    assert tuple(topic_counts["functions"][s] - base_counts["functions"][s] for s in STATES) == (
        -51, -3, -171, 225,
    )
    deficit = Fraction(30 * len(candidates), denominators["function_count"]) * Fraction(3, 4)
    report = {
        "base": BASE, "topic": TOPIC,
        "denominators": {kind: sum(counts.values()) for kind, counts in base_counts.items()},
        "base_counts": base_counts, "topic_counts": topic_counts,
        "base_percent": f"{float(base_score):.10f}", "topic_percent": f"{float(topic_score):.10f}",
        "cohorts": {name: [hex(key) for key in sorted(keys)] for name, keys in cohorts.items()},
        "known_candidate_aliases_beyond_fixed_keys": sorted(hex(key) for key in known - candidates),
        "candidate_ledger_hits": hits,
        "photo_transition_keys_checked": len(photo),
        "restoration_source_keys_checked": len(restoration_keys),
        "higher_grade_or_topic_conflicts": 0,
        "non_code_deficit_percentage_points": f"{float(deficit):.10f}",
        "conditional_upper_bound_percent": f"{float(100 - deficit):.10f}",
    }
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
```

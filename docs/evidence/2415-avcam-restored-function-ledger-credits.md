# E2415 — S9R first-parent function accounting

The first-parent history from `4c855a4330ab3b86da7a35988d92831e57c91373` (batch 22, November 30, 2026) through `2ed054042736695f1dce2ded0bd6491611523475` (batch 36, December 2, 2026) preserves the E6019 and E7043 per-key ledgers while omitting both authored counter contributions. The Git-only audit isolates 199 exact DECOMPILED → SPEC_READY credits for restoration. The proposed delta is `(0, 0, −199, +199)` in UNMAPPED, LOCATED, DECOMPILED, SPEC_READY order. That moves the published `(1268, 391, 12491, 42632)` to `(1268, 391, 12292, 42831)`, with the 56,782-row inventory preserved.

| Evidence | Authored delta | Disjoint restoration | Holds |
| --- | --- | --- | --- |
| E6019 | `(0, 0, −42, +42)` | 37 DECOMPILED → SPEC_READY | Four unresolved prose citations and one body identity disagreement |
| E7043 | `(−78, 0, −108, +186)` | 162 DECOMPILED → SPEC_READY | 20 later credited exact keys, 37 possible earlier credits, 28 single-source identities |

[E2417](2417-avcam-restored-ledger-body-identities.md) resolves the 28 single-source identities and the one differing hash convention listed above. Its 29 additional entries are disjoint from the 199 counted here.

## First-parent proof

E6019's `e9f503187d11af2259f1f72203b4edfcfc921e7c` merged in batch 24 at `47d760e0`. That snapshot moves 509 credits from DECOMPILED to SPEC_READY, exactly E7042's authored contribution. E7043's `76aa9853f08b00867669012d65ee1dfcf7694018` merged in batch 25 at `c461ff74`. That snapshot moves `(−147, 0, −103, +250)`, exactly E6021's authored contribution. All four candidate ledgers remain byte-identical across the authored, merge and target refs.

The checker compares all 23 first-parent snapshots from batch 23 through the target. For every nonzero counter movement it derives each named component from that component's authored commit and first parent, verifies that the authored commit is an ancestor of the receiving snapshot, and asserts the exact component sum. Batch 28's `(−181, +244, −1320, +1257)` is accounted for by its twelve named components. Batch 29 includes E7047's originally omitted `(−10, 0, −457, +467)`. Batches 30 and 31 account for all remaining first-parent changes. The published vectors leave no residual that could represent a separate restoration of E6019 or E7043.

## Key identity and holds

The accepted records pair a DECOMPILED prior row and a SPEC_READY authored row with the same exact indexed address, recorded native-alias set, indexed size and body SHA-256. The checker resolves the transitive aliases carried by both cohorts and target function ledgers. It excludes alternate keys, independently booked later rows, and cites the two exact later reclassification rosters from E3107 and E5015 without executing their tests. The 33-key E2413/E2414 topic roster has zero exact or recorded alias intersections with either cohort. The separately retained E2412 key `0x63d0e454` also has no intersection. The audit includes no photographic promotion or historical E2410 adjustment.

E7043 has 20 exact UNMAPPED-source keys with later DECOMPILED → SPEC_READY rows. Any accounting for their prerequisite grades requires a separate chain audit. A further 37 E7043 keys and four E6019 keys have prior-ledger or textual citations that this conservative audit leaves unresolved. The remaining 28 E7043 UNMAPPED → DECOMPILED keys have one body identity in Git. Their supplementary `(−28, 0, +28, 0)` remains pending independent fixed-index and body authentication and manual-credit review. E6019 key `0x63bcd84c` has the same 94-byte indexed size in both ledgers but a conflicting body digest (`af9bfcb5…` versus `e601aecf…`). It needs a separately authenticated native entry and byte extent before counting.

The receipt gives the exact 199 restoration keys, source lines and digests, the complete hold roster, and the 23 first-parent snapshots. The checker uses only Git and the Python standard library. It establishes recorded identity and accounting against the pinned objects. Aggregate-only manual attributions without a recoverable per-key citation remain outside the audit. It performs no firmware read or replay.

Stock authentication used the ordered, reachable Thumb instructions for each credited body. Concatenating their original instruction bytes in address order reproduced all 199 ledger SHA-256 values and instruction counts on two ILCE-6400 v2.00 extractions. The raw indexed span includes literal data or padding for some entries and has a different hash definition. The separate E2416 geometry key has no exact or recorded-alias overlap with these cohorts.

## Reproduction

Save the first Python fence as `audit.py` and the second as `check_stock.py`. Run from the repository root with the listed Git commits available. The first step needs only Git and the Python standard library. The second uses Capstone 5.0.7, the corrected index and an original ILCE-6400 2.00 image. Run it once per extraction. The output must match for both.

```sh
python -B audit.py > receipt.json
PYTHONPATH=. python -B check_stock.py receipt.json "$IMAGE" "$INDEX"
```

The Git receipt has SHA-256 `390ae1180f7a527ee717fe6d201d3c472cb1be1195a4288c8901465fd67d447e`. The stock check compares digests without executing firmware.

```python
"""Reconcile published S9R grade ledgers and first-parent accounting using Git."""
import ast
from collections import Counter, defaultdict
from functools import lru_cache
import json
import re
import subprocess

ROOT = "docs/avcam-map/"
SHARD = ROOT + "shards/S9R_residue.json"
START = "4c855a4330ab3b86da7a35988d92831e57c91373"
TARGET = "2ed054042736695f1dce2ded0bd6491611523475"
STATES = ("UNMAPPED", "LOCATED", "DECOMPILED", "SPEC_READY")
TOPICS = {
    "E6019": ("e9f503187d11af2259f1f72203b4edfcfc921e7c", "47d760e0",
              ("s4-band-upgrades-8.jsonl",), (0, 0, -42, 42)),
    "E7043": ("76aa9853f08b00867669012d65ee1dfcf7694018", "c461ff74",
              ("linked-v9-upgrades-1.jsonl", "linked-v9-functions-1.jsonl",
               "linked-v9-decompiled-functions-1.jsonl"), (-78, 0, -108, 186)),
}
# Components of each published first-parent change, in U/L/D/S order.
BOOKED = {
    "5fcef14f": {"E6012": (-235,0,190,45), "E7036": (-1601,0,-171,1772),
                 "E6013": (0,0,-237,237), "E7038": (-271,0,115,156),
                 "E7039": (-587,0,378,209), "E6014": (-24,0,-100,124),
                 "E7040": (0,0,-1550,1550), "E6015": (0,0,-116,116)},
    "43389d96": {"E6016": (0,0,-220,220), "E6017": (0,0,-89,89), "E6018": (0,0,-58,58)},
    "47d760e0": {"E7042": (0,0,-509,509)},
    "c461ff74": {"E6021": (-147,0,-103,250)},
    "eb5b02ff": {
        "E6022": (-13,0,-149,162), "E6023": (0,0,-203,203), "E3107": (-161,150,0,11),
        "E6024": (0,0,-40,40), "E5015": (-7,94,-175,88), "E3108": (0,0,-225,225),
        "E5016": (0,0,-162,162), "E3109": (0,0,-62,62), "E6025": (0,0,-38,38),
        "E3110": (0,0,-66,66), "E5017": (0,0,-57,57), "E3111": (0,0,-143,143),
    },
    "98d0fdf1": {
        "E7047": (-10,0,-457,467), "E6026": (0,0,-131,131), "E5018": (0,0,-47,47),
        "E3112": (0,0,-50,50), "E6027": (0,0,-38,38),
    },
    "5aafdd87": {
        "E6028": (0,0,-25,25), "E5019": (0,0,-52,52),
        "E3113": (0,0,-271,271), "E7049": (-6,6,-427,427),
    },
    "0c505925": {"E5020": (0,0,-28,28), "E6029": (0,0,-23,23)},
}

AUTHORED_REFS = {
    'E3107': 'b0f81fd40a89e16746a11d798d8fb8162bd450c3',
    'E3108': 'c038ea83b92a1eb740fdc6a53855a263409321fc',
    'E3109': 'dde504c2e80aa743d24351764e50d55ec2c8f980',
    'E3110': '8d7c6c33913aa936b94c6881613e4019e3b7d233',
    'E3111': '606d1cf4b2b7572c9740c482bb4b13c0660942b4',
    'E3112': '26fbd503eaf1262f00af104c2ea2bd56e95aa4eb',
    'E3113': 'ed693d3788606ee4470fd5ccb3d9ec195529d3a1',
    'E5015': 'e5f549f615d8c7e2e085693b4cc8e0654689b4f5',
    'E5016': 'ec4195bf2e4479077a7ce2deceb1bce145537f0d',
    'E5017': '32f1c13641c3efc1b5fe72dfd0aa838569ba71f0',
    'E5018': '3b93cdfd549bfb811b4229974929102bfe577fec',
    'E5019': 'c497fcaeb6509825e0ef78665916c0e75217236d',
    'E5020': 'cfe088d46edbb65c5fe6ecce7c4e842257a6ec66',
    'E6012': '7ad203df98e1805754306daf1213616e69576398',
    'E6013': '95701f2bbeef89c0ee9840a3943fdffaccf71008',
    'E6014': 'b7248d2fecdea4460c7b136c1166be40846a2c12',
    'E6015': '2140150d993fefa63dc060d7b900c901828acf88',
    'E6016': '5c4a6986c360441ab1f0d1cf8a5afad8bec346e8',
    'E6017': '2501f4f72457c7289cd065383fa8c30b0980b74f',
    'E6018': '0278ec08a53d3eba19620601737c947ae186c9cc',
    'E6021': '0a6200f1c016f39f85625c29d23a6f828efa6633',
    'E6022': '4a0736d32edba699b776215e2bdd9de13362c161',
    'E6023': '7e3d12645d3eca2179ac2c076646a6c6c1c8b177',
    'E6024': '80f315c6e97bcec53c09b90e70d2b03098e86fbe',
    'E6025': '5500c55b58f535173fff3e257ae041881e575a41',
    'E6026': '1b024051225d2ceee71bbb4d0b75f63e49e271d7',
    'E6027': '2eed8a89a206b2699d7c10d42277ab0258177bd5',
    'E6028': 'e8225835d89c0e6a532fc58e65a5c8ae6c2db190',
    'E6029': 'dcf55dd23ce5cd102bda4a1e85fe4612fdd4c6e2',
    'E7036': '9cab417dc58f923388e87d62687f8f3c8ff0ec91',
    'E7038': '5d2b750d423c0d6b082896defb4a3d083c5d2cef',
    'E7039': '6ae969114537d8ccd9506f7c1b1ae8ca7da32cfa',
    'E7040': 'f7e7fb393f8096d560ce7bec324c31811a40a9d8',
    'E7042': 'ae308a8690876ad5da028e92168367695f304035',
    'E7047': '5437272fccd4fd89ed6cb2f045fc0a08ee820271',
    'E7049': '6097217fa83c7c97b79152c8503d8d923e86a53c',
}
PHOTO_33 = {
    '0x639752a2': ['0x6397529c'],
    '0x63979be0': [],
    '0x63b9bd88': [],
    '0x63b9bd48': [],
    '0x63d91ffc': [],
    '0x63d9209a': ['0x63d92094'],
    '0x63d920d2': ['0x63d920cc'],
    '0x63d922cc': ['0x63d922c8'],
    '0x63d91538': [],
    '0x63d9158a': [],
    '0x63d908f8': [],
    '0x63d0e3b2': [],
    '0x63bc8098': [],
    '0x63d27946': [],
    '0x63763b98': [],
    '0x63763c6e': ['0x63763c6c'],
    '0x63763caa': ['0x63763ca8'],
    '0x63ba812a': ['0x63ba8124'],
    '0x63ba80da': ['0x63ba80d8'],
    '0x63dba69e': [],
    '0x63d3453c': [],
    '0x638ba094': [],
    '0x63db8340': ['0x63db833e'],
    '0x63763ce6': ['0x63763ce4'],
    '0x63d98528': [],
    '0x63d9853e': [],
    '0x63d0e5e4': [],
    '0x63d0e6de': [],
    '0x63ba8d24': [],
    '0x638bbf00': [],
    '0x63d982e0': [],
    '0x63d98260': ['0x63d9825e'],
    '0x6383144c': [],
}

def git(*args):
    return subprocess.check_output(("git", *args), text=True)

def vector(values):
    return tuple(values.get(state, 0) for state in STATES)

def add(*vectors):
    return tuple(sum(values) for values in zip((0,0,0,0), *vectors))

def sub(new, old):
    return tuple(a-b for a,b in zip(new,old))

@lru_cache(maxsize=None)
def counts(ref):
    block = json.loads(git("show", f"{ref}:{SHARD}"))["functions"]
    values = tuple(block[state.lower()] for state in STATES)
    assert sum(values) == block["total"] == 56782
    return values

@lru_cache(maxsize=None)
def paths(ref):
    return set(git("ls-tree", "-r", "--name-only", ref, ROOT).splitlines())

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

def address(raw):
    return int(raw, 16) & ~1 if isinstance(raw, str) and re.fullmatch(r"0x[0-9a-f]{8}", raw, re.I) else None

@lru_cache(maxsize=None)
def rows(ref, path):
    result = []
    for line, text in enumerate(git("show", f"{ref}:{path}").splitlines(), 1):
        row = json.loads(text)
        key = address(row.get("va"))
        state = grade(path, row)
        if key is None or state is None:
            continue
        aliases = {key}
        for field in ("entry_va", "native_entry", "entry", "true_entry", "function_va", "index_va", "aligned_va"):
            alias = address(row.get(field))
            if alias is not None:
                aliases.add(alias)
        split_body = address(row.get("entry_witness", {}).get("split_pre_prologue_body"))
        if split_body is not None:
            aliases.add(split_body)
        result.append((key, aliases, {
            "path": path, "line": line, "key": hex(key),
            "aliases": sorted(hex(alias) for alias in aliases - {key}),
            "from": row.get("from_state"), "grade": state,
            "body_sha256": row.get("body_sha256"), "index_size": row.get("index_size"),
            "shard": row.get("shard"),
        }))
    return result

def records(ref, selected):
    for path in sorted(selected):
        yield from rows(ref, path)

def manual_hits(keys):
    paths_ = git("ls-tree", "-r", "--name-only", TARGET, "docs/evidence",
                 "docs/map/sources", "docs/archives").splitlines()
    exclusions = (
        "docs/evidence/README.md",
        "docs/evidence/7043-avcam-linked-scale-engine-v9-dual-pool-rtti.md",
        "docs/evidence/6019-avcam-9r-s4-band-7bin-dmm-wide48-upgrades.md",
    )
    selected = [path for path in paths_ if path.endswith((".md", ".toml")) and path not in exclusions]
    request = "".join(f"{TARGET}:{path}\n" for path in selected).encode()
    blobs = subprocess.run(("git", "cat-file", "--batch"), input=request,
                           stdout=subprocess.PIPE, check=True).stdout
    number = re.compile(rb"(?<![0-9a-f])[0-9a-f]{8}(?![0-9a-f])", re.I)
    results = defaultdict(list)
    offset = 0
    for path in selected:
        end = blobs.index(b"\n", offset)
        _, blob_type, size = blobs[offset:end].split()
        assert blob_type == b"blob"
        begin = end + 1
        finish = begin + int(size)
        content = blobs[begin:finish]
        offset = finish + 1
        for match in number.finditer(content):
            key = int(match[0], 16)
            if key in keys:
                results[key].append((path, content.count(b"\n", 0, match.start()) + 1))
    assert offset == len(blobs)
    return results


def reclassified_addresses():
    result = {}
    fixtures = {
        "E3107": ("tests/test_avcam_s9r_s1_band_unmapped_and_upgrades.py", "S1_LITERAL_POOLS", 150),
        "E5015": ("tests/test_avcam_s9r_s3_band_v15_exif_ifd_upgrades.py", "PROVEN_LITERAL_POOL_LDR_PAIRS_94", 94),
    }
    for evidence, (path, name, count) in fixtures.items():
        tree = ast.parse(git("show", f"{TARGET}:{path}"))
        literal = next(node.value for node in tree.body
                       if isinstance(node, ast.AnnAssign) and node.target.id == name)
        keys = {item[0] for item in ast.literal_eval(literal)}
        assert len(keys) == count
        result[evidence] = keys
    return result

def main():
    first = git("rev-list", "--first-parent", "--reverse", f"{START}..{TARGET}").splitlines()
    trajectory = []
    previous = START
    for commit in first:
        change = sub(counts(commit), counts(previous))
        contributors = BOOKED.get(commit[:8], {})
        assert change == add(*contributors.values()), (commit, change)
        for evidence, vector_ in contributors.items():
            authored_ref = AUTHORED_REFS[evidence]
            assert sub(counts(authored_ref), counts(f"{authored_ref}^1")) == vector_, evidence
            subprocess.check_call(("git", "merge-base", "--is-ancestor", authored_ref, commit))
        trajectory.append({"ref": commit, "counts": counts(commit), "delta": change,
                           "booked_components": contributors})
        previous = commit

    # Restrict ledger schemas to known function-grade rows, excluding tag consumers.
    ledgers = {path for path in paths(TARGET)
               if re.search(r"(?:functions|upgrades|located)(?:-\d+)?\.jsonl$", path)}
    candidate_paths = {ROOT + path for _,_,files,_ in TOPICS.values() for path in files}
    cohort = {}
    alias_to_keys = defaultdict(set)
    authored = {}
    for evidence, (commit, merge, files, claimed) in TOPICS.items():
        assert sub(counts(commit), counts(f"{commit}^1")) == claimed
        subprocess.check_call(("git", "merge-base", "--is-ancestor", commit, merge))
        topic_paths = {ROOT + path for path in files}
        movements = Counter()
        for path in sorted(topic_paths):
            assert git("rev-parse", f"{commit}:{path}") == git("rev-parse", f"{merge}:{path}") == git("rev-parse", f"{TARGET}:{path}")
        for key, aliases, row in records(TARGET, topic_paths):
            assert key not in cohort and row["shard"] == "9R"
            cohort[key] = {"evidence": evidence, "row": row}
            for alias in aliases:
                alias_to_keys[alias].add(key)
            movements[row["from"]] -= 1
            movements[row["grade"]] += 1
        assert vector(movements) == claimed
        authored[evidence] = {"commit": commit, "merge": git("rev-parse", merge).strip(), "delta": claimed}

    other_rows = defaultdict(list)
    connected = defaultdict(set)
    other_records = list(records(TARGET, ledgers - candidate_paths))
    for _, aliases, _ in other_records:
        for alias in aliases:
            connected[alias].update(aliases)
    for candidate in cohort:
        aliases = {alias for alias, keys in alias_to_keys.items() if candidate in keys}
        frontier = set(aliases)
        while frontier:
            current = frontier.pop()
            new = connected[current] - aliases
            frontier.update(new)
            aliases.update(new)
        cohort[candidate]["resolved_aliases"] = sorted(hex(alias) for alias in aliases - {candidate})
        for alias in aliases:
            alias_to_keys[alias].add(candidate)
    for key, aliases, row in other_records:
        coincident = set().union(*(alias_to_keys[alias] for alias in aliases))
        for candidate in coincident:
            other_rows[candidate].append(row)

    known_aliases = {alias for alias, candidates in alias_to_keys.items() if candidates}
    manual = manual_hits(known_aliases | {key | 1 for key in known_aliases})
    changed_paths = {evidence: set(git("diff", "--name-only", f"{topic[0]}^1", TARGET, "--", ROOT).splitlines())
                     for evidence, topic in TOPICS.items()}
    classifications = reclassified_addresses()
    photo_aliases = {address(alias): key for key, values in PHOTO_33.items() for alias in (key, *values)}
    photo_overlap = []
    retained_e2412_aliases = sorted(hex(alias) for alias, candidates in alias_to_keys.items() if alias == 0x63d0e454 and candidates)
    diagnostics = defaultdict(Counter)
    accepted = defaultdict(Counter)
    single_source = defaultdict(Counter)
    for key, candidate in sorted(cohort.items()):
        row = candidate["row"]
        evidence = candidate["evidence"]
        source_commit = TOPICS[evidence][0]
        before_paths = paths(f"{source_commit}^1")
        prior = [other for other in other_rows[key] if other["path"] in before_paths
                 and (other["path"] not in changed_paths[evidence]
                      or any(old == other for _, _, old in rows(f"{source_commit}^1", other["path"])))]
        later = [other for other in other_rows[key] if other not in prior]
        aliases = {key, *(address(alias) for alias in candidate["resolved_aliases"])}
        citations = sorted({hit for alias in aliases for thumb in (alias, alias | 1) for hit in manual[thumb]})
        overlaps = sorted({photo_aliases[alias] for alias in aliases if alias in photo_aliases})
        reclassified = sorted(evidence for evidence, addresses in classifications.items()
                              if aliases & addresses)
        identities = [other for other in prior if other["grade"] == "DECOMPILED" and
                      all(other[field] == row[field] for field in ("key", "aliases", "index_size", "body_sha256"))]
        if overlaps:
            photo_overlap.append({"cohort_key": hex(key), "topic_keys": overlaps})
            decision = "photo_topic_overlap"
        elif reclassified:
            decision = "later_reclassification"
        elif any(len(alias_to_keys[alias]) != 1 for alias in aliases):
            decision = "candidate_alias_overlap"
        elif any(other["key"] != row["key"] for other in other_rows[key]):
            decision = "alternate_ledger_key"
        elif later:
            decision = "later_ledger_overlap"
        elif row["from"] == "DECOMPILED" and any(other["grade"] == "SPEC_READY" for other in prior):
            decision = "prior_spec_ready"
        elif row["from"] == "DECOMPILED" and not any(other["grade"] == "DECOMPILED" for other in prior):
            decision = "unresolved_prior_decompiled"
        elif row["from"] == "DECOMPILED" and not identities:
            decision = "identity_disagreement"
        elif citations or (row["from"] == "UNMAPPED" and prior):
            decision = "possible_prior_credit"
        elif row["from"] == "UNMAPPED":
            decision = "single_source_hold"
            single_source[evidence][row["from"]] -= 1
            single_source[evidence][row["grade"]] += 1
        else:
            decision = "restore"
            accepted[evidence][row["from"]] -= 1
            accepted[evidence][row["grade"]] += 1
        candidate.update(decision=decision, prior_rows=prior, later_rows=later,
                         manual_candidates=citations, reclassification=reclassified,
                         prior_identity_matches=identities)
        diagnostics[evidence][decision] += 1

    conservative = add(*(vector(bucket) for bucket in accepted.values()))
    report = {
        "target": TARGET, "state_order": STATES, "first_parent": trajectory,
        "dropped_topics": authored, "cohort": cohort, "summary": diagnostics,
        "booked_authored_refs": AUTHORED_REFS,
        "photo_topic_roster": PHOTO_33, "photo_topic_overlap": photo_overlap,
        "retained_e2412_overlap": retained_e2412_aliases,
        "lower_bound_delta_by_cohort": {evidence: vector(bucket) for evidence, bucket in accepted.items()},
        "single_source_hold_delta_by_cohort": {evidence: vector(bucket) for evidence, bucket in single_source.items()},
        "source_counts": counts(TARGET),
        "lower_bound_delta": conservative, "projected_counts": add(counts(TARGET), conservative),
    }
    assert len(first) == 23 and len(PHOTO_33) == 33 and not photo_overlap and not retained_e2412_aliases
    assert conservative == (0, 0, -199, 199)
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    main()
```

```python
"""Check the E2415 roster against original instruction bytes without guest execution."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research.avcam_linked_v2_specs import decode_local_cfg_v2


def check(receipt_path, image_path, index_path):
    audit = json.loads(Path(receipt_path).read_text())
    image = Path(image_path).read_bytes()
    index = Path(index_path).resolve()
    assert sha256(image).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
    assert sha256(index.read_bytes()).hexdigest() == "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
    with sqlite3.connect(index.as_uri() + "?mode=ro", uri=True) as db:
        sizes = dict(db.execute("SELECT va, size FROM function"))
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    decoder.detail = True
    ledgers = {}
    counts = Counter()
    for candidate in audit["cohort"].values():
        if candidate["decision"] != "restore":
            continue
        row = candidate["row"]
        filename = row["path"]
        if filename not in ledgers:
            content = subprocess.check_output(["git", "show", audit["target"] + ":" + filename])
            ledgers[filename] = content.splitlines()
        original = json.loads(ledgers[filename][row["line"] - 1])
        key = int(row["key"], 16)
        entry = int(original.get("entry_va", original["va"]), 16)
        size = sizes[key]
        assert original["va"] == row["key"] and size == row["index_size"] == original["index_size"]
        decoded = decode_local_cfg_v2(image, decoder, entry, key + size, max_insns=2800)
        assert decoded and len(decoded[0]) == original["body_insns"]
        digest = sha256()
        for pc in sorted(decoded[0]):
            offset = pc - 0x635c6000
            insn = next(decoder.disasm(image[offset:offset+4], pc))
            digest.update(insn.bytes)
        assert digest.hexdigest() == row["body_sha256"] == original["body_sha256"]
        counts[candidate["evidence"]] += 1
    assert counts == {"E6019": 37, "E7043": 162}
    print(json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    check(*sys.argv[1:])
```

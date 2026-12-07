# E2410 — Pending photographic function credit reconciliation

Historical accounting at base `4c855a43`. Upstream subsequently merged E7036 and included its E6011 restoration. At `2ed05404`, E2413 applies only the photographic entries that still advance and leaves the six historical overlaps outside its delta.

Six S9R function keys already carry manual grades in upstream `4c855a43`. The pending stack through PR #856 treats them as UNMAPPED when adding or restoring earlier results. This audit follows the exact keys, their authored shard-counter changes, and the inherited ledger rows. It adds no function or tag grade and changes no counters on the current branch or upstream base.

| Exact fixed key | Booked grade | Pending treatment | Correct transition when integrating |
| --- | --- | --- | --- |
| `0x63ad04dc` | SPEC_READY, E1788 | E7036 UNMAPPED → SPEC_READY | Retain SPEC_READY |
| `0x63ba8d24` | DECOMPILED, E1788 | E7036 UNMAPPED → DECOMPILED | Retain the independently established grade. The E7036 row adds no maturity. |
| `0x63bd99c8` | DECOMPILED, E1789 | E6011 restoration UNMAPPED → SPEC_READY | DECOMPILED → SPEC_READY |
| `0x63bd9a64` | DECOMPILED, E1789 | E6011 restoration UNMAPPED → SPEC_READY | DECOMPILED → SPEC_READY |
| `0x638e6180` | DECOMPILED, E1790 | E7036 UNMAPPED → DECOMPILED | Retain DECOMPILED |
| `0x638e6278` | DECOMPILED, E1790 | E7036 UNMAPPED → SPEC_READY | DECOMPILED → SPEC_READY |

[E1788](1788-avcam-color-lut-and-gamma-inverse.md) names the LUT packer and inverse gamma routine. Its booking commit `d9237c24` adds one DECOMPILED and one SPEC_READY. [E1789](1789-avcam-apsc-and-frame-size-crop.md) names both framing checkers. Booking commit `4e7480b1` adds two DECOMPILED. [E1790](1790-avcam-main-yc-jpeg-request.md) names the two JPEG request selectors. Booking commit `14a1d5e8` adds two DECOMPILED. In each booking, UNMAPPED falls by two. All three commits are ancestors of upstream through merge #207 at `0c8a89cf`.

[E2407](2407-avcam-photometric-table-arithmetic.md) separately advances the inverse gamma routine to SPEC_READY on this topic. Its verified return domain supplies the additional grade.

PR #843 at `9cab417d` first adds the four E1788/E1790 JSONL rows. PRs #847, #851, #853 and #856 inherit both containing files byte for byte. The v7 file authored by #856 contains none of the six exact keys or matching native entries. The E7036 record supplies the v5 accounting. [E7036 at the pinned PR commit](https://github.com/ivica00/bionz-x-research/blob/9cab417dc58f923388e87d62687f8f3c8ff0ec91/docs/evidence/7036-avcam-linked-scale-engine-v5-and-s9r-sync.md)

## E6011 merge and restoration

[E6011](6011-avcam-9r-s4-band-setting-and-depthmap-closure.md) adds 379 DECOMPILED → SPEC_READY setting rows and treats eight additional keys as UNMAPPED → SPEC_READY. The two E1789 keys are among those eight. In UNMAPPED, LOCATED, DECOMPILED, SPEC_READY order, authored commit `65393601` changes counters by `(-8, 0, -379, +387)` against `f798ddf9`.

The first parent of the #829 merge, `022d9652`, has the E7034 counter changes. The #829 and #830 intermediate merges have a one-byte S9R shard blob. The batch-21 rebuild `01923619` preserves the E6011 evidence note and restores the counters from `022d9652` without the E6011 counter change. Upstream batch 22 then adds E7035's 6,809 UNMAPPED → DECOMPILED rows. E7036 explicitly reintroduces the missing E6011 vector in the pending stack. That restoration has two incorrect source grades, one for each E1789 checker.

The six pending moves contribute `(-6, 0, +2, +4)` as authored. Reconciliation contributes `(0, 0, -3, +3)` for those same proposals. The difference `(+6, 0, -5, -1)` applies to the pending stack's accounting for these six proposals during integration. The correction preserves the original evidence and any separately booked upgrades.

## Reproduction

Save the Python fence as `verify.py`. From the root of a full clone, use Git and Python 3.9 or later with assertions enabled. The verifier reads the pinned Git objects and does not need firmware, an index database or a generated manifest.

If the commits are missing, fetch the pinned upstream baseline and PR heads from the public upstream repository. In a shallow clone, fetch full history first. The PR refs may move. If a PR ref no longer provides the pinned commit, fetch its full object ID from the `STACK` table in the verifier.

```sh
upstream=https://github.com/ivica00/bionz-x-research.git
git fetch --no-tags "$upstream" 4c855a4330ab3b86da7a35988d92831e57c91373
git fetch --no-tags "$upstream" refs/pull/843/head refs/pull/847/head \
  refs/pull/851/head refs/pull/853/head refs/pull/856/head
python3 -B verify.py > receipt.json
```

Receipt SHA-256 `8ea7bc014a35b7c826ba60daa28792b3859d3e05e89b8ca176b0a387e20e989e`.

## Executable verifier

```python
"""Verify six booked S9R function grades and the pinned integration history."""

import json
import subprocess


BASE = "4c855a4330ab3b86da7a35988d92831e57c91373"
BATCH20 = "f798ddf92af7a352aad34f9f3072bbc1607b4f75"
E6011 = "65393601b8b65aea2d7322c34a2b4cab23c48044"
BEFORE_829 = "022d96520aceab041efb2137d0d037761984dd40"
MERGE_829 = "88b1b7ad72d649c7b008cd6496a5e9422c36786f"
MERGE_830 = "12067d4a24be9af3035d628d56a98a711455deae"
REBUILD_21 = "0192361916f48bd6a8fca2ab8545ed5854c18368"
BATCH21 = "402f30bc04f05d014cbf41388817fa31f114c2c2"
REBUILD_22 = "803e946ddaa67af575d51d2781ca78052ecf2622"
MERGE_207 = "0c8a89cfa03c7ec09d20a2fa77b3e02720504fb0"
STACK = {
    843: "9cab417dc58f923388e87d62687f8f3c8ff0ec91",
    847: "f0f1387f8130fc78396536d75e91347cc9288ec9",
    851: "5d2b750d423c0d6b082896defb4a3d083c5d2cef",
    853: "6ae969114537d8ccd9506f7c1b1ae8ca7da32cfa",
    856: "f7e7fb393f8096d560ce7bec324c31811a40a9d8",
}
MAP = "docs/avcam-map/"
SHARD = MAP + "shards/S9R_residue.json"
FIELDS = ("unmapped", "located", "decompiled", "spec_ready")
GAMMA, CROP, JPEG = ("0x63ad04dc", "0x63ba8d24"), ("0x63bd99c8", "0x63bd9a64"), (
    "0x638e6180", "0x638e6278")
BOOKED = (
    ("d9237c2493e7b84c74a41b38c66e1b6f4c37b9c0", (-2, 0, 1, 1),
     "1788-avcam-color-lut-and-gamma-inverse.md", GAMMA),
    ("4e7480b16a521f2f3edc8383fbc75048216029a5", (-2, 0, 2, 0),
     "1789-avcam-apsc-and-frame-size-crop.md", CROP),
    ("14a1d5e8fff910783c11ec0bcf0617f640079925", (-2, 0, 2, 0),
     "1790-avcam-main-yc-jpeg-request.md", JPEG),
)


def git(*args):
    return subprocess.check_output(("git", *args))


def blob(ref, path):
    return git("show", f"{ref}:{path}")


def is_ancestor(earlier, later):
    subprocess.run(("git", "merge-base", "--is-ancestor", earlier, later), check=True)


def counts(ref):
    entry = json.loads(blob(ref, SHARD))["functions"]
    result = tuple(entry[k] for k in FIELDS)
    assert sum(result) == entry["total"] == 56782
    return result


def delta(before, after):
    return tuple(b - a for a, b in zip(counts(before), counts(after)))


def ledger(ref, name):
    return [json.loads(line) for line in blob(ref, MAP + name).splitlines()]


def main():
    assert __debug__
    for authored, vector, path, keys in BOOKED:
        is_ancestor(authored, MERGE_207)
        assert delta(authored + "^", authored) == vector
        evidence = blob(BASE, "docs/evidence/" + path).decode()
        if keys == GAMMA:
            for key, grade in zip(keys, ("SPEC_READY", "DECOMPILED")):
                assert any(key in line and grade in line for line in evidence.splitlines())
        else:
            assert any(all(k in line for k in keys) and "DECOMPILED" in line
                       for line in evidence.splitlines())
    is_ancestor(MERGE_207, BASE)
    assert git("rev-parse", STACK[843] + "^").decode().strip() == BASE

    pending = {}
    for name, candidates, expected in (
        ("linked-v5-functions-1.jsonl", (GAMMA[0], JPEG[1]), "SPEC_READY"),
        ("linked-v5-decompiled-functions-1.jsonl", (GAMMA[1], JPEG[0]), "DECOMPILED"),
    ):
        change = git("diff", "--name-status", BASE, STACK[843], "--", MAP + name)
        assert change.splitlines() == [b"A\t" + (MAP + name).encode()]
        authored = blob(STACK[843], MAP + name)
        assert all(blob(head, MAP + name) == authored for head in STACK.values())
        rows = [row for row in ledger(STACK[843], name) if row["va"] in candidates]
        assert {r["va"] for r in rows} == set(candidates) and len(rows) == 2
        for r in rows:
            assert (r["shard"], r["from_state"], r["state"]) == ("9R", "UNMAPPED", expected)
            pending[r["va"]] = r["state"]
    for earlier, later in zip(STACK.values(), tuple(STACK.values())[1:]):
        is_ancestor(earlier, later)

    e6011_test = blob(E6011, "tests/test_avcam_s9r_s4_band_setting_and_depthmap.py").decode()
    extra_text = e6011_test.split("NON_LEDGER_8_FUNCTIONS = (", 1)[1].split(")", 1)[0]
    extras = {int(line.strip().rstrip(","), 16) for line in extra_text.splitlines() if line.strip()}
    setting_rows = {int(r["va"], 16) for r in ledger(E6011, "setting-functions.jsonl")
                    if r["shard"] == "9R" and 0x63AA0000 <= int(r["va"], 16) < 0x63C40000}
    assert len(setting_rows) == 379 and len(extras) == 8 and not setting_rows & extras
    assert all(int(key, 16) in extras for key in CROP)
    v7 = ledger(STACK[856], "linked-v7-upgrades-1.jsonl")
    owns = {int(r[field], 16) & ~1 for r in v7 for field in ("va", "entry_va") if field in r}
    assert len(v7) == 1550 and not (owns & {int(key,16) for key in GAMMA+CROP+JPEG})

    e6011_delta = delta(BATCH20, E6011)
    assert e6011_delta == (-8, 0, -379, 387)
    assert git("rev-parse", MERGE_829 + "^1", MERGE_829 + "^2").decode().splitlines() == [
        BEFORE_829, E6011]
    assert all(blob(r, SHARD) == b"\n" for r in (MERGE_829, MERGE_830))
    assert delta(BATCH20, BEFORE_829) == (-639, 0, -1091, 1730)
    assert counts(BEFORE_829) == counts(REBUILD_21) == counts(BATCH21)
    assert delta(BATCH21, BASE) == (-6809, 0, 6809, 0)
    assert counts(BASE) == counts(REBUILD_22)
    assert b"E6011:" in blob(BASE, SHARD) and b"reconcile the disjoint E6011 batch-21 merge delta" in blob(STACK[843], SHARD)
    assert delta(BASE, STACK[843]) == (-1601, 0, -171, 1772)
    assert tuple(v - s for v, s in zip(delta(BASE, STACK[843]), e6011_delta)) == (
        -1593, 0, 208, 1385)

    prior = {key: "DECOMPILED" for key in CROP + JPEG + (GAMMA[1],)}
    prior[GAMMA[0]] = "SPEC_READY"
    destinations = pending | dict.fromkeys(CROP, "SPEC_READY")

    def movements(sources):
        vector = dict.fromkeys(FIELDS, 0)
        for key, target in destinations.items():
            vector[sources[key].lower()] -= 1
            vector[target.lower()] += 1
        return tuple(vector[field] for field in FIELDS)

    original = movements(dict.fromkeys(destinations, "UNMAPPED"))
    corrected = movements(prior)
    assert original == (-6, 0, 2, 4) and corrected == (0, 0, -3, 3)
    receipt = {
        "base": BASE,
        "stack": STACK,
        "v5_destinations": pending,
        "E6011_source_correction": list(CROP),
        "E6011_author_delta": e6011_delta,
        "six_authored": original,
        "six_corrected": corrected,
        "adjustment": tuple(b-a for a,b in zip(original, corrected)),
    }
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
```

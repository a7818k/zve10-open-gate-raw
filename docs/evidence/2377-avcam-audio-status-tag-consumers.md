# E2377 — Audio status labels in the av-cam getter and setter

Integration at `2ed05404` retains the upstream SPEC_READY grades for both audio tags. E7037 booked the getter and E5011 booked the setter. The replay below supplies independent consumer evidence.

The ILCE-6400 2.00 audio driver uses separate report formats for getting SA status and setting AVCON status. Each tag has one indexed string and one resolved consumer. E7033 located the string loads and partially covered the consumers. E7034 subsequently covered every local instruction and required conditional edge of both functions. Replaying those two E7034 rows on each of two extractions reproduces both receipts. This supports S9R tag promotions from DECOMPILED to SPEC_READY under the E7033 consumer criterion. E7034 already accounts for both functions. This change applies the setter grade. [PR #847](https://github.com/ivica00/bionz-x-research/pull/847) independently reproduces the getter result and carries its grade change.

| Tag | Indexed start | Executed entry | Format address | Local instructions | Conditional sites |
| --- | --- | --- | --- | ---: | ---: |
| `set_avcon_info` | `0x639d790a` | `0x639d7908` | `0x63f4a90d` | 64/64 | 6 |
| `get_sa_info` | `0x639d79b4` | `0x639d79b4` | `0x63f4a948` | 60/60 | 6 |

The setter loads its format with the instruction pair at `0x639d797c/7e`. The getter uses `0x639d7a1e/20`. E7033 records both sites of the getter pair under different resolution methods. They identify the same consumer. Each function passes a label and two words to the original reporter at `0x63d5ad58`. The calls are at `0x639d7996` and `0x639d7a38`. Local comparisons admit selectors 0 through 3 to the report. The setter supplies the incoming third argument and its converted value. The getter supplies the value retrieved from the driver and its converted value. These are observations about the local reporting contract. Real buffer positions, hardware state, and audible output remain unverified.

An additional run stopped on any modeled external, service stub, or fixed synthetic helper during consumer execution. All eight profiles for each function still returned with the published receipts. Two profiles per function reached the native reporter. Its reset fixture disables formatting, and the reporter took its disabled branch each time. Harness initialization uses modeled services and records an unhandled `__rt_mutex_init` before these profiles. The local consumer grades cover argument preparation and the original reporter call under that fixture. Enabled formatting and output delivery remain open.

## Reproduction

Use the corrected Phase 0 SQLite index and the E7034 linked verifier at `4c855a43`. Both ILCE-6400 2.00 stock extractions contained the 16,674,456-byte image with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E7034 lists the linked module and preset identities. From the repository root, select the two existing ledger rows. The assertions check that the E7033 consumers and the E7034 functions have identical entries and instruction bytes.

```sh
mkdir -p artifacts/analysis/e2377
python - <<'PY'
import json
from pathlib import Path

root = Path("docs/avcam-map")
targets = {"set_avcon_info": "0x639d790a", "get_sa_info": "0x639d79b4"}
by_va = {}
for line in (root / "linked-v4-upgrades-1.jsonl").open():
    row = json.loads(line)
    if row["va"] in targets.values():
        by_va[row["va"]] = row

matched = set()
for line in (root / "s9r-tag-contracts.jsonl").open():
    tag = json.loads(line)
    if tag["tag"] not in targets:
        continue
    consumer, = tag["consumers"]
    row = by_va[targets[tag["tag"]]]
    assert tag["string_count"] == tag["consumer_count"] == 1
    assert consumer["va"] == row["va"]
    assert consumer["entry_va"] == row.get("entry_va", row["va"])
    assert consumer["body_sha256"] == row["body_sha256"]
    assert row["state"] == "SPEC_READY"
    assert consumer["body_insns"] == row["visited_insns"] == row["body_insns"]
    matched.add(tag["tag"])
assert matched == set(targets)
out = Path("artifacts/analysis/e2377/rows.jsonl")
out.write_text("".join(json.dumps(by_va[va]) + "\n" for va in sorted(by_va)))
PY

# TAR_A and TAR_B are independent extractions of the same updater.
# INDEX points to the corrected avcam_map.sqlite.
for tar_root in "$TAR_A" "$TAR_B"; do
    python -B -m tools.research.avcam_linked_v4_specs verify \
        "$tar_root" "$INDEX" artifacts/analysis/e2377/rows.jsonl --jobs 1 || exit 1
done
```

Each extraction reproduced both full ledger records with zero differences. The stored receipt digests are `e2d65a7dfa58058522ddb94957af661db1563acd3203ae0ad5f6ef7a21d77c34` (setter) and `fcfad334ff85b07a6d3a01ff768b9919b092f88f7e354c11533664b162ea3e9e` (getter). The linked verifier combines clean returns under synthetic RAM and argument profiles. Its SPEC_READY criterion requires every decoded local instruction and required edge to occur across those returns. The two extractions test reproducibility on one firmware build.

# E0779 — Indexed function ledger for imaging settings

Offline source is the 16,674,456-byte ILCE-6400 2.00 av-cam.bin at virtual base 0x635c6000 with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The [per-address ledger](../avcam-map/setting-functions.jsonl) adds 392 unique Thumb functions from the directly replayed ordinary settings handlers and completely examined checkers. Entries are graded DECOMPILED at their local function boundary. Shared logger internals and later setting consumers remain external.

| Shard | Added functions | Handler | Checker |
| --- | ---: | ---: | ---: |
| 1C memory and DMA | 6 | 6 | 0 |
| 2A mode sequencer | 2 | 0 | 2 |
| 2F peripherals and lens | 3 | 0 | 3 |
| 9R residue | 381 | 198 | 183 |
| **Total** | **392** | **204** | **188** |

The ownership column follows the index's existing MMIO, tag and callee attribution. These are function-denominator owners. Every command ID still belongs to the command dispatcher shard. The increment is `100 × 0.30 × 0.6 × 392 / 58,144 = 0.121354` overall percentage points.

## Admission and duplicate checks

The audit matched 285 raw little-endian command rows at 0x645773c8 against SQLite, including the odd +4 handler and +12 checker pointers. For each admitted function the even start must be an exact indexed candidate with matching command origin, unique across aliases, commands, and receipts. The ledger records each contributing command and evidence ID, the original odd pointers, the local instruction digest, all local returns, and the call or tail-call logger boundaries. The function attribution is independently recomputed with the same initial selectors and callee propagation as shard generation. The 58,144 denominator remains unchanged.

For handlers the local reachable Thumb instruction set must be covered by the union of original replay traces for qualified commands with at least one real return. The retained E0767, E0768, E0769, E0772 and E0774 receipts supplied command-specific access widths, stores, representative branches and logger operands. A clear logging test traverses the return sequence used after a normal logger return. Handler 0x63bdd580 is outside the ledger because the first logger stop leaves a second diagnostics branch unexecuted. Handler 0x63bdbdc4 is admitted because E0774 covered all 256 selector values under both logger controls, and its local stores and return are covered. Every unrecognized call or transfer causes exclusion.

In 135 admitted handler bodies the scanner's size estimate ends before original instructions seen in a completed replay. Typically the starting instruction precedes a push that the heuristic indexed as a second candidate. The ledger uses the demonstrated raw command entry as the single credited VA. The body bound only extends to existing traced instructions, before any next raw command entry, and is capped at 0x800 bytes. No admitted entry lies within those additional indexed candidates, and no two ledger bodies share an instruction halfword. The uncertain corpus size and evidence for other candidate addresses are unchanged.

For checkers, every reachable data comparison needs a field witness and an original equality destination and logger edge. All conditional branches must follow the exact-one marker or the witnessed comparison; E0773 verifies the picture-effect table as the sole additional selector in this cohort. Each checker flow has a return and its diagnostic call or tail-call. The two shared checker leaves use independent original instruction checks and attribution to actual replayed calls. The 44-field 0x63bd7ebc and 13-way effect selector at 0x63bd8b14 are whole-body checker cases from E0773. A single witnessed comparison does not qualify a surrounding routine with additional unwitnessed predicates, such as 0x63bd7570. E0769 proves the special 0x4013 predicate, including original r1 versus r3 and the separate word forwarded as the current log operand.

Twenty-eight of the 420 considered entries were withheld. Four are in 2C, where the legacy seven-function backfill has nonzero counts but lacks a complete per-VA list. They are 0x63bd9e04, 0x63bd9e38, 0x63bd9e6c and 0x63bd9ea0. All admitted entries belong to domains with zero legacy function credit. The six preceding DFE functions and eleven preceding codec method locations are independently disjoint by exact VA. Existing located and decompiled entries are preserved.

## Reproduction

Extract the firmware locally and rebuild the standard index to an isolated output. The verification command uses Capstone 5.0.7 and SQLite. It independently verifies the image hash, the 285 original rows, exact membership, attribution, unique coverage, body digests, return boundaries and the local logger call edges for all 392 ledger entries.

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
out=artifacts/analysis/e0779-index
.venv/bin/python -m tools.research.avcam_indexer build "$image" --out "$out"
.venv/bin/python -m tools.research.verify_avcam_setting_functions \
  "$image" "$out/avcam_map.sqlite" docs/avcam-map/setting-functions.jsonl
```

Expected role counts are checker 188 and handler 204. Expected shard counts are 1C 6, 2A 2, 2F 3, and 9R 381. This verifier checks membership, original bytes and decoded control flow. Dynamic full-cohort provenance resides in the retained replay receipts. To reproduce the representative original execution without those receipts, run the self-contained examples in [E0767](0767-avcam-imaging-handler-stores.md), [E0769](0769-avcam-local-setting-dispatch.md), [E0771](0771-avcam-imaging-parameter-comparisons.md) and [E0774](0774-avcam-compound-photo-settings.md). No hardware execution occurred.

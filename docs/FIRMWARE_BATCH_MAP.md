# Unified Sony Firmware Batch Mapper

`tools/research/firmware_batch_map.py` recursively discovers Sony firmware
binaries in an input directory, detects each file's format and CPU architecture
from its bytes, runs the clean-room MIT mapping pipeline across all available
CPU cores, and writes Git-safe maps (JSON/JSONL/TSV/Markdown) with zero
proprietary firmware bytes.

## Prerequisites

Python 3.11+ and the three offline analysis packages:

```bash
pip install capstone unicorn pyelftools
```

## Quick Start (Windows / Linux / macOS)

Place extracted binaries in any directory layout under `./cameras` (e.g.
`./cameras/a7c/av-cam.bin`, `./cameras/a6700/av-cam.bin`, `./cameras/a6000/av-cam.bin`,
`./cameras/a6700/cpapp-b.bin`, `./cameras/a6400/libObj.so`) and run:

```bash
python -m tools.research.firmware_batch_map --input-dir ./cameras --out-dir ./results --workers 16
```

Optional flags:
- `--ref-a6400-image <path>`: also run `avcam_xbuild` cross-body function and
  data-anchor matching for every `CXD90045` `av-cam.bin`.
- `--skip-phase4`: run indexing, shards, and Phase 3 checks only (fast preview).
- `--dry-run`: list discovered files and detected formats without executing.
- `--force`: re-run files that already passed validation.

## Outputs

- `./results/BATCH_SUMMARY.md` and `./results/batch_manifest.json`
- `./results/<file_slug>/`: clean JSON/JSONL/TSV/Markdown maps and receipts
- `./results/.work/`: scratch SQLite databases (exclude when zipping or PRing)

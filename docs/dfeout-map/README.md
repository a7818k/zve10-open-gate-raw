# Tracked DFE output-path mapping shards

This directory holds the Git-tracked domain shards (`shards/O*.json`) and the
lightweight `denominators.json` for the **DFE output-path** mass research
(formatter → `Ofmt_Mwrap` → `RdcW0`) in ILCE-6400 2.00 `av-cam.bin`. The files hold IDs,
addresses, counts, matched keywords and evidence lists only. They contain no firmware
bytes and no string text.

- **Plan and per-area work:** [docs/DFEOUT_RESEARCH_MAP.md](../DFEOUT_RESEARCH_MAP.md)
- **Register origins:** the literal scan (`dfeout_scan`) plus object-base replays and
  register scripts (`dfeout_objbase`, see the research map §2). Each accessor function
  lists its origins (`scan-deref`, `scan-base`, `avcam-mmio-ref`, `objbase-replay`,
  `objbase-script`).
- **Register windows:** `dfeout_domains.REGISTER_WINDOWS` declares register blocks
  smaller than a page that belong to one domain whatever their page (today the three
  `TrsSgc` blocks, `O2B`). They are not target pages and do not count as pages.
- **Rebuild (keeps existing states/evidence):**
  `python -m tools.research.dfeout_indexer build <av-cam.bin> --avcam-db artifacts/analysis/avcam-map/avcam_map.sqlite --out artifacts/analysis/dfeout-map --map-out docs/dfeout-map`
- **Validate locally:** `python -m tools.research.dfeout_dashboard --check --out docs/dfeout-map`
- **Render SVG locally:** `python -m tools.research.render_dfeout_status --write`
- **Automated Discord/SVG refresh:** `.github/workflows/update-dfeout-discord-status.yml`
  validates the shards, publishes `dfeout-status.svg` to `status-assets` and updates the
  Discord message on every push to `main` that touches `docs/dfeout-map/`. The workflow
  uses the repository secrets `DFEOUT_DISCORD_WEBHOOK_URL` and `DFEOUT_DISCORD_MESSAGE_ID`.

## Promoting an item

States are `UNMAPPED` → `LOCATED` (0.25) → `DECOMPILED` (0.6) → `SPEC_READY` (1.0). The
dashboard fails closed if any non-`UNMAPPED` item has an empty `evidence` list, if counts
drift from `denominators.json`, or if a key is duplicated. Cite an evidence ID (`E####`)
and, for `SPEC_READY`, an original-code replay receipt. Never promote an item from a
QEMU model or a gdb-perturbed run alone.

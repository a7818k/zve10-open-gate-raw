# Tracked `libObj.so` Mapping Shards

This directory holds the Git-tracked domain shards (`shards/O*.json`) and lightweight
`denominators.json` (IDs, counts, and metadata only—no proprietary firmware bytes)
for the ILCE-6400 `libObj.so` deep-analysis effort.

- **Validate locally:** `python -m tools.research.libobj_dashboard --check --out docs/libobj-map`
- **Render SVG locally:** `python -m tools.research.render_libobj_status --write`
- **Automated Discord/SVG refresh:** `.github/workflows/update-libobj-discord-status.yml`
  validates shards, publishes `libobj-status.svg` to `status-assets`, and updates Discord
  on every push to `main` touching `docs/libobj-map/`.

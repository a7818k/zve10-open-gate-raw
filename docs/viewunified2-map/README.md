# Tracked `viewUnified2.so` Mapping Shards

This directory holds the Git-tracked domain shards (`shards/V*.json`) and lightweight
`denominators.json` (IDs, counts, and metadata only—no proprietary firmware bytes)
for the ILCE-6400 `viewUnified2.so` deep-analysis effort.

- **Validate locally:** `python -m tools.research.viewunified2_dashboard --check --out docs/viewunified2-map`
- **Render SVG locally:** `python -m tools.research.render_viewunified2_status --write`
- **Automated Discord/SVG refresh:** `.github/workflows/update-viewunified2-discord-status.yml`
  validates shards, publishes `viewunified2-status.svg` to `status-assets`, and updates Discord
  on every push to `main` touching `docs/viewunified2-map/`.

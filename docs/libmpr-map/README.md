# Tracked `libmpr.so` Mapping Shards

This directory holds the Git-tracked domain shards (`shards/M*.json`) and lightweight
`denominators.json` (IDs, counts, and metadata only—no proprietary firmware bytes)
for the ILCE-6400 `libmpr.so` deep-analysis effort.

- **Validate locally:** `python -m tools.research.libmpr_dashboard --check --out docs/libmpr-map`
- **Render SVG locally:** `python -m tools.research.render_libmpr_status --write`
- **Automated Discord/SVG refresh:** `.github/workflows/update-libmpr-discord-status.yml`
  validates shards, publishes `libmpr-status.svg` to `status-assets`, and updates Discord
  on every push to `main` touching `docs/libmpr-map/`.

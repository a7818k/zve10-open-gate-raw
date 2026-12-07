# Standard Snapshot, Targeted TCG Trace, Persistent Symbol Index & 13-Body Signature Workflow

Use this four-pillar workflow instead of iterative cold-boot trial-and-error, hardcoded single-use QEMU plugins, or repeated whole-binary Ghidra auto-analysis.

## 1. QEMU Snapshot / Instant-Resume (`savevm` / `loadvm`)

Every `sony-a6400` peripheral device model implements deterministic `VMStateDescription` serialization. Capture booted machine + device state once, then iterate in `< 1-2 s`:

- **Capture a snapshot bundle (WSL2):**
  ```bash
  python3 -m tools.research.qemu_snapshot create \
    --inputs "$HOME/a6400-inputs/inputs-moddev-1" \
    --bundle-dir /tmp/a6400-snap-ready \
    --tag ready \
    --guest-command "uname -a"
  ```
- **Instant-resume a bundle:**
  ```bash
  python3 -m tools.research.qemu_snapshot resume \
    --bundle-dir /tmp/a6400-snap-ready \
    --report-dir /tmp/a6400-snap-resumed \
    --guest-command "echo OK"
  ```
- **Warm mod-dev & interactive UI:**
  - `python3 emulators/qemu-a6400/tools/warm.py save ready` / `warm.py load ready` / `warm.py start --from-snapshot ...`
  - `rear_panel.html` exposes **Save** (`/emu/savevm`) and **Restore** (`/emu/loadvm`) toolbar buttons alongside `--from-snapshot` / `--loadvm`.
  - Direct launcher overrides in `emulators/qemu-a6400/run.sh`: `SNAPSHOT_OVERLAY=<qcow2>` and `LOADVM=<tag>`.

## 2. Tier-1 SQLite Index & Tier-2 Persistent WSL2 Headless Ghidra (`symbol_index`)

Static lookups use an indexed WAL SQLite database (default `/home/administrator/a6400-ghidra-index/symbol_index.sqlite3`) and a resident `systemd --user` Headless Ghidra RPC daemon (`tools/research/ghidra/PersistentSymbolDaemon.java`, loopback `127.0.0.1:47640`):

- **Build / update Tier-1 index (ELF symbols, Thumb-2 direct callgraph, IPC queues, `.rodata` strings):**
  ```bash
  python3 -m tools.research.symbol_index build --body ILCE-6400 --root firmware/extracted_a6400
  python3 -m tools.research.symbol_index lookup osal_snd_msg --body ILCE-6400
  python3 -m tools.research.symbol_index callers osal_snd_msg --binary libObj.so
  python3 -m tools.research.symbol_index symbolize --binary viewUnified2.so --va 0x5ab658
  ```
- **Manage daemon & decompile on demand (no cold JVM startup or full auto-analysis):**
  ```bash
  python3 -m tools.research.symbol_index daemon ensure
  python3 -m tools.research.symbol_index decompile \
    --elf firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/viewUnified2.so \
    --target 0x5ab655
  ```

## 3. Targeted TCG Trace Plugin (`tcg_trace.c` + `qemu_tcg_trace.py`)

`emulators/qemu-a6400/tools/tcg_trace.c` is a parameterized QEMU Plugin API v7 observer emitting structured JSONL with zero guest modification:

- Supported plugin parameters: `out=`, `ring=<N>`, `ring_range=<lo>:<hi>`, `probe=<id>:<va>[+<base>]`, `deref=<id>:r<0-14>+<off>:<len>`, `mem=<pa_lo>:<pa_hi>` (poll-loop coalesced), `vmem=<va_lo>:<va_hi>`, `max_events=<N>`, `dump_ring=1`, `exit_on_hit=1`.
- **Single-shot snapshot + probe + MMIO capture + auto-symbolization (WSL2):**
  ```bash
  python3 -m tools.research.qemu_tcg_trace run \
    --from-snapshot /tmp/a6400-snap-ready \
    --report-dir /tmp/a6400-trace-run \
    --probe "set_root:0x5ab654+0x155e6000" \
    --deref "set_root:r0+0x0:32" \
    --mem "0xf2403000:0xf2404000" \
    --ring 128 --dump-ring --exit-on-hit \
    --body ILCE-6400
  ```

## 4. 13-Camera Function & Offset Signature Scanner (`signature_scanner`)

Propagate verified hooks and constants fail-closed (`UNIQUE_VERIFIED` vs `AMBIGUOUS_REFUSED` vs `ABSENT` vs `MISSING_BINARY`) across all 13 official `CXD90045` models (`docs/evidence/cross_model/platform.tsv`) and `ILCE-6400A`:

```powershell
.\venv\Scripts\python.exe -m tools.research.signature_scanner `
  --roots firmware `
  --json artifacts/analysis/signatures-13bodies/report.json `
  --markdown artifacts/analysis/signatures-13bodies/report.md `
  --emit-c-header artifacts/analysis/signatures-13bodies/headers
```

## 5. Observer-free control run (ILCE-6700 `sony-a6700`)

Rule: any claim that guest execution stops, blocks, or hangs at a point must be confirmed by one run **without a gdbstub** before it is recorded. Gdb-stepping and breakpoint probes perturb the guest (single-stepping over breakpoint hits changes timing and interrupt delivery, and undercounts ISR entries), so a stall seen only under a probe is an observation about the probe, not about the firmware.

Use the single runner, which always boots a fresh qcow2 overlay on `artifacts/a6700-boot/emmc-full.img`, has no gdbstub and no monitor, enforces a hard wall timeout, and writes `summary.json`/`summary.txt` (QEMU SHA-256, command, exit status, last UART line and guest time, `a6700-*` and GIC line counts):

```sh
venv/bin/python -m tools.research.a6700_run artifacts/a6700-boot/analysis/run-ctl-1 \
  --machine-opts gpe-execute=on,hwtimer-irq=on --stall-after 120 --max-wall 300 --unimp
```

`--snapshot-at <guest-seconds>` saves an HMP `savevm` once the UART clock passes that second; a later `--load-snapshot <tag>` in the same run directory resumes there and skips the ~13 s boot. `unimp.log` and logs above 50 MB are deleted after the run unless `--keep-big-logs` is given (sizes are recorded in the summary).

## 6. Compressed run logs (`log_store`, ILCE-6700 tooling)

Run directories hold very large text logs (a CP `stderr.log` with `--mmio-trace` is about 280 MB). `a6700_run`, `a6700_cp_run` and `a6700_link_harness` therefore gzip every log of 8 MiB or more (`*.log`, `*.out`, `*.err`, `*.txt`, `*.jsonl`, top level and `scanout/`) **after QEMU has exited and `summary.json`/the verdict are final**, never while it runs. `X` becomes `X.gz` (`zcat`, `rg -z`, `gzip -dc` work). Opt out with `--no-compress-logs` (the harness forwards it to both runners). `summary.json` gets `compressed_logs` (compressed names, sizes, skip reasons).

Integrity: the `.gz` is written to a temp file, streamed back, and must decompress to the identical SHA-256 and size before it is fsynced, renamed and the original deleted. The directory's `compressed.json` keeps the original SHA-256/size next to the `.gz` ones, so an old receipt hash stays provable. A file that is open by any process (`lsof`; `/proc/*/fd` on Linux; skipped with a warning on Windows), modified in the last 10 minutes (CLI default), or changing during compression is refused. Firmware, images, `*.bin`, snapshots, `usr_full`, `appfw-work` and `strmap` paths are never touched.

Readers use `tools.research.log_store.open_log(path)` / `read_log_text(path)` / `log_exists(path)`: the plain file if present, else `path.gz`.

```sh
venv/bin/python -m tools.research.log_store compress artifacts/a6700-boot/f25-* --dry-run --skip-recent-hours 3
venv/bin/python -m tools.research.log_store compress artifacts/a6700-boot/f25-* --skip-recent-hours 3
venv/bin/python -m tools.research.log_store verify artifacts/a6700-boot
```

`compress` recurses, prints file/before/after/ratio and a freed-bytes total; `--min-bytes`, `--min-age-minutes`, `--exclude SUBSTR` and `--skip-recent-hours H` (skip run dirs with a young entry) tune it. `verify` re-checks every `compressed.json` entry (gz hash, decompressed hash and size).

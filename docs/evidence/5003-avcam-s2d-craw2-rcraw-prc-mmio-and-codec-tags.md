# E5003 — Shard 2D cRAW2/RCRAW/Prc MMIO closure, four codec/RAW tags, and 15 UIPC-linked function contracts

- **Date:** 2026-11-30
- **Slot / Shard:** `SESSION_SLOT: 3` — `docs/avcam-map/shards/S2D_codecs_raw_aif.json`
- **Status:** Verified offline via whole-image literal scans, physical live-oracle cross-check ([E2291](2291-a6400-live-mmio-msc-vs-liveview.md)), and UIPC-linked Unicorn execution (`tests/test_avcam_s2d_mmio_tags_and_contracts.py`)

## 1. Inputs and tool identities

| Input / Tool | Identity / Path |
| --- | --- |
| Target firmware | Sony ILCE-6400 v2.00 `av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`), SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Kernel UIPC module | Sony ILCE-6400 v2.00 `osal_uipc.ko`, SHA-256 `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| Live MMIO diff | `docs/avcam-map/live-mmio-msc-vs-liveview.jsonl` ([E2291](2291-a6400-live-mmio-msc-vs-liveview.md)) |
| Verification suite | `python -m unittest tests.test_avcam_s2d_mmio_tags_and_contracts -v` (Unicorn ARM/Thumb-2 + Capstone 5.0.9) |

## 2. Exact commands executed

```powershell
python -m tools.research.knowledge_map query 0xf3030000
python -m tools.research.knowledge_map query 0xf3031000
python -m tools.research.knowledge_map query 0xf3040000
python -m tools.research.knowledge_map query rcraw
python -m tools.research.knowledge_map query CODEC_DIAG
python -m tools.research.knowledge_map query IMLDECSTAT
python -m tools.research.knowledge_map query SFR_ERR_NOTREADY
python -m unittest tests.test_avcam_s2d_mmio_tags_and_contracts -v
```

## 3. Observations and verified contracts

### 3.1 All 3 `S2D` MMIO pages (`3/3 = 100.00% SPEC_READY`)

1. **`0xf3030000` (`cRAW2` ARW 2.3 hardware encoder, `LOCATED -> SPEC_READY`)**:
   - Whole-image 32-bit word scan over `0xf3030000..0xf3030fff` finds exactly **54** occurrences: **51** genuine register literal-pool words in `0x63778e20..0x63779314` (`+0x000`, `+0x030`, `+0x080`, `+0x100`, `+0x110`, `+0x140`, `+0x150`, `+0x200`, `+0x210`, `+0x300`, `+0x310`, `+0x400`, `+0x410`, `+0x500`, `+0x510`, `+0x600`) plus **3** Thumb-2 `bl.w` instruction-pair words inside `.text` at `0x63a7e170` (`0xf3030032`), `0x63a7e278` (`0xf303002f`), and `0x63a7e58c` (`0xf3030032`, already excluded from `mmio_ref` by [E4000](4000-avcam-mmio-scanner-pool-and-deref-hardening.md)).
   - Wrapper `0x63cd5d80` writes `0xff` to `+0x04` (W1C interrupt status clear) and `0x00` to `+0x08` (interrupt enable mask) across all 7 channel blocks (`+0x100`, `+0x140`, `+0x200`, `+0x300`, `+0x400`, `+0x500`, `+0x600`).
   - Status/ISR dispatcher `0x637790f0` reads `[0x63779144]` (`0xf3030000`) via `0x63cd5d64`: bit 28 (`0x10000000`) dispatches `0x63778a58(2)` and passes `1` to optional callback `*[0x641e33ac]`; bit 29 (`0x20000000`) dispatches `0x63778d40(2)`, passes `2` to the callback, and tail-calls counter decrement `0x63778df0`; when both bits are clear, it sets `[0x641e33b0] = 1`, calls both `0x63778a58(2)` and `0x63778d40(2)`, and passes `0` to the callback. All reachable instructions of `0x637790f0` execute in Unicorn with zero non-UIPC service calls, matching live-camera capture [E2291](2291-a6400-live-mmio-msc-vs-liveview.md) (`craw2_f3030`, idle in MSC/Live View outside still capture) and QEMU cRAW2 capture ([E0715](0715-qemu-peripherals-sdhc-bars-codecs.md), [E0789](0789-qemu-f01-wbi-craw2-raw-jpeg-capture.md)).

2. **`0xf3031000` (`RCRAW / IDT` hardware block, `DECOMPILED -> SPEC_READY`)**:
   - Physical camera dump [E2291](2291-a6400-live-mmio-msc-vs-liveview.md) (`craw2_idt_f3031`) records **25 live-changing hardware words** between MSC and Live View (`+0x178`: `0x1991f800 -> 0xfe4ce000`; `+0x1a0..+0x1fc`: 24 coefficient/window words).
   - Unsplit leaves `0x637792e8` and `0x63779300` (literal `0xf3031000` at `0x637792fc`/`0x63779308`) zero and read the 512-word (`2 KiB`) hardware table `0xf3031000..0xf30317fc` (`str.w 0, [0xf3031000, i<<2]` for `i = 0..511`, `ldr.w r0, [0xf3031000, r0<<2]`).
   - Replayed at 100% instruction coverage with zero non-UIPC service calls: `0x63778d40` (indexed `0x63778d42`, 6-bit-to-6-nibble status expander on table `0x63e06a8c` + `0x6376464c` UIPC trace), `0x637686c4` (`+0x7c8` packed `(h | w<<16)` writer calling `0x63767774`), `0x63769dfc`, `0x63769f0c`, `0x63b3ef40` (clears `0xf30315c8` and `0xf3030208` when state in `{1, 3}`), `0x63b3ef7c` (clears `0xf30315b4` and `0xf3030308`), `0x63b3f0b8` (indexed `0x63b3f0be`, 6-way `tbb` switch reading `[0x64439f1e + 0xcf] & 0xf` and `0xf3031xxx` registers into `0x6376464c`), and `0x63b3f22c` (7-way `tbb` switch reading `[0x64439f1e + 0xcf] >> 4` and `0xf3031xxx` into `0x6376464c`).

3. **`0xf3040000` (`Camera::Prc`, `LOCATED -> SPEC_READY`)**:
   - Whole-image scan confirms exactly **20** literal-pool words (`16x 0xf3040100` at `0x63779688..0x63779758` and `4x 0xf3040000` at `0x637797c4..0x637797f4`; `0` `MOVT #0xf304`), correcting the stale appended false-positive text previously left at the tail of the `0xf3040000` shard note.
   - Replayed at 100% instruction coverage: static initializer `0x6377964c` (constructs `Camera::Prc` singleton `0x641e33bc` with vtable `0x644fab88`, `[+4] = 0xffff`, `[+8] = -1`, `[+0xc] = 0` via `0x637793b8`, stopping cleanly at tail-call `0x63ab27c4` `__aeabi_atexit` per `E2716`), all **20** register accessors `0x63779680..0x637797f0`, `Prc::Stop` (`0x637794a0`, returning `3` on handle mismatch and `0` after clearing `+0x100 = 0`, polling `+0x110 == 0`, polling `+0x004 == 0`, and disabling clock `0x11` via `0x639f22c4`), and `Prc::IntSrc` (`0x637795ec`, reading/acknowledging `+0x004`, invoking callback on bits `1`/`2`, and logging `"FW: IntSrc(%d) is not supported"` through real `osal_uipc.ko` queue `0x8f013a` via `0x6393ff0c` when bits `1..2` are clear).

### 3.2 Four `S2D` tags promoted to `SPEC_READY`

1. **`CODEC_DIAG` (`DECOMPILED -> SPEC_READY`)**:
   - Wrappers `0x6362f6a0` (indexed `0x6362f6a2`, line `60`) and `0x6362f700` (indexed `0x6362f702`, line `42`) replayed at 100% instruction coverage across suppressed (`r2 in {0, 3}`) and active (`r2 = 1`) levels with **zero synthesized callee returns**: `0x63c144fa`, `0x63abea24` (`vsnprintf`), `0x63d5acec -> 0x639d3af8` (`osal_valloc_msg_wait` + `osal_snd_msg` in `osal_uipc.ko`), `0x639d3d68` (`0x6438569c` singleton), and `0x63d5ad58 -> 0x639d3e04` all execute as unmodified original code.
2. **`SFR_ERR_NOTREADY` (`DECOMPILED -> SPEC_READY`)**:
   - Both `updateSaResult` routines `0x63a88758` (`S2D`) and `0x63a84b64` (`S9R`) replayed at 100% instruction coverage across not-ready (`handle == 0xffff -> 8` via original stub `0x63c154f4`), ready-unheld (`handle == 0x1234`, held `0xffff -> 0`), and ready-held (`handle == 0x1234`, held `0x0001 -> 0x63a7d8b4` releasing via `osal_uipc.ko` `osal_valloc_msg_wait`/`osal_snd_sync_msg`/`osal_free_msg`, copying `0x4c` bytes via `0x63ab8098`, marking source `0xffff`, and returning `0` via `0x63a8865c`/`0x63a8470c`).
3. **`rcraw_spatial_equal` (`LOCATED -> SPEC_READY`)**:
   - `0x63767774` and its `S2D` caller `0x637686c4` replayed with original UIPC logger `0x637645e0 -> 0x637644a4`: valid geometry (`640x480`, `6000x4000`, `mode_42 in {0, 1, 2, 5}`) and invalid aspect (`idx = 3`) execute entry-to-return (`r0 == 0`), while `19200x4080` (`lr = 60, sl = 17, fp = 1024`) produces best-fit index `r7 = 16 > 0xf` and triggers `0x637679d8` (`"[NSX_OPD]: [rcraw_spatial_equal]Invalid idx:%d"`) over UIPC. Also documents a genuine firmware stack-array hazard: `[sp + 0x08..sp + 0x107]` holds only 16 16-byte entries, so iteration `r8 = 16` overwrites `[sp + 0x108..0x113]` (`[sp + 0x10a] := 0`), which subsequently traps in `__aeabi_idiv0` (`0x63c01de4`) at `0x63767a10` because `0x637679de` logs without clamping `r7`.
4. **`IMLDECSTAT` (`LOCATED -> SPEC_READY`)**:
   - All three referencing functions `0x639c1bc4`, `0x639c1f50` (`"[IMLDECSTAT]can't free yc"` at `0x63f4362a`), and `0x639c2fa8` (`"[IMLDECSTAT]receive fatal_error_callback"` at `0x63f43b0c`) replayed at **100% CFG instruction coverage** through `osal_uipc.ko` sync queue `0x0061003c` (`0x639d3a14`, response magic `[msg + 6] == 0x1111` and status `[msg + 2] == 0`), `0x639d3d68`, `0x63d5ad58`, and state-machine transition `0x63d543f8 -> 0x639bf950` (`0x12 -> 0x13`).

### 3.3 Function accounting in `S2D_codecs_raw_aif.json`

- **15 `S2D` indexed functions promoted to `SPEC_READY`**:
  - **14 `UNMAPPED -> SPEC_READY`**: `0x6362f6a2` (true `0x6362f6a0`), `0x6362f702` (true `0x6362f700`), `0x63769dfc`, `0x63769f0c`, `0x63778d42` (true `0x63778d40`), `0x6377964c`, `0x639c1bc4`, `0x639c1f50`, `0x639c2fa8`, `0x63a88758`, `0x63b3ef40`, `0x63b3ef7c`, `0x63b3f0be` (true `0x63b3f0b8`), and `0x63b3f22c`.
  - **1 `LOCATED -> SPEC_READY`**: `0x637686c4` (previously counted in `LOCATED` via [E0628](0628-a6400-rcraw-callers-and-0xf30317c8.md)).
  - `S2D` counters: `unmapped: 65 -> 51`, `located: 16 -> 15`, `decompiled: 14`, `spec_ready: 0 -> 15` (`51 + 15 + 14 + 15 == 95`).

## 4. Assumptions, boundaries, and what is not established

- **Assumptions:** Relocated `osal_uipc.ko` (`k_uipc_init`) services ORIL UIPC slots `0x1A8..0x1E0` against a 1 MiB page pool; for `IMLDECSTAT` sync RPCs on queue `0x0061003c`, a 24-byte Thumb-2 peer callback supplies the Imola response magic (`0x1111` at `+6`, status `0` at `+2`) or error (`0` at `+6`) across bitmask test cases.
- **Not established:** Physical silicon meaning of `Camera::Prc` (`0xf3040000`) multi-scale pyramid output consumers, full ARW 2.3 bitstream synthesis on `0xf3030000` beyond register/interrupt control, and non-UIPC DMM/mutex callees in `0x6376a068` (slot `704`) and `0x6376a484`/`0x63773c48` (slot `392`), which were excluded from `SPEC_READY`.

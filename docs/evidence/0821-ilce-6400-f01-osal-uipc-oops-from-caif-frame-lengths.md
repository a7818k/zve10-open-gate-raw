# E0821 — ILCE-6400 2.00 in QEMU `sony-a6400`: the F01 `osal_uipc` kernel Oopses and capture stalls come from the same CAIF frame-length overrun as E0820; sending the two capture frames as 24 B is now the default (`caif-frame-pad`)

Date: 2026-12-02. Offline only: QEMU on a Linux host, boot inputs built from the public
ILCE-6400 2.00 updater (E0665). The updaters were read as data and never executed. No camera,
physical SD card or USB device was involved. Follows the open item of
[E0820](0820-ilce-7rm4a-shutter-press-writes-jpeg-to-card.md) (sec. 7: run the ILCE-6400 F01
capture with the frame-length change) and reattributes the kernel Oopses that
[E0789](0789-qemu-f01-raw-jpeg-capture-and-shutter-determinism.md) left open as "upstream 4-core
`PREEMPT_RT` TCG SMP Oopses".

Labels: [C] confirmed by a run receipt, disassembly or test, [I] inference, [A] assumption.

## 0. Short answer

1. **[C] The ILCE-6400 av-cam has the same receive defect as the ILCE-7RM4A.** av-cam 2.00
   contains the ILCE-7RM4A 1.13 CAIF receive code at a constant offset of −0x45F8C: the SIO read
   is called at `0x63A5C7EA` (ILCE-7RM4A `0x63AA2776`) into `sio_read` `0x63A5C43C`, and the
   overrunning stores are its copy loop (`0x63A5B93C` word, `0x63A5B966`/`0x63A5B96C` byte). `osal_uipc.ko` differs from the
   ILCE-7RM4A module only by a 4- or 8-byte shift of the functions used here (0 differing words
   around each hook), including the `add r0, r0, #0xc` that puts the message at block + 12.
2. **[C] The model's 20 B and 14 B capture frames overrun the pool on this body too.** Under a
   passive TCG plugin that mirrors the allocator (sec. 2), every press without the change read
   `(3,0)` (20 B, req 20) and, when it arrived, `(3,12)` (14 B, req 14) past the 32-byte block
   (11/11 runs with the plugin). When the next block was free, the overrun zeroed its free-list
   link; allocations then failed (`ALLOC_NULL`, up to 2,991 per run) and in three runs a block
   in use was handed out again.
3. **[C] Outcomes without the change (NFC fix on, plugin on, 5 runs):** 4/5 corrupted the pool
   free list; 2/5 stalled with no file (`Processing...` or a black screen for 240 s); 2/5 ended
   in a guest kernel Oops in `osal_uipc` after the press:
   - na4: `PC = 0xa5a5a5a4`, `LR = free_cb+0x29c/0x4d8 [osal_uipc]`, process `UTIMER2` —
     **the same PC and LR, offset included, as E0789's `/tmp/f01-raw-jpeg-review`**;
   - na5: `osal_lock+0x70/0x94` ← `vpool_alloc+0x28/0x180 [osal_uipc]`, process `UTIMER0` —
     the function of E0820's c53 Oops (`osal_lock+0x6c`).
   Only 2/5 wrote `DSC00001.JPG`.
4. **[C] Sending the two frames as 24 B removes all of it, and the frame length alone is the
   variable.** 0 overruns, 0 stores into free blocks, 0 failed allocations, 0 Oopses and a valid
   `DSC00001.JPG` in every run with the change:
   - 5/5 with `caif-capture-sync=on` (E0820's option, which also changes CAIF timing);
   - 6/6 with a temporary build that pads the lengths and leaves the timing as default;
   - 6/6 with the final build of this change (`caif-frame-pad`, default on), plugin on;
   - 3/3 with this change and no plugin (normal speed).
   With `CAIF_FRAME_PAD=0` on the same build the overrun is back: 3/3 overran under the plugin
   (two corrupted the pool and wrote no file, one overran only blocks in use and wrote it), and without the
   plugin fy1 Oopsed after the press with `PC __k_is_user_cb+0x10/0x3c`, `LR free_cb+0x94/0x4d8
   [osal_uipc]` in `uipc_dumper` — **the PC of E0789's `/tmp/f01-raw-jpeg-final`**.
5. **[C] The `nfc_rsrc_event_` Oops of E0789 is a different, known cause.** Without
   `NFC_RFDET_IDLE=1` every run here that lasted past 34 s of guest time (3/3: a1, a2, b1) hit
   `kernel BUG at nfc_event.c:319` at about 33.4 s
   with `LR = __migrate_enable+0x108/0x144`, with or without the frame change, and one of them
   then reset the guest. That is E9278's NFC deadline, and it accounts for E0789's
   `nfc_rsrc_event_ __bug+0x24/0x30` and `__migrate_enable` signatures. All A/B runs below use
   `NFC_RFDET_IDLE=1`.
6. **[C] Change:** the frame-length padding moves out of `caif-capture-sync` into its own
   startup property `caif-frame-pad`, **default on** for every body of the machine family, with
   `CAIF_FRAME_PAD=0` (`caif-frame-pad=off`) to reproduce the overrun. CAIF frames are sent only
   after a shutter press (`still-capture=on`), so boots without a press are unchanged. The real
   frame lengths are still not known (E0820); 24 B is a length outside the overrun window, not a
   measured value.

## 1. Inputs, build and tools

| item | value |
| --- | --- |
| repository | `main` `3f861ca7` + this change (`sony_a6400.c`, `run.sh`, the plugin, tests) |
| updaters | `Update_ILCE6400V200.exe` 314,230,712 B, `ea460cbec5f8b621…` (as E0665); `Update_ZVE10V203.exe` 376,353,248 B, `386970919b758b59…` (as E9255) |
| boot inputs | `tools.research.qemu_packaged_inputs` on the ILCE-6400 2.00 `firmware.tar`: `av-cam.bin` `90d515cf…`, `nflasha3-Image` `12eeec82…`, `nflasha3-initrd` `15803c2d…`, `setting.tar` `a9d680ac…`, `idt_cam.bin` `d21e2c0b…`, `submicro-frames-powered.bin` `7dfdd07a…` — all as E0789; `emmc.img` `286dec50…` (packaged; E0789 used `62425b59…`) |
| `ulogio.bin` | ZV-E10 2.03 `0800_appli/setting/ulogio.bin`, 3,796 B, `5def1fa87d8d19e8…` (E0665). E0789 used the native `artifacts/tests/ulogio-a6400-wbi.bin` (3,772 B), which is not in this checkout |
| `osal_uipc.ko` | ILCE-6400 2.00: 38,940 B, `3743275bc964a280…`; ILCE-7RM4A 1.13: 38,864 B, `102b9c58679100bf…` |
| `qemu-system-arm` | E0820 final build `0b8013af2434b35b…` (runs v1, a1–a2, b1, na1–na5, nb1–nb5); temporary pad-only build `d435d2a221775ef9…` (nc1–nc6); this change `e1568cb70de967ba…`, 103,716,624 B (fa1–fa6, fo1–fo3, fx1–fx3, fy1–fy3, g1–g2) |
| plugin | [`emulators/qemu-a6400/tools/osal_uipc_fbwatch.c`](../../emulators/qemu-a6400/tools/osal_uipc_fbwatch.c), `body=a6400`; the runs used a build of the same code |

Run driver (scratch, not in the repository): `tools.research.qemu_wbi_media_flows` session and
`build_wbi_env` (the F01 environment of E0785/E0789; `NFC_RFDET_IDLE=1` was added by hand then
and is now part of it), plus the arm's option. Per run: fresh 4 GiB FAT32 card image; boot to live view (av-cam step 42); insert the
card; wait for the card repair and 60 s more; two-stage press (S1 1.5 s, S2 1.5 s); screendump
every 10 s for 240 s; eject; export; `verify_photo` (new decodable `DCIM` JPEG). Format JPEG:
the RAW+JPEG menu walk of E0789 did not reach the File Format item in the first run (v1),
and the CAIF frames and their receive path do not depend on the format. `-icount
shift=0,sleep=on` throughout. Six runs at a time, started 60 s apart.

Two harness limits were met and worked around in the driver only: with the F01 default eject
(about 22 s after the press) the plugin-slowed runs may not have finished writing, hence the
fixed 240 s; and `rear_panel.Qmp` gives QEMU 15 s to open its QMP socket, which `run.sh` (input
hashing) exceeds when six runs start together, hence a wait for the socket before connecting.

## 2. Mechanism on this body [C]

Static (both bodies' files, byte comparison and disassembly):

| | ILCE-7RM4A 1.13 | ILCE-6400 2.00 |
| --- | --- | --- |
| CAIF receive call / `sio_read` | `0x63AA2776` → `0x63AA23C8` | `0x63A5C7EA` → `0x63A5C43C` |
| copy stores: word / byte tail | `0x63AA18C8` / `0x63AA18F2`, `0x63AA18F8` | `0x63A5B93C` / `0x63A5B966`, `0x63A5B96C` |
| `osal_uipc` valloc / `+0xc` | `0x2958` / `0x2A8C` | `0x295C` / `0x2A90` |
| `alloc_fblock` ret, `free_fblock`, `fblock_init` | `0x4FD4`, `0x4FE4`, `0x504C` | `0x4FDC`, `0x4FEC`, `0x5054` |

The receive region `0x63AA1800..0x63AA2900` matches the shifted ILCE-6400 bytes in 1,985 of
2,176 halfwords. The parts the overrun goes through are byte-identical after the shift:
`sio_read` (`0x63AA23C8..0x63AA2400`) and the copy code from `0x63AA18A4` to `0x63AA191C`,
which holds all three stores. Around the call (`0x63AA2730..0x63AA27A8`) only two `bl`
displacements differ. The other differences lie elsewhere in the region and include
non-branch instructions; they were not analysed and the claim does not use them.

Dynamic (plugin `body=a6400`): it finds `osal_uipc` at `0x5F047000` and the fblock pool at
`0x6887BC20`, 0x643E0 bytes, in every run. Each received capture frame is logged with its
destination, block offset (always 20 = block + 12 + 8) and requested length. Example (v1):

```
SIOREAD cpu=1 ch=3 dst=0x6888edf4 len=20 lr=0x63a5c7ef blk_off=20 room=12 req=20 OVERFLOW
STORE_TO_FREE cpu=1 pc=0x63a5b93c pa=0x0888ee00 ... off=0 size=4 val=0x0
STORE_TO_FREE cpu=1 pc=0x63a5b93c pa=0x0888ee04 ... off=4 size=4 val=0x0
ALLOC_NULL cpu=0 pc=0x5f0499ec ...                 (and 319 more)
```

The 20 B body is copied to block + 20 and its last 8 bytes, zeros, land on the first two words
of the next block. When that block is free its first word is the free-list link, so the list
ends there and `alloc_fblock` returns NULL from then on. When the next block is in use (na1 and
a1 below) nothing is reported and the run looks normal; the plugin cannot see what that does to
the block's owner.

E0789's Oops addresses fall in this pool: `bad syscall: 6887c2e0` and `PC=0x6888002c`
(v4 run1) are inside `0x6887BC20..0x688E0000` [C for the range on these inputs; I that E0789's
boot placed the pool at the same address].

## 3. Runs [C]

Without `NFC_RFDET_IDLE` (E0820 final build, plugin on):

| run | option | overrun | stores into free blocks | failed allocs | kernel | JPG |
| --- | --- | --- | --- | --- | --- | --- |
| v1 | — (RAW+JPEG flow, F01 eject at about 22 s after the press; ended before 34 s guest) | 20 B, 14 B | 4 | 320 | none in the log | yes |
| a1 | — | 20 B, 14 B (both on used blocks) | 0 | 0 | NFC Oops 33.41 s | yes |
| a2 | — | 20 B, 14 B | 2 | 1,182 | NFC Oops 33.50 s, then guest reset and second boot | yes |
| b1 | `caif-capture-sync=on` | none | 0 | 0 | NFC Oops 33.49 s | yes |

In a2 the plugin also counted 1,816 stores into "free" blocks from kernel code `0x60256E14`,
all after the last failed allocation and just before the second `fblock_init`; they belong to
the reset, not to the overrun, and are not counted above.

With `NFC_RFDET_IDLE=1` (all A/B runs):

| runs | build / option | overrun | pool corrupted | failed allocs | Oops | JPG |
| --- | --- | --- | --- | --- | --- | --- |
| na1–na5 | E0820 final, no option | **5/5** | 4/5 (na2–na5) | 4–2,224 in 4/5 | **2/5** (na4, na5) | **2/5** (na1, na5) |
| nb1–nb5 | E0820 final, `caif-capture-sync=on` | 0/5 | 0/5 | 0 | 0/5 | 5/5 |
| nc1–nc6 | temporary build: lengths padded, timing default | 0/6 | 0/6 | 0 | 0/6 | 6/6 |
| fa1–fa6 | this change, defaults | 0/6 | 0/6 | 0 | 0/6 | 6/6 |
| fo1–fo3 | this change, `CAIF_FRAME_PAD=0` | **3/3** | 2/3 (fo1, fo3) | 6–2,991 in 2/3 | 0/3 | 1/3 (fo2) |
| fx1–fx3 | this change, defaults, **no plugin** | — | — | — | 0/3 | 3/3 |
| fy1–fy3 | this change, `CAIF_FRAME_PAD=0`, **no plugin** | — | — | — | **1/3** (fy1) | 2/3 |

Per run without the change:

| run | frames read | stores into free blocks | failed allocs | block in use re-allocated | result |
| --- | --- | --- | --- | --- | --- |
| na1 | 20, 10, 10, 14 (both overruns on used blocks) | 0 | 0 | 0 | JPG |
| na2 | 20, 10, 10 (no `(3,12)`) | 2 | 2,224 | 0 | stuck on `Processing...` for 240 s, no file |
| na3 | 20 only | 2 | 4 | 0 | black screen for 240 s, no file |
| na4 | 20, 10, 10, 14 | 6 | 1,031 | 1 | Oops 20.29 s: `PC 0xa5a5a5a4`, `LR free_cb+0x29c/0x4d8 [osal_uipc]`, `UTIMER2`; no file |
| na5 | 20, 10, 10, 14 | 8 | 1,228 | 1 | Oops 20.46 s: `osal_lock+0x70/0x94` ← `vpool_alloc+0x28/0x180 [osal_uipc]`, `UTIMER0`; JPG |

In every run with stores into free blocks the first one is av-cam's copy loop
(`0x63A5B93C`, or `0x63A5B966`/`0x63A5B96C` when only the 14 B frame hit a free block, na5);
the few later ones come from `osal_uipc` itself (`0x5F0471E0`, `0x5F047288`, `0x5F0472A0`,
`0x5F049D98`, `0x5F049DAC`) and follow the corruption. In na4 and na5 the block re-allocated
while in use is `0x08880000`.

With `CAIF_FRAME_PAD=0`: fo1 read all four frames, overran twice, 8 stores into free blocks,
2,991 failed allocations, one block in use re-allocated, no file; fo2 overran onto used blocks
only and wrote the file; fo3 read only `(3,0)`, 2 stores, 6 failed allocations, no file. fy1:
Oops at 20.38 s, `PC __k_is_user_cb+0x10/0x3c`, `LR free_cb+0x94/0x4d8 [osal_uipc]`, process
`uipc_dumper` (the OOM dumper, as in E0820), no file.

With the change the 24 B frames no longer enter the 32-byte pool (a 24 B message takes a
64-byte vblock), so the plugin logs only the two 10 B frames per run.

The press came between 9.0–9.9 s and 17.6–21.7 s of guest time (the kernel log lines around the
serial position at the press); both Oopses are after it.

Every JPG written, with or without the change, is the firmware's 819,200 B slot: SOI, EOI at
offset 799,295, then 19,903 zero bytes (the layout E9278 describes), 6000x4000, decodable. In
two runs with the change (nb1, fa2) live view had not come back 240 s after the press (shooting
OSD without the bars, file written); not investigated here.

ILCE-7RM4A regression with this build (E0820 recipe, `CAIF_CAPTURE_SYNC=1`, padding now from
`caif-frame-pad`), run plan of E0820, 2 runs: both wrote `DSC00001.JPG` (1,540,673 B, SOF0
9504x6336, MPF 1616x1080, EXIF thumbnail 160x120, `ILCE-7RM4A v35.35`), no Oops, no OOM dump
file, fblock pool free 311,936 B and 312,288 B at the end (E0820 f1–f6: 311,040–312,320 B).
g1 ran under the plugin with `body=a7rm4a`: it found `osal_uipc` at `0x5F045000` (the address
E0820 had passed by hand) and logged only the two 10 B frames in the pool, no reports.

## 4. E0789's Oopses, reattributed

| E0789 run | signature | now |
| --- | --- | --- |
| `/tmp/f01-raw-jpeg-review` | `PC=0xa5a5a5a4`, `LR=free_cb+0x29c/0x4d8 [osal_uipc]`, 18.716 s | **CAIF frame-length overrun** [C: identical signature reproduced in na4, absent with the change] |
| `/tmp/f01-raw-jpeg-final` | `osal_uipc` `free_cb`, `PC=__k_is_user_cb+0x10/0x3c`, 14.063 s | **CAIF frame-length overrun** [C: same PC in fy1 (`CAIF_FRAME_PAD=0`), `LR free_cb+0x94`] |
| `/tmp/f01-det-batch-v5` run6 | `uipc_dumper` `free_cb` | CAIF overrun [C for the class: fy1 is `uipc_dumper` in `free_cb`; I for that run] |
| `/tmp/f01-det-batch-v4` run1 | `bad syscall: 6887c2e0`, `uipc_proxy_1`, `PC=0x6888002c`, 10.454 s | CAIF overrun [I: both addresses are in the `osal_uipc` fblock pool] |
| `/tmp/f01-det-batch-v5` run4 | `nfc_rsrc_event_` `__bug+0x24/0x30` | NFC RF-detect deadline (E9278) [C: same BUG, LR `__migrate_enable`, in a1, a2, b1] |
| (E0789 summary) | `__migrate_enable` | NFC [I: it is the LR of the NFC BUG above] |

E0789's logs are no longer available, so these are matched by signature only. Neither cause is
an SMP or `PREEMPT_RT` emulation problem: one is the model's frame length, the other an
unmodelled NFC reader input.

## 5. Limits

- The real sub-micro frame lengths are not known; the fix chooses lengths outside the overrun.
- `build_wbi_env` now sets `NFC_RFDET_IDLE=1` as well, so F01 runs no longer hit the NFC
  deadline. `qemu_packaged_runner --no-nfc-rfdet-idle` still turns it off. On ILCE-7RM4A the
  E0820 runs logged no `nfc` line at all and ran past 200 s of guest time without the flag; this
  record does not say why.
- Pool state is seen only through the plugin; the plugin-free runs (fx1–fx3, fy1–fy3) show the
  outcome, not the pool. The samples are small (3–6 runs per arm); the claim rests on the
  mechanism seen in every overrunning run, not on the rates.
- JPEG only; RAW+JPEG was not re-run (the frames and receive path are the same).
- Inputs differ from E0789 in `emmc.img` and `ulogio.bin` (sec. 1).
- Two runs with the change did not return to live view within 240 s (sec. 3).

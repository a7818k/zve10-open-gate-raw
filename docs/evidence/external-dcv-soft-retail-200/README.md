# External receipt: DCV Soft 50% (`DcvSoft.mod`) and movie image-quality reads on ILCE-6400 retail FW 2.00 (`8.2.5.7`) — 2026-11-30

External contributor receipt (local lab, not an upstream physical test). Target: public-updater
build `8.2.5.7`, `av-cam.bin` SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`,
retail `/usr/sabin` (`nflasha15`). Tools: retail disassembly, host Python, Unicorn (the mod's own
code), the E0786 QEMU machine with Mod Loader v2 and the `nfc-rfdet-idle` machine option (#678).
**No physical camera, no recorded picture, no measured image quality.**

## 1. Movie `dcv_psf` table selection (retail)

`job_YC_MovItp_CalcParam_Sync` (`0x639A2050` → `0x6397137C`) calls the `dcv_psf` loader
`0x6395C414` (site `0x6397149C`), then `DFENR` (`0x6397B988`), `CAMNRSTL` (`0x63977E7C`) and
`CAMNRMOV` (`0x6397EB20`) every frame. The loader stores the chosen path at `ctx+4`
(`0x6395C97C`) and reads the file (`0x63D41B74`) only when `ctx+0x108C` is nonzero.

| Class `sel[0xBE0 + sel[0xBB4 + mode]]` | Flag `sel+0xBEC` | File |
| --- | --- | --- |
| 1 | bit `0x02` | `dcv_psf_table_movie_4k.bin` |
| 1 | — | `dcv_psf_table_movie.bin` |
| 2 | bit `0x04`, `ctx+0xC4 == 0` | `dcv_psf_table_movie_bayer.bin` |
| other | bit `0x10` with two further conditions | `dcv_psf_table_macro_movie.bin` (absent on retail `/usr`) |
| anything else | | `dcv_psf_table_movie.bin` |

The selection object is `GOT+0xA654 → 0x64420D08` (zero in the image). The selector byte
`0x6435DDB8` read in E0608/E0609 is written only when `cfg+0x1F == 8`, on every branch; a zero
selector does not identify the file.

QEMU, stock (traces t1/t3/t5, RAM dumps t6/t7 at live view, after ON, after a recording, after OFF):
path `dcv_psf_table_movie.bin` for both pipelines in every call; only mode 23 maps to class 1; flag
byte `0xBEC` = 0; load flag 0; `dcv_psf_desc` (`0x6435DD44`) and buffer pointers (`0x6435DDE0`) zero
throughout. **In these sampled stock runs (live view, a 15 s HD recording, ON/OFF) the emulator never
read a `dcv_psf` table**, so it cannot show which table a real body loads, or when. Other modes
(4K, high frame rate, S&Q) were not sampled. The Bayer table needs class 2, flag bit `0x04` **and**
`ctx+0xC4 == 0`.

## 2. `DcvSoft.mod` ("DCV Soft 50%")

`mods/dcv_soft/`, package `mods/ilce_6400_8257/DcvSoft.mod` (2,344 B, SHA-256
`481713ef0cf26278024125bd6a6a093a398564972813caed7a6595a55dca49c0`). Corrected layout per E0678;
generator `tools/research/dcv_psf_table.py`.

**Package history.** The QEMU runs t6, t7 and t8 below ran the earlier package (1,968 B,
`ac736c0454ed57fd0ea1c41a5d8176d2efdf0620ad43bd77cf163ea0cc9ed50f`). The current package adds, after review:
OFF detaches a `/usr/sabin` path only when the mod's own staging file is mounted there (same
`st_dev`/`st_ino` through `stat64`), so another actor's bind with the same half-strength bytes is
left alone (`f`); every detach is checked (`e` OFF detach error, `k` ON rollback detach failed, `v`
rollback completed); the staging directory must be a real directory (`d` otherwise) and a staging
file is opened with `O_NOFOLLOW` after an `lstat` type check (`w` for a link). The table bytes and
their FNV-1a are unchanged. The current package is checked in Unicorn only; QEMU was not re-run.

| Table | Stock FNV-1a 32 | Half-strength FNV-1a 32 |
| --- | --- | --- |
| `dcv_psf_table_movie.bin` (10,728 B) | `c895f1e0` | `6d9baa01` |
| `dcv_psf_table_movie_4k.bin` (10,728 B) | `f7a5de6e` | `3c2f6e07` |
| `dcv_psf_table_movie_bayer.bin` (18,288 B) | `3075f916` | `4ed6a75f` |

- Unicorn (current package): `tests/test_dcv_soft_mod.py`, 21 tests OK (generator byte equality,
  ON/OFF, idempotence, lost state, foreign or missing tables, writes only under `/tmp_bt/mods/`,
  3/5-gain mutant mounts nothing; a foreign bind with identical bytes survives ON and OFF; failed
  detaches reported; stale staging links refused; generator input validation).
- QEMU run t6 (earlier package; Mod Loader v2, real Mods menu, ON at boot + 2 min, then a 15 s HD recording and a
  power-off with the mod ON): log `DCV_ON  g=1/2 mov=m 4k=m bay=m`; `/proc/mounts` lists the three
  `tmpfs` binds over `/usr/sabin`; `mlv2_guard fnv` of the visible files = `6d9baa01`, `3c2f6e07`,
  `4ed6a75f`; the guest kernel has no mount namespaces (`/proc/1/ns` absent), so every process sees
  the binds. Clip `C0001.MP4` 4,197,977 B, valid; 0 kernel BUG.
- QEMU run t8 (earlier package): ON then OFF from the Mods menu before a recording: log `DCV_OFF g=1/2 mov=u 4k=u bay=u`
  (each `u` = the stock FNV-1a is visible again), no `/usr/sabin` entry left in `/proc/mounts`; clip valid.

## 3. Persistence (t6 = mod ON through power-off, t7 = 3/5-gain control build, same keys)

| Check | t6 | t7 |
| --- | --- | --- |
| Mod log | `mov=m 4k=m bay=m` | `mov=v 4k=v bay=v` (nothing mounted) |
| eMMC bytes written | `/setting` 843,937 · `/tmp` 1,958,195 · `nflasha4` 25,105 | 843,937 · 1,958,195 · 25,084 |
| `/setting` files | `Backup.bin` rewritten (save count 2), `Backup.bak`, `gps/` | same |
| Saved `Backup.bin` vs packaged | 8 B at `+0x8`, `+0x20..21`, `+0x2C`, `+0x65E00..03` | same offsets |
| Backup RAM T1 → T2 (ON) | 1 B (`0x64B80`, Sony counter) | 1 B (`0x64B80`) |
| Backup RAM T1 → T5 | 55 B | 95 B |
| t6 bytes not also changed in t7 | **0** | |

The mod writes no physical memory (no `/dev/mem`); its files are on tmpfs and its mounts are kernel
state. `nflasha4` holds Sony's clip records. **Result: in the emulator the mod writes nothing
persistent.** The power-off save does not reach `/setting` in this emulator (as in E0797).

## 4. Other leads read in the same runs

- `YC: CalcCnr` (`0x63977750`): only callers in `CAMNRSTL`; `CAMNRSTL::job_YC_CalcParam` uses
  ApiIdx 2 and runs every frame in the video sequence; QEMU live view: ApiIdx 2, branch `0x63977786`,
  E2341 site `0x63977AD0` reached, E2345 site `0x63977952` not reached. CAMNRSTL takes its six
  switches from NR working copy `+0xA60..+0xA65` (`0x63975820`), not from bytes 0..5 that Movie NR
  Off clears.
- OPTION quality fields (`0x63A82740`, E1836): single caller in `ScalarInfraSequenceJpeg::open`
  (`0x63A82942`); not executed in live view.
- S-Log3 EC record 31: retail VA `0x63E3C9D8`, SHA-256 `bc1d67e3…`; equals Sony's published
  S-Log3 within 0.99 codes rms under the upstream knot model; flat at 803 from 13-bit input 4096
  (4.94 stops over 18 % grey) to 8191. Not selected in the emulator (PP OFF). No curve was written.

## 5. Limits

The emulator's ISP applies no deconvolution or NR, the DFE produces synthetic Bayer and the encoder
is a stub: nothing here measures sharpness, noise or bitrate. Kernel effects quoted in the mod
README are a host model with an assumed Q14 scale. Pressing the shutter in this emulator crashed the
guest kernel (exception monitor, `UTIMER0`, null PC); no recording was captured in the three runs with the
`avtrace` plugin attached (t3: the lab VM stopped; t4: guest exception after the shutter press; t5:
the rear LCD went dark before REC), so the recording phase was observed through RAM dumps (t6/t7),
not through traces.

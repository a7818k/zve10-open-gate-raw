# Plan: one WiFiSync mod for several bodies and builds (camera profiles)

Status: proposal, for discussion before any code PR. Feedback welcome on every point below.
Plans are not evidence: every fact below is in an existing record, in a record proposed alongside
this plan (E2763 to E2766), or in the record that comes with the WiFiSync suspend fix (E2760). Each
record says how the fact was checked.

## Why

Today WiFiSync's per-body values are compile-time constants in the `TARGET_*` blocks of
[`mods/wifisync/wifisync_mod.c`](../../mods/wifisync/wifisync_mod.c). They cover:

- the library sizes and first-4-KiB FNV pins;
- the `ConPutWriteStill` hook offset and its 12 original bytes;
- the six Fsys entry points.

Each new body or build means a new target and a new `.mod`. We already have two builds of the same
ILCE-6400 2.00 (8.2.5.7 and 8.2.6.0), and an ILCE-6400A 1.01 owner who would like to test.

## What we measured (ILCE-6400 2.00 build 8.2.5.7 vs ILCE-6400A 1.01)

These are read-only comparisons of the `/usr` files. No firmware bytes are in this plan or in the
repository.

- Exported names are shared at 99.6 to 100 % across `libmpr.so`, `libInfraFsys.so`, `libObj.so`
  and `viewUnified2.so`.
- No function kept its address. 14 to 32 % are byte-identical, and 91 to 99.7 % are identical apart
  from addresses.
- WiFiSync pieces:
  - `MprMonCtrl::ConPutWriteStill` is exported on both under the same name, with the same size
    (304 bytes) and the same 12 hooked bytes (`libmpr.so +0x8791A4` vs `+0x869F18`).
  - The six Fsys entry points are exported on both under the same names and sizes, all shifted by
    `+0x60`, with identical first 16 bytes.
  - The `/sys/power/state` writer is in `im.elf` on both, with one unique string and one caller
    (E2760 for the ILCE-6400 2.00 and 8.2.6.0 files).
  - The Wi-Fi stack: `bcmdhd` is the same driver version (1.141.67) rebuilt, the BCM4339 firmware
    differs (6.37.39.81 vs 6.37.39.113), and the nvram file and Sony's Wi-Fi scripts are identical.
  - WL_REG_ON is port group 9, bit 18 on both (E2763).
  - `wpa_cli` and `iw` are missing on the 6400A, and neither body has `tee` (E2763).
- Across 39 known hook sites (Menu Touch, Mod Loader v2, Mods tab icon, WiFiSync):
  - 31 (79 %) are found by exported name or by a unique masked byte pattern that lands on the 6400A
    port's own address;
  - 4 give 2 or 3 candidates including the right one;
  - 2 are data tables with no anchor;
  - 2 are the Menu Touch sites where the two ports use different symbols (see the questions below).
- This matches what the mods map already records in C24: between 8.2.5.7 and 8.2.6.0, the libmpr
  hook and the Fsys entry points have the same offsets and bytes.

## Wider check: 7 more firmwares

A read-only profile tool tries, in order: the exported name, a masked byte pattern learned from the
known bodies, then a unique string. Anything doubtful is flagged for a person, never guessed. It
was run on owners' dumps and updater files and read only their `/usr` and root partitions. The tool
is not in this repository yet.

| Body | Menu Touch | Mod Loader v2 | Mods tab icon | WiFiSync |
|---|---|---|---|---|
| ILCE-6100 (build 8.2.6.0) | 2 sites need a person | automatic | automatic | automatic, then 2 values read on the camera |
| ILCE-6400 2.00 (8.2.5.7 and 8.2.6.0) | 2 sites need a person | automatic | automatic | automatic |
| ILCE-6400A 1.01 (8.2.7.6) | 2 sites need a person | automatic | automatic | automatic |
| ILCE-7C 2.00 (8.2.6.0) | 9 sites need a person | 1 site needs a person | 1 site needs a person | 2 sites need a person, then 2 values read on the camera |
| ILCE-7RM3A (8.2.6.0) | 11 sites need a person | 5 sites need a person | 1 site needs a person | automatic, then 2 values read on the camera |
| ZV-E10 2.02 (8.2.7.6) | 8 sites need a person | 2 sites need a person | 1 site needs a person | 2 sites need a person, then 2 values read on the camera |
| ILCE-6700 2.00 (14.0.1.0) | not applicable: AArch64, CXD90057 | n/a | n/a | n/a |

"Read on the camera" means a value that exists only on the body itself, to be read with its owner.

Blind checks:

- The 6400 8.2.6.0 dump was never used for learning. Against the values our mods use, 40 of 45
  are identical, 3 are the same function reached through a different PLT/GOT path, 2 are flagged,
  and none is wrong.
- Against the repository's existing Mod Loader v2 targets: the ILCE-6100 matches 12 of 12 values.
  The ILCE-7C matches 9 of 12. Two of the others are `SET_TEXT` and `SET_MODE`, where the tool is
  right and the repository's values are 0x40 off (E2766, fixed in its own PR).

Not established: no build from this plan has run on a physical 6400A yet. Mod Loader v2 already
runs on at least one physical 6400A, as reported by its owner. In QEMU it boots to the UI from a
raw 6400A dump, installs, and Menu Touch Full toggles with no Oops (E2765).

## Proposal

1. **Camera profiles.** One small JSON per body and build, with only addresses, sizes and hashes:
   - library sizes and FNV pins;
   - hook offsets and the FNV of their original bytes;
   - Fsys export names and offsets;
   - the suspend-hook fields;
   - the model, firmware, build and target strings for `/status`.

   A generator turns them into one header.
2. **Runtime selection.** At ON, the mod fingerprints the running libraries and picks the matching
   profile. No match means a clean refusal, with a log line and a `/status` reason. It never
   guesses.
3. **A host-side profile tool.** It reads an `im.elf` and the libraries (from an updater tree or a
   dump, read-only) and fills a profile. It tries the exported name first, then a masked byte
   pattern, then a unique string. Anything doubtful is flagged for a person instead of guessed.
4. **The existing checks stay.** That covers the size, hash and prologue checks in the mod and Mod
   Loader's original-byte check before patching.
5. **Mod Loader v2 stays per target**, as today.

## Small steps we would send, in this order

1. The suspend fix for 8.2.5.7 (evidence: E2760), already run on a camera: sync resumed by itself
   after a real power-save sleep. Plus the big-folder fixes.
2. The `ap.sh` fixes: BusyBox has no `tee` on either body, so the network-buffer tuning never
   applied; and `wpa_cli` may be absent (E2763).
3. Suspend-hook profiles and the profile tool with a `check` mode. An 8.2.6.0 owner can run it on
   their own `im.elf` to see whether the 8.2.5.7 profile already matches; nothing leaves their
   machine.
4. Full camera profiles in WiFiSync, and the 6400A profile, after one supervised session on a real
   6400A.

## Questions for reviewers

- Are JSON profiles under `mods/wifisync/` (addresses and hashes only) acceptable, or would you
  prefer them elsewhere?
- Should the same profile format serve other mods later (Menu Touch, the Mods tab icon), or stay
  WiFiSync-only for now?
- A 6400A owner already runs Mod Loader v2. Would a supervised WiFiSync session on that body be
  welcome once the profile PR is up?
- Things we noticed while comparing, each in its own documentation PR:
  - The two Menu Touch ports differ at one child-lookup site: `getSubItemByIndex` (6400A) vs
    `getSubItemBySRNum` (6400). We cannot tell offline which is right. A second apparent difference
    (`Widget::calcFinalMode` vs an unnamed function) is not one: `calcFinalMode` is a wrapper that
    jumps to that function on every build (E2764).
  - E0679's 6400A identity table is wrong for five files, for example `libmpr.so` is
    12,666,664 B, not 11,363,404 B; the other records about that firmware agree with a 6400A 1.01
    dump (E2764).
  - In the Mod Loader v2 A7C target, `SET_TEXT` and `SET_MODE` were 0x40 below the
    `setTextDirect@plt` and `setMode@plt` entries of the 7C 2.00 `viewUnified2.so` (E2766, with the
    fix and a test).

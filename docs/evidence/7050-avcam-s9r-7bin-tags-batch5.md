# E7050: Shard 9R 7-Binary Linked Unicorn Closure of the HS, TOP & WARNING Tags, and the Not-Replayable `ddl_jpeg_*` Pair (`95.98% -> 96.00%`)

- **Date:** 2026-12-02
- **Status:** Verified offline (whole-image Thumb-2 PIC + SQLite + `.data` table census + order-independent 7-binary linked Unicorn execution with 4-KiB COW dirty-page rollback, bounded per-iteration replay of two task loops, live SFRA state-machine replay)
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`9R` tags only; `functions` counters untouched at `42,632 SPEC_READY`). Every other shard is unchanged.
- **Maturity Advancement:** `95.97970229% -> 96.00376646%` (`+0.02406417%` overall; `tags`: `710 -> 713 SPEC_READY`, `15 -> 12 DECOMPILED`, `23 UNMAPPED` unchanged; `S9R` tags: `598 -> 601 SPEC_READY`, `8 -> 5 DECOMPILED`)

## 1. Input & Tool Identities

| Artifact / Binary | Base / Load VA | SHA-256 / Provenance |
| --- | --- | --- |
| Sony updater | n/a | `Update_ILCE6400V200.exe`, ILCE-6400 Ver. 2.00 (update `00016147`), SHA-256 `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`, unpacked locally with `tools/research/unpack_firmware.py` (`ma1co/fwtool.py` `cdba742`); nothing from it is committed |
| `av-cam.bin` | `0x635C6000` (ORIL v4) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (`0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, 16,674,456 B) |
| `vmlinux.bin` | `0x60108000` | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `osal_uipc.ko`, `liro.ko`, `backup.ko`, `utimer.ko`, `dmm.ko` | `0x00100000..0x00900000` | `nflasha15_unpacked/kmod/*.ko` + `DmmConfig.bin` + the preset, all hash-checked by `tests/test_avcam_s2d_seven_binary_tags_and_contracts.py` |
| Index | n/a | `python -m tools.research.avcam_indexer build <av-cam.bin> --out artifacts/analysis/avcam-map` (58,144 functions, 285 commands, 748 tags) |
| Verification suite | `tests/test_avcam_s9r_7bin_tags_batch5.py` | 7-binary VM of `E7048`, extended as described in section 2 |

All addresses below belong to build `90d515cf`. The `E4029` text kept in the shard notes uses build `dd8f8d0c` addresses and is not changed.

## 2. Why These Tags, and What Changed in the Harness

All 23 `UNMAPPED` items left in the shards are `[TAG]` strings that earlier records (`E1841`, `E1921`, `E4018`, `E4020`, `E4021`, `E4029`) show to have no code reference of any kind. Promoting one would be a guess, so none is touched. The nearest real step is the `DECOMPILED` tags that were kept static because the replay harness is bound to `90d515cf` and the notes were re-baselined on `dd8f8d0c`. This change replays five of them on the matching image.

1. **Rollback now covers Python-service writes.** `E7048` restores pages that the guest dirtied (`UC_HOOK_MEM_WRITE`). Writes made by the VM's own Python services (`kmalloc`, `vfs`, UIPC hooks) and by the test's buffer setup go through `Uc.mem_write` and raise no hook, so they survived the rollback. With the eight plain consumers below this made `0x636d82b8` fail with `UC_ERR_INSN_INVALID` after `0x636d8280` had run (alone it passes): `osal_uipc.ko` executed a call whose return lands on a data word (`pc 0x10441c`, the word after `bl 0x1f800c4` is `0x00105ed0`), i.e. an assertion-style `BUG()` on inconsistent OSAL state. The bytes of `.text` at that address were identical before and after, and `ctl_flush_tb()` did not change the outcome. The test now wraps `mu.mem_write` to snapshot the page first, and the same sequence passes in both orders.
2. **Plain replay.** `0x636d8248`, `0x636d8280`, `0x636d82b8`, `0x6385c454`, `0x6385c5ce`, `0x6385c7a6`, `0x63764768`, `0x63752138` return to `ret_base` with SP preserved, `r4..r11` preserved and `stub_hits == []`, ascending and descending. A code hook confirms that each starts exactly twice and that **none of their string-load sites executes** (section 4).
3. **Task loops, one iteration at a time.** `0x636d8348` and `0x6376400c` never return. Each iteration is run to a stop address with `until=`, messages are delivered through the genuine OSAL calls (`0x635dd4ac` get buffer, `0x635dd3e8` send), the paused task keeps its own stack (`0x01F19F00`) and the CPU context is saved around each `call_fn`. Unicorn caches translated blocks across `emu_start`, so `ctl_remove_cache` is called before each start and `begin == until` is split in two (this is the technique of `E6009` for the same task).
4. **`0x63a84f7c` on the live SFRA state machine.** `r0 = 0x643a7080` (state singleton, vtable `0x645007f8`, slot 2 is `0x63a84f7d`), `r1 = 0x643a64b0` (live SFRA object, vtable `0x645007b0`). The input SDS descriptor is built as in `tests/test_avcam_s2d_sfr_sfra_and_full_functions_closure.py`; the firmware's own start method `0x63a84378` runs to `0x63a8452e`; the width goes to `ctx+0x3f0` and a DMM block `0x273` to `ctx+0x114` with the allocator `0x63a7d834`. In the variant that reaches the log site the `DmmConfig` pool of block `0x273` (4 blocks) is exhausted with the same allocator, so the allocation inside `0x63a84f7c` really fails and the firmware's retry loop runs. Nothing is faked.

## 3. Promoted Shard `9R` Tags (`3 DECOMPILED -> SPEC_READY`)

| Tag | Strings | Load sites | Consumers | Replay |
| --- | ---: | ---: | --- | --- |
| `HS` | 10 | 12 | `0x636d8248`, `0x636d8280`, `0x636d82b8`, `0x6385c454`, `0x6385c5ce`, `0x6385c7a6`, `0x636d8348` | six plain; `0x636d8348` is the `tsk_syshs` loop on queue `0x00c20219`, stop `0x636d855e`, `SP = entry - 0x50`, `r9..r11` preserved |
| `TOP` | 2 | 2 | `0x63764768`, `0x6376400c` | one plain; `0x6376400c` is the `[TOP]` loop on queue `0x000b047e`, stop `0x63764016`, `SP = entry - 0x48` |
| `WARNING` | 2 | 2 | `0x63752138`, `0x63a84f7c` | one plain; `0x63a84f7c` on the live SFRA object |

14 strings, 16 load sites and 11 unique consumer functions. The census (whole-image `ldr`/`add pc` pass plus `.data` table resolver, same code as `E7048`) finds no dead string in the three tags, and the test asserts that the consumer set equals these 11 functions.

### `0x636d8348` messages (word 0 = command, word 1 = queue id, word 2 = argument)

| Message | Instructions | Load site executed |
| --- | ---: | --- |
| `1, 0x000b047e, 0x77` subscribe | 2,537 | `ldr 0x636d84d8` (`reg_id`, string `0x63ecfad3`) |
| `0` broadcast; the genuine send to `0x000b047e` succeeds | 2,260 | none |
| `2, 0x000b047e` unsubscribe | 1,424 | `ldr 0x636d850e` (`unreg_id`, string `0x63ecfaf3`) |
| `1, 0x00c2ffff, 0x77` (queue id OSAL does not know) | 1,352 | `ldr 0x636d84d8` |
| `0` broadcast; genuine OSAL failure inside `0x636d81a4` returns `-2` | 1,900 | `ldr 0x636d8476` (`exec_interrupt_msg err`, string `0x63ecfaa6`) |
| `2, 0x00c2ffff` | 1,424 | `ldr 0x636d850e` |
| `4` (out of range, `bhi.w 0x636d8536`) | 312 | none |
| `3` shutdown (`r4 = 1`) | 312 | none |
| shutdown tail `0x636d855e -> 0x636d8572` | 1,283 | none |

### `0x6376400c` iterations

| Iteration | Instructions | Load site executed |
| --- | ---: | --- |
| empty queue: genuine `osal_rcv_msg_tmo(0xb047e, -1)` returns `0xfffffc03` | 5,392 | `add 0x63764020` (`MESSAGE RECEIVE ERROR`, string `0x63eebdab`) |
| message `02 00 00` (unknown category) | 2,047 | none |
| messages `00 00 00`, `00 01 00`, `01 00 00`, `01 01 00` (first handler of each table) | 3,395 / 414 / 65,776 / 2,835 | none |
| message `00 00 09` (index out of range) | 1,109 | none |

### `0x63a84f7c` variants

| Variant | `r0` | State after | Load sites `0x63a84fe4` / `0x63a84fe8` |
| --- | --- | --- | --- |
| mode 0 | `0x0` | `0x643a707c` | not executed |
| mode 1, allocation succeeds | `0x0` | `0x643a707c` | not executed |
| mode 1, pool of block `0x273` exhausted | `0x8000` | `0x643a7084` (idle) | executed 2,501 times each |

The variants run in the order mode 0, mode 1, mode 1 exhausted, mode 0 in one process and give the same results, which shows that the rollback restores the object, the SDS descriptor and the DMM pool.

## 4. Load-Site Coverage (What the Replay Does Not Show)

5 of the 16 load sites execute: `0x636d8476`, `0x636d84d8`, `0x636d850e` (`HS`), `0x63764020` (`TOP`) and `0x63a84fe8` (`WARNING`). The other 11 are decoded statically and were **not forced**:

- `0x636d826a`, `0x636d82a2`, `0x636d82f2`, `0x6385c490`, `0x6385c6bc`, `0x6385c852` (`HS`), `0x6375224e` (`WARNING`) and `0x6376477c` (`TOP`) sit on error or timeout branches. The eight plain replays return through the success path, and the test asserts that no site of those functions is hit.
- `0x636d8374` (`HS`, string `0x63ecfa55`) is on the receive-error path of `0x636d8348`. With an empty queue the receive returns `0xfffffc03` and leaves the message pointer at 0, and the firmware then dereferences it at `0x636d837c` (`ldr r3, [r4]`), so that iteration cannot finish; the first exploratory run of `0x636d8348` without a message stopped there with an unmapped read at `0x636d837c`. It is not in the passing block and is not asserted by the test.
- `0x636d8440` (`HS`, string `0x63ecfa81`) is guarded by the counter `0x645204f8`, loaded through the GOT slot `0x645a6620` (`r6 = 0x645a21e4`, offset `0x443c`), which must be at most 9 unsigned (`cmp r3, #9; bhi` at `0x636d843a`). In `av-cam.bin` the word is `0xFFFFFFFF` and nothing in the replay writes it.
- `0x636d8554` (`HS`, string `0x63ecfb15`) needs a failing OSAL free. During exploration OSAL accepted every free, including one of a message taken from another queue's pool; this observation is not asserted by the test.

Consistent with `E7044..E7048`, `SPEC_READY` here means that every consumer of the tag executes cleanly under genuine firmware, kernel and module code without synthesized returns. It does not mean that every log branch was observed.

## 5. Examined and Not Promoted: `ddl_jpeg_analyze_stream_info` and `ddl_jpeg_decode`

Both tags have one string each and one shared consumer, `0x639f5ab4` (`r0` = unit, `r1` = index into the resolution table at `0x63e2e720`). They stay `DECOMPILED`.

- The JPEG stream address is an immediate: `mov.w r0, #-0x4a000000` (`0xb6000000`) at `0x639f5af4`, stored to `sp+4` and `sp+0x20`; the output address `0xba000000` is also an immediate. Neither can be supplied through an input.
- Path: `0x63d67732 -> 0x63d686c6 -> 0x639f9c98 -> 0x63d687f6 -> 0x63d685ae -> 0x63c01d7c(0xb6000000, 0x10, 3) -> vmlinux arch_phys_to_noncache 0x6011f130`. There `cmnls r2, #0x70000001` at `0x6011f160` (`r2 + 0x70000001` carries when `r2 >= 0x8fffffff`) rejects the address, the conversion returns NULL and `memcpy` faults at `0x63ab8134` (called from `0x63d6884a`) after about 1,604 instructions.
- All 48 combinations of `r0 = 0..3` and `r1 = 0..11` fault identically with `stub_hits == []`. Neither error site pair (`0x639f5b74/0x639f5b78`, `0x639f5b8a/0x639f5b8e`) is reachable.
- A pass would need a patched kernel bound, a faked conversion result or a different address in the code, which the repository rules forbid. This agrees with `E5011`.

## 6. Verification Commands & Results

```powershell
python -m tools.research.unpack_firmware <path to Update_ILCE6400V200.exe>
python -m tools.research.avcam_indexer build <path to av-cam.bin> --out artifacts/analysis/avcam-map
python -m unittest tests.test_avcam_s9r_7bin_tags_batch5 -v
python -m tools.research.avcam_dashboard --check --out docs/avcam-map
python -m tools.research.render_avcam_status --write
python -m unittest tests.test_avcam_status_svg -q
python -m tools.research.knowledge_map check
python -m tools.research.ci_check --summary
```

The batch-5 suite skips when the local firmware is absent (same guard as `E7048`); skips are not passes.

## 7. Assumptions, Boundaries & What Is Not Established

- Only tag items in `S9R_residue.json` change. Function-level counters stay as they are; none of the 11 consumers is newly credited as a function here.
- The two task loops have no epilogue on hardware (`0x636d8348` ends in liro `exd_tsk`, which never returns, and faults in `set_prio` at `0x3022c4` if run in the VM), so "SP and `r4..r11` restored at return" is not shown for them; only the stop-point stack and `r9..r11` are asserted for `0x636d8348`. `r4` and `r6..r11` of `0x6376400c` are its working registers.
- In the VM the OSAL wait returns `0xfffffc03` on an empty queue because nothing else runs; on the camera the same call blocks. The `[TOP]` error line is therefore shown to be reachable from that return value, not observed on hardware.
- `0x63a84f7c` was started with the state that `0x63a85114` would leave (width and DMM block) written by the test, not by running `0x63a85114`, which also needs an RC/SDS source object. The exhausted-pool variant is a stress input; the firmware's own handling of it is what is replayed.
- No physical camera, `/dev/mem` read or USB access was used.

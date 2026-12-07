# E8154. CPU reads of DFE diagnostic strings during stock P and movie operation

Two independent offline ILCE-6400 v2.00 WBI sessions observed zero CPU data reads across the 811 bytes occupied by the 17 unresolved DFEOut literals, including their terminating NULs. Both sessions observed the original DFE reporting code pass two known format strings to the formatter and the formatter read them. The second session reached the stock movie recording screen.

## Input and observation

Both runs used the packaged Sony 00016147 inputs, four-core QEMU v11.1.3, the bars sensor model, the opt-in IIF1 model, the WBI logger configuration, `NFC_RFDET_IDLE=1` and a fresh 4 GiB emulated SD card. The stock `av-cam.bin` loaded at `0x635c6000` had SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The WBI, logger and QEMU revision are pinned in the [stock boot and controls recipe](8149-dfeout-stock-mode-trace-recipe.md).

The read observer registered a QEMU plugin v7 CPU data-read callback on every translated guest instruction. For each 1-, 2-, 4-, 8- or 16-byte read, it counted each watched interval that overlapped the access. The address filter accepted the original ORIL virtual address and aliases with the same low 28 address bits and the expected physical address. Each target match would retain its monotonic timestamp, CPU, instruction PC, LR, SP, literal start, VA, PA, width and returned value. Other intervals retained bounded samples and uncapped counters. The test also captured the original logger and formatter pointer arguments at entry. The boot and commands used ordinary virtual camera controls.

The target set combines the [16 unresolved E8141 operands](../../tests/test_dfeout_unresolved_string_operands.py) with the O2B literal `0x63ef28ad`. The observer expanded each address through the first NUL in the pinned input. It also watched 460 other strings from the fixed DFEOut shard lists and 188 additional string addresses referenced by indexed instructions between `0x6377c000` and `0x6379bfff`, inclusive. All 665 intervals are disjoint.

## Sessions and positive controls

| Observation | Run 1 | Run 2 |
|---|---:|---:|
| Host observation window, from launch through exit | 108.265 s | 98.347 s |
| Target intervals with a CPU data read | 0 / 17 | 0 / 17 |
| Other interval overlaps counted | 10,657 | 16,654 |
| Other distinct intervals read | 11 | 8 |
| Saved read samples matching stock bytes and physical address | 1,336 / 1,336 | 1,292 / 1,292 |
| Entries into both logger and formatter for each of the two controls | 43 each | 75 each |

Both sessions restored the guest, reached P live view, inserted the emulated SD, waited for the stock repair flow and settled for eight seconds. Run 1 held half-shutter for 1.5 s, then full shutter for 1.5 s and released it. The displayed exposure was 30 s. The subsequent MOVIE button press left P visible in the capture. Run 2 used a fresh boot and went directly from P to the menu. It pressed MENU, DISP, ISO and EXPOSURE four times, verified the displayed XAVC S HD 60p 50M setting, exited the menu, then pressed MOVIE. The final guest screen showed red REC and 0:00. This establishes entry to the recording screen. Media finalization was outside the observation window.

Both DFE controls arrived as `r0` at the native report wrapper `0x6393ff0c`. Literal `0x63ef3414` arrived with caller LR `0x637839b9` and `0x63ef360e` with LR `0x637846dd`. Each appeared as `r2` at formatter entry `0x63abea24` with LR `0x6393ff31`. CPU 2 subsequently read the initial byte of each at PC `0x63ac2782`, LR `0x63abb9c3`, from PAs `0x03ef3414` and `0x03ef360e`. Each actual byte value was `0x49`. These stock reporting paths occurred during normal operation. A separate Run 1 read illustrates why overlap counts alone carry less weight. PC `0x60258d34` read a 4-byte word starting at `0x63f17c4c`, which overlapped the watched interval beginning at `0x63f17c4e`. That event establishes a read of the bytes and leaves the semantic consumer open.

The read trace SHA-256 values were `afc805dbfc65eddb5ff883ed2a2b55065c4b89fc442c4cbb121cd24ea4597625` (Run 1) and `3a100ffa83b7920734914aecfc86c23795736c603288f3ec8efb6a020a2d5d10` (Run 2). Both exit records contained counters for all 665 intervals. The private observer source had SHA-256 `edadf18f828a667c220c07e5b9b95bfe7612bec9d5eb0900a2d6c1e7f174e046`. Its numeric interval manifest had SHA-256 `fbd32f5285e32ffaf53b53d1c2c5628a44439f163af81320037fe211e05ffa31`.

## Recheck the 17 targets and two controls with the repository observer

Build [tcg_trace.c](../../emulators/qemu-a6400/tools/tcg_trace.c) with the plugin compiler command in E8149, changing the source to `tcg_trace.c` and the output to `$RUNROOT/reads.so`. Use the E8149 session launcher. The following produces an additional `QEMU_EXTRA` argument from the original packaged image. Attach it before launching each session and use a separate output directory for each run.

```python
import hashlib
import os
from pathlib import Path
from tests.test_dfeout_unresolved_string_operands import UNRESOLVED

root = Path(os.environ["RUNROOT"]).resolve()
image = (root / "data" / "av-cam.bin").read_bytes()
assert hashlib.sha256(image).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base = 0x635c6000
watched = sorted(UNRESOLVED | {0x63ef28ad, 0x63ef3414, 0x63ef360e})
options = [str(root / "reads.so"), f"out={root}/reads.jsonl",
           "ring=0", "max_events=1000000",
           "probe=report:0x6393ff0c", "probe=format:0x63abea24"]
for start in watched:
    end = base + image.index(0, start - base) + 1
    options.extend([f"vmem={start - 15:#x}:{end:#x}",
                    f"mem={start - 0x60000000 - 15:#x}:{end - 0x60000000:#x}"])
print(" -plugin " + ",".join(options))
```

The repository observer matches access starts. The 15-byte prefix admits accesses that cross a literal's beginning. For each interval `[start, end)`, retain `mem` rows with `rw == "R"` and `size <= 16` whose VA range overlaps that interval or whose PA range overlaps the corresponding physical interval. Sum `repeat` per interval. Verify the event cap was not reached. The two separate `probe_hit` records provide the wrapper and formatter registers. Memory records provide CPU, PC, VA, PA, width and scalar values up to 64 bits. Per-read LR, SP, timestamps, 128-bit values and the other 646 watched intervals belong to the measured observer only.

The two completed sessions establish a bounded negative result for the 17 literals. An unexercised firmware path, an unrelated virtual alias, a DMA-side read or consumption from a previously copied buffer remains possible. Dashboard credit is unchanged.

## Native P2S output-report control

Five stock 60p and still snapshots have a disabled report mask at 0x6404046a. The captured P2S object at 0x641e452c contains a 124-byte used transmit region. Replaying the original selector block at 0x63790a1a enabled its report flag. The original reporter at 0x6378b2b4 then returned with zero external or service stubs. It used the size format at 0x63ef5a7e once and the outbound-page format at 0x63ef5a17 sixteen times. With the flag cleared it emitted zero reports.

For each of those sixteen outbound calls, the original copy instruction at 0x63ab8184 loaded a four-byte word at 0x63ef5a14. Three bytes overlap the tail of unresolved literal 0x63ef59ef before the start of the actual format at 0x63ef5a17. Every formatter argument pointed to the outbound-page format. No load in this replay overlapped 0x63ef5a98. The legitimate status getter at 0x6378b600 returns one status bit. The transmit-size rejection calls the logger with format 0x63ef5bba. These paths leave the receive-page and offset-error consumers open. The local receipt `artifacts/analysis/dfeout-ceiling/strings-p2s-output-log.json` has SHA-256 `b4145b6c2576c9186061126aff18775c74f1a781f65c652c50d36fe83a9c4205`. [Status and size branch replay](../../tests/test_dfeout_p2s_table.py)

# E1974 - `av-cam.bin` shard 2D: the `IMLDECSTAT`, `RcvMPR` and `rcraw_spatial_equal` consumers on the `dd8f8d0c` build

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of the capture
  `artifacts/qemu-a6400/inputs-a/av-cam.bin` with the Phase 0 SQLite index
  `loop/scratch/avcam-map/avcam_map.sqlite` and Capstone 5.0.7 Thumb disassembly.
  No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** 3 of the 10 `LOCATED` shard-2D tags are promoted to `DECOMPILED`:
  `IMLDECSTAT`, `RcvMPR`, `rcraw_spatial_equal`. Their consumer bodies were read on the
  `dd8f8d0c` build. No `SPEC_READY` claim is made.
- **Deliverables:** item `state`/`notes` for those three tags in
  [S2D_codecs_raw_aif.json](../avcam-map/shards/S2D_codecs_raw_aif.json). The tracked
  `docs/avcam-map/denominators.json` and the tracked shard baseline are unchanged.

## 1. Input and baseline (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `artifacts/qemu-a6400/inputs-a/av-cam.bin` | 16,803,048 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| `loop/scratch/avcam-map/avcam_map.sqlite` | 25,530,368 | index meta `image_sha256 = dd8f8d0c...` |

The tracked shards (including `S2D_codecs_raw_aif.json`) were written against the
`90d515cf` ILCE-6400 2.00 updater build (`16,674,456` B). That image is not present in this
checkout. This record deliberately re-derives the consumer addresses on the `dd8f8d0c`
capture that is present, and cites the `dd8f8d0c` SHA in each item note so the two
baselines are not confused. The tag names, the shard's 17 tag items and the command ids
are identical between the two builds; only the VAs and the code bytes differ.

ORIL base `0x635c6000`. Capstone `CS_ARCH_ARM` / `CS_MODE_THUMB` 5.0.7.

## 2. Method

The index tables `string_tag` (tag -> string VA) and `string_ref` (string VA -> consumer
function, site VA) give the candidates. Each candidate was then re-checked independently
of the index with a small resolver that:

1. disassembles the indexed function from its entry to the cited site;
2. finds the `LDR Rd,[pc,#imm]` / `LDR.W Rd,[pc,#imm]` literal load immediately before the
   site and reads the pool word at `((ldr+4)&~3)+imm`;
3. finds the matching `ADD Rd,pc` (Thumb `add Rd, PC`) within the next few instructions and
   computes `word + (add+4)`;
4. compares that address to the `string_tag` string VA and reads the NUL-terminated bytes
   from the image.

This is the same PIC idiom the index resolves as `via = base`. Every address below was
recomputed this way, not copied from the index.

## 3. Observations

### 3.1 `IMLDECSTAT` (2 / 2 strings resolved)

| String VA | Text | Consumer | LDR (pool) | ADD Rd,pc | Log call |
| --- | --- | --- | --- | --- | --- |
| `0x63f5ab14` | `[IMLDECSTAT]can't free yc` | `0x639d0920` | `0x639d09c2` (`0x639d0a5c`) | `0x639d09c4` | `0x63d6c784` |
| `0x63f5ab14` | `[IMLDECSTAT]can't free yc` | `0x639d0cac` | `0x639d0d2a` (`0x639d0d70`) | `0x639d0d2c` | `0x63d6c784` |
| `0x63f5aff6` | `[IMLDECSTAT]receive fatal_error_callback` | `0x639d1d04` | `0x639d1d2a` (`0x639d1d58`) | `0x639d1d2c` | `0x63d6c784` |

`0x639d0920` (352 B) and `0x639d0cac` (202 B) call the free helper `0x639d08c4` first and
emit the message only when it returns 0: `cbnz r0` at `0x639d09a0` and `0x639d0d08`
skips the log block. The logger receives `r1 = 0x68` and the source line in the `r3`
stack slot (`0x920` via `movw` at `0x639d09bc`; `0x88a` at `0x639d0d24`). `0x639d1d04`
(90 B; `push {r4,lr}; sub sp,#0x20`) logs `receive fatal_error_callback` unconditionally
(line `0xc94` at `0x639d1d24`) and then calls `0x63d67190` and `0x63d65e24`.

### 3.2 `RcvMPR` (7 / 7 strings resolved)

The consumer is indexed function `0x63679806` (1462 B), a decoder message handler. It
compares `r3` with `0x201` (`movw r2,#0x201` at `0x6367980c`, `cmp r3,r2` at
`0x63679814`), with `0x107` (`subs r2,#0xfa` at `0x63679822`), and with `0x1302` /
`0x9303` (`0x6367982c` / `0x63679836`). For message `0x201` it requires
`u32[r1+0x24] == 0x220` (`ldr` at `0x63679842`, `cmp` at `0x63679844`), copies 32 bytes
from `r1+8` to `SP+0x19c` (`0x6367984c..0x63679860`), and switches on the halfword at
`SP+0x19e` with `tbh [pc,r3,lsl #1]` at `0x6367988c` (`bhi 0x63679cd2` for cid > 6).
All seven tag strings are built in this one function:

| String VA | Text | LDR (pool) | ADD Rd,pc |
| --- | --- | --- | --- |
| `0x63ec5fc3` | `[%s][RcvMPR]DEC_OPEN` | `0x636798ac` | `0x636798b6` |
| `0x63ec5fd8` | `[%s][RcvMPR]DEC_START` | `0x636799b2` | `0x636799b6` |
| `0x63ec5fee` | `[%s][RcvMPR]DEC_CHGSPEED` | `0x63679a38` | `0x63679a3c` |
| `0x63ec6007` | `[%s][RcvMPR]DEC_NEXTFRAME` | `0x63679abe` | `0x63679ac2` |
| `0x63ec6021` | `[%s][RcvMPR]DEC_CLOSE` | `0x63679b38` | `0x63679b3c` |
| `0x63ec6037` | `[%s][RcvMPR]DEC_STOP` | `0x63679bbe` | `0x63679bc2` |
| `0x63ec604c` | `[%s][RcvMPR]DEC_NEXTTHM` | `0x63679c42` (`ldr.w r8`) | `0x63679c48` (site) |

The same function also builds `[%s]Err` at `0x63ec6064` (`0x63679cb4` / `0x63679cbc`) and
`[%s]Unknown cid : 0x%02X(%u)` at `0x63ec606c` (`0x63679cf4` / `0x63679cf6`). All ten
messages are passed to the logger `0x63d6c784`; the `%s` argument is the state-name
pointer built by the same function.

### 3.3 `rcraw_spatial_equal` (1 / 1 string resolved)

The only string, `[NSX_OPD]: [rcraw_spatial_equal]Invalid idx:%d` at `0x63f0442c`, is
referenced once, in indexed function `0x6377648c` (856 B):

- `ldr r0,[pc]` at `0x637766f0`, pool word at `0x637767d8`;
- `mov r1,r7` at `0x637766f2` (the index argument);
- `add r0,pc` at `0x637766f4` -> `0x63f0442c`;
- `bl 0x637732f8` at `0x637766f6` (the logger).

The guard is `cmp r7,#0xf` at `0x637766ea` + `bls 0x637766fa`, so the diagnostic is
emitted only when the index `r7 > 15`. The rest of `0x6377648c` computes RAW
spatial-equal geometry and does not contain this tag.

## 4. Reproduce

```text
PYTHONPATH=tools/research python3 - <<'PY'
import capstone, struct, sqlite3
data = open('artifacts/qemu-a6400/inputs-a/av-cam.bin','rb').read()
BASE = 0x635c6000
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
# For each (fn, site, string VA) above: disassemble fn..site, read the pc-relative
# pool word, add (add+4), and read the NUL-terminated string at that address.
PY
```

The resolved strings, consumer functions and add sites in sections 3.1-3.3 are the output
of that check. The index's `string_ref` rows agree for 283 of 293 shard-2D references; the
10 disagreements are cases where a block loads two strings and the index keys the second
one. The three tags here are unambiguous because each string occurs in exactly one
consumer (or, for `IMLDECSTAT`, in a single function pair with the same message).

## 5. Alternative explanations and limitations

- The `dd8f8d0c` capture differs from the tracked `90d515cf` updater build; the VAs here
  are not interchangeable with the older shard notes. The older notes remain as history
  in the same item text only where they were already present; the new text is explicitly
  tagged with the `dd8f8d0c` SHA.
- `DECOMPILED` means the consumer body and the string attribution were read. It is not a
  full ABI/state-machine proof, so no item is promoted to `SPEC_READY`.
- The `RcvMPR` per-cid handler targets and the payload layout beyond the cid remain
  unestablished; the `IMLDECSTAT` caller chain and the `rcraw_spatial_equal` caller remain
  unestablished.

## 6. Next experiment

Read the seven `RcvMPR` cid arms to their handler calls (the blocks after each log at
`0x6367989e`..`0x63679cd0`) and record the per-cid targets, then the `IMLDECSTAT` free
helper `0x639d08c4` return contract. Both are static reads on the same image.

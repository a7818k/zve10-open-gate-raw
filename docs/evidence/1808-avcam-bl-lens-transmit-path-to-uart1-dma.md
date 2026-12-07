# E1808 - `av-cam.bin` BL lens transmit path: frame, queue, DMA and UART1

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  and ARM disassembly. No camera, USB, `/dev/mem`, SD, lens or emulator operation was
  performed.
- **Status:** the body-to-lens (`BL`) transmit path is followed from the frame builder
  to the DMA start and its UART1 destination. E0700's wire framing is verified in the
  original code and made exact. Shard 2F: function `0x638593a0` `UNMAPPED` ->
  `LOCATED`; tag `BL` stays `LOCATED` with extended notes. Shard 9R: 6 functions
  `UNMAPPED` -> `DECOMPILED`, 4 functions `UNMAPPED` -> `LOCATED`.
- **Related:** E0648 and E0718 (frame slot, item and capability-gate layer, read from
  code), E0700 (QEMU lens bus model that first stated the framing).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. All addresses are virtual addresses in the ORIL mapping.
"PIC" below means a `ldr rX, [pc, #imm]` literal followed by `add rX, pc`; every PIC
target was computed from the literal and the `add` address + 4.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200_fixed\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map-lens
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages in 77.3 s
```

Tool revision: `main` at `c72af3f` (base of this change: `ec44286`, no change under `tools/research/` or `src/` in between). Attribution used the index tables `function`,
`call_edge`, `string_ref` and `mmio_ref`, then Capstone disassembly of each function
named below. Three whole-code scans supplemented the index, because the index has no
edges for these: PIC pairs whose target falls in a given RW range; Thumb-2 `B.W`/`BL`
(T4) encodings whose target is a given function; and 4-byte-aligned data words equal
to a given function address with the Thumb bit set.

## 3. Findings

### 3.1 Frame builder `0x63d0ccc6` (verifies E0700)

The only caller is the wrapper `0x63d12c22`, which copies a request
`{u8 flags; u8 *buf; u16 n}` (offsets `+0`, `+4`, `+8`) and passes its second
argument through. With payload length `n` and that argument `b4`, the builder writes:

| Offset | Value |
| --- | --- |
| `[0]` | `0xF0` |
| `[1]`, `[2]` | `n + 8`, little-endian: the whole frame length |
| `[3]` | request flags, bits 0..2 only (`bfi r3, r2, #0, #3` on zero) |
| `[4]` | `b4` |
| `[5 .. 5+n-1]` | payload, already in `buf` |
| `[5+n]`, `[6+n]` | checksum, little-endian |
| `[7+n]` | `0x55` |

The checksum `0x63d0ccae` is a 16-bit sum of bytes (`uxth` after each add) over
`n + 4` bytes starting at `[1]`, that is length, flags, `b4` and payload. Before it
writes, the builder calls `0x638283cc` with `(n + 8 + 15) & 0xFFF0` (the frame length
rounded up to 16); the return value is not used. It ends with a tail branch to the
queue push `0x63828664`.

This matches E0700's `0xF0 <len16> <flags> <opcode> <payload...> <csum16> 0x55`
and adds what it left open: the length counts the whole frame, both 16-bit fields are
little-endian, the flags field is 3 bits, and the checksum is a byte sum over
`[1 .. 4+n]`. Whether `b4` is the opcode is not established here (3.3).

### 3.2 Transmit ring

The module state is at `0x645328ec` (PIC); the ring descriptor is at `0x645328e4`:
word `[+0]` points to an array of u32 entries, byte `[+4]` is the write index, `[+5]`
the read index and `[+6]` the modulus. All three helpers hold lock `0x18`
(`0x635dcfa4` / `0x635dcfc0`).

- Push `0x63828664`: `ring[w] = *(0x645328ec + 0x2c)`; if `w + 1 != r`, then
  `w = (w + 1) % mod` (`0x635da034`, remainder in `r1`).
- Pop `0x638286a0`: returns `ring[r]` and sets `r = (r + 1) % mod`.
- Empty `0x638286cc`: returns `w == r`.
- Init `0x638280d0` clears two arrays of 0x320-byte slots (the slot size E0648 found for
  received frames) and zeroes both ring indexes (`0x6382814c`).

The ring holds slot indexes, not pointers: the consumer `0x63828850` pops an index
`i`, takes the slot at `*(0x645328ec + 0x20) + i * 0x320`, copies `u16 slot[+4]`
bytes from `*slot` into the transmit buffer (through the `memcpy` veneer), passes
`*slot` to `0x63828330`, and returns the length. The transmit buffer is `*(*(0x645A21E4 + 0x5b04) + 0x14)`;
`0x63828f68` returns the same pointer. `0x645A21E4` is the module base E0718 used for
`BL_LENS_DATA`.

### 3.3 Senders and BL state

Two functions call the wrapper:

- `0x63857150` always passes `b4 = 0`.
- `0x63857aa4` passes `b4 =` the result of `0x63d1290e` (a branch to `0x63857a0c`) and
  builds a frame only when `1 <= n <= 0x440` (`subs r3, r4, #1; cmp r3, #0x440; bhs`).

Both call `0x63857108(2 or 1)` before and `0x63856ea4` after. These are accessors on a
structure whose pointer is `*(0x645A21E4 + 0xde4)` (PIC base computed at `0x6385710c`):
`0x63857108` stores its argument at byte `+0x200`, and `0x63856ea4` returns byte `+0x1d`.
`0x63857150` also stores two words at `+0x38`/`+0x3c` when the request's first byte is
2, or at `+0x40`/`+0x44` when it is 3 and `0x63d1279c` returns 0.

### 3.4 Transmit state machine `0x638593a0`

It is reached through the veneer table after the wrapper (`0x63d123cc` `b.w` the empty
test, `0x63d1255a` `b.w` the consumer) and logs `LIF: Async TransferState : %d %d` and
`LIF: [BL]CHECK_SENDDATA_ERR[%d] pwrMode:%d, pwrSeq:%d`. In order:

1. if the ring is empty, it tail-branches to the logger `0x6393ff0c` and returns;
2. if `0x63856ea4` (state byte `+0x1d`) is non-zero, it branches to `0x638595b6`;
3. it calls `0x63856e90(1)`, then the consumer, then `0x63828f68`;
4. it reads back `len = ([2] << 8 | [1]) - 8` and `flags = [3]` from the transmit
   buffer and calls `0x6385bc84(buf + 5, len, flags)`;
5. it branches on `flags == 1` (`0x638593f2`).

Its remaining calls (the index lists 41 call sites in it) were not followed.

### 3.5 Transmit kick `0x63829604` to DMA and UART1

`0x63829604(len, arg)` is the only function found that combines the transmit buffer with
the DMA driver:

1. stores `arg` at `0x642f3bd8`, calls `0x638294f8(1)`, gets the buffer
   (`0x63828f68`) and calls `0x63829074(buf, len)`;
2. calls `0x63a60470(1, 0)`: UART1 transmit DMA off (below);
3. calls `0x63a5a73c(1)`, then `0x63a5a844(1, &cfg, 0x638291ed)` with config bytes
   `cfg[0] = (old | 1) & ~2` with bits 2..4 = 1, `cfg[1] = 0x0d`, `cfg[2] = 0`; the
   third argument is a PIC code pointer (`0x63829646 + 0xfffffba7`), Thumb function
   `0x638291ec`;
4. computes `src = 0x63d0cb9a(buf)` and loads `dst` from `0x645329a0`;
5. only if `src`, `dst` and `len` are all 4-byte aligned: builds a descriptor
   `{dst, src, ctrl}` on the stack, with `len >> 2` in `ctrl` bits 8..20 and further
   fields in bits 0..7, and calls `0x63a5a9d8(1, &desc)`;
6. calls `0x63a60470(1, 1)`: UART1 transmit DMA on.

`0x63a60470(unit, x)` rejects a unit above 3 or one whose open flag is clear, then calls
`0x63a5fb64(unit, x)`, which computes the UART base `(unit << 12) + 0xF2000000`, writes
`x` into bit 1 of the half-word at `+0x48` and sets bit 8 of the half-word at `+0x30`.
On a PL011 these are `UARTDMACR.TXDMAE` and `UARTCR.TXE`. For unit 1 the registers are
`0xF2001048` and `0xF2001030`.

The DMA functions are identified through a named debug-command table at
`0x645594b0..0x64559524` (12-byte entries `{name, help, handler}`): `pbl_dmac_open`,
`pbl_dmac_close`, `pbl_dmac_set_func`, `pbl_dmac_set_start`, `pbl_dmac_set_sc_start`,
`pbl_dmac_check_status`. Their handlers (`0x63a5a46c`, `0x63a5a38c`, `0x63a5a2ac`,
`0x63a5a218`, `0x63a5a124`) call `0x63a5a844` (`set_func`), `0x63a5a9d8`
(`set_start`), `0x63a5a73c` and `0x63a5a808` (`close`). `0x63a5a9d8` rejects a channel
above 15 and a channel whose open flag is clear, then repacks the descriptor.

The destination `0x645329a0` is written by `0x6382934c`, which calls
`0x63d7b418(1, &0x645329a0)` at `0x638293d4`. `0x63d7b418` accepts units 0..3 and calls
`0x63d7b122`, which stores `(unit << 12) + 0xF2000000`. For unit 1 that is
**`0xF2001000`**, the UART1 base named in E0700 (PL011 data register at `+0x000`).
The UART register helpers near `0x63a5fc50` use the same `(n << 12) - 0x0E000000`
computation.

### 3.6 Index notes

- The only UART1 literal in the image is `0xF2001048` (`UARTDMACR`), loaded at
  `0x63a5fd3c` inside the 314-byte index function `0x63a5fc34`, which actually spans a
  run of small UART register helpers. The helper at `0x63a5fd3c` sets bit 1 of
  `0xF2001048` and reads bit 8 of `0xF2001030`: a UART1-only form of `0x63a5fb64(1, 1)`.
  Every other UART access computes the base at run time.
- `0x639c0008` and `0x639c0014` are `bx pc` interworking veneers to the ARM `memset`
  (`0x63ab877c`) and `memcpy` (`0x63ab8098`); Thumb disassembly of them is invalid.
- The consumer, the kick and five `pbl_dmac_*` handlers (`0x63a5a124`, `0x63a5a218`,
  `0x63a5a2ac`, `0x63a5a38c`, `0x63a5a46c`) have no direct `BL` caller in the index;
  they are reached through `B.W` veneers or the tables above.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 2F | function `0x638593a0` | `UNMAPPED` -> `LOCATED` (functions: unmapped 91 -> 90, located 0 -> 1) |
| 2F | tag `BL` | stays `LOCATED`; notes now cite E0648/E0718 and this record |
| 9R | `0x63d0ccc6`, `0x63d12c22`, `0x63828664`, `0x638286a0`, `0x63828850`, `0x63829604` | `UNMAPPED` -> `DECOMPILED` (read in full above) |
| 9R | `0x63857150`, `0x63857aa4`, `0x638280d0`, `0x6382927e` | `UNMAPPED` -> `LOCATED` (read in part) |

Function ownership was taken from `avcam_shards._own_domains` and `_propagate` on the
index above: of the eleven, only `0x638593a0` is owned by 2F; the other ten are in 9R.
Before promoting, `git grep` found none of these addresses in any evidence record or
shard on `ec44286`, so no count is promoted twice. Helpers that are not function starts
in the index (`0x63d0ccae`, `0x638286cc`, `0x63828f68`, `0x63d7b418`, `0x63d7b122`,
`0x63a5a844`, `0x63a5a9d8`) are described but not counted.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every address, constant, field offset, branch and call order above.
- Inferred: that `0x63829604` is the transmit kick and the DMA moves the frame from
  memory to UART1 (from the buffer getter, the alignment checks, the word count and the
  UART1 destination); that `0x0d` is the DMA peripheral request number; that
  `0x63d0cb9a` converts the buffer address for the DMA engine; that `0x6382927e`, which calls the same
  DMA functions without the buffer getter, is the receive side.
- Not established: how driver channel 1 maps to PL080 registers. E0700 places the lens
  bus on PL080 unit 0 at `0xF0102000`, but the driver accepts channels 0..15 and the
  register write inside `0x63a5a9d8` was not followed. The meaning of frame byte 4 and of
  the flags field, the receive path, P1.4 and the completion callback are also open.

## 7. Next boundary

Follow `0x63a5a9d8` to its PL080 register writes to map driver channel 1 to a hardware
channel; decode `0x6382927e` as the receive side; follow `flags == 1` in `0x638593a0`;
decompile the completion callback passed to `0x63a5a844`; then reconcile with E0700's
QEMU lens model.

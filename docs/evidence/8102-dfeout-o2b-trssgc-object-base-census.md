# E8102 — DFE output path O2B: `Camera::DFECore::TrsSgc` object-base register census (ILCE-6400 2.00)

- **Date:** 2026-11-30
- **Status:** Offline original-code Unicorn replays. The constructor replay has zero interceptions. The method replays intercept the logger and the `liro.ko` lock/unlock stubs, so the class as a whole is not `SPEC_READY`.
- **Domain / Shard:** `O2B` ([`docs/dfeout-map/shards/O2B_formatter_output_mwrap.json`](../dfeout-map/shards/O2B_formatter_output_mwrap.json)), Phase 1 object-base resolution in [DFEOUT_RESEARCH_MAP.md](../DFEOUT_RESEARCH_MAP.md)
- **Related:** `E4003`, `E4006`, `E8100`, `E8101`

## 1. Question and prior work

`TrsSgc` was the last `O2B` block with no dfeout mapping: page `0xfc00a000`, base holder
`0x63787264` and the `trssgc` strings were all `UNMAPPED`. `E4003` already named the
class, its constructor and vtable `0x644fb180`, and noted that the methods add
`+0xA1500..+0xA152C` to the stored base. It did not list which register each method
touches. `E4006` replayed slots [0] and [1] with `liro.ko` linked, but its page table
names the vtable as `0x644fafe8`. §2.1 shows that `0x644fb180` is correct. `E4006` is
not edited here.

This record gives the per-method register contract, ties the four `trssgc` log
strings to the conditions that log them, and replays the constructor with no
interception.

## 2. Inputs and provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| Updater 00016147, macOS image | `~/Downloads/Update_ILCE6400V200.dmg` (outside the repository) | `306,772,955` B | `b6eab8042088c3e6a8ab9886b75c8c75cf9295940a44794e4d816190265a7aad` |
| UFU payload inside the image | `firmware/FirmwareData_ILCE6400V200.dat` | `304,833,928` B | `78a6881eddd16609758951c80d533ac82042858eac919bd94453941ba6b766f2` |
| `av-cam.bin` (ORIL base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Replay suite | [`tests/test_dfeout_o2b_trssgc_replay.py`](../../tests/test_dfeout_o2b_trssgc_replay.py) | tracked | Unicorn 2.1.4 `UC_CPU_ARM_CORTEX_A9`, Thumb; Capstone 5.0.9 |

**Host:** macOS 26.3.1 (arm64), Python 3.11.8 in `venv/`, fwtool.py `cdba742`.
`fwtool.py` has no reader for Apple disk images. The `.dmg` was attached read-only, and
the UFU payload was copied out of the updater app bundle and passed to the unpacker:

```bash
hdiutil attach -readonly -nobrowse -noautoopen -mountpoint <scratch>/dmgmnt ~/Downloads/Update_ILCE6400V200.dmg
cp <scratch>/dmgmnt/Resources/SystemSoftwareUpdater.app/Contents/Resources/FirmwareData_ILCE6400V200.dat firmware/
hdiutil detach <scratch>/dmgmnt
venv/bin/python -m tools.research.unpack_firmware firmware/FirmwareData_ILCE6400V200.dat
ln -s extracted_FirmwareData_ILCE6400V200 firmware/extracted_a6400
venv/bin/python -m tools.research.avcam_indexer index <av-cam.bin> --out artifacts/analysis/avcam-map
venv/bin/python -m tools.research.dfeout_indexer build <av-cam.bin> --avcam-db artifacts/analysis/avcam-map/avcam_map.sqlite --out artifacts/analysis/dfeout-map --map-out docs/dfeout-map
venv/bin/python -m unittest tests.test_dfeout_o2b_trssgc_replay -v
```

No updater code was run. The symlink gives the extraction the path the replay suites
look for. The dfeout rebuild on `0c505925` left `docs/dfeout-map` unchanged (no Git
diff). `knowledge_map query` had no entry for `0x63787264`, `0x637871da` or
`0x637872b6`. For `0xfc00a000` and `TrsSgc` it cited `C4003`/`C4006` only.

Result: 10 tests, OK (0.33 s). The suite skips when `av-cam.bin` is absent and fails on
any other SHA-256. `E8100`'s and `E8101`'s suites pass on the same host (25 tests in all).

**Harness.** This is `E8100`'s harness: the image at `0x635c6000`, the DFE window
`0xFC000000..0xFC0FFFFF` as RAM with a read/write hook, objects in scratch RAM. Read
values are fixtures (all zeros, all ones, or a word preset by the test), not hardware.
The constructor test also hooks every instruction of `0x63787264..0x637872a3`.

## 3. Results

### 3.1 Identity, constructor and instances

- **Vtable.** The constructor loads GOT word `0x645a4f94` (`0x644fb178`) and stores
  `+8`, so the vtable is `0x644fb180` (10 slots, then a 0 word). The word before the
  vtable is typeinfo `0x6452c518`, whose name pointer is `0x63ef4cca` (the mangled
  `Camera::DFECore::TrsSgc` name). Its base-class typeinfo is `0x6452c2ac`.
  `0x644fafe8` (`E4006`) is slot [4] of a different vtable, `0x644fafd8`, whose typeinfo
  `0x6452c4b8` names `Camera::DFECore::Ofmt`.
- **Constructor `0x63787264(this, id)`** calls the base constructor `0x637800a0`
  (`[this+8] = id`, base vtable) and the setter `0x63cd6b68`. It then stores the
  `TrsSgc` vtable and the bias for the id at `this+4`, and sets `[this+9] = 1`:

  | id | Bias at `this+4` | Register block (`bias + 0xA1500`) |
  | ---: | --- | --- |
  | 0 | `0xFC000000` | `0xFC0A1500..0xFC0A152C` |
  | 1 | `0xFC001000` | `0xFC0A2500..0xFC0A252C` |
  | 2 | `0xFC00A000` | `0xFC0AB500..0xFC0AB52C` |
  | other | not stored | — |

  Replayed for ids 0..3: **zero interceptions**, no device access, and all 29 code
  instructions executed (the literal pool `0x637872a4..0x637872b3` follows them).
- **Instances.** Per the avcam call graph, the DFE init function `0x63780ed4` calls the
  constructor three times (`0x637813be`, `0x637813da`, `0x637813f2`), with ids 0, 1 and
  2, on the global objects at GOT offsets `0x5d1c`, `0x7e94` and `0x32f8`.
- **The `0xfc00a000` page is never accessed.** It is the id 2 bias, not a register page.
  A replay of every method that touches device memory on instance 2 accesses only page
  `0xFC0AB000`.

### 3.2 Register contract (offsets from the register block)

Every helper adds `0xA1500` to the bias. The helpers are `0x637871a8..0x63787258` and
`0x63cda926..0x63cda9e2`.

| Offset | Access | Helpers |
| --- | --- | --- |
| `+0x00` | write (`1` on start, `0` on stop) | `0x63cda926` |
| `+0x08` | read bit 0 | `0x637871a8` |
| `+0x10` | read bit 0; read-modify-write bit 0; read bit 16 | `0x637871b8`, `0x637871c8`, `0x63787208` |
| `+0x14` | write (`1` before each `+0x18` read) | `0x63787218` |
| `+0x18` | read | `0x63787224` |
| `+0x1c` | read-modify-write bit 0 (pulsed `1` then `0`) | `0x63787230` |
| `+0x20` | read-modify-write bits 13:0 and bits 29:16; read | `0x63cda9a6`, `0x63cda9c8`, `0x63cda9b8`, `0x63cda9da` |
| `+0x24` | write | `0x63787240` |
| `+0x28` | read low byte | `0x6378724c` |
| `+0x2c` | write | `0x63787258` |

Per-method replays (ids 0, 1, 2):

| Slot / VA | Observed accesses |
| --- | --- |
| [0] `0x63cda932` start | Under `liro.ko` lock `0x29`: read-modify-write `0xFC021024`, clearing bit 8/9/10 (id 0/1/2) through `0x63cd82ae(bit, 0)` → `0x63782000`. Then `W 0xFC0A0000 = 1 << n` with `n` = `0x0A`/`0x0B`/`0x17` (`0x63cd84c6` → `0x637822ac`). Then `[this+9] = 1` and `W +0x00 = 1`. Same writes with read fills 0 and all-ones. |
| [1] `0x63cdaa10` stop | `W +0x2c = 0`; read-modify-write `+0x10` bit 0 `= 0`; `W +0x00 = 0`; calls slot [6] until bit 16 of `+0x10` reads 0; `W 0xFC0A0004 = 1 << n` (`0x637822bc`); then, under lock `0x29`, read-modify-write `0xFC021024`, setting the same bit. With bit 16 held at 1 the wait has no bound (bounded run: more than 50 identical reads, no exit, lock not yet taken). |
| [2] `0x637871d8` | Only if `[this+9]` is non-zero: if `+0x10` bit 0 is already set, logs `0x63ef42bd` with the id. Then read-modify-write `+0x10` bit 0 `= 1` in both cases. |
| [3] `0x63cda8fe` | Plays header `+0x48` (id 0) or `+0x4c` (id 1) through `0x63789740` (header = `[arg+4]`, getter `0x63cd68b2`). Both words are 0 in all 13 `E8101` headers, so the player only logs. Id 2 plays nothing. |
| [4] `0x63cda9e6` | `[this+9] =` byte `+0x10` of `[arg]`; `W +0x2c =` id byte `+8` of the argument (tested with 0, 1, 2) |
| [5] `0x63cda97e` | returns `+0x10` bit 0 |
| [6] `0x63cda992` | returns `+0x10` bit 16 |
| [7] `0x63787310` dump | `R +0x20`; twice `W +0x14 = 1, R +0x18`; `+0x1c` bit 0 set then cleared; `R +0x28`; `R +0x10` for slots [6] and [5]; then the logger with format string `0x63ef4345` |
| [8]/[9] | `0x63787190` / `0x63cda8ec`: destructors (not replayed) |

Non-virtual users (static callers from the avcam call graph):

| VA | Observed accesses |
| --- | --- |
| `0x637872b4` guarded start (called from `0x6377ffde` and `0x6378005c` in `0x6377ff28`) | Only if `[this+9]` is non-zero. Logs and returns **without writing** when `+0x10` bit 0 is set (`0x63ef42e5`), else when `+0x10` bit 16 is set (`0x63ef430a`), else when `+0x08` bit 0 is clear (`0x63ef4325`). Otherwise it sets `+0x10` bit 0. |
| `0x63cdaae6(this, a, b)` (called right before `0x637872b4` at both sites) | `+0x20` bits 13:0 `= b - 1`, `+0x20` bits 29:16 `= a - 1`, `W +0x24 = a - 1` (other bits of `+0x20` kept; tested with fills 0 and all-ones) |
| `0x63cdab18(this, a)` (three calls in `0x6377ec4c`) | `+0x20` bits 29:16 `= a - 1`, `W +0x24 = a - 1` |

In `0x6377ff28` both call sites use the object at GOT offset `0x5d1c`, which is
instance 0.

### 3.3 Reading of the contract (inference, not hardware observation)

- `+0x10` bit 0 is a start request that software sets and the block clears (slot [2]
  and `0x637872b4` log when it is still set). Bit 16 is a busy flag (stop waits on it).
  The dump format names the two bits in that sense. It names `+0x20` a horizontal and
  vertical value, the first `+0x18` read a horizontal and vertical count, and `+0x28` a
  frame count.
- `+0x14 = 1` latches a value that `+0x18` returns. The `+0x1c` bit 0 pulse comes before
  the `+0x28` read.
- `0x637872b4` refuses to start while `+0x08` bit 0 is clear. The string it logs then
  refers to an externally synchronised operating mode, so `+0x08` bit 0 appears to select
  a mode in which software start is not used.
- Start and stop pair `0xFC021024` bits 8..10 (cleared on start, set on stop) with DfeTop
  `0xFC0A0000`/`0xFC0A0004` bits `0x0A`, `0x0B` and `0x17`. That is the same set/clear
  alias pattern Mwrap uses at `0xFC0A0200`/`0xFC0A0204` (`E8100`).

## 4. Mapping to the dfeout `O2B` shard

| Item | New state | Basis |
| --- | --- | --- |
| function `0x63787264` | `SPEC_READY` | §3.1: zero interceptions, 29/29 code instructions, ids 0..3 |
| page `0xfc00a000` | `DECOMPILED` | §3.1/§3.2: the page is the id 2 bias; every method replayed (logger and lock intercepted) |
| string `0x63ef42bd` | `LOCATED` | logged by slot [2] (the index lists `0x637871da`, one instruction into `0x637871d8`) |
| strings `0x63ef42e5`, `0x63ef430a` | `LOCATED` | logged by `0x637872b4` (the index lists `0x637872b6`) |
| string `0x63ef4325` | `LOCATED` | logged by `0x637872b4`; the index lists no referencing function |
| string `0x63ef4cca` | `LOCATED` | typeinfo name of `0x6452c518`, asserted statically (§3.1) |

Each string is asserted as the logger's `r0`, or as the typeinfo name word. The
`O2B` contract states are unchanged. Overall dfeout maturity goes from `5.79 %` to
`6.48 %`; the denominators are unchanged.

## 5. Assumptions, boundaries and what is not established

- **Interceptions:** the logger and the `liro.ko` lock/unlock stubs, in the method
  replays only. The page therefore stays `DECOMPILED`.
- **MMIO** is RAM, and read values are fixtures. No reset value, side effect, or
  self-clearing behaviour of any register is observed.
- **Superseded by the addendum: the `TrsSgc` registers were not dfeout denominators.**
  `dfeout_objbase.CLASSES` covered only `Ofmt_OutSgc` and `Ofmt_Mwrap`, so no
  register on `0xFC0A15xx`, `0xFC0A25xx` or `0xFC0AB5xx` was in any shard. `0xFC0AB000`
  is not a target page. Adding `TrsSgc` to the indexer changes the denominators and was
  left to a separate change.
- **Not established:** the physical meaning of `0xFC021024` bits 8..10 and of DfeTop
  bits `0x0A`/`0x0B`/`0x17`; the units of `+0x20`/`+0x24`; who calls slots [0], [1],
  [3] and [4] (only reached through the vtable); what the
  `0x6377ff28` → `0x63cdaae6` → `0x637872b4` path is ordered against (Mwrap start,
  RdcW0 arming, `O2E`); which code references the two `TrsSgc` start strings
  `0x63ef28ad` and `0x63ef2ad1` (the index lists no reference).

## 6. Next boundary

1. Add a `TrsSgc` entry to `dfeout_objbase.CLASSES` (constructor `0x63787264`, bias plus
   `0xA1500`) so the `+0x00..+0x2C` sites become register denominators.
2. Trace `0x6377ff28` (sole caller `0x63d20156`) and `0x6377ec4c` up to the mode-change
   root, so the `TrsSgc` size and start writes can be placed in the `O2E` arming order.
3. Find the code that references `0x63ef28ad`/`0x63ef2ad1`, and map DfeTop bits
   `0x0A`/`0x0B`/`0x17` in the top ISR `0x6377dc08` (`O1A`).

## Addendum (2026-11-30): `TrsSgc` registers as dfeout denominators

§4 and §5 above describe the state when this record was written. A follow-up change adds
a `Camera::DFECore::TrsSgc` entry to `dfeout_objbase.CLASSES`, so the §3.2 sites are
dfeout register denominators. No new firmware observation is made: the indexer replays
the same constructor and methods with the §2 harness and the same interceptions.

**Declared replay.** Instances: ids 0, 1 and 2. Calls in order: slot [0] start;
`0x63cdaae6(this, 1125, 2000)` and `0x63cdab18(this, 1125)`; guarded start
`0x637872b4`; slot [2]; slots [5], [6] and [7]; slot [4] with a source object of id 1;
slot [1] stop. `0x637872b4` runs before slot [2] because slot [2] sets `+0x10` bit 0,
after which the guarded start returns before it reads `+0x08`. Slot [4] runs late
because it copies a byte of the source object (0 here) into `[this+9]`, which gates
slot [2] and `0x637872b4`. Slot [3] is not replayed: it plays header `+0x48`/`+0x4c`,
which is 0 in all 13 headers (§3.2), and touches no device memory.

**Harness changes** in `dfeout_objbase` (they leave every `Ofmt_OutSgc`/`Ofmt_Mwrap` site
unchanged; checked by diffing the replay site lists before and after):

- A call can pass plain argument values (`MethodCall.args`). When the written values come
  from those fixture arguments (`fixture_values`), no value is kept. This applies to the
  `+0x24` and `+0x20` writes of the size setters and the `+0x2c` write of slot [4].
- Accesses are keyed per instance. Start writes DfeTop `0xFC0A0000` from the same
  instruction for all three ids, so all three values (`0x400`, `0x800`, `0x800000`) are
  now kept, where one would have overwritten the others.
- The slot [1] stop with the all-ones fill does not return for any id (the bit-16 wait
  of §3.2 has no bound). The build report lists these three calls, next to the two
  `Ofmt_OutSgc` stop calls.

**Domain choice: all three windows belong to `O2B`.** The registers are owned by the
code that addresses them, not by the page they sit on:

- The only accessors of `0xFC0A1500..0xFC0A152C`, `0xFC0A2500..0xFC0A252C` and
  `0xFC0AB500..0xFC0AB52C` in the rebuild are `TrsSgc` methods (§3.2). The three blocks
  share one register layout at `+0x500` of three pages, so they are one contract with
  three instances. `O2B` is the domain whose definition names `TrsSgc`.
- By page alone, id 0 would fall in `O1B` (`0xFC0A1000`, DrvSGC) and ids 1 and 2 in the
  residue `O9R` (`0xFC0A2000` and `0xFC0AB000` are not target pages). One contract would
  then be split over two domains for an accidental reason.
- The window does not take anything from `O1B`. Before this change `O1B` had no register
  in `0xFC0A1500..0xFC0A152F` (its 144 script registers on the page lie in
  `0xFC0A1304..0xFC0A1478` and `0xFC0A1C00..0xFC0A1ED0`), and after it every `O1B`
  register is unchanged. The page `0xFC0A1000` stays an `O1B` page.
  `C23`'s DrvSgc span `0xFC0A1100..0xFC0A1BE0` lists no register in the window.
- `0xFC0A2000` and `0xFC0AB000` are not made target pages. Only the 48 bytes that
  `TrsSgc` uses are claimed; the rest of those pages is not known to belong to the
  DFE output path.

So `dfeout_domains` gets `REGISTER_WINDOWS`: three `O2B` windows that are target ranges
of their own and override the page domain. The literal scan, the object-base replay,
the script origin and the avcam MMIO references all use the same test
(`dfeout_domains.is_target`). The `pages` metric is unchanged (29). An accessor
function's domain is now the majority over the distinct registers it touches. This
changes no existing function; it keeps start `0x63cda932` in `O2B`, which writes three
DfeTop values at one `O1A` register and one `O2B` register per id.

**Rebuild** (`dfeout_indexer build` on this image, same command as §2):

| Metric | Before | After |
| --- | ---: | ---: |
| Registers | 515 | 545 (`O2B` 50 → 80) |
| Accessor functions | 56 | 66 (`O2B` 15 → 25) |
| Pages, contracts, strings | 29, 21, 477 | unchanged |
| Overall maturity | 6.48 % | 7.31 % |

The 30 new registers (offsets `+0x00`, `+0x08`, `+0x10`, `+0x14`, `+0x18`, `+0x1c`,
`+0x20`, `+0x24`, `+0x28`, `+0x2c` for each id; `+0x04` and `+0x0c` are never accessed)
and the 10 new functions (`0x637871d8`, `0x637872b4`, `0x63787310`, `0x63cda932`,
`0x63cda97e`, `0x63cda992`, `0x63cda9e6`, `0x63cdaa10`, `0x63cdaae6`, `0x63cdab18`) are
`LOCATED` with this record. They stay leads: the method replays intercept the logger and
the lock. DfeTop `0xFC0A0000`/`0xFC0A0004` gain `TrsSgc` writers but keep their state,
since they were already in `O1A`. No page `0xFC0AB000` or `0xFC00A000` site is added.
Tests: [`tests/test_dfeout_objbase.py`](../../tests/test_dfeout_objbase.py) and
[`tests/test_dfeout_phase0.py`](../../tests/test_dfeout_phase0.py).

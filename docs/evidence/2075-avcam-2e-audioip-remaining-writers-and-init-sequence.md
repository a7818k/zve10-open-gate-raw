# E2075 - `av-cam.bin` shard 2E: the remaining AudioIp `0xF3422000` writers and the init sequence that matches E0529

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:**
  - E2030 left three index functions that write page `0xF3422000` unread: `0x639e442a`,
    `0x639e488e` and `0x639e5982`. Their index spans are read here in full. The spans
    hold 42, 3 and 27 functions respectively, most of them small register setters.
  - With E1980 (`0x639e4d7e`) and E2030 (`0x639e4e44`, `0x639e54ce`), every index
    function that references page `0xF3422000` is now read.
  - The S9R function `0x639e8b78` calls these setters in a fixed order. That order
    reproduces, in code, the AudioIp boot writes `+0x800 = 1`, `+0x810 = 1`,
    `+0xC50 = 6` and the `+0x2400` setup that E0529 reports from its QEMU trace.
  - Shard 2E: page `0xF3422000` `LOCATED` -> `DECOMPILED`; 3 functions `UNMAPPED` ->
    `DECOMPILED` (unmapped 36 -> 33).
- **Related:** E0529 (AudioIp boot trace), E0700 (QEMU AudioIp model), E1980, E2030.

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. As in E2030:

- `adj[n]` is byte `n` of the block whose address is stored at `0x64389320`, and
  `cfg[k]` is word `k` of the record at `0x6438932c`.
- `F` is the word at `0x64389324`, and `M` is the word at `0x64389328` (0 or 1, set by
  `0x639e4e44`).
- Register addresses are given in full.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The three spans were split into functions as follows:

1. Decode linearly until a return (`bx lr`, a `pop` that includes `pc`, or an
   unconditional tail branch) with no later branch target inside the function.
2. Skip past the last literal-pool word that the function loads.
3. Start the next function there.

Every function found this way, except `0x639e4888` (reached only by tail branches) and
`0x639e5bac`, has an index caller that branches to its first instruction, which
confirms the boundaries. Float literals were read as IEEE-754
singles.

## 3. Findings

### 3.1 Span `0x639e488e` (true entry `0x639e4888`, plus `0x639e4c28` and `0x639e4c58`)

**`0x639e4888`** is reached by tail branches from `0x639e4d7e` (E1980 3.7) and
`0x639e5484` (E2030 3.3).

1. It forms `x = min(1, (v / 16368.0) * adj[0x174] / 128)`, where `v = *(0x64389358)`
   (set by `0x639e5484` to `*arg & 0x3ff0`).
2. It stores `g = clamp(x + (s8 adj[0x175] / 64) * x * (1 - x), 0, 1)` at `0x64389350`.
3. It calls `0x639e4820(in)` five times. That helper returns
   `int(clamp(in0 + in1*g, in3, in2) * (1 << in4))`:

| Target | `in0` | `in1` | range | shift |
| --- | --- | --- | --- | ---: |
| `0xF342221C` | `adj[i_a]` | `adj[i_b]` | 0..255 | 20 |
| `0xF34221FC` | `-adj[i_c]` | `adj[i_d]` | -255..0 | 19 |
| `0xF3422200` | `adj[i_e]` | `adj[i_f]` | 0..255 | 0 |
| `0xF342220C` | `-adj[i_g]` | `s8 adj[i_h]` | -256..255 | 20 |
| `0xF3422210` | `adj[i_i]` | `adj[i_j]` | 0..255 | 0 |

The indices `i_*` are halfwords at `0x63e687a4`, `0x63e687e0`, `0x63e68898`, `0x63e688d4`,
`0x63e68794`, `0x63e6882c`, `0x63e687ec`, `0x63e687e8`, `0x63e6878c` and `0x63e68790`,
each selected by `M` (values 340..367).

These five registers belong to E2030's coefficient bank A, and the shifts and signs
agree with E2030's table (`+0x1fc` negative with shift 19, `+0x200` shift 0, `+0x20c`
negative with shift 20, `+0x210` shift 0, `+0x21c` shift 20).

Before `0xF342221C` is rewritten, its old value is compared with the new one, and
`0xF3422220` gets `adj[0x63e687a8[M]] << 6`, 0 or its negative (increase, equal,
decrease).

Next, three registers `0xF34222C4..0xF34222CC` get `u32(128 - adj[0x176+i]*g)`, with
the same comparison writing `+-adj[0x179+i]` or 0 to `0xF34222D0..0xF34222D8`.

Finally, 2 or 3 groups (3 when `adj[0x40] == 0`) of four registers starting at
`0xF3422104` (stride `0x10`) get `min(255, int(adj[b+i] * 2^s))`. Here `b` is
halfword `0x63e687dc[M]` (320 or 328), and `s` is derived from `g` and three `adj`
bytes. The power of two is computed as `(1 << n) * (1 + 0.65625 t + 0.34375 t^2)`
for `s = n + t`.

**`0x639e4c58(p)`** (index caller `0x63d63118`) is the function that sets `adj`:

1. It stores `p` at `0x64389320`.
2. It clears `0x64389350`, `F` and `0x64389358`.
3. It writes:
   - `0xF3422020 = adj[0x7c..0x7f]` (as a little-endian word), `0xF3422024 = adj[0x80] | adj[0x81] << 8`
   - `0xF3422028 = adj[0x82..0x85]`, `0xF342202C = adj[0x86] | adj[0x87] << 8`
   - `0xF342207C/0x080/0x084 = u16 adj[2]/[6]/[0xa]`, `0xF3422088/0x08C/0x090 = adj[0]/[4]/[8]`
   - `0xF3422220 = 0`
   - `0xF3422244/0x24C/0x254/0x260/0x26C = adj[0xec]/[0xee]/[0xf6]/[0xf7]/[0xf8]`
   - `0xF342233C = 0x80`
4. It tail-calls `0x639e47fc`.

`0x639e4c28` is E2030's helper (3.4 there).

### 3.2 Span `0x639e5982` (true entry `0x639e5980`, 26 further functions)

- **`0x639e5980(i)`** runs only when the byte at `0x644951fa` (set by `0x639e5564`,
  E2030) equals 2.
  - It scales `0x63e2b444[i]` (800, 960 or 1000) by `0.000244140625` and
    `0.001953125`.
  - It updates a float at `0x6438935c` from `adj[0x200..0x203]`. One branch rises
    toward 1 when the byte at `0x644951f2` is set. The other branch first counts down a
    hold value at `0x64389360` (initialised by `0x635d9da0(adj[0x203] << 9)`) and then
    decays toward 0.
  - It writes `0xF34222CC = u32(128 - adj[0x1ec] * level)`, with `+-adj[0x17b]`/0 to
    `0xF34222D8` by the same comparison as in 3.1.
- **`0x639e5b20(k)`** (caller `0x63d62ea0`) acts only for `k < 0x40` or `k == 0xff`,
  with `F == 0` and `(cfg[8] >> 4) & 3` equal to 0 or 2.
  - It computes `v = adj[0x63e68798[n] + 8]`, minus `adj[0x21c + k]` unless
    `k == 0xff`, floored at 0.
  - It writes `0xF342221C = v << 20` and sets `0xF3422220` to `0x20000`, 0 or
    `0xfffe0000` (increase, equal, decrease). This is bank A entry 8 of E2030.
- **Small functions:**

| Function | Behaviour |
| --- | --- |
| `0x639e5bac(out)` | copies `0xF34223C0..0xF34223D0` to 5 halfwords |
| `0x639e5bc8(out)`, `0x639e5bd8(out)` | `*out = cfg[8]`, `*out = cfg[0]` |
| `0x639e5be8(v)` | `0xF3422374..0xF3422388 = 0x15..0x1a`, then `0xF3422008 = v` |
| `0x639e5c1c` | `0xF3420C00 = 1` |
| `0x639e5c28/38/48` | `0xF3420C10` bits 0..1 / 16..26 / 8 = argument (read-modify-write) |
| `0x639e5c58/68/78` | the same fields of `0xF3420C14` |
| `0x639e5c88..0x639e5d0c` (12 functions) | `0xF3420C20, C24, C30, C34, C38, C3C, C40, C44, C48, C4C, C50, C54 = argument` |
| `0x639e5d18` | `0xF3422404` bit 8 cleared; `0xF3422408 = 0x00020001`; `0xF3422440 = 0x09000002`; `0xF3422444 = 0xF30C000C`; `0xF3422400 \|= 1`; `0xF3422404 \|= 0x100` |

- **`0x639e5d68(arg)`** works through three functions on the ID `0x61003c`:
  `0x635dd4ac`, `0x635dd404` and `0x635dd4c8`. Their roles were not read; the reading
  that they form a request and reply over a 0x70-byte buffer is inferred from how the
  results are used.
  1. It fills a 0x70-byte buffer: halfword 4 at `+0`, `arg[0]` at `+2`, `arg[1]` at
     `+0x14`, 2 at `+0x16`.
  2. It sends the buffer and copies the 0x70-byte reply back.
  3. It reports failures through `0x639e901c` with codes `0xff00ff41` (allocation or
     send) and `0xff00ff81` (nonzero status in reply halfword `+2`).
  4. On success it decrements the byte at `0x64495208`.

### 3.3 Span `0x639e442a` (true entry `0x639e4428`, 41 further functions)

| Function | Behaviour |
| --- | --- |
| `0x639e4428(in, k)` | software only: three channels of an 8-sample fixed-point loop with saturation to `0xc0000001..0x3fffffff`, state at `0x643892d8` |
| `0x639e44bc(n)`, `0x639e44d0(i)` | set the shift in that state (values above 8 become 4); read a state word |
| `0x639e44e0..0x639e4540` (9 functions) | `0xF3423C00, C04, C08, C10, C14, C18, C1C, C24, C28 = argument` |
| `0x639e454c(t)` | stores `t` in two globals; `0xF342300C..0xF342305C` = the 21 halfwords `t[0..0x28]`; `0xF3423000 = t[0x2a]` (byte) |
| `0x639e45ec/45f8` | `0xF3423008 = 0` / `1` |
| `0x639e4604/4610` | `0xF3423004 = 1` / `0` |
| `0x639e461c` | returns byte `+0x2b` of the table stored by `0x639e454c` |
| `0x639e462c(b)`, `0x639e463c` | `0xF3420400 = b & 1`; return `0xF3420400` bit 0 |
| `0x639e464c`, `0x639e465c` | return bits 16 and 24 of `0xF3420410` |
| `0x639e466c(ch, off, v)`, `0x639e467c(ch, off)` | write or read `0xF3421000 + ch*0x400 + off` (`(ch + 0x3cd084) << 10`) |
| `0x639e468c(rec)` | `0xF3422C04`: bits 0..1, 4..5, 8, 9, 12 = `rec[0..4]` (read-modify-write) |
| `0x639e46b8/46c8/4708` | `0xF3422C00` bit 0 / 1 / 4 = argument |
| `0x639e46d8/46e8/46f8` | `0xF3422C10` bit 0 / 1 / 2 = argument |
| `0x639e4718/4728/4738` | `0xF3422C14` bit 0 / 1 / 2 = argument |
| `0x639e4748`, `0x639e4754` | `0xF3420000 = argument`, `0xF3420004 = argument` |
| `0x639e4760(a, b, c)` | `0xF3420008, 0xF342000C, 0xF3420010 = a, b, c` |
| `0x639e4774`, `0x639e4780` | `0xF3420810 = 1`, `0xF3420800 = 1` |

The rest of the span is `0x639e478c`, `0x639e47fc` and `0x639e4820` (E2030 3.4 and
3.1 above) and the first two instructions of `0x639e4888`.

### 3.4 The init sequence `0x639e8b78` and E0529

`0x639e8b78(p)` (S9R-owned, 500 bytes) calls the setters above in this order:

1. `0xF3423C14 = 1`, `C10 = 0`, `C1C = 1`, `C00 = C04 = C08 = C18 = C24 = C28 = 0`.
2. `0xF3420C00 = 1`, then `0xF3420C50 = 6` (`movs r0, #6` before `bl 0x639e5d00` at
   `0x639e8bbe`).
3. `0x639e5d18`, the `0xF3422400..0xF3422444` setup in 3.2.
4. Five lookups in the 12-byte-entry table at GOT `+0x440c` for the keys `0x690000`,
   `0x690200`, `0x690218`, `0x69021d` and `0x690228`. A missing key reports
   `0xff00ff51..0xff00ff55` through `0x639e901c`.
5. `0x639e468c` (`0xF3422C04` fields) and `0x639e4708(1)` (`0xF3422C00` bit 4).
6. `0x639e454c(p + 4*k)` (`0xF3423000..0xF342305C`).
7. `0x639e45f8` (`0xF3423008 = 1`).
8. `0x639e4774`, `0x639e4780` (`0xF3420810 = 1`, `0xF3420800 = 1`).

Taking E0529's offsets as relative to the AudioIp base `0xF3420000`, its boot writes
`+0x800/+0x810 = 1`, `+0xC50 = 6` and "`+0x2400` serial setup" are exactly
`0xF3420800`, `0xF3420810`, `0xF3420C50` and the `0xF3422400` group written here [I:
the base]. E0529's IIR coefficients (`0x18B7, 0xCA4A, ...`) are not found as constants
in the image. They fit the 21 halfwords that `0x639e454c` copies from a caller-supplied
table, but the table's contents were not traced.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 2E | `0x639e442a`, `0x639e488e`, `0x639e5982` | `UNMAPPED` -> `DECOMPILED` (index spans read in full) |
| 2E | page `0xF3422000` | `LOCATED` -> `DECOMPILED`: all six index functions that reference it are read (E1980, E2030, this record) |
| 2E | pages `0xF3420000`, `0xF3423000` | stay `LOCATED`; notes extended. `0x639e9e64` also references them and is not read |
| 2E | function counts | unmapped 36 -> 33, decompiled 11 -> 14 |

Before promoting, `git grep` on the base commit found the span addresses in E2030's
"not read" lists, as generated `entry_points` values in the S2E shard, and
(`0x639e488e`) in the research map's list of measured entry points; `0x639e4888` is
also mentioned in E1980. No evidence record describes these functions. See the
red-team correction below. `0x639e8b78`, `0x639e4820`,
`0x639e4c28`, `0x639e478c`, `0x639e47fc` and the API callers are described but not
counted: they are not owned by 2E, or are counted inside a span promoted here.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every register address, value expression, constant, float literal, table
  value, branch condition and call order above.
- Inferred:
  - that E0529's offsets are relative to `0xF3420000`.
  - that `0x635dd4ac`/`0x635dd404`/`0x635dd4c8` allocate, send and release a message
    (from how the results are used).
- Not established:
  - what the AudioIp sub-blocks do. No string is referenced in these spans.
  - what `adj`, `cfg`, `F`, `M` and the level at `0x6438935c` stand for.
  - the contents of the coefficient table that `0x639e454c` loads.
  - registers reached only through computed addresses (for example
    `0xF3421000 + ch*0x400`), which the page grading does not cover.

## 7. Next boundary

Read `0x639e9e64` (pages `0xF3420000`, `0xF3421000`, `0xF3423000`). Then trace the
caller of `0x639e8b78` and the table it passes, to compare the 21 halfwords with
E0529's IIR values.

## Red-team correction

Refuted on wording (review on PR #465): section 4 first said that a `git grep` on the
base commit found the three span addresses "only" in E2030's "not read" lists and in
E1980. That search had excluded the S2E shard and the research map, so the word "only"
overstated its scope. Over the whole tree at `14eada64`:

| Address | Files |
| --- | --- |
| `0x639e442a` | `docs/avcam-map/shards/S2E_display_audio.json`, E2030 |
| `0x639e488e` | `docs/AVCAM_RESEARCH_MAP.md`, `docs/avcam-map/shards/S2E_display_audio.json`, E2030 |
| `0x639e5982` | `docs/avcam-map/shards/S2E_display_audio.json`, E2030 |
| `0x639e4428`, `0x639e5980` | E2030 |
| `0x639e4888` | E1980, E2030 |

The shard hits are generated `entry_points` values, and the research-map hit is its
list of measured entry points. None of these files describes the functions' behaviour,
so the promotions, the page grade and every number in this record are unchanged. The
reviewer reported the shard and dashboard deltas as internally consistent.

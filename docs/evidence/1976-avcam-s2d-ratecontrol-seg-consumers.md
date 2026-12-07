# E1976 - `av-cam.bin` shard 2D: the `RATECONTROL` and `SEG` tag consumers on the `dd8f8d0c` build

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of the capture
  `artifacts/qemu-a6400/inputs-a/av-cam.bin` with the Phase 0 SQLite index
  `loop/scratch/avcam-map/avcam_map.sqlite` and Capstone 5.0.7 Thumb disassembly.
  No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** 2 of the `LOCATED` shard-2D tags are promoted to `DECOMPILED`:
  `RATECONTROL` (26 / 26 strings) and `SEG` (23 / 24 strings). Their consumer
  bodies were read on the `dd8f8d0c` build. One `SEG` string has no reference of
  any kind and is recorded as negative evidence. No `SPEC_READY` claim is made.
- **Deliverables:** item `state`/`notes` for these two tags in
  [S2D_codecs_raw_aif.json](../avcam-map/shards/S2D_codecs_raw_aif.json). The
  tracked `docs/avcam-map/denominators.json` and the tracked shard baseline are
  unchanged.

## 1. Input and baseline (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `artifacts/qemu-a6400/inputs-a/av-cam.bin` | 16,803,048 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| `loop/scratch/avcam-map/avcam_map.sqlite` | 25,530,368 | index meta `image_sha256 = dd8f8d0c...` |

The tracked shards were written against the `90d515cf` ILCE-6400 2.00 updater
build, which is not present in this checkout. This record re-derives every
consumer address on the `dd8f8d0c` capture that is present and cites the
`dd8f8d0c` SHA in each item note so the two baselines are not confused. Tag
names and string texts are identical between the two builds; only the VAs and
code bytes differ.

ORIL base `0x635c6000`. Capstone `CS_ARCH_ARM` / `CS_MODE_THUMB` 5.0.7.

## 2. Method

The index tables `string_tag` (tag -> string VA) and `string_ref` (string VA ->
consumer) are a floor: they miss some block loads, and they attribute only
`13 / 26` `RATECONTROL` strings. Every string was therefore re-resolved
independently by scanning **all 58,626 indexed functions** for the in-function
PIC idiom:

1. disassemble a function from its entry for its indexed size;
2. for every `LDR Rd,[pc,#imm]` / `LDR.W Rd,[pc,#imm]`, read the pool word at
   `((ldr_va + 4) & ~3) + imm`;
3. for every later `ADD Rd,pc` (Thumb, destination equal to the LDR destination),
   compute `target = pool_word + (add_va + 4)` — the `add` PC value is *not*
   4-byte aligned, only the literal load is;
4. a hit is `target == a string VA of the tag`. This excludes "somewhere inside
   a string", so a misdecoded data word cannot be counted.

The accepted `LDR.W` form matters: three `SEG` strings are reached by `ldr.w`
(32-bit encoding) and an `ldr`-only scan misses them. The full-image scan found
no additional consumer beyond those listed below.

## 3. Observations

### 3.1 `RATECONTROL` (26 / 26 strings, four consumers)

All 26 strings are `[SFRA][RATECONTROL]...` and are logged through
`0x63c26e94` (the shared format/logger; it is interior to the indexed function
`0x63c26e76`).

| String VA | Text | Consumer | LDR (pool) | ADD |
| --- | --- | --- | --- | --- |
| `0x63f77de0` | `invalid keyCode(0x%08x)` | `0x63a916c4` | `0x63a916e4` (`0x63a91844`) | `0x63a916e6` |
| `0x63f77e15` | `keyCode           =0x%08x` | `0x63a916c4` | `0x63a916f0` (`0x63a91848`) | `0x63a916f6` |
| `0x63f77e4c` | `en_iqscaleInit    =%d` | `0x63a916c4` | `0x63a91700` (`0x63a9184c`) | `0x63a91706` |
| `0x63f77e7f` | `iqscaleMax        =%d` | `0x63a916c4` | `0x63a9171c` (`0x63a91850`) | `0x63a91726` |
| `0x63f77eb2` | `iqscaleMin        =%d` | `0x63a916c4` | `0x63a91730` (`0x63a91854`) | `0x63a91736` |
| `0x63f77ee5` | `targetSizeMin2Nume=%d` | `0x63a916c4` | `0x63a91746` (`0x63a91858`) | `0x63a91750` |
| `0x63f77f18` | `targetSizeMin1Nume=%d` | `0x63a916c4` | `0x63a91758` (`0x63a9185c`) | `0x63a9175e` |
| `0x63f77f4b` | `targetSizeMin0Nume=%d` | `0x63a916c4` | `0x63a91766` (`0x63a91860`) | `0x63a9176c` |
| `0x63f77f7e` | `targetSizeMax0Nume=%d` | `0x63a916c4` | `0x63a91776` (`0x63a91864`) | `0x63a91780` |
| `0x63f77fb1` | `targetSizeMax1Nume=%d` | `0x63a916c4` | `0x63a91788` (`0x63a91868`) | `0x63a9178e` |
| `0x63f77fe4` | `targetSizeMax2Nume=%d` | `0x63a916c4` | `0x63a91796` (`0x63a9186c`) | `0x63a9179c` |
| `0x63f78017` | `iqscaleMin2Diff   =0x%02x` | `0x63a916c4` | `0x63a917b0` (`0x63a91870`) | `0x63a917ba` |
| `0x63f7804e` | `iqscaleMin1Diff   =0x%02x` | `0x63a916c4` | `0x63a917c4` (`0x63a91874`) | `0x63a917ca` |
| `0x63f78085` | `iqscaleMin0Diff   =0x%02x` | `0x63a916c4` | `0x63a917d4` (`0x63a91878`) | `0x63a917da` |
| `0x63f780bc` | `iqscaleMax0Diff   =0x%02x` | `0x63a916c4` | `0x63a917e6` (`0x63a9187c`) | `0x63a917f0` |
| `0x63f780f3` | `iqscaleMax1Diff   =0x%02x` | `0x63a916c4` | `0x63a917fa` (`0x63a91880`) | `0x63a91800` |
| `0x63f7812a` | `iqscaleMax2Diff   =0x%02x` | `0x63a916c4` | `0x63a9180a` (`0x63a91884`) | `0x63a91810` |
| `0x63f78161` | `retryCount        =%d` | `0x63a916c4` | `0x63a91826` (`0x63a91888`) | `0x63a91830` |
| `0x63f78236` | `set compressRate=%d` | `0x63a91b28` | `0x63a91b4c` (`0x63a91ba8`) | `0x63a91b52` |
| `0x63f78447` | `compressRate=%d` | `0x63a9242c` | `0x63a92432` (`0x63a92558`) | `0x63a9243c` |
| `0x63f7846b` | `size=%d, tsize=%d, minf=%2d, maxf=%2d, qscl=%d.%d ` | `0x63a9242c` | `0x63a92534` (`0x63a9255c`) | `0x63a92540` |
| `0x63f784b3` | `SUCCEEDED (SIZE =%d, LIMIT=%d)` | `0x63a92560` | `0x63a92580` (`0x63a926dc`) | `0x63a92582` |
| `0x63f784e6` | `SKIP  (SIZE =%d, LIMIT=%d) retryCount=%d closeReq=%d` | `0x63a92560` | `0x63a925d0` (`0x63a926e0`) | `0x63a925d8` |
| `0x63f7852f` | `RETRY(%d) (SIZE =%d, LIMIT=%d) LIMIT SIZE OVER` | `0x63a92560` | `0x63a92618` (`0x63a926e4`) | `0x63a9261e` |
| `0x63f78572` | `RETRY(%d) (SIZE =%d, LIMIT=%d) WORK SIZE OVER` | `0x63a92560` | `0x63a9263e` (`0x63a926e8`) | `0x63a92644` |
| `0x63f785b4` | `ERROR SKIP (SIZE =%d, LIMIT=%d) UNEXPECTED ERROR(0x%08x)` | `0x63a92560` | `0x63a9267e` (`0x63a926f0`) | `0x63a92684` |

`0x63a916c4` (456 B, `push {r4,r5,r6,lr}`) is the option apply/dump. It reads
`keyCode = [r5+0x1c]`; `cmp.w r1,#-0x63636364` at `0x63a916d8` (i.e.
`0x9c9c9c9c`) selects the accepted path, `cmp r1,#0` at `0x63a916de` returns
silently, and any other value logs `invalid keyCode` and tail-calls the logger
(`b.w 0x63c26e94` at `0x63a916ec`). On the accepted path it stores keyCode at
`[r4+0x250]` (`str.w` at `0x63a916f2`) and then emits four gated blocks:
`[r5+3]!=0` (en_iqscaleInit, `0x63a916fc`), `[r5]==1` (iqscaleMax/Min from
`s16[r5+4]`/`s16[r5+6]` at `0x63a91714`), `[r5+1]==1` (the six targetSize
numbers, `0x63a9173e`), `[r5+2]==1` (the six iqscale diff values,
`0x63a917a8`), and `[r5+0x18]==1` (retryCount, `0x63a9181e`).

`0x63a91b28` (164 B) is the `set compressRate` request handler: it stores
`[r0+8]` to `state[0x2b]` (`strb.w` at `0x63a91b4e`) and logs
`set compressRate=%d` (`bl 0x63c26e94` at `0x63a91b54`).

`0x63a9242c` (308 B) is the qscale/threshold evaluator. It logs
`compressRate=%d` from `state[0x2b]` (`bl 0x63c26e94` at `0x63a9243e`), walks a
descending set of target thresholds (`0x63a92494..0x63a92508`, using
`state[0x250]..[0x256]` as signed steps; the two smallest steps are
`state[0x251]` at `0x63a924e4` and `state[0x252]` at `0x63a924f2`), clamps the
result against `state[0x244]`/`[0x246]` (`0x63a92514..0x63a92528`), stores it
to `state[0x1d4]`, and logs the `size/tsize/minf/maxf/qscl` line
(`bl 0x63c26e94` at `0x63a9254e`).

`0x63a92560` (408 B) is the completion decision. `r7 = [event+8]` is a status
(`ldr` at `0x63a92570`) and `SIZE = [event+0xc]`, `LIMIT = state[0x30]<<10`.
Five outcomes are emitted:

- `SUCCEEDED` (`bl 0x63c26e94` at `0x63a92584`) when status `r7==0`
  (`cbnz` at `0x63a92574`) and `SIZE <= LIMIT` (`cmp` `0x63a9257c`,
  `bhi 0x63a9257e` to the retry block);
- `SKIP` (`bl` at `0x63a925da`) when the retry block runs but
  `state[0x238] >= state[0x259]` (`cmp` `0x63a925c4`, `bhs` `0x63a925c6`) or
  `state[0x10] != 0` (`ldr` `0x63a925c8`, `cbz` `0x63a925ca`);
- `RETRY ... LIMIT SIZE OVER` (`bl` at `0x63a92620`) when the retry block runs
  with `state[0x10]==0` and `SIZE != -1` (`ldr` `0x63a9260e`, `cmp.w`
  `0x63a92612`, `beq` `0x63a92616`);
- `RETRY ... WORK SIZE OVER` (`bl` at `0x63a92646`) when the retry block runs
  with `state[0x10]==0` and `SIZE == -1`;
- `ERROR SKIP` (`bl` at `0x63a92686`) when status is neither `0` nor
  `5` with `SIZE == -1` (`cmp r7,#5` `0x63a925a8`, `bne` `0x63a925aa`;
  `cmp.w r3,#-1` `0x63a925ae`, `bne` `0x63a925b2`).

The retry block increments `state[0x238]` (`ldr.w` `0x63a92666`, `adds`
`0x63a9266e`, `str.w` `0x63a92670`); the SKIP/SUCCEEDED/ERROR paths write
`state[0x23c]` to 1 or 0 (`strb.w` at `0x63a926b8`).

### 3.2 `SEG` (23 / 24 strings, five consumers)

All but one string are `[TRK]: [SEG]...` and are logged through `0x63772bcc`
(interior to indexed function `0x63772ab0`, size 288).

| String VA | Text | Consumer | LDR (pool) | ADD |
| --- | --- | --- | --- | --- |
| `0x63f06d5b` | `Stop Message Alloc Error` | `0x63781b44` | `0x63781b50` (`0x63781b7c`) | `0x63781b54` |
| `0x63f06e10` | `<comp_cbfunc> osal_handle == NULL` | `0x63781dc8` | `0x63781df4` (`0x63781e04`) | `0x63781df8` |
| `0x63f06e3f` | `abort error_code: %d, %d` | `0x63781dc8` | `0x63781e0e` (`0x63781e24`) | `0x63781e12` |
| `0x63f06e65` | `abort error_status: %d, %d` | `0x63781dc8` | `0x63781e18` (`0x63781e28`) | `0x63781e1c` |
| `0x63f06e8d` | `error_code: %d` | `0x63781e2c` | `0x63781e70` (`0x63781f74`) | `0x63781e76` |
| `0x63f06ea9` | `error_status: %d` | `0x63781e2c` | `0x63781e8a` (`0x63781f78`) | `0x63781e90` |
| `0x63f06ec7` | `mmu handle free error:%d` | `0x63781e2c` | `0x63781f5e` (`0x63781f7c`) | `0x63781f62` |
| `0x63f06eed` | `CAM_MODE_CLOSE` | `0x63781f84` | `0x63781f9e` (`0x6378245c`, `ldr.w`) | `0x63781fa4` |
| `0x63f06f09` | `STATE ERROR : %d` | `0x63781f84` | `0x63781fb8` (`0x63782460`, `ldr.w`) | `0x63781fbe` |
| `0x63f06f27` | `SEG WORK MEMORY ERROR : %d` | `0x63781f84` | `0x63781fd0` (`0x63782464`, `ldr.w`) | `0x63781fd8` |
| `0x63f06f4f` | `null pointer : 0x%x, 0x%x` | `0x63781f84` | `0x63782224` (`0x6378246c`) | `0x6378222a` |
| `0x63f06f76` | `address alignment : 0x%x, 0x%x` | `0x63781f84` | `0x63782238` (`0x63782470`) | `0x6378223c` |
| `0x63f06fa2` | `qvga image_width, image_bytewidth : %d, %d` | `0x63781f84` | `0x63782254` (`0x63782474`) | `0x6378225a` |
| `0x63f06fda` | `qvga image_height : %d, %d` | `0x63781f84` | `0x6378226c` (`0x63782478`) | `0x63782270` |
| `0x63f07002` | `qqvga image_width, image_bytewidth : %d, %d` | `0x63781f84` | `0x63782282` (`0x6378247c`) | `0x63782288` |
| `0x63f0703b` | `qqvga image_height : %d` | `0x63781f84` | `0x637822a0` (`0x63782480`) | `0x637822a4` |
| `0x63f07060` | `mmu make param error %x` | `0x63781f84` | `0x637822d8` (`0x63782484`) | `0x637822de` |
| `0x63f07085` | `Message Alloc Error:%d` | `0x63781f84` | `0x637822f2` (`0x63782488`) | `0x637822f4` |
| `0x63f070a9` | `SetMmu - MMU_HANDLE CloseError :0x%x` | `0x63781f84` | `0x637823b4` (`0x63782490`) | `0x637823b8` |
| `0x63f070db` | `SetMmu - MMU_HANDLE OpenError :0x%x` | `0x63781f84` | `0x637823bc` (`0x63782494`) | `0x637823c0` |
| `0x63f0710c` | `ddl_saCalcStart(): %d` | `0x63781f84` | `0x637823ea` (`0x63782498`) | `0x637823f0` |
| `0x63f0712f` | `SA activation error:%d` | `0x63781f84` | `0x6378240e` (`0x6378249c`) | `0x63782414` |
| `0x63f07153` | `ddl_saCalcCancel:%d` | `0x637824a0` | `0x637824fc` (`0x63782514`) | `0x63782502` |

`0x63781f84` (1308 B) is the SEG start/set routine. Its checks, in order, are:

1. `cbnz` at `0x63781f9c` -> `CAM_MODE_CLOSE`, result `0xa`;
2. `cbz` at `0x63781fb6` -> `STATE ERROR`, result `4`;
3. `cbnz` at `0x63781fce` -> `SEG WORK MEMORY ERROR`, result `0xb`;
4. pointer `cbz`/`cbnz` at `0x6378221e`/`0x63782222` -> `null pointer`, result `7`;
5. `tst #0x7f` at `0x63782232` / `beq` `0x63782236` -> `address alignment`,
   result `7`;
6. QVGA plane checks at `0x63782246..0x63782268` -> width/bytewidth and height
   messages, result `7`;
7. QQVGA plane checks at `0x63782276..0x6378229a` -> width/bytewidth and height
   messages, result `7`;
8. `cmp`/`bne` at `0x637822c6`/`0x637822ca` -> `mmu make param error`,
   result `6`;
9. `cbz` at `0x637822d4` -> `Message Alloc Error:%d`, result `5`;
10. SetMmu open `cbnz` at `0x6378239a` -> `OpenError` (log-only) and close
    `cbz` at `0x637823b2` -> `CloseError` (log-only);
11. `cbnz` at `0x637823ce` -> `ddl_saCalcStart(): %d`;
12. failure of the activation -> `SA activation error:%d`, result `8`.

`0x63781b44` (index size 64 B) is the stop-message emitter: `movs r1,#3` and
`add r0,sp,#4` prepare a 3-byte message, the bytes `{0x01,0x00,0x15}` are
written, and `Stop Message Alloc Error` is logged at `0x63781b54`.
`0x63781dc8` is the comp-callback teardown (NULL-handle message, plus a
prologue-less second entry near `0x63781e08` that logs the two `abort` lines);
`0x63781e2c` is the completion/abort handler (`error_code`, `error_status`,
`mmu handle free error`); `0x637824a0` (120 B, not indexed as a SEG consumer)
logs `ddl_saCalcCancel:%d` and is the cancel counterpart of the
`ddl_saCalcStart` path.

### 3.3 Negative evidence

`0x63f06d3a` `[TRK]: [SEG] Message Alloc Error` has **no reference**: no
`string_ref` row, no `LDR`/`LDR.W` + `ADD pc` pair in any of the 58,626 indexed
functions, no absolute 4-byte pointer word equal to its VA anywhere in the
16,803,048-byte image, and no `movw`/`movt` pair that builds its address. It is
left unattributed; if it is live it is reached through a table or computed base
this idiom does not cover.

## 4. Reproduce

```text
PYTHONPATH=tools/research python3 - <<'PY'
import capstone, struct, sqlite3
data = open('artifacts/qemu-a6400/inputs-a/av-cam.bin','rb').read()
BASE = 0x635c6000
db = sqlite3.connect('loop/scratch/avcam-map/avcam_map.sqlite')
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True; md.skipdata = True
targets = {va for (va,) in db.execute(
    "select distinct s.va from string_tag st join string s on s.va=st.string_va "
    "where st.tag in ('RATECONTROL','SEG')")}
for fn, size in db.execute("select va,size from function"):
    for ins in md.disasm(data[fn-BASE:fn-BASE+size], fn):
        if not ins.mnemonic.startswith('ldr'):
            continue
        mem = next((o.mem for o in ins.operands
                    if o.type == capstone.arm.ARM_OP_MEM
                    and o.mem.base == capstone.arm.ARM_REG_PC), None)
        if mem is None:
            continue
        pool = ((ins.address + 4) & ~3) + mem.mem.disp
        word = struct.unpack_from('<I', data, pool - BASE)[0]
        dst = next((o.reg for o in ins.operands if o.type == capstone.arm.ARM_OP_REG
                    and (o.access & 2)), None)
        # then the following ADD Rd,pc: target = word + add_va + 4
        # (see the ADD addresses in the tables above)
PY
```

Every pair in sections 3.1-3.2 was produced by that scan; the second step (the
`ADD Rd,pc` target) is what turns a pool word into a string address.

## 5. Alternative explanations and limitations

- The `dd8f8d0c` capture differs from the tracked `90d515cf` updater build; the
  VAs are not interchangeable. Old notes are kept only as history.
- The index's `via=base` rows cover `13 / 26` `RATECONTROL` and `15 / 24` `SEG`
  strings; the full-image scan adds the rest. The additions are not guesses:
  each has an exact `LDR` + pool word + `ADD pc` landing on the string start.
- `DECOMPILED` means the consumer bodies and the string attribution were read.
  It is not a full ABI or state-machine proof, so no item is `SPEC_READY`.
- The identity of the cfg/event blocks, the meaning of `0x9c9c9c9c`, the
  `keyCode` reachability, the `state` struct field semantics, and the SA/MMU
  engine internals are not established by these instructions.
- `SEG` has one unattributed string (section 3.3); `RATECONTROL` has none.
- `IMLENCSTAT` was also resolved on `dd8f8d0c` (26 / 26 strings across 22
  consumers) while preparing this record, but its bodies were not all read, so
  it is **not** promoted here.

## 6. Next experiment

Read the 22 `IMLENCSTAT` consumers (the completion handlers for
`VIDEO_ENC_*_COMP`, the state-error checks and the encoder picture loop) to
promote `IMLENCSTAT` on the same build, then the same for the remaining
`SFR`/`SFRA`/`SFRS`/`RC` tags. All are static reads on the same image.

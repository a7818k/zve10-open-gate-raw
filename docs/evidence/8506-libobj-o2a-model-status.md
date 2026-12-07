# E8506 - libObj.so O2A: the `ModelManager` status/readiness cluster `0x0084826c..0x00848a1c`

Date: 2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or
network access; **no firmware byte was executed**. This record raises, in shard O2A
(`docs/libobj-map/shards/O2A_model_camera_media.json`) only:

- `_ZN12ModelManager9pushEventEP5Event` `0x0084826c` `LOCATED -> DECOMPILED`;
- `_ZN12ModelManager13releaseStatusEi` `0x008488e0` `LOCATED -> DECOMPILED`;
- `_ZN12ModelManager13acquireStatusEi` `0x0084890a` `LOCATED -> DECOMPILED`.

The fourth export of the slice, `_ZN12ModelManager11checkStatusEi` `0x008482be`, is already
`SPEC_READY` with evidence `E2743`; it was re-read and its state and evidence are **not** changed
(section 6). Nothing is raised above `DECOMPILED`: the original bytes were not replayed, so no
`SPEC_READY` is claimed here. The O2A `model-camera-state` ABI item is neither graded nor cited by this
record, and no `abi_items` entry is edited.

## 1. Inputs and tools

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |

The hash is the map's `image_sha256`; addresses are file addresses (load base 0). Method: the loop's
`loop/tools/libobj.py` `dossier`/`disasm`/`refs` commands (capstone 5, Thumb-2) over the exact ranges
below, plus raw `struct` reads of literal words, `.dynsym`, `.rel.dyn` and the PLT names. Every
conclusion below is from the instruction stream, not from decompiled C.

The whole cluster was read: `0x0084826c..0x00848a1c` is 1,968 bytes and holds the four exports plus
eighteen unnamed bodies. No literal word in this range carries an `R_ARM_RELATIVE`/`R_ARM_ABS32`
relocation (a scan of `.rel.dyn`, 97,195 entries, finds none in `0x00848000..0x00849000`), so the
PC-relative constants quoted below are the file values.

## 2. Exports (each body read in full)

| Export | Range / size | Body |
| --- | --- | --- |
| `pushEvent(Event*)` | `0x0084826c..0x0084827c` / 16 B | `EventManager::push(this->[0], ev, true)` — `ldr r0,[r0]` at `0x00848274`, `movs r2,#1` at `0x0084826e`, `pop.w {r7,lr}` then tail `b.w 0x00100d5c` (`EventManager::push(Event*, bool)`, implementation `0x00842599`) at `0x00848278`. Field `[this+0]` is therefore the event manager. |
| `checkStatus(int)` | `0x008482be..0x008482d0` / 18 B | `ldr r3,[r0,#0x14]` (`0x008482be`); `ldr.w r0,[r3,r1,lsl #2]` (`0x008482c4`); `subs r0,#0` / `it ne` / `movne r0,#1` / `pop {r7,pc}` (`0x008482c8..0x008482ce`). Return value: **1 if `((int*)[this+0x14])[i] != 0`, else the loaded word, i.e. 0**. There is **no index check and no sentinel scan in this body**. |
| `releaseStatus(int)` | `0x008488e0..0x0084890a` / 42 B | `r3=[this+0x14]`, `r2=*(int*)(r3+4*i)` (`0x008488e6`); `cmp r2,#0` / `ble 0x008488fa` (`0x008488ec`/`0x008488ee`) — **only a strictly positive value is decremented**; `subs r2,#1` / `str r2,[r3,i*4]` (`0x008488f0`/`0x008488f2`); `bl 0x00848308` (`0x008488f6`); then `r1=[this+0x14]`, `r2=[this+0x10]<<2` (`0x008488fa..0x00848902`) and tail `b.w 0x00848898` (`0x00848906`). |
| `acquireStatus(int)` | `0x0084890a..0x00848938` / 46 B | `r3=[this+0x14]`; `mvn r5,#0x80000000` = `r5=0x7fffffff` (`0x0084890e`; the halfword at `0x00848910` is its second half); `cmp r2,r5` / `beq 0x00848928` (`0x0084891a`/`0x0084891c`) — **clamp at `0x7fffffff`**; `adds r2,#1` / `str r2,[r3,i*4]` (`0x0084891e`/`0x00848920`); `bl 0x00848308` (`0x00848924`); then the same `r1=[this+0x14]`, `r2=[this+0x10]<<2` and tail `b.w 0x00848898` (`0x00848928..0x00848934`). |

Both mutators therefore do the same three steps, in this order: guard, read-modify-write
`((int*)[this+0x14])[i]`, notify through `0x00848308`, then write a debug record. Neither checks `i`
against the count.

## 3. The object layout the four exports use

| Offset | Meaning | Instruction evidence |
| --- | --- | --- |
| `+0x00` | event manager pointer (passed as `this` to `EventManager::push`) | `0x00848274`, `0x00848314` |
| `+0x08`, `+0x0c` | two map/container members, used only by the lookups in section 5 | `0x00848354`, `0x00848362`, `0x00848370` |
| `+0x10` | number of status slots `n` | `0x008488fa`/`0x008488fe` (`n<<2` byte length), `0x008489c8` (`cmp r3,r2` copy loop) |
| `+0x14` | `int counts[n]` — the per-status acquire counter array | `0x008482c4`, `0x008488e6`, `0x00848912`, `0x008482a4` |
| `+0x18` | `int snapshot[n]` — second per-status array, read only while the mode is `0x50000`/`0x70000`/`0x40000` | `0x008482ea`, `0x008489be..0x008489c6` |
| `+0x1c` | array of pointers to `-1`-terminated `int` lists: `[this+0x1c][group]` is the member-index list of a status group | `0x00848298`/`0x0084829e` |
| `+0xa4` | mode word (`0x10000`..`0x70000` family) | `0x0084827c`, `0x008482d0`, `0x00848980`/`0x00848992` |

## 4. The `0x7fffffff` clamp, the positive-only decrement and the counter dump

- `acquireStatus` computes its saturation value with `mvn r5,#0x80000000` at `0x0084890e`, i.e.
  `r5 = 0x7fffffff`, and skips the increment when `counts[i]` equals it (`0x0084891a`, `0x0084891c`).
- `releaseStatus` uses `cmp r2,#0` / `ble` at `0x008488ec`/`0x008488ee`, so `0x80000000` and every
  negative value are left alone; only `> 0` is decremented.
- The shared tail `0x00848898..0x008488e0` (called by both) fills a 400-byte (`0x190`) stack buffer
  with `0xff` (`0x008488a4..0x008488ac`: `mov r1,#-1`, `mov r2,#0x190`, `blx memset` PLT
  `0x000ffdbc`), copies `min(n*4, 0x190)` bytes of the counter array over it (`0x008488be`/`0x008488c0`,
  `blx memcpy` PLT `0x00102598`), and then calls `0x00840970(0, buffer, 1)` (`0x008488c4..0x008488ca`).
  It returns `-1` when that call returns 0 (`0x008488ce..0x008488d2`) and 0 otherwise.
- `0x00840970..0x008409fc` is a blog writer, not a status publisher: it reads the owner pointer from
  the `.bss` word `0x01424d54` (written only by `InitBlogOw_Fw` `0x008406d8`), selects a 6-byte
  descriptor from the `.rodata` table `0x0100271c` by index 0, and `memcpy`s the record
  (`0x008409d4`). The sibling `0x00848938..0x00848980` is the same body with index 1 (`movs r0,#1`
  at `0x00848964`). So the tail call is a **blog dump of the counter block padded to 100 ints with
  `0xffffffff`**, and `acquireStatus`/`releaseStatus` return `-1` only when the blog owner is not
  initialised. It is not a state write and it does not read `[this+0x18]`.

## 5. The unnamed bodies of the cluster (each read in full)

| Address | Size | Body (bytes) | Reached from |
| --- | ---: | --- | --- |
| `0x0084827c` | 16 B | `return [r0+0xa4] != 0;` (`ldr.w r0,[r0,#0xa4]`, `subs`, `it ne`, `movne r0,#1`) | `0x00843c48` (`ldr r0,[r4,#4]`, then `eor r0,r0,#1`), `0x0084a830` (`0x0084a846`) |
| `0x0084828c` | 6 B | empty: `push {r7,lr}` / `add r7,sp,#0` / `pop {r7,pc}` | no branch and no relocated pointer anywhere in the image |
| `0x00848292` | 6 B | empty, identical | none |
| `0x00848298` | 38 B | group-any test: `r3=[this+0x1c]; list=[r3+4*group]` (`0x00848298`/`0x0084829e`); loop `member=*list++` (`0x008482ac`), `if (member == -1) return 0` (`0x008482b0`/`0x008482b6`), `else if (((int*)[this+0x14])[member] != 0) return 1` (`0x008482a4..0x008482aa`, `0x008482ba`). **This is the body that carries the `-1` sentinel scan; it is not `checkStatus`.** | `0x008448d8` (with `[caller+0x18]` as `this`) |
| `0x008482d0` | 40 B | mode-dependent array pick, then a single-element test: `if ([r0+0xa4] == 0x50000 \|\| 0x70000 \|\| 0x40000) a=[r0+0x18] else a=[r0+0x14]; return a[r1] != 0;` (`0x008482d0`, `0x008482d6..0x008482e8`, `0x008482ea`/`0x008482f8`) | none (no branch, no relocated pointer) |
| `0x008482f8` | 14 B | duplicate of `checkStatus`: `return ((int*)[r0+0x14])[r1] != 0;` | none |
| `0x00848308` | 72 B | notify helper, section 6 | `0x008488f6` (release), `0x00848924` (acquire) — and only these |
| `0x00848350` | 14 B | `ldr r0,[r0,#8]` then tail `b.w 0x00842bde`, i.e. `lookup(map=[this+8], arg)->[record+8]` (`0x00842bde` stores key from `0x00842acc`/`0x00842a72` and reads `[found+8]`) | `0x00849d88` (`0x00849dcc`) |
| `0x0084835e` | 14 B | same with `b.w 0x00842bae`, which returns `[record+0xc]` | `0x00849d88` (`0x00849dd6`) |
| `0x0084836c` | 14 B | `ldr r0,[r0,#0xc]` then `b.w 0x00848264`, the 6-byte tail of the row `0x00848188..0x0084826c` (`0x00848264`: `return [r0+4]`); so the body returns `u32[[this+0xc]+4]` | `0x0084837a`, `0x0084986a` (`0x008498e0`), `0x00849e58` (`0x0084a2d4`, `0x0084a2ec`) |
| `0x0084837a` | 20 B | `key=r1; p=0x0084836c(this); tail 0x00846d4c(p, key)` — recursive search `0x00846d4c` over the node tree at `[p+0x1c]` comparing `[node+4]` | `0x00849e58` (`0x00849f44`) |
| `0x0084838e` | 230 B | lookup/traverse: `0x008481a8(r1,r2)` seeds it, then loops with the node accessors `0x00846cd2`/`0x00846cc2`/`0x00846cba` and the compare `0x00846d4c` | `0x00849e58` (`0x00849fba`, `0x0084a2de`, `0x0084a4b2`) |
| `0x0084841a` | 90 B | variant of the same traverse using `0x0084823e` as the accept test and `0x00846ce0`/`0x00846cba` as successors | `0x00849e58` (`0x0084a0c8`, `0x0084a1c4`, `0x0084a3be`, `0x0084a546`) |
| `0x00848474` | 84 B | traversal/erase loop over the same node list: successor `0x00846cca`, child step `0x00846ce0`, accept test `0x0084823e`, `0x00846cba`; `r0` (the nominal `this`) is unused, the node is `r1` | `0x00849e58` (`0x0084a0d6`, `0x0084a3cc`) |
| `0x008484c8` | 976 B | the mode/sub-state dispatch, section 7 | `0x0084a830` (`0x0084aac2`, `0x0084ab1a`) |

The node accessors used above are one row, `0x00846c94..0x00846d4c` (184 B): `0x00846cba` returns
`[node+0x10]`, `0x00846cc2` `[node+0x18]`, `0x00846cca` `[node+0x14]`, `0x00846cd2`/`0x00846ce0`
child steps, `0x00846cfa` insert fixup, `0x00846d18` erase, `0x00846d4c` recursive find on
`[node+0x04]`. The map lookups `0x00842bae`/`0x00842bde` are 48-byte wrappers around
`0x00842acc`/`0x00842a72`/`0x008429d4`. Bodies `0x0084828c`, `0x00848292`, `0x008482d0` and
`0x008482f8` have no caller at all: they are unreferenced local copies (the `0x008482be` row is
74 B, so the two latter bodies sit inside the `checkStatus` row while the export itself is 18 B).

## 6. The notification event built at `0x00848308` and where it is pushed

Body, in order:

1. `r1 = *(u32*)0x0084834c` = **`0x11004009`**, `r0 = [this]` (the event manager), `r2 = 0`
   (`0x0084830c..0x00848316`), then `bl 0x008426ba` (`0x00848316`). `0x008426ba..0x0084272e` walks
   the event list and compares `Event::getId()` (`0x008426fa`) with that id, returning 1 when it is
   present and 0 otherwise (`0x00842718`/`0x00842724`).
2. `mov r6,r0; cbnz r0, 0x00848346` (`0x0084831a`/`0x0084831c`) — if the event already exists, return.
3. otherwise `operator new(0x10)` (`0x0084831e`/`0x00848320`), then
   **`Event::Event(0x11004009, 6, 0)`** — `ldr r1,[pc,#0x24]` reloads the same literal `0x11004009`
   from `0x0084834c` (`0x00848324`), `movs r2,#6` (`0x00848326`), `mov r3,r6` = 0 (`0x00848328`),
   `blx 0x000fce20` (`0x0084832c`).
4. `pop.w {r4-r8,lr}` and `b.w 0x00101f00` (`0x00848334`/`0x00848338`) — the PLT slot of
   `ModelManager::pushEvent` `0x0084826c`, so the event goes to `EventManager::push([this], ev, true)`.

So one "status changed" event, id `0x11004009`, type byte 6, third byte 0, is pushed at most once per
change and only when it is not already queued. The sibling `0x00848980` builds the *second* event of
the family: on a mode change that leaves the `0x50000`/`0x70000`/`0x40000` group it constructs
`Event(0x11004018, 2, 0)` — literal word `0x00848a18` = `0x11004018` (`0x008489f4`), `movs r2,#2`,
`movs r3,#0` (`0x008489f6`/`0x008489f8`) — and pushes it through the same PLT (`0x00848a08`). On entry
into the group it instead copies `counts` into the `[this+0x18]` snapshot (`0x008489b6..0x008489c6`
loop bounded by `[this+0x10]`) and blog-dumps that array through `0x00848938`.

## 7. The dispatch body `0x008484c8..0x00848898`

`this` (`r0`) is never used; the two live arguments are `r1` = a model-state record and `r2` = the
`Event*`, whose id is read first (`0x008484d2 blx Event::getId`). The body switches on
`[record+0x08]` (`0x008484d6`, compare chain `0x008484d8..0x0084850c`):

- `0x10000` -> `0x00848512`, `0x20000` -> `0x00848536`, `0x30000` -> `0x008485a6`,
  `0x40000` -> `0x0084865c`, `0x50000` -> `0x00848786`, `0x60000` -> `0x0084880c`,
  `0x70000` -> `0x00848854`; anything else returns 0 (`0x00848884`).
- Each arm compares the event id with constants from the literal pool `0x008487b8..0x008487d4`
  (`0x11004005`, `0x11004006`, `0x11004007`, `0x1100400c`, `0x11004015`, `0x11004016`, `0x1100400d`)
  and their `+1`/`+2` neighbours (e.g. `0x11004008`, `0x11004017`, `0x11004019`), plus
  `0x1100400e` from `0x00848894` for modes `0x60000`/`0x70000` (`0x0084880c`, `0x00848854`); an unknown pair returns 0 at
  `0x00848884`.
- A matched transition logs through `0x0084350c` (40 B, `memset` + `setBlogData`) and `0x00843658`
  (476 B), delivers the event to the model through `0x008411a4` (`0x008411a4..0x008411ba`, which
  calls `0x00843014`), and writes the next mode and sub-state to `[record+8]` / `[record+0xc]`
  (e.g. `0x008487ae`/`0x008487b2`, `0x00848832`/`0x00848836`, `0x0084887e`/`0x00848880`).
- Mode `0x40000` first dispatches on `[record+0xc]-1` through the `tbb` at `0x00848666`
  (table bytes at `0x0084866a`), and one sub-arm builds
  `Event(0x11004005, 2, 0)` (`0x0084861a` literal `0x008487b8`, `0x00848622`), attaches a parameter
  built by `0x00345604` as parameter id 7 (`0x00848630..0x0084863a`, `Event::addParameter`), and
  delivers it via `0x008411a4`; the temporary is destroyed through `Event::~Event` `0x00103864` and
  `operator delete` `0x000fef74` (`0x00848650`/`0x00848656`).
- The only callers are `0x0084aac2` and `0x0084ab1a` inside the 1,124-byte handler
  `0x0084a830..0x0084ac94`, with `r1` = the record returned by `0x0084903e(this, id)` and `r2` = the
  event (`0x0084aab2..0x0084aac2`).

## 8. The shared helper `0x00840d64` is not reached by this cluster

`0x00840d64..0x00840d74` (16 B) loads `r0 = [r0+0x5c]`, computes `r1 - r0`, negates and `adc`s, i.e.
it returns `(r1 == [r0+0x5c])`. Its only caller in the image is `View::hasModelControl` `0x00840d9c`
(`0x00840daa tail 0x00840d64`), which passes `[this+0x24]` as the object and `[this+0x18]` as the
value (`0x00840d9e`, `0x00840da4`). Neither `acquireStatus` (`0x0084890a`), `releaseStatus`
(`0x008488e0`), `checkStatus` (`0x008482be`) nor the dispatch `0x008484c8` reaches it, directly or
through the notify/blog/tail chain: the `refs` of `0x00840d64` list exactly that one call site, and
the only paths out of the four exports are `0x00848308` -> `0x008426ba`, `Event::Event`
`0x000fce20` and `ModelManager::pushEvent` `0x0084826c`, and `0x00848898` -> `0x00840970` ->
`0x00840690`. The "shared helper" is a `View` body, not a status helper.

## 9. E2743's `checkStatus` contract and E2748's paragraph

- **E2743 is right.** Its contract for `0x008482be` — `if u32[r1*4+u32[r0+0x14]] != 0 { ret r0=1
  (clobbers r3) } else { ret r0=u32[r1*4+u32[r0+0x14]] (clobbers r3) }; stack 8; return by pop pc` —
  matches `0x008482be..0x008482ce` exactly: `r3` is the array base, the load is unconditional, and
  the else path returns the value 0. Nothing in the body bounds-checks `i`.
- **No sentence of E2748's `model-camera-state` paragraph is contradicted by the bytes.** Its claims
  hold: the array is at `[this+0x14]`; acquire increments unless the value is `0x7fffffff`; release
  decrements only a positive value; each change calls `0x00848308`; both then tail-call `0x00848898`.
  Two things it does not say, and which the brief's own wording gets wrong, are worth recording:
  1. `checkStatus` has **no index bounds check and no `-1` sentinel scan**: it is a single
     `counts[i] != 0`. The `-1`-terminated scan lives in the separate body `0x00848298`, which walks
     the member list `[this+0x1c][group]` and tests each member's counter; it is called from
     `0x008448d8`, not from `checkStatus`.
  2. The `0x00848898` tail call is a **blog dump** (owner `0x01424d54`, descriptor table
     `0x0100271c`), padded with `0xffffffff` to 400 bytes; it does not publish the status and does not
     read `[this+0x18]`.

## 10. Not claimed and open

- No original code was executed, so nothing here is `SPEC_READY` and no contract is proved by replay.
- The concrete class of the two container members `[this+8]`/`[this+0xc]`, and the node/map types
  behind `0x00846c94..0x00846d74` and `0x00842a72..0x00842c0e`, are not named; only the field offsets
  and the called bodies are recorded.
- The identity of the model-state record taken by `0x008484c8` (its mode at `+8`, sub-state at
  `+0xc`) and of `0x0084903e`, and the full transition table (which event id produces which next
  mode) are not enumerated here.
- The eighteen unnamed bodies were read but their function rows are **not** promoted by this
  record; only the three export rows move.

## 11. Ledger

3 rows, one per promoted export, in `docs/libobj-map/O2A-model-status.jsonl`. The shard `functions`
block moves `located: 163 -> 160`, `decompiled: 21 -> 24` (`total` 188 unchanged); `spec_ready` stays
4 because the `checkStatus` row is untouched. Export `vaddr`, `size`, names and totals are unchanged.

## 12. Reproduce

```
L=loop/tools/libobj.py
python3 $L disasm 0x0084826c           # pushEvent and the four inner bodies
python3 $L disasm 0x008488e0           # releaseStatus
python3 $L disasm 0x0084890a           # acquireStatus
python3 $L disasm 0x00848308           # notify helper (event 0x11004009)
python3 $L disasm 0x00848980           # mode setter (event 0x11004018)
python3 $L disasm 0x008484c8 --lines 400
python3 $L refs 0x00848308             # the two mutators
python3 $L refs 0x00840d64             # View::hasModelControl only
```

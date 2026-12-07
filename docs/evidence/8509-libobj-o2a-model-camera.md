# E8509 - libObj.so O2A ABI item `model-camera-state`: the readiness and request machinery read; the item stays LOCATED

2026-11-30. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or network access.

| Item | Shard | Old | New | Evidence tag |
| --- | --- | --- | --- | --- |
| `model-camera-state` "ModelCamera / M_MEDIA readiness and mode transition contract" | O2A | LOCATED | **LOCATED (unchanged)** | `E8509:O2A:model-camera` |

This record aggregates three independent reads of the same image, each with its own record and its
own red-team pass: `E8506` (the `ModelManager` readiness/status module), `E8507` (the
`View`/`ViewManager`/`viewManagerIf`/`LkmBase` request path and the `DefStruct` mode-name table) and
`E8508` (the two `CAMERA_MODE_*` dump consumers). Every address and every value below is quoted from
those records, whose byte-level ranges were re-checked by a read-only verifier (the fixes it
made are applied here). It adds no function row and changes no count: the twelve export promotions
and the five tag promotions are counted in `E8506`, `E8507` and `E8508`. It does **not** promote the
item: the two halves the item names but this pass did not read (section 4) keep it at `LOCATED`.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (ELF32 LE ARM, `ET_DYN`, Thumb-2) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |

Addresses are file addresses (load base 0). Method: `loop/tools/libobj.py` `dossier`/`disasm`/`refs`
(capstone 5, Thumb-2) plus raw reads of literal words, `.dynsym` and `.rel.dyn`, in three worktrees
branched from `origin/main` `98d0fdf1`. No byte was executed: nothing here is claimed above
`DECOMPILED`.

## 1. Readiness: the `ModelManager` status module `0x0084826c..0x00848a1c` (E8506)

- Object layout proven by the bytes: `[this+0]` event manager (`EventManager::push` `0x00842599`),
  `[this+0x10]` slot count `n`, `[this+0x14]` `int counts[n]` (one acquire counter per status id),
  `[this+0x18]` a second `int[n]` snapshot, `[this+0x1c]` an array of pointers to `-1`-terminated
  `int` member lists, `[this+0xa4]` mode.
- `ModelManager::checkStatus` `0x008482be` (E2743, re-read and left `SPEC_READY`) is
  `counts[i] != 0 -> 1/0` with no index bounds check and no sentinel scan. The `-1` scan is the
  separate body `0x00848298`, which walks `[this+0x1c][group]` and tests each member's counter; the
  one caller is `0x008448d8` (`bl` at `0x008448e0`, `this = [caller+0x18]`).
- `acquireStatus` `0x0084890a` skips when `counts[i] == 0x7fffffff` (`mvn r5,#0x80000000` at
  `0x0084890e`, `cmp`/`beq` at `0x0084891a`/`0x0084891c`), else increments, stores (`0x0084891e`/
  `0x00848920`) and calls `0x00848308`. `releaseStatus` `0x008488e0` skips when `counts[i] <= 0`
  (`cmp r2,#0`/`ble` at `0x008488ec`/`0x008488ee`), else decrements, stores and calls `0x00848308`.
  Neither checks `i` against `[this+0x10]`.
- `0x00848308` looks up event id `0x11004009` in the event manager (`0x008426ba`, `Event::getId`
  `0x008426fa`); only when absent it allocates `0x10` bytes, builds `Event(0x11004009, 6, 0)`
  (literal `0x0084834c`) and pushes it through `ModelManager::pushEvent` (PLT `0x00101f00`).
  `ModelManager::pushEvent` `0x0084826c` itself is `EventManager::push([this], ev, true)` (PLT
  `0x00100d5c`).
- Both mutators then tail-call `0x00848898`: a 400-byte stack buffer set to `0xff` (`memset` PLT
  `0x000ffdbc`), `min(n*4, 0x190)` bytes of `counts` copied over it (`memcpy` PLT `0x00102598`) and
  passed to `0x00840970(0, buffer, 1)`; `0x00848938` is the same body with index 1. `0x00840970`
  writes into the blog owner at the `.bss` word `0x01424d54` (written only by `InitBlogOw_Fw`
  `0x008406d8`) selecting a 6-byte descriptor from the table `0x0100271c`. So the tail is a **blog
  dump of the counter block**, not a status publish and not a read of `[this+0x18]`; it returns `-1`
  only when the blog owner is uninitialised.
- `0x00848980` stores the mode in `[this+0xa4]`, copies `counts` into the `[this+0x18]` snapshot when
  entering the mode group `0x50000`/`0x70000`/`0x40000`, dumps it through the index-1 blog dump
  `0x00848938`, and on leaving that group builds `Event(0x11004018, 2, 0)` (literal `0x00848a18`)
  and pushes it at `0x00848a08`.
- `0x008484c8` (976 B) is the mode/sub-state dispatch. `this` is unused; it reads the `Event*` id
  first (`0x008484d2`) and switches on the state record's mode `[record+0x08]` (`0x008484d6`,
  compare chain `0x008484d8..0x0084850c`): `0x10000` -> `0x00848512`, `0x20000` -> `0x00848536`,
  `0x30000` -> `0x008485a6`, `0x40000` -> `0x0084865c`, `0x50000` -> `0x00848786`, `0x60000` ->
  `0x0084880c`, `0x70000` -> `0x00848854`, anything else returns 0 (`0x00848884`). The arms together match event ids `0x11004005`, `0x11004006`, `0x11004007`, `0x1100400c`,
  `0x1100400d`, `0x1100400e`, `0x11004015`, `0x11004016` plus their computed `+1`/`+2` ids from the
  literal pools `0x008487b8..0x008487d4` and `0x00848894`; each arm tests its own subset (mode
  `0x10000` tests only `0x11004005` at `0x00848512`); an unknown pair returns 0. A matched transition logs
  through `0x0084350c`/`0x00843658`, delivers the event through `0x008411a4`, and writes the next
  mode and sub-state to `[record+8]`/`[record+0xc]`. Mode `0x40000` first sub-dispatches on
  `[record+0xc]-1` through the `tbb` at `0x00848666`, and one sub-arm builds
  `Event(0x11004005, 2, 0)` with parameter id 7. Only callers: `0x0084aac2`/`0x0084ab1a` inside the
  1,124-byte handler `0x0084a830..0x0084ac94`.

The eighteen unnamed bodies of the module were identified from their bytes (`0x0084827c`, `0x0084828c`,
`0x00848292`, `0x00848298`, `0x008482d0`, `0x008482f8`, `0x00848308`, `0x00848350`, `0x0084835e`,
`0x0084836c`, `0x0084837a`, `0x0084838e`, `0x0084841a`, `0x00848474`, `0x008484c8`, `0x00848898`,
`0x00848938`, `0x00848980`); four of them have no caller at all and two are empty.

## 2. Request path: `View` -> `ViewManager` -> model (E8507)

- `View::hasModelControl` `0x00840d9c` loads `[this+0x24]` and `[this+0x18]` and tail-branches to
  `0x00840d64`, which returns `getView() == [manager+0x5c]` (`ldr r0,[r0,#0x5c]`, `subs`/`rsbs`/
  `adc.w`). `0x00840d64` has exactly one caller: `0x00840daa`.
- `View::requestModel` `0x00840dc0` reaches `0x00844800`, which loads `r3 = [r0+0x5c]` and compares
  it with the second argument `r2` (`bne 0x00844848`),
  builds `Event(0x11004002, 2, 0)` (literal pool `0x00844858`) and attaches parameter `0x18`, then
  pushes through `0x008447f0` (`[this+0x10]` -> `EventManager::push`).
- `AbstractUtilityManager::createRequestModelExecuteEvent` `0x008430ac` allocates the event, builds
  `Event(0x11004003, 2, 0)` (literal pool `0x00843114`), `setParamList` of the caller's `ParamList*` (third argument, `a3`), then
  `addParameter(7, PrmNumber(int))` and `addParameter(8, PrmNumber(name value))` through the wrapper
  `0x00345604` (vtable `0x00f05648`, slots `0x00345621`/`0x00345565`/`0x00345595`); see also E8501.
- `LkmBase::requestModelExecute` `0x003e5134` and `viewManagerIf::requestModelExecute` `0x003f2aa8`
  reach the same event factory across the manager interfaces; `viewManagerIf::getModelInfo`
  `0x003f2a10` clears the out list, probes the registry (`0x0041c644` at `0x003f2a32`), resolves the
  name through `IdGenerator::Get` (`0x00101b2c` at `0x003f2a40`) and tail-calls
  `ViewManager::getModelInfo` through PLT `0x000ff9c8` (`0x003f2a50`). `View::getModelInfo`
  `0x00840dda` is a 14-byte tail: it loads `[this+0x24]` (`0x00840dde`) and branches to PLT
  `0x000ff9c4` (`0x00840de4`). `ViewManager::getModelInfo` `0x008448f4` loads `[this+0x18]` (the
  `ModelManager`) and branches to `0x00849590`. The `.bss` words `0x013ef0c0`/`0x013ef0c4` (GOT slots
  `0x136ec90`/`0x13709dc`) are the manager handles used by `viewManagerIf`.
- `View::setModelRequest` `0x00840d94` stays `SPEC_READY` (E2743): its 8 bytes store the bool and
  return.
- `ModelTree::getInstance` `0x00846e7c` and `ModelIdSoTable::getInstance` `0x00840f74` are the
  compiler's function-local-static idiom: guard `0x01424ebc`/`0x01424d5c`, object
  `0x014250b4`/`0x01424d60`, vptr `0x013556c8`/`0x01355530`, RTTI `0x013556a8`/`0x01355538`,
  destructors `0x00846bc0`/`0x00840eac`.
- `ViewBase::WriteViewBlogDataGetModelInfo` `0x003ed144` writes the query to blog channel `0xc`
  as record type 1: byte `+0` = 1, byte `+1` = 0, halfword `+2` = the `sxth` view id
  (`0x00404ce0`), then at `+4..+0x1c` the 24-byte block from `[r7+0x20]` (halfword `+4` =
  `IdGenerator::Get(name)`, halfword `+6` = the short argument, word `+8` = the int argument, then
  four stacked ints), stored with `setBlogData(0xc, record)`.
- `viewManagerIf::requestModelExecute` `0x003f2aa8` reaches the same `0x00402ec4` path, and
  `ViewManager::getModelInfo` `0x008448f4` is the image's own definition behind PLT `0x000ff9c4`
  (`abi-tables.json` entry 942, PLT `0x000ff9c8`, Thumb stub `0x000ff9c4` -> `0x008448f5`; entry 1352,
  PLT `0x00100e0c`, Thumb stub `0x00100e08` -> `0x00840ddb`), which refutes E8501 §6's sentence that
  the `getModelInfo` delegate is outside `libObj.so`. The `0x003ed144` path's `+2` field is the view
  id, not `IdGenerator::Get(name)`.

## 3. Mode enum and its consumers (E8507, E8508)

- `0x008b1ae0..0x008b1d9c` holds twelve `DefStruct` name mappers. The `CAMERA_MODE` mapper's `tbb`
  byte table at `0x008b1aec` is `15 06 09 0c 0f 12`, giving
  `0 = CAMERA_MODE_STILL`, `1 = CAMERA_MODE_PANORAMA`, `2 = CAMERA_MODE_BIGIMAGE`,
  `3 = CAMERA_MODE_MOVIE`, `4 = CAMERA_MODE_GOLFSHOT`, `5 = CAMERA_MODE_PBCAP`, anything else
  `*** UNKNOWN ***` (`0x0102db31`).
- The five `CAMERA_MODE_*` strings are consumed by exactly two bodies, both handling `ObjMsg` id
  `0x1000` and printing `StillSizeInfo.cameraMode`: the first 32-bit word of the 32-byte
  `Struct` parameter `0x1005` (`movw r1,#0x1005`; `movs r2,#0x20`; `[r7,#0x264]`). The compare
  chains at `0x0099d42c..0x0099d46c` and `0x00df079e..0x00df07de` map `0..4` to STILL, PANORAMA,
  BIGIMAGE, MOVIE, GOLFSHOT and every other value (including negatives) to the `???` string
  `0x0106cd4a`; the two bodies differ in ABI and helpers (`0x0099d280` takes only the `ObjMsg` and
  opens `/dev/stream2` in `0x0099a6a0`; `0x00df0614` takes `(MonCtrl*, ObjMsg*)` and is called only
  from `0x00df4fe0`, call site `0x00df51b2`, when its second argument is 4 or 5).

## 4. What this does not establish

- The `ModelCamera` state-machine bodies that receive these requests are not decoded: E2748 measured
  `ModelCameraToInstance` `0x004d32e0` (allocates `0x6434` bytes, vtable `0x01341ae8` reaching rows of
  70,988 B at `0x004d346c`, 39,188 B at `0x00492d6c` and 8,052 B at `0x004a52ec`). Which model object
  consumes the `0x11004002`/`0x11004003`/`0x11004005` events and what it does with them is therefore
  not established here.
- The `M_MEDIA` side named by the item is not read: `0x005d2778`, `0x005d2a14` and `0x005d2c70`
  (668/604/512 B) load the `[M_MEDIA] testGet*` strings and the `PARAMID_*` names
  (`PARAMID_IS_MEDIA_EXIST`, `PARAMID_CURRENT_MEDIA_*`, `PARAMID_IS_CNT_LOADED`, `PARAMID_IS_FAKE_MEDIA`
  in `docs/libobj-map/tag-xrefs.jsonl`). They are `testmode_debugPrint` wrappers (`0x005d278a`), so
  that they are the readiness queries the item means is an identification this pass does not show;
  their bodies are the next read of this item.
- No byte was executed (no replay), so no part of the contract is claimed above `DECOMPILED`.

## 5. Items also touched

`E8506` moves `ModelManager::pushEvent` `0x0084826c`, `releaseStatus` `0x008488e0` and
`acquireStatus` `0x0084890a` `LOCATED -> DECOMPILED`; `E8507` moves twelve request-path exports;
`E8508` moves the five `CAMERA_MODE_*` tags. E2748's `model-camera-state` paragraph said neither the
mode-transition paths nor the M_MEDIA readiness accessors were decoded: the transition dispatch and
the request path are now read, the M_MEDIA bodies and the `ModelCameraToInstance` chain are still
not, so E2748's reason for keeping the item `LOCATED` stands for those two parts, and the item is not promoted here.
E8501 §6's `getModelInfo` sentence is refuted (section 2).

## 6. Reproduce

```
L=loop/tools/libobj.py
python3 $L disasm 0x008482be            # checkStatus contract
python3 $L disasm 0x0084890a            # acquireStatus, clamp, notify
python3 $L disasm 0x008488e0            # releaseStatus
python3 $L disasm 0x00848898            # the blog dump both tail-call
python3 $L disasm 0x008484c8 --lines 400 # the mode/sub-state dispatch
python3 $L disasm 0x008430ac            # request event, parameters 7/8
python3 $L disasm 0x00840d64            # view-vs-manager compare
python3 $L disasm 0x008b1ae0 --lines 200 # the twelve DefStruct mappers, with the tbb table
python3 $L disasm 0x0099d280 --lines 400 # first CAMERA_MODE dump consumer
python3 $L disasm 0x00df0614 --lines 400 # second consumer
```

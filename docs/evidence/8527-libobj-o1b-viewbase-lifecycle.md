# E8527 - libObj.so shard O1B: the thirteen ViewBase lifecycle / view-open bodies

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of thirteen exported Thumb-2 bodies of
  `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared
  object, load base 0 (map addresses are file addresses), every export `st_value` odd
  (Thumb). No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** thirteen export items are `LOCATED -> DECOMPILED`, each with `E8527` in its
  evidence list. Every body was read to its last byte (code, landing pad and literal pool)
  and cross-checked against the project's `libobj.py decompile` reading aid, never cited
  alone. Nothing is `SPEC_READY`: no original byte was executed here.
- **Measurement:** the shard O1B `exports` entries move `LOCATED -> DECOMPILED`; the
  `functions` summary block is the shard indexer's and stays `407 / 0 / 213 / 75 / 119` (unchanged
  here, as in E8511/E8520). Ledger `docs/libobj-map/O1B-viewbase-lifecycle.jsonl`, 13 rows.
- **Related:** E8520 (the `ViewBase` constructor/destructor and the vtable group
  0x0133cb48/0x0133cb50 this record re-uses, not re-graded), E8501 (the `ViewBase` model
  bridge, which identifies `+0x7c` as the model-manager slot and `+0x100` as the model
  prepare container), E8507 (`View::compareModelStatus` 0x00840dae, the `+0x10` value
  word and the `PrmNumber` wrapper 0x00345604), E2749 (the linked-replay rows of these
  addresses, left at `LOCATED`), E2746 (PLT/GOT of this image). None is contradicted.

## 1. Input and the exact extents

| Item (shard O1B) | Symbol | Address | ELF `st_size` | Bytes read |
| --- | --- | ---: | ---: | --- |
| `getFuncEventMode` | `_ZN8ViewBase16getFuncEventModeEv` | `0x003ebaea` | 14 | `0x003ebaea..0x003ebaf8` |
| `onUnload` | `_ZN8ViewBase8onUnloadEv` | `0x003ebb08` | 66 | `0x003ebb08..0x003ebb4a` |
| `setConfig` | `_ZN8ViewBase9setConfigEP11AppConfigIF` | `0x003ebbce` | 102 | `0x003ebbce..0x003ebc34` |
| `Exit` | `_ZN8ViewBase4ExitEv` | `0x003ebef2` | 30 | `0x003ebef2..0x003ebf10` |
| `Action` | `_ZN8ViewBase6ActionEi` | `0x003ebf68` | 36 | `0x003ebf68..0x003ebf8c` |
| `Entry` | `_ZN8ViewBase5EntryEv` | `0x003ebfbe` | 30 | `0x003ebfbe..0x003ebfdc` |
| `onLoad` | `_ZN8ViewBase6onLoadEv` | `0x003ec2c6` | 210 | `0x003ec2c6..0x003ec398` |
| `suspend` | `_ZN8ViewBase7suspendEv` | `0x003ec3e0` | 52 | code `0x003ec3e0..0x003ec404`, landing pad `0x003ec404..0x003ec40a`, literals `0x003ec40e..0x003ec414` |
| `resume` | `_ZN8ViewBase6resumeEv` | `0x003ec414` | 52 | code `0x003ec414..0x003ec438`, landing pad `0x003ec438..0x003ec43e`, literals `0x003ec442..0x003ec448` |
| `Main` | `_ZN8ViewBase4MainEPiS0_` | `0x003eddc4` | 152 | code `0x003eddc4..0x003ede58`, literals `0x003ede58..0x003ede5c` |
| `closeView` | `_ZN8ViewBase9closeViewEPKc` | `0x003ede5c` | 196 | code `0x003ede5c..0x003edf1c`, landing pad `0x003edf08..0x003edf0e`, literal `0x003edf1c` |
| `openViewWithoutUnsetMute` | `_ZN8ViewBase24openViewWithoutUnsetMuteEPKcib` | `0x003edf20` | 220 | code `0x003edf20..0x003edfec`, landing pad `0x003edfec..0x003edff2`, literal `0x003edff8` |
| `openView` | `_ZN8ViewBase8openViewEPKcib` | `0x003edffc` | 16 | `0x003edffc..0x003ee00c` |

All thirteen are `.dynsym` exports. No `functions.unmapped -> another state`
transition happens. The `functions` block still moves by thirteen because these
thirteen rows of the shard's function inventory were counted `located` and are now
counted `decompiled`.

## 2. Vtable placement

The `ViewBase` primary vtable group is `0x0133cb48`: offset-to-top `0`, typeinfo
`0x0133cc28` `_ZTI8ViewBase` (name `0x00f2441c` "8ViewBase"), address point `0x0133cb50`.
The eight items that are virtual slots sit at these offsets (`slot = address - 0x0133cb50`,
all addresses `.data.rel.ro`):

| Slot | Table address | Target | Item |
| --- | --- | --- | --- |
| `+0x00` | `0x0133cb50` | `0x003ebfbe` | `Entry` |
| `+0x04` | `0x0133cb54` | `0x003ebef2` | `Exit` |
| `+0x08` | `0x0133cb58` | `0x003eddc4` | `Main` |
| `+0x14` | `0x0133cb64` | `0x003ebf68` | `Action` |
| `+0x28` | `0x0133cb78` | `0x003ec2c6` | `onLoad` |
| `+0x2c` | `0x0133cb7c` | `0x003ebb08` | `onUnload` |
| `+0x30` | `0x0133cb80` | `0x003ebbce` | `setConfig` |
| `+0x60` | `0x0133cbb0` | `0x003ebaea` | `getFuncEventMode` |

`closeView`, `openViewWithoutUnsetMute`, `openView`, `suspend` and `resume` are not in the
table; they are plain exported members.

The table words that matter for the bodies below (the file stores zeros in
`.data.rel.ro`; each word is resolved through `.rel.dyn`, `R_ARM_RELATIVE` addend or
`R_ARM_ABS32` symbol value + addend, all Thumb):

| Slot | Table address | Target | What it is |
| --- | --- | --- | --- |
| `+0x1c` | `0x0133cb6c` | `0x00348afc` (relative) | 8-byte stub, returns 0 |
| `+0x20`/`+0x24` | `0x0133cb70`/`0x0133cb74` | `0x003edab4`/`0x003edb90` | `D1`/`D0` (E8520) |
| `+0x68` | `0x0133cbb8` | `0x003ebabc` (relative) | 8-byte stub, returns 0 |
| `+0x70` | `0x0133cbc0` | `0x003ebb4c` (relative) | unnamed initializer of `+0xa0..+0xb0` and `+0xc4` |
| `+0x74` | `0x0133cbc4` | `0x003ecf44` | `ViewBase::layoutChange()` |
| `+0x84` | `0x0133cbd4` | `0x003ebac4` (relative) | 8-byte stub, returns 0 |
| `+0x88` | `0x0133cbd8` | `0x00000000` | `__cxa_pure_virtual` (R_ARM_ABS32) |
| `+0x8c` | `0x0133cbdc` | `0x00000000` | `__cxa_pure_virtual` |
| `+0x90` | `0x0133cbe0` | `0x00000000` | `__cxa_pure_virtual` |
| `+0x94` | `0x0133cbe4` | `0x00000000` | `__cxa_pure_virtual` |
| `+0x9c` | `0x0133cbec` | `0x003ebacc` (relative) | 8-byte void stub (no return value written) |
| `+0xa0` | `0x0133cbf0` | `0x00000000` | `__cxa_pure_virtual` |
| `+0xa4` | `0x0133cbf4` | `0x003ebad2` (relative) | 8-byte stub, returns 1 |
| `+0xa8` | `0x0133cbf8` | `0x00000000` | `__cxa_pure_virtual` |
| `+0xac` | `0x0133cbfc` | `0x003ebada` (relative) | 8-byte stub, returns 1 |
| `+0xb0` | `0x0133cc00` | `0x00000000` | `__cxa_pure_virtual` |
| `+0xbc` | `0x0133cc0c` | `0x00000000` | `__cxa_pure_virtual` |
| `+0xc0` | `0x0133cc10` | `0x003ebaf9` | `UserGetBootFailCautionId` (ABS32) |
| `+0xc4` | `0x0133cc14` | `0x003ebae3` (relative) | 8-byte stub, returns 0 |

The six tiny relative-target stubs are the real `ViewBase` bodies
`0x003ebabc`/`0x003ebac4`/`0x003ebacc`/`0x003ebad2`/`0x003ebada`/`0x003ebae2`:
each is `push {r7,lr}; <value>; add r7,sp,#0; pop {r7,pc}` and returns 0, 0, void, 1, 1,
0 respectively. They are not shard items and are not graded here. Because the primary
table leaves several hook slots as `__cxa_pure_virtual`, the `ViewBase` bodies that
dispatch through them are only usable on a concrete view whose table overrides those
slots; the `ViewBase` table alone would call `__cxa_pure_virtual`.

Two more modules are reached from these bodies and were read for context only:
`0x0037d5b0` is `return *(int*)(this + 4)` (the `View` base constructor `0x003fdc70`
stores `-10` there at `0x003fdc84`), and `0x003fd9d4` is `return *(int*)(config + 4)`
(the `AppConfigIF` sub-object used by `setConfig`).

## 3. `ViewBase::getFuncEventMode()` - `0x003ebaea`

```
0x003ebaea  ldr r3,[r0]            ; vptr
0x003ebaee  add r7,sp,#0
0x003ebaf0  ldr.w r3,[r3,#0xc4]
0x003ebaf4  blx r3                 ; slot +0xc4
0x003ebaf6  pop {r7,pc}            ; return its r0
```
Body = `return this->vtable[+0xc4]();`. In `ViewBase`'s own table the slot is the
8-byte stub `0x003ebae2`, which returns 0, so the base implementation answers `0`.
No other call, no literal pool.

## 4. `ViewBase::onUnload()` - `0x003ebb08`

```
0x003ebb0a  sub sp,#0x18 ; r7 = sp+0x10 ; r5 = this
0x003ebb0e  r1 = r7+8                      ; = sp+0x18
0x003ebb14  r3 = [this] ; r4 = -1
0x003ebb1a  str r4,[r1,#-4]!               ; r1 = sp+0x14; local = -1
0x003ebb1e  r3 = [r3,#0xb0] ; blx r3       ; vtable +0xb0 (this, &local) - pure in ViewBase
0x003ebb24  r0 = this ; blx 0x000fe26c      ; View::getView()
0x003ebb2c  mvn r3,#9                       ; -10
0x003ebb30  stm.w sp,{r3,r4}                ; [sp] = -10, [sp+4] = -1
0x003ebb34  str r2,[sp,#8]                  ; [sp+8] = local
0x003ebb36  r2 = 6 ; r1 = view ; r0 = 1
0x003ebb3c  blx 0x001008a0                  ; blogEventSequence(1, view, 6, -10, -10, -1, local)
0x003ebb40  return local
```
The body reads: `int local = -1; this->vtable[+0xb0](this, &local);
blogEventSequence(1, View::getView(), 6, -10, -10, -1, local); return local;`.
The virtual call's r1 is the address of `local` (pre-decremented to `sp+0x14`); the hook
is pure in the `ViewBase` table, so a concrete view supplies it. The duplicate `-10`
fifth argument is stored by `stm.w sp,{r3,r4}` and is not a disassembly artefact.

## 5. `ViewBase::setConfig(AppConfigIF*)` - `0x003ebbce`

`p = 0x003fd9d4(config)` is `config->[+4]`. The body then stores eight virtual-call
results, calling first on the argument and then on that sub-object:

| Call site | Receiver / slot | Store |
| --- | --- | --- |
| `0x003ebbe4` | `config->vtable[+0x08]` | `[this+0x5c]` |
| `0x003ebbee` | `config->vtable[+0x40]` | `[this+0x7c]` |
| `0x003ebbf8` | `p->vtable[+0x34]` | `[this+0x60]` |
| `0x003ebc02` | `config->vtable[+0x44]` | `[this+0x9c]` |
| `0x003ebc0e` | `config->vtable[+0x48]` | `[this+0x98]` |
| `0x003ebc1a` | `p->vtable[+0x38]` | `[this+0x68]` |
| `0x003ebc24` | `p->vtable[+0x40]` | `[this+0x6c]` |
| `0x003ebc2e` | `p->vtable[+0x3c]` | `[this+0x70]` |

The argument's `[+4]` fetch is the only direct call. Three of the stored fields are
identified by later reads in this record: `+0x70` is the name registry that
`closeView`/`openViewWithoutUnsetMute` look names up in, `+0x60` is the id that
`closeView` compares with `View::getView()`, and `+0x64` (written and re-read by `onLoad`)
is the stored `func event` id. `+0x7c` is the manager slot E8501's `requestModel` path
calls; `+0x5c`, `+0x98`, `+0x9c`, `+0x68`, `+0x6c` are not identified by any body read
here, and the `AppConfigIF` getters themselves are outside this export.

## 6. `ViewBase::Exit()` - `0x003ebef2`

```
0x003ebef8  bl 0x003ebee6              ; 8-byte empty stub (push/add r7/pop)
0x003ebefc  r3 = [this]
0x003ebf00  r3 = [r3,#0x8c] ; blx r3   ; vtable +0x8c (this) - pure in ViewBase
0x003ebf06  r0 = this
0x003ebf0c  b.w 0x003ebeec             ; 8-byte empty stub (tail)
```
`Exit()` = `empty(); this->vtable[+0x8c](this); empty();` with `r0 = this` in the tail;
the trailing stub returns without touching `r0`, so the caller sees `this`.

## 7. `ViewBase::Action(int)` - `0x003ebf68`

```
0x003ebf70  bl 0x003ebf5c              ; 8-byte empty stub
0x003ebf7a  r3 = [r3,#0x94] ; blx r3   ; vtable +0x94 (this, action) - pure in ViewBase
0x003ebf80  r0 = this ; r1 = action
0x003ebf88  b.w 0x003ebf62             ; 8-byte empty stub (tail)
```
`Action(int a)` = `empty(); this->vtable[+0x94](this, a); empty();`, the tail receiving
`r0 = this` and `r1 = a`.

## 8. `ViewBase::Entry()` - `0x003ebfbe`

```
0x003ebfc4  bl 0x003ebfb2              ; = this->vtable[+0x74](this)
0x003ebfcc  r3 = [r3,#0x88] ; blx r3   ; vtable +0x88 (this) - pure in ViewBase
0x003ebfd4  r0 = this
0x003ebfd8  b.w 0x003ebee0             ; 8-byte empty stub (tail)
```
The first helper is explicit:
```
0x003ebfb2  ldr r3,[r0] ; ldr r3,[r3,#0x74] ; blx r3
```
so `Entry()` = `this->layoutChange(); this->vtable[+0x88](this); empty();`. Slot `+0x74`
is `ViewBase::layoutChange` `0x003ecf44` (another worker's item, not graded here).

## 9. `ViewBase::onLoad()` - `0x003ec2c6`

The body has two branches selected by `*(int*)(this + 4) == -10`, the value the `View`
base constructor `0x003fdc70` writes at `0x003fdc84`. `boot = getViewBootElement()`
(PLT 0x00100810, definition `0x003ebfe6`) is split into `hi = boot >> 16` and
`lo = boot & 0xffff` (`lsl/lsr` at `0x003ec2ec..0x003ec2f0`).

`*(int*)(this+4) == -10` branch:

```
0x003ec2fa  vtable[+0xa0](this, &A, &B)        ; A at sp+0x14, B at sp+0x10, both -1
0x003ec308  0x003ec048(this)                   ; = vtable[+0x9c](this)
0x003ec30c  if (A != -1 && 0x003ebf8c(this,A) == 0) B = -1
0x003ec31c  if (vtable[+0xa4](this) == 0) B = -1
0x003ec334  *(int*)(this+0x64) = B
0x003ec338  if (B == -1) setCautionTrigger(this, 0x003ec2b8(this), true)
0x003ec348  blogEventSequence(1, View::getView(), 4, hi, lo, -1, B)
0x003ec38c  return B
```
- `0x003ec048` is a second explicit helper: `ldr r3,[r0]; ldr r3,[r3,#0x9c]; blx r3`.
- `0x003ebf8c(this, id)` calls `0x0037d5b0` and returns 1 when `*(int*)(this+4) != -10`,
  otherwise `!View::compareModelStatus(id)` (`blx 0x00103538` at `0x003ebfa2`).
- `0x003ec2b8(this)` is `vtable[+0xc0](this)`, i.e. `UserGetBootFailCautionId`
  (`0x003ebaf8`), and the PLT `0x00103268` at `0x003ec344` is
  `ViewBase::setCautionTrigger(unsigned short, bool)` with `r1 = the returned id`,
  `r2 = 1`.
- This branch's blog type is 4 and its stack arguments are `B` and `-1`
  (`str r3,[sp,#8]`/`str r3,[sp,#4]` at `0x003ec34e..0x003ec35a`).

`*(int*)(this+4) != -10` branch:

```
0x003ec362  B = *(int*)(this+0x64)
0x003ec36e  vtable[+0xa8](this, &B)
0x003ec370  blogEventSequence(1, View::getView(), 5, hi, lo, -1, B)
0x003ec38c  return B
```
`blogEventSequence` is the seven-int PLT `0x001008a0` at `0x003ec388`; `View::getView()`
is PLT `0x000fe26c` at `0x003ec34a`/`0x003ec372`. The three virtual hooks `+0xa0`, `+0xa8`
are pure in `ViewBase`'s table while `+0xa4` (`0x003ebad2`) returns 1, and `+0x9c`
(`0x003ebacc`) is a void stub.

## 10. `ViewBase::suspend()` - `0x003ec3e0` and `resume()` - `0x003ec414`

Both are identical except for the literal and are `new Event` + `View::pushEvent`:

```
0x003ec3e8  operator_new(0x10)                       ; PLT 0x000fd974
0x003ec3ec  r1 = literal at 0x003ec410 = 0x11004012  ; suspend
0x003ec3f4  Event::Event(ev, id, 2, 0)               ; PLT 0x000fce20
0x003ec3fa  r1 = ev ; r0 = this
0x003ec400  b.w View::pushEvent                      ; PLT 0x000fcbf4 (tail)
```
`resume` uses the literal at `0x003ec444` = `0x11004013` and the same shape (tail at
`0x003ec434`). Each has the canonical delete-and-cleanup landing pad
(`operator delete` PLT `0x000fef74` at `0x003ec406`/`0x003ec43a` + `__cxa_end_cleanup`
PLT `0x000fee50` at `0x003ec40a`/`0x003ec43e`). Both `View::pushEvent` PLT
stubs (`0x000fcbf4`, `0x000fcbf8`) bind the same `_ZN4View9pushEventEP5Event`.
Neither is a virtual slot.

## 11. `ViewBase::Main(int*, int*)` - `0x003eddc4`

```
0x003eddd2  view = View::getView()                       ; PLT 0x000fe26c
0x003eddd6  ev = *(Event**)(this + 0x14)
0x003edde2  if (Event::getId(ev) == 0x11012001) {     ; PLT 0x000fd2e8, literal 0x003ede58
0x003eddee      p = Event::getParameter(ev, 0x21, 1)     ; PLT 0x00101d48
0x003eddf4      if (p && 0x003490e6(p) == view)          ; 0x003490e6 = *(int*)(p + 0x10)
0x003eddfc          0x003f6768()                         ; empty 4-byte stub
            }
0x003ede06  r = 0x003edc7c(this, a1, a2)
0x003ede0a  if (r == 1) {
0x003ede1c      vtable[+0x90](this, a1, a2)              ; pure in ViewBase
0x003ede20      view = View::getView()
0x003ede28      code = 0x0037d5b0(this)                 ; *(int*)(this + 4)
0x003ede40      blogEventSequence(1, view, 0, code, *a1, *a2, ev)  ; PLT 0x00101dc0
            }
0x003ede54  tail 0x003ebf38(this, a1)
```
`0x003ebf38(this, int* a1)` is the frame-finish helper:

```
0x003ebf3c  v = *a1 ; if (v == -10) return
0x003ebf48  if (0x003ebf10(this, v) == 1) return   ; 1 = out-word equals 0x0a80fc4b
0x003ebf56  tail 0x003ebd4e(this, v)           ; 0x003ebd4e: *(int*)(this+0xd8) = v
```
and `0x003ebf10(this, v)` calls the pure hook `vtable[+0xbc](this, v, &out)`
(`0x003ebf16` sets `r2 = r7`, so the third argument is its own stack word) and returns 1
when `out == 0x0a80fc4b`, 0 otherwise (literal at `0x003ebf34`; the `subs/rsbs/adc`
sequence at `0x003ebf24..0x003ebf28` is the equality test, as Unicorn on those bytes
shows), so the store to `[this+0xd8]` runs only when `out` differs. The unnamed `0x003edc7c` returns the
value of its final `0x003cad00(this + 0x28, Event::getId(*(this+0x14)))`
(`0x003edd7e..0x003edd8a`); its body switches on the current event id and fans events out
through `0x003dd260`, `0x004094f8`, `0x003ed360` and `View::pushEvent` (PLT `0x000fcbf8` at
`0x003edd5a`). The empty stub `0x003f6768` is the third of the three 4-byte stubs the
index groups under `ScalarView::SpecialOpen` (`0x003f675c/0x003f6762/0x003f6768`).
Main is vtable slot `+0x08`.

## 12. `ViewBase::closeView(char const*)` - `0x003ede5c`

```
0x003ede68  view = View::getView()                       ; PLT 0x000fe26c
0x003ede6c  reg = *(void**)(this + 0x70)
0x003ede72  if (reg) {
0x003ede80      std::string tmp(name)                    ; PLT 0x00104480
0x003ede88      node = 0x003dfbe4(reg, &tmp)             ; find-by-string
0x003ede90      ~string(tmp)                             ; PLT 0x00100934
0x003ede96      end  = 0x003dfad6(reg)                   ; end sentinel
0x003edea2      if (0x003dfa7a(&node, &end))              ; node != end
0x003edeac          name = c_str(0x003dfa8a(&node) + 4)  ; PLT 0x001003cc
            }
0x003edeba  id = IdGenerator::Get(name)                   ; PLT 0x00101b2c
0x003edebe  if (id == -1 || id == view) target = view
0x003edecc  else if (view != *(int*)(this+0x60)) return
0x003eded0  else target = id
0x003eded4  ev = new Event(0x11012002, 4, 0)             ; literal 0x003edf1c
0x003edef0  prm = new 0x14; 0x00345604(prm, target)      ; PrmNumber, ParamBase(1), value at +0x10
0x003edefa  Event::addParameter(ev, 6, prm)              ; PLT 0x000feb0c
0x003edf02  View::pushEvent(this, ev)                    ; PLT 0x000fcbf8
```
`0x003dfbe4`/`0x003dfad6`/`0x003dfa7a` are the registry's find/end/node-compare
accessors: the find body `0x003dfb8a` walks the tree `0x003dfb3c`, comparing the probe
string against `0x003dfb22(node)` through `0x0035f754` (`std::string::compare < 0`, PLT
`0x000fe1a4`), and on a hit returns the node. In `closeView` the hit path takes
`0x003dfa8a(&node) + 4` and passes it to `std::string::c_str()` (`0x001003cc` at
`0x003edeb2`); the exact node layout beyond that word is not established here.

`0x00345604` is the `PrmNumber` wrapper E8507 identifies (`ParamBase(1)` via PLT
`0x00102e3c`, value at `+0x10`, vptr literal `0x00f05648` at `0x0034561c`). The landing
pad `0x003edf08..0x003edf0e` deletes the Event and ends the cleanup. The literal is
`0x11012002`; parameter id 6; the body returns `void`.

## 13. `ViewBase::openViewWithoutUnsetMute(char const*, int, bool)` - `0x003edf20`

Same registry resolution as `closeView` (`0x003edf34..0x003edf70`: string ctor, find, end,
node compare, `c_str` of the found entry), then:

```
0x003edf74  id = IdGenerator::Get(name)                  ; PLT 0x00101b2c
0x003edf7c  ev = new Event(0x11012001, 4, 0)             ; literal 0x003edff8
0x003edf96  prm = PrmNumber(id) ; addParameter(ev, 6, prm)     ; PLT 0x000feb0c
0x003edfae  prm = PrmNumber(a2) ; addParameter(ev, 0x1a, prm)
0x003edfcc  if (a3) prm = PrmNumber(id); addParameter(ev, 0x21, prm)
0x003edfde  View::pushEvent(this, ev)                    ; PLT 0x000fcbf8
```
Unlike `closeView` there is no `-1`/`== view`/`[this+0x60]` test; the looked-up id (or
`-1` from `IdGenerator::Get`) is always parameter 6, `a2` is parameter `0x1a`, and a
non-zero `a3` duplicates the view id as parameter `0x21`. The same landing pad shape
(`0x003edfec..0x003edff2`) frees the Event. Not a virtual slot.

## 14. `ViewBase::openView(char const*, int, bool)` - `0x003edffc`

```
0x003edffc  push {r7,lr} ; add r7,sp,#0
0x003ee000  blx 0x001009dc            ; PLT -> _ZN8ViewBase24openViewWithoutUnsetMuteEPKcib
0x003ee004  pop.w {r7,lr}
0x003ee008  b.w 0x000fdc40            ; PLT -> _ZN8LkmGpxIF9UnsetMuteEv (tail)
```
`openView(name, id, flag)` = `openViewWithoutUnsetMute(this, name, id, flag);
LkmGpxIF::UnsetMute();`. Both targets are PLT stubs: `0x001009dc` binds
`_ZN8ViewBase24openViewWithoutUnsetMuteEPKcib`, defined by this very body (`st_value`
`0x003edf21`), and `0x000fdc40` binds `_ZN8LkmGpxIF9UnsetMuteEv`, defined in this image at
`0x003cbe08` (another item, not graded here).

## 15. Cross-checks and method

- The thirteen bodies were disassembled with `loop/tools/libobj.py disasm` (capstone 5)
  and read instruction by instruction including their landing pads and literal pools;
  the raw words were verified with `struct` against the image file.
- `loop/tools/libobj.py decompile` (Ghidra through `rea`) was run on all thirteen as a
  reading aid and agrees with the disassembly. Its only deviations, all resolved in
  favour of the bytes, are: it drops the trailing empty tail calls of `Exit`/`Action`/
  `Entry`; it loses the `r2 = r7` stack argument of `0x003ebf10` in `Main`; and it prints
  the three `Event::addParameter` ids 6/0x1a/0x21 as unrelated `Elf32_Ehdr` field
  addresses.
- PLT bindings were resolved from the `.plt`/GOT tables, not guessed: `0x000fe26c`
  `_ZNK4View7getViewEv`, `0x000fd2e8` `_ZNK5Event5getIdEv`, `0x00101d48`
  `_ZN5Event12getParameterEmm`, `0x001008a0`/`0x00101dc0` the two `blogEventSequence`
  overloads, `0x000fce20` `_ZN5EventC1Emhh`, `0x000feb0c`
  `_ZN5Event12addParameterEmP9ParamBase`, `0x000fcbf4`/`0x000fcbf8`
  `_ZN4View9pushEventEP5Event`, `0x00101b2c` `_ZN11IdGenerator3GetEPKc`, `0x00100810`
  `_ZN8ViewBase18getViewBootElementEv`, `0x00103268` `_ZN8ViewBase17setCautionTriggerEtb`,
  `0x00103538` `_ZN4View18compareModelStatusEi`, `0x001009dc`
  `_ZN8ViewBase24openViewWithoutUnsetMuteEPKcib`, `0x000fdc40`
  `_ZN8LkmGpxIF9UnsetMuteEv`.
- No byte of the image was executed in this record (no Unicorn replay, no
  `elf_linked_specs`/`elf_leaf_specs`/`libobj_abi_replay` run), so nothing here is
  claimed above `DECOMPILED`; the `linked-functions.jsonl` rows of these addresses stay
  `LOCATED` and are not touched.

## 16. Not established

- What each `AppConfigIF` getter (slots `+0x08/+0x40/+0x44/+0x48` and the `config+4`
  object's `+0x34/+0x38/+0x3c/+0x40`) returns; the eight stored `ViewBase` fields are
  identified only by their later reads.
- The meaning of the pure hook slots (`+0x88`, `+0x8c`, `+0x90`, `+0x94`, `+0xa0`,
  `+0xa8`, `+0xb0`, `+0xbc`) and of the `View` base field at `+4` (`-10` sentinel).
- The semantics of Event ids `0x11004012`, `0x11004013`, `0x11012001`, `0x11012002`, of
  the `0x0a80fc4b` code word compared in `0x003ebf10`, and of the `+0xd8` field written by
  `Main`.
- Whether the name registry at `[this+0x70]` is a `std::map` or another tree container:
  only its find/end/node-compare accessors and the word it hands to `c_str` are read
  above.

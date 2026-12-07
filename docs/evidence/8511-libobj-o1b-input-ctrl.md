# E8511 - libObj.so shard O1B: the InputService control exports (19 items) decoded

- **Date:** 2026-11-30
- **Scope:** 100 % offline. Static read-only decode of nineteen exported Thumb-2 bodies of
  `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared
  object, load base 0 (map addresses are file addresses), every export `st_value` odd (Thumb).
  No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the nineteen `InputService` control exports below are `LOCATED -> DECOMPILED`.
  Every body was read instruction by instruction to its last byte, including the literal pools
  and the GOT slots it loads. Nothing is `SPEC_READY`: no byte of these bodies was executed here.
- **Related:** E8501 (the other nine `ViewBase` exports of shard O1B, same image); E2746 (the
  PLT/GOT and init tables of this image, which give every `.plt` stub its symbol); E2749 (the
  `linked-functions.jsonl` rows that already carried these addresses as `LOCATED`).

## 1. Input

All nineteen shard items, extent = `vaddr .. vaddr+size` (the size includes the literal pool).

| Item (shard O1B) | Address | Size | Symbol |
| --- | --- | ---: | --- |
| `InputService::setResourceTpSettings(int,int,int)` | `0x3cf150` | 92 B | `_ZN12InputService21setResourceTpSettingsEiii` |
| `InputService::startResourceTpSettingsForWidget(int,int,int)` | `0x3cf1ac` | 32 B | `_ZN12InputService32startResourceTpSettingsForWidgetEiii` |
| `InputService::stopResourceTpSettingsForWidget(int,int,int)` | `0x3cf1cc` | 52 B | `_ZN12InputService31stopResourceTpSettingsForWidgetEiii` |
| `InputService::setTpEventSw(bool)` | `0x3cf200` | 28 B | `_ZN12InputService12setTpEventSwEb` |
| `InputService::setDialEventInterval(int)` | `0x3cf21c` | 192 B | `_ZN12InputService20setDialEventIntervalEi` |
| `InputService::setDialEventIntervalIndividual(int,int,int,int)` | `0x3cf2dc` | 150 B | `_ZN12InputService30setDialEventIntervalIndividualEiiii` |
| `InputService::startOrientationRollNotify()` | `0x3cf374` | 76 B | `_ZN12InputService26startOrientationRollNotifyEv` |
| `InputService::startOrientationRollNotify_new()` | `0x3cf3c0` | 96 B | `_ZN12InputService30startOrientationRollNotify_newEv` |
| `InputService::stopOrientationRollNotify()` | `0x3cf420` | 64 B | `_ZN12InputService25stopOrientationRollNotifyEv` |
| `InputService::stopOrientationRollNotify_new()` | `0x3cf460` | 64 B | `_ZN12InputService29stopOrientationRollNotify_newEv` |
| `InputService::startDigitalLevelNotify()` | `0x3cf4a0` | 80 B | `_ZN12InputService23startDigitalLevelNotifyEv` |
| `InputService::stopDigitalLevelNotify()` | `0x3cf4f0` | 80 B | `_ZN12InputService22stopDigitalLevelNotifyEv` |
| `InputService::createEvent(unsigned long, unsigned char)` | `0x3cf94a` | 40 B | `_ZN12InputService11createEventEmh` |
| `InputService::stopTimer_MSS_UI()` | `0x3cfcfc` | 204 B | `_ZN12InputService16stopTimer_MSS_UIEv` |
| `InputService::startTimer_MSS_UI()` | `0x3cfe50` | 284 B | `_ZN12InputService17startTimer_MSS_UIEv` |
| `InputService::getCurrentDualFuncMode()` | `0x3d0240` | 12 B | `_ZN12InputService22getCurrentDualFuncModeEv` |
| `InputService::getInversePrevKeymode(int,int*)` | `0x3d05ec` | 88 B | `_ZN12InputService21getInversePrevKeymodeEiPi` |
| `InputService::getPrevKeymode(int,int*)` | `0x3d0f34` | 96 B | `_ZN12InputService14getPrevKeymodeEiPi` |
| `InputService::pushFilterEvent(Event*)` | `0x3d1678` | 124 B | `_ZN12InputService15pushFilterEventEP5Event` |

Method: `loop/tools/libobj.py disasm/dossier/refs` (capstone 5, Thumb-2) over the exact bodies,
plus `struct` reads of the literal pools, `.data` and the `.got` of the first two `PT_LOAD`
segments. A PC-relative `add rX, pc` in a 32-bit Thumb-2 instruction reads PC = address + 4
(un-aligned); with that rule the `.got` base 0x0136a320 comes out exactly, and every GOT slot
named below was read from the file and checked against `.rel.plt`/`.rel.dyn`. Sections used:
`.plt` 0x000fcb3c..0x00104904, `.text` 0x00104910..0x00e39c80, `.rodata` 0x00e39c88,
`.data.rel.ro` 0x012fdb00, `.got` 0x0136a320..0x01373d80, `.data` 0x01373d80..0x013ec858,
`.bss` 0x013ec858..0x0142afe0.

## 2. Resource-Tp settings

`setResourceTpSettings` (`0x3cf150`, code ends `0x3cf1a0`):

- `sb = *(0x013736f0) = 0x013eeed0` - a three-word tuple cache in `.bss` (file bytes: none).
- `0x3cef54(cache, a, b, c)` compares `cache[0]==a`, `cache[1]==b`, `cache[2]==c` and returns 1
  only when all three match (three loads at `0x3cef58/0x3cef5e/0x3cef64`); on a match the
  function returns 1 at `0x3cf19c` and calls nothing.
- Otherwise `InfraTp::GetInstance()` (ARM PLT stub `0x103b38`, `.rel.plt` slot `0x136c698`);
  a null instance returns 0 (`0x3cf17a`).
- `InfraTp::SetResourceTpSettings(unsigned,unsigned,unsigned)` (ARM PLT stub `0x1023c0`) is
  called with the three arguments; on a non-zero result `0x3cef3c(cache, a, b, c)` stores them
  (`stm.w r0, {r1,r2,r3}` at `0x3cef40`).
- `InfraTp::ReleaseInstance()` (ARM PLT stub `0x102e5c`) runs on both paths (`0x3cf196`), and
  the callee's value is returned. So the return value is the `InfraTp` call status, 1 only for
  the cache-hit short circuit, 0 when there is no instance.

The callee is in this same object: `_ZN7InfraTp21SetResourceTpSettingsEjjj` at `0x855bc8`
(176 B), read in full. It builds a four-word frame `{1, a, b, c}` plus `{2, 0}` and calls
`0x85eea8` with `r0 = this` (ignored by the callee), `r1` = the qid literal `0x01010227`
(pool `0x855c64`), `r2 = &frame`, `r3 = 0x10`, and the two stack words `2` and `0`
(`0x855bda..0x855be8`, confirmed by the callee's own frame at `0x857384`; `0x85eea8` checks the
queue with `osal_stat_msgq` and sends with `osal_valloc_msg_wait`/`osal_snd_sync_msg`).
Only when that send reports non-zero does it write `this+0x38 = a`, `this+0x3c = b`,
`this+0x40 = c` (`0x855bf4..0x855bfa`), and it returns the send status after two log calls
(`0x104bcc`/`0x104c90`, strings `[INFRATP]%s, ret = %d`, `[INFRATP] hystere = %d, count = %d,
period = %d`, `set rtpsettings`). The three stored words are exactly the three arguments; no
other message id is built in this body.

`startResourceTpSettingsForWidget` (`0x3cf1ac`, 32 B): calls the exported
`InputService::setResourceTpSettings` through its own PLT slot (ARM stub `0xfd904`,
`.rel.plt` slot `0x136a780`, symbol `_ZN12InputService21setResourceTpSettingsEiii`), then
increments the 4-byte counter at `0x013eeea4` (`*(0x0137346c)`, `.bss`) with
`ldr/adds #1/str` at `0x3cf1bc..0x3cf1c0` and returns the call's value unchanged.

`stopResourceTpSettingsForWidget` (`0x3cf1cc`, 52 B): decrements the same counter
(`0x3cf1d8..0x3cf1dc`), clamps it to 0 when negative (`0x3cf1e2..0x3cf1e4`), reloads it; if it
is non-zero the function returns 1 (`0x3cf1f2`). If it is zero it pops `{r4,r7,lr}` and
tail-branches to `0xfd900`, the four-byte Thumb interworking word `bx pc; nop`
(`0x46c04778`) that switches to ARM at the `.plt` stub `0xfd904` - the same
`InputService::setResourceTpSettings` PLT slot - with `r0..r2` still holding its three
arguments, so the function returns that call. `0xfd900` is not a stub start: the `.plt`
stubs here are the 12-byte `add ip,pc / add ip,ip / ldr pc` entries (2547 of them,
`0xfcb50..0x104904`), and the word at `0xfd900` is the Thumb interworking entry that the
compiler branches to for this tail call from Thumb code (`bx pc` jumps to `0xfd904` in ARM
state).

`setTpEventSw` (`0x3cf200`, 28 B): `InfraTp::GetInstance()`; null returns 0. Otherwise calls
`InfraTp::SetTpEventSw(bool)` (ARM stub `0x102ad0`), `ReleaseInstance`, and returns 1
regardless of the callee's result. The callee is `0x8573bc` (104 B, in this object): under the
semaphore literal `0x007b80cf` (`osal_wai_sem_tmo` `0x102a94`) it compares the byte at
`this+0x32` with its argument, and only on a difference calls `0x85734c(this, value)` and
stores the value at `this+0x32` (`0x8573fa..0x857402`); the semaphore is released with
`osal_sig_sem` `0x10399c`. The same body logs `set event_sw` through `0x104c90`.

## 3. Dial event interval

`setDialEventInterval(int mode)` (`0x3cf21c`, 192 B) reads three one-byte BackupManager
records and forwards them to `InfraDial::SetDialEventInterval(unsigned char, unsigned char,
unsigned char)` (ARM stub `0xff624`; body `0x851f44`). `InfraDial::GetInstance()` is the ARM
stub `0xfd884`; a null instance returns 0, `ReleaseInstance` is `0x1002c0`.

| mode | record ids read (`BackupManager::Bkup_Read` `0xfef48`) | default on read failure |
| --- | --- | --- |
| 0 (`0x3cf232..0x3cf2a6`) | `0x0107049b`, `0x0107049d`, `0x0107049f` | 10 (`0xa`), 1, 32 (`0x20`) |
| 1 (`0x3cf266..0x3cf2a6`) | `0x0107049c`, `0x0107049e`, `0x010704a0` | 10, 1, 32 |
| other | none | returns 1 (`0x3cf2b4`) |

`Bkup_Read` returning 0 means success; each read first zeroes the byte
(`strb r3,[r7,#7]`). `InfraDial::SetDialEventInterval` (`0x851f44`, 200 B) takes the semaphore
literal `0x011b82de` (pool `0x851ff8`; `osal_wai_sem_tmo` `0x102a94`, released by
`osal_sig_sem` `0x1039a0` at `0x851fbc`) and writes, with `10*a` in `r3` and `10*b` in `sl`:
`u16 this+0x3c = 10*a` (`0x851fa8`), `u16 this+0x3e = 10*b` (`0x851fae`),
`u8 this+0x40 = c >> 5` (`0x851f70`, `0x851f92`); it logs `SetInterval` through `0x104c90`.
It returns 1 unconditionally (`movs r0,#1` at `0x851fea`), not a status.

`setDialEventIntervalIndividual(int key, int idA, int idB, int idC)` (`0x3cf2dc`, 150 B): `r1`,
`r2`, `r3` are the three record ids (read by `Bkup_Read(id, &byte)` at `0x3cf308`, `0x3cf326`,
`0x3cf340`) and `r0` is forwarded unchanged as the helper's second argument; each failed read
uses the default 5 (`movs fp,#5` `0x3cf316`, `movs r5,#5` `0x3cf332`) but clears the success
flag, and the helper is called only when all three reads succeeded (`cbz r6,#0x3cf35e`). The
call is `0x852660(InfraDial_instance, key, v0, v1, v2)` with the last value on the stack
(`str r3,[sp]` `0x3cf34a`). Body `0x852660` is
`InfraDial::SetDialEventInterval_Individual(int, unsigned char, unsigned char, unsigned char)`
(log string `0x0100711e`): under its own semaphore literal `0x011b82dc` (pools `0x85272c`;
`osal_wai_sem_tmo` `0x102a94` at `0x85269a`, released by `osal_sig_sem` at `0x852718`), it
takes the per-record slot from the list at `this+0x24`
(`0x852654`/`0x8523b0`/`0x852322`/`0x852332`) and writes `u8 rec+0x14 = 1` (`0x8526d8`),
`u16 rec+0x16 = 10*v0` (`0x8526dc`), `u16 rec+0x18 = 10*v1` (`0x8526da`),
`u8 rec+0x1a = v2 >> 5` (`0x8526d6`), then logs `SetInterval2`. It returns 1 on success and 0
when the slot was not found.

## 4. Orientation-roll notify

All four bodies call `osal_valloc_msg_wait(qid, &msg, size, 1)` (`0x1030a0`), then
`osal_snd_msg(qid, msg)` (`0x1047a4`), then free the message with `osal_free_msg(qid, msg)`
(`0x103e48`) when the send failed. Each returns `1` when the whole chain returned 0 and `0`
otherwise (`rsbs.w r0,r4,#1` / `it lo` / `movlo r0,#0`, e.g. `0x3cf3ac..0x3cf3b2`).

| Body | qid (pool word) | valloc size | message bytes written |
| --- | --- | ---: | --- |
| `startOrientationRollNotify` `0x3cf374` | `0x01170319` (`0x3cf3bc`) | 4 | `strh 100` at +0 (`0x3cf390`), `strh 500` at +2 (`0x3cf396`) |
| `startOrientationRollNotify_new` `0x3cf3c0` | `0x01170319` (`0x3cf41c`) | 4 | see below |
| `stopOrientationRollNotify` `0x3cf420` | `0x0117031a` (`0x3cf45c`) | 0 | none |
| `stopOrientationRollNotify_new` `0x3cf460` | `0x0117031a` (`0x3cf49c`) | 0 | none |

The `_new` start message is written with a read-modify-write, so its exact immediate bytes are:
`ldrh r2,[msg]`, set bits 0..14 to 100 by `bfi r2,r1,#0,#0xf` (`r1 = 0x64`, `0x3cf3dc..0x3cf3e0`),
`strh r2,[msg]`; then `uxtb`-style `lsrs r2,r1,#8; orr r2,r2,#0x80` and `strb r2,[msg+1]`
(`0x3cf3e8..0x3cf3ee`, this forces bit 15), `strb 5,[msg+2]` and `strb 1,[msg+3]`
(`0x3cf3f0..0x3cf3f6`). Net for a zeroed buffer: `64 80 05 01` (word `0x01058064`), versus the
old body's `64 00 f4 01` (halfwords 100, 500). The two starts differ only in this four-byte
payload, and both stops send a zero-length message. Nothing in these bodies reads a reply.

## 5. Digital-level notify

`startDigitalLevelNotify` (`0x3cf4a0`, 80 B) and `stopDigitalLevelNotify` (`0x3cf4f0`, 80 B)
allocate a 24-byte (`0x18`) message from qid literal `0x012f0335` (pools `0x3cf4ec`/`0x3cf53c`)
with `osal_valloc_msg_wait`, store `3` (start, `0x3cf4b8..0x3cf4be`) or `4` (stop,
`0x3cf508..0x3cf50e`) as the first word, send it synchronously with `osal_snd_sync_msg`
(`0x101b04`), and free it with `osal_free_msg`. Only when the synchronous send returned 0 do
they read the reply word at `msg+0x10` (`ldr r0,[r4,#0x10]` `0x3cf4d0`/`0x3cf520`) after the
free, and return `1` only when that word is 0; an allocation error returns 0 (`0x3cf4dc`)
and a synchronous-send error also returns 0 (`0x3cf4e0` returns `r5`, which is the zero
allocation status on that path).

## 6. `createEvent`

`createEvent(unsigned long id, unsigned char param)` (`0x3cf94a`, 40 B) is
`new(0x10)` (`operator new` `0xfd974`) followed by
`Event::Event(id, param, 1)` (PLT `0xfce20`; the occupying body is `0x840fec`, 54 B, exported),
then returns the object pointer. The constructor written by `0x840fec` is:
`[this+0x04] = id`, `[this+0x08] = param`, `[this+0x09] = type` (the third argument, 1 here),
`[this+0x0c] = new ParamList(0)` (`0x14` bytes, ctor `0x1022c4`), and
`[this+0x00] = new(4)` holding the word 1 (a reference count). The body also has an
`operator delete`/`__cxa_end_cleanup` cleanup tail at `0x3cf968..0x3cf970`.

## 7. `MSS_UI` timer pair

Shared state: semaphore literal `0x0107035f` (`osal_wai_sem_tmo` `0x102a94` /
`osal_sig_sem` `0x1039a0`); reference counter `0x01381774` in `.data` (file value 1); period
`0x01381786` in `.data` (file halfword 3000 = `0x0bb8`; the init body `0x3d3a30` overwrites it
from a `BackupManager::Bkup_Read` record at `0x3d3ba8..0x3d3bb4`); two objects at `.bss`
`0x013eedf8` and `0x013eedf4` (loaded as `*(void**)` and passed to the helpers below);
flag bytes `0x013eee1c` (word), `0x013eee28` (byte), and counter `0x013eee90`.

`stopTimer_MSS_UI` (`0x3cfcfc`, 204 B): takes the semaphore; calls `0x3ceb8c` on both objects;
clears `*(0x013eee1c)` and `(0x013eee28)`; increments the reference counter and, if it became 1,
calls `0x3ceb1c(0x00924220, 0x00920203, 0x00870251, 0, ...)` (see below) and the empty hook
`0x3cf7b8`; then always `0x3cee2c()`; then allocates a 16-byte message from qid `0x00920572`
and sends it synchronously (`osal_snd_sync_msg` `0x101b04`) with words
`{0x00920114, 2, 0x01070361, 0}` (`stm.w r1,{r2,r3,lr}` at `0x3cfd74`, `str r0,[r1,#0xc]`),
frees it, and releases the semaphore.

`startTimer_MSS_UI` (`0x3cfe50`, 284 B): returns immediately when `*(0x01381774) == 0`
(`0x3cfe5e..0x3cfe62`). Otherwise takes the semaphore, calls `0x3ceb8c` on the first object and
`0x3cebcc(obj, -, 1000000, 0, 2)` (`0x3cfe78..0x3cfe82`, literal `1000000` = `0xf4240` at
`0x3cff30`), then `0x3ceb8c` on the second object, increments the counter at
`0x013eee90` clamping `0xffffffff` to 0 (`0x3cfe96..0x3cfea4`), and calls
`0x3cebcc(obj2, -, 1000 * *(u16*)0x01381786, 0, 0)` (`0x3cfeae..0x3cfeb8`); then clears
`0x013eee1c`, sets `*(0x013eee28) = 1`, decrements the reference counter and, if it became 0,
calls `0x3ceb1c(0x00924220, 0x00920202, 0x00870251, 0, ...)` and `0x3cf7b8`; then
`0x3cee2c()`, allocates/sends/frees the same 16-byte message with first word `0x00920117`
(start) instead of `0x00920114`, calls `0x3cfdc8` and releases the semaphore.

The callees, read in full:

- `0x3ceb8c(obj)` - 0x30-byte message: `[0]=0x30`, `[0x10]=3`, `[0x18]=*(u32*)obj`, sent with
  `osal_snd_sync_direct` to qid literal `0x00910040` (pool `0x3cebc4`); returns the reply word
  `[0x14]` when the send returned 0, the send status otherwise, and `0xfffffc00` for a null
  object (`0x3cebba`).
- `0x3cebcc(obj, r1(unused), v, w, cmd)` - 0x30-byte message: `[0]=0x30`, `[0x10]=2`,
  `[0x18]=*(u32*)obj`, `[0x20]=v`, `[0x24]=w`, `[0x28]=the stack argument (2 or 0)`, sent the
  same way to `0x00910040`; same return convention (`[0x14]` on a zero send status, the send
  status otherwise, `0xfffffc00` for a null object at `0x3cec0c`).
- `0x3ceb1c(qid, a, b, c, ...)` - 16-byte message `{a, b, c, arg5}` plus a word written at
  `msg-4` = the last stack argument, sent with `osal_snd_sync_msg` and freed; on success and a
  non-null reply buffer it copies the four reply words out and returns the send status.
- `0x3cee2c()` - 0x20-byte message `[0]=0x20`, `[0x10]=0x00920114`, `[0x14]=0x01070361`
  (pools `0x3cee5c/0x3cee60/0x3cee64`), sent with `osal_snd_sync_direct` to qid `0x00920277`;
  returns `[0x1c]` when the send returned 0, else the send status.
- `0x3cf7b8` - `push {r7,lr}; add r7,sp,#0; pop {r7,pc}`: an empty 8-byte call, no effect.
- `0x3cfdc8` - called at the end of `startTimer_MSS_UI`: compares `*(0x013eee1c)` with the
  cached `0x013eeef4`; when they differ it stores the new value, builds an event through
  `InputService::createEvent`/`Event::addParameter(0x000feb0c)` and pushes it with
  `UtilityBase::pushEvent` (`0xff7d8`).

## 8. `getCurrentDualFuncMode`

`0x3d0240` (12 B) is only `b.w 0x3f2aec`, which loads the `.bss` singleton pointer at
`0x013ef0c0` and tail-calls `0x8447b4`. That body walks the manager's model array from the top
down: count `= *(u32*)mgr` (`0x8447ba`), element size `0x10` via `lsls r5,r4,#4`
(`0x8447c0`), array base `*(mgr+0x24)` (`0x8447c4`); for each element it calls the predicate
`0x844584` (returns `[model+4] != 0`) and on the first match calls `0x844592` (returns
`[model+4]`) and then the **vtable slot at `+0x60`** of that object (`ldr r3,[r3,#0x60]`;
`blx r3`, `0x8447da..0x8447de`), returning that value; when no element matches it returns 0.
So the export returns the model-interface call at slot `+0x60` for the highest-index
non-null element, and 0 only when the count is 0: `0x8447ba` loads the count through the
manager pointer with no null test, so an empty manager is not handled here.

## 9. `getPrevKeymode` / `getInversePrevKeymode`

The list head is the `.bss` object at `0x013eede8` (GOT word at `0x013729ac`; no file bytes).
The node layout follows from the iterator helpers: `0x3d0500` returns `[iter] + 8`, `0x3d050a`
advances `iter = [iter]`, `0x3d04f0` compares, `0x3d04e0` tests `iter != head`; so a node is
`{ next at +0x00, prev at +0x04, payload at +0x08 }` with a three-word payload
`{+0, +4, +8}`. `0x3d0f0e(list, iter)` unlinks and destroys one node.

- `getPrevKeymode(key, out)` (`0x3d0f34`, 96 B): walks from the head with `0x3d05d0`/`0x3d05b8`
  and `0x3d0500`; when payload word `+0` equals `key` (`cmp r3,r6` at `0x3d0f60`) it stores
  payload word `+8` into `*out` (`0x3d0f6a`) and **erases** the node with `0x3d0f0e`
  (`0x3d0f6c`). On a miss `r0` is the 0/1 of the iterator comparison.
- `getInversePrevKeymode(key, out)` (`0x3d05ec`, 88 B): the same walk, matching payload word
  `+4` (`cmp r3,r5` at `0x3d0618`) and storing payload word `+8` into `*out` (`0x3d061e`);
  it does **not** erase the node and returns immediately on a match.

The only writer that inserts into this list found anywhere in the object is
`setPrevKeymode(int,int,int)` at `0x3d3284`: it stores `{r0,r1,r2}` on the stack as the payload
(`str r0,[r7,#4]` etc.) and calls the insert helper `0x3d326a(list, &payload)`; `0x3d326a` has
exactly that one caller and `0x3d3284` itself has no caller inside `libObj.so` (direct `bl`,
tail `b` or relocated pointer). No static table or index array feeds either getter.

## 10. `pushFilterEvent`

`pushFilterEvent(Event*)` (`0x3d1678`, 124 B): takes the semaphore literal `0x0107035e`
(pool `0x3d16e8`; `osal_wai_sem_tmo 0x102a94` at `0x3d168e`), then, on the list at `this+0xc`
(`add.w r4,r6,#0xc`), calls `0x3d0bcc(list)`. It reads the function pointer
`*(0x013eed70)` (`.bss`); when non-null it calls it as `fn(&list, event)` (`blx r3`
`0x3d16a6`) instead of appending, otherwise it appends with `0x3d1562(&list, &event)`
(`std::_List_node_base::_M_hook` at `0x0ffd38`). Then it drains: `0x3d04e0(list)` tests
non-empty; `0x3d093a` yields the front element, whose first word is passed to
`UtilityBase::pushEvent` (`0x3e775a`), and `0x3d0bfa` erases it. Finally it calls `0x3e7768`
and releases the semaphore with `osal_sig_sem`.

The push path is `0x3e775a`: `ldr r0,[r0,#4]` then `b.w 0x843078`
(`AbstractUtilityManager::pushEvent(Event*)` at `0x843068` is the neighbouring entry) which
passes `r2 = 0` to the imported `EventManager::push(Event*, bool)` (`0x100d5c`, `.plt`);
`0x843068` itself passes `r2 = 1`. The final `0x3e7768` is not empty: it loads `[this+4]` and
tail-calls `0x843088`, which loads `[obj+4]` and tail-calls `0x8424e4`, an indirect call
through `[obj+4]` (slot 1 of that object).

The filter pointer `0x013eed70` is written once, by the init body `0x3d3a30`, which stores the
result of virtual slot `+0x2c` of the interface obtained through `0x3fd9d4`
(`ldr r2,[r2,#0x2c]; blx r2; str r0,[r3]` at `0x3d3ab8..0x3d3ac0`); the same init stores the
result of the calls through slots `+0x24` and `+0x28` into the neighbouring `.bss` words
`0x013eee94` and `0x013eeea0`, and the result of the call through slot `+0x44`
(`0x3d3a82..0x3d3a86`) into `0x013eedf0` (`0x3d3a8e`); slot `+0x48` is only called
(`ldr r2,[r2,#0x48]` at `0x3d3a8c`, `blx r2` at `0x3d3a94`) and its value is not stored.

## 11. Shard effect

`docs/libobj-map/shards/O1B_ux_viewbase_input.json`: the nineteen entries listed in section 1
move `LOCATED -> DECOMPILED` with `evidence: ["E8511"]`. No `vaddr`, `size`, name, the
`functions` block or any other item is touched. The per-item rows are in
`docs/libobj-map/O1B-input-ctrl.jsonl` (19 rows).

## 12. Open questions

- The keymode list `0x013eede8` and the tuple cache `0x013eeed0` are built by the
  `.init_array` body `0x3d652c` (it loads both and calls `0x3d075c` and `0x3cef46` at
  `0x3d6578..0x3d659c`). The two `MSS_UI` sub-manager objects `0x013eedf8`/`0x013eedf4` were
  not traced to a constructor.
- Nothing establishes who calls the nineteen exports from outside `libObj.so`. Inside the
  object they are reached only through their PLT stubs: `createEvent` 37 `blx` sites (first
  `0x3cfa8a`), `pushFilterEvent` 28 (first `0x3d179c`), `startTimer_MSS_UI` 4 (`0x3d4446`,
  `0x3f6b90`, `0x3f6c94`, `0x3f6d08`), `stopTimer_MSS_UI` 2 (`0x3d1184`, `0x3f6c8a`),
  `setResourceTpSettings` 3 (`0x3cf1b2`, `0x3cf1ee`, `0x3cfa2c`).
- The consumers of qids `0x01010227`, `0x01170319`, `0x0117031a`, `0x012f0335`, `0x00910040`,
  `0x00920277`, `0x00920572`, `0x00924220` and of the `BackupManager` record ids
  `0x0107049b..0x010704a0` are outside this object and were not decoded.
- No byte was executed, so none of the nineteen can move past `DECOMPILED` without a linked
  Unicorn replay of the E2749 kind.

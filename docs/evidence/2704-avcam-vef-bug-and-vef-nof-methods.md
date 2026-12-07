# E2704 - VEF-BUG and VEF-NOF method contracts

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, no USB, no network.

| Input | Identity |
| --- | --- |
| `nflasha3/av-cam.bin` (16,674,456 bytes, flat ORIL, Thumb-2, base `0x635c6000`) | SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Phase 0 index `avcam_map.sqlite` (function records, `call_edge`, `region`) | local build, not committed; used as a lead only |

Tools: Python 3.14.5, Unicorn 2.1.4, capstone (through `tools.research.bl_disasm` and a scratch scanner). Both tags were located in Shard 1B by [E1911](1911-avcam-1b-commands-and-tags-mapped.md) (the shard notes cite it under its earlier number E1839; the current E1839 is an unrelated scene-image record). The original logger body at `0x63c154f4` is the one described in [E0776](0776-avcam-display-sample-and-raw-geometry.md): `push {r0-r3}`, `movs r0,#0`, `add sp,#0x10`, `bx lr`. The replay executes it as original code; no logger return is faked.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| VEF-BUG | All 25 load sites of `0x63ee6077`, one in each of 11 `VEF::MsgAccessor` and 14 `VEF::MsgIterator` methods (`0x63743480..0x63743d0b`), each method run from its entry with original getters and logger: every path of 24 methods, and every path of `0x63743840` except the code after its call into a `VEF::WaitQueue` method and three unreached instructions | 492 | DECOMPILED |
| VEF-NOF | The single path of the `VEF::SystemCmdNotfound` method `0x637421f0..0x63742229`, including the call after the logger and the final `MOVS r0,#0` / `POP`; its four virtual callees on the argument object are fixture callees | 6 | DECOMPILED |

## How the methods are reached

A whole-image scan of every halfword offset of `av-cam.bin` decoded each 32-bit Thumb `BL`, `BLX` and `B.W` (T4) encoding, and found none that targets `0x63743548`, `0x637421f0` or `0x637421f4`. The same scan found no `MOVW` whose immediate equals the low half of any of these entries (with or without the Thumb bit). The Phase 0 `call_edge` table has no row with one of these callees. Of all 32-bit words at any halfword offset, exactly two equal one of the entries (with or without the Thumb bit):

- `0x644f8544` holds `0x63743549`. It is slot 29 (+0x74) of the table starting at `0x644f84d0`. The two words before it are `0` at `0x644f84c8` and `0x64525e54` at `0x644f84cc`; the word at `0x64525e54+4` points to the string `N3VEF11MsgAccessorE` (`0x63ee6fa9`), and the word at `+8` points to a record whose `+4` names `N3VEF13MsgAccessorIfE`. Read with the Itanium C++ ABI layout, this is the vtable of class `VEF::MsgAccessor`.
- `0x644f8268` holds `0x637421f1`. It is slot 4 (+0x10) of the table starting at `0x644f8258`, preceded by `0` and `0x64525ddc`; that record names `N3VEF17SystemCmdNotfoundE` (`0x63ee6e7f`) with a base record naming `N3VEF11SystemCmdIfE`.

A PIC scan tested every 4-aligned word of the image as a literal for an `ADD rX,pc` at the address it implies, and confirmed a load of that word into the same register (16-bit `LDR` or 32-bit `LDR.W` literal) within 4,100 bytes before the `ADD`. It found no pair that builds `0x63743549`, `0x637421f1`, `0x637421f0`, `0x637421f4` or `0x637421f5`. Its only candidate for the even address `0x63743548`, `LDR` at `0x6373c8da` with `ADD` at `0x6373cc1c`, is false: `r3` is written 61 times between them. No other reference was found by these methods.

The same scans were run for the other 24 VEF-BUG methods below (each entry with and without the Thumb bit, and each Phase 0 start two bytes later where it differs). For each entry, the only reference found is one word in a vtable slot (listed in the site table). No `BL`, `BLX`, `B.W` or `B<cond>.W` encoding targets any of these addresses, no `MOVW` has the low half of an entry, and no PIC pair builds a Thumb entry. The PIC candidates for even addresses (for `0x637434e8`, `0x63743654`, `0x6374391c`, `0x63743bec`, `0x63743c34` and `0x63743c7e`) are all false: the register is written 53 to 219 times between the `LDR` and the `ADD`.

## VEF-BUG

### Load sites

Phase 0 `string_ref` lists one reference to `0x63ee6077` (`[VEF-BUG]%s %d,cid:%x,mid:%x[0x%x]`), in `0x63743548`. The whole-image PIC scan above finds 28 candidates for it. Three are false, because `r0` is written 158, 80 and 86 times between the `LDR` and the `ADD` (`0x6373c466`/`0x6373cb9a`, `0x6373d0ce`/`0x6373d666` and `0x6373d65e`/`0x6373db66`). The other 25 are load sites, one in each of 25 consecutive methods. Each `ADD r0,pc` is directly followed by `BL 0x63c154f4`. No data word (any byte alignment) equals `0x63ee6077`, and no `MOVW` has its low half. Each report block has the same shape as in `0x63743548` below: it calls `[vtable+0x1c]` and `[vtable+0x20]` of the object in `r0` with `r0` = object, stores the two results at `[sp]` and `[sp+4]`, and passes the file name in `r1`, the line in `r2` and a constant in `r3`.

The 14 `MsgIterator` methods start with `LDR r3,[pc,#0x34]` two bytes before the `PUSH` where Phase 0 starts the function (for example `0x6374391c` before `0x6374391e`), and their vtable words hold these `LDR` addresses with the Thumb bit. Their vtable is the table at `0x644f8578`, preceded by `0` and `0x64525e60`, whose name word points to `N3VEF11MsgIteratorE` (`0x63ee6fbd`). Its slots `+0x1c`/`+0x20` hold `0x63cb6783`/`0x63cb6789`, which load `[r0+4]` and return the zero-extended halfword at `+0x20` and `+0x22` of that record (`0x63cb6782..0x63cb678c`), like the `MsgAccessor` getters.

Every method reads its gate byte the same way: `ADD r3,pc` gives `0x645a21e4`, the literal `0xa1a0` selects the slot `0x645ac384`, and `LDRB` reads the byte at `0x6445da25`. A zero byte skips the report.

| Entry | Class and vtable slot (word) | `ADD r0,pc` | `r1` | `r2` | `r3` | Report condition besides the gate byte | Other paths | Cases |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `0x63743480` | `MsgAccessor` 31 (`0x644f854c`) | `0x637434b6` | `MsgAccessor.cpp` | `0x14b` | `0xd` | state word `+0x10` == 1 | record `+0x18` = `r2`, `+0x1c` = `[r1]`, `+0xc` = 0, byte `+0x10` high nibble 1 | 60 |
| `0x637434e8` | `MsgAccessor` 30 (`0x644f8548`) | `0x6374351e` | `MsgAccessor.cpp` | `0x13c` | `0xc` | state word == 1 | record `+0xc` = `r1`, byte `+0x10` high nibble 1 | 60 |
| `0x63743548` | `MsgAccessor` 29 (`0x644f8544`) | `0x63743584` | `MsgAccessor.cpp` | `0x12f` | `0xb` | state word == 1 or 3 | byte `+0x10` high nibble 1 | 144 |
| `0x63743840` | `MsgAccessor` 28 (`0x644f8540`) | `0x6374387a` | `MsgAccessor.cpp` | `0x121` | `0xa` | state word == 1 | call into `VEF::WaitQueue` (below) | 60 |
| `0x637437a4` | `MsgAccessor` 14 (`0x644f8508`) | `0x637437da` | `MsgAccessor.cpp` | `0x9e` | 0 (`MOV r3,r4`) | pointer at object `+8` is 0 | nonzero pointer: return its word `+0` | 12 |
| `0x63743600` | `MsgAccessor` 15 (`0x644f850c`) | `0x63743636` | `MsgAccessor.cpp` | `0xdf` | 5 | pointer at `+8` is 0 | return word `+0x28` | 12 |
| `0x637435ac` | `MsgAccessor` 16 (`0x644f8510`) | `0x637435e2` | `MsgAccessor.cpp` | `0xec` | 6 | pointer at `+8` is 0 | return word `+0x2c` | 12 |
| `0x63743750` | `MsgAccessor` 17 (`0x644f8514`) | `0x63743786` | `MsgAccessor.cpp` | `0xab` | 1 | pointer at `+8` is 0 | return u16 `+0x20` | 12 |
| `0x637436fc` | `MsgAccessor` 18 (`0x644f8518`) | `0x63743732` | `MsgAccessor.cpp` | `0xb8` | 2 | pointer at `+8` is 0 | return u16 `+0x22` | 12 |
| `0x637436a8` | `MsgAccessor` 19 (`0x644f851c`) | `0x637436de` | `MsgAccessor.cpp` | `0xc5` | 3 | pointer at `+8` is 0 | return u16 `+0x24` | 12 |
| `0x63743654` | `MsgAccessor` 20 (`0x644f8520`) | `0x6374368a` | `MsgAccessor.cpp` | `0xd2` | 4 | pointer at `+8` is 0 | return u16 `+0x26` | 12 |
| `0x63743cc4` | `MsgIterator` 14 (`0x644f85b0`) | `0x63743cf2` | `MsgIterator.cpp` | `0x63` | 0 | none | return 0 | 6 |
| `0x63743b5c` | `MsgIterator` 15 (`0x644f85b4`) | `0x63743b8a` | `MsgIterator.cpp` | `0x81` | 5 | none | return 0 | 6 |
| `0x63743b14` | `MsgIterator` 16 (`0x644f85b8`) | `0x63743b42` | `MsgIterator.cpp` | `0x87` | 6 | none | return 0 | 6 |
| `0x63743c7c` | `MsgIterator` 17 (`0x644f85bc`) | `0x63743caa` | `MsgIterator.cpp` | `0x69` | 1 | none | return 0 | 6 |
| `0x63743c34` | `MsgIterator` 18 (`0x644f85c0`) | `0x63743c62` | `MsgIterator.cpp` | `0x6f` | 2 | none | return 0 | 6 |
| `0x63743bec` | `MsgIterator` 19 (`0x644f85c4`) | `0x63743c1a` | `MsgIterator.cpp` | `0x75` | 3 | none | return 0 | 6 |
| `0x63743ba4` | `MsgIterator` 20 (`0x644f85c8`) | `0x63743bd2` | `MsgIterator.cpp` | `0x7b` | 4 | none | return 0 | 6 |
| `0x63743acc` | `MsgIterator` 27 (`0x644f85e4`) | `0x63743afa` | `MsgIterator.cpp` | `0xb6` | `0xd` | none | gate 0: return the object | 6 |
| `0x63743a84` | `MsgIterator` 28 (`0x644f85e8`) | `0x63743ab2` | `MsgIterator.cpp` | `0xc2` | `0xe` | none | gate 0: return the object | 6 |
| `0x63743a3c` | `MsgIterator` 29 (`0x644f85ec`) | `0x63743a6a` | `MsgIterator.cpp` | `0xcb` | `0xf` | none | gate 0: return the object | 6 |
| `0x637439f4` | `MsgIterator` 30 (`0x644f85f0`) | `0x63743a22` | `MsgIterator.cpp` | `0xd2` | `0x10` | none | gate 0: return the object | 6 |
| `0x637439ac` | `MsgIterator` 31 (`0x644f85f4`) | `0x637439da` | `MsgIterator.cpp` | `0xdc` | `0x11` | none | gate 0: return the object | 6 |
| `0x63743964` | `MsgIterator` 32 (`0x644f85f8`) | `0x63743992` | `MsgIterator.cpp` | `0xe5` | `0x12` | none | return 0 | 6 |
| `0x6374391c` | `MsgIterator` 34 (`0x644f8600`) | `0x6374394a` | `MsgIterator.cpp` | `0xff` | `0x14` | none | gate 0: return the object | 6 |

`MsgAccessor.cpp` is `0x63edae47` and `MsgIterator.cpp` is `0x63edae57`. Returns on the report path: the logger's 0 in every method except `0x63743840`, whose `POP {r0-r6,pc}` reloads `r0` from `[sp]`, the first getter's result. In the methods with a pointer at object `+8`, the gate-zero path returns 0 (`MOV r0,r3`) and the report path returns 0 (`MOV r0,r4`).

`0x63743840` with a state word other than 1: `ADD r0,sp,#0xc` and `BL 0x63743810` at `0x63743882`/`0x63743884` store `0x644f9118` (the word at `0x645a21e4+0x62cc`, plus 8) in a local object. `BL 0x63cb897c` at `0x6374388e` passes the incoming `r1`/`r2`. `0x63cb897c` calls `0x6374a2f8` (BL at `0x63cb8982`), which returns the word at `0x645a21e4+0x6e80`, `0x641d4418`. It then calls slot `+0x10` of the vtable stored at `0x641d4418` (`BLX r3` at `0x63cb898e`) with that object in `r0` and the incoming `r1`/`r2`. `0x641d4418` is in the Phase 0 `bss` region, and the file holds 0 there. The function `0x6374a30c` passes `0x641d4418` to `0x6374a150` (BL at `0x6374a318`), which stores `0x644f9198` there (`STR` at `0x6374a164`; the word at `0x645a21e4+0x8388` plus 8). That table follows `0` and `0x64527430`, whose name word points to `N3VEF9WaitQueueE`, and its slot `+0x10` holds `0x6374a229`. The replay supplies `0x644f9198` at `0x641d4418` and stops before the `BLX`. The method `0x6374a228` is not replayed (its code calls `0x6374590c`, `0x637438e4` and `0x637422b4` and makes virtual calls). So the code after that call, `POP` at `0x63cb8990` and `ADD`/`BL 0x63743828`/`B` at `0x63743892..0x63743898`, does not run. The bytes `0x6374389a..0x637438a3` decode as `ADD r0,sp,#0xc; BL 0x63743828; BL 0x63d8939c`, and no branch of the method reaches them.

### Method `0x63743548`

Entry `0x63743548` (`push {r0,r1,r2,r4,r5,lr}`; the words at `0x63743540..0x63743547` belong to the preceding literal pool). `r0` is the `VEF::MsgAccessor` object; `MOV r4,r0` at `0x6374354a`.

- `LDR r2,[r0,#0x10]` at `0x6374354c` loads a full word. `CMP r2,#1` at `0x63743550` with `BEQ` at `0x63743554`, and `CMP r2,#3` at `0x63743556` with `BNE 0x6374358c` at `0x63743558`. Only the exact words 1 and 3 enter the gate; `0x101`, `0x80000001` and `0xffffffff` take the other path in the replay.
- Gate: `LDR r3,[pc,#0x4c]` at `0x6374354e` (literal `0x6374359c` = `0x00e5ec8e`) and `ADD r3,pc` at `0x63743552` give `0x645a21e4`; `LDR r2,[pc,#0x44]` at `0x6374355a` (literal `0x637435a0` = `0xa1a0`) and `LDR r3,[r3,r2]` at `0x6374355c` read the slot `0x645ac384`, which holds `0x6445da25` (inside the Phase 0 `bss` region `0x64046000..0x644c6000`; the file byte there is 0). `LDRB r3,[r3]` at `0x6374355e` and `CBZ r3,0x63743598` at `0x63743560`: a zero byte returns with no store and no call.
- Report path (gate byte nonzero): `[vtable+0x1c]` is called with `r0` = object (`BLX r3` at `0x63743568`), the result is kept in `r5`; `[vtable+0x20]` is called with `r0` = object (`BLX r3` at `0x63743572`). In the `VEF::MsgAccessor` vtable these slots hold `0x63cb6637` and `0x63cb663d`; the original methods load `[r0+4]` and return the zero-extended halfword at `+0x20` and `+0x22` of that record. `LDR r1` at `0x63743574` with `ADD r1,pc` at `0x6374357c` gives `0x63edae47` (`MsgAccessor.cpp`); `MOVW r2,#0x12f` at `0x63743576`; `MOVS r3,#0xb` at `0x6374357a`; `STR r5,[sp]` at `0x6374357e` and `STR r0,[sp,#4]` at `0x63743580`; `LDR r0` at `0x63743582` with `ADD r0,pc` at `0x63743584` gives `0x63ee6077` (`[VEF-BUG]%s %d,cid:%x,mid:%x[0x%x]`); `BL 0x63c154f4` at `0x63743586`; `B 0x63743598` at `0x6374358a`. The format fields therefore receive the file name, 303, 0xb, u16 `+0x20` and u16 `+0x22`.
- Other state words: `LDR r3,[r0,#4]` at `0x6374358c`, `MOVS r1,#1`, `LDRB r2,[r3,#0x10]` at `0x63743590`, `BFI r2,r1,#4,#4` at `0x63743592`, `STRB r2,[r3,#0x10]` at `0x63743596`: the byte at record `+0x10` becomes `(b & 0x0f) | 0x10`.
- `POP {r1,r2,r3,r4,r5,pc}` at `0x63743598`. `r0` at return is the object pointer on the two non-report paths and the logger's 0 on the report path; whether callers use `r0` is not established.

### Grade

DECOMPILED. All 25 load sites execute as original code in 492 cases (144 for `0x63743548`, 348 for the other 24 methods). The logger stub and the getters of both vtables run as original code, and no return is synthesized. The getters are taken from the native vtables, as [E1826](1826-avcam-frame-containment-distance-and-placement.md) does for its frame class; this rests on the assumption that each method is reached through the one in-image vtable slot found above. Every instruction of 24 methods executes. In `0x63743840`, 38 of the 44 decoded instructions execute. The path for a state word other than 1 stops before the call into `VEF::WaitQueue`, so the three instructions of the method after that call (`0x63743892..0x63743898`) and the three unreached instructions at `0x6374389a..0x637438a3` stay outside the replay. That path does not reach the tag's string. [E0776](0776-avcam-display-sample-and-raw-geometry.md) keeps DepthMap DECOMPILED when code after an unreplayed call is left out, and no repository record limits a tag's surface to the paths that reach its strings, so VEF-BUG stays DECOMPILED. The grade would rise if `0x6374a228` were replayed as original code to its return, or if a maintainer rule limited a log tag's surface to the paths that reach its load sites (all 25 are covered).

## VEF-NOF

Entry `0x637421f0`, four bytes before the Phase 0 function record at the `push` (`0x637421f4`). The vtable word is `0x637421f1`, and the preceding code ends with `POP {r3,pc}` at `0x637421e4`, a `NOP`, and the two literal words `0x637421e8`/`0x637421ec` loaded by `LDR r0`/`LDR r1` at `0x637421d0`/`0x637421d4`. The method has no conditional branch.

- `LDR r3,[r1]` at `0x637421f0` and `MOV r0,r1` at `0x637421f2`: the incoming `r0` is overwritten before any read, so the object that owns the method is not used. `PUSH {r4,r5,r6,lr}` at `0x637421f4`, `MOV r4,r1` at `0x637421f6`.
- Three calls on the argument object, each with `r0` = that object: `[vtable+0x1c]` (`BLX r3` at `0x637421fa`, result to `r6`), `[vtable+0x20]` (`BLX r3` at `0x63742204`, result to `r5`), `[vtable+0x18]` (`BLX r3` at `0x6374220e`, result in `r0`).
- `MOV r1,r6` / `MOV r2,r5` / `MOV r3,r0` at `0x63742210..0x63742214`; `LDR r0,[pc,#0x14]` at `0x63742216` (literal `0x6374222c` = `0x007a3e21`) with `ADD r0,pc` at `0x63742218` gives `0x63ee603d` (`[VEF-NOF] cid:%x,mid:%x,src:%x`); `BL 0x63c154f4` at `0x6374221a`.
- After the logger: `[vtable+0x14]` is called with `r0` = argument object (`BLX r3` at `0x63742224`) and its result is discarded; `MOVS r0,#0` at `0x63742226`; `POP {r4,r5,r6,pc}` at `0x63742228`.

Grade: the whole path executes, including the code after the logger, and the logger is original code. The class of the argument object in `r1` is not established, so its four methods are fixture AAPCS callees: a constructed vtable whose slots `+0x14/+0x18/+0x1c/+0x20` point to constructed `ldr r0,[pc,#0]; bx lr` stubs returning constructed words. No repository record establishes that fixture callees for virtual calls on an argument object count as a complete replay, so the grade stays DECOMPILED. Identifying the argument class and executing its original methods would raise it.

## Standalone verification

From the checkout root, supply the locally extracted image path. The script maps only explicit original code and data windows, private stack, object, record and fixture pages; it asserts every fetch, read and write against those windows and bounds each run to 200 instructions. Every run stops at the synthetic LR sentinel, except the `0x63743840` runs with a state word other than 1, which stop before the instruction at `0x63cb898e`.

```sh
python - path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn.arm_const import *

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
word = lambda va: unpack_from("<I", data, va - BASE)[0]
STACK, SENT, OBJ, REC, FVT, STUBS = 0x10000000, 0x10001000, 0x10003000, 0x10004000, 0x10005000, 0x10006000
LOG = 0x63c154f4                       # original logger body, executed
MSGACC_VT = 0x644f84d0                 # VEF::MsgAccessor vtable (slot 29 = 0x63743549)
FLAG_SLOT = 0x645ac384                 # GOT-style slot read by 0x6374355c
FLAG = word(FLAG_SLOT)
assert word(0x644f8544) == 0x63743549 and word(0x644f8268) == 0x637421f1
assert word(MSGACC_VT + 0x1c) == 0x63cb6637 and word(MSGACC_VT + 0x20) == 0x63cb663d
assert FLAG == 0x6445da25

REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

def run(entry, code, ro, rw, init, regs, halt=None):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {}
    for s, e in code + ro:
        for p in range(s & ~0xfff, e, 0x1000):
            pages[p] = data[p - BASE:p - BASE + 0x1000] if BASE <= p < BASE + len(data) else None
    for p in [STACK] + [a & ~0xfff for a, _ in rw]:
        pages.setdefault(p, None)
    for p, content in pages.items():
        vm.mem_map(p, 0x1000)
        if content:
            vm.mem_write(p, content)
    for addr, blob in init:
        vm.mem_write(addr, blob)
    for r, v in zip(REGS + (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6), regs):
        vm.reg_write(r, v)
    vm.reg_write(UC_ARM_REG_SP, STACK + 0x800)
    vm.reg_write(UC_ARM_REG_LR, SENT | 1)
    trace, logs, stops = [], [], []

    def ins(m, pc, n, _):
        if pc == halt:                 # stop before this instruction runs; nothing after it is executed
            stops.append(tuple(vm.reg_read(r) for r in REGS + (UC_ARM_REG_SP,)))
            vm.emu_stop()
            return
        assert any(s <= pc < pc + n <= e for s, e in code), hex(pc)
        if pc == LOG:
            sp = vm.reg_read(UC_ARM_REG_SP)
            logs.append(tuple(vm.reg_read(r) for r in REGS) + unpack_from("<II", vm.mem_read(sp, 8)))
        trace.append((pc, vm.reg_read(UC_ARM_REG_R0)))

    def rd(m, a, addr, n, v, _):
        assert STACK <= addr < addr + n <= STACK + 0x1000 or any(
            s <= addr < addr + n <= e for s, e in code + ro + rw), (hex(addr), n)

    def wr(m, a, addr, n, v, _):
        assert STACK <= addr < addr + n <= STACK + 0x1000 or any(
            s <= addr < addr + n <= e for s, e in rw if s != OBJ), (hex(addr), n)

    def stop(m, kind, addr, n, v, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED and addr == SENT, hex(addr)
        stops.append(tuple(vm.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R4, UC_ARM_REG_R5,
                                                     UC_ARM_REG_R6, UC_ARM_REG_SP)))
        return False

    vm.hook_add(u.UC_HOOK_CODE, ins)
    vm.hook_add(u.UC_HOOK_MEM_READ, rd)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, wr)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, stop)
    try:
        vm.emu_start(entry | 1, 0, count=200)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    assert len(stops) == 1 and (stops[0][4] == STACK + 0x800 if halt is None else vm.reg_read(UC_ARM_REG_PC) == halt)
    return stops[0], logs, trace, vm

# VEF-BUG: method at 0x63743548 on a VEF::MsgAccessor object (original vtable and getters)
bug_cases = 0
for state in (0, 1, 2, 3, 4, 0x101, 0x80000001, 0xffffffff):
    for flag in (0, 1, 0x80):
        for b10 in (0x00, 0xa5, 0xff):
            for h20, h22 in ((0x1234, 0x5678), (0x8001, 0xfffe)):
                rec = bytearray(b"\xcc" * 0x40)
                rec[0x10] = b10
                rec[0x20:0x24] = pack("<HH", h20, h22)
                obj = pack("<IIIII", MSGACC_VT, REC, 0, 0, state)
                st, logs, trace, vm = run(
                    0x63743548,
                    [(0x63743548, 0x6374359a), (0x63cb6636, 0x63cb6642), (LOG, LOG + 8)],
                    [(0x6374359c, 0x637435ac), (MSGACC_VT, MSGACC_VT + 0x78), (FLAG_SLOT, FLAG_SLOT + 4), (FLAG, FLAG + 1)],
                    [(OBJ, OBJ + 0x14), (REC, REC + 0x40), (FLAG, FLAG + 1)],
                    [(OBJ, obj), (REC, bytes(rec)), (FLAG, bytes([flag]))],
                    (OBJ, 0, 0, 0, 0x44444444, 0x55555555, 0))
                out = bytes(vm.mem_read(REC, 0x40))
                getters = [(pc, r0) for pc, r0 in trace if pc in (0x63cb6636, 0x63cb663c)]
                if state not in (1, 3):
                    exp = bytearray(rec); exp[0x10] = (b10 & 0x0f) | 0x10
                    assert out == bytes(exp) and not logs and not getters and st[0] == OBJ
                elif flag == 0:
                    assert out == bytes(rec) and not logs and not getters and st[0] == OBJ
                else:
                    assert out == bytes(rec) and st[0] == 0
                    assert getters == [(0x63cb6636, OBJ), (0x63cb663c, OBJ)]
                    assert logs == [(0x63ee6077, 0x63edae47, 0x12f, 0xb, h20, h22)]
                assert st[1:3] == (0x44444444, 0x55555555)
                bug_cases += 1
print("VEF-BUG: %d cases; state 1/3 + flag byte nonzero -> log(0x63ee6077, 0x63edae47, 0x12f, 0xb, u16 +0x20, u16 +0x22), r0=0;"
      " state 1/3 + flag 0 -> no effect; other states -> record byte +0x10 = (b & 0x0f) | 0x10" % bug_cases)

# VEF-BUG: the other 24 load sites of 0x63ee6077, one per method, each method run from its entry
ITER_VT = 0x644f8578                   # VEF::MsgIterator vtable
PREC, ARG, WQ = 0x10007000, 0x10008000, 0x641d4418
assert word(ITER_VT + 0x1c) == 0x63cb6783 and word(ITER_VT + 0x20) == 0x63cb6789
GET = {MSGACC_VT: (0x63cb6636, 0x63cb663c), ITER_VT: (0x63cb6782, 0x63cb6788)}
FILE = {MSGACC_VT: 0x63edae47, ITER_VT: 0x63edae57}
# entry, code end, pool end, vtable, slot, logged line (r2), logged r3, kind
SITES = (
    (0x63743480, 0x637434d6, 0x637434e8, MSGACC_VT, 31, 0x14b, 0xd, "A"),
    (0x637434e8, 0x63743536, 0x63743548, MSGACC_VT, 30, 0x13c, 0xc, "A"),
    (0x63743840, 0x637438a6, 0x637438b8, MSGACC_VT, 28, 0x121, 0xa, "A"),
    (0x637437a4, 0x637437e8, 0x637437f8, MSGACC_VT, 14, 0x9e, 0, "<I", 0x00),
    (0x63743600, 0x63743644, 0x63743654, MSGACC_VT, 15, 0xdf, 5, "<I", 0x28),
    (0x637435ac, 0x637435f0, 0x63743600, MSGACC_VT, 16, 0xec, 6, "<I", 0x2c),
    (0x63743750, 0x63743794, 0x637437a4, MSGACC_VT, 17, 0xab, 1, "<H", 0x20),
    (0x637436fc, 0x63743740, 0x63743750, MSGACC_VT, 18, 0xb8, 2, "<H", 0x22),
    (0x637436a8, 0x637436ec, 0x637436fc, MSGACC_VT, 19, 0xc5, 3, "<H", 0x24),
    (0x63743654, 0x63743698, 0x637436a8, MSGACC_VT, 20, 0xd2, 4, "<H", 0x26),
    (0x63743cc4, 0x63743cfc, 0x63743d0c, ITER_VT, 14, 0x63, 0, "Z"),
    (0x63743b5c, 0x63743b94, 0x63743ba4, ITER_VT, 15, 0x81, 5, "Z"),
    (0x63743b14, 0x63743b4c, 0x63743b5c, ITER_VT, 16, 0x87, 6, "Z"),
    (0x63743c7c, 0x63743cb4, 0x63743cc4, ITER_VT, 17, 0x69, 1, "Z"),
    (0x63743c34, 0x63743c6c, 0x63743c7c, ITER_VT, 18, 0x6f, 2, "Z"),
    (0x63743bec, 0x63743c24, 0x63743c34, ITER_VT, 19, 0x75, 3, "Z"),
    (0x63743ba4, 0x63743bdc, 0x63743bec, ITER_VT, 20, 0x7b, 4, "Z"),
    (0x63743acc, 0x63743b02, 0x63743b14, ITER_VT, 27, 0xb6, 0xd, "O"),
    (0x63743a84, 0x63743aba, 0x63743acc, ITER_VT, 28, 0xc2, 0xe, "O"),
    (0x63743a3c, 0x63743a72, 0x63743a84, ITER_VT, 29, 0xcb, 0xf, "O"),
    (0x637439f4, 0x63743a2a, 0x63743a3c, ITER_VT, 30, 0xd2, 0x10, "O"),
    (0x637439ac, 0x637439e2, 0x637439f4, ITER_VT, 31, 0xdc, 0x11, "O"),
    (0x63743964, 0x6374399c, 0x637439ac, ITER_VT, 32, 0xe5, 0x12, "Z"),
    (0x6374391c, 0x63743952, 0x63743964, ITER_VT, 34, 0xff, 0x14, "O"),
)
# 0x63743840, state word not 1: original code up to the virtual call into the VEF::WaitQueue object at 0x641d4418
# (its vtable word is not in the file; the static constructor 0x6374a150 stores 0x644f9198 at 0x6374a164)
WQ_CODE = [(0x63743810, 0x6374381e), (0x63cb897c, 0x63cb8992), (0x6374a2f8, 0x6374a302)]
WQ_RO = [(0x63743820, 0x63743828), (0x6374a304, 0x6374a30c), (0x645a84b0, 0x645a84b4), (0x645a9064, 0x645a9068),
         (0x644f91a8, 0x644f91ac)]
assert word(0x645a9064) == WQ and word(0x645a84b0) == 0x644f9110 and word(0x644f91a8) == 0x6374a229

def boundaries(s, e):
    out = []
    while s < e:
        out.append(s)
        s += 4 if unpack_from("<H", data, s - BASE)[0] >> 11 >= 0b11101 else 2
    return out

prec = bytes(range(0x40, 0x70))
site_cases = 0
for entry, end, pend, vt, slot, line, r3c, kind, *field in SITES:
    assert word(vt + 4 * slot) == entry | 1
    g0, g1 = GET[vt]
    seen, n = set(), 0
    if kind == "A":                    # state word at object +0x10 gates the report (exactly 1)
        variants = [(state, 0) for state in (0, 1, 2, 3, 0xffffffff)]
    elif kind in ("Z", "O"):           # MsgIterator: gate byte only; Z returns 0, O returns the object on gate 0
        variants = [(0, 0)]
    else:                              # pointer at object +8: nonzero returns its field, zero takes the gate
        variants = [(0, 0), (0, PREC)]
    for (state, ptr) in variants:
        for flag in (0, 1, 0x80):
            for b10 in ((0x00, 0xa5) if kind == "A" else (0x5a,)):
                for h20, h22 in ((0x1234, 0x5678), (0x8001, 0xfffe)):
                    rec = bytearray(b"\xcc" * 0x40)
                    rec[0x10] = b10
                    rec[0x20:0x24] = pack("<HH", h20, h22)
                    code = [(entry, end), (g0, g0 + 6), (g1, g1 + 6), (LOG, LOG + 8)]
                    ro = [((end + 3) & ~3, pend), (vt + 0x1c, vt + 0x24), (FLAG_SLOT, FLAG_SLOT + 4), (FLAG, FLAG + 1),
                          (PREC, PREC + 0x30), (ARG, ARG + 4)]
                    rw = [(OBJ, OBJ + 0x14), (REC, REC + 0x40), (FLAG, FLAG + 1)]
                    init = [(OBJ, pack("<IIIII", vt, REC, ptr, 0, state)), (REC, bytes(rec)), (FLAG, bytes([flag])),
                            (PREC, prec), (ARG, pack("<I", 0x13579bdf))]
                    halt = None
                    if entry == 0x63743840 and state != 1:
                        code, ro, halt = code + WQ_CODE, ro + WQ_RO, 0x63cb898e
                        rw, init = rw + [(WQ, WQ + 4)], init + [(WQ, pack("<I", 0x644f9198))]
                    st, logs, trace, vm = run(entry, code, ro, rw, init,
                                              (OBJ, ARG, 0x2468ace0, 0x369, 0x44444444, 0x55555555, 0x66666666), halt)
                    out = bytes(vm.mem_read(REC, 0x40))
                    seen |= {pc for pc, _ in trace if entry <= pc < end}
                    getters = [(pc, r0) for pc, r0 in trace if pc in (g0, g1)]
                    report = flag != 0 and ptr == 0 and (kind != "A" or state == 1)
                    if report:
                        assert getters == [(g0, OBJ), (g1, OBJ)]
                        assert logs == [(0x63ee6077, FILE[vt], line, r3c, h20, h22)]
                    else:
                        assert not getters and not logs
                    if halt:
                        assert st == (WQ, ARG, 0x2468ace0, 0x6374a229, STACK + 0x800 - 0x30)
                        assert unpack_from("<I", vm.mem_read(STACK + 0x800 - 0x20 + 0xc, 4))[0] == 0x644f9118
                        assert out == bytes(rec)
                    else:
                        assert st[1:4] == (0x44444444, 0x55555555, 0x66666666)
                        exp = bytearray(rec)
                        if kind == "A" and state != 1:
                            exp[0x10] = (b10 & 0x0f) | 0x10
                            if entry == 0x63743480:
                                exp[0x0c:0x10] = pack("<I", 0)
                                exp[0x18:0x20] = pack("<II", 0x2468ace0, 0x13579bdf)
                            else:
                                exp[0x0c:0x10] = pack("<I", ARG)
                        assert out == bytes(exp)
                        if ptr:                                    # field of the record at object +8
                            r0 = unpack_from(kind, prec, field[0])[0]
                        elif report and entry == 0x63743840:       # POP {r0-r6,pc} reloads [sp] = first getter result
                            r0 = h20
                        elif report or kind not in ("A", "O"):
                            r0 = 0
                        else:
                            r0 = OBJ
                        assert st[0] == r0, (hex(entry), hex(st[0]), hex(r0))
                    n += 1
    allins = boundaries(entry, end)
    missed = [a for a in allins if a not in seen]
    assert missed == ([0x63743892, 0x63743894, 0x63743898, 0x6374389a, 0x6374389c, 0x637438a0]
                      if entry == 0x63743840 else []), [hex(a) for a in missed]
    print("VEF-BUG site 0x%08x (%s slot %d): %d cases, log r2=0x%x r3=0x%x, %d/%d instructions executed%s"
          % (entry, "MsgAccessor" if vt == MSGACC_VT else "MsgIterator", slot, n, line, r3c,
             len(allins) - len(missed), len(allins),
             "; state!=1 stops before BLX 0x63cb898e (r0=0x641d4418, r3=0x6374a229)" if entry == 0x63743840 else ""))
    site_cases += n
print("VEF-BUG other sites: 24 methods, %d cases, logger and getters original" % site_cases)

# VEF-NOF: method at 0x637421f0; argument object r1 with FIXTURE vtable and FIXTURE callees
nof_cases = 0
slots = (0x14, 0x18, 0x1c, 0x20)
for r0_in in (0, 0x12345678):
    for cid, mid, src, x14 in ((0, 0, 0, 0), (0x8001, 0xfffe, 0x80000000, 0xdeadbeef),
                               (0xffffffff, 1, 0x7fffffff, 1)):
        stubs, vt = b"", bytearray(0x24)
        for i, (slot, val) in enumerate(zip(slots, (x14, src, cid, mid))):
            stubs += pack("<HHI", 0x4800, 0x4770, val)        # FIXTURE: ldr r0,[pc,#0]; bx lr; .word val
            vt[slot:slot + 4] = pack("<I", (STUBS + 8 * i) | 1)
        st, logs, trace, vm = run(
            0x637421f0,
            [(0x637421f0, 0x6374222a), (LOG, LOG + 8), (STUBS, STUBS + 0x20)],
            [(0x6374222c, 0x63742230), (FVT, FVT + 0x24)],
            [(OBJ, OBJ + 4)],
            [(OBJ, pack("<I", FVT)), (FVT, bytes(vt)), (STUBS, stubs)],
            (r0_in, OBJ, 0, 0, 0x44444444, 0x55555555, 0x66666666))
        calls = [(pc, r0) for pc, r0 in trace if STUBS <= pc < STUBS + 0x20 and pc % 8 == 0]
        assert calls == [(STUBS + 16, OBJ), (STUBS + 24, OBJ), (STUBS + 8, OBJ), (STUBS, OBJ)]
        assert logs == [(0x63ee603d, cid, mid, src) + logs[0][4:]]
        assert st[:4] == (0, 0x44444444, 0x55555555, 0x66666666)
        nof_cases += 1
print("VEF-NOF: %d cases; calls r1 slots +0x1c,+0x20,+0x18 then log(0x63ee603d, ret+0x1c, ret+0x20, ret+0x18),"
      " then slot +0x14, r0=0, r4-r6 and SP restored" % nof_cases)
PYTHON
```

## Receipts

Two runs of the script, extracted from this record, printed identical stdout (27 lines, exit 0), SHA-256 `8bbdb424a6b056f63397191c9f31d8cd0d89d4f041475bcc66c43ca7c9755f0b`:

```text
VEF-BUG: 144 cases; state 1/3 + flag byte nonzero -> log(0x63ee6077, 0x63edae47, 0x12f, 0xb, u16 +0x20, u16 +0x22), r0=0; state 1/3 + flag 0 -> no effect; other states -> record byte +0x10 = (b & 0x0f) | 0x10
VEF-BUG site 0x63743480 (MsgAccessor slot 31): 60 cases, log r2=0x14b r3=0xd, 40/40 instructions executed
VEF-BUG site 0x637434e8 (MsgAccessor slot 30): 60 cases, log r2=0x13c r3=0xc, 36/36 instructions executed
VEF-BUG site 0x63743840 (MsgAccessor slot 28): 60 cases, log r2=0x121 r3=0xa, 38/44 instructions executed; state!=1 stops before BLX 0x63cb898e (r0=0x641d4418, r3=0x6374a229)
VEF-BUG site 0x637437a4 (MsgAccessor slot 14): 12 cases, log r2=0x9e r3=0x0, 33/33 instructions executed
VEF-BUG site 0x63743600 (MsgAccessor slot 15): 12 cases, log r2=0xdf r3=0x5, 33/33 instructions executed
VEF-BUG site 0x637435ac (MsgAccessor slot 16): 12 cases, log r2=0xec r3=0x6, 33/33 instructions executed
VEF-BUG site 0x63743750 (MsgAccessor slot 17): 12 cases, log r2=0xab r3=0x1, 33/33 instructions executed
VEF-BUG site 0x637436fc (MsgAccessor slot 18): 12 cases, log r2=0xb8 r3=0x2, 33/33 instructions executed
VEF-BUG site 0x637436a8 (MsgAccessor slot 19): 12 cases, log r2=0xc5 r3=0x3, 33/33 instructions executed
VEF-BUG site 0x63743654 (MsgAccessor slot 20): 12 cases, log r2=0xd2 r3=0x4, 33/33 instructions executed
VEF-BUG site 0x63743cc4 (MsgIterator slot 14): 6 cases, log r2=0x63 r3=0x0, 27/27 instructions executed
VEF-BUG site 0x63743b5c (MsgIterator slot 15): 6 cases, log r2=0x81 r3=0x5, 27/27 instructions executed
VEF-BUG site 0x63743b14 (MsgIterator slot 16): 6 cases, log r2=0x87 r3=0x6, 27/27 instructions executed
VEF-BUG site 0x63743c7c (MsgIterator slot 17): 6 cases, log r2=0x69 r3=0x1, 27/27 instructions executed
VEF-BUG site 0x63743c34 (MsgIterator slot 18): 6 cases, log r2=0x6f r3=0x2, 27/27 instructions executed
VEF-BUG site 0x63743bec (MsgIterator slot 19): 6 cases, log r2=0x75 r3=0x3, 27/27 instructions executed
VEF-BUG site 0x63743ba4 (MsgIterator slot 20): 6 cases, log r2=0x7b r3=0x4, 27/27 instructions executed
VEF-BUG site 0x63743acc (MsgIterator slot 27): 6 cases, log r2=0xb6 r3=0xd, 26/26 instructions executed
VEF-BUG site 0x63743a84 (MsgIterator slot 28): 6 cases, log r2=0xc2 r3=0xe, 26/26 instructions executed
VEF-BUG site 0x63743a3c (MsgIterator slot 29): 6 cases, log r2=0xcb r3=0xf, 26/26 instructions executed
VEF-BUG site 0x637439f4 (MsgIterator slot 30): 6 cases, log r2=0xd2 r3=0x10, 26/26 instructions executed
VEF-BUG site 0x637439ac (MsgIterator slot 31): 6 cases, log r2=0xdc r3=0x11, 26/26 instructions executed
VEF-BUG site 0x63743964 (MsgIterator slot 32): 6 cases, log r2=0xe5 r3=0x12, 27/27 instructions executed
VEF-BUG site 0x6374391c (MsgIterator slot 34): 6 cases, log r2=0xff r3=0x14, 26/26 instructions executed
VEF-BUG other sites: 24 methods, 348 cases, logger and getters original
VEF-NOF: 6 cases; calls r1 slots +0x1c,+0x20,+0x18 then log(0x63ee603d, ret+0x1c, ret+0x20, ret+0x18), then slot +0x14, r0=0, r4-r6 and SP restored
```

Negative controls: changing the expected line number to `0x130`, the stored nibble to `0x20`, the order of the first two VEF-NOF calls, or the VEF-NOF return value to 1 makes the script exit with status 1. So does changing the line of `0x63743480` to `0x14c`, the return kind of `0x6374391c` from object to zero, the expected `WaitQueue` slot target to `0x6374a228`, or the expected list of unexecuted `0x63743840` instructions.

VEF-BUG cases: state words 0, 1, 2, 3, 4, `0x101`, `0x80000001`, `0xffffffff`; gate byte 0, 1, `0x80`; record byte `+0x10` = `0x00`, `0xa5`, `0xff`; halfword pairs (`0x1234`,`0x5678`) and (`0x8001`,`0xfffe`). Other VEF-BUG methods: the same gate bytes and halfword pairs; state words 0, 1, 2, 3, `0xffffffff` and record byte `+0x10` = `0x00`, `0xa5` for the three state-gated methods; pointer at object `+8` = 0 or a private record for the seven pointer methods; incoming `r1` = a private word pointer and `r2` = `0x2468ace0`. VEF-NOF cases: incoming `r0` 0 and `0x12345678`; fixture returns (0,0,0,0), (`0x8001`,`0xfffe`,`0x80000000`,`0xdeadbeef`) and (`0xffffffff`,1,`0x7fffffff`,1) for (`+0x1c`,`+0x20`,`+0x18`,`+0x14`). All stack accesses use an 8-byte-aligned SP.

## Assumptions

- The vtable and typeinfo reading follows the Itanium C++ ABI layout; the class names come only from the typeinfo strings.
- The VEF-BUG methods are reached through the vtables at `0x644f84d0` and `0x644f8578`, so their `+0x1c/+0x20` calls resolve to `0x63cb6637/0x63cb663d` and `0x63cb6783/0x63cb6789`. A vtable built at run time, or a direct call through a reference not covered by the scans above, would break this.
- The vtable word at `0x641d4418` is the value `0x6374a150` stores at `0x6374a164`; the replay supplies it and stops before using it as a call target.
- The gate byte at `0x6445da25` is run-time state; the replay supplies it.

## Not established

What BUG and NOF stand for (the class name `SystemCmdNotfound` suggests "not found" for NOF, which is not shown by code); the meaning of the state word at object `+0x10`, of the gate byte at `0x6445da25`, of the record byte `+0x10` high nibble and of the halfwords at `+0x20/+0x22`; who writes the gate byte; the meaning of the 25 line and `r3` constants beyond the file names; the meaning of the pointer at object `+8` and of the fields the pointer methods return; what `VEF::WaitQueue` slot `+0x10` (`0x6374a228`) does and what follows it in `0x63743840`; whether the bytes `0x6374389a..0x637438a3` are an unwind landing pad; the class of the VEF-NOF argument object and what its slots `+0x14..+0x20` do; the virtual call sites that dispatch to the 25 VEF-BUG slots and to slot 4 of `VEF::SystemCmdNotfound`; whether callers use the returned `r0`; and any camera-side effect.

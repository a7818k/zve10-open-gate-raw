# E1902 - Policy 1/1 forwards and OSAL message boundaries for six setting commands

2026-11-29. Offline replay of six LOCATED `av-cam.bin` setting commands in
shard `S1B_liro_ipc_commands`: `0x4052` (16466), `0x4053` (16467),
`0x4082` (16514), `0x408c` (16524), `0x408e` (16526) and `0x40a6` (16550).
None is promoted. Every one of them has at least one reachable path that
ends in a Linux-side OSAL service before the setting path completes. The
replays fix each checker field, setter store, return and service
boundary, so the shard notes are now more precise. The states stay unchanged.

## Inputs and tools

| Item | Value |
| --- | --- |
| `av-cam.bin` | ILCE-6400 2.00, 16,674,456 B, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, flat ORIL, base `0x635c6000` |
| `liro.ko` | same update, `nflasha15` `kmod/liro.ko`, SHA-256 `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` (read for relocation names only) |
| Tools | Python 3.14.5, Unicorn 2.1.4, Capstone 5.0.9 |
| Fixtures | private 64-byte message with a private 4-byte header word at message-4, private stack pre-filled with `0xa5`, zero-filled settings, log-control, flag and event pages; constructed values listed per case in the receipt |

The method follows E1777.
Original Thumb code (and the original ARM `memcpy`/`memset` it calls) runs
under Unicorn from the image bytes. The dispatcher at `0x63be0cd4` receives
the private message. The 16-byte records at `0x645773c8` give the checker
and setter, and the 6-byte policy rows at `0x63f8683e` give the route.
Execution stops without an injected return at the common logger
`0x6393ff0c`, at the OSAL wrappers `0x635dd4ac` / `0x635dd3e8`, at the caller
sentinel, or at any unlisted code, data or instruction class.

## The two dispatcher routes

The dispatcher reads policy row byte +4 (enable) and byte +5. If byte +5 is
nonzero, or if log-control bit 4 (`0x643334e8+0x32 & 0x10`) is set, it calls
`0x63d38394` before the checker. `0x63d38394` passes the message and the
header word at message-4 to `0x63d38df8`. That function builds a 0x1c-byte
record: message word +4, the 16-bit command ID, two stack bytes the
code never writes, the header word, and message bytes +8..+0x17. It then
calls `0x638ec1b8(8, 0x1c, record)`. `0x638ec1b8` prefixes type byte 8 and
calls `0x635dd4ac(0x8f013a, &block, 0x3d, 0)`.

`0x635dd4ac` and `0x635dd3e8` load the image base from GOT word
`0x645a8af8`, then the ORIL header word +0x14 (descriptor `0x635c60b4`,
[E0765](0765-oril-header-loader-roles.md)), and branch through descriptor
slots +0x1f0 and +0x1d4. In the image those slots are zero. `liro.ko`
copies 0x344 bytes of its `.init.data` to `0x635c60d8` at load time. Its
`.rel.init.data` places R_ARM_ABS32 relocations to the undefined symbols
`osal_valloc_msg_wait` (slot +0x1f0, `.init.data+0x1cc`), `osal_snd_msg`
(+0x1d4), `osal_snd_sync_msg` (+0x1d8) and `osal_free_msg` (+0x1f4) there.
These wrappers are therefore Linux-side OSAL services across the LIRO
boundary. In this replay the forward always stops at `osal_valloc_msg_wait`.

Rows `0x4052`, `0x4053`, `0x4082` and `0x408e` have policy `01 01`, so the
forward runs on every dispatch, before their checker and setter. All 218
SPEC_READY rows of the shard have policy `01 00`. E1777 did not promote
policy 1/1 rows. This record does not promote them either: the direct checker
and setter contracts below are complete, but the original dispatch of these
commands does not reach them without an OSAL allocation that is not
replayed. Rows `0x408c` and `0x40a6` have policy `01 00`. With log bit 4
clear they take the direct path.

## Per-command results

Addresses are guest VAs. "cur" and "req" are the third and fourth logger
arguments. The completion helper `0x63bdfce0` is local. If
`u32@0x64407ae8` is nonzero it logs `0x63f84e11` (r1=ID, r2=message+4,
r3=`u16@0x64407ade`, stack=`u32@0x64407ae0`) and stores nothing.
Otherwise it stores in this order `u32@0x64407ae4`=header,
`u32@0x64407ae8`=callback, `u8@0x64407adc`=1, `u16@0x64407ade`=ID and
`u32@0x64407ae0`=message+4. If `u32@0x64408598` is nonzero it then logs
`0x63f84dd8` with r3=`u16@0x6440858e` and stack=`u32@0x64408590`.
Otherwise it returns 1.

| Row | Route | Checker (marker 1) | Setter stores and exits | Unreplayed boundary |
| --- | --- | --- | --- | --- |
| `0x4052` Request Custom WB Data | 1/1 forward | `u32@0x644082b8` vs `u8 +8`; format `0x63f7ec4d`, name `0x63f8652c` | `u8@0x644082bc`=1, `u8@0x644082bd`=`u8@0x644d1358`, `u32@0x644082b8`=`u8 +8`. Log bit 0 stops at the logger (`0x63f85017`, r1=1, r2=request). Log-clear path: completion (callback `0x63bddbbd`), then `u8@0x644d1358` +1 mod 256, return 1 | dispatcher forward |
| `0x4053` Spot Meter Focus | 1/1 forward | `u16@0x64408060` vs `u16 +8` (format `0x63f7eaa8`, BL then continue), then `u16@0x64408062` vs `u16 +0xa` (format `0x63f7eae7`, tail); name `0x63f85fb5` | `u32@0x6440805c`=word +4, `u32@0x644080e4`=3, `u16@0x64408060`=`u16@0x644080e8`=`u16 +8`, `u16@0x64408062`=`u16@0x644080ea`=`u16 +0xa`, `u8@0x64408058` +1 mod 256. Log bit 0 stops at the logger (`0x63f84f25`, r1=X, r2=Y). Log-clear path: completion (callback `0x63bdf295`), then local `0x63bd65ac` sets `u8@0x644d0ebb`=1 and `u8@0x644d0eba`=1, return 1 | dispatcher forward |
| `0x4082` Focus Zoom Caution Req | 1/1 forward | `u32@0x64408150` vs `u8 +8`; format `0x63f7feed`, name `0x63f85cd8` | `u32@0x64408150`=`u8 +8`. Log bit 0 stops at the logger (`0x63f85039`, r1=request). Log-clear path: completion (callback `0x63bdd2f5`), return 1 | dispatcher forward |
| `0x408e` EZoom Reset Req | 1/1 forward | `0x63dc41de` is `bx lr`, no reads | `u8@0x64408399`=1. Log bit 0 stops at the logger (`0x63f850ec`, r1=1). Log-clear path: completion (callback `0x63bdce71`), return 1 | dispatcher forward |
| `0x408c` Focus Hold | 1/0 direct | `u32@0x64408168` vs `u8 +8`; format `0x63f800f3`, name `0x63f86318` | If `u32@0x64407ccc`==0 and `u32@0x64407d30`==0 it calls local getter `0x637b394c` (`u8@0x64487059`). If that byte is nonzero, old `u32@0x64408168`==1 and request==0, it calls `0x638ea4cc(0)` before any store. On the other paths, and by static reading also after `0x638ea4cc` returns (BL at `0x63bdf966` falls through to STR.W at `0x63bdf970`), `u32@0x64408168`=`u8 +8`. Log bit 0 stops at the logger (`0x63f84c6c`, r1=request). Log-clear path returns 1 with the task, post-gate marker and event-byte stores | release branch: `0x638ea4cc` |
| `0x40a6` Object Tracking Mode | 1/0 direct | `u8@0x64408401` vs `u8 +8`; format `0x63f8076f`, name `0x63f85f56` | `u8@0x64408401`=`u8 +8`. Request 2 calls `0x63b137fc` with stack record (u8 1 at +0, u32 1 at +4). For other requests, and by static reading also after the request-2 call returns (BL at `0x63bdfb02` falls through to `0x63bdfb06`): log bit 0 stops at the logger (`0x63f84d03`, r1=stored byte); the log-clear path returns 1 with task and post-gate marker stores and no event byte (row flag 1) | request 2: `0x63b137fc` |

Release branch of `0x408c`: `0x638ea4cc` clears a 32-byte stack message and
sets word +4 to `0x8306` and word +0x10 to its argument (0). It gets the
pointer `0x643306a0` (GOT word `0x645a5f88`) from `0x638ea6d0`, which does
not dereference it, and enters `0x638ecd4c` with object `0x302d9`.
`0x638ecd4c` discards that first argument (`mov r0, r1` at `0x638ecd50`). That function first traces the object ID and the message through
`0x63d38d34 -> 0x638ec1b8(0, 0x24, ...)`. The replay stops at
`osal_valloc_msg_wait(0x8f013a, &block, 0x45, 0)` with the full 0x25-byte
trace buffer verified. The later `osal_valloc_msg_wait(0x302d9, ..., 0x20, 1)`
and `osal_snd_msg(0x302d9, block)` calls come from static disassembly only.

Request-2 branch of `0x40a6`: `0x63b137fc -> 0x63b1ce9c -> 0x6394141c`
stops at `osal_valloc_msg_wait(0x60197, &ptr, 0xc, 0)`. The 12-byte FC
message that follows (+0=1, +1=9, +4=record byte, +8=record word) and its
`osal_snd_msg(0x60197, ...)` in `0x63b1cf9c` come from static disassembly only.

## Replay cohorts

| Cohort | Entry | Cases | Coverage |
| --- | --- | ---: | --- |
| forward | dispatcher | 90 | all six rows; log 0x00/0x01/0x10/0x11/0xef/0xff; request 0/0x80/0xff; header 0x11223344/0xffffffff/0. Policy 1/1 rows always forward and 1/0 rows forward only when bit 4 is set. Record bytes, type, size 0x3d and object 0x8f013a are verified, with no checker or handler call and only the task store |
| checker | checker entry, r1=marker | 121 | policy 1/1 rows; markers 0/1/2/0xff; per field equality and mismatches at 0/1/2/0x7f/0x80/0xff/0x100/0x7fff/0x8000/0xffff and full-word `0x80000078` vs `0x78`. Format and name pointers and their text, current and request are checked. `0x4053` X+Y double mismatch stops at the X logger |
| handler | handler entry | 1,440 | policy 1/1 rows; request 0/1/2/0x7f/0x80/0xff; counters 0/0x7f/0xff; log 0/1/0x10/0xfe; completion gates (0,0), (0,1), (1,0), (0x80000000,0), (0,0x80000000). Ordered stores, logger operands including the stack operand, and return r0=1 are checked |
| direct | dispatcher | 1,446 | `0x408c`: request x old hold 0/1/2/0x80000001 x getter byte 0/1/0xff x guards 0/0x80000000 x log 0/1/0xef x marker 0/1. `0x40a6`: request 0/1/2/3/0x7f/0x80/0xff x old 0/2/0xff x log x marker. Post gate 0/1/0xff with task 0x131313/0xbf0274/0 |

Total 3,097 cases, all assertions pass. Two consecutive runs gave the same
receipt hash (`receipt.json`, SHA-256
`315dbb01108ce68078761efc837ce6d96e16561166cc986361d6a46a514093c6`).
The stops seen are: 108 at `osal_valloc_msg_wait` (90 forward, 6 `0x408c`
release branch, 12 `0x40a6` request 2), 592 original returns to the
sentinel (91 checker, 216 setter, 285 dispatcher), and 2,397 at the common
logger. No run ended at a code, memory or instruction boundary.

## Commands

```sh
python lever2_replay.py --image /path/to/av-cam.bin --out /tmp/e1902
python standalone_e1902.py /path/to/av-cam.bin
python liroslots.py /path/to/liro.ko 0x1d4 0x1d8 0x1f0 0x1f4
```

Expected output: `forward 90`, `checker 121`, `handler 1440`, `direct 1446`,
`total 3097` with the receipt hash above. The slot dump prints
`osal_snd_msg`, `osal_snd_sync_msg`, `osal_valloc_msg_wait` and
`osal_free_msg`, each with relocation type 2 and addend 0.

## Standalone check (`standalone_e1902.py`)

The snippet replays `0x4082` from the original dispatcher to the
`osal_valloc_msg_wait` stop and checks the forwarded record. It then
enters the original setter directly for the return, logger and
completion-FAILED exits.

```python
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from sys import argv
import unicorn as u
from unicorn import arm_const as a

img = Path(argv[1]).read_bytes()
assert sha256(img).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base, msg, stack, ret = 0x635c6000, 0x10000010, 0x10001000, 0x10004000
osal_alloc, logger = 0x635dd4ac, 0x6393ff0c
assert img[0x63f8683e + 6 * 0x82 - base:][:6] == bytes.fromhex("824000000101")

def run(entry, payload, log, comp=0):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    code = (0x637b1000, 0x638ec000, 0x63ab8000, 0x63bdb000, 0x63bdf000, 0x63be0000, 0x63d38000,
            0x63dc4000, 0x63f86000, 0x63f87000, 0x64577000, 0x645a2000, 0x645a6000)
    for page in code:
        vm.mem_map(page, 0x1000)
        vm.mem_write(page, img[page - base:page - base + 0x1000])
    for page in (0x64333000, 0x64407000, 0x64408000, 0x64487000, 0x10000000):
        vm.mem_map(page, 0x1000)
    vm.mem_map(stack, 0x3000)
    vm.mem_write(msg - 4, pack("<I", 0x11223344) + payload)
    vm.mem_write(0x643334e8 + 0x32, bytes([log]))
    vm.mem_write(0x64407adc + 0xc, pack("<I", comp))
    vm.mem_write(0x64577af8 + 9, b"\0")
    vm.reg_write(a.UC_ARM_REG_R0, msg)
    vm.reg_write(a.UC_ARM_REG_R1, 0x131313)
    vm.reg_write(a.UC_ARM_REG_SP, stack + 0x2000)
    vm.reg_write(a.UC_ARM_REG_LR, ret | 1)
    try:
        vm.emu_start(entry | 1, 0, count=2000)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    pc = vm.reg_read(a.UC_ARM_REG_PC)
    regs = [vm.reg_read(r) for r in (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)]
    word = unpack("<I", bytes(vm.mem_read(0x64408150, 4)))[0]
    return pc, regs, word, vm

payload = bytearray(range(64))
payload[2:4] = pack("<H", 0x4082)
payload[8] = 0x80
# 1. Original dispatcher, policy 1/1: forward record, then liro.ko osal_valloc_msg_wait.
pc, regs, word, vm = run(0x63be0cd4, payload, 0)
assert pc == osal_alloc and regs[0] == 0x8f013a and regs[2] == 0x3d and word == 0
record = bytes(vm.mem_read(regs[1] - 0x84, 0x1d))
assert record[0] == 8 and record[1:7] == payload[4:8] + pack("<H", 0x4082)
assert record[9:13] == pack("<I", 0x11223344) and record[13:29] == payload[8:24]
# 2. Direct setter entry: store, then return or logger.
pc, regs, word, vm = run(0x63be03c0, payload, 0)
assert pc == ret and regs[0] == 1 and word == 0x80
assert unpack("<I", bytes(vm.mem_read(0x64407ae8, 4)))[0] == 0x63bdd2f5
pc, regs, word, vm = run(0x63be03c0, payload, 1)
assert pc == logger and regs[:2] == [0x63f85039, 0x80] and word == 0x80
pc, regs, word, vm = run(0x63be03c0, payload, 0, comp=1)
assert pc == logger and regs[:3] == [0x63f84e11, 0x4082, 0x07060504]
print("0x4082: policy 1/1 forward stops at osal_valloc_msg_wait; setter store, return and loggers verified")
```

## Descriptor slot names (`liroslots.py`)

This reads only ELF section headers, `.symtab`, `.rel.init.data` and the
`.init.data` addends of the supplied `liro.ko`. It needs no third-party module.

```python
import sys, struct
b=open(sys.argv[1],'rb').read()
shoff,=struct.unpack_from('<I',b,0x20); shentsize,shnum,shstrndx=struct.unpack_from('<HHH',b,0x2e)
secs=[struct.unpack_from('<10I',b,shoff+i*shentsize) for i in range(shnum)]
def nm(strsec,o):
    s=secs[strsec][4]+o; return b[s:b.index(b'\0',s)].decode()
names=[nm(shstrndx,s[0]) for s in secs]
idx={n:i for i,n in enumerate(names)}
sym=secs[idx['.symtab']]; strtab=sym[6]
def symbol(i):
    n,v,sz,info,oth,sh=struct.unpack_from('<IIIBBH',b,sym[4]+16*i)
    return nm(strtab,n),v,(names[sh] if sh<len(names) else sh)
rel=secs[idx['.rel.init.data']]
rels={}
for o in range(0,rel[5],8):
    off,info=struct.unpack_from('<II',b,rel[4]+o)
    rels[off]=(symbol(info>>8),info&0xff)
data=secs[idx['.init.data']]
print('.init.data size',hex(data[5]))
for slot in map(lambda x:int(x,16),sys.argv[2:]):
    off=slot-0x24
    addend,=struct.unpack_from('<I',b,data[4]+off)
    print(hex(slot),hex(off),rels.get(off),'addend',hex(addend))
```

## Assumptions

- The message, header word, settings, completion record, log-control
  bytes, getter byte `0x64487059`, flag page and channel word
  `0x643306a0` (whose address is passed but never read) are constructed fixtures. They are not runtime captures.
- The policy 1/1 checker and setter cohorts enter those functions directly
  with the register ABI the dispatcher uses (r0=message, r1=record marker for
  the checker). The dispatcher instructions after the forward call
  (`0x63be0d34..0x63be0dcc`) are the same instructions the 1/0 direct
  cohort executes. They were not executed after a forward, because that
  would need an injected OSAL return.
- The two stack bytes in the forwarded record were `0xa5` (the pre-filled
  stack). The code does not write them, so their runtime value is unspecified.

## Failures during the run

Three harness errors were fixed before the final receipt. None of them
was a firmware stop. (1) The first `memcpy` window ended at `0x63ab8200`;
the original word-aligned copy loop reached `0x63ab826c`, a code-boundary
stop. The window now ends at `0x63ab82d8`, just after its last return.
(2) The expected call list omitted the dispatcher entry itself and the
`memcpy` inside `0x63d38df8`. (3) The completion-gate cases of the direct
cohort lacked the `0x408c` guard words in the oracle's fixture map (a
Python `KeyError`). The fixture values were absent, which means zero, as in
the emulated memory.

## Not established

- The OSAL allocation and send services, their blocking behaviour and the
  receivers of objects `0x8f013a`, `0x302d9` and `0x60197`.
- What the forwarded type-8 record, the `0x8306` CAPCON message and the FC
  tracking message cause on the receiving side.
- Whether runtime state ever reaches the `0x408c` release branch (the meaning
  of `u32@0x64407ccc`, `u32@0x64407d30` and `u8@0x64487059` is open).
- Consumers of the stored settings and of the completion record at
  `0x64407adc` (callbacks `0x63bddbbd`, `0x63bdf295`, `0x63bdd2f5`,
  `0x63bdce71`), and the role of flags `0x644d0eba`/`0x644d0ebb`.
- Wire-level LIRO message framing beyond the private header word.

## Next boundary

All six rows wait on the same thing: an evidence-backed contract for
`osal_valloc_msg_wait` and `osal_snd_msg` (the liro.ko imports behind
descriptor slots +0x1f0 and +0x1d4), or a run that captures the forward
on a real device. With such a contract, the four policy 1/1 rows need only
the forward step added to the direct contracts above. `0x408c` and `0x40a6`
then also need their message sends to objects `0x302d9` and `0x60197`
replayed through allocation and send.

## Full replay (`lever2_replay.py`)

```python
"""E1902 original-code replay of six LIRO setting commands.

Rows 0x4052, 0x4053, 0x4082 and 0x408e have policy byte +5 = 1; rows 0x408c
and 0x40a6 have policy 1/0 but one state-gated branch that sends an RTOS
message.  Every run uses original Thumb/ARM bytes from the supplied image,
a private 64-byte message, a private message header word, a private stack and
zero-initialised fixture pages.  No service return is injected: execution
stops at the common logger 0x6393ff0c, at the liro.ko OSAL service wrappers
0x635dd4ac / 0x635dd3e8, or at the caller sentinel.
"""
import hashlib
import json
from argparse import ArgumentParser
from pathlib import Path
from struct import pack, unpack_from

import capstone
from unicorn import (UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ,
                     UC_HOOK_MEM_WRITE, UC_MEM_FETCH_UNMAPPED, UC_MEM_READ, UC_MODE_THUMB,
                     UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError)
from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                               UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP)

SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, TABLE, POLICY = 0x635C6000, 0x645773C8, 0x63F8683E
DISPATCH, LOGGER = 0x63BE0CD4, 0x6393FF0C
BOUNDS = {LOGGER: "logger", 0x635DD4AC: "osal_valloc_msg_wait", 0x635DD3E8: "osal_snd_msg"}
CTX, LOG_CTRL, TASK, EVENT_BYTE = 0x64407C40, 0x643334E8, 0x64408588, 0x6448703C
COMP, QUEUE, SAMPLE, FLAGS, HOLD = 0x64407ADC, 0x6440858C, 0x644D1358, 0x644D0EB9, 0x64487059
CHANNEL_WORD = 0x643306A0
MSG, STACK, RETURN, FILL = 0x10000010, 0x10001000, 0x10004000, 0xA5
TS = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
AS = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
BANNED = {"svc", "smc", "hvc", "bkpt", "wfi", "wfe", "udf", "mcr", "mrc", "msr", "mrs", "cpsid", "cpsie"}

# Code windows (function body plus literal pool).  Name -> (lo, hi).
COMMON = {
    "dispatch": (0x63BE0CD4, 0x63BE0DF8), "lookup": (0x63BDB174, 0x63BDB1A8),
    "post": (0x63BE06E0, 0x63BE0710), "event": (0x637B16C0, 0x637B16D0),
    "settings": (0x63BE0C7C, 0x63BE0C88), "forward": (0x63D38394, 0x63D3839C),
    "forward-record": (0x63D38DF8, 0x63D38E3C), "notify": (0x638EC1B8, 0x638EC258),
    "memcpy": (0x63AB8098, 0x63AB82D8), "memset": (0x63AB877C, 0x63AB88C0),
}
LOCAL = {
    "header": (0x63DC41E0, 0x63DC41E6), "complete": (0x63BDFCE0, 0x63BDFD40),
    "flag-helper": (0x63BD65AC, 0x63BD65C0), "hold-getter": (0x637B394C, 0x637B3958),
    "capcon-send": (0x638EA4CC, 0x638EA500), "channel": (0x638EA6D0, 0x638EA6E4),
    "send-channel": (0x638ECD4C, 0x638ECDB4), "trace": (0x63D38D34, 0x63D38D58),
    "fc-tracking": (0x63B137FC, 0x63B13848), "fc-alloc": (0x63B1CE9C, 0x63B1CEE0),
    "osal-alloc": (0x6394141C, 0x6394142E),
}
ROWS = {  # id: checker fields (cur addr, cur width, cur signed, req off, req width, fmt, name, tail)
    0x4052: [(CTX + 0x678, 4, 0x8, 1, 0x63F7EC4D, 0x63F8652C, True)],
    0x4053: [(CTX + 0x420, 2, 0x8, 2, 0x63F7EAA8, 0x63F85FB5, False),
             (CTX + 0x422, 2, 0xA, 2, 0x63F7EAE7, 0x63F85FB5, True)],
    0x4082: [(CTX + 0x510, 4, 0x8, 1, 0x63F7FEED, 0x63F85CD8, True)],
    0x408C: [(CTX + 0x528, 4, 0x8, 1, 0x63F800F3, 0x63F86318, True)],
    0x408E: [],
    0x40A6: [(CTX + 0x7C1, 1, 0x8, 1, 0x63F8076F, 0x63F85F56, True)],
}
FIELD_TEXT = {0x63F7EC4D: "custom_wb_req_data_ch", 0x63F7EAA8: "us_SpotMeterFocusX",
              0x63F7EAE7: "us_SpotMeterFocusY", 0x63F7FEED: "focus_zoom_caution_req",
              0x63F800F3: "focus_hold_mode", 0x63F8076F: "object_tracking_mode",
              0x63F8652C: "CheckSetReqCustomWBData", 0x63F85FB5: "CheckSetSpotMeterFocus",
              0x63F85CD8: "CheckSetFocusZoomCautionReq", 0x63F86318: "CheckSetFocusHoldMode",
              0x63F85F56: "CheckSetObjectTrackingMode"}
HANDLER_FMT = {0x4052: (0x63F85017, "SET_REQ_CUSTOM_WB_DATA"), 0x4053: (0x63F84F25, "SET_SPOT_METER_FOCUS"),
               0x4082: (0x63F85039, "SET_FOCUS_ZOOM_CAUTION_REQ"), 0x408E: (0x63F850EC, "SET_EZOOM_RESET_REQ"),
               0x408C: (0x63F84C6C, "FOCUS_HOLD_MODE"), 0x40A6: (0x63F84D03, "SET_object_tracking_mode")}
CALLBACK = {0x4052: 0x63BDDBBD, 0x4053: 0x63BDF295, 0x4082: 0x63BDD2F5, 0x408E: 0x63BDCE71}
FAILED_FMT, QUEUE_FMT = 0x63F84E11, 0x63F84DD8
DATA_RO = [(TABLE, TABLE + 16 * 285), (POLICY, POLICY + 6 * 315), (0x645A2630, 0x645A2634),
           (0x645A6BE0, 0x645A6BE4), (0x645A5F88, 0x645A5F8C)]


def cstring(image, va):
    off = va - BASE
    return image[off:image.index(b"\0", off)].decode("ascii")


def rows(image):
    out = {}
    for i in range(285):
        row = unpack_from("<4I", image, TABLE + 16 * i - BASE)
        out[row[0]] = (i, row)
    return out


def replay(image, cid, entry, r1, payload, header, state, log, post, task, marker, limit=4000):
    index, row = ROWS_BY_ID[cid]
    windows = dict(COMMON, **LOCAL, handler=(row[1] & ~1, (row[1] & ~1) + 0x100),
                   checker=(row[3] & ~1, (row[3] & ~1) + 0x60))
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    pages = {}

    def page_range(lo, hi, perm, source):
        for page in range(lo & ~0xFFF, (hi + 0xFFF) & ~0xFFF, 0x1000):
            if page in pages:
                assert pages[page] == perm, hex(page)
                continue
            pages[page] = perm
            vm.mem_map(page, 0x1000, perm)
            if source:
                vm.mem_write(page, image[page - BASE:page - BASE + 0x1000])

    for lo, hi in windows.values():
        page_range(lo, hi, UC_PROT_READ | UC_PROT_EXEC, True)
    rw = UC_PROT_READ | UC_PROT_WRITE
    page_range(TABLE, TABLE + 16 * 285, rw, True)
    for lo, hi in DATA_RO[1:]:
        page_range(lo, hi, UC_PROT_READ, True)
    for lo, hi in ((LOG_CTRL, LOG_CTRL + 0xE1), (CTX - 0x1000, CTX + 0x1000), (FLAGS, SAMPLE + 1),
                   (EVENT_BYTE, HOLD + 1), (MSG - 0x10, MSG + 64), (STACK, STACK + 0x3000)):
        page_range(lo, hi, rw, False)
    page_range(CHANNEL_WORD, CHANNEL_WORD + 4, UC_PROT_READ, False)
    vm.mem_write(STACK, bytes([FILL]) * 0x3000)
    vm.mem_write(MSG - 4, pack("<I", header) + bytes(payload))
    vm.mem_write(TABLE + 16 * index + 9, bytes([marker]))
    vm.mem_write(LOG_CTRL + 0x32, bytes([log]))
    vm.mem_write(LOG_CTRL + 0xE0, bytes([post]))
    vm.mem_write(CHANNEL_WORD, pack("<I", 0x13572468))
    for addr, width, value in state:
        vm.mem_write(addr, value.to_bytes(width, "little"))
    vm.reg_write(UC_ARM_REG_R0, MSG)
    vm.reg_write(UC_ARM_REG_R1, r1)
    vm.reg_write(UC_ARM_REG_SP, STACK + 0x2000)
    vm.reg_write(UC_ARM_REG_LR, RETURN | 1)
    ev = {"cid": hex(cid), "entry": hex(entry), "input": [bytes(payload).hex(), hex(header), state, log,
                                                         post, hex(task), marker],
          "calls": [], "reads": [], "stores": []}
    starts = {lo: name for name, (lo, _) in windows.items()}
    allowed_reads = [(lo, hi) for lo, hi in windows.values()] + DATA_RO + [
        (MSG - 4, MSG + 64), (LOG_CTRL + 0x32, LOG_CTRL + 0x33), (LOG_CTRL + 0xE0, LOG_CTRL + 0xE1),
        (CTX - 0x1000, CTX + 0x1000), (SAMPLE, SAMPLE + 1), (HOLD, HOLD + 1), (CHANNEL_WORD, CHANNEL_WORD + 4)]
    allowed_writes = [(CTX - 0x1000, CTX + 0x1000), (TABLE + 16 * index + 9, TABLE + 16 * index + 10),
                      (EVENT_BYTE, EVENT_BYTE + 1), (FLAGS, FLAGS + 0x40), (SAMPLE, SAMPLE + 1)]

    def owner(pc):
        return next((n for n, (lo, hi) in windows.items() if lo <= pc < hi), "?")

    def regs():
        return [vm.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]

    def stop(why, addr):
        sp = vm.reg_read(UC_ARM_REG_SP)
        ev["stop"] = [why, addr, regs(), sp, bytes(vm.mem_read(sp, 0x100)).hex()]
        vm.emu_stop()

    def code(_, addr, size, __):
        if "stop" in ev:
            return
        if addr in BOUNDS:
            return stop(BOUNDS[addr], addr)
        if addr == RETURN:
            return stop("returned", addr)
        if addr in starts:
            ev["calls"].append([starts[addr], addr, regs()])
        if not any(lo <= addr and addr + size <= hi for lo, hi in windows.values()):
            return stop("code-boundary", addr)
        thumb = vm.reg_read(UC_ARM_REG_CPSR) & 0x20
        if not (windows["lookup"][0] <= addr < windows["lookup"][1]):
            ins = next((thumb and TS or AS).disasm(image[addr - BASE:addr - BASE + size], addr), None)
            if ins is None or ins.mnemonic in BANNED:
                stop("unsupported-instruction", addr)

    def memory(_, access, addr, size, value, __):
        end = addr + size
        if STACK <= addr and end <= STACK + 0x3000:
            return
        pc = vm.reg_read(UC_ARM_REG_PC)
        if access == UC_MEM_READ:
            if any(lo <= addr and end <= hi for lo, hi in allowed_reads):
                if MSG - 4 <= addr < MSG + 64 or CTX - 0x1000 <= addr < CTX + 0x1000 or addr in (SAMPLE, HOLD):
                    ev["reads"].append([owner(pc), addr, size])
                return
        elif any(lo <= addr and end <= hi for lo, hi in allowed_writes) or (addr, size) == (TASK, 4):
            ev["stores"].append([owner(pc), pc, addr, size, value & ((1 << (8 * size)) - 1)])
            return
        stop("memory-boundary", addr)

    def invalid(_, access, addr, size, value, __):
        if "stop" not in ev:
            name = BOUNDS.get(addr & ~1, "returned" if addr & ~1 == RETURN else "unmapped")
            stop(name if access == UC_MEM_FETCH_UNMAPPED else "unmapped-access", addr)
        return False

    vm.hook_add(UC_HOOK_CODE, code)
    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, memory)
    vm.hook_add(UC_HOOK_MEM_INVALID, invalid)
    try:
        vm.emu_start(entry | 1, 0, count=limit)
    except UcError as exc:
        if "stop" not in ev:
            stop(str(exc), vm.reg_read(UC_ARM_REG_PC))
    if "stop" not in ev:
        stop("limit", vm.reg_read(UC_ARM_REG_PC))
    return ev


# ---------------------------------------------------------------- oracles
def le(p, off, width):
    return int.from_bytes(p[off:off + width], "little")


def checker_oracle(cid, p, mem, marker):
    """Return None when the checker returns, else the expected logger r0..r3."""
    if marker != 1:
        return None
    for addr, cw, ro, rw, fmt, name, _ in ROWS[cid]:
        cur, req = mem.get(addr, 0) & ((1 << 8 * cw) - 1), le(p, ro, rw)
        if cur != req:
            return [fmt, name, cur, req]
    return None


def complete_oracle(cid, p, header, mem, cb):
    """0x63bdfce0: (stores, logger regs or None, returns)."""
    cmd, w4 = le(p, 2, 2), le(p, 4, 4)
    if mem.get(COMP + 0xC, 0):
        return [], [FAILED_FMT, cmd, w4, mem.get(COMP + 2, 0) & 0xFFFF]
    stores = [(COMP + 8, 4, header), (COMP + 0xC, 4, cb), (COMP, 1, 1), (COMP + 2, 2, cmd), (COMP + 4, 4, w4)]
    if mem.get(QUEUE + 0xC, 0):
        return stores, [QUEUE_FMT, cmd, w4, mem.get(QUEUE + 2, 0) & 0xFFFF]
    return stores, None


def handler_oracle(cid, p, header, mem, log):
    """Expected (handler stores, stop kind, logger regs / boundary regs)."""
    fmt = HANDLER_FMT[cid][0]
    s = []
    if cid == 0x4052:
        s = [(CTX + 0x67C, 1, 1), (CTX + 0x67D, 1, mem.get(SAMPLE, 0)), (CTX + 0x678, 4, p[8])]
        lg = [fmt, 1, p[8]]
    elif cid == 0x4053:
        x, y = le(p, 8, 2), le(p, 10, 2)
        s = [(CTX + 0x41C, 4, le(p, 4, 4)), (CTX + 0x4A4, 4, 3), (CTX + 0x420, 2, x), (CTX + 0x4A8, 2, x),
             (CTX + 0x422, 2, y), (CTX + 0x4AA, 2, y), (CTX + 0x418, 1, (mem.get(CTX + 0x418, 0) + 1) & 0xFF)]
        lg = [fmt, x, y]
    elif cid == 0x4082:
        s, lg = [(CTX + 0x510, 4, p[8])], [fmt, p[8]]
    elif cid == 0x408E:
        s, lg = [(CTX + 0x759, 1, 1)], [fmt, 1]
    elif cid == 0x408C:
        gate = (not mem.get(CTX + 0x8C, 0) and not mem.get(CTX + 0xF0, 0) and mem.get(HOLD, 0)
                and mem.get(CTX + 0x528, 0) == 1 and p[8] == 0)
        if gate:
            return [], "capcon", None
        s, lg = [(CTX + 0x528, 4, p[8])], [fmt, p[8]]
    elif cid == 0x40A6:
        s = [(CTX + 0x7C1, 1, p[8])]
        if p[8] == 2:
            return s, "fc", None
        lg = [fmt, p[8]]
    if log & 1:
        return s, "logger", lg
    if cid in CALLBACK:
        cs, clog = complete_oracle(cid, p, header, mem, CALLBACK[cid])
        if clog:
            return s + cs, "logger", clog
        s = s + cs
        if cid == 0x4052:
            s.append((SAMPLE, 1, (mem.get(SAMPLE, 0) + 1) & 0xFF))
        if cid == 0x4053:
            s += [(FLAGS + 2, 1, 1), (FLAGS + 1, 1, 1)]
    return s, "returned", None


def payload_for(cid, v, salt=0):
    p = bytearray((v + 29 * i + salt) & 0xFF for i in range(64))
    p[2:4] = pack("<H", cid)
    p[8] = v
    return p


def check_stores(ev, phases, expected):
    got = [(a, w, x) for ph, pc, a, w, x in ev["stores"] if ph in phases]
    assert got == expected, (ev["cid"], got, expected, ev["stop"][:3])


def regs_match(ev, want):
    got = ev["stop"][2][:len(want)]
    assert got == want, (ev["cid"], [hex(x) for x in got], [hex(x) for x in want])


# ---------------------------------------------------------------- cohorts
def forward_cohort(image, receipt):
    """Dispatcher entry: policy +5 or log-control bit 4 forces 0x63d38394."""
    n = 0
    for cid in ROWS:
        index, row = ROWS_BY_ID[cid]
        pol = image[POLICY + 6 * (cid - 0x4000) - BASE:][:6]
        assert pol[:2] == pack("<H", cid) and pol[4] == 1
        for log in (0x00, 0x01, 0x10, 0x11, 0xEF, 0xFF):
            for v, header in ((0, 0x11223344), (0x80, 0xFFFFFFFF), (0xFF, 0)):
                p = payload_for(cid, v)
                ev = replay(image, cid, DISPATCH, 0x131313, p, header, [], log, 1, 0x131313, 1)
                forwarded = pol[5] == 1 or log & 0x10
                if not forwarded:
                    assert [c[0] for c in ev["calls"][:3]] == ["dispatch", "lookup", "checker"], ev["calls"]
                    continue
                why, addr, r, sp, stackhex = ev["stop"]
                assert why == "osal_valloc_msg_wait", ev["stop"][:3]
                names = [c[0] for c in ev["calls"]]
                assert names == ["dispatch", "lookup", "forward", "forward-record", "memcpy", "notify", "memcpy"], names
                assert ev["calls"][2][2][0] == MSG and ev["calls"][4][2][2] == 0x10
                assert r[0] == 0x8F013A and r[2] == 0x1C + 0x21 and r[3] == 0, [hex(x) for x in r]
                stack = bytes.fromhex(stackhex)
                buf = stack[r[1] - 0x84 - sp:][:0x1D]
                want = bytes([8]) + p[4:8] + pack("<H", cid)
                assert buf[:7] == want and buf[9:13] == pack("<I", header) and buf[13:29] == p[8:24], buf.hex()
                assert buf[7:9] == bytes([FILL, FILL]), buf.hex()
                check_stores(ev, {"dispatch"}, [(TASK, 4, 0x131313)])
                assert [s for s in ev["stores"] if s[0] != "dispatch"] == []
                assert not [x for x in ev["reads"] if x[0] in ("checker", "handler")]
                n += 1
                receipt.append(ev)
    return n


def checker_cohort(image, receipt):
    """Direct checker entry for policy 1/1 rows (r0=message, r1=marker)."""
    n = 0
    for cid in (0x4052, 0x4053, 0x4082, 0x408E):
        index, row = ROWS_BY_ID[cid]
        entry = row[3] & ~1
        fields = ROWS[cid]
        cases = []
        for marker in (0, 1, 2, 0xFF):
            cases.append((marker, payload_for(cid, 0), {}))
        for addr, cw, ro, rw, fmt, name, tail in fields:
            for cur, req in ((0, 0), (1, 1), (0x7F, 0x7F), (0x80, 0x80), (0xFF, 0xFF), (0, 1), (2, 1),
                             (0x7F, 0x80), (0x80, 0x7F), (0xFF, 0), (0x100, 0), (0x80000078, 0x78),
                             (0x8000, 0x8000), (0xFFFF, 0xFFFF), (0x7FFF, 0x8000)):
                if rw == 1 and req > 0xFF:
                    continue
                if cw == 2 and cur > 0xFFFF:
                    continue
                p = payload_for(cid, 0)
                for a2, cw2, ro2, rw2, *_ in fields:   # make the other field equal
                    p[ro2:ro2 + rw2] = (0).to_bytes(rw2, "little")
                p[ro:ro + rw] = req.to_bytes(rw, "little")
                for marker in (0, 1):
                    cases.append((marker, p, {addr: cur}))
        if cid == 0x4053:   # X and Y both mismatch: the non-tail X logger is reached first
            p = payload_for(cid, 0)
            p[8:12] = pack("<HH", 0x1234, 0x5678)
            cases.append((1, p, {CTX + 0x420: 0x8000, CTX + 0x422: 0xFFFF}))
        for marker, p, mem in cases:
            widths = {f[0]: f[1] for f in fields}
            state = [(a, widths[a], v) for a, v in mem.items()]
            ev = replay(image, cid, entry, marker, p, 0x5A5A5A5A, state, 0, 0, 0, 0)
            want = checker_oracle(cid, p, mem, marker)
            why = ev["stop"][0]
            if want is None:
                assert why == "returned", ev["stop"][:3]
            else:
                assert why == "logger", ev["stop"][:3]
                regs_match(ev, want)
                for x in want[:2]:
                    assert FIELD_TEXT[x] in cstring(image, x)
            assert ev["stores"] == []
            reads = [x for x in ev["reads"] if x[0] == "checker"]
            if marker != 1 or not fields:
                assert reads == [], reads
            n += 1
            receipt.append(ev)
        if not fields:
            ins = next(TS.disasm(image[entry - BASE:entry - BASE + 2], entry))
            assert (ins.mnemonic, ins.op_str) == ("bx", "lr")
    return n


def handler_cohort(image, receipt):
    """Direct handler entry for policy 1/1 rows (r0=message)."""
    n = 0
    for cid in (0x4052, 0x4053, 0x4082, 0x408E):
        index, row = ROWS_BY_ID[cid]
        entry = row[1] & ~1
        for v in (0, 1, 2, 0x7F, 0x80, 0xFF):
            for old in (0, 0x7F, 0xFF):
                for log in (0, 1, 0x10, 0xFE):
                    for comp, queue in ((0, 0), (0, 1), (1, 0), (0x80000000, 0), (0, 0x80000000)):
                        p = payload_for(cid, v, old)
                        if cid == 0x4053:
                            p[10] = old
                        header = 0xC0DE0000 | v << 8 | old
                        mem = {SAMPLE: old, CTX + 0x418: old, COMP + 0xC: comp, QUEUE + 0xC: queue,
                               COMP + 2: 0xBEEF, QUEUE + 2: 0x1234, COMP + 4: 0xAAAA5555, QUEUE + 4: 0x0BADF00D}
                        widths = {SAMPLE: 1, CTX + 0x418: 1, COMP + 2: 2, QUEUE + 2: 2}
                        state = [(a, widths.get(a, 4), x) for a, x in mem.items()]
                        ev = replay(image, cid, entry, 0, p, header, state, log, 0, 0, 0)
                        stores, kind, lg = handler_oracle(cid, p, header, mem, log)
                        why = ev["stop"][0]
                        assert why == kind, (hex(cid), ev["stop"][:3], kind)
                        check_stores(ev, {"handler", "complete", "flag-helper", "header"}, stores)
                        if lg:
                            regs_match(ev, lg)
                            if lg[0] in (FAILED_FMT, QUEUE_FMT):
                                sp, stack = ev["stop"][3], bytes.fromhex(ev["stop"][4])
                                want4 = mem[QUEUE + 4] if lg[0] == QUEUE_FMT else mem[COMP + 4]
                                assert unpack_from("<I", stack, 0)[0] == want4
                                assert ("QUEUEING" if lg[0] == QUEUE_FMT else "FAILED") in cstring(image, lg[0])
                            else:
                                assert HANDLER_FMT[cid][1] in cstring(image, lg[0])
                        else:
                            assert ev["stop"][2][0] == 1
                        n += 1
                        receipt.append(ev)
    return n


def direct_cohort(image, receipt):
    """Original dispatcher with policy 1/0 rows 0x408c and 0x40a6, log bit 4 clear."""
    n = 0
    cases = []
    for p8 in (0, 1, 2, 0x7F, 0x80, 0xFF):
        for old in (0, 1, 2, 0x80000001):
            for hold in (0, 1, 0xFF):
                for c8c, cf0 in ((0, 0), (0x80000000, 0), (0, 0x80000000)):
                    for log in (0, 1, 0xEF):
                        for marker in (0, 1):
                            mem = {CTX + 0x528: old, HOLD: hold, CTX + 0x8C: c8c, CTX + 0xF0: cf0}
                            cases.append((0x408C, p8, mem, log, marker, 1, 0x131313))
    for p8 in (0, 1, 2, 3, 0x7F, 0x80, 0xFF):
        for old in (0, 2, 0xFF):
            for log in (0, 1, 0xEF):
                for marker in (0, 1):
                    cases.append((0x40A6, p8, {CTX + 0x7C1: old}, log, marker, 1, 0x131313))
    for cid, p8, mem0 in ((0x408C, 3, {CTX + 0x528: 3}), (0x40A6, 1, {CTX + 0x7C1: 1})):
        for post, task in ((0, 0x131313), (1, 0x131313), (1, 0xBF0274), (0xFF, 0)):
            for marker in (0, 1, 2):
                cases.append((cid, p8, dict(mem0), 0, marker, post, task))
    widths = {CTX + 0x528: 4, HOLD: 1, CTX + 0x8C: 4, CTX + 0xF0: 4, CTX + 0x7C1: 1}
    for cid, p8, mem, log, marker, post, task in cases:
        index, row = ROWS_BY_ID[cid]
        p = payload_for(cid, p8)
        header = 0x0F0F0000 | p8
        state = [(a, widths[a], x) for a, x in mem.items()]
        ev = replay(image, cid, DISPATCH, task, p, header, state, log, post, task, marker)
        why, addr, r, sp, stackhex = ev["stop"]
        assert [c[0] for c in ev["calls"][:2]] == ["dispatch", "lookup"] and ev["calls"][2][:2] == ["checker", row[3] & ~1]
        assert ev["calls"][2][2][:2] == [MSG, marker]
        chk = checker_oracle(cid, p, mem, marker)
        handler_stores = [(a, w, x) for ph, pc, a, w, x in ev["stores"] if ph == "handler"]
        dispatch_stores = [(a, w, x) for ph, pc, a, w, x in ev["stores"] if ph in ("dispatch", "post", "event")]
        assert dispatch_stores[0] == (TASK, 4, task)
        if chk:
            assert why == "logger" and len([c for c in ev["calls"] if c[0] == "handler"]) == 0
            regs_match(ev, chk)
            assert not handler_stores and dispatch_stores == [(TASK, 4, task)]
            n += 1
            receipt.append(ev)
            continue
        stores, kind, lg = handler_oracle(cid, p, header, mem, log)
        assert handler_stores == stores, (hex(cid), handler_stores, stores)
        if kind == "capcon":
            names = [c[0] for c in ev["calls"]]
            assert names[names.index("handler"):] == ["handler", "hold-getter", "capcon-send", "memset",
                                                       "channel", "send-channel", "trace", "notify",
                                                       "memcpy"], names
            cap = next(c for c in ev["calls"] if c[0] == "capcon-send")
            assert cap[2][0] == 0
            assert why == "osal_valloc_msg_wait" and r[0] == 0x8F013A and r[2] == 0x24 + 0x21 and r[3] == 0
            stack = bytes.fromhex(stackhex)
            buf = stack[r[1] - 0x84 - sp:][:0x25]
            msg = bytearray(32)
            msg[4:8] = pack("<I", 0x8306)
            assert buf == bytes([0]) + pack("<I", 0x302D9) + bytes(msg), buf.hex()
            assert dispatch_stores == [(TASK, 4, task)]
        elif kind == "fc":
            names = [c[0] for c in ev["calls"]]
            assert names[names.index("handler"):] == ["handler", "fc-tracking", "fc-alloc", "osal-alloc"], names
            track = next(c for c in ev["calls"] if c[0] == "fc-tracking")
            rec = track[2][0]
            stack = bytes.fromhex(stackhex)
            assert stack[rec - sp] == 1 and unpack_from("<I", stack, rec - sp + 4)[0] == 1
            assert why == "osal_valloc_msg_wait" and r[0] == 0x60197 and r[2] == 0xC and r[3] == 0
            assert dispatch_stores == [(TASK, 4, task)]
        elif kind == "logger":
            assert why == "logger"
            regs_match(ev, lg)
            assert HANDLER_FMT[cid][1] in cstring(image, lg[0])
            assert dispatch_stores == [(TASK, 4, task)]
        else:
            assert why == "returned" and r[0] == 1, ev["stop"][:3]
            normal = [(TASK, 4, task)]
            if post and task != 0xBF0274:
                normal.append((TABLE + 16 * index + 9, 1, 0))
            if row[2] & 0xFF == 0:
                normal.append((EVENT_BYTE, 1, 1))
            assert dispatch_stores == normal, (dispatch_stores, normal)
            if cid == 0x408C:
                gets = [c for c in ev["calls"] if c[0] == "hold-getter"]
                expect_get = not mem.get(CTX + 0x8C, 0) and not mem.get(CTX + 0xF0, 0)
                assert bool(gets) == expect_get
        n += 1
        receipt.append(ev)
    return n


ROWS_BY_ID = {}


def main():
    ap = ArgumentParser()
    ap.add_argument("--image", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    image = a.image.read_bytes()
    assert hashlib.sha256(image).hexdigest() == SHA and len(image) == 16674456
    ROWS_BY_ID.update(rows(image))
    for cid in ROWS:
        index, row = ROWS_BY_ID[cid]
        pol = image[POLICY + 6 * (cid - 0x4000) - BASE:][:6]
        print(hex(cid), "row", hex(TABLE + 16 * index), [hex(x) for x in row], "policy", pol.hex())
    receipt = {}
    counts = {}
    for name, fn in (("forward", forward_cohort), ("checker", checker_cohort),
                     ("handler", handler_cohort), ("direct", direct_cohort)):
        receipt[name] = []
        counts[name] = fn(image, receipt[name])
        print(name, counts[name], "cases")
    a.out.mkdir(parents=True, exist_ok=True)
    text = json.dumps(receipt, separators=(",", ":")) + "\n"
    (a.out / "receipt.json").write_text(text)
    print("total", sum(counts.values()), "receipt sha256", hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    main()
```

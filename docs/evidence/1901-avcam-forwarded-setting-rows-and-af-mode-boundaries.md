# E1901 - Forwarded setting rows and the AF Mode setter boundary

2026-11-29. The pinned input is ILCE-6400 2.00 av-cam.bin (16,674,456
bytes, SHA-256
90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e, ORIL
base 0x635c6000). Replays use original Thumb code with Python 3.14.5,
Unicorn 2.1.4 and Capstone 5.0.7. Messages, settings words, stacks and
the few global bytes named below are constructed fixtures. Every callee
outside the declared original-code windows is an execution stop. No
service return is injected.

| Review slice | Command IDs |
| --- | --- |
| Still and movie format, capture mode | `0x4000`, `0x401b`, `0x4036` |
| Self timer, custom WB save, AF mode | `0x400f`, `0x4035`, `0x402a` |

## Short answer

None of the six rows meets the SPEC_READY standard of E1777. Their
shard states stay LOCATED. The replay makes each note more precise.

- Five rows (0x4000, 0x400f, 0x401b, 0x4035, 0x4036) have policy row
  bytes 1/1. For these rows the dispatcher at 0x63be0cd4 always calls
  0x63d38394 before the checker, whatever log-control bit 4 holds. That
  call stages a copy of the message and leaves the local code before the
  checker runs. E1777 withheld promotion from 0x400f and 0x4035 for the
  same reason. All 218 current SPEC_READY rows use policy 1/0.
- 0x402a AF Mode uses the direct 1/0 route. Its checker and setter are
  replayed through the original dispatcher, including return, task,
  marker and event stores. Two setter branches leave local code. Mode
  word 1 reaches 0x63d10184, and one mode-0 condition reaches the event
  sender 0x638ea4cc. E1777 kept 0x40a6 LOCATED for the same kind of
  request-dependent external call.

The replay checks 4,037 assertions. The counts are 169 for 0x4000, 217 for
0x400f, 167 for 0x401b, 3,170 for 0x402a, 157 for 0x4035 and 157 for
0x4036.

## Policy 1/1 route (observed)

The dispatcher reads policy byte +5. If it is nonzero, the dispatcher
calls 0x63d38394 with r0 = message. If it is zero, the call happens only
when bit 4 of byte 0x6433351a (log control +0x32) is set. 0x63d38394
loads the word at message-4, the header word before the 64-byte body, and
branches to 0x63d38df8. That routine stages these values on its stack:

- u32 message+4..7
- u16 command ID
- the header word
- 16 bytes from message+8, copied by the ARM-state routine 0x63ab8098

It then calls 0x638ec1b8(8, 0x1c, record). The replay stops at
0x63ab8098 with r0=sp+0x10, r1=message+8 and r2=0x10. The first three
staged values were verified for two header words and both bit-4 states.
The task word is saved before the route. No record +9 marker store
happens.

Static reading shows that 0x638ec1b8 calls 0x635dd4ac and 0x635dd3e8.
Both are indirect calls through an OS service table. E1825 infers that
they are osal_valloc_msg and osal_snd_msg. That mapping is an inference,
not a replay result.

## Per-command results

Message offsets are byte offsets into the 64-byte body. "Header" is the
word at message-4. A checker is entered with r0=message and r1=marker. Each
checker reads no settings word when the marker is 0, 2 or 0xff. When the
marker is 1, it compares settings words in the order listed. At the first
mismatch it calls 0x6393ff0c with r0=format, r1=name, r2=current word and
r3=request. This was verified for each field with request/current pairs
0/1, 1/0, 0x7f/0x80, 0x80/0x7f and 0xff/0. The pair 0x78/0x80000078
shows full-word comparison against a byte request. All-equal states
return for requests 0, 1, 2, 0x7f, 0x80 and 0xff.

| ID | Checker fields (current u32 / request) | Setter result |
| --- | --- | --- |
| 0x4000 Movie Format | 0x64407c64/+8, 0x64407c68/+9, 0x64407c70/+0xa, 0x64407c74/+0xd; name 0x63f866bd | Stores nothing, then stops at 0x63d3aaca with r0=u8 +9 and r1=u8@0x64493637 (read by leaf 0x6392c120). |
| 0x400f SET_SELF_TIMER | 0x64407ccc/+8; format 0x63f7d655, name 0x63f85bdc | Writes u32@0x64407ccc=u8 +8. Log bit 0 stops at the logger with r1=value. A nonzero value stops at 0x638ea49c. Zero builds a reply record {1, ID, +4..7, 0xf000} for 0x63dc4284. When header >> 16 is 0xbf or 0xdc, it returns 0 locally and the setter returns 1. Other headers stop at 0x63d3839c(record, 0xc, header). |
| 0x401b Capture Mode | 0x64407cd0/+8, 0x64407cc8/+9, 0x64407cd4/+0xa, 0x64407cb8/+0xb, 0x64407cc0/u32 +0xc..+0xf; name 0x63f863b8 | Stores nothing, then stops at 0x638a2f00 with r0=0 only when +8 is 0x19, otherwise r0=1. |
| 0x402a AF Mode | 0x64408170/+8, 0x644080c4/+8, 0x64408178/+9; name 0x63f86600 | See the next section. |
| 0x4035 SET_CUSTOM_WB_SAVE | 0x644082b0/+8; format 0x63f7e596, name 0x63f85f83 | Writes u8@0x644082ac=1 and u32@0x644082b0=u8 +8. Log bit 0 stops at the logger. Then local 0x63bdfce0 runs. If u32@0x64407ae8 is nonzero, it reaches the logger with (ID, +4..7, u16@0x64407ade, stack u32@0x64407ae0). Otherwise it writes u32@0x64407ae4=header, u32@0x64407ae8=0x63bde035, u8@0x64407adc=1, u16@0x64407ade=ID and u32@0x64407ae0=+4..7. Next, a nonzero u32@0x64408598 reaches the logger; otherwise the setter returns 1. |
| 0x4036 Still Format | 0x64407cb0/+9, 0x64407cb4/+0xa, 0x64407ca4/+8, 0x64407cbc/+0xb; name 0x63f86270 | Writes u32@0x64407cb0=+9, 0x64407cb4=+0xa and 0x64407ca4=+8. Log bit 0 stops at the logger. With log bit 0 clear it writes u32@0x64407cbc=+0xb and enters 0x63bdf5e8. That routine stops at 0x638df004 with r0=0x64407ca0, r1=stored +9, r2=stored +8, r3=u32@0x64407e2c and stack word u32@0x64408388. |

The 0x4000 checker has one extra behavior. With marker 1, if bit 4 of
log control +0xe0 is set, it first calls the logger with format
0x63f7d1bb. That call passes seven bytes read from 0x644d1351 in r1-r3
and the first four stack words. In the original code, a mismatch is
followed by calls to 0x638e8bd4(0x4000) and then 0x638e87a8. This was
found by static reading only. The logger stop comes first in the replay.

## 0x402a AF Mode setter

The setter first calls 0x638614a0, which is replayed in original code
with its leaves 0x638604f8 and 0x638a5a7c. Direct runs of the helper
check its r0 return for every word and byte combination below. The result
depends on the word at 0x6453964c:

| Word at 0x6453964c | Result |
| --- | --- |
| 0, 3, 0xffffffff | 0 |
| 2 | Uses the byte at 0x6448c7df, read through the original GOT word 0x645a4f1c. Bytes 1, 2 and 3 map to 2, 3 and 4 through the original table 0x63e18768. Other bytes give 1. |
| 1 | Stops at 0x63d10184. |

The event branch is taken when all of these hold:

- the mode result is 0
- u32@0x64407ccc is 0 (the self-timer word written by 0x400f)
- u32@0x64407d30 is 0
- request +8 differs from u32@0x644080c4
- request +8 is neither 0 nor 8

In that case the setter stops at 0x638ea4cc with r0=0, before any store.
Static reading shows that 0x638ea4cc builds a 32-byte record with word
+4 = 0x8306 and sends it through 0x638ecd4c. 0x638ecd4c uses the same
0x635dd4ac/0x635dd3e8 pair.

On every other tested path, the setter writes these values in order:

- u32@0x64408170 = +8
- u32@0x644080c4 = +8
- u32@0x64408178 = +9
- u8@0x64407e4a = 0

With log bit 0 set, it stops at the logger with r1=r2=+8. With the bit
clear, it returns r0=1. The test grid covered:

- 9 requests: 0, 1, 2, 7, 8, 9, 0x7f, 0x80 and 0xff
- 3 old-word relations: equal, different, and equal in the low byte only
- 3 gate states
- both log states
- every mode case

Twenty-seven full direct dispatches cover markers 0, 1 and 2, requests
0, 8 and 0x80, and three gate settings: post gate 0 with task 0x131313,
post gate 1 with task 0x131313, and post gate 1 with task 0xbf0274. Each returns r0=1 after the same
four setter stores. The record +9 marker is cleared only when the post
gate is set and the task is not 0xbf0274. The event byte 0x6448703c is
written with 1 because row flag +8 is 0.

## Commands

```sh
python route_check.py /path/to/av-cam.bin
python e1901_replay.py --image /path/to/av-cam.bin --out /tmp/e1901
```

The full replay prints `4037 assertions` and writes `receipt.json`.
Two runs produced identical receipts with SHA-256
`4b50463094a8598048023f33dbd358bb10ea9d80e5da8969533e295308124f48`.

## Standalone route check (`route_check.py`)

This snippet uses Unicorn 2.1.4. It runs only the original dispatcher,
lookup and forwarding code. It shows that the five policy 1/1 rows reach
the forwarding copy even with log-control bit 4 clear. 0x402a enters its
checker unless bit 4 is set.

```python
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn import arm_const as a

img = Path(argv[1]).read_bytes()
assert sha256(img).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base, table, policy, log_ctrl = 0x635c6000, 0x645773c8, 0x63f8683e, 0x643334e8
code = ((0x63be0cd4, 0x63be0df8), (0x63bdb174, 0x63bdb1a8), (0x63d38394, 0x63d3839c),
        (0x63d38df8, 0x63d38e3c))
msg, stack = 0x10000010, 0x10001000
rw = u.UC_PROT_READ | u.UC_PROT_WRITE

def route(cid, log):
    index = [unpack_from("<H", img, table + 16 * i - base)[0] for i in range(285)].index(cid)
    row = unpack_from("<4I", img, table + 16 * index - base)
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = sorted({p for lo, hi in code + ((table, table + 16 * 285), (policy, policy + 6 * 315),
                                           (0x645a2630, 0x645a6be4))
                    for p in range(lo & ~0xfff, hi + 0x100, 0x1000)})
    for p in pages:
        vm.mem_map(p, 0x1000, u.UC_PROT_ALL)
        vm.mem_write(p, img[p - base:p - base + 0x1000])
    for p in (log_ctrl & ~0xfff, 0x64408000, msg & ~0xfff, stack):
        vm.mem_map(p, 0x1000, rw)
    vm.mem_write(log_ctrl + 0x32, bytes([log]))
    vm.mem_write(table + 16 * index + 9, b"\x01")  # marker byte supplied to the checker
    body = bytes(range(0x40))
    vm.mem_write(msg - 4, pack("<I", 0x13572468))
    vm.mem_write(msg, body[:2] + pack("<H", cid) + body[4:])
    vm.reg_write(a.UC_ARM_REG_R0, msg)
    vm.reg_write(a.UC_ARM_REG_R1, 0x131313)
    vm.reg_write(a.UC_ARM_REG_SP, stack + 0x800)
    vm.reg_write(a.UC_ARM_REG_LR, 0x10002001)
    seen = []
    def hook(m, pc, size, _):
        if not any(lo <= pc < hi for lo, hi in code):
            seen.append(pc)
            m.emu_stop()
    vm.hook_add(u.UC_HOOK_CODE, hook)
    try:
        vm.emu_start(0x63be0cd5, 0, count=2000)
    except u.UcError:
        seen.append(vm.reg_read(a.UC_ARM_REG_PC))
    sp = vm.reg_read(a.UC_ARM_REG_SP)
    staged = bytes(vm.mem_read(sp + 4, 12))
    return seen[0], row[3] & ~1, staged, [vm.reg_read(r) for r in (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1,
                                                                   a.UC_ARM_REG_R2)], sp

for cid in (0x4000, 0x400f, 0x401b, 0x4035, 0x4036, 0x402a):
    pol = img[policy + 6 * (cid - 0x4000) - base:][:6]
    for log in (0x00, 0x10):
        stop, checker, staged, regs, sp = route(cid, log)
        if pol[5] or log & 0x10:
            assert stop == 0x63ab8098 and regs == [sp + 0x10, msg + 8, 0x10], hex(stop)
            assert staged[:4] == bytes(range(4, 8)) and staged[4:6] == pack("<H", cid)
            assert staged[8:] == pack("<I", 0x13572468)
        else:
            assert stop == checker and regs[:2] == [msg, 1]
        print(f"{cid:#06x} policy {pol[4]}/{pol[5]} log {log:#04x} -> {stop:#x}")
```

## Assumptions

- The constructed header word at message-4 stands in for the runtime
  sender word that the same code reads through 0x63dc41e0. Its runtime
  values are not established.
- The mode word 0x6453964c, the byte 0x6448c7df, the byte 0x64493637, the
  seven bytes at 0x644d1351 and all settings words are fixtures. No claim
  is made about their runtime initialization.
- A checker is entered directly with r0 and r1 as the dispatcher passes
  them, following the E0781 method. The dispatcher does not test the
  checker's return value. Static reading shows that r0 is overwritten
  before the setter call. Only the direct-route case (0x402a) runs a
  checker inside the dispatcher.

## Failures and corrections during the run

- The first route run reported an unmapped fetch at 0x63ab8098. The call
  there is `blx` into an ARM-state routine on an unmapped page. The
  harness now classifies an unmapped fetch outside the windows as an
  execution boundary. The stop address is unchanged.
- The first checker runs stopped on literal-pool reads. Up to 0x100
  bytes after each window are now readable as original constants. They
  are never executed.
- The first 0x4000 header-diagnostic run stopped on unmapped bytes at
  0x644d1351. These bytes are now a fixture.
- The mode table 0x63e18768 was initially unmapped. It is now mapped
  read-only from the image.
- One window ended at the `bl` instruction itself (0x63bdf600). It now
  includes that instruction, so the stop is recorded at the callee
  0x638df004.
- The policy 1/1 rows could not be checked against open pull requests
  because `gh` is not authenticated in this environment.

## Not established

- What 0x638ec1b8 sends for policy 1/1 rows, and whether the receiver
  depends on it. The osal_* names are E1825 inferences.
- 0x4000: format acceptance at 0x63d3aaca, the 0x638e8bd4 and
  0x638e87a8 calls after a mismatch, and every store after 0x63d3aaca.
- 0x400f: the 0x638ea49c event sender. Static reading shows that it is
  followed by a clear of u8@0x64408544 and a call to 0x63bdfce0; these
  are not replayed. Also not established: the reply path beyond
  0x63d3839c.
- 0x401b: everything after 0x638a2f00, including the static rewrite of
  message bytes +8..+0xf.
- 0x402a: the mode-word-1 path from 0x63d10184, and the event post at
  0x638ea4cc. Static reading shows the four stores also follow that call;
  they are not replayed there.
- 0x4035: only the forwarded route is missing. Its checker and setter
  are local in the tested states.
- 0x4036: 0x638df004 and the rest of 0x63bdf5e8.

## Next boundary

For the 1/1 rows, a contract for 0x63d38394 -> 0x638ec1b8 would need a
replay of the OS message calls, or an accepted rule that treats that
forward as a service boundary. Either would have to be added to the
SPEC_READY standard explicitly. With such a rule, 0x4035 would need no
other local work. For 0x402a, the open work is a replay of 0x63d10184 and
an explicit event-post boundary at 0x638ea4cc.

## Complete replay (`e1901_replay.py`)

```python
"""E1901 original-code replay for six LIRO setting rows (0x4000, 0x400f,
0x401b, 0x402a, 0x4035, 0x4036). Loads av-cam.bin from a path the reader
supplies; writes a JSON receipt. Every callee outside the declared windows
is an execution stop; no service return is injected."""
import hashlib
import json
from collections import Counter
from argparse import ArgumentParser
from pathlib import Path
from struct import pack, unpack_from

import capstone
from unicorn import (
    UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE, UC_MEM_FETCH_UNMAPPED, UC_MEM_READ, UC_MODE_THUMB,
    UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
)

SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, TABLE, POLICY = 0x635C6000, 0x645773C8, 0x63F8683E
DISPATCH, LOOKUP, POST, EVENT = 0x63BE0CD4, 0x63BDB174, 0x63BE06E0, 0x637B16C0
SETTINGS, LOGGER, CTX = 0x63BE0C7C, 0x6393FF0C, 0x64407C40
GOT_TASK, GOT_LOG = 0x645A2630, 0x645A6BE0
LOG_CTRL, TASK, EVENT_BYTE = 0x643334E8, 0x64408588, 0x6448703C
FORWARD, FORWARD_BODY, MEMCPY = 0x63D38394, 0x63D38DF8, 0x63AB8098
HEADER_GET, REPLY, PENDING = 0x63DC41E0, 0x63DC4284, 0x63BDFCE0
MODE, MODE_WORD, MODE_PICK = 0x638614A0, 0x638604F8, 0x638A5A7C
W_MODE, B_MODE_GOT, B_MODE = 0x6453964C, 0x645A4F1C, 0x6448C7DF
FMT_GET, HDR7, MODE_TABLE = 0x6392C120, 0x644D1351, 0x63E18768
MSG, STACK, RETURN = 0x10000010, 0x10001000, 0x10002000
CS = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
ROWS = {0x4000: 0, 0x400F: 11, 0x401B: 31, 0x402A: 45, 0x4035: 48, 0x4036: 50}


def inst(img, va, n):
    return list(CS.disasm(img[va - BASE:va - BASE + n], va))


def lit_addr(img, load, add):
    disp = int(load.op_str.split("#")[1][:-1], 0)
    return (unpack_from("<I", img, ((load.address + 4) & ~3) + disp - BASE)[0]
            + add.address + 4) & 0xFFFFFFFF


def cstring(img, va):
    off = va - BASE
    return img[off:img.index(b"\0", off, off + 256)].decode("ascii")


def checker_fields(img, entry):
    """Static field list: (cmp_pc, current_va, request_offsets, fmt, name)."""
    code = inst(img, entry, 0x100)
    out = []
    for j, i in enumerate(code):
        if i.mnemonic.startswith("pop") and "pc" in i.op_str:
            break
        if (i.mnemonic, i.op_str) != ("cmp", "r2, r3"):
            continue
        assert code[j + 1].mnemonic == "beq"
        cur = [t for t in code[max(0, j - 8):j]
               if t.mnemonic in ("ldr", "ldr.w") and t.op_str.startswith("r2, [r")
               and "pc" not in t.op_str]
        req = [t for t in code[max(0, j - 8):j]
               if t.mnemonic == "ldrb" and ", [r4, #" in t.op_str]
        assert len(cur) == 1 and len(req) in (1, 4)
        off = int(cur[0].op_str.split("#")[1][:-1], 0)
        roffs = sorted(int(t.op_str.split("#")[1][:-1], 0) for t in req)
        a = code[j + 2:j + 6]
        assert a[0].op_str.startswith("r0, [pc") and a[1].op_str.startswith("r1, [pc")
        fmt, name = lit_addr(img, a[0], a[2]), lit_addr(img, a[1], a[3])
        assert cstring(img, fmt).startswith("FW: LiroSeq ParamCheckErr@%s")
        assert cstring(img, name).startswith("Check")
        out.append((i.address, CTX + off, roffs, fmt, name))
    return out


class Run:
    def __init__(self, img, entry, windows, r0, r1, payload, header=0x13572468,
                 state=(), log=0, post=0, marker_byte=None, cid=None,
                 extra=(), rodata=()):
        self.ev = {"entry": hex(entry), "calls": [], "stores": [], "reads": []}
        self.img, self.windows = img, list(windows)
        vm = self.vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.pages = {}
        rw = UC_PROT_READ | UC_PROT_WRITE
        for lo, hi in self.windows:
            self.map(lo, hi + 0x100, UC_PROT_READ | UC_PROT_EXEC, True)
        self.map(TABLE, TABLE + 16 * 285, rw, True)
        self.map(POLICY, POLICY + 6 * 315, UC_PROT_READ, True)
        self.map(GOT_TASK, GOT_LOG + 4, UC_PROT_READ, True)
        self.map(B_MODE_GOT, B_MODE_GOT + 4, UC_PROT_READ, True)
        self.map(LOG_CTRL, LOG_CTRL + 0xE1, rw, False)
        self.map(0x64407000, 0x64409000, rw, False)
        self.map(EVENT_BYTE, EVENT_BYTE + 1, rw, False)
        self.map(W_MODE, W_MODE + 4, rw, False)
        self.map(B_MODE, B_MODE + 1, rw, False)
        self.map(HDR7, HDR7 + 7, rw, False)
        vm.mem_write(HDR7, bytes(range(0x11, 0x18)))
        self.map(MSG - 0x10, MSG + 0x40, UC_PROT_READ, False)
        self.map(STACK, STACK + 0x1000, rw, False)
        # Literal pools follow each function body; reads up to 0x100 bytes
        # past a window are original constants, never executed.
        self.pools = [(lo, hi + 0x100) for lo, hi in self.windows]
        self.readable = list(self.pools) + [
            (TABLE, TABLE + 16 * 285), (POLICY, POLICY + 6 * 315),
            (GOT_TASK, GOT_TASK + 4), (GOT_LOG, GOT_LOG + 4), (B_MODE_GOT, B_MODE_GOT + 4),
            (LOG_CTRL + 0x32, LOG_CTRL + 0x33), (LOG_CTRL + 0xE0, LOG_CTRL + 0xE1),
            (0x64407000, 0x64409000), (W_MODE, W_MODE + 4), (B_MODE, B_MODE + 1),
            (HDR7, HDR7 + 7),
            (MSG - 4, MSG + 0x40)]
        self.writable = [(0x64407000, 0x64409000), (TASK, TASK + 4),
                         (EVENT_BYTE, EVENT_BYTE + 1)]
        for lo, hi in rodata:
            self.map(lo, hi, UC_PROT_READ, True)
            self.readable.append((lo, hi))
        for addr, data in extra:
            self.map(addr, addr + len(data), rw, False)
            vm.mem_write(addr, bytes(data))
            self.readable.append((addr, addr + len(data)))
            self.writable.append((addr, addr + len(data)))
        if cid is not None:
            rec = TABLE + 16 * ROWS[cid]
            self.writable.append((rec + 9, rec + 10))
            if marker_byte is not None:
                vm.mem_write(rec + 9, bytes([marker_byte]))
        vm.mem_write(MSG - 4, pack("<I", header))
        vm.mem_write(MSG, bytes(payload))
        vm.mem_write(LOG_CTRL + 0x32, bytes([log]))
        vm.mem_write(LOG_CTRL + 0xE0, bytes([post]))
        for addr, width, value in state:
            vm.mem_write(addr, (value & ((1 << 8 * width) - 1)).to_bytes(width, "little"))
        vm.reg_write(UC_ARM_REG_R0, r0)
        vm.reg_write(UC_ARM_REG_R1, r1)
        vm.reg_write(UC_ARM_REG_SP, STACK + 0x800)
        vm.reg_write(UC_ARM_REG_LR, RETURN | 1)
        self.named = {}
        vm.hook_add(UC_HOOK_CODE, self.code)
        vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.mem)
        vm.hook_add(UC_HOOK_MEM_INVALID, self.invalid)
        try:
            vm.emu_start(entry | 1, 0, timeout=2_000_000, count=4000)
        except UcError as exc:
            if "stop" not in self.ev:
                self.stop(str(exc), vm.reg_read(UC_ARM_REG_PC))
        if "stop" not in self.ev:
            self.stop("limit", vm.reg_read(UC_ARM_REG_PC))

    def map(self, lo, hi, perm, original):
        for page in range(lo & ~0xFFF, (hi + 0xFFF) & ~0xFFF, 0x1000):
            if page in self.pages:
                assert self.pages[page] == perm, hex(page)
                continue
            self.pages[page] = perm
            self.vm.mem_map(page, 0x1000, perm)
            if original:
                self.vm.mem_write(page, self.img[page - BASE:page - BASE + 0x1000])

    def regs(self):
        return [self.vm.reg_read(r) for r in
                (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]

    def stop(self, why, addr):
        sp = self.vm.reg_read(UC_ARM_REG_SP)
        self.ev["stop"] = (why, addr, self.regs(), sp,
                           list(unpack_from("<16I", bytes(self.vm.mem_read(sp, 64)))))
        self.vm.emu_stop()

    def code(self, vm, addr, size, _):
        if addr in self.named:
            self.ev["calls"].append((self.named[addr], addr, self.regs()))
        if not any(lo <= addr and addr + size <= hi for lo, hi in self.windows):
            return self.stop("boundary", addr)
        d = next(CS.disasm(self.img[addr - BASE:addr - BASE + size], addr), None)
        if d is None or d.mnemonic in ("svc", "smc", "hvc", "bkpt", "wfi", "wfe", "udf"):
            self.stop("unsupported-instruction", addr)

    def mem(self, vm, access, addr, size, value, _):
        end = addr + size
        if STACK <= addr and end <= STACK + 0x1000:
            return
        if access == UC_MEM_READ:
            if any(lo <= addr and end <= hi for lo, hi in self.readable):
                if not any(lo <= addr < hi for lo, hi in self.pools):
                    self.ev["reads"].append((vm.reg_read(UC_ARM_REG_PC), addr, size))
                return
        elif any(lo <= addr and end <= hi for lo, hi in self.writable):
            self.ev["stores"].append((vm.reg_read(UC_ARM_REG_PC), addr, size,
                                      value & ((1 << 8 * size) - 1)))
            return
        self.stop("memory-boundary", addr)

    def invalid(self, vm, access, addr, size, value, _):
        if access == UC_MEM_FETCH_UNMAPPED and addr == RETURN:
            self.stop("returned", addr)
        elif access == UC_MEM_FETCH_UNMAPPED:
            self.stop("boundary", addr)
        else:
            self.stop("unmapped", addr)
        return False


def payload(cid, fill=0, **fields):
    p = bytearray((fill + 29 * k) & 0xFF for k in range(64)) if fill else bytearray(64)
    p[2:4] = pack("<H", cid)
    for off, v in fields.items():
        p[int(off[1:], 16)] = v
    return bytes(p)


def window(img, entry, limit=0x400):
    """Function body from entry up to its first PC-relative literal."""
    first_literal = entry + limit
    end = entry
    for i in inst(img, entry, limit):
        if i.address >= first_literal:
            break
        if i.mnemonic in ("ldr", "ldr.w") and "[pc, #" in i.op_str:
            disp = int(i.op_str.split("#")[1][:-1], 0)
            first_literal = min(first_literal, ((i.address + 4) & ~3) + disp)
        end = i.address + i.size
    return (entry, end)


CASES = []


def check(cond, msg):
    assert cond, msg
    CASES.append(msg)


def dispatcher_route(img, cid, row):
    """Dispatcher with log bits 0/4 in every combination; returns stops."""
    _, handler, flag, checker = row
    out = {}
    for log in (0x00, 0x01, 0x10, 0x11):
        for header in (0x13572468, 0x00BF0274):
            pl = payload(cid, fill=0x5A)
            r = Run(img, DISPATCH, [(DISPATCH, 0x63BE0DF8), (LOOKUP, 0x63BDB1A8),
                                    (FORWARD, FORWARD + 8), (FORWARD_BODY, 0x63D38E3C),
                                    (SETTINGS, SETTINGS + 0xC), (checker & ~1, (checker & ~1) + 2)],
                    MSG, 0x131313, pl, header=header, log=log, cid=cid, marker_byte=1)
            why, addr, regs, sp, words = r.ev["stop"]
            policy = img[POLICY + 6 * (cid - 0x4000) - BASE + 5]
            forwarded = policy == 1 or log & 0x10
            # The dispatcher always saves the task word first.
            check(r.ev["stores"][0][1:] == (TASK, 4, 0x131313), f"{cid:#x} task save")
            if forwarded:
                check((why, addr) == ("boundary", MEMCPY), f"{cid:#x} log {log:#x} forward stop")
                rec = bytes(r.vm.mem_read(sp + 4, 12))
                check(regs[:3] == [sp + 0x10, MSG + 8, 0x10], f"{cid:#x} memcpy operands")
                check(rec[0:4] == pl[4:8] and unpack_from("<H", rec, 4)[0] == cid
                      and unpack_from("<I", rec, 8)[0] == header,
                      f"{cid:#x} forward record header {header:#x}")
                check(not any(a == TABLE + 16 * ROWS[cid] + 9 for _, a, _, _ in r.ev["stores"]),
                      f"{cid:#x} forwarded route stores no marker")
            else:
                check((why, addr) == ("boundary", (checker & ~1) + 2)
                      and regs[:2] == [MSG, 1], f"{cid:#x} direct route enters checker")
            out[(log, header)] = (why, hex(addr), [hex(x) for x in regs])
    return out


def checker_cases(img, cid, row):
    """Checker entered directly with r0=MSG, r1=marker (E0781 method)."""
    checker = row[3] & ~1
    fields = checker_fields(img, checker)
    w = window(img, checker)
    wins = [w, (SETTINGS, SETTINGS + 0xC)]
    results = []

    def base_state(req):
        st = []
        for _, cur, roffs, _, _ in fields:
            v = int.from_bytes(bytes(req[o] for o in roffs), "little")
            st.append((cur, 4, v))
        return st

    for marker in (0, 2, 0xFF):
        pl = payload(cid, fill=0x33)
        st = [(cur, 4, 0xDEAD0000 + k) for k, (_, cur, _, _, _) in enumerate(fields)]
        r = Run(img, checker, wins, MSG, marker, pl, state=st)
        check(r.ev["stop"][0] == "returned" and not r.ev["reads"],
              f"{cid:#x} marker {marker} bypasses all fields")
    for v in (0, 1, 2, 0x7F, 0x80, 0xFF):
        pl = bytearray(payload(cid, fill=v + 1))
        for _, _, roffs, _, _ in fields:
            for o in roffs:
                pl[o] = v
        for post in (0, 0x10) if cid == 0x4000 else (0,):
            r = Run(img, checker, wins, MSG, 1, bytes(pl), state=base_state(pl), post=post)
            if post:
                why, addr, regs, sp, words = r.ev["stop"]
                check((why, addr) == ("boundary", LOGGER) and regs[1:] == [0x11, 0x12, 0x13]
                      and words[:4] == [0x14, 0x15, 0x16, 0x17]
                      and cstring(img, regs[0]).startswith("FW:"),
                      f"{cid:#x} header diagnostic with +0xe0 bit 4")
                if ("header", hex(regs[0])) not in results:
                    results.append(("header", hex(regs[0])))
            else:
                check(r.ev["stop"][0] == "returned", f"{cid:#x} all-equal {v:#x} returns")
                check(not r.ev["stores"], f"{cid:#x} checker stores nothing")
    for j, (pc, cur, roffs, fmt, name) in enumerate(fields):
        width = len(roffs)
        pairs = [(0, 1), (1, 0), (0x7F, 0x80), (0x80, 0x7F), (0xFF, 0), (0x78, 0x80000078)]
        if width == 4:
            pairs += [(0x80FF7F01, 0x80FF7F00), (0xFFFFFFFF, 0x7FFFFFFF)]
        for req, current in pairs:
            pl = bytearray(payload(cid, fill=0x11))
            for _, _, ro, _, _ in fields:
                for o in ro:
                    pl[o] = 0x44
            for k, o in enumerate(roffs):
                pl[o] = (req >> 8 * k) & 0xFF
            st = base_state(pl)
            st[j] = (cur, 4, current)
            r = Run(img, checker, wins, MSG, 1, bytes(pl), state=st)
            why, addr, regs, _, _ = r.ev["stop"]
            check((why, addr) == ("boundary", LOGGER), f"{cid:#x} field {j} stops at logger")
            check(regs == [fmt, name, current, req & ((1 << 8 * width) - 1)],
                  f"{cid:#x} field {j} operands {req:#x}/{current:#x}")
            seen = [a for _, a, _ in r.ev["reads"] if 0x64407000 <= a < 0x64409000]
            check(seen == [f[1] for f in fields[:j + 1]], f"{cid:#x} field {j} read order")
        results.append((hex(pc), hex(cur), [hex(o) for o in roffs], hex(fmt), hex(name)))
    return results


# ---- setter replays ----

G_FMT = 0x64493637          # byte read by the leaf getter 0x6392c120
PEND, PEND2 = 0x64407ADC, 0x6440858C   # 0x63bdfce0 pending-reply blocks
EDGES = (0, 1, 2, 0x7F, 0x80, 0xFF)


def stores(r, lo=0x64407000, hi=0x64409000):
    return [(a, w, v) for _, a, w, v in r.ev["stores"] if lo <= a < hi]


def s(r):
    why, addr, regs, sp, words = r.ev["stop"]
    return why, addr, regs, words


def h4000(img):
    h = 0x63BDFD40
    wins = [window(img, h, 0x260), (FMT_GET, FMT_GET + 8), (SETTINGS, SETTINGS + 0xC)]
    out = []
    for v9 in EDGES:
        for g in (0, 1, 0xFF):
            for log in (0, 1):
                pl = payload(0x4000, fill=v9 + 3, x9=v9)
                r = Run(img, h, wins, MSG, 0, pl, log=log, extra=[(G_FMT, bytes([g]))])
                why, addr, regs, _ = s(r)
                check((why, addr) == ("boundary", 0x63D3AACA) and regs[:2] == [v9, g]
                      and not r.ev["stores"], f"0x4000 +9={v9:#x} g={g:#x} log={log}")
    out.append("first callee 0x63d3aaca(r0=u8 message+9, r1=u8@0x64493637 via leaf 0x6392c120); "
               "no store before it; log bit 0 not read before it")
    return out


def h400f(img):
    h = 0x63BE0B54
    wins = [window(img, h), (HEADER_GET, HEADER_GET + 6), (REPLY, 0x63DC42AC)]
    out = []
    for v in EDGES:
        for log in (0, 1):
            for header in (0x00BF0274, 0x00DC0001, 0x00BE0274, 0x13572468):
                pl = payload(0x400F, fill=0x40 + v, x8=v)
                r = Run(img, h, wins, MSG, 0, pl, header=header, log=log,
                        state=[(CTX + 0x8C, 4, 0xA5A5A5A5)])
                why, addr, regs, words = s(r)
                check(stores(r)[0] == (CTX + 0x8C, 4, v), f"0x400f store {v:#x}")
                check(len(stores(r)) == 1, "0x400f single settings store")
                if log:
                    check((why, addr) == ("boundary", LOGGER) and regs[1] == v,
                          f"0x400f log {v:#x}")
                elif v:
                    check((why, addr) == ("boundary", 0x638EA49C), f"0x400f nonzero {v:#x}")
                elif header >> 16 in (0xBF, 0xDC):
                    check(why == "returned" and regs[0] == 1, f"0x400f zero local reply {header:#x}")
                else:
                    rec = bytes(r.vm.mem_read(regs[0], 12))
                    check((why, addr) == ("boundary", 0x63D3839C) and regs[1:3] == [0xC, header]
                          and rec[0] == 1 and unpack_from("<H", rec, 2)[0] == 0x400F
                          and rec[4:8] == pl[4:8] and unpack_from("<I", rec, 8)[0] == 0xF000,
                          f"0x400f zero reply record {header:#x}")
    out.append("u32@0x64407ccc=u8 message+8; log bit 0 -> logger r1=value; nonzero -> 0x638ea49c; "
               "zero -> 12-byte reply {1, id, message+4..7, 0xf000} to 0x63dc4284 with header word "
               "message-4: high half 0xbf/0xdc returns 0 locally and handler returns 1, otherwise 0x63d3839c")
    return out


def h401b(img):
    h = 0x63BE0F34
    wins = [window(img, h, 0x200)]
    for v in (0, 1, 0x18, 0x19, 0x1A, 0x7F, 0x80, 0xFF):
        for log in (0, 1):
            r = Run(img, h, wins, MSG, 0, payload(0x401B, fill=v + 9, x8=v), log=log)
            why, addr, regs, _ = s(r)
            check((why, addr) == ("boundary", 0x638A2F00) and regs[0] == (0 if v == 0x19 else 1)
                  and not r.ev["stores"], f"0x401b selector {v:#x}")
    return ["first callee 0x638a2f00(r0 = 0 iff message+8 == 0x19 else 1); no store before it"]


def h4035(img):
    h = 0x63BE0230
    wins = [window(img, h), (HEADER_GET, HEADER_GET + 6), (PENDING, 0x63BDFD30)]
    for v in EDGES:
        for log in (0, 1):
            for busy, busy2 in ((0, 0), (0, 7), (3, 0)):
                pl = payload(0x4035, fill=0x20 + v, x8=v)
                st = [(PEND + 0xC, 4, busy), (PEND2 + 0xC, 4, busy2), (PEND + 2, 2, 0x1234),
                      (PEND + 4, 4, 0x89ABCDEF), (CTX + 0x66C, 1, 0x55)]
                r = Run(img, h, wins, MSG, 0, pl, header=0x13572468, log=log, state=st)
                why, addr, regs, words = s(r)
                got = stores(r)
                check(got[:2] == [(CTX + 0x66C, 1, 1), (CTX + 0x670, 4, v)], f"0x4035 stores {v:#x}")
                if log:
                    check((why, addr) == ("boundary", LOGGER) and len(got) == 2
                          and regs[1] == 1 and regs[2] == v, f"0x4035 log {v:#x}")
                    continue
                word47 = unpack_from("<I", pl, 4)[0]
                if busy:
                    check((why, addr) == ("boundary", LOGGER) and len(got) == 2
                          and regs[1:] == [0x4035, word47, 0x1234] and words[0] == 0x89ABCDEF,
                          "0x4035 pending busy")
                    continue
                want = [(PEND + 8, 4, 0x13572468), (PEND + 0xC, 4, 0x63BDE035),
                        (PEND, 1, 1), (PEND + 2, 2, 0x4035), (PEND + 4, 4, word47)]
                check(got[2:] == want, "0x4035 pending record")
                if busy2:
                    check((why, addr) == ("boundary", LOGGER) and regs[1:3] == [0x4035, word47],
                          "0x4035 second block busy diagnostic")
                else:
                    check(why == "returned" and regs[0] == 1, "0x4035 returns 1")
    return ["u8@0x644082ac=1, u32@0x644082b0=u8 message+8; log bit 0 -> logger; then 0x63bdfce0 "
            "records header, 0x63bde035, 1, id, message+4..7 in 0x64407adc only when its +0xc word is 0; "
            "busy -> logger; 0x6440858c+0xc nonzero -> logger; otherwise returns 1"]


def h4036(img):
    h = 0x63BE0A7C
    wins = [window(img, h), (0x63BDF5E8, 0x63BDF604)]
    for v in EDGES:
        for log in (0, 1):
            pl = payload(0x4036, fill=0x60 + v, x8=v, x9=v ^ 1, xa=v ^ 0x80, xb=v ^ 0xFF)
            r = Run(img, h, wins, MSG, 0, pl, log=log, state=[(CTX + 0x748, 4, 0x748),
                                                               (CTX + 0x1EC, 4, 0x1EC)])
            why, addr, regs, words = s(r)
            first = [(CTX + 0x70, 4, v ^ 1), (CTX + 0x74, 4, v ^ 0x80), (CTX + 0x64, 4, v)]
            got = stores(r)
            check(got[:3] == first, f"0x4036 first stores {v:#x}")
            if log:
                check((why, addr) == ("boundary", LOGGER) and len(got) == 3, "0x4036 first log")
            else:
                check(got[3:] == [(CTX + 0x7C, 4, v ^ 0xFF)], "0x4036 fourth store")
                check((why, addr) == ("boundary", 0x638DF004)
                      and regs == [CTX + 0x60, v ^ 1, v, 0x1EC] and words[0] == 0x748,
                      f"0x4036 0x63bdf5e8 first callee {v:#x}")
    return ["u32@0x64407cb0=+9, 0x64407cb4=+0xa, 0x64407ca4=+8, then 0x64407cbc=+0xb after the "
            "first optional logger; log-clear reaches 0x638df004(0x64407ca0, cur +9, cur +8, "
            "u32@0x64407e2c, stack u32@0x64408388) inside 0x63bdf5e8"]


def h402a(img):
    h = 0x63BDF9A4
    wins = [window(img, h), (MODE, 0x638614EA), (MODE_WORD, MODE_WORD + 8),
            (MODE_PICK, MODE_PICK + 0xC), (SETTINGS, SETTINGS + 0xC)]
    table = [unpack_from("<I", img, MODE_TABLE - BASE + 4 * k)[0] for k in range(3)]
    check(table == [2, 3, 4], "0x402a mode table")
    out = []

    def mode_of(w, b):
        if w == 2:
            return table[b - 1] if 1 <= b <= 3 else 1
        return 0

    for w in (0, 2, 3, 0xFFFFFFFF):
        for b in (0, 1, 2, 3, 4, 0xFF):
            r = Run(img, MODE, wins[1:4], 0, 0, payload(0x402A), rodata=[(MODE_TABLE, MODE_TABLE + 12)],
                    extra=[(W_MODE, pack("<I", w)), (B_MODE, bytes([b]))])
            why, addr, regs, _ = s(r)
            check(why == "returned" and regs[0] == mode_of(w, b) and not r.ev["stores"],
                  f"0x402a mode helper word {w:#x} byte {b:#x}")
    for w in (0, 1, 2, 3, 0xFFFFFFFF):
        for b in ((0, 1, 2, 3, 4, 0xFF) if w == 2 else (0,)):
            for v8 in (0, 1, 2, 7, 8, 9, 0x7F, 0x80, 0xFF):
                for old in (v8, (v8 + 1) & 0xFF, 0x100 + v8):
                    for g8c, gf0 in ((0, 0), (1, 0), (0, 0x80000000)):
                        for log in (0, 1):
                            pl = payload(0x402A, fill=0x70 + v8, x8=v8, x9=v8 ^ 0x5A)
                            st = [(CTX + 0x8C, 4, g8c), (CTX + 0xF0, 4, gf0), (CTX + 0x484, 4, old),
                                  (CTX + 0x20A, 1, 0x77)]
                            r = Run(img, h, wins, MSG, 0, pl, log=log, state=st,
                                    extra=[(W_MODE, pack("<I", w)), (B_MODE, bytes([b]))],
                                    rodata=[(MODE_TABLE, MODE_TABLE + 12)])
                            why, addr, regs, words = s(r)
                            got = stores(r)
                            if w == 1:
                                check((why, addr) == ("boundary", 0x63D10184) and not got,
                                      "0x402a W=1 boundary")
                                continue
                            m = mode_of(w, b)
                            event = (m == 0 and g8c == 0 and gf0 == 0 and old != v8
                                     and v8 not in (0, 8))
                            if event:
                                check((why, addr) == ("boundary", 0x638EA4CC) and regs[0] == 0
                                      and not got, "0x402a event branch")
                                continue
                            check(got == [(CTX + 0x530, 4, v8), (CTX + 0x484, 4, v8),
                                          (CTX + 0x538, 4, v8 ^ 0x5A), (CTX + 0x20A, 1, 0)],
                                  "0x402a stores")
                            if log:
                                check((why, addr) == ("boundary", LOGGER)
                                      and regs[1:3] == [v8, v8], "0x402a log")
                            else:
                                check(why == "returned" and regs[0] == 1, "0x402a return")
    out.append("0x638614a0 replayed for mode word 0/2/3/-1 (byte 0..4/0xff); word 1 reaches 0x63d10184")
    # Full direct dispatch with completion gates (W=0 local mode 0, no event branch).
    disp = wins + [(DISPATCH, 0x63BE0DF8), (LOOKUP, 0x63BDB1A8), (POST, 0x63BE0710),
                   (EVENT, 0x637B16D0), window(img, 0x63BD7570)]
    rec9 = TABLE + 16 * 45 + 9
    for marker in (0, 1, 2):
        for post, task in ((0, 0x131313), (1, 0x131313), (1, 0xBF0274)):
            for v8 in (0, 8, 0x80):
                pl = payload(0x402A, fill=0x11, x8=v8, x9=3)
                st = [(CTX + 0x530, 4, v8), (CTX + 0x484, 4, v8), (CTX + 0x538, 4, 3)]
                r = Run(img, DISPATCH, disp, MSG, task, pl, state=st, post=post,
                        cid=0x402A, marker_byte=marker,
                        extra=[(W_MODE, pack("<I", 0)), (B_MODE, b"\0")])
                why, addr, regs, _ = s(r)
                other = [(a, w, v) for _, a, w, v in r.ev["stores"]
                         if not (0x64407000 <= a < 0x64409000) or a == TASK]
                want = [(TASK, 4, task)]
                if post and task != 0xBF0274:
                    want.append((rec9, 1, 0))
                want.append((EVENT_BYTE, 1, 1))
                check(why == "returned" and regs[0] == 1 and other == want,
                      f"0x402a dispatch marker {marker} post {post} task {task:#x}")
                check([x for x in stores(r) if x[0] != TASK] ==
                      [(CTX + 0x530, 4, v8), (CTX + 0x484, 4, v8), (CTX + 0x538, 4, 3),
                       (CTX + 0x20A, 1, 0)], "0x402a dispatch setter stores")
    out.append("direct dispatch with equal checker state returns r0=1 with task, marker and event stores")
    return out


SETTERS = {0x4000: h4000, 0x400F: h400f, 0x401B: h401b, 0x402A: h402a,
           0x4035: h4035, 0x4036: h4036}


def main():
    ap = ArgumentParser()
    ap.add_argument("--image", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    img = args.image.read_bytes()
    assert len(img) == 16674456 and hashlib.sha256(img).hexdigest() == SHA
    receipt = {}
    for cid, index in ROWS.items():
        row = unpack_from("<4I", img, TABLE + 16 * index - BASE)
        assert row[0] == cid
        pol = img[POLICY + 6 * (cid - 0x4000) - BASE:][:6]
        assert pol[:2] == pack("<H", cid)
        receipt[hex(cid)] = {
            "row": [hex(x) for x in row], "policy": [pol[4], pol[5]],
            "route": {f"{k[0]:#x}/{k[1]:#x}": v for k, v in dispatcher_route(img, cid, row).items()},
            "checker": checker_cases(img, cid, row),
        }
    for cid, fn in SETTERS.items():
        receipt[hex(cid)]["setter"] = fn(img)
    counts = Counter(m.split()[0] for m in CASES)
    receipt["assertions"] = dict(sorted(counts.items()))
    args.out.mkdir(parents=True, exist_ok=True)
    text = json.dumps(receipt, indent=1, sort_keys=True) + "\n"
    (args.out / "receipt.json").write_text(text)
    print(len(CASES), "assertions", dict(sorted(counts.items())))
    print("receipt.json", hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    main()
```

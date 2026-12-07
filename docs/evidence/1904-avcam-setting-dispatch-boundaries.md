# E1904 - Dispatch boundaries of six LIRO movie and AF setting commands

The pinned input is ILCE-6400 2.00 av-cam.bin (16,674,456 bytes,
SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e,
ORIL base 0x635c6000). Replays use original Thumb code (plus the original
ARM memset at 0x63ab877c) with Python 3.14.5, Unicorn 2.1.4 and Capstone
5.0.7. Messages, settings, task state, event storage, the readiness word
and the private objects behind the original getter 0x63921cc0 are
constructed fixtures. All addresses are guest virtual addresses.
This record corrects the earlier 0x412d note: byte 0x64408124 is
incremented modulo 256, not set.

This record applies the SPEC_READY standard of
[E1777](1777-avcam-compound-imaging-and-lens-correction.md) to six
remaining S1B rows. The command dispatcher at 0x63be0cd4 receives a private
64-byte message whose header word at message-4 is also a fixture. The
16-byte rows at 0x645773c8 name checker and setter, and the 6-byte
policy rows at 0x63f8683e select the route. Log-control bit 4 stays
clear except in one explicit control per command. Original returns, task
saves, marker clears and event stores are separated from logger stops
and from fetches outside the declared original-code windows.

**Result: no promotion.** Each command has a reachable path that leaves
local code at an unresolved firmware service, or its policy row does not
select the direct path. All six keep their state (five LOCATED, one
DECOMPILED). Their notes are made strictly more precise. The dashboard
score does not change.

| ID | Row VA | Setter | Flag | Checker | Policy bytes 4/5 | Blocking boundary | State |
| --- | --- | --- | ---: | --- | --- | --- | --- |
| `0x40d4` Imager frame size | `0x64577f68` | `0x63be0e01` | 0 | `0x63bd9a65` | 1/0 | every log-clear setter path calls `0x63d403e0` | LOCATED |
| `0x40de` View angle type | `0x64578008` | `0x63bdf685` | 1 | `0x63bd9d9d` | 1/0 | every log-clear setter path calls `0x638df004` | LOCATED |
| `0x4109` Movie EE init | `0x64578298` | `0x63bdfbc9` | 0 | `0x63dc41df` | 1/0 | any changed format field calls `0x63d403e0` | LOCATED |
| `0x4121` AF lock-on range | `0x64577f38` | `0x63bdc42d` | 0 | `0x63bd9935` | 0/0 | the dispatcher refuses the PID, so no callback runs | DECOMPILED |
| `0x4122` Movie AF refocus | `0x64577f48` | `0x63bdf6c5` | 0 | `0x63bd9969` | 1/0 | nonzero object byte calls `0x63b13848` | LOCATED |
| `0x412d` AF area with comparison | `0x645784b8` | `0x63be00fd` | 0 | `0x63bd7409` | 1/1 | policy byte 5 calls tracer `0x63d38394` before the checker | LOCATED |

## Dispatcher policy semantics used here

The dispatcher reads policy byte 4 first. When it is zero, the dispatcher
calls 0x63dc421c(message), logs "PID is not supported" unconditionally and
returns 0. It never looks up the 16-byte row or calls either callback. When
byte 4 is nonzero and either byte 5 or log-control bit 4 (byte
0x643334e8+0x32) is set, the dispatcher calls 0x63d38394(message) before
the checker. That function reads the header word at message-4 and builds a
0x1c-byte trace record from message +4..+7, the command ID, the header
word and 16 bytes from +8. It hands the record to 0x638ec1b8, which allocates through
0x635dd4ac and posts through 0x635dd3e8. Those two calls are outside the
local image contract. A 1/1 row therefore never reaches its checker without
that service, independent of the log byte.

## Per-command results

**0x40d4 Imager frame size (325 cases).** With marker 1, the checker first
reads private object word +0xfc through the original getter. When that word
is zero it compares the current word 0x64407e2c with request byte +8.
When it is nonzero it requires the current word to be 0. A mismatch reaches
the logger with format "...[e_set_img_frame_size] cur:%d req:%d", name
"CheckSetImagerFrameSize" (0x63f864b9), current and requested operands.
The second checker field compares crop byte 0x64407e30 with the original
0x63dc42f0(mode word 0x64407cd0, APS-C word 0x64407e28, frame word). Mode
0x1f yields 2 or 1 from the same object word, and mode 0x20 yields 2.
Otherwise APS-C 1 yields frame==1, APS-C 2 yields 1, and other values yield 0.
A mismatch tail-calls the logger with "...[cap_crop_type]..." and operands
(current byte, derived value). All 192 crop combinations matched this model.
The setter stores 0 or +8 in 0x64407e2c. Log-enabled runs stop at the logger
with "SetImagerFrameSize[%d]" and the stored value. Every log-clear run
stops at 0x63d403e0 with (4, 0x203b, value, 0xff). The setter's later
calls to 0x63dc42f0, 0x63bdf5e8, 0x63bdb02c and 0x638b1760 are therefore
never reached in local replay.

**0x40de View angle type (67 cases).** Flag 1. The marker-1 checker
compares the full word 0x64408388 with request byte +8. For example,
current 0x80000080 against request 0x80 is a mismatch. The checker
tail-calls the logger with "...[view_angle_type]..." and
"CheckSetViewAngleType". The setter zero-extends +8 into 0x64408388.
Log-enabled runs stop at the logger with the request in r1. Log-clear runs
enter 0x63bdf5e8 and stop at its first 0x638df004 call with r0=0x64407ca0,
the current words at 0x64407cb0, 0x64407ca4 and 0x64407e2c in r1-r3, and
the saved angle on the stack. This matches E1802, which follows
0x638df004 to provider 0x635dd5a8.

**0x4109 Movie EE init (903 cases).** The checker at 0x63dc41de is a bare
return. A nonzero readiness word at 0x643305e0 (read by 0x638e8538)
makes the setter return 1 with no settings writes. Those 32 runs complete
through the original task save, marker clear (post gate set, task not
0xbf0274) and event byte 0x6448703c. When the word is zero and post-gate
byte 0x643334e8+0xe0 is set, the original helper 0x63bdfbb0 sets the
marker bytes of rows 0x4000 and 0x40cc to 1. When size +8, rate +9,
aspect +0xa and high size +0xb equal the words at 0x64407c64, 0x64407c68,
0x64407c70 and 0x64407c74 (and, by static reading, also after the
0x63d403e0 call made for a changed field returns: BL at 0x63bdfc44 falls
through to the log test at 0x63bdfc48), the setter optionally logs
"SET_MOVIE_EE_INIT[size:%d, ...]" with the six request bytes. It then runs
validators 0x63bdb108 (byte table 0x63f86fa0, size <= 7, rate <= 5) and
0x63bdb138 (word table 0x63e435bc, size <= 7, high size <= 10). The full
sweep covered size 0-8, rate 0-6 and high size 0-11. It produced 42 valid
and 762 invalid runs over 756 distinct selections (37 valid, 719 invalid);
the 48 runs with the post gate set repeat four size/rate pairs. Valid input stores six words (the four format
words plus +0xc at 0x64407d5c and +0xd at 0x64407d68) and returns. When
high size is 0, the second validator replaces it with the table default
and also writes that byte back into message +0xb (18 cases). Invalid
input always reaches the logger with "SET_MOVIE_EE_INIT Invalid params"
and size, rate, aspect and high size. In the replay any changed format
field stops at 0x63d403e0 with (4, 0x2044, size<<24|rate<<16|aspect<<8|high,
message +4 word) before any store. The log state has no effect there.

**0x4121 AF lock-on range (50 cases).** Policy byte 4 is zero. In every
dispatcher run (markers 0/1/2, both log states, both post gates and log bit
4), 0x63dc421c clears a 12-byte stack record with the original memset. It
fills the record with byte 1, the command ID 0x4121, message word +4 and
0xf001, and passes it to 0x63d39fc2 with length 12. That call is the
stop. Neither the checker nor the setter is entered. Standalone, the
checker compares word 0x64408200 with request +8 and logs
"...[movie_af_lock_on_range_level]..." / "CheckSetMovieAFLockOnRange" on a
mismatch. The setter stores +8 there and either logs
"MovieAFLockOnRange[%d]" or returns 1. These standalone results do not
reach the command through the original dispatcher.

**0x4122 Movie AF refocus (55 cases).** The marker-1 checker compares
halfword 0x64408204 with little-endian +8 and halfword 0x64408206 with
+0xa. It logs "[RefocusPoint_X]" or "[RefocusPoint_Y]" with
"CheckSetMovieAFRefocusPoint" and the exact operands for the first
mismatch. The setter reads object byte +0x2f1 through the original getter.
When it is zero, the setter stores both halfwords and increments byte
0x64408208 modulo 256. It then logs "RefocusTrigger[%d, %d, %d]" with x, y
and the new counter, or returns 1 through the original completion. When it
is nonzero (1, 0x80, 0xff), the setter writes byte 1 to 0x64408414 and
stops at 0x63b13848 with r0 pointing to a stack record (x, y, byte 1,
byte 0, two zero words). 0x63b13848 allocates through 0x63b1ce9c and
sends through 0x63b1cf9c. The later "RefocusSkip" logger is not reached.

**0x412d AF area with comparison (72 cases).** All 16 dispatcher runs
(markers 0/1/2/0xff, log bytes 0/1/0x10/0x11) stop at 0x63d38394 with
r0=message. The checker is never entered. The checker pointer equals the
AF Area 0x4029 row (0x63bd7409), whose fields E0781 verified. With an
all-zero fixture, a standalone checker run returns without logging. The
standalone setter writes 15 fields from message +8 through +0x1c: nine
words (0x64408104, 0x64408108, 0x644081dc, 0x644081e8, 0x644081ec and
0x64408114-0x64408120) and six halfwords (0x644080e8, 0x644080ea and
0x6440810c-0x64408112). It then increments byte 0x64408124 modulo 256.
The log-enabled path stops at the logger with
"SET_AF_AREA_WITH_CMP[...]" and 14 verified operands. The log-clear path
calls 0x63dc41e0 (header word at message-4) and 0x63bdfce0. With a free
slot, 0x63bdfce0 writes the header word, callback 0x63bde101, byte 1,
command ID and message +4 word into slot 0x64407adc and returns 1. An
occupied slot 0x64407adc logs "... (FAILED)" with its stored ID and word.
An occupied second slot 0x6440858c logs "... (QUEUEING)". Both loggers
are unconditional.

## Standalone discriminator

Supply the image with Unicorn 2.1.4. This checks the six policy rows, the
1/1 tracer route of 0x412d, the 0/0 refusal record of 0x4121 and the
high-size default write-back of validator 0x63bdb138. The full replay below
checks every other statement in this record.

```sh
python - /path/to/av-cam.bin <<'PY'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn import arm_const as a

img = Path(argv[1]).read_bytes()
assert sha256(img).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base, table, policy = 0x635c6000, 0x645773c8, 0x63f8683e
rows = {unpack_from("<I", img, table-base+16*i)[0]: i for i in range(285)}
pol = {c: img[policy-base+6*(c-0x4000)+4:][:2] for c in (0x40d4,0x40de,0x4109,0x4121,0x4122,0x412d)}
assert pol == {0x40d4:b"\1\0",0x40de:b"\1\0",0x4109:b"\1\0",0x4121:b"\0\0",0x4122:b"\1\0",0x412d:b"\1\1"}
rw = u.UC_PROT_READ | u.UC_PROT_WRITE
msg, stack, ret = 0x10000100, 0x10001000, 0x10002000

def dispatch(cid):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page, original, prot in ((0x63be0000,1,5),(0x63bdb000,1,5),(0x63dc4000,1,5),(0x63ab8000,1,5),
            (0x63f86000,1,1),(0x645a2000,1,1),(0x645a6000,1,1),(table&~0xfff,1,3),(0x64578000,1,3),
            (0x64333000,0,3),(0x64408000,0,3),(0x10000000,0,3),(stack,0,3)):
        vm.mem_map(page, 0x1000, prot)
        if original:
            vm.mem_write(page, img[page-base:page-base+0x1000])
    vm.mem_write(msg, pack("<HHI", 0, cid, 0xcafe0001))
    vm.reg_write(a.UC_ARM_REG_R0, msg); vm.reg_write(a.UC_ARM_REG_R1, 0x131313)
    vm.reg_write(a.UC_ARM_REG_SP, stack+0x800); vm.reg_write(a.UC_ARM_REG_LR, ret|1)
    try:
        vm.emu_start(0x63be0cd4|1, 0, count=4000)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    return vm, vm.reg_read(a.UC_ARM_REG_PC)

vm, pc = dispatch(0x412d)          # policy byte 5 forces the message tracer before the checker
assert pc == 0x63d38394 and vm.reg_read(a.UC_ARM_REG_R0) == msg
vm, pc = dispatch(0x4121)          # policy byte 4 zero: refusal record, checker never called
sp = vm.reg_read(a.UC_ARM_REG_SP)
assert pc == 0x63d39fc2 and vm.reg_read(a.UC_ARM_REG_R0) == sp+4 and vm.reg_read(a.UC_ARM_REG_R1) == 12
assert bytes(vm.mem_read(sp+4, 12)) == pack("<BBHII", 1, 0, 0x4121, 0xcafe0001, 0xf001)

vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)  # movie format high-size validator writes back a default
for page, prot in ((0x63bdb000,5),(0x63e43000,1),(0x10000000,3)):
    vm.mem_map(page, 0x1000, prot); vm.mem_write(page, img[page-base:page-base+0x1000] if prot != 3 else bytes(0x1000))
for size, high, ok, after in ((0,0,1,2),(1,0,1,3),(0,1,1,1),(0,3,0,3),(7,0,0,0),(8,0,0,0),(0,11,0,11)):
    vm.mem_write(msg+8, bytes([size,0,0,high]))
    vm.reg_write(a.UC_ARM_REG_R0, msg+8); vm.reg_write(a.UC_ARM_REG_R1, msg+11)
    vm.reg_write(a.UC_ARM_REG_SP, 0x10000800); vm.reg_write(a.UC_ARM_REG_LR, ret|1)
    try:
        vm.emu_start(0x63bdb138|1, 0, count=40)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED and vm.reg_read(a.UC_ARM_REG_PC) == ret
    assert (vm.reg_read(a.UC_ARM_REG_R0), vm.mem_read(msg+11,1)[0]) == (ok, after), (size, high)
print("Policy rows, 0x412d tracer route, 0x4121 refusal record and validator write-back verified")
PY
```

## Full replay and receipt

Save the Python block at the end as `e1904_replay.py`, then run:

```sh
python e1904_replay.py --image /path/to/av-cam.bin --out /tmp/e1904
```

Expected output (two runs, byte-identical receipts):

```text
0x40d4 325 cases [('boundary', '0x63d38394'), ('boundary', '0x63d403e0'), ('logger', '0x6393ff0c')]
0x40de 67 cases [('boundary', '0x638df004'), ('boundary', '0x63d38394'), ('logger', '0x6393ff0c')]
0x4109 903 cases [('boundary', '0x63d38394'), ('boundary', '0x63d403e0'), ('logger', '0x6393ff0c'), ('returned', '0x10002000')]
0x4121 50 cases [('boundary', '0x63d39fc2'), ('logger', '0x6393ff0c'), ('returned', '0x10002000')]
0x4122 55 cases [('boundary', '0x63b13848'), ('boundary', '0x63d38394'), ('logger', '0x6393ff0c'), ('returned', '0x10002000')]
0x412d 72 cases [('boundary', '0x63d38394'), ('logger', '0x6393ff0c'), ('returned', '0x10002000')]
total 1472 cases; receipt sha256 98e2a052031c05fa5b606626bdc8a0effaed146868ab2aeac4cd0d9ab480b308
```

Each suite asserts the stop kind and PC, r0-r3 and the stacked operands at
the stop, the ordered settings writes and every non-stack write outside
the settings window. It also checks the format and name strings at
the verified pointers. A fetch outside the declared windows is recorded
as a boundary with its registers. Fetching 0x6393ff0c is the logger stop,
and fetching the sentinel is the original return. No service return is
substituted. Edge values are 0/1/2/0x7f/0x80/0xff for bytes, plus
0/1/0x7f/0x80/0xff/0x100/0x8000/0xffff for refocus halfwords and full-width
current words such as 0x80000080. Counters start at 0/0x80/0xff. Marker
values are 0/1/2/0xff, and the suites cover both log-bit-0 states, both
post gates and the saved-task exception 0xbf0274.

## Assumptions

- Fixture contents stand in for runtime state: the readiness word, the
  objects behind 0x6434ca54 (+8 -> word +0xfc, +0x2c -> byte +0x2f1), the
  message header word and the completion slots. This record makes no claim
  about how the camera initializes them.
- The dispatcher completion rule (task save, conditional marker clear,
  event byte for flag 0) is the one established in E1777.
- Message bytes are treated as writable, because validator 0x63bdb138
  writes back into the message. A read-only message would turn the 18
  valid high-size-0 cases into faults.

## Failures during this work

The first three replay attempts failed assertions in the harness's own
model, not in firmware behavior. The dispatcher reads the command bytes in
the order +3 then +2. The 0x4121 and 0x4122 stack records lie 0x40 below
the entry stack pointer, not 0x30 or 0x20. In the standalone snippet, the
first instruction budget of 400 expired inside the 285-row lookup loop.
After each fix, all cases ran to the reported stops.

## Not established

- 0x63d403e0 and its varargs sibling 0x63d4040c (278 and 521 call sites
  in the Phase 0 index) gate on a category mask halfword at 0x64430546+6.
  The base pointer is read from 0x645a226c. They post a record through 0x6393f640, which uses
  0x635dd4ac and 0x635dd3e8. Their consumer and whether they are purely
  diagnostic are not established. The repository standard does not treat
  them as logger stops.
- Provider 0x635dd5a8 behind 0x638df004 (E1802, E0783), the message
  service behind 0x63b13848, the refusal consumer 0x63d39fc2 and the
  tracer service behind 0x638ec1b8.
- The consumer of completion slot 0x64407adc and callback 0x63bde101.
- The Linux side of the LIRO boundary (liro.ko) was not examined. Whether
  it ever sends 0x4121 or 0x412d is open.
- Physical camera behavior of any of these settings.

## Next boundary

Characterize the event recorder at 0x63d403e0 and 0x6393f640: identify
the mailbox consumer and the meaning of the category mask. If it is shown
to be a diagnostic sink, a repository-wide rule could treat it like the
logger. Then 0x4109 would have only local paths left, 0x40d4 would reach
0x63bdf5e8 and 0x638b1760, and the 0x40d2 and 0x40c2 rows would advance
too (0x40c2 is DECOMPILED until then, see E1903). 0x40de and 0x40d4 also depend on the 0x635dd5a8 provider. 0x4122
depends on the 0x63b13848 message contract. 0x412d needs either an
accepted tracer service or a decision on 1/1 rows. 0x4121 cannot reach
its callbacks under the 2.00 policy table.

## e1904_replay.py

SHA-256 of the script as published:
`770a19f8c63d4bdd6670622e177edc865a4f11589590ab0c687987f7e4d958a2`.

```python
"""E1904: original-code boundary replay for six LIRO setting commands."""
import hashlib
import json
from argparse import ArgumentParser
from itertools import product
from pathlib import Path
from struct import pack, unpack_from

import capstone
from unicorn import (UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ,
                     UC_HOOK_MEM_WRITE, UC_MEM_FETCH_UNMAPPED, UC_MEM_WRITE, UC_MODE_THUMB,
                     UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError)
from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                               UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP)

SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, TABLE, POLICY = 0x635C6000, 0x645773C8, 0x63F8683E
DISPATCH, LOGGER, CTX = 0x63BE0CD4, 0x6393FF0C, 0x64407C40
GOT_TASK, GOT_LOG = 0x645A2630, 0x645A6BE0
LOG_CTRL, TASK, EVENT_BYTE = 0x643334E8, 0x64408588, 0x6448703C
OBJ, READY = 0x6434CA54, 0x643305E0          # original getter results (fixture contents)
SUB = 0x20000000                              # private sub-objects behind OBJ
PAGE, MSG, STACK, RET = 0x10000000, 0x10000100, 0x10001000, 0x10002000
VAL1, VAL2 = 0x63F86FA0, 0x63E435BC           # original movie format validator tables
COMMON = ((DISPATCH, 0x63BE0DF8), (0x63BDB174, 0x63BDB1A8), (0x63BE06E0, 0x63BE0700),
          (0x637B16C0, 0x637B16CA), (0x63BE0C7C, 0x63BE0C82), (0x63921CC0, 0x63921CC6))
WINDOWS = {   # declared original-code windows per command; any other fetch is a stop
    0x40D4: ((0x63BE0E00, 0x63BE0E7E), (0x63BD9A64, 0x63BD9AE6), (0x63DC42F0, 0x63DC4326)),
    0x40DE: ((0x63BDF684, 0x63BDF6B2), (0x63BD9D9C, 0x63BD9DC6), (0x63BDF5E8, 0x63BDF680)),
    0x4109: ((0x63BDFBC8, 0x63BDFCC6), (0x63DC41DE, 0x63DC41E0), (0x638E8538, 0x638E8540),
             (0x63BDFBB0, 0x63BDFBC4), (0x63BDB108, 0x63BDB132), (0x63BDB138, 0x63BDB16E)),
    0x4121: ((0x63BDC42C, 0x63BDC456), (0x63BD9934, 0x63BD995E), (0x63DC421C, 0x63DC4268),
             (0x63AB877C, 0x63AB88C0)),
    0x4122: ((0x63BDF6C4, 0x63BDF76E), (0x63BD9968, 0x63BD99B6)),
    0x412D: ((0x63BE00FC, 0x63BE021A), (0x63BD7408, 0x63BD7520), (0x63DC41E0, 0x63DC41E6),
             (0x63BDFCE0, 0x63BDFD30)),
}
THUMB = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
ARM = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)


def run(img, cid, entry, payload=b"", hdr=0, marker=0, log=0, post=0, task=0x131313,
        init=(), flag_fc=0, flag_2f1=0, ready=0, r1=None, count=6000):
    """Run original code from `entry` with r0=MSG. Returns stop, writes and register state."""
    windows = COMMON + WINDOWS[cid]
    vm, pages = Uc(UC_ARCH_ARM, UC_MODE_THUMB), {}

    def area(lo, hi, perm, original):
        for page in range(lo & ~0xFFF, (hi + 0xFFF) & ~0xFFF, 0x1000):
            if page not in pages:
                pages[page] = perm
                vm.mem_map(page, 0x1000, perm)
                if original:
                    vm.mem_write(page, img[page - BASE:page - BASE + 0x1000])

    for lo, hi in windows:
        area(lo, hi, UC_PROT_READ | UC_PROT_EXEC, True)
    rw = UC_PROT_READ | UC_PROT_WRITE
    area(TABLE, TABLE + 16 * 285, rw, True)
    area(POLICY, VAL1 + 48, UC_PROT_READ, True)
    area(VAL2, VAL2 + 4 * 88, UC_PROT_READ, True)
    area(GOT_TASK, GOT_TASK + 4, UC_PROT_READ, True)
    area(GOT_LOG, GOT_LOG + 4, UC_PROT_READ, True)
    for lo, hi in ((LOG_CTRL, LOG_CTRL + 0xE1), (READY, READY + 4), (OBJ, OBJ + 0x30),
                   (SUB, SUB + 0x1000), (0x64407000, 0x64409000), (EVENT_BYTE, EVENT_BYTE + 1),
                   (PAGE, PAGE + 0x1000), (STACK, STACK + 0x1000)):
        area(lo, hi, rw, False)
    assert unpack_from("<I", img, GOT_LOG - BASE)[0] == LOG_CTRL
    assert unpack_from("<I", img, GOT_TASK - BASE)[0] == TASK
    vm.mem_write(MSG - 4, pack("<I", hdr) + bytes(payload).ljust(64, b"\0"))
    vm.mem_write(LOG_CTRL + 0x32, bytes([log]))
    vm.mem_write(LOG_CTRL + 0xE0, bytes([post]))
    vm.mem_write(READY, pack("<I", ready))
    vm.mem_write(OBJ + 8, pack("<I", SUB))
    vm.mem_write(OBJ + 0x2C, pack("<I", SUB + 0x400))
    vm.mem_write(SUB + 0xFC, pack("<I", flag_fc))
    vm.mem_write(SUB + 0x400 + 0x2F1, bytes([flag_2f1]))
    index = next(i for i in range(285) if unpack_from("<I", img, TABLE + 16 * i - BASE)[0] == cid)
    vm.mem_write(TABLE + 16 * index + 9, bytes([marker]))
    for address, width, value in init:
        vm.mem_write(address, (value & ((1 << 8 * width) - 1)).to_bytes(width, "little"))
    for reg, value in ((UC_ARM_REG_R0, MSG), (UC_ARM_REG_R1, task if r1 is None else r1),
                       (UC_ARM_REG_SP, STACK + 0x800), (UC_ARM_REG_LR, RET | 1)):
        vm.reg_write(reg, value)
    ev = {"writes": [], "entered": [], "msg_reads": []}
    marks = {w[0]: w for w in windows}

    def regs():
        return [vm.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]

    def stop(kind, pc):
        sp = vm.reg_read(UC_ARM_REG_SP)
        ev["stop"] = (kind, pc, regs(), list(unpack_from("<12I", bytes(vm.mem_read(sp, 48)))))
        vm.emu_stop()

    def code(_, pc, size, __):
        if pc in marks:
            ev["entered"].append(pc)
        if not any(lo <= pc and pc + size <= hi for lo, hi in windows):
            return stop("boundary", pc)
        thumb = vm.reg_read(UC_ARM_REG_CPSR) & 0x20
        insn = next((thumb and THUMB or ARM).disasm(img[pc - BASE:pc - BASE + size], pc), None)
        if insn is None or insn.mnemonic in ("svc", "smc", "hvc", "bkpt", "wfi", "wfe", "udf"):
            stop("unsupported-instruction", pc)

    def mem(_, access, address, size, value, __):
        if STACK <= address < STACK + 0x1000:
            return
        if access == UC_MEM_WRITE:
            ev["writes"].append((address, size, value & ((1 << 8 * size) - 1)))
        elif MSG - 4 <= address < MSG + 64:
            ev["msg_reads"].append((address - MSG, size))

    def invalid(_, access, address, size, value, __):
        if access == UC_MEM_FETCH_UNMAPPED:
            stop({RET: "returned", LOGGER: "logger"}.get(address, "boundary"), address)
        else:
            stop("unmapped-data", address)
        return False

    vm.hook_add(UC_HOOK_CODE, code)
    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, mem)
    vm.hook_add(UC_HOOK_MEM_INVALID, invalid)
    try:
        vm.emu_start(entry | 1, 0, count=count)
    except UcError as exc:
        if "stop" not in ev:
            stop("error:" + str(exc), vm.reg_read(UC_ARM_REG_PC))
    if "stop" not in ev:
        stop("limit", vm.reg_read(UC_ARM_REG_PC))
    ev["index"] = index
    ev["msg_after"] = bytes(vm.mem_read(MSG, 64))
    return ev


def message(cid, body=b"", seed=0):
    p = bytearray((seed + 29 * i) & 0xFF for i in range(64))
    p[2:4] = pack("<H", cid)
    p[8:8 + len(body)] = body
    return bytes(p)


def settings_writes(ev):
    return [w for w in ev["writes"] if 0x64407000 <= w[0] < 0x64409000 and w[0] != TASK]


def completion(ev, cid, task, post, flag):
    """Original dispatcher completion writes after a returned handler (rule from E1777)."""
    want = [(TASK, 4, task)]
    if post and task != 0xBF0274:
        want.append((TABLE + 16 * ev["index"] + 9, 1, 0))
    if flag == 0:
        want.append((EVENT_BYTE, 1, 1))
    return want


def lit(img, va):
    return unpack_from("<I", img, va - BASE)[0]


def cstr(img, va):
    off = va - BASE
    return img[off:img.index(b"\0", off)].decode("ascii")


EDGES = (0, 1, 2, 0x7F, 0x80, 0xFF)


def expect(ev, kind, pc, regs=None, stack=None, settings=None, other=None):
    k, at, r, st = ev["stop"]
    assert (k, at) == (kind, pc), (ev["stop"], kind, hex(pc))
    if regs is not None:
        assert r[:len(regs)] == list(regs), ([hex(x) for x in r], [hex(x) for x in regs])
    if stack is not None:
        assert st[:len(stack)] == list(stack), ([hex(x) for x in st], [hex(x) for x in stack])
    if settings is not None:
        assert settings_writes(ev) == list(settings), (settings_writes(ev), settings)
    if other is not None:
        rest = [w for w in ev["writes"] if not (0x64407000 <= w[0] < 0x64409000) or w[0] == TASK]
        assert sorted(rest) == sorted(other), (rest, other)


def bit4_control(img, cid):
    """Log-control bit 4 (or policy byte 5) routes to the message tracer before the checker."""
    ev = run(img, cid, DISPATCH, message(cid), log=0x10)
    if cid == 0x4121:                         # policy byte 4 is zero: refusal path comes first
        expect(ev, "boundary", 0x63D39FC2)
    else:
        expect(ev, "boundary", 0x63D38394, regs=(MSG,), settings=[])
    return ev


def frame_size(img):
    cid, out = 0x40D4, []
    crop_fmt, set_fmt, cur_fmt, name = 0x63F816F2, 0x63F85309, 0x63F8172C, 0x63F864B9
    for flag, v, log, marker in product((0, 1), EDGES, (0, 1), (0, 2, 0xFF)):
        ev = run(img, cid, DISPATCH, message(cid, bytes([v]), v), marker=marker, log=log, flag_fc=flag)
        eff = 0 if flag else v
        if log:
            expect(ev, "logger", LOGGER, (set_fmt, eff), settings=[(0x64407E2C, 4, eff)])
        else:
            expect(ev, "boundary", 0x63D403E0, (4, 0x203B, eff, 0xFF), settings=[(0x64407E2C, 4, eff)])
        out.append(ev)
    for flag, cur, req in product((0, 1), (0, 1, 0x80, 0xFF, 0x80000080), EDGES):
        ev = run(img, cid, DISPATCH, message(cid, bytes([req])), marker=1, flag_fc=flag,
                 init=[(0x64407E2C, 4, cur)])
        bad = cur != 0 if flag else cur != req
        if bad:
            expect(ev, "logger", LOGGER, (cur_fmt, name, cur, 0 if flag else req), settings=[])
        else:
            expect(ev, "boundary", 0x63D403E0, (4, 0x203B, 0 if flag else req, 0xFF))
        out.append(ev)

    def crop(mode, apsc, frame, flag):
        if mode == 0x1F:
            return 2 if flag else 1
        if mode == 0x20:
            return 2
        return int(frame == 1) if apsc == 1 else int(apsc == 2)
    for flag, frame, mode, apsc, cur in product((0, 1), (0, 1, 2), (0, 7, 0x1F, 0x20), (0, 1, 2, 3), (0, 1, 2)):
        if flag and frame:
            continue
        ev = run(img, cid, DISPATCH, message(cid, bytes([frame])), marker=1, flag_fc=flag,
                 init=[(0x64407E2C, 4, frame), (CTX + 0x90, 4, mode), (CTX + 0x1E8, 4, apsc),
                       (CTX + 0x1F0, 1, cur)])
        want = crop(mode, apsc, frame, flag)
        if want != cur:
            expect(ev, "logger", LOGGER, (crop_fmt, name, cur, want), settings=[])
        else:
            expect(ev, "boundary", 0x63D403E0, (4, 0x203B, frame, 0xFF))
        out.append(ev)
    return out


def view_angle(img):
    cid, out = 0x40DE, []
    init = [(0x64407CB0, 4, 0x11), (0x64407CA4, 4, 0x22), (0x64407E2C, 4, 0x33)]
    for v, log, marker in product(EDGES, (0, 1), (0, 2, 0xFF)):
        ev = run(img, cid, DISPATCH, message(cid, bytes([v]), v), marker=marker, log=log, init=init)
        if log:
            expect(ev, "logger", LOGGER, (0x63F84BAE, v), settings=[(0x64408388, 4, v)])
        else:
            expect(ev, "boundary", 0x638DF004, (0x64407CA0, 0x11, 0x22, 0x33), (v,),
                   settings=[(0x64408388, 4, v)])
        out.append(ev)
    for cur, req in product((0, 1, 0x80, 0xFF, 0x80000080), EDGES):
        ev = run(img, cid, DISPATCH, message(cid, bytes([req])), marker=1,
                 init=init + [(0x64408388, 4, cur)])
        if cur != req:
            expect(ev, "logger", LOGGER, (0x63F81AB9, 0x63F864D1, cur, req), settings=[])
        else:
            expect(ev, "boundary", 0x638DF004, settings=[(0x64408388, 4, req)])
        out.append(ev)
    return out


def movie_ee_init(img):
    cid, out = 0x4109, []
    fmt_ok, fmt_bad = 0x63F84D42, 0x63F84D93
    cur = lambda s, r, a, h: [(CTX + 0x24, 4, s), (CTX + 0x28, 4, r), (CTX + 0x30, 4, a), (CTX + 0x34, 4, h)]
    for ready, marker, post, task in product((1, 0x80000000), (0, 1, 2, 0xFF), (0, 1), (0x131313, 0xBF0274)):
        ev = run(img, cid, DISPATCH, message(cid, bytes([9, 9, 9, 99])), marker=marker, post=post,
                 task=task, ready=ready)
        expect(ev, "returned", RET, (1,), settings=[], other=completion(ev, cid, task, post, 0))
        assert sorted(ev["msg_reads"]) == [(2, 1), (3, 1)] and 0x63DC41DE in ev["entered"]
        out.append(ev)
    t1 = lambda s, r: img[VAL1 - BASE + 6 * s + r] if s <= 7 and r <= 5 else 0
    t2 = lambda s, h: lit(img, VAL2 + 4 * (11 * s + h)) if s <= 7 and h <= 10 else 0
    rows = {unpack_from("<I", img, TABLE + 16 * i - BASE)[0]: i for i in range(285)}
    for s, r, h, post in product(range(9), range(7), range(12), (0, 1)):
        if post and (s, r) not in ((0, 0), (1, 2), (7, 5), (8, 0)):
            continue
        body = bytes([s, r, 3, h, 0x5A, 0xA5])
        ev = run(img, cid, DISPATCH, message(cid, body), marker=1, post=post, init=cur(s, r, 3, h))
        gate = [(TABLE + 16 * rows[0x4000] + 9, 1, 1), (TABLE + 16 * rows[0x40CC] + 9, 1, 1)] if post else []
        valid = t1(s, r) and t2(s, h)
        if valid:
            hh = t2(s, h) & 0xFF if h == 0 else h
            expect(ev, "returned", RET, (1,), settings=[(CTX + 0x24, 4, s), (CTX + 0x28, 4, r),
                   (CTX + 0x30, 4, 3), (CTX + 0x34, 4, hh), (CTX + 0x11C, 4, 0x5A), (CTX + 0x128, 4, 0xA5)],
                   other=gate + completion(ev, cid, 0x131313, post, 0)
                   + ([(MSG + 0xB, 1, hh)] if h == 0 else []))
        else:
            expect(ev, "logger", LOGGER, (fmt_bad, s, r, 3), (h,), settings=[],
                   other=gate + [(TASK, 4, 0x131313)])
        out.append(ev)
    for body in (bytes([1, 2, 3, 4, 0x80, 0xFF]), bytes([0xFF, 0x80, 0x7F, 0, 1, 2])):
        ev = run(img, cid, DISPATCH, message(cid, body), log=1, init=cur(*body[:4]))
        expect(ev, "logger", LOGGER, (fmt_ok, *body[:3]), body[3:6], settings=[])
        out.append(ev)
    base = (1, 2, 3, 4)
    for field, v, log, post in product(range(4), (0, 0x7F, 0x80, 0xFF), (0, 1), (0, 1)):
        body = list(base)
        body[field] = v
        if body[field] == base[field]:
            continue
        p = message(cid, bytes(body + [5, 6]), 0x40 + v)
        ev = run(img, cid, DISPATCH, p, log=log, post=post, init=cur(*base))
        packed = body[0] << 24 | body[1] << 16 | body[2] << 8 | body[3]
        gate = [(TABLE + 16 * rows[0x4000] + 9, 1, 1), (TABLE + 16 * rows[0x40CC] + 9, 1, 1)] if post else []
        expect(ev, "boundary", 0x63D403E0, (4, 0x2044, packed, unpack_from("<I", p, 4)[0]),
               settings=[], other=gate + [(TASK, 4, 0x131313)])
        out.append(ev)
    return out


def lock_on_range(img):
    cid, out = 0x4121, []
    for marker, log, post in product((0, 1, 2), (0, 1), (0, 1)):
        p = message(cid, bytes([1]), marker * 7 + log)
        ev = run(img, cid, DISPATCH, p, marker=marker, log=log, post=post)
        expect(ev, "boundary", 0x63D39FC2, (STACK + 0x800 - 0x40 + 4, 12), settings=[],
               other=[(TASK, 4, 0x131313)])
        assert ev["stop"][3][1:4] == [0x01 | cid << 16, unpack_from("<I", p, 4)[0], 0xF001]
        assert 0x63BD9934 not in ev["entered"] and 0x63BDC42C not in ev["entered"]
        out.append(ev)
    for cur, req in product((0, 1, 0x80, 0xFF, 0x80000078), (0, 1, 0x78, 0x80, 0xFF)):
        ev = run(img, cid, 0x63BD9934, message(cid, bytes([req])), r1=1, init=[(0x64408200, 4, cur)])
        if cur != req:
            expect(ev, "logger", LOGGER, (0x63F815FB, 0x63F85AFB, cur, req), settings=[])
        else:
            expect(ev, "returned", RET, settings=[])
        out.append(ev)
    for v, log in product(EDGES, (0, 1)):
        ev = run(img, cid, 0x63BDC42C, message(cid, bytes([v])), log=log)
        expect(ev, "logger" if log else "returned", LOGGER if log else RET,
               (0x63F837FF, v) if log else (1,), settings=[(0x64408200, 4, v)])
        out.append(ev)
    return out


def refocus(img):
    cid, out = 0x4122, []
    halves = (0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x8000, 0xFFFF)
    for (x, y), count, log in product(((0, 0), (1, 0xFFFF), (0x80, 0x7F), (0x100, 0x8000), (0xFF, 1)),
                                      (0, 0x80, 0xFF), (0, 1)):
        ev = run(img, cid, DISPATCH, message(cid, pack("<HH", x, y)), log=log, init=[(0x64408208, 1, count)])
        c = (count + 1) & 0xFF
        writes = [(0x64408204, 2, x), (0x64408206, 2, y), (0x64408208, 1, c)]
        if log:
            expect(ev, "logger", LOGGER, (0x63F84BE2, x, y, c), settings=writes)
        else:
            expect(ev, "returned", RET, (1,), settings=writes, other=completion(ev, cid, 0x131313, 0, 0))
        out.append(ev)
    for (x, y), flag, log in product(((0, 0), (0x1234, 0xFEDC), (0xFFFF, 0x80)), (1, 0x80, 0xFF), (0, 1)):
        ev = run(img, cid, DISPATCH, message(cid, pack("<HH", x, y)), log=log, flag_2f1=flag,
                 init=[(0x64408204, 2, 7), (0x64408206, 2, 9)])
        expect(ev, "boundary", 0x63B13848, (STACK + 0x800 - 0x40,), settings=[(0x64408414, 1, 1)])
        st = ev["stop"][3]
        assert st[0] == x | y << 16 and st[1] & 0xFFFF == 1 and st[2:4] == [0, 0], [hex(w) for w in st]
        out.append(ev)
    for cx, cy, rx, ry in ((0, 0, 0, 0), (0x80, 0, 0x7F, 0), (0xFFFF, 1, 0xFFFF, 2), (1, 0x8000, 1, 0x8000),
                           (0x100, 0xFF, 0xFF, 0xFF), (0x7F, 0x80, 0x7F, 0x80)):
        ev = run(img, cid, DISPATCH, message(cid, pack("<HH", rx, ry)), marker=1,
                 init=[(0x64408204, 2, cx), (0x64408206, 2, cy), (0x64408208, 1, 0)])
        if cx != rx:
            expect(ev, "logger", LOGGER, (0x63F81644, 0x63F85B37, cx, rx), settings=[])
        elif cy != ry:
            expect(ev, "logger", LOGGER, (0x63F8167F, 0x63F85B37, cy, ry), settings=[])
        else:
            expect(ev, "returned", RET, (1,))
        out.append(ev)
    return out


def af_area_cmp(img):
    cid, out = 0x412D, []
    raw = {unpack_from("<I", img, TABLE + 16 * i - BASE)[0]: unpack_from("<4I", img, TABLE + 16 * i - BASE)
           for i in range(285)}
    assert raw[0x412D][3] == raw[0x4029][3] == 0x63BD7409
    assert img[POLICY + 6 * (cid - 0x4000) - BASE:][:6] == pack("<H", cid) + b"\0\0\1\1"
    for marker, log in product((0, 1, 2, 0xFF), (0, 1, 0x10, 0x11)):
        ev = run(img, cid, DISPATCH, message(cid), marker=marker, log=log)
        expect(ev, "boundary", 0x63D38394, (MSG,), settings=[], other=[(TASK, 4, 0x131313)])
        assert ev["entered"] == [DISPATCH, 0x63BDB174]
        out.append(ev)
    ev = run(img, cid, 0x63BD7408, message(cid, b"", 0)[:8], r1=1)
    expect(ev, "returned", RET, settings=[])
    out.append(ev)
    h = lambda p, o: p[o] | p[o + 1] << 8
    a, b = 0x64407ADC, 0x6440858C
    for seed, count, log, slots in product((0, 0x55, 0xC3), (0, 0x80, 0xFF), (0, 1), ("free", "a", "b")):
        p = message(cid, b"", seed)
        hdr, word4 = 0xA0000000 | seed, unpack_from("<I", p, 4)[0]
        init = [(0x64408124, 1, count)]
        if slots == "a":
            init += [(a + 2, 2, 0x4052), (a + 4, 4, 0x1111), (a + 0xC, 4, 0x63BDE101)]
        if slots == "b":
            init += [(b + 2, 2, 0x4029), (b + 4, 4, 0x2222), (b + 0xC, 4, 0x63BDE14D)]
        ev = run(img, cid, 0x63BE00FC, p, hdr=hdr, log=log, init=init)
        c = (count + 1) & 0xFF
        stores = [(0x64408104, 4, p[8]), (0x64408108, 4, p[0x11]), (0x644080E8, 2, h(p, 9)),
                  (0x644080EA, 2, h(p, 0xB)), (0x6440810C, 2, h(p, 0xD)), (0x6440810E, 2, h(p, 0xF)),
                  (0x64408110, 2, h(p, 0x14)), (0x644081DC, 4, p[0x16]), (0x64408112, 2, h(p, 0x12)),
                  (0x644081E8, 4, p[0x17]), (0x644081EC, 4, p[0x18]), (0x64408114, 4, p[0x19]),
                  (0x64408118, 4, p[0x1A]), (0x6440811C, 4, p[0x1B]), (0x64408120, 4, p[0x1C]),
                  (0x64408124, 1, c)]
        if log:
            expect(ev, "logger", LOGGER, (0x63F84F85, p[8], h(p, 9), h(p, 0xB)),
                   (h(p, 0xD), h(p, 0xF), h(p, 0x14), p[0x16], p[0x17], p[0x18], p[0x19], p[0x1A],
                    p[0x1B], p[0x1C], c), settings=stores)
        elif slots == "a":
            expect(ev, "logger", LOGGER, (0x63F84E11, cid, word4, 0x4052), (0x1111,), settings=stores)
        else:
            slot = [(a + 8, 4, hdr), (a + 0xC, 4, 0x63BDE101), (a, 1, 1), (a + 2, 2, cid), (a + 4, 4, word4)]
            if slots == "b":
                expect(ev, "logger", LOGGER, (0x63F84DD8, cid, word4, 0x4029), (0x2222,),
                       settings=stores + slot)
            else:
                expect(ev, "returned", RET, (1,), settings=stores + slot)
        out.append(ev)
    return out


STRINGS = {0x63F816F2: "[cap_crop_type] cur:%d req:%d", 0x63F8172C: "[e_set_img_frame_size] cur:%d req:%d",
           0x63F864B9: "CheckSetImagerFrameSize", 0x63F85309: "SetImagerFrameSize[%d]",
           0x63F81AB9: "[view_angle_type] cur:%d req:%d", 0x63F864D1: "CheckSetViewAngleType",
           0x63F84BAE: "SET_VIEW_ANGLE_TYPE[%d]", 0x63F84D42: "SET_MOVIE_EE_INIT[size:%d",
           0x63F84D93: "SET_MOVIE_EE_INIT Invalid params", 0x63F815FB: "[movie_af_lock_on_range_level]",
           0x63F85AFB: "CheckSetMovieAFLockOnRange", 0x63F837FF: "MovieAFLockOnRange[%d]",
           0x63F85297: "PID is not supported", 0x63F81644: "[RefocusPoint_X] cur:%d req:%d",
           0x63F8167F: "[RefocusPoint_Y] cur:%d req:%d", 0x63F85B37: "CheckSetMovieAFRefocusPoint",
           0x63F84BE2: "RefocusTrigger[%d, %d, %d]", 0x63F84F85: "SET_AF_AREA_WITH_CMP[",
           0x63F84E11: "before comp[0x%x,0x%x] (FAILED)", 0x63F84DD8: "before comp[0x%x,0x%x] (QUEUEING)"}


SUITES = {0x40D4: frame_size, 0x40DE: view_angle, 0x4109: movie_ee_init,
          0x4121: lock_on_range, 0x4122: refocus, 0x412D: af_area_cmp}


def main():
    ap = ArgumentParser()
    ap.add_argument("--image", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    img = args.image.read_bytes()
    assert len(img) == 16674456 and hashlib.sha256(img).hexdigest() == SHA
    for address, text in STRINGS.items():
        assert text in cstr(img, address), (hex(address), cstr(img, address))
    receipt = {}
    for cid, suite in SUITES.items():
        runs = suite(img) + [bit4_control(img, cid)]
        receipt[hex(cid)] = [{"stop": [e["stop"][0], hex(e["stop"][1]), [hex(x) for x in e["stop"][2]],
                                       [hex(x) for x in e["stop"][3]]],
                              "writes": [[hex(a), w, hex(v)] for a, w, v in e["writes"]],
                              "entered": [hex(x) for x in e["entered"]],
                              "message_after": e["msg_after"].hex()} for e in runs]
        stops = sorted({(e["stop"][0], hex(e["stop"][1])) for e in runs})
        print(hex(cid), len(runs), "cases", stops)
    args.out.mkdir(parents=True, exist_ok=True)
    text = json.dumps(receipt, separators=(",", ":"), sort_keys=True) + "\n"
    (args.out / "receipt.json").write_text(text)
    print("total", sum(map(len, receipt.values())), "cases; receipt sha256",
          hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    main()
```

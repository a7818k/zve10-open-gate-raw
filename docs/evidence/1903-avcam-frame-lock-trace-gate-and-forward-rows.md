# E1903 - Frame-lock trace gate and forward-policy command rows

2026-11-29. The pinned input is ILCE-6400 2.00 av-cam.bin (16,674,456 bytes,
SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e,
flat ORIL, base 0x635c6000). Replays use original Thumb code with Python
3.14.5, Unicorn 2.1.4 and Capstone 5.0.7. As in
[E1777](1777-avcam-compound-imaging-and-lens-correction.md), the command
dispatcher starts at 0x63be0cd4 and receives a private 64-byte message. The
16-byte records at 0x645773c8 identify the checker and setter. A separate
6-byte policy row at 0x63f8683e selects the direct path. Original returns,
task saves, mutable markers and event stores are distinguished from logger
stops. All messages, settings, markers, masks and stacks are constructed
fixtures.

| Review slice | Command IDs |
| --- | --- |
| Frame lock, face select and APS-C setters | `0x40bc`, `0x40c2`, `0x40d2` |
| Forward-policy rows | `0x40bd`, `0x40cc`, `0x40cd` |

| Command | Raw row | Policy | Previous | Result | Cases |
| --- | --- | --- | --- | --- | ---: |
| `0x40c2` Frame lock on SteadyShot | `0x64577e48` | 1/0 | LOCATED | DECOMPILED | 1,634 |
| `0x40bc` Face select | `0x64577e18` | 1/0 | LOCATED | LOCATED, note narrowed | 48 |
| `0x40d2` APS-C mode | `0x64577f58` | 1/0 | LOCATED | LOCATED, note narrowed | 640 |
| `0x40bd` RAW external output | `0x64577e28` | 1/1 | DECOMPILED | DECOMPILED, note narrowed | 186 |
| `0x40cc` Crank control mode | `0x64577ec8` | 1/1 | LOCATED | LOCATED, note narrowed | 250 |
| `0x40cd` Touch spot color | `0x64577ee8` | 1/1 | LOCATED | LOCATED, note narrowed | 154 |

The six cohorts total 2,912 cases. One command changes state.

## Policy row bytes

Original dispatcher code at 0x63be0cfa to 0x63be0d30 indexes the policy row by
command ID minus 0x4000. It reads two bytes after the 16-bit command ID and
two zero bytes. Byte +4 zero calls 0x63dc421c and then logs
`FW: ERROR: PID is not supported: %x` with the row bytes, and the handler
is never called (static reading). Byte +5 nonzero, or log-control bit 4
set, calls 0x63d38394 with r0=message before the checker. All 218 rows
that were SPEC_READY before this record have policy 1/0. The three
forward-policy rows here have policy 1/1. Static reading of 0x63d38394 and
0x638ec1b8 shows the forward path copies the command ID, message word +4,
the word at message-4 and 16 payload bytes from +8 into a record. It then allocates and sends a ulogio message on queue 0x8f013a
([E0525](0525-qemu-a6400-ulogio-queue-unblocks-appframework.md))
without any gate. For policy 1/1, every marker and log state reaches
that transport before the checker. No direct original return exists.

## Trace helper 0x63d403e0

[E0739](0739-a6400-10bit-raw-video-feasibility-and-external-raw-stub.md)
identifies `0x63d403e0(4, id, ...)` calls as ulogio trace events. The
helper calls the original gate 0x6393f5e8 with the low byte of r0. The gate
reads the pointer at 0x645a226c (image value 0x64430546) and its halfword
+6 (0x6443054c, zero in the image). A nonzero mask returns
`(mask >> category) & 1`. A zero mask returns `category != 9`. When the
gate returns zero, the helper returns without stores. Otherwise it writes a
12-byte stack record (halfword category, halfword ID, word r2, word r3)
and calls the transport 0x6393f640 with r1=12. That transport allocates
from queue 0x8f013a, which is the same service as the common logger family.
The replay records an open gate as a stop at the transport 0x6393f640,
outside the local contract. A masked gate is an original return through
the helper. Both states are exercised.

### Standalone trace-gate check

Supply the image to this snippet with Unicorn 2.1.4. It maps the original
helper, gate, gate literal pool and pointer word. The mask halfword is the
only constructed state.

```sh
python - /path/to/av-cam.bin <<'PY'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from sys import argv
import unicorn as u
from unicorn import arm_const as a

img = Path(argv[1]).read_bytes()
assert sha256(img).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base, trace, gate, tx = 0x635c6000, 0x63d403e0, 0x6393f5e8, 0x6393f640
got, mask_obj, stack, ret = 0x645a226c, 0x64430546, 0x10000000, 0x10001000
assert unpack("<I", img[got-base:got+4-base]) == (mask_obj,)

def run(mask, value):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in (trace & ~0xfff, gate & ~0xfff, got & ~0xfff):
        vm.mem_map(page, 0x1000, u.UC_PROT_ALL)
        vm.mem_write(page, img[page-base:page-base+0x1000])
    vm.mem_map(mask_obj & ~0xfff, 0x1000, u.UC_PROT_READ)
    vm.mem_write(mask_obj+6, pack("<H", mask))
    vm.mem_map(stack, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    for reg, v in ((a.UC_ARM_REG_R0, 4), (a.UC_ARM_REG_R1, 0x202e), (a.UC_ARM_REG_R2, value),
                   (a.UC_ARM_REG_R3, value), (a.UC_ARM_REG_SP, stack+0x800), (a.UC_ARM_REG_LR, ret|1)):
        vm.reg_write(reg, v)
    seen = []
    def bounded(machine, pc, size, _):
        if pc == tx:
            seen.append(bytes(machine.mem_read(machine.reg_read(a.UC_ARM_REG_R0), 12)))
            machine.emu_stop()
            return
        assert trace <= pc < 0x63d4040c or gate <= pc < 0x6393f606, hex(pc)
    vm.hook_add(u.UC_HOOK_CODE, bounded)
    try:
        vm.emu_start(trace|1, 0, count=40)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED and vm.reg_read(a.UC_ARM_REG_PC) == ret
        return "returned"
    assert seen and vm.reg_read(a.UC_ARM_REG_R1) == 12
    return unpack("<HHII", seen[0])

for mask in (0xffef, 0x0001, 0x8000):
    assert run(mask, 0x80) == "returned"
for mask in (0, 0x10, 0xffff):
    assert run(mask, 0x80) == (4, 0x202e, 0x80, 0x80)
print("Trace gate verified: category 4 returns when masked, else reaches the transport")
PY
```

## Per-command results

### 0x40c2 Frame lock on SteadyShot (DECOMPILED)

Raw row `{0x40c2, 0x63bdf5c5, flag 0, 0x63bd9301}`, policy 1/0. The checker
0x63bd9300 compares u8 0x644083a5 with u8 message+8 only for marker 1.
A mismatch tail-calls 0x6393ff0c. The call carries format 0x63f80cb9
`FW: LiroSeq ParamCheckErr@%s[uc_frame_lock_on] cur:%d req:%d`, name
0x63f857f1 `CheckSetFrameLockOnSteadyShot`, r2=current and r3=request.
LR is the dispatcher return 0x63be0d49. The setter
0x63bdf5c4 stores message+8 as u8 at 0x644083a5. It then calls
0x63d403e0(4, 0x202e, message+8, message+8) and returns 1. Neither checker
nor setter reads the log-control byte. The only read is the dispatcher's bit-4 test,
counted once per case.

Case matrix: request 0/1/2/0x7f/0x80/0xff x current 0/1/0x7f/0x80/0xff x
markers 0/1/2/0xff x log bit 0 clear/set x six trace masks (0, 0x10, 0xffff
open; 0xffef, 0x0001, 0x8000 masked). The post gate and task are varied
(post 0, post 1 with ordinary task, post 1 with task 0xbf0274) for one
equal and one unequal request/current pair. Outcomes:

- 324 checker-logger stops, all marker 1 with current != request. No
  setter store occurs, and the only store is the task save.
- 654 trace-transport stops. The setter store precedes the stop. The stack record decodes to
  (4, 0x202e, request, request), r1=12 and LR 0x63d40409.
- 654 original returns with r0=1. Completion writes are the task save, record +9 cleared when
  the post gate is set and the task is not 0xbf0274, and event byte
  0x6448703c=1 because record +8 is zero.
- 2 negative controls with log-control bit 4 set. These stop at 0x63d38394 with
  r0=message and the checker is never entered.

State: DECOMPILED, not SPEC_READY. The setter calls 0x63d403e0
unconditionally (BL at 0x63bdf5da). With the image value of the mask
halfword (0x6443054c = 0, through pointer 0x645a226c = 0x64430546) the gate
returns 1 for category 4, so every setter run in the image state leaves
local code at the transport 0x6393f640. The 654 original returns need a
constructed mask (0xffef, 0x0001 or 0x8000), and E1904 does not treat
0x63d403e0/0x6393f640 as a logger stop. This record first set 0x40c2 to
SPEC_READY by counting the open-gate transport as a logger stop; a later
re-check lowered it to DECOMPILED for that reason. The replay and its
receipt are unchanged.

### 0x40bc Face select (LOCATED)

Record +8 is 1, so completion writes no event byte. The checker is the shared BX LR stub
0x63dc41de. The setter copies message+8 to a stack byte. With log bit 0 set
it first calls 0x6393ff0c with format 0x63f84c3e `FW: SET_FACE_SELECT[%d]`
and r1=message+8. It then calls 0x63b13a30 with the byte address. That
function calls the allocator 0x63b1ce9c (r1=5, LR 0x63b13a3d) before any
store. The replay stops there and verifies the face byte through r4. Static
reading: after a successful allocation it writes 1 and 0x25 at buffer
+0/+1 and the face byte at +4 before calling 0x63b1cf9c. That queue path
is not executed. Outcomes: 24 handler-logger and 24 allocator-boundary stops.

### 0x40d2 APS-C mode (LOCATED)

The setter stores 0 (dependent object word +0xfc nonzero) or message+8 in
word 0x64407e28. With log bit 0 set it first logs format 0x63f85324
`FW: SetAPSCMode[%d]` with the stored word. It then calls
0x63d403e0(4, 0x2039, word, 0xff). An open gate stops at 0x6393f640 with
that record. With the gate masked the setter stores
0x63dc42f0(mode, APS-C word, frame-size word) in byte 0x64407e30. The
selector matches E1789. It runs the local lens policy 0x63bdb02c with its getter, then stops at
0x638b1760 with r0=0x64407c40 (LR 0x63be0f13). Static reading shows that
call reaching 0x638b1d0c and 0x638b61b0, a large settings-apply path that
itself calls 0x63d403e0 and further services. It is not executed, so no
original return is established. Cases cover request 0/1/2/0x80/0xff, gate
0/1, capture modes 0/7/0x1f/0x20, frame size 0/1, markers 0/1, both log
states and masked/open gates. Outcomes: 320 handler-logger, 160
trace-transport and 160 settings-apply stops. E1789 covers checker
mismatches.

### Forward-policy rows 0x40bd, 0x40cc, 0x40cd (unchanged state)

All 48 dispatcher cases per row stop at 0x63d38394 with r0=message and LR
0x63be0d35. They span six requests, four markers and both log states. The
only store is the task save. Checker and setter are not entered.
The checker and setter were then entered directly, with r0=message and
r1=marker, to narrow their notes.

| Row | Checker fields (marker 1, first mismatch stops at 0x6393ff0c) | Setter stores, then boundary |
| --- | --- | --- |
| `0x40bd` | word 0x644084b8 vs u8 +8 (0x63f80c04 raw_external_output); word 0x644084bc vs u8 +9 (0x63f80c44 output_mode); word 0x644084c0 vs u32le +0xa (0x63f8025c front_eshutter); name 0x63f85bc2 | the three words; logger 0x63f85108 if log bit 0; service 0x63bdfce0 (0x40bd, u32le +4, word at message-4, 0x63bdc8d9) |
| `0x40cc` | only if byte 0x645a21e0 (image value 1) is nonzero: word 0x64407d5c vs u8 +8 (0x63f8140a image_frame_rate); word 0x64407d68 vs u8 +0xb (0x63f81447 slow_rec_quality); name 0x63f865e7 | words 0x64407d5c/60/64/68 from +8..+0xb; logger 0x63f84f45 if log bit 0; byte 0x644d0f1b via 0x63bd65ac(0x2062); service 0x63bdfce0 (0x40cc, u32le +4, word at message-4, 0x63bdc56d) |
| `0x40cd` | u16 0x644082d8 vs u16le +8 (0x63f81484 touch_spot_color_X); u16 0x644082da vs u16le +0xa (0x63f814c3 touch_spot_color_Y); name 0x63f86663 | both halfwords and byte 1 at 0x644082dc; logger 0x63f84ff4 if log bit 0; service 0x63bdfce0 (0x40cd, u32le +4, word at message-4, 0x63bddfa5) |

Checker cases use payload fills 0/0x7f/0x80/0xff, four markers, all-equal
fields and each field off by +1 or +0x80. The crank gate is 0 and 1.
Equal fields, other markers and a zero crank gate return without stores.
For 0x40cc, static reading shows that after either mismatch the code continues
after the logger to 0x638e8bd4(0x40cc) and 0x638e87a8. This is not executed. 0x63dc41e0
is a two-instruction getter of the word at message-4, not an unresolved
callee as the earlier 0x40cd note stated. Setter cases use five payload
fills and both log states.

## Reproduction

Save the Python block below as `e1903_replay.py` and supply the image:

```sh
python e1903_replay.py --image /path/to/av-cam.bin --out /tmp/e1903.json
```

Expected output lines:

```text
0x40c2 0x64577e48 1634 {"bit4-forward": 2, "checker-logger": 324, "returned": 654, "trace-stop": 654}
0x40bc 0x64577e18 48 {"allocator-boundary": 24, "handler-logger": 24}
0x40d2 0x64577f58 640 {"handler-logger": 320, "settings-apply-boundary": 160, "trace-stop": 160}
0x40bd 0x64577e28 186 {"checker-logger": 24, "checker-return": 104, "dispatch-forward": 48, "handler-logger": 5, "service-boundary": 5}
0x40cc 0x64577ec8 250 {"checker-logger": 16, "checker-return": 176, "dispatch-forward": 48, "handler-logger": 5, "service-boundary": 5}
0x40cd 0x64577ee8 154 {"checker-logger": 16, "checker-return": 80, "dispatch-forward": 48, "handler-logger": 5, "service-boundary": 5}
total 2912
```

Two runs wrote the same receipt, SHA-256
`0dc0e9c0a3fa2fc00a21cf366078644ce63fd5723b35b6d843b8cf3760235af0`.
Every case asserts its own expectations, so any deviation raises.

The harness maps whole 4 KiB pages for each declared window, with original
bytes where the page lies inside the image. Access control is done by hooks,
not page permissions. Instructions must lie inside declared original code
windows, which include literal pools. Reads must lie inside declared code,
original data or fixture windows. Writes must lie inside fixture windows or
the record table. Any fetch outside the code windows is a stop, named
returned, logger, trace-transport, forward or call. Fixture windows are
zero-filled before the case values are written. SVC, SMC, HVC, BKPT, WFI,
WFE and UDF are refused.

## Assumptions

- The trace-mask halfword at 0x6443054c is runtime state. Its image value
  is zero, which leaves category 4 open. The value on a running camera is
  not established, so both gate states are recorded separately.
- E0739 and E0525 identify the 0x63d403e0 IDs as ulogio trace events and
  queue 0x8f013a as the ulogio service. That does not make 0x6393f640 a
  logger stop (E1904), so open-gate runs are stops outside the local
  contract. The transport itself is not executed.
- Context words, the dependent object pointer at 0x6434ca5c, the lens
  object word 0x64330ac4 and the crank gate byte are constructed values.
  For 0x40c2 only 0x644083a5 and the dispatcher globals are read.

## Failures and corrections during the work

- The first run stopped inside the 0x40bd checker with a memory-boundary at
  0x63bd92c8. The declared window ended before its last literal. The setter
  windows of all three forward rows were also short. The windows were
  extended to cover the literal pools, and no assertion was relaxed.
- The bit-4 negative control first reported "unmapped" because
  0x63d38394's page was not mapped. Unmapped fetches now use the same stop
  names as in-page stops.
- `gh` was not authenticated in this environment, so open pull requests
  could not be checked before work started.

## Not established

- Any consumer of 0x644083a5, or any SteadyShot or frame-lock effect on
  hardware.
- The trace transport, queue 0x8f013a delivery and the production trace
  mask value.
- The face-select queue send (0x63b1ce9c/0x63b1cf9c) and the APS-C
  settings-apply path (0x638b1760 onward). The forward-row setter runs stop
  at the completion helper 0x63bdfce0. That helper is local code (its only
  calls go to the logger 0x6393ff0c, BL at 0x63bdfd10 and 0x63bdfd24) and
  E1902 replays it; it is not executed here.
- An original return for any policy 1/1 row. The ungated forward path
  prevents one in this harness.
- Color encoding, crank trigger or recording effects, and RAW external
  output behavior.

## Next boundary

The three forward rows and 0x40bc need a model of the ulogio/UIPC
allocation and send contract (0x635dd4ac, 0x635dd3e8, 0x638ec1b8 and
0x63b1ce9c/0x63b1cf9c) that returns without inventing results. 0x40d2 needs
the settings-apply path at 0x638b1760, starting with 0x638b1d0c's 0x22-way
mode table.

## Complete replay

```python
"""E1903 original-code replay for six LIRO settings rows (0x40bc 0x40bd 0x40c2 0x40cc 0x40cd 0x40d2)."""
import argparse
import hashlib
import json
from itertools import product
from pathlib import Path
from struct import pack, unpack_from

import capstone
import unicorn as u
from unicorn import arm_const as a

SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, TABLE, POLICY = 0x635C6000, 0x645773C8, 0x63F8683E
DISPATCH, LOOKUP, POST, EVENT, SETTINGS = 0x63BE0CD4, 0x63BDB174, 0x63BE06E0, 0x637B16C0, 0x63BE0C7C
LOGGER, FORWARD = 0x6393FF0C, 0x63D38394
TRACE, GATE, TRACE_TX = 0x63D403E0, 0x6393F5E8, 0x6393F640
GOT_LOG, GOT_TASK, GOT_MASK = 0x645A6BE0, 0x645A2630, 0x645A226C
LOG_CTRL, TASK, EVENT_BYTE, MASK_OBJ = 0x643334E8, 0x64408588, 0x6448703C, 0x64430546
CTX = 0x64407C40
HDR, MSG, STACK, RET = 0x1000000C, 0x10000010, 0x10001000, 0x10002000
REGS = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)
CS = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
EDGES = (0, 1, 2, 0x7F, 0x80, 0xFF)
MARKERS = (0, 1, 2, 0xFF)
# Trace-mask halfword values: 0 and bit-4-set enable category 4, the others disable it.
MASKS = {0: True, 0x10: True, 0xFFFF: True, 0xFFEF: False, 0x0001: False, 0x8000: False}
COMMON_CODE = ((DISPATCH, 0x63BE0DF8), (LOOKUP, 0x63BDB1A8), (POST, 0x63BE0710),
               (EVENT, 0x637B16D0), (SETTINGS, 0x63BE0C88))
TRACE_CODE = ((TRACE, 0x63D4040C), (GATE, 0x6393F610))
COMMON_DATA = ((TABLE, TABLE + 16 * 285), (POLICY, POLICY + 6 * 315), (GOT_TASK, GOT_TASK + 4),
               (GOT_LOG, GOT_LOG + 4), (GOT_MASK, GOT_MASK + 4))


STOPS = {RET: "returned", LOGGER: "logger", TRACE_TX: "trace-transport", FORWARD: "forward"}


def replay(image, entry, regs, code, data, fixtures, init, limit=4000, marker=None):
    """Run original Thumb code from entry.

    code: executable windows (original bytes, literal pools included).
    data: read-only original windows.  fixtures: constructed windows, zero
    filled, readable and writable.  Any fetch outside code is a stop.
    """
    cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = set()
    for lo, hi in (*code, *data, *fixtures, (HDR, MSG + 64), (STACK, STACK + 4096)):
        for page in range(lo & ~0xFFF, (hi + 0xFFF) & ~0xFFF, 0x1000):
            if page not in pages:
                pages.add(page)
                cpu.mem_map(page, 0x1000, u.UC_PROT_ALL)
                if BASE <= page < BASE + len(image):
                    cpu.mem_write(page, image[page - BASE:page - BASE + 0x1000])
    for lo, hi in fixtures:
        cpu.mem_write(lo, bytes(hi - lo))
    if marker is not None:
        cpu.mem_write(marker[0], bytes([marker[1]]))
    for address, width, value in init:
        assert any(lo <= address and address + width <= hi for lo, hi in (*fixtures, (HDR, MSG + 64))), hex(address)
        cpu.mem_write(address, value.to_bytes(width, "little"))
    for reg, value in (*zip(REGS, regs), (a.UC_ARM_REG_SP, STACK + 0x800), (a.UC_ARM_REG_LR, RET | 1)):
        cpu.reg_write(reg, value)
    ev = {"pcs": [], "reads": [], "stores": []}
    readable = (*code, *data, *fixtures, (HDR, MSG + 64))
    writable = (*fixtures, (TABLE, TABLE + 16 * 285))

    def stop(kind, pc):
        ev["stop"] = kind
        ev["pc"] = pc
        ev["lr"] = cpu.reg_read(a.UC_ARM_REG_LR)
        ev["regs"] = [cpu.reg_read(r) for r in REGS]
        ev["r4"] = cpu.reg_read(a.UC_ARM_REG_R4)
        sp = cpu.reg_read(a.UC_ARM_REG_SP)
        ev["sp"] = sp
        ev["stack"] = bytes(cpu.mem_read(sp, 64)) if STACK <= sp < STACK + 4096 - 64 else b""
        cpu.emu_stop()

    def on_code(_, pc, size, __):
        if not any(lo <= pc and pc + size <= hi for lo, hi in code):
            stop(STOPS.get(pc, "call"), pc)
            return
        insn = next(CS.disasm(image[pc - BASE:pc - BASE + size], pc), None)
        if insn is None or insn.mnemonic in ("svc", "smc", "hvc", "bkpt", "wfi", "wfe", "udf"):
            stop("unsupported-instruction", pc)
            return
        ev["pcs"].append(pc)

    def on_mem(_, kind, address, size, value, __):
        if STACK <= address and address + size <= STACK + 4096:
            return
        if kind == u.UC_MEM_READ:
            if any(lo <= address and address + size <= hi for lo, hi in readable):
                if not any(lo <= address < hi for lo, hi in code):
                    ev["reads"].append((address, size))
                return
        elif any(lo <= address and address + size <= hi for lo, hi in writable):
            ev["stores"].append((cpu.reg_read(a.UC_ARM_REG_PC), address, size, value & ((1 << (8 * size)) - 1)))
            return
        stop("memory-boundary", address)

    def on_invalid(_, kind, address, size, value, __):
        if kind == u.UC_MEM_FETCH_UNMAPPED:
            stop(STOPS.get(address, "call"), address)
        else:
            stop("unmapped", address)
        return False

    cpu.hook_add(u.UC_HOOK_CODE, on_code)
    cpu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, on_mem)
    cpu.hook_add(u.UC_HOOK_MEM_INVALID, on_invalid)
    try:
        cpu.emu_start(entry | 1, 0, count=limit)
    except u.UcError as exc:
        if "stop" not in ev:
            stop(f"error:{exc}", cpu.reg_read(a.UC_ARM_REG_PC))
    if "stop" not in ev:
        stop("limit", cpu.reg_read(a.UC_ARM_REG_PC))
    return Event(ev)


class Event(dict):
    def __repr__(self):
        return repr({k: (hex(v) if isinstance(v, int) else [hex(x) for x in v] if k == "regs" else v)
                     for k, v in self.items() if k in ("stop", "pc", "lr", "regs", "stores")})


def row(image, cid):
    for i in range(285):
        r = unpack_from("<4I", image, TABLE + 16 * i - BASE)
        if r[0] == cid:
            return i, r
    raise KeyError(hex(cid))


def message(cid, fill):
    p = bytearray((fill + 37 * k) & 0xFF for k in range(64))
    p[2:4] = pack("<H", cid)
    return p


def dispatch_fixtures(extra):
    return ((LOG_CTRL + 0x32, LOG_CTRL + 0x33), (LOG_CTRL + 0xE0, LOG_CTRL + 0xE1), (TASK, TASK + 4),
            (EVENT_BYTE, EVENT_BYTE + 1), (MASK_OBJ + 6, MASK_OBJ + 8), *extra)


def dispatch_init(payload, log, post, mask, extra):
    return [(MSG, 64, int.from_bytes(payload, "little")), (HDR, 4, 0x5A5A0001),
            (LOG_CTRL + 0x32, 1, log), (LOG_CTRL + 0xE0, 1, post), (MASK_OBJ + 6, 2, mask), *extra]


def completion(index, flag, post, task):
    out = [(TASK, 4, task)]
    if post and task != 0xBF0274:
        out.append((TABLE + 16 * index + 9, 1, 0))
    if flag == 0:
        out.append((EVENT_BYTE, 1, 1))
    return out


def run_dispatch(image, index, payload, marker, log, post, task, mask, code, data, fixtures, init):
    full_init = dispatch_init(payload, log, post, mask, init)
    ev = replay(image, DISPATCH, (MSG, task, 0, 0), COMMON_CODE + code, COMMON_DATA + data,
                dispatch_fixtures(fixtures), full_init, marker=(TABLE + 16 * index + 9, marker))
    return ev


# ---------------------------------------------------------------- 0x40c2
FL_HANDLER, FL_CHECKER, FL_STATE = 0x63BDF5C4, 0x63BD9300, 0x644083A5
FL_FMT, FL_NAME = 0x63F80CB9, 0x63F857F1


def frame_lock(image):
    cid = 0x40C2
    index, r = row(image, cid)
    assert r == (cid, FL_HANDLER | 1, 0, FL_CHECKER | 1)
    assert image[POLICY + 6 * (cid - 0x4000) - BASE:][:6] == pack("<H", cid) + b"\0\0\1\0"
    assert cstr(image, FL_FMT) == "FW: LiroSeq ParamCheckErr@%s[uc_frame_lock_on] cur:%d req:%d"
    assert cstr(image, FL_NAME) == "CheckSetFrameLockOnSteadyShot"
    code = ((FL_HANDLER, 0x63BDF5E8), (FL_CHECKER, 0x63BD9334), *TRACE_CODE)
    fixtures = ((FL_STATE, FL_STATE + 1),)
    cases, tally = 0, {}
    for v, cur, marker, log, mask in product(EDGES, (0, 1, 0x7F, 0x80, 0xFF), MARKERS, (0, 1), MASKS):
        for post, task in ((0, 0x131313), (1, 0x131313), (1, 0xBF0274)):
            if (post, task) != (0, 0x131313) and (v, cur) not in ((1, 1), (0x80, 0)):
                continue
            payload = message(cid, v)
            payload[8] = v
            ev = run_dispatch(image, index, payload, marker, log, post, task, mask, code, (), fixtures,
                              [(FL_STATE, 1, cur)])
            handler_stores = [(ad, w, val) for pc, ad, w, val in ev["stores"] if FL_HANDLER <= pc < 0x63BDF5E8]
            other = [(ad, w, val) for pc, ad, w, val in ev["stores"] if not FL_HANDLER <= pc < 0x63BDF5E8]
            checker_reads = sorted({x for x in ev["reads"] if x in ((MSG + 8, 1), (FL_STATE, 1))})
            # Only the dispatcher's bit-4 test reads the log-control byte; checker and setter never do.
            assert ev["reads"].count((LOG_CTRL + 0x32, 1)) == 1, ev["reads"]
            assert FL_CHECKER in ev["pcs"]
            if marker == 1:
                assert checker_reads == sorted([(MSG + 8, 1), (FL_STATE, 1)]), ev["reads"]
            else:
                assert (FL_STATE, 1) not in ev["reads"]
            if marker == 1 and cur != v:
                assert ev["stop"] == "logger" and ev["regs"] == [FL_FMT, FL_NAME, cur, v], ev
                assert ev["lr"] == 0x63BE0D49 and (MASK_OBJ + 6, 2) not in ev["reads"]
                assert FL_HANDLER not in ev["pcs"] and not handler_stores
                assert other == [(TASK, 4, task)]
                kind = "checker-logger"
            else:
                assert FL_HANDLER in ev["pcs"] and handler_stores == [(FL_STATE, 1, v)], ev
                assert 0x63D403F2 in ev["pcs"] and ev["reads"].count((MASK_OBJ + 6, 2)) == 1
                assert (GOT_MASK, 4) in ev["reads"]
                if MASKS[mask]:
                    assert ev["stop"] == "trace-transport", ev
                    off = ev["regs"][0] - ev["sp"]
                    assert ev["regs"][1] == 0xC and off == 4 and ev["lr"] == 0x63D40409, ev
                    assert unpack_from("<HHII", ev["stack"], off) == (4, 0x202E, v, v), ev
                    assert other == [(TASK, 4, task)]
                    kind = "trace-stop"
                else:
                    assert ev["stop"] == "returned" and ev["regs"][0] == 1, ev
                    assert sorted(other) == sorted(completion(index, 0, post, task)), (other, ev)
                    kind = "returned"
            assert ev["pc"] == {"checker-logger": LOGGER, "trace-stop": TRACE_TX, "returned": RET}[kind]
            tally[kind] = tally.get(kind, 0) + 1
            cases += 1
    # Negative control: log-control bit 4 diverts to the forward path before the checker.
    for log in (0x10, 0x11):
        payload = message(cid, 1)
        ev = run_dispatch(image, index, payload, 1, log, 0, 0x131313, 0xFFEF, code, (), fixtures, [(FL_STATE, 1, 1)])
        assert ev["stop"] == "forward" and ev["regs"][0] == MSG and FL_CHECKER not in ev["pcs"], ev
        tally["bit4-forward"] = tally.get("bit4-forward", 0) + 1
        cases += 1
    return {"id": cid, "row": TABLE + 16 * index, "cases": cases, "outcomes": tally}


# ---------------------------------------------------------------- 0x40bc
FS_HANDLER, FS_SEND, FS_ALLOC = 0x63BDF8D4, 0x63B13A30, 0x63B1CE9C


def face_select(image):
    cid = 0x40BC
    index, r = row(image, cid)
    assert r == (cid, FS_HANDLER | 1, 1, 0x63DC41DF)
    assert image[POLICY + 6 * (cid - 0x4000) - BASE:][:6] == pack("<H", cid) + b"\0\0\1\0"
    code = ((FS_HANDLER, 0x63BDF90C), (0x63DC41DE, 0x63DC41E0), (FS_SEND, 0x63B13A78))
    tally, cases = {}, 0
    for v, marker, log in product(EDGES, MARKERS, (0, 1)):
        payload = message(cid, v)
        payload[8] = v
        ev = run_dispatch(image, index, payload, marker, log, 1, 0x131313, 0xFFEF, code, (), (), [])
        assert [s[1:] for s in ev["stores"]] == [(TASK, 4, 0x131313)], ev["stores"]
        assert FS_HANDLER in ev["pcs"]
        if log & 1:
            assert ev["stop"] == "logger" and ev["regs"][:2] == [0x63F84C3E, v], ev
            assert cstr(image, 0x63F84C3E) == "FW: SET_FACE_SELECT[%d]"
            kind = "handler-logger"
        else:
            assert ev["stop"] == "call" and ev["pc"] == FS_ALLOC and ev["regs"][1] == 5, ev
            assert ev["lr"] == 0x63B13A3D
            # r0 is the callee's own result slot; r4 keeps the address of the handler's stack byte.
            assert ev["regs"][0] == ev["sp"] + 4
            assert 0 <= ev["r4"] - ev["sp"] < 64 and ev["stack"][ev["r4"] - ev["sp"]] == v, ev
            kind = "allocator-boundary"
        tally[kind] = tally.get(kind, 0) + 1
        cases += 1
    return {"id": cid, "row": TABLE + 16 * index, "cases": cases, "outcomes": tally}


# ---------------------------------------------------------------- 0x40d2
AP_HANDLER, AP_CHECKER = 0x63BE0E9C, 0x63BD99C8
CROP, LENS, LENS_GET, OBJGET = 0x63DC42F0, 0x63BDB02C, 0x63BDAFFC, 0x63921CC0
HEAD, OBJECT = 0x6434CA54, 0x10003000
LENS_GOT, LENS_OBJ = 0x645A3998, 0x64330A94


def selector(mode, aps, frame, gate):
    if mode == 0x1F:
        return 2 if gate else 1
    if mode == 0x20:
        return 2
    if aps == 1:
        return int(frame == 1)
    return int(aps == 2)


def apsc(image):
    cid = 0x40D2
    index, r = row(image, cid)
    assert r == (cid, AP_HANDLER | 1, 0, AP_CHECKER | 1)
    assert image[POLICY + 6 * (cid - 0x4000) - BASE:][:6] == pack("<H", cid) + b"\0\0\1\0"
    assert unpack_from("<I", image, LENS_GOT - BASE)[0] == LENS_OBJ
    code = ((AP_HANDLER, 0x63BE0F34), (AP_CHECKER, 0x63BD9A64), (OBJGET, 0x63921CCC),
            (CROP, 0x63DC4326), (LENS_GET, LENS), (LENS, 0x63BDB108), *TRACE_CODE)
    data = ((LENS_GOT, LENS_GOT + 4),)
    fixtures = ((HEAD + 8, HEAD + 12), (OBJECT + 0xFC, OBJECT + 0x100), (CTX + 0x90, CTX + 0x94),
                (CTX + 0x14C, CTX + 0x180), (CTX + 0x1E8, CTX + 0x1F1), (LENS_OBJ + 0x30, LENS_OBJ + 0x34))
    tally, cases = {}, 0
    for v, gate, mode, frame, marker, log, mask in product(
            (0, 1, 2, 0x80, 0xFF), (0, 1), (0, 7, 0x1F, 0x20), (0, 1), (0, 1), (0, 1), (0xFFEF, 0)):
        payload = message(cid, v)
        payload[8] = v
        cur = 0 if gate else v
        init = [(HEAD + 8, 4, OBJECT), (OBJECT + 0xFC, 4, gate), (CTX + 0x90, 4, mode),
                (CTX + 0x1E8, 4, cur), (CTX + 0x1EC, 4, frame),
                (CTX + 0x1F0, 1, selector(mode, cur, frame, gate))]
        ev = run_dispatch(image, index, payload, marker, log, 1, 0x131313, mask, code, data, fixtures, init)
        hs = [(ad, w, val) for pc, ad, w, val in ev["stores"] if AP_HANDLER <= pc < 0x63BE0F34]
        stored = 0 if gate else v
        assert AP_HANDLER in ev["pcs"], ev
        assert hs[0] == (CTX + 0x1E8, 4, stored), hs
        if log & 1:
            assert ev["stop"] == "logger" and ev["regs"][:2] == [0x63F85324, stored] and len(hs) == 1, ev
            kind = "handler-logger"
        elif MASKS[mask]:
            assert ev["stop"] == "trace-transport" and len(hs) == 1, ev
            off = ev["regs"][0] - ev["sp"]
            assert off == 4 and ev["regs"][1] == 0xC
            assert unpack_from("<HHII", ev["stack"], off) == (4, 0x2039, stored, 0xFF)
            kind = "trace-stop"
        else:
            assert hs[1] == (CTX + 0x1F0, 1, selector(mode, stored, frame, gate)), hs
            assert ev["stop"] == "call" and ev["pc"] == 0x638B1760 and ev["regs"][0] == CTX, ev
            assert ev["lr"] == 0x63BE0F13 and LENS in ev["pcs"]
            kind = "settings-apply-boundary"
        tally[kind] = tally.get(kind, 0) + 1
        cases += 1
    return {"id": cid, "row": TABLE + 16 * index, "cases": cases, "outcomes": tally}


# ---------------------------------------------------------------- 1/1 rows
SERVICE = 0x63BDFCE0
FORWARD_ROWS = {
    0x40BD: dict(handler=0x63BE0648, hend=0x63BE06D4, checker=0x63BD9248, cend=0x63BD92CC,
                 logfmt=0x63F85108, callback=0x63BDC8D9,
                 stores=lambda p: [(CTX + 0x878, 4, p[8]), (CTX + 0x87C, 4, p[9]),
                                   (CTX + 0x880, 4, int.from_bytes(p[10:14], "little"))],
                 fields=[(CTX + 0x878, 4, lambda p: p[8], 0x63F80C04),
                         (CTX + 0x87C, 4, lambda p: p[9], 0x63F80C44),
                         (CTX + 0x880, 4, lambda p: int.from_bytes(p[10:14], "little"), 0x63F8025C)],
                 name=0x63F85BC2),
    0x40CC: dict(handler=0x63BE0074, hend=0x63BE00FC, checker=0x63BD9750, cend=0x63BD97C4,
                 logfmt=0x63F84F45, callback=0x63BDC56D,
                 stores=lambda p: [(CTX + 0x11C, 4, p[8]), (CTX + 0x120, 4, p[9]), (CTX + 0x124, 4, p[10]),
                                   (CTX + 0x128, 4, p[11])],
                 fields=[(CTX + 0x11C, 4, lambda p: p[8], 0x63F8140A),
                         (CTX + 0x128, 4, lambda p: p[11], 0x63F81447)],
                 name=0x63F865E7),
    0x40CD: dict(handler=0x63BE02A4, hend=0x63BE0328, checker=0x63BD97C4, cend=0x63BD9824,
                 logfmt=0x63F84FF4, callback=0x63BDDFA5,
                 stores=lambda p: [(CTX + 0x698, 2, int.from_bytes(p[8:10], "little")),
                                   (CTX + 0x69A, 2, int.from_bytes(p[10:12], "little")), (CTX + 0x69C, 1, 1)],
                 fields=[(CTX + 0x698, 2, lambda p: int.from_bytes(p[8:10], "little"), 0x63F81484),
                         (CTX + 0x69A, 2, lambda p: int.from_bytes(p[10:12], "little"), 0x63F814C3)],
                 name=0x63F86663),
}
CRANK_GATE, FLAG_PAGE = 0x645A21E0, 0x644D0F1B


def forward_row(image, cid):
    spec = FORWARD_ROWS[cid]
    index, r = row(image, cid)
    assert r == (cid, spec["handler"] | 1, 0, spec["checker"] | 1)
    assert image[POLICY + 6 * (cid - 0x4000) - BASE:][:6] == pack("<H", cid) + b"\0\0\1\1"
    tally, cases = {}, 0
    code_h = ((spec["handler"], spec["hend"]), (0x63DC41E0, 0x63DC41E6), (0x63BD65AC, 0x63BD65C0))
    code_c = ((spec["checker"], spec["cend"]), (SETTINGS, 0x63BE0C88))
    ctx_fx = ((CTX + 0x100, CTX + 0x8A0), (LOG_CTRL + 0x32, LOG_CTRL + 0x33), (FLAG_PAGE, FLAG_PAGE + 1),
              (CRANK_GATE, CRANK_GATE + 1))
    # (a) dispatcher: policy byte 5 = 1 calls the forward path before the checker.
    for v, marker, log in product(EDGES, MARKERS, (0, 1)):
        payload = message(cid, v)
        ev = run_dispatch(image, index, payload, marker, log, 1, 0x131313, 0xFFEF, (), (), (), [])
        assert ev["stop"] == "forward" and ev["regs"][0] == MSG and ev["lr"] == 0x63BE0D35, ev
        assert [s[1:] for s in ev["stores"]] == [(TASK, 4, 0x131313)]
        assert spec["checker"] not in ev["pcs"] and spec["handler"] not in ev["pcs"]
        tally["dispatch-forward"] = tally.get("dispatch-forward", 0) + 1
        cases += 1
    # (b) checker entered directly with r0=message, r1=marker.
    for fill, marker, which, delta, gate in product((0, 0x7F, 0x80, 0xFF), MARKERS, range(-1, 3), (1, 0x80), (0, 1)):
        if cid != 0x40CC and gate == 0:
            continue
        payload = message(cid, fill)
        init = [(MSG, 64, int.from_bytes(payload, "little")), (CRANK_GATE, 1, gate)]
        fields = spec["fields"]
        if which >= len(fields):
            continue
        for k, (addr, w, req, fmt) in enumerate(fields):
            cur = req(payload)
            if k == which:
                cur = (cur + delta) & ((1 << (8 * w)) - 1)
            init.append((addr, w, cur))
        ev = replay(image, spec["checker"], (MSG, marker, 0, 0), code_c, (), ctx_fx, init)
        active = marker == 1 and (cid != 0x40CC or gate)
        if not active or which < 0:
            assert ev["stop"] == "returned", ev
            assert not any(CTX <= ad < CTX + 0x1000 for ad, _ in ev["reads"]) or active
            kind = "checker-return"
        else:
            addr, w, req, fmt = fields[which]
            cur = (req(payload) + delta) & ((1 << (8 * w)) - 1)
            assert ev["stop"] == "logger" and ev["regs"] == [fmt, spec["name"], cur, req(payload)], (hex(cid), ev)
            kind = "checker-logger"
        assert not ev["stores"]
        tally[kind] = tally.get(kind, 0) + 1
        cases += 1
    # (c) handler entered directly with r0=message.
    for fill, log in product((0, 1, 0x7F, 0x80, 0xFF), (0, 1)):
        payload = message(cid, fill)
        init = [(MSG, 64, int.from_bytes(payload, "little")), (HDR, 4, 0xA5A50001 ^ fill), (LOG_CTRL + 0x32, 1, log)]
        ev = replay(image, spec["handler"], (MSG, 0, 0, 0), code_h, ((GOT_LOG, GOT_LOG + 4),), ctx_fx, init)
        stores = [s[1:] for s in ev["stores"]]
        assert stores[:len(spec["stores"](payload))] == spec["stores"](payload), (hex(cid), stores)
        if log:
            assert ev["stop"] == "logger" and ev["regs"][0] == spec["logfmt"], ev
            assert len(stores) == len(spec["stores"](payload))
            kind = "handler-logger"
        else:
            extra = [(FLAG_PAGE, 1, 1)] if cid == 0x40CC else []
            assert stores == spec["stores"](payload) + extra, stores
            word4 = int.from_bytes(payload[4:8], "little")
            assert ev["stop"] == "call" and ev["pc"] == SERVICE, ev
            assert ev["regs"] == [cid, word4, 0xA5A50001 ^ fill, spec["callback"]], [hex(x) for x in ev["regs"]]
            kind = "service-boundary"
        tally[kind] = tally.get(kind, 0) + 1
        cases += 1
    return {"id": cid, "row": TABLE + 16 * index, "cases": cases, "outcomes": tally}


def cstr(image, va):
    off = va - BASE
    return image[off:image.index(b"\0", off)].decode("ascii")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--image", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    image = args.image.read_bytes()
    assert len(image) == 16674456 and hashlib.sha256(image).hexdigest() == SHA
    assert unpack_from("<I", image, GOT_MASK - BASE)[0] == MASK_OBJ
    assert unpack_from("<I", image, GOT_LOG - BASE)[0] == LOG_CTRL
    results = [frame_lock(image), face_select(image), apsc(image)]
    results += [forward_row(image, cid) for cid in (0x40BD, 0x40CC, 0x40CD)]
    for res in results:
        print(hex(res["id"]), hex(res["row"]), res["cases"], json.dumps(res["outcomes"], sort_keys=True))
    print("total", sum(r["cases"] for r in results))
    args.out.write_text(json.dumps(results, sort_keys=True, indent=1) + "\n")


if __name__ == "__main__":
    main()
```

# E1777 — Compound imaging and lens correction

The pinned input is ILCE-6400 2.00 av-cam.bin (16,674,456 bytes,
SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e,
ORIL base 0x635c6000). Replays use original Thumb code with Python 3.15.2,
Unicorn 2.1.4 and Capstone 5.0.7. The command dispatcher starts at
0x63be0cd4 and receives a private 64-byte message. The 16-byte records at
0x645773c8 identify the checker and setter. A separate policy row selects the direct 1/0 path.
Log-control bit 4 stays clear. Original return, task save, mutable marker
and event stores are distinguished from logger stops. The exact checker
format, name pointer, current and requested operands are verified per field.

Compound commands were tested with 0/1/2, 0x7f/0x80/0xff, counters initialized
at 0/0x80/0xff, equality and mismatches, multiple bypass markers, both
log-bit states and completion gates. They include scene mode's saturating
counter, strobe/exposure/focus wrapping counters, two full-width Zoom
Drive Speed fields, distinct Boolean comparison and storage conventions,
and dispatchers that implement paired state/response writes. In particular
the electronic teleconverter checks request==1 but stores request!=0.
Unsupported message services are outside the replay.

Five earlier lens correction prefixes share the original policy helper at
0x63bdb02c. Shading, chromatic aberration and distortion setters each
write one word before calling it. Lens Correction Data writes four.
Manual Lens Correction writes the override word first and its nine byte
parameters after the helper returns. The helper writes current distortion,
shading and chromatic aberration policy words at context offsets
+0x174, +0x178 and +0x17c plus the effective correction byte at +0x168.
It implements manual override, a disabling state, and the normal paired
requested/data-enable conditions. Its getter at 0x63bdaffc consults the
original pointer 0x645a3998 -> 0x64330a94 only for context mode 7.
The private fixture supplies that object's word +0x30. No lens or sensor
device is mapped.

## Standalone lens correction policy check

Supply the image to this snippet with Unicorn 2.1.4. It maps the original
helper, original getter and original getter-pointer word, with only local
constructed state. The full direct-dispatch replay independently verifies
the five table rows, exact handler stores and checker/handler diagnostics.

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
base, got, obj = 0x635c6000, 0x645a3998, 0x64330a94
entry, getter, ctx = 0x63bdb02c, 0x63bdaffc, 0x64407c40
stack, ret = 0x10000000, 0x10001000
rw = u.UC_PROT_READ | u.UC_PROT_WRITE
assert unpack("<I", img[got-base:got-base+4]) == (obj,)

def run(override, disable, capture, sensor, enabled):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for start, size, prot, original in (
        (0x63bda000, 0x2000, u.UC_PROT_READ|u.UC_PROT_EXEC, True),
        (got & ~0xfff, 0x1000, u.UC_PROT_READ, True),
        (ctx & ~0xfff, 0x1000, rw, False),
        (obj & ~0xfff, 0x1000, u.UC_PROT_READ, False),
        (stack, 0x1000, rw, False),
    ):
        vm.mem_map(start, size, prot)
        if original:
            vm.mem_write(start, img[start-base:start-base+size])
    vm.mem_write(obj+0x30, pack("<I", sensor))
    for off in (0x14c,0x150,0x154,0x158,0x15c,0x160,0x164):
        vm.mem_write(ctx+off, pack("<I", enabled))
    vm.mem_write(ctx+0x90, pack("<I", capture))
    vm.mem_write(ctx+0x16c, pack("<I", override))
    vm.mem_write(ctx+0x1f0, bytes([disable]))
    vm.reg_write(a.UC_ARM_REG_SP, stack+0x800)
    vm.reg_write(a.UC_ARM_REG_LR, ret|1)
    def bounded(machine, pc, size, _):
        assert (getter <= pc and pc+size <= 0x63bdb01e) or (
            entry <= pc and pc+size <= 0x63bdb0ea), hex(pc)
    vm.hook_add(u.UC_HOOK_CODE,bounded)
    try:
        vm.emu_start(entry|1,0,count=100)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
        assert vm.reg_read(a.UC_ARM_REG_PC) == ret
    else:
        raise AssertionError("Expected original return to sentinel")
    return (*unpack("<3I",bytes(vm.mem_read(ctx+0x174,12))), vm.mem_read(ctx+0x168,1)[0])

assert run(0,0,0,0,1) == (1,1,1,1)
assert run(0,0,7,1,1) == (0,1,1,1)
assert run(0,2,0,0,1) == (0,0,0,0)
assert run(1,2,0,0,1) == (2,2,2,1)
assert run(1,0,7,1,0) == (0,2,2,0)
print("Lens policy verified: paired enable, disabling, override and mode-7 gate")
PY
```

This local contract does not execute the common logger, ISP processing,
hardware lens or sensor services. Verified status is limited to the
covered in-image paths and explicit firmware service boundaries.

## Full corpus and unresolved boundaries

Save the Python block in the final section as `compound_replay.py`. Run both cohorts using the stated dependencies and a local image.

```sh
python compound_replay.py --image /path/to/av-cam.bin --out /tmp/compound-replay
python compound_replay.py --image /path/to/av-cam.bin --out /tmp/lens-replay --lens
```

The compound replay qualifies 52 previously DECOMPILED rows in 2,598
cases. The lens replay qualifies five previously LOCATED rows in 999
cases, including all 64 Boolean combinations of paired correction inputs
in the normal policy. Together these transitions add 1.7228 percentage points to the five-metric dashboard. The original logger calls are
execution boundaries. Log-enabled traces preserve r0–r3 and stack values
at the first call. Subsequent logging services are outside the contract.

Seven prior LOCATED rows use policy rows other than 1/0 and receive
no promotion. They are 0x400f, 0x4035, 0x4053, 0x4082, 0x408e, 0x40cc
and 0x40cd. The other four retain explicit original call boundaries:

| Row | Observed unsupported boundary |
| --- | --- |
| 0x40a6 Object tracking mode | 0x63b137fc when request is 2. Other tested modes return or reach the logger. |
| 0x40bc Face select | 0x63b13a30 on the log-clear path. |
| 0x40c0 Shot transition store | 0x63bd65ac on the log-clear path. |
| 0x40de View angle type | Local window ends at 0x63bdf5e8, whose first external dependency is 0x638df004. |

0x40bd RAW external output remains outside the local settings cohort.

## Audited command rows

| Review slice | Command IDs |
| --- | --- |
| Zoom and focus drive | `0x4003`, `0x40af`, `0x40b9`, `0x40dd`, `0x40e7`, `0x40e9` |
| Shooting and timing | `0x401d`, `0x4022`, `0x4031`, `0x4032`, `0x407b`, `0x408f`, `0x4096`, `0x4104`, `0x4115` |
| Exposure and illumination | `0x4021`, `0x4023`, `0x4024`, `0x402c`, `0x402d`, `0x4030`, `0x4048`, `0x4055`, `0x406a` |
| Focus and metering | `0x4027`, `0x4037`, `0x4038`, `0x4064`, `0x4065`, `0x4073`, `0x4080`, `0x4091` |
| Face and subject controls | `0x409e`, `0x40b6`, `0x40f5`, `0x411a`, `0x4126`, `0x4127`, `0x4128`, `0x4129`, `0x412a`, `0x412e` |
| Shot transition and capture | `0x40bf`, `0x40c1`, `0x40ce`, `0x40cf`, `0x40ee`, `0x40ef`, `0x4106` |
| Color and detail | `0x40f0`, `0x40f1`, `0x40f4` |
| Lens correction policy | `0x40a1`, `0x40a2`, `0x40a3`, `0x40ab`, `0x40c7` |

| ID | Raw 16-byte row | Handler entry | Checker entry | Cases |
| --- | --- | --- | --- | ---: |
| `0x4003` | `0x64577408` | `0x63bdf180` | `0x63bd6854` | 56 |
| `0x401d` | `0x64577518` | `0x63bdec24` | `0x63bd6ce8` | 52 |
| `0x4021` | `0x64577538` | `0x63bdeb9c` | `0x63bd6d70` | 52 |
| `0x4022` | `0x64577548` | `0x63bdeb48` | `0x63bd6dc4` | 50 |
| `0x4023` | `0x64577558` | `0x63bdeac4` | `0x63bd6e18` | 46 |
| `0x4024` | `0x64577568` | `0x63bdea38` | `0x63bd6e4c` | 51 |
| `0x4027` | `0x64577658` | `0x63bde2d4` | `0x63bd736c` | 46 |
| `0x402c` | `0x645775e8` | `0x63bde540` | `0x63bd70d8` | 50 |
| `0x402d` | `0x645775f8` | `0x63bde500` | `0x63bd7110` | 50 |
| `0x4030` | `0x64577628` | `0x63bde448` | `0x63bd71b0` | 52 |
| `0x4031` | `0x64577638` | `0x63bde3dc` | `0x63bd7204` | 59 |
| `0x4032` | `0x64577648` | `0x63bde344` | `0x63bd72a0` | 72 |
| `0x4037` | `0x645776d8` | `0x63bddf64` | `0x63bd7648` | 52 |
| `0x4038` | `0x64577708` | `0x63bddf1c` | `0x63bd7758` | 52 |
| `0x4048` | `0x645777c8` | `0x63bdea7c` | `0x63bd79b4` | 46 |
| `0x4055` | `0x64577848` | `0x63bde9b4` | `0x63bd7b18` | 55 |
| `0x4064` | `0x64577948` | `0x63bde814` | `0x63bd7dfc` | 50 |
| `0x4065` | `0x64577958` | `0x63bde68c` | `0x63bd7e5c` | 50 |
| `0x406a` | `0x64577998` | `0x63bde7c4` | `0x63bd845c` | 50 |
| `0x4073` | `0x64577a28` | `0x63bdd540` | `0x63bd8650` | 52 |
| `0x407b` | `0x64577ab8` | `0x63bdd408` | `0x63bd8740` | 46 |
| `0x4080` | `0x64577668` | `0x63bde294` | `0x63bd73a0` | 47 |
| `0x408f` | `0x64577b98` | `0x63bdd0b4` | `0x63bd89f0` | 50 |
| `0x4091` | `0x64577bb8` | `0x63bde0c8` | `0x63dc41de` | 42 |
| `0x4096` | `0x64577bd8` | `0x63bdcdc4` | `0x63bd8a44` | 47 |
| `0x409e` | `0x64577c48` | `0x63bdf004` | `0x63bd8cd0` | 49 |
| `0x40a1` | `0x64577c68` | `0x63bdf4e4` | `0x63bd8d40` | 195 |
| `0x40a2` | `0x64577c78` | `0x63bdf4a0` | `0x63bd8d74` | 195 |
| `0x40a3` | `0x64577c88` | `0x63bdf45c` | `0x63bd8da8` | 195 |
| `0x40ab` | `0x64577cf8` | `0x63bdf3f8` | `0x63bd8f14` | 201 |
| `0x40af` | `0x64577d38` | `0x63bdf204` | `0x63bd9040` | 49 |
| `0x40b6` | `0x64577d98` | `0x63bdc9a8` | `0x63bd9184` | 54 |
| `0x40b9` | `0x64577dc8` | `0x63bdc92c` | `0x63bd9204` | 46 |
| `0x40bf` | `0x64577e58` | `0x63bdc848` | `0x63bd9334` | 47 |
| `0x40c1` | `0x64577e78` | `0x63bdc770` | `0x63bd939c` | 51 |
| `0x40c7` | `0x64577e88` | `0x63bdf360` | `0x63bd9400` | 213 |
| `0x40ce` | `0x64577ef8` | `0x63bdc4e0` | `0x63bd9824` | 46 |
| `0x40cf` | `0x64577f08` | `0x63bdc7dc` | `0x63bd9868` | 51 |
| `0x40dd` | `0x64577fe8` | `0x63bdc5c8` | `0x63bd9c90` | 55 |
| `0x40e7` | `0x645780b8` | `0x63bdc224` | `0x63bd9fd8` | 47 |
| `0x40e9` | `0x645780d8` | `0x63bdc1a8` | `0x63bda040` | 46 |
| `0x40ee` | `0x64578128` | `0x63bdc0f0` | `0x63bda340` | 46 |
| `0x40ef` | `0x64578138` | `0x63bdc0b0` | `0x63bda378` | 46 |
| `0x40f0` | `0x64578148` | `0x63bdc058` | `0x63bda3b0` | 56 |
| `0x40f1` | `0x64578158` | `0x63bdc014` | `0x63bda434` | 46 |
| `0x40f4` | `0x64578168` | `0x63bdbf58` | `0x63bda470` | 51 |
| `0x40f5` | `0x64578178` | `0x63bdbf04` | `0x63bda4c4` | 54 |
| `0x4104` | `0x64578248` | `0x63bdbb48` | `0x63bda844` | 55 |
| `0x4106` | `0x64578268` | `0x63bdbacc` | `0x63bda900` | 52 |
| `0x4115` | `0x64578348` | `0x63bdb720` | `0x63bdaa58` | 66 |
| `0x411a` | `0x64578188` | `0x63bdbeb0` | `0x63bda510` | 54 |
| `0x4126` | `0x64578428` | `0x63bdbd70` | `0x63dc41d4` | 42 |
| `0x4127` | `0x64578438` | `0x63bdbd1c` | `0x63dc41d6` | 42 |
| `0x4128` | `0x64578448` | `0x63bdbcc8` | `0x63dc41d8` | 42 |
| `0x4129` | `0x64578458` | `0x63bdbc74` | `0x63dc41da` | 42 |
| `0x412a` | `0x64578468` | `0x63bdbc20` | `0x63dc41dc` | 42 |
| `0x412e` | `0x645784c8` | `0x63bdb400` | `0x63bdab2c` | 46 |

## Complete original-code replay

The scalar run should report 52 qualified, zero excluded and 2,598 cases. The lens run should report five commands and 999 cases. The two receipt files, serialized by this verifier, have the following SHA-256 digests.

- `receipt.json` — `ad42af6c55a175a400ef95a6e7f628868ab0f1ba2599efc0975838e775c04207`
- `lens-receipt.json` — `302ce6d9dd3a2b8e90b97ebcd727df586b8f410504e845eb22553e23eb72eb78`

```python
"""Original message-dispatch replay for explicitly named imaging handlers."""
import hashlib
import json
from collections import Counter
from pathlib import Path
from struct import pack, unpack_from

import capstone
from unicorn import (
    UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
    UC_MEM_FETCH_UNMAPPED, UC_MEM_READ, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_R3, UC_ARM_REG_SP,
)

BASE, TABLE, POLICY = 0x635C6000, 0x645773C8, 0x63F8683E
DISPATCH, LOOKUP, POST, EVENT = 0x63BE0CD4, 0x63BDB174, 0x63BE06E0, 0x637B16C0
CHECKER, LOGGER, SETTINGS = 0x63DC41DE, 0x6393FF0C, 0x63BE0C7C
GOT_LOG, GOT_TASK = 0x645A6BE0, 0x645A2630
LOG_CTRL, TASK, EVENT_BYTE = 0x643334E8, 0x64408588, 0x6448703C
MESSAGE, STACK, RETURN = 0x10000000, 0x10001000, 0x10002000
IMAGE_PATH = Path("firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin")
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
EDGES = (0, 1, 0x7f, 0x80, 0xff)
CS = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)


def replay(image, cid, index, row, payload, existing, mutable, log, post_gate, task, lengths=(256, 256)):
    _, handler, policy, checker = row
    handler, checker = handler & ~1, checker & ~1
    record = TABLE + 16 * index
    code = ((DISPATCH, 0x63BE0DF8), (LOOKUP, 0x63BDB1A8), (POST, 0x63BE0710),
            (EVENT, 0x637B16D0), (SETTINGS, 0x63BE0C88), (handler, handler+lengths[0]),
            (checker, checker+lengths[1]))
    lens = cid in (0x40a1,0x40a2,0x40a3,0x40ab,0x40c7)
    if lens:
        code += ((0x63bdaffc,0x63bdb02c),(0x63bdb02c,0x63bdb108))
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    pages = {}
    writable = UC_PROT_READ | UC_PROT_WRITE

    def page_range(lo, hi, perm, source=True):
        for page in range(lo & ~0xfff, (hi+0xfff) & ~0xfff, 4096):
            if page in pages:
                assert pages[page] == perm
                continue
            pages[page] = perm
            vm.mem_map(page, 4096, perm)
            if source:
                vm.mem_write(page, image[page-BASE:page-BASE+4096])

    for lo,hi in code:
        page_range(lo,hi,UC_PROT_READ | UC_PROT_EXEC)
    page_range(TABLE,TABLE+16*285,writable)
    page_range(POLICY,POLICY+6*315,UC_PROT_READ)
    page_range(GOT_TASK,GOT_LOG+4,UC_PROT_READ)
    page_range(LOG_CTRL,LOG_CTRL+0xe1,writable,False)
    if lens:
        assert unpack_from("<I",image,0x645a3998-BASE)[0]==0x64330a94
        page_range(0x64330ac4,0x64330ac8,UC_PROT_READ,False)
    page_range(0x64407000,0x64409000,writable,False)
    page_range(EVENT_BYTE,EVENT_BYTE+1,writable,False)
    page_range(MESSAGE,MESSAGE+64,UC_PROT_READ,False)
    page_range(STACK,STACK+4096,writable,False)
    vm.mem_write(MESSAGE, bytes(payload))
    vm.mem_write(record+9, bytes([mutable]))
    vm.mem_write(LOG_CTRL+0x32, bytes([log]))
    vm.mem_write(LOG_CTRL+0xe0, bytes([post_gate]))
    if existing:
        for addr, width, value in existing:
            vm.mem_write(addr, value.to_bytes(width, "little"))
    vm.reg_write(UC_ARM_REG_R0, MESSAGE)
    vm.reg_write(UC_ARM_REG_R1, task)
    vm.reg_write(UC_ARM_REG_SP, STACK+0x800)
    vm.reg_write(UC_ARM_REG_LR, RETURN | 1)
    event = {"input":[payload.hex(), mutable, log, post_gate, hex(task)], "calls":[],
             "checker_reads":[], "handler_reads":[], "stores":[], "instructions":[], "stack_words":[]}
    phase = None

    def regs():
        return [hex(vm.reg_read(x)) for x in
                (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)]

    def stop(why, address):
        event["stop"] = [why, hex(address), hex(vm.reg_read(UC_ARM_REG_PC)), regs()]
        vm.emu_stop()

    def instruction(machine, address, size, _):
        nonlocal phase
        event["instructions"].append(hex(address))
        phase_name = {checker:"checker",handler:"handler",POST:"post",EVENT:"flag-event"}.get(address)
        if phase_name:
            phase = phase_name
            event["calls"].append([phase, hex(address), regs()[:2]])
        if not any(lo <= address < address+size <= hi for lo,hi in code):
            stop("code-boundary", address)
        elif address not in range(LOOKUP, 0x63BDB1A8):
            decoded = next(CS.disasm(image[address-BASE:address-BASE+size],address), None)
            if not decoded or decoded.mnemonic in ("svc", "smc", "hvc", "bkpt", "wfi", "wfe"):
                stop("unsupported-instruction", address)

    def memory(machine, access, address, size, value, _):
        end = address+size
        if STACK <= address < end <= STACK+4096:
            return
        if access == UC_MEM_READ:
            if phase in ("checker","handler") and (MESSAGE <= address < end <= MESSAGE+64 or
                                                     0x64407000 <= address < end <= 0x64409000):
                event[f"{phase}_reads"].append([hex(address - MESSAGE if MESSAGE <= address < MESSAGE+64 else address), size])
            if any(lo <= address < end <= hi for lo,hi in (
                    *code, (TABLE,TABLE+16*285), (POLICY,POLICY+6*315), (GOT_TASK,GOT_TASK+4),
                    (GOT_LOG,GOT_LOG+4), *(((0x645a3998,0x645a399c),(0x64330ac4,0x64330ac8)) if lens else ()), (MESSAGE,MESSAGE+64), (LOG_CTRL+0x32,LOG_CTRL+0x33),
                    (LOG_CTRL+0xe0,LOG_CTRL+0xe1), (0x64407000,0x64409000))):
                return
        elif (address,size) in ((TASK,4),(EVENT_BYTE,1),(record+9,1)) or \
                0x64407000 <= address < end <= 0x64409000:
            event["stores"].append([phase,hex(vm.reg_read(UC_ARM_REG_PC)),hex(address),size,hex(value & ((1 << (8 * size)) - 1))])
            return
        stop("memory-boundary", address)

    def invalid(machine, access, address, size, value, _):
        event["stack_words"] = list(unpack_from("<32I", bytes(vm.mem_read(vm.reg_read(UC_ARM_REG_SP),128))))
        stop({RETURN:"returned", LOGGER:f"{phase}-logger"}.get(address,"unmapped-fetch")
             if access == UC_MEM_FETCH_UNMAPPED else "unmapped-access", address)
        return False

    vm.hook_add(UC_HOOK_CODE,instruction)
    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,memory)
    vm.hook_add(UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(DISPATCH | 1, 0, timeout=1_000_000, count=3600)
    except UcError as exc:
        if "stop" not in event:
            stop(str(exc), vm.reg_read(UC_ARM_REG_PC))
    if "stop" not in event:
        stop("limit", vm.reg_read(UC_ARM_REG_PC))
    return event


import re
def inst(image, va, length):
    return list(CS.disasm(image[va-BASE:va-BASE+length], va))

def cstring(image, va):
    off = va-BASE
    assert 0 <= off < len(image)
    return image[off:image.index(b"\0", off, off+256)].decode("ascii")

def literal(image, load):
    assert load.mnemonic == "ldr" and "[pc, #" in load.op_str
    disp = int(load.op_str.split("#")[1][:-1], 0)
    return unpack_from("<I", image, ((load.address+4)&~3)+disp-BASE)[0]

def protected_checker(image, checker):
    code = inst(image, checker, 70)
    if (code[0].mnemonic, code[0].op_str) == ("bx", "lr"):
        return {"kind":"none"}
    signatures = ("push", "mov", "mov", "bl", "cmp", "bne")
    if tuple(i.mnemonic for i in code[:6]) != signatures or code[3].op_str != "#0x63be0c7c" or code[4].op_str != "r5, #1":
        return
    if tuple(i.mnemonic for i in code[8:17]) != ("cmp","beq","ldr","ldr","add","add","pop.w","b.w","pop"):
        return
    if code[8].op_str != "r2, r3" or code[15].op_str != "#0x6393ff0c":
        return
    if int(code[5].op_str[1:],16) != code[16].address or int(code[9].op_str[1:],16) != code[16].address:
        return
    # Exact compare against one context scalar, read from r0 returned by getter.
    s = re.fullmatch(r"r2, \[r0, #(0x[0-9a-f]+)\]", code[6].op_str)
    r = re.fullmatch(r"r3, \[r4, #(0x[0-9a-f]+|[0-9]+)\]", code[7].op_str)
    types = {"ldr.w":(4,False),"ldrb.w":(1,False),"ldrb":(1,False),
             "ldrsb.w":(1,True),"ldrsh.w":(2,True),"ldrh.w":(2,False)}
    if not s or not r or any(i.mnemonic not in types for i in code[6:8]):
        return
    addr = 0x64407c40+int(s[1],0)
    off = int(r[1],0)
    fmt = literal(image,code[10])+code[12].address+4
    name = literal(image,code[11])+code[13].address+4
    return {"kind":"scalar","address":addr,"offset":off,"current_type":types[code[6].mnemonic],
            "request_type":types[code[7].mnemonic],"format_va":fmt,"name_va":name,
            "format":cstring(image,fmt),"name":cstring(image,name),"cmp_pc":code[8].address}


CTX = 0x64407c40

WIDTH = {"ldrb":1,"ldrb.w":1,"ldrsb.w":1,"ldrh.w":2,"ldrsh.w":2,"ldr.w":4}

TOKEN = re.compile(r"(?P<dst>r\d+), \[(?P<base>r[045]), #(?P<off>0x[0-9a-f]+|\d+)\]")

def address(image, load, add):
    assert load.mnemonic in ("ldr","ldr.w") and add.mnemonic=="add"
    disp=int(load.op_str.split("#")[1][:-1],0)
    return (unpack_from("<I",image,((load.address+4)&~3)+disp-BASE)[0]+add.address+4)&0xffffffff

def abi(x,w,signed):
    return (x-(1<<(8*w)) if signed and x&(1<<(8*w-1)) else x)&0xffffffff

MANIFEST = json.loads('''[
{"id":16387,"group":"Focus and lens settings","label":"SET_ZM_DRIVE","writes":["80d8/1/p9","80dc/4/p8","80e0/4/pa"]},
{"id":16413,"group":"Capture and drive settings","label":"SET_SCN_MODE","writes":["7d7c/4/p8","7d80/4/p9","7d84/4/pa","7d88/1/satinc"]},
{"id":16417,"group":"Flash settings","label":"SET_STROBE_MODE","writes":["8064/4/p8","8068/4/p9","806c/1/inc"]},
{"id":16418,"group":"Exposure and metering","label":"SET_P_SHIFT_DRIVE","writes":["7e4b/1/p8","7e4d/1/0","7e4e/1/p9","7e4c/1/inc"]},
{"id":16419,"group":"Exposure and metering","label":"SET_SHUT_DRIVE","writes":["7e71/1/p8","7e72/1/inc"]},
{"id":16420,"group":"Flash settings","label":"SET_STROBE_EV_SHIFT","writes":["8074/1/p8","8078/4/p9"]},
{"id":16423,"group":"Focus and lens settings","label":"SET_FOCUS_DRIVE","writes":["80ec/1/p8","80f8/4/1","80ed/1/focus_step"]},
{"id":16428,"group":"Flash settings","label":"SET_STROBE_CHARGE_ENABLE","writes":["807c/1/nonzero"]},
{"id":16429,"group":"Flash settings","label":"SET_STROBE_POPUP","writes":["807d/1/nonzero"]},
{"id":16432,"group":"Flash settings","label":"SET_CA_EXT_STROBE","writes":["8088/4/p8","808c/4/p9"]},
{"id":16433,"group":"Exposure and metering","label":"SET_IRIS_DRIVE","writes":["7e65/1/p8","7e66/1/inc","7e68/4/p9","7e6c/2/pa:2","7e6e/2/pc:2"]},
{"id":16434,"group":"Exposure and metering","label":"SET_ISO_SPEED_RATE","writes":["7e80/4/pb","7e74/4/p8","7e78/4/p9","7e7c/4/pa","7e84/4/pc","7e88/4/pd"]},
{"id":16439,"group":"Focus and lens settings","label":"SET_AF_REQUEST","writes":["7d70/4/p8","7d74/4/p9"]},
{"id":16440,"group":"Exposure and metering","label":"SET_AE_METER_MODE","writes":["7ea0/4/p8","7ea4/4/p9","7ea8/4/pa"]},
{"id":16456,"group":"Exposure and metering","label":"SET_MANUAL_EXPOSURE_DRIVE","writes":["7e3c/1/p8","7e3d/1/inc"]},
{"id":16469,"group":"Exposure and metering","label":"SET_EXPOSURE_BIAS","writes":["7e50/1/p8","7e54/4/p9","7e4f/1/pa"]},
{"id":16484,"group":"Exposure and metering","label":"SET_TOUCH_SPOT_METER","writes":["7e40/2/p8:2","7e42/2/pa:2","7e48/1/inc","7e44/4/p4:4"]},
{"id":16485,"group":"Focus and lens settings","label":"SET_TOUCH_SPOT_FOCUS","writes":["80e4/4/3","805c/4/p4:4","80e8/2/p8:2","7e4a/1/1","80c4/4/0","80ea/2/pa:2","7e49/1/inc"]},
{"id":16490,"group":"Exposure and preview","label":"SET_AGC_LIMIT","writes":["7e8c/1/p8","7e8e/1/inc","7e8d/1/p9"]},
{"id":16499,"group":"Focus and imaging settings","label":"SET_PRIORITY_SETUP","writes":["8140/4/p8","8144/4/p9"]},
{"id":16507,"group":"Exposure and preview","label":"SET_M_SHIFT_DRIVE","writes":["7ebc/1/p8","7ebd/1/inc"]},
{"id":16512,"group":"Focus and imaging settings","label":"SET_FOCUS_CONT_DRIVE","writes":["80f4/4/p8","80f8/4/0"]},
{"id":16527,"group":"Ancillary imaging settings","label":"SET_O_U_CRANK_MODE","writes":["7ec4/1/p8","7ec5/1/p9"]},
{"id":16529,"group":"Focus and imaging settings","label":"SET_AF_MODE_UPDATE","writes":[]},
{"id":16534,"group":"White balance and display","label":"SET_DATE_REC_MODE","writes":["84ac/4/p8"]},
{"id":16542,"group":"Focus and imaging settings","label":"SET_FACE_RECORD","writes":["83e8/1/equals_one"]},
{"id":16559,"group":"Later imaging controls","label":"SET_E_TELECON","writes":["7d78/1/nonzero"]},
{"id":16566,"group":"Later imaging controls","label":"SET_FACE_PRIORITY_TRACKING_MODE","writes":["8402/1/equals_one"]},
{"id":16569,"group":"Later imaging controls","label":"SET_DIRECT_ZOOM","writes":["83a0/4/p8:4","83a4/1/inc"]},
{"id":16575,"group":"Later imaging controls","label":"SET_SHOT_TRANSITION_MODE","writes":["8184/4/p4:4","8188/4/p8"]},
{"id":16577,"group":"Later imaging controls","label":"SET_SHOT_TRANSITION_EXEC","writes":["8194/4/p4:4","8198/4/p8","81a4/4/p9:4"]},
{"id":16590,"group":"Later imaging controls","label":"SetShutLowLimit","writes":["7edc/4/p8:4"]},
{"id":16591,"group":"Later imaging controls","label":"SET_SHOT_TRANSITION_CHECK","writes":["819c/4/p4:4","81a0/4/p8","81a4/4/p9:4"]},
{"id":16605,"group":"Later imaging controls","label":"ZOOM_DRIVE_SPEED","writes":["81c8/4/p8","81cc/4/p9:4","81d0/4/pd:4"]},
{"id":16615,"group":"Later imaging controls","label":"StepZoomRing","writes":["81d8/4/0","81d4/4/p8"]},
{"id":16617,"group":"Later imaging controls","label":"FocusInfinity","writes":["80fc/1/nonzero"]},
{"id":16622,"group":"Later imaging controls","label":"SET_FORCE_CAP_LEVEL","writes":["7f04/2/p8:2"]},
{"id":16623,"group":"Later imaging controls","label":"SET_FORCE_CAP_LEVEL_ID","writes":["7f06/2/p8:2"]},
{"id":16624,"group":"Later imaging controls","label":"EX_GAMMA_TABLE_CONTROL","writes":["7f08/4/p8","7f0c/4/p9","7f10/4/pa:4"]},
{"id":16625,"group":"Later imaging controls","label":"SET_PICTURE_CONTROL_EV_SHIFT","writes":["7f14/2/p8:2"]},
{"id":16628,"group":"Later imaging controls","label":"SET_SHARPNESS_GAIN","writes":["844d/1/p8","8450/4/p9"]},
{"id":16629,"group":"Later imaging controls","label":"SET_INTERNAL_FACE_DETECTION_MODE","writes":["83d6/1/nonzero"]},
{"id":16644,"group":"Later imaging controls","label":"SET_ISO_AUTO_MIN_SHUT_SPEED","writes":["7f2c/4/p8","7f30/4/p9:4","7f34/2/pd:2"]},
{"id":16646,"group":"Later imaging controls","label":"SET_STFMode","writes":["8524/4/p8","8528/4/p9"]},
{"id":16661,"group":"Later imaging controls","label":"SET_SET_STANDARD_EXPOSURE_STEP","writes":["7f36/1/p8","7f37/1/p9","7f38/1/pa","7f39/1/pb","7f3a/1/pc","7f3b/1/pd"]},
{"id":16666,"group":"Later imaging controls","label":"SET_INTERNAL_FC_FACE_DETECTION_MODE","writes":["83d7/1/nonzero"]},
{"id":16678,"group":"Later imaging controls","label":"SET_FACE_AE_MODE","writes":["83d9/1/nonzero"]},
{"id":16679,"group":"Later imaging controls","label":"SET_FACE_FRAME_MODE","writes":["83dc/4/nonzero"]},
{"id":16680,"group":"Later imaging controls","label":"SET_AF_AREA_AUTO_CLEAR_MODE","writes":["83e0/1/nonzero"]},
{"id":16681,"group":"Later imaging controls","label":"SET_FACE_RECORD_PRIORITY_MODE","writes":["83e1/1/nonzero"]},
{"id":16682,"group":"Later imaging controls","label":"SET_FACE_DETECTION_REGARDLESS_OF_MENU_MODE","writes":["83e2/1/nonzero"]},
{"id":16686,"group":"Later imaging controls","label":"SET_touch_shooting_mode","writes":["8209/1/touch","8403/1/p8"]}
]''')

from argparse import ArgumentParser
from collections import Counter
import re

def checker_model(image, entry):
    code=inst(image,entry,512)
    if (code[0].mnemonic,code[0].op_str)==("bx","lr"):
        return []
    assert code[3].op_str=="#0x63be0c7c"
    assert code[4].op_str in ("r5, #1","r6, #1")
    out=[]
    prev=0
    for j,i in enumerate(code):
        if i.mnemonic.startswith("pop") and "pc}" in i.op_str:
            break
        if i.mnemonic!="cmp" or i.op_str not in ("r2, r3","r2, r1"):
            continue
        assert code[j+1].mnemonic.startswith("beq")
        seq=code[max(prev,j-10):j]
        loads=[(t,TOKEN.fullmatch(t.op_str)) for t in seq if t.mnemonic in WIDTH]
        cur=[(t,m) for t,m in loads if m and m["dst"]=="r2" and m["base"] in ("r0","r5")]
        req=[(t,m) for t,m in loads if m and m["base"]=="r4"]
        assert len(cur)==1 and len(req) in (1,2,4),(hex(i.address),len(cur),len(req))
        x,m=cur[0]
        cw,cs=WIDTH[x.mnemonic],x.mnemonic.startswith("ldrs")
        rw=len(req)
        rs=(req[0][0].mnemonic.startswith("ldrs") if rw==1 else any(t.mnemonic=="sxth" for t in seq))
        args=code[j+2:j+6]
        assert args[0].op_str.startswith("r0, [pc, #") and args[1].op_str.startswith("r1, [pc, #")
        fmt,nm=address(image,args[0],args[2]),address(image,args[1],args[3])
        text,name=cstring(image,fmt),cstring(image,nm)
        assert name.startswith("Check") and text.startswith("FW: LiroSeq ParamCheckErr@%s"),(text,name)
        assert any(t.op_str=="#0x6393ff0c" for t in code[j+6:j+9])
        normalized=None
        if i.op_str=="r2, r1":
            assert rw==1
            if any(t.mnemonic=="subs" and t.op_str=="r1, r3, #0" for t in seq):
                normalized="nonzero"
            elif any(t.mnemonic=="sub.w" and t.op_str in ("r0, r3, #1","ip, r3, #1") for t in seq) and any(t.mnemonic=="adc.w" for t in seq):
                normalized="equals_one"
            else:
                raise AssertionError((hex(i.address),"unknown predicate"))
        out.append((i.address,CTX+int(m["off"],0),cw,cs,min(int(n["off"],0) for _,n in req),rw,rs,fmt,nm,text,name,normalized))
        prev=j+6
    assert out
    return out

def value(payload,o,w):
    return int.from_bytes(payload[o:o+w],"little")

def normalize(v, tag):
    return int(v!=0) if tag=="nonzero" else int(v==1) if tag=="equals_one" else v

def effect_oracle(spec,payload,old):
    expected=[]
    for effect in spec:
        dst,sw,val=effect.split("/")
        dst,sw=0x64400000+int(dst,16),int(sw)
        prior=old.get(dst,0)
        if val.startswith("p"):
            off,_,wid=val[1:].partition(":")
            result=value(payload,int(off,16),int(wid or "1"))
        elif val in ("inc","satinc"):
            if val=="satinc" and prior==255:
                continue
            result=(prior+1)&255
        elif val in ("nonzero","equals_one"):
            result=normalize(payload[8],val)
        elif val=="focus_step":
            if payload[9] not in (1,2):
                continue
            result=(prior+(-1 if payload[9]==1 else 1))&255
        elif val=="touch":
            if old.get(0x64408403,0) in (payload[8],2):
                continue
            result=(prior+1)&255
        else:
            result=int(val)
        expected.append((dst,sw,result))
    return expected

def model(image,spec,index,row):
    cid=spec["id"]
    bool_rows={
        0x40b6:(0x64408402,"equals_one",0x63f80b47,0x63f85886),
        0x40f5:(0x644083d6,"nonzero",0x63f8244f,0x63f8598f),
        0x411a:(0x644083d7,"nonzero",0x63f82490,0x63f86421),
    }
    bool_spec=bool_rows.get(cid)
    q=[] if bool_spec else checker_model(image,row[3]&~1)
    checker_comparisons=[f[0] for f in q]
    runs=[]
    zero=bytearray(64);zero[2:4]=pack("<H",cid)
    states={0x64400000+int(x.split("/")[0],16):int(x.split("/")[1]) for x in spec["writes"]}
    cases=[]
    for v in (0,1,2,0x7f,0x80,0xff):
        for fill in (0,0x80,0xff):
            p=bytearray((v+i*53)&255 for i in range(64))
            p[2:4]=pack("<H",cid); p[8]=v; p[9]=(v if fill==0 else p[9])
            existing=[(a,w,fill) for a,w in states.items()]
            if cid==0x412e:
                existing=[(a,w,v if a==0x64408403 and fill==0x80 else 2 if a==0x64408403 and fill==255 else fill) for a,w,fill in existing]
            for log in (0,1):
                cases.append((bytes(p),existing,0 if fill==0 else 2 if fill==0x80 else 255,log,0,0x131313,None))
    for post, task in ((0,0x131313),(1,0x131313),(1,0xbf0274)):
        for log in (0,1):
            cases.append((bytes(zero),[],1,log,post,task,None))
    for j,(pc,a,cw,cs,o,rw,rs,fmt,nm,text,name,norm) in enumerate(q):
        for v in (1,0xfe if rw==1 else 0x80fe if rw==2 else 0x800000fe):
            cases.append((bytes(zero),[(a,cw,v)],1,0,0,0x131313,(pc,fmt,nm,abi(v,cw,cs),0)))
            if normalize(v,norm):
                p=bytearray(zero);p[o:o+rw]=v.to_bytes(rw,"little")
                cases.append((bytes(p),[],1,1,0,0x131313,(pc,fmt,nm,0,abi(v,rw,rs))))
        if norm:
            for request,current in ((2,0),(2,1),(255,1),(1,2)):
                p=bytearray(zero);p[o]=request
                hit=None if current==normalize(request,norm) else (pc,fmt,nm,current,request)
                cases.append((bytes(p),[(a,cw,current)],1,0,0,0x131313,hit))
        if cw==4 and rw==1 and not norm:
            p=bytearray(zero);p[o]=0x78
            cases.append((bytes(p),[(a,cw,0x80000078)],1,0,0,0x131313,(pc,fmt,nm,0x80000078,0x78)))

    if bool_spec:
        a,norm,fmt,nm=bool_spec
        assert cstring(image,fmt).startswith("FW: LiroSeq ParamCheckErr@%s")
        assert cstring(image,nm).startswith("Check")
        for current in (0,1,0xff):
            for v in (0,1,2,0xff):
                p=bytearray(zero);p[8]=v
                want=normalize(v,norm)
                cur=normalize(current,"nonzero")
                hit=None if cur==want else (None,fmt,nm,cur,want)
                cases.append((bytes(p),[(a,1,current)],1,0,0,0x131313,hit))
    evidence=set()
    logger={}
    for payload,initial,marker,log,post,task,mismatch in cases:
        r=replay(image,cid,index,row,payload,initial,marker,log,post,task,(0x150,0x200))
        why,stop,pc,regs=r["stop"]
        assert stop==pc,r["stop"]
        assert r["calls"][0]==["checker",hex(row[3]&~1),[hex(MESSAGE),hex(marker)]]
        seen={int(p,16) for p in r["instructions"]}.intersection(checker_comparisons)
        if bool_spec:
            addr=bool_spec[0]
            assert r["checker_reads"]==([["0x8",1],[hex(addr),1]] if marker==1 else [])
        setter_stores=[(int(a,16),w,int(v,16)) for ph,pc,a,w,v in r["stores"] if ph=="handler"]
        common=[(int(a,16),w,int(v,16)) for ph,pc,a,w,v in r["stores"] if ph!="handler"]
        normal=[(TASK,4,task)]
        if mismatch:
            assert why=="checker-logger" and int(stop,16)==LOGGER and len(r["calls"])==1
            assert list(map(lambda x:int(x,16),regs))==list(mismatch[1:]),(r["stop"],mismatch)
            assert seen=={x for x in checker_comparisons if mismatch[0] is not None and x<=mismatch[0]}
            assert not setter_stores
        else:
            assert seen==(set(checker_comparisons) if marker==1 else set())
            assert r["calls"][1][:2]==["handler",hex(row[1]&~1)]
            effects=effect_oracle(spec["writes"],payload,{a:v for a,w,v in initial})
            assert setter_stores==(effects[:len(setter_stores)] if log else effects),(setter_stores,effects)
            if log:
                assert why=="handler-logger" and int(stop,16)==LOGGER,r["stop"]
                fmt=int(regs[0],16)
                call=int(r["instructions"][-1],16)
                c=inst(image,call,4)[0]
                assert (c.mnemonic,c.op_str)==("bl","#0x6393ff0c")
                instructions=inst(image,row[1]&~1,call-(row[1]&~1))
                ld=next(x for x in reversed(instructions) if x.mnemonic in ("ldr","ldr.w") and x.op_str.startswith("r0, [pc, #"))
                ad=next(x for x in reversed(instructions) if x.mnemonic=="add" and x.op_str=="r0, pc")
                assert address(image,ld,ad)==fmt
                text=cstring(image,fmt)
                assert spec["label"] in text,(spec["label"],text)
                logger[call]=(fmt,text)
            else:
                assert why=="returned" and int(stop,16)==RETURN and regs[0]=="0x1",r["stop"]
                if post and task!=0xbf0274:
                    normal.append((TABLE+16*index+9,1,0))
                if row[2]==0:
                    normal.append((EVENT_BYTE,1,1))
        assert sorted(common)==sorted(normal),(common,normal)
        evidence.update((pc,a,w) for ph,pc,a,w,v in r["stores"] if ph=="handler")
        runs.append(r)
    notes=f"{spec['label']}: {len(q)} original checker fields. Direct policy 1/0 specifies stores {' '.join(spec['writes'])} relative to 0x64400000. Log-enabled execution stops before original logger; log-clear cases return with original completion writes. Setting consumers remain open."
    return dict(**spec,state="SPEC_READY",previous="DECOMPILED",row=row,raw_row_va=hex(TABLE+16*index),
                notes=notes,compare_fields=q,boolean_compare=bool_spec,store_pcs=sorted(evidence),formatter=logger,case_count=len(cases)),runs

def scalar_main():
    p=ArgumentParser()
    p.add_argument("--image",type=Path,default=IMAGE_PATH)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--id",type=lambda v:int(v,16),action="append")
    a=p.parse_args()
    image=a.image.read_bytes()
    assert hashlib.sha256(image).hexdigest()==SHA and len(image)==16674456
    raw={}
    for i in range(285):
        row=unpack_from("<IIII",image,TABLE+16*i-BASE)
        raw[row[0]]=(i,row)
    results, receipts, exclusions={},{},{}
    for spec in MANIFEST:
        cid=spec["id"]
        if a.id and cid not in a.id: continue
        i,row=raw[cid]
        cfg=POLICY+6*(cid-0x4000)-BASE
        if image[cfg:cfg+6]!=pack("<H",cid)+b"\0\0\1\0":
            exclusions[hex(cid)]="not policy 1/0"
            continue
        try:
            results[hex(cid)],receipts[hex(cid)]=model(image,spec,i,row)
        except (AssertionError,IndexError,KeyError,StopIteration,ValueError) as exc:
            import traceback
            frame=traceback.extract_tb(exc.__traceback__)[-1]
            exclusions[hex(cid)]=[frame.lineno,frame.line,repr(exc)]
    a.out.mkdir(exist_ok=True,parents=True)
    for file,value in (("proposals",results),("receipt",receipts),("excluded",exclusions)):
        (a.out/(file+".json")).write_text(json.dumps(value,separators=(",",":"))+"\n")
    print(len(results),"qualified",len(exclusions),"excluded",sum(len(x) for x in receipts.values()),"cases")
    print(*exclusions.items(),sep="\n")


from itertools import product
FIELDS={
 0x40a1:("SET_SHADING_CORRECTION",[(0x154,4,8)],[]),
 0x40a2:("SET_CHROMA_ABERR_CORRECTION",[(0x15c,4,8)],[]),
 0x40a3:("SET_DISTORTION_CORRECTION",[(0x14c,4,8)],[]),
 0x40ab:("SET_LENS_CORRECTION_DATA",[(0x150,4,8),(0x158,4,9),(0x160,4,10),(0x164,4,11)],[]),
 0x40c7:("SetManualLensCorrection",[(0x16c,4,8)],[(0x804+i,1,9+i) for i in range(9)]),
}

def helper_model(old):
    def x(o):
        return old.get(CTX+o,0)
    sensor= x(0x90)!=7 or old.get(0x64330ac4,0)!=1
    if x(0x16c)==1:
        out=[(0x174,4,2 if sensor else 0),(0x178,4,2),(0x17c,4,2)]
        return out+[(0x168,1,int(x(0x164)==1))]
    if x(0x1f0)==2:
        return [(0x174,4,0),(0x178,4,0),(0x17c,4,0),(0x168,1,0)]
    out=[(0x174,4,int(sensor and x(0x14c)==1 and x(0x150)==1)),
         (0x178,4,int(x(0x154)==1 and x(0x158)==1)),
         (0x17c,4,int(x(0x15c)==1 and x(0x160)==1))]
    return out+[(0x168,1,out[-1][2])]

def lens_main():
    p=ArgumentParser()
    p.add_argument("--image",type=Path,default=IMAGE_PATH)
    p.add_argument("--out",type=Path,required=True)
    args=p.parse_args()
    img=args.image.read_bytes()
    assert hashlib.sha256(img).hexdigest()==SHA
    rows,receipts={},{}
    for i in range(285):
        row=unpack_from("<4I",img,TABLE+16*i-BASE)
        cid=row[0]
        if cid not in FIELDS:
            continue
        name,pre,post=FIELDS[cid]
        q=checker_model(img,row[3]&~1)
        cfg=POLICY+6*(cid-0x4000)-BASE
        assert img[cfg:cfg+6]==pack("<H",cid)+b"\0\0\1\0"
        runs=[]
        tests=[]
        for override,conf,mode,obj,value_byte,log in product((0,1),(0,2),(0,7),(0,1),(0,1,0x80,0xff),(0,1)):
            payload=bytearray((value_byte+7*j)&255 for j in range(64))
            payload[2:4]=pack("<H",cid);payload[8]=value_byte
            aligned=(0x14c,0x150,0x154,0x158,0x15c,0x160,0x164)
            existing=[(CTX+k,4,1 if obj else 0) for k in aligned]
            existing+=[(CTX+0x16c,4,override),(CTX+0x1f0,1,conf),(CTX+0x90,4,mode),(0x64330ac4,4,obj)]
            tests.append((bytes(payload),existing,0,log,None))
        for bits in product((0,1),repeat=6):
            aligned=(0x14c,0x150,0x154,0x158,0x15c,0x160)
            cfg_values=dict(zip(aligned,bits))
            payload=bytearray(64);payload[2:4]=pack("<H",cid)
            for offset,_,index in pre:
                payload[index]=cfg_values.get(offset,0)
            existing=[(CTX+k,4,cfg_values[k]) for k in aligned]
            tests.append((bytes(payload),existing,0,0,None))
        empty=bytearray(64);empty[2:4]=pack("<H",cid)
        for f in q:
            pc,addr,cw,cs,off,rw,rs,fmt,nm,*_=f
            tests.append((bytes(empty),[(addr,cw,0xfe)],1,0,(fmt,nm,abi(0xfe,cw,cs),0)))
            payload=bytearray(empty);payload[off:off+rw]=(0xfe).to_bytes(rw,"little")
            tests.append((bytes(payload),[],1,0,(fmt,nm,0,abi(0xfe,rw,rs))))
        tests.append((bytes(empty),[],1,0,None))
        for payload,existing,marker,log,mismatch in tests:
            r=replay(img,cid,i,row,payload,existing,marker,log,1,0x131313,(0x150,0x200))
            phase,stop,pc,regs=r["stop"]
            assert stop==pc,r["stop"]
            assert r["calls"][0]==["checker",hex(row[3]&~1),[hex(MESSAGE),hex(marker)]]
            stores=[(int(a,16),w,int(v,16)) for ph,pc,a,w,v in r["stores"] if ph=="handler"]
            other=[(int(a,16),w,int(v,16)) for ph,pc,a,w,v in r["stores"] if ph!="handler"]
            completion=[(TASK,4,0x131313)]
            if phase=="returned":
                completion.append((TABLE+16*i+9,1,0))
                if row[2]==0:
                    completion.append((EVENT_BYTE,1,1))
            assert sorted(other)==sorted(completion),(hex(cid),other,completion)
            if mismatch:
                assert phase=="checker-logger" and not stores and len(r["calls"])==1,r["stop"]
                assert tuple(int(x,16) for x in regs)==mismatch
            else:
                p1=[(CTX+o,w,payload[off]) for o,w,off in pre]
                old={a:v for a,w,v in existing}
                old.update({a:v for a,w,v in p1})
                p2=[(CTX+o,w,payload[off]) for o,w,off in post]
                expected=p1+[(CTX+o,w,v) for o,w,v in helper_model(old)]+p2
                assert stores==expected,(hex(cid),stores,expected)
                if log:
                    assert phase=="handler-logger" and name in cstring(img,int(regs[0],16))
                    assert int(regs[1],16)==payload[8]
                else:
                    assert phase=="returned" and regs[0]=="0x1"
            runs.append(r)
        rows[hex(cid)]=dict(id=cid,state="SPEC_READY",previous="LOCATED",group="Lens correction policy",row=row,
                            raw_row_va=hex(TABLE+16*i),compare_fields=q,pre_stores=pre,post_stores=post,
                            case_count=len(runs),notes=f"{name}: original setter and local correction policy 0x63bdb02c complete. Replayed three policy branches, getter at 0x63bdaffc, both logger boundaries, checker operands and state writes. Sensor/lens consumer remains outside the local contract.")
        receipts[hex(cid)]=runs
    args.out.mkdir(exist_ok=True,parents=True)
    for name,content in (("lens-proposals",rows),("lens-receipt",receipts)):
        (args.out/(name+".json")).write_text(json.dumps(content,separators=(",",":"))+"\n")
    print(len(rows),sum(map(len,receipts.values())))

if __name__=="__main__":
    from sys import argv
    if "--lens" in argv:
        argv.remove("--lens")
        lens_main()
    else:
        scalar_main()
```

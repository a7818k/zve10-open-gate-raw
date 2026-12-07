# E1813 — Face labels and tracking frame and patch geometry

The ILCE-6400 2.00 packaged `av-cam.bin` contains 72 indexed strings tagged `FACE`, 339 tagged `TRK`, and 49 tagged `Staple`. This evidence locates two, six and three formats respectively. Three color-patch formats carry both `TRK` and `Staple`. The shard counts these as distinct tags. The replay measures each shared site once. The original image is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. [E1795](1795-avcam-face-setting-diagnostics.md) describes separate face-setting reports and [E1801](1801-avcam-subject-frame-and-stability-count.md) describes subject-frame and stability reports.

| Original window | Measurement |
| --- | --- |
| `0x635ed550` and `0x635ed644` | The function prologues preserve six words on the stack. At BL sites `0x635ed55a` and `0x635ed64e` they supply `[ADF][FACE]StartExecFace` and `[ADF][FACE]StopExecFace` as the first argument to `0x63c154f4`. The strings are at `0x63e86722` and `0x63e8673b`. |
| `0x63764ce8..0x63764d1e` | With a supplied zero return from the preceding call, the original code reads an unsigned halfword at object offset `+0x20`. Values 40–79 select 0, 80–159 select 1, and 160–65535 select 2. Nine fixtures exercise the transitions. |
| `0x63764e90..0x63764ed0` | At the downstream width check, selectors 0, 1 and 2 expect 640, 320 and 192 respectively. A differing width produces the VGA, QVGA or literal `160` report. In all three cases `0x63764eca` calls `0x63763eb4` with level 3, the format pointer, width and height. Width and height are unsigned halfwords read at SP+16 and SP+18. Height does not affect this comparison. |
| `0x637754f8..0x63775578` | The color-patch code reads four consecutive words at object offsets `+0x50,+0x54,+0x58,+0x5c` for x, y, width and height. Across the tested nonnegative, nonwrapping geometry, it checks x+width against the supplied horizontal bound first, then y+height against the vertical bound. Equality passes. The next check admits even dimensions from 2 through 60 inclusive. |

The width fixtures vary four selectors, four widths and three heights. The extra selector 3 distinguishes the default branch. Its use by the upstream selector was not observed. Twelve of 48 cases continue, and 36 reach the logger. The three formats are at `0x63eec191`, `0x63eec1b7` and `0x63eec1de`. The last string says `160` even though the Thumb comparison uses 192.

For the patch, the fixture supplies horizontal bound 320 at SP+60 and vertical bound 240 in r11. In 196 cases the original code reports 42 horizontal overruns, 33 vertical overruns and 96 unsupported dimension pairs. The other 25 reach the next configuration check. The original report call at `0x637753e2` supplies level 3 and the matching pair x/width, y/height or width/height. The corresponding formats are at `0x63ef0609`, `0x63ef0637` and `0x63ef0665`.

All three tags qualify as `LOCATED`. These are local instruction windows with private data and explicit stop PCs. The replay verifies reads, report arguments and branch choices. Face registration, the calling schedule, subsequent tracking and output pixels remain open.

## Reproduction

Use Python with assertions enabled and Unicorn 2.1.4. Extract the following script into a private directory and supply the matching local image.

```sh
python replay.py /path/to/av-cam.bin > receipt.json
python replay.py /path/to/av-cam.bin > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

The two receipts have SHA-256 `4f36324f95d88afb70a96f66bd7a068666416f50b2734ee54a301c833b97c643`.

### replay.py

```python
"""Replay local ILCE-6400 tracking geometry and reporting windows."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635C6000
DIGEST = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
SP, RECORD = 0x10001800, 0x10003000
REPORT, FACE_REPORT = 0x63763EB4, 0x63C154F4
REG = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]
if not __debug__:
    raise ValueError('Run without -O to check all assertions.')
data = Path(sys.argv[1]).read_bytes()
assert len(data) == 16_674_456 and sha256(data).hexdigest() == DIGEST

formats = {
    0x63E86722: '[ADF][FACE]StartExecFace',
    0x63E8673B: '[ADF][FACE]StopExecFace',
    0x63EEC191: '[TRK]: [EDTSA] VGA, <w, h> : <%d, %d>',
    0x63EEC1B7: '[TRK]: [EDTSA] QVGA, <w, h> : <%d, %d>',
    0x63EEC1DE: '[TRK]: [EDTSA] 160, <w, h> : <%d, %d>',
    0x63EF0609: '[TRK]: [Staple] colorPatch size : (x:%d,w:%d)',
    0x63EF0637: '[TRK]: [Staple] colorPatch size : (y:%d,h:%d)',
    0x63EF0665: '[TRK]: [Staple] colorPatch size : (w:%d,h:%d)',
}
for ptr, fmt in formats.items():
    encoded = fmt.encode() + b'\0'
    assert data[ptr-BASE:ptr-BASE+len(encoded)] == encoded


def execute(start, spans, stop, registers, fixtures, permitted_rom, expected_loads,
            call=None, stack_save=False, capture=REG[:4]):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {stop & ~4095}
    for lo, hi in spans:
        pages.update(range(lo & ~4095, (hi + 4095) & ~4095, 4096))
    pages.update(addr & ~4095 for addr in permitted_rom)
    for page in pages:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data[page-BASE:page-BASE+4096])
    vm.mem_map(SP & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(RECORD, 4096, u.UC_PROT_READ)
    for addr, value in fixtures:
        vm.mem_write(addr, value)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    for index, value in registers.items():
        vm.reg_write(REG[index], value)
    trace, reads, writes = [], [], []
    def code(cpu, pc, n, _):
        trace.append(pc)
        if pc == stop:
            cpu.emu_stop()
        else:
            assert any(lo <= pc < pc+n <= hi for lo, hi in spans), hex(pc)
    def memory(cpu, kind, address, size, value, _):
        if kind == u.UC_MEM_WRITE:
            assert stack_save and SP-24 <= address < address+size <= SP
            writes.append((address, size))
        elif address in permitted_rom:
            assert size == 4
        else:
            reads.append((address, size))
    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(start | 1, 0, count=80)
    assert trace[-1] == stop and reads == expected_loads, (start, stop, trace, reads)
    if call is not None:
        assert trace[-2] == call and vm.reg_read(arm.UC_ARM_REG_LR) == (call+4)|1
    if stack_save:
        assert writes == [(SP-24+4*i, 4) for i in range(6)]
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP-24
    else:
        assert not writes
    return tuple(vm.reg_read(r) for r in capture)


def face():
    for entry, call, fmt, pool in ((0x635ED550, 0x635ED55A, 0x63E86722, 0x635ED57C),
                                   (0x635ED644, 0x635ED64E, 0x63E8673B, 0x635ED670)):
        args = execute(entry, [(entry, call+4)], FACE_REPORT, {0:RECORD}, [],
                       {pool, pool+4}, [], call=call, stack_save=True)
        assert args[0] == fmt


def select_mode():
    inputs = (40, 41, 79, 80, 81, 159, 160, 161, 240)
    for value in inputs:
        mode, = execute(0x63764CE8, [(0x63764CE8,0x63764CEC),(0x63764CFA,0x63764D1E)],
                        0x63764D1E, {0:0,4:RECORD},
                        [(RECORD+32,pack('<H',value))], set(), [(RECORD+32,2)],
                        capture=(REG[9],))
        assert mode == (0 if value < 80 else 1 if value < 160 else 2)
    return len(inputs)


def frame():
    counts = {'continue':0, 'VGA':0, 'QVGA':0, '160':0}
    for mode, width, height in product((0,1,2,3),(160,192,320,640),(120,240,480)):
        expected, label, fmt = {1:(320,'QVGA',0x63EEC1B7),
                                2:(192,'160',0x63EEC1DE)}.get(mode,(640,'VGA',0x63EEC191))
        report = width != expected
        args = execute(0x63764E90, [(0x63764E90,0x63764ECE)],
                       REPORT if report else 0x63764ED0, {9:mode},
                       [(SP+16,pack('<HH',width,height))],
                       {0x6376503C,0x63765040,0x63765044},[(SP+16,2),(SP+18,2)],
                       call=0x63764ECA if report else None)
        if report:
            assert args == (3,fmt,width,height)
        counts[label if report else 'continue'] += 1
    return counts


def color_patch():
    counts = {'x':0, 'y':0, 'dimensions':0, 'continue':0}
    for x,y,w,h in product((0,300),(0,220),(1,2,19,20,59,60,62),(1,2,19,20,59,60,62)):
        frame_w, frame_h = 320,240
        if x+w > frame_w:
            case, fmt, a, b = 'x',0x63EF0609,x,w
        elif y+h > frame_h:
            case, fmt, a, b = 'y',0x63EF0637,y,h
        elif w>60 or h>60 or w%2 or h%2:
            case, fmt, a, b = 'dimensions',0x63EF0665,w,h
        else:
            case, fmt, a, b = 'continue',None,None,None
        report = case != 'continue'
        args = execute(0x637754F8, [(0x637754F8,0x63775578),(0x63775692,0x63775696),
                                    (0x637755C2,0x637755C6),(0x637753E2,0x637753E6)],
                       REPORT if report else 0x63775578, {5:RECORD,11:frame_h},
                       [(RECORD+0x50,pack('<4I',x,y,w,h)),(SP+0x3C,pack('<I',frame_w))],
                       {0x6377577C,0x63775780,0x63775784,0x63775730},
                       [(RECORD+0x50+4*i,4) for i in range(4)]+[(SP+0x3C,4)],
                       call=0x637753E2 if report else None)
        if report:
            assert args == (3,fmt,a,b)
        counts[case] += 1
    assert all(counts.values())
    return counts


face()
print(json.dumps({'image_sha256':DIGEST,'face_entries':2,'mode_cases':select_mode(),'frame':frame(),
                  'color_patch':color_patch()},indent=2))
```

# E0774 — Compound photo settings and quiet scalar setters

These offline replays use the 16,674,456-byte ILCE-6400 2.00 av-cam.bin at
ORIL base 0x635c6000 with SHA-256
90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.
The research examines raw little-endian records at 0x645773c8 and their
direct policy 1/0, log-control bit 4 clear. It uses Python 3.15.2, Unicorn
2.1.4 and Capstone 5.0.7. Messages and region state are private fixtures.

Named quiet scalar setters were located from their original checker name and
format. Nine setters return without logging under both values of log bit 0.
They compare the full current u32 against request byte +8 when marker=1;
mismatch reaches the original logger, while equality and markers 0, 2 or
255 proceed to the setter. Each setter stores the zero-extended byte in
its own word and follows the original dispatch return and completion writes.

The compound cohort includes picture profile, color correction, color depth,
RGB matrix, iris dial, AF range limit drive, and still/movie Advanced
SteadyShot. The original load widths and sign extensions precede each
listed comparison; separated read and write operands were tested on both
sides of every field. Picture Profile includes asymmetrically typed fields
whose current byte is zero-extended and request byte is sign-extended.
Advanced SteadyShot compares the same three bytes/halfword fields against
both shared and still/movie-specific state. A request-side test that targets
the later duplicate initializes earlier fields to the request so the
intended mismatch is reached. White balance and drive add five previously
decompiled command IDs. The 0x400c checker contains seven comparisons;
separate evidence for five named tags does not duplicate command credit.

0x4125 classifies all 256 selector bytes in its original face AF setter.
Both bit-0 states and two independent request-byte-9 cases verify its six
ordered writes, callback, logger boundary or completion. 0x409a and 0x40c2
receive bounded prefix credit only. Picture Effect selector 11 and Frame
Lock On SteadyShot reach separate unresolved original callees.

## Standalone discriminator

Run with the supplied image path and Unicorn 2.1.4. The original 0x40f2
Color Depth row supplies a six-byte quiet setter and signed checker.
The test uses the raw row rather than fixtures for either entry pointer.

```sh
python - /path/to/av-cam.bin <<'PY'
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from sys import argv
import unicorn as u
from unicorn import arm_const as a

data = Path(argv[1]).read_bytes()
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base, table, ctx = 0x635c6000, 0x645773c8, 0x64407c40
getter, logger, ret = 0x63be0c7c, 0x6393ff0c, 0x03000000
msg, stack = 0x01000000, 0x02000000
rows = {}
for i in range(285):
    row = unpack_from("<4I", data, table-base+16*i)
    assert row[0] not in rows
    rows[row[0]] = row
_, setter, flag, checker = rows[0x40f2]
assert (setter, flag, checker) == (0x63bdad59, 0, 0x63bda0a9)
registers = (a.UC_ARM_REG_R0,a.UC_ARM_REG_R1,a.UC_ARM_REG_R2,a.UC_ARM_REG_R3)

def play(entry, end, marker, req, cur):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {(entry & ~0xfff), getter & ~0xfff}
    for pg in pages:
        vm.mem_map(pg,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(pg,data[pg-base:pg-base+4096])
    vm.mem_map(msg,4096,u.UC_PROT_READ)
    vm.mem_map(stack,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(0x64408000,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(msg+8, req)
    vm.mem_write(ctx+0x650, cur)
    for reg,val in ((registers[0],msg),(registers[1],marker),
                    (a.UC_ARM_REG_SP,stack+0x800),(a.UC_ARM_REG_LR,ret|1)):
        vm.reg_write(reg,val)
    def bounded(machine, pc, size, _):
        assert entry-1 <= pc and pc+size <= end or getter <= pc and pc+size <= getter+6
    vm.hook_add(u.UC_HOOK_CODE,bounded)
    try:
        vm.emu_start(entry,0,count=140)
    except u.UcError as e:
        assert e.errno == u.UC_ERR_FETCH_UNMAPPED
    else:
        raise AssertionError("Expected unmapped return or log entry")
    return (vm.reg_read(a.UC_ARM_REG_PC),tuple(vm.reg_read(r) for r in registers),
            bytes(vm.mem_read(ctx+0x650,6)))

zero, sample = bytes(6), bytes.fromhex("fe01807fff02")
assert play(setter,0x63bdad84,0,sample,zero)[::2] == (ret,sample)
for gate in (0,2,255):
    assert play(checker,0x63bda150,gate,sample,zero)[0] == ret
assert play(checker,0x63bda150,1,sample,sample)[0] == ret
for i in range(6):
    a_byte = bytes(i)+b"\xfe"+bytes(5-i)
    for req, cur in ((a_byte, zero),(zero,a_byte)):
        stop, args, state = play(checker,0x63bda150,1,req,cur)
        assert stop == logger and state == cur
        assert args[1] == 0x63f85dbb
        assert args[2:] == ((0,0xfffffffe) if req == a_byte else (0xfffffffe,0))
        start=args[0]-base
        label=data[start:data.index(b"\0",start)].decode()
        color=("Red","Green","Blue","Cyan","Magenta","Yellow")[i]
        assert label == f"FW: LiroSeq ParamCheckErr@%s[ColorDepth{color}] cur:%d req:%d"
print("Color Depth setter, equality, bypasses and 12 signed logger operands verified")
PY
```

The snippet does not execute the original logger or a physical camera.
The full dispatch replay records private task, marker and event writes.
Transport framing, log services, asynchronous callees and application of
stored settings remain outside this mapping.

## Cohort reproducibility

The complete cohort uses the same direct dispatcher at 0x63be0cd4 and
bounded fixtures as E0769. The companion runs generated 423 scalar,
931 compound and 1,168 special-handler cases. Command-keyed evidence
records the raw table row, compared current address, current and request
widths/signedness, request offset, format and checker-name pointers,
ordered setter stores and stop boundaries. The 0x4066 and 0x40c8 primary
setter-logger witnesses also validate original stack arguments. The second
Picture Profile diagnostic path is traversed by disassembly from
0x63bdd7d2 to its call at 0x63bdd826. No replay substitutes a logger
return. These records do not overlap E0769 or the subsequent 73-command
cohort. Their score delta is 1.4386 percentage points under the fixed
weight and denominator, before any other changes.

## Commands covered

| Review slice | Command IDs |
| --- | --- |
| Lens and stabilization | `0x40d7`, `0x40d8`, `0x40d9`, `0x40fb`, `0x40fc`, `0x4110` |
| Flash gain and shutter | `0x40df`, `0x40e2`, `0x40e3` |
| White balance and drive | `0x400c`, `0x400d`, `0x400e`, `0x4015`, `0x401c` |
| Picture profile and color | `0x4066`, `0x40c8`, `0x40f2`, `0x40f3` |
| Iris and stabilization | `0x40da`, `0x40e0`, `0x4100`, `0x4101` |
| Ordinary effects and focus | `0x409a`, `0x40c2`, `0x4125` |

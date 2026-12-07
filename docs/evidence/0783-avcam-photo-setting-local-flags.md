# E0783 — Picture effect flags, shot transition and movie preview

2026-11-28. The offline input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, at `0x635c6000`. All addresses below are guest virtual addresses. All input messages, initial settings and stacks used for execution are constructed fixtures.

| Review slice | Command IDs |
| --- | --- |
| Picture effect and shot transition state | `0x409a`, `0x40c0`, `0x4109` |

## Local flags and movie-preview validation

The direct policy 1/0 dispatcher at 0x63be0cd4, with log-control bit 4
clear, handles three further photographic settings. The image, Python
3.15.2, Unicorn 2.1.4 and Capstone 5.0.7 are the same as E0781. Raw command
rows and settings addresses below belong to that image.

| Command | Previous state | Result | Original-code cases |
| --- | --- | --- | ---: |
| 0x409a Picture Effect | LOCATED | SPEC_READY | 1,048 |
| 0x40c0 Shot Transition Store | LOCATED | SPEC_READY | 51 |
| 0x4109 Movie Preview Init | UNMAPPED | LOCATED | 7 |

For Picture Effect, the selector at message +8 is always stored as a word
at 0x64407d34. The selected option for selectors 1/3/5/6/7/8/9/11/12/13 is
taken from offsets 0xb/0xa/0x12/0xc/0xd/0xe/0x9/0xf/0x10/0x11 and stored at
0x64407d38. Selector 1 also copies message +0x13 to 0x64407d3c. Its checker
uses that last byte as signed. The first compare uses the full current
selector word. Field fixtures exercise both mismatch sides, including
current words with high bits set and signed level operands. The setter
was invoked for all 256 selectors with marker 0 or 1 and each log-bit
state. The selector-11 path calls 0x63bd65ac with r0=0x2058 and thereby
sets byte 0x644d0f11 before the optional original logger or completion.

Shot Transition Store compares the full current word at 0x64408190 with
request +8 for marker 1. It writes message +4 through +7 as a little-endian
word at 0x6440818c and zero-extends +8 into 0x64408190. The log-clear
path calls the same helper with r0=0x2060, setting byte 0x644d0f19. The
log-enabled path first reaches the original logger with +8 as its data
operand. The helper call after that logger is established by original
instructions at 0x63bdf7c6–0x63bdf7d0. No logger return was substituted.

Movie Preview Init reads the original local readiness word through
0x638e8538, returning without settings writes when the word is nonzero.
On the zero path a valid, unchanged format goes through the two original
lookup validators at 0x63bdb108 and 0x63bdb138 and copies message bytes
+8 through +0xd into words at 0x64407c64, 0x64407c68, 0x64407c70,
0x64407c74, 0x64407d5c and 0x64407d68. Three invalid table selections log
their original selector, rate, aspect and high-size operands. Changing
the current rate causes an earlier stop at 0x63d403e0 with r0=4,
r1=0x2044, the packed format word in r2 and the request sequence in r3.
The downstream call is unresolved and the alternate message and state
paths remain outside this contract.

A negative control remains partial. View Angle Type reaches local table
selection at 0x638df004, but its data helper at 0x635dd5a8 uses an
indirect call. This record does not qualify that service or advance the
View Angle Type command.

## Standalone flag-helper reproduction

Supply the exact extracted ILCE-6400 2.00 image to Python with Unicorn.
The sample tests the original helper's two fixed photo-setting arguments.
The full replays establish their callers and the order of their stores.

```sh
python - /path/to/av-cam.bin <<'PY'
from hashlib import sha256
from pathlib import Path
from sys import argv
import unicorn as u
from unicorn import arm_const as a

image=Path(argv[1]).read_bytes()
assert sha256(image).hexdigest()=="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base,entry,flagpage,ret=0x635c6000,0x63bd65ac,0x644d0000,0x10000000
for value, destination in ((0x2058,0x644d0f11),(0x2060,0x644d0f19)):
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code=entry&~4095
    cpu.mem_map(code,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    cpu.mem_write(code,image[code-base:code-base+4096])
    cpu.mem_map(flagpage,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.reg_write(a.UC_ARM_REG_R0,value)
    cpu.reg_write(a.UC_ARM_REG_LR,ret|1)
    def bounded(machine,pc,size,_):
        assert entry<=pc and pc+size<=0x63bd65bc
    cpu.hook_add(u.UC_HOOK_CODE,bounded)
    try:
        cpu.emu_start(entry|1,0,count=12)
    except u.UcError as e:
        assert e.errno==u.UC_ERR_FETCH_UNMAPPED
        assert cpu.reg_read(a.UC_ARM_REG_PC)==ret
    else:
        raise AssertionError("Missing original return")
    page=bytes(cpu.mem_read(flagpage,4096))
    assert page[destination-flagpage]==1 and sum(page)==1
    print(f"original argument {value:#06x} set only byte {destination:#010x}")
PY
```

The 1,106 cases use private fixture state and stop before any unsupported
callee or common logger. No result is attributed to optical rendering,
queue delivery, physical lens behavior, or the camera.

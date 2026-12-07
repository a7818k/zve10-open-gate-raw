# E0767 — Imaging command handlers and their settings stores

2026-11-28. The offline input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, at `0x635c6000`. All addresses below are guest virtual addresses. All input messages, initial settings and stacks used for execution are constructed fixtures.

## Entry and observed effects

Read the 285 four-word rows at `0x645773c8`, in original order. Match a row by its ID and enter the odd Thumb pointer at +4 with r0 pointing to the message. The flag is at +8 and the odd checker pointer at +12. The initial index had exchanged those fields. The corrected index was independently compared with each original row and the prior state of each reviewed item was preserved.

The 41 single-byte transfers were each exercised with two distinct payloads and both logging states. Each selected handler read offset +8, stored one byte or a zero-extended word at a fixed address, and returned 1 with logging disabled. The public S1B notes give the store PC and address for each of these commands. Their logging boundary was also checked against the original format address and register operand.

For the other 78 commands, 16 payload layouts, three initial setting bytes and both logging states yield 7,488 handler runs. A second run reproduced the outputs byte for byte. These trials separate the saturating scene counter from the wrapping flash counter, and nonzero normalization from equality-to-one. Command 0x4027 tests payload +9, while 0x400c consumes eight independent white-balance fields through +0x11. The original log-clear path completed for 73 handlers. Five reached a further original call. Each partial row identifies that call and is scored only as `LOCATED`.

The S1B entries record the local result, the byte offsets and state store widths, and the observed boundary. They leave input framing, logging service internals, later consumers and physical effects open. The probe entered the handler directly. No checker was executed in these runs.

| Review slice | Command IDs |
| --- | --- |
| TC controls | `0x4010`, `0x4011`, `0x4012`, `0x4013`, `0x4014` |
| Color and picture controls | `0x4039`, `0x403a`, `0x403b`, `0x403c`, `0x403d`, `0x403e`, `0x404e`, `0x4051` |
| Image processing controls | `0x4016`, `0x4017`, `0x4019`, `0x401a`, `0x40a0`, `0x410e` |
| Exposure and shutter controls | `0x405d`, `0x405e`, `0x405f`, `0x406b`, `0x406c`, `0x40d5`, `0x40db`, `0x4105` |
| Focus controls | `0x4028`, `0x4054`, `0x405a`, `0x40aa`, `0x40d1`, `0x40e8`, `0x40ea`, `0x410c` |
| Frame rate and capture display controls | `0x40e1`, `0x410d`, `0x40eb`, `0x40ec`, `0x4120`, `0x4123` |
| White balance and display | `0x400c`, `0x400d`, `0x4033`, `0x4058`, `0x4060`, `0x406e`, `0x406f`, `0x4096`, `0x409c` |
| Capture and drive settings | `0x4002`, `0x400e`, `0x401c`, `0x401d`, `0x401e`, `0x403f`, `0x407f`, `0x4087`, `0x4099` |
| Flash settings | `0x4021`, `0x4024`, `0x4025`, `0x402c`, `0x402d`, `0x402e`, `0x402f`, `0x4030`, `0x407c`, `0x4089` |
| Exposure and metering | `0x4022`, `0x4023`, `0x4031`, `0x4032`, `0x4038`, `0x4046`, `0x4048`, `0x4050`, `0x4055`, `0x4064` |
| Exposure and preview | `0x405b`, `0x406a`, `0x406d`, `0x4072`, `0x407b`, `0x4084`, `0x4098` |
| Focus and lens settings | `0x4003`, `0x4006`, `0x4007`, `0x4015`, `0x4018`, `0x4027`, `0x402b`, `0x4037`, `0x4056`, `0x4065` |
| Focus and imaging settings | `0x4073`, `0x407a`, `0x407d`, `0x4080`, `0x4085`, `0x408b`, `0x4091`, `0x409e` |
| Ancillary imaging settings | `0x4020`, `0x404d`, `0x4057`, `0x4059`, `0x4061`, `0x4062`, `0x4063`, `0x4070`, `0x4071`, `0x408f` |
| Asynchronous imaging prefixes | `0x400f`, `0x4035`, `0x4053`, `0x4082`, `0x408e` |

## Offline reproduction

Use Python 3.15.2 and Unicorn 2.1.4. The source is the ILCE-6400 2.00
`nflasha3_unpacked/av-cam.bin`, 16,674,456 bytes, ORIL base `0x635c6000`.
The example finds the two raw rows and executes the original scene-mode and
strobe-mode wrappers. Supply the image path as the argument to Python.

```sh
python - /path/to/av-cam.bin <<'PY'
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from sys import argv
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_ERR_FETCH_UNMAPPED
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

image = Path(argv[1]).read_bytes()
assert sha256(image).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base, table, got = 0x635c6000, 0x645773c8, 0x645a6be0
payload, stack, sentinel = 0x10000000, 0x10002000, 0x10003000
logger, state = 0x6393ff0c, 0x64407000
rows = {cid: (handler, flag, checker)
        for cid, handler, flag, checker in (unpack_from("<IIII", image, table-base+i*16)
                                            for i in range(285))}
control = unpack_from("<I", image, got-base)[0]
assert control == 0x643334e8
for cid, handler, counter in ((0x401d, 0x63bdec25, 0x64407d88),
                              (0x4021, 0x63bdeb9d, 0x6440806c)):
    assert rows[cid][0] == handler and rows[cid][1] in (0, 1)
    for old in (0, 0xff):
        for log in (0, 1):
            cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            entry = handler & ~1
            page = entry & ~0xfff
            for address, length, protection in (
                (page, 0x1000, UC_PROT_READ | UC_PROT_EXEC),
                (got & ~0xfff, 0x1000, UC_PROT_READ),
                (control & ~0xfff, 0x1000, UC_PROT_READ),
                (payload, 0x1000, UC_PROT_READ),
                (state, 0x2000, UC_PROT_READ | UC_PROT_WRITE),
                (stack, 0x1000, UC_PROT_READ | UC_PROT_WRITE),
            ):
                cpu.mem_map(address, length, protection)
            cpu.mem_write(page, image[page-base:page-base+0x1000])
            cpu.mem_write(got, image[got-base:got-base+4])
            cpu.mem_write(control + 0x32, bytes([log]))
            cpu.mem_write(payload, cid.to_bytes(2, "little") + bytes(range(2, 32)))
            cpu.mem_write(counter, bytes([old]))
            for reg, value in ((UC_ARM_REG_R0, payload), (UC_ARM_REG_SP, stack+0x800),
                               (UC_ARM_REG_LR, sentinel | 1)):
                cpu.reg_write(reg, value)
            def bound(uc, pc, size, _):
                assert entry <= pc and pc + size <= entry + 256, hex(pc)
            cpu.hook_add(UC_HOOK_CODE, bound)
            try:
                cpu.emu_start(handler, 0, count=100)
            except UcError as error:
                assert error.errno == UC_ERR_FETCH_UNMAPPED, str(error)
                assert cpu.reg_read(UC_ARM_REG_PC) == (logger if log else sentinel)
            else:
                raise AssertionError("Expected an unmapped instruction-fetch boundary")
            first = 0x64407d7c if cid == 0x401d else 0x64408064
            fields = b"".join(bytes([b, 0, 0, 0]) for b in range(8, 11 if cid == 0x401d else 10))
            assert bytes(cpu.mem_read(first, len(fields))) == fields
            expected = min(old+1, 255) if cid == 0x401d else (old+1) & 255
            assert cpu.mem_read(counter, 1)[0] == expected
            if not log:
                assert cpu.reg_read(UC_ARM_REG_R0) == 1
            print(f"{cid:#06x} old={old:#04x} log={log} counter={expected:#04x}")
PY
```

For the other rows, decode the same raw records and use the stated per-command
store expressions as the oracle. Reset the two private settings pages to
`0x00`, `0x80` and `0xff` separately and run with each log value. Use 32-byte
payloads with distinct low and high bytes, varying byte 8 and byte 9 through
0, 1, 2, 0x7f, 0x80 and 0xff. The broader receipt used 16 payloads per row,
96 runs each. Compare ordered write PC, address, width and value, along with
the executed read offsets. Require the documented unmapped fetch and record
PC and r0–r3. A log-enabled run may stop before later stores, so compare only
the prefix preceding the logger. Capstone 5.0.7 provided Thumb disassembly.
The direct-entry replay covers neither the dispatcher and checkers nor the
logging implementation, downstream state consumers or physical camera.

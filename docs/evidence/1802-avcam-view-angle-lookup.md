# E1802 — View Angle Type output lookup

This extends the View Angle Type negative control recorded in [E0768](0768-avcam-zoom-focus-and-capture-handlers.md), [E1777](1777-avcam-compound-imaging-and-lens-correction.md) and [E0783](0783-avcam-photo-setting-local-flags.md). The input is the original 16,674,456-byte ILCE-6400
2.00 `av-cam.bin` loaded at `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The standalone replay uses Python 3.15.2 and Unicorn 2.1.4.

On the clear-log path, the original setter at `0x63bdf684` saves
the supplied setting byte as a zero-extended word at `0x64408388`
and enters `0x63bdf5e8`. This helper makes three calls to
`0x638df004` with different output destinations. Each receives
the current word from `0x64407cb0` as its second argument and
the saved setting as its fifth argument.

| Call PC | Output address | Third argument | Fourth argument |
| --- | --- | --- | --- |
| `0x63bdf600` | `0x64407ca0` | current word at `0x64407ca4` | current word at `0x64407e2c` |
| `0x63bdf616` | `0x64407ca8` | 0 | current word at `0x64407e2c` |
| `0x63bdf67a` | `0x64407cac` | branch selection below | branch selection below |

For the third call, the original word at `0x64407cd0` controls
routing. Mode `0x1f` selects arguments `(1,0)` when the auxiliary
word at `0x64407e2c` is zero and `(0,1)` otherwise. Mode
`0x20` selects `(2,0)` when it is zero and `(1,1)` otherwise.
The default branch forwards `(0, auxiliary word)`.

For the tested nominal numerical selectors, `0x638df004` uses
size selector 0 through 3 as the size index and maps second arguments
0 through 3 to `[1,4,3,0]`. The exact key load at
`0x638df0a4` indexes the original word table `0x6453f6e4` with
`2*(5*size_index + second_argument_index) + alternate`. The
alternate bit is one for an auxiliary argument of one with saved
angle zero, or for an auxiliary argument of zero with saved angle
one or two. It is zero when both are zero. The original call at
`0x638df0a8` passes the selected key and a pointer to its local
scratch in `r0/r1`. The provider entry at `0x635dd5a8` is the
stop. E0783 already identifies an unresolved indirect call in it.

The 576 cases independently test the initial setter-to-provider path
and the two later call-site windows. The latter start at
`0x63bdf604` and `0x63bdf61a` with explicit context and stack
fixtures. No provider return is fabricated to connect the three windows.
Only the first window writes the saved angle. None executes the final
output halfword stores after the provider call. Numeric selectors label
the tested code paths and do not establish menu or physical camera modes.

### Reproduction and grading

```sh
python verify.py /path/to/av-cam.bin > receipt.json
```

The verifier pins the image and the table pointer, checks each routed
argument and exact provider-bound key and scratch pointer, permits reads
from declared ranges and checks non-stack writes. Two receipts are byte
identical with SHA-256
`68681f87bfe94fa72186201a48a5a08d2f88b656070e29034f69f92a24dc768d`.

Keep View Angle Type `0x40de` at LOCATED. The original table keys
are known, while the data provider and resulting geometry stay open.
Touch Spot Color `0x40cd` and Spot Meter Focus `0x4053` also
remain LOCATED. Their verified setting writes precede shared external
completion behavior, and the prior prefix evidence does not identify
an application-local color or autofocus consumer. No command, function
or tag transitions are proposed.

### verify.py

```python
"""Replay local View Angle Type table routing up to its original data-provider call."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
from sys import argv

import unicorn as u
from unicorn import arm_const as a

if not __debug__:
    raise RuntimeError("Run with Python assertions enabled")

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET = 0x63bdf684
SELECT = 0x638df004
PROVIDER = 0x635dd5a8
CTX = 0x64407c40
GOT = 0x645a970c
TABLE = 0x6453f6e4
LOG = 0x643334e8
STACK, REQUEST = 0x10000000, 0x10001000
SP = STACK + 0x800
R = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]


def replay(image, stage, angle, aspect, size, aux, mode):
    start = (SET, 0x63bdf604, 0x63bdf61a)[stage]
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    spans = ((SET, 0x63bdf6b2), (0x63bdf5e8, 0x63bdf67e), (SELECT, 0x638df0c4))
    literals = ((0x63bdf680, 0x63bdf684), (0x63bdf6b4, 0x63bdf6c4),
                (0x638df01e, 0x638df022), (0x638df044, 0x638df048),
                (0x638df0c4, 0x638df0e6), (0x645a6be0, 0x645a6be4),
                (GOT, GOT+4), (TABLE, TABLE+160))
    for page in {addr & ~4095 for addr, _ in (*spans, *literals, (PROVIDER, PROVIDER+2))}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in {STACK, REQUEST, CTX & ~4095, LOG & ~4095, (CTX+0x748) & ~4095}:
        vm.mem_map(page, 4096)
    fields = [(REQUEST+8, bytes([angle])), (LOG+0x32, b"\0"),
              *[(CTX+off, pack("<I", value)) for off, value in
                ((0x64, size), (0x70, aspect), (0x90, mode), (0x1ec, aux),
                 (0x748, 0xcccccccc if stage == 0 else angle))]]
    for addr, data in fields:
        vm.mem_write(addr, data)
    for reg, value in ((R[0], REQUEST), (R[4], CTX), (a.UC_ARM_REG_SP, SP)):
        vm.reg_write(reg, value)
    calls, reads, writes = [], [], []

    def read32(cpu, addr):
        return unpack_from("<I", cpu.mem_read(addr, 4))[0]

    def insn(cpu, addr, width, _):
        if addr == PROVIDER:
            calls.append((addr, cpu.reg_read(R[0]), cpu.reg_read(R[1])))
            cpu.emu_stop()
            return
        assert any(lo <= addr and addr+width <= hi for lo, hi in spans), hex(addr)
        if addr == SELECT:
            calls.append((addr, *(cpu.reg_read(reg) for reg in R[:4]),
                          read32(cpu, cpu.reg_read(a.UC_ARM_REG_SP))))

    def memory(cpu, kind, addr, width, value, _):
        pc = cpu.reg_read(a.UC_ARM_REG_PC)
        if kind == u.UC_MEM_READ:
            allowed = (*literals, *((lo, lo+len(data)) for lo, data in fields), (SP-128, SP+16))
            assert any(lo <= addr and addr+width <= hi for lo, hi in allowed), (hex(pc), hex(addr))
            reads.append((pc, addr, width))
        elif not SP-128 <= addr < addr+width <= SP+16:
            assert addr == CTX+0x748 and width == 4
            writes.append((pc, addr, value))

    vm.hook_add(u.UC_HOOK_CODE, insn)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(start | 1, 0, count=110)
    want_size = size if stage == 0 else 0
    want_aux = aux
    if stage == 2 and mode in (0x1f, 0x20):
        want_size = (mode - 0x1e) - bool(aux)
        want_aux = int(bool(aux))
    dest = CTX + (0x60, 0x68, 0x6c)[stage]
    assert len(calls) == 2 and calls[0] == (SELECT, dest, aspect, want_size, want_aux, angle), calls
    index = 2 * (5 * want_size + (1, 4, 3, 0)[aspect]) + int(want_aux == 1 or angle in (1, 2))
    assert (0x638df0a4, TABLE+index*4, 4) in reads, (index, reads)
    key = unpack_from("<I", image, TABLE+index*4-BASE)[0]
    assert calls[1] == (PROVIDER, key, SP - (64 if stage == 0 else 40)), calls
    assert writes == ([(0x63bdf68e, CTX+0x748, angle)] if stage == 0 else [])
    return dict(stage=stage, angle=angle, aspect=aspect, size=size, aux=aux, mode=mode,
                index=index, key=key, calls=calls, writes=writes)


if __name__ == "__main__":
    image = Path(argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    assert unpack_from("<I", image, GOT-BASE)[0] == TABLE
    cases = [replay(image, stage, angle, aspect, size, aux, mode)
             for stage, angle, aspect, size, aux, mode in
             product(range(3), (0, 1, 2), range(4), range(4), (0, 1), (0, 0x1f, 0x20))
             if not (aux == 1 and angle != 0)]
    print(json.dumps(dict(source_sha256=SHA, cases=cases), separators=(",", ":")))
```

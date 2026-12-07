# E0775 — CamCore, SGC1, MIF and APL register accesses

2026-11-28. The offline input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, at `0x635c6000`. All addresses below are guest virtual addresses. All input messages, initial settings and stacks used for execution are constructed fixtures.

The original firmware instructions were replayed against private scratch pages with an observer for every access. The CamCore/MIF fixture checked 37 accesses across 13 runs. The APL fixture checked 987 across 12 runs. Both receipts reproduced byte for byte. These establish the direction, width and ordering of the listed accesses, up to the tested calculation. Hardware side effects and the production calling mode remain open. All ten newly reviewed page entries receive `LOCATED` maturity. The previously located APL second page is a control.

## CamCore and input modes

| Page | Firmware support | Bounded observation |
| --- | --- | --- |
| `0xF3020000` | `BL` at `0x637785AC` to `0x63777688` | Original 32-bit store at `0x6377768A` writes the unmodified first argument to `+0x610`. E0743/E0744 give same-page context at other offsets. |
| `0xF3021000` | `BL` at `0x63CD5250` to `0x637776E0` | Original 32-bit store at `0x637776FA` writes `(r0 & 1) \| ((r1 & 0x3FFF) << 16)` to `+0x54C`. Field meanings remain open. |
| `0xF3120000` | Handler call at `0x6375B0B0` to `0x6375A9D0` and E0569 | Original 32-bit store at `0x6375A9D2` writes `r0` to `+0x48`. Prior E0569 observed the original acknowledgment of bit 0 under QEMU IRQ 35. The isolated fixture checks the access path. |
| `0xF3122000` | MIF mode routine at `0x6378AF74`; selector 0 | Three word stores at `+0x138/+0x148/+0x144` plus two ordered word RMWs updating bit 0 and then bits 29:16 of `+0x160`. |
| `0xF3123000` | Same MIF mode routine; selector 1 | Same offsets and widths relative to this page. E0695 independently observed a separate write at `+0x000`. |

The MIF selector is the first word of the supplied record. Byte fields
`+0x0C/+0x0D` become words at `+0x138/+0x148`. Bit 0 of the byte at
`+0x0E` goes to register bit 0. The low 14 bits of the halfword at
`+0x10` go to register bits 29:16. The halfword at `+0x12` becomes
a word at `+0x144`. RMW PCs are `0x63CDD7B4/BC` and
`0x63CDD7C2/CA`. The name provenance is the routine's original
`IMG:MIF SetMIFMode` invalid-selector format and E0695's separate
SIF model context. The fixture executes only the two valid selectors.
The auxiliary field meanings and live invocation remain open.

## APL core and parameter windows

The APL replay covers three selector banks at `0xF3850000`,
`0xF3950000`, `0xF3A50000`. Four real caller BLs anchor the fixture
entries. Each selector produces one control word at page `+0x000`
and two consecutive low-byte field updates per word across
`+0x200..+0x224`. Second pages contain the same paired updates at
`+0x000..+0x024` and five copy destinations `+0x800/+0x900/+0xA00/
+0xB00/+0xF00`. The original aligned ARM copy at `0x63AB8098` emitted
248 word stores per selector. E0728 describes other offsets on two of
the second pages. That record supplies prior page identity, while these
specific access sites come from the fixtures.

The proposal adds the three control pages and two parameter pages.
`0xF3851000` already has a LOCATED row and is included in the fixture
as a control without a state proposal.


## Reproduce the page accesses

Use Python with Capstone 5.0.7 and Unicorn 2.1.4. Save the first block as `camcore_access.py` and run `python camcore_access.py /path/to/av-cam.bin`. It checks the original branch targets, access order and widths and prints the observations.

```python
"""Offline original Thumb replays of selected CXD90045 imaging MMIO accesses."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE,
    UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE,
)
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_R0, UC_ARM_REG_R1

BASE = 0x635c6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SCRATCH = 0x10000000
RETURN = 0x10001000
THUMB = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def disassemble(image, va, size):
    return list(THUMB.disasm(image[va-BASE:va-BASE+size], va))


def direct_call(image, pc, target):
    result = disassemble(image, pc, 4)
    require(len(result) == 1 and result[0].mnemonic == "bl"
            and int(result[0].op_str[1:], 16) == target, f"Call anchor mismatch: {pc:#x}")
    return [pc, target, result[0].bytes.hex()]


def replay(image, entry, spans, page, args, events, data=b"", initial_word=None):
    engine = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    pages = {start & ~0xfff for start, _ in spans}
    for start in pages:
        engine.mem_map(start, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        engine.mem_write(start, image[start-BASE:start-BASE+0x1000])
    engine.mem_map(SCRATCH, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    engine.mem_write(SCRATCH, data or b"\x00")
    engine.mem_map(page, 0x1000, UC_PROT_READ | UC_PROT_WRITE)
    if initial_word:
        engine.mem_write(page + initial_word[0], struct.pack("<I", initial_word[1]))
    engine.reg_write(UC_ARM_REG_SP, SCRATCH+0x800)
    engine.reg_write(UC_ARM_REG_LR, RETURN|1)
    engine.reg_write(UC_ARM_REG_R0, args[0])
    engine.reg_write(UC_ARM_REG_R1, args[1])
    observed, instructions = [], []

    def execute(machine, pc, width, _):
        require(any(lo <= pc < pc + width <= hi for lo, hi in spans),
                f"Unsupported execution PC {pc:#x}")
        decoded = disassemble(image, pc, width)
        require(len(decoded) == 1, f"Decode failed at {pc:#x}")
        instructions.append([pc, decoded[0].mnemonic, decoded[0].op_str])

    def access(machine, direction, address, width, value, _):
        if page <= address < address + width <= page + 0x1000:
            write = direction == UC_MEM_WRITE
            observed.append([machine.reg_read(UC_ARM_REG_PC), "write" if write else "read",
                             address, width, value & 0xffffffff if write else None])
        else:
            require(SCRATCH <= address < address + width <= SCRATCH+0x1000
                    or (direction != UC_MEM_WRITE and address & ~0xfff in pages),
                    f"Unsupported data address {address:#x}")

    engine.hook_add(UC_HOOK_CODE, execute)
    engine.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    engine.emu_start(entry | 1, RETURN, count=150)
    require(engine.reg_read(UC_ARM_REG_PC) == RETURN, f"Entry {entry:#x} did not return")
    require(observed == events, f"Access divergence at {entry:#x}: {observed}")
    return {"entry": entry, "args": args, "page": page, "input": data.hex(),
            "initial_mmio_word": initial_word, "accesses": observed, "trace": instructions}


def main():
    image = Path(sys.argv[1]).read_bytes()
    require(len(image) == 16674456 and sha256(image).hexdigest() == DIGEST, "Wrong ORIL input")
    anchors = [direct_call(image, 0x637785ac, 0x63777688),
               direct_call(image, 0x63cd5250, 0x637776e0),
               direct_call(image, 0x6375b0b0, 0x6375a9d0)]
    # Decode the invalid-selector branch for attribution without executing it.
    label_code = disassemble(image, 0x6378afd2, 8)
    require([(i.mnemonic, i.op_str) for i in label_code] ==
            [("ldr", "r0, [pc, #0x14]"), ("add", "r0, pc"),
             ("pop.w", "{r4, lr}")], "Unexpected MIF attribution path")
    pool = ((label_code[0].address + 4) & ~3) + 0x14
    displacement = struct.unpack_from("<I", image, pool-BASE)[0]
    label_va = label_code[1].address + 4 + displacement
    label = image[label_va-BASE:label_va-BASE+75].split(b"\0", 1)[0].decode("ascii")
    require(label == "IMG:MIF SetMIFMode : unknown mif_block_sel %d", "MIF attribution changed")
    runs = []
    for value in (0, 1, 0x957abbcf):
        runs.append(replay(image, 0x63777688, [(0x63777688, 0x6377768e)],
                           0xf3020000, (value, 0),
                           [[0x6377768a, "write", 0xf3020610, 4, value]]))
    for r0, r1 in ((0, 0), (1, 2), (2, 0xa5d3), (0x9b, 0xffffffff)):
        packed = (r0 & 1) | ((r1 & 0x3fff) << 16)
        runs.append(replay(image, 0x637776e0, [(0x637776e0, 0x63777700)],
                           0xf3021000, (r0, r1),
                           [[0x637776fa, "write", 0xf302154c, 4, packed]]))
    for value in (1, 0x20000):
        runs.append(replay(image, 0x6375a9d0, [(0x6375a9d0, 0x6375a9d6)],
                           0xf3120000, (value, 0),
                           [[0x6375a9d2, "write", 0xf3120048, 4, value]]))
    mirroring = []
    for selector, page in enumerate((0xf3122000, 0xf3123000)):
        for c, d, e, x, y, old in (
            (0xa1, 0x3c, 0x95, 0xf418, 0x8702, 0xde10acb0),
            (0x65, 0x1f, 0x3e, 0x4bc1, 0x0201, 0xa5d0ffee),
        ):
            payload = struct.pack("<I8xBBBxHH", selector, c, d, e, x, y)
            first = (old & ~1) | (e & 1)
            second = (first & ~(0x3fff << 16)) | ((x & 0x3fff) << 16)
            expected = [
                [0x63cdd7a2, "write", page + 0x138, 4, c],
                [0x63cdd7ae, "write", page + 0x148, 4, d],
                [0x63cdd7b4, "read", page + 0x160, 4, None],
                [0x63cdd7bc, "write", page + 0x160, 4, first],
                [0x63cdd7c2, "read", page + 0x160, 4, None],
                [0x63cdd7ca, "write", page + 0x160, 4, second],
                [0x63cdd7a8, "write", page + 0x144, 4, y],
            ]
            mirroring.append(replay(image, 0x6378af74,
                [(0x6378af74, 0x6378afd2), (0x63cdd7a2, 0x63cdd7d0)],
                page, (0, SCRATCH), expected, payload, (0x160, old)))
    runs.extend(mirroring)
    print(json.dumps({"source_sha256": DIGEST, "call_anchors": anchors,
                      "mif_label": {"va": label_va, "text": label}, "runs": runs}, indent=2))


if __name__ == "__main__":
    main()
```

Save the second block as `apl_access.py` and run `python apl_access.py --image /path/to/av-cam.bin`. It checks the three APL selectors and paired control/parameter windows.

```python
#!/usr/bin/env python3
"""Verify bounded av-cam APL register accesses."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

import capstone as cs
from capstone import arm
import unicorn as uc
from unicorn import arm_const as reg

BASE = 0x635c6000
SIZE = 16674456
IMAGE_HASH = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BANKS = (0xf3850000, 0xf3950000, 0xf3a50000)
SCRATCH = 0x10000000
STACK = SCRATCH + 0x2000
RETURN = SCRATCH + 0x3000
BUFFER = SCRATCH + 0x100
MARKER = 0x13579bdf
THUMB = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
ARM = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
THUMB.detail = ARM.detail = True


def require(condition, message):
    if not condition:
        raise ValueError(message)


def decode(image, start, size, decoder=THUMB):
    return decoder.disasm(image[start - BASE:start - BASE + size], start)


def instruction(image, pc, decoder=THUMB):
    return next(decode(image, pc, 4, decoder))


def expect_branch(image, pc, target, mnemonic="bl", decoder=THUMB):
    inst = instruction(image, pc, decoder)
    require(inst.mnemonic == mnemonic and inst.operands[0].imm == target,
            f"Expected {mnemonic} at {pc:#x} to {target:#x}")
    return {"pc": pc, "target": target, "bytes": inst.bytes.hex()}


def replay(image, entry, selector, first, pages, blob, expected):
    machine = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    # Three small executable ranges contain the selected roots and their callees.
    exec_ranges = ((0x6374f000, 0x63752000), (0x63ab8000, 0x63ab9000),
                   (0x63cb9000, 0x63cba000))
    for start, end in exec_ranges:
        machine.mem_map(start, end - start, uc.UC_PROT_ALL)
        machine.mem_write(start, image[start - BASE:end - BASE])
        machine.mem_protect(start, end - start, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    machine.mem_map(0x63dfb000, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    machine.mem_write(0x63dfb000, image[0x63dfb000 - BASE:0x63dfc000 - BASE])
    machine.mem_protect(0x63dfb000, 0x1000, uc.UC_PROT_READ)
    machine.mem_map(SCRATCH, 0x3000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    machine.mem_write(BUFFER, blob)
    for page in pages:
        machine.mem_map(page, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        machine.mem_write(page, b"\x00\x00\x5a\xa5" * 1024)
    machine.reg_write(reg.UC_ARM_REG_SP, STACK)
    machine.reg_write(reg.UC_ARM_REG_LR, RETURN | 1)
    machine.reg_write(reg.UC_ARM_REG_R0, first)
    machine.reg_write(reg.UC_ARM_REG_R1, selector)
    accesses = []
    instructions = 0

    def count(_engine, _pc, _size, _data):
        nonlocal instructions
        instructions += 1

    def access(engine, direction, address, size, value, _data):
        pc = engine.reg_read(reg.UC_ARM_REG_PC)
        label = "write" if direction == uc.UC_MEM_WRITE else "read"
        accesses.append([pc, label, address, size, value if label == "write" else None])

    machine.hook_add(uc.UC_HOOK_CODE, count)
    for page in pages:
        machine.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, access,
                         begin=page, end=page + 0xfff)
    try:
        machine.emu_start(entry | 1, RETURN, count=25000)
    except uc.UcError as exc:
        raise ValueError(f"{entry:#x} selector {selector}: "
                         f"PC {machine.reg_read(reg.UC_ARM_REG_PC):#x}: {exc}") from exc
    require(machine.reg_read(reg.UC_ARM_REG_PC) == RETURN,
            f"{entry:#x} selector {selector} did not return")
    expected(accesses)
    return {"entry": entry, "selector": selector, "instructions": instructions,
            "stop": "returned", "accesses": accesses}


def apl_runs(image):
    anchors = [
        expect_branch(image, 0x637524dc, 0x6374f904),
        expect_branch(image, 0x63753f02, 0x63751448),
        expect_branch(image, 0x63753f2c, 0x63751528),
        expect_branch(image, 0x63753442, 0x63751608),
    ]
    blob = bytes(i % 251 for i in range(0x3e0))
    runs = []
    for selector, bank in enumerate(BANKS):
        def control(accesses):
            pc = 0x6374f91c if selector == 2 else 0x6374f916
            require(accesses == [[pc, "write", bank, 4, MARKER]], f"Control: {accesses}")

        runs.append(replay(image, 0x6374f904, selector, MARKER, [bank], blob, control))

        def bulk(accesses):
            expected = []
            for offset, source, size in ((0x1800, 0, 0xf0), (0x1900, 0xf0, 0xd4),
                                         (0x1a00, 0x1c4, 0xf4), (0x1b00, 0x2b8, 0xe4),
                                         (0x1f00, 0x39c, 0x44)):
                expected.extend(
                    ["write", bank + offset + step, 4,
                     struct.unpack_from("<I", blob, source + step)[0]]
                    for step in range(0, size, 4)
                )
            require([row[1:] for row in accesses] == expected, f"Bulk: {accesses[:10]}")
            require(all(pc in {0x63ab80cc, 0x63ab80d4, 0x63ab80e8, 0x63ab80fc,
                               0x63ab8118, 0x63ab8120} for pc, *_ in accesses),
                    "Unexpected ARM copy store PC")

        runs.append(replay(image, 0x63751608, selector, BUFFER, [bank + 0x1000], blob, bulk))

        for entry, offset, pcs in (
            (0x63751448, 0x200, (0x63751462, 0x6375146a, 0x63751472, 0x6375147a)),
            (0x63751528, 0x1000, (0x63751542, 0x6375154a, 0x63751552, 0x6375155a)),
        ):
            def rmw(accesses):
                expected = []
                for word in range(10):
                    addr = bank + offset + word * 4
                    upper_byte = blob[2 * word + 1] << 8
                    expected.extend([
                        [pcs[0], "read", addr, 4, None],
                        [pcs[1], "write", addr, 4, 0xa55a0000 | upper_byte],
                        [pcs[2], "read", addr, 4, None],
                        [pcs[3], "write", addr, 4, 0xa55a0000 | upper_byte | blob[2 * word]],
                    ])
                require(accesses == expected, f"RMW: {accesses[:4]} vs {expected[:4]}")

            runs.append(replay(image, entry, selector, BUFFER, [bank + (offset & ~0xfff)],
                               blob, rmw))
    return {"call_anchors": anchors, "runs": runs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, type=Path)
    args = parser.parse_args()
    image = args.image.read_bytes()
    sha256 = hashlib.sha256(image).hexdigest()
    require(len(image) == SIZE and sha256 == IMAGE_HASH, "ORIL image identity mismatch")
    print(json.dumps({"image": str(args.image), "image_sha256": sha256,
                      "base": BASE, "capstone": cs.__version__, "unicorn": uc.__version__,
                      "apl": apl_runs(image)}, indent=2))


if __name__ == "__main__":
    main()
```

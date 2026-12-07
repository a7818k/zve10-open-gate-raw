# E2366 — Local high-frame-rate timing diagnostics

Stock ILCE-6400 v2.00 Thumb replay verifies the six diagnostic logger boundaries and repeats the shared nominal logger suffix for both labels. This covers four of four indexed string items for each tag. E1812 covers the original nominal epilogues and preceding caller operands. E1836 explicitly excluded diagnostic paths in its own encoder replay.

| Tag | Diagnostic | Entry | Provider BL | Accessor BL | Logger BL | Source VA | Line | Format VA | Diagnostic word |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| TIMING120p | THM | 0x6369b8ac | 0x6369b8d4 | 0x6369b8de | 0x6369b908 | 0x63eb8442 | 0x7f | 0x63eb85aa | input + 0x18 |
| TIMING120p | CUT | 0x6369b96c | 0x6369b98e | 0x6369b998 | 0x6369b9c2 | 0x63eb8442 | 0xa6 | 0x63eb85d8 | input + 0x18 |
| TIMING120p | sync | 0x6369ba2e | 0x6369bace | 0x6369bad8 | 0x6369bb00 | 0x63eb8442 | 0xf6 | 0x63eb8606 | input + 0 |
| TIMING240p | THM | 0x6369bd5c | 0x6369bd84 | 0x6369bd8e | 0x6369bdb8 | 0x63eb8629 | 0x97 | 0x63eb8737 | input + 0x18 |
| TIMING240p | CUT | 0x6369be1c | 0x6369be3e | 0x6369be48 | 0x6369be72 | 0x63eb8629 | 0xbe | 0x63eb8765 | input + 0x18 |
| TIMING240p | sync | 0x6369bedc | 0x6369bf5a | 0x6369bf64 | 0x6369bf8e | 0x63eb8629 | 0x104 | 0x63eb8793 | input + 0 |

The original THM branch reports for values outside 0, 1 and 2. CUT reports for values other than 2 and 3. Both read a u32 at input + 0x18 and preserve the raw word for the report. Sync reports for unsigned selectors greater than 4. The 120p sync entry receives the selector in r3 and reloads the outgoing word from the input object in r6. The 240p sync entry loads its selector from the input object and reloads it from the object in r4. The 120p fixture represents a matching selector and object word. The upstream selector producer remains open.

Each path starts at its stock entry with owner in r0 and input in r1 and takes the stock diagnostic branch to the provider entry at 0x639d3d68. The next independent replay starts at the provider return PC with a staged provider return in r0. The stock code saves it in r4, or r6 for 240p sync, and passes the word at the address stored in owner + 4 as r0 to the accessor at 0x63c15e4a. That accessor executes its original two instructions, returning the word at accessor input + 4. A separately staged suffix starts after the accessor BL with this raw return in r0 and the provider result in the saved register. The two suffix routes agree at the logger.

At the six BLs the registers are (provider result, 0x57, 0, 0). The six words at outgoing SP are (1, sign-extended low byte of accessor return, source pointer, line, format pointer, diagnostic word). Source and format pointers come from PC-relative literals plus the original PC. The index query below lists the exact format texts. The source strings are enc/sfmc_enc_timing_i_a1_diadem_normal_120p100p.cpp and enc/sfmc_enc_timing_i_a1_diadem_normal_240p200p.cpp. Two diagnostic fixtures per site vary the selector and context words with the same stock strings, exercise positive and negative signed-byte outputs, and preserve the raw 0xffffffff diagnostic operand.

The shared nominal suffix starts at 0x6369e000 after the context calls and stops at the same logger 0x63d5ad58 via BL 0x6369e03c. Two records per label verify the stack prefix (1, 5, 0x63eb9223, 0x170, 0x63eb92b3, label) followed by six raw words from record offsets +0x24, +0x28, +8, +0xc, +0 and +4. The format names five record operands. The nominal source is enc/sfmc_enc_timing_i.cpp. E1812 verifies the handoff of labels 0x63eb859d and 0x63eb872a at the original epilogues and their separate factors 2 and 4.

The provider body and logger body are outside the executed ranges. The provider token and owner chain are fixtures. The replay certifies report operands at the logger entry, with no claims about formatting side effects, log delivery, the timing computation, caller-produced frame state or media output.

## Reproduction

Both original extractions are 16,674,456 bytes at ORIL base 0x635c6000 and hash to 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e. Run with Unicorn 2.1.4 from the repository root. Each window is capped at 80 instructions and checks the exact stop PC and original BL site. Stock pages are read-only and executable. Private fixture data is read-only, with a writable private stack.

Receipt SHA-256 for both runs is 697e26949549b7f189c9622d94b4f0ee5afb83e1a14ecb1dae6460f8de0cd143.

The index lists three literal diagnostics plus one label per tag. The two e082153c objects in S9R_residue.json each carry LOCATED for one of four strings under E1812. Both tags advance from LOCATED to DECOMPILED on the strength of the eight verified report formats and labels.

## Run the verifier

Save the Python block below as `verify.py` in a directory of your choice. From the repository root, set `VERIFY` to that file and `IMAGE_A` and `IMAGE_B` to paths to two local stock extractions. Use Python with assertions enabled.

Set `INDEX_DIR` to a new directory. Build the corrected index with `python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"` from commit `fa7efbe8cbdacabe033a8273c5fb9a9450d37405`. Set `AVCAM_INDEX` to `$INDEX_DIR/avcam_map.sqlite`.

```sh
PYTHONPATH=. python -B "$VERIFY" "$IMAGE_A" > receipt.json
PYTHONPATH=. python -B "$VERIFY" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

```sh
sqlite3 -readonly "$AVCAM_INDEX" "
SELECT value FROM meta WHERE key = 'image_sha256';
SELECT tag, printf('0x%08x', s.va), s.text
FROM string_tag AS t JOIN string AS s ON s.va = t.string_va
WHERE tag IN ('TIMING120p', 'TIMING240p')
ORDER BY tag, s.va;"
git show e082153c:docs/avcam-map/shards/S9R_residue.json
```

```python
"""Bounded stock Thumb movie metadata report replay."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import unicorn as uc
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_SP, UC_ARM_REG_LR,
)

BASE = 0x635c6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, OWNER, INPUT = 0x10000000, 0x10001000, 0x10002000
SP = STACK + 0x800
LINK, CONTEXT = OWNER + 0x40, OWNER + 0x80
LOGGER, PROVIDER, ACCESSOR = 0x63d5ad58, 0x639d3d68, 0x63c15e4a
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
        UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7)
# Rate, type, entry, provider BL, accessor BL, logger BL, line, format.
SITES = (
    (120, "THM", 0x6369b8ac, 0x6369b8d4, 0x6369b8de, 0x6369b908, 0x7f, 0x63eb85aa),
    (120, "CUT", 0x6369b96c, 0x6369b98e, 0x6369b998, 0x6369b9c2, 0xa6, 0x63eb85d8),
    (120, "sync", 0x6369ba2e, 0x6369bace, 0x6369bad8, 0x6369bb00, 0xf6, 0x63eb8606),
    (240, "THM", 0x6369bd5c, 0x6369bd84, 0x6369bd8e, 0x6369bdb8, 0x97, 0x63eb8737),
    (240, "CUT", 0x6369be1c, 0x6369be3e, 0x6369be48, 0x6369be72, 0xbe, 0x63eb8765),
    (240, "sync", 0x6369bedc, 0x6369bf5a, 0x6369bf64, 0x6369bf8e, 0x104, 0x63eb8793),
)


def expect(actual, expected):
    if actual != expected:
        raise AssertionError((actual, expected))


def words(*values):
    return struct.pack(f"<{len(values)}I", *values)


def read_words(vm, address, count):
    return struct.unpack(f"<{count}I", vm.mem_read(address, count * 4))


def run(image, entry, end, stop, registers, data, extra=()):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    ranges = ((entry, end), *extra)
    pages = {stop & ~4095}
    for begin, finish in ranges:
        pages.update(range(begin & ~4095, ((finish - 1) & ~4095) + 4096, 4096))
    for page in pages:
        vm.mem_map(page, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        vm.mem_write(page, image[page - BASE:page - BASE + 4096])
    vm.mem_map(STACK, 4096, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
    for page in (OWNER, INPUT):
        vm.mem_map(page, 4096, uc.UC_PROT_READ)
    for addr, value in data:
        vm.mem_write(addr, value)
    vm.reg_write(UC_ARM_REG_SP, SP)
    for reg, value in registers.items():
        vm.reg_write(reg, value)

    trace = []

    def execute(cpu, pc, width, _):
        trace.append(pc)
        if pc == stop:
            cpu.emu_stop()
        elif not any(lo <= pc and pc + width <= hi for lo, hi in ranges):
            raise AssertionError(f"Unexpected PC {pc:#x}")

    vm.hook_add(uc.UC_HOOK_CODE, execute)
    vm.emu_start(entry | 1, 0, count=80)
    expect(trace[-1], stop)
    return vm, trace


def registers(*values):
    return dict(zip(REGS, values))


def cstring(image, va):
    return image[va - BASE:].split(b"\0", 1)[0].decode("ascii")


def verify(image):
    expect((len(image), sha256(image).hexdigest()), (16674456, DIGEST))
    report = {"image_sha256": DIGEST, "unicorn": uc.__version__, "diagnostics": [], "nominal": []}
    for rate, kind, entry, first, second, call, line, fmt in SITES:
        source = {120: 0x63eb8442, 240: 0x63eb8629}[rate]
        source_text = f"enc/sfmc_enc_timing_i_a1_diadem_normal_{rate}p{rate * 5 // 6}p.cpp"
        expect(cstring(image, source), source_text)
        message = (f"[{kind}] unexpected marking_type(%d)" if kind != "sync"
                   else "unexpected sync_id(%d)")
        expect(cstring(image, fmt), f"[TIMING{rate}p]" + message)
        unusual_registers = (rate, kind) == (240, "sync")
        offset = 0 if kind == "sync" else 0x18
        frame = 0x28 if unusual_registers else (0x30 if kind == "sync" else 0x40)
        for selector, context_word in ((4 if kind != "sync" else 5, 0x76540081),
                                       (0xffffffff, 0xaabbcc7e)):
            fixture = [(OWNER + 4, words(LINK)), (LINK, words(CONTEXT)),
                       (CONTEXT + 4, words(context_word)), (INPUT + offset, words(selector))]
            provider_vm, trace = run(image, entry, first + 4, PROVIDER,
                                     registers(OWNER, INPUT, INPUT + 0x80, selector), fixture)
            expect(provider_vm.reg_read(UC_ARM_REG_LR), (first + 4) | 1)
            expect(provider_vm.reg_read(UC_ARM_REG_SP), SP - frame)
            expect(trace[-2], first)
            token = 0x6438569c
            stage = (registers(token, 0, 0, 0, INPUT, OWNER) if unusual_registers
                     else registers(token, 0, 0, 0, 0, 0, INPUT, OWNER))
            vm, trace = run(image, first + 4, second + 4, ACCESSOR, stage, fixture)
            expect(trace[-2], second)
            expect(vm.reg_read(UC_ARM_REG_R0), CONTEXT)
            expect(vm.reg_read(UC_ARM_REG_LR), (second + 4) | 1)
            vm, trace = run(image, first + 4, call + 4, LOGGER, stage, fixture,
                            ((ACCESSOR, ACCESSOR + 4),))
            expect(trace[-2], call)
            expect(trace[trace.index(second) + 1:trace.index(second) + 3],
                   [ACCESSOR, ACCESSOR + 2])
            args = tuple(vm.reg_read(reg) for reg in REGS[:4])
            expect(args, (token, 0x57, 0, 0))
            signed = struct.unpack("<b", bytes([context_word & 255]))[0] & 0xffffffff
            stack = (1, signed, source, line, fmt, selector)
            expect(read_words(vm, SP, 6), stack)
            # Also replay the suffix with the accessor return explicitly staged.
            suffix = dict(stage)
            suffix[UC_ARM_REG_R0] = context_word
            suffix[UC_ARM_REG_R6 if unusual_registers else UC_ARM_REG_R4] = token
            vm, trace = run(image, second + 4, call + 4, LOGGER, suffix, fixture)
            expect(trace[-2], call)
            expect(tuple(vm.reg_read(reg) for reg in REGS[:4]), args)
            expect(read_words(vm, SP, 6), stack)
            report["diagnostics"].append(dict(rate=rate, kind=kind, entry=hex(entry),
                provider_site=hex(first), accessor_site=hex(second), logger_site=hex(call),
                selector_offset=offset, context_word=hex(context_word),
                args=list(map(hex, args)), stack=list(map(hex, stack)),
                source=source_text, format=f"[TIMING{rate}p]" + message))

    for rate, label in ((120, 0x63eb859d), (240, 0x63eb872a)):
        expect(cstring(image, label), f"[TIMING{rate}p]")
        source, fmt = 0x63eb9223, 0x63eb92b3
        expect(cstring(image, source), "enc/sfmc_enc_timing_i.cpp")
        expect(cstring(image, fmt),
               "%s[STOP]pic main:0x%X,sub:%d,tc main:0x%X,sub:%d, num_of_frames:%d")
        for seed in (1, 99):
            values = tuple(seed + 3 * i for i in range(6))
            data = [(INPUT + off, words(value))
                    for off, value in zip((0x24, 0x28, 8, 12, 0, 4), values)]
            vm, trace = run(image, 0x6369e000, 0x6369e040, LOGGER,
                            registers(5, 0, 0, 0, 0, label, INPUT, OWNER), data)
            expect(trace[-2], 0x6369e03c)
            args = (OWNER, 0x57, 2, 0)
            stack = (1, 5, source, 0x170, fmt, label, *values)
            expect(tuple(vm.reg_read(reg) for reg in REGS[:4]), args)
            expect(read_words(vm, SP, 12), stack)
            report["nominal"].append(dict(rate=rate, logger_site="0x6369e03c",
                args=list(map(hex, args)), stack=list(map(hex, stack))))
    return report


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

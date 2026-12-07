# E2384 — Native still-photo MakerNote diagnostic text

Integration at `2ed05404` retains the SPEC_READY grade already booked by E7048 for `NotifyStillInfo`. This record adds the formatter and first-handoff evidence.

The sole stock `NotifyStillInfo` format is at `0x63f0c8e9` in ILCE-6400 2.00 ORIL. E2282 established the original decision window in the 568-byte owner at `0x638d10dc` and stopped before the logger. The stock LDR/ADD pair at `0x638d11f0..0x638d11f2` resolves the format, and the indexed BL at `0x638d11f4` reaches `0x6393ff0c`. This replay extends that route through the original local formatter, using the first formatted buffer handoff previously identified in E2024.

The record word at +0x3c is the diagnostic's `stl_file_format` integer. The owner admits exactly the full-word values 1 and 2. For those values, it reads the word at +0x662c, identified as the missing public RAW MakerNote pointer by the diagnostic text. A zero pointer takes the diagnostic path. A nonzero word takes the separate MakerNote preparation call, which this replay reaches but leaves unexecuted. Values other than 1 and 2 bypass both the pointer read and the diagnostic. E2089 independently verifies a capture-mode setting named `stl_file_format`. A producer link from that saved word to this record and the concrete format names for enum values 1 and 2 remain unverified.

Each zero-pointer message contains 73 printable ASCII bytes followed by a NUL. The buffer occupies 74 bytes and has no newline.

```text
FW: ERROR!:[NotifyStillInfo] <p_public_makernote_raw=0,stl_file_format=1>
FW: ERROR!:[NotifyStillInfo] <p_public_makernote_raw=0,stl_file_format=2>
```

The verifier checks the exact length and buffer at `0x6393ff30`, then follows the normal original instructions to `0x6393f794`, which receives channel 1, the original stack buffer pointer and length 73. Replay stops before that consumer executes. No external delivery, full owner return, or capture effect is verified.

## Reproduce

Save the Python fence as a local verifier. Use Unicorn 2.1.4, Capstone 5.0.7 and the corrected Phase 0 index. The verifier pins the 16,674,456-byte stock image at ORIL base `0x635c6000` to SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` and checks the index against that identity. Run from the repository root with assertions enabled.

```sh
python -B "$VERIFIER" "$INDEX" "$IMAGE_A" "$IMAGE_B"
```

Per image, 36 cases produce 2 verified first formatted handoffs, 4 preparation stops and 30 bypasses. The verifier checks the stock format bytes, the indexed owner, the BL destinations and the original ordered record reads. The fixture leaves the record read-only. The write hook confines guest writes to private stack and the two formatter scratch ranges described by E2024, reset from the packaged bytes before each case. Runs are bounded to 10,000 instructions. The saved receipts agree with rolling digest `83e7f1f52799337a89d962633a330bd45cdd5628d6d6e49b5fdcb2397e726d42`; `replay.json` has SHA-256 `d6fc673d57d1ef6cb897fc4ac28514e5dbb4879067f315a1c4b1d53b299f1c45`.

## Grade and overlap

E2282 gives the singleton tag DECOMPILED at upstream `4c855a43`. Its existing evidence covers the branch predicate and arguments. The new replay covers the two possible messages, their terminating NULs and lengths, and the channel and arguments at the first output handoff. Advance only the local diagnostic tag to SPEC_READY under the same single-format criterion as E2024. Entry-to-return coverage of the 568-byte owner and external delivery remain open. The tag is absent from the E7033 ledger and from changes in open PRs #836 through #847 and #849.

## Executable verifier

```python
"""Verify original still-photo MakerNote diagnostic text at first handoff."""
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as a

BASE, SIZE = 0x635C6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER, FIRST = 0x638D10DC, 0x638D11D6
PREP, REPORT, BYPASS = 0x638D11EA, 0x638D11F4, 0x638D11F8
LOGGER, FORMATTED, HANDOFF = 0x6393FF0C, 0x6393FF30, 0x6393F794
TAG, FORMAT = "NotifyStillInfo", 0x63F0C8E9
TEXT = b"FW: ERROR!:[NotifyStillInfo] <p_public_makernote_raw=0,stl_file_format=%d>"
RECORD, STACK, SP, PRIVATE = 0x22000000, 0x22008000, 0x22009F00, 0x2200A000
REGS = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(13))
CODE = (0x638D1000, 0x6393F000, 0x63AB7000, 0x63AB8000, 0x63AB9000,
        0x63ABB000, 0x63ABC000, 0x63ABD000, 0x63ABE000, 0x63ABF000,
        0x63AC2000, 0x63AC4000, 0x635D9000)
READONLY = (0x63E39000, 0x63E3A000, 0x63ED8000, 0x63F0C000)
WRITABLE = ((0x6455E6D4, 8), (0x643AA2C0, 54))
CONTROL_WORDS = (0, 1, 2, 3, 4, 0xFF, 0x100, 0x10001, 0x10002,
                 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)


def check(image):
    assert len(image) == SIZE and hashlib.sha256(image).hexdigest() == SHA
    assert image[FORMAT-BASE:FORMAT-BASE+len(TEXT)+1] == TEXT+b"\x00"
    assert image.count(TEXT+b"\x00") == 1
    assert (struct.unpack_from("<I", image, 0x638D1310 - BASE)[0] + 0x638D11F6) & 0xFFFFFFFF == FORMAT
    d = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    for pc, target in ((PREP, 0x638AAF6C), (REPORT, LOGGER)):
        i, = d.disasm(image[pc-BASE:pc-BASE+4], pc)
        assert i.mnemonic == "bl" and int(i.op_str.lstrip("#"), 16) == target
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for pg in CODE:
        vm.mem_map(pg, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    for pg in READONLY:
        vm.mem_map(pg, 4096, u.UC_PROT_READ)
    for address, _ in WRITABLE:
        vm.mem_map(address & ~4095, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    for pg in (*CODE, *READONLY, *(addr & ~4095 for addr, _ in WRITABLE)):
        vm.mem_write(pg, image[pg-BASE:pg-BASE+4096])
    vm.mem_map(RECORD, 0x7000, u.UC_PROT_READ)
    vm.mem_map(STACK, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)

    calls, rendered, paths, reads, writes = [], [], [], [], []
    outcomes = {"prepare": 0, "bypass": 0, "formatted": 0}
    digest = hashlib.sha256()

    def read(_cpu, _access, addr, size, _value, _data):
        reads.append((addr-RECORD, size))

    def write(_cpu, _access, addr, size, _value, _data):
        assert any(start <= addr < addr+size <= limit for start, limit in
                   ((STACK, SP), *((loc, loc+n) for loc, n in WRITABLE))), (hex(addr), size)
        writes.append((addr, size))

    def hook(cpu, pc, _size, _data):
        if pc in (PREP, BYPASS):
            paths.append("prepare" if pc == PREP else "bypass")
            cpu.emu_stop()
        elif pc == LOGGER:
            calls.append(tuple(cpu.reg_read(reg) for reg in REGS[:2]))
        elif pc == FORMATTED:
            buf = cpu.reg_read(a.UC_ARM_REG_SP)
            length = cpu.reg_read(REGS[0])
            rendered.append((buf, length, bytes(cpu.mem_read(buf, length+1))))
        elif pc == HANDOFF:
            buf, length, _ = rendered[0]
            assert tuple(cpu.reg_read(reg) for reg in REGS[:3]) == (1, buf, length)
            paths.append("formatted")
            cpu.emu_stop()

    vm.hook_add(u.UC_HOOK_MEM_READ, read, begin=RECORD, end=RECORD+0x6FFF)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.hook_add(u.UC_HOOK_CODE, hook)
    state = vm.context_save()
    for form, pointer in product(CONTROL_WORDS, (0, PRIVATE, 0xFFFFFFFF)):
        vm.context_restore(state)
        payload = bytearray(b"\xA9"*0x7000)
        struct.pack_into("<I", payload, 0x3C, form)
        struct.pack_into("<I", payload, 0x662C, pointer)
        vm.mem_write(RECORD, bytes(payload))
        vm.mem_write(STACK, b"\xC3"*0x2000)
        for loc, n in WRITABLE:
            vm.mem_write(loc, image[loc-BASE:loc-BASE+n])
        for reg, value in ((REGS[4], RECORD), (REGS[5], PRIVATE), (a.UC_ARM_REG_SP, SP)):
            vm.reg_write(reg, value)
        for seq in (calls, rendered, paths, reads, writes):
            seq.clear()
        vm.emu_start(FIRST|1, 0, count=10000)
        expected_reads = [(0x3C, 4)]
        if form not in (1, 2):
            expected = "bypass"
        else:
            expected_reads.append((0x662C, 4))
            expected = "prepare" if pointer else "formatted"
        assert paths == [expected]
        assert reads == expected_reads and bytes(vm.mem_read(RECORD, 0x7000)) == payload
        expected_text = b""
        if expected == "formatted":
            assert calls == [(FORMAT, form)]
            _, length, text = rendered[0]
            expected_text = TEXT % form + b"\x00"
            assert text == expected_text and length == len(TEXT % form) == 73
            assert len(text) == 74
        else:
            assert not calls and not rendered and not writes
            assert vm.reg_read(a.UC_ARM_REG_SP) == SP
            if expected == "prepare":
                assert tuple(vm.reg_read(reg) for reg in REGS[:2]) == (PRIVATE, RECORD)
        outcomes[expected] += 1
        digest.update(struct.pack("<II", form, pointer) + expected.encode("ascii") + expected_text)
    return dict(image_sha256=SHA, capstone=capstone.__version__, unicorn=u.__version__,
                outputs=outcomes, replay_sha256=digest.hexdigest())


def main():
    db, image_a, image_b = map(Path, sys.argv[1:])
    assert image_a.resolve() != image_b.resolve()
    with sqlite3.connect(db.resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as index:
        assert index.execute("select count(*) from function").fetchone() == (58144,)
        assert index.execute("select value from meta where key='image_sha256'").fetchone() == (SHA,)
        assert index.execute("select string_va from string_tag where tag=?", (TAG,)).fetchall() == [(FORMAT,)]
        assert index.execute("select size,region,origins from function where va=?",(OWNER,)).fetchone() == (
            568,"code","prologue")
        assert index.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                             (REPORT,)).fetchall() == [(OWNER, LOGGER, "bl")]
    first, second = [check(path.read_bytes()) for path in (image_a,image_b)]
    assert first == second
    print(json.dumps(first, indent=2))


if __name__ == "__main__":
    main()
```

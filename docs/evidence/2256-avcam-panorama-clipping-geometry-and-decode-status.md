# E2256 — Panorama clipping geometry and decode-status selection

The single S2A `seq_panoramaClippingDecode` format belongs to the panorama coordinator at `0x638bd480`. Its only canonical text starts at `0x63f095f1`. The corrected 58,144-function index has no `string_ref` row for it. The Thumb instructions at `0x638bd4f0` and `0x638bd4fa` nevertheless form its exact pointer, and the native report call at `0x638bd4fe` receives that pointer. E1913's search result therefore remains reproducible, while its classification of this format as unreferenced is superseded. The earlier S2A note already identified the instructions. This record adds executable evidence and explains the conflicting observations.

Both independent stock ILCE-6400 2.00 extractions yielded a 16,674,456-byte ORIL image at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The caller's original BL at `0x638bdbdc` identifies the target. E2001 verified the pointer staging and the callback's two stores when a dimension is zero. This study follows the coordinator beyond the positive-dimension branch.

| Input or boundary | Original behavior |
| --- | --- |
| Any of four crop or destination dimensions is zero | Call the supplied callback with the rectangle record pointer and zero. |
| A positive rectangle extends beyond either containing rectangle | The original nested-rectangle predicate returns one. The coordinator restores its saved frame and returns one. All four additions are widened, including at the maximum halfword. |
| Both rectangles fit | Pass the stream input, secondary record plus 16, local output area and packaged slot value to stream analysis. A nonzero analysis status returns unchanged. |
| Stream analysis supplies zero | Pass the image record and both caller operands to decode. Four additional words on the stack carry two caller operands, the local analysis area and the saved slot value. |
| Decode supplies zero | Invoke the callback with the **first word of the record** and zero. The pointer differs from the record pointer used on the empty-rectangle path. |
| Decode supplies a nonzero word | The report receives the sole tag format, the full status, `still_seq_panoramaStitch.cpp` and source line `0x767`. The local epilogue preserves the decode status across a separately staged consumer return. |

Each stock image reproduced 223 rectangle cases. Four stopped before the empty-rectangle callback, 165 returned one through the native epilogue and 54 reached stream analysis. Fifteen separate continuation fixtures exercised seven nonzero analysis results and all eight tested decode results. The latter covered seven reports and one destination callback. The fixture changes caller-saved registers between separate continuations and checks restoration of the original stack and callee-saved registers at every native return. The final receipt counts overlap where a continuation has both a report boundary and a subsequent epilogue check.

Only the S2A tag advances from LOCATED to DECOMPILED. Inputs are private fixtures. The original instructions execute through the selected call boundary or epilogue. The analyzer, codec, output consumer and callback are external boundaries in this study. The experiment establishes the coordinator's local decisions and arguments. JPEG decoding, emitted pixels and physical capture remain open.

## Reproduction

Save the two Python fences as `verify.py` and `membership.py` in the same directory. Use Python with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 (distribution 5.0.9), and the corrected image-matched index. Run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching receipt SHA-256 `336d49fd5084dcf9b2eb5634354b836cc482f96d4484ba20df8c75e3bf336524`.

### verify.py

```python
"""Check the original panorama clipping coordinator with private image rectangles."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, END = 0x638bd480, 0x638bd514
AREA, AREA_END = 0x63d2aeec, 0x63d2af28
ANALYZE, DECODE, REPORT = 0x638bd4ca, 0x638bd4e8, 0x638bd4fe
EARLY, DONE = 0x638bd4aa, 0x638bd50a
FMT, FILE = 0x63f095f1, 0x63f0962d
SOURCE = b"[seq_panoramaClippingDecode] cmp_decode Err: 0x%08x : %s:%d"
STACK, DATA, RETURN = 0x13000000, 0x13001000, 0x13002000
SP = STACK + 0x800
RECORD = DATA + 0x30
STREAM, A, B, EXTRA = (DATA + x for x in (0x100, 0x180, 0x190, 0x1a0))
DEST, CALLBACK, SLOT = DATA + 0x200, 0x638bcb05, 0x6432e5e4
R = [getattr(arm, "UC_ARM_REG_R" + str(i)) for i in range(13)]
GPRS = R[4:12]


def check(image):
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    def cstring(address):
        start = address - BASE
        return image[start:image.index(0, start)]
    assert cstring(FMT) == SOURCE and cstring(FILE) == b"still_seq_panoramaStitch.cpp"
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for site in (ENTRY, AREA, SLOT):
        page = site & ~4095
        perm = UC_PROT_READ if site == SLOT else UC_PROT_READ | UC_PROT_EXEC
        vm.mem_map(page, 4096, perm)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_map(DATA, 4096, UC_PROT_READ)
    vm.mem_map(RETURN, 4096, UC_PROT_EXEC)
    allowed_stops = set()
    steps = []
    def observe(machine, pc, size, _):
        steps.append(pc)
        if pc in allowed_stops:
            machine.emu_stop()
        else:
            assert ENTRY <= pc < pc+size <= END or AREA <= pc < pc+size <= AREA_END, hex(pc)
    vm.hook_add(UC_HOOK_CODE, observe)
    def run(pc, *stops):
        allowed_stops.clear()
        allowed_stops.update(stops)
        steps.clear()
        vm.emu_start(pc | 1, 0, count=160)
        assert steps and steps[-1] in stops, steps
        return steps[-1]
    def regs():
        return tuple(vm.reg_read(r) for r in R[:4])
    def words(address, n):
        return unpack("<" + "I"*n, vm.mem_read(address, n*4))
    canaries = tuple(0x41001000 + 0x104*i for i in range(8))
    bound = words(SLOT, 1)[0]
    tally = Counter()
    trace = sha256()
    def count(name, *values):
        tally[name] += 1
        trace.update((name + "\n").encode() + pack("<"+"I"*len(values), *values))
    def setup(fields):
        vm.mem_write(STACK, b"\xa5"*4096)
        vm.mem_write(DATA, b"\x5a"*4096)
        vm.mem_write(RECORD, pack("<I", DEST))
        vm.mem_write(RECORD+0x14, pack("<10H", *fields))
        vm.mem_write(SP, pack("<III", EXTRA, A+0x54, CALLBACK))
        for register, word in zip(GPRS, canaries):
            vm.reg_write(register, word)
        for register, word in zip(R[:4], (STREAM, A, B, RECORD)):
            vm.reg_write(register, word)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RETURN|1)
    def resume_after_call(value):
        # Each continuation is an independent, explicitly staged callee result.
        for n in (1, 2, 3, 12):
            vm.reg_write(R[n], 0xdab00000+n)
        vm.reg_write(R[0], value)
    def returned(value):
        assert vm.reg_read(R[0]) == value
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert tuple(vm.reg_read(r) for r in GPRS) == canaries
        assert words(SP, 3) == (EXTRA, A+0x54, CALLBACK)
    ordinary = (20, 20, 2, 3, 16, 15, 5, 6, 11, 9)
    variants = {ordinary}
    for index in range(10):
        for v in (0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 0x7fff, 0xfffe, 0xffff):
            data = list(ordinary)
            data[index] = v
            variants.add(tuple(data))
    variants.update([(0xffff,)*10, (0xffff,0xffff,0,0,0xffff,0xffff,0,0,0xffff,0xffff)])
    for fields in sorted(variants):
        setup(fields)
        w, h, x, y, cw, ch, dx, dy, dw, dh = fields
        stop = run(ENTRY, EARLY, ANALYZE, RETURN)
        if min(cw, ch, dw, dh) == 0:
            assert stop == EARLY and regs()[:2] == (RECORD, 0) and regs()[3] == CALLBACK
            count("empty rectangle callback", *fields)
        elif w < x+cw or h < y+ch or cw < dx+dw or ch < dy+dh:
            assert stop == RETURN and AREA in steps
            returned(1)
            count("rejected rectangle", *fields)
        else:
            assert stop == ANALYZE and AREA in steps
            assert regs() == (STREAM, EXTRA+16, SP-0x50+0x14, bound)
            count("stream analysis boundary", *fields)
    statuses = [0, 1, 2, 0x33, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff]
    for analyzer_result in statuses:
        for decoder_result in statuses if analyzer_result == 0 else [0]:
            setup(ordinary)
            assert run(ENTRY, ANALYZE) == ANALYZE
            resume_after_call(analyzer_result)
            stop = run(0x638bd4ce, DECODE, RETURN)
            if analyzer_result:
                assert stop == RETURN
                returned(analyzer_result)
                count("stream status returned", analyzer_result)
                continue
            assert stop == DECODE and regs() == (STREAM, RECORD, A, B)
            assert words(SP-0x50, 4) == (EXTRA, A+0x54, SP-0x50+0x14, bound)
            resume_after_call(decoder_result)
            stop = run(0x638bd4ec, REPORT, DONE)
            if decoder_result:
                assert stop == REPORT and regs() == (FMT, decoder_result, FILE, 0x767)
                count("decode status reported", decoder_result)
                continuation = 0x638bd502
            else:
                assert stop == DONE and regs()[:2] == (DEST, 0) and regs()[3] == CALLBACK
                count("decoded destination callback", DEST)
                continuation = 0x638bd50c
            resume_after_call(0x3c3c5a5a)
            assert run(continuation, RETURN) == RETURN
            returned(decoder_result)
            count("post-consumer status returned", decoder_result)
    return dict(image_sha256=SHA, cases=dict(sorted(tally.items())), trace_sha256=trace.hexdigest())


if __name__ == "__main__":
    print(json.dumps(check(Path(sys.argv[1]).read_bytes()), sort_keys=True))
```

### membership.py

```python
"""Check the original call, both PIC operands, raw format, and the prior S2A grade."""
import json
from hashlib import sha256
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, ENTRY, AREA, FMT, FILE, SOURCE, SHA


def check(path, index, revisions):
    image = Path(path).read_bytes()
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    def instruction(address):
        cmd = next(decoder.disasm(image[address-BASE:address-BASE+4], address))
        return cmd.mnemonic, cmd.op_str
    def pic(load, add, reg):
        kind, args = instruction(load)
        assert kind == "ldr" and args.startswith(f"{reg}, [pc, #")
        where = ((load+4) & ~3) + int(args.split("#")[1][:-1], 0)
        raw, = unpack_from("<I", image, where-BASE)
        assert instruction(add) == ("add", f"{reg}, pc")
        return (raw + add + 4) & 0xffffffff
    for site, target in [(0x638bdbdc, ENTRY), (0x638bd4b0, AREA),
                         (0x638bd4ca, 0x63d2a7fa), (0x638bd4e8, 0x63d2a7fe),
                         (0x638bd4fe, 0x638bb910)]:
        assert instruction(site) == ("bl", f"#{target:#x}")
    assert instruction(0x63d2a7fa) == ("b.w", "#0x638bbb08")
    assert instruction(0x63d2a806) == ("b.w", "#0x638bbbe0")
    assert pic(0x638bd4f0, 0x638bd4fa, "r0") == FMT
    assert pic(0x638bd4f4, 0x638bd4fc, "r2") == FILE
    assert image[FMT-BASE:FMT-BASE+len(SOURCE)+1] == SOURCE+b"\0"
    assert instruction(0x638bd4ee) == ("cbz", "r0, #0x638bd504")
    tag = "seq_panoramaClippingDecode"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchone() == (SHA,)
        assert db.execute("select count(*) from function").fetchone() == (58144,)
        assert db.execute("select size from function where va=?", (ENTRY,)).fetchone() == (160,)
        assert db.execute("select string_va from string_tag where tag=?", (tag,)).fetchall() == [(FMT,)]
        assert db.execute("select site_va from string_ref where string_va=?", (FMT,)).fetchall() == []
    for ref in revisions:
        shard_path = "docs/avcam-map/shards/S2A_mode_sequencer.json"
        shard = json.loads(subprocess.check_output(["git", "show", f"{ref}:{shard_path}"]))
        row, = [r for r in shard["items"]["tags"] if r["tag"] == tag]
        assert (row["state"], row["strings"]) == ("LOCATED", 1)
        assert "0x638bd4fa" in row["notes"].lower() and "zero sqlite" in row["notes"].lower()
    return dict(image_sha256=SHA, tag=tag, format_va=hex(FMT), producer=hex(ENTRY),
                call=hex(0x638bd4fe), revisions=revisions)


if __name__ == "__main__":
    print(json.dumps(check(sys.argv[1], sys.argv[2], sys.argv[3:] or ["95a044f7", "db04b76f"])))
```

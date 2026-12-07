# E2260 — JPEG metadata packing and sampling-result publication

Three S9R still-image tags identify related operations in the packaged ILCE-6400 v2.00 firmware. E1929 located the JPEG wrapper diagnostics. E2256 followed the panorama caller to its stream-analysis and decode boundaries. This experiment enters the original local wrappers, runs the stock descriptor copies and status conversions, and verifies the exact data at the next boundary.

Both stock extractions contain the same 16,674,456-byte ORIL image at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Tag and entry | Native behavior | Report call and format |
| --- | --- | --- |
| `dda_jpg_stream_anlyze` at `0x638bbb08` | Prepares an 88-byte input descriptor and clears a 20-byte analysis result. On a separately supplied successful result, it copies two halfwords and four words into the caller's output. An error preserves that output and selects the translated status. | `0x638bbb6c` passes `0x63f08e82`, status, source file and line `0x24c`. |
| `dda_jpg_get_stream_samplingfactor` at `0x638bbb9c` | Calls the original analyzer. After a successful analysis, the word at result offset +4 controls its output. Zero writes zero. Every tested nonzero value writes one, including a value with only the high bit set. On error, it preserves the output and applies a second status conversion after selecting its own report. | `0x638bbbca` passes `0x63f08ec9`, the first translated status, source file and line `0xc0`. |
| `dda_jpg_decode` at `0x638bbbe0` | Prepares a 252-byte decode descriptor containing two attribute records, caller-supplied image geometry, two pairs of dimensions, and four words from the analysis record. The descriptor uses the stream words at offsets +12 and +8 in that order. The status converter selects a quiet return or the original error report. | `0x638bbcce` passes `0x63f08f01`, status, source file and line `0x2a0`. |

The original attribute helper at `0x63d2b306` copies one byte followed by sixteen words. The preceding stock clear leaves three zero bytes between the byte and the first word. The verifier checks all 88 or 252 descriptor bytes at the original calls, including padding and the ten rectangle halfwords. It checks all 4,096 bytes of the private output page after each result and verifies restored SP and callee-saved registers on every local return.

Eight distinguishable input records crossed with 27 supplied status words gave 216 cases per entry, **648 per extraction**. Each case first stops before a codec call. The result and volatile registers for the post-call continuation are separately staged. On a report path the verifier observes the original report arguments, then tests the local epilogue with a separately staged return. For example, raw status `0x10` produces analyzer status 1, sampling-report operand 1 and final sampling status `0x21`. Raw zero publishes the prepared output and takes the quiet path.

The three tag grades advance from LOCATED to DECOMPILED. Codec execution, report formatting and delivery, the meaning of the sampling word in a real JPEG, and decoded pixels remain open. These observations add no function credit.

## Reproduction

Save the two Python fences in one directory. Run with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 (distribution 5.0.9), the corrected image-matched SQLite index and two independently unpacked stock images.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching receipt SHA-256 `9da88ff52dd3f4edd3c97973587b4f88dd102ab6da03293a36399922843032d6`.

### verify.py

```python
"""Replay local JPEG metadata packing and separately staged result continuations."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack, unpack
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ANALYSIS, SAMPLING, DECODE = 0x638bbb08, 0x638bbb9c, 0x638bbbe0
ANALYSIS_CALL, DECODE_CALL = 0x638bbb52, 0x638bbcb4
REPORT_A, REPORT_S, REPORT_D = 0x638bbb6c, 0x638bbbca, 0x638bbcce
FILE = 0x63f08e70
TAGS = {
    "dda_jpg_stream_anlyze": (ANALYSIS, 0x63f08e82, REPORT_A, 0x24c),
    "dda_jpg_get_stream_samplingfactor": (SAMPLING, 0x63f08ec9, REPORT_S, 0xc0),
    "dda_jpg_decode": (DECODE, 0x63f08f01, REPORT_D, 0x2a0),
}
# These are instruction intervals. The transfer instructions at the external calls
# are observed before execution. The ARM fill and Thumb helper bodies are stock.
WINDOWS = [(ANALYSIS, 0x638bbb94), (SAMPLING, 0x638bbbd8), (DECODE, 0x638bbcda),
           (0x63ab877c, 0x63ab8890), (0x63d2b306, 0x63d2b34e),
           (0x63d2b05e, 0x63d2b0cc), (0x63d2b290, 0x63d2b306)]
STACK, INPUT, OUTPUT, RET = [0x15000000 + 4096*i for i in range(4)]
SP = STACK + 0xe00
STREAM, RECT, XY, UV, ATTR1, ATTR2, META = [INPUT + 0x100*i for i in range(1, 8)]
OUT = OUTPUT + 0x80
R = [getattr(arm, "UC_ARM_REG_R"+str(i)) for i in range(13)]
FIRST = {0:0, 1:0x23, 4:0x21, 0x10:1, 0x20:1, 0x80:0x21, 0x100:2, 0x400:3,
         0x4000:0x33, 0x80000:0x22, 0x200000:9}
SECOND = {0:0, 1:0x21, 2:0x21, 3:4, 4:0x23, 5:3, 0x100:1,
          0x200:2, 0x300:2, 0x400:0x33, 0x600:14, 0x700:14, 0x1200:14, 0x1300:14, 0x1400:14}


def run(image):
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in {a & ~4095 for a, _ in WINDOWS}:
        vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(INPUT, 4096, UC_PROT_READ)
    for page in (STACK, OUTPUT):
        vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_map(RET, 4096, UC_PROT_EXEC)
    visits = []
    stops = set()
    def step(machine, pc, size, _):
        visits.append(pc)
        if pc in stops:
            machine.emu_stop()
        else:
            assert any(a <= pc < pc+size <= b for a, b in WINDOWS), hex(pc)
    vm.hook_add(UC_HOOK_CODE, step)
    def execute(start, *end):
        stops.clear()
        stops.update(end)
        visits.clear()
        vm.emu_start(start | 1, 0, count=900)
        assert visits and visits[-1] in stops, (hex(start), visits[-3:])
        return visits[-1]
    def read(address, length):
        return bytes(vm.mem_read(address, length))
    def args():
        return tuple(vm.reg_read(r) for r in R[:4])
    def supply(word):
        for i in (1, 2, 3, 12):
            vm.reg_write(R[i], 0x32cd5000+i)
        vm.reg_write(R[0], word)
    evidence = sha256()
    original_regs = tuple(0x12500000+i for i in range(8))
    guard = b"\xa5"*4096
    def init(r0, r1, r2, r3):
        vm.mem_write(STACK, guard)
        vm.mem_write(OUTPUT, guard)
        vm.mem_write(SP, pack("<4I", ATTR1, ATTR2, META, 0x1357))
        for r, v in zip(R[:4], (r0,r1,r2,r3)):
            vm.reg_write(r,v)
        for r,v in zip(R[4:12],original_regs):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, RET|1)
    def exit_check(expected):
        assert vm.reg_read(R[0]) == expected and vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert tuple(vm.reg_read(r) for r in R[4:12]) == original_regs
    def attr(at):
        return read(at,1) + bytes(3) + read(at+4,64)
    def stream():
        return read(STREAM,8) + read(STREAM+12,4) + read(STREAM+8,4) + read(STREAM+16,4)
    def observe_report(tag, expected):
        _, fmt, _, line = TAGS[tag]
        assert args() == (fmt, expected, FILE, line)
        evidence.update(pack("<4I", *args()))
    statuses = sorted(set(range(16)) | set(FIRST) | {0x10001,0x80000000,0xffffffff})
    results = Counter()
    def record(kind, *data):
        results[kind] += 1
        evidence.update(kind.encode()+b"\0"+pack("<"+"I"*len(data),*data))

    for seed in range(8):
        vm.mem_write(INPUT, Random(seed).randbytes(4096))
        for entry in (ANALYSIS, SAMPLING, DECODE):
            for raw_status in statuses:
                if entry == DECODE:
                    init(STREAM, RECT, XY, UV)
                    assert execute(entry, DECODE_CALL) == DECODE_CALL
                    frame = SP-0x118
                    assert args()[:2] == (frame+4,0x1357)
                    packed = bytearray(0xfc)
                    packed[:0x44] = attr(ATTR1+16)
                    packed[0x44:0x58] = stream()
                    packed[0x6c:0xb0] = attr(ATTR2+16)
                    packed[0xb0:0xb4] = read(RECT,4)
                    packed[0xb4:0xc8] = read(RECT+0x14,20)
                    packed[0xdc:0xe4] = read(XY,4)+read(UV,4)
                    packed[0xe8:0xf8] = read(META+4,16)
                    assert read(frame+4,0xfc) == bytes(packed)
                    evidence.update(read(frame+4, 0xfc))
                    assert visits.count(0x63ab877c)==1 and visits.count(0x63d2b306)==2
                else:
                    if entry == SAMPLING:
                        init(STREAM, OUT, ATTR1, 0x24)
                    else:
                        init(STREAM, ATTR1+16, OUT, 0x24)
                    assert execute(entry, ANALYSIS_CALL) == ANALYSIS_CALL
                    frame = SP-0x88-(0x28 if entry==SAMPLING else 0)
                    assert args()[:3] == (frame+4,frame+0x5c,0x24)
                    assert read(frame+4,0x58) == attr(ATTR1+16)+stream()
                    assert read(frame+0x5c,20) == bytes(20)
                    evidence.update(read(frame+4, 0x58))
                    assert visits.count(0x63ab877c)==2 and visits.count(0x63d2b306)==1
                    # Model the result record only in this separately entered continuation.
                    sample = (0,1,2,0x100,0x80000000,0xffffffff,0,0x101)[seed]
                    payload = read(META,4)+pack("<I",sample)+read(META+8,12)
                    vm.mem_write(frame+0x5c, payload)
                assert read(OUTPUT,4096) == guard
                supply(raw_status)
                status = FIRST.get(raw_status,0x20)
                if entry == DECODE:
                    end = execute(0x638bbcb8, REPORT_D, RET)
                    if status:
                        assert end==REPORT_D
                        observe_report("dda_jpg_decode",status)
                        supply(0x713f)
                        execute(0x638bbcd2, RET)
                    else:
                        assert end==RET
                    assert read(OUTPUT,4096) == guard
                    exit_check(status)
                    record("decode",seed,raw_status,status)
                    continue
                end = execute(0x638bbb56, REPORT_A, REPORT_S, RET)
                if status:
                    assert end == REPORT_A
                    observe_report("dda_jpg_stream_anlyze",status)
                    supply(0xc53a)
                    end = execute(0x638bbb70, REPORT_S, RET)
                    if entry == SAMPLING:
                        assert end == REPORT_S
                        observe_report("dda_jpg_get_stream_samplingfactor",status)
                        supply(0xab61)
                        end = execute(0x638bbbce, RET)
                    assert read(OUTPUT,4096) == guard
                else:
                    actual = payload if entry==ANALYSIS else pack("<I",int(sample != 0))
                    assert read(OUTPUT,4096) == guard[:0x80]+actual+guard[0x80+len(actual):]
                    evidence.update(read(OUT, len(actual)))
                assert end == RET
                expected = status if entry == ANALYSIS else SECOND.get(status,0x20)
                exit_check(expected)
                record("analysis" if entry==ANALYSIS else "sampling",seed,raw_status,expected)
    return dict(image_sha256=SHA, outcomes=dict(sorted(results.items())), trace_sha256=evidence.hexdigest())


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1]).read_bytes()),sort_keys=True))
```

### membership.py

```python
"""Authenticate the three local format owners and original call instructions."""
import json
from hashlib import sha256
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, SHA, TAGS, ANALYSIS, SAMPLING, DECODE, FILE


def check(path, index, revisions):
    image = Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    dis = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    def op(a):
        i = next(dis.disasm(image[a-BASE:a-BASE+4],a))
        return i.mnemonic, i.op_str
    def pic(load, add, reg):
        mn, args = op(load)
        assert mn=="ldr" and args.startswith(f"{reg}, [pc, #")
        pool = ((load+4)&~3) + int(args.split("#")[1][:-1],0)
        assert op(add)==("add",f"{reg}, pc")
        value, = unpack_from("<I",image,pool-BASE)
        return (value+add+4)&0xffffffff
    def string(a):
        start=a-BASE
        return image[start:image.index(0,start)].decode("ascii")
    sites = {ANALYSIS:(148,0x638bbb5e,0x638bbb68,0x638bbb62,0x638bbb6a),
             SAMPLING:(68,0x638bbbbe,0x638bbbc6,0x638bbbc2,0x638bbbc8),
             DECODE:(260,0x638bbcc0,0x638bbcca,0x638bbcc4,0x638bbccc)}
    calls = {0x638bbba8:ANALYSIS, 0x638bbb52:0x63d2b860, 0x638bbcb4:0x63d2bd88,
             0x638bbb56:0x63d2b05e, 0x638bbcb8:0x63d2b05e, 0x638bbbd0:0x63d2b290,
             0x638bbb2c:0x63d2b306, 0x638bbc00:0x63d2b306, 0x638bbc32:0x63d2b306}
    assert all(op(site)==("bl", f"#{dest:#x}") for site,dest in calls.items())
    assert string(FILE)=="still_dda_jpg.cpp"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        for tag,(owner,fmt,report,line) in TAGS.items():
            length, load, add, file_load, file_add = sites[owner]
            assert db.execute("select string_va from string_tag where tag=?",(tag,)).fetchall()==[(fmt,)]
            assert db.execute("select size from function where va=?",(owner,)).fetchone()==(length,)
            assert pic(load, add,"r0")==fmt and pic(file_load,file_add,"r2")==FILE
            assert string(fmt).startswith("["+tag+"]") and string(fmt).endswith("0x%08x : %s:%d")
            assert op(report)==("bl","#0x638bb910")
    for ref in revisions:
        shard = json.loads(subprocess.check_output(["git","show",ref+":docs/avcam-map/shards/S9R_residue.json"]))
        assert {t["tag"]:(t["strings"],t["state"]) for t in shard["items"]["tags"]
                if t["tag"] in TAGS} == dict.fromkeys(TAGS,(1,"LOCATED"))
    return dict(image_sha256=SHA, tags=sorted(TAGS), revisions=revisions)


if __name__ == "__main__":
    print(json.dumps(check(sys.argv[1],sys.argv[2],sys.argv[3:] or ["4ce715f6","245d3dad"])))
```

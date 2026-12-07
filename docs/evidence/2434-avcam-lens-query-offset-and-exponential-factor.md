# E2434 — Native lens query offset from a packaged exponential table

The stock caller suffix at `0x63816d1a` computes a positive lens-query offset, calls the scalar at `0x63d044f4`, and adds the result to the original base query at `0x63816d3a`. The verifier checks both the offset and its addition to the base coordinate.

The suffix reads the base query at private outer record +0x24, gain at +0x28, phase code at +0x2c, and step at +0x38. The original call at `0x63816d26` reaches `0x63d0dd9e` through two stock tail branches. That routine clamps the phase code at 4,096, subtracts 4,096, calls the stock exp lookup at `0x639401e4`, and shifts its returned integer right by eight. The lookup uses the 512 packaged halfwords at `0x64590384`. The original call at `0x63816d32` passes the derived factor alongside the base query, gain and step to the scalar at `0x63d044f4`.

## Numeric contract

For the supported phase codes from 1 through 8,191, let `q = max(phase_code, 4096) - 4096`, `whole = q // 512` and `fraction = q % 512`. The tested stock calculation is:

```text
factor      = ((65536 + exp_table[fraction]) << whole) >> 8
numerator   = 16 * gain * step
denominator = (2 * scale * factor + 2048) >> 12
offset      = (numerator + denominator // 2) // denominator
query       = base_query + offset
```

The original getter reads zero at `0x644155a6` in the packaged reset image. Its native fallback loads `scale = 0xc00` from `0x645327dc`. The verifier checks the actual table cell read, the four scalar-entry arguments, the positive rounded-divider operands and the result. It checks both the scalar return to `0x63816d36` and the adjusted query in r7 at stop PC `0x63816d3e`. SP and r4–r11 match on both sides of the scalar's call. The enclosing parent suffix intentionally changes r7–r9. The original code writes only private stack memory and preserves the input record.

The fixtures use positive input magnitudes drawn from 36 nonzero-pitch packaged descriptors. The descriptor supplies the gain, grid extrema used as base query samples, and row count used as an upper step sample. The test pairs those with positive phase codes at and on both sides of the floor, across two coarse exponential segments, and near the upper end of the declared phase domain. These numbers characterize the callable arithmetic through the real parent instructions. The runtime producers and physical units of the outer record fields remain open.

Each extraction verifies 580 complete calls, including 116 phase-code floor cases and 492 nonzero offsets. The first exploratory guard caught the original parent literal read at `0x63816f44`. The final verifier explicitly permits that four-byte packaged literal.

## Grade

The corrected index gives `0x63d044f4` a unique 64-byte S9R code/prologue row. Both `2ed05404` and `078f8280` retain the same E7020/E7024 DECOMPILED row at line 1841 of `linked-decompiled-functions-2.jsonl`, body SHA-256 `fffd1aee4a70364c90733108c9cf3113be9bf011afc755e79cacd755b0f90020`. Its native entry equals the fixed key. The indexed incoming call at `0x63816d32` matches the native BL. A neighboring-address search found no separate grade for this body.

All 27 local instructions ran on the measured caller path. Its 580 calls followed the same two conditional edges. The first alternative at `0x63d04512` would require a nonzero result from a stock helper that unconditionally returns zero. The second alternative at `0x63d04514` depends on the factor argument. The tested producer yields a positive factor across the recorded phase subset.

Other callers have different input provenance. The native wrapper at `0x63d04f50` forwards its incoming factor. In one caller the full factor is narrowed to a halfword. The packaged exponential table gives 65,536 at phase 8,192, which would narrow to zero. A separate native tail entry is reachable from callers that read a factor field holding zero at stock reset. One original producer reads the phase halfword at +0x12 of a 24-byte optical registry row. The count byte at `0x6448826e` is zero in both packaged images. The fixture corpus does not establish an ordinary initialized invocation of either zero route. The fixed key retains **DECOMPILED**. Earlier physical selection of the phase and runtime scale also remain open.

## Reproduce

Save the Python fence as `verify.py` in a temporary directory named by `PACKET`. From the repository root, run with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Supply two independent ILCE-6400 v2.00 stock extractions, each containing 16,674,456 ORIL bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, and the corrected 58,144-row SQLite index with SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > "$PACKET/receipt-a.json"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > "$PACKET/receipt-b.json"
cmp "$PACKET/receipt-a.json" "$PACKET/receipt-b.json"
```

The receipts match byte for byte with SHA-256 `783f35454fec66b0f112f0eeef6b3bd9383256b8cbc10728db71e9696730f524`.

## Executable verifier

```python
"""Verify the stock lens query offset through its original caller suffix."""
from collections import Counter
import hashlib
import itertools
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as uc
from unicorn import arm_const as arm
from tools.research.avcam_leaf_specs import Index

BASE = 0x635c6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
BODY_SHA = "fffd1aee4a70364c90733108c9cf3113be9bf011afc755e79cacd755b0f90020"
CALLER, ENTRY, STOP = 0x63816d1a, 0x63d044f4, 0x63816d3e
FIXTURE, STACK = 0x21000000, 0x21300000
SP = STACK + 0x800
FIELD, DEFAULT, RECORDS = 0x644155a6, 0x645327dc, 0x64532fa8
EXP, TABLE = 0x639401e4, 0x64590384
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE = (
    (CALLER,STOP), (ENTRY,ENTRY+64), (0x63d03bd6,0x63d03bda),
    (0x63d0dde0,0x63d0dde4), (0x63d0dd9e,0x63d0ddb6), (EXP,0x6394021c),
    (0x63d0d488,0x63d0d494), (0x638144f4,0x63814504), (0x63d0d31a,0x63d0d31e),
    (0x638601e4,0x638601ec), (0x63cfb60c,0x63cfb638), (0x635d9da0,0x635da034),
)
DATA = (
    (FIXTURE+0x24,FIXTURE+0x2e), (FIXTURE+0x38,FIXTURE+0x3c), (SP-128,SP),
    (0x6394021c,0x63940224), (0x645a3144,0x645a3148), (TABLE,TABLE+1024),
    (0x63814504,0x63814508), (DEFAULT,DEFAULT+4),
    (0x638601ec,0x638601f0), (FIELD,FIELD+2), (0x63816f44,0x63816f48),
)


def verify(image_path, index_path):
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    image = Path(image_path).read_bytes()
    index_path = Path(index_path).resolve()
    assert len(image) == 16674456 and hashlib.sha256(image).hexdigest() == IMAGE_SHA
    assert hashlib.sha256(index_path.read_bytes()).hexdigest() == INDEX_SHA

    def stock(va, size):
        assert BASE <= va < va+size <= BASE+len(image)
        return image[va-BASE:va-BASE+size]

    def word(va):
        return struct.unpack("<I",stock(va,4))[0]

    assert hashlib.sha256(stock(ENTRY,64)).hexdigest() == BODY_SHA
    assert (word(0x6394021c)+0x639401f0+word(0x63940220)) & 0xffffffff == 0x645a3144
    assert word(0x645a3144) == TABLE
    assert (word(0x638601ec)+0x638601ea) & 0xffffffff == FIELD
    assert (word(0x63814504)+0x63814502) & 0xffffffff == DEFAULT
    assert stock(FIELD,2) == bytes(2) and word(DEFAULT) == 0xc00
    exponential = struct.unpack("<512H",stock(TABLE,1024))
    assert exponential[0] == 0 and all(a<b for a,b in itertools.pairwise(exponential))
    native_index = Index(index_path)
    assert len(native_index.rows) == 58144
    assert native_index.shard(ENTRY) == "9R"
    with sqlite3.connect(index_path.as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select * from function where va<? and va+size>?", (ENTRY+64,ENTRY)).fetchall() == [
            (ENTRY,64,"code","prologue")]
        assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?", (0x63816d32,)).fetchall() == [
            (0x63816ca8,ENTRY,"bl")]
    ledger = Path("docs/avcam-map/linked-decompiled-functions-2.jsonl")
    rows = (json.loads(line) for line in ledger.read_text().splitlines())
    previous = [item for item in rows if item["va"] == hex(ENTRY)]
    assert len(previous) == 1
    row = previous[0]
    assert (row["va"],row["state"],row["index_size"],row["body_sha256"]) == (
        hex(ENTRY),"DECOMPILED",64,BODY_SHA)
    assert not row.get("entry_va")

    md = capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB)
    for site, kind, operand in (
        (0x63816d26,"bl","#0x63d03bd6"), (0x63816d32,"bl","#0x63d044f4"),
        (0x63d03bd6,"b.w","#0x63d0dde0"), (0x63d0dde0,"b.w","#0x63d0dd9e"),
        (0x63d0ddae,"bl","#0x639401e4"), (0x63d0450e,"bl","#0x63d0d488"),
        (0x63d04516,"bl","#0x638144f4"), (0x63d04528,"bl","#0x63cfb60c"),
        (0x638144f6,"bl","#0x63d0d31a"), (0x63d0d31a,"b.w","#0x638601e4"),
    ):
        ins, = md.disasm(stock(site,4),site)
        assert (ins.mnemonic,ins.op_str) == (kind,operand)
    local = {i.address for i in md.disasm(stock(ENTRY,64),ENTRY)}

    vm = uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
    vm.mem_map(BASE,(len(image)+0xfff)&~0xfff,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
    vm.mem_write(BASE,image)
    vm.mem_map(FIXTURE,0x1000,uc.UC_PROT_READ)
    vm.mem_map(STACK,0x1000,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    trace, seen, reads, scalar, divide, frames = [], set(), [], [], [], []
    counters, edges = Counter(), Counter()
    digest = hashlib.sha256()

    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE), hex(pc)
        trace.append(pc)
        if pc == ENTRY:
            scalar.append(tuple(cpu.reg_read(reg) for reg in REG[:4]))
        if pc in (ENTRY,0x63816d36):
            frames.append(tuple(cpu.reg_read(reg) for reg in (*REG[4:12],arm.UC_ARM_REG_SP)))
        if pc == 0x63cfb60c:
            divide.append(tuple(cpu.reg_read(reg) for reg in REG[:2]))

    def read(_cpu,_access,va,size,_value,_data):
        assert any(lo<=va<va+size<=hi for lo,hi in DATA), (hex(va),size)
        if va>=FIXTURE and not SP-128<=va<SP:
            reads.append((va,size))

    def write(_cpu,_access,va,size,_value,_data):
        assert SP-128<=va<va+size<=SP, (hex(va),size)

    vm.hook_add(uc.UC_HOOK_CODE,code)
    vm.hook_add(uc.UC_HOOK_MEM_READ,read)
    vm.hook_add(uc.UC_HOOK_MEM_WRITE,write)

    for profile in range(45):
        lens, gain, descriptor, samples = struct.unpack("<HHII",stock(RECORDS+28*profile,12))
        if gain == 0:
            continue
        nx, ny = struct.unpack("<II",stock(descriptor,8))
        grid = struct.unpack(f"<{nx*ny}H",stock(samples,2*nx*ny))
        for base_query,step,focal in itertools.product(
               sorted({min(grid),max(grid)}), sorted({1,ny}),
               (4096-gain,4096,4096+(gain & 511),4608+gain,8191)):
            assert 0<base_query<=9365 and 0<gain<=800 and 1<=step<=129 and 0<focal<=8191
            q = max(focal,4096)-4096
            whole,fraction = divmod(q,512)
            factor = ((65536+exponential[fraction]) << whole) >> 8
            denominator = (2*word(DEFAULT)*factor + 2048) >> 12
            numerator = 16*gain*step
            result = (numerator + denominator//2)//denominator
            private = bytearray(0x40)
            struct.pack_into("<IHHI",private,0x24,base_query,gain,0,focal)
            struct.pack_into("<I",private,0x38,step)
            vm.mem_write(FIXTURE,bytes(private))
            for seq in (trace,reads,scalar,divide,frames):
                seq.clear()
            for i,reg in enumerate(REG):
                vm.reg_write(reg,FIXTURE if i==5 else 0x52420000+i)
            vm.reg_write(arm.UC_ARM_REG_CPSR,0x13)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,0x21400001)
            vm.emu_start(CALLER|1,STOP,count=4000)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert len(frames)==2 and frames[0]==frames[1]
            assert vm.reg_read(REG[9])==base_query
            for i in (4,5,6,10,11):
                assert vm.reg_read(REG[i])==(FIXTURE if i==5 else 0x52420000+i)
            assert scalar==[(base_query,gain,step,factor)] and divide==[(numerator,denominator)]
            assert vm.reg_read(REG[0])==result
            assert vm.reg_read(REG[7])==result+base_query and vm.reg_read(REG[8])==result
            assert (TABLE+2*fraction,2) in reads and (FIELD,2) in reads and (DEFAULT,4) in reads
            assert vm.mem_read(FIXTURE,len(private))==private
            seen.update(set(trace)&local)
            edges.update((a,b) for a,b in zip(trace,trace[1:]) if a in (0x63d04512,0x63d04514))
            counters["complete"]+=1
            counters["focal_clamped"]+=focal<4096
            counters["nonzero_offset"]+=result>0
            digest.update(struct.pack("<9I",lens,gain,step,focal,base_query,factor,numerator,denominator,result))
    assert seen==local and len(local)==27
    assert set(edges)=={(0x63d04512,0x63d04514),(0x63d04514,0x63d04516)}
    print(json.dumps({"image_sha256":IMAGE_SHA,"index_sha256":INDEX_SHA,"body_sha256":BODY_SHA,
                      "counts":counters,"local_instructions":len(seen),
                      "caller_branch_edges":{f"{a:#x}->{b:#x}":n for (a,b),n in sorted(edges.items())},
                      "cases_sha256":digest.hexdigest(),"capstone":capstone.__version__,
                      "unicorn":uc.__version__},indent=2))


if __name__=="__main__":
    verify(*sys.argv[1:])
```

## Static phase-source verifier

Save this second Python fence as `phase_source.py` and run `python -B "$PACKET/phase_source.py" "$IMAGE_A"` and again with `IMAGE_B`. The two JSON receipts have SHA-256 `1d4a7067ed4473b2ca339e267ed70aebcb85a0a3f2522e3145e8a1a2465db0cf`. This check decodes the field assignments and confirms the packaged reset values. It executes no instructions from that second caller.

```python
"""Verify the bounded optical phase field trace against an original ORIL image."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, __version__

BASE = 0x635C6000
IMAGE_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"

CHECKS = (
    (0x637FB732, "ldr", "r7, [pc, #0x3d4]"),
    (0x637FB73A, "add", "r7, pc"),
    (0x637FB73E, "mov", "r0, r7"),
    (0x637FB744, "bl", "#0x63d03130"),
    (0x63D03136, "bl", "#0x6380f6a0"),
    (0x6380F6AA, "mov", "r4, r0"),
    (0x6380F6B6, "bne", "#0x6380f7b4"),
    (0x6380F80A, "ldrh.w", "r1, [r8, #0xfc]"),
    (0x6380F83A, "bl", "#0x63d0afc6"),
    (0x6380F83E, "mov", "r8, r0"),
    (0x6380F844, "str.w", "r8, [r4, #4]"),
    (0x63D0AFC8, "mov", "r0, r1"),
    (0x63D0AFCA, "bl", "#0x6382f858"),
    (0x63D0AFD2, "b.w", "#0x6382fa48"),
    (0x6382F86C, "ldrh", "r2, [r2, r3]"),
    (0x6382F86E, "adds", "r3, #0x18"),
    (0x6382F870, "cmp", "r2, r4"),
    (0x6382FA48, "ldr", "r2, [pc, #0x18]"),
    (0x6382FA4A, "add", "r2, pc"),
    (0x6382FA4C, "ldrb", "r3, [r2]"),
    (0x6382FA50, "bls", "#0x6382fa60"),
    (0x6382FA52, "ldr", "r3, [pc, #0x14]"),
    (0x6382FA54, "movs", "r2, #0x18"),
    (0x6382FA56, "add", "r3, pc"),
    (0x6382FA58, "mla", "r3, r2, r0, r3"),
    (0x6382FA5C, "ldrh", "r0, [r3, #0x12]"),
    (0x637FB764, "ldr", "r6, [pc, #0x3a8]"),
    (0x637FB76A, "add", "r6, pc"),
    (0x637FB774, "ldr", "r3, [r6, #4]"),
    (0x637FB778, "str", "r3, [sp, #0xc]"),
    (0x637FB9EA, "add", "r4, sp, #4"),
    (0x637FB9EC, "ldr", "r6, [pc, #0x15c]"),
    (0x637FB9EE, "ldm", "r4!, {r0, r1, r2, r3}"),
    (0x637FB9F0, "add", "r6, pc"),
    (0x637FB9F2, "mov", "r5, r6"),
    (0x637FB9F4, "stm", "r5!, {r0, r1, r2, r3}"),
    (0x637FBA92, "add", "r0, sp, #4"),
    (0x637FBA94, "add", "r1, sp, #0x5c"),
    (0x637FBA96, "bl", "#0x63cefe00"),
    (0x637FBA9A, "add", "r0, sp, #0x5c"),
    (0x637FBA9E, "bl", "#0x63d035e4"),
    (0x63CEEBE4, "bl", "#0x637fb1d8"),
    (0x63CEEBE8, "add", "r0, sp, #0x18"),
    (0x63CEEBEC, "bl", "#0x63d035e4"),
    (0x637FB1D8, "mov", "r1, r0"),
    (0x637FB1DA, "ldr", "r0, [pc, #8]"),
    (0x637FB1DC, "add", "r0, pc"),
    (0x637FB1DE, "b.w", "#0x63cefe00"),
    (0x63CEFE08, "ldrh", "r3, [r0, #8]"),
    (0x63CEFE0A, "strh", "r3, [r1, #6]"),
    (0x63D035E4, "b.w", "#0x63816a00"),
    (0x63816AF0, "ldrh", "r0, [r5, #6]"),
    (0x63816AF2, "bl", "#0x63d03bd6"),
    (0x63816AFA, "uxth", "r7, r0"),
    (0x63816B32, "mov", "r2, r7"),
    (0x63816B36, "bl", "#0x63d04f50"),
    (0x63D04F54, "mov", "lr, r2"),
    (0x63D04F60, "mov", "r3, lr"),
    (0x63D04F6A, "bl", "#0x63d044f4"),
)


def verify(image):
    digest = hashlib.sha256(image).hexdigest()
    if digest != IMAGE_SHA256:
        raise ValueError(f"Unrecognized image {digest}")
    disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    trace = {}
    for address, mnemonic, operands in CHECKS:
        offset = address - BASE
        insn = next(disasm.disasm(image[offset:offset + 4], address, count=1))
        actual = (insn.mnemonic, insn.op_str)
        if actual != (mnemonic, operands):
            raise ValueError(f"Unexpected instruction at {address:#x}: {actual}")
        trace[hex(address)] = " ".join(actual)

    def word(address):
        return struct.unpack_from("<I", image, address - BASE)[0]

    active = 0x637FB76E + word(0x637FBB10)
    active_writer_argument = 0x637FB73E + word(0x637FBB08)
    publication = 0x637FB9F4 + word(0x637FBB4C)
    cache = 0x637FB1E0 + word(0x637FB1E4)
    if (active, active_writer_argument, publication, cache) != (0x64204110, 0x64204110, 0x64204244, 0x64204244):
        raise ValueError(f"Unexpected producer locations {active:#x}, {publication:#x}, {cache:#x}")
    slots = {hex(active + 4): word(active + 4), hex(cache + 8): word(cache + 8)}
    if any(slots.values()):
        raise ValueError(f"Unexpected packaged phase slot values {slots}")
    registry_count = 0x6382FA4E + word(0x6382FA64)
    registry_records = 0x6382FA5A + word(0x6382FA68)
    count = image[registry_count - BASE]
    if (registry_count, registry_records, count) != (0x6448826E, 0x642F67F8, 0):
        raise ValueError("Unexpected packaged optical registry")
    return {
        "image_sha256": digest,
        "capstone_version": __version__,
        "instructions": trace,
        "packaged_phase_source_words": slots,
        "registry_count_address": hex(registry_count),
        "registry_record_base": hex(registry_records),
        "packaged_registry_count": count,
        "phase_8192_producer_verified": False,
        "native_execution_performed": False,
        "grade_disposition": "hold DECOMPILED",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.image.read_bytes()), indent=2))
```

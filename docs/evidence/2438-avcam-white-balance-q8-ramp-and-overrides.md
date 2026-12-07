# E2438 — White-balance Q8 ramp and mode overrides

The first ordinary child of the white-balance dispatcher writes one Q8 halfword to the destination pointer in its second object at +0x10. The two original caller windows at `0x63aced3e` and `0x63d8f50c` enter the dispatcher at native `0x63aee5f8`. A zero context byte at +0x01 admits the child BL at `0x63aee60a`. The child enters at `0x63aed398`, runs the complete calculation, and returns to `0x63aee60e`. The verifier stops there before the next dispatcher operation.

## Calculation

The first argument's +0x04 pointer supplies a sensor halfword at +0x23a. The stock instruction sequence loads two threshold bytes from the calibration object at +0x30a and +0x30b, shifts each left four bits, and calls the original ramp with output endpoints 0 and 256. Below its lower threshold the ramp returns zero. At or above its upper threshold it returns 256. In between, it computes `((sample - lower) * 256 + floor((upper - lower)/2)) // (upper - lower)`. The fixtures exercise the exact half tie, neighboring samples, threshold equality, and the stock reset threshold pair of zero. The lower-bound test occurs first for descending thresholds. With equal or descending thresholds, this order precludes division. The boundary corpus also covers the full byte threshold span and a 65,535 sample.

If calibration byte +0x0b bit 7 is set, the context's mode byte at +0x17 selects these unity overrides:

| Mode | Override condition |
| --- | --- |
| 0 through 4, or 0x20 through 0x23 | Context +0x28 equals 4, or context +0x162 equals 5 |
| 5 through 7 | Context +0x162 equals 5 |
| 9 or 0x15 | Always |
| Other tested modes | Base ramp value proceeds to the optional stage |

The optional stage runs when context +0x03 is nonzero. Its original GOT-selected auxiliary byte at +0x15 has priority over the earlier result. Bit 1 forces zero. With bit 1 clear, bit 2 forces unity. With both bits clear, the preceding result is preserved. The verifier checks the original branch order and all three conditional writes to the internal result register.

The stock GOT slots resolve calibration and auxiliary objects at `0x643349b8` and `0x643b6360`. The calibration and auxiliary control bytes touched by this study start at zero in the packaged reset image. The test stages nonnegative sensor-style inputs and initialized private contexts in the original layout. It changes only the declared threshold and flag bytes in its private image copy. The mode value 0x24 exercises the default numeric path after the upper recognized range. The upstream producers, names and physical units of these controls remain outside the replay.

## Receipts and grade

Each extraction completes 690 native child returns, 345 per original caller. The single published halfword is zero in 190 cases, unity in 402 and interior in 98. All 71 local instructions and both edges of all nine conditional branch sites execute. The read and write hooks check the calibration and sensor layout, exact ramp and flag operands, one destination halfword store, and the unchanged surrounding bytes. The exact dispatcher frame and its original incoming LR survive the child call. Child-preserved registers and SP match at child entry and return.

The corrected index gives one 196-byte S9R key at `0x63aed39a`, with the native entry two bytes earlier at `0x63aed398`. Its executed body through the native return is 178 bytes. The E7020/E7024 ledger at line 1233 of `linked-decompiled-functions-2.jsonl` holds the same key, original entry, indexed size and executed-body hash at both `078f8280` and `2ed05404`. Both previously grade it DECOMPILED. The locked body SHA-256 is `93e9b0eaf83e26583b6b43e4b619ed582ef88eb91c69f9d3e247c904ffd4b0f9`. The exact key and native alias have no other explicit credit in those pins. A separate prior grade belongs to the wrapper at `0x63aee234`, which calls the child at `0x63aee23c`. The new evidence supports DECOMPILED → SPEC_READY at `0x63aed39a` for the supported ramp and override contract. E2436 separately grades the dispatcher. Its other children receive no credit here.

## Reproduce

Save the Python fence as `verify.py` in a temporary directory named by `PACKET`. From the repository root, run with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Supply two independent ILCE-6400 v2.00 stock extractions, each containing 16,674,456 ORIL bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, and the corrected SQLite index with SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > "$PACKET/receipt-a.json"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > "$PACKET/receipt-b.json"
cmp "$PACKET/receipt-a.json" "$PACKET/receipt-b.json"
```

The two byte-identical receipts have SHA-256 `36c8e445911c0de49d76be7519bc76751f522893f9c817cf227bd85e13a11e95`.

## Executable verifier

```python
"""Reproduce the stock first AWB child's ramp and ordered Q8 overrides."""
from collections import Counter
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
from tools.research.avcam_leaf_specs import Index

BASE = 0x635c6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
BODY_SHA = "93e9b0eaf83e26583b6b43e4b619ed582ef88eb91c69f9d3e247c904ffd4b0f9"
KEY, ENTRY, END = 0x63aed39a,0x63aed398,0x63aed44a
DISPATCH, STOP = 0x63aee5f8,0x63aee60e
RAMP, BIT = 0x63d909c6,0x63d8dcce
CAL, AUX, GOT = 0x643349b8,0x643b6360,0x645a21e4
DATA, DEST, STACK = 0x25100000,0x25101000,0x25102000
CONTEXT, BANK, OBJECT = DATA+0x40,DATA+0x200,DATA+0x600
SP = STACK+0x800
REG = tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
ROUTES = ((0x63aced3e,0x63aced48),(0x63d8f50c,0x63d8f512))
CODE = (
    (ENTRY,END),(DISPATCH,STOP),(RAMP,0x63d90a02),(BIT,BIT+8),(0x635d9b28,0x635d9d7a),
    *((start,bl+4) for start,bl in ROUTES),
)
READS = (
    (SP-128,SP),(DATA,DATA+8),(CONTEXT+1,CONTEXT+4),(CONTEXT+0x17,CONTEXT+0x18),
    (CONTEXT+0x28,CONTEXT+0x29),(CONTEXT+0x162,CONTEXT+0x163),(BANK+0x23a,BANK+0x23c),
    (OBJECT+0x10,OBJECT+0x14),(0x63aee71c,0x63aee720),(0x63aed44c,0x63aed458),
    (0x645a3cb4,0x645a3cb8),(0x645a4d08,0x645a4d0c),
    (CAL+0xb,CAL+0xc),(CAL+0x30a,CAL+0x30c),(AUX+0x15,AUX+0x16),
)
BRANCHES = {
    0x63aed3d2,0x63aed3da,0x63aed3de,0x63aed3e4,0x63aed3e6,
    0x63aed3ea,0x63aed3f2,0x63aed416,0x63aed428,
}
IT_WRITES = (0x63aed3fc,0x63aed408,0x63aed436)


def oracle(sample, low, high, enabled, mode, selection, comparison, optional, override):
    if sample < low:
        value = 0
    elif sample >= high:
        value = 256
    else:
        span = high-low
        value = ((sample-low)*256 + span//2)//span
    it = []
    if enabled:
        if mode in (9,0x15):
            value = 256
        elif mode <= 7 or 0x20 <= mode <= 0x23:
            if (mode < 5 or mode >= 0x20) and selection == 4:
                value = 256
                it.append(0x63aed3fc)
            if comparison == 5:
                value = 256
                it.append(0x63aed408)
    if optional:
        if override & 2:
            value = 0
        elif override & 4:
            value = 256
            it.append(0x63aed436)
    return value,it


def verify(image_file,index_file):
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    image = Path(image_file).read_bytes()
    index = Path(index_file).resolve()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==IMAGE_SHA
    assert hashlib.sha256(index.read_bytes()).hexdigest()==INDEX_SHA

    def stock(va,n):
        assert BASE <= va < va+n <= BASE+len(image)
        return image[va-BASE:va-BASE+n]

    def word(va):
        return struct.unpack("<I",stock(va,4))[0]

    assert hashlib.sha256(stock(ENTRY,END-ENTRY)).hexdigest()==BODY_SHA
    assert 0x63aed3ae+word(0x63aed44c)==GOT
    assert 0x645a3cb4==GOT+word(0x63aed450) and word(0x645a3cb4)==CAL
    assert 0x645a4d08==GOT+word(0x63aed454) and word(0x645a4d08)==AUX
    assert [stock(va,1)[0] for va in (CAL+0xb,CAL+0x30a,CAL+0x30b,AUX+0x15)]==[0,0,0,0]
    db=Index(index)
    assert db.shard(KEY)=="9R" and db.rows[KEY]==(196,"code","prologue") and ENTRY not in db.rows
    with sqlite3.connect(index.as_uri()+"?mode=ro",uri=True) as conn:
        assert conn.execute("select caller_va,callee_va,kind from call_edge where site_va=0x63aee60a").fetchone()==(
            0x63aee5fa,ENTRY,"bl")
    ledger = Path("docs/avcam-map/linked-decompiled-functions-2.jsonl")
    rows = (json.loads(line) for line in ledger.read_text().splitlines())
    previous = [item for item in rows if item["va"] == hex(KEY)]
    assert len(previous) == 1
    row = previous[0]
    assert (row["va"],row["entry_va"],row["index_size"],row["state"],row["body_sha256"])==(
        hex(KEY),hex(ENTRY),196,"DECOMPILED",BODY_SHA)

    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB)
    for site,target in (*((pc,DISPATCH) for _,pc in ROUTES),(0x63aee60a,ENTRY),(0x63aed3c2,RAMP)):
        ins,=md.disasm(stock(site,4),site)
        assert (ins.mnemonic,ins.op_str)==("bl",f"#{target:#x}")
    local={i.address for i in md.disasm(stock(ENTRY,END-ENTRY),ENTRY)}
    branch_edges=set()
    for pc in BRANCHES:
        op=next(md.disasm(stock(pc,4),pc))
        target=int(op.op_str.split("#")[-1],0)
        branch_edges.update(((pc,pc+op.size),(pc,target)))

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.mem_map(BASE,(len(image)+0xfff)&~0xfff,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(BASE,image)
    vm.mem_map(DATA,4096,u.UC_PROT_READ)
    for page in (DEST,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    trace, stores, frames, ramp_args, bit_args=[],[],[],[],[]
    seen,counts,edges=set(),Counter(),Counter()
    digest=hashlib.sha256()

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        trace.append(pc)
        if pc==ENTRY:
            frames.append(tuple(cpu.reg_read(reg) for reg in (*REG[:2],*REG[4:12],a.UC_ARM_REG_SP)))
        if pc==RAMP:
            ramp_args.append((*[cpu.reg_read(reg) for reg in REG[:4]],
                              struct.unpack("<I",cpu.mem_read(cpu.reg_read(a.UC_ARM_REG_SP),4))[0]))
        if pc==BIT:
            bit_args.append(tuple(cpu.reg_read(reg) for reg in REG[:2]))

    def read(_cpu,_access,va,n,_value,_data):
        assert any(lo<=va<va+n<=hi for lo,hi in READS),(hex(va),n)

    def write(_cpu,_access,va,n,value,_data):
        assert SP-128<=va<va+n<=SP or (va,n)==(DEST,2),(hex(va),n)
        if va==DEST:
            stores.append(value&0xffff)

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ,read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)

    stimulus=(
        (128,16,80),(256,16,80),(257,16,80),(258,16,80),(259,16,80),
        (688,16,80),(1264,16,80),(1280,16,80),(1920,16,80),(768,48,48),
        (384,0,0),(649,19,76),
        (0,0,255),(1,0,255),(4071,0,255),(4072,0,255),(4079,0,255),(4080,0,255),
        (65535,0,255),(256,80,16),(1279,80,16),(1280,80,16),(65535,255,255),
    )
    routes=(
        (False,0,0,0,0,0),(True,0,0,0,0,0),(True,4,4,0,0,0),
        (True,5,0,5,0,0),(True,7,0,4,0,0),(True,8,0,0,0,0),
        (True,9,0,0,0,0),(True,0x15,0,0,0,0),(True,0x20,0,0,0,0),
        (True,0x23,4,5,0,0),(True,0x24,0,0,0,0),
        (False,0,0,0,1,0),(False,0,0,0,1,2),(False,0,0,0,1,4),
        (True,9,0,0,1,6),
    )
    for (start,bl),(sample,lower,upper),(enabled,mode,selection,comparison,optional,override) in product(
            ROUTES,stimulus,routes):
        source=bytearray(4096)
        struct.pack_into("<II",source,0,CONTEXT,BANK)
        struct.pack_into("<I",source,OBJECT-DATA+0x10,DEST)
        struct.pack_into("<H",source,BANK-DATA+0x23a,sample)
        for offset,value in ((3,optional),(0x17,mode),(0x28,selection),(0x162,comparison)):
            source[CONTEXT-DATA+offset]=value
        vm.mem_write(DATA,bytes(source))
        vm.mem_write(DEST,bytes([0xa6])*4096)
        vm.mem_write(STACK,bytes([0xd2])*4096)
        vm.mem_write(CAL+0xb,bytes([128*enabled]))
        vm.mem_write(CAL+0x30a,bytes([lower,upper]))
        vm.mem_write(AUX+0x15,bytes([override]))
        for seq in (trace,stores,frames,ramp_args,bit_args):
            seq.clear()
        before=[0x52420000+i for i in range(len(REG))]
        before[4],before[5]=DATA,OBJECT-0x170
        for reg,value in zip(REG,before):
            vm.reg_write(reg,value)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_CPSR,0x13)
        vm.emu_start(start|1,STOP,count=1000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==STOP
        assert vm.reg_read(a.UC_ARM_REG_SP)==SP-16
        expected6=OBJECT+0x30 if bl==0x63aced48 else before[6]
        assert struct.unpack("<4I",vm.mem_read(SP-16,16))==(DATA,OBJECT-0x170,expected6,bl+5)
        preserved=(DATA,OBJECT,GOT,*before[7:12])
        assert frames==[(DATA,OBJECT,*preserved,SP-16)]
        assert tuple(vm.reg_read(reg) for reg in REG[4:12])==preserved
        assert ramp_args==[(sample,16*lower,16*upper,0,256)]
        expected_bits=[(128*enabled,7)]
        if optional:
            expected_bits.append((override,1))
            if not override&2:
                expected_bits.append((override,2))
        assert bit_args==expected_bits
        expected, conditional=oracle(sample,16*lower,16*upper,enabled,mode,selection,comparison,optional,override)
        assert stores==[expected] and [pc for pc in trace if pc in IT_WRITES]==conditional
        assert bytes(vm.mem_read(DEST,4096))==struct.pack("<H",expected)+bytes([0xa6])*4094
        assert bytes(vm.mem_read(DATA,4096))==source
        seen.update(local.intersection(trace))
        edges.update((pc,next_pc) for pc,next_pc in zip(trace,trace[1:]) if pc in BRANCHES)
        counts["cases"]+=1
        counts["zero" if expected==0 else "unity" if expected==256 else "interior"]+=1
        digest.update(struct.pack("<11I",start,sample,lower,upper,enabled,mode,selection,comparison,optional,override,expected))
    assert seen==local and len(local)==71
    assert set(edges)==branch_edges and len(edges)==18
    print(json.dumps({"image_sha256":IMAGE_SHA,"index_sha256":INDEX_SHA,"body_sha256":BODY_SHA,"counts":counts,
                      "local_instructions":len(seen),"branch_edges":{f"{pc:#x}->{t:#x}":n for (pc,t),n in sorted(edges.items())},
                      "cases_sha256":digest.hexdigest(),"capstone":capstone.__version__,"unicorn":u.__version__},indent=2))


if __name__=="__main__":
    verify(*sys.argv[1:])
```

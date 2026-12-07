# E2242 — Movie autofocus direction measurement results

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The named `Camera::LC::MovieContrastAF` type tables that E2240 authenticated also identify these ten first-slot implementations. Each points to a distinct exact S9R prologue. E2240 credited second-slot threshold methods. This slice authorizes execution only of the following first-slot bodies and their original local record getters.

| Class suffix | First slot | Original entry / indexed bytes | Root | Read offsets in order |
| --- | --- | --- | --- | --- |
| `CDirMode_wob_fh_l` | `0x644fb8b0` | `0x63ceaf50` / 32 | Selected | `+0x68` |
| `CDirMode_wob_fhfa_l` | `0x644fb8f0` | `0x63ceaf70` / 52 | Selected | `+0x138, +0x68` |
| `CDirMode_wob_fa_l` | `0x644fb7d0` | `0x63ceafa4` / 36 | Selected | `+0x138` |
| `CDirMode_wob_fafl_l` | `0x644fb970` | `0x63ceafc8` / 56 | Selected | `+0x208, +0x138` |
| `CDirMode_wob_fl_l` | `0x644fb870` | `0x63ceb000` / 54 | Selected | `+0x208`, then override at `+0x21c` |
| `CDirMode_wob_fh_s` | `0x644fb810` | `0x63ceb0c4` / 32 | Fixed | `+0x68` |
| `CDirmode_wob_fhfa_s` | `0x644fb990` | `0x63ceb0e4` / 52 | Fixed | `+0x138, +0x68` |
| `CDirMode_wob_fa_s` | `0x644fb930` | `0x63ceb118` / 36 | Fixed | `+0x138` |
| `CDirMode_wob_fafl_s` | `0x644fb890` | `0x63ceb13c` / 56 | Fixed | `+0x208, +0x138` |
| `CDirMode_wob_fl_s` | `0x644fb7f0` | `0x63ceb174` / 36 | Fixed | `+0x208` |

## Software result

The fixed getter uses observation record `0x641f6074`. The selected getter uses that same record when the unsigned original mode halfword at `0x640c4b70` is 1 or 2, and record `0x641f65a4` otherwise. The verifier checks the actual root and read order with distinct prepared lane patterns in the records. The caller's fallback is the original incoming r1 word. The receiver in r0 need not be dereferenced by these methods.

The methods read a single measurement word or add two words modulo 2³² and interpret the result as signed. Positive returns zero, negative returns one, and zero returns the unchanged fallback. The neutral two-word case includes cancellation of nonzero inputs. The nonzero paths reload the same lane or pair in that same order before the signed decision. `CDirMode_wob_fl_l` then always reads unsigned halfword +0x21c. If that value exceeds six, it returns the original fallback XOR one regardless of the preceding measurement result. The test checks threshold equality, first above threshold and the maximum halfword, including non-Boolean fallback words.

Each image verifies 4,732 native returns, 364 per ordinary method and 1,456 for the override method. The fixtures check both observation roots, exact signed-word and unsigned-halfword reads, cancellation, and two-word sums that cross the signed endpoint or wrap to zero. Each result comes from the native return. SP and all callee-preserved registers match, the stack canaries remain intact outside observed saves, and the observation records are read-only for guest execution. The private records stand in for observations. No claim is made about how their measurements are acquired or how a downstream caller acts on the result. The three larger `_t` methods remain outside the packet.

All ten exact first-slot S9R functions advance from UNMAPPED to SPEC_READY for these bounded measurement-to-result contracts. No E2240 threshold method, helper, or tag receives credit here.

## Reproduction

Save the Python fences together in `PACKET`. Use Python assertions, Unicorn 2.1.4, Capstone 5.0.7 (distribution 5.0.9), and the corrected image-matched 58,144-row SQLite index. Membership defaults to Git revisions `8acf50fd` and `b90eccb0` and accepts additional refs after the index.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching full receipt SHA-256 `17fe7737c9c4532a833c510e730aed9572cc57c3f5840100e6c2dd8516332ece`.

### verify.py

```python
"""Replay the first virtual slot of the stock MovieContrastAF direction modes."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OFFSETS = (0x68, 0x138, 0x208)
OVERRIDE = 0x63ceb000
FIXED, SWITCHED, SELECT = 0x637da848, 0x637da828, 0x637d8f04
FIRST, SECOND = 0x641f6074, 0x641f65a4
SLOT_FIXED, SLOT_ALTERNATE = 0x645318d4, 0x645318dc
MODE_SLOT, MODE = 0x645ab5c0, 0x640c4b70
STACK, SP, END = 0x19500000, 0x19500900, 0x19600000
REGS = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
# Each row gives exact indexed size, root getter and signed word lanes.
METHODS = {
    0x63ceaf50: (32, SWITCHED, (0,)),
    0x63ceaf70: (52, SWITCHED, (1, 0)),
    0x63ceafa4: (36, SWITCHED, (1,)),
    0x63ceafc8: (56, SWITCHED, (2, 1)),
    OVERRIDE: (54, SWITCHED, (2,)),
    0x63ceb0c4: (32, FIXED, (0,)),
    0x63ceb0e4: (52, FIXED, (1, 0)),
    0x63ceb118: (36, FIXED, (1,)),
    0x63ceb13c: (56, FIXED, (2, 1)),
    0x63ceb174: (36, FIXED, (2,)),
}


def stock(path):
    data = Path(path).read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == SHA
    return data


def selected_record(getter, mode):
    if getter == FIXED:
        return FIRST, [(0x637da850, 4), (SLOT_FIXED, 4)]
    common = [(0x637d8f20, 4), (0x637d8f24, 4), (MODE_SLOT, 4), (MODE, 2)]
    if mode in (1, 2):
        return FIRST, common + [(0x637da844, 4)]
    return SECOND, common + [(0x637da840, 4), (SLOT_ALTERNATE, 4)]


def verify(image):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    code = [(entry,entry+size) for entry,(size,_,_) in METHODS.items()]
    code.extend(((FIXED,FIXED+8),(SWITCHED,SWITCHED+22),(SELECT,SELECT+26)))
    code_pages = {a for lo,hi in code for a in range(lo&~4095,(hi+4095)&~4095,4096)}
    data_pages = {pc&~4095 for pc in (FIRST,SECOND,MODE,SLOT_FIXED,MODE_SLOT)}
    for page in code_pages | data_pages:
        permissions = uc.UC_PROT_READ | (uc.UC_PROT_EXEC if page in code_pages else 0)
        vm.mem_map(page,4096,permissions)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    vm.mem_map(END,4096,uc.UC_PROT_EXEC)
    sentinels=bytes((i*37+19)&255 for i in range(4096))
    reads,writes,calls=[],[],[]

    def instruction(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in allowed),hex(pc)
        if pc in (FIXED,SWITCHED,SELECT):
            calls.append(pc)

    def memory(_,kind,addr,size,value,__):
        if kind==uc.UC_MEM_WRITE:
            assert size==4 and SP-frame<=addr<=SP-4
            writes.append((addr,value&0xffffffff))
        elif STACK<=addr<STACK+4096:
            assert size==4 and SP-frame<=addr<=SP-4
        else:
            reads.append((addr,size))

    vm.hook_add(uc.UC_HOOK_CODE,instruction)
    vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,memory)
    digest=sha256()
    rows={}
    triples=((0,0,0), (1,-1,0), (-1,1,-1), (3,-7,11), (-8,20,-24),
             (2,3,5), (-2,-3,-5), (0,1,0), (-1,0,0), (0,0,-1),
             (0x7fffffff,1,0x7fffffff), (-0x80000000,-1,-0x80000000),
             (-0x80000000,-0x80000000,-0x80000000))
    seeds=tuple(0x23457000+i for i in range(13))
    for entry,(size,getter,lanes) in METHODS.items():
        allowed=[(entry,entry+size),(getter,getter+(8 if getter==FIXED else 22))]
        if getter==SWITCHED:
            allowed.append((SELECT,SELECT+26))
        frame=(8 if size in (32,36) else 16)+(8 if getter==SWITCHED else 0)
        outcomes=Counter()
        for mode in (0,1,2,3,0x101,0x8000,0xffff):
            vm.mem_write(MODE,pack("<H",mode))
            record,getter_reads=selected_record(getter,mode)
            for first in triples:
                second=tuple(first[::-1])
                for base,values in ((record,first),(SECOND if record==FIRST else FIRST,second)):
                    for offset,value in zip(OFFSETS,values):
                        vm.mem_write(base+offset,pack("<i",value))
                for marker in ((0,6,7,0xffff) if entry==OVERRIDE else (0,)):
                    vm.mem_write(record+0x21c,pack("<H",marker))
                    vm.mem_write((SECOND if record==FIRST else FIRST)+0x21c,pack("<H",marker^0xffff))
                    total=sum(first[lane] for lane in lanes)&0xffffffff
                    observation="neutral" if total==0 else "negative" if total&0x80000000 else "positive"
                    read_lanes=(*lanes,*lanes) if total else lanes
                    wanted_reads=[access for lane in read_lanes for access in
                                  (*getter_reads,(record+OFFSETS[lane],4))]
                    if entry==OVERRIDE:
                        wanted_reads.extend((*getter_reads,(record+0x21c,2)))
                    getter_count=len(read_lanes)+int(entry==OVERRIDE)
                    getter_trace=(getter,SELECT) if getter==SWITCHED else (getter,)
                    for fallback in (0,1,0x12345678,0xffffffff):
                        result=fallback if total==0 else int(total>>31)
                        if marker>6:
                            result=fallback^1
                        vm.mem_write(STACK,sentinels)
                        for reg,value in zip(REGS,(seeds[0]^mode,fallback,*seeds[2:])):
                            vm.reg_write(reg,value)
                        vm.reg_write(arm.UC_ARM_REG_SP,SP)
                        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
                        reads.clear()
                        writes.clear()
                        calls.clear()
                        vm.emu_start(entry|1,END,count=150)
                        assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
                        assert tuple(vm.reg_read(reg) for reg in REGS[4:12])==seeds[4:12]
                        assert vm.reg_read(REGS[0])==result
                        assert reads==wanted_reads and calls==list(getter_trace)*getter_count,(hex(entry),mode,reads)
                        shadow=bytearray(sentinels)
                        for address,value in writes:
                            pack_into("<I",shadow,address-STACK,value)
                        assert vm.mem_read(STACK,4096)==shadow
                        outcomes[(hex(record),observation,marker>6)] += 1
                        digest.update(repr((entry,mode,first,marker,fallback,reads,result)).encode())
        assert {category for _,category,_ in outcomes}=={"neutral","negative","positive"}
        rows[hex(entry)]={f"{root}/{kind}/{int(override)}":n for (root,kind,override),n in sorted(outcomes.items())}
    return {"image_sha256":SHA,"native_returns":sum(sum(row.values()) for row in rows.values()),
            "outcomes":rows,"transcript_sha256":digest.hexdigest()}


if __name__=="__main__":
    assert __debug__
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate the MovieContrastAF first virtual method table slots and canonical S9R membership."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import (BASE, FIRST, SECOND, FIXED, SWITCHED, SELECT, METHODS,
                    SLOT_FIXED, SLOT_ALTERNATE, MODE, MODE_SLOT, SHA, stock)

# Address of first virtual slot, literal class suffix, first-slot implementation.
TABLES = (
    (0x644fb7d0, "CDirMode_wob_fa_l", 0x63ceafa4),
    (0x644fb7f0, "CDirMode_wob_fl_s", 0x63ceb174),
    (0x644fb810, "CDirMode_wob_fh_s", 0x63ceb0c4),
    (0x644fb870, "CDirMode_wob_fl_l", 0x63ceb000),
    (0x644fb890, "CDirMode_wob_fafl_s", 0x63ceb13c),
    (0x644fb8b0, "CDirMode_wob_fh_l", 0x63ceaf50),
    (0x644fb8f0, "CDirMode_wob_fhfa_l", 0x63ceaf70),
    (0x644fb930, "CDirMode_wob_fa_s", 0x63ceb118),
    (0x644fb970, "CDirMode_wob_fafl_l", 0x63ceafc8),
    (0x644fb990, "CDirmode_wob_fhfa_s", 0x63ceb0e4),
)


def check(path, index, *refs):
    image = stock(path)
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def word(addr):
        return unpack_from("<I", image, addr-BASE)[0]

    def instruction(pc):
        op, = decoder.disasm(image[pc-BASE:pc-BASE+4], pc, count=1)
        return op.mnemonic, op.op_str

    assert {entry for _, _, entry in TABLES} == METHODS.keys()
    for table, name, entry in TABLES:
        assert word(table-8) == 0 and word(table) == entry | 1
        typeinfo = word(table-4)
        address = word(typeinfo+4)
        expected = f"N6Camera2LC15MovieContrastAF{len(name)}{name}E".encode() + b"\0"
        assert image[address-BASE:address-BASE+len(expected)] == expected

    assert (word(0x637da840) + 0x637da836) & 0xffffffff == SLOT_ALTERNATE
    assert (word(0x637da844) + 0x637da83e) & 0xffffffff == FIRST
    assert (word(0x637da850) + 0x637da84e) & 0xffffffff == SLOT_FIXED
    assert (word(0x637d8f20) + 0x637d8f0c + word(0x637d8f24)) & 0xffffffff == MODE_SLOT
    assert (word(SLOT_FIXED), word(SLOT_ALTERNATE), word(MODE_SLOT) + 0x150) == (FIRST, SECOND, MODE)
    assert instruction(SWITCHED+2) == ("bl", f"#{SELECT:#x}")
    assert instruction(SELECT+8) == ("ldrh.w", "r0, [r3, #0x150]")
    assert unpack_from("<H", image, MODE-BASE)[0] == 0
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        for entry, (size, getter, _) in METHODS.items():
            assert owners.get(entry, "9R") == "9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (entry,)).fetchall() == [
                (size, "code", "prologue")]
            assert not db.execute("SELECT 1 FROM call_edge WHERE callee_va=?", (entry,)).fetchall()
            assert instruction(entry+4)==("bl",f"#{getter:#x}")
    assert instruction(0x63ceb026)==("ldrh.w","r3, [r0, #0x21c]")
    assert instruction(0x63ceb02e)==("eor","r4, r5, #1")
    assert instruction(0x63ceb02c)==("it","hi")
    for ref in refs or ("8acf50fd", "b90eccb0"):
        records = subprocess.check_output(["git","ls-tree","-r","--name-only", ref, "docs/evidence"],text=True)
        assert len([p for p in records.splitlines() if Path(p).name.startswith("2240-")])<=1
        for name in ("leaf-functions", "setting-functions"):
            lines = subprocess.check_output(
                ["git", "show", f"{ref}:docs/avcam-map/{name}.jsonl"], text=True).splitlines()
            assert not METHODS.keys() & {int(json.loads(line)["va"], 0) for line in lines}
        pattern = "|".join(f"{v:x}" for v in METHODS)
        hits = subprocess.run(["git", "grep", "-iEl", pattern, ref, "--", "docs/evidence",
                               "docs/avcam-map/shards", "docs/map/sources"], capture_output=True)
        assert hits.returncode == 1 and not hits.stdout and not hits.stderr
    print(json.dumps({"image": SHA, "typed_method_slots": len(TABLES), "distinct_s9r_rows": len(METHODS)}))


if __name__ == "__main__":
    assert __debug__
    check(*sys.argv[1:])
```

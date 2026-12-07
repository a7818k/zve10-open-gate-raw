# E1791 — EC gamma presets and work-table assembly

[E0505](0505-av-cam-cc-3dlut-and-ec-gamma-pipeline.md) identifies the EC gamma source family. This follow-up uses the 16,674,456-byte ILCE-6400 v2.00 packaged ORIL image at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. It covers preset and work-table preparation before the separate inverse interpolation routine described in [E1788](1788-avcam-color-lut-and-gamma-inverse.md).

| Exact Thumb entry | SQLite size and owner | Proposed maturity |
| --- | --- | --- |
| `0x63ba8158` | 188 bytes, 9R | DECOMPILED |
| `0x63ba8214` | 162 bytes, 9R | SPEC_READY for the built-in workspace assembly ABI |
| `0x63ba8ba8` | 304 bytes, 9R | DECOMPILED |

The three entries are prologue rows in the 58,144-row function denominator. The membership script verifies eight original BL instructions targeting them and runs deterministic shard attribution. The addresses are distinct from E1788 through E1790 and from the eight available per-address ledgers checked locally.

## Category gate

The original helper `0x63ba8158` reads the curve ID at r0+0x639 and, for the ordinary branch, the u32 descriptor code at r1+0x17c. It always clears the byte at `0x641704b8` before testing the curve. Curve IDs 24–29 and 31–35 set that byte to one and return zero. For the other curves, descriptor code `0x2ee` returns one. Code `0x3ff` returns zero and clears the latch at `0x6449e1b0` if its incoming value was one. All 36 curve IDs were crossed with both observed descriptor values and both latch states, for 144 replays checking the return, store order and exact final bytes. The replay requires a supplied descriptor and includes no diagnostic or null-pointer routes.

## Built-in work-table materializer

The helper at `0x63ba8214` selects the first nonzero value of
configuration byte `0x6449aa46` (zero-extended), r0, and r1. The
register inputs and r0 return are full u32 values. Only selected
values 1 and 2 materialize a table. Any other selected value,
including zero, returns unchanged without reading or writing r2.
The three original callers load a fallback byte and store the
returned mode as a full word.

Modes 1 and 2 require r2 to point to a writable, 4-byte-aligned
420-byte workspace disjoint from the active stack and original
source tables. Mode 1 copies 96 little-endian u32 words from
`0x64564cf0` and appends nine u32 words from `0x64564ccc` in
order `1,0,3,2,5,4,7,6,8`. Mode 2 uses `0x64564b4c` and
`0x64564b28`. The final nine words match between the two image
tables. The first 384 destination bytes differ at 17 positions.

Both paths require a valid 8-byte-aligned incoming SP, readable
original data and readable/writable private stack storage. Even
pass-through copies the nine-byte permutation into its private
stack via the original ARM helper before testing the mode. The
replay confirms stack accesses confined to 72 bytes below incoming
SP on pass-through and 76 bytes on materialization, with SP
restored at return in both paths. The caller must not rely on
contents below incoming SP being preserved. Pass-through needs no
mapped destination.

The 32 cases cover all 27 triples of selectors 0–2 and five
pass-through cases with non-small inputs or overrides. The 26
materialization cases assert all 420 output bytes and all 105
ordered 32-bit destination stores, including their values. The six
pass-through cases leave r2 unmapped and require the exact return
and zero destination accesses. The original ARM copy helper at
`0x63ab8098` executes in both paths. The meanings of the appended
words and downstream curve use remain open.

## Alternate preset selection

The helper at `0x63ba8ba8` selects a local preset from three register arguments and an ordinary configuration byte. If r2 is zero, the byte at `0x64334326` decides between preset 3 (zero) and 13 (nonzero). Otherwise, the fixed map for r0 inputs `0,22,24,25,26,27,29,32,33,34,35` is `2,1,4,5,6,7,8,16,16,16,16`. Mode 10 yields 1 or 13 from byte `0x64334327`. Mode 28 yields 9 when r1 is 9, 12, 13 or 14, and yields 10 otherwise on the tested range 9–20. Mode 31 yields 11 for r1 in 10, 15, 16 or 17, 12 for 11, 18, 19 or 20, and 10 for the remaining tested values. The original returns the preset and writes four bytes at `0x6416ff94` containing the preset and the three input bytes in order.

The 132 cases check exact returns and ordered report bytes, toggle both configuration paths, and vary inputs that should leave the chosen result unchanged. Reserved enum values, reporter behavior and named menu semantics remain open.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 in the checkout. The behavior replay only needs the supplied image and Unicorn. From repository root with both scripts available:

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python replay.py "$image" > receipt.json
python -m tools.research.avcam_indexer build "$image" --out artifacts/analysis/ec-work-table-index
PYTHONPATH=. python membership.py "$image" artifacts/analysis/ec-work-table-index/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

Across all three routines the verifier runs 308 cases. The replay starts in Thumb state and returns to a dedicated LR sentinel with limits of 128 instructions per selector case and 2,000 instructions per materialization case. Code, memory and writes must stay within the explicitly supplied scope. No external service is stubbed. An early replay stopped at the first instruction beyond its aligned ARM copy allowlist. The final run includes the original unaligned-source copy tail required for the preset's nine-byte ordering table. Final receipt SHA-256 is `a75bc07626707bd50c1dd5abec08d174612d8462522fa6f975f25e6fdd6801db` on two runs. The replay records bounded software behavior and includes no camera or physical image-response measurement.

### replay.py

```python
"""Replay original EC gamma preset selection and table assembly."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]
    stack_accesses=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if STACK<=addr<addr+n<=STACK+4096:
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
                stack_accesses.append(addr)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert min(stack_accesses)==SP-stack_bytes
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch]


STATE = 0x6416e348
STATE_GOT = 0x645ac434
REPORT = STATE + 0x1c4c
CONTROL = 0x64333ef8 + 0x42e
CONTROL_GOT = 0x645a2554
FLAG = STATE + 0x2170
LATCH = 0x6449e1b0


def record(va, values, expected):
    return [(va+i,1,value) for i,value in enumerate((expected,*values))]


def selector():
    count=0
    fixed={0:2,22:1,24:4,25:5,26:6,27:7,29:8,32:16,33:16,34:16,35:16}
    branches=(9,10,11,12,13,14,15,16,17,18,19,20)
    cases=[(mode,photo,1,out) for mode,out in fixed.items() for photo in (9,14,20)]
    cases.extend((28,photo,1,9 if photo in (9,12,13,14) else 10) for photo in branches)
    cases.extend((31,photo,1,11 if photo in (10,15,16,17) else 12 if photo in
                  (11,18,19,20) else 10) for photo in branches)
    cases.extend((mode,14,0,None) for mode in (0,10,22,28,31,35))
    cases.extend((10,photo,1,None) for photo in (9,14,20))
    for mode,photo,enabled,preset in cases:
        for toggle in (0,1):
            value=preset if preset is not None else 13 if toggle else 1 if enabled else 3
            returned,w,_,_,(out,)=replay(0x63ba8ba8,{0:mode,1:photo,2:enabled},
                ((0x63ba8ba8,0x63ba8cd8),), readonly=((CONTROL,CONTROL+2),),
                original=((CONTROL_GOT,CONTROL_GOT+4),(STATE_GOT,STATE_GOT+4)),
                scratch=((REPORT,REPORT+4),),staged=((CONTROL,bytes([toggle,1-toggle]) if not enabled
                    else bytes([1-toggle,toggle])),(REPORT,b"\xa5"*4)))
            assert returned==value and w==record(REPORT,(mode,photo,enabled),value)
            assert out==bytes([value,mode,photo,enabled])
            count+=1
    return count


def category():
    tested=0
    special={*range(24,30),*range(31,36)}
    for curve in range(36):
        for code in (0x2ee,0x3ff):
            for latch in (0,1):
                expected=int(curve not in special and code==0x2ee)
                clear=curve not in special and code==0x3ff and latch
                expected_writes=[(FLAG,1,0)]
                if curve in special:
                    expected_writes.append((FLAG,1,1))
                if clear:
                    expected_writes.append((LATCH,1,0))
                out,w,_,_,memory=replay(0x63ba8158,{0:A,1:B},((0x63ba8158,0x63ba8214),),
                    readonly=((A+0x639,A+0x63a),(B+0x17c,B+0x180)),
                    scratch=((FLAG,FLAG+1),(LATCH,LATCH+1)),original=((STATE_GOT,STATE_GOT+4),),
                    staged=((A+0x639,bytes([curve])),(B+0x17c,pack("<I",code)),
                            (LATCH,bytes([latch])),(FLAG,b"\xa5")))
                assert out==expected and w==expected_writes
                assert memory==[bytes([curve in special]),bytes([0 if clear else latch])]
                tested+=1
    return tested


def assembler():
    permutation=0x63f7b33e
    assert orig(permutation,9)==bytes((1,0,3,2,5,4,7,6,8))
    override=0x6449aa46
    groups={1:(0x64564ccc,0x64564cf0),2:(0x64564b28,0x64564b4c)}
    got_slots=(0x645a48e0,0x645a8870,0x645a7d98,0x645a82f0,0x645aaec8)
    assert tuple(unpack_from("<I",DATA,slot-BASE)[0] for slot in got_slots)==(
            override,*groups[1],*groups[2])
    samples=[*product(range(3), repeat=3), (3,2,0), (1,2,255), (0,3,0),
             (0x100,2,0), (0,0xffffffff,0)]
    written=0
    for primary,secondary,config in samples:
        chosen=config or primary or secondary
        limit=420
        output=b"\xa5"*limit
        materializes=chosen in groups
        if materializes:
            written+=1
            extras,curve=groups[chosen]
            words=unpack_from("<9I",DATA,extras-BASE)
            output=orig(curve,384)+pack("<9I",*(words[i^1 if i<8 else i] for i in range(9)))
        # ARM memcpy aligns the permutation read down and may load the last containing word.
        ro=((permutation&~3,(permutation+12)&~3),
            *((p,p+(36 if index==0 else 384)) for group in groups.values() for index,p in enumerate(group)),
            *((p,p+4) for p in got_slots))
        # A pass-through run leaves r2 unmapped, proving it is never dereferenced.
        scratch=((DEST,DEST+limit),) if materializes else ()
        staged=((override,bytes([config])),)
        if materializes:
            staged+=((DEST,b"\xa5"*limit),)
        out,w,_,_,actual=replay(0x63ba8214,{0:primary,1:secondary,2:DEST},
                ((0x63ba8214,0x63ba8292),(0x63ab8098,0x63ab829c)),original=(
                    *ro,(0x63ba8294,0x63ba82b0)),
                readonly=((override,override+1),),scratch=scratch,staged=staged,
                limit=2000,stack_bytes=76 if materializes else 72)
        assert out==chosen
        assert actual==([output] if materializes else [])
        expected_writes=[(DEST+4*i,4,value) for i,value in enumerate(unpack_from("<105I",output))]
        assert w==(expected_writes if materializes else [])
    return {"cases":len(samples), "materialized":written, "pass_through":len(samples)-written,
            "stack_depth_bytes":{"materialized":76,"pass_through":72}}


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"curve_selector":selector(),
                      "category_gate":category(),"table_assembly":assembler()},indent=2))
```

### membership.py

```python
"""Verify true entries, direct calls, and deterministic function shard."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)

entries = {0x63ba8158: 188, 0x63ba8214: 162, 0x63ba8ba8: 304}
calls = {
    0x63ba94e8: 0x63ba8158, 0x63ba958c: 0x63ba8158,
    0x63ba9802: 0x63ba8158, 0x63ba9ada: 0x63ba8158,
    0x63ba9500: 0x63ba8214, 0x63ba9a20: 0x63ba8214,
    0x63ba9b1c: 0x63ba8214, 0x63dbbae2: 0x63ba8ba8,
}
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site, target in calls.items():
    (insn,) = disasm.disasm(image[site - BASE:site - BASE + 4], site)
    assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    assert db.execute("SELECT callee_va, kind FROM call_edge WHERE site_va=?",
                      (site,)).fetchone() == (target, "bl")
for va, size in entries.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                      (va,)).fetchone() == (size, "code", "prologue")
    assert owners.get(va, "9R") == "9R"
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```

# E2008 — Panorama row initialization and binary32 steps

The input is the original ILCE-6400 v2.00 ORIL image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-entry index assigns exact entry `0x63d29a1a` (238 bytes) to S9R. The original parent `0x63d2a318` calls this initializer at `0x63d2a334` before E1996's overlap check and the optional E2003 row correction passes.

The parent derives the step pointer from the word at +8 of its metadata subrecord at +0x24. It passes a row descriptor in r0, that step pointer in r1, and the first unsigned byte of its flag record in r2. The descriptor stores its row-table pointer at +0xc, u16 row count at +0x10, and u16 upper extent at +0x14.

Each 12-byte output row is written in the same field order: binary32 x and y at +0/+4, then u16 endpoints at +8/+0xa. Row zero always receives positive zero in both float lanes, the unsigned margin, and `extent − 1 − margin`. This initialization also occurs for a logical row count of zero. Each subsequent row i uses the two binary32 values at the start of step record i−1, with 0x48 bytes between step records. Each new coordinate is `f32(previous_coordinate + step)` in the corresponding lane, rounded separately before the next row. Endpoints stay constant across all rows. At native return r0 points to the last initialized row, so counts zero and one both return the first row pointer.

The contract uses aligned disjoint private records and a private stack. The table has capacity for at least one row and for every row the descriptor requests. The step table supplies all entries used by counts greater than one. The admitted margin is an unsigned byte with `2 × margin < extent`. Steps and cumulative results are finite binary32 values with normal coordinate magnitudes. The oracle includes zero and singleton counts, opposite-signed increments, distinct lane scales, and binary32 tie-then-cancellation cases that separate an iterative binary32 sum from accumulating at higher precision. The 45 complete original calls verify the original row-address helper, 1,062 ordered non-stack reads, 468 ordered stores, full record canaries, r0, SP, r4–r11, and d8. The local contract supports SPEC_READY. The parent and the image transform outside the initializer remain outside this proposal.

The membership verifier pins the entry and incoming BL, and checks the stock caller's argument setup. It found no matching exact grade on merged main `dbc5b7e5` or the open integration #424 at `f0f1bfa0`. A nearby indexed prologue at `0x63d2a724` is excluded because its direct original caller enters at `0x63d2a720`, which has no separate denominator row. There are no proposed tag changes.

## Reproduction

Place both scripts together under `PACKET`. From the repository root use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Optional trailing revisions check additional local heads.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" dbc5b7e5
```

Both original extractions produced receipt SHA-256 `2099b105bbf33055b227cc23faac5a1ccdc363919f95ed551759552c3ba6a9a6`.

### verify.py

```python
"""Replay the original panorama row initializer with an independent binary32 oracle."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, ROW = 0x63d29a1a, 0x63d28804
CODE = ((ENTRY,0x63d29ad6),(ROW,0x63d2880e))
STACK,DESC,TABLE,STEPS,RET = (0x1b000000+i*4096 for i in range(5))
SP = STACK + 0x800
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def f32(value):
    return unpack("<f",pack("<f",value))[0]


def bits(value):
    return unpack("<I",pack("<f",value))[0]


def run(image,count,extent,margin,steps):
    assert 0 <= margin <= 255 and 2*margin < extent <= 65535
    desc = bytearray(b"\xa1"*4096)
    table = bytearray(b"\xb2"*4096)
    inputs = bytearray(b"\xc3"*4096)
    table_offset, step_offset = 0x100, 0x80
    output, source = TABLE+table_offset, STEPS+step_offset
    pack_into("<I",desc,0xc,output)
    pack_into("<H",desc,0x10,count)
    pack_into("<H",desc,0x14,extent)
    for index,(dx,dy) in enumerate(steps):
        pack_into("<ff",inputs,step_offset+0x48*index,dx,dy)

    # Row zero is always initialized, even when the logical count is zero.
    upper = extent - 1 - margin
    reads = [(DESC+0xc,4)]*4 + [(DESC+0x14,2),(DESC+0x10,2)]
    writes = [(output,4,0),(output+4,4,0),(output+8,2,margin),(output+10,2,upper)]
    x = y = 0.0
    for row in range(1,count):
        previous, target, step = output+12*(row-1), output+12*row, source+0x48*(row-1)
        reads.extend(((DESC+0xc,4),(DESC+0xc,4),(step,4),(previous,4),
                      (DESC+0xc,4),(DESC+0xc,4),(step+4,4),(previous+4,4),
                      (DESC+0xc,4),(DESC+0xc,4),(DESC+0x10,2)))
        dx,dy = steps[row-1]
        x,y = f32(x+f32(dx)),f32(y+f32(dy))
        writes.extend(((target,4,bits(x)),(target+4,4,bits(y)),
                       (target+8,2,margin),(target+10,2,upper)))
    expected_table = bytearray(table)
    for address,n,value in writes:
        expected_table[address-TABLE:address-TABLE+n] = value.to_bytes(n,"little")

    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {lo&~4095 for lo,_ in CODE}:
        vm.mem_map(page,4096,u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for p,perms,data in ((STACK,u.UC_PROT_READ|u.UC_PROT_WRITE,None),(RET,u.UC_PROT_READ|u.UC_PROT_EXEC,None),
                         (DESC,u.UC_PROT_READ,desc),(TABLE,u.UC_PROT_READ|u.UC_PROT_WRITE,table),
                         (STEPS,u.UC_PROT_READ,inputs)):
        vm.mem_map(p,4096,perms)
        if data is not None:
            vm.mem_write(p,bytes(data))
    for i,r in enumerate(REG):
        vm.reg_write(r,(DESC,source,margin)[i] if i < 3 else 0x96230000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_D8,0x22558844cc331177)
    actual_reads,actual_writes,visited = [],[],[]

    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        visited.append(pc)

    def access(_,kind,address,n,value,__):
        if SP-40<=address<address+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            actual_writes.append((address,n,value & ((1<<(8*n))-1)))
            assert actual_writes[-1]==writes[len(actual_writes)-1]
        else:
            actual_reads.append((address,n))
            assert actual_reads[-1]==reads[len(actual_reads)-1],(actual_reads,reads)

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(ENTRY|1,RET,count=2000)
    result = output + 12*max(0,count-1)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==result
    assert [vm.reg_read(r) for r in REG[4:12]]==[0x96230000+i for i in range(4,12)]
    assert vm.reg_read(arm.UC_ARM_REG_D8)==0x22558844cc331177
    assert actual_reads==reads and actual_writes==writes
    for page,values in ((DESC,desc),(TABLE,expected_table),(STEPS,inputs)):
        assert vm.mem_read(page,4096)==values
    return [count,extent,margin,steps,result,len(visited),reads,writes]


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def verify(image):
    sequences = (
        ((0,0),)*5,
        ((1.5,-2.25),(-0.125,3.25),(2,-7),(-2.25,0.5),(3.25,5)),
        ((4096,1024),(1/4096,-1/16384),(-4096,-1024),(0.125,0.25),(-0.25,-0.5)),
    )
    cases = [run(image,n,width,margin,steps[:max(0,n-1)])
             for n,(width,margin),steps in product((0,1,2,3,6),((480,0),(180,17),(512,255)),sequences)]
    return {"image_sha256":SHA,"returns":len(cases),
            "field_reads":sum(len(case[-2]) for case in cases),
            "field_writes":sum(len(case[-1]) for case in cases),
            "case_sha256":sha256(json.dumps(cases).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check exact S9R panorama row initializer, incoming branches and known prior credits."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, ENTRY, stock

ROWS={ENTRY:238}
EDGES={ENTRY:((0x63d2a334,0x63d2a318),)}

def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def main(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,caller,"bl") for site,caller in EDGES[va]]
            for site,_ in EDGES[va]:
                i,=d.disasm(image[site-BASE:site-BASE+4],site)
                assert (i.mnemonic,int(i.op_str[1:],0))==("bl",va)
    # The photo parent derives the step pointer from meta+0x24's word at +8,
    # and forwards the first unsigned byte of its flag record.
    expected = (
        ("bl","#0x63d2873a"),("bl","#0x63d2a314"),("ldr","r3, [r4, #0xc]"),
        ("ldrb","r2, [r3]"),("mov","r1, r0"),("mov","r0, r5"),("bl","#0x63d29a1a"),
    )
    for start,end,wanted in ((0x63d2a324,0x63d2a338,expected),
                             (0x63d2873a,0x63d2873e,(("adds","r0, #0x24"),("bx","lr"))),
                             (0x63d2a314,0x63d2a318,(("ldr","r0, [r0, #8]"),("bx","lr")))):
        actual = tuple((i.mnemonic,i.op_str) for i in d.disasm(image[start-BASE:end-BASE],start))
        assert actual == wanted,(hex(start),actual)
    for ref in refs:
        rows=[json.loads(line) for line in git("show",ref+":docs/avcam-map/leaf-functions.jsonl").splitlines()]
        assert not ({int(row["va"],16) for row in rows}&ROWS.keys())
        result=subprocess.run(["git","grep","-inE","|".join(f"{va:08x}" for va in ROWS),ref,"--","docs"],
                              text=True,capture_output=True)
        assert result.returncode==1 and not result.stdout,(ref,result.stderr,result.stdout)
    print(json.dumps({"image_sha256":SHA,"domain":"9R","denominator":58144,
                      "rows":{hex(va):size for va,size in ROWS.items()},
                      "incoming":{hex(va):[[hex(site),hex(caller)] for site,caller in edges]
                                  for va,edges in EDGES.items()},"checked_refs":refs},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["dbc5b7e5"])
```

# E2006 — Imaging snapshot descriptor constructor

The ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns the exact prologue `0x63d3d11e` to S9R with a nominal span of 70 bytes. Its own instructions end after the unconditional tail branch at `0x63d3d160`. The original tail helper returns to the caller.

The incoming direct calls are `0x6392237a`, `0x63926cae` and `0x639295d6`. In the last caller, original literals at `0x63929be8/0x63929bec/0x63929bf0` resolve to the second snapshot `0x64354fe4`, first snapshot `0x64350f04` and destination descriptor `0x6434cc3c` respectively. The caller passes the two snapshot pointers to `0x63d3d7be` at `0x639295ce`, then passes the second snapshot and descriptor to the constructor at `0x639295d6`. The destination's first word therefore points to the second snapshot. E1936 describes the separate later arithmetic which consumes a caller-supplied record. This study grades the descriptor constructor only.

The constructor reads eight u32 words from input r0 offsets `0x3ef4` through `0x3f10` at four-byte intervals. It fills all 188 bytes starting at output r1 with 47 ordered little-endian words. The independent table in the verifier specifies every output word as a source base or one of the eight input words plus a byte displacement, modulo 2³². Output +0 directly preserves the input base. Output +0x58 preserves the input word at +0x3ef4, while output +0x5c adds `0xb70` to the word at input +0x3ef8. The guest never reads through the generated pointers. On return, r0 contains input base + `0x3f00`, r1 still holds the destination, and SP, LR and r4–r11 are restored.

The admitted setup uses separate aligned readable input slots, aligned writable output and a private writable stack. Replay enters the exact prologue, executes all eight original local helpers, and verifies native return, exact ordered non-stack accesses, the full read-only source page, and output canaries. Fixtures use the original caller addresses and two relocated base pairs. Independent changes to each input slot distinguish every field dependency. The 30 cases verify 240 source reads and 1,410 descriptor writes. The evidence supports SPEC_READY for this bounded constructor. Scheduling, descriptor pointee semantics and rendering remain outside the replay.

The membership verifier checks exact S9R index ownership, incoming BL sites and the stock caller literals and instructions. The publication audit found no duplicate exact function grade in main `dbc5b7e5`, #412, or open PR diffs #413 through #421. No tag grades change.

## Reproduction

Place the two scripts together under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. Additional Git refs can be passed after the index to check available peer heads.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" dbc5b7e5
```

Both stock extractions produced receipt SHA-256 `fc5bf234e80714e33e72fca8424e208ed0dcb924b2d2ff13f570cd3cb12e3fc2`.

### verify.py

```python
"""Execute the original imaging descriptor constructor and its private helpers."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY = 0x63d3d11e
CODE = (0x63d3cfa0,0x63d3d164)
STACK, RET = 0x18000000,0x18001000
SP = STACK + 0x800
REGS = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
# Each destination word, source bank, byte displacement, in original write order.
PLAN = (
    (0x04,0,0x948),(0x00,0,0),(0x08,0,0x994),(0x0c,0,0x266c),
    (0x10,0,0x2d24),(0x20,0,0x2da0),(0x18,0,0x2f8c),(0x14,0,0x3054),
    (0x1c,0,0x3258),(0x24,0,0x3268),(0x28,0,0x356c),(0x2c,0,0x35cc),
    (0x30,0,0x38c8),(0x34,0,0x39e8),(0x54,0,0x3f14),(0x78,0,0x3254),
    (0x7c,0,0x2f84),(0x58,1,0),(0x84,0,0x289c),(0x60,0,0x2d18),
    (0x88,0,0x35b4),(0x9c,0,0x2d44),(0xac,0,0x3040),(0x68,0,0x2d43),
    (0x70,0,0x39c8),(0x90,0,0x2d38),(0x94,0,0x38c4),(0xa0,0,0x2d9e),
    (0xa4,0,0x39c4),(0xb4,0,0x3094),(0xb8,0,0x3a10),
    (0x5c,2,0xb70),(0x38,2,0),(0x80,2,0x748),
    (0x64,3,0x1a8),(0x3c,3,0),(0x8c,3,0x1a4),
    (0x40,4,0),(0x6c,4,0x11d8),(0x98,4,0x234),
    (0x44,5,0),(0xa8,5,2),(0x48,6,0),(0x74,6,0xea8),(0xb0,6,0x44),
    (0x4c,7,0),(0x50,8,0),
)
SLOTS = (0x3ef4,0x3ef8,0x3efc,0x3f00,0x3f04,0x3f08,0x3f0c,0x3f10)


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def run(image, source, dest, words):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in (0x63d3c000,0x63d3d000):
        vm.mem_map(page,4096,u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_READ | u.UC_PROT_EXEC)
    # Map the eight input words only. Generated pointers are never dereferenced.
    source_page = (source + SLOTS[0]) & ~4095
    source_record = bytearray(b"\x97"*4096)
    dest_page = dest & ~4095
    dest_record = bytearray(b"\xa5"*4096)
    for offset,word in zip(SLOTS,words):
        pack_into("<I",source_record,source+offset-source_page,word)
    vm.mem_map(source_page,4096,u.UC_PROT_READ)
    vm.mem_write(source_page,bytes(source_record))
    vm.mem_map(dest_page,4096,u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(dest_page,bytes(dest_record))
    expected_reads = [(source+offset,4) for offset in SLOTS]
    expected_writes = [(dest+offset,4,((source,*words)[bank]+delta)&0xffffffff)
                       for offset,bank,delta in PLAN]
    assert {address for address,_,_ in expected_writes}==set(range(dest,dest+0xbc,4))
    for address,_,value in expected_writes:
        pack_into("<I",dest_record,address-dest_page,value)
    for i,register in enumerate(REGS):
        vm.reg_write(register,(source,dest)[i] if i<2 else 0x92710000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes,visited = [],[],[]

    def code(_,pc,n,__):
        assert CODE[0]<=pc<pc+n<=CODE[1],hex(pc)
        visited.append(pc)

    def access(_,kind,address,n,value,__):
        if SP-40<=address<address+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            writes.append((address,n,value&0xffffffff))
            assert writes[-1]==expected_writes[len(writes)-1]
        else:
            reads.append((address,n))
            assert reads[-1]==expected_reads[len(reads)-1]

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(ENTRY|1,RET,count=220)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(arm.UC_ARM_REG_LR)==RET|1
    # Tail helper leaves the adjusted source pointer in r0.
    assert vm.reg_read(REGS[0])==(source+0x3f00)&0xffffffff
    assert vm.reg_read(REGS[1])==dest
    assert [vm.reg_read(r) for r in REGS[4:12]]==[0x92710000+i for i in range(4,12)]
    assert reads==expected_reads and writes==expected_writes
    assert vm.mem_read(source_page,4096)==source_record
    assert vm.mem_read(dest_page,4096)==dest_record
    assert {0x63d3cfa0,0x63d3d098,0x63d3d0b0,0x63d3d0c8,0x63d3d0e2,
            0x63d3d0f2,0x63d3d10a,0x63d3d114}<=set(visited)
    return [source,dest,words,len(visited),reads,writes]


def verify(image):
    cases = []
    for source,dest in ((0x64354fe4,0x6434cc3c),(0x21001024,0x21009004),(0x230009fc,0x2300a134)):
        nominal = tuple(0x24001000 + 0x4000*i for i in range(8))
        cases.append(run(image,source,dest,nominal))
        cases.append(run(image,source,dest,nominal[::-1]))
        for i in range(8):
            shifted = list(nominal)
            shifted[i] += 0x1000
            cases.append(run(image,source,dest,tuple(shifted)))
    return {"image_sha256":SHA,"returns":len(cases),"source_word_reads":8*len(cases),
            "descriptor_word_writes":47*len(cases),"case_sha256":sha256(json.dumps(cases).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check exact S9R descriptor row, incoming branches and known prior credits."""
import json
from pathlib import Path
import sqlite3
import subprocess
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, ENTRY, stock

ROWS={ENTRY:70}
EDGES={ENTRY:((0x6392237a,0x639220a0),(0x63926cae,0x63926108),(0x639295d6,0x63927134))}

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
    color_caller = {i.address: (i.mnemonic, i.op_str) for i in
                    d.disasm(image[0x639295b8-BASE:0x639295da-BASE],0x639295b8)}
    assert color_caller == {
        0x639295b8:("ldr.w","sb, [pc, #0x62c]"),
        0x639295bc:("ldr.w","r8, [pc, #0x62c]"),
        0x639295c0:("ldr.w","r7, [pc, #0x62c]"),
        0x639295c4:("add","sb, pc"),
        0x639295c6:("add","r8, pc"),
        0x639295c8:("mov","r0, sb"),
        0x639295ca:("mov","r1, r8"),
        0x639295cc:("add","r7, pc"),
        0x639295ce:("bl","#0x63d3d7be"),
        0x639295d2:("mov","r0, sb"),
        0x639295d4:("mov","r1, r7"),
        0x639295d6:("bl","#0x63d3d11e"),
    }
    for literal, add, pointer in ((0x63929be8,0x639295c4,0x64354fe4),
                                  (0x63929bec,0x639295c6,0x64350f04),
                                  (0x63929bf0,0x639295cc,0x6434cc3c)):
        assert (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff==pointer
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

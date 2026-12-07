# E2077 — Native distortion fallback empty return and occupied object boundary

The corrected stock index contains an exact 200-byte S9R prologue at
`0x63d9ee36`. Its single indexed caller is the S2C distortion owner
`0x63b087d8`, through original BL `0x63b08bba`. That owner references
`FC/Alg/fc_alg_distortion.cpp` at `0x63f6fc48`. The replay enters the
fallback directly. Membership verifies the attribution without replaying
the surrounding S2C function.

The fallback reads a word at input record `+0x478` and compares it
with the address of that very field. In the empty fixture, the word is
the original sentinel address. The native comparison is equal, the
occupied block is skipped, and the original epilogue returns R0=0
with restored SP, R4 and R5. The object record is read-only.

For the occupied fixture, the word addresses a private node.
The original path loads the object pointer from node+8 and then
loads the object's first word, a table pointer. It reaches
`0x63d9ee52` with R0 and R5 equal to that object pointer and R3
holding the table address. The replay stops before the instruction
that reads the slot at table+0x18. The table is unmapped and contains
no callback. Membership verifies the following `BLX r3` at
`0x63d9ee54`. No indirect call or invented callback return occurs.
The occupied object's provenance, subsequent arithmetic, updates
and completion remain outside this bounded fixture.

Two direct copy helpers provide separate native observations.
The original call at `0x63d9ee5c` targets `0x63cd3bae`, which
copies four halfwords from source+4 through +0xa to the same
destination offsets. The original calls at `0x63d9ee86`,
`0x63d9ee9a`, `0x63d9eeae` and `0x63d9eec2` target
`0x63d98254`, which copies two halfwords at +4 and +6. Independent
direct calls on private, disjoint records verify exact ordered
loads and stores, untouched bytes and real returns with R0
preserved. The copies were not executed from the occupied fallback.
Neither leaf has an exact index row. E1866 also shows the first as
a dependency. No separate grade is proposed for them, for the list
helpers or for the S2C caller.

Both original ILCE-6400 v2.00 extractions have 16,674,456 bytes at
base `0x635c6000` and SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Each receipt covers three empty returns, three occupied pre-slot
stops and twelve direct copy returns. The receipts are byte-identical,
SHA-256 `18d15540fb8e5c1c0beb37563a255e9ef4fef0664c2d704b2a1d9d40559d1a8f`.
The exact-address credit audit found no prior attribution for
`0x63d9ee36` on `c11afe60` or `14eada64`. The bounded empty and
occupied observations support `LOCATED` only.

From the repository root, set `PACKET` to the directory containing
both scripts, `IMAGE_A` and `IMAGE_B` to independent stock
extractions and `INDEX_DIR` to a fresh index directory.
Use Capstone 5.0.7 and Unicorn 2.1.4.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
PYTHONPATH=. python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" c11afe60 14eada64
python "$PACKET/verify.py" "$IMAGE_A" > "$PACKET/receipt.json"
python "$PACKET/verify.py" "$IMAGE_B" > "$PACKET/receipt-repeat.json"
cmp "$PACKET/receipt.json" "$PACKET/receipt-repeat.json"
shasum -a 256 "$PACKET/receipt.json"
```

### verify.py

```python
"""Replay the empty distortion fallback and its local occupied-path boundary."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, BOUNDARY = 0x63d9ee36, 0x63d9ee52
COPY = ((0x63d98254, 0x63d9825e, 2), (0x63cd3bae, 0x63cd3bc0, 4))
STACK, RECORD, NODE, ITEM, TABLE, END = (0x13000000, 0x13002000, 0x13003000,
                                       0x13004000, 0x13005000, 0x13006000)
SP = STACK+0x800
WINDOWS = ((ENTRY, 0x63d9eee2), (0x63d9cc56, 0x63d9cc80),
           (0x63d9c040, 0x63d9c056), (0x63d9c0e2, 0x63d9c0e6))
R0, R1, R3, R4, R5 = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R3,
                      a.UC_ARM_REG_R4, a.UC_ARM_REG_R5)


def machine(image, windows):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {pc&~4095 for lo, hi in windows for pc in (lo, hi-1)}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(END, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, END|1)
    return vm


def fallback(image, record, node, item):
    vm = machine(image, WINDOWS)
    occupied = node != record+0x478
    for page in {address&~4095 for address in (record, node, item) if address}:
        vm.mem_map(page, 4096, u.UC_PROT_READ)
    vm.mem_write(record+0x478, pack("<I", node))
    allowed_data = {(record+0x478, 4)}
    if occupied:
        vm.mem_write(node+8, pack("<I", item))
        vm.mem_write(item, pack("<I", TABLE))
        allowed_data |= {(node+8,4),(item,4)}
    vm.reg_write(R0, record)
    vm.reg_write(R4, 0xa4a4a4a4)
    vm.reg_write(R5, 0xa5a5a5a5)
    path, reads = [], []

    def step(cpu, pc, width, _):
        path.append(pc)
        if pc == BOUNDARY:
            assert occupied
            cpu.emu_stop()
        else:
            assert any(lo <= pc < pc+width <= hi for lo, hi in WINDOWS), hex(pc)

    def read(cpu, kind, address, size, value, _):
        if not SP-0x50 <= address < address+size <= SP:
            assert (address,size) in allowed_data
            reads.append((address,size))

    def write(cpu, kind, address, size, value, _):
        assert SP-0x50 <= address < address+size <= SP

    vm.hook_add(u.UC_HOOK_CODE, step)
    vm.hook_add(u.UC_HOOK_MEM_READ, read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(ENTRY|1, END, count=150)
    assert vm.reg_read(a.UC_ARM_REG_PC) == (BOUNDARY if occupied else END)
    assert reads == [(record+0x478,4)] + ([(node+8,4),(item,4)] if occupied else [])
    if occupied:
        assert path[-2:] == [0x63d9ee50, BOUNDARY]
        assert vm.reg_read(R0) == vm.reg_read(R5) == item
        assert vm.reg_read(R3) == TABLE
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP-24
    else:
        assert path[-1] == 0x63d9eee0 and vm.reg_read(R0) == 0
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert (vm.reg_read(R4),vm.reg_read(R5)) == (0xa4a4a4a4,0xa5a5a5a5)
    return {"occupied": occupied, "record": hex(record), "reads": [hex(x) for x,_ in reads],
            "stop": hex(BOUNDARY if occupied else END)}


def copies(image, entry, limit, count, values):
    vm = machine(image, ((entry, limit),))
    vm.mem_map(RECORD, 4096, u.UC_PROT_READ)
    vm.mem_map(NODE, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(RECORD, b"\xd2"*4 + pack("<"+"H"*count, *values))
    vm.mem_write(NODE, b"\xa6"*16)
    vm.reg_write(R0, NODE)
    vm.reg_write(R1, RECORD)
    reads, writes = [], []

    def step(cpu, pc, width, _):
        assert entry <= pc < pc+width <= limit, hex(pc)

    def read(cpu, kind, address, size, value, _):
        reads.append((address,size))

    def write(cpu, kind, address, size, value, _):
        writes.append((address,size,value))

    vm.hook_add(u.UC_HOOK_CODE, step)
    vm.hook_add(u.UC_HOOK_MEM_READ, read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(entry|1, END, count=32)
    assert vm.reg_read(a.UC_ARM_REG_PC) == END
    assert vm.reg_read(a.UC_ARM_REG_SP) == SP and vm.reg_read(R0) == NODE
    assert reads == [(RECORD+4+2*i,2) for i in range(count)]
    assert writes == [(NODE+4+2*i,2,value) for i,value in enumerate(values)]
    final = bytes(vm.mem_read(NODE, 16))
    assert final == b"\xa6"*4 + pack("<"+"H"*count, *values) + b"\xa6"*(12-count*2)
    return [hex(entry),list(values),final.hex()]


def verify(image):
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    paths = [fallback(image, RECORD+offset, RECORD+offset+0x478, 0) for offset in (0,0x100,0x200)]
    paths += [fallback(image, RECORD+offset, NODE+offset, ITEM+offset) for offset in (0,0x100,0x200)]
    values = (0,1,255,256,32768,65535)
    copied = [copies(image, entry, limit, count, tuple(values[(i+j)%len(values)] for j in range(count)))
              for entry,limit,count in COPY for i in range(len(values))]
    return {"image_sha256": SHA,"paths": paths,"copy_returns": copied}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()), indent=2))
```

### membership.py

```python
"""Check distortion ownership, source identity, direct edges and exact prior rows."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards
from verify import BASE, BOUNDARY, COPY, ENTRY, SHA

OWNER, CALL, LABEL, XREF = 0x63b087d8, 0x63b08bba, 0x63f6fc48, 0x63b08a1c
EDGES = ((CALL,ENTRY),(0x63d9ee5c,0x63cd3bae),(0x63d9ee86,0x63d98254),
         (0x63d9ee9a,0x63d98254),(0x63d9eeae,0x63d98254),(0x63d9eec2,0x63d98254))


def verify(image,index,refs):
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    capstone = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def insn(pc):
        op = next(capstone.disasm(image[pc-BASE:pc-BASE+4],pc))
        return op.mnemonic,op.op_str

    assert insn(BOUNDARY) == ("ldr", "r3, [r3, #0x18]")
    assert insn(BOUNDARY+2) == ("blx", "r3")
    assert insn(0x63d9eee0) == ("pop", "{r1, r2, r3, r4, r5, pc}")
    assert image[LABEL-BASE:].startswith(b"FC/Alg/fc_alg_distortion.cpp\0")
    for pc,target in EDGES:
        assert insn(pc) == ("bl", f"#{target:#x}")
    with shards._connect(index) as db:
        data = shards._signals(db)
        domains = shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"] == SHA and len(data["functions"]) == 58144
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall() == [(200,"code","prologue")]
        assert domains.get(ENTRY,"9R") == "9R" and domains.get(OWNER) == "2C"
        assert db.execute("SELECT caller_va,site_va FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall() == [(OWNER,CALL)]
        assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=? AND site_va=?",(OWNER,LABEL,XREF)).fetchone()
        for addr,_,_ in COPY:
            assert not db.execute("SELECT 1 FROM function WHERE va=?",(addr,)).fetchone()
    for ref in refs:
        result = subprocess.run(["git","grep","-ni","63d9ee36",ref,"--","docs/evidence","docs/avcam-map"],
                                capture_output=True,text=True)
        assert result.returncode == 1 and not result.stdout, result.stdout
    return {"prior_revisions":refs,"entry":hex(ENTRY),"size":200,"owner":hex(OWNER),
            "excluded_unindexed_copies":[hex(addr) for addr,_,_ in COPY]}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or ["c11afe60","14eada64"]),indent=2))
```

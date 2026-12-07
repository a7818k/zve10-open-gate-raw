# E2031 — Panorama configuration record defaults

The pinned ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

## Still-composition tags

E1799 and E1819 establish the original `cmp_fill` report xref at call `0x638b9fd2`, with sole stock format `0x63f085c5`. The caller's zero-result path bypasses the report. The existing evidence supplies the renderer result across its stop boundary. A new renderer-produced result and formatted handoff have not been established here. `cmp_fill` remains LOCATED.

The sole stock formats for `cmp_fill_validArea` and `cmp_resizeMirror` are `0x63f085f9` and `0x63f08622`. Their tokens each occur once. The corrected index reports no inferred xrefs, consistent with E1842 and the prior composition hold. The index also misses the known native `cmp_fill` xref, so index absence cannot establish dead code. There is no new source attribution for either tag. Both remain UNMAPPED.

## Two native panorama record initializers

The original panorama configuration constructor begins at `0x638b9928` and reaches its indexed prologue at `0x638b992e`. It supplies r0 = object+0x28 at BL `0x638b994a` and r0 = object+0x34 at BL `0x638b9952`. The corrected index assigns each exact callee to S9R. Neither appears in the prior records or function ledgers at `d6f385ec`. Both call the same original local initializer at `0x63d29b36`. Its first two writes are byte 2 at +0 and halfword 16 at +2.

| Exact entry | Indexed bytes | Subsequent ordered stores as offset / width / value |
| --- | ---: | --- |
| `0x63d29b40` | 24 | +4 / 1 / 3, +5 / 1 / 2, +8 / 4 / 0xfffffffe |
| `0x63d29b58` | 46 | +4 / 2 / 2, +8 / 2 / 2, +6 / 2 / 1, +0xa / 2 / 0, +0xc / 1 / 0, +0xe / 2 / 0, +0x10 / 1 / 0 |

The first layout matches the offsets and widths of E2003's margin, overlap allowance, row-distance bytes and mask. This identifies a related default layout. Propagation of this exact constructed record into a downstream row adjustment is outside the replay. The second extent is bounded by its last byte store, and the indexed span includes instructions after its return. Those following instructions are excluded from the proof.

Each verified entry accepts a word-aligned writable private subrecord with at least 12 or 17 accessible bytes, respectively. With a separate private stack, both return the input pointer in r0, restore r4 and SP, and leave all other checked bytes unchanged. The fixture varies record placement and preexisting byte patterns, checks exact ordered writes, and allows code only through each entry and their common initializer. The two complete local memory contracts support SPEC_READY. There is no new grade for the common initializer or the constructor. The same constructor calls the two-word constant initializer at `0x63d29b78` for object+0x48. Its stock little-endian values are `0x40000000` and `0x3f000000` (binary32 2.0 and 0.5). It and the sibling subrecord initializers lack exact index rows at `0x63d29b1a`, `0x638b98d4` and `0x638b98f8`.

## Reproduction

Place both scripts under `PACKET`. Run with Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-row SQLite index from the repository root.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" d6f385ec
```

The 32 native returns reproduced byte-identical receipts with SHA-256 `3d66aed50f9a4ea7a2864a62127f40ef2eda174f70b4c2917358b8381e80cd6d`.

### verify.py

```python
"""Replay two stock panorama configuration record initializers."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRIES=(0x63d29b40,0x63d29b58)
COMMON=((0,1,2),(2,2,16))
WRITES=(COMMON+((4,1,3),(5,1,2),(8,4,0xfffffffe)),
        COMMON+((4,2,2),(8,2,2),(6,2,1),(10,2,0),(12,1,0),(14,2,0),(16,1,0)))
RANGES=((0x63d29b36,0x63d29b40),(ENTRIES[0],0x63d29b58),(ENTRIES[1],0x63d29b78))
DATA,STACK,RET=0x1e000000,0x1e001000,0x1e002000
SP=STACK+0x800


def stock(path):
    blob=Path(path).read_bytes()
    assert __debug__ and len(blob)==16_674_456 and sha256(blob).hexdigest()==SHA
    return blob


def replay(blob,variant,offset,seed):
    entry=ENTRIES[variant]
    pointer=DATA+offset
    before=bytearray((seed+13*i)&255 for i in range(128))
    expected=before.copy()
    writes=[(pointer+o,n,v) for o,n,v in WRITES[variant]]
    for o,n,v in WRITES[variant]:
        expected[offset+o:offset+o+n]=v.to_bytes(n,"little")
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    page=entry&~4095
    vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(page,blob[page-BASE:page-BASE+4096])
    for page,perms in ((DATA,u.UC_PROT_READ|u.UC_PROT_WRITE),
                       (STACK,u.UC_PROT_READ|u.UC_PROT_WRITE),
                       (RET,u.UC_PROT_READ|u.UC_PROT_EXEC)):
        vm.mem_map(page,4096,perms)
    vm.mem_write(DATA,bytes(before))
    vm.reg_write(arm.UC_ARM_REG_R0,pointer)
    vm.reg_write(arm.UC_ARM_REG_R4,0x41414141)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    actual=[]
    trace=[]
    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in (RANGES[0],RANGES[variant+1]))
        trace.append(pc)
    def memory(cpu,kind,address,n,value,_):
        if SP-8<=address<address+n<=SP:
            return
        assert kind==u.UC_MEM_WRITE
        actual.append((address,n,value&((1<<(8*n))-1)))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=32)
    assert trace.count(RANGES[0][0])==1 and actual==writes
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(arm.UC_ARM_REG_R0)==pointer
    assert vm.reg_read(arm.UC_ARM_REG_R4)==0x41414141
    assert vm.mem_read(DATA,128)==expected
    return [entry,pointer,seed,actual,trace]


def main(blob):
    rows=[replay(blob,variant,offset,seed) for variant in range(2)
          for offset in (4,20,44,88) for seed in (0,0x55,0xaa,0xff)]
    print(json.dumps({"image_sha256":SHA,"returns":len(rows),
                      "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Confirm exact panorama initializer rows and composition-tag baseline."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRIES, SHA, stock

TAGS={"cmp_fill":(0x63f085c5,"LOCATED"),"cmp_fill_validArea":(0x63f085f9,"UNMAPPED"),
      "cmp_resizeMirror":(0x63f08622,"UNMAPPED")}
EDGES=((0x638b994a,0x638b992e),(0x638b9952,0x638b992e))


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(a):
        op=next(decoder.disasm(image[a-BASE:a-BASE+4],a))
        return op.mnemonic,op.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for i,(entry,size) in enumerate(zip(ENTRIES,(24,46))):
            edge=EDGES[i]
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[(size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=?",(entry,)).fetchall()==[edge]
            assert insn(edge[0])==("bl",f"#{entry:#x}")
            assert insn(edge[0]-4)==("add.w",f"r0, r4, #{(0x28,0x34)[i]:#x}")
            assert insn(entry+4)==("bl","#0x63d29b36")
        for tag,(va,_) in TAGS.items():
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(va,)]
            assert db.execute("SELECT function_va FROM string_ref WHERE string_va=?",(va,)).fetchall()==[]
            assert image.count(f"[{tag}]".encode())==1
    for ref in refs:
        path="docs/avcam-map/shards/S2C_isp_imaging.json"
        rows=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        assert {r["tag"]:(r["strings"],r["state"]) for r in rows if r["tag"] in TAGS}=={
            tag:(1,state) for tag,(_,state) in TAGS.items()}
        for entry in ENTRIES:
            result=subprocess.run(["git","grep","-il",f"{entry:x}",ref,"--","docs"],capture_output=True)
            assert result.returncode==1,result.stdout
    return {"entries":[hex(a) for a in ENTRIES],"shard":"9R","refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["d6f385ec"]),indent=2))
```

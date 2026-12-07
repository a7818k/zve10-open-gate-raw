# E2056 — Panorama sweep admission report arguments

The packaged ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0782 verifies selected original report calls. E1937 verifies the original geometric admission decisions. This replay joins those observations for the bounded first local report, using original instructions from each entry with private records.

The start owner `0x638babc0` uses mode, subtype, width and height at +8, +0xc, +0xe and +0x10. The end owner `0x638bae10` uses the fields at +0x20, +0x24, +0x26 and +0x28. The first report operands are the stock format pointer, status 1, the original source filename `still_cnt_panoramaSweep.cpp` at `0x63f08903`, and the exact source line below.

| Condition on the tested mode and subtype domain | Start report BL and line | End report BL and line |
| --- | --- | --- |
| Mode 0 with dimensions 1920×1080 | 0x638bac0e / 0x8e | 0x638bae7a / 0x301 |
| Mode 1 with dimensions 1920×1080 and subtype 2–3 | 0x638bac3c / 0x96 | 0x638baeac / 0x309 |
| Mode 2–3 with subtype 2–3 | 0x638bac6a / 0x84 | 0x638baefc / 0x2f7 |
| Mode 2–3 with subtype 0–1 and other dimensions | 0x638bac6a / 0xa5 | 0x638baefc / 0x318 |
| Mode 4 absent the combination of dimensions 10480×4096 and subtype 2–3 | 0x638bac6a / 0x9e | 0x638baefc / 0x311 |

Each path in the table reaches the original logger BL before the harness stops. The native path selects the source line even when multiple checks share the same BL. The two sole formats used in these windows are the early `Err` formats at `0x63f088da` (start) and `0x63f0899e` (end). Other tested combinations reach the next local stage at `0x638bac8e` or `0x638baf04` before a report. The verifier covers modes 0–4 and subtypes 0–3, crosses both exact dimension pairs with one-axis neighbors and 640×480, and verifies the descriptor remains unchanged. No logger, later stage or external callee executes.

These observations complete the early admission operand matrix on this fixture domain. The canonical `PanoramaSweepStart` tag contains four formats, and `PanoramaSweepEnd` contains two. The remaining post-stage formats depend on statuses that have no verified in-scope original producer in this packet. E1878 already verifies all eight `UpdateSweepCanvas` format references and selected local status selection and latching. No grade change is proposed for any of the three tags.

## Reproduction

Place both scripts under `PACKET` and run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected SQLite index. The membership default is merged baseline `14eada64`. It also passed against `a709aa0c`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Each extraction reproduced 280 cases, with 168 first-report operand stops and 112 next-stage stops. Twin receipt SHA-256 is `8259014bd471c99bbb9d6c67b3cab51ce57ff56e4964d8320e078a2f72c2d145`.

Membership verifies canonical format counts of four and two, both incoming calls, the six guarded logger calls, and the ten original format and source pointer preparations. Five admitted controls per owner independently reproduce the next-stage stop under membership. Both baseline rows remain LOCATED.

### verify.py

```python
"""Verify original panorama admission outcomes through the first report edge."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNERS=(0x638babc0,0x638bae10)
LIMITS=(0x638bac8e,0x638baf04)
FORMATS=(0x63f088da,0x63f0899e)
CALLS=((0x638bac0e,0x638bac3c,0x638bac6a,0x638bac6a,0x638bac6a),
       (0x638bae7a,0x638baeac,0x638baefc,0x638baefc,0x638baefc))
LINES=((0x8e,0x96,0x84,0xa5,0x9e),(0x301,0x309,0x2f7,0x318,0x311))
REC,STACK,RET=0x1ef00000,0x1ef01000,0x1ef02000
SP=STACK+0x800
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(4))


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def route(mode,sub,width,height):
    standard=(width,height)==(1920,1080)
    if mode==0:
        return 0 if standard else None
    if mode==1:
        return 1 if standard and sub>=2 else None
    if mode in (2,3):
        return 2 if sub>=2 else (None if standard else 3)
    assert mode==4
    return None if (width,height)==(10480,4096) and sub>=2 else 4


def replay(image,owner,mode,sub,width,height):
    start,advance=OWNERS[owner],LIMITS[owner]
    case=route(mode,sub,width,height)
    expected_pc=advance if case is None else CALLS[owner][case]
    record=bytearray(b"\xa5"*96)
    off=8 if owner==0 else 0x20
    pack_into("<IBxHH",record,off,mode,sub,width,height)
    if owner==1:
        pack_into("<II",record,0,0,0)
        pack_into("<I",record,0x18,0)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in (0x638ba000,0x638bb000):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(REC,4096,u.UC_PROT_READ)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(REC,bytes(record))
    vm.reg_write(REG[0],REC)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    allowed={*CALLS[owner],advance}
    stops=[]
    def code(cpu,pc,size,_):
        assert start<=pc<=advance,(hex(start),hex(pc))
        if pc in allowed:
            assert pc==expected_pc
            stops.append(pc)
            cpu.emu_stop()
    def write(cpu,kind,addr,n,value,_):
        assert SP-88<=addr<addr+n<=SP
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    vm.emu_start(start|1,RET,count=120)
    assert stops==[expected_pc] and vm.reg_read(arm.UC_ARM_REG_PC)==expected_pc
    assert vm.mem_read(REC,len(record))==record
    observed=[]
    if case is not None:
        observed=[vm.reg_read(reg) for reg in REG]
        assert observed==[FORMATS[owner],1,0x63f08903,LINES[owner][case]]
    return [owner,mode,sub,width,height,expected_pc,observed]


def verify(image):
    rows=[replay(image,owner,mode,sub,width,height)
          for owner,mode,sub,(width,height) in product(range(2),range(5),range(4),
              ((1920,1080),(1919,1080),(1920,1079),(10480,4096),(10479,4096),(10480,4095),(640,480)))]
    return {"image_sha256":SHA,"cases":len(rows),"first_report_edges":sum(bool(x[-1]) for x in rows),
            "next_local_stage":sum(not x[-1] for x in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Authenticate E2056 report edges, positive controls and canonical S9R grades."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CALLS, FORMATS, LIMITS, OWNERS, SHA, replay, stock

TAGS=("PanoramaSweepStart","PanoramaSweepEnd")
MEMBERS=((0x63f088da,0x63f0891f,0x63f0894b,0x63f08978),(0x63f0899e,0x63f089c5))
INCOMING=((0x635cd65a,0x635cd450),(0x63d34678,0x63d3453c))
PREP=(
    ((0x638bac00,0x638bac08,0x638bac04,0x638bac0c),
     (0x638bac30,0x638bac38,0x638bac34,0x638bac3a),
     (0x638babe0,0x638babe8,0x638babe4,0x638babea),
     (0x638bac80,0x638bac88,0x638bac84,0x638bac8a),
     (0x638bac5e,0x638bac66,0x638bac62,0x638bac68)),
    ((0x638bae6a,0x638bae74,0x638bae6e,0x638bae78),
     (0x638bae9e,0x638baea8,0x638baea2,0x638baeaa),
     (0x638bae48,0x638bae52,0x638bae4c,0x638bae54),
     (0x638baeee,0x638baef8,0x638baef2,0x638baefa),
     (0x638baed0,0x638baeda,0x638baed4,0x638baedc)),
)


def verify(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        op=next(decoder.disasm(image[va-BASE:va-BASE+4],va))
        return op.mnemonic,op.op_str

    def pic(load,add,reg):
        mnemonic,operands=insn(load)
        assert mnemonic=="ldr" and operands.startswith(f"{reg}, [pc, #")
        assert insn(add)==("add",f"{reg}, pc")
        offset=int(operands.split("#")[1][:-1],0)
        literal=((load+4)&~3)+offset
        return (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff

    details={}
    source=b"still_cnt_panoramaSweep.cpp\0"
    source_va=0x63f08903
    assert image[source_va-BASE:source_va-BASE+len(source)]==source
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        for i,tag in enumerate(TAGS):
            assert tuple(x[0] for x in db.execute(
                "SELECT string_va FROM string_tag WHERE tag=? ORDER BY string_va",(tag,)))==MEMBERS[i]
            assert image.count(f"[{tag}]".encode())==len(MEMBERS[i])
            fmt=f"[{tag}] Err: 0x%08x : %s:%d"
            assert db.execute("SELECT text FROM string WHERE va=?",(FORMATS[i],)).fetchone()==(fmt,)
            site,caller=INCOMING[i]
            assert insn(site)==("bl",f"#{OWNERS[i]:#x}")
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchone()==(
                caller,OWNERS[i],"bl")
            sites=sorted(set(CALLS[i]))
            for edge in sites:
                assert insn(edge)==("bl","#0x638bb910")
                assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(edge,)).fetchone()==(
                    OWNERS[i],0x638bb910,"bl")
            for load,add,source_load,source_add in PREP[i]:
                assert pic(load,add,"r0")==FORMATS[i]
                assert pic(source_load,source_add,"r2")==source_va
            controls=((0,0,640,480),(1,0,1920,1080),(2,1,1920,1080),(3,0,1920,1080),(4,3,10480,4096))
            for control in controls:
                assert replay(image,i,*control)[-2:]==[LIMITS[i],[]]
            details[tag]={"formats":[hex(a) for a in MEMBERS[i]],"report_calls":[hex(a) for a in sites],
                          "guard_paths":len(PREP[i]),"positive_controls":len(controls)}
    for ref in refs:
        path="docs/avcam-map/shards/S9R_residue.json"
        rows=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        observed=[(r["tag"],r["strings"],r["state"]) for r in rows if r["tag"] in TAGS]
        assert sorted(observed)==sorted((tag,len(MEMBERS[i]),"LOCATED") for i,tag in enumerate(TAGS))
    return {"image_sha256":SHA,"shard":"9R","tags":details,"refs":list(refs)}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```

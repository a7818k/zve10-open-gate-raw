# E2078 — Astra distortion report and empty-record return

The stock ILCE-6400 v2.00 ORIL image has 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index places exact 1,124-byte entry `0x63b087d8` in S2C. The original BL at `0x63b22d1c` belongs to `0x63b22ad8`. Exact-entry checks find no existing function credit on `14eada64` or `c11afe60`.

Bit 3 of the byte at object +0x202 selects an early report. The original instructions load two PC-relative literals and form the pointers to `FC/Alg/fc_alg_distortion.cpp` and `[Astra]CalcDistortion`. At the original report call `0x63b087f6`, r0 is 41 and r1 and r2 point to those exact NUL-terminated operands. These trials stop before the consumer runs.

With bit 3 clear, bit 1 at +0x202 branches directly to the quiet path before reading the count byte at +0x1fe. With bit 1 clear, a zero count branches to the same quiet path. The private output-list fixture sets the first pointer to the address of its own end marker at object +0x478. The original child compares start and end, completes an empty walk and returns through the full parent epilogue. The verifier checks r0 zero, the restored stack and saved registers, exact reads and unchanged private object bytes. The fixture describes an empty output list even when the count field is nonzero under the disable bit.

With both flag bits clear and a nonzero count, the entry reads the byte at +0x1ff and supplies it in r0 at the original BL site `0x63b0881c`. The replay stops before the lookup. Stock code also contains direct frame and point conversion calls at `0x63b088f2` and `0x63b08982`. The later output construction depends on the lookup, current records and a method call at `0x63b088e4`. Those enabled-path results remain open.

The 42 cases yield 12 original complete returns, 18 report preparation stops and 12 enabled lookup stops. This supports LOCATED for this exact S2C function. The report tag and all child function grades stay unchanged.

## Reproduction

Save both scripts under `PACKET`. Run with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. Trailing references add prior-credit checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 c11afe60
```

Both stock extractions produce receipt SHA-256 `e2d0ff016c69b94feea121dae0dc7404e29e3344877988b037359950d67fc888`.

### verify.py

```python
"""Replay the Astra prologue, report preparation and empty geometry branches."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY = 0x635c6000, 0x63b087d8
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SOURCE, FORMAT = 0x63f6fc48, 0x63f6ffb0
REPORT, SELECT = 0x63b087f6, 0x63b0881c
OBJ, STACK, RET = 0x1d000000, 0x1d001000, 0x1d002000
SP = STACK+0x800
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((ENTRY,SELECT+4),(0x63b08bb8,0x63b08bc0),(0x63b08bf2,0x63b08bf6),
        (0x63d9ee36,0x63d9ee46),(0x63d9eecc,0x63d9eee2),
        (0x63d9cc56,0x63d9cc80),(0x63d9c0e2,0x63d9c0e6),
        (0x63d9c040,0x63d9c04c))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def case(image, flags, count, selector):
    obj=bytearray(b"\xa5"*4096)
    obj[0x1fe],obj[0x1ff],obj[0x202]=count,selector,flags
    # The list's first pointer equals the address of its own end marker.
    pack_into("<I",obj,0x478,OBJ+0x478)
    stop=REPORT if flags&8 else RET if flags&2 or count==0 else SELECT
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    mapped=set()
    for lo,hi in CODE:
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page not in mapped:
                vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
                vm.mem_write(page,image[page-BASE:page-BASE+4096])
                mapped.add(page)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    vm.mem_map(OBJ,4096,u.UC_PROT_READ)
    vm.mem_write(OBJ,bytes(obj))
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,OBJ if i==0 else 0x77880000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,children=[],[]
    def code(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc==0x63d9ee36:
            children.append((pc,vm.reg_read(REG[0])))
    def memory(_,kind,a,n,v,__):
        if SP-200<=a<a+n<=SP:
            return
        assert kind==u.UC_MEM_READ and (a,n) in {
            (OBJ+0x1fe,1),(OBJ+0x1ff,1),(OBJ+0x202,1),(OBJ+0x478,4),
            (0x63b08bf8,4),(0x63b08bfc,4)},(hex(a),n)
        reads.append((a,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,stop,count=400)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    args=[vm.reg_read(reg) for reg in REG[:3]]
    expect=[(OBJ+0x202,1)]
    if stop==REPORT:
        expect.extend(((0x63b08bf8,4),(0x63b08bfc,4)))
        assert args==[41,SOURCE,FORMAT] and not children
    else:
        expect.append((OBJ+0x202,1))
        if not flags&2:
            expect.append((OBJ+0x1fe,1))
        if stop==RET:
            expect.append((OBJ+0x478,4))
            assert children==[(0x63d9ee36,OBJ)]
            assert args[0]==0 and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert [vm.reg_read(reg) for reg in REG[4:12]]==[0x77880000+i for i in range(4,12)]
        else:
            expect.append((OBJ+0x1ff,1))
            assert args[0]==selector and not children
    assert reads==expect,(reads,expect)
    if stop!=RET:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-96
    assert vm.mem_read(OBJ,4096)==obj and vm.mem_read(SP,32)==b"\xa5"*32
    return [flags,count,selector,stop,args,reads,children]


def verify(image):
    for va,value in ((SOURCE,b"FC/Alg/fc_alg_distortion.cpp\0"),(FORMAT,b"[Astra]CalcDistortion\0")):
        assert image[va-BASE:va-BASE+len(value)]==value
    rows=[case(image,*parts) for parts in product((0,2,4,8,10,0x80,0xff),(0,1,23),(0,1))]
    return {"image_sha256":SHA,"cases":len(rows),"returns":sum(r[3]==RET for r in rows),
            "report_stops":sum(r[3]==REPORT for r in rows),"lookup_stops":sum(r[3]==SELECT for r in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify Astra source attribution and the exact S2C denominator entry."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, FORMAT, SHA, SOURCE, stock

EDGES=((0x63b22d1c,ENTRY),(0x63b087f6,0x63b1d2ec),(0x63b0881c,0x63b1dc30),
       (0x63b08bba,0x63d9ee36),(0x63b088f2,0x63b080f0),(0x63b08982,0x63b07d38))


def check(image,index,refs):
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains[ENTRY]=="2C"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (1124,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",
                          (ENTRY,)).fetchall()==[(0x63b22d1c,0x63b22ad8,"bl")]
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,target in EDGES:
        i,=cs.disasm(image[site-BASE:site-BASE+4],site)
        assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
    for load,add,pool,target,reg in ((0x63b087e8,0x63b087f2,0x63b08bf8,SOURCE,"r1"),
                                     (0x63b087ee,0x63b087f4,0x63b08bfc,FORMAT,"r2")):
        l,=cs.disasm(image[load-BASE:load-BASE+4],load)
        a,=cs.disasm(image[add-BASE:add-BASE+2],add)
        assert (l.mnemonic,l.op_str)==("ldr.w",f"{reg}, [pc, #0x40c]")
        assert (a.mnemonic,a.op_str)==("add",f"{reg}, pc")
        assert ((load+4)&~3)+0x40c==pool
        assert (unpack_from("<I",image,pool-BASE)[0]+add+4)&0xffffffff==target
    for addr,expected in ((SOURCE,b"FC/Alg/fc_alg_distortion.cpp\0"),(FORMAT,b"[Astra]CalcDistortion\0")):
        assert image[addr-BASE:addr-BASE+len(expected)]==expected
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va)!=ENTRY
        matches=subprocess.run(["git","grep","-il",f"{ENTRY:08x}",ref,"--","docs"],text=True,capture_output=True)
        assert matches.returncode==1 and not matches.stdout,(ref,matches.stdout,matches.stderr)
    return {"image_sha256":SHA,"function_count":58144,"domain":"2C","entry":hex(ENTRY),
            "size":1124,"caller":"0x63b22ad8","incoming_bl":"0x63b22d1c","uncredited_refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```

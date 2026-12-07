# E2214 — Lens curve-fitting weights

The stock optical fit routine constructs a `Camera::LC::BellWeightFunction` from a center, two endpoints and a slope byte. The sample accumulator calls this object's first virtual method to obtain an integer weight for each coordinate. Coordinates close to the fitted center receive more weight. The following three local methods qualify as SPEC_READY on the ILCE-6400 v2.00 image.

| Entry | Index size | Original behavior |
| --- | ---: | --- |
| `0x637e1408` | 68 | The constructor writes the original interface table and then the derived table at object offset zero. It calls the parameter updater and returns the object pointer. |
| `0x63cecd5c` | 66 | The updater compares the two endpoint distances, stores the radius at +4, center at +8 and slope byte at +12, and returns the object pointer. Padding and the table pointer survive an update. |
| `0x63cecd04` | 44 | The first virtual method reads the stored parameters, computes the per-sample weight and returns it in r0. It makes no object stores. |

RTTI identifies the derived class and its base, `Camera::LC::lib::IWeightFunction`. Two original table loads select interface table `0x644fbca8` and derived table `0x644fbc90`. The original fit owner calls the constructor at `0x63cece48` and later calls the same parameter update at `0x63cececc`. The replay begins the sample dispatch at the accumulator's load of the table pointer, follows both native indirect loads and the original BLX, and stops immediately after the callback returns. E2215 follows the complete accumulator.

## Weight arithmetic

For each endpoint the updater subtracts its coordinate from the center as a 32-bit word and takes the signed magnitude. It takes the signed maximum of those two machine-word results as the stored radius. For a sample it forms the same magnitude of center minus sample. With slope zero the penalty is the signed magnitude word shifted arithmetically right by one. For any nonzero slope the code multiplies by the slope byte and shifts the signed low 32 bits right by four. It compares the resulting penalty and radius as unsigned words. If the penalty exceeds the radius the weight is zero. Otherwise it returns radius plus one minus penalty modulo 2³².

One fixture updates the center to 101 with endpoints 93 and 108, yielding radius 8. Each entry below is a return through the original table.

| Sample coordinate | Weight at slope 0 | Weight at slope 16 |
| ---: | ---: | ---: |
| 93 | 5 | 1 |
| 101 | 9 | 9 |
| 108 | 6 | 2 |
| 117 | 1 | 0 |

Seven endpoint configurations cover swapped endpoints, coincident endpoints, unsigned wrap and the signed minimum. Each uses all 256 slope bytes. Per extraction, 1,792 constructor returns, 1,792 explicit updates and 16,128 callback returns reproduce. Of the callback results, 8,850 are zero and 7,278 are positive. The verifier checks object bytes, native store order, address bounds, preserved registers and actual return PCs. It repeats the cases with memory observation disabled and compares both outputs. These are measurements of the local mathematical methods on prepared records. Physical focus position and image quality require separate evidence.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.9 (Python module 5.0.7). Both separately extracted ILCE-6400 v2.00 stock files have length 16,674,456, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the two Python blocks together. From the repository root, supply the two stock file paths and corrected 58,144-entry SQLite index.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" f7c96706 55d188ae
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" f7c96706 55d188ae
```

Both receipt files have SHA-256 `38664ed0874f42d0b2aa521a5e5646ce3e78b235fcd1c8002127e2d6989a5163`. Membership checks the two table identities, the three exact S9R rows, original call sites and the absence of earlier credits in the ledgers and evidence.

### verify.py

```python
"""Check the stock lens curve-fit weighting object and its magnitude calculation."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CTOR, SET, WEIGHT = 0x637e1408, 0x63cecd5c, 0x63cecd04
TABLE, BASE_TABLE = 0x644fbc90, 0x644fbca8
DISPATCH, AFTER = 0x63cfc272, 0x63cfc27a
BASE_CTOR, DIFF_A, DIFF_B, ABS = 0x637e13f0, 0x63cdfe54, 0x63ce9526, 0x63cdf89c
OBJ, STACK, END = 0x15000000, 0x15001000, 0x15002000
SP = STACK + 2048
MASK = (1 << 32) - 1
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((CTOR,0x637e143e),(BASE_CTOR,0x637e13fe),(SET,0x63cecd92),(0x63cecd54,SET),
        (WEIGHT,0x63cecd30),(DIFF_A,DIFF_A+6),(DIFF_B,DIFF_B+6),(ABS,ABS+8),(DISPATCH,AFTER))
CONSTANT = ((0x637e1400,0x637e1408),(0x637e1440,0x637e1448),(0x645aab74,0x645aab78),
            (0x645a8fdc,0x645a8fe0),(TABLE,TABLE+4))


def stock(file):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    image = Path(file).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def signed(x):
    return ((x & MASK) ^ (1<<31))-(1<<31)


def magnitude(a,b):
    return abs(signed(a-b)) & MASK


def model_radius(center,left,right):
    return max(signed(magnitude(center,left)),signed(magnitude(center,right))) & MASK


def model_weight(radius,center,slope,sample):
    m=magnitude(center,sample)
    penalty = (signed(slope*m) >> 4) if slope else (signed(m) >> 1)
    p = penalty & MASK
    return ((radius+1-p) & MASK) if radius>=p else 0


def study(image,trace):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    executable={lo & ~4095 for lo,_ in CODE}
    native=executable | {lo & ~4095 for lo,_ in CONSTANT}
    for page in sorted(native):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in executable else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(OBJ,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    writes, visits=[],[]
    last=[]
    def instruction(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        last[:]=[pc]
        if pc in (BASE_CTOR,SET,0x63cecd54,DIFF_A,WEIGHT,DIFF_B,ABS):
            visits.append((pc,cpu.reg_read(REG[0]),cpu.reg_read(REG[1])))
    def access(cpu,kind,addr,n,value,_):
        if SP-96<=addr<addr+n<=SP+4:
            return
        if kind==u.UC_MEM_WRITE:
            assert OBJ<=addr<addr+n<=OBJ+13,(hex(addr),n)
            writes.append((addr-OBJ,n,value & ((1<<(8*n))-1)))
        else:
            assert (OBJ<=addr<addr+n<=OBJ+13 or any(lo<=addr<addr+n<=hi for lo,hi in CONSTANT)),hex(addr)
    vm.hook_add(u.UC_HOOK_CODE,instruction)
    if trace:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    def run(pc,stop,args):
        visits.clear(); writes.clear(); last.clear()
        seeds=[0xa5200000+i for i in range(13)]
        seeds[:len(args)]=args
        if pc==DISPATCH:
            seeds[5]=OBJ
        for reg,value in zip(REG,seeds,strict=True):vm.reg_write(reg,value & MASK)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        vm.emu_start(pc|1,stop,count=280)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REG[4:12]]==seeds[4:12]
        return vm.reg_read(REG[0])
    digest=sha256()
    counts=Counter()
    shapes=((100,93,108),(100,108,93),(0,0,0),(0,0xffffffff,0xfffffffe),
            (0x80000000,0x7fffffff,0),(15,5,5),(1,0x80000001,0x80000001))
    for shape_id,(c,l,r) in enumerate(shapes):
        radius=model_radius(c,l,r)
        for slope in range(256):
            init=bytearray(b'\xa5'*32)
            prepared=init.copy()
            pack_into('<3IB',prepared,0,TABLE,radius,c,slope)
            vm.mem_write(OBJ,bytes(init))
            vm.mem_write(SP,pack('<I',0x96b73100+slope))
            assert run(CTOR,END,(OBJ,c,l,r))==OBJ and last==[0x637e143a]
            assert vm.mem_read(OBJ,32)==prepared
            assert [x[0] for x in visits]==[BASE_CTOR,SET,DIFF_A,ABS,DIFF_A,ABS,0x63cecd54]
            assert visits[2][1:]==(c,l) and visits[4][1:]==(c,r)
            stores=[(4,4,radius),(8,4,c),(12,1,slope)]
            if trace:assert writes==[(0,4,BASE_TABLE),(0,4,TABLE),*stores]
            counts["constructor"]+=1
            # Exercise a parameter update on the already constructed object.
            c2=(c+1)&MASK
            r2=model_radius(c2,r,l)
            assert run(SET,END,(OBJ,c2,r,l))==OBJ and last==[0x63cecd5a]
            if trace:assert writes==[(4,4,r2),(8,4,c2),(12,1,slope)]
            assert [x[0] for x in visits]==[SET,DIFF_A,ABS,DIFF_A,ABS,0x63cecd54]
            assert visits[1][1:]==(c2,r) and visits[3][1:]==(c2,l)
            pack_into('<2I',prepared,4,r2,c2)
            assert vm.mem_read(OBJ,32)==prepared
            counts["parameter_update"]+=1
            for sample in sorted({0,l,r,c2,(c2+1)&MASK,(c2-1)&MASK,(c2+0x80000000)&MASK,
                                  (c2+0x40000001)&MASK,(c2+16)&MASK,(c2+17)&MASK}):
                got=run(DISPATCH,AFTER,(0,sample))
                assert got==model_weight(r2,c2,slope,sample)
                assert [x[0] for x in visits]==[WEIGHT,DIFF_B,ABS]
                assert visits[0][1:]==(OBJ,sample) and visits[1][1:]==(c2,sample)
                assert last[0] in (0x63cecd2a,0x63cecd2e) and not writes
                assert vm.mem_read(OBJ,32)==prepared
                counts["callback_returns"]+=1
                counts["zero_weight"]+=got==0
                counts["positive_weight"]+=got!=0
                digest.update(pack('<6I',shape_id,slope,c2,r2,sample,got))
    return dict(counts),digest.hexdigest()


if __name__=='__main__':
    image=stock(sys.argv[1])
    counts,observations=study(image,True)
    assert (counts,observations)==study(image,False)
    print(json.dumps({"stock_sha256":SHA,"cases":counts,"observations_sha256":observations},indent=2))
```

### membership.py

```python
"""Authenticate the original weight class, constructor, updates and caller dispatch."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,BASE_CTOR,BASE_TABLE,CTOR,SET,WEIGHT,TABLE,DIFF_A,DIFF_B,ABS,SHA,stock


def check(file,index,refs):
    image=stock(file)
    def word(a):
        return int.from_bytes(image[a-BASE:a-BASE+4],"little")
    def name(a):
        return image[a-BASE:image.index(0,a-BASE)].decode("ascii")
    ti=word(TABLE-4)
    assert ti==0x645319bc and word(ti+8)==word(BASE_TABLE-4)==0x645319c8
    assert name(word(ti+4))=="N6Camera2LC18BellWeightFunctionE"
    assert name(word(word(ti+8)+4))=="N6Camera2LC3lib15IWeightFunctionE"
    assert word(TABLE-8)==word(BASE_TABLE-8)==0 and word(TABLE)==WEIGHT|1
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        item,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return item.mnemonic,item.op_str
    for pc,method,target in [(0x63cece48,"bl",CTOR),(0x637e141a,"bl",BASE_CTOR),(0x637e1434,"bl",SET),
                            (0x63cececc,"bl",SET),(0x63cecd6a,"bl",DIFF_A),(0x63cecd78,"bl",DIFF_A),
                            (0x63cdfe56,"b.w",ABS),(0x63cecd0e,"bl",DIFF_B),(0x63cecd1a,"bl",DIFF_B),
                            (0x63ce9528,"b.w",ABS),(0x63cecd8e,"b.w",0x63cecd54)]:
        assert op(pc)==(method,f"#{target:#x}")
    assert op(0x63cfc272)==("ldr","r3, [r5]") and op(0x63cfc276)==("ldr","r3, [r3]")
    assert op(0x63cfc278)==("blx","r3")
    for pc,base_lit,offset_lit,slot,table in [
            (0x637e13f4,0x637e1400,0x637e1404,0x645aab74,BASE_TABLE),
            (0x637e1420,0x637e1440,0x637e1444,0x645a8fdc,TABLE)]:
        assert pc+4+word(base_lit)+word(offset_lit)==slot
        assert word(slot)+8==table
    rows={CTOR:(68,[(0x63cece48,0x63cece2a,"bl")]),
          SET:(66,[(0x637e1434,CTOR,"bl"),(0x63cececc,0x63cece2a,"bl")]),WEIGHT:(44,[])}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert len(sig["functions"])==58144 and sig["meta"]["image_sha256"]==SHA
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,edges) in rows.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (va,)).fetchall()==edges
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            txt=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0) not in rows for line in txt.splitlines())
        for va in rows:
            seen=subprocess.run(["git","grep","-ilE",f"(^|[^0-9a-f])(0x)?{va:x}([^0-9a-f]|$)",ref,"--",
                                 "docs/evidence","docs/avcam-map/shards","docs/map/sources"],capture_output=True)
            assert seen.returncode==1 and not seen.stderr and not seen.stdout
    print("Confirmed the original optical weight class, three exact S9R entries and their grade history.")


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:])
```

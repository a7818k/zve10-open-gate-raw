# E2209 — Image-noise estimation in movie contrast autofocus

Two methods in the packaged `Camera::LC::MovieContrastAF::CImagerNoiseEstimator` class supply the same numerical routine. Slot zero adds two words at object offsets +20 and +24 modulo 2³². Slot one supplies zero and leaves those two fields unread. Both tail calls target `0x63ceb712`, an exact 72-byte S9R index row without an indexed incoming BL. The class name, base type, both original Thumb table entries, and their tail branches establish the entry independently. The measurements use prepared numerical records. Runtime calibration values and the effect on lens motion remain open.

## Numerical contract

The four halfwords at +4, +6, +8 and +10 supply a, b, shift and offset. The unsigned word at +16 supplies the scale. For input weight t from the selected slot, the original forms the low word of `a² + (s32(t × b²) >> 4)`. Here s32 interprets the low word as signed, and right shifts on signed quantities are arithmetic. It passes the result to the original integer square-root routine with mode zero.

The returned root is multiplied by scale in 32-bit arithmetic. The signed low word is shifted right eight, then left by the low byte of shift. Shift counts of 32 through 255 produce zero in this left shift. The original adds `256 × offset` modulo 2³², shifts the signed sum right four, and returns that result as a word. Both inputs remain unchanged. The replay checks the original read order, preserved registers, normal returns and the exact radicand and mode presented to the child.

## Integer square root

Radicands below 65,536 reach the exact 62-byte S9R entry at `0x63d404d2`. For every u16 radicand n, nonzero mode gives floor(√n). In mode zero the original compares the distances to the two adjacent squares and chooses the closer square's root, capped at 255. The larger routine applies the same rule for u32 radicands with a root cap of 65,535. The width change is observable with a=255, b=4, scale=4,096, shift=0 and offset=0. Weights 510 and 511 produce radicands 65,535 and 65,536 and returned values 255 and 256.

Only the indexed estimator and 16-bit square-root helper receive SPEC_READY credit. Their true return instructions are at `0x63ceb73c` and `0x63d40508`. The two slot wrappers and wider square-root entry lack their own index rows.

## Reproduction

Save the scripts below under `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, the Capstone 5.0.9 distribution and the corrected 58,144-row index. Both stock ILCE-6400 v2.00 ORIL extractions have size 16,674,456 bytes, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 75337506 50418a46 f7c96706 e0cf1070
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 75337506 50418a46 f7c96706 e0cf1070
```

On each extraction, the original class methods returned from 2,808 cases. Of these, 1,206 used the short square-root path and 1,602 used the wide path. A repeat without memory callbacks produced matching outputs. The narrow helper returned from 131,072 direct cases covering every u16 input in both modes. An additional 72 traced returns checked the helper's bounds and nonzero mode encodings. Both receipt files have SHA-256 `605aa09796e09c70bb0c13fb167c29ac2bf30575cb5e5d1ee02aacb15a2ba53c`.

### verify.py

```python
"""Reproduce the stock contrast-AF image-noise calculation on private inputs."""
from hashlib import sha256
from itertools import product
import json
from math import isqrt
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CORE, ROOT16, ROOT32 = 0x63ceb712, 0x63d404d2, 0x63d4050a
TABLE = 0x644fbb50
RECORD, STACK, END = 0x18000000, 0x18001000, 0x18002000
SP = STACK + 2048
MASK = (1 << 32) - 1
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((CORE,0x63ceb74e),(ROOT16,0x63d40558))


def stock(file):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    image = Path(file).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def word(image, va):
    return unpack_from("<I",image,va-BASE)[0]


def signed(x):
    x &= MASK
    return (x & 0x7fffffff) - (x & 0x80000000)


def root(x, truncated, ceiling):
    lower = isqrt(x)
    if truncated or lower==ceiling:
        return lower
    return lower + int(x-lower*lower >= (lower+1)**2-x)


def noise(parameters, t):
    a,b,shift,offset,scale,_,_ = parameters
    radicand = (a*a + (signed(t*b*b) >> 4)) & MASK
    r = root(radicand,False,255 if radicand<65536 else 65535)
    scaled = signed(scale*r) >> 8
    shifted = 0 if (shift & 255)>=32 else (scaled << (shift & 255)) & MASK
    result = signed(shifted + 256*offset) >> 4
    return result & MASK,radicand


def machine(image):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({lo & ~4095 for lo,_ in CODE}):
        vm.mem_map(page,4096,u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(RECORD,4096,u.UC_PROT_READ)
    for i in range(4,12):
        vm.reg_write(REG[i],0x5e1a0000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,END|1)
    return vm


def run(vm, entry, a, b, bound):
    vm.reg_write(REG[0],a)
    vm.reg_write(REG[1],b)
    vm.reg_write(arm.UC_ARM_REG_LR,END|1)
    vm.emu_start(entry|1,END,count=bound)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REG[0])


def trace(vm, calls, reads, entry_points):
    def instruction(cpu,pc,size,_):
        assert any(lo<=pc and pc+size<=hi for lo,hi in CODE),(hex(pc),size)
        if pc in entry_points:
            calls.append((pc,cpu.reg_read(REG[0]),cpu.reg_read(REG[1])))
    def memory(cpu,kind,addr,size,value,_):
        if SP-64<=addr and addr+size<=SP:
            return
        assert kind==u.UC_MEM_READ and RECORD<=addr<addr+size<=RECORD+28,(hex(addr),kind)
        reads.append((addr-RECORD,size))
    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,memory)


def verify_roots(image):
    vm = machine(image)
    digest = sha256()
    ups = 0
    for x in range(65536):
        for truncated in (0,1):
            value = run(vm,ROOT16,x,truncated,160)
            assert value==root(x,truncated,255),(x,truncated,value)
            ups += value>isqrt(x)
            digest.update(pack("<HBB",x,truncated,value))
    assert [vm.reg_read(REG[i]) for i in range(4,12)]==[0x5e1a0000+i for i in range(4,12)]
    vm = machine(image)
    calls,reads=[],[]
    trace(vm,calls,reads,{ROOT16})
    for x,mode in product((0,1,2,3,4,5,6,8,9,10,14,15,16,17,65024,65025,65534,65535),
                          (0,1,2,MASK)):
        assert run(vm,ROOT16,x,mode,160)==root(x,mode,255)
    assert len(calls)==72 and not reads, (len(calls),reads)
    return {"exhaustive_returns":131072,"extra_traced_returns":len(calls),
            "rounded_above_floor":ups,"observations_sha256":digest.hexdigest()}


def inputs():
    # a,b are calibration halfwords. The last two words contribute the sample weight.
    for t in (509,510,511,512):
        yield 255,4,0,0,4096,t,0
    for (a,b),shift,(scale,offset),(x,y) in product(
        ((0,0),(3,7),(255,1),(256,0),(256,31),(511,65535),(65535,32767)),
        (0,1,3,31,32,255,256,257),
        ((0,0),(256,1),(511,65535),(0x7fffffff,33),(0xffffffff,17)),
        ((0,0),(1,31),(127,128),(0xfffffffe,5),(0x80000000,0x80000000))):
        yield a,b,shift,offset,scale,x,y


def verify_methods(image, observed):
    vm = machine(image)
    calls,reads=[],[]
    if observed:
        trace(vm,calls,reads,{CORE,ROOT32,ROOT16})
    slots=[word(image,TABLE+i)&~1 for i in (0,4)]
    assert slots==[0x63ceb744,0x63ceb73e]
    digest=sha256()
    small=wide=count=0
    for params in inputs():
        a,b,shift,offset,scale,x,y=params
        record=bytearray(b'\xa5'*64)
        pack_into("<I4H",record,0,TABLE,a,b,shift,offset)
        pack_into("<3I",record,16,scale,x,y)
        vm.mem_write(RECORD,bytes(record))
        for slot,entry in enumerate(slots):
            calls.clear()
            reads.clear()
            t=(x+y)&MASK if slot==0 else 0
            expected,n=noise(params,t)
            got=run(vm,entry,RECORD,0xaba1de01,400)
            assert got==expected,(slot,params,got,expected)
            if observed:
                core_calls=[(CORE,RECORD,t),(ROOT32,n,0)]
                if n<65536:
                    core_calls.append((ROOT16,n,0))
                assert calls==core_calls
                assert reads==([(20,4),(24,4)] if slot==0 else [])+[(6,2),(4,2),(8,2),(16,4),(10,2)]
            assert bytes(vm.mem_read(RECORD,len(record)))==record
            assert [vm.reg_read(REG[i]) for i in range(4,12)]==[0x5e1a0000+i for i in range(4,12)]
            digest.update(pack("<8I",*params,slot)+pack("<3I",t,n,got))
            small+=n<65536
            wide+=n>=65536
            count+=1
    return {"returns":count,"small_root":small,"wide_root":wide,"observations_sha256":digest.hexdigest()}


if __name__=="__main__":
    image=stock(sys.argv[1])
    methods=verify_methods(image,True)
    assert methods==verify_methods(image,False)
    print(json.dumps({"stock_sha256":SHA,"methods":methods,"root16":verify_roots(image)},indent=2))
```

### membership.py

```python
"""Authenticate the stock autofocus estimator class and its two numerical entries."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CORE, ROOT16, ROOT32, SHA, TABLE, stock, word

DERIVED = b"N6Camera2LC15MovieContrastAF21CImagerNoiseEstimatorE\0"
PARENT = b"N6Camera2LC15MovieContrastAF25CBaseImagerNoiseEstimatorE\0"


def check(file,index,refs):
    image = stock(file)
    def named(type_info, name):
        address=word(image,type_info+4)
        assert image[address-BASE:address-BASE+len(name)]==name
    assert word(image,0x645abf90)==TABLE-8 and word(image,TABLE-8)==0
    type_info=word(image,TABLE-4)
    assert type_info==0x645318c0 and word(image,type_info+8)==0x645318b8
    named(type_info,DERIVED)
    named(0x645318b8,PARENT)
    assert (word(image,TABLE),word(image,TABLE+4))==(0x63ceb745,0x63ceb73f)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def require(pc,mnemonic,operand):
        insn,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        assert (insn.mnemonic,insn.op_str)==(mnemonic,operand)
    for pc,op,to in [(0x63ceb740,"b.w",CORE),(0x63ceb74a,"b.w",CORE),(0x63ceb726,"bl",ROOT32),
                     (0x63d4051a,"b.w",ROOT16),(0x637fe4f8,"bl",ROOT16)]:
        require(pc,op,f"#{to:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert len(sig["functions"])==58144 and sig["meta"]["image_sha256"]==SHA
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size,edges in ((CORE,72,[]),(ROOT16,62,[(0x637fe4f8,0x637fe4cc,"bl")])):
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (va,)).fetchall()==edges
        assert not db.execute("select va from function where va in (?,?,?)",(ROOT32,0x63ceb744,0x63ceb73e)).fetchall()
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True).splitlines()
            assert all(int(str(json.loads(line)["va"]),0) not in (CORE,ROOT16) for line in rows)
        for va in (CORE,ROOT16):
            prior=subprocess.run(["git","grep","-ilE",f"(^|[^0-9a-f])(0x)?{va:x}([^0-9a-f]|$)",ref,"--",
                                  "docs/evidence","docs/map/sources","docs/avcam-map/shards"],capture_output=True)
            assert prior.returncode==1 and not prior.stdout and not prior.stderr
    print("Verified typed estimator slots, original arithmetic calls and two previously ungraded S9R entries.")


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:])
```

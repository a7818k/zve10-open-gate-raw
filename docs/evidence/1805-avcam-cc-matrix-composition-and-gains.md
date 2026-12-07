# E1805 — Color matrix composition and row and column gains

[E0505](0505-av-cam-cc-3dlut-and-ec-gamma-pipeline.md) identified a signed Q10 matrix operation in a retained firmware build. The following checks identify the corresponding original call path and three whole arithmetic functions in the packaged ILCE-6400 v2.00 ORIL image. The input is 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The evidence and ledgers on local `upstream/main` at `c72af3fd454ddda494b2f071b0348e58f93f44d9` contain none of these exact entry addresses.

| Native Thumb entry | SQLite size | Verified native callers | Proposed maturity |
| --- | ---: | --- | --- |
| `0x63d92154` | 96 | `0x63ae8bd6`, `0x63ae8e0c` | SPEC_READY, Q16 column gains |
| `0x63d921b4` | 182 | `0x63ae8bb0`, `0x63ae8e02`, `0x63ae8e1e` | SPEC_READY, signed Q10 composition |
| `0x63d9226a` | 98 | `0x63ae8b9c`, `0x63ae8dec` | SPEC_READY, Q8 row gains |

All three rows are indexed prologues and attribute deterministically to shard 9R. The membership check verifies thirteen original BLs, including six calls to the shared signed saturator and matrix copy routine. The saturator and copy entries at `0x63d92134` and `0x63d92094` are absent from the function denominator and receive no credit. The new entries had no overlap with sixteen available prior ledgers and evidence inputs.

## Matrix math and ABI

Each result is a row-major array of nine little-endian s32 coefficients. Use four-byte-aligned input and output matrix buffers, a halfword-aligned factor or request matrix buffer and a disjoint private stack. The output can be disjoint from all inputs or exactly equal to the s32 working matrix buffer. The scalar oracle treats each arithmetic expression as a mathematical integer and clamps the scaled result to `[-2147483648, 2147483647]`.

- Q16 column gain at `0x63d92154` takes three u16 gains at r0, the s32 matrix at r1 and the destination at r2. Output `[row,col]` is `clamp((matrix[row,col] * gain[col] + 32768) // 65536)`. The factors range from zero to just below one in Q16, so no input in this domain can cause saturation.
- Q10 composition at `0x63d921b4` takes the s32 working matrix at r0, a row-major s16 request matrix at r1 and the destination at r2. Output `[row,col]` is `clamp((sum(request[row,k] * working[k,col], k=0..2) + 512) // 1024)`. The original evaluates a signed wide dot product before the single rounding adjustment. Matrix order, sign extension and ties are observable.
- Q8 row gain at `0x63d9226a` takes the s32 matrix at r0, three u16 gains at r1 and the destination at r2. Output `[row,col]` is `clamp((matrix[row,col] * gain[row] + 128) // 256)`.

The shifts round to nearest with half ties toward positive infinity, including negative half ties. The three separate native executions each produce their nine intermediate results on the private stack, then call the original copy routine for nine ordered 32-bit destination stores. The 50 composition runs and 40 runs of each scaling helper check asymmetric coefficient patterns, identity and zero gains, signed rounding and both exact alias and disjoint output. The 1,170 coefficient writes all match. Composition contains 30 low and 36 high saturations, and Q8 row gain contains 12 low and 16 high saturations. Adjacent destination bytes remain unchanged. All three routines return with the destination pointer in r0. The replay checks the register state without inferring a C return type.

## Original optional receiver path

The bounded slice starts at `0x63ae8e10`, with r6 pointing to a staged object whose first word points to the CC parameters. It reads the option byte at parameter offset +0x92. A zero skips the call. A nonzero at the same offset passes parameter+0x80 as the signed request matrix and SP+0xc4 as both the working matrix and output at BL `0x63ae8e1e`. Four native cases exercise option bytes 0, 1, 2 and 255. The zero case preserves the whole work matrix. All nonzero cases pass the exact original call operands and write the modeled matrix in place. The slice stops before the instruction at `0x63ae8e22`. The origin of the staged CC parameters, surrounding mode logic and image output are outside the replay.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 from the checkout root with the companion scripts available. The behavioral replay requires only the matching local image and Unicorn.

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python replay.py "$image" > receipt.json
python -m tools.research.avcam_indexer build "$image" --out artifacts/analysis/cc-matrix-index
PYTHONPATH=. python membership.py "$image" artifacts/analysis/cc-matrix-index/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

The harness starts in Thumb state, uses immutable original code, limits executable ranges and keeps all fixture data non-executable. Direct calls must return to the designated LR sentinel. The caller slice ends at its explicit stop PC. Each run allows up to 1,000 guest instructions, checks writes against the declared output and private stack, and rejects optimized Python. No calls are substituted. Two runs produced the same JSON SHA-256 `674e6fb6c161550ccb30e4f1097e58a81ea30eaaf1754e12715c8f0386799149`.

### replay.py

```python
"""Replay native CC signed matrix composition and per-axis scaling."""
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
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in scratch):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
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
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch]


COMPOSE = 0x63d921b4
COLS = 0x63d92154
ROWS = 0x63d9226a
CLAMP = 0x63d92134
COPY = 0x63d92094
LIMIT = 2**31
MATRICES = (
    (1024, 0, 0, 0, 1024, 0, 0, 0, 1024),
    (1321, -95, 67, -218, 991, 73, -15, 46, 1239),
    (-512, 512, -256, 256, -128, 128, -1, 1, 0),
    (LIMIT-1, LIMIT-2, -LIMIT, -LIMIT, -LIMIT+1, LIMIT-1, LIMIT-1, -LIMIT, LIMIT-2),
    (-LIMIT, 2, 3, 4, LIMIT-1, 5, 6, 7, -8),
)
REQUESTS = (
    (1024,0,0,0,1024,0,0,0,1024),
    (992,17,15,-23,1003,44,-7,-12,1043),
    (1,0,0,0,-1,0,0,0,1),
    (32767,32767,-32768,32767,32767,-32768,-32768,-32768,32767),
    (-32768,32767,0,-32768,-32768,32767,0,32767,32767),
)


def operation(entry, work, operand, inplace):
    if entry==COMPOSE:
        numerators=[sum(operand[3*i+k]*work[3*k+j] for k in range(3))
                    for i,j in product(range(3),repeat=2)]
        quant=1024
        opcode_end=0x63d9226a
    elif entry==COLS:
        numerators=[value*operand[index%3] for index,value in enumerate(work)]
        quant=65536
        opcode_end=0x63d921b4
    else:
        numerators=[value*operand[index//3] for index,value in enumerate(work)]
        quant=256
        opcode_end=0x63d922c8
    rounded=[(value+quant//2)//quant for value in numerators]
    outputs=[max(-LIMIT,min(LIMIT-1,value)) for value in rounded]
    work_ptr=DEST if inplace else A
    args={0:B,1:work_ptr,2:DEST} if entry==COLS else {0:work_ptr,1:B,2:DEST}
    payload=pack("<9i",*work)
    raw_operand=pack("<9h" if entry==COMPOSE else "<3H",*operand)
    before=payload if inplace else b"\xa5"*36
    result,writes,calls,_,(data,)=replay(
        entry,args,((entry,opcode_end),(CLAMP,0x63d92154),(COPY,0x63d920cc)),
        readonly=((B,B+len(raw_operand)),) if inplace else ((A,A+36),(B,B+len(raw_operand))),
        scratch=((DEST,DEST+40),),staged=((work_ptr,payload),(B,raw_operand),
        (DEST,before+b"\xa5"*4)),limit=1000,calls=(CLAMP,COPY),stack_bytes=128)
    assert result==DEST
    assert writes==[(DEST+4*i,4,value%2**32) for i,value in enumerate(outputs)]
    assert data==pack("<9i",*outputs)+b"\xa5"*4
    assert [pc for pc,_ in calls]==[CLAMP]*9+[COPY]
    return sum(x<-LIMIT for x in rounded),sum(x>=LIMIT for x in rounded)


def optional_composition():
    frame=SP+0xc4
    work=MATRICES[1]
    request=REQUESTS[1]
    transformed=[(sum(request[3*i+k]*work[3*k+j] for k in range(3))+512)//1024
                 for i,j in product(range(3),repeat=2)]
    for enabled in (0,1,2,255):
        expected=transformed if enabled else work
        _,writes,calls,_,(actual,)=replay(
            0x63ae8e10,{6:A},((0x63ae8e10,0x63ae8e24),(COMPOSE,0x63d9226a),
                (CLAMP,0x63d92154),(COPY,0x63d920cc)),
            readonly=((A,A+4),(B+0x80,B+0x93)),scratch=((frame,frame+40),),
            staged=((A,pack("<I",B)),(B+0x80,pack("<9hB",*request,enabled)),
                    (frame,pack("<9i",*work)+b"\xa5"*4)),
            limit=1000,stop=0x63ae8e22,calls=(COMPOSE,),stack_bytes=128)
        assert actual==pack("<9i",*expected)+b"\xa5"*4
        assert writes==([(frame+4*i,4,val%2**32) for i,val in enumerate(expected)] if enabled else [])
        assert calls==([(COMPOSE,(frame,B+0x80,frame,enabled))] if enabled else [])
    return 4


def main():
    result={}
    for entry,operands in ((COMPOSE,REQUESTS),
                           (COLS,((0,65535,1),(32768,0,128),(65535,32768,1),(1,3,65535))),
                           (ROWS,((256,256,256),(65535,0,1),(1,3,65535),(128,511,512)))):
        count=lo=hi=0
        for work,operand,inplace in product(MATRICES,operands,(False,True)):
            under,over=operation(entry,work,operand,inplace)
            count+=1
            lo+=under
            hi+=over
        result[hex(entry)]={"calls":count,"coefficient_writes":9*count,
                            "saturated_low":lo,"saturated_high":hi}
    print(json.dumps({"image_sha256":SHA,"functions":result,"optional_composition":optional_composition()},indent=2))


if __name__=="__main__":
    main()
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
if not __debug__:
    raise RuntimeError("Run without -O so membership assertions remain enabled")
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)

entries = {0x63d92154: 96, 0x63d921b4: 182, 0x63d9226a: 98}
calls = {
    0x63ae8bd6: 0x63d92154, 0x63ae8e0c: 0x63d92154,
    0x63ae8bb0: 0x63d921b4, 0x63ae8e02: 0x63d921b4, 0x63ae8e1e: 0x63d921b4,
    0x63ae8b9c: 0x63d9226a, 0x63ae8dec: 0x63d9226a,
    0x63d92188: 0x63d92134, 0x63d9223e: 0x63d92134, 0x63d92298: 0x63d92134,
    0x63d921aa: 0x63d92094, 0x63d92260: 0x63d92094, 0x63d922be: 0x63d92094,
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
assert all(va not in data["functions"] for va in (0x63d92134, 0x63d92094))
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```

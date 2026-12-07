# E2257 — AED result classification and numerical record initialization

E2212 and E2255 identified the original Camera::FC::aed::ResultCalculator method at 0x63b02ee4 through table 0x645021f8. This study verifies three exact S9R helpers from the subsequent local calculation. Two separately entered original caller slices use prepared live stack and register state. The slices do not claim continuity from E2255 or a complete parent return.

| Exact entry | Indexed bytes | Native caller evidence |
| --- | --- | --- |
| 0x63d9a3f2 | 174 | Original classifier BLs at 0x63b02f0e and 0x63b02f3c |
| 0x63d9851a | 14 | Original predicate BL at 0x63b02f42, also reached by E2255's projection |
| 0x63d98562 | 98 | Original bridge BL at 0x63d9a720 after parent BL at 0x63b02f1c |

The two numerical decisions read their words at +0 and +4 from the private state record at 0x64166ed8. The original getter resolves that address from its pinned PC-relative literal. The classifier reads both words and returns 2 when the first equals 2, otherwise 3 when the second equals 2, otherwise 1 when the first equals 1, and zero for the remaining cases. The predicate returns one when either word equals 2. It reads the second word only when the first differs. In particular, two words both equal to 2 produce classifier result 2 and predicate result 1. The numbers describe the local result codes, with no inferred application meanings. The classifier's actual 48-byte body ends at 0x63d9a422, before the rest of its indexed span.

The initializer writes an 84-byte private result while preserving its padding. It clears the first two words and selected inner fields, sets the word at +0x1c to all ones, initializes three PositionBase<float> records at +0x24, +0x30 and +0x3c using the same packaged type word, and clears the three trailing words at +0x48, +0x4c and +0x50. It returns the destination in r0. The original normal body returns at 0x63d985ae, before the trailing cleanup code in the indexed span. The membership check verifies the three calls to the same point initializer and its original table literal and type name.

The first parent slice starts at 0x63b02f02 with its original presence branch admitted by a prepared byte of one. It calls the classifier, carries the result into the original bridge, and runs the full initializer. It stops at 0x63d9a724, before the original later provider. The second slice starts at 0x63b02f3a, calls both decision helpers, and stores the predicate byte into private stack offset +0x65 before the stop at 0x63b02f4a. The fixture state does not supply any return to an original call.

Each stock image reproduces 216 complete direct returns, 72 for each helper, and 144 original caller windows. The independent model covers both two-word priorities, wide nonmatching values, exact state reads including short circuit, the initialized bytes and field footprints, register and SP restoration on direct calls, and private stack canaries. The three prior UNMAPPED rows qualify for SPEC_READY on their local contracts. E2255's ungraded dependency use and exclusive code bound remain prior references. The encompassing parent, the bridge and all existing leaves keep their grades. The live source of the two state words and subsequent behavior remain open.

## Reproduction

Run from the repository root with Python assertions enabled, Capstone and Unicorn, and the corrected 58,144-entry SQLite index. Both independent ILCE-6400 v2.00 stock ORIL images are 16,674,456 bytes at base 0x635c6000, SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e. Save the two scripts together under PACKET.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 4ce715f6 245d3dad
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 4ce715f6 245d3dad
```

The matching receipt SHA-256 is 7f663c8e32bfc5533a68615b8cb49480ac9b109e279a70eed0cffe7bfed9b975.

### verify.py

```python
"""Verify stock AED state classification and result initialization."""
from collections import Counter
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
CLASSIFY, PRED, INIT=0x63d9a3f2,0x63d9851a,0x63d98562
STATE,GETTER=0x64166ed8,0x63b00d68
SLOT,TYPE,POINT=0x645a4ab0,0x644fa560,0x63763ce4
OWNER,BRIDGE=0x63b02ee4,0x63d9a716
PREFIX,FINISH=0x63b02f02,0x63d9a724
FOLLOW,AFTER=0x63b02f3a,0x63b02f4a
CODE=((CLASSIFY,0x63d9a422),(PRED,PRED+14),(INIT,0x63d985b0),(GETTER,GETTER+6),
      (0x63d9884e,0x63d98852),(0x63d98856,0x63d9885a),(0x63d98886,0x63d9889e),
      (0x63d98038,0x63d98056),(POINT,0x63763cfa),(0x63d98556,INIT),
      (PREFIX,0x63b02f20),(BRIDGE,FINISH),(FOLLOW,AFTER))
LITERALS=(0x63b00d70,0x63763cfc,0x63763d00,SLOT)
DATA,OUT,STACK,RET=0x1ba00000,0x1bb00000,0x1bc00000,0x1bd00000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    text={lo&~4095 for lo,_ in CODE}
    for page in sorted(text|{a&~4095 for a in (*LITERALS,STATE)}):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in text else 0))
    for lo,hi in (*CODE,*((a,a+4) for a in LITERALS)):
        vm.mem_write(lo,image[lo-BASE:hi-BASE])
    vm.mem_map(DATA,4096,u.UC_PROT_READ)
    for page in (OUT,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    reads,writes,trace=[],[],[]

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (CLASSIFY,PRED,INIT,BRIDGE):
            trace.append((pc,*[cpu.reg_read(r) for r in R[:2]]))

    def memory(cpu,kind,a,n,v,_):
        if kind==u.UC_MEM_WRITE:
            assert SP-128<=a<a+n<=SP+0x74 or OUT<=a<a+n<=OUT+0x54,hex(a)
            writes.append((a,n,v&((1<<(n*8))-1)))
        else:
            assert (SP-128<=a<a+n<=SP+0x74 or a in LITERALS and n==4
                    or a in (STATE,STATE+4) and n==4),hex(a)
            reads.append((a,n))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    seed=[0xee332710+i for i in range(13)]
    counts=Counter()
    digest=sha256()
    for first,second,pattern,(method,stop) in product(
            (0,1,2,3,0x100,0xffffffff),(0,1,2,3,0x200,0x80000000),(3,149),
            ((CLASSIFY,RET),(PRED,RET),(INIT,RET),(PREFIX,FINISH),(FOLLOW,AFTER))):
        sentinel=bytes((pattern+31*i)%256 for i in range(4096))
        stack=bytearray(sentinel)
        stack[0x868]=1
        for page,raw in ((DATA,sentinel),(OUT,sentinel),(STACK,stack)):
            vm.mem_write(page,bytes(raw))
        state=bytearray(8)
        pack_into("<II",state,0,first,second)
        vm.mem_write(STATE,bytes(state))
        regs=seed.copy()
        regs[0]=OUT if method==INIT else DATA
        if method in (PREFIX,FOLLOW):
            regs[4],regs[5]=DATA,SP+0x5c
        for r,v in zip(R,regs,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        reads.clear()
        writes.clear()
        trace.clear()
        vm.emu_start(method|1,stop,count=300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-(32 if method==PREFIX else 0)
        if method in (CLASSIFY,PRED,INIT):
            assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
        category=2 if first==2 else 3 if second==2 else int(first==1)
        flag=int(first==2 or second==2)
        stores=[]
        dest=OUT if method==INIT else SP+8
        expected_out=bytearray(sentinel)
        if method in (INIT,PREFIX):
            template={0:(4,0),4:(4,0),8:(4,0),12:(4,0),
                      **{off:(2,0) for off in range(16,26,2)},
                      26:(1,0),28:(4,0xffffffff),32:(1,0)}
            for p in (0x24,0x30,0x3c):
                template.update({p:(4,TYPE),p+4:(4,0),p+8:(4,0)})
            template.update({off:(4,0) for off in (0x48,0x4c,0x50)})
            buf=expected_out if method==INIT else stack
            offset=0 if method==INIT else 0x808
            for off,(width,value) in template.items():
                pack_into({1:"<B",2:"<H",4:"<I"}[width],buf,offset+off,value)
                stores.append((dest+off,width,value))
            assert sorted(row for row in writes if dest<=row[0]<dest+0x54)==sorted(stores)
            expected=dest
            if method==PREFIX:
                assert vm.mem_read(dest,0x54)==stack[offset:offset+0x54]
                assert trace==[(CLASSIFY,DATA,regs[1]),(BRIDGE,dest,DATA),(INIT,dest,DATA)]
                assert vm.reg_read(R[6])==category
        elif method==CLASSIFY:
            expected=category
        else:
            expected=flag
            if method==FOLLOW:
                assert vm.mem_read(SP+0x65,1)==bytes([flag])
                assert vm.reg_read(R[5])==category and [row[0] for row in trace]==[CLASSIFY,PRED]
        assert vm.reg_read(R[0])==expected
        expected_state=[]
        if method in (CLASSIFY,PREFIX,FOLLOW):
            expected_state.extend((STATE,STATE+4))
        if method in (PRED,FOLLOW):
            expected_state.extend((STATE,) if first==2 else (STATE,STATE+4))
        assert [a for a,_ in reads if a in (STATE,STATE+4)]==expected_state
        assert vm.mem_read(STATE,8)==state
        assert vm.mem_read(DATA,4096)==sentinel and vm.mem_read(OUT,4096)==expected_out
        assert vm.mem_read(STACK,0x780)==sentinel[:0x780]
        assert vm.mem_read(SP+0x74,0x78c)==sentinel[0x874:]
        counts[hex(method)]+=1
        digest.update(repr((first,second,pattern,method,expected,reads,writes)).encode())
    print(json.dumps(dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest()),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    verify(stock(sys.argv[1]))
```

### membership.py

```python
"""Authenticate the original AED result class, numerical starts and callers."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,BRIDGE,CLASSIFY,GETTER,INIT,OWNER,POINT,PRED,SHA,SLOT,STATE,TYPE,stock

ROWS={CLASSIFY:174,PRED:14,INIT:98}
EDGES=((0x63b02f0e,OWNER,CLASSIFY),(0x63b02f3c,OWNER,CLASSIFY),
       (0x63b02f42,OWNER,PRED),(0x63b02f1c,OWNER,BRIDGE),(0x63d9a720,BRIDGE,INIT))
PRIOR="docs/evidence/2255-avcam-metering-history-record-projections.md"


def check(path,index,*refs):
    raw=stock(path)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def word(a):
        return unpack_from("<I",raw,a-BASE)[0]

    def op(a):
        i,=md.disasm(raw[a-BASE:a+4-BASE],a,count=1)
        return i.mnemonic,i.op_str

    def name(ti,expected):
        p=word(ti+4)-BASE
        assert raw[p:p+len(expected)+1]==expected+b"\0"

    assert (word(0x645021f0),word(0x645021f4),word(0x645021f8))==(0,0x64561370,OWNER|1)
    name(0x64561370,b"N6Camera2FC3aed16ResultCalculatorE")
    assert (word(0x63763cfc)+0x63763cec+word(0x63763d00))&0xffffffff==SLOT
    assert word(SLOT)+8==TYPE
    name(word(TYPE-4),b"N6Camera2FC12PositionBaseIfEE")
    assert (GETTER+6+word(GETTER+8))&0xffffffff==STATE
    assert op(0x63d98524)==("b.w","#0x63d98886")
    assert op(0x63d98584)==op(0x63d9858e)==op(0x63d9859a)==("bl",f"#{POINT:#x}")
    assert op(0x63d9a72a)==("bl","#0x63d9a612")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,n in ROWS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (n,"code","prologue")]
        for pc,caller,target in EDGES:
            assert op(pc)==("bl",f"#{target:#x}")
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(pc,)).fetchall()==[
                (caller,target,"bl")]
    refs=refs or ("4ce715f6",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            data=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert not set(ROWS).intersection(int(str(row["va"]),0) for row in map(json.loads,data.splitlines()))
        for va in ROWS:
            result=subprocess.run(["git","grep","-in",f"{va:x}",ref,"--","docs/evidence","docs/map/sources",
                                   "docs/avcam-map/shards"],capture_output=True,text=True)
            assert not result.stderr and result.returncode in (0,1)
            for line in result.stdout.splitlines():
                assert f":{PRIOR}:" in line
                assert ((va==CLASSIFY and "(0x63d9a3ce,0x63d9a3f2)" in line)
                        or (va==PRED and "(0x63d9851a,0x63d98528)" in line))
            assert len(result.stdout.splitlines())<=1
    print(json.dumps(dict(image=SHA,shard="S9R",entries=[hex(a) for a in ROWS],
                          index_sizes=list(ROWS.values()),refs=refs),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    check(*sys.argv[1:])
```

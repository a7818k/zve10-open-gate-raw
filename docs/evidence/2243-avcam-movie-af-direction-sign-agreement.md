# E2243 — Movie autofocus direction sign agreement

E2240 authenticated thirteen original Camera::LC::MovieContrastAF direction classes and their second-slot threshold methods. Their fifth slot at table +0x10 resolves to ten different original S9R starts. The _s and _t classes share three entries. The _l and _s implementations here use the same two fixed observation records. These fifth-slot methods never read the E2240 mode selector.

| Literal direction suffix | Word offset | Fifth slot _l | Fifth slot _s |
| --- | --- | --- | --- |
| fh | +0x68 | 0x63ceab2e | 0x63ceacf8 |
| fhfa | +0x138 | 0x63ceab80 | 0x63cead4a |
| fa | +0x138 | 0x63ceabde | 0x63ceada8 |
| fafl | +0x208 | 0x63ceac3c | 0x63ceae06 |
| fl | +0x208 | 0x63ceac9a | 0x63ceae64 |

The original getters return record A at 0x641f6074 and record B at 0x641f630c. For stable signed 32-bit values read from the same offset in both records, each method returns one if either value is zero or their signs agree. It returns zero for opposite nonzero signs. The compound-named classes also read a single lane. The code may reload that lane. For example, A positive and B positive reads A then B. A positive and B zero reads A, B, A, A, B and also returns one. When A is zero, it reads A three times and skips B. The verifier checks the original read sequence for every case.

Each stock extraction reproduces 1,620 direct native returns across both class families, including 980 ones and 640 zeros. Fixtures include zero, both signed endpoints, mixed signs, and values that distinguish signed words from signed or unsigned halfwords. Other lanes carry alternate signs to distinguish offset selection. Both stock getters execute unchanged, including their original literal loads. The verifier checks r0, ordered reads, stack writes, canaries, restored SP and callee-saved registers, and the entire unchanged observation page. The fixtures hold each observation stable across repeated reads. Live producers, runtime class selection, and physical autofocus behavior remain outside scope.

The corrected index assigns eight 94-byte and two 82-byte rows to S9R. The fifth-slot pointers and original type records establish identity. All ten rows were UNMAPPED and qualify for SPEC_READY on this local contract. The first slots and E2240's second slots are separate entries.

## Reproduction

Use Python with assertions enabled, Capstone and Unicorn from the repository root. Both independent ILCE-6400 v2.00 stock ORIL extractions are 16,674,456 bytes at base 0x635c6000 with SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e. Save the scripts together under PACKET. Use the corrected 58,144-entry first-party SQLite index as AVCAM_INDEX.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 8acf50fd b90eccb0
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 8acf50fd b90eccb0
```

Matching receipt SHA-256 is ce441c11537c4f43d0eec7596ed169a25d99493d0b632a1c451330953c914de6.

### verify.py

```python
"""Run the fifth-slot contrast direction methods against stable private records."""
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
GETTERS=(0x637da7fc,0x637da808)
LITERALS=(0x637da804,0x637da814)
RECORDS=(0x641f6074,0x641f630c)
METHODS={
    0x63ceab2e:(82,0x68), 0x63ceab80:(94,0x138), 0x63ceabde:(94,0x138),
    0x63ceac3c:(94,0x208),0x63ceac9a:(94,0x208),0x63ceacf8:(82,0x68),
    0x63cead4a:(94,0x138),0x63ceada8:(94,0x138),0x63ceae06:(94,0x208),
    0x63ceae64:(94,0x208),
}
CODE=tuple((pc,pc+size) for pc,(size,_) in METHODS.items())+(
    (GETTERS[0],GETTERS[0]+6),(GETTERS[1],GETTERS[1]+10))
STACK,RET=0x1a800000,0x1a900000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    buf=Path(path).read_bytes()
    assert len(buf)==16674456 and sha256(buf).hexdigest()==SHA
    return buf


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({lo&~4095 for lo,_ in CODE}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for lo,hi in CODE:
        vm.mem_write(lo,image[lo-BASE:hi-BASE])
    for va in LITERALS:
        vm.mem_write(va,image[va-BASE:va+4-BASE])
    page=RECORDS[0]&~4095
    vm.mem_map(page,4096,u.UC_PROT_READ)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    calls,reads,writes=[],[],[]

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in GETTERS:
            calls.append(pc)

    def memory(cpu,kind,addr,n,val,_):
        assert n==4 and addr%4==0
        if kind==u.UC_MEM_WRITE:
            assert addr in (SP-8,SP-4)
            writes.append((addr,val&0xffffffff))
        elif addr not in (SP-8,SP-4):
            reads.append(addr)

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    sentinel=bytes((11+i*43)%256 for i in range(4096))
    seed=[0xebb07650+i for i in range(13)]
    values=(-2147483648,-65536,-2,-1,0,1,2,65536,2147483647)
    counts=Counter()
    digest=sha256()
    for (entry,(_,offset)),x,y,decoy in product(METHODS.items(),values,values,(0,1)):
        raw=bytearray(sentinel)
        for record in RECORDS:
            for other in (0x68,0x138,0x208):
                d=((record==RECORDS[0]) ^ bool(decoy))
                pack_into("<i",raw,record-page+other,0x10000 if d else -0x10000)
        for record,value in zip(RECORDS,(x,y),strict=True):
            pack_into("<i",raw,record-page+offset,value)
        vm.mem_write(page,bytes(raw))
        vm.mem_write(STACK,sentinel)
        for r,v in zip(R,seed,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        for log in (calls,reads,writes):
            log.clear()
        vm.emu_start(entry|1,RET,count=100)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==seed[4:12]
        expected=int(not x or not y or (x<0)==(y<0))
        assert vm.reg_read(R[0])==expected
        if x>0:
            observed=(0,1) if y>0 else (0,1,0,0,1)
        elif x<0:
            observed=(0,0,1) if y<0 else (0,0,1,0,1)
        else:
            observed=(0,0,0)
        assert calls==[GETTERS[i] for i in observed]
        assert reads==[a for i in observed for a in (LITERALS[i],RECORDS[i]+offset)]
        assert writes==[(SP-8,seed[3]),(SP-4,RET|1)]
        stack=bytearray(sentinel)
        pack_into("<II",stack,0x7f8,seed[3],RET|1)
        assert vm.mem_read(STACK,4096)==stack and vm.mem_read(page,4096)==raw
        counts[str(expected)]+=1
        digest.update(repr((entry,x,y,decoy,expected,reads)).encode())
    print(json.dumps(dict(image=SHA,cases=sum(counts.values()),outcomes=counts,
                          trace_sha256=digest.hexdigest()),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    verify(stock(sys.argv[1]))
```

### membership.py

```python
"""Confirm the exact fifth-slot members and the original two record getters."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,GETTERS,LITERALS,METHODS,RECORDS,SHA,stock

TABLES=(
    (0x644fb7d0,"CDirMode_wob_fa_l",0x63ceabde),
    (0x644fb7f0,"CDirMode_wob_fl_s",0x63ceae64),
    (0x644fb810,"CDirMode_wob_fh_s",0x63ceacf8),
    (0x644fb830,"CDirMode_wob_fa_t",0x63ceada8),
    (0x644fb870,"CDirMode_wob_fl_l",0x63ceac9a),
    (0x644fb890,"CDirMode_wob_fafl_s",0x63ceae06),
    (0x644fb8b0,"CDirMode_wob_fh_l",0x63ceab2e),
    (0x644fb8d0,"CDirMode_wob_fl_t",0x63ceae64),
    (0x644fb8f0,"CDirMode_wob_fhfa_l",0x63ceab80),
    (0x644fb930,"CDirMode_wob_fa_s",0x63ceada8),
    (0x644fb950,"CDirMode_wob_fh_t",0x63ceacf8),
    (0x644fb970,"CDirMode_wob_fafl_l",0x63ceac3c),
    (0x644fb990,"CDirmode_wob_fhfa_s",0x63cead4a),
)


def check(path,index,*refs):
    image=stock(path)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def word(a):
        return unpack_from("<I",image,a-BASE)[0]

    def op(a):
        insn,=md.disasm(image[a-BASE:a-BASE+4],a,count=1)
        return insn.mnemonic,insn.op_str

    assert set(METHODS)=={entry for _,_,entry in TABLES}
    for table,cls,entry in TABLES:
        assert word(table-8)==0 and word(table+16)==entry|1
        name=word(word(table-4)+4)
        expected=f"N6Camera2LC15MovieContrastAF{len(cls)}{cls}E".encode()+b"\0"
        assert image[name-BASE:name-BASE+len(expected)]==expected
    assert op(GETTERS[0])==("ldr","r0, [pc, #4]")
    assert op(GETTERS[1])==("ldr","r0, [pc, #8]")
    for pc,lit,record,delta in zip(GETTERS,LITERALS,RECORDS,(0,0x298),strict=True):
        assert op(pc+2)==("add","r0, pc")
        assert (pc+6+word(lit)+delta)&0xffffffff==record
    assert op(GETTERS[0]+4)==op(GETTERS[1]+8)==("bx","lr")
    assert op(GETTERS[1]+4)==("add.w","r0, r0, #0x298")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,(size,off) in METHODS.items():
            assert domains.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (size,"code","prologue")]
            assert not db.execute("SELECT 1 FROM call_edge WHERE callee_va=?",(entry,)).fetchall()
            instr=list(md.disasm(image[entry-BASE:entry+size-BASE],entry))
            assert sum(i.size for i in instr)==size
            assert [int(i.op_str[1:],16) for i in instr if i.mnemonic=="bl"]==[
                GETTERS[n] for n in (0,1,1,1,0,0)]
            assert [i.op_str.split(", [")[1] for i in instr if i.mnemonic in ("ldr","ldr.w")]==[
                f"r0, #{off:#x}]"]*6
    refs=refs or ("8acf50fd",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert not set(METHODS).intersection(int(str(r["va"]),0) for r in map(json.loads,raw.splitlines()))
        pattern="|".join(f"{entry:x}" for entry in METHODS)
        hit=subprocess.run(["git","grep","-iEl",pattern,ref,"--","docs/evidence","docs/map/sources",
                            "docs/avcam-map/shards"],capture_output=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr
    print(json.dumps(dict(image=SHA,shard="S9R",typed_fifth_slots=len(TABLES),
                          distinct_entries=len(METHODS),refs=refs),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    check(*sys.argv[1:])
```

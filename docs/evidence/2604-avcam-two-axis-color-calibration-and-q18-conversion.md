# E2604 — Two-axis color calibration and unsigned Q18 conversion

The two exact S9R rows at 0x63d8e63a (22 bytes) and 0x63acac20 (288 bytes) have DECOMPILED credit in [E2150](2150-avcam-two-axis-color-calibration-and-fixed-point-conversions.md) at upstream 3f861ca7 and topic 2a64d01d. The following evidence upgrades each row once for its positive-divisor numerical contract with populated, disjoint records.

## Two-axis conversion

The stock Q18 calls at 0x63acac94 and 0x63acac9e return min(65535, ((x << 18) mod 2^32) div d), where d is a positive unsigned word. The first result is retained in r9 and the second in r0. The numerator wraps at x = 16384. With x = 16383, divisors 65532 and 65533 produce uncapped quotients 65536 and 65534. No positive input produces an uncapped 65535. For k = x mod 16384 the numerator is 4k × 65536. The consecutive positive divisors 4k and 4k + 1 already straddle the threshold for each nonzero k.

Each extraction and observation profile ran 129 two-call windows. The traced profile checks all eight scalar instruction starts, positive division arguments, 78 saturations and 180 passing results. The first control incorrectly expected LR to equal the caller continuation. The stock epilogue loads PC from the frame, while LR retains the last nested call's return address. The final verifier checks both separately.

## Class selection and publication

The second verifier begins in the stock dispatcher at 0x63acad68. Selector 3 invokes both modes in sequence at 0x63acad8a and 0x63acad98. Selector 1 invokes mode 1 at 0x63acada6. Other tested selectors invoke mode 0 at 0x63acadb8. Bank codes 1–6 select banks 0–5, and codes 0 and 7 select bank zero. Each callee reads its own pair of halfwords. A positive reference gives a bounded unsigned Q12 ratio and reference zero supplies 4096. Both Q12 divisions, when present, precede the Q18 conversions. The calibration coefficients and the seed difference are signed halfwords. For each axis, the signed product shifted right by six adjusts divisor base 262144. The admitted cases have positive computed divisors.

The verifier checks both division stages and all six ordered halfword stores per call. The first pair contains converted coordinates, and the next four stores copy the original measurements to the result and banked publication records. An axis below its lower threshold gives class 1, above its upper threshold gives class 2, and otherwise gives class 0. Equality belongs to the middle class for ordered thresholds. The lower test takes precedence when thresholds cross. The two axes occupy the low and high nibbles of the return byte. The caller retains mode 0's result in r8 and mode 1's in r0 at 0x63acadc0.

Each extraction passed 14,978 stock dispatcher windows per profile. Four additional direct-entry controls exercise modes 2 and 0xffffffff, which the callee normalizes to mode 0. These modes were injected at the callee entry. The stock call at 0x63acada6 supplies mode 1. All 98 local instruction starts and all nine classes were observed. Cases include negative seed deltas, positive divisors 8 and 1, two zero Q12 references, Q18 wrap, crossed thresholds and equality. The independent model checks output pages and stack guards again with all hooks removed. The first dispatcher model expected interleaved Q12 and Q18 divisions. Tracing established the actual order and the corrected checker asserts it.

Calibration acquisition, zero computed divisors and live thresholds are outside these contracts. [E2609](2609-avcam-four-lane-color-correction-and-packed-score-publication.md) covers the enclosing dispatcher's own behavior.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in calibration_q18 calibration_dispatch; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `calibration_q18.py` | `7c1905e3a3fe0aa6d45bc967fc2a3cc48b0e31f8f2f8b333ce5091aea2ecc387` |
| `calibration_dispatch.py` | `e2a677cf7569da2f84f0dfec56fc2df23609b6a1ddf732b87ef85a8cd1efb894` |

## calibration_q18.py

```python
"""Verify the positive-divisor Q18 conversion at both stock call sites."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY, END = 0x63d8e63a, 0x63d8e650
START, STOP = 0x63acac8e, 0x63acaca2
DIV, MIN = 0x635d9b28, 0x63d8e614
STACK, SP = 0x2a000000, 0x2a000800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]

def oracle(x, divisor):
    return min(65535, ((x % 16384) * 262144) // divisor)

def replay(image, pair, traced, coverage, outcomes):
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    ranges = ((START, STOP), (ENTRY, END), (DIV, 0x635d9d7a), (MIN, ENTRY))
    for page in sorted({lo & ~4095 for lo, _ in ranges}):
        vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, UC_PROT_READ | UC_PROT_WRITE)
    (x, dx), (y, dy) = pair
    initial = bytearray(b"\xa5" * 4096)
    initial[0x804:0x810] = pack("<III", dx, x, y)
    vm.mem_write(STACK, bytes(initial))
    for i, register in enumerate(REG):
        vm.reg_write(register, 0xdead1000+i)
    vm.reg_write(REG[0], dy)
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    witnessed = []

    def observe(uc, pc, size, _):
        assert any(lo <= pc < hi for lo, hi in ranges), hex(pc)
        if ENTRY <= pc < END:
            coverage.add(pc)
        if pc == DIV:
            witnessed.append(tuple(uc.reg_read(r) for r in REG[:2]))
        if pc == MIN:
            outcomes[uc.reg_read(REG[1]) > 65535] += 1

    if traced:
        vm.hook_add(UC_HOOK_CODE, observe)
    vm.emu_start(START | 1, STOP, count=512)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == STOP
    expected = oracle(x, dx), oracle(y, dy)
    assert (vm.reg_read(REG[9]), vm.reg_read(REG[0])) == expected
    assert vm.reg_read(REG[11]) == dy
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    assert vm.reg_read(arm.UC_ARM_REG_LR) == 0x63d8e64d
    assert all(vm.reg_read(REG[i]) == 0xdead1000+i for i in (4, 5, 6, 7, 8, 10))
    assert vm.mem_read(STACK, 0x7f8) == initial[:0x7f8]
    assert vm.mem_read(SP, 0x800) == initial[0x800:]
    if traced:
        assert witnessed == [((v << 18) & 0xffffffff, d) for v, d in pair]
    return expected

def main():
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    index = sys.argv[2]
    digest = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("select size,region,origins from function where va=?", (ENTRY,)).fetchall() == [(22,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va", (ENTRY,)).fetchall() == [
            (0x63acac94,0x63acac20,"bl"), (0x63acac9e,0x63acac20,"bl")]
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    body = list(md.disasm(image[ENTRY-BASE:END-BASE], ENTRY))
    calls = [i for i in md.disasm(image[START-BASE:STOP-BASE], START) if i.mnemonic == "bl"]
    assert [(i.address,i.op_str) for i in calls] == [(0x63acac94,"#"+hex(ENTRY)),(0x63acac9e,"#"+hex(ENTRY))]
    xs = (1, 2, 16383, 16384, 16385, 32767, 32768, 65535, 65536, 65537, 0xffffffff)
    ds = (1, 2, 3, 4, 5, 262143, 262144, 262145, 0x7fffffff, 0x80000000, 0xffffffff)
    cases = [(x,d) for x in xs for d in ds]
    boundary = [(1,5,52428), (1,4,65535), (16383,65532,65535),
                (16383,65533,65534), (16384,1,0), (16385,5,52428),
                (65537,262144,1), (1,262145,0)]
    for x,d,result in boundary:
        assert oracle(x,d) == result
        cases.append((x,d))
    coverage, outcomes = set(), Counter()
    for k, left in enumerate(cases):
        pair = left, cases[-1-k]
        assert replay(image,pair,True,coverage,outcomes) == replay(image,pair,False,coverage,outcomes)
    assert coverage == {i.address for i in body}
    assert set(outcomes) == {False, True}
    print(json.dumps(dict(index=digest, windows_per_profile=len(cases), calls_per_profile=len(cases)*2,
                          covered_starts=sorted(map(hex,coverage)), saturation_counts=outcomes,
                          boundaries=boundary), indent=2))

if __name__ == "__main__":
    main()
```

## calibration_dispatch.py

```python
"""Verify the original two-axis color dispatcher, two classifications, and ordered stores."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256,verify_index

BASE=0x635c6000
DISPATCH,STOP,OWNER=0x63acad68,0x63acadc0,0x63acac20
SITES=(0x63acad8a,0x63acad98,0x63acada6,0x63acadb8)
DIV=0x635d9b28
REF,PUB,CAL=0x644242a8,0x644286a8,0x6442d508
SLOTS={0x645a5dc4:REF,0x645a53c8:PUB,0x645aab0c:CAL}
RANGES=((DISPATCH,STOP),(OWNER,0x63acad30),(0x63acab78,0x63acabc0),
        (0x63d8db2a,0x63d8db32),(0x63d8e614,0x63d8e650),(DIV,0x635d9da0))
DATA,STACK=0x18000000,0x18100000
OBJ,ROOT,OUT=DATA,DATA+0x20,DATA+0x400
SP=STACK+0x800
MASK=0xffffffff
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def signed16(x):
    return ((x+32768)&65535)-32768


def predict(mode,bank,seed,table,refs,measure):
    quotients=[]
    scales=[]
    converted=[]
    raw=measure[2*mode:2*mode+2]
    for axis,value in enumerate(raw):
        ref=refs[2*mode+axis]
        if ref:
            quotients.append((value<<12,ref))
            normalized=min(65535,(value<<12)//ref)
        else:
            normalized=4096
        k=signed16(table[(8 if mode else 96)+2*bank+axis])
        divisor=max(0,262144+((k*signed16(seed-2240))>>6))
        assert divisor>0
        numerator=(normalized<<18)&MASK
        scales.append((numerator,divisor))
        converted.append(min(65535,numerator//divisor))
    x,y=converted
    stores=[(PUB+4*(bank+8*mode),x),(PUB+4*(bank+8*mode)+2,y),
            (OUT+0x28+4*mode,raw[0]),(PUB+0x40+4*(bank+6*mode),raw[0]),
            (OUT+0x2a+4*mode,raw[1]),(PUB+0x42+4*(bank+6*mode),raw[1])]
    def category(v,lower,upper):
        return 1 if v<lower else 2 if v>upper else 0
    return (category(x,table[4],table[6])+16*category(y,table[5],table[7]),
            quotients+scales,stores)


class Replay:
    def __init__(self,image,observe):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.observe=observe
        self.pcs=set()
        pages={p for lo,hi in RANGES for p in range(lo&-4096,(hi+4095)&-4096,4096)}
        for p in pages|{x&-4096 for x in SLOTS}:
            vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in pages else 0))
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        for p in (DATA,STACK,REF&-4096,CAL&-4096,PUB&-4096):
            vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p in (DATA,STACK,PUB&-4096) else 0))
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        if observe:
            vm.hook_add(u.UC_HOOK_CODE,self.code)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.store)

    def code(self,vm,pc,size,_):
        assert any(lo<=pc and pc+size<=hi for lo,hi in RANGES),hex(pc)
        if OWNER<=pc<0x63acad30:
            self.pcs.add(pc)
        if pc==OWNER:
            self.calls.append((vm.reg_read(arm.UC_ARM_REG_LR)-5,*[vm.reg_read(r) for r in REG[:4]]))
        if pc==DIV:
            self.divisions.append((vm.reg_read(REG[0]),vm.reg_read(REG[1])))

    def store(self,vm,access,addr,size,value,_):
        if SP-128<=addr<addr+size<=SP:
            return
        assert size==2
        self.writes.append((addr,value&65535))

    def run(self,selector,bank_code,seed,table,refs,measure,direct=False):
        vm=self.vm
        if direct:
            assert selector>1 and 0<=bank_code<=5
            mode_sites=((0,STOP-4),)
        elif selector==3:
            mode_sites=((0,SITES[0]),(1,SITES[1]))
        elif selector==1:
            mode_sites=((1,SITES[2]),)
        else:
            mode_sites=((0,SITES[3]),)
        bank=bank_code-1 if 1<=bank_code<=6 else 0
        if direct:
            bank=bank_code
        returns=[0,0]
        divisions,writes=[],[]
        for mode,site in mode_sites:
            value,qs,ws=predict(mode,bank,seed,table,refs,measure)
            returns[mode]=value
            divisions.extend(qs)
            writes.extend(ws)
        mem=bytearray(b'\xa5'*4096)
        pub=bytearray(b'\xce'*4096)
        mem[:4]=pack('<I',ROOT)
        mem[ROOT-DATA+0x1a0:ROOT-DATA+0x1a4]=pack('<I',OUT)
        mem[ROOT-DATA+0x14c:ROOT-DATA+0x14e]=pack('<H',seed)
        vm.mem_write(DATA,bytes(mem))
        vm.mem_write(PUB&-4096,bytes(pub))
        vm.mem_write(REF,pack('<4H',*refs))
        vm.mem_write(CAL,pack('<108H',*table))
        vm.mem_write(STACK,b'\xa7'*4096)
        vm.mem_write(SP,pack('<4H',*measure))
        saved=[0x82900000+i for i in range(8)]
        saved[0],saved[1],saved[4]=bank_code,OBJ,selector
        for r,v in zip(REG[4:12],saved,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        self.calls,self.divisions,self.writes=[],[],[]
        if direct:
            for reg,value in zip(REG[:4],(selector,bank,SP,OBJ),strict=True):
                vm.reg_write(reg,value)
            vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        vm.emu_start((OWNER if direct else DISPATCH)|1,STOP,count=6500)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        if not direct:
            saved[0],saved[4]=bank,returns[0]
        assert [vm.reg_read(r) for r in REG[4:12]]==saved
        assert vm.reg_read(REG[0])==returns[0 if direct else 1]
        if self.observe:
            assert self.calls==[(site,selector if direct else mode,bank,SP,OBJ) for mode,site in mode_sites]
            assert self.writes==writes,(selector,bank_code,seed,refs,measure,self.writes,writes)
            assert self.divisions==divisions,(selector,bank_code,seed,refs,measure,self.divisions,divisions)
        for addr,value in writes:
            buf,base=(mem,DATA) if DATA<=addr<DATA+4096 else (pub,PUB&-4096)
            buf[addr-base:addr-base+2]=pack('<H',value)
        assert vm.mem_read(DATA,4096)==mem and vm.mem_read(PUB&-4096,4096)==pub
        assert vm.mem_read(STACK,SP-128-STACK)==b'\xa7'*(SP-128-STACK)
        assert vm.mem_read(SP,0x800)==pack('<4H',*measure)+b'\xa7'*0x7f8
        return returns,divisions,writes


def main():
    image_arg,index=map(Path,sys.argv[1:])
    data=image_arg.read_bytes()
    assert len(data)==16674456 and sha256(data).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    assert all(data[k-BASE:k-BASE+4]==pack('<I',v) for k,v in SLOTS.items())
    with sqlite3.connect(index.resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select size from function where va=?',(OWNER,)).fetchall()==[(288,)]
        assert db.execute('select site_va from call_edge where callee_va=? and caller_va=? order by site_va',
                          (OWNER,0x63acad40)).fetchall()==[(site,) for site in SITES]
    obs,ctl=Replay(data,True),Replay(data,False)
    digest=sha256()
    cases=0
    classes=set()
    calls=Counter()
    def check(selector,bank,seed,table,refs,measure):
        nonlocal cases
        args=(selector,bank,seed,table,refs,measure)
        answer=obs.run(*args)
        assert ctl.run(*args)==answer
        classes.update(answer[0])
        calls.update(hex(c[0]) for c in obs.calls)
        digest.update(repr((args,answer)).encode())
        cases+=1
        return answer
    levels=(3000,5000,7000,9000)
    measures=((700,3200,6400,9600),(0,32768,65534,65535),(16383,16384,16385,16386),
              *((x,y,x,y) for x,y in product((2999,3000,3001,6999,7000,7001),(4999,5000,5001,8999,9000,9001))))
    for selector,bank,seed,base,refs,measured in product(
            (0,1,3,MASK),range(8),(0x8c0,0x900),(0,0x8000),
            ((0,4096,4097,0),(1,4096,4097,65535),(4096,)*4),measures):
        table=(0,0,0,0,*levels,*((base+17*i)&65535 for i in range(100)))
        check(selector,bank,seed,table,refs,measured)
    # Negative signed seed deltas distinguish the two positive divisor boundaries.
    for seed,coeff,d in ((1728,32767,8),(2240-513,32704,1)):
        assert 262144+((coeff*(seed-2240))>>6)==d
        table=(0,0,0,0,65000,65000,5000,5000,*([coeff]*100))
        result,divisions,writes=check(3,6,seed,table,(0,0,0,0),(100,200,300,400))
        assert result==[34,34] and divisions==[(4096<<18,d)]*4
        assert [val for _,val in writes[:2]]==[65535,65535]
    entry_controls=0
    for mode,bank in product((2,MASK),(0,5)):
        table=(0,0,0,0,*levels,*([0]*100))
        args=(mode,bank,2240,table,(4096,)*4,(5000,10000,3000,3500))
        result=obs.run(*args,direct=True)
        assert ctl.run(*args,direct=True)==result
        assert result[0]==[32,0]
        entry_controls+=1
        digest.update(repr((args,result)).encode())
    assert classes=={0,1,2,16,17,18,32,33,34}
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    expected={i.address for i in md.disasm(data[OWNER-BASE:0x63acad30-BASE],OWNER)}
    assert expected==obs.pcs,(sorted(expected-obs.pcs),sorted(obs.pcs-expected))
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,dispatcher_windows_per_profile=cases,entry_controls_per_profile=entry_controls,
                          calls_per_profile=calls,classes=sorted(classes),owner_instructions=len(expected),
                          outputs_sha256=digest.hexdigest()),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
```

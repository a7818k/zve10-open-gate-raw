# E1832 — Frame distances, extent ratios and rectangle ordering

The ILCE-6400 2.00 packaged ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Four distinct S9R entries reproduce complete normal returns. Their numerical contracts use original code and an independent integer oracle.

| Thumb entry | Indexed size | Local contract | Cases |
| --- | ---: | --- | ---: |
| `0x63cd18b0` | 86 | Manhattan distance between two signed-frame centers | 49 |
| `0x63cd1ae8` | 82 | Two extent ratios from signed-frame records with unsigned extents | 45 |
| `0x63da56ba` | 160 | Compare squared distances using two packed rectangles | 18 |
| `0x63da58de` | 170 | Compare squared distances using two rectangles with four-byte prefixes | 18 |

## Signed frame methods

The first two routines occupy slots +0x28 and +0x24 of the stock `Camera::FC::FrameBase<short>` active table at `0x644fa4e0`. The verifier checks the original type name and the exact odd Thumb pointers independently. The four methods in [E1831](https://github.com/ivica00/bionz-x-research/pull/237) occupy different slots. The unsigned-ratio verifier in [E1818](1818-avcam-subject-frame-extent-scaling-and-ratios.md) uses `0x63cd1ae8` as the exclusive end of a helper's instruction range.

**Center distance.** r0 and r1 point to aligned, disjoint 12-byte frame records. The class pointer is at +0, signed x and y are at +4 and +6, and unsigned width and height are at +8 and +10. The original method uses the native center method at vtable slot +0x18 twice. For the admitted inputs, each center component fits a signed halfword and equals the signed origin plus half the corresponding extent rounded down. The distance leaf reads the two resulting centers as signed halfwords. The return in r0 is the sum of the absolute x and y differences. Seven records crossed in both orders include negative centers, odd extents, coincident centers and offsets on both axes.

**Extent ratios.** r0 and r1 point to numerator and reference frames. The output in r2 is a separate aligned record with two writable halfwords at +4 and +6. For each axis the method computes `floor(100 * extent / max(1, reference_extent))`. The maximum helper and division both execute. The two stores preserve the low 16 bits of the respective quotients and leave the record header and neighboring bytes intact. At return r0 holds the full height quotient. The input origins have no role on this route. The fixtures include reference extents of zero and one. With a numerator of 1920 by 1080 and a one-by-one reference the original stores the low halfwords of 192,000 and 108,000 and returns 108,000 in r0.

## Unsigned rectangle comparisons

Both routines take a reference point in r0, the first rectangle in r1 and the second in r2. The point's unsigned x and y are at +4 and +6. The packed input has four unsigned halfwords x, y, width, height at +0/+2/+4/+6. In the prefixed variant the same geometry begins at +4. The four prefix bytes are opaque. Use aligned records, representable unsigned-halfword centers, and squared sums that fit an unsigned word.

Each comparator constructs two native temporary frames, computes their centers, calls the squared-distance leaf at `0x63cd1d72` twice, and then releases the private temporaries. For each rectangle the independent result is `(cx − px)² + (cy − py)²`. The unsigned comparison returns one precisely when the first distance is larger. The 18 tests per layout give five first-farther results, five second-farther results and eight ties. Two outcomes per layout discriminate between squared distance and Manhattan distance. The original incoming BLs are at `0x63da5830` and `0x63b0d750`. These calls establish the two entries, while the intended ordering of any higher-level subject list remains open.

## Reproduction

Use the matching local original image with Unicorn 2.1.4. The membership check also needs Capstone 5.0.7 and the Phase 0 SQLite index. Run the extracted scripts from the repository root.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl
```

Each method executes within declared native ranges and private records, reaches its original return, and restores SP and r4–r11. Inputs are read-only. The ratio method has exactly two writable output fields. Two runs of the 130 cases produced receipt SHA-256 `486b3ec9d609209dfd23294897f2288b1b286334edbe7dcb28bdf0ae3c0d9a40`. The membership script verifies the four exact prologue rows and seven original direct calls against the 58,144-row index. Shared arithmetic leaves receive no function credit here.

### replay.py

```python
"""Verify original frame distances, extent ratios and rectangle ordering."""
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
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    saved = {n: 0x11100000 + n for n in range(4,12)}
    for index,value in (saved | regs).items():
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
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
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
    assert all(vm.reg_read(REGS[n])==v for n,v in saved.items())
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)

SV, UV = 0x644fa4e0, 0x644fa520
MANHATTAN, RATIOS, PACKED, PREFIXED = 0x63cd18b0, 0x63cd1ae8, 0x63da56ba, 0x63da58de
SIGNED_TEMP = ((0x63763c8c,0x63763ca0),(0x63763c20,0x63763c2e))
SIGNED_LITERALS = ((0x63763ca0,0x63763ca8),(0x63763c30,0x63763c38),(0x645a2380,0x645a2384))
UNSIGNED_TEMPS = ((0x63763c50,0x63763c64),(0x63763c08,0x63763c16),
                  (0x63763b98,0x63763bb6),(0x63763b48,0x63763b56))
UNSIGNED_LITERALS = ((0x63763c64,0x63763c6c),(0x63763c18,0x63763c20),
                     (0x63763bb8,0x63763bc0),(0x63763b58,0x63763b60),
                     (0x645a2aec,0x645a2af0),(0x645a4370,0x645a4374))

def center(rect):
    x,y,w,h=rect
    return (x+w//2,y+h//2)

def signed_record(rect):
    return pack('<IhhHH',SV,*rect)

def signed_distance():
    # Include negative centers on both axes, non-square rectangles and odd extents.
    records=((-55,-30,31,18),(-25,-37,45,31),(30,21,52,47),(-6,-8,12,16),
             (15,-2,65,19),(-2,40,60,41),(61,53,89,75))
    for left,right in product(records,repeat=2):
        v,w,seen,_,_,_=replay(MANHATTAN,{0:A,1:B},
            ((MANHATTAN,0x63cd18f4),*SIGNED_TEMP,(0x63cd1890,0x63cd18a6),(0x63cd1d86,0x63cd1daa)),
            readonly=((A,A+12),(B,B+12)),original=(*SIGNED_LITERALS,(SV+0x18,SV+0x1c)),
            staged=((A,signed_record(left)),(B,signed_record(right))),
            calls=(0x63cd1890,0x63cd1d86),stack_bytes=80,limit=220)
        assert v==sum(abs(x-y) for x,y in zip(center(left),center(right))) and not w
        assert [(pc,args[:2]) for pc,args in seen]==[(0x63cd1890,(A,SP-24)),(0x63cd1890,(B,SP-32)),(0x63cd1d86,(SP-24,SP-32))]
    return len(records)**2

def extent_ratios():
    sources=((41,61),(320,241),(641,481),(852,480),(1920,1080))
    references=((20,32),(320,240),(641,481),(1280,720),(852,480),(1,1),(0,240),(320,0),(0,0))
    for (sw,sh),(rw,rh) in product(sources,references):
        expected=(100*sw//max(1,rw),100*sh//max(1,rh))
        v,w,_,_,(actual,),_=replay(RATIOS,{0:A,1:B,2:DEST},
            ((RATIOS,0x63cd1b3a),(0x63cd1adc,0x63cd1ae8),(0x635d9da0,0x635da022)),
            readonly=((A,A+12),(B,B+12)),scratch=((DEST,DEST+12),),
            staged=((A,signed_record((-21,12,sw,sh))),(B,signed_record((33,-5,rw,rh))),(DEST,b'\xa5'*12)),
            stack_bytes=128,limit=480)
        wanted=[q&65535 for q in expected]
        assert v==expected[1] and w==[(DEST+4,2,wanted[0]),(DEST+6,2,wanted[1])]
        assert actual==b'\xa5'*4+pack('<HH',*wanted)+b'\xa5'*4
    return len(sources)*len(references)

def comparator(entry):
    offset=0 if entry==PACKED else 4
    outer=(entry,0x63da5738 if entry==PACKED else 0x63da595c)
    fixtures=(((100,100),(101,96,8,8),(101,101,4,4)),
              ((40,30),(30,20,20,20),(10,0,61,61)),
              ((480,275),(420,210,121,131),(500,280,21,31)),
              ((0,0),(0,0,1,1),(1,1,2,2)),((1920,1080),(1270,711,30,18),(890,631,89,65)),
              ((110,70),(91,61,76,18),(91,60,38,20)))
    results={'first_farther':0,'second_farther':0,'equal':0,'metric_disagreements':0}
    for (px,py),first,second in fixtures:
        for left,right in ((first,second),(second,first),(first,first)):
            center1,center2=center(left),center(right)
            delta=lambda c:(abs(c[0]-px),abs(c[1]-py))
            a,b=delta(center1),delta(center2)
            d1,d2=sum(x*x for x in a),sum(x*x for x in b)
            assert 0<=d1<=0xffffffff and 0<=d2<=0xffffffff
            little=lambda rect: (b'\xcd\x57\xca\x2e' if offset else b'')+pack('<4H',*rect)
            lbuf,rbuf=little(left),little(right)
            v,w,calls,_,_,_=replay(entry,{0:A,1:B,2:DEST},
                (outer,*UNSIGNED_TEMPS,(0x63cd1806,0x63cd181c),(0x63cd1d72,0x63cd1d86)),
                readonly=((A,A+8),(B,B+len(lbuf)),(DEST,DEST+len(rbuf))),original=UNSIGNED_LITERALS,
                staged=((A,pack('<IHH',0,px,py)),(B,lbuf),(DEST,rbuf)),
                calls=(0x63cd1806,0x63cd1d72),stack_bytes=108,limit=340)
            assert v==int(d1>d2) and not w
            assert [(pc,args[:2]) for pc,args in calls]==[
                (0x63cd1806,(SP-44,SP-24)),(0x63cd1806,(SP-56,SP-32)),
                (0x63cd1d72,(SP-24,A)),(0x63cd1d72,(SP-32,A))]
            results['first_farther' if d1>d2 else 'second_farther' if d1<d2 else 'equal']+=1
            results['metric_disagreements']+=int((sum(a)>sum(b))!=(d1>d2))
    assert all(results.values())
    return results

if __name__=='__main__':
    def word(va):
        return unpack_from('<I',DATA,va-BASE)[0]
    assert word(0x645a72e8)==SV-8 and orig(word(word(SV-4)+4),26)==b'N6Camera2FC9FrameBaseIsEE\x00'
    assert word(SV+0x24)==RATIOS|1 and word(SV+0x28)==MANHATTAN|1
    print(json.dumps({'image_sha256':SHA,'signed_distances':signed_distance(),'ratios':extent_ratios(),
                      'packed_comparisons':comparator(PACKED),'prefixed_comparisons':comparator(PREFIXED)},indent=2))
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

entries = {0x63cd18b0: 86, 0x63cd1ae8: 82, 0x63da56ba: 160, 0x63da58de: 170}
calls = {0x63da5830: 0x63da56ba, 0x63b0d750: 0x63da58de, 0x63cd18dc: 0x63cd1d86,
         0x63da5704: 0x63cd1d72, 0x63da570e: 0x63cd1d72,
         0x63da5928: 0x63cd1d72, 0x63da5932: 0x63cd1d72}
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
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```

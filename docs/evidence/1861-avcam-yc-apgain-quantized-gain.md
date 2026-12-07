# E1861 — YC calibrated gain and rounded product

The source is the 16,674,456-byte ILCE-6400 v2.00 ORIL at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Both helpers have exact S9R rows in the 58,144-function index. Original caller `0x6399efc0` references the exact format `YC: CalcApgain: ApiIdx = 0x%x` at `0x63f2a3b1`. Its BL instructions reach these helpers directly. These are local YC gain calculations. Physical response and image-pipeline use after the caller remain open.

| Entry | Indexed size | Original CalcApgain BL sites |
| --- | ---: | --- |
| `0x639982dc` | 148 | `0x6399f058`, `0x6399f090`, `0x6399f1c6` |
| `0x63d41ad0` | 34 | `0x6399f0c8`, `0x6399f3d0` |

## Selected Q6 gain on a word

At `0x639982dc`, r0 points to a writable aligned u32, and r1 to a disjoint aligned record. The original gate uses the byte at r1+0x78. Values 32–35 select the active calculation. The other values return without a destination write. The active path reads a u32 selector at +4 and a u16 key at +0x94.

The original GOT word `0x645a9af4` points to calibration RAM at `0x644248a8`. The three rows contain four u16 knots and four u8 values. Selector 9 uses offsets +0xce/+0x970. Selectors 11 and 12 use +0x146/+0x978. Other selectors use +0/+0x974. The replay stages strictly monotonic knot rows at that original RAM base. Runtime table initialization and knot units remain unverified.

The helper uses original bracket and byte-interpolation calls. In order of increasing key, within a bracket `k0,k1` with ordinates `v0,v1`, the returned gain is `v0 + round((v1-v0)*(key-k0)/(k1-k0))`, with signed adjustment half-ties away from zero. Outside the interval it selects the edge ordinate. The original output is the low u32 of `old*gain`, shifted logically right by six, and is stored once at the original destination. The fixtures distinguish slopes, endpoint clamping, half-ties and product wrap before shift. These results are separate from the earlier CalcCoring halfword-add helper `0x63998370`. The common bracket helper credited by E1840 receives no additional credit.

## Rounded product with optional upper bound

At `0x63d41ad0`, r0 and r1 hold factors, r2 is an unsigned divisor, r3 an unsigned upper bound, and incoming SP+0 holds an unsigned lower bound. An r3 value of zero disables upper clipping. The original CalcApgain call at `0x6399f0c8` uses a staged gain byte as the second factor, divisor 128, upper bound 511 and lower bound zero.

The ordinary scoped contract uses u16 factors and divisor, plus ordered u32 bounds when the upper bound is enabled. The full product and rounding bias fit in u32 for these operands. A nonzero divisor yields `floor((a*b+floor(divisor/2))/divisor)`, which rounds nearest with upward ties. A zero divisor sets the intermediate result to zero. The result is then bounded below and, if enabled, above. The routine returns the resulting u32 in r0. The replay checks the native divider arguments and witnesses the zero-divisor bypass before the inner division.

## Reproduction

Both entries support SPEC_READY for the stated local domains. The 1,420 full native returns include 720 curve cases and 700 bounded products. They verify normal original returns, restored SP, ordered output stores where applicable and preserved adjacent bytes. Use Python and Unicorn 2.1.4. The membership script also needs Capstone 5.0.7 and the corrected first-party SQLite index with xrefs. Extra paths are used for exact-address overlap checks.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

Both receipts match SHA-256 `35ece18894b0bed00c354cceaa12c16f0e18a415162acd023ac04352ad47b776`. Membership verifies both exact entries, five original BLs and the caller's named source reference. The overlap pass checked 71 prior ledger inputs.

### verify.py

```python
"""Replay two original YC CalcApgain helpers."""
from hashlib import sha256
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
           stop=RET,calls=(),stack_bytes=None,caller_stack_word=False):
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
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,4):
            return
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
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


from itertools import product

SCALE = 0x63d41ad0
CURVE = 0x639982dc
GOT,TABLE = 0x645a9af4,0x644248a8
INIT,GATE,BRACKET,INTERP = 0x63d40d10,0x63d419f2,0x63d40d20,0x639488e8
BANKS = ((0,0x974),(0xce,0x970),(0x146,0x978))
CALIBRATION = (((0,100,300,650),(64,93,71,251)),
               ((650,300,100,0),(247,17,85,4)),
               ((10,30,70,130),(13,12,45,90)))


def curve_value(knots, values, key):
    pairs = sorted(zip(knots,values))
    if key <= pairs[0][0]:
        return pairs[0][1]
    if key >= pairs[-1][0]:
        return pairs[-1][1]
    for (low,a),(high,b) in zip(pairs,pairs[1:]):
        if low <= key <= high:
            delta=(b-a)*(key-low)
            q,r=divmod(abs(delta),high-low)
            nearest=q+(2*r>=high-low)
            return a+(nearest if delta>=0 else -nearest)
    raise AssertionError(key)


def curve_cases():
    def word(va):
        return unpack_from("<I",orig(va,4))[0]
    assert (0x639982ee+word(0x63998368)+word(0x6399836c))&0xffffffff==GOT
    assert word(GOT)==TABLE
    tables=[]
    for (ko,vo),(knots,values) in zip(BANKS,CALIBRATION):
        tables.extend(((TABLE+ko,pack("<4H",*knots)),(TABLE+vo,bytes(values))))
    code=((CURVE,0x63998366),(INIT,0x63d40d20),(GATE,0x63d41a00),
          (BRACKET,0x63d40daa),(INTERP,0x6394896e),(0x6394897a,0x63948980),(0x635d9da0,0x635da034))
    rows=[]
    for selector,gate,key,old in product((0,9,10,11,12,13),(31,32,33,34,35,36),
                                          (0,20,30,50,70,100,150,300,650,651),(128,0x12345678)):
        bank=1 if selector==9 else 2 if selector in (11,12) else 0
        active = 32<=gate<=35
        gain = curve_value(*CALIBRATION[bank],key) if active else None
        expected = ((old*gain)&0xffffffff)>>6 if active else old
        fixture=[*tables,(B+4,pack("<I",selector)),(B+0x78,bytes((gate,))),(B+0x94,pack("<H",key))]
        _,writes,calls,pcs,(out,),_=replay(CURVE,{0:DEST,1:B},code,
            readonly=tuple((p,p+len(v)) for p,v in fixture),scratch=((DEST,DEST+12),),
            original=((0x63998368,0x63998370),(GOT,GOT+4)),
            staged=(*fixture,(DEST,pack("<I",old)+b"\xa5"*8)),
            stack_bytes=96,limit=1000,calls=(GATE,BRACKET,INTERP))
        assert pcs[-1]==0x63998364 and out==pack("<I",expected)+b"\xa5"*8
        assert writes==([(DEST,4,expected)] if active else [])
        assert [p for p,_ in calls]==([GATE,BRACKET,INTERP] if active else [GATE])
        if active:
            assert calls[1][1][1:3]==(TABLE+BANKS[bank][0],key)
            assert calls[2][1][1]==TABLE+BANKS[bank][1]
        rows.append([selector,gate,key,old,gain,expected])
    return rows


def scale_cases():
    rows=[]
    for a,b,div,(lower,upper) in product((0,1,2,3,127,511,65535),(1,3,128,511,65535),
                                            (0,2,3,128,65535),((0,0),(2,511),(17,0),(13,13))):
        q = (a*b+div//2)//div if div else 0
        expected = min(upper,max(lower,q)) if upper else max(lower,q)
        ret,writes,calls,pcs,_,_=replay(SCALE,{0:a,1:b,2:div,3:upper},
          ((SCALE,0x63d41af0),(0x63d4195a,0x63d4196c),(0x635d9b28,0x635d9da0)),
          staged=((SP,pack("<I",lower)),),calls=(0x63d4195a,0x635d9b28),
          stack_bytes=32,caller_stack_word=True,limit=800)
        assert pcs[-1] in (0x63d41aea,0x63d41aee) and ret==expected and not writes
        assert [(pc,args[:2]) for pc,args in calls]==[(0x63d4195a,(a*b,div))]+(
            [(0x635d9b28,(a*b+div//2,div))] if div else [])
        rows.append([a,b,div,lower,upper,ret])
    return rows


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"curve":curve_cases(),"scale":scale_cases()}))
```

### membership.py

```python
"""Verify the exact YC gain rows, named caller, and native branch targets."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
image = Path(sys.argv[1]).read_bytes()
assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
signals = avcam_shards._signals(db)
assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
entries = {0x639982dc:148,0x63d41ad0:34}
calls = {0x6399f058:0x639982dc,0x6399f090:0x639982dc,0x6399f1c6:0x639982dc,
         0x6399f0c8:0x63d41ad0,0x6399f3d0:0x63d41ad0}
dis = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for va,size in entries.items():
    assert owners.get(va,"9R")=="9R"
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[(size,"code","prologue")]
for site,va in calls.items():
    insn, = dis.disasm(image[site-BASE:site-BASE+4],site)
    assert (insn.mnemonic,insn.op_str)==("bl",f"#{va:#x}")
    assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall()==[(0x6399efc0,va,"bl")]
label = 0x63f2a3b1
assert image[label-BASE:].split(bytes(1),1)[0] == b"YC: CalcApgain: ApiIdx = 0x%x"
assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(0x6399efc0,label)).fetchone()
for path in sys.argv[3:]:
    raw = Path(path).read_text().lower()
    assert all(f"{va:08x}" not in raw and str(va) not in raw for va in entries),path
print(json.dumps({"denominator":58144,"shard":"9R","rows":{hex(v):n for v,n in entries.items()},
                  "calls":{hex(p):hex(v) for p,v in calls.items()},"checked_ledgers":len(sys.argv[3:])},indent=2))
```

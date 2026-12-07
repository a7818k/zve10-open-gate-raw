# E1865 — YC aperture gain composition and adjustment

The source is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The exact S9R prologue rows belong to the indexed 58,144-function denominator. The original `0x6399efc0` references `YC: CalcApgain: ApiIdx = 0x%x` at `0x63f2a3b1`. The membership verifier checks four original calls along that path.

| Exact entry | Indexed bytes | Original caller and BL | Native returns |
| --- | ---: | --- | ---: |
| `0x6399eae4` | 160 | `0x6399efc0` at `0x6399f046` | 12 |
| `0x6399e91c` | 456 | `0x6399efc0` at `0x6399f050` | 252 |
| `0x6399eb84` | 276 | `0x6399ec98` at `0x6399efa8`, reached from `0x6399efc0` at `0x6399f352` | 336 |

Each helper writes through the aligned word pointer in r0. The replay uses disjoint writable output and read-only source records, original ROM and table-pointer slots, and private stack. The original calibration RAM addresses are used with explicitly staged monotonic u16 knot and u16 ordinate arrays. The original bracket and halfword interpolation helpers execute. The oracle clamps to the endpoint ordinate outside each range and uses nearest rounding of the signed adjustment with half-ties away from zero inside a bracket. E1840's generic bracket and previously credited gain/coring helpers receive no further credit. Runtime calibration data remains open.

## Three-factor gain

`0x6399eae4` takes a selector byte at r1+0. For fixture selectors 0–2 the original ROM map at `0x63f2cc73` yields 0, 1 and 1. Let selector j map to m. With RAM base `0x644248a8`, the original evaluates four-knot pairs at offsets (knots, ordinates) `(0x11f0+8m,0x1200+8j)`, `(0x10,0x18)` and `(0x20,0x268)` at keys 0, 4096 and 0 respectively. It multiplies all three u16 results, adds 8192 in the low word and logically shifts that word by 14 before storing. Fixtures distinguish selector remapping, fractional interpolation and 32-bit narrowing.

## Four-factor gain and optional byte adjustment

`0x6399e91c` uses the same selector pair at r1+0xa4 and original map. It evaluates that row with key r1+0x94. It evaluates a second four-knot row with u16 key +0x70 and a choice made by fields +4 (mode), +0x96 (gate byte) and +0x24 (submode). The fixture branch pairs are:

| Case | Knot and ordinate offsets |
| --- | --- |
| Mode 9 | +0x37a and +0x382 |
| Mode 2 or 3 with nonzero gate | +0xce4 and +0xcec |
| Mode 2 or 3 with zero gate, or other mode with zero gate | +0x10 and +0x18 |
| Other mode, nonzero gate and submode 2 or 3 | +0xc16 and +0xc1e |
| Other mode, nonzero gate and submode 4 | +0xe90 and +0xe98 |
| Other mode, nonzero gate and other submode | +0xb48 and +0xb50 |

For byte j at +0xa5, the third four-knot row is `(0x550+8j,0x690+8j)` with key +0x76. The fourth six-knot row is `(0x5d0+12j,0x710+12j)` with key +0x72. Fixtures use j = 0 or 1 and a separate +0xa4 selector in 0–2. The original publishes the low word of `(a*b*c*d+2^20)>>21` using full-width multiplication. If the word at +0x14 is nonzero and +0x2c is zero, it multiplies that first word by the calibration byte at RAM+0x34e and overwrites the result with the low product word shifted logically by seven. The fixtures cover both gates, all listed table choices and products requiring more than 32 bits.

## Scalar add, subtract or replacement

`0x6399eb84` accepts a source record in r1 and a final-add flag in r2. It selects the first matching row below. Offset scalars are u16 at RAM base `0x64422748`. Curve keys are u16 at source +0x94.

| First matching condition | Word update |
| --- | --- |
| Source +0x34 equals 1, 4, or 5 | Subtract scalar +0x434, +0x436, or +0x438 respectively, saturating at zero |
| +0x34 equals 9 | Replace with the three-knot curve, knots at RAM `0x64332340`, ordinates at `0x64422748+0x168` |
| +0x38 equals 9 or 12 | Add scalar +0x3fc |
| +0x38 equals 8 | Subtract the interpolated two-knot value (+0x404/+0x408), saturating at zero |
| +0x18 equals 4 or 9 | Add scalar +0x3fc |
| +0x18 equals 2 | Subtract scalar +0x43a, saturating at zero |
| +0x28 is nonzero and +0x54 equals 1 | Subtract the same two-knot value, saturating at zero |
| +0x28 is nonzero and +0x58 equals 5 | Add scalar +0x3fc |
| None | Preserve the original word without an initial store |

If r2 is nonzero, it then adds u16 +0x306 and stores again. The fixtures cover threshold equality, saturation, replacement, addition, no-op and both values of the final-add flag. The stated replay scopes additions to values that fit in u32. Output memory defines the contract. Residual r0 is scratch.

## Reproduction

Use Python and Unicorn 2.1.4. The independent membership verifier also requires Capstone 5.0.7 and the corrected SQLite index with xrefs. Additional ledger paths are checked for an exact overlap.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

Both 600-case runs match SHA-256 `015563afa481d6ba02c3c6e075a8a42da1f35999b64f48a3da750a0b8c343f80`. The replay observes full native returns, bounded private stack and restored SP, exact interpolation operands, every ordered output-word store and neighboring bytes. The membership pass checked 75 ledger inputs. SPEC_READY applies to the scoped local calculations with the named staged inputs. The parent, downstream image processing and physical calibration receive no credit.

### verify.py

```python
"""Replay three complete original YC aperture-gain coefficient helpers."""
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

INIT, BRACKET, INTERP, DIV = 0x63d40d10,0x63d40d20,0x63948988,0x635d9da0
FIXED, SYNTH, ADJUST = 0x6399eae4,0x6399e91c,0x6399eb84
MAP = 0x63f2cc73
CAL, CAL_GOT = 0x644248a8,0x645a9af4
ADJ, ADJ_GOT = 0x64422748,0x645a3298
ALT, ALT_GOT = 0x64332340,0x645aa864
HELPERS = ((INIT,0x63d40d20),(BRACKET,0x63d40daa),(INTERP,0x63948a12),
           (0x63948a1e,0x63948a24),(DIV,0x635da034))
BASE_KNOTS = (0,64,128,256)


def interp(knots, values, q):
    data=sorted(zip(knots,values))
    if q<=data[0][0]:
        return data[0][1]
    if q>=data[-1][0]:
        return data[-1][1]
    for (x,a),(y,b) in zip(data,data[1:]):
        if x<=q<=y:
            n=(b-a)*(q-x)
            f,r=divmod(abs(n),y-x)
            f += 2*r>=y-x
            return a+(f if n>=0 else -f)
    raise AssertionError(q)


def coefficient(base, ko, vo, knots, values):
    return ((base+ko,pack(f"<{len(knots)}H",*knots)),(base+vo,pack(f"<{len(values)}H",*values)))


def run(entry, end, last, regs, fixture, rom, expected, triplets, initial=None, returns=False):
    private=pack("<I",initial if initial is not None else 0xa5a5a5a5)+b"\xa5"*8
    copied = [*fixture,(DEST,private)]
    result,writes,calls,pcs,(out,),_=replay(
        entry,regs,((entry,end),*HELPERS),readonly=tuple((a,a+len(v)) for a,v in fixture),
        original=rom,scratch=((DEST,DEST+12),),staged=copied,calls=(BRACKET,INTERP),
        stack_bytes=224,limit=3200)
    assert pcs[-1]==last
    assert out==pack("<I",expected[-1] if expected else initial)+b"\xa5"*8
    assert writes==[(DEST,4,value) for value in expected]
    want=[item for ko,vo,q in triplets for item in ((BRACKET,ko,q),(INTERP,vo,None))]
    actual=[(pc,args[1],args[2] if pc==BRACKET else None) for pc,args in calls]
    assert actual==want,(hex(entry),actual,want)
    if returns:
        assert result==DEST
    return out[:4].hex()


def fixed_cases():
    assert orig(MAP,3)==bytes((0,1,1))
    rows=[]
    for selector,profile in product(range(3),range(4)):
        base = orig(MAP+selector,1)[0]
        knots = ((100,200,300,400),(100,2000,5000,8000),(300,200,100,0))
        values = ((1001+profile*103,1122,1343,1564),(1745,1826,2117+profile,2128),
                  (2309,2410,2521,2632+profile*5))
        triplets=((0x11f0+base*8,0x1200+selector*8,0),(0x10,0x18,4096),(0x20,0x268,0))
        fixture=[(B,bytes((selector,)))]
        gains=[]
        for (ko,vo,q),k,v in zip(triplets,knots,values):
            fixture.extend(coefficient(CAL,ko,vo,k,v))
            gains.append(interp(k,v,q))
        prod = gains[0]*gains[1]*gains[2]
        expected=((prod+0x2000)&0xffffffff)>>14
        out=run(FIXED,0x6399eb78,0x6399eb76,{0:DEST,1:B},fixture,
                ((0x6399eb78,0x6399eb84),(MAP,MAP+3),(CAL_GOT,CAL_GOT+4)),
                [expected],[(CAL+k,CAL+v,q) for k,v,q in triplets])
        rows.append([selector,profile,gains,expected,out])
    return rows


def synthesized_cases():
    results=[]
    branches=((0,0,0,0x10,0x18),(9,0,0,0x37a,0x382),
              (2,0,0,0x10,0x18),(3,1,0,0xce4,0xcec),
              (0,1,2,0xc16,0xc1e),(0,1,4,0xe90,0xe98),
              (0,1,1,0xb48,0xb50))
    for (mode,gate,sub,k2,v2),j,keys,(first_gate,second_gate) in product(branches,(0,1,2),
             ((0,1,32,50),(32,96,129,250),(650,651,652,655)),((0,0),(1,0),(1,1),(0,1))):
        a5=j%2
        triplets=((0x11f0+orig(MAP+j,1)[0]*8,0x1200+j*8,keys[0]),(k2,v2,keys[1]),
                  (0x550+8*a5,0x690+8*a5,keys[2]),(0x5d0+12*a5,0x710+12*a5,keys[3]))
        knots=(BASE_KNOTS,(260,128,64,0),BASE_KNOTS,(0,30,60,90,180,240))
        values=((1031,1924,2963,4090),(1412,1241,937,835),(730,608,956,1609),
                (4070,2058,3032,512,2041,2225))
        fixture=[(B+4,pack("<I",mode)),(B+0x14,pack("<I",first_gate)),(B+0x24,pack("<I",sub)),
                 (B+0x2c,pack("<I",second_gate)),(B+0x70,pack("<2H",keys[1],keys[3])),
                 (B+0x76,pack("<H",keys[2])),(B+0x94,pack("<H",keys[0])),(B+0x96,bytes((gate,))),
                 (B+0xa4,bytes((j,a5))),(CAL+0x34e,bytes((101,)))]
        gains=[]
        for (ko,vo,q),k,v in zip(triplets,knots,values):
            fixture.extend(coefficient(CAL,ko,vo,k,v))
            gains.append(interp(k,v,q))
        a,b,c,d=gains
        first=((a*b*c*d+2**20)>>21)&0xffffffff
        expected=[first]
        if first_gate and not second_gate:
            expected.append(((first*101)&0xffffffff)>>7)
        value=run(SYNTH,0x6399ead8,0x6399ead4,{0:DEST,1:B},fixture,
                  ((0x6399ead8,0x6399eae4),(CAL_GOT,CAL_GOT+4),(MAP,MAP+3)),expected,
                  [(CAL+k,CAL+v,q) for k,v,q in triplets])
        results.append([mode,gate,sub,j,keys,first_gate,second_gate,gains,expected,value])
    return results


def adjusted_cases():
    results=[]
    vectors=((1,0,0,0,0,0),(4,0,0,0,0,0),(5,0,0,0,0,0),(9,0,0,0,0,0),
             (0,8,0,0,0,0),(2,9,0,0,0,0),(3,12,0,0,0,0),(6,0,4,0,0,0),
             (7,0,9,0,0,0),(8,0,2,0,0,0),(10,0,0,1,1,0),(0,0,0,1,0,5),
             (0,0,0,1,0,4),(0,0,0,0,1,5))
    for (m34,m38,m18,m28,m54,m58),q,initial,extra in product(vectors,(0,50,101,65535),(0,193,512),(0,1)):
        fixtures=[(B+p,pack("<I",v)) for p,v in zip((0x34,0x38,0x18,0x28,0x54,0x58),
                                                        (m34,m38,m18,m28,m54,m58))]
        fixtures.append((B+0x94,pack("<H",q)))
        scalar={0x434:71,0x436:119,0x438:193,0x43a:228,0x3fc:341,0x306:113}
        fixtures.extend((ADJ+off,pack("<H",v)) for off,v in scalar.items())
        tuples=[]
        fixtures.extend(((ALT,pack("<3H",0,50,100)),(ADJ+0x168,pack("<3H",44,101,555))))
        fixtures.extend(coefficient(ADJ,0x404,0x408,(0,100),(613,113)))
        value=initial
        writes=[]
        if m34 in (1,4,5):
            value=max(0,value-scalar[{1:0x434,4:0x436,5:0x438}[m34]])
        elif m34==9:
            value=interp((0,50,100),(44,101,555),q)
            tuples.append((ALT,ADJ+0x168,q))
        elif m38 in (9,12):
            value+=scalar[0x3fc]
        elif m38==8:
            value=max(0,value-interp((0,100),(613,113),q))
            tuples.append((ADJ+0x404,ADJ+0x408,q))
        elif m18 in (4,9):
            value+=scalar[0x3fc]
        elif m18==2:
            value=max(0,value-scalar[0x43a])
        elif m28 and m54==1:
            value=max(0,value-interp((0,100),(613,113),q))
            tuples.append((ADJ+0x404,ADJ+0x408,q))
        elif m28 and m58==5:
            value+=scalar[0x3fc]
        else:
            value=None
        if value is not None:
            writes.append(value)
        if extra:
            writes.append((initial if value is None else value)+scalar[0x306])
        out=run(ADJUST,0x6399ec8c,0x6399ec88,{0:DEST,1:B,2:extra},fixtures,
                ((0x6399ec8c,0x6399ec98),(ADJ_GOT,ADJ_GOT+4),(ALT_GOT,ALT_GOT+4)),writes,tuples,initial)
        results.append([[m34,m38,m18,m28,m54,m58],q,initial,extra,writes,out])
    return results


if __name__=="__main__":
    assert unpack_from("<I",orig(CAL_GOT,4))[0]==CAL
    assert unpack_from("<I",orig(ADJ_GOT,4))[0]==ADJ
    assert unpack_from("<I",orig(ALT_GOT,4))[0]==ALT
    print(json.dumps({"image_sha256":SHA,"fixed":fixed_cases(),"synthesized":synthesized_cases(),
                      "adjusted":adjusted_cases()}))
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
entries = {0x6399eae4:160,0x6399e91c:456,0x6399eb84:276}
calls = {0x6399f046:(0x6399efc0,0x6399eae4),0x6399f050:(0x6399efc0,0x6399e91c),
         0x6399f352:(0x6399efc0,0x6399ec98),0x6399efa8:(0x6399ec98,0x6399eb84)}
dis = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for va,size in entries.items():
    assert owners.get(va,"9R")=="9R"
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[(size,"code","prologue")]
for site,(caller,va) in calls.items():
    insn, = dis.disasm(image[site-BASE:site-BASE+4],site)
    assert (insn.mnemonic,insn.op_str)==("bl",f"#{va:#x}")
    assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall()==[(caller,va,"bl")]
label = 0x63f2a3b1
assert image[label-BASE:].split(bytes(1),1)[0] == b"YC: CalcApgain: ApiIdx = 0x%x"
assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(0x6399efc0,label)).fetchone()
for path in sys.argv[3:]:
    raw = Path(path).read_text().lower()
    assert all(f"{va:08x}" not in raw and str(va) not in raw for va in entries),path
print(json.dumps({"denominator":58144,"shard":"9R","rows":{hex(v):n for v,n in entries.items()},
                  "calls":{hex(p):[hex(c),hex(v)] for p,(c,v) in calls.items()},"checked_ledgers":len(sys.argv[3:])},indent=2))
```

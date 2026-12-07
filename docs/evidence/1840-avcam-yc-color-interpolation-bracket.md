# E1840 — YC color interpolation bracket and weights

The packaged ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Exact Thumb entry `0x63d40d20` has one S9R code/prologue row of 138 bytes in the 58,144-row function denominator.

Original function `0x6395c414` refers to three strings naming `DCV::job_YC_CalcParam` and `WbgainR/G/B`. The function initializes a two-knot stack record, stages two u16 knots, and passes a u16 lookup key to this helper at BL `0x6395c490`. It immediately passes the bracket record and paired byte table to `0x639488e8` at BL `0x6395c498`. This connects the helper to the named YC color parameter path. Knot and key units and any specific relation to color-temperature calibration remain open. The consumer has no exact indexed entry and receives no function credit here.

## Local bracket contract

The call takes a writable aligned state at r0, a separate aligned u16 array at r1, and a u16-valued key in r2. The node count is the u8 at state +0 and lies in 1–255. For a monotonic array, the routine chooses ascending behavior when the first knot is at most the last. In that case the index is the number of knots at most the query. Otherwise the array is descending and the index is the number of knots strictly greater than the query.

The routine writes the index at +0x10 as a byte, first zero and then each increment in order. For an index strictly between zero and the count, the u32 at +4 becomes mode 1 for ascending or mode 2 for descending. The routine writes the positive distance between the two adjacent knots as a u32 at +0xc, then the distance from their lower endpoint to the query as a u32 at +8. The ascending mode can report numerator zero at an exact knot. The descending mode can report numerator equal to its denominator. Repeated adjacent knots are skipped according to the same comparisons and do not produce a zero denominator on the admitted monotonic domain. When the index is zero or the count, the routine writes mode zero and preserves the two existing words at +8/+0xc. It returns with the input state pointer in r0.

The bounded original replay checks 79 calls, including ascending and descending equality, constant and repeated knots, a singleton, u16 extrema and count 255. It observes 43 endpoint results, 18 mode-1 interiors and 18 mode-2 interiors. It verifies every ordered state store, unchanged bytes, restored SP and normal native return. Calibration, downstream color output and device activity are outside this local numerical contract.

## Reproduction

Use Python and Unicorn 2.1.4. The membership check additionally needs Capstone 5.0.7 and a corrected project index with xrefs.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

The repeat receipts have SHA-256 `e1cbfc2cead95d004b5607f2df4eadeffe3b95bc07f867934838d5cc40fd5237`. The membership replay confirms both local caller instructions and indexed edges and checked 49 tracked and pending ledger inputs for overlap. Proposed maturity is SPEC_READY for the stated local domain.

### verify.py

```python
"""Replay the original YC lookup bracket writer."""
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


ENTRY = 0x63d40d20

def main():
    fixtures = ((100,400),(400,100),(128,128),(0,65535),(65535,0),(123,),
                (30,30,80,80,200),(200,80,80,30,30),(200,200,200),
                tuple(range(0,765,3)),tuple(range(762,-1,-3)))
    results = []
    for knots in fixtures:
        for query in sorted({0,65535,*[k for knot in (knots[0],knots[len(knots)//2],knots[-1])
                                       for k in range(max(0,knot-1),min(65535,knot+1)+1)]}):
            ascending = knots[0] <= knots[-1]
            index = sum(k <= query if ascending else k > query for k in knots)
            mode = (1 if ascending else 2) if 0 < index < len(knots) else 0
            state = bytearray(b"\xa5"*20)
            state[0] = len(knots)
            expected = state.copy()
            expected[16] = index
            expected[4:8] = pack("<I",mode)
            writes = [(DEST+16,1,i) for i in range(index+1)] + [(DEST+4,4,mode)]
            numerator = denominator = None
            if mode:
                low,high=sorted(knots[index-1:index+1])
                numerator,denominator=query-low,high-low
                expected[8:16]=pack("<2I",numerator,denominator)
                writes.extend(((DEST+12,4,denominator),(DEST+8,4,numerator)))
            ret, actual, _, _, (after,), _ = replay(
                ENTRY,{0:DEST,1:B,2:query},((ENTRY,0x63d40daa),),
                readonly=((B,B+2*len(knots)),),scratch=((DEST,DEST+20),),
                staged=((B,pack(f"<{len(knots)}H",*knots)),(DEST,state)),
                stack_bytes=12,limit=2200)
            assert ret==DEST and after==expected and actual==writes
            results.append([len(knots),knots[0],knots[-1],query,index,mode,numerator,denominator])
    print(json.dumps({"image_sha256":SHA,"cases":results}))

if __name__=="__main__":
    main()
```

### membership.py

```python
"""Verify fixed YC lookup entry, original BLs, and S9R membership."""
import json
from pathlib import Path
import sqlite3
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import DATA, BASE, SHA

if not __debug__:
    raise RuntimeError("Run with assertions enabled")
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
signals = avcam_shards._signals(db)
assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
rows = {0x63d40d20:138}
all_calls = {0x6395c490:(0x6395c414,0x63d40d20),0x6395c498:(0x6395c414,0x639488e8)}
for va,size in rows.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[(size,"code","prologue")]
    assert owners.get(va,"9R")=="9R"
assert 0x639488e8 not in signals["functions"]
d = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for site,(caller,target) in all_calls.items():
    (insn,) = d.disasm(DATA[site-BASE:site-BASE+4],site)
    assert (insn.mnemonic,insn.op_str)==("bl",f"#{target:#x}")
    assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall()==[(caller,target,"bl")]
for address in (0x63f22889,0x63f228bb,0x63f228ed):
    text, = db.execute("SELECT text FROM string WHERE va=?",(address,)).fetchone()
    assert "DCV::job_YC_CalcParam: Wbgain" in text
    assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(0x6395c414,address)).fetchone()
for ledger in sys.argv[3:]:
    raw = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in raw and str(va) not in raw for va in rows),ledger
print(json.dumps({"denominator":58144,"shard":"9R","entries":{hex(va):size for va,size in rows.items()},
                  "call_sites":[hex(site) for site in all_calls],"overlap_files":len(sys.argv[3:])},indent=2))
```

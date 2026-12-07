# E1852 — YDET cumulative-window score

The source is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Original helper `0x63dbf4f8` has a unique 128-byte S9R index row. The native admitted instructions reach one of two returns at `0x63dbf53a` and `0x63dbf53e`. The index extent is separate from the executed body, which ends just before `0x63dbf540`.

The original YDET parent `0x63bc6200` references `YDET/EC_YDET.cpp` and calls `0x63bc5fcc`. That routine calls the score helper at `0x63bc6116`, `0x63bc6172` and `0x63bc61e2`. This work uses those calls as provenance. E1848 stops at the first BL. E1838 covers other normalization and rebinning entries. The parent slices and separate metering work receive no additional credit here.

The complete original helper takes an aligned 32-word inclusive cumulative histogram in r0, low and high unsigned Q8 threshold factors in r1/r2, the inclusive first bin in r3, and the inclusive last bin in the low byte at incoming SP+0. The ordinary contract uses nondecreasing cumulative u32 counts from per-bin populations 0–65,535, threshold factors 0 ≤ low ≤ high ≤ 256, and 0 ≤ first ≤ last ≤ 31. A valid Thumb return and 24 writable private stack bytes below the aligned incoming SP support the two nested call frames.

Let `T=C[31]`, `M=C[last]-(C[first-1] if first>0 else 0)`, `L=floor(low*T/256)`, and `H=floor(high*T/256)`. The original returns zero if M < L. Otherwise it passes `256*(min(M,H)-L)` and `H-L` to original divider wrapper `0x63db832e`. The wrapper skips division when the second argument is zero, which gives zero here. For a nonzero span the helper returns the quotient truncated downward. It narrows the quotient with UXTH before return. The admitted result lies in 0–256, so narrowing preserves the value. This is a normalized count-window score. Runtime calibration, bin placement and interpretation by subsequent exposure decisions remain open.

The replay checks the original code and divider edges, arguments, both original returns, restored SP and unchanged non-stack memory. Receipts cover 294 complete calls with 77 below-threshold cases, 104 zero-width threshold spans, 41 upper-cap cases and 72 remaining cases. Inputs include empty and nonempty histograms, a single-bin window, the whole range, interior and tail windows, and a nonzero canary in the upper three bytes of the stack slot. The stated local domain supports SPEC_READY.

## Reproduction

Use Python with Unicorn 2.1.4. The independent membership script needs Capstone 5.0.7 and the corrected SQLite index with xrefs. Supply any extra ledger paths after the database to check overlaps.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

Both replay receipts match SHA-256 `4b8a2800adbf7471c1c242c09757502839d226c21604b561067c1ad41bbeb41b`. The membership pass found the three original BLs and no exact-entry overlap in 59 tracked or pending ledger inputs.

### verify.py

```python
"""Replay the complete original YDET percentile-window normalization helper."""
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
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,1):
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


from itertools import accumulate, product

ENTRY = 0x63dbf4f8
DIVIDER = 0x63db832e
RETURN_PCS = (0x63dbf53a,0x63dbf53e)


def oracle(cumulative, low, high, start, end):
    total = cumulative[-1]
    mass = cumulative[end] - (cumulative[start-1] if start else 0)
    lower, upper = total*low//256, total*high//256
    if mass < lower:
        return 0, None, "below"
    numerator = (min(mass,upper)-lower)*256
    span = upper-lower
    return (numerator//span if span else numerator), (numerator,span), (
        "zero_span" if not span else "capped" if mass>upper else "between")


def main():
    profiles = ([0]*32,[i+1 for i in range(32)],[2048]*32,[512]+[0]*30+[512],
                [(i%3)*47 for i in range(32)],[65535]*32)
    thresholds = ((0,64),(32,145),(176,224),(0,256),(64,64),(0,0),(127,128))
    windows = ((0,0),(0,6),(0,31),(11,31),(24,31),(6,17),(15,15))
    counts = dict.fromkeys(("below","zero_span","capped","between"),0)
    cases = []
    for (profile,bins),(low,high),(start,end) in product(enumerate(profiles),thresholds,windows):
        cumulative = list(accumulate(bins))
        expected, args, branch = oracle(cumulative,low,high,start,end)
        value,writes,calls,pcs,_,_=replay(ENTRY,{0:B,1:low,2:high,3:start},
            ((ENTRY,0x63dbf540),(DIVIDER,0x63db833e),(0x635d9b28,0x635d9da0)),
            readonly=((B,B+128),),
            staged=((B,pack("<32I",*cumulative)),(SP,pack("<I",end|0x5fa62100))),
            calls=(DIVIDER,0x635d9b28),stack_bytes=24,limit=800,caller_stack_word=True)
        assert value==expected and not writes and pcs[-1] in RETURN_PCS
        assert [tuple(r[:2]) for _,r in calls] == ([] if args is None else [args]*(1+bool(args[1])))
        assert [pc for pc,_ in calls] == ([] if args is None else [DIVIDER]+([0x635d9b28] if args[1] else []))
        counts[branch]+=1
        cases.append([profile,low,high,start,end,value,branch])
    assert all(counts.values())
    print(json.dumps({"image_sha256":SHA,"entry":hex(ENTRY),"branches":counts,"cases":cases}))


if __name__ == "__main__":
    main()
```

### membership.py

```python
"""Verify the exact YDET window-score row and original caller."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, ENTRY, PARENT = 0x635c6000, 0x63dbf4f8, 0x63bc5fcc
CALLS = (0x63bc6116,0x63bc6172,0x63bc61e2)
image = Path(sys.argv[1]).read_bytes()
assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
signals = avcam_shards._signals(db)
assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
assert owners.get(ENTRY,"9R") == "9R"
assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[(128,"code","prologue")]
d = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for call in CALLS:
    assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(call,)).fetchall()==[(PARENT,ENTRY,"bl")]
    insn, = d.disasm(image[call-BASE:call-BASE+4],call)
    assert (insn.mnemonic,insn.op_str)==("bl",f"#{ENTRY:#x}")
assert db.execute("SELECT caller_va,callee_va FROM call_edge WHERE site_va=0x63bc6392").fetchall()==[(0x63bc6200,PARENT)]
assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(0x63bc6200,0x63f7a9a2)).fetchone()
for path in sys.argv[3:]:
    ledger = Path(path).read_text().lower()
    assert f"{ENTRY:08x}" not in ledger and str(ENTRY) not in ledger,path
print(json.dumps({"denominator":58144,"row":[hex(ENTRY),128,"9R"],"calls":[hex(call) for call in CALLS],
                  "checked_ledgers":len(sys.argv[3:])},indent=2))
```

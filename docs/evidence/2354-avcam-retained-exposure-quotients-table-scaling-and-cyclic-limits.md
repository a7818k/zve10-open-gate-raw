# E2354 — Retained exposure quotients, table scaling and cyclic limits

The retained-exposure owner at `0x63ba6418` uses two small original quotient routines after selecting its numerical inputs. E2176 and E2179 identify neighboring capture arithmetic from this owner. This replay follows its three local arithmetic paths and executes both quotient entries directly.

| Stock entry | Return contract |
| --- | --- |
| `0x63dbb666` (16 bytes) | For unsigned 32-bit inputs and a nonzero divisor, the low 16 bits of the unsigned quotient, zero-extended in r0. A zero divisor returns zero directly. |
| `0x63dbb676` (14 bytes) | For signed 32-bit inputs and a nonzero divisor, the quotient truncated toward zero as a 32-bit result. For the minimum signed word divided by −1, the returned word is 0x80000000. A zero divisor returns zero directly. |

The four original calls to the unsigned wrapper all belong to the same capture owner. At `0x63ba79a0`, a byte selector and a full-word selector choose one of three byte pairs. The firmware multiplies each byte by 16, divides by 60 through the wrapper, and writes the low byte of the two results at destination offsets +0x321 and +0x322. Each fixture distinguishes the six available source bytes. Execution stops after the second store at `0x63ba79fc`.

The first signed path begins at `0x63ba7070`. It halves the signed phase toward zero and reads a signed halfword from the stock 1,024-entry table at `0x63e749bc`, at index (256 − half-phase) modulo 1,024. The owner sign-extends a separate retained halfword, scales it by 128 and divides it by that table value. It writes the low halfword of the quotient back to the same cell. The original lookup, wrapper, divider and store run continuously. The table experiment covers every index and includes positive, zero and negative divisors. The next branch at `0x63ba7094` is the stop.

The second signed path begins at `0x63ba7390` with a prepared reference, a sample halfword and two byte thresholds. It computes the shorter distance around a 1,024-step cycle. If the distance is `m` and the thresholds are `a,b`, the wrapper divides `256 × (m − 4a)` by `4 × (b − a)`. The original clamp then limits 256 minus the signed quotient to [0,256]. The verifier checks increasing, reversed and equal thresholds, both directions around zero, and the half-cycle case. The stop is `0x63ba73d0`, before the next input-dependent operation. The other indexed caller of the signed wrapper is outside these photographic windows.

Per extraction, the verifier checks 708 complete direct returns per wrapper and 832 selected byte pairs, 1,032 table-derived updates and 216 cyclic-limit results. It compares native registers, argument order at the original divider entries, input reads and output stores with separate integer calculations. Original code owns all calculations and publications. Fixtures provide local record fields and control values. Both exact S9R wrappers advance from UNMAPPED to SPEC_READY. The enclosing capture owner, physical units, and the upstream producers receive no credit.

## Reproduction

Save the Python fences together in `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the ILCE-6400 v2.00 index rebuilt with upstream revision `db7386ce`. Both private ORIL extractions have 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The matching receipts have SHA-256 `d9fc5b979c26c119f97bc5b0e379d2a122632bda7c2bde2ed78963c02994b4f1`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" db7386ce cb518d61
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" db7386ce cb518d61
```

### verify.py

```python
"""Replay two native exposure quotients and their original photographic caller windows."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
UQ, SQ = 0x63dbb666, 0x63dbb676
UDIV, SDIV = 0x635d9b28, 0x635d9da0
PAIR, LOOKUP, LIMIT = 0x63ba79a0, 0x63ba7070, 0x63ba7390
STOPS = {PAIR:0x63ba79fc, LOOKUP:0x63ba7094, LIMIT:0x63ba73d0}
TABLE = 0x63e749bc
STACK, RECORD, SOURCE, OUTPUT, STOP = (0x18540000 + i*4096 for i in range(5))
SP = STACK + 0x900
REG = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
MASK = 0xffffffff
CODE = ((UQ, SQ+14), (UDIV, 0x635d9d7a), (SDIV, 0x635da022),
        (0x63dbb6bc,0x63dbb6c4), (0x63ba5200,0x63ba520e),
        (0x63dbb800,0x63dbb81a), *((start,stop) for start,stop in STOPS.items()))


def stock(path):
    raw = Path(path).read_bytes()
    assert __debug__ and len(raw) == 16674456 and sha256(raw).hexdigest() == SHA
    assert 0x63ba520a + unpack_from("<i", raw, 0x63ba5210-BASE)[0] == TABLE
    return raw


def signed(word):
    return word - 2**32 if word & 2**31 else word


def quotient(wrapper, numerator, divisor):
    if divisor == 0:
        return 0
    if wrapper == UQ:
        return (numerator // divisor) & 65535
    n, d = signed(numerator), signed(divisor)
    value = abs(n) // abs(d)
    return (-value if (n < 0) != (d < 0) else value) & MASK


class Replay:
    def __init__(self, raw):
        self.raw = raw
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        pages = {page for lo, hi in CODE for page in range(lo & ~4095, ((hi-1)&~4095)+1,4096)}
        for page in sorted(pages | {TABLE & ~4095, (TABLE+2047) & ~4095}):
            vm.mem_map(page,4096,5 if page in pages else 1)
            vm.mem_write(page,raw[page-BASE:page-BASE+4096])
        for page,perm in ((STACK,3),(RECORD,1),(SOURCE,1),(OUTPUT,3),(STOP,5)):
            vm.mem_map(page,4096,perm)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,self.memory)
        self.counts = Counter()
        self.digest = sha256()

    def code(self, vm, pc, size, unused):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE), hex(pc)
        if pc in (UQ,SQ,UDIV,SDIV):
            self.calls.append((pc,vm.reg_read(REG[0]),vm.reg_read(REG[1])))

    def memory(self, vm, kind, address, size, value, unused):
        if kind == u.UC_MEM_WRITE:
            if SP-8 <= address < address+size <= SP:
                return
            assert (address,size) in self.allowed, (hex(address),size)
            self.stores.append((address,size,value & ((1<<(8*size))-1)))
        elif SP-8 <= address < address+size <= SP:
            return
        else:
            self.reads.append((address,size))

    def start(self):
        vm = self.vm
        self.calls,self.stores,self.reads,self.allowed = [],[],[],[]
        for i,reg in enumerate(REG):
            vm.reg_write(reg,0x71a50000+i)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        for page in (STACK,RECORD,SOURCE,OUTPUT):
            vm.mem_write(page,b"\xa5"*4096)

    def run(self,entry,regs,operations,reads,stores):
        vm = self.vm
        self.allowed = [(a,n) for a,n,v in stores]
        for i,value in regs.items():
            vm.reg_write(REG[i],value & MASK)
        saved = [vm.reg_read(reg) for reg in REG[4:12]]
        stop = STOPS.get(entry,STOP)
        vm.emu_start(entry|1,stop,count=1500)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        if entry in (UQ,SQ):
            assert [vm.reg_read(reg) for reg in REG[4:12]]==saved
        expected = []
        for wrapper,n,d in operations:
            expected.append((wrapper,n,d))
            if d:
                expected.append((UDIV if wrapper==UQ else SDIV,n,d))
        assert self.calls==expected,(self.calls,expected)
        assert self.reads==reads,(self.reads,reads)
        assert self.stores==stores,(self.stores,stores)
        result = vm.reg_read(REG[0])
        self.counts[hex(entry)]+=1
        self.digest.update(json.dumps([entry,regs,expected,reads,stores,result]).encode()+b"\n")
        return result

    def direct(self,entry,n,d):
        self.start()
        assert self.run(entry,{0:n,1:d},[(entry,n,d)],[],[]) == quotient(entry,n,d)

    def pair(self,mode,selector,codes):
        self.start()
        vm = self.vm
        vm.mem_write(RECORD+0x44,bytes([mode]))
        vm.mem_write(RECORD+0x30,pack("<I",selector))
        lanes=(0x1b,0x1c,0x37,0x38,0x39,0x3a)
        for offset,value in zip(lanes,codes,strict=True):
            vm.mem_write(SOURCE+offset,bytes([value]))
        idx=0 if mode!=1 else 4 if selector==1 else 2
        operations=[(UQ,x*16,60) for x in codes[idx:idx+2]]
        stores=[(OUTPUT+0x321+i,1,quotient(*op)) for i,op in enumerate(operations)]
        reads=[(RECORD+0x44,1),(RECORD+0x30,4),(SOURCE+lanes[idx],1),(SOURCE+lanes[idx+1],1),(0x63ba7bcc,4)]
        self.run(PAIR,{4:OUTPUT,5:RECORD,9:SOURCE},operations,reads,stores)
        assert vm.mem_read(OUTPUT+0x320,4)==bytes([165,stores[0][2],stores[1][2],165])

    def lookup(self,phase,sample):
        self.start()
        vm=self.vm
        vm.mem_write(OUTPUT+0x100,pack("<h",sample))
        half=abs(phase)//2 * (-1 if phase<0 else 1)
        lane=TABLE+2*((256-half)%1024)
        divisor=unpack_from("<h",self.raw,lane-BASE)[0] & MASK
        op=(SQ,(sample*128)&MASK,divisor)
        answer=quotient(*op)
        reads=[(OUTPUT+0x100,2),(0x63ba5210,4),(lane,2),(SP+12,4)]
        stores=[(SP+12,4,sample&65535),(OUTPUT+0x100,2,answer&65535)]
        self.run(LOOKUP,{5:OUTPUT+0x102,8:phase},[op],reads,stores)
        assert vm.mem_read(OUTPUT+0xff,4)==b"\xa5"+pack("<H",answer&65535)+b"\xa5"

    def limit(self,point,reference,lo,hi):
        self.start()
        vm=self.vm
        vm.mem_write(SOURCE+10,pack("<H",point))
        vm.mem_write(RECORD+15,bytes([lo,hi]))
        distance=(point-reference)%1024
        distance=min(distance,1024-distance)
        op=(SQ,((distance-4*lo)*256)&MASK,((hi-lo)*4)&MASK)
        value=min(256,max(0,256-signed(quotient(*op))))
        reads=[(SOURCE+10,2),(RECORD+15,1),(RECORD+16,1)]
        assert self.run(LIMIT,{0:reference,3:SOURCE,5:10,8:RECORD},[op],reads,[])==value


def main(path):
    rec=Replay(stock(path))
    rng=Random(2354)
    edges=(0,1,2,3,7,15,16,59,60,61,65535,65536,65537,0x7fffffff,0x80000000,0x80000001,MASK-1,MASK)
    for entry in (UQ,SQ):
        for n,d in product(edges,repeat=2):
            rec.direct(entry,n,d)
        for _ in range(384):
            rec.direct(entry,rng.getrandbits(32),rng.getrandbits(32))
    for mode,selector,x in product((0,1,2,255),(0,1,257,MASK),range(0,256,5)):
        rec.pair(mode,selector,tuple((x+k)&255 for k in (0,17,36,63,91,117)))
    for phase in (*range(0,2048,2),-2049,-1025,-513,-1,1,513,1025,2047):
        rec.lookup(phase,(-32768,-257,-1,0,123,32767)[(phase//2)%6])
    for point,reference,bounds in product((0,1,99,255,511,512,513,767,1023),(0,1,511,1023),
                                           ((0,0),(0,127),(10,64),(64,10),(127,255),(255,255))):
        rec.limit(point,reference,*bounds)
    print(json.dumps({"image_sha256":SHA,"cases":dict(rec.counts),"transcript_sha256":rec.digest.hexdigest()},sort_keys=True))


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    main(sys.argv[1])
```

### membership.py

```python
"""Check the exact denominator entries, stock call edges and previous attributions."""
from pathlib import Path
import json
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, SQ, UQ, SDIV, UDIV, stock

REFS = ("db7386ce", "cb518d61")
CAPTURE = 0x63ba6418
SECOND_CALLER = 0x63dbb6dc
FAMILIES = {
    UQ:(16,UDIV,((0x63ba79b6,CAPTURE),(0x63ba79cc,CAPTURE),(0x63ba79e2,CAPTURE),(0x63ba79f2,CAPTURE))),
    SQ:(14,SDIV,((0x63ba708c,CAPTURE),(0x63ba73be,CAPTURE),(0x63dbb6f2,SECOND_CALLER),
                 (0x63dbb702,SECOND_CALLER),(0x63dbb710,SECOND_CALLER))),
}


def main(path, index, refs):
    raw=stock(path)
    cap=Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(va):
        ins,=cap.disasm(raw[va-BASE:va-BASE+4],va,1)
        return ins.mnemonic,ins.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,(size,child,incoming) in FAMILIES.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[(size,"code","prologue")]
            edges=db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",(va,))
            assert list(edges)==[(site,owner,"bl") for site,owner in incoming]
            assert all(op(site)==("bl",f"#{va:#x}") for site,owner in incoming)
            assert op(va+4)==("bl",f"#{child:#x}")
            assert op(va)==("push","{r3, lr}") and op(va+size-2)==("pop","{r3, pc}")
        assert op(UQ+8)==("uxth","r0, r0") and op(SQ+8)==("pop","{r3, pc}")
        assert op(0x63ba7080)==("bl","#0x63dbb6bc") and op(0x63ba73cc)==("bl","#0x63dbb800")
    checked=[]
    for ref in refs:
        commit=subprocess.check_output(["git","rev-parse",ref],text=True).strip()
        for va in FAMILIES:
            args=["git","grep","-ilE",f"{va:x}|{va:d}",commit,"--","docs/evidence","docs/map/sources","docs/avcam-map"]
            result=subprocess.run(args,capture_output=True,text=True)
            assert result.returncode==1 and not result.stdout and not result.stderr, (ref,hex(va),result.stdout)
        ledger_names=subprocess.check_output(["git","ls-tree","--name-only",f"{commit}:docs/avcam-map"],text=True).splitlines()
        kinds=["leaf-functions","setting-functions"]+[Path(name).stem for name in ledger_names if name.startswith("dag-functions-") and name.endswith(".jsonl")]
        if ref[:8] in REFS:
            assert {"dag-functions-1","dag-functions-2"} <= set(kinds)
        for kind in kinds:
            ledger=subprocess.check_output(["git","show",f"{commit}:docs/avcam-map/{kind}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0) not in FAMILIES for line in ledger.splitlines())
        checked.append(commit)
    print(json.dumps({"image":SHA,"entries":[hex(va) for va in FAMILIES],"prior_refs":checked},sort_keys=True))


if __name__=="__main__":
    main(sys.argv[1],sys.argv[2],sys.argv[3:] or REFS)
```

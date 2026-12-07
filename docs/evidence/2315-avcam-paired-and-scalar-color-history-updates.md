# E2315 — Paired and scalar color history updates

| Stock Thumb entry | Corrected indexed bytes | Original photographic source | S9R change |
|---|---:|---|---|
| `0x63d9075e` | 244 | Three BLs at `0x63acf4ec`, `0x63acf504`, `0x63acf51c` in the stock `PreReview_CalLpfBuf` / `PreReview_writeDevelopParam` owner | UNMAPPED → SPEC_READY |
| `0x63d90852` | 166 | Five BLs in the stock white-balance numerical parent from E2283 and E2312 | DECOMPILED → SPEC_READY |

The original callers use four entries. The paired caller loads three
packed source words at offsets +0, +0xc and +0x14, shares the pointer to
four weights at its SP+0x14, and passes three history spans in the
selected record at +0x1f8, +0x218 and +0x238. Original instructions and
index xrefs link the two named stock strings to that caller. The paired
body returns at `0x63d9082a`. Its indexed span also contains later
unclaimed instructions. E2283 supplies the previous scalar grade for
four slots and nonwrapping byte totals. E2312 uses that same four-slot
contract in a verified parent. It credits the parent separately.

Both entries take a sample word in r0, an aligned private history in
r1, disjoint readable byte weights in r2 and a positive entry count
in r3. Each old slot contains one unsigned Q16 word for the scalar
entry, or two adjacent unsigned Q16 words for the paired entry. Move
the first count−1 old slots toward the tail in descending slot order.
Insert the low sample halfword as an unsigned Q16 word at slot zero.
The paired entry also inserts the high sample halfword in the
second lane. The adjacent lane ordering is preserved in the copies.

Compute a shared divisor `D = sum(weights) mod 256`. For each lane,
the numerator uses the shifted history and the original full byte
weights, adding `floor(D/2)` to the 64-bit weighted sum. For
nonzero D divide the numerator by D, round down, then store the low
32 quotient bits at the history head. The paired version replaces the
low lane before the high lane. At D=0, including a wrapped zero with
nonzero byte weights, it retains the inserted head and skips the
divide. The observed r0 is the last quotient's low word on the
division route. At D=0 the paired version leaves the history base in
r0 and the scalar version leaves the end of the history span.

The fixtures use counts 1, 2, 3, 4, 5 and 8 on two different ordinary
private layouts. Counts other than four and the wrap cases are direct
numeric controls. The evidence establishes no camera source for
those weight vectors or counts beyond the original four-entry
callers. Every case uses fully initialized records. The checker
compares ordered writes and 64-bit divider operands, unchanged
weights, the entire history page, restored SP, saved registers and
stack canaries. The code allowlist admits only the two original
history routines and their local numeric dependencies.

Each stock extraction reproduces 420 returns per entry and 5,730
ordered writes. Of 840 returns, 300 wrap the divisor byte, including
120 wraps to zero. There are 240 zero-divisor cases that skip the
divide, including the 120 wraps. No new credit is assigned to the
original paired insertion leaf already counted by E1966 or to the
adjacent signed history routine.

## Reproduction

The ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at base
`0x635c6000` with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
From the repository root use Python with assertions, Unicorn 2.1.4,
Capstone 5.0.7 and the corrected 58,144-row index. The membership
defaults pin `38459497` and `afb539b0` and compare exact prior records.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 38459497
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 38459497
```

Both receipt files have SHA-256
`fdd337e4e5fbe464b066f9890f1adbda18fd4f46577c78472cbc4b9f35fdd121`.

### verify.py

```python
"""Check paired and scalar stock color history records on native return."""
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
PAIR,SINGLE=0x63d9075e,0x63d90852
DIV=0x63ac4100
MASK=0xffffffff
HIST,WEIGHTS,STACK,RET=(0x23150000+0x1000*i for i in range(4))
SP=STACK+2048
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((0x63d9074a,0x63d9082e),(0x63d9084a,0x63d908e4),
      (DIV,0x63ac412c),(0x63ac4160,0x63ac4194),(0x63ac4510,0x63ac45cc),
      (0x63ac45f6,0x63ac4686),(0x63ac478e,0x63ac4816),(0x63ac4822,0x63ac4834),
      (0x635d9b28,0x635da034))

def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image

def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in pages:
        vm.mem_map(p,4096,5)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,perm in ((HIST,3),(WEIGHTS,1),(STACK,3)):
        vm.mem_map(p,4096,perm)
    writes=[]; divides=[]
    def step(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc==DIV:
            divides.append(tuple(cpu.reg_read(r) for r in R[:4]))
    def access(cpu,kind,p,n,val,_):
        if SP-384<=p<p+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert base<=p<p+n<=base+4*lanes*count and n==4
            writes.append((p-base,val&MASK))
        else:
            assert (base<=p<p+n<=base+4*lanes*count and n==4) or (
                wb<=p<p+n<=wb+count and n==1),(hex(p),n)
    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    counts=dict(pair=0,single=0,wrapped=0,zero=0,wrapped_zero=0,stores=0)
    digest=sha256()
    for entry,count,mode,seed,location in product((PAIR,SINGLE),(1,2,3,4,5,8),range(7),range(5),(0,1)):
        base=HIST+(0x40 if location else 0x98)
        wb=WEIGHTS+(5 if location else 42)
        lanes=2 if entry==PAIR else 1
        prior=[tuple(((17+337*i+2791*j+7111*seed)<<16)|((1231*i+7001*j+13079*seed)&65535)
                     for j in range(lanes)) for i in range(count)]
        if seed==4:
            prior=[tuple((MASK-17*i-2311*j) for j in range(lanes)) for i in range(count)]
        samples=((0,65535),(65535,0),(0x4a3c,0xf115),(0x7018,0x2509),(0xffff,0xfffe))[seed][:lanes]
        weights=((0,),(1,),(255,1),(255,255,127),(128,128),(4,1,7,13),(2,3,12))[mode]
        w=[weights[i%len(weights)] for i in range(count)]
        buf=bytearray([0xe7])*4096
        for i,pair in enumerate(prior):
            for j,value in enumerate(pair):
                pack_into("<I",buf,base-HIST+4*(i*lanes+j),value)
        raw_weights=bytearray([0xf6])*4096
        raw_weights[wb-WEIGHTS:wb-WEIGHTS+count]=bytes(w)
        vm.mem_write(HIST,bytes(buf))
        vm.mem_write(WEIGHTS,bytes(raw_weights))
        vm.mem_write(STACK,b"\x71"*4096)
        packed=samples[0] if lanes==1 else samples[0]|samples[1]<<16
        seeds=[packed,base,wb,count]+[0x13540000+i for i in range(4,13)]
        for r,value in zip(R,seeds,strict=True):vm.reg_write(r,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        writes.clear();divides.clear()
        vm.emu_start(entry|1,RET,count=5400)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==seeds[4:12]
        nxt=[tuple(v<<16 for v in samples),*prior[:-1]]
        expect=[(4*(i*lanes+j),nxt[i][j]) for i in range(count-1,-1,-1) for j in range(lanes)]
        total=sum(w)
        den=total&255
        expected_div=[]
        last=base if lanes==2 else base+count*4
        if den:
            for j in range(lanes):
                n=sum(row[j]*weight for row,weight in zip(nxt,w,strict=True))+den//2
                expected_div.append((n&MASK,n>>32,den,0))
                last=(n//den)&MASK
                expect.append((4*j,last))
        assert divides==expected_div
        assert writes==expect,(entry,count,mode,writes,expect)
        assert vm.reg_read(R[0])==last,(hex(entry),count,mode,hex(vm.reg_read(R[0])),hex(last))
        for off,v in expect: pack_into("<I",buf,base-HIST+off,v)
        assert vm.mem_read(HIST,4096)==buf and vm.mem_read(WEIGHTS,4096)==raw_weights
        assert vm.mem_read(STACK,2048-384)==b"\x71"*(2048-384)
        assert vm.mem_read(SP,2048)==b"\x71"*2048
        counts["pair" if lanes==2 else "single"]+=1
        counts["wrapped"]+=total!=den
        counts["zero"]+=den==0
        counts["wrapped_zero"]+=den==0 and total!=0
        counts["stores"]+=len(writes)
        digest.update(repr((entry,count,mode,seed,location,writes,divides,last)).encode())
    assert counts["wrapped_zero"]
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check the stock color-history linkage, ownership and previous grades."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,PAIR,SINGLE,DIV,SHA,stock

REFS=("38459497","afb539b0")
ROWS={PAIR:244,SINGLE:166}
OWNERS={PAIR:0x63acf3b4,SINGLE:0x63aedabc}
CALLERS={PAIR:(0x63acf4ec,0x63acf504,0x63acf51c),
         SINGLE:(0x63aedaea,0x63aedb06,0x63aedb22,0x63aedb3e,0x63aedc2a)}
CHILDREN={PAIR:((0x63d907a2,0x63d9074a),(0x63d9080e,DIV),(0x63d90824,DIV)),
          SINGLE:((0x63d9089e,0x63d9084a),(0x63d908da,DIV))}
SIGNS=((0x63acf4c8,0x63f6b39f,"CC: PreReview_CalLpfBuf"),
       (0x63acf5d8,0x63f6b3db,"CC: PreReview_writeDevelopParam"))
PREVIOUS="docs/evidence/2283-avcam-white-balance-weighted-pairs-and-history.md"

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    for entry in ROWS:
        for pc in CALLERS[entry]:
            assert op(pc)==("bl",f"#{entry:#x}")
        for pc,target in CHILDREN[entry]:
            assert op(pc)==("bl",f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(s),s)
        for entry,extent in ROWS.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchone()==(extent,"code","prologue")
            assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",(entry,)).fetchall()==[
                (pc,target,"bl") for pc,target in CHILDREN[entry]]
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va in ("+
                              ",".join("?" for _ in CALLERS[entry])+") order by site_va",CALLERS[entry]).fetchall()==[
                (OWNERS[entry],entry,"bl") for _ in CALLERS[entry]]
        for pc,va,prefix in SIGNS:
            assert op(pc)[0]=="add" and op(pc)[1].endswith(", pc")
            assert image[va-BASE:va-BASE+len(prefix)]==prefix.encode()
            assert db.execute("select string_va from string_ref where function_va=? and site_va=?",
                              (OWNERS[PAIR],pc)).fetchall()==[(va,)]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=[json.loads(line) for line in git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines()]
            assert all(int(str(row["va"]),0) not in ROWS for row in rows)
        run=subprocess.run(("git","grep","-ilE","63d9075e|63d90852",ref,"--","docs/evidence",
                            "docs/map/sources","docs/avcam-map"),capture_output=True,text=True)
        assert run.returncode==0 and not run.stderr
        paths=[Path(line.split(":",1)[1]).name[:4] for line in run.stdout.splitlines()]
        assert set(paths)==({"2065","2283","2287"} if ref==refs[0] else {"2065","2283","2287","2312"}),paths
        assert "linked history owner advances UNMAPPED → DECOMPILED" in git("show",f"{ref}:{PREVIOUS}")
    return dict(image=SHA,entries={hex(a):n for a,n in ROWS.items()},incoming_sources=[3,5],refs=list(refs))

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

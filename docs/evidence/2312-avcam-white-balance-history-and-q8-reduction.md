# E2312 — Weighted white-balance history reduction

The packaged ILCE-6400 v2.00 ORIL image contains the exact 500-byte
indexed S9R entry `0x63aedabc`. Original BL `0x63aee6e2` in
`0x63aee5fa` passes its live r4 and r5 as the two inputs. The entry runs
the same weighted sample operators traced by E2283. E2283 also traces
the first operator to the stock `CalAwbAim` source. The earlier
evidence ends the common-caller replay after the two packed returns
and verifies one later history update separately. This replay starts
at the exact entry and runs all original arithmetic and stores through
its original return.

## Inputs and numerical contract

Use initialized, aligned private records with the stock source field
layout. Input r0 +4 supplies the backing record for both stock weighted
means. Input r0 +0 points to a record whose byte +3 enables four optional
halfword writes. Input r1 +0x20 selects the mutable history record.
Input r1 +8 points to the optional halfword destination. Input r1 +0
points to an object whose first word is the three-byte destination
base. The harness supplies both destination pointers and the history
record. Their touched spans are disjoint and independently checked
within a private page. The fixture supplies the local calibration
halfwords and weight bytes at the authentic stock location behind slot
`0x645a3cb4`. The upstream producer of those values and their physical
units remain outside this evidence.

1. The two original means select the stock row groups 0–3 and
   11–14. Each group combines its four u16 two-lane samples using
   shared u16 weights and nearest rounding with half ties up.
   The corpus has nonzero row-weight sums and distinct sample lanes.
2. The original updates four four-word Q16 sequences at history
   +0x4c, +0x5c, +0x6c and +0x7c. It inserts group 0–3 low, group
   0–3 high, group 11–14 low and group 11–14 high, in that order.
   Each inserts the new sample shifted left by 16, moves the first
   three old words one step down, and overwrites slot zero with the
   rounded weighted mean when the four byte weights sum to a nonzero
   value. The tested sums lie in 0–255. At zero sum it leaves the
   inserted word in slot zero. The readback adds 0x8000 in the
   low word before shifting right by 16. Call the four results a,
   b, c and d.
3. Form the signed differences c−a and d−b with saturation to s16.
   Subtract the respective signed calibration starts at +0x244 and
   +0x240, saturate again to s16, then floor each at zero. Convert
   them to Q8 weights over the ordered intervals from zero through the
   respective calibration endpoint spans (+0x246 minus +0x244 and
   +0x242 minus +0x240). The admitted signed starts are nonnegative.
   Two more Q8 weights are raised from the readbacks b and d using the
   ordered unsigned endpoints +0x24c/+0x24e and +0x248/+0x24a.
   Each ramp maps below its lower endpoint to zero, at or above its
   upper endpoint to 256, and rounds the interior to nearest with
   half ties up. Invert the weight from d as 256 minus the result.
4. Multiply the first two Q8 weights and round the product back to
   Q8. Multiply that result by the weight from b and the inverted
   weight from d, then add 32768 and shift right by 16. Insert this
   fifth sample at history +0x8c using the same weights. Store the
   rounded readback halfword at history +0x9c.
5. If the controlling byte is nonzero, the four ordered halfword
   stores at +0x2ee, +0x2f2, +0x2f0 and +0x2f4 contain the first
   rounded product, the b weight, the inverted d weight and the fifth
   sample. The always-written bytes at +0x1b7, +0x1b8 and +0x1b9
   convert the first rounded product, the inverted d weight and the b
   weight from 0–256 to 0–255 using nearest rounding with half ties
   up. The last converted byte remains in r0 on native return.

The arithmetic oracle checks all five sets of history stores, the exact
23-call static roster and numerical call operands, every output byte,
the intact input and stack canaries, restored SP and callee-saved
registers. The corpus uses positive ordered calibration spans, in-range
row storage and ordinary private Q16 histories. Reversed or degenerate
calibration spans, wrapping history weight totals and optical inputs
outside the stated domain remain outside the claim.

Both stock extractions give 576 full parent returns, 384 optional
publications, 144 zero-history-weight cases and 17,520 ordered output
stores per image. The fixed index and original branches distinguish
this new S9R `UNMAPPED → SPEC_READY` from its E2283 children. The
only prior mention at `34fad715` and `6eab2264` is E2283, which
explicitly assigns the parent no grade. None of the children receive
new credit.

## Reproduction

The packaged image is 16,674,456 bytes at base `0x635c6000` with
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Save both Python files in `PACKET`. Run from the repository root with
assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected
58,144-row index.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 34fad715
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 34fad715
```

Twin receipt SHA-256 `156aee6f9f7b7941e0d78d2214e7e463b92456543aba3f79ecd3f410854b9fa0`.

### verify.py

```python
"""Replay the stock weighted white-balance parent's complete numerical route."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into,unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,MEAN_A,MEAN_B=0x63aedabc,0x63ad699c,0x63ad6a18
HISTORY,ROUND,CLIP,RAMP=0x63d90852,0x63d908e4,0x63d8d77a,0x63d909c6
SLOT,CAL=0x645a3cb4,0x643349b8
DATA,DEST,STACK,RET=(0x23120000+i*4096 for i in range(4))
SP=STACK+2048
MASK=0xffffffff
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRY,0x63aedc9e),(MEAN_A,0x63ad6a14),(MEAN_B,0x63ad6a90),
      (0x63d9084a,0x63d908f0),(CLIP,CLIP+14),(RAMP,0x63d90a02),
      (0x63ac4100,0x63ac412c),(0x63ac4160,0x63ac4194),(0x63ac4510,0x63ac45cc),
      (0x63ac45f6,0x63ac4686),(0x63ac478e,0x63ac4816),(0x63ac4822,0x63ac4834),
      (0x635d9b28,0x635da034))

def stock(path):
    b=Path(path).read_bytes()
    assert __debug__ and len(b)==16674456 and sha256(b).hexdigest()==SHA
    word=lambda p:unpack_from("<I",b,p-BASE)[0]
    assert (0x63aedace+word(0x63aedca4)+word(0x63aedca8))&MASK==SLOT
    assert word(SLOT)==CAL and word(0x63aedca0)==0xffff8000
    assert b[0x63f6c066-BASE:0x63f6c06e-BASE]==bytes((11,12,13,14,0,1,2,3))
    return b

def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in pages|{SLOT&~4095,0x63f6c000}:
        vm.mem_map(p,4096,5 if p in pages else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,perm in ((DATA,1),(DEST,3),(STACK,3),(CAL&~4095,1)):
        vm.mem_map(p,4096,perm)
    calls=[]; writes=[]
    def exec_hook(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc in (MEAN_A,MEAN_B,HISTORY,ROUND,CLIP,RAMP):
            calls.append((pc,*[cpu.reg_read(r) for r in R[:4]]))
            if pc==RAMP:
                assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP-48
                expected_top=256 if sum(call[0]==RAMP for call in calls)<=4 else 255
                assert unpack_from("<I",cpu.mem_read(SP-48,4))[0]==expected_top
    def write_hook(cpu,kind,addr,size,val,_):
        if SP-384<=addr<addr+size<=SP:
            return
        assert DEST<=addr<addr+size<=DEST+0x400
        writes.append((addr-DEST,size,val&((1<<(8*size))-1)))
    vm.hook_add(u.UC_HOOK_CODE,exec_hook)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write_hook)
    digest=sha256()
    counts=dict(cases=0,optional=0,stores=0,zero_weights=0)
    for regime,coeff_no,history_no,publish in product(range(8),range(6),range(4),(0,1,255)):
        src=bytearray([0x43])*4096
        dest=bytearray([0xa6])*4096
        weights=((0,0,0,0),(1,0,0,0),(1,2,1,1),(17,31,71,113))[history_no]
        bank,obj,context=DATA+0x100,DATA+0x400,DATA+0x480
        pack_into("<II",src,0,context,bank)
        src[0x483]=publish
        pack_into("<I",src,0x400,DATA+0x450)
        pack_into("<I",src,0x408,DEST)
        pack_into("<I",src,0x420,DEST+0x300)
        pack_into("<I",src,0x450,DEST)
        channels=((100,150,170,180),(170,260,228,355),(450,470,15,20),(0,65535,65535,0),
                  (65535,0,0,65535),(120,230,375,802),(36,70,36,70),(349,67,258,230))
        lo,hi,alo,ahi=channels[regime]
        rows={}
        for group,x,y in ((range(4),lo,hi),(range(11,15),alo,ahi)):
            for i,j in enumerate(group):
                w=(0,1,17,65535)[(i+coeff_no)%4]
                v=(x^(i if coeff_no else 0),y^(3*i if coeff_no else 0),w)
                rows[j]=v
                pack_into("<HHH",src,bank-DATA+8*(0x23+j)+4,*v)
        const=((20,240,10,230,30,500,70,440),
               (0,32,0,64,600,650,800,850),
               (20,240,10,230,10,120,20,220),
               (30,60,50,80,0,65535,0,65535),
               (0,1,0,1,0,1,0,1),
               (0,32767,0,32767,0,64,0,64))[coeff_no]
        config=bytearray([0x62])*4096
        pack_into("<8H",config,(CAL&4095)+0x240,*const)
        pack_into("<4B",config,(CAL&4095)+0x274,*weights)
        expected=[]; edges=[]
        old=[]
        for i in range(5):
            prior=tuple(((13+65*i+207*j+119*regime)<<16)+(12301*j+527*history_no) for j in range(4))
            old.append(prior)
            pack_into("<4I",dest,0x34c+16*i,*prior)
        def mean(ids):
            total=sum(rows[i][2] for i in ids)
            return tuple((sum(rows[i][j]*rows[i][2] for i in ids)+total//2)//total for j in (0,1))
        packed=mean(range(4))+mean(range(11,15))
        def update(i,sample):
            addr=0x34c+16*i
            edges.extend(((HISTORY,sample,DEST+addr,CAL+0x274,4),(ROUND,DEST+addr,0)))
            values=(sample<<16,*old[i][:3])
            expected.extend((addr+4*j,4,values[j]) for j in (3,2,1,0))
            total=sum(weights)
            result=values[0]
            if total:
                result=(sum(v*w for v,w in zip(values,weights,strict=True))+total//2)//total
                expected.append((addr,4,result))
            return ((result+0x8000)&MASK)>>16
        a,b,c,d=(update(i,lane) for i,lane in enumerate(packed))
        def clip(x):
            return max(-32768,min(32767,x))
        def ramp(x,lo,hi,top=256):
            assert 0<=lo<hi<=65535
            if x<lo:return 0
            if x>=hi:return top
            return ((x-lo)*top+(hi-lo)//2)//(hi-lo)
        dx,dy=clip(c-a),clip(d-b)
        cx,cy=clip(dx-const[2]),clip(dy-const[0])
        qx,qy=ramp(max(0,cx),0,const[3]-const[2]),ramp(max(0,cy),0,const[1]-const[0])
        q0,q1=ramp(b,const[6],const[7]),ramp(d,const[4],const[5])
        first=(qx*qy+128)//256
        fifth=((256-q1)*q0*first+32768)//65536
        tail=update(4,fifth)
        expected.append((0x39c,2,tail))
        if publish:
            expected.extend(((0x2ee,2,first),(0x2f2,2,q0),(0x2f0,2,256-q1),(0x2f4,2,fifth)))
        result=None
        for i,v in enumerate((first,256-q1,q0)):
            result=ramp(v,0,256,255)
            expected.append((0x1b7+i,1,result))
        vm.mem_write(DATA,bytes(src))
        vm.mem_write(DEST,bytes(dest))
        vm.mem_write(CAL&~4095,bytes(config))
        vm.mem_write(STACK,b"\x93"*4096)
        seeds=[DATA,obj,0]+[0x13210000+i for i in range(3,13)]
        for r,v in zip(R,seeds,strict=True):vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear();writes.clear()
        vm.emu_start(ENTRY|1,RET,count=8000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==seeds[4:12]
        assert vm.reg_read(R[0])==result
        assert [(p,x) for p,x,*_ in calls[:2]]==[(MEAN_B,DATA),(MEAN_A,DATA)]
        actual=[(p,x,y,*([z,t] if p==HISTORY else [])) for p,x,y,z,t in calls if p in (HISTORY,ROUND)]
        assert actual==edges,(actual,edges)
        expected_ramps=((max(0,cx),0,const[3]-const[2],0),(max(0,cy),0,const[1]-const[0],0),
                        (b,const[6],const[7],0),(d,const[4],const[5],0),
                        (first,0,256,0),(256-q1,0,256,0),(q0,0,256,0))
        assert [tuple(c[1:]) for c in calls if c[0]==RAMP]==list(expected_ramps)
        assert [tuple(v[1:])[:3] for v in calls if v[0]==CLIP]==[
            (32767,0xffff8000,n&MASK) for n in (c-a,d-b,dx-const[2],dy-const[0])]
        assert writes==expected,(regime,coeff_no,history_no,publish,writes,expected)
        for off,n,v in expected:dest[off:off+n]=v.to_bytes(n,"little")
        assert vm.mem_read(DEST,4096)==dest and vm.mem_read(DATA,4096)==src
        assert vm.mem_read(STACK,2048-384)==b"\x93"*(2048-384)
        assert vm.mem_read(SP,2048)==b"\x93"*2048
        counts["cases"]+=1
        counts["stores"]+=len(writes)
        counts["optional"]+=bool(publish)
        counts["zero_weights"]+=not any(weights)
        digest.update(repr((regime,coeff_no,history_no,publish,calls,writes,result)).encode())
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate the common AWB owner's index entry and actual branches."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,MEAN_A,MEAN_B,HISTORY,ROUND,CLIP,RAMP,SHA,stock

REFS=("34fad715","6eab2264")
INCOMING=(0x63aee6e2,0x63aee5fa)
CALLS={
    MEAN_B:(0x63aedac4,),MEAN_A:(0x63aedad4,),
    HISTORY:(0x63aedaea,0x63aedb06,0x63aedb22,0x63aedb3e,0x63aedc2a),
    ROUND:(0x63aedaf4,0x63aedb10,0x63aedb2c,0x63aedb48,0x63aedc36),
    CLIP:(0x63aedb58,0x63aedb68,0x63aedb7e,0x63aedb94),
    RAMP:(0x63aedbba,0x63aedbd8,0x63aedbec,0x63aedc06,0x63aedc6a,0x63aedc7e,0x63aedc92),
}

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    assert op(INCOMING[0])==("bl",f"#{ENTRY:#x}")
    outgoing=sorted((site,target,"bl") for target,sites in CALLS.items() for site in sites)
    for site,target,kind in outgoing:
        assert op(site)==(kind,f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(signals),signals).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchone()==(500,"code","prologue")
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[(*INCOMING,"bl")]
        assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",(ENTRY,)).fetchall()==outgoing
        assert db.execute("select count(*) from function where va in (?,?,?)",(ROUND,CLIP,RAMP)).fetchone()==(0,)
    commits=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for ledger in ("leaf-functions","setting-functions"):
            assert all(int(str(json.loads(s)["va"]),0)!=ENTRY for s in
                       git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl").splitlines())
        grep=subprocess.run(("git","grep","-il",f"{ENTRY:x}",commit,"--","docs/evidence",
                             "docs/avcam-map","docs/map/sources"),capture_output=True,text=True)
        assert grep.returncode==0 and not grep.stderr
        assert grep.stdout.splitlines()==[
            f"{commit}:docs/evidence/2283-avcam-white-balance-weighted-pairs-and-history.md"]
        old=git("show",grep.stdout.strip())
        assert "The parent, division dependencies and the preceding history store helper receive no grade changes." in old
        commits.append(commit)
    return dict(image=SHA,entry=hex(ENTRY),indexed_bytes=500,incoming=1,numeric_calls=len(outgoing),refs=commits)

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

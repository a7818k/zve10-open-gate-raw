# E2299 — Paired YC shading coefficients and rate scaling

Two exact S9R entries call the original calibration grid interpolator verified in E2226. The halfword-ratio writer `0x6398bbd4` has 184 indexed bytes and eight original incoming BLs from `0x6398bc8c`. That owner passes the eight pairs (12+i, 20+i) for i from 0 through 7. The byte-ratio writer `0x63989bac` has 312 indexed bytes and 22 original incoming BLs from `0x6398b272`. Its two selector groups distinguish scaled publication from direct publication. Membership checks every indexed incoming BL, the original gate and interpolation calls, and the original PC-relative calibration slot.

Both use a private source record passed at entry SP. The two output addresses and column selectors are in r0–r3. The stock gate receives the source and constant 4. Its normal active cases use calibration byte +0x268 bit 2, source word +0x64 other than 2 or 3, and accepted context values at source +0x7c. Context 3 yields the fallback on the tested mode. The admitted source fields cover gate-off, the two rejected modes, context rejection, and two accepted contexts. On an active path, each column is read using the original grid interpolator. On a fallback path the original loads two calibration halfwords at +0x230/+0x232 for the halfword writer or +0x234/+0x236 for the byte writer.

On the shared scaled path, a nonzero calibration byte +0x1d5 and source word +0xf0 equal to 1 enable the native `floor(15×x/10)` step on both values. Then the halfword writer uses denominator/numerator pairs at source +0x48/+0x4a and +0x4c/+0x4e. The byte writer uses numerators at +0xdd/+0xdf and denominators at +0xde/+0xe0. Both denominators must be nonzero before either ratio is applied. Each ratio divides the low word of its unsigned product by its own denominator. The shared path caps the first output at 255 and the second at 2047. The positive fixture values stay within their ordinary numerical product domain.

With the byte writer's gate active and calibration byte +0x271 zero, pairs (42+i, 50+i) publish the two raw interpolated low halfwords, bypassing the scaling, ratios and caps. Pairs (12+i, 20+i) use the shared scaled path. A nonzero +0x271 bypasses the original pair-class checks, and the two tested bypass pairs take the scaled path. Other selector combinations can lead to a diagnostic. Those instructions and their callees are outside the execution allowlist.

Both stock copies reproduce 2,304 halfword-writer returns and 5,184 byte-writer returns. The corpus covers all eight halfword pairs and both eight-pair byte groups, two bypass fixtures, distinct nonconstant grids, three Q8 fraction combinations, two interpolation schemes and depths, both optional scaling states, both one-denominator-zero cases and active ratios. It independently checks the interpolation outputs, ordered original bank reads, divider operands, two ordered halfword stores, local r0, native return, preserved registers, and private record and stack canaries. The two recorded output writes are the only non-stack guest writes. The fixtures stage valid local coefficient pages. Earlier stock calibration production, diagnostic output and physical behavior remain outside this experiment.

The fixed-pair halfword writer advances from UNMAPPED to SPEC_READY for the original eight-pair private numerical contract. The byte writer advances from UNMAPPED to DECOMPILED because the measured scope covers these normal groups rather than its complete selector family. E2220 mentions `0x63989bac` as the exclusive endpoint of the preceding dependency span, with no independent grade. Both named ledgers exclude both exact starts. No dependency, caller or tag receives duplicate credit.

## Reproduction

Save both Python fences together. Use Python with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7, and the corrected 58,144-function SQLite index. Both independently extracted ILCE-6400 2.00 stock ORIL images are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_A" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_A" "$AVCAM_INDEX" b0716cbf
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_B" "$AVCAM_INDEX" b0716cbf
```

The matching receipt SHA-256 is `f53ec747de98027bb912ebf1d25b9644aceed7f4ebed454c737b11d9b647b8b0`; the ordered trace digest is `01b349a5feed6e2d259d718dc72aa3313a38783cc762616f0e1e36e3dd477bd9`. The local review also checked `baf529da`, `8dfdac7e`, `f378be83` and `a61915c5` as optional revision arguments.

### verify.py

```python
"""Replay two original YC shading-pair writers on private calibration grids."""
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
HALF,BYTE,GATE,MIX,CELL,DIV=0x6398bbd4,0x63989bac,0x63987b90,0x6398970c,0x63983914,0x635d9b28
CAL,OVERRIDE=0x64335c58,0x6441d848
OUT,SRC,GRID,MAP1,MAP2,BANK,STACK,END=(0x26000000+4096*i for i in range(8))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
LR,PC,S=arm.UC_ARM_REG_LR,arm.UC_ARM_REG_PC,arm.UC_ARM_REG_SP
MASK=(1<<32)-1
CODE=((HALF,0x6398bc82),(BYTE,0x63989bfc),(0x63989c08,0x63989c28),(0x63989c42,0x63989cce),
      (GATE,0x63987bb6),(0x63987bc6,0x63987bde),(0x63987c04,0x63987c18),
      (MIX,0x63989ba2),(CELL,0x6398392e),(0x639839a2,0x63984334),
      (0x63984340,0x63984366),(0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),(DIV,0x635d9d7a))


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def predict(samples,frac,mode,depth):
    def mix(a,b,i):
        d=(b-a)*frac[i]
        return a+(-1 if d<0 else 1)*((abs(d)+(128 if mode==1 else 0))//256)

    def plane(z):
        at=lambda x,y,w:samples[8*x+4*y+2*z+w]
        rows=[mix(mix(at(0,y,0),at(1,y,0),0),mix(at(0,y,1),at(1,y,1),0),3) for y in range(2)]
        return mix(*rows,1)

    return mix(plane(0),plane(1),2) if depth else plane(0)


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={pc&~4095 for lo,hi in CODE for pc in range(lo,hi,2)}
    for page in sorted(code|{0x645a9000,0x645ac000}):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (SRC,GRID,MAP1,MAP2,BANK,CAL&~4095,OVERRIDE&~4095,STACK,OUT):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page in (STACK,OUT) else 0))
    writes,calls,bank_reads=[],[],[]
    count=dict(half_returns=0,byte_returns=0,fallback=0,pair_path=0,raw_high=0,
               override_bypass=0,gain_scalings=0,paired_ratios=0,first_cap=0,second_cap=0)
    dig=sha256()

    def step(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (GATE,MIX,DIV):
            calls.append((pc,tuple(cpu.reg_read(r) for r in R[:2])))

    def access(cpu,kind,addr,n,value,_):
        if kind==u.UC_MEM_WRITE:
            if SP-256<=addr<addr+n<=SP:
                return
            assert n==2 and OUT<=addr<addr+n<=OUT+4096
            writes.append((addr-OUT,value&65535))
        elif BANK<=addr<addr+n<=BANK+4096:
            bank_reads.append((addr,n))

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)

    pair_groups=tuple((entry,start+i,start+8+i,bypass)
                      for entry,start,bypass in ((HALF,12,0),(BYTE,12,0),(BYTE,42,0))
                      for i in range(8)) + ((BYTE,12,20,1),(BYTE,42,50,2))
    gates=((0,1,0),(4,2,0),(4,3,0),(4,1,3),(4,1,0),(4,1,5))
    fractions=((0,0,0,0),(17,91,161,209),(256,256,256,256))
    ratios=((0,3,2,7),(3,5,0,7),(3,5,2,7),(1,1,1,1))
    for (entry,a,b,bypass),(gate,input_mode,context),frac,(rounding,depth),gain,rate in product(
            pair_groups,gates,fractions,((0,0),(1,1)),(0,1),ratios):
        source=bytearray(4096)
        grid=bytearray(4096)
        lane=bytearray(4096)
        table=bytearray(4096)
        calibration=bytearray(4096)
        out=bytearray([0xa2])*4096
        stack=bytearray([0x75])*4096
        grid[:4]=bytes((2,2,2,2))
        pack_into("<II",grid,0xc,MAP1,MAP2)
        for i,f in enumerate(frac):
            pack_into("<H",source,0x90+4*i,f)
        for field,value in ((0x64,input_mode),(0x7c,context),(0xf0,1 if context!=5 else 2),(0x130,GRID)):
            pack_into("<I",source,field,value)
        source[0x10c]=depth
        if entry==HALF:
            for i,value in enumerate(rate):
                pack_into("<H",source,0x48+2*i,value)
        else:
            for i,value in enumerate((rate[1],rate[0],rate[3],rate[2])):
                source[0xdd+i]=value
        c=CAL&4095
        calibration[c+0x1d5]=gain
        calibration[c+0x268]=gate
        calibration[c+0x26a]=rounding
        calibration[c+0x271]=bypass
        for where,value in ((0x230,37),(0x232,1900),(0x234,400),(0x236,4800)):
            pack_into("<H",calibration,c+where,value)
        first=[19+3*i*i for i in range(16)]
        second=[1700+7*i*i for i in range(16)]
        for col,delta,values in ((a,0,first),(b,0x80,second)):
            slot=col if col<28 else col-4
            pack_into("<I",table,4*slot,BANK+delta)
            for i,value in enumerate(values):
                pack_into("<H",lane,delta+2*i,value)
        for addr,buf in ((OUT,out),(SRC,source),(GRID,grid),(MAP1,table),(MAP2,bytes(4096)),
                         (BANK,lane),(CAL&~4095,calibration),(OVERRIDE&~4095,bytes(4096)),(STACK,stack)):
            vm.mem_write(addr,bytes(buf))
        pack_into("<I",stack,0x800,SRC)
        vm.mem_write(SP,bytes(stack[0x800:0x804]))
        vals=[OUT+8,OUT+20,a,b]+[0x72510000+i for i in range(4,13)]
        for reg,value in zip(R,vals):
            vm.reg_write(reg,value)
        vm.reg_write(S,SP)
        vm.reg_write(LR,END|1)
        writes.clear()
        calls.clear()
        bank_reads.clear()
        vm.emu_start(entry|1,END,count=4000)
        assert vm.reg_read(PC)==END and vm.reg_read(S)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==vals[4:12]
        active=bool(gate&4 and input_mode not in (2,3) and context!=3)
        raw=entry==BYTE and active and not bypass and a>=42
        expected_calls=[(GATE,(SRC,4))]
        observed_r0=0
        if active:
            expected_calls.extend(((MIX,(SRC,a)),(MIX,(SRC,b))))
            low,high=predict(first,frac,rounding,depth),predict(second,frac,rounding,depth)
            observed_r0=high
            count["pair_path"]+=1
        else:
            low,high=(37,1900) if entry==HALF else (400,4800)
            count["fallback"]+=1
        if raw:
            count["raw_high"]+=1
        else:
            if entry==BYTE and active and bypass:
                count["override_bypass"]+=1
            if gain and context!=5:
                for v in (low,high):
                    expected_calls.append((DIV,(15*v,10)))
                low,high=15*low//10,15*high//10
                observed_r0=high
                count["gain_scalings"]+=1
            d0,m0,d1,m1=rate
            if d0 and d1:
                expected_calls.extend(((DIV,((low*m0)&MASK,d0)),(DIV,((high*m1)&MASK,d1))))
                low,high=((low*m0)&MASK)//d0,((high*m1)&MASK)//d1
                observed_r0=high
                count["paired_ratios"]+=1
            count["first_cap"]+=low>255
            count["second_cap"]+=high>2047
            low,high=min(low,255),min(high,2047)
        assert writes==[(8,low),(20,high)] and calls==expected_calls,(entry,(writes,calls),((low,high),expected_calls))
        assert vm.reg_read(R[0])==observed_r0
        if active:
            coords=[(x,y,z,w) for z,x,y,w in product(range(2 if depth else 1),range(2),range(2),range(2))]
            expected_reads=[(BANK+delta+2*(8*x+4*y+2*z+w),2) for delta in (0,0x80) for x,y,z,w in coords]
        else:
            expected_reads=[]
        assert bank_reads==expected_reads,(bank_reads,expected_reads,a,b)
        pack_into("<H",out,8,low)
        pack_into("<H",out,20,high)
        assert vm.mem_read(OUT,4096)==out and vm.mem_read(SRC,4096)==source and vm.mem_read(BANK,4096)==lane
        assert vm.mem_read(STACK,0x700)==stack[:0x700] and vm.mem_read(SP,0x800)==stack[0x800:]
        count["half_returns" if entry==HALF else "byte_returns"]+=1
        dig.update(repr((entry,a,b,bypass,gate,input_mode,context,frac,rounding,depth,gain,rate,
                         observed_r0,writes,calls,bank_reads)).encode())
    return dict(image_sha256=SHA,observations=count,trace_sha256=dig.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check exact YC writer starts and the original calibration caller edges."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,BYTE,CAL,GATE,HALF,MIX,SHA,stock

REFS=("b0716cbf",)
ROWS={HALF:184,BYTE:312}
OLD="docs/evidence/2220-avcam-four-channel-calibration-coefficient-interpolation.md"
HALF_SITES=(0x6398bca0,0x6398bcb2,0x6398bcc4,0x6398bcd6,0x6398bce8,0x6398bcfa,0x6398bd0e,0x6398bd20)
BYTE_SITES=(0x6398b28a,0x6398b29a,0x6398b2aa,0x6398b2ba,0x6398b2cc,0x6398b2de,0x6398b2f0,
            0x6398b322,0x6398b334,0x6398b346,0x6398b358,0x6398b368,0x6398b378,0x6398b388,
            0x6398b3b2,0x6398b3c2,0x6398b3d2,0x6398b3e2,0x6398b3f4,0x6398b406,0x6398b418,0x6398b42a)


def verify(data,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=dc.disasm(data[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    outgoing=((0x6398bbe8,HALF,GATE),(0x6398bbfc,HALF,MIX),(0x6398bc06,HALF,MIX),
              (0x63989bbe,BYTE,GATE),(0x63989bec,BYTE,MIX),(0x63989c0c,BYTE,MIX),
              (0x63989c1a,BYTE,MIX),(0x63989c46,BYTE,MIX),(0x63989c50,BYTE,MIX))
    incoming=tuple((site,0x6398bc8c,HALF) for site in HALF_SITES)+tuple(
                   (site,0x6398b272,BYTE) for site in BYTE_SITES)
    for site,_,target in (*incoming,*outgoing):
        assert op(site)==("bl",f"#{target:#x}")
    for l,pc in ((0x6398bc84,0x6398bbf4),(0x63989cd0,0x63989bca),(0x63987c18,0x63987b98)):
        off,delta=unpack_from("<II",data,l-BASE)
        slot=(pc+off+delta)&0xffffffff
        assert slot==0x645a99a8 and unpack_from("<I",data,slot-BASE)[0]==CAL
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,sz in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (sz,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(va,)).fetchall()==[
                (site,owner,"bl") for site,owner,target in incoming if target==va]
        for site,owner,target in outgoing:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchall()==[
                (owner,target,"bl")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in raw.splitlines())
        hit=subprocess.run(["git","grep","-inE","6398bbd4|63989bac",ref,"--","docs/evidence",
                            "docs/map/sources","docs/avcam-map"],capture_output=True,text=True)
        assert hit.returncode==0 and not hit.stderr
        lines=hit.stdout.splitlines()
        assert len(lines)==1 and lines[0].startswith(f"{ref}:{OLD}:")
        assert "(0x63989ba4,0x63989bac)" in lines[0]
    return dict(image_sha256=SHA,shard="S9R",entry_sizes={hex(va):size for va,size in ROWS.items()},
                incoming_bl=len(incoming),local_dependencies=len(outgoing),refs=refs)


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

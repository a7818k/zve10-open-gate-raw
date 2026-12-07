# E2303 — YC shading lane order and final calibration override

E2299 verified the original byte-ratio shading-pair writer at `0x63989bac`. Its original host `0x6398b272` has an exact 586-byte S9R index row and 22 unique BL sites targeting that writer, with the final call shared by three paths. Membership establishes its shading attribution through those original calls and the two stock calibration slots. The corrected index has no incoming direct edge to the host. This experiment enters its original prologue directly and executes the original children and normal return.

The host takes the base of a 32-byte output record in r0, the private source record in r1, and the full mode word in r3. r2 does not participate in the measured calculation. Each original child call receives two destination halfword addresses, two selectors, and the source pointer at its entry SP. There are eight lanes in each array, with first-array offset 0 and second-array offset 0x10.

| Original branch | Column pair for i = 0…7 | Destination lane in both arrays | Effect with interpolation enabled |
| --- | --- | --- | --- |
| Mode word exactly 3 | 42+i, 50+i | i | With the child pair-class bypass disabled, publish both raw interpolated low halfwords. |
| Other mode, source bytes +0xe1 and +0xe2 both zero | 12+i, 20+i | i | Apply the child gain and byte-ratio gates and cap to 255 and 2047. |
| Other mode, both bytes nonzero | 12+i, 20+i | (i+4) mod 8 | Apply the same child arithmetic but rotate which lane receives the result. |

Original high-mode execution skips both lane-selector byte reads. The corpus includes exact mode 3 with mixed byte values to distinguish this priority and word `0x10003` to distinguish full-width mode comparison from low-halfword equality. On the common child fallback, both groups use the private calibration defaults and follow the ordinary capped path. On the numerical interpolation branches the verifier computes both Q8 interpolation modes independently for distinct column data, then checks the native divider operands for optional 15/10 scaling and for byte ratios. A zero in either denominator bypasses both ratios. Mixed lane selectors under a non-3 mode can reach a diagnostic, and the replay excludes those paths.

After the eighth child returns, the original host independently checks bit 3 of byte +0x13b in the packaged override record and checks whether source word +0x7c equals one. When both tests pass, it reads sixteen raw calibration halfwords at offsets +0x286 through +0x2a4 and overwrites all output words in physical order, including after rotated publication. The stock pointer slots `0x645acd50` and `0x645a99a8` resolve to `0x6441d848` and `0x64335c58`; the fixtures populate only private mappings. The output halfwords, the exact original host reads and the raw overwrite order are all checked separately.

Each stock extraction reproduces **1,536 full native returns** (384 straight, 576 rotated, 576 high), **12,288 child calls**, **12,288 interpolation calls**, **19,968 original divisions**, **384 raw overwrites**, and **30,720 ordered halfword stores**. The private replay checks each child argument and its original link register, all final output bytes including neighbors, the original return PC and restored SP and registers. r0 retains the last child's residual in the measured routes. No separate source API return meaning is assigned.

Only this exact host advances from UNMAPPED to DECOMPILED. E2299 already credited the child and cites this host as its caller, without assigning it an independent grade. The two occurrences in that document are the caller description and its static BL witness. Neither named function ledger credits the host. The evidence covers initialized private numerical records. Mixed-byte diagnostic paths, prior generation of the calibration records and physical image effects remain outside the contract.

## Reproduction

Save both Python fences as `verify.py` and `membership.py` in the same directory. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-row SQLite index. Both independently extracted stock ILCE-6400 2.00 ORIL images are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_A" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_A" "$AVCAM_INDEX" b0716cbf
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_B" "$AVCAM_INDEX" b0716cbf
```

The byte-identical receipt SHA-256 is `9d9402b1f6e874aa6329a09e8923cd22a3f07ac41ab882e98f7b6a08e4b9b2a9`. The ordered trace digest is `6fbd4a5256947b5a64a074dd742014a01ac161f9c9b1f133e47aa4a43a944670`. The optional membership arguments accept other locally available pre-credit refs, including `cd7733cc` for the E2299 caller-only evidence.

### verify.py

```python
"""Verify the ordinary native eight-pair YC shading host and lane order."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
HOST,PAIR,GATE,MIX,CELL,DIV=0x6398b272,0x63989bac,0x63987b90,0x6398970c,0x63983914,0x635d9b28
CAL,OVERRIDE=0x64335c58,0x6441d848
OUT,SRC,GRID,MAP1,MAP2,BANK,STACK,END=(0x26000000+4096*i for i in range(8))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
LR,PC,S=arm.UC_ARM_REG_LR,arm.UC_ARM_REG_PC,arm.UC_ARM_REG_SP
MASK=(1<<32)-1
CODE=((HOST,0x6398b396),(0x6398b39c,0x6398b39e),(0x6398b3a8,0x6398b4a8),
      (PAIR,0x63989bfc),(0x63989c08,0x63989c28),(0x63989c42,0x63989cce),
      (GATE,0x63987bb6),(0x63987bc6,0x63987bde),(0x63987c04,0x63987c18),
      (MIX,0x63989ba2),(CELL,0x6398392e),(0x639839a2,0x63984334),
      (0x63984340,0x63984366),(0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),(DIV,0x635d9d7a))
SITES={
    "high":(0x6398b28a,0x6398b29a,0x6398b2aa,0x6398b2ba,0x6398b2cc,0x6398b2de,0x6398b2f0,0x6398b42a),
    "rotated":(0x6398b322,0x6398b334,0x6398b346,0x6398b358,0x6398b368,0x6398b378,0x6398b388,0x6398b42a),
    "straight":(0x6398b3b2,0x6398b3c2,0x6398b3d2,0x6398b3e2,0x6398b3f4,0x6398b406,0x6398b418,0x6398b42a)}


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def interpolation(samples,frac,rounded,depth):
    def lerp(a,b,i):
        diff=(b-a)*frac[i]
        return a+(-1 if diff<0 else 1)*((abs(diff)+(128 if rounded else 0))//256)

    def plane(z):
        def at(x,y,w):
            return samples[8*x+4*y+2*z+w]
        sides=[lerp(lerp(at(0,y,0),at(1,y,0),0),lerp(at(0,y,1),at(1,y,1),0),3)
               for y in range(2)]
        return lerp(*sides,1)

    return lerp(plane(0),plane(1),2) if depth else plane(0)


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages={pc&~4095 for lo,hi in CODE for pc in range(lo,hi,2)}
    for page in sorted(code_pages|{0x645a9000,0x645ac000}):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code_pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (SRC,GRID,MAP1,MAP2,BANK,CAL&~4095,OVERRIDE&~4095,STACK,OUT):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page in (STACK,OUT) else 0))
    child_calls,mix_calls,divides,writes,raw_reads,host_reads=[],[],[],[],[],[]
    totals={key:0 for key in ("straight","rotated","high","raw_overwrites","pair_calls",
                              "interpolations","division_calls","halfword_stores")}
    digest=sha256()

    def step(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==PAIR:
            args=tuple(cpu.reg_read(reg) for reg in R[:4])
            source,=unpack_from("<I",cpu.mem_read(cpu.reg_read(S),4))
            child_calls.append((*args,source,cpu.reg_read(LR)))
        elif pc==MIX:
            mix_calls.append(tuple(cpu.reg_read(reg) for reg in R[:2]))
        elif pc==DIV:
            divides.append(tuple(cpu.reg_read(reg) for reg in R[:2]))

    def access(cpu,kind,addr,n,value,_):
        if kind==u.UC_MEM_READ:
            pc=cpu.reg_read(PC)
            if HOST<=pc<0x6398b4a8 and not SP-320<=addr<addr+n<=SP:
                host_reads.append((addr,n))
            if CAL+0x286<=addr<addr+n<=CAL+0x2a6:
                raw_reads.append((addr-CAL,n))
            return
        if SP-320<=addr<addr+n<=SP:
            return
        assert n==2 and OUT<=addr<addr+n<=OUT+4096
        writes.append((addr-OUT,value&65535))

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)

    host_inputs=((0,0,0),(1,0,0),(2,1,1),(4,0x80,0xfe),(0x10003,1,0x80),
                 (3,0,0),(3,0,9),(3,1,0))
    gates=((0,1,0),(4,1,1),(4,1,4),(4,2,1))
    fractions=((0,0,0,0),(17,91,161,209),(256,256,256,256))
    rates=((0,5,3,7),(2,5,0,7),(2,5,3,7),(1,1,1,1))
    for (kind,flag_a,flag_b),(gate,source_mode,context),frac,(rounded,depth,gain),rate,override in product(
            host_inputs,gates,fractions,((0,0,0),(1,1,1)),rates,(0,8)):
        route="high" if kind==3 else "rotated" if flag_a else "straight"
        selector=42 if route=="high" else 12
        dst=OUT+0x14
        out=bytearray([0x7d])*4096
        stack=bytes([0x91])*4096
        source,grid,table,banks,cal,flags=(bytearray(4096) for _ in range(6))
        grid[:4]=bytes((2,2,2,2))
        pack_into("<II",grid,0xc,MAP1,MAP2)
        for i,f in enumerate(frac):
            pack_into("<H",source,0x90+4*i,f)
        for off,value in ((0x64,source_mode),(0x7c,context),(0xf0,1),(0x130,GRID)):
            pack_into("<I",source,off,value)
        source[0x10c]=depth
        source[0xe1:0xe3]=bytes((flag_a,flag_b))
        d0,m0,d1,m1=rate
        source[0xdd:0xe1]=bytes((m0,d0,m1,d1))
        ci=CAL&4095
        cal[ci+0x268]=gate
        cal[ci+0x26a]=rounded
        cal[ci+0x1d5]=gain
        pack_into("<HH",cal,ci+0x234,321,2100)
        raw=[(0x8020+331*i)&65535 for i in range(16)]
        for i,value in enumerate(raw):
            pack_into("<H",cal,ci+0x286+2*i,value)
        flags[(OVERRIDE&4095)+0x13b]=override
        data={}
        for i in range(16):
            col=selector+i
            slot=col if col<28 else col-4
            data[col]=[(1300 if i>=8 else 80)+i*43+j*j*2 for j in range(16)]
            pack_into("<I",table,4*slot,BANK+64*i)
            for j,value in enumerate(data[col]):
                pack_into("<H",banks,64*i+2*j,value)
        for p,buf in ((OUT,out),(SRC,source),(GRID,grid),(MAP1,table),(MAP2,bytes(4096)),(BANK,banks),
                      (CAL&~4095,cal),(OVERRIDE&~4095,flags),(STACK,stack)):
            vm.mem_write(p,bytes(buf))
        regs=[dst,SRC,0xfeed5310,kind]+[0x51490000+i for i in range(4,13)]
        for register,value in zip(R,regs):
            vm.reg_write(register,value)
        vm.reg_write(S,SP)
        vm.reg_write(LR,END|1)
        for values in (child_calls,mix_calls,divides,writes,raw_reads,host_reads):
            values.clear()
        vm.emu_start(HOST|1,END,count=15000)
        assert vm.reg_read(PC)==END and vm.reg_read(S)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
        expected_calls,expected_mix,expected_divides,expected_writes=[],[],[],[]
        active=bool(gate&4 and source_mode==1)
        for i,site in enumerate(SITES[route]):
            lane=(i+4)%8 if route=="rotated" else i
            first,second=selector+i,selector+i+8
            off=dst-OUT+2*lane
            expected_calls.append((OUT+off,OUT+0x10+off,first,second,SRC,(site+4)|1))
            if active:
                expected_mix.extend(((SRC,first),(SRC,second)))
                a,b=(interpolation(data[x],frac,rounded,depth) for x in (first,second))
                residual=b
            else:
                a,b=321,2100
                residual=0
            if not (active and route=="high"):
                if gain:
                    expected_divides.extend(((15*a,10),(15*b,10)))
                    a,b=15*a//10,15*b//10
                    residual=b
                if d0 and d1:
                    expected_divides.extend(((a*m0,d0),(b*m1,d1)))
                    a,b=a*m0//d0,b*m1//d1
                    residual=b
                a,b=min(a,255),min(b,2047)
            expected_writes.extend(((off,a),(off+0x10,b)))
        overwrite=bool(override&8 and context==1)
        if overwrite:
            expected_writes.extend((dst-OUT+2*i,value) for i,value in enumerate(raw))
        assert child_calls==expected_calls and mix_calls==expected_mix
        assert divides==expected_divides and writes==expected_writes
        want_reads=[(0x6398b4a8,4)]
        if route!="high":
            want_reads.extend(((SRC+0xe1,1),(SRC+0xe2,1)))
        want_reads.extend(((0x6398b4b4,4),(0x645acd50,4),(OVERRIDE+0x13b,1)))
        if override:
            want_reads.append((SRC+0x7c,4))
        if overwrite:
            want_reads.extend(((0x6398b4b8,4),(0x645a99a8,4)))
            want_reads.extend((CAL+0x286+2*i,2) for i in range(16))
        assert host_reads==want_reads,(kind,override,context,host_reads,want_reads)
        assert raw_reads==([(0x286+2*i,2) for i in range(16)] if overwrite else [])
        assert vm.reg_read(R[0])==residual
        for off,value in expected_writes:
            pack_into("<H",out,off,value)
        assert vm.mem_read(OUT,4096)==out and vm.mem_read(SRC,4096)==source
        assert vm.mem_read(BANK,4096)==banks and vm.mem_read(CAL&~4095,4096)==cal
        assert vm.mem_read(STACK,0x6c0)==stack[:0x6c0] and vm.mem_read(SP,0x800)==stack[0x800:]
        totals[route]+=1
        totals["raw_overwrites"]+=overwrite
        totals["pair_calls"]+=len(child_calls)
        totals["interpolations"]+=len(mix_calls)
        totals["division_calls"]+=len(divides)
        totals["halfword_stores"]+=len(writes)
        digest.update(repr((kind,flag_a,flag_b,gate,source_mode,context,frac,rounded,depth,gain,rate,override,
                            child_calls,mix_calls,divides,writes,raw_reads,host_reads,residual)).encode())
    return dict(image_sha256=SHA,counts=totals,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate the exact shading host, its original 22 child calls, and prior credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CAL,HOST,OVERRIDE,PAIR,SHA,SITES,stock

ORIGIN="docs/evidence/2299-avcam-yc-shading-pair-ratios-and-clamps.md"
REFS=("b0716cbf",)


def verify(data,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        ins,=dc.disasm(data[pc-BASE:pc-BASE+4],pc,1)
        return ins.mnemonic.removesuffix(".w"),ins.op_str

    sites=sorted({pc for group in SITES.values() for pc in group})
    assert len(sites)==22
    for site in sites:
        assert op(site)==("bl",f"#{PAIR:#x}")
    assert op(HOST)==("push","{r0, r1, r4, r5, r6, lr}")
    assert op(0x6398b274)==("cmp","r3, #3")
    assert op(0x6398b276)==("ldr","r6, [pc, #0x230]") and op(0x6398b27c)==("add","r6, pc")
    assert op(0x6398b304)==("ldrb","r2, [r1, #0xe1]")
    assert op(0x6398b308)==("ldrb","r3, [r1, #0xe2]")
    assert op(0x6398b42e)==("ldr","r3, [pc, #0x84]") and op(0x6398b430)==("ldr","r3, [r6, r3]")
    assert op(0x6398b442)==("ldr","r3, [pc, #0x74]") and op(0x6398b444)==("ldr","r3, [r6, r3]")
    assert op(0x6398b4a6)==("pop","{r2, r3, r4, r5, r6, pc}")

    def word(va):
        return unpack_from("<I",data,va-BASE)[0]

    pointer_base=(0x6398b280+word(0x6398b4a8))&0xffffffff
    assert pointer_base==0x645a21e4
    for address,slot,target in ((0x6398b4b4,0x645acd50,OVERRIDE),(0x6398b4b8,0x645a99a8,CAL)):
        assert (pointer_base+word(address))&0xffffffff==slot and word(slot)==target
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(HOST,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(HOST,)).fetchall()==[
            (586,"code","prologue")]
        assert db.execute("select site_va from call_edge where caller_va=? and callee_va=? and kind='bl' order by site_va",
                          (HOST,PAIR)).fetchall()==[(site,) for site in sites]
        assert not db.execute("select 1 from call_edge where callee_va=?",(HOST,)).fetchone()
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0)!=HOST for line in raw.splitlines())
        hit=subprocess.run(["git","grep","-inEi","(^|[^0-9a-f])(0x)?6398b272([^0-9a-f]|$)",
                            ref,"--","docs/evidence","docs/map/sources","docs/avcam-map"],
                           capture_output=True,text=True)
        assert hit.returncode in (0,1) and not hit.stderr
        findings=[line.split(":",3) for line in hit.stdout.splitlines()]
        if findings:
            assert len(findings)==2 and all(parts[1]==ORIGIN for parts in findings)
            assert "22 original incoming BLs from `0x6398b272`" in findings[0][3]
            assert "(site,0x6398b272,BYTE) for site in BYTE_SITES" in findings[1][3]
    return dict(image_sha256=SHA,shard="S9R",entry=f"{HOST:#x}",size=586,
                outgoing_pair_bl=len(sites),incoming_indexed=0,refs=refs)


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

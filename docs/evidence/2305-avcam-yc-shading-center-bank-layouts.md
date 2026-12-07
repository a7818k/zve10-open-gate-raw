# E2305 — Four-color CamHead and Leo shading assemblers

The stock S9R entries at `0x6398b17c` (246 indexed bytes) and `0x6398c1a0` (300) each assemble four shading results in order. The original children carry the indexed CamHead and Leo shading-center labels. The corrected SQLite index and original branch instructions identify the two writers, seven incoming calls and all sixteen child call sites. The independently bounded replay uses aligned private source and destination records throughout.

For each color index `i = 0…3`, the original child receives the selector pair `i, i+4`. The writer's byte-sized layout selector uses exact zero versus nonzero. The other layout byte may differ. Original code places the source record and any extra selector in the child's actual stack arguments.

| Writer/layout | Original child | Destination halfword offsets |
| --- | --- | --- |
| CamHead, source +4 = 0 | `0x63989e70` | `2i, 8+2i` |
| CamHead, source +4 ≠ 0 | `0x63989f8c` | `2i, 8+2i, 0x10+2i` |
| Leo, source +5 = 0 | `0x6398c09c` | `0x18+2i, 0x20+2i` |
| Leo, source +5 ≠ 0 | `0x6398bf38` | `0x18+2i, 0x20+2i, 0x28+2i`, with a separate fourth destination |

The Leo four-output path writes the fourth result for color 1 to +0x32 and sends the color 0, 2 and 3 results to the same private stack halfword. It clears +0x30 and +0x34 after the four calls. The two-output path clears +0x30 and +0x32 and preserves +0x34 and the four third-bank halfwords at +0x28…+0x2e.

Both writers then check bit 3 of override byte +0x13a via packaged slot `0x645acd50`, and require exact source word +0x7c = 1. An enabled override copies eight raw halfwords from calibration +0x276 via packaged slot `0x645a99a8`. It replaces only the first two output banks of the selected writer. The CamHead third bank and the Leo third bank, fourth result and layout-specific zeros stay as written by the earlier native instructions. The tests use raw halfwords above the ordinary child clamps and negative Leo auxiliary values that produce nonzero fourth results. This distinguishes a retained +0x32 from an extra clear even when an override replaces the adjacent banks.

The fixture supplies the calibration-enable level and tests source context values 0, 1 and 2. How earlier code chooses that input is unverified. Fixtures execute the real native children and the E2226 interpolator. They distinguish native fallback versus active grid, using a two-cell first axis and singleton other axes, three first-axis fractions and both original interpolation rounding modes. The independent center adjustment model covers modes 0, 1 and 2. Modes 1 and 2 use signed E2300 default center values and two different pairs of signed scale factors. Their nonzero corrections have opposite signs. The model checks their influence on the child outputs and on retained lanes after raw overwrite. The replay runs no reporter and never fabricates a child result. Its independent oracle checks all exact child arguments, return links, interpolation selectors, ordered output and scratch stores, restored SP and callee-saved registers, and untouched destination bytes.

Each stock extraction completes **1,944 native returns** (972 per writer), including 1,296 active-grid routes and 324 raw replacements. It checks 7,776 selected child calls, 25,920 output stores and 1,944 writes to the fourth-result scratch halfword. The public grade is SPEC_READY for the two writer contracts and their destination layouts. The admitted child routes are bounded to the fixtures described above. E2300 and the separate two-, three- and four-output child studies retain their own attribution. Other child modes, earlier producer state and physical shading remain outside this claim.

## Reproduction

Save both Python listings under `PACKET` and run from the repository root with Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf
```

The matching receipts hash to `4ae0a9d09dea33aaaab361d21141fd33ac5f140f25fe41a533f4907ec0701853`. Membership defaults to pre-credit revisions `b0716cbf` and `cd7733cc`. Optional trailing revisions select more local pre-credit snapshots.

### verify.py

```python
"""Verify the two stock four-color shading assemblers through native return."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack,pack_into
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CAM,LEO=0x6398b17c,0x6398c1a0
PAIR_CAM,TRIPLE_CAM,PAIR_LEO,QUAD_LEO=0x63989e70,0x63989f8c,0x6398c09c,0x6398bf38
CENTER_CAM,CENTER_LEO=0x63989ce4,0x6398bdac
GATE,MIX,CELL=0x63987b90,0x6398970c,0x63983914
CAL,OVERRIDE=0x64335c58,0x6441d848
SRC,GRID,MAP,BANK,OUT,STACK,RET=(0x22400000+4096*i for i in range(7))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((CAM,0x6398b264),(LEO,0x6398c2c0),(PAIR_CAM,0x63989f78),(TRIPLE_CAM,0x6398a116),
      (PAIR_LEO,0x6398c18a),(QUAD_LEO,0x6398c082),(CENTER_CAM,0x63989e5e),(CENTER_LEO,0x6398bf26),
      (GATE,0x63987bb6),(0x63987bc6,0x63987bde),(0x63987c04,0x63987c18),
      (MIX,0x63989ba2),(CELL,0x6398392e),(0x639839a2,0x63984334),(0x63984340,0x63984366),
      (0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),(0x635d9da0,0x635da022))
CALLS={CAM:((0x6398b192,0x6398b1a2,0x6398b1b2,0x6398b1c2),
            (0x6398b1d4,0x6398b1ea,0x6398b200,0x6398b216)),
       LEO:((0x6398c236,0x6398c248,0x6398c25a,0x6398c26c),
            (0x6398c1cc,0x6398c1ea,0x6398c208,0x6398c226))}


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16_674_456 and sha256(raw).hexdigest()==SHA
    for address,pointer in ((0x645a99a8,CAL),(0x645acd50,OVERRIDE)):
        assert raw[address-BASE:address-BASE+4]==pack("<I",pointer)
    return raw


def trunc(n,d):
    return n//d if n>=0 else -((-n)//d)


def clip(x,limit):
    return min(limit,max(0,x))


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    rom={0x645a9000,0x645ac000}
    for p in pages|rom:
        vm.mem_map(p,4096,5 if p in pages else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (SRC,GRID,MAP,BANK,CAL&~4095,OVERRIDE&~4095):
        vm.mem_map(p,4096,u.UC_PROT_READ)
    for p in (OUT,STACK):
        vm.mem_map(p,4096)
    vm.mem_map(RET,4096,u.UC_PROT_EXEC)
    calls,mixes,writes,scratch=[],[],[],[]
    digest=sha256()

    def instruction(cpu,pc,width,_):
        assert any(a<=pc<pc+width<=b for a,b in CODE),hex(pc)
        if pc in (PAIR_CAM,TRIPLE_CAM,PAIR_LEO,QUAD_LEO):
            frame=cpu.reg_read(arm.UC_ARM_REG_SP)
            n=1 if pc in (PAIR_CAM,PAIR_LEO) else 2 if pc==TRIPLE_CAM else 3
            args=tuple(cpu.reg_read(r) for r in R[:4])
            tail=tuple(int.from_bytes(cpu.mem_read(frame+4*i,4),"little") for i in range(n))
            calls.append((pc,cpu.reg_read(arm.UC_ARM_REG_LR),*args,*tail))
        elif pc==MIX:
            assert cpu.reg_read(R[0])==SRC
            mixes.append(cpu.reg_read(R[1]))

    def memory(cpu,kind,addr,n,value,__):
        if SP-0x200<=addr<addr+n<=SP:
            if kind==u.UC_MEM_WRITE and cpu.reg_read(arm.UC_ARM_REG_PC) in (0x6398c05e,0x6398c078):
                scratch.append((addr,n,value&65535))
            return
        if kind==u.UC_MEM_WRITE:
            assert OUT<=addr<addr+n<=OUT+0x36 and n==2
            writes.append((addr-OUT,value&65535))
        else:
            assert any(a<=addr<addr+n<=b for a,b in ((SRC,SRC+0x134),(GRID,GRID+0x14),
                (MAP,MAP+0x20),(BANK,BANK+0x20),(CAL+0x22a,CAL+0x22e),(CAL+0x238,CAL+0x240),
                (CAL+0x268,CAL+0x286),(OVERRIDE+0x13a,OVERRIDE+0x13b),
                (OVERRIDE+4,OVERRIDE+5),(OVERRIDE+0x13c,OVERRIDE+0x13d))) or (addr&~4095) in pages|rom,(hex(addr),n)

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    counts={"cam":0,"leo":0,"active_grid":0,"raw_override":0,"scratch_halfwords":0,"output_stores":0}
    for entry,layout,level,flag,context,frac,rounded,center_mode in product(
            (CAM,LEO),(0,1,255),(0,1,2),(0,8),(0,1,2),(0,93,256),(0,1),(0,1,2)):
        # The center children use admitted mode zero or their original two signed defaults.
        active=bool(level and context in (0,1,2))
        base=(0x18 if entry==LEO else 0)
        wide=bool(layout)
        branch=(QUAD_LEO if wide else PAIR_LEO) if entry==LEO else (TRIPLE_CAM if wide else PAIR_CAM)
        src=bytearray(4096)
        src[4 if entry==CAM else 5]=layout
        src[5 if entry==CAM else 4]=0x5a
        for offset,value in ((0x1c,701),(0x20,1101),(0x2c,901),(0x30,1401),(0x40,3800),
                             (0x50,553),(0x54,1279),(0x58,-173),(0x5c,1531),(0x64,1),
                             (0x70,center_mode),(0x7c,context),(0x130,GRID)):
            pack_into("<I",src,offset,value&0xffffffff)
        pack_into("<4h",src,0x11a,463,-287,319,-587)
        src[0xdd:0xe1]=bytes((3,2,5,4))
        pack_into("<4H",src,0x48,13,17,19,23)
        pack_into("<H",src,0x90,frac)
        grid=bytearray(0x14)
        grid[:4]=bytes((2,1,1,1))
        pack_into("<I",grid,0xc,MAP)
        vm.mem_write(GRID,bytes(grid))
        coeff=[(400+41*i,773-27*i) for i in range(8)]
        vm.mem_write(MAP,pack("<8I",*(BANK+4*i for i in range(8))))
        vm.mem_write(BANK,pack("<16H",*(v for pair in coeff for v in pair)))
        vm.mem_write(SRC,bytes(src))
        vm.mem_write(CAL+0x22a,pack("<2h",-83,149))
        vm.mem_write(CAL+0x238,pack("<4H",107,293,211,317))
        vm.mem_write(CAL+0x268,bytes((1 if active else 0,0,rounded)))
        vm.mem_write(OVERRIDE+4,b"\0")
        vm.mem_write(OVERRIDE+0x13a,bytes((flag,0,0)))
        raw=[(0xe157+109*i+level)&65535 for i in range(8)]
        vm.mem_write(CAL+0x276,pack("<8H",*raw))
        vm.mem_write(OUT,b"\xa3"*4096)
        vm.mem_write(STACK,b"\xb7"*4096)
        seed=[OUT,SRC]+[0x74cf2000+i for i in range(2,13)]
        for r,value in zip(R,seed,strict=True):
            vm.reg_write(r,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear()
        mixes.clear()
        writes.clear()
        scratch.clear()
        vm.emu_start(entry|1,RET,count=14000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==seed[4:12]

        def value(i):
            a,b=coeff[i]
            delta=(b-a)*frac
            return a+trunc(delta+(128 if delta>=0 else -128)*rounded,256)

        if center_mode:
            nx,dx,ny,dy=(2,3,4,5) if entry==CAM else (13,17,19,23)
            sx,sy=(-287,463) if center_mode==1 else (319,-587)
            cx=trunc(trunc(-83*nx,dx)*sx,1024)
            cy=trunc(trunc(149*ny,dy)*sy,1024)
        else:
            cx=cy=0
        expected,expected_calls,expected_scratch=[],[],[]
        for i,site in enumerate(CALLS[entry][wide]):
            x,y=(base+2*i,base+8+2*i)
            z=base+16+2*i
            if not wide:
                args=(OUT+x,OUT+y,i,i+4,SRC)
            elif entry==CAM:
                args=(OUT+x,OUT+y,OUT+z,i,i+4,SRC)
            else:
                args=(OUT+x,OUT+y,OUT+z,OUT+0x32 if i==1 else SP-26,i,i+4,SRC)
            expected_calls.append((branch,site+5,*args))
            if entry==CAM and not wide:
                a,b=(701+trunc((value(i)-211)*2,3),1101+trunc((value(i+4)-317)*4,5)) if active else (701,1101)
                expected.extend(((x,clip(a+cx,8191)),(y,clip(b+cy,8191))))
            elif entry==CAM:
                h=trunc((value(i)-211)*2,3) if active else 0
                v=trunc((value(i+4)-317)*4,5) if active else 0
                expected.extend(((x,clip(901+h+cx,8191)),(y,clip(3800-901+h+cx,8191)),(z,clip(1401+v+cy,8191))))
            elif not wide:
                h=trunc((value(i)-107)*13,17) if active else 0
                v=trunc((value(i+4)-293)*19,23) if active else 0
                expected.extend(((x,clip(553+h+cx,16383)),(y,clip(1531+v+cy,16383))))
            else:
                h=trunc((value(i)-107)*13,17) if active else 0
                v=trunc((value(i+4)-293)*19,23) if active else 0
                first,second=(553+h,553+h) if active else (1279,-173)
                second+=cx
                fourth=-trunc(second,4) if second<0 else 0
                expected.extend(((x,clip(first+cx,16383)),(z,clip(1531+v+cy,16383)),(y,clip(second,16383))))
                if i==1:
                    expected.append((0x32,fourth))
                else:
                    expected_scratch.append((SP-26,2,fourth))
        if entry==LEO:
            expected.extend(((0x30,0),(0x34 if wide else 0x32,0)))
        replace=bool(flag&8 and context==1)
        if replace:
            expected.extend((base+2*i,x) for i,x in enumerate(raw))
        assert calls==expected_calls,(calls,expected_calls)
        assert mixes==([j for i in range(4) for j in (i,i+4)] if active else [])
        assert scratch==expected_scratch,(scratch,expected_scratch)
        assert writes==expected,(hex(entry),layout,active,writes,expected)
        out=bytearray(b"\xa3"*4096)
        for off,val in expected:
            pack_into("<H",out,off,val)
        assert vm.mem_read(OUT,4096)==out and vm.mem_read(SRC,4096)==src
        assert vm.mem_read(STACK,0x600)==b"\xb7"*0x600 and vm.mem_read(SP,0x800)==b"\xb7"*0x800
        counts["cam" if entry==CAM else "leo"]+=1
        counts["active_grid"]+=active
        counts["raw_override"]+=replace
        counts["scratch_halfwords"]+=len(scratch)
        counts["output_stores"]+=len(writes)
        digest.update(repr((entry,layout,level,flag,context,frac,rounded,center_mode,calls,mixes,writes,scratch)).encode())
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Confirm both original assembler rows, child calls and prior credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,CAM,LEO,CALLS,PAIR_CAM,TRIPLE_CAM,PAIR_LEO,QUAD_LEO,stock

REFS=("b0716cbf","cd7733cc")
ROWS={CAM:246,LEO:300}
CHILDREN={CAM:(PAIR_CAM,TRIPLE_CAM),LEO:(PAIR_LEO,QUAD_LEO)}
INCOMING={CAM:((0x6398c972,0x6398c938),(0x6398cc6e,0x6398cbe4),
               (0x6398d750,0x6398d2bc),(0x6398d86e,0x6398d2bc)),
          LEO:((0x6398c96a,0x6398c938),(0x6398cc62,0x6398cbe4),(0x6398d496,0x6398d2bc))}


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(image,index,refs):
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        ins,=dec.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return ins.mnemonic,ins.op_str

    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]

    assert op(0x6398b184)==("ldrb","r2, [r1, #4]")
    assert op(0x6398c1a8)==("ldrb","r7, [r1, #5]")
    assert op(0x6398b21e)==("ldrb.w","r3, [r3, #0x13a]")
    assert op(0x6398c278)==("ldrb.w","r3, [r3, #0x13a]")
    for pc,pool,indices in ((0x6398b18a,0x6398b264,(0x6398b268,0x6398b26c)),
                           (0x6398c1ac,0x6398c2c0,(0x6398c2c4,0x6398c2c8))):
        assert op(pc)==("add","r6, pc")
        base=(pc+4+word(pool))&0xffffffff
        assert base==0x645a21e4
        assert tuple(base+word(p) for p in indices)==(0x645acd50,0x645a99a8)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sg=avcam_shards._signals(db)
        assert sg["meta"]["image_sha256"]==SHA and len(sg["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sg),sg)
        for entry,n in ROWS.items():
            assert domains.get(entry,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchall()==[
                (n,"code","prologue")]
            expected=sorted((pc,owner,"bl") for pc,owner in INCOMING[entry])
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (entry,)).fetchall()==expected
            for pc,owner,kind in expected:
                assert op(pc)==(kind,f"#{entry:#x}")
            expected=sorted((pc,child,"bl")
                            for child,sites in zip(CHILDREN[entry],CALLS[entry],strict=True) for pc in sites)
            assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",
                              (entry,)).fetchall()==expected
            for pc,child,kind in expected:
                assert op(pc)==(kind,f"#{child:#x}")
    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for name in ("leaf-functions","setting-functions"):
            raw=git("show",f"{commit}:docs/avcam-map/{name}.jsonl")
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in raw.splitlines())
        expr="|".join(f"{va:x}" for va in ROWS)
        run=subprocess.run(["git","grep","-inE",expr,commit,"--","docs/evidence",
                            "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        assert run.returncode==1 and not run.stdout and not run.stderr,(ref,run.stdout)
        audited.append(commit)
    return dict(image=SHA,rows={hex(x):n for x,n in ROWS.items()},incoming=7,outgoing=16,refs=audited)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

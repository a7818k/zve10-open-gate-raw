# E2302 — Eight shading coefficient pairs and the final calibration override

The 288-byte S9R entry at `0x6398bc8c` writes eight pairs of halfwords. Lane `i` passes selectors `12+i` and `20+i` to the original pair helper together with the source record and destinations at output offsets `0x20+2i` and `0x30+2i`. The caller performs these eight calls in ascending lane order. After the last return, it tests calibration flags at `0x6441d848+0x13b`. With bit 3 set and source word `+0x7c` equal to one, it copies sixteen consecutive unsigned halfwords from `0x64335c58+0x286` over output offsets `0x20…0x3e`. Those raw halfwords can exceed the limits applied by the preceding pair calculations.

The replay starts at the exact index entry on both stock images. It follows every original pair call and the original gate in two documented fixture families. One family uses the fallback pair from calibration offsets `+0x230/+0x232`. The other uses the previously verified E2226 grid interpolator on sixteen unsigned columns. The private grid has two samples on its first axis and singleton dimensions on the other three. Fixtures include increasing and decreasing samples, absent columns, both Q8 rounding rules, weights of 0, 73, 128 and 256, and values on either side of the pair limits, 255 and 2047. The fixtures exercise the optional 15/10 scale and both input halfword ratios. They include either denominator being zero, which skips both ratio divisions. The independent model checks every original divider operand, both scalar results and every output store in sequence.

Per extraction, 90 original writer returns yielded 720 pair calls, 800 interpolation calls, 20 raw overwrites and 1,760 halfword stores. Twenty-nine returns enabled the 15/10 scale and 54 used both axis ratios, yielding 1,328 original divisions. All eight call sites passed the expected source pointer, destinations, selectors and return address. The guarded replay compares the entire output page, the callee-preserved registers, stack pointer, and the exact ordered reads of the caller's override path. Static checks confirm three incoming calls, eight outgoing calls and both original calibration pointer slots.

Only the eight-pair writer receives SPEC_READY credit in this record. The caller's upstream producers and the calibration values actually used by a physical camera are unverified. E2226 supplies the earlier interpolation contract.

## Reproduction

Use two independently extracted ILCE-6400 v2.00 stock images with base `0x635c6000`, length 16,674,456 and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the scripts below together in PACKET. From the repository root, use Python with assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-row index.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf baf529da
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf baf529da
```

The matching receipts have SHA-256 `835f0f5b84fe6b11672a55ae41db3c74172e075d72bb9299ff63a1e8aee1bd1d`.

### verify.py

```python
"""Replay the eight-pair image-shading writer and its optional raw calibration copy."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER,PAIR,GATE,MIX,CELL=0x6398bc8c,0x6398bbd4,0x63987b90,0x6398970c,0x63983914
DIV=0x635d9b28
CAL,OVERRIDE=0x64335c58,0x6441d848
SRC,OUT,GRID,MAP,BANK,STACK,END=(0x27000000+4096*i for i in range(7))
CODE=((OWNER,0x6398bda0),(PAIR,0x6398bc82),(GATE,0x63987bb6),
      (0x63987bc6,0x63987bde),(0x63987c04,0x63987c18),(MIX,0x63989ba2),
      (CELL,0x6398392e),(0x639839a2,0x63984334),(0x63984340,0x63984366),
      (0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),(DIV,0x635d9d7a))
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
SITES=(0x6398bca0,0x6398bcb2,0x6398bcc4,0x6398bcd6,0x6398bce8,0x6398bcfa,0x6398bd0e,0x6398bd20)


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw


def verify(image):
    vm=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
    code_pages={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in sorted(code_pages|{0x645a9000,0x645ac000,CAL&~4095,OVERRIDE&~4095}):
        vm.mem_map(p,4096,5 if p in code_pages else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (SRC,OUT,GRID,MAP,BANK,STACK,END):
        vm.mem_map(p,4096,4 if p==END else 3 if p in (OUT,STACK) else 1)
    grid=bytearray(16)
    grid[:4]=bytes((2,1,1,1))
    pack_into("<I",grid,12,MAP)
    vm.mem_write(GRID,bytes(grid))
    sp=STACK+0x800
    received,selected,writes,slots,divisions=[],[],[],[],[]
    pc=0

    def instruction(cpu,address,size,_):
        nonlocal pc
        pc=address
        if pc==END:
            cpu.emu_stop()
            return
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc==PAIR:
            frame=cpu.reg_read(arm.UC_ARM_REG_SP)
            received.append((cpu.reg_read(arm.UC_ARM_REG_LR),*[cpu.reg_read(r) for r in REG[:4]],
                             int.from_bytes(cpu.mem_read(frame,4),"little")))
        if pc==DIV:
            divisions.append(tuple(cpu.reg_read(r) for r in REG[:2]))
        if pc==MIX:
            selected.append(cpu.reg_read(REG[1]))

    def memory(_,kind,p,n,value,__):
        if sp-384<=p<p+n<=sp:
            return
        if kind==uc.UC_MEM_WRITE:
            assert OUT+0x20<=p<p+n<=OUT+0x40 and n==2
            writes.append((p-OUT,value&65535))
        elif OWNER<=pc<0x6398bda0:
            slots.append((p,n))
        else:
            allowed=((SRC,SRC+0x134),(GRID,GRID+16),(MAP,MAP+112),(BANK,BANK+64),
                     (CAL+0x1d5,CAL+0x1d6),(CAL+0x230,CAL+0x234),(CAL+0x268,CAL+0x26b),
                     (0x645a99a8,0x645a99ac),(0x645acd50,0x645acd54))
            assert any(a<=p<p+n<=b for a,b in allowed) or (p&~4095) in code_pages,(hex(pc),hex(p),n)

    vm.hook_add(uc.UC_HOOK_CODE,instruction)
    vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,memory)
    digest=sha256()
    counts=Counter()
    selectors=[s for lane in range(8) for s in (12+lane,20+lane)]
    label_values=[(0,256),(255,254),(251,263),(47,18),(177,215),(202,197),(500,430),(60,70),
                  (2047,2050),(2048,2001),(17,66),(94,65),(2055,1999),(223,217),(822,814),(3033,2990)]
    cases=[(gate,mode,context,override,frac,rounded)
           for gate,mode,context in ((0,1,1),(4,2,1),(4,3,1),(4,1,3),(4,1,0),(4,1,1),(4,1,2),(4,1,4),(4,1,5))
           for override in (0,8) for frac,rounded in ((0,0),(256,1),(128,0),(128,1),(73,1))]
    for idx,(gate,mode,context,override,frac,rounded) in enumerate(cases):
        for array in (received,selected,writes,slots,divisions):
            array.clear()
        record=bytearray(0x134)
        pack_into("<I",record,0x64,mode)
        pack_into("<I",record,0x7c,context)
        pack_into("<H",record,0x90,frac)
        pack_into("<I",record,0x130,GRID)
        ratio_choices=((0,3,11,5),(11,7,0,5),(1,1,1,1),(7,9,11,8),(7,3,3,5))
        dx,nx,dy,ny=ratio_choices[idx%len(ratio_choices)]
        boost=(idx//2)%2
        field=1 if idx%3 else 2
        pack_into("<4H",record,0x48,dx,nx,dy,ny)
        pack_into("<I",record,0xf0,field)
        vm.mem_write(SRC,bytes(record))
        present=[True if idx%3 else i%4!=2 for i in range(16)]
        for i,(a,b) in enumerate(label_values):
            vm.mem_write(MAP+4*(12+i),pack("<I",BANK+4*i if present[i] else 0))
            vm.mem_write(BANK+4*i,pack("<HH",a,b))
        fallback=(189+(idx%3)*35,1967+(idx%3)*70)
        vm.mem_write(CAL+0x230,pack("<HH",*fallback))
        vm.mem_write(CAL+0x1d5,bytes((boost,)))
        vm.mem_write(CAL+0x268,bytes((gate,)))
        vm.mem_write(CAL+0x26a,bytes((rounded,)))
        vm.mem_write(OVERRIDE+0x13b,bytes((override,)))
        raw=[(0xf123+i*137+idx)&65535 for i in range(16)]
        vm.mem_write(CAL+0x286,pack("<16H",*raw))
        out=bytearray([0xa5])*4096
        vm.mem_write(OUT,bytes(out))
        vm.mem_write(STACK,b"\x73"*4096)
        seed=[0x41600000+i*13 for i in range(13)]
        seed[:2]=[OUT,SRC]
        for reg,val in zip(REG,seed):
            vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_SP,sp)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        vm.emu_start(OWNER|1,0,count=22000)
        assert pc==END and vm.reg_read(arm.UC_ARM_REG_SP)==sp
        assert [vm.reg_read(r) for r in REG[4:12]]==seed[4:12]
        expected_calls=[(site+5,OUT+0x20+2*i,OUT+0x30+2*i,12+i,20+i,SRC) for i,site in enumerate(SITES)]
        assert received==expected_calls
        uses_grid=bool(gate&4 and mode not in (2,3) and context in (0,1,2,4,5))
        assert selected==(selectors if uses_grid else [])
        def sample(i):
            a,b=label_values[i]
            delta=(b-a)*frac
            return a+(1 if delta>=0 else -1)*((abs(delta)+(128 if rounded else 0))//256) if present[i] else 0
        pairs=[]
        expected_divisions=[]
        for i in range(8):
            a,b=(sample(i),sample(i+8)) if uses_grid else fallback
            if boost and field==1:
                expected_divisions.extend([(15*a,10),(15*b,10)])
                a,b=15*a//10,15*b//10
            if dx and dy:
                expected_divisions.extend([(a*nx,dx),(b*ny,dy)])
                a,b=a*nx//dx,b*ny//dy
            pairs.extend([(0x20+2*i,min(a,255)),(0x30+2*i,min(b,2047))])
        assert divisions==expected_divisions
        replaced=bool(override&8 and context==1)
        final=pairs+([(0x20+2*i,x) for i,x in enumerate(raw)] if replaced else [])
        assert writes==final,(idx,writes,final)
        for off,val in final:
            pack_into("<H",out,off,val)
        assert vm.mem_read(OUT,4096)==out
        reads=[(0x6398bda0,4),(0x6398bda4,4),(0x645acd50,4),(OVERRIDE+0x13b,1)]
        if override&8:
            reads.append((SRC+0x7c,4))
        if replaced:
            reads.extend([(0x6398bda8,4),(0x645a99a8,4)]+[(CAL+0x286+2*i,2) for i in range(16)])
        assert slots==reads,(idx,slots,reads)
        digest.update(repr((idx,received,selected,writes,slots,divisions)).encode())
        counts.update(returns=1,pair_calls=len(received),interpolations=len(selected),
                      raw_copies=int(replaced),grid_returns=int(uses_grid),halfword_stores=len(writes),
                      boosted=int(bool(boost and field==1)),paired_ratios=int(bool(dx and dy)),
                      divisions=len(divisions))
    return dict(image_sha256=SHA,**counts,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify membership of the eight-pair shading writer and the packaged calibration slots."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CAL,OVERRIDE,OWNER,PAIR,SITES,SHA,stock

INCOMING=((0x6398c97a,0x6398c938),(0x6398cc76,0x6398cbe4),(0x6398d506,0x6398d2bc))


def check(image,index,refs):
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def word(address):
        return unpack_from("<I",image,address-BASE)[0]
    def instruction(pc):
        insn,=dec.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    for site,owner in INCOMING:
        assert instruction(site)==("bl",f"#{OWNER:#x}")
    for site in SITES:
        assert instruction(site)==("bl",f"#{PAIR:#x}")
    common=(word(0x6398bda0)+0x6398bd2a)&0xffffffff
    assert common==0x645a21e4
    assert (common+word(0x6398bda4),common+word(0x6398bda8))==(0x645acd50,0x645a99a8)
    assert (word(0x645acd50),word(0x645a99a8))==(OVERRIDE,CAL)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(signals),signals).get(OWNER,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(OWNER,)).fetchall()==[(288,"code","prologue")]
        assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",(OWNER,)).fetchall()==[(pc,PAIR,"bl") for pc in SITES]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(OWNER,)).fetchall()==[(s,c,"bl") for s,c in INCOMING]
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            lines=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True).splitlines()
            assert all(int(str(json.loads(line)["va"]),0)!=OWNER for line in lines)
        hits=subprocess.run(["git","grep","-ilE",f"(^|[^0-9a-f])(0x)?{OWNER:x}([^0-9a-f]|$)",ref,
                             "--","docs/evidence","docs/avcam-map/shards","docs/map/sources"],capture_output=True,text=True)
        assert hits.returncode==1 and not hits.stdout and not hits.stderr
    return dict(sha256=SHA,writer=hex(OWNER),shard="S9R",size=288,incoming=len(INCOMING),outgoing=len(SITES),refs=list(refs))


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["b0716cbf","baf529da"]),sort_keys=True))
```

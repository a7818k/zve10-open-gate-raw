# E2115 — YC shading gain, four curves and unity-bank publication

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-row index assigns two exact prologues to S9R.

| Entry | Indexed size | Original provenance | Grade |
| --- | ---: | --- | --- |
| `0x6398b7d8` | 786 | Incoming BLs `0x6398cc16` and `0x6398d396`. Indexed stock labels `YC: SHD::CalcLensShdGainAdj` and `YC: SHD::CalcLensShdGain` | LOCATED → DECOMPILED |
| `0x63984d00` | 2,308 | BL `0x6398ba78` in the same YC owner, independently anchored in E2107 | UNMAPPED → DECOMPILED |

E1946 verifies the middle four-curve window `[0x6398b944,0x6398ba28)`. This replay starts at the original parent prologue, follows its earlier gain arithmetic through the four-curve window, and reaches two native returns through the unity-bank route. E2107 credits the two separate bank lookups. E2112 credits the different sampling-and-level child. Neither is credited here.

## Four gain bytes and four curves

The parent receives aligned disjoint source and output records, with the original global slot `0x645a99a8` resolving the private calibration record at `0x64335c58`. The fixture preserves the stock slot and stages only calibration fields. For source mode word +0x80 equal to 0, with subtype word +0x7c zero, the four gain bytes come from +0x1cb, +0x1cd, +0x1cf and +0x1d1. For mode 1 they come from the byte immediately after each of those. With the admitted calibration-enable bytes clear, the gain factor is 255. In admitted mode 0, with calibration bytes +0x1fb and +0x1ff equal to one, the original instead brackets the unsigned halfword key from source +0x9e. Its first knot is the low halfword sum of source +0xa0 and calibration +0x204. Its second is calibration +0x202. The fixtures set knots 100 and 600. The stock halfword ordinates at `0x63e63156` are 0 and 255. Between the knots, native interpolation rounds the positive change to nearest with half ties upward. The endpoints clamp. The four output bytes at +0x100 through +0x103 are the floors of the selected factor times each gain byte divided by 255. The original signed divider receives four exact nonnegative products.

A nonzero source byte +0x122 enables the four distinct 32-byte curves already described in E1946. Each bank brackets the same source halfword +0x126 against its own two unsigned knots from calibration +0x410. Its own ordinate bytes start at calibration +0x310. Between unequal knots, the signed interpolation change rounds to nearest, with half ties away from zero. Source word +0xf0 equal to 1 enables the original descending in-place remap. Scale zero through 30 calculates `q,r = divmod(scale×i,31)` and stores `bank[q] + trunc_toward_zero((bank[q+1]−bank[q])×r/31)` for i from 31 down to zero. A scale at least 31 leaves the curve unchanged. The replay covers positive and negative ordinate differences, ascending, descending and repeated knots, and quiet and active remap decisions.

## Native unity-bank route

With source word +0x64 set to 4 and calibration byte +0x1d5 clear, the original jump-table route reaches `0x63984d00`. Source byte +0x123 is zero in the admitted route. Before the unity loop, the original ARM clearing helper writes 256 bytes within this function's private stack frame. The child then writes 4,096 to each halfword in four consecutive 32-halfword banks. The writes interleave banks for each of the 32 indices, in increasing index order. The output banks occupy +0x000 through +0x0ff before the gain or curve bytes. Both original epilogues restore their admitted stack and callee-saved registers. Final r0 contains the former stack-clear destination address. This is observed register residue.

Each extraction reproduces 1,536 parent returns, 1,536 nested bank returns and 448,512 exact ordered output writes, including 1,280 interpolated-gain cases. Guest writes are restricted to the declared stack window and output fields. The harness verifies every output write and full surrounding page, the full source and calibration pages, original helper arguments, both epilogues and the exact caller return. The fixture leaves other selector continuations, active coefficient-bank outputs, mode 1 calibrated interpolation and the producer of live calibration records outside the contract. Those limits support DECOMPILED for both exact owners.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save both Python blocks in `PACKET` and run from the repository root. Build a corrected stock index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/yc-gain-curve-r50-index`. Membership defaults to `14eada64`. Append `14eada64 769ff0dc` to include the integration baseline when its Git object is available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Twin receipt SHA-256 is `52a8759d1d046a1eabc69df0a19a41203e48d92d8a11a91d2695e2573c478270`.

### verify.py

```python
"""Replay the original YC shading owner on its independent local return route."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, SLOT, CAL, TABLE = 0x6398b7d8, 0x645a99a8, 0x64335c58, 0x63e63156
BANK, CLEAR = 0x63984d00, 0x63ab877c
INIT, BRACKET, U8, U16, REMAP, DIV = 0x63d40d10,0x63d40d20,0x639488e8,0x63948988,0x639834e4,0x635d9da0
SRC,DEST,STACK,RET=(0x1f000000+4096*i for i in range(4))
SP=STACK+0x800
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE=((ENTRY,0x6398ba92),(INIT,0x63d40daa),(U8,0x6394896e),(0x6394897a,0x63948980),
      (U16,0x63948a24),(REMAP,0x63983530),(DIV,0x635da022),
      (BANK,0x63984d3c),(0x63985010,0x63985030),(0x63985b2e,0x63985b34),(CLEAR,0x63ab8800))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def trunc(n,d):
    return (abs(n)//d)*(-1 if n<0 else 1)


def interpolate(knots, ordinates, key):
    (x0,y0),(x1,y1)=sorted(zip(knots,ordinates),key=lambda pair:pair[0])
    if x0==x1:
        return y0 if key<x0 else y1
    if key<=x0:
        return y0
    if key>=x1:
        return y1
    change=(key-x0)*(y1-y0)
    q,r=divmod(abs(change),x1-x0)
    return y0+(q+int(2*r>=x1-x0))*(-1 if change<0 else 1)


class Replay:
    def __init__(self,image):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        code_pages={p for lo,hi in CODE for p in range(lo&-4096,(hi+4095)&-4096,4096)}
        rom={SLOT&-4096,TABLE&-4096}
        self.cal_page=CAL&-4096
        for page in sorted(code_pages|rom|{self.cal_page,self.cal_page+4096}):
            vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code_pages else 0))
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        self.cal_original=image[self.cal_page-BASE:self.cal_page-BASE+8192]
        vm.mem_map(SRC,4096,u.UC_PROT_READ)
        for page in (DEST,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.read)

    def code(self,vm,pc,width,_):
        assert any(lo<=pc<pc+width<=hi for lo,hi in CODE),hex(pc)
        nargs={BRACKET:3,U16:2,U8:2,REMAP:1,BANK:2,CLEAR:3}.get(pc)
        if nargs:
            self.calls.append((pc,*(vm.reg_read(reg) for reg in REG[:nargs])))
        if pc==0x6398ba28:
            self.prefix_r0.append(vm.reg_read(REG[0]))
        if pc==BANK:
            self.bank_context=(vm.reg_read(arm.UC_ARM_REG_SP),
                               tuple(vm.reg_read(reg) for reg in REG[4:12]))
        if pc==0x6398ba7c:
            self.after_bank=(vm.reg_read(arm.UC_ARM_REG_SP),
                             tuple(vm.reg_read(reg) for reg in REG[4:12]))
        if pc in (0x6398ba8e,0x63985b30):
            self.epilogue+=1
        if pc==DIV:
            lr=vm.reg_read(arm.UC_ARM_REG_LR)&~1
            if lr in (0x6398b916,0x6398b924,0x6398b932,0x6398b940):
                self.gain_divides.append(tuple(vm.reg_read(reg) for reg in REG[:2]))

    def write(self,vm,access,address,width,value,_):
        if SP-512<=address<address+width<=SP:
            return
        assert DEST<=address<address+width<=DEST+0x184
        self.writes.append((address,width,value&((1<<(width*8))-1)))

    def read(self,vm,access,address,width,value,_):
        if TABLE<=address<TABLE+4:
            self.table_reads.append((address,width))

    def check(self,mode,conditioned,gain_key,enabled,key,remap,scale,salt):
        assert mode in (0,1) and (not conditioned or mode==0)
        vm=self.vm
        src=bytearray(b"\x69"*4096)
        for off,val in ((0x64,4),(0x7c,0),(0x80,mode),(0xf0,remap)):
            pack_into("<I",src,off,val)
        src[0x122]=enabled
        src[0x123]=0
        pack_into("<3H",src,0x9e,gain_key,100,0)
        pack_into("<H",src,0x126,key)
        vm.mem_write(SRC,bytes(src))
        cal=bytearray(self.cal_original)
        base=CAL-self.cal_page
        knots=((8,16),(16,8),(14,14),(4,260))
        ordinates=bytes((salt*71+i*37+i//64*3)%256 for i in range(256))
        gains=(0,4,63,255) if salt==0 else (255,201,7,1)
        for i,value in enumerate(gains):
            cal[base+0x1cb+2*i+mode]=value
        for off,val in ((0x1d5,0),(0x1fb,conditioned),(0x1fc,0),(0x1ff,1),(0x424,scale)):
            cal[base+off]=val
        pack_into("<HH",cal,base+0x202,600,0)
        cal[base+0x310:base+0x410]=ordinates
        pack_into("<8H",cal,base+0x410,*(v for pair in knots for v in pair))
        vm.mem_write(self.cal_page,bytes(cal))
        dest=bytearray(b"\xa5"*4096)
        vm.mem_write(DEST,bytes(dest))
        vm.mem_write(STACK,b"\x54"*4096)
        gain=interpolate((100,600),(0,255),gain_key) if conditioned else 255
        fg=[gain*g for g in gains]
        expected=[(DEST+0x100+i,1,p//255) for i,p in enumerate(fg)]
        ret=fg[-1]//255
        frame=SP-64
        want_calls=[]
        if conditioned:
            want_calls.extend(((BRACKET,frame,frame+0x14,gain_key),(U16,frame,TABLE)))
        if enabled:
            output=bytearray(128)
            for ch in range(4):
                want_calls.append((BRACKET,frame,CAL+0x410+4*ch,key))
                for j in range(ch*32,(ch+1)*32):
                    want_calls.append((U8,frame,CAL+0x310+2*j))
                    output[j]=interpolate(knots[ch],ordinates[2*j:2*j+2],key)
                    expected.append((DEST+0x104+j,1,output[j]))
            ret=output[-1]
            if remap==1:
                for first in range(0,128,32):
                    want_calls.append((REMAP,DEST+0x104+first))
                    if scale<=30:
                        for i in range(31,-1,-1):
                            q,r=divmod(i*scale,31)
                            x,y=output[first+q:first+q+2]
                            output[first+i]=x+trunc((y-x)*r,31)
                            expected.append((DEST+0x104+first+i,1,output[first+i]))
                ret=output[96] if scale<=30 else DEST+0x164
        expected.extend((DEST+2*i+64*j,2,4096) for i in range(32) for j in range(4))
        prefix_r0=ret
        ret=frame-376+0x48
        want_calls.extend(((BANK,SRC,DEST),(CLEAR,ret,0,256)))
        for address,width,value in expected:
            dest[address-DEST:address-DEST+width]=value.to_bytes(width,"little")
        for i,reg in enumerate(REG):
            vm.reg_write(reg,(SRC,DEST)[i] if i<2 else 0xda200000+i)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        self.calls,self.writes,self.table_reads,self.gain_divides,self.epilogue=[],[],[],[],0
        self.prefix_r0=[]
        self.bank_context=self.after_bank=None
        vm.emu_start(ENTRY|1,RET,count=25000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and self.epilogue==2
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(REG[0])==ret
        assert [vm.reg_read(reg) for reg in REG[4:12]]==[0xda200000+i for i in range(4,12)]
        assert self.prefix_r0==[prefix_r0]
        assert self.bank_context==self.after_bank and self.bank_context[0]==frame
        assert self.gain_divides==[(p,255) for p in fg]
        assert self.calls==want_calls
        assert self.writes==expected
        assert vm.mem_read(DEST,4096)==dest and vm.mem_read(SRC,4096)==src
        assert vm.mem_read(self.cal_page,8192)==cal
        assert vm.mem_read(SP,32)==b"\x54"*32 and vm.mem_read(STACK,32)==b"\x54"*32
        assert bool(self.table_reads)==bool(conditioned)
        assert set(self.table_reads)<={(TABLE,2),(TABLE+2,2)}
        return (gain,ret,len(expected),sha256(dest).hexdigest())


def verify(image):
    assert unpack_from("<I",image,SLOT-BASE)[0]==CAL
    assert unpack_from("<HH",image,TABLE-BASE)==(0,255)
    replay=Replay(image)
    rows=[]
    for (mode,cond,gain_key),key,(enabled,remap,scale),salt in product(
        ((0,0,0),(1,0,0),*((0,1,k) for k in (0,99,100,101,200,350,599,600,601,65535))),
        (0,8,12,14,16,259,260,65535),
        ((0,1,15),(1,0,15),(1,2,15),(1,1,0),(1,1,15),(1,1,30),(1,1,31),(1,1,255)),
        (0,1)):
        args=(mode,cond,gain_key,enabled,key,remap,scale,salt)
        rows.append((args,replay.check(*args)))
    return {"image_sha256":SHA,"complete_returns":len(rows),
            "gain_branch_returns":sum(row[0][1] for row in rows),
            "ordered_output_writes":sum(row[1][2] for row in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify both exact YC entries, native route edges and historical credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tools.research import avcam_shards
from verify import BANK, BASE, CAL, CLEAR, ENTRY, SHA, SLOT, TABLE, stock

SIZES = {ENTRY:786,BANK:2308}
INCOMING = {ENTRY:((0x6398cc16,0x6398cbe4),(0x6398d396,0x6398d2bc)),
            BANK:((0x6398ba78,ENTRY),)}


def verify(image_path,index_path,refs):
    image=stock(image_path)
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]
    with sqlite3.connect(Path(index_path).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in SIZES.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,owner,"bl") for site,owner in INCOMING[va]]
            for site,_ in INCOMING[va]:
                assert insn(site)==("bl",f"#{va:#x}")
        for va,label in ((0x63f26b58,b"YC: SHD::CalcLensShdGainAdj"),(0x63f26bb0,b"YC: SHD::CalcLensShdGain")):
            assert image[va-BASE:va-BASE+len(label)]==label
            assert db.execute("SELECT function_va FROM string_ref WHERE string_va=?",(va,)).fetchall()==[(ENTRY,)]
    assert insn(0x6398b7e8)==("add","fp, pc")
    assert (word(0x6398ba94)+0x6398b7ec+word(0x6398ba98))&0xffffffff==SLOT
    assert word(SLOT)==CAL
    assert insn(0x6398b884)==("add","r1, pc")
    assert (word(0x6398baa0)+0x6398b888)&0xffffffff==TABLE
    assert unpack_from("<HH",image,TABLE-BASE)==(0,255)
    assert insn(0x6398ba2e)==("tbb","[pc, r1]")
    assert 0x6398ba32+2*image[0x6398ba36-BASE]==0x6398ba6e
    assert insn(0x63984d1a)==("blx",f"#{CLEAR:#x}")
    assert insn(0x63984d38)==("beq.w","#0x63985010")
    assert insn(0x6398502c)==("b.w","#0x63985b2e")
    assert insn(0x63985b30)==("pop.w","{r4, r5, r6, r7, r8, sb, sl, fp, pc}")
    for ref in refs:
        note=subprocess.check_output(("git","show",f"{ref}:docs/evidence/1946-avcam-yc-shading-curve-interpolation.md"),text=True)
        assert "supports LOCATED for the containing entry" in note and "0x6398ba28" in note
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(("git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"),text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in SIZES
        mentions=subprocess.run(("git","grep","-iEl","6398b7d8|63984d00",ref,"--","docs"),
                                capture_output=True,text=True)
        assert mentions.returncode==0,mentions.stderr
        files={Path(path.split(":",1)[1]).name[:4] for path in mentions.stdout.splitlines()}
        assert {"1946","1951"}<=files<={"1946","1951","2107","2112"},files
    return {"image_sha256":SHA,"rows":{hex(va):size for va,size in SIZES.items()},
            "domain":"9R","prior_grades":["LOCATED","UNMAPPED"],"refs":refs}


if __name__=="__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```

# E2200 — Complete local color endpoint and reference arithmetic

E2180 and E2185 give two separate exact S9R entries initial DECOMPILED credit on the round 67 aggregate. This evidence closes defined arithmetic branches left outside those earlier fixtures. Both incoming callers and the routines themselves are original instructions from the packaged ILCE-6400 v2.00 ORIL.

| Original entry | Indexed bytes | Authenticated call provenance |
| --- | ---: | --- |
| `0x63aece90` | 100 | Six direct BLs in the E2177, E2180 and E2185 color-lane family |
| `0x63d94f72` | 28 | Eight direct BLs, including E2185's two-halfword color reference caller at `0x63ae2c10` |

## Endpoint arithmetic

The original scalar takes one u16 coordinate x and a private aligned record containing four u16 values `y0, y1, x0, x1` in order. Let `d = x1 − x0`. If d is zero, the routine returns 65,535 before reading the rounding state. It does not call a divider. Otherwise let n be the signed 32-bit interpretation of the low product word of `(x − x0) × (y1 − y0)`, and let h be d divided by two with truncation toward zero. The clear-bit route adds h. The set-bit route adds h when n and d have the same nonzero sign, and subtracts h otherwise. The signed divider takes the resulting low word and signed d. The native routine adds y0 to the quotient in word arithmetic and clamps the signed result to 1–65,535.

The new cases include reversed endpoints, contained and extrapolated coordinates, equal knots and wrap of the multiply or bias operation. They use private encoded fields to verify word arithmetic. The variations do not establish which records a live photographic producer actually supplies. Original ordered reads and exact child operands show that equal knots bypass the slot and flag reads. Both rounding routes use the unchanged stock bit extraction and divider.

## Reference normalization

The original takes two unsigned words. A zero reference word returns zero immediately and does not call the stock wide divider. A nonzero reference produces `low16(floor((u32(r0) × 65535) / u32(r1)))`. The verifier confirms that the arguments passed to the original divider are the two widened nonnegative operands and that the output is narrowed. The directly replayed width probes go beyond the halfwords passed by the documented photographic caller. The zero branch is a normal local numerical result, independent of any divisor handler.

Every fixture checks the genuine native return, preserved SP and callee-saved registers, and private stack canaries. The memory-observed and no-memory-callback runs agree on the full return and child arguments. The latter still uses an instruction hook for boundary and child-call verification. No coefficients are applied to a downstream image.

Both exact entries propose DECOMPILED → SPEC_READY on aggregate `2654002f`. Merged `75337506` predates E2180 and E2185. Apply the upgrades with those original contributions present so the two rows receive only their incremental grade change.

## Reproduction

Use Python with assertions enabled, Unicorn, Capstone and the corrected 58,144-row index. Both stock extractions contain 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Run from the repository root with both scripts saved in `PACKET`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Each observer variant on each image checks 33,642 scalar returns and 169 normalization returns, including 4,116 equal-knot and 13 zero-reference cases. The receipt SHA-256 is `33fac7d9310b8889450eb0781e4efd40bc9d46b089ed00316f0634cdb78fa8a9`. Membership defaults to `75337506` and `2654002f`; optional trailing refs replace these defaults.

### verify.py

```python
"""Replay the stock color endpoint and normalization arithmetic."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SCALAR, RATIO = 0x63aece90, 0x63d94f72
BIT, ROUND, DIV32, DIV64 = 0x63d8dcce, 0x63d91508, 0x635d9da0, 0x63ac40c8
SLOT = 0x645a3cb4
STACK, ROW, FLAGS, RET = range(0x14300000,0x14700000,0x100000)
SP = STACK + 0x800
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK = (1<<32)-1
CODE = ((SCALAR,0x63aeceec),(RATIO,0x63d94f8e),(BIT,BIT+8),(ROUND,ROUND+48),
        (0x635d9b28,0x635da022),(DIV64,0x63ac40fe),(0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510))


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def signed(value):
    return (value + (1<<31)) % (1<<32) - (1<<31)


def trunc(n,d):
    return (abs(n)//abs(d))*(-1 if (n<0)!=(d<0) else 1)


def endpoint(x,row,flag):
    y0,y1,x0,x1=row
    span=x1-x0
    if span==0:
        return 65535,[],(False,False)
    raw=(x-x0)*(y1-y0)
    n=signed(raw)
    half=trunc(span,2)
    bias = half if (not flag or (n!=0 and (n>0)==(span>0))) else -half
    adjusted=signed(n+bias)
    assert (adjusted,span)!=(-(1<<31),-1)
    q=trunc(adjusted,span)
    value=signed(y0+q)
    edges=[(BIT,(flag<<2,2))]
    if flag:
        edges.append((ROUND,(n&MASK,span&MASK)))
    edges.append((DIV32,(adjusted&MASK,span&MASK)))
    return min(65535,max(1,value)),edges,(raw!=n,n+bias!=adjusted)


def replay(image, audit):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages={p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    for page in code_pages | {SLOT & ~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code_pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,permissions in ((STACK,3),(ROW,1),(FLAGS,1)):
        vm.mem_map(page,4096,permissions)
    vm.mem_write(SLOT,pack("<I",FLAGS))
    calls,reads=[],[]
    points={BIT:2,ROUND:2,DIV32:2,DIV64:4}
    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in points and (entry==SCALAR or pc==DIV64):
            calls.append((pc,tuple(cpu.reg_read(r) for r in R[:points[pc]])))
    def memory(_,kind,addr,size,value,data):
        if SP-160<=addr<addr+size<=SP:
            return
        assert kind==u.UC_MEM_READ,hex(addr)
        reads.append((addr,size))
    vm.hook_add(u.UC_HOOK_CODE,code)
    if audit:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    regs=tuple(0x4fa00000+i for i in range(13))
    pattern=bytes((i*19+5)&255 for i in range(4096))
    digest=sha256()
    counts=dict(scalar=0,equal=0,reversed=0,extrapolated=0,product_wrap=0,bias_wrap=0,ratio=0,zero_ratio=0)

    def call(args,want,want_edges,want_reads):
        calls.clear()
        reads.clear()
        vm.mem_write(STACK,b"\x7d"*4096)
        for reg,val in zip(R,regs,strict=True):
            vm.reg_write(reg,val)
        vm.reg_write(R[0],args[0])
        vm.reg_write(R[1],args[1])
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.emu_start(entry|1,RET,count=900)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==want and calls==want_edges,(args,want,vm.reg_read(R[0]),calls,want_edges)
        assert tuple(vm.reg_read(reg) for reg in R[4:12])==regs[4:12]
        if audit:
            assert reads==want_reads,(args,reads,want_reads)
        assert bytes(vm.mem_read(STACK,0x760))==b"\x7d"*0x760
        assert bytes(vm.mem_read(SP,0x800))==b"\x7d"*0x800

    entry=SCALAR
    # One product is exactly 2^31-2 and the ordinary round bias crosses the word sign boundary.
    cases=(tuple(product((0,1,2,32767,32768,65534,65535),
                         (0,1,255,32767,32768,65534,65535), repeat=2))
           + ((0,65534,0,32769),(65534,0,32769,0)))
    for row in cases:
        y0,y1,x0,x1=row
        for x,flag in product((0,1,32767,32768,32769,65534,65535),range(2)):
            want,edges,wrap=endpoint(x,row,flag)
            row_bytes=pack("<4H",*row)+pattern[8:]
            vm.mem_write(ROW,row_bytes)
            vm.mem_write(FLAGS,pattern[:3]+bytes((flag<<2,))+pattern[4:])
            wanted=[(ROW+4,2),(ROW+6,2),(0x63aeceec,4),(ROW+2,2),(ROW,2)]
            if x1!=x0:
                wanted.extend(((0x63aecef0,4),(SLOT,4),(FLAGS+3,1)))
            call((x,ROW),want,edges,wanted)
            assert bytes(vm.mem_read(ROW,4096))==row_bytes
            counts["scalar"]+=1
            counts["equal"]+=x0==x1
            counts["reversed"]+=x0>x1
            counts["extrapolated"]+=not min(x0,x1)<=x<=max(x0,x1)
            counts["product_wrap"]+=wrap[0]
            counts["bias_wrap"]+=wrap[1]
            digest.update(repr((entry,x,row,flag,want,edges)).encode())

    entry=RATIO
    values=(0,1,2,255,16384,32767,32768,65534,65535,65536,0x7fffffff,0x80000000,0xffffffff)
    for n,d in product(values,repeat=2):
        numerator=n*65535
        want=(numerator//d)&65535 if d else 0
        edges=[(DIV64,(numerator&MASK,numerator>>32,d,0))] if d else []
        call((n,d),want,edges,[])
        counts["ratio"]+=1
        counts["zero_ratio"]+=d==0
        digest.update(repr((entry,n,d,want,edges)).encode())
    assert all(counts.values()),counts
    return dict(image_sha256=SHA,cases=counts,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    assert __debug__
    image=stock(sys.argv[1])
    audited=replay(image,True)
    assert replay(image,False)==audited
    print(json.dumps(audited,indent=2,sort_keys=True))
```

### membership.py

```python
"""Authenticate the two exact original color starts and their grade history."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, BIT, DIV32, DIV64, RATIO, ROUND, SCALAR, SHA, SLOT, stock

ENTRIES = {
    SCALAR:(100,((0x63d94c50,0x63d94c48),(0x63d94c5c,0x63d94c48),(0x63d94e06,0x63d94dea),
                 (0x63d94e28,0x63d94dea),(0x63d94f9a,0x63d94f8e),(0x63d94fa6,0x63d94f8e))),
    RATIO:(28,((0x63ad6e40,0x63ad6d2c),(0x63ad6e7e,0x63ad6d2c),(0x63ad6ec2,0x63ad6d2c),
               (0x63adc700,0x63adc21c),(0x63ae2270,0x63ae21b2),(0x63ae2c10,0x63ae2b24),
               (0x63ae2f10,0x63ae2b24),(0x63ae3072,0x63ae2b24))),
}
PRIOR = {
    SCALAR:{"2177-avcam-packed-color-endpoints-and-reciprocal-gains.md",
            "2180-avcam-signed-color-endpoints-and-hybrid-reciprocal-gains.md",
            "2185-avcam-color-reference-normalization-and-packed-coefficient-selection.md"},
    RATIO:{"2185-avcam-color-reference-normalization-and-packed-coefficient-selection.md"},
}


def check(path,index,*refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]
    def op(pc):
        insn,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return insn.mnemonic,insn.op_str
    assert (word(0x63aeceec)+0x63aecea0+word(0x63aecef0))&0xffffffff==SLOT
    for pc,want in {
        0x63aecea0:("beq","#0x63aecee0"),
        0x63aecee0:("movw","r5, #0xffff"),
        0x63aeceae:("bl",f"#{BIT:#x}"),
        0x63aeceb4:("mul","r0, r7, r6"),
        0x63aecebc:("bl",f"#{ROUND:#x}"),
        0x63aececc:("bl",f"#{DIV32:#x}"),
        0x63d94f76:("cbz","r1, #0x63d94f8a"),
        0x63d94f7c:("umull","r0, r1, r0, r3"),
        0x63d94f82:("bl",f"#{DIV64:#x}"),
        0x63d94f86:("uxth","r0, r0"),
        0x63d94f8a:("mov","r0, r1"),
    }.items():
        assert op(pc)==want,(hex(pc),op(pc),want)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,edges) in ENTRIES.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,caller,"bl") for site,caller in edges]
            assert all(op(site)==("bl",f"#{va:#x}") for site,_ in edges)
    refs=refs or ("75337506","2654002f")
    for ref in refs:
        contains_grade=subprocess.run(["git","merge-base","--is-ancestor","2654002f",ref]).returncode==0
        for ledger in ("leaf-functions","setting-functions"):
            data=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(r["va"]),0) not in ENTRIES for r in map(json.loads,data.splitlines()))
        for va in ENTRIES:
            proc=subprocess.run(["git","grep","-ilE",rf"(^|[^0-9a-f])(0x)?{va:x}([^0-9a-f]|$)",
                                 ref,"--","docs/evidence","docs/avcam-map/shards","docs/map/sources"],
                                text=True,capture_output=True)
            wanted=PRIOR[va] if contains_grade else set()
            assert not proc.stderr and proc.returncode==int(not wanted)
            assert {Path(line).name for line in proc.stdout.splitlines()}==wanted,(ref,hex(va),proc.stdout)
            if contains_grade:
                eid="2180" if va==SCALAR else "2185"
                record,=[name for name in wanted if name.startswith(eid+"-")]
                note=subprocess.check_output(["git","show",f"{ref}:docs/evidence/{record}"],text=True)
                assert any(f"`{va:#x}`" in line and "UNMAPPED → DECOMPILED" in line for line in note.splitlines())
    print(json.dumps(dict(image=SHA,shard="S9R",entries={hex(va):size for va,(size,_) in ENTRIES.items()},
                          incoming_bl=sum(len(edges) for _,edges in ENTRIES.values()),refs=refs)))


if __name__=="__main__":
    assert __debug__
    check(*sys.argv[1:])
```

# E2237 — Photographic pair selection and geometry arithmetic

The corrected ILCE-6400 v2.00 ORIL index places the exact 208-byte native entry `0x637688ac` in **S2B**. One original call at `0x63767d7c` is inside E2235's Astra preparation routine. It follows four native halfword loads and word stores that supply two input pairs. Two further original callers at `0x63b3966c` and `0x63b397c8` stage the same four slots from halfwords. The stock image is 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

## Native local arithmetic

The selector is a 32-bit word at record+0. Define the two input pairs as `(x,y)` and `(a,b)`, held in four 32-bit slots at +8, +0x0c, +0x10 and +0x14. The tests use coordinate values representable as unsigned halfwords, as supplied by all three observed callers. For each selector the table gives the two computed 32-bit words at +0x18 and +0x1c under the packaged coefficient byte.

| Selector | First word | Second word |
| --- | --- | --- |
| 0 | `x+a` | `y-4` |
| 1 | `floor((x+a)/2)` | `y-4` |
| 2 | `floor(x/2)` | `y` |
| 3 | `floor(a/2)` | `b` |

Original PC-relative instructions resolve the word slot at `0x645aa444`. Its original pointer is `0x6445e0b1`, and the byte read at pointer+0x12 is zero in both stock extracts. The replay maps these original bytes read-only and checks the precise accesses. Static instruction `0x637688e6` can add a nonzero byte to the vertical adjustment before modes 0 and 1 subtract it. Runtime origin and other values of this byte remain unverified. The test admits second coordinates of at least four, and neither tests out-of-domain selectors nor executes diagnostic code.

Each case independently verifies the integer divider's actual operands, requested input widths, both ordered word stores and preservation of all surrounding bytes. Selectors 0 and 1 write the first word before the second. Selectors 2 and 3 reverse that order. Every original return reaches the sentinel through the real epilogue with r0=0, restored SP and preserved registers. The eight coordinate pairs include odd values, visible remainders and practical photo dimensions. Their ordered cross-product, four selectors and two independent values of the unread slots yield 512 guarded returns and 512 repeat returns without memory callbacks per extraction.

## Attribution and scope

Only the 208-byte S2B function advances from UNMAPPED to DECOMPILED, scoped to the positive photographic coordinates and original packaged coefficient above. E2235 covers a different entry and exercises its ordinary copy branch. That branch does not enter this helper. Both compared revisions mention `0x637688ac` solely in an S9R annotation rejecting a false page reference caused by interpreting instruction bytes as an address. The annotation provides neither function maturity nor hardware evidence. The replay has no effect on page or tag grades.

## Reproduction

Save both Python fences as `verify.py` and `membership.py` in the same directory. Run with Python assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7 (distribution 5.0.9). Use two independent stock extractions and the corrected 58,144-row SQLite index. The default prior refs are `bc787a14` and `e565076d`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Matching receipt SHA-256 `391c1e7ec0c84f97479aa8ef24672d974c1352375c3cff8d64d6d709b9ea6502`.

### verify.py

```python
"""Replay the stock four-selector photographic pair calculation."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, DIV = 0x637688ac, 0x635d9b28
SLOT, ANCHOR, COEFF = 0x645aa444, 0x6445e0b1, 0x6445e0c3
STACK, RECORD, RETURN = (0x10000000+i*4096 for i in range(3))
SP = STACK+0x800
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRY,0x637688bc),(0x637688c6,0x6376893a),(0x6376893e,0x63768966),
      (DIV,0x635d9d7a))
ROM=((0x6376893a,0x6376893e),(0x63768970,0x63768974),(0x63768978,0x6376897c),
     (SLOT,SLOT+4),(COEFF,COEFF+1))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert unpack_from("<I",image,SLOT-BASE)==(ANCHOR,)
    assert image[COEFF-BASE]==0
    return image


def oracle(selector, first, second):
    x,y=first
    a,b=second
    if selector<2:
        return (x+a)//(1+selector),y-4
    return (x//2,y) if selector==2 else (a//2,b)


def native(image, selector, first, second, noise, memory_hooks):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    text={a for lo,hi in CODE for a in range(lo&~4095,(hi+4095)&~4095,4096)}
    data={lo&~4095 for lo,_ in ROM}
    for p in text|data:
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in text else 0))
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (STACK,RECORD):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_write(p,b"\xa5"*4096)
    vm.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    frame=pack("<10I",selector,noise,*first,*second,0xa5a5a5a5,0xa5a5a5a5,noise,noise^0xffffffff)
    vm.mem_write(RECORD,frame)
    for i,reg in enumerate(R):
        vm.reg_write(reg,0xface0000+i)
    vm.reg_write(R[0],RECORD)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    writes,reads,divisions=[],[],[]

    def code(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc==DIV:
            divisions.append(tuple(vm.reg_read(reg) for reg in R[:2]))

    def access(_,kind,addr,size,value,__):
        if SP-40<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            allowed=(*ROM,(RECORD,RECORD+4),(RECORD+8,RECORD+24))
            assert any(lo<=addr<addr+size<=hi for lo,hi in allowed),(hex(addr),size)
            reads.append((addr,size))
        else:
            assert addr in (RECORD+24,RECORD+28) and size==4,(hex(addr),size)
            writes.append((addr,value&0xffffffff))

    vm.hook_add(u.UC_HOOK_CODE,code)
    if memory_hooks:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(ENTRY|1,RETURN,count=512)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(R[0])==0
    assert all(vm.reg_read(R[i])==0xface0000+i for i in range(4,12))
    x,y=oracle(selector,first,second)
    expected_divide=[(first[0]+second[0],1+selector)] if selector<2 else [
        ((first if selector==2 else second)[0],2)]
    assert divisions==expected_divide
    if memory_hooks:
        expect_writes=[(RECORD+24,x),(RECORD+28,y)]
        assert writes==(expect_writes[::-1] if selector>=2 else expect_writes)
        fields=[0]+([8,12,16,20] if selector<2 else [8,12] if selector==2 else [16,20])
        assert [(a-RECORD,n) for a,n in reads if RECORD<=a<RECORD+40]==[(off,4) for off in fields]
        assert reads.count((SLOT,4))==reads.count((COEFF,1))==1
    actual=bytes(vm.mem_read(RECORD,64))
    assert actual==frame[:24]+pack("<2I",x,y)+frame[32:]+b"\xa5"*24
    return actual


def replay(image):
    values=((1,4),(2,5),(17,8),(640,480),(1921,1081),(3840,2160),(8191,4095),(16380,8192))
    digest=sha256()
    cases=0
    for selector,first,second,noise in product(range(4),values,values,(0,0x9182736e)):
        actual=native(image,selector,first,second,noise,True)
        assert native(image,selector,first,second,noise,False)==actual
        digest.update(actual)
        cases+=1
    return {"image":SHA,"cases":cases,"second_pass":cases,"per_selector":cases//4,
            "stock_coefficient":0,"outcome_sha256":digest.hexdigest()}


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify exact S2B owner, original calls and grade provenance."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ANCHOR, BASE, COEFF, ENTRY, SHA, SLOT, stock

CALLS=((0x63767d7c,0x63767ca8),(0x63b3966c,0x63b39534),(0x63b397c8,0x63b396a0))


def check(path,index,refs):
    image=stock(path)
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        inst,=cs.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return inst.mnemonic,inst.op_str

    def word(addr):
        return unpack_from("<I",image,addr-BASE)[0]

    for pc,_ in CALLS:
        assert op(pc)==("bl",f"#{ENTRY:#x}")
    assert op(0x637688e2)==("ldrb","r3, [r3, #0x12]")
    assert op(0x63768962)[0]=="pop.w"
    assert 0x637688bc+word(0x63768970)+word(0x63768978)==SLOT
    assert word(SLOT)==ANCHOR and ANCHOR+0x12==COEFF and image[COEFF-BASE]==0
    assert image[0x6376893a-BASE:0x6376893e-BASE]==bytes((2,2,5,12))
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert owners.get(ENTRY,"9R")=="2B"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (208,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall()==[(pc,owner,"bl") for pc,owner in CALLS]

    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,rows.splitlines()))
        result=subprocess.run(["git","grep","-il","637688ac",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"],
                              capture_output=True,text=True)
        assert result.returncode==0 and not result.stderr
        assert result.stdout.splitlines()==[f"{ref}:docs/avcam-map/shards/S9R_residue.json"]
        shard=json.loads(subprocess.check_output(["git","show",result.stdout.strip()]))
        pages=[row for row in shard["items"]["mmio"] if "637688ac" in row.get("notes","").lower()]
        page,=pages
        assert page["notes"].startswith("Not an MMIO page:")
    print(json.dumps(dict(entry=hex(ENTRY),index_size=208,shard="S2B",image=SHA,refs=refs,
                          callers=[hex(pc) for pc,_ in CALLS]),sort_keys=True))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("bc787a14","e565076d"))
```

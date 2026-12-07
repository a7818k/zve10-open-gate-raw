# E2182 — EC exponential coefficient scaling and exact status

Two original S9R entries consume local numerical data in the EC lineage. The E2172 grid-processing caller `0x63bc7cf4` is reached from `0x63bc7668` at `0x63bc7a24`. The latter calls the 112-byte scale routine `0x63bc711c` at `0x63bc784a`. The separate capture owner `0x63b914e4` from E2168 reaches the 32-byte status routine `0x63dba9be` at `0x63b92a4e`. Each numerical routine runs directly on private aligned records. The caller observations are static.

## Stock exponential coefficient

The original reads the calibration pointer through slot `0x645a4798`, which resolves to `0x6441ca68`. A zero byte at calibration +0x8a returns zero immediately. With a nonzero byte, the original compares the unsigned halfword at source +0x5c6 with calibration +0x8c. Values above the limit select zero. With the key at or below the limit, let x be the unsigned halfword at source +0x5c8 in the admitted range 0–4096, and n = 4096−x. The original passes n and 256 to `0x639400ec`. The helper reads the low halfword at `0x64590384 + 4 × (n mod 256)`, whose table base comes from stock slot `0x645a3144`. Let T be the read halfword. The helper returns

```text
factor = floor((65536 + T) × 256 / 2^(16 − floor(n/256)))
```

The parent multiplies this factor by unsigned calibration halfword +0x90, retains the low word, shifts it right 16 and subtracts unsigned calibration halfword +0x8e. A nonzero byte w at calibration +0x8b additionally multiplies that signed difference by w and divides by ten with truncation toward zero. The original then clips negative values to zero. Both paths through the enabled key test read the separate suppression byte at `0x6449aa9b`, reached through stock slot `0x645a8cb8`. Nonzero suppression forces the result to zero. The disabled calibration branch bypasses all of these reads.

The corpus verifies actual original table accesses for all 256 slots by sweeping x through every integer from 0 to 4,096. The other cases vary the enable and suppression bytes independently, test both sides of the key limit, vary the coefficients and check the stock divider operands. The calibration and source words are private fixtures at the documented addresses. The numerator fits signed arithmetic for the admitted optional weighting. The original helper's negative-exponent-input branch is outside this contract because n is nonnegative in this domain.

## Exact coefficient status

The second original routine accepts mode 1, 2 or 3. It then loads the pointer from the record at r0 and reads the full unsigned word at that pointed-to record +0x30c. It returns 1 exactly when that word equals one. Other modes return zero before loading the pointer or the coefficient. Cases with word 0x10001 distinguish exact word equality from a low-halfword comparison. E2168 shows an original halfword writer to that offset in the same capture owner. The full word is prepared independently here. The first original caller stores the byte result at +0x3b5. A second caller at `0x63ba7cf8` stores it at output +4. The high-halfword producer remains outside the evidence.

Both exact S9R starts qualify for UNMAPPED → SPEC_READY on the documented local domains. No helper, tag or caller receives additional credit. Each extraction verifies 9,999 native returns, comprising 9,929 scale cases and 70 status cases. The harness checks each selected data read, original child arguments, returned word, restored stack and callee-saved registers. Only the private stack is writable.

## Reproduction

Use Python with Unicorn 2.1.4, the Capstone 5.0.9 distribution (Python binding reports 5.0.7) and the corrected stock SQLite index. The ILCE-6400 v2.00 ORIL has 16,674,456 bytes, base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the scripts together and run from the repository root with assertions enabled. Membership defaults to `75337506` and `3e6236fe`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The twin receipts match SHA-256 `9f7a15028fd617f7d5c2fc7047840133d672a96ddda5c034bb2fc84486a1fcb8`. The fixture and observation transcript hashes to `86ea8b2b1b3e18b4831909bc985454e6c96a394e575cf9a12806a5ef2885f3ce`.

### verify.py

```python
"""Replay stock EC coefficient conversion and coefficient availability calculation."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
COEFF,STATUS=0x63bc711c,0x63dba9be
EXP,SDIV,MODE=0x639400ec,0x635d9da0,0x63dba9aa
CAL,SUPPRESS,EXP_TABLE=0x6441ca68,0x6449aa9b,0x64590384
CAL_SLOT,SUPPRESS_SLOT,EXP_SLOT=0x645a4798,0x645a8cb8,0x645a3144
LITERALS=(0x63bc7180,0x63bc7184,0x63bc7188,0x63940198,0x6394019c)
STACK,A,B,RETURN=(0x1c000000+4096*i for i in range(4))
SP=STACK+0x800
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
MASK=(1<<32)-1
RANGES={COEFF:((COEFF,0x63bc717e),(EXP,0x63940146),(SDIV,0x635da022)),
        STATUS:((MODE,0x63dba9b6),(STATUS,0x63dba9de))}


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def replay(image,entry,fixture):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=RANGES[entry]
    execute={p for lo,hi in ranges for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    literals={p&~4095 for p in (*LITERALS,CAL_SLOT,SUPPRESS_SLOT,EXP_SLOT,EXP_TABLE,EXP_TABLE+1020)}
    for page in sorted(execute|(literals if entry==COEFF else set())):
        permissions=u.UC_PROT_READ|(u.UC_PROT_EXEC if page in execute else 0)
        vm.mem_map(page,4096,permissions)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\x71"*4096)
    vm.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    expected_calls,data_reads=[],[]
    if entry==STATUS:
        mode,word=fixture
        for p in (A,B):
            vm.mem_map(p,4096,u.UC_PROT_READ)
        vm.mem_write(A,pack("<I",B))
        vm.mem_write(B+0x30c,pack("<I",word))
        valid=mode in (1,2,3)
        expected=int(valid and word==1)
        data_reads=[(A,4),(B+0x30c,4)] if valid else []
        expected_calls=[(MODE,mode)]
        args=(A,mode)
    else:
        level,key,enable,weight,limit,offset,scale,gate=fixture
        assert 0<=level<=4096
        for p in (A,CAL&~4095,SUPPRESS&~4095):
            vm.mem_map(p,4096,u.UC_PROT_READ)
        vm.mem_write(CAL+0x8a,pack("<BBHHH",enable,weight,limit,offset,scale))
        vm.mem_write(SUPPRESS,bytes([gate]))
        vm.mem_write(A+0x5c6,pack("<HH",key,level))
        args=(A,)
        expected=0
        data_reads=[(CAL+0x8a,1)]
        if enable:
            data_reads.extend(((A+0x5c6,2),(CAL+0x8c,2)))
            if key<=limit:
                n=4096-level
                table_addr=EXP_TABLE+4*(n%256)
                low=unpack_from("<H",image,table_addr-BASE)[0]
                exponent=(65536+low)*256//(1<<(16-n//256))
                scaled=((exponent*scale)&MASK)//65536-offset
                expected_calls.append((EXP,n,256))
                data_reads.extend(((A+0x5c8,2),(CAL+0x90,2),(table_addr,2),(CAL+0x8e,2),(CAL+0x8b,1)))
                if weight:
                    dividend=scaled*weight
                    expected_calls.append((SDIV,dividend&MASK,10))
                    scaled=(1 if dividend>=0 else -1)*(abs(dividend)//10)
                expected=max(scaled,0)
            data_reads.append((SUPPRESS,1))
            if gate:
                expected=0

    arguments=(*args,*[0x52ac0000+i for i in range(len(args),13)])
    for reg,value in zip(REG,arguments):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    reads,calls=[],[]

    def instruction(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in ranges),hex(pc)
        if pc in (MODE,EXP,SDIV):
            count=1 if pc==MODE else 2
            calls.append((pc,*(cpu.reg_read(reg) for reg in REG[:count])))

    def memory(_,kind,addr,n,value,__):
        if SP-64<=addr<addr+n<=SP:
            return
        assert kind==u.UC_MEM_READ
        if entry==COEFF and addr in (*LITERALS,CAL_SLOT,SUPPRESS_SLOT,EXP_SLOT):
            assert n==4
            return
        assert (addr,n) in data_reads,(hex(entry),hex(addr),n)
        reads.append((addr,n))

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RETURN,count=900)
    got=vm.reg_read(REG[0])
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and got==expected,(hex(entry),fixture,got,expected)
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(vm.reg_read(reg) for reg in REG[4:12])==arguments[4:12]
    assert (reads,calls)==(data_reads,expected_calls),(hex(entry),fixture,reads,data_reads,calls,expected_calls)
    assert vm.mem_read(SP-96,32)==vm.mem_read(SP,32)==b"\x71"*32
    return got,reads,calls


def main(image):
    assert all(unpack_from("<I",image,slot-BASE)==(target,) for slot,target in
               ((CAL_SLOT,CAL),(SUPPRESS_SLOT,SUPPRESS),(EXP_SLOT,EXP_TABLE)))
    domains={
        COEFF:((0,0,1,0,0,0,64,0),),
        STATUS:product((0,1,2,3,4,5,255), (0,1,2,255,256,65535,65536,65537,0x80000000,0xffffffff)),
    }
    from itertools import chain
    domains[COEFF]=chain(((value,7,1,0,7,15,32,0) for value in range(4097)),
        ((level,key,enable,weight,7,offset,scale,gate) for level,key,enable,weight,offset,scale,gate in product(
            (0,255,256,257,4095,4096),(6,7,8),(0,1,255),(0,1,10,255),(0,100,16383),(0,17,255),(0,1,255))))
    digest=sha256()
    counts={}
    for entry,fixtures in domains.items():
        count=0
        for fixture in fixtures:
            result=replay(image,entry,fixture)
            digest.update(json.dumps((entry,fixture,result),separators=(",",":")).encode())
            count+=1
        counts[hex(entry)]=count
    print(json.dumps({"image_sha256":SHA,"native_returns":sum(counts.values()),"entries":counts,
                      "transcript_sha256":digest.hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check exact S9R membership and original EC scale and status provenance."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CAL, CAL_SLOT, COEFF, EXP, EXP_SLOT, EXP_TABLE, MODE, SHA, STATUS, SUPPRESS, SUPPRESS_SLOT, stock

ROWS={COEFF:(112,((0x63bc784a,0x63bc7668),)),
      STATUS:(32,((0x63b92a4e,0x63b914e4),(0x63ba7cf8,0x63ba7c9c)))}


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    for va,(_,calls) in ROWS.items():
        for site,_ in calls:
            assert op(site)==("bl",f"#{va:#x}")
    for pc,want in {
        0x63bc7936:("bl","#0x63bc6e78"),0x63bc7a24:("bl","#0x63bc7cf4"),
        0x63bc7148:("bl",f"#{EXP:#x}"),0x63dba9c4:("bl",f"#{MODE:#x}"),
        0x63dba9cc:("ldr.w","r0, [r3, #0x30c]"),
        0x63b932de:("strh.w","r1, [r4, #0x30c]"),
        0x63b92a54:("strb.w","r0, [r4, #0x3b5]"),0x63ba7cfc:("strb","r0, [r4, #4]"),
        0x63bc7122:("add","r4, pc"),0x639400f2:("add","r3, pc"),
    }.items():
        assert op(pc)==want,(hex(pc),op(pc),want)
    word=lambda va: unpack_from("<I",image,va-BASE)[0]
    assert (0x63bc7126+word(0x63bc7180)+word(0x63bc7184))&0xffffffff==CAL_SLOT
    assert (0x63bc7126+word(0x63bc7180)+word(0x63bc7188))&0xffffffff==SUPPRESS_SLOT
    assert (0x639400f6+word(0x63940198)+word(0x6394019c))&0xffffffff==EXP_SLOT
    assert (word(CAL_SLOT),word(SUPPRESS_SLOT),word(EXP_SLOT))==(CAL,SUPPRESS,EXP_TABLE)

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,calls) in ROWS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(a,b,"bl") for a,b in calls]
        assert not db.execute("SELECT va FROM function WHERE va IN (?,?)",(EXP,MODE)).fetchall()
    pattern="(^|[^0-9a-f])(0x)?("+"|".join(f"{va:x}" for va in ROWS)+")([^0-9a-f]|$)"
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            data=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,data.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in ROWS
        found=subprocess.run(["git","grep","-ilE",pattern,ref,"--","docs/evidence","docs/map/sources",
                              "docs/avcam-map/shards"],text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout and not found.stderr,(ref,found)
    return {"image_sha256":SHA,"domain":"9R","table":hex(EXP_TABLE),
            "rows":{hex(va):[size,[[hex(a),hex(b)] for a,b in calls]] for va,(size,calls) in ROWS.items()},
            "prior_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["75337506","3e6236fe"]),indent=2))
```

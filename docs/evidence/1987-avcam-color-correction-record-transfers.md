# E1987 — Color-correction coefficient record transfers

Stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-entry index attributes all three addresses to S9R.

| Entry | Indexed bytes | Original photographic provenance | Grade |
| --- | ---: | --- | --- |
| `0x63d92114` | 64 | Called at `0x63ae8c36`, `0x63ae8f84` and `0x63ae8f8c` from E1805's CC matrix callers | SPEC_READY for the 36-byte copy |
| `0x63d9231e` | 224 | Original BL at `0x63aea530` in the same CC path | SPEC_READY for the compact-to-expanded transfer |
| `0x63d923fe` | 228 | Original BLs `0x63aea4c4`, `0x63aea4cc`, `0x63aea4e4` in that path | SPEC_READY for the expanded-to-compact transfer |

The call at `0x63aea4f2` also reaches E1805's matrix caller `0x63ae8c68`, providing a direct link between this record family and the stock CC coefficient operations. Subsequent image processing and the optical meaning of individual fields remain outside the proof.

The first helper copies 18 consecutive halfwords to r0 from r1. It accepts disjoint halfword-aligned buffers and leaves both argument registers unchanged at return. Each halfword is read and stored in order. Its indexed span includes a separately executed saturation helper after the copy's native return. That helper receives no new credit.

The two transfer functions take a prepared descriptor in r1. Its +0x1c word points to the expanded record. Its +0x34 word points to a separate slot containing the compact record pointer. Use disjoint, word-aligned records and descriptor/slot, with at least 184 readable or writable bytes in the records and a separate private stack. The mapping below is identical in both directions. It transfers 165 bytes; gaps preserve their incoming destination values.

| Compact offset | Expanded offset | Bytes |
| ---: | ---: | ---: |
| 0x00 | 0x04 | 8 |
| 0x08 | 0x0c | 36 |
| 0x2c | 0x30 | 18 |
| 0x3e | 0x42 | 4 |
| 0x50 | 0x54 | 20 |
| 0x64 | 0x68 | 16 |
| 0x74 | 0x78 | 8 |
| 0x7c | 0x80 | 7 |
| 0x83 | 0x87 | 22 |
| 0x99 | 0x9d | 18 |
| 0xac | 0xb0 | 8 |

The 36-byte block uses the original first helper. The 22- and 18-byte blocks each use the stock ARM copy routine via BLX. The last eight bytes are copied as two words and remain in r0/r1 at return. These registers are residual values of the local transfer. SP and r4–r11 are restored.

## Reproduction

Run from the repository root with pinned main `e888e0ba`. Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected first-party SQLite index. Set `PACKET` to the directory containing both scripts. Three sets of 96 calls independently check output and full write coverage, including untouched gaps and adjacent bytes, exact native returns and all original helper operands in both transfer directions. Membership checks 14 direct call edges, both known mapped matrix callers and the precise indexed entries. The #405 leaf ledger and pending round 27 proposals were separately checked for overlap. Optional local ledger paths can be supplied after the index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The two stock extractions produced identical receipts of 288 native returns, SHA-256 `755f026c961b31f3124878e6456778ae0104b907649b36f0d31d3257ffcdf364`. Three new S9R SPEC_READY rows add three function maturity units, about 0.001548 overall percentage points on the frozen 58,144-function denominator.

### verify.py

```python
"""Verify original CC coefficient-record projection in both directions."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LEAF, FORWARD, REVERSE=0x63d92114,0x63d9231e,0x63d923fe
COPY=0x63ab8098
STACK,SOURCE,TARGET,STATE,REFERENCE,RET=(0x10000000+i*4096 for i in range(6))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
# Compact offset, expanded offset, byte length. Untouched gaps are intentional.
FIELDS=((0,4,8),(8,0xc,36),(0x2c,0x30,18),(0x3e,0x42,4),
        (0x50,0x54,20),(0x64,0x68,16),(0x74,0x78,8),(0x7c,0x80,7),
        (0x83,0x87,22),(0x99,0x9d,18),(0xac,0xb0,8))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def native(image,entry,source,destination,start_src,start_dst,carrier,projection):
    text=((LEAF,0x63d92134),)
    if entry==FORWARD:
        text+=((FORWARD,REVERSE),(COPY,0x63ab829c))
    if entry==REVERSE:
        text+=((REVERSE,0x63d924da),(COPY,0x63ab829c))
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for p in {i&~4095 for i,_ in text}|{RET}:
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        if p!=RET:
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (STACK,SOURCE,TARGET,STATE,REFERENCE):
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p in (TARGET,STACK) else 0))
    vm.mem_write(start_src,source)
    vm.mem_write(start_dst,destination)
    vm.mem_write(REFERENCE,pack("<I",start_src if entry==FORWARD else start_dst))
    vm.mem_write(STATE+0x1c,pack("<I",start_dst if entry==FORWARD else start_src))
    vm.mem_write(STATE+0x34,pack("<I",REFERENCE))
    initial=[0xcafe0000+i for i in range(13)]
    initial[0:2]=[start_dst,start_src] if entry==LEAF else [carrier,STATE]
    for reg,value in zip(REG,initial):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    changes=set()
    reads=[]
    calls=[]
    expected=bytearray(destination)
    for s,t,n in projection:
        expected[t:t+n]=source[s:s+n]
    addresses={start_dst+t+j for _,t,n in projection for j in range(n)}
    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in text),hex(pc)
        if pc in (LEAF,COPY) and pc!=entry:
            calls.append((pc,tuple(vm.reg_read(r) for r in REG[:3])))
    def memory(cpu,kind,a,n,value,_):
        if SP-0x100<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=a<a+n<=hi for lo,hi in (
                (start_src,start_src+(36 if entry==LEAF else 184)),(STATE+0x1c,STATE+0x20),
                (STATE+0x34,STATE+0x38),(REFERENCE,REFERENCE+4))),(hex(a),n)
            reads.append((a,n))
        else:
            assert all(a+i in addresses for i in range(n)),(hex(a),n)
            changes.update(range(a,a+n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=800)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:12]]==initial[4:12]
    assert bytes(vm.mem_read(start_dst,len(expected)))==expected
    assert bytes(vm.mem_read(start_src,len(source)))==source
    assert changes==addresses

    if entry==LEAF:
        assert reads==[(start_src+i,2) for i in range(0,36,2)]
        assert vm.reg_read(REG[0])==start_dst and vm.reg_read(REG[1])==start_src
        assert not calls
    else:
        assert len(calls)==3 and calls[0][0]==LEAF and all(pc==COPY for pc,_ in calls[1:])
        _,args0=calls[0]
        _,args1=calls[1]
        _,args2=calls[2]
        t,s=(0xc,8) if entry==FORWARD else (8,0xc)
        assert args0[:2]==(start_dst+t,start_src+s)
        pair=((0x87,0x83),(0x9d,0x99)) if entry==FORWARD else ((0x83,0x87),(0x99,0x9d))
        for args,(t,s),n in zip((args1,args2),pair,(22,18),strict=True):
            assert args==(start_dst+t,start_src+s,n)
        offset=0xac if entry==FORWARD else 0xb0
        assert tuple(vm.reg_read(r) for r in REG[:2])==unpack_from("<II",source,offset)
    return bytes(expected)


def verify(image):
    result={}
    for entry in (LEAF,FORWARD,REVERSE):
        digest=sha256()
        for n in range(96):
            src=bytes(((i*37+n*101)^(i>>1)^(n<<5))&255 for i in range(196))
            dst=bytes(((i*73+n*89)^83)&255 for i in range(196))
            a=SOURCE+4+(2*(n%4) if entry==LEAF else 4*(n%4))
            b=TARGET+8+(2*((n//4)%2) if entry==LEAF else 4*((n//4)%4))
            moves=((0,0,36),) if entry==LEAF else (FIELDS if entry==FORWARD else tuple(
                (b,a,n) for a,b,n in FIELDS))
            digest.update(native(image,entry,src,dst,a,b,0x7abc1200+n,moves))
        result[hex(entry)]={"native_returns":96,"output_sha256":digest.hexdigest()}
    return {"image_sha256":SHA,"routines":result}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check stock CC record-transfer ownership and original matrix-call context."""
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, COPY, FORWARD, LEAF, REVERSE, SHA, stock

BASELINE="e888e0ba2c6518e03c553de5609eacd8c0721d2c"
ROWS={LEAF:64,FORWARD:224,REVERSE:228}
EDGES=(
    (0x63ae8c36,0x63ae8b02,LEAF,"bl"),
    (0x63ae8f84,0x63ae8c68,LEAF,"bl"),
    (0x63ae8f8c,0x63ae8c68,LEAF,"bl"),
    (0x63aea530,0x63aea4a6,FORWARD,"bl"),
    (0x63aea4c4,0x63aea4a6,REVERSE,"bl"),
    (0x63aea4cc,0x63aea4a6,REVERSE,"bl"),
    (0x63aea4e4,0x63aea4a6,REVERSE,"bl"),
    (0x63aea4f2,0x63aea4a6,0x63ae8c68,"bl"),
    (0x63d9235c,FORWARD,LEAF,"bl"),
    (0x63d9243c,REVERSE,LEAF,"bl"),
    (0x63d923dc,FORWARD,COPY,"blx"),
    (0x63d923ec,FORWARD,COPY,"blx"),
    (0x63d924b8,REVERSE,COPY,"blx"),
    (0x63d924c8,REVERSE,COPY,"blx"),
)


def main():
    path,index,*ledgers=sys.argv[1:]
    image=stock(path)
    db=sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True)
    signals=avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58_144
    owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
    for va,size in ROWS.items():
        assert owners.get(va,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
            (size,"code","prologue")]
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,caller,target,kind in EDGES:
        assert db.execute("select kind from call_edge where site_va=? and caller_va=? and callee_va=?",
                          (site,caller,target)).fetchall()==[(kind,)]
        ins,=d.disasm(image[site-BASE:site-BASE+4],site)
        assert (ins.mnemonic,int(ins.op_str[1:],0))==(kind,target)

    terms="|".join(item for va in ROWS for item in (f"{va:08x}",str(va)))
    exact=re.compile("|".join(fr"(?<![0-9a-f])(?:0x)?{va:08x}(?![0-9a-f])|(?<![0-9]){va}(?![0-9])"
                              for va in ROWS),re.I)
    prior=subprocess.run(["git","grep","-inE",terms,BASELINE,"--","docs/evidence","docs/avcam-map"],
                         capture_output=True,text=True)
    assert prior.returncode in (0,1),prior.stderr
    assert all(not exact.search(line.split(":",3)[3]) for line in prior.stdout.splitlines())
    for path in ledgers:
        assert not exact.search(Path(path).read_text()),path
    print(json.dumps(dict(image_sha256=SHA,denominator=58144,shard="9R",
        rows={hex(va):size for va,size in ROWS.items()},baseline=BASELINE,
        verified_edges=[[hex(site),hex(caller),hex(target),kind] for site,caller,target,kind in EDGES],
        optional_ledgers=len(ledgers)),indent=2))


if __name__=="__main__":
    main()
```

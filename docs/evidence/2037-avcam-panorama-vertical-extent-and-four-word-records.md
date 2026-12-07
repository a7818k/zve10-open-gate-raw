# E2037 — Panorama vertical extent and four-word records

The packaged ILCE-6400 v2.00 ORIL comprises 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Exact S9R entry | Indexed bytes | Original BL sites |
| --- | ---: | --- |
| `0x63d283b6` | 56 | `0x63d284c6` from `0x63d283ee` |
| `0x63d289ae` | 150 | `0x63d28a5a` from `0x63d28a44`, `0x63d28fb6` from `0x63d28f96` |

## Inclusive compaction of 16-byte records

The original panorama caller at `0x63d284c6` passes a descriptor and two range endpoints. Descriptor +0 is an unsigned count, +8 is the array pointer, and r1/r2 are unsigned first and last indices. A null pointer, first greater than last, or last at least count gives a native no-op return retaining the descriptor pointer in r0.

Otherwise, for each i from zero through `last-first`, copy all four words of original element `first+i` into element i, in increasing order. The stock LDM/STM loop performs the data transfer itself. It then stores `last-first+1` into descriptor +0. r0 retains the first word of the last copied source element. The tail after the destination prefix stays unchanged. A zero start uses identical source and destination addresses for each element. The 6- and 72-byte routines separately verified in the prior compaction packet are different entries and call an ARM copy helper.

The contract uses word-aligned, distinct private descriptor and array storage, with every originally counted record readable and writable and no address arithmetic wrap. The verifier checks ordered stores, full neighboring byte preservation, native returns, unchanged callee-saved registers and restored SP. Counts 0 through 5, endpoints 0 through 5, two high-bit endpoint values and a null/non-null array distinguish the branches and source progression.

## Rounded vertical extent

The original method reads pointers at object +4 and +8. If either is null, it returns all ones and leaves the result unmodified. Otherwise metadata +6 holds the u16 row count and metadata +0xa the u16 base height. The descriptor +0xc points to 12-byte rows. Only the binary32 vertical position at row+4 contributes to extent.

For each vertical coordinate, widen binary32 to binary64, add 0.5 for nonnegative values or subtract 0.5 for negative values, and truncate toward zero to a signed integer. This rounds halfway cases away from zero. Define lo as the minimum of zero and all rounded coordinates, and hi as the maximum of zero and all rounded coordinates. The original returns `-lo` in r0 and stores `base_height + hi − lo` as a word at object+0x10. An empty row table yields origin zero and unchanged magnitude of base height. The local admission uses aligned disjoint records, finite ordinary positions, representable signed rounding and intermediate arithmetic, and enough readable row storage. It does not assign a physical panorama size or output image layout.

The oracle exercises both null-pointer routes, positive and negative fractions on either side of the half threshold, exact ties, both single-sided and mixed input, empty rows, and height endpoints zero and 65,535. The original callee chain runs through native return and the verifier checks the one result store and preserved neighboring bytes.

## Reproduction and attribution

Copy both scripts under `PACKET`. From the repository root, provide the corrected SQLite index and two stock extractions. Use Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The twin receipts match SHA-256 `0af1631cf5bbe5bec93676ec72ded6a7694c6d34f201905822ef1d374a79f570`. Each contains 912 native returns, with 35 of 768 compaction calls storing an updated count and 36 of 144 extent calls updating the output word. The exact entries and original BLs were verified at merged baseline `14eada64` and PR #452 head `a2c3c52c`. They have no prior address ledger entries or evidence references at those revisions. Both support SPEC_READY for the local contracts above. The scripts have no dependency on pending records.

### verify.py

```python
"""Replay stock panorama range compaction and rounded vertical extent."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack, pack_into, unpack
import json
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
COPY16,EXTENT=0x63d283b6,0x63d289ae
RANGES={COPY16:((COPY16,0x63d283ee),),
        EXTENT:((EXTENT,0x63d28a44),(0x63d2872e,0x63d28732),
                (0x63d28736,0x63d2873a),(0x63d28804,0x63d28814))}
OBJ,META,DESC,ROWS,STACK,RET=(0x1e200000+i*4096 for i in range(6))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]


def stock(path):
    blob=Path(path).read_bytes()
    assert __debug__ and len(blob)==16_674_456 and sha256(blob).hexdigest()==SHA
    return blob


def replay(blob,entry,args,records,writes,result):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {lo&~4095 for lo,_ in RANGES[entry]}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,blob[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page,data in records.items():
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page in (OBJ,ROWS) else 0))
        vm.mem_write(page,data)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,args[i] if i<len(args) else 0x67410000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    actual=[]
    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in RANGES[entry]),hex(pc)
    def memory(cpu,kind,a,n,v,_):
        if SP-64<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert any(p<=a<a+n<=p+len(data) for p,data in records.items()),(hex(a),n)
        else:
            actual.append((a,n,v&((1<<(n*8))-1)))
            assert actual[-1]==writes[len(actual)-1], (hex(entry),args,actual[-1],writes[len(actual)-1])
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=4000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:]]==[0x67410000+i for i in range(4,12)]
    assert vm.reg_read(REG[0])==result&0xffffffff
    assert actual==writes
    for page,before in records.items():
        after=bytearray(before)
        for a,n,v in writes:
            if page<=a<a+n<=page+len(after):
                after[a-page:a-page+n]=v.to_bytes(n,"little")
        assert vm.mem_read(page,len(after))==after
    return [entry,args,result,actual]


def copy16(blob,count,first,last,live):
    rows=bytes((i*11+i//16*43+23)&255 for i in range(128))
    writes=[]
    result=OBJ
    if live and first<=last<count:
        n=last-first+1
        selected=[unpack("<4I",rows[16*i:16*(i+1)]) for i in range(first,last+1)]
        writes=[(ROWS+16*i+4*j,4,w) for i,row in enumerate(selected) for j,w in enumerate(row)]
        writes.append((OBJ,4,n))
        result=selected[-1][0]
    return replay(blob,COPY16,[OBJ,first,last],
                  {OBJ:pack("<III",count,0x81622448,ROWS if live else 0)+b"\xcd"*32,ROWS:rows},writes,result)


def round_extent(blob,height,coords,have_meta,have_desc):
    obj=bytearray(b"\xcd"*48)
    pack_into("<II",obj,4,META if have_meta else 0,DESC if have_desc else 0)
    meta=bytearray(b"\xcd"*24)
    pack_into("<HxxH",meta,6,len(coords),height)
    desc=bytearray(b"\xcd"*24)
    pack_into("<I",desc,12,ROWS)
    ys=[unpack("<f",pack("<f",y))[0] for y in coords]
    rows=b"".join(pack("<IfI",0xf758ad32,y,0x55791123) for y in ys)+b"\xcd"*16
    writes=[]
    origin=-1
    if have_meta and have_desc:
        rounded=[int(y+(0.5 if y>=0 else -0.5)) for y in ys]
        lo=min([0,*rounded])
        hi=max([0,*rounded])
        origin=-lo
        writes=[(OBJ+16,4,height+hi-lo)]
    return replay(blob,EXTENT,[OBJ],{OBJ:bytes(obj),META:bytes(meta),DESC:bytes(desc),ROWS:rows},writes,origin)


def main(blob):
    copies=[copy16(blob,count,first,last,live)
            for count,first,last,live in product(range(6),(0,1,2,3,4,5,0x80000000,0xffffffff),
                                                (0,1,2,3,4,5,0x80000000,0xffffffff),(False,True))]
    heights=(0,1,257,65535)
    offsets=((),(0,),(-0.49,0.49),(-0.5,0.5),(-1.5,-2.5),(1.5,2.5),
             (2.4,-3.6,1),(-257.5,416.5,-50.1),(65535.5,-65536.5))
    extents=[round_extent(blob,h,ys,m,d)
             for h,ys,m,d in product(heights,offsets,(False,True),(False,True))]
    print(json.dumps({"image_sha256":SHA,"copies16":len(copies),
                      "accepted_copies16":sum(bool(r[-1]) for r in copies),
                      "extent_cases":len(extents),"extent_updates":sum(bool(r[-1]) for r in extents),
                      "case_sha256":sha256(json.dumps(copies+extents).encode()).hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check exact panorama entries, original edges and prior ledger exclusions."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, COPY16, EXTENT, SHA, stock

ENTRIES={COPY16:(56,((0x63d284c6,0x63d283ee),)),
         EXTENT:(150,((0x63d28a5a,0x63d28a44),(0x63d28fb6,0x63d28f96)))}


def verify(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(a):
        op=next(decoder.disasm(image[a-BASE:a-BASE+4],a))
        return op.mnemonic,op.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for entry,(size,edges) in ENTRIES.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (size,"code","prologue")]
            assert tuple(db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? ORDER BY site_va",(entry,)))==edges
            for site,_ in edges:
                assert insn(site)==("bl",f"#{entry:#x}")
        for site,target in ((0x63d289c6,0x63d2872e),(0x63d289ce,0x63d28736),(0x63d289e2,0x63d2880e)):
            assert insn(site)==("bl",f"#{target:#x}")
        assert insn(0x63d283c2)==("bhi","#0x63d283ec")
        assert insn(0x63d283c8)==("bhs","#0x63d283ec")
    for ref in refs:
        for entry in ENTRIES:
            result=subprocess.run(["git","grep","-il",f"{entry:x}",ref,"--","docs"],capture_output=True)
            assert result.returncode==1,result.stdout
    return {"entries":[hex(a) for a in ENTRIES],"shard":"9R","refs":refs}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```

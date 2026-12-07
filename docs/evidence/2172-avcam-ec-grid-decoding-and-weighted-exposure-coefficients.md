# E2172 — EC grid decoding, weighted mean and coefficient blend

The original 932-byte EC coefficient caller at `0x63bc7cf4` uses the ordered interpolation reported in E2168 at BL `0x63bc803c`. It also reaches three distinct S9R routines for a fixed numerical grid and subsequent scalar calculations. The caller executes the grid reader at `0x63bc7d2a`, with destinations at SP+0x124 and SP+0x28. It passes that first destination and the byte weights at SP+0x220 to the weighted reducer at `0x63bc7d8e` or `0x63bc7dbe`. At one original blend site, `0x63bc7dea`, the inputs include the reducer result and a separate word reconstructed from original record bytes +0x1c through +0x1f. A later blend site at `0x63bc8052` supplies a denominator of 256. These caller observations are static. Replay uses private records at the three numerical entries and observes their native returns.

| Exact entry | Indexed bytes | Scope and proposed grade |
| --- | ---: | --- |
| `0x63dbf892` | 122 | Complete fixed-grid decoding and two-bank output, SPEC_READY |
| `0x63dbfbb6` | 70 | Original 63-cell weighted mean for a positive total weight, DECOMPILED |
| `0x63dbfb8a` | 44 | Original unsigned weighted blend for positive d, DECOMPILED |

## Fixed grid

The original traverses seven rows of nine cells, using 90 source bytes per row and ten bytes per cell. For cell i it loads the four little-endian bytes beginning at source `+0x44 + 10 × i` in order 1, 0, 2, 3 relative to the word. It writes the reconstructed word to the first destination at `4 × i`, reads those same four bytes again, and writes the same word to the second destination at `4 × i`. The original returns the source pointer. The fixtures include disjoint aligned output banks and both destination addresses equal, with the source separate in every case. The verifier checks all 504 byte reads, all 126 word stores and both full private destination pages per call.

## Weighted mean and blend

The mean reads 63 words from the first numerical bank and 63 unsigned byte weights from the other fixture pointer, in alternating cell order. For weights with a positive sum, it returns `floor(low32(sum(cell[i] × weight[i])) / sum(weight))`. The original tail reaches helper `0x63db832e`; that helper calls the stock unsigned divider. The verifier checks both child arguments, the wrapped dot product and the final r0. The fixtures distinguish one-cell weighting, multiple sparse positions, different lane weights, unsigned endpoints and word wrap. An all-zero weight vector is outside replay.

For blend, let a and b be unsigned words and let w and d be unsigned weight and denominator. For the tested positive d, the original clamps w down to d, forms the widened numerator `a × (d−w) + b × w`, and returns `floor(numerator/d)` through the original 64-bit division routine. The verifier checks both numerator words, divisor pair and return pair. Varying weights exercises the two endpoints, interior truncation and the clamp above the denominator. The tested positive denominators are 2, 3, 255, 256, 257 and 4096. The zero branch is outside replay.

Only those three exact starts receive new credit. The exact index origins, caller edges and prior credit are checked against `32238b37` and `16de20fb`. The private fixtures establish local record arithmetic. Physical units and upstream calibration construction remain unknown.

## Reproduction

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected first-party SQLite index. Both ILCE-6400 v2.00 ORIL extractions are 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the scripts together and run from the repository root with assertions enabled.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Each extraction completes 1,439 native calls, comprising 10 grid decodes, 25 weighted means and 1,404 blends. The matching receipt SHA-256 is `efcdce52594361df1d1d92964a46e7a10771a749ccc05f5efb27325617a6ecaa`. The fixture and outcome transcript hashes to `74a16f78ac4d5cd552f6703392c6d4d389f72de0a823b0e4a2b5765a18743919`.

### verify.py

```python
"""Verify three original local EC grid arithmetic routines."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
UNPACK,MEAN,BLEND=0x63dbf892,0x63dbfbb6,0x63dbfb8a
DIV32,DIV64,FINISH=0x635d9b28,0x63ac4100,0x63db832e
STACK,A,B,C,RETURN=(0x1c000000+4096*i for i in range(5))
SP=STACK+0x800
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
MASK=(1<<32)-1
CODE={UNPACK:((UNPACK,0x63dbf90c),),MEAN:((MEAN,0x63dbfbfc),(FINISH,0x63db833e),(DIV32,0x635d9d7a)),
      BLEND:((BLEND,0x63dbfbb6),(DIV64,0x63ac412c),(0x63ac4160,0x63ac4194),
             (0x63ac4510,0x63ac45cc),(DIV32,0x635d9da0))}


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def replay(image,entry,fixture):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=CODE[entry]
    for page in sorted({p for lo,hi in ranges for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\x71"*4096)
    vm.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    reads,writes,expected_edges=[],[],[]
    expected_buffers={}
    if entry==UNPACK:
        cells,alias=fixture
        source=bytearray(b"\x83"*0x2cc)
        for i,cell in enumerate(cells):
            off=0x44+10*i
            source[off:off+4]=pack("<I",cell)
            reads.extend((A+off+j,1) for j in (1,0,2,3,1,0,2,3))
            writes.extend(((B+4*i,4,cell),((B if alias else C)+4*i,4,cell)))
        for p,perms in ((A,u.UC_PROT_READ),(B,u.UC_PROT_READ|u.UC_PROT_WRITE),
                        (C,u.UC_PROT_READ|u.UC_PROT_WRITE)):
            vm.mem_map(p,4096,perms)
        vm.mem_write(A,bytes(source))
        for p in (B,C):
            vm.mem_write(p,b"\xb7"*4096)
        expected_buffers[A]=bytes(source)+bytes(4096-len(source))
        output=pack("<63I",*cells)
        expected_buffers[B]=output+b"\xb7"*(4096-len(output))
        expected_buffers[C]=b"\xb7"*4096 if alias else expected_buffers[B]
        args=(A,B,B if alias else C)
        expected=(A,)
    elif entry==MEAN:
        cells,weights=fixture
        for p,content in ((A,pack("<63I",*cells)),(B,bytes(weights))):
            vm.mem_map(p,4096,u.UC_PROT_READ)
            vm.mem_write(p,content)
        for i in range(63):
            reads.extend(((A+4*i,4),(B+i,1)))
        total=sum(weights)
        weighted=sum(x*w for x,w in zip(cells,weights,strict=True))&MASK
        assert total>0
        expected_edges=[(FINISH,weighted,total),(DIV32,weighted,total)]
        expected=(weighted//total,)
        args=(A,B)
    else:
        a,b,w,d=fixture
        assert 0<d<=65535
        w=min(w,d)
        numerator=a*(d-w)+b*w
        quotient=numerator//d
        expected=(quotient&MASK,quotient>>32)
        expected_edges=[(DIV64,numerator&MASK,numerator>>32,d,0)]
        args=fixture
    seeded=(*args,*[0x52ac0000+i for i in range(len(args),13)])
    for reg,value in zip(REG,seeded,strict=True):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    observed_reads,observed_writes,edges=[],[],[]
    trace_entry={UNPACK:{},MEAN:{FINISH:2,DIV32:2},BLEND:{DIV64:4}}[entry]

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in ranges),hex(pc)
        if pc in trace_entry:
            edges.append((pc,*(cpu.reg_read(reg) for reg in REG[:trace_entry[pc]])))

    def memory(cpu,kind,addr,n,value,_):
        if SP-160<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert (addr,n) in reads,(hex(entry),hex(addr),n)
            observed_reads.append((addr,n))
        else:
            assert kind==u.UC_MEM_WRITE and (addr,n) in [(p,w) for p,w,_ in writes],hex(addr)
            observed_writes.append((addr,n,value&MASK))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RETURN,count=10000)
    got=tuple(vm.reg_read(reg) for reg in REG[:len(expected)])
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and got==expected,(hex(entry),fixture,got,expected)
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(vm.reg_read(reg) for reg in REG[4:12])==seeded[4:12]
    assert (observed_reads,observed_writes,edges)==(reads,writes,expected_edges),(hex(entry),edges,expected_edges)
    assert vm.mem_read(SP-192,32)==vm.mem_read(SP,32)==b"\x71"*32
    for addr,value in expected_buffers.items():
        assert vm.mem_read(addr,len(value))==value
    return got,observed_reads,observed_writes,edges


def main(image):
    cells=(tuple(7+13*i for i in range(63)),tuple((i*0x01030507+0x1324)&MASK for i in range(63)),
           tuple((0xfedcba98-i*0x01020104)&MASK for i in range(63)),(512,)*63,(0,)*63)
    weights=((1,)*63,(255,)*63,tuple(i%7 for i in range(63)),tuple(1 if i in (0,31,62) else 0 for i in range(63)),
             tuple(255 if i==62 else 0 for i in range(63)))
    sources={
        UNPACK:product(cells,(False,True)),
        MEAN:product(cells,weights),
        BLEND:((a,b,w,d) for a,b,d in product((0,1,4095,65535,0x7ffffffe,0xffffffff),
                                   (0,1,4097,65535,0x80000001,0xfffffffe),(2,3,255,256,257,4096))
               for w in sorted({0,1,d//2,d-1,d,d+1,65535})),
    }
    digest=sha256()
    counts={}
    for entry,fixtures in sources.items():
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
"""Verify three exact S9R entries in the original EC grid arithmetic lineage."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, BLEND, DIV64, FINISH, MEAN, SHA, UNPACK, stock

OWNER=0x63bc7cf4
ROWS={
    UNPACK:(122,((0x63bc6f84,0x63bc6e78),(0x63bc7d2a,OWNER))),
    MEAN:(70,((0x63bc7d8e,OWNER),(0x63bc7dbe,OWNER))),
    BLEND:(44,tuple((site,OWNER) for site in (0x63bc7dea,0x63bc7f5c,0x63bc7faa,0x63bc8052))),
}


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    for va,(_,calls) in ROWS.items():
        for site,_ in calls:
            assert op(site)==("bl",f"#{va:#x}")
    for pc,want in {
        0x63bc7d26:("add","r1, sp, #0x124"),0x63bc7d28:("add","r2, sp, #0x28"),
        0x63bc7d8a:("add","r0, sp, #0x124"),0x63bc7d8c:("add","r1, sp, #0x220"),
        0x63bc7dae:("orr.w","r8, r3, r8, lsl #8"),0x63bc7daa:("ldrb","r3, [r7, #0x1c]"),
        0x63bc7de8:("mov","r0, r8"),0x63bc804e:("mov.w","r3, #0x100"),
        0x63bc803c:("bl","#0x63db5ae6"),0x63dbfbf8:("b.w",f"#{FINISH:#x}"),
        0x63dbfbb0:("bl",f"#{DIV64:#x}"),
    }.items():
        assert op(pc)==want,(hex(pc),op(pc),want)

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert db.execute("SELECT size FROM function WHERE va=?",(OWNER,)).fetchall()==[(932,)]
        for va,(size,calls) in ROWS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(a,b,"bl") for a,b in calls]

    pattern="(^|[^0-9a-f])(0x)?("+"|".join(f"{va:x}" for va in ROWS)+")([^0-9a-f]|$)"
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            buf=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,buf.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in ROWS
        found=subprocess.run(["git","grep","-ilE",pattern,ref,"--","docs/evidence","docs/map/sources",
                              "docs/avcam-map/shards"],text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout and not found.stderr,(ref,found)
    return {"image_sha256":SHA,"domain":"9R","ec_grid_owner":hex(OWNER),
            "rows":{hex(va):[size,[[hex(a),hex(b)] for a,b in calls]] for va,(size,calls) in ROWS.items()},
            "prior_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["32238b37","16de20fb"]),indent=2))
```

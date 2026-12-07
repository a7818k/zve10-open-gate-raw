# E2178 — Complete FC MakerNote field serialization

[E1847](1847-avcam-fc-makernote-byte-packing.md) located two FC MakerNote writers using interior windows. Both now run from their indexed prologues through their original returns. In each case r0 takes a writable destination record disjoint from the source table. The original local lookup selects eight-byte records by constant index. The short writer makes five lookups and the long writer makes thirteen. The membership verifier checks the original calls, the FC MakerNote source label in both parents, and the earlier LOCATED credit for each entry.

| Original S9R entry | Indexed size | Full-return contract |
| --- | ---: | --- |
| `0x63d9fdf8` | 320 bytes | Builds destination flag byte +0xe2 from slot 0x35, retaining bit 7. Stores the halfwords from slots 0x52, 0x53, 0x36 and 0x37 as four little-endian output groups at +0xd2, +0xda, +0x173 and +0x17b. |
| `0x63d9ff38` | 720 bytes | Writes eight groups of four halfwords at +0xe3 through +0x122, then emits flag, byte and halfword fields through +0x13b. |

For the long writer the first eight slots, in order, are 0x60, 0x52, 0x62, 0x63, 0x64, 0x65, 0x69 and 0x6a. Slots 0x6b and 0x6c supply the six low bits of +0x123 and nine individual bytes at +0x124 through +0x12c. Slot 0x58 supplies the five low bits of +0x12d and two output bytes at +0x138. Slot 0x59 supplies four halfwords at +0x12e. Slot 0x5a supplies the low byte from offsets 0 and 2, then a complete halfword from offset 4 at +0x13a. The high two bits of +0x123 and high three bits of +0x12d retain their original destination values. Both routines restore SP and r4–r11; r0 contains the address returned by the last lookup. The physical units of these fields remain unknown.

Both images exercised the packaged table and deterministic private table copies. For each selected slot, each of its 64 bits was independently set against zeros and cleared against ones. Thirty-two seeded table and destination combinations also checked interactions between fields. The replay compares every ordered source read and byte store against an independent layout oracle, checks intermediate writes to shared destination bytes, and compares the full destination, both canaries and the preserved source table. The verifier permits the two serializer bodies and the ordinary in-range local lookup. E1847's other entries keep their previous grades.

## Reproduction

Use Python, Capstone 5.0.7, Unicorn 2.1.4 and the corrected 58,144-row SQLite index. Both independent ILCE-6400 2.00 extractions contain the 16,674,456-byte ORIL image at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Place both scripts together and run from the repository root.

```sh
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 75337506 fc8fa8cc
PYTHONPATH=. python "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 75337506 fc8fa8cc
```

Per image the shorter routine completed 673 returns and 26,247 byte stores. The longer completed 1,697 returns and 162,912 byte stores. The identical receipt SHA-256 is `76aa5443e4bd85a715347a1ffdc9a89cc0f466015d89a45355b3294dd048cd08`. Both entries advance from LOCATED to SPEC_READY for local serialization.

### verify.py

```python
"""Verify both local MakerNote serializers from their first instruction to return."""
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import unpack_from
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
SHORT,LONG,LOOKUP=0x63d9fdf8,0x63d9ff38,0x63b1ace4
TABLE,LITERAL=0x6416ddb8,0x63b1acf8
SIZE=0x184
STACK,DEST,RET=0x11000000,0x11001100,0x11002000
SP=STACK+0x800
REG=tuple(getattr(arm,f'UC_ARM_REG_R{k}') for k in range(13))
SHORT_ARRAYS=((0x52,0xd2),(0x53,0xda),(0x36,0x173),(0x37,0x17b))
LONG_ARRAYS=tuple(zip((0x60,0x52,0x62,0x63,0x64,0x65,0x69,0x6a),range(0xe3,0x123,8),strict=True))
LOOKUPS={SHORT:(0x35,*(i for i,_ in SHORT_ARRAYS)),LONG:(*(i for i,_ in LONG_ARRAYS),0x6b,0x6c,0x58,0x59,0x5a)}
TABLE_BYTES=129*8

def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert 0x63b1acee+unpack_from('<I',image,LITERAL-BASE)[0]==TABLE
    return image

def oracle(entry,table,initial):
    dest=bytearray(initial)
    writes=[]
    reads=[]
    def read(slot,offset,width=1):
        pos=slot*8+offset
        reads.append((TABLE+pos,width))
        return int.from_bytes(table[pos:pos+width],'little')
    def put(offset,value):
        dest[offset]=value&255
        writes.append((offset,dest[offset]))
    def field(offset,start,width,value):
        mask=((1<<width)-1)<<start
        put(offset,(dest[offset]&~mask)|((value<<start)&mask))
    def four(slot,at):
        for k in range(4):
            value=read(slot,k*2,2)
            put(at+k*2,value)
            put(at+k*2+1,value>>8)
    if entry==SHORT:
        for target_bit,(offset,source_bit) in enumerate(((0,4),(0,0),(1,4),(1,0),(2,4),(2,0),(3,0))):
            field(0xe2,target_bit,1,read(0x35,offset)>>source_bit)
        for slot,at in SHORT_ARRAYS:
            four(slot,at)
    else:
        for slot,at in LONG_ARRAYS:
            four(slot,at)
        for bit,idx in enumerate((0,1,2,7)):
            field(0x123,bit,1,read(0x6b,idx))
        for i in range(4):
            put(0x124+i,read(0x6b,3+i))
        for i in range(5):
            put(0x128+i,read(0x6c,i))
        for bit,i in ((4,5),(5,6)):
            field(0x123,bit,1,read(0x6c,i))
        field(0x12d,0,1,read(0x58,0,4))
        field(0x12d,1,1,read(0x58,2,2))
        field(0x12d,2,3,read(0x58,4,4))
        h=read(0x58,6,2)
        put(0x138,h)
        put(0x139,h>>8)
        four(0x59,0x12e)
        put(0x136,read(0x5a,0,4))
        put(0x137,read(0x5a,2,2))
        h=read(0x5a,4,2)
        put(0x13a,h)
        put(0x13b,h>>8)
    return bytes(dest),writes,reads

class Native:
    def __init__(self,image):
        self.vm=v=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
        pages={x&~4095 for x in (SHORT,LONG,0x63da0206,LOOKUP,TABLE,TABLE+TABLE_BYTES-1)}
        for p in pages:
            v.mem_map(p,4096,1 if TABLE&~4095<=p<=(TABLE+TABLE_BYTES-1)&~4095 else 5)
            v.mem_write(p,image[p-BASE:p-BASE+4096])
        for page,permission in ((STACK,3),(DEST&~4095,3),(RET,5)):
            v.mem_map(page,4096,permission)
        v.hook_add(uc.UC_HOOK_CODE,self.instruction)
        v.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.memory)

    def instruction(self,v,pc,n,_):
        end=LONG if self.entry==SHORT else 0x63da0208
        assert self.entry<=pc<pc+n<=end or LOOKUP<=pc<pc+n<=0x63b1acf2,hex(pc)
        if pc==LOOKUP:
            self.slots.append(v.reg_read(REG[0]))
        if pc==0x63b1acf0:
            self.pointers.append(v.reg_read(REG[0]))

    def memory(self,v,access,addr,n,val,_):
        if SP-8<=addr<addr+n<=SP:
            return
        if access==uc.UC_MEM_WRITE:
            assert DEST<=addr<DEST+SIZE and n==1
            self.writes.append((addr-DEST,val&255))
        elif TABLE<=addr<addr+n<=TABLE+TABLE_BYTES:
            self.reads.append((addr,n))
        elif DEST<=addr<addr+n<=DEST+SIZE:
            self.dest_reads.append((addr-DEST,n))
        else:
            assert (addr,n)==(LITERAL,4)

    def run(self,entry,table,initial):
        v=self.vm
        self.entry=entry
        v.mem_write(TABLE,table)
        v.mem_write(DEST-8,b'abcdefgh'+initial+b'ABCDEFGH')
        for i,r in enumerate(REG[4:12]):
            v.reg_write(r,0x55110000+i)
        for reg,val in ((REG[0],DEST),(arm.UC_ARM_REG_SP,SP),(arm.UC_ARM_REG_LR,RET|1)):
            v.reg_write(reg,val)
        self.slots,self.pointers,self.reads,self.writes,self.dest_reads=[],[],[],[],[]
        v.emu_start(entry|1,RET,count=650)
        output,writes,reads=oracle(entry,table,initial)
        assert self.slots==list(LOOKUPS[entry]) and self.pointers==[TABLE+8*i for i in self.slots]
        assert self.reads==reads and self.writes==writes
        assert self.dest_reads==([(0xe2,1)] if entry==SHORT else [(0x123,1),(0x123,1),(0x12d,1)])
        assert bytes(v.mem_read(DEST-8,SIZE+16))==b'abcdefgh'+output+b'ABCDEFGH'
        assert bytes(v.mem_read(TABLE,TABLE_BYTES))==table
        assert v.reg_read(arm.UC_ARM_REG_PC)==RET and v.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [v.reg_read(r) for r in REG[4:12]]==[0x55110000+i for i in range(8)]
        assert v.reg_read(REG[0])==self.pointers[-1]
        return output,len(writes),len(reads)

def run(path):
    image=stock(path)
    n=Native(image)
    rng=Random(18472178)
    rows=[]
    for entry in (SHORT,LONG):
        totals=[0,0,0]
        digest=sha256()
        def exercise(table,dest):
            out,w,r=n.run(entry,table,dest)
            digest.update(out)
            for i,val in enumerate((1,w,r)):
                totals[i]+=val
        exercise(image[TABLE-BASE:TABLE-BASE+TABLE_BYTES],bytes([0x5a])*SIZE)
        for j in range(32):
            exercise(rng.randbytes(TABLE_BYTES),bytes((x*11+j*17)%256 for x in range(SIZE)))
        for base in (0x00,0xff):
            for slot in LOOKUPS[entry]:
                for bit in range(64):
                    table=bytearray([base])*TABLE_BYTES
                    table[slot*8+bit//8]^=1<<(bit%8)
                    exercise(bytes(table),bytes([0xa5 if base==0 else 0x5a])*SIZE)
        rows.append(dict(entry=hex(entry),returns=totals[0],byte_stores=totals[1],record_reads=totals[2],output_sha256=digest.hexdigest()))
    print(json.dumps(dict(image_sha256=SHA,serializers=rows),sort_keys=True))

if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    run(*sys.argv[1:])
```

### membership.py

```python
"""Prove index rows, E1847 grades and the original MakerNote-family references."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess as sp
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHORT, LONG, LOOKUP, SHA, stock

SIZES={SHORT:320,LONG:720}
INCOMING={SHORT:((0x63b09476,0x63b093d0),(0x63b0955a,0x63b094b4)),LONG:((0x63b0947c,0x63b093d0),(0x63b09560,0x63b094b4))}
LABEL=0x63f7010f
RECORD='docs/evidence/1847-avcam-fc-makernote-byte-packing.md'

def main(path,index,*refs):
    image=stock(path)
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        return next(cs.disasm(image[pc-BASE:pc-BASE+4],pc))
    label=b'FC/Alg/fc_alg_exif_makernote.cpp\0'
    assert image[LABEL-BASE:LABEL-BASE+len(label)]==label
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size in SIZES.items():
            assert owners.get(va,'9R')=='9R'
            assert db.execute('select size,region,origins from function where va=?',(va,)).fetchall()==[(size,'code','prologue')]
            assert db.execute('select site_va,caller_va from call_edge where callee_va=? order by site_va',(va,)).fetchall()==list(INCOMING[va])
            for site,_ in INCOMING[va]:
                assert (op(site).mnemonic,op(site).op_str)==('bl',f'#{va:#x}')
            body=list(cs.disasm(image[va-BASE:va-BASE+size],va))
            assert body[-1].address+body[-1].size==va+size
            assert body[-1].mnemonic=='pop' and body[-1].op_str=='{r4, pc}'
            calls=[ins for ins in body if ins.mnemonic=='bl']
            assert len(calls)==(5 if va==SHORT else 13)
            assert all(i.op_str==f'#{LOOKUP:#x}' for i in calls)
        for parent,load,add in ((0x63b093d0,0x63b093dc,0x63b093e4),(0x63b094b4,0x63b094c0,0x63b094c8)):
            assert op(load).mnemonic=='ldr' and op(load).op_str.startswith('r1, [pc, #')
            literal=((load+4)&~3)+int(op(load).op_str.split('#')[1].rstrip(']'),0)
            assert (op(add).mnemonic,op(add).op_str)==('add','r1, pc')
            assert (unpack_from('<I',image,literal-BASE)[0]+add+4)&0xffffffff==LABEL
            assert db.execute('select site_va from string_ref where function_va=? and string_va=?',(parent,LABEL)).fetchall()==[(add,)]
    refs=refs or ('75337506','fc8fa8cc')
    for ref in refs:
        paths=sp.check_output(['git','grep','-il','-E','63d9fdf8|63d9ff38',ref,'--','docs/evidence','docs/avcam-map'],text=True).splitlines()
        assert paths==[f'{ref}:{RECORD}']
        evidence=sp.check_output(['git','show',f'{ref}:{RECORD}'],text=True)
        for va,size in SIZES.items():
            rows=[r for r in evidence.splitlines() if r.startswith(f'| `{va:#x}` | {size} |')]
            assert len(rows)==1 and rows[0].endswith('| LOCATED |')
    print(json.dumps(dict(sha256=SHA,shard='S9R',previous='E1847 LOCATED',sizes=SIZES,refs=refs)))

if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    main(*sys.argv[1:])
```

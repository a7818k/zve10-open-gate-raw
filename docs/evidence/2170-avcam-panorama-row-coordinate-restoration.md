# E2170 — Straight-seam row endpoint construction and restoration

The packaged first method slot at `0x644fdeb8` contains the Thumb pointer `0x63d29027`. Its table header points to type information naming `MapBasedStraightSeam`. The corrected image-index row starts at `0x63d29026`, spans 444 bytes and belongs to S9R. The index records no direct incoming BL to this method. E2042, E2048, E2069, E2071 and E2080 previously cite it as a caller or adjacent range boundary. The verified table pointer and new local arithmetic justify one UNMAPPED → LOCATED proposal for this separate entry.

Each prepared row is 12 bytes. Its binary32 coordinate is at +4 and its unsigned halfword endpoints are at +8 and +0xa. Both loops call the original accessor twice for each row, in ascending order. They convert the coordinate to binary64, add exactly 0.5 and truncate toward zero to an integer q. The original narrows q to a halfword before endpoint arithmetic, and only the low 16 bits are stored. This is biased truncation for negative coordinates as well, as distinct from rounding ties away from zero.

- The original construction loop at `0x63d290ec` stores the lower halfword as `q + margin` and the upper halfword as `q + height − 1 − margin`. The loop reads margin at +4 through the pointer at object +0xc. The height register is staged according to the preceding original halfword accessor. Construction finishes at `0x63d29138`.
- The original restoration loop at `0x63d29174` reads the current halfword endpoints and subtracts q from both. It uses the exact 0.5 value initialized in the earlier loop, staged independently here. The restoration fixtures use endpoints adjusted after construction so that restoration must preserve those changes. This window finishes at `0x63d291b4`.

The fixtures use one to five rows, positive record dimensions, and representable ordered final endpoints. They include fractional and negative origins that distinguish the rounding rule. Each native window checks original accessor indices and all halfword store PCs, widths, addresses and values in order. Full row bytes and two canaries are compared. The two original loops are replayed as separate prepared starts. The branch and processing between them, the full method call and its later publication remain outside the replay.

## Reproduction

Use Python, Unicorn, Capstone and the corrected 58,144-entry SQLite index. Both independent ILCE-6400 v2.00 extractions must contain a 16,674,456-byte ORIL image at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts in `PACKET` and run from the repository root.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction yields 60 construction and 60 restoration stops with 816 ordered original halfword stores. Matching receipt SHA-256 is `97c28e3f4404e64a19b612d629113c6f74a068d21e366b57aaafd9de41547511`. Membership defaults to merged `cec10191`. Both extractions also passed with explicit refs `cec10191 f0ff25db` after the index argument.

### verify.py

```python
"""Replay local row-endpoint arithmetic in MapBasedStraightSeam."""
import hashlib
import json
from pathlib import Path
from struct import pack,unpack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
ENTRY=0x63d29026
BUILD,RESTORE=0x63d290ec,0x63d29174
PRIVATE,STACK=0x100000,0x200000
ROWS,PARAM=PRIVATE+0x400,PRIVATE+0x200


def stock(path):
    result=Path(path).read_bytes()
    assert len(result)==16674456 and hashlib.sha256(result).hexdigest()==SHA
    return result


def replay(image,values,margin,height,build):
    entry,stop=(BUILD,0x63d29138) if build else (RESTORE,0x63d291b4)
    data=b''.join(pack('<I f HH',0x6c5dbfab,coord,lo,hi) for coord,lo,hi in values)
    observations=[]
    output=bytearray(data)
    lower_pc,upper_pc=(0x63d29120,0x63d29132) if build else (0x63d2919e,0x63d291ae)
    for i,(coord,lo,hi) in enumerate(values):
        bias=int(unpack('<f',pack('<f',coord))[0]+0.5)
        if build:
            left,right=bias+margin,bias+height-1-margin
        else:
            left,right=lo-bias,hi-bias
        assert 0<=left<=right<=65535
        for pc,offset,value in ((lower_pc,8,left),(upper_pc,10,right)):
            at=12*i+offset
            observations.append((pc,ROWS+at,2,value))
            output[at:at+2]=pack('<H',value)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in (0x63d28000,0x63d29000):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (PRIVATE,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(PRIVATE+0xc,pack('<I',PARAM))
    vm.mem_write(PRIVATE+0x10c,pack('<I',ROWS))
    vm.mem_write(PARAM+4,pack('<H',margin))
    vm.mem_write(ROWS-8,b'\x5a'*8+data+b'\xa5'*8)
    for reg,val in ((a.UC_ARM_REG_R4,PRIVATE+0x100),(a.UC_ARM_REG_R5,PRIVATE),
                    (a.UC_ARM_REG_R6,len(values)),(a.UC_ARM_REG_R7,0),
                    (a.UC_ARM_REG_R11,height),(a.UC_ARM_REG_SP,STACK+0x800),
                    (a.UC_ARM_REG_D8,0x3fe0000000000000),(a.UC_ARM_REG_FPEXC,0x40000000)):
        vm.reg_write(reg,val)
    seen,stops,lookups=[],[],[]

    def code(m,pc,width,unused):
        if pc==stop:
            stops.append(pc)
            m.emu_stop()
        else:
            assert entry<=pc<pc+width<=stop or 0x63d28804<=pc<pc+width<=0x63d28814
            if pc==0x63d2880e:
                assert m.reg_read(a.UC_ARM_REG_R0)==PRIVATE+0x100
                lookups.append(m.reg_read(a.UC_ARM_REG_R1))

    allowed={(PRIVATE+0x10c,4),(PRIVATE+0xc,4),(PARAM+4,2)}
    allowed|={(ROWS+12*i+4,4) for i in range(len(values))}
    if not build:
        allowed|={(ROWS+12*i+k,2) for i in range(len(values)) for k in (8,10)}

    def memory(m,access,address,width,value,unused):
        if access==u.UC_MEM_WRITE:
            seen.append((m.reg_read(a.UC_ARM_REG_PC),address,width,value & ((1<<(8*width))-1)))
            assert seen==observations[:len(seen)],(seen[-1],observations[len(seen)-1])
        else:
            assert (address,width) in allowed,(hex(address),width)

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,0,count=1500)
    assert stops==[stop] and seen==observations
    assert lookups==[i for i in range(len(values)) for _ in range(2)]
    assert bytes(vm.mem_read(ROWS-8,len(data)+16))==b'\x5a'*8+output+b'\xa5'*8
    assert vm.reg_read(a.UC_ARM_REG_R7)==len(values) and vm.reg_read(a.UC_ARM_REG_SP)==STACK+0x800
    return [list(unpack('<HH',output[i+8:i+12])) for i in range(0,len(output),12)]


def main(path):
    image=stock(path)
    results=[]
    stores=0
    for origins in ((-2.5,),(-2.49,-1.5,-0.5),(0.49,0.5,1.49,1.5),
                    (17.25,0,-0.75,27.5,3.75),(19,-2.49,7.25,11.25)):
        for height,margin in ((64,3),(96,9),(480,20),(1024,255)):
            for trim in (0,2,5):
                initial=[(origin,100+i,120+i+trim) for i,origin in enumerate(origins)]
                made=replay(image,initial,margin,height,True)
                adjusted=[(origin,lo+trim,hi-i) for i,(origin,(lo,hi))
                          in enumerate(zip(origins,made))]
                restored=replay(image,adjusted,margin,height,False)
                assert restored==[[margin+trim,height-1-margin-i] for i in range(len(origins))]
                stores+=4*len(origins)
                results.append((made,restored))
    print(json.dumps(dict(sha256=SHA,entry=hex(ENTRY),build_stops=len(results),
                          restore_stops=len(results),ordered_stores=stores,outputs=results),
                     sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Check packaged class and exact indexed panorama method ownership."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,SHA,stock

TABLE, TYPE, NAME=0x644fdeb0,0x6453dc58,0x63f1b600
EXPECTED={2042,2048,2069,2071,2080,2155}


def main(path,index,*refs):
    image=stock(path)
    assert unpack_from('<6I',image,TABLE-BASE)==(
        0,TYPE,ENTRY|1,0x63d28717,0x638b9581,0x63d2871d)
    assert unpack_from('<I',image,TYPE+4-BASE)[0]==NAME
    assert image[NAME-BASE:].split(b'\0',1)[0]==b'20MapBasedStraightSeam'
    assert image.count((ENTRY|1).to_bytes(4,'little'))==1
    dis=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    assert next(dis.disasm(image[ENTRY-BASE:ENTRY-BASE+4],ENTRY)).mnemonic=='push.w'
    edges={0x63d290e6:0x63d28736,0x63d290f0:0x63d2880e,0x63d29128:0x63d2880e,
           0x63d2915e:0x63d28a44,0x63d2916c:0x63d28f96,0x63d29178:0x63d2880e,
           0x63d291a2:0x63d2880e,0x63d291ca:0x63d287ca}
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        own=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert own.get(ENTRY,'9R')=='9R'
        assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(ENTRY,)).fetchall()==[
            (444,'code','prologue')]
        assert db.execute('SELECT site_va FROM call_edge WHERE callee_va=?',(ENTRY,)).fetchall()==[]
        for site,target in edges.items():
            i=next(dis.disasm(image[site-BASE:site-BASE+4],site))
            assert (i.mnemonic,i.op_str)==('bl',f'#{target:#x}')
            assert db.execute('SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?',
                              (site,)).fetchall()==[(ENTRY,target,'bl')]
    refs=refs or ('cec10191',)
    for ref in refs:
        absent=subprocess.run(['git','grep','-il',f'{ENTRY:x}',ref,'--','docs/avcam-map'],
                              text=True,capture_output=True)
        assert absent.returncode==1 and not absent.stdout and not absent.stderr
        files=subprocess.check_output(['git','grep','-il',f'{ENTRY:x}',ref,'--','docs/evidence'],
                                      text=True).splitlines()
        evidence={int(item.split('/')[2].split('-')[0]) for item in files}
        assert {2042,2048,2069,2071,2080}<=evidence<=EXPECTED,(ref,evidence)
    print(json.dumps(dict(sha256=SHA,shard='S9R',va=hex(ENTRY),index_size=444,
                          vtable_slot=hex(TABLE+8),outgoing_bl=len(edges),refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

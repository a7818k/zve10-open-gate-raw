# E2157 — Fixed-width optical metadata record packing

The packaged ILCE-6400 v2.00 ORIL contains one new exact S9R packer at Thumb entry `0x63ce5684`, indexed at 32 bytes. Its authentic caller `0x637a9cd4` also calls the separately graded focal-ratio helper from E2126. At `0x637aa138`, the caller passes an output record at its stack +0xec, the source word at +0x884, a pointer to source +0x888, the word at +0x8cc and a fifth argument from source +0x8d0. The instruction at `0x637aa13c` prepares the same stack record for the next call. The outer caller and subsequent consumer are outside replay.

The original packer admits a writable aligned 80-byte record in r0, a full word in r1, a pointer in r2 to 65 readable source bytes, another full word in r3, and the final word at entry SP. The tested source and destination are disjoint and have readable neighboring canaries for the original copy implementation. The original writes r1 at output +0, calls its native copy with destination +4 and exact extent 65, then stores the original r3 at +0x48 and the original stack word at +0x4c. It returns the original destination pointer. The three padding bytes at +0x45–+0x47 are preserved. The data is copied in full even when a NUL precedes its last byte. The output contract concerns record bytes and their order. The meaning of each numeric word, the source record's upstream producer and visible label use remain open.

The 320 native calls cross eight source offsets, two word-aligned destination placements, four independent word triples and five private byte patterns. Patterns include an early NUL with distinct trailing bytes, a NUL in the final lane and bytes that contain no NUL. The verifier checks the exact native copy arguments, every destination byte's copy coverage, the three ordered scalar writes, the full output and source canaries, the incoming stack word read, saved registers and original return. This supports UNMAPPED → SPEC_READY for the standalone packer.

S2F's `LensData0` and `LensData1` each remain UNMAPPED. The original image contains the bare strings `[LensData0]` and `[LensData1]` at `0x63efa513` and `0x63efa51f`. Their corrected index records have no source references. E1915 already documents the earlier negative reference finding. Neither string is connected to the packer by this evidence.

## Reproduction

Use Capstone, Unicorn and the corrected first-party SQLite index. Both original local extractions must be 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts in `PACKET` and run from the repository root. Membership defaults to merged `3e23890e`. Pass `3e23890e 7cc4f412` after the index to repeat the baseline checks when both Git objects are available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction gives 320 complete native returns. Their receipt SHA-256 is `7f5a8613a740edc9b76ca34bf2c0c2dc7b0c603668fd0e4ee9881488cb4a5fda`. Membership verifies the exact function start, S9R attribution, the original caller's input loads, native copy call and source length, the adjacent consumer call, and the two held S2F literal memberships. No tag or other function receives grade credit.

### verify.py

```python
"""Replay the fixed-width stock optical metadata record packer."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
ENTRY,COPY=0x63ce5684,0x63ab8098
CODE=((ENTRY,0x63ce56a0),(COPY,0x63ab82d8))
DATA,STACK,RET=0x10000000,0x11000000,0x12000000
SP=STACK+0x800
R=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(12)]


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def trial(image,source_data,offset,placement,words):
    src,dst=0x10000100+offset,0x10000800+placement
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for p in sorted({p for lo,hi in CODE for p in range(lo&~4095,(hi+4095)&~4095,4096)}):
        vm.mem_map(p,4096,5)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (DATA,STACK):
        vm.mem_map(p,4096,3)
    vm.mem_map(RET,4096,5)
    data=bytearray(b'\xa5'*4096)
    data[src-DATA:src-DATA+65]=source_data
    vm.mem_write(DATA,bytes(data))
    vm.mem_write(SP,pack('<II',words[2],0x3579abcd))
    prior_stack=bytes(vm.mem_read(SP,16))
    saved=[0xcab00000+i for i in range(8)]
    for reg,value in zip(R,(dst,words[0],src,words[1],*saved),strict=True):
        vm.reg_write(reg,value)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,RET|1)
    trace=[]
    main_writes=[]
    copy_writes=[]
    read_stack=[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==COPY:
            trace.append(tuple(vm.reg_read(reg) for reg in R[:3]))
    def mem(_,kind,ptr,n,v,__):
        if SP-64<=ptr<ptr+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert dst<=ptr<ptr+n<=dst+80,(ptr,n)
            v&=(1<<(8*n))-1
            if COPY<=vm.reg_read(a.UC_ARM_REG_PC)<0x63ab82d8:
                assert len(main_writes)==1
                copy_writes.append((ptr,n,v))
            else:
                if ptr>dst:
                    assert sum(size for _,size,_ in copy_writes)==65
                main_writes.append((ptr,n,v))
        elif SP<=ptr<ptr+n<=SP+16:
            read_stack.append((ptr,n))
        elif DATA<=ptr<ptr+n<=DATA+4096:
            assert src-3<=ptr<ptr+n<=src+68,(ptr,n)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    vm.emu_start(ENTRY|1,RET,count=5000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==RET and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert vm.reg_read(R[0])==dst and [vm.reg_read(reg) for reg in R[4:12]]==saved
    assert trace==[(dst+4,src,65)] and read_stack==[(SP,4)]
    assert main_writes==[(dst,4,words[0]),(dst+0x48,4,words[1]),(dst+0x4c,4,words[2])]
    flattened={ptr+j:b for ptr,n,v in copy_writes for j,b in enumerate(v.to_bytes(n,'little'))}
    assert sum(n for ptr,n,v in copy_writes)==65 and flattened==dict(enumerate(source_data,dst+4))
    start=dst-DATA
    data[start:start+80]=pack('<I',words[0])+source_data+b'\xa5'*3+pack('<II',*words[1:])
    assert bytes(vm.mem_read(DATA,4096))==data
    assert bytes(vm.mem_read(SP,16))==prior_stack
    return [offset,placement,words,copy_writes,main_writes]


def main(path):
    data=stock(path)
    text=b'135mm F2.8 [T4.5] STF'
    patterns=(bytes(65),bytes((3+17*i)&255 for i in range(65)),
              (text+bytes(1)).ljust(65,b'!'),(b'ABC'+bytes(1)).ljust(65,b'Z'),b'X'*64+bytes(1))
    values=((0,0,0),(1,2,3),(0x89abcdef,0x80000000,0xffffffff),(0xffffffff,0x76543210,0x01234567))
    cases=[trial(data,p,o,d,w) for p,o,d,w in product(patterns,range(8),(0,4),values)]
    print(json.dumps(dict(image_sha256=SHA,native_returns=len(cases),
                          case_sha256=sha256(json.dumps(cases,separators=(',',':')).encode()).hexdigest()),
                     separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions required')
    main(sys.argv[1])
```

### membership.py

```python
"""Authenticate the exact stock lens-record packer and held literal rows."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, COPY, ENTRY, SHA, stock

OWNER=0x637a9cd4
INCOMING=0x637aa138
TAGS={'LensData0':0x63efa513,'LensData1':0x63efa51f}


def main(path,index,*refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,'9R')=='9R'
        assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(ENTRY,)).fetchall()==[
            (32,'code','prologue')]
        assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?',
                          (ENTRY,)).fetchall()==[(INCOMING,OWNER,'bl')]
        for site,owner,target,kind in ((INCOMING,OWNER,ENTRY,'bl'),(0x63ce5692,ENTRY,COPY,'blx'),
                                     (0x637a9dc6,OWNER,0x63d121a6,'bl'),
                                     (0x637aa13e,OWNER,0x63804bf4,'bl')):
            assert op(site)==(kind,f'#{target:#x}')
            assert db.execute('SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?',
                              (site,owner,target)).fetchall()==[(kind,)]
        for tag,va in TAGS.items():
            assert db.execute('SELECT s.va,s.text FROM string s JOIN string_tag t ON t.string_va=s.va '
                              'WHERE t.tag=?',(tag,)).fetchall()==[(va,f'[{tag}]')]
            assert not db.execute('SELECT * FROM string_ref WHERE string_va=?',(va,)).fetchall()
            phrase=f'[{tag}]'.encode()+bytes(1)
            assert image[va-BASE:va-BASE+len(phrase)]==phrase
    for pc,want in {
        0x637aa122:('add','r0, sp, #0xec'),0x637aa124:('ldr.w','r2, [r3, #0x8d0]'),
        0x637aa128:('str','r2, [sp]'),0x637aa12a:('add.w','r2, r3, #0x880'),
        0x637aa12e:('ldr.w','r1, [r3, #0x884]'),0x637aa132:('adds','r2, #8'),
        0x637aa134:('ldr.w','r3, [r3, #0x8cc]'),0x637aa13c:('add','r0, sp, #0xec'),
        ENTRY:('push','{r3, r4, r5, lr}'),0x63ce568e:('movs','r2, #0x41'),
        0x63ce5696:('ldr','r3, [sp, #0x10]'),0x63ce5698:('str','r5, [r4, #0x48]'),
        0x63ce569c:('str','r3, [r4, #0x4c]'),
    }.items():
        assert op(pc)==want
    for ref in refs or ('3e23890e',):
        history=subprocess.run(['git','grep','-il',f'{ENTRY:x}',ref,'--','docs/evidence','docs/avcam-map'],
                               capture_output=True,text=True)
        assert history.returncode==1 and not history.stdout
        rows=json.loads(subprocess.check_output(['git','show',ref+':docs/avcam-map/shards/S2F_peripherals_lens.json']))['items']['tags']
        assert {r['tag']:(r['strings'],r['state']) for r in rows if r['tag'] in TAGS}=={
            t:(1,'UNMAPPED') for t in TAGS}
        reserved=subprocess.run(['git','grep','-l','E2157',ref,'--','docs/evidence/README.md','docs/map/sources'],
                                capture_output=True,text=True)
        assert reserved.returncode==1 and not reserved.stdout
    print(json.dumps(dict(image_sha256=SHA,shard='9R',va=hex(ENTRY),indexed_bytes=32,
                          caller=hex(INCOMING),held_s2f_tags=list(TAGS),refs=refs or ['3e23890e'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions required')
    main(*sys.argv[1:])
```

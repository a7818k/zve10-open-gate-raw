# E1842 — Local frame-distortion coordinate arithmetic

The packaged ILCE-6400 v2.00 image has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, length 16,674,456 bytes and base `0x635c6000`. All three exact Thumb prologues have independent references to `FC/Alg/fc_alg_distortion.cpp`. The membership verifier checks each PC-relative source reference against the original bytes, checks six direct calls against both the bytes and the corrected index, and reproduces their default 9R ownership in the 58,144-function denominator. A local search of 955 prior evidence files, ledgers and proposal files found no existing exact address entry for these three functions.

| Enclosing entry | Indexed bytes | Verified operation | Grade |
| --- | ---: | --- | --- |
| `0x63b07d38` | 604 | Two independent axis ratios and two in-place signed coordinate updates | LOCATED |
| `0x63b07f94` | 348 | Inclusive extents, optional square and per-axis minimum | LOCATED |
| `0x63b080f0` | 480 | Center classification and ordering of opposite corners | LOCATED |

**Point scaling.** The slice runs from `0x63b07d5c` to the stop at `0x63b07d9a`. Incoming r4 references the point record. Incoming r5 references the configuration, r6 supplies its source width and r1 its source height. A second size record is read through r5+8. For each axis the original divider computes `gain = floor(1024 * target_size / source_size)` for the positive dimensions tested. Signed halfwords at point+4 and +6 are multiplied by their gains. In the tested range products and biased sums fit s32 and results fit s16. The two halfword updates equal `floor((coordinate * gain + 512) / 1024)`, with y stored before x. The 36 fixtures verify 72 stores, both original division calls per fixture, six positive half-ties and ten negative half-ties. Half-ties round toward positive infinity.

**Frame extents.** The slice runs from `0x63b07fb4` to `0x63b08032`, after two earlier point conversions. Incoming r4 references the two coordinate pairs and r5 supplies the mode and size floor. Each extent is the absolute signed coordinate difference plus one, stored as a halfword. The fixtures keep each inclusive difference representable in u16. A nonzero square selector replaces the larger extent with the smaller. Each resulting dimension is raised to the unsigned byte floor when necessary. With reporting disabled, all 49 fixtures check the exact halfword stores in order and the final record, including equal and reversed endpoints and both axis orderings.

**Opposite corners.** The first window at `0x63b0813a` stops at `0x63b0814c` with x + floor(width/2) and y + floor(height/2) in r7 and r6. The second window starts at `0x63b08150` with those register values and stops before the original call at `0x63b0824e`. The intervening record initializer is outside both windows. Dimensions and coordinates are positive or zero as appropriate, and all computed centers and corners fit u16. The unsigned center is compared against the frame dimension divided by two, rounded down. On the left, the first corner receives the inclusive right edge and the second receives the left edge. On the right, their order reverses. The vertical axis follows the same rule, with equality assigned to the right or lower half. Sixteen fixtures verify both coordinate pairs, every output halfword, untouched surrounding bytes and the pointers supplied to the next call across all four quadrants.

Each case stops at its stated instruction. The evidence establishes neither a complete distortion model nor physical lens calibration. The fixture storage is synthetic and disjoint. No camera access is involved.

## Reproduction

With Capstone 5.0.7 and Unicorn 2.1.4, extract the scripts below, supply the identified image and the corrected first-party SQLite index, and run from the repository root.

```sh
python verify.py "$ORIL_IMAGE" > first.json
python verify.py "$ORIL_IMAGE" > second.json
cmp first.json second.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

The two replay receipts have SHA-256 `f847e4357dfba4487dd8bf512124af670d72fd0b9c048b7630859924ca7bc259`. Additional prior ledger paths may be supplied to the membership check.

### verify.py

```python
"""Replay three local slices in the original distortion-coordinate routines."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None,caller_stack_word=False):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,4):
            return
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)

from itertools import product
from struct import pack_into

DIVIDER = (0x635d9b28, 0x635da034)

def verify_point():
    positive_ties = negative_ties = 0
    checks = 0
    for (w, h, sw, sh), (x, y) in product(
        ((320, 240, 160, 120), (320, 240, 480, 360), (641, 479, 359, 211),
         (15, 17, 127, 89), (127, 89, 15, 17), (6000, 4000, 6000, 4000)),
        ((0, 0), (1, 3), (-1, -3), (-19, 30), (30, -19), (233, -217))):
        config = bytearray(12)
        pack_into('<HH', config, 2, w, h)
        pack_into('<I', config, 8, DEST)
        size=bytearray(12)
        pack_into('<HH', size, 8, sw, sh)
        initial=bytearray(b'\xa5'*12)
        pack_into('<hh',initial,4,x,y)
        gx,gy=1024*sw//w,1024*sh//h
        expected=initial[:]
        xp,yp=(x*gx+512)//1024,(y*gy+512)//1024
        pack_into('<hh',expected,4,xp,yp)
        _,writes,calls,_,(out,),_=replay(
            0x63b07d5c,{4:A,5:B,6:w,1:h},((0x63b07d5c,0x63b07d9c),DIVIDER),
            readonly=((B,B+12),(DEST,DEST+12)),scratch=((A,A+12),),
            staged=((A,initial),(B,config),(DEST,size)),stop=0x63b07d9a,limit=1800,
            calls=(0x635d9da0,),stack_bytes=160)
        assert out==expected and writes==[(A+6,2,yp&65535),(A+4,2,xp&65535)]
        assert [args[:2] for _,args in calls]==[(sh*1024,h),(sw*1024,w)]
        positive_ties+=sum(value>0 and value%1024==512 for value in (x*gx,y*gy))
        negative_ties+=sum(value<0 and value%1024==512 for value in (x*gx,y*gy))
        checks+=1
    assert positive_ties and negative_ties
    return {'calls':checks,'coordinate_stores':2*checks,'positive_half_ties':positive_ties,'negative_half_ties':negative_ties}

def verify_extents():
    cases=0
    for (x1,y1,x2,y2),(square,floor_size) in product(
        ((0,0,0,0),(-10,7,10,-7),(10,-7,-10,7),(0,9,58,14),(-20,-4,-21,77),
         (423,710,420,700),(55,41,-62,-82)),
        ((0,1),(0,15),(0,128),(1,1),(1,15),(1,128),(2,3))):
        blob=bytearray(b'\xa5'*24)
        pack_into('<hh',blob,4,x1,y1)
        pack_into('<hh',blob,12,x2,y2)
        w,h=abs(x1-x2)+1,abs(y1-y2)+1
        expected_writes=[(A+16,2,w),(A+18,2,h)]
        if square:
            expected_writes.append((A+18 if w<h else A+16,2,min(w,h)))
            w=h=min(w,h)
        if w<floor_size: expected_writes.append((A+16,2,floor_size))
        if h<floor_size: expected_writes.append((A+18,2,floor_size))
        w,h=max(floor_size,w),max(floor_size,h)
        expected=blob[:]
        pack_into('<HH',expected,16,w,h)
        _,writes,_,_,(out,),_=replay(
            0x63b07fb4,{4:A,5:B},((0x63b07fb4,0x63b08034),),
            readonly=((B,B+7),),scratch=((A,A+24),),
            staged=((A,blob),(B,bytes((square,floor_size,0,0,0,0,0)))),stop=0x63b08032,stack_bytes=0)
        assert writes==expected_writes and out==expected
        cases+=1
    return {'cases':cases}

def verify_corners():
    counts={}
    for (fw,fh),(x,y,w,h) in product(
        ((160,120),(161,121)),((2,4,9,7),(2,75,7,13),(104,7,7,11),(100,75,8,6),
                               (75,57,10,6),(74,57,10,6),(75,56,10,6),(50,60,1,1))):
        frame=bytearray(12)
        pack_into('<4H',frame,4,x,y,w,h)
        config=bytearray(7)
        pack_into('<2H',config,2,fw,fh)
        _,writes,_,_,_,regs=replay(
            0x63b0813a,{4:A},((0x63b0813a,0x63b08150),),readonly=((A,A+12),),
            staged=((A,frame),),stop=0x63b0814c,stack_bytes=0)
        assert not writes and (regs[7],regs[6])==(x+w//2,y+h//2)
        left,top=regs[7]<fw//2,regs[6]<fh//2
        expected=(x+w-1 if left else x,y+h-1 if top else y,
                  x if left else x+w-1,y if top else y+h-1)
        slot=SP+0x14
        initial=b'\xa5'*12
        _,writes,_,_,(out,),rr=replay(
            0x63b08150,{4:A,5:B,6:regs[6],7:regs[7]},((0x63b08150,0x63b08252),),
            readonly=((A,A+12),(B,B+7)),scratch=((slot,slot+12),),
            staged=((A,frame),(B,config),(slot,initial)),stop=0x63b0824e,stack_bytes=0)
        offsets=(0,2,8,10)
        assert [unpack_from('<H',out,off)[0] for off in offsets]==list(expected)
        assert out[4:8]==initial[4:8] and rr[:2]==(SP+0x10,B)
        assert sorted(writes)==[(slot+off,2,val) for off,val in zip(offsets,expected)]
        key=('left' if left else 'right')+('_upper' if top else '_lower')
        counts[key]=counts.get(key,0)+1
    assert len(counts)==4
    return counts

print(json.dumps({'image_sha256':SHA,'point':verify_point(),'frame':verify_extents(),'corner_pairs':verify_corners()},indent=2))
```

### membership.py

```python
"""Confirm the three exact function rows, original calls and source xrefs."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

if not __debug__:
    raise RuntimeError("Run with assertions enabled")
data=Path(sys.argv[1]).read_bytes()
base=0x635c6000
identity='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
assert len(data)==16_674_456 and sha256(data).hexdigest()==identity
db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
signals=avcam_shards._signals(db)
assert signals['meta']['image_sha256']==identity and len(signals['functions'])==58_144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
starts={0x63b07d38:604,0x63b07f94:348,0x63b080f0:480}
asm=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def instruction(address):
    return next(asm.disasm(data[address-base:address-base+4],address))
for va,size in starts.items():
    assert owners.get(va,'9R')=='9R'
    assert db.execute('select size, region, origins from function where va=?',(va,)).fetchone()==(size,'code','prologue')
edges={0x63b07d62:0x635d9da0,0x63b07d6e:0x635d9da0,0x63b07f9a:0x63b07d38,
       0x63b07fa6:0x63b07d38,0x63b0824e:0x63b07f94,0x63b083c4:0x63b080f0}
for site,target in edges.items():
    ins=instruction(site)
    assert (ins.mnemonic,ins.op_str)==('bl',f'#{target:#x}')
    assert db.execute('select callee_va,kind from call_edge where site_va=?',(site,)).fetchone()==(target,'bl')
source=0x63f6fc48
label=b'FC/Alg/fc_alg_distortion.cpp\0'
assert data[source-base:source-base+len(label)]==label
refs=((0x63b07d38,0x63b07e80,0x63b07e88),(0x63b07f94,0x63b07ff6,0x63b07ffc),
      (0x63b080f0,0x63b081a2,0x63b081a8))
for entry,load,add in refs:
    ins=instruction(load)
    assert ins.mnemonic=='ldr' and ins.op_str.startswith('r1, [pc, #')
    offset=int(ins.op_str.split('#')[1].rstrip(']'),0)
    literal=((load+4)&~3)+offset
    assert instruction(add).op_str=='r1, pc'
    assert (unpack_from('<I',data,literal-base)[0]+add+4)&0xffffffff==source
    assert db.execute('select site_va from string_ref where function_va=? and string_va=?',(entry,source)).fetchone()==(add,)
for path in sys.argv[3:]:
    text=Path(path).read_bytes().lower()
    assert all(f'{va:08x}'.encode() not in text and str(va).encode() not in text for va in starts),path
print(json.dumps({'denominator':58144,'rows':{hex(k):v for k,v in starts.items()},
                  'calls_verified':len(edges),'source_xrefs':len(refs),'input_ledgers':len(sys.argv)-3},indent=2))
```

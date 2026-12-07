# E2193 — ResizeRotate initial origin and first strip geometry

The original `ModuleSplitDecodeResizeRotate` typeinfo roots table address point `0x644ea2b0`. Its method pointer at `0x644ea2d0` identifies exact Thumb entry `0x63c70c34`, a unique 488-byte S9R row in the corrected 58,144-function index. Membership finds no indexed incoming BL and authenticates the original method pointer. This is distinct from the E2188 CopyRotate wrapper. The only proposed grade change is UNMAPPED → LOCATED for the parent.

The replay starts at the original prologue with the exact packaged table pointer in a private aligned object, a separate input link and a private destination. The parent executes its two authentic local stack and geometry-unit helpers. The stack metadata contains horizontal unit 16 and vertical unit 16 when object word +0xcc equals one, or eight otherwise.

The parent reads the input u16 orientation at +0x10 and stores it at object +0x638. For orientation one it first writes the signed difference of unsigned fields `u16(+0xbe) + u16(+0xc2) − u16(+0x3b4)` to word +0xf8. It overwrites a negative difference with zero. Other orientations write zero directly. A difference exactly zero takes the one-store orientation-one route. The subsequent initial stores clear the strip cursor at +0xf4 and the binary32 accumulator at +0x380.

With a positive limit at object +0x134, the cleared cursor takes the original first-strip branch. The parent writes the smaller of the positive strip extent word +0x378 and the limit to word +0x12c and to halfword +0x128. It writes the low halfword of shifted origin word +0x138 at +0x124. It performs the original binary32 addition of step +0x37c to the cleared accumulator and stores the sum at +0x380. Because this replay covers the first strip only, the observed accumulator is the step itself.

Original BLX `0x63c70ccc` reads and invokes the unmodified table's +0x18 slot, pointing to Thumb entry `0x636c7fec`. The verifier confirms r0 is the object, LR is `0x63c70ccf` and the native stack frame is still present when execution stops at the target's first instruction. The target body does not execute. The verifier checks all parent object stores in exact PC, address, width and value order, unchanged destination bytes and full output-page canaries. The fixtures distinguish positive, zero and negative raw origin, orientations one and other, all three comparisons against the strip limit, and both vertical unit selections. Later strips, the invoked method body, image decoding and the full parent return are outside scope.

## Reproduction

Save both scripts together in `PACKET` and run from the repository root with Python, Unicorn, Capstone and the corrected image-matched SQLite index. Each independent stock ILCE-6400 v2.00 ORIL extraction is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each firmware extraction yields 162 original handoffs and 1,314 exact parent object stores. The matching receipt SHA-256 is `0eb18d98c2f7504ab16f1d7708d3662021a9acb43881a02beca8220b4ecd7aa8`. Membership defaults to merged `75337506`. Both stock inputs also passed with explicit refs `75337506 a3016969`.

### verify.py

```python
"""Replay original ResizeRotate beginning through the first table-method handoff."""
import hashlib
import json
from pathlib import Path
from struct import pack,pack_into
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
ENTRY,STOP,VTABLE=0x63c70c34,0x636c7fec,0x644ea2b0
OBJECT,LINK,DEST,STACK=range(0x100000,0x500000,0x100000)
SP=STACK+0x800
CODE=((ENTRY,0x63c70cce),(0x63c70de4,0x63c70df2),(0x636b471c,0x636b472a),
      (0x63c66c38,0x63c66c4c))
GOT=0x645a68ac


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def replay(image,mode,axis,initial_sum,height,limit,strip,shift,dy,pad):
    obj=OBJECT+pad
    initial=bytearray(hashlib.shake_256(pack('<I',height+strip)).digest(0x640))
    for offset,fmt,val in ((0,'I',VTABLE),(0xcc,'I',axis),(0xbe,'H',initial_sum//2),
                           (0xc2,'H',initial_sum-initial_sum//2),(0x3b4,'H',height),
                           (0x134,'I',limit),(0x378,'I',strip),(0x138,'I',shift),(0x37c,'f',dy)):
        pack_into('<'+fmt,initial,offset,val)
    raw_origin=initial_sum-height
    expected=[(0x63c70c5c,0x638,2,mode)]
    if mode==1:
        expected.append((0x63c70c72,0xf8,4,raw_origin&0xffffffff))
    if mode!=1 or raw_origin<0:
        expected.append((0x63c70c7c,0xf8,4,0))
    expected.extend(((0x63c70c82,0xf4,4,0),(0x63c70c88,0x380,4,0)))
    width=min(strip,limit)
    assert 0<width<=0xffff
    expected.extend(((0x63c70ca4 if strip<=limit else 0x63c70cac,0x12c,4,width),
                     (0x63c70cb8,0x124,2,shift),(0x63c70cc0,0x128,2,width),
                     (0x63c70cc4,0x380,4,int.from_bytes(pack('<f',dy),'little'))))
    predicted=initial[:]
    for _,offset,size,value in expected:
        predicted[offset:offset+size]=value.to_bytes(size,'little')

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    codepages={p&~4095 for lo,hi in CODE for p in range(lo,hi)}|{STOP&~4095}
    for page in codepages|{VTABLE&~4095,GOT&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in codepages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (OBJECT,DEST,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(LINK,4096,u.UC_PROT_READ)
    vm.mem_write(OBJECT,b'\xa5'*4096)
    vm.mem_write(obj,bytes(initial))
    vm.mem_write(LINK+0x10,pack('<H',mode))
    vm.mem_write(DEST,b'\x5a'*4096)
    for reg,value in ((a.UC_ARM_REG_R0,obj),(a.UC_ARM_REG_R1,LINK),(a.UC_ARM_REG_R2,DEST),
                      (a.UC_ARM_REG_SP,SP),(a.UC_ARM_REG_LR,0x500001),(a.UC_ARM_REG_FPSCR,0),
                      (a.UC_ARM_REG_FPEXC,0x40000000)):
        vm.reg_write(reg,value)
    writes,stops,helpers,slot_reads=[],[],[],[]
    stack_sp=SP-56
    allow={
        (obj,4),(obj+0xcc,4),(obj+0xbe,2),(obj+0xc2,2),(obj+0x3b4,2),
        (obj+0xf4,4),(obj+0x134,4),(obj+0x378,4),(obj+0x380,4),
        (obj+0x37c,4),(obj+0x138,4),(obj+0x12c,2),
        (LINK+0x10,2),(VTABLE+0x18,4),(GOT,4),(0x636b472c,4),(0x636b4730,4),
    }

    def code(m,pc,width,unused):
        if pc==STOP:
            stops.append(pc)
            m.emu_stop()
            return
        assert any(lo<=pc<pc+width<=hi for lo,hi in CODE),hex(pc)
        if pc in (0x636b471c,0x63c66c38):
            helpers.append((pc,m.reg_read(a.UC_ARM_REG_R0),m.reg_read(a.UC_ARM_REG_LR)))
            if pc==0x63c66c38:
                assert m.reg_read(a.UC_ARM_REG_R1)==axis and m.reg_read(a.UC_ARM_REG_R2)==stack_sp+0x10

    def memory(m,access,address,width,value,unused):
        pc=m.reg_read(a.UC_ARM_REG_PC)
        if stack_sp<=address<address+width<=SP:
            return
        if access==u.UC_MEM_READ:
            assert (address,width) in allow,(hex(address),width,hex(pc))
            if address==VTABLE+0x18:
                slot_reads.append((pc,address,width))
        else:
            writes.append((pc,address-obj,width,value&((1<<(width*8))-1)))
            assert writes==expected[:len(writes)],(writes[-1],expected[len(writes)-1])

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,0,count=350)
    assert stops==[STOP] and writes==expected and slot_reads==[(0x63c70cca,VTABLE+0x18,4)]
    assert helpers==[(0x636b471c,stack_sp+0x14,0x63c70c47),(0x63c66c38,obj,0x63c70c59)]
    assert vm.reg_read(a.UC_ARM_REG_SP)==stack_sp and vm.reg_read(a.UC_ARM_REG_R0)==obj
    assert vm.reg_read(a.UC_ARM_REG_LR)==0x63c70ccf
    assert bytes(vm.mem_read(stack_sp+0x10,4))==pack('<HH',16,16 if axis==1 else 8)
    assert bytes(vm.mem_read(DEST,4096))==b'\x5a'*4096
    assert bytes(vm.mem_read(OBJECT,4096))==(
        b'\xa5'*pad+predicted+b'\xa5'*(4096-pad-len(predicted)))
    return [len(writes),max(0,raw_origin) if mode==1 else 0,width,hashlib.sha256(predicted).hexdigest()]


def main(path):
    image=stock(path)
    cases=[]
    for mode in (0,1,2):
        for axis in (0,1,2):
            for init,height in ((230,240),(240,240),(263,240)):
                for limit,strip in ((144,143),(144,144),(144,145)):
                    for pad,dy in ((0,0.875),(12,1.3125)):
                        cases.append(replay(image,mode,axis,init,height,limit,strip,17+mode,dy,pad))
    print(json.dumps(dict(sha256=SHA,entry=hex(ENTRY),handoffs=len(cases),
                          object_stores=sum(case[0] for case in cases),results=cases),
                     sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Authenticate the original ResizeRotate table, method, and handoff."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,SHA,STOP,VTABLE,stock

TYPE,NAME=0x6451fb34,0x63ece278
SLOT=0x644ea2d0


def main(path,index,*refs):
    image=stock(path)
    dis=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn=next(dis.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str

    def word(pc):
        return unpack_from('<I',image,pc-BASE)[0]

    assert (word(VTABLE-8),word(VTABLE-4),word(TYPE+4))==(0,TYPE,NAME)
    assert image[NAME-BASE:].split(b'\0',1)[0]==b'29ModuleSplitDecodeResizeRotate'
    assert word(SLOT)==ENTRY|1 and word(VTABLE+0x18)==STOP|1
    assert image.count((ENTRY|1).to_bytes(4,'little'))==1
    expected={0x63c70c42:('bl','#0x636b471c'),0x63c70c54:('bl','#0x63c66c38'),
              0x63c70c58:('ldrh','r3, [r6, #0x10]'),0x63c70c5c:('strh.w','r3, [r4, #0x638]'),
              0x63c70c8c:('b','#0x63c70de4'),0x63c70dee:('blt.w','#0x63c70c8e'),
              0x63c70cc8:('ldr','r3, [r4]'),0x63c70cca:('ldr','r3, [r3, #0x18]'),
              0x63c70ccc:('blx','r3')}
    assert all(op(pc)==insn for pc,insn in expected.items())
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert owners.get(ENTRY,'9R')=='9R'
        assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(ENTRY,)).fetchall()==[
            (488,'code','prologue')]
        assert db.execute('SELECT site_va FROM call_edge WHERE callee_va=?',(ENTRY,)).fetchall()==[]
        for pc,target in ((0x63c70c42,0x636b471c),(0x63c70c54,0x63c66c38)):
            assert db.execute('SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?',
                              (pc,)).fetchall()==[(ENTRY,target,'bl')]
    refs=refs or ('75337506',)
    for ref in refs:
        found=subprocess.run(['git','grep','-in',f'{ENTRY:x}',ref,'--','docs/avcam-map','docs/evidence'],
                             text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout and not found.stderr
    print(json.dumps(dict(sha256=SHA,shard='S9R',entry=hex(ENTRY),indexed_size=488,
                          packaged_slot=hex(SLOT),first_target=hex(STOP),refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

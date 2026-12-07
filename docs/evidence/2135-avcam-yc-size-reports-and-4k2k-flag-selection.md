# E2135 — YC size text and local 4K2K flag selection

E1796 established the raw operands at thirteen `APL_SIZE` sites and the sole `APL_UPDT` site. The new replay executes the original formatter at each isolated site through its first text handoff. It also verifies an independent, previously unmeasured `APL_UPDT` flag construction window. Both canonical S9R tags remain DECOMPILED. `APL_PARM` remains outside the proposal because its nine formats include core lifecycle paths.

## Size text

The original block in `0x63753948` checks bit 4 of the byte at `0x644124f0`. The clear path reaches `0x63753d8e` without reading the private size-record words. Set bit 4 enters the first formatter window. The other twelve windows start independently at the original format-pointer load for that site. Their predecessor reports are outside each invocation. The original code takes the first word from `[r7+r8]` and the remaining words from `r6+4` through `r6+0x30`, at four-byte intervals. Each case verifies one four-byte record read, exact format pointer, original BL continuation, unsigned hexadecimal text, length, NUL and original `0x6393f794` handoff. All words are opaque numeric fixtures, including the address-labeled field, and are never dereferenced.

The 224 cases include 196 complete first handoffs and 28 bit-4-clear skips. Fourteen privately staged words distinguish zero, hexadecimal digit boundaries and the upper half of the unsigned word range. Each formatter call ends before the consumer executes. The enabled chain’s continuation, the sources feeding the words, and their units remain open.

## Update flag and text

The original producer branch at `0x63754e9c` compares its unsigned request word with 20. For requests 0–20, use the packaged byte table at `0x63ee8e34`; a nonzero entry produces one. The only nonzero entries are 0, 1, 19 and 20. Request values above 20 produce zero. The original writes one byte at `0x6445dfbb` and the replay stops at `0x63754ed0`, before the first of three intervening original calls. The 28 cases cover all table indices, the first out-of-range case and wider controls that distinguish the unsigned comparison. Adjacent bytes are preserved.

The independent report window starts at `0x63754ee2`. Gate bit 2 clear skips to `0x63754f0e`. Set bit 2 uses r4 as the selector to read one byte at `0x6445dfba+r4`, then the original report emits the selector in decimal and that byte in lowercase hexadecimal. The 3,072 trials include both selector lanes, all 256 staged byte values, and six control bytes. The opposite lane holds a different byte. There are 1,536 full first text handoffs and 1,536 quiet skips. The recorded text includes the stock trailing space. The producer stores only zero or one; the wider formatter fixtures independently characterize its byte input. This evidence leaves the three calls and possible intervening state changes outside the local producer-to-report proof.

## Reproduction

Run from the repository root with Capstone, Unicorn, the corrected av-cam SQLite index and two original local stock extractions. Inputs are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Membership defaults to merged `ffd8e757`. Pass `ffd8e757 6d743e06` after the index to verify both prior histories when the integration object is available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is `ff0c5d43495218d90f87364d92d0f809c6c9f34ae6a292f74ccb976ba4218819`. Membership checks all fourteen canonical formats and indexed owners, the original relative format loads and BLs, both flag locations, the complete input selection table, and the producer’s remaining call boundaries. The verifier runs with bounded instruction counts and a private stack, allows formatter writes only within its declared local storage, and checks the exact stop and output length. It never supplies a consumer return.

### verify.py

```python
"""Verify isolated APL flag construction and the independent first report."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
CHECK,WRITE,BOUNDARY=0x63754e9c,0x63754ece,0x63754ed0
START,SKIP,CONT=0x63754ee2,0x63754f0e,0x63754f00
TABLE,FLAG,GATE=0x63ee8e34,0x6445dfba,0x644124f0
FMT,LOGGER,FORMATTED,OUTPUT=0x63ee8dad,0x6393ff0c,0x6393ff30,0x6393f794
SIZE_START,SIZE_SKIP,RECORD=0x63753cde,0x63753d8e,0x13100020
NAMES=('BASE_TAR_SIZE','BASE_MC__SIZE','BASE_FMT_SIZE','BASE_MBL_SIZE','BASE_REF_TANZ',
       'SMAL_REF_SIZE','COPY_SRC_SIZE','REF_ROT_LEFT_','REF_ROT_RIGHT','MV__TANZ_ADDR',
       'SRC_SHFT_XPOS','SRC_SHFT_YPOS','LGR_DL_SIZE__')
STACK,SP=0x13000000,0x13003c00
CODE=(0x63753000,0x63754000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,
      0x63abd000,0x63abe000,0x63abf000,0x63ac1000,0x63ac2000,0x63ac3000,0x63ac4000,
      0x635d8000,0x635d9000)
DATA=(0x63ee8000,0x63dd2000,0x63e39000,0x63e3a000,0x63ed8000,0x643a9000,
      0x64166000,0x643aa000,0x6455e000,FLAG&~4095,GATE&~4095)
MUTABLE=((0x64166578,0x64166eb8),(0x643aa2c0,0x643aa2f6),(0x6455e6d4,0x6455e6dc),
         (0x6455e73c,0x6455e740))


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


class Run:
    def __init__(self,image):
        self.vm=vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
        self.image=image
        for p in (*CODE,*DATA):
            vm.mem_map(p,4096,(5 if p in CODE else 1) |
                       (2 if p==FLAG&~4095 or any(p==lo&~4095 for lo,_ in MUTABLE) else 0))
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,0x4000,3)
        vm.mem_map(RECORD&~4095,4096,1)
        vm.hook_add(UC_HOOK_MEM_READ,self.read,begin=RECORD&~4095,end=(RECORD&~4095)+4095)
        vm.hook_add(UC_HOOK_CODE,self.code)
        vm.hook_add(UC_HOOK_MEM_WRITE,self.write)

    def read(self,vm,kind,ptr,size,value,_):
        self.record_reads.append((ptr,size))

    def code(self,vm,pc,size,_):
        if self.producer:
            assert CHECK<=pc<pc+size<=BOUNDARY
            return
        if pc==LOGGER:
            assert vm.reg_read(UC_ARM_REG_R0)==self.format and vm.reg_read(UC_ARM_REG_R1)==self.r1
            if self.r2 is not None:
                assert vm.reg_read(UC_ARM_REG_R2)==self.r2
            assert vm.reg_read(UC_ARM_REG_LR)==self.cont|1
            self.logs+=1
        elif pc==FORMATTED:
            sp=vm.reg_read(UC_ARM_REG_SP)
            assert vm.reg_read(UC_ARM_REG_R0)==len(self.text)
            assert bytes(vm.mem_read(sp,129))==(self.text+b'\0').ljust(129,b'\0')
            self.buffer=sp
        elif pc==OUTPUT:
            assert self.buffer is not None
            assert [vm.reg_read(r) for r in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2)]==[
                1,self.buffer,len(self.text)]
            assert bytes(vm.mem_read(self.buffer,129))==(self.text+b'\0').ljust(129,b'\0')
            vm.emu_stop()
        else:
            assert self.start<=pc<pc+size<=self.cont or pc&~4095 in CODE[2:],hex(pc)

    def write(self,vm,kind,ptr,size,value,_):
        if self.producer:
            assert (ptr,size)==(FLAG+1,1)
            self.stores.append(value&255)
        else:
            assert STACK<=ptr<ptr+size<=SP or any(a<=ptr<ptr+size<=b for a,b in MUTABLE),hex(ptr)

    def produce(self,index):
        vm=self.vm
        self.producer=True
        self.stores=[]
        vm.mem_write(FLAG-2,b'\xa5'*6)
        vm.reg_write(UC_ARM_REG_R5,index)
        vm.emu_start(CHECK|1,BOUNDARY,count=32)
        value=int(index in (0,1,19,20))
        assert vm.reg_read(UC_ARM_REG_PC)==BOUNDARY and self.stores==[value]
        assert bytes(vm.mem_read(FLAG-2,6))==b'\xa5'*3+bytes([value])+b'\xa5'*2
        return value

    def report(self,index,value,gate):
        vm=self.vm
        self.producer=False
        self.start,self.cont,self.format,self.r1,self.r2=START,CONT,FMT,index,value
        self.text=f'YC: [APL_UPDT] BL_4K2K_FLAG({index}) = 0x{value:x} '.encode()
        self.reset()
        vm.mem_write(GATE,bytes([gate]))
        bank=bytearray([value^255,value^255])
        bank[index]=value
        vm.mem_write(FLAG,bytes(bank))
        vm.reg_write(UC_ARM_REG_R4,index)
        vm.emu_start(START|1,SKIP,count=120000)
        if gate&4:
            assert vm.reg_read(UC_ARM_REG_PC)==OUTPUT and self.logs==1 and self.buffer is not None
            return self.text.decode()
        assert vm.reg_read(UC_ARM_REG_PC)==SKIP and self.logs==0 and self.buffer is None
        assert vm.reg_read(UC_ARM_REG_SP)==SP
        return None

    def reset(self):
        self.logs,self.buffer=0,None
        self.record_reads=[]
        for lo,hi in MUTABLE:
            self.vm.mem_write(lo,self.image[lo-BASE:hi-BASE])
        self.vm.mem_write(STACK,b'\xa5'*0x4000)
        self.vm.reg_write(UC_ARM_REG_SP,SP)

    def size_report(self,slot,value,gate=16):
        vm=self.vm
        self.producer=False
        self.start=SIZE_START if slot==0 else 0x63753cf2+12*slot
        self.cont=0x63753cfe+12*slot
        self.format,self.r1,self.r2=0x63ee89c4+0x25*slot,value,None
        self.text=f'YC: [APL_SIZE] {NAMES[slot]} = 0x{value:x} '.encode()
        self.reset()
        words=[0x9abcdef0+i for i in range(13)]
        words[slot]=value
        vm.mem_write(RECORD,pack('<13I',*words))
        vm.reg_write(UC_ARM_REG_R6,RECORD)
        vm.reg_write(UC_ARM_REG_R7,RECORD-12)
        vm.reg_write(UC_ARM_REG_R8,12)
        vm.mem_write(GATE,bytes([gate]))
        vm.emu_start(self.start|1,SIZE_SKIP,count=120000)
        if slot or gate&16:
            assert vm.reg_read(UC_ARM_REG_PC)==OUTPUT and self.logs==1 and self.buffer is not None
            assert self.record_reads==[(RECORD+4*slot,4)]
            return self.text.decode()
        assert vm.reg_read(UC_ARM_REG_PC)==SIZE_SKIP and self.logs==0 and self.buffer is None
        assert vm.reg_read(UC_ARM_REG_SP)==SP and not self.record_reads
        return None


def main(path):
    image=stock(path)
    vm=Run(image)
    values=list(range(22))+[23,255,256,0x7fffffff,0x80000000,0xffffffff]
    producer=[[i,vm.produce(i)] for i in values]
    cases=[[i,v,g,vm.report(i,v,g)] for i,v,g in product(range(2),range(256),(0,1,4,5,0x80,0xff))]
    sizes=[[i,v,g,vm.size_report(i,v,g)] for i,v in product(
        range(13),(0,1,15,16,127,128,255,256,0xffff,0x10000,0x7fffffff,0x80000000,0xffffffff,0xcdefedcb))
        for g in ((0,4,16,255) if i==0 else (16,))]
    print(json.dumps(dict(image_sha256=SHA,producer_stops=len(producer),updt_trials=len(cases),
                          updt_text=sum(row[-1] is not None for row in cases),size_trials=len(sizes),
                          size_text=sum(row[-1] is not None for row in sizes),
                          producer=producer,case_sha256=sha256(json.dumps([cases,sizes]).encode()).hexdigest()),
                     separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### membership.py

```python
"""Verify complete format census and exact stock diagnostic/producer anchors."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FLAG, FMT, GATE, LOGGER, NAMES, SHA, TABLE, WRITE, stock

SHARD='docs/avcam-map/shards/S9R_residue.json'
SIZE='APL_SIZE'
UPDT='APL_UPDT'


def main(path,index,*refs):
    image=stock(path)
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn=next(dec.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str
    def pic(load,add):
        mnemonic,arg=op(load)
        r,offset=arg.split(', [pc, #')
        assert mnemonic.startswith('ldr') and op(add)==('add',r+', pc')
        p=((load+4)&~3)+int(offset[:-1],0)
        return (unpack_from('<I',image,p-BASE)[0]+add+4)&0xffffffff
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        for tag,count in ((SIZE,13),(UPDT,1)):
            actual=db.execute('SELECT s.va,s.text,r.function_va,r.site_va FROM string_tag t '
                              'JOIN string s ON s.va=t.string_va JOIN string_ref r ON r.string_va=s.va '
                              'WHERE t.tag=? ORDER BY s.va',(tag,)).fetchall()
            assert db.execute('SELECT count(*) FROM string_tag WHERE tag=?',(tag,)).fetchone()==(count,)
            expected=[(0x63ee89c4+0x25*i,f'YC: [APL_SIZE] {name} = 0x%x ',0x63753948,0x63753cf8+12*i)
                      for i,name in enumerate(NAMES)] if tag==SIZE else [
                (FMT,'YC: [APL_UPDT] BL_4K2K_FLAG(%d) = 0x%x ',0x63754e34,0x63754ef8)]
            assert actual==expected
            for va,fmt,owner,site in expected:
                pos=va-BASE
                assert image[pos:pos+len(fmt)+1]==fmt.encode()+bytes(1)
                assert pic(site-(8 if site==0x63753cf8 else 6) if tag==SIZE else site-4,site)==va
                assert op(site+(2 if tag==SIZE else 4))==('bl',f'#{LOGGER:#x}') and owner<site
    assert pic(0x63753cde,0x63753ce2)==pic(0x63754ee2,0x63754ee4)==GATE
    assert pic(0x63754eb8,0x63754eba)==TABLE
    assert pic(0x63754ec0,0x63754ec4)==pic(0x63754ec8,0x63754ecc)==FLAG
    assert image[TABLE-BASE:TABLE-BASE+21]==bytes(int(i in (0,1,19,20)) for i in range(21))
    assert op(CHECK)==('cmp','r5, #0x14')
    assert op(CHECK+2)==('bls','#0x63754eb8')
    assert op(WRITE)==('strb','r2, [r3, #1]')
    assert op(0x63754ed2)==('bl','#0x63752f94')
    assert op(0x63754ed8)==('bl','#0x63752fb0')
    assert op(0x63754ede)==('bl','#0x6375271c')
    for ref in refs or ('ffd8e757',):
        grades=json.loads(subprocess.check_output(['git','show',f'{ref}:{SHARD}']))['items']['tags']
        results={r['tag']:(r['strings'],r['state'],r['notes']) for r in grades if r['tag'] in (SIZE,UPDT)}
        assert all(results[t][:2]==(n,'DECOMPILED') and 'E1796' in results[t][2]
                   for t,n in ((SIZE,13),(UPDT,1)))
        occupied=subprocess.run(['git','grep','-l','E2135',ref,'--','docs'],capture_output=True,text=True)
        assert occupied.returncode==1 and not occupied.stdout
    print(json.dumps(dict(image_sha256=SHA,shard='S9R',formats={SIZE:13,UPDT:1},
                          refs=refs or ['ffd8e757'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

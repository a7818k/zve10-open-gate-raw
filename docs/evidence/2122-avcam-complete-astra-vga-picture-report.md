# E2122 — Text of the Astra VGA picture report

E1800 verified the gate and operands at the call to the original reporter. This study follows that call through the original formatter and measures the resulting text. In S9R, the stock image contains a single bracketed VGA marker. The corrected index places its sole format reference in the original function at 0x63b11e1e. The adjacent picture report in the same routine has a different label and reads a different record offset.

| Field | VGA report | Adjacent picture report |
| --- | --- | --- |
| Original format address | 0x63f70f74 | 0x63f70fa3 |
| Four fields in the staged record | u32 at +0x0c, u16 at +0x10, +0x12, +0x14 | u32 at +0x3c, u16 at +0x40, +0x42, +0x44 |
| Original reporter call | 0x63b11ef6 | 0x63b11f20 |
| Printed label | VGA | 40 |

With bit 2 clear at offset +0xf7 of the supplied flag record, the original VGA window skips the entire picture-report block. It reads none of the four picture fields. With bit 2 set, it reads the three halfwords, then the raw word. The original reporter receives its source-file pointer, numeric line 0x21a, format pointer, raw word and three zero-extended halfwords. Its original formatter at 0x63abea24 takes a 256-byte destination and the variadic argument sequence. The raw word appears in unpadded lowercase hexadecimal with a literal 0x prefix. Each halfword prints in decimal, including values above 32767. A representative complete string is `[Astra] StartAll fc_pic[VGA](0xa0bc1234, 640, 480, 512)`.

Each stock extraction reproduced 400 cases. Testing every gate byte gave 128 skips and 128 VGA outputs. Another 72 VGA cases and 72 adjacent-report controls varied one operand independently and exchanged the two record tuples. The neighboring control starts at its own argument-building window. The probe checks the exact input reads, native call arguments, reported length, NUL, untouched destination tail and surrounding stack canaries. On formatted paths it stops at 0x63b1d312 immediately after the original formatter returns. It does not execute report delivery or infer that the printed word points to accessible picture memory. The resulting scope supports SPEC_READY for the local text of the single VGA tag. The adjacent format receives no credit.

## Reproduction

Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. The two stock ILCE-6400 v2.00 images must each be 16,674,456 bytes with base 0x635c6000 and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the two scripts together and use the corrected index containing string references. At revisions 14eada64 and edccaf55 the VGA tag is DECOMPILED. The two result files share SHA-256 `0afcbfd0fd38a13cdcd558d16adfdd93a7dc409dd8e479a607a8f9725056cc0f`.

```sh
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX" 14eada64 edccaf55
python "$PACKET/membership.py" "$IMAGE_B" "$INDEX" 14eada64 edccaf55
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

### verify.py

```python
"""Check the stock Astra VGA and adjacent picture report through native text formatting."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16674456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
VGA, OTHER, SKIP = 0x63b11ed0, 0x63b11f02, 0x63b11f2c
REPORT, FORMAT, READY = 0x63b1d2ec, 0x63abea24, 0x63b1d312
SITE_NAME = 0x63f70d14
FORMATS = (0x63f70f74, 0x63f70fa3)
STACK, PARAM, GATE = 0x13000000, 0x13003000, 0x13004000
SP = STACK + 0x1e00
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63b11000, 0x63b1d000, 0x63ab7000, 0x63ab8000, 0x63ab9000,
        0x63abb000, 0x63abc000, 0x63abd000, 0x63abe000, 0x63abf000,
        0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f70000, LOCALE & ~4095, INIT & ~4095)
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


class PictureReport:
    def __init__(self, image):
        assert __debug__ and len(image) == SIZE and sha256(image).hexdigest() == SHA
        self.image = image
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for address in CODE + DATA:
            permission = u.UC_PROT_READ
            if address in CODE:
                permission |= u.UC_PROT_EXEC
            if address in (LOCALE & ~4095, INIT & ~4095):
                permission |= u.UC_PROT_WRITE
            vm.mem_map(address, 4096, permission)
            vm.mem_write(address, self.original(address, 4096))
        vm.mem_map(STACK, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        for page in (PARAM, GATE):
            vm.mem_map(page, 4096, u.UC_PROT_READ)
            vm.hook_add(u.UC_HOOK_MEM_READ, self.read, begin=page, end=page + 4095)
        for pc in (REPORT, FORMAT, READY, SKIP):
            vm.hook_add(u.UC_HOOK_CODE, self.observe, begin=pc, end=pc)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, self.write)

    def original(self, address, width):
        return self.image[address-BASE:address-BASE+width]

    def read(self, vm, kind, address, width, value, data):
        self.reads.append((address, width))

    def write(self, vm, kind, address, width, value, data):
        inside = lambda a, b: a <= address < address + width <= b
        assert inside(STACK, SP+12) or inside(LOCALE, LOCALE+54) or inside(INIT, INIT+8), hex(address)

    def observe(self, vm, pc, width, data):
        self.seen.append(pc)
        values = tuple(vm.reg_read(reg) for reg in R[:4])
        sp = vm.reg_read(arm.UC_ARM_REG_SP)
        index = self.index
        if pc == REPORT:
            assert values == ((0x21a,0x21d)[index], SITE_NAME, FORMATS[index], self.fields[0])
            assert sp == SP and tuple(unpack('<3I',vm.mem_read(sp,12))) == self.fields[1:]
            assert vm.reg_read(arm.UC_ARM_REG_LR) == (0x63b11efb,0x63b11f25)[index]
        elif pc == FORMAT:
            self.destination = sp+4
            assert values == (self.destination,256,FORMATS[index],SP-4)
            assert unpack('<4I',vm.mem_read(SP-4,16)) == self.fields
        elif pc == READY:
            assert vm.reg_read(R[0]) == len(self.expected)
            assert bytes(vm.mem_read(self.destination,256)) == (self.expected+b'\0').ljust(256,b'\xa5')
            vm.emu_stop()
        else:
            assert pc == SKIP and sp == SP
            vm.emu_stop()

    def run(self, index, mask, first, second):
        vm = self.vm
        self.index, self.fields = index, (first,second)[index]
        word, a, b, c = self.fields
        label = ('VGA','40')[index]
        self.expected = f'[Astra] StartAll fc_pic[{label}](0x{word:x}, {a}, {b}, {c})'.encode('ascii')
        block = bytearray(b'\x3c'*0x60)
        for offset, fields in ((0x0c, first),(0x3c, second)):
            block[offset:offset+10] = pack('<I3H',*fields)
        vm.mem_write(PARAM,bytes(block))
        vm.mem_write(GATE+0xf7,bytes([mask]))
        vm.mem_write(STACK,b'\xa5'*8192)
        for addr,n in ((LOCALE,54),(INIT,8)):
            vm.mem_write(addr,self.original(addr,n))
        for reg in R:
            vm.reg_write(reg,0)
        vm.reg_write(R[4],PARAM)
        vm.reg_write(R[5],GATE if index==0 else SITE_NAME)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        self.reads, self.seen = [], []
        self.destination = None
        vm.emu_start((VGA,OTHER)[index]|1, 0, count=40000)
        taken = index==1 or bool(mask & 4)
        reads = [] if index else [(GATE+0xf7,1)]
        if taken:
            base = PARAM + (0x0c,0x3c)[index]
            reads += [(base+4,2),(base+6,2),(base+8,2),(base,4)]
        assert self.reads == reads
        expected_path = [REPORT,FORMAT,READY] if taken else [SKIP]
        assert self.seen == expected_path and vm.reg_read(arm.UC_ARM_REG_PC)==expected_path[-1]
        assert bytes(vm.mem_read(PARAM,len(block))) == bytes(block)
        assert bytes(vm.mem_read(STACK,32)) == b'\xa5'*32 and bytes(vm.mem_read(SP+12,32)) == b'\xa5'*32
        return self.expected if taken else b''


def verify(path):
    report=PictureReport(Path(path).read_bytes())
    digest=sha256()
    totals=[0,0,0]
    def exercise(index,flags,first,second):
        actual=report.run(index,flags,first,second)
        totals[2 if index else int(bool(actual))]+=1
        digest.update(pack('<BBI3HI3H',index,flags,*first,*second)+actual+b'\0')
    primary=(0xa0bc1234,640,480,512)
    nearby=(0x123400ef,40,30,64)
    for flags in range(256):
        exercise(0,flags,primary,nearby)
    ranges=[(0,1,15,16,255,256,0x7fffffff,0x80000000,0xffffffff),
            (0,1,9,10,255,256,32767,32768,65535)]
    for field, index in product(range(4),range(2)):
        for number in ranges[int(field!=0)]:
            records=[list(primary),list(nearby)]
            records[index][field]=number
            exercise(index,4,tuple(records[0]),tuple(records[1]))
            exercise(index,4,tuple(records[1]),tuple(records[0]))
    return dict(image_sha256=SHA,gate_clear=totals[0],vga_formatted=totals[1],
                adjacent_formatted=totals[2],trials=sum(totals),result_sha256=digest.hexdigest())


if __name__ == '__main__':
    print(json.dumps(verify(sys.argv[1]),indent=2))
```

### membership.py

```python
"""Pin the stock VGA report, neighboring format, caller sites and prior tag credit."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, SIZE, SHA, FORMATS, FORMAT, REPORT, SITE_NAME, SKIP

FOLDER='docs/avcam-map/shards/S9R_residue.json'
OWNER=0x63b11e1e


def verify(path, index, refs):
    data = Path(path).read_bytes()
    assert __debug__ and len(data)==SIZE and sha256(data).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(site):
        i=next(cs.disasm(data[site-BASE:site-BASE+4],site))
        return i.mnemonic,i.op_str
    def pic(load,add,reg):
        kind,args=op(load)
        assert kind=='ldr' and args.startswith(f'{reg}, [pc, #')
        literal=((load+4)&~3)+int(args.split('#')[1][:-1],0)
        assert op(add)==('add',f'{reg}, pc')
        return (unpack_from('<I',data,literal-BASE)[0]+add+4)&0xffffffff
    assert data.count(b'[VGA]')==1
    assert pic(0x63b11ee0,0x63b11ee6,'r5') == SITE_NAME
    assert pic(0x63b11ee2,0x63b11eec,'r2') == FORMATS[0]
    assert pic(0x63b11f06,0x63b11f10,'r2') == FORMATS[1]
    for fmt,label in zip(FORMATS,('VGA','40'),strict=True):
        txt=f'[Astra] StartAll fc_pic[{label}](0x%x, %d, %d, %d)'.encode()+bytes(1)
        assert data[fmt-BASE:fmt-BASE+len(txt)]==txt
    assert data[SITE_NAME-BASE:].startswith(b'FC/Api/fc_api_monitoring.cpp\0')
    assert op(0x63b11ed4)==('tst.w','r3, #4')
    assert op(0x63b11ed8)==('beq',f'#{SKIP:#x}')
    for site in (0x63b11ef6,0x63b11f20):
        assert op(site)==('bl',f'#{REPORT:#x}')
    assert op(0x63b1d30e)==('bl',f'#{FORMAT:#x}')
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT string_va FROM string_tag WHERE tag='VGA'").fetchall()==[(FORMATS[0],)]
        for address,site in zip(FORMATS,(0x63b11eec,0x63b11f10),strict=True):
            assert db.execute('SELECT function_va,site_va FROM string_ref WHERE string_va=?',(address,)).fetchall()==[(OWNER,site)]
    for ref in refs:
        state=json.loads(subprocess.check_output(['git','show',f'{ref}:{FOLDER}']))
        row,=[r for r in state['items']['tags'] if r['tag']=='VGA']
        assert row['strings']==1 and row['state']=='DECOMPILED' and 'E1800' in row['notes']
    return dict(tag='VGA',prior_refs=refs,image_sha256=SHA)


if __name__=='__main__':
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ['14eada64','edccaf55']),indent=2))
```

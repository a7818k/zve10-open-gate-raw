# E2128 — Native text of the SPICA tap, zoom and noise reports

E1816 identified two original diagnostic formats and verified their arguments at entry to the reporter. This study executes the caller windows, the same original reporter and its floating-point formatter. It checks the actual text delivered to the first consumer for the finite numerical inputs described below. Both extractions came from the stock ILCE-6400 v2.00 updater. The unmodified image is 16,674,456 bytes at 0x635c6000, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Report | Original caller window | Format address | Gate |
| --- | --- | --- | --- |
| Tap selection and zoom threshold | 0x63992584 to call 0x639925b0 | 0x63f296fe | Incoming word equals 11 |
| Zoom, noiseY and noiseC | 0x63993d7e to call 0x63993db8 | 0x63f297af | Context byte at +0x11 equals 11 |

The first site selects tap 1 when the supplied binary32 zoom is below the supplied threshold and tap 2 otherwise. It prints both numerical inputs with six decimal places and prints two signed words after the Zoom marker. The second site prints zoom, noiseY and a calculated noiseC with six decimal places. For noiseC, the native converts the unsigned count to binary32, multiplies it by a binary32 scale, rounds at that precision, then widens to binary64 for the report. The two signed words come from private record +0x768 and +0x76c. In 67 formatted cases, the resulting text distinguishes that calculation from multiplying the original integer by the scale in binary64. One observed tap report reads `YC: SA SPICA TapStep:1, Zoom:0.750000, ZoomTH:1.250000, [Zoom]640/480`.

For each enabled case the replay checks the original registers and aligned stack operands at 0x6393ff0c. It compares the entire 129-byte output buffer, including the terminating NUL and padding, and the native returned length at 0x6393ff30. The first consumer receives the original buffer, length and message class. The probe stops before that consumer at 0x6393f794. The decimal conversion uses its original instructions, packaged locale and stock-initialized numerical workspace. The inputs, stack and numerical workspace are private to each trial.

Each extraction reproduced 772 trials. The tap path formatted 97 and skipped 257. The noise path formatted 163 and skipped 255. Inputs cover all 256 gate bytes, two 32-bit gates with low byte 11, less/equal/greater tap comparisons, signed zero, fractional values, signed output words, and unsigned counts including 16777217. All generated strings fit the report buffer. Non-finite floating inputs, subsequent delivery, the source of the caller's staged live values and optical noise performance lie outside the measured contract.

The corrected stock index contains two tagged strings for Zoom and one for Vol. The noise format contains both tags. Its automatic function-to-string index misses both addresses. The membership check resolves the original Thumb literal-and-add pairs separately. In the indexed code ranges it finds exactly the two observed narrow r0 PC-relative pairs with a preceding load within 32 halfwords. No raw absolute pointer word equals either format address. Both tags advance from DECOMPILED to SPEC_READY for their local finite-value reporting contract. No function receives credit.

## Reproduction

Save the scripts together and use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Run from the repository root with the corrected stock index and the two independently extracted inputs. The two receipts share SHA-256 `4768c8fd00247b48f92891e5f6d7cc2df15bf57c539b9809eb191643f6bca5ed`.

```sh
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX" ffd8e757 8e932fc4
python "$PACKET/membership.py" "$IMAGE_B" "$INDEX" ffd8e757 8e932fc4
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

### verify.py

```python
"""Reproduce the original finite SPICA tap and noise reports through native decimal formatting."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack, unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16674456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
TAP, NOISE = 0x63992584, 0x63993d7e
LOGGER, FORMATTED, OUTPUT = 0x6393ff0c, 0x6393ff30, 0x6393f794
SKIP = (0x639925b4, 0x63993dbc)
FMT = (0x63f296fe,0x63f297af)
STACK, REGIONS, CONTEXT = 0x13000000,0x13005000,0x13006000
SP = STACK+0x3c00
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = (0x63992000,0x63993000,0x63994000,0x6393f000,0x63ab7000,0x63ab8000,
        0x63ab9000,0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,
        0x63ac1000,0x63ac2000,0x63ac3000,0x63ac4000,0x635d8000,0x635d9000)
DATA = (0x63dd2000,0x63e39000,0x63e3a000,0x63ed8000,0x63f29000,0x643a9000,
        0x64166000,0x643aa000,0x6455e000)
# Source-initialized scratch and state used by the original decimal conversion.
MUTABLE = ((0x64166578,0x64166eb8),(0x643aa2c0,0x643aa2f6),
           (0x6455e6d4,0x6455e6dc),(0x6455e73c,0x6455e740))


def f32(x):
    return unpack('<f',pack('<f',x))[0]


def signed(word):
    return word-(1<<32) if word>=1<<31 else word


class Reports:
    def __init__(self,im):
        assert __debug__ and len(im)==SIZE and sha256(im).hexdigest()==SHA
        assert unpack_from('<I',im,0x6455e73c-BASE)[0]==0x641665b8
        self.im=im
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for p in CODE+DATA:
            mode=u.UC_PROT_READ
            if p in CODE: mode|=u.UC_PROT_EXEC
            if any(p==a&~4095 for a,b in MUTABLE): mode|=u.UC_PROT_WRITE
            vm.mem_map(p,4096,mode)
            vm.mem_write(p,im[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,0x4000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        for p in (REGIONS,CONTEXT):
            vm.mem_map(p,4096,u.UC_PROT_READ)
            vm.hook_add(u.UC_HOOK_MEM_READ,self.read,begin=p,end=p+4095)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        for pc in (LOGGER,FORMATTED,OUTPUT,*SKIP):
            vm.hook_add(u.UC_HOOK_CODE,self.stop,begin=pc,end=pc)

    def read(self,vm,typ,addr,size,value,_):
        self.reads.append((addr,size))

    def write(self,vm,typ,addr,size,value,_):
        assert STACK<=addr<addr+size<=SP+24 or any(a<=addr<addr+size<=b for a,b in MUTABLE),hex(addr)

    def stop(self,vm,pc,size,_):
        self.path.append(pc)
        sp=vm.reg_read(arm.UC_ARM_REG_SP)
        words=[vm.reg_read(r) for r in R[:4]]
        if pc==LOGGER:
            assert sp==SP and words[0]==FMT[self.noise]
            assert vm.reg_read(arm.UC_ARM_REG_LR)==SKIP[self.noise]|1
            if not self.noise: assert words[1]==self.tap
            assert pack('<II',*words[2:])==pack('<d',self.zoom)
            assert bytes(vm.mem_read(sp,len(self.stack_args)))==self.stack_args
        elif pc==FORMATTED:
            assert words[0]==len(self.expected)
            self.buffer=sp
            assert bytes(vm.mem_read(sp,129))==(self.expected+b'\0').ljust(129,b'\0')
        elif pc==OUTPUT:
            assert words[:3]==[1,self.buffer,len(self.expected)] and sp==self.buffer
            assert bytes(vm.mem_read(sp,129))==(self.expected+b'\0').ljust(129,b'\0')
            vm.emu_stop()
        else:
            assert pc==SKIP[self.noise] and sp==SP
            vm.emu_stop()

    def run(self,noise,gate,zoom,threshold,y,count,scale,pair):
        vm=self.vm
        self.noise=noise
        self.reads,self.path=[],[]
        self.buffer=None
        self.zoom=f32(zoom)
        threshold,y,scale=map(f32,(threshold,y,scale))
        value=f32(f32(count)*scale)
        self.tap=1 if self.zoom<threshold else 2
        a,b=pair
        if noise:
            self.stack_args=pack('<ddII',y,value,a,b)
            text=f'YC: SA SPICA [Vol]zoom:{self.zoom:.6f}, noiseY:{y:.6f}, noiseC:{value:.6f}, [Zoom]{signed(a)}/{signed(b)}'
        else:
            self.stack_args=pack('<dII',threshold,a,b)
            text=f'YC: SA SPICA TapStep:{self.tap}, Zoom:{self.zoom:.6f}, ZoomTH:{threshold:.6f}, [Zoom]{signed(a)}/{signed(b)}'
        self.expected=text.encode('ascii')
        assert len(self.expected)<128
        for start,end in MUTABLE:
            vm.mem_write(start,self.im[start-BASE:end-BASE])
        vm.mem_write(STACK,b'\xa5'*0x4000)
        vm.mem_write(REGIONS+0x768,pack('<II',a,b))
        vm.mem_write(CONTEXT+0x11,bytes([gate&255]))
        for reg in R:vm.reg_write(reg,0)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        for r,x in ((13,self.zoom),(14,threshold),(16,y),(17,scale),(18,self.zoom)):
            vm.reg_write(getattr(arm,f'UC_ARM_REG_S{r}'),unpack('<I',pack('<f',x))[0])
        for r,x in ((0,count),(1,a),(2,b),(3,CONTEXT if noise else gate),(4,REGIONS)):
            vm.reg_write(R[r],x)
        vm.emu_start((NOISE if noise else TAP)|1,0,count=120000)
        active=(gate&255 if noise else gate)==11
        assert self.path==([LOGGER,FORMATTED,OUTPUT] if active else [SKIP[noise]]),self.path
        assert vm.reg_read(arm.UC_ARM_REG_PC)==self.path[-1]
        expected_reads=[(CONTEXT+0x11,1)] if noise else []
        if noise and active:expected_reads.extend(((REGIONS+0x768,4),(REGIONS+0x76c,4)))
        assert self.reads==expected_reads
        assert vm.mem_read(STACK,32)==b'\xa5'*32 and vm.mem_read(SP+24,32)==b'\xa5'*32
        return self.expected if active else b''


def run(path):
    vm=Reports(Path(path).read_bytes())
    digest=sha256()
    n=[0,0,0,0]
    distinguish=0
    def trial(noise,gate,z,t,y,count,s,pair):
        nonlocal distinguish
        out=vm.run(noise,gate,z,t,y,count,s,pair)
        n[2*noise+int(bool(out))]+=1
        if noise and out and format(f32(f32(count)*f32(s)),'.6f')!=format(count*f32(s),'.6f'):
            distinguish+=1
        digest.update(pack('<BIff fIf II',noise,gate,z,t,y,count,s,*pair)+out+b'\0')
    pairs=((0,1),(640,480),(0xffffffff,0x80000000),(0x7fffffff,0x00000fff))
    for gate in (*range(256),0x10b,0x1000b):
        for noise in (False,True):trial(noise,gate,0.75,1.25,0.25,29,0.3,pairs[1])
    for z,t,pair in product((0.0,-0.0,0.125,1.0,1.25,2.9),(0.0,1.0,1.25,2.9),pairs):
        trial(False,11,z,t,0,0,0,pair)
    for z,y,count,scale,pair in product((0.25,2.9),(-0.0,0.9),(0,7,29,65535,16777217),
                                        (0.125,0.3),pairs):
        trial(True,11,z,0,y,count,scale,pair)
    assert distinguish>0
    print(json.dumps(dict(image_sha256=SHA,tap_skips=n[0],tap_text=n[1],noise_skips=n[2],
                          noise_text=n[3],trials=sum(n),single_precision_discriminators=distinguish,
                          report_digest=digest.hexdigest()),indent=2))


if __name__=='__main__':
    run(sys.argv[1])
```

### membership.py

```python
"""Verify both tagged formats and their original PC-relative operands in SPICA."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack,unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, SIZE, SHA, FMT, LOGGER


def r0_pairs(image, start, end):
    """Enumerate narrow r0 literal/add pairs for these two strings within 32 halfwords."""
    sites=[]
    code_start=start-BASE
    count=code_start
    while True:
        site=image.find(b'\x78\x44',count,end-BASE)
        if site==-1: break
        count=site+1
        if site&1:continue
        for load in range(max(code_start,site-64),site,2):
            opcode=unpack_from('<H',image,load)[0]
            if opcode>>8!=0x48:continue
            pool=((load+4)&~3)+4*(opcode&255)
            target=(unpack_from('<I',image,pool)[0]+BASE+site+4)&0xffffffff
            if target in FMT:sites.append((BASE+load,BASE+site,target))
    return sites


def verify(path,index,refs):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
    tap,noise=FMT
    fmt_text=(b'YC: SA SPICA TapStep:%d, Zoom:%f, ZoomTH:%f, [Zoom]%d/%d',
              b'YC: SA SPICA [Vol]zoom:%f, noiseY:%f, noiseC:%f, [Zoom]%d/%d')
    for addr,txt in zip(FMT,fmt_text,strict=True):
        assert image[addr-BASE:addr-BASE+len(txt)+1]==txt+b'\0'
        assert image.count(txt+b'\0')==1 and image.count(pack('<I',addr))==0
    assert image.count(b'[Zoom]')==2 and image.count(b'[Vol]')==1
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(site):
        i=next(cs.disasm(image[site-BASE:site-BASE+4],site))
        return i.mnemonic,i.op_str
    for site in (0x639925b0,0x63993db8):
        assert op(site)==('bl',f'#{LOGGER:#x}')
    assert op(0x63992584)==('vcmpe.f32','s13, s14')
    assert op(0x63993d86)==('vcvt.f32.u32','s15, s14')
    assert op(0x63993d8a)==('vmul.f32','s17, s15, s17')
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        for tag,want in (('Vol',[noise]),('Zoom',[tap,noise])):
            assert [r[0] for r in db.execute('SELECT string_va FROM string_tag WHERE tag=? ORDER BY string_va',(tag,))]==want
        for addr in FMT:
            assert not db.execute('SELECT 1 FROM string_ref WHERE string_va=?',(addr,)).fetchall()
        sites=[]
        for start,end in db.execute("SELECT start_va,end_va FROM region WHERE kind='code'"):
            sites.extend(r0_pairs(image,start,end))
        assert sorted(sites)==[(0x6399259a,0x639925a2,tap),(0x63993d94,0x63993d96,noise)],sites
        for start,size in ((0x63992540,300),(0x63993c14,1628)):
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(start,)).fetchall()==[(size,'code','prologue')]
    for ref in refs:
        d=json.loads(subprocess.check_output(['git','show',ref+':docs/avcam-map/shards/S9R_residue.json']))
        rows={r['tag']:(r['state'],r['strings']) for r in d['items']['tags'] if r['tag'] in ('Vol','Zoom')}
        assert rows=={'Vol':('DECOMPILED',1),'Zoom':('DECOMPILED',2)}
    return dict(image_sha256=SHA,formats=[hex(a) for a in FMT],matched_r0_pairs=len(sites),refs=refs)


if __name__=='__main__':
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ['ffd8e757','8e932fc4']),indent=2))
```

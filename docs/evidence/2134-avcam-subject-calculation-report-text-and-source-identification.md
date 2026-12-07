# E2134 — Subject-calculation report text and source identification

On the ILCE-6400 v2.00 stock image (16,674,456 bytes, base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`), E1804 verified the operands sent to the subject-result reporter. This study follows the original formatting and source-name lookup for both formats.

| Tag and caller window | Values rendered | Native observations per extraction |
| --- | --- | ---: |
| `Calc`, `updateResultByBeta`, from `0x63b02be6` | Four binary32 inputs, each widened to binary64 and printed with six decimal places | 48 |
| `Calc`, `startCalc`, from `0x63b02d4e` | Two signed words and three pairs from record offsets +0x28/+0x2c, +0x34/+0x38 and +0x40/+0x44, each printed with one decimal place | 288 |

All 336 fixtures execute the original reporter at `0x63b1d2ec` and formatter at `0x63abea24`. A host oracle checks the incoming aligned arguments, the return length, the complete text and the terminating NUL in the 256-byte local buffer. The tested values cover both signs of zero, signed integer extremes, binary32 rounding, and positive and negative fractional values. For example, the first start report ends with `(0.0, -0.0),(0.1, -0.1),(0.2, 0.8)`.

Both sites pass the stock source label `FC/aed/result_calculator.cpp`. Its bytes match none of the 100 stock names in the reporter's pointer table at `0x64561cf8`. Each trace verifies 100 original comparison calls in table order, then observes the native fallback index `0xffff` through the packed source argument. The first subsequent handoff at `0x63d404a4` receives `(3, 5, 0xffff01ce)` for the beta report and `(3, 5, 0xffff01de)` for the start report. Execution stops on entry. The caller's decision to produce the report and the later use of the formatted text are outside the measured local contract.

The corrected stock index counts two formats for `Calc` and one each for `updateResultByBeta` and `startCalc`. Its string-reference table resolves only the beta format. The membership verifier resolves both original Thumb PC-relative references and matches them to their caller instructions. The three S9R tags advance from DECOMPILED to SPEC_READY for these finite-value reports.

## Reproduction

Save the two scripts together. From the repository root, run `python verify.py IMAGE` and `python membership.py IMAGE STOCK_INDEX ffd8e757 73d1cca5`. Repeat both commands on the second stock extraction. Both native receipts have SHA-256 `41e1aa2a98e67bfb67900ffa9c3aa6f3a106425856cbb69062cdfde8ef1964c9`. The replay uses Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Each trial uses a private stack, record, and stock-initialized decimal workspace.

### verify.py

```python
"""Replay both original finite subject-result reports through formatting and source lookup."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16674456
SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
REPORTER, FORMAT_RETURN, COMPARE_CALL, HANDOFF = 0x63b1d2ec, 0x63b1d312, 0x63b1d31e, 0x63d404a4
SOURCE, TABLE = 0x63f6f2e7, 0x64561cf8
ENTRIES, CALLS = (0x63b02be6, 0x63b02d4e), (0x63b02c16, 0x63b02da6)
FORMATS, LINES = (0x63f6f304, 0x63f6f351), (0x1ce, 0x1de)
STACK, SP, RECORD = 0x13000000, 0x13003c00, 0x13005000
OFFSETS = (0x28, 0x2c, 0x34, 0x38, 0x40, 0x44)
CODE = (0x63b02000,0x63b1d000,0x63d40000,0x63ab7000,0x63ab8000,
        0x63ab9000,0x63aba000,0x63abb000,0x63abc000,0x63abd000,0x63abe000,
        0x63abf000,0x63ac1000,0x63ac2000,0x63ac3000,0x63ac4000,0x635d8000,0x635d9000)
DATA = (0x63dd2000,0x63e39000,0x63e3a000,0x63ed8000,0x63f6f000,0x63f70000,
        0x63f71000,0x63f72000,0x64561000,0x643a9000,0x64166000,0x643aa000,0x6455e000)
MUTABLE = ((0x64166578,0x64166eb8),(0x64166eb8,0x64166ebc),(0x643aa2c0,0x643aa2f6),
           (0x6455e6d4,0x6455e6dc),(0x6455e73c,0x6455e740))
R = [getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]


def single(value):
    return unpack('<f', pack('<f', value))[0]


def signed(word):
    return word if word < 1 << 31 else word - (1 << 32)


class Replay:
    def __init__(self, path):
        self.image = image = Path(path).read_bytes()
        assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
        assert (unpack_from('<I',image,0x63b1d374-BASE)[0]+0x63b1d316)&0xffffffff == TABLE
        self.names = unpack_from('<100I', image, TABLE-BASE)
        def name(address):
            off = address-BASE
            assert 0 <= off < len(image)
            return image[off:image.index(0,off)]
        assert name(SOURCE)==b'FC/aed/result_calculator.cpp'
        assert all(name(ptr)!=name(SOURCE) for ptr in self.names)
        vm = self.vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page in CODE + DATA:
            perms = u.UC_PROT_READ
            if page in CODE:
                perms |= u.UC_PROT_EXEC
            if any(page==lo&~4095 for lo,hi in MUTABLE):
                perms |= u.UC_PROT_WRITE
            vm.mem_map(page,4096,perms)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(STACK,0x4000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RECORD,4096,u.UC_PROT_READ)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.record_read,begin=RECORD,end=RECORD+4095)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        for pc in (REPORTER,FORMAT_RETURN,COMPARE_CALL,HANDOFF):
            vm.hook_add(u.UC_HOOK_CODE,self.observe,begin=pc,end=pc)

    def write(self,vm,kind,addr,size,value,data):
        assert STACK<=addr<addr+size<=SP+56 or any(lo<=addr<addr+size<=hi for lo,hi in MUTABLE), hex(addr)

    def record_read(self,vm,kind,addr,size,value,data):
        self.reads.append((addr-RECORD,size))

    def observe(self,vm,pc,size,data):
        sp = vm.reg_read(arm.UC_ARM_REG_SP)
        regs = [vm.reg_read(r) for r in R[:4]]
        if pc==REPORTER:
            assert not self.visits and sp==SP
            assert regs[:3]==[LINES[self.kind],SOURCE,FORMATS[self.kind]]
            assert vm.reg_read(arm.UC_ARM_REG_LR)==(CALLS[self.kind]+4)|1
            if self.kind:
                assert regs[3]==self.a
            assert bytes(vm.mem_read(SP,len(self.args)))==self.args
        elif pc==FORMAT_RETURN:
            assert self.visits==[REPORTER] and regs[0]==len(self.expected)
            assert sp==SP-0x138
            buf=bytes(vm.mem_read(sp+4,256))
            assert buf[:len(self.expected)+1]==self.expected+b'\0', (buf,self.expected)
        elif pc==COMPARE_CALL:
            assert self.visits==[REPORTER,FORMAT_RETURN]
            assert regs[:2]==[SOURCE,self.names[len(self.lookups)]]
            self.lookups.append(regs[1])
            return
        else:
            assert pc==HANDOFF and self.visits==[REPORTER,FORMAT_RETURN]
            assert self.lookups==list(self.names)
            assert regs[:3]==[3,5,0xffff0000|LINES[self.kind]]
            assert bytes(vm.mem_read(sp+4,len(self.expected)+1))==self.expected+b'\0'
            vm.emu_stop()
        self.visits.append(pc)

    def run(self,kind,values,a,s):
        self.kind, self.a = kind,a
        values=tuple(map(single,values))
        doubles=pack('<'+'d'*len(values),*values)
        if kind:
            self.args=pack('<I',s)+b'\xa5'*4+doubles
            pairs=tuple(zip(values[::2],values[1::2]))
            self.expected=(f'[Calc][startCalc][A={signed(a)},S={signed(s)}] '+
                           ','.join(f'({x:3.1f}, {y:3.1f})' for x,y in pairs)).encode('ascii')
        else:
            self.args=doubles
            self.expected=('[Calc][updateResultByBeta] beta_scale=%.6f, gain=%.6f, lowLimit=%.6f, HighLimit=%.6f'%values).encode('ascii')
        assert len(self.expected)<256
        vm=self.vm
        self.reads,self.visits,self.lookups=[],[],[]
        for lo,hi in MUTABLE:
            vm.mem_write(lo,self.image[lo-BASE:hi-BASE])
        vm.mem_write(STACK,b'\xa5'*0x4000)
        for reg in R:
            vm.reg_write(reg,0)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        if kind:
            for off,val in zip(OFFSETS,values,strict=True):
                vm.mem_write(RECORD+off,pack('<f',val))
            vm.reg_write(R[4],a)
            vm.reg_write(R[0],s)
            vm.reg_write(R[5],RECORD)
        else:
            for reg,val in zip([arm.UC_ARM_REG_S16,arm.UC_ARM_REG_S17,arm.UC_ARM_REG_S18,R[0]],values,strict=True):
                vm.reg_write(reg,unpack('<I',pack('<f',val))[0])
        vm.emu_start(ENTRIES[kind]|1,0,count=160000)
        assert self.visits==[REPORTER,FORMAT_RETURN,HANDOFF] and vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF
        assert self.reads==([(off,4) for off in OFFSETS] if kind else [])
        assert vm.mem_read(STACK,32)==b'\xa5'*32 and vm.mem_read(SP+56,32)==b'\xa5'*32
        return self.expected


def verify(path):
    replay=Replay(path)
    values=(0.0,-0.0,0.1,-0.1,0.25,0.75,-1.25,-2.75,3.125,27.375,
            1/3,-1/3,255.9375,640.125,0.00000095,-0.00001525)
    words=(0,1,0x80000000,0xffffffff,0x7fffffff,0x10001)
    receipts=[]
    for kind in (0,1):
        digest=sha256()
        count=0
        examples=[]
        for step in (1,3,7):
            for i in range(len(values)):
                args=tuple(values[(i+step*j)%len(values)] for j in range(6 if kind else 4))
                for j in (range(len(words)) if kind else (0,)):
                    a,s=words[j],words[(i+j+1)%len(words)]
                    out=replay.run(kind,args,a,s)
                    digest.update(pack('<II',a,s)+pack('<'+'f'*len(args),*args)+out+b'\0')
                    if len(examples)<1:
                        examples.append(out.decode())
                    count+=1
        receipts.append(dict(reports=count,source_comparisons_per_report=100,source_index=65535,
                             formatter_length_and_terminator_checked=True,example=examples[0],sha256=digest.hexdigest()))
    print(json.dumps(dict(image_sha256=SHA,updateResultByBeta=receipts[0],startCalc=receipts[1]),indent=2))


if __name__=='__main__':
    verify(sys.argv[1])
```

### membership.py

```python
"""Check the complete indexed tag membership and the two original report call sites."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CALLS, FORMATS, REPORTER, SHA, SOURCE


def check(path, index, refs):
    im=Path(path).read_bytes()
    assert __debug__ and sha256(im).hexdigest()==SHA
    decoder=Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(site):
        ins=next(decoder.disasm(im[site-BASE:site-BASE+4],site))
        return ins.mnemonic,ins.op_str

    def address(load,add,reg):
        mnemonic,operands=op(load)
        assert mnemonic=='ldr' and operands.startswith(reg+', [pc, #')
        assert op(add)==('add',reg+', pc')
        pool=((load+4)&~3)+int(operands.split('#')[1][:-1],0)
        return (unpack_from('<I',im,pool-BASE)[0]+add+4)&0xffffffff

    uses={'Calc':FORMATS,'updateResultByBeta':FORMATS[:1],'startCalc':FORMATS[1:]}
    native=((0x63b02bea,0x63b02bf6,0x63b02bf0,0x63b02bf8),
            (0x63b02d4e,0x63b02d54,0x63b02d50,0x63b02d56))
    for (sl,sa,fl,fa),fmt,call in zip(native,FORMATS,CALLS,strict=True):
        assert address(sl,sa,'r1')==SOURCE and address(fl,fa,'r2')==fmt
        assert op(call)==('bl',f'#{REPORTER:#x}')
    assert op(0x63b1d30e)==('bl','#0x63abea24')
    assert op(0x63b1d31e)==('blx','#0x63aba128')
    assert op(0x63b1d32a)==('movw','r7, #0xffff')
    assert op(0x63b1d336)==('bl','#0x63d404a4')
    with sqlite3.connect(Path(index).resolve().as_uri()+'?immutable=1&mode=ro',uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        for tag,formats in uses.items():
            rows=db.execute('SELECT string_va FROM string_tag WHERE tag=? ORDER BY string_va',(tag,))
            assert tuple(va for va, in rows)==formats
            assert im.count(f'[{tag}]'.encode())==len(formats)
        for va,size in ((0x63b02aa8,500),(0x63b02d30,144)):
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(va,)).fetchall()==[(size,'code','prologue')]
        refs0=db.execute('SELECT function_va,site_va FROM string_ref WHERE string_va=?',(FORMATS[0],)).fetchall()
        assert refs0==[(0x63b02aa8,0x63b02bf8)]
        assert not db.execute('SELECT 1 FROM string_ref WHERE string_va=?',(FORMATS[1],)).fetchall()
    for ref in refs:
        shard=json.loads(subprocess.check_output(['git','show',ref+':docs/avcam-map/shards/S9R_residue.json']))
        grades={r['tag']:(r['state'],r['strings']) for r in shard['items']['tags'] if r['tag'] in uses}
        assert grades=={tag:('DECOMPILED',len(fmt)) for tag,fmt in uses.items()}
    return dict(formats=list(map(hex,FORMATS)),refs=refs,tags=sorted(uses))


if __name__=='__main__':
    print(json.dumps(check(sys.argv[1],sys.argv[2],sys.argv[3:] or ['ffd8e757','73d1cca5']),indent=2))
```

# E2138 — Original image parameter and preview report paths

E1829 identified five preview-report sites at logger entry. The original ILCE-6400 v2.00 image also contains a second output-parameter format. This study resolves all six formats, checks which can be the first report reached from the original function entry, and measures the numerical predicates controlling two of those decisions.

| S9R tag | Call sites | First-report conditions |
| --- | --- | --- |
| `SetParam` | `0x6377e65c` and `0x6377e6c6` | The first uses bit 0 of flag byte +5. With that byte's low nibble clear, an unequal current and previous mode and bit 0 of flag byte +4 produce the second report. |
| `StartZpdPre` | `0x6377e96a` and `0x6377e9c0` | The first uses bit 4 of flag byte +7. With that byte's high nibble clear, an unequal mode and bit 4 of flag byte +6 produce the second report. |
| `SetZpdPreOutParams` | `0x6377eb00` and `0x6377eb36` | Bit 0 of byte +11 prints the ID, pattern and an opaque word in lowercase hexadecimal. With bits 0–2 clear, the original state predicate either produces a resource-number report or allows the function to return. |

The first four sites print signed words. The test enters the complete parameter and preview routines at `0x6377e624` and `0x6377e93c` and gives each site 64 opportunities to produce the first formatted output. All 256 cases reach their predicted handoff. For the second sites, the original instructions bypass the earlier report and each intervening optional call. Different upper mode bits distinguish the current and previous values even when their low halves match.

The output-parameter study enters the complete function at `0x6377ead4`. The native writer at `0x63780c40` copies bit 0 of a supplied control word into the existing state word, preserving the other 31 bits. The original report predicate reads that word through the prepared object and tests bit 0. When enabled, the second site reads the full word at record +4 and renders `IMG:[SetZpdPreOutParams]Last frame misfire?:Resource%d`. The recorded result characterizes the local resource-number diagnostic. It does not identify a physical misfire. The packaged object link is zero; the verifier stages the object in private RAM. The word labelled `axiAddr` is only formatted as a number.

Of 5,120 primary trials, 2,112 produced complete reports, 2,624 returned or took a quiet or equal branch, and 384 stopped at the first intervening helper call. That last group is recorded separately. Across all six sites, the verifier checks exact original record reads, the formatter arguments, the entire 129-byte output buffer, its returned length and the first handoff. Each report stops at `0x6393f794` before delivery. The original packaged global pointers select the ordinary owner and gate records.

Two indexed S9R functions also have independent return receipts. The 24-byte routine at `0x63cd6820` returns one if the two words at record offsets +8 and +12 differ, or zero if they match. The 20-byte routine at `0x63cd7ca4` returns bit 0 of the linked state word as zero or one. Each completed 256 calls, with the expected reads, return register, stack pointer and preserved registers. E1829 attributed its earlier comparisons to the tags only. The helpers and bit writer without an exact index start receive no new credit.

`SetParam` and `StartZpdPre` advance to SPEC_READY for the independently reachable first-report paths above. `SetZpdPreOutParams` advances from LOCATED to DECOMPILED. The two optional helper paths and continuation after a prior report remain open. The two exact predicate entries advance from UNMAPPED to SPEC_READY.

## Reproduction

Use the 16,674,456-byte ILCE-6400 v2.00 ORIL image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts together. From the repository root run `python verify.py IMAGE` and `PYTHONPATH=. python membership.py IMAGE STOCK_INDEX ffd8e757`. Repeat on a second independently extracted image. Membership accepts additional pre-change revisions, including `6d743e06`. Both extractions gave receipt SHA-256 `f6a65e75c4bef92085f9e8bd7ee1eb4ea1da3e177ee5f70fd6ddd39b2b71411d` with Python assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7.

### verify.py

```python
"""Verify six stock preview diagnostics with private numerical records."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16674456
SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
LOGGER, FORMATTED, OUTPUT = 0x6393ff0c,0x6393ff30,0x6393f794
FLAG, OWNER = 0x64040240,0x641e3d10
STACK, SP, REC, IMAGE_STATE, RET = 0x13000000,0x13001e00,0x13003000,0x13100000,0x13004000
STATE = IMAGE_STATE+0x99110
GATE_PTR, OWNER_PTR = 0x645aba54,0x645ac740
R=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]
ENTRY=(0x6377e634,0x6377e68a,0x6377e94c,0x6377e998,0x6377ead4)
CALL=(0x6377e65c,0x6377e6c6,0x6377e96a,0x6377e9c0,0x6377eb00,0x6377eb36)
FMT=(0x63ef2730,0x63ef2755,0x63ef27d9,0x63ef27f6,0x63ef2849,0x63ef2876)
DONE=(0x6377e660,0x6377e6ca,0x6377e96e,0x6377e9c4)
EQUAL={1:0x6377e702,3:0x6377e9f2}
HELP=(0x6377eb0e,0x6377eb1c)
WRITER=0x63780c40
FIELDS=((0,8,44),(0,12,8,44),(0,8),(0,8),(0,),(4,))
TEXT=('IMG:[SetParam]id%d, mode%d repType%d','IMG:[SetParam]id%d, mode%d->%d repType%d',
      'IMG:[StartZpdPre]id%d mode%d','IMG:[StartZpdPre]id%d, mode%d',
      'IMG:[SetZpdPreOutParams]id%d,ptn%d,axiAddr%x','IMG:[SetZpdPreOutParams]Last frame misfire?:Resource%d')
CODE=(0x6377e000,0x63780000,0x63cd6000,0x63cd7000,0x6393f000,0x63ab7000,0x63ab8000,
      0x63ab9000,0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,
      0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63ef2000,0x645ab000,0x645ac000,
      FLAG&~4095,OWNER&~4095,0x643aa000,0x6455e000)
MUTABLE=((0x643aa2c0,0x643aa2f6),(0x6455e6d4,0x6455e6dc))


def signed(x):
    return x if x < (1<<31) else x-(1<<32)


class Replay:
    def __init__(self,image):
        assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
        self.direct=False
        self.image=image
        for addr,fmt in zip(FMT,TEXT,strict=True):
            assert image[addr-BASE:addr-BASE+len(fmt)+1]==fmt.encode()+b'\0'
        for slot,want in ((GATE_PTR,FLAG),(OWNER_PTR,OWNER),(OWNER+4,0),(0x63780c3c,0x99110),(0x63780c4c,0x99110)):
            assert unpack_from('<I',image,slot-BASE)[0]==want
        vm=self.vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page in CODE+DATA:
            perms=u.UC_PROT_READ
            if page in CODE: perms|=u.UC_PROT_EXEC
            if any(page==lo&~4095 for lo,hi in MUTABLE): perms|=u.UC_PROT_WRITE
            vm.mem_map(page,4096,perms)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(REC,4096,u.UC_PROT_READ)
        vm.mem_map(STATE&~4095,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RET,4096,u.UC_PROT_EXEC)
        vm.mem_write(OWNER+4,pack('<I',IMAGE_STATE))
        for page in (REC,FLAG&~4095,OWNER&~4095,STATE&~4095,GATE_PTR&~4095,OWNER_PTR&~4095):
            vm.hook_add(u.UC_HOOK_MEM_READ,self.read,begin=page,end=page+4095)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        for pc in (LOGGER,FORMATTED,OUTPUT,*DONE,*EQUAL.values(),*HELP,RET):
            vm.hook_add(u.UC_HOOK_CODE,self.observe,begin=pc,end=pc)

    def read(self,vm,kind,addr,width,value,data):
        self.reads.append((addr,width))

    def write(self,vm,kind,addr,width,value,data):
        if self.producer:
            assert (addr,width)==(STATE,4)
            self.writes.append(value&0xffffffff)
        else:
            assert STACK<=addr<addr+width<=SP+4 or any(lo<=addr<addr+width<=hi for lo,hi in MUTABLE),hex(addr)

    def observe(self,vm,pc,width,data):
        if self.producer or self.direct:
            assert pc==RET
            vm.emu_stop()
            return
        regs=[vm.reg_read(r) for r in R[:4]]
        sp=vm.reg_read(arm.UC_ARM_REG_SP)
        if self.whole and self.entry in (1,3) and pc==DONE[self.entry-1]:
            self.first_skips+=1
            return
        self.events.append(pc)
        if pc==LOGGER:
            assert self.report is not None
            assert regs[0]==FMT[self.report] and self.args[:3]==regs[1:1+min(3,len(self.args))]
            assert vm.reg_read(arm.UC_ARM_REG_LR)==(CALL[self.report]+4)|1
            assert sp==self.report_sp
            if len(self.args)==4:
                assert bytes(vm.mem_read(sp,4))==pack('<I',self.args[3])
        elif pc==FORMATTED:
            assert regs[0]==len(self.text)
            self.buffer=sp
            assert bytes(vm.mem_read(sp,129))==(self.text+b'\0').ljust(129,b'\0')
        elif pc==OUTPUT:
            assert regs[:3]==[1,self.buffer,len(self.text)] and sp==self.buffer
            assert bytes(vm.mem_read(sp,129))==(self.text+b'\0').ljust(129,b'\0')
            vm.emu_stop()
        else:
            assert self.report is None and pc==self.end
            assert sp==SP-(32 if pc in HELP else 0)
            vm.emu_stop()

    def predicate(self,entry,left,right):
        vm=self.vm
        self.producer=False
        self.direct=True
        self.reads=[]
        saved=[(0x38291004*i)&0xffffffff for i in range(4,12)]
        for reg,val in zip(R[4:12],saved,strict=True): vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.mem_write(STACK,b'\xa5'*8192)
        if entry==0x63cd6820:
            vm.mem_write(REC+8,pack('<II',left,right))
            vm.reg_write(R[0],REC)
            expected,reads,frame=int(left!=right),[(REC+8,4),(REC+12,4)],16
        else:
            assert entry==0x63cd7ca4
            vm.mem_write(STATE,pack('<I',left))
            vm.reg_write(R[0],OWNER)
            expected,reads,frame=left&1,[(OWNER+4,4),(STATE,4)],8
        vm.emu_start(entry|1,0,count=64)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==expected and self.reads==reads
        assert [vm.reg_read(reg) for reg in R[4:12]]==saved
        assert vm.mem_read(SP-frame-16,16)==b'\xa5'*16 and vm.mem_read(SP,16)==b'\xa5'*16
        self.direct=False
        return expected

    def run(self,site,gate,record,pattern,opaque,old,control,whole=False):
        vm=self.vm
        self.producer=site==4
        self.writes,self.reads,self.events=[],[],[]
        vm.mem_write(STACK,b'\xa5'*8192)
        for reg in R: vm.reg_write(reg,0)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        if self.producer:
            vm.mem_write(STATE,pack('<I',old))
            vm.reg_write(R[0],IMAGE_STATE)
            vm.reg_write(R[1],control)
            vm.emu_start(WRITER|1,0,count=10)
            value=(old&0xfffffffe)|(control&1)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and self.writes==[value]
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and self.reads==[(STATE,4)]
            assert bytes(vm.mem_read(STATE,4))==pack('<I',value)
            self.reads.clear()
        self.producer=False
        self.entry=site
        self.whole=whole
        self.first_skips=0
        self.report_sp=SP-(32 if site==4 else (40 if site<2 else 24) if whole else 0)
        self.buffer=None
        for lo,hi in MUTABLE: vm.mem_write(lo,self.image[lo-BASE:hi-BASE])
        for off,val in record.items(): vm.mem_write(REC+off,pack('<I',val))
        off=(5,4,7,6,11)[site]
        vm.mem_write(FLAG+off,bytes((gate,)))
        for idx,val in ((0,0),(1,REC),(2,pattern),(3,opaque),(4,FLAG),(5,REC),(6,REC)):
            vm.reg_write(R[idx],val)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        reads=[]
        if whole:
            assert site<4
            reads.append((GATE_PTR,4))
            if site in (1,3):
                earlier=(5 if site==1 else 7)
                vm.mem_write(FLAG+earlier,bytes([0xf0 if site==1 else 0x0f]))
                reads.extend([(FLAG+earlier,1)]*4)
        report=None
        end=None
        if site==4:
            reads += [(GATE_PTR,4),(FLAG+off,1)]
            if gate&1:
                report=4
            else:
                reads.append((FLAG+off,1))
                if gate&2:
                    end=HELP[0]
                else:
                    reads.append((FLAG+off,1))
                    if gate&4:
                        end=HELP[1]
                    else:
                        reads.extend(((OWNER_PTR,4),(OWNER+4,4),(STATE,4)))
                        if control&1:
                            report=5
                        else:
                            end=RET
        else:
            if site in EQUAL: reads.extend(((REC+8,4),(REC+12,4)))
            if site in EQUAL and record[8]==record[12]:
                end=EQUAL[site]
            else:
                reads.append((FLAG+off,1))
                if gate & (1 if site<2 else 16):
                    report=site
                else:
                    end=DONE[site]
        self.report,self.end=report,end
        self.text=b''
        if report is not None:
            reads.extend((REC+f,4) for f in FIELDS[report])
            self.args=[record[f] for f in FIELDS[report]]
            if report==4: self.args.extend((pattern,opaque))
            display=[signed(x) for x in self.args]
            if report==4: display[-1]=opaque
            self.text=(TEXT[report]%tuple(display)).encode('ascii')
        entry=(0x6377e624 if site<2 else 0x6377e93c) if whole else ENTRY[site]
        vm.emu_start(entry|1,0,count=60000)
        assert self.first_skips==int(whole and site in (1,3))
        assert self.events==([LOGGER,FORMATTED,OUTPUT] if report is not None else [end])
        assert vm.reg_read(arm.UC_ARM_REG_PC)==self.events[-1]
        assert self.reads==reads,(self.reads,reads)
        assert vm.mem_read(STACK,32)==b'\xa5'*32 and vm.mem_read(SP+4,32)==b'\xa5'*32
        return report,self.text,end


def verify(path):
    replay=Replay(Path(path).read_bytes())
    digest=sha256()
    counts=[0]*6
    quiet=0
    stops={}
    words=(0,1,0x10001,0x7fffffff,0x80000000,0xffffffff,0x0000ffff,0xfffe0001)
    for site in range(5):
        for flag in range(256):
            for j in range(4):
                i=(flag+j)%len(words)
                mode=words[(i+1)%8]
                record={0:words[i],4:words[(i+5)%8],8:mode,12:mode if j%2==0 else mode^0x10000,44:words[(i+3)%8]}
                pattern=words[(i+2)%8]
                opaque=words[(i+4)%8]
                control=(0,1,0xfffffffe,0xffffffff)[j]
                report,text,end=replay.run(site,flag,record,pattern,opaque,words[i],control)
                if report is not None:
                    counts[report]+=1
                else:
                    if end in HELP: stops[hex(end)]=stops.get(hex(end),0)+1
                    else: quiet+=1
                digest.update(pack('<BBB8I',site,flag,j,*record.values(),pattern,opaque,control)+text+b'\0'+pack('<I',end or 0))
    entry_digest=sha256()
    first_reports=[0]*4
    for site in range(4):
        for i,val in enumerate(words):
            for j,second in enumerate(words):
                fields={0:val,4:second,8:val,12:val^(1<<(j+16)),44:second}
                flag=(1 if site<2 else 16)|(j<<5)
                reported,text,end=replay.run(site,flag,fields,0,0,0,0,whole=True)
                assert reported==site and end is None
                first_reports[site]+=1
                entry_digest.update(bytes((site,i,j))+text+b'\0')
    pred_digest=sha256()
    pairs=0
    bit_cases=0
    native_words=(*words,0x100,0x101,0x10000,0x01000000,0xff00ff00,0x00ff00ff,0x55555555,0xaaaaaaaa)
    for left in native_words:
        for right in native_words:
            result=replay.predicate(0x63cd6820,left,right)
            pred_digest.update(pack('<IIB',left,right,result))
            pairs+=1
        for low in range(16):
            val=(left&0xfffffff0)|low
            result=replay.predicate(0x63cd7ca4,val,0)
            pred_digest.update(pack('<IB',val,result))
            bit_cases+=1
    print(json.dumps(dict(image_sha256=SHA,formatted=counts,quiet_or_equal=quiet,
                          extra_first_reports_from_entry=first_reports,whole_entry_sha256=entry_digest.hexdigest(),
                          predicate_returns=[pairs,bit_cases],predicate_sha256=pred_digest.hexdigest(),
                          first_unexecuted_helper=stops,native_flag_writes=1024,trace_sha256=digest.hexdigest()),indent=2))


if __name__=='__main__':
    verify(sys.argv[1])
```

### membership.py

```python
"""Match the six preview formats and two numerical predicates to their exact stock entries."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CALL,FMT,LOGGER,SHA

TAGS={'SetParam':('DECOMPILED',FMT[:2]),'StartZpdPre':('DECOMPILED',FMT[2:4]),
      'SetZpdPreOutParams':('LOCATED',FMT[4:])}
PRED={0x63cd6820:(24,((0x6377e68c,0x6377e626),(0x6377e8be,0x6377e866),(0x6377e99a,0x6377e942))),
      0x63cd7ca4:(20,((0x6377e37c,0x6377e1ac),(0x6377eb24,0x6377ead4)))}


def check(path,index,refs):
    im=Path(path).read_bytes()
    assert __debug__ and sha256(im).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(im[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    def word(va):return unpack_from('<I',im,va-BASE)[0]
    for site,fmt in zip(CALL,FMT,strict=True):
        assert insn(site)==('bl',f'#{LOGGER:#x}')
        assert insn(site-2)==('add','r0, pc')
        op,args=insn(site-4)
        assert op=='ldr' and args.startswith('r0, [pc, #')
        pool=(site&~3)+int(args.split('#')[1][:-1],0)
        assert (word(pool)+site+2)&0xffffffff==fmt
    assert insn(0x6377eb28)==('cbz','r0, #0x6377eb4a')
    assert insn(0x6377eb2c)==('bl','#0x63cd645c')
    assert insn(0x63780c44)==('bfi','r2, r1, #0, #1')
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for tag,(_,formats) in TAGS.items():
            assert list(db.execute('select string_va from string_tag where tag=? order by string_va',(tag,)))==[(f,) for f in formats]
            assert im.count(f'[{tag}]'.encode())==len(formats)
        xrefs=[db.execute('select site_va from string_ref where string_va=?',(f,)).fetchall() for f in FMT]
        assert xrefs==[[],[(CALL[1]-2,)],[(CALL[2]-2,)],[],[],[(CALL[5]-2,)]]
        for va,(size,sites) in PRED.items():
            assert domains.get(va,'9R')=='9R'
            assert db.execute('select size,region,origins from function where va=?',(va,)).fetchall()==[(size,'code','prologue')]
            assert db.execute('select site_va,caller_va,kind from call_edge where callee_va=? order by site_va',
                              (va,)).fetchall()==[(at,owner,'bl') for at,owner in sites]
            assert all(insn(at)==('bl',f'#{va:#x}') for at,owner in sites)
    for ref in refs:
        shard=json.loads(subprocess.check_output(['git','show',ref+':docs/avcam-map/shards/S9R_residue.json']))
        assert {r['tag']:(r['state'],r['strings']) for r in shard['items']['tags'] if r['tag'] in TAGS}=={
            t:(state,len(formats)) for t,(state,formats) in TAGS.items()}
        for ledger in ('leaf-functions','setting-functions'):
            rows=subprocess.check_output(['git','show',f'{ref}:docs/avcam-map/{ledger}.jsonl'],text=True)
            assert all(int(str(r['va']),0) not in PRED for r in map(json.loads,rows.splitlines()))
        for va in PRED:
            result=subprocess.run(['git','grep','-il',f'{va:x}',ref,'--','docs'],capture_output=True,text=True)
            assert result.returncode in (0,1)
            paths=[line.partition(':')[2] for line in result.stdout.splitlines()]
            assert all(va==0x63cd6820 and (p.startswith('docs/evidence/1829-') or p=='docs/avcam-map/shards/S9R_residue.json') for p in paths),paths
            if paths:
                [record]=[p for p in paths if p.startswith('docs/evidence/')]
                assert 'No command or function credit is proposed.' in subprocess.check_output(['git','show',f'{ref}:{record}'],text=True)
    return dict(image_sha256=SHA,formats=[hex(f) for f in FMT],predicates=[hex(v) for v in PRED],baselines=refs)


if __name__=='__main__':
    print(json.dumps(check(sys.argv[1],sys.argv[2],sys.argv[3:] or ['ffd8e757']),indent=2))
```

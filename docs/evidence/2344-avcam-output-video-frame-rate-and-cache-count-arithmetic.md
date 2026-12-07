# E2344 — OUTPUT V frame-rate and cache-count arithmetic

The stock 364-byte S9R function at `0x63685386` prepares the original `[OUTPUT V  ]frame_rate` and `[OUTPUT V  ]cache_num` reports. The former reads the word prepared at SP+0x3c. The latter reads the stored cache word and labels a separate SP+0x34 result `AuNum/sec`. These field attributions come from the original report operand instructions. The replay executes from the exact entry to `0x636853d2`, immediately before its first logger-setup BL. The corrected index has no direct incoming edge for this containing function. Its display fields give local provenance independently of any enclosing source attribution.

Let `p` be the private object pointer, with an admitted offset in r3. The native path prepares three results.

- It reads byte `p[r3]` and calls `0x636708e0` at `0x63685394`. The original PC-relative table at `0x63dddd50` contains the ten words `24, 24, 25, 30, 50, 60, 100, 120, 200, 240`, with zero returned for selectors above nine. The result is the word at SP+0x3c.
- It calls `0x63685328` at `0x636853b0` with `p`. The child selects from the same values using byte +0x8f1dc, except that selectors 2 and 3 produce 50 and 60 when byte +0x8f164 is nonzero. Values above nine produce zero. This result is the word at SP+0x34.
- The original multiplies the second value by unsigned byte +0x8f1e7 and divides by ten using the stock unsigned divider. It negates the truncated quotient and stores the low word at object +0x8f17c. At the stop PC r0 and r11 both hold the non-negated quotient.

Each extraction verifies 2,592 exact entry windows using all ten distinct selector positions, out-of-range byte controls, zero and nonzero mode bytes, and six weight bytes. Assertions check child arguments, the three ordered typed stores, the stock table identity, the stack depth at the stop and the numerical result. The output record and scratch stack words are private. The one exact indexed owner advances from UNMAPPED to LOCATED for its original numerical preparation. The later reports and whole-function return remain outside the evidence. The numerical lookups have genuine original BL targets and no exact corrected index rows.

## Separate `fps` observation

The two canonical S9R `fps` formats analyzed by E1800 keep their DECOMPILED grade. CODEC V uses the record at incoming r1. Its caller `0x63675e98` prepares the rate at SP+0x38 and passes SP+0x20 to the reporter owner at `0x63675ff4`. Configuration byte +0x52 equal to one selects the same original ten-word rate lookup using configuration byte +0x48. The other path copies the unsigned halfword at configuration +0x4e. For TSKVIDENC, the original reporting owner obtains its rate at offset +0x18 of incoming r1. Its record producer remains unverified.

Separately, both exact `%3d[fps]` literals render the expected signed decimal and suffix in the E2340 post-header formatting window. The helper passes 0x1ec bytes of text capacity from the local 0x200-byte record and stops at `0x639d3dfa` immediately after the stock formatter returns. Each extraction covers 22 values per literal, including normal rates and boundary controls to distinguish signed interpretation and minimum width from a maximum width. Each trial consumes one argument word, checks the returned length and NUL and preserves the output tail. Neither report's earlier sequential calls nor header creation or delivery execute. The formatter witnesses justify the exact text observation independently of the remaining report chain and incoming rate provenance.

## Reproduction

Use Python assertions, Unicorn 2.1.4 and Capstone 5.0.7 binding (5.0.9 distribution). Save the two Python fences together and run from the repository root. The arithmetic probe uses the SHA-pinned E1858 replay fence. Membership uses the corrected 58,144-entry index. Both independent ILCE-6400 v2.00 extractions contain a 16,674,456-byte stock ORIL at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f c324a9fe
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f c324a9fe
```

The matching receipts have SHA-256 `e353098b2e784fd073871f46e6dc569180945c8189736a5f7a234c6ab842d87a`.

### verify.py

```python
"""Scout the stock decimal formatter from its local, post-header argument window."""
from itertools import product
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START,FORMAT,STOP=0x639d3dec,0x63abea24,0x639d3dfa
FORMATS={0x63eb05d0:b"[CODEC V   ]input_frame_rate                = %3d[fps]",
         0x63f4d078:b"[TSKVIDENC ] .input_frame_rate          = %3d[fps]"}
STACK=0x13000000
SP=STACK+0x1e00
DEST=STACK+0x800
LOCALE,INIT=0x643aa2c0,0x6455e6d4
CODE=(0x639d3000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,
      0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,LOCALE & ~4095,INIT & ~4095)
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))


def probe(raw,literal,rate):
    assert __debug__ and sha256(raw).hexdigest()==SHA
    actual=FORMATS[literal]
    assert raw[literal-BASE:literal-BASE+len(actual)+1]==actual+b"\0"
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in CODE+DATA+(literal&~4095,):
        permission=u.UC_PROT_READ
        if page in CODE:
            permission|=u.UC_PROT_EXEC
        if page in (LOCALE&~4095,INIT&~4095):
            permission|=u.UC_PROT_WRITE
        vm.mem_map(page,4096,permission)
        vm.mem_write(page,raw[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*8192)
    pointer=literal
    vm.mem_write(SP+0x20,pack("<II",pointer,SP+0x44))
    vm.mem_write(SP+0x44,pack("<i",rate))
    vm.reg_write(R[4],DEST)
    vm.reg_write(R[5],0x14)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    calls=[]
    operands=[]

    def run(cpu,pc,size,_):
        if pc==STOP:
            cpu.emu_stop()
        if pc==FORMAT:
            assert [cpu.reg_read(r) for r in R[:4]]==[DEST,0x1ec,pointer,SP+0x44]
            calls.append(pc)
        if pc&~4095==START&~4095:
            assert START<=pc<=STOP,hex(pc)

    def write(cpu,kind,a,n,value,_):
        assert any(lo<=a<a+n<=hi for lo,hi in (
            (DEST,DEST+0x1ec),(SP-4096,SP),(LOCALE,LOCALE+54),(INIT,INIT+8))),hex(a)

    def read(cpu,kind,address,width,value,_):
        operands.append((address-(SP+0x44),width))

    vm.hook_add(u.UC_HOOK_MEM_READ,read,begin=SP+0x44,end=SP+0x4f)
    vm.hook_add(u.UC_HOOK_CODE,run)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    vm.emu_start(START|1,0,count=40000)
    expected=actual.replace(b"%3d",f"{rate:3d}".encode())
    assert calls==[FORMAT] and vm.reg_read(arm.UC_ARM_REG_PC)==STOP
    assert vm.reg_read(R[0])==len(expected)
    assert vm.mem_read(DEST-8,0x1fc)==b"\xa5"*8+(expected+b"\0").ljust(0x1f4,b"\xa5")
    assert operands==[(0,4)], operands
    return expected.decode()


ENTRY,ARITH_STOP=0x63685386,0x636853d2
RATE,ACCESS=0x636708e0,0x63685328
RATE_TABLE=0x63dddd50
RATES=(24,24,25,30,50,60,100,120,200,240)


def verify_arithmetic():
    path=Path("docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md")
    source,=re.findall(r"^### replay.py\n\n```python\n(.*?)^```",path.read_text(),re.M|re.S)
    assert sha256(source.encode()).hexdigest()=="0cfd3361e9008626e5e2fdb4178b529d275a750c38c2b1776ad2c8b522e7c95a"
    h={"__name__":"e1858_replay"}
    exec(compile(source,str(path),"exec"),h)
    raw=h["DATA"]
    def words(addr,n):
        return unpack_from("<"+"I"*n,raw,addr-BASE)
    assert RATE_TABLE==0x636708ea+words(0x636708f4,1)[0]
    assert words(RATE_TABLE,10)==RATES
    assert words(0x6368537c,2)==(0x8f1dc,0x8f164)
    assert words(0x636854b0,1)==(0x8f17c,)
    obj=h["A"]
    sp=h["SP"]-0x68
    rate_field,access_field=sp+0x3c,sp+0x34
    trim=obj+0x8f17c
    trim_offset=words(0x636854a8,1)[0]
    code=((ENTRY,ARITH_STOP),(RATE,0x636708f2),(ACCESS,0x6368537a),h["UDIV"])
    original=((RATE_TABLE,RATE_TABLE+40),(0x636708f4,0x636708f8),
              (0x6368537c,0x63685384),(0x636854a4,0x636854bc))
    scratch=tuple((p,p+4) for p in (rate_field,access_field,trim))
    selector_offset=0x8f1dc
    mode_offset=0x8f164
    digest=sha256()
    cases=0
    for selector,codeword,mode,weight in product((0,1,2,3,4,5,6,7,8,9,10,255),
            (0,1,2,3,4,5,6,7,8,9,10,255),(0,1,255),(0,1,9,10,37,255)):
        rate=RATES[selector] if selector<len(RATES) else 0
        access=((24,24,50 if mode else 25,60 if mode else 30,50,60,100,120,200,240)[codeword]
                if codeword<len(RATES) else 0)
        quotient=access*weight//10
        unsigned=(-quotient)&0xffffffff
        fields=((obj+0x23,selector),(obj+selector_offset,codeword),(obj+mode_offset,mode),
                (obj+trim_offset,weight))
        result,writes,calls,_,outputs,registers=h["replay"](
            ENTRY,{0:obj,1:0x23501000,2:0x10230000,3:0x23},code,
            readonly=tuple((address,address+1) for address,_ in fields),original=original,scratch=scratch,
            staged=tuple((address,bytes([value])) for address,value in fields)
                   +tuple((addr,b"\xa5"*4) for addr,_ in scratch),
            stop=ARITH_STOP,limit=320,stack_bytes=0x88,stack_delta=-0x68,calls=(RATE,ACCESS,h["UDIV"][0]))
        assert [(entry,args[0]) for entry,args in calls]==[(RATE,selector),(ACCESS,obj),(h["UDIV"][0],access*weight)]
        assert calls[-1][1][1]==10 and result==quotient and registers[11]==quotient
        assert writes==[(rate_field,4,rate),(access_field,4,access),(trim,4,unsigned)],writes
        assert outputs==[pack("<I",n) for n in (rate,access,unsigned)]
        digest.update(repr((selector,codeword,mode,weight,rate,access,unsigned)).encode())
        cases+=1
    return dict(windows=cases,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    data=Path(sys.argv[1]).read_bytes()
    cases=(0,1,9,10,23,24,25,29,30,50,59,60,99,100,120,240,999,1000,-1,-100,-2147483648,2147483647)
    texts={hex(p):[probe(data,p,n) for n in cases] for p in FORMATS}
    print(json.dumps({"image":SHA,"arithmetic":verify_arithmetic(),"format_cases":2*len(cases),
                      "format_sha256":sha256(json.dumps(texts,sort_keys=True).encode()).hexdigest()},sort_keys=True))
```

### membership.py

```python
"""Verify the exact OUTPUT V owner, local numerical edges and prior attribution."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from tools.research import avcam_shards
from verify import ACCESS, ARITH_STOP, BASE, ENTRY, FORMATS, RATE, SHA

REFS=("edd7be1f","c324a9fe")
EDGES=((0x63685394,RATE),(0x636853b0,ACCESS),(0x636853c4,0x635d9b28))
OUTPUT_FORMAT=b"[OUTPUT V  ]frame_rate = %d, VES = %d, cpb = %llu, trace = %llu"


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(raw,index,refs):
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    assert all(op(pc)==("bl",f"#{dst:#x}") for pc,dst in EDGES)
    assert op(ARITH_STOP)==("bl","#0x639d3d68")
    assert op(0x636853cc)==("str.w","r3, [r4, sb]")
    assert op(0x6368543c)==("ldr","r0, [sp, #0x3c]")
    assert op(0x63685490)==("str.w","ip, [sp, #0x20]")
    assert op(0x63675f6e)==("bl",f"#{RATE:#x}")
    assert op(0x63675f7a)==("str","r3, [sp, #0x38]")
    assert op(0x63675ff4)==("bl","#0x6367464c")
    for addr,fmt in FORMATS.items():
        assert raw[addr-BASE:addr-BASE+len(fmt)+1]==fmt+b"\0"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (364,"code","prologue")]
        assert not db.execute("select va from function where va in (?,?)",(RATE,ACCESS)).fetchall()
        assert db.execute("select caller_va,callee_va from call_edge where site_va in (?,?,?) order by site_va",
                          tuple(pc for pc,_ in EDGES)).fetchall()==[(ENTRY,dst) for _,dst in EDGES]
        for site,fragment in ((0x63685428,OUTPUT_FORMAT),(0x63685478,b"AuNum/sec")):
            text,=db.execute("select text from string_ref join string on string.va=string_va "
                             "where function_va=? and site_va=?",(ENTRY,site)).fetchone()
            assert fragment in text.encode()
    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for kind in ("leaf-functions","setting-functions"):
            rows=git("show",f"{commit}:docs/avcam-map/{kind}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in rows)
        found=subprocess.run(["git","grep","-il",f"{ENTRY:x}",commit,"--","docs/evidence",
                              "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        assert found.returncode==1 and not found.stdout and not found.stderr
        shard=json.loads(git("show",f"{commit}:docs/avcam-map/shards/S9R_residue.json"))
        row,=[row for row in shard["items"]["tags"] if row["tag"]=="fps"]
        assert row["state"]=="DECOMPILED" and row["strings"]==2 and "E1800" in row["notes"]
        audited.append(commit)
    return dict(image=SHA,indexed_size=364,domain="9R",refs=audited,tag="DECOMPILED")


if __name__=="__main__":
    print(json.dumps(check(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

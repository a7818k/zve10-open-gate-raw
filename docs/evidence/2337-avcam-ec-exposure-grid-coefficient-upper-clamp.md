# E2337 — EC exposure-grid coefficient upper clamp

The stock 88-byte S9R entry `0x63bc657c` limits 63 unsigned coefficients in a private exposure record. The photographic attribution comes from the original EC path documented by E2172 and E2182. The caller `0x63bc7668` calls `0x63bc6e78` at `0x63bc7936`. That routine copies a halfword to record +0x3f8 at `0x63bc6e80` and enters `0x63bc6b90` at `0x63bc6f8a`. This worker calls the clamp at `0x63bc6bc0` and `0x63bc6bfa`. The index's automatic `CheckSetHdrLevel` reference at `0x63bc6d70` is unsupported. Its preceding literal and ADD PC resolve to `0x63f7bafc`, distinct from the actual named string at `0x63f85d4a`.

For private aligned records, the original bypasses all grid access when record byte +0x80a equals one. Otherwise it reads byte +0x0b through the original slot `0x645a3504` and root `0x6442feb0`. Exact one there also bypasses the grid. Values other than one take the active route when the other gate allows it. Both bypasses preserve the record and return its address in r0.

The active path passes fixed exponent `0x330` and the unsigned halfword at record +0x3f8 to the original E2182 numerical dependency `0x639400ec`. Its original slot `0x645a3144` selects table `0x64590384`. Entry `0x30` contributes low halfword 9096 at `0x64590444`. For halfword input `s`, the cap is the low 32 bits of `(65536 + 9096) × s`, logically shifted right 13. The stock product first wraps at 57,549. The clamp walks seven rows of nine words at +0xfc, row stride 0x24. It writes the cap only when the old word is strictly greater under an unsigned comparison. It returns the cap in r0. The complete private record is checked against the oracle, including adjacent bytes and the configuration fields.

Each extraction verifies 1,620 direct returns and 18 original caller windows. The latter prepare r0 from the worker's r4, run the real BL and stop immediately after return at `0x63bc6bc4` or `0x63bc6bfe`. Across both types of runs per extraction, there are 816 active cases, 822 bypasses and 22,842 checked ordered stores. Active cases include 90 full-grid writes, 90 without writes, 166 wrapped products and mixed grids with below/equal/above values at successive positions. The instrumented pass uses the E0657 Unicorn ITSTATE correction at the single conditional store `0x63bc65ae`. A second pass with memory hooks disabled and no CPSR edits reproduces the return, call arguments, preserved registers and final bytes for all 1,638 cases.

One exact S9R row advances from UNMAPPED to SPEC_READY for this local numerical contract. The neighboring worker, the unindexed exponent start and the HDRLevel tag have no new credit. Prepared fixtures test the stored field types, boundary arithmetic and both gates. The live coefficient domains, bypass-state producer and downstream photographic effects are outside this evidence.

## Reproduction

Save both Python fences together and run from the repository root with assertions enabled. The verifier depends on the SHA-pinned E1858 replay fence and Unicorn 2.1.4. Membership uses the corrected 58,144-entry index and Capstone 5.0.7 binding (5.0.9 distribution). Both independent ILCE-6400 v2.00 stock ORIL files contain 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 4b502d9e
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 4b502d9e
```

The matching receipt SHA-256 is `0b1523d99960bb7066c4b8a33b35b133d097e2cb69aedd74b6e3c272a3332224`.

### verify.py

```python
"""Replay the original EC exposure coefficient-grid upper clamp."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack_into, unpack_from

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,EXPONENT=0x63bc657c,0x639400ec
FLAG_SLOT,FLAG_ROOT=0x645a3504,0x6442feb0
EXP_SLOT,EXP_TABLE=0x645a3144,0x64590384
LOOKUP=EXP_TABLE+4*0x30
WINDOWS=((0x63bc6bbe,0x63bc6bc4),(0x63bc6bf6,0x63bc6bfe))

def stock(path):
    assert __debug__
    raw=Path(path).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw


def authenticate(data):
    word=lambda va: unpack_from("<I",data,va-BASE)[0]
    assert 0x63bc658c+word(0x63bc65cc)==0x645a21e4
    assert 0x645a21e4+word(0x63bc65d0)==FLAG_SLOT and word(FLAG_SLOT)==FLAG_ROOT
    assert 0x639400f6+word(0x63940198)==0x645a21e4
    assert 0x645a21e4+word(0x6394019c)==EXP_SLOT and word(EXP_SLOT)==EXP_TABLE
    assert data[FLAG_ROOT+11-BASE]==0
    return unpack_from("<H",data,LOOKUP-BASE)[0]


def harness():
    path=Path("docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md")
    source,=re.findall(r"^### replay.py\n\n```python\n(.*?)^```",path.read_text(),re.M|re.S)
    assert sha256(source.encode()).hexdigest()=="0cfd3361e9008626e5e2fdb4178b529d275a750c38c2b1776ad2c8b522e7c95a"
    # E0657 correction at the one stock conditional store. Replay every case
    # independently without memory hooks to check that the workaround is neutral.
    anchor="    def memory(machine,kind,addr,n,value,_):\n"
    assert source.count(anchor)==1
    source=source.replace(anchor,anchor+"""        cpsr=vm.reg_read(arm.UC_ARM_REG_CPSR)
        if cpsr & 0x0600fc00:
            pc=vm.reg_read(arm.UC_ARM_REG_PC)
            assert pc==0x63bc65ae and kind==u.UC_MEM_WRITE
            vm.reg_write(arm.UC_ARM_REG_CPSR,cpsr & ~0x0600fc00)
""")
    env={"__name__":"e1858_replay"}
    exec(compile(source,str(path),"exec"),env)
    return env


def verify(h):
    low=authenticate(h["DATA"])
    base=h["A"]
    scratch=((base,base+0x810),)
    original=((0x63bc65cc,0x63bc65d4),(0x63940198,0x639401a0),
              (FLAG_SLOT,FLAG_SLOT+4),(EXP_SLOT,EXP_SLOT+4),(LOOKUP,LOOKUP+2))
    counts=Counter()
    digest=sha256()

    def trial(scale,local,global_,profile,window=None):
        coeff=(0x10000+low)*scale
        cap=(coeff&0xffffffff)//8192
        seed=bytearray(b"\xa6"*0x810)
        pack_into("<H",seed,0x3f8,scale)
        seed[0x80a]=local
        pattern=(0,max(cap-1,0),cap,cap+1,0x80000000,0xffffffff,cap//2)
        for i in range(63):
            value=(pattern[(i+profile)%len(pattern)] if profile<7
                   else cap+1 if profile==7 else cap)
            pack_into("<I",seed,0xfc+4*i,value)
        expect=seed.copy()
        bypass=local==1 or global_==1
        stores=[]
        for i in range(63):
            offset=0xfc+4*i
            old=unpack_from("<I",seed,offset)[0]
            if not bypass and old>cap:
                stores.append((base+offset,4,cap))
                pack_into("<I",expect,offset,cap)
        code=((ENTRY,0x63bc65cc),(EXPONENT,0x63940146))
        regs={i:0x71930000+i for i in range(4,12)}
        entry=ENTRY
        stop=h["RET"]
        if window:
            entry,stop=window
            regs[4]=base
            code+=((entry,stop),)
        else:
            regs[0]=base
        arguments=dict(readonly=((FLAG_ROOT+11,FLAG_ROOT+12),),
                       scratch=scratch,original=original,
                       staged=((base,seed),(FLAG_ROOT+11,bytes([global_]))),
                       limit=800,stack_bytes=48,stop=stop,calls=(ENTRY,EXPONENT))
        result,writes,calls,pcs,after,registers=h["replay"](entry,regs,code,**arguments)
        assert result==(base if bypass else cap) and writes==stores and after==[expect]
        clean=h["replay"](entry,regs,code,trace_memory=False,**arguments)
        assert (clean[0],clean[2],clean[4],clean[5])==(result,calls,after,registers)
        counts["no_memory_hook_replays"]+=1
        if window and entry==WINDOWS[1][0]:
            regs[6]=base
        assert registers[4:12]==tuple(regs[i] for i in range(4,12))
        assert [(pc,args[0]) for pc,args in calls]==(
            [(ENTRY,base)] if bypass else [(ENTRY,base),(EXPONENT,0x330)])
        if not bypass:
            assert calls[-1][1][1]==scale and pcs.count(0x63bc65a6)==63
        else:
            assert 0x63bc65a6 not in pcs
        assert (0x63bc6590 in pcs)==(local!=1)
        counts["caller_windows" if window else "native_returns"]+=1
        counts["bypass" if bypass else "active"]+=1
        counts["active_wrapped_product"]+=not bypass and coeff>=2**32
        counts["actual_stores"]+=len(stores)
        counts["active_no_stores"]+=not bypass and not stores
        counts["active_all_stores"]+=len(stores)==63
        digest.update(repr((entry,scale,local,global_,profile,result,writes)).encode())

    boundary=(2**32+(0x10000+low)-1)//(0x10000+low)
    scales=(0,1,2,13,128,255,256,257,1023,4096,32767,boundary-1,boundary,boundary+1,65535)
    for scale,local,global_,profile in product(scales,(0,1,2,255),(0,1,2),range(9)):
        trial(scale,local,global_,profile)
    for window,(local,global_),scale in product(WINDOWS,((0,0),(1,0),(0,1)),(1,boundary,65535)):
        trial(scale,local,global_,4,window)
    return dict(image_sha256=SHA,stock_fraction=low,wrap_boundary=boundary,
                counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(harness()),sort_keys=True))
```

### membership.py

```python
"""Authenticate the exact exposure grid entry, original callers and prior grade."""
import json
from pathlib import Path
import sqlite3
import subprocess
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, EXPONENT, SHA, authenticate, stock

REFS=("edd7be1f","4b502d9e")
EDGES=((0x63bc6bc0,0x63bc6b90),(0x63bc6bfa,0x63bc6b90))


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(raw,index,refs):
    fraction=authenticate(raw)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    assert op(0x63bc7936)==("bl","#0x63bc6e78")
    assert op(0x63bc6f8a)==("bl","#0x63bc6b90")
    assert op(0x63bc6e80)==("strh.w","r1, [r4, #0x3f8]")
    assert op(0x63bc659e)==("bl",f"#{EXPONENT:#x}")
    assert op(0x63bc65ae)==("str","r0, [r1, #-0x4]")
    assert op(0x63bc6d64)==("ldr","r2, [pc, #0x100]")
    assert op(0x63bc6d6e)==("add","r2, pc")
    assert 0x63bc6d72+unpack_from("<i",raw,0x63bc6e68-BASE)[0]==0x63f7bafc
    assert raw[0x63f85d4a-BASE:0x63f85d4a-BASE+17]==b"CheckSetHdrLevel\0"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (88,"code","prologue")]
        assert db.execute("select size from function where va=?",(EXPONENT,)).fetchall()==[]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall()==[(pc,owner,"bl") for pc,owner in EDGES]
        assert all(op(pc)==("bl",f"#{ENTRY:#x}") for pc,_ in EDGES)
    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for kind in ("leaf-functions","setting-functions"):
            rows=git("show",f"{commit}:docs/avcam-map/{kind}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in rows)
        found=subprocess.run(["git","grep","-il",f"{ENTRY:x}",commit,"--","docs/evidence",
                              "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        assert found.returncode==1 and not found.stdout and not found.stderr
        assert "0x63bc7668" in git("show",f"{commit}:docs/evidence/2182-avcam-exposure-grid-coefficient-scale-and-status.md")
        audited.append(commit)
    return dict(image=SHA,indexed_size=88,domain="9R",refs=audited,stock_fraction=fraction)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

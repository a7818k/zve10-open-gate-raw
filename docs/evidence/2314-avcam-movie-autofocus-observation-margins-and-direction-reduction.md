# E2314 — Movie autofocus observation margins and direction reduction

E2240 and E2242 established the MovieContrastAF observation selector. E2311 verified the two-observation sum at `0x63cebd2a` and located the two callers that use it. This study executes both complete callers through their native returns and separately verifies their shared score reducer. All three exact starts have corrected S9R index rows.

| Stock entry | Indexed bytes | Original attribution |
| --- | ---: | --- |
| `0x637d6900` | 168 | First slot `0x644fb7b0` of `Camera::LC::MovieContrastAF::CDirMode_yama_l` |
| `0x637d69a8` | 210 | First slot `0x644fb910` of `Camera::LC::MovieContrastAF::CDirMode_yama_s` |
| `0x63ceb1f8` | 102 | Direct original calls at `0x637d6928` and `0x637d69d0` |

Both methods first take the low halfword of the original sum of observation words at +0x150 and +0x220. The original selector uses bank A at `0x641f6074` when its halfword at `0x640c4b70` is 1 or 2. Otherwise it uses bank C at `0x641f65a4` through a stock pointer. The `yama_l` comparison also uses that selected bank. The `yama_s` comparison always uses A through its fixed getter. The independent oracle separates the initial sum bank from the comparison bank.

| Configuration byte at `0x640c4a8f` | Score | Comparison base | Reference | Minimum incoming age |
| --- | --- | --- | --- | --- |
| Zero | Initial low halfword | Low 32 bits of +0x1f0 and +0x120 added | Word at +0x280 | 3 |
| Nonzero | Initial low halfword after the shared reducer | Low 32 bits of +0x50, +0x120 and +0x1f0 added | Word at +0x270 | 9 if the word at `0x640c4abc` is at most 3, else 6 |

The incoming age in r2, comparison base and reference use unsigned word comparisons. If the age reaches the minimum and reference is strictly greater than base, the margin is reference minus base. Otherwise the margin is zero. Only a score strictly below the margin toggles bit zero of the direction word from r1. The other bits are preserved. Each call writes reference, margin and score in that order as words at +0x114, +0x118 and +0x11c of the original pointer-selected private result record. This includes both the retain and toggle outcomes.

The reducer admits the unsigned halfword supplied by both original callers. First, a nonzero byte at bank A +0x290 applies `v − floor(v/4)`. Its observation getter takes one of two original routes, both of which resolve to A. A second application follows if the byte at `0x64487334` is nonzero, or if that byte is zero and the byte at `0x64487332` is nonzero. The first true byte short-circuits the second read. Each reduction rounds the retained three quarters upward. Applying both therefore rounds each intermediate result separately. The method returns without writing any observation field. Its indexed size includes following instructions after the native return at `0x63ceb220`. They are outside this proof.

Each extraction reproduces 21,600 yama_l returns, 21,600 yama_s returns and 320 separate reducer returns. The two parent methods together retain 30,240 directions, including 6,480 exact positive score/margin equalities, and toggle 12,960. The private stable fixtures exercise both selector routes, contrasting bank values, zero and two nonzero gate bytes, every flag mask, all three minimum ages, exact equality and adjacent margins, full-width word addition with wrap, and the caller's halfword width. The verifier checks the original call and exact non-stack read order, all three stores and the preserved surrounding result bytes, restored SP, r4–r11, and native return PC. All getters and numerical children run unchanged. The fixtures do not establish live observation provenance, scheduling, or physical focus response.

The repeated complete local returns support three UNMAPPED to SPEC_READY transitions. E2311's sum remains separately credited. On `afb539b0`, E2311 mentions the two parent addresses only as callers; `38459497` predates that record. No additional grade is assigned to the getter, minimum-age helper, or comparison summation children.

## Reproduction

Save both Python fences in `PACKET`. Run from the repository root with assertions, Unicorn 2.1.4, Capstone 5.0.7, and the corrected 58,144-function SQLite index. Both independent ILCE-6400 v2.00 extractions supply the same 16,674,456-byte ORIL image at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 38459497
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 38459497
```

Both 302-byte receipts have SHA-256 `e99326c048db96157747025593bd2ed8f43c8a7b2a201cd6792a0a7afe3ea3ea`.

### verify.py

```python
"""Replay the two stock yama direction methods and their shared sample reducer."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LONG, FIXED, REDUCE = 0x637d6900, 0x637d69a8, 0x63ceb1f8
GET, GET_A, GET_REDUCE, SELECT = 0x637da828, 0x637da848, 0x637da854, 0x637d8f04
LIMIT, SUM, SUM3, SUM2 = 0x637d68dc, 0x63cebd2a, 0x63cebd0e, 0x63cebd1e
GET_1, GET_2 = 0x637d9958, 0x637d994c
A, C, CFG, OUT = 0x641f6074, 0x641f65a4, 0x640c4a20, 0x640c4b88
FLAG_1, FLAG_2 = 0x64487334, 0x64487332
MODE, CFG_SLOT, OUT_SLOT = CFG+0x150, 0x645ab5c0, 0x645abdcc
STACK, SP, END = 0x19500000, 0x19500900, 0x19600000
MASK = 0xffffffff
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
COMMON = ((GET_REDUCE,GET_REDUCE+22),(SELECT,SELECT+26),(GET_1,GET_1+8),(GET_2,GET_2+8))
PARENTS = COMMON+((LIMIT,LIMIT+28),(GET,GET+22),(GET_A,GET_A+8),
                  (SUM,SUM+22),(SUM3,SUM3+16),(SUM2,SUM2+12),(REDUCE,REDUCE+42))


def stock(path):
    assert __debug__
    raw = Path(path).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw


def word(raw,address):
    return unpack_from("<I",raw,address-BASE)[0]


def authenticate(raw):
    for pc,pool,expected in (
        (0x637d691a,0x637d699c,0x645a21e4),(0x637d69c2,0x637d6a44,0x645a21e4),
        (0x637d68e8,0x637d68f8,0x645a21e4),(0x637d8f0c,0x637d8f20,0x645a21e4),
        (0x637da836,0x637da840,0x645318dc),(0x637da83e,0x637da844,A),
        (0x637da84e,0x637da850,0x645318d4),(0x637da862,0x637da86c,0x645318d0),
        (0x637da86a,0x637da870,A),(0x637d995e,0x637d9960,FLAG_1),
        (0x637d9952,0x637d9954,FLAG_2),
    ):
        assert (pc+word(raw,pool))&MASK==expected
    for pool,slot in ((0x637d69a0,CFG_SLOT),(0x637d6a48,CFG_SLOT),(0x637d68fc,CFG_SLOT),
                      (0x637d8f24,CFG_SLOT),(0x637d69a4,OUT_SLOT),(0x637d6a4c,OUT_SLOT)):
        assert 0x645a21e4+word(raw,pool)==slot
    for slot,target in ((0x645318dc,C),(0x645318d4,A),(0x645318d0,A),(CFG_SLOT,CFG),(OUT_SLOT,OUT)):
        assert word(raw,slot)==target


def reduce_model(sample,bits):
    # Original subtracts floor(x/4), which rounds the retained three quarters upward.
    for enabled in (bits&1,bits&6):
        if enabled:
            sample -= sample//4
    return sample


def verify(raw):
    authenticate(raw)
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_intervals=PARENTS+((LONG,LONG+154),(FIXED,FIXED+154))
    code_pages={pc&~4095 for start,end in code_intervals for pc in (start,end-1)}
    data_pages={address&~4095 for address in (A,C,A+0x290,C+0x290,CFG,OUT,OUT+0x11c,
                 FLAG_1,CFG_SLOT,OUT_SLOT,0x645318dc,0x637da870,0x637d6a4c)}
    for page in sorted(code_pages|data_pages):
        vm.mem_map(page,4096,5 if page in code_pages else 1)
        vm.mem_write(page,raw[page-BASE:page-BASE+4096])
    publish_page=(OUT+0x114)&~4095
    vm.mem_protect(publish_page,4096,3)
    vm.mem_map(STACK,4096,3)
    digest=sha256()
    counts=Counter()
    reads,writes,calls=[],[],[]
    code=()
    watched={GET,GET_A,GET_REDUCE,SELECT,LIMIT,SUM,SUM3,SUM2,REDUCE,GET_1,GET_2}

    def trace(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in code),hex(pc)
        if pc in watched:
            calls.append(pc)

    def memory(cpu,kind,addr,size,value,_):
        if STACK<=addr<addr+size<=SP:
            assert SP-64<=addr
            return
        if kind==u.UC_MEM_WRITE:
            assert addr in (OUT+0x114,OUT+0x118,OUT+0x11c) and size==4
            writes.append((addr,size,value&MASK))
        else:
            reads.append((addr,size))

    vm.hook_add(u.UC_HOOK_CODE,trace)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)

    def put(addr,value,width):
        vm.mem_write(addr,value.to_bytes(width,"little"))

    def run(entry,sample_or_direction,age,result,expected_reads,expected_calls,expected_writes):
        nonlocal code
        code=COMMON+((REDUCE,REDUCE+42),) if entry==REDUCE else PARENTS+((entry,entry+154),)
        vm.mem_write(STACK,b"\x80"*4096)
        result_base=OUT+0x114
        vm.mem_write(result_base-4,b"\xa7"*20)
        before=bytes(vm.mem_read(publish_page,4096))
        regs=[0x77990200+i for i in range(13)]
        regs[1:3]=sample_or_direction,age
        for r,v in zip(REG,regs,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        reads.clear()
        writes.clear()
        calls.clear()
        vm.emu_start(entry|1,END,count=500)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REG[4:12]]==regs[4:12]
        assert vm.reg_read(REG[0])==result
        assert reads==expected_reads,(hex(entry),reads,expected_reads)
        assert calls==expected_calls and writes==expected_writes,(calls,writes,expected_calls,expected_writes)
        after=bytearray(before)
        for addr,size,value in expected_writes:
            offset=addr-publish_page
            after[offset:offset+size]=value.to_bytes(size,"little")
        assert bytes(vm.mem_read(publish_page,4096))==after
        assert vm.mem_read(STACK,SP-64-STACK)==b"\x80"*(SP-64-STACK)
        assert vm.mem_read(SP,STACK+4096-SP)==b"\x80"*(STACK+4096-SP)
        digest.update(repr((entry,sample_or_direction,age,result,reads,writes,calls)).encode())

    def selected_reads(mode):
        common=[(0x637d8f20,4),(0x637d8f24,4),(CFG_SLOT,4),(MODE,2)]
        return common+([(0x637da844,4)] if mode in (1,2) else [(0x637da840,4),(0x645318dc,4)])

    def reducer(mode,bits):
        put(A+0x290,255 if bits&1 else 0,1)
        put(C+0x290,0 if bits&1 else 255,1)
        put(FLAG_1,128 if bits&2 else 0,1)
        put(FLAG_2,1 if bits&4 else 0,1)
        trace=[(0x637d8f20,4),(0x637d8f24,4),(CFG_SLOT,4),(MODE,2)]
        trace+=([(0x637da870,4)] if mode in (1,2) else [(0x637da86c,4),(0x645318d0,4)])
        trace += [(A+0x290,1),(0x637d9960,4),(FLAG_1,1)]
        edges=[GET_REDUCE,SELECT,GET_1]
        if not bits&2:
            trace.extend(((0x637d9954,4),(FLAG_2,1)))
            edges.append(GET_2)
        return trace,edges

    for mode,bits,sample in product((0,1,2,0x100),range(8),(0,1,2,3,4,5,15,1023,32768,65535)):
        put(MODE,mode,2)
        trace,edges=reducer(mode,bits)
        digest.update(repr((mode,bits,sample)).encode())
        run(REDUCE,sample,0,reduce_model(sample,bits),trace,[REDUCE]+edges,[])
        counts["reducer_returns"]+=1

    for entry,mode,gate,bits,profile,limit_word in product(
            (LONG,FIXED),(0,1,2,3,0x100),(0,1,255),range(8),range(3),(3,4,0x10000)):
        put(MODE,mode,2)
        put(CFG+0x6f,gate,1)
        put(CFG+0x9c,limit_word,4)
        reduce_reads,reduce_calls=reducer(mode,bits)
        chosen=A if mode in (1,2) else C
        compare=chosen if entry==LONG else A
        selected=selected_reads(mode)
        selected_edges=[GET,SELECT]
        low=0x637d6900 if entry==LONG else 0x637d69a8

        vals=((3+profile,23+profile,11+profile,37+profile,5+profile),
              (7+profile,29+profile,13+profile,41+profile,9+profile))
        if profile==1:
            vals=((0x7ffffff0,0x90000008,0x8000ffff,0xfffffff0,0x90000000),
                  (9,0x80000003,0x05,0x10000000,0x8000de01))
        if profile==2:
            vals=((6,5,66035,4,9),(9,8,66050,5,12))
        offsets=(0x50,0x120,0x150,0x1f0,0x220)
        for bank,values in zip((A,C),vals):
            for off,val in zip(offsets,values):
                put(bank+off,val,4)
        _,_,r150,_,r220=vals[chosen==C]
        r50,r120,_,r1f0,_=vals[compare==C]
        base=(r120+r1f0+(r50 if gate else 0))&MASK
        initial=(r150+r220)&0xffff
        scored=reduce_model(initial,bits) if gate else initial
        earliest=(9 if limit_word<=3 else 6) if gate else 3
        reads0=selected+[(low+0x9c,4)]+selected+[(chosen+0x150,4)]+selected+[(chosen+0x220,4)]
        reads0 += [(low+0xa0,4),(CFG_SLOT,4),(CFG+0x6f,1)]
        edges0=selected_edges+[SUM]+selected_edges*2
        if gate:
            reads0 += reduce_reads+[(0x637d68f8,4),(0x637d68fc,4),(CFG_SLOT,4),(CFG+0x9c,4)]
            edges0 += [REDUCE]+reduce_calls+[LIMIT]
        reads0.append((CFG+0x6f,1))
        get_reads,get_edges=(selected,selected_edges) if entry==LONG else ([(0x637da850,4),(0x645318d4,4)],[GET_A])
        used=(0x50,0x120,0x1f0) if gate else (0x1f0,0x120)
        ref_offset=0x270 if gate else 0x280
        reads0 += get_reads+[(compare+j,4) for j in used]+get_reads+[(compare+ref_offset,4)]
        reads0 += [(low+0xa4,4),(OUT_SLOT,4)]
        edges0 += get_edges+[SUM3 if gate else SUM2]+get_edges

        references={base,max(0,base-1),min(MASK,base+scored),min(MASK,base+scored+1)}
        references.add(MASK if profile==1 else min(MASK,base+scored+30))
        for current in sorted(references):
            put(compare+ref_offset,current,4)
            for age in (earliest-1,earliest,earliest+1,0x10000):
                margin=current-base if age>=earliest and current>base else 0
                direction=(bits&1)|((profile==1)*0x80000000)
                flip=scored<margin
                digest.update(repr((mode,gate,bits,profile,limit_word,current,vals)).encode())
                run(entry,direction,age,direction^int(flip),reads0,edges0,
                    [(OUT+0x114,4,current),(OUT+0x118,4,margin),(OUT+0x11c,4,scored)])
                counts["yama_l_returns" if entry==LONG else "yama_s_returns"]+=1
                counts["flip" if flip else "keep"]+=1
                if margin and scored==margin:
                    counts["equality_keeps"]+=1
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate both MovieContrastAF yama slots and their shared indexed reducer."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import (BASE, SHA, LONG, FIXED, REDUCE, SUM, SUM2, SUM3, LIMIT, GET,
                    GET_A, GET_REDUCE, GET_1, GET_2, authenticate, stock, word)

REFS = ("38459497","afb539b0")
ROWS = {LONG:168,FIXED:210,REDUCE:102}
SLOTS = ((0x644fb7b0,LONG,"l"),(0x644fb910,FIXED,"s"))
PRIOR = "docs/evidence/2311-avcam-movie-autofocus-sign-fallback-and-observation-sum.md"
PARENT_OFFSETS = (0xa,0x10,0x28,0x32,0x44,0x48,0x4e,0x58,0x5c,0x62)


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(raw,index,refs):
    authenticate(raw)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    for slot,entry,suffix in SLOTS:
        assert word(raw,slot)==entry|1
        pointer=word(raw,word(raw,slot-4)+4)
        label=f"N6Camera2LC15MovieContrastAF15CDirMode_yama_{suffix}E".encode()+bytes(1)
        assert raw[pointer-BASE:pointer-BASE+len(label)]==label
    edges={}
    for parent, getter in ((LONG,GET),(FIXED,GET_A)):
        targets=(GET,SUM,REDUCE,LIMIT,getter,SUM3,getter,getter,SUM2,getter)
        edges[parent]=[(parent+offset,target,"bl") for offset,target in zip(PARENT_OFFSETS,targets,strict=True)]
    edges[REDUCE]=[(0x63ceb1fc,GET_REDUCE,"bl"),(0x63ceb20c,GET_1,"bl"),(0x63ceb212,GET_2,"bl")]
    for calls in edges.values():
        assert all(op(pc)==(kind,f"#{target:#x}") for pc,target,kind in calls)
    assert op(0x63ceb220)==("pop","{r4, pc}")
    assert op(0x63ceb222)==("bx","lr")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for entry,size in ROWS.items():
            assert domains.get(entry,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? and site_va<? order by site_va",
                              (entry,entry+(42 if entry==REDUCE else size))).fetchall()==edges[entry]
            incoming=db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                                (entry,)).fetchall()
            assert incoming==([(0x637d6928,LONG,"bl"),(0x637d69d0,FIXED,"bl")] if entry==REDUCE else [])
        assert db.execute("select count(*) from function where va in (?,?,?)",(LIMIT,SUM3,SUM2)).fetchone()==(0,)
    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for kind in ("leaf-functions","setting-functions"):
            data=git("show",f"{commit}:docs/avcam-map/{kind}.jsonl")
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in data.splitlines())
        prior=git("ls-tree","--name-only",commit,PRIOR).strip()
        if prior:
            assert prior==PRIOR
            body=git("show",f"{commit}:{PRIOR}")
            assert "The replay calls each identified entry directly and does not enter its enclosing caller." in body
            assert "No separate grade applies to the original getters, the enclosing `yama_s` method" in body
            assert "SUM_CALLS = [(0x637d6910,0x637d6900" in body
        for address in ROWS:
            possible=subprocess.run(["git","grep","-il",f"{address:x}",commit,"--","docs/evidence",
                                     "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
            wanted=[f"{commit}:{PRIOR}"] if prior and address!=REDUCE else []
            assert possible.stdout.splitlines()==wanted and not possible.stderr
            assert possible.returncode==(0 if wanted else 1)
        audited.append(commit)
    return dict(image=SHA,indexed_sizes={hex(k):v for k,v in ROWS.items()},refs=audited)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

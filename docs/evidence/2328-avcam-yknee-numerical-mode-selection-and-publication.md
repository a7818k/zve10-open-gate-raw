# E2328 — YKNEE numerical mode selection and publication

The stock 236-byte S9R entry `0x63bc88ec` has a direct BL at `0x63bc8d2c` in `0x63bc89d8`. The original caller passes the two-byte output and the accumulator pointer in the first two stack words, with the preset selector in r3. The indexed original `YKNEE/EC_YCYKnee.cpp` source string independently identifies the family. E1858 established the two numerical children; E2201 extended the blend to descending knots and reversed bin spans. Neither gave this enclosing entry credit.

The original writes marker byte 255 at `0x641703f2` at entry and replaces it with the selected mode before returning. The admitted r1 modes are 0, 1 and 2. The fixtures use separate aligned histogram, parameter, accumulator and publication spans with stable scalar calibration fields.

| Mode | Native result |
| --- | --- |
| 0 | Store byte 80 at output +1, then byte 64 at output +0. Return the incoming histogram pointer in r0. |
| 1 | Read the packaged pointer at `0x645a2554` to the local preset record at `0x64333ef8`. Full-word preset selectors 1–5 choose the pairs beginning at +0x2dc, +0x2de, +0x2e0, +0x2e2 and +0x2e4. Other values choose +0x2dc. Store the pair's second byte to output +0, then its first byte to output +1. Return the incoming histogram pointer. The bank bytes are distinct private fixtures at the original record address. |
| 2 | Call the original histogram blend with the histogram, parameter block and accumulator pointers. Store its byte result at output +1, then pass that exact byte and the same parameter block to the original derived-knee calculation. Store its result at output +0 and return the same value in r0. |

In mode 2 the independent integer oracle predicts the two histogram sums, the accumulator update and the returned bytes. It covers ordinary and reversed bin intervals, ascending and descending knots, modulo-32-bit accumulation and both original override bytes. The derived child uses the observed blend byte as its input, so the replay tests the data link between the two actual original returns and the publication order. The disjoint controls preserve unrelated result bytes.

Each stock extraction yields 183 complete native returns, with 3 fixed, 36 preset and 144 histogram cases. The verifier compares the two numerical-call arguments in the blend mode, all ordered result writes, the full result spans, restored SP, callee-saved registers and the native return PC. The evidence applies to the stated modes on prepared local records. It does not establish the source of live histograms or presets. Other r1 values branch to original diagnostic code outside the admitted paths and do not execute.

Only the enclosing S9R entry advances UNMAPPED to SPEC_READY for the normal three-mode contract. E1858, E1873 and E2201 cite this exact owner only as source, dependency or caller. Their own function credits remain unchanged. The original caller receives no new count.

## Reproduction

Save the two Python fences together under `PACKET`. Run from the repository root so the verifier can load the SHA-pinned original replay harness from E1858's published first script fence. Use Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-entry first-party SQLite index. Both independent stock ILCE-6400 v2.00 extractions supply the 16,674,456-byte ORIL image at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 16b3b364
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 16b3b364
```

The matching 202-byte receipts have SHA-256 `96c5dc83627da97ac28292aedbea06a41cd700718dcbf00ade0940468552711d`.

### verify.py

```python
"""Verify three ordinary original YKNEE dispatch-free numerical modes."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, unpack_from

ENTRY, HIST, DERIVED=0x63bc88ec,0x63bc87ac,0x63bc889c
BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SCORE, BANK = 0x6416e348,0x64333ef8
MARKER=SCORE+0x20aa
OUT=0x10005000
MASK=0xffffffff
PRESET_OFF=(0x2dc,0x2de,0x2e0,0x2e2,0x2e4)


def stock(path):
    assert __debug__
    raw=Path(path).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw


def authenticate(raw):
    def word(address):
        return unpack_from("<I",raw,address-BASE)[0]
    got=(0x63bc88fe+word(0x63bc89c4))&MASK
    assert got==0x645a21e4
    assert (got+word(0x63bc89c8),got+word(0x63bc89cc))==(0x645ac434,0x645a2554)
    assert word(0x645ac434)==SCORE and word(0x645a2554)==BANK
    assert [0x63bc892e+2*x for x in raw[0x63bc892e-BASE:0x63bc8933-BASE]]==[
        0x63bc8964,0x63bc8934,0x63bc8940,0x63bc894c,0x63bc8958]


def harness():
    record=Path("docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md")
    source,=re.findall(r"^### replay.py\n\n```python\n(.*?)^```",record.read_text(),re.M|re.S)
    assert sha256(source.encode()).hexdigest()=="0cfd3361e9008626e5e2fdb4178b529d275a750c38c2b1776ad2c8b522e7c95a"
    namespace={"__name__":"e1858_replay"}
    exec(compile(source,str(record),"exec"),namespace)
    return namespace


def trunc(n,d):
    if not d:
        return n
    q=abs(n)//abs(d)
    return -q if (n<0)!=(d<0) else q


def knee_model(bins,params,old,flag,override):
    ga,gb,first_bin,last_bin,first_limit,last_limit,end,start,a,b=params
    lower,upper=min(first_bin,31),min(last_bin,31)
    middle,tail=sum(bins[lower:upper]),sum(bins[upper:])
    total=middle+tail
    wa=min(128,128*ga*middle//total) if total else 0
    wb=min(128,gb*total//128)
    coordinate=16384-wa*wb
    start,end=min(start,127),min(end,127)
    product=(coordinate*(((end-start)*65535 & MASK)//16384))&MASK
    signed=product-(1<<32) if product>>31 else product
    sample=(start+trunc(signed,65535))%256
    accum=((sample*256+63*old)&MASK)//64
    high=flag&127 if flag&128 else (accum>>8)&255
    ref=high^128
    numerator,denominator=64*(b-ref),max(a,b)-ref
    low_bound,high_bound=sorted((first_limit,min(last_limit,64)))
    low=min(high_bound,max(low_bound,trunc(numerator,denominator)&65535))
    if override&128:
        low=override&127
    return middle,tail,accum,low,high


def verify(h):
    authenticate(h["DATA"])
    hist,params,accum,sp=(h[name] for name in ("A","B","DEST","SP"))
    ranges=((ENTRY,0x63bc892e),(0x63bc8934,0x63bc8994),(0x63bc89bc,0x63bc89c4))
    numerical=((HIST,0x63bc888e),(DERIVED,0x63bc88e4),*h["DIVS"],h["LERCODE"],
               (0x63db48f0,0x63db490a),(0x63dbf2b8,0x63dbf2ec),(0x63dbfc7e,0x63dbfca4))
    original=((0x63bc892e,0x63bc8933),(0x63bc89c4,0x63bc89d0),(0x645ac434,0x645ac438),
              (0x645a2554,0x645a2558))
    native_constants=((0x63bc8890,0x63bc88ec),(0x645a29b0,0x645a29b4),(0x645a3f0c,0x645a3f10))
    out_span=(OUT-1,OUT+3)
    mark_span=(MARKER-1,MARKER+2)
    common_scratch=(out_span,mark_span)
    common_staged=((sp,pack("<2I",OUT,accum)),(OUT-1,b"\xaf"*4),(MARKER-1,b"\x9c"*3))
    output_digest=sha256()
    counts=[0,0,0]
    for mode in (0,1,2):
        if mode<2:
            profiles=list(product((0,1,2,3,4,5,6,0x100,0xffffffff),range(4))) if mode else [(0,0),(4,1),(255,2)]
            for preset,seed in profiles:
                bank=bytes((17+seed*61+i*23)%256 for i in range(10))
                selected=preset-1 if preset in (1,2,3,4,5) else 0
                low,high=(bank[2*selected+1],bank[2*selected]) if mode else (64,80)
                result,writes,calls,_,memory,regs=h["replay"](
                    ENTRY,{0:hist,1:mode,2:params,3:preset},ranges,
                    original=original,scratch=common_scratch,
                    readonly=((BANK+0x2dc,BANK+0x2e6),(sp,sp+8)),
                    staged=common_staged+((BANK+0x2dc,bank),),stack_bytes=32,limit=200)
                pair=[(OUT,1,low),(OUT+1,1,high)]
                if mode==0:
                    pair.reverse()
                assert result==hist and not calls
                assert writes==[(MARKER,1,255),*pair,(MARKER,1,mode)]
                assert memory==[bytes((0xaf,low,high,0xaf)),bytes((0x9c,mode,0x9c))]
                assert regs[4:12]==(0,)*8
                output_digest.update(repr((mode,preset,seed,writes)).encode())
                counts[mode]+=1
            continue
        for bins,knobs,old,flags in product(
                (bytes(32),bytes(range(1,33)),bytes(255 if i%3==0 else 2 for i in range(32))),
                ((1,2,4,18,0,64,100,2,170,260),(255,255,31,2,45,21,3,120,127,128),
                 (2,8,0,20,10,127,20,95,128,128),(9,8,12,40,76,25,127,255,127,111)),
                (0,4096,0xffffffff),((0,0),(0xd4,0),(0,0x8a),(0xd4,0x8a))):
            flag,override=flags
            mid,tail,new,low,high=knee_model(bins,knobs,old,flag,override)
            param=pack("<8B2H",*knobs)
            sums=(SCORE+0x606,SCORE+0x60e)
            state=(accum,accum+8)
            saves={i:0x71234000+i for i in range(4,12)}
            result,writes,calls,_,memory,regs=h["replay"](
                ENTRY,{0:hist,1:mode,2:params,3:0xabcdef01,**saves},ranges+numerical,
                readonly=((hist+0x290,hist+0x2b0),(params,params+12),(sp,sp+8),
                          (h["OVER1"],h["OVER1"]+1),(h["OVER2"],h["OVER2"]+1)),
                original=original+native_constants,scratch=common_scratch+(sums,state),
                staged=common_staged+((hist+0x290,bins),(params,param),(sums[0],b"\xac"*8),
                       (accum,pack("<I",old)+b"\x3c"*4),(h["OVER1"],bytes([flag])),
                       (h["OVER2"],bytes([override]))),calls=(HIST,DERIVED),stack_bytes=192,limit=2600)
            assert calls[0][0]==HIST and calls[0][1][:3]==(hist,params,accum)
            assert len(calls)==2 and calls[1][0]==DERIVED and calls[1][1][:2]==(params,high)
            assert writes==[(MARKER,1,255),(SCORE+0x60a,2,tail),(SCORE+0x608,2,mid),(accum,4,new),
                            (OUT+1,1,high),(OUT,1,low),(MARKER,1,2)]
            assert result==low and regs[4:12]==tuple(saves.values())
            assert memory==[bytes((0xaf,low,high,0xaf)),b"\x9c\x02\x9c",
                            b"\xac"*2+pack("<HH",mid,tail)+b"\xac"*2,pack("<I",new)+b"\x3c"*4]
            output_digest.update(repr((mode,bins,knobs,old,flags,writes,calls)).encode())
            counts[mode]+=1
    return dict(image=SHA,native_returns_by_mode=counts,trace_sha256=output_digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(harness()),sort_keys=True))
```

### membership.py

```python
"""Prove stock YKNEE ownership and isolate older dependency-only mentions."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, ENTRY, HIST, DERIVED, authenticate, stock

REFS=("edd7be1f","16b3b364")
PARENT, SITE, SOURCE=0x63bc89d8,0x63bc8d2c,0x63f7a9c8
PRIOR={
 "docs/evidence/1858-avcam-yknee-histogram-blend-and-interpolation.md":
     ("has an indexed xref in `0x63bc88ec`","| `0x63bc87ac` | 240 |"),
 "docs/evidence/1873-avcam-yc-rounding-and-yknee-recurrence.md":
     ("(0x63bc897c,0x63bc88ec,0x63bc87ac)","No credit is assigned to shared"),
 "docs/evidence/2201-avcam-luminance-histogram-blend-for-descending-knots.md":
     ("(0x63bc897c, 0x63bc88ec,","This evidence moves only the blend"),
}


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(raw,index,refs):
    authenticate(raw)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    assert op(SITE)==("bl",f"#{ENTRY:#x}")
    assert op(0x63bc8d24)==("stm.w","sp, {r3, sb}")
    assert op(0x63bc8d28)==("add","r2, sp, #8")
    assert op(0x63bc8d2a)==("mov","r3, r4")
    calls=[(0x63bc897c,HIST,"bl"),(0x63bc8986,DERIVED,"bl"),(0x63bc8994,0x63b4da18,"bl"),
           (0x63bc89a6,0x6393ff0c,"bl"),(0x63bc89aa,0x63b4d9f8,"bl")]
    assert all(op(site)==(kind,f"#{target:#x}") for site,target,kind in calls)
    name=b"YKNEE/EC_YCYKnee.cpp"+bytes(1)
    assert raw[SOURCE-BASE:SOURCE-BASE+len(name)]==name
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (236,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[
            (SITE,PARENT,"bl")]
        assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",
                          (ENTRY,)).fetchall()==calls
        assert db.execute("select site_va,via from string_ref where function_va=? and string_va=?",
                          (ENTRY,SOURCE)).fetchall()==[(0x63bc89a4,"base")]

    checked=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for ledger in ("leaf-functions","setting-functions"):
            data=git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl")
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in data.splitlines())
        matches=git("grep","-il",f"{ENTRY:x}",commit,"--","docs/evidence","docs/avcam-map","docs/map/sources")
        assert {line.split(":",1)[1] for line in matches.splitlines()}==PRIOR.keys()
        for path,anchors in PRIOR.items():
            body=git("show",f"{commit}:{path}")
            assert all(anchor in body for anchor in anchors)
        checked.append(commit)
    return dict(image=SHA,entry=hex(ENTRY),indexed_bytes=236,original_caller=hex(PARENT),refs=checked)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

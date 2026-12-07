# E2330 — YKNEE style-bank calibration and output arbitration

The pinned ILCE-6400 v2.00 image has one 1,020-byte S9R entry at `0x63bc89d8`. Its original direct BL is `0x63bc810c` in `0x63bc8098`. E2201 identifies it as a second caller of the YKNEE histogram blend. E2328 independently verifies the nested numerical selector reached at BL `0x63bc8d2c`. This evidence verifies the enclosing routine for its five normal modes.

## Stock style selection

The first input supplies a marker byte at +0xb8a, a style byte at +0xba0 and a full mode word at +0xbc4. The byte marker is first copied by original leaf `0x63b4d624` to the software result record at +0x1bbe. The packaged 36-word table at `0x63e3c0b8` converts the style to a calibration class. Styles 0–9 select class 0, styles 10–19 select class 1, styles 20–23 select 4, 5, 3, and 2, and style 30 selects class 6. The other tested stock styles select class 0.

The seven classes select twelve bytes from the configuration record reached through stock slot `0x645a2554`. The offsets in class order are +0x2a0, +0x2a0, +0x2ac, +0x2b8, +0x2c4, +0x2d0 and +0x4a2. The local parameter record copies source bytes 0–5. It swaps bytes 6 and 7 except in class 6. It then assembles two unsigned big-endian halfwords from byte pairs 8–9 and 10–11. Input r2 points to a separate control record. When the first input's marker is nonzero, control byte +0xa equal to 0 subtracts a private calibration byte from both bin limits. Value 2 adds a different calibration byte. Value 1 leaves both unchanged. The stores narrow both adjusted limits to bytes.

## Pair calculation and publication

| Mode | Original numerical route |
| --- | --- |
| 0 | Use the pair 80, 64. |
| 1, control +8 zero | Replace the final-knot byte with the low byte of `69 + 5 × control[+9] + floor(control[+9]/2)`. Call the original histogram blend and derived-knee helper. |
| 1, control +8 nonzero | Use the low byte of `36 + 5 × control[+0xb] + floor(control[+0xb]/2)` as the first result. Compute the second from the low byte of signed division `64 × (s8(control[+0xc]) + 5) / 10` with truncation toward zero. |
| 2, 3, 4 | Load the corresponding byte +0x246, +0x247 or +0x248 and call E2328 with that child selector and the original class. The replay covers all three ordinary child modes for each outer mode. |

For class zero, control +8 values other than one replace the final pair with 80, 64. Prior calculation and its nested writes still occur. The enclosing function publishes class, mode word, final-knot byte, and the two bin limits in the software result record. It writes the pair there in first/second order, then writes the same bytes in that order through the two output pointers supplied on the caller's stack. The native r0 value stays as it was after the selected calculation. The fixed-pair override changes the published bytes without replacing r0.

Each extraction reproduces 1,620 original returns across every stock style, five modes and nine prepared numerical profiles. Counts are 324 mode-zero, 108 direct histogram, 216 manual, and 324 for each of the three nested branches. There are 630 final class-zero replacements. The verifier asserts the exact ordered external writes, the unchanged bytes around each destination, the actual original child arguments, native return and restored callee-saved registers. Its E2328 integer model independently predicts the nested blend, derived byte and accumulator effects. Input source records and output records are disjoint and stable. The diagnostic path for other outer modes is excluded. Live calibration provenance and physical imaging behavior remain open.

Only `0x63bc89d8` advances from UNMAPPED to SPEC_READY for this local numerical domain. E2201 and E2328 name it without assigning a grade. The neighboring calls are the already credited numerical owners or the unindexed local byte publisher and divider. The larger caller is outside scope.

## Reproduction

Save both Python fences together in `PACKET`. Run from the repository root using Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. The verifier loads the published E2328 model and, through it, the original E1858 replay harness. Both script fences are SHA-pinned. Supply two independent stock ILCE-6400 v2.00 extractions, each containing the 16,674,456-byte ORIL at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 0dd5d52b
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 0dd5d52b
```

The identical 320-byte receipts have SHA-256 `4c27a0a6c23606e61c638f4bb0f9e97cbea1b0ec8f56090be5bf06ef499581c3`.

### verify.py

```python
"""Verify the stock YKNEE style/band calculation and two-byte publication."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, pack_into, unpack_from

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,CHILD,HIST,DERIVED=0x63bc89d8,0x63bc88ec,0x63bc87ac,0x63bc889c
PUBLISH,SDIV=0x63b4d624,0x635d9da0
SCORE,BANK,BIAS=0x6416e348,0x64333ef8,0x644219c8
STYLES=0x63e3c0b8
CLASSES=(0,)*10+(1,)*10+(4,5,3,2)+(0,)*6+(6,)+(0,)*5
MASK=0xffffffff
FIELDS=(0x2a0,0x2a0,0x2ac,0x2b8,0x2c4,0x2d0,0x4a2)
RECORD,CONTROLS,OUT=0x10005000,0x10006000,0x10007000


def stock(path):
    assert __debug__
    raw=Path(path).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw


def authenticate(raw):
    def word(p):
        return unpack_from("<I",raw,p-BASE)[0]
    got=0x63bc8a28+word(0x63bc8db8)
    assert got==0x645a21e4 and 0x63b4d62c+word(0x63b4d638)==got
    assert 0x63bc8a32+word(0x63bc8dbc)==STYLES
    assert unpack_from("<36I",raw,STYLES-BASE)==CLASSES
    for literal,slot,pointee in ((0x63bc8dc0,0x645a2554,BANK),(0x63bc8dc4,0x645a3ee8,BIAS),
                                  (0x63bc8dd0,0x645ac434,SCORE),(0x63b4d63c,0x645ac434,SCORE)):
        assert got+word(literal)==slot and word(slot)==pointee
    for address,targets in (
            (0x63bc8a46,(0x63bc8c18,0x63bc8a4c,0x63bc8aa8,0x63bc8b04,0x63bc8b60,0x63bc8bbc)),
            (0x63bc8cc2,(0x63bc8d50,0x63bc8cc8,0x63bc8d16,0x63bc8d1c,0x63bc8d32))):
        assert tuple(address+2*b for b in raw[address-BASE:address-BASE+len(targets)])==targets


def previous():
    path=Path("docs/evidence/2328-avcam-yknee-numerical-mode-selection-and-publication.md")
    source,=re.findall(r"^### verify.py\n\n```python\n(.*?)^```",path.read_text(),re.M|re.S)
    assert sha256(source.encode()).hexdigest()=="521d326820da402c7843417e8a045dff169f138ef5a6359d62786fc545ef6ac3"
    env={"__name__":"e2328"}
    exec(compile(source,str(path),"exec"),env)
    return env["harness"](),env["knee_model"]


def verify(h,knee_model):
    authenticate(h["DATA"])
    hist,accum,sp=(h[n] for n in ("A","DEST","SP"))
    code=((ENTRY,0x63bc8a46),(0x63bc8a4c,0x63bc8cc2),
          (0x63bc8cc8,0x63bc8d38),(0x63bc8d50,0x63bc8db8),
          (PUBLISH,0x63b4d636),(CHILD,0x63bc892e),(0x63bc8934,0x63bc8994),(0x63bc89bc,0x63bc89c4),
          (HIST,0x63bc888e),(DERIVED,0x63bc88e4),*h["DIVS"],h["LERCODE"],
          (0x63db48f0,0x63db490a),(0x63dbf2b8,0x63dbf2ec),(0x63dbfc7e,0x63dbfca4))
    original=((STYLES,STYLES+144),(0x63bc8db8,0x63bc8dd4),
              (0x63bc8a46,0x63bc8a4c),(0x63bc8cc2,0x63bc8cc7),
              (0x63bc892e,0x63bc8933),(0x63bc89c4,0x63bc89d0),(0x63b4d638,0x63b4d640),
              (0x645ac434,0x645ac438),(0x645a2554,0x645a2558),(0x645a3ee8,0x645a3eec),
              (0x63bc8890,0x63bc88ec),(0x645a29b0,0x645a29b4),(0x645a3f0c,0x645a3f10))
    regions=((OUT-1,OUT+3),(SCORE+0x606,SCORE+0x611),(SCORE+0x1bbd,SCORE+0x1bc0),
             (SCORE+0x20a9,SCORE+0x20b3),(accum,accum+8))
    readonly=((RECORD+0xb88,RECORD+0xbc8),(CONTROLS+8,CONTROLS+0xd),(hist+0x290,hist+0x2b0),
              (BANK+0x246,BANK+0x4ae),(BIAS+0x2a,BIAS+0x2c),(sp,sp+8),
              (h["OVER1"],h["OVER1"]+1),(h["OVER2"],h["OVER2"]+1))
    digest=sha256()
    counts=Counter()
    names=("constant","manual","histogram","nested_fixed","nested_preset","nested_histogram")
    for style,mode,variant in product(range(36),range(5),range(9)):
        cls=CLASSES[style]
        manual=(0,1,2)[variant%3]
        marker=(0,1,0x80)[variant//3]
        native_bias=(0,2,1)[variant%3]
        numerator_source=(-17,-5,29)[variant//3]
        measure=37+variant*13
        literal_measure=22+variant*11
        bank=bytes((i*31+i//12*13+variant*59)%256 for i in range(0x4ae-0x246))
        bank=bytearray(bank)
        for i in range(3):
            bank[i]=(variant+i)%3
        offset=FIELDS[cls]-0x246
        row=bank[offset:offset+12]
        lo_idx,hi_idx=row[2],row[3]
        if marker and native_bias in (0,2):
            adjust=-9 if native_bias==0 else 17
            lo_idx,hi_idx=(lo_idx+adjust)&255,(hi_idx+adjust)&255
        rising=tuple(i*3%256 for i in range(32))
        bins=bytes((rising,bytes(32),bytes([255]*32))[variant//3])
        flag=0xd4 if variant in (2,7) else 0
        override=0x8a if variant==8 else 0
        old=(0,4096,0xffffffff)[variant//3]
        last=row[7]
        first=row[6]
        if cls==6:
            first,last=last,first
        trace_end=last
        params=(row[0],row[1],lo_idx,hi_idx,row[4],row[5],last,first,
                int.from_bytes(row[8:10],"big"),int.from_bytes(row[10:12],"big"))
        staged_regs={i:0x44556600+i for i in range(4,12)}
        calls=[PUBLISH]
        low,high,ret=64,80,marker
        is_hist=False
        nested=(variant+(mode-2))%3 if mode>=2 else None
        if mode==1:
            if not manual:
                trace_end=(69+5*measure+measure//2)&255
                params=(*params[:6],trace_end,*params[7:])
                is_hist=True
                names_index=2
            else:
                high=(36+5*literal_measure+literal_measure//2)&255
                n=(numerator_source+5)*64
                ret=(abs(n)//10)*(-1 if n<0 else 1)
                low=ret&255
                ret&=MASK
                names_index=1
        elif mode>=2:
            calls.append(CHILD)
            names_index=3+nested
            if nested==0:
                ret=hist
            elif nested==1:
                base=0x2dc+2*(cls-1 if 1<=cls<=5 else 0)-0x246
                high,low=bank[base:base+2]
                ret=hist
            else:
                is_hist=True
        else:
            names_index=0
        mid=tail=None
        new=old
        if is_hist:
            mid,tail,new,low,high=knee_model(bins,params,old,flag,override)
            blend_high=high
            ret=low
            calls.extend((HIST,DERIVED))
        if not cls and manual!=1:
            low,high=64,80
            counts["class_zero_defaults"]+=1
        record=bytearray(0x40)
        record[2]=marker
        record[0x18]=style
        pack_into("<I",record,0x3c,mode)
        payload=bytes((manual,measure,native_bias,literal_measure,numerator_source&255))
        initial=[bytearray(b"\x9d"*(hi-lo)) for lo,hi in regions]
        staged0=tuple((span[0],bytes(v)) for span,v in zip(regions,initial,strict=True))
        initial[-1][:4]=pack("<I",old)
        staged0=(*staged0[:-1],(accum,bytes(initial[-1])))
        staged=staged0+((RECORD+0xb88,record),(CONTROLS+8,payload),(BANK+0x246,bank),(BIAS+0x2a,b"\x11\x09"),
                         (sp,pack("<2I",OUT,OUT+1)),(hist+0x290,bins),
                         (h["OVER1"],bytes([flag])),(h["OVER2"],bytes([override])))
        result,writes,observed,_,memory,regs=h["replay"](
            ENTRY,{0:RECORD,1:hist,2:CONTROLS,3:accum,**staged_regs},code,
            original=original,readonly=readonly,scratch=regions,staged=staged,
            calls=(PUBLISH,CHILD,HIST,DERIVED),stack_bytes=256,limit=3300)
        expected=[(SCORE+0x1bbe,1,marker)]
        if nested is not None:
            expected.append((SCORE+0x20aa,1,255))
        if is_hist:
            expected.extend(((SCORE+0x60a,2,tail),(SCORE+0x608,2,mid),(accum,4,new)))
        if nested is not None:
            expected.append((SCORE+0x20aa,1,nested))
        expected.extend(((SCORE+0x60f,1,cls),(SCORE+0x20ac,4,mode),(SCORE+0x60c,1,trace_end),
                         (SCORE+0x60d,1,lo_idx),(SCORE+0x60e,1,hi_idx),
                         (SCORE+0x20b0,1,high),(SCORE+0x20b1,1,low),(OUT,1,high),(OUT+1,1,low)))
        assert [p for p,_ in observed]==calls
        assert observed[0][1][0]==marker
        if nested is not None:
            args=next(args for pc,args in observed if pc==CHILD)
            assert args==(hist,nested,sp-0x30,cls)
        if is_hist:
            args=next(args for pc,args in observed if pc==HIST)
            assert args[:3]==(hist,sp-0x30,accum)
            args=next(args for pc,args in observed if pc==DERIVED)
            assert args[:2]==(sp-0x30,blend_high)
        assert writes==expected,(style,mode,variant,writes,expected)
        for addr,n,value in expected:
            for i,(a,b) in enumerate(regions):
                if a<=addr<addr+n<=b:
                    initial[i][addr-a:addr-a+n]=value.to_bytes(n,"little")
                    break
            else:
                raise AssertionError(hex(addr))
        assert result==ret and regs[4:12]==tuple(staged_regs.values())
        assert memory==initial
        counts[names[names_index]]+=1
        digest.update(repr((style,mode,variant,result,observed,writes)).encode())
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(*previous()),sort_keys=True))
```

### membership.py

```python
"""Verify the original EC YKNEE parent, direct calls, and previous attribution."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, ENTRY, CHILD, HIST, DERIVED, PUBLISH, SDIV, authenticate, stock

REFS=("edd7be1f","0dd5d52b")
PARENT, SITE=0x63bc8098,0x63bc810c
E2201="docs/evidence/2201-avcam-luminance-histogram-blend-for-descending-knots.md"
E2328="docs/evidence/2328-avcam-yknee-numerical-mode-selection-and-publication.md"
OUTGOING=[(0x63bc89ec,PUBLISH,"bl"),(0x63bc8ce2,HIST,"bl"),(0x63bc8cee,DERIVED,"bl"),
          (0x63bc8d0c,SDIV,"bl"),(0x63bc8d2c,CHILD,"bl"),(0x63bc8d38,0x63b4da18,"bl"),
          (0x63bc8d48,0x6393ff0c,"bl"),(0x63bc8d4c,0x63b4d9f8,"bl")]


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(raw,index,refs):
    authenticate(raw)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    assert op(SITE)==("bl",f"#{ENTRY:#x}")
    assert all(op(site)==(kind,f"#{dest:#x}") for site,dest,kind in OUTGOING)
    assert op(0x63bc8db4)==("pop.w","{r4, r5, r6, r7, r8, sb, sl, pc}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (1020,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[
            (SITE,PARENT,"bl")]
        assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",
                          (ENTRY,)).fetchall()==OUTGOING
        assert db.execute("select count(*) from function where va=?",(PUBLISH,)).fetchone()==(0,)
    checked=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for ledger in ("leaf-functions","setting-functions"):
            data=git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl")
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in data.splitlines())
        expected={E2201}
        assert "This evidence moves only the blend" in git("show",f"{commit}:{E2201}")
        if git("ls-tree","--name-only",commit,E2328).strip():
            expected.add(E2328)
            prior=git("show",f"{commit}:{E2328}")
            assert "The original caller receives no new count." in prior
        matches=git("grep","-il",f"{ENTRY:x}",commit,"--","docs/evidence","docs/avcam-map","docs/map/sources")
        assert {line.split(":",1)[1] for line in matches.splitlines()}==expected
        checked.append(commit)
    return dict(image=SHA,entry=hex(ENTRY),indexed_bytes=1020,original_caller=hex(PARENT),refs=checked)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

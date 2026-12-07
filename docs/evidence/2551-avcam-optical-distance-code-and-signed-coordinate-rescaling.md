# E2551 — Optical distance code and signed coordinate rescaling

Two Shard 9R keys warrant **DECOMPILED → SPEC_READY** for the measured numerical contracts. The proposed function movement is `(0 unmapped, 0 located, -2 decompiled, +2 spec_ready)` on upstream `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and integration base `5163c7d866ef36ed87cefd73ac6186f68d0644e5`.

| Fixed entry | Native body / index bytes | Exclusive prior owner | Exercised original BL |
| --- | ---: | --- | --- |
| `0x63d0d592` | 48 / 112 | `linked-v5-decompiled-functions-1.jsonl:820`, [E7036](7036-avcam-linked-scale-engine-v5-and-s9r-sync.md) | `0x63838206` |
| `0x63d0dcb8` | 62 / 62 | `linked-decompiled-functions-4.jsonl:1812`, [E7026](7026-avcam-linked-decompiled-contracts-batch-4.md) batch with [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) role | `0x638353fc` |

Both keys are the original native entry points. The published verifier checks the upstream Git tree for the exact key, native entry, full body digest and possible manual mentions. [E0718](0718-ilce6400-bl-gate-bitmap-and-1d-mode.md) documents the first arithmetic law, with no associated grade booking. The second row's other callers include `0x637c0868` in the [E1990](1990-avcam-lens-metadata-classification-and-focal-pair.md) lens-metadata consumer `0x637bffea`, which shifts the result by six and publishes its low halfword. No producer beyond the verified local windows, other caller, inverse, adjacent scaler, or shared logarithm receives a grade. In particular `0x63d0dcf6`, `0x63d0d576` and `0x63d0d602` already hold SPEC_READY. The arithmetic survey did not substantiate a larger gradeable group within this scope.

## Distance encoding

The original caller suffix `[0x638381fc,0x6383820a)` composes a signed coordinate from a staged signed coarse word and a signed fine word arithmetically shifted right 15, with 32-bit wrapping. It zeros a negative sum and calls the original encoder when the local mode gate is zero. Thus the proven caller domain is `0..INT32_MAX`. The control stops at the original continuation before its next operation. E0718 independently identifies the result as a distance code by the corresponding inverse.

Zero returns `0x700` and bypasses the logarithm. Positive inputs use the native Q16 logarithm. The integer exponent is the highest set-bit index. The normalized fraction is rounded to a grid of 1/512 and uses the packaged lookup at `0x6458ff84`, resolved by the original pointer at `0x645a340c`. The Python oracle generates all 512 cells independently as the closest integer to `65536*log2(1+i/512)`, checks them against the packaged halfwords, and handles cell 512 through the exponent rollover. Let the resulting log word be `L`. The result is `max(0,floor((0xb01+floor(-L/512))/2))` for the caller-admitted positive inputs. Since `L >= 0`, positive inputs return at most `0x580`. The upper-clamp move at `0x63d0d5b2` is therefore unreachable in this domain. The other 18 of 19 local instruction starts execute.

## Signed coordinate rescaling

The original suffix `[0x638353f0,0x63835406)` forms the sum of two staged words, truncates the signed wrapped result toward zero in units of 1024, invokes the original scaler and multiplies its return by the native staged gain register. The suffix stops just before the original epilogue and far call. The starting words are prepared intermediates. Their preceding producer and the absolute optical units are outside this result.

The scaler reads the local mode word at `0x640d2670` using the original accessor. With mode 1 it returns the signed low word of input times `0x4cb9`, arithmetically shifted right 14. With mode 2 it returns the signed low word of input times five, arithmetically shifted right two. When either computed result is zero for a nonzero input, the original produces +1 or −1 according to the original input sign. Zero input and other mode words pass through. The Python oracle uses modular 32-bit products, signed floor division, and the sign guard. Directed modular-inverse inputs force low-word collapse and check the sign guard. These full-width direct fixtures distinguish the function's arithmetic from the narrower prepared caller inputs. The local mode value is fixture state. The original accessor and tested arithmetic run in native code with no emulated external producer. All 26 local instruction starts execute.

## Verification

Per extract, the distance encoder passes 4,822 direct and 4,846 native caller fixtures. The coordinate scaler passes 30,295 direct and 440 native caller fixtures. In total each stock extract returns in 40,403 traced runs and 40,403 matched hook-free controls. The trace enforces exact executable windows, original numerical argument tuples and stop addresses. No peripheral operations, hardware fixtures, external calls or synthesized subroutine returns enter the replay. The code used a 512-instruction budget. An initial 160-instruction harness trial stopped inside the native shift loop in a caller fixture and was rejected before the final verifier reran both extracts.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in optical_rescale; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `optical_rescale.py` | `c26d7721fec4e00ac1e6f038434c3798b0c9235edd330d3ceb228bd9ed598757` |

## optical_rescale.py

```python
"""Verify stock lens distance encoding and signed coordinate rescaling."""
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import random
import sqlite3
import struct
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_PROT_READ,UC_PROT_EXEC,UC_PROT_WRITE,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_CPSR,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_SP,UC_ARM_REG_R0

from index_identity import IMAGE_SHA256, verify_index

BASE=0x635c6000
STOP=0x100000
STACK=0x201000
DISTANCE=0x63d0d592
SCALE=0x63d0dcb8
MODE=0x640d2670
TABLE=0x6458ff84
BASELINE="3f861ca7dd9e269a45c7a616f0c1197beb9af318"
BOUNDS={DISTANCE:0x63d0d5c2,SCALE:0x63d0dcf6}
CALLEES={DISTANCE:(0x639401a0,0x639401d6),SCALE:(0x6382d650,0x6382d658)}
CALLERS={DISTANCE:(0x638381fc,0x63838206,0x6383820a),SCALE:(0x638353f0,0x638353fc,0x63835406)}
MAGIC_SCALE={1:(0x4cb9,14),2:(5,2)}
MASK=0xffffffff

def sint(x):
    return ((x+0x80000000)&MASK)-0x80000000

def as_words(args):
    return b"".join(struct.pack("<I",value&MASK) for value in args)

def log_oracle(x):
    exponent=x.bit_length()-1
    base=1<<exponent
    fraction=((x-base)*512+base//2)//base
    return exponent*65536 + round(65536*math.log2(1+fraction/512))

def distance_oracle(x):
    return 0x700 if not x else max(0,(0xb01+(-log_oracle(x)//512))//2)

def scale_oracle(x,mode):
    if mode not in MAGIC_SCALE or not x:
        return x
    scale,shift=MAGIC_SCALE[mode]
    result=sint(scale*x)//(1<<shift)
    return result if result else (1 if x>0 else -1)

def git_find(revision,pattern,paths):
    result=subprocess.run(["git","grep","-i","-n","-E",pattern,revision,"--",*paths],capture_output=True,text=True)
    if result.returncode not in (0,1):
        raise RuntimeError(result.stderr)
    return result.stdout.splitlines()

def ownership():
    keys={hex(va) for va in BOUNDS}
    hashes="|".join(("508347a81434b321b6c065b8db1a5bf68a2a4344b9d93f82db59ec2423521d65","fb158c74f5efa6799b1480d9d9b6dfb5e4578c6e905ba24f3c42604525955a4c"))
    ref=BASELINE
    rows={}
    for hit in git_find(ref,"63d0d592|63d0dcb8|"+hashes,["docs/avcam-map/*.jsonl"]):
        _,filename,line,data=hit.split(":",3)
        row=json.loads(data)
        key=row.get("va")
        if key not in keys:
            if row.get("entry_va") in keys or row.get("body_sha256","") in hashes.split("|"):
                raise RuntimeError("Aliased body already booked")
            continue
        if key in rows or row["state"]!="DECOMPILED" or row["shard"]!="9R":
            raise RuntimeError("Unexpected grade")
        rows[key]={"file":filename,"line":int(line),"row":row}
    refs=git_find(ref,"63d0d592|63d0dcb8|"+hashes,["docs",":(exclude)docs/avcam-map/*.jsonl"])
    if any("0718-ilce6400-bl-gate-bitmap-and-1d-mode.md" not in hit for hit in refs):
        raise RuntimeError("Unexpected manual reference")
    if set(rows)!=keys:
        raise RuntimeError("Missing ownership")
    return rows

def machine(image,entry,context):
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    code={va&-4096 for va in (entry,CALLEES[entry][0])}
    if context:
        code.add(CALLERS[entry][0]&-4096)
    for page in sorted(code):
        uc.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
        uc.mem_write(page,image[page-BASE:page-BASE+4096])
    if entry==DISTANCE:
        for page in {TABLE&-4096,(TABLE+1023)&-4096,0x645a3000}:
            uc.mem_map(page,4096,UC_PROT_READ)
            uc.mem_write(page,image[page-BASE:page-BASE+4096])
    else:
        uc.mem_map(MODE&-4096,4096,UC_PROT_READ|UC_PROT_WRITE)
    uc.mem_map(STACK-4096,4096,UC_PROT_READ|UC_PROT_WRITE)
    uc.mem_map(STOP,4096,UC_PROT_READ|UC_PROT_EXEC)
    return uc

def replay(image,entry,fixtures,trace,context):
    uc=machine(image,entry,context)
    reached=set()
    calls=Counter()
    call_args=[]
    digest=hashlib.sha256()
    begin,site,end=CALLERS[entry] if context else (entry,None,STOP)
    if trace:
        limits=[(entry,BOUNDS[entry]),CALLEES[entry]]
        if context:
            limits.append((begin,end))
        def observe(cpu,pc,size,data):
            if not any(lo<=pc<hi for lo,hi in limits):
                raise RuntimeError(f"Execution escaped at {pc:#x}")
            reached.add(pc)
            if pc==entry:
                call_args.append(cpu.reg_read(UC_ARM_REG_R0))
            if pc==site:
                calls[hex(pc)]+=1
        uc.hook_add(UC_HOOK_CODE,observe)
    for args in fixtures:
        uc.reg_write(UC_ARM_REG_CPSR,0x30)
        uc.reg_write(UC_ARM_REG_SP,STACK)
        uc.reg_write(UC_ARM_REG_LR,STOP|1)
        if entry==SCALE:
            mode=args[-1]
            uc.mem_write(MODE,as_words((mode,)))
        if context and entry==DISTANCE:
            coarse, fine=args
            x=max(0,sint(coarse+sint(fine)//32768))
            expected=distance_oracle(x)
            values={4:0,5:fine,6:coarse}
        elif context:
            a,b,gain,mode=args
            total=sint(a+b)
            x=abs(total)//1024
            if total<0:
                x=-x
            expected=sint(scale_oracle(x,mode)*gain)
            values={0:a,2:b,5:gain}
        elif entry==DISTANCE:
            x,=args
            expected=distance_oracle(x)
            values={0:x}
        else:
            x,mode=args
            expected=scale_oracle(x,mode)
            values={0:x}
        for reg,value in values.items():
            uc.reg_write(UC_ARM_REG_R0+reg,value&MASK)
        call_args.clear()
        uc.emu_start(begin|1,end,count=512)
        actual=uc.reg_read(UC_ARM_REG_R0)
        if actual!=expected&MASK or uc.reg_read(UC_ARM_REG_PC)!=end or uc.reg_read(UC_ARM_REG_SP)!=STACK:
            raise RuntimeError(f"{entry:#x} {args} expected {expected & MASK:#x}; stop {uc.reg_read(UC_ARM_REG_PC):#x}, got {actual:#x}")
        if trace and call_args!=[x&MASK]:
            raise RuntimeError(f"Original call arguments differ at {entry:#x}")
        digest.update(as_words((*args,actual)))
    return {"count":len(fixtures),"digest":digest.hexdigest(),"visited":[hex(pc) for pc in sorted(reached)],"original_sites":calls}

def main():
    image=Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(image).hexdigest()!=IMAGE_SHA256:
        raise ValueError("Unexpected image SHA")
    index_hash=verify_index(sys.argv[2])
    db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
    owners=ownership()
    table=struct.unpack_from("<512H",image,TABLE-BASE)
    if table!=tuple(round(65536*math.log2(1+i/512)) for i in range(512)):
        raise RuntimeError("Packaged table differs from independent mathematical oracle")
    rng=random.Random(2551)
    directed=sorted({0,*[x for bit in range(10,31) for k in (0,1,127,255,511,512) for d in (-1,0,1) if 0<(x:=(1<<bit)+(k<<(bit-9))+d)<0x80000000],
                     *[1024+2*i for i in range(512)],*[rng.randrange(0x80000000) for _ in range(4000)]})
    inputs={DISTANCE:[(x,) for x in directed],SCALE:[]}
    vals={-0x80000000,0x7fffffff,*range(-1024,1025),*[sint(rng.getrandbits(32)) for _ in range(4000)]}
    for scale,shift in MAGIC_SCALE.values():
        inv=pow(scale,-1,1<<32)
        vals.update(sint(n*inv) for n in (0,1,(1<<shift)-1,1<<shift,-1))
    inputs[SCALE]=[(v,m) for v in sorted(vals) for m in (0,1,2,3,MASK)]
    context={DISTANCE:[(x,0) for x in directed]+[(c,f) for c in (-3,0,3,2000) for f in (-32769,-32768,-1,0,32768,65536)],
             SCALE:[(a,b,g,m) for a in (-0x7fffffff,-65536,-1025,-1024,-1,0,1,1024,1025,65536,0x7fffffff) for b in (-1025,-1,0,1,1025) for g in (-2,1) for m in (0,1,2,3)]}
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for entry,end in BOUNDS.items():
        owner=owners[hex(entry)]
        row=owner["row"]
        size,region=db.execute("select size,region from function where va=?",(entry,)).fetchone()
        body=image[entry-BASE:end-BASE]
        inst=list(md.disasm(body,entry))
        if (size,region)!=(row["index_size"],"code") or len(inst)!=row["body_insns"] or hashlib.sha256(body).hexdigest()!=row["body_sha256"]:
            raise RuntimeError("Original body or fixed index identity changed")
        _,site,_=CALLERS[entry]
        witness=next(md.disasm(image[site-BASE:site-BASE+4],site))
        if witness.mnemonic!="bl" or int(witness.op_str[1:],16)!=entry or db.execute("select count(*) from call_edge where site_va=? and callee_va=? and kind='bl'",(site,entry)).fetchone()!=(1,):
            raise RuntimeError("Original call witness changed")
        for label,fixtures,use_caller in (("direct",inputs[entry],False),("caller",context[entry],True)):
            traced=replay(image,entry,fixtures,True,use_caller)
            control=replay(image,entry,fixtures,False,use_caller)
            if traced["digest"]!=control["digest"]:
                raise RuntimeError("Observation changes results")
            owner[label]={"traced":traced,"hook_free":control}
        missing={i.address for i in inst}-{int(pc,16) for pc in owner["direct"]["traced"]["visited"]}
        if missing!=({0x63d0d5b2} if entry==DISTANCE else set()):
            raise RuntimeError(f"Unexpected owner coverage gap {entry:#x}: {missing}")
    print(json.dumps({"image":IMAGE_SHA256,"logical_index":index_hash,"prior_grade_revision":BASELINE,"verified":owners},indent=2))

if __name__=="__main__":
    main()
```

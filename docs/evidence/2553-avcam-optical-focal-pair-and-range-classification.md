# E2553 — Lens focal-range classification and rounded focal-pair publication

Two S9R keys warrant **DECOMPILED → SPEC_READY** for the measured optical metadata contracts. The proposed function movement is `(0 unmapped, 0 located, -2 decompiled, +2 spec_ready)` on upstream `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and integration base `5163c7d866ef36ed87cefd73ac6186f68d0644e5`.

| Fixed entry | Callable bytes / indexed bytes | Original caller and verified continuation | Exact prior grade |
| --- | ---: | --- | --- |
| `0x63cfdd0e` | 94 / 118 | BL `0x63805fee`, continuation `0x63805ff2` | [E1990](1990-avcam-lens-metadata-classification-and-focal-pair.md) DECOMPILED |
| `0x63860f10` | 144 / 158 | BL `0x63862064`, class-byte store and continuation `0x6386206c` | E1990 DECOMPILED |

E1990 booked both manual grades in `db2a70ef`. Across that commit's nine rows, S9R moved by `(-9,0,+4,+5)`. Both pins carry the E1990 grade. The portable verifier checks the upstream pin and searches automatic ledgers for exact-key, native-entry or body-digest duplicates. [E1986](1986-avcam-lens-cache-reuse-and-replacement.md) and [E2132](2132-avcam-geometry-record-comparison-ratio-and-class-tests.md)/[E2140](2140-avcam-geometry-mode-and-eleven-byte-output-record.md)/[E2148](2148-avcam-coordinate-pair-selection-and-mode-latched-reference.md) cite these functions as callers or dependencies and carry no superseding grade for either key. The publisher, quotients, getters and enclosing callers receive zero incremental credit.

## Focal pair

The original caller suffix begins at `0x63805fda`. It selects the source lens payload in `r7`, reads the unsigned key halfword at `[r5+0x1b6]`, sets the two destination pointers to `[r4+0x2fa]` and `[r4+0x2fc]`, and makes the original call. A native preceding halfword store at `+0x2f8` remains distinct from both focal results.

The local owner copies eight payload bytes and calls the original publisher. Its results are two ordered numerator/denominator word pairs. If either denominator is zero, the owner writes both output halfwords as zero. Otherwise it multiplies each numerator by ten modulo 2³², adds half of that denominator modulo 2³², takes the unsigned quotient, and stores the low halfword. The direct cases also check the original four-register return, preservation of R4–R11 and restoration of SP. Directed fixtures cover zero in either denominator, fractional cases and both multiplication and rounding-add wrap.

E1990 left the pub-result null edge untested. All successful native publisher returns converge on one epilogue. At `0x6383a2b6` the epilogue writes the nonzero cache address `0x642fbf28` into the result slot held in `r7`, then returns at `0x6383a2c4`. The unmodified address calculation resolves from the packaged literal at `0x6383a2e4`. The focal-pair owner initializes the stack result slot before the call and tests it immediately after that call returns. Thus the null edge is infeasible on a successful return in the declared domain. All 38 callable owner starts run. The native caller is replayed through its continuation, including sentinels around both output halfwords.

## Focal-range class

The original caller calls at `0x63862064` and stores the resulting byte at `[r4+6]` before the stop at `0x6386206c`. With mode word 1, the native classifier first checks record kind 4 or 5 and signed version greater than one. Failed checks return 3. For the passing version, low nibble 1 yields 0 and low nibble 2 yields 1. In the remaining nibble cases two local payload bytes select 2 when either is nonzero and 3 when both are zero. The test corpus crosses all 16 nibble values and both trailing-field results with valid and invalid versions and kinds.

Other modes use the native version-qualified getters and publisher. The classifier returns 2 when the two published focal numerator words differ and 3 when equal. Both test modes cross all 98 packaged keys and the matching packed payloads and empty payload path. Additional version-boundary fixtures check zero, one, signed maximum and sign-bit-set values on the fallback. Every one of the 59 local instruction starts runs. The supported domain uses the packaged metadata inputs and the prepared local readable record. General formatting of malformed or arbitrary unpackaged payloads and the record's external producer remain outside this proof. The provider override is disabled during these cases.

The two stock extractions each produced 202 direct and 202 original-caller returns for the focal pair and 788 direct and 788 caller returns for the classifier. All 1,980 cases matched fresh hook-free controls.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). Also save the first Python block from [E1981](1981-avcam-complete-stock-lens-labels-and-aperture.md) as `lens_names.py`, from [E1982](1982-avcam-lens-cache-label-publication.md) as `lens_publication.py`, and from [E1990](1990-avcam-lens-metadata-classification-and-focal-pair.md) as `published_metadata.py` in the same directory. From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in focal_metadata; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `focal_metadata.py` | `7e1d99d7a847e1eaa3e0f0d016d7d5bcfaae9acbb4899ed9accbf71402e3b2fb` |

## focal_metadata.py

```python
"""Reproduce the two original lens numerical consumers and caller continuations."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm

from index_identity import verify_index
from lens_names import BASE,OUT,PAYLOAD,R,RET,SP,fraction_bytes,stock
from lens_publication import CACHE,CACHE_KEY,CACHE_RAW,PUBLISH
from published_metadata import CLASSIFY,PAIR,Metadata

REVISIONS=("3f861ca7dd9e269a45c7a616f0c1197beb9af318",)
BOUNDS={PAIR:0x63cfdd6c,CLASSIFY:0x63860fa0}
WINDOWS={PAIR:(0x63805fda,0x63805fee,0x63805ff2),CLASSIFY:(0x63862064,0x63862064,0x6386206c)}
MASK=0xffffffff
ORIGINAL_UC=u.Uc

def no_observation(*args,**kwargs):
    """Reuse the pinned memory setup without registering any hook."""
    vm=ORIGINAL_UC(*args,**kwargs)
    vm.hook_add=lambda *_,**__: None
    return vm

def records(revision,pattern,paths):
    result=subprocess.run(["git","grep","-i","-n","-E",pattern,revision,"--",*paths],capture_output=True,text=True)
    if result.returncode not in (0,1):
        raise RuntimeError(result.stderr)
    return result.stdout.splitlines()

def check_ownership(image,db,md):
    out={}
    for entry,end in BOUNDS.items():
        key=hex(entry)
        index,region=db.execute("select size,region from function where va=?",(entry,)).fetchone()
        body=image[entry-BASE:end-BASE]
        digest=hashlib.sha256(body).hexdigest()
        prior=[]
        for ref in REVISIONS:
            pattern=f"{entry:08x}|{digest}"
            matches=records(ref,pattern,["docs/avcam-map/*.jsonl"])
            for hit in matches:
                _,file,line,raw=hit.split(":",3)
                row=json.loads(raw)
                if row.get("va")==key or row.get("entry_va")==key or row.get("body_sha256")==digest:
                    raise RuntimeError("Unexpected alias or automatic grade")
            prose=records(ref,pattern,["docs",":(exclude)docs/avcam-map/*.jsonl"])
            if not any("1990-avcam-lens-metadata-classification-and-focal-pair.md" in line and "DECOMPILED" in line for line in prose):
                raise RuntimeError("Missing prior grade")
            allow=("1986-avcam-lens-cache-reuse-and-replacement.md","1990-avcam-lens-metadata-classification-and-focal-pair.md",
                   "2132-avcam-geometry-record-comparison-ratio-and-class-tests.md","2140-avcam-geometry-mode-and-eleven-byte-output-record.md",
                   "2148-avcam-coordinate-pair-selection-and-mode-latched-reference.md")
            if any(not any(name in line for name in allow) for line in prose):
                raise RuntimeError(f"Unexpected manual mention at {ref}")
            prior.append({"revision":ref,"manual_owner":"E1990","state":"DECOMPILED"})
        _,site,_=WINDOWS[entry]
        witness=next(md.disasm(image[site-BASE:site-BASE+4],site))
        if witness.mnemonic!="bl" or int(witness.op_str[1:],16)!=entry or db.execute("select count(*) from call_edge where site_va=? and callee_va=? and kind='bl'",(site,entry)).fetchone()!=(1,):
            raise RuntimeError("Missing original call witness")
        if (index,region)!=(118 if entry==PAIR else 158,"code"):
            raise RuntimeError("Wrong fixed owner span")
        out[key]={"index_bytes":index,"callable_bytes":len(body),"body_sha256":digest,"prior":prior,"site":hex(site)}
    return out

def make_vm(image,traced,md):
    if not traced:
        u.Uc=no_observation
    try:
        vm=Metadata(image)
    finally:
        u.Uc=ORIGINAL_UC
    for page in {begin&-4096 for begin,_,_ in WINDOWS.values()}:
        vm.cpu.mem_map(page,4096,5)
        vm.cpu.mem_write(page,vm.original(page,4096))
    used={entry:set() for entry in BOUNDS}
    incoming=[]
    if traced:
        def observe(cpu,pc,size,_):
            for entry,end in BOUNDS.items():
                if entry<=pc<end:
                    used[entry].add(pc)
                    if pc==entry:
                        incoming.append(tuple(cpu.reg_read(reg) for reg in R[:4]))
        vm.cpu.hook_add(u.UC_HOOK_CODE,observe)
    return vm,used,incoming

def rounded(a,b):
    if b==0:
        return 0
    return ((a+b//2)&MASK)//b

def oracle_pair(values):
    a,d,b,e=values
    if not d or not e:
        return 0,0
    return rounded(10*a&MASK,d)&65535,rounded(10*b&MASK,e)&65535

def write_cache(vm,raw,key,values):
    vm.cpu.mem_write(CACHE,struct.pack("<4I",*values))
    vm.cpu.mem_write(CACHE_RAW,raw+b"\x01")
    vm.cpu.mem_write(CACHE_KEY,struct.pack("<H",key))

def stock_oracle(vm,raw,key):
    source=raw if any(raw) else vm.rows.get(key,(0,0,bytes(8)))[2]
    return struct.unpack("<8I",fraction_bytes(source)[0])[:4]

def call(vm,entry,context,args,callees):
    begin,_,end=WINDOWS[entry] if context else (entry,None,RET)
    cpu=vm.cpu
    for reg,val in zip(R,(*args,*callees),strict=True):
        cpu.reg_write(reg,val)
    cpu.reg_write(arm.UC_ARM_REG_SP,SP)
    cpu.reg_write(arm.UC_ARM_REG_LR,RET|1)
    cpu.emu_start(begin|1,end,count=60000)
    if cpu.reg_read(arm.UC_ARM_REG_PC)!=end or cpu.reg_read(arm.UC_ARM_REG_SP)!=SP:
        raise RuntimeError(f"Instruction budget or stack mismatch at {entry:#x}")
    preserved=[cpu.reg_read(reg) for reg in R[4:]]
    if entry==CLASSIFY and context:
        expected=list(callees)
        expected[1]=0
    else:
        expected=list(callees)
    if preserved!=expected:
        raise RuntimeError("Unexpected register changes")
    return [cpu.reg_read(reg) for reg in R[:4]]

def run(image,traced,md):
    vm,reached,incoming=make_vm(image,traced,md)
    published=[(raw,key,None) for key in sorted(vm.rows) for raw in (bytes(8),vm.rows[key][2])]
    raw=vm.rows[20][2]
    boundaries=((0,0,3,1),(3,1,7,0),(0,3,1,4),(15,4,19,4),(65537,2,0x80000001,11),(MASK,MASK,0x1999999a,17))
    received={PAIR:{},CLASSIFY:{}}
    safe=[0x64140000+i for i in range(8)]
    for context in (False,True):
        digest=hashlib.sha256()
        for data,key,cached in published+[(raw,20,value) for value in boundaries]:
            incoming.clear()
            vm.prepare(data,key)
            expected=oracle_pair(cached if cached is not None else stock_oracle(vm,data,key))
            if cached is not None:
                write_cache(vm,data,key,cached)
            if context:
                regs=safe.copy()
                regs[0]=OUT-0x2f8
                regs[1]=OUT+0x40-0x1b6
                regs[3]=PAYLOAD
                vm.cpu.mem_write(OUT+0x40,struct.pack("<H",key))
                call(vm,PAIR,True,(0,0,0x67a5,0),regs)
                assert bytes(vm.cpu.mem_read(OUT-2,10))==struct.pack("<5H",0xa5a5,0x67a5,*expected,0xa5a5)
                args=(PAYLOAD,key,OUT+2,OUT+4)
            else:
                args=(PAYLOAD,key,OUT+8,OUT+12)
                result=call(vm,PAIR,False,args,safe)
                assert result==[*struct.unpack("<II",data),CACHE_RAW,CACHE]
                assert bytes(vm.cpu.mem_read(OUT+6,10))==struct.pack("<5H",0xa5a5,expected[0],0xa5a5,expected[1],0xa5a5)
            if traced:
                assert incoming==[args]
                # Publisher reaches its unique nonzero publication at native 0x6383a2b2.
                assert sum(site[0]==0x6383a2b2 for site in vm.path)==1
            digest.update(struct.pack("<H2H",key,*expected))
        received[PAIR][str(context)]={"count":len(published)+len(boundaries),"sha256":digest.hexdigest()}
        digest=hashlib.sha256()
        states=[(m,4,2,0,0,data,key) for data,key,_ in published for m in (0,2)]
        states += [(m,4,v,0,0,raw,20) for m in (0,2) for v in (0,1,3,0x7fffffff,0x80000000,0xffffffff)]
        states += [(1,k,v,n,e,raw,20) for k in (3,4,5,6) for v in (1,2,0x80000000) for n in range(16) for e in (0,0xab00)]
        for mode,kind,version,nibble,end,data,key in states:
            incoming.clear()
            vm.prepare(data,key,version,mode,kind,nibble,end)
            if mode==1:
                if kind not in (4,5) or version<2 or version>=0x80000000:
                    expected=3
                elif nibble in (1,2):
                    expected=nibble-1
                else:
                    expected=2 if end else 3
            else:
                usable=2 <= version <= 0x7fffffff
                a,_,b,_=stock_oracle(vm,data if usable else bytes(8),key if usable else 0xffff)
                expected=2 if a!=b else 3
            regs=safe.copy()
            if context:
                regs[0]=OUT
            result=call(vm,CLASSIFY,context,(0,0,0,0),regs)[0]
            assert result==expected
            if context:
                assert bytes(vm.cpu.mem_read(OUT+4,4))==bytes((0xa5,0xa5,expected,0xa5))
            if traced:
                assert len(incoming)==1
            digest.update(bytes((result,)))
        received[CLASSIFY][str(context)]={"count":len(states),"sha256":digest.hexdigest()}
    return received,{entry:sorted(pcs) for entry,pcs in reached.items()}

def main():
    image=stock(sys.argv[1])
    index=verify_index(sys.argv[2])
    db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    owners=check_ownership(image,db,md)
    trace,covered=run(image,True,md)
    control,_=run(image,False,md)
    assert trace==control
    # All normal publisher-return paths join this final literal/address publication.
    epilogue=list(md.disasm(image[0x6383a2b2-BASE:0x6383a2c8-BASE],0x6383a2b2))
    assert [(ins.address,ins.mnemonic,ins.op_str) for ins in epilogue if ins.address in (0x6383a2b6,0x6383a2c4)]==[(0x6383a2b6,"str","r3, [r7]"),(0x6383a2c4,"pop.w","{r4, r5, r6, r7, r8, pc}")]
    assert 0x6383a2b8+struct.unpack_from("<I",image,0x6383a2e4-BASE)[0]==CACHE
    for entry,end in BOUNDS.items():
        body=list(md.disasm(image[entry-BASE:end-BASE],entry))
        missing={ins.address for ins in body}-set(covered[entry])
        if missing:
            raise RuntimeError(f"Coverage gap {entry:#x}: {list(map(hex,missing))}")
        owners[hex(entry)].update(instruction_starts=len(body),traced=trace[entry],hook_free=control[entry])
    print(json.dumps({"logical_index":index,"verified":owners},indent=2))

if __name__=="__main__":
    main()
```

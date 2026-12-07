# E2549 — Movie noise-reduction selector, calibration pairs and coordinates

Four original movie noise-reduction helpers generate a bounded selector, three groups of calibration bytes and a pair of numerical coordinates. This packet follows the complete indexed incoming call sets for the four routines, with separate windows in the original owners. The windows execute unmodified instructions and use prepared request records, registers and calibration data. The two stock extractions reproduce 3,165 observed runs and 3,165 hook-free controls apiece.

## Selector and its publication

The stock function at `0x6397cdc8` first reads byte +0x34 from the packaged configuration pointer at `0x645a8420`. A value of 3 returns zero before reading the request word. Otherwise the request word at +0 selects the packaged four-entry branch table. Mode 0 returns zero. In modes 1, 2 and 3 the result is `2*mode-1` for zero relay in r1, or `2*mode` for nonzero relay. The table maps those three modes to the even/odd pairs {1,2}, {3,4} and {5,6}. The report branch for request words above 3 is outside this packet.

All six indexed calls belong to `0x6397ed10`. The replay includes the original word store at caller SP+0x114 and the adjacent marker 4 at +0x118 for each call. Three windows reproduce the original byte load from SP+0x101. The other three start after the relay register is prepared. The caller falls through or branches to additional work after the verified store. Two of these call sites are in the enclosing producer's calibration fallback paths. The verified subwindows include the bounded selector and its stores, ending before the enclosing diagnostic.

## Coefficients and coordinates

For profiles 2, 4 and 7 the bank is addressed through stock pointer `0x645a6b04` to `0x64338b70`. Profiles 0, 1, 3, 5 and 6 use pointer `0x645a8eb8` to `0x64336658`. The mask checks partition every profile from zero to seven. The two main caller profile domains come from [E2465](2465-avcam-yc-noise-reduction-profile-producers.md). For the additional coordinate caller, the instructions at `0x63d44218..0x63d44226` prepare profile 7 in the request at caller SP+4.

| Native entry | Caller contract | Fixed profiles | Other profiles |
| --- | --- | --- | --- |
| `0x6397cb98` | Read request +0x5c and write destination +0 and +1 | Copy bank +6 and +7. Ignore detail. | Accept detail word `d` at request +0x9c in 0–2. Copy the pair at bank `0xb86+8*d`. |
| `0x6397cc54` | Read profile from r1 and write seven destination bytes | Copy bank +0x444 and +0x445. | Copy bank +0xb44 and +0xb45. |
| `0x6397c95c` | Read request +0x5c and write a ten-byte record | Use the six bytes starting at bank +0x43e. | Use the six bytes starting at bank +0xb3e. |

The seven-byte routine overwrites offsets +2 through +6 with zero in both bank paths. The ten-byte routine rotates the six calibration bytes, storing the last byte first at destination +4 and the other five in original order at +5 through +9. It then writes the two coordinate halfwords. All six coordinate operands are unsigned words read from the request.

| Destination | Halfword value before narrowing |
| --- | --- |
| +0 | `(u32(+0x8c) >> 1) + u32(+0x84) - u32(+0x74)` |
| +2 | `(u32(+0x90) >> 1) + u32(+0x88) - u32(+0x78)` |

The stock code shifts the two extent words logically and keeps the low 16 bits of each result. The guarded tests distinguish truncation from saturation, odd extents from rounding up, negative coordinates from flooring at zero, and separate values for the two axes. Limb carry beyond the stored halfword has no independent representation in the output. The two coefficient routines with profile aliases return to their caller with r0 equal to the destination for the seven-byte record and `1 << profile` for the detail pair. The ten-byte routine leaves its destination in r0. These caller register observations establish the values left by the stock instructions.

The first detail and seven-byte callers publish at an out-of-frame record +6 and +0x94. The second uses offsets +6 and +0x94 relative to SP+4. The first coordinate caller writes at SP+0x8e. The extra caller writes at its external record +0x9c and also clears its original private stack fields around SP+0x9a. The verifier checks the auxiliary halfword at SP+0x98, including the original high-bit-to-zero rule.

## Observations and bounds

| Native entry | Original BL sites | Returns per image per profile | Ordinary instruction starts |
| --- | --- | ---: | ---: |
| `0x6397cdc8` | `0x6397eeba`, `0x6397eeec`, `0x6397ef38`, `0x6397ef50`, `0x6397ef9c`, `0x6397effa` | 2,880 | 31 |
| `0x6397cb98` | `0x6397ec82`, `0x6397f1cc` | 81 | 45 |
| `0x6397cc54` | `0x6397ecaa`, `0x6397f206` | 24 | 32 |
| `0x6397c95c` | `0x6397f1fe`, `0x63d442c0` | 180 | 56 |

The observed runs check the original BL's LR, the child arguments, the ordered width and value of 15,000 stores, and the complete ordinary instruction-start sets. The hook-free runs use different emulator instances with no code or memory hooks. Both profiles check destination canaries, saved registers, restored SP, private source bytes and the original continuation. Each table caller uses packaged bank bytes and two independently patterned nonzero banks. Values outside profiles 0–7 and detail values outside 0–2 in nonfixed profiles are diagnostic inputs. They are outside the verified contract. A fixed-bank fixture supplies a high-bit detail word to check that detail is ignored on that path.

The replay covers the local contract in the stated ordinary domain. The full caller prologues, all preceding request production, runtime calibration provenance and physical image response remain open.

## Fixed-row accounting

All four keys have [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED records at both upstream `3f861ca7` and topic `5163c7d8`. The exact records are in `linked-decompiled-functions-3.jsonl` for the selector and coordinate owners, `linked-decompiled-functions-1.jsonl` for the detail pair, and `linked-decompiled-functions-4.jsonl` for the seven-byte record. Exact address, keyed ledger, native entry, odd Thumb and decimal alias searches found no later manual or ledger promotion on either revision. The index has no separate function row for either earlier entry at `0x6397cb98` or `0x6397cc54`.

| Fixed S9R key | Native entry | Indexed bytes | Upstream prior | Topic prior | Proposed |
| --- | --- | ---: | --- | --- | --- |
| `0x6397cdc8` | `0x6397cdc8` | 92 | DECOMPILED | DECOMPILED | SPEC_READY |
| `0x6397cb9a` | `0x6397cb98` | 190 | DECOMPILED | DECOMPILED | SPEC_READY |
| `0x6397cc58` | `0x6397cc54` | 100 | DECOMPILED | DECOMPILED | SPEC_READY |
| `0x6397c95c` | `0x6397c95c` | 190 | DECOMPILED | DECOMPILED | SPEC_READY |

The upstream S9R aggregate is 1,144 UNMAPPED, 386 LOCATED, 12,711 DECOMPILED and 42,541 SPEC_READY. The topic aggregate is 1,134, 385, 12,685 and 42,578 respectively. The proposed delta to either is −4 DECOMPILED and +4 SPEC_READY. The nearby CalcSk owner, parent callers, native aliases and tags receive zero additional credit.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in movie_nr_fields; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `movie_nr_fields.py` | `888f0e4e3a2cf0c81da3887936d673dcb80f14118a4e32ec0f6f111044f0ed58` |

## movie_nr_fields.py

```python
"""Replay stock YC movie noise-reduction numerical and parameter windows."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
CODE, DETAIL, FLAGS, COORD = 0x6397cdc8,0x6397cb98,0x6397cc54,0x6397c95c
FIXED, ROW, CFG = 0x64338b70,0x64336658,0x6433bc70
SLOTS = ((0x645a6b04,FIXED),(0x645a8eb8,ROW),(0x645a8420,CFG))
STACK, OUT, AUX, SOURCE = 0x21100000,0x21103000,0x21105000,0x21106000
SP = STACK+0x800
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
BODY = {
    CODE: ((CODE,0x6397cde4),(0x6397cde8,0x6397ce06),(0x6397ce10,0x6397ce18)),
    DETAIL: ((DETAIL,0x6397cbf4),(0x6397cc02,0x6397cc0e),(0x6397cc1c,0x6397cc20)),
    FLAGS: ((FLAGS,0x6397cc90),(0x6397cc9c,0x6397ccac)),
    COORD: ((COORD,0x6397c9cc),(0x6397c9e0,0x6397ca08)),
}
CODE_ROUTES = (
    (0x6397eeae,0x6397eeba,0x6397eec4),
    (0x6397eee4,0x6397eeec,0x6397eefa),
    (0x6397ef1c,0x6397ef38,0x6397ef42),
    (0x6397ef44,0x6397ef50,0x6397ef5e),
    (0x6397ef90,0x6397ef9c,0x6397efb2),
    (0x6397efea,0x6397effa,0x6397f006),
)
TABLE_ROUTES = (
    (DETAIL,0x6397eb20,0x6397ec7e,0x6397ec82,0x6397ec86,(7,)),
    (DETAIL,0x6397ed10,0x6397f1c6,0x6397f1cc,0x6397f1d0,range(7)),
    (FLAGS,0x6397eb20,0x6397eca4,0x6397ecaa,0x6397ecae,(7,)),
    (FLAGS,0x6397ed10,0x6397f202,0x6397f206,0x6397f20a,range(7)),
    (COORD,0x6397ed10,0x6397f1f6,0x6397f1fe,0x6397f202,range(7)),
    (COORD,0x63d44190,0x63d4429c,0x63d442c0,0x63d442c4,(7,)),
)
ROWS = ((CODE,CODE,92),(DETAIL,0x6397cb9a,190),(FLAGS,0x6397cc58,100),(COORD,COORD,190))
FIXED_PROFILES = {2,4,7}


def page(address):
    return address&~4095


def mem_set(vm, collection):
    for address,data in collection:
        vm.mem_write(address,bytes(data))


def pack(data, offset, width, value):
    data[offset:offset+width]=value.to_bytes(width,'little')


def build_vm(image, ranges, observe, watch):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    executables={page(pc) for lo,hi in ranges for pc in range(lo,hi,2)}
    for p in executables|{page(s) for s,_ in SLOTS}:
        vm.mem_map(p,4096,5 if p in executables else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for address,length,prot in ((STACK,4096,3),(OUT,4096,3),(AUX,4096,1),(SOURCE,4096,1),
                                (ROW,0xb98,1),(FIXED,0x446,1),(CFG,0x35,1)):
        for p in range(page(address),page(address+length-1)+1,4096):
            vm.mem_map(p,4096,prot)
    visits,stores=set(),[]
    if observe:
        def code(cpu,pc,width,_):
            assert any(a<=pc<pc+width<=b for a,b in ranges),hex(pc)
            visits.add(pc)
            watch(cpu,pc)

        def write(_,kind,address,width,value,_opaque):
            if SP-16<=address<address+width<=SP:
                return
            stores.append((address,width,value & ((1<<(8*width))-1)))
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    return vm,visits,stores


def reset(vm, values):
    regs=[0x98201000+i for i in range(13)]
    for i,value in values.items():
        regs[i]=value
    vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
    for r,value in zip(R,regs,strict=True):
        vm.reg_write(r,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,0x21200001)
    return regs


def finish(vm, stop, regs, saved):
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
    assert vm.mem_read(STACK,SP-STACK-16)==saved[:SP-STACK-16]
    assert vm.mem_read(SP,4096-(SP-STACK))==saved[SP-STACK:]


def producer(image, route, observe):
    start,site,stop=route
    i=CODE_ROUTES.index(route)

    def watch(cpu,pc):
        if pc==CODE:
            assert tuple(cpu.reg_read(r) for r in R[:2])==(SP+0xb8,relay)
            assert cpu.reg_read(arm.UC_ARM_REG_LR)==site+5

    vm,seen,stores=build_vm(image,BODY[CODE]+((start,stop),),observe,watch)
    digest,counts=sha256(),Counter()
    for mode,relay,gate,tag,aux in product(range(4),(0,1,128,255),(0,2,3,4,255),
                                          (0,0x84310002),(0,0x113,0xf013)):
        # Three windows load the actual relay byte. The other windows use
        # the already prepared relay register. The selector is a full word.
        expected=0 if gate==3 or mode==0 else 2*mode-1+int(relay!=0)
        cfg=bytearray(0x35)
        cfg[0x34]=gate
        stack=bytearray(b'\xc3'*4096)
        pack(stack,SP-STACK+0xb8,4,mode)
        pack(stack,SP-STACK+0x101,1,relay)
        aux_record=bytearray(4096)
        aux_record[0x96:0x98]=b'\x11\x33'
        pack(aux_record,0xd50,2,aux)
        mem_set(vm,((STACK,stack),(CFG,cfg),(AUX,aux_record)))
        register_setup={0:tag,1:0x71180101 if i in (0,4,5) else relay,5:AUX-0x2000,7:AUX}
        if i==1:
            register_setup.update({0:SP+0xb8,3:3})

        expected_stores=[]
        if i in (0,4,5):
            expected_stores.extend(((0x110,4,2),(0x10c,4,tag)))

        else:
            expected_stores.extend(((0x108,4,3),(0x10c,4,2),(0x110,4,2)))
        expected_stores.extend(((0x118,4,4),(0x114,4,expected)))
        for offset,width,value in expected_stores:
            pack(stack,SP-STACK+offset,width,value)
        regs=reset(vm,register_setup)
        if i==5:
            regs[9]=register_setup[5]+0x1284
        stores.clear()
        vm.emu_start(start|1,stop,count=160)
        finish(vm,stop,regs,stack)
        assert vm.reg_read(R[0])==expected,(hex(site),mode,relay,gate,expected)
        assert vm.mem_read(CFG,len(cfg))==cfg and vm.mem_read(AUX,4096)==aux_record
        if observe:
            want=[(SP+o,w,v) for o,w,v in expected_stores]
            assert stores==want,(hex(site),stores,want)
        counts[f'value_{expected}']+=1
        counts['returns']+=1
        counts['stores']+=len(expected_stores)
        digest.update(repr((mode,relay,gate,tag,aux,bytes(vm.mem_read(SP+0x108,0x14)))).encode())
    return dict(counts=counts,sha256=digest.hexdigest()),seen


def calibration(image, n, bank):
    length=0x446 if bank==FIXED else 0xb98
    if n==0:
        return image[bank-BASE:bank-BASE+length]
    return bytes((i*(17 if n==1 else 29)+11*(i>>8)+(43 if bank==FIXED else 98)+7*n)%256
                 for i in range(length))


def output(entry, profile, detail, bank, words):
    fixed=profile in FIXED_PROFILES
    if entry==DETAIL:
        p=6 if fixed else 0xb86+8*detail
        return [(0,1,bank[p]),(1,1,bank[p+1])]
    if entry==FLAGS:
        p=0x444 if fixed else 0xb44
        return [(0,1,bank[p]),(1,1,bank[p+1])]+[(j,1,0) for j in range(2,7)]
    p=0x43e if fixed else 0xb3e
    data=[(4,1,bank[p+5])]+[(j+5,1,bank[p+j]) for j in range(5)]
    for i,(base,extent,origin) in enumerate(words):
        data.append((2*i,2,((extent>>1)+base-origin)%65536))
    return data


def coefficients(image, route, observe):
    entry,owner,start,site,stop,profiles=route
    second=owner==0x6397ed10
    converter=owner==0x63d44190

    def watch(cpu,pc):
        if pc==entry:
            assert tuple(cpu.reg_read(r) for r in R[:2])==(dest,profile if entry==FLAGS else src)
            assert cpu.reg_read(arm.UC_ARM_REG_LR)==site+5

    vm,seen,stores=build_vm(image,BODY[entry]+((start,stop),),observe,watch)
    digest,counts=sha256(),Counter()
    coords=(
        ((0,0,0),(0,0,0)),
        ((1,9,23),(65530,73,3)),
        ((65535,65535,0),(0,1,1)),
        ((0x12345678,0x80000003,0xfffd5360),(0xf0000080,0xfffffffe,0x40000003)),
        ((0xffffffff,0xffffffff,0),(0,0,0xffffffff)),
        ((0,0xfffffffe,0x80000000),(0xffff0000,0x0000fffe,0x0000ffff)),
    )
    for n in range(3):
        fixed,row=calibration(image,n,FIXED),calibration(image,n,ROW)
        mem_set(vm,((FIXED,fixed),(ROW,row)))
        for profile in profiles:
            details=(0,1,2) if profile not in FIXED_PROFILES else (0,1,2,0x8000ffff)
            if entry!=DETAIL:
                details=(0,)
            for detail,words,lane in product(details,coords if entry==COORD else coords[:1],
                                             (0,0x712a,0x8001) if converter else (0,)):
                source=bytearray(b'\xa7'*4096)
                destination=bytearray(b'\x95'*4096)
                src=SP+(0xac if second else 4)
                pack(source,src-STACK+0x5c,4,profile)
                pack(source,src-STACK+0x9c,4,detail)
                if entry==COORD:
                    for offs,vec in zip(((0x84,0x8c,0x74),(0x88,0x90,0x78)),words,strict=True):
                        for off,val in zip(offs,vec,strict=True):
                            pack(source,src-STACK+off,4,val)
                if converter:
                    dest=OUT+0x9c
                    register_setup={4:AUX,6:OUT}
                    origin=bytearray(4096)
                    pack(origin,0x38,4,SOURCE)
                    auxiliary=bytearray(4096)
                    pack(auxiliary,0xf0,2,lane)
                    mem_set(vm,((AUX,origin),(SOURCE,auxiliary)))
                else:
                    offsets={DETAIL:6,FLAGS:0x94,COORD:0x8a}
                    dest=(SP+4 if second else OUT)+offsets[entry]
                    register_setup={} if second else {4:OUT}
                mem_set(vm,((STACK,source),(OUT,destination)))
                modeled=output(entry,profile,detail,fixed if profile in FIXED_PROFILES else row,words)
                expected=[]
                if converter:
                    expected=[(SP+0x98,2,lane if lane<0x8000 else 0),(SP+0x9a,2,0),
                              (SP+0x9c,4,0),(SP+0xa0,4,0),(SP+0xa4,4,0)]
                    for addr,width,val in expected:
                        pack(source,addr-STACK,width,val)
                expected.extend((dest+off,w,v) for off,w,v in modeled)
                for off,width,val in modeled:
                    pack(source if second else destination,dest-(STACK if second else OUT)+off,width,val)
                regs=reset(vm,register_setup)
                stores.clear()
                vm.emu_start(start|1,stop,count=160)
                finish(vm,stop,regs,source)
                native_r0 = 1<<profile if entry==DETAIL else dest
                assert vm.reg_read(R[0])==native_r0,(hex(entry),profile,vm.reg_read(R[0]),native_r0)
                assert vm.mem_read(OUT,4096)==destination
                assert vm.mem_read(FIXED,len(fixed))==fixed and vm.mem_read(ROW,len(row))==row
                if converter:
                    assert vm.mem_read(AUX,4096)==origin and vm.mem_read(SOURCE,4096)==auxiliary
                if observe:
                    assert stores==expected,(hex(site),stores,expected)
                counts['returns']+=1
                counts['stores']+=len(expected)
                counts[f'profile_{profile}']+=1
                digest.update(repr((n,profile,detail,words,lane,bytes(vm.mem_read(dest,len(modeled))))).encode())
    return dict(counts=counts,sha256=digest.hexdigest()),seen


def setup(image, index):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    for address,value in SLOTS:
        assert unpack_from('<I',image,address-BASE)==(value,)
    targets=tuple(0x6397cde4+2*b for b in image[0x6397cde4-BASE:0x6397cde8-BASE])
    assert targets==(0x6397ce14,0x6397cde8,0x6397cdf2,0x6397cdfc)
    visited={}
    uri=Path(index).resolve().as_uri()+'?mode=ro'
    with sqlite3.connect(uri,uri=True) as db:
        for entry,key,size in ROWS:
            assert db.execute('select va,size,region,origins from function where va in (?,?)',
                              (entry,key)).fetchall()==[(key,size,'code','prologue')]
            indexed=db.execute("select caller_va,site_va,kind from call_edge where callee_va in (?,?)",
                               (entry,key)).fetchall()
            measured=([(0x6397ed10,s,'bl') for _,s,_ in CODE_ROUTES] if entry==CODE else
                     [(p,s,'bl') for e,p,_,s,_,_ in TABLE_ROUTES if e==entry])
            assert sorted(indexed)==sorted(measured),(entry,indexed,measured)
            for _,site,_ in measured:
                op,=decoder.disasm(image[site-BASE:site-BASE+4],site)
                assert (op.mnemonic,op.op_str)==('bl',f'#{entry:#x}')
            visited[entry]=set()
            for lo,hi in BODY[entry]:
                instructions=tuple(decoder.disasm(image[lo-BASE:hi-BASE],lo))
                assert sum(op.size for op in instructions)==hi-lo
                visited[entry].update(op.address for op in instructions)
    return logical,visited


def main(image_path,index_path):
    image=Path(image_path).read_bytes()
    logical,ordinary=setup(image,index_path)
    receipt={}
    visited={x:set() for x,_,_ in ROWS}
    profiles=([(CODE,r[1],producer,r) for r in CODE_ROUTES]+
              [(r[0],r[3],coefficients,r) for r in TABLE_ROUTES])
    for entry,site,run,route in profiles:
        observed,seen=run(image,route,True)
        control,no_seen=run(image,route,False)
        assert observed==control and not no_seen
        visits=seen&ordinary[entry]
        visited[entry].update(visits)
        receipt[f'{site:#x}']=dict(entry=f'{entry:#x}',ordinary_starts=len(visits),
                                   observed=observed,hook_free=control)
    coverage={}
    for entry,key,size in ROWS:
        assert visited[entry]==ordinary[entry], (hex(entry),[hex(a) for a in sorted(ordinary[entry]-visited[entry])])
        coverage[hex(key)]=len(ordinary[entry])
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,coverage=coverage,windows=receipt),
                     indent=2,sort_keys=True))


if __name__=='__main__':
    main(*sys.argv[1:])
```

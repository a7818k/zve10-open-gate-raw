# E2576 — YC calibration knot brackets and capture coefficient adjustment

Three distinct original S9R routines support a scoped **DECOMPILED → SPEC_READY** upgrade. The first finds a knot in an unsigned calibration table, the second writes the two enclosing indices, and the third chooses the capture noise-reduction coefficient published by its original YC caller.

## Original caller paths

The YC calibration parent at `0x63949188` calls the four-knot record producer used by [E2515](2515-avcam-yc-four-knot-calibration-record-composition.md) at BL `0x639491bc`, then calls the distinct coefficient consumer `0x63948be4` at BL `0x639491e0`. E2576 starts at `0x63948c1c` with that consumer’s request, calibration pointer and private stack already staged. The original instructions load the unsigned key at request +0xe2, pass count 4, and call `0x63d40cec` at `0x63948c38`. That routine calls the native search entry `0x63d40cb0` at `0x63d40cf4`. After both returns the original caller reloads the two published byte indices and uses them to fetch both selected halfwords into r9 and r10. The window ends at `0x63948c50`, before further interpolation. [E2515](2515-avcam-yc-four-knot-calibration-record-composition.md)

The separate capture coefficient window starts in indexed owner `0x63975e44` at `0x63975f80`. The corrected index ties that owner to the stock `YC: GetExtInfo: CAMNRSTL_CAP_ank_diff_mode = 0x%x` literal at `0x63f2509e`. The original BL at `0x63975f96` enters `0x63d43964`, with mode already in r1. The caller loads the coefficient from record +0x08, adjustment enable from +0x30, state from +0x18, alternate coefficient from +0x34, and ceiling from +0x36. The caller also copies the staged calibration byte to record +0x5c. It stores the returned u16 at record +0x5e before the window ends at `0x63975fa4`. Later original instructions at `0x63975fde` read that field as the key for the YC bracket at `0x63975fe6`. The profile inputs are private staged fixtures and the execution stays in the local numerical path.

## Independent numerical oracle

For four ordered u16 knots, the search direction is ascending when the first knot is at most the last and descending otherwise. The search returns the first index where the knot meets or passes the key in that direction, or returns 4 if none does. Ties use the first eligible index and repeated knots are allowed. The bracket returns index 0 twice when the search yields 0, index 3 twice when the search yields 4, and `j−1,j` otherwise. It writes the lower index first and the upper index second. The caller reads the selected indices and dereferences the actual two knots. The measured contract admits aligned four-halfword tables and a u16 key, as supplied by the stock caller; arbitrary counts and nonmonotone tables are outside the replay.

For capture mode 9, the result is the alternate coefficient if the state word is 1, 2, 4 or 5. All other states return the base coefficient. Modes 8 and 20 tail-branch to the original adjustment helper at native `0x6397c3fc`. With adjustment disabled, let the intermediate be the base. With adjustment enabled, add the u16 offset and narrow to 16 bits, or subtract it when the calibration flag is set. Subtraction below zero takes the immediate zero return. Otherwise apply `max(floor, min(ceiling, intermediate))` in that order. The original resolves the offset and floor records through stock slots `0x645a5640` and `0x645aa864`. Other tested modes return the base. The replay covers the two adjustment mode values, mode 9’s complete state set and surrounding cases, and several other mode values. It includes offset equality, underflow, addition wrap, ceiling equality, and a floor above the ceiling.

Per extraction, the independent oracle agrees with 112 original bracket windows and 7,680 original capture windows, including 1,920 calls through the adjustment tail path. Each window is repeated in a separate hook-free guest. The verifier checks the native return path, nested preserved registers, SP, final caller-selected values, ordered output and argument stores, complete output and staged input bytes, and stack canaries. All 27, 17 and 23 native instruction starts of the proposed owners execute. The numerical windows access declared private fixture and stock data.

## Exact grade accounting

| Fixed row | Native entry | Bytes | Existing ownership on both pins | Proposal |
| --- | --- | ---: | --- | --- |
| `0x63d40cb4` | `0x63d40cb0` | 56 | [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED | SPEC_READY |
| `0x63d40cec` | `0x63d40cec` | 52 | [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) DECOMPILED | SPEC_READY |
| `0x63d43966` | `0x63d43964` | 56 | [E7039](7039-avcam-linked-scale-engine-v6-batch-2.md) DECOMPILED | SPEC_READY |
| `0x6397c3fe` | `0x6397c3fc` | 70 | [E7027](7027-avcam-linked-scale-engine-v3-and-batch-1.md) DECOMPILED, subsequently SPEC_READY in `s3-band-upgrades-2.jsonl:57` | Existing helper credit |

Upstream `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and topic `1bc4978cdcb0af6254578cf3df041d7ac916a4d1` agree. The audit searches fixed/native and odd hexadecimal and decimal aliases, full row and decoded native SHA-256 values, historical patches, and documentary owner references. The only counted changes are −3 DECOMPILED and +3 SPEC_READY for the first three function keys. No tag or caller movement is proposed. [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) · [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) · [E7039](7039-avcam-linked-scale-engine-v6-batch-2.md)

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_bracket_capture; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_bracket_capture.py` | `1254762e1466605052aad6a9e3e61862874c46434d90b33536369a9698b3d0d9` |

## yc_bracket_capture.py

```python
"""Verify original YC knot-pair and capture coefficient caller windows."""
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
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
SEARCH, BRACKET, MODE, ADJUST = 0x63d40cb0, 0x63d40cec, 0x63d43964, 0x6397c3fc
OFFSET, FLOOR = 0x644289c8, 0x64332340
REG = tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
STACK, RECORD, KNOTS, AUX = (0x22000000+i*4096 for i in range(4))
SP = STACK+0x800
ROWS = ((SEARCH,0x63d40cb4,56,0x63d40cec),(BRACKET,BRACKET,52,0x63d40d10),
        (MODE,0x63d43966,56,0x63d4399e),(ADJUST,0x6397c3fe,70,0x6397c438))
BRACKET_WINDOW = (0x63948c1c,0x63948c50)
CAPTURE_WINDOW = (0x63975f80,0x63975fa4)
CODE = (BRACKET_WINDOW,CAPTURE_WINDOW,*((native,end) for native,_,_,end in ROWS))
ROMS = (OFFSET,FLOOR,0x645a5640,0x645aa864)
RETURNS = {0x63d40cf8: (SEARCH,), 0x63948c3c: (BRACKET,), 0x63975f9a: (MODE, ADJUST)}
PRESERVED = (*REG[4:12],a.UC_ARM_REG_SP)
CAPTURE_LABEL = b"YC: GetExtInfo: CAMNRSTL_CAP_ank_diff_mode = 0x%x"
LINKS = ((0x63948c38,0x63948be4,BRACKET,"bl"),(0x63d40cf4,BRACKET,SEARCH,"bl"),
         (0x63975f96,0x63975e44,MODE,"bl"),(0x63d43984,0x63d43966,ADJUST,"b.w"))


class Replay:
    def __init__(self,image,observe):
        self.observe = observe
        self.all_pcs=set()
        self.vm = vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        code_pages = {page for lo,hi in CODE for page in range(lo&-4096,(hi+4095)&-4096,4096)}
        for page in sorted(code_pages | {v&-4096 for v in ROMS}):
            vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if page in code_pages else 0))
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        for page in (STACK,RECORD,KNOTS,AUX):
            vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page in (STACK,RECORD) else 0))
        if observe:
            vm.hook_add(u.UC_HOOK_CODE,self.code)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)

    def code(self,vm,pc,width,_):
        assert any(lo<=pc<pc+width<=hi for lo,hi in CODE),hex(pc)
        if pc in (SEARCH,BRACKET,MODE,ADJUST):
            self.calls.append((pc,tuple(vm.reg_read(r) for r in REG[:3])))
            self.context[pc]=tuple(vm.reg_read(r) for r in PRESERVED)
        if pc in RETURNS:
            for entry in RETURNS[pc]:
                if entry in self.context:
                    assert tuple(vm.reg_read(r) for r in PRESERVED)==self.context.pop(entry)
        self.all_pcs.add(pc)
        if pc==0x63d40cf8:
            self.index=vm.reg_read(REG[0])

    def write(self,vm,access,addr,width,value,_):
        if SP-48<=addr<addr+width<=SP:
            return
        assert (addr,width) in self.allowed_writes, (hex(addr),width)
        self.writes.append((addr,width,value&((1<<(8*width))-1)))

    def run(self,window,inputs,regs,writes,prepared=()):
        vm = self.vm
        for address,blob in inputs.items():
            vm.mem_write(address,bytes(blob))
        for i,reg in enumerate(REG):
            vm.reg_write(reg,regs.get(i,0x25760000+i))
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        self.calls,self.writes,self.index,self.context = [],[],None,{}
        self.allowed_writes=tuple((address,width) for address,width,value in writes)
        expected = {address:bytearray(blob) for address,blob in inputs.items()}
        for address,width,value in writes:
            base = next(base for base,blob in inputs.items() if base<=address<address+width<=base+len(blob))
            expected[base][address-base:address-base+width] = value.to_bytes(width,"little")
        begin,stop=window
        vm.emu_start(begin|1,stop,count=500)
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop and vm.reg_read(a.UC_ARM_REG_SP)==SP
        for address,blob in expected.items():
            actual=vm.mem_read(address,len(blob))
            if address==STACK:
                assert actual[:SP-STACK-48]==blob[:SP-STACK-48]
                assert actual[SP-STACK:]==blob[SP-STACK:],[(hex(STACK+i), a, b) for i,(a,b) in enumerate(zip(actual,blob)) if i>=SP-STACK and a!=b][:15]
            else:
                assert actual==blob,(hex(address),actual[:10].hex(),blob[:10].hex())
        if self.observe:
            assert self.writes==writes,(self.writes,writes)
            assert self.calls==list(prepared),(self.calls,prepared)
            assert not self.context
        return tuple(vm.reg_read(reg) for reg in REG)


def bracket(replay,keys,key):
    record=bytearray(b"\xa5"*4096)
    record[0xe2:0xe4]=key.to_bytes(2,"little")
    knots=bytearray(b"\x69"*4096)
    pack_into("<4H",knots,0,*keys)
    ascending=keys[0]<=keys[-1]
    matches=(i for i,knot in enumerate(keys) if (key<=knot if ascending else key>=knot))
    index=next(matches,4)
    if index in (0,4):
        lower=upper=min(index,3)
    else:
        lower,upper=index-1,index
    low_byte,high_byte=SP+0x387,SP+0x386
    writes=[(SP,4,high_byte),(low_byte,1,0),(high_byte,1,0),(low_byte,1,lower),(high_byte,1,upper)]
    calls=((BRACKET,(key,KNOTS,4)),(SEARCH,(key,KNOTS,4)))
    regs=replay.run(BRACKET_WINDOW,{RECORD:record,KNOTS:knots,STACK:b"\x54"*4096},
                    {4:RECORD,6:KNOTS},writes,calls)
    assert (regs[0],regs[2],regs[7],regs[10],regs[9])==(upper,upper,lower,keys[upper],keys[lower]),(keys,key,lower,upper,regs)
    if replay.observe:
        assert replay.index==index
    return index,lower,upper,keys[lower],keys[upper]


def capture(replay,base,mode,enable,state,value,ceiling,offset,subtract,floor):
    record=bytearray(b"\xa5"*4096)
    for off,spec,number in ((8,"H",base),(0x18,"I",state),(0x30,"I",enable),
                            (0x34,"H",value),(0x36,"H",ceiling)):
        pack_into("<"+spec,record,off,number)
    aux=bytearray(b"\x69"*4096)
    aux[0xce4]=0x42
    if mode==9:
        expected=value if state in (1,2,4,5) else base
    elif mode in (8,20):
        if enable and subtract and base<offset:
            expected=0
        else:
            shifted=(base+(-offset if subtract else offset) if enable else base)%65536
            expected=max(floor,min(ceiling,shifted))
    else:
        expected=base
    calls=[(MODE,(base,mode,enable))]
    if mode in (8,20):
        calls.append((ADJUST,(enable,base,ceiling)))
    regs=replay.run(CAPTURE_WINDOW,{RECORD:record,AUX:aux,STACK:b"\x54"*4096,
                                OFFSET:offset.to_bytes(2,"little")+bytes((subtract,)),
                                FLOOR+0x4e:floor.to_bytes(2,"little")},
                    {1:mode,3:AUX,4:RECORD},[(RECORD+0x5c,1,0x42),(SP,4,value),(SP+4,4,ceiling),(RECORD+0x5e,2,expected)],calls)
    assert regs[0]==expected and regs[4]==RECORD
    return expected


def audit(image,index):
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    rows={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for native,key,size,end in ROWS:
            assert db.execute("select va,size,region,origins from function where va between ? and ?",(native,key|1)).fetchall()==[(key,size,"code","prologue")]
            body=image[native-BASE:end-BASE]
            row=image[key-BASE:key-BASE+size]
            assert image.count(row)==image.count(body)==1
            rows[hex(key)]={"entry":hex(native),"index_size":size,"shard":"9R",
                            "row_sha256":sha256(row).hexdigest(),"body_sha256":sha256(body).hexdigest()}
        for site,caller,target,op in LINKS:
            inst,=md.disasm(image[site-BASE:site-BASE+4],site)
            assert (inst.mnemonic,inst.op_str)==(op,f"#{target:#x}")
            if op=="bl":
                assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchall()==[(caller,target,op)]
        for site,target in ((0x639491bc,0x63948b2c),(0x639491e0,0x63948be4)):
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchall()==[(0x63949188,target,"bl")]
        assert db.execute("select 1 from string_ref where function_va=? and string_va=?",
                          (0x63975e44,0x63f2509e)).fetchall()==[(1,)]
    assert image[0x63f2509e-BASE:0x63f2509e-BASE+len(CAPTURE_LABEL)+1]==CAPTURE_LABEL+b"\0"
    for slot,target in ((0x645a5640,OFFSET),(0x645aa864,FLOOR)):
        assert unpack_from("<I",image,slot-BASE)==(target,)
    return rows


def verify(image,index):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    rows=audit(image,index)
    observed,control = (Replay(image,observe) for observe in (True,False))
    cases=[]
    counts=Counter()
    for keys,key in product(((3,10,140,65530),(65530,140,10,3),(10,10,140,140),
                             (140,140,10,10),(10,10,10,10),(0,0,65535,65535),
                            (3,10,10,140),(140,10,10,3)),
                            (0,2,3,4,9,10,11,139,140,141,65529,65530,65531,65535)):
        args=(keys,key)
        result=bracket(observed,*args)
        assert bracket(control,*args)==result
        cases.append((args,result))
        counts.update(bracket_windows=1,search_returns=1,bracket_returns=1,hook_free_windows=1)
    for base,mode,enable,state,value,(ceiling,offset,subtract,floor) in product(
        (0,1,9,10,11,200,65530,65535),(0,7,8,9,10,18,20,27),(0,1,2),
        (0,1,2,3,4,5,6,0xffffffff),(257,),
        ((65535,10,0,0),(100,10,0,30),(100,10,1,10),(20,10,1,25),(0,0,1,0))
    ):
        args=(base,mode,enable,state,value,ceiling,offset,subtract,floor)
        result=capture(observed,*args)
        assert capture(control,*args)==result
        cases.append((args,result))
        counts.update(capture_windows=1,mode_returns=1,adjust_returns=int(mode in (8,20)),
                      hook_free_windows=1)
    coverage={}
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    # The per-case trace also enforces exact source intervals on every instruction.
    for native,key,size,end in ROWS:
        pcs={ins.address for ins in md.disasm(image[native-BASE:end-BASE],native)}
        missing=sorted(pcs-observed.all_pcs)
        assert not missing, list(map(hex,missing))
        coverage[hex(key)]=len(pcs)
    return {"image":IMAGE_SHA256,"index":logical,"rows":rows,"counts":dict(counts),
            "instruction_starts":coverage,"case_sha256":sha256(json.dumps(cases).encode()).hexdigest()}


if __name__=="__main__":
    image_path,index_path=sys.argv[1:]
    print(json.dumps(verify(Path(image_path).read_bytes(),index_path),indent=2,sort_keys=True))
```

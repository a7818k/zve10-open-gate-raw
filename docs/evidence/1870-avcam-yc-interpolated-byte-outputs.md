# E1870 — YC calibrated byte-output routines

The stock ILCE-6400 v2.00 image is 16,674,456 bytes based at 0x635c6000,
SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.
The exact S9R rows are 0x6399f428 (242 indexed bytes), called at
0x6399f6b8 in the named CalcAcmp caller, and 0x6399e774 (424 indexed
bytes), called at 0x6399fb7e and 0x6399fec6 in the named YAP YC parameter
and CalcPosGain callers. Neither repeats E1840's bracket or the E1865
aperture-gain entries.

Both original routines use 0x63d40d20 to bracket a u16 key and use
0x63948988 to interpolate u16 ordinates. Aligned, disjoint calibration
RAM is staged at the original pointer targets with strictly ascending
knots. The shared oracle selects endpoints outside the knot range
and rounds interior adjustments to nearest with halves away from
zero. The replay verifies each native bracket key, knot pointer
and interpolation ordinate pointer. Physical calibration remains open.

## CalcAcmp descendant

r0 and r1 are byte destinations and r2 is the source record. Using
key at source +0x94 and six knots at 0x64332340+6, the original first
writes the interpolant from ordinates at 0x64422748+0x17a to the r1
destination. Then the first matching u32 selector below determines
the separate r0 destination write or preservation. Calibration
offsets refer to 0x64422748.

| First matching condition | Original action |
| --- | --- |
| +0x34 equals 1, 4 or 5 | Store low byte of halfword +0x1be, +0x1c0 or +0x1c2. |
| +0x38 equals 9 or 12 | Store calibration byte +0x403. |
| +0x38 equals 8 | Interpolate two-knot pair +0x41c/+0x420. Preserve r0 destination and leave interpolant in r0. |
| +0x18 equals 4 or 9 | Store calibration byte +0x403. |
| +0x18 equals 2 | Store low byte of halfword +0x1c4. |
| +0x28 nonzero and +0x54 equals 1 | Same two-knot path. |
| +0x28 nonzero and +0x58 equals 5 | Store calibration byte +0x403. |
| Otherwise | Store low byte of six-knot result with ordinates at +0x15c. |

On direct-store paths the residual r0 is the first interpolant.
On the default route it is the second interpolant. The named
caller does not use that register result. The 96 native returns
verify 176 ordered byte stores and both preserved-destination
routes. Propose SPEC_READY for the bounded local contract.

## YC seven-byte output helper

r0 points to output and r1 to configuration. Ordinary selectors
1–6 come from configuration word +0x88. The helper writes offsets
6, 0, 1, 2, 3, 4, 5 in that order. Modes 1, 2 and 5 source these
bytes from +0x1038 through +0x103e at calibration base 0x644248a8.
Modes 3, 4 and 6 take the leading byte from 0x64422748+0xb4 and
interpolate six rows using eleven knots at 0x64332340+0x3a. The
ordinate offsets from 0x64422748 are +0xbe, +0xe4, +0xfa, +0x110,
+0x126 and +0x13c.

When the byte at 0x6449131d and the configuration byte +0x79 both
equal one, the final output can instead take the preceding byte
plus the calibration byte at 0x6449131d+0x1b+variant, reduced
modulo 256. The variant at configuration +0x7f is tested from
0 through 4. Modes 1 and 2 also require word +0x2c to be zero.
Mode 5 keeps the direct final byte. The 1,920 native returns check
13,440 stores, both directions of ordinate change, the adjustment
gates and byte wrapping. Propose DECOMPILED for this ordinary
contract. Other selectors and caller calibration remain open.

Run python verify.py "$ORIL_IMAGE" with Unicorn 2.1.4. From the
repository root use Capstone 5.0.7 and run
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...].
Membership pins database image metadata and verifies exact rows, three
calls and indexed string references. It checked 118 prior inputs.
Both receipts matched SHA-256
0cae252460a43aa33e166d54fde4701c94eed1c9fe306cce875bc98520fd63ef.

### verify.py

```python
"""Replay two original YC sibling table-output functions."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None,caller_stack_word=False):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,4):
            return
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


from itertools import product

INIT, BRACKET, INTERP, DIV = 0x63d40d10,0x63d40d20,0x63948988,0x635d9da0
CAL, CAL_GOT = 0x644248a8,0x645a9af4
ADJ, ADJ_GOT = 0x64422748,0x645a3298
ALT, ALT_GOT = 0x64332340,0x645aa864
HELPERS = ((INIT,0x63d40d20),(BRACKET,0x63d40daa),(INTERP,0x63948a12),
           (0x63948a1e,0x63948a24),(DIV,0x635da034))


def interp(knots, values, q):
    data=sorted(zip(knots,values))
    if q<=data[0][0]:
        return data[0][1]
    if q>=data[-1][0]:
        return data[-1][1]
    for (x,a),(y,b) in zip(data,data[1:]):
        if x<=q<=y:
            n=(b-a)*(q-x)
            f,r=divmod(abs(n),y-x)
            f += 2*r>=y-x
            return a+(f if n>=0 else -f)
    raise AssertionError(q)


ACMP, YLD = 0x6399f428, 0x6399e774
OVR, OVR_GOT = 0x6449131d, 0x645a771c
CURVE_LITERALS = ((ALT_GOT,ALT_GOT+4),(ADJ_GOT,ADJ_GOT+4))
SIX = (0,16,32,64,128,256)
ELEVEN = (0,4,8,16,32,64,96,128,192,224,256)


def hwords(values):
    return pack(f"<{len(values)}H",*values)


def check(entry,end,last,regs,staged,rom,stores,interp_calls,brackets,ret_expected=None):
    init = b"\xa5"*12
    model = bytearray(init)
    for off,value in stores:
        model[off]=value
    ret,writes,calls,pcs,(memory,),_ = replay(
        entry,regs,((entry,end),*HELPERS),
        readonly=tuple((addr,addr+len(data)) for addr,data in staged),
        original=rom,scratch=((DEST,DEST+12),),staged=(*staged,(DEST,init)),
        calls=(BRACKET,INTERP),stack_bytes=224,limit=2600)
    assert pcs[-1]==last
    assert writes==[(DEST+off,1,value) for off,value in stores] and memory==model,(entry,stores,writes)
    assert [args[1] for pc,args in calls if pc==INTERP]==interp_calls
    assert [args[1:3] for pc,args in calls if pc==BRACKET]==brackets
    if ret_expected is not None:
        assert ret==ret_expected
    return list(memory[:7])


def acmp_cases():
    out=[]
    nominal_modes=((1,0,0,0,0,0),(4,0,0,0,0,0),(5,0,0,0,0,0),
                   (0,9,0,0,0,0),(0,12,0,0,0,0),(0,8,0,0,0,0),
                   (0,0,2,0,0,0),(0,0,4,0,0,0),(0,0,9,0,0,0),
                   (0,0,0,1,1,0),(0,0,0,1,0,5),(0,0,0,0,0,0))
    coeff=(15,35,18,19,50,26)
    aux=(90,100,71,42,50,77)
    pair=(13,52)
    for key,modes in product((0,1,8,16,31,129,256,257),nominal_modes):
        mode,route,submode,gate,gatemode,tail=modes
        rec=bytearray(0x96)
        for offset,value in zip((0x34,0x38,0x18,0x28,0x54,0x58),modes):
            pack_into("<I",rec,offset,value)
        pack_into("<H",rec,0x94,key)
        expected=interp(SIX,aux,key)
        sites=[ADJ+0x17a]
        brackets=[(ALT+6,key)]
        ret=expected
        publish=True
        if mode in (1,4,5):
            value={1:0x1234,4:0x5623,5:0x789a}[mode]
        elif route in (9,12) or submode in (4,9) or (gate and gatemode!=1 and tail==5):
            value=117
        elif route==8 or (gate and gatemode==1):
            value=interp((16,128),pair,key)
            sites.append(ADJ+0x420)
            brackets.append((ADJ+0x41c,key))
            publish=False
            ret=value
        elif submode==2:
            value=0xab41
        else:
            value=interp(SIX,coeff,key)
            sites.append(ADJ+0x15c)
            ret=value
        staged=((A,rec),(ALT+6,hwords(SIX)),(ADJ+0x17a,hwords(aux)),(ADJ+0x15c,hwords(coeff)),
                (ADJ+0x1be,hwords((0x1234,0x5623,0x789a,0xab41))),
                (ADJ+0x403,b"\x75"),(ADJ+0x41c,hwords((16,128))),(ADJ+0x420,hwords(pair)))
        stores=[(1,expected)]+([(0,value&255)] if publish else [])
        check(ACMP,0x6399f506,0x6399f504,{0:DEST,1:DEST+1,2:A},staged,
              (*CURVE_LITERALS,(0x6399f508,0x6399f514)),stores,sites,brackets,ret)
        out.append((key,modes,stores,ret))
    return out


def yld_cases():
    out=[]
    table_offsets=(0xbe,0xe4,0xfa,0x110,0x126,0x13c)
    rows=tuple(tuple(160+9*i+(-1 if i%2 else 1)*j*(i+1) for j in range(11)) for i in range(6))
    fixed=(92,35,36,37,38,39,40)
    for key,mode,flag,variant,enable,gate in product((0,1,8,16,67,127,256,257),
            range(1,7),(0,1),range(5),(0,1),(0,1)):
        rec=bytearray(0x96)
        pack_into("<I",rec,0x88,mode)
        pack_into("<H",rec,0x94,key)
        rec[0x79]=enable
        pack_into("<I",rec,0x2c,gate)
        rec[0x7f]=variant
        override=bytes([flag])+bytes(26)+bytes((7,13,127,23,29))
        if mode in (3,4,6):
            values=[interp(ELEVEN,row,key) for row in rows]
            sites=[ADJ+off for off in table_offsets]
            if flag and enable:
                values[-1]=(values[4]+override[0x1b+variant])&255
                sites.pop()
            tag=73
        else:
            values=list(fixed[1:])
            if flag and enable and not gate and mode in (1,2):
                values[-1]=(values[4]+override[0x1b+variant])&255
            tag=fixed[0]
            sites=[]
        staged=((A,rec),(ALT+0x3a,hwords(ELEVEN)),(CAL+0x1038,bytes(fixed)),(ADJ+0xb4,b"I"),
                (OVR,override),*((ADJ+off,hwords(row)) for off,row in zip(table_offsets,rows)))
        stores=[(6,tag),*enumerate(values)]
        check(YLD,0x6399e904,0x6399e902,{0:DEST,1:A},staged,
              (*CURVE_LITERALS,(CAL_GOT,CAL_GOT+4),(OVR_GOT,OVR_GOT+4),(0x6399e904,0x6399e91c)),
              stores,sites,[(ALT+0x3a,key)] if mode in (3,4,6) else [])
        out.append((key,mode,flag,variant,enable,gate,stores))
    return out


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"acmp":acmp_cases(),"yld":yld_cases()},separators=(",",":")))
```

### membership.py

```python
"""Verify the exact two YC entries, named callers and prior-ledger overlap."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS = {0x6399f428:242, 0x6399e774:424}
EDGES = ((0x6399f6b8,0x6399f51a,0x6399f428,0x63f2a3cf,0x6399f6f4,b"YC: CalcAcmp:"),
         (0x6399fb7e,0x6399f718,0x6399e774,0x63f2a4a4,0x6399fbb0,b"YC: YAP::job_YC_CalcParam"),
         (0x6399fec6,0x6399fbf8,0x6399e774,0x63f2a5b2,0x639a00e0,b"YC: CalcPosGain:"))


def verify(image, index, ledgers):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with shards._connect(index) as db:
        for entry,size in ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (entry,)).fetchall()==[
                (size,"code","prologue")]
            assert set(db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=?",(entry,)))=={
                (site,caller) for site,caller,target,*_ in EDGES if target==entry}
        for site,caller,target,string,xref,label in EDGES:
            insn=next(cs.disasm(image[site-BASE:site-BASE+4],site))
            assert (insn.mnemonic,insn.op_str)==("bl",f"#{target:#x}")
            assert image[string-BASE:string-BASE+len(label)]==label
            assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=? AND site_va=?",
                              (caller,string,xref)).fetchone()
        assert not db.execute("SELECT 1 FROM function WHERE va=0x63948988").fetchone()
        data=shards._signals(db)
        domains=shards._propagate(shards._own_domains(data),data)
    assert data["meta"]["image_sha256"]==SHA
    assert len(data["functions"])==58144 and all(domains.get(a,"9R")=="9R" for a in ROWS)
    words="|".join(w for a in ROWS for w in (f"{a:#x}",str(a)))
    for ledger in ledgers:
        assert not re.search(rf"(?<!\w)(?:{words})(?!\w)",ledger.read_text(),re.I),str(ledger)
    return {"rows":{hex(a):n for a,n in ROWS.items()},"shard":"9R","denominator":58144,
            "edges":[[hex(a) for a in row[:5]] for row in EDGES],"prior_inputs":len(ledgers)}


if __name__=="__main__":
    image,index,*ledgers=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,ledgers),indent=2))
```

# E1984 — EC weighted log correction

Stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-entry index assigns the 216-byte prologue `0x63baa5c4` to S9R. E1887 identifies this routine through its original calls. E1972 verified the five-limit arithmetic at the child entry `0x63baa3dc`. Here the enclosing routine begins at its own prologue, executes the stock child at BL `0x63baa5cc` and uses the child's actual return. No incoming direct BL to the enclosing entry was identified in the corrected index.

r0 and r1 point to separate aligned private records A and B. The original k-value is the returned five-limit result described in E1972. Let C be the prepared calibration record reached through stock image slot `0x645a676c`. For the admitted fixtures, the local sequence is:

1. Compute `p = floor(u16(A+0x1686) × u8(C+0xa2) / 128)`. The original truncates to a halfword before the call. Apply the stock E1893 log lookup to p, including its substitution of one for zero. Both stock log tables are exercised under the prepared selector.
2. Compute `ref = s16(L(p) − u16(A+0x168a))` and `gap = s16(u16(B+8) − ref)`. Both halfword conversions use two's-complement narrowing. The operands are already prepared values. Their runtime producers and units remain unknown.
3. Calculate `q = s16(trunc(gap × u8(C+0xa3) / 128))`, where truncation is toward zero. For the nonnegative bound `u16(C+0xa4) <= 32767`, clip q to `[-bound, 0]`. Then compute the signed quotient of k times that clipped adjustment divided by 255, truncated toward zero.

Mode byte 4 uses the low halfword of the quotient as a zero-extended return and preserves the optional state. Other modes apply the stock signed recurrence from E1803 with equal shifts. An initialization byte of zero selects shift zero. Otherwise calibration +0xaa supplies the shift, defaulting to seven when zero. The recurrence updates its own s16 state at `0x64440720`, returns its sign-extended result after the second arithmetic shift and writes one to its own flag at `0x6449e1ba`. This state is separate from the child’s unsigned state.

After the child writes and optional parent state writes, the original stores the result's low halfword at B+0x10, the gap's low halfword at output+0x692 and the reference's low halfword at output+0x67e, in that order. The three observed child results distinguish k, L(p) and the quotient before the optional parent recurrence. Replay reaches the exact return with restored SP and r4–r11. The defined domain is the composed local arithmetic with ordered child knots, unsigned-byte child limits, representable signed products and state shifts through seven. The verifier uses an independent child configuration where the other four limits are 255 and the first limit varies. E1972 covers the wider five-limit selection separately.

## Reproduction

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected first-party SQLite index. Set `PACKET` to the directory containing both scripts. Run from the repository root with main `21ac1d48` in local history. The membership check verifies the exact owner, four original direct child calls and calibration/state pointer values. It accepts optional prior address ledgers after the index. E1887 and the audited #401 head cite this entry as caller context. No child gains additional credit.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The stock extractions produced identical receipts across 2,304 complete native returns, including 864 lower clips, 1,152 bypasses of the state updates, 1,728 zero log inputs and 192 signed reference wraps. Receipt SHA-256 is `82eeb9a9884f5704034dfcc796942a9726fddd0aa30288580033009e45409553`.

### verify.py

```python
"""Native replay of the EC gamma five-limit consumer."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, CURVE=0x63baa5c4,0x63baa3dc
CFG, MODE, OUT, LOGMODE=0x64425ca8,0x6449aa42,0x6416e348,0x6441ca68
PTRS={0x645a676c:CFG,0x645a229c:MODE,0x645ac434:OUT,0x645a4798:LOGMODE}
FLAG1, STATE1, FLAG2, STATE2=0x6449e1ba,0x64440720,0x6449e75b,0x643f5040
TABLES=(0x63f7ab7b,0x63f7aa5e)
RET, STACK, A, B=(0x10000000+i*4096 for i in (0,1,2,4))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK32=0xffffffff


def stock(path):
    image=Path(path).read_bytes()
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def native(image,entry,code,literals,regs,fixtures,reads,writes):
    ram=(STACK,A,A+4096,B,CFG,MODE,OUT,LOGMODE,FLAG1,STATE1,FLAG2,STATE2)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    def pages(ranges):
        return {p for lo,hi in ranges for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    text=pages(code)
    for p in text|pages(literals)|{RET}:
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in text|{RET} else 0))
        if p!=RET:
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in sorted({a&~4095 for a in ram}):
        allow=u.UC_PROT_READ|(u.UC_PROT_WRITE if any(lo&~4095==p for lo,_ in writes) or p==STACK else 0)
        vm.mem_map(p,4096,allow)
        vm.mem_write(p,b"\xa5"*4096)
    for a,v in fixtures:
        vm.mem_write(a,v)
    values=[regs.get(i,0xcafe0000+i) for i in range(13)]
    for reg,value in zip(REG,values):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    observed=[]
    children=[]
    child_results=[]
    def instruction(machine,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),hex(pc)
        if pc in (CURVE,0x63b4cfa0,0x63db5310,0x63db533a,0x63dbbc16,0x63dbbc3a):
            children.append(pc)
        if pc in (0x63baa5d0,0x63baa5f0,0x63baa628):
            child_results.append(vm.reg_read(REG[0]))
    def memory(machine,kind,a,n,value,_):
        if SP-0x100<=a<a+n<=SP:
            return
        ranges=reads+literals if kind==u.UC_MEM_READ else writes
        assert any(lo<=a<a+n<=hi for lo,hi in ranges),(hex(a),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        if kind==u.UC_MEM_WRITE:
            observed.append((a,n,value&((1<<(8*n))-1)))
    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=2000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:12]]==values[4:12]
    for a,n,v in observed:
        assert bytes(vm.mem_read(a,n))==v.to_bytes(n,"little")
    return vm.reg_read(REG[0]),observed,children,child_results


def s16(n):
    return ((n+32768)&65535)-32768


def trunc(n,d):
    return (abs(n)//d)*(-1 if n<0 else 1)


def clamped(x,lo,hi,y0,y1):
    if x<=lo:
        return y0
    if x>=hi:
        return y1
    return y0+trunc((x-lo)*(y1-y0),hi-lo)


def log_code(image,u,selector):
    u=max(1,u)
    k=u.bit_length()-1
    i=((u<<(31-k))>>23)&255
    return 256*k+image[TABLES[selector]-BASE+i]


def verify(image):
    code=((ENTRY,0x63baa674),(CURVE,0x63baa5a2),(0x63db5302,0x63db5354),
          (0x635d9b28,0x635da034),(0x63dbbc16,0x63dbbc58),(0x63b4cfa0,0x63b4cfd8))
    literals=((0x63baa5a4,0x63baa5c4),(0x63baa674,0x63baa694),(0x63b4cfd8,0x63b4cfe8),
              *((a,a+4) for a in PTRS),*((a,a+256) for a in TABLES))
    assert all(unpack_from("<I",image,a-BASE)==(v,) for a,v in PTRS.items())
    outcomes=[]
    signs,counts=set(),{"capped":0,"unfiltered":0,"zero_log_input":0,"signed_wrap":0}
    for v,log_input,gain,logmode,gap,target,cap,mode,phase in product(
            (4,18,42),(0,313),(0,175),(0,1),(-250,-27,0,24),(-32761,-13,32761),(7,77),(0,4),(0,1)):
        # The four other limits are fixed at 255 by their independent calibration fields.
        f1=clamped(v,10,30,17,255)
        raw_limit=f1
        cfg=bytearray(0x1c0)
        cfg[0xa2]=gain
        cfg[0xa3]=95
        pack_into("<H",cfg,0xa4,cap)
        cfg[0xa9]=2
        cfg[0xaa]=3 if (v==18) else 0
        cfg[0x1ab]=17
        pack_into("<HH",cfg,0x1ac,10,30)
        cfg[0x1b0:0x1b9]=bytes([255,10,30,255,10,30,255,40,80])
        pack_into("<hh",cfg,0x1ba,-2,10)
        cfg[0x1be:0x1c0]=bytes([80,120])
        a=bytearray(0x168d)
        pack_into("<HHHH",a,0x1680,100,1,v,log_input)
        pack_into("<h",a,0x168a,target)
        a[0x168c]=20
        p=(log_input*gain)//128
        l=log_code(image,p,logmode)
        ref=s16(l-target)
        requested=(ref+gap)&65535
        b=bytearray(0x18)
        pack_into("<H",b,8,requested)
        pack_into("<H",b,0xc,70)
        pack_into("<3H",b,0x12,20,30,44)
        signed_gap=s16(requested-ref)
        assert signed_gap==gap
        counts["zero_log_input"]+=not p
        counts["signed_wrap"]+=not -32768<=l-target<=32767
        q=trunc(signed_gap*95,128)
        correction=max(-cap,min(0,q))
        counts["capped"]+=q<-cap

        expected=[]
        if mode!=4:
            child_shift=2 if phase else 0
            previous_word=371
            child_state=((raw_limit<<child_shift)+previous_word*((1<<child_shift)-1))>>child_shift
            raw_limit=child_state>>child_shift
            expected.extend(((STATE2,4,child_state),(FLAG2,1,1)))
        expected.extend((OUT+off,size,value) for off,size,value in (
            (0x66c,1,f1),(0x668,2,14),(0x66b,1,raw_limit),(0x66e,1,255),
            (0x66d,1,255),(0x66f,1,255),(0x670,1,255)))
        before=trunc(raw_limit*correction,255)
        current=before
        if mode!=4:
            d=(cfg[0xaa] or 7) if phase else 0
            filtered=s16(((current<<d)+(-53)*((1<<d)-1))>>d)
            current=filtered>>d
            expected.extend(((STATE1,2,filtered&65535),(FLAG1,1,1)))
        else:
            counts["unfiltered"]+=1
        expected.extend(((B+0x10,2,current&65535),(OUT+0x692,2,gap&65535),(OUT+0x67e,2,ref&65535)))
        ret,stores,children,samples=native(image,ENTRY,code,literals,{0:A,1:B},
            [(A,bytes(a)),(B,bytes(b)),(CFG,bytes(cfg)),(MODE,bytes([mode])),
             (LOGMODE,bytes([logmode])),(FLAG1,bytes([phase])),(FLAG2,bytes([phase])),
             (STATE1,pack("<h",-53)),(STATE2,pack("<I",371))],
            ((A+0x1680,A+0x168d),(B,B+0x18),(CFG,CFG+0x1c0),(MODE,MODE+1),
             (LOGMODE,LOGMODE+1),(FLAG1,FLAG1+1),(FLAG2,FLAG2+1),
             (STATE1,STATE1+2),(STATE2,STATE2+4)),
            ((B+0x10,B+0x12),(OUT+0x668,OUT+0x671),(OUT+0x67e,OUT+0x680),
             (OUT+0x692,OUT+0x694),(STATE1,STATE1+2),(STATE2,STATE2+4),
             (FLAG1,FLAG1+1),(FLAG2,FLAG2+1)))
        want_children=[CURVE]+[0x63db5310]*4+([0x63dbbc3a] if mode!=4 else [])+[
            0x63b4cfa0]+([0x63dbbc16] if mode!=4 else [])
        assert children==want_children
        assert samples==[raw_limit,l,before&MASK32],(samples,raw_limit,l,before)
        assert stores==expected,(stores,expected)
        assert ret==(current&(65535 if mode==4 else MASK32)),(ret,current,mode)
        signs.add((gap>0)-(gap<0))
        outcomes.append((v,p,logmode,gap,target,cap,mode,phase,samples,stores,ret))
    assert signs=={-1,0,1} and all(counts.values())
    return {"image_sha256":SHA,"native_returns":len(outcomes),"branches":counts,
          "outcome_sha256":sha256(json.dumps(outcomes,separators=(",",":")).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify the EC limit consumer's exact owner and original child provenance."""
import json
from pathlib import Path
import re
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CURVE, ENTRY, FLAG1, PTRS, SHA, STATE1, stock

BASELINE="21ac1d48ad4e272deff008008519baac4bfffb00"
CONTEXT="docs/evidence/1887-avcam-gamma-table-interpolation-helpers.md"
EDGES=((0x63baa5cc,CURVE),(0x63baa5ec,0x63b4cfa0),
       (0x63baa624,0x635d9da0),(0x63baa656,0x63dbbc16))


def main():
    path,index,*ledgers=sys.argv[1:]
    image=stock(path)
    db=sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True)
    signals=avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58_144
    owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
    assert owners.get(ENTRY,"9R")=="9R"
    assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
        (216,"code","prologue")]
    assert db.execute("select site_va from call_edge where callee_va=?",(ENTRY,)).fetchall()==[]
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,target in EDGES:
        assert db.execute("select kind from call_edge where site_va=? and caller_va=? and callee_va=?",
                          (site,ENTRY,target)).fetchall()==[("bl",)]
        ins,=d.disasm(image[site-BASE:site-BASE+4],site)
        assert (ins.mnemonic,int(ins.op_str[1:],0))==("bl",target)
    for address,value in PTRS.items():
        assert unpack_from("<I",image,address-BASE)==(value,)
    for site,pool,target in ((0x63baa63c,0x63baa680,FLAG1),(0x63baa64a,0x63baa684,STATE1),
                             (0x63baa652,0x63baa688,STATE1),(0x63baa65e,0x63baa68c,FLAG1)):
        assert unpack_from("<I",image,pool-BASE)[0]+site+4==target
    terms=f"{ENTRY:08x}|{ENTRY}"
    exact=re.compile(fr"(?<![0-9a-f])(?:0x)?{ENTRY:08x}(?![0-9a-f])|(?<![0-9]){ENTRY}(?![0-9])",re.I)
    prior=subprocess.run(["git","grep","-inE",terms,BASELINE,"--","docs/evidence","docs/avcam-map"],
                         capture_output=True,text=True,check=True)
    matches=[line for line in prior.stdout.splitlines() if exact.search(line.split(":",3)[3])]
    assert len(matches)==3 and all(line.startswith(f"{BASELINE}:{CONTEXT}:") for line in matches)
    for name in ledgers:
        assert not exact.search(Path(name).read_text()),name
    print(json.dumps(dict(image_sha256=SHA,baseline=BASELINE,denominator=58144,shard="9R",
        entry=hex(ENTRY),indexed_size=216,direct_child_edges=[[hex(a),hex(b)] for a,b in EDGES],
        earlier_caller_context=CONTEXT,signed_state=hex(STATE1),initialized_flag=hex(FLAG1),
        optional_ledgers=len(ledgers)),indent=2))


if __name__=="__main__":
    main()
```

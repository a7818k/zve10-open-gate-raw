# E2617 — Q4 gain scaling of unsigned and signed YC coefficients

Two uncredited fixed S9R rows have reproducible local numerical contracts in stock ILCE-6400 v2.00. The keys are 0x6397547e (92 indexed bytes) and 0x639754da (106 indexed bytes). The respective native entries are 0x6397547c and 0x639754d4. Both indexed keys point to interior pushes. The original callers branch to the earlier entries, and executing at the keys would omit real setup. The corrected index's shard classification puts both keys in 9R.

| Fixed key | Indexed owner and original window | Contract |
|---|---|---|
| 0x6397547e | CalcPbx at 0x63976f68, window 0x63976fa0–0x63976faa, BL 0x63976fa6 | Nine unsigned halfwords in three rows. Column j uses the unsigned Q4 gain at bank +0x14a3+j. Write min(511, floor(sample × gain / 16)) at destination +0x30 through +0x40 in row order. |
| 0x639754da | CalcNrLfnr at 0x63977d44, window 0x63977e50–0x63977e5a, BL 0x63977e56 | Two signed halfwords share the unsigned Q4 gain at bank +0x14a6. Divide each signed product by 16 toward zero and clamp to [−2047, +2047]. Store at destination +0x12 and +0x14. |

The stock calibration lookup resolves slot 0x645a8eb8 to bank 0x64336658. The original calls form an in-place source pointer from the destination. Direct-entry controls use a separate read-only source. The indexed owner labels are stock YC diagnostic strings. [E2360](2360-avcam-yc-calc-nr-lfnr-coefficient-selection.md) corroborates the signed pair's placement after two coefficient-curve calls inside CalcNrLfnr. [E2339](2339-avcam-yc-gain-scaling-and-narrowed-coefficient-publication.md) provides the original local gain model and matrix caller-window witness. The CalcPbx name here identifies the indexed enclosing region and label. Replay begins in the call window and establishes the BL, argument setup, and return there.

## Independent replay and ownership

Per extraction and observation profile, the matrix has 64 direct and 64 original-call returns. The signed pair has 112 direct and 112 original-call returns. The independent Python oracle checks nine ordered unsigned halfword stores or two ordered signed halfword stores. Traced runs check the gain loads and original call arguments. Hook-free runs verify complete destination and source pages, preserved registers, SP, stack guards and native return. The calibration gains and source coefficients are fixtures. The entry and original caller code are stock.

[E1988](1988-avcam-chroma-gain-and-capture-interpolation.md)'s preceding fixed row ends at 0x6397547e, two bytes after the matrix native entry. The 92-byte matrix row ends at 0x639754da, six bytes after the signed-pair native entry. That second fixed row ends at 0x63975544. These are disjoint indexed keys with earlier executable prefixes. E2339 explicitly omitted denominator credit for these two helpers. E2360 credits the enclosing CalcNrLfnr owner. At 3f861ca7, 72a561c6 and d55b916f, neither fixed key nor its Thumb alias has a separate prior promotion. Both rows advance from UNMAPPED to SPEC_READY for their local calibration arithmetic. The replay leaves runtime gain selection and measured image response open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_q4_gains; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_q4_gains.py` | `4ca3a3642e8bf7863989b2549a20d1f3bd4b018476d05c7bc216e18b164bac76` |

## yc_q4_gains.py

```python
"""Check original YC gain scaling and narrowed record stores."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
import sys
from q4_row_identity import membership
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
MATRIX,PAIR=0x6397547c,0x639754d4
SLOT,CAL=0x645a8eb8,0x64336658
WINDOWS={MATRIX:(0x63976fa0,0x63976faa),
         PAIR:(0x63977e50,0x63977e5a)}
CODE=((MATRIX,0x639754ca),(PAIR,0x63975532),*WINDOWS.values())
DATA,SOURCE,STACK,RET=(0x23390000+4096*i for i in range(4))
SP=STACK+2048
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    def word(p):
        return unpack_from("<I",image,p-BASE)[0]
    for pc,p,q in ((0x63975352,0x639753c4,0x639753c8),
                   (0x63975480,0x639754cc,0x639754d0),
                   (0x639754d8,0x63975538,0x6397553c)):
        assert (pc+4+word(p)+word(q))&0xffffffff==SLOT
    assert word(SLOT)==CAL and word(0x63975534)==0xfffff801
    assert (word(0x639753bc),word(0x639753c0))==(0x1fffe,0x1ffff)
    return image

def verify(image, observe):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in pages|{SLOT&~4095}:
        vm.mem_map(p,4096,5 if p in pages else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    cal_page=(CAL+0x14a0)&~4095
    for p,perm in ((DATA,3),(SOURCE,1),(STACK,3),(cal_page,1)):
        vm.mem_map(p,4096,perm)
    writes=[]; gains=[]; calls=[]
    executed = set()
    def step(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        executed.add(pc)
        if pc==entry:
            calls.append(tuple(cpu.reg_read(r) for r in R[:2]))
    def access(cpu,kind,p,n,val,_):
        if kind==u.UC_MEM_WRITE:
            if SP-48<=p<p+n<=SP:
                return
            assert dst<=p<p+n<=dst+0x44
            writes.append((p-dst,n,val&((1<<(8*n))-1)))
        elif CAL+0x14a0<=p<p+n<=CAL+0x14a7:
            assert n==1
            gains.append(p-CAL)
        else:
            assert any(a<=p<p+n<=b for a,b in (
                (dst,dst+0x44),(SOURCE,SOURCE+0x20),(SP-48,SP+4),
                (SLOT,SLOT+4),(0x639753bc,0x639753cc),(0x639754cc,0x639754d4),
                (0x63975534,0x63975540)))
    if observe:
        vm.hook_add(u.UC_HOOK_CODE,step)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    digest=sha256()
    counts=dict(matrix_direct=0,matrix_window=0,pair_direct=0,pair_window=0,
                signed_low=0,signed_high=0)
    def run(args,body,source,expected,gain_reads,call_args):
        vm.mem_write(DATA,bytes(body))
        vm.mem_write(SOURCE,bytes(source))
        vm.mem_write(STACK,b"\xae"*4096)
        regs=args+[0x23390100+i for i in range(len(args),13)]
        regs[4]=regs[5]=dst
        for r,v in zip(R,regs,strict=True): vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        writes.clear();gains.clear();calls.clear()
        start,stop=WINDOWS[entry] if window else (entry,RET)
        vm.emu_start(start|1,stop,count=280)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==dst and [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
        if observe:
            assert writes==expected and gains==gain_reads,(writes,expected,gains,gain_reads)
            assert calls==[call_args],(calls,call_args)
        for off,n,v in expected:
            body[dst-DATA+off:dst-DATA+off+n]=v.to_bytes(n,"little")
        assert vm.mem_read(DATA,4096)==body and vm.mem_read(SOURCE,4096)==source
        expected_stack=b"\xae"*2048
        assert vm.mem_read(SP,2048)==expected_stack
        assert vm.mem_read(STACK,2048-48)==b"\xae"*(2048-48)
        digest.update(repr((entry,window,dst,expected,gain_reads,call_args)).encode())

    for entry,window,placement in product((MATRIX,PAIR),(False,True),(0,16)):
        dst=DATA+placement
        if entry==MATRIX:
            for key,gs in product(range(8),((0,16,255),(15,17,31),(255,0,1),(16,16,16))):
                vs=tuple((i*237+key*719)&65535 for i in range(9))
                if key==0:vs=(510,511,512,511,512,510,512,510,511)
                vm.mem_write(CAL+0x14a3,bytes(gs))
                body=bytearray([0x59])*4096
                source=bytearray([0xf0])*4096
                ptr=dst+0x30 if window else SOURCE
                pack_into("<9H",body if window else source,placement+0x30 if window else 0,*vs)
                expected=[(0x30+2*i,2,min(511,(v*gs[i%3])>>4)) for i,v in enumerate(vs)]
                run([] if window else [dst,ptr],body,source,expected,[0x14a3,0x14a4,0x14a5]*3,(dst,ptr))
                counts["matrix_window" if window else "matrix_direct"]+=1
        else:
            for (v,w),g in product(((-32768,32767),(-2048,-2047),(-2046,2047),(-1,1),(-111,103),
                                    (15,-15),(2048,2047),(2047,2048)),(0,1,15,16,17,127,255)):
                vm.mem_write(CAL+0x14a6,bytes([g]))
                body=bytearray([0x59])*4096
                source=bytearray([0xf0])*4096
                ptr=dst+0x12 if window else SOURCE
                pack_into("<2h",body if window else source,placement+0x12 if window else 0,v,w)
                scaled=[(abs(x)*g//16)*(-1 if x<0 else 1) for x in (v,w)]
                expected=[(0x12+2*i,2,max(-2047,min(2047,x))&65535) for i,x in enumerate(scaled)]
                run([] if window else [dst,ptr],body,source,expected,[0x14a6]*2,(dst,ptr))
                counts["pair_window" if window else "pair_direct"]+=1
                if not window:
                    counts["signed_low"]+=sum(x<-2047 for x in scaled)
                    counts["signed_high"]+=sum(x>2047 for x in scaled)
    assert all(counts.values())
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest()), sorted(map(hex, executed))

if __name__=="__main__":
    assert __debug__
    image=stock(sys.argv[1])
    result, observed_pcs = verify(image,True)
    control, control_pcs = verify(image,False)
    assert control == result and not control_pcs
    result["observed_instruction_starts"] = observed_pcs
    result["hook_free"] = control
    result["membership"] = membership(image, sys.argv[2])
    result["unicorn"] = u.__version__
    print(json.dumps(result,sort_keys=True,indent=2))
```

## q4_row_identity.py

```python
"""Verify fixed rows, stock call instructions and imaging owner labels."""
from hashlib import sha256
from pathlib import Path
import sqlite3

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from index_identity import verify_index

BASE = 0x635c6000
ROWS = (
    (0x6397547e, 0x6397547c, 92, 0x63976fa6, 0x63976f68, "CalcPbx"),
    (0x639754da, 0x639754d4, 106, 0x63977e56, 0x63977d44, "CalcNrLfnr"),
)

def membership(image, index):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    result = []
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for key, entry, size, site, owner, label in ROWS:
            assert db.execute("select size,region,origins from function where va=?", (key,)).fetchall() == [
                (size, "code", "prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?", (entry,)).fetchall() == [
                (site, owner, "bl")]
            assert db.execute("select 1 from function where va=?", (entry,)).fetchone() is None
            assert db.execute("select 1 from call_edge where callee_va=?", (key,)).fetchone() is None
            insn, = decoder.disasm(image[site-BASE:site-BASE+4], site)
            assert (insn.mnemonic, insn.op_str) == ("bl", f"#{entry:#x}")
            text, = db.execute("select text from string_ref join string on va=string_va "
                               "where function_va=? and text like ?", (owner, f"YC: {label}:%")).fetchone()
            span = image[key-BASE:key-BASE+size]
            result.append(dict(key=hex(key), entry=hex(entry), size=size, sha256=sha256(span).hexdigest(),
                               site=hex(site), owner=hex(owner), label=text))
    return dict(index=verify_index(index), rows=result)
```

# E2318 — EC gamma parameter transfer and bank selection

The stock EC caller at `0x63b8cca0` passes the same work record in r2 to `0x63dba69e` at `0x63b8ccb4`, then in r0 to `0x63ba9b08` at `0x63b8ccbc`. Its next original call reaches E2317's curve calculation. E0505 links the first preparation helper to Gamma/EC_Gamma.cpp. This study verifies two separate bounded numerical regions with the exact corrected index ownership.

## Original entry and first tail stage

The replay begins at `0x63dba69e`, the stock 86-byte S9R entry. Its two original ARM copy calls each transfer 56 bytes, from source +0xee to destination +0x64e and from source +0x126 to destination +0x686. The private source starts on a four- or two-byte boundary. The destination is aligned. Three subsequent native stores supply a byte at +0x6db from the object pointer at +0x84 and its byte +0xb, a byte at +0x6c2 from source +0, and a halfword at +0x6be from the object pointer at +0x40 and its halfword +0x1e4.

The original then restores its frame and tail-branches to `0x63ba82fc`. Its native entry still has the original object in r0 and the work record in r1. The replay continues through these five ordered stores in the work record:

| Field | Source of stored value |
| --- | --- |
| +0x6c4, byte | 0 for object +0x38 pointee byte +0x726 equal to 0 or 4, otherwise 1 |
| +0x643, byte | Byte +0xd6 at the configuration record selected by stock slot `0x645a7c7c` |
| +0x6d1, byte | Low byte of the word from the object +8 pointee at +0x500 |
| +0x6d4, word | Word from the object +0 pointee at +0x78 |
| +0x644, halfword | Halfword from the object +0x34 pointee at +0xa |

Execution stops at `0x63ba8348`, before the next load and wider selection path. The native tail has already reserved its own frame. This replay verifies 96 exact-entry paths, both ordered copy arguments, all eight typed fields, the full destination and stack guards. It establishes a prefix and does not measure the enclosing return.

## Work-table result and mode-three bank publication

The second replay begins at `0x63ba9b12`, inside the 216-byte S9R owner `0x63ba9b08`. The actual entry saves its two input pointers in r5 and r4 before calling `0x63ba9a90`. The fixture represents the live records at that call's return. It uses the prior native phase's snapshots for work-record modes 0, 2 and 3, supplies the two curve-row selector fields, and stages the original saved-register frame. The call to `0x63ba9a90` and its callees are outside this replay. The stock caller link and the copied mode explicitly establish which original path and record the interior window describes.

The following original E1791 work-table helper reads primary and secondary bytes at +0xb1/+0xb2 of the second input. With the separately staged original override byte cleared, the first nonzero input wins. The corpus selects 3, 9, 36 and 255, which exercise native pass-through without replacing the work table. The true return is stored as a word at +0x720 of the packaged pointer-selected output. Work modes 0 and 2 subsequently return without publishing a bank. Mode 1 itself is outside this replay.

In work mode 3, the original lookup uses `2 × byte[+0x639] + byte[+0x636]` to find a curve pointer in the packaged table at `0x64564ec8`. It places original unsigned halfwords at curve offsets +0x1a4, +0x1a8, +0x1ac and +0x1b0 into output +0x718 through +0x71e. Valid stock table rows 0–3 and 6–9 are tested. The selector byte at `0x6449aa4d` then independently chooses bank +0x718, +0x724, or +0x730 for values 0, 1, and 2 respectively. The latter two banks are prepared and distinct. The selected four halfwords go to +0x710 through +0x716. Selector 2 stores lanes in order 1, 2, 0, 3. Selector 3 or 255 retains the final bank while the initial four stock knots are still written.

The 120 interior runs check native lookup arguments, original selector publication, the exact ordered stores, unchanged neighboring bytes and return through the original epilogue. They verify a downstream window with prepared inputs. They do not establish full entry-to-return behavior or live calibration provenance.

Both exact entries advance UNMAPPED to LOCATED. E0505 records first-entry provenance, and E2094 uses its address only as an exclusive bound on a different routine. Neither carries an indexed function grade for it. The independent membership check ties both entries to the same original caller and finds no conflicting credit at the frozen baselines. No new count applies to the caller, E1791's already graded helper, or the unindexed local tail and lookup.

## Reproduction

Save both script fences under `PACKET`. Run from the repository root using Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. Each independent stock ILCE-6400 2.00 extraction supplies a 16,674,456-byte ORIL image at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 965247b3
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 965247b3
```

The matching 209-byte receipts have SHA-256 `9ea342459d473310b4a5278a62abcd19211c4d193ad057baa7e0343dc903de2c`.

### verify.py

```python
"""Replay original EC parameter preparation and stock gamma-knot selection."""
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
PREP,TAIL,STOP=0x63dba69e,0x63ba82fc,0x63ba8348
COPY=0x63ab8098
CHILD,WINDOW,LOOKUP=0x63ba9b08,0x63ba9b12,0x63ba8124
GOT=0x645a21e4
CFG_SLOT,CFG=0x645a7c7c,0x64429848
OUT_SLOT,OUT=0x645ac434,0x6416e348
SELECT_SLOT,SELECT=0x645a63a4,0x6449aa4d
TABLE_SLOT,TABLE=0x645a83b0,0x64564ec8
STACK,OBJECT,SOURCE,DEST,PARAM,END=(0x21000000+i*4096 for i in range(6))
SP=STACK+0xfe0
P1,P2,P3,P4,P5,P6=(PARAM+i*0x1000 for i in (1,2,3,4,5,6))
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
RANGES={
    PREP: ((PREP,0x63dba6f0),(TAIL,STOP),(COPY,0x63ab829c)),
    WINDOW: ((WINDOW,0x63ba9bba),(LOOKUP,0x63ba8150),
             (0x63ba8214,0x63ba8292),(COPY,0x63ab829c)),
}
ROWS={0:0x63e403c0,1:0x63e4020c,2:0x63e3d5c4,3:0x63e3f104,
      6:0x63e3cd40,7:0x63e3d25c,8:0x63e40574,9:0x63e3d92c}


def stock(path):
    assert __debug__
    raw=Path(path).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw


def data(raw,address,fmt="I"):
    return unpack_from("<"+fmt,raw,address-BASE)[0]


def sources(raw):
    for pc,pool in ((0x63ba8312,0x63ba8868),(0x63ba9b28,0x63ba9bbc),
                    (0x63ba8130,0x63ba8150)):
        assert (pc+data(raw,pool))&0xffffffff==GOT
    for pic,slot,target in ((0x63ba886c,CFG_SLOT,CFG),(0x63ba9bc0,OUT_SLOT,OUT),
                            (0x63ba9bc4,SELECT_SLOT,SELECT),(0x63ba8154,TABLE_SLOT,TABLE)):
        assert GOT+data(raw,pic)==slot and data(raw,slot)==target
    for index,row in ROWS.items():
        assert data(raw,TABLE+index*4)==row


def verify(raw):
    sources(raw)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages={pc&~4095 for ranges in RANGES.values()
                for start,stop in ranges for pc in (start,stop-1)}
    readonly=(CFG+0xd6,CFG_SLOT,OUT+0x736,OUT_SLOT,SELECT,SELECT_SLOT,TABLE_SLOT,TABLE,
              0x63ba886c,0x63ba9bc4,0x6449aa46,0x645a48e0,0x63f7b33e)
    row_pages={((row+off)&~4095) for row in ROWS.values() for off in (0x1a4,0x1b1)}
    for page in sorted(code_pages|row_pages|{address&~4095 for address in readonly}):
        vm.mem_map(page,4096,5 if page in code_pages else 1)
        vm.mem_write(page,raw[page-BASE:page-BASE+4096])
    for page in (STACK,OBJECT,SOURCE,DEST,PARAM,P1,P2,P3,P4,P5,P6):
        vm.mem_map(page,4096,3 if page in (STACK,DEST) else 1)
    out_page=(OUT+0x710)&~4095
    vm.mem_protect(out_page,4096,3)
    current=PREP
    dst=DEST
    copies,writes,reads,blocks=[],[],[],[]
    digest=sha256()

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in RANGES[current]),hex(pc)
        if pc==COPY:
            copies.append(tuple(cpu.reg_read(reg) for reg in REG[:3]))
        if pc in (TAIL,LOOKUP):
            blocks.append((pc,tuple(cpu.reg_read(reg) for reg in REG[:3])))

    def memory(cpu,kind,addr,n,value,_):
        if SP-0x80<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            writes.append((addr,n,value&((1<<(n*8))-1)))
            if current==PREP:
                assert dst+0x64e<=addr<addr+n<=dst+0x6bf or addr in {
                    dst+0x6db,dst+0x6c2,dst+0x6c4,dst+0x643,dst+0x6d1,dst+0x6d4,dst+0x644,dst+0x6be}, (hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
            else:
                assert (OUT+0x710<=addr<addr+n<=OUT+0x720 and n==2) or (addr,n)==(OUT+0x720,4)
        else:
            reads.append((addr,n))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)

    def put(address,value,fmt):
        vm.mem_write(address,pack("<"+fmt,value))

    def run(regs,stop,saved=()):
        vm.mem_write(STACK,b"\x91"*4096)
        if saved:
            vm.mem_write(SP,pack("<4I",*saved))
        values=[regs.get(i,0x77660000+i) for i in range(13)]
        for register,value in zip(REG,values,strict=True):
            vm.reg_write(register,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        for seq in (copies,writes,reads,blocks):
            seq.clear()
        vm.emu_start(current|1,stop,count=2000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
        assert vm.mem_read(STACK,SP-0x80-STACK)==b"\x91"*(SP-0x80-STACK)
        stack_after=pack("<4I",*saved) if saved else b""
        assert vm.mem_read(SP,STACK+4096-SP)==stack_after+b"\x91"*(STACK+4096-SP-len(stack_after))
        digest.update(repr((current,reads,writes,copies,blocks)).encode())
        return values

    prep_cases=window_cases=0
    snapshots={}
    for seed,flag,alignment in product(range(12),(0,1,4,255),(0,2)):
        src=SOURCE+alignment
        dst=DEST
        payload=bytes((i*37+seed*23+i//29)&255 for i in range(0x200))
        vm.mem_write(src,payload)
        vm.mem_write(DEST,b"\xa5"*4096)
        pointers={0x84:P1,0x40:P2,0x38:P3,8:P4,0:P5,0x34:P6}
        for offset,pointer in pointers.items():
            put(OBJECT+offset,pointer,"I")
        regular={P1+0xb:(seed*43%256,"B"), P2+0x1e4:(0x1123+seed*0x995,"H"),
                 P3+0x726:(flag,"B"), P4+0x500:(0xa5a53200+seed,"I"),
                 P5+0x78:(0xfedcba21+seed*103,"I"), P6+0xa:(0xff12-seed*97,"H"),
                 CFG+0xd6:(seed if seed in (2,3) else seed*17,"B")}
        for address,(value,fmt) in regular.items():
            put(address,value,fmt)
        run({0:OBJECT,1:src,2:dst},STOP)
        assert copies==[(dst+0x64e,src+0xee,56),(dst+0x686,src+0x126,56)]
        assert blocks[0][0]==TAIL and blocks[0][1][:2]==(OBJECT,dst)
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-24
        expected_fields=[(0x6db,"B",regular[P1+0xb][0]),(0x6c2,"B",payload[0]),
                         (0x6be,"H",regular[P2+0x1e4][0]),(0x6c4,"B",int(flag not in (0,4))),
                         (0x643,"B",regular[CFG+0xd6][0]),(0x6d1,"B",seed),
                         (0x6d4,"I",regular[P5+0x78][0]),(0x644,"H",regular[P6+0xa][0])]
        expected_typed=[(dst+off,len(pack("<"+fmt,value)),value) for off,fmt,value in expected_fields]
        assert writes[-len(expected_typed):]==expected_typed
        expected=bytearray(b"\xa5"*4096)
        for dest,source in ((0x64e,0xee),(0x686,0x126)):
            expected[dest:dest+56]=payload[source:source+56]
        for off,fmt,value in expected_fields:
            pack_into("<"+fmt,expected,off,value)
        assert vm.mem_read(DEST,4096)==expected and vm.mem_read(src,len(payload))==payload
        snapshots[expected[0x643]]=bytes(vm.mem_read(DEST,4096))
        prep_cases+=1

    current=WINDOW
    for mode,index,selector in product((0,2,3),ROWS,(0,1,2,3,255)):
        row=ROWS[index]
        knots=[data(raw,row+off,"H") for off in (0x1a4,0x1a8,0x1ac,0x1b0)]
        fixture=bytearray(snapshots[mode])
        assert fixture[0x643]==mode
        fixture[0x639]=index//2
        fixture[0x636]=index%2
        vm.mem_write(DEST,bytes(fixture))
        selected=(3,9,36,255)[index%4]
        put(OBJECT+0xb1,selected if index&1 else 0,"B")
        put(OBJECT+0xb2,255 if index&1 else selected,"B")
        put(0x6449aa46,0,"B")
        before=bytearray(b"\xc5"*64)
        for off,values in ((0x718,(101,202,303,404)),(0x724,(5001,9002,13003,17004)),
                           (0x730,(2001,3002,4003,5004))):
            pack_into("<4H",before,off-0x700,*values)
        vm.mem_write(OUT+0x700,bytes(before))
        put(SELECT,selector,"B")
        saved=(0x71717004,0x71717005,0x71717006,END|1)
        # Enter after the unresolved first child, with the original live record arguments.
        run({4:OBJECT,5:DEST},END,saved)
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP+16
        assert tuple(vm.reg_read(r) for r in REG[4:7])==saved[:3]
        pack_into("<I",before,0x20,selected)
        writes0=[(OUT+0x720,4,selected)]
        if mode==3:
            assert blocks==[(LOOKUP,(index//2,index%2,OUT+0x718))]
            writes0 += [(OUT+0x718+2*i,2,n) for i,n in enumerate(knots)]
            pack_into("<4H",before,0x18,*knots)
            bank={0:0x718,1:0x724,2:0x730}.get(selector)
            if bank is not None:
                lane=unpack_from("<4H",before,bank-0x700)
                order=(1,2,0,3) if selector==2 else range(4)
                writes0 += [(OUT+0x710+2*i,2,lane[i]) for i in order]
                pack_into("<4H",before,0x10,*lane)
        else:
            assert not blocks and vm.reg_read(REG[0])==selected
        assert writes==writes0
        assert vm.mem_read(OUT+0x700,64)==before and vm.mem_read(DEST,4096)==fixture
        window_cases+=1
    return dict(image=SHA,entry_prefixes=prep_cases,interior_returns=window_cases,
                trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate the gamma-preparation pair and separate dependency-only mentions."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, PREP, TAIL, STOP, COPY, CHILD, WINDOW, LOOKUP, sources, stock

REFS=("edd7be1f","965247b3")
ROWS={PREP:86,CHILD:216}
PARENT=0x63b8cca0
INCOMING={PREP:0x63b8ccb4,CHILD:0x63b8ccbc}
OUTGOING={PREP:((0x63dba6b6,COPY,"blx"),(0x63dba6c6,COPY,"blx")),
          CHILD:((0x63ba9b0e,0x63ba9a90,"bl"),(0x63ba9b1c,0x63ba8214,"bl"),
                 (0x63ba9b36,0x63ba8030,"bl"),(0x63ba9b4e,LOOKUP,"bl"))}
E0505="docs/evidence/0505-av-cam-cc-3dlut-and-ec-gamma-pipeline.md"
E2094="docs/evidence/2094-avcam-capture-exposure-blend-and-binary-coefficient-multiplication.md"
E1791="docs/evidence/1791-avcam-ec-gamma-work-tables.md"


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(raw,index,refs):
    sources(raw)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        inst,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return inst.mnemonic,inst.op_str

    for entry,site in INCOMING.items():
        assert op(site)==("bl",f"#{entry:#x}")
        for pc,target,kind in OUTGOING[entry]:
            assert op(pc)==(kind,f"#{target:#x}")
    assert op(0x63b8ccb8)==("ldr","r1, [r6, #0x54]")
    assert op(0x63b8ccba)==("mov","r0, r5")
    assert op(0x63b8ccc2)==("bl","#0x63ba88b8")
    assert op(0x63dba6ec)==("b.w",f"#{TAIL:#x}")
    assert op(STOP)==("ldr.w","r2, [r3, #0x634]")
    assert op(CHILD+2)==("mov","r4, r1") and op(CHILD+4)==("mov","r5, r0")
    assert op(WINDOW)==("ldrb.w","r0, [r4, #0xb1]")
    assert op(0x63ba9b2e)==("str.w","r0, [r4, #0x720]")
    assert op(0x63ba9b32)==("bne","#0x63ba9b3a")
    assert op(0x63ba9b3a)==("ldrb.w","r3, [r5, #0x643]")
    assert op(0x63ba9b40)==("bne","#0x63ba9bb8")

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(va,)).fetchall()==[
                (INCOMING[va],PARENT,"bl")]
            assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",
                              (va,)).fetchall()==list(OUTGOING[va])
        assert db.execute("select va from function where va in (?,?)",(TAIL,LOOKUP)).fetchall()==[]
        assert db.execute("select size,region from function where va=0x63ba8214").fetchone()==(162,"code")

    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for kind in ("leaf-functions","setting-functions"):
            data=git("show",f"{commit}:docs/avcam-map/{kind}.jsonl")
            assert all(int(str(json.loads(row)["va"]),0) not in ROWS for row in data.splitlines())
        for va in ROWS:
            hit=subprocess.run(["git","grep","-il",f"{va:x}",commit,"--","docs/evidence",
                                "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
            expected=[f"{commit}:{path}" for path in (E0505,E2094)] if va==PREP else []
            assert hit.stdout.splitlines()==expected and not hit.stderr
            assert hit.returncode==(0 if expected else 1)
        assert "Selects among up to `0x24`" in git("show",f"{commit}:{E0505}")
        assert "(ADAPTER,0x63dba69e)" in git("show",f"{commit}:{E2094}")
        assert "Any other selected value," in git("show",f"{commit}:{E1791}")
        audited.append(commit)
    return dict(image=SHA,indexed_sizes={hex(k):v for k,v in ROWS.items()},refs=audited)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```

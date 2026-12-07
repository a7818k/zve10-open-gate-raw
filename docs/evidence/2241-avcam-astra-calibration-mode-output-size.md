# E2241 — Astra paired-input geometry returns

E2235 exercised the original 544-byte S9R preparation routine at `0x63767ca8` in its ordinary copy modes. This replay takes preparation selector two from the same original entry and observes two destination records or a native no-fit return. It uses the packaged zero coefficient verified in E2237 and the original E1966 clipping leaf. It supplies private image records, with original code responsible for every intermediate. Neither child receives another grade.

Register r3 and the first stack argument give two dimension-pair pointers. The tested inputs have matching even vertical extents. Original BL `0x63767d2c` adjusts the second working lane if its sum with the fourth falls in `(height - 4, height]`. On that branch it makes the sum exactly `height - 4`. The next original BL at `0x63767d7c` passes the two dimension pairs to the E2237 arithmetic. If either width exceeds 3504 or the variant is 3, widths are required to be eight-aligned and the helper forms their truncated mean. Otherwise the widths are required to be four-aligned and the helper forms their sum. For both routes it yields the shared input height minus four. The verifier checks the actual helper input and output records.

The mean route additionally rounds the third working lane up to an even value, subtracts that rounded value from the old first-plus-third sum and halves both resulting lanes by truncation. The sum route retains the horizontal working lanes. The native E2235 align and target-capacity stages then derive the options and geometry with the selected horizontal pitch. The verifier checks the complete adjusted tuple before alignment, the actual return, destination canaries and ordered stores. No-fit return one writes only the mode word. Success returns zero and publishes the two complete records.

Both independent ILCE-6400 v2.00 stock extractions reproduce 120 original returns, including 58 successes across all four marker pairs and 62 no-fit returns. Each extraction repeats all cases without memory callbacks. The test observes the native mode-two geometry for ordinary positive rectangles and the packaged zero coefficient. Runtime coefficient provenance and distinct geometry admission returns outside the tested no-fit condition remain open. The owner retains E2235’s DECOMPILED grade on cumulative branches that contain its evidence commit. Earlier baselines without E2235 lack that attribution. This packet changes no ledger count.

## Reproduction

Save both Python fences in `PACKET`. Use assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 (distribution 5.0.9) and the corrected 58,144-row SQLite index. The image is 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Optional membership arguments check additional Git revisions. The test confirms the exact E2235 document and its originating commit on cumulative revisions. On earlier revisions it verifies the absence of that credit and permits only documented dependency mentions.

Twin receipt SHA-256 `5c366588b46ab56fa2027cd297c19fad5b27f7bef30243f5d01d3fc1856602b4`.

### verify.py

```python
"""Replay stock Astra geometry preparation including the native paired-input route."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, ALIGN, SIZE, TABLE = 0x63767ca8, 0x637676c0, 0x63cd27a0, 0x63e05de0
COPY, ZERO, CLIP, PAIR, DIV = 0x63ab8098,0x63ab877c,0x63cd2992,0x637688ac,0x635d9b28
SLOT, COEFF = 0x645aa444,0x6445e0c3
STACK, SOURCE, OUTPUT, RETURN = (0x10000000+i*4096 for i in range(4))
SP = STACK+0x800
RECT, CANVAS, TARGET = SOURCE, SOURCE+0x20, SOURCE+0x40
PAIR_A, PAIR_B = SOURCE+0x80,SOURCE+0x90
RESULT, OPTIONS = OUTPUT, OUTPUT+0x20
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((ENTRY,0x63767cd2),(0x63767ce6,0x63767cf4),(0x63767d00,0x63767db4),(0x63767dc2,0x63767e18),
        (0x63767e24,0x63767e74),(0x63767e78,0x63767ec0),
        (ALIGN,0x6376770c),(SIZE,0x63cd27b8),(COPY,0x63ab829c),(ZERO,0x63ab8898),(CLIP,0x63cd29b2),
        (PAIR,0x637688bc),(0x637688c6,0x6376893a),(0x6376893e,0x63768966),(DIV,0x635d9d7a))
ROM = ((0x6376770c,0x63767710),(TABLE+8,TABLE+24),(0x6376893a,0x6376893e),(0x63768970,0x63768974),
     (0x63768978,0x6376897c),(SLOT,SLOT+4),(COEFF,COEFF+1))


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert int.from_bytes(image[SLOT-BASE:SLOT-BASE+4],"little")==COEFF-0x12 and not image[COEFF-BASE]
    return image


def oracle(rect, target, variant, pair_a, pair_b):
    a,b,c,d = rect
    first, height = pair_a
    second, other_height = pair_b
    assert height==other_height and height%2==0
    assert max(first,second)<=0xffff
    wide = int(max(first,second)>3504 or variant==3)
    assert first%(8 if wide else 4)==second%(8 if wide else 4)==0
    if height-4 < b+d <= height:
        b = height-4-d
    canvas = ((first+second)//(1+wide),height-4)
    if wide:
        c_even=(c+1)//2*2
        a,c=(a+c-c_even)//2,c_even//2
    assert a+c<=canvas[0] and b+d<=canvas[1]
    adjusted=(a,b,c,d)
    tw,th = target
    pitch = 4 if variant > 1 else 2
    c_next = (c+pitch-1)//pitch*pitch
    d_next = (d+1)//2*2
    a_next = (a+c-c_next)//pitch*pitch
    b_next = (b+d-d_next)//2*2
    bounds = (a_next if pitch==2 else (a_next-4)//2,b_next)
    align_mode = 0 if pitch==2 else 2
    if bounds[0] < tw or bounds[1] <= th:
        return 1,(None,align_mode,None,None,None),None,bounds,adjusted,wide
    flags = tuple(int(bound<2*extent) for bound,extent in zip(bounds,target))
    chosen = (tw if flags[0] else 2*tw, th+1 if flags[1] else 2*th)
    return 0,(*chosen,align_mode,*flags),(a_next,b_next,c_next,d_next),bounds,adjusted,wide


def native(image, rect, canvas, target, selector, variant, pair_a, pair_b, expected, memory_hooks):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {a for lo,hi in (*CODE,*ROM) for a in range(lo&~4095,(hi+4095)&~4095,4096)}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (STACK,SOURCE,OUTPUT):
        prot = u.UC_PROT_READ | (u.UC_PROT_WRITE if page!=SOURCE else 0)
        vm.mem_map(page,4096,prot)
        vm.mem_write(page,b"\xa5"*4096)
    vm.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    for ptr,fmt,fields in ((RECT,"<4H",rect),(CANVAS,"<2H",canvas),(TARGET,"<2H",target)):
        vm.mem_write(ptr,pack(fmt,*fields))
    vm.mem_write(PAIR_A,pack("<2H",*pair_a))
    vm.mem_write(PAIR_B,pack("<2H",*pair_b))
    vm.mem_write(SP,pack("<5I",PAIR_B,selector,variant,RESULT,OPTIONS))
    for i,reg in enumerate(R):
        vm.reg_write(reg,0xface0000+i)
    for reg,value in zip(R,(RECT,CANVAS,TARGET,PAIR_A)):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    visits, writes = [], []

    def code(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc==ALIGN:
            ptr=vm.reg_read(R[0])
            assert bytes(vm.mem_read(ptr,8))==pack("<4H",*expected[4])
        if pc==0x63767d80:
            first,height=pair_a
            width=(first+pair_b[0])//(1+expected[5])
            base=vm.reg_read(arm.UC_ARM_REG_SP)
            assert vm.reg_read(R[0])==0 and bytes(vm.mem_read(base+0x20,8))==pack("<2I",width,height-4)
        if pc==PAIR:
            ptr=vm.reg_read(R[0])
            assert bytes(vm.mem_read(ptr,24))==pack("<6I",expected[5],0,*pair_a,*pair_b)
        if pc in (ALIGN,SIZE,COPY,CLIP,PAIR,0x63767e7c):
            visits.append(pc)

    def access(_,kind,addr,size,value,__):
        if SP-0xd0<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            allowed=(*ROM,(RECT,RECT+8),(TARGET,TARGET+4),
                     (SP,SP+20),(OPTIONS+4,OPTIONS+8),(PAIR_A,PAIR_A+4),(PAIR_B,PAIR_B+4))
            assert any(lo<=addr<addr+size<=hi for lo,hi in allowed),(hex(addr),size)
        else:
            assert RESULT<=addr<addr+size<=RESULT+8 or OPTIONS<=addr<addr+size<=OPTIONS+16
            writes.append((addr,size,value&((1<<(size*8))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    if memory_hooks:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(ENTRY|1,RETURN,count=600)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert all(vm.reg_read(R[i])==0xface0000+i for i in range(4,12))
    status,opts,out,_,_,_ = expected
    assert vm.reg_read(R[0])==status
    goal=bytearray(b"\xa5"*64)
    if status==0:
        goal[:8]=pack("<4H",*out)
        goal[32:48]=pack("<2H3I",*opts)
        assert visits==[COPY,CLIP,PAIR,ALIGN,SIZE,COPY,0x63767e7c]
        if memory_hooks:
            fixed=[(OPTIONS+4,4,opts[2]),(OPTIONS+2,2,opts[1]),(OPTIONS+8,4,opts[3]),
                   (OPTIONS+12,4,opts[4]),(OPTIONS,2,opts[0])]
            assert writes[:5]==fixed and writes[5:]==[
                (RESULT+i,4,int.from_bytes(goal[i:i+4],"little")) for i in (0,4)]
    else:
        goal[36:40]=pack("<I",opts[1])
        assert visits==[COPY,CLIP,PAIR,ALIGN,SIZE,0x63767e7c]
        if memory_hooks:
            assert writes==[(OPTIONS+4,4,opts[1])]
    actual=bytes(vm.mem_read(OUTPUT,64))
    assert actual==goal,(rect,target,variant,actual.hex(),goal.hex())
    return actual


def replay(image):
    digest=sha256()
    counts={}
    cases=0
    for variant, pairs, rect, target in product(
            (0,1,2,3),
            (((1792,1080),(1920,1080)),((3608,1080),(3720,1080))),
            ((1541,1062,17,18),(1550,801,41,28),(1519,1053,14,25)),
            ((160,222),(384,480),(640,540),(800,900),(912,1072))):
        pair_a,pair_b=pairs
        expected=oracle(rect,target,variant,pair_a,pair_b)
        canvas=(2160,1440)
        actual=native(image,rect,canvas,target,2,variant,pair_a,pair_b,expected,True)
        assert native(image,rect,canvas,target,2,variant,pair_a,pair_b,expected,False)==actual
        outcome="no_geometry" if expected[0] else f"{expected[1][3]}{expected[1][4]}"
        counts[outcome]=counts.get(outcome,0)+1
        digest.update(pack("<14H",*rect,*canvas,*target,2,variant,*pair_a,*pair_b)+actual)
        cases+=1
    assert "no_geometry" in counts and len(counts)>=3
    return {"image":SHA,"cases":cases,"second_pass":cases,"outcomes":counts,
            "outcome_sha256":digest.hexdigest()}


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check the existing geometry owner and the original paired-input calls."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CLIP,ENTRY,PAIR,SHA,stock

PRIOR_PATH="docs/evidence/2235-avcam-requested-image-size-and-rectangle-alignment.md"
ORIGIN="b624d5d42bb02bdb82ee0ddc08f189c544dd5deb"
S9R="docs/avcam-map/shards/S9R_residue.json"
DEPENDENCIES={
    "docs/evidence/2228-avcam-astra-four-field-q10-geometry-scaling.md":
        "to `0x63767ca8` still separates E1998's geometry",
    "docs/evidence/2231-avcam-continuous-astra-output-size-geometry.md":
        "preparation callee and unindexed alignment, preset and size helpers receive no new grade",
    "docs/evidence/2237-avcam-stock-image-coordinate-pair-selection.md":
        "Only the 208-byte S2B function advances from UNMAPPED to DECOMPILED",
}


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(path,index,refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,size,domain in ((ENTRY,544,"9R"),(CLIP,32,"9R"),(PAIR,208,"2B")):
            assert owners.get(entry,"9R")==domain
            assert db.execute("select size from function where va=?",(entry,)).fetchall()==[(size,)]
        for pc,target,caller in ((0x63b1e6ec,ENTRY,0x63b1e5f4),
                                  (0x63767d2c,CLIP,ENTRY),(0x63767d7c,PAIR,ENTRY)):
            op,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
            assert (op.mnemonic,op.op_str)==("bl",f"#{target:#x}")
            assert db.execute("select caller_va from call_edge where site_va=? and callee_va=?",
                              (pc,target)).fetchall()==[(caller,)]
    old=git("show",ORIGIN+":"+PRIOR_PATH)
    assert "from UNMAPPED to DECOMPILED" in old
    assert git("diff","--diff-filter=A","--name-only",ORIGIN+"^",ORIGIN,"--",PRIOR_PATH).splitlines()==[PRIOR_PATH]
    before,after=(json.loads(git("show",ref+":"+S9R))["functions"] for ref in (ORIGIN+"^",ORIGIN))
    fields=("unmapped","located","decompiled","spec_ready")
    assert tuple(after[k]-before[k] for k in fields)==(-6,0,1,5)
    assert before["total"]==after["total"]
    attribution={}
    for ref in refs:
        evidence=git("ls-tree","-r","--name-only",ref,"docs/evidence").splitlines()
        entry=[p for p in evidence if Path(p).name.startswith("2235-")]
        history=subprocess.run(["git","merge-base","--is-ancestor",ORIGIN,ref],capture_output=True)
        assert history.returncode in (0,1) and not history.stderr
        for ledger in ("leaf-functions","setting-functions"):
            rows=git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(row)["va"]),0)!=ENTRY for row in rows)
        mentions=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence",
                                 "docs/map/sources","docs/avcam-map/shards"],capture_output=True,text=True)
        assert mentions.returncode in (0,1) and not mentions.stderr
        paths={line.split(":",1)[1] for line in mentions.stdout.splitlines()}
        assert paths<={PRIOR_PATH,*DEPENDENCIES},(ref,paths)
        for dependency in paths-{PRIOR_PATH}:
            assert DEPENDENCIES[dependency] in git("show",ref+":"+dependency)
        if entry:
            assert entry==[PRIOR_PATH] and PRIOR_PATH in paths
            assert history.returncode==0 and git("show",ref+":"+PRIOR_PATH)==old
            attribution[ref]="E2235 DECOMPILED retained"
        else:
            assert history.returncode==1 and PRIOR_PATH not in paths
            attribution[ref]="no E2235 attribution on earlier baseline"
    print(json.dumps(dict(entry=hex(ENTRY),size=544,shard="S9R",
                          cumulative_grade="DECOMPILED",attribution=attribution),sort_keys=True))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or (ORIGIN,"e565076d"))
```

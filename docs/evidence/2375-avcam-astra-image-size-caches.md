# E2375 — Astra image dimensions, geometry and retained size state

- **Date:** 2026-11-30

Two original 232-byte Astra routines at `0x63b1e840` and `0x63b1e9c8` compare unsigned width and height halfwords against their own cached pair. A hit returns the retained validity byte unchanged and leaves both geometry outputs untouched. A changed size with diagnostic bit 2 clear stores both dimensions, passes the child rectangle `(width,height,0,0)`, and calls the original geometry preparation documented in [E2235](2235-avcam-requested-image-size-and-rectangle-alignment.md) at `0x63767ca8`. The child receives an independent target size and separate output pointers. The first wrapper selects the two input words at offsets `+0x2c/+0x30` and the second selects `+0x18/+0x1c`. Child success sets the corresponding validity byte to 1 and returns it. On a valid but too-small geometry, the actual child returns 1, updates only the options mode word, and leaves the rectangle untouched. The parent clears its validity byte and reaches its diagnostic call. The updated cached dimensions are already present on this path.

| Original entry | Incoming BL | Geometry BL | Stock linked size cache | Stock linked validity byte |
|---|---|---|---|---|
| `0x63b1e840` | `0x63b1e9a8` | `0x63b1e8d4` | `0x6443c952` | `0x6449a943` |
| `0x63b1e9c8` | `0x63b1eb30` | `0x63b1ea5c` | `0x6443c94e` | `0x6449a942` |

The firmware's original linked pointer words are loaded unchanged. The cache, validity and diagnostic bits at their pointed-to locations are prepared private RAM values. Setting diagnostic bit 2 with a changed size reaches the first diagnostic BL before cache or output writes. The replay stops at `0x63b1e88e` or `0x63b1ea16` on that branch, and at `0x63b1e8f2` or `0x63b1ea7a` after the native no-fit writes. The stop is before the call executes. A separate diagnostic bit is varied to check that it does not suppress local geometry. On a cache hit the diagnostic bit does not affect the result. The staged bytes and caller inputs establish local behavior under those values. Actual runtime producer configuration, diagnostic delivery and the later no-fit return are outside this observation.

An integer oracle predicts alignment, both capacity tests and the resulting two output records as in E2235. The fixtures independently vary the target size, cached width and height deltas, selector and precision, and preserve canaries around the separate outputs and cache. Per extraction 288 native trials comprise 72 equal size returns, 84 changed-and-fit returns, 60 no-fit diagnostic stops and 72 pre-update diagnostic stops. A second pass repeats all 288 with the memory callbacks removed and the original code guard retained. Return trials check SP, `r0` and preserved registers. The instrumented trials verify argument placement, bounded reads and exact non-stack write order.

## Attribution and grade

Both rows advance S2C UNMAPPED→DECOMPILED for the original local size/cache and geometry paths. The historical domain projection reproduces the tracked S2C denominator of 156 and classifies both starts S2C. Fresh indexes made with the same stock image at `edd7be1f` and `357445a5` reproduce 156 and 163 S2C assignments respectively. E4000 (`5ffc2c56`) changed the scanner's MMIO references, which feed domain assignment. The two builds contain the same 10,837 string references. Both assign these exact entries directly to S2C through the Astra tag. The tracked denominator remains 156. E2235 credits only the S9R geometry child and records the two wrappers as incoming-call owners. Neither wrapper has an address credit in the prior ledgers. Diagnostic continuations and other geometry selector paths remain open. Grades for the existing Astra tags, the child and device behavior remain out of scope.

## Reproduction

Use the stock ILCE-6400 v2.00 ORIL image from E0759, 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Reuse a matching 58,144-row index or build it with `python -m tools.research.avcam_indexer index "$ORIL_IMAGE" --out "$INDEX_DIR"`. Set `AVCAM_INDEX` to `$INDEX_DIR/avcam_map.sqlite`. Save the two Python fences together as `verify.py` and `membership.py`. Run from the repository root with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

The membership verifier defaults to the upstream baseline, `fa7efbe8`. It also passed when explicitly supplied `357445a5`, the head of the concurrent S9R research. The two receipts have SHA-256 `5cd624f7bdf9f27762f4e8c96d42232f34aebe0db951d508d7e43a59cace9e32`.

### verify.py

```python
"""Replay the two stock Astra size-cache wrappers and their original geometry child."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, ALIGN, SIZE, TABLE = 0x63767ca8, 0x637676c0, 0x63cd27a0, 0x63e05de0
COPY = 0x63ab8098
STACK, SOURCE, OUTPUT, RETURN = (0x10000000+i*4096 for i in range(4))
SP = STACK+0x800
RESULT, OPTIONS = OUTPUT, OUTPUT+0x20
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((ENTRY,0x63767cd2),(0x63767ce6,0x63767cec),(0x63767db4,0x63767e18),
        (0x63767e24,0x63767e74),(0x63767e78,0x63767ec0),
        (ALIGN,0x6376770c),(SIZE,0x63cd27b8),(COPY,0x63ab829c))
ROM = ((0x6376770c,0x63767710),(TABLE+8,TABLE+24))


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def oracle(rect, target, variant):
    a,b,c,d = rect
    tw,th = target
    pitch = 4 if variant > 1 else 2
    c_next = (c+pitch-1)//pitch*pitch
    d_next = (d+1)//2*2
    a_next = (a+c-c_next)//pitch*pitch
    b_next = (b+d-d_next)//2*2
    bounds = (a_next if pitch==2 else (a_next-4)//2,b_next)
    align_mode = 0 if pitch==2 else 2
    if bounds[0] < tw or bounds[1] <= th:
        return 1,(None,align_mode,None,None,None),None,bounds
    flags = tuple(int(bound<2*extent) for bound,extent in zip(bounds,target))
    chosen = (tw if flags[0] else 2*tw, th+1 if flags[1] else 2*th)
    return 0,(*chosen,align_mode,*flags),(a_next,b_next,c_next,d_next),bounds


HOSTS = (
    (0x63b1e840,0x28,0x645ab460,0x6443c952,0x645a85c8,0x6449a943),
    (0x63b1e9c8,0x14,0x645a6340,0x6443c94e,0x645a479c,0x6449a942),
)
POLICY_PTR, POLICY = 0x645a33d4,0x6443a11e
WIDTH_RECORD = SOURCE
TARGET = SOURCE+0x60


def native(image, host, canvas, target, old, saved, marker, selector, variant, monitored):
    start,field,cache_slot,cache,status_slot,status_addr = host
    local_rom = ((start+0xc8,start+0xe8), (cache_slot,cache_slot+4),
                 (status_slot,status_slot+4),(POLICY_PTR,POLICY_PTR+4))
    code_ranges = (*CODE,(start,start+0xc6))
    data_ranges = (*ROM,*local_rom,(POLICY+0xf7,POLICY+0xf8),
                   (cache,cache+4),(status_addr,status_addr+1))
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    private = ((cache,cache+4),(status_addr,status_addr+1),(POLICY+0xf7,POLICY+0xf8))
    scratch_pages = {lo&~4095 for lo,_ in private}
    for page in {p for lo,hi in (*code_ranges,*data_ranges)
                 for p in range(lo&~4095,(hi+4095)&~4095,4096)}:
        prot = u.UC_PROT_READ
        if page in scratch_pages:
            prot |= u.UC_PROT_WRITE
        if any(lo<page+4096 and hi>page for lo,hi in code_ranges):
            prot |= u.UC_PROT_EXEC
        vm.mem_map(page,4096,prot)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (STACK,SOURCE,OUTPUT):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page!=SOURCE else 0))
        vm.mem_write(page,b"\xa5"*4096)
    vm.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    for slot,dest in ((cache_slot,cache),(status_slot,status_addr),(POLICY_PTR,POLICY)):
        assert unpack_from("<I",image,slot-BASE)[0]==dest
    vm.mem_write(cache-1,b"\x95"+pack("<2H",*old)+b"\x96")
    vm.mem_write(status_addr-1,bytes((0x97,saved,0x98)))
    vm.mem_write(POLICY+0xf7,bytes((marker,)))
    vm.mem_write(WIDTH_RECORD,pack("<2H",*canvas))
    vm.mem_write(WIDTH_RECORD+field+4,pack("<2I",selector,variant))
    vm.mem_write(TARGET,pack("<2H",*target))
    initial = [WIDTH_RECORD,TARGET,RESULT,OPTIONS]+[0xface0000+i for i in range(4,13)]
    for reg,value in zip(R,initial): vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    expected_cache,expected_flag = old,saved
    expected_bytes = bytearray(b"\xa5"*64)
    expected_stores = []
    expected_child = None
    expected_stop = RETURN
    if old==canvas:
        outcome="retained"
    elif marker&4:
        outcome="report_gate"
        expected_stop=start+0x4e
    else:
        rect=(*canvas,0,0)
        expected_child,opts,out,_ = oracle(rect,target,variant)
        expected_cache=canvas
        expected_flag=int(expected_child==0)
        expected_stores=[(cache,2,canvas[0]),(cache+2,2,canvas[1])]
        if expected_child:
            outcome="no_fit"
            expected_stop=start+0xb2
            expected_bytes[36:40]=pack("<I",opts[1])
            expected_stores.append((OPTIONS+4,4,opts[1]))
        else:
            outcome="published"
            expected_bytes[:8]=pack("<4H",*out)
            expected_bytes[32:48]=pack("<2H3I",*opts)
            expected_stores.extend([(OPTIONS+4,4,opts[2]),(OPTIONS+2,2,opts[1]),
                                    (OPTIONS+8,4,opts[3]),(OPTIONS+12,4,opts[4]),
                                    (OPTIONS,2,opts[0])])
            expected_stores.extend((RESULT+i,4,int.from_bytes(expected_bytes[i:i+4],"little"))
                                   for i in (0,4))
        expected_stores.append((status_addr,1,expected_flag))
    children,stores=[],[]

    def contents(addr,n):
        return bytes(vm.mem_read(addr,n))

    def code(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in code_ranges),hex(pc)
        if pc==ENTRY:
            args=[vm.reg_read(r) for r in R[:4]]
            frame=vm.reg_read(arm.UC_ARM_REG_SP)
            assert args==[frame+0x18,WIDTH_RECORD,TARGET,WIDTH_RECORD+field-4]
            assert contents(frame+0x18,8)==pack("<4H",*canvas,0,0)
            assert contents(frame,20)==pack("<5I",WIDTH_RECORD+field,selector,variant,RESULT,OPTIONS)
            children.append("entry")
        if pc==start+0x98:
            assert vm.reg_read(R[0])==expected_child
            children.append("return")

    def access(_,kind,addr,size,value,__):
        if SP-0x100<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            allowed=(*data_ranges,(WIDTH_RECORD,WIDTH_RECORD+4),
                     (WIDTH_RECORD+field+4,WIDTH_RECORD+field+12),(TARGET,TARGET+4),
                     (OPTIONS+4,OPTIONS+8))
            assert any(lo<=addr<addr+size<=hi for lo,hi in allowed),(hex(addr),size)
        else:
            assert any(lo<=addr<addr+size<=hi for lo,hi in (*private,(RESULT,RESULT+8),
                                                           (OPTIONS,OPTIONS+16))),(hex(addr),size)
            stores.append((addr,size,value&((1<<(8*size))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    if monitored: vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(start|1,expected_stop,count=800)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==expected_stop
    assert children==(["entry","return"] if expected_child is not None else [])
    if monitored: assert stores==expected_stores,(stores,expected_stores)
    assert contents(cache-1,6)==b"\x95"+pack("<2H",*expected_cache)+b"\x96"
    assert contents(status_addr-1,3)==bytes((0x97,expected_flag,0x98))
    actual=contents(OUTPUT,64)
    assert actual==expected_bytes,(actual.hex(),expected_bytes.hex())
    assert contents(OUTPUT+64,4)==b"\xa5"*4
    if expected_stop==RETURN:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert all(vm.reg_read(R[i])==initial[i] for i in range(4,12))
        assert vm.reg_read(R[0])==expected_flag
    return outcome,expected_stop,actual.hex()


def replay(image):
    rows = []
    counts={}
    for host,canvas,target,prior_delta,marker,(selector,variant) in product(
            HOSTS,((322,246),(1300,744)),((160,120),(640,400)),
            ((0,0),(-2,0),(0,-2),(-2,-2)),(0,4,0x80),((0,0),(1,2),(3,3))):
        old=tuple(a+b for a,b in zip(canvas,prior_delta))
        saved=0 if sum(prior_delta)==0 and marker==4 else 1
        args=(image,host,canvas,target,old,saved,marker,selector,variant)
        actual=native(*args,True)
        assert actual==native(*args,False)
        counts[actual[0]]=counts.get(actual[0],0)+1
        rows.append((host[0],canvas,target,old,saved,marker,selector,variant,actual))
    return {"image":SHA,"cases":len(rows),"matching_unhooked_memory_cases":len(rows),
            "outcomes":counts,"result_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify Astra geometry owners against the shard's denominator index and prior refs."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research.avcam_shards import _signals, _own_domains, _propagate
from verify import BASE, ENTRY, HOSTS, SHA, stock

REFS=("fa7efbe8",)
S2C="docs/avcam-map/shards/S2C_isp_imaging.json"
PRIOR="docs/evidence/2235-avcam-requested-image-size-and-rectangle-alignment.md"
INCOMING=((0x63b1e9a8,0x63b1e928),(0x63b1eb30,0x63b1eab0))
KEYS={hex(row[0]) for row in HOSTS}


def git(*args):
    return subprocess.check_output(("git",*args),text=True)


def main(image_path,index_path,*refs):
    image=stock(image_path)
    db=sqlite3.connect(Path(index_path).resolve().as_uri()+"?mode=ro",uri=True)
    signals=_signals(db)
    assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
    domains=_propagate(_own_domains(signals),signals)
    projection = tuple(sum(x==shard for x in domains.values()) for shard in ("2C","2A"))
    assert projection in ((156,20),(163,27)),projection
    print("Index S2C/S2A projection", projection)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def bl(site,target):
        op,=md.disasm(image[site-BASE:site-BASE+4],site)
        assert op.mnemonic=="bl" and int(op.op_str.lstrip("#"),0)==target

    for (va,*_), (site,caller) in zip(HOSTS,INCOMING):
        assert db.execute("select size,region,origins from function where va=?",(va,)).fetchone()==(
            232,"code","prologue")
        assert domains[va]=="2C" and (va,"Astra") in signals["tag_refs"]
        assert db.execute("select 1 from call_edge where site_va=? and caller_va=? and callee_va=?",
                          (site,caller,va)).fetchone()
        bl(site,va)
        bl(va+0x94,ENTRY)
    for ref in refs or REFS:
        ref=git("rev-parse",ref).strip()
        counts=json.loads(git("show",f"{ref}:{S2C}"))["functions"]
        assert counts["total"]==156 and counts["unmapped"]>=2
        for path in git("ls-tree","-r","--name-only",ref,"docs/avcam-map").splitlines():
            if path.endswith(".jsonl") and any(token in path for token in (
                    "/dag-functions-","/leaf-functions","/setting-functions","/camera-build-xrefs")):
                for line in git("show",f"{ref}:{path}").splitlines():
                    assert all(key not in line.lower() for key in KEYS),(ref,path,line)
        for key in KEYS:
            result=subprocess.run(("git","grep","-il",key,ref,"--","docs/evidence"),
                                  check=True,capture_output=True,text=True)
            assert result.stdout.splitlines()==[f"{ref}:{PRIOR}"],(ref,key,result.stdout)
        assert "Five exact indexed BLs call the routine" in git("show",f"{ref}:{PRIOR}")
        print(ref,"S2C 156",counts,"E2235 dependency-only; zero prior wrapper rows")


if __name__=="__main__":
    main(*sys.argv[1:])
```

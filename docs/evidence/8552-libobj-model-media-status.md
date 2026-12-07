# E8552 — ModelMedia content-loaded and fake-media queries

2026-12-02. ModelMedia query 0x41 reports whether the selected medium's set contains a particular content key. Query 0x42 returns a status byte from the selected medium. An unknown medium produces zero in both cases. E8509 left open whether the M_MEDIA diagnostic routines actually reach the model's readiness implementation. Here 73 original-code runs connect their query calls to both branches of the stock ModelMedia handler and to the value prepared for the output parameter. [Six item receipts](../libobj-map/O2A-media-status-queries.jsonl) · [Earlier readiness boundary](8509-libobj-o2a-model-camera.md)

## Query and result

The stock factory ModelMediaToInstance at 0x005d14c8 allocates 352 bytes at 0x005d14d2, runs the local constructor at 0x005d14d8, stores incoming r1 as a 32-bit word at allocation+0x20 at 0x005d14dc, and returns the allocation in r0. The separate cleanup block calls operator delete and __cxa_end_cleanup. The constructor installs the primary address point 0x01347e78. Its relocated RTTI names ModelMedia. Offset +0x48 resolves to the Thumb query handler at 0x005d176c. That handler receives the model in r0, query selector in r1, output ParamList in r2, and input ParamList in r3.

At 0x005d1778 the handler reads the byte at model+0xa0. Zero returns -1 through 0x005d1b04 before any lookup. The same class initializes the byte to zero at 0x005d163e and clears the separate byte at +0x15c. Two methods installed by this class set the gate to one (0x0036e94c) or zero (0x0036e92c) after a shared logging call returns. Three independent fragments verified the exact object bytes changed. The logger first calls memset at 0x003fe47c, so its completion is a precondition for both setter continuations. With the byte enabled and a valid output list, 0x005d1ad6 delegates these two selectors to 0x00371000. Its halfword branch table at 0x00371020 selects the cases below. Both use a 32-bit count at model+0x98, an array pointer at +0x9c and a 20-byte entry stride. Each entry's pointer at +4 leads to the 32-bit medium ID at offset +4 on that object. The first matching ID selects the entry.

| Diagnostic tag | Query | Selection and measured output |
| --- | --- | --- |
| PARAMID_IS_CNT_LOADED | 0x41, case 0x0037186c | Input keys 0x12000001 (medium ID) and 0x12000002 (content key), both parameter type 1. In the matching entry the pointer at +0x10 selects an ordered set. The original search and end comparison at 0x003718bc, 0x003718ca and 0x003718d8 produce 1 for a present key and 0 for an absent key. |
| PARAMID_IS_FAKE_MEDIA | 0x42, case 0x00371932 | Input key 0x12000001 (medium ID), type 1. On a match, 0x00371962 loads the pointer at entry+8 and 0x00371964 reads its byte at +0x18. Fixtures returned 0, 1 and 255 to the point of output construction. No Boolean normalization occurs on this read. |

The diagnostics issue 0x41 at 0x005d2ab8 and 0x005d2ba2, and 0x42 at 0x005d2cf8 and 0x005d2dbc. The verifier starts immediately before each virtual call with a constructed ModelMedia receiver and valid input/output fixtures. Original code resolves the receiver, looks up the typed parameters and scans the entries. In the 0x41 case it also executes the original tree search. The runs stop before operator new(20) at 0x00371916 or 0x00371996. At that point r8 holds the measured result. Static continuation passes r8 to 0x00345638, which constructs a type-5 parameter and stores the low byte at parameter+0x10. The common ParamList::add call at 0x0037163c receives key 0x41 or 0x42. The diagnostic consumers retrieve that type and read the byte through 0x003490d4. Both indexed tag references for each diagnostic lie on its missing-parameter print paths. This distinction matters because a present value of zero and an absent result parameter are different outcomes.

## Current-media DV list

The third diagnostic, at 0x005d2778, requests selector zero and then queries the returned list. At 0x005d28d0 it asks for key 0x104. The static PrmNumberList::GET export at 0x0041db90 supplies parameter type 11 in r2 and tail-calls the defined ParamList::get. With a linear-list fixture it returned null for an empty list, a wrong type, and a wrong key. It returned the actual parameter for a matching key and type. A missing parameter selects the PARAMID_CURRENT_MEDIA_DV diagnostic at 0x005d290e. A present list iterates by unsigned index below getLength. At 0x005d28f4 the first successful trace supplies index 0 and value 0x1234 on the stack to the logger.

PrmNumberList::getNumber at 0x0041dbae takes the object in r0 and a valid index in r1. It passes the vector at object+0x10 to 0x003523d2, which reads its data pointer and adds four times the index. The original word load at 0x0041dbb8 and return at 0x0041dbba completed for four distinct inputs. The harness compared the full fixture storage before and after the calls. This evidence covers valid list indices.

| Item | Prior grade | New grade |
| --- | --- | --- |
| ModelMediaToInstance, PrmNumberList::GET | LOCATED | DECOMPILED |
| PrmNumberList::getNumber | LOCATED | SPEC_READY |
| Three M_MEDIA diagnostic tags | LOCATED | DECOMPILED |

The O2A model-camera-state ABI stays LOCATED. This evidence closes the consumer-to-handler link for two queries. The triggering event for each gate setter, physical media-state producers and the ModelCamera mode-transition handlers remain open. The active queries stop before allocation. The two disabled cases, four linear lookups and four getNumber calls reach the original return with zero synthesized calls. The locally linked lookup fixtures select the linear-list path. The sorted-list path and construction of the output list are outside the execution claim.

E2751 already credited the internal row at 0x005d176c as DECOMPILED with the pointer witness at 0x01347ec0. The function aggregate receives no additional credit. E2749 left the factory at an allocator dependency, the typed lookup at its instruction budget and the indexed getter with one clean run. These targeted fixtures give the latter two real parameter objects and hold the remaining boundaries explicitly. [Existing linked export results](2749-libmpr-libobj-linked-export-replay.md) · [Existing internal row results](2751-libmpr-libobj-linked-internal-row-replay.md)

## Reproduction

The clean upstream base was `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, Capstone 5.0.7, pyelftools 0.33, Unicorn 2.1.4 and SQLite 3.54.1. ELF VAs use load base zero. The only PLT entries entered in a successful run lead to the selected ELF's definitions for ParamList::get, PrmNumberList::GET, getNumber or getLength. The verifier binds these four named jump slots to their original Thumb entries. No external reply is supplied. The fixtures provide two medium IDs with different status bytes and one-node and three-node content sets. The missing ID, missing keys, high-bit words and the disabled state are explicit inputs.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/media-status.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
for k in ModelMediaToInstance _ZN13PrmNumberList3GETEPK9ParamListm _ZN13PrmNumberList9getNumberEj PARAMID_CURRENT_MEDIA_DV PARAMID_IS_CNT_LOADED PARAMID_IS_FAKE_MEDIA E8509; do
  python -m tools.research.knowledge_map query "$k"
done
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8552-libobj-model-media-status.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O2A-media-status-queries.jsonl
wc -l "$OUT/results.jsonl"
```

Both hashes matched and the clean-tree indexing check produced no output. All six JSONL rows reproduced. Every accepted execution hit its stated boundary within 4,500 instructions without a fault. An initial DV fixture used zero as its first word. The final fixture uses 0x1234 over a prefilled stack so the observed logger argument also proves that the diagnostic wrote the value.

```python
import json
import os
import sqlite3
import struct
from pathlib import Path
from tools.research.libobj_abi_replay import Image
from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R8, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)

ig = Image(Path(os.environ["LIBOBJ"]))
ig.md.detail = True
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
factory = "ModelMediaToInstance"
lookup = "_ZN13PrmNumberList3GETEPK9ParamListm"
number = "_ZN13PrmNumberList9getNumberEj"
length = "_ZN13PrmNumberList9getLengthEv"
getparam = "_ZNK9ParamList3getEmm"

def insn(pc):
    return next(ig.md.disasm(ig.read(pc,4),pc,count=1))

def at(pc, op, args):
    i = insn(pc)
    assert (i.mnemonic,i.op_str) == (op,args), hex(pc)

def literal(pc):
    i = insn(pc)
    assert i.mnemonic == "ldr" and "[pc, #" in i.op_str
    return ig.word(((pc+4)&~3) + i.operands[1].mem.disp)

def hx(address):
    return f"0x{address:08x}"

for name, entry, size in ((factory,0x5d14c8,36),(lookup,0x41db90,14),(number,0x41dbae,14)):
    assert ig.byname[name] == (entry|1,size,"STT_FUNC")
    assert db.execute("select vaddr,size from exports where symbol=?",(name,)).fetchone() == (entry,size)
for address, op, args in (
    (0x5d14ca,"mov.w","r0, #0x160"),(0x5d14d0,"mov","r5, r1"),
    (0x5d14d2,"blx","#0xfd974"),(0x5d14d6,"mov","r4, r0"),
    (0x5d14d8,"bl","#0x5d1424"),(0x5d14dc,"str","r5, [r4, #0x20]"),
    (0x5d14de,"mov","r0, r4"),(0x5d14e0,"pop","{r4, r5, r7, pc}"),
    (0x5d14e2,"mov","r0, r4"),(0x5d14e4,"blx","#0xfef74"),(0x5d14e8,"blx","#0xfee50"),
    (0x5d1432,"add","r5, pc"),(0x5d1438,"ldr","r3, [r5, r3]"),
    (0x5d143a,"add.w","r2, r3, #8"),(0x5d1442,"str","r2, [r4]"),
    (0x5d1ad6,"bl","#0x371000"),(0x37101c,"tbh","[pc, r1, lsl #1]"),
    (0x34563e,"movs","r1, #5"),(0x34564a,"strb","r5, [r4, #0x10]"),
    (0x371926,"movs","r1, #0x41"),(0x3719a6,"movs","r1, #0x42"),
    (0x37163a,"mov","r2, r6"),(0x37163c,"blx","#0x101940"),
):
    at(address,op,args)
assert [ig.plt[p]["name"] for p in (0xfd974,0xfef74,0xfee50,0x101940)] == [
    "_Znwj","_ZdlPv","__cxa_end_cleanup","_ZN9ParamList3addEmP9ParamBase"]
vt = ig.relative[(literal(0x5d1428)+0x5d1432+4+literal(0x5d1430)) & 0xffffffff]
primary = vt+8
assert ig.cstr(ig.relative[ig.relative[primary-4]+4]) == "10ModelMedia"
assert ig.relative[primary+0x48] == 0x5d176d
assert literal(0x371876) == literal(0x371936) == literal(0x5d2a8c) == literal(0x5d2ce6) == 0x12000001
assert literal(0x371888) == literal(0x5d2aa6) == 0x12000002

# Map the selected image at base zero. Bind only the four named in-image PLT calls.
uc = Uc(UC_ARCH_ARM,UC_MODE_THUMB)
size, data, _ = ig.mapped()
uc.mem_map(0,size,UC_PROT_READ | UC_PROT_EXEC)
uc.mem_write(0,data)
bindings = {0x10460c:getparam,0xfd67c:lookup,0x101ca4:number,0xff584:length}
for pc, symbol in bindings.items():
    slot = ig.plt[pc]
    assert slot["name"] == symbol
    uc.mem_write(slot["got"],struct.pack("<I",ig.byname[symbol][0]))
obj = 0x20000000
uc.mem_map(obj,0x4000,UC_PROT_READ | UC_PROT_WRITE)
stack, ret = 0x21000000, 0x22000000
uc.mem_map(stack,0x10000,UC_PROT_READ | UC_PROT_WRITE)
uc.mem_map(ret,4096,UC_PROT_READ | UC_PROT_EXEC)
trace = []
boundary = None
plt_start, plt_len = ig.secs[".plt"]
allowed_plt = {p+offset for p in bindings for offset in (0,4,8,12)}
def watch(emu, pc, width, _):
    if pc == boundary:
        emu.emu_stop()
    elif plt_start <= pc < plt_start+plt_len and pc not in allowed_plt:
        raise AssertionError(f"unserved PLT call at {pc:#x}")
    else:
        trace.append(pc)
uc.hook_add(UC_HOOK_CODE,watch)

def put(addr,*values):
    uc.mem_write(addr,struct.pack("<"+"I"*len(values),*values))

def run(entry, end, registers):
    global boundary
    boundary = end
    trace.clear()
    uc.reg_write(UC_ARM_REG_SP,stack+0xf000)
    uc.reg_write(UC_ARM_REG_LR,ret|1)
    for reg,val in registers:
        uc.reg_write(reg,val)
    uc.emu_start(entry|1,0,count=4500)
    assert uc.reg_read(UC_ARM_REG_PC) == end and trace[0] == entry, hex(uc.reg_read(UC_ARM_REG_PC))
    return uc.reg_read(UC_ARM_REG_R0)

inputs, outputs, vector, pointers = (obj+n for n in (0x200,0x240,0x300,0x340))
def params(entries):
    put(inputs,vector)
    put(inputs+0x10,obj+0x380)
    put(vector,pointers,pointers+4*len(entries))
    for j,(key,typ,word) in enumerate(entries):
        param = obj+0x400+j*0x30
        put(pointers+4*j,param)
        put(param+4,typ,key)
        put(param+0x10,word)
    return obj+0x400

tags = {r["tag"]:r for s in Path("docs/libobj-map/tag-xrefs.jsonl").read_text().splitlines()
        if (r:=json.loads(s)).get("record")=="tag"}
def check_refs(name, expected):
    refs = tags[name]["code_refs"]
    assert sorted(int(c[0],16) for c in refs) == sorted(expected)
    for ref in refs:
        add, load, source = (int(ref[j],16) for j in (0,2,4))
        at(add,"add","r3, pc")
        assert (literal(load)+add+4)&0xffffffff == source
        assert "["+name+"]" in ig.cstr(source)
        assert ig.plt[insn(add+2).operands[0].imm]["name"] == "testmode_debugPrint"

put(obj,primary)
put(obj+0x98,2,obj+0x600)
for j,(media_id,flag,keys) in enumerate(((101,0,(3,)),(202,1,(5,2,9)))):
    entry = obj+0x600+j*0x14
    ident, status, tree = (obj+b+0x100*j for b in (0x700,0xa00,0xd00))
    put(entry+4,ident,status)
    put(entry+0x10,tree)
    put(ident+4,media_id)
    uc.mem_write(status+0x18,bytes([flag]))
    nodes = [tree+0x30+0x24*k for k in range(len(keys))]
    put(tree+8,nodes[0])
    for k,node in enumerate(nodes):
        put(node+0x10,keys[k])
    if len(keys)==3:
        put(nodes[0]+8,nodes[1],nodes[2])

# Check writes to the query-enable byte after the shared logger's normal return.
assert ig.relative[primary+0x30] == 0x5d15b5
at(0x5d15d6,"mov.w","r8, #0")
at(0x5d163e,"strb.w","r8, [r4, #0xa0]")
at(0x5d1642,"strb.w","r8, [r4, #0x15c]")
uc.mem_write(obj+0xa0,b"\x7f")
uc.mem_write(obj+0x15c,b"\x7f")
before = bytearray(uc.mem_read(obj,0x160))
run(0x5d163a,0x5d164a,((UC_ARM_REG_R4,obj),(UC_ARM_REG_R8,0)))
before[0xa0] = before[0x15c] = 0
assert bytes(uc.mem_read(obj,0x160)) == before
for slot, entry, resume, value in ((0xb0,0x36e938,0x36e94a,1),(0xb4,0x36e918,0x36e92a,0)):
    assert ig.relative[primary+slot] == entry|1
    at(entry+2,"mov","r4, r0")
    at(resume-4,"bl","#0x3fe464")
    at(resume,"movs",f"r3, #{value}")
    at(resume+2,"strb.w","r3, [r4, #0xa0]")
    put(stack+0xf000,0,0,0,ret|1)
    run(resume,ret,((UC_ARM_REG_R4,obj),))
    before[0xa0] = value
    assert bytes(uc.mem_read(obj,0x160)) == before

receipts = []
for selector, tag, branch, entries, stop, refs in (
    (0x41,"PARAMID_IS_CNT_LOADED",0x37186c,(0x5d2aac,0x5d2b96),0x371916,(0x5d2ae8,0x5d2bd4)),
    (0x42,"PARAMID_IS_FAKE_MEDIA",0x371932,(0x5d2cec,0x5d2db0),0x371996,(0x5d2d26,0x5d2dea)),
):
    check_refs(tag,refs)
    table_entry = struct.unpack("<H",ig.read(0x371020+2*(selector-0x40),2))[0]
    assert 0x371020+2*table_entry == branch
    uc.mem_write(obj+0xa0,b"\x01")
    cases = 0
    for start in entries:
        for media_id in (101,202,303):
            for key in (0,2,3,5,9,10):
                params([(0x12000001,1,media_id),(0x12000002,1,key)])
                assert run(start,stop,((UC_ARM_REG_R4,obj),(UC_ARM_REG_R5,inputs),(UC_ARM_REG_R8,outputs))) == 20
                assert all(p in trace for p in (0x5d176c,0x5d1ad6,0x371000,branch,ig.byname[getparam][0]&~1))
                expected = media_id==202 if selector==0x42 else (media_id,key) in {(101,3),(202,2),(202,5),(202,9)}
                assert uc.reg_read(UC_ARM_REG_R8) == int(expected)
                cases += 1
    if selector == 0x42:
        uc.mem_write(obj+0xa00+0x100+0x18,b"\xff")
        params([(0x12000001,1,202)])
        assert run(entries[0],stop,((UC_ARM_REG_R4,obj),(UC_ARM_REG_R5,inputs),(UC_ARM_REG_R8,outputs))) == 20
        assert uc.reg_read(UC_ARM_REG_R8) == 255
        cases += 1
        uc.mem_write(obj+0xa00+0x100+0x18,b"\x01")
    uc.mem_write(obj+0xa0,b"\0")
    assert run(0x5d176c,ret,((UC_ARM_REG_R0,obj),(UC_ARM_REG_R1,selector),
                (UC_ARM_REG_R2,outputs),(UC_ARM_REG_R3,inputs))) == 0xffffffff
    receipts.append(dict(item=tag,grade="DECOMPILED",selector=hex(selector),model_handler=hx(0x5d176c),
                         case_pc=hx(branch),output_alloc_stop=hx(stop),query_runs=cases,disabled_returns=1))

# The DV diagnostic asks for a type-11 number list under key 0x104.
check_refs("PARAMID_CURRENT_MEDIA_DV",[0x5d290c])
params([])
assert run(0x5d28ca,0x5d290e,((UC_ARM_REG_R4,inputs),)) == 1
assert uc.reg_read(UC_ARM_REG_R3) == int(tags["PARAMID_CURRENT_MEDIA_DV"]["strings"][0],16)
for j,records in enumerate(([],[(0x104,5,31)],[(0x103,11,45)],[(0x104,11,0)])):
    param = params(records)
    result = run(0x41db90,ret,((UC_ARM_REG_R0,inputs),(UC_ARM_REG_R1,0x104)))
    assert result == (param if j==3 else 0)
vec = obj+0x1200
words = (0x1234,0,0x80000000,0xffffffff)
put(vec,*words)
put(param+0x10,vec,vec+16,vec+16)
original = bytes(uc.mem_read(obj,0x4000))
for j,value in enumerate(words):
    assert run(0x41dbae,ret,((UC_ARM_REG_R0,param),(UC_ARM_REG_R1,j))) == value
assert bytes(uc.mem_read(obj,0x4000)) == original
uc.mem_write(stack+0xf000,b"\xa5"*8)
assert run(0x5d28ca,0x5d28f4,((UC_ARM_REG_R4,inputs),)) == 1
assert 0x41dbae in trace and 0x41dbbc in trace and bytes(uc.mem_read(stack+0xf000,8))==struct.pack("<II",0,words[0])
receipts.extend([
    dict(item="PARAMID_CURRENT_MEDIA_DV",grade="DECOMPILED",list_key="0x104",list_type=11,
         absent_log=hx(0x5d290e),present_log=hx(0x5d28f4)),
    dict(item=lookup,grade="DECOMPILED",entry=hx(0x41db90),returns=4,fixture="linear list"),
    dict(item=number,grade="SPEC_READY",entry=hx(0x41dbae),returns=4,fixture="four valid array indices"),
    dict(item=factory,grade="DECOMPILED",entry=hx(0x5d14c8),size=352,ctor=hx(0x5d1424),
         primary_vptr=hx(primary),query_slot="0x48",query_target=hx(0x5d176c),
         init_gate_store=hx(0x5d163e),enable_store=hx(0x36e94c),disable_store=hx(0x36e92c)),
])
for row in receipts:
    print(json.dumps(row,separators=(",",":")))
```

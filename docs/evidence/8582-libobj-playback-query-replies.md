# E8582 — How playback query replies update counts, types and group conditions

Two stock message receivers store the ordinary and filtered content counts in the same word. A successful filtered reply can therefore replace the last ordinary count. A failed reply preserves that word. A successful reply without its optional result also preserves the word and returns status zero. The first receiver reads the same result key for all four queries. The second uses a different key for each query.

Five O9R tags advance from LOCATED to DECOMPILED for their local reply handling. E2742 located the diagnostic references. The new receipts cover both consumers of each tag, including the actual instructions that choose the parameter keys and update receiver state. [Receipts](../libobj-map/O9R-playback-query-replies.jsonl) · [Earlier cross-references](2742-libmpr-libobj-tag-string-xrefs.md)

## Reading four query replies

Each Thumb entry takes the receiver in r0 and an MWF message in r1. The first receiver family loads its monitor pointer from receiver+0x41c. The second uses +0x350. All eight entry runs reached the original monitor PLT with the expected receiver and the specific diagnostic pointer identified by E2742. Each handler asks ObjMsg::GetParam for key 0x1001, type 7, and passes its result directly to the signed 32-bit GetValue import. A nonzero status returns to the caller without touching the result field. A zero status causes a second GetParam, type 8. A null result on this second lookup returns zero. A present result goes through the unsigned 32-bit GetValue import, a single word store and a diagnostic call with the original value in r2. The normal epilogue restores the saved zero status into r0.

| Reply | First receiver entry | First key, destination and store PC | Second receiver entry | Second key, destination and store PC |
| --- | --- | --- | --- | --- |
| Content type | 0x008ccebc | 0x10001006, +0x2e8 at 0x008ccefa | 0x008e37d8 | 0x100f, +0xf8 at 0x008e3818 |
| Content count | 0x008ccf18 | 0x10001006, +0x2f0 at 0x008ccf56 | 0x008e3830 | 0x100e, +0x100 at 0x008e3870 |
| Filtered count | 0x008ccf74 | 0x10001006, +0x2f0 at 0x008ccfb2 | 0x008e3888 | 0x100d, +0x100 at 0x008e38c8 |
| Group condition | 0x008ccfd0 | 0x10001006, +0x2ec at 0x008cd00e | 0x008e38e0 | 0x1012, +0xfc at 0x008e3920 |

The first-family intervals are 92 bytes including literals, with 78 executable bytes through the return. The second-family intervals are 88 bytes, with 80 executable bytes. For the ordinary count the status branches are at 0x008ccf3e and 0x008e3856. The optional-payload tests are at 0x008ccf4a and 0x008e3864. The example epilogues return at 0x008ccf64 and 0x008e387e.

Each of the eight handlers was observed with supplied statuses 1, 0x10001 and 0xffffffff, and with zero status and a missing payload. All 32 continuations returned with the original result field intact. With a present payload, the values 0, 7, 0x89abcdef and 0xffffffff yielded 32 verified word stores across the same handlers. The second diagnostic received each complete 32-bit value. The following epilogue returned zero regardless of the diagnostic's incoming r0 fixture. The verifier checks the receiver writes and restored stack pointer.

## Setting the content condition

The corresponding set-condition completion has a different result path. The two entries at 0x008cd108 and 0x008e3fd4 read only key 0x1001, type 7. After extracting the signed status, they prepare two diagnostic string pointers and a numeric site identifier (0x1090 or 0x129a). The tail branches at 0x008cd13a and 0x008e4006 enter status-table readers at 0x008cb008 and 0x008e1098.

Each original reader inspects up to 32 rows of 16 bytes, beginning at 0x013014ac or 0x0130295c. It compares the input against word 0, then passes that status and words 1–3 to its diagnostic helper, with the site identifier on the stack. The verifier observed all 32 distinct status keys in each table through the actual call instruction at 0x008cb03a or 0x008e10ca. For example, status 1 selected word 2 equal to 0x8001 in both copies. Input 0xdead exhausted all 32 rows and reached 0x008cb054 or 0x008e10e4. These 66 continuations stop before the diagnostic call or fallback. The diagnostic service and a final set-condition return remain open.

## Reproduction and limits

Measured on 2026-12-02 from upstream commit `2ed054042736695f1dce2ded0bd6491611523475` with CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Both input hash checks passed. The indexer reported 1,548 tags and the tracked map was clean after indexing.

An initial verifier assumed each set-condition body starts a new indexed function. The SQLite intervals actually start earlier, at 0x008cd0a8 and 0x008e3f54. Direct original Thumb calls at 0x008ceba4 and 0x008e5694 establish the two entry addresses. The tail branch ends each 54-byte instruction sequence, followed by alignment and literal words up to the next indexed entry. An earlier boundary assertion also rejected a PLT hook firing at the requested instruction. The verifier now checks the actual PC and permits only the matching hook result there.

The parameter readers and monitor are undefined imports in the selected ELF. The replay runs each real prologue to the first import, then runs independent instruction fragments with explicitly supplied parameter results or statuses. The counted returns belong to the initialized continuations. The trace establishes local consumer behavior. The message producer, handling of a missing mandatory status by its provider, and any route between these replies and a gallery callback remain open.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/playback-replies.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["tag"] for s in open("docs/libobj-map/O9R-playback-query-replies.jsonl")))' > "$OUT/tags"
while read -r tag; do python -m tools.research.knowledge_map query "$tag"; done < "$OUT/tags"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8582-libobj-playback-query-replies.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O9R-playback-query-replies.jsonl
```

```python
import json
import os
import sqlite3
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, REGS, RET_TRAP, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
refs = {r["tag"]:r for s in Path("docs/libobj-map/tag-xrefs.jsonl").read_text().splitlines()
        if (r:=json.loads(s)).get("record")=="tag"}
specs = (
    ("GetCntTypeCmp",0x8ccebc,0x8e37d8,0x2e8,0xf8,0x100f),
    ("GetCntCountCmp",0x8ccf18,0x8e3830,0x2f0,0x100,0x100e),
    ("GetFilterCntCountCmp",0x8ccf74,0x8e3888,0x2f0,0x100,0x100d),
    ("GetGrpCondCmp",0x8ccfd0,0x8e38e0,0x2ec,0xfc,0x1012),
    ("SetCntConditionCmp",0x8cd108,0x8e3fd4,None,None,None),
)
monitor, get_param, get_s32, get_u32 = 0x1036dc,0x1000f0,0xffda0,0xfe20c
for pc,name in ((monitor,"MonCtrl16ConPrintfMessage"),(get_param,"ObjMsg8GetParam"),
                (get_s32,"TemplateIiLNS_5Param4TypeE7EE8GetValue"),(get_u32,"TemplateIjLNS_5Param4TypeE8EE8GetValue")):
    assert name in image.plt[pc]["name"] and image.plt[pc]["name"] not in image.byname

emu = Emu(image)
emu.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ|UC_PROT_EXEC)
pristine = emu.uc.context_save()
emu.max_insns = 800
receiver = emu.alloc(0x430,"receiver")
message = emu.alloc(32,"message")
monitor_object = emu.alloc(32,"monitor")
parameter = emu.alloc(8,"typed value")
for offset in (0x350,0x41c):
    emu.w32(receiver+offset,monitor_object)

def fragment(context,pc,r0,boundary):
    emu.uc.context_restore(context)
    emu.uc.reg_write(REGS[0],r0)
    emu.writes,emu.trace,emu.stop,emu.count = [],[],None,0
    emu.uc.emu_start(pc|1,boundary,count=emu.max_insns)
    actual = emu.uc.reg_read(UC_ARM_REG_PC)
    at_hook = emu.stop is None or emu.stop[:2]==("plt",boundary) or (boundary==RET_TRAP and emu.stop==("return",))
    assert actual==boundary and at_hook and emu.count<emu.max_insns,(hex(pc),hex(actual),emu.stop)
    nonstack = [(p,a,n,v) for p,a,n,v in emu.writes if not STACK<=a<STACK+STACK_SIZE]
    return emu.uc.context_save(),emu._regs(),nonstack

for tag,left,right,left_off,right_off,right_key in specs:
    receipt = []
    matched = refs[tag]["code_refs"]
    assert {int(r[5],16) for r in matched}=={left,right} and len(matched)==2
    for side,(entry,off) in enumerate(((left,left_off),(right,right_off))):
        setter = off is None
        size = 68 if setter else (92,88)[side]
        lo,hi = db.execute("select max(vaddr), (select min(vaddr) from functions where vaddr>?) from functions where vaddr<=?",(entry,entry)).fetchone()
        if setter:
            assert (lo,hi)==((0x8cd0a8,0x8e3f54)[side],entry+size)
            caller = (0x8ceba4,0x8e5694)[side]
            branch, = image.md.disasm(image.read(caller,4),caller,count=1)
            assert (branch.mnemonic,branch.op_str)==("bl",f"#{entry:#x}")
        else:
            assert (lo,hi)==(entry,entry+size)
        code_size = 54 if setter else (78,80)[side]
        ins = list(image.md.disasm(image.read(entry,code_size),entry))
        assert ins[-1].address+ins[-1].size==entry+code_size
        calls=[(i.address,int(i.op_str[1:],16)) for i in ins if i.mnemonic=="blx"]
        assert [addr for _,addr in calls]==[monitor,get_param,get_s32]+([] if setter else [get_param,get_u32,monitor])
        emu.uc.context_restore(pristine)
        first = emu.call(entry,[receiver,message])
        assert first[:2]==("plt",monitor) and first[3][0]==monitor_object
        tag_ref, = [r for r in matched if int(r[5],16)==entry]
        assert int(tag_ref[0],16) in emu.trace and first[3][1]==int(tag_ref[4],16)
        assert not [a for _,a,_,_ in emu.writes if not STACK<=a<STACK+STACK_SIZE]
        frame = emu.uc.context_save()
        status_context,regs,writes = fragment(frame,calls[0][0]+4,0,get_param)
        assert regs[:3]==[message,0x1001,7] and not writes
        _,regs,writes = fragment(status_context,calls[1][0]+4,parameter,get_s32)
        assert regs[0]==parameter and not writes
        after_status = calls[2][0]+4
        if not setter:
            key = (0x10001006,right_key)[side]
            emu.w32(receiver+off,0xa5a5a5a5)
            for status in (1,0x10001,0xffffffff):
                _,regs,writes = fragment(status_context,after_status,status,RET_TRAP)
                assert regs[0]==status and not writes and emu.r32(receiver+off)==0xa5a5a5a5
                assert emu.uc.reg_read(UC_ARM_REG_SP)==STACK+STACK_SIZE-0x1000
            payload,regs,writes = fragment(status_context,after_status,0,get_param)
            assert regs[:3]==[message,key,8] and not writes
            _,regs,writes = fragment(payload,calls[3][0]+4,0,RET_TRAP)
            assert regs[0]==0 and not writes and emu.r32(receiver+off)==0xa5a5a5a5
            value_context,regs,writes = fragment(payload,calls[3][0]+4,parameter,get_u32)
            assert regs[0]==parameter and not writes
            for value in (0,7,0x89abcdef,0xffffffff):
                last,regs,writes = fragment(value_context,calls[4][0]+4,value,monitor)
                assert regs[0]==monitor_object and regs[2]==value
                assert len(writes)==1 and writes[0][1:]==(receiver+off,4,value) and emu.r32(receiver+off)==value
                write_pc = writes[0][0]
                _,regs,writes = fragment(last,calls[5][0]+4,0x5555,RET_TRAP)
                assert regs[0]==0 and not writes
                assert emu.uc.reg_read(UC_ARM_REG_SP)==STACK+STACK_SIZE-0x1000
            receipt.append(dict(entry=hex(entry),bytes=size,key=hex(key),field=hex(off),
                                store=hex(write_pc),payload_writes=4,unmodified_returns=4))
        else:
            helper = (0x8cb008,0x8e1098)[side]
            table = (0x13014ac,0x130295c)[side]
            diag = (0x1090,0x129a)[side]
            statuses = [emu.r32(table+16*i) for i in range(32)]
            assert len(set(statuses))==32 and 0xdead not in statuses
            for idx,status in enumerate([*statuses,0xdead]):
                boundary = helper+(0x32 if idx<32 else 0x4c)
                _,regs,writes = fragment(status_context,after_status,status,boundary)
                assert not writes
                if idx<32:
                    assert regs[:4]==[status,emu.r32(table+16*idx+4),emu.r32(table+16*idx+8),emu.r32(table+16*idx+12)]
                    sp = emu.uc.reg_read(UC_ARM_REG_SP)
                    assert emu.r32(sp+8)==diag
                else:
                    assert regs[2]==32 and regs[4]==status
            receipt.append(dict(entry=hex(entry),bytes=size,table=hex(table),rows=32,
                                diagnostic_call=hex(helper+0x32),unmatched=hex(helper+0x4c)))
    print(json.dumps(dict(tag=tag,state="DECOMPILED",evidence=["E8582"],receivers=receipt),separators=(",",":")))
```

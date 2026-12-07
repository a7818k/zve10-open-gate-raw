# E8583 — Group and item count requests and their reply IDs

Two local playback helpers both send a category 0x6000 request and then wait for a separate event. The group helper copies an unsigned count from reply parameter 0x1104. The item helper expects exactly one result and copies a word from the storage it supplied in the request. Using the group reply ID for the item query fails its identity check before any count is copied.

Two O9R tags and four O9R imports advance from LOCATED to DECOMPILED for their caller-side contracts. The 18 prior tag references resolve back to these two Thumb bodies. The four jump slots belong to libMWF.so according to the existing provider ledger. [Receipts](../libobj-map/O9R-content-count-requests.jsonl) · [Tag references](2742-libmpr-libobj-tag-string-xrefs.md) · [Provider attribution](2741-libmpr-libobj-import-providers.md)

## Request and return ABI

| Operation | Group count | Item count |
| --- | --- | --- |
| Indexed interval | [0x00967570, 0x009677a0) | [0x009677a0, 0x00967b48) |
| Entry registers | r0 receiver, r1 selector, r2 result-word pointer | r0 receiver, r1 selector, r2 secondary selector, r3 result-word pointer |
| Request category, message ID | 0x6000, 0x81002 at 0x00967598 | 0x6000, 0x81037 at 0x009677ec |
| Expected reply category, message ID | 0x6000, 0xc1002 at 0x009676ba–0x009676c4 | 0x6000, 0xc1037 at 0x009679a2–0x009679ac |
| Final count write | 32 bits to the supplied pointer at 0x009676ee | 32 bits to the supplied pointer at 0x00967a40 |

The group request adds unsigned key 0x1102 from the selector and unsigned key 0x1103 with value 1. Boolean key 0x1002 is true. The add calls are at 0x009675b2, 0x009675d4 and 0x009675f6. The item request adds seven keys. At 0x009677ce and 0x009677d4 it lays out the secondary selector and a zero word for an eight-byte struct. Before constructing the outgoing message it initializes a separate three-word result area to zero at 0x009677e6–0x009677ea.

| Item request key | Value passed to parameter construction | Add call |
| --- | --- | --- |
| 0x1102 | Unsigned primary selector | 0x00967806 |
| 0x1103 | Copy of the eight-byte struct | 0x00967826 |
| 0x1104 | Unsigned 0x123 | 0x00967848 |
| 0x1105 | Unsigned 1 | 0x0096786a |
| 0x1106 | Pointer to the three-word result area at r7+0x24 | 0x0096788e |
| 0x1107 | Unsigned 0 | 0x009678b0 |
| 0x1002 | Boolean true | 0x009678d2 |

## Four imported services

For SendAndRecv, the receiver is the word at object+8. The caller passes a pointer to a pair of request and temporary-reply pointers in r1, byte count 8 in r2, zero in r3 and zero as the first stack argument. Calls occur at 0x00967624 and 0x00967900. On a zero status the caller continues to a separate event wait. On a nonzero status the group case supplies operation 0xf8 and the item case supplies 0x121 to their status translator at 0x00945290. The site identifiers are 0x7db and 0x85f. The ultimate translated error value is unknown.

The WaitEvent call takes the word at object+0x14 with r1 equal to 0xffffffff. The following RecvEvent calls at 0x00967672 and 0x00967954 take the word at object+0x10 in r0 and the address of the prepared event in r1. The two helpers use the same operation codes for receive failures, now with sites 0x7ee and 0x872. Zero, 1 and 0x8002 were applied independently to each send and receive continuation. All twelve chose the expected branch and all eight nonzero cases preserved the supplied status through the translator boundary.

GetCategoryId and GetMessageId receive the same event pointer. The first result is retained in r5 through the second call. The group helper calls the getters at 0x009676ae and 0x009676b6, the item helper at 0x00967994 and 0x0096799e. Each checks both identifiers before reading the payload. Twelve combinations, including the other query’s exact reply ID, reached the expected first parameter lookup or diagnostic boundary.

## Count payloads and remaining dependencies

On a matching group reply the code looks up unsigned parameter 0x1104, type 8. At 0x009676da it requires a nonnull parameter, then calls the unsigned getter at 0x009676ea. It stores that value and places zero in r5 for cleanup. A wrong identity or missing result takes the diagnostic path and prepares 0x6001 in r5 at 0x009676f4.

The item helper first requires key 0x1001, type 7, with signed status zero. It then retrieves key 0x1102, type 8. The result at 0x00967a10 must equal 1 before the untyped presence check for key 0x1103 at 0x00967a2a. A null result reaches a diagnostic at 0x00967a38, whose fallthrough rejoins the same copy block. The count itself is the word at r7+0x2c, the third word of the original result area. Input lengths 0, 1, 2 and 7 were tested. Only length 1 reached the 0x1103 lookup. Both count-store fragments were tested with five supplied words, including 7 and 0x89abcdef. Each wrote exactly one complete word to the requested destination and prepared zero for cleanup.

The normal return instructions move r5 into r0 at 0x00967720 or 0x00967a84. Actual event delivery, the writer of the item result area, diagnostics and destructor completion are outside these fragments. No messages were sent to a device. The previously documented query-completion receivers store results in their own fields. A path connecting these request helpers to those receivers or to a gallery callback is still open. [Query-completion receivers](8582-libobj-playback-query-replies.md)

## Reproduction

Measured on 2026-12-02 from upstream commit `2ed054042736695f1dce2ded0bd6491611523475` with CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Both input hash checks passed. The index reported 1,919 imports and left the tracked map clean. The verifier checks the prior literal-reference pairs, original PLT identities, function intervals, paired message pointers, transport status cases and count writes. Fixture results are supplied at independent instruction boundaries. No full call crossed the external services.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/content-count.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(r.get("tag") or r["symbol"] for r in map(json.loads,open("docs/libobj-map/O9R-content-count-requests.jsonl"))))' > "$OUT/subjects"
while read -r subject; do python -m tools.research.knowledge_map query "$subject"; done < "$OUT/subjects"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8583-libobj-content-count-requests.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O9R-content-count-requests.jsonl
```

```python
import json
import os
import sqlite3
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, REGS, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
refs = {r["tag"]:r for s in Path("docs/libobj-map/tag-xrefs.jsonl").read_text().splitlines()
        if (r:=json.loads(s)).get("record")=="tag"}
slots = {r["sym"]:r for s in Path("docs/libobj-map/plt-slot-providers.jsonl").read_text().splitlines()
         if (r:=json.loads(s)).get("defined") is False}
imports = {0x101794:"_ZN3MWF12EventWrapper11SendAndRecvEPviS1_i",
           0x101fc0:"_ZN3MWF13EventReceiver9RecvEventEPNS_6ObjMsgE",
           0x101c40:"_ZNK3MWF6ObjMsg13GetCategoryIdEv",0x102690:"_ZNK3MWF6ObjMsg12GetMessageIdEv"}
callsites = {x:[] for x in imports}
for plt,name in imports.items():
    assert image.plt[plt]["name"]==name and name not in image.byname
    assert slots[name]["prov"]=="libMWF.so" and int(slots[name]["r_offset"],16)==image.plt[plt]["got"]

emu = Emu(image)
emu.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ|UC_PROT_EXEC)
pristine = emu.uc.context_save()
receiver = emu.alloc(0x20,"query receiver")
out = emu.alloc(4,"count")
send, recv, waiter = [emu.alloc(16,n) for n in ("request service","reply service","waiter")]
emu.w32(receiver+8,send)
emu.w32(receiver+0x10,recv)
emu.w32(receiver+0x14,waiter)
emu.w32(receiver+0x18,emu.alloc(8,"info monitor"))
emu.w32(receiver+0x1c,emu.alloc(8,"warning monitor"))
frame = STACK+0x10000

def segment(start,end,registers=None):
    emu.uc.context_restore(pristine)
    emu.uc.reg_write(UC_ARM_REG_SP,frame-8)
    for i,value in {4:receiver,7:frame,**(registers or {})}.items():
        emu.uc.reg_write(REGS[i],value)
    emu.writes,emu.stop,emu.trace,emu.count = [],None,[],0
    emu.uc.emu_start(start|1,end,count=90)
    pc = emu.uc.reg_read(UC_ARM_REG_PC)
    assert pc==end and (emu.stop is None or emu.stop[:2]==("plt",end)), (hex(start),hex(end),hex(pc),emu.stop)
    assert emu.count<90
    return emu._regs()

def local_writes():
    return [(pc,addr,n,value) for pc,addr,n,value in emu.writes if addr<STACK or addr>=STACK+STACK_SIZE]

for item in (False,True):
    tag = "GetContentCountInItem" if item else "GetContentCountInGroup"
    entry,end = (0x9677a0,0x967b48) if item else (0x967570,0x9677a0)
    assert db.execute("select max(vaddr),(select min(vaddr) from functions where vaddr>?) from functions where vaddr<=?",(entry,entry)).fetchone()==(entry,end)
    used = refs[tag]["code_refs"]
    for add,kind,load,_,address,owner,*_ in used:
        assert kind=="thumb_ldr_add_pc" and int(owner,16)==entry
        ld, = image.md.disasm(image.read(int(load,16),4),int(load,16),count=1)
        at, = image.md.disasm(image.read(int(add,16),4),int(add,16),count=1)
        assert ld.mnemonic.startswith("ldr") and "[pc, #" in ld.op_str
        assert at.mnemonic=="add" and at.op_str==ld.op_str.split(",")[0]+", pc"
        lit=((ld.address+4)&~3)+int(ld.op_str.split("#")[1][:-1],0)
        assert (image.word(lit)+at.address+4)&0xffffffff==int(address,16)
    msg = 0x81037 if item else 0x81002
    reply_id = 0xc1037 if item else 0xc1002
    request = frame+(0x78 if item else 0x30)
    pair = frame+(0x38 if item else 8)
    temp_reply = frame+(0x40 if item else 0x10)
    event = frame+(0x30 if item else 0)
    ctor = segment(0x9677dc if item else 0x96758e,0xfff98,{6:0})
    assert ctor[:3]==[request,0x6000,msg]
    # Check every AddParam call, its key, and the original parameter object's stack address.
    fields = ((0x9677fa,0x1102,0x70),(0x96781c,0x1103,4),(0x96783c,0x1104,0x68),
              (0x96785e,0x1105,0x60),(0x967882,0x1106,0x58),(0x9678a4,0x1107,0x50),
              (0x9678c6,0x1002,0x48)) if item else ((0x9675a6,0x1102,0x28),(0x9675c8,0x1103,0x20),(0x9675ea,0x1002,0x18))
    for start,key,offset in fields:
        assert segment(start,0x101d60)[:3]==[request,key,frame+offset]
    args = segment(0x9678ec if item else 0x967610,0x101794,{5:temp_reply,6:0})
    assert args[:4]==[send,pair,8,0] and emu.r32(pair)==request and emu.r32(pair+4)==temp_reply
    assert (frame-8,4,0) in [(a,n,v) for _,a,n,v in emu.writes]
    assert segment(0x967944 if item else 0x967664,0xfec28)[:2]==[waiter,0xffffffff]
    assert segment(0x96794e if item else 0x96766e,0x101fc0)[:2]==[recv,event]
    for pc,start in ((0x101794,0x967900 if item else 0x967624),(0x101fc0,0x967954 if item else 0x967672),
                     (0x101c40,0x967994 if item else 0x9676ae),(0x102690,0x96799e if item else 0x9676b6)):
        ins, = image.md.disasm(image.read(start,4),start,count=1)
        assert (ins.mnemonic,ins.op_str)==("blx",f"#{pc:#x}")
        callsites[pc].append(hex(start))
    for after,diagnostic,site in (((0x967904,0x967914,0x85f),(0x967958,0x967968,0x872)) if item
                                  else ((0x967628,0x967638,0x7db),(0x967676,0x967686,0x7ee))):
        for status in (0,1,0x8002):
            destination = 0x9769d4 if status else 0x976990
            regs=segment(after,destination,{0:status})
            assert regs[5]==status and regs[2]==1
            if status:
                args=segment(diagnostic,0x945290,{5:status})
                assert args[:2]==[0x121 if item else 0xf8,status] and emu.r32(frame-8)==site
    assert segment(0x967990 if item else 0x9676ac,0x101c40)[0]==event
    for cat in (0x6000,0x6001):
        regs=segment(0x967998 if item else 0x9676b2,0x102690,{0:cat})
        assert regs[0]==event and regs[5]==cat
        for mid in (reply_id,reply_id+1,0xc1002 if item else 0xc1037):
            good = cat==0x6000 and mid==reply_id
            regs=segment(0x9679a2 if item else 0x9676ba,0x1000f0 if good else 0x9769d4,{0:mid,5:cat})
            if good: assert regs[:3]==[event,0x1001 if item else 0x1104,7 if item else 8]
            else: assert regs[0]==emu.r32(receiver+0x1c) and regs[2]==1
    if item:
        assert segment(0x9679de,0x1000f0,{0:0})[:3]==[event,0x1102,8]
        assert segment(0x9679de,0x976990,{0:1})[2]==1
        for n in (0,1,2,7):
            regs=segment(0x967a10,0x1028b8 if n==1 else 0x1036dc,{0:n})
            if n==1: assert regs[:2]==[event,0x1103]
            else: assert regs[2]==n
        # The null-word diagnostic returns to the same copy block; its own return is open.
        assert segment(0x967a2e,0x9769d4,{0:0})[2]==1
        assert segment(0x967a2e,0x967a3c,{0:out})[0]==out
    for value in (0,1,7,0x10203,0x89abcdef):
        emu.w32(out,0xa5a5a5a5)
        emu.w32(frame+0x2c,value)
        regs=segment(0x967a3c if item else 0x9676ee,0x967a52 if item else 0x9676f8,{0:value,6:out,8:out})
        assert regs[5]==0 and emu.r32(out)==value
        assert local_writes()==[(0x967a40 if item else 0x9676ee,out,4,value)]
    print(json.dumps(dict(tag=tag,state="DECOMPILED",evidence=["E8583"],entry=hex(entry),end=hex(end),references=len(used),
                          request=hex(msg),reply=hex(reply_id),keys=[hex(x[1]) for x in fields],
                          transport_status_cases=6,reply_id_cases=6,verified_count_writes=5),separators=(",",":")))
for plt,name in imports.items():
    print(json.dumps(dict(symbol=name,state="DECOMPILED",evidence=["E8583"],plt=hex(plt),provider="libMWF.so",
                          calls=callsites[plt]),separators=(",",":")))
```

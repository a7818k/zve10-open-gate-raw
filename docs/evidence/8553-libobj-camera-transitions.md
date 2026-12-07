# E8553 — How ModelCamera applies a filtered event

On the ILCE-6400 v2.00, a ModelCamera event handler can request a new state, an action, both, or neither. The caller passes addresses of two words inside the model. The dispatcher compares the requested state with the current state, runs exit and action callbacks in separate phases, then installs the requested state before the entry callback. For event 0x11004005, current states 0 and 3 request state 1. State 6 requests state 5 and action 1. These are internal ModelCamera states. Assigning them shooting-mode names would require evidence linking the two enumerations.

This closes the transition-handler boundary in E8509 for the cases below. E8506 traced the manager's matching mode event to record delivery at 0x008411a4. E8552 traced the separate M_MEDIA readiness queries. Together they support moving the bounded O2A `model-camera-state` ABI from LOCATED to DECOMPILED. The one additional export is the ModelCamera factory, also LOCATED to DECOMPILED. [Earlier ABI assessment](8509-libobj-o2a-model-camera.md) · [Media readiness paths](8552-libobj-model-media-status.md) · [Two item receipts](../libobj-map/O2A-camera-transitions.jsonl)

## Factory and event delivery

ModelCameraToInstance is a 36-byte Thumb export beginning at 0x004d32e0. On entry r1 supplies the context pointer. The factory saves r1 at 0x004d32e8, passes 0x6434 bytes to operator new at 0x004d32ea, calls the constructor at 0x004d32f0 and stores the context word at allocation+0x20 at 0x004d32f4. It returns the allocation in r0. The separate exception path calls operator delete at 0x004d32fc and __cxa_end_cleanup at 0x004d3300. The constructor calls its base at 0x004d3104. At 0x004d3118 and 0x004d311a it installs address points 0x01341af0 and 0x01341b44 at offsets 0 and 0x24. The primary table's relocated RTTI identifies ModelCamera. The existing E2749 row stopped inside the linked allocator on all four attempts. The new tests verify the allocation request and independently verify the concrete table stores and factory success suffix. Construction through allocation remains open. [Earlier linked receipt](../libobj-map/linked-functions.jsonl)

Record delivery takes a record in r0 and an Event pointer in r1. It reads the receiver word at record+0x1c at 0x008411a4. A null receiver returns −1. A present receiver is passed to 0x00843014. This writes the event pointer at model+0x14, sets the 32-bit phase at +8 to 1 and runs the dispatcher. On normal completion it calls the cleanup slot at 0x0084302a, clears the event pointer at 0x0084302e and returns to record delivery, which reports zero.

Phase 1 initializes the 32-bit requested state at +0x0c to −10 and the 32-bit action at +0x10 to −1. At 0x00842f9a it calls the model's slot +8 with r0=model, r1=model+0x0c and r2=model+0x10. The shared method at 0x003fe78c runs the event filter first. The Model base constructor requests registration of key 0x11004000 at 0x003fe5be/0x003fe5c0. The registration helper accepts keys aligned to 0x1000 and inserts them into the set at model+0x28. Its empty-set insertion reached operator new(20). The lookup at 0x003cad00 tries the event ID masked with 0xfffff000, 0xff000000 and 0xffffffff, in that order. A set containing the registration key admits 0x11004005 and rejects 0x11005005. Three rejected deliveries returned through the dispatcher and cleanup with the input state intact, phase 14, both output sentinels and a cleared event pointer.

## Transition selection

For an admitted event, 0x003fe7ac calls the ModelCamera slot +0x40 with the same three arguments. Its Thumb entry is 0x004a52ec. The next indexed function begins at 0x004a7260. The helper called at 0x004a52f8 reads Event::getId from the word at event+4, looks for an alias in the ordered map at model+0x40, and uses the original ID on a miss. At 0x003fe06e it compares the high 20 bits with 0x12000000 plus the model ID shifted left 12. On equality 0x003fe072 removes that prefix. The model ID is the word at model+0x18. The switch reads the current state at model+4 through 0x0037d5b4. Its seven-way table at 0x004a5314 covers states 0 through 6. Larger unsigned values branch to the common return at 0x004a724e.

| Current state | Event at selector | Requested state | Action | Output stores |
| --- | --- | --- | --- | --- |
| 0 or 3 | 0x11004005 | 1 | Preserved | 0x004a533a or 0x004a6588 |
| 6 | 0x11004005 | 5 | 1 | 0x004a7218, 0x004a721c |
| 1 | 0x11004007 | 3 | Preserved | 0x004a5350 |
| 1 | Local 2 | 5 | 1 | 0x004a5358, 0x004a535c |
| 3 | Local 3 | 4 | 4 | 0x004a6590, 0x004a6592 |
| 6 | 0x310085cd | Preserved | 0x60 | 0x004a724c |

The verifier checks both words and compares the fixture bytes covering the model, event and maps before and after each of 48 original selector returns. It includes states 0–7 against the five global inputs, a different model prefix, and three explicitly constructed alias cases. The aliases and model ID 1 test the translator. Runtime alias registration for these examples remains unknown.

## From selection to state change

In four admitted record deliveries, the stock selector returned into the shared method. The method delivered the old state and both output words to the in-image blogEventSequence at 0x003fe7d0. Its first external dependency was memset at 0x000ffdbc with a stack destination, fill zero and length 18. All four stopped there. The shared continuation at 0x003fe6dc sets the byte at model+0x65 when either output differs from its sentinel (store at 0x003fe716). Separate fixtures verified the changed-state, action-only and unchanged cases. The dispatcher uses the following phases, verified at the original call sites and in independent continuation fixtures.

| Phase | Stock behavior |
| --- | --- |
| 1, after the selector wrapper | At 0x00842f9c..0x00842fb4, a changed next state selects phase 2, the same state selects phase 3, and −10 selects phase 4. |
| 2 or 3, then 6 | Both first select phase 6. The exit callback runs through slot +4 at 0x00842fbe while +4 on the object still holds the old state. Its return selects phase 7. |
| 7 | A pending action is passed in r1 through slot +0x14 at 0x00842fd0. For old state 6 and action 1 the original ModelCamera action table reaches 0x004a72a4 before the state store. Its formatting path stops at snprintf, 0x00103710, with a 32-byte destination capacity. A missing action goes directly to phase 9. |
| 9 | The write at 0x00842fd8 copies the requested state from +0x0c to +4 before invoking the entry callback at 0x00842fde. Three fixtures verified old/new pairs 0→1, 3→1 and 6→5. For entry into state 1, the callback reached memcpy at 0x00102598 with length 6. Entry into state 5 reached ModelManager::checkStatus(17) at 0x001014c8. That fixture has no manager context, so the call is the boundary. If the callback returns, the dispatcher selects phase 10, then 14. |
| 4 | A pending action can run at 0x00842ff0 with no state store. An absent action selects phase 14. |

The admitted delivery, its continuation after logging, and the callback phases are separate experiments. No run bypassed a missing import or supplied a callback reply. End-to-end completion for an admitted transition, the other camera event cases, actual device timing and any effect on a physical shooting mode remain open.

## Reproduction

2026-12-02. Upstream base `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Both input hashes matched. The fresh index reported 10 ABI items, 1,853 exports, 1,919 imports, 1,548 tags and 60,213 functions. The tracked-map status was empty after indexing. The lookup begins with the L3 userspace area and the linked E8506–E8509 and E8552 records. An initial empty-filter witness expected the ARM allocator stub at 0x000fd974. The original Thumb tail call reaches its interworking veneer at 0x000fd970 first. Both resolve to the same allocation jump slot. The final verifier stops at the actual entry in each case.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/camera-transition.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
for k in ModelCameraToInstance model-camera-state 0x004a52ec 0x00842f48 0x00843014 0x00842fd6 0x00847fa0 0x004e6224 0x003cad00 E8509 E8552; do
  python -m tools.research.knowledge_map query "$k"
done
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8553-libobj-camera-transitions.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O2A-camera-transitions.jsonl
```

The two JSONL records reproduce from the selected ELF. All instruction addresses use load base zero. Thumb addresses in the prose clear the mode bit. The harness resolves three jump slots to definitions in this ELF, stops on any other PLT fetch and uses independent bounded entries for the continuations. It calls no host service on behalf of firmware.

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
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_SP,
    UC_ARM_REG_LR, UC_ARM_REG_PC)

ig = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
name = "ModelCameraToInstance"
assert db.execute("select vaddr,size,domain from exports where symbol=?", (name,)).fetchone() == (0x4d32e0,36,"O2A")
assert ig.byname[name][:2] == (0x4d32e1,36)
assert db.execute("select min(vaddr) from functions where vaddr>?", (0x4a52ec,)).fetchone()[0] == 0x4a7260
assert ig.word(0x3fe620) == 0x11004000 and ig.word(0x3cb838) == 0xfffff000
phase_table = [0x842f5a + 2 * x for x in ig.read(0x842f5a,16)]
assert [phase_table[p-1] for p in (1,2,3,4,6,7,9,10)] == [
    0x842f84,0x842fb6,0x842fb6,0x842fe4,0x842fba,0x842fc4,0x842fd6,0x842ff8]
size, data, _ = ig.mapped()
u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
u.mem_map(0,size,UC_PROT_READ | UC_PROT_EXEC)
u.mem_write(0,data)
camera, event, record = 0x20000000, 0x20008000, 0x20008100
admitted, alias, results = 0x20008200, 0x20008300, 0x20008400
ret, top = 0x22000000, 0x23010000
u.mem_map(camera,0x9000,UC_PROT_READ | UC_PROT_WRITE)
u.mem_map(ret,4096,UC_PROT_READ | UC_PROT_EXEC)
u.mem_map(top-0x10000,0x10000,UC_PROT_READ | UC_PROT_WRITE)
def put(addr,*values):
    u.mem_write(addr,struct.pack("<"+"I"*len(values),*values))
def word(addr):
    return int.from_bytes(u.mem_read(addr,4),"little")
def at(pc,mnemonic,operands):
    ins = next(ig.md.disasm(ig.read(pc,4),pc,count=1))
    assert (ins.mnemonic,ins.op_str) == (mnemonic,operands), hex(pc)
vtable = 0x1341af0
class_name = name.removesuffix("ToInstance")
assert ig.cstr(word(word(vtable-4)+4)) == str(len(class_name))+class_name
assert [word(vtable+k) for k in (0,4,8,0x14,0x18,0x40,0x44)] == [
    0x3fde95,0x3fdee9,0x3fe78d,0x3fdd67,0x3fe6b5,0x4a52ed,0x4e6225]
at(0x4d3104,"bl","#0x3fe58c")
at(0x4d32f0,"bl","#0x4d30f8")
assert ig.plt[0xfef74]["name"] == "_ZdlPv" and ig.plt[0xfee50]["name"] == "__cxa_end_cleanup"
resolved = {0xfd2e8:"_ZNK5Event5getIdEv", 0xfe80c:"_ZN5Event7getDestEv",
            0x101dc0:"_Z17blogEventSequence15BlogViewOrModeli21BlogEventSequenceTypeiiiP5Event"}
allowed = set()
for pc,symbol in resolved.items():
    assert ig.plt[pc]["name"] == symbol
    put(ig.plt[pc]["got"],ig.byname[symbol][0])
    allowed.update(range(pc,pc+12,4))
plt, length = ig.secs[".plt"]
trace = []
stops = set()
def hook(em,pc,width,context):
    trace.append(pc)
    if pc == ret or pc in stops or (plt <= pc < plt+length and pc not in allowed):
        em.emu_stop()
u.hook_add(UC_HOOK_CODE,hook)
regs = (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
def run(pc,args,until=ret,site=None,saved=()):
    stops.clear()
    if site:
        stops.add(site)
    trace.clear()
    u.mem_write(top-0x10000,bytes(0x10000))
    for reg,value in zip(regs,args):
        u.reg_write(reg,value)
    for reg,value in saved:
        u.reg_write(reg,value)
    u.reg_write(UC_ARM_REG_LR,ret|1)
    u.reg_write(UC_ARM_REG_SP,top)
    u.emu_start(pc|1,0,count=6500)
    actual = u.reg_read(UC_ARM_REG_PC)
    assert actual == until, (hex(pc),hex(until),hex(actual),[hex(x) for x in trace[-8:]])
    if until == ret:
        assert u.reg_read(UC_ARM_REG_SP) == top
    return u.reg_read(UC_ARM_REG_R0)
def tree(base,node,key,value=0):
    header = base+4
    put(header,0,node,node or header,node or header,int(bool(node)))
    if node:
        put(node,1,header,0,0,key,value)
next_none, act_none = 0xfffffff6, 0xffffffff
global_event = 0x11004005
def fixture(state,eid):
    u.mem_write(camera,bytes(0x9000))
    put(camera,vtable,state,0,0,0,event,1,0xffffffff)
    put(record+0x1c,camera)
    put(event+4,eid)
    tree(camera+0x28,admitted,0x11004000)
    tree(camera+0x40,0,0)
    put(results,next_none,act_none)

# Factory entry and success suffix, with allocation and constructor boundaries separate.
fixture(0,0)
assert run(0x4d32e0,(0x88888888,record),0xfd974) == 0x6434
assert ig.plt[0xfd974]["name"] == "_Znwj" and u.reg_read(UC_ARM_REG_R5) == record
# Constructor after its base call, up to its first member constructor.
put(camera,0xdeadbeef)
put(camera+0x24,0xdeadbeef)
run(0x4d3108,(),0x4d311c,0x4d311c,[(UC_ARM_REG_R4,ig.word(0x4d32d8)),(UC_ARM_REG_R5,camera)])
assert word(camera) == vtable and word(camera+0x24) == vtable+0x54
# Start before store with the saved registers and the caller's four stack words.
put(top-16,0,0,0,ret|1)
u.reg_write(UC_ARM_REG_SP,top-16)
u.reg_write(UC_ARM_REG_R4,camera)
u.reg_write(UC_ARM_REG_R5,record)
stops.clear()
u.emu_start(0x4d32f5,0,count=8)
assert u.reg_read(UC_ARM_REG_PC)==ret and u.reg_read(UC_ARM_REG_SP)==top
assert word(camera+0x20)==record and u.reg_read(UC_ARM_REG_R0)==camera
print(json.dumps(dict(item=name,grade="DECOMPILED",entry="0x004d32e0",allocation_size=0x6434,
    allocation_stop="0x000fd974",primary_vtable="0x01341af0",context_offset=32),separators=(",",":")))

# Verify the Model base registration key with the original insert path and an empty tree.
fixture(0,0)
tree(camera+0x28,0,0)
run(0x3fe5bc,(),0xfd970,saved=[(UC_ARM_REG_R6,camera+0x24)])
assert ig.plt[0xfd970]['name'] == '_Znwj'
assert 0x3cb828 in trace and 0x3cb6ec in trace and u.reg_read(UC_ARM_REG_R0)==20
# With the key present, check admission under all three lookup masks.
for eid,admit in ((global_event,1),(0x11004002,1),(0x11005005,0),(0x12001002,0)):
    fixture(0,eid)
    assert run(0x3fdd40,(camera,)) == admit

def selector(state,eid,want,remap=None):
    fixture(state,eid)
    if remap is not None:
        tree(camera+0x40,alias,eid,remap)
    before = bytes(u.mem_read(camera,0x8400))
    run(0x4a52ec,(camera,results,results+4))
    assert (word(results),word(results+4)) == want
    assert u.mem_read(camera,0x8400) == before

count = 0
for state in range(8):
    for eid in (0x11004002,0x11004003,global_event,0x11004006,0xffffffff):
        want = (next_none,act_none)
        if eid == global_event and state in (0,3):
            want = (1,act_none)
        if eid == global_event and state == 6:
            want = (5,1)
        selector(state,eid,want)
        count += 1
for state,eid,want,remap in [
    (1,0x11004007,(3,act_none),None),(1,0x12001002,(5,1),None),
    (3,0x12001003,(4,4),None),(1,0x12002002,(next_none,act_none),None),
    (0,0x11004002,(1,act_none),global_event),(6,0x11004002,(5,1),global_event),
    (1,0x11004002,(5,1),0x12001002),(6,0x310085cd,(next_none,0x60),None)]:
    selector(state,eid,want,remap)
    count += 1

# Start at the record delivery entry. Filtered events run through stock cleanup.
delivery = 0x8411a4
for state in (0,3,6):
    fixture(state,0x11005005)
    assert run(delivery,(record,event)) == 0
    assert [word(camera+k) for k in (4,8,12,16,20)] == [state,14,next_none,act_none,0]
    assert 0x3fe78c in trace and 0x4a52ec not in trace and 0x3fe6b4 in trace
fixture(3,global_event)
put(record+0x1c,0)
assert run(delivery,(record,event)) == 0xffffffff and 0x843014 not in trace

# Admitted delivery reaches the logger with actual results and stops at memset.
for state,nxt,action in ((0,1,act_none),(3,1,act_none),(6,5,1),(4,next_none,act_none)):
    fixture(state,global_event)
    run(delivery,(record,event),0xffdbc)
    assert ig.plt[0xffdbc]["name"]=="memset"
    assert (u.reg_read(UC_ARM_REG_R1),u.reg_read(UC_ARM_REG_R2))==(0,18)
    assert [word(camera+k) for k in (4,8,12,16,20)] == [state,1,nxt,action,event]
    assert all(pc in trace for pc in (0x842f98,0x3fe7ac,0x4a52ec,0x3fe7d0,0x847fa0))

# Separate continuation fixtures use the measured result fields. They never resume a logger stop.
def stage(state,phase,nxt,action):
    fixture(state,global_event)
    put(camera+8,phase,nxt,action)
for nxt,action in ((1,act_none),(5,1),(next_none,act_none),(next_none,0x60)):
    stage(6,1,nxt,action)
    run(0x3fe6dc,(camera,camera+12,camera+16))
    assert u.mem_read(camera+0x65,1) == bytes([int((nxt,action)!=(next_none,act_none))])
for old,nxt,phase in ((0,1,2),(1,1,3),(6,next_none,4)):
    stage(old,1,nxt,act_none)
    # This suffix restores r4,r7,pc and discards saved r3 from its push.
    sp = top-16
    put(sp,0,0,0,ret|1)
    u.reg_write(UC_ARM_REG_SP,sp)
    u.reg_write(UC_ARM_REG_R4,camera)
    stops.clear()
    u.emu_start(0x842f9d,0,count=24)
    assert u.reg_read(UC_ARM_REG_PC)==ret and word(camera+8)==phase and word(camera+4)==old
stage(6,4,next_none,act_none)
run(0x842f48,(camera,))
assert word(camera+4)==6 and word(camera+8)==14
stage(6,4,next_none,0x60)
run(0x842f48,(camera,),0x4e6224,0x4e6224)
assert u.reg_read(UC_ARM_REG_R1)==0x60 and word(camera+4)==6
for old,nxt,action in ((0,1,act_none),(3,1,act_none),(6,5,1)):
    stage(old,2,nxt,action)
    for phase in (6,7):
        run(0x842f48,(camera,))
        assert word(camera+8)==phase and word(camera+4)==old
    if action!=act_none:
        run(0x842f48,(camera,),0x4a72a4,0x4a72a4)
        assert u.reg_read(UC_ARM_REG_R1)==action and word(camera+4)==old
    else:
        run(0x842f48,(camera,))
        assert word(camera+8)==9
    stage(old,9,nxt,action)
    run(0x842f48,(camera,),0x492788,0x492788)
    assert word(camera+4)==nxt and word(camera+8)==9 and 0x842fd8 in trace
for old,phase,nxt,action,stop,dependency in (
    (0,9,1,act_none,0x102598,"memcpy"),
    (6,9,5,1,0x1014c8,"_ZN12ModelManager11checkStatusEi"),
    (6,7,5,1,0x103710,"snprintf")):
    stage(old,phase,nxt,action)
    run(0x842f48,(camera,),stop)
    assert ig.plt[stop]["name"]==dependency
    assert word(camera+4)==(nxt if phase==9 else old)
    if stop==0x1014c8:
        assert (u.reg_read(UC_ARM_REG_R0),u.reg_read(UC_ARM_REG_R1))==(0,17)
    if stop==0x102598:
        assert u.reg_read(UC_ARM_REG_R2)==6
    if stop==0x103710:
        assert u.reg_read(UC_ARM_REG_R1)==32 and 0x4a72a4 in trace
print(json.dumps(dict(item="model-camera-state",grade="DECOMPILED",delivery="0x008411a4",
    selector="0x004a52ec",selector_returns=count,admitted_logger_stops=4,
    rejected_delivery_returns=3,missing_receiver_returns=1,state_store="0x00842fd8",
    state_store_witnesses=3,action_1_boundary="0x004a72a4",logger_stop="0x000ffdbc"),separators=(",",":")))
```

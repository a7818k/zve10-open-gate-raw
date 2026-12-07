# E1928 — Nine scalar photographic settings writers

The firmware is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The initial and independently re-extracted packages produced image files with this same length and SHA. E0774 identified the setting callbacks. E0779 assigns each exact canonical address a 20-byte S9R denominator row and DECOMPILED function maturity. The command rows have their own independent grades.

| Exact function | Local setting ID | Stock diagnostic field name | Aligned state word |
| --- | --- | --- | --- |
| `0x63bdac98` | `0x40d7` | `set_hybrid_af_mode` | `0x644081b4` |
| `0x63bdacac` | `0x40d8` | `set_focal_plane_phase_detection` | `0x644081b8` |
| `0x63bdacc0` | `0x40d9` | `set_af_range_limit` | `0x644081bc` |
| `0x63bdacf8` | `0x40df` | `LongFlashMode` | `0x644080c0` |
| `0x63bdad0c` | `0x40e2` | `HyperGainMode` | `0x64407ef4` |
| `0x63bdad20` | `0x40e3` | `SilentShutterMode` | `0x64407ef8` |
| `0x63bdae1c` | `0x40fb` | `en_s1_steady_shot_mode` | `0x644083a8` |
| `0x63bdae30` | `0x40fc` | `ring_zoom_direction` | `0x644081f0` |
| `0x63bdaf8c` | `0x4110` | `ring_focus_direction` | `0x644081f4` |

Each exact original Thumb body executes six instructions across 14 bytes, including the return. It loads the word from the literal at entry+16, reads the unsigned byte at [incoming r0+8], sets return r0 to one, adds PC to the literal to resolve `0x64407c40`, writes the zero-extended byte to its own aligned u32 destination and returns with `BX LR`. The remaining bytes of the 20-byte index row include the alignment gap and the PC-relative literal. The only state write is the whole destination word, including its upper three bytes. There is no stack access. LR, SP and r4–r11 are preserved. The stock labels identify the software slots. No meaning is inferred for individual enumeration values.

The pointer must address a payload with its byte at +8 readable and disjoint from the writable setting word. Four independent source address alignments cover all residues modulo four. At each alignment the replay uses every possible input byte, for 1,024 calls per entry and 9,216 calls per extraction. Exact PCs, the two permitted reads and the single permitted store are matched against the offline contract. Two complementary nonzero state patterns make partial writes observable. The full private state region and source with surrounding bytes are compared after each call. Original instructions run RX with separately mapped NX source and state, a prepared return address and an unmapped stack.

The nine exact functions support DECOMPILED-to-SPEC_READY upgrades for the bounded local field copies. This changes no command or tag grade. E1924 covers six other entries, which are disjoint from this group. The setting dispatch, checker, logging, enumeration interpretation and physical behavior remain outside the replay. Membership checks the original pointer roles, exact corrected SQLite rows, deterministic S9R ownership, prior ledger grades, instruction counts and body hashes on main `5da49185`. The open #353, #355 and #356 proposals do not cover these nine addresses.

Run from the checkout with Python, Capstone 5.0.7 and Unicorn 2.1.4. Save the two Python blocks together. Set `PACKET` to that directory, `ORIL_IMAGE` and `ORIL_REEXTRACTED_IMAGE` to the two local images, and `AVCAM_INDEX` to the identity-matched SQLite index with xrefs.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl
```

Both complete receipts have SHA-256 `31d5d269beaa11e0a9e4da7680fed947ea2f5929616aa4094e980f007f86ff97`.

### verify.py

```python
"""Verify nine stock one-byte photographic state writers in isolation."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn import arm_const as arm

BASE=0x635c6000
IMAGE_SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CODE=0x63bda000
CONTEXT=0x64407c40
STATE=0x64407000
SRC,RET,SP=0x12000000,0x12100000,0x12200800

@dataclass(frozen=True)
class Row:
    command: int
    entry: int
    dest: int
    format: int
    name: int
    field: str
    checker: str

ROWS=(
    Row(0x40d7,0x63bdac98,0x644081b4,0x63f817a2,0x63f85925,"set_hybrid_af_mode","CheckSetHybridAFMode"),
    Row(0x40d8,0x63bdacac,0x644081b8,0x63f817e1,0x63f858a7,"set_focal_plane_phase_detection","CheckSetFocalPlanePhaseDetection"),
    Row(0x40d9,0x63bdacc0,0x644081bc,0x63f8182d,0x63f86029,"set_af_range_limit","CheckSetAFRangeLimit"),
    Row(0x40df,0x63bdacf8,0x644080c0,0x63f81af5,0x63f85ba6,"LongFlashMode","CheckSetGainUpLongFlashMode"),
    Row(0x40e2,0x63bdad0c,0x64407ef4,0x63f81c37,0x63f857c6,"HyperGainMode","CheckSetHyperGainMode"),
    Row(0x40e3,0x63bdad20,0x64407ef8,0x63f81c71,0x63f85a6e,"SilentShutterMode","CheckSetSilentShutterMode"),
    Row(0x40fb,0x63bdae1c,0x644083a8,0x63f8258c,0x63f85976,"en_s1_steady_shot_mode","CheckSetS1SteadyShotMode"),
    Row(0x40fc,0x63bdae30,0x644081f0,0x63f825cf,0x63f86722,"ring_zoom_direction","CheckSetRingZoomDirection"),
    Row(0x4110,0x63bdaf8c,0x644081f4,0x63f82b2a,0x63f85dce,"ring_focus_direction","CheckSetRingFocusDirection"),
)

def stock(image):
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA
    def original(address,n):
        return image[address-BASE:address-BASE+n]
    def string(address):
        return original(address,128).split(b'\0',1)[0].decode('ascii')
    disasm=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    out={}
    for row in ROWS:
        assert string(row.format)==f"FW: LiroSeq ParamCheckErr@%s[{row.field}] cur:%d req:%d"
        assert string(row.name)==row.checker
        ins=list(disasm.disasm(original(row.entry,14),row.entry))
        assert [(i.mnemonic,i.op_str) for i in ins]==[
            ('ldr','r3, [pc, #0xc]'),('ldrb','r2, [r0, #8]'),
            ('movs','r0, #1'),('add','r3, pc'),
            ('str.w',f'r2, [r3, #{row.dest-CONTEXT:#x}]'),('bx','lr')]
        assert [i.size for i in ins]==[2,2,2,2,4,2]
        literal=row.entry+16
        assert (unpack_from('<I',image,literal-BASE)[0]+ins[3].address+4)&0xffffffff==CONTEXT
        out[row.entry]=(tuple(i.address for i in ins),literal)
    return out

def main(image):
    static=stock(image)
    vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    vm.mem_map(CODE,4096,UC_PROT_READ|UC_PROT_EXEC)
    vm.mem_write(CODE,image[CODE-BASE:CODE-BASE+4096])
    vm.mem_map(STATE,8192,UC_PROT_READ|UC_PROT_WRITE)
    vm.mem_map(SRC,4096,UC_PROT_READ)
    vm.mem_map(RET,4096,UC_PROT_EXEC)
    pcs,mem=[],[]
    def code(machine,pc,size,_):
        pcs.append(pc)
    def memory(machine,kind,addr,n,value,_):
        pc=machine.reg_read(arm.UC_ARM_REG_PC)
        mem.append((pc,addr,n) if kind==UC_MEM_READ else (pc,addr,n,value&((1<<(8*n))-1)))
    vm.hook_add(UC_HOOK_CODE,code)
    vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory)
    saved=tuple(getattr(arm,f'UC_ARM_REG_R{i}') for i in range(4,12))
    for i,reg in enumerate(saved):
        vm.reg_write(reg,0x13572480+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    initial=vm.context_save()
    baseline=bytes((i*23+51)&255 for i in range(8192))
    other=bytes(x^255 for x in baseline)
    source_baseline=bytes((i*13+47)&255 for i in range(96))
    result=[]
    for row in ROWS:
        entry=row.entry
        trace,literal=static[entry]
        digest=sha256()
        for offset in range(4):
            source=SRC+32+offset
            for value in range(256):
                before=other if (offset^value)&1 else baseline
                state=bytearray(before)
                buf=bytearray(source_baseline)
                buf[source-SRC+8]=value
                vm.context_restore(initial)
                vm.reg_write(arm.UC_ARM_REG_R0,source)
                vm.mem_write(SRC,bytes(buf))
                vm.mem_write(STATE,before)
                pcs.clear()
                mem.clear()
                vm.emu_start(entry|1,RET,count=12)
                assert tuple(pcs)==trace
                assert mem==[(entry,literal,4),(entry+2,source+8,1),(entry+8,row.dest,4,value)]
                assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_R0)==1
                assert vm.reg_read(arm.UC_ARM_REG_LR)==RET|1 and vm.reg_read(arm.UC_ARM_REG_SP)==SP
                assert all(vm.reg_read(reg)==0x13572480+i for i,reg in enumerate(saved))
                pack_into('<I',state,row.dest-STATE,value)
                assert vm.mem_read(SRC,len(buf))==buf and vm.mem_read(STATE,len(state))==state
                digest.update(state)
        result.append(dict(entry=hex(entry),command=hex(row.command),field=row.field,checker=row.checker,
                           target=hex(row.dest),literal=hex(literal),runs=1024,output_sha256=digest.hexdigest()))
    print(json.dumps(dict(image_sha256=IMAGE_SHA,total=9216,routines=result),indent=2))

if __name__=='__main__':
    main(Path(sys.argv[1]).read_bytes())
```

### membership.py

```python
"""Confirm exact E0779 membership, raw stock pointer roles, and prior function grades."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from tools.research import avcam_shards
from verify import BASE, IMAGE_SHA, ROWS, stock

image=Path(sys.argv[1]).read_bytes()
stock(image)
db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
signals=avcam_shards._signals(db)
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
assert signals['meta']['image_sha256']==IMAGE_SHA and len(signals['functions'])==58144
ledger={int(row['va'],16):row for row in map(json.loads,Path(sys.argv[3]).read_text().splitlines())}
assert len(ledger)==392
result=[]
for routine in ROWS:
    va=routine.entry
    row=ledger[va]
    assert row['state']=='DECOMPILED' and row['shard']==owners.get(va,'9R')=='9R'
    assert row['roles']['handler']==[[routine.command,'E0774']]
    assert int(row['raw_pointers']['handler'][hex(routine.command)],16)==(va|1)
    assert db.execute('select size,region,origins from function where va=?',(va,)).fetchall()==[
        (20,'code','command-handler')]
    assert db.execute('select handler,handler_va from command where command_id=?',(routine.command,)).fetchall()==[
        (va|1,va)]
    assert sha256(image[va-BASE:va-BASE+14]).hexdigest()==row['body_sha256']
    assert row['return_sites']==[hex(va+12)] and row['body_instruction_count']==6
    assert row['library_log_edges']==[]
    result.append(dict(entry=hex(va),command=hex(routine.command),prior=row['state'],index_size=20,
                       body_sha256=row['body_sha256'],field=routine.field))
print(json.dumps(dict(image_sha256=IMAGE_SHA,denominator=58144,shard='9R',entries=result),indent=2))
```

# E2298 — The NORMAL media label in two original callers

The uppercase S9R tag covers one canonical string, `[NORMAL]/RESTART`. The prior S9R notes identified the selector, its three branches and both callers by disassembly. E1968 replayed the shared selector and promoted the separate S2A `RESTART` tag. The new evidence executes both stock caller windows with the selector in place and checks how the numeric value and returned name travel together into the argument frame. This supports DECOMPILED for the single S9R label. The formatter, the origin of the caller inputs and subsequent video behavior are outside the replay.

| Full unsigned 32-bit input | Stock selector return |
| --- | --- |
| 0 | `0x63f49592`, `[NORMAL]/RESTART` |
| 1 | `0x63f495a3`, `NORMAL/[RESTART]` |
| All other values | `0x63ea9778`, `undefined?` |

The leaf at `0x639d48e8` uses a full-word zero test and a compare against one. The native fixtures exercise all 256 byte values, values such as `0x100` and `0x101` with matching low bytes, and seeded 32-bit samples. The verifier checks the return address, literal reads, selected NUL-terminated stock string and preserved registers at every direct return.

| Caller window | Original selector call | Format address | Numeric input / returned pointer, from SP | Stop before formatter |
| --- | --- | --- | --- | --- |
| `0x63658b58` | `0x63658b5e` | `0x63eaadda` | `+0x18` / `+0x1c` | `0x63658b8c` |
| `0x639e0524` | `0x639e0528` | `0x63f4cbe1` | `+0x14` / `+0x18` | `0x639e054c` |

Each window begins with register operands supplied by the fixture and a fresh private stack. Both execute the stock call, leaf return and argument stores. The verifier compares every frame access, the complete stack page, the format pointer and the argument registers at the stopping instruction. Each extraction yielded 394 direct returns and 788 handoffs. The index identifies two distinct canonical tag addresses and both incoming calls. The selector has no separate exact-start function row. Evidence commit `3e12960f` advanced S2A `RESTART` and left the S9R shard byte-identical. Only uppercase S9R `NORMAL` receives credit here.

## Reproduction

Use two independently extracted ILCE-6400 v2.00 images, each 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the two scripts below in PACKET. From the repository root, run with Python assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the matching 58,144-function SQLite index.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf baf529da
python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf baf529da
```

The matching receipts have SHA-256 `3e8343ed8961502fd7295e1e355cf1f91fe9b9570221c9b37c12635b642050b3`. The native trace digest is `d189df63860814746baba12f89db7c3ad9033d8f59cf7099195aa06cf57a560d`.

### verify.py

```python
"""Replay the media label selector and two consumers of the returned name."""
from hashlib import sha256
from pathlib import Path
import json
import random
from struct import pack_into
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import UC_MEM_READ, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LEAF=0x639d48e8
NAMES=((0x63f49592,b"[NORMAL]/RESTART"),(0x63f495a3,b"NORMAL/[RESTART]"),(0x63ea9778,b"undefined?"))
FORMATS=((0x63eaadda,b"[%s]start_mode                  = 0x%02X(%s)"),
         (0x63f4cbe1,b" .start_mode                  = 0x%02X(%s)"))
A,B=0x63658b58,0x639e0524
A_END,B_END=0x63658b8c,0x639e054c
CODE=((LEAF,0x639d4902),(A,A_END),(B,B_END))
STACK,STOP=0x122000,0x125000
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16_674_456 and sha256(raw).hexdigest()==SHA
    for va,t in (*NAMES,*FORMATS):
        off=va-BASE
        assert raw[off:off+len(t)+1]==t+b"\0"
    return raw


class Replay:
    def __init__(self,raw):
        self.vm=vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
        for page in sorted({a&~4095 for a,b in CODE}):
            vm.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
            vm.mem_write(page,raw[page-BASE:page-BASE+4096])
        for page in sorted({a&~4095 for a,t in (*NAMES,*FORMATS)}):
            vm.mem_map(page,4096,UC_PROT_READ)
            vm.mem_write(page,raw[page-BASE:page-BASE+4096])
        vm.mem_map(STACK,4096,UC_PROT_READ|UC_PROT_WRITE)
        vm.mem_map(STOP,4096,UC_PROT_EXEC)
        vm.hook_add(UC_HOOK_CODE,self.code)
        vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.memory)

    def code(self,vm,pc,size,_):
        if pc==self.stop:
            vm.emu_stop()
            return
        assert any(a<=pc<pc+size<=b for a,b in self.ranges),hex(pc)
        if pc==LEAF:
            self.args.append(vm.reg_read(R[0]))
        if pc in (0x639d48f4,0x639d48fa,0x639d4900):
            self.results.append((pc,vm.reg_read(R[0]),vm.reg_read(arm.UC_ARM_REG_LR)))

    def memory(self,_,kind,address,size,value,__):
        if self.sp<=address<address+size<=self.sp+0x40:
            self.frame.append((address-self.sp,kind==UC_MEM_READ,size))
        else:
            assert kind==UC_MEM_READ and size==4
            self.literals.append(address)

    def case(self,entry,index,salt):
        vm=self.vm
        self.sp=STACK+0x400+8*(salt%9)
        self.stop={LEAF:STOP,A:A_END,B:B_END}[entry]
        self.ranges=[CODE[0]]+([CODE[1 if entry==A else 2]] if entry!=LEAF else [])
        self.args,self.results,self.frame,self.literals=[],[],[],[]
        seed=[((salt+1)*0x12345+(i+1)*0x01020f13)&0xffffffff for i in range(13)]
        seed[{LEAF:0,A:9,B:8}[entry]]=index
        for reg,val in zip(R,seed):
            vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_SP,self.sp)
        vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        template=bytearray([salt%256])*4096
        vm.mem_write(STACK,bytes(template))
        vm.emu_start(entry|1,STOP+4,count=75)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==self.stop and vm.reg_read(arm.UC_ARM_REG_SP)==self.sp
        cls=index if index<2 else 2
        ptr,text=NAMES[cls]
        link={LEAF:STOP|1,A:0x63658b63,B:0x639e052d}[entry]
        assert self.args==[index] and self.results==[((0x639d48f4,0x639d4900,0x639d48fa)[cls],ptr,link)]
        assert vm.mem_read(ptr,len(text)+1)==text+b"\0"
        literals=[(0x639d4904,0x639d490c,0x639d4908)[cls]]
        if entry==LEAF:
            assert vm.reg_read(R[0])==ptr
            assert [vm.reg_read(x) for x in R[1:]]==seed[1:]
            assert not self.frame
        else:
            if entry==A:
                source=seed[0]
                signed=source&255
                if signed>=128:
                    signed+=0xffffff00
                stores=[(0x2c,source),(0x18,index),(0,seed[4]),(4,signed),(0xc,0x62a),
                        (8,seed[8]),(0x10,FORMATS[0][0]),(0x14,seed[11]),(0x1c,ptr)]
                frame=[(0x2c,False,4),(0x2c,True,4)]+[(off,False,4) for off,val in stores[1:]]
                prefix=[seed[10],0x57,seed[4],seed[4]]
                literals.append(0x63658c54)
            else:
                stores=[(0xc,0x182),(0,seed[7]),(0x10,FORMATS[1][0]),(4,seed[6]),
                        (8,seed[4]),(0x14,index),(0x18,ptr)]
                frame=[(off,False,4) for off,val in stores]
                prefix=[seed[0],0x68,2,2]
                literals.append(0x639e05e8)
            assert self.frame==frame and [vm.reg_read(x) for x in R[:4]]==prefix
            for off,val in stores:
                pack_into("<I",template,self.sp-STACK+off,val)
        assert self.literals==literals and vm.mem_read(STACK,4096)==template
        return (entry,index,cls,ptr,link,self.literals,self.frame)


def verify(raw):
    vm=Replay(raw)
    rng=random.Random(2293)
    values=sorted(set(range(256))|{0x100,0x101,0x10000,0x10001,0x80000000,0x80000001,
        0xffffff00,0xffffff01,0xfffffffe,0xffffffff}|{rng.getrandbits(32) for _ in range(128)})
    digest=sha256()
    for entry in (LEAF,A,B):
        for salt,index in enumerate(values):
            digest.update(repr(vm.case(entry,index,salt)).encode())
    return dict(image=SHA,direct_returns=len(values),two_consumer_handoffs=2*len(values),
                trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify the distinct case-sensitive label inventories and the exact prior credit."""
from pathlib import Path
import json
import sqlite3
import subprocess
import sys
from struct import unpack_from

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from verify import BASE,LEAF,A_END,B_END,NAMES,FORMATS,SHA,stock

S9="docs/avcam-map/shards/S9R_residue.json"
S2="docs/avcam-map/shards/S2A_mode_sequencer.json"
OLD="3e12960f"
DOC="docs/evidence/1968-avcam-restart-release-idt-setaf-sync-tags.md"


def git(*args):
    return subprocess.check_output(["git",*args],text=True).strip()


def item(ref,path,tag):
    row,=(r for r in json.loads(git("show",ref+":"+path))["items"]["tags"] if r["tag"]==tag)
    assert row["strings"]==1
    return row["state"]


def check(raw,path,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for pc,expected in [(0x63658b5e,LEAF),(0x639e0528,LEAF),(A_END,0x63d5ad58),(B_END,0x63d5ad58)]:
        op,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        assert (op.mnemonic,op.op_str)==("bl",f"#{expected:#x}")
    for pc,ptr,target in ((0x639d48f2,0x639d4904,NAMES[0][0]),(0x639d48fe,0x639d490c,NAMES[1][0]),
                          (0x639d48f8,0x639d4908,NAMES[2][0]),(0x63658b7e,0x63658c54,FORMATS[0][0]),
                          (0x639e053a,0x639e05e8,FORMATS[1][0])):
        assert (pc+4+unpack_from("<I",raw,ptr-BASE)[0])&0xffffffff==target
    with sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        assert db.execute("select va from function where va=?",(LEAF,)).fetchall()==[]
        assert db.execute("select tag,string_va from string_tag where tag in ('NORMAL','RESTART') order by tag").fetchall()==[
            ("NORMAL",NAMES[0][0]),("RESTART",NAMES[1][0])]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(LEAF,)).fetchall()==[
            (0x63658b5e,0x63658758,"bl"),(0x639e0528,0x639e0258,"bl")]
    assert git("rev-parse",OLD+"^:"+S9)==git("rev-parse",OLD+":"+S9)
    assert item(OLD+"^",S2,"RESTART")=="LOCATED" and item(OLD,S2,"RESTART")=="SPEC_READY"
    assert "| RESTART | Leaf `0x639d48e8`" in git("show",OLD+":"+DOC)
    for ref in refs:
        assert item(ref,S9,"NORMAL")=="LOCATED" and item(ref,S2,"RESTART")=="SPEC_READY"
    return dict(normal=hex(NAMES[0][0]),restart=hex(NAMES[1][0]),prior=git("rev-parse",OLD),refs=refs)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["b0716cbf","baf529da"]),sort_keys=True))
```

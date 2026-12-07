# E2546 — ComplementalPerson rectangle availability and face and body exports

Three fixed ILCE-6400 v2.00 S9R rows advance **DECOMPILED → SPEC_READY** for the measured ComplementalPerson class paths. Both original stock extracts independently reproduce the native construction, predicate, and copy behavior. The starting grades are the same at upstream `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and archive `e2424fee16482bb2128d341f4fc75851fa96707f`.

| Fixed entry | Index bytes | Original entry witness | Observed method returns per extract and mode |
| --- | ---: | --- | ---: |
| `0x63d9bc8e` | 52 | BL at `0x63d9bccc` and `0x63d9c02e` | 42 |
| `0x63d9bcc2` | 64 | Native class adjustor `0x63d9c350` witnessed by outer table slot `0x64502424`, inner slot `0x64502354` | 21 |
| `0x63d9c026` | 76 | Native class adjustor `0x63d9c358` witnessed by outer table slot `0x64502420`, inner slot `0x64502350` | 21 |

## Native producer and class paths

The setup runs the original post-allocation caller at `0x63b054c6..0x63b05500`. It clears 0x470 bytes at proxy +0x18 through stock ARM code, calls `0x63b053b8` to construct the embedded `Camera::FC::DataMonFace::FaceData`, calls `0x63b05264` to construct `Camera::FC::HumanPartImpl` at +0x488, and calls `0x63b04e84` to construct `Camera::FC::Alg::ComplementalPersonImpl` at +0x498. The original constructor links the latter's +4 and +8 pointers to the face and body subobjects. The verifier checks the installed stock vptrs and nested frame headers. [E6013](6013-avcam-9r-s4-band-six-tags-and-v5-upgrades.md) identifies the same class construction in the CompFace diagnostic path. [E2430](2430-avcam-face-and-human-part-frame-initialization.md) documents the base face and human-part constructors.

The outer proxy vptr is staged with the packaged `ComplementalPersonProxy` address point at `0x64502410`, since the original outer allocation and preceding base setup are outside the executed slice. Each experiment selects the callable address from the original proxy table and starts at that adjustor. The native thunk adds +0x498 before tail-branching to the unique inner row. The original BLs, nested virtual dispatches and all recursive copy dependencies execute unchanged. Destination storage is constructed by `FaceData`'s original constructor. The replay then supplies constructed numeric records to the already-linked objects and runs the two windows to their architectural return.

## Local contracts

`0x63d9bc8e` constructs a temporary unsigned frame, calls the source object's virtual slot +8, and returns one precisely when the temporary's u16 width at +8 is nonzero. Height and origin do not enter the predicate. In the body path, the measured virtual producer is `HumanPartImpl` at `0x63d9bd3e` and its source frame is at object +4. In the face path, the measured virtual producer is the inherited face method at `0x63d9c3e4` and its frame is at object +0x10. The five direct incoming BLs in the corrected index include these two executed sites.

`0x63d9bcc2` uses the width test on its body source. A zero width returns zero, preserving the destination. A nonzero width obtains the original frame again through the same virtual getter and sends the temporary to the destination's original virtual setter at slot +0xc. In the verified face destination, this writes exactly the four geometry halfwords at +0x14, +0x16, +0x18 and +0x1a, in original little-endian bit representation. All type words and unrelated bytes survive unchanged. The method returns one.

`0x63d9c026` applies the width test to the FaceData source. A zero width returns zero with the entire destination intact. A nonzero width invokes the stock face-copy owner `0x63d9be7c` and returns one. The independent copy oracle specifies 41 disjoint field regions totaling 1,036 bytes across the 0x470-byte record. It covers the base geometry, marked byte and halfword fields, embedded records, and native block copies. It checks every destination byte against an independently initialized prior image. Copy holes, type words and the outer canaries must survive. The source remains read-only during both measured methods.

## Verification and identity

Each route crosses seven geometry records with three contrasted fills for 21 native returns. The geometry inputs include widths 0, 1, 3, 32767, 32768 and 65535, heights zero and nonzero independently, and boundary origins including 32768 and 65535. Each route produces six width-zero rejects and fifteen accepts in each extraction and mode. The packet observes 42 outer returns and 42 nested width decisions per mode per extraction. The oracle checks r0, SP, r4–r11, exact continuation, both complete private data pages, guards around the active stack, incoming object identities, and the set of byte offsets written in the destination. The longest observed body and face routes take 119 and 719 instructions, respectively, against a 1,200-instruction bound. The setup runs under its own 1,500-instruction bound. The observer visits every instruction in all three normal indexed bodies. The hook-free controls use fresh VMs with zero hooks and produce matching outcome digests.

The corrected index has one fixed prologue per row, assigned to S9R. All three native instruction bodies and fixed indexed spans occur once in the stock bytes. The last two methods have genuine class-table witnesses and native tail adjustors. There is no indexed incoming BL for their own entries. The fixed intervals extend past normal returns into separate material. The archived audit screens even/odd and decimal aliases plus native-body and fixed-span hashes in structured ledgers, prose evidence, archived manuals and tracked research tooling. Each target has exactly one existing DECOMPILED owner in the Linked v4 ledger, lines 1489–1491. Earlier manuals and the other structured matches add no target grade. In particular, E6013's CompFace diagnostic tag and E2430's constructors receive no new credit. This packet requires only the stock images, the corrected upstream index, and the included reproduction scripts.

The contract covers the two measured native class routes and the indicated aligned, distinct source and destination objects. Real face/body detection, alternative vtables, allocation, and downstream photographic selection or physical behavior remain open.

A development run reached the 700-instruction guard inside the stock face copy. The final bound admits the full 719-instruction path and verifies its return. Four observed byte stores at +0x44c through +0x44f corrected the initial independent copy layout.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in face_body_export; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `face_body_export.py` | `707de5f30786bc1e5853f3ab557be314a76463a6c5b2ea1dc6c05e78067e69a8` |

## face_body_export.py

```python
"""Reproduce ComplementalPerson face and body copy contracts on original stock code."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index
from tools.research import avcam_shards as shards

BASE = 0x635c6000
SOURCE = 0x11000000
DEST = 0x11001000
STACK = 0x12000000
SP = STACK + 0x800
RETURN = 0x13000000
FACE = SOURCE + 0x18
HUMAN = SOURCE + 0x488
ALG = SOURCE + 0x498
ALG_VT = 0x64502340
OUTER_VT = 0x64502410
HUMAN_VT = 0x645023f0
FRAME_VT = 0x644fa520
WIDTH = 0x63d9bc8e
BODY = 0x63d9bcc2
COPY = 0x63d9c026
REG = tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
ROWS = {WIDTH:(52,0x63d9bcb8),BODY:(64,0x63d9bcf8),COPY:(76,0x63d9c040)}
OUTER_SLOTS = {BODY:0x64502424,COPY:0x64502420}
INNER_SLOTS = {BODY:0x64502354,COPY:0x64502350}
THUNKS = {BODY:0x63d9c350,COPY:0x63d9c358}
SETUP = (0x63b054c6,0x63b05500)
COPY_REGIONS = (
    (0x4,4),(0x8,1),(0xc,4),(0x14,8),(0x1c,8),(0x28,12),(0x34,23),
    (0x4c,0x108),(0x154,4),(0x158,0x58),(0x1b0,2),(0x1b2,0x28),(0x1dc,4),
    (0x1e4,4),(0x1ec,4),(0x1f4,4),(0x1fc,4),(0x200,7),(0x208,12),
    (0x218,4),(0x220,6),(0x228,20),(0x240,4),(0x248,6),(0x250,20),
    (0x264,8),(0x26c,6),(0x274,0x38),(0x2ac,0x140),(0x3ec,8),
    (0x3f4,1),(0x3fc,12),(0x408,1),(0x410,14),(0x41e,1),(0x420,5),
    (0x42c,8),(0x438,18),(0x44c,4),(0x454,9),(0x464,8),
)
# All these code intervals are original bytes. Setup includes three native object constructors.
SETUP_CODE = ((0x63b054c6,0x63b05500),(0x63b0520c,0x63b05286),
              (0x63b053b8,0x63b05444),(0x63b04e6c,0x63b04e7a),(0x63b04e84,0x63b04ec0),
              (0x63d9c506,0x63d9c536),(0x63d9c540,0x63d9c5dc),(0x63d9c66a,0x63d9c672),
              (0x63763b78,0x63763b90),(0x63763c50,0x63763c66),(0x63ab877c,0x63ab8890))
COMMON = ((0x63d9bc8e,0x63d9bcb8),(0x63763b48,0x63763b60),(0x63763b78,0x63763b90),
          (0x63cd3bae,0x63cd3bc4),(0x63d9bd3e,0x63d9bd48),(0x63d9c3de,0x63d9c3f6))
FULL = ((0x63d9bd48,0x63d9c026),(0x63d98254,0x63d9825e),(0x63ab8098,0x63ab8240))
RECTANGLES = ((0,0,0,0),(0,65535,0,65535),(32768,32767,1,0),(640,480,3,7),
              (65535,65534,32767,32768),(1,2,32768,65535),(65535,0,65535,1))


def stock(image,address,size):
    assert BASE <= address and address+size <= BASE+len(image)
    return image[address-BASE:address-BASE+size]


def initialize(vm, registers, address, stop, limit):
    vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,RETURN|1)
    for reg,value in zip(REG,registers):
        vm.reg_write(reg,value)
    vm.emu_start(address|1,stop,count=limit)
    assert vm.reg_read(a.UC_ARM_REG_PC)==stop,(hex(address),hex(vm.reg_read(a.UC_ARM_REG_PC)))
    assert vm.reg_read(a.UC_ARM_REG_SP)==SP


def setup(vm,image,face_vt,seed,rect,key):
    registers = [0x70190100+i for i in range(13)]
    regs = registers.copy()
    regs[4] = SOURCE
    regs[10],regs[11] = 3,1
    vm.mem_write(SOURCE,bytes([seed])*4096)
    vm.mem_write(DEST,bytes((i*41+seed)&255 for i in range(4096)))
    vm.mem_write(STACK,bytes([seed^255])*4096)
    initialize(vm,regs,*SETUP,1500)
    word = lambda addr: unpack_from("<I",vm.mem_read(addr,4))[0]
    assert word(FACE)==face_vt and word(HUMAN)==HUMAN_VT and word(ALG)==ALG_VT
    assert (word(ALG+4),word(ALG+8),word(ALG+0xc))==(FACE,HUMAN,SOURCE+0xc)
    assert word(FACE+0x10)==word(HUMAN+4)==FRAME_VT
    body_source = bytearray(vm.mem_read(SOURCE,4096))
    # Exercise numerical payload bytes independently of constructor defaults.
    for offset,length in COPY_REGIONS:
        i = FACE-SOURCE+offset
        body_source[i:i+length] = bytes(((position*61+(position>>4)+seed)^0x58)&255
                                       for position in range(i,i+length))
    pack_into("<I",body_source,0,OUTER_VT)
    geom_offset = (HUMAN-SOURCE+8 if key == BODY else FACE-SOURCE+0x14)
    pack_into("<4H",body_source,geom_offset,*rect)
    vm.mem_write(SOURCE,bytes(body_source))
    targets = registers.copy()
    targets[0] = DEST
    initialize(vm,targets,0x63b053b8,RETURN,1500)
    assert word(DEST)==face_vt and word(DEST+0x10)==FRAME_VT
    vm.mem_write(STACK,bytes([seed^255])*4096)
    expected_dest = bytearray(vm.mem_read(DEST,4096))
    if rect[2]:
        if key == BODY:
            pack_into("<4H",expected_dest,0x14,*rect)
        else:
            for offset,length in COPY_REGIONS:
                lo = FACE-SOURCE+offset
                expected_dest[offset:offset+length] = body_source[lo:lo+length]
    return registers,body_source,expected_dest


def replay(image,key,observe,face_vt):
    spans = [(THUNKS[key],THUNKS[key]+8),(key,ROWS[key][1]),*COMMON]
    if key == COPY:
        spans += FULL
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    image_size = (len(image)+4095)&~4095
    vm.mem_map(BASE,image_size,u.UC_PROT_READ)
    vm.mem_write(BASE,image)
    for lo,hi in (*spans,*SETUP_CODE):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            vm.mem_protect(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page in (SOURCE,DEST,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    trace, data_writes, hits = [], [], []
    active = False
    if observe:
        def code(vm,pc,width,_):
            if not active:
                assert any(lo <= pc and pc+width <= hi for lo,hi in SETUP_CODE),("setup",hex(pc))
                return
            assert any(lo <= pc and pc+width <= hi for lo,hi in spans),hex(pc)
            trace.append(pc)
            if pc in (key,WIDTH,0x63d9bd3e,0x63d9c3e4,0x63d9c3de):
                hits.append((pc,vm.reg_read(REG[0]),vm.reg_read(REG[1])))
        def write(vm,_,address,width,value,__):
            if not active:
                return
            assert SP-192 <= address < address+width <= SP or DEST <= address < address+width <= DEST+4096,hex(address)
            if address >= DEST and address < DEST+4096:
                data_writes.append((address,width,value))
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    digest = sha256()
    pcs = set()
    outcomes = [0,0]
    longest = 0
    for rect,seed in product(RECTANGLES,(0x17,0xe3,0x8b)):
        registers,expected_src,expected_dest = setup(vm,image,face_vt,seed,rect,key)
        trace.clear()
        hits.clear()
        data_writes.clear()
        original_slot = unpack_from("<I",vm.mem_read(OUTER_SLOTS[key],4))[0]
        assert original_slot == THUNKS[key]|1
        registers[0],registers[1] = SOURCE,DEST
        vm.mem_protect(SOURCE,4096,u.UC_PROT_READ)
        active = True
        initialize(vm,registers,original_slot&~1,RETURN,1200)
        active = False
        vm.mem_protect(SOURCE,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        expected = int(rect[2]!=0)
        assert vm.reg_read(REG[0])==expected,(hex(key),rect)
        assert [vm.reg_read(reg) for reg in REG[4:12]] == registers[4:12]
        assert vm.mem_read(SOURCE,4096)==expected_src
        measured = vm.mem_read(DEST,4096)
        assert measured==expected_dest,(hex(key),rect,[(hex(i),b,c) for i,(b,c) in enumerate(zip(measured,expected_dest)) if b!=c][:30])
        assert vm.mem_read(STACK,0x740)==bytes([seed^255])*0x740
        assert vm.mem_read(SP,0x800)==bytes([seed^255])*0x800
        if observe:
            producer = HUMAN if key == BODY else FACE
            assert hits[0][:2] == (key,ALG) and hits[1][:2] == (WIDTH,producer)
            leaf = 0x63d9bd3e if key == BODY else 0x63d9c3e4
            assert sum(pc==leaf for pc,_,_ in hits)==1+(key==BODY and expected)
            assert bool(data_writes)==bool(expected)
            permitted = ({offset for lo,width in COPY_REGIONS for offset in range(lo,lo+width)}
                         if key==COPY else set(range(0x14,0x1c)))
            actual = {offset for address,width,_ in data_writes for offset in range(address-DEST,address-DEST+width)}
            assert actual == (permitted if expected else set())
            longest = max(longest,len(trace))
            pcs.update(trace)
        digest.update(measured)
        digest.update(bytes([expected]))
        outcomes[expected] += 1
    return {"outcomes":outcomes,"cases":sum(outcomes),"digest":digest.hexdigest(),
            "observed_max":longest,"observed_pcs":list(map(hex,sorted(pcs)))}


def audit(image,index):
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    row_info = {}
    with shards._connect(Path(index)) as c:
        signals = shards._signals(c)
    domains = shards._propagate(shards._own_domains(signals),signals)
    word = lambda addr: unpack_from("<I",stock(image,addr,4))[0]
    for key in (BODY,COPY):
        assert word(INNER_SLOTS[key]) == key|1 and word(OUTER_SLOTS[key]) == THUNKS[key]|1
        thunk = list(md.disasm(stock(image,THUNKS[key],8),THUNKS[key]))
        assert thunk[0].op_str == "r0, r0, #0x498"
        assert (thunk[1].mnemonic,thunk[1].op_str)==("b.w",f"#{key:#x}")
    face_slot = 0x645a2458
    face_vt = word(face_slot)+8
    types = {}
    for table in (OUTER_VT,ALG_VT,face_vt,HUMAN_VT,FRAME_VT):
        name_addr = word(word(table-4)+4)
        types[hex(table)] = stock(image,name_addr,80).split(b"\0")[0].decode("ascii")
    assert types[hex(ALG_VT)] == "N6Camera2FC3Alg22ComplementalPersonImplE"
    assert types[hex(HUMAN_VT)] == "N6Camera2FC13HumanPartImplE"
    assert word(face_vt+8)==0x63d9c3e5 and word(face_vt+0xc)==0x63d9c3df
    assert word(HUMAN_VT+8)==0x63d9bd3f
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for key,(size,end) in ROWS.items():
            assert db.execute("select * from function where va between ? and ?",(key,key|1)).fetchall()==[(key,size,"code","prologue")]
            assert domains.get(key,"9R")=="9R"
            row = stock(image,key,size)
            body = stock(image,key,end-key)
            assert image.count(row)==image.count(body)==1
            inbound = db.execute("select site_va,caller_va from call_edge where callee_va in (?,?) order by 1",(key,key|1)).fetchall()
            row_info[hex(key)]={"entry":hex(key),"index_size":size,"shard":"9R","row_sha256":sha256(row).hexdigest(),
                                "body_sha256":sha256(body).hexdigest(),"inbound":[list(map(hex,t)) for t in inbound],
                                "body_pcs":[hex(i.address) for i in md.disasm(body,key)]}
    return row_info,types,face_vt


def main(image_arg,index):
    image = Path(image_arg).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical = verify_index(index)
    rows,types,face_vt = audit(image,index)
    report = {"image":IMAGE_SHA256,"index":logical,"rows":rows,"types":types,"windows":{}}
    all_pcs = set()
    for key in (BODY,COPY):
        obs = replay(image,key,True,face_vt)
        ctl = replay(image,key,False,face_vt)
        assert all(obs[field]==ctl[field] for field in ("outcomes","cases","digest"))
        all_pcs.update(obs["observed_pcs"])
        report["windows"][hex(key)]={"start":hex(THUNKS[key]),"observed":obs,"hook_free":ctl}
    for row in rows.values():
        row["unvisited_pcs"] = sorted(set(row["body_pcs"])-all_pcs)
        assert not row["unvisited_pcs"],row["unvisited_pcs"]
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    main(*sys.argv[1:])
```

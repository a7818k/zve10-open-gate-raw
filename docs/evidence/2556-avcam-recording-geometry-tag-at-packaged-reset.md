# E2556 — Recording geometry reports and the normal return at packaged reset

S2A RECPin remains **DECOMPILED**. The stock consumer at `0x6392add4` returns cleanly with the existing [E5011](5011-avcam-9r-s3-band-tags-closure.md) entry arguments and packaged zero ready words. It emits neither RECPin nor PROXYPin.

The corrected ILCE-6400 v2.00 index identifies the 4,464-byte owner and its indexed caller at `0x638f922a`. Original literal-load and PC-add pairs resolve the four ready words to `0x643599f8` and the separate geometry row base to `0x64359a08` (see [E1989](1989-avcam-recording-and-proxy-report-geometry.md)). The first loop checks all four state words against 2 and resets a per-slot helper record for each other state. A second loop skips the recording body when none of the four words is 2. At packaged reset these words are all zero. With the E5011 prepared `(b0,b1,b2,b2)` argument layout, the unmodified prefix and native epilogue restore SP and all eight callee-saved registers and reach the caller sentinel, with no report.

E1989 and [E2535](2535-avcam-photographic-report-operands-and-tag-attribution.md) verify a separate original writer and report suffix. That writer uses a prepared source descriptor, and the report suffix enters with a staged selector in r5 and its separate sign context in sb. Its geometry consists of two field pairs. For selector 1, the native format at `0x63f18b0a` prints four unsigned halfwords from `0x64359a08+60` at row offsets `0x20,0x22,0x14,0x16` as vx, vy, rx, ry. Selector 2 reads `0x64359a08+120` and uses the distinct PROXYPin format `0x63f18b33`. The row addresses and literal formats are distinct even though both use the same local formatter. E2535's prepared writer source has no verified connection to this entry fixture, and the tested report suffix stops at the formatter handoff. Its published replay was separately reproduced on both stock inputs in the preceding audit, with digest `37cfb635f3abd69efe66c2b47657a1407b575157c5c18ce59991926def6ff56f`.

Each extraction records 97 owner instruction visits and observed edges at five early conditional sites. The hook-free runs also reach the caller sentinel with restored SP and preserved registers. The stock slot words remain zero. Before claiming a report-producing return, the first missing evidence is original recording-state provenance connecting nonzero readiness to the geometry selector and source state at this owner entry. Complete branch coverage and report-to-return are also open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in recording_reset; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `recording_reset.py` | `5fcea1e55c3075bcc34728ec721b8a1d996219e366602db47c5901f228ef345e` |

## recording_reset.py

```python
"""Reproduce the exact stock recording consumer entry and available fixture boundary."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import sys

import unicorn as u
from unicorn import arm_const as r

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635C6000
ENTRY, END = 0x6392ADD4, 0x6392BF44
RETURN = 0x01FF8000
SP = 0x01F1BF00
SCRATCH = 0x62C00000
STATE = 0x643599F8
RESET_RECORDS = 0x643591FC
ROW = 0x64359A08
REC, PROXY = 0x63F18B0A, 0x63F18B33
OWNER_BOUND = 10000
PRESERVED = (r.UC_ARM_REG_R4, r.UC_ARM_REG_R5, r.UC_ARM_REG_R6, r.UC_ARM_REG_R7,
             r.UC_ARM_REG_R8, r.UC_ARM_REG_R9, r.UC_ARM_REG_R10, r.UC_ARM_REG_R11)
CONDITIONS = {0x6392ADF6, 0x6392AE0E, 0x6392AE14, 0x6392AE32, 0x6392AE38}
FORMATS = {REC: 'RECPin', PROXY: 'PROXYPin'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def index_facts(path):
    identity = verify_index(path)
    with sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select size from function where va=?', (ENTRY,)).fetchall() == [(END-ENTRY,)]
        assert db.execute('select site_va,caller_va from call_edge where callee_va=?', (ENTRY,)).fetchall() == [(0x638F922A,0x638F8FB0)]
        result = {}
        for address, tag in FORMATS.items():
            va, = db.execute('select string_va from string_tag where tag=?', (tag,)).fetchone()
            assert va == address
            text, = db.execute('select text from string where va=?', (address,)).fetchone()
            result[tag] = [hex(va), text]
    return identity, result


def mk_vm(image):
    uc = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    uc.ctl_set_cpu_model(r.UC_CPU_ARM_CORTEX_A9)
    image_size = (len(image)+0xfff)&~0xfff
    uc.mem_map(BASE, image_size)
    uc.mem_write(BASE,image)
    uc.mem_protect(BASE,image_size,u.UC_PROT_READ)
    uc.mem_protect(BASE,0x63DD6000-BASE,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page in (RESET_RECORDS & ~0xfff,STATE & ~0xfff):
        uc.mem_protect(page,0x1000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    uc.mem_map((SP-0x800)&~0xfff,0x2000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    uc.mem_map(RETURN,0x1000,u.UC_PROT_READ|u.UC_PROT_EXEC)
    uc.mem_map(SCRATCH+0x100000,0x50000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    return uc


def replay(image, observed):
    uc = mk_vm(image)
    b0, b1, b2 = (SCRATCH + off for off in (0x100280,0x120280,0x140280))
    w8 = [0]*6 + [b2,b2]
    for addr, words in (
        (b0,[b2,b1,b2,0x10994400,640,480,0x10994400,0x01E00280]),
        (b1,[b2,b2,b0,16,640,480,0x10994400,0x01E00280]),
        (b2,[b2,b1,b0,b2,640,480,0x10994400,0x01E00280])
    ):
        uc.mem_write(addr,struct.pack('<16I',*words,*w8)+b'\0'*0xAFC0)
    assert uc.mem_read(STATE,16) == bytes(16)
    stop = RETURN
    canaries = [0x93000000+i for i in range(len(PRESERVED))]
    for reg,value in zip(PRESERVED,canaries,strict=True):
        uc.reg_write(reg,value)
    for reg,value in ((r.UC_ARM_REG_R0,b0),(r.UC_ARM_REG_R1,b1),(r.UC_ARM_REG_R2,b2),
                      (r.UC_ARM_REG_R3,b2),(r.UC_ARM_REG_LR,RETURN|1),(r.UC_ARM_REG_SP,SP)):
        uc.reg_write(reg,value)
    pcs = []
    calls = []

    def step(v,pc,_size,_):
        pcs.append(pc)
        if pc == 0x6392BBD4:
            calls.append(hex(v.reg_read(r.UC_ARM_REG_R0)))

    if observed:
        uc.hook_add(u.UC_HOOK_CODE,step)
    uc.emu_start(ENTRY|1,stop,count=OWNER_BOUND)
    assert uc.reg_read(r.UC_ARM_REG_PC) == stop
    assert uc.reg_read(r.UC_ARM_REG_SP) == SP
    assert [uc.reg_read(reg) for reg in PRESERVED] == canaries
    assert uc.mem_read(STATE,16) == bytes(16)
    assert not calls and 0x6392BBD4 not in pcs
    branch_edges = Counter((hex(a),hex(b)) for a,b in zip(pcs,pcs[1:]+[stop]) if a in CONDITIONS)
    return {
        'slot_state_before_and_after':[0]*4, 'stop':hex(stop), 'returned':True,
        'report_calls':calls, 'preserved_registers':len(PRESERVED),
        'owner_pc_count':sum(ENTRY<=a<END for a in pcs) if observed else None,
        'branch_edges':[(a,b,n) for (a,b),n in sorted(branch_edges.items())],
    }


def stock_decode(image):
    cut = lambda va,size: image[va-BASE:va-BASE+size]
    word = lambda va: struct.unpack('<I',cut(va,4))[0]
    assert word(0x6392B938)+0x6392ADEC == STATE
    assert word(0x6392B948)+0x6392AE30 == STATE
    assert word(0x6392B940)+0x6392AE04 == RESET_RECORDS
    assert word(0x6392BED8)+0x6392BBB6 == REC
    assert word(0x6392BEE0)+0x6392BBD6 == PROXY
    for va,name in FORMATS.items():
        expected = f'FW: [{name}] vx[%d] vy[%d] rx[%d] ry[%d]'.encode()+b'\0'
        assert cut(va,len(expected)) == expected
    return {'owner_extent':[hex(ENTRY),hex(END)],'owner_sha256':sha(cut(ENTRY,END-ENTRY)),
            'state_words':hex(STATE),'geometry_rows':hex(ROW)}


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert sha(image) == IMAGE_SHA256
    index,formats = index_facts(sys.argv[2])
    decode = stock_decode(image)
    observed, control = replay(image,True), replay(image,False)
    profiles = ('slot_state_before_and_after','stop','returned','report_calls','preserved_registers')
    assert all(observed[k] == control[k] for k in profiles)
    print(json.dumps({'index':index,'image':IMAGE_SHA256,'formats':formats,'stock':decode,
                      'case':observed,'observer_free_return':True,'proposed_tags':[]},
                     indent=2,sort_keys=True))



if __name__ == '__main__':
    assert __debug__
    main()
```

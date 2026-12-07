# E2450 — MakerNote destination selection and field windows

Two stock caller and parent paths select different layouts for the 552-byte MakerNote destination. These separate windows establish destination selection, field writes and a later handoff. E2454 joins the early steps into one continuous prefix. This record supplies no grade movement.

| Parent | Indexed bytes | Original caller and call site | Destination | Bytes at +0x7e and +0x7f | Word source for +0x80 and +0x81 |
| --- | ---: | --- | --- | --- | --- |
| 0x63b093d0 | 228 | 0x63daa670 / 0x63daa6b0 | record+0x30 pointer | Caller copies staged preparation bytes to record+0x60/+0x61 | source+0x224 |
| 0x63b094b4 | 260 | 0x63daa628 / 0x63daa644 | record+0x24 pointer | Caller clears record+0x54/+0x55 | source+0xb0 |

The corrected index gives one incoming edge per parent and exact code/prologue rows. At both 2ed05404 and 65ef8e79 the E1847 rows are LOCATED, E2178 is present, and neither parent has an exact entry in the checked avcam-map ledger.

Two constructed ordinary-path layouts per parent supply a full 0x100-byte record, a 0x450-byte aligned source, disjoint complete 0x228-byte destinations with guards, and bounded stack storage. The alternate pointer selects a guarded decoy. These are replay fixtures, with preparation values staged at the original stack offsets. No claim is made about complete acquisition of an ordinary record from camera runtime or playback of all its fields.

Original caller prologues reach the preparation calls at 0x63daa67c and 0x63daa634 and stop before them. The separately entered caller suffixes execute the actual BL instructions and pass the source and record in r0 and r1. The ordinary parent entry chooses the expected destination and clears exactly 0x228 bytes with the original ARM routine reached via BLX. In these fixtures both continuous parent replays encounter the first unstaged 4-byte read at 0x645a5c6c, instruction 0x63b1bdcc, in the diagnostic mask lookup. The argument registers are 1, 0xe, 0x3a88 and 0x645a21e4. No diagnostic result is supplied.

In separate scalar windows the original parent reads the expected record bytes and calls the original word writer. The ordered output bytes at +0x7e through +0x81 were 19 e4 a4 12 and f1 26 fe 80 for the first parent, and 00 00 a4 12 and 00 00 fe 80 for the second. Both discard the upper halfword, write the lower halfword little-endian, and finish at the next original call (0x63b09454 or 0x63b09538).

Separate numeric windows execute both E2178 children through the original 18 lookups in their packaged table order. Each fixture matches 135 ordered byte stores and the entire expected destination and guard. With both seed bytes exercised, bit 7 at +0xe2, bits 6–7 at +0x123 and bits 5–7 at +0x12d match the incoming values. The seeds exercise the mask contract independently of the continuous parent's initial clear. These windows reach the call to 0x63763aa0 with r0 zero at 0x63b09482 or 0x63b09566.

An isolated tail window, with a staged saved-register frame, executes the stock object getter, restores the frame and tail-transfers to 0x63b00868 with r0=0x64499b66 and r1 equal to the selected destination. The receiving routine and preceding conditional dispatch are outside that replay. These windows establish local composition and object routing. E2454 identifies the packaged diagnostic state and follows the intervening helper sequence. The predicate, conditional dispatch, receiving routine and parent returns remain open.

## Reproduction

Save the Python fences in this record as `replay2450.py` and `index_identity.py` in a temporary directory named by `PACKET`. Save the first Python fence from [E2178](2178-avcam-complete-fc-makernote-field-serialization.md) in the same directory as `numeric.py`. That file supplies the two numerical field-layout oracles. Run from the repository root with assertions enabled and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separate extractions of the stock ILCE-6400 v2.00 ORIL image, each 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/replay2450.py" "$IMAGE_A" "$INDEX" > "$PACKET/2450-a.json"
python -B "$PACKET/replay2450.py" "$IMAGE_B" "$INDEX" > "$PACKET/2450-b.json"
cmp "$PACKET/2450-a.json" "$PACKET/2450-b.json"
shasum -a 256 "$PACKET/2450-a.json"
```

The corrected index has 58,144 candidate rows. Its logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. The verifier checks the schema and every row, normalizing the source path stored in `meta.image_path`. Both output receipts have SHA-256 `2e9b609967af1ea4f1576ec09501dceb69e729b96f1933bf27678577ef563f18`.

## replay2450.py

```python
"""Bounded stock caller and parent MakerNote replay."""
import json
from pathlib import Path
from struct import pack, unpack_from
import sqlite3
from index_identity import verify_index
import sys

import unicorn as u
from unicorn import arm_const as arm
from numeric import BASE, SHA, SHORT, LONG, LOOKUP, TABLE, TABLE_BYTES, oracle, stock

RECORD, SOURCE, DEST, OTHER, STACK = range(0x11000000, 0x11005000, 0x1000)
SP = STACK + 0x800
REG = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]

def replay(image, start, code, stop, regs, blobs, write_spans, literals=(), missing=None):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {a & ~4095 for lo, hi in code for a in range(lo & ~4095, hi, 4096)}
    pages.update(a & ~4095 for a in literals)
    for page in sorted(pages):
        vm.mem_map(page, 4096, 5)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    for address, data in blobs.items():
        vm.mem_map(address, (len(data)+4095) & ~4095, 3)
        vm.mem_write(address, data)
    spans = [(a, a+len(b)) for a,b in blobs.items()]
    if TABLE & ~4095 in blobs:
        page = TABLE & ~4095
        vm.mem_protect(page, len(blobs[page]), 1)
        spans.remove((page, page+len(blobs[page])))
        spans.append((TABLE, TABLE+TABLE_BYTES))
    vm.reg_write(arm.UC_ARM_REG_SP, SP)
    for i, value in regs.items():
        vm.reg_write(REG[i], value)
    result = {}
    stores = []
    slots = []
    def boundary(pc, detail):
        result.update(pc=hex(pc), args=[hex(vm.reg_read(r)) for r in REG[:4]], **detail)
        vm.emu_stop()
    def instruction(_, pc, size, __):
        if pc == stop:
            boundary(pc, {'reason':'window endpoint'})
            return
        assert any(lo <= pc < pc+size <= hi for lo,hi in code), hex(pc)
        if pc == LOOKUP:
            slots.append(vm.reg_read(REG[0]))
    def memory(_, kind, addr, size, val, __):
        if kind == u.UC_MEM_WRITE:
            assert any(lo<=addr<addr+size<=hi for lo,hi in write_spans), hex(addr)
            if DEST <= addr < DEST+0x228:
                stores.append((addr-DEST,size,val & ((1<<(8*size))-1)))
        elif not (any(lo<=addr<addr+size<=hi for lo,hi in spans) or (size==4 and addr in literals)):
            pc = vm.reg_read(arm.UC_ARM_REG_PC)
            assert (pc,addr,size)==missing, (hex(pc),hex(addr),size)
            boundary(pc, {'reason':'unstaged data read','address':hex(addr),'width':size})
    def invalid(_, kind, addr, size, val, __):
        pc = vm.reg_read(arm.UC_ARM_REG_PC)
        assert kind==u.UC_MEM_READ_UNMAPPED and (pc,addr,size)==missing, (kind,hex(pc),hex(addr),size)
        boundary(pc, {'reason':'unstaged data read','address':hex(addr),'width':size})
        return False
    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(start|1, 0, count=2000)
    except u.UcError as error:
        assert missing and result and error.errno==u.UC_ERR_READ_UNMAPPED, error
    assert result
    for address,data in blobs.items():
        if address not in (DEST, STACK, RECORD):
            assert bytes(vm.mem_read(address,len(data))) == data
    return vm, result, stores, slots

def main(path):
    image = stock(path)
    mem = lambda vm,a,n: bytes(vm.mem_read(a,n))
    word = lambda a: unpack_from('<I',image,a-BASE)[0]
    index_digest = verify_index(sys.argv[2])
    evidence = Path("docs/evidence")
    previous = (evidence/"1847-avcam-fc-makernote-byte-packing.md").read_text()
    for parent,size in ((0x63b093d0,228),(0x63b094b4,260)):
        assert any(line.startswith(f'| `{parent:#x}` | {size} |') and line.endswith('| LOCATED |') for line in previous.splitlines())
    assert "Both entries advance from LOCATED to SPEC_READY" in (evidence/"2178-avcam-complete-fc-makernote-field-serialization.md").read_text()
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro', uri=True) as db:
        for parent,size,site,caller in ((0x63b093d0,228,0x63daa6b0,0x63daa670),
                                        (0x63b094b4,260,0x63daa644,0x63daa628)):
            assert db.execute('select size,region,origins from function where va=?',(parent,)).fetchall()==[(size,'code','prologue')]
            assert db.execute('select site_va,caller_va from call_edge where callee_va=?',(parent,)).fetchall()==[(site,caller)]
    rows=[]
    for parent,size,caller,site,prepare,ptr,raw,offset,helper,getter in (
        (0x63b093d0,228,0x63daa69c,0x63daa6b0,0x63daa670,0x30,0x60,0x224,0x63da0208,0x63d9cd64),
        (0x63b094b4,260,0x63daa638,0x63daa644,0x63daa628,0x24,0x54,0xb0,0x63da0222,0x63d9f3a6),
    ):
        for index,(word_value,byte_pair,fill) in enumerate(((0xbeef12a4,b'\x19\xe4',0xa5),(0x23cd80fe,b'\xf1\x26',0x5a))):
            record=bytearray(0x100)
            record[ptr:ptr+4]=pack('<I',DEST)
            other_ptr=0x24 if ptr==0x30 else 0x30
            record[other_ptr:other_ptr+4]=pack('<I',OTHER)
            record[raw:raw+2]=b'\x55\xaa'
            source=bytearray(0x450)
            source[offset:offset+4]=pack('<I',word_value)
            initial=bytes([fill])*0x228
            blobs={RECORD:bytes(record),SOURCE:bytes(source),DEST:initial+b'guard',OTHER:bytes([0x69])*0x228+b'guard',STACK:bytes(0x1000)}
            stack=bytearray(blobs[STACK])
            stack[0x80c:0x80e]=byte_pair
            blobs[STACK]=bytes(stack)
            vm,first,_,_=replay(image,prepare,[(prepare,site+4)],prepare+0xc,{0:RECORD,1:SOURCE},blobs,[(STACK,STACK+4096)])
            vm,edge,_,_=replay(image,caller,[(caller,site+4),(parent,parent+2)],parent,
                {4:RECORD,5:SOURCE if ptr==0x30 else 0,6:SOURCE},blobs,
                [(RECORD+raw,RECORD+raw+2)])
            assert edge['args'][:2]==[hex(SOURCE),hex(RECORD)]
            observed=byte_pair if ptr==0x30 else bytes(2)
            assert mem(vm,RECORD+raw,2)==observed
            blobs[RECORD]=mem(vm,RECORD,len(record))
            got=0x63b1bdce+word(0x63b1bde8)+word(0x63b1bdec)
            stack_span=(STACK,STACK+4096)
            # Original BLX clear and diagnostic dispatch, stopping at first runtime slot.
            vm,entry,writes,_=replay(image,parent,[(parent,parent+0x54),(0x63ab877c,0x63ab8858),
                (0x63dac866,0x63dac872),(0x63b1bdc4,0x63b1bdce)],None,{0:SOURCE,1:RECORD},blobs,
                [stack_span,(DEST,DEST+0x228)],
                [parent+0xdc,parent+0xe0,0x63b1bde8,0x63b1bdec],(0x63b1bdcc,got,4))
            assert mem(vm,DEST,0x22d)==bytes(0x228)+b'guard' and len(writes)==0x228//4
            scalar_start=parent+(0x6c)
            vm,scalar,writes,_=replay(image,scalar_start,
                [(scalar_start,scalar_start+28),(helper,helper+26),(getter,getter+4)],
                scalar_start+24,{4:DEST,5:RECORD,6:SOURCE},blobs,[stack_span,(DEST,DEST+0x228)])
            encoded=observed+pack('<H',word_value&65535)
            assert writes==[(0x7e+i,1,b) for i,b in enumerate(encoded)]
            seeded=initial[:0x7e]+encoded+initial[0x82:]
            assert mem(vm,DEST,0x22d)==seeded+b'guard'
            table=image[TABLE-BASE:TABLE-BASE+TABLE_BYTES]
            # The stock lookup's table is mapped from its containing image page.
            page=TABLE&~4095
            blobs[page]=image[page-BASE:page-BASE+(((TABLE+TABLE_BYTES-page+4095)//4096)*4096)]
            numeric_start=parent+0xa4
            a,wa,_=oracle(SHORT,table,seeded)
            expected,wb,_=oracle(LONG,table,a)
            blobs[DEST]=seeded+b'guard'
            vm,numeric,writes,slots=replay(image,numeric_start,
                [(numeric_start,numeric_start+0x12),(SHORT,0x63da0208),(LOOKUP,0x63b1acf2)],
                numeric_start+0xe,{4:DEST},blobs,[stack_span,(DEST,DEST+0x228)],[0x63b1acf8])
            assert mem(vm,DEST,0x22d)==expected+b'guard'
            assert writes==[(o,1,b) for o,b in wa+wb]
            assert slots==[0x35,0x52,0x53,0x36,0x37,0x60,0x52,0x62,0x63,0x64,0x65,0x69,0x6a,0x6b,0x6c,0x58,0x59,0x5a]
            tail=parent+0xc4
            stack=bytearray(blobs[STACK])
            # Stage the parent's saved-register frame at the isolated tail entry.
            stack[0x814:0x828]=pack('<5I',4,5,6,7,0x12000001)
            blobs[STACK]=bytes(stack)
            vm,tail_edge,_,_=replay(image,tail,[(tail,tail+16),(0x63b0014c,0x63b00152),
                (0x63b00868,0x63b0086a)],0x63b00868,{4:DEST},blobs,
                [stack_span],[0x63b00154])
            assert tail_edge['args'][:2]==[hex(0x63b00152+word(0x63b00154)),hex(DEST)]
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP+0x28
            assert vm.reg_read(arm.UC_ARM_REG_LR)==0x12000001
            rows.append(dict(parent=hex(parent),size=size,fixture=index,caller_entry_boundary=first,caller_edge=edge,
                parent_entry_boundary=entry,tail_edge=tail_edge,scalar_stop=scalar,scalar_bytes=encoded.hex(),numeric_stop=numeric,
                numeric_slots=slots,numeric_stores=len(writes),flags={hex(i):expected[i] for i in (0xe2,0x123,0x12d)}))
    print(json.dumps(dict(image_sha256=SHA,unicorn=u.__version__,index_logical_sha256=index_digest,prior_owner_evidence={'parents':'E1847','children':'E2178'},rows=rows,new_child_credit=0),indent=2))

if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    main(sys.argv[1])
```

## index_identity.py

```python
"""Verify the corrected stock av-cam SQLite index independently of file layout."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3

INDEX_SHA256 = "e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1"
IMAGE_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"


def encode(row):
    # Tag blobs so their serialized form cannot collide with SQLite text.
    values = [value if not isinstance(value, bytes) else {"blob": value.hex()} for value in row]
    return json.dumps(values, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def logical_digest(index_file):
    """Hash ordered schema and all rows, with only meta.image_path's value normalized."""
    uri = Path(index_file).resolve().as_uri() + "?mode=ro"
    digest = sha256(b"avcam-sqlite-logical-v1\n")

    def add(row):
        digest.update(row + b"\n")

    with sqlite3.connect(uri, uri=True) as db:
        db.execute("BEGIN")
        schema = db.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema").fetchall()
        add(encode(("schema",)))
        for row in sorted(map(encode, schema)):
            add(row)
        names = sorted(name for kind, name, _, _ in schema if kind == "table")
        for name in names:
            add(encode(("table", name)))
            identifier = '"' + name.replace('"', '""') + '"'
            rows = db.execute(f"SELECT * FROM {identifier}")
            if name == "meta":
                normalized = (
                    (key, "<relocatable>") if key == "image_path" and isinstance(value, str) else (key, value)
                    for key, value in rows
                )
                ordered = sorted(map(encode, normalized))
            else:
                ordered = sorted(map(encode, rows))
            for row in ordered:
                add(row)
        image = db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchall()
        if image != [(IMAGE_SHA256,)] or db.execute("SELECT count(*) FROM function").fetchone() != (58144,):
            raise ValueError("Index does not identify the corrected ILCE-6400 v2.00 stock image")
    return digest.hexdigest()


def verify_index(index_file):
    """Return the pinned logical digest or reject the supplied index."""
    digest = logical_digest(index_file)
    if digest != INDEX_SHA256:
        raise ValueError(f"Corrected stock index logical digest mismatch: {digest}")
    return digest
```

# E2363 — Local crop-cache production and stable-snapshot checks

On stock ILCE-6400 v2.00 firmware, three original Thumb instruction sequences calculate and store the same crop byte used by the APS-C and imager-frame-size checkers. Each checker returns quietly when its primary value matches under the original gate rule and it reads the byte produced from the same saved state. The experiment enters the writer suffix and checker separately, with the same emulated memory carried across the two entries.

| Local writer | Suffix entry | Selector call | Cache store | Stop before |
| --- | --- | --- | --- | --- |
| Imager frame size | `0x63be0e58` | `0x63be0e64` | `0x63be0e68` | `0x63be0e6c` |
| APS-C | `0x63be0ef4` | `0x63be0f00` | `0x63be0f04` | `0x63be0f08` |
| Capture mode | `0x63be1068` | `0x63be1078` | `0x63be107c` | `0x63be1080` |

Static decoding resolves each writer's stock PC-relative base to `0x64407c40`. The frame-size and APS-C replay starts after the earlier trace call with the statically resolved base in r4. Capture-mode replay executes the original base load and ADD. The original loads take mode, APS-C and frame size from offsets `+0x90`, `+0x1e8` and `+0x1ec`. The original selector at `0x63dc42f0` returns directly to the byte store at offset `+0x1f0`. Both checkers obtain the same context base from the original getter at `0x63be0c7c`. Their byte loads are at `0x63bd9a14` and `0x63bd9ab0`.

The selector returns 1 or 2 in capture mode `0x1f`, according to whether the gate word is zero or nonzero. Mode `0x20` always returns 2. For other modes it returns 1 when APS-C equals 2 or when APS-C and frame size both equal 1, and 0 otherwise.

In bounded native-instruction replay, each writer runs once per checker over the 300 E2127 numerical tuples. The harness seeds the crop byte with `0xff`, supplies the saved fields and gate object, and checks the original load sequence, one selector entry and a single store of the expected byte to `0x64407e30`. The request byte is staged before the writer. The harness stops just after the store, sets the checker registers with marker 1, and retains the saved fields, gate and writer-produced cache. The request byte is the low byte of the corresponding saved word. The original gate can force the effective request to zero, and the primary comparison uses the full saved word. Each of the six writer/checker pairs gives 100 quiet returns with one cache read and one selector entry, plus 200 primary first reports with neither operation. Across the pairs this is 1,800 suffix-to-checker cases.

The 4,200 separate E2127 controls per image use prepared cache values to exercise derived mismatches, primary mismatch precedence and alternate markers. Both primary and derived first reports run through original formatting to `0x6393f794`, where the harness stops before the output consumer executes. The replay verifies the first report's text and arguments. Subsequent report continuation and naturally occurring changes between a production and observation remain unresolved.

## E2127 provenance correction

The writer replays supersede E2127's closing claim about producer provenance.

> Three original local setter suffixes write the cached crop byte from the shared selector, and both framing checkers read that byte. E1903 reached the APS-C store from the dispatcher with a constructed trace mask and stopped at settings apply. E2363 executes all three suffixes from prepared saved state and verifies quiet checker equality from an unchanged snapshot.

The E1903 unmasked trace route stopped at `0x6393f640` in that experiment. E2363 leaves continuous entry-to-store reachability for the frame-size and capture-mode setters, complete setter returns, and persistence outside the replay unresolved. The experiment used offline emulation with constructed state and bounded original instruction windows.

## Grades

Zero grade changes. The three S9R tags `cap_crop_type`, `e_apsc_mode` and `e_set_img_frame_size` are `DECOMPILED` on `db7386ce` and `e082153c`. The two checker entries retain the E1789 `DECOMPILED` assessment. The crop helper entry at `0x63dc42f0` precedes its indexed prologue by two bytes and receives zero function credit. The suffix evidence adds zero function, tag, command, ABI or MMIO promotions and zero change to weighted maturity.

## Reproduce

Use Python with assertions enabled (verified on Python 3.15.2), Capstone 5.0.7 and Unicorn 2.1.4. The standalone verifier checks the complete 16,674,456-byte image against SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The verifier checks the original writer instructions before replaying the writer and checker handoff. It also repeats the E2127 first-report controls. It takes one local firmware path and writes deterministic JSON to standard output.

Both stock extracts produced byte-identical JSON with SHA-256 `8551e18f64ccab00a9972bd07400fc745b4471cf571bade52af571a0daa6b1eb`.

The earlier records establish the selector and checker comparisons, the APS-C dispatcher path with a prepared trace mask, and the first formatted reports. [E1789](1789-avcam-apsc-and-frame-size-crop.md), [E1903](1903-avcam-frame-lock-trace-gate-and-forward-rows.md), [E2127](2127-avcam-apsc-frame-size-and-crop-first-reports.md).

## Run the verifier

Save the Python block below as `verify.py` in a directory of your choice. From the repository root, set `VERIFY` to that file and `IMAGE_A` and `IMAGE_B` to paths to two local stock extractions. Use Python with assertions enabled.

```sh
PYTHONPATH=. python -B "$VERIFY" "$IMAGE_A" > receipt.json
PYTHONPATH=. python -B "$VERIFY" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

```python
"""Trace the stock local crop-selector return to its three cache stores."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CTX=0x64407c40
HELPER=0x63dc42f0
WRITERS=(
    ("imager-frame-size",0x63be0e44,0x63be0e4e,0x63be0e98,0x63be0e58,"r4"),
    ("APS-C",0x63be0ee0,0x63be0eea,0x63be0f30,0x63be0ef4,"r4"),
    ("capture-mode",0x63be1068,0x63be106a,0x63be10e8,0x63be106c,"r5"),
)


def check(raw):
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    def resolve(pc,literal,register):
        assert op(pc)==("add",f"{register}, pc")
        return pc+4+unpack_from("<i",raw,literal-BASE)[0]
    report=[]
    for name,load,add,pool,first,reg in WRITERS:
        pcbase=(load+4)&~3
        assert op(load)==("ldr",f"{reg}, [pc, #{pool-pcbase:#x}]")
        assert resolve(add,pool,reg)==CTX
        assert [op(first+4*i) for i in range(3)]==[
            ("ldr.w",f"r1, [{reg}, #0x1e8]"),("ldr.w",f"r2, [{reg}, #0x1ec]"),
            ("ldr.w",f"r0, [{reg}, #0x90]")]
        assert op(first+12)==("bl",f"#{HELPER:#x}")
        assert op(first+16)==("strb.w",f"r0, [{reg}, #0x1f0]")
        report.append((name,hex(first+12),hex(first+16),hex(CTX+0x1f0)))
    assert op(0x63be0c7c)==("ldr","r0, [pc, #4]")
    assert resolve(0x63be0c7e,0x63be0c84,"r0")==CTX
    for call,load in ((0x63bd99ce,0x63bd9a14),(0x63bd9a6a,0x63bd9ab0)):
        assert op(call)==("bl","#0x63be0c7c") and op(call+6)==("mov","r4, r0")
        assert op(load)==("ldrb.w","r5, [r4, #0x1f0]") and op(load+4)==("bl",f"#{HELPER:#x}")
    return dict(image=SHA,cache=hex(CTX+0x1f0),writers=report,
                checker_reads=[hex(x) for x in (0x63bd9a14,0x63bd9ab0)])


"""Offline original crop selector and two checker paths, independent of service callers."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from

import unicorn as u
from unicorn import arm_const as a

SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, TABLE = 0x635c6000, 0x645773c8
HELPER, GETTER, CTXGETTER, LOGGER = 0x63dc42f0, 0x63921cc0, 0x63be0c7c, 0x6393ff0c
MSG, STACK, RET, OBJECT = 0x10000000, 0x10001000, 0x10002000, 0x10003000
CTX, HEAD = 0x64407c40, 0x6434ca54
CROP, APS, FRAME, MODE = CTX+0x1f0, CTX+0x1e8, CTX+0x1ec, CTX+0x90
FORMATTER_PAGES = (0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
                   0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,
                   0x63ac2000,0x63ac4000,0x635d9000)
READ_PAGES = (0x63e39000,0x63e3a000,0x63ed8000,0x63f81000,0x63f86000)
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CONSUMER, FORMATTED = 0x6393f794, 0x6393ff30
REGS = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)
ROWS = {
    0x40d2: (0x63be0e9d, 0, 0x63bd99c9, APS, "CheckSetAPSCMode", "e_apsc_mode", 0x63bd9a4a, 0x63bd9a64),
    0x40d4: (0x63be0e01, 0, 0x63bd9a65, FRAME, "CheckSetImagerFrameSize", "e_set_img_frame_size", 0x63bd9ae6, 0x63bd9b00),
}

def run(image, entry, end, literals, registers, given, writer=None):
    cpu = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code = ((entry,end),(HELPER,HELPER+0x36),(GETTER,GETTER+6),(CTXGETTER,CTXGETTER+6))
    pools = ()
    if writer:
        name, literal_load, _, pool, first, base_register = writer
        writer_start = literal_load if name == "capture-mode" else first
        writer_stop = first + 20
        writer_code = ((writer_start, writer_stop), (HELPER, HELPER+0x36), (GETTER, GETTER+6))
        code += ((writer_start, writer_stop),)
        pools = ((pool, pool + 4),)
    rom = (*code, *pools,(GETTER+8,GETTER+12),(CTXGETTER+8,CTXGETTER+12),literals)
    pages = {}
    def map_range(start,stop,perms,original=False):
        for page in range(start&~4095,(stop+4095)&~4095,4096):
            if page in pages:
                assert pages[page]==perms
                continue
            pages[page]=perms
            cpu.mem_map(page,4096,perms)
            if original:
                cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    for start,end in rom:
        map_range(start,end,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    fixture_ranges=((HEAD+8,HEAD+12),(OBJECT+0xfc,OBJECT+0x100),
                    (MSG+8,MSG+9),(MODE,MODE+4),(APS,APS+4),(FRAME,FRAME+4),(CROP,CROP+1))
    for page in FORMATTER_PAGES:
        map_range(page,page+4096,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for page in READ_PAGES:
        map_range(page,page+4096,u.UC_PROT_READ,True)
    for addr in (LOCALE,INIT):
        map_range(addr,addr+8,u.UC_PROT_READ|u.UC_PROT_WRITE,True)
    for lo,hi in fixture_ranges:
        map_range(lo,hi,u.UC_PROT_READ | (u.UC_PROT_WRITE if writer and lo & ~4095 == CTX & ~4095 else 0))
    map_range(STACK,STACK+4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.mem_write(HEAD+8,pack("<I",OBJECT))
    for addr, width, value in given:
        cpu.mem_write(addr,value.to_bytes(width,"little"))
    for reg,value in (*zip(REGS,registers),(a.UC_ARM_REG_SP,STACK+0x800),(a.UC_ARM_REG_LR,RET|1)):
        cpu.reg_write(reg,value)
    event={"reads":[],"pcs":[]}
    fmt = {}
    stores = []
    producing = bool(writer)
    def rendered(address):
        return bytes(cpu.mem_read(address,129))
    def inst(machine,pc,size,_):
        if producing and pc == writer_stop:
            machine.emu_stop()
            return
        if producing:
            assert any(lo <= pc and pc + size <= hi for lo, hi in writer_code), hex(pc)
        if pc==LOGGER:
            event["report_entry"] = pc
            assert not fmt
            fmt["arguments"]=[cpu.reg_read(reg) for reg in REGS]
            fmt["lr"]=cpu.reg_read(a.UC_ARM_REG_LR)
        if pc==FORMATTED:
            fmt["length"]=cpu.reg_read(REGS[0])
            fmt["buffer"]=cpu.reg_read(a.UC_ARM_REG_SP)
            fmt["raw"]=rendered(fmt["buffer"])
        if pc==CONSUMER:
            assert [cpu.reg_read(reg) for reg in REGS[:3]] == [1,fmt["buffer"],fmt["length"]]
            assert rendered(fmt["buffer"])==fmt["raw"]
            machine.emu_stop()
            return
        if not fmt:
            assert any(lo<=pc and pc+size<=hi for lo,hi in code),hex(pc)
            event["pcs"].append(pc)
        else:
            assert pc&~4095 in FORMATTER_PAGES,hex(pc)
    def mem(machine,kind,addr,width,value,_):
        if STACK<=addr and addr+width<=STACK+4096:
            return
        if fmt:
            if kind==u.UC_MEM_READ and addr&~4095 in (*READ_PAGES,*FORMATTER_PAGES,
                                                        LOCALE&~4095,INIT&~4095):
                return
            if kind==u.UC_MEM_WRITE and any(lo<=addr and addr+width<=hi for lo,hi in
                                            ((LOCALE,LOCALE+54),(INIT,INIT+8))):
                return
        if producing and kind == u.UC_MEM_WRITE:
            assert (addr, width) == (CROP, 1)
            assert machine.reg_read(a.UC_ARM_REG_PC) == writer_stop - 4
            stores.append(value)
            return
        assert kind==u.UC_MEM_READ
        assert any(lo<=addr and addr+width<=hi for lo,hi in (*rom,*fixture_ranges)),hex(addr)
        if any(lo<=addr and addr+width<=hi for lo,hi in fixture_ranges):
            event["reads"].append([addr,width])
    cpu.hook_add(u.UC_HOOK_CODE,inst)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    if writer:
        if writer_start == first:
            assert base_register == "r4"
            cpu.reg_write(a.UC_ARM_REG_R4, CTX)
        cpu.emu_start(writer_start | 1, 0, count=120)
        assert cpu.reg_read(a.UC_ARM_REG_PC) == writer_stop
        assert cpu.reg_read(a.UC_ARM_REG_SP) == STACK + 0x800
        assert event["pcs"].count(HELPER) == 1
        assert len(stores) == 1 and list(cpu.mem_read(CROP, 1)) == stores
        event.update(writer_pcs=event["pcs"], writer_reads=event["reads"], stores=stores)
        event["pcs"], event["reads"] = [], []
        producing = False
        for reg, value in (*zip(REGS, registers), (a.UC_ARM_REG_LR, RET | 1)):
            cpu.reg_write(reg, value)
    try:
        cpu.emu_start(entry|1,0,count=48000)
    except u.UcError as e:
        assert e.errno==u.UC_ERR_FETCH_UNMAPPED,str(e)
    else:
        assert cpu.reg_read(a.UC_ARM_REG_PC)==CONSUMER
    event["stop"]=cpu.reg_read(a.UC_ARM_REG_PC)
    event["regs"]=[cpu.reg_read(reg) for reg in REGS]
    if fmt:
        assert event["stop"]==CONSUMER
        event.update(report_regs=fmt["arguments"],lr=fmt["lr"],
                     raw=fmt["raw"],length=fmt["length"])
    else:
        assert event["stop"]==RET and cpu.reg_read(a.UC_ARM_REG_SP)==STACK+0x800
    return event

def selector(mode, aps, frame, gate):
    if mode==0x1f:
        return 2 if gate else 1
    if mode==0x20:
        return 2
    return int(frame==1) if aps==1 else int(aps==2)

def ptr(image,fmt):
    pattern=fmt.encode()+b"\0"
    at=image.index(pattern)
    assert image.find(pattern,at+1)==-1
    return BASE+at

def signed(word):
    return word-0x100000000 if word&0x80000000 else word


def verify_reports(image):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    assert unpack_from("<I",image,GETTER+8-BASE)[0]+GETTER+6==HEAD
    assert unpack_from("<I",image,CTXGETTER+8-BASE)[0]+CTXGETTER+6==CTX
    states=product((0,0x1f,0x20,0x1000001f),(0,1,2,0x101,0x800000ff),
                   (0,1,2,0x101,0x800000ff),(0,1,0x100))
    states=list(states)
    counts={}
    digest=sha256()
    cropfmt=ptr(image,"FW: LiroSeq ParamCheckErr@%s[cap_crop_type] cur:%d req:%d")
    for cid,(_,_,checker,own,name,tag,end,literal_end) in ROWS.items():
        nameptr=ptr(image,name)
        primaryfmt=ptr(image,f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d")
        count={"quiet":0,"primary":0,"derived":0}
        for mode,aps,frame,gate in states:
            expected=selector(mode,aps,frame,gate)
            old=aps if own==APS else frame
            for marker,request,cached in (
                (0,0xff,0xff),(2,0xff,0xff),(0x101,0xff,0xff),
                (1,old&255,expected),(1,old&255,255),
                (1,(old^1)&255,expected),(1,(old^1)&255,255)):
                r=run(image,checker&~1,end,(end,literal_end),(MSG,marker,0,0),
                      [(MODE,4,mode),(APS,4,aps),(FRAME,4,frame),(CROP,1,cached),
                       (OBJECT+0xfc,4,gate),(MSG+8,1,request)])
                if marker!=1:
                    assert r["stop"]==RET and not r["reads"]
                    count["quiet"]+=1
                    continue
                effective=0 if gate else request
                if old != effective:
                    label,fmt,lhs,rhs=tag,primaryfmt,old,effective
                    assert HELPER not in r["pcs"] and [CROP,1] not in r["reads"]
                    assert r["lr"]==(0x63bd9a09 if own==APS else 0x63bd9aa5)
                    count["primary"]+=1
                elif cached != expected:
                    label,fmt,lhs,rhs="cap_crop_type",cropfmt,cached,expected
                    assert r["pcs"].count(HELPER)==2
                    assert r["reads"].count([CROP,1])==2
                    assert r["lr"]==RET|1
                    count["derived"]+=1
                else:
                    assert r["stop"]==RET and r["pcs"].count(HELPER)==1
                    assert r["reads"].count([CROP,1])==1
                    count["quiet"]+=1
                    continue
                assert r["stop"]==CONSUMER and r["report_entry"]==LOGGER and r["report_regs"]==[fmt,nameptr,lhs,rhs]
                text=f"FW: LiroSeq ParamCheckErr@{name}[{label}] cur:{signed(lhs)} req:{signed(rhs)}".encode()
                assert r["length"]==len(text) and r["raw"]==text.ljust(129,b"\0")
                digest.update(text+b"\0")
        counts[hex(cid)]=count
    return {"image_sha256":SHA,"cases":sum(sum(c.values()) for c in counts.values()),
            "counts":counts,"reports_sha256":digest.hexdigest()}


def verify_handoffs(image):
    states = product((0, 0x1f, 0x20, 0x1000001f),
                     (0, 1, 2, 0x101, 0x800000ff),
                     (0, 1, 2, 0x101, 0x800000ff), (0, 1, 0x100))
    states = tuple(states)
    counts = {}
    digest = sha256()
    for writer in WRITERS:
        for cid, (_, _, checker, own, name, tag, end, literal_end) in ROWS.items():
            totals = {"quiet": 0, "primary": 0}
            fmt = f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d"
            fmt_ptr, name_ptr = ptr(image, fmt), ptr(image, name)
            for mode, aps, frame, gate in states:
                old = aps if own == APS else frame
                request = old & 255
                expected = selector(mode, aps, frame, gate)
                r = run(image, checker & ~1, end, (end, literal_end), (MSG, 1, 0, 0),
                        [(MODE, 4, mode), (APS, 4, aps), (FRAME, 4, frame),
                         (CROP, 1, 255), (OBJECT+0xfc, 4, gate), (MSG+8, 1, request)],
                        writer=writer)
                assert r["stores"] == [expected]
                reads = [[APS, 4], [FRAME, 4], [MODE, 4]]
                if mode == 0x1f:
                    reads += [[HEAD+8, 4], [OBJECT+0xfc, 4]]
                assert r["writer_reads"] == reads
                effective = 0 if gate else request
                if old == effective:
                    assert r["stop"] == RET and r["pcs"].count(HELPER) == 1
                    assert r["reads"].count([CROP, 1]) == 1
                    totals["quiet"] += 1
                else:
                    assert r["stop"] == CONSUMER and r["report_entry"] == LOGGER and HELPER not in r["pcs"]
                    assert [CROP, 1] not in r["reads"]
                    assert r["report_regs"] == [fmt_ptr, name_ptr, old, effective]
                    assert r["lr"] == (0x63bd9a09 if own == APS else 0x63bd9aa5)
                    rendered = (fmt % (name, signed(old), effective)).encode()
                    assert r["length"] == len(rendered) and r.pop("raw") == rendered.ljust(129, b"\0")
                    r["report"] = rendered.decode()
                    totals["primary"] += 1
                digest.update(json.dumps([writer[0], cid, mode, aps, frame, gate, r],
                                         sort_keys=True).encode() + b"\n")
            counts[f"{writer[0]}/{cid:#x}"] = totals
    return {"counts": counts, "events_sha256": digest.hexdigest()}


if __name__ == "__main__":
    assert __debug__ and len(sys.argv) == 2
    image = Path(sys.argv[1]).read_bytes()
    print(json.dumps({"static": check(image), "first_reports": verify_reports(image),
                      "handoffs": verify_handoffs(image)}, indent=2, sort_keys=True))
```

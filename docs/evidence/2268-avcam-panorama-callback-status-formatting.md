# E2268 — Native panorama callback report text

E1809 established the original callback stores and isolated report arguments. E2001 verified callback pointer staging and separate quiet-return and continuation windows. Both records retained LOCATED. This study uses the original frame and private saved words across explicitly staged continuations, then runs the original reporter and formatter to verify complete output for each of the three canonical singleton S2A tags. E2055 previously isolated the same formatter for other still-image reports.

| Tag | Thumb entry | Original format | Reporter transfer |
| --- | --- | --- | --- |
| `seqStitchCallBack` | `0x638bcad4` | `0x63f095aa` | BL `0x638bcaf4` |
| `seqSRotateCallBack` | `0x638bcaa4` | `0x63f09588` | BL `0x638bcac2` |
| `seqClippingDecCallback` | `0x638bcb04` | `0x63f095cb` | B.W `0x638bcb28` after restoring r4 and caller LR |

Each trial starts at the callback entry. The original instructions save the caller frame and publish two incoming words for stitch and clipping or just the first for rotation. Execution stops at the first call target. The continuation preserves those words and the native frame and supplies a private first-call return word. The original instructions replace r0 and r1 before the second call, which is also a stop. A second continuation separately supplies the 32-bit result of that call. Zero bypasses the reporter, restores the original frame, and returns zero. Nonzero forwards the unchanged word and exact original format in r1 and r0 respectively.

At the report boundary `0x638bb910` the source frame and result are intact. The replay carries them into the original local formatter `0x63abea24`, using the same private locale and initialization memory ranges as E2055. It stops at `0x638bb926` before the next instruction. At that stop, r0 is the exact byte length excluding the terminator, and the buffer at reporter SP+4 contains `[<tag>] ercd: 0x` followed by precisely eight lowercase, zero-padded hexadecimal digits and a NUL. The remainder of the 129-byte buffer retains its sentinel. For example, an input word of `0x1` for stitch yields `[seqStitchCallBack] ercd: 0x00000001`. The clipping tail route restores its frame before transfer and uses the original caller LR. For the two BL routes a separate epilogue fixture supplies caller-saved register values and the reporter-entry SP, then observes the original callback return with the same frame. The reporter itself never returns in this replay. Neither result provider nor any allocation or report delivery executes.

The independently varied corpus crosses four incoming pairs with 284 second-result words per tag. It covers every low byte, each isolated upper bit, and four mixed full words. The saved words are unchanged through formatting, so the supplied report result is distinguished from the original callback's incoming words. Both stock images passed **3,408 total cases** each, consisting of **3,396 actual formatted texts and 12 quiet returns**. The 2,264 separate BL epilogue windows are additional observations of those same cases.

All three tags are LOCATED on the two frozen baselines, `92656712` and `7fc25853`. [PR #612](https://github.com/ivica00/bionz-x-research/pull/612) proposes DECOMPILED for the same three tags in E2702 at `c095888f`. E2702 observes the operands at the logger entry. E2268 follows the original formatter through the text write and leaves the shard grades to E2702. Its independent contribution is the verified text, length and terminator for each tag. The membership check verifies the exact one-format denominator for each, the original Thumb pointers staged by callers and the callback instructions that form the format and saved-word pointers. The corrected index does not recognize `0x638bcb04` as a function start, but the original caller stages the exact Thumb pointer. Runtime dispatch, image composition and the external result producers remain outside the verified scope.

## Reproduction

Save the two Python listings together as `verify.py` and `membership.py`. From the repository root use Python with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-row SQLite index. Both independently extracted original ILCE-6400 2.00 ORIL images are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_A" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
python -B "$PACKET/membership.py" "$ORIL_A" "$AVCAM_INDEX" 92656712 7fc25853
python -B "$PACKET/membership.py" "$ORIL_B" "$AVCAM_INDEX" 92656712 7fc25853
```

The matching receipt SHA-256 is `b1ffa119f2ff002a1af1fef53bd8667530c362a10f1246480a885812fdfaff99`. Each tag has its own ordered trace digest in the receipt.

### verify.py

```python
"""Replay the native text and quiet returns for three panorama callback reports."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,FIRST,SECOND,LOG=0x638bcad4,0x635dd27c,0x635dcf30,0x638bb910
AFTER_FIRST,AFTER_SECOND,AFTER_LOG=0x638bcae2,0x638bcaec,0x638bcaf8
FORMAT,FIELD=0x63f095aa,0x6432e8d8
TAG="seqStitchCallBack"
TEXT=b"[seqStitchCallBack] ercd: 0x%08x\0"
ROWS=(
    (TAG,ENTRY,FIELD,2,AFTER_FIRST,AFTER_SECOND,AFTER_LOG,0x638bcaf4,FORMAT,0x08000000),
    ("seqSRotateCallBack",0x638bcaa4,0x6432e5ec,1,0x638bcab0,0x638bcaba,0x638bcac6,0x638bcac2,0x63f09588,0x04000000),
    ("seqClippingDecCallback",0x638bcb04,0x6432e5d8,2,0x638bcb12,0x638bcb1c,0x638bcb2c,0x638bcb28,0x63f095cb,0x02000000),
)
FORMATTED,FMT_FN=0x638bb926,0x63abea24
PRINTF_PAGES=(0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,
              0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f09000,0x643aa000,0x6455e000)
LOCALE,INIT=0x643aa2c0,0x6455e6d4
STACK,RETURN=0x22500000,0x22501000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
LR,PC,STACK_REG=arm.UC_ARM_REG_LR,arm.UC_ARM_REG_PC,arm.UC_ARM_REG_SP


def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    assert image[FORMAT-BASE:FORMAT-BASE+len(TEXT)]==TEXT
    assert image.count(f"[{TAG}]".encode())==1
    return image


def verify_row(image,row):
    tag,entry,field,count,after_first,after_second,after_log,site,fmt,arg=row
    tail=tag=="seqClippingDecCallback"
    end={TAG:0x638bcafc,"seqSRotateCallBack":0x638bcaca,"seqClippingDecCallback":0x638bcb2e}[tag]
    saved=4 if tail else 3
    state_page=field&~4095
    assert image.count(f"[{tag}]".encode())==1
    text=f"[{tag}] ercd: 0x%08x\0".encode()
    assert image[fmt-BASE:fmt-BASE+len(text)]==text
    m=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_page=ENTRY&~4095
    m.mem_map(code_page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    m.mem_write(code_page,image[code_page-BASE:code_page-BASE+4096])
    for page in (*PRINTF_PAGES,*DATA,LOG&~4095):
        perms=u.UC_PROT_READ
        if page in PRINTF_PAGES or page==LOG&~4095:
            perms|=u.UC_PROT_EXEC
        if page in (LOCALE&~4095,INIT&~4095):
            perms|=u.UC_PROT_WRITE
        m.mem_map(page,4096,perms)
        m.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in state_page,STACK:
        m.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    trace,reads,writes=[],[],[]
    digest=sha256()
    totals=dict(entry_windows=0,second_call_windows=0,quiet_returns=0,
                reports=0,formatted_text=0,separate_report_epilogues=0)

    formatting=False

    def code(cpu,pc,size,_):
        assert (entry<=pc<pc+size<=end or formatting and (
                LOG<=pc<pc+size<=FORMATTED or pc&~4095 in PRINTF_PAGES)),hex(pc)
        trace.append(pc)

    def access(cpu,kind,address,size,value,_):
        if formatting:
            if kind==u.UC_MEM_WRITE:
                assert any(lo<=address<address+size<=hi for lo,hi in
                           ((STACK,SP-8 if not tail else SP),(LOCALE,LOCALE+54),(INIT,INIT+8)))
            return
        assert size==4,(hex(address),size)
        if kind==u.UC_MEM_WRITE:
            assert address in (field,field+4,SP-8,SP-4)
            writes.append((address,value&0xffffffff))
        else:
            assert address in (0x638bcacc,0x638bcad0,0x638bcafc,0x638bcb00,0x638bcb30,0x638bcb34,SP-8,SP-4)
            reads.append(address)

    m.hook_add(u.UC_HOOK_CODE,code)
    m.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)

    def run(start,stop,budget=32):
        trace.clear()
        reads.clear()
        writes.clear()
        m.emu_start(start|1,stop,count=budget)
        assert trace and m.reg_read(PC)==stop
        digest.update(repr((tuple(trace),tuple(reads),tuple(writes))).encode())

    def prepare_caller_saved(value):
        for i in (0,1,2,3,12):
            m.reg_write(R[i],value if i==0 else (0xa5c30000|i))
        m.reg_write(LR,0xc7340001)

    statuses=sorted(set(range(256))|{1<<bit for bit in range(32)}|
                    {0xffffffff,0x80000001,0x80010000,0xffffff00})
    for incoming,status in product(((0,0),(0x40,0xffffffff),(0xffffffff,0x12345678),
                                    (0x81,0x80000000)),statuses):
        stack=bytearray([0x69])*4096
        state=bytearray([0x97])*4096
        m.mem_write(STACK,bytes(stack))
        m.mem_write(state_page,bytes(state))
        for i,reg in enumerate(R):
            m.reg_write(reg,incoming[i] if i<2 else 0x61420000+i)
        m.reg_write(LR,RETURN|1)
        m.reg_write(STACK_REG,SP)
        run(entry,FIRST)
        assert trace[-1]==after_first-4 and reads==[{TAG:0x638bcafc,"seqSRotateCallBack":0x638bcacc,"seqClippingDecCallback":0x638bcb30}[tag]]
        assert writes==[(SP-8,0x61420000+saved),(SP-4,RETURN|1)]+[(field+4*i,incoming[i]) for i in range(count)]
        assert m.reg_read(STACK_REG)==SP-8 and m.reg_read(LR)==after_first|1
        stack[0x7f8:0x800]=pack("<II",0x61420000+saved,RETURN|1)
        state[field-state_page:field-state_page+4*count]=pack("<"+"I"*count,*incoming[:count])
        totals["entry_windows"]+=1

        prepare_caller_saved(status^0xffffffff)
        run(after_first,SECOND)
        assert not writes and not reads and trace[-1]==after_second-4
        assert [m.reg_read(reg) for reg in R[:2]]==[0xe,arg]
        assert m.reg_read(STACK_REG)==SP-8 and m.reg_read(LR)==after_second|1
        totals["second_call_windows"]+=1

        prepare_caller_saved(status)
        run(after_second,LOG if status else RETURN)
        assert not writes
        if status:
            pool={TAG:0x638bcb00,"seqSRotateCallBack":0x638bcad0,"seqClippingDecCallback":0x638bcb34}[tag]
            assert reads==([pool,SP-8,SP-4] if tail else [pool]) and trace[-1]==site
            assert [m.reg_read(reg) for reg in R[:2]]==[fmt,status]
            report_sp=SP if tail else SP-8
            assert m.reg_read(STACK_REG)==report_sp
            assert m.reg_read(LR)==(RETURN|1 if tail else after_log|1)
            totals["reports"]+=1
            for page in (LOCALE&~4095,INIT&~4095):
                m.mem_write(page,image[page-BASE:page-BASE+4096])
            formatting=True
            run(LOG,FORMATTED,48000)
            formatting=False
            assert FMT_FN in trace
            frame=m.reg_read(STACK_REG)
            assert frame==report_sp-176
            want=f"[{tag}] ercd: 0x{status:08x}".encode()
            assert m.reg_read(R[0])==len(want)
            assert m.mem_read(frame+4,129)==want+b"\0"+b"\x69"*(128-len(want))
            digest.update(want+b"\0")
            totals["formatted_text"]+=1
            assert m.mem_read(state_page,4096)==state
            for i in range(4,12):
                assert m.reg_read(R[i])==0x61420000+i
            if tail:
                assert m.mem_read(SP,0x800)==stack[0x800:]
                continue
            # Separate continuation at the original callback epilogue. Restore only
            # the stack pointer at reporter entry; its caller frame is still intact.
            m.reg_write(STACK_REG,report_sp)
            prepare_caller_saved(status^0x81234567)
            run(after_log,RETURN)
            assert not writes
            totals["separate_report_epilogues"]+=1
        else:
            assert site not in trace and LOG not in trace
            totals["quiet_returns"]+=1
        assert reads==[SP-8,SP-4] and m.reg_read(R[0])==0
        assert m.reg_read(R[saved])==0x61420000+saved and m.reg_read(STACK_REG)==SP
        assert [m.reg_read(R[i]) for i in range(4,12)]==[0x61420000+i for i in range(4,12)]
        assert m.mem_read(SP-8,0x808)==stack[0x7f8:] and m.mem_read(state_page,4096)==state
        digest.update(pack("<III",*incoming,status))
    return dict(image_sha256=SHA,cases=4*len(statuses),observations=totals,trace_sha256=digest.hexdigest())


def verify(image):
    return {row[0]:verify_row(image,row) for row in ROWS}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check all three singleton tags, original Thumb provenance and prior grades."""
import json
from pathlib import Path
from struct import unpack_from
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, FIRST, FMT_FN, LOG, ROWS, SECOND, SHA, stock

SHARD="docs/avcam-map/shards/S2A_mode_sequencer.json"
OLD={"1809-avcam-panorama-callback-results.md",
     "2001-avcam-panorama-callback-registration-and-consumers.md"}
# Saved-word PIC pair, format PIC pair, caller pointer PIC pair, store slot and call.
SITES=(
    ((0x638bcad6,0x638bcad8,0x24),(0x638bcaf0,0x638bcaf2,0xc),
     (0x638bd86c,0x638bd872,0xf0),0x638bd876,16,0x638bd87a,0x63d2a9b2,50),
    ((0x638bcaa6,0x638bcaa8,0x24),(0x638bcabe,0x638bcac0,0x10),
     (0x638be63a,0x638be63e,0x6c),0x638be640,8,0x638be644,0x63d2a99e,48),
    ((0x638bcb04,0x638bcb08,0x28),(0x638bcb20,0x638bcb22,0x10),
     (0x638bdbc0,0x638bdbd0,0x858),0x638bdbd2,8,0x638bdbdc,0x638bd480,None),
)


def verify(image,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def insn(pc):
        i,=dc.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return i.mnemonic.removesuffix(".w"),i.op_str

    assert insn(0x638bb922)==("bl",f"#{FMT_FN:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchall()==[(SHA,)]
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        for row,sites in zip(ROWS,SITES,strict=True):
            tag,entry,field,_,after_first,after_second,quiet,report,fmt,_=row
            saved_pic,fmt_pic,caller_pic,store,slot,call,target,length=sites
            assert insn(after_first-4)==("bl",f"#{FIRST:#x}")
            assert insn(after_second-4)==("bl",f"#{SECOND:#x}")
            assert insn(report)==("b" if length is None else "bl",f"#{LOG:#x}")
            assert insn(after_second+2)==("cbz",f"r0, #{quiet:#x}")
            assert insn(store)==("str",f"r3, [sp, #{slot if slot<10 else hex(slot)}]")
            assert insn(call)==("bl",f"#{target:#x}")
            for (ldr,add,offset),reg,expected in ((saved_pic,3,field),(fmt_pic,0,fmt),(caller_pic,3,entry|1)):
                assert insn(ldr)==("ldr",f"r{reg}, [pc, #{offset:#x}]")
                assert insn(add)==("add",f"r{reg}, pc")
                pool=((ldr+4)&~3)+offset
                relative,=unpack_from("<I",image,pool-BASE)
                assert (relative+add+4)&0xffffffff==expected
            indexed=[] if length is None else [(length,"code","prologue")]
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchall()==indexed
            assert db.execute("select string_va,position from string_tag where tag=?",(tag,)).fetchall()==[(fmt,0)]
            assert db.execute("select text from string where va=?",(fmt,)).fetchall()==[(f"[{tag}] ercd: 0x%08x",)]
    for ref in refs:
        listing=subprocess.check_output(["git","show",f"{ref}:{SHARD}"],text=True)
        tags=json.loads(listing)["items"]["tags"]
        for tag,*_ in ROWS:
            item,=(r for r in tags if r["tag"]==tag)
            assert item["strings"]==1 and item["state"]=="LOCATED" and item["auto"]["domain"]=="2A"
            assert "E1809" in item["notes"] and "E2001" in item["notes"]
            hits=subprocess.check_output(["git","grep","-ilF",tag,ref,"--","docs/evidence"],text=True)
            assert {Path(p).name for p in hits.splitlines()}==OLD
    print(json.dumps(dict(image_sha256=SHA,canonical_formats=3,previous="LOCATED",shard="S2A",refs=refs)))


if __name__=="__main__":
    assert __debug__
    verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("92656712","7fc25853"))
```

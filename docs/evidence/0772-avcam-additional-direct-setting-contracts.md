# E0772 — Direct dispatch for 73 additional imaging settings

2026-11-28. The offline input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, at `0x635c6000`. All addresses below are guest virtual addresses. All input messages, initial settings and stacks used for execution are constructed fixtures.

The first 59 local direct-dispatch specifications appear in [E0769](0769-avcam-local-setting-dispatch.md). This record extends that ABI to 73 further commands whose handlers were previously decompiled. All 73 have the original direct policy 1/0 with log-control bit 4 clear. At marker 1, the checker compares the full saved field to the unsigned request byte at +8. Six checkers load saved bytes and 67 load full words. The setter for 71 commands consumes +8 alone. Two setters also consume +9, writing it to a distinct state word.

The discovery pass used Capstone 5.0.7 and Unicorn 2.1.4. Its 3,419 runs included 2,190 dispatcher returns, 864 mismatch stops before any setter, and 365 setter logger stops. A second pass reproduced the receipts byte for byte. The original log-enabled path for 0x4058 first reports its primary dial state. The position of its second log and secondary state argument came from disassembly after the first logger boundary. No logger return was substituted. The evidence covers the direct local firmware contract through logging and state publication. Menu ranges, transport and physical consumers remain open.

For the completed path, the original dispatcher stores the supplied task, invokes the checker and setter, conditionally clears the record marker and, if record +8 is zero, sets the event byte. The supplemental replay below varies task, marker, post gate and saved state. Its 432 cases verify the exact ordered writes, the mismatch arguments and full-word comparison when only the upper bytes differ. Each row lists the mismatch format and checker-name pointers. Each setter entry is `address/width-in-bytes/request-offset`.

| ID | Old address | Width | Mismatch format | Checker name VA | Setter stores |
| --- | --- | --- | --- | --- | --- |
| 0x4002 | 0x64407d58 | 4 | 0x63f7d2f4 | 0x63f85d21 | 0x64407d58/4/8 |
| 0x4006 | 0x64408134 | 4 | 0x63f7eb5f | 0x63f86544 | 0x64408134/4/8 |
| 0x4007 | 0x644080cc | 4 | 0x63f7e953 | 0x63f85b6d | 0x644080cc/4/8 |
| 0x4018 | 0x6440849c | 4 | 0x63f7d8af | 0x63f85c88 | 0x6440849c/4/8 |
| 0x401e | 0x64408460 | 4 | 0x63f7d952 | 0x63f855c2 | 0x64408460/4/8 |
| 0x4020 | 0x64408494 | 4 | 0x63f7e731 | 0x63f86007 | 0x64408494/4/8 |
| 0x4025 | 0x64408070 | 4 | 0x63f7db25 | 0x63f86758 | 0x64408070/4/8 |
| 0x402b | 0x64408128 | 4 | 0x63f7e55f | 0x63f85b25 | 0x64408128/4/8 |
| 0x402e | 0x64408080 | 4 | 0x63f7de5c | 0x63f8670c | 0x64408080/4/8 |
| 0x402f | 0x64408084 | 4 | 0x63f7de96 | 0x63f856ba | 0x64408084/4/8 |
| 0x4033 | 0x64407cec | 4 | 0x63f7dda5 | 0x63f85ae4 | 0x64407cec/4/8 |
| 0x403f | 0x64407cf0 | 4 | 0x63f7e917 | 0x63f85836 | 0x64407cf0/4/8 |
| 0x4046 | 0x64407e58 | 4 | 0x63f7e988 | 0x63f86697 | 0x64407e58/4/8 |
| 0x404d | 0x644084a0 | 4 | 0x63f7e9bb | 0x63f85a5a | 0x644084a0/4/8 |
| 0x4056 | 0x64408440 | 4 | 0x63f7ed71 | 0x63f86345 | 0x64408440/4/8 |
| 0x4057 | 0x64408438 | 4 | 0x63f7ec8f | 0x63f85f71 | 0x64408438/4/8 |
| 0x4058 | 0x644084a4 | 4 | 0x63f7ecc6 | 0x63f855af | 0x644084a4/4/8 0x644084a8/4/9 |
| 0x4059 | 0x6440843c | 1 | 0x63f7ecfe | 0x63f86374 | 0x6440843c/1/8 |
| 0x405b | 0x64407ead | 1 | 0x63f7edac | 0x63f8584c | 0x64407ead/1/8 |
| 0x4060 | 0x64408288 | 4 | 0x63f7ee23 | 0x63f85c33 | 0x64408288/4/8 |
| 0x4061 | 0x64408488 | 4 | 0x63f7ee9e | 0x63f85744 | 0x64408488/4/8 |
| 0x4062 | 0x64408490 | 4 | 0x63f7eedb | 0x63f860df | 0x64408490/4/8 |
| 0x4063 | 0x64407eb4 | 4 | 0x63f7ee5f | 0x63f860c4 | 0x64407eb4/4/8 |
| 0x406d | 0x64407e5c | 1 | 0x63f7fb51 | 0x63f855f1 | 0x64407e5c/1/8 |
| 0x406e | 0x64408470 | 4 | 0x63f7fb8d | 0x63f86774 | 0x64408470/4/8 |
| 0x406f | 0x64408474 | 4 | 0x63f7fbcf | 0x63f8673c | 0x64408474/4/8 |
| 0x4070 | 0x6440848c | 4 | 0x63f7fc12 | 0x63f858df | 0x6440848c/4/8 |
| 0x4071 | 0x64408498 | 4 | 0x63f7fc52 | 0x63f85b8f | 0x64408498/4/8 |
| 0x4072 | 0x64407eb8 | 4 | 0x63f7fc8f | 0x63f85f1f | 0x64407eb8/4/8 |
| 0x407a | 0x64408148 | 4 | 0x63f7fdcc | 0x63f867a2 | 0x64408148/4/8 |
| 0x407c | 0x6440809c | 4 | 0x63f7fe38 | 0x63f85d5b | 0x6440809c/4/8 |
| 0x407d | 0x6440814c | 4 | 0x63f7fe76 | 0x63f86459 | 0x6440814c/4/8 |
| 0x407f | 0x64407cf4 | 4 | 0x63f7feaf | 0x63f8661f | 0x64407cf4/4/8 |
| 0x4084 | 0x64407ec0 | 4 | 0x63f7fff0 | 0x63f85701 | 0x64407ec0/4/8 |
| 0x4085 | 0x6440816c | 4 | 0x63f7fff0 | 0x63f86140 | 0x6440816c/4/8 |
| 0x4087 | 0x64407cf8 | 4 | 0x63f8002c | 0x63f86250 | 0x64407cf8/4/8 |
| 0x4089 | 0x644080a0 | 4 | 0x63f80073 | 0x63f85a1a | 0x644080a0/4/8 |
| 0x408b | 0x64408164 | 4 | 0x63f800b5 | 0x63f8632e | 0x64408164/4/8 |
| 0x4098 | 0x64407ec8 | 4 | 0x63f80225 | 0x63f864e7 | 0x64407ec8/4/8 0x64407ecc/4/9 |
| 0x4099 | 0x64407ed0 | 4 | 0x63f8025c | 0x63f858f9 | 0x64407ed0/4/8 |
| 0x409c | 0x644082c0 | 4 | 0x63f805ac | 0x63f85b53 | 0x644082c0/4/8 |
| 0x40a5 | 0x644080bc | 4 | 0x63f8072f | 0x63f85fed | 0x644080bc/4/8 |
| 0x40a7 | 0x64408360 | 4 | 0x63f807b0 | 0x63f8556e | 0x64408360/4/8 |
| 0x40a8 | 0x64407eb1 | 1 | 0x63f8025c | 0x63f85522 | 0x64407eb1/1/8 |
| 0x40a9 | 0x64408364 | 4 | 0x63f807ee | 0x63f860aa | 0x64408364/4/8 |
| 0x40ac | 0x64407ed4 | 1 | 0x63f80965 | 0x63f85ec3 | 0x64407ed4/1/8 |
| 0x40ad | 0x64407d10 | 4 | 0x63f809a7 | 0x63f8593a | 0x64407d10/4/8 |
| 0x40ae | 0x64407d40 | 4 | 0x63f8025c | 0x63f86129 | 0x64407d40/4/8 |
| 0x40b0 | 0x64407d54 | 4 | 0x63f80a20 | 0x63f861d1 | 0x64407d54/4/8 |
| 0x40b2 | 0x64407dcc | 4 | 0x63f80a5c | 0x63f862d5 | 0x64407dcc/4/8 |
| 0x40b3 | 0x64407dd0 | 4 | 0x63f80a92 | 0x63f85c4a | 0x64407dd0/4/8 |
| 0x40b5 | 0x64408464 | 4 | 0x63f80b09 | 0x63f859ce | 0x64408464/4/8 |
| 0x40b7 | 0x64407e60 | 4 | 0x63f80b8f | 0x63f86017 | 0x64407e60/4/8 |
| 0x40be | 0x64407ed8 | 4 | 0x63f80c7c | 0x63f85795 | 0x64407ed8/4/8 |
| 0x40c9 | 0x644081a8 | 4 | 0x63f81399 | 0x63f86223 | 0x644081a8/4/8 |
| 0x40ca | 0x6440828c | 4 | 0x63f813d6 | 0x63f862b5 | 0x6440828c/4/8 |
| 0x40d0 | 0x64407dd4 | 4 | 0x63f8157e | 0x63f86572 | 0x64407dd4/4/8 |
| 0x40dc | 0x644081c4 | 4 | 0x63f818f4 | 0x63f85ca0 | 0x644081c4/4/8 |
| 0x40e4 | 0x6440817c | 4 | 0x63f81caf | 0x63f857ae | 0x6440817c/4/8 |
| 0x40e5 | 0x644081b0 | 4 | 0x63f81cee | 0x63f85a30 | 0x644081b0/4/8 |
| 0x40e6 | 0x64408180 | 4 | 0x63f81d2f | 0x63f856a0 | 0x64408180/4/8 |
| 0x40ed | 0x64407f00 | 4 | 0x63f82210 | 0x63f862e5 | 0x64407f00/4/8 |
| 0x40f7 | 0x6440847c | 4 | 0x63f824d4 | 0x63f86071 | 0x6440847c/4/8 |
| 0x40f9 | 0x64407f18 | 4 | 0x63f8250e | 0x63f856d4 | 0x64407f18/4/8 |
| 0x40fa | 0x64407f1c | 4 | 0x63f8254e | 0x63f864ff | 0x64407f1c/4/8 |
| 0x40fd | 0x64407d14 | 4 | 0x63f8260f | 0x63f864a2 | 0x64407d14/4/8 |
| 0x410b | 0x64408454 | 4 | 0x63f82a31 | 0x63f86651 | 0x64408454/4/8 |
| 0x410f | 0x644083d4 | 1 | 0x63f82ae6 | 0x63f86589 | 0x644083d4/1/8 |
| 0x4133 | 0x64408418 | 4 | 0x63f82d37 | 0x63f85e63 | 0x64408418/4/8 |
| 0x4134 | 0x64407d30 | 4 | 0x63f82deb | 0x63f8667a | 0x64407d30/4/8 |
| 0x4135 | 0x64408420 | 4 | 0x63f82d73 | 0x63f85504 | 0x64408420/4/8 |
| 0x4137 | 0x64407f50 | 4 | 0x63f82e2f | 0x63f865ca | 0x64407f50/4/8 |
| 0x4138 | 0x6440841c | 4 | 0x63f82db3 | 0x63f85953 | 0x6440841c/4/8 |

## Repeat the direct-policy checks

Save the following as `check_settings.py` and run `python check_settings.py /path/to/av-cam.bin docs/evidence/0772-avcam-additional-direct-setting-contracts.md`. The 432 cases start at the original dispatcher and stop on its return or the original logger entry.

```python
"""Original message-dispatch replay for explicitly named imaging handlers."""
import hashlib
from pathlib import Path
from struct import pack, unpack_from

import capstone
from unicorn import (
    UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
    UC_MEM_FETCH_UNMAPPED, UC_MEM_READ, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_R3, UC_ARM_REG_SP,
)

BASE, TABLE, POLICY = 0x635C6000, 0x645773C8, 0x63F8683E
DISPATCH, LOOKUP, POST, EVENT = 0x63BE0CD4, 0x63BDB174, 0x63BE06E0, 0x637B16C0
CHECKER, LOGGER, SETTINGS = 0x63DC41DE, 0x6393FF0C, 0x63BE0C7C
GOT_LOG, GOT_TASK = 0x645A6BE0, 0x645A2630
LOG_CTRL, TASK, EVENT_BYTE = 0x643334E8, 0x64408588, 0x6448703C
MESSAGE, STACK, RETURN = 0x10000000, 0x10001000, 0x10002000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CS = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)


def replay(image, cid, index, row, payload, existing, mutable, log, post_gate, task):
    _, handler, policy, checker = row
    handler, checker = handler & ~1, checker & ~1
    record = TABLE + 16 * index
    code = ((DISPATCH, 0x63BE0DF8), (LOOKUP, 0x63BDB1A8), (POST, 0x63BE0710),
            (EVENT, 0x637B16D0), (SETTINGS, 0x63BE0C88), (handler, handler+256),
            (checker, checker+(256)))
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    pages = {}
    writable = UC_PROT_READ | UC_PROT_WRITE

    def page_range(lo, hi, perm, source=True):
        for page in range(lo & ~0xfff, (hi+0xfff) & ~0xfff, 4096):
            if page in pages:
                assert pages[page] == perm
                continue
            pages[page] = perm
            vm.mem_map(page, 4096, perm)
            if source:
                vm.mem_write(page, image[page-BASE:page-BASE+4096])

    for lo,hi in code:
        page_range(lo,hi,UC_PROT_READ | UC_PROT_EXEC)
    page_range(TABLE,TABLE+16*285,writable)
    page_range(POLICY,POLICY+6*315,UC_PROT_READ)
    page_range(GOT_TASK,GOT_LOG+4,UC_PROT_READ)
    page_range(LOG_CTRL,LOG_CTRL+0xe1,writable,False)
    page_range(0x64407000,0x64409000,writable,False)
    page_range(EVENT_BYTE,EVENT_BYTE+1,writable,False)
    page_range(MESSAGE,MESSAGE+32,UC_PROT_READ,False)
    page_range(STACK,STACK+4096,writable,False)
    vm.mem_write(MESSAGE, bytes(payload))
    vm.mem_write(record+9, bytes([mutable]))
    vm.mem_write(LOG_CTRL+0x32, bytes([log]))
    vm.mem_write(LOG_CTRL+0xe0, bytes([post_gate]))
    if existing:
        for addr, width, value in existing:
            vm.mem_write(addr, value.to_bytes(width, "little"))
    vm.reg_write(UC_ARM_REG_R0, MESSAGE)
    vm.reg_write(UC_ARM_REG_R1, task)
    vm.reg_write(UC_ARM_REG_SP, STACK+0x800)
    vm.reg_write(UC_ARM_REG_LR, RETURN | 1)
    event = {"input":[payload.hex(), mutable, log, post_gate, hex(task)], "calls":[],
             "checker_reads":[], "handler_reads":[], "stores":[], "instructions":[]}
    phase = None

    def regs():
        return [hex(vm.reg_read(x)) for x in
                (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)]

    def stop(why, address):
        event["stop"] = [why, hex(address), hex(vm.reg_read(UC_ARM_REG_PC)), regs()]
        vm.emu_stop()

    def instruction(machine, address, size, _):
        nonlocal phase
        event["instructions"].append(hex(address))
        phase_name = {checker:"checker",handler:"handler",POST:"post",EVENT:"flag-event"}.get(address)
        if phase_name:
            phase = phase_name
            event["calls"].append([phase, hex(address), regs()[:2]])
        if not any(lo <= address < address+size <= hi for lo,hi in code):
            stop("code-boundary", address)
        elif address not in range(LOOKUP, 0x63BDB1A8):
            decoded = next(CS.disasm(image[address-BASE:address-BASE+size],address), None)
            if not decoded or decoded.mnemonic in ("svc", "smc", "hvc", "bkpt", "wfi", "wfe"):
                stop("unsupported-instruction", address)

    def memory(machine, access, address, size, value, _):
        end = address+size
        if STACK <= address < end <= STACK+4096:
            return
        if access == UC_MEM_READ:
            if phase in ("checker","handler") and (MESSAGE <= address < end <= MESSAGE+32 or
                                                     0x64407000 <= address < end <= 0x64409000):
                event[f"{phase}_reads"].append([hex(address - MESSAGE if MESSAGE <= address < MESSAGE+32 else address), size])
            if any(lo <= address < end <= hi for lo,hi in (
                    *code, (TABLE,TABLE+16*285), (POLICY,POLICY+6*315), (GOT_TASK,GOT_TASK+4),
                    (GOT_LOG,GOT_LOG+4), (MESSAGE,MESSAGE+32), (LOG_CTRL+0x32,LOG_CTRL+0x33),
                    (LOG_CTRL+0xe0,LOG_CTRL+0xe1), (0x64407000,0x64409000))):
                return
        elif (address,size) in ((TASK,4),(EVENT_BYTE,1),(record+9,1)) or \
                0x64407000 <= address < end <= 0x64409000:
            event["stores"].append([phase,hex(vm.reg_read(UC_ARM_REG_PC)),hex(address),size,hex(value & ((1 << (8 * size)) - 1))])
            return
        stop("memory-boundary", address)

    def invalid(machine, access, address, size, value, _):
        stop({RETURN:"returned", LOGGER:f"{phase}-logger"}.get(address,"unmapped-fetch")
             if access == UC_MEM_FETCH_UNMAPPED else "unmapped-access", address)
        return False

    vm.hook_add(UC_HOOK_CODE,instruction)
    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,memory)
    vm.hook_add(UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(DISPATCH | 1, 0, timeout=1_000_000, count=3600)
    except UcError as exc:
        if "stop" not in event:
            stop(str(exc), vm.reg_read(UC_ARM_REG_PC))
    if "stop" not in event:
        stop("limit", vm.reg_read(UC_ARM_REG_PC))
    return event


def check_matrix(image, evidence):
    table = struct.iter_unpack("<4I", image[TABLE-BASE:TABLE-BASE+285*16])
    commands = {row[0]: (i, row) for i, row in enumerate(table)}
    total = 0
    for line in evidence.splitlines():
        if not line.startswith("| 0x"):
            continue
        cid, addr, width, fmt, name, writes = [s.strip() for s in line.strip("|").split("|")]
        cid, addr, width, fmt, name = int(cid,16),int(addr,16),int(width),int(fmt,16),int(name,16)
        stores = [(int(a,16),int(b),int(c)) for a,b,c in (s.split("/") for s in writes.split())]
        idx,row = commands[cid]
        p = POLICY - BASE + 6*(cid-0x4000)
        assert image[p+4:p+6] == bytes([1,0])
        payload = bytearray(32)
        payload[2:4] = pack("<H",cid)
        payload[8:10] = bytes([0x87,0x51])
        for gate, old, task, post in [(1,0x87,12345,1),(1,0x17,12345,1),(0,0x17,12345,0),
                (2,0x17,0xbf0274,1),(255,0x17,12345,1)] + ([(1,0x12340087,12345,1)] if width==4 else []):
            event = replay(image,cid,idx,row,payload,[(addr,width,old)],gate,0,post,task)
            reason, at, pc, regs = event["stop"]
            actual=[(int(a,16),n,int(v,16)) for _,_,a,n,v in event["stores"]]
            expected=[(TASK,4,task)]
            kinds=[item[0] for item in event["calls"]]
            assert kinds[0] == "checker" and event["calls"][0][2] == [hex(MESSAGE),hex(gate)]
            if gate==1 and old!=payload[8]:
                assert reason=="checker-logger" and int(at,16)==LOGGER and kinds==["checker"]
                assert list(map(lambda x:int(x,16),regs))==[fmt,name,old,payload[8]]
            else:
                assert reason=="returned" and int(at,16)==RETURN and int(regs[0],16)==1
                assert kinds[:2]==["checker","handler"]
                expected.extend((address,n,payload[offset]) for address,n,offset in stores)
                if post and task!=0xbf0274:expected.append((TABLE+16*idx+9,1,0))
                if row[2]==0:expected.append((EVENT_BYTE,1,1))
            assert actual==expected,(hex(cid),actual,expected)
            total+=1
    return total

if __name__=="__main__":
    import struct
    import sys
    data=Path(sys.argv[1]).read_bytes()
    assert hashlib.sha256(data).hexdigest()==SHA
    count=check_matrix(data, Path(sys.argv[2]).read_text())
    assert count==432,count
    print(count,"dispatch cases passed")

```

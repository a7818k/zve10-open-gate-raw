# E0769 — Local dispatch contracts for 59 imaging settings

2026-11-28. The offline input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, at `0x635c6000`. All addresses below are guest virtual addresses. All input messages, initial settings and stacks used for execution are constructed fixtures.

Direct message dispatch replays build on the handler bodies in [E0767](0767-avcam-imaging-handler-stores.md) and [E0768](0768-avcam-zoom-focus-and-capture-handlers.md). For the original policy's direct branch with log-control bit 4 clear, the S1B entries specify the two callback arguments, input reads, conditional logging calls, exact setting stores and return/cleanup effects. The `SPEC_READY` classification is for this local dispatch contract. The logger implementation, alternate dispatch policies, transport framing and the eventual capture or display result are outside its scope.

For 23 commands the +12 callback immediately returns. For the remaining 36, a mismatch can reach the logger before any setter executes. The initial 1,802-case replay and an independent repeat agreed byte for byte. A further 131 cases exercised wide state and signed payloads, including the word 0x12345678 against request byte 0x78, a word with bit 31 set, and payload byte 0xf4. Of the 36 specialized callbacks, 28 compare a full-width word to a zero-extended byte, five sign-extend both bytes and three zero-extend both. Comparing only the low byte would give the wrong answer for the first 28. The original format may render a word as signed even when its register value is passed unchanged.

The original checker for 0x4013 reads word 0x64408380 for the comparison, then obtains the logged current value from 0x6440837c. The two-field handler for 0x4108 writes distinct words from message bytes +8 and +9. Event and mutable marker changes depend on the original row and task state. Each group below received the same direct-policy tests before promotion.

| Review slice | Command IDs |
| --- | --- |
| Timecode dispatch | `0x4010`, `0x4011`, `0x4012`, `0x4013`, `0x4014` |
| Picture profiles and color dispatch | `0x4039`, `0x403a`, `0x403b`, `0x403c`, `0x403d`, `0x403e`, `0x404e`, `0x4051` |
| Processing and white-balance dispatch | `0x4016`, `0x4017`, `0x4019`, `0x401a`, `0x40a0`, `0x410e`, `0x4131`, `0x4132` |
| Exposure and shutter dispatch | `0x4050`, `0x405d`, `0x405e`, `0x405f`, `0x406b`, `0x406c`, `0x40d5`, `0x40db`, `0x4105`, `0x4116` |
| Autofocus and subject detection dispatch | `0x4028`, `0x4054`, `0x405a`, `0x40d1`, `0x40e8`, `0x40ea`, `0x410c`, `0x4139`, `0x413a` |
| Lens and focus-assist dispatch | `0x40aa`, `0x4107`, `0x4117`, `0x411f`, `0x4124`, `0x4136` |
| Zoom and stabilization dispatch | `0x40cb`, `0x4103`, `0x4111`, `0x4112`, `0x4113`, `0x4114` |
| Frame rate and capture dispatch | `0x40e1`, `0x40eb`, `0x40ec`, `0x4108`, `0x410d`, `0x4120`, `0x4123` |

### Direct-dispatch verification

The standalone replay below verifies two representative ILCE-6400 2.00 command records in five cases. Run it from the checkout root with Capstone 5.0.7 and Unicorn 2.1.4 available to `.venv/bin/python`. Supply the path to the locally extracted `av-cam.bin` if it differs from the one shown. The script pins the 16,674,456-byte source and maps it at `0x635c6000`.

#### Replay policy and broader cohort

Start original Thumb execution at `0x63be0cd4` with r0 pointing at a 16-byte read-only synthetic message and r1 holding a synthetic task word. Message +2/+3 encodes the little-endian command ID. The handler data for this cohort uses +8, and 0x4108 additionally uses +9. Index the original table at `0x645773c8`, 285 rows of 16 bytes each. Assert the +12 callback receives the message and row byte +9, followed by the +4 handler receiving the same message. The six-byte dispatch-policy row is at `0x63f8683e + 6 × (id - 0x4000)`. Select policy bytes +4/+5 = 1/0 and keep log-control bit 4 clear. Vary handler logging via bit 0.

Use guest-private task, setting, log-control, stack, record-marker and event storage. Use allowlisted original instruction/data pages with a 3,600-instruction limit. The two accepted stop addresses are synthetic return `0x10002000` and original common logger entry `0x6393ff0c`. Each logger test captures its operands and preceding stores, then stops before executing it. Other unsupported code or memory stops fail qualification.

The full research replay covered **59 rows and 1,802 cases**. Payload tests cover 0x00, 0x01, 0x7f, 0x80 and 0xff. For 23 rows callback 0x63dc41de is a single Thumb `BX LR` with no state access. For 36 rows marker 1 plus changed payload reaches the mismatch logger before the setter; equal payload and markers 0, 2 and 255 proceed without that log. In row 0x4013 the compared u32 and logged current u32 come from 0x64408380 and 0x6440837c respectively. Original setter stores include u8/u32, unsigned and signed logger operands, the two independent payload fields in 0x4108, and modulo-256 counter cases. Completed direct dispatch returns r0=1, clears row byte +9 only when the object's +0xe0 byte is nonzero and the saved task differs from 0x00bf0274, and sets 0x6448703c to one only when row byte +8 is zero.

This verifies local message dispatch and setting state. Logger continuation is derived from original instructions. The replay ends at the logger boundary and leaves its internal services, alternate dispatcher policies, transport framing, supported menu enum values, downstream setting consumers and physical effects open. The test vectors describe the observed local ABI and do not establish an SDK or physical camera behavior.

#### Standalone discriminating cases

```sh
.venv/bin/python - firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin <<'PYTHON'
import hashlib
import struct
import sys
from pathlib import Path

import capstone as cs
import unicorn as u
from unicorn import arm_const as arm

image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456
assert hashlib.sha256(image).hexdigest() == (
    "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
)
base, table, policy = 0x635c6000, 0x645773c8, 0x63f8683e
dispatch, logger = 0x63be0cd4, 0x6393ff0c
msg, stack, ret = 0x10000000, 0x10001000, 0x10002000
control, task_slot, event = 0x643334e8, 0x64408588, 0x6448703c
rows = {row[0]: (index, row) for index, row in enumerate(
    struct.iter_unpack("<IIII", image[table-base:table-base+285*16]))
}
assert len(rows) == 285
md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
rw = u.UC_PROT_READ | u.UC_PROT_WRITE

for cid, current, mode, log, task in (
    (0x4013, 0x7f, 1, 0, 0x131313),  # mismatch reports a separate stored word
    (0x4013, 0x80, 1, 0, 0x131313),  # match returns via setter, no event write
    (0x4108, 0, 1, 0, 0x131313),     # no-op callback, two stores, cleanup and event
    (0x4108, 0, 1, 0, 0xbf0274),     # task exception preserves the marker
    (0x4108, 0, 1, 1, 0x131313),     # handler log sees both original payload fields
):
    index, (_, handler, flag, checker) = rows[cid]
    assert handler & 1 and checker & 1
    handler &= ~1
    checker &= ~1
    record = table + 16*index
    policy_row = policy+6*(cid-0x4000)
    assert image[policy_row-base+4:policy_row-base+6] == b'\x01\x00'
    if cid == 0x4108:
        assert checker == 0x63dc41de
        assert [(i.mnemonic, i.op_str) for i in md.disasm(
            image[checker-base:checker-base+2], checker)] == [('bx', 'lr')]
    code = [(dispatch, dispatch+0x124), (0x63bdb174, 0x63bdb1a8),
            (0x63be06e0, 0x63be0710), (0x637b16c0, 0x637b16d0),
            (0x63be0c7c, dispatch), (handler, handler+0x80),
            (checker, checker+(2 if cid == 0x4108 else 0x38))]
    rom_data = [(policy_row, policy_row+6), (0x645a2630, 0x645a2634),
                (0x645a6be0, 0x645a6be4)]
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {}

    def mapped(lo, hi, perm, original=False):
        for page in range(lo & ~0xfff, (hi+0xfff) & ~0xfff, 0x1000):
            if page in pages:
                assert pages[page] == perm
                continue
            pages[page] = perm
            vm.mem_map(page, 0x1000, perm)
            if original:
                vm.mem_write(page, image[page-base:page-base+0x1000])

    for lo, hi in code:
        mapped(lo, hi, u.UC_PROT_READ | u.UC_PROT_EXEC, True)
    for lo, hi in rom_data:
        mapped(lo, hi, u.UC_PROT_READ, True)
    mapped(table, table+285*16, rw, True)
    for addr in (msg, stack, control, task_slot, event):
        mapped(addr, addr+1, u.UC_PROT_READ if addr == msg else rw)
    data = bytearray(16)
    data[2:4] = struct.pack("<H", cid)
    data[8:10] = b'\x80\xff'
    vm.mem_write(msg, bytes(data))
    vm.mem_write(control+0x32, bytes([log]))
    vm.mem_write(control+0xe0, b'\x01')
    vm.mem_write(record+9, bytes([mode]))
    vm.mem_write(0x64408380, struct.pack("<I", current))
    vm.mem_write(0x6440837c, struct.pack("<I", 0x45))
    vm.reg_write(arm.UC_ARM_REG_R0, msg)
    vm.reg_write(arm.UC_ARM_REG_R1, task)
    vm.reg_write(arm.UC_ARM_REG_SP, stack+0x800)
    vm.reg_write(arm.UC_ARM_REG_LR, ret | 1)
    order, stops, writes = [], [], []
    args = lambda: tuple(vm.reg_read(r) for r in (
        arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3))

    def execute(machine, pc, size, _):
        assert any(lo <= pc < pc+size <= hi for lo, hi in code), hex(pc)
        insn = next(md.disasm(image[pc-base:pc-base+size], pc))
        assert insn.mnemonic not in ('svc', 'hvc', 'smc', 'bkpt', 'wfi', 'wfe')
        if pc in (checker, handler):
            order.append((pc, args()[:2]))

    def access(machine, kind, addr, size, value, _):
        end = addr+size
        if stack <= addr < end <= stack+4096:
            return
        if kind == u.UC_MEM_READ:
            assert any(lo <= addr < end <= hi for lo, hi in (
                *code, *rom_data, (table, table+285*16), (msg, msg+16),
                (control+0x32, control+0x33), (control+0xe0, control+0xe1),
                (task_slot, task_slot+4), (0x6440837c, 0x64408384))), (hex(addr), size)
        else:
            assert (addr,size) in ((task_slot,4),(event,1),(record+9,1),
                                   (0x64408380,4),(0x64408468,4),(0x6440846c,4))
            writes.append((addr, size, value))

    def unmapped(machine, kind, addr, size, value, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED and addr in (ret, logger), hex(addr)
        stops.append((addr, args()))
        return False

    vm.hook_add(u.UC_HOOK_CODE, execute)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, unmapped)
    try:
        vm.emu_start(dispatch | 1, 0, count=3600)
    except u.UcError as error:
        assert error.errno == u.UC_ERR_FETCH_UNMAPPED and len(stops) == 1, error
    assert len(stops) == 1
    stop, result = stops[0]
    assert order[0] == (checker, (msg, mode))
    assert writes[0] == (task_slot, 4, task)
    if cid == 0x4013 and current != data[8]:
        assert stop == logger and len(order) == 1
        assert result == (0x63f7d734, 0x63f865bb, 0x45, 0x80)
        assert writes == [(task_slot, 4, task)]
    else:
        assert len(order) == 2 and order[1][0] == handler and order[1][1][0] == msg
        expected = [(0x64408380, 4, 0x80)] if cid == 0x4013 else [
            (0x64408468, 4, 0x80), (0x6440846c, 4, 0xff)]
        if log:
            assert stop == logger and result[:3] == (0x63f83385, 0x80, 0xff)
        else:
            assert stop == ret and result[0] == 1
            if task != 0xbf0274:
                expected.append((record+9, 1, 0))
            if flag == 0:
                expected.append((event, 1, 1))
        assert writes[1:] == expected
    print(f"{cid:#06x}: {stop:#010x}, {len(order)} callbacks, {len(writes)} stores")
PYTHON
```

Expected output

```text
0x4013: 0x6393ff0c, 1 callbacks, 1 stores
0x4013: 0x10002000, 2 callbacks, 3 stores
0x4108: 0x10002000, 2 callbacks, 5 stores
0x4108: 0x10002000, 2 callbacks, 4 stores
0x4108: 0x6393ff0c, 2 callbacks, 3 stores
```

# E0776 — Local display, sample-format and RAW geometry contracts

Four imaging tags outside the LiroSeq mismatch family. Input is the extracted ILCE-6400 2.00 ORIL image at 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0759 supplied image provenance and the xref method. The SQLite index served as a lead. In particular, functions can begin before their indexed push, and the DepthMap path calls an ARM copy via BLX.

The original replay recorded 42 bounded cases using Unicorn 2.1.4. The public appendix has a separate representative test with no generated dependencies. The receipt uses explicit code windows and data ranges, a 700-instruction ceiling, original image pages and private constructed state. No logger return or external callback is synthesized.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| EVF | PS one-byte store and corresponding unsigned load | 8 | SPEC_READY |
| SFD_IN_A_SAMPLE | Tagged sample-state initialization and two-entry format selection including misses | 10 | SPEC_READY |
| ddl_idt_fopd_rcraw_calc_sgc | 12-byte geometry result and invalid-rate diagnostic call | 8 | SPEC_READY |
| DepthMap | Configuration paths and three invalid-input diagnostics with latch | 16 | DECOMPILED |

## EVF

Thumb 0x63a9d328 supplies base 0x644995ea. MOV before the indexed push copies original r0 into r1. STRB at 0x63a9d330 writes the low byte to base+0xc. The LDR at 0x63a9d332 selects the one EVF format at 0x63f69b21. The neighboring getter 0x63a9d318 returns the zero-extended byte at the same address. In this exact firmware the tail-called 0x63c154f4 saves r0–r3 temporarily, sets r0 to zero, restores SP and returns. Original execution reaches return even for full-width inputs 0x12345678 and 0xffffffff. PS hardware meaning remains outside this local contract.

## SFD sample-state formats

The initializer clears u32 offsets +4/+8 and three doublewords at +0x10/+0x18/+0x20. Bytes +0x0c..+0x0f are preserved. The format entry includes a literal load at 0x636539ec before its indexed push. Its GOT address 0x645a9ed8 contains 0x63ddde80, the original two-entry u32 table in (input[2],output[2]) order. Requests use full 32-bit r1/r2. Existing output at +4/+8 persists on a miss. The methods call the typed logger with r0=initialized singleton pointer and r1/r2/r3=0x57/2/6. The object contains a two-level pointer at +0. The category argument is the signed low byte of the u32 at +4 of the terminal object. Stack argument 4 indexes the tagged format. Four following u32 arguments give input and stored output for the format method. An independent replay runs both methods through return via the existing singleton guard and logger suppression branch at singleton+0x1908. Logger transport and first singleton construction remain separate dependencies.

## FOPD geometry

Both packed input halfwords are unsigned. Division by 2 or 4 is a right shift. The subtraction and UXTH give a reduced u16 S, and the unsigned comparison at 0x63767ef4 adds one to the upper halfword exactly when S<=15. The six stores at 0x63767f00..0x63767f10 write offsets +2,+0,+4,+6,+8,+0xa in that order, then return zero. The invalid-rate block computes the same divisor-four result before logging. Rates 0/3 stop at 0x637645e0 with the tagged format, original rate argument and a pristine result buffer. The statically observed normal continuation at 0x63767ef4 is the verified common output sequence. Probes cover S=15, S=16 and u16 underflow/wrap. The logger body is outside the geometry contract.

## DepthMap

The Thumb entry is 0x63b2d538. The original pointer 0x645a713c contains 0x64439f1e, with enable at +0x1e. Gated-off and zero-mode requests clear selection words 0x643d1810/0x643d1bcc. Valid modes 1/2 select (1,0)/(0,1), copy payload[+0xc] to 0x641e2dc0/0x641e2cec respectively, and save (scale,aspect) at 0x641e2e14/0x641e2dc4. Original ARM copy transfers eight bytes from +0x14 into 0x6443d4b2. The verified work is local state computation.

Enabled nonzero requests must have scale and aspect in 0..2. Their tests precede mode validation. Latch byte 0x6449a977 holds scale/aspect/mode masks 1/2/4. First-error trials stop before original 0x637645e0 with format and bad u32 in r0/r1. Instructions at 0x63b2d580, 0x63b2d5a8 and 0x63b2d61e after a normal logger return reload the latch and set the mask. An already-set bit suppresses the logger. The original suppressed scale/aspect paths return 1 and preserve the mode selections. The invalid-mode path clears both selects before returning 1. First-occurrence logger execution, downstream consumers and hardware effects remain open.

### Standalone verification for the EVF byte and RAW geometry

From the checkout root, supply the locally extracted ILCE-6400 2.00 firmware image and a Python environment with Unicorn 2.1.4. This preserves the original code, loads only explicit original code pages and private state, and bounds execution to each helper. It verifies two original helper contracts. The broader sample-format and DepthMap findings require their separate case matrices.

```sh
.venv/bin/python - firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import unpack
from sys import argv
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP, UC_ARM_REG_LR,
)

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base, stack, sentinel, buf = 0x635c6000, 0x10000000, 0x10001000, 0x10002000

def run(entry, args, code, target, size, log=None, boundary=None):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {start & ~0xfff for start, end in code}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data[page-base:page-base+4096])
    for page in (stack, target & ~0xfff):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(target, b'\xcc'*size)
    for reg, val in zip((UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2), args):
        vm.reg_write(reg, val)
    vm.reg_write(UC_ARM_REG_SP, stack+0x800)
    vm.reg_write(UC_ARM_REG_LR, sentinel|1)
    offers, stops = [], []

    def instructions(machine, pc, n, _):
        assert any(start <= pc < pc+n <= end for start, end in code), hex(pc)
        if pc == log:
            offers.append((vm.reg_read(UC_ARM_REG_R0),vm.reg_read(UC_ARM_REG_R1)))

    def reads(machine, access, addr, n, value, _):
        end = addr+n
        assert stack <= addr < end <= stack+4096 or any(
            start <= addr < end <= stop for start, stop in code
        ), (hex(addr),n)

    def writes(machine, access, addr, n, value, _):
        assert stack <= addr < addr+n <= stack+4096 or target <= addr < addr+n <= target+size

    def boundary_check(machine, kind, addr, n, value, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED and addr in (sentinel, boundary), hex(addr)
        stops.append((addr,vm.reg_read(UC_ARM_REG_R0),vm.reg_read(UC_ARM_REG_R1)))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instructions)
    vm.hook_add(u.UC_HOOK_MEM_READ,reads)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,writes)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,boundary_check)
    try:
        vm.emu_start(entry|1,0,count=96)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    assert len(stops)==1
    return stops[0],offers,bytes(vm.mem_read(target,size))

code = [(0x63a9d328,0x63a9d344),(0x63c154f4,0x63c154fc)]
stop,log,output = run(code[0][0], (0x12345678,0,0), code, 0x644995f6, 1, log=0x63c154f4)
assert stop[:2] == (sentinel,0) and log == [(0x63f69b21,0x12345678)] and output == b'\x78'
print("EVF: low byte stored; full argument passed to packaged printer; r0=0")

code = [(0x63767ec8,0x63767f18)]
for width, height, rate, words in ((65,7,4,(15,8,0,0,15,6)),
                                    (68,5,4,(16,5,0,0,16,4)),
                                    (0,0,2,(65535,0,0,0,65535,65535))):
    stop,_,output = run(code[0][0], ((height<<16)|width,rate,buf),code,buf,12)
    assert stop[:2] == (sentinel,0) and unpack("<6H",output) == words
stop,_,output = run(code[0][0], ((3<<16)|9,3,buf),code,buf,12,boundary=0x637645e0)
assert stop == (0x637645e0,0x63eed0a6,3) and output == b'\xcc'*12
print("FOPD: threshold and underflow match; invalid rate reaches logger before writes")
PYTHON
```

The accepted stop addresses are the synthetic LR return sentinel and the original unsupported-rate logger entry. Invalid-rate output following a normal logger return is derived from the shared original result sequence. The standalone replay leaves logger internals and camera effects open.

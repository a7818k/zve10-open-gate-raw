# E0781 — Face detection, AF area and still/movie setting boundaries

2026-11-28. The offline input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, at `0x635c6000`. All addresses below are guest virtual addresses. All input messages, initial settings and stacks used for execution are constructed fixtures.

| Review slice | Command IDs |
| --- | --- |
| Image formatting and white balance | `0x4000`, `0x401b`, `0x4036`, `0x4052`, `0x40d2`, `0x40d4` |
| Face detection, AF area and hold | `0x4004`, `0x4029`, `0x402a`, `0x408c`, `0x4122`, `0x412d` |

The pinned ILCE-6400 2.00 av-cam.bin is 16,674,456 bytes with SHA-256
90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.
Code uses ORIL base 0x635c6000. The runs use Python 3.15.2, Unicorn 2.1.4
and Capstone 5.0.7, original byte windows, 64 private message bytes, a
private stack and settings storage. Policy 1/0 cases start at the original
dispatcher. Policy 1/1 cases start at the original handler or checker
according to the reported test. This avoids substituting an unsupported
dispatcher route. No service returns are injected.

The two fully recovered local contracts are Face Detection Mode (0x4004)
and AF Area (0x4029). Face Detection Mode has a no-op checker at
0x63dc41d0. The original selector handling was checked for every one of
the 256 byte values, two auxiliary-message states and both log settings.
The face mode changes nine byte or word fields. The body maps selector 0
and 5 to mode zero, treats selector 5 as the alternate-enable case and
uses mode 2 for selector 2. Other nonzero selectors use mode 0 for value 1
and mode 1 otherwise. It always copies message byte +9 and stores
whether +0x0a equals 1. The fourth diagnostic operand is passed on the
stack. The log-clear path returns through the original task/marker logic.

AF Area compares ten pairs on marker 1. Separate current and request
mismatches were replayed for every comparison. The exact format pointer,
original checker-name pointer and both operand registers were verified
before entering the common logger. The setter copies 15 values with
individual widths from message +8 through +0x1c. The original conditional
store at 0x63bde16c increments byte 0x64408209 modulo 256 only when the
previous area word at 0x64408104 is nonzero and differs from message +8.
The full diagnostic registers and additional stack operands were checked.
The log-clear setter returns r0=1 through the original event path.
AF Area with Comparison (0x412d) shares those checker fields and store
values, adds the byte at 0x64408124 and stops at original 0x63bdfce0.

The partial observations retain original call boundaries:

| Row | Observed boundary |
| --- | --- |
| 0x4000 Movie Format | Four verified checker fields. Setter passes +9 to original 0x63d3aaca. Format acceptance remains open. |
| 0x401b Capture Mode | Five verified checker fields. Setter supplies r0=0 only for selector 0x19, otherwise r0=1, to 0x638a2f00. |
| 0x402a AF Mode | Three verified checker fields. Setter first reaches original 0x638614a0. |
| 0x4036 Still Format | Four verified checker fields and four independent word stores. Log-clear path stops at 0x63bdf5e8. |
| 0x4052 Request Custom WB Data | Pending byte, previous sample byte and channel word written before 0x63bdfce0. |
| 0x408c Focus Hold | Local getter plus original conditional call. Release with old hold=1 and the getter flag set reaches 0x638ea4cc before any store. |
| 0x4122 Movie AF Refocus | Fixture object flag selects local coordinates and wrapping counter versus a stack-record call to 0x63b13848. |
| 0x40d2 APS-C mode | Private dependent object determines whether the setter stores request byte +8 or zero. Call 0x63d403e0 receives (4, 0x2039, effective value, 0xff). |
| 0x40d4 Imager frame size | Same local gate, distinct state word and caller argument (4, 0x203b, effective value, 0xff). |
| 0x412d AF Area with Comparison | Stores the common AF-area fields and comparison flag before 0x63bdfce0. |

The APS-C, frame-size and refocus object links are constructed inputs to
the original getter, without a claim about runtime object initialization.
0x4109 remains UNMAPPED. Its first original helper at 0x638e8538 precedes
any command-specific state effect in the tested runs. The 12 scored rows
add 0.3158 percentage points using the command weight and fixed denominator.

## Standalone AF-area counter discriminator

Use the supplied image with Unicorn 2.1.4. This sample enters only the
original log-clear setter, tests three counter paths and observes the
Thumb return sentinel. The complete cohort also executes the original
dispatcher and checks the full write sequence and checker operands.

```sh
python - /path/to/av-cam.bin <<'PY'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn import arm_const as a

data=Path(argv[1]).read_bytes()
assert sha256(data).hexdigest()=="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base,table,got=0x635c6000,0x645773c8,0x645a6be0
row=next(row for i in range(285) if (row:=unpack_from("<4I",data,table-base+16*i))[0]==0x4029)
assert row==(0x4029,0x63bde14d,0,0x63bd7409)
entry=row[1]&~1
ctrl=unpack_from("<I",data,got-base)[0]
assert ctrl==0x643334e8
msg,stack,ret=0x10000000,0x10001000,0x10002000
rw=u.UC_PROT_READ|u.UC_PROT_WRITE
for old,incoming,expected in ((0,3,255),(3,3,255),(2,3,0)):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for lo,sz,prot,original in (
        (entry&~4095,4096,u.UC_PROT_READ|u.UC_PROT_EXEC,True),
        (got&~4095,4096,u.UC_PROT_READ,True),
        (ctrl&~4095,4096,u.UC_PROT_READ,False),
        (msg,4096,u.UC_PROT_READ,False),(stack,4096,rw,False),
        (0x64408000,4096,rw,False),
    ):
        vm.mem_map(lo,sz,prot)
        if original: vm.mem_write(lo,data[lo-base:lo-base+sz])
    vm.mem_write(msg+8,bytes([incoming]))
    vm.mem_write(0x64408104,pack("<I",old))
    vm.mem_write(0x64408209,b"\xff")
    for reg,v in ((a.UC_ARM_REG_R0,msg),(a.UC_ARM_REG_LR,ret|1),
                  (a.UC_ARM_REG_SP,stack+0x800)):
        vm.reg_write(reg,v)
    def bounded(machine,pc,size,_):
        assert entry<=pc and pc+size<=0x63bde242
    vm.hook_add(u.UC_HOOK_CODE,bounded)
    try:
        vm.emu_start(row[1],0,count=180)
    except u.UcError as e:
        assert e.errno==u.UC_ERR_FETCH_UNMAPPED
        assert vm.reg_read(a.UC_ARM_REG_PC)==ret
    else:
        raise AssertionError("Missing original return")
    assert vm.reg_read(a.UC_ARM_REG_R0)==1
    assert vm.mem_read(0x64408104,4)==pack("<I",incoming)
    assert vm.mem_read(0x64408209,1)==bytes([expected])
print("AF-area counter leaves zero/equal previous area alone and wraps on change")
PY
```

The full replay uses selector 0, 1, 2, 5, 0x19, 0x80 and 0xff, both output
states of each supported local gate and both original log paths. The face
detection command additionally checks every selector with two auxiliary
values. Checker fixtures vary marker 0, 1, 2 and 255. Unsupported calls
and instruction limits are recorded as stops. Logger implementation,
transport framing, runtime object ownership, optics consumers and
physical camera behavior remain outside the verified contracts.

## Replay matrix and raw rows

A second run reproduced the survey, qualification logs and proposals byte for byte.
There were 364 selector/fixture survey cases and 1,140 additional qualification cases.
Every tested partial either captures a verified checker branch or shows an original settings
effect before its unresolved callee. The remaining first-helper control is left unmapped.

| Command | Row VA | Handler | Flag | Checker | State | Survey / qualification |
| --- | --- | --- | ---: | --- | --- | ---: |
| 0x4000 | 0x645773c8 | 0x63bdfd41 | 0 | 0x63bd6735 | LOCATED | 28 / 12 |
| 0x4004 | 0x64577418 | 0x63bdf05d | 1 | 0x63dc41d1 | SPEC_READY | 28 / 1024 |
| 0x401b | 0x645775b8 | 0x63be0f35 | 1 | 0x63bd6f3d | LOCATED | 28 / 14 |
| 0x4029 | 0x64577688 | 0x63bde14d | 0 | 0x63bd7409 | SPEC_READY | 28 / 24 |
| 0x402a | 0x64577698 | 0x63bdf9a5 | 0 | 0x63bd7571 | LOCATED | 28 / 10 |
| 0x4036 | 0x645776e8 | 0x63be0a7d | 0 | 0x63bd769d | LOCATED | 28 / 12 |
| 0x4052 | 0x64577858 | 0x63be0329 | 1 | 0x63bd7b8d | LOCATED | 28 / 6 |
| 0x408c | 0x64577b68 | 0x63bdf93d | 0 | 0x63bd89bd | LOCATED | 28 / 6 |
| 0x4122 | 0x64577f48 | 0x63bdf6c5 | 0 | 0x63bd9969 | LOCATED | 28 / 8 |
| 0x40d2 | 0x64577f58 | 0x63be0e9d | 0 | 0x63bd99c9 | LOCATED | 28 / 0 |
| 0x40d4 | 0x64577f68 | 0x63be0e01 | 0 | 0x63bd9a65 | LOCATED | 28 / 0 |
| 0x412d | 0x645784b8 | 0x63be00fd | 0 | 0x63bd7409 | LOCATED | 28 / 24 |

## Checker comparisons

Current addresses are guest virtual addresses. Request offsets are relative to the message.
Both mismatch sides stop before the original logger with the format and checker-name pointers
and the current and request values. Signed loads and independent wider words are kept intact.

| Command | Compare PC | Current | Request | Format | Name |
| --- | --- | --- | --- | --- | --- |
| 0x4000 | 0x63bd677e | 0x64407c64 u32 | +0x8 u8 | 0x63f7d210 | 0x63f866bd |
| 0x4000 | 0x63bd6798 | 0x64407c68 u32 | +0x9 u8 | 0x63f7d249 | 0x63f866bd |
| 0x4000 | 0x63bd67ae | 0x64407c70 u32 | +0xa u8 | 0x63f7d27f | 0x63f866bd |
| 0x4000 | 0x63bd67c4 | 0x64407c74 u32 | +0xd u8 | 0x63f7d2ba | 0x63f866bd |
| 0x401b | 0x63bd6f52 | 0x64407cd0 u32 | +0x8 u8 | 0x63f7dbd2 | 0x63f863b8 |
| 0x401b | 0x63bd6f68 | 0x64407cc8 u32 | +0x9 u8 | 0x63f7d5e1 | 0x63f863b8 |
| 0x401b | 0x63bd6f7e | 0x64407cd4 u32 | +0xa u8 | 0x63f7dc07 | 0x63f863b8 |
| 0x401b | 0x63bd6f92 | 0x64407cb8 u32 | +0xb u8 | 0x63f7dc43 | 0x63f863b8 |
| 0x401b | 0x63bd6fba | 0x64407cc0 u32 | +0xc u32 | 0x63f7d619 | 0x63f863b8 |
| 0x4029 | 0x63bd7420 | 0x64408104 u32 | +0x8 u8 | 0x63f7e25f | 0x63f866d1 |
| 0x4029 | 0x63bd7436 | 0x64408108 u32 | +0x11 u8 | 0x63f7e293 | 0x63f866d1 |
| 0x4029 | 0x63bd7452 | 0x644080e8 u16 | +0x9 u16 | 0x63f7e2cb | 0x63f866d1 |
| 0x4029 | 0x63bd746e | 0x644080ea u16 | +0xb u16 | 0x63f7e2fd | 0x63f866d1 |
| 0x4029 | 0x63bd748a | 0x6440810c u16 | +0xd u16 | 0x63f7e32f | 0x63f866d1 |
| 0x4029 | 0x63bd74a6 | 0x6440810e u16 | +0xf u16 | 0x63f7e370 | 0x63f866d1 |
| 0x4029 | 0x63bd74c2 | 0x64408110 u16 | +0x14 u16 | 0x63f7e3b4 | 0x63f866d1 |
| 0x4029 | 0x63bd74de | 0x64408112 u16 | +0x12 u16 | 0x63f7e3fb | 0x63f866d1 |
| 0x4029 | 0x63bd74f4 | 0x644081dc u32 | +0x16 u8 | 0x63f7e440 | 0x63f866d1 |
| 0x4029 | 0x63bd750a | 0x644081e8 u32 | +0x17 u8 | 0x63f7e476 | 0x63f866d1 |
| 0x402a | 0x63bd7586 | 0x64408170 u32 | +0x8 u8 | 0x63f7e4bb | 0x63f86600 |
| 0x402a | 0x63bd759c | 0x644080c4 u32 | +0x8 u8 | 0x63f7e4f3 | 0x63f86600 |
| 0x402a | 0x63bd75b2 | 0x64408178 u32 | +0x9 u8 | 0x63f7e527 | 0x63f86600 |
| 0x4036 | 0x63bd76b0 | 0x64407cb0 u32 | +0x9 u8 | 0x63f7e649 | 0x63f86270 |
| 0x4036 | 0x63bd76c4 | 0x64407cb4 u32 | +0xa u8 | 0x63f7e680 | 0x63f86270 |
| 0x4036 | 0x63bd76d8 | 0x64407ca4 u32 | +0x8 u8 | 0x63f7e6bc | 0x63f86270 |
| 0x4036 | 0x63bd76ec | 0x64407cbc u32 | +0xb u8 | 0x63f7e6f6 | 0x63f86270 |
| 0x4052 | 0x63bd7ba0 | 0x644082b8 u32 | +0x8 u8 | 0x63f7ec4d | 0x63f8652c |
| 0x408c | 0x63bd89d0 | 0x64408168 u32 | +0x8 u8 | 0x63f800f3 | 0x63f86318 |
| 0x4122 | 0x63bd9984 | 0x64408204 u16 | +0x8 u16 | 0x63f81644 | 0x63f85b37 |
| 0x4122 | 0x63bd99a0 | 0x64408206 u16 | +0xa u16 | 0x63f8167f | 0x63f85b37 |
| 0x412d | 0x63bd7420 | 0x64408104 u32 | +0x8 u8 | 0x63f7e25f | 0x63f866d1 |
| 0x412d | 0x63bd7436 | 0x64408108 u32 | +0x11 u8 | 0x63f7e293 | 0x63f866d1 |
| 0x412d | 0x63bd7452 | 0x644080e8 u16 | +0x9 u16 | 0x63f7e2cb | 0x63f866d1 |
| 0x412d | 0x63bd746e | 0x644080ea u16 | +0xb u16 | 0x63f7e2fd | 0x63f866d1 |
| 0x412d | 0x63bd748a | 0x6440810c u16 | +0xd u16 | 0x63f7e32f | 0x63f866d1 |
| 0x412d | 0x63bd74a6 | 0x6440810e u16 | +0xf u16 | 0x63f7e370 | 0x63f866d1 |
| 0x412d | 0x63bd74c2 | 0x64408110 u16 | +0x14 u16 | 0x63f7e3b4 | 0x63f866d1 |
| 0x412d | 0x63bd74de | 0x64408112 u16 | +0x12 u16 | 0x63f7e3fb | 0x63f866d1 |
| 0x412d | 0x63bd74f4 | 0x644081dc u32 | +0x16 u8 | 0x63f7e440 | 0x63f866d1 |
| 0x412d | 0x63bd750a | 0x644081e8 u32 | +0x17 u8 | 0x63f7e476 | 0x63f866d1 |

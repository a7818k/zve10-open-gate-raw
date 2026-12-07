# E1836 — Encoder bit-rate and quality report fields

The packaged ILCE-6400 v2.00 `av-cam.bin` is 16,674,456 bytes
at `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The S9R `QoS` and `OPTION` tags are UNMAPPED on main
`c77649739d8f`. The raw image contains 19 and 18 bracketed
occurrences respectively, matching the corrected image index.

The earlier [E1812 result](1812-avcam-high-rate-frame-report-fields.md) remains the attainable nominal coverage
for `TIMING120p` and `TIMING240p`. Each has one normal label
already verified. The other three formats in each tag describe
unexpected thumbnail/cut marking or unexpected sync ID. No timing
source or diagnostic-error path is exercised here.

## Bit-rate conversion report

The two nominal `QoS` formats come from
`enc/imola_enc_qos_param.cpp` at `0x63f462a4` in original
function `0x639c9fc4`.

| Type | Original slice start | BL to `0x63d5ad58` | Format | Prior word at r4 |
| --- | --- | --- | --- | --- |
| Target | `0x639ca0e0` | `0x639ca108` | `0x63f4634f` | `+0x14` |
| Trace | `0x639ca174` | `0x639ca19c` | `0x63f463b3` | `+0x1c` |

With live fields `n` in r1 and `e` in r2, each window calculates
`(n+1) << (6+e)` in the tested non-overflowing range. The report's
prior, calculated, mantissa and exponent words go to incoming
reporter `sp+0x14,+0x18,+0x1c,+0x20`. The original source
line is 219 or 237. The 64 cases independently vary all three
numerical inputs. Field extraction, accepted codec settings
and the encoded bit rate remain outside the replay.

## Quality fields in the OPTION report group

Within original `0x63a82740`, each slice enters immediately
after its nominal selection or the preceding report. Incoming
`r5` addresses the fields and `r4` addresses a private setting
record. Six target-size numerators are printed as unsigned
zero-extended bytes. Six quantizer differences use the same
raw byte writes but sign-extend before the logger at
`0x63c154f4`. The latter formats use hexadecimal conversion.

| Fields in emitted order | Input offsets | Record write offsets | Original report calls |
| --- | --- | --- | --- |
| targetSize Min2/Min1/Min0/Max0/Max1/Max2 Nume | 08, 09, 0a, 0e, 0d, 0c | 23c, 23d, 23e, 242, 241, 240 | 63a827ce, 63a827dc, 63a827ea, 63a827fe, 63a8280c, 63a8281a |
| iqscale Min2/Min1/Min0/Max0/Max1/Max2 Diff | 10, 11, 12, 16, 15, 14 | 244, 245, 246, 24a, 249, 248 | 63a8283a, 63a8284a, 63a8285a, 63a82870, 63a82880, 63a82890 |

Offsets are hexadecimal. The six unsigned formats use eight
fixtures each, including 0x7f, 0x80, 0xfe and 0xff. The six signed
formats use four fixtures each, including 0xf8 and 0xff. These
fixtures distinguish zero extension from sign extension in the
report operands while checking the raw byte stores. The verifier
also checks adjacent writes encountered before the tested calls.
Each slice stops before the original reporter. Earlier selection,
downstream application, and actual image quality remain outside
the replay.

Two of 19 QoS formats and 12 of 18 OPTION formats are verified.
Both tags support LOCATED. There is no command, function, or
timing-tag change.

## Reproduction

Run with Python 3.15.2 and Unicorn 2.1.4.

```sh
python verify.py /path/to/av-cam.bin > receipt.json
python verify.py /path/to/av-cam.bin > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

The 136 cases comprise 64 QoS, 48 unsigned OPTION and 24 signed
OPTION cases. They verify exact call sites, allowed data reads
and ordered stores. Both receipts have SHA-256
`b5c930cc821b3b3b6a62d024ec72363e66e23e5fa59b10eec6de699311d81629`.

### verify.py

```python
"""Replay nominal encoder bit-rate and quality-report operand preparation."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
from sys import argv

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, SOURCE, STATE = 0x10000000, 0x10001000, 0x10002000
SP = STACK+0x800
R = [getattr(a,f"UC_ARM_REG_R{i}") for i in range(13)]


def run(image,start,call,report,fixture,seeds,reads,writes):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {start&~4095,report&~4095,*(addr&~4095 for addr,_ in reads if addr>=BASE)}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,permission in ((STACK,u.UC_PROT_READ|u.UC_PROT_WRITE),
                            (SOURCE,u.UC_PROT_READ),(STATE,u.UC_PROT_READ|u.UC_PROT_WRITE)):
        vm.mem_map(page,4096,permission)
    for addr,data in fixture:
        vm.mem_write(addr,data)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    for index,value in seeds.items():
        vm.reg_write(R[index],value)
    pcs,observed,stored = [],[],[]

    def code(cpu,pc,width,_):
        pcs.append(pc)
        if pc == report:
            cpu.emu_stop()
        else:
            assert start <= pc and pc+width <= call+4,hex(pc)

    def read(cpu,kind,addr,width,value,_):
        assert (addr,width) in reads,(hex(addr),width)
        observed.append((addr,width))

    def write(cpu,kind,addr,width,value,_):
        stored.append((addr,width,value&((1<<(width*8))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ,read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    vm.emu_start(start|1,0,count=48)
    assert pcs[-2:] == [call,report]
    assert vm.reg_read(a.UC_ARM_REG_LR) == (call+4)|1 and vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert observed == reads and stored == writes
    return [vm.reg_read(reg) for reg in R[:4]], list(unpack("<9I",vm.mem_read(SP,36)))


def cstring(image,address):
    start = address-BASE
    return image[start:image.index(b"\0",start)]


def qos(image):
    assert cstring(image,0x63f462a4) == b"enc/imola_enc_qos_param.cpp"
    out = []
    for start,call,pool,offset,line,fmt,label in (
            (0x639ca0e0,0x639ca108,0x639ca320,0x14,0xdb,0x63f4634f,"Target"),
            (0x639ca174,0x639ca19c,0x639ca330,0x1c,0xed,0x63f463b3,"Trace")):
        source = 0x63f462a4
        assert cstring(image,fmt) == f"[IMLQOSPRM ][QoS]Conv {label}BitRate:%d->%d[(%d+1)*2^(6+%d)]".encode()
        for n,exp,old in product((0,1,127,1023),(0,1,4,7),(57600,67201)):
            converted = (n+1)<<(6+exp)
            stack = [0,0,source,line,fmt,old,converted,n,exp]
            writes = [(SP+4*i,4,stack[i]) for i in (8,2,3,7,4,5,6)]
            regs,actual = run(image,start,call,0x63d5ad58,
                    [(STATE+offset,pack("<I",old))],{0:0x11,1:n,2:exp,4:STATE},
                    [(pool,4),(pool+4,4),(STATE+offset,4)],writes)
            assert regs == [0x11,0x68,2,2] and actual == stack
            out.append(dict(kind=label,n=n,exp=exp,prior=old,call=call,args=regs,stack=actual))
    return out


# start, call, literal, format, byte source offset, byte store offset, extra store
OPTIONS = (
    (0x63a827c0,0x63a827ce,0x63a828d4,0x63f60a1a,8,0x23c,(None,0x235)),
    (0x63a827d2,0x63a827dc,0x63a828d8,0x63f60a4d,9,0x23d,None),
    (0x63a827e0,0x63a827ea,0x63a828dc,0x63f60a80,10,0x23e,None),
    (0x63a827ee,0x63a827fe,0x63a828e0,0x63f60ab3,14,0x242,(11,0x23f)),
    (0x63a82802,0x63a8280c,0x63a828e4,0x63f60ae6,13,0x241,None),
    (0x63a82810,0x63a8281a,0x63a828e8,0x63f60b19,12,0x240,None),
    (0x63a8282a,0x63a8283a,0x63a828ec,0x63f60b4c,16,0x244,(None,0x236)),
    (0x63a8283e,0x63a8284a,0x63a828f0,0x63f60b83,17,0x245,None),
    (0x63a8284e,0x63a8285a,0x63a828f4,0x63f60bba,18,0x246,None),
    (0x63a8285e,0x63a82870,0x63a828f8,0x63f60bf1,22,0x24a,(19,0x247)),
    (0x63a82874,0x63a82880,0x63a828fc,0x63f60c28,21,0x249,None),
    (0x63a82884,0x63a82890,0x63a82900,0x63f60c5f,20,0x248,None),
)


def options(image):
    out = []
    for index,(start,call,pool,fmt,offset,destination,extra) in enumerate(OPTIONS):
        label = (("targetSizeMin2Nume","targetSizeMin1Nume","targetSizeMin0Nume",
                  "targetSizeMax0Nume","targetSizeMax1Nume","targetSizeMax2Nume")[index] + "=%d"
                 if index < 6 else ("iqscaleMin2Diff","iqscaleMin1Diff","iqscaleMin0Diff",
                  "iqscaleMax0Diff","iqscaleMax1Diff","iqscaleMax2Diff")[index-6]+"   =0x%02x")
        assert cstring(image,fmt) == f"[SFRA][RATECONTROL][OPTION]  {label}".encode()
        values = (1,7,19,31,0x7f,0x80,0xfe,0xff) if index < 6 else (0,3,0xf8,0xff)
        for value in values:
            fields = [(SOURCE+offset,bytes([value]))]
            reads = [(SOURCE+offset,1),(pool,4)]
            expected_writes = [(STATE+destination,1,value)]
            if extra is not None:
                extra_offset,extra_dest = extra
                if extra_offset is not None:
                    fields.append((SOURCE+extra_offset,b"\x56"))
                    reads.insert(0,(SOURCE+extra_offset,1))
                expected_writes.insert(0,(STATE+extra_dest,1,1 if extra_offset is None else 0x56))
            regs,_ = run(image,start,call,0x63c154f4,fields,{3:1,4:STATE,5:SOURCE},
                         reads,expected_writes)
            operand = value|0xffffff00 if index>=6 and value>=128 else value
            assert regs[:2] == [fmt,operand]
            out.append(dict(call=call,format=fmt,byte=value,operand=operand,writes=expected_writes))
    return out


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image = Path(argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    assert image.count(b"[QoS]") == 19 and image.count(b"[OPTION]") == 18
    print(json.dumps(dict(image_sha256=SHA,qos=qos(image),options=options(image)),separators=(",",":")))
```

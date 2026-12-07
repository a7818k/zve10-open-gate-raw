# E1785 — Manual restoration and memory-recall settings

The original ILCE-6400 2.00 av-cam.bin is 16,674,456 bytes with SHA-256
90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.
The image base is 0x635c6000. Full direct-dispatch tests use Python 3.15.2,
Unicorn 2.1.4 and Capstone 5.0.7. Messages, task state, event storage
and settings are private fixtures. The two commands run under original
policy 1/0 with dispatch log-control bit 4 clear.

| Command | Row VA | Thumb setter | Flag | Thumb checker |
| --- | --- | --- | ---: | --- |
| 0x4093 Restore Manual Value | 0x64577bc8 | 0x63bdce01 | 0 | 0x63dc41df |
| 0x4119 Memory Recall status | 0x64578378 | 0x63bdb595 | 0 | 0x63dc41df |

Both original checkers execute BX LR without a payload or settings read.
Restore Manual Value takes no payload fields and stores byte 1 at
0x64407ec6 from PC 0x63bdce0a. Its first logger at PC 0x63bdce22 receives
the original format and argument 1. Memory Recall status copies message
bytes +8, +9 and +0xa to 0x64407f44..0x64407f46 and assembles two
little-endian halfwords from +0xb and +0xd for 0x64407f48 and 0x64407f4a.

Memory Recall's first logger at 0x63bdb5da receives its original format
and request byte +8. The original continuation independently tests
log bit 0 before each of the next four calls at 0x63bdb5f4, 0x63bdb60e,
0x63bdb628 and 0x63bdb642. Their original request values are recovered
from the four stored destinations, as shown by the two LDRB and two
LDRH instructions immediately before the calls. That continuation is
verified from instructions. The replay never substitutes a logger
return. The log-clear path returns r0=1 and follows the existing
task and marker rule, setting event byte 0x6448703c for both commands.

The original AF Lock On Range row 0x4121 is a negative control. It
has a working standalone checker and setter, but its original policy
0/0 takes the unmapped boundary at 0x63dc421c before calling either
table callback. A standalone checker run still distinguishes current
0x12345678 from request byte 0x78. This row remains DECOMPILED.
Unnamed aliases and generic or privileged controls receive no credit.

The full receipt covers 80 cases for each promoted row and 82 negative
control cases. Fixtures vary request bytes, marker 0/1/2/255, log bit 0,
the post gate and the original saved-task exception. The two promotions
change the command count from 216 to 218 SPEC_READY at fixed denominator
285. Against cumulative commit 5bca1a29d833463e784d7c16588ce9d698c17efe,
the projected score moves from 30.2584% to 30.3988% (+0.14035 percentage
points). The denominator remains 17 ABI, 285 commands, 748 tags, 58,144
functions and 1,220 MMIO pages.

## Standalone original setter discriminator

Supply the extracted image to Python with Unicorn 2.1.4. This small
replay enters the raw Thumb handlers directly and runs both original
log states. It verifies ordered writes, exact first log arguments and the
log-clear return. The full replay establishes the dispatcher effects.

```sh
python - /path/to/av-cam.bin <<'PY'
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from sys import argv
import unicorn as u
from unicorn import arm_const as a

data=Path(argv[1]).read_bytes()
assert sha256(data).hexdigest()=="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base,table,got=0x635c6000,0x645773c8,0x645a6be0
cfg=unpack_from("<I",data,got-base)[0]
assert cfg==0x643334e8
msg,stack,ret,logger=0x10000000,0x10001000,0x10002000,0x6393ff0c
settings=0x64407000
rw=u.UC_PROT_READ|u.UC_PROT_WRITE
rows=[unpack_from("<IIII",data,table-base+16*i) for i in range(285)]
expected={
    0x4093:([(0x64407ec6,1,1)],0x63f83c00,1),
    0x4119:([(0x64407f44,1,0x81),(0x64407f45,1,0x29),(0x64407f46,1,0xfa),
             (0x64407f48,2,0xb26d),(0x64407f4a,2,0x49ef)],0x63f830a5,0x81),
}
for cid,(words,fmt,arg) in expected.items():
    _,handler,flag,checker=next(row for row in rows if row[0]==cid)
    assert handler&1 and flag==0 and checker==0x63dc41df
    entry=handler&~1
    for log in (0,1):
        cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for lo,perm,original in ((entry&~4095,u.UC_PROT_READ|u.UC_PROT_EXEC,True),
                       (got&~4095,u.UC_PROT_READ,True),(cfg&~4095,u.UC_PROT_READ,False),
                       (msg,u.UC_PROT_READ,False),(stack,rw,False),(settings,rw,False)):
            cpu.mem_map(lo,4096,perm)
            if original: cpu.mem_write(lo,data[lo-base:lo-base+4096])
        cpu.mem_write(cfg+0x32,bytes([log]))
        cpu.mem_write(msg+8,bytes.fromhex("8129fa6db2ef49"))
        for reg,v in ((a.UC_ARM_REG_R0,msg),(a.UC_ARM_REG_LR,ret|1),(a.UC_ARM_REG_SP,stack+0x800)):
            cpu.reg_write(reg,v)
        events=[]
        payload_reads=[]
        def bounded(machine,pc,size,_):
            assert entry<=pc and pc+size<=entry+0xd8
        def written(machine,kind,addr,width,value,_):
            if settings<=addr<settings+4096:
                events.append((addr,width,value&((1<<(8*width))-1)))
        def read(machine,kind,addr,width,value,_):
            if msg<=addr<msg+4096:
                payload_reads.append((addr-msg,width))
        cpu.hook_add(u.UC_HOOK_CODE,bounded)
        cpu.hook_add(u.UC_HOOK_MEM_WRITE,written)
        cpu.hook_add(u.UC_HOOK_MEM_READ,read)
        try:
            cpu.emu_start(handler,0,count=150)
        except u.UcError as error:
            assert error.errno==u.UC_ERR_FETCH_UNMAPPED
        else:
            raise AssertionError("Missing original logger or return boundary")
        assert cpu.reg_read(a.UC_ARM_REG_PC)==(logger if log else ret)
        assert events==words
        assert sorted(payload_reads)==([] if cid==0x4093 else [(i,1) for i in range(8,15)])
        if log:
            assert (cpu.reg_read(a.UC_ARM_REG_R0),cpu.reg_read(a.UC_ARM_REG_R1))==(fmt,arg)
        else:
            assert cpu.reg_read(a.UC_ARM_REG_R0)==1
print("Two original settings, both log branches and exact ordered writes verified")
PY
```

The commands change local settings only within this contract. The firmware
logger, downstream processing, stored-profile I/O and physical behavior
remain outside the tested boundary.


## Original table rows

| ID | Raw row | Handler pointer | Checker pointer | Cases |
| --- | --- | --- | --- | ---: |
| `0x4093` | `0x64577bc8` | `0x63bdce01` | `0x63dc41df` | 80 |
| `0x4119` | `0x64578378` | `0x63bdb595` | `0x63dc41df` | 80 |

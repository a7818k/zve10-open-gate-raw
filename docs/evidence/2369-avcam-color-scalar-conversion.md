# E2369 — Stock color scalar conversion

- **Date:** 2026-11-30

This record documents two original entry routes for the local stock color conversion. It proposes no grade transitions. The indexed owner is E2364's 34-byte wrapper at `0x63d90366` (DECOMPILED). The converter entry at `0x635da098` has no separate corrected-index row. The S2B page grades are unchanged.

## Stock behavior and boundaries

The two inputs to the replay are the stock forward-caller BL at `0x63ae5ce8` and direct converter entry. The wrapper zero-extends the input halfword before calling the converter. Direct-entry fixtures also exercise negative and positive signed upper halves. The object pointer and coefficient bytes are private fixtures and their production remains unverified.

The bit-4 selector in object byte +1 controls the route. With the bit clear, execution takes `0x635da29c`, runs the original pair constructor through its low-half extraction and reaches `0x63ad6480` with that unsigned low half in r0. Static inspection finds two selector checks in this dependency before alternative arithmetic. Their context and returns remain unresolved.

With the bit set, the prefix computes the rounded positive reciprocal `(0x7a120000 + L//2)//L` for nonzero lower half L. Exact L=0 uses `0x7fffffff`. The sign of the input upper half H selects the coefficient pair and unsigned byte divisor D. The stock divider truncates `(256*H +/- D//2)/D` toward zero, with the half-divisor term following the sign of H. Its low half is the value in r5 at `0x635da110`.

At `0x635da110`, a zero selected coefficient at +0xc7c or +0xc80 skips the first signed 64-bit division. For nonzero Q, the stock code takes the selected signed word P at +0xc74 or +0xc78 and calculates `P - trunc((s32(Q - h)*(P - reciprocal) + (Q>>1))/Q)`, with a wrapped signed 64-bit numerator and signed 32-bit result. Here h sign-extends the prefix quotient's low half. It next subtracts the signed +0xc6c offset, shifts left 20 and adds half the signed scale from +0xc68 before another stock signed division. The scale can be positive or negative in the fixture matrix.

The low 32 bits of that quotient and the offset-adjusted h feed a two-component signed multiply/accumulate using words +0xc60 and +0xc64. At `0x635da210` the original code has completed the signed fixed-point rounding. It adds +0x80000 to nonnegative values and -0x80000 to negative ones, compensates a negative adjusted value by +0xfffff, and takes bits 20 through 51. The first lane is treated as unsigned and divided by 8192 exactly in binary64 before the call at `0x635da234`. The verifier checks both lane words and the first call's binary64 arguments.

When both rounded lanes are exactly zero, the replay follows the original zero-exponent branch in the floating-point dependency, both converter calls at `0x635da234` and `0x635da276`, the converter epilogue and, at the stock caller entry, the wrapper epilogue. The return is `0x00010001` with SP and r4–r11 restored. The caller observation ends on its first instruction after BL, `0x63ae5cec`. For other lane pairs, replay ends at the first call to `0x63ab45d8`. The general exponentiation path, final nonzero lane rounding and saturation, and caller behavior after the BL remain open.

Exact D=0 reaches the 32-bit divider's sign-dependent saturation path and stops at `0x63c01dee`. Exact scale=0 reaches the 64-bit divider's corresponding path and stops at `0x63c01df4`. The verifier stops before the handler and supplies no return on either path. Zero selected Q, zero D and zero scale are distinct cases.

Each extraction produced 4,500 outcomes. There were 240 original wrapper returns, 216 direct converter returns, 1,368 other enabled cases ending at the first exponentiation call, 1,500 disabled-path stops, 720 zero-byte-divisor stops and 456 zero-scale stops. Each case uses an original instruction allowlist, private stack writes and a limit of 1,800 instructions.

## Reproduction

Use Python assertions and Unicorn 2.1.4. Both independently extracted copies are the same ILCE-6400 v2.00 build. Each stock ORIL is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the Python fence as `portable.py` in a separate `PACKET` directory. Set `IMAGE_A` and `IMAGE_B` to the stock files and run from the repository root. Use an empty writable `INDEX_DIR` and the corrected indexer from the tracked checkout. Its function table must contain 58,144 entries.

```sh
PYTHONPATH=. python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
PYTHONPATH=. python -B "$PACKET/portable.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" > receipt.json
PYTHONPATH=. python -B "$PACKET/portable.py" "$IMAGE_B" "$INDEX_DIR/avcam_map.sqlite" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

The identical receipts have SHA-256 `82c324437d444f2a75519b1a78ae51809d64af94c970cbe688c9d41e98b83034`.

### portable.py

```python
"""Bounded stock color scalar conversion replay. Run with Python and Unicorn."""
import hashlib
import itertools
import json
from pathlib import Path
import sqlite3
import struct
import sys

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
ENTRY = 0x635da098
CALL = 0x63ae5ce8
DIV = 0x635d9da0
DONE = 0x635da110
STACK, OBJ = 0x12000000, 0x12001000
SLOT = 0x645a21e4 + 0x1ad0
CODE = ((CALL,CALL+4),(0x63d90366,0x63d90378),(ENTRY,0x635da2c0),
        (DIV,0x635da034),(0x63d8dcce,0x63d8dcd6), (0x63ac40c8,0x63ac40fe),
        (0x63ac412c,0x63ac415e), (0x63ac4194,0x63ac4510),
        (0x635d9b28,0x635d9d7a), (0x635d9d84,DIV),
        (0x63d90346,0x63d9035a), (0x63ab45d8,0x63ab4642),
        (0x63ab4682,0x63ab46d4), (0x63ac3984,0x63ac3998), (0x635d67b8,0x635d67d8),
        (0x635d6878,0x635d6890), (0x63ac3898,0x63ac3934),
        (0x63ac3934,0x63ac3946), (0x63ac3998,0x63ac39c4))
STOPS = {CALL+4, 0x63ab475c,0x63ab45d8, 0x63ad6480, 0x63c01dee, 0x63c01df4}

def signed(value, width=32):
    return (value + (1 << (width-1))) % (1 << width) - (1 << (width-1))

def divide(numerator, denominator):
    return (abs(numerator)//abs(denominator)) * (-1 if (numerator<0)!=(denominator<0) else 1)

def rounded(value):
    value = signed(value,64)
    adjusted = value + (0x80000 if value >= 0 else -0x80000)
    if adjusted < 0:
        adjusted += 0xfffff
    return (adjusted >> 20) & 0xffffffff


def case(data, start, word, flag, denominators, params, coeff):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    stock_pages = {page for lo,hi in CODE for page in range(lo & ~4095,hi+4095 & ~4095,4096)} | {address & ~4095 for address in STOPS | {SLOT}}
    for page in stock_pages:
        vm.mem_map(page,4096,u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page,data[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096)
    vm.mem_map(OBJ,4096,u.UC_PROT_READ)
    vm.mem_write(SLOT,struct.pack('<I',OBJ))
    vm.mem_write(OBJ+1,bytes([flag]))
    vm.mem_write(OBJ+0xc60,struct.pack('<5i',*coeff))
    vm.mem_write(OBJ+0xc74,struct.pack('<4I2B',*params,*denominators))
    vm.reg_write(a.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(a.UC_ARM_REG_SP,STACK+2048)
    vm.reg_write(a.UC_ARM_REG_R0,word)
    vm.reg_write(a.UC_ARM_REG_LR,(CALL+4)|1)
    saved = {getattr(a,f'UC_ARM_REG_R{i}'):0xfeed0000+i for i in range(4,12)}
    for reg,value in saved.items():
        vm.reg_write(reg,value)
    executed = []
    powers = []
    checkpoints = {}
    def code(_, pc, size, __):
        if pc==0x63ab45d8:
            args = tuple(vm.reg_read(reg) for reg in
                         (a.UC_ARM_REG_R0,a.UC_ARM_REG_R1,a.UC_ARM_REG_R2,a.UC_ARM_REG_R3))
            powers.append(args)
            if args==(0,0x40000000,0,0) and (
                    (len(powers)==1 and vm.reg_read(a.UC_ARM_REG_R5)==0) or len(powers)==2):
                executed.append(pc)
                return
        if pc in STOPS:
            vm.emu_stop()
            return
        assert any(lo <= pc and pc+size <= hi for lo,hi in CODE),(hex(pc),size)
        if pc in {DONE, 0x635da022, 0x635da210}:
            checkpoints[pc] = tuple(vm.reg_read(reg) for reg in
                (a.UC_ARM_REG_R0,a.UC_ARM_REG_R1,a.UC_ARM_REG_R5,
                 a.UC_ARM_REG_R6,a.UC_ARM_REG_R7,a.UC_ARM_REG_R10))
        executed.append(pc)
    def write(_, access, addr, size, value, __):
        assert STACK+1536 <= addr and addr+size <= STACK+2048,(hex(addr),size)
    readable = ((STACK+1536,STACK+2048), (OBJ+1,OBJ+2),
                (OBJ+0xc60,OBJ+0xc86), (SLOT,SLOT+4), (0x635da2c0,0x635da2e0), (0x63ac4000,0x63ac5000))
    def read(_, access, addr, size, value, __):
        assert any(lo <= addr and addr+size <= hi for lo,hi in readable),(hex(addr),size)
    vm.hook_add(u.UC_HOOK_MEM_READ,read)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    vm.emu_start(start|1,0,count=1800)
    pc = vm.reg_read(a.UC_ARM_REG_PC)
    assert executed.count(ENTRY)==1
    assert (0x63d90372 in executed)==(start==CALL)
    if flag & 16 == 0:
        assert pc==0x63ad6480 and DIV not in executed
        assert vm.reg_read(a.UC_ARM_REG_R0)==word & 65535
        return [hex(pc),len(executed),word & 65535]
    low = word & 65535
    high = 0 if start==CALL else signed(word>>16,16)
    first = (0x7a120000 + low//2)//low if low else 0x7fffffff
    side = int(high<0)
    den = denominators[side]
    numerator = high*256 + (den//2 if high>=0 else -(den//2))
    assert executed.count(DIV)==1+bool(low)
    if not den:
        assert pc==0x63c01dee
        assert checkpoints[0x635da022][:2]==(numerator & 0xffffffff,0)
        saturated = 0x7fffffff if numerator>0 else 0x80000000 if numerator<0 else 0
        assert vm.reg_read(a.UC_ARM_REG_R0)==saturated
        return [hex(pc),len(executed),first,numerator,saturated]
    quotient = divide(numerator,den)
    assert checkpoints[DONE]==(quotient & 0xffffffff,den,quotient & 65535,
                              params[side],first,params[side+2])
    h = signed(quotient,16)
    p,q = signed(params[side]),signed(params[side+2])
    if q:
        first = signed(p-divide(signed(signed(q-h)*(p-first)+(q>>1),64),q))
    c0,c1,scale,offset_x,offset_y = coeff
    x = first-offset_x
    y = signed(h-offset_y)
    if not scale:
        assert pc==0x63c01df4 and 0x635da210 not in checkpoints
        operand = signed(x<<20,64)
        saturated = (1<<63)-1 if operand>0 else -(1<<63) if operand<0 else 0
        actual = vm.reg_read(a.UC_ARM_REG_R0) | vm.reg_read(a.UC_ARM_REG_R1)<<32
        assert signed(actual,64)==saturated
        return [hex(pc),len(executed),operand,saturated]
    x = signed(divide(signed((x<<20)+(scale>>1),64),scale))
    c1 = signed(-c1)
    x,y = rounded(y*c0-x*c1),rounded(y*c1+x*c0)
    assert checkpoints[0x635da210][3]==x
    if x==y==0:
        assert pc==CALL+4, hex(pc)
        assert powers==[(0,0x40000000,0,0)]*2
        assert vm.reg_read(a.UC_ARM_REG_R0)==0x00010001
        assert vm.reg_read(a.UC_ARM_REG_SP)==STACK+2048
        assert all(vm.reg_read(reg)==value for reg,value in saved.items())
        return [hex(pc),len(executed),0x00010001]
    assert pc==0x63ab45d8
    assert checkpoints[0x635da210][3]==x
    actual = vm.reg_read(a.UC_ARM_REG_R2) | vm.reg_read(a.UC_ARM_REG_R3)<<32
    assert struct.unpack('<d',struct.pack('<Q',actual))[0]==x/8192
    assert vm.reg_read(a.UC_ARM_REG_R5)==y
    assert (vm.reg_read(a.UC_ARM_REG_R0),vm.reg_read(a.UC_ARM_REG_R1))==(0,0x40000000)
    return [hex(pc),len(executed),x,y]


def main():
    assert __debug__
    paths = [Path(arg) for arg in sys.argv[1:]]
    image, index = paths
    images = [image]
    assert not Path(str(index)+'-wal').exists() or not Path(str(index)+'-wal').stat().st_size
    with sqlite3.connect(index.resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as db:
        assert dict(db.execute('select key,value from meta'))['image_sha256']==SHA
        assert db.execute('select count(*) from function').fetchone()==(58144,)
        for site,target in ((CALL,0x63d90366),(0x63d90372,ENTRY),(0x635da0b0,0x63d8dcce),
                            (0x635da0ce,DIV),(0x635da10a,DIV)):
            assert db.execute('select callee_va,kind from call_edge where site_va=?',(site,)).fetchall()==[(target,'bl')]
        assert db.execute('select size from function where va=?',(ENTRY,)).fetchall()==[]
    results = []
    for image in images:
        data = image.read_bytes()
        assert len(data)==16674456 and hashlib.sha256(data).hexdigest()==SHA
        digest = hashlib.sha256()
        counts = {}
        for start,lo,hi,flag,den in itertools.product(
                (CALL,ENTRY),(0,1,2,3,256,65535),(0,1,32767,32768,65535),
                (0,16,255),((0,0),(1,2),(3,255),(254,7),(255,0))):
            word = (hi<<16)|lo
            params = (word^0x12435678,word^0x87e31b50,word^0x91230987,word^0x67238040)
            if lo in (0,2):
                params = (1024,2048,0,0)
            elif lo in (3,256):
                params = (1024,2048,256,512)
            for coeff in ((8192,2048,1048576,1024,128),
                          (1048576,-524288,-1048576,0,0),
                          (1048576,0,1048576,0,0),
                          (0,0,1048576,0,0),
                          (8192,2048,0,0,0)):
                outcome = case(data,start,word,flag,den,params,coeff)
                key = f'{start:#x}:{outcome[0]}'
                counts[key] = counts.get(key,0)+1
                digest.update(json.dumps([start,word,flag,den,params,coeff,outcome]).encode()+b'\n')
        results.append(dict(sha256=SHA,counts=counts,cases_sha256=digest.hexdigest()))
    print(json.dumps(dict(unicorn=u.__version__, result=results[0]), indent=2, sort_keys=True))

if __name__=='__main__':
    main()
```

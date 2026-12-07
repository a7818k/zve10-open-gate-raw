# E1800 — Frame records and encoder rate reports

The replay uses the packaged ILCE-6400 2.00 `av-cam.bin` at
`0x635c6000`, 16,674,456 bytes, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The six S9R tags account for ten original formats. The verifier
checks the exact strings and the number of raw bracketed occurrences.

## App, target and VD setting records

Six adjacent reports in original routine `0x63921838` use the
same logger entry `0x6393ff0c`. They pass the format and caller's
name pointer in `r0/r1`, the first two numeric operands in `r2/r3`,
and the remaining operands in consecutive 32-bit stack slots. The
table lists source offsets in the format's numeric operand order.
All offsets denote 32-bit words except the entries marked `u8`.
The hyphens printed by the app formats consume no operands.

| Tag | Format VA | Call PC | Labelled operands and source offsets |
| --- | --- | --- | --- |
| `app` | `0x63f17496` | `0x63921882` | Size 24, Fr 28, Asp 30, SizeH 34, Proxy 38, ProxySize 3c, ProxyFr 40, RawOut 44, RawSize 48 |
| `app` | `0x63f17501` | `0x639218ae` | ISMode 740, ImgFr 11c, ShsTrig 120, ShsTerm 124, ShsQua 128, AG 748 |
| `tgt` | `0x63f17561` | `0x639218e0` | Size 28, IsPal 18 u8, Fr 1c, Asp 34, SizeH 2c, Proxy 38, ProxySize 3c, ProxyFr 40, RawOut 44, IsRawOut 48 u8 |
| `tgt` | `0x63f175cb` | `0x6392190e` | RawSize 4c, ISMode 50, IsSuperStableMov 54 u8, ImgFr 5c, ShsFr 60, ShsTrig 64, ShsTerm 68, ShsQua 6c, AG 58 |
| `vd` | `0x63f17638` | `0x6392194e` | Size 74, Fr 14 of secondary record, Asp 80, SizeH 78, Proxy 84, ProxySize 88, ProxyFr 8c, RawOut 590, IsRawOut 58c u8, RawSize 594 |
| `vd` | `0x63f176a4` | `0x63921986` | ISMode 59c, IsSuperStableMov 598 u8, ImgFr 550, ShsFr 554, ShsTrig 558, ShsTerm 55c, ShsQua 560, AG 5a0 |

Offsets are hexadecimal. The `app` primary record pointer is
`[r5+0]` and the `tgt` and `vd` primary record pointer is
`[r5+8]`. The first `vd` report reads its separate frame-rate
record pointer at `[r5+4]`. Each original call window has four
independent fixtures. The added app/VD fixtures distinguish the
records by address, the operands by content, and the passed name
pointers by report. The replay checks the exact read order and
outgoing register/stack operand order.

## Source frame rates, frame count and VGA

- `fps` covers both original formats. CODEC V loads a 32-bit rate
  from `[r4+0x18]` for call `0x6367484a` and format
  `0x63eb05d0`. TSKVIDENC loads it from `[r5+0x18]` for call
  `0x639e112c` and format `0x63f4d078`. The wide load at
  `0x639e1116` and PC add at `0x639e111e` establish the
  second format link independently of the automatic index. Both
  provide the rate in the word at `sp+0x14` to `0x63d5ad58`.
  Each path is exercised with eight rates from 1 through 240.
- `sakuhinka` uses `num_of_frames=%llu` at `0x63eb1ac1`.
  The original prologue preserves the entering pair `r2/r3`
  as `r4/r5` and keeps the stack 8-byte aligned. The argument
  window independently supplies the same pair after the intervening
  calls and writes low/high words to `sp+0x18` and `sp+0x1c`
  for call `0x63678e8c` to `0x63d5ad58`. The reporter's
  variadic cursor begins at incoming `sp+0x14` and the 64-bit
  operand occupies the next aligned slot. The seven fixtures
  include cases above 32 bits. The intervening word is padding.
- `VGA` is the original `[Astra] StartAll fc_pic[VGA]`
  report with format `0x63f70f74` and call `0x63b11ef6`.
  It skips to `0x63b11f2c` unless the byte at `[r5+0xf7]`
  has bit 2 set. The enabled path passes `u32[r4+0x0c]` in
  `r3`, followed by zero-extended halfwords from offsets `0x10`,
  `0x12` and `0x14` in stack order. The third halfword is a
  raw operand. Twelve cases test the gate and operands.

All six tags support DECOMPILED for the local diagnostic contracts.
The measured windows stop at the original reporter, an earlier
prologue boundary, or the VGA skip target. The replay does not
establish the origin of the runtime records, render a frame,
configure a recorder or execute report formatting.

## Reproduction

Run with Python 3.15.2 and Unicorn 2.1.4.

```sh
python verify.py /path/to/av-cam.bin > receipt.json
python verify.py /path/to/av-cam.bin > repeat.json
cmp receipt.json repeat.json
```

There are 59 cases. Firmware data reads are limited to exact literal
words. Fixture reads are checked for width and order, writes are
limited to the declared stack window, and each run must reach its
explicit boundary within 64 instructions. The two receipts are
byte-identical with SHA-256
`25d0702d8e701534dd55c6c37b57fa75729585a32661231e6fc3effd59ced20a`.

### verify.py

```python
"""Verify six ordinary frame/format diagnostic tags against the ILCE-6400 image."""
import json
import sys
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack

import unicorn as u
from unicorn import arm_const as arm

if not __debug__:
    raise RuntimeError("Run with Python assertions enabled")
BASE = 0x635c6000
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456
assert sha256(image).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, RECORD, REF, NAME = 0x10100000, 0x10200000, 0x10300000, 0x10400000
SP = STACK + 0x800
r = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
SP_REG = arm.UC_ARM_REG_SP
forms = {
    0x63f17496: b"FW: %s[app] Size:%d Fr:%d Asp:%d SizeH:%d Proxy:%d ProxySize:%d ProxyFr:%d RawOut:%d IsRawOut:- RawSize:%d",
    0x63f17501: b"FW: %s[app] ISMode:%d IsSuperStableMov:- ImgFr:%d ShsFr:- ShsTrig:%d ShsTerm:%d ShsQua:%d AG:%d",
    0x63f17638: b"FW: %s[vd]  Size:%d Fr:%d Asp:%d SizeH:%d Proxy:%d ProxySize:%d ProxyFr:%d RawOut:%d IsRawOut:%d RawSize:%d",
    0x63f176a4: b"FW: %s[vd]  ISMode:%d IsSuperStableMov:%d ImgFr:%d ShsFr:%d ShsTrig:%d ShsTerm:%d ShsQua:%d AG:%d",
    0x63f17561: b"FW: %s[tgt] Size:%d IsPal:%d Fr:%d Asp:%d SizeH:%d Proxy:%d ProxySize:%d ProxyFr:%d RawOut:%d IsRawOut:%d",
    0x63f175cb: b"FW: %s[tgt] RawSize:%d ISMode:%d IsSuperStableMov:%d ImgFr:%d ShsFr:%d ShsTrig:%d ShsTerm:%d ShsQua:%d AG:%d",
    0x63eb05d0: b"[CODEC V   ]input_frame_rate                = %3d[fps]",
    0x63f4d078: b"[TSKVIDENC ] .input_frame_rate          = %3d[fps]",
    0x63eb1ac1: b"[INPUT     ][sakuhinka]num_of_frames=%llu",
    0x63f70f74: b"[Astra] StartAll fc_pic[VGA](0x%x, %d, %d, %d)",
}
for tag, count in {"app":2,"tgt":2,"vd":2,"fps":2,"sakuhinka":1,"VGA":1}.items():
    assert image.count(f"[{tag}]".encode()) == count
for addr, text in forms.items():
    assert image[addr-BASE:addr-BASE+len(text)+1] == text + b"\0"
literal_reads = {
    0x6392185a: (0x6392199c,),
    0x63921886: (0x639219a0,),
    0x639218b2: (0x639219a4,),
    0x639218e4: (0x639219a8,),
    0x63921912: (0x639219ac,),
    0x63921952: (0x639219b0,),
    0x63674828: (0x63674ea0,),
    0x639e110e: (0x639e1650,),
    0x63678e50: (),
    0x63678e68: (0x63678ec0, 0x63678ec4),
    0x63b11ed0: (0x63b11f64, 0x63b11f68),
}
totals = Counter()
observations = []


def run(start, last, stops, seeds, inputs, expected_reads):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for va in {start & ~4095, last & ~4095, *((pc & ~4095) for pc in stops)}:
        vm.mem_map(va,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(va,image[va-BASE:va-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for va in {address & ~4095 for address,data in inputs}:
        vm.mem_map(va,4096,u.UC_PROT_READ)
    for address,data in inputs:
        vm.mem_write(address,data)
    for register,value in seeds.items():
        vm.reg_write(register,value)
    vm.reg_write(SP_REG,SP)
    observed, firmware_reads, reached, executed = [], [], [], []
    def code(uc,pc,size,_):
        if pc in stops:
            reached.append(pc)
            uc.emu_stop()
        else:
            assert start <= pc and pc+size <= last,hex(pc)
            executed.append(pc)
    def read(uc,kind,va,size,value,_):
        if BASE <= va < BASE+len(image):
            assert size == 4 and va in literal_reads[start], (hex(start), hex(va), size)
            firmware_reads.append(va)
        else:
            assert (va, size) in expected_reads, (hex(start), hex(va), size)
            observed.append((va,size))
    def write(uc,kind,va,size,value,_):
        assert SP-64 <= va and va+size <= SP+0x24,(hex(va),size)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ,read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    vm.emu_start(start|1,0,count=64)
    assert reached == [vm.reg_read(arm.UC_ARM_REG_PC)] and reached[0] in stops
    disabled_vga = start == 0x63b11ed0 and reached == [0x63b11f2c]
    assert executed[-1] == (0x63b11ed8 if disabled_vga else last-4)
    assert tuple(firmware_reads) == (() if disabled_vga else literal_reads[start])
    assert observed == expected_reads,(hex(start),observed,expected_reads)
    return vm


def words(vm,n):
    return list(unpack(f'<{n}I',vm.mem_read(SP,n*4)))


target_formats = (
    (0x639218b2,0x639218e4,0x63f17561,
     ((0x28,4),(0x18,1),(0x1c,4),(0x34,4),(0x2c,4),(0x38,4),(0x3c,4),(0x40,4),(0x44,4),(0x48,1)),
     (2,1,3,4,5,6,7,8,9,0)),
    (0x639218e4,0x63921912,0x63f175cb,
     ((0x4c,4),(0x50,4),(0x54,1),(0x5c,4),(0x60,4),(0x64,4),(0x68,4),(0x6c,4),(0x58,4)),
     (2,3,4,5,6,7,8,0,1)),
)
for start,last,fmt,fields,read_order in target_formats:
    for seed in (1,19,75,128):
        values=[(seed+i)&255 if sz==1 else (seed+i)*0x010101 for i,(off,sz) in enumerate(fields)]
        inputs=[(REF+8,pack('<I',RECORD))]
        inputs.extend((RECORD+off,v.to_bytes(sz,'little')) for (off,sz),v in zip(fields,values))
        reads=[(REF+8,4)]+[(RECORD+fields[i][0],fields[i][1]) for i in read_order]
        vm=run(start,last,(0x6393ff0c,),{r[4]:NAME,r[5]:REF},inputs,reads)
        assert [vm.reg_read(x) for x in r[:4]] == [fmt,NAME,*values[:2]]
        assert words(vm,len(values)-2) == values[2:]
        observations.append(['tgt',fmt,seed,[vm.reg_read(r[2]),vm.reg_read(r[3])],words(vm,len(values)-2)])
        totals['tgt']+=1

# Sources are in formatter operand order. An offset of None selects +0x14 in the second VD record.
adjacent_formats = (
    ("app", 0x6392185a, 0x63921886, 0x63f17496,
     ((0x24,4),(0x28,4),(0x30,4),(0x34,4),(0x38,4),(0x3c,4),(0x40,4),(0x44,4),(0x48,4)),
     (2,3,4,5,6,7,8,0,1)),
    ("app", 0x63921886, 0x639218b2, 0x63f17501,
     ((0x740,4),(0x11c,4),(0x120,4),(0x124,4),(0x128,4),(0x748,4)),
     (2,3,4,5,0,1)),
    ("vd", 0x63921912, 0x63921952, 0x63f17638,
     ((0x74,4),(None,4),(0x80,4),(0x78,4),(0x84,4),(0x88,4),(0x8c,4),(0x590,4),(0x58c,1),(0x594,4)),
     (2,3,4,5,6,7,8,9,0,1)),
    ("vd", 0x63921952, 0x6392198a, 0x63f176a4,
     ((0x59c,4),(0x598,1),(0x550,4),(0x554,4),(0x558,4),(0x55c,4),(0x560,4),(0x5a0,4)),
     (2,1,3,4,5,6,7,0)),
)
for report_index, (tag, start, last, fmt, fields, read_order) in enumerate(adjacent_formats):
    primary = RECORD + (report_index+1) * 0x1000
    secondary = RECORD + 0x5000
    for seed in (1,19,75,128):
        # Each report has a separate primary page and uniquely marked data words.
        name = NAME + 0x100*report_index
        inputs = [(REF+(0 if tag == "app" else 8), pack("<I", primary)),
                  (name, f"{tag}-{report_index}-{seed}".encode() + b"\0")]
        reads = [(inputs[0][0], 4)]
        if any(offset is None for offset, _ in fields):
            inputs.append((REF+4, pack("<I", secondary)))
            reads.append((REF+4, 4))
        addresses = [secondary+0x14 if offset is None else primary+offset for offset, _ in fields]
        values = [(seed+index+16*report_index) & 255 if width == 1 else
                  0x81000000 + (report_index << 20) + (seed << 8) + index
                  for index, (_, width) in enumerate(fields)]
        for address, value, (_, width) in zip(addresses, values, fields, strict=True):
            inputs.append((address, value.to_bytes(width, "little")))
        reads.extend((addresses[index], fields[index][1]) for index in read_order)
        vm = run(start, last, (0x6393ff0c,), {r[4]:name,r[5]:REF}, inputs, reads)
        actual = [vm.reg_read(reg) for reg in r[:4]]
        stack = words(vm,len(values)-2)
        assert actual == [fmt,name,*values[:2]] and stack == values[2:]
        observations.append([tag, fmt, seed, actual, stack])
        totals[tag]+=1

for start,last,record_reg,fmt,src_line,kind,arity in (
    (0x63674828,0x6367484e,4,0x63eb05d0,0x707,0x57,3),
    (0x639e110e,0x639e1130,5,0x63f4d078,0x1f7,0x68,2),
):
    for rate in (1,24,25,30,50,60,120,240):
        seeds={r[4]:NAME,r[5]:NAME,r[6]:NAME,r[7]:1,r[0]:0x44,r[8]:0x55}
        seeds[r[record_reg]]=RECORD
        vm=run(start,last,(0x63d5ad58,),seeds,[(RECORD+0x18,pack('<I',rate))],[(RECORD+0x18,4)])
        assert [vm.reg_read(x) for x in r[1:4]] == [kind,2,arity]
        assert words(vm,6)[3:] == [src_line,fmt,rate]
        observations.append(['fps',fmt,rate,words(vm,6)[3:]])
        totals['fps']+=1

for count in (0,1,30,120,0xffffffff,0x100000001,0x231405678):
    lo,hi = count & 0xffffffff, count>>32
    before=run(0x63678e50,0x63678e5e,(0x639d3d68,),{r[2]:lo,r[3]:hi},[],[])
    assert [before.reg_read(x) for x in r[4:6]] == [lo,hi]
    # Resume the argument-building window with the preserved pair and fixture metadata.
    vm=run(0x63678e68,0x63678e90,(0x63d5ad58,),{r[4]:lo,r[5]:hi,r[7]:9,r[0]:2},[],[])
    args=words(vm,8)
    assert args[:5]==[1,2,0x63eb1a4d,66,0x63eb1ac1] and args[6:]==[lo,hi]
    assert (args[7]<<32)|args[6] == count
    observations.append(['sakuhinka',count,args[:5],args[6:]])
    totals['sakuhinka']+=1

for flags in (0,1,4,5,128,255):
    for pointer,dimensions in ((0x111100, (640,480,512)), (0x123400,(800,600,1024))):
        inputs=[(REF+0xf7,bytes([flags])),(RECORD+0xc,pack('<I3H',pointer,*dimensions))]
        reads=[(REF+0xf7,1)]
        if flags & 4:
            reads.extend([(RECORD+0x10,2),(RECORD+0x12,2),(RECORD+0x14,2),(RECORD+0xc,4)])
        dest=0x63b1d2ec if flags&4 else 0x63b11f2c
        vm=run(0x63b11ed0,0x63b11efa,(dest,),{r[4]:RECORD,r[5]:REF},inputs,reads)
        if flags & 4:
            assert [vm.reg_read(x) for x in r[:4]] == [0x21a,0x63f70d14,0x63f70f74,pointer]
            assert words(vm,3)==list(dimensions)
        observations.append(['VGA',flags,pointer,dest,words(vm,3) if flags&4 else []])
        totals['VGA']+=1
print(json.dumps({"cases":dict(totals),"observations":observations},sort_keys=True))
```

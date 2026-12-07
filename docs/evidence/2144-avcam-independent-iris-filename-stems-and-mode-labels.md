# E2144 — Stock iris filename labels and independent stems

Four singleton S9R labels move from **LOCATED → SPEC_READY** for their local filename composition. The stock ILCE-6400 v2.00 image has a 3,858-byte indexed formatter owner at `0x63b53878`. This proof runs two original windows inside it and executes the original formatter. It credits the label contracts.

The first window at `0x63b53582` through `0x63b535d0` selects one of two sets of four original keys based on whether the source byte at +0xbd0 is zero. The fixture supplies the selected-key slot and tests equality with each key and an unmatched value. In the second window, the first optional format call at `0x63b53d36` uses those comparisons and emits `Mon`, `Scan`, `Lock` or `Cap`, with no suffix or bracket characters.

| First literal pool | First format | Second literal pool | Bracketed format and source byte +8 |
| --- | --- | --- | --- |
| `0x63b54374` | `Mon` at `0x63f7962f` | `0x63b54388` | `[normal]_` at `0x63f79633`, 3 |
| `0x63b54378` | `Scan` at `0x63efaa76` | `0x63b54390` | `[scanaf]_` at `0x63f7963d`, 4 |
| `0x63b5437c` | `Lock` at `0x63f0c116` | `0x63b54398` | `[lock]_` at `0x63f79647`, 5 |
| `0x63b54380` | `Cap` at `0x63f75c54` | `0x63b543a0` | `[cap]_` at `0x63f7964f`, 6 |

Only the second call, at `0x63b53d94`, uses the lowercase bracketed formats. Its original table branch selects by the unsigned byte at source +8. Values outside 3 through 6 skip that optional part. The old `normal` and `scanaf` notes incorrectly attributed their bracketed strings to both sites. The actual first pool words are `0x0042592d` and `0x003a6d62`, resolving to `Mon` and `Scan`. The replacement notes preserve the valid second-site attribution. Existing `lock` and `cap` notes retain their prior text and receive the new local replay detail.

The observed format order is television standard, optional flicker token, PAE fields, drive token, flash token, ISO code, optional case-sensitive stem, optional bracketed label, `CapIRIS` halfword and `.txt`. Numeric letters are uppercase and the widths in `PAE%1X%02X_`, `ISO%02Xh_` and `CapIRIS%04Xh` are minimum field widths. One native receipt contains `NTSC_FK60_PAE180_Burst_SBON_ISO101h_Mon[scanaf]_CapIRIS8A2Ch.txt`, which demonstrates that the first and second token choices are independent.

Both stock extractions independently reproduced 1,712 complete local filenames. The 512-case mode sweep covers every possible byte value in both key banks. There were 220 results with neither optional part, 1,006 with one and 486 with both. At each call the verifier checks the stock format pointer, exact append position, remaining capacity and prefix bytes. It verifies the final NUL, canaries, original source reads and the measured stop after the suffix. The original buffer capacity is 128 bytes and the fixtures use short outputs. Key and record producers, intervening code between windows, and the downstream use of the filename remain open.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences in `PACKET`. Run from the repository root with two independent stock ILCE-6400 v2.00 ORIL extractions and the corrected image-matched av-cam SQLite index. Both tools pin the exact file identity. Membership defaults to merged `ffd8e757`; both files also pass against `f7b2c06e` as an optional additional revision.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Both receipts have SHA-256 `cbd1495bb7b130b4086b24b113c3f8a1183167183328e950ed92005f8e3c3c87`. The filename transcript digest is `bede6cfef84863e6ab1364890a3a0d45061f1395b52f51837e793a448813c64e`.

### verify.py

```python
"""Reproduce the stock iris diagnostic filename and the earlier label-key selection."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000,16674456
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
KEY_START, KEY_END = 0x63b53582,0x63b535d0
NAME_START, NAME_END = 0x63b53b4e,0x63b53dd6
FORMAT=0x63ab9ecc
DEST=0x6449ac03
STACK, SP = 0x13000000,0x13003600
RECORD, RATE, IRIS = 0x13005000,0x13006000,0x13007000
KEYS=((0x6443e58e,0x6443e68c,0x6443ea90,0x6443ec88),
      (0x6443e492,0x6443e898,0x6443ed84,0x6443e788))
TAGS=(b'[normal]_',b'[scanaf]_',b'[lock]_',b'[cap]_')
STEMS=(b'Mon',b'Scan',b'Lock',b'Cap')
STEM_PTRS=(0x63f7962f,0x63efaa76,0x63f0c116,0x63f75c54)
POINTERS=(0x63f79633,0x63f7963d,0x63f79647,0x63f7964f)
CODE=(0x63b53000,0x63b54000,0x63db6000,0x63ab7000,0x63ab8000,
      0x63ab9000,0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,
      0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e38000,0x63e39000,0x63e3a000,0x63ed8000,0x63f79000,0x63efa000,0x63f0c000,0x63f75000,0x643aa000,0x6455e000,DEST&~4095)
WORK=((0x643aa2c0,0x643aa2f6),(0x6455e6d4,0x6455e6dc))
R=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]


class Names:
    def __init__(self,path):
        self.image=image=Path(path).read_bytes()
        assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
        assert all(image[p-BASE:p-BASE+len(s)+1]==s+b'\0' for p,s in zip(POINTERS,TAGS,strict=True))
        vm=self.vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page in CODE+DATA:
            perms=u.UC_PROT_READ
            if page in CODE:perms|=u.UC_PROT_EXEC
            if page==DEST&~4095 or any(page==start&~4095 for start,end in WORK):perms|=u.UC_PROT_WRITE
            vm.mem_map(page,4096,perms)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(STACK,0x4000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        for page in (RECORD,RATE,IRIS):
            vm.mem_map(page,4096,u.UC_PROT_READ)
            vm.hook_add(u.UC_HOOK_MEM_READ,self.read,begin=page,end=page+4095)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_CODE,self.call,begin=FORMAT,end=FORMAT)

    def read(self,vm,kind,addr,width,value,data):
        self.reads.append((addr,width))

    def write(self,vm,kind,addr,width,value,data):
        assert any(lo<=addr<addr+width<=hi for lo,hi in ((STACK,SP+0x100),(DEST,DEST+128),*WORK)),hex(addr)

    def call(self,vm,pc,width,data):
        part=self.parts[len(self.calls)]
        site=vm.reg_read(arm.UC_ARM_REG_LR)-5
        assert site==part[0] and vm.reg_read(R[2])==part[1]
        offset=sum(len(s) for _,_,s in self.parts[:len(self.calls)])
        assert vm.reg_read(R[0])==DEST+offset and vm.reg_read(R[1])==128-offset
        if offset:
            assert bytes(vm.mem_read(DEST,offset+1))==b''.join(s for _,_,s in self.parts[:len(self.calls)])+b'\0'
        self.calls.append(site)

    def run(self,bank,first,second,k,standard,flicker,drive,flash,exposure,pae,iso,iris):
        vm=self.vm
        self.reads=[]
        vm.mem_write(STACK,b'\xa5'*0x4000)
        for lo,hi in WORK:vm.mem_write(lo,self.image[lo-BASE:hi-BASE])
        vm.mem_write(DEST-1,bytes([k]))
        vm.mem_write(DEST,b'\x7d'*129)
        vm.mem_write(RECORD+0xbd0,bytes([bank]))
        selection=(KEYS[bool(bank)][first] if first<4 else 0)
        vm.mem_write(SP+0x64+8*k,pack('<I',selection))
        for reg in R:vm.reg_write(reg,0)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(R[5],RECORD)
        vm.emu_start(KEY_START|1,KEY_END,count=45)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==KEY_END and vm.reg_read(R[4])==selection
        assert unpack('<4I',vm.mem_read(SP+0x38,16))==KEYS[bool(bank)]
        assert self.reads==[(RECORD+0xbd0,1)]
        # Start the measured naming block with the earlier four keys and selected value.
        # Code between the two windows is outside this replay.
        vm.mem_write(SP+0x50,pack('<I',RATE))
        vm.mem_write(SP+0xf8,pack('<I',IRIS))
        vm.mem_write(RATE+0x2c8,pack('<I',flicker))
        vm.mem_write(IRIS+0x170,pack('<H',iris))
        vm.mem_write(RECORD+0x204,bytes([standard]))
        vm.mem_write(RECORD+8,bytes([second]))
        for off,v in ((0x2d8,exposure),(0x2d0,pae),(0x2b0,drive),(0x368,flash),(0x348,iso)):
            vm.mem_write(RECORD+off,pack('<I',v))
        self.calls=[]
        self.reads=[]
        parts=self.parts=[]
        def add(site,fmt,content):parts.append((site,fmt,content))
        add(0x63b53b74,0x63f795c7 if standard else 0x63f795cc,b'PAL_' if standard else b'NTSC_')
        if flicker<3:
            add(0x63b53bc4,(0x63f795d2,0x63f795d8,0x63f795de)[flicker],(b'FKUN_',b'FK50_',b'FK60_')[flicker])
        add(0x63b53bf0,0x63f795e4,f'PAE{int(1<=exposure<=3):X}{pae:02X}_'.encode())
        if drive==0:drive_text,drive_format=b'Single_',0x63f795f0
        elif drive in (1,5,19,24,26,31,32,33):drive_text,drive_format=b'Burst_',0x63f795f8
        else:drive_text,drive_format=b'Unknown_',0x63f795ff
        add(0x63b53c58,drive_format,drive_text)
        flash_parts=((0x63f79608,b'SBAUTO_'),(0x63f79610,b'SBON_'),(0x63f7961e,b'SBOFF_'),(0x63f79616,b'SBSLOW_'))
        flash_fmt,flash_text=flash_parts[flash] if flash<4 else (0x63f795ff,b'Unknown_')
        add(0x63b53cc2,flash_fmt,flash_text)
        add(0x63b53ce2,0x63f79625,f'ISO{iso:02X}h_'.encode())
        if first<4:add(0x63b53d36,STEM_PTRS[first],STEMS[first])
        if 3<=second<=6:add(0x63b53d94,POINTERS[second-3],TAGS[second-3])
        add(0x63b53dba,0x63f79656,f'CapIRIS{iris:04X}h'.encode())
        add(0x63b53dd2,0x63f79663,b'.txt')
        wanted=b''.join(s for _,_,s in parts)
        assert len(wanted)<100
        vm.emu_start(NAME_START|1,NAME_END,count=160000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==NAME_END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert self.calls==[site for site,fmt,s in parts]
        assert self.reads==[(RECORD+0x204,1),(RATE+0x2c8,4),(RECORD+0x2d8,4),(RECORD+0x2d0,4),
                            (RECORD+0x2b0,4),(RECORD+0x368,4),(RECORD+0x348,4),(RECORD+8,1),(IRIS+0x170,2)]
        assert bytes(vm.mem_read(DEST,len(wanted)+1))==wanted+b'\0'
        assert vm.mem_read(DEST-1,1)==bytes([k]) and vm.mem_read(DEST+128,1)==b'\x7d'
        return wanted


def verify(path):
    names=Names(path)
    digest=sha256()
    labels=[0,0,0]
    count=0
    examples=[]
    for bank,first,mode in product((0,1,255),range(5),(0,2,3,4,5,6,7,255)):
        for j,drive in enumerate((0,1,5,19,24,26,31,32,33,2)):
            flicker=(0,1,2,3)[(first+j)%4]
            flash=(0,1,2,3,4)[(mode+j)%5]
            standard=(0,1,255)[(j+mode)%3]
            exposure=(0,1,2,3,4)[(bank+j)%5]
            pae=(0,0x0f,0x80,0xfe)[j%4]
            iso=(0,0xab,0x101)[(first+j)%3]
            iris=(0,0x004f,0x8a2c,0xffff)[(j+mode)%4]
            out=names.run(bank,first,mode,j%2,standard,flicker,drive,flash,exposure,pae,iso,iris)
            digest.update(bytes((bank,first,mode,j))+out+b'\0')
            n=int(first<4)+int(3<=mode<=6)
            labels[n]+=1
            if len(examples)<2 and n==2 and first!=mode-3 and j==2:examples.append(out.decode())
            count+=1
    # Sweep the whole stored mode byte independently of the first text selection.
    for mode in range(256):
        for bank in (0,1):
            first=(mode+bank)%5
            out=names.run(bank,first,mode,bank,bank,1,0,1,2,15,171,0x42ae)
            digest.update(bytes((bank,first,mode,255))+out+b'\0')
            labels[int(first<4)+int(3<=mode<=6)]+=1
            count+=1
    print(json.dumps(dict(image_sha256=SHA,filenames=count,zero_one_two_optional_parts=labels,
                          examples=examples,filename_sha256=digest.hexdigest()),indent=2))


if __name__=='__main__':
    verify(sys.argv[1])
```

### membership.py

```python
"""Verify stock iris filename PIC selection and pinned S9R tag provenance."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE, SIZE = 0x635c6000,16674456
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER=0x63b53878
FORMATS=(
    (0x63b53cf6,0x63b54374,0x63b53cfe,0x63f7962f,"Mon"),
    (0x63b53d08,0x63b54378,0x63b53d10,0x63efaa76,"Scan"),
    (0x63b53d1a,0x63b5437c,0x63b53d22,0x63f0c116,"Lock"),
    (0x63b53d2c,0x63b54380,0x63b53d34,0x63f75c54,"Cap"),
    (0x63b53d5a,0x63b54388,0x63b53d62,0x63f79633,"[normal]_"),
    (0x63b53d6a,0x63b54390,0x63b53d72,0x63f7963d,"[scanaf]_"),
    (0x63b53d7a,0x63b54398,0x63b53d82,0x63f79647,"[lock]_"),
    (0x63b53d8a,0x63b543a0,0x63b53d92,0x63f7964f,"[cap]_"),
)
NOTES = {
    "normal":"8e87b9ed5ba88c047a7c7855f718354e233440d4e6d2d873a301cf750546b4b5",
    "scanaf":"50f1b4b18e6f965a7c0e928f10720e9b758df6e1f76661585b3a525ef1c7fe8b",
    "lock":"1a348e3eb96dd6982556e2c5f855de0f4321bd9eff0af3926488040e7fec4d5f",
    "cap":"68134560aca505f7dca06fbc6020436b2dc7d4d6a57bf1aea3be9c5f2f574964",
}


def audit(path,index,refs):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instruction(at,mnemonic,operands):
        i,=cs.disasm(image[at-BASE:at-BASE+4],at,count=1)
        assert (i.mnemonic,i.op_str)==(mnemonic,operands),(hex(at),i.mnemonic,i.op_str)
    formats=[]
    for load,pool,add,pointer,token in FORMATS:
        displacement=pool-((load+4)&~3)
        instruction(load,"ldr.w",f"r2, [pc, #{displacement:#x}]")
        instruction(add,"add","r2, pc")
        raw,=unpack_from("<I",image,pool-BASE)
        assert (raw+add+4)&0xffffffff==pointer
        assert image[pointer-BASE:pointer-BASE+len(token)+1]==token.encode()+b"\0"
        formats.append((hex(pool),hex(pointer),token))
    for at in (0x63b53d36,0x63b53d94,0x63b53dba,0x63b53dd2):
        instruction(at,"bl","#0x63ab9ecc")
    instruction(0x63b53d42,"ldrb","r3, [r5, #8]")
    instruction(0x63b53d48,"subs","r3, #3")
    instruction(0x63b53d4a,"cmp","r3, #3")
    instruction(0x63b53d4c,"bhi","#0x63b53da0")
    instruction(0x63b53d4e,"tbb","[pc, r3]")
    assert image[0x63b53d52-BASE:0x63b53d56-BASE]==bytes((2,10,18,26))
    for pointer,fmt in ((0x63f795e4,b"PAE%1X%02X_"),(0x63f79625,b"ISO%02Xh_"),
                        (0x63f79656,b"CapIRIS%04Xh"),(0x63f79663,b".txt")):
        assert image[pointer-BASE:pointer-BASE+len(fmt)+1]==fmt+b"\0"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(OWNER,)).fetchall()==[
            (3858,"code","prologue")]
        for _,_,_,pointer,token in FORMATS[4:]:
            tag=token[1:-2]
            assert db.execute("SELECT s.va,s.text FROM string s JOIN string_tag t "
                              "ON t.string_va=s.va WHERE t.tag=?",(tag,)).fetchall()==[(pointer,token)]
    states={}
    for ref in refs:
        raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"])
        rows=json.loads(raw)["items"]["tags"]
        states[ref]={}
        for tag,digest in NOTES.items():
            row,=[r for r in rows if r["tag"]==tag]
            assert (row["strings"],row["state"],row["auto"]["domain"])==(1,"LOCATED","9R")
            assert sha256(row["notes"].encode()).hexdigest()==digest,(ref,tag)
            states[ref][tag]="LOCATED"
    return {"image_sha256":SHA,"formatter_owner":hex(OWNER),
            "pic":formats,"prior_states":states,"prior_note_sha256":NOTES}


if __name__=="__main__":
    print(json.dumps(audit(sys.argv[1],sys.argv[2],sys.argv[3:] or ["ffd8e757"]),indent=2))
```

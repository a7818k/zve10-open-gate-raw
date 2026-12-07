# E1807 — VPH packed display table readback and setup

This offline replay uses the ILCE-6400 v2.00 packaged ORIL image at base `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. All register words were emulated as explicitly seeded fixture memory. The evidence concerns guest instructions, effective address, access width, value and order.

| S2E page | Witnessed native behavior | Proposed state |
| --- | --- | --- |
| `0xf3440000` | Two structured, 128-entry packed-table readback paths | LOCATED |
| `0xf3442000` | u32 read at +4, feeds a diagnostic gate | UNMAPPED |
| `0xf3443000` | u32 read at +4, feeds the same gate | UNMAPPED |
| `0xf3445000` | Normal setup writes three packed 33-entry tables | LOCATED |

[E0529](0529-qemu-a6400-adf-decode-sysv-frame-clock-unblocks-objmic.md) establishes upstream frame-clock behavior. [E0711](0711-qemu-vph-panel-composition-and-ui-buffer-ownership.md) derives separate panel composition fields and refutes direct mute through the modeled +0x140 premise. [E1787](1787-avcam-display-stride-fields.md) establishes a distinct bounded stride operation in the neighboring `0xf3441000` page. The present results identify original table accesses. They leave panel blanking, mode nomenclature, timing, and displayed image response open.

## Packed readback at 0xf3440600 and 0xf3440b00

The original 128-iteration loop at `0x63d786c6` calls `0x63a255fc` at `0x63d786d0`. The sibling loop at `0x63d78728` calls `0x63a2561c` at `0x63d78732`. The original receiver at `0x63a30ae4` has call sites at `0x63a30afe`, `0x63a30b06` and `0x63a30b0c`. The first path copies one bank directly. An alternative reads both into its stack and adds corresponding u16 samples, saturating to 65,535 in the loop beginning at `0x63a30b10`. Both inner loops and the outer receiver’s direct and saturating paths are covered by bounded original execution.

For index `i` from 0 to 127, each reader loads one u32 at `bank + 4 * (i // 2)`. Even indices use the low halfword and odd indices use the high halfword. Each returned sample is stored as a u16 to the supplied destination in order. The lower/upper read instruction PCs for the first bank are `0x63a25610` and `0x63a25608`. The sibling PCs are `0x63a25630` and `0x63a25628`. These are real loads from the synthetic register fixture. Six bank runs verify all 768 reads and 768 exact output stores.

### Receiver and saturated addition

The original receiver at `0x63a30ae4` takes a selector in r0 and writes 128 u16 outputs to the original PC-relative destination at `0x6443081a`. For selector zero, the first readback loop writes directly to that destination. For the tested nonzero selector one, both readback loops write to separate 256-byte frame regions and the receiver stores `min(65535, bank_0[i] + bank_1[i])` for each index. Both modes execute the original epilogue at `0x63a30b40` and the original return at `0x63a30b44`. The single-threaded fixture supplies successful boundary returns only at the two original coordination call sites `0x63a30af4` and `0x63a30b3c`. The coordination implementations are unmapped, and the fixture does not establish their behavior.

Three direct and three merge replays add 1,152 exact register reads and 768 exact final halfword stores to the previously checked inner-loop cases. The merge fixtures include three sums of zero, nine sums exactly equal to 65,535 and 216 overflowing sums, including `65535 + 65535`. A sum of 65,534 distinguishes saturation from unconditional rounding or clearing. The oracle checks every result and the untouched bytes adjacent to the output. The synthetic table seeds and expected values are independent of the native register implementation.

## Three 33-entry setup arrays at 0xf3445400–0xf34454e0

The original setup caller passes a pointer to its prepared stack table at `0x63d775ca` and BL calls `0x63d79612`. That loop reads three consecutive arrays of 33 halfwords. For each index it loads one value per array and calls the original leaves at `0x63a276f4`, `0x63a27728` and `0x63a27760`. These perform one u32 read and write at the corresponding bank `0xf3445400`, `0xf3445450` or `0xf34454a0` plus `4*(i//2)`. They place the low eleven source bits at bit position zero for even indices and at 16 for odd indices. The other register bits are preserved. Index 32 updates only the lower eleven-bit field in the last word of each bank.

Each of the four table fixtures checks the full 198-access order. Inputs contain distinguishing high bits and destination words begin with independent seed values. This verifies 396 read-modify-writes across four complete native setup loops. The three banks' effect on actual panel output remains open.

## Two diagnostic inputs without a panel-mode attribution

The original u32 loads at `0x63a2b512` and `0x63a2b51e` read `0xf3442004` and `0xf3443004` into r4 and r5. A separate consuming slice beginning at `0x63a2b628` reaches its first diagnostic branch boundary if preexisting r6 is nonzero or if `((r4 | r5) & 0x0e) != 0`. The replay tests all 50 combinations of individual low-bit fixtures from each register and both incoming r6 classes. It executes the original load and branch slices separately and stops before diagnostic emission. The index's other `0xf3442000` literal flows into a generic word-range formatter and adds no display-specific contract. The extra `0xf3445218` load is also in a diagnostic path and contributes no maturity. No normal-operation producer, control write or bit name is established for the two diagnostic status pages.

## Reproduction

Use Unicorn 2.1.4 and Python with assertions enabled. From a checkout with the companion script available:

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python replay.py "$image" > receipt.json
python -m tools.research.avcam_dashboard --out docs/avcam-map --check
```

The original Thumb ranges and literal ranges are allowlisted, executable pages are guest read-only, and all fixture data is non-executable. The readback, setup and receiver loops return to a dedicated LR sentinel. The receiver allows up to 6,000 instructions and limits the private stack to 560 bytes below entry SP. The status sampling slice stops at `0x63a2b520` and the predicate slice stops at `0x63a2b636` or `0x63a2b738`. No physical display, external interface, or QEMU display model is used. An early run correctly stopped at a caller-frame spill before the harness declared that specific four-byte fixture location; the final replay checks that spill separately. Two final runs produced the same JSON receipt SHA-256 `d8d491836bd6da9a6fff51a3c261055c3aecf5e82d87be1fe0bcb32afb293050`. The two proposed UNMAPPED-to-LOCATED page changes add about 0.0082 percentage points. No function or tag maturity is proposed.

### replay.py

```python
"""Bounded CPU-only VPH table access and sampled status-gate replay."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None,mmio=(),display_fixture_calls=False):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    transactions=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in mmio:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if display_fixture_calls and pc in (0x63a30af4,0x63a30b3c):
            assert n==4 and vm.reg_read(REGS[0])==0x006606c5
            if pc==0x63a30af4:
                assert vm.reg_read(REGS[1])==0xffffffff
            # Single-threaded replay supplies the successful coordination boundary.
            vm.reg_write(REGS[0],0)
            vm.reg_write(arm.UC_ARM_REG_LR,(pc+n)|1)
            vm.reg_write(arm.UC_ARM_REG_PC,(pc+n)|1)
            return
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if any(lo<=addr<addr+n<=hi for lo,hi in mmio):
            assert n==4 and not addr%4
            pc=vm.reg_read(arm.UC_ARM_REG_PC)
            transactions.append(("read" if kind==u.UC_MEM_READ else "write",pc,addr,
                    unpack_from("<I",vm.mem_read(addr,n))[0] if kind==u.UC_MEM_READ else value&0xffffffff))
            return
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in scratch):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return (vm.reg_read(REGS[0]),writes,observed,pcs,
            [bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], transactions,
            tuple(vm.reg_read(reg) for reg in REGS))


READBACK = ((0x63d786c6,0x63d786de,0x63a255fc,0xf3440600),
            (0x63d78728,0x63d78740,0x63a2561c,0xf3440b00))


def readback():
    total=0
    for loop,end,leaf,bank in READBACK:
        for key in (0x3921,0xa36e,0x81fb):
            low=[(key+291*j)%65536 for j in range(64)]
            high=[(key*5-761*j)%65536 for j in range(64)]
            word=[(b<<16)|a for a,b in zip(low,high)]
            halves=[item for pair in zip(low,high) for item in pair]
            _,w,_,_,(out,),tx,_=replay(
                loop,{0:DEST},((loop,end),(leaf,leaf+28)),original=((leaf+28,leaf+32),),
                scratch=((DEST,DEST+260),),mmio=((bank,bank+256),),
                staged=((bank,pack("<64I",*word)),(DEST,b"\xa5"*260)),limit=1800,stack_bytes=32)
            assert out==pack("<128H",*halves)+b"\xa5"*4
            assert w==[(DEST+2*k,2,v) for k,v in enumerate(halves)]
            assert tx==[("read", leaf+(20 if k%2==0 else 12),bank+4*(k//2),word[k//2])
                        for k in range(128)]
            total+=len(tx)
    return total


def table_writes():
    entry=0x63d79612
    bases=(0xf3445400,0xf3445450,0xf34454a0)
    addresses=tuple(base+4*j for base in bases for j in range(17))
    checked=0
    for pattern in (0,1,2,3):
        entries=[((i*59+pattern*601)^0xa871) % 65536 for i in range(99)]
        initial={address:(0x9e25883c+pattern*0x1f34621+i*0x08a21c97)&0xffffffff
                 for i,address in enumerate(addresses)}
        fixture=initial.copy()
        want=[]
        read_pcs=((0x63a27714,0x63a27706),(0x63a2774c,0x63a2773c),(0x63a27784,0x63a27774))
        write_pcs=(0x63a2771c,0x63a27754,0x63a2778c)
        for i in range(33):
            shift=16*(i%2)
            field=0x7ff<<shift
            for group,base in enumerate(bases):
                address=base+4*(i//2)
                word=fixture[address]
                new=(word&~field)|((entries[33*group+i]&0x7ff)<<shift)
                want.extend((("read",read_pcs[group][i%2],address,word),
                             ("write",write_pcs[group],address,new)))
                fixture[address]=new
        _,writes,_,_,_,tx,_=replay(
            entry,{0:A},((entry,0x63d7963e),(0x63a276f4,0x63a27722),
                         (0x63a27728,0x63a2775a),(0x63a27760,0x63a27792)),
            readonly=((A,A+198),),
            original=((0x63a27724,0x63a27728),(0x63a2775c,0x63a27760),(0x63a27794,0x63a27798)),
            mmio=tuple((base,base+68) for base in bases),
            staged=((A,pack("<99H",*entries)),*((address,pack("<I",value))
                     for address,value in initial.items())),limit=2000,stack_bytes=32)
        assert tx==want and not writes
        checked+=len(tx)
    return checked


def status_gate():
    total=0
    for low1,low2,early in product((0,1,2,4,8),(0,1,2,4,8),(0,1)):
        # First replay only the original sample instructions and their exact inputs.
        state1,state2=0x41230000|low1,0x93760000|low2
        _,writes,_,_,_,tx,regs=replay(
            0x63a2b506,{7:A},((0x63a2b506,0x63a2b522),),
            original=((0x63a2b768,0x63a2b770),),
            readonly=((A+0xfc,A+0xfe),(A+0x18e,A+0x190)),scratch=((SP+0x14,SP+0x18),),
            mmio=((0xf3442004,0xf3442008),(0xf3443004,0xf3443008)),
            staged=((0xf3442004,pack("<I",state1)),(0xf3443004,pack("<I",state2))),
            stop=0x63a2b520,stack_bytes=32)
        assert regs[4:6]==(state1,state2) and writes==[(SP+0x14,4,0)]
        assert tx==[("read",0x63a2b512,0xf3442004,state1),("read",0x63a2b51e,0xf3443004,state2)]
        # Independently enter the consuming branch. The diagnostic body is excluded.
        taken=bool(early or (low1|low2)&0xe)
        _,writes,_,_,_,tx,_=replay(
            0x63a2b628,{4:state1,5:state2,6:2*early},((0x63a2b628,0x63a2b636),),
            stop=0x63a2b636 if taken else 0x63a2b738,stack_bytes=32)
        assert not tx and not writes
        total+=1
    return total


def consumer():
    entry=0x63a30ae4
    output=0x6443081a
    edge_pairs=[(0,0),(0,65535),(65535,0),(32768,32767),(1,65535),
                (65535,65535),(1,0),(32767,32767)]
    result={"direct_calls":0,"merge_calls":0,"register_reads":0,"output_stores":0,
            "merge_zero":0,"merge_equal_max":0,"merge_overflow":0}
    for route, key in product((0,1),(0x3921,0xa36e,0x81fb)):
        pairs=edge_pairs+[((key+291*j)%65536,(key*5-761*j)%65536) for j in range(120)]
        expected=[min(65535,sum(pair)) if route else pair[0] for pair in pairs]
        words=[tuple(a|(b<<16) for a,b in zip(samples[::2],samples[1::2]))
               for samples in zip(*pairs)]
        tx_expected=[]
        for (_,_,leaf,bank), samples in zip(READBACK[:1+route],words):
            tx_expected.extend(("read",leaf+(20 if j%2==0 else 12),
                               bank+4*(j//2),samples[j//2]) for j in range(128))
        # The two original service call sites are handled as already successful.
        # No service implementation is mapped. Everything downstream executes natively.
        _,writes,calls,pcs,(data,),tx,_=replay(
            entry,{0:route},((entry,0x63a30b46),(0x63a3485c,0x63a34860),
                *((loop,end) for loop,end,_,_ in READBACK),
                *((leaf,leaf+28) for _,_,leaf,_ in READBACK)),
            original=((0x63a30b48,0x63a30b50),(0x63a34860,0x63a34864),
                      *((leaf+28,leaf+32) for _,_,leaf,_ in READBACK)),
            scratch=((output,output+260),),mmio=tuple((bank,bank+256) for _,_,_,bank in READBACK),
            staged=((output,b"\xa5"*260),*((bank,pack("<64I",*samples))
                for (_,_,_,bank),samples in zip(READBACK,words))),
            calls=(0x63d786c6,0x63d78728),limit=6000,stack_bytes=560,display_fixture_calls=True)
        assert pcs.count(0x63a30af4)==1 and pcs.count(0x63a30b3c)==1 and pcs[-1]==0x63a30b44
        assert [(pc,args[0]) for pc,args in calls]==(
            [(0x63d786c6,SP-0x108),(0x63d78728,SP-0x208)] if route else [(0x63d786c6,output)])
        assert tx==tx_expected and writes==[(output+2*j,2,value) for j,value in enumerate(expected)]
        assert data==pack("<128H",*expected)+b"\xa5"*4
        result["merge_calls" if route else "direct_calls"]+=1
        result["register_reads"]+=len(tx)
        result["output_stores"]+=len(writes)
        if route:
            result["merge_zero"]+=sum(sum(p)==0 for p in pairs)
            result["merge_equal_max"]+=sum(sum(p)==65535 for p in pairs)
            result["merge_overflow"]+=sum(sum(p)>65535 for p in pairs)
    return result


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"readback_transactions":readback(),
                      "table_transactions":table_writes(),"status_samples":status_gate(),"consumer":consumer()},indent=2))
```

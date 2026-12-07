# E8517 - libObj.so O2F `Model*ToInstance` wrappers and their constructors

Date: 2026-12-01. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or
network access; no firmware code was executed. This record raises, in shard O2F
(`docs/libobj-map/shards/O2F_usb_ptp_network.json`) only:

- 21 exports `LOCATED -> DECOMPILED`: `ModelAirplaneToInstance`, `ModelGridLineToInstance`,
  `ModelNetBrowseToInstance`, `ModelNetDeleteToInstance`, `ModelNetHighlightMakeScenarioToInstance`,
  `ModelNetHighlightSaveToInstance`, `ModelNetInfoToInstance`, `ModelNetSettingToInstance`,
  `ModelNetStreamingToInstance`, `ModelNetTransferToInstance`, `ModelNetworkInfoToInstance`,
  `ModelNetworkSettingToInstance`, `ModelUsbAutoToInstance`, `ModelUsbHostToInstance`,
  `ModelUsbLiveViewToInstance`, `ModelUsbMassToInstance`, `ModelUsbMtpToInstance`,
  `ModelUsbPowerToInstance`, `ModelWifiBackupToInstance`, `ModelWifiInfoToInstance`,
  `ModelWifiSettingToInstance`.

Nothing is raised above `DECOMPILED`: no original byte was executed, so no `SPEC_READY` is claimed. The
other 27 O2F exports (net-service `Init`/`Exit`/`RegisterCommand`/`UnregisterCommand`, the
`ObjNet*_Create`/`_Destroy` group, `LkmWIFI`, `SvcCautionIF`), every O2F tag, the O2F functions outside
these 21 wrappers and `InfraTp::SetLineTpConfig` 0x00855e1c are untouched.

## Inputs and tools

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |

The hash is the map's `image_sha256`; addresses are file addresses (load base 0). Method: the loop's
`loop/tools/libobj.py` disasm/refs commands (capstone 5, Thumb-2) over the exact bodies below, plus
`struct` reads of `.rel.dyn`, `.got` and `.data.rel.ro`. File offset of a vaddr >= 0x012fd6c0 is
`vaddr - 0x8000`, otherwise `vaddr` (segment table). Ghidra's C output was not used; every statement
below is from the instruction stream and the relocated data words.

## Wrapper shape (all 21 bodies read in full)

Every wrapper is the same 34-byte body (`ModelNetSettingToInstance`, `ModelWifiBackupToInstance` and
`ModelWifiSettingToInstance` 36 bytes only because their allocation constant needs `mov.w`):

```
push {r4, r5, r7, lr}
add  r7, sp, #0
movs r0, #<size>        ; mov.w r0, #0x270 / #0x1bc / #0x26c for the three larger ones
mov  r5, r1
blx  operator new(unsigned int) 0x000fd974
mov  r4, r0
bl   <constructor>
str  r5, [r4, #0x20]
mov  r0, r4
pop  {r4, r5, r7, pc}
<exception landing pad> mov r0, r4 ; blx operator delete 0x000fef74 ; blx __cxa_end_cleanup 0x000fee50
```

The first register argument (`r0`) is never read: it is overwritten by the size constant before the
allocation. The wrapper stores its second argument (`r1`) at object `+0x20` and returns the new object;
there is no null guard: the first store, the constructor's `this[0] = vptr`, would fault on a null result,
and the wrapper's own `str r5, [r4, #0x20]` would follow it.

## Vtable groups and the `ModelBase` constructor

Each constructor first calls 0x003fe58c, which is the `ModelBase` constructor: it loads the vtable
group at `0x0133e4f8` (class descriptor `0x0133e4d8`, class name `9ModelBase` at `0x00f24da0`), builds
the members at `this+0x24` (0x003cb1d4, then 0x003cb828 with one literal argument) and `this+0x68`
(0x00365780), and clears the base bytes `this+0x64`, `+0x65`, `+0x66`, `+0x80`, `+0x81` to 0 with
`this+0x67` = 1 (0x003fe5e4..0x003fe602).

Every derived constructor then reads its own group address `V` from a `.got` slot
(`0x0136a320 + offset`, each an `R_ARM_RELATIVE` relocation whose in-place addend is `V`) and stores
`V + 8` at `this+0` and `V + 0x5c` at `this+0x24`, i.e. the primary and the secondary vtable entry
points of one group. Reading the group data confirms the layout: `[V+4]` is the class descriptor `R`,
`[V-0x10 or V-0xc]` is `R` itself, `[R+4]` is the mangled class-name string, so `[vptr-4]` of every
stored vptr reads back `R`; the secondary block at `V+0x54` holds offset-to-top `0xffffffdc` (-0x24)
and `R` again, and its first entry point is `V+0x5c`.

## The 21 exports

`s` is the shard `size`, `alloc` the `operator new` constant, `V` the group address, `pri`/`sec` the
two stored entry points, and `name` the class-name string behind `[vptr-4]`.

| Export | Addr | s | alloc | Constructor | V | pri | sec | name |
| --- | --- | ---: | ---: | --- | --- | --- | --- | --- |
| `ModelAirplaneToInstance` | 0x003aea64 | 34 | 0x84 | 0x003aea3c | 0x01339688 | 0x01339690 | 0x013396e4 | `13ModelAirplane` |
| `ModelGridLineToInstance` | 0x0058c2ec | 34 | 0xb4 | 0x0058c2c4 | 0x01346210 | 0x01346218 | 0x0134626c | `13ModelGridLine` |
| `ModelNetBrowseToInstance` | 0x0063c7f0 | 34 | 0xc4 | 0x0063c764 | 0x0134c2a0 | 0x0134c2a8 | 0x0134c2fc | `14ModelNetBrowse` |
| `ModelNetDeleteToInstance` | 0x0064a294 | 34 | 0xb0 | 0x0064a210 | 0x0134ca20 | 0x0134ca28 | 0x0134ca7c | `14ModelNetDelete` |
| `ModelNetHighlightMakeScenarioToInstance` | 0x0064dec8 | 34 | 0xd0 | 0x0064de54 | 0x0134ca98 | 0x0134caa0 | 0x0134caf4 | `29ModelNetHighlightMakeScenario` |
| `ModelNetHighlightSaveToInstance` | 0x006508f4 | 34 | 0xd4 | 0x0065087c | 0x0134cb00 | 0x0134cb08 | 0x0134cb5c | `21ModelNetHighlightSave` |
| `ModelNetInfoToInstance` | 0x00651044 | 34 | 0x84 | 0x0065101c | 0x0134cb80 | 0x0134cb88 | 0x0134cbdc | `12ModelNetInfo` |
| `ModelNetSettingToInstance` | 0x00655920 | 36 | 0x270 | 0x006558f0 | 0x0134cbe8 | 0x0134cbf0 | 0x0134cc44 | `15ModelNetSetting` |
| `ModelNetStreamingToInstance` | 0x00659f9c | 34 | 0xd8 | 0x00659f18 | 0x0134cc68 | 0x0134cc70 | 0x0134ccc4 | `17ModelNetStreaming` |
| `ModelNetTransferToInstance` | 0x0065a92c | 34 | 0x84 | 0x0065a904 | 0x0134cce0 | 0x0134cce8 | 0x0134cd3c | `16ModelNetTransfer` |
| `ModelNetworkInfoToInstance` | 0x0065aba0 | 34 | 0x84 | 0x0065ab78 | 0x0134cd48 | 0x0134cd50 | 0x0134cda4 | `16ModelNetworkInfo` |
| `ModelNetworkSettingToInstance` | 0x0065add0 | 34 | 0x84 | 0x0065ada8 | 0x0134cdc0 | 0x0134cdc8 | 0x0134ce1c | `19ModelNetworkSetting` |
| `ModelUsbAutoToInstance` | 0x00717ed4 | 34 | 0xc4 | 0x00717eac | 0x01350ae8 | 0x01350af0 | 0x01350b44 | `12ModelUsbAuto` |
| `ModelUsbHostToInstance` | 0x00719bc0 | 34 | 0x94 | 0x00719b98 | 0x01350b60 | 0x01350b68 | 0x01350bbc | `12ModelUsbHost` |
| `ModelUsbLiveViewToInstance` | 0x0071a588 | 34 | 0x84 | 0x0071a560 | 0x01350bc8 | 0x01350bd0 | 0x01350c24 | `16ModelUsbLiveView` |
| `ModelUsbMassToInstance` | 0x0071a85c | 34 | 0xb4 | 0x0071a834 | 0x01350c48 | 0x01350c50 | 0x01350ca4 | `12ModelUsbMass` |
| `ModelUsbMtpToInstance` | 0x0071c3dc | 34 | 0xc4 | 0x0071c3b4 | 0x01350cb0 | 0x01350cb8 | 0x01350d0c | `11ModelUsbMtp` |
| `ModelUsbPowerToInstance` | 0x0071e0dc | 34 | 0x90 | 0x0071e0b4 | 0x01350d28 | 0x01350d30 | 0x01350d84 | `13ModelUsbPower` |
| `ModelWifiBackupToInstance` | 0x00721d58 | 36 | 0x1bc | 0x00721d30 | 0x01351040 | 0x01351048 | 0x0135109c | `15ModelWifiBackup` |
| `ModelWifiInfoToInstance` | 0x00723800 | 34 | 0xa8 | 0x007237d8 | 0x013510c0 | 0x013510c8 | 0x0135111c | `13ModelWifiInfo` |
| `ModelWifiSettingToInstance` | 0x0072781c | 36 | 0x26c | 0x007277ec | 0x01351128 | 0x01351130 | 0x01351184 | `16ModelWifiSetting` |

Fourteen of these constructors are only the `ModelBase` call plus the two vptr stores (0x28-byte
function extents; the executed body ends at the `pop`): `ModelAirplane` 0x003aea3c, `ModelGridLine` 0x0058c2c4, `ModelNetInfo` 0x0065101c,
`ModelNetTransfer` 0x0065a904, `ModelNetworkInfo` 0x0065ab78, `ModelNetworkSetting` 0x0065ada8,
`ModelUsbAuto` 0x00717eac, `ModelUsbHost` 0x00719b98, `ModelUsbLiveView` 0x0071a560,
`ModelUsbMass` 0x0071a834, `ModelUsbMtp` 0x0071c3b4, `ModelUsbPower` 0x0071e0b4,
`ModelWifiBackup` 0x00721d30, `ModelWifiInfo` 0x007237d8.

## The seven constructors with member initialisation

All offsets are on `this`; `-1` marks a 32-bit `0xffffffff` sentinel (id/status fields, the same
pattern the `ModelBase` constructor and E8502's model wrappers use) and every listed store is read
from the instruction stream.

| Constructor | Stores besides the two vptrs |
| --- | --- |
| `ModelNetBrowse` 0x0063c764 | `+0x84`=0; member ctor 0x0063c744(`this+0x88`, 0, two stack temporaries); `+0x94` byte 0; -1 at `+0x98/+0x9c/+0xa0/+0xa8/+0xac/+0xb4/+0xb8`; 0 at `+0xa4/+0xb0/+0xbc/+0xc0` |
| `ModelNetDelete` 0x0064a210 | `+0x84`=0; -1 at `+0x88/+0x8c/+0x90`; 0 at `+0x94/+0x98`; bytes `+0x9c/+0x9d`=0 and `+0x9e/+0x9f`=1; `+0xa0`=0; member ctor 0x0063c744(`this+0xa4`, 0, two stack temporaries) |
| `ModelNetHighlightMakeScenario` 0x0064de54 | `+0x84`=0, `+0x8c` byte 0, `+0xa0`=0; -1 at `+0x88/+0x90/+0x94/+0x98/+0x9c`; member ctor 0x00345ac4(`this+0xa4`); 0 at `+0xb0/+0xb4/+0xb8/+0xbc`, `+0xc0`=1; member ctor 0x001a784a(`this+0xc4`) |
| `ModelNetHighlightSave` 0x0065087c | `+0x84`=0, `+0x8c` byte 0, `+0x94`=0, `+0xa0`=0; -1 at `+0x88/+0x90/+0x98/+0x9c/+0xa4/+0xa8`; member ctor 0x00345ac4(`this+0xac`); 0 at `+0xb8/+0xbc`; member ctor 0x00345ac4(`this+0xc0`); 0 at `+0xcc/+0xd0` |
| `ModelNetSetting` 0x006558f0 | member ctor 0x006558e2(`this+0x88`) only (one 0x270-byte object, no other field written here) |
| `ModelNetStreaming` 0x00659f18 | `+0x84`=-1; bytes `+0x88/+0x89`=0; `+0x8c`=-1; `+0x90`=0; member ctor 0x001a784a(`this+0x94`); 0 at `+0xa0/+0xa4`; -1 at `+0xa8/+0xac/+0xb0/+0xb4/+0xb8/+0xbc/+0xc0/+0xc4/+0xc8/+0xcc/+0xd0/+0xd4` |
| `ModelWifiSetting` 0x007277ec | member ctor 0x007277de(`this+0x88`) only (one 0x26c-byte object, no other field written here) |

The member constructors are thin forwarders of the library's own sub-object types:
0x0063c744 = 0x00383502 then 0x0063c724, 0x00345ac4 -> 0x00345ab6 -> 0x00345aa8,
0x001a784a -> 0x001a783c -> 0x001a782e, 0x006558e2 -> 0x006558ce, 0x007277de -> 0x007277ca. Their
member classes are not named here (no RTTI name was resolved for those sub-objects).

## Confirmed / not claimed

Confirmed by reading: all 21 wrapper bodies, all 21 constructor bodies, the allocation size of each,
the `ModelBase` base constructor 0x003fe58c and the base field init, the class name behind
`[vptr-4]` for each stored vptr, the two entry points and the -0x24 secondary offset-to-top, and the
field-init list of the seven larger constructors.

Not claimed: the meaning of the `this+0x20` argument (nothing in these bodies reads it back), the
member classes built by 0x0063c744/0x00345ac4/0x001a784a/0x006558e2/0x007277de, the virtual functions
behind the entry points, whether `operator new` 0x000fd974 throws or returns null, and any run-time
behaviour. No original bytes were executed, so no item is `SPEC_READY`.

## Ledger

21 rows, one per promoted export, in `docs/libobj-map/O2F-toinstance.jsonl`. The shard's `functions`
block moves from `located: 39, decompiled: 6` to `located: 18, decompiled: 27` (total 48 unchanged);
the 27 other exports, the tags, the imports and the `abi_items` list are unchanged, and no `vaddr`,
`size`, name or total was edited.

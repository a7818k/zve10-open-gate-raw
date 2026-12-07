# E0773 — Picture profile, color, picture effect and stabilization checks

Offline, 2026-11-28. Input is the 16,674,456-byte extracted ILCE-6400 2.00 ORIL image at 0x635c6000, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 documents the diagnostic grading boundary and earlier 236 tags. This pass compares no settings through a live camera.

| Command | Raw Thumb callback entry | Comparison sites | Indexed tag additions |
| --- | --- | --- | --- |
| 0x4066 picture profile | 0x63bd7ebc | 44 | 44 |
| 0x409a picture effect | 0x63bd8b14 | 12 | 12 |
| 0x40f2 color depth | 0x63bda0a8 | 6 | 6 |
| 0x4100 still SteadyShot | 0x63bda694 | 6 | 6 |
| 0x4101 movie SteadyShot | 0x63bda76c | 6 | 3 beyond 0x4100 |

The original image determines the Thumb pointer at command-record +12. Each run starts at that address with r0 pointing to an independent read-only fixture message and r1 holding the marker; the original helper 0x63be0c7c derives settings base 0x64407c40. The private settings pages are read-only to guest code. Mismatches stop before executing the original logger at 0x6393ff0c and qualify r0/r1 format/function addresses and r2/r3 operands. Accepted returns stop at the artificial LR 0x10002000. 900 instructions is the per-case ceiling. Code and read ranges are explicit and non-stack writes are rejected. Logger behavior, downstream rendering, enum validity, units and physical stabilization remain outside scope. All proposed tag maturity is DECOMPILED.

## Profile

The verifier locates every executed CMP r2,r3 at marker 1, independently changes each input byte, tests full sign and maximum values, and confirms that the original equality branch skips logging. It records original loads and byte assembly. Most s8 fields sign-extend both sides. Three detail fields use different sign extension on each side: PP_DetailLevel, PP_DetailVHBalance and PP_DetailHighlightDetailSet load the stored one-byte value with LDRB and the request with LDRSB. A raw pair of 0x80 therefore compares 128 against -128. This result follows the recorded instructions and wide logger operands. The two color-correction phases assemble an unsigned u16 request from the consecutive low/high bytes at +0x29/+0x2a and +0x2f/+0x30. They compare against native u16 settings at 0x64407e18 and 0x64407e1e. No nibble masking or sub-byte extraction is present in the selected comparison paths. Numeric strings intentionally print the original %d format and do not imply a signed stored word where an original LDR passes all 32 bits unchanged.

## Picture effects

At 0x63bd8b2c a full 32-bit stored selector is compared with zero-extended message +8. A mismatch tail-calls the general effect logger before the TBB. Even identical low bytes logged a mismatch when the stored selector was 0x92345601 and request was 1. An equal selector enters TBB at 0x63bd8b40 only for 1..13. Cases 2/4/10 branch directly to the return, as do 0 and values above 13 through the range check. The table resolves as follows.

| Selector | Subordinate label(s) | Request offset(s) |
| --- | --- | --- |
| 1 | toy_camera_effect, toy_camera_shd_level | +0xb, +0x13 |
| 3 | posterization_effect | +0xa |
| 5 | soft_high_key_effect | +0x12 |
| 6 | part_color_effect | +0xc |
| 7 | rough_monochrome_effect_grainy_level | +0xd |
| 8 | soft_focus_effect_level | +0xe |
| 9 | hdr_art_effect_level | +0x9 |
| 11 | miniature_focus_area | +0xf |
| 12 | watercolor_effect_level | +0x10 |
| 13 | illust_effect_level | +0x11 |

The subordinate option reads the full u32 at 0x64407d38 and compares it with the selected unsigned byte. For mode 1 the additional signed shading byte in state at 0x64407d3c is compared with signed message +0x13. The mode 1 option report returns to the shading comparison if the logger returns normally; other subordinate reports and shading report tail-call the logger. Branch continuation and the common tail are recorded by original LR evidence and static instructions; the logger itself is only an observation boundary.

## Color depth and SteadyShot

The independent six-color checker at 0x40f2 compares six s8 fields at 0x64408290..0x64408295 with signed bytes +0x8..+0xd. This is distinct from the profile's own six s8 fields and labels. Each SteadyShot checker consumes the same three request operands twice: +8 and +9 are unsigned byte requests for distinct full-word state fields, and +0xa/+0xb are assembled as one unsigned little-endian u16. Both use the shared state triplet 0x644083ac/0x644083b0/0x644083b4 before the still-only 0x644083b8/0x644083bc/0x644083c0 or movie-only 0x644083c4/0x644083c8/0x644083cc triplet. Because the shared and mode-specific fields use the same request offsets, a mode-specific mismatch was isolated by aligning the earlier shared field with the changed request while preserving the old value at the selected later field. The three shared strings have two distinct verified call sites each and are counted once.

Two 924-case passes reproduced all 74 comparison sites. Each recorded format matched the original indexed string address for its tag. The seven previously located tags and 64 newly reviewed tags all qualify at the diagnostic comparison boundary.

| Tag | Command | Compare PC | Equal destination | Old address and type | Request offset and type | Format VA | Effect selector |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `PP_ColorMode` | 0x4066 | 0x63bd7ed4 | 0x63bd7ee8 | 0x64407ddc u32 | +0x08 u8 | 0x63f7ef8d | any |
| `PP_ColorModeLevel` | 0x4066 | 0x63bd7eee | 0x63bd7f02 | 0x64407de0 u8 | +0x09 u8 | 0x63f7efc6 | any |
| `PP_WBShiftLB` | 0x4066 | 0x63bd7f0a | 0x63bd7f1a | 0x64407de1 s8 | +0x0a s8 | 0x63f7f004 | any |
| `PP_WBShiftCC` | 0x4066 | 0x63bd7f22 | 0x63bd7f32 | 0x64407de2 s8 | +0x0b s8 | 0x63f7f03d | any |
| `PP_WBShiftRgain` | 0x4066 | 0x63bd7f3a | 0x63bd7f4a | 0x64407de3 s8 | +0x0c s8 | 0x63f7f076 | any |
| `PP_WBShiftBgain` | 0x4066 | 0x63bd7f52 | 0x63bd7f62 | 0x64407de4 s8 | +0x0d s8 | 0x63f7f0b2 | any |
| `PP_WBShiftFilterType` | 0x4066 | 0x63bd7f68 | 0x63bd7f78 | 0x64407de8 u32 | +0x0e u8 | 0x63f7f0ee | any |
| `PP_ColorDepthRed` | 0x4066 | 0x63bd7f80 | 0x63bd7f90 | 0x64407dec s8 | +0x0f s8 | 0x63f7f12f | any |
| `PP_ColorDepthGreen` | 0x4066 | 0x63bd7f98 | 0x63bd7fa8 | 0x64407ded s8 | +0x10 s8 | 0x63f7f16c | any |
| `PP_ColorDepthBlue` | 0x4066 | 0x63bd7fb0 | 0x63bd7fc0 | 0x64407dee s8 | +0x11 s8 | 0x63f7f1ab | any |
| `PP_ColorDepthCyan` | 0x4066 | 0x63bd7fc8 | 0x63bd7fd8 | 0x64407def s8 | +0x12 s8 | 0x63f7f1e9 | any |
| `PP_ColorDepthMagenta` | 0x4066 | 0x63bd7fe0 | 0x63bd7ff0 | 0x64407df0 s8 | +0x13 s8 | 0x63f7f227 | any |
| `PP_ColorDepthYellow` | 0x4066 | 0x63bd7ff8 | 0x63bd8008 | 0x64407df1 s8 | +0x14 s8 | 0x63f7f268 | any |
| `PP_ColorSaturation` | 0x4066 | 0x63bd8010 | 0x63bd8020 | 0x64407df2 s8 | +0x15 s8 | 0x63f7f2a8 | any |
| `PP_ColorHue` | 0x4066 | 0x63bd8028 | 0x63bd8038 | 0x64407df3 s8 | +0x16 s8 | 0x63f7f2e7 | any |
| `PP_BlackLevel` | 0x4066 | 0x63bd8040 | 0x63bd8050 | 0x64407df4 s8 | +0x17 s8 | 0x63f7f31f | any |
| `PP_BlackGammaRange` | 0x4066 | 0x63bd8056 | 0x63bd8066 | 0x64407df8 u32 | +0x18 u8 | 0x63f7f359 | any |
| `PP_BlackGammaLevel` | 0x4066 | 0x63bd806e | 0x63bd807e | 0x64407dfc s8 | +0x19 s8 | 0x63f7f398 | any |
| `PP_GammaType` | 0x4066 | 0x63bd8084 | 0x63bd8094 | 0x64407dfd u8 | +0x1a u8 | 0x63f7f3d7 | any |
| `PP_KneeMode` | 0x4066 | 0x63bd809a | 0x63bd80aa | 0x64407dfe u8 | +0x1b u8 | 0x63f7f410 | any |
| `PP_KneeMaxPoint` | 0x4066 | 0x63bd80b0 | 0x63bd80c0 | 0x64407dff u8 | +0x1c u8 | 0x63f7f448 | any |
| `PP_KneeSense` | 0x4066 | 0x63bd80c6 | 0x63bd80d6 | 0x64407e00 u32 | +0x1d u8 | 0x63f7f484 | any |
| `PP_KneePoint` | 0x4066 | 0x63bd80dc | 0x63bd80ec | 0x64407e04 u8 | +0x1e u8 | 0x63f7f4bd | any |
| `PP_KneeSlope` | 0x4066 | 0x63bd80f4 | 0x63bd8104 | 0x64407e05 s8 | +0x1f s8 | 0x63f7f4f6 | any |
| `PP_DetailMode` | 0x4066 | 0x63bd810c | 0x63bd811c | 0x64407e06 u8 | +0x20 u8 | 0x63f7f52f | any |
| `PP_DetailLevel` | 0x4066 | 0x63bd8124 | 0x63bd8134 | 0x64407e07 u8 | +0x21 s8 | 0x63f7f569 | any |
| `PP_DetailVHBalance` | 0x4066 | 0x63bd813c | 0x63bd814c | 0x64407e08 u8 | +0x22 s8 | 0x63f7f5a4 | any |
| `PP_DetailBWBalance` | 0x4066 | 0x63bd8154 | 0x63bd8164 | 0x64407e09 u8 | +0x23 u8 | 0x63f7f5e3 | any |
| `PP_DetailLimit` | 0x4066 | 0x63bd816c | 0x63bd817c | 0x64407e0a u8 | +0x24 u8 | 0x63f7f622 | any |
| `PP_DetailCrispening` | 0x4066 | 0x63bd8184 | 0x63bd8194 | 0x64407e0b u8 | +0x25 u8 | 0x63f7f65d | any |
| `PP_DetailHighlightDetailSet` | 0x4066 | 0x63bd819c | 0x63bd81ac | 0x64407e0c u8 | +0x26 s8 | 0x63f7f69d | any |
| `PP_color_correct_type` | 0x4066 | 0x63bd81b4 | 0x63bd81c4 | 0x64407e10 u32 | +0x27 u8 | 0x63f7f6e5 | any |
| `PP_color_correct_ch` | 0x4066 | 0x63bd81cc | 0x63bd81dc | 0x64407e14 u32 | +0x28 u8 | 0x63f7f727 | any |
| `PP_color_correct_phase1` | 0x4066 | 0x63bd81ec | 0x63bd81fc | 0x64407e18 u16 | +0x29 u16 | 0x63f7f767 | any |
| `PP_color_correct_range1` | 0x4066 | 0x63bd8204 | 0x63bd8214 | 0x64407e1a u8 | +0x2b u8 | 0x63f7f7ab | any |
| `PP_color_correct_saturation1` | 0x4066 | 0x63bd821c | 0x63bd822c | 0x64407e1b u8 | +0x2c u8 | 0x63f7f7ef | any |
| `PP_color_correct_rev_saturation1` | 0x4066 | 0x63bd8234 | 0x63bd8244 | 0x64407e1c s8 | +0x2d s8 | 0x63f7f838 | any |
| `PP_color_correct_rev_hue1` | 0x4066 | 0x63bd824c | 0x63bd825c | 0x64407e1d s8 | +0x2e s8 | 0x63f7f885 | any |
| `PP_color_correct_phase2` | 0x4066 | 0x63bd826c | 0x63bd827c | 0x64407e1e u16 | +0x2f u16 | 0x63f7f8cb | any |
| `PP_color_correct_range2` | 0x4066 | 0x63bd8284 | 0x63bd8294 | 0x64407e20 u8 | +0x31 u8 | 0x63f7f90f | any |
| `PP_color_correct_saturation2` | 0x4066 | 0x63bd829c | 0x63bd82ac | 0x64407e21 u8 | +0x32 u8 | 0x63f7f953 | any |
| `PP_color_correct_rev_saturation2` | 0x4066 | 0x63bd82b4 | 0x63bd82c4 | 0x64407e22 s8 | +0x33 s8 | 0x63f7f99c | any |
| `PP_color_correct_rev_hue2` | 0x4066 | 0x63bd82cc | 0x63bd82dc | 0x64407e23 s8 | +0x34 s8 | 0x63f7f9e9 | any |
| `PP_Mode` | 0x4066 | 0x63bd82e4 | 0x63bd82f8 | 0x64407dd8 u32 | +0x35 u8 | 0x63f7fa2f | any |
| `picture_effect` | 0x409a | 0x63bd8b2c | 0x63bd8b3a | 0x64407d34 u32 | +0x08 u8 | 0x63f80297 | any |
| `toy_camera_effect` | 0x409a | 0x63bd8b58 | 0x63bd8b68 | 0x64407d38 u32 | +0x0b u8 | 0x63f802d2 | 1 |
| `toy_camera_shd_level` | 0x409a | 0x63bd8b70 | 0x63bd8c38 | 0x64407d3c s8 | +0x13 s8 | 0x63f80310 | 1 |
| `posterization_effect` | 0x409a | 0x63bd8b84 | 0x63bd8c38 | 0x64407d38 u32 | +0x0a u8 | 0x63f80351 | 3 |
| `soft_high_key_effect` | 0x409a | 0x63bd8c24 | 0x63bd8c38 | 0x64407d38 u32 | +0x12 u8 | 0x63f8056b | 5 |
| `part_color_effect` | 0x409a | 0x63bd8b98 | 0x63bd8c38 | 0x64407d38 u32 | +0x0c u8 | 0x63f80392 | 6 |
| `rough_monochrome_effect_grainy_level` | 0x409a | 0x63bd8bac | 0x63bd8c38 | 0x64407d38 u32 | +0x0d u8 | 0x63f803d0 | 7 |
| `soft_focus_effect_level` | 0x409a | 0x63bd8bc0 | 0x63bd8c38 | 0x64407d38 u32 | +0x0e u8 | 0x63f80421 | 8 |
| `hdr_art_effect_level` | 0x409a | 0x63bd8bd4 | 0x63bd8c38 | 0x64407d38 u32 | +0x09 u8 | 0x63f80465 | 9 |
| `miniature_focus_area` | 0x409a | 0x63bd8be8 | 0x63bd8c38 | 0x64407d38 u32 | +0x0f u8 | 0x63f804a6 | 11 |
| `watercolor_effect_level` | 0x409a | 0x63bd8bfc | 0x63bd8c38 | 0x64407d38 u32 | +0x10 u8 | 0x63f804e7 | 12 |
| `illust_effect_level` | 0x409a | 0x63bd8c10 | 0x63bd8c38 | 0x64407d38 u32 | +0x11 u8 | 0x63f8052b | 13 |
| `ColorDepthRed` | 0x40f2 | 0x63bda0c0 | 0x63bda0d0 | 0x64408290 s8 | +0x08 s8 | 0x63f81e5e | any |
| `ColorDepthGreen` | 0x40f2 | 0x63bda0d8 | 0x63bda0e8 | 0x64408291 s8 | +0x09 s8 | 0x63f81e98 | any |
| `ColorDepthBlue` | 0x40f2 | 0x63bda0f0 | 0x63bda100 | 0x64408292 s8 | +0x0a s8 | 0x63f81ed4 | any |
| `ColorDepthCyan` | 0x40f2 | 0x63bda108 | 0x63bda118 | 0x64408293 s8 | +0x0b s8 | 0x63f81f0f | any |
| `ColorDepthMagenta` | 0x40f2 | 0x63bda120 | 0x63bda130 | 0x64408294 s8 | +0x0c s8 | 0x63f81f4a | any |
| `ColorDepthYellow` | 0x40f2 | 0x63bda138 | 0x63bda14c | 0x64408295 s8 | +0x0d s8 | 0x63f81f88 | any |
| `steadyshot_info` | 0x4100 | 0x63bda6aa | 0x63bda6ba | 0x644083ac u32 | +0x08 u8 | 0x63f8264c | any |
| `steadyshot_info` | 0x4101 | 0x63bda782 | 0x63bda792 | 0x644083ac u32 | +0x08 u8 | 0x63f8264c | any |
| `steadyshot_body_axis` | 0x4100 | 0x63bda6c0 | 0x63bda6d0 | 0x644083b0 u32 | +0x09 u8 | 0x63f82688 | any |
| `steadyshot_body_axis` | 0x4101 | 0x63bda798 | 0x63bda7a8 | 0x644083b0 u32 | +0x09 u8 | 0x63f82688 | any |
| `us_steadyshot_focal_length` | 0x4100 | 0x63bda6dc | 0x63bda6ec | 0x644083b4 u16 | +0x0a u16 | 0x63f826c9 | any |
| `us_steadyshot_focal_length` | 0x4101 | 0x63bda7b4 | 0x63bda7c4 | 0x644083b4 u16 | +0x0a u16 | 0x63f826c9 | any |
| `steadyshot_info_still` | 0x4100 | 0x63bda6f2 | 0x63bda702 | 0x644083b8 u32 | +0x08 u8 | 0x63f82710 | any |
| `steadyshot_body_axis_still` | 0x4100 | 0x63bda708 | 0x63bda718 | 0x644083bc u32 | +0x09 u8 | 0x63f82752 | any |
| `us_steadyshot_focal_length_still` | 0x4100 | 0x63bda724 | 0x63bda738 | 0x644083c0 u16 | +0x0a u16 | 0x63f82799 | any |
| `steadyshot_info_movie` | 0x4101 | 0x63bda7ca | 0x63bda7da | 0x644083c4 u32 | +0x08 u8 | 0x63f827e6 | any |
| `steadyshot_body_axis_movie` | 0x4101 | 0x63bda7e0 | 0x63bda7f0 | 0x644083c8 u32 | +0x09 u8 | 0x63f82828 | any |
| `us_steadyshot_focal_length_movie` | 0x4101 | 0x63bda7fc | 0x63bda810 | 0x644083cc u16 | +0x0a u16 | 0x63f8286f | any |

### Standalone picture checker tests

Run from the repository root with Python and Unicorn 2.1.4. The command reads the pinned ILCE-6400 2.00 image and uses private fixture state. The only accepted stops are the caller return and the original common logger. The snippet demonstrates mixed signedness, little-endian assembly and selection of the picture-effect-specific branch.

```sh
.venv/bin/python - firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack
from sys import argv
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR,
)

image = Path(argv[1]).read_bytes()
assert len(image) == 16674456
assert sha256(image).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base, table, cfg = 0x635c6000, 0x645773c8, 0x64407c40
msg, stack, ret, log = 0x10000000, 0x10001000, 0x10002000, 0x6393ff0c
registers = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
pointers = {i:c for i,h,f,c in iter_unpack("<4I", image[table-base:table-base+285*16])}

def run(cid, marker, saved, requested):
    start, end, pool = {0x4066:(0x63bd7ebc,0x63bd82fc,0x63bd84c0),
                        0x409a:(0x63bd8b14,0x63bd8c3c,0x63bd8c9c)}[cid]
    assert pointers[cid] == start|1
    code = ((start,end),(0x63be0c7c,0x63be0c82))
    rom = ((start,pool),(0x63be0c7c,0x63be0c88))
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {p for lo,hi in rom for p in range(lo&~0xfff,(hi+0xfff)&~0xfff,4096)}
    for page in pages:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-base:page-base+4096])
    vm.mem_map(cfg&~0xfff,4096,u.UC_PROT_READ)
    vm.mem_map(msg,4096,u.UC_PROT_READ)
    vm.mem_map(stack,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for address,data in (*[(a,bytes(v)) for a,v in saved.items()],
                         *[(msg+a,bytes(v)) for a,v in requested.items()]):
        vm.mem_write(address,data)
    for reg,value in ((UC_ARM_REG_R0,msg),(UC_ARM_REG_R1,marker),
                      (UC_ARM_REG_SP,stack+2048),(UC_ARM_REG_LR,ret|1)):
        vm.reg_write(reg,value)
    pcs, stops = [], []

    def code_hook(machine, pc, n, _):
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),hex(pc)
        pcs.append(pc)

    def memory(machine,access,addr,n,value,_):
        if stack<=addr<addr+n<=stack+4096:
            return
        assert access==u.UC_MEM_READ
        assert any(lo<=addr<addr+n<=hi for lo,hi in (*rom,(cfg,cfg+0x800),(msg,msg+64)))

    def invalid(machine,access,address,n,value,_):
        assert access==u.UC_MEM_FETCH_UNMAPPED and address in (ret,log),hex(address)
        stops.append((address,tuple(vm.reg_read(reg) for reg in registers)))
        return False

    vm.hook_add(u.UC_HOOK_CODE,code_hook)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(start|1,0,count=900)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED
    assert len(stops)==1
    address,arguments=stops[0]
    return address,arguments,pcs

stop,r,pcs=run(0x4066,1,{0x64407e07:[0x80]},{0x21:[0x80]})
assert stop==log and r[0]==0x63f7f569 and r[2:]==(0x80,0xffffff80)
assert 0x63bd8124 in pcs and 0x63bd8134 not in pcs
stop,r,pcs=run(0x4066,1,{0x64407e18:[0x34,0x12]},{0x29:[0x78,0x56]})
assert stop==log and r[0]==0x63f7f767 and r[2:]==(0x1234,0x5678)
assert 0x63bd81ec in pcs
stop,r,pcs=run(0x4066,0,{0x64407e07:[0x80]},{0x21:[0x80]})
assert stop==ret and 0x63bd8124 not in pcs

stop,r,pcs=run(0x409a,1,{0x64407d34:pack("<I",1)},{8:[1],0x13:[0x80]})
assert stop==log and r[0]==0x63f80310 and r[2:]==(0,0xffffff80)
assert all(pc in pcs for pc in (0x63bd8b40,0x63bd8b58,0x63bd8b70))
stop,r,pcs=run(0x409a,1,{0x64407d34:pack("<I",0x92345601)},{8:[1],0x13:[0x80]})
assert stop==log and r[0]==0x63f80297 and r[2:]==(0x92345601,1)
assert 0x63bd8b40 not in pcs
stop,r,pcs=run(0x409a,1,{0x64407d34:pack("<I",2)},{8:[2],0x13:[0x80]})
assert stop==ret and 0x63bd8b40 in pcs and 0x63bd8b70 not in pcs
print("Six original-code cases passed: picture profile and picture effects")
PYTHON
```

The broader replay exercises 924 cases, covers 74 fields across five original checker instances, and establishes the complete indexed-format set for 71 tags. It separately tests byte positions, signed and unsigned extension, equality, mismatch, marker bypass and effect-mode table selection. These are local diagnostics. Logging internals, menu validity and rendering or lens effects remain open.

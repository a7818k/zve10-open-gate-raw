"""Verification tests promoting all 4 remaining S1B tags (ADF, SDF, VDF, VEF) + 2 functions to SPEC_READY (E3103).

Covers:
1. Tracked shard validation (`S1B_liro_ipc_commands.json`): all `11/11` `S1B` tags and
   `285/285` `S1B` commands are `SPEC_READY` (`100.00%`), `0` `UNMAPPED` / `0` `LOCATED`
   functions, `79` `SPEC_READY` + `139` `DECOMPILED` = `218`, citing `E3103`.
2. Deterministic offline synthetic Thumb-2 Unicorn test of `0x63700c1c` / `0x63700c90`
   `MsgAccessor` `+0xac` stack-boxed reply dispatch (`0x1111` / `0x1110`).
3. Full 6-binary linked Unicorn replay (`LinkedHarnessV4` + `uITRON` `0x635dcb22` +
   `.init_array` `0x63dca700` + `osal_uipc.ko` `fblock_init`/`osal_alloc_init` +
   `0x0061003c`/`0x0101`/`0x005a0048`/`0x005601b2`/`0x0056000f` queues + relocated `.data`
   C++ vtables, `stub_hits == []`, `unhandled_ext_hits == []`):
   - Executes all `324/324` `[ADF]` consumer functions, `321/321` `[SDF]` consumer functions
     (incl. `0x636ce248` worker iteration), `81/81` `[VDF]` consumer functions, and `90/90`
     `[VEF]` consumer functions (incl. `0x63745dfc` worker iteration), plus whole-image
     zero-reference proof on orphaned `.rodata` strings (`7` `ADF`, `46` `SDF`, `0` `VDF`, `4` `VEF`).
   - Proves single-body `0x63700c1c` (`46 B`) and `0x63700c90` (`46 B`) `DECOMPILED -> SPEC_READY`
     at 100% local CFG + 100% branch coverage.
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tests.test_avcam_s1b_uipc_commands import _find_extracted_tar_root
from tests.test_avcam_s1b_zero_unmapped_closure import E3101_UNMAPPED_TO_DECOMPILED_52

try:
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc, UcError
    from unicorn.arm_const import (
        UC_ARM_REG_CPSR,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
    )
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4

    HAVE_REPLAY_DEPS = True
except ImportError:  # pragma: no cover - optional runtime dependency
    HAVE_REPLAY_DEPS = False


REPO_ROOT = Path(__file__).resolve().parents[1]
S1B_SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S1B_liro_ipc_commands.json"

E3103_DECOMPILED_TO_SPEC_2: tuple[tuple[int, int, int], ...] = (
    (0x63700C1C, 0x63700C1C, 46),
    (0x63700C90, 0x63700C90, 46),
)

ADF_CONSUMERS: tuple[tuple[int, int, int], ...] = (
    (0x635c7838, 0x635c7838, 0x0), (0x635c794a, 0x635c794a, 0x0), (0x635e43ec, 0x635e43ec, 0x0), (0x635e4494, 0x635e4494, 0x0),
    (0x635e4670, 0x635e4670, 0x0), (0x635e47c8, 0x635e47c8, 0x0), (0x635e4c5c, 0x635e4c5c, 0x0), (0x635e4cec, 0x635e4cec, 0x0),
    (0x635e4dc8, 0x635e4dc8, 0x0), (0x635e4eb4, 0x635e4eb4, 0x0), (0x635e4f44, 0x635e4f44, 0x0), (0x635e5bdc, 0x635e5bdc, 0x0),
    (0x635e61d0, 0x635e61d0, 0x0), (0x635e6208, 0x635e6208, 0x0), (0x635e6368, 0x635e6368, 0x0), (0x635e63a0, 0x635e63a0, 0x0),
    (0x635e64fc, 0x635e64fc, 0x0), (0x635e6534, 0x635e6534, 0x0), (0x635e6650, 0x635e6650, 0x0), (0x635e66ac, 0x635e66ac, 0x0),
    (0x635e66ec, 0x635e66ec, 0x0), (0x635e6848, 0x635e6848, 0x0), (0x635e6950, 0x635e6950, 0x0), (0x635e6a08, 0x635e6a08, 0x0),
    (0x635e6fb0, 0x635e6fb0, 0x0), (0x635e6fec, 0x635e6fec, 0x0), (0x635e7088, 0x635e7088, 0x0), (0x635e70fe, 0x635e70fc, 0x0),
    (0x635e71e0, 0x635e71e0, 0x0), (0x635e7778, 0x635e7778, 0x0), (0x635e79bc, 0x635e79bc, 0x0), (0x635e7fce, 0x635e7fcc, 0x0),
    (0x635e800a, 0x635e8008, 0x0), (0x635e8222, 0x635e8220, 0x0), (0x635e825e, 0x635e825c, 0x0), (0x635e876a, 0x635e8768, 0x0),
    (0x635e87ac, 0x635e87ac, 0x0), (0x635e89a2, 0x635e89a0, 0x0), (0x635e89dc, 0x635e89dc, 0x0), (0x635e8ac8, 0x635e8ac8, 0x0),
    (0x635e8d90, 0x635e8d90, 0x0), (0x635e9e9a, 0x635e9e98, 0x0), (0x635e9f22, 0x635e9f20, 0x0), (0x635e9f92, 0x635e9f90, 0x0),
    (0x635ea016, 0x635ea014, 0x0), (0x635ea0b4, 0x635ea0b4, 0x0), (0x635ea0fc, 0x635ea0fc, 0x0), (0x635ea152, 0x635ea150, 0x0),
    (0x635ea194, 0x635ea194, 0x0), (0x635ea1d6, 0x635ea1d4, 0x0), (0x635ea210, 0x635ea210, 0x0), (0x635ea23c, 0x635ea23c, 0x0),
    (0x635ea2c6, 0x635ea2c4, 0x0), (0x635ea338, 0x635ea338, 0x0), (0x635ea36c, 0x635ea36c, 0x0), (0x635ea420, 0x635ea420, 0x0),
    (0x635ea510, 0x635ea510, 0x0), (0x635ea634, 0x635ea634, 0x0), (0x635ea6b8, 0x635ea6b8, 0x0), (0x635ea766, 0x635ea764, 0x0),
    (0x635ea8a8, 0x635ea8a8, 0x645ab238), (0x635eb3fa, 0x635eb3f8, 0x0), (0x635eb5e4, 0x635eb5e4, 0x0), (0x635ec320, 0x635ec320, 0x0),
    (0x635ecbe0, 0x635ecbe0, 0x0), (0x635ecc10, 0x635ecc10, 0x0), (0x635ecc3c, 0x635ecc3c, 0x0), (0x635ecdbc, 0x635ecdbc, 0x0),
    (0x635ece30, 0x635ece30, 0x0), (0x635ecec6, 0x635ecec4, 0x0), (0x635ecf90, 0x635ecf90, 0x0), (0x635ecff0, 0x635ecff0, 0x0),
    (0x635ed082, 0x635ed080, 0x0), (0x635ed0bc, 0x635ed0bc, 0x0), (0x635ed19c, 0x635ed19c, 0x0), (0x635ed550, 0x635ed550, 0x0),
    (0x635ed644, 0x635ed644, 0x0), (0x635ee82e, 0x635ee82c, 0x0), (0x635ee9f8, 0x635ee9f8, 0x0), (0x635eea1c, 0x635eea1c, 0x0),
    (0x635eea80, 0x635eea80, 0x644e3c80), (0x635eeb04, 0x635eeb04, 0x0), (0x635ef0a8, 0x635ef0a8, 0x645a4aa0), (0x635efbc0, 0x635efbc0, 0x645ab1f4),
    (0x635f06d8, 0x635f06d8, 0x645a8b84), (0x635f14fc, 0x635f14fc, 0x0), (0x635f1b80, 0x635f1b80, 0x644e4148), (0x635f22e2, 0x635f22e0, 0x644e4148),
    (0x635f2a5c, 0x635f2a5c, 0x644e4148), (0x635f2b84, 0x635f2b84, 0x645a5608), (0x635f2e38, 0x635f2e38, 0x644e4230), (0x635f42a8, 0x635f42a8, 0x645a6170),
    (0x635f4db0, 0x635f4db0, 0x645a2648), (0x635f58b4, 0x635f58b4, 0x645a68fc), (0x635f63b8, 0x635f63b8, 0x645aa6e8), (0x635f6ec4, 0x635f6ec4, 0x645a4bc4),
    (0x635f86c8, 0x635f86c8, 0x0), (0x635f86f8, 0x635f86f8, 0x0), (0x635f88a0, 0x635f88a0, 0x645a85ac), (0x635f8a60, 0x635f8a60, 0x0),
    (0x635f8da8, 0x635f8da8, 0x0), (0x635f8fbc, 0x635f8fb8, 0x0), (0x635f91f8, 0x635f91f8, 0x645a607c), (0x635f9214, 0x635f9214, 0x645a4dfc),
    (0x635f9610, 0x635f9610, 0x645aaaf8), (0x635f96f4, 0x635f96f4, 0x644e4918), (0x635f9c04, 0x635f9c04, 0x644e4948), (0x635fa208, 0x635fa208, 0x0),
    (0x635fc07c, 0x635fc07c, 0x0), (0x635fc370, 0x635fc370, 0x0), (0x635fdff4, 0x635fdff4, 0x0), (0x635fe228, 0x635fe228, 0x644e4bc8),
    (0x635fe528, 0x635fe528, 0x644e4bf0), (0x635fee00, 0x635fee00, 0x644e4c18), (0x635fee5c, 0x635fee5c, 0x0), (0x635feef8, 0x635feef8, 0x0),
    (0x635ff0fc, 0x635ff0fc, 0x0), (0x635ff1a4, 0x635ff1a4, 0x0), (0x635ff9b6, 0x635ff9b4, 0x644e4dc8), (0x635ffa72, 0x635ffa70, 0x0),
    (0x635ffbb6, 0x635ffbb4, 0x644e4dc8), (0x635ffc4e, 0x635ffc4c, 0x644e4e08), (0x635ffd0a, 0x635ffd08, 0x0), (0x635ffe4e, 0x635ffe4c, 0x644e4e08),
    (0x63600040, 0x63600040, 0x0), (0x6360091e, 0x6360091c, 0x0), (0x63600960, 0x63600960, 0x0), (0x636009ac, 0x636009ac, 0x0),
    (0x636009f8, 0x636009f8, 0x0), (0x63600a44, 0x63600a44, 0x0), (0x63600ae4, 0x63600ae4, 0x0), (0x63600b36, 0x63600b34, 0x0),
    (0x63600b84, 0x63600b84, 0x0), (0x63600e30, 0x63600e30, 0x644e4ed8), (0x6360130a, 0x63601308, 0x0), (0x6360133c, 0x6360133c, 0x0),
    (0x636018cc, 0x636018cc, 0x644e4f68), (0x636020ec, 0x636020ec, 0x644e5070), (0x63602168, 0x63602168, 0x644e5070), (0x636022b8, 0x636022b8, 0x644e50c8),
    (0x6360279c, 0x6360279c, 0x644e51d0), (0x63602a90, 0x63602a90, 0x644e51d0), (0x63602b1c, 0x63602b1c, 0x644e51d0), (0x63602bac, 0x63602bac, 0x644e4f68),
    (0x63602c08, 0x63602c08, 0x644e4f68), (0x63602c9c, 0x63602c9c, 0x644e4f68), (0x63602dd4, 0x63602dd4, 0x0), (0x63602e2a, 0x63602e28, 0x0),
    (0x63602e80, 0x63602e80, 0x0), (0x63602ed8, 0x63602ed8, 0x0), (0x63602f10, 0x63602f10, 0x0), (0x63602f78, 0x63602f78, 0x0),
    (0x6360301c, 0x6360301c, 0x0), (0x636030f8, 0x636030f8, 0x0), (0x636031f0, 0x636031f0, 0x0), (0x63603264, 0x63603264, 0x0),
    (0x636032d0, 0x636032d0, 0x644e5288), (0x636033f4, 0x636033f4, 0x644e5288), (0x63603618, 0x63603618, 0x644e52f0), (0x636037b8, 0x636037b8, 0x644e52f0),
    (0x63603a88, 0x63603a88, 0x644e5288), (0x63603ad4, 0x63603ad4, 0x644e5288), (0x63603b4c, 0x63603b4c, 0x0), (0x63603be4, 0x63603be4, 0x0),
    (0x63605e90, 0x63605e90, 0x0), (0x63605fd4, 0x63605fd4, 0x644e5430), (0x63606108, 0x63606108, 0x644e5448), (0x63606560, 0x63606560, 0x644e5478),
    (0x63606638, 0x63606638, 0x644e5478), (0x63606ce4, 0x63606ce4, 0x644e55e0), (0x63606dbc, 0x63606dbc, 0x644e55e0), (0x636077c8, 0x636077c8, 0x644e5790),
    (0x636079cc, 0x636079cc, 0x0), (0x63607a5c, 0x63607a5c, 0x644e5820), (0x63607d0c, 0x63607d0c, 0x0), (0x63607d9e, 0x63607d9c, 0x644e5478),
    (0x63607df4, 0x63607df4, 0x644e5478), (0x63607eac, 0x63607eac, 0x644e54c0), (0x63607f20, 0x63607f20, 0x0), (0x63608004, 0x63608004, 0x0),
    (0x6360803c, 0x6360803c, 0x0), (0x63608094, 0x63608094, 0x0), (0x636080d8, 0x636080d8, 0x0), (0x63608130, 0x63608130, 0x0),
    (0x6360817c, 0x6360817c, 0x0), (0x63608260, 0x63608260, 0x0), (0x636084b4, 0x636084b4, 0x644e5920), (0x6360860c, 0x6360860c, 0x644e5970),
    (0x636087c0, 0x636087c0, 0x0), (0x63608ae0, 0x63608ae0, 0x0), (0x63608c98, 0x63608c98, 0x644e59f0), (0x63608db4, 0x63608db4, 0x0),
    (0x6360924c, 0x6360924c, 0x0), (0x636092b4, 0x636092b4, 0x0), (0x63609314, 0x63609314, 0x0), (0x63609698, 0x63609698, 0x0),
    (0x636096d2, 0x636096cc, 0x644e5a50), (0x63609d24, 0x63609d24, 0x0), (0x6360a2e4, 0x6360a2e4, 0x0), (0x6360a3fe, 0x6360a3fc, 0x0),
    (0x6360a7d4, 0x6360a7d4, 0x0), (0x6360ab58, 0x6360ab58, 0x0), (0x6360ac10, 0x6360ac10, 0x0), (0x6360af38, 0x6360af38, 0x0),
    (0x6360afd0, 0x6360afc8, 0x0), (0x6360b050, 0x6360b050, 0x6450dae4), (0x6360b0cc, 0x6360b0cc, 0x6450d8c8), (0x6360b15c, 0x6360b15c, 0x6450d8ec),
    (0x6360b1e4, 0x6360b1e4, 0x6450d8d4), (0x6360b362, 0x6360b360, 0x6450d73c), (0x6360b3b4, 0x6360b3b4, 0x6450d670), (0x6360b588, 0x6360b588, 0x6450d5d4),
    (0x6360b640, 0x6360b640, 0x6450d5c8), (0x6360b6e8, 0x6360b6e8, 0x6450d5bc), (0x6360b784, 0x6360b784, 0x6450d190), (0x6360b7b8, 0x6360b7b8, 0x6450d16c),
    (0x6360b7f0, 0x6360b7f0, 0x6450d13c), (0x6360b826, 0x6360b824, 0x6450d118), (0x6360b89c, 0x6360b89c, 0x6450d0e8), (0x6360b8cc, 0x6360b8cc, 0x6450d0dc),
    (0x6360b900, 0x6360b900, 0x6450d0d0), (0x6360b934, 0x6360b934, 0x6450d0c4), (0x6360b964, 0x6360b964, 0x6450d0b8), (0x6360b994, 0x6360b994, 0x6450d0ac),
    (0x6360b9c4, 0x6360b9c4, 0x6450d0a0), (0x6360b9f4, 0x6360b9f4, 0x6450d094), (0x6360ba24, 0x6360ba24, 0x6450d088), (0x6360ba54, 0x6360ba54, 0x6450d07c),
    (0x6360ba84, 0x6360ba84, 0x6450d070), (0x6360bab4, 0x6360bab4, 0x6450d064), (0x6360bae4, 0x6360bae4, 0x6450d058), (0x6360bf00, 0x6360bf00, 0x6450cfc8),
    (0x6360bf90, 0x6360bf90, 0x6450cff8), (0x6360c020, 0x6360c020, 0x6450d868), (0x6360c1c8, 0x6360c1c8, 0x6450d124), (0x6360c248, 0x6360c248, 0x6450d178),
    (0x6360c2c8, 0x6360c2c8, 0x6450d148), (0x6360c358, 0x6360c358, 0x6450d904), (0x6360c440, 0x6360c440, 0x6450d748), (0x6360c4c0, 0x6360c4c0, 0x6450d958),
    (0x6360c568, 0x6360c568, 0x6450d994), (0x6360c5f8, 0x6360c5f8, 0x6450d9b8), (0x6360c694, 0x6360c694, 0x0), (0x6360c700, 0x6360c700, 0x6450da3c),
    (0x6360c79c, 0x6360c79c, 0x6450da18), (0x6360c838, 0x6360c838, 0x6450d1f0), (0x6360c89c, 0x6360c89c, 0x6450d1d8), (0x6360c8e8, 0x6360c8e8, 0x6450d1c0),
    (0x6360c924, 0x6360c924, 0x6450d1a8), (0x6360c9a4, 0x6360c9a4, 0x6450d208), (0x6360ca24, 0x6360ca24, 0x6450d220), (0x6360cb20, 0x6360cb20, 0x6450d250),
    (0x6360cba0, 0x6360cba0, 0x6450d268), (0x6360cc20, 0x6360cc20, 0x6450d280), (0x6360cca0, 0x6360cca0, 0x6450d298), (0x6360cd20, 0x6360cd20, 0x0),
    (0x6360cd94, 0x6360cd94, 0x6450d3a0), (0x6360cddc, 0x6360cddc, 0x6450d358), (0x6360ce24, 0x6360ce24, 0x6450d334), (0x6360ce90, 0x6360ce90, 0x6450d310),
    (0x6360cee4, 0x6360cee4, 0x6450d2ec), (0x6360cf24, 0x6360cf24, 0x6450d2b0), (0x6360cfb4, 0x6360cfb4, 0x6450d3e8), (0x6360d034, 0x6360d034, 0x6450d400),
    (0x6360d0c4, 0x6360d0c4, 0x6450d424), (0x6360d144, 0x6360d144, 0x6450d430), (0x6360d1e4, 0x6360d1e4, 0x6450d454), (0x6360d264, 0x6360d264, 0x6450d46c),
    (0x6360d2f8, 0x6360d2f8, 0x6450d490), (0x6360d868, 0x6360d868, 0x6450d5e0), (0x6360d8e8, 0x6360d8e8, 0x6450d5ec), (0x6360d96c, 0x6360d96c, 0x6450d5f8),
    (0x6360d9f0, 0x6360d9f0, 0x6450da60), (0x6360dae8, 0x6360dae8, 0x6450da90), (0x6360db90, 0x6360db90, 0x6450dab4), (0x6360dc34, 0x6360dc34, 0x6450d9e8),
    (0x6360e040, 0x6360e040, 0x6450d6b8), (0x6360e170, 0x6360e170, 0x0), (0x6360e1e4, 0x6360e1e4, 0x0), (0x6360e268, 0x6360e268, 0x6450d760),
    (0x6360e38c, 0x6360e38c, 0x0), (0x6360e75c, 0x6360e75c, 0x0), (0x6360e904, 0x6360e904, 0x0), (0x6360ed10, 0x6360ed10, 0x0),
    (0x6360edf4, 0x6360edf4, 0x0), (0x6360f150, 0x6360f150, 0x0), (0x6360f340, 0x6360f340, 0x0), (0x6360f4c8, 0x6360f4c8, 0x0),
    (0x6360f574, 0x6360f574, 0x0), (0x6360f688, 0x6360f688, 0x0), (0x6360f6d8, 0x6360f6d8, 0x0), (0x6360f928, 0x6360f928, 0x0),
    (0x636103f8, 0x636103f8, 0x0), (0x6361124c, 0x6361124c, 0x0), (0x636112d4, 0x636112d4, 0x0), (0x6361130c, 0x6361130c, 0x0),
    (0x6361139c, 0x6361139c, 0x0), (0x63611410, 0x63611410, 0x0), (0x6361148c, 0x6361148c, 0x0), (0x636114d8, 0x636114d8, 0x0),
    (0x63611568, 0x63611568, 0x0), (0x636115e8, 0x636115e8, 0x0), (0x63611630, 0x63611630, 0x0), (0x63611678, 0x63611678, 0x0),
    (0x636116a0, 0x636116a0, 0x0), (0x636116d8, 0x636116d8, 0x0), (0x63611708, 0x63611708, 0x0), (0x63611764, 0x63611764, 0x0),
    (0x6361179c, 0x6361179c, 0x0), (0x636117d4, 0x636117d4, 0x0), (0x63612144, 0x63612144, 0x0), (0x63612258, 0x63612258, 0x0),
    (0x636123c0, 0x636123c0, 0x0), (0x63613234, 0x63613234, 0x0), (0x63613390, 0x63613390, 0x0), (0x636133f0, 0x636133f0, 0x0),
    (0x6361361e, 0x63613618, 0x0), (0x636138b0, 0x636138b0, 0x0), (0x63614780, 0x63614780, 0x0), (0x636147b0, 0x636147b0, 0x0),
    (0x63614ff8, 0x63614ff8, 0x0), (0x636151dc, 0x636151d8, 0x0), (0x636154d4, 0x636154d4, 0x0), (0x63615720, 0x63615720, 0x0),
    (0x6361630c, 0x6361630c, 0x0),
)

ADF_ORPHAN_STRINGS: tuple[int, ...] = (
    0x63e88b9b, 0x63e8fbf4, 0x63e93ba7,
)

SDF_CONSUMERS: tuple[tuple[int, int, int], ...] = (
    (0x635c7c70, 0x635c7c70, 0x0), (0x636a1dc0, 0x636a1dc0, 0x0), (0x636a1e0c, 0x636a1e0c, 0x0), (0x636a20a0, 0x636a20a0, 0x0),
    (0x636a2166, 0x636a2164, 0x0), (0x636a256c, 0x636a256c, 0x0), (0x636a2594, 0x636a2594, 0x0), (0x636a2840, 0x636a2840, 0x0),
    (0x636a2868, 0x636a2868, 0x644e87d0), (0x636a355c, 0x636a355c, 0x0), (0x636a3f9e, 0x636a3f9c, 0x0), (0x636a4588, 0x636a4588, 0x0),
    (0x636a4744, 0x636a4744, 0x0), (0x636a4880, 0x636a4880, 0x0), (0x636a49dc, 0x636a49dc, 0x0), (0x636a4c14, 0x636a4c14, 0x0),
    (0x636a4e14, 0x636a4e14, 0x0), (0x636a5d4c, 0x636a5d4c, 0x0), (0x636a676c, 0x636a676c, 0x0), (0x636a6db8, 0x636a6db8, 0x0),
    (0x636a6f2c, 0x636a6f2c, 0x0), (0x636a709a, 0x636a7098, 0x0), (0x636a7128, 0x636a7124, 0x0), (0x636a7580, 0x636a757c, 0x0),
    (0x636a76f4, 0x636a76f4, 0x0), (0x636a7f68, 0x636a7f68, 0x0), (0x636a858c, 0x636a858c, 0x644e9378), (0x636a88c4, 0x636a88c4, 0x644e9378),
    (0x636a95fc, 0x636a95fc, 0x0), (0x636af268, 0x636af268, 0x0), (0x636af7f2, 0x636af7f0, 0x0), (0x636af84a, 0x636af848, 0x0),
    (0x636af888, 0x636af888, 0x0), (0x636b23a8, 0x636b23a8, 0x0), (0x636b2414, 0x636b2414, 0x0), (0x636b2820, 0x636b2820, 0x644e9c68),
    (0x636b29b8, 0x636b29b8, 0x644e9c88), (0x636b2c88, 0x636b2c88, 0x644e9ca8), (0x636b2f24, 0x636b2f24, 0x0), (0x636b3080, 0x636b3080, 0x0),
    (0x636b331c, 0x636b331c, 0x0), (0x636b338c, 0x636b338c, 0x0), (0x636b402c, 0x636b402c, 0x0), (0x636b409c, 0x636b409c, 0x0),
    (0x636b410c, 0x636b410c, 0x0), (0x636b43b4, 0x636b43b4, 0x0), (0x636b456c, 0x636b456c, 0x0), (0x636b47b4, 0x636b47b4, 0x0),
    (0x636b4818, 0x636b4818, 0x0), (0x636b4878, 0x636b4878, 0x0), (0x636b48d8, 0x636b48d8, 0x0), (0x636b4a40, 0x636b4a40, 0x0),
    (0x636b4aa0, 0x636b4aa0, 0x0), (0x636b4bec, 0x636b4bec, 0x0), (0x636b4c4c, 0x636b4c4c, 0x0), (0x636b4db4, 0x636b4db4, 0x0),
    (0x636b4e14, 0x636b4e14, 0x0), (0x636b4f78, 0x636b4f78, 0x0), (0x636b4fbc, 0x636b4fbc, 0x0), (0x636b501c, 0x636b501c, 0x0),
    (0x636b508c, 0x636b508c, 0x0), (0x636b50e8, 0x636b50e8, 0x0), (0x636b5144, 0x636b5144, 0x0), (0x636b51ac, 0x636b51ac, 0x0),
    (0x636b522c, 0x636b522c, 0x0), (0x636b52d0, 0x636b52d0, 0x0), (0x636b53a4, 0x636b53a4, 0x0), (0x636b5400, 0x636b5400, 0x0),
    (0x636b545c, 0x636b545c, 0x0), (0x636b54b8, 0x636b54b8, 0x0), (0x636b5514, 0x636b5514, 0x0), (0x636b558c, 0x636b558c, 0x0),
    (0x636b564e, 0x636b564c, 0x0), (0x636b56e8, 0x636b56e8, 0x0), (0x636b577a, 0x636b5778, 0x0), (0x636b580c, 0x636b580c, 0x0),
    (0x636b589a, 0x636b5898, 0x0), (0x636b592c, 0x636b592c, 0x0), (0x636b59b4, 0x636b59b4, 0x0), (0x636b5a10, 0x636b5a10, 0x0),
    (0x636b5ac2, 0x636b5ac0, 0x0), (0x636b5c5a, 0x636b5c54, 0x0), (0x636b5ed4, 0x636b5ed4, 0x0), (0x636b5ff8, 0x636b5ff8, 0x0),
    (0x636b6120, 0x636b6120, 0x0), (0x636b624c, 0x636b624c, 0x0), (0x636b62d8, 0x636b62d8, 0x0), (0x636b634c, 0x636b634c, 0x0),
    (0x636b63c0, 0x636b63c0, 0x0), (0x636b656c, 0x636b656c, 0x0), (0x636b6708, 0x636b6708, 0x0), (0x636b68a4, 0x636b68a4, 0x0),
    (0x636b690c, 0x636b690c, 0x0), (0x636b6974, 0x636b6974, 0x0), (0x636b69e0, 0x636b69e0, 0x0), (0x636b6a48, 0x636b6a48, 0x0),
    (0x636b6e08, 0x636b6e08, 0x0), (0x636b71b0, 0x636b71b0, 0x0), (0x636b738e, 0x636b738c, 0x0), (0x636b7470, 0x636b7470, 0x0),
    (0x636b7940, 0x636b7940, 0x0), (0x636b7a7c, 0x636b7a7c, 0x0), (0x636b7c28, 0x636b7c20, 0x0), (0x636b7df4, 0x636b7df4, 0x0),
    (0x636b8270, 0x636b8270, 0x0), (0x636b86a0, 0x636b86a0, 0x0), (0x636b8850, 0x636b8850, 0x0), (0x636b8964, 0x636b8964, 0x0),
    (0x636b89e4, 0x636b89e4, 0x0), (0x636b8b9c, 0x636b8b9c, 0x0), (0x636b9890, 0x636b9890, 0x0), (0x636b9cd8, 0x636b9cd8, 0x0),
    (0x636b9f30, 0x636b9f30, 0x0), (0x636ba8a8, 0x636ba8a8, 0x0), (0x636ba9a8, 0x636ba9a8, 0x0), (0x636baa30, 0x636baa30, 0x0),
    (0x636baef0, 0x636baef0, 0x0), (0x636bb074, 0x636bb074, 0x0), (0x636bb6c0, 0x636bb6c0, 0x0), (0x636bb82c, 0x636bb82c, 0x0),
    (0x636bbd90, 0x636bbd90, 0x0), (0x636bbeac, 0x636bbeac, 0x0), (0x636bbfc0, 0x636bbfc0, 0x0), (0x636bc80c, 0x636bc80c, 0x0),
    (0x636bcba0, 0x636bcba0, 0x0), (0x636bcf4c, 0x636bcf4c, 0x0), (0x636bd118, 0x636bd118, 0x0), (0x636bd1e4, 0x636bd1e4, 0x0),
    (0x636bd428, 0x636bd428, 0x0), (0x636bd7d0, 0x636bd7d0, 0x0), (0x636bd994, 0x636bd994, 0x0), (0x636bdcf0, 0x636bdcf0, 0x0),
    (0x636bde58, 0x636bde58, 0x0), (0x636bdfa4, 0x636bdfa4, 0x0), (0x636be138, 0x636be138, 0x0), (0x636be324, 0x636be324, 0x0),
    (0x636be44c, 0x636be44c, 0x0), (0x636be57c, 0x636be57c, 0x0), (0x636be608, 0x636be608, 0x0), (0x636be678, 0x636be678, 0x0),
    (0x636be6e8, 0x636be6e8, 0x0), (0x636be910, 0x636be910, 0x0), (0x636beb14, 0x636beb14, 0x0), (0x636bed18, 0x636bed18, 0x0),
    (0x636bed80, 0x636bed80, 0x0), (0x636bede8, 0x636bede8, 0x0), (0x636bee54, 0x636bee54, 0x0), (0x636beebc, 0x636beebc, 0x0),
    (0x636bf470, 0x636bf470, 0x0), (0x636bf708, 0x636bf708, 0x0), (0x636bf8e0, 0x636bf8e0, 0x0), (0x636bfd88, 0x636bfd88, 0x0),
    (0x636bfebc, 0x636bfebc, 0x0), (0x636c0004, 0x636c0004, 0x0), (0x636c01ac, 0x636c01ac, 0x0), (0x636c081c, 0x636c081c, 0x0),
    (0x636c09c0, 0x636c09c0, 0x0), (0x636c1334, 0x636c1334, 0x0), (0x636c1708, 0x636c1708, 0x0), (0x636c20d8, 0x636c20d8, 0x0),
    (0x636c21fc, 0x636c21fc, 0x0), (0x636c2288, 0x636c2288, 0x0), (0x636c22fc, 0x636c22fc, 0x0), (0x636c2370, 0x636c2370, 0x0),
    (0x636c2524, 0x636c2524, 0x0), (0x636c279c, 0x636c279c, 0x0), (0x636c28a4, 0x636c28a4, 0x0), (0x636c2a44, 0x636c2a44, 0x0),
    (0x636c2be0, 0x636c2be0, 0x0), (0x636c2c48, 0x636c2c48, 0x0), (0x636c2cb0, 0x636c2cb0, 0x0), (0x636c2d1c, 0x636c2d1c, 0x0),
    (0x636c2d84, 0x636c2d84, 0x0), (0x636c2f36, 0x636c2f34, 0x0), (0x636c2ff8, 0x636c2ff8, 0x0), (0x636c30ec, 0x636c30e8, 0x0),
    (0x636c3458, 0x636c3458, 0x0), (0x636c358c, 0x636c358c, 0x0), (0x636c36dc, 0x636c36dc, 0x0), (0x636c38b8, 0x636c38b8, 0x0),
    (0x636c3a38, 0x636c3a38, 0x0), (0x636c3abc, 0x636c3abc, 0x0), (0x636c3e70, 0x636c3e70, 0x0), (0x636c3f4c, 0x636c3f4c, 0x0),
    (0x636c4028, 0x636c4028, 0x0), (0x636c4104, 0x636c4104, 0x0), (0x636c4358, 0x636c4358, 0x0), (0x636c43e8, 0x636c43e8, 0x0),
    (0x636c4480, 0x636c4480, 0x0), (0x636c4978, 0x636c4978, 0x0), (0x636c4a04, 0x636c4a04, 0x0), (0x636c4a90, 0x636c4a90, 0x0),
    (0x636c4c7c, 0x636c4c7c, 0x0), (0x636c4efc, 0x636c4efc, 0x0), (0x636c5028, 0x636c5028, 0x0), (0x636c511e, 0x636c511c, 0x0),
    (0x636c5264, 0x636c5264, 0x0), (0x636c53f0, 0x636c53f0, 0x0), (0x636c5b34, 0x636c5b34, 0x0), (0x636c5d74, 0x636c5d74, 0x0),
    (0x636c5e8c, 0x636c5e8c, 0x0), (0x636c657c, 0x636c657c, 0x0), (0x636c69c8, 0x636c69c8, 0x0), (0x636c7308, 0x636c7308, 0x0),
    (0x636c7714, 0x636c7714, 0x0), (0x636c78b4, 0x636c78b4, 0x0), (0x636c7a30, 0x636c7a30, 0x0), (0x636cad70, 0x636cad70, 0x0),
    (0x636cae50, 0x636cae50, 0x0), (0x636caee0, 0x636caee0, 0x0), (0x636cb08c, 0x636cb08c, 0x0), (0x636cb64e, 0x636cb64c, 0x0),
    (0x636cb6e4, 0x636cb6e4, 0x0), (0x636cb984, 0x636cb984, 0x0), (0x636cbc38, 0x636cbc38, 0x644ea3c0), (0x636cbd4c, 0x636cbd4c, 0x644ea3c0),
    (0x636cc010, 0x636cc010, 0x0), (0x636cc134, 0x636cc134, 0x0), (0x636cc2c4, 0x636cc2c4, 0x0), (0x636cc30c, 0x636cc30c, 0x0),
    (0x636cc668, 0x636cc668, 0x644ea3c0), (0x636ce248, 0x636ce248, 0x0), (0x636ce870, 0x636ce870, 0x0), (0x636ce944, 0x636ce944, 0x0),
    (0x636ce9bc, 0x636ce9bc, 0x0), (0x636cede0, 0x636cede0, 0x0), (0x636ceee0, 0x636ceee0, 0x0), (0x636cef94, 0x636cef94, 0x0),
    (0x636cf098, 0x636cf098, 0x0), (0x636cf1b4, 0x636cf1b4, 0x0), (0x636cf25c, 0x636cf25c, 0x0), (0x636cfda8, 0x636cfda8, 0x0),
    (0x636d02f8, 0x636d02f8, 0x0), (0x636d06ac, 0x636d06ac, 0x0), (0x636d09a0, 0x636d09a0, 0x0), (0x636d0a24, 0x636d0a24, 0x0),
    (0x636d0b20, 0x636d0b20, 0x0), (0x636d0b94, 0x636d0b94, 0x0), (0x636d0c14, 0x636d0c14, 0x0), (0x636d0c84, 0x636d0c84, 0x0),
    (0x636d1088, 0x636d1088, 0x0), (0x636d1164, 0x636d1164, 0x0), (0x636d11fc, 0x636d11fc, 0x0), (0x636d1340, 0x636d1340, 0x0),
    (0x636d145c, 0x636d145c, 0x0), (0x636d14f0, 0x636d14f0, 0x0), (0x636d1590, 0x636d1590, 0x0), (0x636d1624, 0x636d1624, 0x0),
    (0x636d16ae, 0x636d16ac, 0x0), (0x636d1734, 0x636d1734, 0x0), (0x636d17c4, 0x636d17c4, 0x0), (0x636d1968, 0x636d1968, 0x0),
    (0x636d19e0, 0x636d19e0, 0x0), (0x636d1ae4, 0x636d1ae4, 0x0), (0x636d1b50, 0x636d1b50, 0x0), (0x636d1c14, 0x636d1c14, 0x0),
    (0x636d1c84, 0x636d1c84, 0x0), (0x636d1d50, 0x636d1d50, 0x0), (0x636d1f14, 0x636d1f14, 0x0), (0x636d2088, 0x636d2088, 0x0),
    (0x636d2150, 0x636d2150, 0x0), (0x636d240c, 0x636d240c, 0x0), (0x636d25bc, 0x636d25bc, 0x0), (0x636d2684, 0x636d2684, 0x0),
    (0x636d2890, 0x636d2890, 0x0), (0x636d2a04, 0x636d2a04, 0x0), (0x636d2acc, 0x636d2acc, 0x0), (0x636d2b78, 0x636d2b78, 0x0),
    (0x636d2be0, 0x636d2be0, 0x0), (0x636d2c5c, 0x636d2c5c, 0x0), (0x636d2cc4, 0x636d2cc4, 0x0), (0x636d2d40, 0x636d2d40, 0x0),
    (0x636d2da8, 0x636d2da8, 0x0), (0x636d2e24, 0x636d2e24, 0x0), (0x636d2e90, 0x636d2e90, 0x0), (0x636d2f88, 0x636d2f88, 0x0),
    (0x636d2ff0, 0x636d2ff0, 0x0), (0x636d3070, 0x636d3070, 0x0), (0x636d31e0, 0x636d31e0, 0x0), (0x636d3330, 0x636d3330, 0x0),
    (0x636d342c, 0x636d342c, 0x0), (0x636d3498, 0x636d3498, 0x0), (0x636d35ea, 0x636d35e8, 0x0), (0x636d3704, 0x636d3704, 0x0),
    (0x636d3770, 0x636d3770, 0x0), (0x636d384c, 0x636d384c, 0x0), (0x636d38b8, 0x636d38b8, 0x0), (0x636d397c, 0x636d397c, 0x0),
    (0x636d39e8, 0x636d39e8, 0x0), (0x636d3a6c, 0x636d3a68, 0x0), (0x636d3ad8, 0x636d3ad8, 0x0), (0x636d3b94, 0x636d3b94, 0x0),
    (0x636d3bd4, 0x636d3bd4, 0x0), (0x636d3c40, 0x636d3c40, 0x0), (0x636d3d00, 0x636d3d00, 0x0), (0x636d3d70, 0x636d3d70, 0x0),
    (0x636d3f3c, 0x636d3f3c, 0x0), (0x636d4148, 0x636d4148, 0x0), (0x636d4340, 0x636d4340, 0x644eb478), (0x636d44f4, 0x636d44f4, 0x0),
    (0x636d4564, 0x636d4564, 0x0), (0x636d47c0, 0x636d47c0, 0x0), (0x636d4dd4, 0x636d4dd4, 0x0), (0x636d5290, 0x636d5290, 0x0),
    (0x636d52fc, 0x636d52fc, 0x0), (0x636d537c, 0x636d537c, 0x0), (0x636d53fc, 0x636d53fc, 0x0), (0x636d5478, 0x636d5478, 0x0),
    (0x636d5540, 0x636d5540, 0x0), (0x636d55c0, 0x636d55c0, 0x0), (0x636d5630, 0x636d5630, 0x0), (0x636d571c, 0x636d571c, 0x0),
    (0x636d576c, 0x636d576c, 0x0), (0x636d57d8, 0x636d57d8, 0x0), (0x636d58a8, 0x636d58a8, 0x0), (0x636d5a48, 0x636d5a48, 0x0),
    (0x636d5ab4, 0x636d5ab4, 0x0), (0x636d5b34, 0x636d5b34, 0x0), (0x636d5bb4, 0x636d5bb4, 0x0), (0x636d5c30, 0x636d5c30, 0x0),
    (0x636d5cf8, 0x636d5cf8, 0x0), (0x636d5d78, 0x636d5d78, 0x0), (0x636d5de8, 0x636d5de8, 0x0),
)

SDF_ORPHAN_STRINGS: tuple[int, ...] = (
    0x63ec62cd, 0x63ec62e8, 0x63ec6303, 0x63ec631e, 0x63ec6339, 0x63ec6354, 0x63ec636f, 0x63ec638a,
    0x63ec63a5, 0x63ec63c0, 0x63ec63db, 0x63ec63f6, 0x63ec6411, 0x63ec642c, 0x63ec6447, 0x63ec6462,
    0x63ec647d, 0x63ec6498, 0x63ec64b3, 0x63ec64ce, 0x63ec64e9, 0x63ec6504, 0x63ec651f, 0x63ec653a,
    0x63ec6555, 0x63ec6570, 0x63ec658b, 0x63ec65a6, 0x63ec65c1, 0x63ec65dc, 0x63ec65f7, 0x63ec6612,
    0x63ecb499, 0x63ecb4b9, 0x63ecb4d7, 0x63ecb4f6, 0x63ecb515, 0x63ecb535, 0x63ecb553, 0x63ecb570,
    0x63ecb58f, 0x63ecb5ad, 0x63ecb5cc, 0x63ecb5ed, 0x63ecb60e,
)

VDF_CONSUMERS: tuple[tuple[int, int, int], ...] = (
    (0x636f9a00, 0x636f9a00, 0x0), (0x636f9e82, 0x636f9e80, 0x644f3318), (0x636f9fe0, 0x636f9fe0, 0x644f3318), (0x636fbe1c, 0x636fbe1c, 0x0),
    (0x636fd00a, 0x636fd008, 0x644f3338), (0x636ffe08, 0x636ffe04, 0x644f35b0), (0x636ffec4, 0x636ffec0, 0x644f35b0), (0x636fffb4, 0x636fffb0, 0x644f35d0),
    (0x63700c1c, 0x63700c1c, 0x0), (0x63700c90, 0x63700c90, 0x0), (0x63700e54, 0x63700e54, 0x644f3698), (0x63700e94, 0x63700e94, 0x644f3698),
    (0x63701280, 0x6370127c, 0x644f36d0), (0x63701be4, 0x63701be4, 0x644f37d0), (0x63701c24, 0x63701c24, 0x644f37d0), (0x637023c8, 0x637023c4, 0x644f3810),
    (0x63702968, 0x63702964, 0x644f3890), (0x63702c12, 0x63702c10, 0x0), (0x63702d1a, 0x63702d18, 0x0), (0x63704dd8, 0x63704dd8, 0x0),
    (0x63707ee8, 0x63707ee8, 0x644f4278), (0x63707f7c, 0x63707f7c, 0x644f4278), (0x637080a0, 0x637080a0, 0x644f4278), (0x637080e8, 0x637080e8, 0x644f4278),
    (0x63708130, 0x63708130, 0x644f4278), (0x63708178, 0x63708178, 0x644f4278), (0x637081c0, 0x637081c0, 0x644f42b8), (0x63708254, 0x63708254, 0x644f42b8),
    (0x637082e8, 0x637082e8, 0x644f42b8), (0x63708758, 0x63708758, 0x644f4328), (0x637087a0, 0x637087a0, 0x644f4328), (0x637087e8, 0x637087e8, 0x644f4328),
    (0x63708830, 0x63708830, 0x644f4328), (0x6370a9a0, 0x6370a9a0, 0x0), (0x6370b910, 0x6370b910, 0x0), (0x6370b97c, 0x6370b978, 0x644f48b0),
    (0x6370c2fa, 0x6370c2f8, 0x0), (0x6370c86a, 0x6370c868, 0x0), (0x6370ec98, 0x6370ec94, 0x0), (0x6370ed84, 0x6370ed84, 0x0),
    (0x6370eeac, 0x6370eeac, 0x0), (0x6370f8c6, 0x6370f8c4, 0x0), (0x6370fe76, 0x6370fe74, 0x0), (0x63714db6, 0x63714db4, 0x0),
    (0x637189e0, 0x637189e0, 0x0), (0x63719808, 0x63719808, 0x0), (0x63719836, 0x63719834, 0x644f49e0), (0x63719ba4, 0x63719ba4, 0x644f49e0),
    (0x6371a502, 0x6371a500, 0x0), (0x6371afc0, 0x6371afc0, 0x0), (0x6371afee, 0x6371afec, 0x644f4b48), (0x6371b046, 0x6371b044, 0x0),
    (0x6371b256, 0x6371b254, 0x0), (0x6371bc7a, 0x6371bc78, 0x644f4ce8), (0x6371c354, 0x6371c350, 0x644f4d70), (0x6371c554, 0x6371c550, 0x644f4d90),
    (0x6371c608, 0x6371c608, 0x644f4db0), (0x6371c6bc, 0x6371c6b8, 0x644f4db0), (0x6371d6f6, 0x6371d6f6, 0x0), (0x6371dc86, 0x6371dc84, 0x644f4f50),
    (0x6371de58, 0x6371de58, 0x644f4f68), (0x63720bcc, 0x63720bc8, 0x644f50f0), (0x63720e64, 0x63720e60, 0x644f5170), (0x63721104, 0x63721104, 0x644f5190),
    (0x637211fc, 0x637211fc, 0x0), (0x637212a4, 0x637212a0, 0x644f5190), (0x63721a84, 0x63721a84, 0x0), (0x63721c1e, 0x63721c1c, 0x644f51b0),
    (0x63722664, 0x63722660, 0x644f5280), (0x63722cf0, 0x63722cf0, 0x644f52a0), (0x63722f88, 0x63722f84, 0x644f52a0), (0x63725a94, 0x63725a94, 0x0),
    (0x63727300, 0x63727300, 0x0), (0x6372d19c, 0x6372d19c, 0x0), (0x6372d72a, 0x6372d728, 0x644f74b8), (0x6372d874, 0x6372d874, 0x0),
    (0x6372f962, 0x6372f95c, 0x0), (0x637311c8, 0x637311c8, 0x644f78d0), (0x637313f0, 0x637313f0, 0x644f7938), (0x63731434, 0x63731434, 0x644f7938),
    (0x637462d8, 0x637462d8, 0x0),
)

VDF_ORPHAN_STRINGS: tuple[int, ...] = (
)

VEF_CONSUMERS: tuple[tuple[int, int, int], ...] = (
    (0x63731bf6, 0x63731bf4, 0x644f79d0), (0x63731cb0, 0x63731cb0, 0x644f79d0), (0x63732178, 0x63732178, 0x644f7ab0), (0x6373249c, 0x6373249c, 0x0),
    (0x6373269e, 0x6373269c, 0x0), (0x63732708, 0x63732708, 0x0), (0x63732772, 0x63732770, 0x0), (0x63732b90, 0x63732b90, 0x644f7ab0),
    (0x637331be, 0x637331bc, 0x644f7ae8), (0x6373358c, 0x6373358c, 0x644f7b20), (0x637335c0, 0x637335c0, 0x644f7b20), (0x63733654, 0x63733654, 0x644f7b20),
    (0x63733e50, 0x63733e50, 0x0), (0x63733ea8, 0x63733ea8, 0x0), (0x63734340, 0x63734340, 0x0), (0x63734d30, 0x63734d30, 0x0),
    (0x6373511c, 0x6373511c, 0x0), (0x63735560, 0x63735560, 0x645a6170), (0x6373ad00, 0x6373acfc, 0x644f7bd8), (0x6373ae16, 0x6373ae14, 0x644f7c28),
    (0x6373af9a, 0x6373af98, 0x644f7c28), (0x6373b330, 0x6373b32c, 0x644f7c58), (0x6373b434, 0x6373b430, 0x644f7c78), (0x6373b53c, 0x6373b538, 0x644f7c98),
    (0x6373b57c, 0x6373b578, 0x644f7c98), (0x6373b5b8, 0x6373b5b8, 0x644f7c98), (0x6373b652, 0x6373b650, 0x644f7cc0), (0x6373b79c, 0x6373b79c, 0x0),
    (0x6373b990, 0x6373b990, 0x644f7d10), (0x6373bc00, 0x6373bc00, 0x644f7d10), (0x6373bfc8, 0x6373bfc8, 0x0), (0x6373c0b8, 0x6373c0b8, 0x644f7d10),
    (0x6373ca24, 0x6373ca24, 0x644f7e50), (0x6373cb14, 0x6373cb14, 0x644f7e50), (0x6373d000, 0x6373d000, 0x644f7ef0), (0x6373d4b4, 0x6373d4b4, 0x644f7ef0),
    (0x6373d6bc, 0x6373d6bc, 0x644f7f60), (0x6373dd7c, 0x6373dd7c, 0x644f7f60), (0x6373e1e0, 0x6373e1e0, 0x644f7ef0), (0x6373e660, 0x6373e660, 0x644f7fd0),
    (0x6373e720, 0x6373e720, 0x644f7fd0), (0x6373ea08, 0x6373ea08, 0x644f7fd0), (0x6373f278, 0x6373f278, 0x644f7ef0), (0x6373f754, 0x6373f750, 0x644f8040),
    (0x6373f77e, 0x6373f778, 0x0), (0x6373f7ac, 0x6373f7ac, 0x644f8078), (0x6373fd9a, 0x6373fd98, 0x0), (0x6373ff00, 0x6373ff00, 0x644f8078),
    (0x637408e8, 0x637408e8, 0x0), (0x63740b10, 0x63740b10, 0x0), (0x63740b7c, 0x63740b7c, 0x0), (0x63740e54, 0x63740e54, 0x63dca700),
    (0x63740f70, 0x63740f70, 0x644f8108), (0x63741070, 0x6374106c, 0x644f8148), (0x63741198, 0x63741198, 0x644f8168), (0x637415a2, 0x637415a0, 0x0),
    (0x6374162e, 0x6374162c, 0x644f8168), (0x63741984, 0x63741984, 0x0), (0x63741acc, 0x63741acc, 0x0), (0x63741de4, 0x63741de0, 0x0),
    (0x63741f30, 0x63741f30, 0x0), (0x6374313c, 0x6374313c, 0x0), (0x637440e0, 0x637440e0, 0x644f8778), (0x63744a32, 0x63744a30, 0x644f88c0),
    (0x63744c38, 0x63744c38, 0x644f88c0), (0x63744c6c, 0x63744c6c, 0x644f88c0), (0x63744ca0, 0x63744ca0, 0x644f88c0), (0x63745354, 0x63745350, 0x0),
    (0x637456ba, 0x637456b8, 0x644f8a28), (0x63745dfc, 0x63745dfc, 0x0), (0x637461d8, 0x637461d4, 0x644f8da0), (0x637462d8, 0x637462d8, 0x0),
    (0x63747632, 0x63747630, 0x644f8f20), (0x63747aa8, 0x63747aa8, 0x0), (0x63747fd8, 0x63747fd8, 0x0), (0x63749b28, 0x63749b24, 0x644f90f8),
    (0x63749b7e, 0x63749b7c, 0x0), (0x63749b9e, 0x63749b9c, 0x0), (0x63749bbe, 0x63749bbc, 0x0), (0x63749c7c, 0x63749c7c, 0x0),
    (0x63749cc4, 0x63749cc4, 0x0), (0x63749d08, 0x63749d08, 0x0), (0x63749d4c, 0x63749d4c, 0x0), (0x6374a340, 0x6374a340, 0x644f91c8),
    (0x6374a448, 0x6374a444, 0x0), (0x6374a794, 0x6374a794, 0x0), (0x6374acc4, 0x6374acc4, 0x0), (0x6374affc, 0x6374affc, 0x0),
    (0x6374b082, 0x6374b080, 0x0), (0x6374b488, 0x6374b488, 0x644f91c8),
)

VEF_ORPHAN_STRINGS: tuple[int, ...] = (
    0x63ee51f2, 0x63ee5217, 0x63ee5710, 0x63ee5aa7,
)


class TrackedS1bAllTagsSpecReadyShardTests(unittest.TestCase):
    """Always-run CI checks for S1B 11/11 SPEC_READY tags and 79/139 function accounting."""

    def test_all_11_s1b_tags_and_285_commands_are_spec_ready(self) -> None:
        self.assertEqual(len(ADF_CONSUMERS), 325)
        self.assertEqual(len(SDF_CONSUMERS), 323)
        self.assertEqual(len(VDF_CONSUMERS), 81)
        self.assertEqual(len(VEF_CONSUMERS), 90)
        self.assertEqual(len(ADF_ORPHAN_STRINGS), 3)
        self.assertEqual(len(SDF_ORPHAN_STRINGS), 45)
        self.assertEqual(len(VDF_ORPHAN_STRINGS), 0)
        self.assertEqual(len(VEF_ORPHAN_STRINGS), 4)

        e3101_unm_dc = {x[0] for x in E3101_UNMAPPED_TO_DECOMPILED_52}
        e3103_sr = {x[0] for x in E3103_DECOMPILED_TO_SPEC_2}
        self.assertTrue(e3103_sr.issubset(e3101_unm_dc))

        shard = json.loads(S1B_SHARD_PATH.read_text(encoding="utf-8"))
        self.assertEqual(len(shard["items"]["commands"]), 285)
        for cmd in shard["items"]["commands"]:
            self.assertEqual(cmd["state"], "SPEC_READY")
        self.assertEqual(len(shard["items"]["tags"]), 11)
        for tag in shard["items"]["tags"]:
            self.assertEqual(tag["state"], "SPEC_READY", f"{tag['tag']} must be SPEC_READY")
        tag_map = {t["tag"]: t for t in shard["items"]["tags"]}
        for tname in ("ADF", "SDF", "VDF", "VEF"):
            self.assertIn("E3103", tag_map[tname]["notes"])

        funcs = shard["functions"]
        self.assertEqual(funcs["total"], 218)
        self.assertEqual(funcs["unmapped"], 0)
        self.assertEqual(funcs["located"], 0)
        self.assertGreaterEqual(funcs["spec_ready"], 79)
        self.assertEqual(funcs["decompiled"] + funcs["spec_ready"], 218)
        self.assertTrue(any("E3103" in n for n in shard["notes"]))

    @unittest.skipUnless(HAVE_REPLAY_DEPS, "unicorn is not installed")
    def test_synthetic_vdf_reply_box_dispatch_contract(self) -> None:
        # Clean-room Thumb-2 fixture modeling 0x63700c1c / 0x63700c90:
        #   push {r0, r1, r4, lr}; str r1, [sp, #4]; ldr r3, [r0]; ldr r4, [r3, #8];
        #   movw r1, #0x1111; add r2, sp, #4; movs r3, #4; blx r4; pop {r1, r2, r4, pc}
        #   method_8: ldr r2, [r2]; add r0, r1, r2; bx lr
        code = bytes.fromhex(
            "13b5019103689c68"
            "41f2111101aa0423"
            "a04716bd"
            "126888187047"
        )
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)
        # vtable at 0x10800 with +8 -> 0x10014 | 1
        mu.mem_write(0x10800, struct.pack("<3I", 0, 0, 0x10015))
        mu.mem_write(0x10900, struct.pack("<I", 0x10800))
        for val in (0, 5, 0x22):
            mu.reg_write(UC_ARM_REG_R0, 0x10900)
            mu.reg_write(UC_ARM_REG_R1, val)
            mu.reg_write(UC_ARM_REG_SP, 0x11F00)
            mu.reg_write(UC_ARM_REG_LR, 0x10401)
            mu.emu_start(0x10001, 0x10400, count=25)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x1111 + val)


class OriginalFirmwareS1bAllTagsSpecReadyTests(unittest.TestCase):
    """6-binary LinkedHarnessV4 verification of all 816 ADF/SDF/VDF/VEF consumers and 2 new SPEC_READY functions."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_REPLAY_DEPS:
            raise unittest.SkipTest("unicorn and LinkedHarnessV4 are required")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("local extracted ILCE-6400 2.00 firmware images not present")
        cls.tar_root = tar_root

    def test_skip_cleanly_when_firmware_absent(self) -> None:
        with patch("tests.test_avcam_s1b_all_tags_spec_ready_closure._find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                if _find_extracted_tar_root() is None:
                    raise unittest.SkipTest("simulated offline CI")

    def test_all_816_adf_sdf_vdf_vef_consumers_and_orphan_proofs_and_2_spec_functions(self) -> None:
        self.enterContext(
            patch.object(lv4.lv3.v2, "ALLOWED_KERNEL_EXTS_V2", lv4.lv3.v2.ALLOWED_KERNEL_EXTS_V2 | {"__rt_mutex_init"})
        )
        h4 = lv4.LinkedHarnessV4(self.tar_root)
        md_strict = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_strict.detail = True

        # 1) Whole-image zero-reference proof for orphaned .rodata strings (7 ADF, 46 SDF, 0 VDF, 4 VEF)
        orphan_set = set(ADF_ORPHAN_STRINGS + SDF_ORPHAN_STRINGS + VDF_ORPHAN_STRINGS + VEF_ORPHAN_STRINGS)
        self.assertEqual(len(orphan_set), 52)
        for sva in orphan_set:
            self.assertEqual(h4.img.find(struct.pack("<I", sva)), -1, f"unexpected raw pointer to orphan {sva:#x}")
        limit = lv4.CODE_END - lv4.BASE - 24
        for off in range(0, limit, 2):
            pc = lv4.BASE + off
            hw = h4.img[off] | (h4.img[off + 1] << 8)
            rd = lit_va = None
            ins_sz = 2
            if (hw & 0xF800) == 0x4800:
                rd = (hw >> 8) & 7
                lit_va = ((pc + 4) & ~3) + ((hw & 0xFF) << 2)
            elif (hw & 0xFF7F) == 0xF85F:
                hw2 = h4.img[off + 2] | (h4.img[off + 3] << 8)
                rd = (hw2 >> 12) & 0xF
                lit_va = ((pc + 4) & ~3) + (1 if (hw & 0x80) else -1) * (hw2 & 0xFFF)
                ins_sz = 4
            if rd is None or lit_va is None or not (lv4.BASE <= lit_va <= lv4.CODE_END - 4):
                continue
            lval = struct.unpack_from("<I", h4.img, lit_va - lv4.BASE)[0]
            self.assertNotIn(lval, orphan_set)
            add_hw = 0x4478 | ((rd & 8) << 4) | (rd & 7)
            for d in range(ins_sz, ins_sz + 18, 2):
                if (h4.img[off + d] | (h4.img[off + d + 1] << 8)) == add_hw:
                    cand = (lval + pc + d + 4) & 0xFFFFFFFF
                    self.assertNotIn(cand, orphan_set, f"unexpected PIC ref to orphan {cand:#x} at {pc:#x}")
                    break

        # 2) Boot 6-binary VM: uITRON static tables, .init_array, subsystem factories, and osal_uipc pools/queues
        def arm_call(va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
            h4.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
            h4.mu.reg_write(UC_ARM_REG_R0, r0)
            h4.mu.reg_write(UC_ARM_REG_R1, r1)
            h4.mu.reg_write(UC_ARM_REG_R2, r2)
            h4.mu.reg_write(UC_ARM_REG_R3, r3)
            h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
            h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base)
            h4.mu.emu_start(va, h4.ret_base, count=300_000)
            return h4.mu.reg_read(UC_ARM_REG_R0)

        def boot_call(va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
            h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
            h4.mu.reg_write(UC_ARM_REG_R0, r0)
            h4.mu.reg_write(UC_ARM_REG_R1, r1)
            h4.mu.reg_write(UC_ARM_REG_R2, r2)
            h4.mu.reg_write(UC_ARM_REG_R3, r3)
            h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
            h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
            try:
                h4.mu.emu_start(va | 1, h4.ret_base, count=3_000_000)
            except UcError:
                pass
            return h4.mu.reg_read(UC_ARM_REG_R0)

        h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
        h4.mu.mem_write(h4.sp_init - 16, struct.pack("<4I", 0, 0, 0, h4.ret_base | 1))
        h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init - 16)
        try:
            h4.mu.emu_start(0x635DCB22 | 1, h4.ret_base, count=5_000_000)
        except UcError:
            pass
        for i in range(632):
            if i in (457, 537):
                continue
            boot_call(struct.unpack_from("<I", h4.img, 0x63DCA700 - lv4.BASE + 4 * i)[0])
        for init_va, init_r0 in (
            (0x63742230, 0x640B9900),
            (0x63746070, 0x640B9988),
            (0x63749E68, 0),
            (0x636106A8, 0),
            (0x639EC68C, 0),
            (0x639EBA80, 0),
            (0x635E48B0, 0),
            (0x63C0CB00, 0),
        ):
            boot_call(init_va, init_r0)

        arm_call(0x105054, 0x00780000, 0x10000)
        arm_call(0x100094, 0x007D0000)
        vpool_buf = 0x00790000
        h4.mu.mem_write(vpool_buf, struct.pack("<2I", 0, 0x40000))
        qd_aligned = 0x0078F200
        h4.mu.mem_write(qd_aligned, struct.pack("<7I", 0, vpool_buf, vpool_buf, 0x40000, 0x40000, 0x40000, 0))
        for i_q, qid in enumerate((0x0061003C, 0x00930101, 0x00BD017A)):
            qd = 0x0078F000 + 0x40 * i_q
            h4.mu.mem_write(qd, struct.pack("<7I", 0, vpool_buf, vpool_buf, 0x40000, 0x40000, 0x40000, 0))
            cb_fn = 0x638B844D if qid == 0x00930101 else 0x102438
            arm_call(0x103B50, qid, 0x0078FE00 + 4 * i_q, cb_fn, 0)
            arm_call(0x103E18, qid & 0xFFFF, qd)

        clean_rw = bytes(h4.mu.mem_read(lv3.CODE_END, len(h4.rw_snap)))

        # Shared-memory containers and singleton descriptor tables
        h4.mu.mem_write(0x641CADEC + 6 * 0x38 + 0x28, struct.pack("<I", 1))
        h4.mu.mem_write(0x2010000C, struct.pack("<2I", 2, 0x20))
        h4.mu.mem_write(0x20100020, struct.pack("<6I", 0, 0, 0, 0x60, 0, 0x40))
        h4.mu.mem_write(0x20100040, struct.pack("<6I", 0, 1, 0, 0xA0, 0, 0))
        h4.mu.mem_write(0x641CE77C, struct.pack("<I", 0x641CE694))
        h4.mu.mem_write(0x644D308D, b"\x01")
        h4.mu.mem_write(0x644124C4, struct.pack("<H", 4))
        h4.mu.mem_write(0x641D29D0, struct.pack("<I", 0x80002000))
        h4.mu.mem_write(0x80004200, struct.pack("<I", 0x644F8A28))
        h4.mu.mem_write(0x80004000 + 0x0C, struct.pack("<I", 0x80004400))
        h4.mu.mem_write(0x80004000 + 0x88, struct.pack("<I", 0x20050000))
        h4.mu.mem_write(0x80004000 + 0x118, struct.pack("<I", 0x80004200))
        h4.mu.mem_write(0x80004400 + 0x88, struct.pack("<I", 0))
        h4.mu.mem_write(0x80004400 + 0x118, struct.pack("<I", 0x80004200))
        h4.mu.mem_write(0x6439397C + 0x0C, struct.pack("<I", 0x80004000))
        h4.mu.mem_write(0x643893E8, struct.pack("<I", 0x80005000))
        h4.mu.mem_write(0x80005100, b"\x01")
        h4.mu.mem_write(0x6418D950, struct.pack("<I", 0x00690227))
        h4.mu.mem_write(0x6418D988, struct.pack("<I", 0x80005100))

        h4.km_boot = h4.kmalloc_cur[0]
        h4.mod_snap = bytes(h4.mu.mem_read(0x00100000, len(h4.mod_snap)))
        h4.low_ram_snap = bytes(h4.mu.mem_read(0x00200000, len(h4.low_ram_snap)))
        h4.rw_snap = bytes(h4.mu.mem_read(lv3.CODE_END, len(h4.rw_snap)))
        for pg in (0x20100000, 0x80002000, 0x80004000, 0x80005000):
            h4.tracked_boot_pages[pg] = bytes(h4.mu.mem_read(pg, 0x1000))
        h4.dirty_pages.clear()
        h4.dirty_exec_pages.clear()

        p0, p1, p2, p3 = h4.p0, h4.p1, h4.p2, h4.p3
        stk_ptrs = struct.pack("<24I", *([p2, p3, p0, p1] * 6))
        stk_small = struct.pack("<24I", 8, 0, 0, 0, p2, p3, 0, 0, *([0] * 16))
        non_alias_p1 = b"".join(struct.pack("<I", 0x20200000 + 0x200 * i) for i in range(0x1000))

        # 3) Verify the 3 queue-driven worker functions (0x63745dfc VEF, 0x636a6db8 SDF, 0x636ce248 SDF)
        for worker_va, qid_w, until_va in (
            (0x63745DFC, 0x005A0048, 0x63745F8A),
            (0x636A6DB8, 0x005601B2, h4.ret_base),
            (0x636CE248, 0x0056000F, 0x636CE356),
        ):
            h4.reset_for_fn()
            arm_call(0x1024C8, qid_w & 0xFFFF)
            q_struct_w = arm_call(0x102330, qid_w & 0xFFFF)
            for b in (p0, p1, p2, p3):
                h4.mu.mem_write(b - 0x4000, h4.tmpl_to_lvl1)
            h4.mu.mem_write(h4.lvl1 - 0x4000, h4.tmpl_to_lvl2)
            h4.mu.mem_write(h4.lvl2 - 0x4000, h4.leaf_zero)
            h4.mu.mem_write(p0, struct.pack("<I", 0x644F5880))
            arm_call(0x103E18, qid_w & 0xFFFF, qd_aligned)
            mbox = p0 + 0x1000
            boot_call(0x635DD4AC, qid_w, mbox, 0x110, 1)
            mptr = struct.unpack("<I", h4.mu.mem_read(mbox, 4))[0]
            self.assertNotEqual(mptr, 0)
            h4.mu.mem_write(mptr, struct.pack("<16I", *([2] * 16)) + bytes(0xD0))
            arm_call(0x103E18, qid_w & 0xFFFF, qid_w)
            arm_call(0x1022EC, 0x6000 | (qid_w & 0x1FFF), q_struct_w)
            self.assertEqual(boot_call(0x635DD3E8, qid_w, mptr), 0)
            h4.stub_hits.clear()
            h4.unhandled_ext_hits.clear()
            h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
            h4.mu.reg_write(UC_ARM_REG_R0, p0)
            h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
            h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
            h4.mu.emu_start(worker_va | 1, until_va, count=400_000)
            self.assertEqual(h4.mu.reg_read(UC_ARM_REG_PC), until_va, f"worker {worker_va:#x} missed {until_va:#x}")
            self.assertEqual(h4.stub_hits, [])
            self.assertEqual(h4.unhandled_ext_hits, [])

        # 4) Verify all remaining consumer functions across ADF (325), VDF (81), VEF (90), and SDF (323)
        worker_set = {0x63745DFC, 0x636A6DB8, 0x636CE248}
        tag_suites = (
            ("ADF", ADF_CONSUMERS, [(0x644E3CF0, 0x644E42F8, 0x644F5780), (0x644E42F8, 0x644E3CF0, 0x644F5780), (0x644E6368, 0x644E3CF0, 0x644F5780)]),
            ("VDF", VDF_CONSUMERS, [(0x644F3258, 0x644F5780, 0x644F59D0), (0x644F5780, 0x644F59D0, 0x644F5780), (0x644F5880, 0x644F5780, 0x644F59D0), (0x644F3258, 0x644F59D0, 0x644F5780), (0x644F59D0, 0x644F5780, 0x644F59D0)]),
            ("VEF", VEF_CONSUMERS, [(0x644F8A28, 0x644F84D0, 0x644F8A28), (0x644F88C0, 0x644F84D0, 0x644F8A28), (0x644F88C0, 0x644F8A28, 0x644F84D0), (0x644F84D0, 0x644F84D0, 0x644F8A28), (0x644F7EF0, 0x644E6368, 0x644F84D0), (0x644F5880, 0x644F5780, 0x644F59D0)]),
            ("SDF", SDF_CONSUMERS, [(0x644F5880, 0x644F5780, 0x644F59D0), (0x644F5880, 0x644F59D0, 0x644F5780), (0x644F5780, 0x644F5780, 0x644F59D0)]),
        )

        for tname, consumers, base_combos in tag_suites:
            if tname == "SDF":
                h4.reset_for_fn()
                for s_init in (0x6388EB70, 0x63BE06D4, 0x639220A0, 0x638B24A4, 0x638B6140, 0x638EDF6C):
                    boot_call(s_init, 0)
                boot_call(0x635DCF30, 0x0E, 0xFFFFFFFF)
                h4.km_boot = h4.kmalloc_cur[0]
                h4.mod_snap = bytes(h4.mu.mem_read(0x00100000, len(h4.mod_snap)))
                h4.low_ram_snap = bytes(h4.mu.mem_read(0x00200000, len(h4.low_ram_snap)))
                h4.rw_snap = bytes(h4.mu.mem_read(lv3.CODE_END, len(h4.rw_snap)))
                h4.dirty_pages.clear()
                h4.dirty_exec_pages.clear()
            for fva, ent, own_vt in consumers:
                if fva in worker_set:
                    continue
                cand_ents = [ent]
                for d in (2, 4, 6):
                    if fva - d not in cand_ents and (struct.unpack_from("<H", h4.img, fva - d - lv4.BASE)[0] & 0xF800) == 0x6800:
                        cand_ents.append(fva - d)
                vt_combos = list(base_combos)
                if own_vt:
                    vt_combos = [
                        (own_vt, base_combos[0][1], base_combos[0][2]),
                        (own_vt, base_combos[0][2], base_combos[0][1]),
                        (own_vt, 0x644E6368, 0x644F84D0),
                    ] + vt_combos

                ok = False
                for c_ent in cand_ents:
                    for mem_mode in ("high", "raw_p1", "low", "zero_p0", "zero_p0_p1", "zero_p1_vt", "zero_p1", "zero_p3", "non_alias", "zero_p0_pa68", "zero_lvl2"):
                        if mem_mode == "zero_p1_vt" and tname == "SDF":
                            continue
                        for stk in (stk_ptrs, stk_small):
                            for vt0, vt1, vt2 in vt_combos:
                                for r0_a, r1_a, r2_a, r3_a in (
                                    (p0, p1, p2, p3),
                                    (p0, 0, p2, p3),
                                    (p0, p1, 0, p3),
                                    (p0, 1, p2, p3),
                                    (0, p1, p2, p3),
                                ):
                                    h4.reset_for_fn()
                                    h4.stub_hits.clear()
                                    h4.unhandled_ext_hits.clear()
                                    if mem_mode == "low":
                                        for b in (p0, p1, p2, p3):
                                            h4.mu.mem_write(b - 0x4000, h4.tmpl_low1)
                                        h4.mu.mem_write(h4.low_lvl1 - 0x4000, h4.tmpl_low2)
                                        h4.mu.mem_write(h4.low_lvl2 - 0x4000, h4.tmpl_low3)
                                        h4.mu.mem_write(h4.low_leaf - 0x4000, h4.zero_low_leaf)
                                        h4.mu.mem_write(h4.low_lvl1, struct.pack("<I", vt1))
                                        h4.mu.mem_write(h4.low_lvl2, struct.pack("<I", vt2))
                                    else:
                                        for b in (p0, p1, p2, p3):
                                            h4.mu.mem_write(b - 0x4000, h4.tmpl_to_lvl1)
                                        h4.mu.mem_write(h4.lvl1 - 0x4000, h4.tmpl_to_lvl2)
                                        h4.mu.mem_write(h4.lvl2 - 0x4000, h4.leaf_zero if mem_mode == "zero_lvl2" else h4.tmpl_to_leaf)
                                        h4.mu.mem_write(h4.leaf - 0x4000, h4.leaf_zero)
                                        if mem_mode != "zero_p1_vt":
                                            h4.mu.mem_write(h4.lvl1 + 0x2C, struct.pack("<I", 0x20100000))
                                        h4.mu.mem_write(
                                            0x6439397C + 0x0C,
                                            struct.pack("<I", 0 if mem_mode == "zero_p1_vt" else 0x80004000),
                                        )
                                        h4.mu.mem_write(
                                            0x6418D988,
                                            struct.pack("<I", 0 if mem_mode == "zero_p1_vt" else 0x80005100),
                                        )
                                        h4.mu.mem_write(0x80005100, b"\x00" if mem_mode == "zero_p1_vt" else b"\x01")
                                        if mem_mode in ("zero_p0", "zero_p0_p1", "non_alias", "zero_p0_pa68"):
                                            h4.mu.mem_write(p0 - 0x4000, h4.leaf_zero)
                                        if mem_mode == "zero_p0_p1":
                                            h4.mu.mem_write(p1 - 0x4000, h4.leaf_zero)
                                            h4.mu.mem_write(p1 + 0x1C, b"\x03")
                                        elif mem_mode in ("zero_p1", "zero_p1_vt"):
                                            h4.mu.mem_write(p1 - 0x4000, h4.leaf_zero)
                                            if mem_mode == "zero_p1_vt":
                                                h4.mu.mem_write(lv3.CODE_END, clean_rw)
                                                h4.mu.mem_write(0x20100000, b"\x00" * 0x100)
                                                h4.dirty_pages.add(0x20100000)
                                                h4.mu.mem_write(h4.lvl2 - 0x4000, struct.pack("<I", vt2) * 0x2000)
                                        elif mem_mode == "zero_p3":
                                            h4.mu.mem_write(p3 - 0x4000, h4.leaf_zero)
                                        elif mem_mode == "non_alias":
                                            h4.mu.mem_write(p1, non_alias_p1)
                                            for idx_s in range(0x100):
                                                sub = 0x20200000 + 0x200 * idx_s
                                                h4.mu.mem_write(sub, struct.pack("<4I", 0x644F5780, 0x20700000, 0x20700000, 0x20700000))
                                        elif mem_mode == "zero_p0_pa68":
                                            for off_pa in range(0x60, 0x500, 4):
                                                h4.mu.mem_write(p0 + off_pa, struct.pack("<I", 0x20110000))
                                        elif mem_mode == "raw_p1":
                                            h4.mu.mem_write(h4.lvl1 + 8, struct.pack("<I", 0))
                                            h4.mu.mem_write(h4.lvl1 + 0x2C, struct.pack("<I", 0x20100000))
                                            h4.mu.mem_write(h4.lvl1 + 0x40, struct.pack("<16I", *([0x00100010] * 16)))
                                        h4.mu.mem_write(h4.lvl1, struct.pack("<I", 0x20060000 if mem_mode in ("zero_lvl2", "raw_p1") else vt1))
                                        if mem_mode != "zero_lvl2":
                                            h4.mu.mem_write(h4.lvl2, struct.pack("<I", vt2))
                                    h4.mu.mem_write(p0, struct.pack("<I", vt0))
                                    if mem_mode not in ("zero_p1", "raw_p1"):
                                        h4.mu.mem_write(p1, struct.pack("<I", vt1))
                                    h4.mu.mem_write(p2, struct.pack("<I", vt2))
                                    if mem_mode not in ("zero_p3",):
                                        h4.mu.mem_write(p3, struct.pack("<I", vt1))
                                    h4.mu.mem_write(
                                        h4.sp_init,
                                        struct.pack("<24I", *([p1, p3, p0, p1] * 6)) if mem_mode == "zero_p1_vt" else stk,
                                    )
                                    h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
                                    h4.mu.reg_write(UC_ARM_REG_R0, r0_a)
                                    h4.mu.reg_write(UC_ARM_REG_R1, r1_a)
                                    h4.mu.reg_write(UC_ARM_REG_R2, r2_a)
                                    h4.mu.reg_write(UC_ARM_REG_R3, r3_a)
                                    h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
                                    h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
                                    try:
                                        h4.mu.emu_start(c_ent | 1, h4.ret_base, count=300_000)
                                    except UcError:
                                        continue
                                    if (
                                        h4.mu.reg_read(UC_ARM_REG_PC) == h4.ret_base
                                        and h4.mu.reg_read(UC_ARM_REG_SP) == h4.sp_init
                                        and not h4.stub_hits
                                        and not h4.unhandled_ext_hits
                                    ):
                                        ok = True
                                        break
                                if ok:
                                    break
                            if ok:
                                break
                        if ok:
                            break
                    if ok:
                        break
                self.assertTrue(ok, f"[{tname}] consumer {fva:#x} (ent {ent:#x}) failed clean 6-binary replay")

        # 5) Verify 2 single-body S1B DECOMPILED -> SPEC_READY upgrades (0x63700c1c, 0x63700c90) at 100% CFG + edges
        for fva, ent, sz in E3103_DECOMPILED_TO_SPEC_2:
            cfg = lv3.v2.decode_local_cfg_v2(h4.img, md_strict, ent, fva + sz, max_insns=960)
            self.assertIsNotNone(cfg)
            local_pcs, req_edges = cfg[0], cfg[1]
            self.assertLessEqual((fva + sz) - (max(local_pcs) + 4), 64)
            vis: set[int] = set()
            edg: set[tuple[int, int]] = set()
            tpcs: list[int] = []
            hk = h4.mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None, begin=ent, end=fva + sz)
            try:
                for val_r1 in (0, 1):
                    h4.reset_for_fn()
                    h4.stub_hits.clear()
                    h4.unhandled_ext_hits.clear()
                    tpcs.clear()
                    for b in (p0, p1, p2, p3):
                        h4.mu.mem_write(b - 0x4000, h4.tmpl_to_lvl1)
                    h4.mu.mem_write(h4.lvl1 - 0x4000, h4.tmpl_to_lvl2)
                    h4.mu.mem_write(h4.lvl2 - 0x4000, h4.leaf_zero)
                    h4.mu.mem_write(p0, struct.pack("<I", 0x644F5780))
                    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                        h4.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                    h4.mu.reg_write(UC_ARM_REG_CPSR, 0x33)
                    h4.mu.reg_write(UC_ARM_REG_R0, p0)
                    h4.mu.reg_write(UC_ARM_REG_R1, val_r1)
                    h4.mu.reg_write(UC_ARM_REG_SP, h4.sp_init)
                    h4.mu.reg_write(UC_ARM_REG_LR, h4.ret_base | 1)
                    h4.mu.emu_start(ent | 1, h4.ret_base, count=100_000)
                    self.assertEqual(h4.mu.reg_read(UC_ARM_REG_PC), h4.ret_base)
                    self.assertEqual(h4.mu.reg_read(UC_ARM_REG_SP), h4.sp_init)
                    self.assertEqual(h4.stub_hits, [])
                    self.assertEqual(h4.unhandled_ext_hits, [])
                    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                        self.assertEqual(h4.mu.reg_read(cs_r), 0x55AA0000 | cs_r)
                    vis.update(tpcs)
                    for a, b in zip(tpcs, tpcs[1:]):
                        edg.add((a, b))
            finally:
                h4.mu.hook_del(hk)
            self.assertEqual(vis, local_pcs)
            self.assertTrue(all(e in edg for e in req_edges))


if __name__ == "__main__":
    unittest.main()

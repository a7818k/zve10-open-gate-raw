# E0778 — DFE timing, status accessors and class-qualified encoder methods

2026-11-28. Offline source: packaged ILCE-6400 2.00 ORIL av-cam.bin (16,674,456 bytes, load base 0x635C6000, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`). Addresses are guest virtual addresses. CPU fixtures use synthetic objects and backing pages.

## Original DFE timing and access sites

Two bounded Unicorn passes returned byte-identical JSON receipts. The strict instruction hook rejects the inherited fixture's placeholder service entry. Three SyncSeq cases distinguish the preview delay calculation and the non-preview zero. Start modes 0, 1 and 2 required 63, 73 and 73 original instructions. The status and configuration leaves were checked with independent backing words, with exact address, width and write or return value. Physical timing and device behavior remain outside these CPU observations.

The ILCE-6400 vtable at 0x644FAC60 identifies the two status wrappers. For this exact image, `IsConfigEnabled` at 0x63CD7222 reads bit 0 of 0xFC0A1110 through load PC 0x6378052E. This corrects the +0x110C attribution in [E0757](0757-qemu-dfe-sgc0-syncseq-slvsec-rdcw0-pipeline.md). The `IsRunning` wrapper at 0x63CD7236 returns bit 16 from the same word. The E0757 sensor pipeline and W1S/W1C behavior are separate emulator-model results. The verified SGC0 accesses at 0xFC0A1xxx fall outside the fixed Phase 0 page denominator.

| Existing page | Proposed state | Original evidence |
| --- | --- | --- |
| `0xfc080000` | `DECOMPILED` | SyncSeq sensor timing. Direct BL at 0x6377D884 reaches 0x635C85F0. Original Mode-1 run writes 32-bit +0x028=0x00FFFFFC and +0x038=1,201,200. Preview +0x0F4 is 76,488 ticks with 15,621 us readout or 121,200 ticks with 15,000 us at 72 MHz. Non-preview clears +0x0F4. E0757 supplies separate model evidence for trigger delivery. Physical lock and jitter remain open. |
| `0xfc0a0000` | `LOCATED` | DfeTop core mask stores. Original 0x63CD84C6 and 0x63CD84D0 pass selectors <=24 to 32-bit writes of 1<<selector at +0x000 and +0x004 respectively (store PCs 0x637822B2 and 0x637822C2). Selector 25 leaves both untouched. E0757 models these addresses as W1S/W1C; the isolated CPU replay checks the firmware stores. |
| `0xf3402000` | `LOCATED` | SYSV configuration word. Direct BL at 0x639ECDDE reaches 0x639EDDB8. Original 32-bit read 0x639EDDBE and write 0x639EDDCC at +0x144 replace bits 5:0 with 0x21 and preserve higher bits. Exact hardware meaning of this field remains open. |

The `DFE` tag is `LOCATED`. Actual DFE SetParam failure branch in routine 0x638DBE70. Call at 0x638DBEE4 to 0x63D1FC34, then nonzero result in r1 leads to the PC-relative tag at 0x63F0EAD4 and original log call 0x638DBEF2. Locates one configuration stage. Remaining tag paths and runtime parameter consumers are open.

## Per-address function ledger

All of these are existing indexed S9R entries. The six DFE routines have bounded local behavior evidence. The eleven encoder functions have static naming and locality evidence from original class-qualified labels. Each original signature address reaches outgoing stack slot +0x1C and the report call in the same bounded direct-control-flow body. An independently indexed caller reaches a direct BL to each entry. The label traces do not establish execution through the named codec or the exact source-level symbol extent.

| Entry | State | Evidence |
| --- | --- | --- |
| `0x635c85f0` | `DECOMPILED` | SyncSeq_Setup at original BL 0x6377D884. Mode-1 preview and non-preview fixtures return with one frame of 1,201,200 ticks and the expected branch-specific external-trigger word. Second preview readout distinguishes the residual-tick formula. Register role corroboration in E0757; actual frame delivery is model evidence. |
| `0x63cd7222` | `DECOMPILED` | DrvSgc vtable +0x14. Reads SGC0 bit 0 at 0xFC0A1110 via load PC 0x6378052E. Four distinguishing backing values verify Boolean result and exactly one word read. E0757 table incorrectly attributes this exact-image accessor to +0x110C. |
| `0x63cd7236` | `DECOMPILED` | DrvSgc vtable +0x18. Reads SGC0 bit 16 at 0xFC0A1110 via load PC 0x6378054E. Four distinguishing backing values verify Boolean result and exactly one word read. |
| `0x63cd7486` | `DECOMPILED` | DrvSgc ConfigureOutputs at original BL 0x6377D478. CPU-only Mode-1 fixture returns after ordered 32-bit pad and output field programming at 0xFC0A110C, +0x1140, +0x114C, +0x1150, +0x1194 and +0x1198, with field catalog in E0757. Physical output behavior remains open. |
| `0x63cd7510` | `DECOMPILED` | DrvSgc SetTiming at original BL 0x6377D8AC. Mode-1 fixture returns with packed geometry 0x026A0793 at 0xFC0A1120, fractional fields 0x026B0001/0x00110061 at +0x11A8/+0x11AC and +0x1124=0x206. Field catalog in E0757. No physical firing observed here. |
| `0x63cd75a0` | `DECOMPILED` | DrvSgc SetDrvSgc0Nlr at original BL 0x6377D998. Ten-halfword synthetic input writes 32-bit mode/count words at 0xFC0A1180/+0x1174 and the exact packed LUT subset at +0x1B80..+0x1B8C. CPU-only test reproduces local field encoding; actual sensor effect remains open. |

| Entry | State | Original signature | Original caller BL | Literal load, PIC add, outgoing store, report BL |
| --- | --- | --- | --- | --- |
| `0x6367239c` | `LOCATED` | `void sfmc_enc::sfmc_enc_codec_audio::open(const McIf::PRM_AVSC_CMD&)` at `0x63ebfdea` | `0x63c3a6c6` | `0x63672462`, `0x63672468`, `0x6367246e`, `0x636724ea` |
| `0x63672af8` | `LOCATED` | `void sfmc_enc::sfmc_enc_codec_audio::reset_augi()` at `0x63ebfbbd` | `0x63672f98` | `0x63672bac`, `0x63672bb0`, `0x63672bba`, `0x63672bc4` |
| `0x63672c04` | `LOCATED` | `void sfmc_enc::sfmc_enc_codec_audio::set_es_wp(__uint32_t)` at `0x63ebfb82` | `0x63672f88` | `0x63672cbc`, `0x63672cc0`, `0x63672cca`, `0x63672cd4` |
| `0x63672d14` | `LOCATED` | `void sfmc_enc::sfmc_enc_codec_audio::set_es_rp(__uint32_t, __uint32_t)` at `0x63ebfe5c` | `0x63672f92` | `0x63672dd0`, `0x63672dd4`, `0x63672dde`, `0x63672de8` |
| `0x63673084` | `LOCATED` | `void sfmc_enc::sfmc_enc_codec_audio::reset()` at `0x63ebff0f` | `0x63c3a566` | `0x63673138`, `0x6367313c`, `0x63673146`, `0x63673150` |
| `0x636762d4` | `LOCATED` | `void sfmc_enc::sfmc_enc_codec_video::initialize()` at `0x63ec0955` | `0x63c3a4b6` | `0x6367631a`, `0x63676320`, `0x63676326`, `0x63676332` |
| `0x6367644c` | `LOCATED` | `void sfmc_enc::sfmc_enc_codec_video::start(const McIf::PRM_AVSC_CMD&, OSAL_ID, const DataflowInfra_StdYc::PIN_YC_IMAGE_SIZE_INFO&, DataflowInfra_StdYc::PIN_YC_CAPTURE_GAMMA, DataflowInfra_StdYc::PIN_YC_COLORIMETRY)` at `0x63ec0ad5` | `0x63c3a4da` | `0x636764fe`, `0x63676504`, `0x6367650a`, `0x63676516` |
| `0x6367665c` | `LOCATED` | `void sfmc_enc::sfmc_enc_codec_video::stop_impl()` at `0x63ec0207` | `0x63676798` | `0x636766a2`, `0x636766a8`, `0x636766ae`, `0x636766ba` |
| `0x63676bec` | `LOCATED` | `void sfmc_enc::sfmc_enc_codec_video::finalize()` at `0x63ec0fd1` | `0x63c3a528` | `0x63676c32`, `0x63676c38`, `0x63676c3e`, `0x63676c4a` |
| `0x63676d64` | `LOCATED` | `void sfmc_enc::sfmc_enc_codec_video::close(const McIf::PRM_AVSC_CMD&)` at `0x63ec048a` | `0x63c3a540` | `0x63676db2`, `0x63676db8`, `0x63676dbe`, `0x63676dca` |
| `0x6367766c` | `LOCATED` | `void sfmc_enc::sfmc_enc_codec_video::release_es(__uint32_t)` at `0x63ec0a99` | `0x63c3ad94` | `0x636776a8`, `0x636776ac`, `0x636776b4`, `0x636776c0` |

The function ledger adds six DECOMPILED and eleven LOCATED states to the existing S9R total. The five dashboard denominators remain unchanged.

## Reproduce representative original code checks

The following portable check reuses the tracked DFE fixture. From the repository root, save the block as `check_e0778.py` in a scratch directory and run `PYTHONPATH=. python /path/to/check_e0778.py /path/to/av-cam.bin` with Capstone 5.0.7 and Unicorn 2.1.4. It checks the three SyncSeq cases, eight original word reads, and the original instruction sites and literal of one encoder label.

```python
from hashlib import sha256
from pathlib import Path
import struct
import sys
from unittest.mock import patch

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0
from src.a6400.sensor import sgc0_syncseq as dfe

image = Path(sys.argv[1]).read_bytes()
assert sha256(image).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
contracts = dfe.extract_sgc0_syncseq_contracts(image)
assert contracts.drv_sgc_vtable == 0x644fac60


class Strict(dfe._AvcamUnicornHarness):
    def __init__(self, data, contract):
        super().__init__(data, contract)

        def verify_pc(_engine, pc, _size, _data):
            if not dfe.ORIL_BASE <= pc < 0x63dd6000:
                raise ValueError(f"Unresolved execution at {pc:#x}")

        self.uc.hook_add(UC_HOOK_CODE, verify_pc)


with patch.object(dfe, "_AvcamUnicornHarness", Strict):
    for preview, readout, delay in ((True, 15621, 76488), (True, 15000, 121200), (False, 15621, 0)):
        replay = dfe.unicorn_replay_syncseq_setup(
            image, contracts=contracts, is_preview=preview, readout_us=readout)
        writes = {x.addr: (x.size, x.value) for x in replay.writes}
        assert writes[0xfc080028] == (4, 0x00fffffc)
        assert writes[0xfc080038] == (4, 1201200)
        assert writes[0xfc0800f4] == (4, delay)

for entry, bit, pc in ((0x63cd7222, 0, 0x6378052e), (0x63cd7236, 16, 0x6378054e)):
    for count in (0, 1, 0x10000, 0x10001):
        harness = Strict(image, contracts)
        harness.init_drv_sgc_object()
        harness.uc.mem_write(0xfc0a1110, struct.pack("<I", count))
        harness.call_thumb(entry, harness.THIS_VA)
        observed = [(x.pc, x.addr, x.size, x.value) for x in harness.snapshot_result().reads]
        assert observed == [(pc, 0xfc0a1110, 4, count)]
        assert harness.uc.reg_read(UC_ARM_REG_R0) == ((count >> bit) & 1)

decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def instruction(va):
    offset = va - dfe.ORIL_BASE
    item = next(decoder.disasm(image[offset:offset + 4], va))
    return item.mnemonic, item.op_str


assert instruction(0x63672f88) == ("bl", "#0x63672c04")
assert instruction(0x63672cbc) == ("ldr", "r3, [pc, #0x50]")
assert instruction(0x63672cc0) == ("add", "r3, pc")
assert instruction(0x63672cca) == ("str", "r3, [sp, #0x1c]")
assert instruction(0x63672cd4) == ("bl", "#0x63d5ad58")
pool = ((0x63672cbc + 4) & ~3) + 0x50
delta = struct.unpack_from("<I", image, pool - dfe.ORIL_BASE)[0]
label = ((0x63672cc0 + 4 + delta) & 0xffffffff) - dfe.ORIL_BASE
assert label + dfe.ORIL_BASE == 0x63ebfb82
assert image[label:].split(b"\0", 1)[0] == b"void sfmc_enc::sfmc_enc_codec_audio::set_es_wp(__uint32_t)"
print("PASS: three SyncSeq runs, eight SGC0 reads, and original encoder label access")
```

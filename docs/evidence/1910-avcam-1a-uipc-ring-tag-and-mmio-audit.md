# E1910: `av-cam.bin` Shard 1A (`uipc-ring` ABI, `SYS_SENSER_CA_PUTS`, and 105-Page MMIO Audit)

- **ID:** E1910
- **Claim:** Offline static disassembly of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) and paired `liro.ko` (`72cb5700...`) resolves the Shard 1A `uipc-ring` ABI entry to direct `osal_uipc.ko` service-table dispatch (`SPEC_READY`), locates `[SYS_SENSER_CA_PUTS]` in the trace-tag descriptor table at `0x645281a0` (`LOCATED`), and audits all 105 `UNMAPPED` 1A MMIO pages into 21 genuine `0xF2xxxxxx` hardware MMIO pages (`LOCATED`) and 84 non-MMIO constants or Phase-0 literal-pool scanner false positives (kept `UNMAPPED` with notes).
- **Status:** verified
- **Firmware hash / camera configuration:** `ILCE-6400` Ver. 2.00 public updater (`Update_ILCE6400V200.exe`, `FirmwareData_ILCE6400V200.dat` SHA-256 `78a6881eddd16609758951c80d533ac82042858eac919bd94453941ba6b766f2`); `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`); `liro.ko` (`65,276` bytes, SHA-256 `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7`).
- **Source:** `av-cam.bin` (`artifacts/analysis/avcam-map/avcam_map.sqlite`) and `liro.ko` `.init.data` / `.text` relocations.
- **Method:** Capstone ARM/Thumb disassembly (`audit_1a_all.py`, `verify_1a_mmio.py`), ELF relocation inspection of `liro.ko`, and SQLite `mmio_ref` / `string_ref` cross-referencing. Offline static analysis only; no dynamic execution or physical camera access.

## Observation

### 1. `uipc-ring` ABI contract (`SPEC_READY`)

- `liro.ko` `.rel.init.data` (`+0x19c..+0x1e0`) populates the `av-cam.bin` OSAL service table (`[r3, #0x14]`) directly with `osal_uipc.ko` kernel symbols: `osal_stat_sem` (`+0x19c`), `osal_wai_sem_tmo` (`+0x1a0`), `osal_sig_sem` (`+0x1a4`), `osal_stat_msgq` (`+0x1a8`), `osal_set_msgq_broadcast_mode` (`+0x1ac`), `osal_snd_msg` (`+0x1b0`), `osal_snd_sync_msg` (`+0x1b4`), `osal_snd_sync_direct` (`+0x1b8`), `liro_osal_rcv_msg_tmo` (`+0x1bc`, `.text+0x0a5c` wrapping `osal_rcv_msg_tmo` with `liro_disable_hook`/`liro_enable_hook`), `osal_reg_msg_queue_cb` (`+0x1c0`), `osal_unreg_msg_queue_cb` (`+0x1c4`), `osal_reg_sync_msg_queue_cb` (`+0x1c8`), `osal_valloc_msg_wait` (`+0x1cc`), `osal_free_msg` (`+0x1d0`), `osal_set_msg_pri` (`+0x1d4`), `osal_get_msg_pri` (`+0x1d8`), `osal_dynamic_id` (`+0x1dc`), and `osal_msg_size` (`+0x1e0`).
- There is no ORIL/Linux shared-memory UIPC ring buffer; `av-cam.bin` calls `0x635dd43c` (dispatching through `[r3, #0x1e0]`) from `0x638eded0` (`queue=0x30001`, `timeout=-1`) and reads the 4-byte UIPC header word `[r4, #-4]` and kind byte `[r4]` (`5` -> `0x63be0cd4`).

### 2. `SYS_SENSER_CA_PUTS` tag (`LOCATED`)

- String `0x63ee7a8c` (`"[SYS_SENSER_CA_PUTS]"`) is referenced by `.rodata` trace-tag descriptor entry `0x645281a0` (`{0x63ee7a8c, 0x0300011c, 0x00000000}`, ID `0x011c`) in the stride-12 table starting at `0x64527450`, which is linked from `.data` descriptor `0x644f9190`/`0x644f9194` (`0x64527430`) and logger entry points `0x63749f19..0x6374a0b5`.

### 3. Audit of all 105 `UNMAPPED` 1A MMIO pages

- **21 genuine `0xF2xxxxxx` MMIO pages (`LOCATED`):**
  - `0xf2001000` (`0x63a5fc34`), `0xf2006000` (`0x63a5cc8e`, `0x63a5cfd6`, `0x63a5d160`, `0x63a5d40c`), `0xf2007000` (`0x63a5d160` 40-register dump via `0x63a5d0e8`).
  - `0xf2801000` (`0x6393dd24`, `0x6393de16`, `0x63a117b0`, `TC:DDT:Seq`), `0xf2802000` (`0x636b5ac2`, `0x636b5b76`, `0x637523b8`, `YC: [APL Driver] IIB`), `0xf2804000`, `0xf2805000`, `0xf2806000` (`0x639f05ac`, `0x639f222e`, `0x63a1161c`).
  - `0xf2911000`, `0xf2912000`, `0xf2913000`, `0xf2914000` (`0x63a5ae1a`, `0x63a5afb0`, `0x63a6c62c` 18-channel `0x100`-strided controller at `0xf2910000 + (ch << 8)`).
  - `0xf292a000` (`0x63789c7c`, `0x63789f38`, `IMG:ComboPHY SLVS-EC`), `0xf292b000` (`0x63a94044`, `0x63a948f4`), `0xf292e000` (`0x63a93f6c`, `0x63a948f4`), `0xf2931000` (`0x6378a1d4..0x6378a2aa`, `IMG:CSI-2 Rx Link` / `IMG:Leo Cmd`), `0xf2932000` (`0x63a93f6c..0x63a948f4` via `0x63d877d6` register-write helper).
  - `0xf2a20000` (`0x639f05ac`), `0xf2a30000` (`0x63789c7c`, `0x639f05ac..0x639f22c4`, `IMG:ComboPHY`), `0xf2a31000` (`0x639f05ac`, `0x639f2114`), `0xf2a32000` (`0x639f05ac`, `0x639f1f7a`).
- **84 non-MMIO / scanner false-positive pages (kept `UNMAPPED`):** 43 `0xf0xxxxxx` pages (including `0xf0000000` from `E1830`, `0xf000ffff` sentinel in `0x636415e4`, and literal-pool decode artifacts) and 41 `0xf2xxxxxx` pages where `avcam_indexer` decoded literal-pool data words as `ldr rX, [pc, #imm]`.

## Alternative explanations

- Some `0xf2xxxxxx` genuine MMIO pages share multi-unit drivers (`0xf291xxxx`, `0xf292xxxx`, `0xf2a3xxxx`); exact hardware block names beyond `IMG:ComboPHY`, `IMG:CSI-2 Rx Link`, `TC:DDT`, and `YC: [APL Driver] IIB` require cross-referencing board-level device maps.

## Confidence and limitations

- High confidence for every classified address and site; offline static analysis only (no live register I/O executed).

## Next experiment

- Decompile `0x639f05ac` and `0x63a93f6c..0x63a948f4` for full register-offset contracts on `0xf292e000`/`0xf2932000`/`0xf2a30000..0xf2a32000`.

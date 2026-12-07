# E3002 — Closing the Final 17 `S1B_liro_ipc_commands` Contracts (`285/285 = 100.00%`) via 4-Binary Linked Unicorn Replay

## Summary

Promotes the final **17** `LOCATED` LIRO IPC command entries in `docs/avcam-map/shards/S1B_liro_ipc_commands.json` (`16384`/`0x4000`, `16411`/`0x401b`, `16438`/`0x4036`, `16487`/`0x4067`, `16488`/`0x4068`, `16500`/`0x4074`, `16525`/`0x408d`, `16535`/`0x4097`, `16570`/`0x40ba`, `16571`/`0x40bb`, `16594`/`0x40d2`, `16596`/`0x40d4`, `16606`/`0x40de`, `16638`/`0x40fe`, `16639`/`0x40ff`, `16674`/`0x4122`, and `16684`/`0x412c`) to **`SPEC_READY`**, bringing the `av-cam.bin` `commands` category to **`285 / 285 = 100.0000%`**.

Earlier replays (`E1902`, `E1903`, `E3001`) stopped on these 17 commands because their execution paths invoke non-UIPC service-table imports (`liro_malloc` `+0x188`, `sig_sem`/`twai_sem` `+0x5c`/`+0x60`, `set_flg`/`clr_flg` `+0x78`/`+0x7c`, `tsnd_mbf` `+0xb4`, and `Backup_read` `+0x274`) or dereference sub-object pointers inside the singleton returned by `0x63921cc0` (`0x6434ca54`). Linking all four unmodified Sony ILCE-6400 v2.00 images (`av-cam.bin` + `osal_uipc.ko` + `liro.ko` + `backup.ko` initialized against `CX62600_UC2.bin`) and executing `av-cam.bin`'s own static uITRON object loops (`0x635dcb22..0x635dcb9e`), `.init_array` constructors (`0x63dca700`), and `0x639220a0` singleton initializer resolves every target end-to-end from dispatcher entry `0x63be0cd4` to return across **639** Unicorn runs with **0** unlinked service-table stub hits and **0** synthesized callee returns.

## Inputs & Tool Identities

| Artifact / Tool | Path / Identifier | SHA-256 / Version |
| :--- | :--- | :--- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `CX62600_UC2.bin` | `0110_backup/SYSASTRA-DSLR/DX2/CX62600_UC2.bin` (`BK4` preset) | `DEFAULT_PRESET_SHA256` (`src/a6400/execution/backup_service.py`) |
| Verification suite | `tests/test_avcam_s1b_liro_backup_commands.py` | Python `unittest` + Capstone + `pyelftools` + Unicorn (`ARM` + `Thumb-2`) |

## Exact Commands Run

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s1b_liro_backup_commands -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## Linked Service & Singleton Resolution Architecture

1. **Full 209-Slot ORIL Service Table (`0x635c60d8`):** Populated directly from `liro.ko` `.rel.init.data` relocations against relocated `liro.ko` (`.text` / `.data` / `.bss`), `osal_uipc.ko` (`k_uipc_init`), and `backup.ko` (`Data_init` on `CX62600_UC2.bin`). Every service slot outside those three `.ko` modules is armed with a trap detector asserting `stub_hits == []` on every command execution.
2. **ORIL `.data` LMA Restore & Static/Dynamic Object Creation:** Restoring `0xcee64` bytes from `0x645acf00` to `0x644d3380` (matching `entry(pre)` in `E1907`), executing `av-cam.bin` `0x635dcb22..0x635dcb9e` (`50` `cre_sem`, `36` `cre_flg`, `76` `cre_mbx`, `2` `cre_mbf` static uITRON records), running the `630` pure-RAM `.init_array` constructors at `0x63dca700` (which create dynamic `acre_mbf` IDs `48`/`0x30` and `55`/`0x37`), and running `0x6388eb70` + `0x63be06d4` + `0x639220a0` + `0x638b24a4` + `0x638b6140` + `0x638edf6c` populates all 14 sub-object pointers of `0x6434ca54` (`0x64350f04`, `0x6435184c`, `+8 = 0x64351898`, ..., `+0x2c = 0x643544d0`) and signals semaphore `0x19` for `0x63dc4284`.

## Per-Command Replayed Contracts (`639` Total Unicorn Runs)

Every row below completed **36** baseline matrix runs (`marker in {0, 1}` x `log_ctrl in {0x00, 0x01, 0x10}` x `payload_fill in {0x00, 0x01, 0xff}` x `sender in {0xbf0100, 0xa10100}` = `612` runs) plus **27** targeted branch-closure runs (`639` total runs) with `stub_hits == []`:

| ID | Hex | Table Row | Checker | Handler | Flag `+8` | Verified End-to-End Contract |
| ---: | :--- | :--- | :--- | :--- | :---: | :--- |
| `16384` | `0x4000` | `0x645773c8` | `0x63bd6735` | `0x63bdfd41` | `0` | Checker compares `0x64407c40+{0x24,0x28,0x30,0x34}` against `msg[8,9,10,13]` and calls `0x638e8bd4(0x4000)` on mismatch; handler runs `0x63d3aaca`/`0x63dc421c`, category-4 trace `0x2044`/`0x2042`, and `0x63bdb108` (`liro_malloc` `+0x188` -> UIPC queue `0x20002`), returning `1`. |
| `16411` | `0x401b` | `0x64577578` | `0x63bd6f3d` | `0x63be0f35` | `1` | Checker compares `+0x90/+0x88/+0x94/+0x78/+0x80` against `msg[8..15]`; handler sends `0xd003`/`0xd006` RPCs to UIPC `0x40193` (`msg[8]==0x19` -> `0x638a2da8` vs `0x638a2df0`), applies `[0x643334e8+0xb8]` override modes (`0,3,5,0x13,0x17,0x1a,0x1c,0x21`), reads `Backup_read(0x502bc)` via `0x63bdf5e8`, calls `0x638b1760`, and forwards `0xf000` via `0x63dc4284` (`twai_sem`/`sig_sem` `0x19`) to non-`0xbf`/`0xdc` senders, returning `1`. |
| `16438` | `0x4036` | `0x64577728` | `0x63bd769d` | `0x63be0a7d` | `0` | Checker compares `+0x70/+0x74/+0x64/+0x7c` against `msg[9,10,8,11]`; handler stores those 4 words, reads `Backup_read` units `0x502b9`, `0x502ba`, `0x502bd`, `0x502c2` via `0x63bdf5e8`, runs `0x638b1760`, and forwards `0xf000` via `0x63dc4284` (`twai_sem`/`sig_sem` `0x19`), returning `1`. |
| `16487` | `0x4067` | `0x645779d8` | `0x63dc41df` | `0x63be11e5` | `0` | Selects primary slot (`sender == 0xbf0274`) vs alternate slot (`sender != 0xbf0274`), stores `{u32@msg[4], msg[8], sender}`, formats `28`-byte packet via `0x63dc4326`, and enqueues on MBF `48` (`0x30`) via `0x638f26a4` -> `0x6393ff78` (`tsnd_mbf`, including 10-count error throttle on `del_mbf(48)`), returning `1`. |
| `16488` | `0x4068` | `0x645779e8` | `0x63dc41df` | `0x63be1161` | `0` | Stores `{u32@msg[4], msg[8], sender}`, formats `28`-byte packet via `0x63dc4326`, and enqueues on MBF `48` (`0x30`) via `0x638f26a4` -> `0x6393ff78`, returning `1`. |
| `16500` | `0x4074` | `0x64577a98` | `0x63dc41df` | `0x63bdf529` | `0` | Invokes batch sub-command dispatcher `0x63dc3940(msg)` (`0x63be0c88` across sub-commands `0x4002..`, emitting UIPC `0x302d9` and `Backup_read(0x502bc)`), increments `u32@[0x64407c40+0x908]`, emits 3 log-bit-0 traces, and returns `1`. |
| `16525` | `0x408d` | `0x64577c28` | `0x63dc41df` | `0x63be10ed` | `0` | `BRACKET_STATE_CLEAR`: formats `28`-byte packet via `0x63cd6afc` and enqueues on MBF `55` (`0x37`) via `0x638b2498` -> `0x6393ff78`, returning `1`. |
| `16535` | `0x4097` | `0x64577cc8` | `0x63bd8a79` | `0x63be1521` | `0` | `SET_POWER_OFF_DETECT`: checker compares `+0x870` against `msg[8]`; handler stores `msg[8]` at `+0x870`, formats `28`-byte packet via `0x63cfdb6a`, and enqueues on MBF `55` (`0x37`) via `0x638b2498` -> `0x6393ff78`, returning `1`. |
| `16570` | `0x40ba` | `0x64577eb8` | `0x63dc41df` | `0x63be1335` | `0` | `SET_PROFILE_LOAD`: stores `u32@msg[4]` at `0x6440859c`, `sender` at `+0x94`, copies `0x90` bytes from `msg+8` to `0x6440859c+4`, formats via `0x63dc4332`, and enqueues `28`-byte packet on MBF `48` (`0x30`), returning `1`. |
| `16571` | `0x40bb` | `0x64577ec8` | `0x63dc41df` | `0x63be129d` | `0` | `SET_PROFILE_SAVE`: stores `u32@msg[4]` at `0x64408634`, `sender` at `+0x94`, zeroes `0x90` bytes at `+4`, formats via `0x63dc4332`, and enqueues `28`-byte packet on MBF `48` (`0x30`), returning `1`. |
| `16594` | `0x40d2` | `0x64578028` | `0x63bd99c9` | `0x63be0e9d` | `0` | APS-C mode: reads `[0x6434ca54+8]` (`0x64351898`) `+0xfc` override (`0` -> `msg[8]`, nonzero -> `0`) into `0x64407c40+0x1e8`, emits category-4 trace `0x2039`, updates crop byte `+0x1f0` via `0x63dc42f0`, runs `0x63bdb02c` + `0x638b1760` (`0x64329e5c` `1->2` -> UIPC `0x40193`), returning `1`. |
| `16596` | `0x40d4` | `0x64578048` | `0x63bd9a65` | `0x63be0e01` | `0` | Imager frame size: reads `[0x64351898+0xfc]` override into `0x64407c40+0x1ec`, emits category-4 trace `0x203b`, updates `+0x1f0` via `0x63dc42f0`, reads `Backup_read` `0x5028f`/`0x502bc` via `0x63bdf5e8`, and runs `0x63bdb02c` + `0x638b1760`, returning `1`. |
| `16606` | `0x40de` | `0x645780d8` | `0x63bd9d9d` | `0x63bdf685` | `1` | `SET_VIEW_ANGLE_TYPE`: checker compares `+0x748` against `msg[8]`; handler stores `msg[8]` at `+0x748`, runs `0x63bdf5e8` (`Backup_read` `0x5028f`/`0x502bc` across all 6 `(+0x90, +0x1ec)` mode pairs), and triggers flag-1 post-handler callback, returning `1`. |
| `16638` | `0x40fe` | `0x64578248` | `0x63dc41df` | `0x63be1479` | `0` | `SET_MR_PROFILE_LOAD`: zeroes `0x148` bytes at `0x64407aec`, stores `u32@msg[4]` at `+0` and `sender` at `+0x144`, copies `0x140` bytes from `msg+8` to `+4`, formats via `0x63dc433e`, and enqueues `28`-byte packet on MBF `48` (`0x30`), returning `1`. |
| `16639` | `0x40ff` | `0x64578258` | `0x63dc41df` | `0x63be13e9` | `0` | `SET_MR_PROFILE_SAVE`: zeroes `0x148` bytes at `0x6440797c`, stores `u32@msg[4]` at `+0` and `sender` at `+0x144`, formats via `0x63dc433e`, and enqueues `28`-byte packet on MBF `48` (`0x30`), returning `1`. |
| `16674` | `0x4122` | `0x64578458` | `0x63bd9969` | `0x63bdf6c5` | `0` | Movie AF refocus: checker compares `u16@+0x5c4`/`+0x5c6` against `u16@msg[8]`/`msg[10]`; handler tests `u8@([0x6434ca54+0x2c]+0x2f1)` (`0x643547c1`): when `0`, stores X/Y halfwords and increments `u8@+0x5c8`; when nonzero, sets `u8@+0x7d4 = 1` and dispatches `0x18`-byte UIPC AF packet via `0x63b13848`, returning `1`. |
| `16684` | `0x412c` | `0x645784f8` | `0x63dc41df` | `0x63be1581` | `0` | Formats `28`-byte packet via `0x63cd60cc` and enqueues on MBF `55` (`0x37`) via `0x638b2498` -> `0x6393ff78`, returning `1`. |

## Assumptions, Boundaries & What Is Not Established

- **Assumptions:** Linux kernel allocator/memory primitives imported by `osal_uipc.ko`, `liro.ko`, and `backup.ko` (`__memzero`, `memset`, `memcpy`, `memmove`, `__copy_to_user`, `__kmalloc`/`vmalloc`/`kzalloc`/`kmem_cache_alloc`, `__get_free_pages`, `_find_first_zero_bit_le`, `wake_up_process`, and read-down/up no-ops in single-thread context) behave per standard ARM Linux 3.0.27 semantics; all `av-cam.bin`, `osal_uipc.ko`, `liro.ko`, and `backup.ko` instructions execute unmodified.
- **Not established:** Downstream consumer tasks draining MBF IDs `48` (`0x30`) and `55` (`0x37`) via `trcv_mbf`, and downstream consumers of UIPC queues `0x20002`, `0x40193`, and `0x302d9`.

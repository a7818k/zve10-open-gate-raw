# E1911: `av-cam.bin` Shard 1B (All 43 `UNMAPPED` Commands and 9 `UNMAPPED` Tags Mapped)

- **ID:** E1911
- **Claim:** Offline Thumb disassembly and SQLite xref inspection of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) resolve all 43 remaining `UNMAPPED` commands in Shard 1B (`13` pure-leaf handlers to `SPEC_READY` and `30` callee/logger-bounded handlers to `LOCATED`) and all 9 remaining `UNMAPPED` Shard 1B tags (`SDF`, `VDF`, `VEF`, `VEF-ABT`, `VEF-BUG`, `VEF-DFI`, `VEF-NOF`, `VEF_DEBUGMON`, `adf`) to `LOCATED`.
- **Status:** verified
- **Firmware hash / camera configuration:** `ILCE-6400` Ver. 2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`).
- **Source:** `av-cam.bin` command table `0x645773c8` (stride 16) and `artifacts/analysis/avcam-map/avcam_map.sqlite`.
- **Method:** Capstone Thumb disassembly (`summarize_1b_cmds.py`, `inspect_1b_cmds.py`, `audit_1b.py`) of each command handler, shared checker (`0x63dc41df`, `0x63bd86a5`, `0x63bd8845`, `0x63bda989`), and SQLite `string_tag` / `string_ref` tables. Offline static analysis only.

## Observation

### 1. 13 Pure-Leaf Commands (`SPEC_READY`)

- **10 constant-return leaf handlers** (all paired with no-op checker `0x63dc41df` = `bx lr`):
  - Return `1`: `0x4001` (`0x63dc41e7`), `0x4034` (`0x63dc41f7`, flag `1`), `0x4040` (`0x63dc41fb`), `0x409d` (`0x63dc41fb`), `0x40c3` (`0x63dc41fb`), `0x411b` (`0x63dc41fb`), `0x411e` (`0x63dc41fb`).
  - Return `0`: `0x4026` (`0x63dc41eb`), `0x4047` (`0x63dc41f3`), `0x404f` (`0x63dc41ef`).
- **3 pure-leaf setting-store handlers** (store directly into `0x64407c40` and return `1`, paired with `0x63dc41df`):
  - `0x40f8` (`0x63bdae09`): `u8[0x64407c40+0x767] = msg[8]`.
  - `0x412b` (`0x63bdafa1`): `u32[0x64407c40+0xd8] = msg[8]`.
  - `0x412f` (`0x63bdafb5`): `u32[+0xdc] = msg[8]`, `u32[+0xe0] = msg[9]`, `u32[+0xe4] = u32le(msg+10)`, `u32[+0xe8] = u32le(msg+14)`.

### 2. 30 Callee/Logger-Bounded Commands (`LOCATED`)

- **Face/Tracking:** `0x4009` (`0x63bdfaa1`, `FW: SET_TRACKING_OFF`, `+0x5c9`), `0x400a` (`0x63bdfa71`, `FW: SET_RSGIST_FACE_CLEAR`), `0x405c` (`0x63bdfa21`, `FW: SET_TRACKING_OFF,[is_delete_registered_face:%d]`, `+0x5c9`, calls `0x63b137fc`).
- **Settings/Profiles:** `0x4067` (`0x63be11e5`, `FW: SET_SETTING_LOAD`, `0x64407ac4`), `0x4068` (`0x63be1161`, `FW: SET_SETTING_SAVE`, `0x64407ad0`), `0x40ba` (`0x63be1335`, `FW: SET_PROFILE_LOAD`, `0x6440859c`), `0x40bb` (`0x63be129d`, `FW: SET_PROFILE_SAVE`, `0x64408634`), `0x40fe` (`0x63be1479`, `FW: SET_MR_PROFILE_LOAD`, `0x64407aec`), `0x40ff` (`0x63be13e9`, `FW: SET_MR_PROFILE_SAVE`, `0x6440797c`).
- **Calibration/AF/WB/Bracket/Strobe/Power/Streaming:** `0x4074` (`0x63bdf529`, `FW: SET_WB_MODE`, `+0x908`), `0x4075..0x4077` (`0x63be042d`/`0x63be0499`/`0x63be0505`, `FW: SET_AXIS_CALIBRATION_STBY/START/CANCEL`, `+0x74c..+0x74e`), `0x4078` (`0x63bdcf59`, `FW: SET_PARALLAX_CALIBRATION_DRIVE`, `+0x74f/+0x750`, checker `0x63bd86a5`), `0x4079` (`0x63be0571`, `FW: SET_PARALLAX_CALIBRATION_RESET`, `+0x758`), `0x4083` (`0x63bdd221`, `FW: SET_AF_ADJUST`, `+0x514..+0x51c+`, checker `0x63bd8845`), `0x408d` (`0x63be10ed`, `FW: BRACKET_STATE_CLEAR[]`), `0x4090` (`0x63be09a5`, `FW: SET_NOTIFY_MODE` / `SET_NOTIFY_MODE_COMP`, `+0x1c`), `0x4095` (`0x63bdf90d`, `FW: SET_STROBE_TEST[]`), `0x4097` (`0x63be1521`, `FW: SET_POWER_OFF_DETECT`, `+0x870`), `0x40b1` (`0x63bdcf1d`, `FW: SET_PARALLAX_CALIBRATION_MODE`, `+0x754`), `0x40b4` (`0x63bdca3d`, `FW: SET_FALL_DETECTION_MODE`, `+0x874`), `0x40b8` (`0x63bdc985`, `FW: FATAL! Cons/FunctionSetParam.cpp`), `0x410a` (`0x63bdba15`, `FW: SET_POWER_STATUS`, `+0x844`, checker `0x63bda989`), `0x411d` (`0x63be078d`, `FW: SET_STREAMING_FORMAT`).
- **Response/State Helpers:** `0x4005` (`0x63dc42ad`, sends 12-byte response via `0x63dc4284`), `0x40f6` (`0x63be0921`, `+0x838/+0x839` + `0x63dc4284`), `0x4102` (`0x63bdaea5`, `0x41`-byte copy to `+0x888` + `+0x884/+0x8cc..+0x8dc`), `0x412c` (`0x63be1581`, calls `0x638b2498`, `0x63cd60cc`), `0x4130` (`0x63dc4269`, calls `0x63dba49a`, returns `1`).

### 3. 9 Shard 1B Diagnostic Tags (`LOCATED`)

- `SDF` (`177` strings, `215` functions, e.g. `0x63ec6166` in `0x636a1e0c`/`0x636cad70`), `VDF` (`120` strings, `47` functions, e.g. `0x63ed8b33` in `0x636f9a00`), `VEF` (`135` strings, `58` functions, e.g. `0x63ee4f32` in `0x63731bf6`), `VEF-ABT` (`3` strings, `15` functions, e.g. `0x6373b990`), `VEF-BUG` (`1` string `0x63ee6077` in `0x63743548`), `VEF-DFI` (`1` string `0x63ee642d` in `0x63747040`..`0x63747280`), `VEF-NOF` (`1` string `0x63ee603d` in `0x637421f4`), `VEF_DEBUGMON` (`3` strings, `0x637332f4`), and `adf` (`2` strings, `[ADF][adf]ProcBuffMgrWrAudioPin::StartNew1Comp` at `0x63e89981` in `0x635ffa72`).

## Alternative explanations

- None for command table attribution and leaf instructions; downstream side effects of the 30 `LOCATED` handlers depend on their callees and remain open for dynamic replay.

## Confidence and limitations

- High confidence for all 43 command handlers and 9 tag families; offline static analysis only.

## Next experiment

- Run bounded Unicorn replays on the 30 `LOCATED` 1B command handlers to promote them to `DECOMPILED`/`SPEC_READY`.

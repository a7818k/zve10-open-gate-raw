# E5002 - S2C IIF0/IIF1 (`0xF3120000`, `0xF3121000`), ARC0/ARC1 (`0xF3011000`, `0xF3111000`), & CamCore Sub-Block (`0xF300C000`, `0xF300D000`) Contracts and 8 S2C Functions

- **Date:** 2026-11-29
- **Scope:** 100% offline static Thumb-2 disassembly (`Capstone 5.0.7`), whole-image literal, `MOVW`/`MOVT`, and shifted-immediate scans, and bounded original-code `Unicorn 2.1.4` execution on stock ILCE-6400 v2.00 `av-cam.bin` (`16,674,456` B, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`).

## Summary of Graded Changes (`docs/avcam-map/shards/S2C_isp_imaging.json`)

Every graded function and MMIO accessor bank executes 100% of its reachable instructions as original `av-cam.bin` code with **zero synthesized callee returns**:

| Category | Item | Transition | Complete Verified Contract |
| :--- | :--- | :---: | :--- |
| `mmio` | `0xf3120000` (IIF0) | `LOCATED -> SPEC_READY` | Whole-image scan (`0` `MOVW`/`MOVT #0xf312`) + 100% original-code Unicorn replay of all 64 IIF register leaves in `0x63cc2c34..0x63cc2f50` (`+0x000..+0x48c`), IRQ/control leaves `0x6375a9d0` (`+0x48`), `0x6375a9dc` (`+0x4c`), `0x6375ba18..0x6375ba34` (`+0x38[0]`), and all 4 IIF vtable/driver methods (`0x6375a090`, `0x6375a11c`, `0x6375a1cc`, `0x6375a2b0`), complementing diagnostic reader `0x63756cb8` (E1786) and QEMU IRQ 35 (E0569) |
| `mmio` | `0xf3121000` (IIF1) | `LOCATED -> SPEC_READY` | Whole-image scan (`7` real pool words in `0x63756e68..0x6375b9dc`; `0x637a5e04 = 0xf3121820` proven to be `adds r0, r4, r0` + `bl` instruction bytes) + 100% original-code Unicorn replay of the complete 64-leaf IIF bank (`0x63cc2c34..0x63cc2f50`) and 4 IIF methods (`0x6375a090..0x6375a2b0`) bound to `0xf3121000` via `0x6375b6d8 -> 0x63cbe2f8` |
| `mmio` | `0xf300c000` | `LOCATED -> SPEC_READY` | Whole-image literal and `#0xc000`/`#0xc9d0` scan proves `0x6375d0c4` (`0x6375d230/38`) and `0x6375e3f8` (`0x6375ef58/60`) are the sole producers (`0` C++ getters for `+0x480/+0x498/+0x798/+0x7b0` in `.text`); 100% original-code Unicorn replay of `0x6375d0c4`, `0x6375e3f8` (`958/958` reachable instructions), and `0x63ccf754` |
| `mmio` | `0xf300d000` | `LOCATED -> SPEC_READY` | Whole-image literal and `#0xd1c0` scan proves `0x6375d0c4` (`0x6375d234`) and `0x6375e3f8` (`0x6375ef5c`) are the sole producers (`0` C++ getters for `+0x48c/+0x7a4` in `.text`); 100% original-code Unicorn replay of `0x6375d0c4`, `0x6375e3f8`, and `0x63ccf754` |
| `mmio` | `0xf3011000` (ARC0) | `LOCATED -> SPEC_READY` | Whole-image literal (`4` dump words in `0x63951510`/`0x63951628`) and Thumb-2 shifted-immediate scan (`#0x11000`, `#0x11400`, `#0x11800`) resolves the complete `ARC` register bank `0x63cc42de..0x63cc46dc` (`+0x180..+0x1a8` clamp/gain, `+0x214/+0x224..+0x230` pairs, `+0x400..+0x40c` & `+0x900..+0x90c` R/W), replayed at 100% instruction coverage on `0xf3000000` plus readback to `0x6393ff0c` |
| `mmio` | `0xf3111000` (ARC1) | `LOCATED -> SPEC_READY` | Whole-image literal (`4` dump words in `0x63951510`/`0x63951628`) and shifted-immediate scan + 100% original-code Unicorn replay of `0x63cc42de..0x63cc46dc` on CamCore1 base `0xf3100000` |
| `function` | `0x6375a090` | `UNMAPPED -> SPEC_READY` | IIF vtable `+0x08` start/enable: programs `+0x000/+0x008` via `0x63cc2c70`/`0x63cc2c34`, enables SGC1 `+0x200=1` iff `[this+0x90] != 0`, and always enables SGC2 `+0x300=1`, SGC3 `+0x400=1`, and `[this+0x98]=1` |
| `function` | `0x6375a120` (true entry `0x6375a11c`) | `UNMAPPED -> SPEC_READY` | IIF vtable `+0x10` configure/stop: returns early when `[this+0x98]==0`; configures SGC1 `+0x208/+0x220..+0x258`, stops at `0x635dce50` (`dly_tsk`) when `[this+0xa4]!=0 && [0xf3120074]&2!=0`, and executes shared continuation `0x6375a19c..0x6375a1c4` (`+0x410`, `+0x310`) without synthesis when `[0xf3120074]&2==0` |
| `function` | `0x6375a1d0` (true entry `0x6375a1cc`, + `0x6375a2a4`) | `UNMAPPED -> SPEC_READY` | IIF vtable `+0x0c` reset: zeroes SGC1/SGC2/SGC3 enables and `+0x47c`, invokes real packaged vtable `0x644f9a90` slot `+0x18` (`0x63cc2f8c -> +0x410[16]` busy poll), and writes `+0x004/+0x00c`; includes unsplit `0x6375a2a4` (`+0x028`) |
| `function` | `0x6375a2b0` | `UNMAPPED -> SPEC_READY` | IIF instance binder and geometry/stride programmer: binds `r1` (`0xf3120000`/`0xf3121000`) via `0x63cbe094`, sets `[this+0xa5] = ([r3+0x30]==1)`, programs `+0x100/+0x110/+0x120/+0x074/+0x028` and SGC1 `+0x20c/+0x234/+0x238`, and tail-calls `0x63cc1ab4` |
| `function` | `0x6375d0c4` | `UNMAPPED -> SPEC_READY` | CamCore sub-block binder: populates sub-object MMIO words from `r1` getters `0x63cce704..0x63cce71c` / `0x63cbb8a6`, and when `[r1+0x68] <= 0x1b` matches bitmask `0x0e000400` (`{10, 25, 26, 27}`), writes `0xf300c000`, `0xf300d1c0`, `0xf300c9d0`, and `0xf3020f38` into `this+0x484/+0x490/+0x49c/+0x4a8` |
| `function` | `0x6375e3f8` | `UNMAPPED -> SPEC_READY` | Multi-selector CamCore MMIO configurator (`958/958` reachable instructions): validates existing addresses via `0x63ccf754` (`0` or `(addr & 0xf3000000)==0xf3000000`) and `[this+0x7cc..0x7e0]` inhibit bits, writing `0xf300c000`, `0xf300d1c0`, `0xf300c9d0`, and `0xf3020f38` into `this+0x79c/+0x7a8/+0x7b4/+0x7c0` when `r2==2` and `selector in {10, 25, 26, 27}` |
| `function` | `0x63766538` | `UNMAPPED -> SPEC_READY` | `[TRK]` patch pyramid generator (`203/203` instructions): clamps signed `[r0+0x1d..0x1f]` to `0x7f` with original-code `[TRK]` logger `0x63763eb4` returns (`[0x641dd018]=0x200`), emits up to `0x48` (`72`) `0x50`-byte records via `0x63cd201c`/`0x63cd2050`/`0x63cd20b4`, and refines `x_offset == 0 && width != 384` entries via `0x63cd1f9a`/`0x63cd1f46` |
| `function` | `0x6364149c` (+ `0x636414f0`) | `UNMAPPED -> SPEC_READY` | Imola channel state dispatcher: calls `0x63c17ca6` and `0x636412ec`, returning `1` when status `<= 1` and logging via `0x639d3d68` + suppressed original `0x63d5ad58` (`[0x64386fa4]=1`) before returning `0` when status `> 1`; includes unsplit vtable initializer `0x636414f0` |

## Verification & Receipts

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2c_iif_arc_and_isp_contracts -v
```

```text
test_constructed_camcore_mmio_predicate_and_arc_clamp (tests.test_avcam_s2c_iif_arc_and_isp_contracts.TestAvcamS2cIifArcAndIspContracts.test_constructed_camcore_mmio_predicate_and_arc_clamp) ... ok
test_real_avcam_iif_arc_c000_pages_and_8_s2c_functions (tests.test_avcam_s2c_iif_arc_and_isp_contracts.TestAvcamS2cIifArcAndIspContracts.test_real_avcam_iif_arc_c000_pages_and_8_s2c_functions) ... ok
----------------------------------------------------------------------
Ran 2 tests in 1.733s

OK
```

## Assumptions & Boundaries Not Established

- **Assumptions:** Packaged vtable `0x644f9a90` and GOT slots retain their packaged image values; constructed `.bss` state sets `[0x641dd018] = 0x200` (`[TRK]` ring-full return) and `[0x64386fa4] = 1` / `[0x64386fac] = 1` (`0x63d5ad58` suppression).
- **Not established:** RTOS `dly_tsk` implementation behind `0x635dce50` (stopped at entry on the `[0xf3120074] & 2 != 0` branch of `0x6375a11c`), `0x6393ff0c` delivery sink past `0x635dd4ac`, and physical silicon behavior of `0xf300c000`/`0xf300d1c0` (whose C++ sub-object getters are absent from `ILCE-6400` v2.00 `.text`).

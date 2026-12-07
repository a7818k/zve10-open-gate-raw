# ZV-E10 Sensor Pipeline (`IMX284` + `CXD90057` DFE / SLVS-EC / AIF)

**Updated:** 28 November 2026  
**Target:** Sony ZV-E10 (`CXD90057` SoC + `IMX284` 6048x4024 Bayer sensor)  
**Primary firmware reference:** `av-cam.bin` (load base `0x635c6000`, SHA-256 `bc6cba98c1ce5ef9c7692b9701ed855c25958d285a646ef90dc3fdf398f5c4fa`) and `dfe_dat.bin` (`65,536` bytes ARM coprocessor image embedded at `0x64560700`)  
**Scope & provenance:** Combines Ghidra 12.2 / Rizin (`pdg`) decompilation of `av-cam.bin`, Unicorn original-instruction replays, passive and active USB Senser MMIO traces (`stock-reg-diff-03/04`, `stock-trace-ee-02`, `sgc0-factory-passive-01`, `cold-warm-exp-01..35`), and cross-check against Sony a6400 (`ILCE-6400`) firmware. Address spaces stay strictly separated: physical MMIO (`0xf2xxxxxx`/`0xf3xxxxxx`/`0xfcxxxxxx`), firmware VAs (`0x635c6000+`), DFE coprocessor VAs (`0x01000000+`), and physical DDR DMA destinations (`0x0b000000` / `0x25200000`).

---

## 1. Overview & End-to-End Architecture

The control path spans IMX284 power rails, P2S SPI, upstream system video timing (`SYSV`), and the DFE's 72 MHz `SyncSequencer` and `DrvSGC0` blocks. `DrvSGC0` produces sensor timing outputs such as XVS/XHS after its start request qualifies. `CamCore SGC1` at `0xf3120000` is a separate timing block from the DFE instance of SGC1. The Bayer data path runs through ComboPHY/AFE/MPHY/SLVS PHY and the dual-port SLVS-EC receiver into one of the following DMA routes:

1. **Standalone Mode-1 path (`res=0x2f`):** `IMX284` -> 8-lane `SLVS-EC` -> `SIF` -> `IFMT` (`Ifmt_RcvSgc`/`Ifmt_LnkSgc`/`Ifmt_Win`) -> `DfeTop` crossbar (`0x03 -> 0x1c`) -> DFE AIF `RdcW0` (`0xfc0a9200`) -> an owned DMM extent in Senser (`1996x1122`, stride `2016` pixels = `4,523,904` bytes). A standalone test latched the newly allocated destination at `0x3e000000`. The cursor stayed there and the channel never reported completion.
2. **Stock factory still path (`adjstctl.elf 0x404 0x4e`, mode `0x37`):** `IMX284` -> `SLVS-EC` -> `ISP0 AIF3` write (`0xf3002380`) -> `ISP1 AIF6` read (`0xf3102200`) -> retained DMM buffer (`0x0b000000`, `6048x4024` 16-bit LE Bayer = `48,674,304` bytes in `48 MiB` extent `0x03000000`). **Hardware-verified.**

### Startup & First-Frame Stall Boundary

```mermaid
sequenceDiagram
    participant R as Standalone runner
    participant P as PMIC & DFE clocks
    participant V as SYSV upstream timing
    participant T as SGC0 & SyncSeq
    participant S as IMX284 sensor
    participant L as SLVS-EC receiver

    R->>P: Raise sensor rails, enable clocks, start DFE coprocessor
    P-->>R: Mailbox ready (state 0xff, timer gates 0x003c0006 / 0x00020000)
    R->>T: Initialize 72 MHz timing domain (DrvSGC0 + SyncSeq + SGC1)
    R->>L: Configure ComboPHY, AFE, MPHY lanes, SLVS-EC RX ports
    R->>S: Wake and configure Mode-1 over P2S SPI
    S-->>R: Six software-triggered SPI bursts completed
    R->>T: Program Mode-1 timing (0x00012ac8, 0x026a0793) and queue SPI #7
    R->>T: Assert SGC0 start request (0xfc0a1110[0] = 1)

    alt Observed in cold-warm-exp-34/35
        Note over T: Request latched (0xfc0a1110 = 1)<br/>Active bit 16 stayed clear; HVcnt=0x3fff3fff<br/>SyncSeq stayed at 0x00ee466c
        T-->>R: Frame-sync SPI #7 timed out
        Note over L: Receiver stayed unlocked (0xfc0f00b0 = 0)
    else Stock Mode-1 observations and proposed trigger route
        V-->>T: Primary vertical edge (E0757 model, routing hypothesis on ZV-E10)
        T->>S: SyncSeq interval updates and frame-synchronous SPI completes in stock
        S->>L: Sensor streams SLVS-EC packets
        L-->>R: Receiver locks (0xfc0f00b0 = 1)
    end
```

### Bayer Pixel Dataflow

```mermaid
flowchart TD
    A["IMX284 sensor"] -->|"Bayer samples over SLVS-EC (8 lanes, 2 ports)"| B["SLVS-EC RX (0xfc0f0000/0100)"]

    B --> C["Standalone Mode 1<br/>SIF -> IFMT -> DFE crossbar (res=0x2f)"]
    C --> D["RdcW0 DMA writer (0xfc0a9200)"]
    D --> E["DDR at 0x25200000<br/>1996 x 1122 px, 2016 stride"]

    B --> G["Factory still (mode 0x37)<br/>ISP0 AIF3 writes (0xf3002380) -> ISP1 AIF6 reads (0xf3102200)"]
    G --> H["Published DMM buffer (0x0b000000)<br/>6048 x 4024 16-bit Bayer verified"]
```

### SLVS-EC diagnostics and formatter activity

The firmware diagnostic at `0x6379b06c` reads both ports and passes
`0xfc0f00ac` and `0xfc0f01ac` as the last pair of arguments in the
`OLANE_SKEW` log field. It logs the entire words. The same diagnostic
reports channel-buffer alignment at port `+0xa8` and error values at
`+0xb0`. The meaning of individual lane-skew bits is still unknown.
Stock active dumps sampled lane skew as 1, 2 or 3. The standalone value
of 2 cannot establish that the sensor is withholding payload.

The stock Mode-1 trace in `.local/out/stock-ifmt-startup-01` records
SLVS-EC port 0 lock, then both formatter status words reaching bit 16
about 13 ms later. The two status words subsequently cycle together.
The native receive-formatter active accessor at `0x637a0da8` tests
`0xfc0a1210[16]`, separately from the bit-0 start request.
The standalone run in `.local/out/bayer-ifmt-poll-01` recorded the
link active bit during five 1.2-second poll windows. The receive active
bit stayed clear throughout the observed windows. RdcW0 remained busy,
advanced zero bytes and reported no FIFO errors in bits 4:0.

Stock had SLVS-EC port 0 lock and the IFMT/SIF clocks enabled in the
same recorded interval, then both formatter active bits appeared.
The follow-up standalone run `.local/out/bayer-ifmt-after-lock-02`
deferred DFE routing and start until the first confirmed lock sample.
Both formatter active bits appeared, while RdcW0 still advanced zero
bytes. The receive bit was clear again at the first coarse sample.
The state change establishes receive formatter activity without
establishing sustained formatter timing or a valid pixel payload.

Sony's `IMG:Rcv` diagnostic `0x637a0f14` has separate `HVcnt` and
`Fcnt` fields. The original calls latch `HVcnt` at `0xfc0a1214` and
read it at `0xfc0a1218` twice. For `Fcnt` they pulse bit 0 at
`0xfc0a121c` and read the low byte at `0xfc0a1228`. The runner now
records those counters between DMA poll windows.

On `.local/out/bayer-ifmt-counters-01`, all five receive counter samples
were identical: `HVcnt=0x3fff3fff`, `Fcnt=0x5f`. The link formatter
was seen active, the receive active bit was never observed, and the DMA
cursor stayed at the destination. The earlier receive active observation
did not repeat with the same route order.

The saved active Mode-1 imager object from `stock-reg-diff-04` contained
the commit program at physical `0x0426b61c`. Its decoded sequence of
48 register-value pairs agreed with the standalone commit builder
in order, including the three `0x0832` writes. The remaining timing
difference is that stock queued the commit for a frame-synchronous
trigger, while the standalone trial issued the same writes immediately.

### OCMA lock and the DFE CPU receive-start path

Sony's diagnostic at `0x6379b06c` identifies port `+0x80` as
`OCMA_LOCK` and `+0xb0` as `OERR_VAL`. Older logs and trace descriptions
called `+0xb0` lock. The failed counter run already read `0xf` at
`OCMA_LOCK` for both ports. The corrected Senser guard checks the four
configured port-0 lanes and logs the error word separately.

The ZV-E10 vtable at `0x64588890` has separate receive-start paths.
The direct method writes the request at `0xfc0a1210[0]` when its object
word at `+0x0c` is zero. With that word set to 1 and descriptor word
`+0x04` in 1 through 3, setup `0x63d245ce` places the DFE alias of
`0xfc0a1210` and value 1 in slot 4 at `0xfc016ff0/ff4`. It clears
pending SyncSeq event bit 4 and enables bit 4 in the SyncSeq mask.
The optional init path registers `IMG:DfeCpuKickRcvSgc` on DFE IRQ
vector 15. The exact instruction consuming slot 4 remains open.

Original-instruction Mode-1 replays used the direct path for RAW
resource `0x2f` and for resources `0x36`, `0x37` and `0x48` that
matched the stock preview crossbar. Three saved active stock dumps
also had SyncSeq event mask bit 4 clear. These results make the
queued path a lower-priority explanation for the Mode-1 stall.
The passive stock trace `.local/out/stock-ifmt-queue-01` sampled 600 times
over six seconds. All five entries and the SyncSeq event mask stayed zero
in the samples while both formatters cycled. Port 0 OCMA lock reached
`0xf` about 494 ms before both formatters first became active. At their
first active sample, SIF status changed to `0x775`. The standalone
counter run sampled `0x776` while the receive formatter stalled.

### SIF status during the first stock formatter start

In `.local/out/stock-sif-transition-01`, SIF status at `0xfc0a3210`
went to `0x1` in the same sample as the IFMT/SIF core enable. It
returned to `0x775` about 10 ms later, when both formatter active bits
first appeared. Later in steady preview it briefly read `0x776` and
returned to `0x775`. All 98 sampled transitions into receive-active
occurred with the latest sampled SIF status at `0x775`; samples
cannot establish the order within a poll.

SIF control, lane map, sync configuration, the SIF clock enable and
the PLL reset word did not change in the samples. The saved active
stock snapshot and stalled standalone snapshot matched at every
sampled word in `0xfc0a3200..0xfc0a323c` except status `+0x10`.
Native accessors `0x637a0020` and `0x637a0030` set bit 0 and
bits 29:16, respectively, at `+0x14`. No native accessor naming
the bits of `+0x10` has been identified. The hardware correlation
does not establish the cause of the transition.

### Frame-synchronous Mode-1 commit trial

The `full-frame-sync` probe queued the existing 48-write sensor
commit, requested primary-sync SGC0 start, and waited for the P2S
completion IRQ before enabling the DFE route. In
`.local/out/bayer-frame-sync-01`, the SGC0 start request stayed set
with its active bit clear, and the seventh SPI burst timed out.
The SyncSeq interval read `0x12542d` at arm, request and timeout,
which gives no evidence that fresh SyncSeq edges were arriving.
Port 0 already reported OCMA lock at arm. The run took the cleanup
path before arming RdcW0 and DMM acknowledged release of the lease.

### Causal Bring-Up Timeline (`stock-trace-ee-02`, Mode-1 LiveView)

Stock EE already has the `DfeTop` SGC0 gate (bit 8) set in `0x160`. Timing, the frame-synchronous SPI upload, and SLVS-EC lock precede the later `IFMT`/`SIF` enable and preview routing change:

| Timestamp | Phase | Verified Hardware Events & Registers |
| --- | --- | --- |
| `548.930 ms` | **1. Pre-arm & sensor wake** | `0xfc08010c` clears bit 0 (`3 -> 2`). PHY/MPHY active (`0xfc02a008=0x1101`, `0xfc02a06c=0x0012007c`, `0xfc02a080=0x0`, `0xfc02d00c=0x11`, `0xfc02d010=0x1`). `0xfc0a0000` held at `0x160`. `IMX284 wake` (`0x637ad310`) drives `0xfc029028: 0x70 -> wake_0 (12 ms) -> wake_1/2 (6 ms) -> 0x7e (20 ms)`. |
| `682.554 ms` | **2. SyncSeq, SGC0 & frame-synchronous SPI** | `0xfc0800f4 = 0x00012ac8`, `0xfc080028 = 0x00fffffc`, `0xfc080030` steps `0x00fffffc -> 0x0012542e -> 0x0012542c`. `SGC0` activates (`0xfc0a1110 = 0x00010001`) while `DfeTop` is still `0x160`. The `mode1_regs_2` SPI payload (`0x0832=0x03, 0x03, 0x00 ...`) uses P2S `run_mode=0`. |
| `694.125 ms` | **3. SLVS-EC RX lock** | `0xfc0f00b0` transitions to `1` (`+11.6 ms` after `SGC0` active, `18.7 ms` before the later router change). |
| `712.864 ms` | **4. `DfeTop` and preview crossbar** | `0xfc0a0000` switches `0x160 -> 0x172`, adding IFMT bit 1 and SIF bit 4. Preview crossbar selects `0xfc0a0150=0x02000000` and `0xfc0a0178=0x00020000`. The trace also shows `0xfc0a1200/1300=1`; the DfeTop transition adds no RDC bit 7. |

---

## 2. Subsystem Register Contracts (`av-cam.bin` Ghidra / Rizin Verified)

### 2.1 SoC CRG (`0xf2900000`, `0xf2a00000`, `0xf2a30000`)

| Clock ID / Function | Target MMIO & Operation | Notes |
| --- | --- | --- |
| `SOC_CLK_SLVS_IMAGER (0x3b)` | Enable (`0x63a26e34`): `0xf2a30044 = BIT(9)`, `0xf2a30064 = BIT(24)`, `0xf2a300a4 = BIT(10)`. Disable (`0x63a25914`): `0xf2a30068 = BIT(24)`, `0xf2a300a8 = BIT(10)`. | Active `0xf2a30060` readback in `EE-02` = `0x91071111`; bit `0x00100000` in `EE-04` is `clk_id 0x3a` (optional for Mode-1 lock). |
| `SOC_CLK_PMIC_SPI (0x4e)` | Enable (`0x63a26438`): `0xf2a300b4 = BIT(27)`, `0xf2a30034 = BIT(11)`. Disable (`0x63a25914`): `0xf2a30038 = BIT(11)`, `0xf2a300b8 = BIT(27)`. | Acquired during rail bring-up/wake; kept active while streaming (`0xf2a30030[11]=1`, `0xf2a300b0[27]=1`). Note `0xf2a30038 BIT(27)` belongs to `clk_id 0x38`, not `0x4e`. |
| `SGC1` clock (`0x63a2551c`, `0x63dbb4fe`) | Divider at `0xf2a01140`: `0x08` (72/108 MHz), `0x0b` (54 MHz), `0x1a` (24 MHz). Ungate via `0x63dbb4fe(0)` (`0xf2a00008 = 0x10000`). | Fallback frequency sets `0xf2a00028`/`0xf2a00004` rather than writing `0x10000` to `0xf2a01140`. |

### 2.2 PMIC, Imager GPIO & Power Sequencing (`0xfc029000..2c`, `0xfc02a0d0`, `0xf2403b00`)

- **GPIO addressing:** `pin = bank * 8 + bit`; `EN` at `0xfc029000 + 4*bank`, `DIR` at `+0x10`, `LVL` at `+0x20`.
- **Rail power-on (`0x637ad800`, Backup property `0xbc0014`):** Acquires PMIC SPI (`0x4e`), preserves cold `IMX284_PIN_PWR_KEEP` (bank 1 bit 1 = `0x02`), sets pad drive `0xfc02a0d0 = 0x00aaaaaa`, steps power-enable pins with hardware timer channel `0xb` (`0xf2403b00`, `0x63a92bb0`/`0x63a92c04`) delays (`9.4 ms`, `1 ms`, `9.4 ms`, `12.4 ms`, `12.4 ms`, `12.4 ms`), then releases `0x4e`.
- **Wake (`0x637ad310`):** Acquires `0x4e`, drives wake-A pins (`0xfc029028: 0x10 -> 0x50 -> 0x70`), uploads `wake_0` twice -> `12 ms` -> `wake_1` & `wake_2` -> `6 ms` -> drives wake-B pins (`0xfc029028: 0x74 -> 0x76 -> 0x7e`) -> `20 ms`. Active stock bank 2 reads `EN = 0x77` (bit 3 clear), `LVL = 0x7e`.
- **Reverse power-off (`0x637ab9fc`):** Sets pin `6` high then walks down rails (`16`, `18/17/19/20/22/21` EN/LVL clear, `14/12`, `15`, `6`, `7`, `13`, `5`) with stepped waits before releasing `0x4e`.
- **SoC PMU (`0xf290e004/008`):** `upm.ko` (DDR-B transition) clears `0xf290e004/008`; in stock `EE-02` both remain `1` through SGC0 activation and SLVS lock (only transitioning at `1082.583 ms`).

### 2.3 P2S SPI Sequencer (`0xfc088300/e00/f00`) & IMX284 Protocol

- **Packet encoding (`0x63d2aa56`, `0x63d2aa8a`, `0x63d2a31e`):** Each coalesced run of `(u16 reg, u8 val)` writes emits `[0x81, 3 + run, 0x81, reg_hi, reg_lo, val_0..val_{run-1}]`, splitting across address page boundaries and ending with `0x00`. Encoded in [imx284_sensor.h](../../research/device/zve10_ram_boot/imx284_sensor.h).
- **Execution modes:** Run mode `2` (`0xfc088e00`) is software-triggered (used for wake bursts 0..2 and Mode-1 prep bursts 0..1); run mode `0` is frame-synchronous on XVS/XHS (used for the 48-write stream commit `mode1_regs_2` starting with the `0x0832` latch `0x03 -> 0x03 -> 0x00`).
- **IRQ arbitration:** Core 1 RTOS steals `0xfc088f04` completions when `0xfc088f08 = 1`; bare-metal Senser polling clears `0xfc088f08 = 0` and polls `(0xfc088f00 | 0xfc088f04) & 1`.
- **Native table pool:** Mode pointer arrays sit at `0x645bc738` / `0x645bc804` indexing `(u16 reg, u16 val)` entries at `0x6461861e..0x64618916`. `0x637abea4` computes the repeated `0x0832` stream-latch word (`3` when link mode=3 and setting=`0xff`). Per-shot exposure parameters flow `0x63c047c8 -> 0x63bbe150 -> 0x63c04bf4 -> 0x6448139c -> SetImgRd (0x637aca24)`.

### 2.4 DFE Coprocessor (`dfe_dat.bin`, `0xfc0300f4/f8/fc`)

- **Loader & entry:** `0x639daeb4` / `0x639dfb38` loads the `65,536`-byte ARM binary embedded at `0x64560700` (identical to `.local` `dfe_dat.bin`). Host rings doorbell `0xfc01e018 BIT(27)` after programming `0xfc0300f4` (cmd), reading `0xfc0300f8` (`bits[5:4]` busy mask, `bits[15:8]` state: `0xff`=run, `0xfe`=idle), and setting `0xfc0300fc` (`BIT(28)` run, `BIT(20)` stop req, `BIT(16)` abort, `0x63da0880` command latch read/clear).
- **Side effects:** Starting the coprocessor to state `0xff` enables `0xfc098808 = 0x003c0006` and `0xfc098908 = 0x00020000`. Inside `dfe_dat.bin`, `0x0100030c` / `0x01000778` handle script events `0x08`/`0x10` over shared script table `0x01036d00` (`0xfc036d00`).

### 2.5 DFE CRG, PLLs, D-PHY PLL & SLVS PHY

- **DFE CRG (`0x63d23710`, `0x63d23620`):** Sets `0xfc020028 |= 0x1b` (`|= 0x20` when MIPI/D-PHY needed) and updates **only bits `[7:0]`** via RMW (`*r = (*r & 0xffffff00U) | val`) across `0xfc020104..0xfc020194` (preserving the hardware upper mirror bytes such as `0x37000037`, `0x9f00009f`, `0x7f00007f`). Sets `0xfc02a008 |= 1` via `0x6379e5ec`.
- **DFE PLLs (`0x6379e6c4`):** Enables PLLs `0..2` (`0xfc021000[0,4,8]`), polls lock bits (`0xfc021050/54/58` bit 0), writes divider code (`0=144, 1=72, 2=108, 3=54 MHz`) to `0xfc02100c/10/14`, and clears **only** reset bits `0x0002083c` (`bits 2,3,4,5,11,17`) in `0xfc021024` (leaving `BIT(6)` for `DrvSGC0` `0x63d267a4` and `BIT(12)`/`BIT(14)` for `SIF0` `0x637a0090`).
- **MIPI/D-PHY PLL (`0x637a19dc`):** Sets `0xfc02a070 = 1`, `0xfc02a06c` (`bit 12 = 0`, `[6:0] = 0x7c`, `[11:8] = 0`), `0xfc02a068 = 1`, `0xfc02a060 = 1`, `0xfc02a064 = 0x1111` (checking readback after each write), then polls **`0xfc02a080 & 1`** (`DFE_DPHY_AUX` via `0x63d24ada`) — **not** `0xfc02a074` — and clears `0xfc02a080 |= 1` (`0x63d24ae2`).
- **SLVS PHY (`0x63d24b54`) & Bridge (`0x637a2598`, `0x63d272d4`):** Writes `0xfc02d000..44` including termination constants `0x0e0c350b` / `0x0f0d170a`, waits `100` OS ticks (`FUN_637a1654(100,0)`), writes `0xfc02d00c = 0x11`, `0xfc02d010 = 1`. `SUB_637a2598` enables `0xfc0a0200 = 0x10`, `0xfc0a7000 = 1`, `0xfc0a7004 = 1`; `0x63d272d4` enables `0xfc021008 = 1` and `0xfc098800 = 2, 1`.

### 2.6 ComboPHY, AFE, MPHY & SLVS-EC RX

- **ComboPHY & AFE (`0x637a76b8 -> 0x63d2a15e -> 0x637a74e0(100) -> 0x63d2a04a -> 0x637ae818`):** Tears down any prior ComboPHY state (`0x637a76b8`), pulses `0xf292a010 = 0` (3x), releases SoC resets/clocks on `0xf29000xx`/`0xf2a000xx`/`0xf2a300xx`, sets `0xf292a044 = 4`, `0xf292a074 = 0 -> 0x100`, waits `100 us`, configures AFE (`0xf2931104=0x0f -> 1100=3 -> 112c=0 -> 1130=0x10000 -> 1104=0`), and toggles `0xfc02d00c/10` (`0x13/0 -> 1 us -> 0x11/1`).
- **MPHY lane groups (`0x63d2a240`, `0x63d2a29a`, `0x63d2a274`, `0x63d2a2b8`):**
  - `0xfc02a008` enables `|= 0x100` then `|= 0x1000`.
  - **`0xfc02a040` is a global control register** (`0x63d2a29a` clears bit 0 when set and loops `400` times; `0x63d2b6ee` sets bit 0 during stream stop/reset).
  - **`0xfc02a050` is read-only status** (`0` code references in `av-cam.bin`, reflects `0x0f` when group 1 lanes are enabled).
  - Group 0 uses `0xfc02a044` (mode nibble `[3:0]=3`, `[11:8]=0`), `0xfc02a048` (reset bit 0), `0xfc02a04c` (lane enable `0x0f`); Group 1 uses `0xfc02a054`, `0xfc02a058`, `0xfc02a05c`. `0x63d2a274` waits `0xc80` loop iterations after `0xfc02a048/58 |= 1` before setting lanes.
- **SLVS-EC RX (`0x637aeae0`, `0x637aebd0`):** Programs common protocol defaults (`0xfc0f0008..c8`), stops both ports, relocks MPHY lanes, configures active ports (`0xfc0f00c4=3`, `0xfc0f01c4=2`, `0x0f` on `+0x74`), releases `0xfc0f0000` in four stages (`0x01000000 -> 0x01030000 -> 0x0103ff00 -> 0x0103ffff`), and sets `0xfc0f0050 = 1`, `0xfc0f0150 = 1`. Port 0 lane lock (`OCMA_LOCK`) is at `0xfc0f0080[3:0]`. The older traces labeled `0xfc0f00b0` as lock. That word is `OERR_VAL`.

### 2.7 `DrvSGC0` (`0xfc0a11xx`) & `SyncSeq` (`0xfc0800xx..114`) Bit-Field Map

Decoded directly from `0x63d267a4`, `0x63d26a42`, `0x63d26acc`, `0x637a4278`, `0x6379cf04`, `0x6379cedc`, `0x637a4324`, `0x637a3858`, `0x635c8628`, and `0x63d25de4`:

| MMIO | Field / Bitmask | Mode-1 Value | Decoded Meaning |
| --- | --- | --- | --- |
| `0xfc0a1100[0]` | Block enable | `1` | Local `DrvSGC0` enable (`0x63d267a4`, after clearing `0xfc021024[6]` and setting `0xfc0a0000[8]`). |
| `0xfc0a1140[2:0]` / `[18:16]` | VD / HD output selectors | `0x00040007` | Low `[2:0]`: `7` when VD width > 0 (`6` when 0). High `[18:16]`: `4`. |
| `0xfc0a114c[13:0]` | VD pulse width | `4` | Set directly by `0x63d26a42(..., v_pulse=4)`. |
| `0xfc0a1150[13:0]` / `[29:16]` | HD start / end edges | `0x00250005` | `[13:0] = SensHDTim + 2 = 5`; `[29:16] = 5 + hd_width(32) = 37 (0x25)`. |
| `0xfc0a110c`, `1194[16]`, `1198[16]` | Output config commit | `1`, `0x10000`, `0x10000` | Written at end of `0x63d26a42` after edge positions. |
| `0xfc0a1120[13:0]` / `[29:16]` | `(H - 1)` / `(V - 1)` | `0x026a0793` | Zero-based H (`1939`) and V (`618`) terminal counts = `1940 x 619`. Idle = `0x03470595` (`1430 x 840`). |
| `0xfc0a1124` | `V - 101` | `0x00000206` | `619 - 0x65 = 518 (0x206)`. |
| `0xfc0a11a8[0]` / `[29:16]` | NLR enable / V_alt | `0x026b0001` | Bit 0 enables fractional-line NLR; `[29:16] = nlr_delta(1) + V - 1 = 619 (0x26b)`. |
| `0xfc0a11ac[23:16]` / `[7:0]` | NLR numerator / denom | `0x00110061` | `(619 + 17/97) * 1940 = 1,201,200` (`0x125430`) timing clocks/frame. At 72 MHz this is `60000/1001` Hz (about 59.94 Hz). |
| `0xfc0a112c[0]` | `rpt` (repeat) | `1` (LV) / `0` (Still) | Repeat mode flag in `0x637a4278` (LV Mode-1 sets `1`, factory still sets `0`). |
| `0xfc0a1130[16]`, `1108[0]`, `1110[0]` | Start trigger selector | `1110[0]=1`, others `0` | Mode 0 sets internal trigger `1108[0]` and leaves `1130[16]` alone. Mode 1 clears both trigger-select bits (primary sync). Mode 2 clears `1108[0]` and sets `1130[16]` (alternate sync). All three assert `1110[0]`. Original ZV-E10 Thumb code replayed in 63, 73 and 73 instructions. |
| `0xfc0a1110[16]` | HW active status (RO) | `1` (`0x00010001`) | Read by `0x637a3f60`; rises once SGC0 counters actually run. |
| `0xfc0a113c[0]` / `119c[16]` | VD0 mask / sync opt | `0` / `0` | Cleared pre-start by `0x63d736ec -> 0x6379cf04` (`113c[0]`) and `0x63d736e6 -> 0x6379cedc` (`119c[16]`). |
| `0xfc0a1114->1118`, `111c->1128` | `HVcnt`, `Fcnt` latches | `0x3fff3fff` (stalled) | Diagnostic `0x637a4324`: `0x63d26a24` latches HV to `1118`; `0x63d269fa` pulses `111c[0]` and reads frame low byte `1128[7:0]`. |
| `0xfc080028` / `0xfc0800f4` | `SyncSeq` period cap / trigger delay | `0x00fffffc` / `0x00012ac8` | `0x635c8628`: `1201200 - 72 * 15621 = 76,488 = 0x12ac8` ticks, about `1.062 ms` at 72 MHz (preview), or `0` (one-shot still). |
| `0xfc080030` | Live frame interval (RO) | `0x0012542b..2e` | First reads `0x00fffffc` on reload, then latched 72 MHz frame ticks (~`0x125430`). Stalled runs stay at cold `0x00ee466c`. |
| `0xfc080038` | Separate SyncSeq setup word | `0` in sampled ZV-E10 stock | E0757 reports `0x00125430` in the a6400/a6400A replay. The ZV-E10 replay with E0757's Mode-1 fixture wrote `0`, matching `stock-reg-diff-03/04` and `cold-warm-exp-01`. Use `+0x030` for the observed interval. |
| `0xfc080014`, `0xfc080104..114` | Soft pulse & IRQs | `1->0` / `114=1` | `0x63d25de4` pulses `0x80014=1`, `0x80028=0x40`, `0x80014=0`; `0x6379cf40` resets `SGC0` after. `0x80104/110` W1C, `0x80108/114` mask. |

### 2.8 CamCore `SGC1` (`0xf3120000..26c`, `0xf3000038`)

This is the ISP/CamCore timing block. E0757's `Leo` CRG `0xfc021024[7]` reset and `DfeTop` bit 9 refer to the DFE's SGC1 instance in the `0xfc0a` window.

`FUN_637787f0`, `FUN_637769e0`, and `FUN_63778410` (`dfeSgc1.cpp`):
- Init sets `0xf3120234 = 0x30005`, `0xf3120238 = 3`, `0xf3120110 = 0x0f`, `0xf3120100 = 2`, `0xf3120074 = 0xff000300`, `0xf3120120 = 0x1f`, and inactive `0x3ffe3ffe` delays on `0xf3120248/4c`.
- Mode-1 uses `case 1` (external/slave sync route matching `warm_act`): `0xf3120038 = 0x101`, `0xf3000038 = 0x10101` (bit 0 = 1!), `0xf3120210 = 0x101`, `0xf3120220 = 0x026a0793` (`((V-1)<<16)|(H-1)`), `0xf3120224 = 0x206` (`V-1-100`), `0xf3120264 = 0x026b0001`, `0xf312026c = 0x00110061`. *(Note: master `case 4` clears bit 0 on `0xf3120038`, sets `0xf3120210 = 1`, and writes `0xf3120224 = V - 1 = 0x26a`.)*

### 2.9 `DfeTop`, Crossbar, `SIF`, `IFMT`, `RdcW0` & Stock `ISP0/ISP1` RAW DMA

- **`DfeTop` W1S/W1C (`0xfc0a0000/04`, `0xfc0a0200/04`):** Never RMW `0xfc0a0000`; write single-bit masks (`BIT(1)` IFMT, `BIT(4)` SIF, `BIT(5)` SyncSeq, `BIT(6)` PIN, `BIT(7)` RDC, `BIT(8)` SGC0, `BIT(15)` AIF). Mode-1 RAW DMA requires `BIT(7)` (`RDC`) and `BIT(15)` (`AIF`) in addition to `IFMT | SIF`.
- **`SIF0` reset bracket (`0x637a0090`):** Assert `0xfc021024 |= BIT(12)` (`0x0005b783`) -> write `0xfc0a3000 = 1`, `0xfc02101c = 1`, `0xfc0a3214 = 0x00200000` -> clear `BIT(14)` and `BIT(12)` (`0x0005a783`).
- **Crossbar (`0x6379df58`, table `0x63f6760f`):**
  - Native Mode-1 RAW (`res=0x2f`): `0xfc0a0154 = 0x40000000`, `0xfc0a0180 = 0x00010000`, `0xfc0a8700 = 0x00000100`.
  - Mode-1 LiveView preview: `0xfc0a0150 = 0x02000000`, `0xfc0a0178 = 0x00020000`.
- **DFE AIF `RdcW0` (`0xfc0a9200`):** `0xfc0a9200[0]` arms, `0xfc0a9204[31]` was observed busy, and `0xfc0a9210` is the DMA cursor/status address. Geometry uses `0xfc0a9220 = 0x25200000` (destination), `0xfc0a9224 = 0x00000f98` (`1996 * 2`), `0xfc0a9228 = 0x00000028` (line gap), and `0xfc0a922c = 0x00000461` (`1122 - 1`). E0757 also emulates a standalone writer at `0xfc0e1100`. Use `0xfc0a9200` for the ZV-E10 resource `0x2f` route traced here.
- **Stock Factory Still `ISP0/ISP1` (`0xf3002380`, `0xf3102200`):** Writes `0x0b000000`, `0x2f40` (`6048 * 2`), `0`, `0x0fb7` (`4024 - 1`). Monitored on `ISP0` IRQ 37 (`0x63d0fe38`, `0xf3000048`: `0x04000000 -> group 0x16 bit 0x80`, `0x08000000 -> bit 0x20000`) and shared ISP IRQ 36 (`0x637777c0`, `0xf3120048/4c`: tag `0x10000000 -> group 0x16 bit 0x02`), with final DMM publication in `0x63d8fd52`.

### 2.10 Upstream `SYSV` and DFE interrupt routing

E0757 models the primary SYSV vertical edge feeding both SyncSeq and SGC0 in trigger mode 1. SyncSeq latches the interval and schedules the frame-synchronous P2S channel 1 trigger. The IMX284 stream-on write then precedes SLVS-EC lock and Bayer delivery. The model reproduces the cold stall, but the exact SYSV-to-DFE signal route and enabling sequence on ZV-E10 remain an inference. [E0757 §3 and §4](https://github.com/ivica00/bionz-x-research/blob/ce65ae73ad71034b44b0a5358a20e6eab2005c6d/docs/evidence/0757-qemu-dfe-sgc0-syncseq-slvsec-rdcw0-pipeline.md#3-root-cause-analysis-of-cold-bare-metal-drvsgc0--syncseq-stall-offline-vs-inference)

The expanded `cold-warm-exp-01` dump already covers `0xf3400000` (SUGI control bank) and `0xf3402000` (SYSV). The two narrower stock diffs omit these ranges. The expanded snapshots show the following:

| MMIO | Cold stalled | Warm active | Warm idle |
| --- | --- | --- | --- |
| `0xf3400040` / `0xf3400044` | `0` / `0` | `0x15` / `0x15` | `0x15` / `0x15` |
| `0xf3402010` / `0xf3402020` | `0` / `1` | `0` / `1` | `0` / `1` |
| `0xf3402028` | `0x00070007` | `0x00070000` | `0x00070000` |
| `0xf3402100` | `0` | `0x20` | `0x20` |
| `0xf3402124` / `0xf3402128` | `0` / `0` | `0x26` / `0x26` | `0x26` / `0x26` |
| `0xfc080030` | `0x00ee466c` | `0x0012542c` | `0x0012542c` |
| `0xfc0a0108` | `0` | `0` | `0` |

These snapshots identify differences in routing or initialization state. The captured SYSV H/V words `+0x014/+0x018` are `0x0d68/0x0d67` in all three states, distinct from SGC0 Mode-1 geometry. With SGC0 running, active stock reads zero for both `0xfc0a0108[0]` and core bit 24 in `0xfc0a0000`. E0757's proposed bridge prerequisites therefore need body-specific evidence before they can be treated as required for SGC0 start.

**ZV-E10 firmware writer.** The selector table in `0x63dbba9c` routes selector 0 through `0x63dbbb40` to `0x63dbb352`, which forms `0xf3400000 + 0x2100`. The leaf at `0x63a23b14` writes the word and reads it back. For this selector, `av-cam.bin` packs the first input word's bits `[3:0]` into register bits `[3:0]`, the second input word's bits `[1:0]` into `[5:4]`, and the first input word's bit 4 into bit 16. Original Thumb code in Unicorn produced `0x0/0x10/0x20/0x30` as the second input changed from 0 through 3. This establishes the two-bit field encoding, while the physical meanings of the four values still need evidence. The direct literal at `0x63a24ad8` is a separate diagnostic read. `0xf3402124/2128` also have direct write leaves at `0x63aa0868/0874`, with a path at `0x63aaea04` that sends `0x26` to both.

**Stock preview startup (`stock-sysv-ee-01`).** A read-only register sampler ran before the stock preview command. Times use the sampler's 2 MHz timebase and are relative to its first poll.

| Time | Observation |
| --- | --- |
| `12.432 ms` | SYSV counter words `0xf3402094/2098` had already changed. `0xf3402020` was `1` from the first poll. |
| `806.249 ms` | SyncSeq pre-arm `0xfc08010c` changed `3 -> 2`. |
| `832.976 ms` | SYSV `0xf3402010` changed `2 -> 0`. |
| `866.684 ms` | First sampled SGC0 active (`0xfc0a1110 = 0x00010001`), SyncSeq delay `0x12ac8` and period cap readback `0x00fffffc` at `+0x030`. |
| `887.087 ms` | First sampled live interval `0x0012542e` and SLVS-EC lock `0xfc0f00b0[0] = 1`. |
| `894.049 ms` | First sampled P2S `run_mode = 0`. The poll did not resolve the specific stream-on burst or its acknowledgement relative to lock. |
| `900.793 ms` | SUGI `0xf3400040/44` changed to `0x15` and `DfeTop` added IFMT/SIF (`0x1e0 -> 0x1f2`). |
| `2660.526 ms` | `0xf3402124/2128` changed `0 -> 0x26`. |

`0xf3402100` read zero throughout all 595 polls, including while SGC0 was active and SLVS-EC locked. The trace rules out a sustained `[5:4] = 2` prerequisite for this stock start. It could miss a transient between polls, which were typically about 10 ms apart. This stock run already had advancing SYSV counters before preview. The outstanding comparison is a time series of those counters and the primary sync route during the **standalone** cold stall. Raw trace and command log are under `.local/out/stock-sysv-ee-01/`.

**SYSV phase follow-up.** Decoding the original `stock-sysv-ee-01/stock-trace.bin`
adds two observations omitted from the summary. At `0xf3402028`, bits [2:0]
already alternate between sampled values 0, 2, 5, 6, and 7 before SGC0
activation and continue changing afterwards. The upper sampled bits remain
`0x00070000`. The V counter at `0xf3402098` advanced 350 times in the six-second
trace. Also, `0xf34021dc[28]` cleared by the second poll (12.432 ms), about
854 ms before SGC0 was first sampled active. The cold snapshot captured
`0x00070007` and `0x10000002` at these two addresses, respectively. Stock also
exhibited both values. A single cold snapshot cannot tell whether phase
continues to change during the stall.

Original ZV-E10 code confirms that these phase bits participate in firmware
timing decisions. `0x63dbbd8c` reads V, H, V, retries H if V changed, and
copies `0xf3402028[0]`, `[1]`, and `[2]` into separate bytes. In another
consumer, `0x63778304` inverts phase bit 0 into bit 16 of `0xf3000038`,
`0xf3100038`, and `0xf3120038`. Bounded Unicorn 2.1.4 runs of the original
instructions checked all eight phase combinations for both routines.
This proves a SYSV phase dependency in ISP firmware. The hardware path
from SYSV to the DFE's primary sync input remains unverified.

The native SYSV setup path at `0x63c5ce82` calls `0x63c5cb5a` at
`0x63c5ceaa`. The latter selects the `0xf3402010` mode, calls the
one-time clock initializer at `0x63a275f0`, then writes the configuration
at `0xf34021d4` and writes 1 to `0xf3402020`. A replay of selectors 0
through 10 with the clock initializer's guard already set confirmed that
selectors 0, 1, 2, 4, and 5 write mode 0, selector 3 writes mode 2, and
selectors 6 through 10 write mode 1. All write 0 to `0xf34021d4` and 1 to
`0xf3402020`. The first-time path reaches `0x63a27288`, which programs the
`0xf2a11000` and `0xf2a12000` clock units and polls their handshake
registers. Those clock unit words and the steady SYSV mode/output values
are identical in the three expanded cold/warm snapshots. Stock phase still
moves after mode 2 becomes 0, so a nonzero mode is not a hardware-running
predicate. QEMU's cold model starts its timer on several nonzero writes
as an emulation policy. [a6400 clock-bank analysis](https://github.com/ivica00/bionz-x-research/blob/21ac1d48/docs/evidence/1835-avcam-1a-f2a-clock-group-units-and-banks.md)

The Mode-1 standalone run `cold-warm-exp-35` already had the native preview
delay `0xfc0800f4 = 0x12ac8` before the P2S wait and still timed out.
The distinguishing measurement is the behavior of `0xf3402094/2098` and
`0xf3402028[2:0]` while `0xfc080030` stays at `0x00ee466c` and
`0xfc0a1110[16]` stays clear. Advancing counters and changing phase would
place the missing condition between SYSV and the DFE's primary sync
consumer. Frozen counters and phase would place the first observed failure
at SYSV timing generation.

E0757 maps SYSV engine-frame IRQ 98 separately from DFE main/error IRQs 136/135. Its DFE model uses a VIC vector read/ack at `0xfc01ff00`. The ZV-E10 firmware mapping lists VIC channels `17/18/23/24/26` with programmed vectors `0x0e/0x00/0x0a/0x0b/0x09`. The QEMU fixture programs its own vectors. Factory RAW completion follows the separately observed ISP IRQ 36/37 route. [ZV-E10 IRQ definitions](../../research/device/zve10_ram_boot/cxd90057_hw.h)

---

### 2.11 Standalone timing trace with SYSV running

The ZV-E10 Mode-1 Senser probe sampled SYSV phase and counters alongside
the DFE state before start and during the 100 ms frame-synchronous P2S wait.
The probe started with SGC0 inactive and did not start stock preview.
SyncSeq's entry interval was `0x00fc0590` on these runs, distinct from the
older clean-cold baseline of `0x00ee466c`.

| Receipt | Controlled change | Observed result |
| --- | --- | --- |
| `sysv-mode1-live-01` | Primary-sync SGC0 start with SYSV in mode 2 | SYSV phase changed and V advanced from `0x14b4` to `0x14b8`. SyncSeq stayed at `0x00fc0590`, pre-arm stayed at 2, SGC0 stayed at `0x00000001`, and P2S timed out. |
| `sysv-mode1-live-02` | Switch SYSV from 2 to 0 after pre-arm and 30 ms before the SGC0 request | SYSV phase and counters kept advancing. SyncSeq, SGC0 and P2S showed the same failure. SYSV mode 2 was restored and read back. |
| `sysv-mode1-live-03` | Use the original SGC0 internal trigger selector with SYSV in mode 2 | SGC0 reached `0x00010001` on the first sampled poll and SLVS-EC port 0 lock appeared. SyncSeq stayed at `0x00fc0590` and P2S timed out. RdcW0 reported busy with the cursor still at `0x25200000` and error `0x00010000`. The runner skipped readback because the writer was still busy after stop. |

For this standalone state, SYSV counter generation was functioning while
the primary-sync start failed. The internal trigger establishes that SGC0
can run in the same setup. The behavior isolates the failure to delivery
or qualification of external timing at SyncSeq and SGC0. The SYSV mode
transition alone is insufficient, and the internal trigger is insufficient
for frame capture. The exact physical select or gate remains open.

Full logs are under `.local/out/sysv-mode1-live-01` through
`.local/out/sysv-mode1-live-03`. The three probes returned through cleanup,
the temporary executable was removed, and Windows enumerated the camera
again in USB Mass Storage.

### 2.12 SYSV event timing and shared display state

In `sysv-route-stock-01`, firmware changed the SYSV mode from 2 to 0 and
`0xf340203c` from `0x6978` to `0xb4c6` in the 848.828 ms sample.
SGC0 was first sampled active at 882.385 ms. ZV-E10 `SystemDelay.cpp`
code calls `0x63d9165a` to multiply the selected delay by 54, then writes
it to `0xf340203c` at `0x639594de`. The two stock values encode 500 and
857. The paired EVSEL timestamp difference between sources 30 and 29
changed from 1,000 ticks to 1,714 ticks across those values. Samples
that straddle separate source updates show the frame-wrapped difference.

During `sysv-route-events-02`, EVSEL sources 29 and 30 continued to record
events in slots 6 and 5 while SyncSeq stayed frozen. SyncSeq auxiliary
enable bit 0 remained set. The two direct delay trials each read back
`0xb4c6` before SGC0 start, then saw it revert to `0x6978` within two
wait samples (about 19 ms). Both stalled. These trials do not establish
the effect of a sustained 857 delay or identify the writer that restored
500.

The owner observed the rear LCD scrolling during this series. SYSV is
shared video timing, so changes to its mode or delay may affect display.
The logs do not identify the operation responsible for the scrolling.
One diagnostic runner exited before its hardware cleanup because its
scratch mapping omitted the final ISP bank. A corrected run completed
cleanup. The mode and delay trials report restoration readback, and
Windows subsequently detected the ZV-E10 in MSC. USB enumeration did
not verify normal LCD scanout. Live tests were stopped.

### 2.13 Standalone sensor commit and Bayer DMA readiness

In `bayer-internal-commit-01`, the probe armed the Mode-1 RdcW0
destination, started SGC0 using its internal trigger, then sent the
original IMX284 stream-commit register list through the P2S software
trigger. It used the existing packet builder and did not change SYSV
mode or phase delay. SGC0 reported active, SLVS-EC port 0 reported lock,
and the P2S counters reached seven completions and zero timeouts.
SyncSeq's external interval remained unchanged.

RdcW0 reported busy with status `0x80000000`, cursor `0x25200000`
and error word `0x00010000` for all five polls. The cursor never advanced
and the writer remained busy after its stop request, so the probe
skipped readback. The run verifies sensor-command completion and
receiver lock. Packet payload delivery and Bayer DMA remain unverified.

### 2.14 Fresh stock Bayer frame on ZV-E10

`factory-bayer-fresh-08` verified healthy stock preview timing before
issuing one factory still command. The command returned to idle and the
retained DMM descriptor changed from unready to handle `3443`, with base
`0x0b000000`, extent `0x03000000`, and geometry `6048 × 4024`. The
same published handle and descriptor were read back after transfer.
The exact image span was 48,674,304 bytes of little-endian Bayer16.
The host SHA-256 was
`ee1501d48e2e75f7a92402abe874ec67665b7aa7eae1ea06590c41542ced743f`.
The derived luminance preview shows recognizable scene structure.
Stock preview stopped successfully, temporary files were removed, and
the camera returned to Mass Storage. This result uses Sony's still
pipeline. The standalone RdcW0 result is unchanged.

### 2.15 Primary start request and late DFE port test

Rizin `pdg` and Thumb disassembly show that the stock stop at `0x63d26836`
clears the SGC0 request through `0x637a3f50`. The latter writes bit 0 of
`0xfc0a1110` with `BFI`. The neighboring getter at `0x637a3f60` reads bit 16
as active status. The standalone probe cleared an inherited inactive
request using that same field update and confirmed a fresh `0 -> 1`
request. SGC0 stayed inactive and the seventh P2S transfer timed out.

The fresh stock preview trace `stock-frame-sync-compare-02` recorded this
order on the camera after a power cycle:

| Time | Stock observation |
| --- | --- |
| 378.094 ms | Port 0 `OCMA_LOCK[3:0]` reached `0xf`. |
| 792.554 ms | SyncSeq auxiliary bit 0 became enabled and the status at `0xfc08010c` changed from 3 to 2. |
| 824.312 ms | SYSV mode became 0 and its phase delay changed from 500 to 857. |
| 853.125–872.130 ms | SGC0 became active and SyncSeq first reloaded, then latched the frame interval. |
| 882.617 ms | The DFE port at `0xfc0a7000` and IFMT/SIF core gates became enabled. The sampled `0xfc0a7004` stayed zero. |
| 919.716 ms | First sampled change to the ISP0 and CamCore SGC1 sync-route words. |

`0x637a2598` reaches the port control and start writes through
`0x63d25014` and `0x63d24fc2`. `0x637a2608` confirms the object points to
`0xfc0a7000` for port 0. In `bayer-frame-sync-late-port-01`, standalone
withheld both writes until the initial timing wait. Both words read zero
through that wait. SYSV was in mode 0 and its vertical counter advanced
six counts. SyncSeq's main control, arbitration control, mask and pre-arm
status matched the sampled stock values. The interval stayed frozen and
SGC0 stayed inactive. P2S timed out before DMA was armed and DMM
acknowledged buffer release.

The SYSV phase delay stayed at 500 throughout that standalone wait.
Native `SystemDelay.cpp` routine `0x6395941c` selects it from controller
state, applies bounds, then calls the writer at `0x639594de`. Register
`0xf340203c` holds the selected delay times 54. SYSV sampling in these
tests was read-only. The effect of a sustained stock phase delay in
standalone operation remains unverified.

The separate `full-phase-delay` experiment temporarily wrote the stock
delay encoding (`857 × 54`) in SYSV mode 0 while the SGC0 request and the
frame-triggered sensor commit were pending. The camera read back 857
immediately after the write, then reverted to 500. In
`bayer-frame-sync-phase-01` this was detected 5.748 ms into the wait. In
`bayer-frame-sync-phase-02` the write was aligned just after a SYSV vertical
counter step, and the register reverted 148 µs into the wait within the
same counter count. Both runs verified the original register value and
released the DMM buffer before arming DMA. Neither run held 857 through
the frame-synchronous wait.

Thumb disassembly identifies a firmware-owned delay value at `0x645d1888`.
The calculation in `0x6395941c` stores it before programming SYSV, the
getter at `0x63959404` reads it, and the separate path at `0x63959382`
reapplies it through the same scale and MMIO writer. This identifies a
native reapplication path. The live traces did not identify which writer
returned the hardware register to 500.

In `bayer-frame-sync-phase-cache-01`, the hardware value returned to 500
149 µs into the wait while the firmware cache still read 857. Both were
verified at their original values after cleanup. In
`bayer-frame-sync-phase-edge-01`, a write 500 µs after the vertical step
held for 16.181 ms into the wait and crossed the next counter step. SGC0
remained inactive and P2S had no completion before the register reverted.

### 2.16 Internal SGC0 timing and first formatter event

`bayer-internal-sgc-clock-01` verified advancing SGC0 horizontal, vertical
and frame counts with the internal trigger. All seven P2S transfers
completed and the SLVS-EC lanes locked. The receive formatter showed no
frame-count change in the sampled interval, and RdcW0 stalled at its
initial address.

Rizin `pdg` and Thumb disassembly trace the native P2S software run to
`0x637a8ccc`, which writes mode 2 then pulses its trigger with three
consecutive `1, 0, 1` stores. The updated runner uses that sequence and
launches the final packet after the first internal SGC0 frame-count
step plus the calculated SyncSeq delay. In
`bayer-internal-frame-commit-01`, the receive formatter counted one
frame before the DMA writer was armed. Its count then stopped advancing.
In `bayer-internal-frame-first-dma-01`, arming RdcW0 before starting the
formatter again produced one count and brief receive-active status.
RdcW0 became busy, transferred zero observed bytes, and its buffer was
retained because the writer did not become idle. The counter increment
therefore does not establish that the formatter received a valid image.

Moving SIF0 initialization ahead of the sensor commit exposed a brief
receive latch value of `0x00810000` without DMA in
`bayer-internal-early-sif-01`. Arming before the first formatter start
then showed `0x01860000` and a stalled writer in
`bayer-early-sif-first-dma-01`. `bayer-native-w0-01` preserved all but bits
`[1:0]` at `0xfc0a8014`, as the native setter at `0x63d2540c` does, and
used the native RAW event mask writes. It observed `0x02240000` while
receive was active. RdcW0 again became busy and transferred zero bytes.
The three captured latch values have a nonzero upper count and a zero
lower count. The native diagnostic at `0x637a0f2e` reads this latch twice
through `0x63d24572` and labels the words `HVcnt`. A single live sample
cannot establish whether the lower count stays zero across a line.

### 2.17 Native Mode-1 receive setup and output ownership

Replaying `av-cam.bin` resolves sensor mode `0x01` to drive mode `0x15`
and default DFE resource `0x37`. The native acquire for that resource
enables `Ofmt0` via DFE bridge bit 0 and enables the memory-wrapper output
at `0xfc0a7000`. Rizin decompilation of `0x637a24d4` traces bit 4 and the
port enable to `Ofmt_Mwrap0` acquiring a MIPI transmitter. Forced RAW
resource `0x2f` omits those writes and starts RdcW0 before the link and
receive formatters. The RAW geometry pointer remains null in the
unmodified native profile, so the forced-resource replay does not
produce pixels or establish a valid RAW descriptor.

The native Mode-1 parameter path produces the saved preview formatter
registers except for the two link-window words at `0xfc0a1358/135c`.
The replay applies inactive marks there. The live preview values appear
together in two ROM scripts. The header's zero at `0xfc0a13d0` is replaced
by `0x672` in bits `[28:16]` by `0x637a0478` during parameter setup. That
write also occurs for the forced RAW resource. The replay is saved in
`.local/out/bayer-ifmt-mode1-native-replay.json`.

The standalone runner omits the `Ofmt0` and `Ofmt_Mwrap0` output starts. Its paired
`ifmt-compare` probe uses the same native receive latch sequence during
stock preview and standalone startup. It samples horizontal and vertical
counts during the receive-active interval and does not arm DMA.
The first paired attempt started and stopped stock preview successfully.
Its standalone half stopped before the sensor commit because SGC0 did
not become active. A separate standalone run on that same boot reached
the receive formatter with the output gates reading zero.

| Run | Active samples | Samples with nonzero H | Max H | Max V | Receive count delta |
| --- | ---: | ---: | ---: | ---: | ---: |
| Stock preview, `bayer-ifmt-paired-hv-01` | 1,153 | 1,150 | 649 | 810 | 4 |
| Standalone, `bayer-ifmt-standalone-hv-01` | 348 | 346 | 643 | 810 | 1 |

Both traces used a 120 ms window and left RdcW0 unarmed. They establish
that both horizontal and vertical receive timing move in standalone
operation. They do not verify pixel data at the writer. The first
`bayer-raw-route-no-preview-01` trial armed RdcW0 with the output gates
still clear. The receive counter advanced once, RdcW0 reported busy, and
its cursor stayed at the destination. The runner retained the DMM
buffer because it could not verify writer idle after stop.

Before the power cycle, one stock start returned `0x00` and the kernel
reported an exception at `0x63925d0c`. The instruction deliberately
writes to address zero on the stock sensor-refresh failure branch. The
branch checks a count greater than 10 and logs a forced exception. The
trace after the power cycle recorded normal stock start and stop.

### 2.18 Link formatter flag and writer stall

The native link-formatter diagnostic at `0x637a0588` calls the low bit of
`0xfc0a13dc` `bof`. The native acquire at `0x63d23e0e` clears it through
`0x637a04a8`. The standalone runner now uses the same clear during
acquisition. The flag's hardware meaning remains unverified.

In `bayer-ifmt-link-bof-01`, both halves of the 120 ms comparison reached
receive timing with link `dpath=3`. Stock preview advanced four receive
frames and held `bof=0`. Standalone advanced one receive frame, and `bof`
rose from zero to one with RdcW0 unarmed. The sampled SLVS header status
and error counters matched between the two runs. Standalone teardown
reported idle.

In `bayer-w0-bof-timing-01`, the first observed receive-active sample was
9,947 µs after arm. RdcW0 was first observed busy at 10,057 µs and `bof`
first read as one at 10,067 µs. The native AIF channel-0 top `Err` and
`Dly` bits stayed clear. The hardware cursor never advanced past the
destination base. Teardown kept the DMM allocation reserved because the
writer still reported busy, and no RAW frame was saved.

The native DRAM ticket handler at `0x6379c1e4` dispatches state transitions.
The transition at `0x6379fef0` writes four DFE DRAM settings. The paired
formatter probe samples those four settings around receive activity with
RdcW0 unarmed. The Mwrap diagnostic `0x637a2448` also prints two 25-bit
`tcnt` values read from the Mwrap block at offsets `0x44` and `0x54`.
Their units and relation to pixel payload remain unverified.

The archived idle, active stock preview, and standalone register snapshots
all read zero at the four sampled DRAM ticket registers. The live paired
run `bayer-ifmt-dram-ticket-01` also read zero before, during and after
receive in both halves. Stock preview advanced four receive frames, had
`bof=0:0:0`, and showed changes in bits 18:0 of Mwrap `tcnt0`. The
standalone half advanced one receive frame, had `bof=0:1:1`, and showed
no changes in either Mwrap field with Mwrap disabled. Both halves sampled
SIF `0x776` at first active receive, so that value by itself does not
identify the standalone stall. The standalone probe again cleaned up idle.

`bayer-ifmt-frame-start-01` started the formatters at a change of the
SGC0 frame count. Its latched vertical count was 567. In
`bayer-ifmt-vertical-wrap-01`, waiting for the first decrease in the
vertical count yielded a start sample at vertical count 425. Both runs
advanced one receive frame and reproduced `bof=0:1:1`. Neither trial
verified startup at vertical count zero. The updated `ifmt-frame` probe
waits for an explicit SGC0 vertical count of zero or one before issuing
the formatter start requests.

`bayer-ifmt-vertical-start-03` successfully started at SGC0 vertical
count zero. It still advanced only one receive frame and reproduced
`bof=0:1:1`. The run exited with the writer idle. Starting the formatters
at this phase alone was insufficient to clear the standalone divergence.

### 2.19 Stock RAW handoff and PhotonBin replay

Rizin disassembly and decompilation locate ZV-E10
`ImageBuilder::MakeRawInfoArea` at `libObj.so + 0xD86A48`. The routine
looks up `RawMmapInfo` record `0x10` and puts the metadata pointer and
size at output `+0xD0/+0xD4`. It looks up record `2` for the RAW image.
In the contiguous branch it stores the virtual address and byte count
at `+0x110/+0x114`. In the extent branch it stores a null virtual
address and copies the extent pointer and count into `+0x118/+0x11C`.
Unicorn replay of the ZV-E10 function reproduced both layouts using
fixture records and mocked logging, record lookup, and extent ownership.
On the camera, `/proc/152/maps` showed `im.elf` mapping executable
`/usr/lib/libObj.so` at `0x063D1000` on the observed boot. The camera's
library SHA-256 matched the analyzed image. This places the routine at
`0x07157A48` for that mapping.

The compiled upstream PhotonBin box kernel processed the verified
`factory-bayer-fresh-08` stock `6048 × 4024` frame through the contiguous
fixture. It produced `3008 × 2008` little-endian Bayer16, and all
6,040,064 samples matched an independent NumPy implementation. The
12,080,128-byte payload and replay are in
`.local/out/photonbin-zve10-stock-01`. The test covered the stock buffer
handoff and offline pixel transform. Camera-side hook execution and
ARW serialization remain unverified. The standalone RdcW0 stall is open.

### 2.20 IIF0 startup comparison on ZV-E10

The a6400 IIF methods in upstream [E5002](https://github.com/ivica00/bionz-x-research/blob/5fcef14f/docs/evidence/5002-avcam-s2c-iif-arc-and-camcore-subblock-contracts.md)
match the ZV-E10 Thumb methods below. The instruction fingerprints allowed
for relocated branches and PC-relative loads. Rizin confirmed the calls
and the register-writing leaves on the ZV-E10 image.

| Method | a6400 2.00 | ZV-E10 | Relevant behavior |
| --- | --- | --- | --- |
| Start and enable | `0x6375a090` | `0x637767c0` | Programs IIF base `+0x000/+0x008`, conditionally enables SGC1 at `+0x200`, and enables SGC2 and SGC3 at `+0x300/+0x400`. |
| Configure stop | `0x6375a11c` | `0x6377684c` | Checks the started flag and handles separate SGC timing request words. |
| Reset | `0x6375a1cc` | `0x637768fc` | Clears the SGC enables and waits through the SGC3 busy-poll method. |
| Bind and configure | `0x6375a2b0` | `0x637769e0` | Binds the register base and configures geometry, stride, and SGC1 parameters. |

`bayer-ifmt-iif-compare-01` sampled 15 IIF0 words before and during
receive activity. Stock preview had SGC2 and SGC3 enabled and the two
timing request words `+0x310/+0x410` read zero. Standalone left the
enables zero. The other 13 words matched at the sampled points, including
SGC1 enable, `+0x210` timing request/status, and `+0x234/+0x238` parameters.
Stock advanced four receive frames and held `bof=0`. Standalone advanced
one and latched `bof=1` with DMA unarmed.

The opt-in `ifmt-iif` test at `bayer-ifmt-iif-enable-01` started from
disabled SGC2/SGC3 with zero request/status words. It used the two native
enable writes from `0x63d0f33c` and `0x63d0f442`, matched all 15 stock
IIF0 samples during receive, and cleared the enables on exit. Receive
still advanced once and latched `bof=1`. The runner reported idle with
RdcW0 unarmed. The two IIF enables alone do not clear the divergence.

### 2.21 Live-view TCP debugger

`research/device/zve10_ram_boot/zve10_live_debugger.py` builds and stages
the listener in `/tmp_bt/zdt` over Senser. Supply the PC's IPv4 address
on the camera-facing network to `stage`. Then disconnect USB and let
Sony's Wi-Fi connect in live view. The listener accepts that peer on
TCP port 4642 and is cleared by a power cycle.

- `ping CAMERA` verifies the wire protocol.
- `read CAMERA ADDRESS` reads one documented passive register.
- `snapshot CAMERA` captures receive/link activity, `bof`, Mwrap
  counters, output gates and RdcW0 state on the camera's timer.
- `isp-route-trace CAMERA` waits up to 48 seconds for ISP0 or ISP1 W0
  and samples DFE, IIF, MIF and DMA registers before, during and after.
  FOPD writer state is recorded alongside the ISP state. Preview can
  run those FOPD writers without a still exposure.
- `gate-test CAMERA mwrap0` and `gate-test CAMERA ofmt0` compare a
  baseline, a 70 ms gate interruption, and recovery. Each uses the
  DFE bridge command aliases and changes only the selected bit. The
  test requires a running stock baseline with an active Mwrap counter,
  clear `bof` and an idle RdcW0. A child process restores the bit if the
  sampler stalls past 150 ms. Gate restoration and observed preview
  recovery are reported separately.

In `gate-test-mwrap0-01`, stock live view started with both gates set
(`0x11`), moving Mwrap `tcnt0`, active receive and link, and `bof=0`.
Clearing only bridge bit 4 gave `0x01` at the first intervention sample.
Mwrap0's local enable still read one, but `tcnt0` stopped moving and
`bof` latched while receive/link activity still appeared and RdcW0
remained idle. Bridge state changed again to `0x00` during the next
43 ms. After the restore write the gate read set, and the bridge word
eventually read `0x11`. The recovery window still had zero receive/link
activity and a stopped Mwrap counter. TCP became unreachable afterward.
This reproduces the flag and counter symptoms by removing a known-working
output from stock preview. It establishes a backpressure candidate for
standalone and leaves the RdcW0 routing and DMA setup unverified.

### 2.22 ISP0 AIF3 as the alternate RAW writer

The native AIF table `0x63e89724` resolves channel 3 to ISP0 W0 at
`0xf3002380`. The ZV-E10 leaf `0x639e2060` writes the supplied byte count
to `+0x24` and the address to `+0x20` for normal linear mode. The
mode-3 branch uses `0xff000000` instead. The native arm leaf
`0x639e21e0` sets channel-control bit zero. Channel 3's earlier stock
frame used 12,096 bytes per row, zero gap, and 4,024 rows. The stock
trace saw DFE control change to `0x31fa` and the receive, link and SGC3
blocks start during the mode-`0x37` transition before ISP0 went busy.

The separate MIF setup entry points on the ZV-E10 are `0x637a8678`
(input select), `0x637a86a0` (virtual channel), `0x637a86c8` (mode),
and `0x637a8740` (drive). The input-select and virtual-channel methods
choose between `0xf3122000` and `0xf3123000`. The mode method writes
geometry and options at offsets `0x138/0x144/0x148/0x160`. These
firmware contracts do not identify which stock branch supplies the
first pixels to ISP0 in a shutter exposure.

The November 30 Senser still requests did not reach that branch in
the sampled windows. A retry was rejected and an attempt after a
power cycle was acknowledged but stayed busy. The first normal
live-view TCP attempt caught preview activity on FOPD W0 and W2
before the shutter. The corrected TCP trigger waits specifically for
a busy ISP0 or ISP1 still writer while observing the FOPD registers
passively. This trace is needed before changing the standalone input
route. The archived successful service capture still proves that
ISP0 can write Bayer directly to RAM on this body.

## 3. Stock Linux-to-RTOS Dispatch & Dual `SGC0` Start Paths

Traced across the Linux-to-RTOS OSAL boundary via Rizin `pdg` and Thumb disassembly on `av-cam.bin`:

| Stock Trigger | OSAL / `av-cam.bin` Call Chain | Resulting `SGC0` / `SyncSeq` Behavior |
| --- | --- | --- |
| `scenario.elf CAMERA_SCN_EE_START_STOP b:1 b:0` | Configures display path -> sends `SetEE` type `0`, mode `0x3003` to OSAL `0x00030001` -> `0x63916a74 -> 0x639196b8` queues internal cmd `2` on `0x000302d9` -> worker `0x6391a25c -> 0x63d8d6e2 -> 0x639152d0` -> `SyncTask` HS callback `0x635ce230 -> 0x638d15c4` | **Repeating LiveView start:** `rpt = 1` (`0xfc0a112c = 1`), `0xfc0800f4 = 76,488 (0x12ac8)`, programs Mode-1 H/V counts, asserts `0xfc0a1110[0]`. |
| `adjstctl.elf 0x404 0x4e` | Sends `C_RAWDATA_CAP` (`0x404`/`0x4e`) to OSAL `0x000301d7` -> `0x6391cd28 -> 0x6391c660 -> 0x63af4890` -> mode `0xa00a` -> `0x639152d0` -> lane 2 wait + two lane 0 waits -> still worker `0x638ff67c` -> `0x638ffa54 -> 0x63907474 -> 0x638d146c` | **One-shot still start:** `rpt = 0`, `0xfc0800f4 = 0`. Activates `SGC0` twice (low cycle field `285` then `4,148` ticks; upper field `1,260`), then restores preview timing. |

Note: `DrvSGC0` also exposes a virtual start slot at vtable `+0x08` (`0x63d269f2`) calling `0x637a4278` with selector `1`, `rpt = 0`.

---

## 4. Hardware Bring-Up Milestones & Current Blocker

Detailed chronological logs live in [zve10_ram_boot/SENSOR_PIPELINE.md](../../research/device/zve10_ram_boot/SENSOR_PIPELINE.md) and [BAYER_HANDOFF.md](../../research/device/zve10_ram_boot/BAYER_HANDOFF.md).

| Campaign | Outcome | Key Evidence |
| --- | --- | --- |
| `senser-bayer-test-06..14` | **7/7 SPI + SGC0 + SLVS-EC lock** | With Mode-5 seed + leaked EE preview state (`test-05` partial start), reached `I=7 T=0`, `SGC0..3=0x00010001`, `0xfc0f00ac=2`. Zero pixels (crossbar missing). |
| `senser-bayer-test-20/23-rdcw0` | **Crossbar & `RdcW0` verified** | Against stock preview, adding `0154=0x40000000`, `0180=0x00010000`, `8700=0x100` made `RdcW0` go busy (`0x80000000`, cursor `0x25200000`), though Core 1 ISR overwrote `SGC2`. |
| `senser-bayer-test-33..35` / `cold-warm-exp-05..25` | **Cold Mode-1 & `0x37` strip baseline** | Clean cold reboots reached `DfeTop=0x11`, `CRG2=0x15`, valid `RdcW0` geometry & crossbar, `I=6 T=0`, then stalled at `SGC0=1`, `0xfc080030=0x00ee466c`, SPI #7 timeout. |
| `cold-warm-exp-26..35` | **Behavioral driver refactor & SGC0 isolation** | Left PMU `0xf290e004/008=1` under kernel control, confirmed DFE mailbox `0xff` + `0xfc098808=0x003c0006` + `0xfc098908=0x00020000`, fixed SGC1/MPHY/SIF0/DPHY behavioral drivers (audit items verified), matched **79/80** `SyncSeq`, **63/64** `SGC0`, and **64/64** `DFE PLL/CRG` words vs active stock. Run 34–35 still measured `HVcnt=0x3fff3fff`, `Fcnt=0x7c`, `0xfc0a1110[16]=0`, `0xfc080030=0x00ee466c`, SPI #7 timeout. |
| `sgc0-factory-passive-01` | **Passive stock still capture** | Proved stock starts and restarts `SGC0` with **zero sampled change** in the three PLL lock bits, divider fields, or `0xfc021024` reset. `SGC0` active bit + `SyncSeq` update appeared `~6 ms` after request; `SLVS-EC` lock + `ISP0 AIF3` DMA (`0x0b16b3c0..0x0d8d6480` -> DMM `0x0b000000`) appeared `~20 ms` later. |

### Earliest observed stall and upstream timing candidate

The earliest divergence in the frame-synchronous DFE trace is **a latched `DrvSGC0` start request without active counters, alongside a frozen SyncSeq interval**. The frame-triggered SPI commit waits at this point, before Bayer routing or DMA is armed. Port 0 lane lock can already be present at this stage.
- All 64 sampled DFE PLL/CRG words, SGC0 timing words (`0x026a0793`, `0x0206`, `0x026b0001`, `0x00110061`), and 79/80 `SyncSeq` words match active stock; mailbox reaches `0xff`; PMU `0xf290e004/008 = 1`.
- Yet `0xfc0a1110[16]` stays `0` and `HVcnt`/`Fcnt` never advance (`0x3fff3fff`/`0x7c`).
- The original firmware selects primary sync for Mode-1 start, and E0757 models SYSV as its source. The SYSV vertical counter advances in both stock preview and the standalone stall. Section 2.15 records the different phase delay and the tests for a stale request and early port enable. The open hardware question is what delivers or qualifies the primary edge at SyncSeq and SGC0.

---

## 5. Sony a6400 and a6400A Firmware Cross-Check (2026-11-28)

The local `6400a/nflasha3.bin` image is ILCE-6400A 1.01 (`av-cam.bin` hash `3029a174…`). E0757 also checked ILCE-6400 2.00 (`90d515cf…`). Common DFE code and MMIO accesses establish useful driver correspondence across the CXD90045/CXD90057 comparison.

| Artifact (`nflasha3.bin`) | a6400A (`6400a`) | ZV-E10 | Comparison |
| --- | --- | --- | --- |
| `DFE_DAT.BIN` | `65,536` B (`703f457a480eee74`) | `65,536` B (`703f457a480eee74`) | **100.00% bit-identical** |
| `BONOBO.BIN` | `172,144` B (`a9e739bc28aa`) | `172,144` B (`a9e739bc28aa`) | **100.00% bit-identical** |
| `LIF_APP.BIN` | `6,716` B (`5e1ebaa18e49`) | `6,716` B (`5e1ebaa18e49`) | **100.00% bit-identical** |
| `AV-CAM.BIN` | `16,822,380` B (`3029a174b393fee9`) | `17,289,388` B (`bc6cba98c1ce5ef9`) | Same `ORIL` header & `0x635c6000` load base (~467 KB smaller) |
| `LDR_DRV.BIN` / `VMLINUX.BIN` | `6,796` B / `4,117,760` B | `7,012` B / `4,117,760` B | Same platform, minor build diffs (`DFE_APP.BIN` `1,956` B also present) |

Within `AV-CAM.BIN`:
- **Shared DFE and IMX284 software:** `C_ImagerCtrl_IMX284`, `ImagerDrvParam_IMX284`, `dfeSgc1.cpp`, `DrvSGC`, `Ifmt_RcvSgc`, `Ifmt_LnkSgc`, `RdcW0`, `SyncSequencer` and 149 shared DFE/IMX284 strings. Firmware parity alone gives no physical SoC package identification.
- **1-to-1 MMIO bases & constants:** Identical literal pool counts for `COMBOPHY 0xf292a000` (`7`), `AFE 0xf2931000` (`4`), `SGC1_TOP 0xf3120000` (`18`), `DFE_CRG 0xfc020028` (`3`), `IMAGER_GPIO 0xfc029000` (`1`), `DFE_MPHY 0xfc02a040` (`15`), `SLVSEC_0 0xfc0f0000` (`41`), `SLVSEC_1 0xfc0f0100` (`15`), and SLVS PHY termination constants `0x0e0c350b` / `0x0f0d170a`.
- **Identical tables & shifted drivers:** `imx284_wake_regs_0/1/2` and Mode-1 tuple `(619, 1940, 1, 97, 17)` match verbatim. Key drivers match at 79–100% (`SocCrgEn` 100%, `DfePll::Init` 95.3%, `SocCrgSgc1Div` 95.3%, `SlvsPhyInit` 94.5%, `AfeEn`/`SlvsecInit` 93.0%, `Sgc1::Start` 91.4%), differing only by PC-relative call/literal offsets.
- **ZV-E10 original-code replay:** E0757's mapper resolved `DrvSgc` vtable `0x64588c38`, `SyncSequencer` vtable `0x6458a628` and `RdcW0` vtable `0x64588b30` from the local firmware. `DrvSgc::IsRunning` is the wrapper at `0x63d267f2` calling the `0x637a3f60` status leaf. The Mode-1 enable/configure/timing/start replay completed in 338 instructions. The local `SyncSeq_Setup` replay completed in 681 instructions with the `+0x038` difference above. Unicorn checks firmware writes using modeled MMIO.

---

## 6. Related Source & Reference Links

- Cross-body mapper, timing model and QEMU receipts: [PR #160](https://github.com/ivica00/bionz-x-research/pull/160) · [E0757 at `ce65ae7`](https://github.com/ivica00/bionz-x-research/blob/ce65ae73ad71034b44b0a5358a20e6eab2005c6d/docs/evidence/0757-qemu-dfe-sgc0-syncseq-slvsec-rdcw0-pipeline.md).
- Behavioral C drivers & Senser test runner: [cxd90057_hw.h](../../research/device/zve10_ram_boot/cxd90057_hw.h) · [cxd90057_pipeline.h](../../research/device/zve10_ram_boot/cxd90057_pipeline.h) · [imx284_sensor.h](../../research/device/zve10_ram_boot/imx284_sensor.h) · [senser_bayer_runner.c](../../research/device/zve10_ram_boot/senser_bayer_runner.c) · [bayer_sensor_tables.h](../../research/device/zve10_ram_boot/bayer_sensor_tables.h)
- Working logs & handoffs: [zve10_ram_boot/SENSOR_PIPELINE.md](../../research/device/zve10_ram_boot/SENSOR_PIPELINE.md) · [BAYER_HANDOFF.md](../../research/device/zve10_ram_boot/BAYER_HANDOFF.md) · [HANDOFF.md](HANDOFF.md) · [SENSOR_DMA.md](SENSOR_DMA.md)
- Movie/DFE/RAW geometry audits: [movie-bayer-audit REPORT.md](../../research/firmware/zve10-session-2026-11/movie-bayer-audit/REPORT.md) · [DFE-IMAGE-FINDINGS.md](../../research/firmware/zve10-session-2026-11/movie-bayer-audit/DFE-IMAGE-FINDINGS.md) · [RAW-GEOMETRY-FINDINGS.md](../../research/firmware/zve10-session-2026-11/movie-bayer-audit/RAW-GEOMETRY-FINDINGS.md)

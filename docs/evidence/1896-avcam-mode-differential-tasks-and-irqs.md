# E1896 — av-cam tasks and interrupt handlers by camera mode (MSC, live view, recording)

- **Date:** 2026-11-29
- **Scope:** Read-only `/proc` observations of the physical `ILCE-6400`. The user put the camera into
  each mode by hand: live view, then movie recording, then back to MSC. Live view and recording were
  read over the RAM-only Wi-Fi TCP debugger (`192.168.100.17:4640`, `tcp_debugd` pid 1261, brought up
  with `tools/camera_wifi_debugger.py`). MSC was read over the USB debugger (pid 703). Nothing on the
  camera was written by this measurement.
- **Receipts (not versioned):** `artifacts/tests/avcam-modes/0-msc.json` (`475d933a…`),
  `1-liveview.json` (`359521b8…`), `2-recording.json` (`ce760744…`).

## Method

`python -m tools.research.avcam_mode_activity capture --label <mode> [--host 192.168.100.17]`
(`4173f942…6b061653`) takes two snapshots about 20 s apart. Each snapshot is bracketed by
`/proc/uptime` reads (bracket 1.6 s). It records:

- for every `liro-kliro_<id>` thread: utime+stime (ticks), priority, CPU and `wchan`;
- `/proc/interrupts`.

A rate is the delta divided by the time between the bracket means (21.05, 21.89 and 22.12 s). The
camera had booted 308–522 s earlier. The roots come from `docs/avcam-map/service-roots.tsv` (E1895),
so task ids and IRQ numbers map to map-build entry functions and handlers. A task or IRQ counts as
active in a mode at ≥ 0.5 ticks/s or ≥ 0.5 Hz. "all-modes" means the rate varies by at most 1.5×
across modes.

The versioned output is `docs/avcam-map/mode-activity.tsv` (`d68d01b9…1c56470a`): one row per task
or LIRO IRQ, with the three rates and the class.

## Results

| Class | LIRO IRQs | Tasks |
| --- | ---: | ---: |
| all modes | 10 | — |
| all modes, rate varies | 2 (83, 99) | 16 |
| live view + recording | 12 | 14 |
| live view only | 3 | 3 |
| recording only | 8 | 4 |
| idle in all three | 60 | 100 |

Interrupt handlers by class (IRQ → map-build handler):

- **live view + recording:** 36 (CamPig front end `0xF3000000`, E0569) `0x63cc3850`, 40 `0x63a063ac`,
  41 `0x63a06428`, 70 `0x63779030`, 73 `0x637795ec`, 88 `0x63778f6c`, 89 `0x63778f88`, 136 `0x6377dc08`,
  143 `0x63d0cfa0`, 151 `0x63d7b406`, 163 `0x63d7abfe`, 174 `0x63d7a0a8`.
- **live view only:** 42 `0x63a0658c`, 43 `0x63a06600`, 64 `0x63a6d640`.
- **recording only:** 37 `0x6375b0c8`, 44 `0x63a0649c`, 45 `0x63a06518`, 58 `0x639babf0`,
  74 `0x637522d0`, 75 `0x63752344`, 81 `0x63d705d0`, 82 `0x63d705e4`.
- **all modes:** 35 (`0xF3120000` input block) `0x6375b08c`, 84 `0x637635bc`, 98 `0x636d8944`,
  101 `0x63d77844`, 102 `0x63d77902`, 129 `0x63cb92b6`, 202 `0x63d7a514`, 204 `0x63d7a520`,
  215 `0x63d79ef6`, 216 `0x63d79efc`. Rate varies: 83 `0x6376358c` (120 / 150 / 119 Hz) and
  **99 `0x636d7c7c` (60 / 60 / 238.5 Hz)**.

The frame-clock group (35, 36, 70, 98, 129) runs at 60 Hz in MSC and live view and at 47.7 Hz while
recording. The other periodic lines scale by the same 0.795: 84 720→572, 151/163 240→191,
136 157→119. On the Linux side, recording raises `mmc0` from 2.7 to 11.7 Hz, `xdmac1` from 0 to 48.8,
`xdmac5` from 15 to 47.7 and `dmpgles2` from 93 to 482, and switches on `dm330_2` (25.7 Hz).

Tasks: 100 of 137 stay below 0.5 ticks/s in all three modes. Recording-only tasks: 19
`0x636d8348`, 30 `0x63c15fa4`, 36 `0x639e2e5c`, 40 `0x639dfb38`. Live-view-only tasks: 44
`0x635d39d8`, 61 `0x63d82c6c`, 122 `0x63d40568`. 24 of the 37 active tasks share the entry
`0x63d40568`, which is likely a worker pool, and wait on `trcv_mbf` or `osal_rcv_msg_tmo`. Their
load moves between pool members from mode to mode.

## Assumptions and limits

- One capture of about 20 s per mode, one movie setting, and one session. The recording format was
  not read from the camera. The 47.7 Hz clock is consistent with 2 × 23.976 but was not checked
  against the menu.
- Class thresholds are arbitrary. Short or bursty activity can be missed.
- A handler's activity in a mode shows when it runs, not what it does. Domain attribution still
  needs static evidence.

## Next boundary

- Use `mode-activity.tsv` to rank shard work: handlers and tasks for recording or live view only are
  the entry points of 2B–2D/2E.
- Repeat with other modes (stills burst, playback, HDMI out) and other movie formats to split the
  pipeline further.

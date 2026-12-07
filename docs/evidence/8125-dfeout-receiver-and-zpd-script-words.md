# E8125. Receiver and ZpdPre writes across all stock drive headers

The original lookup at `0x637899bc` returns 13 distinct headers for drive IDs 0 through 255. Each receiver unit-zero header programs 35 distinct words. Ten headers also program 12 ZpdPre words. The nonempty original scripts produced 575 writes, all 32-bit, in exactly the order of the stored address/value pairs. Each constructor and player returned with zero intercepted calls. The three null ZpdPre scripts enter the logging path in E8108. Those calls have no register writes and contribute no register evidence here.

## Reproduction

Use ILCE-6400 v2.00 `av-cam.bin`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Run the following from the repository root with Unicorn 2.1.4 and the hash-checked original image available to the tests.

```sh
python -m unittest -v tests.test_dfeout_header_lookup_replay tests.test_dfeout_header_slot_players_replay
```

E8101 supplies the drive-to-header lookup and E8108 supplies the original slot players. The test constructs each original object, selects unit zero and passes the header at argument offset 4. The receiver runtime subconfiguration has a null timing extension. The players are `0x63cd90ce` and `0x63cd7c56`. Both use the stock script walker `0x63789740`. The replay compares each emitted pair with the source, stops on return and checks the stub ledger. MMIO is RAM-backed. These measurements establish software-issued values. Sensor-side application, electrical timing and completion remain open.

## Ordered write receipts

Each digest covers the little-endian 32-bit address and value for every write, in issue order.

| Header | Slot | Script | Writes | SHA-256 |
| --- | --- | --- | ---: | --- |
| `0x6452c680` | `0x00` | `0x63e08d10` | 35 | `4dec2affa1f70bb9ac113ce5a9336791a5e01c4a7da1fb772b206034447455ce` |
| `0x6452c748` | `0x00` | `0x63e0dd60` | 35 | `658fcc255f96525b382f8914341a9eeec37395353242979cdd892d5fc7ed32d1` |
| `0x6452c810` | `0x00` | `0x63e106c0` | 35 | `db5a76d0496cb3b05f71c576870a7cb4f2c5d79e5ab957d16767bb9fb33813cf` |
| `0x6452c914` | `0x00` | `0x63e11124` | 35 | `835d34f4773f01838c1598c9faed0d1a6d6756da9aa61ebb6dfac965e1445295` |
| `0x6452c9dc` | `0x00` | `0x63e0f8ac` | 35 | `501d930a57f87dde21077c0c801c04ca20ee8379c22bf6dc691b0b827e8894c1` |
| `0x6452cb58` | `0x00` | `0x63e10dd0` | 35 | `d841c693d9d1bc8ed25ad9862d05c6a6862b0caf222a75ccfa6c4c420396d467` |
| `0x6452cc48` | `0x00` | `0x63e0cebc` | 35 | `0a4cee7774af0ce5f0ff75c144080c00ade6a942d2c839b1f55d2d76405356ed` |
| `0x6452cd10` | `0x00` | `0x63e0c95c` | 35 | `da426efca7c23722c415eb6278b6ad9ccabfddd9a098909a42581d4cc22e3344` |
| `0x6452cdec` | `0x00` | `0x63e0a5d0` | 35 | `bfcfb63f2c99a4aa5313d97f63c5b319f8a9a484bdfb3af2290c6efcdb23fdfc` |
| `0x6452ceb4` | `0x00` | `0x63e10090` | 35 | `0786d949399b8d40476a8a044324f47c29a1dfdabbbdcd0d057abaf1748cf504` |
| `0x6452cf7c` | `0x00` | `0x63e0cd74` | 35 | `376e838181be3de5e4262542f811d98a0f5fbff6665e6075a2feaa53766079a3` |
| `0x6452d0d0` | `0x00` | `0x63e0cd74` | 35 | `376e838181be3de5e4262542f811d98a0f5fbff6665e6075a2feaa53766079a3` |
| `0x6452d1c0` | `0x00` | `0x63e0f764` | 35 | `5be119e416a82480e5e45f5b7e256fb85f7f6d65a3e9cdaf142b18c796ee5997` |
| `0x6452c748` | `0x54` | `0x63e10d68` | 12 | `1a2a6d3d7623275b1c27588c7f698f13372722bc03bf6e2b517a62d88fb1309e` |
| `0x6452c914` | `0x54` | `0x63e0dcf8` | 12 | `04523da1a1af78866e1e92f4a21b8a8a386363084aef69269869d9348937467a` |
| `0x6452c9dc` | `0x54` | `0x63e0ea58` | 12 | `1a2a6d3d7623275b1c27588c7f698f13372722bc03bf6e2b517a62d88fb1309e` |
| `0x6452cb58` | `0x54` | `0x63e10d68` | 12 | `1a2a6d3d7623275b1c27588c7f698f13372722bc03bf6e2b517a62d88fb1309e` |
| `0x6452cd10` | `0x54` | `0x63e0ea58` | 12 | `1a2a6d3d7623275b1c27588c7f698f13372722bc03bf6e2b517a62d88fb1309e` |
| `0x6452cdec` | `0x54` | `0x63e10d68` | 12 | `1a2a6d3d7623275b1c27588c7f698f13372722bc03bf6e2b517a62d88fb1309e` |
| `0x6452ceb4` | `0x54` | `0x63e0ea58` | 12 | `1a2a6d3d7623275b1c27588c7f698f13372722bc03bf6e2b517a62d88fb1309e` |
| `0x6452cf7c` | `0x54` | `0x63e10d68` | 12 | `1a2a6d3d7623275b1c27588c7f698f13372722bc03bf6e2b517a62d88fb1309e` |
| `0x6452d0d0` | `0x54` | `0x63e10d68` | 12 | `1a2a6d3d7623275b1c27588c7f698f13372722bc03bf6e2b517a62d88fb1309e` |
| `0x6452d1c0` | `0x54` | `0x63e0ea58` | 12 | `1a2a6d3d7623275b1c27588c7f698f13372722bc03bf6e2b517a62d88fb1309e` |

## Address and value ledger

The header columns follow ascending header VA. A dash denotes an empty ZpdPre script. Values are hexadecimal 32-bit MMIO writes.

| Address | `0x6452c680` | `0x6452c748` | `0x6452c810` | `0x6452c914` | `0x6452c9dc` | `0x6452cb58` | `0x6452cc48` | `0x6452cd10` | `0x6452cdec` | `0x6452ceb4` | `0x6452cf7c` | `0x6452d0d0` | `0x6452d1c0` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0xfc099100` | — | 1 | — | 1 | 1 | 1 | — | 1 | 1 | 1 | 1 | 1 | 1 |
| `0xfc099108` | — | 0 | — | 0 | 0 | 0 | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc09910c` | — | 2 | — | 2 | 2 | 2 | — | 2 | 2 | 2 | 2 | 2 | 2 |
| `0xfc099110` | — | 0 | — | 0 | 0 | 0 | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc099114` | — | 0 | — | 0 | 0 | 0 | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc099120` | — | 3000010 | — | 1d00010 | 3000010 | 3000010 | — | 3000010 | 3000010 | 3000010 | 3000010 | 3000010 | 3000010 |
| `0xfc099128` | — | 0 | — | 0 | 0 | 0 | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc09912c` | — | 2f10010 | — | 1c70010 | 2f10010 | 2f10010 | — | 2f10010 | 2f10010 | 2f10010 | 2f10010 | 2f10010 | 2f10010 |
| `0xfc099130` | — | 0 | — | 0 | 0 | 0 | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc099134` | — | 2f70010 | — | 1c70010 | 2f70010 | 2f70010 | — | 2f70010 | 2f70010 | 2f70010 | 2f70010 | 2f70010 | 2f70010 |
| `0xfc099138` | — | 0 | — | 0 | 0 | 0 | — | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc09913c` | — | 2f80010 | — | 1c80010 | 2f80010 | 2f80010 | — | 2f80010 | 2f80010 | 2f80010 | 2f80010 | 2f80010 | 2f80010 |
| `0xfc0a1208` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a1220` | 32a3ffe | 32a3ffe | 12f3ffe | 32a3ffe | 32a3ffe | 32a3ffe | 32a3ffe | 32a3ffe | 32a3ffe | 32a3ffe | 32a3ffe | 32a3ffe | 32a3ffe |
| `0xfc0a1224` | 1021 | d8a | 1e8 | 426 | 289 | 4bb | 30c | 372 | b22 | 584 | 1033 | 1033 | 205 |
| `0xfc0a1230` | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe |
| `0xfc0a1234` | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe |
| `0xfc0a1238` | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 410 | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe |
| `0xfc0a123c` | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 2f80426 | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe |
| `0xfc0a1240` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a1244` | 2f81021 | 2f80d8a | fd01e8 | 2f8040f | 2f80289 | 2f804bb | 2f8030c | 2f80372 | 2f80b22 | 2f80584 | 2f81033 | 2f81033 | 2f80205 |
| `0xfc0a1248` | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe |
| `0xfc0a124c` | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe |
| `0xfc0a1250` | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 960410 | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe |
| `0xfc0a1254` | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 2640424 | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe | 3ffe3ffe |
| `0xfc0a1258` | d | d | d | c | c | c | d | d | d | c | d | d | d |
| `0xfc0a125c` | 2f8101f | 2f80d88 | fd01e6 | fd040f | 2f80287 | 2f804b9 | 2f8030a | 2f80370 | 2f80b20 | 2f80582 | 2f81031 | 2f81031 | 2900203 |
| `0xfc0a1260` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a1264` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a1268` | 40001 | 40001 | 40001 | 40001 | 40001 | 40001 | 40001 | 40001 | 40001 | 40001 | 40001 | 40001 | 40001 |
| `0xfc0a126c` | 31a0312 | 31a0312 | 11f0117 | 31a0312 | 31a0312 | 31a0312 | 31a0312 | 31a0312 | 31a0312 | 31a0312 | 31a0312 | 31a0312 | 31a0312 |
| `0xfc0a1270` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a1274` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a1278` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a127c` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a1290` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a1294` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a1298` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a129c` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a12a0` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a12a4` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a12a8` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a12ac` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `0xfc0a12b0` | 5c003c | 3c0024 | 250024 | 1f001c | 270024 | 270024 | 3c0025 | 290024 | 3c0024 | 270024 | 5c003c | 5c003c | 250024 |
| `0xfc0a12b4` | 436 | 436 | 436 | 436 | 436 | 436 | 436 | 436 | 436 | 436 | 436 | 436 | 436 |
| `0xfc0a12b8` | 20000 | 20000 | 20000 | 20000 | 20000 | 20000 | 20000 | 20000 | 20000 | 20000 | 20000 | 20000 | 20000 |
| `0xfc0a12c0` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

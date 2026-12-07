# E8122 — Receiver timing pairs, bank selection and ZpdPre descriptors

The original ILCE-6400 2.00 ORIL at 0x635c6000 has SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Run the following with Unicorn 2.1.4 and the updater extraction.

```sh
python -m unittest -v tests.test_dfeout_driver_banks tests.test_dfeout_header_slot_players_replay
python -m unittest -v tests.test_dfeout_o1a_dfetop_replay tests.test_dfeout_report_operands tests.test_dfeout_register_setters
```

The driver-bank tests use the linked av-cam, osal_uipc, liro and backup
images with the existing hash checks. In a separate setup invocation the
cold logger uses one modeled kernel service at 0x001f0020. For every measured
warm call the harness verifies return PC, watches both external-service
ranges, and records the original instruction, width and value for each
device access. Each result below uses zero stubs.

| O1B item | Result |
| --- | --- |
| 0xfc099000 | In 10 of the 13 original mode headers, ZpdPre slot +0x54 supplies a twelve-write program at 0xfc099100..0xfc09913c. The three null slots enter the logger in the separate E8108 control. |
| 0xfc099a14 | The independent leaf 0x63789520 stores the full r0 word at PC 0x63789522. Both marker inputs survived unchanged. |
| 0x639ad6a8 | Builds a 24-byte descriptor. Words +0, +8 and +0x10 and the byte at +4 are cleared. Words +0x0c and +0x14 both receive 0xfc099b00. The other three bytes at +4 retain their marker. The routine returns the descriptor without accessing a device. |
| 0x63788f0c | With object +4 set to 0xfc000000 or 0xfc001000, this function makes 18 read/write accesses on distinct pairs of AIF channel blocks at 0xfc0ac200/280 or 0xfc0ac400/480. The address ledger attributes the unrelated 0xfc099a14 store to this large extent. Execution distinguishes the two entry points. |

## O1C receiver

At 0x63784764, r0 selects one of five slots. Under the original lock, Thumb
stores at 0x63784778 and 0x63784780 write r1 and r2 to 0xfc016fd0 + 8*r0
and the following word. Selectors 0–4 accepted both mixed word pairs. Values
5 and 0xffffffff returned without device accesses.

[The slot-player replay](8108-dfeout-header-slot-players.md) independently
applies a 35-pair receiver program for all 13 headers at 0xfc0a1208..0xfc0a12c0.
The second receiver slot is populated only in header 0x6452d1c0. The optional
runtime configuration supplying the five timing pairs is separate. This
supports DECOMPILED for receiver framing. The necessary physical conditions
for a valid incoming frame remain unknown.

[The receiver read and write ledgers](8117-dfeout-receiver-report-and-register-accessors.md)
identify the sampled status and configuration words of 0xfc0f0000. In
particular, the two lock samples are +0x80/+0x180 and the error samples are
+0xb0/+0x1b0. Their original setters, masked updates, getters and native
diagnostic are exercised independently. The per-mode lane and data-type
assignment remains LOCATED. A sampled word alone does not identify a lane
count or establish receiver lock.

The ISR at 0x6377dc08 reads the code at 0xfc01ff00 and acknowledges it.
The existing zero-stub replay exercises all switch codes with its declared
callback table fixture. Indexed function 0x6378a462 starts at 0x6378a460.
A valid bank writes the descriptor bytes at +4 and +5 and the word at +8
to 0xfc0a3200/204/208 or 0xfc0a4200/204/208. The new rejection replay proves
that selectors 2 and 0xffffffff reach the original diagnostic and return
without a device access. This routine belongs to O1C by indexed extent.
Its own three stores address the formatter banks.

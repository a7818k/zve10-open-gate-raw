# E8137. Diagnostic caller operands, shared tails and a source-file index

Stock ILCE-6400 2.00 `av-cam.bin`, ORIL base `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Run `python -m unittest tests.test_dfeout_diagnostic_callers -v` with the
image installed. The [numeric receipts](../dfeout-map/diagnostic-callers.csv)
identify each operand, producer instruction, literal-pool word, consumer,
stop PC, fixture, returned length or index, and rendered-byte digest.

All 68 callers ran twice in independent Unicorn 2.1.4 Cortex-A9 guests.
For each, the guest read the specified literal at the expected PC and
the original Thumb addition produced its indexed VA. The original transfer
entered its recorded destination. There were zero stubbed calls.

- For 43 format operands, the original VA reached `r2` at the native
  formatter `0x63abea24`. It returned to the instruction following the
  original call and produced the recorded length and SHA-256.
- For 17 secondary operands, a separate original format occupied `r2`.
  The selected VA was present among the native variable arguments, and
  the resulting buffer contained the exact stock bytes addressed by it.
- Seven reached original discard routines. The two single-instruction
  returns preserved `r0`; `0x63c154f4` returned zero.
- At `0x63b1d2ec`, source-file VA `0x63f70d14` was preserved in
  `r6`. Following native formatting, the original search compared names
  at `0x63aba128` and stopped with `r7 = 8` at `0x63b1d32e`.
  Table word `[0x64561cf8 + 4*8]` equals that VA.

Seven overflow callers supplied their format as the fifth stack word at
`0x63d5ad58`. The two per-category enable bytes and global suppression
byte on the synthetic diagnostic object selected the formatting path in
`0x639d3e04`. The downstream formatter returned at `0x639d3dfa`.
Other callers used stack buffers and either printable test arguments or
a self-referential guest data object. Two timing diagnostics required
runtime pointers at `0x6434ca58` and `0x6434ca78`. Read-only RAM
represented the status pages `0xfc0f0000` and `0xf3402000`.

Each replay starts at the documented caller tail with declared register
and stack live-ins. Attempts with missing live-ins, including a zero
runtime object pointer in the timing diagnostics, faulted and were
excluded. These observations establish how the original diagnostics
consume their operands. Firmware startup, the physical conditions
that trigger the diagnostics, and delivery after formatting remain open.

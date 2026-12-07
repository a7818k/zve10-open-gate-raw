# E8119 — DFE diagnostic operands and their native consumers

On ILCE-6400 firmware 2.00, a diagnostic pointer reaching a call can have two
different outcomes. Three wrappers format the bytes in the original guest
library. A fourth routine accepts arguments and immediately returns zero. The
[numeric receipts](../dfeout-map/diagnostic-operands.csv) identify each measured
operand, its producer, its destination register and its consumer.

## Input and reproduction

Use the 16,674,456-byte ORIL at 0x635c6000 with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Run the following command from the repository root with Unicorn 2.1.4.
The original-image test requires the extracted updater. Its name must report
`ok` to reproduce the measurements.

```sh
python -m unittest -v tests.test_dfeout_diagnostic_references
```

Discovery matched a Thumb literal load with a later ADD of PC to the same
destination register. Each retained pair produced the indexed address on two
independent replays. The test observes the literal address and load width,
the actual input to ADD, the argument register and the real control transfer.
A coincidental literal match, an inaccessible operand, or an instruction limit
does not qualify.

| Direct consumer | Argument and independently checked result |
| --- | --- |
| 0x6393ff0c | r0 format. Native vsnprintf at 0x63abea24 returns to 0x6393ff30 with a 129-byte stack destination. |
| 0x637645e0 | r0 format. The same formatter returns to 0x637645fa with capacity 129. |
| 0x63b1d2ec | r2 format. The same formatter returns to 0x63b1d312 with capacity 256. The subsequent source-name lookup is outside this measurement. |
| 0x63c154f4 | The identified incoming register holds the indexed pointer. The original Thumb routine saves and discards its four argument words, restores SP and returns zero to the recorded continuation. There are no output bytes. |

Each replay starts at the identified load in a fresh Cortex-A9 instance.
The stack begins at 0x200000 and scratch at 0x300000. Their initial words and
r0–r12 contain the variant pointer, either 0x308000 or 0x309000, to distinct
short fixture strings. The image is loaded at its original base without moving its data.
The only writable image pages are 0x643aa000 and 0x6455e000.
Only original code is executable, the import window has execute permission
cleared, and no MMIO or service is modeled. The measured runs use zero stubs.

For each formatted output the verifier checks the native return length,
NUL position, bounded content digest and the wrapper's return PC. For a
literal with no conversions it also compares the bytes directly to the image.
The manifest publishes addresses, lengths and SHA-256 values only.

The receipts specify the use of individually indexed strings on these bounded
paths. They do not establish which path is taken in a physical preview, which
reports reach a console, or the real values of variadic operands at runtime.
The DFE string inventory is keyword-based and includes diagnostics from other
subsystems. Those entries contribute only to the string metric.

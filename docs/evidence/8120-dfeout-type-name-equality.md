# E8120 — Runtime type names in the DFE string inventory

The ILCE-6400 2.00 image contains C++ type descriptors whose second word
points directly at an indexed string. These strings distinguish runtime
types. They are separate from diagnostic formats passed to the logger.

Input is the 16,674,456-byte ORIL at 0x635c6000, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The [address ledger](../dfeout-map/type-name-operands.csv) gives each name
pointer, descriptor address and type-information vtable. At vtable address
points 0x64501568, 0x64501598 and 0x645016d0 the preceding words point to the
type descriptors for multiple-inheritance, single-inheritance and plain
class type information, respectively.

Reproduce with Unicorn 2.1.4 and the unpacked image.

```sh
python -m unittest -v tests.test_dfeout_type_names
```

The Cortex-A9 executes the real Thumb comparator at 0x63ab30d4 with the stock
descriptor in r0. A separate descriptor in r1 forces the name branch instead
of the pointer-identity shortcut at 0x63ab30da. Stock code reads +4 at
0x63ab30dc, applies its leading-marker rule and calls ARM strcmp at
0x63aba128. For identical names the test observes every pair of successive
byte addresses through the terminating NUL, then a return value of one. For
a one-bit difference in the last byte, it observes the same addresses through
that differing byte and a return value of zero. Both runs return with the
original SP. Only the two original code pages are executable. No stub or
guest device participates.

The second descriptor and its string are fixture data. This establishes
exactly how the original named type is compared. It gives no evidence that
a preview constructs the type or that unrelated keyword matches control DFE.

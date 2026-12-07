# E8127. AIF registry descriptions reach the native help formatter

The ILCE-6400 2.00 stock ORIL image has SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
and loads at `0x635c6000`. Run
`python -m unittest tests.test_dfeout_help_rows -v` with that image available.
The replay uses Unicorn 2.1.4 in Cortex-A9 mode. It calls no stubs.

`0x63634168..0x63634186` registers two stock tables. The second call
loads the AIF table through `[0x645a21e4 + 0x9d24]`. The registrar
`0x63633a90` stores the value `0x64550770` at `0x641954d0` and advances
the group count at `0x641954c4` to two. The two registry pages are
writable guest RAM initialized from the image.

For each of 69 consecutive 12-byte rows, the original listing code at
`0x636339b4` reads the token pointer and advances the cursor by 12.
`0x6363399c` reads the description from the row's second word. The call
at `0x636339aa` formats both fields into a 128-byte stack buffer and returns
at `0x636339ae`. Each rendered line begins and ends with the two byte
sequences reached through that exact row. The original loop condition reads
the zero at `0x64550aac` and branches to `0x636339bc` without loading a
description. Thirty-five description addresses in the O2C shard resolve
to those rows. This establishes their role in presenting command descriptions.

The harness starts the first row with the registered pointer and carries
the cursor advanced by the guest between iterations. It stops each
iteration before the transport call. Continuing to the output transport
in the isolated guest reached the protected import at `0x635dd4ac`.
The listing never reads the third word of a row. Callback execution, AIF
configuration and transport delivery are outside the measured interval.

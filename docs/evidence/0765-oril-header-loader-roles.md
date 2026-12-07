# E0765 — ORIL header entries and the Linux loader descriptor

2026-11-28. Offline ILCE-6400 2.00 updater. The ORIL image is 16,674,456 bytes at VA `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Its companion `nflasha15/kmod/liro.ko` has SHA-256 `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7`.

The loader supplies the names below. Read the words at image offsets 0x0c through 0x2c, then inspect the module's ARM `.init.text+0x334..0x424` and the corresponding format strings in `.rodata.str1.1`. This corrects the Thumb interpretation of the header in E0759. Its 79-line listing at 0x635c60b4 decoded descriptor data as instructions.

| Header offset | VA | Loader use | Instruction or field observed |
| --- | --- | --- | --- |
| 0x0c | 0x635c6044 | entry(pre) | ARM BLX to Thumb 0x635dc810. On return the wrapper loads 0x635c6058 into r0. |
| 0x10 | 0x635c6058 | entry(main) | ARM BLX to 0x635dc9f4. Its two callback loops pass r0=1 and pointers to two stack words. Callback implementations are unresolved. |
| 0x14 | 0x635c60b4 | descriptor | Four address/length pairs at +4 through +0x20, then the service table. |
| 0x18 | 0x635c6068 | suspend | ARM BLX to 0x635dca88. The CPU path clears BSS and copies 0xcee64 bytes from 0x645acf00 to 0x644d3380. |
| 0x1c | 0x635c6078 | resume | ARM BLX to 0x63c01d54, which calls the entry(main) implementation between two phase reports. |
| 0x20 | 0x635c6088 | exit | ARM BLX to 0x63c01d72. The first logger records phase 5 and argument 0x137. |
| 0x24, 0x28, 0x2c | 0x635c6098, 0x635c609c, 0x635c60a0 | func1, func2, func3 | Each executes a single ARM BX LR. No data access. |

The suspend copy direction corrects the interpretation in E0642 and E0644. At 0x635dcac6 the caller passes r0=0x644d3380, r1=0x645acf00 and r2=0xcee64. The ARM callee at 0x63ab8098 loads through r1 (0x63ab80c8) and stores through r0 (0x63ab80cc). A full-length run on scratch pages at those addresses copied a repeating 251-byte pattern from the high address to the low one, preserving the source and destination guard bytes. The startup DMA trace remains a separate observation.

The descriptor gives RAM (0x644d3380, 0xcee64), BSS (0x63f8a5a7, 0x497a26), tail (0x6467be00, 4), and limit (0x648c5ffc, 4). Its leading word is zero and its meaning is open. The loader passes destination 0x635c60d8, relocated source `.init.data` and byte count 0x344 to memcpy at `.init.text+0x424`. The reported BSS address differs from the actual fill base in [E0642](0642-a6400-f30a-fill-engine-and-liro-ram-section.md). The stock execution trace in [E0644](0644-a6400-liro-ram-section-is-avcam-data.md) corroborates entry(pre) and the initialized-data copy.

## Reproduction and execution limits

With the two extracted inputs, these commands expose the entry modes, loader labels, and descriptor reads. Repeat the second command for the five Thumb targets in the table.

```sh
python -m tools.research.bl_disasm dis 0x635c6044 0x60 --arm --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dc9f4 0x78 --base 0x635c6000 --file "$image"
llvm-objdump -dr --section=.init.text "$module"
llvm-objdump -s --section=.rodata.str1.1 "$module"
```

Capstone 5.0.7 static decoding and Unicorn 2.1.4 used the same input bytes. For each callable VA, start in ARM with a mapped scratch stack, a seeded register file and a return sentinel. The five wrapper probes verified interworking and first logger arguments. The exit probe also recorded the phase writes at 0x64504130 and stopped before runtime service access at 0x635dd4b4. The other four probes stopped on reaching the shared logger. An initial resume probe omitted the logger's code page. Adding that original page allowed it to reach the stop. For each single-instruction leaf, both even and odd LR returned to the sentinel with the expected instruction mode and preserved the seeded data registers and SP.

For the module copy arguments, use its original ARM instructions at `.init.text+0x410..0x424`, with r4 pointing to a scratch object holding the image VA at +0x2c, r5 set to the loop exit value 0x344, and the ABS32 relocation at +0x4b0 resolved to a fixture source address. Stop before memcpy. The four earlier descriptor read windows stop before their printk calls. Independent reruns with a 64-instruction maximum returned identical results. These windows exercise the loader interfaces. Hardware completion and callback delivery remain open.

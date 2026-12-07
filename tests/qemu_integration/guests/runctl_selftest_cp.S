@ Tiny AArch32 guest for the run-controller self-test (tests/qemu_integration/test_a6700_runctl_selftest.py).
@ Runs on the sony-a6700-cp machine (cortex-a15, image at 0x108000, PL011 at 0xF1000000, DRAM at 0).
@ Build: python3 -m tests.qemu_integration.guests.build   (clang --target=armv7a-none-eabi, the .text
@ section is the raw image; no relocations, no literal pool, position independent).
@
@ Control flow (every instruction is 4 bytes, so the test derives exact instruction counts from the
@ label addresses; "iters" below are the expected loop trip counts):
@   boot    : UART "BOOT\n" inline
@   loop_a  : 3 insns x 1000 iterations
@   gate_a  : 8 nops and a branch to the next insn (one 9-insn TB), then UART "MARK-A\n" inline (plugin target gate on gate_a)
@   loop_b  : 3 insns x 2,000,000 iterations (about 12 ms of guest time at 2 ns/insn)
@   gate_b  : nop, then UART "MARK-B\n" inline (plugin fault gate on gate_b)
@   end     : default WFI loop (idle); -DWFE: WFE loop (never idle); -DECHO: "READY\n", then echo
@             "GOT:<c>\n" for every byte received on the UART; -DREFUSE: store to an unmapped address
@
@ Expected total before gate_a / gate_b is computed by the test from the label offsets.
        .syntax unified
        .arm
        .text
        .globl  start
start:
        movw    r6, #0x0000
        movt    r6, #0xF100          @ r6 = UART base
        .macro  putc c
        mov     r1, #\c
        strb    r1, [r6]
        .endm
boot:
        putc    'B'
        putc    'O'
        putc    'O'
        putc    'T'
        putc    '\n'
        mov     r4, #0
loop_a:
        add     r4, r4, #1
        cmp     r4, #1000
        bne     loop_a
gate_a:
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        b       mark_a               @ ends the TB: the gate TB is exactly 9 insns (8 nops + b)
mark_a:
        putc    'M'
        putc    'A'
        putc    'R'
        putc    'K'
        putc    '-'
        putc    'A'
mark_a_nl:
        putc    '\n'
        movw    r4, #0x8480
        movt    r4, #0x001E          @ 2,000,000
loop_b:
        subs    r4, r4, #1
        nop
        bne     loop_b
gate_b:
        nop
        putc    'M'
        putc    'A'
        putc    'R'
        putc    'K'
        putc    '-'
        putc    'B'
        putc    '\n'
#ifdef REFUSE
refuse:
        movw    r2, #0x0000
        movt    r2, #0xE000
        str     r1, [r2]
#endif
#ifdef ECHO
        putc    'R'
        putc    'E'
        putc    'A'
        putc    'D'
        putc    'Y'
        putc    '\n'
rx_wait:
        ldr     r1, [r6, #0x18]      @ UARTFR
        tst     r1, #0x10            @ RXFE
        bne     rx_wait
        ldr     r2, [r6]             @ UARTDR
        putc    'G'
        putc    'O'
        putc    'T'
        putc    ':'
        strb    r2, [r6]
        putc    '\n'
        b       rx_wait
#endif
idle_loop:
#ifdef WFE
        wfe
#else
        wfi
#endif
idle_next:
        b       idle_loop

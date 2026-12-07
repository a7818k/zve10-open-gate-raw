/* Kernel-space movie CC dispatcher hook (BM-3.5, E9281; continuation contract E9285).
 *
 * This code lives in a loadable module's .text, so the kernel's module_alloc
 * places it in the executable module region announced at boot
 * (`modules : 0x5f000000 - 0x60000000`).
 *
 * E9285 root cause: the first build replaced the whole 12-byte dispatcher entry
 * (including the stock `push {r4,r5,r6,lr}`) and was entered through a patched
 * `BLX`, which sets LR to the return address *inside the dispatcher window*
 * (0x63d8fed1). The trampoline's own push therefore saved that inner return
 * address as the dispatcher frame's link word instead of the dispatcher's entry
 * LR (its caller's return address). At the dispatcher tail
 * (`0x63d8fefc pop {r4,r5,r6,lr}; b.w <continuation>`) the wrong link was
 * restored, so the tail-called continuation returned to 0x63d8fed0 -- the NOP
 * that replaced the stock `mov r0,r5` -- and `bl 0x63ad2178` dereferenced r0 =
 * the tail call's return value (0) -> page domain fault at 0 (E9285 run 2/3
 * traces).
 *
 * The fixed hook keeps the stock prologue and only redirects the inner
 * `bl 0x63ad4418` at 0x63d8fecc:
 *
 *   0x63d8fec6  70b5        push {r4, r5, r6, lr}   (stock, untouched: saves the
 *                                                    dispatcher's entry LR)
 *   0x63d8fec8  0546        mov  r5, r0             (stock)
 *   0x63d8feca  0c46        mov  r4, r1             (stock)
 *   0x63d8fecc  df f8 00 f0 ldr.w pc, [pc, #0]      (patched: redirect)
 *   0x63d8fed0  <tramp|1>   literal                 (patched data)
 *   0x63d8fed4  42f550f9    bl   0x63ad2178         (stock: the next call)
 *
 * The literal is read from Align(PC,4) = 0x63d8fed0, so the redirect is a
 * single 4-byte instruction and no code window straddles it. The trampoline
 * runs with the stock frame already on the stack, replays the stock callee
 * 0x63ad4418 absolutely, restores r0 = r5 and r1 = r4 (the two stock
 * instructions clobbered by the literal), and resumes at 0x63d8fed4. It never
 * pushes a frame of its own, so the dispatcher's tail pop restores the real
 * entry LR and the continuation returns to its caller.
 *
 * r2/r3/r12 are used as scratch (the stock dispatcher does not rely on them
 * after the callee); r4/r5/r6 are AAPCS callee-saved and are only read.
 */
.syntax unified
.thumb
.section .text

.balign 4
.global movie_cc_trampoline
.hidden movie_cc_trampoline
.thumb_func
movie_cc_trampoline:
#ifdef MOVIE_CC_TRACE
    /* Diagnostic build only: report the dispatcher entry registers. The stock
     * frame is already on the stack, so [sp,#20] is the dispatcher entry LR. */
    push {r0, r1, r2, r3, r12, lr}
    ldr r2, [sp, #20]
    ldr r12, =movie_cc_trace_hook
    ldr r12, [r12]
    cmp r12, #0
    beq 8f
    blx r12
8:
    pop {r0, r1, r2, r3, r12, lr}
#endif
    /* Evidence counters, read back only through the serial log; never used for
     * control flow. r2/r3/r12 are preserved because the continuation does not
     * depend on them but the stock callee is about to run with r0/r1/r4/r5. */
    push {r2, r3, r12}
    ldr r2, =movie_cc_hits
    ldr r3, [r2]
    adds r3, #1
    str r3, [r2]
    ldr r2, =movie_cc_ctx
    str r4, [r2]
    ldr r3, [r4, #12]           /* ctx + 0x0c: cc_out, the E9256 double buffer */
    ldr r3, [r3]
    ldr r2, =movie_cc_cc
    str r3, [r2]
    pop {r2, r3, r12}
    /* Stock callee, replayed absolutely. */
    movw r12, #MOVIE_CC_CALLEE_LO
    movt r12, #MOVIE_CC_CALLEE_HI
    add.w r12, r12, #1          /* Thumb bit: BLX Rm switches to ARM without it */
    blx r12
#ifdef MOVIE_CC_TRACE
    push {r0, r1, r2, r3, r12, lr}
    mov r1, r5
    ldr r2, [sp, #20]
    ldr r12, =movie_cc_trace_ret_hook
    ldr r12, [r12]
    cmp r12, #0
    beq 7f
    blx r12
7:
    pop {r0, r1, r2, r3, r12, lr}
#endif
#ifdef MOVIE_CC_TRACE
    push {r0, r1, r2, r3, r12, lr}
    mov r1, r4
    mov r2, r5
    ldr r12, =movie_cc_trace_resume_hook
    ldr r12, [r12]
    cmp r12, #0
    beq 6f
    blx r12
6:
    pop {r0, r1, r2, r3, r12, lr}
#endif
    /* The two stock instructions clobbered by the redirect literal. */
    mov r0, r5
    mov r1, r4
    movw r12, #(MOVIE_CC_RESUME_THUMB & 0xffff)
    movt r12, #((MOVIE_CC_RESUME_THUMB >> 16) & 0xffff)
    bx r12

#ifdef MOVIE_CC_TRACE
.section .data
.balign 4
.global movie_cc_trace_hook
movie_cc_trace_hook: .word 0
.global movie_cc_trace_ret_hook
movie_cc_trace_ret_hook: .word 0
.global movie_cc_trace_resume_hook
movie_cc_trace_resume_hook: .word 0
#endif

.section .bss
.balign 4
.global movie_cc_hits
movie_cc_hits: .space 4
.global movie_cc_ctx
movie_cc_ctx: .space 4
.global movie_cc_cc
movie_cc_cc: .space 4

.section .note.GNU-stack,"",%progbits

/* Kernel-space installer for the movie CC dispatcher hook (BM-3.5, E9281).
 *
 * Route (docs/MOD_LOADER_V2_DESIGN.md, "Arrivederci kernel placement"):
 * user space reaches module_alloc through the ordinary module loader
 * (sys_init_module, ARM syscall 128; E0032 for im.elf, E0407a for
 * /sbin/insmod). The loader allocates this module's .text from the executable
 * module region (`modules : 0x5f000000 - 0x60000000`, kernel boot log), which
 * is the owned code allocation. init_module runs in SVC on that path, so it can
 * write the LIRO linear-map page at the dispatcher, which user space cannot
 * (E9280: section permission fault, USR).
 *
 * Publication (E9285 continuation contract): the stock prologue
 * `push {r4,r5,r6,lr}; mov r5,r0; mov r4,r1` at 0x63d8fec6..0x63d8fecb is left
 * untouched -- its push saves the dispatcher's real entry LR -- and only the
 * inner `bl 0x63ad4418` at 0x63d8fecc is redirected:
 *
 *   0x63d8fecc  df f8 00 f0   ldr.w pc, [pc, #0]   (reads Align(PC,4) = 0x63d8fed0)
 *   0x63d8fed0  <tramp|1>     literal (data)
 *
 * The old 12-byte MOVW/MOVT+BLX window was entered through a patched BLX, so
 * the trampoline's push saved the BLX's return address (0x63d8fed1) as the
 * dispatcher frame's link word; the dispatcher tail then restored that value
 * and the tail-called continuation returned into the window at the NOP that had
 * replaced `mov r0,r5`, leaving r0 = the tail call's return value (0) and
 * faulting in `bl 0x63ad2178`. Redirecting only the inner BL keeps the real
 * link word on the stack, so the continuation returns to its caller.
 *
 * The redirect is one 4-byte instruction. It is published under stop_machine
 * with the literal written first (and a barrier) so a dispatch either sees the
 * stock BL or the redirect, never a torn branch. A task preempted between the
 * stock BL's return and 0x63d8fed0 (a two-byte window) would resume into the
 * literal; `stop_machine` does not retire such a saved PC (E0201) and this
 * residual class is recorded as a boundary, not claimed as safe. On this guest
 * CPUs 1..3 are offline, so no other CPU executes the window concurrently.
 *
 * Fail-closed: the stock prologue halfwords and the two words being replaced,
 * the trampoline range and the literal value are verified before any write; the
 * readback is verified after the write and on mismatch the stock bytes are
 * restored and -EIO returned. Nothing falls back to the user-space loader or to
 * a fixed address.
 */
typedef unsigned int u32;
typedef unsigned short u16;

#define MOVIE_CC_DISPATCH_VA 0x63d8fec6u
#define MOVIE_CC_PATCH_VA 0x63d8feccu            /* the stock `bl 0x63ad4418` */
#define MOVIE_CC_LITERAL_VA 0x63d8fed0u          /* Align(PC,4) of the redirect */
#define MOVIE_CC_RESUME_THUMB 0x63d8fed5u        /* the next stock BL, Thumb bit set */
#define MODULE_TEXT_LO 0x5f000000u
#define MODULE_TEXT_HI 0x60000000u

/* ---- E9287 M3 sub-gate 1: the movie CC row LutMode -------------------------
 *
 * `FUN_63ad4418` (the first dispatcher callee) selects the row byte through
 * `FUN_63ad396c(mode, ctx)`: mode 0 uses +0x158/+0x15c (SA), mode 2 uses
 * +0x154/+0x156 (CAP), and every other mode (MOV/MON) uses +0x150, or +0x152
 * when `ctx[0x2e] == 1` (split). The table pointer comes from GOT slot
 * 0x645a6d1c, which holds 0x6442d768 in this build (the same object the target
 * profile records as `color_mode_va`). `FUN_63ad4418` then stores that byte to
 * `cc_out + 4`; `FUN_63ad0fc8` reads it and selects `RefAdr[LutMode & 0xf]`
 * (0x64490025 / 0x64490659 / 0x64490cf9) into `cc_out + 0x64`.
 *
 * Stock S-Log3 recording leaves the row at 0xFF (E0612), and the controller
 * then writes `cc_out + 0x68 = 0`: no LUT bank is requested. The module writes
 * a target LutMode only when built with -DMOVIE_CC_LUTMODE=<byte>; it also
 * stages a deterministic 3-plane table into RefAdr[0] so a later dispatch's
 * packer output can be compared byte-for-byte with the offline prediction.
 * Only the two MOV/MON bytes are written, never the SA/CAP rows. The stock
 * bytes are saved and restored on unload, and both objects are identity
 * checked through their GOT slots before any write. */
#define CC_TUNING_GOT_VA 0x645a6d1cu
#define CC_TUNING_ROW_VA 0x6442d768u
#define CC_LUTMODE_MOV 0x150u
#define CC_LUTMODE_MOV_SPLIT 0x152u
#define REFADR0_GOT_VA 0x645a4d64u
#define REFADR0_VA 0x64490025u
#define REFADR0_NODES 405u
#define REFADR0_LEN (REFADR0_NODES * 3u)         /* three planar 405-byte pages */

/* Diagnostic seam: a build with MOVIE_CC_DIAG_EXPECT defines a different push
 * halfword so the precheck must refuse and write nothing (fail-closed receipt). */
#ifdef MOVIE_CC_DIAG_EXPECT
#define EXPECT_PUSH MOVIE_CC_DIAG_EXPECT
#else
#define EXPECT_PUSH STOCK_PUSH
#endif

#define STOCK_PUSH 0xb570u                       /* 70b5: push {r4,r5,r6,lr} */
#define STOCK_MOV_R5 0x4605u                     /* 0546: mov r5,r0 */
#define STOCK_MOV_R4 0x460cu                     /* 0c46: mov r4,r1 */
#define STOCK_W0 0xfaa4f544u                     /* 44f5a4fa: bl 0x63ad4418 */
#define STOCK_W1 0x46214628u                     /* 2846 2146: mov r0,r5; mov r1,r4 */
#define REDIRECT_W0 0xf000f8dfu                  /* df f8 00 f0: ldr.w pc,[pc,#0] */

extern int printk(const char *fmt, ...);
/* Exported by the kernel; GPL-only, hence `license=GPL` in .modinfo. This is
 * the kernel's own quiescence primitive: all other CPUs are stopped inside the
 * stopper before the redirect is rewritten. It does not retire saved PCs
 * of tasks that were preempted inside the window (E0201), which stays an
 * unverified constraint of the approach, not a claim. */
extern int stop_machine(int (*fn)(void *), void *data, const void *cpus);
extern void movie_cc_trampoline(void);
extern volatile u32 movie_cc_hits;
extern volatile u32 movie_cc_ctx;
extern volatile u32 movie_cc_cc;

/* APCS callers: keep the module free of kernel headers (same convention as the
 * E0403/E0407 helper modules). */
static inline void barrier_dsb(void)
{
    __asm__ volatile("dsb" ::: "memory");
}

static inline void barrier_isb(void)
{
    __asm__ volatile("isb" ::: "memory");
}

/* Data clean + invalidate the line holding the redirect and its literal, then
 * invalidate the whole I-cache and the branch predictor, as
 * v7_coherent_kern_range does (MOD_LOADER_V2_DESIGN.md, "Arrivederci kernel
 * placement"). */
static void sync_window(u32 va)
{
    u32 line;

    for (line = va & ~31u; line <= ((va + 7u) & ~31u); line += 32u) {
        __asm__ volatile("mcr p15, 0, %0, c7, c14, 1" :: "r"(line) : "memory");
    }
    barrier_dsb();
    __asm__ volatile("mcr p15, 0, %0, c7, c5, 0" :: "r"(0u) : "memory");   /* ICIALLU */
    barrier_dsb();
    __asm__ volatile("mcr p15, 0, %0, c7, c5, 6" :: "r"(0u) : "memory");   /* BPIALL */
    barrier_dsb();
    barrier_isb();
}

static int window_matches(volatile const u32 *p, const u32 *want)
{
    int i;

    for (i = 0; i < 2; i++) {
        if (p[i] != want[i]) {
            return 0;
        }
    }
    return 1;
}

#ifdef MOVIE_CC_LUTMODE
/* Clean + invalidate the data lines covering [va, va+len). LIRO reads these
 * buffers from the same physical memory through its own mapping. */
static void sync_data_range(u32 va, u32 len)
{
    u32 line;

    for (line = va & ~31u; line < va + len; line += 32u) {
        __asm__ volatile("mcr p15, 0, %0, c7, c14, 1" :: "r"(line) : "memory");
    }
    barrier_dsb();
    barrier_isb();
}

/* Deterministic 3-plane table: plane 0 = dY, plane 1 = dCb, plane 2 = dCr,
 * each a signed 7-bit delta already inside [-64, 63] so no clamp fires.
 * (y, cb, cr) = natural index 81*y + 9*cb + cr; the packer reads the three
 * planes at [n], [n+405], [n+810] and permutes the node. */
static unsigned char ref_delta(unsigned int n, unsigned int plane)
{
    unsigned int y = n / 81u, cb = (n % 81u) / 9u, cr = n % 9u;

    if (plane == 0u) {
        return (unsigned char)((7u * y + 3u * cb + 5u * cr) & 0x3fu);
    }
    if (plane == 1u) {
        return (unsigned char)((3u * n) & 0x3fu);
    }
    return (unsigned char)((5u * n + 11u) & 0x3fu);
}

static unsigned char stock_refadr[REFADR0_LEN];
static unsigned char stock_lutmode[2];
static unsigned char cc_published;

static int lutmode_is_known(unsigned char v)
{
    return v == 0x00u || v == 0x01u || v == 0x02u || v == 0xffu;
}

static int cc_row_matches(unsigned char target)
{
    return *(volatile unsigned char *)(CC_TUNING_ROW_VA + CC_LUTMODE_MOV) == target &&
           *(volatile unsigned char *)(CC_TUNING_ROW_VA + CC_LUTMODE_MOV_SPLIT) == target;
}

static int publish_cc_row(void *data)
{
    unsigned char target = *(const unsigned char *)data;
    volatile unsigned char *base = (volatile unsigned char *)REFADR0_VA;
    unsigned int n, plane;

    for (plane = 0; plane < 3u; plane++) {
        for (n = 0; n < REFADR0_NODES; n++) {
            base[plane * REFADR0_NODES + n] = ref_delta(n, plane);
        }
    }
    *(volatile unsigned char *)(CC_TUNING_ROW_VA + CC_LUTMODE_MOV) = target;
    *(volatile unsigned char *)(CC_TUNING_ROW_VA + CC_LUTMODE_MOV_SPLIT) = target;
    sync_data_range(REFADR0_VA, REFADR0_LEN);
    sync_data_range(CC_TUNING_ROW_VA + CC_LUTMODE_MOV, 4u);
    return 0;
}

static int restore_cc_row(void *data)
{
    volatile unsigned char *base = (volatile unsigned char *)REFADR0_VA;
    unsigned int i;

    (void)data;
    for (i = 0; i < REFADR0_LEN; i++) {
        base[i] = stock_refadr[i];
    }
    *(volatile unsigned char *)(CC_TUNING_ROW_VA + CC_LUTMODE_MOV) = stock_lutmode[0];
    *(volatile unsigned char *)(CC_TUNING_ROW_VA + CC_LUTMODE_MOV_SPLIT) = stock_lutmode[1];
    sync_data_range(REFADR0_VA, REFADR0_LEN);
    sync_data_range(CC_TUNING_ROW_VA + CC_LUTMODE_MOV, 4u);
    return 0;
}
#endif /* MOVIE_CC_LUTMODE */

/* Runs with every other CPU stopped and IRQs disabled on this one: the literal
 * is published before the branch, so no dispatch can observe a torn redirect. */
static int publish_patch(void *data)
{
    const u32 *patch = (const u32 *)data;
    volatile u32 *dst = (volatile u32 *)MOVIE_CC_PATCH_VA;

    dst[1] = patch[1];              /* literal first: the branch is the last word */
    barrier_dsb();
    dst[0] = patch[0];
    sync_window(MOVIE_CC_PATCH_VA);
    return 0;
}

static int restore_stock(void *data)
{
    const u32 stock[2] = { STOCK_W0, STOCK_W1 };
    volatile u32 *dst = (volatile u32 *)MOVIE_CC_PATCH_VA;

    (void)data;
    dst[1] = stock[1];
    barrier_dsb();
    dst[0] = stock[0];
    sync_window(MOVIE_CC_PATCH_VA);
    return 0;
}

static int install(void)
{
    static const u32 stock[2] = { STOCK_W0, STOCK_W1 };
    static u32 patch[2];                /* read by publish_patch under stop_machine */
    u32 tramp = (u32)movie_cc_trampoline;
    volatile u32 *dst = (volatile u32 *)MOVIE_CC_PATCH_VA;

    /* The stock prologue must still be there: the redirect relies on its push
     * having saved the dispatcher's real entry LR. */
    if (*(volatile u16 *)(MOVIE_CC_DISPATCH_VA + 0u) != EXPECT_PUSH ||
        *(volatile u16 *)(MOVIE_CC_DISPATCH_VA + 2u) != STOCK_MOV_R5 ||
        *(volatile u16 *)(MOVIE_CC_DISPATCH_VA + 4u) != STOCK_MOV_R4) {
        printk("FILMCC refuse: dispatcher is not stock\n");
        return -22;                                        /* -EINVAL */
    }
    if (!window_matches(dst, stock)) {
        printk("FILMCC refuse: dispatcher continuation is not stock\n");
        return -22;
    }
    if (((tramp & 1u) == 0u) || (tramp & ~1u) < MODULE_TEXT_LO ||
        (tramp & ~1u) >= MODULE_TEXT_HI) {
        printk("FILMCC refuse: trampoline %08x outside module text\n", tramp);
        return -22;
    }
    patch[0] = REDIRECT_W0;
    patch[1] = tramp;                          /* Thumb bit is part of the target */

#ifdef MOVIE_CC_LUTMODE
    /* E9287: identity-check both objects through their GOT slots before any
     * LIRO write, then stage RefAdr[0] and the MOV/MON LutMode bytes. */
    {
        static unsigned char target = MOVIE_CC_LUTMODE;
        unsigned int i;

        if (*(volatile u32 *)CC_TUNING_GOT_VA != CC_TUNING_ROW_VA) {
            printk("FILMCC refuse: CC tuning row is %08x\n",
                   *(volatile u32 *)CC_TUNING_GOT_VA);
            return -22;
        }
        if (*(volatile u32 *)REFADR0_GOT_VA != REFADR0_VA) {
            printk("FILMCC refuse: RefAdr[0] is %08x\n",
                   *(volatile u32 *)REFADR0_GOT_VA);
            return -22;
        }
        stock_lutmode[0] = *(volatile unsigned char *)(CC_TUNING_ROW_VA + CC_LUTMODE_MOV);
        stock_lutmode[1] = *(volatile unsigned char *)(CC_TUNING_ROW_VA + CC_LUTMODE_MOV_SPLIT);
        if (!lutmode_is_known(stock_lutmode[0]) || !lutmode_is_known(stock_lutmode[1])) {
            printk("FILMCC refuse: unknown LutMode %02x/%02x\n",
                   stock_lutmode[0], stock_lutmode[1]);
            return -22;
        }
        for (i = 0; i < REFADR0_LEN; i++) {
            stock_refadr[i] = *(volatile unsigned char *)(REFADR0_VA + i);
        }
        if (stop_machine(publish_cc_row, &target, 0) != 0 ||
            !cc_row_matches(target)) {
            printk("FILMCC refuse: CC row publish failed\n");
            stop_machine(restore_cc_row, 0, 0);
            return -5;
        }
        for (i = 0; i < REFADR0_LEN; i++) {
            unsigned int plane = i / REFADR0_NODES;
            unsigned int node = i % REFADR0_NODES;

            if (*(volatile unsigned char *)(REFADR0_VA + i) != ref_delta(node, plane)) {
                printk("FILMCC refuse: RefAdr[0] readback at %u\n", i);
                stop_machine(restore_cc_row, 0, 0);
                return -5;
            }
        }
        cc_published = 1u;
        printk("FILMCC cc row=%02x/%02x -> %02x refadr=%08x len=%u\n",
               stock_lutmode[0], stock_lutmode[1], target, REFADR0_VA, REFADR0_LEN);
    }
#endif

    if (stop_machine(publish_patch, patch, 0) != 0) {
        printk("FILMCC refuse: stop_machine failed\n");
#ifdef MOVIE_CC_LUTMODE
        if (cc_published) {
            stop_machine(restore_cc_row, 0, 0);
        }
#endif
        return -5;                                         /* -EIO */
    }

    if (!window_matches(dst, patch)) {
        printk("FILMCC install readback mismatch, restoring\n");
        stop_machine(restore_stock, 0, 0);
#ifdef MOVIE_CC_LUTMODE
        if (cc_published) {
            stop_machine(restore_cc_row, 0, 0);
        }
#endif
        return -5;                                         /* -EIO */
    }
    return 0;
}

#ifdef MOVIE_CC_TRACE
extern void (*movie_cc_trace_hook)(u32, u32, u32);
extern void (*movie_cc_trace_ret_hook)(u32, u32, u32);
extern void (*movie_cc_trace_resume_hook)(u32, u32, u32);

void movie_cc_trace(u32 r0, u32 r1, u32 lr)
{
    static u32 n;

    if (n < 5) {
        n++;
        printk("FILMCC trc n=%u r0=%08x r1=%08x lr=%08x hits=%u\n",
               n, r0, r1, lr, movie_cc_hits);
    }
}

void movie_cc_trace_resume(u32 r0, u32 r4, u32 r5)
{
    static u32 n;

    if (n < 5) {
        n++;
        printk("FILMCC trs n=%u r0=%08x r4=%08x r5=%08x hits=%u\n",
               n, r0, r4, r5, movie_cc_hits);
    }
}

void movie_cc_trace_ret(u32 r0, u32 r5, u32 lr)
{
    static u32 n;

    if (n < 5) {
        n++;
        printk("FILMCC trr n=%u r0=%08x r5=%08x lr=%08x hits=%u ctx=%08x cc=%08x\n",
               n, r0, r5, lr, movie_cc_hits, movie_cc_ctx, movie_cc_cc);
    }
}
#endif

int init_module(void)
{
    u32 tramp = (u32)movie_cc_trampoline & ~1u;
    int rc = install();

    if (rc != 0) {
        printk("FILMCC init failed rc=%d\n", rc);
        return rc;
    }
#ifdef MOVIE_CC_TRACE
    movie_cc_trace_hook = movie_cc_trace;
    movie_cc_trace_ret_hook = movie_cc_trace_ret;
    movie_cc_trace_resume_hook = movie_cc_trace_resume;
#endif
    printk("FILMCC init ok dispatch=%08x redirect=%08x tramp=%08x resume=%08x hits=%08x\n",
           MOVIE_CC_DISPATCH_VA, MOVIE_CC_PATCH_VA, tramp,
           MOVIE_CC_RESUME_THUMB, (u32)&movie_cc_hits);
    return 0;
}

void cleanup_module(void)
{
    static const u32 stock[2] = { STOCK_W0, STOCK_W1 };
    volatile u32 *dst = (volatile u32 *)MOVIE_CC_PATCH_VA;

    stop_machine(restore_stock, 0, 0);
#ifdef MOVIE_CC_LUTMODE
    if (cc_published) {
        stop_machine(restore_cc_row, 0, 0);
    }
#endif
    printk("FILMCC restore hits=%u ctx=%08x cc=%08x ok=%d\n",
           movie_cc_hits, movie_cc_ctx, movie_cc_cc,
           window_matches(dst, stock));
#ifdef MOVIE_CC_LUTMODE
    printk("FILMCC restore row=%02x/%02x\n",
           *(volatile unsigned char *)(CC_TUNING_ROW_VA + CC_LUTMODE_MOV),
           *(volatile unsigned char *)(CC_TUNING_ROW_VA + CC_LUTMODE_MOV_SPLIT));
#endif
}

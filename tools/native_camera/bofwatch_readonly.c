/* bofwatch_readonly: read-only DFE register sampler for the ILCE-6400 (ARM EABI, kernel 3.0).
 *
 * E8158. Opens /dev/mem O_RDONLY|O_SYNC, maps five register pages PROT_READ/MAP_SHARED
 * (0xFC0A0000 DfeTop, 0xFC0A1000 link/receive formatters, 0xFC0A7000 Mwrap,
 * 0xFC0A9000 RdcW0 AIF, 0xFC080000 SyncSeq) and logs a record whenever any of the 16
 * sampled words changes, plus a heartbeat every HEARTBEAT samples, to
 * /tmp_bt/bofwatch.bin for `duration` seconds or until MAX_BYTES are written. It never
 * writes device memory. It detaches with fork + setsid, because the USB debugger stops
 * exec commands after 5 s, and creates /tmp_bt/bofwatch.done when it finishes.
 * No libc: the camera kernel (3.0) is older than a current static glibc accepts.
 *
 * Build (any arm-linux-gnueabi toolchain):
 *   arm-linux-gnueabi-gcc -Os -marm -march=armv7-a -ffreestanding -fno-stack-protector  *     -nostdlib -static -Wl,-e,_start -Wl,--build-id=none -o bofwatch bofwatch_readonly.c
 *   arm-linux-gnueabi-strip bofwatch
 * The E8158 run used GCC 15.2.0 (Ubuntu 15.2.0-16ubuntu1), giving a 1,608-byte binary.
 *
 * usage: bofwatch <duration_s> <interval_us>
 * Record layout: header {magic "BOFW", nwords, duration, interval}; records
 * {sec, nsec, seq, changed, w[16]}; trailer {~magic, status, samples, bytes}.
 */
typedef unsigned int u32;
typedef int s32;

#define SYS_exit 1
#define SYS_fork 2
#define SYS_write 4
#define SYS_open 5
#define SYS_close 6
#define SYS_setsid 66
#define SYS_nanosleep 162
#define SYS_mmap2 192
#define SYS_clock_gettime 263

#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_SYNC 010000
#define PROT_READ 1
#define MAP_SHARED 1
#define CLOCK_MONOTONIC 1

#define MAGIC 0x57464f42u /* "BOFW" */
#define NWORDS 16
#define MAX_BYTES (400u * 1024u)
#define HEARTBEAT 1000u

static s32 sys1(u32 n, u32 a) { register u32 r0 asm("r0") = a; register u32 r7 asm("r7") = n; asm volatile("svc #0" : "+r"(r0) : "r"(r7) : "memory"); return (s32)r0; }
static s32 sys3(u32 n, u32 a, u32 b, u32 c) { register u32 r0 asm("r0") = a; register u32 r1 asm("r1") = b; register u32 r2 asm("r2") = c; register u32 r7 asm("r7") = n; asm volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory"); return (s32)r0; }
static s32 sys6(u32 n, u32 a, u32 b, u32 c, u32 d, u32 e, u32 f) { register u32 r0 asm("r0") = a; register u32 r1 asm("r1") = b; register u32 r2 asm("r2") = c; register u32 r3 asm("r3") = d; register u32 r4 asm("r4") = e; register u32 r5 asm("r5") = f; register u32 r7 asm("r7") = n; asm volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7) : "memory"); return (s32)r0; }

/* Physical pages mapped read-only, and the words sampled from them (page index, byte offset). */
static const u32 pages[5] = { 0xFC0A0000u, 0xFC0A1000u, 0xFC0A7000u, 0xFC0A9000u, 0xFC080000u };
static const unsigned char word_page[NWORDS] = { 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 3, 3, 4, 4 };
static const unsigned short word_off[NWORDS] = {
    0x000, 0x200,              /* DfeTop enables, Mwrap control                       */
    0x3DC, 0x310, 0x210, 0x300, /* bof (LnkSgc0), LnkSgc0 start, RcvSgc0 start, LnkSgc0 enable */
    0x000, 0x040, 0x044, 0x04C, 0x050, 0x054, /* Mwrap0 enable, state/tcnt/status words  */
    0x200, 0x210,              /* RdcW0 AIF arm, cursor                                */
    0x100, 0x104,              /* SyncSeq diagnostic words                             */
};

static const char devmem[] = "/dev/mem";
static const char outpath[] = "/tmp_bt/bofwatch.bin";
static const char donepath[] = "/tmp_bt/bofwatch.done";

void *memcpy(void *d, const void *s, unsigned n) { unsigned char *a = d; const unsigned char *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, unsigned n) { unsigned char *a = d; while (n--) *a++ = (unsigned char)c; return d; }

static u32 parse(const char *s) { u32 v = 0; if (!s) return 0; while (*s >= '0' && *s <= '9') v = v * 10 + (u32)(*s++ - '0'); return v; }

struct rec { u32 sec, nsec, seq, flags; u32 w[NWORDS]; };

void cmain(u32 *sp) {
    u32 argc = sp[0];
    const char **argv = (const char **)(sp + 1);
    u32 duration = argc > 1 ? parse(argv[1]) : 30;
    u32 interval = argc > 2 ? parse(argv[2]) : 500;
    if (duration == 0 || duration > 600) duration = 30;
    if (interval < 100) interval = 100;

    s32 pid = sys1(SYS_fork, 0);
    if (pid != 0) sys1(SYS_exit, pid < 0 ? 2 : 0);   /* parent (or failure) returns at once */
    sys1(SYS_setsid, 0);
    sys1(SYS_close, 0); sys1(SYS_close, 1); sys1(SYS_close, 2);

    s32 out = sys3(SYS_open, (u32)outpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (out < 0) sys1(SYS_exit, 3);
    s32 mem = sys3(SYS_open, (u32)devmem, O_RDONLY | O_SYNC, 0);
    u32 status = 0;
    volatile u32 *map[5];
    if (mem < 0) status = 4;
    for (u32 i = 0; i < 5 && !status; i++) {
        s32 p = sys6(SYS_mmap2, 0, 4096, PROT_READ, MAP_SHARED, (u32)mem, pages[i] >> 12);
        if ((u32)p >= 0xFFFFF001u) status = 5 + i; else map[i] = (volatile u32 *)p;
    }

    struct rec r, prev;
    u32 header[4] = { MAGIC, NWORDS, duration, interval };
    sys3(SYS_write, (u32)out, (u32)header, sizeof header);
    u32 written = sizeof header, seq = 0, since = HEARTBEAT;
    u32 ts[2], start = 0, have_prev = 0;
    u32 sleep_ts[2] = { 0, interval * 1000u };
    sys3(SYS_clock_gettime, CLOCK_MONOTONIC, (u32)ts, 0);
    start = ts[0];

    while (!status) {
        sys3(SYS_clock_gettime, CLOCK_MONOTONIC, (u32)ts, 0);
        if (ts[0] - start >= duration) break;
        for (u32 k = 0; k < NWORDS; k++) r.w[k] = map[word_page[k]][word_off[k] >> 2];
        u32 changed = !have_prev;
        for (u32 k = 0; k < NWORDS && !changed; k++) changed = r.w[k] != prev.w[k];
        if (changed || ++since >= HEARTBEAT) {
            if (written + sizeof r > MAX_BYTES) { status = 1; break; }
            r.sec = ts[0]; r.nsec = ts[1]; r.seq = seq; r.flags = changed ? 1 : 0;
            sys3(SYS_write, (u32)out, (u32)&r, sizeof r);
            written += sizeof r; prev = r; have_prev = 1; since = 0;
        }
        seq++;
        sys3(SYS_nanosleep, (u32)sleep_ts, 0, 0);
    }
    u32 tail[4] = { MAGIC ^ 0xFFFFFFFFu, status, seq, written };
    sys3(SYS_write, (u32)out, (u32)tail, sizeof tail);
    sys1(SYS_close, (u32)out);
    s32 d = sys3(SYS_open, (u32)donepath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (d >= 0) sys1(SYS_close, (u32)d);
    sys1(SYS_exit, status);
}

__attribute__((naked, section(".text.start"))) void _start(void) {
    asm volatile("mov r0, sp\n bl cmain\n b .\n");
}

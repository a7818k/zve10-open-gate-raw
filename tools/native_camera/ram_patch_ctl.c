/* Generic fail-closed RAM patch controller for ILCE-6400 / CXD90045.
 *
 * Reads a declarative .spec file, verifies optional ORIL identity, performs
 * complete read-only preflight across all sites, and commits or restores with
 * single-page 4 KiB mmap + readback + rollback on error.
 *
 * Spec syntax (one directive per line, '#' comments and blank lines allowed):
 *   ORIL <pa_hex> <data_va_hex> <data_sz_hex>
 *   U16 <pa_hex> <stock_hex> <patch_hex>
 *   U32 <pa_hex> <stock_hex> <patch_hex>
 *   BYTES <pa_hex> <stock_hex_bytes> <patch_hex_bytes>   (1..32 bytes, even hex)
 *
 * Usage:
 *   ram_patch_ctl check <spec_file>
 *   ram_patch_ctl apply <spec_file>
 *   ram_patch_ctl restore <spec_file>
 */
#ifndef RAM_PATCH_BARE_ARM
#define _DEFAULT_SOURCE
#define _FILE_OFFSET_BITS 64
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#include <stdint.h>
typedef int ssize_t;
#define O_RDONLY   00000000
#define O_RDWR     00000002
#define O_SYNC     04010000
#define PROT_READ  0x1
#define PROT_WRITE 0x2
#define MAP_SHARED 0x01

static inline long sc1(long n, long a) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7) : "memory", "cc");
    return r0;
}
static inline long sc2(long n, long a, long b) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1) : "memory", "cc");
    return r0;
}
static inline long sc3(long n, long a, long b, long c) {
    register long r7 __asm__("r7") = n, r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r7), "r"(r1), "r"(r2) : "memory", "cc");
    return r0;
}
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    register long r3 __asm__("r3") = d, r4 __asm__("r4") = e, r5 __asm__("r5") = f;
    register long r7 __asm__("r7") = n;
    __asm__ volatile("svc 0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7) : "memory", "cc");
    return r0;
}
static int sys_open(const char *p, int f, int m) { return (int)sc3(5, (long)p, f, m); }
static int sys_close(int fd) { return (int)sc1(6, fd); }
static ssize_t sys_read(int fd, void *b, unsigned n) { return (ssize_t)sc3(3, fd, (long)b, n); }
static ssize_t sys_write(int fd, const void *b, unsigned n) { return (ssize_t)sc3(4, fd, (long)b, n); }
static long sys_mmap2(unsigned len, int prot, int flags, int fd, unsigned pgoff) {
    return sc6(192, 0, (long)len, prot, flags, fd, (long)pgoff);
}
static int sys_munmap(long addr, unsigned len) { return (int)sc2(91, addr, (long)len); }
#endif

#define MAX_SITES      512u
#define MAX_BYTES      32u
#define SPEC_BUF_SIZE  65536u
#define ORIL_MAGIC_0   0xEA00000Au
#define ORIL_MAGIC_1   0x4C49524Fu
#define ORIL_VERSION   0x00000004u

enum site_kind { KIND_U16 = 1, KIND_U32 = 2, KIND_BYTES = 3 };

struct patch_site {
    uint32_t pa;
    uint8_t  kind;
    uint8_t  len;
    uint8_t  wrote;
    uint8_t  stock[MAX_BYTES];
    uint8_t  patched[MAX_BYTES];
};

struct oril_pin {
    int      enabled;
    uint32_t pa;
    uint32_t data_va;
    uint32_t data_sz;
};

static struct patch_site g_sites[MAX_SITES];
static unsigned g_num_sites = 0;
static struct oril_pin g_oril;
static char g_spec_buf[SPEC_BUF_SIZE];

#if defined(RAM_PATCH_HOST_TEST) && !defined(RAM_PATCH_BARE_ARM)
static uint32_t g_host_base = 0u;
#endif

static unsigned str_len(const char *s) {
    unsigned n = 0;
    while (s[n]) n++;
    return n;
}

static int streq_exact(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static int write_all(int fd, const void *buf, unsigned len) {
    const unsigned char *p = (const unsigned char *)buf;
    unsigned off = 0;
    while (off < len) {
#ifdef RAM_PATCH_BARE_ARM
        ssize_t w = sys_write(fd, p + off, len - off);
#else
        ssize_t w = write(fd, p + off, len - off);
#endif
        if (w <= 0) return -1;
        off += (unsigned)w;
    }
    return 0;
}

static void print_str(const char *s) { (void)write_all(1, s, str_len(s)); }

static void print_u32(uint32_t v) {
    char buf[16];
    int n = 0;
    if (v == 0u) {
        buf[n++] = '0';
    } else {
        char rev[16];
        int r = 0;
        while (v > 0u) {
            rev[r++] = (char)('0' + (v % 10u));
            v /= 10u;
        }
        while (r > 0) buf[n++] = rev[--r];
    }
    (void)write_all(1, buf, (unsigned)n);
}

static void print_hex32(uint32_t v) {
    static const char hx[] = "0123456789abcdef";
    char buf[10];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 8; i++) {
        buf[2 + i] = hx[(v >> (28 - i * 4)) & 0xfu];
    }
    (void)write_all(1, buf, 10u);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int parse_hex_u32(const char *s, uint32_t *out) {
    if (!s || !*s) return -1;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    if (!*s) return -1;
    uint64_t val = 0;
    unsigned digits = 0;
    while (*s) {
        int d = hex_nibble(*s++);
        if (d < 0 || ++digits > 8u) return -1;
        val = (val << 4) | (uint32_t)d;
    }
    *out = (uint32_t)val;
    return 0;
}

static int parse_hex_bytes(const char *s, uint8_t *out, unsigned *out_len) {
    unsigned len = str_len(s);
    if (len == 0u || (len & 1u) != 0u || len > MAX_BYTES * 2u) return -1;
    unsigned n = len / 2u;
    for (unsigned i = 0; i < n; i++) {
        int hi = hex_nibble(s[i * 2u]);
        int lo = hex_nibble(s[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n;
    return 0;
}

static int map_page(int mem_fd, uint32_t pa, int writable, void **page_out, uint32_t *off_out) {
    uint32_t paddr = pa & ~0xfffu;
    uint32_t off = pa & 0xfffu;
    int prot = writable ? (PROT_READ | PROT_WRITE) : PROT_READ;
#ifdef RAM_PATCH_BARE_ARM
    long p = sys_mmap2(4096u, prot, MAP_SHARED, mem_fd, paddr >> 12);
    if (p < 0 && p > -4096) return -1;
    *page_out = (void *)(uintptr_t)p;
#else
    if (paddr < g_host_base) return -1;
    off_t foff = (off_t)(paddr - g_host_base);
    void *p = mmap(0, 4096u, prot, MAP_SHARED, mem_fd, foff);
    if (p == MAP_FAILED) return -1;
    *page_out = p;
#endif
    *off_out = off;
    return 0;
}

static void unmap_page(void *page) {
#ifdef RAM_PATCH_BARE_ARM
    (void)sys_munmap((long)(uintptr_t)page, 4096u);
#else
    (void)munmap(page, 4096u);
#endif
}

static int mem_read_u32(int mem_fd, uint32_t pa, uint32_t *out) {
    if ((pa & 3u) != 0u) return -1;
    void *page = 0;
    uint32_t off = 0;
    if (map_page(mem_fd, pa, 0, &page, &off) != 0) return -1;
    *out = *(const volatile uint32_t *)((uintptr_t)page + off);
    unmap_page(page);
    return 0;
}

static int mem_read_site(int mem_fd, const struct patch_site *s, uint8_t *buf) {
    if ((s->pa & 0xfffu) + s->len > 4096u) return -1;
    void *page = 0;
    uint32_t off = 0;
    if (map_page(mem_fd, s->pa, 0, &page, &off) != 0) return -1;
    uintptr_t base = (uintptr_t)page + off;
    if (s->kind == KIND_U16) {
        if (s->pa & 1u) { unmap_page(page); return -1; }
        uint16_t v = *(const volatile uint16_t *)base;
        buf[0] = (uint8_t)(v & 0xffu);
        buf[1] = (uint8_t)((v >> 8) & 0xffu);
    } else if (s->kind == KIND_U32) {
        if (s->pa & 3u) { unmap_page(page); return -1; }
        uint32_t v = *(const volatile uint32_t *)base;
        buf[0] = (uint8_t)(v & 0xffu);
        buf[1] = (uint8_t)((v >> 8) & 0xffu);
        buf[2] = (uint8_t)((v >> 16) & 0xffu);
        buf[3] = (uint8_t)((v >> 24) & 0xffu);
    } else {
        const volatile uint8_t *p = (const volatile uint8_t *)base;
        for (uint8_t i = 0; i < s->len; i++) buf[i] = p[i];
    }
    unmap_page(page);
    return 0;
}

static int mem_write_site(int mem_fd, const struct patch_site *s, const uint8_t *want, int *wrote) {
    if ((s->pa & 0xfffu) + s->len > 4096u) return -1;
    void *page = 0;
    uint32_t off = 0;
    if (map_page(mem_fd, s->pa, 1, &page, &off) != 0) return -1;
    uintptr_t base = (uintptr_t)page + off;
    int rc = 0;
    *wrote = 0;
    if (s->kind == KIND_U16) {
        if (s->pa & 1u) { unmap_page(page); return -1; }
        uint16_t wv = (uint16_t)want[0] | ((uint16_t)want[1] << 8);
        volatile uint16_t *p = (volatile uint16_t *)base;
        if (*p != wv) {
            *p = wv;
#ifdef RAM_PATCH_BARE_ARM
            __asm__ volatile("dsb sy" ::: "memory");
#else
            __sync_synchronize();
#endif
            if (*p != wv) rc = -1;
            else *wrote = 1;
        }
    } else if (s->kind == KIND_U32) {
        if (s->pa & 3u) { unmap_page(page); return -1; }
        uint32_t wv = (uint32_t)want[0] | ((uint32_t)want[1] << 8) |
                      ((uint32_t)want[2] << 16) | ((uint32_t)want[3] << 24);
        volatile uint32_t *p = (volatile uint32_t *)base;
        if (*p != wv) {
            *p = wv;
#ifdef RAM_PATCH_BARE_ARM
            __asm__ volatile("dsb sy" ::: "memory");
#else
            __sync_synchronize();
#endif
            if (*p != wv) rc = -1;
            else *wrote = 1;
        }
    } else {
        volatile uint8_t *p = (volatile uint8_t *)base;
        int diff = 0;
        for (uint8_t i = 0; i < s->len; i++) {
            if (p[i] != want[i]) { diff = 1; break; }
        }
        if (diff) {
            for (uint8_t i = 0; i < s->len; i++) p[i] = want[i];
#ifdef RAM_PATCH_BARE_ARM
            __asm__ volatile("dsb sy" ::: "memory");
#else
            __sync_synchronize();
#endif
            for (uint8_t i = 0; i < s->len; i++) {
                if (p[i] != want[i]) { rc = -1; break; }
            }
            if (rc == 0) *wrote = 1;
        }
    }
    unmap_page(page);
    return rc;
}

static int eq_bytes(const uint8_t *a, const uint8_t *b, unsigned n) {
    for (unsigned i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static void put_u16_le(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_u32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
    dst[2] = (uint8_t)((v >> 16) & 0xffu);
    dst[3] = (uint8_t)((v >> 24) & 0xffu);
}

static int parse_spec_file(const char *path) {
#ifdef RAM_PATCH_BARE_ARM
    int fd = sys_open(path, O_RDONLY, 0);
#else
    int fd = open(path, O_RDONLY);
#endif
    if (fd < 0) return -1;
    unsigned total = 0;
    while (total + 1u < SPEC_BUF_SIZE) {
#ifdef RAM_PATCH_BARE_ARM
        ssize_t r = sys_read(fd, g_spec_buf + total, SPEC_BUF_SIZE - 1u - total);
#else
        ssize_t r = read(fd, g_spec_buf + total, SPEC_BUF_SIZE - 1u - total);
#endif
        if (r < 0) {
#ifdef RAM_PATCH_BARE_ARM
            sys_close(fd);
#else
            close(fd);
#endif
            return -1;
        }
        if (r == 0) break;
        total += (unsigned)r;
    }
#ifdef RAM_PATCH_BARE_ARM
    sys_close(fd);
#else
    close(fd);
#endif
    if (total + 1u >= SPEC_BUF_SIZE) return -1;
    g_spec_buf[total] = '\0';

    g_num_sites = 0;
    g_oril.enabled = 0;

    char *p = g_spec_buf;
    while (*p) {
        char *line = p;
        while (*p && *p != '\n' && *p != '\r') p++;
        if (*p) { *p = '\0'; p++; while (*p == '\n' || *p == '\r') p++; }

        char *toks[6];
        int ntok = 0;
        char *q = line;
        while (*q) {
            while (*q == ' ' || *q == '\t') q++;
            if (!*q || *q == '#') break;
            if (ntok < 6) toks[ntok++] = q;
            else return -1;
            while (*q && *q != ' ' && *q != '\t') q++;
            if (*q) *q++ = '\0';
        }
        if (ntok == 0) continue;

        if (streq_exact(toks[0], "ORIL")) {
            if (ntok != 4) return -1;
            if (parse_hex_u32(toks[1], &g_oril.pa) != 0 ||
                parse_hex_u32(toks[2], &g_oril.data_va) != 0 ||
                parse_hex_u32(toks[3], &g_oril.data_sz) != 0)
                return -1;
            g_oril.enabled = 1;
        } else if (streq_exact(toks[0], "U16")) {
            if (ntok != 4 || g_num_sites >= MAX_SITES) return -1;
            uint32_t pa = 0, st = 0, pt = 0;
            if (parse_hex_u32(toks[1], &pa) != 0 ||
                parse_hex_u32(toks[2], &st) != 0 ||
                parse_hex_u32(toks[3], &pt) != 0 ||
                (pa & 1u) != 0u || st > 0xffffu || pt > 0xffffu)
                return -1;
            struct patch_site *s = &g_sites[g_num_sites++];
            s->pa = pa;
            s->kind = KIND_U16;
            s->len = 2u;
            s->wrote = 0u;
            put_u16_le(s->stock, (uint16_t)st);
            put_u16_le(s->patched, (uint16_t)pt);
        } else if (streq_exact(toks[0], "U32")) {
            if (ntok != 4 || g_num_sites >= MAX_SITES) return -1;
            uint32_t pa = 0, st = 0, pt = 0;
            if (parse_hex_u32(toks[1], &pa) != 0 ||
                parse_hex_u32(toks[2], &st) != 0 ||
                parse_hex_u32(toks[3], &pt) != 0 ||
                (pa & 3u) != 0u)
                return -1;
            struct patch_site *s = &g_sites[g_num_sites++];
            s->pa = pa;
            s->kind = KIND_U32;
            s->len = 4u;
            s->wrote = 0u;
            put_u32_le(s->stock, st);
            put_u32_le(s->patched, pt);
        } else if (streq_exact(toks[0], "BYTES")) {
            if (ntok != 4 || g_num_sites >= MAX_SITES) return -1;
            uint32_t pa = 0;
            unsigned sl = 0, pl = 0;
            struct patch_site *s = &g_sites[g_num_sites++];
            if (parse_hex_u32(toks[1], &pa) != 0 ||
                parse_hex_bytes(toks[2], s->stock, &sl) != 0 ||
                parse_hex_bytes(toks[3], s->patched, &pl) != 0 ||
                sl != pl || (pa & 0xfffu) + sl > 4096u)
                return -1;
            s->pa = pa;
            s->kind = KIND_BYTES;
            s->len = (uint8_t)sl;
            s->wrote = 0u;
        } else {
            return -1;
        }
    }
    return g_num_sites > 0u ? 0 : -1;
}

static int verify_oril(int mem_fd) {
    if (!g_oril.enabled) return 0;
    uint32_t m0 = 0, m1 = 0, ver = 0, dva = 0, dsz = 0;
    if (mem_read_u32(mem_fd, g_oril.pa + 0x00u, &m0) != 0 ||
        mem_read_u32(mem_fd, g_oril.pa + 0x04u, &m1) != 0 ||
        mem_read_u32(mem_fd, g_oril.pa + 0x08u, &ver) != 0 ||
        mem_read_u32(mem_fd, g_oril.pa + 0xB8u, &dva) != 0 ||
        mem_read_u32(mem_fd, g_oril.pa + 0xBCu, &dsz) != 0)
        return -1;
    if (m0 != ORIL_MAGIC_0 || m1 != ORIL_MAGIC_1 || ver != ORIL_VERSION ||
        dva != g_oril.data_va || dsz != g_oril.data_sz)
        return -1;
    return 0;
}

int ram_patch_main(int argc, char **argv) {
    if (argc != 3) return 2;
    const char *cmd = argv[1];
    const char *spec_path = argv[2];
    int mode = 0;
    if (streq_exact(cmd, "check")) mode = 1;
    else if (streq_exact(cmd, "apply")) mode = 2;
    else if (streq_exact(cmd, "restore")) mode = 3;
    else return 2;

    if (parse_spec_file(spec_path) != 0) {
        print_str("STATE=BAD_SPEC\n");
        return 2;
    }

    const char *mem_path = "/dev/mem";
    int flags = (mode == 1) ? (O_RDONLY | O_SYNC) : (O_RDWR | O_SYNC);
#if defined(RAM_PATCH_HOST_TEST) && !defined(RAM_PATCH_BARE_ARM)
    const char *env_img = getenv("RAM_PATCH_IMAGE");
    const char *env_base = getenv("RAM_PATCH_BASE");
    if (env_img && *env_img) mem_path = env_img;
    if (env_base && *env_base) (void)parse_hex_u32(env_base, &g_host_base);
    flags = (mode == 1) ? O_RDONLY : O_RDWR;
#endif

#ifdef RAM_PATCH_BARE_ARM
    int mem_fd = sys_open(mem_path, flags, 0);
#else
    int mem_fd = open(mem_path, flags);
#endif
    if (mem_fd < 0) {
        print_str("STATE=OPEN_ERR\n");
        return 3;
    }

    if (verify_oril(mem_fd) != 0) {
#ifdef RAM_PATCH_BARE_ARM
        sys_close(mem_fd);
#else
        close(mem_fd);
#endif
        print_str("STATE=ORIL_MISMATCH\n");
        return 1;
    }

    /* Phase 1: complete read-only preflight across all sites */
    unsigned n_stock = 0, n_patched = 0;
    for (unsigned i = 0; i < g_num_sites; i++) {
        uint8_t cur[MAX_BYTES];
        if (mem_read_site(mem_fd, &g_sites[i], cur) != 0) {
#ifdef RAM_PATCH_BARE_ARM
            sys_close(mem_fd);
#else
            close(mem_fd);
#endif
            print_str("STATE=READ_ERR idx=");
            print_u32(i);
            print_str("\n");
            return 1;
        }
        int is_st = eq_bytes(cur, g_sites[i].stock, g_sites[i].len);
        int is_pt = eq_bytes(cur, g_sites[i].patched, g_sites[i].len);
        if (!is_st && !is_pt) {
#ifdef RAM_PATCH_BARE_ARM
            sys_close(mem_fd);
#else
            close(mem_fd);
#endif
            print_str("STATE=MISMATCH idx=");
            print_u32(i);
            print_str(" pa=");
            print_hex32(g_sites[i].pa);
            print_str("\n");
            return 1;
        }
        if (is_st) n_stock++;
        if (is_pt) n_patched++;
    }

    if (mode == 1) {
#ifdef RAM_PATCH_BARE_ARM
        sys_close(mem_fd);
#else
        close(mem_fd);
#endif
        if (n_stock == g_num_sites) print_str("STATE=STOCK");
        else if (n_patched == g_num_sites) print_str("STATE=APPLIED");
        else print_str("STATE=MIXED");
        print_str(" sites=");
        print_u32(g_num_sites);
        print_str("\n");
        return 0;
    }

    /* Phase 2: commit with readback and rollback on error */
    int target_patched = (mode == 2);
    unsigned written = 0, unchanged = 0;
    int err = 0;
    for (unsigned i = 0; i < g_num_sites; i++) {
        const uint8_t *want = target_patched ? g_sites[i].patched : g_sites[i].stock;
        int w = 0;
        if (mem_write_site(mem_fd, &g_sites[i], want, &w) != 0) {
            err = 1;
            for (int j = (int)i - 1; j >= 0; j--) {
                if (g_sites[j].wrote) {
                    int rw = 0;
                    const uint8_t *rb = target_patched ? g_sites[j].stock : g_sites[j].patched;
                    (void)mem_write_site(mem_fd, &g_sites[j], rb, &rw);
                }
            }
            print_str("STATE=WRITE_ERR idx=");
            print_u32(i);
            print_str(" rolled_back=1\n");
            break;
        }
        g_sites[i].wrote = (uint8_t)w;
        if (w) written++;
        else unchanged++;
    }

#ifdef RAM_PATCH_BARE_ARM
    sys_close(mem_fd);
#else
    close(mem_fd);
#endif
    if (err) return 1;

    print_str(target_patched ? "STATE=APPLIED written=" : "STATE=STOCK written=");
    print_u32(written);
    print_str(" unchanged=");
    print_u32(unchanged);
    print_str("\n");
    return 0;
}

#ifdef RAM_PATCH_BARE_ARM
__attribute__((naked, noreturn)) void _start(void) {
    __asm__ volatile(
        "ldr r0, [sp]\n\t"
        "add r1, sp, #4\n\t"
        "bic sp, sp, #7\n\t"
        "bl ram_patch_main\n\t"
        "mov r7, #248\n\t"
        "svc 0\n\t"
        "b .\n\t");
}
#else
int main(int argc, char **argv) { return ram_patch_main(argc, argv); }
#endif

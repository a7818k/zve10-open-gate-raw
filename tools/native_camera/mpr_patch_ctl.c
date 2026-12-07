#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_SITES 256
#define MAX_BYTES 64

typedef struct {
    uint32_t off;
    size_t len;
    uint8_t stock[MAX_BYTES];
    uint8_t patch[MAX_BYTES];
} mpr_site_t;

typedef struct {
    char lib_substr[256];
    mpr_site_t sites[MAX_SITES];
    size_t count;
} mpr_spec_t;

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex_bytes(const char *hex, uint8_t *out, size_t *out_len) {
    size_t slen = strlen(hex);
    if (slen == 0 || (slen % 2) != 0 || (slen / 2) > MAX_BYTES) return -1;
    size_t n = slen / 2;
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n;
    return 0;
}

static int parse_u32_hex(const char *s, uint32_t *out) {
    if (!s || !*s) return -1;
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 16);
    if (!end || *end != '\0' || v > 0xFFFFFFFFul) return -1;
    *out = (uint32_t)v;
    return 0;
}

static void put_le16(uint8_t *b, uint16_t v) {
    b[0] = (uint8_t)(v & 0xFFu);
    b[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void put_le32(uint8_t *b, uint32_t v) {
    b[0] = (uint8_t)(v & 0xFFu);
    b[1] = (uint8_t)((v >> 8) & 0xFFu);
    b[2] = (uint8_t)((v >> 16) & 0xFFu);
    b[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static int parse_spec(const char *path, mpr_spec_t *spec) {
    memset(spec, 0, sizeof(*spec));
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;

    char line[512];
    int has_lib = 0;
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        size_t len = strlen(p);
        while (len > 0 && (p[len - 1] == '\n' || p[len - 1] == '\r' || p[len - 1] == ' ' || p[len - 1] == '\t')) {
            p[--len] = '\0';
        }
        if (len == 0 || p[0] == '#') continue;

        char *tok0 = strtok(p, " \t");
        if (!tok0) continue;

        if (strcmp(tok0, "LIB") == 0) {
            char *tok1 = strtok(NULL, " \t");
            if (!tok1 || strlen(tok1) >= sizeof(spec->lib_substr)) {
                fclose(fp);
                return -1;
            }
            strcpy(spec->lib_substr, tok1);
            has_lib = 1;
            continue;
        }

        if (spec->count >= MAX_SITES) {
            fclose(fp);
            return -1;
        }

        char *tok1 = strtok(NULL, " \t");
        char *tok2 = strtok(NULL, " \t");
        char *tok3 = strtok(NULL, " \t");
        if (!tok1 || !tok2 || !tok3 || strtok(NULL, " \t") != NULL) {
            fclose(fp);
            return -1;
        }

        mpr_site_t *st = &spec->sites[spec->count];
        if (parse_u32_hex(tok1, &st->off) != 0) {
            fclose(fp);
            return -1;
        }

        if (strcmp(tok0, "U16") == 0) {
            uint32_t s_val = 0, p_val = 0;
            if (parse_u32_hex(tok2, &s_val) != 0 || parse_u32_hex(tok3, &p_val) != 0 ||
                s_val > 0xFFFFu || p_val > 0xFFFFu) {
                fclose(fp);
                return -1;
            }
            st->len = 2;
            put_le16(st->stock, (uint16_t)s_val);
            put_le16(st->patch, (uint16_t)p_val);
        } else if (strcmp(tok0, "U32") == 0) {
            uint32_t s_val = 0, p_val = 0;
            if (parse_u32_hex(tok2, &s_val) != 0 || parse_u32_hex(tok3, &p_val) != 0) {
                fclose(fp);
                return -1;
            }
            st->len = 4;
            put_le32(st->stock, s_val);
            put_le32(st->patch, p_val);
        } else if (strcmp(tok0, "BYTES") == 0) {
            size_t slen = 0, plen = 0;
            if (parse_hex_bytes(tok2, st->stock, &slen) != 0 ||
                parse_hex_bytes(tok3, st->patch, &plen) != 0 ||
                slen != plen || slen == 0) {
                fclose(fp);
                return -1;
            }
            st->len = slen;
        } else {
            fclose(fp);
            return -1;
        }
        spec->count++;
    }

    fclose(fp);
    return (has_lib && spec->count > 0) ? 0 : -1;
}

static int find_lib_base(pid_t pid, const char *substr, uint32_t *base_va) {
    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int)pid);
    FILE *fp = fopen(maps_path, "r");
    if (!fp) return -1;

    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long start = 0, end = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) continue;
        if (strstr(perms, "r-xp") != NULL && strstr(line, substr) != NULL) {
            *base_va = (uint32_t)start;
            found = 1;
            break;
        }
    }
    fclose(fp);
    return found ? 0 : -1;
}

static int ptrace_read_mem(pid_t pid, uint32_t va, uint8_t *buf, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        uint32_t cur = va + (uint32_t)pos;
        uint32_t aligned = cur & ~3u;
        uint32_t skip = cur & 3u;
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)aligned, 0);
        if (word == -1 && errno != 0) return -1;
        uint8_t tmp[4];
        memcpy(tmp, &word, 4);
        size_t take = 4u - skip;
        if (take > (len - pos)) take = len - pos;
        memcpy(buf + pos, tmp + skip, take);
        pos += take;
    }
    return 0;
}

static int ptrace_write_mem(pid_t pid, uint32_t va, const uint8_t *buf, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        uint32_t cur = va + (uint32_t)pos;
        uint32_t aligned = cur & ~3u;
        uint32_t skip = cur & 3u;
        size_t take = 4u - skip;
        if (take > (len - pos)) take = len - pos;

        long word = 0;
        if (skip != 0 || take != 4u) {
            errno = 0;
            word = ptrace(PTRACE_PEEKDATA, pid, (void *)(uintptr_t)aligned, 0);
            if (word == -1 && errno != 0) return -1;
        }
        uint8_t tmp[4];
        memcpy(tmp, &word, 4);
        memcpy(tmp + skip, buf + pos, take);
        memcpy(&word, tmp, 4);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)(uintptr_t)aligned, (void *)word) != 0) {
            return -1;
        }
        pos += take;
    }
    return 0;
}

static void print_hex(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        printf("%02x", buf[i]);
    }
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <check|apply|restore> <pid> <spec_path>\n", argv[0]);
        return 2;
    }

    const char *mode = argv[1];
    int is_check = (strcmp(mode, "check") == 0);
    int is_apply = (strcmp(mode, "apply") == 0);
    int is_restore = (strcmp(mode, "restore") == 0);
    if (!is_check && !is_apply && !is_restore) {
        fprintf(stderr, "Invalid mode: %s\n", mode);
        return 2;
    }

    char *end_pid = NULL;
    long pid_l = strtol(argv[2], &end_pid, 10);
    if (!end_pid || *end_pid != '\0' || pid_l <= 0) {
        printf("STATE=BAD_SPEC\n");
        return 1;
    }
    pid_t pid = (pid_t)pid_l;

    mpr_spec_t spec;
    if (parse_spec(argv[3], &spec) != 0) {
        printf("STATE=BAD_SPEC\n");
        return 1;
    }

    uint32_t base_va = 0;
    if (find_lib_base(pid, spec.lib_substr, &base_va) != 0) {
        printf("STATE=NO_MAP\n");
        return 1;
    }

    if (ptrace(PTRACE_ATTACH, pid, 0, 0) != 0) {
        printf("STATE=ATTACH_ERR errno=%d\n", errno);
        return 1;
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        ptrace(PTRACE_DETACH, pid, 0, 0);
        printf("STATE=WAIT_ERR errno=%d\n", errno);
        return 1;
    }

    int rc = 1;
    size_t n_stock = 0;
    size_t n_applied = 0;
    uint8_t cur[MAX_BYTES];

    /* Preflight all sites before any write */
    for (size_t i = 0; i < spec.count; i++) {
        const mpr_site_t *st = &spec.sites[i];
        uint32_t va = base_va + st->off;
        if (ptrace_read_mem(pid, va, cur, st->len) != 0) {
            printf("STATE=READ_ERR idx=%u off=0x%08x\n", (unsigned)i, st->off);
            goto detach;
        }
        int m_stock = (memcmp(cur, st->stock, st->len) == 0);
        int m_patch = (memcmp(cur, st->patch, st->len) == 0);
        if (!m_stock && !m_patch) {
            printf("STATE=MISMATCH idx=%u off=0x%08x got=", (unsigned)i, st->off);
            print_hex(cur, st->len);
            printf("\n");
            goto detach;
        }
        if (m_stock) n_stock++;
        if (m_patch) n_applied++;
    }

    if (is_check) {
        if (n_stock == spec.count) {
            printf("STATE=STOCK sites=%u\n", (unsigned)spec.count);
        } else if (n_applied == spec.count) {
            printf("STATE=APPLIED sites=%u\n", (unsigned)spec.count);
        } else {
            printf("STATE=MIXED stock=%u applied=%u\n", (unsigned)n_stock, (unsigned)n_applied);
        }
        rc = 0;
        goto detach;
    }

    size_t written = 0;
    size_t unchanged = 0;
    for (size_t i = 0; i < spec.count; i++) {
        const mpr_site_t *st = &spec.sites[i];
        uint32_t va = base_va + st->off;
        const uint8_t *target = is_apply ? st->patch : st->stock;
        if (ptrace_read_mem(pid, va, cur, st->len) != 0) {
            printf("STATE=READ_ERR idx=%u off=0x%08x\n", (unsigned)i, st->off);
            goto detach;
        }
        if (memcmp(cur, target, st->len) == 0) {
            unchanged++;
            continue;
        }
        if (ptrace_write_mem(pid, va, target, st->len) != 0) {
            printf("STATE=WRITE_ERR idx=%u off=0x%08x errno=%d\n", (unsigned)i, st->off, errno);
            goto detach;
        }
        if (ptrace_read_mem(pid, va, cur, st->len) != 0 || memcmp(cur, target, st->len) != 0) {
            printf("STATE=VERIFY_ERR idx=%u off=0x%08x\n", (unsigned)i, st->off);
            goto detach;
        }
        written++;
    }

    printf("STATE=%s written=%u unchanged=%u\n",
           is_apply ? "APPLIED" : "STOCK",
           (unsigned)written,
           (unsigned)unchanged);
    rc = 0;

detach:
    ptrace(PTRACE_DETACH, pid, 0, 0);
    return rc;
}

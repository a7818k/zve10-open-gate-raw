#include <stdint.h>
#include <stddef.h>

void *memset(void *destination, int byte, size_t count) {
    volatile unsigned char *bytes = destination;
    for (size_t i = 0; i < count; ++i) bytes[i] = (unsigned char)byte;
    return destination;
}

enum {
    SYS_EXIT = 1, SYS_FORK = 2, SYS_READ = 3, SYS_WRITE = 4, SYS_OPEN = 5, SYS_CLOSE = 6,
    SYS_KILL = 37, SYS_MUNMAP = 91, SYS_WAIT4 = 114, SYS_NANOSLEEP = 162,
    SYS_POLL = 168, SYS_MMAP2 = 192, SYS_CLOCK_GETTIME = 263, SYS_SOCKET = 281,
    SYS_BIND = 282, SYS_CONNECT = 283, SYS_LISTEN = 284, SYS_ACCEPT = 285, SYS_SENDTO = 290,
    FRAME = 4096, MAGIC = 0x44343641, OP_PING = 13, OP_READ_WORD = 32,
    OP_SNAPSHOT = 33, OP_GATE_TEST = 34, OP_ISP_ROUTE_TRACE = 35, DEBUG_PORT = 4642,
    DFE_BASE = 0xfc0a0000, DFE_MAP_SIZE = 0xa000,
    BRIDGE_SET = 0x0200, BRIDGE_CLEAR = 0x0204, OFMT0 = 1, MWRAP0 = 16,
    RECEIVE = 0x1210, LINK = 0x1310, LINK_BOF = 0x13dc,
    MWRAP_ENABLE = 0x7000, MWRAP_COUNT0 = 0x7044, MWRAP_COUNT1 = 0x7054,
    WRITER = 0x9204, WRITER_CURSOR = 0x9210,
    ACTIVE = 1U << 16, WRITER_BUSY = 1U << 31,
};

struct endpoint {
    uint16_t family, port;
    uint32_t address;
    uint32_t pad[2];
};

struct packet {
    uint32_t magic;
    uint16_t version, op;
    uint32_t id;
    int32_t status;
    uint32_t length, flags, arg0, arg1;
    uint32_t data[(FRAME - 32) / 4];
};

struct pollfd { int32_t fd; int16_t interests, events; };
struct timespec { int32_t seconds, nanoseconds; };

struct observation {
    uint32_t samples, elapsed_us, gates_first, gates_last;
    uint32_t receive_active, link_active, bof_seen, mwrap_enabled;
    uint32_t mwrap0_first, mwrap0_last, mwrap0_changed_bits, mwrap1_changed_bits;
    uint32_t writer_busy, writer_first, writer_last;
};

#if !defined(HOST_IPV4)
#error HOST_IPV4 must name the authorized peer in sockaddr byte order
#endif

static int32_t call(uint32_t nr, uint32_t a0, uint32_t a1, uint32_t a2,
                    uint32_t a3, uint32_t a4, uint32_t a5) {
    register uint32_t r0 __asm__("r0") = a0;
    register uint32_t r1 __asm__("r1") = a1;
    register uint32_t r2 __asm__("r2") = a2;
    register uint32_t r3 __asm__("r3") = a3;
    register uint32_t r4 __asm__("r4") = a4;
    register uint32_t r5 __asm__("r5") = a5;
    register uint32_t r7 __asm__("r7") = nr;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7) : "memory");
    return (int32_t)r0;
}

#define PTR(p) ((uint32_t)(uintptr_t)(p))
#define SYS(n, a, b, c) call(n, a, b, c, 0, 0, 0)

static int is_allowed_word(uint32_t address) {
    static const uint32_t words[] = {
        0xfc0a0000, 0xfc0a0014, 0xfc0a002c, 0xfc0a0200,
        0xfc0a1110, 0xfc0a1210, 0xfc0a1310, 0xfc0a130c, 0xfc0a13dc,
        0xfc0a3210, 0xfc0a7000, 0xfc0a7044, 0xfc0a7054,
        0xfc0a9200, 0xfc0a9204, 0xfc0a9210, 0xfc0a9220,
        0xfc0f0080, 0xfc0f00b0, 0xfc0f0180,
        0xf3002380, 0xf3002384, 0xf3002390, 0xf3102204, 0xf3102210,
        0xf3120200, 0xf3120210, 0xf3120300, 0xf3120310, 0xf3120400, 0xf3120410,
    };
    for (unsigned i = 0; i < sizeof(words) / sizeof(words[0]); ++i) {
        if (words[i] == address) return 1;
    }
    return 0;
}

static int read_word(uint32_t address, uint32_t *value) {
    if (!is_allowed_word(address)) return -13;
    int fd = SYS(SYS_OPEN, PTR("/dev/mem"), 0x101000, 0);
    if (fd < 0) return fd;
    int32_t map = call(SYS_MMAP2, 0, 4096, 1, 1, (uint32_t)fd, address >> 12);
    SYS(SYS_CLOSE, (uint32_t)fd, 0, 0);
    if ((uint32_t)map >= 0xfffff001U) return map;
    *value = *(const volatile uint32_t *)(uintptr_t)((uint32_t)map + (address & 4095));
    SYS(SYS_MUNMAP, (uint32_t)map, 4096, 0);
    return 0;
}

static uint32_t uptime_us(void) {
    struct timespec time = {0};
    SYS(SYS_CLOCK_GETTIME, 1, PTR(&time), 0);
    return (uint32_t)time.seconds * 1000000U + (uint32_t)time.nanoseconds / 1000U;
}

static void sleep_ms(uint32_t ms) {
    struct timespec delay = {0, (int32_t)(ms * 1000000U)};
    struct timespec remaining;
    while (SYS(SYS_NANOSLEEP, PTR(&delay), PTR(&remaining), 0) == -4) delay = remaining;
}

static uint32_t get(volatile uint32_t *dfe, uint32_t offset) {
    return dfe[offset / sizeof(*dfe)];
}

static void command(volatile uint32_t *dfe, uint32_t offset, uint32_t mask) {
    dfe[offset / sizeof(*dfe)] = mask;
    __asm__ volatile("dsb sy" ::: "memory");
}

static void observe(volatile uint32_t *dfe, struct observation *obs, uint32_t duration_ms) {
    const uint32_t count_mask = (1U << 25) - 1U;
    uint32_t start = uptime_us();
    uint32_t mwrap1_first = get(dfe, MWRAP_COUNT1) & count_mask;
    *obs = (struct observation){
        .gates_first = get(dfe, BRIDGE_SET),
        .mwrap_enabled = get(dfe, MWRAP_ENABLE) & 1U,
        .mwrap0_first = get(dfe, MWRAP_COUNT0) & count_mask,
        .writer_first = get(dfe, WRITER_CURSOR),
    };
    do {
        ++obs->samples;
        obs->receive_active += (get(dfe, RECEIVE) & ACTIVE) != 0;
        obs->link_active += (get(dfe, LINK) & ACTIVE) != 0;
        obs->bof_seen |= get(dfe, LINK_BOF) & 1U;
        obs->mwrap0_last = get(dfe, MWRAP_COUNT0) & count_mask;
        obs->mwrap0_changed_bits |= obs->mwrap0_last ^ obs->mwrap0_first;
        obs->mwrap1_changed_bits |= (get(dfe, MWRAP_COUNT1) & count_mask) ^ mwrap1_first;
        obs->writer_busy |= (get(dfe, WRITER) & WRITER_BUSY) != 0;
        obs->gates_last = get(dfe, BRIDGE_SET);
        if (obs->gates_first != obs->gates_last) break;
        sleep_ms(1);
        obs->elapsed_us = uptime_us() - start;
    } while (obs->elapsed_us < duration_ms * 1000U && obs->samples < 150);
    obs->writer_last = get(dfe, WRITER_CURSOR);
}

static int sample_dfe(uint32_t gate, struct observation *obs) {
    if (gate != 0 && gate != MWRAP0 && gate != OFMT0) return -22;
    int fd = SYS(SYS_OPEN, PTR("/dev/mem"), 0x101000 | (gate ? 2U : 0U), 0);
    if (fd < 0) return fd;
    int32_t map = call(SYS_MMAP2, 0, DFE_MAP_SIZE, gate ? 3U : 1U, 1, (uint32_t)fd, DFE_BASE >> 12);
    SYS(SYS_CLOSE, (uint32_t)fd, 0, 0);
    if ((uint32_t)map >= 0xfffff001U) return map;
    volatile uint32_t *dfe = (volatile uint32_t *)(uintptr_t)(uint32_t)map;
    int result = 0;
    observe(dfe, obs, 90);
    if (gate) {
        uint32_t expected = OFMT0 | MWRAP0;
        if ((obs->gates_first & expected) != expected || obs->gates_last != obs->gates_first ||
            obs->bof_seen || !obs->mwrap0_changed_bits || obs->writer_busy) {
            result = -16;
        } else {
            uint32_t start = uptime_us();
            int watchdog = SYS(SYS_FORK, 0, 0, 0);
            if (!watchdog) {
                sleep_ms(150);
                command(dfe, BRIDGE_SET, gate);
                SYS(SYS_EXIT, 0, 0, 0);
                __builtin_unreachable();
            }
            if (watchdog < 0) {
                result = watchdog;
            } else {
                if (uptime_us() - start < 20000U && get(dfe, BRIDGE_SET) == obs->gates_first) {
                    command(dfe, BRIDGE_CLEAR, gate);
                    observe(dfe, obs + 1, 70);
                    command(dfe, BRIDGE_SET, gate);
                    if (!(get(dfe, BRIDGE_SET) & gate)) result = -5;
                } else {
                    result = -16;
                }
                if (result != -5) SYS(SYS_KILL, (uint32_t)watchdog, 9, 0);
                while (SYS(SYS_WAIT4, (uint32_t)watchdog, 0, 0) == -4) {}
                observe(dfe, obs + 2, 90);
            }
        }
    }
    SYS(SYS_MUNMAP, (uint32_t)map, DFE_MAP_SIZE, 0);
    return result;
}

/* Passive sample of the stock shutter route, from the first busy writer. */
static int trace_isp_route(uint32_t *report) {
    static const struct {
        uint32_t page;
        uint16_t offsets[12];
        uint8_t count;
    } groups[] = {
        {0xfc0a0000, {0x000, 0x150, 0x154, 0x15c, 0x160, 0x164, 0x178, 0x180, 0x184, 0x200}, 10},
        {0xfc0a1000, {0x110, 0x210, 0x310, 0x3dc, 0x410}, 5},
        {0xfc0a7000, {0x000, 0x044, 0x054, 0x064, 0x068}, 5},
        {0xf3120000, {0x038, 0x210, 0x310, 0x410}, 4},
        {0xf3122000, {0x000, 0x130, 0x138, 0x144, 0x148, 0x160}, 6},
        {0xf3123000, {0x000, 0x130, 0x138, 0x144, 0x148, 0x160}, 6},
        {0xf3002000, {0x380, 0x384, 0x390, 0x3a0, 0x3a4, 0x3a8, 0x3ac}, 7},
        {0xf3102000, {0x204, 0x210, 0x384, 0x390, 0x3a0}, 5},
        {0xf3020000, {0x284, 0x304, 0x384, 0x404, 0x484}, 5},
        {0xfc0a9000, {0x204, 0x210}, 2},
    };
    const uint32_t group_count = sizeof(groups) / sizeof(groups[0]);
    volatile uint32_t *maps[sizeof(groups) / sizeof(groups[0])];
    int fd = SYS(SYS_OPEN, PTR("/dev/mem"), 0x101000, 0);
    if (fd < 0) return fd;
    uint32_t mapped = 0;
    int result = 0;
    uint32_t *out = report + 2;
    for (; mapped < group_count; ++mapped) {
        int32_t map = call(SYS_MMAP2, 0, 4096, 1, 1, (uint32_t)fd, groups[mapped].page >> 12);
        if ((uint32_t)map >= 0xfffff001U) {
            result = map;
            break;
        }
        maps[mapped] = (volatile uint32_t *)(uintptr_t)(uint32_t)map;
    }
    SYS(SYS_CLOSE, (uint32_t)fd, 0, 0);
    if (!result) {
        uint32_t start = uptime_us();
        for (uint32_t phase = 0; phase < 3; ++phase) {
            if (phase) {
                uint32_t busy;
                do {
                    /* FOPD writers also run in preview. Trigger on the still ISP writers. */
                    busy = get(maps[6], 0x384) | get(maps[7], 0x384);
                    if (((busy & WRITER_BUSY) != 0) == (phase == 1U)) break;
                    if (uptime_us() - start >= 48000000U) {
                        result = -110;
                        break;
                    }
                    sleep_ms(1);
                } while (1);
                if (result) break;
            }
            *out++ = uptime_us() - start;
            for (uint32_t group = 0; group < group_count; ++group) {
                for (uint32_t i = 0; i < groups[group].count; ++i) {
                    *out++ = groups[group].page + groups[group].offsets[i];
                    *out++ = get(maps[group], groups[group].offsets[i]);
                }
            }
            ++report[0];
        }
    }
    for (uint32_t i = 0; i < mapped; ++i) SYS(SYS_MUNMAP, PTR(maps[i]), 4096, 0);
    report[1] = (uint32_t)(out - report);
    return result;
}

static int receive_frame(int fd, struct packet *packet) {
    uint32_t offset = 0;
    while (offset < FRAME) {
        struct pollfd ready = {fd, 1, 0};
        if (SYS(SYS_POLL, PTR(&ready), 1, 1500) <= 0) return 0;
        int n = SYS(SYS_READ, (uint32_t)fd, PTR(packet) + offset, FRAME - offset);
        if (n <= 0) return 0;
        offset += (uint32_t)n;
    }
    return 1;
}

static int send_frame(int fd, const struct packet *packet) {
    uint32_t sent = 0;
    while (sent < FRAME) {
        int n = call(SYS_SENDTO, (uint32_t)fd, PTR(packet) + sent, FRAME - sent, 0x4000, 0, 0);
        if (n <= 0) return 0;
        sent += (uint32_t)n;
    }
    return 1;
}

static void serve(int fd) {
    static struct packet request, reply;
    if (!receive_frame(fd, &request) || request.magic != MAGIC || request.version != 1 || request.length) return;
    reply.magic = MAGIC;
    reply.version = 1;
    reply.op = request.op;
    reply.id = request.id;
    reply.arg0 = request.arg0;
    reply.length = 0;
    reply.status = -38;
    reply.data[0] = 0;
    if (request.op == OP_PING) {
        reply.status = 0;
        reply.data[0] = 0x474e4f50; /* Protocol payload "PONG". */
        reply.length = 4;
    } else if (request.op == OP_READ_WORD) {
        reply.status = read_word(request.arg0, reply.data);
        if (!reply.status) reply.length = 4;
    } else if (request.op == OP_SNAPSHOT || (request.op == OP_GATE_TEST && request.arg0)) {
        struct observation report[3] = {0};
        uint32_t gate = request.op == OP_GATE_TEST ? request.arg0 : 0;
        reply.status = sample_dfe(gate, report);
        uint32_t count = gate ? 3U : 1U;
        reply.length = count * sizeof(report[0]);
        const unsigned char *source = (const unsigned char *)report;
        unsigned char *destination = (unsigned char *)reply.data;
        for (uint32_t i = 0; i < reply.length; ++i) destination[i] = source[i];
    } else if (request.op == OP_ISP_ROUTE_TRACE) {
        reply.data[1] = 2;
        reply.status = trace_isp_route(reply.data);
        reply.length = reply.data[1] * sizeof(reply.data[0]);
    }
    send_frame(fd, &reply);
}

static int check_loopback(void) {
    static struct packet packet = {.magic = MAGIC, .version = 1, .op = OP_PING, .id = 1};
    struct endpoint peer = {2, __builtin_bswap16(DEBUG_PORT), 0x0100007f, {0, 0}};
    int sock = SYS(SYS_SOCKET, 2, 1, 0);
    if (sock < 0 || SYS(SYS_CONNECT, (uint32_t)sock, PTR(&peer), sizeof(peer)) < 0 ||
        !send_frame(sock, &packet) || !receive_frame(sock, &packet)) return 1;
    SYS(SYS_CLOSE, (uint32_t)sock, 0, 0);
    if (packet.magic != MAGIC || packet.version != 1 || packet.op != OP_PING ||
        packet.id != 1 || packet.status || packet.length != 4 || packet.data[0] != 0x474e4f50) return 2;
    static const char message[] = "TCP_LOOPBACK_PONG\n";
    SYS(SYS_WRITE, 1, PTR(message), sizeof(message) - 1);
    return 0;
}

__attribute__((used, noreturn)) static void run(const uint32_t *stack) {
    if (stack[0] > 1) {
        SYS(SYS_EXIT, (uint32_t)check_loopback(), 0, 0);
        __builtin_unreachable();
    }
    int sock = SYS(SYS_SOCKET, 2, 1, 0);
    struct endpoint local = {2, __builtin_bswap16(DEBUG_PORT), 0, {0, 0}};
    if (sock >= 0 && SYS(SYS_BIND, (uint32_t)sock, PTR(&local), sizeof(local)) == 0 &&
        SYS(SYS_LISTEN, (uint32_t)sock, 2, 0) == 0) {
        static const char ready[] = "TCP_PROBE_READY\n";
        SYS(SYS_WRITE, 1, PTR(ready), sizeof(ready) - 1);
        for (;;) {
            struct endpoint peer;
            uint32_t length = sizeof(peer);
            int fd = SYS(SYS_ACCEPT, (uint32_t)sock, PTR(&peer), PTR(&length));
            if (fd < 0) continue;
            if (peer.address == HOST_IPV4 || peer.address == 0x0100007f) serve(fd);
            SYS(SYS_CLOSE, (uint32_t)fd, 0, 0);
        }
    }
    SYS(SYS_EXIT, 1, 0, 0);
    __builtin_unreachable();
}

__attribute__((naked)) void _start(void) { __asm__ volatile("mov r0, sp\nb run"); }

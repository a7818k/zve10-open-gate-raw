/*
 * uvc_shoot_probe.c - Read-only Shooting-mode GET_JPEG diagnostic probe
 *
 * Direct Linux ARMv7-A EABI syscalls (svc 0) - standalone, zero libc dependencies.
 * Zero /dev/mem access, zero USB/gadget changes, zero dmm_set_alloc_rule calls.
 *
 * Phase A: Passive poll (5x GET_JPEG, 40 ms interval, no SET_PATH).
 * Phase B: If Phase A gets 0 ready frames, SET_PATH(1, 30, 1280, 5, 300, 5000),
 *          poll GET_JPEG 15x (40 ms interval), then unconditionally SET_PATH(0).
 */

#define SYS_exit            1
#define SYS_write           4
#define SYS_open            5
#define SYS_close           6
#define SYS_ioctl           54
#define SYS_nanosleep       162
#define SYS_mmap2           192

#define O_RDWR      2
#define PROT_READ   1
#define PROT_WRITE  2
#define MAP_SHARED  1

#define QUEUE_SCALAR_SYNC 0x01670464
#define QUEUE_SCALAR      0x0167046a
#define QUEUE_DMM         0x0061003c

struct timespec {
    long tv_sec;
    long tv_nsec;
};

static inline int sys_open(const char *path, int flags, int mode) {
    register int r0 __asm__("r0") = (int)path;
    register int r1 __asm__("r1") = flags;
    register int r2 __asm__("r2") = mode;
    register int r7 __asm__("r7") = SYS_open;
    __asm__ __volatile__("svc 0" : "=r"(r0) : "r"(r0), "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}

static inline int sys_close(int fd) {
    register int r0 __asm__("r0") = fd;
    register int r7 __asm__("r7") = SYS_close;
    __asm__ __volatile__("svc 0" : "=r"(r0) : "r"(r0), "r"(r7) : "memory");
    return r0;
}

static inline int sys_write(int fd, const void *buf, int count) {
    register int r0 __asm__("r0") = fd;
    register int r1 __asm__("r1") = (int)buf;
    register int r2 __asm__("r2") = count;
    register int r7 __asm__("r7") = SYS_write;
    __asm__ __volatile__("svc 0" : "=r"(r0) : "r"(r0), "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}

static inline int sys_ioctl(int fd, unsigned long req, void *arg) {
    register int r0 __asm__("r0") = fd;
    register int r1 __asm__("r1") = (int)req;
    register int r2 __asm__("r2") = (int)arg;
    register int r7 __asm__("r7") = SYS_ioctl;
    __asm__ __volatile__("svc 0" : "=r"(r0) : "r"(r0), "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}

static inline int sys_nanosleep(const struct timespec *req, struct timespec *rem) {
    register int r0 __asm__("r0") = (int)req;
    register int r1 __asm__("r1") = (int)rem;
    register int r7 __asm__("r7") = SYS_nanosleep;
    __asm__ __volatile__("svc 0" : "=r"(r0) : "r"(r0), "r"(r1), "r"(r7) : "memory");
    return r0;
}

static inline void *sys_mmap2(void *addr, unsigned long length, int prot, int flags, int fd, unsigned long pgoff) {
    register int r0 __asm__("r0") = (int)addr;
    register int r1 __asm__("r1") = (int)length;
    register int r2 __asm__("r2") = prot;
    register int r3 __asm__("r3") = flags;
    register int r4 __asm__("r4") = fd;
    register int r5 __asm__("r5") = (int)pgoff;
    register int r7 __asm__("r7") = SYS_mmap2;
    __asm__ __volatile__("svc 0" : "=r"(r0) : "r"(r0), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7) : "memory");
    return (void *)r0;
}

static inline void sys_exit(int code) {
    register int r0 __asm__("r0") = code;
    register int r7 __asm__("r7") = SYS_exit;
    __asm__ __volatile__("svc 0" : : "r"(r0), "r"(r7) : "memory");
    while (1) {}
}

void *memset(void *s, int c, unsigned int n) {
    char *p = (char *)s;
    while (n--) *p++ = (char)c;
    return s;
}

static void sleep_ms(unsigned int ms) {
    struct timespec ts;
    ts.tv_sec = (long)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
    sys_nanosleep(&ts, 0);
}

static void print_str(const char *s) {
    int len = 0;
    while (s[len]) len++;
    sys_write(1, s, len);
}

static void print_int(int v) {
    char buf[16];
    int i = 0;
    if (v < 0) {
        sys_write(1, "-", 1);
        v = -v;
    }
    if (v == 0) {
        sys_write(1, "0", 1);
        return;
    }
    while (v > 0) {
        buf[i++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (int j = 0; j < i / 2; j++) {
        char tmp = buf[j];
        buf[j] = buf[i - 1 - j];
        buf[i - 1 - j] = tmp;
    }
    sys_write(1, buf, i);
}

static void print_uint(unsigned int v) {
    char buf[16];
    int i = 0;
    if (v == 0) {
        sys_write(1, "0", 1);
        return;
    }
    while (v > 0) {
        buf[i++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    for (int j = 0; j < i / 2; j++) {
        char tmp = buf[j];
        buf[j] = buf[i - 1 - j];
        buf[i - 1 - j] = tmp;
    }
    sys_write(1, buf, i);
}

static void print_hex(unsigned int val) {
    char buf[11];
    buf[0] = '0';
    buf[1] = 'x';
    const char hex_chars[] = "0123456789abcdef";
    for (int i = 7; i >= 0; i--) {
        buf[2 + (7 - i)] = hex_chars[(val >> (i * 4)) & 0xf];
    }
    buf[10] = '\0';
    sys_write(1, buf, 10);
}

/* OSAL /dev/uipc */
static int uipc_fd = -1;
static unsigned int g_reply_qid = 0;

static int osal_valloc_msg(unsigned int qid, void **p_msg, unsigned int size) {
    struct { void **msg_pptr; unsigned int size; unsigned int wait_flag; } val_sub;
    val_sub.msg_pptr = p_msg;
    val_sub.size = size;
    val_sub.wait_flag = 1;

    struct { unsigned int qid; void *sub_ptr; } val_req;
    val_req.qid = qid;
    val_req.sub_ptr = &val_sub;

    return sys_ioctl(uipc_fd, 0x8000000a, &val_req);
}

static int osal_free_msg(unsigned int qid, void *msg) {
    struct { unsigned int qid; void *msg_ptr; } req;
    req.qid = qid;
    req.msg_ptr = msg;
    return sys_ioctl(uipc_fd, 0x8000000b, &req);
}

static int osal_send_msg(unsigned int qid, void *msg) {
    struct { unsigned int qid; void *msg_ptr; } req;
    req.qid = qid;
    req.msg_ptr = msg;
    return sys_ioctl(uipc_fd, 0x80000004, &req);
}

static int osal_recv_msg(unsigned int qid, void **p_msg, unsigned int timeout_ms) {
    struct { void **msg_pptr; unsigned int timeout_ms; } rcv_sub;
    rcv_sub.msg_pptr = p_msg;
    rcv_sub.timeout_ms = timeout_ms;

    struct { unsigned int qid; void *sub_ptr; } rcv_req;
    rcv_req.qid = qid;
    rcv_req.sub_ptr = &rcv_sub;

    return sys_ioctl(uipc_fd, 0x80000007, &rcv_req);
}

static void purge_reply_queue(void) {
    while (1) {
        void *msg = 0;
        struct { void **p; unsigned int tmo; } rcv_sub = { &msg, 0 };
        struct { unsigned int q; void *s; } rcv_req = { g_reply_qid, &rcv_sub };
        int r = sys_ioctl(uipc_fd, 0x80000007, &rcv_req);
        if (r != 0 || !msg) break;
        osal_free_msg(g_reply_qid, msg);
    }
}

static int osal_init(void) {
    uipc_fd = sys_open("/dev/uipc", O_RDWR, 0);
    if (uipc_fd < 0) return -1;

    unsigned int out_meta[8];
    memset(out_meta, 0, sizeof(out_meta));
    struct { unsigned int param; void *out_ptr; } req_init;
    req_init.param = 0;
    req_init.out_ptr = out_meta;

    int ret = sys_ioctl(uipc_fd, 0x80000010, &req_init);
    if (ret != 0) return -2;

    void *pool = sys_mmap2(0, out_meta[0], PROT_READ | PROT_WRITE, MAP_SHARED, uipc_fd, 0);
    if ((int)pool < 0 && (int)pool > -4096) return -3;

    struct { unsigned int op; unsigned int param; unsigned int *id_out; } dyn_sub;
    dyn_sub.op = 0x2a;
    dyn_sub.param = 729;
    dyn_sub.id_out = &g_reply_qid;
    struct { unsigned int zero; void *sub_ptr; } dyn_req;
    dyn_req.zero = 0;
    dyn_req.sub_ptr = &dyn_sub;

    ret = sys_ioctl(uipc_fd, 0x8000000c, &dyn_req);
    if (ret != 0) return -4;

    purge_reply_queue();
    return 0;
}

static void osal_cleanup(void) {
    if (g_reply_qid != 0 && uipc_fd >= 0) {
        purge_reply_queue();
        struct { unsigned int op; unsigned int param; unsigned int *id_out; } dyn_sub;
        dyn_sub.op = 0x4a;
        dyn_sub.param = 0;
        dyn_sub.id_out = (unsigned int *)g_reply_qid;
        struct { unsigned int zero; void *sub_ptr; } dyn_req;
        dyn_req.zero = 0;
        dyn_req.sub_ptr = &dyn_sub;
        sys_ioctl(uipc_fd, 0x8000000c, &dyn_req);
        g_reply_qid = 0;
    }
    if (uipc_fd >= 0) {
        sys_close(uipc_fd);
        uipc_fd = -1;
    }
}

/* DMM (open/close/free only; never modify AllocRule) */
static int dmm_free_unit(unsigned int handle) {
    if (handle == 0 || handle == 0xffff) return 0;
    void *msg = 0;
    int ret = osal_valloc_msg(QUEUE_DMM, &msg, 24);
    if (ret != 0 || !msg) return -1;

    unsigned char *p = (unsigned char *)msg;
    memset(p, 0, 24);
    *(unsigned short *)(p + 0x00) = 4;
    *(unsigned short *)(p + 0x02) = (unsigned short)handle;
    *(unsigned int   *)((char *)msg - 4) = g_reply_qid;

    ret = osal_send_msg(QUEUE_DMM, msg);
    if (ret != 0) return -2;

    void *reply = 0;
    ret = osal_recv_msg(g_reply_qid, &reply, 800);
    if (ret != 0 || !reply) return -3;

    short status = *(short *)((char *)reply + 2);
    osal_free_msg(g_reply_qid, reply);
    return status;
}

static int dmm_open_unit(unsigned int handle, unsigned int *p_phys, unsigned int *p_size) {
    void *msg = 0;
    int ret = osal_valloc_msg(QUEUE_DMM, &msg, 24);
    if (ret != 0 || !msg) return -1;

    unsigned char *p = (unsigned char *)msg;
    memset(p, 0, 24);
    *(unsigned short *)(p + 0x00) = 5;
    *(unsigned short *)(p + 0x02) = (unsigned short)handle;
    *(unsigned int   *)(p + 0x0c) = 0xffffffff;
    *(unsigned int   *)((char *)msg - 4) = g_reply_qid;

    ret = osal_send_msg(QUEUE_DMM, msg);
    if (ret != 0) return -2;

    void *reply = 0;
    ret = osal_recv_msg(g_reply_qid, &reply, 800);
    if (ret != 0 || !reply) return -3;

    short status = *(short *)((char *)reply + 2);
    if (status != 0) {
        osal_free_msg(g_reply_qid, reply);
        return status;
    }

    *p_phys = *(unsigned int *)((char *)reply + 16);
    *p_size = *(unsigned int *)((char *)reply + 20);

    osal_free_msg(g_reply_qid, reply);
    return 0;
}

static int dmm_close_unit(unsigned int handle) {
    if (handle == 0 || handle == 0xffff) return 0;
    void *msg = 0;
    int ret = osal_valloc_msg(QUEUE_DMM, &msg, 24);
    if (ret != 0 || !msg) return -1;

    unsigned char *p = (unsigned char *)msg;
    memset(p, 0, 24);
    *(unsigned short *)(p + 0x00) = 6;
    *(unsigned short *)(p + 0x02) = (unsigned short)handle;
    *(unsigned int   *)((char *)msg - 4) = g_reply_qid;

    ret = osal_send_msg(QUEUE_DMM, msg);
    if (ret != 0) return -2;

    void *reply = 0;
    ret = osal_recv_msg(g_reply_qid, &reply, 800);
    if (ret != 0 || !reply) return -3;

    short status = *(short *)((char *)reply + 2);
    osal_free_msg(g_reply_qid, reply);
    return status;
}

/* Dataflow */
static void fill_dataflow_header(unsigned char *hdr, unsigned int reply_id, unsigned short payload_len) {
    *(unsigned int   *)(hdr + 0x00) = reply_id;
    *(unsigned int   *)(hdr + 0x04) = 0xa0a0a0a0;
    *(unsigned short *)(hdr + 0x08) = 1;
    *(unsigned short *)(hdr + 0x0a) = (unsigned short)(20 + payload_len);
    *(unsigned int   *)(hdr + 0x0c) = 20;
    *(unsigned int   *)(hdr + 0x10) = 20;
}

__attribute__((unused))
static int send_sync_set_path(unsigned short path_id, int timeout_ms, unsigned short *p_reply_mid) {
    purge_reply_queue();
    *p_reply_mid = 0;

    void *msg = 0;
    int ret = osal_valloc_msg(QUEUE_SCALAR_SYNC, &msg, 40);
    if (ret != 0 || !msg) return -1;

    unsigned char *p = (unsigned char *)msg;
    memset(p, 0, 40);
    fill_dataflow_header(p, g_reply_qid, 20);

    unsigned char *payload = p + 20;
    *(unsigned short *)(payload + 0x00) = 0x2009;
    *(unsigned short *)(payload + 0x02) = 0x0001;
    *(unsigned short *)(payload + 0x04) = 0x0014;
    *(unsigned short *)(payload + 0x06) = 1;
    *(unsigned short *)(payload + 0x0c) = path_id;

    ret = osal_send_msg(QUEUE_SCALAR_SYNC, msg);
    if (ret != 0) return -2;

    void *reply = 0;
    ret = osal_recv_msg(g_reply_qid, &reply, timeout_ms);
    if (ret != 0 || !reply) return -3;

    unsigned char *r_payload = (unsigned char *)reply + 20;
    *p_reply_mid = *(unsigned short *)(r_payload + 2);
    int status = *(int *)(r_payload + 12);
    osal_free_msg(g_reply_qid, reply);
    return status;
}

static int send_sony_idle_path(int timeout_ms) {
    purge_reply_queue();

    void *msg = 0;
    int ret = osal_valloc_msg(QUEUE_SCALAR, &msg, 88);
    if (ret != 0 || !msg) return -1;

    unsigned char *p = (unsigned char *)msg;
    memset(p, 0, 88);
    fill_dataflow_header(p, g_reply_qid, 68);

    unsigned char *payload = p + 20;
    *(unsigned short *)(payload + 0x00) = 0x2009;
    *(unsigned short *)(payload + 0x02) = 0x0100;
    *(unsigned short *)(payload + 0x04) = 0x0044;
    *(unsigned short *)(payload + 0x06) = 1;
    *(unsigned int   *)(payload + 0x08) = 1;
    *(unsigned char  *)(payload + 0x0f) = 0x50;

    ret = osal_send_msg(QUEUE_SCALAR, msg);
    if (ret != 0) return -2;

    void *reply = 0;
    ret = osal_recv_msg(g_reply_qid, &reply, timeout_ms);
    if (ret != 0 || !reply) return -3;

    int status = *(int *)((char *)reply + 20 + 12);
    osal_free_msg(g_reply_qid, reply);
    return status;
}

static int send_set_path(int path_enable, int rate_fps, int width, int comp_level, int param_val, int timeout_ms) {
    purge_reply_queue();

    void *msg = 0;
    int ret = osal_valloc_msg(QUEUE_SCALAR, &msg, 88);
    if (ret != 0 || !msg) return -1;

    unsigned char *p = (unsigned char *)msg;
    memset(p, 0, 88);
    fill_dataflow_header(p, g_reply_qid, 68);

    unsigned char *payload = p + 20;
    *(unsigned short *)(payload + 0x00) = 0x2009;
    *(unsigned short *)(payload + 0x02) = 0x0100;
    *(unsigned short *)(payload + 0x04) = 0x0044;
    *(unsigned short *)(payload + 0x06) = 1;
    *(unsigned int   *)(payload + 0x08) = 1;
    *(unsigned short *)(payload + 0x0c) = 0;
    *(unsigned char  *)(payload + 0x0e) = 0;
    *(unsigned char  *)(payload + 0x0f) = 0x50;
    *(unsigned short *)(payload + 0x10) = (unsigned short)(rate_fps << 8);
    *(unsigned char  *)(payload + 0x12) = 1;
    *(unsigned char  *)(payload + 0x13) = (unsigned char)comp_level;
    *(unsigned short *)(payload + 0x14) = (unsigned short)width;
    *(unsigned short *)(payload + 0x16) = 0;
    *(unsigned int   *)(payload + 0x18) = (unsigned int)param_val;
    *(unsigned char  *)(payload + 0x1c) = 0;
    *(unsigned char  *)(payload + 0x1d) = 1;
    *(unsigned char  *)(payload + 0x1e) = 4;
    *(unsigned char  *)(payload + 0x1f) = 0;
    *(unsigned char  *)(payload + 0x40) = (unsigned char)(path_enable ? 1 : 0);

    ret = osal_send_msg(QUEUE_SCALAR, msg);
    if (ret != 0) return -2;

    void *reply = 0;
    ret = osal_recv_msg(g_reply_qid, &reply, timeout_ms);
    if (ret != 0 || !reply) return -3;

    int status = *(int *)((char *)reply + 20 + 12);
    osal_free_msg(g_reply_qid, reply);
    return status;
}

__attribute__((unused))
static int send_cmd_liveview(int on_off, int timeout_ms) {
    purge_reply_queue();

    void *msg = 0;
    int ret = osal_valloc_msg(QUEUE_SCALAR, &msg, 40);
    if (ret != 0 || !msg) return -1;

    unsigned char *p = (unsigned char *)msg;
    memset(p, 0, 40);
    fill_dataflow_header(p, g_reply_qid, 20);

    unsigned char *payload = p + 20;
    *(unsigned short *)(payload + 0x00) = 0x2009;
    *(unsigned short *)(payload + 0x02) = 0x0100;
    *(unsigned short *)(payload + 0x04) = 0x0014;
    *(unsigned short *)(payload + 0x06) = 1;
    *(unsigned char  *)(payload + 0x0f) = 0x51;
    *(unsigned int   *)(payload + 0x10) = on_off ? 1u : 0u;

    ret = osal_send_msg(QUEUE_SCALAR, msg);
    if (ret != 0) return -2;

    void *reply = 0;
    ret = osal_recv_msg(g_reply_qid, &reply, timeout_ms);
    if (ret != 0 || !reply) return -3;

    int status = *(int *)((char *)reply + 20 + 12);
    osal_free_msg(g_reply_qid, reply);
    return status;
}

static int send_get_jpeg(unsigned int *p_err, unsigned char *p_ready,
                         unsigned int *p_handle1, unsigned int *p_size, unsigned int *p_handle2) {
    purge_reply_queue();

    *p_err = 0xffffffffu;
    *p_ready = 0;
    *p_handle1 = 0;
    *p_size = 0;
    *p_handle2 = 0;

    void *msg = 0;
    int ret = osal_valloc_msg(QUEUE_SCALAR, &msg, 40);
    if (ret != 0 || !msg) return -1;

    unsigned char *p = (unsigned char *)msg;
    memset(p, 0, 40);
    fill_dataflow_header(p, g_reply_qid, 20);

    unsigned char *payload = p + 20;
    *(unsigned short *)(payload + 0x00) = 0x2009;
    *(unsigned short *)(payload + 0x02) = 0x0100;
    *(unsigned short *)(payload + 0x04) = 0x0014;
    *(unsigned short *)(payload + 0x06) = 1;
    *(unsigned int   *)(payload + 0x08) = 0;
    *(unsigned short *)(payload + 0x0c) = 0;
    *(unsigned char  *)(payload + 0x0e) = 0;
    *(unsigned char  *)(payload + 0x0f) = 0x20;
    *(unsigned char  *)(payload + 0x10) = 1;

    ret = osal_send_msg(QUEUE_SCALAR, msg);
    if (ret != 0) return -2;

    void *reply = 0;
    ret = osal_recv_msg(g_reply_qid, &reply, 50);
    if (ret != 0 || !reply) return -3;

    unsigned char *r_payload = (unsigned char *)reply + 20;
    *p_err = *(unsigned int *)(r_payload + 12);
    *p_ready = *(unsigned char *)(r_payload + 16);

    if (*p_err == 0 && *p_ready != 0) {
        *p_handle1 = *(unsigned short *)(r_payload + 20);
        unsigned short size_shift = *(unsigned short *)(r_payload + 22);
        *p_size = ((unsigned int)size_shift) << 7;
        *p_handle2 = *(unsigned short *)(r_payload + 24);
    }

    osal_free_msg(g_reply_qid, reply);
    return 0;
}

static int run_poll_loop(const char *tag, int count) {
    int ready_count = 0;
    for (int i = 0; i < count; i++) {
        unsigned int err = 0, h1 = 0, sz = 0, h2 = 0;
        unsigned char ready = 0;
        int ipc_ret = send_get_jpeg(&err, &ready, &h1, &sz, &h2);

        print_str(tag);
        print_str(" #");
        print_int(i);
        print_str(" ipc=");
        print_int(ipc_ret);
        print_str(" err=");
        print_uint(err);
        print_str(" ready=");
        print_uint((unsigned int)ready);

        if (ipc_ret == 0 && err == 0 && ready != 0) {
            ready_count++;
            print_str(" h1=");
            print_hex(h1);
            print_str(" h2=");
            print_hex(h2);
            print_str(" f_size=");
            print_uint(sz);

            if (h1 != 0 && h1 != 0xffffu) {
                unsigned int phys = 0, dmm_sz = 0;
                int open_ret = dmm_open_unit(h1, &phys, &dmm_sz);
                print_str(" open=");
                print_int(open_ret);
                if (open_ret == 0) {
                    print_str(" phys=");
                    print_hex(phys);
                    print_str(" dmm_sz=");
                    print_uint(dmm_sz);
                    int close_ret = dmm_close_unit(h1);
                    print_str(" close=");
                    print_int(close_ret);
                }
                int free_ret = dmm_free_unit(h1);
                print_str(" free=");
                print_int(free_ret);
            }
            /* Note: h2 (0x274) is the JPEG-frame DMM UnitType, never free it. */
        }
        print_str("\n");
        sleep_ms(40);
    }
    return ready_count;
}

void _start(void) {
    print_str("=== A6400 SHOOTING-MODE GET_JPEG PROBE ===\n");

    int ret = osal_init();
    print_str("[probe] osal_init=");
    print_int(ret);
    print_str("\n");
    if (ret != 0) {
        sys_exit(1);
    }

    /* Phase A: Passive poll (no SET_PATH) */
    int phase_a_ready = run_poll_loop("[phase_a]", 5);
    print_str("[probe] phase_a_ready=");
    print_int(phase_a_ready);
    print_str("\n");

    /* Phase B: Exact Sony libInfraStreamingServer.so 0x50 sequence */
    int phase_b_ready = 0;
    if (phase_a_ready == 0) {
        int idle_pre = send_sony_idle_path(2000);
        print_str("[probe] idle_pre=");
        print_int(idle_pre);
        print_str("\n");

        int jpeg_start = send_set_path(1, 30, 1024, 11, 50, 5000);
        print_str("[probe] jpeg_path_1024=");
        print_int(jpeg_start);
        print_str("\n");

        phase_b_ready = run_poll_loop("[phase_b]", 30);
        print_str("[probe] phase_b_ready=");
        print_int(phase_b_ready);
        print_str("\n");

        int idle_post = send_sony_idle_path(2000);
        print_str("[probe] idle_post=");
        print_int(idle_post);
        print_str("\n");
    }

    osal_cleanup();
    print_str("=== PROBE DONE ===\n");
    sys_exit(0);
}

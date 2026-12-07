/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Host-side harness for emulators/qemu-a6400/tools/inject_trace.c (tests/test_inject_trace_plugin.py).
 * Compiled together with the plugin source; it provides the QEMU plugin API functions the plugin
 * calls, loads a watch file through qemu_plugin_install() and feeds one translation block to the
 * plugin's tb_trans callback.
 *
 *   inject_trace_harness <watch file> <log file> <base file or -> [<va hex>:<insn bytes hex> ...]
 *
 * Prints "install=<rc>" and, when the install succeeded and instructions were given,
 * "exec_cbs=<n>" (callbacks the plugin registered on that block) followed by one
 * "exec_cb va=<va>" line per callback.
 */
#include <glib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <qemu-plugin.h>

struct qemu_plugin_insn {
    uint64_t va;
    uint8_t data[4];
    size_t size;
};

struct qemu_plugin_tb {
    size_t n;
    struct qemu_plugin_insn insn[16];
};

static qemu_plugin_vcpu_tb_trans_cb_t trans_cb;
static void *trans_udata;
static int exec_cbs;

void qemu_plugin_register_vcpu_init_cb(qemu_plugin_id_t id, qemu_plugin_vcpu_udata_cb_t cb, void *u)
{
}

void qemu_plugin_register_vcpu_tb_trans_cb(qemu_plugin_id_t id, qemu_plugin_vcpu_tb_trans_cb_t cb, void *u)
{
    trans_cb = cb;
    trans_udata = u;
}

void qemu_plugin_register_atexit_cb(qemu_plugin_id_t id, qemu_plugin_udata_cb_t cb, void *u)
{
}

size_t qemu_plugin_tb_n_insns(const struct qemu_plugin_tb *tb)
{
    return tb->n;
}

struct qemu_plugin_insn *qemu_plugin_tb_get_insn(const struct qemu_plugin_tb *tb, size_t idx)
{
    return idx < tb->n ? (struct qemu_plugin_insn *)&tb->insn[idx] : NULL;
}

uint64_t qemu_plugin_insn_vaddr(const struct qemu_plugin_insn *insn)
{
    return insn->va;
}

size_t qemu_plugin_insn_size(const struct qemu_plugin_insn *insn)
{
    return insn->size;
}

size_t qemu_plugin_insn_data(const struct qemu_plugin_insn *insn, void *dest, size_t len)
{
    size_t n = len < insn->size ? len : insn->size;
    memcpy(dest, insn->data, n);
    return n;
}

void qemu_plugin_register_vcpu_mem_cb(struct qemu_plugin_insn *insn, qemu_plugin_vcpu_mem_cb_t cb,
                                      enum qemu_plugin_cb_flags flags, enum qemu_plugin_mem_rw rw,
                                      void *userdata)
{
}

void qemu_plugin_register_vcpu_insn_exec_cb(struct qemu_plugin_insn *insn, qemu_plugin_vcpu_udata_cb_t cb,
                                            enum qemu_plugin_cb_flags flags, void *userdata)
{
    exec_cbs++;
    printf("exec_cb va=%llx\n", (unsigned long long)insn->va);
}

GArray *qemu_plugin_get_registers(void)
{
    return g_array_new(FALSE, TRUE, sizeof(qemu_plugin_reg_descriptor));
}

bool qemu_plugin_read_register(struct qemu_plugin_register *handle, GByteArray *buf)
{
    return false;
}

bool qemu_plugin_write_register(struct qemu_plugin_register *handle, GByteArray *buf)
{
    return false;
}

bool qemu_plugin_read_memory_vaddr(uint64_t addr, GByteArray *data, size_t len)
{
    return false;
}

bool qemu_plugin_write_memory_vaddr(uint64_t addr, GByteArray *data)
{
    return false;
}

bool qemu_plugin_mem_is_store(qemu_plugin_meminfo_t info)
{
    return false;
}

qemu_plugin_mem_value qemu_plugin_mem_get_value(qemu_plugin_meminfo_t info)
{
    qemu_plugin_mem_value v;
    memset(&v, 0, sizeof(v));
    return v;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv);

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: %s watch log base|- [va:bytes ...]\n", argv[0]);
        return 2;
    }
    char wa[600], la[600], ba[600];
    snprintf(wa, sizeof(wa), "watch=%s", argv[1]);
    snprintf(la, sizeof(la), "log=%s", argv[2]);
    snprintf(ba, sizeof(ba), "base=%s", argv[3]);
    char *pargv[3] = { wa, la, ba };
    int rc = qemu_plugin_install(1, NULL, strcmp(argv[3], "-") ? 3 : 2, pargv);
    printf("install=%d\n", rc);
    if (rc != 0 || argc == 4) {
        return 0;
    }
    struct qemu_plugin_tb tb;
    memset(&tb, 0, sizeof(tb));
    for (int i = 4; i < argc && tb.n < 16; i++) {
        struct qemu_plugin_insn *in = &tb.insn[tb.n++];
        char *colon = strchr(argv[i], ':');
        if (!colon) {
            return 2;
        }
        in->va = strtoull(argv[i], NULL, 16);
        const char *h = colon + 1;
        while (h[0] && h[1] && in->size < 4) {
            unsigned int x;
            sscanf(h, "%2x", &x);
            in->data[in->size++] = (uint8_t)x;
            h += 2;
        }
    }
    trans_cb(&tb, trans_udata);
    printf("exec_cbs=%d\n", exec_cbs);
    return 0;
}

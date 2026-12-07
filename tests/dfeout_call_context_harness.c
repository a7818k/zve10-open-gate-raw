/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Exercise the observer's real call, target, return and store callbacks. */
#include <qemu-plugin.h>
#define main unused_inject_trace_main
#define qemu_plugin_read_register unused_read_register
#define qemu_plugin_read_memory_vaddr unused_read_memory
#define qemu_plugin_mem_get_value unused_mem_value
#include "inject_trace_harness.c"
#undef main
#undef qemu_plugin_read_register
#undef qemu_plugin_read_memory_vaddr
#undef qemu_plugin_mem_get_value

#include "../emulators/qemu-a6400/tools/dfeout_call_context.c"

static uint32_t registers[16], slot, slot_value;
static const uint32_t caller_sp = 0x70001050, link = CODE_LO + 0x41, target = CODE_LO + 0x80;

bool qemu_plugin_read_register(struct qemu_plugin_register *reg, GByteArray *buf)
{
    uint32_t value = GUINT32_TO_LE(*(uint32_t *)reg);
    g_byte_array_append(buf, (guint8 *)&value, 4);
    return true;
}

bool qemu_plugin_read_memory_vaddr(uint64_t addr, GByteArray *buf, size_t n)
{
    g_byte_array_set_size(buf, n);
    memset(buf->data, 0, n);
    if (slot >= addr && slot + 4 <= addr + n) {
        uint32_t value = GUINT32_TO_LE(slot_value);
        memcpy(buf->data + slot - addr, &value, 4);
    }
    return true;
}

qemu_plugin_mem_value qemu_plugin_mem_get_value(qemu_plugin_meminfo_t info)
{
    qemu_plugin_mem_value value = { .type = QEMU_PLUGIN_MEM_VALUE_U32, .data.u32 = 1 };
    return value;
}

unsigned qemu_plugin_mem_size_shift(qemu_plugin_meminfo_t info) { return 2; }
uint64_t qemu_plugin_tb_vaddr(const struct qemu_plugin_tb *tb) { return 0; }
void qemu_plugin_register_vcpu_tb_exec_cb(struct qemu_plugin_tb *tb, qemu_plugin_vcpu_udata_cb_t cb,
                                         enum qemu_plugin_cb_flags flags, void *u) {}

static void sample(unsigned index)
{
    store_hit(0, 0, writers[index].addr, GUINT_TO_POINTER(writers[index].pc));
}

int main(void)
{
    /* A wrong target, a live frame, a mispositioned stack word and a retired frame. */
    Call call = { .ret = link, .operand = 2, .indirect = 1 };
    nwriters = 6;
    ncalls = 1;
    max_samples = 6;
    log_file = stdout;
    for (unsigned i = 0; i < nwriters; i++)
        writers[i] = (Writer){ CODE_LO + i * 2, 0xfc010000, 1, 0 };
    frames = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, NULL);
    awaiting = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, NULL);
    entry_sites = g_hash_table_new(NULL, NULL);
    seen = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    for (unsigned i = 0; i < 16; i++) regs[0][i] = (struct qemu_plugin_register *)&registers[i];
    registers[2] = target | 1;
    registers[13] = caller_sp;
    registers[14] = link;
    slot = caller_sp - 4;
    slot_value = link;
    call_hit(0, &call);
    verify_entry(0, GUINT_TO_POINTER(target + 4));
    registers[13] = caller_sp - 16;
    sample(0);
    registers[13] = caller_sp;
    call_hit(0, &call);
    verify_entry(0, GUINT_TO_POINTER(target));
    registers[13] = caller_sp - 16;
    sample(1);
    slot -= 4;
    sample(2);
    registers[13] = caller_sp;
    return_hit(0, GUINT_TO_POINTER(link & ~1u));
    slot = caller_sp - 4;
    registers[13] = caller_sp - 16;
    sample(3);
    registers[13] = caller_sp;
    g_hash_table_add(entry_sites, GUINT_TO_POINTER(target));
    call_hit(0, &call);
    verify_entry(0, GUINT_TO_POINTER(target));
    for (unsigned i = 0; i < 16; i++) regs[1][i] = regs[0][i];
    registers[13] = caller_sp - 16;
    checked_entry(1, GUINT_TO_POINTER(target));
    sample(4);
    registers[13] = caller_sp;
    checked_entry(1, GUINT_TO_POINTER(target));
    registers[13] = caller_sp - 16;
    sample(5);
    return 0;
}

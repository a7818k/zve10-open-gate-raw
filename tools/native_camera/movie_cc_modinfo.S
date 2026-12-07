/* Kernel module identity for the movie CC hook (BM-3.5, E9281).
 *
 * The 3.0.27 a6400 kernel takes a module's identity from `.modinfo` (the exact
 * vermagic string) and from the 316-byte `.gnu.linkonce.this_module` data
 * section, whose init/exit fields are the two ABS32 relocations at offsets
 * 0xbc and 0x134 (the same offsets the pinned usbg_video.ko carrier exposes,
 * E0403). This file supplies both directly, so the module carries no Sony code
 * at all - the earlier helper modules linked the carrier's unreachable .text
 * and inherited its import set.
 *
 * module name field: struct module name[56] at offset 12 (MODULE_NAME_LEN).
 */
.section .modinfo,"a",%progbits
.balign 1
.asciz "license=GPL"
.asciz "vermagic=3.0.27_nl-rt106+ SMP preempt mod_unload ARMv7 "

.section .gnu.linkonce.this_module,"aw",%progbits
.balign 4
.global __this_module
__this_module:
    .space 12                       /* state, list */
    .asciz "movie_cc_hook"
    .space 56 - 14                  /* pad name[56] (14 = "movie_cc_hook" + NUL) */
    .space 0xbc - 0x44              /* up to the init field */
    .word init_module
    .space 0x134 - 0xc0             /* up to the exit field */
    .word cleanup_module
    .space 316 - 0x138              /* to sizeof(struct module) */

.section .note.GNU-stack,"",%progbits

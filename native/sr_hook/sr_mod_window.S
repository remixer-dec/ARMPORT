/* The linker's load span reserves these pages; sr_window_reserve protects
 * them before any guest access. Keep separate from file-backed segments. */
.section .sr_window_low,"aw",%nobits
.space 1
.section .sr_window_tail,"aw",%nobits
.space 1
.section .sr_pad_ro,"a",%nobits
.space 1
.section .sr_pad_rx,"ax",%nobits
.space 1
.section .sr_pad_relro,"aw",%nobits
.space 1
.section .note.GNU-stack,"",%progbits

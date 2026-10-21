/* Let the platform linker reserve the existing 4 GiB guest window along
 * with its native owner. The native image occupies the unused gap between
 * boundary data and guest images. NOBITS reservations add no APK payload. */
SECTIONS {
  .sr_window_low 0x10000 (NOLOAD) : {
    HIDDEN(sr_embedded_window_base = .);
    KEEP(*(.sr_window_low))
    . = 0x1020000;
    HIDDEN(sr_embedded_native_start = .);
  }
} INSERT BEFORE .note.android.ident;
/* Android may align the load bias only to its hardware page size. Leave a
 * granule of padding at each permission transition so the runtime can round
 * the live addresses outwards without combining writable and executable data. */
SECTIONS {
  .sr_pad_ro (NOLOAD) : {
    HIDDEN(sr_embedded_ro_end = .);
    KEEP(*(.sr_pad_ro))
    . = ALIGN(65536) + 65536;
    HIDDEN(sr_embedded_rx_start = .);
  }
} INSERT BEFORE .text;
/* The session's two L2 sections. The runtime mprotects
 * [sr_embedded_native_start, sr_embedded_ro_end) PROT_READ, so a payload
 * section placed here is readable and can never be written or executed.
 *
 * The anchor is sr_embedded_ro_end's own section, not .rodata, and that is
 * deliberate: the base script's order between .text and .rodata is not fixed
 * (GNU ld puts .text first, lld puts the read-only group first), so anchoring
 * to .rodata can land the payload on the wrong side of the permission
 * boundary. Measured on a synthetic aarch64 link with GNU ld 2.46:
 * "INSERT AFTER .rodata" placed .io.stdout at 0x20020 while sr_embedded_ro_end
 * was 0x264, i.e. outside the read span; anchoring to .sr_pad_ro puts it at
 * 0x270 with ro_end at 0x3b0, inside. This block must follow the .sr_pad_ro
 * block above so the anchor exists when the script is processed.
 *
 * HIDDEN() keeps the four bounds out of .dynsym and out of .rela.dyn; the
 * runtime and the transform read them as ordinary static symbols. The empty
 * case is legal: with no input sections both stay 16-byte aligned and equal,
 * so a build without a payload still links and still validates. */
SECTIONS {
  .io.stdout : ALIGN(16) {
    HIDDEN(__mfsess_io_stdout_start = .);
    KEEP(*(.io.stdout))
    HIDDEN(__mfsess_io_stdout_end = .);
  }
  .io.cache : ALIGN(16) {
    HIDDEN(__mfsess_io_cache_start = .);
    KEEP(*(.io.cache))
    HIDDEN(__mfsess_io_cache_end = .);
  }
} INSERT BEFORE .sr_pad_ro;
SECTIONS {
  .sr_pad_rx (NOLOAD) : {
    HIDDEN(sr_embedded_rx_end = .);
    KEEP(*(.sr_pad_rx))
    . = ALIGN(65536) + 65536;
    HIDDEN(sr_embedded_relro_start = .);
  }
} INSERT BEFORE .data.rel.ro;
SECTIONS {
  .sr_pad_relro (NOLOAD) : {
    HIDDEN(sr_embedded_relro_end = .);
    KEEP(*(.sr_pad_relro))
    . = ALIGN(65536) + 65536;
    HIDDEN(sr_embedded_rw_start = .);
  }
} INSERT BEFORE .data;
SECTIONS {
  .sr_window_tail ALIGN(65536) (NOLOAD) : {
    HIDDEN(sr_embedded_native_end = .);
    KEEP(*(.sr_window_tail))
    /* One extra granule allows the window base to be rounded up at load. */
    . = 0x100030000;
  }
  ASSERT(sr_embedded_native_end < 0x10010000, "native image exceeds guest native region")
} INSERT AFTER .bss;

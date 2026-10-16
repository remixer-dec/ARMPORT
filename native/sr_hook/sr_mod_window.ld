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

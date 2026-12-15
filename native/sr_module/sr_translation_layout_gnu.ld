/* GNU ld form of the stable translation layout (Linux flavor). The lld script
 * inserts before .fini_array, which GNU ld merges into the RW segment. Here the
 * translated island stays page-aligned in the RX segment, followed by its
 * veneers, and its EH descriptors lead RELRO. Input assignment to these
 * statements precedes the default script, as with the lld form. */
SECTIONS {
  .text.sr_native : {
    *(EXCLUDE_FILE (*text-begin.o *translated.o *text-end.o *sr_translation_veneers.o) .text .text.*)
  }
  .text.sr_translated ALIGN(CONSTANT(MAXPAGESIZE)) : {
    *text-begin.o(.text)
    *translated.o(.text)
    *text-end.o(.text)
    *sr_translation_veneers.o(.text)
  }
} INSERT AFTER .text;
SECTIONS {
  .data.rel.ro.sr_eh ALIGN(CONSTANT(MAXPAGESIZE)) : {
    *translated.o(.data.rel.ro.sr_eh)
  }
} INSERT BEFORE .data.rel.ro;

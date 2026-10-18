"""Generated boundary checks using the runtime's existing permission maps."""

FAST_CHECKS = r'''
/* One fresh acquire load for a single permission granule. Cross-granule
 * spans retain the canonical runtime walk. No validity survives this call. */
static __attribute__((unused)) int sr_fast_valid(struct sr_thunk_frame *f,
    uint32_t address, uint32_t size, int write) {
  if (!f->window || !size || (uint64_t)address + size > UINT64_C(0x100000000)) return 0;
  uint32_t last = address + size - 1;
  if ((address >> 16) != (last >> 16))
    return write ? sr_rt_window_writable(address,size) : sr_rt_window_readable(address,size);
  const uint64_t *bits = write ? sr_rt_window_permissions.writable : sr_rt_window_permissions.readable;
  uint32_t granule = address >> 16;
  return (int)((__atomic_load_n(&bits[granule >> 6],__ATOMIC_ACQUIRE) >> (granule & 63)) & 1);
}
static __attribute__((unused)) int sr_fast_readable(struct sr_thunk_frame *f,uint32_t address,uint32_t size) {
  return sr_fast_valid(f,address,size,0);
}
static __attribute__((unused)) int sr_fast_writable(struct sr_thunk_frame *f,uint32_t address,uint32_t size) {
  return sr_fast_valid(f,address,size,1);
}
'''

STRING_SCAN = r'''
  if (string) {
    uint32_t at = guest;
    for (;;) {
      uint32_t span = 0x10000u - (at & 0xffffu);
      if (!sr_rt_window_readable(at,span)) { f->status = SR_TRAP_WINDOW_RANGE; return 0; }
      if (memchr(f->window + at,0,span)) break;
      if ((uint64_t)at + span == UINT64_C(0x100000000)) {
        f->status = SR_TRAP_WINDOW_RANGE; return 0;
      }
      at += span;
    }
  }
'''


def checked_source(lines):
    """Route generated frame-bound checks; keep canonical fallbacks intact."""
    return [line.replace('sr_rt_window_readable(', 'sr_fast_readable(f, ')
                .replace('sr_rt_window_writable(', 'sr_fast_writable(f, ')
            for line in lines]

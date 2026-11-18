"""Checked pixel transfers on the calling GLES context; no cached driver state."""
from .sr_gl_abi import GL_PIXEL_COMPONENTS, GL_PIXEL_PACKED_BYTES, GL_PIXEL_SCALAR_BYTES


def _size_switch(name, table):
    return [f"static uint32_t {name}(uint32_t value) {{", "  switch (value) {",
            *(f"    case 0x{enum:04x}u: return {size}u;" for enum, size in table.items()),
            "    default: return 0;", "  }", "}"]


def pixel_transfer_helpers(*, upload: bool, readback: bool) -> list[str]:
    return [*_size_switch("sr_pixel_components", GL_PIXEL_COMPONENTS),
            *_size_switch("sr_pixel_scalar_bytes", GL_PIXEL_SCALAR_BYTES),
            *_size_switch("sr_pixel_packed_bytes", GL_PIXEL_PACKED_BYTES), *r'''
extern const unsigned char *sr_pixel_get_string(uint32_t) __asm__("glGetString");
static int sr_pixel_extension(const char *extensions, const char *name) {
  if (!extensions || !*extensions) return 0;
  size_t size = strlen(name);
  for (const char *at = extensions; (at = strstr(at, name)) != 0; at += size)
    if ((at == extensions || at[-1] == ' ') && (at[size] == 0 || at[size] == ' ')) return 1;
  return 0;
}
/* Validate only touched rows. Padding and skipped prefixes need no permission.
 * Skip rows within permission granules already checked during this call, so
 * even extremely tall/narrow rectangles take at most 65536 permission walks. */
static int sr_pixel_rows_valid(struct sr_thunk_frame *f, uint64_t first,
                               uint64_t stride, uint32_t row_bytes, uint32_t height, int write) {
  if (stride <= row_bytes) {
    uint64_t span = stride * (height - 1u) + row_bytes;
    if (span > UINT32_MAX) return 0;
    return write ? sr_rt_window_writable((uint32_t)first, (uint32_t)span) :
                   sr_rt_window_readable((uint32_t)first, (uint32_t)span);
  }
  for (uint64_t row = 0; row < height;) {
    uint64_t at = first + row * stride, end = at + row_bytes;
    if (write ? !sr_rt_window_writable((uint32_t)at, row_bytes) :
                !sr_rt_window_readable((uint32_t)at, row_bytes)) return 0;
    uint64_t checked_end = ((end - 1u) | UINT64_C(0xffff)) + 1u;
    row = (checked_end - row_bytes - first) / stride + 1u;
  }
  (void)f;
  return 1;
}
'''.splitlines(), *(r'''
static void *sr_pixel_readback_write(struct sr_thunk_frame *f, uint32_t guest,
    int32_t width, int32_t height, uint32_t format, uint32_t type) {
  if (f->status) return 0;
  const char *version = (const char *)sr_pixel_get_string(0x1f02u); /* VERSION */
  int es3 = version && strncmp(version, "OpenGL ES 3.", 12) == 0;
  if (!version || (!es3 && strncmp(version, "OpenGL ES 2.", 12) != 0))
    { f->status = SR_TRAP_IMPORT_UNIMPLEMENTED; return 0; }
  const char *extensions = (const char *)sr_pixel_get_string(0x1f03u); /* EXTENSIONS */
  if (!extensions) { f->status = SR_TRAP_IMPORT_UNIMPLEMENTED; return 0; }
  /* Query only tokens supported by this context; never consume its GL errors. */
  if (es3 || sr_pixel_extension(extensions, "GL_NV_pixel_buffer_object")) {
    int32_t bound = 0; sr_gl_get_integerv(0x88edu, &bound);
    if (bound) return (void *)(uintptr_t)guest; /* PBO offset, including zero */
  }
  /* Invalid dimensions cannot write; the native provider still owns errors. */
  if (width <= 0 || height <= 0) return 0;
  uint32_t components = sr_pixel_components(format);
  uint32_t pixel_bytes = sr_pixel_packed_bytes(type);
  if (!pixel_bytes) pixel_bytes = components * sr_pixel_scalar_bytes(type);
  if (!components || !pixel_bytes)
    { f->status = SR_TRAP_IMPORT_UNIMPLEMENTED; return 0; }
  int32_t alignment = 0, length = 0, skip_rows = 0, skip_pixels = 0;
  sr_gl_get_integerv(0x0d05u, &alignment); /* PACK_ALIGNMENT */
  if (es3 || sr_pixel_extension(extensions, "GL_NV_pack_subimage")) {
    sr_gl_get_integerv(0x0d02u, &length);
    sr_gl_get_integerv(0x0d03u, &skip_rows);
    sr_gl_get_integerv(0x0d04u, &skip_pixels);
  }
  if ((alignment != 1 && alignment != 2 && alignment != 4 && alignment != 8) ||
      length < 0 || skip_rows < 0 || skip_pixels < 0)
    { f->status = SR_TRAP_IMPORT_UNIMPLEMENTED; return 0; }
  uint64_t row_bytes = (uint64_t)(uint32_t)width * pixel_bytes;
  uint64_t stride = (uint64_t)(length ? length : width) * pixel_bytes;
  stride = (stride + (uint32_t)alignment - 1u) & ~(uint64_t)((uint32_t)alignment - 1u);
  /* Bound each product before multiplying: GLint dimensions and wide pixel
   * types can otherwise exceed even 64-bit arithmetic. Final padding is unused. */
  if (row_bytes > UINT32_MAX || (uint64_t)skip_rows > UINT32_MAX / stride ||
      (uint64_t)(height - 1) > UINT32_MAX / stride)
    { f->status = SR_TRAP_WINDOW_RANGE; return 0; }
  uint64_t first = (uint64_t)guest + (uint64_t)skip_rows * stride + (uint64_t)skip_pixels * pixel_bytes;
  uint64_t end = first + (uint64_t)(height - 1) * stride + row_bytes;
  if (!guest || !f->window || end > UINT64_C(0x100000000) ||
      !sr_pixel_rows_valid(f, first, stride, (uint32_t)row_bytes, (uint32_t)height, 1))
    { f->status = SR_TRAP_WINDOW_RANGE; return 0; }
  return f->window + guest;
}
'''.splitlines() if readback else ()), *(r'''
/* Return false for a proven invalid client span. The caller skips that upload
 * and leaves the texture intact. Invalid GL arguments still reach the driver. */
static int sr_pixel_upload(struct sr_thunk_frame *f, uint32_t guest,
    int32_t width, int32_t height, uint32_t format, uint32_t type, void **pixels) {
  *pixels = NULL;
  const char *version = (const char *)sr_pixel_get_string(0x1f02u);
  if (!version) return 1; /* No current context. */
  int es3 = strncmp(version, "OpenGL ES 3.", 12) == 0;
  const char *extensions = (const char *)sr_pixel_get_string(0x1f03u);
  if ((es3 || sr_pixel_extension(extensions, "GL_NV_pixel_buffer_object")) &&
      sr_gl_buffer_bound(0x88efu)) {
    *pixels = (void *)(uintptr_t)guest;
    return 1;
  }
  if (!guest || width <= 0 || height <= 0) return 1;
  uint32_t components = sr_pixel_components(format);
  uint32_t pixel_bytes = sr_pixel_packed_bytes(type);
  if (!pixel_bytes) pixel_bytes = components * sr_pixel_scalar_bytes(type);
  if (!components || !pixel_bytes) {
    /* Keep the existing pointer conversion for provider-specific enums.
     * Only the driver can tell whether those enums are accepted. */
    if (!f->window || !sr_rt_window_readable(guest, 1)) return 0;
    *pixels = f->window + guest;
    return 1;
  }
  int32_t alignment = 4, length = 0, skip_rows = 0, skip_pixels = 0;
  sr_gl_get_integerv(0x0cf5u, &alignment); /* UNPACK_ALIGNMENT */
  if (es3 || sr_pixel_extension(extensions, "GL_EXT_unpack_subimage")) {
    sr_gl_get_integerv(0x0cf2u, &length);
    sr_gl_get_integerv(0x0cf3u, &skip_rows);
    sr_gl_get_integerv(0x0cf4u, &skip_pixels);
  }
  if ((alignment != 1 && alignment != 2 && alignment != 4 && alignment != 8) ||
      length < 0 || skip_rows < 0 || skip_pixels < 0) return 0;
  uint64_t row_bytes = (uint64_t)(uint32_t)width * pixel_bytes;
  uint64_t stride = (uint64_t)(length ? length : width) * pixel_bytes;
  stride = (stride + (uint32_t)alignment - 1u) & ~(uint64_t)((uint32_t)alignment - 1u);
  if (row_bytes > UINT32_MAX || (uint64_t)skip_rows > UINT32_MAX / stride ||
      (uint64_t)(height - 1) > UINT32_MAX / stride) return 0;
  uint64_t first = (uint64_t)guest + (uint64_t)skip_rows * stride + (uint64_t)skip_pixels * pixel_bytes;
  uint64_t end = first + (uint64_t)(height - 1) * stride + row_bytes;
  if (!f->window || end > UINT64_C(0x100000000) ||
      !sr_pixel_rows_valid(f, first, stride, (uint32_t)row_bytes, (uint32_t)height, 0)) return 0;
  *pixels = f->window + guest;
  return 1;
}
'''.splitlines() if upload else ())]

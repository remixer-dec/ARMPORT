# 32-bit system functions

ARM32 source for Android functions that a game imports and that do not cross into 64-bit Android.
`src/armport/guest_libc.py` lists them and picks the ones a game needs; `tools/sr_guest_libc_build.py`
builds those into `libc32.so`, which is then translated like the game's own libraries.

What behaves differently from Android:

- Starting another process (`fork`, `exec*`, `popen`, `system`) always fails.
- User and group lookups find nothing.
- `mmap` uses heap memory. A file mapping is a private copy, so writable shared mappings are refused.
  `mprotect` succeeds on these mappings without changing access, and refuses all other addresses.
- `setenv` changes the environment of 32-bit code only.
- Thread priorities, `setitimer` and thread names have no effect.

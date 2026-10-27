"""Guest-owned Android LP32 data; legacy reservations are immutable ABI layout.

The imported ARM libc __dso_handle is the legacy zero object, not the hidden
self-pointer emitted into modern DSOs. The object address is its identity.
The uppercase table and page constant follow retained Bionic definitions.
"""
import struct

LEGACY_DATA_SIZES = {'__sF': 1024, '__stack_chk_guard': 4,
                     '_ctype_': 1536, '_tolower_tab_': 1536}
NEW_DATA_SIZES = {'__dso_handle': 4, '__page_size': 4, '_toupper_tab_': 4}
DATA_SIZES = {**LEGACY_DATA_SIZES, **NEW_DATA_SIZES}
POINTER_DATA_SIZES = {'_ctype_': 1536, '_tolower_tab_': 1536, '_toupper_tab_': 514}
GUEST_PAGE_SIZE = 4096


def bionic_toupper_table() -> bytes:
    """Little-endian short table indexed by 1 + EOF/unsigned char (not char)."""
    return struct.pack('<257h', -1, *(c - 32 if 97 <= c <= 122 else c for c in range(256)))

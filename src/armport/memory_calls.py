"""Canonical ARM32 memory-call argument positions for provenance and lowering."""

from __future__ import annotations

ALLOCATOR_SIZE_ARGUMENTS = {
    "malloc": (0,), "calloc": (0, 1), "realloc": (1,),
    "aligned_alloc": (1,), "memalign": (1,),
    "_Znwj": (0,), "_Znaj": (0,),
    "_ZnwjRKSt9nothrow_t": (0,), "_ZnajRKSt9nothrow_t": (0,),
}

COPY_ARGUMENTS = {
    "memcpy": (0, 1, 2), "memmove": (0, 1, 2),
    "__memcpy_chk": (0, 1, 2), "__memmove_chk": (0, 1, 2),
    "__aeabi_memcpy": (0, 1, 2), "__aeabi_memcpy4": (0, 1, 2),
    "__aeabi_memcpy8": (0, 1, 2), "__aeabi_memmove": (0, 1, 2),
    "__aeabi_memmove4": (0, 1, 2), "__aeabi_memmove8": (0, 1, 2),
    "bcopy": (1, 0, 2),
}

DEALLOCATOR_POINTER_ARGUMENTS = {
    "free": 0,
    "_ZdlPv": 0, "_ZdaPv": 0,
    "_ZdlPvj": 0, "_ZdaPvj": 0,
    "_ZdlPvSt11align_val_t": 0,
    "_ZdaPvSt11align_val_t": 0,
    "_ZdlPvjSt11align_val_t": 0,
    "_ZdaPvjSt11align_val_t": 0,
}

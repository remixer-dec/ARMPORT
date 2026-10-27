"""Android system libstdc++ byte allocation on the shared guest heap.

These local owners deliberately have no native process-allocator GOT edge.
The caller owns array cookies and destructors. Bionic system new is fatal on
failure; this is not the throwing libc++/GNU replacement allocator contract.
"""
CXX_ALLOCATIONS = {
    '_Znwj': ('CXX_NEW', 'void *', ('size_t',)),
    '_Znaj': ('CXX_NEW_ARRAY', 'void *', ('size_t',)),
    '_ZdlPv': ('CXX_DELETE', 'void', ('void *',)),
    '_ZdaPv': ('CXX_DELETE_ARRAY', 'void', ('void *',)),
}

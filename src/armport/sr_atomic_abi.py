"""Legacy ARM32 Bionic exports retained through Android 11.

These symbols do not exist on AArch64. They operate on guest words, with the
full barriers and boolean cmpxchg result of Bionic's atomics_arm.c (not the
pre-2012 barrier-free atomics_arm.S implementation).
"""
from typing import Final


LEGACY_ATOMICS: Final = {
    "__atomic_cmpxchg": ("SR_MARSHAL_OP_ATOMIC_CMPXCHG", ("int", "int", "volatile int *")),
    "__atomic_dec": ("SR_MARSHAL_OP_ATOMIC_DEC", ("volatile int *",)),
    "__atomic_inc": ("SR_MARSHAL_OP_ATOMIC_INC", ("volatile int *",)),
    "__atomic_swap": ("SR_MARSHAL_OP_ATOMIC_SWAP", ("int", "volatile int *")),
}

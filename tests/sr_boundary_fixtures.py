"""Independent ARM import fixtures for strict boundary construction checks."""
import shutil
import subprocess
import unittest
from pathlib import Path

from armport.sr_boundary import BoundaryImage, build_boundary_ledger


def import_ledger(root: Path, symbols):
    if not all(shutil.which(tool) for tool in ("arm-linux-gnueabihf-as", "arm-linux-gnueabihf-ld")):
        raise unittest.SkipTest("ARM binutils required for independent import fixture")
    asm, obj, library = root / "imports.S", root / "imports.o", root / "libindependent.so"
    asm.write_text(".syntax unified\n.arm\n.text\n.global entry\n.type entry,%function\n"
                   "entry:\npush {r4,lr}\n" + "".join(f"bl {name}\n" for name in symbols) +
                   "pop {r4,pc}\n.size entry,.-entry\n")
    subprocess.run(["arm-linux-gnueabihf-as", "-march=armv7-a", str(asm), "-o", str(obj)],
                   check=True, capture_output=True)
    subprocess.run(["arm-linux-gnueabihf-ld", "-shared", str(obj), "-o", str(library)],
                   check=True, capture_output=True)
    return build_boundary_ledger([BoundaryImage(library.name, library)])


def patch_prototypes(overrides):
    """Replace ``PROTOTYPES`` in every loaded armport module for a ``with`` block.

    The catalog is a read-only mapping that each module imports by name, so
    ``patch.dict`` cannot change it.
    """
    import contextlib
    import sys
    from types import MappingProxyType
    from unittest.mock import patch

    from armport.sr_import_contracts import PROTOTYPES

    replacement = MappingProxyType({**PROTOTYPES, **overrides})
    stack = contextlib.ExitStack()
    for name, module in list(sys.modules.items()):
        if name.startswith("armport.") and getattr(module, "PROTOTYPES", None) is PROTOTYPES:
            stack.enter_context(patch.object(module, "PROTOTYPES", replacement))
    return stack

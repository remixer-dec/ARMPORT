"""Per-open ELF indexes for immutable source analysis.

No persistent cache or artifact identity is involved. Section and symbol objects
keep pyelftools' public types; bytes and parsed symbols are read once per file.
"""
from functools import cache

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection


class IndexedELFFile(ELFFile):
    def __init__(self, *args, **kwargs):
        self._indexed_sections = {}
        super().__init__(*args, **kwargs)

    def get_section(self, n, type=None):
        if n not in self._indexed_sections:
            section = super().get_section(n)
            # These wrappers belong to this section instance, never to a
            # process-global cache holding other source files alive.
            section.data = cache(section.data)
            if isinstance(section, SymbolTableSection):
                section.get_symbol = cache(section.get_symbol)
            self._indexed_sections[n] = section
        section = self._indexed_sections[n]
        if type and section['sh_type'] not in type:
            raise ELFError('Unexpected section type %s, expected %s' % (section['sh_type'], type))
        return section

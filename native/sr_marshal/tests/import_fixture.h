#ifndef SR_TEST_IMPORT_FIXTURE_H
#define SR_TEST_IMPORT_FIXTURE_H
#include <assert.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <string.h>

/* Actual loader-owned native GOT slots; no mocked provider routing table. */
static void **contract_import_slot(void *handle, const char *symbol) {
    struct link_map *map;
    assert(dlinfo(handle, RTLD_DI_LINKMAP, &map) == 0);
    const char *strings = NULL;
    Elf64_Sym *symbols = NULL;
    Elf64_Rela *relocations = NULL;
    size_t bytes = 0;
    for (Elf64_Dyn *d = map->l_ld; d->d_tag != DT_NULL; ++d) {
        if (d->d_tag == DT_STRTAB) strings = (void *)d->d_un.d_ptr;
        if (d->d_tag == DT_SYMTAB) symbols = (void *)d->d_un.d_ptr;
        if (d->d_tag == DT_RELA) relocations = (void *)d->d_un.d_ptr;
        if (d->d_tag == DT_RELASZ) bytes = d->d_un.d_val;
    }
    assert(strings && symbols && relocations);
    for (size_t i = 0; i < bytes / sizeof(*relocations); ++i) {
        Elf64_Rela *r = &relocations[i];
        if (!strcmp(strings + symbols[ELF64_R_SYM(r->r_info)].st_name, symbol))
            return (void **)(map->l_addr + r->r_offset);
    }
    assert(!"native import slot missing"); return NULL;
}
static void *contract_import_patch(void *handle, const char *name, void *replacement) {
    return __atomic_exchange_n(contract_import_slot(handle, name), replacement, __ATOMIC_ACQ_REL);
}
#endif

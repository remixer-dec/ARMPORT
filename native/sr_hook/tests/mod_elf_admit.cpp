#include "modframework/elf_loader.h"
#include <dlfcn.h>
#include <cstring>
#include <iostream>

// Native imports permitted by the existing SDK/runtime. ARM32 compiler
// helpers have no place in an ARM64 object; no game API is called here.
void* permitted(const char* name, void*) {
    for (const char* allowed : {"memcmp", "memcpy", "memmove", "memset", "strlen", "strnlen",
            "strcmp", "strncmp", "strstr", "malloc", "calloc", "realloc", "free", "clock_gettime"})
        if (!std::strcmp(name, allowed)) return dlsym(RTLD_DEFAULT, name);
    return nullptr;
}
int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::string error;
    auto object = modframework::LoadedElf::load(argv[1], permitted, nullptr, &error);
    if (!object) { std::cout << "REJECT " << error << '\n'; return 2; }
    void* start = object->find_symbol("mod_start");
    if (!start || !object->contains_executable_address(start)) {
        std::cout << "REJECT executable mod_start required\n"; return 2;
    }
    std::cout << "PASS ARM64 object mapped; executable mod_start; game execution=NOT_RUN\n";
}

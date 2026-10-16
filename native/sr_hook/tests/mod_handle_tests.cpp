#include "sr_mod_handle.hpp"
#include "sr_mod_guest_pointer.hpp"
#include <cassert>
#include <cstdio>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

extern "C" int __real_fclose(FILE*);
namespace {
void* display = reinterpret_cast<void*>(uintptr_t{0x123456789abc});
void* config = reinterpret_cast<void*>(uintptr_t{0x987654321abc});
alignas(16) unsigned char window[64]{};
unsigned creations = 0;
unsigned closes = 0;
void* context() { return reinterpret_cast<void*>(uintptr_t{0x1234}); }
void* resolve(sr_marshal_frame* frame, uint32_t token, uint32_t kind) {
    assert(frame->context == context());
    if (token == 11 && kind == SR_HANDLE_EGL_DISPLAY) return display;
    if (token == 12 && kind == SR_HANDLE_EGL_CONFIG) return config;
    frame->status = 1; return nullptr;
}
uint32_t create(sr_marshal_frame* frame, void* handle, uint32_t kind, uint32_t lifetime) {
    ++creations;
    assert(frame->context == context() && lifetime == SR_LIFETIME_BORROWED);
    if (handle == display && kind == SR_HANDLE_EGL_DISPLAY) return 11;
    if (handle == config && kind == SR_HANDLE_EGL_CONFIG) return 12;
    frame->status = 1; return 0;
}
int close_file(void* file) {
    ++closes;
    assert(__real_fclose(static_cast<FILE*>(file))==0);
    return EOF;
}
template<class Function> void rejects(Function function) {
    const pid_t child = fork(); assert(child >= 0);
    if (!child) {
        const rlimit limit{0, 0}; setrlimit(RLIMIT_CORE, &limit);
        function(); _exit(0);
    }
    int status; assert(waitpid(child, &status, 0) == child);
    assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
}
}
extern "C" void* sr_rt_window_base() { return window; }
extern "C" int sr_rt_window_readable(uint32_t offset, uint32_t bytes) {
    return offset && offset <= sizeof(window) && bytes <= sizeof(window)-offset;
}
extern "C" int sr_rt_window_writable(uint32_t offset, uint32_t bytes) {
    return offset < 32 && sr_rt_window_readable(offset, bytes) && bytes <= 32-offset;
}
int main() {
    sr_mod_handle_backend backend{context, resolve, create, close_file};
    auto incomplete = backend; incomplete.create = nullptr;
    assert(!sr_mod_handles_bind(nullptr) && !sr_mod_handles_bind(&incomplete));
    incomplete=backend; incomplete.close_file=nullptr;
    assert(!sr_mod_handles_bind(&incomplete));
    assert(sr_mod_handles_bind(&backend) && !sr_mod_handles_bind(&backend));
    struct Record {
        sr_mod::GuestHandle<void*, SR_HANDLE_EGL_DISPLAY> display;
        uint32_t sentinel;
        sr_mod::GuestHandle<void*, SR_HANDLE_EGL_CONFIG> config;
        uint32_t tail;
    } record{{11}, 0xaabbccdd, {12}, 0x55667788};
    static_assert(sizeof(Record) == 16);
    assert(record.display.get() == display && record.config.get() == config);
    record.display = nullptr; record.config = nullptr;
    assert(record.display.token == 0 && record.config.token == 0);
    assert(record.display.get() == nullptr && record.config.get() == nullptr);
    record.display = display; record.config = config;
    assert(record.display.token == 11 && record.config.token == 12);
    assert(record.sentinel == 0xaabbccdd && record.tail == 0x55667788);
    for (unsigned index = 0; index < 10000; ++index) record.config = config;
    assert(creations == 2);
    using Slot = sr_mod::GuestHandle<void*, SR_HANDLE_EGL_CONFIG>;
    auto* slot = sr_mod::guest_slot_cast<Slot>(window+16);
    slot->token = 12; assert(slot->get() == config);
    assert(sr_mod::guest_slot_cast<const Slot>(window+40) != nullptr);
    rejects([] { sr_mod_handle_decode(11, SR_HANDLE_EGL_CONFIG); });
    rejects([] { sr_mod::guest_slot_cast<Slot>(window+31); });
    rejects([] { sr_mod::guest_slot_cast<Slot>(window+40); });
    rejects([] { sr_mod::guest_slot_cast<const Slot>(window+64); });
    FILE* file=tmpfile(); assert(file!=nullptr);
    assert(fclose(file)==EOF && closes==1);
    std::puts("native_handle_slots=PASS families=2 pointer_bits=64 slot_bytes=4 adjacent_fields=2");
}

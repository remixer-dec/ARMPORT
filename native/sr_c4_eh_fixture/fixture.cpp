// SR-C4 synthetic non-local control fixture (ARM32, NDK r23 armv7a clang++).
//
// The same bytes run natively on the ARM32 device (reference log) and
// SR-translated on the linux flavor; both logs must be identical.  Every
// observable step goes through the imported `write`, so the log is produced
// by an ordinary import on both sides.
//
// Topology mirrors libMBExpMobile.so: the C++ ABI and the personality are
// linked statically (hidden), and the EHABI unwinder (`_Unwind_*`) is
// imported from libfmodex.so.  Three hidden definitions keep fatal-only
// libc++abi paths out of the image (no demangler, no syslog/vasprintf
// imports); see README.md.

#include <cxxabi.h>
#include <errno.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

#define SR_HIDDEN __attribute__((visibility("hidden")))
#define SR_NOINLINE __attribute__((noinline))

namespace {

enum Event : uint32_t {
    EV_BEGIN = 1,
    EV_GUARD_ENTER,
    EV_GUARD_LEAVE,
    EV_UNCAUGHT,
    EV_RETURN,
    EV_CAUGHT,
    EV_RETHROW,
    EV_CAUGHT_DERIVED,
    EV_CATCH_ALL,
    EV_CAUGHT_INT,
    EV_IN_HANDLER,
    EV_TRACKED_COPY,
    EV_TRACKED_DTOR,
    EV_VFP_RESULT,
    EV_VFP_KEEP_LO,
    EV_VFP_KEEP_HI,
    EV_INDIRECT,
    EV_SETJMP_FIRST,
    EV_JUMP_MIDDLE,
    EV_JUMP_INNER,
    EV_SETJMP_SECOND,
    EV_SETJMP_LOCAL,
    EV_CASE,
    EV_ESCAPED,
    EV_DONE,
    EV_FATAL = 0xdead,
};

int g_fd = -1;
uint32_t g_sequence = 0;

SR_NOINLINE void log_event(uint32_t event, uint32_t value) {
    const uint32_t record[3] = {g_sequence++, event, value};
    (void)write(g_fd, record, sizeof(record));
}

struct Guard {
    uint32_t id;
    explicit Guard(uint32_t value) : id(value) { log_event(EV_GUARD_ENTER, id); }
    ~Guard() {
        log_event(EV_GUARD_LEAVE, id);
        log_event(EV_UNCAUGHT, static_cast<uint32_t>(__cxxabiv1::__cxa_uncaught_exceptions()));
    }
};

struct Error {
    uint32_t code;
};

struct Derived : Error {
    uint32_t extra;
};

struct Tracked {
    uint32_t id;
    explicit Tracked(uint32_t value) : id(value) {}
    Tracked(const Tracked& other) : id(other.id + 1000U) { log_event(EV_TRACKED_COPY, id); }
    ~Tracked() { log_event(EV_TRACKED_DTOR, id); }
};

// Case 1: throw/catch across three translated frames, with a cleanup in each.
SR_NOINLINE uint32_t frame3(uint32_t value) {
    Guard guard(30U + value);
    if ((value & 1U) != 0U) throw Error{value * 7U};
    return value + 3U;
}

SR_NOINLINE uint32_t frame2(uint32_t value) {
    Guard guard(20U + value);
    return frame3(value) + 2U;
}

SR_NOINLINE uint32_t frame1(uint32_t value) {
    Guard guard(10U + value);
    try {
        const uint32_t result = frame2(value) + 1U;
        log_event(EV_RETURN, result);
        return result;
    } catch (const Error& error) {
        log_event(EV_CAUGHT, error.code);
        return error.code;
    }
}

// Case 2: rethrow of a modified exception, caught by its derived type.
SR_NOINLINE void rethrow_inner(uint32_t value) {
    Guard guard(40U);
    Derived derived;
    derived.code = value;
    derived.extra = value ^ 0x55U;
    throw derived;
}

SR_NOINLINE void rethrow_middle(uint32_t value) {
    try {
        rethrow_inner(value);
    } catch (Error& error) {
        log_event(EV_RETHROW, error.code);
        error.code += 1U;
        throw;
    }
}

SR_NOINLINE uint32_t rethrow_outer(uint32_t value) {
    try {
        rethrow_middle(value);
    } catch (const Derived& derived) {
        log_event(EV_CAUGHT_DERIVED, (derived.code << 8) | derived.extra);
        return derived.code;
    }
    return 0U;
}

// Case 3: catch-all, then a rethrow inside the handler caught by type.
SR_NOINLINE void throw_int(uint32_t value) {
    Guard guard(50U);
    throw static_cast<int>(value);
}

SR_NOINLINE uint32_t catch_all(uint32_t value) {
    try {
        throw_int(value);
    } catch (...) {
        log_event(EV_CATCH_ALL, value);
        try {
            throw;
        } catch (int caught) {
            log_event(EV_CAUGHT_INT, static_cast<uint32_t>(caught));
            return static_cast<uint32_t>(caught);
        }
    }
    return 0U;
}

// Case 4: a new exception thrown from a handler; the first one is destroyed.
SR_NOINLINE uint32_t nested_handler(uint32_t value) {
    try {
        try {
            throw Tracked(value);
        } catch (Tracked& tracked) {
            log_event(EV_IN_HANDLER, tracked.id);
            throw Error{tracked.id + 1U};
        }
    } catch (const Error& error) {
        log_event(EV_CAUGHT, error.code);
        return error.code;
    }
    return 0U;
}

// Case 5: unwinding through an indirect call and a frame that saves d8-d11.
// The catcher keeps a double live across the call; the unwinder must restore
// the callee-saved VFP registers the middle frame clobbered.
using Thrower = uint32_t (*)(uint32_t);
Thrower volatile g_thrower = &frame3;

SR_NOINLINE double vfp_middle(double input, uint32_t value) {
    Guard guard(60U + value);
    const double scaled = input * 1.5;
    __asm__ volatile(
        "vmov.f64 d8, #1.0\n\tvmov.f64 d9, #2.0\n\tvmov.f64 d10, #3.0\n\tvmov.f64 d11, #4.0"
        ::: "d8", "d9", "d10", "d11");
    log_event(EV_INDIRECT, value);
    const uint32_t result = g_thrower(value);
    return scaled + static_cast<double>(result);
}

SR_NOINLINE uint32_t vfp_catcher(uint32_t value) {
    double keep = static_cast<double>(value) * 0.25 + 3.0;
    uint32_t result = 0U;
    try {
        const double computed = vfp_middle(keep, value);
        result = static_cast<uint32_t>(computed * 4.0);
        log_event(EV_VFP_RESULT, result);
    } catch (const Error& error) {
        log_event(EV_CAUGHT, error.code);
        result = error.code;
    }
    keep = keep * 2.0;
    uint64_t bits = 0U;
    __builtin_memcpy(&bits, &keep, sizeof(bits));
    log_event(EV_VFP_KEEP_LO, static_cast<uint32_t>(bits));
    log_event(EV_VFP_KEEP_HI, static_cast<uint32_t>(bits >> 32));
    return result;
}

// Case 6: sigsetjmp/siglongjmp across two frames (no destructors skipped).
sigjmp_buf g_jump;

SR_NOINLINE void jump_inner(uint32_t value) {
    log_event(EV_JUMP_INNER, value);
    siglongjmp(g_jump, static_cast<int>(value));
}

SR_NOINLINE void jump_middle(uint32_t value) {
    log_event(EV_JUMP_MIDDLE, value);
    jump_inner(value * 2U);
}

SR_NOINLINE uint32_t jump_owner(uint32_t value) {
    volatile uint32_t local = value * 3U + 1U;
    const int resumed = sigsetjmp(g_jump, 1);
    if (resumed == 0) {
        log_event(EV_SETJMP_FIRST, local);
        local = local + 5U;
        jump_middle(value);
    }
    log_event(EV_SETJMP_SECOND, static_cast<uint32_t>(resumed));
    log_event(EV_SETJMP_LOCAL, local);
    return static_cast<uint32_t>(resumed) + local;
}

[[noreturn]] void fixture_fatal() {
    log_event(EV_FATAL, 0U);
    abort();
}

}  // namespace

// Fatal-only libc++abi hooks.  Defining them here keeps cxa_default_handlers.o
// (and with it the demangler) and abort_message.o (syslog, vasprintf, and
// android_set_abort_message) out of the static link.
extern "C" {
SR_HIDDEN void (*__cxa_terminate_handler)() = fixture_fatal;
SR_HIDDEN void (*__cxa_unexpected_handler)() = fixture_fatal;

SR_HIDDEN __attribute__((noreturn)) void abort_message(const char*, ...) {
    fixture_fatal();
}

// libc++abi allocates exceptions with posix_memalign(8).  Bionic's ARM32
// malloc already returns 8-byte-aligned blocks, so this is exact and keeps
// the import set inside the existing boundary ledger's malloc family.
SR_HIDDEN int posix_memalign(void** result, size_t alignment, size_t size) {
    if (alignment > 8U || (alignment & (alignment - 1U)) != 0U) return EINVAL;
    void* block = malloc(size == 0U ? 1U : size);
    if (block == nullptr) return ENOMEM;
    *result = block;
    return 0;
}

__attribute__((visibility("default"))) uint32_t sr_c4_eh_run(int fd) {
    g_fd = fd;
    g_sequence = 0U;
    uint32_t accumulator = 0U;
    log_event(EV_BEGIN, 0x53524334U);
    try {
        for (uint32_t value = 0U; value < 4U; ++value) {
            log_event(EV_CASE, 0x100U + value);
            accumulator = accumulator * 31U + frame1(value);
            log_event(EV_CASE, 0x200U + value);
            accumulator = accumulator * 31U + rethrow_outer(value + 9U);
            log_event(EV_CASE, 0x300U + value);
            accumulator = accumulator * 31U + catch_all(value + 100U);
            log_event(EV_CASE, 0x400U + value);
            accumulator = accumulator * 31U + nested_handler(value + 200U);
            log_event(EV_CASE, 0x500U + value);
            accumulator = accumulator * 31U + vfp_catcher(value);
            log_event(EV_CASE, 0x600U + value);
            accumulator = accumulator * 31U + jump_owner(value);
        }
    } catch (...) {
        log_event(EV_ESCAPED, 0U);
    }
    log_event(EV_DONE, accumulator);
    return accumulator;
}
}

#pragma once

#include <cstdio>

#include <fmt/format.h>

// The supplied Dynarmic archive references its host application's logging
// macro from the POSIX fault handler. Keep that diagnostic dependency private
// to this bridge; it is not part of the ARMport protocol or semantics.
#define LOG_ERROR(_category_, ...) ::fmt::print(stderr, __VA_ARGS__)

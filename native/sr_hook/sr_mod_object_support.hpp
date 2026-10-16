#pragma once
#include <cstdint>
// Native private pointers stay LP64; generated guest fields are ILP32.
namespace sr_mod { using GuestAddress = std::uint32_t; }
static_assert(sizeof(sr_mod::GuestAddress) == 4);
// Game code addresses as values are guest addresses: a game code location
// (0 outside the image) and the ARM32 return address of the innermost hooked
// call, which is what __builtin_return_address(0) gives a hook on ARMv7.
extern "C" std::uint32_t sr_mod_game_code_address(std::uint32_t offset);
extern "C" std::uint32_t sr_mod_hook_guest_return(void);
// A game code location kept as an untyped pointer value: its guest address,
// like the integers above (vtable slot views compare equal to it); never a
// native callable.
extern "C" void* sr_mod_game_code_pointer(std::uint32_t offset);

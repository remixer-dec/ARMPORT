#pragma once
#include <cstdint>

// A native C-ABI function that calls the guest function at `target` with the
// source prototype `signature` (mf_game_function_v1 letters: result, then each
// argument). Null for an unsupported signature or once every adapter is used.
void* sr_mod_game_call_bind(std::uint32_t target, const char* signature);

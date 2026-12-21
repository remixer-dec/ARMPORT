#!/bin/sh
# Links the ARM64 libmodlauncher from the rewritten built-in objects and installs it
# as an --arm64 build input. Run on the builder with the .env values:
#   ssh ... "ANDROID_NDK_ROOT=... ARMPORT_WORKER_VARIANT_DIR=... ARMPORT_WORKER_MOD_INPUTS_DIR=... sh -s" < this file
set -e
variant=${ARMPORT_WORKER_VARIANT_DIR:?set ARMPORT_WORKER_VARIANT_DIR}
inputs=${ARMPORT_WORKER_MOD_INPUTS_DIR:?set ARMPORT_WORKER_MOD_INPUTS_DIR}
cd "$variant/launcher-revive"
TC=${ANDROID_NDK_ROOT:?set ANDROID_NDK_ROOT}/toolchains/llvm/prebuilt/linux-aarch64/bin/
OLD="custom_server es3_context failed_file_diagnostics frame_clear_fix framebuffer_format gamma_restore gpu_resource_leak_fixes language_support_fixes memory_fixes memory_stability multiplayer_master_server_fix render_resolution resource_overrides shader_compatibility touch_active_rect touch_history_fix tree_lod_dither"
NEW="controls crouching depth_precision fast_loading gamepad_mapping keyboard_mouse shadow_depth_texture shadow_fixes shadow_window shadow_restore third_party_module_support module_resources module_resource_merge technique_aliases bone_limit touch_common touch_controls touch_trade touch_ui_fixes touch_dialogs touch_map touch_combat virtual_keyboard texture_formats texture_streaming"
OBJS=""
for u in $OLD; do case " frame_clear_fix memory_fixes memory_stability " in *" $u "*) ;; *) cp ../compat-objects/$u/compatible.o cohort-revive/$u.o;; esac; OBJS="$OBJS cohort-revive/$u.o"; done
for u in $NEW; do cp ../compat-objects/$u/compatible.o cohort-revive/$u.o; OBJS="$OBJS cohort-revive/$u.o"; done
${TC}aarch64-linux-android24-clang -c -fPIC sr_hook_trampoline.S -o sr_hook_trampoline.o
${TC}aarch64-linux-android24-clang -c -fPIC sr_mod_code_map.S -o sr_mod_code_map.o
${TC}aarch64-linux-android24-clang++ -std=c++17 -O2 -fPIC -fno-exceptions -fno-rtti -mno-outline-atomics \
  -fvisibility=hidden -I. -Ithird_party/bytehook/include -Ithird_party/shadowhook/include \
  -fuse-ld=lld -static-libstdc++ -shared -Wl,--no-undefined -Wl,--exclude-libs,ALL \
  -Wl,--version-script=host-exports.map \
  -Wl,-z,separate-loadable-segments,-z,max-page-size=65536,-z,common-page-size=65536 \
  sr_mod_launcher.cpp sr_mod_compat.cpp sr_mod_game_call.cpp sr_mod_patch.cpp sr_mod_memory.cpp sr_mod_new.cpp sr_mod_handle.cpp \
  modframework/runtime.cpp modframework/elf_loader.cpp modframework/policy.cpp modframework/text_template.cpp modframework/jni_bridge.cpp \
  modding/hooks.cpp modding/callbacks.cpp native_mods.cpp cohort_registry.cpp $OBJS sr_hook.o sr_hook_trampoline.o sr_mod_code_map.o \
  -L"$variant/libraries" -L"$inputs/jniLibs" -lmbtextures -lbytehook -lshadowhook -llog -lEGL -lGLESv3 -landroid -lz -ldl \
  -o libmodlauncher-link.so
cp libmodlauncher-link.so "$inputs/jniLibs/libmodlauncher.so"
ls -l "$inputs/jniLibs/libmodlauncher.so"

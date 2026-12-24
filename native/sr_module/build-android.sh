#!/bin/sh
set -eu

if [ "$#" -ne 3 ] && [ "$#" -ne 4 ]; then
    echo "usage: build-android.sh LINK_KIT NDK_ROOT NEW_OUTPUT_DIR [PRODUCT_CONFIG]" >&2
    exit 64
fi

kit=$1
ndk_root=$2
output=$3
product_config=${4:-$kit/product-build.conf}
if [ ! -f "$product_config" ]; then
    echo "SR_C5_ANDROID_PRODUCT_CONFIG_MISSING" >&2
    exit 2
fi
toolchain=$ndk_root/toolchains/llvm/prebuilt/linux-aarch64/bin
clang=$toolchain/aarch64-linux-android24-clang
archiver=$toolchain/llvm-ar

if [ ! -x "$clang" ] || [ ! -x "$archiver" ]; then
    echo "SR_C5_ANDROID_TOOLCHAIN_MISSING" >&2
    exit 2
fi
revision=$(sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' \
    "$ndk_root/source.properties" | head -n 1)
case "$revision" in
    23.*) ;;
    *) echo "SR_C5_ANDROID_NDK_NOT_R23" >&2; exit 2 ;;
esac
if [ -e "$output" ]; then
    echo "SR_C5_ANDROID_OUTPUT_EXISTS" >&2
    exit 2
fi

# Generated locally from a validated profile. It contains data-only calls to
# sr_link_owner in dependency order; no product names live in this runner.
sr_gl_hidden_extensions=
sr_gl_hidden_vendors=
sr_gl_depth_offset_bits=0
sr_arm32_cpu_identity=1
sr_start_text=
sr_engine_functions=
. "$product_config"

mkdir -p "$output/objects/runtime" "$output/libraries"
flags="-D_GNU_SOURCE -march=armv8-a -O2 -fPIC -fvisibility=hidden -Wall -Wextra -Werror"
flags="$flags -DSR_ARM32_CPU_IDENTITY=$sr_arm32_cpu_identity"
if [ "${SR_DISPATCH_PROFILE:-0}" = 1 ]; then
    # Diagnostic dispatch counters (sr_dispatch.c); never shipped. Library
    # stubs need it too, so that every transfer reaches the recorder.
    flags="$flags -DSR_DISPATCH_PROFILE"
fi
library_flags=$flags
if [ "${SR_ENABLE_LIVE_LOG:-0}" = 1 ]; then
    flags="$flags -DSR_ENABLE_LIVE_LOG"
fi
if [ -f "$kit/launcher-integration.json" ]; then
    # The combined host wraps native built-in fclose calls. Runtime close
    # implementations must still reach libc, never recurse into that wrapper.
    flags="$flags -DSR_EMBEDDED_WINDOW -Dfclose=__real_fclose"
fi
if [ -f "$kit/trace-integration.json" ]; then
    flags="$flags -DSR_E2_TRACE_REQUIRED"
fi
if [ -f "$kit/record-only-integration.json" ]; then
    flags="$flags -DSR_E2_RECORD_FILE_LIMIT=67108864"
fi
sr_compile() {
    "$clang" $flags -I"$kit/include" -I"$kit/runtime" "$@"
}

set --
for source in sr_log.c sr_live.c sr_window.c sr_heap.c sr_thread.c sr_dispatch.c \
              sr_ehabi.c sr_trap.c sr_init.c sr_runtime_layout.c sr_variants.c; do
    object=$output/objects/runtime/${source%.c}.o
    sr_compile -std=c11 -fno-builtin -pthread -c "$kit/runtime/$source" -o "$object"
    set -- "$@" "$object"
done
if [ -f "$kit/native-integration.json" ]; then
    for source in sr_hle_core.c sr_hle_format.c sr_hle_syscall.c sr_hle_thread.c sr_hle_width.c sr_unity_drag.c sr_unity_text.c sr_unity_words.c sr_opensl.c \
                  sr_marshal_activity.c sr_marshal_bridge.c sr_marshal_handle.c sr_marshal_jni.c \
                  sr_marshal_wide.c sr_marshal_file.c sr_export_bridge.c; do
        object=$output/objects/runtime/${source%.c}.o
        sr_compile -std=c11 -fno-builtin -pthread -c "$kit/runtime/$source" -o "$object"
        set -- "$@" "$object"
    done
    # Frozen kits predating GL ownership remain buildable. Current source kits
    # include this owner; a missing owner makes its new operations fail closed.
    if [ -f "$kit/runtime/sr_marshal_gl.c" ]; then
        object=$output/objects/runtime/sr_marshal_gl.o
        sr_compile -std=c11 -fno-builtin -pthread \
            "-DSR_GL_HIDDEN_EXTENSIONS=\"$sr_gl_hidden_extensions\"" \
            "-DSR_GL_HIDDEN_VENDORS=\"$sr_gl_hidden_vendors\"" \
            -c "$kit/runtime/sr_marshal_gl.c" -o "$object"
        set -- "$@" "$object"
    fi
    object=$output/objects/runtime/sr_opensl_thunks.o
    sr_compile -c "$kit/runtime/sr_opensl.S" -o "$object"
    set -- "$@" "$object"
fi
# Diagnostic integration is explicit and all-or-nothing. Normal kits retain
# their existing source/link path; adapters never silently promote a stub.
if [ -f "$kit/trace-integration.json" ]; then
    for source in sr_e2_trace.c sr_e2_variadic.c sr_e2_memory_effects.c sr_e2_file_effects.c sr_e2_cursor.c \
                  sr_e2_recorder.c sr_e1_observe.c sr_e2_payload_capture.c sr_e2_report.c sr_e2_api_bytes.c \
                  sr_e2_api.c sr_e2_api_effects.c; do
        object=$output/objects/runtime/${source%.c}.o
        sr_compile -std=c11 -fno-builtin -pthread -c "$kit/runtime/$source" -o "$object"
        set -- "$@" "$object"
    done
fi
if [ -f "$kit/record-only-integration.json" ]; then
    for source in sr_e2_record_only.c sr_e2_record_contracts.c; do
        object=$output/objects/runtime/${source%.c}.o
        sr_compile -std=c11 -fno-builtin -pthread -c "$kit/runtime/$source" -o "$object"
        set -- "$@" "$object"
    done
fi
entry=$output/objects/runtime/sr_entry.o
sr_compile -c "$kit/runtime/sr_entry.S" -o "$entry"
set -- "$@" "$entry"
"$archiver" rcsD "$output/libsr_runtime.a" "$@"
if [ -f "$kit/launcher-integration.json" ]; then
    # The launcher hides C++ archive symbols with --exclude-libs. Link the
    # runtime as a relocatable object so its explicit SR_API exports survive.
    "$toolchain/ld.lld" -r -o "$output/sr_runtime.o" \
        --whole-archive "$output/libsr_runtime.a" --no-whole-archive
    flags=$library_flags
fi

sr_compile -c "$kit/runtime/sr_stubs.S" -o "$output/objects/sr_stubs.o"
sr_compile -std=c11 -fno-builtin -pthread $sr_start_text $sr_engine_functions -c \
    "$kit/runtime/sr_library_ctor.c" -o "$output/objects/sr_library_ctor.o"
sr_compile -c "$kit/runtime/sr_lookup_forwarders.S" \
    -o "$output/objects/sr_lookup_forwarders.o"
sr_compile -std=c11 -fno-builtin -pthread -c \
    "$kit/shared/sr_thunk_support.c" -o "$output/objects/sr_thunk_support.o"
sr_compile -std=c11 -fno-builtin -pthread -c \
    "$kit/shared/sr_boundary_data.c" -o "$output/objects/sr_boundary_data.o"

if [ "$sr_gl_depth_offset_bits" != 0 ]; then
    sr_compile -std=c11 -fno-builtin -pthread -c "$kit/runtime/sr_gl_depth_offset.c" \
        "-DSR_GL_DEPTH_OFFSET_BITS=$sr_gl_depth_offset_bits" -o "$output/objects/sr_gl_depth_offset.o"
fi

common="-shared -nostdlib++ -fuse-ld=lld -Wl,--no-undefined -Wl,-z,relro -Wl,-z,now -Wl,-z,max-page-size=16384 -Wl,--build-id=none"
if [ "${SR_RUNTIME_ONLY:-0}" = 1 ]; then
    printf 'SR native runtime archive ready\n'
    exit 0
fi
sr_use_provider() {
    [ -f "${SR_NATIVE_PROVIDER:-}" ] || { echo 'SR_NATIVE_PROVIDER_MISSING' >&2; exit 2; }
    cp "$SR_NATIVE_PROVIDER" "$output/libraries/$1"
}
sr_link_owner() {
    name=$1
    tag=$2
    directory=$kit/libraries/$3
    dependencies=$4
    host_libraries=$5
    runtime_owner=$6
    lookup_owner=$7
    boundary_owner=$8
    version_script=$kit/$9
    owner=$3
    mkdir -p "$output/objects/$owner"
    sr_compile -std=c11 -fno-builtin -c "$directory/sr_thunks.c" \
        -o "$output/objects/$owner/sr_thunks_c.o"
    sr_compile -c "$directory/sr_thunks.S" \
        -o "$output/objects/$owner/sr_thunks_s.o"
    sr_compile -std=c11 -fno-builtin -c "$directory/sr_trampolines.c" \
        -o "$output/objects/$owner/sr_trampolines.o"
    # Only the accepted translated object owns ARM32 literals after BRKs.
    # Keep native thunks and helpers outside the generated-code markers.
    set -- "$directory/text-begin.o" "$directory/translated.o" "$directory/text-end.o" \
        "$directory/direct-imports.o" \
        "$output/objects/$owner/sr_thunks_c.o" "$output/objects/$owner/sr_thunks_s.o" \
        "$output/objects/$owner/sr_trampolines.o" \
        "$directory/tables.o" \
        "$output/objects/sr_stubs.o" "$output/objects/sr_library_ctor.o"
    if [ -f "$kit/translation-layout.json" ]; then
        sr_compile -c "$directory/sr_translation_veneers.S" \
            -o "$output/objects/$owner/sr_translation_veneers.o"
        set -- "$@" "$output/objects/$owner/sr_translation_veneers.o" \
            "@$directory/sr_translation_wrap.rsp" "-Wl,-T,$kit/sr_translation_layout.ld"
    fi
    if [ -f "$kit/trace-integration.json" ] && [ -f "$directory/sr_e2_calls.c" ]; then
        sr_compile -std=c11 -fno-builtin -c "$directory/sr_e2_calls.c" \
            -o "$output/objects/$owner/sr_e2_calls.o"
        set -- "$@" "$output/objects/$owner/sr_e2_calls.o"
    fi
    if [ -f "$kit/native-integration.json" ]; then
        for source in sr_marshal_calls.c sr_exports.c sr_exports.S sr_jni_calls.c sr_jni_thunks.S sr_jni_natives.c sr_gl_frontend_jni.c \
                      sr_host_lookups.S sr_host_lookups.c sr_host_lookup_calls.c \
                      sr_host_lookup_direct.c; do
            [ -f "$directory/$source" ] || continue
            object=$output/objects/$owner/$(printf '%s' "$source" | tr . _).o
            case "$source" in
                *.c) sr_compile -std=c11 -fno-builtin -pthread -c "$directory/$source" -o "$object";;
                *) sr_compile -c "$directory/$source" -o "$object";;
            esac
            set -- "$@" "$object"
        done
    fi
    if [ "$runtime_owner" -eq 1 ]; then
        [ ! -f "$kit/launcher-integration.json" ] || { echo 'SR_DUPLICATE_RUNTIME_OWNER' >&2; exit 2; }
        set -- "$@" -Wl,--whole-archive "$output/libsr_runtime.a" -Wl,--no-whole-archive
    fi
    if [ "$boundary_owner" -eq 1 ]; then
        set -- "$@" "$output/objects/sr_thunk_support.o" "$output/objects/sr_boundary_data.o"
    fi
    if [ "$lookup_owner" -eq 1 ]; then
        set -- "$@" "$output/objects/sr_lookup_forwarders.o"
    fi
    case "$sr_gl_depth_offset_bits $host_libraries " in
        0*) ;;
        *" -lGLESv2 "*) set -- "$@" "$output/objects/sr_gl_depth_offset.o" -Wl,--wrap=glPolygonOffset;;
    esac
    for dependency in $dependencies; do
        set -- "$@" "-l:$dependency"
    done
    "$clang" $common "-Wl,-soname,$name" "-Wl,--version-script=$version_script" \
        "-Wl,--defsym=sr_${tag}_text_end_size=sr_${tag}_text_end-sr_${tag}_text_begin" \
        -L"$output/libraries" -Wl,--no-as-needed "$@" $host_libraries \
        -o "$output/libraries/$name"
}

sr_build_product

{
    printf 'schema\tarmport_sr_c5_android_build_v1\n'
    printf 'decision\tPASS\n'
    printf 'ndk_revision\t%s\n' "$revision"
    printf 'target\taarch64-linux-android24\n'
    printf 'libraries\t%s\n' "$sr_product_library_count"
} > "$output/build-record.tsv"

printf 'SR-C5 Android link PASS: libraries=%s target=aarch64-linux-android24\n' "$sr_product_library_count"

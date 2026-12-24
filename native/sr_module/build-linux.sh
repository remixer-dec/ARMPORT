#!/bin/sh
# Full Linux aarch64/glibc link of a native-integration SR kit (LX-02).
# Mirrors build-android.sh: same kit inputs and owner graph, plus the Linux
# platform backend (native/sr_platform/linux) in the runtime owner. Runs on
# any aarch64 glibc host; the TrimUI builder links the shippable set.
# SR_LINUX_INCLUDE_PATH: optional header-only directory searched after the
# system headers (zlib.h for the dlopen'ed libz boundary).
set -eu

if [ "$#" -ne 4 ]; then
    echo "usage: build-linux.sh LINK_KIT PLATFORM_DIR NEW_OUTPUT_DIR PRODUCT_CONFIG" >&2
    exit 64
fi

kit=$1
platform=$2
output=$3
product_config=$4
cc=${CC:-gcc}
archiver=${AR:-ar}
nm=${NM:-nm}

for required in "$kit/native-integration.json" "$kit/manifest.json" "$product_config" \
                "$platform/sr_platform.h" "$platform/exports.txt" "$platform/egl-wraps.txt" \
                "$platform/sr_translation_layout_gnu.ld"; do
    [ -f "$required" ] || { echo "SR_LINUX_INPUT_MISSING: $required" >&2; exit 2; }
done
# Launcher-hosted runtimes (R2) and diagnostic integrations are not part of
# the Linux flavor yet; they fail here instead of linking a partial product.
for unsupported in launcher-integration.json trace-integration.json record-only-integration.json; do
    if [ -f "$kit/$unsupported" ]; then
        echo "SR_LINUX_KIT_UNSUPPORTED: $unsupported" >&2
        exit 2
    fi
done
if [ -e "$output" ]; then
    echo "SR_LINUX_OUTPUT_EXISTS" >&2
    exit 2
fi
command -v "$cc" >/dev/null || { echo "SR_LINUX_TOOLCHAIN_MISSING: $cc" >&2; exit 2; }

# Generated from the validated profile (render_linux_product_config): data-only
# sr_link_owner calls in dependency order with Linux host libraries.
sr_gl_hidden_extensions=
sr_gl_hidden_vendors=
sr_gl_depth_offset_bits=0
sr_arm32_cpu_identity=1
. "$product_config"

mkdir -p "$output/objects/runtime" "$output/objects/platform" "$output/libraries"
flags="-D_GNU_SOURCE -march=armv8-a -O2 -fPIC -fvisibility=hidden -Wall -Wextra -Werror"
flags="$flags -DSR_ARM32_CPU_IDENTITY=$sr_arm32_cpu_identity"
sr_compile() {
    "$cc" $flags -I"$kit/include" -I"$kit/runtime" -I"$platform" \
        ${SR_LINUX_INCLUDE_PATH:+-idirafter "$SR_LINUX_INCLUDE_PATH"} "$@"
}
sr_compile_c() {
    sr_compile -std=c11 -fno-builtin -pthread "$@"
}

set --
for source in sr_log.c sr_live.c sr_window.c sr_heap.c sr_thread.c sr_dispatch.c \
              sr_ehabi.c sr_trap.c sr_init.c sr_runtime_layout.c sr_variants.c \
              sr_hle_core.c sr_hle_format.c sr_hle_syscall.c sr_hle_thread.c sr_hle_width.c sr_unity_drag.c sr_unity_text.c sr_unity_words.c sr_opensl.c \
              sr_marshal_activity.c sr_marshal_bridge.c sr_marshal_handle.c sr_marshal_jni.c \
              sr_marshal_wide.c sr_marshal_file.c sr_export_bridge.c sr_marshal_gl.c; do
    object=$output/objects/runtime/${source%.c}.o
    sr_compile_c "-DSR_GL_HIDDEN_EXTENSIONS=\"$sr_gl_hidden_extensions\"" \
        "-DSR_GL_HIDDEN_VENDORS=\"$sr_gl_hidden_vendors\"" \
        -c "$kit/runtime/$source" -o "$object"
    set -- "$@" "$object"
done
sr_compile -c "$kit/runtime/sr_opensl.S" -o "$output/objects/runtime/sr_opensl_thunks.o"
sr_compile -c "$kit/runtime/sr_entry.S" -o "$output/objects/runtime/sr_entry.o"
"$archiver" rcsD "$output/libsr_runtime.a" "$@" \
    "$output/objects/runtime/sr_opensl_thunks.o" "$output/objects/runtime/sr_entry.o"

set --
for source in sr_platform_ndk.c sr_platform_jni.c sr_platform_egl.c sr_platform_diag.c; do
    object=$output/objects/platform/${source%.c}.o
    sr_compile_c -c "$platform/$source" -o "$object"
    set -- "$@" "$object"
done
"$archiver" rcsD "$output/libsr_platform.a" "$@"
sr_compile_c -c "$platform/sr_platform_libc.c" -o "$output/objects/platform/sr_platform_libc.o"

sr_compile -c "$kit/runtime/sr_stubs.S" -o "$output/objects/sr_stubs.o"
sr_compile_c -c "$kit/runtime/sr_library_ctor.c" -o "$output/objects/sr_library_ctor.o"
sr_compile -c "$kit/runtime/sr_lookup_forwarders.S" -o "$output/objects/sr_lookup_forwarders.o"
sr_compile_c -c "$kit/shared/sr_thunk_support.c" -o "$output/objects/sr_thunk_support.o"
sr_compile_c -DSR_LINUX_PRODUCT -c "$kit/shared/sr_boundary_data.c" -o "$output/objects/sr_boundary_data.o"

wraps=$(grep -v '^#' "$platform/egl-wraps.txt")
platform_exports=$(grep -v '^#' "$platform/exports.txt")
common="-shared -Wl,--no-undefined -Wl,-z,relro -Wl,-z,now -Wl,-z,max-page-size=16384 \
-Wl,-z,noexecstack -Wl,--build-id=none -static-libgcc"

if [ "$sr_gl_depth_offset_bits" != 0 ]; then
    sr_compile_c -c "$kit/runtime/sr_gl_depth_offset.c" \
        "-DSR_GL_DEPTH_OFFSET_BITS=$sr_gl_depth_offset_bits" -o "$output/objects/sr_gl_depth_offset.o"
fi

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
    objects=$output/objects/$owner
    mkdir -p "$objects"
    set -- "$directory/direct-imports.o"
    for source in sr_thunks.c sr_thunks.S sr_trampolines.c sr_marshal_calls.c sr_exports.c sr_exports.S \
                  sr_jni_calls.c sr_jni_thunks.S sr_jni_natives.c sr_gl_frontend_jni.c; do
        [ -f "$directory/$source" ] || continue
        object=$objects/$(printf '%s' "$source" | tr . _).o
        case "$source" in
            *.c) sr_compile_c -c "$directory/$source" -o "$object";;
            *) sr_compile -c "$directory/$source" -o "$object";;
        esac
        set -- "$@" "$object"
    done
    owner_objects=$*
    # Translated objects keep their accepted bytes; only the island placement
    # differs from Android (GNU ld form of the stable layout).
    set -- "$directory/text-begin.o" "$directory/translated.o" "$directory/text-end.o" "$@" \
        "$directory/tables.o" "$output/objects/sr_stubs.o" "$output/objects/sr_library_ctor.o" \
        "$output/objects/platform/sr_platform_libc.o"
    if [ -f "$kit/translation-layout.json" ]; then
        sr_compile -c "$directory/sr_translation_veneers.S" -o "$objects/sr_translation_veneers.o"
        set -- "$@" "$objects/sr_translation_veneers.o" "@$directory/sr_translation_wrap.rsp" \
            "-Wl,-T,$platform/sr_translation_layout_gnu.ld"
    fi
    if [ "$runtime_owner" -eq 1 ]; then
        # The runtime owner calls real EGL; game code it owns must not import
        # a bound EGL symbol, because --wrap cannot apply to this library.
        bound=$("$nm" -u $owner_objects | awk '{print $NF}' | grep -Fx "$wraps" || true)
        if [ -n "$bound" ]; then
            echo "SR_LINUX_EGL_RUNTIME_OWNER: $name imports $(echo $bound)" >&2
            exit 2
        fi
        awk -v extra="$platform_exports" '
            { print }
            /^[[:space:]]*global:/ && !done { n = split(extra, names, "\n");
                for (i = 1; i <= n; ++i) if (names[i] != "") print "        " names[i] ";";
                done = 1 }' "$version_script" > "$objects/exports.map"
        grep -q 'sr_platform_\*;' "$objects/exports.map" || {
            echo "SR_LINUX_VERSION_SCRIPT: $name" >&2; exit 2; }
        version_script=$objects/exports.map
        set -- "$@" -Wl,--whole-archive "$output/libsr_runtime.a" "$output/libsr_platform.a" \
            -Wl,--no-whole-archive
    else
        for symbol in $wraps; do set -- "$@" "-Wl,--wrap=$symbol"; done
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
    "$cc" $common "-Wl,-soname,$name" "-Wl,--version-script=$version_script" \
        "-Wl,--defsym=sr_${tag}_text_end_size=sr_${tag}_text_end-sr_${tag}_text_begin" \
        -L"$output/libraries" ${SR_LINUX_LIBRARY_PATH:+-L"$SR_LINUX_LIBRARY_PATH"} \
        ${SR_LINUX_RPATH_LINK:+-Wl,-rpath-link,"$SR_LINUX_RPATH_LINK"} \
        -Wl,--no-as-needed "$@" $host_libraries -pthread -Wl,-rpath,'$ORIGIN' \
        -o "$output/libraries/$name"
    # Dependency order: the runtime owner loads first (mbexp reads this list).
    printf '%s\n' "$name" >> "$output/libraries/load-order.txt"
}

sr_build_product

# The game executable needs SDL2 headers and libraries (the TrimUI SDK and the
# device mirror on the builder); hosts without them link the product only.
launcher=SKIPPED
if [ -n "${SR_LINUX_LAUNCHER_CFLAGS:-}" ]; then
    "$cc" -std=c11 -D_GNU_SOURCE -march=armv8-a -O2 -Wall -Wextra -Werror -I"$platform" \
        $SR_LINUX_LAUNCHER_CFLAGS "$platform/launcher/mbexp.c" -o "$output/mbexp" \
        -static-libgcc ${SR_LINUX_LAUNCHER_LIBS:--lSDL2 -lEGL} -ldl
    launcher=BUILT
fi

{
    printf 'schema\tarmport_sr_linux_build_v1\n'
    printf 'decision\tPASS\n'
    printf 'compiler\t%s\n' "$("$cc" -dumpfullversion 2>/dev/null || "$cc" -dumpversion)"
    printf 'target\taarch64-linux-gnu\n'
    printf 'libraries\t%s\n' "$sr_product_library_count"
    printf 'launcher\t%s\n' "$launcher"
} > "$output/build-record.tsv"

printf 'SR Linux link PASS: libraries=%s launcher=%s target=aarch64-linux-gnu\n' \
    "$sr_product_library_count" "$launcher"

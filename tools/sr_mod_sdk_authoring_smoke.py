#!/usr/bin/env python3
"""Build independent public-only dual-ABI packages with the existing worker.

This is SDK construction/ABI verification, not a game or exact-PC campaign.
Stop on the first failed construction, execution or rejection check.
"""
import argparse
import io
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile

from armport.machine_paths import mod_sdk_dir, worker_toolchain_bin, worker_variant_dir
from sr_mod_object_build import remote, RemoteBuildError


def compiler_proxy(tool, local_root, workdir, arguments):
    """Use worker NDK tools while running the SDK's standard Python locally.

    The worker has no Python. Only compiler/tool invocations cross SSH; the
    unmodified public build script and producer run in an isolated SDK folder.
    """
    mapped = [value.replace(str(local_root), workdir) for value in arguments]
    q = shlex.quote
    if '-o' in mapped:
        remote('mkdir -p '+q(str(Path(mapped[mapped.index('-o')+1]).parent)))
    for value in arguments:
        path = Path(value)
        if value.startswith('-') or not path.is_file() or not path.resolve().is_relative_to(local_root):
            continue
        destination = str(path).replace(str(local_root), workdir)
        remote('mkdir -p '+q(str(Path(destination).parent))+' && cat > '+q(destination), input=path.read_bytes())
    try:
        result = remote(shlex.join([worker_toolchain_bin()+tool, *mapped]))
    except RemoteBuildError as error:
        sys.stderr.write(error.stderr)
        raise SystemExit(1)
    sys.stdout.buffer.write(result.stdout.replace(workdir.encode(), str(local_root).encode()))
    sys.stderr.buffer.write(result.stderr)
    if tool == 'clang++' and '-o' in arguments:
        destination = Path(arguments[arguments.index('-o')+1])
    elif tool == 'llvm-objcopy':
        destination = Path(arguments[-1])
    else:
        return
    destination.write_bytes(remote('cat '+q(str(destination).replace(str(local_root), workdir))).stdout)

SOURCE = r'''#include "mod_api.h"
namespace unrelated_author {
using Original = double (*)(int32_t, double, uint64_t, int32_t, float);
Original previous;
double replacement(int32_t a, double b, uint64_t c, int32_t d, float e) {
    return previous(a + 1, b + 2, c + 3, d + 4, e + 5) + 0.25;
}
long replacement_long(long value) { return value; }
}
MF_MOD_START(unrelated)(const mf_api_v1* api, const mf_mod_context_v1* context) {
    using namespace unrelated_author;
    const mf_function_hook_v1 hook{sizeof(hook), MF_HOOK_CHAIN, "source-chain",
        "libMBExpMobile.so", nullptr, 0x1000, reinterpret_cast<void*>(&replacement),
        reinterpret_cast<void**>(&previous)};
    auto result = api->hook_function(context, &hook);
    if (result != MF_OK) return result;
    mf_function_hook_v1 assembled{};
    assembled.struct_size = sizeof(assembled);
    assembled.behavior = MF_HOOK_REPLACE;
    assembled.hook_id = "source-long";
    assembled.target_library = "libMBExpMobile.so";
    assembled.symbol = nullptr;
    assembled.offset = 0x2000;
    assembled.replacement = reinterpret_cast<void*>(&replacement_long);
    assembled.original = nullptr;
    return api->hook_function(context, &assembled);
}
'''

HARNESS = r'''#include "mod_api.h"
#include <cassert>
#include <cstring>
extern "C" mf_result_v1 mod_start(const mf_api_v1*, const mf_mod_context_v1*);
uint32_t stack_words[60];
const mf_game_hook_adapter_v1* adapters[2];
unsigned installations, executions, originals;
mf_result_v1 read_stack(const mf_mod_context_v1*, uint32_t i, uint32_t* v) {
    assert(i < 60); *v = stack_words[i]; return MF_OK;
}
mf_result_v1 write_stack(const mf_mod_context_v1*, uint32_t i, uint32_t v) {
    assert(i < 60); stack_words[i] = v; return MF_OK;
}
uint64_t bits(double value) { uint64_t result; memcpy(&result, &value, 8); return result; }
uint64_t original(uint32_t a, uint32_t padding, uint32_t lo, uint32_t hi) {
    ++originals; assert(a == 8 && padding == 0);
    uint64_t pair = uint64_t(lo) | uint64_t(hi) << 32;
    double b; memcpy(&b, &pair, 8); assert(b == 4.5);
    assert(stack_words[0] == 0x1234567b && stack_words[1] == 0x11223344);
    assert(static_cast<int32_t>(stack_words[2]) == -5);
    float e; memcpy(&e, &stack_words[3], 4); assert(e == 6.5f);
    return bits(19.5);
}
mf_result_v1 compatible(const mf_mod_context_v1*, const mf_function_hook_v1* request,
                        const mf_game_hook_adapter_v1* adapter) {
    assert(installations < 2 && adapter->source_abi == MF_GAME_ABI_ARM32_BASE);
    assert(request->replacement == adapter->native_replacement);
    adapters[installations++] = adapter;
    if (request->original) {
        *adapter->previous_core = reinterpret_cast<void*>(original);
        *request->original = adapter->native_original;
    }
    return MF_OK;
}
mf_result_v1 execute(const mf_mod_context_v1*, void (*callback)(void*), void* task) {
    ++executions; callback(task); return MF_OK;
}
mf_game_services_v1 game{sizeof(game), MF_GAME_ABI_ARM32_BASE, read_stack, write_stack,
                        nullptr, nullptr, nullptr};
const mf_game_services_v1* services(const mf_mod_context_v1*) { return &game; }
int main() {
    mf_api_v1 api{}; api.struct_size = sizeof(api); api.abi_version = MF_NATIVE_ABI_VERSION;
    api.hook_function_compatible = compatible; api.invoke_callback = execute; api.get_game_services = services;
    mf_mod_context_v1 context{};
    assert(mod_start(&api, &context) == MF_OK && installations == 2);
    stack_words[0] = 0x12345678; stack_words[1] = 0x11223344;
    stack_words[2] = static_cast<uint32_t>(-9);
    float e = 1.5f; memcpy(&stack_words[3], &e, 4);
    uint32_t saved[4]; memcpy(saved, stack_words, sizeof(saved));
    uint64_t b = bits(2.5);
    assert(adapters[0]->core_entry(7, 0, uint32_t(b), uint32_t(b >> 32)) == bits(19.75));
    assert(memcmp(saved, stack_words, sizeof(saved)) == 0 && originals == 1);
    assert(uint32_t(adapters[1]->core_entry(static_cast<uint32_t>(-7), 0, 0, 0)) == static_cast<uint32_t>(-7));
    assert(executions == 2);
}
'''


def run(output):
    output.mkdir(exist_ok=False)
    sdk = mod_sdk_dir()
    archive = output/'public-sdk-inputs.tar'
    with tarfile.open(archive, 'x') as tar:
        for name in ('build-mod.sh', 'generate-bindings.py', 'mod_api.h', 'mod_compat.hpp', 'README.md'):
            tar.add(sdk/name, arcname='sdk/'+name, recursive=False)
        for path in sorted((sdk/'_compiler').glob('*.py')):
            tar.add(path, arcname='sdk/_compiler/'+path.name, recursive=False)
        for name in ('mod.cpp', 'manifest.json'):
            tar.add(sdk/'demo-mod'/name, arcname='demo/'+name, recursive=False)
        for name, value in (('independent/mod.cpp', SOURCE),
                            ('independent/manifest.json', '{"schemaVersion":1,"id":"independent.sdk","name":"Independent","version":"1","modAbi":1}')):
            entry = tarfile.TarInfo(name); data = value.encode(); entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    workdir = worker_variant_dir()+'/public-sdk-authoring'
    q = shlex.quote
    remote('mkdir -p '+q(workdir))
    with archive.open('rb') as stream: remote('cd '+q(workdir)+' && tar -xf -', stdin=stream)
    isolated = output/'isolated'; isolated.mkdir()
    with tarfile.open(archive) as tar: tar.extractall(isolated, filter='data')
    environment = dict(os.environ, ANDROID_ABI='both', MF_COMPAT_MODE='automatic')
    for variable, tool in (('CXX', 'clang++'), ('OBJCOPY', 'llvm-objcopy'), ('READELF', 'llvm-readelf')):
        proxy = isolated/tool
        proxy.write_text('#!'+sys.executable+'\nimport sys\nsys.path[:0]='+repr([str(Path(__file__).parent), str(Path(__file__).resolve().parents[1]/'src')])+
            '\nfrom pathlib import Path\nfrom sr_mod_sdk_authoring_smoke import compiler_proxy\ncompiler_proxy('+repr(tool)+', Path('+repr(str(isolated))+'), '+repr(workdir)+', sys.argv[1:])\n')
        proxy.chmod(0o755)
        environment[variable] = str(proxy)

    def build(package):
        return subprocess.run(['sh', str(isolated/'sdk/build-mod.sh'), str(isolated/package), str(isolated/package/'out')],
                              env=environment, capture_output=True)

    for package in ('demo', 'independent'):
        result = build(package)
        (output/(package+'-build.log')).write_bytes(result.stdout+result.stderr)
        if result.returncode:
            print(result.stderr.decode()[-2500:])
            raise ValueError('PUBLIC_PACKAGE_CONSTRUCTION_FAILED '+package)
        for abi in ('armv7', 'arm64'):
            (output/(package+'.'+abi+'.o')).write_bytes((isolated/package/'out'/('mod.'+abi+'.o')).read_bytes())
        print('public_package=%s ARMv7=PASS ARM64=PASS private_headers=absent' % package, flush=True)
    harness = output/'abi-harness.cpp'; harness.write_text(HARNESS)
    binary = output/'abi-harness'
    subprocess.run(['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror', '-no-pie',
                    '-I'+str(sdk), str(harness), str(output/'independent.arm64.o'), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
    print('source_abi=PASS soft_float=PASS paired_stack=PASS original=PASS stack_restore=PASS signed_long=PASS', flush=True)
    rejected = [
        ('record', SOURCE.replace('long replacement_long(long value) { return value; }',
            'struct Record { long value; }; Record* replacement_long(Record* value) { return value; }'),
            'PUBLIC_HOOK_GAME_LAYOUT_OR_RESOURCE_ADAPTER_REQUIRED'),
        ('variadic', SOURCE.replace('long replacement_long(long value)', 'long replacement_long(long value, ...)'),
            'UNSUPPORTED_COMPILER_FUNCTION_ABI'),
        ('escape', SOURCE.replace('return api->hook_function(context, &assembled);',
            'auto escaped = api->hook_function; return escaped(context, &assembled);'),
            'DIRECT_PUBLIC_HOOK_SERVICE_REQUIRED'),
        ('target-branch', SOURCE.replace('return api->hook_function(context, &assembled);',
            '#if defined(__aarch64__)\nreturn api->hook_function(context, &assembled);\n#else\nreturn MF_OK;\n#endif'),
            'ARM64_GAME_HOOK_WITHOUT_SOURCE_BINDING'),
        ('nonzero-original', SOURCE.replace('assembled.original = nullptr;',
            'assembled.original = reinterpret_cast<void**>(4);'),
            'PATCH_BUFFER_STORAGE_ADDRESS_REQUIRED'),
    ]
    for label, source, reason in rejected:
        (isolated/'independent/mod.cpp').write_text(source)
        # Preserve the previously validated package across a rejected rebuild.
        published = isolated/'independent/out/mod.arm64.o'
        baseline = published.read_bytes()
        result = build('independent')
        (output/('rejected-'+label+'.log')).write_bytes(result.stdout+result.stderr)
        if not result.returncode or reason.encode() not in result.stderr:
            raise ValueError('EXPECTED_REJECTION_REQUIRED '+label)
        if published.read_bytes() != baseline:
            raise ValueError('REJECTED_REBUILD_CHANGED_PUBLISHED_PACKAGE')
        print('unsupported=%s rejection=PASS preserved_package=PASS' % label, flush=True)
    (output/'result.txt').write_text('decision=PASS packages=2 targets=2 ABI_execution=PASS unsupported=%d game_verified=no\n' % len(rejected))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    run(args.output.resolve())

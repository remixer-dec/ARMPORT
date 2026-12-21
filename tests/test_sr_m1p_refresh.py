from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import sr_m1p_refresh as refresh


class RegisteredDescriptorTests(unittest.TestCase):
    def test_inline_and_named_specs_match_compiled_registration(self):
        source = r'''
constexpr char inline_id[] = "builtin.inline";
constexpr char named_id[] = "builtin.named";
constexpr char copied_id[] = "builtin.copied";
bool register_with_framework() {
    runtime.register_built_in({inline_id, "1.0", prepare, activate});
    modframework::BuiltInModSpec descriptor{named_id, "2.0", prepare, activate};
    descriptor.after_packages = link_record;
    runtime.register_built_in(descriptor);
    modframework::BuiltInModSpec other = {copied_id, "3.0", prepare, activate};
    return runtime.register_built_in(other);
}
'''
        expected = ['builtin.inline', 'builtin.named', 'builtin.copied']
        self.assertEqual(refresh.registered_descriptor_ids(source, 'fixture.cpp'), expected)
        compiler = shutil.which('g++')
        if compiler is None:
            self.skipTest('C++ compiler required for independent registration check')
        harness = '''
#include <cstdio>
namespace modframework {
struct BuiltInModSpec {
    const char* id;
    const char* version;
    bool (*prepare)();
    bool (*activate)();
    bool (*after_packages)() = nullptr;
};
}
bool prepare() { return true; }
bool activate() { return true; }
bool link_record() { return true; }
struct Runtime {
    bool register_built_in(modframework::BuiltInModSpec spec) {
        std::puts(spec.id);
        return true;
    }
} runtime;
'''
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'fixture.cpp').write_text(harness+source+'\nint main() { register_with_framework(); }\n')
            subprocess.run([compiler, '-std=c++17', str(root/'fixture.cpp'), '-o', str(root/'fixture')],
                           check=True, capture_output=True)
            result = subprocess.run([str(root/'fixture')], check=True, capture_output=True, text=True)
            self.assertEqual(result.stdout.splitlines(), expected)

    def test_comments_and_literals_do_not_add_registrations(self):
        source = r'''
// runtime.register_built_in({ghost, version, prepare, activate});
/* modframework::BuiltInModSpec descriptor{ghost, version, prepare, activate}; */
const char* example = "register_built_in({ghost, version})";
const char* raw = R"example(register_built_in({ghost, "version"}))example";
constexpr char identity[] = "builtin.real";
bool register_with_framework() {
    modframework::BuiltInModSpec descriptor /* comment */ {identity, "1.0", prepare, activate};
    return runtime.register_built_in(/* comment */ descriptor);
}
'''
        self.assertEqual(refresh.registered_descriptor_ids(source, 'fixture.cpp'), ['builtin.real'])

    def test_named_spec_rejects_identity_changes_aliases_and_replacement(self):
        for edit in ('descriptor.id = other_id;', 'descriptor = other;',
                     'mutate(descriptor);', 'auto* alias = &descriptor;',
                     'descriptor.after_packages = mutate(descriptor);'):
            with self.subTest(edit=edit):
                source = '''
constexpr char identity[] = "builtin.original";
bool register_with_framework() {
    modframework::BuiltInModSpec descriptor{identity, "1.0", prepare, activate};
    '''+edit+'''
    return runtime.register_built_in(descriptor);
}
'''
                with self.assertRaisesRegex(ValueError, 'REGISTERED_DESCRIPTOR_ID_REQUIRED fixture.cpp'):
                    refresh.registered_descriptor_ids(source, 'fixture.cpp')

    def test_unresolved_and_ambiguous_specs_are_rejected(self):
        for source in (
            'runtime.register_built_in(unknown);',
            'runtime.register_built_in(make_spec());',
            'runtime.register_built_in({unknown, version, prepare, activate});',
            'constexpr char id[] = "one"; constexpr char id[] = "two"; '
            'runtime.register_built_in({id, version, prepare, activate});',
            'constexpr char id[] = "one"; '
            'BuiltInModSpec spec{id, version}; BuiltInModSpec spec{id, version}; '
            'runtime.register_built_in(spec);',
        ):
            with self.subTest(source=source):
                with self.assertRaisesRegex(ValueError, 'REGISTERED_DESCRIPTOR_ID_REQUIRED'):
                    refresh.registered_descriptor_ids(source, 'fixture.cpp')

    def test_cohort_counts_all_source_classes_and_preserves_gate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            plan = dict(builtin_sources=['builtin.cpp', 'support.cpp'],
                        direct_sources=['direct.cpp'], leaf_sources=['leaf.cpp'], required_mods=3)
            (root/'support.cpp').write_text('namespace support { void helper() {} }')
            for name in ('builtin', 'direct', 'leaf'):
                (root/(name+'.cpp')).write_text('constexpr char id[] = "builtin.'+name+'"; '
                    'runtime.register_built_in({id, version, prepare, activate});')
            expected = ['builtin.builtin', 'builtin.direct', 'builtin.leaf']
            self.assertEqual(refresh.registered_descriptor_cohort(root, plan), expected)
            (root/'leaf.cpp').write_text('namespace support {}')
            with self.assertRaisesRegex(ValueError, 'COHORT_MISMATCH expected=3 found=2 unique=2'):
                refresh.registered_descriptor_cohort(root, plan)
            (root/'leaf.cpp').write_text((root/'direct.cpp').read_text())
            with self.assertRaisesRegex(ValueError, 'COHORT_MISMATCH expected=3 found=3 unique=2'):
                refresh.registered_descriptor_cohort(root, plan)


class NativeRefreshRecoveryTests(unittest.TestCase):
    @unittest.skipUnless(platform.machine() == 'aarch64' and shutil.which('gcc'),
                         'AArch64 compiler required')
    def test_source_identity_ignores_comments_but_not_code_or_literals(self):
        source = b'int f() { return 1; } // one\n/* two */ const char* s = "// k";\n'
        self.assertEqual(refresh._code(source),
                         refresh._code(source.replace(b'// one', b'// changed').replace(b'two', b'2')))
        self.assertNotEqual(refresh._code(source), refresh._code(source.replace(b'return 1', b'return 2')))
        self.assertNotEqual(refresh._code(source), refresh._code(source.replace(b'"// k"', b'"// j"')))

    def test_auxiliary_load_alignment_rejects_4k_and_accepts_16k(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root/'library.S'
            source.write_text('.text\n.global value\n.type value,%function\nvalue:\n ret\n'
                              '.section .note.GNU-stack,"",%progbits\n')
            for alignment in (4096, 16384, 65536):
                with self.subTest(alignment=alignment):
                    output = root/('library-'+str(alignment)+'.so')
                    subprocess.run(['gcc', '-shared', '-nostdlib',
                        '-Wl,-z,max-page-size='+str(alignment), str(source), '-o', str(output)],
                        check=True, capture_output=True)
                    if alignment < 16384:
                        with self.assertRaisesRegex(ValueError, 'NATIVE_LOAD_ALIGNMENT_REQUIRED'):
                            refresh.audit_load_alignment(output.read_bytes(), output.name)
                    else:
                        refresh.audit_load_alignment(output.read_bytes(), output.name)

    def test_failed_publication_restores_exact_set_and_preserves_rejected_files(self):
        for release in (None, Path('qualified-release.json')):
            with self.subTest(release=bool(release)), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                inputs, work, run = root/'inputs', root/'work', root/'run'
                for directory in (inputs/'jniLibs', work, run):
                    directory.mkdir(parents=True)
                (inputs/'jniLibs/original.so').write_bytes(b'accepted')
                for name in ('built-ins.txt', 'launcher-runtime.txt'):
                    (inputs/name).write_text('accepted')
                bindings = ('sr-mod-product-binding.h', 'sr_mod_code_map.S', 'sr-product-code-map.bin')
                for name in bindings:
                    (work/name).write_bytes(b'accepted binding')
                def remote(command, **kwargs):
                    return subprocess.run(['bash', '-c', command], check=True, capture_output=True, **kwargs)
                def fail(*args, **kwargs):
                    (inputs/'jniLibs/original.so').unlink()
                    (inputs/'jniLibs/new.so').write_bytes(b'rejected new library')
                    (inputs/'built-ins.txt').write_text('changed')
                    (work/bindings[0]).write_text('changed')
                    raise RuntimeError('publication interrupted')
                with patch.object(refresh, 'remote', remote), patch.object(refresh, '_work', lambda: str(work)), \
                        patch.object(refresh, 'worker_mod_inputs_dir', lambda: str(inputs)), patch.object(refresh, '_native', fail):
                    with self.assertRaisesRegex(RuntimeError, 'publication interrupted'):
                        refresh._native_with_recovery(run, root/'objects', translation_release=release)
                self.assertEqual(sorted(p.name for p in (inputs/'jniLibs').iterdir()), ['original.so'])
                self.assertEqual((inputs/'jniLibs/original.so').read_bytes(), b'accepted')
                self.assertEqual((inputs/'built-ins.txt').read_text(), 'accepted')
                for name in bindings:
                    self.assertEqual((work/name).read_bytes(), b'accepted binding')
                rejected = list(work.glob('rejected-native-inputs-*/jniLibs/new.so'))
                self.assertEqual(len(rejected), 1)
                self.assertEqual(rejected[0].read_bytes(), b'rejected new library')


if __name__ == '__main__':
    unittest.main()

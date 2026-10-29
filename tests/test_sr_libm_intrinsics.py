"""Execute production libm bridges against native providers and live patches."""
import platform
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.sr_boundary import PROTOTYPES, _import_entry, _boundary_class
from armport.sr_libm_intrinsics import math_signature
from armport.sr_thunkgen import _assembly, _direct_c, marshal_overlay_assembly


def math_entry(symbol):
    p = PROTOTYPES[symbol]
    classes = {'float': 'f32_softfp', 'double': 'f64_softfp', 'int': 'int32'}
    return dict(symbol=symbol, prototype_header=p.header, boundary_class='HLE_DIRECT',
                errno='preserve', parameters=[{'class': classes.get(t, 'gptr(out,scalar)')}
                                           for t, _ in p.parameters],
                return_class=classes.get(p.return_type, 'int32'))


class SrLibmIntrinsicTests(unittest.TestCase):
    def test_opt_in_and_signature_admission_fail_closed(self):
        for symbol in ('sqrtf', 'sqrt', 'floor', 'ceilf', 'truncf', 'fabsf', 'powf', 'atan2',
                       'roundf', 'fmod', '__isfinitef', '__isinff', '__isinf'):
            entry = math_entry(symbol)
            self.assertIsNotNone(math_signature(entry), symbol)
            for field, bad in (('prototype_header', 'other.h'), ('errno', 'guest_errno'),
                               ('boundary_class', 'HLE_NATIVE'), ('return_class', 'void'),
                               ('prototype', 'float unexpected(void)'),
                               ('parameters', [])):
                self.assertIsNone(math_signature({**entry, field: bad}), (symbol, field))
            normal = _assembly([entry], stub_mode=False)
            self.assertIn(f'SR_DIRECT_THUNK sr_thunk_{symbol}, sr_hostcall_{symbol}', normal)
            self.assertNotIn('sr_math_slot_', normal)
            self.assertIn(f'SR_TRAP_THUNK sr_thunk_{symbol}',
                          _assembly([entry], stub_mode=True, math_intrinsics=True))
            overlay = marshal_overlay_assembly([entry], [symbol], math_intrinsics=True)
            self.assertIn(f'SR_DIRECT_THUNK sr_thunk_{symbol}, sr_marshal_hostcall_{symbol}', overlay)
        for symbol in ('frexp', 'ldexp', 'lrintf'):
            self.assertIsNone(math_signature(math_entry(symbol)), symbol)

    def test_new_catalog_entries_select_native_math_paths(self):
        for symbol in ('roundf', 'fmod', '__isfinitef', '__isinff', '__isinf'):
            prototype = PROTOTYPES[symbol]
            entry = _import_entry(symbol, ['independent.so'], _boundary_class(symbol, prototype), prototype)
            self.assertIsNotNone(math_signature(entry))
            source = _direct_c('independent.so', [entry], math_intrinsics=True)
            body = source.split('void sr_hostcall_'+symbol, 1)[1].split('\n}', 1)[0]
            self.assertNotIn('sr_sync_errno', body)
            self.assertNotIn('sr_rt_capture_host_errno', body)
            thin = _assembly([entry], stub_mode=False, math_intrinsics=True)
            self.assertIn('bl '+symbol, thin)
            if symbol == 'roundf':
                self.assertIn('frinta s0, s0', thin)
            else:
                self.assertNotIn('sr_math_candidate_'+symbol, thin)

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native AArch64 bridge')
    def test_exact_execution_all_modes_and_live_provider_changes(self):
        names = ('sqrtf', 'sqrt', 'floorf', 'floor', 'ceilf', 'ceil',
                 'truncf', 'trunc', 'fabsf', 'fabs', 'roundf', 'powf', 'atan2',
                 'fmod', '__isfinitef', '__isinff', '__isinf')
        entries = [math_entry(s) for s in names]
        thin = _assembly(entries, stub_mode=False, math_intrinsics=True)
        full = _assembly(entries, stub_mode=False, marshal_symbols=frozenset(names))
        full = full.replace('sr_thunk_', 'sr_full_').replace('sr_marshal_hostcall_', 'sr_hostcall_')
        fixture = Path('native/sr_thunk/tests')
        providers = ['.text', '.p2align 3']
        # Assembly is deliberately independent of the production opcode table.
        for symbol, op in zip(names[:11], ('fsqrt', 'fsqrt', 'frintm', 'frintm',
                                           'frintp', 'frintp', 'frintz', 'frintz', 'fabs', 'fabs', 'frinta')):
            reg = 's0' if symbol.endswith('f') else 'd0'
            providers += [f'.global {symbol}', f'.type {symbol},%function',
                          f'{symbol}:', f'{op} {reg},{reg}', 'ret', f'.size {symbol},.-{symbol}']
        providers += ['.global powf', '.type powf,%function', 'powf:', 'fadd s0,s0,s1',
                      'movi v4.16b,#0xff', 'mov x15,#0', 'mov x10,#0', 'ret',
                      '.size powf,.-powf', '.global atan2', '.type atan2,%function',
                      'atan2:', 'fsub d0,d0,d1', 'ret', '.size atan2,.-atan2',
                      '.global alternate_sqrtf', '.type alternate_sqrtf,%function',
                      'alternate_sqrtf:', 'fneg s0,s0', 'ret', '.size alternate_sqrtf,.-alternate_sqrtf',
                      '.global sqrtf_slot', '.type sqrtf_slot,%function', 'sqrtf_slot:',
                      'adrp x0,:got:sqrtf', 'adr x2,.Lslot_load', '.Lslot_load:',
                      'ldr x1,[x0,:got_lo12:sqrtf]', 'ldr w2,[x2]',
                      'ubfx w2,w2,#10,#12', 'add x0,x0,x2,lsl #3', 'ret',
                      '.size sqrtf_slot,.-sqrtf_slot', '.section .note.GNU-stack,"",%progbits']
        harness = (fixture/'libm_intrinsics.c').read_text()
        declarations, rows = [], []
        for symbol in names:
            declarations.append(f'extern void sr_thunk_{symbol}(void),sr_full_{symbol}(void);')
            wide = int(PROTOTYPES[symbol].parameters[0][0] == 'double')
            candidate = f'&sr_math_candidate_{symbol}' if symbol in names[:11] else '0'
            if candidate != '0':
                declarations.append(f'extern uintptr_t sr_math_candidate_{symbol};')
            rows.append(f'{{sr_thunk_{symbol},sr_full_{symbol},{wide},{candidate}}}')
        harness = harness.replace('/* DECLARATIONS */', '\n'.join(declarations))
        harness = harness.replace('/* ROWS */', ',\n'.join(rows))
        with tempfile.TemporaryDirectory(prefix='sr-libm-intrinsics-') as directory:
            root = Path(directory)
            provider_source, slot_source = ('\n'.join(providers)+'\n').split('.global sqrtf_slot', 1)
            for name, data in (('thin.S', thin), ('full.S', full),
                               ('providers.S', provider_source+'\n.section .note.GNU-stack,"",%progbits\n'),
                               ('slot.S', '.text\n.global sqrtf_slot'+slot_source),
                               ('calls.c', _direct_c('independent.so', entries, math_intrinsics=True)),
                               ('test.c', harness)):
                (root/name).write_text(data)
            headers = root/'bionic-headers'
            headers.mkdir()
            (headers/'math.h').write_text(
                '#define __strong_alias(a,b)\n'
                '#define isinf(x) __builtin_isinf(x)\n'
                '#define isfinite(x) __builtin_isfinite(x)\n'
                '#define isnan(x) __builtin_isnan(x)\n'
                '#define isnormal(x) __builtin_isnormal(x)\n'
                '#define fpclassify(x) __builtin_fpclassify(0,1,2,3,4,x)\n')
            reference = Path('native/sr_marshal/tests/reference/bionic_fpclassify.cpp').resolve()
            (root/'predicates.cpp').write_text(
                f'#include "{reference}"\n'
                'static_assert(__is_same(decltype(&__isfinitef), int (*)(float)), "finite signature");\n'
                'static_assert(__is_same(decltype(&__isinff), int (*)(float)), "single signature");\n'
                'static_assert(__is_same(decltype(&__isinf), int (*)(double)), "double signature");\n')
            result = subprocess.run(['g++', '-shared', '-fPIC', '-O2', '-I'+str(headers),
                                     str(root/'predicates.cpp'), str(root/'providers.S'),
                                     '-o', str(root/'libproviders.so')],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            command = ['gcc', '-O2', '-std=c11', '-Wall', '-Wextra', '-Werror',
                       '-ffunction-sections', '-fdata-sections', '-Inative/sr_runtime',
                       *(str(root/n) for n in ('thin.S', 'full.S', 'calls.c', 'test.c')),
                       str(fixture/'libm_intrinsics.S'), '-Wl,--gc-sections,-z,now', '-ldl',
                       '-L'+str(root), '-Wl,-rpath,'+str(root), '-lproviders', '-lm',
                       '-o', str(root/'gate')]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = subprocess.run([str(root/'gate')], capture_output=True, text=True, timeout=30)
            if output := os.environ.get('ARMPORT_MATH_TEST_OUTPUT'):
                destination = Path(output)
                shutil.copytree(root, destination, dirs_exist_ok=True)
                (destination/'native.log').write_text(result.stdout+result.stderr)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('exact_cases=5440 interposition=PASS body_patch=PASS', result.stdout)
            # Count decoded instructions rather than including literal data.
            from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
            with (root/'gate').open('rb') as stream:
                elf = ELFFile(stream)
                table = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols()}
                decoder = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
                def code(name):
                    s = table[name]; section = elf.get_section(s['st_shndx'])
                    offset = int(s['st_value'])-int(section['sh_addr'])
                    return list(decoder.disasm(section.data()[offset:offset+int(s['st_size'])], 0))
                for symbol in ('sqrtf', 'sqrt', 'roundf'):
                    instructions = code('sr_thunk_'+symbol)
                    hot = next(i for i, op in enumerate(instructions) if op.mnemonic == 'ret')+1
                    before = len(code('sr_full_'+symbol))+len(code('sr_hostcall_'+symbol))
                    self.assertLess(hot, before)


if __name__ == '__main__':
    unittest.main()

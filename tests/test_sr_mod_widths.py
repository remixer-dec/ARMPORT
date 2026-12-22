"""Source-owned integer widths, native bindings, and independent AAPCS bytes."""
from copy import deepcopy
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from armport.sr_mod_ast import ModObjectError
from armport.sr_mod_object import companion_source, plan_builtin
from armport.sr_mod_types import resolve_signatures, bind_native_contract
from armport.sr_mod_widths import validate_width_forwarding, validate_width_call
from armport.sr_marshal import _HANDLE_ENUM
from tests.configured_paths import MOD_CPP_DIR, available
from tests.test_sr_mod_types import alias, scalar, pointer
from tests.test_sr_mod_object import fixture

REPO = Path(__file__).resolve().parents[1]


class SrModWidthTests(unittest.TestCase):
    def test_native_widening_requires_original_source_policy_and_exact_callback_binding(self):
        for signed in (False, True):
            source_type, target_type = ('int', 'long') if signed else ('unsigned int', 'unsigned long')
            source, root = fixture(pointer=source_type)
            native = dict(result='int', arguments=[target_type], result_handle=None, argument_handles=[None])
            plan, _ = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
            with self.assertRaisesRegex(ModObjectError, 'SOURCE_NATIVE_ABI_MISMATCH'):
                bind_native_contract(plan, root, {'function': native})
            plan['hooks'][0]['source_width_policy'] = 'arm32_explicit_wide_v1'
            plan['hooks'][0]['source_chain_abi_validated'] = True
            function = root['inner'][1]
            cast = dict(kind='CXXReinterpretCastExpr', id='chain', inner=[dict(kind='DeclRefExpr', referencedDecl=dict(name='original', id='slot'))])
            argument = dict(kind='ImplicitCastExpr', castKind='LValueToRValue', inner=[dict(kind='DeclRefExpr', referencedDecl=dict(id='parameter'))])
            function['inner'][-1]['inner'] = [dict(kind='CallExpr', inner=[cast, argument])]
            function['mangledName'] = 'actual_native_symbol'
            bound = bind_native_contract(plan, root, {'function': native, 'chain': native})
            self.assertEqual(bound['hooks'][0]['native_arguments'], [target_type])
            self.assertEqual(bound['hooks'][0]['arguments'], [source_type])
            self.assertEqual(bound['hooks'][0]['native_symbol'], 'actual_native_symbol')

    def test_direct_game_calls_reject_widened_expressions_results_and_escaped_targets(self):
        contract = dict(result='int', arguments=['unsigned int'])
        native = dict(result='int', arguments=['unsigned long'])
        cast = dict(kind='CXXReinterpretCastExpr')
        value = dict(kind='IntegerLiteral', type=dict(qualType='int'))
        argument = dict(kind='ImplicitCastExpr', type=dict(qualType='unsigned long'), inner=[value])
        call = dict(kind='CallExpr', inner=[cast, argument])
        parents = {id(cast): call}
        validate_width_call(contract, native, cast, parents)
        for kind in ('DeclRefExpr', 'BinaryOperator'):
            argument['inner'] = [dict(kind=kind, type=dict(qualType='unsigned long'))]
            with self.assertRaisesRegex(ModObjectError, 'SOURCE_WIDTH_CALL_BODY_VIEW_REQUIRED'):
                validate_width_call(contract, native, cast, parents)
        with self.assertRaisesRegex(ModObjectError, 'SOURCE_WIDTH_DIRECT_CALL_REQUIRED'):
            validate_width_call(contract, native, cast, {})
        with self.assertRaisesRegex(ModObjectError, 'SOURCE_WIDTH_CALL_RESULT_VIEW_REQUIRED'):
            validate_width_call(dict(result='unsigned int', arguments=[]),
                                dict(result='unsigned long', arguments=[]), cast, {})

    def test_arm32_compiler_widths_default_narrow_and_preserve_explicit_wide(self):
        sdk = [dict(kind='TypeAliasDecl', name='sdk_'+name, inner=[alias(name, pointer(scalar('void')))])
               for name in _HANDLE_ENUM]
        types = ['unsigned long', 'long', 'unsigned long long', 'long long', 'unsigned int']
        for name in ('first', 'renamed'):
            proto = dict(kind='FunctionProtoType', cc='cdecl', inner=[scalar('void'),
                         *[alias(name, scalar(value)) for value in types]])
            roots = [dict(inner=[*sdk, dict(kind='TypeAliasDecl', name='type_0', inner=[pointer(proto)])])]
            source = resolve_signatures(roots, [('id', 'signature')], source_model=True)['id']
            self.assertEqual(source['arguments'], ['unsigned int', 'int', 'unsigned long long', 'long long', 'unsigned int'])
            self.assertEqual(source['native_arguments'], types)
            self.assertEqual(source['source_width_policy'], 'arm32_explicit_wide_v1')
            native = resolve_signatures(roots, [('id', 'signature')])['id']
            self.assertEqual(native['arguments'], types)
            self.assertNotIn('source_width_policy', native)

    def test_widened_forwarding_requires_exact_chain_and_rejects_arithmetic_storage_and_aliases(self):
        for source_type, target_type in [('unsigned int', 'unsigned long'), ('int', 'long')]:
            native = dict(result='int', arguments=[target_type], result_handle=None, argument_handles=[None])
            contract = dict(result='int', arguments=[source_type], original='saved', source_chain_abi_validated=True)
            reference = dict(kind='DeclRefExpr', referencedDecl=dict(id='arg'))
            argument = dict(kind='ImplicitCastExpr', castKind='LValueToRValue', inner=[reference])
            cast = dict(kind='CXXReinterpretCastExpr', id='cast', inner=[dict(kind='DeclRefExpr', referencedDecl=dict(name='saved'))])
            call = dict(kind='CallExpr', inner=[cast, argument])
            function = dict(name='varied_name', inner=[dict(kind='ParmVarDecl', id='arg'), dict(kind='CompoundStmt', inner=[call])])
            validate_width_forwarding(contract, function, native, {'cast': native})
            with self.assertRaisesRegex(ModObjectError, 'SOURCE_WIDTH_CHAIN_DECLARATION_REQUIRED'):
                validate_width_forwarding(contract, function, native, {'cast': native}, original_identifier='different_declaration')
            for kind in ('BinaryOperator', 'UnaryOperator', 'VarDecl', 'ReturnStmt', 'UnaryExprOrTypeTraitExpr'):
                wrong = deepcopy(function)
                wrong['inner'][1]['inner'] = [dict(kind=kind, inner=[reference])]
                with self.assertRaisesRegex(ModObjectError, 'SOURCE_WIDTH_BODY_VIEW_REQUIRED'):
                    validate_width_forwarding(contract, wrong, native, {'cast': native})
            with self.assertRaisesRegex(ModObjectError, 'SOURCE_WIDTH_CHAIN_ABI_REQUIRED'):
                validate_width_forwarding(contract, function, native, {'cast': dict(native, arguments=['unsigned long long'])})
            cast['inner'][0]['referencedDecl']['name'] = 'native_sdk_callback'
            with self.assertRaisesRegex(ModObjectError, 'SOURCE_WIDTH_CHAIN_ABI_REQUIRED'):
                validate_width_forwarding(contract, function, native, {'cast': native})

    def test_lp64_alias_collapse_cannot_hide_a_different_arm32_original_signature(self):
        for prior in ('unsigned int', 'unsigned long long'):
            source, root = fixture(pointer='unsigned int')
            cast = dict(kind='CXXReinterpretCastExpr', id='chain', type=dict(qualType='int (*)('+prior+')'),
                        inner=[dict(kind='DeclRefExpr', referencedDecl=dict(name='original', kind='VarDecl', id='slot'))])
            root['inner'][1]['inner'][-1]['inner'] = [cast]
            abi = dict(result='int', arguments=['unsigned int'], result_handle=None, argument_handles=[None],
                       source_width_policy='arm32_explicit_wide_v1')
            signatures = {'function': abi, 'chain': dict(abi, arguments=[prior])}
            plan, _ = plan_builtin(source, root, 'mods/builtin/fixture.cpp', abi_types=signatures)
            proven = plan['hooks'][0]['source_chain_abi_validated']
            self.assertEqual(proven, prior=='unsigned int')
            native = dict(result='int', arguments=['unsigned long'], result_handle=None, argument_handles=[None])
            if not proven:
                with self.assertRaisesRegex(ModObjectError, 'SOURCE_WIDTH_ORIGINAL_CHAIN_ABI_REQUIRED'):
                    validate_width_forwarding(plan['hooks'][0], root['inner'][1], native, {'chain': native})

    @unittest.skipUnless(shutil.which('g++') and available(MOD_CPP_DIR),
                         'requires native C++ compiler and ARMPORT_MOD_CPP_DIR')
    def test_generated_dual_abi_adapters_against_independent_words_and_native_prototypes(self):
        arguments = ['void *', 'unsigned int', 'unsigned int', 'unsigned int', 'unsigned int', 'int', 'int', 'unsigned int *', 'unsigned long long']
        plan = dict(namespace='width_test', hooks=[], game_calls=[])
        for index, signed in enumerate((False, True)):
            guest = list(arguments); guest[4] = 'int' if signed else 'unsigned int'
            native = list(guest); native[4] = 'long' if signed else 'unsigned long'; native[8] = 'uint64_t'
            plan['hooks'].append(dict(name='callback'+str(index), result='int', arguments=guest,
                native_result='int', native_arguments=native, original='saved'+str(index)))
        plan['game_calls'].append(dict(offset=0x1234, result='unsigned long long', arguments=arguments,
            native_result='uint64_t', native_arguments=plan['hooks'][0]['native_arguments'], pointer_bytes=[0]*9))
        with tempfile.TemporaryDirectory(prefix='sr-width-abi-') as temporary:
            folder = Path(temporary); source = folder/'test.cpp'; binary = folder/'test'
            source.write_text(companion_source(plan)+'\n'+(REPO/'native/sr_hook/tests/mod_width_abi_tests.inc').read_text())
            include = ['-I'+str(REPO/'native/sr_hook'), '-I'+str(REPO/'native/sr_runtime'),
                       '-I'+str(REPO/'native/sr_hook/tests'),
                       '-I'+str(MOD_CPP_DIR)]
            built = subprocess.run(['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror', *include,
                str(source), str(MOD_CPP_DIR/'modding/callbacks.cpp'),
                '-o', str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stderr[-4000:])
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            self.assertIn('source_width_abi=PASS', result.stdout)
            for hook in plan['hooks']:
                hook['registration_method'] = 'hook_built_in_filter'
            source.write_text(companion_source(plan)+'\n#define TEST_FILTER_REGISTRATION\n'+
                              (REPO/'native/sr_hook/tests/mod_width_abi_tests.inc').read_text())
            built = subprocess.run(['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror', *include,
                str(source), str(MOD_CPP_DIR/'modding/callbacks.cpp'),
                '-o', str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stderr[-4000:])
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            self.assertIn('source_width_abi=PASS', result.stdout)

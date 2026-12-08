"""Compiler-contract tests for the generated ARM64 object lifecycle."""
from pathlib import Path
import shutil
import subprocess
import unittest
from unittest.mock import patch

from armport.sr_mod_object import (ModObjectError, companion_source, compiler_roots,
                                  object_routes, plan_builtin, source_root)


def fixture(namespace='fixture', name='replacement', pointer='void *'):
    source = b'static_assert(sizeof(void*) == sizeof(std::uint32_t));\n'
    begin = source.index(b'sizeof(void*)')
    size = dict(kind='UnaryExprOrTypeTraitExpr', name='sizeof', argType={'qualType': 'void *'},
                range={'begin': {'offset': begin}, 'end': {'offset': begin+len(b'sizeof(void*)')-1, 'tokLen': 1}})
    assertion = dict(kind='StaticAssertDecl', inner=[dict(kind='BinaryOperator', opcode='==', inner=[size,
        dict(kind='UnaryExprOrTypeTraitExpr', name='sizeof', argType={'desugaredQualType': 'unsigned int'})])])
    function = dict(kind='FunctionDecl', id='function', name=name, mangledName='_Z'+name,
                    type={'qualType': 'int ('+pointer+')'}, inner=[
                        dict(kind='ParmVarDecl', id='parameter', type={'qualType': pointer}), dict(kind='CompoundStmt')])
    slot = dict(id='slot', name='original', kind='VarDecl', type={'qualType': 'void *'})
    call = dict(kind='CXXMemberCallExpr', inner=[dict(kind='MemberExpr', name='hook_built_in_function'),
        {}, {}, {}, dict(kind='CXXReinterpretCastExpr', type={'qualType': 'void *'}, inner=[
            dict(kind='DeclRefExpr', referencedDecl=function)]),
        dict(kind='UnaryOperator', opcode='&', inner=[dict(kind='DeclRefExpr', referencedDecl=slot)])])
    root = dict(kind='NamespaceDecl', name=namespace, loc={'file': 'mods/builtin/fixture.cpp'},
                inner=[assertion, function, call])
    return source, root


class SrModObjectTests(unittest.TestCase):
    def test_filter_fallback_uses_typed_chain_and_preserves_direct_registration(self):
        from armport.sr_mod_types import signature_requests
        for namespace, name in [('one', 'check'), ('other', 'unrelated')]:
            source, root = fixture(namespace, name)
            call = root['inner'][-1]
            call['inner'][0]['name'] = 'hook_built_in_filter'
            call['inner'][4:4] = [dict(kind='IntegerLiteral', value='1'),
                                  dict(kind='IntegerLiteral', value='2')]
            plan, _ = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
            self.assertEqual(len(plan['hooks']), 1)
            self.assertEqual(plan['hooks'][0]['name'], name)
            self.assertEqual(plan['hooks'][0]['registration_method'], 'hook_built_in_filter')
            self.assertIn(('function', 'decltype(&'+name+')'), signature_requests(root))
            method = '_ZN12modframework7Runtime20hook_built_in_filterEPKcS2_mPvPS3_S3_S4_'
            routes = object_routes(plan, {method, '_Z'+name})
            self.assertIn((method, 'sr_mod_object_'+namespace+'_bind_filter'), routes)
            generated = companion_source(plan)
            self.assertIn('runtime->hook_built_in_filter(owner, library, offset, direct, direct_original,', generated)
            self.assertIn('reinterpret_cast<void*>(&Hook0::entry), &Hook0::previous_raw)', generated)
            self.assertIn('Hook0::previous_raw ? reinterpret_cast<void*>(&Hook0::previous)', generated)
            self.assertNotIn('runtime->hook_built_in_function', generated)
            with self.assertRaisesRegex(ModObjectError, 'NATIVE_FRAMEWORK_METHOD_CONTRACT'):
                object_routes(plan, {method.replace('S2_m', 'S2_j'), '_Z'+name})
            call['inner'].pop()
            with self.assertRaisesRegex(ModObjectError, 'BUILTIN_HOOK_ARGUMENT_CONTRACT'):
                plan_builtin(source, root, 'mods/builtin/fixture.cpp')

    def test_native_base_arithmetic_preserves_pointer_width(self):
        # ARM32 erases uintptr_t from the sum's type, while LP64 retains the
        # native member's width. Changing names/order must not change the rule.
        for expression, native, expected in (
            ('owner.base + word', True, 0),
            ('word + owner.base', True, 0),
            ('owner.base - word', True, 0),
            ('owner.base + word', False, 1),
            ('owner.base - word', False, 1),
        ):
            with self.subTest(expression=expression, native=native):
                source, root = fixture()
                begin = len(source)
                text = 'reinterpret_cast<void*>('+expression+')'
                source += text.encode()+b';\n'
                def ranged(kind, content, **kwargs):
                    offset = source.index(content.encode(), begin)
                    return dict(kind=kind, range=dict(begin=dict(offset=offset),
                        end=dict(offset=offset+len(content)-1,tokLen=1)), **kwargs)
                base = ranged('MemberExpr','owner.base',name='base',
                    type=dict(qualType='uintptr_t' if native else 'uint32_t',desugaredQualType='unsigned int'))
                word = ranged('DeclRefExpr','word',type=dict(qualType='unsigned int'))
                operands = [word, base] if expression.startswith('word') else [base, word]
                operand = ranged('BinaryOperator',expression,opcode='-' if '-' in expression else '+',
                    type=dict(qualType='unsigned int'),inner=operands)
                root['inner'].append(ranged('CXXReinterpretCastExpr',text,
                    type=dict(qualType='void *'),castKind='IntegralToPointer',inner=[operand]))
                plan, transformed = plan_builtin(source,root,'mods/builtin/fixture.cpp')
                self.assertEqual(plan['guest_pointer_casts'],expected)
                if not expected:
                    self.assertIn(text.encode(),transformed)

    def test_native_arithmetic_does_not_infer_through_narrowing_or_guest_widening(self):
        from armport.sr_mod_object import integer_pointer_native_width
        guest = dict(kind='DeclRefExpr',type=dict(qualType='uint32_t',desugaredQualType='unsigned int'))
        native = dict(kind='MemberExpr',type=dict(qualType='uintptr_t',desugaredQualType='unsigned int'))
        def binary(left,right,opcode='+'):
            return dict(kind='BinaryOperator',opcode=opcode,type=dict(qualType='unsigned int'),inner=[left,right])
        self.assertTrue(integer_pointer_native_width(binary(binary(native,guest),guest,'-')))
        for kind in ('CXXStaticCastExpr','CStyleCastExpr','CXXFunctionalCastExpr'):
            narrowed = dict(kind=kind,castKind='IntegralCast',
                type=dict(qualType='uint32_t',desugaredQualType='unsigned int'),inner=[native])
            widened = dict(kind=kind,castKind='IntegralCast',
                type=dict(qualType='uintptr_t',desugaredQualType='unsigned int'),inner=[guest])
            self.assertFalse(integer_pointer_native_width(binary(narrowed,guest)))
            self.assertFalse(integer_pointer_native_width(binary(widened,guest)))
        self.assertFalse(integer_pointer_native_width(binary(native,guest,'==')))

    def test_integral_widening_preserves_game_address_width(self):
        for kind, spelling, expression in (
            ('CXXStaticCastExpr', 'std::uintptr_t', 'static_cast<std::uintptr_t>(word)'),
            ('CXXStaticCastExpr', 'size_t', 'static_cast<size_t>(word)'),
            ('CStyleCastExpr', 'uintptr_t', '(uintptr_t)word'),
            ('CXXFunctionalCastExpr', 'std::size_t', 'std::size_t(word)'),
        ):
            for original, expected in (('uint32_t', 1), ('int32_t', 1), ('uintptr_t', 0),
                                       ('unsigned long long', 0)):
                with self.subTest(kind=kind, spelling=spelling, original=original):
                    source, root = fixture()
                    text = 'reinterpret_cast<void*>('+expression+')'
                    begin = len(source)
                    source += text.encode()
                    def ranged(kind, text, **kwargs):
                        offset = source.index(text.encode(), begin)
                        return dict(kind=kind, range=dict(begin=dict(offset=offset),
                            end=dict(offset=offset+len(text)-1, tokLen=1)), **kwargs)
                    operand = ranged('DeclRefExpr', 'word', type=dict(qualType=original,
                        desugaredQualType='unsigned int' if original in ('uint32_t', 'uintptr_t')
                        else 'int' if original == 'int32_t' else original), referencedDecl=dict(id='word'))
                    widening = ranged(kind, expression, castKind='NoOp',
                        type=dict(qualType=spelling, desugaredQualType='unsigned int'), inner=[operand])
                    root['inner'].append(ranged('CXXReinterpretCastExpr', text,
                        type=dict(qualType='void *'), castKind='IntegralToPointer', inner=[widening]))
                    plan, transformed = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
                    self.assertEqual(plan['guest_pointer_casts'], expected)
                    self.assertIn(('sr_mod::guest_pointer_cast<void *>('+expression+')').encode()
                                  if expected else text.encode(), transformed)
                    if expected:
                        a = source.index(b'word', begin)
                        # A separate checked-field pass may already own the
                        # widened operand. Its rewrite must survive wrapping.
                        field = b'sr_mod::guest_field<unsigned int>(base, offset)'
                        with patch('armport.sr_mod_pointer_views.plan_pointer_views',
                                   return_value=([(a, a+4, field)], set(), {'indirect_game_calls': []})):
                            _, composed = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
                        self.assertIn(b'sr_mod::guest_pointer_cast<void *>(', composed)
                        self.assertEqual(composed.count(field), 1)
                        self.assertNotIn(b'word', composed)
                        with patch('armport.sr_mod_pointer_views.plan_pointer_views',
                                   return_value=([(begin-1, a+4, field)], set(), {'indirect_game_calls': []})):
                            # The error names both edits: line, original text, replacement.
                            with self.assertRaisesRegex(ModObjectError,
                                    r'SOURCE_EDITS_OVERLAP mods/builtin/fixture\.cpp:\d+ \[.*\] -> '
                                    r'\[sr_mod::guest_field<unsigned int>\(base, offset\)\] overlaps '
                                    r'mods/builtin/fixture\.cpp:\d+ \[.*\] -> \[sr_mod::guest_pointer_cast<void \*>\('):
                                plan_builtin(source, root, 'mods/builtin/fixture.cpp')
                    if expected:
                        # A float-to-integer conversion containing a word is
                        # not integral widening and cannot acquire its proof.
                        widening['castKind'] = 'FloatingToIntegral'
                        operand['type'] = dict(qualType='float')
                        plan, transformed = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
                        self.assertEqual(plan['guest_pointer_casts'], 0)
                        self.assertIn(text.encode(), transformed)

    def test_pointer_declaration_prefix_does_not_own_macro_initializer(self):
        for declaration in (b'void* context = PLATFORM_NULL;\n', b'auto* context = PLATFORM_NULL;\n'):
            source, root = fixture()
            begin = len(source)
            source += declaration
            name = source.index(b'context', begin)
            variable = dict(kind='VarDecl', id='context', name='context', type={'qualType': 'void *'},
                loc={'offset': name, 'tokLen': 7},
                range={'begin': {'offset': begin}, 'end': {
                    'spellingLoc': {'file': 'platform.h', 'offset': 10},
                    'expansionLoc': {'file': 'mods/builtin/fixture.cpp', 'offset': name + 10}}},
                inner=[dict(kind='CXXNullPtrLiteralExpr')])
            root['inner'].append(variable)
            _, transformed = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
            self.assertIn(declaration.strip(), transformed)
            variable['range']['begin'] = dict(spellingLoc={'file': 'platform.h', 'offset': 0},
                                              expansionLoc={'offset': begin})
            with self.assertRaisesRegex(ModObjectError, 'SOURCE_RANGE_NOT_OWNED'):
                plan_builtin(source, root, 'mods/builtin/fixture.cpp')

    def wrapper_fixture(self, wrapper_name='forward', reverse=False):
        source, root = fixture()
        direct = root['inner'].pop()
        parameters = [dict(kind='ParmVarDecl', id='replacement-param', name='replacement',
                           type={'qualType': 'void *'}),
                      dict(kind='ParmVarDecl', id='original-param', name='original',
                           type={'qualType': 'void **'})]
        if reverse: parameters.reverse()
        actual = {parameter['name']: parameter for parameter in parameters}
        forwarded = dict(direct, inner=[*direct['inner'][:4], *[
            dict(kind='ImplicitCastExpr', inner=[dict(kind='DeclRefExpr', referencedDecl=actual[name])])
            for name in ('replacement', 'original')]])
        wrapper = dict(kind='FunctionDecl', id='wrapper', name=wrapper_name,
                       type={'qualType': 'bool (void *, void **)'},
                       inner=[*parameters, dict(kind='CompoundStmt', inner=[
                           dict(kind='ReturnStmt', inner=[forwarded])])])
        arguments = direct['inner'][4:6]
        if reverse: arguments = list(reversed(arguments))
        caller = dict(kind='CallExpr', inner=[dict(kind='ImplicitCastExpr', inner=[
            dict(kind='DeclRefExpr', referencedDecl={'kind': 'FunctionDecl', 'id': 'wrapper',
                                                   'name': wrapper_name})]), *arguments])
        root['inner'].extend([wrapper, caller])
        return source, root

    def test_transparent_registration_wrappers_generalize_names_and_parameter_order(self):
        for name, reverse in [('first', False), ('different_registration', True)]:
            source, root = self.wrapper_fixture(name, reverse)
            plan, _ = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
            self.assertEqual(plan['hooks'][0]['symbol'], '_Zreplacement')
            self.assertEqual(plan['hooks'][0]['original'], 'original')

    def test_mutating_or_escaping_registration_wrapper_rejects(self):
        source, root = self.wrapper_fixture()
        parameter = root['inner'][-2]['inner'][0]
        root['inner'][-2]['inner'][-1]['inner'].insert(0, dict(kind='BinaryOperator', opcode='=', inner=[
            dict(kind='DeclRefExpr', referencedDecl=parameter), dict(kind='CXXNullPtrLiteralExpr')]))
        with self.assertRaisesRegex(ModObjectError, 'UNCHANGED_NONESCAPING_HOOK_PARAMETERS_REQUIRED'):
            plan_builtin(source, root, 'mods/builtin/fixture.cpp')
        source, root = self.wrapper_fixture()
        root['inner'].append(dict(kind='DeclRefExpr', referencedDecl={'kind': 'FunctionDecl', 'id': 'wrapper'}))
        with self.assertRaisesRegex(ModObjectError, 'HOOK_WRAPPER_ADDRESS_ESCAPE'):
            plan_builtin(source, root, 'mods/builtin/fixture.cpp')

    def test_transparent_call_operator_forwards_exact_arguments(self):
        source, root = self.wrapper_fixture()
        wrapper, caller = root['inner'][-2:]
        wrapper['kind'] = 'CXXMethodDecl'
        caller['kind'] = 'CXXOperatorCallExpr'
        caller['inner'].insert(1, dict(kind='DeclRefExpr'))  # closure object
        caller['inner'][0]['inner'][0]['referencedDecl']['kind'] = 'CXXMethodDecl'
        plan, _ = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
        self.assertEqual(len(plan['hooks']), 1)
        wrapper['inner'][-1]['inner'].insert(0, dict(kind='BinaryOperator', opcode='=', inner=[
            dict(kind='DeclRefExpr', referencedDecl=wrapper['inner'][0]), dict(kind='CXXNullPtrLiteralExpr')]))
        with self.assertRaisesRegex(ModObjectError, 'UNCHANGED_NONESCAPING_HOOK_PARAMETERS_REQUIRED'):
            plan_builtin(source, root, 'mods/builtin/fixture.cpp')

    def test_data_only_helper_retains_checked_view_and_distinct_object_symbols(self):
        root = dict(kind='NamespaceDecl', name='shared', inner=[
            dict(kind='CXXMemberCallExpr', inner=[dict(kind='MemberExpr', name='resolve_built_in_game_data')])])
        plan, _ = plan_builtin(b'', root, 'mods/builtin/shared_helper.cpp')
        self.assertTrue(plan['data_only'])
        self.assertFalse(plan['registration_only'])
        plan['object_namespace'] = 'shared_helper'
        self.assertIn('sr_mod_object_shared_helper_contract', companion_source(plan))
        self.assertEqual(object_routes(plan, set()), [])

    def test_platform_entry_pointer_retains_native_abi_unknown_provider_rejects(self):
        for name in ('eglGetProcAddress', 'unknown_native_provider'):
            source, root = fixture()
            root['inner'].append(dict(kind='CXXReinterpretCastExpr', type={'qualType': 'void (*)(int)'},
                inner=[dict(kind='CallExpr', inner=[dict(kind='ImplicitCastExpr', inner=[
                    dict(kind='DeclRefExpr', referencedDecl=dict(kind='FunctionDecl', id='provider', name=name,
                        type={'qualType': '__eglMustCastToProperFunctionPointerType (const char *)'}))]),
                    dict(kind='StringLiteral', value='glExtension')])]))
            if name == 'eglGetProcAddress':
                plan_builtin(source, root, 'mods/builtin/fixture.cpp')
            else:
                with self.assertRaises(ModObjectError):
                    plan_builtin(source, root, 'mods/builtin/fixture.cpp')

    @unittest.skipUnless(shutil.which('g++'), 'requires C++ compiler')
    def test_generated_compilation_view_compiles_with_current_support_headers(self):
        source, root = fixture()
        _, view = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
        include = Path(__file__).resolve().parents[1] / 'native/sr_hook'
        result = subprocess.run(
            ['g++', '-std=c++17', '-Wall', '-Wextra', '-Werror',
             '-fsyntax-only', '-x', 'c++', '-I'+str(include), '-'],
            input=view, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))

    def test_game_call_contract_uses_types_not_callee_names(self):
        contracts = []
        for callee in ('first_game_helper', 'different_container_helper'):
            source, root = fixture()
            root['inner'].append(dict(
                kind='CXXReinterpretCastExpr', id='call-cast',
                type={'qualType': 'void (*)(void *, const char *)'},
                inner=[dict(kind='CXXMemberCallExpr', referencedMemberDecl=callee,
                    inner=[dict(kind='MemberExpr', name='resolve_built_in_game_function'),
                           {}, {}, dict(kind='IntegerLiteral', value='0x1234')])]))
            plan, _ = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
            contracts.append(plan['game_calls'])
            # Neither an opaque pointer nor a string pointer proves a buffer
            # extent or permits borrowing native storage for an unknown callee.
            self.assertEqual(plan['game_calls'][0]['pointer_bytes'], [0, 0])
            self.assertNotIn('guest_owned_allocations', plan)
        self.assertEqual(*contracts)
        root['inner'][-1]['type']['qualType'] = 'void (*)(UnknownRecord *)'
        with self.assertRaisesRegex(ModObjectError, 'UNSUPPORTED_GUEST_CALL_ARGUMENT'):
            plan_builtin(source, root, 'mods/builtin/fixture.cpp')

    def test_import_only_registration_does_not_invent_game_hook_routing(self):
        root=dict(kind='NamespaceDecl',name='import_only',inner=[
            dict(kind='CXXMemberCallExpr',inner=[dict(kind='MemberExpr',name='register_built_in')])])
        plan,_=plan_builtin(b'',root,'mods/builtin/import_only.cpp')
        self.assertTrue(plan['registration_only'])
        self.assertEqual(object_routes(plan,set()),[])
        root['inner'].clear()
        plan,_=plan_builtin(b'',root,'mods/builtin/import_only.cpp')
        self.assertTrue(plan['native_only'])
        self.assertFalse(plan['registration_only'])
        self.assertEqual(object_routes(plan,set()),[])

    def test_explicit_allocations_route_to_guest_heap(self):
        source,root=fixture()
        plan,_=plan_builtin(source,root,'mods/builtin/fixture.cpp')
        symbols={'_ZN12modframework7Runtime22hook_built_in_functionEPKcS2_mPvPS3_',
                 '_Zreplacement','malloc','free','calloc','realloc'}
        routes=object_routes(plan,symbols)
        for name in ('malloc','calloc','free','realloc'):
            self.assertIn((name,'sr_mod_'+name),routes)

    def test_guard_is_retargeted_without_removing_the_assertion_or_source_mutation(self):
        source, root = fixture()
        plan, view = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
        self.assertEqual(source, b'static_assert(sizeof(void*) == sizeof(std::uint32_t));\n')
        self.assertIn(b'static_assert(sizeof(sr_mod::GuestAddress) == sizeof(std::uint32_t))', view)
        self.assertEqual(plan['pointer_guards_retargeted'], 1)
        self.assertFalse(plan['source_changes'])

    def test_generalizes_names_and_namespaces_with_distinct_adapter_symbols(self):
        names = []
        for namespace, name in [('one', 'first'), ('two', 'entirely_different')]:
            source, root = fixture(namespace, name, 'const char *')
            plan, _ = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
            text = companion_source(plan)
            names.append('sr_mod_object_'+namespace+'_replacement_0')
            self.assertIn(names[-1], text)
            self.assertIn('const char *', text)
            self.assertIn('runtime->hook_built_in_function', text)
        self.assertNotEqual(*names)

    def test_guest_record_pointer_and_integer_pointer_shapes_are_rejected(self):
        for value, cast in [('GameVector *', 'BitCast'), ('void *', 'IntegralToPointer')]:
            source, root = fixture()
            root['inner'].append(dict(kind='CXXReinterpretCastExpr', type={'qualType': value}, castKind=cast))
            with self.subTest(value=value), self.assertRaisesRegex(ModObjectError, 'UNSUPPORTED_'):
                plan_builtin(source, root, 'mods/builtin/fixture.cpp')

    def test_pointer_return_prototype_spacing_and_nested_function_return(self):
        source,root=fixture()
        root['inner'][1]['type']['qualType']='void *(void *)'
        plan,_=plan_builtin(source,root,'mods/builtin/fixture.cpp')
        self.assertEqual(plan['hooks'][0]['result'],'void *')
        root['inner'][1]['type']['qualType']='int (*(void *))(int)'
        with self.assertRaisesRegex(ModObjectError,'UNSUPPORTED_CORE_PROTOTYPE'):
            plan_builtin(source,root,'mods/builtin/fixture.cpp')

    def test_unsupported_prototype_cannot_be_admitted(self):
        source, root = fixture()
        root['inner'][1].update(type={'qualType': '__int128 (void *)'})
        with self.assertRaisesRegex(ModObjectError, 'UNSUPPORTED_CORE_PROTOTYPE'):
            plan_builtin(source, root, 'mods/builtin/fixture.cpp')

    def test_non_guest_pointer_assertion_and_macro_range_are_rejected(self):
        source, root = fixture()
        root['inner'][0]['inner'][0]['opcode'] = '!='
        with self.assertRaisesRegex(ModObjectError, 'UNSUPPORTED_NATIVE_POINTER_ASSERTION'):
            plan_builtin(source, root, 'mods/builtin/fixture.cpp')
        source, root = fixture()
        root['inner'][0]['inner'][0]['inner'][0]['range']['begin']['expansionLoc'] = {}
        with self.assertRaisesRegex(ModObjectError, 'SOURCE_RANGE_NOT_OWNED'):
            plan_builtin(source, root, 'mods/builtin/fixture.cpp')

    def test_exact_object_routes_require_native_method_and_every_replacement(self):
        source, root = fixture()
        plan, _ = plan_builtin(source, root, 'mods/builtin/fixture.cpp')
        method = '_ZN12modframework7Runtime22hook_built_in_functionEPKcS2_mPvPS3_'
        routes = object_routes(plan, {method, '_Zreplacement'})
        self.assertEqual(routes[0][1], 'sr_mod_object_fixture_bind')
        with self.assertRaisesRegex(ModObjectError, 'NATIVE_REPLACEMENT_SYMBOL_MISSING'):
            object_routes(plan, {method})
        with self.assertRaisesRegex(ModObjectError, 'NATIVE_FRAMEWORK_METHOD_CONTRACT'):
            object_routes(plan, {method.replace('S2_m', 'S2_j'), '_Zreplacement'})

    def test_filtered_compiler_output_selects_owned_source_and_rejects_missing_ast(self):
        import json
        _, root = fixture()
        roots = compiler_roots('Dumping fixture:\n'+json.dumps(root))
        selected=source_root(roots, 'mods/builtin/fixture.cpp')
        self.assertEqual(selected,dict(roots[0],armport_namespace_parent='builtin'))
        self.assertNotIn('armport_namespace_parent',roots[0])
        with self.assertRaisesRegex(ModObjectError, 'AST_DUMP_EMPTY'):
            compiler_roots('')
        with self.assertRaisesRegex(ModObjectError, 'AST_SOURCE_NAMESPACE_REQUIRED'):
            source_root(roots, 'other.cpp')


    def test_source_root_selects_unit_namespace_without_filtering_shared_ast(self):
        source = 'mods/builtin/fixture.cpp'
        helper = dict(kind='NamespaceDecl', name='shared', loc=dict(file='helpers.h'))
        forward_declaration = dict(kind='NamespaceDecl', name='other', loc=dict(file=source))
        unit = dict(kind='NamespaceDecl', name='fixture', loc=dict(file=source))
        roots = [helper, forward_declaration, unit]
        self.assertEqual(source_root(roots, source, namespace='fixture'),
                         dict(unit, armport_namespace_parent='builtin'))
        self.assertEqual(roots, [helper, forward_declaration, unit])
        with self.assertRaisesRegex(ModObjectError, 'AST_SOURCE_NAMESPACE_REQUIRED'):
            source_root([*roots, unit], source, namespace='fixture')


if __name__ == '__main__':
    unittest.main()
